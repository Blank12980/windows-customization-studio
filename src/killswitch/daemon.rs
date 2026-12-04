//! Повышенный фоновый демон Kill Switch (работает через WFP и `NtSuspendProcess`),
//! клиентский IPC поверх loopback TCP с токеном и консольный режим `--killswitch`.

use super::{
    KillSwitchConfig, KillSwitchState, SelfTestReport, TestLineKind, TunnelEvent, TunnelWatch,
    domains, net, procs, wfp,
};
use crate::profiles;
use crate::system::wide;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, HANDLE, HWND};
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
};
use windows_sys::Win32::System::Com::{
    COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, GetCurrentProcess, GetExitCodeProcess, OpenProcess, OpenProcessToken,
    PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::UI::Shell::{
    SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;
use windows_sys::core::w;

const DAEMON_FLAG: &str = "--takt-killswitch-daemon";
const DATA_DIR_FLAG: &str = "--data-dir";
const CLI_FLAG: &str = "--killswitch";
const IDLE_EXIT_SECS: u64 = 15;
const STILL_ACTIVE: u32 = 259;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) enum Command {
    Ping,
    Status,
    EnableGuard,
    DisableGuard,
    Pause {
        seconds: u32,
    },
    Unpause,
    Freeze {
        caller_pid: u32,
    },
    Resume,
    SelfTest,
    ResetStats,
    Configure {
        services: Option<Vec<String>>,
        auto_freeze: Option<bool>,
        custom_vpn_endpoint: Option<String>,
    },
    Shutdown,
}

impl Command {
    pub fn is_read_only(&self) -> bool {
        matches!(self, Self::Ping | Self::Status)
    }
}

#[derive(Serialize, Deserialize)]
struct IpcRequest {
    token: String,
    command: Command,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct IpcResponse {
    pub success: bool,
    pub message: String,
    pub state: Option<KillSwitchState>,
}

#[derive(Serialize, Deserialize)]
struct IpcEndpoint {
    pid: u32,
    port: u16,
    token: String,
}

fn ipc_path(data_dir: &Path) -> PathBuf {
    data_dir.join("killswitch-ipc.v1.json")
}

fn generate_token_hex() -> io::Result<String> {
    let mut bytes = [0u8; 32];
    let status = unsafe {
        BCryptGenRandom(
            null_mut(),
            bytes.as_mut_ptr(),
            bytes.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status < 0 {
        return Err(io::Error::other("Не удалось сгенерировать токен IPC."));
    }
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

pub(crate) fn is_elevated() -> bool {
    let mut token: HANDLE = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0
        || token.is_null()
    {
        return false;
    }
    let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut ret_len = 0u32;
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            (&mut elev as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
    };
    unsafe { CloseHandle(token) };
    ok != 0 && elev.TokenIsElevated != 0
}

fn is_process_alive(pid: u32) -> bool {
    if pid <= 4 {
        return false;
    }
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return false;
    }
    let mut code = 0u32;
    let ok = unsafe { GetExitCodeProcess(handle, &mut code) } != 0;
    unsafe { CloseHandle(handle) };
    ok && code == STILL_ACTIVE
}

fn read_endpoint(data_dir: &Path) -> Option<IpcEndpoint> {
    let bytes = fs::read(ipc_path(data_dir)).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Проверяет живость повышенного демона без вызова UAC.
pub(crate) fn is_daemon_alive(data_dir: &Path) -> bool {
    let Some(ep) = read_endpoint(data_dir) else {
        return false;
    };
    if !is_process_alive(ep.pid) {
        return false;
    }
    let addr: SocketAddr = ([127, 0, 0, 1], ep.port).into();
    TcpStream::connect_timeout(&addr, Duration::from_millis(120)).is_ok()
}

pub(crate) fn send_command(
    data_dir: &Path,
    command: Command,
    timeout: Duration,
) -> io::Result<IpcResponse> {
    let ep = read_endpoint(data_dir)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "Служба защиты не запущена."))?;
    let addr: SocketAddr = ([127, 0, 0, 1], ep.port).into();
    let mut stream = TcpStream::connect_timeout(&addr, timeout.min(Duration::from_secs(2)))?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let mut payload = serde_json::to_vec(&IpcRequest {
        token: ep.token,
        command,
    })
    .map_err(io::Error::other)?;
    payload.push(b'\n');
    stream.write_all(&payload)?;
    stream.flush()?;

    let mut line = String::new();
    let mut reader = BufReader::new(stream);
    reader.read_line(&mut line)?;
    if line.trim().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "Демон закрыл соединение без ответа.",
        ));
    }
    serde_json::from_str::<IpcResponse>(&line).map_err(io::Error::other)
}

fn quote_win_arg(arg: &str) -> String {
    let escaped = arg.replace('"', "\\\"");
    format!("\"{escaped}\"")
}

/// Запускает повышенный демон защиты (если ещё не запущен) и ждёт готовности IPC.
pub(crate) fn ensure_daemon(owner: HWND, data_dir: &Path) -> io::Result<()> {
    if is_daemon_alive(data_dir)
        && send_command(data_dir, Command::Ping, Duration::from_millis(600)).is_ok()
    {
        return Ok(());
    }
    fs::create_dir_all(data_dir)?;
    let _ = fs::remove_file(ipc_path(data_dir));
    let exe = std::env::current_exe()?;
    let dir_str = data_dir
        .to_str()
        .ok_or_else(|| io::Error::other("Недопустимый путь к папке данных."))?;

    if is_elevated() {
        std::process::Command::new(&exe)
            .args([DAEMON_FLAG, DATA_DIR_FLAG, dir_str])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()?;
    } else {
        let params = format!("{DAEMON_FLAG} {DATA_DIR_FLAG} {}", quote_win_arg(dir_str));
        let exe_w = wide(&exe);
        let params_w = wide(params);
        let mut info = SHELLEXECUTEINFOW {
            cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
            hwnd: owner,
            lpVerb: w!("runas"),
            lpFile: exe_w.as_ptr(),
            lpParameters: params_w.as_ptr(),
            nShow: SW_HIDE,
            ..Default::default()
        };
        let res = unsafe {
            let hr = CoInitializeEx(
                null(),
                (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
            );
            if hr < 0 {
                return Err(io::Error::other(format!(
                    "Не удалось инициализировать COM (0x{:08x}).",
                    hr as u32
                )));
            }
            let r = if ShellExecuteExW(&mut info) == 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            };
            CoUninitialize();
            r
        };
        if !info.hProcess.is_null() {
            unsafe { CloseHandle(info.hProcess) };
        }
        if let Err(err) = res {
            if err.raw_os_error() == Some(ERROR_CANCELLED as i32) {
                return Err(io::Error::other("Запрос прав администратора отменён."));
            }
            return Err(err);
        }
    }

    for _ in 0..53 {
        if send_command(data_dir, Command::Ping, Duration::from_millis(400)).is_ok() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(150));
    }
    Err(io::Error::other(
        "Служба защиты не ответила вовремя после запуска.",
    ))
}

/// Локальный снимок маршрута и процессов без пробуждения/запуска повышенного демона.
pub(crate) fn local_idle_snapshot(cfg: &KillSwitchConfig) -> KillSwitchState {
    let route = net::check_route(net::ROUTE_PROBE_ADDRESS);
    let services: BTreeSet<String> = cfg.services.iter().cloned().collect();
    let all = procs::snapshot_processes();
    let procs_list = procs::collect_protected_processes(
        &all,
        Some(&services),
        None,
        &BTreeSet::new(),
        std::process::id(),
    );
    KillSwitchState {
        is_guard_active: false,
        is_paused: false,
        pause_remaining_seconds: 0,
        current_interface: route.interface_name,
        is_vpn: route.is_vpn,
        tunnel_mode: route.tunnel_mode,
        is_breached: false,
        frozen_pids: Vec::new(),
        protected_processes: procs_list,
        prevented_leak_count: cfg.prevented_leak_count,
        rule_count: 0,
        leak_probe_passed: None,
        last_breach_epoch: None,
        enabled_services: cfg.services.clone(),
        auto_freeze: cfg.auto_freeze,
        custom_vpn_endpoint: cfg.custom_vpn_endpoint.clone(),
        vpn_endpoint_ips: cfg.custom_vpn_ips.clone(),
        last_error: None,
        daemon_running: false,
    }
}

/// Полная самопроверка: правила + отчёт демона + независимый зонд + доступность API через VPN.
pub(crate) fn run_full_self_test(data_dir: &Path, cfg: &KillSwitchConfig) -> SelfTestReport {
    let mut lines = Vec::new();
    let services: BTreeSet<String> = cfg.services.iter().cloned().collect();
    let targets = domains::static_cidrs(&services);
    let plan = wfp::plan_rules(&targets, &BTreeSet::new(), &net::tunnel_luids());
    lines.push((
        TestLineKind::Info,
        format!(
            "План фильтрации: {} диапазонов/адресов, {} фильтров WFP для выбранных сервисов.",
            targets.len(),
            plan.total_filters()
        ),
    ));

    let local_procs = procs::collect_protected_processes(
        &procs::snapshot_processes(),
        Some(&services),
        None,
        &BTreeSet::new(),
        std::process::id(),
    );
    lines.push((
        TestLineKind::Info,
        format!("Обнаружено процессов ИИ: {}.", local_procs.len()),
    ));

    let resp = match send_command(data_dir, Command::SelfTest, Duration::from_secs(20)) {
        Ok(r) => r,
        Err(_) => {
            lines.push((
                TestLineKind::Warn,
                "Служба защиты не запущена. Включите защиту, чтобы активировать фаервол WFP."
                    .into(),
            ));
            return SelfTestReport {
                passed: false,
                lines,
                verdict: "Защита выключена: служба не запущена.".into(),
                state: None,
            };
        }
    };

    let mut passed = resp.success;
    let mut daemon_verdict = None;
    for raw_line in resp.message.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let kind = if trimmed.starts_with("[FAIL]") {
            daemon_verdict
                .get_or_insert_with(|| trimmed.trim_start_matches("[FAIL]").trim().to_owned());
            TestLineKind::Fail
        } else if trimmed.starts_with("[WARN]") {
            daemon_verdict
                .get_or_insert_with(|| trimmed.trim_start_matches("[WARN]").trim().to_owned());
            TestLineKind::Warn
        } else if trimmed.starts_with("[OK]") {
            TestLineKind::Ok
        } else {
            TestLineKind::Info
        };
        let clean = trimmed
            .trim_start_matches("[FAIL]")
            .trim_start_matches("[WARN]")
            .trim_start_matches("[OK]")
            .trim_start_matches("[INFO]")
            .trim()
            .to_owned();
        lines.push((kind, clean));
    }

    let state = resp.state.clone();
    let mut own_leaked = false;
    if let Some(st) = &state
        && st.is_firewall_live()
    {
        let svc_set: BTreeSet<String> = st.enabled_services.iter().cloned().collect();
        let resolved = domains::resolve_host_ips(&svc_set);
        if let Some(probe_ip) = domains::probe_ipv4(&resolved, &svc_set) {
            let probe = net::leak_probe(probe_ip);
            if !probe.leaking.is_empty() {
                own_leaked = true;
                let msg = format!(
                    "Зонд из приложения: соединение с {probe_ip} через {} прошло мимо защиты.",
                    probe.leaking.join(", ")
                );
                daemon_verdict.get_or_insert_with(|| msg.clone());
                lines.push((TestLineKind::Fail, msg));
            } else if !probe.blocked.is_empty() {
                let msg = format!(
                    "Зонд из приложения: прямое соединение с {probe_ip} через {} отклонено.",
                    probe.blocked.join(", ")
                );
                if daemon_verdict.is_none() {
                    daemon_verdict = Some(msg.clone());
                }
                lines.push((TestLineKind::Ok, msg));
            } else {
                lines.push((
                    TestLineKind::Info,
                    "Зонд из приложения: не удалось выполнить прямую проверку.".into(),
                ));
            }
        }

        if net::check_route(net::ROUTE_PROBE_ADDRESS).is_vpn {
            const API_URLS: &[(&str, &str)] = &[
                ("Claude", "https://api.anthropic.com/"),
                ("Cursor", "https://api2.cursor.sh/"),
                ("ChatGPT", "https://api.openai.com/"),
            ];
            for &(key, url) in API_URLS {
                if !st.enabled_services.iter().any(|s| s == key) {
                    continue;
                }
                match net::http_status_direct(url) {
                    None => lines.push((
                        TestLineKind::Warn,
                        format!(
                            "{key}: не отвечает через VPN. Если без защиты работает, добавьте адрес VPN-сервера в белый список."
                        ),
                    )),
                    Some(code @ (403 | 451)) => lines.push((
                        TestLineKind::Warn,
                        format!(
                            "{key}: отвечает (HTTP {code}), но отказывает в доступе. Возможно, сервису не подходит страна или IP VPN."
                        ),
                    )),
                    Some(code) => lines.push((
                        TestLineKind::Ok,
                        format!("{key}: доступен через VPN (HTTP {code})."),
                    )),
                }
            }
        }
    }

    passed = passed && !own_leaked;
    let verdict = daemon_verdict.unwrap_or_else(|| {
        if passed {
            "Фаервол WFP активен, прямой трафик к ИИ отклоняется.".into()
        } else {
            "Защита сейчас не действует.".into()
        }
    });

    SelfTestReport {
        passed,
        lines,
        verdict,
        state,
    }
}

// ---- Повышенный демон -------------------------------------------------------

struct DaemonInner {
    data_dir: PathBuf,
    config: KillSwitchConfig,
    state: KillSwitchState,
    tunnel_watch: TunnelWatch,
    pause_deadline: Option<Instant>,
    started_at: Instant,
    last_activity: Instant,
    stopping: bool,
}

struct DaemonServer {
    token: String,
    inner: Mutex<DaemonInner>,
    wfp: Mutex<wfp::WfpController>,
    procs: Mutex<procs::ProcessController>,
    active_clients: AtomicUsize,
    stopped: AtomicBool,
}

impl DaemonServer {
    fn run(data_dir: PathBuf) -> io::Result<()> {
        let _ = fs::create_dir_all(&data_dir);
        let config = KillSwitchConfig::load_from(&data_dir);
        let mut proc_ctl = procs::ProcessController::default();
        let _ = proc_ctl.adopt_persistence(KillSwitchConfig::frozen_path_in(&data_dir));

        let wfp_ctl = wfp::WfpController::open()?;
        let token = generate_token_hex()?;

        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let port = listener.local_addr()?.port();
        listener.set_nonblocking(true)?;

        let initial_state = KillSwitchState {
            is_guard_active: false,
            is_paused: false,
            pause_remaining_seconds: 0,
            current_interface: "unknown".into(),
            is_vpn: false,
            tunnel_mode: net::TunnelMode::None,
            is_breached: false,
            frozen_pids: Vec::new(),
            protected_processes: Vec::new(),
            prevented_leak_count: config.prevented_leak_count,
            rule_count: 0,
            leak_probe_passed: None,
            last_breach_epoch: None,
            enabled_services: config.services.clone(),
            auto_freeze: config.auto_freeze,
            custom_vpn_endpoint: config.custom_vpn_endpoint.clone(),
            vpn_endpoint_ips: config.custom_vpn_ips.clone(),
            last_error: None,
            daemon_running: true,
        };

        let now = Instant::now();
        let server = Arc::new(Self {
            token: token.clone(),
            inner: Mutex::new(DaemonInner {
                data_dir: data_dir.clone(),
                config,
                state: initial_state,
                tunnel_watch: TunnelWatch::default(),
                pause_deadline: None,
                started_at: now,
                last_activity: now,
                stopping: false,
            }),
            wfp: Mutex::new(wfp_ctl),
            procs: Mutex::new(proc_ctl),
            active_clients: AtomicUsize::new(0),
            stopped: AtomicBool::new(false),
        });

        let ep = IpcEndpoint {
            pid: std::process::id(),
            port,
            token,
        };
        let ep_bytes = serde_json::to_vec(&ep).map_err(io::Error::other)?;
        profiles::write_atomic(&ipc_path(&data_dir), &ep_bytes)?;

        let mon_srv = Arc::clone(&server);
        let mon_handle = thread::Builder::new()
            .name("takt-ks-monitor".into())
            .spawn(move || mon_srv.monitor_loop())?;

        while !server.stopped.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let srv = Arc::clone(&server);
                    let _ = thread::Builder::new()
                        .name("takt-ks-ipc".into())
                        .spawn(move || srv.handle_client(stream));
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(50));
                }
                Err(_) => break,
            }
        }

        server.cleanup_on_exit(&data_dir);
        let _ = mon_handle.join();
        Ok(())
    }

    fn cleanup_on_exit(&self, data_dir: &Path) {
        let _ = self.procs.lock().map(|mut p| p.resume_processes(None));
        let _ = self.wfp.lock().map(|mut w| w.teardown());
        let _ = fs::remove_file(ipc_path(data_dir));
    }

    fn snapshot(&self) -> KillSwitchState {
        let inner = self.inner.lock().unwrap();
        inner.state.clone()
    }

    fn resolve_custom_endpoint(&self) -> BTreeSet<String> {
        let (host_opt, cached_ips) = {
            let inner = self.inner.lock().unwrap();
            (
                inner.config.custom_vpn_endpoint.clone(),
                inner.config.custom_vpn_ips.clone(),
            )
        };
        let Some(host) = host_opt.filter(|h| !h.is_empty()) else {
            return BTreeSet::new();
        };
        let (_, fresh) = domains::resolve_endpoint_ips(&host);
        if fresh.is_empty() {
            return cached_ips.into_iter().collect();
        }
        let sorted: Vec<String> = fresh.iter().cloned().collect();
        let mut inner = self.inner.lock().unwrap();
        if inner.config.custom_vpn_ips != sorted {
            inner.config.custom_vpn_ips = sorted;
            let dir = inner.data_dir.clone();
            let _ = inner.config.save_to(&dir);
        }
        fresh
    }

    fn apply_guard(&self) -> (bool, String) {
        let services: BTreeSet<String> = {
            let inner = self.inner.lock().unwrap();
            inner.config.services.iter().cloned().collect()
        };
        let host_ips = domains::resolve_host_ips(&services);
        let mut targets = domains::static_cidrs(&services);
        targets.extend(host_ips.iter().cloned());

        let mut endpoints = net::vpn_endpoint_host_routes();
        endpoints.extend(self.resolve_custom_endpoint());
        let endpoints: BTreeSet<String> = endpoints
            .into_iter()
            .filter(|ip| domains::is_numeric_ip(ip) && !host_ips.contains(ip))
            .collect();
        let tunnel_luids = net::tunnel_luids();

        {
            let mut inner = self.inner.lock().unwrap();
            inner.state.vpn_endpoint_ips = endpoints.iter().cloned().collect();
        }

        let apply_res = {
            let mut wfp_ctl = self.wfp.lock().unwrap();
            wfp_ctl
                .apply(&targets, &endpoints, &tunnel_luids)
                .map(|_| wfp_ctl.kernel_rule_count())
        };

        let rule_count = match apply_res {
            Ok(cnt) => cnt,
            Err(err) => {
                let msg = err.to_string();
                let mut inner = self.inner.lock().unwrap();
                inner.state.rule_count = 0;
                inner.state.last_error = Some(msg.clone());
                return (false, msg);
            }
        };

        let probe_ip = domains::probe_ipv4(&host_ips, &services);
        let (probe_ran, leaking) = if let Some(ip) = probe_ip {
            let report = net::leak_probe(ip);
            let ran = !report.blocked.is_empty() || !report.leaking.is_empty();
            (ran, report.leaking)
        } else {
            (false, Vec::new())
        };

        let ok = leaking.is_empty() && rule_count > 0;
        let msg = if ok {
            format!(
                "Защита включена: {} адресов и подсетей, {} фильтров WFP.",
                targets.len(),
                rule_count
            )
        } else if !leaking.is_empty() {
            format!(
                "Правила загружены, но прямой трафик к ИИ не блокируется ({}).",
                leaking.join(", ")
            )
        } else {
            "Правила не подтверждены в ядре WFP.".into()
        };

        let mut inner = self.inner.lock().unwrap();
        inner.state.rule_count = rule_count;
        inner.state.leak_probe_passed = probe_ran.then_some(leaking.is_empty());
        inner.state.last_error = (!ok).then(|| msg.clone());
        (ok, msg)
    }

    fn teardown_firewall(&self) {
        if let Ok(mut wfp_ctl) = self.wfp.lock() {
            wfp_ctl.clear_filters();
        }
        let mut inner = self.inner.lock().unwrap();
        inner.state.rule_count = 0;
        inner.state.leak_probe_passed = None;
    }

    fn refresh_idle_snapshot(&self) {
        let route = net::check_route(net::ROUTE_PROBE_ADDRESS);
        let services: BTreeSet<String> = {
            let inner = self.inner.lock().unwrap();
            inner.config.services.iter().cloned().collect()
        };
        let (procs_list, frozen) = {
            let proc_ctl = self.procs.lock().unwrap();
            (
                proc_ctl.scan_protected(Some(&services), None),
                proc_ctl.frozen_pids(),
            )
        };
        let mut inner = self.inner.lock().unwrap();
        inner.state.current_interface = route.interface_name;
        inner.state.is_vpn = route.is_vpn;
        inner.state.tunnel_mode = route.tunnel_mode;
        inner.state.protected_processes = procs_list;
        inner.state.frozen_pids = frozen;
    }

    fn end_pause(&self) {
        let active = {
            let mut inner = self.inner.lock().unwrap();
            inner.state.is_paused = false;
            inner.state.pause_remaining_seconds = 0;
            inner.pause_deadline = None;
            inner.state.is_guard_active
        };
        if active {
            let _ = self.apply_guard();
        }
    }

    fn monitor_loop(&self) {
        let mut tick = 0u64;
        while !self.stopped.load(Ordering::Relaxed) {
            let (working, idle_elapsed, busy) = {
                let inner = self.inner.lock().unwrap();
                (
                    inner.state.is_guard_active,
                    inner.last_activity.elapsed(),
                    self.active_clients.load(Ordering::Relaxed) > 0,
                )
            };
            if working {
                tick = tick.wrapping_add(1);
                self.monitor_tick(tick);
            } else if !busy && idle_elapsed > Duration::from_secs(IDLE_EXIT_SECS) {
                {
                    let mut inner = self.inner.lock().unwrap();
                    inner.stopping = true;
                }
                self.stopped.store(true, Ordering::Relaxed);
                break;
            }
            thread::sleep(Duration::from_millis(500));
        }
    }

    fn monitor_tick(&self, tick: u64) {
        let route = net::check_route(net::ROUTE_PROBE_ADDRESS);
        let services: BTreeSet<String> = {
            let inner = self.inner.lock().unwrap();
            inner.config.services.iter().cloned().collect()
        };

        if tick % 4 == 1 {
            let procs_list = {
                let proc_ctl = self.procs.lock().unwrap();
                proc_ctl.scan_protected(Some(&services), None)
            };
            let mut inner = self.inner.lock().unwrap();
            inner.state.protected_processes = procs_list;
        }

        enum TickAction {
            None,
            Freeze,
            Resume,
            Unpause,
        }

        let frozen_snapshot = self.procs.lock().unwrap().frozen_pids();
        let action = {
            let mut inner = self.inner.lock().unwrap();
            inner.state.current_interface = route.interface_name.clone();
            inner.state.is_vpn = route.is_vpn;
            inner.state.tunnel_mode = route.tunnel_mode;
            inner.state.frozen_pids = frozen_snapshot;

            let mut act = TickAction::None;
            if inner.state.is_paused
                && let Some(deadline) = inner.pause_deadline
            {
                let rem = deadline.saturating_duration_since(Instant::now());
                inner.state.pause_remaining_seconds = rem.as_secs_f64().ceil() as u32;
                if rem.is_zero() {
                    act = TickAction::Unpause;
                }
            }

            if route.interface_name != "unknown" {
                let live = inner.state.is_guard_active && !inner.state.is_paused;
                let breached = inner.state.is_breached;
                let now_secs = inner.started_at.elapsed().as_secs_f64();
                match inner
                    .tunnel_watch
                    .update(route.is_vpn, live, breached, now_secs)
                {
                    TunnelEvent::Dropped => {
                        inner.state.is_breached = true;
                        inner.state.prevented_leak_count += 1;
                        inner.state.last_breach_epoch = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .ok()
                            .map(|d| d.as_secs());
                        inner.config.prevented_leak_count = inner.state.prevented_leak_count;
                        let dir = inner.data_dir.clone();
                        let _ = inner.config.save_to(&dir);
                        if inner.config.auto_freeze {
                            act = TickAction::Freeze;
                        }
                    }
                    TunnelEvent::Restored => {
                        inner.state.is_breached = false;
                        act = TickAction::Resume;
                    }
                    TunnelEvent::None => {}
                }
            }
            act
        };

        match action {
            TickAction::Freeze => {
                let all = procs::snapshot_processes();
                let pids: Vec<u32> = procs::collect_protected_processes(
                    &all,
                    Some(&services),
                    None,
                    &BTreeSet::new(),
                    std::process::id(),
                )
                .into_iter()
                .map(|p| p.pid)
                .collect();
                {
                    let mut proc_ctl = self.procs.lock().unwrap();
                    let _ = proc_ctl.freeze_processes(&pids, &all);
                    let still_breached = {
                        let inner = self.inner.lock().unwrap();
                        inner.state.is_guard_active
                            && !inner.state.is_paused
                            && inner.state.is_breached
                            && inner.config.auto_freeze
                    };
                    if !still_breached {
                        let _ = proc_ctl.resume_processes(None);
                    }
                }
                let frozen_now = self.procs.lock().unwrap().frozen_pids();
                self.inner.lock().unwrap().state.frozen_pids = frozen_now;
            }
            TickAction::Resume => {
                let _ = self.procs.lock().unwrap().resume_processes(None);
                self.inner.lock().unwrap().state.frozen_pids.clear();
            }
            TickAction::Unpause => self.end_pause(),
            TickAction::None => {}
        }

        let live = {
            let inner = self.inner.lock().unwrap();
            inner.state.is_guard_active && !inner.state.is_paused
        };
        if !live {
            return;
        }

        // Если поднялся или сменился туннельный интерфейс — сразу обновляем LUID в WFP.
        let luids_now = net::tunnel_luids();
        let luids_changed = {
            let wfp_ctl = self.wfp.lock().unwrap();
            *wfp_ctl.applied_luids() != luids_now
        };
        if luids_changed {
            let _ = self.apply_guard();
            return;
        }

        // Раз в 10 секунд проверяем целостность фильтров в ядре.
        if tick.is_multiple_of(20) {
            let count = self.wfp.lock().unwrap().kernel_rule_count();
            if count == 0 {
                let _ = self.apply_guard();
            } else {
                self.inner.lock().unwrap().state.rule_count = count;
            }
        }

        // Раз в 60 секунд догружаем сменившиеся CDN IP-адреса.
        if tick.is_multiple_of(120) {
            let fresh = domains::resolve_host_ips(&services);
            let _ = self.wfp.lock().unwrap().add_target_ips(&fresh);
        }
    }

    fn handle_client(&self, mut stream: TcpStream) {
        self.active_clients.fetch_add(1, Ordering::Relaxed);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

        let mut line = String::new();
        let read_ok = BufReader::new(&stream).read_line(&mut line).is_ok();
        let resp = if !read_ok || line.trim().is_empty() {
            None
        } else if let Ok(req) = serde_json::from_str::<IpcRequest>(&line) {
            if req.token != self.token {
                Some(IpcResponse {
                    success: false,
                    message: "Отказано в доступе IPC.".into(),
                    state: None,
                })
            } else {
                let is_read_only = req.command.is_read_only();
                if !is_read_only {
                    self.inner.lock().unwrap().last_activity = Instant::now();
                } else if !self.inner.lock().unwrap().state.is_guard_active {
                    self.refresh_idle_snapshot();
                }
                let reply = self.process_command(req.command);
                if !is_read_only {
                    self.inner.lock().unwrap().last_activity = Instant::now();
                }
                Some(reply)
            }
        } else {
            Some(IpcResponse {
                success: false,
                message: "Некорректная команда IPC.".into(),
                state: None,
            })
        };

        if let Some(reply) = resp
            && let Ok(mut bytes) = serde_json::to_vec(&reply)
        {
            bytes.push(b'\n');
            let _ = stream.write_all(&bytes);
            let _ = stream.flush();
        }
        self.active_clients.fetch_sub(1, Ordering::Relaxed);
    }

    fn process_command(&self, cmd: Command) -> IpcResponse {
        match cmd {
            Command::Ping => IpcResponse {
                success: true,
                message: "pong".into(),
                state: Some(self.snapshot()),
            },
            Command::Status => IpcResponse {
                success: true,
                message: "OK".into(),
                state: Some(self.snapshot()),
            },
            Command::EnableGuard => {
                {
                    let mut inner = self.inner.lock().unwrap();
                    if !inner.state.is_guard_active {
                        inner.tunnel_watch.reset();
                    }
                    inner.state.is_guard_active = true;
                    inner.state.is_paused = false;
                    inner.state.pause_remaining_seconds = 0;
                    inner.pause_deadline = None;
                }
                let (ok, msg) = self.apply_guard();
                self.refresh_idle_snapshot();
                IpcResponse {
                    success: ok,
                    message: msg,
                    state: Some(self.snapshot()),
                }
            }
            Command::DisableGuard => {
                {
                    let mut inner = self.inner.lock().unwrap();
                    inner.state.is_guard_active = false;
                    inner.state.is_paused = false;
                    inner.state.is_breached = false;
                    inner.state.pause_remaining_seconds = 0;
                    inner.state.last_error = None;
                    inner.pause_deadline = None;
                }
                self.teardown_firewall();
                let _ = self.procs.lock().unwrap().resume_processes(None);
                self.inner.lock().unwrap().state.frozen_pids.clear();
                IpcResponse {
                    success: true,
                    message: "Защита выключена, правила WFP сняты.".into(),
                    state: Some(self.snapshot()),
                }
            }
            Command::Pause { seconds } => {
                if !self.inner.lock().unwrap().state.is_guard_active {
                    return IpcResponse {
                        success: false,
                        message: "Защита не включена, ставить на паузу нечего.".into(),
                        state: Some(self.snapshot()),
                    };
                }
                let duration = seconds.clamp(10, 24 * 3600);
                {
                    let mut inner = self.inner.lock().unwrap();
                    inner.state.is_paused = true;
                    inner.state.is_breached = false;
                    inner.state.pause_remaining_seconds = duration;
                    inner.pause_deadline =
                        Some(Instant::now() + Duration::from_secs(u64::from(duration)));
                }
                self.teardown_firewall();
                let _ = self.procs.lock().unwrap().resume_processes(None);
                self.inner.lock().unwrap().state.frozen_pids.clear();
                IpcResponse {
                    success: true,
                    message: format!("Пауза на {duration} с, фаервол снят."),
                    state: Some(self.snapshot()),
                }
            }
            Command::Unpause => {
                if !self.inner.lock().unwrap().state.is_paused {
                    return IpcResponse {
                        success: true,
                        message: "Пауза не активна.".into(),
                        state: Some(self.snapshot()),
                    };
                }
                {
                    let mut inner = self.inner.lock().unwrap();
                    inner.state.is_paused = false;
                    inner.state.pause_remaining_seconds = 0;
                    inner.pause_deadline = None;
                }
                let (ok, msg) = self.apply_guard();
                IpcResponse {
                    success: ok,
                    message: msg,
                    state: Some(self.snapshot()),
                }
            }
            Command::Freeze { caller_pid } => {
                let services: BTreeSet<String> = {
                    let inner = self.inner.lock().unwrap();
                    inner.config.services.iter().cloned().collect()
                };
                let all = procs::snapshot_processes();
                let pids: Vec<u32> = procs::collect_protected_processes(
                    &all,
                    Some(&services),
                    (caller_pid > 4).then_some(caller_pid),
                    &BTreeSet::new(),
                    std::process::id(),
                )
                .into_iter()
                .map(|p| p.pid)
                .collect();
                let (count, frozen_pids) = {
                    let mut proc_ctl = self.procs.lock().unwrap();
                    let frozen = proc_ctl.freeze_processes(&pids, &all);
                    (frozen.len(), proc_ctl.frozen_pids())
                };
                self.inner.lock().unwrap().state.frozen_pids = frozen_pids;
                IpcResponse {
                    success: true,
                    message: format!("Заморожено процессов: {count}."),
                    state: Some(self.snapshot()),
                }
            }
            Command::Resume => {
                let resumed = self.procs.lock().unwrap().resume_processes(None);
                {
                    let mut inner = self.inner.lock().unwrap();
                    inner.state.frozen_pids.clear();
                    inner.state.is_breached = false;
                }
                IpcResponse {
                    success: true,
                    message: format!("Разморожено процессов: {}.", resumed.len()),
                    state: Some(self.snapshot()),
                }
            }
            Command::Configure {
                services,
                auto_freeze,
                custom_vpn_endpoint,
            } => {
                let mut parsed_endpoint: Option<String> = None;
                if let Some(raw) = custom_vpn_endpoint {
                    let trimmed = raw.trim();
                    if trimmed.is_empty() {
                        parsed_endpoint = Some(String::new());
                    } else if let Some(host) = domains::parse_endpoint_host(trimmed) {
                        if domains::is_protected_ai_host(&host) {
                            return IpcResponse {
                                success: false,
                                message: format!(
                                    "{host} — адрес ИИ-сервиса, его нельзя добавить в белый список."
                                ),
                                state: Some(self.snapshot()),
                            };
                        }
                        parsed_endpoint = Some(host);
                    } else {
                        return IpcResponse {
                            success: false,
                            message: "Не удалось распознать адрес VPN-сервера в этой строке."
                                .into(),
                            state: Some(self.snapshot()),
                        };
                    }
                }

                let mut needs_reload = false;
                let (live_now, services_set) = {
                    let mut inner = self.inner.lock().unwrap();
                    if let Some(svc) = services {
                        let valid = domains::normalize_service_keys(&svc);
                        if valid != inner.config.services {
                            needs_reload = true;
                        }
                        inner.config.services = valid.clone();
                        inner.state.enabled_services = valid;
                    }
                    if let Some(af) = auto_freeze {
                        inner.config.auto_freeze = af;
                        inner.state.auto_freeze = af;
                    }
                    if let Some(ep) = &parsed_endpoint {
                        let value = (!ep.is_empty()).then(|| ep.clone());
                        if value != inner.config.custom_vpn_endpoint {
                            needs_reload = true;
                            inner.config.custom_vpn_ips.clear();
                        }
                        inner.config.custom_vpn_endpoint = value.clone();
                        inner.state.custom_vpn_endpoint = value;
                    }
                    let dir = inner.data_dir.clone();
                    let _ = inner.config.save_to(&dir);
                    (
                        inner.state.is_guard_active && !inner.state.is_paused,
                        inner
                            .config
                            .services
                            .iter()
                            .cloned()
                            .collect::<BTreeSet<String>>(),
                    )
                };

                if auto_freeze == Some(false) {
                    let _ = self.procs.lock().unwrap().resume_processes(None);
                    self.inner.lock().unwrap().state.frozen_pids.clear();
                }

                let procs_list = self
                    .procs
                    .lock()
                    .unwrap()
                    .scan_protected(Some(&services_set), None);
                self.inner.lock().unwrap().state.protected_processes = procs_list;

                let mut ok = true;
                let mut msg = "Настройки сохранены.".to_owned();
                if needs_reload && live_now {
                    let (applied, apply_msg) = self.apply_guard();
                    ok = applied;
                    msg = apply_msg;
                    if ok && let Some(host) = parsed_endpoint {
                        let ips = self.inner.lock().unwrap().state.vpn_endpoint_ips.clone();
                        if host.is_empty() {
                            msg = format!("Пользовательский VPN-сервер удалён. {msg}");
                        } else if ips.is_empty() {
                            msg = format!(
                                "Сервер {host} сохранён, но его адрес пока не резолвится. {msg}"
                            );
                        } else {
                            msg = format!("Сервер {host} в белом списке. {msg}");
                        }
                    }
                } else if let Some(host) = parsed_endpoint {
                    let ips: Vec<String> = self.resolve_custom_endpoint().into_iter().collect();
                    self.inner.lock().unwrap().state.vpn_endpoint_ips = ips.clone();
                    if host.is_empty() {
                        msg = "Пользовательский VPN-сервер удалён.".into();
                    } else if ips.is_empty() {
                        msg = format!("Сервер {host} сохранён, но его адрес пока не резолвится.");
                    } else {
                        msg = format!("Сервер {host} сохранён: {}.", ips.join(", "));
                    }
                }

                IpcResponse {
                    success: ok,
                    message: msg,
                    state: Some(self.snapshot()),
                }
            }
            Command::ResetStats => {
                {
                    let mut inner = self.inner.lock().unwrap();
                    inner.config.prevented_leak_count = 0;
                    inner.state.prevented_leak_count = 0;
                    inner.state.last_breach_epoch = None;
                    let dir = inner.data_dir.clone();
                    let _ = inner.config.save_to(&dir);
                }
                IpcResponse {
                    success: true,
                    message: "Счётчик обрывов VPN сброшен.".into(),
                    state: Some(self.snapshot()),
                }
            }
            Command::SelfTest => {
                let (passed, detail) = self.run_self_test();
                IpcResponse {
                    success: passed,
                    message: detail,
                    state: Some(self.snapshot()),
                }
            }
            Command::Shutdown => {
                self.teardown_firewall();
                let _ = self.procs.lock().unwrap().resume_processes(None);
                {
                    let mut inner = self.inner.lock().unwrap();
                    inner.state.is_guard_active = false;
                    inner.state.frozen_pids.clear();
                    inner.stopping = true;
                }
                self.stopped.store(true, Ordering::Relaxed);
                IpcResponse {
                    success: true,
                    message: "Служба защиты остановлена.".into(),
                    state: Some(self.snapshot()),
                }
            }
        }
    }

    fn run_self_test(&self) -> (bool, String) {
        let route = net::check_route(net::ROUTE_PROBE_ADDRESS);
        let current = self.snapshot();
        let mut lines = vec![format!(
            "[INFO] Маршрут к ИИ: {} (режим: {})",
            route.interface_name,
            route.tunnel_mode.label()
        )];

        if !current.is_guard_active {
            lines.push("[WARN] Защита выключена. Включите её для активации фаервола WFP.".into());
            return (false, lines.join("\n"));
        }
        if current.is_paused {
            lines.push(format!(
                "[WARN] Защита на паузе ещё {} с, фаервол снят.",
                current.pause_remaining_seconds
            ));
            return (false, lines.join("\n"));
        }

        let rule_count = self.wfp.lock().unwrap().kernel_rule_count();
        lines.push(format!(
            "[{}] Фильтров WFP в ядре: {rule_count}.",
            if rule_count > 0 { "OK" } else { "FAIL" }
        ));

        let mut passed = rule_count > 0;
        let svc_set: BTreeSet<String> = current.enabled_services.iter().cloned().collect();
        let resolved = domains::resolve_host_ips(&svc_set);
        if let Some(probe_ip) = domains::probe_ipv4(&resolved, &svc_set) {
            let probe = net::leak_probe(probe_ip);
            if !probe.leaking.is_empty() {
                lines.push(format!(
                    "[FAIL] Зонд из службы: прямое соединение с {probe_ip} через {} прошло.",
                    probe.leaking.join(", ")
                ));
                passed = false;
            } else if !probe.blocked.is_empty() {
                lines.push(format!(
                    "[OK] Зонд из службы: прямое соединение с {probe_ip} через {} отклонено.",
                    probe.blocked.join(", ")
                ));
            } else if !probe.untested.is_empty() {
                lines.push(format!(
                    "[FAIL] Зонд из службы: не удалось выполнить проверку через {}.",
                    probe.untested.join(", ")
                ));
                passed = false;
            } else {
                lines.push("[INFO] Зонд из службы: нет активных физических интерфейсов.".into());
            }
            let ran = !probe.leaking.is_empty() || !probe.blocked.is_empty();
            self.inner.lock().unwrap().state.leak_probe_passed =
                ran.then_some(probe.leaking.is_empty());
        } else {
            lines.push("[INFO] Зонд из службы: не удалось подобрать адрес для проверки.".into());
        }

        if route.tunnel_mode == net::TunnelMode::SystemProxy {
            lines.push(
                "[WARN] VPN работает как System Proxy без TUN: прямой трафик к ИИ блокируется, но авто-заморозка не сработает.".into(),
            );
        } else if !route.is_vpn {
            lines.push(
                "[INFO] Туннель не поднят: ИИ-сервисы сейчас заблокированы, это штатное поведение."
                    .into(),
            );
        }
        lines.push(format!(
            "[INFO] Защищаемых процессов: {}.",
            current.protected_processes.len()
        ));
        (passed, lines.join("\n"))
    }
}

pub(crate) fn daemon_mode() -> Option<i32> {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) != Some(DAEMON_FLAG) {
        return None;
    }
    let data_dir = args
        .windows(2)
        .find(|w| w[0] == DATA_DIR_FLAG)
        .map(|w| PathBuf::from(&w[1]))
        .or_else(|| profiles::data_dir().ok())?;
    Some(match DaemonServer::run(data_dir) {
        Ok(()) => 0,
        Err(_) => 1,
    })
}

/// Консольный режим `--killswitch <команда>`, повторяющий команды `rubilnik`.
pub(crate) fn cli_mode() -> Option<i32> {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) != Some(CLI_FLAG) {
        return None;
    }
    let Ok(data_dir) = profiles::data_dir() else {
        eprintln!("Не удалось определить папку данных Такта.");
        return Some(1);
    };
    let sub = args.get(2).map(|s| s.to_ascii_lowercase());
    let code = match sub.as_deref() {
        None | Some("help" | "-h" | "--help") => {
            println!("Использование: takt --killswitch <команда>");
            println!("  status              Статус защиты, маршрут и процессы");
            println!("  enable              Включить фаервол WFP");
            println!("  disable             Выключить защиту и снять правила");
            println!("  pause [сек]         Снять фаервол на время (по умолчанию 900 с)");
            println!("  unpause             Досрочно закончить паузу");
            println!(
                "  services [список]   Показать или задать список сервисов (Claude,Cursor,...)"
            );
            println!("  vpn [адрес|clear]   Показать, задать или убрать VPN-сервер");
            println!("  autofreeze [on|off] Авто-заморозка процессов при обрыве туннеля");
            println!("  freeze              Заморозить процессы выбранных ИИ");
            println!("  resume              Разморозить процессы");
            println!("  test                Самопроверка фаервола и зонд прямого соединения");
            println!("  processes           Список обнаруженных ИИ-процессов");
            println!("  reset-stats         Обнулить счётчик перехваченных обрывов VPN");
            0
        }
        Some("status") => {
            let cfg = KillSwitchConfig::load_from(&data_dir);
            if is_daemon_alive(&data_dir)
                && let Ok(resp) = send_command(&data_dir, Command::Status, Duration::from_secs(3))
                && let Some(st) = resp.state
            {
                let status = if !st.is_guard_active {
                    "ВЫКЛЮЧЕНА"
                } else if st.is_paused {
                    "ПАУЗА"
                } else if st.is_firewall_live() {
                    "АКТИВНА"
                } else {
                    "СБОЙ ФАЕРВОЛА"
                };
                println!("Статус защиты:       {status}");
                println!(
                    "Маршрут к ИИ:        {} ({})",
                    st.current_interface,
                    st.tunnel_mode.label()
                );
                println!("Фильтров WFP:        {}", st.rule_count);
                println!("Сервисы:             {}", st.enabled_services.join(", "));
                println!("Обрывов перехвачено: {}", st.prevented_leak_count);
                println!("Заморожено PID:      {}", st.frozen_pids.len());
                for p in &st.protected_processes {
                    println!("  - [PID {}] {} ({})", p.pid, p.name, p.category);
                }
                0
            } else {
                let st = local_idle_snapshot(&cfg);
                println!("Статус защиты:       ВЫКЛЮЧЕНА (служба не запущена)");
                println!(
                    "Маршрут к ИИ:        {} ({})",
                    st.current_interface,
                    st.tunnel_mode.label()
                );
                println!("Сервисы:             {}", st.enabled_services.join(", "));
                println!("Обнаружено процессов: {}", st.protected_processes.len());
                0
            }
        }
        Some("enable") => match ensure_daemon(null_mut(), &data_dir)
            .and_then(|()| send_command(&data_dir, Command::EnableGuard, Duration::from_secs(20)))
        {
            Ok(r) => {
                println!("{}", r.message);
                i32::from(!r.success)
            }
            Err(e) => {
                eprintln!("{e}");
                2
            }
        },
        Some("disable") => {
            if !is_daemon_alive(&data_dir) {
                println!("Защита уже выключена.");
                0
            } else {
                match send_command(&data_dir, Command::DisableGuard, Duration::from_secs(10)) {
                    Ok(r) => {
                        println!("{}", r.message);
                        i32::from(!r.success)
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        2
                    }
                }
            }
        }
        Some("pause") => {
            let secs = args
                .get(3)
                .map(|s| s.parse::<u32>())
                .transpose()
                .ok()
                .flatten()
                .unwrap_or(900);
            match send_command(
                &data_dir,
                Command::Pause { seconds: secs },
                Duration::from_secs(10),
            ) {
                Ok(r) => {
                    println!("{}", r.message);
                    i32::from(!r.success)
                }
                Err(e) => {
                    eprintln!("{e}");
                    2
                }
            }
        }
        Some("unpause") => match send_command(&data_dir, Command::Unpause, Duration::from_secs(20))
        {
            Ok(r) => {
                println!("{}", r.message);
                i32::from(!r.success)
            }
            Err(e) => {
                eprintln!("{e}");
                2
            }
        },
        Some("services") => {
            if args.len() > 3 {
                let raw = args[3..].join(",");
                let wanted: Vec<String> = raw
                    .split(',')
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect();
                let valid = domains::normalize_service_keys(&wanted);
                if valid.len() != wanted.len() {
                    eprintln!(
                        "Неизвестный сервис. Доступны: {}",
                        domains::all_service_keys().join(", ")
                    );
                    return Some(1);
                }
                if is_daemon_alive(&data_dir) {
                    match send_command(
                        &data_dir,
                        Command::Configure {
                            services: Some(valid),
                            auto_freeze: None,
                            custom_vpn_endpoint: None,
                        },
                        Duration::from_secs(20),
                    ) {
                        Ok(r) => {
                            println!("{}", r.message);
                            i32::from(!r.success)
                        }
                        Err(e) => {
                            eprintln!("{e}");
                            2
                        }
                    }
                } else {
                    let mut cfg = KillSwitchConfig::load_from(&data_dir);
                    cfg.services = valid;
                    let _ = cfg.save_to(&data_dir);
                    println!("Список сервисов сохранён.");
                    0
                }
            } else {
                let cfg = KillSwitchConfig::load_from(&data_dir);
                for svc in domains::SERVICES {
                    let mark = if cfg.services.iter().any(|k| k == svc.key) {
                        "+"
                    } else {
                        "-"
                    };
                    println!("  [{mark}] {:8} {}", svc.key, svc.title);
                }
                0
            }
        }
        Some("vpn") => {
            if args.len() > 3 {
                let raw = args[3..].join(" ");
                let ep = if matches!(
                    raw.trim().to_ascii_lowercase().as_str(),
                    "clear" | "off" | "none" | "-"
                ) {
                    String::new()
                } else {
                    raw
                };
                if is_daemon_alive(&data_dir) {
                    match send_command(
                        &data_dir,
                        Command::Configure {
                            services: None,
                            auto_freeze: None,
                            custom_vpn_endpoint: Some(ep),
                        },
                        Duration::from_secs(20),
                    ) {
                        Ok(r) => {
                            println!("{}", r.message);
                            i32::from(!r.success)
                        }
                        Err(e) => {
                            eprintln!("{e}");
                            2
                        }
                    }
                } else {
                    let mut cfg = KillSwitchConfig::load_from(&data_dir);
                    if ep.trim().is_empty() {
                        cfg.custom_vpn_endpoint = None;
                        cfg.custom_vpn_ips.clear();
                        let _ = cfg.save_to(&data_dir);
                        println!("Пользовательский VPN-сервер удалён.");
                        0
                    } else if let Some(host) = domains::parse_endpoint_host(&ep) {
                        if domains::is_protected_ai_host(&host) {
                            eprintln!(
                                "{host} — адрес ИИ-сервиса, его нельзя добавить в белый список."
                            );
                            1
                        } else {
                            let (_, ips) = domains::resolve_endpoint_ips(&host);
                            cfg.custom_vpn_endpoint = Some(host.clone());
                            cfg.custom_vpn_ips = ips.into_iter().collect();
                            let _ = cfg.save_to(&data_dir);
                            println!("Сервер {host} сохранён.");
                            0
                        }
                    } else {
                        eprintln!("Не удалось распознать адрес VPN-сервера.");
                        1
                    }
                }
            } else {
                let cfg = KillSwitchConfig::load_from(&data_dir);
                match cfg.custom_vpn_endpoint {
                    Some(host) => {
                        println!("VPN-сервер: {host} ({})", cfg.custom_vpn_ips.join(", "))
                    }
                    None => println!("Пользовательский VPN-сервер не задан."),
                }
                0
            }
        }
        Some("autofreeze") => {
            if let Some(arg) = args.get(3) {
                let on = match arg.to_ascii_lowercase().as_str() {
                    "on" => true,
                    "off" => false,
                    _ => {
                        eprintln!("Укажите on или off.");
                        return Some(1);
                    }
                };
                if is_daemon_alive(&data_dir) {
                    match send_command(
                        &data_dir,
                        Command::Configure {
                            services: None,
                            auto_freeze: Some(on),
                            custom_vpn_endpoint: None,
                        },
                        Duration::from_secs(10),
                    ) {
                        Ok(r) => {
                            println!("{}", r.message);
                            i32::from(!r.success)
                        }
                        Err(e) => {
                            eprintln!("{e}");
                            2
                        }
                    }
                } else {
                    let mut cfg = KillSwitchConfig::load_from(&data_dir);
                    cfg.auto_freeze = on;
                    let _ = cfg.save_to(&data_dir);
                    println!(
                        "Авто-заморозка: {}",
                        if on {
                            "включена"
                        } else {
                            "выключена"
                        }
                    );
                    0
                }
            } else {
                let cfg = KillSwitchConfig::load_from(&data_dir);
                println!(
                    "Авто-заморозка: {}",
                    if cfg.auto_freeze {
                        "включена"
                    } else {
                        "выключена"
                    }
                );
                0
            }
        }
        Some("freeze") => match send_command(
            &data_dir,
            Command::Freeze {
                caller_pid: std::process::id(),
            },
            Duration::from_secs(10),
        ) {
            Ok(r) => {
                println!("{}", r.message);
                i32::from(!r.success)
            }
            Err(e) => {
                eprintln!("{e}");
                2
            }
        },
        Some("resume") => {
            if is_daemon_alive(&data_dir)
                && let Ok(r) = send_command(&data_dir, Command::Resume, Duration::from_secs(10))
            {
                println!("{}", r.message);
                i32::from(!r.success)
            } else {
                let thawed =
                    procs::resume_all_frozen_local(&KillSwitchConfig::frozen_path_in(&data_dir));
                println!("Разморожено локально: {thawed} процессов.");
                0
            }
        }
        Some("test") => {
            let cfg = KillSwitchConfig::load_from(&data_dir);
            let report = run_full_self_test(&data_dir, &cfg);
            for (_, line) in &report.lines {
                println!("{line}");
            }
            println!("{}", report.verdict);
            i32::from(!report.passed)
        }
        Some("processes") => {
            let procs_list = procs::collect_protected_processes(
                &procs::snapshot_processes(),
                None,
                None,
                &BTreeSet::new(),
                std::process::id(),
            );
            println!("Найдено процессов ИИ: {}", procs_list.len());
            for p in procs_list {
                println!(
                    "  - PID {}, PPID {}: {} [{}]",
                    p.pid, p.ppid, p.name, p.category
                );
            }
            0
        }
        Some("reset-stats") => {
            if is_daemon_alive(&data_dir) {
                match send_command(&data_dir, Command::ResetStats, Duration::from_secs(5)) {
                    Ok(r) => {
                        println!("{}", r.message);
                        i32::from(!r.success)
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        2
                    }
                }
            } else {
                let mut cfg = KillSwitchConfig::load_from(&data_dir);
                cfg.prevented_leak_count = 0;
                let _ = cfg.save_to(&data_dir);
                println!("Счётчик обрывов VPN сброшен.");
                0
            }
        }
        Some(other) => {
            eprintln!("Неизвестная команда: {other}. Используйте: takt --killswitch help");
            1
        }
    };
    Some(code)
}
