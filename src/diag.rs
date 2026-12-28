use crate::{cred, http, network, profiles, system};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs;
use std::io::{self, Read};
use std::mem::size_of;
use std::net::{Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::ptr::null;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use url::Url;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_CANCELLED, HANDLE, HWND, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ICMP_ECHO_REPLY, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho,
};
use windows_sys::Win32::System::Com::{
    COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, GetExitCodeProcess, WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::{
    SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;
use windows_sys::core::w;

const SQM_CRED_SLOT: &str = "sqm-router-auth";
const HELPER: &str = "--takt-net";

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct PingStats {
    pub samples_ms: Vec<f64>,
    pub sent: usize,
    pub received: usize,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub jitter_ms: f64,
    pub loss_percent: f64,
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn summarize_rtts(samples: Vec<f64>, sent: usize) -> PingStats {
    let received = samples.len();
    let loss_percent = if sent == 0 {
        0.0
    } else {
        (sent.saturating_sub(received) as f64 * 100.0) / sent as f64
    };
    let jitter_ms = if samples.len() >= 2 {
        let sum: f64 = samples
            .windows(2)
            .map(|pair| (pair[1] - pair[0]).abs())
            .sum();
        sum / (samples.len() - 1) as f64
    } else {
        0.0
    };
    let mut sorted = samples.clone();
    sorted.sort_by(|a, b| a.total_cmp(b));
    PingStats {
        p50_ms: percentile(&sorted, 0.50),
        p95_ms: percentile(&sorted, 0.95),
        jitter_ms,
        loss_percent,
        samples_ms: samples,
        sent,
        received,
    }
}

fn icmp_echo(ip: Ipv4Addr, timeout_ms: u32) -> Option<f64> {
    let handle: HANDLE = unsafe { IcmpCreateFile() };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return None;
    }
    let payload = b"takt-rtt";
    let mut reply_buf = vec![0u8; size_of::<ICMP_ECHO_REPLY>() + payload.len() + 64];
    let addr_nbo = u32::from_ne_bytes(ip.octets());
    let count = unsafe {
        IcmpSendEcho(
            handle,
            addr_nbo,
            payload.as_ptr().cast(),
            payload.len() as u16,
            null(),
            reply_buf.as_mut_ptr().cast(),
            reply_buf.len() as u32,
            timeout_ms,
        )
    };
    unsafe { IcmpCloseHandle(handle) };
    if count == 0 {
        return None;
    }
    let reply = unsafe { &*(reply_buf.as_ptr().cast::<ICMP_ECHO_REPLY>()) };
    if reply.Status != 0 {
        return None;
    }
    Some(f64::from(reply.RoundTripTime))
}

fn tcp_rtt(addr: SocketAddr, timeout_ms: u32) -> Option<f64> {
    let started = Instant::now();
    TcpStream::connect_timeout(&addr, Duration::from_millis(u64::from(timeout_ms))).ok()?;
    Some(started.elapsed().as_secs_f64() * 1000.0)
}

pub(crate) fn ping_target(addr: SocketAddr, count: usize, timeout_ms: u32) -> PingStats {
    let mut samples = Vec::with_capacity(count);
    for idx in 0..count {
        let sample = match addr {
            SocketAddr::V4(v4) if !v4.ip().is_loopback() => {
                icmp_echo(*v4.ip(), timeout_ms).or_else(|| tcp_rtt(addr, timeout_ms))
            }
            _ => tcp_rtt(addr, timeout_ms),
        };
        if let Some(ms) = sample {
            samples.push(ms);
        }
        if idx + 1 < count {
            thread::sleep(Duration::from_millis(25));
        }
    }
    summarize_rtts(samples, count)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct BenchmarkReport {
    pub url: String,
    pub repeats: usize,
    pub total_bytes: u64,
    pub avg_transfer_ms: f64,
    pub goodput_mbps: f64,
    pub idle_p50_ms: f64,
    pub idle_p95_ms: f64,
    pub loaded_p50_ms: f64,
    pub loaded_p95_ms: f64,
    pub jitter_ms: f64,
    pub loss_percent: f64,
    pub cpu_percent: Option<u8>,
    pub bottleneck_hints: Vec<String>,
}

fn resolve_url_addr(url: &Url) -> io::Result<SocketAddr> {
    let host = url
        .host_str()
        .ok_or_else(|| io::Error::other("Укажите корректный хост для замера."))?;
    let port = url.port_or_known_default().unwrap_or(443);
    (host, port)
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| io::Error::other("Не удалось разрешить адрес тестового узла."))
}

fn build_hints(
    idle_p95: f64,
    loaded_p95: f64,
    loss: f64,
    goodput_mbps: f64,
    cpu: Option<u8>,
) -> Vec<String> {
    let mut hints = Vec::new();
    if loss > 1.0 {
        hints.push(format!(
            "Потери пакетов ({loss:.1}%) — проверьте кабель, Wi-Fi или VPN."
        ));
    }
    if loaded_p95 > idle_p95 + 25.0 && loaded_p95 > idle_p95 * 1.8 {
        hints.push(format!(
            "Рост задержки под нагрузкой ({idle_p95:.1} → {loaded_p95:.1} мс) — признак bufferbloat, полезен SQM."
        ));
    }
    if cpu.is_some_and(|c| c >= 85) {
        hints.push(
            "Высокая загрузка ЦП во время передачи — возможен предел по шифрованию/обработке."
                .into(),
        );
    }
    if goodput_mbps < 10.0 && loss == 0.0 {
        hints.push(
            "Низкая полезная скорость — проверьте тариф канала, VPN или размер тестового файла."
                .into(),
        );
    }
    if hints.is_empty() {
        hints.push("Узких мест по задержке и потерям на тестовом узле не выявлено.".into());
    }
    hints
}

/// Runs a repeatable 3..5x download + idle/loaded RTT + CPU benchmark on a user-selected URL.
pub(crate) fn run_benchmark(url: &Url, repeats: usize) -> io::Result<BenchmarkReport> {
    let repeats = repeats.clamp(3, 5);
    let addr = resolve_url_addr(url)?;
    let idle = ping_target(addr, 6, 800);

    let stop_probe = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop_probe);
    let probe_thread = thread::spawn(move || {
        let mut samples = Vec::new();
        let mut sent = 0usize;
        while !stop_bg.load(Ordering::Relaxed) {
            sent += 1;
            let sample = match addr {
                SocketAddr::V4(v4) if !v4.ip().is_loopback() => {
                    icmp_echo(*v4.ip(), 600).or_else(|| tcp_rtt(addr, 600))
                }
                _ => tcp_rtt(addr, 600),
            };
            if let Some(ms) = sample {
                samples.push(ms);
            }
            thread::sleep(Duration::from_millis(45));
        }
        summarize_rtts(samples, sent)
    });

    let client = http::Client::new(url)?;
    let cpu_before = system::CpuTimes::read().ok();
    let mut total_bytes = 0u64;
    let mut total_elapsed = Duration::ZERO;
    let mut buf = [0u8; 64 * 1024];

    for _ in 0..repeats {
        let started = Instant::now();
        let mut resp = client.get(url, "Accept-Encoding: identity\r\n")?;
        if !(200..300).contains(&resp.status) {
            stop_probe.store(true, Ordering::Relaxed);
            let _ = probe_thread.join();
            return Err(io::Error::other(format!(
                "Тестовый узел вернул HTTP {}.",
                resp.status
            )));
        }
        let mut run_bytes = 0u64;
        loop {
            let n = resp.read(&mut buf)?;
            if n == 0 {
                break;
            }
            run_bytes += n as u64;
        }
        total_elapsed += started.elapsed();
        total_bytes += run_bytes;
    }

    stop_probe.store(true, Ordering::Relaxed);
    let loaded = probe_thread.join().unwrap_or_default();
    let cpu_after = system::CpuTimes::read().ok();
    let cpu_percent = cpu_before
        .zip(cpu_after)
        .and_then(|(b, a)| a.activity_since(b));

    let secs = total_elapsed.as_secs_f64().max(0.001);
    let avg_transfer_ms = (secs * 1000.0) / repeats as f64;
    let goodput_mbps = (total_bytes as f64 * 8.0) / (secs * 1_000_000.0);
    let loaded_p50 = if loaded.received > 0 {
        loaded.p50_ms
    } else {
        idle.p50_ms
    };
    let loaded_p95 = if loaded.received > 0 {
        loaded.p95_ms
    } else {
        idle.p95_ms
    };
    let bottleneck_hints = build_hints(
        idle.p95_ms,
        loaded_p95,
        loaded.loss_percent.max(idle.loss_percent),
        goodput_mbps,
        cpu_percent,
    );

    Ok(BenchmarkReport {
        url: url.as_str().to_owned(),
        repeats,
        total_bytes,
        avg_transfer_ms,
        goodput_mbps,
        idle_p50_ms: idle.p50_ms,
        idle_p95_ms: idle.p95_ms,
        loaded_p50_ms: loaded_p50,
        loaded_p95_ms: loaded_p95,
        jitter_ms: loaded.jitter_ms.max(idle.jitter_ms),
        loss_percent: loaded.loss_percent.max(idle.loss_percent),
        cpu_percent,
        bottleneck_hints,
    })
}

#[derive(Clone, Debug)]
pub(crate) struct BenchmarkDelta {
    pub speed_diff_mbps: f64,
    pub loaded_p95_diff_ms: f64,
    pub jitter_diff_ms: f64,
    pub same_target: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct BenchmarkStore {
    pub before: Option<BenchmarkReport>,
    pub after: Option<BenchmarkReport>,
}

impl BenchmarkStore {
    fn path() -> io::Result<PathBuf> {
        Ok(profiles::data_dir()?.join("net-benchmarks.v1.json"))
    }

    pub fn load() -> Self {
        Self::path()
            .ok()
            .and_then(|p| fs::read(p).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) -> io::Result<()> {
        fs::create_dir_all(profiles::data_dir()?)?;
        profiles::write_atomic(
            &Self::path()?,
            &serde_json::to_vec_pretty(self).map_err(io::Error::other)?,
        )
    }

    pub fn compare(&self) -> Option<BenchmarkDelta> {
        let (b, a) = (self.before.as_ref()?, self.after.as_ref()?);
        Some(BenchmarkDelta {
            speed_diff_mbps: a.goodput_mbps - b.goodput_mbps,
            loaded_p95_diff_ms: a.loaded_p95_ms - b.loaded_p95_ms,
            jitter_diff_ms: a.jitter_ms - b.jitter_ms,
            same_target: b.url == a.url,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum SqmProfile {
    Cake,
    FqCodel,
}

impl SqmProfile {
    pub fn qdisc(self) -> &'static str {
        match self {
            Self::Cake => "cake",
            Self::FqCodel => "fq_codel",
        }
    }

    pub fn script(self) -> &'static str {
        match self {
            Self::Cake => "piece_of_cake.qos",
            Self::FqCodel => "simple.qos",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Cake => "CAKE (piece_of_cake.qos)",
            Self::FqCodel => "fq_codel (simple.qos)",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SqmSettings {
    pub section: String,
    pub enabled: bool,
    pub interface: String,
    pub download_kbit: u32,
    pub upload_kbit: u32,
    pub qdisc: String,
    pub script: String,
}

#[derive(Serialize, Deserialize)]
struct SqmRollback {
    router_url: String,
    previous: SqmSettings,
}

fn sqm_rollback_path() -> io::Result<PathBuf> {
    Ok(profiles::data_dir()?.join("sqm-rollback.v1.json"))
}

pub(crate) fn has_sqm_rollback() -> bool {
    sqm_rollback_path().is_ok_and(|p| p.is_file())
}

pub(crate) fn save_sqm_password(user: &str, pass: &str) -> io::Result<()> {
    if pass.is_empty() {
        return cred::delete(SQM_CRED_SLOT);
    }
    cred::save(SQM_CRED_SLOT, user, pass)
}

pub(crate) fn load_sqm_password() -> io::Result<Option<String>> {
    Ok(cred::load(SQM_CRED_SLOT)?.map(|(_, p)| p))
}

fn ubus_call(
    client: &http::Client,
    ubus_url: &Url,
    session: &str,
    object: &str,
    method: &str,
    params: Value,
) -> io::Result<Value> {
    let body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "call",
        "params": [session, object, method, params]
    }))
    .map_err(io::Error::other)?;
    let resp = client.request_router(
        "POST",
        ubus_url,
        "Content-Type: application/json\r\nAccept: application/json\r\n",
        &body,
    )?;
    if !(200..300).contains(&resp.status) {
        return Err(io::Error::other(format!(
            "Роутер OpenWrt вернул HTTP {}.",
            resp.status
        )));
    }
    let mut raw = Vec::new();
    resp.take(256 * 1024).read_to_end(&mut raw)?;
    let val: Value = serde_json::from_slice(&raw)
        .map_err(|_| io::Error::other("Некорректный JSON-ответ ubus от роутера."))?;
    let arr = val
        .get("result")
        .and_then(Value::as_array)
        .ok_or_else(|| io::Error::other("Ответ ubus не содержит result."))?;
    let code = arr.first().and_then(Value::as_i64).unwrap_or(-1);
    if code != 0 {
        return Err(io::Error::other(format!(
            "Команда ubus {object}.{method} завершилась с кодом {code}."
        )));
    }
    Ok(arr.get(1).cloned().unwrap_or(Value::Null))
}

fn ubus_login(
    router_url: &Url,
    username: &str,
    password: &str,
) -> io::Result<(http::Client, Url, String)> {
    let mut ubus_url = router_url.clone();
    ubus_url.set_path("/ubus");
    let client = http::Client::new(&ubus_url)?;
    let res = ubus_call(
        &client,
        &ubus_url,
        "00000000000000000000000000000000",
        "session",
        "login",
        json!({"username": username, "password": password}),
    )?;
    let sid = res
        .get("ubus_rpc_session")
        .and_then(Value::as_str)
        .ok_or_else(|| io::Error::other("Не удалось получить сессию ubus."))?;
    Ok((client, ubus_url, sid.to_owned()))
}

fn parse_sqm_uci(val: &Value) -> io::Result<SqmSettings> {
    let values = val
        .get("values")
        .and_then(Value::as_object)
        .ok_or_else(|| io::Error::other("Конфигурация SQM (uci) не найдена на роутере."))?;
    let (section, obj) = values
        .iter()
        .find(|(_, v)| v.get(".type").and_then(Value::as_str) == Some("queue"))
        .ok_or_else(|| io::Error::other("В конфиге sqm нет секции queue."))?;
    let str_field = |k: &str| {
        obj.get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let num_field = |k: &str| {
        obj.get(k)
            .and_then(|v| {
                v.as_str()
                    .and_then(|s| s.parse().ok())
                    .or_else(|| v.as_u64().map(|n| n as u32))
            })
            .unwrap_or(0)
    };
    Ok(SqmSettings {
        section: section.clone(),
        enabled: str_field("enabled") == "1",
        interface: str_field("interface"),
        download_kbit: num_field("download"),
        upload_kbit: num_field("upload"),
        qdisc: str_field("qdisc"),
        script: str_field("script"),
    })
}

pub(crate) fn read_sqm(
    router_url: &str,
    username: &str,
    password: &str,
) -> io::Result<SqmSettings> {
    let url = http::router_endpoint(router_url)?;
    let (client, ubus_url, sid) = ubus_login(&url, username, password)?;
    let res = ubus_call(
        &client,
        &ubus_url,
        &sid,
        "uci",
        "get",
        json!({"config": "sqm"}),
    )?;
    parse_sqm_uci(&res)
}

fn write_sqm_remote(
    client: &http::Client,
    ubus_url: &Url,
    sid: &str,
    target: &SqmSettings,
) -> io::Result<()> {
    ubus_call(
        client,
        ubus_url,
        sid,
        "uci",
        "set",
        json!({
            "config": "sqm",
            "section": target.section,
            "values": {
                "enabled": if target.enabled { "1" } else { "0" },
                "download": target.download_kbit.to_string(),
                "upload": target.upload_kbit.to_string(),
                "qdisc": target.qdisc,
                "script": target.script,
            }
        }),
    )?;
    ubus_call(
        client,
        ubus_url,
        sid,
        "uci",
        "commit",
        json!({"config": "sqm"}),
    )?;
    let _ = ubus_call(
        client,
        ubus_url,
        sid,
        "file",
        "exec",
        json!({"command": "/etc/init.d/sqm", "params": ["restart"]}),
    );
    Ok(())
}

pub(crate) fn apply_sqm_profile(
    router_url: &str,
    username: &str,
    password: &str,
    profile: SqmProfile,
) -> io::Result<SqmSettings> {
    let url = http::router_endpoint(router_url)?;
    let (client, ubus_url, sid) = ubus_login(&url, username, password)?;
    let before = parse_sqm_uci(&ubus_call(
        &client,
        &ubus_url,
        &sid,
        "uci",
        "get",
        json!({"config": "sqm"}),
    )?)?;
    let next = SqmSettings {
        enabled: true,
        qdisc: profile.qdisc().into(),
        script: profile.script().into(),
        ..before.clone()
    };
    let rb = SqmRollback {
        router_url: url.as_str().to_owned(),
        previous: before,
    };
    fs::create_dir_all(profiles::data_dir()?)?;
    profiles::write_atomic(
        &sqm_rollback_path()?,
        &serde_json::to_vec_pretty(&rb).map_err(io::Error::other)?,
    )?;
    write_sqm_remote(&client, &ubus_url, &sid, &next)?;
    let verified = parse_sqm_uci(&ubus_call(
        &client,
        &ubus_url,
        &sid,
        "uci",
        "get",
        json!({"config": "sqm"}),
    )?)?;
    if verified.qdisc != next.qdisc || verified.script != next.script {
        return Err(io::Error::other(
            "Роутер не подтвердил переключение профиля SQM.",
        ));
    }
    Ok(verified)
}

pub(crate) fn rollback_sqm(username: &str, password: &str) -> io::Result<SqmSettings> {
    let path = sqm_rollback_path()?;
    let rb: SqmRollback = serde_json::from_slice(&fs::read(&path)?).map_err(io::Error::other)?;
    let url = http::router_endpoint(&rb.router_url)?;
    let (client, ubus_url, sid) = ubus_login(&url, username, password)?;
    write_sqm_remote(&client, &ubus_url, &sid, &rb.previous)?;
    let verified = parse_sqm_uci(&ubus_call(
        &client,
        &ubus_url,
        &sid,
        "uci",
        "get",
        json!({"config": "sqm"}),
    )?)?;
    if verified.qdisc != rb.previous.qdisc {
        return Err(io::Error::other("Не удалось подтвердить откат SQM."));
    }
    fs::remove_file(path)?;
    Ok(verified)
}

#[derive(Serialize, Deserialize)]
struct TcpRollback {
    previous_ecn: String,
    applied_ecn: String,
}

fn tcp_rollback_path() -> io::Result<PathBuf> {
    Ok(profiles::data_dir()?.join("tcp-rollback.v1.json"))
}

pub(crate) fn has_tcp_rollback() -> bool {
    tcp_rollback_path().is_ok_and(|p| p.is_file())
}

pub(crate) fn helper_mode() -> Option<i32> {
    let mut args = std::env::args_os().skip(1);
    if args.next()?.as_os_str() != HELPER {
        return None;
    }
    let op = args.next()?.into_string().ok()?;
    let val = args.next()?.into_string().ok()?;
    if op != "ecn" || !matches!(val.as_str(), "enabled" | "disabled") {
        return Some(13);
    }
    let ok = Command::new("netsh")
        .args([
            "interface",
            "tcp",
            "set",
            "global",
            &format!("ecncapability={val}"),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .is_ok_and(|s| s.success());
    Some(if ok { 0 } else { 12 })
}

fn elevate_net_ecn(owner: HWND, value: &str) -> io::Result<()> {
    let executable = system::wide(std::env::current_exe()?);
    let params = system::wide(format!("{HELPER} ecn {value}"));
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        hwnd: owner,
        lpVerb: w!("runas"),
        lpFile: executable.as_ptr(),
        lpParameters: params.as_ptr(),
        nShow: SW_HIDE,
        ..Default::default()
    };
    let result = unsafe {
        let hr = CoInitializeEx(
            null(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
        );
        if hr < 0 {
            return Err(io::Error::other("Не удалось инициализировать COM."));
        }
        let res = if ShellExecuteExW(&mut info) == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        };
        CoUninitialize();
        res
    };
    if let Err(err) = result {
        if err.raw_os_error() == Some(ERROR_CANCELLED as i32) {
            return Err(io::Error::other("Запрос прав администратора отменён."));
        }
        return Err(err);
    }
    if info.hProcess.is_null() {
        return Err(io::Error::other("Не удалось запустить службу сети."));
    }
    let mut code = 13u32;
    let wait = unsafe {
        let wait = WaitForSingleObject(info.hProcess, 60_000);
        if wait == WAIT_OBJECT_0 {
            GetExitCodeProcess(info.hProcess, &mut code);
        }
        CloseHandle(info.hProcess);
        wait
    };
    if wait == WAIT_TIMEOUT {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Windows не подтвердила изменение ECN за минуту. Обновите состояние перед повтором.",
        ))
    } else if wait == WAIT_OBJECT_0 && code == 0 {
        Ok(())
    } else {
        Err(io::Error::other("Windows не изменила параметр TCP ECN."))
    }
}

fn ecn_transition(before: &str) -> io::Result<(&'static str, &'static str)> {
    if before.eq_ignore_ascii_case("enabled") {
        Ok(("enabled", "disabled"))
    } else if before.eq_ignore_ascii_case("disabled") {
        Ok(("disabled", "enabled"))
    } else {
        Err(io::Error::other(
            "Исходное состояние TCP ECN неизвестно. Параметр не изменён.",
        ))
    }
}

pub(crate) fn toggle_tcp_ecn(owner: HWND) -> io::Result<(network::TcpDiagnostics, String)> {
    let (prev, next) = ecn_transition(&network::read_tcp_diagnostics()?.ecn)?;
    fs::create_dir_all(profiles::data_dir()?)?;
    let path = tcp_rollback_path()?;
    let original = match fs::read(&path) {
        Ok(data) => Some(data),
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => return Err(err),
    };
    profiles::write_atomic(
        &path,
        &serde_json::to_vec(&TcpRollback {
            previous_ecn: prev.into(),
            applied_ecn: next.into(),
        })
        .map_err(io::Error::other)?,
    )?;
    if let Err(err) = elevate_net_ecn(owner, next) {
        if err.kind() != io::ErrorKind::TimedOut {
            let restored = match original {
                Some(data) => profiles::write_atomic(&path, &data),
                None => fs::remove_file(path),
            };
            if let Err(restore) = restored {
                return Err(io::Error::other(format!(
                    "{err} Не удалось вернуть журнал ECN. {restore}"
                )));
            }
        }
        return Err(err);
    }
    let after = network::read_tcp_diagnostics();
    if !after
        .as_ref()
        .is_ok_and(|d| d.ecn.eq_ignore_ascii_case(next))
    {
        let reason = after
            .err()
            .map_or_else(|| "ECN не подтверждён.".into(), |e| e.to_string());
        return match elevate_net_ecn(owner, prev) {
            Ok(()) => Err(io::Error::other(format!(
                "{reason} Отправлена команда отката ECN."
            ))),
            Err(e) => Err(io::Error::other(format!(
                "{reason} Откат ECN не выполнен. {e}"
            ))),
        };
    }
    Ok((after?, format!("TCP ECN: {prev} → {next}")))
}

pub(crate) fn rollback_tcp_ecn(owner: HWND) -> io::Result<(network::TcpDiagnostics, String)> {
    let path = tcp_rollback_path()?;
    let rb: TcpRollback = serde_json::from_slice(&fs::read(&path)?).map_err(io::Error::other)?;
    elevate_net_ecn(owner, &rb.previous_ecn)?;
    let after = network::read_tcp_diagnostics()?;
    if !after.ecn.eq_ignore_ascii_case(&rb.previous_ecn) {
        return Err(io::Error::other("Не удалось подтвердить откат TCP ECN."));
    }
    fs::remove_file(path)?;
    let message = format!("TCP ECN восстановлен: {}", after.ecn);
    Ok((after, message))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::Mutex;

    #[test]
    fn ecn_requires_an_unambiguous_previous_value() {
        assert_eq!(ecn_transition("ENABLED").unwrap(), ("enabled", "disabled"));
        assert_eq!(ecn_transition("disabled").unwrap(), ("disabled", "enabled"));
        assert!(ecn_transition("неизвестно").is_err());
        assert!(ecn_transition("").is_err());
    }

    #[test]
    fn benchmark_measures_goodput_rtt_cpu_and_before_after_delta() {
        let payload = vec![0x41u8; 128 * 1024];
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let server = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                if let Ok((mut sock, _)) = listener.accept() {
                    let _ = sock.set_nonblocking(false);
                    let mut reader = BufReader::new(&sock);
                    let mut line = String::new();
                    let _ = reader.read_line(&mut line);
                    if line.starts_with("GET ") {
                        loop {
                            line.clear();
                            if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                                break;
                            }
                        }
                        let _ = write!(
                            sock,
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            payload.len()
                        );
                        let _ = sock.write_all(&payload);
                    }
                } else {
                    thread::sleep(Duration::from_millis(5));
                }
            }
        });
        let url = Url::parse(&format!("http://{addr}/bench.bin")).unwrap();
        let before = run_benchmark(&url, 3).unwrap();
        let after = run_benchmark(&url, 3).unwrap();
        stop.store(true, Ordering::Relaxed);
        server.join().unwrap();

        assert_eq!(before.repeats, 3);
        assert_eq!(before.total_bytes, 3 * 128 * 1024);
        assert!(before.goodput_mbps > 0.0);
        assert!(!before.bottleneck_hints.is_empty());

        let store = BenchmarkStore {
            before: Some(before),
            after: Some(after),
        };
        let delta = store.compare().unwrap();
        assert!(delta.same_target);
    }

    #[test]
    fn sqm_client_reads_applies_cake_and_rolls_back_against_mock_ubus() {
        let state = Arc::new(Mutex::new(("fq_codel".to_owned(), "simple.qos".to_owned())));
        let state_srv = Arc::clone(&state);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        listener.set_nonblocking(true).unwrap();
        let server = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let (mut sock, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(_) => break,
                };
                sock.set_nonblocking(false).unwrap();
                let mut reader = BufReader::new(&sock);
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; content_len];
                reader.read_exact(&mut body).unwrap();
                let req: Value = serde_json::from_slice(&body).unwrap();
                let params = req["params"].as_array().unwrap();
                let obj = params[1].as_str().unwrap();
                let method = params[2].as_str().unwrap();
                let resp = match (obj, method) {
                    ("session", "login") => {
                        json!({"jsonrpc":"2.0","id":1,"result":[0,{"ubus_rpc_session":"sid123"}]})
                    }
                    ("uci", "get") => {
                        let (q, s) = state_srv.lock().unwrap().clone();
                        json!({"jsonrpc":"2.0","id":1,"result":[0,{"values":{"eth1":{".type":"queue","enabled":"1","interface":"eth0","download":"100000","upload":"20000","qdisc":q,"script":s}}}]})
                    }
                    ("uci", "set") => {
                        let vals = &params[3]["values"];
                        let mut guard = state_srv.lock().unwrap();
                        guard.0 = vals["qdisc"].as_str().unwrap().into();
                        guard.1 = vals["script"].as_str().unwrap().into();
                        json!({"jsonrpc":"2.0","id":1,"result":[0]})
                    }
                    _ => json!({"jsonrpc":"2.0","id":1,"result":[0]}),
                };
                let resp_bytes = serde_json::to_vec(&resp).unwrap();
                write!(
                    sock,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_bytes.len()
                )
                .unwrap();
                sock.write_all(&resp_bytes).unwrap();
            }
        });

        let router_url = format!("http://{addr}");
        let initial = read_sqm(&router_url, "root", "pw").unwrap();
        assert_eq!(initial.qdisc, "fq_codel");
        let applied = apply_sqm_profile(&router_url, "root", "pw", SqmProfile::Cake).unwrap();
        assert_eq!(applied.qdisc, "cake");
        assert_eq!(applied.script, "piece_of_cake.qos");
        let rolled = rollback_sqm("root", "pw").unwrap();
        assert_eq!(rolled.qdisc, "fq_codel");
        stop.store(true, Ordering::Relaxed);
        server.join().unwrap();
    }
}
