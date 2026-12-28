//! Диагностика локальных TCP-портов, зарезервированных диапазонов Windows (Hyper-V/WSL2),
//! фактического маршрута сокетов ИИ-процессов и устаревших переменных прокси в реестре и PEB.

use crate::killswitch;
use crate::system::wide;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::c_void;
use std::io::Read;
use std::mem::{size_of, zeroed};
use std::net::{Ipv4Addr, TcpListener};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::ptr::{addr_of, null_mut};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, HANDLE,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetExtendedTcpTable, GetUnicastIpAddressTable, MIB_TCP_STATE_ESTAB,
    MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UNICASTIPADDRESS_ROW,
    MIB_UNICASTIPADDRESS_TABLE, TCP_TABLE_OWNER_PID_CONNECTIONS, TCP_TABLE_OWNER_PID_LISTENER,
};
use windows_sys::Win32::Networking::WinSock::AF_INET;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, REG_EXPAND_SZ, REG_SZ,
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
};
use windows_sys::core::w;

const CLASH_PORT: u16 = 7890;
const MAX_STALE_FINDINGS: usize = 32;
const PROXY_ENV_KEYS: &[&str] = &["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"];
const TARGET_PROCESS_EXES: &[&str] = &[
    "claude.exe",
    "cursor.exe",
    "chatgpt.exe",
    "codex.exe",
    "antigravity.exe",
    "code.exe",
    "code - insiders.exe",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TcpListenerEntry {
    pub local_ip: Ipv4Addr,
    pub port: u16,
    pub pid: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PortOwner {
    pub pid: u32,
    pub name: String,
    pub path: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PortDiag {
    Available,
    ForbiddenClash,
    Occupied { pid: u32, name: String },
    ReservedByWindows { start: u16, end: u16 },
    BindDenied(String),
}

impl PortDiag {
    pub fn summary(&self, port: u16) -> String {
        match self {
            Self::Available => format!("Порт {port} свободен."),
            Self::ForbiddenClash => {
                "Порт 7890 зарезервирован под проверку Clash — выберите другой порт (например, 10809).".into()
            }
            Self::Occupied { pid, name } => {
                format!("Порт {port} занят процессом {name} (PID {pid}).")
            }
            Self::ReservedByWindows { start, end } => format!(
                "Порт {port} попадает в зарезервированный Windows диапазон {start}–{end} (Hyper-V / WSL)."
            ),
            Self::BindDenied(err) => {
                format!("Не удалось открыть локальный порт {port}: {err}")
            }
        }
    }
}

fn tcp_table_raw(table_class: i32) -> Vec<u8> {
    let mut size: u32 = 0;
    let mut buf = Vec::<u8>::new();
    for _ in 0..4 {
        let ptr = if buf.is_empty() {
            null_mut()
        } else {
            buf.as_mut_ptr().cast::<c_void>()
        };
        // SAFETY: `size` соответствует ёмкости `buf` (или 0 для запроса нужного размера при null).
        let rc =
            unsafe { GetExtendedTcpTable(ptr, &mut size, 0, u32::from(AF_INET), table_class, 0) };
        if rc == ERROR_SUCCESS {
            return buf;
        }
        if rc != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            return Vec::new();
        }
        let needed = (size as usize).saturating_add(size_of::<MIB_TCPROW_OWNER_PID>() * 4);
        buf.resize(needed, 0);
        size = needed as u32;
    }
    Vec::new()
}

fn parse_tcp_rows(buf: &[u8]) -> Vec<MIB_TCPROW_OWNER_PID> {
    if buf.len() < size_of::<u32>() {
        return Vec::new();
    }
    let table_ptr = buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>();
    // SAFETY: `buf` получен от `GetExtendedTcpTable` и содержит минимум заголовок `dwNumEntries`.
    let count = unsafe { addr_of!((*table_ptr).dwNumEntries).read_unaligned() as usize };
    // SAFETY: Смещение массива `table` внутри `MIB_TCPTABLE_OWNER_PID`.
    let rows_ptr = unsafe { addr_of!((*table_ptr).table).cast::<MIB_TCPROW_OWNER_PID>() };
    let header_bytes = rows_ptr as usize - buf.as_ptr() as usize;
    let max_rows = buf.len().saturating_sub(header_bytes) / size_of::<MIB_TCPROW_OWNER_PID>();
    let n = count.min(max_rows);
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        // SAFETY: `i < max_rows`, поэтому `rows_ptr.add(i)` строго внутри `buf`; используем unaligned read.
        out.push(unsafe { rows_ptr.add(i).read_unaligned() });
    }
    out
}

pub(crate) fn tcp_listeners() -> Vec<TcpListenerEntry> {
    let buf = tcp_table_raw(TCP_TABLE_OWNER_PID_LISTENER);
    parse_tcp_rows(&buf)
        .into_iter()
        .map(|row| TcpListenerEntry {
            local_ip: Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()),
            port: u16::from_be((row.dwLocalPort & 0xFFFF) as u16),
            pid: row.dwOwningPid,
        })
        .collect()
}

pub(crate) fn find_port_owner_in(
    port: u16,
    listeners: &[TcpListenerEntry],
    procs: &HashMap<u32, killswitch::procs::RawProc>,
) -> Option<PortOwner> {
    let entry = listeners
        .iter()
        .find(|e| {
            e.port == port && (e.local_ip == Ipv4Addr::LOCALHOST || e.local_ip.is_unspecified())
        })
        .or_else(|| listeners.iter().find(|e| e.port == port))?;
    let (name, path) = procs.get(&entry.pid).map_or_else(
        || (format!("PID {}", entry.pid), String::new()),
        |p| {
            let base = killswitch::procs::exe_basename(&p.path);
            let display = if base.is_empty() {
                format!("PID {}", entry.pid)
            } else {
                base.to_owned()
            };
            (display, p.path.clone())
        },
    );
    Some(PortOwner {
        pid: entry.pid,
        name,
        path,
    })
}

pub(crate) fn find_port_owner(port: u16) -> Option<PortOwner> {
    let listeners = tcp_listeners();
    if !listeners.iter().any(|e| e.port == port) {
        return None;
    }
    let procs = killswitch::procs::snapshot_processes();
    find_port_owner_in(port, &listeners, &procs)
}

/// Разбирает вывод `netsh interface ipv4 show excludedportrange protocol=tcp` независимо от локали Windows.
pub(crate) fn parse_excluded_port_ranges(output: &str) -> Vec<(u16, u16)> {
    let mut ranges = Vec::new();
    for line in output.lines() {
        let mut tokens = line.split_ascii_whitespace();
        let (Some(a), Some(b)) = (tokens.next(), tokens.next()) else {
            continue;
        };
        if let (Ok(start), Ok(end)) = (a.parse::<u16>(), b.parse::<u16>())
            && start <= end
        {
            ranges.push((start, end));
        }
    }
    ranges
}

pub(crate) fn excluded_tcp_port_ranges() -> Vec<(u16, u16)> {
    let mut cmd = Command::new("netsh");
    cmd.args([
        "interface",
        "ipv4",
        "show",
        "excludedportrange",
        "protocol=tcp",
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null())
    .creation_flags(CREATE_NO_WINDOW);
    let Ok(mut child) = cmd.spawn() else {
        return Vec::new();
    };
    let deadline = Instant::now() + Duration::from_secs(4);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(25));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    if status.is_none_or(|s| !s.success()) {
        return Vec::new();
    }
    let mut buf = String::new();
    if let Some(stdout) = child.stdout.take() {
        let _ = stdout.take(64 * 1024).read_to_string(&mut buf);
    }
    parse_excluded_port_ranges(&buf)
}

fn find_reserved_range(port: u16, ranges: &[(u16, u16)]) -> Option<(u16, u16)> {
    ranges
        .iter()
        .copied()
        .find(|&(s, e)| port >= s && port <= e)
}

pub(crate) fn diagnose_local_tcp_port(port: u16) -> PortDiag {
    if port == CLASH_PORT {
        return PortDiag::ForbiddenClash;
    }
    if let Some(owner) = find_port_owner(port) {
        return PortDiag::Occupied {
            pid: owner.pid,
            name: owner.name,
        };
    }
    let ranges = excluded_tcp_port_ranges();
    if let Some((start, end)) = find_reserved_range(port, &ranges) {
        return PortDiag::ReservedByWindows { start, end };
    }
    match TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
        Ok(_listener) => PortDiag::Available,
        Err(e) => PortDiag::BindDenied(e.to_string()),
    }
}

pub(crate) fn pick_free_local_port(preferred: u16) -> Option<u16> {
    let listeners = tcp_listeners();
    let occupied: HashSet<u16> = listeners
        .iter()
        .filter(|e| e.local_ip == Ipv4Addr::LOCALHOST || e.local_ip.is_unspecified())
        .map(|e| e.port)
        .collect();
    let ranges = excluded_tcp_port_ranges();

    let candidates = std::iter::once(preferred)
        .chain(10809..=10899)
        .chain(18080..=18180);
    for port in candidates {
        if port < 1024 || port == CLASH_PORT || occupied.contains(&port) {
            continue;
        }
        if find_reserved_range(port, &ranges).is_some() {
            continue;
        }
        if TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok() {
            return Some(port);
        }
    }
    None
}

// ---- Живой маршрут сокетов ИИ-процессов (без PowerShell) --------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EgressKind {
    Tunnel,
    Physical,
    Mixed,
    LocalProxy,
    Idle,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProcessEgressSummary {
    pub category: String,
    pub kind: EgressKind,
    pub tunnel_sockets: usize,
    pub physical_sockets: usize,
    pub local_proxy_sockets: usize,
    pub physical_adapters: Vec<String>,
    pub tunnel_adapters: Vec<String>,
    pub all_pids: Vec<u32>,
    pub bypassing_pids: Vec<u32>,
    pub gui_root_exes: Vec<String>,
    pub cli_only: bool,
}

struct UnicastTable(*mut MIB_UNICASTIPADDRESS_TABLE);
impl Drop for UnicastTable {
    fn drop(&mut self) {
        // SAFETY: Указатель получен от `GetUnicastIpAddressTable`.
        unsafe { FreeMibTable(self.0.cast()) };
    }
}

fn local_ipv4_adapter_map() -> HashMap<Ipv4Addr, (String, bool)> {
    let luids = killswitch::net::interface_luid_tunnel_map();
    let mut raw: *mut MIB_UNICASTIPADDRESS_TABLE = null_mut();
    // SAFETY: Запрашиваем таблицу unicast IPv4; память освобождается в `Drop for UnicastTable`.
    if unsafe { GetUnicastIpAddressTable(AF_INET, &mut raw) } != ERROR_SUCCESS || raw.is_null() {
        return HashMap::new();
    }
    let table = UnicastTable(raw);
    let mut map = HashMap::new();
    // SAFETY: `table.0` проверен на non-null и содержит `NumEntries` записей `MIB_UNICASTIPADDRESS_ROW`.
    let rows = unsafe {
        std::slice::from_raw_parts(
            addr_of!((*table.0).Table).cast::<MIB_UNICASTIPADDRESS_ROW>(),
            (*table.0).NumEntries as usize,
        )
    };
    for row in rows {
        // SAFETY: Запрошена таблица `AF_INET`, поэтому поле `Ipv4` активно.
        let addr_raw = unsafe { row.Address.Ipv4.sin_addr.S_un.S_addr };
        // SAFETY: `InterfaceLuid.Value` является представлением того же 64-битного LUID.
        let luid = unsafe { row.InterfaceLuid.Value };
        let ip = Ipv4Addr::from(addr_raw.to_ne_bytes());
        if let Some(info) = luids.get(&luid) {
            map.insert(ip, info.clone());
        }
    }
    map
}

fn is_non_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || a == 10
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 169 && b == 254)
}

#[derive(Default)]
struct EgressAcc {
    tunnel: usize,
    physical: usize,
    local_proxy: usize,
    physical_adapters: BTreeSet<String>,
    tunnel_adapters: BTreeSet<String>,
    all_pids: BTreeSet<u32>,
    bypassing_pids: BTreeSet<u32>,
}

pub(crate) fn inspect_ai_process_egress(local_proxy_port: u16) -> Vec<ProcessEgressSummary> {
    let all_procs = killswitch::procs::snapshot_processes();
    let protected = killswitch::procs::collect_protected_processes(
        &all_procs,
        None,
        None,
        &BTreeSet::new(),
        std::process::id(),
    );
    if protected.is_empty() {
        return Vec::new();
    }
    let mut pid_cat = HashMap::<u32, String>::new();
    let mut acc = BTreeMap::<String, EgressAcc>::new();
    for p in protected {
        pid_cat.insert(p.pid, p.category.clone());
        acc.entry(p.category).or_default().all_pids.insert(p.pid);
    }

    let adapter_map = local_ipv4_adapter_map();
    let buf = tcp_table_raw(TCP_TABLE_OWNER_PID_CONNECTIONS);
    for row in parse_tcp_rows(&buf) {
        if row.dwState != MIB_TCP_STATE_ESTAB as u32 {
            continue;
        }
        let Some(cat) = pid_cat.get(&row.dwOwningPid) else {
            continue;
        };
        let remote_ip = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
        let remote_port = u16::from_be((row.dwRemotePort & 0xFFFF) as u16);
        let local_ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
        let entry = acc.entry(cat.clone()).or_default();
        if remote_ip.is_loopback() {
            if remote_port == local_proxy_port {
                entry.local_proxy += 1;
            }
            continue;
        }
        if is_non_public_ipv4(remote_ip) {
            continue;
        }
        if let Some((adapter, is_tunnel)) = adapter_map.get(&local_ip) {
            if *is_tunnel {
                entry.tunnel += 1;
                entry.tunnel_adapters.insert(adapter.clone());
            } else {
                entry.physical += 1;
                entry.physical_adapters.insert(adapter.clone());
                entry.bypassing_pids.insert(row.dwOwningPid);
            }
        }
    }

    acc.into_iter()
        .map(|(category, a)| {
            let kind = if a.physical > 0 && a.tunnel > 0 {
                EgressKind::Mixed
            } else if a.physical > 0 {
                EgressKind::Physical
            } else if a.tunnel > 0 {
                EgressKind::Tunnel
            } else if a.local_proxy > 0 {
                EgressKind::LocalProxy
            } else {
                EgressKind::Idle
            };
            let mut root_exes = BTreeSet::<String>::new();
            for &pid in &a.all_pids {
                let Some(info) = all_procs.get(&pid) else {
                    continue;
                };
                if a.all_pids.contains(&info.ppid) {
                    continue;
                }
                if killswitch::procs::is_interactive_cli_process(pid, &all_procs) {
                    continue;
                }
                if !Path::new(&info.path).is_absolute() {
                    continue;
                }
                root_exes.insert(info.path.clone());
            }
            let gui_root_exes: Vec<String> = root_exes.into_iter().collect();
            let cli_only = gui_root_exes.is_empty() && !a.all_pids.is_empty();
            ProcessEgressSummary {
                category,
                kind,
                tunnel_sockets: a.tunnel,
                physical_sockets: a.physical,
                local_proxy_sockets: a.local_proxy,
                physical_adapters: a.physical_adapters.into_iter().collect(),
                tunnel_adapters: a.tunnel_adapters.into_iter().collect(),
                all_pids: a.all_pids.into_iter().collect(),
                bypassing_pids: a.bypassing_pids.into_iter().collect(),
                gui_root_exes,
                cli_only,
            }
        })
        .collect()
}

// ---- Детектор устаревших переменных прокси (реестр и процессы) --------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StaleProxyReason {
    DeadLocalPort(u16),
    ClashPort7890,
}

impl StaleProxyReason {
    pub fn label(self) -> String {
        match self {
            Self::DeadLocalPort(p) => format!("порт {p} не слушает"),
            Self::ClashPort7890 => "порт 7890 (метка Clash)".into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StaleProxyFinding {
    pub source: String,
    pub var_name: String,
    pub sanitized_value: String,
    pub reason: StaleProxyReason,
    pub pid: Option<u32>,
    pub exe_path: Option<String>,
}

/// Удаляет логин/пароль из URL прокси, чтобы секреты не попадали в логи, отчёты и UI.
pub(crate) fn sanitize_proxy_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let with_scheme = if trimmed.contains("://") {
        trimmed.to_owned()
    } else {
        format!("http://{trimmed}")
    };
    let Ok(parsed) = url::Url::parse(&with_scheme) else {
        return "<proxy>".into();
    };
    let Some(host) = parsed.host_str() else {
        return "<proxy>".into();
    };
    let scheme = if trimmed.contains("://") {
        format!("{}://", parsed.scheme())
    } else {
        String::new()
    };
    match parsed.port() {
        Some(port) => format!("{scheme}{host}:{port}"),
        None => format!("{scheme}{host}"),
    }
}

fn loopback_port(raw: &str) -> Option<u16> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let with_scheme = if trimmed.contains("://") {
        trimmed.to_owned()
    } else {
        format!("http://{trimmed}")
    };
    let parsed = url::Url::parse(&with_scheme).ok()?;
    let host = parsed.host_str()?.to_ascii_lowercase();
    let is_loop = matches!(host.as_str(), "127.0.0.1" | "localhost" | "[::1]" | "::1");
    if !is_loop {
        return None;
    }
    parsed.port()
}

/// Извлекает только переменные прокси (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`) из UTF-16 блока окружения.
pub(crate) fn parse_proxy_vars_from_utf16_env(units: &[u16]) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut pos = 0usize;
    while pos < units.len() {
        let rest = &units[pos..];
        let Some(rel_end) = rest.iter().position(|&c| c == 0) else {
            break;
        };
        if rel_end == 0 {
            break;
        }
        let entry = &rest[..rel_end];
        pos += rel_end + 1;
        if let Some(eq_idx) = entry.iter().position(|&c| c == u16::from(b'=')) {
            if eq_idx == 0 {
                continue;
            }
            let key = String::from_utf16_lossy(&entry[..eq_idx]);
            if PROXY_ENV_KEYS.iter().any(|k| k.eq_ignore_ascii_case(&key)) {
                let val = String::from_utf16_lossy(&entry[eq_idx + 1..]);
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    found.push((key.to_ascii_uppercase(), trimmed.to_owned()));
                }
            }
        }
    }
    found
}

fn read_reg_string(hive: HKEY, subkey: &str, name: &str) -> Option<String> {
    let mut handle = null_mut();
    // SAFETY: NUL-terminated UTF-16 `subkey`, дескриптор закрывается перед возвратом.
    if unsafe { RegOpenKeyExW(hive, wide(subkey).as_ptr(), 0, KEY_QUERY_VALUE, &mut handle) }
        != ERROR_SUCCESS
    {
        return None;
    }
    let mut kind = 0u32;
    let mut bytes = 0u32;
    let wname = wide(name);
    let rc = unsafe {
        RegQueryValueExW(
            handle,
            wname.as_ptr(),
            null_mut(),
            &mut kind,
            null_mut(),
            &mut bytes,
        )
    };
    if rc != ERROR_SUCCESS
        || !matches!(kind, REG_SZ | REG_EXPAND_SZ)
        || !(2..=4096).contains(&bytes)
    {
        unsafe { RegCloseKey(handle) };
        return None;
    }
    let mut buf = vec![0u16; (bytes as usize).div_ceil(2)];
    let rc = unsafe {
        let r = RegQueryValueExW(
            handle,
            wname.as_ptr(),
            null_mut(),
            &mut kind,
            buf.as_mut_ptr().cast(),
            &mut bytes,
        );
        RegCloseKey(handle);
        r
    };
    if rc != ERROR_SUCCESS {
        return None;
    }
    let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..end]))
}

type NtQueryInfoFn = unsafe extern "system" fn(HANDLE, u32, *mut c_void, u32, *mut u32) -> i32;
type ReadProcMemFn =
    unsafe extern "system" fn(HANDLE, *const c_void, *mut c_void, usize, *mut usize) -> i32;

struct ProcApi {
    nt_query: NtQueryInfoFn,
    read_mem: ReadProcMemFn,
}

fn proc_api() -> Option<&'static ProcApi> {
    static API: OnceLock<Option<ProcApi>> = OnceLock::new();
    API.get_or_init(|| {
        // SAFETY: Системные модули `ntdll.dll` и `kernel32.dll` всегда загружены в процесс Win32.
        let ntdll = unsafe { GetModuleHandleW(w!("ntdll.dll")) };
        let k32 = unsafe { GetModuleHandleW(w!("kernel32.dll")) };
        if ntdll.is_null() || k32.is_null() {
            return None;
        }
        let nt_ptr =
            unsafe { GetProcAddress(ntdll, c"NtQueryInformationProcess".as_ptr().cast()) }?;
        let rm_ptr = unsafe { GetProcAddress(k32, c"ReadProcessMemory".as_ptr().cast()) }?;
        // SAFETY: Сигнатуры `NtQueryInformationProcess` и `ReadProcessMemory` фиксированы ABI Windows.
        Some(unsafe {
            ProcApi {
                nt_query: std::mem::transmute::<unsafe extern "system" fn() -> isize, NtQueryInfoFn>(
                    nt_ptr,
                ),
                read_mem: std::mem::transmute::<unsafe extern "system" fn() -> isize, ReadProcMemFn>(
                    rm_ptr,
                ),
            }
        })
    })
    .as_ref()
}

#[cfg(target_arch = "x86_64")]
#[repr(C)]
struct ProcessBasicInfo {
    reserved1: *mut c_void,
    peb_base: *mut c_void,
    reserved2: [*mut c_void; 2],
    unique_pid: usize,
    reserved3: *mut c_void,
}

#[cfg(target_arch = "x86_64")]
fn read_process_proxy_vars(pid: u32) -> Vec<(String, String)> {
    const PROCESS_BASIC_INFORMATION: u32 = 0;
    const PROCESS_WOW64_INFORMATION: u32 = 26;
    const PEB_PROCESS_PARAMS_OFFSET: usize = 0x20;
    const PARAMS_ENVIRONMENT_OFFSET: usize = 0x80;
    const MAX_ENV_BYTES: usize = 128 * 1024;
    const CHUNK_BYTES: usize = 4096;

    let Some(api) = proc_api() else {
        return Vec::new();
    };
    let handle = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) };
    if handle.is_null() {
        return Vec::new();
    }
    let result = (|| {
        // Пропускаем WOW64 (32-битные процессы), чтобы не разбирать чужую раскладку PEB.
        let mut wow64_peb: usize = 0;
        let mut ret_len: u32 = 0;
        // SAFETY: Валидный дескриптор `handle` с правами `PROCESS_QUERY_INFORMATION`, выходной буфер `usize`.
        let st = unsafe {
            (api.nt_query)(
                handle,
                PROCESS_WOW64_INFORMATION,
                (&mut wow64_peb as *mut usize).cast(),
                size_of::<usize>() as u32,
                &mut ret_len,
            )
        };
        if st != 0 || wow64_peb != 0 {
            return None;
        }

        let mut pbi: ProcessBasicInfo = unsafe { zeroed() };
        let st = unsafe {
            (api.nt_query)(
                handle,
                PROCESS_BASIC_INFORMATION,
                (&mut pbi as *mut ProcessBasicInfo).cast(),
                size_of::<ProcessBasicInfo>() as u32,
                &mut ret_len,
            )
        };
        if st != 0 || pbi.peb_base.is_null() {
            return None;
        }

        let read_usize = |addr: usize| -> Option<usize> {
            let mut val: usize = 0;
            let mut read = 0usize;
            // SAFETY: Читаем один указатель из адресного пространства процесса с `PROCESS_VM_READ`.
            let ok = unsafe {
                (api.read_mem)(
                    handle,
                    addr as *const c_void,
                    (&mut val as *mut usize).cast(),
                    size_of::<usize>(),
                    &mut read,
                )
            };
            (ok != 0 && read == size_of::<usize>() && val != 0).then_some(val)
        };

        let params_addr = (pbi.peb_base as usize).checked_add(PEB_PROCESS_PARAMS_OFFSET)?;
        let params_ptr = read_usize(params_addr)?;
        let env_addr = params_ptr.checked_add(PARAMS_ENVIRONMENT_OFFSET)?;
        let env_ptr = read_usize(env_addr)?;

        let mut units = Vec::<u16>::with_capacity(CHUNK_BYTES / 2);
        let mut chunk = [0u8; CHUNK_BYTES];
        let mut offset = 0usize;
        while offset < MAX_ENV_BYTES {
            let mut read = 0usize;
            let Some(addr) = env_ptr.checked_add(offset) else {
                break;
            };
            // SAFETY: Буфер `chunk` размером `CHUNK_BYTES` действителен на запись; ошибки чтения завершают цикл.
            let ok = unsafe {
                (api.read_mem)(
                    handle,
                    addr as *const c_void,
                    chunk.as_mut_ptr().cast(),
                    CHUNK_BYTES,
                    &mut read,
                )
            };
            if read < 2 {
                break;
            }
            let start = units.len();
            for &pair in chunk[..read].as_chunks::<2>().0 {
                units.push(u16::from_le_bytes(pair));
            }
            let check_from = start.saturating_sub(1);
            if units[check_from..].windows(2).any(|w| w == [0, 0]) {
                break;
            }
            if ok == 0 {
                break;
            }
            offset += read;
        }
        chunk.fill(0);
        let vars = parse_proxy_vars_from_utf16_env(&units);
        units.fill(0);
        Some(vars)
    })()
    .unwrap_or_default();
    unsafe { CloseHandle(handle) };
    result
}

#[cfg(not(target_arch = "x86_64"))]
fn read_process_proxy_vars(_pid: u32) -> Vec<(String, String)> {
    Vec::new()
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn read_process_command_line(pid: u32) -> Option<String> {
    const PROCESS_BASIC_INFORMATION: u32 = 0;
    const PROCESS_WOW64_INFORMATION: u32 = 26;
    const PEB_PROCESS_PARAMS_OFFSET: usize = 0x20;
    const PARAMS_COMMAND_LINE_OFFSET: usize = 0x70;
    const MAX_CMDLINE_BYTES: usize = 32 * 1024;

    if pid <= 4 {
        return None;
    }
    let api = proc_api()?;
    let handle = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let result = (|| {
        let mut wow64_peb: usize = 0;
        let mut ret_len: u32 = 0;
        // SAFETY: Валидный дескриптор `handle` с `PROCESS_QUERY_INFORMATION`, буфер `usize`.
        let st = unsafe {
            (api.nt_query)(
                handle,
                PROCESS_WOW64_INFORMATION,
                (&mut wow64_peb as *mut usize).cast(),
                size_of::<usize>() as u32,
                &mut ret_len,
            )
        };
        if st != 0 || wow64_peb != 0 {
            return None;
        }

        let mut pbi: ProcessBasicInfo = unsafe { zeroed() };
        let st = unsafe {
            (api.nt_query)(
                handle,
                PROCESS_BASIC_INFORMATION,
                (&mut pbi as *mut ProcessBasicInfo).cast(),
                size_of::<ProcessBasicInfo>() as u32,
                &mut ret_len,
            )
        };
        if st != 0 || pbi.peb_base.is_null() {
            return None;
        }

        let read_usize = |addr: usize| -> Option<usize> {
            let mut val: usize = 0;
            let mut read = 0usize;
            // SAFETY: Читаем один указатель из адресного пространства процесса с `PROCESS_VM_READ`.
            let ok = unsafe {
                (api.read_mem)(
                    handle,
                    addr as *const c_void,
                    (&mut val as *mut usize).cast(),
                    size_of::<usize>(),
                    &mut read,
                )
            };
            (ok != 0 && read == size_of::<usize>() && val != 0).then_some(val)
        };

        let params_addr = (pbi.peb_base as usize).checked_add(PEB_PROCESS_PARAMS_OFFSET)?;
        let params_ptr = read_usize(params_addr)?;
        let cmd_ustr_addr = params_ptr.checked_add(PARAMS_COMMAND_LINE_OFFSET)?;

        // UNICODE_STRING (x64): Length u16, MaximumLength u16, padding [u8; 4], Buffer usize.
        let mut header = [0u8; 16];
        let mut read = 0usize;
        // SAFETY: `header` длиной 16 байт действителен на запись.
        let ok = unsafe {
            (api.read_mem)(
                handle,
                cmd_ustr_addr as *const c_void,
                header.as_mut_ptr().cast(),
                header.len(),
                &mut read,
            )
        };
        if ok == 0 || read != header.len() {
            return None;
        }
        let len_bytes = u16::from_le_bytes([header[0], header[1]]) as usize;
        let buf_ptr = usize::from_le_bytes([
            header[8], header[9], header[10], header[11], header[12], header[13], header[14],
            header[15],
        ]);
        if len_bytes < 2 || buf_ptr == 0 {
            return None;
        }
        let to_read = len_bytes.min(MAX_CMDLINE_BYTES) & !1;
        let mut raw = vec![0u8; to_read];
        let mut got = 0usize;
        // SAFETY: `raw` длиной `to_read` байт действителен на запись.
        let ok = unsafe {
            (api.read_mem)(
                handle,
                buf_ptr as *const c_void,
                raw.as_mut_ptr().cast(),
                to_read,
                &mut got,
            )
        };
        if ok == 0 || got < 2 {
            return None;
        }
        let units: Vec<u16> = raw[..got]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&pair| u16::from_le_bytes(pair))
            .collect();
        raw.fill(0);
        Some(String::from_utf16_lossy(&units))
    })();
    unsafe { CloseHandle(handle) };
    result
}

#[cfg(not(target_arch = "x86_64"))]
pub(crate) fn read_process_command_line(_pid: u32) -> Option<String> {
    None
}

fn check_proxy_var(
    findings: &mut Vec<StaleProxyFinding>,
    seen: &mut HashSet<(String, String)>,
    listening_ports: &HashSet<u16>,
    source: &str,
    var_name: &str,
    value: &str,
    origin: Option<(u32, &str)>,
) {
    if findings.len() >= MAX_STALE_FINDINGS {
        return;
    }
    let Some(port) = loopback_port(value) else {
        return;
    };
    let reason = if port == CLASH_PORT {
        StaleProxyReason::ClashPort7890
    } else if !listening_ports.contains(&port) {
        StaleProxyReason::DeadLocalPort(port)
    } else {
        return;
    };
    let key = (source.to_owned(), var_name.to_owned());
    if !seen.insert(key) {
        return;
    }
    let (pid, exe_path) = match origin {
        Some((p, path)) => (Some(p), Some(path.to_owned())),
        None => (None, None),
    };
    findings.push(StaleProxyFinding {
        source: source.to_owned(),
        var_name: var_name.to_owned(),
        sanitized_value: sanitize_proxy_url(value),
        reason,
        pid,
        exe_path,
    });
}

pub(crate) fn inspect_stale_proxy_env(listeners: &[TcpListenerEntry]) -> Vec<StaleProxyFinding> {
    let listening_ports: HashSet<u16> = listeners
        .iter()
        .filter(|e| e.local_ip == Ipv4Addr::LOCALHOST || e.local_ip.is_unspecified())
        .map(|e| e.port)
        .collect();
    let mut findings = Vec::new();
    let mut seen = HashSet::new();

    // 1. Пользовательские и системные переменные окружения в реестре.
    for (hive, subkey, label) in [
        (
            HKEY_CURRENT_USER,
            "Environment",
            "Реестр (HKCU\\Environment)",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
            "Реестр (HKLM\\Environment)",
        ),
    ] {
        for &key in PROXY_ENV_KEYS {
            if let Some(val) = read_reg_string(hive, subkey, key) {
                check_proxy_var(
                    &mut findings,
                    &mut seen,
                    &listening_ports,
                    label,
                    key,
                    &val,
                    None,
                );
            }
        }
    }

    // 2. Запущенные ИИ/IDE-процессы текущего пользователя (только чтение PEB).
    let my_pid = std::process::id();
    let procs = killswitch::procs::snapshot_processes();
    for (&pid, info) in &procs {
        if findings.len() >= MAX_STALE_FINDINGS {
            break;
        }
        if pid <= 4 || pid == my_pid {
            continue;
        }
        let base = killswitch::procs::exe_basename(&info.path);
        let base_lower = base.to_ascii_lowercase();
        if !TARGET_PROCESS_EXES.contains(&base_lower.as_str()) {
            continue;
        }
        let source = format!("{base} (PID {pid})");
        for (var_name, val) in read_process_proxy_vars(pid) {
            check_proxy_var(
                &mut findings,
                &mut seen,
                &listening_ports,
                &source,
                &var_name,
                &val,
                Some((pid, info.path.as_str())),
            );
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_excluded_port_ranges_across_locales_and_admin_markers() {
        let sample_en = "\
Protocol tcp Port Exclusion Ranges

Start Port    End Port
----------    --------
      5357        5357
     10750       10849      *
     50000       50059

* - Administered port exclusions.
";
        assert_eq!(
            parse_excluded_port_ranges(sample_en),
            vec![(5357, 5357), (10750, 10849), (50000, 50059)]
        );

        let sample_ru = "\
Диапазоны исключения портов для протокола tcp

Начальный порт Конечный порт
-------------- -------------
          1024          1123
          8888          8880
          9000          9099   *
";
        assert_eq!(
            parse_excluded_port_ranges(sample_ru),
            vec![(1024, 1123), (9000, 9099)]
        );
    }

    #[test]
    fn sanitize_proxy_url_strips_credentials() {
        assert_eq!(
            sanitize_proxy_url("http://alice:s3cr3t@127.0.0.1:10809/path"),
            "http://127.0.0.1:10809"
        );
        assert_eq!(
            sanitize_proxy_url("socks5://user:pass@localhost:7890"),
            "socks5://localhost:7890"
        );
        assert_eq!(sanitize_proxy_url("127.0.0.1:10808"), "127.0.0.1:10808");
    }

    #[test]
    fn parse_proxy_vars_ignores_non_proxy_secrets() {
        let entries = [
            "PATH=C:\\Windows",
            "ANTHROPIC_API_KEY=sk-ant-secret",
            "https_proxy=http://127.0.0.1:19999",
            "ALL_PROXY=socks5://user:pw@localhost:7890",
            "=C:=C:\\",
        ];
        let mut units = Vec::<u16>::new();
        for e in entries {
            units.extend(e.encode_utf16());
            units.push(0);
        }
        units.push(0);
        let parsed = parse_proxy_vars_from_utf16_env(&units);
        assert_eq!(
            parsed,
            vec![
                ("HTTPS_PROXY".into(), "http://127.0.0.1:19999".into()),
                ("ALL_PROXY".into(), "socks5://user:pw@localhost:7890".into()),
            ]
        );
    }

    #[test]
    fn find_port_owner_detects_our_own_listener() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind loopback");
        let port = listener.local_addr().expect("local_addr").port();
        let owner = find_port_owner(port).expect("owner must be detected");
        assert_eq!(owner.pid, std::process::id());
        drop(listener);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn read_process_command_line_reads_current_test_exe() {
        let exe_name = std::env::current_exe()
            .ok()
            .and_then(|p| {
                p.file_name()
                    .map(|n| n.to_string_lossy().to_ascii_lowercase())
            })
            .unwrap_or_default();
        let cmd = read_process_command_line(std::process::id())
            .expect("command line of current process must be readable")
            .to_ascii_lowercase();
        assert!(!exe_name.is_empty());
        assert!(cmd.contains(&exe_name), "cmd={cmd} exe={exe_name}");
    }
}
