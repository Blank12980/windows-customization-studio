//! Управление службами Windows (SCM), поиск/остановка процессов, проверка локальных портов
//! и безопасный повышенный помощник `--takt-svc` со строгим белым списком служб.

use crate::killswitch::procs::RawProc;
use crate::system::wide;
use std::collections::HashMap;
use std::ffi::{OsString, c_void};
use std::io;
use std::mem::{size_of, zeroed};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::thread;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_CANCELLED, ERROR_INSUFFICIENT_BUFFER, ERROR_SERVICE_DOES_NOT_EXIST,
    ERROR_SUCCESS, GetLastError, HWND, WAIT_OBJECT_0,
};
use windows_sys::Win32::System::Com::{
    COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
};
use windows_sys::Win32::System::Registry::{
    HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_WOW64_64KEY, REG_EXPAND_SZ, REG_SZ, RegCloseKey,
    RegOpenKeyExW, RegQueryValueExW,
};
use windows_sys::Win32::System::Threading::{
    GetExitCodeProcess, INFINITE, OpenProcess, PROCESS_TERMINATE, TerminateProcess,
    WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::{
    SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;
use windows_sys::core::{PWSTR, w};

type ScHandleRaw = *mut c_void;

const SC_MANAGER_CONNECT: u32 = 0x0001;
const SERVICE_QUERY_CONFIG: u32 = 0x0001;
const SERVICE_QUERY_STATUS: u32 = 0x0004;
const SERVICE_START: u32 = 0x0010;
const SERVICE_STOP: u32 = 0x0020;
const SC_STATUS_PROCESS_INFO: i32 = 0;
const SERVICE_CONTROL_STOP: u32 = 1;

const SERVICE_STOPPED: u32 = 1;
const SERVICE_START_PENDING: u32 = 2;
const SERVICE_STOP_PENDING: u32 = 3;
const SERVICE_RUNNING: u32 = 4;
const SERVICE_PAUSED: u32 = 7;

const SERVICE_BOOT_START: u32 = 0;
const SERVICE_SYSTEM_START: u32 = 1;
const SERVICE_AUTO_START: u32 = 2;
const SERVICE_DEMAND_START: u32 = 3;
const SERVICE_DISABLED: u32 = 4;

#[repr(C)]
#[allow(non_snake_case)]
struct ServiceStatus {
    dwServiceType: u32,
    dwCurrentState: u32,
    dwControlsAccepted: u32,
    dwWin32ExitCode: u32,
    dwServiceSpecificExitCode: u32,
    dwCheckPoint: u32,
    dwWaitHint: u32,
}

#[repr(C)]
#[allow(non_snake_case)]
struct ServiceStatusProcess {
    dwServiceType: u32,
    dwCurrentState: u32,
    dwControlsAccepted: u32,
    dwWin32ExitCode: u32,
    dwServiceSpecificExitCode: u32,
    dwCheckPoint: u32,
    dwWaitHint: u32,
    dwProcessId: u32,
    dwServiceFlags: u32,
}

#[repr(C)]
#[allow(non_snake_case)]
struct QueryServiceConfigW {
    dwServiceType: u32,
    dwStartType: u32,
    dwErrorControl: u32,
    lpBinaryPathName: PWSTR,
    lpLoadOrderGroup: PWSTR,
    dwTagId: u32,
    lpDependencies: PWSTR,
    lpServiceStartName: PWSTR,
    lpDisplayName: PWSTR,
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenSCManagerW(
        lp_machine_name: *const u16,
        lp_database_name: *const u16,
        dw_desired_access: u32,
    ) -> ScHandleRaw;
    fn OpenServiceW(
        h_sc_manager: ScHandleRaw,
        lp_service_name: *const u16,
        dw_desired_access: u32,
    ) -> ScHandleRaw;
    fn CloseServiceHandle(h_sc_object: ScHandleRaw) -> i32;
    fn QueryServiceStatusEx(
        h_service: ScHandleRaw,
        info_level: i32,
        lp_buffer: *mut u8,
        cb_buf_size: u32,
        pcb_bytes_needed: *mut u32,
    ) -> i32;
    fn QueryServiceConfigW(
        h_service: ScHandleRaw,
        lp_service_config: *mut QueryServiceConfigW,
        cb_buf_size: u32,
        pcb_bytes_needed: *mut u32,
    ) -> i32;
    fn StartServiceW(
        h_service: ScHandleRaw,
        dw_num_service_args: u32,
        lp_service_arg_vectors: *const *const u16,
    ) -> i32;
    fn ControlService(
        h_service: ScHandleRaw,
        dw_control: u32,
        lp_service_status: *mut ServiceStatus,
    ) -> i32;
}

const HELPER: &str = "--takt-svc";
const ALLOWED_SERVICES: &[&str] = &["zapret", "GoodbyeDPI"];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum ServiceState {
    #[default]
    NotInstalled,
    Stopped,
    StartPending,
    StopPending,
    Running,
    Paused,
    Unknown(u32),
}

impl ServiceState {
    pub fn label(self) -> &'static str {
        match self {
            Self::NotInstalled => "Не установлена",
            Self::Stopped => "Остановлена",
            Self::StartPending => "Запускается",
            Self::StopPending => "Останавливается",
            Self::Running => "Работает",
            Self::Paused => "На паузе",
            Self::Unknown(_) => "Неизвестно",
        }
    }

    pub fn is_running(self) -> bool {
        matches!(self, Self::Running | Self::StartPending)
    }

    pub fn is_installed(self) -> bool {
        !matches!(self, Self::NotInstalled)
    }

    fn from_win32(code: u32) -> Self {
        match code {
            SERVICE_STOPPED => Self::Stopped,
            SERVICE_START_PENDING => Self::StartPending,
            SERVICE_STOP_PENDING => Self::StopPending,
            SERVICE_RUNNING => Self::Running,
            SERVICE_PAUSED => Self::Paused,
            other => Self::Unknown(other),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct ServiceInfo {
    pub name: String,
    pub state: ServiceState,
    pub pid: u32,
    pub start_type: String,
    pub binary_path: Option<PathBuf>,
    pub raw_command: Option<String>,
    pub display_name: Option<String>,
}

struct ScHandle(ScHandleRaw);

impl Drop for ScHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CloseServiceHandle(self.0);
            }
        }
    }
}

unsafe fn read_pwstr(ptr: PWSTR) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    unsafe {
        while *ptr.add(len) != 0 && len < 4096 {
            len += 1;
        }
        let text = String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len));
        let trimmed = text.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    }
}

/// Извлекает путь к исполняемому файлу из командной строки службы Windows (`lpBinaryPathName`).
pub(crate) fn extract_binary_path(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().unwrap_or("")
    } else if let Some(idx) = trimmed.to_ascii_lowercase().find(".exe") {
        &trimmed[..idx + 4]
    } else if let Some(idx) = trimmed.to_ascii_lowercase().find(".sys") {
        &trimmed[..idx + 4]
    } else {
        trimmed.split_whitespace().next().unwrap_or("")
    };
    let clean = candidate.trim().trim_matches('"');
    let clean = clean.strip_prefix(r"\??\").unwrap_or(clean);
    (!clean.is_empty()).then(|| PathBuf::from(clean))
}

fn start_type_label(start_type: u32) -> &'static str {
    match start_type {
        SERVICE_BOOT_START => "Boot",
        SERVICE_SYSTEM_START => "System",
        SERVICE_AUTO_START => "Авто",
        SERVICE_DEMAND_START => "Вручную",
        SERVICE_DISABLED => "Отключена",
        _ => "Другой",
    }
}

/// Читает состояние и конфигурацию службы Windows (read-only).
pub(crate) fn query_service(name: &str) -> ServiceInfo {
    let mut info = ServiceInfo {
        name: name.to_owned(),
        state: ServiceState::NotInstalled,
        ..Default::default()
    };
    let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        return info;
    }
    let scm = ScHandle(scm);
    let svc_name = wide(name);
    let svc = unsafe {
        OpenServiceW(
            scm.0,
            svc_name.as_ptr(),
            SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
        )
    };
    if svc.is_null() {
        let err = unsafe { GetLastError() };
        if err != ERROR_SERVICE_DOES_NOT_EXIST {
            info.state = ServiceState::Unknown(err);
        }
        return info;
    }
    let svc = ScHandle(svc);

    let mut status: ServiceStatusProcess = unsafe { zeroed() };
    let mut needed = 0u32;
    if unsafe {
        QueryServiceStatusEx(
            svc.0,
            SC_STATUS_PROCESS_INFO,
            (&mut status as *mut ServiceStatusProcess).cast(),
            size_of::<ServiceStatusProcess>() as u32,
            &mut needed,
        )
    } != 0
    {
        info.state = ServiceState::from_win32(status.dwCurrentState);
        info.pid = status.dwProcessId;
    }

    let mut cfg_bytes = 0u32;
    unsafe { QueryServiceConfigW(svc.0, null_mut(), 0, &mut cfg_bytes) };
    let last_err = unsafe { GetLastError() };
    if last_err == ERROR_INSUFFICIENT_BUFFER
        && cfg_bytes as usize >= size_of::<QueryServiceConfigW>()
    {
        let mut buf = vec![0u8; cfg_bytes as usize];
        let cfg_ptr = buf.as_mut_ptr().cast::<QueryServiceConfigW>();
        if unsafe { QueryServiceConfigW(svc.0, cfg_ptr, cfg_bytes, &mut cfg_bytes) } != 0 {
            let cfg = unsafe { &*cfg_ptr };
            info.start_type = start_type_label(cfg.dwStartType).to_owned();
            info.display_name = unsafe { read_pwstr(cfg.lpDisplayName) };
            info.raw_command = unsafe { read_pwstr(cfg.lpBinaryPathName) };
            info.binary_path = info.raw_command.as_deref().and_then(extract_binary_path);
        }
    }
    info
}

pub(crate) fn read_service_reg_str(service_name: &str, value_name: &str) -> Option<String> {
    let subkey = format!(r"SYSTEM\CurrentControlSet\Services\{service_name}");
    let mut handle = null_mut();
    let code = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            wide(&subkey).as_ptr(),
            0,
            KEY_QUERY_VALUE | KEY_WOW64_64KEY,
            &mut handle,
        )
    };
    if code != ERROR_SUCCESS {
        return None;
    }
    let mut kind = 0u32;
    let mut buf = [0u16; 1024];
    let mut bytes = (buf.len() * 2) as u32;
    let res = unsafe {
        let q = RegQueryValueExW(
            handle,
            wide(value_name).as_ptr(),
            null(),
            &mut kind,
            buf.as_mut_ptr().cast(),
            &mut bytes,
        );
        RegCloseKey(handle);
        q
    };
    if res != ERROR_SUCCESS || !matches!(kind, REG_SZ | REG_EXPAND_SZ) {
        return None;
    }
    let count = (bytes as usize / 2).min(buf.len());
    let end = buf[..count].iter().position(|c| *c == 0).unwrap_or(count);
    let text = OsString::from_wide(&buf[..end])
        .to_string_lossy()
        .trim()
        .to_owned();
    (!text.is_empty()).then_some(text)
}

/// Находит запущенные процессы по точным именам или префиксам (без учёта регистра).
pub(crate) fn find_processes(
    all: &HashMap<u32, RawProc>,
    exact_names: &[&str],
    prefixes: &[&str],
) -> Vec<(u32, PathBuf)> {
    let mut out = Vec::new();
    for (&pid, proc_info) in all {
        if pid <= 4 {
            continue;
        }
        let base = proc_info
            .path
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(&proc_info.path)
            .to_ascii_lowercase();
        let hit = exact_names.iter().any(|n| base == n.to_ascii_lowercase())
            || prefixes
                .iter()
                .any(|p| base.starts_with(&p.to_ascii_lowercase()));
        if hit {
            out.push((pid, PathBuf::from(&proc_info.path)));
        }
    }
    out.sort_by_key(|(pid, _)| *pid);
    out
}

pub(crate) fn stop_processes(pids: &[u32]) -> io::Result<usize> {
    if pids.is_empty() {
        return Ok(0);
    }
    let mut stopped = 0usize;
    let mut last_err = None;
    for &pid in pids {
        if pid <= 4 || pid == std::process::id() {
            continue;
        }
        let handle = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
        if handle.is_null() {
            last_err = Some(io::Error::last_os_error());
            continue;
        }
        let ok = unsafe { TerminateProcess(handle, 0) != 0 };
        if ok {
            stopped += 1;
        } else {
            last_err = Some(io::Error::last_os_error());
        }
        unsafe { CloseHandle(handle) };
    }
    if stopped == 0
        && let Some(err) = last_err
    {
        return Err(err);
    }
    Ok(stopped)
}

pub(crate) fn tcp_port_listening(host: &str, port: u16) -> bool {
    if port == 0 {
        return false;
    }
    let target_host = if host == "0.0.0.0" { "127.0.0.1" } else { host };
    let timeout = Duration::from_millis(120);
    if let Ok(addrs) = (target_host, port).to_socket_addrs() {
        for addr in addrs.take(2) {
            if let Ok(sock) = TcpStream::connect_timeout(&addr, timeout) {
                drop(sock);
                return true;
            }
        }
    }
    if let Ok(addr) = format!("127.0.0.1:{port}").parse::<SocketAddr>() {
        return TcpStream::connect_timeout(&addr, timeout).is_ok();
    }
    false
}

pub(crate) fn is_allowed_service(name: &str) -> bool {
    ALLOWED_SERVICES.contains(&name)
}

fn is_allowed_op(op: &str) -> bool {
    matches!(op, "start" | "stop" | "restart")
}

fn wait_for_service_state(svc: ScHandleRaw, want_running: bool, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let mut status: ServiceStatusProcess = unsafe { zeroed() };
        let mut needed = 0u32;
        if unsafe {
            QueryServiceStatusEx(
                svc,
                SC_STATUS_PROCESS_INFO,
                (&mut status as *mut ServiceStatusProcess).cast(),
                size_of::<ServiceStatusProcess>() as u32,
                &mut needed,
            )
        } != 0
        {
            if want_running && status.dwCurrentState == SERVICE_RUNNING {
                return true;
            }
            if !want_running && status.dwCurrentState == SERVICE_STOPPED {
                return true;
            }
        }
        thread::sleep(Duration::from_millis(150));
    }
    false
}

fn execute_service_op(service: &str, op: &str) -> Result<(), i32> {
    if !is_allowed_service(service) || !is_allowed_op(op) {
        return Err(13);
    }
    let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        return Err(10);
    }
    let scm = ScHandle(scm);
    let svc = unsafe {
        OpenServiceW(
            scm.0,
            wide(service).as_ptr(),
            SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS,
        )
    };
    if svc.is_null() {
        return Err(11);
    }
    let svc = ScHandle(svc);

    let stop_it = || -> Result<(), i32> {
        let mut st: ServiceStatusProcess = unsafe { zeroed() };
        let mut needed = 0u32;
        if unsafe {
            QueryServiceStatusEx(
                svc.0,
                SC_STATUS_PROCESS_INFO,
                (&mut st as *mut ServiceStatusProcess).cast(),
                size_of::<ServiceStatusProcess>() as u32,
                &mut needed,
            )
        } != 0
            && st.dwCurrentState == SERVICE_STOPPED
        {
            return Ok(());
        }
        let mut raw_status: ServiceStatus = unsafe { zeroed() };
        if unsafe { ControlService(svc.0, SERVICE_CONTROL_STOP, &mut raw_status) } == 0 {
            return Err(12);
        }
        if !wait_for_service_state(svc.0, false, Duration::from_secs(8)) {
            return Err(14);
        }
        Ok(())
    };

    let start_it = || -> Result<(), i32> {
        if unsafe { StartServiceW(svc.0, 0, null()) } == 0 {
            let err = unsafe { GetLastError() };
            // ERROR_SERVICE_ALREADY_RUNNING = 1056
            if err != 1056 {
                return Err(15);
            }
        }
        if !wait_for_service_state(svc.0, true, Duration::from_secs(8)) {
            return Err(16);
        }
        Ok(())
    };

    match op {
        "stop" => stop_it(),
        "start" => start_it(),
        "restart" => {
            stop_it()?;
            start_it()
        }
        _ => Err(13),
    }
}

/// Повышенный режим управления разрешёнными DPI-службами: `takt.exe --takt-svc <service> <start|stop|restart>`.
pub(crate) fn helper_mode() -> Option<i32> {
    let mut args = std::env::args_os().skip(1);
    if args.next()?.as_os_str() != HELPER {
        return None;
    }
    let service = args.next()?.into_string().ok()?;
    let op = args.next()?.into_string().ok()?;
    Some(match execute_service_op(&service, &op) {
        Ok(()) => 0,
        Err(code) => code,
    })
}

pub(crate) fn control_service_elevated(owner: HWND, service: &str, op: &str) -> io::Result<()> {
    if !is_allowed_service(service) || !is_allowed_op(op) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Недопустимая служба или операция.",
        ));
    }
    let executable = wide(std::env::current_exe()?);
    let params = wide(format!("{HELPER} {service} {op}"));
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
        return Err(io::Error::other("Не удалось запустить помощник служб."));
    }
    let mut code = 13u32;
    let ok = unsafe {
        let res = WaitForSingleObject(info.hProcess, INFINITE) == WAIT_OBJECT_0
            && GetExitCodeProcess(info.hProcess, &mut code) != 0;
        CloseHandle(info.hProcess);
        res
    };
    if ok && code == 0 {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "Не удалось выполнить операцию «{op}» для службы {service} (код {code})."
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_service_binary_paths_safely() {
        assert_eq!(
            extract_binary_path(r#""C:\Tools\zapret\bin\winws.exe" --wf-tcp=80,443"#),
            Some(PathBuf::from(r"C:\Tools\zapret\bin\winws.exe"))
        );
        assert_eq!(
            extract_binary_path(r"C:\GoodbyeDPI\x86_64\goodbyedpi.exe -9 --blacklist russia.txt"),
            Some(PathBuf::from(r"C:\GoodbyeDPI\x86_64\goodbyedpi.exe"))
        );
        assert_eq!(
            extract_binary_path(r"\??\C:\Tools\zapret\bin\WinDivert64.sys"),
            Some(PathBuf::from(r"C:\Tools\zapret\bin\WinDivert64.sys"))
        );
        assert_eq!(extract_binary_path("   "), None);
    }

    #[test]
    fn enforces_service_allowlist_and_queries_missing_service() {
        assert!(is_allowed_service("zapret"));
        assert!(is_allowed_service("GoodbyeDPI"));
        assert!(!is_allowed_service("wuauserv"));
        assert!(!is_allowed_service("zapret & calc"));
        let info = query_service("TaktNonExistentService_123456");
        assert_eq!(info.state, ServiceState::NotInstalled);
    }
}
