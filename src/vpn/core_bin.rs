//! Поиск, скачивание, проверка (`sing-box check -c`), TCP-пинг серверов
//! и запуск неповышенного локального прокси-экземпляра `sing-box`.

use crate::{catalogue, killswitch, profiles, transfer};
use std::env;
use std::ffi::c_void;
use std::fs;
use std::io::{self, Read};
use std::mem::{size_of, zeroed};
use std::net::{TcpStream, ToSocketAddrs};
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::ptr::null;
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, IO_COUNTERS, OpenProcess, PROCESS_TERMINATE, TerminateProcess,
    WaitForSingleObject,
};
use windows_sys::core::w;

/// Объект задания Windows (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`):
/// гарантированно завершает `sing-box.exe` при любом выходе или принудительном убийстве владельца.
pub(crate) struct KillOnCloseJob(HANDLE);

// SAFETY: Дескриптор анонимного Job Object в Windows потокобезопасен и закрывается ровно один раз в `Drop`.
unsafe impl Send for KillOnCloseJob {}

impl Drop for KillOnCloseJob {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Дескриптор принадлежит этому `KillOnCloseJob`.
            unsafe { CloseHandle(self.0) };
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct JobObjectBasicLimitInfo {
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    limit_flags: u32,
    minimum_working_set_size: usize,
    maximum_working_set_size: usize,
    active_process_limit: u32,
    affinity: usize,
    priority_class: u32,
    scheduling_class: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct JobObjectExtendedLimitInfo {
    basic_limit: JobObjectBasicLimitInfo,
    io_info: IO_COUNTERS,
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
}

type CreateJobFn = unsafe extern "system" fn(*const c_void, *const u16) -> HANDLE;
type SetInfoJobFn = unsafe extern "system" fn(HANDLE, i32, *const c_void, u32) -> i32;
type AssignJobFn = unsafe extern "system" fn(HANDLE, HANDLE) -> i32;

struct JobApi {
    create: CreateJobFn,
    set_info: SetInfoJobFn,
    assign: AssignJobFn,
}

fn job_api() -> Option<&'static JobApi> {
    static API: OnceLock<Option<JobApi>> = OnceLock::new();
    API.get_or_init(|| {
        // SAFETY: `kernel32.dll` всегда загружен в процесс Windows.
        let k32 = unsafe { GetModuleHandleW(w!("kernel32.dll")) };
        if k32.is_null() {
            return None;
        }
        let create = unsafe { GetProcAddress(k32, c"CreateJobObjectW".as_ptr().cast()) }?;
        let set_info = unsafe { GetProcAddress(k32, c"SetInformationJobObject".as_ptr().cast()) }?;
        let assign = unsafe { GetProcAddress(k32, c"AssignProcessToJobObject".as_ptr().cast()) }?;
        // SAFETY: Сигнатуры функций Job Object фиксированы ABI Windows.
        Some(unsafe {
            JobApi {
                create: std::mem::transmute::<unsafe extern "system" fn() -> isize, CreateJobFn>(
                    create,
                ),
                set_info: std::mem::transmute::<unsafe extern "system" fn() -> isize, SetInfoJobFn>(
                    set_info,
                ),
                assign: std::mem::transmute::<unsafe extern "system" fn() -> isize, AssignJobFn>(
                    assign,
                ),
            }
        })
    })
    .as_ref()
}

pub(crate) fn attach_kill_on_close(child: &Child) -> Option<KillOnCloseJob> {
    const JOB_OBJECT_EXTENDED_LIMIT_INFO: i32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;

    let api = job_api()?;
    // SAFETY: Создаём анонимный Job Object без атрибутов безопасности и имени.
    let job = unsafe { (api.create)(null(), null()) };
    if job.is_null() {
        return None;
    }
    let mut info: JobObjectExtendedLimitInfo = unsafe { zeroed() };
    info.basic_limit.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    let ok_set = unsafe {
        (api.set_info)(
            job,
            JOB_OBJECT_EXTENDED_LIMIT_INFO,
            (&info as *const JobObjectExtendedLimitInfo).cast(),
            size_of::<JobObjectExtendedLimitInfo>() as u32,
        )
    };
    if ok_set == 0 {
        unsafe { CloseHandle(job) };
        return None;
    }
    let proc_handle = child.as_raw_handle() as HANDLE;
    // SAFETY: `job` и `proc_handle` валидны на время вызова.
    let ok_assign = unsafe { (api.assign)(job, proc_handle) };
    if ok_assign == 0 {
        unsafe { CloseHandle(job) };
        return None;
    }
    Some(KillOnCloseJob(job))
}

/// Завершает «осиротевшие» экземпляры `sing-box.exe`, запущенные строго из указанного пути Такта.
pub(crate) fn kill_stale_singbox_at(exe: &Path) {
    let target = fs::canonicalize(exe)
        .unwrap_or_else(|_| exe.to_path_buf())
        .to_string_lossy()
        .to_ascii_lowercase();
    let target_raw = exe.to_string_lossy().to_ascii_lowercase();
    let procs = killswitch::procs::snapshot_processes();
    for (&pid, info) in &procs {
        if pid <= 4 {
            continue;
        }
        let proc_lower = info.path.to_ascii_lowercase();
        let matches = proc_lower == target_raw
            || fs::canonicalize(&info.path)
                .ok()
                .is_some_and(|p| p.to_string_lossy().to_ascii_lowercase() == target);
        if !matches {
            continue;
        }
        // SAFETY: Завершаем найденный процесс строго по совпадению пути к `sing-box.exe` Такта.
        let h = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
        if !h.is_null() {
            unsafe {
                let _ = TerminateProcess(h, 0);
                let _ = WaitForSingleObject(h, 1000);
                CloseHandle(h);
            }
        }
    }
}

fn search_singbox_in_dir(dir: &Path, depth: u8) -> Option<PathBuf> {
    let direct = dir.join("sing-box.exe");
    if direct.is_file() {
        return Some(direct);
    }
    if depth == 0 {
        return None;
    }
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir()
            && let Some(found) = search_singbox_in_dir(&p, depth - 1)
        {
            return Some(found);
        }
    }
    None
}

pub(crate) fn locate_singbox(custom_path: Option<&str>) -> Option<PathBuf> {
    if let Some(custom) = custom_path.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(custom);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(data_dir) = profiles::data_dir() {
        let direct = data_dir.join("vpn").join("sing-box.exe");
        if direct.is_file() {
            return Some(direct);
        }
        let portable = data_dir.join("portable").join("sing-box");
        if let Some(found) = search_singbox_in_dir(&portable, 2) {
            return Some(found);
        }
    }
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join("sing-box.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn run_with_timeout(cmd: &mut Command, timeout: Duration) -> io::Result<(i32, String, String)> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW);
    let mut child = cmd.spawn()?;
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            let mut stdout = String::new();
            let mut stderr = String::new();
            if let Some(mut s) = child.stdout.take() {
                let _ = s.read_to_string(&mut stdout);
            }
            if let Some(mut s) = child.stderr.take() {
                let _ = s.read_to_string(&mut stderr);
            }
            return Ok((status.code().unwrap_or(-1), stdout, stderr));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Команда sing-box превысила таймаут.",
            ));
        }
        std::thread::sleep(Duration::from_millis(40));
    }
}

pub(crate) fn singbox_version(exe: &Path) -> Option<String> {
    let mut cmd = Command::new(exe);
    cmd.arg("version");
    let (code, stdout, _) = run_with_timeout(&mut cmd, Duration::from_secs(3)).ok()?;
    if code != 0 {
        return None;
    }
    stdout
        .lines()
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

pub(crate) fn validate_config(exe: &Path, config_path: &Path) -> io::Result<()> {
    let mut cmd = Command::new(exe);
    cmd.args(["check", "-c"]).arg(config_path);
    let (code, stdout, stderr) = run_with_timeout(&mut cmd, Duration::from_secs(8))?;
    if code == 0 {
        return Ok(());
    }
    let detail = if !stderr.trim().is_empty() {
        stderr.trim()
    } else if !stdout.trim().is_empty() {
        stdout.trim()
    } else {
        "sing-box отклонил конфигурацию."
    };
    let clipped: String = detail.chars().take(360).collect();
    Err(io::Error::other(format!(
        "Проверка конфигурации sing-box не пройдена: {clipped}"
    )))
}

pub(crate) fn install_singbox_from_github() -> io::Result<PathBuf> {
    let entry = catalogue::find_entry("sing-box").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "Запись sing-box не найдена в каталоге.",
        )
    })?;
    let source = entry
        .release()
        .ok_or_else(|| io::Error::other("Не настроен источник GitHub Release для sing-box."))?;
    let control = transfer::Control::default();
    let report = source.download(&control)?;
    let _outcome = catalogue::run_artifact_adapter(entry, &report.path, std::ptr::null_mut())?;
    locate_singbox(None)
        .ok_or_else(|| io::Error::other("Архив sing-box распакован, но sing-box.exe не найден."))
}

pub(crate) fn ping_server(host: &str, port: u16, timeout: Duration) -> Option<u32> {
    let addrs = (host, port).to_socket_addrs().ok()?;
    let addr = addrs.into_iter().next()?;
    let started = Instant::now();
    TcpStream::connect_timeout(&addr, timeout).ok()?;
    Some(started.elapsed().as_millis().min(u128::from(u32::MAX)) as u32)
}

#[derive(Default)]
pub(crate) struct LocalProxyRunner {
    child: Option<Child>,
    job: Option<KillOnCloseJob>,
    config_path: Option<PathBuf>,
    pub profile_id: Option<String>,
    pub profile_name: Option<String>,
    pub port: u16,
    pub server_ips: Vec<String>,
}

impl LocalProxyRunner {
    pub fn is_running(&mut self) -> bool {
        let Some(child) = &mut self.child else {
            return false;
        };
        match child.try_wait() {
            Ok(None) => true,
            _ => {
                self.child = None;
                self.job = None;
                if let Some(p) = self.config_path.take() {
                    let _ = fs::remove_file(p);
                }
                self.profile_id = None;
                self.profile_name = None;
                self.server_ips.clear();
                false
            }
        }
    }

    pub fn pid(&self) -> Option<u32> {
        self.child.as_ref().map(Child::id)
    }

    pub fn start(
        &mut self,
        exe: &Path,
        config_path: PathBuf,
        profile_id: String,
        profile_name: String,
        port: u16,
        server_ips: Vec<String>,
    ) -> io::Result<()> {
        self.stop();
        kill_stale_singbox_at(exe);
        validate_config(exe, &config_path)?;
        let mut child = Command::new(exe)
            .args(["run", "-c"])
            .arg(&config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()?;
        let job = attach_kill_on_close(&child);

        std::thread::sleep(Duration::from_millis(350));
        if let Some(status) = child.try_wait()? {
            drop(job);
            let mut stderr = String::new();
            if let Some(mut s) = child.stderr.take() {
                let _ = s.read_to_string(&mut stderr);
            }
            let _ = fs::remove_file(&config_path);
            let reason = if stderr.trim().is_empty() {
                format!(
                    "sing-box завершился с кодом {}.",
                    status.code().unwrap_or(-1)
                )
            } else {
                stderr.trim().chars().take(320).collect()
            };
            return Err(io::Error::other(reason));
        }

        self.child = Some(child);
        self.job = job;
        self.config_path = Some(config_path);
        self.profile_id = Some(profile_id);
        self.profile_name = Some(profile_name);
        self.port = port;
        self.server_ips = server_ips;
        Ok(())
    }

    pub fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.job = None;
        if let Some(path) = self.config_path.take() {
            let _ = fs::remove_file(path);
        }
        self.profile_id = None;
        self.profile_name = None;
        self.server_ips.clear();
    }
}

impl Drop for LocalProxyRunner {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kill_on_close_job_terminates_child_when_dropped() {
        let mut child = Command::new("ping.exe")
            .args(["-n", "20", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .expect("spawn ping");
        let job = attach_kill_on_close(&child).expect("job attached");
        assert!(child.try_wait().unwrap().is_none());
        drop(job);
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut exited = false;
        while Instant::now() < deadline {
            if child.try_wait().unwrap().is_some() {
                exited = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(40));
        }
        if !exited {
            let _ = child.kill();
            let _ = child.wait();
        }
        assert!(
            exited,
            "child process must terminate when KillOnCloseJob drops"
        );
    }
}
