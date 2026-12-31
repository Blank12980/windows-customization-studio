//! Поиск процессов ИИ-приложений и их дочернего дерева, исключение интерактивных
//! терминалов/оболочек и безопасная заморозка/разморозка через `NtSuspendProcess`/`NtResumeProcess`.

use crate::profiles;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::mem::{size_of, zeroed};
use std::path::{Path, PathBuf};
use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SUSPEND_RESUME,
    QueryFullProcessImageNameW,
};
use windows_sys::core::{PCSTR, w};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ProcessInfoItem {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub is_frozen: bool,
    pub category: String,
}

#[derive(Clone, Debug)]
pub(crate) struct RawProc {
    pub ppid: u32,
    pub path: String,
    pub creation_time: u64,
}

pub(crate) struct ProcessMatcher {
    pub category: &'static str,
    pub app_dirs: &'static [&'static str],
    pub executables: &'static [&'static str],
}

/// Категории совпадают 1:1 с ключами `domains::SERVICES`.
pub(crate) const MATCHERS: &[ProcessMatcher] = &[
    ProcessMatcher {
        category: "Claude",
        app_dirs: &["anthropicclaude", "claude"],
        executables: &["claude.exe"],
    },
    ProcessMatcher {
        category: "Cursor",
        app_dirs: &["cursor"],
        executables: &["cursor.exe", "cursor-agent.exe", "cursor-server.exe"],
    },
    ProcessMatcher {
        category: "ChatGPT",
        app_dirs: &["chatgpt", "codex"],
        executables: &["chatgpt.exe", "codex.exe"],
    },
    ProcessMatcher {
        category: "Gemini",
        app_dirs: &["antigravity", "antigravity ide", "gemini"],
        executables: &["gemini.exe", "agy.exe", "antigravity.exe"],
    },
    ProcessMatcher {
        category: "Copilot",
        app_dirs: &["github copilot"],
        executables: &["copilot.exe", "copilot-language-server.exe"],
    },
    ProcessMatcher {
        category: "VSCode",
        app_dirs: &["microsoft vs code", "microsoft vs code insiders"],
        // Только по папке установки: само имя `code.exe` слишком общее.
        executables: &[],
    },
    ProcessMatcher {
        category: "Other",
        app_dirs: &["perplexity"],
        executables: &["perplexity.exe", "aider.exe", "goose.exe"],
    },
];

const OWN_EXECUTABLES: &[&str] = &["takt.exe"];

const SHELL_AND_TERMINAL_EXECUTABLES: &[&str] = &[
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "conhost.exe",
    "openconsole.exe",
    "windowsterminal.exe",
    "wt.exe",
    "bash.exe",
    "sh.exe",
    "zsh.exe",
    "fish.exe",
    "wsl.exe",
    "wslhost.exe",
    "git-bash.exe",
    "mintty.exe",
    "tasklist.exe",
];

fn is_non_propagated_exe(base_lower: &str) -> bool {
    OWN_EXECUTABLES.contains(&base_lower) || SHELL_AND_TERMINAL_EXECUTABLES.contains(&base_lower)
}

fn is_app_dir_binary(base_lower: &str, matcher: &ProcessMatcher) -> bool {
    if matcher.executables.contains(&base_lower) {
        return true;
    }
    if base_lower == "electron.exe" || base_lower.contains("helper") {
        return true;
    }
    match matcher.category {
        "VSCode" => matches!(base_lower, "code.exe" | "code - insiders.exe"),
        "Claude" => base_lower.starts_with("claude"),
        "Cursor" => base_lower.starts_with("cursor"),
        "ChatGPT" => base_lower.starts_with("chatgpt") || base_lower.starts_with("codex"),
        "Gemini" => base_lower.starts_with("antigravity") || base_lower.starts_with("gemini"),
        "Copilot" => base_lower.starts_with("copilot"),
        "Other" => base_lower.starts_with("perplexity"),
        _ => false,
    }
}

/// Определяет категорию ИИ по полному пути к исполняемому файлу (без ложных срабатываний).
pub(crate) fn category_for_executable_path(path: &str) -> Option<&'static str> {
    let lower = path.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    if lower.contains(r"\windows\system32\") || lower.contains(r"\windows\syswow64\") {
        return None;
    }
    let parts: Vec<&str> = lower.split(['\\', '/']).filter(|s| !s.is_empty()).collect();
    let base = *parts.last()?;
    if OWN_EXECUTABLES.contains(&base) || SHELL_AND_TERMINAL_EXECUTABLES.contains(&base) {
        return None;
    }
    // Сначала точное имя бинарника (чтобы `claude.exe` внутри `.vscode\extensions` остался Claude).
    for matcher in MATCHERS {
        if matcher.executables.contains(&base) {
            return Some(matcher.category);
        }
    }
    // Затем совпадение по папке приложения + известное имя оболочки/помощника.
    let parents = &parts[..parts.len() - 1];
    for matcher in MATCHERS {
        if parents.iter().any(|dir| matcher.app_dirs.contains(dir))
            && is_app_dir_binary(base, matcher)
        {
            return Some(matcher.category);
        }
    }
    None
}

fn filetime_to_u64(ft: FILETIME) -> u64 {
    (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
}

fn query_process_meta(pid: u32) -> (Option<String>, u64) {
    if pid <= 4 {
        return (None, 0);
    }
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return (None, 0);
    }
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    let path = if unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) } != 0
    {
        Some(String::from_utf16_lossy(&buf[..len as usize]))
    } else {
        None
    };
    let mut create: FILETIME = unsafe { zeroed() };
    let mut exit: FILETIME = unsafe { zeroed() };
    let mut kernel: FILETIME = unsafe { zeroed() };
    let mut user: FILETIME = unsafe { zeroed() };
    let ctime = if unsafe {
        GetProcessTimes(handle, &mut create, &mut exit, &mut kernel, &mut user)
    } != 0
    {
        filetime_to_u64(create)
    } else {
        0
    };
    unsafe { CloseHandle(handle) };
    (path, ctime)
}

pub(crate) fn snapshot_processes() -> HashMap<u32, RawProc> {
    let mut map = HashMap::new();
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return map;
    }
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..unsafe { zeroed() }
    };
    if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
        loop {
            let pid = entry.th32ProcessID;
            let ppid = entry.th32ParentProcessID;
            let end = entry
                .szExeFile
                .iter()
                .position(|c| *c == 0)
                .unwrap_or(entry.szExeFile.len());
            let fallback_name = String::from_utf16_lossy(&entry.szExeFile[..end]);
            let (full_path, creation_time) = query_process_meta(pid);
            map.insert(
                pid,
                RawProc {
                    ppid,
                    path: full_path.unwrap_or(fallback_name),
                    creation_time,
                },
            );
            if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                break;
            }
        }
    }
    unsafe { CloseHandle(snap) };
    map
}

pub(crate) fn exe_basename(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// Определяет категорию ИИ по полному пути к исполняемому файлу с учётом пользовательских правил.
pub(crate) fn category_for_executable_path_with_store(
    path: &str,
    store: &crate::ai_services::AiServicesStore,
) -> Option<String> {
    if let Some(cat) = category_for_executable_path(path) {
        return Some(cat.to_owned());
    }
    let lower = path.trim().to_ascii_lowercase();
    if lower.is_empty()
        || lower.contains(r"\windows\system32\")
        || lower.contains(r"\windows\syswow64\")
    {
        return None;
    }
    let base = exe_basename(&lower);
    if OWN_EXECUTABLES.contains(&base) || SHELL_AND_TERMINAL_EXECUTABLES.contains(&base) {
        return None;
    }
    for (cat, ov) in &store.overrides {
        if ov
            .extra_processes
            .iter()
            .any(|p| p.eq_ignore_ascii_case(base))
        {
            return Some(cat.clone());
        }
        let exe_trimmed = ov.launch_exe.trim();
        if !exe_trimmed.is_empty() && lower == exe_trimmed.to_ascii_lowercase() {
            return Some(cat.clone());
        }
    }
    for svc in &store.custom {
        if svc.processes.iter().any(|p| p.eq_ignore_ascii_case(base)) {
            return Some(svc.key.clone());
        }
        let exe_trimmed = svc.launch_exe.trim();
        if !exe_trimmed.is_empty() && lower == exe_trimmed.to_ascii_lowercase() {
            return Some(svc.key.clone());
        }
    }
    None
}

/// Собирает целевые процессы ИИ и их не-оболочечных потомков.
pub(crate) fn collect_protected_processes(
    all: &HashMap<u32, RawProc>,
    categories: Option<&BTreeSet<String>>,
    sparing: Option<u32>,
    frozen_pids: &BTreeSet<u32>,
    current_pid: u32,
) -> Vec<ProcessInfoItem> {
    let empty = crate::ai_services::AiServicesStore::default();
    collect_protected_processes_with_store(
        all,
        categories,
        &empty,
        sparing,
        frozen_pids,
        current_pid,
    )
}

pub(crate) fn collect_protected_processes_with_store(
    all: &HashMap<u32, RawProc>,
    categories: Option<&BTreeSet<String>>,
    store: &crate::ai_services::AiServicesStore,
    sparing: Option<u32>,
    frozen_pids: &BTreeSet<u32>,
    current_pid: u32,
) -> Vec<ProcessInfoItem> {
    let mut collected: HashMap<u32, String> = HashMap::new();
    let mut queue: VecDeque<u32> = VecDeque::new();

    for (&pid, info) in all {
        if pid <= 4 || pid == current_pid {
            continue;
        }
        let Some(cat) = category_for_executable_path_with_store(&info.path, store) else {
            continue;
        };
        if let Some(allowed) = categories
            && !allowed.contains(&cat)
        {
            continue;
        }
        collected.insert(pid, cat);
        queue.push_back(pid);
    }

    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    for (&pid, info) in all {
        children.entry(info.ppid).or_default().push(pid);
    }

    while let Some(current) = queue.pop_front() {
        let Some(cat) = collected.get(&current).cloned() else {
            continue;
        };
        if let Some(list) = children.get(&current) {
            for &child in list {
                if collected.contains_key(&child) {
                    continue;
                }
                let Some(child_info) = all.get(&child) else {
                    continue;
                };
                let child_base = exe_basename(&child_info.path).to_ascii_lowercase();
                if is_non_propagated_exe(&child_base) {
                    continue;
                }
                collected.insert(child, cat.clone());
                queue.push_back(child);
            }
        }
    }

    let mut excluded: BTreeSet<u32> = BTreeSet::from([0, 4, current_pid]);
    if let Some(own_kids) = children.get(&current_pid) {
        excluded.extend(own_kids.iter().copied());
    }
    for start in [Some(current_pid), sparing].into_iter().flatten() {
        let mut cursor = start;
        for _ in 0..64 {
            if cursor <= 4 {
                break;
            }
            excluded.insert(cursor);
            let Some(next) = all.get(&cursor).map(|p| p.ppid) else {
                break;
            };
            if next == cursor {
                break;
            }
            cursor = next;
        }
    }

    let mut out: Vec<ProcessInfoItem> = collected
        .into_iter()
        .filter_map(|(pid, cat)| {
            if excluded.contains(&pid) {
                return None;
            }
            let info = all.get(&pid)?;
            let base = exe_basename(&info.path);
            if is_non_propagated_exe(&base.to_ascii_lowercase()) {
                return None;
            }
            Some(ProcessInfoItem {
                pid,
                ppid: info.ppid,
                name: base.to_owned(),
                is_frozen: frozen_pids.contains(&pid),
                category: cat,
            })
        })
        .collect();
    out.sort_unstable_by_key(|p| p.pid);
    out
}

/// Читает заголовок PE и определяет, является ли файл консольной программой (`IMAGE_SUBSYSTEM_WINDOWS_CUI = 3`).
pub(crate) fn is_pe_console_subsystem(path: &Path) -> bool {
    let Ok(mut file) = fs::File::open(path) else {
        return false;
    };
    let mut dos = [0u8; 64];
    if file.read_exact(&mut dos).is_err() || &dos[0..2] != b"MZ" {
        return false;
    }
    let e_lfanew = u32::from_le_bytes([dos[60], dos[61], dos[62], dos[63]]) as u64;
    if file.seek(SeekFrom::Start(e_lfanew)).is_err() {
        return false;
    }
    let mut pe_hdr = [0u8; 24];
    if file.read_exact(&mut pe_hdr).is_err() || &pe_hdr[0..4] != b"PE\0\0" {
        return false;
    }
    let opt_size = u16::from_le_bytes([pe_hdr[20], pe_hdr[21]]);
    if opt_size < 70 {
        return false;
    }
    let mut opt = [0u8; 70];
    if file.read_exact(&mut opt).is_err() {
        return false;
    }
    let magic = u16::from_le_bytes([opt[0], opt[1]]);
    if magic != 0x010B && magic != 0x020B {
        return false;
    }
    let subsystem = u16::from_le_bytes([opt[68], opt[69]]);
    subsystem == 3
}

/// Программы в интерактивном терминале (Claude Code, Codex CLI) не замораживаем:
/// их защищает фаервол WFP, а пауза ломает ввод в оболочке.
pub(crate) fn is_interactive_cli_process(pid: u32, all: &HashMap<u32, RawProc>) -> bool {
    let Some(info) = all.get(&pid) else {
        return false;
    };
    let path = Path::new(&info.path);
    if !path.is_absolute() || !is_pe_console_subsystem(path) {
        return false;
    }
    let mut cursor = info.ppid;
    for _ in 0..6 {
        if cursor <= 4 {
            break;
        }
        let Some(parent) = all.get(&cursor) else {
            break;
        };
        let base = exe_basename(&parent.path).to_ascii_lowercase();
        if SHELL_AND_TERMINAL_EXECUTABLES.contains(&base.as_str()) {
            return true;
        }
        if parent.ppid == cursor {
            break;
        }
        cursor = parent.ppid;
    }
    false
}

type NtProcessFn = unsafe extern "system" fn(HANDLE) -> i32;

fn nt_suspend_fn() -> Option<NtProcessFn> {
    unsafe {
        let ntdll = GetModuleHandleW(w!("ntdll.dll"));
        if ntdll.is_null() {
            return None;
        }
        let proc = GetProcAddress(ntdll, c"NtSuspendProcess".as_ptr() as PCSTR)?;
        Some(std::mem::transmute::<
            unsafe extern "system" fn() -> isize,
            NtProcessFn,
        >(proc))
    }
}

fn nt_resume_fn() -> Option<NtProcessFn> {
    unsafe {
        let ntdll = GetModuleHandleW(w!("ntdll.dll"));
        if ntdll.is_null() {
            return None;
        }
        let proc = GetProcAddress(ntdll, c"NtResumeProcess".as_ptr() as PCSTR)?;
        Some(std::mem::transmute::<
            unsafe extern "system" fn() -> isize,
            NtProcessFn,
        >(proc))
    }
}

fn call_nt_process(pid: u32, expected_ctime: Option<u64>, suspend: bool) -> bool {
    if pid <= 4 || pid == std::process::id() {
        return false;
    }
    let func = if suspend {
        nt_suspend_fn()
    } else {
        nt_resume_fn()
    };
    let Some(func) = func else {
        return false;
    };
    let handle = unsafe {
        OpenProcess(
            PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            pid,
        )
    };
    if handle.is_null() {
        return false;
    }
    if let Some(expected) = expected_ctime
        && expected != 0
    {
        let mut create: FILETIME = unsafe { zeroed() };
        let mut exit: FILETIME = unsafe { zeroed() };
        let mut kernel: FILETIME = unsafe { zeroed() };
        let mut user: FILETIME = unsafe { zeroed() };
        let ok =
            unsafe { GetProcessTimes(handle, &mut create, &mut exit, &mut kernel, &mut user) } != 0;
        if !ok || filetime_to_u64(create) != expected {
            unsafe { CloseHandle(handle) };
            return false;
        }
    }
    let status = unsafe { func(handle) };
    unsafe { CloseHandle(handle) };
    status >= 0
}

#[derive(Serialize, Deserialize)]
struct FrozenEntry {
    pid: u32,
    creation_time: u64,
}

#[derive(Default)]
pub(crate) struct ProcessController {
    frozen: BTreeMap<u32, u64>,
    persistence_path: Option<PathBuf>,
}

impl ProcessController {
    /// Загружает список замороженных процессов с прошлого запуска и размораживает их.
    pub fn adopt_persistence(&mut self, path: PathBuf) -> usize {
        self.persistence_path = Some(path.clone());
        let thawed = resume_from_file(&path);
        self.frozen.clear();
        self.persist();
        thawed
    }

    fn persist(&self) {
        let Some(path) = &self.persistence_path else {
            return;
        };
        if self.frozen.is_empty() {
            let _ = fs::remove_file(path);
            return;
        }
        let entries: Vec<FrozenEntry> = self
            .frozen
            .iter()
            .map(|(&pid, &creation_time)| FrozenEntry { pid, creation_time })
            .collect();
        if let Ok(bytes) = serde_json::to_vec(&entries) {
            if let Some(parent) = path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = profiles::write_atomic(path, &bytes);
        }
    }

    pub fn scan_protected_with_store(
        &self,
        categories: Option<&BTreeSet<String>>,
        store: &crate::ai_services::AiServicesStore,
        sparing: Option<u32>,
    ) -> Vec<ProcessInfoItem> {
        let all = snapshot_processes();
        let frozen_set: BTreeSet<u32> = self.frozen.keys().copied().collect();
        collect_protected_processes_with_store(
            &all,
            categories,
            store,
            sparing,
            &frozen_set,
            std::process::id(),
        )
    }

    /// Приостанавливает процессы (`NtSuspendProcess`), пропуская терминальные CLI и уже замороженные.
    pub fn freeze_processes(&mut self, pids: &[u32], all: &HashMap<u32, RawProc>) -> Vec<u32> {
        let mut newly_frozen = Vec::new();
        for &pid in pids {
            if self.frozen.contains_key(&pid) || is_interactive_cli_process(pid, all) {
                continue;
            }
            let ctime = all.get(&pid).map_or(0, |p| p.creation_time);
            if call_nt_process(pid, (ctime != 0).then_some(ctime), true) {
                self.frozen.insert(pid, ctime);
                newly_frozen.push(pid);
            }
        }
        self.persist();
        newly_frozen
    }

    /// Возобновляет процессы (`NtResumeProcess`). При `None` — все замороженные этим контроллером.
    pub fn resume_processes(&mut self, pids: Option<&[u32]>) -> Vec<u32> {
        let targets: Vec<u32> = match pids {
            Some(list) => list.to_vec(),
            None => self.frozen.keys().copied().collect(),
        };
        let mut resumed = Vec::new();
        for pid in targets {
            let ctime = self.frozen.remove(&pid);
            if call_nt_process(pid, ctime.filter(|&c| c != 0), false) {
                resumed.push(pid);
            }
        }
        self.persist();
        resumed
    }

    pub fn frozen_pids(&self) -> Vec<u32> {
        self.frozen.keys().copied().collect()
    }
}

fn resume_from_file(path: &Path) -> usize {
    let Ok(bytes) = fs::read(path) else {
        return 0;
    };
    let Ok(entries) = serde_json::from_slice::<Vec<FrozenEntry>>(&bytes) else {
        let _ = fs::remove_file(path);
        return 0;
    };
    let mut thawed = 0usize;
    for entry in entries {
        if call_nt_process(
            entry.pid,
            (entry.creation_time != 0).then_some(entry.creation_time),
            false,
        ) {
            thawed += 1;
        }
    }
    let _ = fs::remove_file(path);
    thawed
}

/// Аварийная разморозка без демона: читает файл сохранённых PID и возобновляет их.
pub(crate) fn resume_all_frozen_local(persistence_path: &Path) -> usize {
    let mut thawed = resume_from_file(persistence_path);
    // Также на случай ручного спасения пробуем возобновить нетерминальные процессы ИИ.
    if thawed == 0 {
        let all = snapshot_processes();
        let procs =
            collect_protected_processes(&all, None, None, &BTreeSet::new(), std::process::id());
        for p in procs {
            if !is_interactive_cli_process(p.pid, &all) && call_nt_process(p.pid, None, false) {
                thawed += 1;
            }
        }
    }
    thawed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::killswitch::domains;

    #[test]
    fn matches_only_real_ai_processes() {
        assert_eq!(
            category_for_executable_path(r"C:\Users\me\AppData\Local\AnthropicClaude\claude.exe"),
            Some("Claude")
        );
        assert_eq!(
            category_for_executable_path(r"C:\Users\me\AppData\Local\Programs\cursor\Cursor.exe"),
            Some("Cursor")
        );
        assert_eq!(
            category_for_executable_path(r"C:\Users\me\.local\bin\codex.exe"),
            Some("ChatGPT")
        );
        assert_eq!(
            category_for_executable_path(
                r"C:\Users\me\AppData\Local\Programs\Antigravity\Antigravity.exe"
            ),
            Some("Gemini")
        );
        assert_eq!(
            category_for_executable_path(r"C:\Users\me\.gemini\bin\agy.exe"),
            Some("Gemini")
        );
        assert_eq!(
            category_for_executable_path(
                r"C:\Users\me\AppData\Local\Programs\Microsoft VS Code\Code.exe"
            ),
            Some("VSCode")
        );
        assert_eq!(
            category_for_executable_path(
                r"C:\Users\me\.vscode\extensions\anthropic.claude-code-2\resources\native-binary\claude.exe"
            ),
            Some("Claude")
        );

        // Исключения: системные, собственные, общие бинарники и папки проектов.
        assert_eq!(
            category_for_executable_path(r"C:\Users\me\bin\code.exe"),
            None
        );
        assert_eq!(
            category_for_executable_path(r"C:\Users\me\.claude\tools\rg.exe"),
            None
        );
        assert_eq!(
            category_for_executable_path(r"C:\Users\me\claude-projects\build\server.exe"),
            None
        );
        assert_eq!(
            category_for_executable_path(r"C:\Program Files\Takt\takt.exe"),
            None
        );
        assert_eq!(
            category_for_executable_path(
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
            ),
            None
        );
    }

    #[test]
    fn all_service_keys_have_process_matchers() {
        let matcher_keys: BTreeSet<&str> = MATCHERS.iter().map(|m| m.category).collect();
        let service_keys: BTreeSet<&str> = domains::all_service_keys().into_iter().collect();
        assert_eq!(matcher_keys, service_keys);
    }

    #[test]
    fn does_not_collect_shells_or_own_children_inside_ide() {
        let p = |ppid, path: &str| RawProc {
            ppid,
            path: path.to_owned(),
            creation_time: 1,
        };
        let tree = HashMap::from([
            (
                100,
                p(4, r"C:\Program Files\Antigravity IDE\Antigravity.exe"),
            ),
            (
                101,
                p(
                    100,
                    r"C:\Program Files\Antigravity IDE\Antigravity Helper.exe",
                ),
            ),
            (102, p(101, r"C:\Users\me\.gemini\bin\language_server.exe")),
            (
                103,
                p(
                    101,
                    r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                ),
            ),
            (104, p(103, r"C:\Program Files\Git\cmd\git.exe")),
            (105, p(103, r"C:\Program Files\Takt\takt.exe")),
            (200, p(4, r"C:\Windows\System32\cmd.exe")),
        ]);

        let daemon_found = collect_protected_processes(
            &tree,
            Some(&BTreeSet::from(["Gemini".to_owned()])),
            None,
            &BTreeSet::new(),
            999,
        );
        let pids: BTreeSet<u32> = daemon_found.into_iter().map(|x| x.pid).collect();
        assert_eq!(pids, BTreeSet::from([100, 101, 102]));

        // Вызов с sparing=104 (дочерняя команда внутри терминала IDE) не трогает ни терминал, ни себя.
        let cli_found = collect_protected_processes(
            &tree,
            Some(&BTreeSet::from(["Gemini".to_owned()])),
            Some(104),
            &BTreeSet::new(),
            999,
        );
        let cli_pids: BTreeSet<u32> = cli_found.into_iter().map(|x| x.pid).collect();
        assert!(cli_pids.contains(&102));
        assert!(!cli_pids.contains(&103));
        assert!(!cli_pids.contains(&104));
        assert!(!cli_pids.contains(&105));
    }

    #[test]
    fn current_exe_pe_subsystem_check_does_not_panic() {
        if let Ok(exe) = std::env::current_exe() {
            // Тестовый раннер собирается как CUI (3).
            assert!(is_pe_console_subsystem(&exe));
        }
    }
}
