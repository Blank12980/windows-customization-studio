//! Хост-контроллер пользовательской библиотеки `takt_tap.dll`.
//!
//! Управляет разделяемой памятью (`Local\TaktShellConfig_v2`, `Local\TaktShellStatus_v2`),
//! безопасным копированием DLL в `%LOCALAPPDATA%\Takt\runtime\` (чтобы не блокировать
//! файлы сборки Cargo), подключением к процессам `explorer.exe` без прав администратора
//! и мгновенным откатом всех изменений при отключении или выходе из Такта.

use crate::profiles;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::mem::size_of;
use std::path::PathBuf;
use std::ptr::null;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    CloseHandle, FreeLibrary, HANDLE, HMODULE, HWND, INVALID_HANDLE_VALUE, LPARAM, WPARAM,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW, TH32CS_SNAPMODULE,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, FILE_MAP_ALL_ACCESS, MapViewOfFile, PAGE_READWRITE, UnmapViewOfFile,
};
use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetWindowThreadProcessId, HHOOK, HOOKPROC, PostMessageW, PostThreadMessageW,
    RegisterWindowMessageW, SetWindowsHookExW, UnhookWindowsHookEx, WH_GETMESSAGE, WM_NULL,
};
use windows_sys::core::{GUID, w};

pub(crate) const CONFIG_MAGIC: u32 = 0x5441_4B54;
pub(crate) const CONFIG_VERSION: u32 = 2;
pub(crate) const TASKBAR_BG_UNCHANGED: u32 = 0xFFFF_FFFF;

const CONFIG_MAP_NAME: windows_sys::core::PCWSTR = w!("Local\\TaktShellConfig_v2");
const STATUS_MAP_NAME: windows_sys::core::PCWSTR = w!("Local\\TaktShellStatus_v2");
const CONFIG_EVENT_NAME: windows_sys::core::PCWSTR = w!("Local\\TaktShellConfigChanged_v2");

const TAP_CLSID: GUID = GUID::from_u128(0xa5d8e6b1_3c27_4f5e_9a6d_7b1e2f4c8d90);
const TAP_CLSID_WINUI3: GUID = GUID::from_u128(0xa5d8e6b1_3c27_4f5e_9a6d_7b1e2f4c8d91);

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ShellConfig {
    pub magic: u32,
    pub version: u32,
    pub generation: u32,
    pub takt_pid: u32,
    pub active: u32,
    pub explorer_enabled: u32,
    pub explorer_dark: u32,
    pub explorer_chrome_alpha: u8,
    pub explorer_selected_tab_alpha: u8,
    pub explorer_hover_alpha: u8,
    pub explorer_command_bar: u8,
    pub explorer_header_style: u8,
    pub explorer_scrollbar: u8,
    pub explorer_selection_style: u8,
    pub explorer_address_glass: u8,
    pub accent_rgb: u32,
    pub chrome_tint_rgb: u32,
    pub taskbar_xaml_enabled: u32,
    pub taskbar_bg_argb: u32,
    pub taskbar_hide_border: u8,
    pub taskbar_icon_spacing: i8,
    pub taskbar_indicator_style: u8,
    pub taskbar_compact_tray: u8,
    pub explorer_hover_rgb: u32,
    pub explorer_selection_argb: u32,
    pub explorer_commands_argb: u32,
    pub explorer_columns_argb: u32,
}

impl Default for ShellConfig {
    fn default() -> Self {
        Self {
            magic: CONFIG_MAGIC,
            version: CONFIG_VERSION,
            generation: 0,
            takt_pid: std::process::id(),
            active: 0,
            explorer_enabled: 0,
            explorer_dark: 2,
            explorer_chrome_alpha: 26,
            explorer_selected_tab_alpha: 54,
            explorer_hover_alpha: 38,
            explorer_command_bar: 1,
            explorer_header_style: 1,
            explorer_scrollbar: 1,
            explorer_selection_style: 1,
            explorer_address_glass: 1,
            accent_rgb: 0x0060_CDFF,
            chrome_tint_rgb: 0x0020_2020,
            taskbar_xaml_enabled: 0,
            taskbar_bg_argb: 0x0000_0000,
            taskbar_hide_border: 1,
            taskbar_icon_spacing: 0,
            taskbar_indicator_style: 0,
            taskbar_compact_tray: 0,
            explorer_hover_rgb: 0x008a_d9ff,
            explorer_selection_argb: 0x5254_b5ff,
            explorer_commands_argb: 0x5c26_3957,
            explorer_columns_argb: 0x4734_4763,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ShellStatus {
    pub magic: u32,
    pub version: u32,
    pub dll_pid: u32,
    pub applied_generation: u32,
    pub uxtheme_hooked: u32,
    pub subclassed_explorers: u32,
    pub subclassed_headers: u32,
    pub subclassed_scrollbars: u32,
    pub winui3_trees: u32,
    pub winui3_styled_nodes: u32,
    pub uwp_trees: u32,
    pub uwp_taskbar_nodes: u32,
    pub last_error: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Status {
    pub dll_available: bool,
    pub attached_explorers: usize,
    pub attached_taskbar_pids: usize,
    pub uxtheme_hooked: bool,
    pub subclassed_explorers: u32,
    pub subclassed_headers: u32,
    pub subclassed_scrollbars: u32,
    pub winui3_trees: u32,
    pub winui3_styled_nodes: u32,
    pub uwp_trees: u32,
    pub uwp_taskbar_nodes: u32,
    pub error: Option<String>,
}

struct SharedMem {
    cfg_map: HANDLE,
    cfg_view: *mut ShellConfig,
    status_map: HANDLE,
    status_view: *const ShellStatus,
    event: HANDLE,
}

impl SharedMem {
    fn create() -> Option<Self> {
        unsafe {
            let cfg_map = CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                null(),
                PAGE_READWRITE,
                0,
                size_of::<ShellConfig>() as u32,
                CONFIG_MAP_NAME,
            );
            if cfg_map.is_null() {
                return None;
            }
            let cfg_ptr =
                MapViewOfFile(cfg_map, FILE_MAP_ALL_ACCESS, 0, 0, size_of::<ShellConfig>());
            if cfg_ptr.Value.is_null() {
                CloseHandle(cfg_map);
                return None;
            }
            let status_map = CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                null(),
                PAGE_READWRITE,
                0,
                size_of::<ShellStatus>() as u32,
                STATUS_MAP_NAME,
            );
            if status_map.is_null() {
                UnmapViewOfFile(cfg_ptr);
                CloseHandle(cfg_map);
                return None;
            }
            let status_ptr = MapViewOfFile(
                status_map,
                FILE_MAP_ALL_ACCESS,
                0,
                0,
                size_of::<ShellStatus>(),
            );
            if status_ptr.Value.is_null() {
                CloseHandle(status_map);
                UnmapViewOfFile(cfg_ptr);
                CloseHandle(cfg_map);
                return None;
            }
            let event = CreateEventW(null(), 0, 0, CONFIG_EVENT_NAME);
            let mem = Self {
                cfg_map,
                cfg_view: cfg_ptr.Value.cast(),
                status_map,
                status_view: status_ptr.Value.cast(),
                event,
            };
            std::ptr::write_volatile(mem.cfg_view, ShellConfig::default());
            std::ptr::write_volatile(mem.status_view as *mut ShellStatus, ShellStatus::default());
            Some(mem)
        }
    }

    fn write_config(&self, cfg: ShellConfig) {
        unsafe { std::ptr::write_volatile(self.cfg_view, cfg) };
        if !self.event.is_null() {
            unsafe { SetEvent(self.event) };
        }
    }

    fn read_status(&self) -> ShellStatus {
        let s = unsafe { std::ptr::read_volatile(self.status_view) };
        if s.magic == CONFIG_MAGIC && s.version == CONFIG_VERSION {
            s
        } else {
            ShellStatus::default()
        }
    }
}

impl Drop for SharedMem {
    fn drop(&mut self) {
        unsafe {
            if !self.cfg_view.is_null() {
                UnmapViewOfFile(
                    windows_sys::Win32::System::Memory::MEMORY_MAPPED_VIEW_ADDRESS {
                        Value: self.cfg_view.cast(),
                    },
                );
            }
            if !self.status_view.is_null() {
                UnmapViewOfFile(
                    windows_sys::Win32::System::Memory::MEMORY_MAPPED_VIEW_ADDRESS {
                        Value: self.status_view as *mut c_void,
                    },
                );
            }
            if !self.cfg_map.is_null() {
                CloseHandle(self.cfg_map);
            }
            if !self.status_map.is_null() {
                CloseHandle(self.status_map);
            }
            if !self.event.is_null() {
                CloseHandle(self.event);
            }
        }
    }
}

struct PendingHook {
    hook: HHOOK,
    placed_at: Instant,
}

#[derive(Clone, Debug, Default)]
struct WorkerShared {
    dll_available: bool,
    attached_explorers: usize,
    attached_taskbar_pids: usize,
    error: Option<String>,
}

enum WorkerCmd {
    Sync {
        explorer_enabled: bool,
        taskbar_xaml_enabled: bool,
        explorers: Vec<(isize, u32, u32)>,
        taskbars: Vec<(isize, u32, u32)>,
        needs_heal: bool,
    },
    ResetTargets,
    Deactivate,
    Shutdown,
}

struct WorkerState {
    staged_dll: Option<PathBuf>,
    local_mod: Option<HMODULE>,
    hook_proc: Option<HOOKPROC>,
    attached_explorers: HashSet<isize>,
    attached_pids: HashSet<u32>,
    attached_taskbar_pids: HashSet<u32>,
    winui3_attached_pids: HashSet<u32>,
    winui3_attempts: HashMap<u32, (u32, Instant)>,
    pending_hooks: Vec<PendingHook>,
    last_heal_at: Option<Instant>,
    sync_msg: u32,
    error: Option<String>,
    shared: Arc<Mutex<WorkerShared>>,
}

impl WorkerState {
    fn new(shared: Arc<Mutex<WorkerShared>>) -> Self {
        Self {
            staged_dll: None,
            local_mod: None,
            hook_proc: None,
            attached_explorers: HashSet::new(),
            attached_pids: HashSet::new(),
            attached_taskbar_pids: HashSet::new(),
            winui3_attached_pids: HashSet::new(),
            winui3_attempts: HashMap::new(),
            pending_hooks: Vec::new(),
            last_heal_at: None,
            sync_msg: unsafe { RegisterWindowMessageW(w!("TaktShellSync_v1")) },
            error: None,
            shared,
        }
    }

    fn publish(&self) {
        if let Ok(mut guard) = self.shared.lock() {
            guard.dll_available = self.staged_dll.is_some() || cached_source_dll_available();
            guard.attached_explorers = self.attached_explorers.len();
            guard.attached_taskbar_pids = self.attached_taskbar_pids.len();
            guard.error = self.error.clone();
        }
    }

    fn handle_sync(
        &mut self,
        explorer_enabled: bool,
        taskbar_xaml_enabled: bool,
        explorers: Vec<(isize, u32, u32)>,
        taskbars: Vec<(isize, u32, u32)>,
        needs_heal: bool,
    ) {
        if self.staged_dll.is_none() {
            match stage_dll() {
                Ok(path) => {
                    self.staged_dll = Some(path);
                    self.error = None;
                }
                Err(msg) => {
                    self.error = Some(msg);
                    self.publish();
                    return;
                }
            }
        }
        let prev_ex_count = self.attached_explorers.len();
        let grew = explorers.len() > prev_ex_count;
        let live_explorers: HashSet<isize> = explorers.iter().map(|&(h, _, _)| h).collect();
        let live_ex_pids: HashSet<u32> = explorers.iter().map(|&(_, pid, _)| pid).collect();
        self.attached_explorers
            .retain(|h| live_explorers.contains(h));
        self.attached_pids.retain(|p| live_ex_pids.contains(p));
        self.winui3_attached_pids
            .retain(|p| live_ex_pids.contains(p));
        self.winui3_attempts.retain(|p, _| live_ex_pids.contains(p));

        let live_tb_pids: HashSet<u32> = taskbars.iter().map(|&(_, pid, _)| pid).collect();
        self.attached_taskbar_pids
            .retain(|p| live_tb_pids.contains(p));

        if explorer_enabled {
            let do_heal = needs_heal
                && self
                    .last_heal_at
                    .is_none_or(|t| t.elapsed() >= Duration::from_secs(3));
            if do_heal {
                self.last_heal_at = Some(Instant::now());
            }
            for (handle, pid, tid) in explorers {
                let hwnd = handle as HWND;
                let is_new_win = self.attached_explorers.insert(handle);
                self.attached_pids.insert(pid);
                if is_new_win || do_heal {
                    self.inject_thread_hook(tid, hwnd);
                }
                if is_new_win && grew && self.winui3_attached_pids.contains(&pid) {
                    self.winui3_attached_pids.remove(&pid);
                    if let Some(attempt_entry) = self.winui3_attempts.get_mut(&pid) {
                        attempt_entry.0 = 0;
                    }
                }
                if !self.winui3_attached_pids.contains(&pid) {
                    let now = Instant::now();
                    let attempt_entry = self
                        .winui3_attempts
                        .entry(pid)
                        .or_insert_with(|| (0, now - Duration::from_secs(10)));
                    if attempt_entry.0 < 4 && now >= attempt_entry.1 {
                        attempt_entry.0 += 1;
                        attempt_entry.1 = now + Duration::from_secs(3);
                        if self.attach_winui3_xaml(pid) {
                            self.winui3_attached_pids.insert(pid);
                        }
                    }
                }
            }
        } else {
            self.attached_explorers.clear();
            self.attached_pids.clear();
            self.winui3_attached_pids.clear();
            self.winui3_attempts.clear();
            self.last_heal_at = None;
        }

        if taskbar_xaml_enabled {
            for (handle, pid, tid) in taskbars {
                let hwnd = handle as HWND;
                if self.attached_taskbar_pids.insert(pid) && !self.attach_uwp_xaml(pid) {
                    self.inject_thread_hook(tid, hwnd);
                }
            }
        } else {
            self.attached_taskbar_pids.clear();
        }
        self.publish();
    }

    fn reset_targets(&mut self) {
        self.flush_pending_hooks(true);
        self.attached_explorers.clear();
        self.attached_pids.clear();
        self.attached_taskbar_pids.clear();
        self.winui3_attached_pids.clear();
        self.winui3_attempts.clear();
        self.publish();
    }

    fn deactivate(&mut self) {
        self.flush_pending_hooks(true);
        self.attached_explorers.clear();
        self.attached_pids.clear();
        self.attached_taskbar_pids.clear();
        self.winui3_attached_pids.clear();
        self.winui3_attempts.clear();
        self.publish();
    }

    fn shutdown(&mut self) {
        self.deactivate();
        if let Some(hmod) = self.local_mod.take() {
            unsafe { FreeLibrary(hmod) };
        }
        self.hook_proc = None;
    }

    fn ensure_local_hook_proc(&mut self) -> Option<(HMODULE, HOOKPROC)> {
        if let (Some(m), Some(p)) = (self.local_mod, self.hook_proc) {
            return Some((m, p));
        }
        let path = self.staged_dll.as_ref()?;
        let wide_path = crate::system::wide(path);
        let hmod = unsafe { LoadLibraryW(wide_path.as_ptr()) };
        if hmod.is_null() {
            self.error = Some("Не удалось загрузить takt_tap.dll.".into());
            return None;
        }
        let Some(raw) = (unsafe { GetProcAddress(hmod, c"TaktShellHookProc".as_ptr().cast()) })
        else {
            unsafe { FreeLibrary(hmod) };
            self.error = Some("В takt_tap.dll отсутствует точка входа TaktShellHookProc.".into());
            return None;
        };
        let proc: HOOKPROC = Some(unsafe {
            std::mem::transmute::<
                unsafe extern "system" fn() -> isize,
                unsafe extern "system" fn(i32, WPARAM, LPARAM) -> isize,
            >(raw)
        });
        self.local_mod = Some(hmod);
        self.hook_proc = Some(proc);
        Some((hmod, proc))
    }

    fn inject_thread_hook(&mut self, tid: u32, target_hwnd: HWND) {
        let Some((hmod, proc)) = self.ensure_local_hook_proc() else {
            return;
        };
        let hook = unsafe { SetWindowsHookExW(WH_GETMESSAGE, proc, hmod, tid) };
        if !hook.is_null() {
            self.pending_hooks.push(PendingHook {
                hook,
                placed_at: Instant::now(),
            });
            unsafe {
                PostThreadMessageW(tid, WM_NULL, 0, 0);
                if self.sync_msg != 0 && !target_hwnd.is_null() {
                    PostMessageW(target_hwnd, self.sync_msg, 0, 0);
                }
            }
        }
    }

    fn attach_uwp_xaml(&self, pid: u32) -> bool {
        let Some(path) = self.staged_dll.as_ref() else {
            return false;
        };
        let xaml = unsafe { LoadLibraryW(w!("Windows.UI.Xaml.dll")) };
        if xaml.is_null() {
            return false;
        }
        type FnInitXaml = unsafe extern "system" fn(
            *const u16,
            u32,
            *const u16,
            *const u16,
            GUID,
            *const u16,
        ) -> i32;
        unsafe {
            let Some(proc) = GetProcAddress(xaml, c"InitializeXamlDiagnosticsEx".as_ptr().cast())
            else {
                FreeLibrary(xaml);
                return false;
            };
            let init: FnInitXaml = std::mem::transmute(proc);
            let dll_w = crate::system::wide(path);
            let data_dir = profiles::data_dir()
                .map(|d| format!("uwp:{}", d.display()))
                .unwrap_or_else(|_| "uwp:".into());
            let data_w = crate::system::wide(&data_dir);
            let mut ok = false;
            for idx in 0..=16 {
                let conn_name = if idx == 0 {
                    "VisualDiagConnection".to_string()
                } else {
                    format!("VisualDiagConnection{idx}")
                };
                let conn = crate::system::wide(conn_name);
                let hr = init(
                    conn.as_ptr(),
                    pid,
                    null(),
                    dll_w.as_ptr(),
                    TAP_CLSID,
                    data_w.as_ptr(),
                );
                if hr >= 0 {
                    ok = true;
                    break;
                }
                if hr != -2147023728 && hr != -2147024809 {
                    break;
                }
            }
            FreeLibrary(xaml);
            ok
        }
    }

    fn attach_winui3_xaml(&self, pid: u32) -> bool {
        let Some(path) = self.staged_dll.as_ref() else {
            return false;
        };
        let Some(udk_path) = find_framework_udk_path(pid) else {
            log_host_note(format!(
                "winui3 host pid={pid}: Microsoft.Internal.FrameworkUdk.dll не найден"
            ));
            return false;
        };
        let udk_w = crate::system::wide(&udk_path);
        let udk = unsafe { LoadLibraryW(udk_w.as_ptr()) };
        if udk.is_null() {
            log_host_note(format!(
                "winui3 host pid={pid}: не удалось загрузить {}",
                udk_path.display()
            ));
            return false;
        }
        type FnInitXaml = unsafe extern "system" fn(
            *const u16,
            u32,
            *const u16,
            *const u16,
            GUID,
            *const u16,
        ) -> i32;
        unsafe {
            let Some(proc) = GetProcAddress(udk, c"InitializeXamlDiagnosticsEx".as_ptr().cast())
            else {
                FreeLibrary(udk);
                return false;
            };
            let init: FnInitXaml = std::mem::transmute(proc);
            let dll_w = crate::system::wide(path);
            let data_dir = profiles::data_dir()
                .map(|d| format!("winui3:{}", d.display()))
                .unwrap_or_else(|_| "winui3:".into());
            let data_w = crate::system::wide(&data_dir);
            let mut ok = false;
            let mut last_hr = 0i32;
            let mut used_conns = Vec::new();
            let mut consecutive_not_found = 0u32;
            for idx in 0..=16 {
                let conn_name = if idx == 0 {
                    "WinUIVisualDiagConnection".to_string()
                } else {
                    format!("WinUIVisualDiagConnection{idx}")
                };
                let conn = crate::system::wide(&conn_name);
                let hr = init(
                    conn.as_ptr(),
                    pid,
                    null(),
                    dll_w.as_ptr(),
                    TAP_CLSID_WINUI3,
                    data_w.as_ptr(),
                );
                last_hr = hr;
                if hr >= 0 {
                    ok = true;
                    consecutive_not_found = 0;
                    used_conns.push(conn_name);
                } else if hr == -2147023728 {
                    consecutive_not_found += 1;
                    if ok && consecutive_not_found >= 4 {
                        break;
                    }
                } else if hr != -2147024809 {
                    break;
                }
            }
            FreeLibrary(udk);
            if ok {
                log_host_note(format!(
                    "winui3 host pid={pid}: подключено через {}",
                    used_conns.join(", ")
                ));
            } else {
                log_host_note(format!(
                    "winui3 host pid={pid}: не подключено (HRESULT=0x{last_hr:08X})"
                ));
            }
            ok
        }
    }

    fn flush_pending_hooks(&mut self, force: bool) {
        let now = Instant::now();
        let mut kept = Vec::new();
        for item in self.pending_hooks.drain(..) {
            if force || now.duration_since(item.placed_at) >= Duration::from_millis(800) {
                unsafe { UnhookWindowsHookEx(item.hook) };
            } else {
                kept.push(item);
            }
        }
        self.pending_hooks = kept;
    }
}

fn worker_loop(rx: Receiver<WorkerCmd>, shared: Arc<Mutex<WorkerShared>>, exited: Arc<AtomicBool>) {
    let mut state = WorkerState::new(shared);
    state.publish();
    loop {
        let cmd = if state.pending_hooks.is_empty() {
            match rx.recv() {
                Ok(c) => c,
                Err(_) => break,
            }
        } else {
            match rx.recv_timeout(Duration::from_millis(120)) {
                Ok(c) => c,
                Err(RecvTimeoutError::Timeout) => {
                    state.flush_pending_hooks(false);
                    continue;
                }
                Err(RecvTimeoutError::Disconnected) => break,
            }
        };
        state.flush_pending_hooks(false);
        match cmd {
            WorkerCmd::Sync {
                explorer_enabled,
                taskbar_xaml_enabled,
                explorers,
                taskbars,
                needs_heal,
            } => state.handle_sync(
                explorer_enabled,
                taskbar_xaml_enabled,
                explorers,
                taskbars,
                needs_heal,
            ),
            WorkerCmd::ResetTargets => state.reset_targets(),
            WorkerCmd::Deactivate => state.deactivate(),
            WorkerCmd::Shutdown => break,
        }
    }
    state.shutdown();
    exited.store(true, Ordering::Release);
}

type SyncSnapshot = (bool, bool, Vec<(isize, u32, u32)>, Vec<(isize, u32, u32)>);

#[derive(Default)]
pub(crate) struct Controller {
    mem: Option<SharedMem>,
    last_cfg: Option<ShellConfig>,
    generation: u32,
    last_sent_sync: Option<SyncSnapshot>,
    last_sync_at: Option<Instant>,
    worker_tx: Option<Sender<WorkerCmd>>,
    worker_join: Option<JoinHandle<()>>,
    worker_exited: Option<Arc<AtomicBool>>,
    shared: Arc<Mutex<WorkerShared>>,
}

impl Controller {
    pub fn is_active(&self) -> bool {
        self.last_cfg.is_some_and(|c| c.active != 0)
    }

    pub fn status(&self) -> Status {
        let raw = self
            .mem
            .as_ref()
            .map(SharedMem::read_status)
            .unwrap_or_default();
        let (dll_available, attached_explorers, attached_taskbar_pids, error) = self
            .shared
            .lock()
            .map(|s| {
                (
                    s.dll_available || cached_source_dll_available(),
                    s.attached_explorers,
                    s.attached_taskbar_pids,
                    s.error.clone(),
                )
            })
            .unwrap_or_else(|_| (cached_source_dll_available(), 0, 0, None));
        Status {
            dll_available,
            attached_explorers,
            attached_taskbar_pids,
            uxtheme_hooked: raw.uxtheme_hooked != 0,
            subclassed_explorers: raw.subclassed_explorers,
            subclassed_headers: raw.subclassed_headers,
            subclassed_scrollbars: raw.subclassed_scrollbars,
            winui3_trees: raw.winui3_trees,
            winui3_styled_nodes: raw.winui3_styled_nodes,
            uwp_trees: raw.uwp_trees,
            uwp_taskbar_nodes: raw.uwp_taskbar_nodes,
            error,
        }
    }

    fn ensure_worker(&mut self) -> Option<&Sender<WorkerCmd>> {
        if self.worker_tx.is_none() {
            let (tx, rx) = mpsc::channel();
            let shared = Arc::clone(&self.shared);
            let exited = Arc::new(AtomicBool::new(false));
            let worker_exited = Arc::clone(&exited);
            let join = std::thread::Builder::new()
                .name("takt-shell-hook".into())
                .spawn(move || worker_loop(rx, shared, worker_exited))
                .ok()?;
            self.worker_tx = Some(tx);
            self.worker_join = Some(join);
            self.worker_exited = Some(exited);
        }
        self.worker_tx.as_ref()
    }

    pub fn sync(&mut self, mut cfg: ShellConfig, explorers: &[HWND], taskbars: &[HWND]) {
        let wanted =
            cfg.active != 0 && (cfg.explorer_enabled != 0 || cfg.taskbar_xaml_enabled != 0);
        if !wanted {
            if self.is_active() {
                self.deactivate();
            }
            return;
        }

        if self.mem.is_none() {
            self.mem = SharedMem::create();
            if self.mem.is_none() {
                if let Ok(mut s) = self.shared.lock() {
                    s.error =
                        Some("Не удалось создать разделяемую память для takt_tap.dll.".into());
                }
                return;
            }
        }

        cfg.magic = CONFIG_MAGIC;
        cfg.version = CONFIG_VERSION;
        cfg.takt_pid = std::process::id();

        let changed = self.last_cfg.is_none_or(|prev| {
            let mut a = prev;
            let mut b = cfg;
            a.generation = 0;
            b.generation = 0;
            a != b
        });
        if changed {
            self.generation = self.generation.wrapping_add(1).max(1);
            cfg.generation = self.generation;
            if let Some(mem) = &self.mem {
                mem.write_config(cfg);
            }
            self.last_cfg = Some(cfg);
        }

        let collect_ids = |list: &[HWND]| -> Vec<(isize, u32, u32)> {
            list.iter()
                .filter_map(|&hwnd| {
                    let mut pid = 0u32;
                    let tid = unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
                    (tid != 0 && pid != 0).then_some((hwnd as isize, pid, tid))
                })
                .collect()
        };

        let ex_ids = if cfg.explorer_enabled != 0 {
            collect_ids(explorers)
        } else {
            Vec::new()
        };
        let tb_ids = if cfg.taskbar_xaml_enabled != 0 {
            collect_ids(taskbars)
        } else {
            Vec::new()
        };

        let raw_status = self
            .mem
            .as_ref()
            .map(SharedMem::read_status)
            .unwrap_or_default();
        let needs_heal = cfg.explorer_enabled != 0
            && !ex_ids.is_empty()
            && (raw_status.uxtheme_hooked == 0
                || (raw_status.subclassed_explorers as usize) < ex_ids.len());

        let snapshot: SyncSnapshot = (
            cfg.explorer_enabled != 0,
            cfg.taskbar_xaml_enabled != 0,
            ex_ids.clone(),
            tb_ids.clone(),
        );
        let targets_changed = self.last_sent_sync.as_ref() != Some(&snapshot);
        let periodic_retry = self
            .last_sync_at
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(3));
        // Изменение стиля уже передано через общую конфигурацию. Повторное
        // перечисление дочерних окон здесь лишь дублирует перерисовку.
        if !targets_changed && !periodic_retry {
            return;
        }
        self.last_sent_sync = Some(snapshot);
        self.last_sync_at = Some(Instant::now());

        if let Some(tx) = self.ensure_worker() {
            let _ = tx.send(WorkerCmd::Sync {
                explorer_enabled: cfg.explorer_enabled != 0,
                taskbar_xaml_enabled: cfg.taskbar_xaml_enabled != 0,
                explorers: ex_ids,
                taskbars: tb_ids,
                needs_heal,
            });
        }
    }

    pub fn on_explorer_restart(&mut self) {
        self.last_sent_sync = None;
        self.last_sync_at = None;
        if let Some(tx) = &self.worker_tx {
            let _ = tx.send(WorkerCmd::ResetTargets);
        }
    }

    pub fn deactivate(&mut self) {
        self.last_sent_sync = None;
        self.last_sync_at = None;
        if let Some(mem) = &self.mem {
            self.generation = self.generation.wrapping_add(1).max(1);
            let off = ShellConfig {
                generation: self.generation,
                active: 0,
                ..ShellConfig::default()
            };
            mem.write_config(off);
            self.last_cfg = Some(off);
        } else {
            self.last_cfg = None;
        }
        if let Some(tx) = &self.worker_tx {
            let _ = tx.send(WorkerCmd::Deactivate);
        }
    }

    pub fn stop(&mut self) {
        self.deactivate();
        if let Some(tx) = self.worker_tx.take() {
            let _ = tx.send(WorkerCmd::Shutdown);
        }
        let exited = self.worker_exited.take();
        if let Some(join) = self.worker_join.take() {
            if let Some(flag) = exited {
                for _ in 0..40 {
                    if flag.load(Ordering::Acquire) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                if flag.load(Ordering::Acquire) {
                    let _ = join.join();
                }
            } else {
                let _ = join.join();
            }
        }
        self.mem = None;
    }
}

impl Drop for Controller {
    fn drop(&mut self) {
        self.stop();
    }
}

fn cached_source_dll_available() -> bool {
    static CACHED: OnceLock<bool> = OnceLock::new();
    *CACHED.get_or_init(|| find_source_dll().is_some())
}

fn log_host_note(line: impl AsRef<str>) {
    static COUNT: AtomicU32 = AtomicU32::new(0);
    if COUNT.fetch_add(1, Ordering::Relaxed) >= 512 {
        return;
    }
    let Ok(dir) = profiles::data_dir() else {
        return;
    };
    let path = dir.join("tap.log");
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |e| e.as_secs() % 100_000);
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "[{stamp}] {}", line.as_ref());
    }
}

fn find_framework_udk_path(pid: u32) -> Option<PathBuf> {
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pid) };
    if !snap.is_null() && snap != INVALID_HANDLE_VALUE {
        let mut found: Option<PathBuf> = None;
        let mut entry: MODULEENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = size_of::<MODULEENTRY32W>() as u32;
        if unsafe { Module32FirstW(snap, &mut entry) } != 0 {
            loop {
                let len = entry
                    .szModule
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szModule.len());
                let name = String::from_utf16_lossy(&entry.szModule[..len]);
                if name.eq_ignore_ascii_case("Microsoft.Internal.FrameworkUdk.dll") {
                    let plen = entry
                        .szExePath
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szExePath.len());
                    let path = PathBuf::from(String::from_utf16_lossy(&entry.szExePath[..plen]));
                    if path.is_file() {
                        found = Some(path);
                        break;
                    }
                }
                if unsafe { Module32NextW(snap, &mut entry) } == 0 {
                    break;
                }
            }
        }
        unsafe { CloseHandle(snap) };
        if found.is_some() {
            return found;
        }
    }
    let root = PathBuf::from(r"C:\Windows\SystemApps");
    if let Ok(entries) = fs::read_dir(&root) {
        for entry in entries.flatten() {
            let dir_name = entry.file_name();
            let dir_str = dir_name.to_string_lossy();
            if dir_str.starts_with("Microsoft.WindowsAppRuntime") {
                let candidate = entry.path().join("Microsoft.Internal.FrameworkUdk.dll");
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

fn find_source_dll() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    let candidates = [
        dir.join("takt_tap.dll"),
        dir.join("deps").join("takt_tap.dll"),
        dir.parent()
            .map(|p| p.join("takt_tap.dll"))
            .unwrap_or_default(),
    ];
    candidates.into_iter().find(|p| p.is_file())
}

fn stage_dll() -> Result<PathBuf, String> {
    let source = find_source_dll().ok_or_else(|| {
        "Файл takt_tap.dll не найден рядом с программой. Соберите проект (cargo build --workspace)."
            .to_string()
    })?;
    let bytes = fs::read(&source).map_err(|e| format!("Не удалось прочитать takt_tap.dll: {e}"))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let digest = hasher.finalize();
    let tag: String = digest.iter().take(4).map(|b| format!("{b:02x}")).collect();

    let runtime_dir = profiles::data_dir()
        .map(|d| d.join("runtime"))
        .map_err(|e| format!("Недоступен каталог данных Такта: {e}"))?;
    fs::create_dir_all(&runtime_dir)
        .map_err(|e| format!("Не удалось создать папку runtime: {e}"))?;

    let target = runtime_dir.join(format!("takt_tap_{tag}.dll"));
    if !target.is_file() || fs::metadata(&target).map_or(true, |m| m.len() != bytes.len() as u64) {
        fs::write(&target, &bytes)
            .map_err(|e| format!("Не удалось скопировать takt_tap.dll в runtime: {e}"))?;
    }
    if let Ok(entries) = fs::read_dir(&runtime_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p != target
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("takt_tap_") && n.ends_with(".dll"))
            {
                let _ = fs::remove_file(p);
            }
        }
    }
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn host_ipc_layout_matches_dll_abi() {
        assert_eq!(size_of::<ShellConfig>(), 72);
        assert_eq!(offset_of!(ShellConfig, explorer_hover_rgb), 56);
        assert_eq!(offset_of!(ShellConfig, explorer_columns_argb), 68);
        assert_eq!(offset_of!(ShellConfig, explorer_enabled), 20);
        assert_eq!(offset_of!(ShellConfig, accent_rgb), 36);
        assert_eq!(offset_of!(ShellConfig, taskbar_xaml_enabled), 44);
        assert_eq!(size_of::<ShellStatus>(), 52);
    }
}
