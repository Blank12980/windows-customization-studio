//! Наблюдатель XAML и модуль отрисовки Такта для `explorer.exe` (`takt_tap.dll`).
//!
//! Объединяет:
//! 1. XAML Diagnostics TAP для панели задач (UWP `Windows.UI.Xaml.dll`) и вкладок/панели
//!    команд Проводника (WinUI 3 `Microsoft.Internal.FrameworkUdk.dll`).
//! 2. Безопасный перехват Delay-Load IAT `UxTheme.dll` (`hooks.rs`) для прозрачного фона
//!    скроллбаров, заголовков колонок, дерева навигации и списка файлов.
//! 3. Сабклассинг `CabinetWClass`, `SysHeader32`, `ScrollBar` и `SysTreeView32` на их
//!    родном UI-потоке (`explorer_ui.rs`).
//! 4. Сторожевой поток: при закрытии или падении `takt.exe` все изменения мгновенно
//!    снимаются.
//!
//! Главное правило: код выполняется внутри оболочки, поэтому ни одно исключение или
//! паника не должны выйти наружу. Каждая точка входа защищена `guard`.

#![allow(non_snake_case)]

mod draw;
mod explorer_ui;
mod hooks;
mod ipc;
mod xaml;
mod xaml_styler;

use std::cell::Cell;
use std::ffi::c_void;
use std::fs::OpenOptions;
use std::io::Write;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

use windows::Win32::Foundation::{
    CLASS_E_CLASSNOTAVAILABLE, CLASS_E_NOAGGREGATION, E_FAIL, E_POINTER, S_FALSE, S_OK,
};
use windows::Win32::System::Com::{
    COINIT_MULTITHREADED, CoInitializeEx, CoUninitialize, IClassFactory, IClassFactory_Impl,
};
use windows::Win32::System::Ole::{IObjectWithSite, IObjectWithSite_Impl};
use windows::Win32::System::Threading::GetCurrentThreadId;
use windows::core::{BOOL, BSTR, GUID, HRESULT, IUnknown, Interface, Ref, Result, implement};
use windows_sys::Win32::Foundation::{HANDLE, HMODULE, HWND, LPARAM, WAIT_OBJECT_0, WPARAM};
use windows_sys::Win32::System::LibraryLoader::{
    DisableThreadLibraryCalls, GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
    GET_MODULE_HANDLE_EX_FLAG_PIN, GetModuleHandleExW,
};
use windows_sys::Win32::System::SystemServices::DLL_PROCESS_ATTACH;
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_SYNCHRONIZE, WaitForMultipleObjects,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, GA_ROOT, GetAncestor, GetClassNameW, MSG,
};
use xaml::{
    IVisualTreeService, IVisualTreeServiceCallback, IVisualTreeServiceCallback_Impl,
    IXamlDiagnostics, ParentChildRelation, VisualElement, bstr,
};

/// Идентификатор класса наблюдателя UWP / общего XAML.
pub const TAP_CLSID: GUID = GUID::from_u128(0xa5d8e6b1_3c27_4f5e_9a6d_7b1e2f4c8d90);
/// Идентификатор класса наблюдателя WinUI 3.
pub const TAP_CLSID_WINUI3: GUID = GUID::from_u128(0xa5d8e6b1_3c27_4f5e_9a6d_7b1e2f4c8d91);

static SELF_MODULE: AtomicUsize = AtomicUsize::new(0);
static RUNTIME_STARTED: AtomicBool = AtomicBool::new(false);
static HOOKS_RESCAN_WANTED: AtomicBool = AtomicBool::new(false);

static LOG_PATH: OnceLock<PathBuf> = OnceLock::new();
static LOG_LINES: AtomicU32 = AtomicU32::new(0);
static LOG_QUEUE: Mutex<Vec<String>> = Mutex::new(Vec::new());
const LOG_LIMIT: u32 = 6000;
const LOG_QUEUE_CAP: usize = 256;

thread_local! {
    static LAST_SEEN_CABINET: Cell<(isize, u32)> = const { Cell::new((0, 0)) };
    static LOGGED_ATTACHED_THREAD: Cell<bool> = const { Cell::new(false) };
}

pub fn clear_last_seen_cabinet(hwnd: HWND) {
    LAST_SEEN_CABINET.with(|c| {
        if c.get().0 == hwnd as isize {
            c.set((0, 0));
        }
    });
}

pub fn request_hooks_rescan() {
    HOOKS_RESCAN_WANTED.store(true, Ordering::Release);
}

fn ensure_default_log_path() {
    if LOG_PATH.get().is_none()
        && let Some(local) = std::env::var_os("LOCALAPPDATA")
    {
        let _ = LOG_PATH.set(PathBuf::from(local).join("Takt").join("tap.log"));
    }
}

pub(crate) fn log(line: impl AsRef<str>) {
    if LOG_LINES.fetch_add(1, Ordering::Relaxed) >= LOG_LIMIT {
        return;
    }
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() % 100_000);
    if let Ok(mut queue) = LOG_QUEUE.lock()
        && queue.len() < LOG_QUEUE_CAP
    {
        queue.push(format!("[{stamp}] {}", line.as_ref()));
    }
}

fn flush_logs() {
    ensure_default_log_path();
    let Some(path) = LOG_PATH.get() else {
        return;
    };
    let batch: Vec<String> = match LOG_QUEUE.lock() {
        Ok(mut queue) if !queue.is_empty() => std::mem::take(&mut *queue),
        _ => return,
    };
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
        for line in batch {
            let _ = writeln!(file, "{line}");
        }
    }
}

/// Выполняет код так, чтобы паника не пересекла границу библиотеки.
fn guard<T>(fallback: T, action: impl FnOnce() -> T) -> T {
    catch_unwind(AssertUnwindSafe(action)).unwrap_or_else(|_| {
        log("ПАНИКА перехвачена, оболочка не затронута");
        fallback
    })
}

/// Точка входа DLL.
///
/// # Safety
/// Вызывается загрузчиком Windows при подключении и отключении библиотеки.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllMain(module: HMODULE, reason: u32, _reserved: *mut c_void) -> i32 {
    if reason == DLL_PROCESS_ATTACH {
        SELF_MODULE.store(module as usize, Ordering::Release);
        unsafe { DisableThreadLibraryCalls(module) };
    }
    1
}

#[implement(IClassFactory)]
struct Factory;

impl IClassFactory_Impl for Factory_Impl {
    fn CreateInstance(
        &self,
        outer: Ref<'_, IUnknown>,
        iid: *const GUID,
        object: *mut *mut c_void,
    ) -> Result<()> {
        guard(Err(E_FAIL.into()), || {
            if outer.as_ref().is_some() {
                return Err(CLASS_E_NOAGGREGATION.into());
            }
            let tap: IObjectWithSite = Tap::default().into();
            unsafe { tap.query(iid, object).ok() }
        })
    }

    fn LockServer(&self, _lock: BOOL) -> Result<()> {
        Ok(())
    }
}

#[derive(Default)]
#[implement(IObjectWithSite)]
struct Tap {
    site: Mutex<Option<IUnknown>>,
}

impl IObjectWithSite_Impl for Tap_Impl {
    fn SetSite(&self, site: Ref<'_, IUnknown>) -> Result<()> {
        guard(Err(E_FAIL.into()), || {
            let site: Option<IUnknown> = site.as_ref().cloned();
            if let Ok(mut slot) = self.site.lock() {
                *slot = site.clone();
            }
            match site {
                Some(site) => start(&site),
                None => Ok(()),
            }
        })
    }

    fn GetSite(&self, iid: *const GUID, site: *mut *mut c_void) -> Result<()> {
        guard(Err(E_FAIL.into()), || {
            let held = self.site.lock().ok().and_then(|slot| slot.clone());
            match held {
                Some(held) => unsafe { held.query(iid, site).ok() },
                None => Err(E_FAIL.into()),
            }
        })
    }
}

fn start(site: &IUnknown) -> Result<()> {
    let diagnostics: IXamlDiagnostics = site.cast()?;
    let mut raw: *mut u16 = std::ptr::null_mut();
    let data = if unsafe { diagnostics.GetInitializationData(&mut raw) }.is_ok() && !raw.is_null() {
        let owned = unsafe { BSTR::from_raw(raw) };
        owned.to_string()
    } else {
        String::new()
    };
    let (hint_winui3, log_dir) = if let Some(rest) = data.strip_prefix("winui3:") {
        (true, rest)
    } else if let Some(rest) = data.strip_prefix("uwp:") {
        (false, rest)
    } else {
        (false, data.as_str())
    };
    if !log_dir.is_empty() {
        let _ = LOG_PATH.set(PathBuf::from(log_dir).join("tap.log"));
    }
    let (detected_winui3, dispatcher) = xaml_styler::detect_winui3(&diagnostics);
    let is_winui3 = detected_winui3 || hint_winui3;
    if xaml_styler::has_active_tree(is_winui3, &dispatcher) {
        if !LOGGED_ATTACHED_THREAD.with(|c| c.replace(true)) {
            log(format!(
                "наблюдатель уже подключён для диспетчера на потоке {} (winui3={is_winui3})",
                unsafe { GetCurrentThreadId() }
            ));
        }
        ensure_runtime_started();
        explorer_ui::attach_current_explorers();
        return Ok(());
    }

    let initial_cfg = ipc::refresh_config().unwrap_or_default();
    xaml_styler::set_active_mode(initial_cfg.active != 0);
    let service: IVisualTreeService = diagnostics.cast()?;
    let reference = windows::core::AgileReference::new(&service)?;
    let tree_id = xaml_styler::register_tree(is_winui3, service, dispatcher);
    ensure_runtime_started();
    // Advise перечисляет уже открытое дерево и ждёт его диспетчер. SetSite
    // может выполняться в этом же UI-потоке, поэтому здесь нельзя ждать Advise.
    let spawned = std::thread::Builder::new()
        .name("takt-xaml-subscribe".into())
        .spawn(move || {
            let init = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
            if init.is_err() {
                log(format!(
                    "Не удалось открыть COM для дерева #{tree_id}: {init:?}"
                ));
                xaml_styler::remove_tree(tree_id);
                return;
            }
            let result = guard(Err(E_FAIL.into()), || -> Result<()> {
                let service = reference.resolve()?;
                let watcher: IVisualTreeServiceCallback = Watcher { tree_id }.into();
                unsafe {
                    service.AdviseVisualTreeChange(watcher.as_raw()).ok()?;
                }
                if !xaml_styler::set_tree_watcher(tree_id, watcher.clone()) {
                    // Отключение произошло во время обхода дерева.
                    unsafe {
                        service.UnadviseVisualTreeChange(watcher.as_raw()).ok()?;
                    }
                }
                Ok(())
            });
            if let Err(error) = result {
                log(format!("Ошибка подписки дерева #{tree_id}: {error}"));
                xaml_styler::remove_tree(tree_id);
            }
            drop(reference);
            unsafe { CoUninitialize() };
        });
    if let Err(error) = spawned {
        log(format!("Не запущена подписка дерева #{tree_id}: {error}"));
        xaml_styler::remove_tree(tree_id);
        return Err(E_FAIL.into());
    }
    Ok(())
}

#[implement(IVisualTreeServiceCallback)]
struct Watcher {
    tree_id: usize,
}

impl IVisualTreeServiceCallback_Impl for Watcher_Impl {
    unsafe fn OnVisualTreeChange(
        &self,
        relation: ParentChildRelation,
        element: VisualElement,
        mutation: i32,
    ) -> HRESULT {
        guard(S_OK, || {
            let type_name = bstr(element.type_name);
            let name = bstr(element.name);
            xaml_styler::on_tree_change(
                self.tree_id,
                relation.parent,
                element.handle,
                type_name,
                name,
                mutation,
            );
            S_OK
        })
    }
}

/// Точка входа для `SetWindowsHookExW(WH_GETMESSAGE)` на UI-потоках `explorer.exe`.
///
/// # Safety
/// Вызывается Win32 в рамках цепочки хуков сообщений.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn TaktShellHookProc(
    code: i32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> isize {
    guard(0, || {
        if !RUNTIME_STARTED.load(Ordering::Acquire) {
            ensure_runtime_started();
        }
        if code >= 0 && lparam != 0 {
            let msg = unsafe { &*(lparam as *const MSG) };
            let sync_msg = explorer_ui::msg_sync();
            let is_sync = sync_msg != 0 && msg.message == sync_msg;
            if !ipc::is_explorer_active_fast() && is_sync {
                let _ = ipc::refresh_config();
            }
            if ipc::is_explorer_active_fast() {
                let hwnd = msg.hwnd;
                if !hwnd.is_null() {
                    let root = unsafe { GetAncestor(hwnd, GA_ROOT) };
                    let candidate = if root.is_null() { hwnd } else { root };
                    let cand_key = (candidate as isize, explorer_ui::attach_epoch());
                    if (is_sync || LAST_SEEN_CABINET.with(|c| c.get() != cand_key))
                        && is_cabinet_window(candidate)
                    {
                        if !explorer_ui::is_explorer_attached(candidate) {
                            explorer_ui::attach_explorer_window(candidate);
                        }
                        if explorer_ui::is_explorer_attached(candidate) {
                            LAST_SEEN_CABINET.with(|c| c.set(cand_key));
                        }
                    }
                }
            }
        }
        unsafe { CallNextHookEx(null_mut(), code, wparam, lparam) }
    })
}

fn is_cabinet_window(hwnd: HWND) -> bool {
    const CABINET: [u16; 13] = [
        b'C' as u16,
        b'a' as u16,
        b'b' as u16,
        b'i' as u16,
        b'n' as u16,
        b'e' as u16,
        b't' as u16,
        b'W' as u16,
        b'C' as u16,
        b'l' as u16,
        b'a' as u16,
        b's' as u16,
        b's' as u16,
    ];
    let mut buf = [0u16; 32];
    let len = unsafe { GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    buf[..len.max(0) as usize] == CABINET
}

fn pin_self_dll() {
    let mut pinned: HMODULE = null_mut();
    let addr = pin_self_dll as *const () as *const u16;
    unsafe {
        let _ = GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
            addr,
            &mut pinned,
        );
    }
}

fn ensure_runtime_started() {
    if RUNTIME_STARTED.swap(true, Ordering::AcqRel) {
        return;
    }
    pin_self_dll();
    std::thread::Builder::new()
        .name("takt-tap-watchdog".into())
        .spawn(watchdog_loop)
        .ok();
}

#[derive(Debug, Default, PartialEq, Eq)]
struct StyleChanges {
    explorer: bool,
    controls: bool,
    taskbar: bool,
}

fn style_changes(
    old: &ipc::ShellConfig,
    cfg: &ipc::ShellConfig,
    theme_changed: bool,
) -> StyleChanges {
    let base = old.active != cfg.active
        || old.explorer_enabled != cfg.explorer_enabled
        || old.explorer_dark != cfg.explorer_dark
        || theme_changed;
    let commands = old.explorer_command_bar != cfg.explorer_command_bar
        || old.explorer_commands_argb != cfg.explorer_commands_argb;
    StyleChanges {
        explorer: cfg.explorer_enabled != 0
            && (base
                || commands
                || old.explorer_chrome_alpha != cfg.explorer_chrome_alpha
                || old.explorer_selected_tab_alpha != cfg.explorer_selected_tab_alpha
                || old.chrome_tint_rgb != cfg.chrome_tint_rgb
                || old.explorer_address_glass != cfg.explorer_address_glass),
        controls: cfg.explorer_enabled != 0
            && (base
                || commands
                || old.explorer_hover_alpha != cfg.explorer_hover_alpha
                || old.explorer_hover_rgb != cfg.explorer_hover_rgb
                || old.explorer_selection_argb != cfg.explorer_selection_argb
                || old.explorer_columns_argb != cfg.explorer_columns_argb
                || old.explorer_header_style != cfg.explorer_header_style
                || old.explorer_scrollbar != cfg.explorer_scrollbar
                || old.explorer_selection_style != cfg.explorer_selection_style
                || old.accent_rgb != cfg.accent_rgb),
        taskbar: cfg.taskbar_xaml_enabled != 0
            && (old.active != cfg.active
                || old.taskbar_xaml_enabled != cfg.taskbar_xaml_enabled
                || old.taskbar_bg_argb != cfg.taskbar_bg_argb
                || old.taskbar_hide_border != cfg.taskbar_hide_border
                || old.taskbar_icon_spacing != cfg.taskbar_icon_spacing
                || old.taskbar_indicator_style != cfg.taskbar_indicator_style
                || old.taskbar_compact_tray != cfg.taskbar_compact_tray
                || old.accent_rgb != cfg.accent_rgb),
    }
}

fn watchdog_loop() {
    guard((), || {
        unsafe {
            let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
        }
        let initial_cfg = ipc::refresh_config().unwrap_or_default();
        let mut previous = initial_cfg;
        let mut dark = ipc::is_dark();
        let mut rescan_ticks = 0u32;
        xaml_styler::set_active_mode(initial_cfg.active != 0);
        if initial_cfg.active != 0 && initial_cfg.explorer_enabled != 0 {
            let _ = hooks::install_hooks();
            explorer_ui::refresh_themes();
            explorer_ui::refresh_all_explorers();
        }
        ipc::set_applied_generation(previous.generation);
        let mut takt_proc: HANDLE = ipc::empty_handle();
        let mut tracked_pid = 0u32;
        let event = ipc::open_config_event();

        loop {
            let cfg = ipc::refresh_config().unwrap_or(previous);
            if cfg.takt_pid != 0 && cfg.takt_pid != tracked_pid {
                ipc::close_handle(takt_proc);
                takt_proc = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, cfg.takt_pid) };
                tracked_pid = cfg.takt_pid;
            }

            rescan_ticks = rescan_ticks.wrapping_add(1);
            let wanted_rescan = HOOKS_RESCAN_WANTED.swap(false, Ordering::AcqRel);
            if cfg.active != 0
                && cfg.explorer_enabled != 0
                && (wanted_rescan || rescan_ticks.is_multiple_of(10))
            {
                let (_, newly_patched) = hooks::install_hooks();
                if newly_patched > 0 {
                    explorer_ui::refresh_themes();
                    explorer_ui::refresh_all_explorers();
                }
            }

            if cfg.generation != previous.generation {
                let current_dark = ipc::is_dark();
                let theme_changed = current_dark != dark;
                let changed = style_changes(&previous, &cfg, theme_changed);
                if cfg.active == 0 {
                    xaml_styler::detach_all();
                    explorer_ui::unsubclass_all_explorers();
                    hooks::uninstall_hooks();
                } else {
                    xaml_styler::set_active_mode(true);
                    if cfg.explorer_enabled != 0
                        && (previous.explorer_enabled == 0 || previous.active == 0)
                    {
                        let _ = hooks::install_hooks();
                        explorer_ui::refresh_themes();
                    } else if cfg.explorer_enabled == 0 && previous.explorer_enabled != 0 {
                        if hooks::is_hooked() {
                            hooks::uninstall_hooks();
                        }
                        explorer_ui::unsubclass_all_explorers();
                        xaml_styler::detach_kind(true);
                    }
                    if cfg.taskbar_xaml_enabled == 0 && previous.taskbar_xaml_enabled != 0 {
                        xaml_styler::detach_kind(false);
                    }
                    if theme_changed {
                        xaml_styler::reapply_forced(changed.explorer, changed.taskbar);
                    } else {
                        xaml_styler::reapply(changed.explorer, changed.taskbar);
                    }
                    if changed.controls {
                        explorer_ui::refresh_all_explorers();
                    }
                }
                dark = current_dark;
                previous = cfg;
                ipc::set_applied_generation(cfg.generation);
            }

            ipc::flush_status_if_dirty();
            flush_logs();

            let mut handles = [ipc::empty_handle(); 2];
            let mut count = 0u32;
            let takt_slot = if !takt_proc.is_null() {
                handles[count as usize] = takt_proc;
                count += 1;
                Some(0u32)
            } else {
                None
            };
            if let Some(ev) = event {
                handles[count as usize] = ev;
                count += 1;
            }
            if count > 0 {
                let res = unsafe { WaitForMultipleObjects(count, handles.as_ptr(), 0, 500) };
                if let Some(slot) = takt_slot
                    && res == WAIT_OBJECT_0 + slot
                {
                    // Процесс takt.exe завершился: немедленно откатываем все изменения.
                    xaml_styler::detach_all();
                    explorer_ui::unsubclass_all_explorers();
                    hooks::uninstall_hooks();
                    ipc::flush_status_if_dirty();
                    flush_logs();
                    ipc::reset_mappings();
                    RUNTIME_STARTED.store(false, Ordering::Release);
                    break;
                }
            } else {
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
        }
        ipc::close_handle(takt_proc);
        if let Some(ev) = event {
            ipc::close_handle(ev);
        }
        unsafe { CoUninitialize() };
    });
}

#[cfg(test)]
#[test]
fn style_changes_only_refresh_the_affected_surface() {
    let base = ipc::ShellConfig {
        active: 1,
        explorer_enabled: 1,
        taskbar_xaml_enabled: 1,
        ..Default::default()
    };
    let mut next = base;
    next.generation += 1;
    assert_eq!(style_changes(&base, &next, false), StyleChanges::default());
    next.taskbar_icon_spacing = 3;
    assert_eq!(
        style_changes(&base, &next, false),
        StyleChanges {
            taskbar: true,
            ..Default::default()
        }
    );
    let mut explorer = base;
    explorer.explorer_commands_argb ^= 0x100;
    assert_eq!(
        style_changes(&base, &explorer, false),
        StyleChanges {
            explorer: true,
            controls: true,
            taskbar: false
        }
    );
    for option in [0, 1, 2] {
        explorer = base;
        match option {
            0 => explorer.explorer_hover_rgb ^= 1,
            1 => explorer.explorer_selection_argb ^= 0xff000000,
            _ => explorer.explorer_columns_argb ^= 1,
        }
        assert_eq!(
            style_changes(&base, &explorer, false),
            StyleChanges {
                controls: true,
                ..Default::default()
            }
        );
    }
    explorer = base;
    explorer.explorer_command_bar = 2;
    assert_eq!(
        style_changes(&base, &explorer, false),
        StyleChanges {
            explorer: true,
            controls: true,
            ..Default::default()
        }
    );
    explorer = base;
    explorer.explorer_scrollbar = 0;
    assert_eq!(
        style_changes(&base, &explorer, false),
        StyleChanges {
            controls: true,
            ..Default::default()
        }
    );
    assert_eq!(
        style_changes(&base, &base, true),
        StyleChanges {
            explorer: true,
            controls: true,
            taskbar: false
        }
    );
}

/// Стандартная точка входа COM, которую вызывает среда XAML.
///
/// # Safety
/// Указатели должны быть либо нулевыми, либо указывать на корректные `GUID` и
/// записываемую ячейку для интерфейса; так их передаёт COM.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllGetClassObject(
    class: *const GUID,
    iid: *const GUID,
    object: *mut *mut c_void,
) -> HRESULT {
    guard(E_FAIL, || unsafe {
        if class.is_null() || iid.is_null() || object.is_null() {
            return E_POINTER;
        }
        *object = std::ptr::null_mut();
        if *class != TAP_CLSID && *class != TAP_CLSID_WINUI3 {
            return CLASS_E_CLASSNOTAVAILABLE;
        }
        let factory: IClassFactory = Factory.into();
        factory.query(iid, object)
    })
}

/// Библиотека остаётся в процессе до выгрузки: на ней висят подписки и перехваты.
#[unsafe(no_mangle)]
pub extern "system" fn DllCanUnloadNow() -> HRESULT {
    S_FALSE
}
