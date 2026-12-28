//! Общий формат разделяемой памяти между `takt.exe` и `takt_tap.dll`.
//!
//! Обе стороны компилируют идентичную `#[repr(C)]`-раскладку и проверяют размеры
//! и смещения модульными тестами.

use std::ffi::c_void;
use std::ptr::null_mut;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Memory::{
    FILE_MAP_ALL_ACCESS, FILE_MAP_READ, MapViewOfFile, OpenFileMappingW, UnmapViewOfFile,
};
use windows_sys::core::w;

pub const CONFIG_MAGIC: u32 = 0x5441_4B54; // "TAKT"
pub const CONFIG_VERSION: u32 = 2;
pub const TASKBAR_BG_UNCHANGED: u32 = 0xFFFF_FFFF;

pub const CONFIG_MAP_NAME: windows_sys::core::PCWSTR = w!("Local\\TaktShellConfig_v2");
pub const STATUS_MAP_NAME: windows_sys::core::PCWSTR = w!("Local\\TaktShellStatus_v2");
pub const CONFIG_EVENT_NAME: windows_sys::core::PCWSTR = w!("Local\\TaktShellConfigChanged_v2");

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShellConfig {
    pub magic: u32,
    pub version: u32,
    pub generation: u32,
    pub takt_pid: u32,
    pub active: u32,

    // ---- Проводник ----
    pub explorer_enabled: u32,
    /// 0 — светлая, 1 — тёмная, 2 — из реестра Windows.
    pub explorer_dark: u32,
    /// Непрозрачность подложки адресной строки (0..=160).
    pub explorer_chrome_alpha: u8,
    /// Непрозрачность выбранной вкладки (0..=200).
    pub explorer_selected_tab_alpha: u8,
    /// Непрозрачность подсветки при наведении (0..=255).
    pub explorer_hover_alpha: u8,
    /// 0 — системная, 1 — прозрачное стекло, 2 — скрыта.
    pub explorer_command_bar: u8,
    /// 0 — системный заголовок колонок, 1 — стеклянный с разделителями, 2 — прозрачный.
    pub explorer_header_style: u8,
    /// 0 — системный, 1 — тонкий Fluent, 2 — скрыт.
    pub explorer_scrollbar: u8,
    /// 0 — системное выделение, 1 — Fluent стекло + акцентная полоска, 2 — Fluent стекло.
    pub explorer_selection_style: u8,
    /// 0 — системная, 1 — прозрачное стекло.
    pub explorer_address_glass: u8,
    /// 0x00RRGGBB.
    pub accent_rgb: u32,
    /// 0x00RRGGBB — базовый оттенок хрома Проводника.
    pub chrome_tint_rgb: u32,

    // ---- Панель задач XAML ----
    pub taskbar_xaml_enabled: u32,
    /// 0xAARRGGBB.
    pub taskbar_bg_argb: u32,
    /// 1 — скрыть верхнюю линию-разделитель `Rectangle#BackgroundStroke`.
    pub taskbar_hide_border: u8,
    /// Дополнительный шаг между значками (-6..=16 DIP).
    pub taskbar_icon_spacing: i8,
    /// 0 — системный, 1 — широкая акцентная полоса, 2 — точка, 3 — скрыт.
    pub taskbar_indicator_style: u8,
    /// 1 — компактные отступы системного трея.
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
            takt_pid: 0,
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
pub struct ShellStatus {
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

struct MappedCfg {
    map: HANDLE,
    view: *const ShellConfig,
}

unsafe impl Send for MappedCfg {}

struct MappedStatus {
    map: HANDLE,
    view: *mut ShellStatus,
}

unsafe impl Send for MappedStatus {}

static CFG_VIEW: Mutex<Option<MappedCfg>> = Mutex::new(None);
static STATUS_VIEW: Mutex<Option<MappedStatus>> = Mutex::new(None);

static CONFIG_CACHE: std::sync::RwLock<ShellConfig> = std::sync::RwLock::new(ShellConfig {
    magic: CONFIG_MAGIC,
    version: CONFIG_VERSION,
    generation: 0,
    takt_pid: 0,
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
});

static ACTIVE_FAST: AtomicBool = AtomicBool::new(false);
static EXPLORER_ACTIVE_FAST: AtomicBool = AtomicBool::new(false);
static IS_DARK_CACHE: AtomicBool = AtomicBool::new(true);
static LAST_REFRESHED_GEN: AtomicU32 = AtomicU32::new(u32::MAX);

static ST_UXTHEME_HOOKED: AtomicU32 = AtomicU32::new(0);
static ST_EXPLORERS: AtomicU32 = AtomicU32::new(0);
static ST_HEADERS: AtomicU32 = AtomicU32::new(0);
static ST_SCROLLBARS: AtomicU32 = AtomicU32::new(0);
static ST_W3_TREES: AtomicU32 = AtomicU32::new(0);
static ST_W3_NODES: AtomicU32 = AtomicU32::new(0);
static ST_UWP_TREES: AtomicU32 = AtomicU32::new(0);
static ST_UWP_NODES: AtomicU32 = AtomicU32::new(0);
static ST_APPLIED_GEN: AtomicU32 = AtomicU32::new(0);
static ST_LAST_ERR: AtomicU32 = AtomicU32::new(0);
static STATUS_DIRTY: AtomicBool = AtomicBool::new(false);

/// Сверхбыстрая проверка без мьютексов и системных вызовов (~1 нс) для горячего пути IAT-перехватов.
#[inline]
pub fn is_explorer_active_fast() -> bool {
    ACTIVE_FAST.load(Ordering::Relaxed) && EXPLORER_ACTIVE_FAST.load(Ordering::Relaxed)
}

#[inline]
pub fn is_active_fast() -> bool {
    ACTIVE_FAST.load(Ordering::Relaxed)
}

/// Читает текущую конфигурацию из постоянного отображения разделяемой памяти (без переоткрытия).
pub fn refresh_config() -> Option<ShellConfig> {
    let cfg = {
        let mut slot = CFG_VIEW.lock().ok()?;
        if slot.is_none() {
            unsafe {
                let map = OpenFileMappingW(FILE_MAP_READ, 0, CONFIG_MAP_NAME);
                if map.is_null() || map == INVALID_HANDLE_VALUE {
                    return None;
                }
                let view = MapViewOfFile(map, FILE_MAP_READ, 0, 0, size_of::<ShellConfig>());
                if view.Value.is_null() {
                    CloseHandle(map);
                    return None;
                }
                *slot = Some(MappedCfg {
                    map,
                    view: view.Value.cast(),
                });
            }
        }
        // До копирования структуры reset_mappings не должен снять отображение.
        unsafe { std::ptr::read_volatile(slot.as_ref()?.view) }
    };
    if cfg.magic != CONFIG_MAGIC || cfg.version != CONFIG_VERSION {
        return None;
    }
    ACTIVE_FAST.store(cfg.active != 0, Ordering::Release);
    EXPLORER_ACTIVE_FAST.store(
        cfg.active != 0 && cfg.explorer_enabled != 0,
        Ordering::Release,
    );
    if LAST_REFRESHED_GEN.swap(cfg.generation, Ordering::AcqRel) != cfg.generation {
        if let Ok(mut guard) = CONFIG_CACHE.write() {
            *guard = cfg;
        }
        let dark = match cfg.explorer_dark {
            0 => false,
            1 => true,
            _ => detect_apps_dark(),
        };
        IS_DARK_CACHE.store(dark, Ordering::Release);
    }
    Some(cfg)
}

/// Быстрое чтение кэшированной конфигурации (многопоточное RwLock-чтение).
pub fn cached_config() -> ShellConfig {
    CONFIG_CACHE.read().map(|guard| *guard).unwrap_or_default()
}

pub fn is_dark() -> bool {
    IS_DARK_CACHE.load(Ordering::Acquire)
}

pub fn set_uxtheme_hooked(hooked: bool) {
    ST_UXTHEME_HOOKED.store(u32::from(hooked), Ordering::Release);
    STATUS_DIRTY.store(true, Ordering::Release);
}

pub fn set_applied_generation(gen_id: u32) {
    ST_APPLIED_GEN.store(gen_id, Ordering::Release);
    STATUS_DIRTY.store(true, Ordering::Release);
}

pub fn set_explorer_counts(explorers: u32, headers: u32, scrollbars: u32) {
    ST_EXPLORERS.store(explorers, Ordering::Release);
    ST_HEADERS.store(headers, Ordering::Release);
    ST_SCROLLBARS.store(scrollbars, Ordering::Release);
    STATUS_DIRTY.store(true, Ordering::Release);
}

pub fn set_xaml_counts(w3_trees: u32, w3_nodes: u32, uwp_trees: u32, uwp_nodes: u32) {
    ST_W3_TREES.store(w3_trees, Ordering::Release);
    ST_W3_NODES.store(w3_nodes, Ordering::Release);
    ST_UWP_TREES.store(uwp_trees, Ordering::Release);
    ST_UWP_NODES.store(uwp_nodes, Ordering::Release);
    STATUS_DIRTY.store(true, Ordering::Release);
}

/// Записывает накопленный статус в разделяемую память. Вызывается ТОЛЬКО из `watchdog_loop`.
pub fn flush_status_if_dirty() {
    if !STATUS_DIRTY.swap(false, Ordering::AcqRel) {
        return;
    }
    let snapshot = ShellStatus {
        magic: CONFIG_MAGIC,
        version: CONFIG_VERSION,
        dll_pid: std::process::id(),
        applied_generation: ST_APPLIED_GEN.load(Ordering::Acquire),
        uxtheme_hooked: ST_UXTHEME_HOOKED.load(Ordering::Acquire),
        subclassed_explorers: ST_EXPLORERS.load(Ordering::Acquire),
        subclassed_headers: ST_HEADERS.load(Ordering::Acquire),
        subclassed_scrollbars: ST_SCROLLBARS.load(Ordering::Acquire),
        winui3_trees: ST_W3_TREES.load(Ordering::Acquire),
        winui3_styled_nodes: ST_W3_NODES.load(Ordering::Acquire),
        uwp_trees: ST_UWP_TREES.load(Ordering::Acquire),
        uwp_taskbar_nodes: ST_UWP_NODES.load(Ordering::Acquire),
        last_error: ST_LAST_ERR.load(Ordering::Acquire),
    };
    {
        let Ok(mut slot) = STATUS_VIEW.lock() else {
            return;
        };
        if slot.is_none() {
            unsafe {
                let map = OpenFileMappingW(FILE_MAP_ALL_ACCESS, 0, STATUS_MAP_NAME);
                if map.is_null() || map == INVALID_HANDLE_VALUE {
                    return;
                }
                let view = MapViewOfFile(map, FILE_MAP_ALL_ACCESS, 0, 0, size_of::<ShellStatus>());
                if view.Value.is_null() {
                    CloseHandle(map);
                    return;
                }
                *slot = Some(MappedStatus {
                    map,
                    view: view.Value.cast(),
                });
            }
        }
        let Some(entry) = slot.as_ref() else {
            return;
        };
        unsafe { std::ptr::write_volatile(entry.view, snapshot) };
    }
}

/// Освобождает постоянные отображения при явном сбросе.
pub fn reset_mappings() {
    ACTIVE_FAST.store(false, Ordering::Release);
    EXPLORER_ACTIVE_FAST.store(false, Ordering::Release);
    LAST_REFRESHED_GEN.store(u32::MAX, Ordering::Release);
    if let Ok(mut slot) = CFG_VIEW.lock()
        && let Some(m) = slot.take()
    {
        unsafe {
            UnmapViewOfFile(
                windows_sys::Win32::System::Memory::MEMORY_MAPPED_VIEW_ADDRESS {
                    Value: m.view as *mut c_void,
                },
            );
            CloseHandle(m.map);
        }
    }
    if let Ok(mut slot) = STATUS_VIEW.lock()
        && let Some(m) = slot.take()
    {
        unsafe {
            UnmapViewOfFile(
                windows_sys::Win32::System::Memory::MEMORY_MAPPED_VIEW_ADDRESS {
                    Value: m.view.cast(),
                },
            );
            CloseHandle(m.map);
        }
    }
}

fn detect_apps_dark() -> bool {
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    type RegGetValueFn = unsafe extern "system" fn(
        isize,
        *const u16,
        *const u16,
        u32,
        *mut u32,
        *mut c_void,
        *mut u32,
    ) -> i32;
    const HKEY_CURRENT_USER: isize = -0x7fff_ffff;
    const RRF_RT_REG_DWORD: u32 = 0x0000_0010;
    unsafe {
        let adv = GetModuleHandleW(w!("advapi32.dll"));
        if adv.is_null() {
            return true;
        }
        let Some(proc) = GetProcAddress(adv, c"RegGetValueW".as_ptr().cast()) else {
            return true;
        };
        let reg_get: RegGetValueFn = std::mem::transmute(proc);
        let mut val = 0u32;
        let mut size = 4u32;
        let status = reg_get(
            HKEY_CURRENT_USER,
            w!("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize"),
            w!("AppsUseLightTheme"),
            RRF_RT_REG_DWORD,
            null_mut(),
            (&mut val as *mut u32).cast(),
            &mut size,
        );
        if status == 0 { val == 0 } else { true }
    }
}

pub fn close_handle(handle: HANDLE) {
    if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
        unsafe { CloseHandle(handle) };
    }
}

pub fn open_config_event() -> Option<HANDLE> {
    use windows_sys::Win32::System::Threading::OpenEventW;
    const SYNCHRONIZE_RIGHT: u32 = 0x0010_0000;
    let h = unsafe { OpenEventW(SYNCHRONIZE_RIGHT, 0, CONFIG_EVENT_NAME) };
    (!h.is_null() && h != INVALID_HANDLE_VALUE).then_some(h)
}

pub fn empty_handle() -> HANDLE {
    null_mut()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn shared_structs_have_expected_abi_layout() {
        assert_eq!(size_of::<ShellConfig>(), 72);
        assert_eq!(offset_of!(ShellConfig, explorer_hover_rgb), 56);
        assert_eq!(offset_of!(ShellConfig, explorer_columns_argb), 68);
        assert_eq!(offset_of!(ShellConfig, explorer_enabled), 20);
        assert_eq!(offset_of!(ShellConfig, accent_rgb), 36);
        assert_eq!(offset_of!(ShellConfig, taskbar_xaml_enabled), 44);
        assert_eq!(size_of::<ShellStatus>(), 52);
    }

    #[test]
    fn reset_mappings_clears_fast_flags_and_cached_generation() {
        ACTIVE_FAST.store(true, Ordering::Release);
        EXPLORER_ACTIVE_FAST.store(true, Ordering::Release);
        LAST_REFRESHED_GEN.store(42, Ordering::Release);

        reset_mappings();

        assert!(!is_active_fast());
        assert!(!is_explorer_active_fast());
        assert_eq!(LAST_REFRESHED_GEN.load(Ordering::Acquire), u32::MAX);
    }
}
