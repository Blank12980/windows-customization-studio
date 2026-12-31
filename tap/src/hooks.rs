//! Перехват вызовов `UxTheme.dll` через таблицу отложенного импорта (Delay-Load IAT)
//! в модулях Проводника (`comctl32.dll`, `DUI70.dll`, `explorerframe.dll`, `shell32.dll`,
//! `Windows.UI.FileExplorer.dll`).
//!
//! Перехват не изменяет машинный код функций (без splice/detour), полностью обратим
//! восстановлением исходных указателей IAT и безопасен при выгрузке.

use crate::draw;
use crate::explorer_ui;
use crate::ipc::{self, ShellConfig};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, RwLock};
use windows_sys::Win32::Foundation::{
    CloseHandle, HMODULE, HWND, INVALID_HANDLE_VALUE, RECT, S_OK,
};
use windows_sys::Win32::Graphics::Gdi::{HDC, WindowFromDC};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW, TH32CS_SNAPMODULE,
};
use windows_sys::Win32::System::LibraryLoader::{
    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
    GetModuleHandleExW, GetModuleHandleW, GetProcAddress, LoadLibraryW,
};
use windows_sys::Win32::System::Memory::{PAGE_READWRITE, VirtualProtect};
use windows_sys::Win32::UI::WindowsAndMessaging::{GA_ROOT, GetAncestor, GetClassNameW, IsWindow};
use windows_sys::core::{BOOL, HRESULT, w};

type Htheme = isize;
type Hpaintbuffer = isize;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DtbOpts {
    pub dw_size: u32,
    pub dw_flags: u32,
    pub rc_clip: RECT,
}

type FnOpenThemeData = unsafe extern "system" fn(HWND, *const u16) -> Htheme;
type FnOpenThemeDataEx = unsafe extern "system" fn(HWND, *const u16, u32) -> Htheme;
type FnOpenThemeDataForDpi = unsafe extern "system" fn(HWND, *const u16, u32) -> Htheme;
type FnCloseThemeData = unsafe extern "system" fn(Htheme) -> HRESULT;
type FnDrawThemeBackground =
    unsafe extern "system" fn(Htheme, HDC, i32, i32, *const RECT, *const RECT) -> HRESULT;
type FnDrawThemeBackgroundEx =
    unsafe extern "system" fn(Htheme, HDC, i32, i32, *const RECT, *const DtbOpts) -> HRESULT;
type FnBeginBufferedPaint =
    unsafe extern "system" fn(HDC, *const RECT, i32, *const c_void, *mut HDC) -> Hpaintbuffer;
type FnEndBufferedPaint = unsafe extern "system" fn(Hpaintbuffer, BOOL) -> HRESULT;
type FnBeginBufferedAnimation = unsafe extern "system" fn(
    HWND,
    HDC,
    *const RECT,
    i32,
    *const c_void,
    *const c_void,
    *mut HDC,
    *mut HDC,
) -> Hpaintbuffer;
type FnEndBufferedAnimation = unsafe extern "system" fn(Hpaintbuffer, BOOL) -> HRESULT;
type FnGetThemeClass = unsafe extern "system" fn(Htheme, *mut u16, i32) -> HRESULT;

static HOOKS_INSTALLED: AtomicBool = AtomicBool::new(false);

static ORIG_OPEN_THEME: AtomicUsize = AtomicUsize::new(0);
static ORIG_OPEN_THEME_EX: AtomicUsize = AtomicUsize::new(0);
static ORIG_OPEN_THEME_FOR_DPI: AtomicUsize = AtomicUsize::new(0);
static ORIG_CLOSE_THEME: AtomicUsize = AtomicUsize::new(0);
static ORIG_DRAW_BG: AtomicUsize = AtomicUsize::new(0);
static ORIG_DRAW_BG_EX: AtomicUsize = AtomicUsize::new(0);
static ORIG_BEGIN_BP: AtomicUsize = AtomicUsize::new(0);
static ORIG_END_BP: AtomicUsize = AtomicUsize::new(0);
static ORIG_BEGIN_BA: AtomicUsize = AtomicUsize::new(0);
static ORIG_END_BA: AtomicUsize = AtomicUsize::new(0);
static ORIG_GET_THEME_CLASS: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ThemeClass {
    Header,
    ScrollBar,
    TreeView,
    ItemsView,
    ListView,
    ReBar,
    Toolbar,
    Status,
    Other,
}

const MAX_THEME_ENTRIES: usize = 2048;

#[derive(Default)]
struct ThemeRegistry {
    entries: HashMap<isize, (ThemeClass, u32)>,
}

impl ThemeRegistry {
    fn record_open(&mut self, handle: Htheme, kind: ThemeClass) {
        if handle == 0 {
            return;
        }
        if let Some((existing_kind, count)) = self.entries.get_mut(&handle) {
            if *existing_kind == kind {
                *count = count.saturating_add(1);
            } else {
                *existing_kind = kind;
                *count = 1;
            }
            return;
        }
        if self.entries.len() >= MAX_THEME_ENTRIES {
            self.entries.retain(|_, (k, _)| *k != ThemeClass::Other);
            if self.entries.len() >= MAX_THEME_ENTRIES {
                return;
            }
        }
        self.entries.insert(handle, (kind, 1));
    }

    fn insert_live(&mut self, handle: Htheme, kind: ThemeClass) {
        if handle == 0 || self.entries.contains_key(&handle) {
            return;
        }
        if self.entries.len() >= MAX_THEME_ENTRIES {
            self.entries.retain(|_, (k, _)| *k != ThemeClass::Other);
            if self.entries.len() >= MAX_THEME_ENTRIES {
                return;
            }
        }
        self.entries.insert(handle, (kind, 1));
    }

    fn record_close(
        &mut self,
        handle: Htheme,
        live_class: Option<ThemeClass>,
        verified_live_api: bool,
    ) {
        if verified_live_api {
            match live_class {
                Some(kind) => {
                    if let Some((existing_kind, count)) = self.entries.get_mut(&handle) {
                        *existing_kind = kind;
                        *count = count.saturating_sub(1).max(1);
                    } else {
                        self.entries.insert(handle, (kind, 1));
                    }
                }
                None => {
                    self.entries.remove(&handle);
                }
            }
        } else if let Some((_, count)) = self.entries.get_mut(&handle) {
            if *count <= 1 {
                self.entries.remove(&handle);
            } else {
                *count -= 1;
            }
        }
    }

    fn lookup(&self, handle: Htheme) -> Option<ThemeClass> {
        self.entries.get(&handle).map(|&(kind, _)| kind)
    }

    fn contains(&self, handle: Htheme) -> bool {
        self.entries.contains_key(&handle)
    }
}

static THEME_MAP: RwLock<Option<ThemeRegistry>> = RwLock::new(None);
static PATCHED_SLOTS: Mutex<Option<HashMap<usize, (usize, usize)>>> = Mutex::new(None);
static EXPLORER_ROOTS: RwLock<Option<HashSet<isize>>> = RwLock::new(None);
static UXTHEME_ORDINALS: RwLock<Option<HashMap<u16, &'static str>>> = RwLock::new(None);
static HOOK_OP_LOCK: Mutex<()> = Mutex::new(());

pub fn clear_theme_cache() {
    if let Ok(mut guard) = THEME_MAP.write() {
        *guard = None;
    }
}

fn record_patched_slot(
    map: &mut HashMap<usize, (usize, usize)>,
    module_base: usize,
    slot_addr: usize,
    orig_val: usize,
) {
    map.insert(slot_addr, (module_base, orig_val));
}

thread_local! {
    static IN_EXPLORER_PAINT: Cell<u32> = const { Cell::new(0) };
    static BP_EXPLORER_DCS: RefCell<Vec<(isize, usize)>> = const { RefCell::new(Vec::new()) };
    static LAST_EXPLORER_ROOT: Cell<isize> = const { Cell::new(0) };
    static LAST_NON_EXPLORER_ROOT: Cell<isize> = const { Cell::new(0) };
    static EXPLORER_THREAD_ROOT: Cell<isize> = const { Cell::new(0) };
}

pub fn enter_explorer_paint() {
    IN_EXPLORER_PAINT.with(|c| c.set(c.get().saturating_add(1)));
}

pub fn leave_explorer_paint() {
    IN_EXPLORER_PAINT.with(|c| c.set(c.get().saturating_sub(1)));
}

pub fn set_explorer_thread_root(root: HWND) {
    if !root.is_null() {
        EXPLORER_THREAD_ROOT.with(|c| c.set(root as isize));
    }
}

pub fn clear_explorer_thread_root(root: HWND) {
    EXPLORER_THREAD_ROOT.with(|c| {
        if c.get() == root as isize {
            let fallback = explorer_ui::find_thread_cabinet_except(root);
            c.set(fallback as isize);
        }
    });
}

pub fn register_explorer_root(hwnd: HWND) {
    if hwnd.is_null() {
        return;
    }
    LAST_EXPLORER_ROOT.with(|c| c.set(hwnd as isize));
    LAST_NON_EXPLORER_ROOT.with(|c| {
        if c.get() == hwnd as isize {
            c.set(0);
        }
    });
    let already = EXPLORER_ROOTS
        .read()
        .ok()
        .and_then(|g| g.as_ref().map(|s| s.contains(&(hwnd as isize))))
        .unwrap_or(false);
    if already {
        return;
    }
    if let Ok(mut guard) = EXPLORER_ROOTS.write() {
        let set = guard.get_or_insert_with(HashSet::new);
        set.retain(|&h| unsafe { IsWindow(h as HWND) } != 0);
        set.insert(hwnd as isize);
    }
}

fn classify_theme(class_list: *const u16) -> ThemeClass {
    if class_list.is_null() {
        return ThemeClass::Other;
    }
    let mut len = 0usize;
    unsafe {
        while len < 128 && *class_list.add(len) != 0 {
            len += 1;
        }
    }
    let text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(class_list, len) })
        .to_ascii_lowercase();
    if text.contains("header") {
        ThemeClass::Header
    } else if text.contains("scrollbar") {
        ThemeClass::ScrollBar
    } else if text.contains("treeview") {
        ThemeClass::TreeView
    } else if text.contains("itemsview") {
        ThemeClass::ItemsView
    } else if text.contains("listview") {
        ThemeClass::ListView
    } else if text.contains("rebar") {
        ThemeClass::ReBar
    } else if text.contains("toolbar") {
        ThemeClass::Toolbar
    } else if text.contains("status") {
        ThemeClass::Status
    } else {
        ThemeClass::Other
    }
}

fn query_theme_class(theme: Htheme) -> Option<ThemeClass> {
    if theme == 0 {
        return None;
    }
    let addr = ORIG_GET_THEME_CLASS.load(Ordering::Acquire);
    if addr == 0 {
        return None;
    }
    let get_class: FnGetThemeClass = unsafe { std::mem::transmute(addr) };
    let mut buf = [0u16; 64];
    let hr = unsafe { get_class(theme, buf.as_mut_ptr(), (buf.len() - 1) as i32) };
    (hr >= 0).then(|| classify_theme(buf.as_ptr()))
}

fn record_theme(hwnd: HWND, handle: Htheme, class_list: *const u16) {
    if handle == 0 || !ipc::is_explorer_active_fast() {
        return;
    }
    let kind = classify_theme(class_list);
    if let Ok(mut guard) = THEME_MAP.write() {
        guard
            .get_or_insert_with(ThemeRegistry::default)
            .record_open(handle, kind);
    }
    if !hwnd.is_null()
        && matches!(
            kind,
            ThemeClass::Header
                | ThemeClass::ScrollBar
                | ThemeClass::TreeView
                | ThemeClass::ItemsView
                | ThemeClass::ListView
        )
        && !explorer_ui::is_tracked_child(hwnd)
        && let Some(root) = explorer_root_of(hwnd)
    {
        explorer_ui::schedule_rescan_for_root(root);
    }
}

fn theme_kind(handle: Htheme) -> Option<ThemeClass> {
    if let Some(kind) = THEME_MAP
        .read()
        .ok()
        .and_then(|guard| guard.as_ref().and_then(|r| r.lookup(handle)))
    {
        return (kind != ThemeClass::Other).then_some(kind);
    }
    let live = query_theme_class(handle)?;
    if let Ok(mut guard) = THEME_MAP.write() {
        guard
            .get_or_insert_with(ThemeRegistry::default)
            .insert_live(handle, live);
    }
    (live != ThemeClass::Other).then_some(live)
}

fn is_cabinet_hwnd(hwnd: HWND) -> bool {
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

fn explorer_root_of(wnd: HWND) -> Option<HWND> {
    if wnd.is_null() {
        return None;
    }
    let root = unsafe { GetAncestor(wnd, GA_ROOT) };
    let target = if root.is_null() { wnd } else { root };
    let target_id = target as isize;
    if LAST_EXPLORER_ROOT.with(|c| c.get() == target_id) {
        return Some(target);
    }
    if let Ok(guard) = EXPLORER_ROOTS.read()
        && guard.as_ref().is_some_and(|set| set.contains(&target_id))
    {
        LAST_EXPLORER_ROOT.with(|c| c.set(target_id));
        return Some(target);
    }
    if LAST_NON_EXPLORER_ROOT.with(|c| c.get() == target_id) {
        return None;
    }
    if is_cabinet_hwnd(target) {
        register_explorer_root(target);
        return Some(target);
    }
    LAST_NON_EXPLORER_ROOT.with(|c| c.set(target_id));
    None
}

fn is_explorer_hwnd_fast(wnd: HWND) -> bool {
    explorer_root_of(wnd).is_some()
}

fn is_explorer_dc(hdc: HDC) -> bool {
    if hdc.is_null() {
        return false;
    }
    let wnd = unsafe { WindowFromDC(hdc) };
    if !wnd.is_null() {
        return is_explorer_hwnd_fast(wnd);
    }
    if IN_EXPLORER_PAINT.with(|c| c.get() > 0) {
        return true;
    }
    let dc_val = hdc as usize;
    BP_EXPLORER_DCS.with(|list| list.borrow().iter().any(|&(_, d)| d == dc_val))
}

fn live_explorer_thread_root() -> Option<HWND> {
    let mut root = EXPLORER_THREAD_ROOT.with(|c| c.get()) as HWND;
    if root.is_null() || unsafe { IsWindow(root) } == 0 {
        root = explorer_ui::find_thread_cabinet_except(std::ptr::null_mut());
        if !root.is_null() {
            set_explorer_thread_root(root);
        }
    }
    (!root.is_null() && unsafe { IsWindow(root) } != 0).then_some(root)
}

fn is_explorer_dc_for(hdc: HDC, kind: ThemeClass) -> bool {
    if is_explorer_dc(hdc) {
        return true;
    }
    kind == ThemeClass::ItemsView
        && unsafe { WindowFromDC(hdc) }.is_null()
        && live_explorer_thread_root().is_some()
}

unsafe extern "system" fn hook_open_theme_data(hwnd: HWND, class_list: *const u16) -> Htheme {
    crate::guard(0, || {
        let orig = ORIG_OPEN_THEME.load(Ordering::Acquire);
        if orig == 0 {
            return 0;
        }
        let f: FnOpenThemeData = unsafe { std::mem::transmute(orig) };
        let h = unsafe { f(hwnd, class_list) };
        record_theme(hwnd, h, class_list);
        h
    })
}

unsafe extern "system" fn hook_open_theme_data_ex(
    hwnd: HWND,
    class_list: *const u16,
    flags: u32,
) -> Htheme {
    crate::guard(0, || {
        let orig = ORIG_OPEN_THEME_EX.load(Ordering::Acquire);
        if orig == 0 {
            return 0;
        }
        let f: FnOpenThemeDataEx = unsafe { std::mem::transmute(orig) };
        let h = unsafe { f(hwnd, class_list, flags) };
        record_theme(hwnd, h, class_list);
        h
    })
}

unsafe extern "system" fn hook_open_theme_data_for_dpi(
    hwnd: HWND,
    class_list: *const u16,
    dpi: u32,
) -> Htheme {
    crate::guard(0, || {
        let orig = ORIG_OPEN_THEME_FOR_DPI.load(Ordering::Acquire);
        if orig == 0 {
            return 0;
        }
        let f: FnOpenThemeDataForDpi = unsafe { std::mem::transmute(orig) };
        let h = unsafe { f(hwnd, class_list, dpi) };
        record_theme(hwnd, h, class_list);
        h
    })
}

unsafe extern "system" fn hook_close_theme_data(theme: Htheme) -> HRESULT {
    crate::guard(S_OK, || {
        let orig = ORIG_CLOSE_THEME.load(Ordering::Acquire);
        if orig == 0 {
            return S_OK;
        }
        let f: FnCloseThemeData = unsafe { std::mem::transmute(orig) };
        let hr = unsafe { f(theme) };
        let tracked = THEME_MAP
            .read()
            .ok()
            .and_then(|guard| guard.as_ref().map(|r| r.contains(theme)))
            .unwrap_or(false);
        if tracked {
            let has_api = ORIG_GET_THEME_CLASS.load(Ordering::Acquire) != 0;
            let live = if has_api {
                query_theme_class(theme)
            } else {
                None
            };
            if let Ok(mut guard) = THEME_MAP.write()
                && let Some(reg) = guard.as_mut()
            {
                reg.record_close(theme, live, has_api);
            }
        }
        hr
    })
}

unsafe extern "system" fn hook_begin_buffered_paint(
    hdc_target: HDC,
    prc_target: *const RECT,
    dw_format: i32,
    p_paint_params: *const c_void,
    phdc: *mut HDC,
) -> Hpaintbuffer {
    crate::guard(0, || {
        let orig = ORIG_BEGIN_BP.load(Ordering::Acquire);
        if orig == 0 {
            return 0;
        }
        let f: FnBeginBufferedPaint = unsafe { std::mem::transmute(orig) };
        let explorer = ipc::is_explorer_active_fast() && is_explorer_dc(hdc_target);
        let buf = unsafe { f(hdc_target, prc_target, dw_format, p_paint_params, phdc) };
        if buf != 0 && explorer && !phdc.is_null() {
            let dc = unsafe { *phdc };
            if !dc.is_null() {
                BP_EXPLORER_DCS.with(|list| {
                    let mut list = list.borrow_mut();
                    if list.len() >= 64 {
                        list.clear();
                    }
                    list.push((buf, dc as usize));
                });
            }
        }
        buf
    })
}

unsafe extern "system" fn hook_end_buffered_paint(
    h_buffered_paint: Hpaintbuffer,
    update_target: BOOL,
) -> HRESULT {
    crate::guard(S_OK, || {
        BP_EXPLORER_DCS.with(|list| {
            let mut list = list.borrow_mut();
            if let Some(pos) = list.iter().position(|&(b, _)| b == h_buffered_paint) {
                list.swap_remove(pos);
            }
        });
        let orig = ORIG_END_BP.load(Ordering::Acquire);
        if orig == 0 {
            return S_OK;
        }
        let f: FnEndBufferedPaint = unsafe { std::mem::transmute(orig) };
        unsafe { f(h_buffered_paint, update_target) }
    })
}

// Сигнатура UxTheme BeginBufferedAnimation фиксирована ABI (8 параметров).
#[allow(clippy::too_many_arguments)]
unsafe extern "system" fn hook_begin_buffered_animation(
    hwnd: HWND,
    hdc_target: HDC,
    prc_target: *const RECT,
    dw_format: i32,
    p_paint_params: *const c_void,
    p_animation_params: *const c_void,
    phdc_from: *mut HDC,
    phdc_to: *mut HDC,
) -> Hpaintbuffer {
    crate::guard(0, || {
        let orig = ORIG_BEGIN_BA.load(Ordering::Acquire);
        if orig == 0 {
            return 0;
        }
        let f: FnBeginBufferedAnimation = unsafe { std::mem::transmute(orig) };
        let explorer = ipc::is_explorer_active_fast()
            && (is_explorer_hwnd_fast(hwnd) || is_explorer_dc(hdc_target));
        let anim = unsafe {
            f(
                hwnd,
                hdc_target,
                prc_target,
                dw_format,
                p_paint_params,
                p_animation_params,
                phdc_from,
                phdc_to,
            )
        };
        if anim != 0 && explorer {
            BP_EXPLORER_DCS.with(|list| {
                let mut list = list.borrow_mut();
                if list.len() >= 64 {
                    list.clear();
                }
                for out_ptr in [phdc_from, phdc_to] {
                    if !out_ptr.is_null() {
                        let dc = unsafe { *out_ptr };
                        if !dc.is_null() {
                            list.push((anim, dc as usize));
                        }
                    }
                }
            });
        }
        anim
    })
}

unsafe extern "system" fn hook_end_buffered_animation(
    h_bp_animation: Hpaintbuffer,
    update_target: BOOL,
) -> HRESULT {
    crate::guard(S_OK, || {
        BP_EXPLORER_DCS.with(|list| {
            list.borrow_mut().retain(|&(b, _)| b != h_bp_animation);
        });
        let orig = ORIG_END_BA.load(Ordering::Acquire);
        if orig == 0 {
            return S_OK;
        }
        let f: FnEndBufferedAnimation = unsafe { std::mem::transmute(orig) };
        unsafe { f(h_bp_animation, update_target) }
    })
}

unsafe extern "system" fn hook_draw_theme_background(
    theme: Htheme,
    hdc: HDC,
    part: i32,
    state: i32,
    rect: *const RECT,
    clip: *const RECT,
) -> HRESULT {
    crate::guard(S_OK, || {
        if ipc::is_explorer_active_fast()
            && !rect.is_null()
            && let Some(kind) = theme_kind(theme)
        {
            let r = unsafe { *rect };
            if try_custom_draw(kind, hdc, part, state, r) {
                return S_OK;
            }
        }
        let orig = ORIG_DRAW_BG.load(Ordering::Acquire);
        if orig == 0 {
            return S_OK;
        }
        let f: FnDrawThemeBackground = unsafe { std::mem::transmute(orig) };
        unsafe { f(theme, hdc, part, state, rect, clip) }
    })
}

unsafe extern "system" fn hook_draw_theme_background_ex(
    theme: Htheme,
    hdc: HDC,
    part: i32,
    state: i32,
    rect: *const RECT,
    opts: *const DtbOpts,
) -> HRESULT {
    crate::guard(S_OK, || {
        if ipc::is_explorer_active_fast()
            && !rect.is_null()
            && let Some(kind) = theme_kind(theme)
        {
            let r = unsafe { *rect };
            if try_custom_draw(kind, hdc, part, state, r) {
                return S_OK;
            }
        }
        let orig = ORIG_DRAW_BG_EX.load(Ordering::Acquire);
        if orig == 0 {
            return S_OK;
        }
        let f: FnDrawThemeBackgroundEx = unsafe { std::mem::transmute(orig) };
        unsafe { f(theme, hdc, part, state, rect, opts) }
    })
}

#[derive(Debug, PartialEq)]
struct RowPaint {
    rgb: u32,
    alpha: u8,
    fluent: bool,
}

fn row_paint(cfg: &ShellConfig, state: i32) -> Option<RowPaint> {
    if cfg.explorer_selection_style == 0 {
        return None;
    }
    match state {
        2 => Some(RowPaint {
            rgb: cfg.explorer_hover_rgb,
            alpha: cfg.explorer_hover_alpha,
            fluent: false,
        }),
        // Selected, selected without focus, hot selected. Disabled (4) stays native.
        3 | 5 | 6 => {
            let alpha = (cfg.explorer_selection_argb >> 24) as u8;
            Some(RowPaint {
                rgb: cfg.explorer_selection_argb & 0xff_ffff,
                alpha,
                fluent: cfg.explorer_selection_style == 1 && alpha != 0,
            })
        }
        _ => None,
    }
}

fn draw_tint(hdc: HDC, rect: RECT, argb: u32) {
    if argb >> 24 == 0 {
        draw::fill_clear(hdc, rect);
    } else {
        draw::draw_pill_clear(
            hdc,
            rect,
            0.0,
            argb & 0xff_ffff,
            (argb >> 24) as u8,
            None,
            None,
        );
    }
}

fn try_custom_draw(kind: ThemeClass, hdc: HDC, part: i32, state: i32, rect: RECT) -> bool {
    let cfg: ShellConfig = ipc::cached_config();
    if cfg.active == 0 || cfg.explorer_enabled == 0 {
        return false;
    }
    if !is_explorer_dc_for(hdc, kind) {
        if matches!(
            kind,
            ThemeClass::Header
                | ThemeClass::TreeView
                | ThemeClass::ItemsView
                | ThemeClass::ListView
                | ThemeClass::ScrollBar
        ) && unsafe { WindowFromDC(hdc) }.is_null()
            && let Some(root) = live_explorer_thread_root()
        {
            explorer_ui::schedule_lazy_rescan(root);
        }
        return false;
    }
    let dark = ipc::is_dark();
    let glass_rgb = if dark { 0x00FF_FFFF } else { 0x0000_0000 };

    match kind {
        ThemeClass::ScrollBar if cfg.explorer_scrollbar != 0 => match part {
            // Arrow buttons, tracks, grippers, sizebox -> полностью прозрачный фон.
            1 | 4..=10 => {
                draw::fill_clear(hdc, rect);
                true
            }
            // Thumb horizontal (2) / vertical (3).
            2 | 3 => {
                if cfg.explorer_scrollbar == 2 {
                    draw::fill_clear(hdc, rect);
                    return true;
                }
                let vert = part == 3;
                let hot = matches!(state, 2 | 3 | 5);
                let thickness = if hot { 7 } else { 4 };
                let alpha = if hot { 190 } else { 115 };
                let thumb = if vert {
                    let w = (rect.right - rect.left).max(1);
                    let x0 = rect.left + ((w - thickness) / 2).max(0);
                    RECT {
                        left: x0,
                        top: rect.top + 2,
                        right: (x0 + thickness).min(rect.right),
                        bottom: (rect.bottom - 2).max(rect.top + 4),
                    }
                } else {
                    let h = (rect.bottom - rect.top).max(1);
                    let y0 = rect.top + ((h - thickness) / 2).max(0);
                    RECT {
                        left: rect.left + 2,
                        top: y0,
                        right: (rect.right - 2).max(rect.left + 4),
                        bottom: (y0 + thickness).min(rect.bottom),
                    }
                };
                draw::fill_clear(hdc, rect);
                draw::draw_pill_clear(
                    hdc,
                    thumb,
                    f32::from(thickness as u8) * 0.5,
                    glass_rgb,
                    alpha,
                    None,
                    None,
                );
                true
            }
            _ => false,
        },
        ThemeClass::Header if cfg.explorer_header_style != 0 => match part {
            0..=3 | 5..=7 => {
                let hot = matches!(state, 2 | 3 | 5 | 6 | 8 | 9);
                if hot {
                    draw::draw_pill_clear(
                        hdc,
                        rect,
                        4.0,
                        cfg.explorer_hover_rgb,
                        cfg.explorer_hover_alpha,
                        None,
                        None,
                    );
                } else if cfg.explorer_header_style == 1 {
                    draw_tint(hdc, rect, cfg.explorer_columns_argb);
                } else {
                    draw::fill_clear(hdc, rect);
                }
                true
            }
            // HP_HEADERSORTARROW = 4
            4 => {
                draw::draw_chevron_over(
                    hdc,
                    rect,
                    state == 1,
                    if dark { 0x00FF_FFFF } else { 0x0020_2020 },
                    210,
                );
                true
            }
            _ => false,
        },
        ThemeClass::TreeView | ThemeClass::ItemsView | ThemeClass::ListView if part == 1 => {
            let Some(paint) = row_paint(&cfg, state) else {
                return false;
            };
            let border = paint
                .fluent
                .then_some((paint.rgb, paint.alpha.saturating_mul(2)));
            let accent = paint.fluent.then_some(paint.rgb);
            draw::draw_pill_clear(hdc, rect, 5.0, paint.rgb, paint.alpha, border, accent);
            true
        }
        ThemeClass::Toolbar if part == 1 && cfg.explorer_command_bar == 1 => {
            let (rgb, alpha) = match state {
                1 => (0, 0),
                2 => (cfg.explorer_hover_rgb, cfg.explorer_hover_alpha),
                3 | 5 | 6 => (
                    cfg.explorer_selection_argb & 0xff_ffff,
                    (cfg.explorer_selection_argb >> 24) as u8,
                ),
                _ => return false,
            };
            draw::draw_pill_clear(hdc, rect, 4.0, rgb, alpha, None, None);
            true
        }
        ThemeClass::ReBar | ThemeClass::Toolbar if part == 0 && cfg.explorer_command_bar == 1 => {
            draw_tint(hdc, rect, cfg.explorer_commands_argb);
            true
        }
        ThemeClass::Status if part == 0 => {
            draw::fill_clear(hdc, rect);
            true
        }
        _ => false,
    }
}

// ---- PE Delay-Load + Regular IAT парсер ----------------------------------------

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ImgDelayDescr {
    pub gr_attrs: u32,
    pub rva_dll_name: u32,
    pub rva_hmod: u32,
    pub rva_iat: u32,
    pub rva_int: u32,
    pub rva_bound_iat: u32,
    pub rva_unload_iat: u32,
    pub dw_time_stamp: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ImageImportDescriptor {
    original_first_thunk: u32,
    time_date_stamp: u32,
    forwarder_chain: u32,
    name: u32,
    first_thunk: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ImageDataDirectory {
    virtual_address: u32,
    size: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ImageExportDirectory {
    characteristics: u32,
    time_date_stamp: u32,
    major_version: u16,
    minor_version: u16,
    name: u32,
    base: u32,
    number_of_functions: u32,
    number_of_names: u32,
    address_of_functions: u32,
    address_of_names: u32,
    address_of_name_ordinals: u32,
}

unsafe fn pe_dirs(base: usize) -> Option<(*const ImageDataDirectory, u32)> {
    let dos = base as *const u8;
    if unsafe { *(dos.cast::<u16>()) } != 0x5A4D {
        return None;
    }
    let e_lfanew = unsafe { *(dos.add(0x3C).cast::<i32>()) };
    if e_lfanew <= 0 || e_lfanew > 0x4000 {
        return None;
    }
    let nt = unsafe { dos.add(e_lfanew as usize) };
    if unsafe { *(nt.cast::<u32>()) } != 0x0000_4550 {
        return None;
    }
    let magic = unsafe { *(nt.add(24).cast::<u16>()) };
    if magic != 0x020B {
        return None;
    }
    let num_rvas = unsafe { *(nt.add(24 + 108).cast::<u32>()) };
    let dirs = unsafe { nt.add(24 + 112).cast::<ImageDataDirectory>() };
    Some((dirs, num_rvas))
}

unsafe fn is_uxtheme_import_name(ptr: *const u8) -> bool {
    if ptr.is_null() {
        return false;
    }
    let mut len = 0usize;
    unsafe {
        while len < 128 && *ptr.add(len) != 0 {
            len += 1;
        }
    }
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
    if bytes.eq_ignore_ascii_case(b"uxtheme.dll") {
        return true;
    }
    let prefix = b"ext-ms-win-uxtheme-";
    bytes.len() > prefix.len() && bytes[..prefix.len()].eq_ignore_ascii_case(prefix)
}

fn hook_target_for_name(name: &str) -> Option<(usize, &AtomicUsize)> {
    match name {
        "OpenThemeData" => Some((hook_open_theme_data as *const () as usize, &ORIG_OPEN_THEME)),
        "OpenThemeDataEx" => Some((
            hook_open_theme_data_ex as *const () as usize,
            &ORIG_OPEN_THEME_EX,
        )),
        "OpenThemeDataForDpi" => Some((
            hook_open_theme_data_for_dpi as *const () as usize,
            &ORIG_OPEN_THEME_FOR_DPI,
        )),
        "CloseThemeData" => Some((
            hook_close_theme_data as *const () as usize,
            &ORIG_CLOSE_THEME,
        )),
        "DrawThemeBackground" => Some((
            hook_draw_theme_background as *const () as usize,
            &ORIG_DRAW_BG,
        )),
        "DrawThemeBackgroundEx" => Some((
            hook_draw_theme_background_ex as *const () as usize,
            &ORIG_DRAW_BG_EX,
        )),
        "BeginBufferedPaint" => Some((
            hook_begin_buffered_paint as *const () as usize,
            &ORIG_BEGIN_BP,
        )),
        "EndBufferedPaint" => Some((hook_end_buffered_paint as *const () as usize, &ORIG_END_BP)),
        "BeginBufferedAnimation" => Some((
            hook_begin_buffered_animation as *const () as usize,
            &ORIG_BEGIN_BA,
        )),
        "EndBufferedAnimation" => Some((
            hook_end_buffered_animation as *const () as usize,
            &ORIG_END_BA,
        )),
        _ => None,
    }
}

fn canonical_hooked_name(name: &str) -> Option<&'static str> {
    match name {
        "OpenThemeData" => Some("OpenThemeData"),
        "OpenThemeDataEx" => Some("OpenThemeDataEx"),
        "OpenThemeDataForDpi" => Some("OpenThemeDataForDpi"),
        "CloseThemeData" => Some("CloseThemeData"),
        "DrawThemeBackground" => Some("DrawThemeBackground"),
        "DrawThemeBackgroundEx" => Some("DrawThemeBackgroundEx"),
        "BeginBufferedPaint" => Some("BeginBufferedPaint"),
        "EndBufferedPaint" => Some("EndBufferedPaint"),
        "BeginBufferedAnimation" => Some("BeginBufferedAnimation"),
        "EndBufferedAnimation" => Some("EndBufferedAnimation"),
        _ => None,
    }
}

fn hook_target_for_ordinal(ordinal: u16) -> Option<(usize, &'static AtomicUsize)> {
    let name = UXTHEME_ORDINALS
        .read()
        .ok()
        .and_then(|guard| guard.as_ref().and_then(|m| m.get(&ordinal).copied()))?;
    hook_target_for_name(name)
}

unsafe fn populate_uxtheme_ordinals(uxtheme: HMODULE) {
    let base = uxtheme as usize;
    let Some((dirs, num_rvas)) = (unsafe { pe_dirs(base) }) else {
        return;
    };
    if num_rvas == 0 {
        return;
    }
    let exp_dir_rva = unsafe { (*dirs).virtual_address };
    if exp_dir_rva == 0 {
        return;
    }
    let exp = unsafe { &*((base + exp_dir_rva as usize) as *const ImageExportDirectory) };
    if exp.number_of_names == 0 || exp.address_of_names == 0 || exp.address_of_name_ordinals == 0 {
        return;
    }
    let names = (base + exp.address_of_names as usize) as *const u32;
    let ords = (base + exp.address_of_name_ordinals as usize) as *const u16;
    let mut map = HashMap::new();
    for i in 0..exp.number_of_names as usize {
        let name_rva = unsafe { *names.add(i) };
        let name_ptr = (base + name_rva as usize) as *const u8;
        let mut len = 0usize;
        unsafe {
            while len < 64 && *name_ptr.add(len) != 0 {
                len += 1;
            }
        }
        if let Ok(name) = std::str::from_utf8(unsafe { std::slice::from_raw_parts(name_ptr, len) })
            && let Some(canon) = canonical_hooked_name(name)
        {
            let ord_idx = unsafe { *ords.add(i) } as u32;
            if let Ok(ord) = u16::try_from(exp.base.saturating_add(ord_idx)) {
                map.insert(ord, canon);
            }
        }
    }
    if let Ok(mut guard) = UXTHEME_ORDINALS.write() {
        *guard = Some(map);
    }
}

unsafe fn patch_slot(slot: *mut usize, new_val: usize) -> Option<usize> {
    let mut old_prot = 0u32;
    if unsafe {
        VirtualProtect(
            slot.cast(),
            size_of::<usize>(),
            PAGE_READWRITE,
            &mut old_prot,
        )
    } == 0
    {
        return None;
    }
    let prev = unsafe { std::ptr::read_volatile(slot) };
    unsafe { std::ptr::write_volatile(slot, new_val) };
    let mut unused = 0u32;
    unsafe { VirtualProtect(slot.cast(), size_of::<usize>(), old_prot, &mut unused) };
    Some(prev)
}

unsafe fn patch_thunk_pairs(
    base: usize,
    int_ptr: *const usize,
    iat_ptr: *mut usize,
    rva_mode: bool,
) -> usize {
    if int_ptr.is_null() || iat_ptr.is_null() {
        return 0;
    }
    let mut patched = 0usize;
    let mut index = 0usize;
    loop {
        let thunk = unsafe { *int_ptr.add(index) };
        if thunk == 0 {
            break;
        }
        let target = if (thunk & (1usize << 63)) != 0 {
            let ord = (thunk & 0xFFFF) as u16;
            hook_target_for_ordinal(ord)
        } else {
            let hint_name = if rva_mode {
                (base + (thunk & 0x7FFF_FFFF)) as *const u8
            } else {
                thunk as *const u8
            };
            let name_ptr = unsafe { hint_name.add(2) };
            let mut len = 0usize;
            unsafe {
                while len < 128 && *name_ptr.add(len) != 0 {
                    len += 1;
                }
            }
            std::str::from_utf8(unsafe { std::slice::from_raw_parts(name_ptr, len) })
                .ok()
                .and_then(hook_target_for_name)
        };
        if let Some((hook_addr, orig_slot)) = target {
            let real = orig_slot.load(Ordering::Acquire);
            if real != 0 {
                let slot = unsafe { iat_ptr.add(index) };
                let current = unsafe { std::ptr::read_volatile(slot) };
                if current != hook_addr
                    && let Some(prev) = unsafe { patch_slot(slot, hook_addr) }
                    && prev != hook_addr
                    && let Ok(mut guard) = PATCHED_SLOTS.lock()
                {
                    record_patched_slot(
                        guard.get_or_insert_with(HashMap::new),
                        base,
                        slot as usize,
                        prev,
                    );
                    patched += 1;
                }
            }
        }
        index += 1;
    }
    patched
}

fn patch_module(module: HMODULE) -> usize {
    if module.is_null() {
        return 0;
    }
    let base = module as usize;
    let Some((dirs, num_rvas)) = (unsafe { pe_dirs(base) }) else {
        return 0;
    };
    let mut patched = 0usize;
    // 1. Standard IAT (DataDirectory[1]).
    if num_rvas > 1 {
        let dir = unsafe { *dirs.add(1) };
        if dir.virtual_address != 0 {
            let mut desc = (base + dir.virtual_address as usize) as *const ImageImportDescriptor;
            loop {
                let entry = unsafe { *desc };
                if entry.name == 0 {
                    break;
                }
                let dll_name = (base + entry.name as usize) as *const u8;
                if unsafe { is_uxtheme_import_name(dll_name) } && entry.original_first_thunk != 0 {
                    patched += unsafe {
                        patch_thunk_pairs(
                            base,
                            (base + entry.original_first_thunk as usize) as *const usize,
                            (base + entry.first_thunk as usize) as *mut usize,
                            true,
                        )
                    };
                }
                desc = unsafe { desc.add(1) };
            }
        }
    }
    // 2. Delay-Load IAT (DataDirectory[13]).
    if num_rvas > 13 {
        let dir = unsafe { *dirs.add(13) };
        if dir.virtual_address != 0 {
            let mut desc = (base + dir.virtual_address as usize) as *const ImgDelayDescr;
            loop {
                let entry = unsafe { *desc };
                if entry.rva_dll_name == 0 {
                    break;
                }
                let rva_mode = (entry.gr_attrs & 1) != 0;
                let ptr_of = |v: u32| -> usize {
                    if rva_mode {
                        base + v as usize
                    } else {
                        v as usize
                    }
                };
                let dll_name = ptr_of(entry.rva_dll_name) as *const u8;
                if unsafe { is_uxtheme_import_name(dll_name) } {
                    patched += unsafe {
                        patch_thunk_pairs(
                            base,
                            ptr_of(entry.rva_int) as *const usize,
                            ptr_of(entry.rva_iat) as *mut usize,
                            rva_mode,
                        )
                    };
                }
                desc = unsafe { desc.add(1) };
            }
        }
    }
    patched
}

fn resolve_uxtheme_originals() -> bool {
    let uxtheme = unsafe { LoadLibraryW(w!("uxtheme.dll")) };
    if uxtheme.is_null() {
        return false;
    }
    unsafe { populate_uxtheme_ordinals(uxtheme) };
    let resolve = |name: &std::ffi::CStr, slot: &AtomicUsize| {
        if slot.load(Ordering::Acquire) == 0
            && let Some(proc) = unsafe { GetProcAddress(uxtheme, name.as_ptr().cast()) }
        {
            slot.store(proc as usize, Ordering::Release);
        }
    };
    resolve(c"OpenThemeData", &ORIG_OPEN_THEME);
    resolve(c"OpenThemeDataEx", &ORIG_OPEN_THEME_EX);
    resolve(c"OpenThemeDataForDpi", &ORIG_OPEN_THEME_FOR_DPI);
    resolve(c"CloseThemeData", &ORIG_CLOSE_THEME);
    resolve(c"DrawThemeBackground", &ORIG_DRAW_BG);
    resolve(c"DrawThemeBackgroundEx", &ORIG_DRAW_BG_EX);
    resolve(c"BeginBufferedPaint", &ORIG_BEGIN_BP);
    resolve(c"EndBufferedPaint", &ORIG_END_BP);
    resolve(c"BeginBufferedAnimation", &ORIG_BEGIN_BA);
    resolve(c"EndBufferedAnimation", &ORIG_END_BA);
    if ORIG_GET_THEME_CLASS.load(Ordering::Acquire) == 0 {
        let open_addr = ORIG_OPEN_THEME.load(Ordering::Acquire);
        let close_addr = ORIG_CLOSE_THEME.load(Ordering::Acquire);
        if open_addr != 0
            && close_addr != 0
            && let Some(proc) = unsafe { GetProcAddress(uxtheme, std::ptr::without_provenance(74)) }
        {
            let get_class: FnGetThemeClass = unsafe { std::mem::transmute(proc) };
            let open_theme: FnOpenThemeData = unsafe { std::mem::transmute(open_addr) };
            let close_theme: FnCloseThemeData = unsafe { std::mem::transmute(close_addr) };
            let probe = unsafe { open_theme(std::ptr::null_mut(), w!("Header")) };
            if probe != 0 {
                let mut buf = [0u16; 64];
                let hr = unsafe { get_class(probe, buf.as_mut_ptr(), (buf.len() - 1) as i32) };
                unsafe {
                    let _ = close_theme(probe);
                }
                if hr >= 0 && classify_theme(buf.as_ptr()) == ThemeClass::Header {
                    ORIG_GET_THEME_CLASS.store(proc as usize, Ordering::Release);
                }
            }
        }
    }
    ORIG_DRAW_BG_EX.load(Ordering::Acquire) != 0
}

fn is_target_explorer_module(mod_name_utf16: &[u16]) -> bool {
    let len = mod_name_utf16
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(mod_name_utf16.len());
    let name = String::from_utf16_lossy(&mod_name_utf16[..len]).to_ascii_lowercase();
    matches!(
        name.as_str(),
        "comctl32.dll"
            | "dui70.dll"
            | "explorerframe.dll"
            | "shell32.dll"
            | "windows.ui.fileexplorer.dll"
            | "windows.fileexplorer.common.dll"
            | "fileexplorerextensions.dll"
    )
}

pub fn install_hooks() -> (bool, usize) {
    let Ok(_op_guard) = HOOK_OP_LOCK.lock() else {
        return (false, 0);
    };
    if !resolve_uxtheme_originals() {
        return (false, 0);
    }
    let mut newly_patched = 0usize;
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, 0) };
    if !snap.is_null() && snap != INVALID_HANDLE_VALUE {
        let mut entry: MODULEENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = size_of::<MODULEENTRY32W>() as u32;
        if unsafe { Module32FirstW(snap, &mut entry) } != 0 {
            loop {
                if is_target_explorer_module(&entry.szModule) {
                    newly_patched += patch_module(entry.hModule);
                }
                if unsafe { Module32NextW(snap, &mut entry) } == 0 {
                    break;
                }
            }
        }
        unsafe { CloseHandle(snap) };
    } else {
        for name in [
            w!("comctl32.dll"),
            w!("DUI70.dll"),
            w!("explorerframe.dll"),
            w!("shell32.dll"),
            w!("Windows.UI.FileExplorer.dll"),
        ] {
            let module = unsafe { GetModuleHandleW(name) };
            if !module.is_null() {
                newly_patched += patch_module(module);
            }
        }
    }
    let hooked = PATCHED_SLOTS
        .lock()
        .is_ok_and(|g| g.as_ref().is_some_and(|slots| !slots.is_empty()));
    HOOKS_INSTALLED.store(hooked, Ordering::Release);
    ipc::set_uxtheme_hooked(hooked);
    (hooked, newly_patched)
}

fn is_module_still_loaded(base: usize) -> bool {
    let mut current: HMODULE = std::ptr::null_mut();
    unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            base as *const u16,
            &mut current,
        ) != 0
            && current as usize == base
    }
}

pub fn uninstall_hooks() {
    let Ok(_op_guard) = HOOK_OP_LOCK.lock() else {
        return;
    };
    HOOKS_INSTALLED.store(false, Ordering::Release);
    if let Ok(mut guard) = PATCHED_SLOTS.lock()
        && let Some(mut slots) = guard.take()
    {
        for (slot_addr, (module_base, orig_val)) in slots.drain() {
            if is_module_still_loaded(module_base) {
                let _ = unsafe { patch_slot(slot_addr as *mut usize, orig_val) };
            }
        }
    }
    clear_theme_cache();
    ipc::set_uxtheme_hooked(false);
}

pub fn is_hooked() -> bool {
    HOOKS_INSTALLED.load(Ordering::Acquire)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn row_colors_follow_independent_opacities_and_leave_disabled_items_native() {
        let mut cfg = ShellConfig {
            explorer_selection_style: 1,
            explorer_selection_argb: 0x4612_3456,
            explorer_hover_rgb: 0x89abcd,
            explorer_hover_alpha: 3,
            ..Default::default()
        };
        assert_eq!(
            row_paint(&cfg, 2),
            Some(RowPaint {
                rgb: 0x89abcd,
                alpha: 3,
                fluent: false
            })
        );
        for state in [3, 5, 6] {
            assert_eq!(
                row_paint(&cfg, state),
                Some(RowPaint {
                    rgb: 0x123456,
                    alpha: 70,
                    fluent: true
                })
            );
        }
        assert_eq!(row_paint(&cfg, 4), None);
        cfg.explorer_selection_argb = 0x123456;
        assert_eq!(
            row_paint(&cfg, 3),
            Some(RowPaint {
                rgb: 0x123456,
                alpha: 0,
                fluent: false
            })
        );
        cfg.explorer_selection_style = 0;
        assert_eq!(row_paint(&cfg, 2), None);
        assert_eq!(row_paint(&cfg, 3), None);
    }

    #[test]
    fn delay_load_descriptor_matches_win64_pe_layout() {
        assert_eq!(size_of::<ImgDelayDescr>(), 32);
        assert_eq!(offset_of!(ImgDelayDescr, rva_dll_name), 4);
        assert_eq!(offset_of!(ImgDelayDescr, rva_iat), 12);
        assert_eq!(offset_of!(ImgDelayDescr, rva_int), 16);
    }

    #[test]
    fn resolves_real_uxtheme_procedures_and_ordinals() {
        assert!(resolve_uxtheme_originals());
        assert_ne!(ORIG_OPEN_THEME.load(Ordering::Acquire), 0);
        assert_ne!(ORIG_DRAW_BG_EX.load(Ordering::Acquire), 0);
        assert_ne!(ORIG_BEGIN_BA.load(Ordering::Acquire), 0);
        assert_ne!(ORIG_END_BA.load(Ordering::Acquire), 0);
        assert!(hook_target_for_name("BeginBufferedAnimation").is_some());
        assert!(hook_target_for_name("EndBufferedAnimation").is_some());
        assert!(
            hook_target_for_ordinal(47).is_some(),
            "UxTheme ordinal #47 (DrawThemeBackgroundEx) must resolve"
        );
    }

    #[test]
    fn shared_theme_handle_survives_first_close_until_last_owner_releases() {
        let mut reg = ThemeRegistry::default();
        reg.record_open(0x10000, ThemeClass::Header);
        reg.record_open(0x10000, ThemeClass::Header);
        reg.record_close(0x10000, Some(ThemeClass::Header), true);
        assert_eq!(reg.lookup(0x10000), Some(ThemeClass::Header));
        reg.record_close(0x10000, None, true);
        assert_eq!(reg.lookup(0x10000), None);

        reg.record_open(0x10001, ThemeClass::ListView);
        reg.record_open(0x10001, ThemeClass::ListView);
        reg.record_close(0x10001, None, false);
        assert_eq!(reg.lookup(0x10001), Some(ThemeClass::ListView));
        reg.record_close(0x10001, None, false);
        assert_eq!(reg.lookup(0x10001), None);

        reg.record_open(0x10002, ThemeClass::Header);
        reg.record_open(0x10002, ThemeClass::Other);
        assert_eq!(reg.lookup(0x10002), Some(ThemeClass::Other));
    }

    #[test]
    fn patched_slots_deduplicate_reloaded_module_entries() {
        let mut map = HashMap::new();
        record_patched_slot(&mut map, 0x1000, 0x1200, 0xAAAA);
        record_patched_slot(&mut map, 0x1000, 0x1200, 0xBBBB);
        assert_eq!(map.len(), 1);
        assert_eq!(map.get(&0x1200), Some(&(0x1000, 0xBBBB)));
        record_patched_slot(&mut map, 0x2000, 0x2200, 0xCCCC);
        assert_eq!(map.len(), 2);
    }

    #[test]
    fn clear_theme_cache_drops_stale_entries() {
        let mut reg = ThemeRegistry::default();
        reg.record_open(0x5555, ThemeClass::Header);
        if let Ok(mut guard) = THEME_MAP.write() {
            *guard = Some(reg);
        }
        clear_theme_cache();
        assert!(THEME_MAP.read().unwrap().is_none());
    }

    #[test]
    fn get_theme_class_resolves_live_shared_uxtheme_handles() {
        assert!(resolve_uxtheme_originals());
        let open: FnOpenThemeData =
            unsafe { std::mem::transmute(ORIG_OPEN_THEME.load(Ordering::Acquire)) };
        let close: FnCloseThemeData =
            unsafe { std::mem::transmute(ORIG_CLOSE_THEME.load(Ordering::Acquire)) };
        let probe = unsafe { open(std::ptr::null_mut(), w!("Header")) };
        if probe == 0 {
            return; // no active visual theme in headless CI session
        }
        unsafe {
            let _ = close(probe);
        }
        assert_ne!(ORIG_GET_THEME_CLASS.load(Ordering::Acquire), 0);
        for (name, expected) in [
            (w!("Header"), ThemeClass::Header),
            (w!("ListView"), ThemeClass::ListView),
        ] {
            let h1 = unsafe { open(std::ptr::null_mut(), name) };
            let h2 = unsafe { open(std::ptr::null_mut(), name) };
            assert_ne!(h1, 0);
            assert_eq!(h1, h2);
            unsafe {
                let _ = close(h1);
            }
            assert_eq!(query_theme_class(h2), Some(expected));
            unsafe {
                let _ = close(h2);
            }
            assert_eq!(query_theme_class(h2), None);
        }
        for (name, expected) in [
            (w!("DarkMode_ItemsView::Header"), ThemeClass::Header),
            (w!("DarkMode_ItemsView::ListView"), ThemeClass::ListView),
        ] {
            let h1 = unsafe { open(std::ptr::null_mut(), name) };
            if h1 == 0 {
                continue;
            }
            let h2 = unsafe { open(std::ptr::null_mut(), name) };
            assert_eq!(h1, h2);
            unsafe {
                let _ = close(h1);
            }
            assert_eq!(query_theme_class(h2), Some(expected));
            unsafe {
                let _ = close(h2);
            }
            assert_eq!(query_theme_class(h2), None);
        }
    }
}
