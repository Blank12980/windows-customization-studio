//! Сабклассинг дочерних окон Проводника (`CabinetWClass`, `SysHeader32`, `ScrollBar`,
//! `SysTreeView32`) строго на их родном UI-потоке.
//!
//! Исправляет:
//! - чёрный/непрозрачный фон панели заголовков колонок (`SysHeader32`), резкие границы
//!   и обрезанный шеврон сортировки;
//! - полосы прокрутки `ScrollBar` (список файлов) и неклиентскую полосу прокрутки
//!   дерева навигации `SysTreeView32` — рисует тонкий Fluent-ползунок поверх прозрачного трека;
//! - автоматически подхватывает новые вкладки при их создании внутри `CabinetWClass`.

use crate::draw::{self, Canvas32};
use crate::hooks;
use crate::ipc::{self, ShellConfig};
use std::cell::Cell;
use std::collections::HashSet;
use std::ffi::c_void;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock, RwLock};
use windows_sys::Win32::Foundation::{COLORREF, HWND, LPARAM, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Threading::GetCurrentThreadId;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetCapture, ReleaseCapture, SetCapture, TME_LEAVE, TRACKMOUSEEVENT, TrackMouseEvent,
};
use windows_sys::Win32::UI::WindowsAndMessaging::*;
use windows_sys::core::{BOOL, HRESULT, w};

const SUBCLASS_CABINET: usize = 0x5441_4B01;
const SUBCLASS_HEADER: usize = 0x5441_4B02;
const SUBCLASS_SCROLLBAR: usize = 0x5441_4B03;
const SUBCLASS_TREEVIEW: usize = 0x5441_4B04;
const SUBCLASS_FILES: usize = 0x5441_4B05;

const HDM_GETITEMCOUNT: u32 = 0x1200;
const HDM_HITTEST: u32 = 0x1206;
const HDM_GETITEMRECT: u32 = 0x1207;
const HDM_GETITEMW: u32 = 0x120B;
const HDI_TEXT: u32 = 0x0002;
const HDI_FORMAT: u32 = 0x0004;
const HDF_RIGHT: i32 = 0x0001;
const HDF_CENTER: i32 = 0x0002;
const HDF_SORTDOWN: i32 = 0x0200;
const HDF_SORTUP: i32 = 0x0400;

const DTT_TEXTCOLOR: u32 = 1;
const DTT_COMPOSITED: u32 = 1 << 13;
const WM_MOUSELEAVE: u32 = 0x02A3;
const WM_NCMOUSELEAVE: u32 = 0x02A2;
const WM_POINTERUPDATE: u32 = 0x0245;
const WM_POINTERDOWN: u32 = 0x0246;
const WM_POINTERUP: u32 = 0x0247;
const SBM_SETRANGE: u32 = 0x00E2;
const SBM_ENABLE_ARROWS: u32 = 0x00E4;
const SBM_SETRANGEREDRAW: u32 = 0x00E6;
const OBJID_VSCROLL_ID: i32 = -5;
const STATE_SYSTEM_UNAVAILABLE: u32 = 0x0000_0001;
const STATE_SYSTEM_INVISIBLE: u32 = 0x0000_8000;

type FnSubclassProc = unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM, usize, usize) -> isize;
type FnSetWindowSubclass = unsafe extern "system" fn(HWND, FnSubclassProc, usize, usize) -> BOOL;
type FnRemoveWindowSubclass = unsafe extern "system" fn(HWND, FnSubclassProc, usize) -> BOOL;
type FnDefSubclassProc = unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> isize;

type FnOpenThemeData = unsafe extern "system" fn(HWND, *const u16) -> isize;
type FnCloseThemeData = unsafe extern "system" fn(isize) -> HRESULT;
type FnDrawThemeTextEx = unsafe extern "system" fn(
    isize,
    HDC,
    i32,
    i32,
    *const u16,
    i32,
    u32,
    *mut RECT,
    *const DttOpts,
) -> HRESULT;

#[repr(C)]
struct DttOpts {
    dw_size: u32,
    dw_flags: u32,
    cr_text: COLORREF,
    cr_border: COLORREF,
    cr_shadow: COLORREF,
    i_text_shadow_type: i32,
    pt_shadow_offset: POINT,
    i_border_size: i32,
    i_font_prop_id: i32,
    i_color_prop_id: i32,
    i_state_id: i32,
    f_apply_overlay: BOOL,
    i_glow_size: i32,
    pfn_draw_text_callback: usize,
    l_param: LPARAM,
}

#[repr(C)]
struct HdItemW {
    mask: u32,
    cxy: i32,
    psz_text: *mut u16,
    hbm: isize,
    cch_text_max: i32,
    fmt: i32,
    l_param: LPARAM,
    i_image: i32,
    i_order: i32,
    item_type: u32,
    pv_filter: *mut c_void,
    state: u32,
}

#[repr(C)]
struct HdHitTestInfo {
    pt: POINT,
    flags: u32,
    i_item: i32,
}

struct ComctlApi {
    set: FnSetWindowSubclass,
    remove: FnRemoveWindowSubclass,
    def: FnDefSubclassProc,
}

struct UxThemeTextApi {
    open: FnOpenThemeData,
    close: FnCloseThemeData,
    draw_text_ex: FnDrawThemeTextEx,
}

fn comctl_api() -> Option<&'static ComctlApi> {
    static API: OnceLock<Option<ComctlApi>> = OnceLock::new();
    API.get_or_init(|| unsafe {
        let m = LoadLibraryW(w!("comctl32.dll"));
        if m.is_null() {
            return None;
        }
        let set = GetProcAddress(m, c"SetWindowSubclass".as_ptr().cast())?;
        let remove = GetProcAddress(m, c"RemoveWindowSubclass".as_ptr().cast())?;
        let def = GetProcAddress(m, c"DefSubclassProc".as_ptr().cast())?;
        Some(ComctlApi {
            set: std::mem::transmute::<unsafe extern "system" fn() -> isize, FnSetWindowSubclass>(
                set,
            ),
            remove: std::mem::transmute::<
                unsafe extern "system" fn() -> isize,
                FnRemoveWindowSubclass,
            >(remove),
            def: std::mem::transmute::<unsafe extern "system" fn() -> isize, FnDefSubclassProc>(
                def,
            ),
        })
    })
    .as_ref()
}

fn uxtheme_text_api() -> Option<&'static UxThemeTextApi> {
    static API: OnceLock<Option<UxThemeTextApi>> = OnceLock::new();
    API.get_or_init(|| unsafe {
        let m = LoadLibraryW(w!("uxtheme.dll"));
        if m.is_null() {
            return None;
        }
        let open = GetProcAddress(m, c"OpenThemeData".as_ptr().cast())?;
        let close = GetProcAddress(m, c"CloseThemeData".as_ptr().cast())?;
        let draw_text_ex = GetProcAddress(m, c"DrawThemeTextEx".as_ptr().cast())?;
        Some(UxThemeTextApi {
            open: std::mem::transmute::<unsafe extern "system" fn() -> isize, FnOpenThemeData>(
                open,
            ),
            close: std::mem::transmute::<unsafe extern "system" fn() -> isize, FnCloseThemeData>(
                close,
            ),
            draw_text_ex: std::mem::transmute::<
                unsafe extern "system" fn() -> isize,
                FnDrawThemeTextEx,
            >(draw_text_ex),
        })
    })
    .as_ref()
}

static MSG_SYNC: AtomicU32 = AtomicU32::new(0);
static MSG_UNSUBCLASS: AtomicU32 = AtomicU32::new(0);

pub fn msg_sync() -> u32 {
    let cur = MSG_SYNC.load(Ordering::Acquire);
    if cur != 0 {
        return cur;
    }
    let val = unsafe { RegisterWindowMessageW(w!("TaktShellSync_v1")) };
    MSG_SYNC.store(val, Ordering::Release);
    val
}

pub fn msg_unsubclass() -> u32 {
    let cur = MSG_UNSUBCLASS.load(Ordering::Acquire);
    if cur != 0 {
        return cur;
    }
    let val = unsafe { RegisterWindowMessageW(w!("TaktShellUnsubclass_v1")) };
    MSG_UNSUBCLASS.store(val, Ordering::Release);
    val
}

static EXPLORERS: RwLock<Option<HashSet<isize>>> = RwLock::new(None);
static HEADERS: Mutex<Option<HashSet<isize>>> = Mutex::new(None);
static SCROLLBARS: Mutex<Option<HashSet<isize>>> = Mutex::new(None);
static TREEVIEWS: Mutex<Option<HashSet<isize>>> = Mutex::new(None);
static FILE_VIEWS: Mutex<Option<HashSet<isize>>> = Mutex::new(None);
static RESCAN_PENDING: Mutex<Option<HashSet<isize>>> = Mutex::new(None);
static SYNC_POSTED: Mutex<Option<HashSet<isize>>> = Mutex::new(None);
static ATTACH_EPOCH: AtomicU32 = AtomicU32::new(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScrollHit {
    LineUp,
    PageUp,
    Thumb,
    PageDown,
    LineDown,
}

fn hit_test_scrollbar(
    pt: i32,
    length: i32,
    arrow: i32,
    thumb_top: i32,
    thumb_bottom: i32,
) -> ScrollHit {
    if pt < arrow {
        ScrollHit::LineUp
    } else if pt >= length.saturating_sub(arrow) {
        ScrollHit::LineDown
    } else if pt < thumb_top {
        ScrollHit::PageUp
    } else if pt >= thumb_bottom {
        ScrollHit::PageDown
    } else {
        ScrollHit::Thumb
    }
}

fn compute_drag_pos(
    pt: i32,
    grab_offset: i32,
    track_start: i32,
    travel_px: i32,
    n_min: i32,
    max_pos: i32,
) -> i32 {
    if travel_px <= 0 || max_pos <= n_min {
        return n_min;
    }
    let range = i64::from(max_pos) - i64::from(n_min);
    let travel = i64::from(travel_px);
    let delta = (i64::from(pt) - i64::from(grab_offset) - i64::from(track_start)).clamp(0, travel);
    let pos = i64::from(n_min) + (delta * range + travel / 2) / travel;
    pos.clamp(i64::from(n_min), i64::from(max_pos)) as i32
}

fn make_sb_wparam(code: u32, pos: i32) -> WPARAM {
    ((pos.clamp(0, 0xFFFF) as usize) << 16) | (code as usize & 0xFFFF)
}

#[derive(Clone, Copy)]
enum DragKind {
    Thumb {
        grab_offset: i32,
        track_start: i32,
        travel_px: i32,
        n_min: i32,
        max_pos: i32,
        start_pos: i32,
        last_pos: i32,
    },
    Repeat {
        cmd: u32,
        cursor_axis: i32,
        fast: bool,
    },
}

#[derive(Clone, Copy)]
struct ScrollDrag {
    hwnd: isize,
    vert: bool,
    kind: DragKind,
}

thread_local! {
    static HEADER_THEME_CACHE: Cell<(isize, isize)> = const { Cell::new((0, 0)) };
    static LAST_LAZY_RESCAN: Cell<Option<(isize, std::time::Instant)>> = const { Cell::new(None) };
    static SCROLL_DRAG: Cell<Option<ScrollDrag>> = const { Cell::new(None) };
}

const TIMER_RESCAN_CHILDREN: usize = 0x5441_4B10;
const TIMER_RESCAN_FOLLOWUP: usize = 0x5441_4B11;
const TIMER_SB_REPEAT: usize = 0x5441_4B12;
const TIMER_TV_SB_REPAINT: usize = 0x5441_4B13;

pub fn is_tracked_child(hwnd: HWND) -> bool {
    let key = hwnd as isize;
    if key == 0 {
        return false;
    }
    for slot in [&FILE_VIEWS, &HEADERS, &SCROLLBARS, &TREEVIEWS] {
        if slot
            .lock()
            .ok()
            .is_some_and(|g| g.as_ref().is_some_and(|s| s.contains(&key)))
        {
            return true;
        }
    }
    false
}

pub fn attach_epoch() -> u32 {
    ATTACH_EPOCH.load(Ordering::Acquire)
}

fn is_current_thread_window(hwnd: HWND) -> bool {
    !hwnd.is_null()
        && unsafe { IsWindow(hwnd) } != 0
        && unsafe { GetWindowThreadProcessId(hwnd, null_mut()) == GetCurrentThreadId() }
}

fn sync_status_counts() {
    let ex = EXPLORERS
        .read()
        .ok()
        .and_then(|g| g.as_ref().map(|s| s.len() as u32))
        .unwrap_or(0);
    let count = |slot: &Mutex<Option<HashSet<isize>>>| -> u32 {
        slot.lock()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.len() as u32))
            .unwrap_or(0)
    };
    ipc::set_explorer_counts(ex, count(&HEADERS) + count(&FILE_VIEWS), count(&SCROLLBARS));
}

pub fn is_explorer_attached(cabinet: HWND) -> bool {
    if cabinet.is_null() {
        return false;
    }
    EXPLORERS
        .read()
        .ok()
        .and_then(|g| g.as_ref().map(|s| s.contains(&(cabinet as isize))))
        .unwrap_or(false)
}

fn register_explorer(hwnd: HWND) -> bool {
    if let Ok(mut guard) = EXPLORERS.write() {
        let set = guard.get_or_insert_with(HashSet::new);
        if set.contains(&(hwnd as isize)) {
            return false;
        }
        set.retain(|&h| unsafe { IsWindow(h as HWND) } != 0);
        return set.insert(hwnd as isize);
    }
    false
}

fn remove_explorer(hwnd: HWND) {
    if let Ok(mut guard) = EXPLORERS.write()
        && let Some(set) = guard.as_mut()
    {
        set.remove(&(hwnd as isize));
    }
    if let Ok(mut guard) = RESCAN_PENDING.lock()
        && let Some(set) = guard.as_mut()
    {
        set.remove(&(hwnd as isize));
    }
    sync_status_counts();
}

fn register_in(slot: &Mutex<Option<HashSet<isize>>>, hwnd: HWND) -> bool {
    if let Ok(mut guard) = slot.lock() {
        let set = guard.get_or_insert_with(HashSet::new);
        if set.contains(&(hwnd as isize)) {
            return false;
        }
        set.retain(|&h| unsafe { IsWindow(h as HWND) } != 0);
        return set.insert(hwnd as isize);
    }
    false
}

fn remove_from(slot: &Mutex<Option<HashSet<isize>>>, hwnd: HWND) {
    if let Ok(mut guard) = slot.lock()
        && let Some(set) = guard.as_mut()
    {
        set.remove(&(hwnd as isize));
    }
    sync_status_counts();
}

const fn utf16_lit<const N: usize>(bytes: &[u8; N]) -> [u16; N] {
    let mut out = [0u16; N];
    let mut i = 0;
    while i < N {
        out[i] = bytes[i] as u16;
        i += 1;
    }
    out
}

const CLS_HEADER: [u16; 11] = utf16_lit(b"SysHeader32");
const CLS_SCROLLBAR: [u16; 9] = utf16_lit(b"ScrollBar");
const CLS_TREEVIEW: [u16; 13] = utf16_lit(b"SysTreeView32");
const CLS_DIRECTUI: [u16; 12] = utf16_lit(b"DirectUIHWND");
const CLS_TOOLBAR: [u16; 15] = utf16_lit(b"ToolbarWindow32");
const CLS_REBAR: [u16; 13] = utf16_lit(b"ReBarWindow32");
const CLS_STATUS: [u16; 18] = utf16_lit(b"msctls_statusbar32");

// В новых версиях Проводника виртуальные колонки и строки рисуются в
// буфере DirectUI списка файлов. Внешний DirectUI-контейнер не трогаем.
fn is_file_view(child: HWND) -> bool {
    let mut buf = [0u16; 32];
    let len = unsafe { GetClassNameW(GetParent(child), buf.as_mut_ptr(), buf.len() as i32) };
    len > 0 && buf[..len as usize] == utf16_lit(b"SHELLDLL_DefView")
}

unsafe extern "system" fn files_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    id: usize,
    _data: usize,
) -> isize {
    crate::guard(0, || {
        let Some(api) = comctl_api() else {
            return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
        };
        if msg == WM_NCDESTROY || msg == msg_unsubclass() {
            let root = if msg == WM_NCDESTROY {
                unsafe { GetAncestor(hwnd, GA_ROOT) }
            } else {
                null_mut()
            };
            unsafe { (api.remove)(hwnd, files_proc, id) };
            remove_from(&FILE_VIEWS, hwnd);
            if msg == WM_NCDESTROY {
                if !root.is_null()
                    && root != hwnd
                    && ipc::is_explorer_active_fast()
                    && is_explorer_attached(root)
                {
                    schedule_navigation_rescan(root);
                }
            } else {
                unsafe { InvalidateRect(hwnd, null(), 0) };
                return 0;
            }
        }
        if matches!(
            msg,
            WM_PAINT
                | WM_ERASEBKGND
                | WM_PRINT
                | WM_PRINTCLIENT
                | WM_NCPAINT
                | WM_HSCROLL
                | WM_VSCROLL
                | WM_MOUSEWHEEL
                | WM_MOUSEHWHEEL
                | WM_MOUSEMOVE
                | WM_MOUSELEAVE
                | WM_LBUTTONDOWN
                | WM_LBUTTONUP
                | WM_RBUTTONDOWN
                | WM_MBUTTONDOWN
                | WM_MBUTTONUP
                | WM_KEYDOWN
                | WM_KEYUP
                | WM_CHAR
                | WM_CAPTURECHANGED
                | WM_POINTERUPDATE
                | WM_POINTERDOWN
                | WM_POINTERUP
                | WM_TIMER
                | WM_SETFOCUS
                | WM_KILLFOCUS
                | WM_USER..=0x7FFF
        ) && ipc::is_explorer_active_fast()
        {
            hooks::enter_explorer_paint();
            let result = unsafe { (api.def)(hwnd, msg, wparam, lparam) };
            hooks::leave_explorer_paint();
            if matches!(msg, WM_HSCROLL | WM_VSCROLL) {
                refresh_scrolled_view(hwnd, wparam);
            }
            return result;
        }
        unsafe { (api.def)(hwnd, msg, wparam, lparam) }
    })
}

/// При сдвиге DirectUI может скопировать пиксели без альфы. Запрашиваем
/// обновление только клиентской области списка через обычную очередь WM_PAINT.
fn refresh_scrolled_view(hwnd: HWND, command: WPARAM) {
    if matches!(
        (command & 0xffff) as i32,
        SB_THUMBTRACK | SB_THUMBPOSITION | SB_ENDSCROLL
    ) && ipc::cached_config().explorer_address_glass != 0
    {
        unsafe { InvalidateRect(hwnd, null(), 0) };
    }
}

fn attach_child_hwnd(child: HWND) -> bool {
    if !is_current_thread_window(child) {
        return false;
    }
    let Some(api) = comctl_api() else {
        return false;
    };
    let mut buf = [0u16; 48];
    let len = unsafe { GetClassNameW(child, buf.as_mut_ptr(), buf.len() as i32) };
    if len <= 0 {
        return false;
    }
    let cls = &buf[..len as usize];
    if cls == CLS_HEADER {
        if register_in(&HEADERS, child) {
            unsafe {
                (api.set)(child, header_proc, SUBCLASS_HEADER, u32::MAX as usize);
                InvalidateRect(child, null(), 0);
            }
            return true;
        }
    } else if cls == CLS_SCROLLBAR {
        if register_in(&SCROLLBARS, child) {
            if unsafe { (api.set)(child, scrollbar_proc, SUBCLASS_SCROLLBAR, 0) } == 0 {
                remove_from(&SCROLLBARS, child);
            } else {
                unsafe { InvalidateRect(child, null(), 0) };
                return true;
            }
        }
    } else if cls == CLS_DIRECTUI && is_file_view(child) {
        if register_in(&FILE_VIEWS, child) {
            if unsafe { (api.set)(child, files_proc, SUBCLASS_FILES, 0) } == 0 {
                remove_from(&FILE_VIEWS, child);
            } else {
                if hooks::is_hooked() {
                    // У уже открытой вкладки кэш темы создавался до включения оформления.
                    unsafe {
                        PostMessageW(child, WM_THEMECHANGED, 0, 0);
                    }
                }
                unsafe {
                    InvalidateRect(child, null(), 0);
                }
                return true;
            }
        }
    } else if cls == CLS_TREEVIEW {
        if register_in(&TREEVIEWS, child) {
            if unsafe { (api.set)(child, treeview_proc, SUBCLASS_TREEVIEW, 0) } == 0 {
                remove_from(&TREEVIEWS, child);
            } else {
                if hooks::is_hooked() {
                    unsafe {
                        PostMessageW(child, WM_THEMECHANGED, 0, 0);
                        RedrawWindow(child, null(), null_mut(), RDW_INVALIDATE | RDW_FRAME);
                    }
                }
                return true;
            }
        }
    } else if cls == CLS_DIRECTUI || cls == CLS_TOOLBAR || cls == CLS_REBAR || cls == CLS_STATUS {
        unsafe {
            InvalidateRect(child, null(), 0);
        }
    }
    false
}

fn scan_children(cabinet: HWND) -> bool {
    unsafe extern "system" fn visit_child(child: HWND, lparam: LPARAM) -> BOOL {
        let attached = unsafe { &mut *(lparam as *mut bool) };
        if attach_child_hwnd(child) {
            *attached = true;
        }
        1
    }
    let mut attached_any = false;
    unsafe {
        EnumChildWindows(
            cabinet,
            Some(visit_child),
            (&mut attached_any as *mut bool) as LPARAM,
        )
    };
    attached_any
}

fn schedule_navigation_rescan(cabinet: HWND) {
    schedule_rescan_for_root(cabinet);
    if is_current_thread_window(cabinet) {
        let should_arm = RESCAN_PENDING
            .lock()
            .ok()
            .is_some_and(|mut g| g.get_or_insert_with(HashSet::new).insert(cabinet as isize));
        if should_arm {
            unsafe { SetTimer(cabinet, TIMER_RESCAN_CHILDREN, 120, None) };
        }
        unsafe { SetTimer(cabinet, TIMER_RESCAN_FOLLOWUP, 650, None) };
    }
}

pub fn find_thread_cabinet_except(exclude: HWND) -> HWND {
    struct Search {
        exclude: HWND,
        found: HWND,
    }
    unsafe extern "system" fn visit(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let search = unsafe { &mut *(lparam as *mut Search) };
        if hwnd != search.exclude && crate::is_cabinet_window(hwnd) {
            search.found = hwnd;
            return 0;
        }
        1
    }
    let mut search = Search {
        exclude,
        found: null_mut(),
    };
    unsafe {
        EnumThreadWindows(
            GetCurrentThreadId(),
            Some(visit),
            (&mut search as *mut Search) as LPARAM,
        );
    }
    search.found
}

fn refresh_themes_for_root(root: HWND) {
    for slot in [&FILE_VIEWS, &TREEVIEWS, &HEADERS] {
        let targets = slot
            .lock()
            .ok()
            .and_then(|g| g.as_ref().cloned())
            .unwrap_or_default();
        for handle in targets {
            let child = handle as HWND;
            if unsafe { GetAncestor(child, GA_ROOT) } == root {
                unsafe {
                    PostMessageW(child, WM_THEMECHANGED, 0, 0);
                }
            }
        }
    }
}

pub fn schedule_lazy_rescan(cabinet: HWND) {
    let key = cabinet as isize;
    if key == 0 || unsafe { IsWindow(cabinet) } == 0 {
        return;
    }
    let now = std::time::Instant::now();
    let should_send = LAST_LAZY_RESCAN.with(|cell| {
        let cooled = cell
            .get()
            .is_none_or(|(prev, at)| prev != key || now.duration_since(at).as_millis() >= 300);
        if cooled {
            cell.set(Some((key, now)));
        }
        cooled
    });
    if should_send {
        schedule_rescan_for_root(cabinet);
    }
}

/// Безопасно просит поток окна `cabinet` пересканировать дочерние элементы (без синхронного реентера).
pub fn schedule_rescan_for_root(cabinet: HWND) {
    if cabinet.is_null() || unsafe { IsWindow(cabinet) } == 0 {
        return;
    }
    let should_post = SYNC_POSTED
        .lock()
        .ok()
        .is_some_and(|mut g| g.get_or_insert_with(HashSet::new).insert(cabinet as isize));
    if should_post
        && unsafe { PostMessageW(cabinet, msg_sync(), 0, 0) } == 0
        && let Ok(mut pending) = SYNC_POSTED.lock()
        && let Some(set) = pending.as_mut()
    {
        set.remove(&(cabinet as isize));
    }
}

/// Уже открытое окно может простаивать, не получая сообщений после запуска.
pub fn attach_current_explorers() {
    unsafe extern "system" fn visit(hwnd: HWND, _: LPARAM) -> BOOL {
        if crate::is_cabinet_window(hwnd) && !is_explorer_attached(hwnd) {
            attach_explorer_window(hwnd);
        }
        1
    }
    unsafe {
        EnumThreadWindows(GetCurrentThreadId(), Some(visit), 0);
    }
}

/// Элементы, открытые до готовности темы, обновляем один раз при включении.
pub fn refresh_themes() {
    for slot in [&FILE_VIEWS, &TREEVIEWS] {
        let targets = slot
            .lock()
            .ok()
            .and_then(|g| g.as_ref().cloned())
            .unwrap_or_default();
        for handle in targets {
            unsafe {
                PostMessageW(handle as HWND, WM_THEMECHANGED, 0, 0);
            }
        }
    }
}

/// Подключает сабклассинг ко всем дочерним элементам Проводника на UI-потоке.
pub fn attach_explorer_window(cabinet: HWND) {
    if !is_current_thread_window(cabinet) {
        return;
    }
    let Some(api) = comctl_api() else {
        return;
    };
    hooks::register_explorer_root(cabinet);
    hooks::set_explorer_thread_root(cabinet);
    let _ = msg_sync();
    let _ = msg_unsubclass();
    let is_new = register_explorer(cabinet);
    if is_new {
        if unsafe { (api.set)(cabinet, cabinet_proc, SUBCLASS_CABINET, 0) } == 0 {
            remove_explorer(cabinet);
            return;
        }
        crate::request_hooks_rescan();
        unsafe {
            SetTimer(cabinet, TIMER_RESCAN_CHILDREN, 150, None);
            SetTimer(cabinet, TIMER_RESCAN_FOLLOWUP, 650, None);
        }
    }
    let attached_any = scan_children(cabinet);
    if is_new || attached_any {
        unsafe {
            RedrawWindow(
                cabinet,
                null(),
                null_mut(),
                RDW_INVALIDATE | RDW_FRAME | RDW_ALLCHILDREN,
            );
        }
    }
    sync_status_counts();
}

/// Перерисовывает все отслеженные окна Проводника (вызывается при смене настроек).
pub fn refresh_all_explorers() {
    let handles: Vec<isize> = EXPLORERS
        .read()
        .ok()
        .and_then(|g| g.as_ref().map(|s| s.iter().copied().collect()))
        .unwrap_or_default();
    for handle in handles {
        // Дерево уже отслеживается. Перекраска не требует повторного обхода дочерних окон.
        unsafe {
            RedrawWindow(
                handle as HWND,
                null(),
                null_mut(),
                RDW_INVALIDATE | RDW_FRAME | RDW_ALLCHILDREN,
            );
        }
    }
}

/// Просит все окна Проводника снять сабклассинг (на UI-потоке!).
pub fn unsubclass_all_explorers() {
    ATTACH_EPOCH.fetch_add(1, Ordering::AcqRel);
    let msg = msg_unsubclass();
    let mut targets: HashSet<isize> = EXPLORERS
        .read()
        .ok()
        .and_then(|g| g.as_ref().cloned())
        .unwrap_or_default();
    for slot in [&HEADERS, &SCROLLBARS, &TREEVIEWS, &FILE_VIEWS] {
        if let Ok(guard) = slot.lock()
            && let Some(set) = guard.as_ref()
        {
            targets.extend(set.iter().copied());
        }
    }
    for handle in targets {
        let hwnd = handle as HWND;
        if unsafe { IsWindow(hwnd) } != 0 {
            unsafe { PostMessageW(hwnd, msg, 0, 0) };
        }
    }
}

unsafe extern "system" fn cabinet_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    subclass_id: usize,
    _ref_data: usize,
) -> isize {
    crate::guard(0, || {
        let Some(api) = comctl_api() else {
            return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
        };
        if msg == msg_sync() {
            if let Ok(mut g) = SYNC_POSTED.lock()
                && let Some(set) = g.as_mut()
            {
                set.remove(&(hwnd as isize));
            }
            if ipc::is_explorer_active_fast() {
                attach_explorer_window(hwnd);
            }
            return 0;
        }
        if msg == msg_unsubclass() {
            if let Ok(mut g) = SYNC_POSTED.lock()
                && let Some(set) = g.as_mut()
            {
                set.remove(&(hwnd as isize));
            }
            unsafe extern "system" fn unsub_child(child: HWND, _: LPARAM) -> BOOL {
                if let Some(api) = comctl_api() {
                    unsafe {
                        (api.remove)(child, header_proc, SUBCLASS_HEADER);
                        (api.remove)(child, scrollbar_proc, SUBCLASS_SCROLLBAR);
                        (api.remove)(child, treeview_proc, SUBCLASS_TREEVIEW);
                        (api.remove)(child, files_proc, SUBCLASS_FILES);
                    }
                    remove_from(&HEADERS, child);
                    remove_from(&SCROLLBARS, child);
                    remove_from(&TREEVIEWS, child);
                    remove_from(&FILE_VIEWS, child);
                }
                1
            }
            unsafe {
                KillTimer(hwnd, TIMER_RESCAN_CHILDREN);
                KillTimer(hwnd, TIMER_RESCAN_FOLLOWUP);
                EnumChildWindows(hwnd, Some(unsub_child), 0);
                (api.remove)(hwnd, cabinet_proc, subclass_id);
            }
            hooks::clear_explorer_thread_root(hwnd);
            remove_explorer(hwnd);
            unsafe {
                RedrawWindow(
                    hwnd,
                    null(),
                    null_mut(),
                    RDW_INVALIDATE | RDW_ERASE | RDW_FRAME | RDW_ALLCHILDREN,
                );
            }
            return 0;
        }
        if msg == WM_THEMECHANGED {
            hooks::clear_theme_cache();
            if ipc::is_explorer_active_fast() {
                schedule_navigation_rescan(hwnd);
                refresh_themes_for_root(hwnd);
                crate::xaml_styler::reapply_forced(true, false);
            }
        } else if msg == WM_ACTIVATE && (wparam & 0xFFFF) != 0 && ipc::is_explorer_active_fast() {
            schedule_lazy_rescan(hwnd);
        } else if msg == WM_SETTEXT && ipc::is_explorer_active_fast() {
            schedule_navigation_rescan(hwnd);
        } else if msg == WM_PARENTNOTIFY && (wparam & 0xFFFF) as u32 == WM_CREATE {
            // Сглаживаем всплески создания дочерних окон: одно сканирование через 150 мс.
            let should_arm = RESCAN_PENDING
                .lock()
                .ok()
                .is_some_and(|mut g| g.get_or_insert_with(HashSet::new).insert(hwnd as isize));
            if should_arm {
                unsafe { SetTimer(hwnd, TIMER_RESCAN_CHILDREN, 150, None) };
            }
            unsafe { SetTimer(hwnd, TIMER_RESCAN_FOLLOWUP, 650, None) };
        } else if msg == WM_TIMER && wparam == TIMER_RESCAN_CHILDREN {
            unsafe { KillTimer(hwnd, TIMER_RESCAN_CHILDREN) };
            if let Ok(mut g) = RESCAN_PENDING.lock()
                && let Some(set) = g.as_mut()
            {
                set.remove(&(hwnd as isize));
            }
            if ipc::is_explorer_active_fast() {
                let _ = scan_children(hwnd);
                sync_status_counts();
            }
            return 0;
        } else if msg == WM_TIMER && wparam == TIMER_RESCAN_FOLLOWUP {
            unsafe { KillTimer(hwnd, TIMER_RESCAN_FOLLOWUP) };
            if ipc::is_explorer_active_fast() {
                let attached_any = scan_children(hwnd);
                sync_status_counts();
                if attached_any {
                    unsafe {
                        RedrawWindow(
                            hwnd,
                            null(),
                            null_mut(),
                            RDW_INVALIDATE | RDW_FRAME | RDW_ALLCHILDREN,
                        );
                    }
                }
            }
            return 0;
        } else if msg == WM_NCDESTROY {
            if let Ok(mut g) = SYNC_POSTED.lock()
                && let Some(set) = g.as_mut()
            {
                set.remove(&(hwnd as isize));
            }
            unsafe {
                KillTimer(hwnd, TIMER_RESCAN_CHILDREN);
                KillTimer(hwnd, TIMER_RESCAN_FOLLOWUP);
                (api.remove)(hwnd, cabinet_proc, subclass_id);
            }
            crate::clear_last_seen_cabinet(hwnd);
            hooks::clear_explorer_thread_root(hwnd);
            remove_explorer(hwnd);
        }
        unsafe { (api.def)(hwnd, msg, wparam, lparam) }
    })
}

// ---- SysHeader32 (панель с названиями колонок) ---------------------------------

fn drop_cached_header_theme(hwnd: HWND) {
    HEADER_THEME_CACHE.with(|cell| {
        let (cached_hwnd, htheme) = cell.get();
        if cached_hwnd == hwnd as isize {
            if htheme != 0
                && let Some(api) = uxtheme_text_api()
            {
                unsafe { (api.close)(htheme) };
            }
            cell.set((0, 0));
        }
    });
}

fn cached_header_theme(hwnd: HWND) -> isize {
    let Some(api) = uxtheme_text_api() else {
        return 0;
    };
    HEADER_THEME_CACHE.with(|cell| {
        let (cached_hwnd, htheme) = cell.get();
        if cached_hwnd == hwnd as isize && htheme != 0 {
            return htheme;
        }
        if htheme != 0 {
            unsafe { (api.close)(htheme) };
        }
        let fresh = unsafe { (api.open)(hwnd, w!("Header")) };
        cell.set((hwnd as isize, fresh));
        fresh
    })
}

unsafe extern "system" fn header_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    subclass_id: usize,
    ref_data: usize,
) -> isize {
    crate::guard(0, || {
        let Some(api) = comctl_api() else {
            return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
        };
        if msg == WM_NCDESTROY {
            let root = unsafe { GetAncestor(hwnd, GA_ROOT) };
            drop_cached_header_theme(hwnd);
            unsafe { (api.remove)(hwnd, header_proc, subclass_id) };
            remove_from(&HEADERS, hwnd);
            if !root.is_null()
                && root != hwnd
                && ipc::is_explorer_active_fast()
                && is_explorer_attached(root)
            {
                schedule_navigation_rescan(root);
            }
            return unsafe { (api.def)(hwnd, msg, wparam, lparam) };
        }
        if msg == WM_THEMECHANGED {
            drop_cached_header_theme(hwnd);
        }
        if msg == msg_unsubclass() {
            drop_cached_header_theme(hwnd);
            unsafe {
                (api.remove)(hwnd, header_proc, subclass_id);
                InvalidateRect(hwnd, null(), 1);
            }
            remove_from(&HEADERS, hwnd);
            return 0;
        }
        if !matches!(
            msg,
            WM_ERASEBKGND
                | WM_MOUSEMOVE
                | WM_MOUSELEAVE
                | WM_PAINT
                | WM_CAPTURECHANGED
                | WM_CANCELMODE
                | SBM_SETPOS
                | SBM_SETSCROLLINFO
        ) || !ipc::is_explorer_active_fast()
        {
            return unsafe { (api.def)(hwnd, msg, wparam, lparam) };
        }
        let cfg: ShellConfig = ipc::cached_config();
        let active = cfg.explorer_header_style != 0;
        if !active {
            return unsafe { (api.def)(hwnd, msg, wparam, lparam) };
        }

        match msg {
            WM_ERASEBKGND => return 1,
            WM_MOUSEMOVE => {
                let x = (lparam & 0xFFFF) as i16 as i32;
                let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                let mut hti = HdHitTestInfo {
                    pt: POINT { x, y },
                    flags: 0,
                    i_item: -1,
                };
                let hit = unsafe {
                    SendMessageW(
                        hwnd,
                        HDM_HITTEST,
                        0,
                        (&mut hti as *mut HdHitTestInfo) as LPARAM,
                    )
                } as i32;
                let next_hot = if hit >= 0 {
                    hit as usize
                } else {
                    u32::MAX as usize
                };
                if next_hot != ref_data {
                    unsafe { (api.set)(hwnd, header_proc, subclass_id, next_hot) };
                    unsafe { InvalidateRect(hwnd, null(), 0) };
                }
                if ref_data == u32::MAX as usize && next_hot != u32::MAX as usize {
                    let mut tme = TRACKMOUSEEVENT {
                        cbSize: size_of::<TRACKMOUSEEVENT>() as u32,
                        dwFlags: TME_LEAVE,
                        hwndTrack: hwnd,
                        dwHoverTime: 0,
                    };
                    unsafe { TrackMouseEvent(&mut tme) };
                }
            }
            WM_MOUSELEAVE => {
                if ref_data != u32::MAX as usize {
                    unsafe { (api.set)(hwnd, header_proc, subclass_id, u32::MAX as usize) };
                    unsafe { InvalidateRect(hwnd, null(), 0) };
                }
            }
            WM_PAINT => {
                let hot_idx = if ref_data == u32::MAX as usize {
                    None
                } else {
                    Some(ref_data as i32)
                };
                if paint_header(hwnd, &cfg, hot_idx) {
                    return 0;
                }
            }
            _ => {}
        }
        unsafe { (api.def)(hwnd, msg, wparam, lparam) }
    })
}

fn paint_header(hwnd: HWND, cfg: &ShellConfig, hot_idx: Option<i32>) -> bool {
    let mut rc = RECT::default();
    if unsafe { GetClientRect(hwnd, &mut rc) } == 0 {
        return false;
    }
    let (w, h) = (rc.right - rc.left, rc.bottom - rc.top);
    if w <= 0 || h <= 0 {
        return false;
    }
    let mut ps: PAINTSTRUCT = unsafe { std::mem::zeroed() };
    let hdc = unsafe { BeginPaint(hwnd, &mut ps) };
    if hdc.is_null() {
        return false;
    }

    let drawn = draw::with_scratch(w, h, |canvas| {
        for y in 0..h as usize {
            let row = y * canvas.width as usize * 4;
            canvas.pixels_mut()[row..row + w as usize * 4].fill(0);
        }

        let dark = ipc::is_dark();
        if cfg.explorer_header_style == 1 && cfg.explorer_columns_argb >> 24 != 0 {
            canvas.blend_rect(
                RECT {
                    left: 0,
                    top: 0,
                    right: w,
                    bottom: h,
                },
                cfg.explorer_columns_argb & 0xff_ffff,
                (cfg.explorer_columns_argb >> 24) as u8,
            );
        }
        let hairline_rgb = if dark { 0x00FF_FFFF } else { 0x0000_0000 };
        let hairline_a = if dark { 24 } else { 20 };
        canvas.blend_rect(
            RECT {
                left: 0,
                top: h - 1,
                right: w,
                bottom: h,
            },
            hairline_rgb,
            hairline_a,
        );

        let count = unsafe { SendMessageW(hwnd, HDM_GETITEMCOUNT, 0, 0) } as i32;
        let theme_api = uxtheme_text_api();
        let htheme = cached_header_theme(hwnd);
        let hfont = unsafe { SendMessageW(hwnd, WM_GETFONT, 0, 0) } as HFONT;
        let prev_font = if !hfont.is_null() {
            unsafe { SelectObject(canvas.dc, hfont as HGDIOBJ) }
        } else {
            null_mut()
        };

        let text_color: COLORREF = if dark { 0x00EC_ECEC } else { 0x001E_1E1E };
        let chevron_rgb = if dark { 0x00F5_F5F5 } else { 0x0022_2222 };
        let hover_rgb = cfg.explorer_hover_rgb;

        for idx in 0..count {
            let mut item_rc = RECT::default();
            if unsafe {
                SendMessageW(
                    hwnd,
                    HDM_GETITEMRECT,
                    idx as WPARAM,
                    (&mut item_rc as *mut RECT) as LPARAM,
                )
            } == 0
            {
                continue;
            }
            if item_rc.right <= 0 || item_rc.left >= w {
                continue;
            }
            let mut text_buf = [0u16; 256];
            let mut hd_item = HdItemW {
                mask: HDI_TEXT | HDI_FORMAT,
                cxy: 0,
                psz_text: text_buf.as_mut_ptr(),
                hbm: 0,
                cch_text_max: text_buf.len() as i32,
                fmt: 0,
                l_param: 0,
                i_image: 0,
                i_order: 0,
                item_type: 0,
                pv_filter: null_mut(),
                state: 0,
            };
            if unsafe {
                SendMessageW(
                    hwnd,
                    HDM_GETITEMW,
                    idx as WPARAM,
                    (&mut hd_item as *mut HdItemW) as LPARAM,
                )
            } == 0
            {
                continue;
            }

            if hot_idx == Some(idx) {
                let hover_rc = RECT {
                    left: item_rc.left + 2,
                    top: item_rc.top + 2,
                    right: item_rc.right - 2,
                    bottom: item_rc.bottom - 3,
                };
                canvas.blend_round_rect(hover_rc, 4.0, hover_rgb, cfg.explorer_hover_alpha, None);
            }

            // Тонкий укороченный разделитель колонок (не доходит до краёв -> без сетки).
            if item_rc.right < w - 1 {
                canvas.blend_rect(
                    RECT {
                        left: item_rc.right - 1,
                        top: (item_rc.top + 6).min(item_rc.bottom),
                        right: item_rc.right,
                        bottom: (item_rc.bottom - 6).max(item_rc.top),
                    },
                    hairline_rgb,
                    hairline_a,
                );
            }

            // Шеврон сортировки: аккуратный отступ сверху (никогда не обрезается у верхнего края).
            let sort_up = (hd_item.fmt & HDF_SORTUP) != 0;
            let sort_down = (hd_item.fmt & HDF_SORTDOWN) != 0;
            if sort_up || sort_down {
                let chev_rc = RECT {
                    left: (item_rc.left + item_rc.right) / 2 - 6,
                    top: item_rc.top + 1,
                    right: (item_rc.left + item_rc.right) / 2 + 6,
                    bottom: (item_rc.top + 9).min(item_rc.bottom),
                };
                canvas.draw_chevron(chev_rc, sort_up, chevron_rgb, 210);
            }

            let len = text_buf.iter().position(|&c| c == 0).unwrap_or(0);
            if len > 0 {
                let mut text_rc = RECT {
                    left: item_rc.left + 10,
                    top: item_rc.top + 3,
                    right: (item_rc.right - 8).max(item_rc.left + 10),
                    bottom: item_rc.bottom - 2,
                };
                let align_flag = if (hd_item.fmt & HDF_RIGHT) != 0 {
                    DT_RIGHT
                } else if (hd_item.fmt & HDF_CENTER) != 0 {
                    DT_CENTER
                } else {
                    DT_LEFT
                };
                let flags = align_flag | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX;
                let themed = if let Some(api) = theme_api
                    && htheme != 0
                {
                    let opts = DttOpts {
                        dw_size: size_of::<DttOpts>() as u32,
                        dw_flags: DTT_TEXTCOLOR | DTT_COMPOSITED,
                        cr_text: text_color,
                        cr_border: 0,
                        cr_shadow: 0,
                        i_text_shadow_type: 0,
                        pt_shadow_offset: POINT { x: 0, y: 0 },
                        i_border_size: 0,
                        i_font_prop_id: 0,
                        i_color_prop_id: 0,
                        i_state_id: 0,
                        f_apply_overlay: 0,
                        i_glow_size: 0,
                        pfn_draw_text_callback: 0,
                        l_param: 0,
                    };
                    unsafe {
                        (api.draw_text_ex)(
                            htheme,
                            canvas.dc,
                            1,
                            1,
                            text_buf.as_ptr(),
                            len as i32,
                            flags,
                            &mut text_rc,
                            &opts,
                        ) >= 0
                    }
                } else {
                    false
                };
                if !themed {
                    unsafe {
                        SetBkMode(canvas.dc, TRANSPARENT as i32);
                        SetTextColor(canvas.dc, text_color);
                        DrawTextW(
                            canvas.dc,
                            text_buf.as_ptr(),
                            len as i32,
                            &mut text_rc,
                            flags,
                        );
                    }
                    draw::fix_gdi_text_alpha(canvas, text_rc);
                }
            }
        }

        if !prev_font.is_null() {
            unsafe { SelectObject(canvas.dc, prev_font) };
        }

        unsafe { BitBlt(hdc, 0, 0, w, h, canvas.dc, 0, 0, SRCCOPY) };
    });

    unsafe { EndPaint(hwnd, &ps) };
    drawn.is_some()
}

// ---- ScrollBar (дочернее окно полосы прокрутки списка файлов) ------------------

fn clear_scroll_drag(hwnd: HWND) -> Option<ScrollDrag> {
    let taken = SCROLL_DRAG.with(|cell| {
        cell.get()
            .filter(|d| d.hwnd == hwnd as isize)
            .inspect(|_| cell.set(None))
    });
    if taken.is_some() {
        unsafe { KillTimer(hwnd, TIMER_SB_REPEAT) };
    }
    taken
}

fn set_sb_pos_silent(api: &ComctlApi, hwnd: HWND, pos: i32) {
    let mut si = SCROLLINFO {
        cbSize: size_of::<SCROLLINFO>() as u32,
        fMask: SIF_POS,
        nMin: 0,
        nMax: 0,
        nPage: 0,
        nPos: pos,
        nTrackPos: 0,
    };
    unsafe {
        (api.def)(
            hwnd,
            SBM_SETSCROLLINFO,
            0,
            (&mut si as *mut SCROLLINFO) as LPARAM,
        )
    };
}

fn scrollbar_axis(lparam: LPARAM, vert: bool) -> i32 {
    if vert {
        ((lparam >> 16) & 0xFFFF) as i16 as i32
    } else {
        (lparam & 0xFFFF) as i16 as i32
    }
}

fn cursor_in_client(hwnd: HWND) -> bool {
    let mut pt = POINT::default();
    let mut rc = RECT::default();
    unsafe {
        GetCursorPos(&mut pt) != 0
            && ScreenToClient(hwnd, &mut pt) != 0
            && GetClientRect(hwnd, &mut rc) != 0
            && pt.x >= rc.left
            && pt.x < rc.right
            && pt.y >= rc.top
            && pt.y < rc.bottom
    }
}

unsafe extern "system" fn scrollbar_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    subclass_id: usize,
    ref_data: usize,
) -> isize {
    crate::guard(0, || {
        let Some(api) = comctl_api() else {
            return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
        };
        if msg == WM_NCDESTROY {
            let _ = clear_scroll_drag(hwnd);
            let root = unsafe { GetAncestor(hwnd, GA_ROOT) };
            unsafe { (api.remove)(hwnd, scrollbar_proc, subclass_id) };
            remove_from(&SCROLLBARS, hwnd);
            if !root.is_null()
                && root != hwnd
                && ipc::is_explorer_active_fast()
                && is_explorer_attached(root)
            {
                schedule_navigation_rescan(root);
            }
            return unsafe { (api.def)(hwnd, msg, wparam, lparam) };
        }
        if msg == msg_unsubclass() {
            let _ = clear_scroll_drag(hwnd);
            unsafe {
                (api.remove)(hwnd, scrollbar_proc, subclass_id);
                InvalidateRect(hwnd, null(), 1);
            }
            remove_from(&SCROLLBARS, hwnd);
            return 0;
        }
        if !matches!(
            msg,
            WM_ERASEBKGND
                | WM_MOUSEMOVE
                | WM_MOUSELEAVE
                | WM_LBUTTONDOWN
                | WM_LBUTTONDBLCLK
                | WM_LBUTTONUP
                | WM_TIMER
                | WM_PAINT
                | WM_CAPTURECHANGED
                | WM_CANCELMODE
                | WM_ENABLE
                | SBM_SETPOS
                | SBM_SETSCROLLINFO
                | SBM_SETRANGEREDRAW
                | SBM_ENABLE_ARROWS
        ) || !ipc::is_explorer_active_fast()
        {
            return unsafe { (api.def)(hwnd, msg, wparam, lparam) };
        }
        let cfg: ShellConfig = ipc::cached_config();
        let active = cfg.explorer_scrollbar != 0;
        if !active {
            let _ = clear_scroll_drag(hwnd);
            return unsafe { (api.def)(hwnd, msg, wparam, lparam) };
        }

        match msg {
            WM_ERASEBKGND => return 1,
            WM_LBUTTONDOWN | WM_LBUTTONDBLCLK => {
                let mut rc = RECT::default();
                if unsafe { GetClientRect(hwnd, &mut rc) } == 0 {
                    return 0;
                }
                let (w, h) = (rc.right - rc.left, rc.bottom - rc.top);
                if w <= 0 || h <= 0 {
                    return 0;
                }
                let vert = unsafe { GetWindowLongW(hwnd, GWL_STYLE) } as u32 & 1 != 0 || h > w;
                let mut sbi = SCROLLBARINFO {
                    cbSize: size_of::<SCROLLBARINFO>() as u32,
                    ..Default::default()
                };
                if unsafe { GetScrollBarInfo(hwnd, OBJID_CLIENT, &mut sbi) } == 0 {
                    return 0;
                }
                let mut si = SCROLLINFO {
                    cbSize: size_of::<SCROLLINFO>() as u32,
                    fMask: SIF_RANGE | SIF_PAGE | SIF_POS,
                    ..Default::default()
                };
                if unsafe { GetScrollInfo(hwnd, SB_CTL, &mut si) } == 0 {
                    return 0;
                }
                let page_span = (i64::from(si.nPage) - 1).max(0);
                let max_pos = (i64::from(si.nMax) - page_span)
                    .max(i64::from(si.nMin))
                    .min(i64::from(i32::MAX)) as i32;
                if (sbi.rgstate[0] & (STATE_SYSTEM_INVISIBLE | STATE_SYSTEM_UNAVAILABLE)) != 0
                    || max_pos <= si.nMin
                {
                    return 0;
                }
                let length = if vert { h } else { w };
                let arrow = sbi.dxyLineButton.max(0).min(length / 2);
                let track_start = arrow;
                let track_end = length.saturating_sub(arrow);
                let thumb_top = sbi.xyThumbTop.clamp(track_start, track_end);
                let thumb_bottom = sbi.xyThumbBottom.clamp(thumb_top, track_end);
                let thumb_len = (thumb_bottom - thumb_top).max(0);
                let travel_px = (track_end - track_start - thumb_len).max(0);
                let pt = scrollbar_axis(lparam, vert);
                let hit = hit_test_scrollbar(pt, length, arrow, thumb_top, thumb_bottom);
                let _ = clear_scroll_drag(hwnd);
                match hit {
                    ScrollHit::Thumb => {
                        SCROLL_DRAG.with(|cell| {
                            cell.set(Some(ScrollDrag {
                                hwnd: hwnd as isize,
                                vert,
                                kind: DragKind::Thumb {
                                    grab_offset: pt - thumb_top,
                                    track_start,
                                    travel_px,
                                    n_min: si.nMin,
                                    max_pos,
                                    start_pos: si.nPos,
                                    last_pos: si.nPos,
                                },
                            }));
                        });
                        unsafe {
                            SetCapture(hwnd);
                            (api.set)(hwnd, scrollbar_proc, subclass_id, 1);
                        }
                        paint_scrollbar_now(hwnd, &cfg, true);
                    }
                    ScrollHit::LineUp
                    | ScrollHit::PageUp
                    | ScrollHit::PageDown
                    | ScrollHit::LineDown => {
                        let cmd = match hit {
                            ScrollHit::LineUp => SB_LINEUP,
                            ScrollHit::PageUp => SB_PAGEUP,
                            ScrollHit::PageDown => SB_PAGEDOWN,
                            ScrollHit::LineDown => SB_LINEDOWN,
                            ScrollHit::Thumb => unreachable!(),
                        } as u32;
                        SCROLL_DRAG.with(|cell| {
                            cell.set(Some(ScrollDrag {
                                hwnd: hwnd as isize,
                                vert,
                                kind: DragKind::Repeat {
                                    cmd,
                                    cursor_axis: pt,
                                    fast: false,
                                },
                            }));
                        });
                        unsafe {
                            SetCapture(hwnd);
                            (api.set)(hwnd, scrollbar_proc, subclass_id, 1);
                        }
                        let parent = unsafe { GetParent(hwnd) };
                        let scroll_msg = if vert { WM_VSCROLL } else { WM_HSCROLL };
                        if !parent.is_null() {
                            unsafe {
                                SendMessageW(parent, scroll_msg, cmd as WPARAM, hwnd as LPARAM)
                            };
                        }
                        unsafe { SetTimer(hwnd, TIMER_SB_REPEAT, 320, None) };
                        paint_scrollbar_now(hwnd, &cfg, true);
                    }
                }
                return 0;
            }
            WM_MOUSEMOVE => {
                if let Some(mut drag) =
                    SCROLL_DRAG.with(|cell| cell.get().filter(|d| d.hwnd == hwnd as isize))
                {
                    let pt = scrollbar_axis(lparam, drag.vert);
                    match drag.kind {
                        DragKind::Thumb {
                            grab_offset,
                            track_start,
                            travel_px,
                            n_min,
                            max_pos,
                            start_pos,
                            last_pos,
                        } => {
                            let new_pos = compute_drag_pos(
                                pt,
                                grab_offset,
                                track_start,
                                travel_px,
                                n_min,
                                max_pos,
                            );
                            if new_pos != last_pos {
                                drag.kind = DragKind::Thumb {
                                    grab_offset,
                                    track_start,
                                    travel_px,
                                    n_min,
                                    max_pos,
                                    start_pos,
                                    last_pos: new_pos,
                                };
                                // Обновляем SCROLL_DRAG до SendMessageW из-за синхронного
                                // возврата SBM_SETSCROLLINFO / SBM_SETPOS от родителя.
                                SCROLL_DRAG.with(|cell| cell.set(Some(drag)));
                                set_sb_pos_silent(api, hwnd, new_pos);
                                let parent = unsafe { GetParent(hwnd) };
                                let scroll_msg = if drag.vert { WM_VSCROLL } else { WM_HSCROLL };
                                if !parent.is_null() {
                                    unsafe {
                                        SendMessageW(
                                            parent,
                                            scroll_msg,
                                            make_sb_wparam(SB_THUMBTRACK as u32, new_pos),
                                            hwnd as LPARAM,
                                        );
                                    }
                                }
                                paint_scrollbar_now(hwnd, &cfg, true);
                            }
                        }
                        DragKind::Repeat { cmd, fast, .. } => {
                            drag.kind = DragKind::Repeat {
                                cmd,
                                cursor_axis: pt,
                                fast,
                            };
                            SCROLL_DRAG.with(|cell| cell.set(Some(drag)));
                        }
                    }
                    return 0;
                }
                if ref_data == 0 {
                    unsafe { (api.set)(hwnd, scrollbar_proc, subclass_id, 1) };
                    let mut tme = TRACKMOUSEEVENT {
                        cbSize: size_of::<TRACKMOUSEEVENT>() as u32,
                        dwFlags: TME_LEAVE,
                        hwndTrack: hwnd,
                        dwHoverTime: 0,
                    };
                    unsafe { TrackMouseEvent(&mut tme) };
                }
                paint_scrollbar_now(hwnd, &cfg, true);
                return 0;
            }
            WM_MOUSELEAVE => {
                if ref_data != 0 {
                    unsafe { (api.set)(hwnd, scrollbar_proc, subclass_id, 0) };
                }
                let dragging =
                    SCROLL_DRAG.with(|cell| cell.get().is_some_and(|d| d.hwnd == hwnd as isize));
                if !dragging {
                    paint_scrollbar_now(hwnd, &cfg, false);
                }
                return 0;
            }
            WM_TIMER if wparam == TIMER_SB_REPEAT => {
                if let Some(mut drag) =
                    SCROLL_DRAG.with(|cell| cell.get().filter(|d| d.hwnd == hwnd as isize))
                    && let DragKind::Repeat {
                        cmd,
                        cursor_axis,
                        fast,
                    } = drag.kind
                {
                    if !fast {
                        drag.kind = DragKind::Repeat {
                            cmd,
                            cursor_axis,
                            fast: true,
                        };
                        SCROLL_DRAG.with(|cell| cell.set(Some(drag)));
                        unsafe { SetTimer(hwnd, TIMER_SB_REPEAT, 50, None) };
                    }
                    let mut should_send = true;
                    if cmd == SB_PAGEUP as u32 || cmd == SB_PAGEDOWN as u32 {
                        let mut sbi = SCROLLBARINFO {
                            cbSize: size_of::<SCROLLBARINFO>() as u32,
                            ..Default::default()
                        };
                        if unsafe { GetScrollBarInfo(hwnd, OBJID_CLIENT, &mut sbi) } != 0 {
                            should_send = if cmd == SB_PAGEUP as u32 {
                                cursor_axis < sbi.xyThumbTop
                            } else {
                                cursor_axis >= sbi.xyThumbBottom
                            };
                        }
                    }
                    if should_send {
                        let parent = unsafe { GetParent(hwnd) };
                        let scroll_msg = if drag.vert { WM_VSCROLL } else { WM_HSCROLL };
                        if !parent.is_null() {
                            unsafe {
                                SendMessageW(parent, scroll_msg, cmd as WPARAM, hwnd as LPARAM)
                            };
                        }
                    }
                    paint_scrollbar_now(hwnd, &cfg, true);
                } else {
                    unsafe { KillTimer(hwnd, TIMER_SB_REPEAT) };
                }
                return 0;
            }
            WM_LBUTTONUP => {
                if let Some(drag) = clear_scroll_drag(hwnd) {
                    unsafe { ReleaseCapture() };
                    let parent = unsafe { GetParent(hwnd) };
                    let scroll_msg = if drag.vert { WM_VSCROLL } else { WM_HSCROLL };
                    if !parent.is_null() {
                        if let DragKind::Thumb { last_pos, .. } = drag.kind {
                            unsafe {
                                SendMessageW(
                                    parent,
                                    scroll_msg,
                                    make_sb_wparam(SB_THUMBPOSITION as u32, last_pos),
                                    hwnd as LPARAM,
                                );
                            }
                        }
                        unsafe {
                            SendMessageW(
                                parent,
                                scroll_msg,
                                SB_ENDSCROLL as WPARAM,
                                hwnd as LPARAM,
                            );
                        }
                    }
                    let hovered = cursor_in_client(hwnd);
                    unsafe {
                        (api.set)(hwnd, scrollbar_proc, subclass_id, usize::from(hovered));
                    }
                    paint_scrollbar_now(hwnd, &cfg, hovered);
                    return 0;
                }
            }
            WM_CAPTURECHANGED | WM_CANCELMODE => {
                if let Some(drag) = clear_scroll_drag(hwnd) {
                    let parent = unsafe { GetParent(hwnd) };
                    let scroll_msg = if drag.vert { WM_VSCROLL } else { WM_HSCROLL };
                    if msg == WM_CANCELMODE {
                        unsafe { ReleaseCapture() };
                        if let DragKind::Thumb { start_pos, .. } = drag.kind {
                            set_sb_pos_silent(api, hwnd, start_pos);
                            if !parent.is_null() {
                                unsafe {
                                    SendMessageW(
                                        parent,
                                        scroll_msg,
                                        make_sb_wparam(SB_THUMBTRACK as u32, start_pos),
                                        hwnd as LPARAM,
                                    );
                                }
                            }
                        }
                    }
                    if !parent.is_null() {
                        unsafe {
                            SendMessageW(
                                parent,
                                scroll_msg,
                                SB_ENDSCROLL as WPARAM,
                                hwnd as LPARAM,
                            );
                        }
                    }
                    unsafe { (api.set)(hwnd, scrollbar_proc, subclass_id, 0) };
                    paint_scrollbar_now(hwnd, &cfg, false);
                    return 0;
                }
                let result = unsafe { (api.def)(hwnd, msg, wparam, lparam) };
                paint_scrollbar_now(hwnd, &cfg, false);
                return result;
            }
            SBM_SETSCROLLINFO => {
                let want_redraw = wparam != 0;
                let result = unsafe { (api.def)(hwnd, SBM_SETSCROLLINFO, 0, lparam) };
                if want_redraw {
                    paint_scrollbar_now(hwnd, &cfg, ref_data != 0);
                }
                return result;
            }
            SBM_SETPOS => {
                let want_redraw = lparam != 0;
                let result = unsafe { (api.def)(hwnd, SBM_SETPOS, wparam, 0) };
                if want_redraw {
                    paint_scrollbar_now(hwnd, &cfg, ref_data != 0);
                }
                return result;
            }
            SBM_SETRANGEREDRAW => {
                let result = unsafe { (api.def)(hwnd, SBM_SETRANGE, wparam, lparam) };
                paint_scrollbar_now(hwnd, &cfg, ref_data != 0);
                return result;
            }
            SBM_ENABLE_ARROWS | WM_ENABLE => {
                let result = unsafe { (api.def)(hwnd, msg, wparam, lparam) };
                paint_scrollbar_now(hwnd, &cfg, ref_data != 0);
                return result;
            }
            WM_PAINT if paint_scrollbar_ctl(hwnd, &cfg, ref_data != 0) => {
                return 0;
            }
            _ => {}
        }
        unsafe { (api.def)(hwnd, msg, wparam, lparam) }
    })
}

fn render_scrollbar(
    hwnd: HWND,
    cfg: &ShellConfig,
    hovered: bool,
    blit: impl FnOnce(&Canvas32, i32, i32) -> bool,
) -> bool {
    let mut rc = RECT::default();
    if unsafe { GetClientRect(hwnd, &mut rc) } == 0 {
        return false;
    }
    let (w, h) = (rc.right - rc.left, rc.bottom - rc.top);
    if w <= 0 || h <= 0 {
        return false;
    }
    let mut sbi = SCROLLBARINFO {
        cbSize: size_of::<SCROLLBARINFO>() as u32,
        ..Default::default()
    };
    if cfg.explorer_scrollbar == 1 && unsafe { GetScrollBarInfo(hwnd, OBJID_CLIENT, &mut sbi) } == 0
    {
        return false;
    }
    let vert = unsafe { GetWindowLongW(hwnd, GWL_STYLE) } as u32 & 1 != 0 || h > w;
    let hot = hovered
        || unsafe { GetCapture() } == hwnd
        || SCROLL_DRAG.with(|c| c.get().is_some_and(|d| d.hwnd == hwnd as isize));
    let dark = ipc::is_dark();
    // До BeginPaint можно безопасно отдать отрисовку Windows при отказе буфера.
    draw::with_scratch(w, h, |canvas| {
        canvas.clear_rect_transparent(w, h);
        if cfg.explorer_scrollbar == 1 {
            draw_fluent_thumb(canvas, rc, vert, &sbi, hot, dark);
        }
        blit(canvas, w, h)
    })
    .unwrap_or(false)
}

fn paint_scrollbar_ctl(hwnd: HWND, cfg: &ShellConfig, hovered: bool) -> bool {
    render_scrollbar(hwnd, cfg, hovered, |canvas, w, h| {
        let mut ps = PAINTSTRUCT::default();
        let hdc = unsafe { BeginPaint(hwnd, &mut ps) };
        if hdc.is_null() {
            return false;
        }
        unsafe {
            BitBlt(hdc, 0, 0, w, h, canvas.dc, 0, 0, SRCCOPY);
            EndPaint(hwnd, &ps);
        }
        true
    })
}

fn paint_scrollbar_now(hwnd: HWND, cfg: &ShellConfig, hovered: bool) {
    let _ = render_scrollbar(hwnd, cfg, hovered, |canvas, w, h| {
        let hdc = unsafe { GetDC(hwnd) };
        if hdc.is_null() {
            return false;
        }
        unsafe {
            BitBlt(hdc, 0, 0, w, h, canvas.dc, 0, 0, SRCCOPY);
            ReleaseDC(hwnd, hdc);
            ValidateRect(hwnd, null());
        }
        true
    });
}

// ---- SysTreeView32 (неклиентский скроллбар навигационной панели) --------------

unsafe extern "system" fn treeview_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    subclass_id: usize,
    _ref_data: usize,
) -> isize {
    crate::guard(0, || {
        let Some(api) = comctl_api() else {
            return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
        };
        if msg == WM_NCDESTROY {
            unsafe { KillTimer(hwnd, TIMER_TV_SB_REPAINT) };
            let root = unsafe { GetAncestor(hwnd, GA_ROOT) };
            unsafe { (api.remove)(hwnd, treeview_proc, subclass_id) };
            remove_from(&TREEVIEWS, hwnd);
            if !root.is_null()
                && root != hwnd
                && ipc::is_explorer_active_fast()
                && is_explorer_attached(root)
            {
                schedule_navigation_rescan(root);
            }
            return unsafe { (api.def)(hwnd, msg, wparam, lparam) };
        }
        if msg == msg_unsubclass() {
            unsafe {
                KillTimer(hwnd, TIMER_TV_SB_REPAINT);
                (api.remove)(hwnd, treeview_proc, subclass_id);
                RedrawWindow(hwnd, null(), null_mut(), RDW_INVALIDATE | RDW_FRAME);
            }
            remove_from(&TREEVIEWS, hwnd);
            return 0;
        }
        let paint_or_scroll = matches!(
            msg,
            WM_PAINT
                | WM_ERASEBKGND
                | WM_PRINTCLIENT
                | WM_NCPAINT
                | WM_VSCROLL
                | WM_HSCROLL
                | WM_MOUSEWHEEL
                | WM_SIZE
                | WM_NCMOUSEMOVE
                | WM_NCMOUSELEAVE
                | WM_NCLBUTTONDOWN
                | WM_MOUSEMOVE
                | WM_MOUSELEAVE
                | WM_LBUTTONDOWN
                | WM_LBUTTONUP
                | WM_RBUTTONDOWN
                | WM_MBUTTONDOWN
                | WM_MBUTTONUP
                | WM_KEYDOWN
                | WM_KEYUP
                | WM_CHAR
                | WM_CAPTURECHANGED
                | WM_POINTERUPDATE
                | WM_POINTERDOWN
                | WM_POINTERUP
                | WM_TIMER
                | WM_SETFOCUS
                | WM_KILLFOCUS
        );
        if !paint_or_scroll || !ipc::is_explorer_active_fast() {
            return unsafe { (api.def)(hwnd, msg, wparam, lparam) };
        }
        let cfg: ShellConfig = ipc::cached_config();
        let active = cfg.explorer_scrollbar != 0;

        if msg == WM_TIMER && wparam == TIMER_TV_SB_REPAINT {
            if active {
                paint_treeview_nc_scrollbar(hwnd, &cfg, true);
            }
            return 0;
        }
        if active && msg == WM_NCLBUTTONDOWN && wparam == HTVSCROLL as WPARAM {
            unsafe { SetTimer(hwnd, TIMER_TV_SB_REPAINT, 16, None) };
            hooks::enter_explorer_paint();
            let res = unsafe { (api.def)(hwnd, msg, wparam, lparam) };
            hooks::leave_explorer_paint();
            unsafe { KillTimer(hwnd, TIMER_TV_SB_REPAINT) };
            paint_treeview_nc_scrollbar(hwnd, &cfg, false);
            return res;
        }

        hooks::enter_explorer_paint();
        let res = unsafe { (api.def)(hwnd, msg, wparam, lparam) };
        hooks::leave_explorer_paint();

        if matches!(msg, WM_VSCROLL | WM_HSCROLL) {
            refresh_scrolled_view(hwnd, wparam);
        }
        if active
            && matches!(
                msg,
                WM_NCPAINT
                    | WM_VSCROLL
                    | WM_MOUSEWHEEL
                    | WM_SIZE
                    | WM_NCMOUSEMOVE
                    | WM_NCMOUSELEAVE
                    | WM_CAPTURECHANGED
            )
        {
            let hovered =
                msg == WM_NCMOUSEMOVE || (msg == WM_VSCROLL && unsafe { GetCapture() } == hwnd);
            paint_treeview_nc_scrollbar(hwnd, &cfg, hovered);
        }
        res
    })
}

fn paint_treeview_nc_scrollbar(hwnd: HWND, cfg: &ShellConfig, hovered: bool) {
    let mut sbi = SCROLLBARINFO {
        cbSize: size_of::<SCROLLBARINFO>() as u32,
        ..Default::default()
    };
    if unsafe { GetScrollBarInfo(hwnd, OBJID_VSCROLL_ID, &mut sbi) } == 0 {
        return;
    }
    if (sbi.rgstate[0] & STATE_SYSTEM_INVISIBLE) != 0 {
        return;
    }
    let mut win_rc = RECT::default();
    if unsafe { GetWindowRect(hwnd, &mut win_rc) } == 0 {
        return;
    }
    let bar = RECT {
        left: sbi.rcScrollBar.left - win_rc.left,
        top: sbi.rcScrollBar.top - win_rc.top,
        right: sbi.rcScrollBar.right - win_rc.left,
        bottom: sbi.rcScrollBar.bottom - win_rc.top,
    };
    let (w, h) = (bar.right - bar.left, bar.bottom - bar.top);
    if w <= 0 || h <= 0 {
        return;
    }
    let hdc = unsafe { GetWindowDC(hwnd) };
    if hdc.is_null() {
        return;
    }
    let _ = draw::with_scratch(w, h, |canvas| {
        for y in 0..h as usize {
            let row = y * canvas.width as usize * 4;
            canvas.pixels_mut()[row..row + w as usize * 4].fill(0);
        }
        if cfg.explorer_scrollbar == 1 {
            draw_fluent_thumb(
                canvas,
                RECT {
                    left: 0,
                    top: 0,
                    right: w,
                    bottom: h,
                },
                true,
                &sbi,
                hovered,
                ipc::is_dark(),
            );
        }
        unsafe { BitBlt(hdc, bar.left, bar.top, w, h, canvas.dc, 0, 0, SRCCOPY) };
    });
    unsafe { ReleaseDC(hwnd, hdc) };
}

fn draw_fluent_thumb(
    canvas: &mut Canvas32,
    bounds: RECT,
    vert: bool,
    info: &SCROLLBARINFO,
    hovered: bool,
    dark: bool,
) {
    // Windows учитывает стрелки, DPI и положение при перетаскивании.
    // У горизонтальной полосы эти же поля задают границы по X.
    let length = if vert {
        bounds.bottom - bounds.top
    } else {
        bounds.right - bounds.left
    };
    let start = info.xyThumbTop.max(0);
    let end = info.xyThumbBottom.min(length);
    if end <= start || info.rgstate[0] & STATE_SYSTEM_INVISIBLE != 0 {
        return;
    }
    let thickness = if hovered { 7 } else { 4 };
    let rgb = if dark { 0x00FF_FFFF } else { 0x0000_0000 };
    let alpha = if hovered { 185 } else { 110 };

    let thumb = if vert {
        let w = bounds.right - bounds.left;
        let x0 = bounds.left + ((w - thickness) / 2).max(0);
        RECT {
            left: x0,
            top: bounds.top + start,
            right: (x0 + thickness).min(bounds.right),
            bottom: bounds.top + end,
        }
    } else {
        let h = bounds.bottom - bounds.top;
        let y0 = bounds.top + ((h - thickness) / 2).max(0);
        RECT {
            left: bounds.left + start,
            top: y0,
            right: bounds.left + end,
            bottom: (y0 + thickness).min(bounds.bottom),
        }
    };
    canvas.blend_round_rect(thumb, f32::from(thickness as u8) * 0.5, rgb, alpha, None);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scroll_thumb_paints_only_inside_the_native_hit_area() {
        let mut canvas = Canvas32::new(17, 510).unwrap();
        canvas.clear_rect_transparent(17, 510);
        let info = SCROLLBARINFO {
            xyThumbTop: 17,
            xyThumbBottom: 67,
            ..Default::default()
        };
        let bounds = RECT {
            left: 0,
            top: 0,
            right: 17,
            bottom: 510,
        };
        draw_fluent_thumb(&mut canvas, bounds, true, &info, true, true);
        let pixels = canvas.pixels_mut();
        assert!(pixels[..17 * 17 * 4].iter().all(|&v| v == 0));
        assert_ne!(pixels[(60 * 17 + 8) * 4 + 3], 0);
        assert!(pixels[67 * 17 * 4..].iter().all(|&v| v == 0));
    }

    #[test]
    fn hit_test_scrollbar_identifies_all_five_zones() {
        assert_eq!(hit_test_scrollbar(0, 200, 17, 50, 100), ScrollHit::LineUp);
        assert_eq!(hit_test_scrollbar(16, 200, 17, 50, 100), ScrollHit::LineUp);
        assert_eq!(hit_test_scrollbar(17, 200, 17, 50, 100), ScrollHit::PageUp);
        assert_eq!(hit_test_scrollbar(49, 200, 17, 50, 100), ScrollHit::PageUp);
        assert_eq!(hit_test_scrollbar(50, 200, 17, 50, 100), ScrollHit::Thumb);
        assert_eq!(hit_test_scrollbar(99, 200, 17, 50, 100), ScrollHit::Thumb);
        assert_eq!(
            hit_test_scrollbar(100, 200, 17, 50, 100),
            ScrollHit::PageDown
        );
        assert_eq!(
            hit_test_scrollbar(182, 200, 17, 50, 100),
            ScrollHit::PageDown
        );
        assert_eq!(
            hit_test_scrollbar(183, 200, 17, 50, 100),
            ScrollHit::LineDown
        );
        assert_eq!(
            hit_test_scrollbar(199, 200, 17, 50, 100),
            ScrollHit::LineDown
        );
    }

    #[test]
    fn drag_pos_handles_rounding_clamping_and_large_ranges() {
        assert_eq!(compute_drag_pos(0, 10, 17, 100, 0, 1000), 0);
        assert_eq!(compute_drag_pos(27, 10, 17, 100, 0, 1000), 0);
        assert_eq!(compute_drag_pos(77, 10, 17, 100, 0, 1000), 500);
        assert_eq!(compute_drag_pos(127, 10, 17, 100, 0, 1000), 1000);
        assert_eq!(compute_drag_pos(999, 10, 17, 100, 0, 1000), 1000);
        // Большой диапазон (> 65535) без переполнения и с округлением до ближайшего.
        assert_eq!(compute_drag_pos(67, 0, 17, 100, 0, 200_000), 100_000);
        assert_eq!(compute_drag_pos(117, 0, 17, 100, 0, 200_000), 200_000);
        assert_eq!(compute_drag_pos(50, 0, 17, 0, 5, 100), 5);
        assert_eq!(compute_drag_pos(50, 0, 17, 100, 10, 10), 10);
    }
}
