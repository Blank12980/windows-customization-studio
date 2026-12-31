//! Подложка окон Проводника: цвет, изображение или GIF под прозрачным фоном окна.
//!
//! Механизм подтверждён на Windows 11 26H1 (сборка 28000) и не требует кода внутри
//! `explorer.exe`:
//!
//! 1. Окну Проводника расширяется рамка на всё окно (`DwmExtendFrameIntoClientArea`) и
//!    включается размытие с пустой областью (`DwmEnableBlurBehindWindow`). Проводник уже
//!    рисует фон списка файлов, дерева и строки состояния с нулевой альфой, и DWM
//!    начинает его показывать насквозь: без размытия и без тона, а текст и значки
//!    остаются непрозрачными.
//! 2. Прямо под таким окном Такт держит собственное окно-подложку (`TaktBackdropSurface`)
//!    того же размера. На нём рисуются цвет или картинка. Размытие, затемнение и
//!    прозрачность картинки подготовлены заранее, при показе остаётся масштабирование.
//! 3. За перемещением, размером, порядком окон и сворачиванием Проводника подложка
//!    следует по событиям `WinEvent`, а таймер движка подстраховывает пропущенные.
//!
//! Всё возвращается назад при отключении и выходе: исходный тип подложки окна
//! (Проводник сам ставит «Tabbed») запоминается и восстанавливается.

use crate::background::{self, ImageJob};
use crate::media::{self, Fit, IRect, Look, Media, Prepared};
use crate::profiles;
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::fs;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Graphics::Dwm::{
    DWM_BB_BLURREGION, DWM_BB_ENABLE, DWM_BLURBEHIND, DwmEnableBlurBehindWindow,
    DwmExtendFrameIntoClientArea, DwmGetWindowAttribute, DwmSetWindowAttribute,
};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Accessibility::{HWINEVENTHOOK, SetWinEventHook, UnhookWinEvent};
use windows_sys::Win32::UI::Controls::MARGINS;
use windows_sys::Win32::UI::WindowsAndMessaging::*;
use windows_sys::core::w;

/// Подложке нужно перерисоваться или переехать вслед за окном Проводника.
pub(crate) const MSG_FOLLOW: u32 = WM_APP + 10;
/// Фоновая подготовка изображения закончилась.
pub(crate) const MSG_JOB: u32 = WM_APP + 11;
/// Как часто проверять, пора ли сменить кадр GIF, мс.
pub(crate) const ANIM_POLL_MS: u32 = 25;

const DWMWA_EXTENDED_FRAME_BOUNDS: u32 = 9;
const DWMWA_CLOAKED: u32 = 14;
const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
const DWMWA_BORDER_COLOR: u32 = 34;
const DWMWA_SYSTEMBACKDROP_TYPE: u32 = 38;
const DWMSBT_AUTO: i32 = 0;
const DWMSBT_NONE: i32 = 1;
const DWMWCP_DONOTROUND: i32 = 1;
const DWMWCP_ROUND: i32 = 2;
const DWMWA_COLOR_NONE: u32 = 0xffff_fffe;
/// Тип подложки, который Проводник выставляет сам (Tabbed), если прочитать не удалось.
const EXPLORER_DEFAULT_BACKDROP: i32 = 4;
const SETTLE_TIMER: usize = 1;
const REPAIR_DELAY_MS: u32 = 80;
const SCROLL_CHECK_MS: u32 = 120;
#[cfg(test)]
const SURFACE_CLASS: &str = "TaktBackdropSurface";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Source {
    #[default]
    Color,
    Image,
}

impl Source {
    pub const ALL: [Self; 2] = [Self::Color, Self::Image];

    pub fn label(self) -> &'static str {
        match self {
            Self::Color => "Сплошной цвет",
            Self::Image => "Изображение или GIF",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Attach {
    /// Картинка двигается вместе с окном.
    #[default]
    Window,
    /// Картинка закреплена за монитором, окно показывает её часть, как стекло.
    Screen,
}

impl Attach {
    pub const ALL: [Self; 2] = [Self::Window, Self::Screen];

    pub fn label(self) -> &'static str {
        match self {
            Self::Window => "К окну",
            Self::Screen => "К экрану",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Header {
    /// Заголовок и адресная строка тоже прозрачные.
    #[default]
    Transparent,
    /// Заголовок и адресная строка остаются системными (Mica).
    System,
}

impl Header {
    pub const ALL: [Self; 2] = [Self::Transparent, Self::System];

    pub fn label(self) -> &'static str {
        match self {
            Self::Transparent => "Прозрачный",
            Self::System => "Системный",
        }
    }

    fn backdrop(self) -> i32 {
        match self {
            Self::Transparent => DWMSBT_NONE,
            Self::System => DWMSBT_AUTO,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Settings {
    pub enabled: bool,
    pub source: Source,
    /// Цвет подложки, 0x00RRGGBB.
    pub color: u32,
    /// Путь к изображению или GIF.
    pub image: String,
    pub fit: Fit,
    pub attach: Attach,
    /// Непрозрачность изображения над цветом, %.
    pub image_opacity: u8,
    /// Размытие изображения, 0–100.
    pub blur: u8,
    /// Затемнение, 0–100.
    pub dim: u8,
    /// Цвет затемнения, 0x00RRGGBB.
    pub dim_color: u32,
    pub header: Header,
    /// Проигрывать анимацию GIF. Выключенная показывает первый кадр.
    pub animate: bool,
    /// Прозрачность подложки целиком, %: сквозь неё видно то, что лежит позади
    /// (рабочий стол, другие окна). Отдельно от размытия и затемнения картинки.
    pub see_through: u8,
    /// Размывать то, что видно сквозь прозрачную подложку (только панель и меню).
    pub blur_behind: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enabled: false,
            source: Source::Color,
            color: 0x001c_1c1c,
            image: String::new(),
            fit: Fit::Cover,
            attach: Attach::Window,
            image_opacity: 100,
            blur: 0,
            dim: 35,
            dim_color: 0,
            header: Header::Transparent,
            animate: true,
            see_through: 0,
            blur_behind: false,
        }
    }
}

impl Settings {
    pub fn sanitize(&mut self) {
        self.color &= 0x00ff_ffff;
        self.dim_color &= 0x00ff_ffff;
        self.image_opacity = self.image_opacity.min(100);
        self.blur = self.blur.min(100);
        self.dim = self.dim.min(100);
        self.see_through = self.see_through.min(Self::MAX_SEE_THROUGH);
        self.image = self.image.trim().trim_matches('"').to_string();
    }

    /// Предел прозрачности подложки: на 100% подложки не видно совсем.
    pub const MAX_SEE_THROUGH: u8 = 95;

    /// Непрозрачность подложки в единицах слоя Windows, 0–255.
    pub fn surface_alpha(&self) -> u8 {
        let visible = u32::from(100 - self.see_through.min(Self::MAX_SEE_THROUGH));
        (visible * 255 / 100) as u8
    }

    pub fn look(&self) -> Look {
        Look {
            base: self.color,
            opacity: self.image_opacity,
            blur: self.blur,
            dim: self.dim,
            dim_color: self.dim_color,
        }
    }
}

// ---- вспомогательные обращения к DWM -----------------------------------------

fn dwm_get(hwnd: HWND, attribute: u32) -> Option<i32> {
    let mut value = 0i32;
    let hr = unsafe {
        DwmGetWindowAttribute(
            hwnd,
            attribute as _,
            (&mut value as *mut i32).cast::<c_void>(),
            4,
        )
    };
    (hr >= 0).then_some(value)
}

fn dwm_set(hwnd: HWND, attribute: u32, value: i32) -> bool {
    unsafe {
        DwmSetWindowAttribute(
            hwnd,
            attribute as _,
            (&value as *const i32).cast::<c_void>(),
            4,
        ) >= 0
    }
}

fn extend_frame(hwnd: HWND, all: bool) {
    let value = if all { -1 } else { 0 };
    let margins = MARGINS {
        cxLeftWidth: value,
        cxRightWidth: value,
        cyTopHeight: value,
        cyBottomHeight: value,
    };
    unsafe { DwmExtendFrameIntoClientArea(hwnd, &margins) };
}

/// Пустая область для размытия. DWM обращается к ней после возврата из вызова, поэтому
/// область создаётся один раз и живёт до конца процесса.
fn empty_region() -> HRGN {
    static REGION: OnceLock<isize> = OnceLock::new();
    *REGION.get_or_init(|| unsafe { CreateRectRgn(0, 0, 0, 0) } as isize) as HRGN
}

/// Размытие с пустой областью: окно получает попиксельную прозрачность без размытия.
fn blur_behind_empty(hwnd: HWND, on: bool) {
    let blur = DWM_BLURBEHIND {
        dwFlags: if on {
            DWM_BB_ENABLE | DWM_BB_BLURREGION
        } else {
            DWM_BB_ENABLE
        },
        fEnable: i32::from(on),
        hRgnBlur: if on { empty_region() } else { null_mut() },
        fTransitionOnMaximized: 0,
    };
    unsafe { DwmEnableBlurBehindWindow(hwnd, &blur) };
}

/// Просит окно Проводника перерисоваться целиком. Без этого после смены прозрачности
/// фон остаётся прежним, пока окно само не получит повод для перерисовки.
fn repaint(hwnd: HWND) {
    unsafe {
        RedrawWindow(
            hwnd,
            null(),
            null_mut(),
            RDW_INVALIDATE | RDW_ERASE | RDW_FRAME | RDW_ALLCHILDREN,
        );
    }
}

fn cloaked(hwnd: HWND) -> bool {
    dwm_get(hwnd, DWMWA_CLOAKED).is_some_and(|value| value != 0)
}

/// Видимые границы окна без невидимых полей изменения размера.
fn frame_bounds(hwnd: HWND) -> Option<IRect> {
    let mut rect = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    let hr = unsafe {
        DwmGetWindowAttribute(
            hwnd,
            DWMWA_EXTENDED_FRAME_BOUNDS as _,
            (&mut rect as *mut RECT).cast::<c_void>(),
            size_of::<RECT>() as u32,
        )
    };
    if hr < 0 && unsafe { GetWindowRect(hwnd, &mut rect) } == 0 {
        return None;
    }
    let bounds = IRect::new(rect.left, rect.top, rect.right, rect.bottom);
    (bounds.width() > 0 && bounds.height() > 0).then_some(bounds)
}

pub(crate) fn colorref(rgb: u32) -> u32 {
    ((rgb & 0xff) << 16) | (rgb & 0xff00) | ((rgb >> 16) & 0xff)
}

// ---- готовые кадры как точечные рисунки GDI -----------------------------------

pub(crate) struct DibFrame(HBITMAP);

// SAFETY: DIB принадлежит одному владельцу, при передаче не выбран ни в один
// DC. Поток подготовки отпускает свой DC до отправки. Совместного доступа
// к кадру нет, после передачи GDI использует его только в потоке отрисовки.
unsafe impl Send for DibFrame {}

impl Drop for DibFrame {
    fn drop(&mut self) {
        unsafe { DeleteObject(self.0) };
    }
}

pub(crate) struct Canvas {
    pub width: u32,
    pub height: u32,
    pub frames: Vec<DibFrame>,
    pub delays: Vec<u32>,
}

pub(crate) fn make_canvas(prepared: Prepared) -> Option<Canvas> {
    let expected = (prepared.width as usize)
        .checked_mul(prepared.height as usize)?
        .checked_mul(4)?;
    if expected == 0
        || expected.checked_mul(prepared.frames.len())? > media::FRAME_BUDGET_BYTES
        || prepared.frames.is_empty()
        || prepared.frames.iter().any(|f| f.bgra.len() != expected)
    {
        return None;
    }
    let screen = unsafe { GetDC(null_mut()) };
    if screen.is_null() {
        return None;
    }
    let mut frames = Vec::with_capacity(prepared.frames.len());
    let mut delays = Vec::with_capacity(prepared.frames.len());
    // Исходный буфер освобождается сразу после копирования очередного кадра.
    for frame in prepared.frames {
        let mut info: BITMAPINFO = unsafe { std::mem::zeroed() };
        info.bmiHeader.biSize = size_of::<BITMAPINFOHEADER>() as u32;
        info.bmiHeader.biWidth = prepared.width as i32;
        info.bmiHeader.biHeight = -(prepared.height as i32);
        info.bmiHeader.biPlanes = 1;
        info.bmiHeader.biBitCount = 32;
        info.bmiHeader.biCompression = BI_RGB;
        let mut bits: *mut c_void = null_mut();
        let bitmap =
            unsafe { CreateDIBSection(screen, &info, DIB_RGB_COLORS, &mut bits, null_mut(), 0) };
        if bitmap.is_null() || bits.is_null() {
            if !bitmap.is_null() {
                unsafe { DeleteObject(bitmap) };
            }
            unsafe { ReleaseDC(null_mut(), screen) };
            return None;
        }
        // SAFETY: Кадр из media содержит width × height × 4 байта BGRA. GDI
        // выделил DIB такого же размера, отдельно от буфера кадра.
        unsafe {
            std::ptr::copy_nonoverlapping(frame.bgra.as_ptr(), bits.cast::<u8>(), frame.bgra.len());
        }
        frames.push(DibFrame(bitmap));
        delays.push(frame.delay_ms);
    }
    unsafe { ReleaseDC(null_mut(), screen) };
    Some(Canvas {
        width: prepared.width,
        height: prepared.height,
        frames,
        delays,
    })
}

// ---- состояние отрисовки: им пользуются окна подложек -------------------------

pub(crate) struct PaintState {
    pub canvas: Option<Canvas>,
    pub frame: usize,
    pub fit: Fit,
    pub attach: Attach,
    pub base: u32,
}

impl PaintState {
    pub const fn new() -> Self {
        Self {
            canvas: None,
            frame: 0,
            fit: Fit::Cover,
            attach: Attach::Window,
            base: 0,
        }
    }
}

thread_local! {
    static PAINT: RefCell<PaintState> = const { RefCell::new(PaintState::new()) };
    /// Окна Проводника, за которыми следим; читается из обратного вызова WinEvent.
    static TRACKED: RefCell<HashSet<isize>> = RefCell::new(HashSet::new());
    /// Окна, которые нужно проверить после событий прокрутки или меню.
    static REPAIR: RefCell<HashSet<isize>> = RefCell::new(HashSet::new());
}

static NOTIFY: AtomicIsize = AtomicIsize::new(0);
static FOLLOW_PENDING: AtomicBool = AtomicBool::new(false);

/// Сообщает главному окну, что положение или порядок окон Проводника изменились.
fn request_follow() {
    if !FOLLOW_PENDING.swap(true, Ordering::AcqRel) {
        let notify = NOTIFY.load(Ordering::Relaxed);
        if notify == 0 || unsafe { PostMessageW(notify as HWND, MSG_FOLLOW, 0, 0) } == 0 {
            follow_handled();
        }
    }
}

/// Главное окно обработало запрос: следующий можно отправлять.
pub(crate) fn follow_handled() {
    FOLLOW_PENDING.store(false, Ordering::Release);
}

pub(crate) fn is_cabinet(hwnd: HWND) -> bool {
    const CABINET_CLASS: [u16; 13] = [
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
    let mut buffer = [0u16; 32];
    let len = unsafe { GetClassNameW(hwnd, buffer.as_mut_ptr(), buffer.len() as i32) };
    buffer[..len.max(0) as usize] == CABINET_CLASS
}

fn scroll_control(hwnd: HWND) -> bool {
    let mut class = [0u16; 24];
    let len = unsafe { GetClassNameW(hwnd, class.as_mut_ptr(), class.len() as i32) };
    let name = &class[..len.max(0) as usize];
    name.iter().copied().eq("ScrollBar".encode_utf16())
        || name.iter().copied().eq("SysTreeView32".encode_utf16())
}

/// Проверяется только при событии или по таймеру затронутого окна. Если
/// CAPTUREEND потерян, факт отпускания мыши всё равно остановит проверки.
fn scrolling(target: HWND) -> bool {
    let tid = unsafe { GetWindowThreadProcessId(target, null_mut()) };
    let mut gui = GUITHREADINFO {
        cbSize: size_of::<GUITHREADINFO>() as u32,
        ..Default::default()
    };
    tid != 0
        && unsafe { GetGUIThreadInfo(tid, &mut gui) } != 0
        && !gui.hwndCapture.is_null()
        && unsafe { GetAncestor(gui.hwndCapture, GA_ROOT) } == target
        && scroll_control(gui.hwndCapture)
}

unsafe extern "system" fn win_event(
    _hook: HWINEVENTHOOK,
    event: u32,
    hwnd: HWND,
    object: i32,
    child: i32,
    _thread: u32,
    _time: u32,
) {
    // При перетаскивании захват получает дочерний ScrollBar, а не CabinetWClass.
    // Проверяем корневое окно до фильтра OBJID_WINDOW: у прокрутки свой object id.
    if !hwnd.is_null()
        && matches!(
            event,
            EVENT_SYSTEM_SCROLLINGSTART
                | EVENT_SYSTEM_SCROLLINGEND
                | EVENT_SYSTEM_CAPTURESTART
                | EVENT_SYSTEM_CAPTUREEND
                | EVENT_SYSTEM_MENUEND
                | EVENT_SYSTEM_MOVESIZEEND
        )
    {
        let root = unsafe { GetAncestor(hwnd, GA_ROOT) } as isize;
        if TRACKED.with_borrow(|set| set.contains(&root)) {
            if matches!(event, EVENT_SYSTEM_CAPTURESTART | EVENT_SYSTEM_CAPTUREEND)
                && !scroll_control(hwnd)
            {
                return;
            }
            REPAIR.with_borrow_mut(|set| set.insert(root));
            request_follow();
        }
        return;
    }
    if object != OBJID_WINDOW || child != 0 || hwnd.is_null() {
        return;
    }
    let tracked = TRACKED.with(|set| set.borrow().contains(&(hwnd as isize)));
    if tracked || (event == EVENT_OBJECT_SHOW && is_cabinet(hwnd)) {
        request_follow();
    }
}

// ---- окно-подложка -------------------------------------------------------------

fn register_class() -> bool {
    static READY: OnceLock<bool> = OnceLock::new();
    *READY.get_or_init(|| unsafe {
        let class = WNDCLASSW {
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(surface_proc),
            hInstance: GetModuleHandleW(null()),
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            lpszClassName: w!("TaktBackdropSurface"),
            ..std::mem::zeroed()
        };
        RegisterClassW(&class) != 0
    })
}

unsafe extern "system" fn surface_proc(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match message {
        WM_PAINT => {
            paint(hwnd);
            0
        }
        WM_TIMER if wparam == SETTLE_TIMER => {
            // Таймер отключает refresh по достижении срока. Ранний WM_TIMER
            // или неудачный PostMessage не должны прерывать восстановление.
            request_follow();
            0
        }
        WM_ERASEBKGND => 1,
        // Клики и наведение достаются окну Проводника, лежащему сверху.
        WM_NCHITTEST => HTTRANSPARENT as LRESULT,
        WM_MOUSEACTIVATE => MA_NOACTIVATE as LRESULT,
        _ => unsafe { DefWindowProcW(hwnd, message, wparam, lparam) },
    }
}

struct ScratchDib {
    dc: HDC,
    bitmap: HBITMAP,
    previous: HGDIOBJ,
    width: i32,
    height: i32,
}

impl ScratchDib {
    fn ensure(slot: &mut Option<Self>, template: HDC, width: i32, height: i32) -> Option<HDC> {
        let reuse = slot
            .as_ref()
            .is_some_and(|buf| buf.width == width && buf.height == height);
        if !reuse {
            *slot = None;
            let dc = unsafe { CreateCompatibleDC(template) };
            if dc.is_null() {
                return None;
            }
            let bitmap = unsafe { CreateCompatibleBitmap(template, width, height) };
            if bitmap.is_null() {
                unsafe { DeleteDC(dc) };
                return None;
            }
            let previous = unsafe { SelectObject(dc, bitmap) };
            *slot = Some(Self {
                dc,
                bitmap,
                previous,
                width,
                height,
            });
        }
        slot.as_ref().map(|buf| buf.dc)
    }
}

impl Drop for ScratchDib {
    fn drop(&mut self) {
        unsafe {
            SelectObject(self.dc, self.previous);
            DeleteObject(self.bitmap);
            DeleteDC(self.dc);
        }
    }
}

thread_local! {
    static SCRATCH_DIB: RefCell<Option<ScratchDib>> = const { RefCell::new(None) };
}

fn paint(hwnd: HWND) {
    unsafe {
        let mut ps: PAINTSTRUCT = std::mem::zeroed();
        let hdc = BeginPaint(hwnd, &mut ps);
        if hdc.is_null() {
            return;
        }
        let mut window = RECT {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        GetWindowRect(hwnd, &mut window);
        let (width, height) = (window.right - window.left, window.bottom - window.top);
        if width > 0 && height > 0 {
            let memory = SCRATCH_DIB
                .with(|slot| ScratchDib::ensure(&mut slot.borrow_mut(), hdc, width, height));
            if let Some(memory) = memory {
                let screen = monitor_rect(hwnd);
                PAINT.with(|state| draw(memory, screen, window, &state.borrow()));
                BitBlt(hdc, 0, 0, width, height, memory, 0, 0, SRCCOPY);
            }
        }
        EndPaint(hwnd, &ps);
    }
}

/// Границы монитора, на котором лежит окно.
pub(crate) fn monitor_rect(hwnd: HWND) -> Option<RECT> {
    unsafe {
        let monitor = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
        let mut info: MONITORINFO = std::mem::zeroed();
        info.cbSize = size_of::<MONITORINFO>() as u32;
        (GetMonitorInfoW(monitor, &mut info) != 0).then_some(info.rcMonitor)
    }
}

/// Рисует подложку для окна `window` (экранные координаты) на `memory`: сначала цвет,
/// затем картинка. `screen` нужен только при привязке к экрану.
pub(crate) fn draw(memory: HDC, screen: Option<RECT>, window: RECT, state: &PaintState) {
    let (width, height) = (window.right - window.left, window.bottom - window.top);
    unsafe {
        let brush = CreateSolidBrush(colorref(state.base));
        let area = RECT {
            left: 0,
            top: 0,
            right: width,
            bottom: height,
        };
        FillRect(memory, &area, brush);
        DeleteObject(brush);
        let Some(canvas) = &state.canvas else {
            return;
        };
        let (canvas_size, view) = match state.attach {
            Attach::Window => ((width, height), IRect::new(0, 0, width, height)),
            Attach::Screen => match screen {
                Some(screen) => (
                    (screen.right - screen.left, screen.bottom - screen.top),
                    IRect::new(
                        window.left - screen.left,
                        window.top - screen.top,
                        window.right - screen.left,
                        window.bottom - screen.top,
                    ),
                ),
                None => ((width, height), IRect::new(0, 0, width, height)),
            },
        };
        let fit = if canvas.width == 1 && canvas.height == 1 {
            Fit::Stretch
        } else {
            state.fit
        };
        let parts = media::blits(fit, (canvas.width, canvas.height), canvas_size, view);
        let Some(frame) = canvas.frames.get(state.frame % canvas.frames.len()) else {
            return;
        };
        let source = CreateCompatibleDC(memory);
        let previous = SelectObject(source, frame.0);
        SetStretchBltMode(memory, HALFTONE);
        SetBrushOrgEx(memory, 0, 0, null_mut());
        for part in parts {
            StretchBlt(
                memory,
                part.dst.left,
                part.dst.top,
                part.dst.width(),
                part.dst.height(),
                source,
                part.src.left,
                part.src.top,
                part.src.width(),
                part.src.height(),
                SRCCOPY,
            );
        }
        SelectObject(source, previous);
        DeleteDC(source);
    }
}

struct Surface {
    target: HWND,
    hwnd: HWND,
    /// Тип подложки окна до нашего вмешательства.
    saved_backdrop: i32,
    header: Header,
    rect: Option<IRect>,
    visible: bool,
    rounded: Option<bool>,
    /// Проводник может отрисоваться раньше DWM. Подтверждаем один раз позже,
    /// когда композитор уже успел применить прозрачность.
    settle_due: Option<Instant>,
    /// Было ли окно активным при последнем применении прозрачности.
    active: Option<bool>,
    /// Общая непрозрачность подложки, которую мы выставили окну-подложке.
    alpha: Option<u8>,
    /// Активна ли сейчас наша прозрачная рамка/пустое размытие на окне Проводника.
    glass_applied: bool,
    #[cfg(test)]
    glass_passes: std::cell::Cell<usize>,
}

impl Surface {
    fn create(target: HWND, header: Header, known_original: Option<i32>) -> Option<Self> {
        if !register_class() {
            return None;
        }
        // SAFETY: Класс зарегистрирован, имена статические и оканчиваются NUL.
        // Окну не передаются родитель, меню или указатель на состояние Rust.
        let hwnd = unsafe {
            CreateWindowExW(
                // Слой нужен ради «прозрачности подложки»: сквозь неё виден рабочий стол.
                WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_LAYERED,
                w!("TaktBackdropSurface"),
                w!(""),
                WS_POPUP,
                0,
                0,
                1,
                1,
                null_mut(),
                null_mut(),
                GetModuleHandleW(null()),
                null(),
            )
        };
        if hwnd.is_null() {
            return None;
        }
        // SAFETY: HWND получен выше, DWM читает ровно 4 байта значения цвета.
        unsafe {
            DwmSetWindowAttribute(
                hwnd,
                DWMWA_BORDER_COLOR as _,
                (&DWMWA_COLOR_NONE as *const u32).cast::<c_void>(),
                4,
            );
        }
        Some(Self {
            target,
            hwnd,
            saved_backdrop: known_original.unwrap_or_else(|| {
                dwm_get(target, DWMWA_SYSTEMBACKDROP_TYPE).unwrap_or(EXPLORER_DEFAULT_BACKDROP)
            }),
            header,
            rect: None,
            visible: false,
            rounded: None,
            settle_due: None,
            active: None,
            alpha: None,
            glass_applied: false,
            #[cfg(test)]
            glass_passes: std::cell::Cell::new(0),
        })
    }

    /// Выставляет общую непрозрачность подложки. Повторный вызов с тем же значением
    /// ничего не делает.
    fn set_alpha(&mut self, alpha: u8) {
        // SAFETY: Surface владеет этим HWND, созданным с WS_EX_LAYERED. Win32
        // получает скалярные параметры, а `self.alpha` обновляется после успеха.
        if self.alpha != Some(alpha)
            && unsafe { SetLayeredWindowAttributes(self.hwnd, 0, alpha, LWA_ALPHA) } != 0
        {
            self.alpha = Some(alpha);
        }
    }

    /// Выставляет тип подложки, рамку и размытие и просит окно перерисоваться.
    ///
    /// Полный сброс нужен при первом подключении и смене типа подложки.
    /// При прокрутке даже короткое выключение размытия даёт непрозрачный кадр.
    fn glass_on(&mut self) {
        #[cfg(test)]
        self.glass_passes.set(self.glass_passes.get() + 1);
        if unsafe { IsHungAppWindow(self.target) } != 0 {
            return;
        }
        dwm_set(
            self.target,
            DWMWA_SYSTEMBACKDROP_TYPE,
            self.header.backdrop(),
        );
        extend_frame(self.target, true);
        blur_behind_empty(self.target, false);
        blur_behind_empty(self.target, true);
        self.glass_applied = true;
        repaint(self.target);
    }

    fn hidden_backdrop(&self) -> i32 {
        if matches!(self.saved_backdrop, 2..=4) {
            self.saved_backdrop
        } else {
            EXPLORER_DEFAULT_BACKDROP
        }
    }

    /// Пока окно свёрнуто или скрыто, подложка спрятана: возвращаем окну штатный
    /// системный фон, чтобы предпросмотр на панели задач (Aero Peek) не показывал
    /// пустые дыры с рабочим столом вместо фона Проводника.
    fn glass_for_hidden(&mut self) {
        if !self.glass_applied {
            return;
        }
        if unsafe { IsWindow(self.target) != 0 && IsHungAppWindow(self.target) == 0 } {
            blur_behind_empty(self.target, false);
            extend_frame(self.target, true);
            dwm_set(
                self.target,
                DWMWA_SYSTEMBACKDROP_TYPE,
                self.hidden_backdrop(),
            );
        }
        self.glass_applied = false;
    }

    /// Активно ли окно Проводника сейчас.
    fn is_active(&self) -> bool {
        let foreground = unsafe { GetForegroundWindow() };
        !foreground.is_null()
            && (foreground == self.target
                || unsafe { GetAncestor(foreground, GA_ROOTOWNER) } == self.target)
    }

    fn is_hidden(&self) -> bool {
        (unsafe { IsIconic(self.target) != 0 || IsWindowVisible(self.target) == 0 })
            || cloaked(self.target)
    }

    /// При неповреждённом типе подложки не выключаем прозрачность и не
    /// просим оболочку стирать фон, в том числе при возврате из меню.
    fn glass_reassert_soft(&mut self) {
        if unsafe { IsHungAppWindow(self.target) } != 0 {
            return;
        }
        if !self.glass_intact() {
            self.glass_on();
            return;
        }
        extend_frame(self.target, true);
        blur_behind_empty(self.target, true);
        // Иначе дочерний DirectUI и заголовок могут сохранить непрозрачную заливку.
        unsafe {
            RedrawWindow(
                self.target,
                null(),
                null_mut(),
                RDW_INVALIDATE | RDW_ALLCHILDREN,
            );
        }
    }

    fn settle_after(&mut self, now: Instant, delay_ms: u32) {
        self.settle_due = Some(now + Duration::from_millis(delay_ms.into()));
        // Повторные события продлевают один таймер. Если очередь переполнена,
        // ближайшая штатная сверка всё равно обработает сохранённый срок.
        unsafe { SetTimer(self.hwnd, SETTLE_TIMER, delay_ms, None) };
    }

    /// Сначала ставим подложку, затем открываем её через стекло. События
    /// перемещения не должны запускать полную проверку и сброс DWM.
    fn refresh(&mut self, attach: Attach, header: Header, verify: bool) {
        let repair = REPAIR.with_borrow_mut(|set| set.remove(&(self.target as isize)));
        self.place(attach);
        if !self.visible {
            if self.settle_due.is_some() {
                unsafe { KillTimer(self.hwnd, SETTLE_TIMER) };
            }
            self.active = None;
            self.settle_due = None;
            self.glass_for_hidden();
            return;
        }
        let active = self.is_active();
        let previous = self.active.replace(active);
        let now = Instant::now();
        if previous.is_none()
            || self.header != header
            || (active && previous == Some(false) && !self.glass_intact())
        {
            self.header = header;
            self.glass_on();
            self.settle_after(now, 150);
        } else if (repair || self.settle_due.is_some_and(|due| now >= due))
            && scrolling(self.target)
        {
            // Не сбрасываем стекло и не запрашиваем перерисовку всего дерева
            // на каждом шаге. Поддерживаем только прозрачность рамки DWM.
            if unsafe { IsHungAppWindow(self.target) } == 0 {
                extend_frame(self.target, true);
                blur_behind_empty(self.target, true);
            }
            self.settle_after(now, SCROLL_CHECK_MS);
        } else if repair || previous != Some(active) {
            if previous != Some(active) {
                self.glass_reassert_soft();
            }
            // После выхода из прокрутки DirectUI может скопировать непрозрачные
            // участки уже ПОСЛЕ первого WM_PAINT. Атрибут DWM при этом не меняется.
            if repair || active {
                self.settle_after(now, REPAIR_DELAY_MS);
            }
        } else if self.settle_due.is_some_and(|due| now >= due)
            || (verify && self.settle_due.is_none() && !self.glass_intact())
        {
            self.settle_due = None;
            unsafe { KillTimer(self.hwnd, SETTLE_TIMER) };
            self.glass_reassert_soft();
        }
    }

    /// Проводник мог сам сменить тип подложки (например, при смене темы).
    fn glass_intact(&self) -> bool {
        dwm_get(self.target, DWMWA_SYSTEMBACKDROP_TYPE) == Some(self.header.backdrop())
    }

    /// Ставит подложку под окно. Возвращает `true`, если что-то изменилось.
    fn place(&mut self, attach: Attach) -> bool {
        let hidden = self.is_hidden();
        let bounds = if hidden {
            None
        } else {
            frame_bounds(self.target)
        };
        let Some(bounds) = bounds else {
            if self.visible {
                unsafe { ShowWindow(self.hwnd, SW_HIDE) };
                self.visible = false;
                return true;
            }
            return false;
        };
        let maximized = unsafe { IsZoomed(self.target) } != 0;
        if self.rounded != Some(!maximized) {
            dwm_set(
                self.hwnd,
                DWMWA_WINDOW_CORNER_PREFERENCE,
                if maximized {
                    DWMWCP_DONOTROUND
                } else {
                    DWMWCP_ROUND
                },
            );
            self.rounded = Some(!maximized);
        }
        let below = unsafe { GetWindow(self.target, GW_HWNDNEXT) } == self.hwnd;
        let moved = self.rect != Some(bounds);
        if !moved && self.visible && below {
            return false;
        }
        unsafe {
            if SetWindowPos(
                self.hwnd,
                self.target,
                bounds.left,
                bounds.top,
                bounds.width(),
                bounds.height(),
                SWP_NOACTIVATE | SWP_SHOWWINDOW,
            ) == 0
            {
                if self.visible {
                    ShowWindow(self.hwnd, SW_HIDE);
                    self.visible = false;
                    self.restore_glass();
                }
                return false;
            }
            if moved && attach == Attach::Screen {
                InvalidateRect(self.hwnd, null(), 0);
            }
        }
        self.rect = Some(bounds);
        self.visible = true;
        true
    }

    fn restore_glass(&mut self) {
        if unsafe { IsWindow(self.target) } != 0 {
            blur_behind_empty(self.target, false);
            extend_frame(self.target, false);
            dwm_set(self.target, DWMWA_SYSTEMBACKDROP_TYPE, self.saved_backdrop);
            repaint(self.target);
        }
        self.glass_applied = false;
    }

    /// Убирает подложку и возвращает окну Проводника прежний вид.
    fn release(mut self) {
        self.restore_glass();
        unsafe { DestroyWindow(self.hwnd) };
    }
}

// ---- подготовка кадров в фоне --------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct PrepKey {
    /// Пустой путь означает сплошной цвет.
    path: String,
    stamp: (u64, u64),
    look: Look,
}

/// Одна подготовка на слой и только последний запрос в ожидании. Этим же
/// механизмом пользуется поток отрисовки панели задач.
#[derive(Default)]
pub(crate) struct Preparer {
    media: Option<(String, (u64, u64), Arc<Media>)>,
    wanted: Option<PrepKey>,
    ready: Option<PrepKey>,
    job: Option<ImageJob<PrepKey, Option<Canvas>>>,
    cancelled: Arc<AtomicBool>,
    recheck_due: Option<Instant>,
    pub error: Option<String>,
}

impl Drop for Preparer {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Relaxed);
    }
}

impl Preparer {
    pub fn busy(&self) -> bool {
        self.job.is_some()
    }

    pub fn request(&mut self, cfg: &Settings, notify: HWND) -> Option<Canvas> {
        let image = cfg.source == Source::Image && !cfg.image.is_empty();
        let look = cfg.look();
        let now = Instant::now();
        let path = if image { cfg.image.as_str() } else { "" };
        let stamp = if !image {
            self.recheck_due = None;
            (0, 0)
        } else if let Some(key) = &self.wanted
            && key.path == path
            && self.recheck_due.is_some_and(|due| now < due)
        {
            key.stamp
        } else {
            self.recheck_due = Some(now + Duration::from_secs(2));
            file_stamp(path)
        };
        self.wanted = Some(PrepKey {
            path: path.to_owned(),
            stamp,
            look,
        });
        if self
            .job
            .as_ref()
            .is_some_and(|job| Some(&job.key) != self.wanted.as_ref())
        {
            self.cancelled.store(true, Ordering::Relaxed);
        }
        self.start_latest(notify)
    }

    fn solid(&mut self, look: &Look) -> Option<Canvas> {
        let canvas = make_canvas(media::prepare_color(look));
        if canvas.is_none() {
            self.error = Some("Не удалось создать подложку GDI.".into());
            self.ready = None;
        }
        canvas
    }

    fn start_latest(&mut self, notify: HWND) -> Option<Canvas> {
        let key = self.wanted.as_ref()?;
        if self.ready.as_ref() == Some(key) {
            return None;
        }
        if key.path.is_empty() {
            self.media = None;
            self.error = None;
            self.ready = Some(key.clone());
            return self.solid(&key.look.clone());
        }
        if self.busy() {
            return None;
        }
        let cached = self
            .media
            .as_ref()
            .filter(|(path, stamp, _)| *path == key.path && *stamp == key.stamp)
            .map(|(_, _, media)| Arc::clone(media));
        let look = key.look.clone();
        self.cancelled = Arc::new(AtomicBool::new(false));
        let cancelled = Arc::clone(&self.cancelled);
        match ImageJob::start(
            key.clone(),
            key.path.clone(),
            cached,
            move |media| media::prepare(media, &look, &cancelled).and_then(make_canvas),
            background::notify(notify as usize, MSG_JOB, 0),
        ) {
            Ok(job) => {
                self.job = Some(job);
                None
            }
            Err(error) => {
                self.error = Some(format!("Не удалось запустить подготовку фона. {error}"));
                self.ready = Some(key.clone());
                self.solid(&key.look.clone())
            }
        }
    }

    pub fn poll(&mut self, notify: HWND) -> Option<Canvas> {
        let job = self.job.as_ref()?;
        let result = job.poll()?;
        let key = job.key.clone();
        self.job = None;
        if let Ok((media, _)) = &result
            && self
                .wanted
                .as_ref()
                .is_some_and(|w| w.path == key.path && w.stamp == key.stamp)
        {
            self.media = Some((key.path.clone(), key.stamp, Arc::clone(media)));
        }
        if self.wanted.as_ref() != Some(&key) || self.cancelled.load(Ordering::Relaxed) {
            return self.start_latest(notify);
        }
        self.ready = Some(key.clone());
        match result {
            Ok((_, Some(canvas))) => {
                self.error = None;
                Some(canvas)
            }
            Ok((_, None)) => {
                self.error = Some("Не удалось выделить память для кадров фона.".into());
                self.solid(&key.look)
            }
            Err(error) => {
                self.media = None;
                self.error = Some(error.to_string());
                self.solid(&key.look)
            }
        }
    }
}

pub(crate) fn file_stamp(path: &str) -> (u64, u64) {
    fs::metadata(Path::new(path))
        .map(|meta| {
            let modified = meta
                .modified()
                .ok()
                .and_then(|time| time.duration_since(SystemTime::UNIX_EPOCH).ok())
                .map_or(0, |elapsed| elapsed.as_nanos() as u64);
            (meta.len(), modified)
        })
        .unwrap_or((0, 0))
}

/// Состояние подложек для интерфейса.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Status {
    pub surfaces: usize,
    pub visible: usize,
    pub frames: usize,
    pub preparing: bool,
    pub error: Option<String>,
}

#[derive(Default)]
pub(crate) struct Manager {
    surfaces: HashMap<isize, Surface>,
    preparer: Preparer,
    notify: usize,
    hook: Vec<HWINEVENTHOOK>,
    frame_due: Option<Instant>,
    animate: bool,
    attach: Attach,
    /// Где хранятся исходные типы подложки окон на случай аварийного завершения.
    state_path: Option<PathBuf>,
    /// Исходные типы подложки окон, которые мы меняли: `окно -> тип`.
    originals: Option<HashMap<isize, i32>>,
    recovery_error: Option<String>,
    recovery_retry: Option<Instant>,
    #[cfg(test)]
    saves: usize,
}

/// Файл с исходными типами подложки: после аварийного завершения Такта окна
/// остаются прозрачными, и без него исходное значение было бы потеряно.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct GlassState {
    version: u8,
    windows: HashMap<String, i32>,
}

fn load_originals(path: &Path) -> HashMap<isize, i32> {
    let Ok(bytes) = fs::read(path) else {
        return HashMap::new();
    };
    let state: GlassState = serde_json::from_slice(&bytes).unwrap_or_default();
    state
        .windows
        .into_iter()
        // Закрывшиеся окна отбрасываем. Номер могли занять другие окна, но искать запись
        // мы будем только для окон Проводника из текущего списка.
        .filter_map(|(key, value)| key.parse::<isize>().ok().map(|handle| (handle, value)))
        .filter(|(handle, _)| unsafe { IsWindow(*handle as HWND) } != 0)
        .collect()
}

impl Manager {
    /// Включает запись исходных значений в `dir`. Без вызова файл не создаётся.
    pub fn persist_in(&mut self, dir: &Path) {
        self.state_path = Some(dir.join("explorer-glass.v1.json"));
    }

    fn originals(&mut self) -> &mut HashMap<isize, i32> {
        let path = self.state_path.clone();
        self.originals
            .get_or_insert_with(|| path.as_deref().map(load_originals).unwrap_or_default())
    }

    fn save_originals(&mut self) -> bool {
        #[cfg(test)]
        {
            self.saves += 1;
        }
        match self.write_originals() {
            Ok(()) => {
                self.recovery_error = None;
                self.recovery_retry = None;
                true
            }
            Err(error) => {
                self.recovery_error = Some(format!(
                    "Не удалось сохранить данные для восстановления окон. {error}"
                ));
                self.recovery_retry = Some(Instant::now() + Duration::from_secs(2));
                false
            }
        }
    }

    fn write_originals(&self) -> std::io::Result<()> {
        let (Some(path), Some(windows)) = (&self.state_path, &self.originals) else {
            return Ok(());
        };
        if windows.is_empty() {
            return match fs::remove_file(path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                result => result,
            };
        }
        let state = GlassState {
            version: 1,
            windows: windows
                .iter()
                .map(|(handle, value)| (handle.to_string(), *value))
                .collect(),
        };
        let mut bytes = serde_json::to_vec(&state).map_err(std::io::Error::other)?;
        bytes.push(b'\n');
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        profiles::write_atomic(path, &bytes)
    }

    pub fn status(&self) -> Status {
        Status {
            surfaces: self.surfaces.len(),
            visible: self.surfaces.values().filter(|s| s.visible).count(),
            frames: PAINT.with(|state| {
                state
                    .borrow()
                    .canvas
                    .as_ref()
                    .map_or(0, |canvas| canvas.frames.len())
            }),
            preparing: self.preparer.busy(),
            error: self
                .recovery_error
                .clone()
                .or_else(|| self.preparer.error.clone()),
        }
    }

    pub fn is_active(&self) -> bool {
        !self.surfaces.is_empty() || self.preparer.busy()
    }

    /// Нужен ли таймер смены кадров.
    pub fn wants_animation(&self) -> bool {
        self.animate
            && self.surfaces.values().any(|surface| surface.visible)
            && PAINT.with(|state| {
                state
                    .borrow()
                    .canvas
                    .as_ref()
                    .is_some_and(|canvas| canvas.frames.len() > 1)
            })
    }

    /// Один проход: приводит подложки в соответствие с настройками и списком окон.
    pub fn sync(&mut self, cfg: &Settings, windows: &[HWND], notify: HWND) {
        if !cfg.enabled {
            if !self.surfaces.is_empty() || self.preparer.wanted.is_some() || !self.hook.is_empty()
            {
                self.restore_all();
            }
            return;
        }
        NOTIFY.store(notify as isize, Ordering::Relaxed);
        self.animate = cfg.animate;
        self.attach = cfg.attach;
        if self.hook.is_empty() && !notify.is_null() {
            self.install_hooks();
        }
        self.notify = notify as usize;
        if let Some(prepared) = self.preparer.request(cfg, notify) {
            self.apply_prepared(prepared);
        }
        self.poll();
        let repaint = PAINT.with(|state| {
            let mut state = state.borrow_mut();
            let changed = state.fit != cfg.fit
                || state.attach != cfg.attach
                || state.base != cfg.color
                || (!cfg.animate && state.frame != 0);
            state.fit = cfg.fit;
            state.attach = cfg.attach;
            state.base = cfg.color;
            if !cfg.animate {
                state.frame = 0;
            }
            changed
        });
        if repaint {
            self.invalidate_visible();
        }

        let live: HashSet<isize> = windows.iter().map(|&hwnd| hwnd as isize).collect();
        let gone: Vec<isize> = self
            .surfaces
            .keys()
            .copied()
            .filter(|handle| !live.contains(handle) || unsafe { IsWindow(*handle as HWND) } == 0)
            .collect();
        for handle in &gone {
            if let Some(surface) = self.surfaces.remove(handle) {
                surface.release();
            }
            self.originals().remove(handle);
        }
        let mut pending = Vec::new();
        let can_retry = self.recovery_retry.is_none_or(|due| Instant::now() >= due);
        for &hwnd in windows.iter().filter(|_| can_retry) {
            let handle = hwnd as isize;
            if !self.surfaces.contains_key(&handle) {
                let known = self.originals().get(&handle).copied();
                let Some(surface) = Surface::create(hwnd, cfg.header, known) else {
                    continue;
                };
                if known.is_none() {
                    self.originals().insert(handle, surface.saved_backdrop);
                    pending.push(handle);
                }
                self.surfaces.insert(handle, surface);
            }
        }
        // Одна атомарная запись на весь набор до первого изменения окон.
        if (!gone.is_empty() || !pending.is_empty() || (self.recovery_error.is_some() && can_retry))
            && !self.save_originals()
        {
            // Эти подложки ещё не показаны, а целевые окна не менялись.
            // При повторе заново прочитаем текущее состояние DWM.
            for handle in pending {
                self.originals().remove(&handle);
                if let Some(surface) = self.surfaces.remove(&handle) {
                    unsafe { DestroyWindow(surface.hwnd) };
                }
            }
        }
        for surface in self.surfaces.values_mut() {
            surface.set_alpha(cfg.surface_alpha());
            surface.refresh(cfg.attach, cfg.header, true);
        }
        TRACKED.with(|set| *set.borrow_mut() = self.surfaces.keys().copied().collect());
        REPAIR.with_borrow_mut(|set| set.retain(|hwnd| self.surfaces.contains_key(hwnd)));
    }

    /// Подгоняет подложки под положение окон. Дёшево: вызывается по событиям.
    pub fn follow(&mut self) {
        follow_handled();
        for surface in self.surfaces.values_mut() {
            surface.refresh(self.attach, surface.header, false);
        }
    }

    /// Меняет кадр GIF, если подошло время. Возвращает `true`, если кадр сменился.
    pub fn animate(&mut self) -> bool {
        if !self.wants_animation() {
            self.frame_due = None;
            return false;
        }
        let now = Instant::now();
        if self.frame_due.is_some_and(|due| now < due) {
            return false;
        }
        let delay = PAINT.with(|state| {
            let mut state = state.borrow_mut();
            let Some(canvas) = &state.canvas else {
                return 0;
            };
            let count = canvas.frames.len();
            let next = (state.frame + 1) % count;
            let delay = canvas.delays.get(next).copied().unwrap_or(100);
            state.frame = next;
            delay
        });
        self.frame_due =
            Some(now + Duration::from_millis(u64::from(delay.max(media::MIN_DELAY_MS))));
        self.invalidate_visible();
        true
    }

    fn invalidate_visible(&self) {
        for surface in self.surfaces.values().filter(|surface| surface.visible) {
            unsafe { InvalidateRect(surface.hwnd, null(), 0) };
        }
    }

    /// Какой набор кадров нужен сейчас, и запуск подготовки, если он ещё не готов.
    pub fn poll(&mut self) {
        if let Some(prepared) = self.preparer.poll(self.notify as HWND) {
            self.apply_prepared(prepared);
        }
    }

    fn apply_prepared(&mut self, canvas: Canvas) {
        self.frame_due = None;
        PAINT.with(|state| {
            let mut state = state.borrow_mut();
            state.canvas = Some(canvas);
            state.frame = 0;
        });
        self.invalidate_visible();
    }

    fn install_hooks(&mut self) {
        let ranges = [
            (EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_FOREGROUND),
            (EVENT_SYSTEM_MENUEND, EVENT_SYSTEM_MENUEND),
            (EVENT_SYSTEM_MOVESIZEEND, EVENT_SYSTEM_MOVESIZEEND),
            (EVENT_SYSTEM_CAPTURESTART, EVENT_SYSTEM_CAPTUREEND),
            (EVENT_SYSTEM_SCROLLINGSTART, EVENT_SYSTEM_SCROLLINGEND),
            (EVENT_SYSTEM_MINIMIZESTART, EVENT_SYSTEM_MINIMIZEEND),
            (EVENT_OBJECT_SHOW, EVENT_OBJECT_HIDE),
            (EVENT_OBJECT_LOCATIONCHANGE, EVENT_OBJECT_LOCATIONCHANGE),
        ];
        self.hook = ranges
            .into_iter()
            .filter_map(|(from, to)| {
                let hook = unsafe {
                    SetWinEventHook(
                        from,
                        to,
                        null_mut(),
                        Some(win_event),
                        0,
                        0,
                        WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS,
                    )
                };
                (!hook.is_null()).then_some(hook)
            })
            .collect();
    }

    /// Убирает все подложки и возвращает окна Проводника в исходный вид.
    pub fn restore_all(&mut self) {
        let changed = !self.surfaces.is_empty();
        for (handle, surface) in self.surfaces.drain() {
            surface.release();
            if let Some(originals) = self.originals.as_mut() {
                originals.remove(&handle);
            }
        }
        if (changed || self.recovery_error.is_some()) && self.originals.is_some() {
            self.save_originals();
        }
        for hook in self.hook.drain(..) {
            unsafe { UnhookWinEvent(hook) };
        }
        TRACKED.with(|set| set.borrow_mut().clear());
        REPAIR.with_borrow_mut(HashSet::clear);
        NOTIFY.store(0, Ordering::Relaxed);
        self.frame_due = None;
        self.preparer = Preparer::default();
        self.notify = 0;
        follow_handled();
        SCRATCH_DIB.with(|slot| *slot.borrow_mut() = None);
        PAINT.with(|state| {
            let mut state = state.borrow_mut();
            state.canvas = None;
            state.frame = 0;
        });
    }

    /// Явный сброс по просьбе пользователя: делает прозрачность окон прежней, даже
    /// если её оставил прошлый запуск Такта, не успевший вернуть состояние.
    pub fn force_reset(&mut self, windows: &[HWND]) {
        // Записи прошлого запуска: по ним окнам возвращается их настоящий исходный тип.
        let stale = self.originals().clone();
        self.restore_all();
        for &hwnd in windows {
            blur_behind_empty(hwnd, false);
            extend_frame(hwnd, false);
            let current = dwm_get(hwnd, DWMWA_SYSTEMBACKDROP_TYPE);
            let target = stale.get(&(hwnd as isize)).copied().or(matches!(
                current,
                Some(DWMSBT_NONE | DWMSBT_AUTO)
            )
            .then_some(EXPLORER_DEFAULT_BACKDROP));
            if let Some(target) = target {
                dwm_set(hwnd, DWMWA_SYSTEMBACKDROP_TYPE, target);
            }
            self.originals().remove(&(hwnd as isize));
        }
        self.save_originals();
    }
}

impl Drop for Manager {
    fn drop(&mut self) {
        self.restore_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering as AtomicOrdering};

    static NEXT: AtomicU32 = AtomicU32::new(0);

    struct Window(HWND);

    impl Drop for Window {
        fn drop(&mut self) {
            unsafe { DestroyWindow(self.0) };
        }
    }

    /// Окно с рамкой, как у Проводника, вне видимой области экрана.
    fn target() -> Window {
        let name: Vec<u16> = format!(
            "TaktTestTarget_{}_{}",
            std::process::id(),
            NEXT.fetch_add(1, AtomicOrdering::Relaxed)
        )
        .encode_utf16()
        .chain([0])
        .collect();
        unsafe {
            let instance = GetModuleHandleW(null());
            let class = WNDCLASSW {
                hInstance: instance,
                lpszClassName: name.as_ptr(),
                lpfnWndProc: Some(DefWindowProcW),
                ..std::mem::zeroed()
            };
            RegisterClassW(&class);
            let hwnd = CreateWindowExW(
                WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                name.as_ptr(),
                name.as_ptr(),
                WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                -4000,
                -4000,
                300,
                200,
                null_mut(),
                null_mut(),
                instance,
                null(),
            );
            assert!(!hwnd.is_null());
            Window(hwnd)
        }
    }

    fn enabled() -> Settings {
        Settings {
            enabled: true,
            ..Settings::default()
        }
    }

    fn class_of(hwnd: HWND) -> String {
        let mut buffer = [0u16; 64];
        let len = unsafe { GetClassNameW(hwnd, buffer.as_mut_ptr(), 64) };
        String::from_utf16_lossy(&buffer[..len.max(0) as usize])
    }

    #[test]
    fn disabled_settings_create_nothing() {
        let window = target();
        let mut manager = Manager::default();
        manager.sync(&Settings::default(), &[window.0], null_mut());
        assert!(!manager.is_active());
        assert_eq!(manager.status().surfaces, 0);
    }

    #[test]
    fn a_surface_sits_directly_below_the_window_and_glass_is_restored() {
        let window = target();
        let original = dwm_get(window.0, DWMWA_SYSTEMBACKDROP_TYPE).expect("атрибут читается");
        let mut manager = Manager::default();
        manager.sync(&enabled(), &[window.0], null_mut());

        let status = manager.status();
        assert_eq!(status.surfaces, 1);
        assert_eq!(status.visible, 1);
        let below = unsafe { GetWindow(window.0, GW_HWNDNEXT) };
        assert_eq!(class_of(below), SURFACE_CLASS, "подложка сразу под окном");
        assert_eq!(
            dwm_get(window.0, DWMWA_SYSTEMBACKDROP_TYPE),
            Some(DWMSBT_NONE),
            "заголовок прозрачный"
        );

        let mut surface = RECT {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        unsafe { GetWindowRect(below, &mut surface) };
        let bounds = frame_bounds(window.0).unwrap();
        assert_eq!(
            (surface.left, surface.top, surface.right, surface.bottom),
            (bounds.left, bounds.top, bounds.right, bounds.bottom)
        );

        manager.restore_all();
        assert_eq!(dwm_get(window.0, DWMWA_SYSTEMBACKDROP_TYPE), Some(original));
        assert_ne!(
            class_of(unsafe { GetWindow(window.0, GW_HWNDNEXT) }),
            SURFACE_CLASS
        );
        assert!(!manager.is_active());
    }

    #[test]
    fn the_surface_follows_a_moved_window_and_hides_with_it() {
        let window = target();
        let mut manager = Manager::default();
        manager.sync(&enabled(), &[window.0], null_mut());
        unsafe {
            SetWindowPos(
                window.0,
                null_mut(),
                -3500,
                -3600,
                420,
                260,
                SWP_NOACTIVATE | SWP_NOZORDER,
            );
        }
        manager.follow();
        let below = unsafe { GetWindow(window.0, GW_HWNDNEXT) };
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        unsafe { GetWindowRect(below, &mut rect) };
        let bounds = frame_bounds(window.0).unwrap();
        assert_eq!(rect.left, bounds.left);
        assert_eq!(rect.bottom - rect.top, bounds.height());

        unsafe { ShowWindow(window.0, SW_HIDE) };
        manager.follow();
        assert_eq!(manager.status().visible, 0, "скрытое окно прячет подложку");
    }

    #[test]
    fn minimizing_restores_native_backdrop_and_unminimizing_reapplies_glass() {
        let window = target();
        assert!(dwm_set(window.0, DWMWA_SYSTEMBACKDROP_TYPE, 4));
        let mut manager = Manager::default();
        manager.sync(&enabled(), &[window.0], null_mut());
        assert_eq!(manager.status().visible, 1);
        assert_eq!(
            dwm_get(window.0, DWMWA_SYSTEMBACKDROP_TYPE),
            Some(DWMSBT_NONE)
        );

        unsafe { ShowWindow(window.0, SW_SHOWMINNOACTIVE) };
        assert_ne!(unsafe { IsIconic(window.0) }, 0);
        manager.follow();
        assert_eq!(manager.status().visible, 0);
        assert_eq!(
            dwm_get(window.0, DWMWA_SYSTEMBACKDROP_TYPE),
            Some(4),
            "у свёрнутого окна должен вернуться штатный фон для Aero Peek"
        );

        unsafe { ShowWindow(window.0, SW_SHOWNOACTIVATE) };
        assert_eq!(unsafe { IsIconic(window.0) }, 0);
        manager.follow();
        assert_eq!(manager.status().visible, 1);
        assert_eq!(
            dwm_get(window.0, DWMWA_SYSTEMBACKDROP_TYPE),
            Some(DWMSBT_NONE),
            "при разворачивании прозрачная подложка возвращается"
        );

        manager.restore_all();
        assert_eq!(dwm_get(window.0, DWMWA_SYSTEMBACKDROP_TYPE), Some(4));
    }

    #[test]
    fn a_vanished_window_loses_its_surface() {
        let window = target();
        let mut manager = Manager::default();
        manager.sync(&enabled(), &[window.0], null_mut());
        assert_eq!(manager.status().surfaces, 1);
        manager.sync(&enabled(), &[], null_mut());
        assert_eq!(manager.status().surfaces, 0);
    }

    #[test]
    fn turning_the_feature_off_restores_everything() {
        let window = target();
        let original = dwm_get(window.0, DWMWA_SYSTEMBACKDROP_TYPE).unwrap();
        let mut manager = Manager::default();
        let mut cfg = enabled();
        manager.sync(&cfg, &[window.0], null_mut());
        cfg.enabled = false;
        manager.sync(&cfg, &[window.0], null_mut());
        assert_eq!(manager.status().surfaces, 0);
        assert_eq!(dwm_get(window.0, DWMWA_SYSTEMBACKDROP_TYPE), Some(original));
    }

    #[test]
    fn the_original_backdrop_survives_a_crash_of_the_previous_run() {
        let dir = std::env::temp_dir().join(format!("takt-glass-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // Окно с «Проводниковым» исходным типом: Tabbed.
        let window = target();
        assert!(dwm_set(window.0, DWMWA_SYSTEMBACKDROP_TYPE, 4));

        let mut first = Manager::default();
        first.persist_in(&dir);
        first.sync(&enabled(), &[window.0], null_mut());
        assert_eq!(
            dwm_get(window.0, DWMWA_SYSTEMBACKDROP_TYPE),
            Some(DWMSBT_NONE)
        );
        // Имитация аварийного завершения: подложки пропали, атрибуты остались.
        for surface in std::mem::take(&mut first.surfaces).into_values() {
            unsafe { DestroyWindow(surface.hwnd) };
        }
        first.originals = None;
        first.state_path = None;
        drop(first);
        assert_eq!(
            dwm_get(window.0, DWMWA_SYSTEMBACKDROP_TYPE),
            Some(DWMSBT_NONE)
        );

        // Следующий запуск читает файл и возвращает окну настоящий исходный тип.
        let mut second = Manager::default();
        second.persist_in(&dir);
        let mut cfg = enabled();
        second.sync(&cfg, &[window.0], null_mut());
        cfg.enabled = false;
        second.sync(&cfg, &[window.0], null_mut());
        assert_eq!(dwm_get(window.0, DWMWA_SYSTEMBACKDROP_TYPE), Some(4));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn unavailable_recovery_storage_does_not_leave_glass_on_the_target() {
        let window = target();
        let original = dwm_get(window.0, DWMWA_SYSTEMBACKDROP_TYPE);
        let blocked = std::env::temp_dir().join(format!(
            "takt-blocked-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, AtomicOrdering::Relaxed)
        ));
        fs::File::create_new(&blocked).unwrap();
        let mut manager = Manager::default();
        manager.persist_in(&blocked);
        manager.sync(&enabled(), &[window.0], null_mut());
        fs::remove_file(&blocked).unwrap();
        assert_eq!(manager.status().surfaces, 0);
        assert!(manager.status().error.is_some());
        assert_eq!(dwm_get(window.0, DWMWA_SYSTEMBACKDROP_TYPE), original);
        manager.sync(&enabled(), &[window.0], null_mut());
        assert_eq!(manager.saves, 1);
        manager.recovery_retry = Some(Instant::now());
        manager.sync(&enabled(), &[window.0], null_mut());
        assert_eq!(manager.status().surfaces, 1);
        assert!(manager.status().error.is_none());
        manager.restore_all();
        assert_eq!(dwm_get(window.0, DWMWA_SYSTEMBACKDROP_TYPE), original);
        fs::remove_dir(&blocked).unwrap();
    }

    #[test]
    fn explorer_batch_saves_once_and_applies_glass_once_per_window() {
        let windows = [target(), target(), target()];
        let handles = windows.each_ref().map(|w| w.0);
        let mut manager = Manager::default();
        let mut cfg = enabled();
        manager.sync(&cfg, &handles, null_mut());
        let counts: Vec<_> = manager
            .surfaces
            .values()
            .map(|s| s.glass_passes.get())
            .collect();
        assert_eq!((manager.saves, counts), (1, vec![1; 3]));
        for opacity in 1..=90 {
            cfg.see_through = opacity;
            manager.sync(&cfg, &handles, null_mut());
        }
        assert_eq!(manager.saves, 1);
        for surface in manager.surfaces.values() {
            assert!(surface.glass_passes.get() <= 2);
            assert_eq!(surface.alpha, Some(25));
        }
        manager.restore_all();
        manager.restore_all();
        assert_eq!(manager.saves, 2);
    }

    #[test]
    fn scroll_and_menu_end_repair_only_the_affected_explorer() {
        let window = target();
        let other = target();
        let mut manager = Manager::default();
        manager.sync(&enabled(), &[window.0, other.0], null_mut());
        let scroll = Window(unsafe {
            CreateWindowExW(
                0,
                w!("ScrollBar"),
                null(),
                WS_CHILD | WS_VISIBLE,
                0,
                0,
                17,
                120,
                window.0,
                null_mut(),
                null_mut(),
                null(),
            )
        });
        assert!(!scroll.0.is_null());
        for surface in manager.surfaces.values_mut() {
            surface.settle_due = None;
        }
        let key = window.0 as isize;
        for (event, hwnd, object) in [
            (EVENT_SYSTEM_CAPTURESTART, scroll.0, OBJID_WINDOW),
            (EVENT_SYSTEM_SCROLLINGSTART, scroll.0, OBJID_CLIENT),
            (EVENT_SYSTEM_SCROLLINGEND, scroll.0, OBJID_CLIENT),
            (EVENT_SYSTEM_CAPTUREEND, scroll.0, OBJID_WINDOW),
            (EVENT_SYSTEM_MENUEND, window.0, OBJID_SYSMENU),
        ] {
            for _ in 0..10 {
                unsafe { win_event(null_mut(), event, hwnd, object, 0, 0, 0) };
            }
            manager.follow();
            assert!(manager.surfaces[&key].settle_due.is_some(), "event {event}");
            assert!(manager.surfaces[&(other.0 as isize)].settle_due.is_none());
            let surface = manager.surfaces.get_mut(&key).unwrap();
            surface.settle_due = Some(Instant::now());
            let passes = surface.glass_passes.get();
            unsafe { ValidateRect(window.0, null()) };
            manager.follow();
            assert_ne!(unsafe { GetUpdateRect(window.0, null_mut(), 0) }, 0);
            unsafe { ValidateRect(window.0, null()) };
            manager.follow();
            assert_eq!(unsafe { GetUpdateRect(window.0, null_mut(), 0) }, 0);
            // Нельзя выключать рабочее стекло даже на кадр при отпускании мыши.
            assert_eq!(manager.surfaces[&key].glass_passes.get(), passes);
            assert!(manager.surfaces[&key].settle_due.is_none());
        }
        unsafe {
            win_event(
                null_mut(),
                EVENT_OBJECT_LOCATIONCHANGE,
                window.0,
                OBJID_WINDOW,
                0,
                0,
                0,
            )
        };
        manager.follow();
        assert!(manager.surfaces[&key].settle_due.is_none());
    }

    #[test]
    fn changing_attachment_invalidates_the_visible_background() {
        let window = target();
        let mut manager = Manager::default();
        let mut cfg = enabled();
        manager.sync(&cfg, &[window.0], null_mut());
        let hwnd = manager.surfaces[&(window.0 as isize)].hwnd;
        unsafe { ValidateRect(hwnd, null()) };
        cfg.attach = Attach::Screen;
        manager.sync(&cfg, &[window.0], null_mut());
        assert_ne!(unsafe { GetUpdateRect(hwnd, null_mut(), 0) }, 0);
    }

    #[test]
    fn the_surface_alpha_follows_the_see_through_setting() {
        let window = target();
        let mut manager = Manager::default();
        let mut cfg = enabled();
        manager.sync(&cfg, &[window.0], null_mut());
        let alpha_of = |manager: &Manager| {
            let surface = manager
                .surfaces
                .values()
                .next()
                .expect("подложка есть")
                .hwnd;
            let (mut key, mut alpha, mut flags) = (0u32, 0u8, 0u32);
            let ok =
                unsafe { GetLayeredWindowAttributes(surface, &mut key, &mut alpha, &mut flags) };
            assert_ne!(ok, 0, "у подложки есть слой");
            alpha
        };
        assert_eq!(alpha_of(&manager), 255, "по умолчанию подложка непрозрачна");

        cfg.see_through = 40;
        manager.sync(&cfg, &[window.0], null_mut());
        assert_eq!(
            alpha_of(&manager),
            153,
            "40% прозрачности = 60% непрозрачности"
        );

        // Слишком большое значение ограничивается: на 100% подложки не видно совсем.
        cfg.see_through = 100;
        cfg.sanitize();
        assert_eq!(cfg.see_through, Settings::MAX_SEE_THROUGH);
        manager.sync(&cfg, &[window.0], null_mut());
        assert_eq!(alpha_of(&manager), 12);
        manager.restore_all();
    }

    #[test]
    fn the_header_choice_changes_the_window_backdrop() {
        let window = target();
        let mut manager = Manager::default();
        let mut cfg = enabled();
        manager.sync(&cfg, &[window.0], null_mut());
        assert_eq!(
            dwm_get(window.0, DWMWA_SYSTEMBACKDROP_TYPE),
            Some(DWMSBT_NONE)
        );
        cfg.header = Header::System;
        manager.sync(&cfg, &[window.0], null_mut());
        assert_eq!(
            dwm_get(window.0, DWMWA_SYSTEMBACKDROP_TYPE),
            Some(DWMSBT_AUTO)
        );
    }

    #[test]
    fn partial_frames_never_reach_gdi() {
        let bad = Prepared {
            width: 2,
            height: 2,
            frames: vec![media::PreparedFrame {
                bgra: vec![0; 12],
                delay_ms: 100,
            }],
        };
        assert!(make_canvas(bad).is_none());
    }

    #[test]
    fn late_picture_failure_cannot_replace_a_new_solid_color() {
        let mut prep = Preparer::default();
        let mut settings = enabled();
        settings.source = Source::Image;
        settings.image = "missing-picture-takt-test.png".into();
        assert!(prep.request(&settings, null_mut()).is_none());
        settings.source = Source::Color;
        settings.color = 0x112233;
        settings.dim = 0;
        let solid = prep
            .request(&settings, null_mut())
            .expect("цвет доступен сразу");
        assert_eq!(first_pixel(&solid), colorref(0x112233));
        let deadline = Instant::now() + Duration::from_secs(3);
        while prep.busy() && Instant::now() < deadline {
            assert!(prep.poll(null_mut()).is_none());
            std::thread::yield_now();
        }
        assert!(!prep.busy());
        assert!(prep.error.is_none());
        assert!(prep.media.is_none());
    }

    fn first_pixel(canvas: &Canvas) -> u32 {
        unsafe {
            let dc = CreateCompatibleDC(null_mut());
            assert!(!dc.is_null());
            let previous = SelectObject(dc, canvas.frames[0].0);
            let pixel = GetPixel(dc, 0, 0);
            SelectObject(dc, previous);
            DeleteDC(dc);
            pixel
        }
    }

    #[test]
    fn a_picture_is_prepared_in_the_background_and_a_broken_one_falls_back() {
        let dir = std::env::temp_dir().join(format!("takt-backdrop-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let png = dir.join("pic.png");
        image::RgbaImage::from_pixel(16, 9, image::Rgba([10, 200, 30, 255]))
            .save(&png)
            .unwrap();
        let window = target();
        let mut manager = Manager::default();
        let mut cfg = enabled();
        cfg.source = Source::Image;
        cfg.image = png.display().to_string();
        cfg.blur = 20;
        cfg.dim = 0;
        cfg.image_opacity = 100;

        assert!(manager.preparer.request(&cfg, null_mut()).is_none());
        // Выбор вернулся к исходному, пока первый результат ещё в канале.
        cfg.blur = 30;
        assert!(manager.preparer.request(&cfg, null_mut()).is_none());
        assert!(manager.preparer.cancelled.load(Ordering::Relaxed));
        cfg.blur = 20;
        manager.sync(&cfg, &[window.0], null_mut());
        for _ in 0..200 {
            if !manager.status().preparing {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
            manager.poll();
        }
        manager.poll();
        let status = manager.status();
        assert!(!status.preparing);
        assert_eq!(status.frames, 1);
        assert_eq!(status.error, None);
        PAINT.with(|state| {
            assert_eq!(
                first_pixel(state.borrow().canvas.as_ref().unwrap()),
                colorref(0x0ac81e)
            )
        });

        // Сломанный файл: ошибка видна, окна не остаются пустыми.
        let broken = dir.join("broken.png");
        std::fs::write(&broken, b"not an image").unwrap();
        cfg.image = broken.display().to_string();
        manager.sync(&cfg, &[window.0], null_mut());
        for _ in 0..200 {
            manager.poll();
            if !manager.status().preparing {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let status = manager.status();
        assert!(status.error.is_some(), "причина показана пользователю");
        assert_eq!(status.frames, 1, "запасной цвет на месте картинки");
        manager.restore_all();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn gif_animation_advances_frames() {
        use image::codecs::gif::GifEncoder;
        use image::{Delay, Frame, RgbaImage};
        let dir = std::env::temp_dir().join(format!("takt-backdrop-gif-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("anim.gif");
        {
            let mut encoder = GifEncoder::new(std::fs::File::create(&path).unwrap());
            for color in [[255, 0, 0, 255], [0, 255, 0, 255], [0, 0, 255, 255]] {
                encoder
                    .encode_frame(Frame::from_parts(
                        RgbaImage::from_pixel(8, 8, image::Rgba(color)),
                        0,
                        0,
                        Delay::from_numer_denom_ms(40, 1),
                    ))
                    .unwrap();
            }
        }
        let window = target();
        let mut manager = Manager::default();
        let mut cfg = enabled();
        cfg.source = Source::Image;
        cfg.image = path.display().to_string();
        manager.sync(&cfg, &[window.0], null_mut());
        for _ in 0..300 {
            manager.poll();
            if !manager.status().preparing {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(manager.status().frames, 3);
        assert!(manager.wants_animation());
        assert!(manager.animate(), "первый вызов сразу меняет кадр");
        assert!(!manager.animate(), "до следующего кадра ещё рано");
        cfg.animate = false;
        manager.sync(&cfg, &[window.0], null_mut());
        assert!(!manager.wants_animation());
        manager.restore_all();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn settings_are_clamped_and_unknown_fields_rejected() {
        let mut settings = Settings {
            blur: 250,
            dim: 200,
            image_opacity: 180,
            color: 0xff12_3456,
            image: "  \"C:\\a b.png\"  ".into(),
            ..Settings::default()
        };
        settings.sanitize();
        assert_eq!(
            (settings.blur, settings.dim, settings.image_opacity),
            (100, 100, 100)
        );
        assert_eq!(settings.color, 0x0012_3456);
        assert_eq!(settings.image, "C:\\a b.png");
        assert!(serde_json::from_str::<Settings>(r#"{"unknown": 1}"#).is_err());
        assert_eq!(
            serde_json::from_str::<Settings>("{}").unwrap(),
            Settings::default()
        );
    }
}
