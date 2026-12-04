//! Своя подложка панели задач: картинка, GIF или цвет под значками, с размытием,
//! затемнением и прозрачностью, которая относится только к фону.
//!
//! Заливку панели Windows 11 рисует XAML-акрил внутри `explorer.exe`: он пропускает
//! лишь пятую часть того, что лежит под панелью, а добраться до него снаружи на
//! сборке 28000 нельзя (см. docs/IMPLEMENTATION_PLAN.md, «Статус 0.7»). Поэтому
//! фон строится рядом с панелью, без кода внутри Проводника:
//!
//! 1. Содержимое панели приходит кадрами Windows Graphics Capture (`wgc.rs`): кадр
//!    отправляется только при изменении, в покое нагрузки нет. В кадре заливка почти
//!    постоянна (акрил без того, что лежит под окном), а значки, текст и подсветка
//!    от неё отличаются цветом или альфой.
//! 2. Отличие от заливки превращается в долю содержимого в каждом пикселе: значки
//!    остаются, заливка заменяется фоном пользователя. Заливка вычитается
//!    пропорционально, поэтому подсветка при наведении остаётся полупрозрачной.
//! 3. Результат показывает окно-наложение (`UpdateLayeredWindow`, попиксельная альфа),
//!    которое лежит прямо над панелью и пропускает мышь сквозь себя: клики, наведение
//!    и всплывающие превью достаются настоящей панели.
//! 4. Если фон должен быть прозрачным, настоящая панель становится почти невидимой
//!    (слой с альфой 1/255: мышь она принимает по-прежнему, а захват её по-прежнему
//!    видит), иначе её заливка просвечивала бы сквозь наложение. Это единственное
//!    изменение самой панели; оно снимается при отключении, при выходе и охранным
//!    процессом, если Такт завершили аварийно.
//!
//! Всё работает в отдельном потоке, чтобы интерфейс Такта не зависел от захвата.

use crate::backdrop::{self, PaintState};
use crate::media::{self, IRect, Look, Media, Prepared};
use crate::wgc;
use std::collections::HashMap;
use std::ffi::c_void;
use std::io::{BufRead, Write};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Child, ChildStdin, Stdio};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Graphics::Dwm::{DwmGetWindowAttribute, DwmSetWindowAttribute};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::GetCurrentThreadId;
use windows_sys::Win32::UI::Accessibility::{HWINEVENTHOOK, SetWinEventHook, UnhookWinEvent};
use windows_sys::Win32::UI::WindowsAndMessaging::*;
use windows_sys::core::{BOOL, w};

const DWMWA_CLOAKED: u32 = 14;
const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
const DWMWCP_DONOTROUND: i32 = 1;

/// Разница с заливкой, не считающаяся содержимым: шум акрила.
const FILL_TOLERANCE: i32 = 4;
/// Разница, с которой пиксель считается целиком содержимым.
const FILL_SPAN: i32 = 24;
/// Как часто проверять положение, порядок окон и готовность картинки. Кадры панели
/// приходят сами и будят поток сразу.
const HEARTBEAT: Duration = Duration::from_millis(100);
/// Пока готовится картинка, поток просыпается чаще.
const PREPARE_POLL: Duration = Duration::from_millis(40);
/// Альфа, при которой настоящая панель невидима, но принимает мышь.
pub(crate) const HIDDEN_ALPHA: u8 = 1;

// ---- что просит движок -------------------------------------------------------

/// Видимая форма панели в координатах её окна: острова и радиус скругления.
/// Пустой список означает «окно целиком».
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Mask {
    pub islands: Vec<IRect>,
    pub radius: i32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TargetSpec {
    pub hwnd: isize,
    pub mask: Mask,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Spec {
    /// Панели задач и фон для них. Без целей фон панели не нужен.
    pub targets: Vec<TargetSpec>,
    pub layer: backdrop::Settings,
    /// Фон контекстных меню (`#32768`). Меню находятся по мере появления.
    pub menu: Option<backdrop::Settings>,
}

impl Spec {
    /// Есть ли что показывать.
    pub fn is_empty(&self) -> bool {
        self.targets.is_empty() && self.menu.is_none()
    }
}

/// Состояние для интерфейса. Счётчиков кадров здесь нет намеренно: любое изменение
/// заставляет страницу перерисоваться.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Status {
    pub overlays: usize,
    pub visible: usize,
    pub frames: usize,
    pub preparing: bool,
    pub error: Option<String>,
}

// ---- чистые расчёты: форма, заливка, составление кадра -------------------------

/// Покрытие формы панели, 0–255 на пиксель. Края сглажены на пиксель; форма чуть шире
/// области окна (на полпикселя), чтобы наложение закрывало её рваный край.
pub(crate) fn coverage(width: i32, height: i32, mask: &Mask) -> Vec<u8> {
    let (w, h) = (width.max(0) as usize, height.max(0) as usize);
    let mut out = vec![0u8; w * h];
    if w == 0 || h == 0 {
        return out;
    }
    let whole = [IRect::new(0, 0, width, height)];
    let islands: &[IRect] = if mask.islands.is_empty() {
        &whole
    } else {
        &mask.islands
    };
    for island in islands {
        let (left, top) = (island.left.max(0), island.top.max(0));
        let (right, bottom) = (island.right.min(width), island.bottom.min(height));
        if right <= left || bottom <= top {
            continue;
        }
        let half_w = f64::from(island.width()) / 2.0;
        let half_h = f64::from(island.height()) / 2.0;
        let radius = f64::from(mask.radius.max(0)).min(half_w).min(half_h);
        let (cx, cy) = (
            f64::from(island.left) + half_w,
            f64::from(island.top) + half_h,
        );
        for y in top..bottom {
            let py = f64::from(y) + 0.5;
            for x in left..right {
                let px = f64::from(x) + 0.5;
                let qx = (px - cx).abs() - (half_w - radius);
                let qy = (py - cy).abs() - (half_h - radius);
                let outside = (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt();
                let distance = outside + qx.max(qy).min(0.0) - radius;
                let value = ((1.0 - distance).clamp(0.0, 1.0) * 255.0).round() as u8;
                let cell = &mut out[y as usize * w + x as usize];
                *cell = (*cell).max(value);
            }
        }
    }
    out
}

/// Заливка панели в кадре захвата: цвет (премультиплицированный) и альфа.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Fill {
    /// `[r, g, b]`.
    pub color: [u8; 3],
    pub alpha: u8,
}

impl Default for Fill {
    fn default() -> Self {
        Self {
            color: [0x2e, 0x31, 0x31],
            alpha: 245,
        }
    }
}

/// Самое частое значение в гистограмме. Окно сглаживает шум акрила в 1–2 единицы:
/// без него частота делилась бы между соседними значениями. Внутри найденного окна
/// берётся само частое значение, а не его край.
fn mode(bins: &[u32; 256], reach: usize) -> u8 {
    let window = |center: usize| center.saturating_sub(reach)..=(center + reach).min(255);
    let mut best = (0u32, 0usize);
    for center in 0..256usize {
        let total: u32 = bins[window(center)].iter().sum();
        if total > best.0 {
            best = (total, center);
        }
    }
    let mut value = (0u32, best.1);
    for index in window(best.1) {
        if bins[index] > value.0 {
            value = (bins[index], index);
        }
    }
    value.1 as u8
}

/// Альфа, начиная с которой пиксель считается частью видимой карточки меню, а не тенью.
const CARD_ALPHA_THRESHOLD: u8 = 128;
/// Минимальный размер окна современного меню (DIP) и видимой карточки (px).
const MIN_MODERN_MENU_W_DIP: i32 = 100;
const MIN_MODERN_MENU_H_DIP: i32 = 48;
const MIN_CARD_SIDE_PX: i32 = 32;

/// Находит прямоугольник видимой карточки меню в захваченном кадре, отсекая прозрачную
/// тень по краям. Возвращает `None`, если карточка не найдена или слишком мала.
pub(crate) fn card_bounds(capture: &[u8], width: i32, height: i32) -> Option<IRect> {
    if width <= 0 || height <= 0 {
        return None;
    }
    let count = width as usize * height as usize;
    if capture.len() < count * 4 {
        return None;
    }
    let (mut min_x, mut min_y) = (width, height);
    let (mut max_x, mut max_y) = (-1, -1);
    for y in 0..height {
        let row = y as usize * width as usize * 4;
        for x in 0..width {
            if capture[row + x as usize * 4 + 3] >= CARD_ALPHA_THRESHOLD {
                min_x = min_x.min(x);
                min_y = min_y.min(y);
                max_x = max_x.max(x);
                max_y = max_y.max(y);
            }
        }
    }
    if max_x < min_x || max_y < min_y {
        return None;
    }
    if max_x - min_x + 1 < MIN_CARD_SIDE_PX || max_y - min_y + 1 < MIN_CARD_SIDE_PX {
        return None;
    }
    Some(IRect::new(min_x, min_y, max_x + 1, max_y + 1))
}

/// Заливка по кадру захвата: самый частый цвет и альфа внутри формы. Заливка занимает
/// большую часть панели, а значки, поиск и верхняя линия — меньшую, поэтому мода
/// надёжнее выборки с одной строки. `None`, если в форме нет полностью покрытых
/// пикселей.
pub(crate) fn estimate_fill(capture: &[u8], cover: &[u8]) -> Option<Fill> {
    let sample = |min_alpha: u8| -> Option<Fill> {
        let mut histogram = [[0u32; 256]; 4];
        let mut counted = 0u32;
        for (pixel, &c) in capture.as_chunks::<4>().0.iter().zip(cover) {
            if c == 255 && pixel[3] >= min_alpha {
                histogram[0][usize::from(pixel[2])] += 1;
                histogram[1][usize::from(pixel[1])] += 1;
                histogram[2][usize::from(pixel[0])] += 1;
                histogram[3][usize::from(pixel[3])] += 1;
                counted += 1;
            }
        }
        (counted > 0).then(|| Fill {
            color: [
                mode(&histogram[0], 2),
                mode(&histogram[1], 2),
                mode(&histogram[2], 2),
            ],
            alpha: mode(&histogram[3], 0),
        })
    };
    sample(CARD_ALPHA_THRESHOLD).or_else(|| sample(1))
}

/// Составляет кадр наложения (премультиплицированный BGRA).
///
/// * `capture` — кадр захвата панели (премультиплицированный BGRA);
/// * `cover` — покрытие формы (см. [`coverage`]);
/// * `background` — готовый фон того же размера (BGRA, непрозрачный);
/// * `background_alpha` — его непрозрачность, 0–255 (прозрачность подложки);
/// * `fill` — заливка панели в кадре.
///
/// Пиксель кадра смешан из заливки и содержимого в неизвестной доле `a`. Её даёт
/// наибольшая из двух оценок: расстояние от цвета до цвета заливки и превышение альфы
/// над альфой заливки (значок непрозрачен, заливка почти). Заливка вычитается
/// пропорционально `1 − a`, а на её место ложится фон: где разницы нет, остаётся
/// чистый фон, где она велика, — пиксель кадра без изменений. Пиксели с нулевой альфой
/// лежат вне области окна панели и содержимого не несут.
#[cfg(test)]
pub(crate) fn compose(
    capture: &[u8],
    cover: &[u8],
    background: &[u8],
    background_alpha: u8,
    fill: Fill,
    out: &mut [u8],
) {
    compose_surface(
        capture,
        cover,
        background,
        background_alpha,
        fill,
        out,
        false,
    );
}

/// То же, что [`compose`], но при `preserve_shadow = true` сохраняет родную мягкую тень
/// современного меню WinUI вокруг карточки (`cover == 0`, альфа ниже порога карточки).
pub(crate) fn compose_surface(
    capture: &[u8],
    cover: &[u8],
    background: &[u8],
    background_alpha: u8,
    fill: Fill,
    out: &mut [u8],
    preserve_shadow: bool,
) {
    let count = cover.len();
    if capture.len() < count * 4 || background.len() < count * 4 || out.len() < count * 4 {
        return;
    }
    let [fill_r, fill_g, fill_b] = fill.color.map(i32::from);
    let fill_alpha = i32::from(fill.alpha);
    let layer = u32::from(background_alpha);
    for index in 0..count {
        let m = u32::from(cover[index]);
        let target = &mut out[index * 4..index * 4 + 4];
        let pixel = &capture[index * 4..index * 4 + 4];
        if m == 0 {
            if preserve_shadow && pixel[3] > 0 && pixel[3] < CARD_ALPHA_THRESHOLD {
                target.copy_from_slice(pixel);
            } else {
                target.copy_from_slice(&[0, 0, 0, 0]);
            }
            continue;
        }
        let (b, g, r, alpha) = (
            i32::from(pixel[0]),
            i32::from(pixel[1]),
            i32::from(pixel[2]),
            i32::from(pixel[3]),
        );
        let a = if alpha == 0 {
            0
        } else {
            let distance = (r - fill_r)
                .abs()
                .max((g - fill_g).abs())
                .max((b - fill_b).abs());
            let by_color = (distance - FILL_TOLERANCE).clamp(0, FILL_SPAN) * 255 / FILL_SPAN;
            let by_alpha = if fill_alpha <= 250 {
                ((alpha - fill_alpha - 1).max(0) * 255 / (254 - fill_alpha)).min(255)
            } else {
                0
            };
            by_color.max(by_alpha) as u32
        };
        // Содержимое без заливки, премультиплицированное: P − (1 − a)·F.
        let keep = 255 - a as i32;
        let content = |value: i32, fill: i32| -> u32 {
            ((value * 255 - fill * keep).max(0) as u32 / 255).min(a)
        };
        let content_b = content(b, fill_b);
        let content_g = content(g, fill_g);
        let content_r = content(r, fill_r);
        // Фон с учётом формы и прозрачности подложки.
        let back_alpha = layer * m / 255;
        let back = |channel: u8| u32::from(channel) * back_alpha / 255;
        let source = &background[index * 4..index * 4 + 4];
        let covered = a * m / 255;
        let rest = 255 - covered;
        let blend = |content: u32, back: u32| (content * m / 255 + back * rest / 255).min(255);
        target[0] = blend(content_b, back(source[0])) as u8;
        target[1] = blend(content_g, back(source[1])) as u8;
        target[2] = blend(content_r, back(source[2])) as u8;
        target[3] = (covered + back_alpha * rest / 255).min(255) as u8;
    }
}

// ---- точечные рисунки GDI -------------------------------------------------------

/// 32-битный DIB с собственным контекстом: из него показывается готовый кадр, и на нём
/// же рисуется фон.
struct Dib {
    dc: HDC,
    bitmap: HBITMAP,
    previous: HGDIOBJ,
    bits: *mut u8,
    width: i32,
    height: i32,
}

impl Dib {
    fn new(width: i32, height: i32) -> Option<Self> {
        if width <= 0 || height <= 0 {
            return None;
        }
        // SAFETY: GDI получает локальный BITMAPINFO для 32-битного DIB без палитры
        // и адрес для возврата пикселей. Экранный DC освобождается после создания.
        unsafe {
            let screen = GetDC(null_mut());
            let mut info: BITMAPINFO = std::mem::zeroed();
            info.bmiHeader.biSize = size_of::<BITMAPINFOHEADER>() as u32;
            info.bmiHeader.biWidth = width;
            info.bmiHeader.biHeight = -height;
            info.bmiHeader.biPlanes = 1;
            info.bmiHeader.biBitCount = 32;
            info.bmiHeader.biCompression = BI_RGB;
            let mut bits: *mut c_void = null_mut();
            let bitmap = CreateDIBSection(screen, &info, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
            let dc = CreateCompatibleDC(screen);
            ReleaseDC(null_mut(), screen);
            if bitmap.is_null() || bits.is_null() || dc.is_null() {
                if !bitmap.is_null() {
                    DeleteObject(bitmap);
                }
                if !dc.is_null() {
                    DeleteDC(dc);
                }
                return None;
            }
            let previous = SelectObject(dc, bitmap);
            Some(Self {
                dc,
                bitmap,
                previous,
                bits: bits.cast(),
                width,
                height,
            })
        }
    }

    fn len(&self) -> usize {
        self.width as usize * self.height as usize * 4
    }

    fn bytes(&self) -> &[u8] {
        // SAFETY: Успешный CreateDIBSection выделил width × height × 4 байта без
        // отступов между строками. `self` удерживает HBITMAP на всё время заимствования.
        unsafe { std::slice::from_raw_parts(self.bits, self.len()) }
    }

    fn bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: `self` удерживает DIB того же размера, а `&mut self` даёт
        // исключительный доступ к пикселям между вызовами GDI.
        unsafe { std::slice::from_raw_parts_mut(self.bits, self.len()) }
    }
}

impl Drop for Dib {
    fn drop(&mut self) {
        // SAFETY: DIB владеет bitmap и memory DC. Сначала возвращаем объект,
        // полученный при SelectObject, затем освобождаем bitmap и DC.
        unsafe {
            SelectObject(self.dc, self.previous);
            DeleteObject(self.bitmap);
            DeleteDC(self.dc);
        }
    }
}

// ---- окно-наложение ---------------------------------------------------------------

fn register_class() -> bool {
    static READY: OnceLock<bool> = OnceLock::new();
    *READY.get_or_init(|| unsafe {
        let class = WNDCLASSW {
            lpfnWndProc: Some(overlay_proc),
            hInstance: GetModuleHandleW(null()),
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            lpszClassName: w!("TaktGlassOverlay"),
            ..std::mem::zeroed()
        };
        RegisterClassW(&class) != 0
    })
}

unsafe extern "system" fn overlay_proc(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match message {
        WM_NCHITTEST => HTTRANSPARENT as LRESULT,
        WM_MOUSEACTIVATE => MA_NOACTIVATE as LRESULT,
        _ => unsafe { DefWindowProcW(hwnd, message, wparam, lparam) },
    }
}

fn create_overlay() -> Option<HWND> {
    if !register_class() {
        return None;
    }
    // SAFETY: Класс зарегистрирован, строки Win32 статические и оканчиваются NUL.
    // У окна нет родителя, меню и указателя на пользовательские данные.
    let hwnd = unsafe {
        CreateWindowExW(
            WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW | WS_EX_TOPMOST,
            w!("TaktGlassOverlay"),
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
    // Углы рисует само наложение: системное скругление не нужно.
    let preference = DWMWCP_DONOTROUND;
    // SAFETY: HWND получен выше, DWM читает ровно 4 байта локального значения.
    unsafe {
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE as _,
            (&preference as *const i32).cast::<c_void>(),
            4,
        );
    }
    Some(hwnd)
}

/// Пластина с системным размытием под панелью: сквозь прозрачный фон виден не резкий
/// рабочий стол, а размытый. Лежит под настоящей панелью, поэтому клики не перехватывает:
/// их принимает панель, а вне острова пластины нет.
fn register_plate_class() -> bool {
    static READY: OnceLock<bool> = OnceLock::new();
    *READY.get_or_init(|| unsafe {
        let class = WNDCLASSW {
            lpfnWndProc: Some(plate_proc),
            hInstance: GetModuleHandleW(null()),
            lpszClassName: w!("TaktGlassPlate"),
            ..std::mem::zeroed()
        };
        RegisterClassW(&class) != 0
    })
}

unsafe extern "system" fn plate_proc(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match message {
        // Фон рисует DWM; окно сама ничего не закрашивает.
        WM_ERASEBKGND => 1,
        WM_MOUSEACTIVATE => MA_NOACTIVATE as LRESULT,
        _ => unsafe { DefWindowProcW(hwnd, message, wparam, lparam) },
    }
}

fn create_plate() -> Option<HWND> {
    if !register_plate_class() {
        return None;
    }
    let hwnd = unsafe {
        CreateWindowExW(
            WS_EX_TRANSPARENT | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW | WS_EX_TOPMOST,
            w!("TaktGlassPlate"),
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
    (!hwnd.is_null()).then_some(hwnd)
}

#[repr(C)]
struct AccentPolicy {
    state: u32,
    flags: u32,
    color: u32,
    animation: u32,
}

#[repr(C)]
struct CompositionData {
    attribute: u32,
    data: *mut c_void,
    size: u32,
}

/// Включает размытие того, что лежит под окном (`ACCENT_ENABLE_BLURBEHIND`). DWM
/// размывает прямоугольник окна целиком и область окна не учитывает, поэтому пластин
/// столько же, сколько островов, и каждая по размеру своего острова.
fn blur_behind(hwnd: HWND) {
    type Api = unsafe extern "system" fn(HWND, *mut CompositionData) -> BOOL;
    static API: OnceLock<Option<Api>> = OnceLock::new();
    let api = *API.get_or_init(|| unsafe {
        use windows_sys::Win32::System::LibraryLoader::GetProcAddress;
        let user32 = GetModuleHandleW(w!("user32.dll"));
        if user32.is_null() {
            return None;
        }
        GetProcAddress(user32, c"SetWindowCompositionAttribute".as_ptr().cast()).map(|function| {
            std::mem::transmute::<unsafe extern "system" fn() -> isize, Api>(function)
        })
    });
    let Some(api) = api else {
        return;
    };
    let mut policy = AccentPolicy {
        state: 3,
        flags: 0,
        color: 0,
        animation: 0,
    };
    let mut data = CompositionData {
        attribute: 19,
        data: (&mut policy as *mut AccentPolicy).cast(),
        size: size_of::<AccentPolicy>() as u32,
    };
    unsafe { api(hwnd, &mut data) };
}

fn window_rect(hwnd: HWND) -> Option<RECT> {
    let mut rect = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    (unsafe { GetWindowRect(hwnd, &mut rect) } != 0
        && rect.right > rect.left
        && rect.bottom > rect.top)
        .then_some(rect)
}

fn is_cloaked(hwnd: HWND) -> bool {
    let mut value = 0u32;
    unsafe {
        DwmGetWindowAttribute(
            hwnd,
            DWMWA_CLOAKED as _,
            (&mut value as *mut u32).cast::<c_void>(),
            4,
        ) >= 0
            && value != 0
    }
}

fn ex_style(hwnd: HWND) -> u32 {
    unsafe { GetWindowLongW(hwnd, GWL_EXSTYLE) as u32 }
}

fn set_ex_style(hwnd: HWND, style: u32) {
    // SAFETY: HWND передаётся Win32 как непрозрачный дескриптор. Флаги сохраняют
    // положение, размер, Z-порядок и активацию при обновлении расширенного стиля.
    unsafe {
        SetWindowLongW(hwnd, GWL_EXSTYLE, style as i32);
        SetWindowPos(
            hwnd,
            null_mut(),
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
        );
    }
}

// ---- охранный процесс -----------------------------------------------------------------

/// Режим запуска охранника: `takt.exe --takt-guard`.
const GUARD_FLAG: &str = "--takt-guard";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Возвращает настоящей панели прежний вид: слой снимается, если его добавили мы,
/// иначе возвращается полная непрозрачность.
pub(crate) fn restore_real(hwnd: HWND, added_layer: bool) {
    // SAFETY: В том числе для HWND из guard-канала. Значение передаётся по значению
    // как непрозрачный Win32-дескриптор. Rust его не разыменовывает.
    if unsafe { IsWindow(hwnd) } == 0 {
        return;
    }
    if added_layer {
        set_ex_style(hwnd, ex_style(hwnd) & !WS_EX_LAYERED);
    } else if ex_style(hwnd) & WS_EX_LAYERED != 0 {
        // SAFETY: WS_EX_LAYERED проверен выше. Win32 получает только скаляры.
        // Проверка окна не удерживает его от уничтожения или повторной выдачи HWND.
        unsafe { SetLayeredWindowAttributes(hwnd, 0, 255, LWA_ALPHA) };
    }
}

/// Разбирает строки протокола охранника `hide <окно> <слой>` и `show <окно>`. Остаются
/// окна, которые спрятаны и не показаны обратно: `окно -> слой добавили мы`.
fn parse_guard_lines(lines: impl IntoIterator<Item = String>) -> HashMap<isize, bool> {
    let mut hidden: HashMap<isize, bool> = HashMap::new();
    for line in lines {
        let mut parts = line.split_whitespace();
        match (
            parts.next(),
            parts.next().and_then(|value| value.parse::<isize>().ok()),
        ) {
            (Some("hide"), Some(handle)) => {
                hidden.insert(handle, parts.next() == Some("1"));
            }
            (Some("show"), Some(handle)) => {
                hidden.remove(&handle);
            }
            _ => {}
        }
    }
    hidden
}

/// Запуск как охранник. Читает со стандартного входа строки протокола. Когда Такт
/// завершается (даже аварийно), канал закрывается, и охранник возвращает панелям вид,
/// а затем сам завершается. `Some(код)` — это был охранник, и обычный запуск не нужен.
pub(crate) fn guard_mode() -> Option<i32> {
    if std::env::args_os()
        .nth(1)
        .is_none_or(|arg| arg != GUARD_FLAG)
    {
        return None;
    }
    let lines = std::io::stdin().lock().lines().map_while(Result::ok);
    for (handle, added) in parse_guard_lines(lines) {
        // В штатном запуске stdin соединён с родителем через анонимный канал.
        // Режим можно вызвать отдельно, поэтому строки сами по себе не удостоверяют HWND.
        restore_real(handle as HWND, added);
    }
    Some(0)
}

/// Дочерний охранник. Живёт, пока открыт канал: его закрывает завершение Такта.
struct Guard {
    child: Child,
    input: Option<ChildStdin>,
}

impl Guard {
    fn spawn() -> Option<Self> {
        let exe = std::env::current_exe().ok()?;
        let mut command = std::process::Command::new(exe);
        command
            .arg(GUARD_FLAG)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW);
        let mut child = command.spawn().ok()?;
        // Родитель хранит конец записи. Его закрытие даёт охраннику EOF.
        let input = child.stdin.take()?;
        Some(Self {
            child,
            input: Some(input),
        })
    }

    fn tell(&mut self, line: &str) {
        if let Some(input) = self.input.as_mut() {
            let _ = writeln!(input, "{line}");
            let _ = input.flush();
        }
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        // Закрытый канал отпускает охранника; дожидаемся, пока он отработает.
        self.input = None;
        let _ = self.child.wait();
    }
}

// ---- слой над одной панелью -------------------------------------------------------------

/// Всё, что слою нужно от потока для одного прохода.
struct Pass<'a> {
    surface: Surface,
    layer: &'a backdrop::Settings,
    paint: &'a PaintState,
    serial: u64,
    thread_id: u32,
    device: Option<&'a wgc::Device>,
}

struct Overlay {
    target: HWND,
    hwnd: HWND,
    rect: Option<RECT>,
    mask: Mask,
    cover: Vec<u8>,
    fill: Fill,
    background: Vec<u8>,
    background_serial: u64,
    grabber: Option<wgc::Grabber>,
    /// Последний кадр захвата (премультиплицированный BGRA).
    frame: Vec<u8>,
    output: Option<Dib>,
    shown: bool,
    /// Настоящая панель спрятана нами (слой с альфой 1).
    hidden: bool,
    /// Слой на настоящей панели добавили мы.
    added_layer: bool,
    /// Нужно ли пересоставить кадр, даже если захват ничего не прислал.
    dirty: bool,
    /// Пластины с размытием под панелью, по одной на остров, и их прямоугольники.
    plates: Vec<(HWND, (i32, i32, i32, i32))>,
}

impl Overlay {
    fn create(target: HWND) -> Option<Self> {
        Some(Self {
            target,
            hwnd: create_overlay()?,
            rect: None,
            mask: Mask::default(),
            cover: Vec::new(),
            fill: Fill::default(),
            background: Vec::new(),
            background_serial: u64::MAX,
            grabber: None,
            frame: Vec::new(),
            output: None,
            shown: false,
            hidden: false,
            added_layer: false,
            dirty: true,
            plates: Vec::new(),
        })
    }

    /// Ставит или убирает пластины с размытием. Они нужны, только когда фон прозрачен,
    /// настоящая панель спрятана и пользователь просил размытие.
    fn update_plate(&mut self, wanted: bool, rect: RECT) {
        if !wanted {
            self.drop_plates();
            return;
        }
        let whole = [IRect::new(
            0,
            0,
            rect.right - rect.left,
            rect.bottom - rect.top,
        )];
        let islands: &[IRect] = if self.mask.islands.is_empty() {
            &whole
        } else {
            &self.mask.islands
        };
        let rects: Vec<(i32, i32, i32, i32)> = islands
            .iter()
            .map(|island| {
                (
                    rect.left + island.left,
                    rect.top + island.top,
                    island.width(),
                    island.height(),
                )
            })
            .collect();
        while self.plates.len() > rects.len() {
            if let Some((plate, _)) = self.plates.pop() {
                unsafe { DestroyWindow(plate) };
            }
        }
        for (index, wanted_rect) in rects.iter().enumerate() {
            if self.plates.len() <= index {
                let Some(plate) = create_plate() else {
                    return;
                };
                blur_behind(plate);
                self.plates.push((plate, (0, 0, 0, 0)));
            }
            let (plate, current) = &mut self.plates[index];
            unsafe {
                if *current != *wanted_rect {
                    SetWindowPos(
                        *plate,
                        self.target,
                        wanted_rect.0,
                        wanted_rect.1,
                        wanted_rect.2,
                        wanted_rect.3,
                        SWP_NOACTIVATE | SWP_SHOWWINDOW,
                    );
                    *current = *wanted_rect;
                }
                // Прямо под настоящей панелью.
                if GetWindow(self.target, GW_HWNDNEXT) != *plate && index == 0 {
                    SetWindowPos(
                        *plate,
                        self.target,
                        0,
                        0,
                        0,
                        0,
                        SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW,
                    );
                }
            }
        }
    }

    fn drop_plates(&mut self) {
        for (plate, _) in self.plates.drain(..) {
            unsafe { DestroyWindow(plate) };
        }
    }

    /// Прячет настоящую панель (альфа 1) или возвращает её. Если слоем уже пользуется
    /// кто-то другой, панель не трогаем.
    fn hide_real(&mut self, hide: bool, guard: &mut Option<Guard>) {
        if unsafe { IsWindow(self.target) } == 0 {
            // Окна уже нет. Охранник всё равно должен забыть его: номер окна могут
            // выдать другому окну, и возвращать ему «вид» нельзя.
            if self.hidden
                && let Some(guard) = guard.as_mut()
            {
                guard.tell(&format!("show {}", self.target as isize));
            }
            self.hidden = false;
            self.added_layer = false;
            return;
        }
        if hide == self.hidden {
            return;
        }
        if hide {
            let style = ex_style(self.target);
            if style & WS_EX_LAYERED == 0 {
                set_ex_style(self.target, style | WS_EX_LAYERED);
                self.added_layer = true;
            } else if !self.added_layer {
                return;
            }
            // Пытаемся записать восстановление до изменения альфы. Запись и flush
            // выполняются по возможности, подтверждения от охранника нет.
            if guard.is_none() {
                *guard = Guard::spawn();
            }
            if let Some(guard) = guard.as_mut() {
                guard.tell(&format!(
                    "hide {} {}",
                    self.target as isize,
                    u8::from(self.added_layer)
                ));
            }
            // SAFETY: Мы проверили HWND и запросили WS_EX_LAYERED либо уже владеем
            // этим слоем. Win32 получает дескриптор и альфу по значению.
            unsafe { SetLayeredWindowAttributes(self.target, 0, HIDDEN_ALPHA, LWA_ALPHA) };
            self.hidden = true;
        } else {
            restore_real(self.target, self.added_layer);
            if let Some(guard) = guard.as_mut() {
                guard.tell(&format!("show {}", self.target as isize));
            }
            self.added_layer = false;
            self.hidden = false;
        }
    }

    fn hide_overlay(&mut self) {
        if self.shown {
            unsafe { ShowWindow(self.hwnd, SW_HIDE) };
            self.shown = false;
        }
        self.drop_plates();
    }

    /// Ставит наложение прямо над панелью в порядке окон.
    fn stack(&self) {
        unsafe {
            if GetWindow(self.hwnd, GW_HWNDNEXT) == self.target {
                return;
            }
            let above = GetWindow(self.target, GW_HWNDPREV);
            let after = if above.is_null() {
                HWND_TOPMOST
            } else if above == self.hwnd {
                return;
            } else {
                above
            };
            SetWindowPos(
                self.hwnd,
                after,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW,
            );
        }
    }

    /// Один проход. Настоящая панель прячется, только когда наложение уже на экране.
    fn update(&mut self, mask: &Mask, pass: &Pass, guard: &mut Option<Guard>) {
        let target = self.target;
        let visible = unsafe { IsWindowVisible(target) } != 0
            && unsafe { IsIconic(target) } == 0
            && !is_cloaked(target);
        let Some(rect) = visible.then(|| window_rect(target)).flatten() else {
            #[cfg(debug_assertions)]
            debug_stats::event(&format!("hide overlay: target {target:?} not visible"));
            self.hide_overlay();
            self.hide_real(false, guard);
            return;
        };
        let (width, height) = (rect.right - rect.left, rect.bottom - rect.top);
        let moved = self.rect.is_none_or(|old| {
            (old.left, old.top, old.right, old.bottom)
                != (rect.left, rect.top, rect.right, rect.bottom)
        });
        let resized = self
            .rect
            .is_none_or(|old| (old.right - old.left, old.bottom - old.top) != (width, height));
        if pass.surface == Surface::ModernMenu {
            if resized {
                self.mask = mask.clone();
                self.cover.clear();
                self.background_serial = u64::MAX;
            }
        } else if moved || self.mask != *mask {
            self.mask = mask.clone();
            self.cover = coverage(width, height, &self.mask);
            self.dirty = true;
        }
        if resized {
            // Размер изменился: захват, кадр и буфер вывода строятся заново.
            self.grabber = None;
            self.frame.clear();
            self.output = Dib::new(width, height);
        }
        if moved {
            self.rect = Some(rect);
            self.dirty = true;
        }
        if self.grabber.is_none()
            && let Some(device) = pass.device
        {
            self.grabber =
                wgc::Grabber::new(device, target as isize, width, height, pass.thread_id);
        }
        if let Some(grabber) = self.grabber.as_mut()
            && grabber.take_ready()
            && grabber.latest(&mut self.frame)
        {
            #[cfg(debug_assertions)]
            debug_stats::event(&format!("frame for {target:?}"));
            self.dirty = true;
        }
        if pass.surface == Surface::ModernMenu && !self.frame.is_empty() {
            let Some(card) = card_bounds(&self.frame, width, height) else {
                if self.shown {
                    self.hide_overlay();
                    self.hide_real(false, guard);
                }
                return;
            };
            let effective = Mask {
                islands: vec![card],
                radius: mask.radius,
            };
            if self.mask != effective {
                self.mask = effective;
                self.cover = coverage(width, height, &self.mask);
                self.background_serial = u64::MAX;
                self.dirty = true;
            }
        }
        if self.background_serial != pass.serial || moved {
            self.render_background(rect, pass.paint, pass.surface);
            self.background_serial = pass.serial;
            self.dirty = true;
        }
        if self.dirty && !self.frame.is_empty() {
            self.present(
                rect,
                pass.layer.surface_alpha(),
                pass.surface == Surface::ModernMenu,
            );
            self.dirty = false;
        }
        if self.shown {
            self.stack();
        }
        // Открытое меню «Пуск» поднимает окно панели в слой выше обычных окон, и наложение
        // не может лечь над ним. Невидимая панель не мешает: наложение видно под ней.
        // Современное меню WinUI имеет прозрачную тень вокруг карточки, поэтому родное
        // окно также прячется при показанном наложении, иначе его заливка смешается с фоном.
        let always_hide = matches!(pass.surface, Surface::Taskbar | Surface::ModernMenu);
        self.hide_real(
            (always_hide || pass.layer.see_through > 0) && self.shown,
            guard,
        );
        self.update_plate(
            pass.layer.blur_behind && pass.layer.see_through > 0 && self.hidden,
            rect,
        );
    }

    fn render_background(&mut self, rect: RECT, paint: &PaintState, surface: Surface) {
        let (width, height) = (rect.right - rect.left, rect.bottom - rect.top);
        let Some(canvas) = Dib::new(width, height) else {
            return;
        };
        if surface == Surface::ModernMenu
            && paint.attach == backdrop::Attach::Window
            && self.mask.islands.len() == 1
        {
            let card = self.mask.islands[0];
            let card_screen = RECT {
                left: rect.left + card.left,
                top: rect.top + card.top,
                right: rect.left + card.right,
                bottom: rect.top + card.bottom,
            };
            unsafe { SetViewportOrgEx(canvas.dc, card.left, card.top, null_mut()) };
            backdrop::draw(
                canvas.dc,
                backdrop::monitor_rect(self.target),
                card_screen,
                paint,
            );
            unsafe { SetViewportOrgEx(canvas.dc, 0, 0, null_mut()) };
        } else {
            backdrop::draw(canvas.dc, backdrop::monitor_rect(self.target), rect, paint);
        }
        self.background.clear();
        self.background.extend_from_slice(canvas.bytes());
        // Обязательно непрозрачный: GDI оставляет в альфе нули.
        for pixel in self.background.as_chunks_mut::<4>().0 {
            pixel[3] = 255;
        }
    }

    /// Составляет кадр и выставляет его окну-наложению.
    fn present(&mut self, rect: RECT, alpha: u8, preserve_shadow: bool) {
        if let Some(fill) = estimate_fill(&self.frame, &self.cover) {
            self.fill = fill;
        }
        let Some(output) = self.output.as_mut() else {
            return;
        };
        if self.background.len() != output.len() || self.frame.len() != output.len() {
            return;
        }
        compose_surface(
            &self.frame,
            &self.cover,
            &self.background,
            alpha,
            self.fill,
            output.bytes_mut(),
            preserve_shadow,
        );
        #[cfg(debug_assertions)]
        {
            debug_stats::PRESENTS.fetch_add(1, Ordering::Relaxed);
            // Отладка: последний кадр и оценка заливки в файл (только если задан путь).
            if let Ok(path) = std::env::var("TAKT_GLASS_DUMP") {
                let name = format!("{path}.{}x{}", output.width, output.height);
                let _ = std::fs::write(format!("{name}.bgra"), &self.frame);
                let _ = std::fs::write(
                    format!("{name}.txt"),
                    format!(
                        "{:?}
",
                        self.fill
                    ),
                );
            }
        }
        let position = POINT {
            x: rect.left,
            y: rect.top,
        };
        let size = SIZE {
            cx: output.width,
            cy: output.height,
        };
        let origin = POINT { x: 0, y: 0 };
        let blend = BLENDFUNCTION {
            BlendOp: AC_SRC_OVER as u8,
            BlendFlags: 0,
            SourceConstantAlpha: 255,
            AlphaFormat: AC_SRC_ALPHA as u8,
        };
        // SAFETY: Оверлей создан с WS_EX_LAYERED и использует попиксельную альфу.
        // `output` удерживает DC и DIB нужного размера с премультиплицированным BGRA.
        // Позиция, размер, начало и параметры смешивания живут до возврата Win32.
        unsafe {
            UpdateLayeredWindow(
                self.hwnd,
                null_mut(),
                &position,
                &size,
                output.dc,
                &origin,
                0,
                &blend,
                ULW_ALPHA,
            );
            if !self.shown {
                SetWindowPos(
                    self.hwnd,
                    HWND_TOPMOST,
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW,
                );
                self.shown = true;
            }
        }
    }

    /// Возвращает панель и убирает наложение.
    fn release(mut self, guard: &mut Option<Guard>) {
        self.drop_plates();
        self.hide_real(false, guard);
        self.grabber = None;
        // SAFETY: `release` потребляет оверлей и уничтожает его HWND в потоке окна.
        unsafe { DestroyWindow(self.hwnd) };
    }
}

/// Счётчики и журнал для проверок на живой панели (только отладочная сборка).
#[cfg(debug_assertions)]
mod debug_stats {
    use std::io::Write;
    use std::sync::atomic::AtomicU64;

    pub static PRESENTS: AtomicU64 = AtomicU64::new(0);

    /// Строка в файл из `TAKT_GLASS_EVENTS`, если он задан.
    pub fn event(message: &str) {
        if let Ok(path) = std::env::var("TAKT_GLASS_EVENTS") {
            let time = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_millis() % 1_000_000);
            let _ = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .and_then(|mut file| writeln!(file, "{time:>6} {message}"));
        }
    }
}

// ---- подготовка картинки в фоне -----------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct PrepKey {
    path: String,
    stamp: (u64, u64),
    look: Look,
}

struct PrepResult {
    key: PrepKey,
    media: Option<Arc<Media>>,
    outcome: Result<Prepared, String>,
}

#[derive(Default)]
struct Preparer {
    media: Option<(String, (u64, u64), Arc<Media>)>,
    ready: Option<PrepKey>,
    job: Option<Arc<Mutex<Option<PrepResult>>>>,
    error: Option<String>,
}

impl Preparer {
    fn key_for(layer: &backdrop::Settings) -> PrepKey {
        let use_image = layer.source == backdrop::Source::Image && !layer.image.is_empty();
        PrepKey {
            path: if use_image {
                layer.image.clone()
            } else {
                String::new()
            },
            stamp: if use_image {
                backdrop::file_stamp(&layer.image)
            } else {
                (0, 0)
            },
            look: layer.look(),
        }
    }

    /// Просит нужный набор кадров. Сплошной цвет готов сразу.
    fn request(&mut self, layer: &backdrop::Settings) -> Option<Prepared> {
        let key = Self::key_for(layer);
        if self.ready.as_ref() == Some(&key) || self.job.is_some() {
            return None;
        }
        if key.path.is_empty() {
            self.error = None;
            self.ready = Some(key.clone());
            return Some(media::prepare_color(&key.look));
        }
        let cached = self
            .media
            .as_ref()
            .filter(|(path, stamp, _)| *path == key.path && *stamp == key.stamp)
            .map(|(_, _, media)| Arc::clone(media));
        let slot = Arc::new(Mutex::new(None));
        let worker_slot = Arc::clone(&slot);
        std::thread::spawn(move || {
            let (media, outcome) = match cached {
                Some(media) => (Some(Arc::clone(&media)), Ok(media)),
                None => match Media::load(Path::new(&key.path)) {
                    Ok(media) => {
                        let media = Arc::new(media);
                        (Some(Arc::clone(&media)), Ok(media))
                    }
                    Err(error) => (None, Err(error)),
                },
            };
            let outcome = outcome.map(|media| media::prepare(&media, &key.look));
            if let Ok(mut guard) = worker_slot.lock() {
                *guard = Some(PrepResult {
                    key,
                    media,
                    outcome,
                });
            }
        });
        self.job = Some(slot);
        None
    }

    /// Забирает готовый результат подготовки.
    fn poll(&mut self) -> Option<Prepared> {
        let result = self
            .job
            .as_ref()
            .and_then(|slot| slot.lock().ok().and_then(|mut slot| slot.take()))?;
        self.job = None;
        let PrepResult {
            key,
            media,
            outcome,
        } = result;
        if let Some(media) = media {
            self.media = Some((key.path.clone(), key.stamp, media));
        }
        match outcome {
            Ok(prepared) => {
                self.error = None;
                self.ready = Some(key);
                Some(prepared)
            }
            Err(error) => {
                // Вместо картинки показываем цвет, чтобы панель не оставалась пустой.
                self.error = Some(error);
                let fallback = media::prepare_color(&key.look);
                self.ready = Some(key);
                Some(fallback)
            }
        }
    }
}

// ---- поток --------------------------------------------------------------------------

/// Класс окон классических меню.
const CLASSIC_MENU_CLASS: &str = "#32768";
/// Классы окон современных всплывающих меню Windows 11 (WinUI / XAML).
const MODERN_MENU_CLASSES: [&str; 2] = [
    "Microsoft.UI.Content.PopupWindowSiteBridge",
    "Xaml_WindowedPopupClass",
];
/// Радиус скругления окна меню в Windows 11, DIP.
const MENU_RADIUS_DIP: i32 = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MenuKind {
    Classic,
    Modern,
}

fn menu_kind_from_class(class: &str) -> Option<MenuKind> {
    if class == CLASSIC_MENU_CLASS {
        Some(MenuKind::Classic)
    } else if MODERN_MENU_CLASSES.contains(&class) {
        Some(MenuKind::Modern)
    } else {
        None
    }
}

/// Что показывает слой: панель задач, классическое или современное меню.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Surface {
    Taskbar,
    ClassicMenu,
    ModernMenu,
}

impl Surface {
    fn layer_index(self) -> usize {
        match self {
            Self::Taskbar => 0,
            Self::ClassicMenu | Self::ModernMenu => 1,
        }
    }
}

/// Один набор настроек фона со своей картинкой, кадрами и счётчиком изменений.
struct Layer {
    settings: Option<backdrop::Settings>,
    paint: PaintState,
    preparer: Preparer,
    serial: u64,
    animate_due: Option<Instant>,
    /// Когда в следующий раз проверять, не изменился ли файл картинки.
    recheck_due: Option<Instant>,
}

impl Layer {
    fn new() -> Self {
        Self {
            settings: None,
            paint: PaintState::new(),
            preparer: Preparer::default(),
            serial: 0,
            animate_due: None,
            recheck_due: None,
        }
    }

    fn set(&mut self, settings: Option<backdrop::Settings>) {
        let Some(settings) = settings else {
            *self = Self::new();
            return;
        };
        self.paint.fit = settings.fit;
        self.paint.attach = settings.attach;
        self.paint.base = settings.color;
        if !settings.animate {
            self.paint.frame = 0;
        }
        if let Some(prepared) = self.preparer.request(&settings) {
            self.apply_prepared(prepared);
        }
        self.settings = Some(settings);
        self.recheck_due = None;
        // Цвет, подгонка и привязка влияют на фон и без новой картинки.
        self.serial += 1;
    }

    fn apply_prepared(&mut self, prepared: Prepared) {
        self.paint.canvas = backdrop::make_canvas(prepared);
        self.paint.frame = 0;
        self.animate_due = None;
        self.serial += 1;
    }

    /// Забирает готовую картинку, перечитывает файл при изменении и меняет кадр GIF.
    /// Возвращает, через сколько слою нужен следующий проход.
    fn tick(&mut self, now: Instant) -> Option<Duration> {
        if let Some(prepared) = self.preparer.poll() {
            self.apply_prepared(prepared);
        }
        let settings = self.settings.clone()?;
        // Картинка, изменившаяся за время подготовки или на диске, запрашивается ещё раз.
        // Дату файла читаем не на каждом проходе.
        if self.recheck_due.is_none_or(|due| now >= due) {
            self.recheck_due = Some(now + Duration::from_secs(2));
            if let Some(prepared) = self.preparer.request(&settings) {
                self.apply_prepared(prepared);
            }
        }
        self.advance_animation(&settings, now);
        let mut next: Option<Duration> = None;
        if let Some(due) = self.animate_due {
            next = Some(due.saturating_duration_since(now));
        }
        if self.preparer.job.is_some() {
            next = Some(next.map_or(PREPARE_POLL, |value| value.min(PREPARE_POLL)));
        }
        next
    }

    fn advance_animation(&mut self, settings: &backdrop::Settings, now: Instant) {
        let Some(canvas) = self.paint.canvas.as_ref() else {
            return;
        };
        let count = canvas.frames.len();
        if count < 2 || !settings.animate {
            self.animate_due = None;
            return;
        }
        if self.animate_due.is_some_and(|due| now < due) {
            return;
        }
        let next = (self.paint.frame + 1) % count;
        let delay = canvas.delays.get(next).copied().unwrap_or(100);
        self.paint.frame = next;
        self.animate_due =
            Some(now + Duration::from_millis(u64::from(delay.max(media::MIN_DELAY_MS))));
        self.serial += 1;
    }
}

/// Окна классических и современных меню на экране, кроме меню самого Такта.
fn menu_windows() -> Vec<(HWND, MenuKind)> {
    unsafe extern "system" fn collect(hwnd: HWND, param: LPARAM) -> BOOL {
        let found = unsafe { &mut *(param as *mut Vec<(HWND, MenuKind)>) };
        if let Some(kind) = menu_kind(hwnd)
            && unsafe { IsWindowVisible(hwnd) } != 0
            && !is_cloaked(hwnd)
            && !own_window(hwnd)
            && (kind == MenuKind::Classic || is_modern_menu_candidate(hwnd))
        {
            found.push((hwnd, kind));
        }
        1
    }
    let mut found: Vec<(HWND, MenuKind)> = Vec::new();
    unsafe {
        EnumWindows(
            Some(collect),
            (&mut found as *mut Vec<(HWND, MenuKind)>) as LPARAM,
        )
    };
    found
}

fn menu_kind(hwnd: HWND) -> Option<MenuKind> {
    let mut buffer = [0u16; 64];
    let len = unsafe { GetClassNameW(hwnd, buffer.as_mut_ptr(), buffer.len() as i32) };
    if len <= 0 {
        return None;
    }
    let class = String::from_utf16_lossy(&buffer[..len as usize]);
    menu_kind_from_class(&class)
}

fn is_modern_menu_candidate(hwnd: HWND) -> bool {
    if ex_style(hwnd) & WS_EX_TRANSPARENT != 0 {
        return false;
    }
    let Some(rect) = window_rect(hwnd) else {
        return false;
    };
    let (width, height) = (rect.right - rect.left, rect.bottom - rect.top);
    let dpi = unsafe { windows_sys::Win32::UI::HiDpi::GetDpiForWindow(hwnd) }.max(96) as i32;
    let width_dip = width * 96 / dpi;
    let height_dip = height * 96 / dpi;
    if width_dip < MIN_MODERN_MENU_W_DIP || height_dip < MIN_MODERN_MENU_H_DIP {
        return false;
    }
    if let Some(mon) = backdrop::monitor_rect(hwnd) {
        let mon_w = (mon.right - mon.left).max(1);
        let mon_h = (mon.bottom - mon.top).max(1);
        if width * 100 >= mon_w * 85 && height * 100 >= mon_h * 85 {
            return false;
        }
    }
    true
}

fn own_window(hwnd: HWND) -> bool {
    let mut process = 0u32;
    unsafe { GetWindowThreadProcessId(hwnd, &mut process) };
    process == std::process::id()
}

/// Скругление окна меню в пикселях: у Windows 11 оно фиксировано в DIP.
fn menu_radius(hwnd: HWND) -> i32 {
    let dpi = unsafe { windows_sys::Win32::UI::HiDpi::GetDpiForWindow(hwnd) }.max(96);
    MENU_RADIUS_DIP * dpi as i32 / 96
}

/// Событие меню от WinEvent: поток должен немедленно провести проход.
static MENU_EVENT: AtomicBool = AtomicBool::new(false);

unsafe extern "system" fn menu_event(
    _hook: HWINEVENTHOOK,
    _event: u32,
    hwnd: HWND,
    object: i32,
    _child: i32,
    _thread: u32,
    _time: u32,
) {
    if object == OBJID_WINDOW && !hwnd.is_null() && menu_kind(hwnd).is_some() {
        MENU_EVENT.store(true, Ordering::Release);
    }
}

/// Всё состояние потока наложений. Выделено из потока, чтобы проверять без него.
struct State {
    spec: Option<Arc<Spec>>,
    overlays: HashMap<isize, Overlay>,
    layers: [Layer; 2],
    status: Arc<Mutex<Status>>,
    guard: Option<Guard>,
    device: Option<wgc::Device>,
    device_failed: bool,
    thread_id: u32,
    menu_hooks: Vec<HWINEVENTHOOK>,
}

impl State {
    fn new(status: Arc<Mutex<Status>>, thread_id: u32) -> Self {
        Self {
            spec: None,
            overlays: HashMap::new(),
            layers: [Layer::new(), Layer::new()],
            status,
            guard: None,
            device: None,
            device_failed: false,
            thread_id,
            menu_hooks: Vec::new(),
        }
    }

    fn set(&mut self, spec: Spec) {
        let taskbar = (!spec.targets.is_empty()).then(|| spec.layer.clone());
        self.layers[Surface::Taskbar.layer_index()].set(taskbar);
        self.layers[Surface::ClassicMenu.layer_index()].set(spec.menu.clone());
        self.set_menu_hooks(spec.menu.is_some());
        self.spec = Some(Arc::new(spec));
    }

    /// Появление и исчезновение меню будит поток сразу, не дожидаясь очередного такта.
    fn set_menu_hooks(&mut self, wanted: bool) {
        if wanted && self.menu_hooks.is_empty() {
            for (from, to) in [
                (EVENT_SYSTEM_MENUPOPUPSTART, EVENT_SYSTEM_MENUPOPUPEND),
                (EVENT_OBJECT_CREATE, EVENT_OBJECT_HIDE),
                (EVENT_OBJECT_LOCATIONCHANGE, EVENT_OBJECT_LOCATIONCHANGE),
            ] {
                let hook = unsafe {
                    SetWinEventHook(
                        from,
                        to,
                        null_mut(),
                        Some(menu_event),
                        0,
                        0,
                        WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS,
                    )
                };
                if !hook.is_null() {
                    self.menu_hooks.push(hook);
                }
            }
        } else if !wanted {
            for hook in self.menu_hooks.drain(..) {
                unsafe { UnhookWinEvent(hook) };
            }
        }
    }

    /// Один проход по всем панелям и меню. Возвращает, через сколько нужен следующий.
    fn pass(&mut self, now: Instant) -> Duration {
        let mut next = HEARTBEAT;
        for layer in &mut self.layers {
            if let Some(due) = layer.tick(now) {
                next = next.min(due);
            }
        }
        let Some(spec) = self.spec.clone() else {
            return next;
        };
        if self.device.is_none() && !self.device_failed {
            self.device = wgc::Device::new();
            self.device_failed = self.device.is_none();
        }

        // Цели прохода: панели из запроса и меню, найденные сейчас.
        let mut targets: Vec<(isize, Surface, Mask)> = spec
            .targets
            .iter()
            .map(|target| (target.hwnd, Surface::Taskbar, target.mask.clone()))
            .collect();
        if spec.menu.is_some() {
            for (hwnd, kind) in menu_windows() {
                let surface = match kind {
                    MenuKind::Classic => Surface::ClassicMenu,
                    MenuKind::Modern => Surface::ModernMenu,
                };
                targets.push((
                    hwnd as isize,
                    surface,
                    Mask {
                        islands: Vec::new(),
                        radius: menu_radius(hwnd),
                    },
                ));
            }
        }
        let stale: Vec<isize> = self
            .overlays
            .keys()
            .copied()
            .filter(|handle| {
                !targets.iter().any(|(live, _, _)| live == handle)
                    || unsafe { IsWindow(*handle as HWND) } == 0
            })
            .collect();
        for handle in stale {
            #[cfg(debug_assertions)]
            debug_stats::event(&format!("release overlay for {handle:#x}"));
            if let Some(overlay) = self.overlays.remove(&handle) {
                overlay.release(&mut self.guard);
            }
        }
        for (handle, surface, mask) in &targets {
            let hwnd = *handle as HWND;
            if unsafe { IsWindow(hwnd) } == 0 {
                continue;
            }
            if !self.overlays.contains_key(handle) {
                match Overlay::create(hwnd) {
                    Some(overlay) => {
                        #[cfg(debug_assertions)]
                        debug_stats::event(&format!("create overlay for {handle:#x}"));
                        self.overlays.insert(*handle, overlay);
                    }
                    None => continue,
                }
            }
            let layer = &self.layers[surface.layer_index()];
            let Some(settings) = layer.settings.as_ref() else {
                continue;
            };
            if let Some(overlay) = self.overlays.get_mut(handle) {
                let pass = Pass {
                    surface: *surface,
                    layer: settings,
                    paint: &layer.paint,
                    serial: layer.serial,
                    thread_id: self.thread_id,
                    device: self.device.as_ref(),
                };
                overlay.update(mask, &pass, &mut self.guard);
            }
        }
        self.publish();
        next.max(Duration::from_millis(4))
    }

    fn publish(&self) {
        let taskbar = &self.layers[Surface::Taskbar.layer_index()];
        let error = taskbar.preparer.error.clone().or_else(|| {
            self.device_failed
                .then(|| "Захват окна панели недоступен на этом компьютере.".to_string())
        });
        let status = Status {
            overlays: self.overlays.len(),
            visible: self
                .overlays
                .values()
                .filter(|overlay| overlay.shown)
                .count(),
            frames: taskbar
                .paint
                .canvas
                .as_ref()
                .map_or(0, |canvas| canvas.frames.len()),
            preparing: self.layers.iter().any(|layer| layer.preparer.job.is_some()),
            error,
        };
        if let Ok(mut guard) = self.status.lock() {
            *guard = status;
        }
    }

    /// Убирает наложения и возвращает панели прежний вид.
    fn clear(&mut self) {
        self.set_menu_hooks(false);
        for (_, overlay) in self.overlays.drain() {
            overlay.release(&mut self.guard);
        }
        // Охранник больше не нужен: все панели возвращены.
        self.guard = None;
        self.spec = None;
        self.layers = [Layer::new(), Layer::new()];
        self.publish();
    }
}

enum Command {
    Set(Spec),
    Stop,
}

struct Worker {
    sender: Sender<Command>,
    join: JoinHandle<()>,
    thread_id: Arc<AtomicU32>,
}

fn run(receiver: Receiver<Command>, thread_id: Arc<AtomicU32>, status: Arc<Mutex<Status>>) {
    let id = unsafe {
        // Очередь сообщений создаётся первым же обращением к ней.
        let mut message: MSG = std::mem::zeroed();
        PeekMessageW(&mut message, null_mut(), 0, 0, PM_NOREMOVE);
        let id = GetCurrentThreadId();
        thread_id.store(id, Ordering::Release);
        id
    };
    let mut state = State::new(status, id);
    #[cfg(debug_assertions)]
    let mut log_due = Instant::now() + Duration::from_secs(2);
    let mut next_due = Instant::now();
    'outer: loop {
        #[cfg(debug_assertions)]
        if Instant::now() >= log_due {
            log_due = Instant::now() + Duration::from_secs(2);
            if let Ok(path) = std::env::var("TAKT_GLASS_LOG") {
                let presents = debug_stats::PRESENTS.swap(0, Ordering::Relaxed);
                let line = format!("presents/2s={presents}\n");
                let _ = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .and_then(|mut file| file.write_all(line.as_bytes()));
            }
        }
        let mut wanted = MENU_EVENT.swap(false, Ordering::AcqRel);
        loop {
            match receiver.try_recv() {
                Ok(Command::Set(spec)) => {
                    state.set(spec);
                    wanted = true;
                }
                Ok(Command::Stop) | Err(TryRecvError::Disconnected) => break 'outer,
                Err(TryRecvError::Empty) => break,
            }
        }
        let now = Instant::now();
        if wanted || now >= next_due {
            next_due = now + state.pass(now);
        }
        let wait = next_due.saturating_duration_since(Instant::now());
        unsafe {
            MsgWaitForMultipleObjectsEx(
                0,
                null(),
                wait.as_millis().min(u128::from(u32::MAX)) as u32,
                QS_ALLINPUT,
                MWMO_INPUTAVAILABLE,
            );
            let mut message: MSG = std::mem::zeroed();
            while PeekMessageW(&mut message, null_mut(), 0, 0, PM_REMOVE) != 0 {
                // Новый кадр захвата и команды приходят как `WM_APP` потоку.
                if message.message == WM_APP {
                    next_due = Instant::now();
                }
                TranslateMessage(&message);
                DispatchMessageW(&message);
            }
        }
        if MENU_EVENT.load(Ordering::Acquire) {
            next_due = Instant::now();
        }
    }
    state.clear();
}

/// Управление потоком наложений из движка эффектов.
#[derive(Default)]
pub(crate) struct Glass {
    worker: Option<Worker>,
    sent: Option<Spec>,
    status: Arc<Mutex<Status>>,
}

impl Glass {
    pub fn status(&self) -> Status {
        self.status
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    pub fn is_active(&self) -> bool {
        self.worker.is_some()
    }

    /// Приводит наложения в соответствие с запросом. `None` — убрать всё.
    pub fn sync(&mut self, spec: Option<Spec>) {
        let Some(spec) = spec else {
            self.stop();
            return;
        };
        if self.worker.is_none() {
            self.start();
        }
        if self.sent.as_ref() == Some(&spec) {
            return;
        }
        if let Some(worker) = &self.worker
            && worker.sender.send(Command::Set(spec.clone())).is_ok()
        {
            wake(worker);
        }
        self.sent = Some(spec);
    }

    fn start(&mut self) {
        let (sender, receiver) = mpsc::channel();
        let thread_id = Arc::new(AtomicU32::new(0));
        let status = Arc::clone(&self.status);
        let id = Arc::clone(&thread_id);
        let spawned = std::thread::Builder::new()
            .name("takt-glass".into())
            .spawn(move || run(receiver, id, status));
        if let Ok(join) = spawned {
            self.worker = Some(Worker {
                sender,
                join,
                thread_id,
            });
        }
    }

    /// Останавливает поток: наложения убраны, панели возвращены.
    pub fn stop(&mut self) {
        self.sent = None;
        if let Some(worker) = self.worker.take() {
            let _ = worker.sender.send(Command::Stop);
            wake(&worker);
            let _ = worker.join.join();
        }
        if let Ok(mut guard) = self.status.lock() {
            *guard = Status::default();
        }
    }
}

impl Drop for Glass {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Будит поток, который ждёт сообщений.
fn wake(worker: &Worker) {
    let id = worker.thread_id.load(Ordering::Acquire);
    if id != 0 {
        unsafe { PostThreadMessageW(id, WM_APP, 0, 0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn whole() -> Mask {
        Mask::default()
    }

    /// Заливка панели в кадре захвата: премультиплицированный цвет и альфа 245.
    const FILL: Fill = Fill {
        color: [46, 49, 49],
        alpha: 245,
    };
    /// Тот же цвет как пиксель кадра (BGRA).
    const FILL_PIXEL: [u8; 4] = [49, 49, 46, 245];

    #[test]
    fn coverage_is_full_inside_and_empty_outside_the_islands() {
        let mask = Mask {
            islands: vec![IRect::new(10, 2, 30, 14)],
            radius: 4,
        };
        let cells = coverage(40, 16, &mask);
        let at = |x: usize, y: usize| cells[y * 40 + x];
        assert_eq!(at(20, 8), 255, "середина острова");
        assert_eq!(at(2, 8), 0, "вне острова");
        assert_eq!(at(35, 8), 0);
        assert_eq!(at(20, 0), 0, "над островом");
        assert!(at(10, 2) < 128, "угол скруглён: крайний пиксель почти пуст");
        assert_eq!(at(20, 2), 255, "верхняя кромка без скругления сплошная");
    }

    #[test]
    fn an_empty_island_list_covers_the_whole_window() {
        let cells = coverage(12, 5, &whole());
        assert!(cells.iter().all(|&value| value == 255));
        assert_eq!(coverage(0, 5, &whole()).len(), 0);
    }

    #[test]
    fn the_fill_is_the_most_common_color_not_the_brightest_line() {
        let (w, h) = (16usize, 8usize);
        let mut capture = vec![0u8; w * h * 4];
        for pixel in capture.as_chunks_mut::<4>().0 {
            pixel.copy_from_slice(&FILL_PIXEL);
        }
        // Верхняя линия светлее заливки, как на настоящей панели, и пара значков.
        for x in 0..w {
            capture[x * 4..x * 4 + 4].copy_from_slice(&[81, 81, 78, 255]);
        }
        capture[(3 * w + 5) * 4..(3 * w + 5) * 4 + 4].copy_from_slice(&[255, 255, 255, 255]);
        // Шум заливки не должен ломать результат.
        capture[(4 * w + 2) * 4..(4 * w + 2) * 4 + 4].copy_from_slice(&[51, 51, 48, 245]);
        let cover = vec![255u8; w * h];
        assert_eq!(estimate_fill(&capture, &cover), Some(FILL));
        assert_eq!(estimate_fill(&capture, &vec![0u8; w * h]), None);
        // Пиксели вне области окна (альфа 0) в оценке не участвуют.
        let mut outside = capture.clone();
        for pixel in outside.as_chunks_mut::<4>().0.iter_mut().skip(w * 4) {
            pixel.copy_from_slice(&[0, 0, 0, 0]);
        }
        assert_eq!(estimate_fill(&outside, &cover), Some(FILL));
    }

    fn pixel_of(out: &[u8], index: usize) -> [u8; 4] {
        out[index * 4..index * 4 + 4].try_into().unwrap()
    }

    #[test]
    fn the_fill_is_replaced_by_the_background_and_content_stays() {
        // Три пикселя: чистая заливка, яркий значок, пустота вне области окна.
        let mut capture = Vec::new();
        capture.extend_from_slice(&FILL_PIXEL);
        capture.extend_from_slice(&[250, 250, 250, 255]);
        capture.extend_from_slice(&[0, 0, 0, 0]);
        let cover = [255u8, 255, 0];
        let background = [10, 200, 30, 255, 10, 200, 30, 255, 10, 200, 30, 255];
        let mut out = [0u8; 12];
        compose(&capture, &cover, &background, 255, FILL, &mut out);
        assert_eq!(
            pixel_of(&out, 0),
            [10, 200, 30, 255],
            "заливка заменена фоном"
        );
        assert_eq!(pixel_of(&out, 1), [250, 250, 250, 255], "значок сохранён");
        assert_eq!(pixel_of(&out, 2), [0, 0, 0, 0], "вне формы пусто");
    }

    #[test]
    fn a_dark_icon_is_kept_because_it_is_more_opaque_than_the_fill() {
        // Цвет почти как у заливки, но пиксель непрозрачен: это значок, а не заливка.
        let capture = [50u8, 52, 50, 255];
        let mut out = [0u8; 4];
        compose(&capture, &[255], &[200, 100, 50, 255], 255, FILL, &mut out);
        assert_eq!(
            pixel_of(&out, 0),
            [50, 52, 50, 255],
            "тёмная часть значка не заменяется фоном"
        );
    }

    #[test]
    fn pixels_outside_the_window_region_never_become_content() {
        // Полупрозрачный край формы над пустым пикселем снимка: только фон.
        let capture = [0u8, 0, 0, 0];
        let mut out = [0u8; 4];
        compose(&capture, &[128], &[200, 100, 50, 255], 255, FILL, &mut out);
        let pixel = pixel_of(&out, 0);
        assert_eq!(pixel[3], 128);
        assert_eq!(pixel[0], 100, "цвет фона, ослабленный покрытием");
    }

    #[test]
    fn a_translucent_background_keeps_the_icons_opaque() {
        let mut capture = Vec::new();
        capture.extend_from_slice(&FILL_PIXEL);
        capture.extend_from_slice(&[250, 250, 250, 255]);
        let cover = [255u8, 255];
        let background = [200u8, 100, 50, 255, 200, 100, 50, 255];
        let mut out = [0u8; 8];
        // 50% прозрачности подложки.
        compose(&capture, &cover, &background, 128, FILL, &mut out);
        let fill_pixel = pixel_of(&out, 0);
        let icon_pixel = pixel_of(&out, 1);
        assert_eq!(fill_pixel[3], 128, "фон наполовину прозрачен");
        assert_eq!(fill_pixel[0], 100, "премультиплицированный цвет фона");
        assert_eq!(
            icon_pixel,
            [250, 250, 250, 255],
            "значок остаётся непрозрачным"
        );
    }

    #[test]
    fn a_faint_highlight_stays_faint_instead_of_becoming_solid() {
        // Подсветка при наведении: заливка + 12 единиц цвета при той же альфе.
        let capture = [61u8, 61, 58, 245];
        let mut out = [0u8; 4];
        compose(&capture, &[255], &[0, 0, 0, 255], 255, FILL, &mut out);
        let pixel = pixel_of(&out, 0);
        assert_eq!(pixel[3], 255, "поверх непрозрачного фона кадр непрозрачен");
        assert!(
            pixel[0] > 0 && pixel[0] < 40,
            "подсветка осветляет фон, а не заливает панель целиком: {pixel:?}"
        );
    }

    #[test]
    fn the_output_is_always_valid_premultiplied_alpha() {
        let mut capture = Vec::new();
        let mut background = Vec::new();
        for value in 0..=255u32 {
            capture.extend_from_slice(&[
                value as u8,
                (value * 3 % 256) as u8,
                (255 - value) as u8,
                (value * 5 % 256) as u8,
            ]);
            background.extend_from_slice(&[(value * 7 % 256) as u8, 255 - value as u8, 90, 255]);
        }
        let cover: Vec<u8> = (0..256).map(|value| value as u8).collect();
        for alpha in [0u8, 77, 255] {
            let mut out = vec![0u8; 256 * 4];
            compose(&capture, &cover, &background, alpha, FILL, &mut out);
            for pixel in out.as_chunks::<4>().0 {
                assert!(
                    pixel[0] <= pixel[3] && pixel[1] <= pixel[3] && pixel[2] <= pixel[3],
                    "цвет не больше альфы: {pixel:?}"
                );
            }
        }
    }

    #[test]
    fn the_guard_remembers_only_windows_that_are_still_hidden() {
        let lines = [
            "hide 10 1",
            "hide 20 0",
            "show 10",
            "junk",
            "hide x 1",
            "hide 30 1",
        ]
        .map(String::from);
        let hidden = parse_guard_lines(lines);
        assert_eq!(hidden, HashMap::from([(20isize, false), (30isize, true)]));
        assert!(parse_guard_lines(Vec::new()).is_empty());
    }

    struct TestWindow(HWND);

    impl Drop for TestWindow {
        fn drop(&mut self) {
            unsafe { DestroyWindow(self.0) };
        }
    }

    /// Окно вне экрана с уникальным классом, чтобы параллельные тесты не пересекались.
    fn test_window(extra: u32) -> TestWindow {
        use std::sync::atomic::AtomicU32;
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let name: Vec<u16> = format!(
            "TaktGlassTest_{}_{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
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
                WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_TOPMOST | extra,
                name.as_ptr(),
                name.as_ptr(),
                WS_POPUP | WS_VISIBLE,
                -4000,
                -4000,
                80,
                40,
                null_mut(),
                null_mut(),
                instance,
                null(),
            );
            assert!(!hwnd.is_null(), "тестовое окно не создано");
            TestWindow(hwnd)
        }
    }

    #[test]
    fn restoring_a_hidden_window_removes_only_the_layer_we_added() {
        // Слой добавили мы: после возврата его нет.
        let ours = test_window(0);
        set_ex_style(ours.0, ex_style(ours.0) | WS_EX_LAYERED);
        unsafe { SetLayeredWindowAttributes(ours.0, 0, HIDDEN_ALPHA, LWA_ALPHA) };
        restore_real(ours.0, true);
        assert_eq!(ex_style(ours.0) & WS_EX_LAYERED, 0);

        // Слой чужой (альфа 1 поставили мы поверх него): слой остаётся, альфа полная.
        let theirs = test_window(WS_EX_LAYERED);
        unsafe { SetLayeredWindowAttributes(theirs.0, 0, HIDDEN_ALPHA, LWA_ALPHA) };
        restore_real(theirs.0, false);
        assert_ne!(ex_style(theirs.0) & WS_EX_LAYERED, 0);
        let (mut key, mut alpha, mut flags) = (0u32, 0u8, 0u32);
        assert_ne!(
            unsafe { GetLayeredWindowAttributes(theirs.0, &mut key, &mut alpha, &mut flags) },
            0
        );
        assert_eq!(alpha, 255);

        // Окна уже нет: ничего не падает.
        let gone = test_window(0);
        let handle = gone.0;
        drop(gone);
        restore_real(handle, true);
    }

    #[test]
    fn an_overlay_sits_directly_above_its_target_and_goes_away_with_it() {
        let target = test_window(0);
        let mut overlay = Overlay::create(target.0).expect("наложение создано");
        overlay.shown = true;
        unsafe {
            SetWindowPos(
                overlay.hwnd,
                HWND_TOPMOST,
                -4000,
                -4000,
                80,
                40,
                SWP_NOACTIVATE | SWP_SHOWWINDOW,
            );
        }
        overlay.stack();
        assert_eq!(
            unsafe { GetWindow(overlay.hwnd, GW_HWNDNEXT) },
            target.0,
            "наложение прямо над панелью"
        );
        let hwnd = overlay.hwnd;
        overlay.release(&mut None);
        assert_eq!(unsafe { IsWindow(hwnd) }, 0, "окно наложения уничтожено");
        assert_eq!(ex_style(target.0) & WS_EX_LAYERED, 0, "панель не тронута");
    }

    #[test]
    fn the_worker_follows_the_request_and_returns_the_window() {
        let target = test_window(0);
        let status = Arc::new(Mutex::new(Status::default()));
        let mut state = State::new(status, 0);
        let mut layer = backdrop::Settings {
            enabled: true,
            ..backdrop::Settings::default()
        };
        layer.see_through = 0;
        state.set(Spec {
            targets: vec![TargetSpec {
                hwnd: target.0 as isize,
                mask: Mask::default(),
            }],
            layer,
            menu: None,
        });
        state.pass(Instant::now());
        assert_eq!(state.overlays.len(), 1, "для панели создано наложение");

        // Запрос без целей убирает наложения.
        state.set(Spec {
            targets: Vec::new(),
            layer: backdrop::Settings::default(),
            menu: None,
        });
        state.pass(Instant::now());
        assert!(state.overlays.is_empty());
        state.clear();
    }

    #[test]
    fn an_empty_request_is_recognised_and_menus_alone_are_enough() {
        let nothing = Spec {
            targets: Vec::new(),
            layer: backdrop::Settings::default(),
            menu: None,
        };
        assert!(nothing.is_empty());
        let menus = Spec {
            menu: Some(backdrop::Settings::default()),
            ..nothing
        };
        assert!(!menus.is_empty());
    }

    #[test]
    fn menu_classes_recognise_classic_and_modern_windows_11_popups() {
        assert_eq!(menu_kind_from_class("#32768"), Some(MenuKind::Classic));
        assert_eq!(
            menu_kind_from_class("Microsoft.UI.Content.PopupWindowSiteBridge"),
            Some(MenuKind::Modern)
        );
        assert_eq!(
            menu_kind_from_class("Xaml_WindowedPopupClass"),
            Some(MenuKind::Modern)
        );
        assert_eq!(menu_kind_from_class("CabinetWClass"), None);
        assert_eq!(menu_kind_from_class("Shell_TrayWnd"), None);
    }

    #[test]
    fn card_bounds_finds_visible_card_and_ignores_shadow_and_blank_frames() {
        let (w, h) = (80, 60);
        let blank = vec![0u8; (w * h * 4) as usize];
        assert_eq!(card_bounds(&blank, w, h), None);

        // Только тень без плотной карточки: не считается карточкой.
        let mut shadow_only = vec![0u8; (w * h * 4) as usize];
        for pixel in shadow_only.as_chunks_mut::<4>().0 {
            pixel[3] = 40;
        }
        assert_eq!(card_bounds(&shadow_only, w, h), None);

        // Тень по краям + плотная карточка внутри (10..60, 8..50).
        let mut frame = shadow_only;
        for y in 8..50 {
            for x in 10..60 {
                let idx = (y * w + x) as usize * 4;
                frame[idx + 3] = 245;
            }
        }
        assert_eq!(card_bounds(&frame, w, h), Some(IRect::new(10, 8, 60, 50)));
    }

    #[test]
    fn estimate_fill_ignores_faint_shadow_pixels_around_modern_menu() {
        let mut capture = Vec::new();
        // Полупрозрачная тень внутри/вне маски не должна сбивать оценку заливки.
        for _ in 0..8 {
            capture.extend_from_slice(&[0, 0, 0, 40]);
        }
        for _ in 0..4 {
            capture.extend_from_slice(&FILL_PIXEL);
        }
        let cover = vec![255u8; 12];
        assert_eq!(estimate_fill(&capture, &cover), Some(FILL));
    }

    #[test]
    fn modern_menu_composition_preserves_native_drop_shadow_outside_card() {
        // Пиксель тени вне карточки (cover == 0, альфа 40), пиксель заливки внутри (cover == 255).
        let mut capture = Vec::new();
        capture.extend_from_slice(&[10, 12, 14, 40]);
        capture.extend_from_slice(&FILL_PIXEL);
        let cover = [0u8, 255];
        let background = [20, 40, 60, 255, 20, 40, 60, 255];
        let mut out = [0u8; 8];

        compose_surface(&capture, &cover, &background, 255, FILL, &mut out, true);
        assert_eq!(
            pixel_of(&out, 0),
            [10, 12, 14, 40],
            "родная тень современного меню сохраняется"
        );
        assert_eq!(
            pixel_of(&out, 1),
            [20, 40, 60, 255],
            "фон карточки заменяет заливку"
        );
    }
}
