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

use crate::backdrop::{self, PaintState, Preparer};
use crate::media::{self, IRect};
use crate::wgc;
use std::collections::HashMap;
use std::ffi::c_void;
use std::io::{BufRead, Write};
use std::os::windows::process::CommandExt;
use std::process::{Child, ChildStdin, Stdio};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Graphics::Dwm::{DwmGetWindowAttribute, DwmSetWindowAttribute};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::{
    GetCurrentThreadId, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows_sys::Win32::UI::Accessibility::{HWINEVENTHOOK, SetWinEventHook, UnhookWinEvent};
use windows_sys::Win32::UI::WindowsAndMessaging::*;
use windows_sys::core::{BOOL, w};

const DWMWA_CLOAKED: u32 = 14;
const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
const DWMWA_BORDER_COLOR: u32 = 34;
const DWMWA_COLOR_NONE: u32 = 0xFFFF_FFFE;
const DWMWCP_DONOTROUND: i32 = 1;
const DWMWCP_ROUND: i32 = 2;
const DWMWCP_ROUNDSMALL: i32 = 3;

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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct BorderSpec {
    /// Цвет рамки (`0xRRGGBB`).
    pub color: u32,
    /// Прозрачность (`0..=255`; `0` — отключено).
    pub alpha: u8,
    /// Толщина (`0..=3`).
    pub width: u8,
}

impl BorderSpec {
    fn visible_width(self) -> u8 {
        if self.alpha == 0 { 0 } else { self.width }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TargetSpec {
    pub hwnd: isize,
    pub pid: u32,
    pub mask: Mask,
    pub border: BorderSpec,
    pub strip_top_line: bool,
    pub see_through_override: Option<u8>,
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
    coverage_with_border(width, height, mask, 0).0
}

/// Возвращает `(fill_coverage, border_ring_coverage)` за один проход.
pub(crate) fn coverage_with_border(
    width: i32,
    height: i32,
    mask: &Mask,
    border_width: u8,
) -> (Vec<u8>, Vec<u8>) {
    let (w, h) = (width.max(0) as usize, height.max(0) as usize);
    let mut out = vec![0u8; w * h];
    let mut ring = vec![0u8; w * h];
    if w == 0 || h == 0 {
        return (out, ring);
    }
    let bw = f64::from(border_width.min(4));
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
                let pos = y as usize * w + x as usize;
                out[pos] = out[pos].max(value);
                if bw > 0.0 {
                    let outer = (0.5 - distance).clamp(0.0, 1.0);
                    let inner = ((0.5 - bw) - distance).clamp(0.0, 1.0);
                    let rv = ((outer - inner).clamp(0.0, 1.0) * 255.0).round() as u8;
                    ring[pos] = ring[pos].max(rv);
                }
            }
        }
    }
    (out, ring)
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
    let stride = if cover.len() >= 4096 { 4 } else { 1 };
    let sample = |min_alpha: u8, step: usize| -> Option<Fill> {
        let mut histogram = [[0u32; 256]; 4];
        let mut counted = 0u32;
        for (pixel, &c) in capture.as_chunks::<4>().0.iter().zip(cover).step_by(step) {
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
    sample(CARD_ALPHA_THRESHOLD, stride)
        .or_else(|| sample(1, stride))
        .or_else(|| {
            (stride > 1)
                .then(|| sample(CARD_ALPHA_THRESHOLD, 1).or_else(|| sample(1, 1)))
                .flatten()
        })
}

/// Проверяет, содержит ли захваченный кадр реальные значки/текст поверх заливки,
/// чтобы пустой сбойный кадр WGC (например, при открытии меню «Пуск») не скрыл панель.
#[cfg(test)]
pub(crate) fn frame_has_content(capture: &[u8], cover: &[u8], fill: Fill) -> bool {
    frame_has_content_ex(capture, cover, fill, 0, 0)
}

pub(crate) fn frame_has_content_ex(
    capture: &[u8],
    cover: &[u8],
    fill: Fill,
    skip_top_rows: usize,
    row_width: usize,
) -> bool {
    if cover.is_empty() || capture.len() < cover.len() * 4 {
        return false;
    }
    let start = if skip_top_rows > 0 && row_width > 0 {
        (skip_top_rows * row_width).min(cover.len())
    } else {
        0
    };
    let cover = &cover[start..];
    let pixels = &capture.as_chunks::<4>().0[start..];
    let step = if cover.len() >= 16_384 { 2 } else { 1 };
    let min_hits = if cover.len() >= 16_384 { 48 } else { 16 };
    let [fr, fg, fb] = fill.color.map(i32::from);
    let fa = i32::from(fill.alpha);
    let mut hits = 0u32;
    for (pixel, &c) in pixels.iter().zip(cover).step_by(step) {
        if c < 128 {
            continue;
        }
        let a = i32::from(pixel[3]);
        if a < 32 {
            continue;
        }
        let dist = (i32::from(pixel[2]) - fr)
            .abs()
            .max((i32::from(pixel[1]) - fg).abs())
            .max((i32::from(pixel[0]) - fb).abs());
        if dist >= 18 || (fa <= 248 && a > fa + 6) {
            hits += 1;
            if hits >= min_hits {
                return true;
            }
        }
    }
    false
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

/// Быстрое точное деление на 255 для значений `0..=65025`.
#[inline(always)]
fn fast_div255(value: u32) -> u32 {
    (value + 1 + (value >> 8)) >> 8
}

/// Режим адаптации контрастности текста меню при несовпадении полярности фона.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MenuRemap {
    None,
    LightToDark,
    DarkToLight,
}

#[inline(always)]
fn pixel_luma(r: i32, g: i32, b: i32) -> i32 {
    (77 * r + 150 * g + 29 * b) >> 8
}

/// Средняя яркость подложки (0..=255) внутри маски меню.
pub(crate) fn estimate_bg_luma(background: &[u8], cover: &[u8]) -> Option<u8> {
    if cover.is_empty() || background.len() < cover.len() * 4 {
        return None;
    }
    let stride = if cover.len() >= 4096 { 4 } else { 1 };
    let mut sum = 0u64;
    let mut count = 0u64;
    for (pixel, &c) in background
        .as_chunks::<4>()
        .0
        .iter()
        .zip(cover)
        .step_by(stride)
    {
        if c >= 128 {
            sum += pixel_luma(
                i32::from(pixel[2]),
                i32::from(pixel[1]),
                i32::from(pixel[0]),
            ) as u64;
            count += 1;
        }
    }
    (count > 0).then_some((sum / count) as u8)
}

/// Выбирает перекраску текста меню, если полярность заливки окна и своего фона не совпадает.
pub(crate) fn menu_remap_mode(fill: Fill, bg_luma: u8) -> MenuRemap {
    let fill_luma = pixel_luma(
        i32::from(fill.color[0]),
        i32::from(fill.color[1]),
        i32::from(fill.color[2]),
    );
    if fill_luma >= 150 && bg_luma < 128 {
        MenuRemap::LightToDark
    } else if fill_luma <= 105 && bg_luma >= 140 {
        MenuRemap::DarkToLight
    } else {
        MenuRemap::None
    }
}

/// Ищет доминирующий цвет выделения (hover) в одной строке меню.
fn detect_row_hover(
    capture: &[u8],
    cover: &[u8],
    row_start: usize,
    row_width: usize,
    fill: [i32; 3],
) -> Option<[i32; 3]> {
    let mut total = 0usize;
    let mut fill_matches = 0usize;
    let mut cand = [0i32; 3];
    let mut votes = 0i32;
    for x in 0..row_width {
        let idx = row_start + x;
        let pixel = &capture[idx * 4..idx * 4 + 4];
        if cover[idx] < 128 || pixel[3] < 128 {
            continue;
        }
        total += 1;
        let rgb = [
            i32::from(pixel[2]),
            i32::from(pixel[1]),
            i32::from(pixel[0]),
        ];
        if (rgb[0] - fill[0])
            .abs()
            .max((rgb[1] - fill[1]).abs())
            .max((rgb[2] - fill[2]).abs())
            <= 8
        {
            fill_matches += 1;
            continue;
        }
        if votes == 0 {
            cand = rgb;
            votes = 1;
        } else if (rgb[0] - cand[0])
            .abs()
            .max((rgb[1] - cand[1]).abs())
            .max((rgb[2] - cand[2]).abs())
            <= 6
        {
            votes += 1;
        } else {
            votes -= 1;
        }
    }
    if total < 24 || fill_matches * 2 >= total || votes == 0 {
        return None;
    }
    let mut matches = 0usize;
    for x in 0..row_width {
        let idx = row_start + x;
        let pixel = &capture[idx * 4..idx * 4 + 4];
        if cover[idx] < 128 || pixel[3] < 128 {
            continue;
        }
        let rgb = [
            i32::from(pixel[2]),
            i32::from(pixel[1]),
            i32::from(pixel[0]),
        ];
        if (rgb[0] - cand[0])
            .abs()
            .max((rgb[1] - cand[1]).abs())
            .max((rgb[2] - cand[2]).abs())
            <= 8
        {
            matches += 1;
        }
    }
    (matches * 100 >= total * 45).then_some(cand)
}

#[inline(always)]
fn ink_from_raw(raw: u32, remap: MenuRemap) -> (u32, u32, u32, u32) {
    let a = (raw + (raw * (255 - raw)) / 512).min(255);
    let ink = match remap {
        MenuRemap::LightToDark => 248,
        MenuRemap::DarkToLight => 18,
        MenuRemap::None => unreachable!(),
    };
    let c = fast_div255(ink * a);
    (c, c, c, a)
}

#[inline(always)]
fn unmix_vivid(b: i32, g: i32, r: i32, fb: i32, fg: i32, fr: i32) -> (u32, u32, u32, u32) {
    let ch_a = |p: i32, f: i32| -> i32 {
        if p < f {
            (f - p) * 255 / f.max(64)
        } else if p > f {
            (p - f) * 255 / (255 - f).max(64)
        } else {
            0
        }
    };
    let a = ch_a(r, fr).max(ch_a(g, fg)).max(ch_a(b, fb)).clamp(0, 255) as u32;
    let keep = 255 - a as i32;
    let content =
        |value: i32, f: i32| -> u32 { ((value * 255 - f * keep).max(0) as u32 / 255).min(a) };
    (content(b, fb), content(g, fg), content(r, fr), a)
}

/// Составляет кадр меню с адаптацией полярности текста, ClearType-сглаживания и построчным
/// определением выделения (hover).
#[allow(clippy::too_many_arguments)]
pub(crate) fn compose_menu_remapped(
    capture: &[u8],
    cover: &[u8],
    background: &[u8],
    background_alpha: u8,
    fill: Fill,
    remap: MenuRemap,
    preserve_shadow: bool,
    row_width: usize,
    icon_x_range: (usize, usize),
    out: &mut [u8],
) {
    if remap == MenuRemap::None {
        compose_surface_ex(
            capture,
            cover,
            background,
            background_alpha,
            fill,
            out,
            preserve_shadow,
            0,
            0,
        );
        return;
    }
    let count = cover.len();
    if capture.len() < count * 4 || background.len() < count * 4 || out.len() < count * 4 {
        return;
    }
    let [fill_r, fill_g, fill_b] = fill.color.map(i32::from);
    let fill_luma = pixel_luma(fill_r, fill_g, fill_b);
    let layer = u32::from(background_alpha);
    let width = row_width.max(1);
    let mut row_start = 0usize;
    while row_start < count {
        let len = (count - row_start).min(width);
        let row_hover = (len >= 24)
            .then(|| detect_row_hover(capture, cover, row_start, len, [fill_r, fill_g, fill_b]))
            .flatten();
        for x in 0..len {
            let index = row_start + x;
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
            let alpha = i32::from(pixel[3]);
            let source = &background[index * 4..index * 4 + 4];
            let back_alpha = fast_div255(layer * m);
            if alpha == 0 {
                target[0] = fast_div255(u32::from(source[0]) * back_alpha) as u8;
                target[1] = fast_div255(u32::from(source[1]) * back_alpha) as u8;
                target[2] = fast_div255(u32::from(source[2]) * back_alpha) as u8;
                target[3] = back_alpha as u8;
                continue;
            }
            let (b, g, r) = (
                i32::from(pixel[0]),
                i32::from(pixel[1]),
                i32::from(pixel[2]),
            );
            let pix_luma = pixel_luma(r, g, b);
            let max_c = r.max(g).max(b);
            let min_c = r.min(g).min(b);
            let chroma = max_c - min_c;
            let in_gutter = x >= icon_x_range.0 && x < icon_x_range.1;
            let is_vivid_icon = match remap {
                MenuRemap::LightToDark => {
                    in_gutter && chroma >= 75 && max_c >= 135 && !(r >= 235 && g >= 235)
                }
                MenuRemap::DarkToLight => in_gutter && chroma >= 75 && max_c >= 120,
                MenuRemap::None => unreachable!(),
            };

            let (content_b, content_g, content_r, a) = if let Some([hr, hg, hb]) = row_hover {
                let hover_luma = pixel_luma(hr, hg, hb);
                if (r - hr).abs().max((g - hg).abs()).max((b - hb).abs()) <= 8 {
                    if hb > hr + 15 {
                        match remap {
                            MenuRemap::LightToDark => {
                                let a = 54u32;
                                (
                                    fast_div255(255 * a),
                                    fast_div255(200 * a),
                                    fast_div255(140 * a),
                                    a,
                                )
                            }
                            MenuRemap::DarkToLight => {
                                let a = 42u32;
                                (fast_div255(215 * a), fast_div255(120 * a), 0, a)
                            }
                            MenuRemap::None => unreachable!(),
                        }
                    } else {
                        let a = (fill_luma - hover_luma).unsigned_abs().clamp(24, 52);
                        let ink = if remap == MenuRemap::LightToDark {
                            248
                        } else {
                            18
                        };
                        let c = fast_div255(ink * a);
                        (c, c, c, a)
                    }
                } else if (r - fill_r)
                    .abs()
                    .max((g - fill_g).abs())
                    .max((b - fill_b).abs())
                    <= FILL_TOLERANCE
                {
                    (0, 0, 0, 0)
                } else if is_vivid_icon {
                    unmix_vivid(b, g, r, hb, hg, hr)
                } else if hover_luma >= 128 {
                    if pix_luma < hover_luma - FILL_TOLERANCE {
                        let raw = ((hover_luma - pix_luma) * 255 / hover_luma.max(1)).clamp(0, 255)
                            as u32;
                        ink_from_raw(raw, remap)
                    } else {
                        (0, 0, 0, 0)
                    }
                } else if pix_luma > hover_luma + FILL_TOLERANCE {
                    let span = (255 - hover_luma).max(1);
                    let raw = ((pix_luma - hover_luma) * 255 / span).clamp(0, 255) as u32;
                    ink_from_raw(raw, remap)
                } else {
                    (0, 0, 0, 0)
                }
            } else if is_vivid_icon {
                unmix_vivid(b, g, r, fill_b, fill_g, fill_r)
            } else {
                match remap {
                    MenuRemap::LightToDark => {
                        if pix_luma < fill_luma - FILL_TOLERANCE {
                            let raw = ((fill_luma - pix_luma) * 255 / fill_luma.max(1))
                                .clamp(0, 255) as u32;
                            ink_from_raw(raw, remap)
                        } else {
                            (0, 0, 0, 0)
                        }
                    }
                    MenuRemap::DarkToLight => {
                        if pix_luma > fill_luma + FILL_TOLERANCE {
                            let span = (255 - fill_luma).max(1);
                            let raw = ((pix_luma - fill_luma) * 255 / span).clamp(0, 255) as u32;
                            ink_from_raw(raw, remap)
                        } else {
                            (0, 0, 0, 0)
                        }
                    }
                    MenuRemap::None => unreachable!(),
                }
            };

            let covered = fast_div255(a * m);
            let rest = 255 - covered;
            let blend = |content: u32, channel: u8| {
                let back = fast_div255(u32::from(channel) * back_alpha);
                (fast_div255(content * m) + fast_div255(back * rest)).min(255)
            };
            target[0] = blend(content_b, source[0]) as u8;
            target[1] = blend(content_g, source[1]) as u8;
            target[2] = blend(content_r, source[2]) as u8;
            target[3] = (covered + fast_div255(back_alpha * rest)).min(255) as u8;
        }
        row_start += width;
    }
}

/// То же, что [`compose`], но при `preserve_shadow = true` сохраняет родную мягкую тень
/// современного меню WinUI вокруг карточки (`cover == 0`, альфа ниже порога карточки).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn compose_surface(
    capture: &[u8],
    cover: &[u8],
    background: &[u8],
    background_alpha: u8,
    fill: Fill,
    out: &mut [u8],
    preserve_shadow: bool,
) {
    compose_surface_ex(
        capture,
        cover,
        background,
        background_alpha,
        fill,
        out,
        preserve_shadow,
        0,
        0,
    );
}

#[allow(clippy::too_many_arguments)]
fn compose_surface_ex(
    capture: &[u8],
    cover: &[u8],
    background: &[u8],
    background_alpha: u8,
    fill: Fill,
    out: &mut [u8],
    preserve_shadow: bool,
    strip_top_rows: usize,
    row_width: usize,
) {
    let count = cover.len();
    if capture.len() < count * 4 || background.len() < count * 4 || out.len() < count * 4 {
        return;
    }
    let strip_limit = if strip_top_rows > 0 && row_width > 0 {
        (strip_top_rows * row_width).min(count)
    } else {
        0
    };
    let [fill_r, fill_g, fill_b] = fill.color.map(i32::from);
    let fill_alpha = i32::from(fill.alpha);
    let inv_alpha_den = (254 - fill_alpha).max(1);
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
        let alpha = i32::from(pixel[3]);
        let source = &background[index * 4..index * 4 + 4];
        let back_alpha = fast_div255(layer * m);
        if alpha == 0 {
            target[0] = fast_div255(u32::from(source[0]) * back_alpha) as u8;
            target[1] = fast_div255(u32::from(source[1]) * back_alpha) as u8;
            target[2] = fast_div255(u32::from(source[2]) * back_alpha) as u8;
            target[3] = back_alpha as u8;
            continue;
        }
        let (b, g, r) = (
            i32::from(pixel[0]),
            i32::from(pixel[1]),
            i32::from(pixel[2]),
        );
        // Подавляем штатную 1-2px верхнюю полосу-обводку панели задач.
        if index < strip_limit {
            let max_c = r.max(g).max(b);
            let min_c = r.min(g).min(b);
            if max_c - min_c <= 18 {
                target[0] = fast_div255(u32::from(source[0]) * back_alpha) as u8;
                target[1] = fast_div255(u32::from(source[1]) * back_alpha) as u8;
                target[2] = fast_div255(u32::from(source[2]) * back_alpha) as u8;
                target[3] = back_alpha as u8;
                continue;
            }
        }
        let distance = (r - fill_r)
            .abs()
            .max((g - fill_g).abs())
            .max((b - fill_b).abs());
        if distance <= FILL_TOLERANCE && (fill_alpha > 250 || alpha <= fill_alpha + 1) {
            target[0] = fast_div255(u32::from(source[0]) * back_alpha) as u8;
            target[1] = fast_div255(u32::from(source[1]) * back_alpha) as u8;
            target[2] = fast_div255(u32::from(source[2]) * back_alpha) as u8;
            target[3] = back_alpha as u8;
            continue;
        }
        let by_color = (distance - FILL_TOLERANCE).clamp(0, FILL_SPAN) * 255 / FILL_SPAN;
        let by_alpha = if fill_alpha <= 250 {
            ((alpha - fill_alpha - 1).max(0) * 255 / inv_alpha_den).min(255)
        } else {
            0
        };
        let a = by_color.max(by_alpha) as u32;
        // Содержимое без заливки, премультиплицированное: P − (1 − a)·F.
        let keep = 255 - a as i32;
        let content = |value: i32, fill: i32| -> u32 {
            ((value * 255 - fill * keep).max(0) as u32 / 255).min(a)
        };
        let content_b = content(b, fill_b);
        let content_g = content(g, fill_g);
        let content_r = content(r, fill_r);
        // Фон с учётом формы и прозрачности подложки.
        let covered = fast_div255(a * m);
        let rest = 255 - covered;
        let blend = |content: u32, channel: u8| {
            let back = fast_div255(u32::from(channel) * back_alpha);
            (fast_div255(content * m) + fast_div255(back * rest)).min(255)
        };
        target[0] = blend(content_b, source[0]) as u8;
        target[1] = blend(content_g, source[1]) as u8;
        target[2] = blend(content_r, source[2]) as u8;
        target[3] = (covered + fast_div255(back_alpha * rest)).min(255) as u8;
    }
}

/// Накладывает сглаженную рамку (контур островов) поверх премультиплицированного кадра `out`.
pub(crate) fn apply_border(out: &mut [u8], border_cover: &[u8], border: BorderSpec) {
    if border.alpha == 0 || border.width == 0 || out.len() < border_cover.len() * 4 {
        return;
    }
    let br = (border.color >> 16) & 0xff;
    let bg = (border.color >> 8) & 0xff;
    let bb = border.color & 0xff;
    let alpha = u32::from(border.alpha);
    for (index, &ring) in border_cover.iter().enumerate() {
        if ring == 0 {
            continue;
        }
        let src_a = fast_div255(alpha * u32::from(ring));
        if src_a == 0 {
            continue;
        }
        let inv = 255 - src_a;
        let sb = fast_div255(bb * src_a);
        let sg = fast_div255(bg * src_a);
        let sr = fast_div255(br * src_a);
        let target = &mut out[index * 4..index * 4 + 4];
        target[0] = (sb + fast_div255(u32::from(target[0]) * inv)).min(255) as u8;
        target[1] = (sg + fast_div255(u32::from(target[1]) * inv)).min(255) as u8;
        target[2] = (sr + fast_div255(u32::from(target[2]) * inv)).min(255) as u8;
        target[3] = (src_a + fast_div255(u32::from(target[3]) * inv)).min(255) as u8;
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
        WM_NCHITTEST => HTTRANSPARENT as LRESULT,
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
            WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW | WS_EX_TOPMOST,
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
    if hwnd.is_null() {
        return None;
    }
    unsafe {
        // WS_EX_TRANSPARENT у обычного окна влияет на порядок рисования.
        // Вместе с WS_EX_LAYERED он пропускает мышь и в другой процесс.
        if SetLayeredWindowAttributes(hwnd, 0, 255, LWA_ALPHA) == 0 {
            DestroyWindow(hwnd);
            return None;
        }
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_BORDER_COLOR as _,
            (&DWMWA_COLOR_NONE as *const u32).cast::<c_void>(),
            4,
        );
    }
    Some(hwnd)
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

fn window_band(hwnd: HWND) -> Option<u32> {
    type Api = unsafe extern "system" fn(HWND, *mut u32) -> BOOL;
    static API: OnceLock<Option<Api>> = OnceLock::new();
    let api = (*API.get_or_init(|| unsafe {
        use windows_sys::Win32::System::LibraryLoader::GetProcAddress;
        let user32 = GetModuleHandleW(w!("user32.dll"));
        if user32.is_null() {
            return None;
        }
        GetProcAddress(user32, c"GetWindowBand".as_ptr().cast()).map(|function| {
            std::mem::transmute::<unsafe extern "system" fn() -> isize, Api>(function)
        })
    }))?;
    let mut band = 0u32;
    (unsafe { api(hwnd, &mut band) } != 0).then_some(band)
}

fn rects_intersect(a: RECT, b: RECT) -> bool {
    a.left < b.right && a.right > b.left && a.top < b.bottom && a.bottom > b.top
}

fn target_in_higher_band(overlay: HWND, target: HWND) -> bool {
    matches!((window_band(overlay), window_band(target)), (Some(bo), Some(bt)) if bt > bo)
}

/// Верхняя граница обхода цепочки Z-порядка: на живой Windows 11 бывает > 600 окон.
const Z_WALK_LIMIT: usize = 4096;

fn is_invisible_layered(hwnd: HWND) -> bool {
    if ex_style(hwnd) & WS_EX_LAYERED == 0 {
        return false;
    }
    let (mut key, mut alpha, mut flags) = (0u32, 0u8, 0u32);
    (unsafe { GetLayeredWindowAttributes(hwnd, &mut key, &mut alpha, &mut flags) } != 0)
        && (flags & LWA_ALPHA) != 0
        && alpha <= HIDDEN_ALPHA
}

fn z_ordered_above(upper: HWND, lower: HWND) -> bool {
    if upper.is_null() || lower.is_null() || upper == lower {
        return false;
    }
    if let (Some(bu), Some(bl)) = (window_band(upper), window_band(lower))
        && bu != bl
    {
        return bu > bl;
    }
    let mut cur = unsafe { GetWindow(upper, GW_HWNDNEXT) };
    for _ in 0..Z_WALK_LIMIT {
        if cur.is_null() {
            break;
        }
        if cur == lower {
            return true;
        }
        cur = unsafe { GetWindow(cur, GW_HWNDNEXT) };
    }
    false
}

fn has_visible_between(upper: HWND, lower: HWND, area: Option<RECT>) -> bool {
    if upper.is_null() || lower.is_null() || upper == lower {
        return true;
    }
    let mut cur = unsafe { GetWindow(upper, GW_HWNDNEXT) };
    for _ in 0..Z_WALK_LIMIT {
        if cur.is_null() {
            break;
        }
        if cur == lower {
            return false;
        }
        if unsafe { IsWindowVisible(cur) } != 0
            && !is_cloaked(cur)
            && area.is_none_or(|a| window_rect(cur).is_some_and(|r| rects_intersect(r, a)))
        {
            return true;
        }
        cur = unsafe { GetWindow(cur, GW_HWNDNEXT) };
    }
    true
}

fn has_visible_same_band_above(hwnd: HWND, area: RECT, ignore: &[HWND]) -> bool {
    let my_band = window_band(hwnd);
    let mut cur = unsafe { GetWindow(hwnd, GW_HWNDPREV) };
    for _ in 0..Z_WALK_LIMIT {
        if cur.is_null() {
            break;
        }
        if my_band.is_some() && window_band(cur) != my_band {
            break;
        }
        if !ignore.contains(&cur)
            && unsafe { IsWindowVisible(cur) } != 0
            && !is_cloaked(cur)
            && !is_invisible_layered(cur)
            && window_rect(cur).is_some_and(|r| rects_intersect(r, area))
        {
            return true;
        }
        cur = unsafe { GetWindow(cur, GW_HWNDPREV) };
    }
    false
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
    if unsafe { IsHungAppWindow(hwnd) } != 0 {
        return;
    }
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
            SWP_NOMOVE
                | SWP_NOSIZE
                | SWP_NOZORDER
                | SWP_NOACTIVATE
                | SWP_FRAMECHANGED
                | SWP_ASYNCWINDOWPOS,
        );
    }
}

// ---- охранный процесс -----------------------------------------------------------------

/// Режим запуска охранника: `takt.exe --takt-guard`.
const GUARD_FLAG: &str = "--takt-guard";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Возвращает настоящей панели прежний вид: слой снимается, если его добавили мы,
/// иначе возвращается полная непрозрачность. Возвращает `false`, если окно сейчас не отвечает.
pub(crate) fn restore_real(hwnd: HWND, added_layer: bool) -> bool {
    // SAFETY: В том числе для HWND из guard-канала. Значение передаётся по значению
    // как непрозрачный Win32-дескриптор. Rust его не разыменовывает.
    if unsafe { IsWindow(hwnd) } == 0 {
        return true;
    }
    if unsafe { IsHungAppWindow(hwnd) } != 0 {
        return false;
    }
    if added_layer {
        set_ex_style(hwnd, ex_style(hwnd) & !WS_EX_LAYERED);
        true
    } else if ex_style(hwnd) & WS_EX_LAYERED != 0 {
        // SAFETY: WS_EX_LAYERED проверен выше. Win32 получает только скаляры.
        // Проверка окна не удерживает его от уничтожения или повторной выдачи HWND.
        unsafe { SetLayeredWindowAttributes(hwnd, 0, 255, LWA_ALPHA) != 0 }
    } else {
        true
    }
}

/// Проверяет, скрыто ли окно альфой `HIDDEN_ALPHA` (1/255), которую ставит только Такт.
pub(crate) fn is_takt_hidden(hwnd: HWND) -> bool {
    if unsafe { IsWindow(hwnd) } == 0 || ex_style(hwnd) & WS_EX_LAYERED == 0 {
        return false;
    }
    let (mut key, mut alpha, mut flags) = (0u32, 0u8, 0u32);
    (unsafe { GetLayeredWindowAttributes(hwnd, &mut key, &mut alpha, &mut flags) } != 0)
        && (flags & LWA_ALPHA) != 0
        && alpha == HIDDEN_ALPHA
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
        if is_takt_hidden(handle as HWND) {
            restore_real(handle as HWND, added);
        }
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
        // Закрытый канал отпускает охранника; ждём кратко и не блокируем интерфейс.
        self.input = None;
        for _ in 0..6 {
            match self.child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) => std::thread::sleep(Duration::from_millis(8)),
                Err(_) => return,
            }
        }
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
    border: BorderSpec,
    strip_top_line: bool,
    see_through_override: Option<u8>,
}

struct Plate {
    hwnd: HWND,
    rect: (i32, i32, i32, i32),
    corner: i32,
}

struct Overlay {
    target: HWND,
    target_pid: u32,
    surface: Surface,
    hwnd: HWND,
    rect: Option<RECT>,
    mask: Mask,
    cover: Vec<u8>,
    border: BorderSpec,
    border_cover: Vec<u8>,
    strip_top_line: bool,
    surface_alpha: u8,
    fill: Fill,
    background: Vec<u8>,
    background_serial: u64,
    grabber: Option<wgc::Feed>,
    grabber_created_at: Option<Instant>,
    retry_at: Option<Instant>,
    last_pointer: Option<(i32, i32)>,
    expect_frame: Option<Instant>,
    /// Последний проверенный кадр захвата (премультиплицированный BGRA).
    frame: Vec<u8>,
    /// Входящий кадр от WGC до проверки на наличие содержимого.
    incoming: Vec<u8>,
    bg_dib: Option<Dib>,
    output: Option<Dib>,
    shown: bool,
    /// Настоящая панель спрятана нами (слой с альфой 1).
    hidden: bool,
    /// Слой на настоящей панели добавили мы.
    added_layer: bool,
    /// Нужно ли пересоставить кадр, даже если захват ничего не прислал.
    dirty: bool,
    /// Нужно ли пересчитать цвет заливки (только при новом кадре захвата или смене маски).
    fill_dirty: bool,
    /// Сколько подряд пустых/залитых без значков кадров пришло от WGC.
    blank_frames: u8,
    /// Время последнего кадра с видимым содержимым.
    last_good_frame: Option<Instant>,
    /// Пластины с размытием под наложением.
    plates: Vec<Plate>,
}

impl Overlay {
    fn create(target: HWND, target_pid: u32, surface: Surface) -> Option<Self> {
        Some(Self {
            target,
            target_pid,
            surface,
            hwnd: create_overlay()?,
            rect: None,
            mask: Mask::default(),
            cover: Vec::new(),
            border: BorderSpec::default(),
            border_cover: Vec::new(),
            strip_top_line: false,
            surface_alpha: 255,
            fill: Fill::default(),
            background: Vec::new(),
            background_serial: u64::MAX,
            grabber: None,
            grabber_created_at: None,
            retry_at: None,
            last_pointer: None,
            expect_frame: None,
            frame: Vec::new(),
            incoming: Vec::new(),
            bg_dib: None,
            output: None,
            shown: false,
            hidden: false,
            added_layer: false,
            dirty: true,
            fill_dirty: true,
            blank_frames: 0,
            last_good_frame: None,
            plates: Vec::new(),
        })
    }

    fn plate_anchor(&self) -> HWND {
        if z_ordered_above(self.hwnd, self.target) {
            self.target
        } else {
            self.hwnd
        }
    }

    /// Порядок сверху вниз: значки, родное окно, размытие. Пластина между
    /// значками и родным окном перекрывает его для DWM, и захват перестаёт
    /// получать кадры анимации при наведении. Когда меню «Пуск» поднимает панель
    /// в более высокий Z-диапазон, пластина якорится под наложением, а не над ним.
    fn update_plate(&mut self, wanted: bool, rect: RECT) {
        if !wanted || !self.shown {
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
        let corner_pref = if self.mask.radius >= 8 {
            DWMWCP_ROUND
        } else if self.mask.radius > 0 {
            DWMWCP_ROUNDSMALL
        } else {
            DWMWCP_DONOTROUND
        };
        let inset = if self.mask.radius > 0 { 1 } else { 0 };
        let rects: Vec<(i32, i32, i32, i32)> = islands
            .iter()
            .map(|island| {
                let iw = island.width();
                let ih = island.height();
                if inset > 0 && iw > 6 && ih > 6 {
                    (
                        rect.left + island.left + inset,
                        rect.top + island.top + inset,
                        iw - inset * 2,
                        ih - inset * 2,
                    )
                } else {
                    (rect.left + island.left, rect.top + island.top, iw, ih)
                }
            })
            .collect();
        while self.plates.len() > rects.len() {
            if let Some(plate) = self.plates.pop() {
                unsafe { DestroyWindow(plate.hwnd) };
            }
        }
        let base_anchor = self.plate_anchor();
        for (index, wanted_rect) in rects.iter().enumerate() {
            if self.plates.len() <= index {
                let Some(plate) = create_plate() else {
                    return;
                };
                blur_behind(plate);
                self.plates.push(Plate {
                    hwnd: plate,
                    rect: (0, 0, 0, 0),
                    corner: -1,
                });
            }
            let anchor = if index == 0 {
                base_anchor
            } else {
                self.plates[index - 1].hwnd
            };
            let plate = &mut self.plates[index];
            let plate_area = RECT {
                left: wanted_rect.0,
                top: wanted_rect.1,
                right: wanted_rect.0 + wanted_rect.2,
                bottom: wanted_rect.1 + wanted_rect.3,
            };
            unsafe {
                if plate.corner != corner_pref {
                    DwmSetWindowAttribute(
                        plate.hwnd,
                        DWMWA_WINDOW_CORNER_PREFERENCE as _,
                        (&corner_pref as *const i32).cast::<c_void>(),
                        4,
                    );
                    plate.corner = corner_pref;
                }
                let need_z = !z_ordered_above(self.hwnd, plate.hwnd)
                    || has_visible_between(anchor, plate.hwnd, Some(plate_area));
                if plate.rect != *wanted_rect {
                    SetWindowPos(
                        plate.hwnd,
                        anchor,
                        wanted_rect.0,
                        wanted_rect.1,
                        wanted_rect.2,
                        wanted_rect.3,
                        SWP_NOACTIVATE | SWP_SHOWWINDOW,
                    );
                    plate.rect = *wanted_rect;
                } else if need_z {
                    SetWindowPos(
                        plate.hwnd,
                        anchor,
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
        for plate in self.plates.drain(..) {
            unsafe { DestroyWindow(plate.hwnd) };
        }
    }

    fn target_alive(&self) -> bool {
        let mut pid = 0;
        let thread = unsafe { GetWindowThreadProcessId(self.target, &mut pid) };
        thread != 0 && (self.target_pid == 0 || self.target_pid == pid)
    }

    /// Прячет настоящую панель (альфа 1) или возвращает её. Если слоем уже пользуется
    /// кто-то другой, панель не трогаем.
    fn hide_real(&mut self, hide: bool, guard: &mut Option<Guard>) {
        if !self.target_alive() {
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
                if is_takt_hidden(self.target) {
                    // Слой с альфой 1 остался от Такта — берём управление на себя.
                    self.added_layer = true;
                } else {
                    return;
                }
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
            let ok =
                unsafe { SetLayeredWindowAttributes(self.target, 0, HIDDEN_ALPHA, LWA_ALPHA) } != 0;
            if ok {
                self.hidden = true;
            } else {
                if let Some(guard) = guard.as_mut() {
                    guard.tell(&format!("show {}", self.target as isize));
                }
                if self.added_layer {
                    set_ex_style(self.target, style & !WS_EX_LAYERED);
                    self.added_layer = false;
                }
            }
        } else if restore_real(self.target, self.added_layer) {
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

    /// Ставит наложение прямо над панелью в порядке окон, не создавая борьбы Z-порядка
    /// с невидимыми окнами оболочки или панелью, поднятой в более высокий Z-диапазон.
    /// Возвращает `true`, если панель в более высоком Z-диапазоне, а наложение всё ещё
    /// перекрыто окном в своём диапазоне (в этом случае панель нельзя скрывать).
    fn stack(&self) -> bool {
        let area = self.rect.or_else(|| window_rect(self.target));
        let plate_hwnds: Vec<HWND> = self.plates.iter().map(|p| p.hwnd).collect();
        unsafe {
            if target_in_higher_band(self.hwnd, self.target) {
                let need_raise = (ex_style(self.hwnd) & WS_EX_TOPMOST) == 0
                    || area.is_none_or(|a| has_visible_same_band_above(self.hwnd, a, &plate_hwnds));
                if need_raise {
                    SetWindowPos(
                        self.hwnd,
                        HWND_TOPMOST,
                        0,
                        0,
                        0,
                        0,
                        SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW,
                    );
                }
                return area
                    .is_some_and(|a| has_visible_same_band_above(self.hwnd, a, &plate_hwnds));
            }
            if !has_visible_between(self.hwnd, self.target, area) {
                return false;
            }
            let my_band = window_band(self.hwnd);
            let mut after = HWND_TOPMOST;
            let mut above = GetWindow(self.target, GW_HWNDPREV);
            for _ in 0..Z_WALK_LIMIT {
                if above.is_null() {
                    break;
                }
                if above != self.hwnd
                    && !plate_hwnds.contains(&above)
                    && my_band.is_none_or(|b| window_band(above).is_none_or(|ab| ab <= b))
                    && IsWindowVisible(above) != 0
                    && !is_cloaked(above)
                {
                    after = above;
                    break;
                }
                above = GetWindow(above, GW_HWNDPREV);
            }
            let ok = SetWindowPos(
                self.hwnd,
                after,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW,
            );
            if after != HWND_TOPMOST && (ok == 0 || !z_ordered_above(self.hwnd, self.target)) {
                SetWindowPos(
                    self.hwnd,
                    HWND_TOPMOST,
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW,
                );
            }
            false
        }
    }

    fn withdraw(&mut self, guard: &mut Option<Guard>) {
        self.hide_overlay();
        self.hide_real(false, guard);
        self.grabber = None;
        self.grabber_created_at = None;
        self.frame.clear();
        self.incoming.clear();
        self.last_good_frame = None;
        self.last_pointer = None;
        self.expect_frame = None;
        self.blank_frames = 0;
    }

    fn ingest_taskbar_frame(&mut self, now: Instant, width: usize) -> bool {
        let candidate_fill = estimate_fill(&self.incoming, &self.cover).unwrap_or(self.fill);
        let skip_top = if self.strip_top_line { 2 } else { 0 };
        if frame_has_content_ex(&self.incoming, &self.cover, candidate_fill, skip_top, width) {
            std::mem::swap(&mut self.frame, &mut self.incoming);
            self.fill = candidate_fill;
            self.fill_dirty = false;
            self.blank_frames = 0;
            self.last_good_frame = Some(now);
            self.retry_at = None;
            self.expect_frame = None;
            self.dirty = true;
            true
        } else {
            self.blank_frames = self.blank_frames.saturating_add(1);
            false
        }
    }

    fn failed_capture(&mut self, guard: &mut Option<Guard>) {
        self.withdraw(guard);
        if self.surface == Surface::Taskbar
            && !self.hidden
            && self.target_alive()
            && is_takt_hidden(self.target)
        {
            restore_real(self.target, true);
        }
        self.retry_at = Some(Instant::now() + Duration::from_secs(2));
    }

    /// На неподвижном рабочем столе WGC вправе не выдавать кадры. Отсутствие
    /// отклика проверяем только при заметном движении внутри уже отслеживаемой
    /// панели, а уход курсора или поднятие панели под меню «Пуск» сбрасывают ожидание.
    fn missing_response(&mut self, now: Instant, pointer: Option<(i32, i32)>) -> bool {
        if !self.shown || pointer.is_none() || target_in_higher_band(self.hwnd, self.target) {
            self.expect_frame = None;
            self.last_pointer = pointer;
            return false;
        }
        if let Some((x, y)) = pointer {
            if let Some((px, py)) = self.last_pointer {
                if (px.abs_diff(x) >= 48 || py.abs_diff(y) >= 24)
                    && self.last_good_frame.is_some_and(|last| {
                        now.saturating_duration_since(last) >= Duration::from_secs(2)
                    })
                {
                    self.expect_frame
                        .get_or_insert(now + Duration::from_millis(1000));
                    self.last_pointer = Some((x, y));
                }
            } else {
                self.last_pointer = Some((x, y));
            }
        }
        self.expect_frame.is_some_and(|deadline| now >= deadline)
    }

    /// Один проход. Настоящая панель прячется, только когда наложение уже на экране.
    fn update(&mut self, mask: &Mask, pass: &Pass, guard: &mut Option<Guard>) {
        let target = self.target;
        let visible = self.target_alive()
            && unsafe { IsWindowVisible(target) } != 0
            && unsafe { IsIconic(target) } == 0
            && !is_cloaked(target);
        let Some(rect) = visible.then(|| window_rect(target)).flatten() else {
            #[cfg(debug_assertions)]
            debug_stats::event(&format!("hide overlay: target {target:?} not visible"));
            self.withdraw(guard);
            return;
        };
        let now = Instant::now();
        if self.retry_at.is_some_and(|deadline| now < deadline) {
            self.hide_real(false, guard);
            return;
        }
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
                self.border = BorderSpec::default();
                self.cover.clear();
                self.border_cover.clear();
                self.background_serial = u64::MAX;
            }
        } else if resized
            || self.mask != *mask
            || self.border.visible_width() != pass.border.visible_width()
        {
            self.mask = mask.clone();
            let bw = pass.border.visible_width();
            let (cover, border_cover) = coverage_with_border(width, height, &self.mask, bw);
            self.cover = cover;
            self.border_cover = border_cover;
            self.dirty = true;
            self.fill_dirty = true;
        }
        let alpha = pass
            .see_through_override
            .map(|st| (u32::from(100 - st.min(100)) * 255 / 100) as u8)
            .unwrap_or_else(|| pass.layer.surface_alpha());
        if self.strip_top_line != pass.strip_top_line
            || self.border != pass.border
            || self.surface_alpha != alpha
        {
            self.border = pass.border;
            self.strip_top_line = pass.strip_top_line;
            self.surface_alpha = alpha;
            self.dirty = true;
        }
        if resized {
            // Размер изменился: захват, кадр и буфер вывода строятся заново.
            self.withdraw(guard);
            self.bg_dib = None;
            self.output = Dib::new(width, height);
            self.fill_dirty = true;
            self.blank_frames = 0;
        }
        if moved {
            self.rect = Some(rect);
            self.dirty = true;
        }
        if self.grabber.is_none() && (self.shown || self.hidden) {
            self.failed_capture(guard);
            return;
        }
        if self.grabber.is_none() && pass.thread_id != 0 {
            self.grabber_created_at = Some(now);
            self.grabber = wgc::Feed::start(
                target as isize,
                self.target_pid,
                width,
                height,
                pass.thread_id,
                pass.surface == Surface::Taskbar,
            );
            if self.grabber.is_none() {
                self.failed_capture(guard);
                return;
            }
        }
        let result = self
            .grabber
            .as_ref()
            .map_or(wgc::Poll::Idle, |feed| feed.poll(&mut self.incoming));
        let new_frame = result == wgc::Poll::Frame;
        if result == wgc::Poll::Lost
            || (!new_frame
                && self.frame.is_empty()
                && self
                    .grabber_created_at
                    .is_some_and(|start| start.elapsed() >= Duration::from_millis(1500)))
        {
            self.failed_capture(guard);
            return;
        }
        if new_frame {
            #[cfg(debug_assertions)]
            debug_stats::event(&format!("frame for {target:?}"));
            if pass.surface == Surface::Taskbar {
                if !self.ingest_taskbar_frame(now, width as usize)
                    && ((!self.shown
                        && self
                            .grabber_created_at
                            .is_some_and(|t| t.elapsed() >= Duration::from_millis(1500)))
                        || (self.blank_frames >= 5
                            && !target_in_higher_band(self.hwnd, self.target)))
                {
                    self.failed_capture(guard);
                    return;
                }
            } else {
                std::mem::swap(&mut self.frame, &mut self.incoming);
                self.retry_at = None;
                self.expect_frame = None;
                self.dirty = true;
                self.fill_dirty = true;
            }
        } else if self.shown {
            let mut p = POINT::default();
            let position = (unsafe { GetCursorPos(&mut p) } != 0
                && p.x >= rect.left
                && p.x < rect.right
                && p.y >= rect.top
                && p.y < rect.bottom)
                .then_some((p.x, p.y));
            let pointer = position.filter(|&(x, y)| {
                let offset = ((y - rect.top) * width + x - rect.left) as usize;
                self.cover.get(offset).is_some_and(|&opacity| opacity != 0)
            });
            if self.missing_response(now, pointer) {
                self.failed_capture(guard);
                return;
            }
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
        if self.background_serial != pass.serial
            || resized
            || (moved && pass.paint.attach == backdrop::Attach::Screen)
        {
            self.render_background(rect, pass.paint, pass.surface);
            self.background_serial = pass.serial;
            self.dirty = true;
        }
        if self.dirty && !self.frame.is_empty() {
            if self.fill_dirty {
                if let Some(fill) = estimate_fill(&self.frame, &self.cover) {
                    self.fill = fill;
                }
                self.fill_dirty = false;
            }
            if !self.present(
                rect,
                alpha,
                pass.surface == Surface::ModernMenu,
                pass.surface == Surface::Taskbar && self.strip_top_line,
            ) {
                self.hide_overlay();
                self.hide_real(false, guard);
            }
            self.dirty = false;
        }
        let occluded_higher_band = if self.shown { self.stack() } else { false };
        // Открытое меню «Пуск» поднимает окно панели в слой выше обычных окон, и наложение
        // не может лечь над ним. Если наложение перекрыто полноэкранным окном в своём слое,
        // настоящую панель временно показываем, чтобы она не осталась скрытой при нажатии Win.
        // Современное меню WinUI имеет прозрачную тень вокруг карточки, поэтому родное
        // окно также прячется при показанном наложении, иначе его заливка смешается с фоном.
        let always_hide = matches!(pass.surface, Surface::Taskbar | Surface::ModernMenu);
        self.hide_real(
            (always_hide || pass.layer.see_through > 0) && self.shown && !occluded_higher_band,
            guard,
        );
        if !self.shown && !self.hidden && pass.surface == Surface::Taskbar && is_takt_hidden(target)
        {
            restore_real(target, true);
        }
        self.update_plate(
            pass.layer.blur_behind && pass.layer.see_through > 0 && self.hidden,
            rect,
        );
    }

    fn render_background(&mut self, rect: RECT, paint: &PaintState, surface: Surface) {
        let (width, height) = (rect.right - rect.left, rect.bottom - rect.top);
        let reuse = self
            .bg_dib
            .as_ref()
            .is_some_and(|dib| dib.width == width && dib.height == height);
        if !reuse {
            self.bg_dib = Dib::new(width, height);
        }
        let Some(canvas) = self.bg_dib.as_ref() else {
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
    fn present(
        &mut self,
        rect: RECT,
        alpha: u8,
        preserve_shadow: bool,
        strip_top_line: bool,
    ) -> bool {
        if self.fill_dirty {
            if let Some(fill) = estimate_fill(&self.frame, &self.cover) {
                self.fill = fill;
            }
            self.fill_dirty = false;
        }
        let Some(output) = self.output.as_mut() else {
            return false;
        };
        if self.background.len() != output.len() || self.frame.len() != output.len() {
            return false;
        }
        let row_w = output.width.max(0) as usize;
        let menu_remap = if matches!(self.surface, Surface::ClassicMenu | Surface::ModernMenu) {
            estimate_bg_luma(&self.background, &self.cover)
                .map_or(MenuRemap::None, |l| menu_remap_mode(self.fill, l))
        } else {
            MenuRemap::None
        };
        if menu_remap != MenuRemap::None {
            let dpi = unsafe { windows_sys::Win32::UI::HiDpi::GetDpiForWindow(self.target) }.max(96)
                as usize;
            let icon_x_range = match self.surface {
                Surface::ClassicMenu => (0, (26 * dpi / 96).min(row_w / 3)),
                Surface::ModernMenu => {
                    let card_left = self
                        .mask
                        .islands
                        .first()
                        .map_or(0, |r| r.left.max(0) as usize);
                    let card_w = self
                        .mask
                        .islands
                        .first()
                        .map_or(row_w, |r| r.width().max(0) as usize);
                    (card_left, card_left + (32 * dpi / 96).min(card_w / 3))
                }
                _ => (0, 0),
            };
            compose_menu_remapped(
                &self.frame,
                &self.cover,
                &self.background,
                alpha,
                self.fill,
                menu_remap,
                preserve_shadow,
                row_w,
                icon_x_range,
                output.bytes_mut(),
            );
        } else {
            compose_surface_ex(
                &self.frame,
                &self.cover,
                &self.background,
                alpha,
                self.fill,
                output.bytes_mut(),
                preserve_shadow,
                if strip_top_line { 2 } else { 0 },
                row_w,
            );
        }
        if self.border.alpha > 0
            && self.border.width > 0
            && self.border_cover.len() * 4 == output.len()
        {
            apply_border(output.bytes_mut(), &self.border_cover, self.border);
        }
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
        let updated = unsafe {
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
            )
        } != 0;
        if !updated {
            return false;
        }
        if !self.shown {
            unsafe {
                SetWindowPos(
                    self.hwnd,
                    HWND_TOPMOST,
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW,
                );
            }
            self.shown = true;
        }
        true
    }

    /// Возвращает панель и убирает наложение.
    fn release(mut self, guard: &mut Option<Guard>) {
        self.withdraw(guard);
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

// ---- поток --------------------------------------------------------------------------

#[cfg(test)]
const CLASSIC_MENU_CLASS: &str = "#32768";
#[cfg(test)]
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

#[cfg(test)]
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
        if self.settings == settings {
            return;
        }
        let Some(settings) = settings else {
            *self = Self::new();
            return;
        };
        let redraw = self.paint.fit != settings.fit
            || self.paint.attach != settings.attach
            || self.paint.base != settings.color
            || (!settings.animate && self.paint.frame != 0);
        self.paint.fit = settings.fit;
        self.paint.attach = settings.attach;
        self.paint.base = settings.color;
        if !settings.animate {
            self.paint.frame = 0;
        }
        if let Some(prepared) = self.preparer.request(&settings, null_mut()) {
            self.apply_prepared(prepared);
        }
        self.settings = Some(settings);
        // Непрозрачность меняет только композицию. Основа остаётся прежней.
        if redraw {
            self.serial += 1;
        }
    }

    fn apply_prepared(&mut self, canvas: backdrop::Canvas) {
        self.paint.canvas = Some(canvas);
        self.paint.frame = 0;
        self.animate_due = None;
        self.serial += 1;
    }

    /// Забирает готовую картинку, перечитывает файл при изменении и меняет кадр GIF.
    /// Возвращает, через сколько слою нужен следующий проход.
    fn tick(&mut self, now: Instant) -> Option<Duration> {
        if let Some(prepared) = self.preparer.poll(null_mut()) {
            self.apply_prepared(prepared);
        }
        let settings = self.settings.as_ref()?;
        let animate = settings.animate;
        // Картинка, изменившаяся за время подготовки или на диске, запрашивается ещё раз.
        // Дату файла читаем не на каждом проходе.
        if self.recheck_due.is_none_or(|due| now >= due) {
            self.recheck_due = Some(now + Duration::from_secs(2));
            if let Some(prepared) = self.preparer.request(settings, null_mut()) {
                self.apply_prepared(prepared);
            }
        }
        self.advance_animation(animate, now);
        let mut next: Option<Duration> = None;
        if let Some(due) = self.animate_due {
            next = Some(due.saturating_duration_since(now));
        }
        if self.preparer.busy() {
            next = Some(next.map_or(PREPARE_POLL, |value| value.min(PREPARE_POLL)));
        }
        next
    }

    fn advance_animation(&mut self, animate: bool, now: Instant) {
        let Some(canvas) = self.paint.canvas.as_ref() else {
            return;
        };
        let count = canvas.frames.len();
        if count < 2 || !animate {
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

/// У системного меню Проводника тот же класс и те же флаги TrackPopupMenu,
/// что и у контекстного. Его владелец — само окно, точка открытия — заголовок.
/// При открытии вверх к заголовку прилегает нижняя граница меню.
fn at_explorer_caption(popup: RECT, owner: RECT, dpi: u32) -> bool {
    let height = 48 * dpi.clamp(96, 768) as i32 / 96;
    let band = owner.top.saturating_sub(2)..=owner.top.saturating_add(height);
    band.contains(&popup.top) || band.contains(&popup.bottom)
}

fn classic_menu_active(hwnd: HWND) -> bool {
    let thread = unsafe { GetWindowThreadProcessId(hwnd, null_mut()) };
    let mut gui = GUITHREADINFO {
        cbSize: size_of::<GUITHREADINFO>() as u32,
        ..Default::default()
    };
    if thread == 0
        || unsafe { GetGUIThreadInfo(thread, &mut gui) } == 0
        || gui.flags & (GUI_INMENUMODE | GUI_POPUPMENUMODE) == 0
        || gui.flags & GUI_SYSTEMMENUMODE != 0
        || gui.hwndMenuOwner.is_null()
    {
        return false;
    }
    let owner = gui.hwndMenuOwner;
    // При смене владельца Windows может оставить предыдущее #32768 видимым
    // до конца анимации. Не оставляем поверх рабочего стола его последний кадр.
    let foreground = unsafe { GetForegroundWindow() };
    if foreground.is_null()
        || (foreground != gui.hwndActive
            && unsafe { GetAncestor(owner, GA_ROOTOWNER) != GetAncestor(foreground, GA_ROOTOWNER) })
    {
        return false;
    }
    if backdrop::is_cabinet(owner) {
        let (Some(menu), Some(window)) = (window_rect(hwnd), window_rect(owner)) else {
            return false;
        };
        let dpi = unsafe { windows_sys::Win32::UI::HiDpi::GetDpiForWindow(owner) };
        return !at_explorer_caption(menu, window, dpi);
    }
    true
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

const fn utf16_array<const N: usize>(bytes: &[u8; N]) -> [u16; N] {
    let mut out = [0u16; N];
    let mut i = 0;
    while i < N {
        out[i] = bytes[i] as u16;
        i += 1;
    }
    out
}

const CLASSIC_MENU_UTF16: [u16; 6] = utf16_array(b"#32768");
const MODERN_MENU_BRIDGE_UTF16: [u16; 42] =
    utf16_array(b"Microsoft.UI.Content.PopupWindowSiteBridge");
const MODERN_MENU_XAML_UTF16: [u16; 23] = utf16_array(b"Xaml_WindowedPopupClass");

fn menu_kind(hwnd: HWND) -> Option<MenuKind> {
    let mut buffer = [0u16; 64];
    let len = unsafe { GetClassNameW(hwnd, buffer.as_mut_ptr(), buffer.len() as i32) };
    if len <= 0 {
        return None;
    }
    let class = &buffer[..len as usize];
    if class == CLASSIC_MENU_UTF16 {
        Some(MenuKind::Classic)
    } else if class == MODERN_MENU_BRIDGE_UTF16 || class == MODERN_MENU_XAML_UTF16 {
        Some(MenuKind::Modern)
    } else {
        None
    }
}

fn is_excluded_shell_popup(hwnd: HWND) -> bool {
    let mut pid = 0u32;
    unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
    if pid == 0 {
        return false;
    }
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return false;
    }
    let mut buf = [0u16; 260];
    let mut len = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) } != 0;
    unsafe { CloseHandle(handle) };
    if !ok || len == 0 {
        return false;
    }
    let path = String::from_utf16_lossy(&buf[..len as usize]);
    let exe = path
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        exe.as_str(),
        "startmenuexperiencehost.exe"
            | "searchhost.exe"
            | "searchapp.exe"
            | "shellexperiencehost.exe"
            | "lockapp.exe"
            | "textinputhost.exe"
            | "screenclippinghost.exe"
            | "widgets.exe"
            | "widgetservice.exe"
            | "taskmgr.exe"
    )
}

fn owner_is_taskbar_surface(hwnd: HWND) -> bool {
    let owner = unsafe { GetWindow(hwnd, GW_OWNER) };
    if owner.is_null() {
        return false;
    }
    let mut buffer = [0u16; 64];
    let len = unsafe { GetClassNameW(owner, buffer.as_mut_ptr(), buffer.len() as i32) };
    if len <= 0 {
        return false;
    }
    let name = String::from_utf16_lossy(&buffer[..len as usize]);
    matches!(
        name.as_str(),
        "Shell_TrayWnd" | "Shell_SecondaryTrayWnd" | "TaskListThumbnailWnd"
    )
}

fn is_modern_menu_candidate(hwnd: HWND) -> bool {
    if ex_style(hwnd) & WS_EX_TRANSPARENT != 0 {
        return false;
    }
    if owner_is_taskbar_surface(hwnd) || is_excluded_shell_popup(hwnd) {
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
        if width * 100 >= mon_w * 70 && height * 100 >= mon_h * 40 {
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

thread_local! {
    static MENU_EVENT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    // WinEvent вызывается на потоке наложений. Окно WinUI может скрыться и
    // открыться с тем же HWND между двумя кадрами. Старый захват ему не подходит.
    static CLOSED_MENUS: std::cell::RefCell<Vec<isize>> = const { std::cell::RefCell::new(Vec::new()) };
}

unsafe extern "system" fn menu_event(
    _hook: HWINEVENTHOOK,
    event: u32,
    hwnd: HWND,
    object: i32,
    _child: i32,
    _thread: u32,
    _time: u32,
) {
    // К моменту MENUEND класс уничтоженного окна уже недоступен.
    if matches!(event, EVENT_SYSTEM_FOREGROUND..=EVENT_SYSTEM_MENUPOPUPEND)
        || (object == OBJID_WINDOW && !hwnd.is_null() && menu_kind(hwnd).is_some())
    {
        if !hwnd.is_null() && matches!(event, EVENT_SYSTEM_MENUPOPUPEND | EVENT_OBJECT_HIDE) {
            CLOSED_MENUS.with_borrow_mut(|closed| {
                if closed.len() < 64 && !closed.contains(&(hwnd as isize)) {
                    closed.push(hwnd as isize);
                }
            });
        }
        MENU_EVENT.set(true);
    }
}

/// Всё состояние потока наложений. Выделено из потока, чтобы проверять без него.
struct State {
    spec: Option<Arc<Spec>>,
    overlays: HashMap<isize, Overlay>,
    layers: [Layer; 2],
    status: Arc<Mutex<Status>>,
    last_status: Status,
    guard: Option<Guard>,
    thread_id: u32,
    menu_hooks: Vec<HWINEVENTHOOK>,
    fg_hook: Option<HWINEVENTHOOK>,
    menu_dirty: bool,
    menu_recheck_due: Instant,
    cached_menus: Vec<(HWND, MenuKind)>,
}

impl State {
    fn new(status: Arc<Mutex<Status>>, thread_id: u32) -> Self {
        Self {
            spec: None,
            overlays: HashMap::new(),
            layers: [Layer::new(), Layer::new()],
            status,
            last_status: Status::default(),
            guard: None,
            thread_id,
            menu_hooks: Vec::new(),
            fg_hook: None,
            menu_dirty: true,
            menu_recheck_due: Instant::now(),
            cached_menus: Vec::new(),
        }
    }

    fn set(&mut self, spec: Spec) {
        let taskbar = (!spec.targets.is_empty()).then(|| spec.layer.clone());
        self.layers[Surface::Taskbar.layer_index()].set(taskbar);
        self.layers[Surface::ClassicMenu.layer_index()].set(spec.menu.clone());
        self.set_menu_hooks(spec.menu.is_some());
        self.set_fg_hook(!spec.targets.is_empty() && spec.menu.is_none());
        self.menu_dirty |= self.spec.as_deref().is_none_or(|old| old.menu != spec.menu);
        self.spec = Some(Arc::new(spec));
    }

    /// Быстрое пробуждение при смене активного окна (Win / Пуск / полноэкранное приложение),
    /// когда меню-хуки не активны.
    fn set_fg_hook(&mut self, wanted: bool) {
        if wanted && self.fg_hook.is_none() {
            let hook = unsafe {
                SetWinEventHook(
                    EVENT_SYSTEM_FOREGROUND,
                    EVENT_SYSTEM_FOREGROUND,
                    null_mut(),
                    Some(menu_event),
                    0,
                    0,
                    WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS,
                )
            };
            if !hook.is_null() {
                self.fg_hook = Some(hook);
            }
        } else if !wanted && let Some(hook) = self.fg_hook.take() {
            unsafe { UnhookWinEvent(hook) };
        }
    }

    /// Появление и исчезновение меню будит поток сразу, не дожидаясь очередного такта.
    fn set_menu_hooks(&mut self, wanted: bool) {
        if wanted && self.menu_hooks.is_empty() {
            for (from, to) in [
                (EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_MENUPOPUPEND),
                (EVENT_OBJECT_SHOW, EVENT_OBJECT_HIDE),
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

        // Цели прохода: панели из запроса и меню, найденные сейчас.
        type PassTarget = (isize, u32, Surface, Mask, BorderSpec, bool, Option<u8>);
        let mut targets: Vec<PassTarget> = spec
            .targets
            .iter()
            .map(|target| {
                (
                    target.hwnd,
                    target.pid,
                    Surface::Taskbar,
                    target.mask.clone(),
                    target.border,
                    target.strip_top_line,
                    target.see_through_override,
                )
            })
            .collect();
        if spec.menu.is_some() {
            if self.menu_dirty || now >= self.menu_recheck_due {
                self.cached_menus = menu_windows();
                self.menu_dirty = false;
                self.menu_recheck_due = now
                    + if self.cached_menus.is_empty() {
                        Duration::from_secs(1)
                    } else {
                        HEARTBEAT
                    };
            }
            for &(hwnd, kind) in &self.cached_menus {
                if unsafe { IsWindowVisible(hwnd) } == 0 || menu_kind(hwnd) != Some(kind) {
                    self.menu_dirty = true;
                    continue;
                }
                if kind == MenuKind::Classic && !classic_menu_active(hwnd) {
                    continue;
                }
                let surface = match kind {
                    MenuKind::Classic => Surface::ClassicMenu,
                    MenuKind::Modern => Surface::ModernMenu,
                };
                let mut pid = 0u32;
                unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
                targets.push((
                    hwnd as isize,
                    pid,
                    surface,
                    Mask {
                        islands: Vec::new(),
                        radius: menu_radius(hwnd),
                    },
                    BorderSpec::default(),
                    false,
                    None,
                ));
            }
        } else {
            self.cached_menus.clear();
        }
        let closed = CLOSED_MENUS.with(|ended| ended.take());
        let stale: Vec<isize> = self
            .overlays
            .iter()
            .filter(|(handle, overlay)| {
                (overlay.surface != Surface::Taskbar && closed.contains(*handle))
                    || !targets.iter().any(|(live, pid, surface, _, _, _, _)| {
                        live == *handle
                            && overlay.surface == *surface
                            && (*pid == 0 || overlay.target_pid == 0 || *pid == overlay.target_pid)
                    })
                    || unsafe { IsWindow(**handle as HWND) } == 0
            })
            .map(|(&handle, _)| handle)
            .collect();
        for handle in stale {
            #[cfg(debug_assertions)]
            debug_stats::event(&format!("release overlay for {handle:#x}"));
            if let Some(overlay) = self.overlays.remove(&handle) {
                overlay.release(&mut self.guard);
            }
        }
        for (handle, pid, surface, mask, border, strip_top_line, see_through_override) in &targets {
            let hwnd = *handle as HWND;
            if unsafe { IsWindow(hwnd) } == 0 {
                continue;
            }
            if !self.overlays.contains_key(handle) {
                match Overlay::create(hwnd, *pid, *surface) {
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
                    border: *border,
                    strip_top_line: *strip_top_line,
                    see_through_override: *see_through_override,
                };
                overlay.update(mask, &pass, &mut self.guard);
            }
        }
        if spec.targets.is_empty()
            && self.overlays.is_empty()
            && !self
                .layers
                .iter()
                .any(|l| l.preparer.busy() || l.animate_due.is_some())
        {
            next = next.max(Duration::from_millis(2000));
        }
        self.publish();
        next.max(Duration::from_millis(4))
    }

    fn publish(&mut self) {
        let taskbar = &self.layers[Surface::Taskbar.layer_index()];
        let error = taskbar.preparer.error.clone().or_else(|| {
            self.overlays
                .values()
                .any(|o| o.surface == Surface::Taskbar && o.retry_at.is_some())
                .then(|| {
                    "Захват приостановлен. Видна панель Windows, Такт повторит попытку.".to_string()
                })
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
            preparing: self.layers.iter().any(|layer| layer.preparer.busy()),
            error,
        };
        if status != self.last_status {
            self.last_status = status.clone();
            if let Ok(mut guard) = self.status.lock() {
                *guard = status;
            }
        }
    }

    /// Убирает только наложения панели задач (при перезапуске Проводника), оставляя меню.
    fn reset_taskbars(&mut self) {
        let taskbar_handles: Vec<isize> = self
            .overlays
            .iter()
            .filter(|(_, o)| o.surface == Surface::Taskbar)
            .map(|(&h, _)| h)
            .collect();
        for handle in taskbar_handles {
            if let Some(overlay) = self.overlays.remove(&handle) {
                overlay.release(&mut self.guard);
            }
        }
        if self.overlays.is_empty() {
            self.guard = None;
        }
        self.publish();
    }

    /// Убирает наложения и возвращает панели прежний вид.
    fn clear(&mut self) {
        self.set_menu_hooks(false);
        self.set_fg_hook(false);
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
    ResetTaskbars,
    Clear,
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
        let mut wanted = MENU_EVENT.take();
        if wanted {
            state.menu_dirty = true;
        }
        let mut pending = None;
        loop {
            match receiver.try_recv() {
                Ok(Command::Set(spec)) => {
                    pending = Some(spec);
                    wanted = true;
                }
                Ok(Command::ResetTaskbars) => {
                    state.reset_taskbars();
                    if let Some(spec) = pending.take().or_else(|| state.spec.as_deref().cloned()) {
                        let mut cleared = spec;
                        cleared.targets.clear();
                        state.set(cleared);
                    }
                    wanted = false;
                }
                Ok(Command::Clear) => {
                    pending = None;
                    state.clear();
                    wanted = false;
                }
                Ok(Command::Stop) | Err(TryRecvError::Disconnected) => break 'outer,
                Err(TryRecvError::Empty) => break,
            }
        }
        if let Some(spec) = pending {
            state.set(spec);
        }
        let now = Instant::now();
        if wanted || now >= next_due {
            next_due = now + state.pass(now);
        }
        let wait = if state.spec.is_some() {
            next_due.saturating_duration_since(Instant::now())
        } else {
            Duration::from_secs(60)
        };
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
        if MENU_EVENT.get() {
            state.menu_dirty = true;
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
        self.sent.is_some()
    }

    /// Приводит наложения в соответствие с запросом. `None` — убрать всё без блокировки UI.
    pub fn sync(&mut self, spec: Option<Spec>) {
        if self.worker.as_ref().is_some_and(|w| w.join.is_finished()) {
            self.stop();
        }
        let Some(spec) = spec else {
            if self.sent.take().is_some()
                && let Some(worker) = &self.worker
                && worker.sender.send(Command::Clear).is_ok()
            {
                wake(worker);
            }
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
            self.sent = Some(spec);
        }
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

    /// Сбрасывает наложения и захват панелей задач при перезапуске Проводника.
    pub fn reset_taskbars(&mut self) {
        self.sent = None;
        if let Some(worker) = &self.worker
            && worker.sender.send(Command::ResetTaskbars).is_ok()
        {
            wake(worker);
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
    fn taskbar_opacity_and_duplicate_requests_reuse_rendered_pixels() {
        let mut layer = Layer::new();
        let mut cfg = backdrop::Settings {
            enabled: true,
            ..Default::default()
        };
        layer.set(Some(cfg.clone()));
        let initial = layer.serial;
        layer.set(Some(cfg.clone()));
        for opacity in 1..=90 {
            cfg.see_through = opacity;
            layer.set(Some(cfg.clone()));
        }
        assert_eq!(layer.serial, initial);
        assert_eq!(layer.settings.as_ref().unwrap().surface_alpha(), 25);
        cfg.attach = backdrop::Attach::Screen;
        layer.set(Some(cfg));
        assert_ne!(layer.serial, initial);
    }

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

    static Z_ORDER_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn restoring_a_hidden_window_removes_only_the_layer_we_added() {
        let _guard = Z_ORDER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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
    fn lost_capture_after_a_good_frame_releases_the_taskbar() {
        let _guard = Z_ORDER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let target = test_window(WS_EX_LAYERED);
        let mut overlay = Overlay::create(target.0, 0, Surface::Taskbar).unwrap();
        let cfg = backdrop::Settings {
            enabled: true,
            ..Default::default()
        };
        let paint = PaintState::new();
        let pass = Pass {
            surface: Surface::Taskbar,
            layer: &cfg,
            paint: &paint,
            serial: 0,
            thread_id: 0,
            border: BorderSpec::default(),
            strip_top_line: false,
            see_through_override: None,
        };
        overlay.update(&Mask::default(), &pass, &mut None);
        overlay.frame = vec![128; 80 * 40 * 4];
        overlay.dirty = false;
        overlay.last_good_frame = Some(Instant::now() - Duration::from_secs(5));
        overlay.shown = true;
        overlay.hidden = true;
        unsafe { SetLayeredWindowAttributes(target.0, 0, HIDDEN_ALPHA, LWA_ALPHA) };
        overlay.update(&Mask::default(), &pass, &mut None);
        let visible = overlay.shown;
        let hidden = is_takt_hidden(target.0);
        overlay.release(&mut None);
        assert!(
            !visible && !hidden,
            "потеря потока оставила поверх панели предыдущий кадр"
        );
    }

    #[test]
    fn caption_menu_is_native_even_when_opening_upwards_or_scaled() {
        let _guard = Z_ORDER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let owner = RECT {
            top: -100,
            bottom: 750,
            ..Default::default()
        };
        let popup = |top| RECT {
            top,
            bottom: top + 147,
            ..Default::default()
        };
        assert!(at_explorer_caption(popup(-80), owner, 96));
        assert!(at_explorer_caption(popup(-227), owner, 96));
        assert!(at_explorer_caption(popup(-36), owner, 144));
        assert!(!at_explorer_caption(popup(120), owner, 144));
        let window = test_window(0);
        assert!(!classic_menu_active(window.0));
    }

    #[test]
    fn native_menu_end_wakes_the_worker_without_a_popup_handle() {
        let _guard = Z_ORDER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        MENU_EVENT.set(false);
        unsafe {
            menu_event(
                null_mut(),
                EVENT_SYSTEM_MENUEND,
                null_mut(),
                OBJID_SYSMENU,
                0,
                0,
                0,
            )
        };
        assert!(MENU_EVENT.take());
        let menu = test_window(0);
        for _ in 0..4 {
            unsafe {
                menu_event(
                    null_mut(),
                    EVENT_SYSTEM_MENUPOPUPEND,
                    menu.0,
                    OBJID_WINDOW,
                    0,
                    0,
                    0,
                )
            };
        }
        assert!(MENU_EVENT.take());
        assert_eq!(
            CLOSED_MENUS.with(|ended| ended.take()),
            vec![menu.0 as isize]
        );
    }

    #[test]
    fn closing_a_menu_releases_its_window_even_when_capture_is_stalled() {
        let _guard = Z_ORDER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let menu = test_window(0);
        let (feed, resume, closed) = wgc::Feed::stalled();
        let mut overlay = Overlay::create(menu.0, 0, Surface::ClassicMenu).unwrap();
        let hwnd = overlay.hwnd;
        overlay.grabber = Some(feed);
        overlay.shown = true;
        let mut state = State::new(Arc::new(Mutex::new(Status::default())), 0);
        state.set(Spec {
            targets: vec![],
            layer: backdrop::Settings::default(),
            menu: None,
        });
        state.overlays.insert(menu.0 as isize, overlay);
        drop(menu);
        state.pass(Instant::now());
        assert_eq!(unsafe { IsWindow(hwnd) }, 0);
        assert!(state.overlays.is_empty());
        resume.send(()).unwrap();
        assert!(closed.recv_timeout(Duration::from_secs(2)).unwrap());
    }

    #[test]
    fn idle_taskbar_only_expects_updates_after_pointer_activity() {
        let _guard = Z_ORDER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let target = test_window(0);
        let mut overlay = Overlay::create(target.0, 0, Surface::Taskbar).unwrap();
        overlay.shown = true;
        let now = Instant::now();
        overlay.last_good_frame = Some(now - Duration::from_secs(60));
        assert!(!overlay.missing_response(now, Some((20, 20))));
        assert!(overlay.expect_frame.is_none());
        assert!(!overlay.missing_response(now, Some((24, 22))));
        assert!(overlay.expect_frame.is_none());
        assert!(!overlay.missing_response(now, Some((80, 30))));
        assert!(!overlay.missing_response(now + Duration::from_millis(400), Some((81, 30))));
        assert!(overlay.missing_response(now + Duration::from_millis(1100), Some((82, 30))));
        overlay.release(&mut None);
    }

    #[test]
    fn leaving_taskbar_cancels_expected_frame_deadline() {
        let _guard = Z_ORDER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let target = test_window(0);
        let mut overlay = Overlay::create(target.0, 0, Surface::Taskbar).unwrap();
        overlay.shown = true;
        let now = Instant::now();
        overlay.last_good_frame = Some(now - Duration::from_secs(60));
        overlay.last_pointer = Some((20, 20));
        assert!(!overlay.missing_response(now, Some((90, 20))));
        assert!(overlay.expect_frame.is_some());
        assert!(!overlay.missing_response(now, None));
        assert!(overlay.expect_frame.is_none());
        assert!(overlay.last_pointer.is_none());
        overlay.release(&mut None);
    }

    #[test]
    fn plate_stays_below_overlay_when_target_is_above_overlay() {
        let _guard = Z_ORDER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let target = test_window(0);
        let mut overlay = Overlay::create(target.0, 0, Surface::Taskbar).unwrap();
        overlay.shown = true;
        unsafe {
            SetWindowPos(
                overlay.hwnd,
                target.0,
                -4000,
                -4000,
                80,
                40,
                SWP_NOACTIVATE | SWP_SHOWWINDOW,
            );
        }
        assert!(!z_ordered_above(overlay.hwnd, target.0));
        overlay.update_plate(true, window_rect(target.0).unwrap());
        let plate = overlay.plates[0].hwnd;
        let ok = z_ordered_above(overlay.hwnd, plate);
        overlay.release(&mut None);
        assert!(ok, "blur plate must remain below overlay");
    }

    #[test]
    fn invisible_windows_between_overlay_target_and_plate_do_not_require_restack() {
        let _guard = Z_ORDER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let target = test_window(0);
        let hidden = test_window(0);
        let overlay = test_window(0);
        unsafe {
            ShowWindow(hidden.0, SW_HIDE);
            SetWindowPos(hidden.0, target.0, -4000, -4000, 80, 40, SWP_NOACTIVATE);
            SetWindowPos(
                overlay.0,
                HWND_TOPMOST,
                -4000,
                -4000,
                80,
                40,
                SWP_NOACTIVATE | SWP_SHOWWINDOW,
            );
            SetWindowPos(hidden.0, overlay.0, -4000, -4000, 80, 40, SWP_NOACTIVATE);
            SetWindowPos(
                target.0,
                hidden.0,
                -4000,
                -4000,
                80,
                40,
                SWP_NOACTIVATE | SWP_SHOWWINDOW,
            );
        }
        assert_eq!(unsafe { GetWindow(overlay.0, GW_HWNDNEXT) }, hidden.0);
        assert!(!has_visible_between(
            overlay.0,
            target.0,
            window_rect(target.0)
        ));
    }

    #[test]
    fn blank_incoming_frame_preserves_last_good_frame_and_ignores_top_border() {
        let _guard = Z_ORDER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (w, h) = (32usize, 8usize);
        let cover = vec![255u8; w * h];
        let mut border_only = Vec::with_capacity(w * h * 4);
        for _ in 0..w * h {
            border_only.extend_from_slice(&FILL_PIXEL);
        }
        for x in 0..w {
            let i = x * 4;
            border_only[i..i + 4].copy_from_slice(&[220, 220, 220, 255]);
            let j = (w + x) * 4;
            border_only[j..j + 4].copy_from_slice(&[220, 220, 220, 255]);
        }
        assert!(!frame_has_content_ex(&border_only, &cover, FILL, 2, w));

        let target = test_window(0);
        let mut overlay = Overlay::create(target.0, 0, Surface::Taskbar).unwrap();
        overlay.cover = cover;
        overlay.strip_top_line = true;
        let mut good = border_only.clone();
        for x in 0..20 {
            let i = (4 * w + x) * 4;
            good[i..i + 4].copy_from_slice(&[250, 250, 250, 255]);
        }
        let now = Instant::now();
        overlay.incoming = good.clone();
        assert!(overlay.ingest_taskbar_frame(now, w));
        assert_eq!(overlay.frame, good);
        assert_eq!(overlay.blank_frames, 0);

        overlay.incoming = border_only;
        assert!(!overlay.ingest_taskbar_frame(now, w));
        assert_eq!(overlay.frame, good);
        assert_eq!(overlay.blank_frames, 1);
        overlay.release(&mut None);
    }

    #[test]
    fn release_does_not_modify_a_reassigned_window() {
        let _guard = Z_ORDER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let target = test_window(WS_EX_LAYERED);
        unsafe { SetLayeredWindowAttributes(target.0, 0, 164, LWA_ALPHA) };
        let mut stale = Overlay::create(target.0, u32::MAX, Surface::Taskbar).unwrap();
        stale.hidden = true;
        stale.added_layer = true;
        stale.release(&mut None);
        assert_ne!(ex_style(target.0) & WS_EX_LAYERED, 0);
    }

    #[test]
    fn both_overlay_windows_are_click_through() {
        let _guard = Z_ORDER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let overlay = create_overlay().unwrap();
        let plate = create_plate().unwrap();
        let flags = WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_NOACTIVATE;
        let styles = [ex_style(overlay) & flags, ex_style(plate) & flags];
        unsafe {
            DestroyWindow(overlay);
            DestroyWindow(plate);
        }
        assert_eq!(styles, [flags, flags]);
    }

    #[test]
    fn opacity_and_border_color_change_composition_without_rebuilding_the_mask() {
        let _guard = Z_ORDER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let target = test_window(0);
        let mut overlay = Overlay::create(target.0, 0, Surface::Taskbar).unwrap();
        let mut layer = Layer::new();
        let cfg = backdrop::Settings {
            enabled: true,
            ..Default::default()
        };
        layer.set(Some(cfg.clone()));
        let mask = Mask {
            radius: 8,
            ..Default::default()
        };
        let mut pass = Pass {
            surface: Surface::Taskbar,
            layer: &cfg,
            paint: &layer.paint,
            serial: layer.serial,
            thread_id: 0,
            border: BorderSpec {
                color: 0x112233,
                alpha: 128,
                width: 2,
            },
            strip_top_line: false,
            see_through_override: None,
        };
        overlay.update(&mask, &pass, &mut None);
        assert!(!overlay.cover.is_empty());
        let original = overlay.cover.as_ptr();
        let ring = overlay.border_cover.as_ptr();
        let background = overlay.background.clone();
        overlay.dirty = false;
        let translucent = backdrop::Settings {
            see_through: 40,
            ..cfg.clone()
        };
        pass.layer = &translucent;
        overlay.update(&mask, &pass, &mut None);
        assert!(overlay.dirty);
        assert_eq!(overlay.surface_alpha, 153);
        overlay.dirty = false;
        pass.border.color = 0xabcdef;
        pass.border.alpha = 77;
        overlay.update(&mask, &pass, &mut None);
        assert!(overlay.dirty);
        assert_eq!(overlay.border, pass.border);
        assert_eq!(original, overlay.cover.as_ptr());
        assert_eq!(ring, overlay.border_cover.as_ptr());
        assert_eq!(background, overlay.background);
        assert!(overlay.border_cover.iter().any(|&value| value > 0));
        pass.border.alpha = 0;
        overlay.update(&mask, &pass, &mut None);
        assert!(overlay.border_cover.iter().all(|&value| value == 0));
        overlay.release(&mut None);
    }

    #[test]
    fn an_overlay_sits_directly_above_its_target_and_goes_away_with_it() {
        let _guard = Z_ORDER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let target = test_window(0);
        let mut overlay =
            Overlay::create(target.0, 0, Surface::Taskbar).expect("наложение создано");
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
        assert!(
            z_ordered_above(overlay.hwnd, target.0)
                && !has_visible_between(overlay.hwnd, target.0, window_rect(target.0)),
            "наложение прямо над панелью"
        );
        let hwnd = overlay.hwnd;
        overlay.update_plate(true, window_rect(target.0).unwrap());
        let plate = overlay.plates[0].hwnd;
        let overlay_above_target = z_ordered_above(hwnd, target.0)
            && !has_visible_between(hwnd, target.0, window_rect(target.0));
        let target_above_plate = z_ordered_above(target.0, plate)
            && !has_visible_between(target.0, plate, window_rect(target.0));
        overlay.release(&mut None);
        assert!(overlay_above_target, "пластина закрывает панель от захвата");
        assert!(target_above_plate, "пластина расположена прямо под панелью");
        assert_eq!(unsafe { IsWindow(plate) }, 0);
        assert_eq!(unsafe { IsWindow(hwnd) }, 0, "окно наложения уничтожено");
        assert_eq!(ex_style(target.0) & WS_EX_LAYERED, 0, "панель не тронута");
    }

    #[test]
    fn the_worker_follows_the_request_and_returns_the_window() {
        let _guard = Z_ORDER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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
                pid: 1,
                mask: Mask::default(),
                border: BorderSpec::default(),
                strip_top_line: false,
                see_through_override: None,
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

    #[test]
    fn coverage_with_border_builds_ring_only_on_island_perimeter() {
        let mask = Mask {
            islands: vec![IRect::new(4, 4, 24, 16)],
            radius: 4,
        };
        let (fill, ring) = coverage_with_border(28, 20, &mask, 2);
        assert_eq!(fill.len(), 28 * 20);
        assert_eq!(ring.len(), 28 * 20);
        // Внутри центра острова заливка полная, а кольца рамки нет.
        assert_eq!(fill[10 * 28 + 14], 255);
        assert_eq!(ring[10 * 28 + 14], 0);
        // На верхней границе острова (y = 4, x = 14) рамка присутствует.
        assert!(ring[4 * 28 + 14] > 0);
        // Снаружи (0, 0) пусто.
        assert_eq!(fill[0], 0);
        assert_eq!(ring[0], 0);
    }

    #[test]
    fn border_compositing_keeps_valid_premultiplied_alpha() {
        let mut out = vec![10, 20, 30, 128, 0, 0, 0, 0];
        let ring = [200u8, 255];
        apply_border(
            &mut out,
            &ring,
            BorderSpec {
                color: 0xFF8040,
                alpha: 180,
                width: 1,
            },
        );
        for chunk in out.as_chunks::<4>().0 {
            assert!(chunk[0] <= chunk[3] && chunk[1] <= chunk[3] && chunk[2] <= chunk[3]);
        }
        assert!(out[7] == 180);
    }

    #[test]
    fn frame_has_content_distinguishes_blank_frames_from_icons() {
        let cover = [255u8; 64];
        let blank = vec![0u8; 64 * 4];
        assert!(!frame_has_content(&blank, &cover, FILL));

        let mut fill_only = Vec::with_capacity(64 * 4);
        for _ in 0..64 {
            fill_only.extend_from_slice(&FILL_PIXEL);
        }
        assert!(!frame_has_content(&fill_only, &cover, FILL));

        let mut with_icons = fill_only;
        for pixel in with_icons.as_chunks_mut::<4>().0.iter_mut().take(20) {
            pixel.copy_from_slice(&[240, 240, 240, 255]);
        }
        assert!(frame_has_content(&with_icons, &cover, FILL));
    }

    #[test]
    fn is_takt_hidden_detects_hidden_alpha_only_and_hide_real_adopts_it() {
        let _guard = Z_ORDER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let win = test_window(0);
        assert!(!is_takt_hidden(win.0));

        // Чужой слой с альфой 200 не считается скрытым Тактом и не трогается.
        set_ex_style(win.0, ex_style(win.0) | WS_EX_LAYERED);
        unsafe { SetLayeredWindowAttributes(win.0, 0, 200, LWA_ALPHA) };
        assert!(!is_takt_hidden(win.0));
        let mut overlay =
            Overlay::create(win.0, std::process::id(), Surface::Taskbar).expect("overlay");
        overlay.hide_real(true, &mut None);
        assert!(!overlay.hidden, "чужой слой не перехватывается");
        overlay.release(&mut None);

        // Слой с HIDDEN_ALPHA перехватывается и корректно снимается.
        unsafe { SetLayeredWindowAttributes(win.0, 0, HIDDEN_ALPHA, LWA_ALPHA) };
        assert!(is_takt_hidden(win.0));
        let mut overlay =
            Overlay::create(win.0, std::process::id(), Surface::Taskbar).expect("overlay");
        overlay.hide_real(true, &mut None);
        assert!(overlay.hidden);
        assert!(overlay.added_layer);
        overlay.hide_real(false, &mut None);
        assert!(!overlay.hidden);
        assert_eq!(ex_style(win.0) & WS_EX_LAYERED, 0);
        overlay.release(&mut None);

        // Для уничтоженного окна restore_real возвращает true.
        let gone = test_window(0);
        let gone_hwnd = gone.0;
        drop(gone);
        assert!(restore_real(gone_hwnd, true));
    }

    #[test]
    fn target_pid_mismatch_replaces_stale_overlay() {
        let _guard = Z_ORDER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let target = test_window(0);
        let status = Arc::new(Mutex::new(Status::default()));
        let mut state = State::new(status, 0);
        let layer = backdrop::Settings {
            enabled: true,
            ..backdrop::Settings::default()
        };
        state.set(Spec {
            targets: vec![TargetSpec {
                hwnd: target.0 as isize,
                pid: 101,
                mask: Mask::default(),
                border: BorderSpec::default(),
                strip_top_line: false,
                see_through_override: None,
            }],
            layer: layer.clone(),
            menu: None,
        });
        state.pass(Instant::now());
        assert_eq!(
            state
                .overlays
                .get(&(target.0 as isize))
                .map(|o| o.target_pid),
            Some(101)
        );

        state.set(Spec {
            targets: vec![TargetSpec {
                hwnd: target.0 as isize,
                pid: 202,
                mask: Mask::default(),
                border: BorderSpec::default(),
                strip_top_line: false,
                see_through_override: None,
            }],
            layer,
            menu: None,
        });
        state.pass(Instant::now());
        assert_eq!(
            state
                .overlays
                .get(&(target.0 as isize))
                .map(|o| o.target_pid),
            Some(202)
        );
        state.clear();
    }

    #[test]
    fn light_classic_menu_on_dark_background_remaps_text_hover_and_preserves_icons() {
        let light_fill = Fill {
            color: [249, 249, 249],
            alpha: 255,
        };
        let fill_px = [249u8, 249, 249, 255];
        let dark_bg = [60u8, 60, 60, 255];
        assert_eq!(menu_remap_mode(light_fill, 60), MenuRemap::LightToDark);
        assert_eq!(
            estimate_bg_luma(&dark_bg.repeat(4), &[255, 255, 255, 255]),
            Some(60)
        );

        let w = 64usize;
        let rows = 4usize;
        let mut capture = vec![0u8; w * rows * 4];
        let mut background = vec![0u8; w * rows * 4];
        for i in 0..w * rows {
            capture[i * 4..i * 4 + 4].copy_from_slice(&fill_px);
            background[i * 4..i * 4 + 4].copy_from_slice(&dark_bg);
        }
        let set_px = |buf: &mut [u8], x: usize, y: usize, bgra: [u8; 4]| {
            let off = (y * w + x) * 4;
            buf[off..off + 4].copy_from_slice(&bgra);
        };

        // Row 0: unhovered row with gutter icons + checkmark + all real Device Manager ClearType RGBs.
        set_px(&mut capture, 4, 0, [40, 190, 40, 255]); // green icon
        set_px(&mut capture, 8, 0, [40, 40, 210, 255]); // red icon
        set_px(&mut capture, 12, 0, [0, 0, 0, 255]); // black checkmark
        let stems: &[[u8; 4]] = &[
            [0, 0, 0, 255],     // RGB(0, 0, 0)
            [56, 0, 100, 255],  // RGB(100, 0, 56)
            [100, 0, 100, 255], // RGB(100, 0, 100)
            [0, 0, 100, 255],   // RGB(100, 0, 0)
            [140, 56, 0, 255],  // RGB(0, 56, 140)
            [56, 0, 0, 255],    // RGB(0, 0, 56)
            [0, 100, 177, 255], // RGB(177, 100, 0)
        ];
        for (i, &px) in stems.iter().enumerate() {
            set_px(&mut capture, 24 + i, 0, px);
        }
        let fringes: &[[u8; 4]] = &[
            [249, 214, 140, 255], // RGB(140, 214, 249)
            [177, 249, 249, 255], // RGB(249, 249, 177)
        ];
        for (i, &px) in fringes.iter().enumerate() {
            set_px(&mut capture, 35 + i, 0, px);
        }

        // Row 1: #91C9F7 hover + black text.
        for x in 1..(w - 1) {
            set_px(&mut capture, x, 1, [247, 201, 145, 255]);
        }
        set_px(&mut capture, 24, 1, [0, 0, 0, 255]);
        // Row 2: #CCE8FF hover + black text.
        for x in 1..(w - 1) {
            set_px(&mut capture, x, 2, [255, 232, 204, 255]);
        }
        set_px(&mut capture, 24, 2, [0, 0, 0, 255]);
        // Row 3: #0078D7 hover + white text.
        for x in 1..(w - 1) {
            set_px(&mut capture, x, 3, [215, 120, 0, 255]);
        }
        set_px(&mut capture, 24, 3, [255, 255, 255, 255]);

        let cover = vec![255u8; w * rows];
        let mut out = vec![0u8; w * rows * 4];
        compose_menu_remapped(
            &capture,
            &cover,
            &background,
            255,
            light_fill,
            MenuRemap::LightToDark,
            false,
            w,
            (0, 20),
            &mut out,
        );

        // Background fill replaced cleanly.
        assert_eq!(pixel_of(&out, 0), dark_bg);
        // Gutter vivid icons keep dominant green/red channel; checkmark becomes crisp white.
        let green = pixel_of(&out, 4);
        let red = pixel_of(&out, 8);
        let check = pixel_of(&out, 12);
        assert!(green[1] > green[2] && green[1] > green[0], "{green:?}");
        assert!(red[2] > red[1] && red[2] > red[0], "{red:?}");
        assert!(
            check[0] >= 220 && check[1] >= 220 && check[2] >= 220,
            "{check:?}"
        );

        // Every real ClearType stem becomes crisp neutral white.
        let mut min_stem_luma = 255;
        for i in 0..stems.len() {
            let p = pixel_of(&out, 24 + i);
            assert!(p[0] >= 180 && p[1] >= 180 && p[2] >= 180, "stem {i}: {p:?}");
            assert!(
                (i32::from(p[2]) - i32::from(p[0])).abs() <= 2,
                "stem {i} neutral: {p:?}"
            );
            let l = pixel_luma(p[2].into(), p[1].into(), p[0].into());
            min_stem_luma = min_stem_luma.min(l);
        }

        // Fringes become neutral white, dimmer than stems and brighter than dark background.
        for i in 0..fringes.len() {
            let p = pixel_of(&out, 35 + i);
            let l = pixel_luma(p[2].into(), p[1].into(), p[0].into());
            assert!(
                (i32::from(p[2]) - i32::from(p[0])).abs() <= 2,
                "fringe {i} neutral: {p:?}"
            );
            assert!(
                l > 60 && l < min_stem_luma,
                "fringe {i} luma={l} min_stem={min_stem_luma}: {p:?}"
            );
        }

        // All three blue hovers become subtle dark-friendly blue glass, with crisp white text.
        for y in 1..=3 {
            let bg_p = pixel_of(&out, y * w + 10);
            let l = pixel_luma(bg_p[2].into(), bg_p[1].into(), bg_p[0].into());
            assert!(l < 110 && bg_p[0] > bg_p[2], "hover row {y} bg: {bg_p:?}");
            let txt_p = pixel_of(&out, y * w + 24);
            assert!(
                txt_p[0] >= 220 && txt_p[1] >= 220 && txt_p[2] >= 220,
                "hover row {y} text: {txt_p:?}"
            );
        }

        // Full 256-entry premultiplied invariant sweep.
        let mut sweep_cap = Vec::with_capacity(256 * 4);
        let mut sweep_bg = Vec::with_capacity(256 * 4);
        for v in 0..=255u32 {
            sweep_cap.extend_from_slice(&[v as u8, ((v * 3) % 256) as u8, (255 - v) as u8, 255]);
            sweep_bg.extend_from_slice(&dark_bg);
        }
        let sweep_cov = vec![255u8; 256];
        let mut sweep_out = vec![0u8; 256 * 4];
        compose_menu_remapped(
            &sweep_cap,
            &sweep_cov,
            &sweep_bg,
            255,
            light_fill,
            MenuRemap::LightToDark,
            false,
            64,
            (0, 20),
            &mut sweep_out,
        );
        for p in sweep_out.as_chunks::<4>().0 {
            assert!(p[0] <= p[3] && p[1] <= p[3] && p[2] <= p[3], "{p:?}");
        }
    }

    #[test]
    fn dark_menu_on_light_background_remaps_text_to_dark_ink() {
        let dark_fill = Fill {
            color: [0x2C, 0x2C, 0x2C],
            alpha: 255,
        };
        let light_bg = [240u8, 240, 240, 255];
        assert_eq!(menu_remap_mode(dark_fill, 240), MenuRemap::DarkToLight);
        let capture = [0x2C, 0x2C, 0x2C, 255, 250, 250, 250, 255];
        let background = [240, 240, 240, 255, 240, 240, 240, 255];
        let mut out = [0u8; 8];
        compose_menu_remapped(
            &capture,
            &[255, 255],
            &background,
            255,
            dark_fill,
            MenuRemap::DarkToLight,
            false,
            2,
            (0, 0),
            &mut out,
        );
        assert_eq!(pixel_of(&out, 0), light_bg);
        let ink = pixel_of(&out, 1);
        assert!(ink[0] <= 45 && ink[1] <= 45 && ink[2] <= 45, "{ink:?}");
    }

    #[test]
    fn same_polarity_menus_keep_no_remap() {
        let dark_fill = Fill {
            color: [0x2C, 0x2C, 0x2C],
            alpha: 255,
        };
        let light_fill = Fill {
            color: [242, 242, 242],
            alpha: 255,
        };
        assert_eq!(menu_remap_mode(dark_fill, 30), MenuRemap::None);
        assert_eq!(menu_remap_mode(light_fill, 240), MenuRemap::None);
    }

    #[test]
    fn overlay_stack_raises_above_covering_window_and_drops_when_target_drops() {
        let _guard = Z_ORDER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let cover = test_window(0);
        let target = test_window(0);
        let mut overlay = Overlay::create(target.0, 0, Surface::Taskbar).unwrap();
        overlay.shown = true;
        overlay.rect = window_rect(target.0);
        unsafe {
            // target above cover, overlay below cover.
            SetWindowPos(
                target.0,
                HWND_TOPMOST,
                -4000,
                -4000,
                80,
                40,
                SWP_NOACTIVATE | SWP_SHOWWINDOW,
            );
            SetWindowPos(
                cover.0,
                target.0,
                -4000,
                -4000,
                80,
                40,
                SWP_NOACTIVATE | SWP_SHOWWINDOW,
            );
            SetWindowPos(
                overlay.hwnd,
                cover.0,
                -4000,
                -4000,
                80,
                40,
                SWP_NOACTIVATE | SWP_SHOWWINDOW,
            );
        }
        assert!(!overlay.stack());
        let above_target = z_ordered_above(overlay.hwnd, target.0);
        let above_cover = z_ordered_above(overlay.hwnd, cover.0);
        // Now drop target below cover; overlay must follow behind cover and above target.
        unsafe {
            SetWindowPos(
                target.0,
                cover.0,
                -4000,
                -4000,
                80,
                40,
                SWP_NOACTIVATE | SWP_SHOWWINDOW,
            );
        }
        assert!(!overlay.stack());
        let cover_above_overlay = z_ordered_above(cover.0, overlay.hwnd);
        let still_above_target = z_ordered_above(overlay.hwnd, target.0);
        overlay.release(&mut None);
        assert!(above_target && above_cover, "overlay raised with target");
        assert!(
            cover_above_overlay && still_above_target,
            "overlay dropped behind cover while staying above target"
        );
    }

    #[test]
    fn has_visible_same_band_above_ignores_plates_and_hidden_layered() {
        let _guard = Z_ORDER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let overlay = test_window(0);
        let plate = test_window(0);
        let hidden_layered = test_window(WS_EX_LAYERED);
        let cover = test_window(0);
        let area = window_rect(overlay.0).unwrap();
        unsafe {
            SetLayeredWindowAttributes(hidden_layered.0, 0, HIDDEN_ALPHA, LWA_ALPHA);
            SetWindowPos(
                plate.0,
                HWND_TOPMOST,
                -4000,
                -4000,
                80,
                40,
                SWP_NOACTIVATE | SWP_SHOWWINDOW,
            );
            SetWindowPos(
                hidden_layered.0,
                plate.0,
                -4000,
                -4000,
                80,
                40,
                SWP_NOACTIVATE | SWP_SHOWWINDOW,
            );
            SetWindowPos(
                overlay.0,
                hidden_layered.0,
                -4000,
                -4000,
                80,
                40,
                SWP_NOACTIVATE | SWP_SHOWWINDOW,
            );
            ShowWindow(cover.0, SW_HIDE);
        }
        assert!(!has_visible_same_band_above(overlay.0, area, &[plate.0]));
        unsafe {
            SetWindowPos(
                cover.0,
                HWND_TOPMOST,
                -4000,
                -4000,
                80,
                40,
                SWP_NOACTIVATE | SWP_SHOWWINDOW,
            );
        }
        assert!(has_visible_same_band_above(overlay.0, area, &[plate.0]));
    }
}
