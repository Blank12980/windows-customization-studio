//! Форма панели задач: скругление, отступы, зазор от края монитора и «док» по значкам.
//!
//! Снаружи Explorer достижимо ровно то, что подтверждено на сборке 28000: область
//! окна (`SetWindowRgn`) обрезает видимую часть панели и пропускает клики сквозь
//! вырезанное, а размер окна можно увеличить, не меняя рабочую область монитора.
//! Окно делается выше на `2 × зазор`, а «остров» остаётся прежней высоты по центру:
//! значки остаются посередине острова, а между ним и краем монитора остаётся зазор.

use crate::uia::Item;
use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::{HWND, RECT};
use windows_sys::Win32::Graphics::Gdi::{
    CombineRgn, CreateRectRgn, CreateRoundRectRgn, DeleteObject, RDW_FRAME, RDW_INVALIDATE, RGN_OR,
    RedrawWindow, SetWindowRgn,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetWindowRect, IsHungAppWindow, SWP_ASYNCWINDOWPOS, SWP_NOACTIVATE, SWP_NOZORDER, SetWindowPos,
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Mode {
    /// Одна плашка по всей ширине (с отступами по бокам).
    #[default]
    Full,
    /// Острова по значкам: приложения отдельно, область уведомлений отдельно.
    Dock,
}

impl Mode {
    pub const ALL: [Self; 2] = [Self::Full, Self::Dock];

    pub fn label(self) -> &'static str {
        match self {
            Self::Full => "Во всю ширину",
            Self::Dock => "Док по значкам",
        }
    }
}

/// Размеры задаются в независимых от масштаба пикселях (DIP).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Shape {
    pub enabled: bool,
    pub mode: Mode,
    pub radius: u8,
    /// Отступ слева и справа в режиме «Во всю ширину».
    pub side_margin: u16,
    /// Зазор между панелью и краем монитора.
    pub edge_gap: u8,
    /// Обрезка острова сверху и снизу: значки остаются на месте, плашка становится тоньше.
    pub inset_top: u8,
    pub inset_bottom: u8,
    /// Сдвиг плашки вдоль края (минус — влево, плюс — вправо) в режиме «Во всю ширину».
    pub side_shift: i16,
    /// Поля вокруг значков в режиме «Док».
    pub dock_padding: u8,
    /// Отдельный остров для трея и часов в режиме «Док».
    pub tray_island: bool,
    /// Автоматически возвращать полную ширину при разворачивании окна на весь экран.
    #[serde(default)]
    pub dynamic_maximized: bool,
    /// Тонкая рамка (контур) вокруг островов панели задач.
    #[serde(default)]
    pub border_enabled: bool,
    /// Цвет рамки (0xRRGGBB).
    #[serde(default = "default_border_color")]
    pub border_color: u32,
    /// Прозрачность рамки (10..=100 %).
    #[serde(default = "default_border_opacity")]
    pub border_opacity: u8,
    /// Толщина рамки (1..=3 DIP).
    #[serde(default = "default_border_width")]
    pub border_width: u8,
    /// Скрывать верхнюю системную линию 1 px на панели задач.
    #[serde(default)]
    pub strip_top_line: bool,
}

fn default_border_color() -> u32 {
    0xFFFFFF
}

fn default_border_opacity() -> u8 {
    30
}

fn default_border_width() -> u8 {
    1
}

impl Default for Shape {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: Mode::Full,
            radius: 16,
            side_margin: 8,
            edge_gap: 8,
            inset_top: 0,
            inset_bottom: 0,
            side_shift: 0,
            dock_padding: 10,
            tray_island: true,
            dynamic_maximized: false,
            border_enabled: false,
            border_color: default_border_color(),
            border_opacity: default_border_opacity(),
            border_width: default_border_width(),
            strip_top_line: false,
        }
    }
}

impl Shape {
    pub const MAX_RADIUS: u8 = 32;
    pub const MAX_MARGIN: u16 = 600;
    pub const MAX_GAP: u8 = 32;
    pub const MAX_PADDING: u8 = 48;
    pub const MAX_INSET: u8 = 24;
    pub const MAX_SHIFT: i16 = 900;

    pub fn sanitize(&mut self) {
        self.inset_top = self.inset_top.min(Self::MAX_INSET);
        self.inset_bottom = self.inset_bottom.min(Self::MAX_INSET);
        self.side_shift = self.side_shift.clamp(-Self::MAX_SHIFT, Self::MAX_SHIFT);
        self.radius = self.radius.min(Self::MAX_RADIUS);
        self.side_margin = self.side_margin.min(Self::MAX_MARGIN);
        self.edge_gap = self.edge_gap.min(Self::MAX_GAP);
        self.dock_padding = self.dock_padding.min(Self::MAX_PADDING);
        self.border_color &= 0x00FF_FFFF;
        self.border_opacity = self.border_opacity.clamp(10, 100);
        self.border_width = self.border_width.clamp(1, 3);
    }

    /// Возвращает эффективную форму с учётом развёрнутых окон.
    pub fn effective_for_maximized(&self, any_maximized: bool) -> Self {
        if self.enabled && self.dynamic_maximized && any_maximized {
            let mut full = self.clone();
            full.mode = Mode::Full;
            full.side_margin = 0;
            full.edge_gap = 0;
            full.inset_top = 0;
            full.inset_bottom = 0;
            full.side_shift = 0;
            full.radius = 0;
            full.border_enabled = false;
            full
        } else {
            self.clone()
        }
    }

    /// Включена, но ничего не меняет: окно остаётся как есть.
    pub fn is_noop(&self) -> bool {
        !self.enabled
            || (self.mode == Mode::Full
                && self.radius == 0
                && self.side_margin == 0
                && self.edge_gap == 0
                && self.inset_top == 0
                && self.inset_bottom == 0
                && self.side_shift == 0)
    }
}

/// Прямоугольник в пикселях. Свой тип, потому что у `RECT` нет сравнения.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Rect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl Rect {
    pub fn width(self) -> i32 {
        self.right - self.left
    }

    pub fn height(self) -> i32 {
        self.bottom - self.top
    }
}

impl From<RECT> for Rect {
    fn from(rect: RECT) -> Self {
        Self {
            left: rect.left,
            top: rect.top,
            right: rect.right,
            bottom: rect.bottom,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Edge {
    Bottom,
    Top,
}

/// Исходная полоса панели по монитору и рабочей области. Рабочая область не зависит
/// от размера окна панели, поэтому расчёт верен и после наших изменений. `None` для
/// автоскрытия, вертикальной панели и нескольких закреплённых панелей.
pub(crate) fn strip(monitor: Rect, work: Rect) -> Option<(Edge, Rect)> {
    let thickness_ok = |value: i32| (20..=200).contains(&value);
    if work.top == monitor.top && work.bottom < monitor.bottom && work.left == monitor.left {
        let strip = Rect {
            top: work.bottom,
            ..monitor
        };
        return (work.right == monitor.right && thickness_ok(strip.height()))
            .then_some((Edge::Bottom, strip));
    }
    if work.bottom == monitor.bottom && work.top > monitor.top && work.left == monitor.left {
        let strip = Rect {
            bottom: work.top,
            ..monitor
        };
        return (work.right == monitor.right && thickness_ok(strip.height()))
            .then_some((Edge::Top, strip));
    }
    None
}

/// Что нужно выставить окну панели.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Plan {
    /// Новый прямоугольник окна в экранных координатах.
    pub window: Rect,
    /// Видимые острова в координатах окна.
    pub islands: Vec<Rect>,
    pub radius: i32,
}

/// Объединяет кнопки в горизонтальные отрезки `(от, до)` в координатах окна.
fn spans(
    items: &[Item],
    origin: i32,
    width: i32,
    padding: i32,
    merge_gap: i32,
    tray_island: bool,
) -> Vec<(i32, i32)> {
    let mut apps: Vec<(i32, i32)> = items
        .iter()
        .filter(|item| !item.tray)
        .map(|item| (item.left - origin, item.right - origin))
        .collect();
    apps.sort_unstable();
    let mut groups: Vec<(i32, i32)> = Vec::new();
    for (left, right) in apps {
        match groups.last_mut() {
            Some(last) if left - last.1 <= merge_gap => last.1 = last.1.max(right),
            _ => groups.push((left, right)),
        }
    }
    if tray_island {
        let tray = items.iter().filter(|item| item.tray);
        let left = tray.clone().map(|item| item.left - origin).min();
        let right = tray.map(|item| item.right - origin).max();
        if let Some((left, right)) = left.zip(right) {
            groups.push((left, right));
        }
    }
    groups.sort_unstable();
    let mut padded: Vec<(i32, i32)> = Vec::new();
    for (left, right) in groups {
        let (left, right) = ((left - padding).max(0), (right + padding).min(width));
        match padded.last_mut() {
            Some(last) if left <= last.1 => last.1 = last.1.max(right),
            _ => padded.push((left, right)),
        }
    }
    padded
}

/// Рассчитывает окно и острова. `scale` — масштаб монитора (1.0 при 100%).
pub(crate) fn plan(
    strip: Rect,
    edge: Edge,
    shape: &Shape,
    scale: f64,
    items: Option<&[Item]>,
) -> Plan {
    let px = |dip: i64| (dip as f64 * scale).round() as i32;
    let thickness = strip.height();
    let width = strip.width();
    let gap = px(i64::from(shape.edge_gap));
    let window = match edge {
        Edge::Bottom => Rect {
            top: strip.top - 2 * gap,
            ..strip
        },
        Edge::Top => Rect {
            bottom: strip.bottom + 2 * gap,
            ..strip
        },
    };
    let docked = match (shape.mode, items) {
        (Mode::Dock, Some(items)) => {
            let found = spans(
                items,
                strip.left,
                width,
                px(i64::from(shape.dock_padding)),
                px(24),
                shape.tray_island,
            );
            (!found.is_empty()).then_some(found)
        }
        _ => None,
    };
    let columns = docked.unwrap_or_else(|| {
        let margin = px(i64::from(shape.side_margin)).min((width / 2 - 1).max(0));
        // Сдвиг двигает плашку целиком, не сжимая её и не выпуская за край окна.
        let shift = px(i64::from(shape.side_shift));
        let span = width - 2 * margin;
        let left = (margin + shift).clamp(0, (width - span).max(0));
        vec![(left, left + span)]
    });
    // Обрезка не оставляет плашку тоньше нескольких пикселей.
    let top = px(i64::from(shape.inset_top)).min((thickness - 4).max(0));
    let bottom = px(i64::from(shape.inset_bottom)).min((thickness - top - 4).max(0));
    let islands = columns
        .into_iter()
        .map(|(left, right)| Rect {
            left,
            top: gap + top,
            right,
            bottom: gap + thickness - bottom,
        })
        .collect();
    Plan {
        window,
        islands,
        radius: px(i64::from(shape.radius)).min((thickness - top - bottom) / 2),
    }
}

/// Что реально выставлено окну: чтобы не пересоздавать регион каждый проход.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Applied {
    pub plan: Plan,
    /// Прямоугольник панели до наших изменений.
    pub original: Rect,
}

fn window_rect(hwnd: HWND) -> Option<Rect> {
    let mut rect = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    (unsafe { GetWindowRect(hwnd, &mut rect) } != 0).then(|| Rect::from(rect))
}

fn move_window(hwnd: HWND, rect: Rect) {
    if unsafe { IsHungAppWindow(hwnd) } != 0 {
        return;
    }
    unsafe {
        SetWindowPos(
            hwnd,
            std::ptr::null_mut(),
            rect.left,
            rect.top,
            rect.width(),
            rect.height(),
            SWP_NOACTIVATE | SWP_NOZORDER | SWP_ASYNCWINDOWPOS,
        );
    }
}

fn build_region(plan: &Plan) -> windows_sys::Win32::Graphics::Gdi::HRGN {
    unsafe {
        let mut result = CreateRectRgn(0, 0, 0, 0);
        for island in &plan.islands {
            let part = if plan.radius > 0 {
                // Правая и нижняя границы в GDI не входят в область.
                CreateRoundRectRgn(
                    island.left,
                    island.top,
                    island.right + 1,
                    island.bottom + 1,
                    plan.radius * 2,
                    plan.radius * 2,
                )
            } else {
                CreateRectRgn(island.left, island.top, island.right, island.bottom)
            };
            CombineRgn(result, result, part, RGN_OR);
            DeleteObject(part);
        }
        if result.is_null() {
            result = CreateRectRgn(0, 0, 0, 0);
        }
        result
    }
}

/// Выставляет размер окна и область. `None`, если Windows отказала.
pub(crate) fn apply(
    hwnd: HWND,
    plan: &Plan,
    original: Rect,
    previous: Option<&Applied>,
) -> Option<Applied> {
    if unsafe { IsHungAppWindow(hwnd) } != 0 {
        return None;
    }
    if window_rect(hwnd)? != plan.window {
        move_window(hwnd, plan.window);
    }
    // Область пересоздаётся, только если изменился расчёт: иначе панель мерцала бы.
    let unchanged = previous.is_some_and(|applied| applied.plan == *plan);
    if !unchanged {
        let region = build_region(plan);
        if unsafe { SetWindowRgn(hwnd, region, 0) } == 0 {
            unsafe { DeleteObject(region) };
            return None;
        }
        unsafe {
            RedrawWindow(
                hwnd,
                std::ptr::null(),
                std::ptr::null_mut(),
                RDW_INVALIDATE | RDW_FRAME,
            )
        };
        // После успеха область принадлежит системе: удалять её нельзя.
    }
    Some(Applied {
        plan: plan.clone(),
        original,
    })
}

/// Возвращает панель к исходной форме и размеру.
pub(crate) fn reset(hwnd: HWND, original: Rect) {
    if unsafe { IsHungAppWindow(hwnd) } != 0 {
        return;
    }
    unsafe {
        SetWindowRgn(hwnd, std::ptr::null_mut(), 0);
        RedrawWindow(
            hwnd,
            std::ptr::null(),
            std::ptr::null_mut(),
            RDW_INVALIDATE | RDW_FRAME,
        );
    }
    if window_rect(hwnd).is_some_and(|current| current != original) {
        move_window(hwnd, original);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Graphics::Gdi::{GetWindowRgn, GetWindowRgnBox, NULLREGION};

    fn rect(left: i32, top: i32, right: i32, bottom: i32) -> Rect {
        Rect {
            left,
            top,
            right,
            bottom,
        }
    }

    fn shape() -> Shape {
        Shape {
            enabled: true,
            mode: Mode::Full,
            radius: 12,
            side_margin: 20,
            edge_gap: 8,
            inset_top: 0,
            inset_bottom: 0,
            side_shift: 0,
            dock_padding: 10,
            tray_island: true,
            ..Shape::default()
        }
    }

    const MONITOR: Rect = Rect {
        left: 0,
        top: 0,
        right: 1920,
        bottom: 1080,
    };

    #[test]
    fn the_original_strip_comes_from_the_work_area() {
        assert_eq!(
            strip(MONITOR, rect(0, 0, 1920, 1032)),
            Some((Edge::Bottom, rect(0, 1032, 1920, 1080)))
        );
        assert_eq!(
            strip(MONITOR, rect(0, 48, 1920, 1080)),
            Some((Edge::Top, rect(0, 0, 1920, 48)))
        );
        // Секонд-монитор с отрицательными координатами, как у вас.
        let second = rect(-1920, 4, 0, 1084);
        assert_eq!(
            strip(second, rect(-1920, 4, 0, 1036)),
            Some((Edge::Bottom, rect(-1920, 1036, 0, 1084)))
        );
        // Автоскрытие: рабочая область равна монитору.
        assert_eq!(strip(MONITOR, MONITOR), None);
        // Вертикальная панель.
        assert_eq!(strip(MONITOR, rect(60, 0, 1920, 1080)), None);
        // Слишком толстая полоса — это не одна панель задач.
        assert_eq!(strip(MONITOR, rect(0, 0, 1920, 700)), None);
    }

    #[test]
    fn a_full_width_pill_floats_above_the_bottom_edge_with_centered_content() {
        let strip = rect(0, 1032, 1920, 1080);
        let plan = plan(strip, Edge::Bottom, &shape(), 1.0, None);
        // Окно выросло вверх на 2 × зазор, нижний край остался на краю монитора.
        assert_eq!(plan.window, rect(0, 1016, 1920, 1080));
        assert_eq!(plan.islands, vec![rect(20, 8, 1900, 56)]);
        assert_eq!(plan.radius, 12);
        // Остров по центру окна, значит значки (они по центру окна) остаются по центру острова.
        let island = plan.islands[0];
        assert_eq!(island.top + island.bottom, plan.window.height());
        // Зазор до края монитора равен заданному.
        assert_eq!(plan.window.height() - island.bottom, 8);
    }

    #[test]
    fn insets_thin_the_island_and_a_shift_slides_it_along_the_edge() {
        let strip = rect(0, 1032, 1920, 1080);
        let mut cropped = shape();
        cropped.inset_top = 6;
        cropped.inset_bottom = 4;
        let plan = plan(strip, Edge::Bottom, &cropped, 1.0, None);
        // Окно прежнее, а плашка тоньше на 6 сверху и 4 снизу.
        assert_eq!(plan.window, rect(0, 1016, 1920, 1080));
        assert_eq!(plan.islands, vec![rect(20, 14, 1900, 52)]);
        assert_eq!(plan.radius, 12);

        // Сдвиг переносит плашку, не меняя её ширины.
        let mut shifted = shape();
        shifted.side_margin = 300;
        shifted.side_shift = -200;
        let moved = super::plan(strip, Edge::Bottom, &shifted, 1.0, None);
        assert_eq!(moved.islands[0].left, 100);
        assert_eq!(moved.islands[0].right, 1420);
        // Сдвиг не выводит плашку за край окна.
        shifted.side_shift = -900;
        let clamped = super::plan(strip, Edge::Bottom, &shifted, 1.0, None);
        assert_eq!(clamped.islands[0].left, 0);
        assert_eq!(clamped.islands[0].right, 1320);
        shifted.side_shift = 900;
        let right = super::plan(strip, Edge::Bottom, &shifted, 1.0, None);
        assert_eq!(right.islands[0].right, 1920);

        // Только обрезка или сдвиг тоже считаются изменением формы.
        let mut only_inset = Shape {
            enabled: true,
            mode: Mode::Full,
            radius: 0,
            side_margin: 0,
            edge_gap: 0,
            inset_top: 3,
            ..Shape::default()
        };
        assert!(!only_inset.is_noop());
        only_inset.inset_top = 0;
        assert!(only_inset.is_noop());
        only_inset.side_shift = 5;
        assert!(!only_inset.is_noop());
    }

    #[test]
    fn a_top_taskbar_grows_downwards_and_keeps_the_gap_above() {
        let strip = rect(0, 0, 1920, 48);
        let plan = plan(strip, Edge::Top, &shape(), 1.0, None);
        assert_eq!(plan.window, rect(0, 0, 1920, 64));
        assert_eq!(plan.islands[0].top, 8, "зазор сверху до края монитора");
    }

    #[test]
    fn sizes_follow_the_monitor_scale_and_radius_never_exceeds_half_height() {
        let strip = rect(0, 1008, 1920, 1080); // 72 px при 150%
        let mut big = shape();
        big.radius = 32;
        big.edge_gap = 10;
        let plan = plan(strip, Edge::Bottom, &big, 1.5, None);
        assert_eq!(
            plan.window.top,
            1008 - 30,
            "зазор 10 DIP = 15 px, окно выше на 30"
        );
        assert_eq!(plan.radius, 36, "радиус не больше половины высоты");
        big.radius = 5;
        assert_eq!(super::plan(strip, Edge::Bottom, &big, 1.5, None).radius, 8);
    }

    #[test]
    fn dock_mode_wraps_the_apps_and_the_tray_in_separate_islands() {
        let strip = rect(0, 1032, 1920, 1080);
        // Значки по центру (606..1315), трей справа (1672..1920).
        let items = [
            Item {
                left: 606,
                right: 651,
                tray: false,
            },
            Item {
                left: 653,
                right: 873,
                tray: false,
            },
            Item {
                left: 875,
                right: 919,
                tray: false,
            },
            Item {
                left: 919,
                right: 1315,
                tray: false,
            },
            Item {
                left: 1672,
                right: 1704,
                tray: true,
            },
            Item {
                left: 1836,
                right: 1908,
                tray: true,
            },
        ];
        let mut dock = shape();
        dock.mode = Mode::Dock;
        dock.dock_padding = 10;
        let planned = plan(strip, Edge::Bottom, &dock, 1.0, Some(&items));
        assert_eq!(
            planned.islands,
            vec![rect(596, 8, 1325, 56), rect(1662, 8, 1918, 56)]
        );

        // Без острова трея остаётся только док.
        dock.tray_island = false;
        let only_dock = plan(strip, Edge::Bottom, &dock, 1.0, Some(&items));
        assert_eq!(only_dock.islands, vec![rect(596, 8, 1325, 56)]);

        // Отдалённая кнопка (виджеты слева) образует собственный остров.
        let mut with_widgets = items.to_vec();
        with_widgets.insert(
            0,
            Item {
                left: 10,
                right: 54,
                tray: false,
            },
        );
        dock.tray_island = true;
        let three = plan(strip, Edge::Bottom, &dock, 1.0, Some(&with_widgets));
        assert_eq!(three.islands.len(), 3);
        assert_eq!(three.islands[0].left, 0, "поле не выходит за край окна");

        // Нет данных UI Automation: аккуратно возвращаемся к плашке во всю ширину.
        let fallback = plan(strip, Edge::Bottom, &dock, 1.0, None);
        assert_eq!(fallback.islands, vec![rect(20, 8, 1900, 56)]);
    }

    #[test]
    fn neighbouring_buttons_with_padding_merge_into_one_island() {
        let items = [
            Item {
                left: 100,
                right: 140,
                tray: false,
            },
            Item {
                left: 200,
                right: 240,
                tray: false,
            },
        ];
        // Зазор 60 больше порога склейки 24, но поля по 40 px перекрываются.
        let merged = spans(&items, 0, 1000, 40, 24, false);
        assert_eq!(merged, vec![(60, 280)]);
        // С маленькими полями остаются два острова.
        assert_eq!(
            spans(&items, 0, 1000, 10, 24, false),
            vec![(90, 150), (190, 250)]
        );
    }

    #[test]
    fn shapes_are_clamped_and_noops_are_recognised() {
        let mut wild = Shape {
            radius: 200,
            side_margin: 9000,
            edge_gap: 200,
            dock_padding: 200,
            ..shape()
        };
        wild.sanitize();
        assert_eq!(
            (
                wild.radius,
                wild.side_margin,
                wild.edge_gap,
                wild.dock_padding
            ),
            (32, 600, 32, 48)
        );
        assert!(
            Shape::default().is_noop(),
            "выключенная форма ничего не меняет"
        );
        let flat = Shape {
            enabled: true,
            radius: 0,
            side_margin: 0,
            edge_gap: 0,
            ..shape()
        };
        assert!(flat.is_noop());
        assert!(
            !Shape {
                mode: Mode::Dock,
                ..flat
            }
            .is_noop()
        );
    }

    #[test]
    fn a_region_and_a_new_size_are_applied_and_fully_reverted_on_a_real_window() {
        use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
        use windows_sys::Win32::UI::WindowsAndMessaging::*;
        let name: Vec<u16> = format!("TaktShapeTest_{}", std::process::id())
            .encode_utf16()
            .chain([0])
            .collect();
        unsafe {
            let instance = GetModuleHandleW(std::ptr::null());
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
                WS_POPUP | WS_VISIBLE,
                -5000,
                -5000,
                400,
                48,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                instance,
                std::ptr::null(),
            );
            assert!(!hwnd.is_null());
            let original = rect(-5000, -5000, -4600, -4952);
            let planned = plan(
                original,
                Edge::Bottom,
                &Shape {
                    side_margin: 30,
                    ..shape()
                },
                1.0,
                None,
            );
            let applied = apply(hwnd, &planned, original, None).expect("область применена");
            assert_eq!(
                window_rect(hwnd),
                Some(planned.window),
                "размер окна изменён"
            );
            let mut bounds = RECT {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            };
            assert!(
                GetWindowRgnBox(hwnd, &mut bounds) > NULLREGION,
                "у окна есть область"
            );
            assert_eq!(
                (bounds.left, bounds.top, bounds.right, bounds.bottom),
                (30, 8, 370, 56)
            );

            // Повторное применение того же расчёта не пересоздаёт область.
            let again = apply(hwnd, &planned, original, Some(&applied)).unwrap();
            assert_eq!(again, applied);

            reset(hwnd, original);
            assert_eq!(
                window_rect(hwnd),
                Some(original),
                "исходный размер возвращён"
            );
            let probe = CreateRectRgn(0, 0, 1, 1);
            assert_eq!(GetWindowRgn(hwnd, probe), 0, "область снята");
            DeleteObject(probe);
            DestroyWindow(hwnd);
        }
    }
}
