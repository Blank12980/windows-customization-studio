//! Всплывающее меню выбора в стиле Fluent 2 (Direct2D + DirectWrite + DWM Acrylic).
//!
//! Отрисовывается в отдельном окне `WS_POPUP` с изолированным `Gfx`, чтобы не
//! затрагивать цель отрисовки главного окна. При ошибке инициализации Direct2D
//! автоматически используется запасной `TrackPopupMenu`.

use super::gfx::{Align, Color, Font, Gfx, Item, Rect};
use super::kit::icon;
use super::theme::{self, Corners, Tokens};
use crate::system::wide;
use std::cell::RefCell;
use std::ptr::{null, null_mut};
use std::sync::OnceLock;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Dwm::{DwmExtendFrameIntoClientArea, DwmSetWindowAttribute};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, EndPaint, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromPoint, PAINTSTRUCT,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::{MARGINS, WM_MOUSELEAVE};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    SetFocus, TME_LEAVE, TRACKMOUSEEVENT, TrackMouseEvent, VK_DOWN, VK_END, VK_ESCAPE, VK_HOME,
    VK_RETURN, VK_SPACE, VK_UP,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CS_DROPSHADOW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu,
    DestroyWindow, DispatchMessageW, GWLP_USERDATA, GetClientRect, GetMessageW, GetWindowLongPtrW,
    LoadCursorW, MF_CHECKED, MF_STRING, MF_UNCHECKED, MSG, PostQuitMessage, RegisterClassW,
    SW_SHOW, SetForegroundWindow, SetWindowLongPtrW, ShowWindow, TPM_NONOTIFY, TPM_RETURNCMD,
    TrackPopupMenu, TranslateMessage, WA_INACTIVE, WM_ACTIVATE, WM_ERASEBKGND, WM_KEYDOWN,
    WM_KILLFOCUS, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MBUTTONDOWN, WM_MOUSEWHEEL, WM_PAINT,
    WM_RBUTTONDOWN, WNDCLASSW, WS_CLIPCHILDREN, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_POPUP,
};
use windows_sys::core::w;

const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
const DWMWA_SYSTEMBACKDROP_TYPE: u32 = 38;
const DWMSBT_TRANSIENTWINDOW: u32 = 3;
const WHEEL_DELTA_F: f32 = 120.0;
const WM_MOUSEMOVE_ID: u32 = 0x0200;
const IDC_ARROW_ID: usize = 32512;

#[derive(Clone, Copy, Debug)]
struct PopupMetrics {
    pad: f32,
    row_h: f32,
    row_gap: f32,
    max_visible: usize,
    min_w: f32,
    max_w: f32,
    item_radius: f32,
}

impl PopupMetrics {
    fn for_style(style: &theme::Style, tokens: &Tokens, min_width_dip: f32) -> Self {
        Self {
            pad: 4.0,
            row_h: if tokens.compact { 28.0 } else { 32.0 },
            row_gap: 2.0,
            max_visible: 12,
            min_w: min_width_dip.max(168.0),
            max_w: 420.0,
            item_radius: if style.corners == Corners::Square {
                0.0
            } else {
                4.0
            },
        }
    }

    fn total_height(&self, visible_rows: usize) -> f32 {
        let rows = visible_rows.max(1) as f32;
        rows * self.row_h + (rows - 1.0) * self.row_gap + 2.0 * self.pad
    }

    fn item_rect(&self, width_dip: f32, visible_idx: usize, has_scroll: bool) -> Rect {
        let right_reserve = if has_scroll { 8.0 } else { 0.0 };
        let y = self.pad + visible_idx as f32 * (self.row_h + self.row_gap);
        Rect::new(
            self.pad,
            y,
            (width_dip - 2.0 * self.pad - right_reserve).max(40.0),
            self.row_h,
        )
    }

    fn hit_index(
        &self,
        width_dip: f32,
        height_dip: f32,
        x_dip: f32,
        y_dip: f32,
        scroll: usize,
        len: usize,
    ) -> Option<usize> {
        if x_dip < 0.0 || y_dip < 0.0 || x_dip >= width_dip || y_dip >= height_dip {
            return None;
        }
        if y_dip < self.pad {
            return None;
        }
        let step = self.row_h + self.row_gap;
        let rel = y_dip - self.pad;
        let vis = (rel / step) as usize;
        if vis >= self.max_visible {
            return None;
        }
        let in_row = rel - vis as f32 * step;
        if in_row > self.row_h {
            return None;
        }
        let idx = scroll + vis;
        (idx < len).then_some(idx)
    }
}

/// Позиционирует всплывающее меню в пределах рабочей области монитора.
/// Если меню не помещается снизу, оно раскрывается над кнопкой.
fn compute_popup_pos(
    anchor_px: (i32, i32),
    trigger_h_px: i32,
    popup_size_px: (i32, i32),
    work: RECT,
) -> (i32, i32) {
    let (pw, ph) = popup_size_px;
    let mut x = anchor_px.0;
    let mut y = anchor_px.1;
    if y + ph > work.bottom {
        let above_y = anchor_px.1 - trigger_h_px - 4 - ph;
        if above_y >= work.top || (anchor_px.1 - work.top) > (work.bottom - anchor_px.1) {
            y = above_y;
        }
    }
    if x + pw > work.right {
        x = work.right - pw;
    }
    if x < work.left {
        x = work.left;
    }
    if y + ph > work.bottom {
        y = work.bottom - ph;
    }
    if y < work.top {
        y = work.top;
    }
    (x, y)
}

/// Передвигает индекс выделенного пункта меню с клавиатуры.
fn step_index(current: Option<usize>, len: usize, delta: isize) -> Option<usize> {
    if len == 0 {
        return None;
    }
    let next = match current {
        None if delta >= 0 => 0,
        None => len - 1,
        Some(i) => (i as isize + delta).rem_euclid(len as isize) as usize,
    };
    Some(next)
}

struct PopupState {
    items: Vec<(String, bool)>,
    tokens: Tokens,
    metrics: PopupMetrics,
    dpi: u32,
    width_dip: f32,
    height_dip: f32,
    acrylic_ok: bool,
    gfx: Gfx,
    hover: Option<usize>,
    pressed: Option<usize>,
    scroll: usize,
    tracking_leave: bool,
    done: bool,
    result: Option<usize>,
}

impl PopupState {
    fn max_scroll(&self) -> usize {
        self.items.len().saturating_sub(self.metrics.max_visible)
    }

    fn ensure_visible(&mut self, idx: usize) {
        if idx < self.scroll {
            self.scroll = idx;
        } else if idx >= self.scroll + self.metrics.max_visible {
            self.scroll = idx + 1 - self.metrics.max_visible;
        }
    }

    fn render(&mut self, hwnd: HWND) {
        let mut rc = RECT::default();
        if unsafe { GetClientRect(hwnd, &mut rc) } == 0 {
            return;
        }
        let size = (rc.right.max(1) as u32, rc.bottom.max(1) as u32);
        let t = &self.tokens;
        let m = &self.metrics;
        let visible_count = self.items.len().min(m.max_visible);
        let has_scroll = self.items.len() > m.max_visible;
        let any_checked = self.items.iter().any(|(_, c)| *c);

        let (clear, underlay, border) = if t.high_contrast {
            (t.flyout, None, t.strong)
        } else if self.acrylic_ok {
            let tint = if t.dark {
                Color::hexa(0x2C2C2C, 0.78)
            } else {
                Color::hexa(0xFCFCFC, 0.86)
            };
            let stroke = if t.dark {
                Color::WHITE.fade(0.09)
            } else {
                Color::BLACK.fade(0.08)
            };
            (Color::CLEAR, Some(tint), stroke)
        } else {
            let stroke = if t.dark {
                Color::WHITE.fade(0.09)
            } else {
                Color::BLACK.fade(0.08)
            };
            (t.flyout, None, stroke)
        };

        let mut scene: Vec<Item> = Vec::with_capacity(visible_count * 5 + 4);
        let outer_r = if m.item_radius == 0.0 { 0.0 } else { 8.0 };
        scene.push(Item::Stroke {
            r: Rect::new(0.5, 0.5, self.width_dip - 1.0, self.height_dip - 1.0),
            radius: outer_r,
            color: border,
            width: 1.0,
        });

        for vis in 0..visible_count {
            let idx = self.scroll + vis;
            let Some((label, checked)) = self.items.get(idx) else {
                break;
            };
            let r = m.item_rect(self.width_dip, vis, has_scroll);
            let is_hover = self.hover == Some(idx);
            let is_press = self.pressed == Some(idx);
            let fill = if is_press {
                Some(t.subtle_press)
            } else if is_hover && *checked {
                Some(t.ctrl_hover)
            } else if is_hover || *checked {
                Some(t.subtle_hover)
            } else {
                None
            };
            if let Some(color) = fill {
                scene.push(Item::Fill {
                    r,
                    radius: m.item_radius,
                    color,
                });
            }
            if *checked {
                scene.push(Item::Fill {
                    r: Rect::new(r.x + 1.0, r.cy() - 8.0, 3.0, 16.0),
                    radius: 1.5,
                    color: if t.high_contrast { t.text } else { t.accent },
                });
                scene.push(Item::Text {
                    r: Rect::new(r.x + 8.0, r.y, 18.0, r.h),
                    text: icon::CHECK.to_string(),
                    font: Font::icon(12),
                    color: if t.high_contrast { t.text } else { t.accent },
                    align: Align::Center,
                    wrap: false,
                });
            }
            let (text_x, text_w) = if any_checked {
                (r.x + 30.0, (r.w - 42.0).max(20.0))
            } else {
                (r.x + 12.0, (r.w - 24.0).max(20.0))
            };
            scene.push(Item::Text {
                r: Rect::new(text_x, r.y, text_w, r.h),
                text: label.clone(),
                font: if *checked { Font::STRONG } else { Font::BODY },
                color: t.text,
                align: Align::Left,
                wrap: false,
            });
        }

        if has_scroll {
            let track_y = m.pad + 2.0;
            let track_h = (self.height_dip - 2.0 * track_y).max(16.0);
            let ratio = visible_count as f32 / self.items.len() as f32;
            let thumb_h = (track_h * ratio).max(20.0);
            let max_s = self.max_scroll().max(1) as f32;
            let thumb_y = track_y + (track_h - thumb_h) * (self.scroll as f32 / max_s);
            scene.push(Item::Fill {
                r: Rect::new(self.width_dip - 5.0, thumb_y, 3.0, thumb_h),
                radius: 1.5,
                color: t.strong.fade(0.65),
            });
        }

        let _ = self.gfx.render(
            hwnd as isize,
            self.dpi,
            size,
            clear,
            underlay,
            None,
            None,
            &scene,
        );
    }

    fn invalidate(hwnd: HWND) {
        unsafe {
            windows_sys::Win32::Graphics::Gdi::InvalidateRect(hwnd, null(), 0);
        }
    }
}

fn ensure_popup_class() -> bool {
    static READY: OnceLock<bool> = OnceLock::new();
    *READY.get_or_init(|| unsafe {
        let instance = GetModuleHandleW(null());
        let wc = WNDCLASSW {
            style: CS_DROPSHADOW,
            lpfnWndProc: Some(popup_wnd_proc),
            hInstance: instance,
            hCursor: LoadCursorW(null_mut(), IDC_ARROW_ID as *const u16),
            lpszClassName: w!("TaktFluentPopupMenu"),
            ..std::mem::zeroed()
        };
        RegisterClassW(&wc) != 0
    })
}

fn signed_lo_hi(lp: LPARAM) -> (i32, i32) {
    let raw = lp as usize;
    let x = (raw & 0xFFFF) as i16 as i32;
    let y = ((raw >> 16) & 0xFFFF) as i16 as i32;
    (x, y)
}

unsafe extern "system" fn popup_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<PopupState> };
    let Some(cell) = (unsafe { ptr.as_ref() }) else {
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    };
    let Ok(mut state) = cell.try_borrow_mut() else {
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    };
    match msg {
        WM_ERASEBKGND => 1,
        WM_PAINT => {
            let mut ps = unsafe { std::mem::zeroed::<PAINTSTRUCT>() };
            unsafe { BeginPaint(hwnd, &mut ps) };
            state.render(hwnd);
            unsafe { EndPaint(hwnd, &ps) };
            0
        }
        WM_MOUSEMOVE_ID => {
            if !state.tracking_leave {
                let mut tme = TRACKMOUSEEVENT {
                    cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as u32,
                    dwFlags: TME_LEAVE,
                    hwndTrack: hwnd,
                    dwHoverTime: 0,
                };
                unsafe { TrackMouseEvent(&mut tme) };
                state.tracking_leave = true;
            }
            let (x_px, y_px) = signed_lo_hi(lparam);
            let scale = 96.0 / state.dpi.max(96) as f32;
            let hit = state.metrics.hit_index(
                state.width_dip,
                state.height_dip,
                x_px as f32 * scale,
                y_px as f32 * scale,
                state.scroll,
                state.items.len(),
            );
            if hit != state.hover {
                state.hover = hit;
                PopupState::invalidate(hwnd);
            }
            0
        }
        WM_MOUSELEAVE => {
            state.tracking_leave = false;
            if state.hover.is_some() {
                state.hover = None;
                PopupState::invalidate(hwnd);
            }
            0
        }
        WM_LBUTTONDOWN => {
            let (x_px, y_px) = signed_lo_hi(lparam);
            let scale = 96.0 / state.dpi.max(96) as f32;
            let hit = state.metrics.hit_index(
                state.width_dip,
                state.height_dip,
                x_px as f32 * scale,
                y_px as f32 * scale,
                state.scroll,
                state.items.len(),
            );
            if hit.is_none() {
                state.done = true;
            } else {
                state.pressed = hit;
                state.hover = hit;
                PopupState::invalidate(hwnd);
            }
            0
        }
        WM_LBUTTONUP => {
            let (x_px, y_px) = signed_lo_hi(lparam);
            let scale = 96.0 / state.dpi.max(96) as f32;
            let hit = state.metrics.hit_index(
                state.width_dip,
                state.height_dip,
                x_px as f32 * scale,
                y_px as f32 * scale,
                state.scroll,
                state.items.len(),
            );
            if hit.is_some() && hit == state.pressed {
                state.result = hit;
                state.done = true;
            } else if state.pressed.is_some() {
                state.pressed = None;
                PopupState::invalidate(hwnd);
            }
            0
        }
        WM_RBUTTONDOWN | WM_MBUTTONDOWN | WM_KILLFOCUS => {
            state.done = true;
            0
        }
        WM_ACTIVATE => {
            let active = (wparam & 0xFFFF) as u32;
            if active == WA_INACTIVE {
                state.done = true;
            }
            0
        }
        WM_MOUSEWHEEL => {
            let max_s = state.max_scroll();
            if max_s > 0 {
                let delta = ((wparam >> 16) as u16 as i16) as f32 / WHEEL_DELTA_F;
                let step = if delta > 0.0 {
                    -(delta.ceil() as isize)
                } else {
                    (-delta).ceil() as isize
                };
                let next = (state.scroll as isize + step).clamp(0, max_s as isize) as usize;
                if next != state.scroll {
                    state.scroll = next;
                    PopupState::invalidate(hwnd);
                }
            }
            0
        }
        WM_KEYDOWN => {
            let key = wparam as u16;
            match key {
                VK_ESCAPE => {
                    state.done = true;
                    return 0;
                }
                VK_RETURN | VK_SPACE => {
                    if let Some(idx) = state.hover {
                        state.result = Some(idx);
                    }
                    state.done = true;
                    return 0;
                }
                VK_DOWN => {
                    if let Some(next) = step_index(state.hover, state.items.len(), 1) {
                        state.hover = Some(next);
                        state.ensure_visible(next);
                        PopupState::invalidate(hwnd);
                    }
                    return 0;
                }
                VK_UP => {
                    if let Some(next) = step_index(state.hover, state.items.len(), -1) {
                        state.hover = Some(next);
                        state.ensure_visible(next);
                        PopupState::invalidate(hwnd);
                    }
                    return 0;
                }
                VK_HOME => {
                    if !state.items.is_empty() {
                        state.hover = Some(0);
                        state.ensure_visible(0);
                        PopupState::invalidate(hwnd);
                    }
                    return 0;
                }
                VK_END => {
                    if !state.items.is_empty() {
                        let last = state.items.len() - 1;
                        state.hover = Some(last);
                        state.ensure_visible(last);
                        PopupState::invalidate(hwnd);
                    }
                    return 0;
                }
                _ => {}
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

fn monitor_work_area(at: (i32, i32)) -> RECT {
    let pt = POINT { x: at.0, y: at.1 };
    let mon = unsafe { MonitorFromPoint(pt, MONITOR_DEFAULTTONEAREST) };
    let mut info = MONITORINFO {
        cbSize: std::mem::size_of::<MONITORINFO>() as u32,
        ..unsafe { std::mem::zeroed() }
    };
    if !mon.is_null()
        && unsafe { windows_sys::Win32::Graphics::Gdi::GetMonitorInfoW(mon, &mut info) } != 0
    {
        return info.rcWork;
    }
    RECT {
        left: 0,
        top: 0,
        right: 1920,
        bottom: 1080,
    }
}

fn apply_popup_dwm(hwnd: HWND, style: &theme::Style, tokens: &Tokens) -> bool {
    let dark = u32::from(tokens.dark);
    let corner: u32 = match style.corners {
        Corners::Square => 1,
        Corners::Small => 3,
        Corners::Round | Corners::System => 2,
    };
    unsafe {
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&dark as *const u32).cast(),
            4,
        );
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            (&corner as *const u32).cast(),
            4,
        );
    }
    if tokens.solid || tokens.high_contrast {
        return false;
    }
    let backdrop = DWMSBT_TRANSIENTWINDOW;
    let margins = MARGINS {
        cxLeftWidth: -1,
        cxRightWidth: -1,
        cyTopHeight: -1,
        cyBottomHeight: -1,
    };
    unsafe {
        let ok = DwmSetWindowAttribute(
            hwnd,
            DWMWA_SYSTEMBACKDROP_TYPE,
            (&backdrop as *const u32).cast(),
            4,
        ) == 0;
        let ext = DwmExtendFrameIntoClientArea(hwnd, &margins) == 0;
        ok && ext
    }
}

fn fallback_track_popup(owner: HWND, x: i32, y: i32, items: &[(String, bool)]) -> Option<usize> {
    unsafe {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return None;
        }
        for (index, (label, checked)) in items.iter().enumerate() {
            let title = wide(label.replace('&', "&&"));
            let flags = MF_STRING | if *checked { MF_CHECKED } else { MF_UNCHECKED };
            if AppendMenuW(menu, flags, index + 1, title.as_ptr()) == 0 {
                DestroyMenu(menu);
                return None;
            }
        }
        let index = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_NONOTIFY, x, y, 0, owner, null());
        DestroyMenu(menu);
        (1..=items.len() as i32)
            .contains(&index)
            .then(|| index as usize - 1)
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn show<'a>(
    owner: HWND,
    at: (i32, i32),
    min_width_dip: f32,
    trigger_h_dip: f32,
    dpi: u32,
    style: &theme::Style,
    tokens: &Tokens,
    items: impl Iterator<Item = (&'a str, bool)>,
) -> Option<usize> {
    let items: Vec<(String, bool)> = items.map(|(s, c)| (s.to_owned(), c)).collect();
    if items.is_empty() {
        return None;
    }
    let Ok(gfx) = Gfx::new() else {
        return fallback_track_popup(owner, at.0, at.1, &items);
    };
    if !ensure_popup_class() {
        return fallback_track_popup(owner, at.0, at.1, &items);
    }

    let metrics = PopupMetrics::for_style(style, tokens, min_width_dip);
    let max_label_w = items
        .iter()
        .map(|(label, checked)| {
            let font = if *checked { Font::STRONG } else { Font::BODY };
            gfx.measure(label, font, false, 10_000.0).w
        })
        .fold(0.0f32, f32::max);
    let has_scroll = items.len() > metrics.max_visible;
    let any_checked = items.iter().any(|(_, c)| *c);
    let extra_w = (if any_checked { 56.0 } else { 28.0 }) + if has_scroll { 8.0 } else { 0.0 };
    let width_dip = (max_label_w + extra_w).clamp(metrics.min_w, metrics.max_w);
    let visible_rows = items.len().min(metrics.max_visible);
    let height_dip = metrics.total_height(visible_rows);

    let dpi = dpi.max(96);
    let scale = dpi as f32 / 96.0;
    let width_px = (width_dip * scale).ceil() as i32;
    let height_px = (height_dip * scale).ceil() as i32;
    let trigger_h_px = (trigger_h_dip * scale).ceil() as i32;
    let work = monitor_work_area(at);
    let (x, y) = compute_popup_pos(at, trigger_h_px, (width_px, height_px), work);

    let hwnd = unsafe {
        CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
            w!("TaktFluentPopupMenu"),
            w!(""),
            WS_POPUP | WS_CLIPCHILDREN,
            x,
            y,
            width_px,
            height_px,
            owner,
            null_mut(),
            GetModuleHandleW(null()),
            null(),
        )
    };
    if hwnd.is_null() {
        return fallback_track_popup(owner, at.0, at.1, &items);
    }

    let acrylic_ok = apply_popup_dwm(hwnd, style, tokens);
    let initial_checked = items.iter().position(|(_, c)| *c);
    let state = Box::new(RefCell::new(PopupState {
        items,
        tokens: *tokens,
        metrics,
        dpi,
        width_dip,
        height_dip,
        acrylic_ok,
        gfx,
        hover: initial_checked,
        pressed: None,
        scroll: 0,
        tracking_leave: false,
        done: false,
        result: None,
    }));
    if let Some(idx) = initial_checked {
        state.borrow_mut().ensure_visible(idx);
    }
    let state_ptr: *const RefCell<PopupState> = &*state;

    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize);
        ShowWindow(hwnd, SW_SHOW);
        SetForegroundWindow(hwnd);
        SetFocus(hwnd);
    }
    state.borrow_mut().render(hwnd);

    let mut msg = unsafe { std::mem::zeroed::<MSG>() };
    while !state.borrow().done {
        let got = unsafe { GetMessageW(&mut msg, null_mut(), 0, 0) };
        if got <= 0 {
            if got == 0 {
                unsafe { PostQuitMessage(msg.wParam as i32) };
            }
            break;
        }
        unsafe {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        DestroyWindow(hwnd);
        if !owner.is_null() {
            SetForegroundWindow(owner);
        }
    }
    state.into_inner().result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_popup_pos_flips_above_and_clamps_to_work_area() {
        let work = RECT {
            left: 0,
            top: 0,
            right: 1280,
            bottom: 720,
        };
        assert_eq!(
            compute_popup_pos((100, 200), 32, (220, 180), work),
            (100, 200)
        );
        // Near bottom edge: flip cleanly above trigger (680 - 32 - 4 - 180 = 464).
        assert_eq!(
            compute_popup_pos((100, 680), 32, (220, 180), work),
            (100, 464)
        );
        // Near right edge: clamp to work.right - pw.
        assert_eq!(
            compute_popup_pos((1200, 200), 32, (220, 180), work),
            (1060, 200)
        );
        // Left of monitor edge: clamp to work.left.
        assert_eq!(
            compute_popup_pos((-20, 200), 32, (220, 180), work),
            (0, 200)
        );
    }

    #[test]
    fn step_index_handles_empty_start_and_wrapping() {
        assert_eq!(step_index(None, 0, 1), None);
        assert_eq!(step_index(None, 3, 1), Some(0));
        assert_eq!(step_index(None, 3, -1), Some(2));
        assert_eq!(step_index(Some(0), 3, -1), Some(2));
        assert_eq!(step_index(Some(2), 3, 1), Some(0));
        assert_eq!(step_index(Some(1), 3, 1), Some(2));
    }
}
