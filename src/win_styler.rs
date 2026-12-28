//! Глобальная кастомизация окон сторонних приложений через DWM API (`window-styler.v1.json`)
//! + переключение «Поверх всех окон» (`Ctrl+Alt+T`) и управление громкостью колёсиком мыши
//!   над панелью задач.
//!
//! Все изменённые атрибуты DWM и флаг `WS_EX_TOPMOST` запоминаются по `HWND` и
//! полностью откатываются при отключении или закрытии Такта.

use crate::profiles;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::fs;
use std::io;
use std::mem::size_of;
use std::path::PathBuf;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, Ordering};
use std::thread::JoinHandle;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::Graphics::Dwm::{
    DWMWA_CLOAKED, DwmGetWindowAttribute, DwmSetWindowAttribute,
};
use windows_sys::Win32::System::Threading::GetCurrentThreadId;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP, SendInput, VK_VOLUME_DOWN,
    VK_VOLUME_MUTE, VK_VOLUME_UP,
};
use windows_sys::Win32::UI::WindowsAndMessaging::*;
use windows_sys::core::BOOL;

const DWMWA_USE_IMMERSIVE_DARK_MODE: i32 = 20;
const DWMWA_WINDOW_CORNER_PREFERENCE: i32 = 33;
const DWMWA_BORDER_COLOR: i32 = 34;
const DWMWA_CAPTION_COLOR: i32 = 35;
const DWMWA_SYSTEMBACKDROP_TYPE: i32 = 38;

const DWMWA_COLOR_DEFAULT: u32 = 0xFFFF_FFFF;
const DWMWA_COLOR_NONE: u32 = 0xFFFF_FFFE;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WinBackdrop {
    #[default]
    System,
    Mica,
    MicaAlt,
    Acrylic,
}

impl WinBackdrop {
    pub const ALL: [Self; 4] = [Self::System, Self::Mica, Self::MicaAlt, Self::Acrylic];

    pub fn label(self) -> &'static str {
        match self {
            Self::System => "Как в программе",
            Self::Mica => "Mica",
            Self::MicaAlt => "Mica Alt",
            Self::Acrylic => "Акрил",
        }
    }

    fn dwm_value(self) -> u32 {
        match self {
            Self::System => 0,
            Self::Mica => 2,
            Self::Acrylic => 3,
            Self::MicaAlt => 4,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DarkTitlebar {
    #[default]
    System,
    ForceDark,
    ForceLight,
}

impl DarkTitlebar {
    pub const ALL: [Self; 3] = [Self::System, Self::ForceDark, Self::ForceLight];

    pub fn label(self) -> &'static str {
        match self {
            Self::System => "Как в программе",
            Self::ForceDark => "Всегда тёмный",
            Self::ForceLight => "Всегда светлый",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WinCorners {
    #[default]
    System,
    Round,
    RoundSmall,
    Sharp,
}

impl WinCorners {
    pub const ALL: [Self; 4] = [Self::System, Self::Round, Self::RoundSmall, Self::Sharp];

    pub fn label(self) -> &'static str {
        match self {
            Self::System => "Как в Windows",
            Self::Round => "Скруглённые",
            Self::RoundSmall => "Малый радиус",
            Self::Sharp => "Острые",
        }
    }

    fn dwm_value(self) -> u32 {
        match self {
            Self::System => 0,
            Self::Sharp => 1,
            Self::Round => 2,
            Self::RoundSmall => 3,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ColorMode {
    #[default]
    System,
    Custom,
    Hide,
}

impl ColorMode {
    pub const BORDER_ALL: [Self; 3] = [Self::System, Self::Custom, Self::Hide];
    pub const CAPTION_ALL: [Self; 2] = [Self::System, Self::Custom];

    pub fn label(self) -> &'static str {
        match self {
            Self::System => "Как в Windows",
            Self::Custom => "Свой цвет",
            Self::Hide => "Скрыть рамку",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum StyleScope {
    #[default]
    AllApps,
    ForegroundOnly,
}

impl StyleScope {
    pub const ALL: [Self; 2] = [Self::AllApps, Self::ForegroundOnly];

    pub fn label(self) -> &'static str {
        match self {
            Self::AllApps => "Все окна программ",
            Self::ForegroundOnly => "Только активное окно",
        }
    }
}

fn default_active_border() -> u32 {
    0x0060_CDFF
}

fn default_inactive_border() -> u32 {
    0x0040_4040
}

fn default_caption_color() -> u32 {
    0x0020_2020
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct WinStyleConfig {
    pub version: u8,
    pub enabled: bool,
    pub backdrop: WinBackdrop,
    pub dark_titlebar: DarkTitlebar,
    pub corners: WinCorners,
    pub border_mode: ColorMode,
    #[serde(default = "default_active_border")]
    pub active_border_color: u32,
    #[serde(default = "default_inactive_border")]
    pub inactive_border_color: u32,
    pub caption_mode: ColorMode,
    #[serde(default = "default_caption_color")]
    pub caption_color: u32,
    pub scope: StyleScope,
    /// Глобальная горячая клавиша `Ctrl+Alt+T` — закрепить окно поверх всех.
    pub hotkey_topmost: bool,
}

impl Default for WinStyleConfig {
    fn default() -> Self {
        Self {
            version: 1,
            enabled: false,
            backdrop: WinBackdrop::System,
            dark_titlebar: DarkTitlebar::System,
            corners: WinCorners::System,
            border_mode: ColorMode::System,
            active_border_color: default_active_border(),
            inactive_border_color: default_inactive_border(),
            caption_mode: ColorMode::System,
            caption_color: default_caption_color(),
            scope: StyleScope::AllApps,
            hotkey_topmost: false,
        }
    }
}

impl WinStyleConfig {
    fn path() -> io::Result<PathBuf> {
        Ok(profiles::data_dir()?.join("window-styler.v1.json"))
    }

    pub fn load() -> io::Result<Self> {
        match fs::read(Self::path()?) {
            Ok(bytes) => {
                let bytes = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&bytes);
                let mut parsed: Self = serde_json::from_slice(bytes).map_err(io::Error::other)?;
                parsed.sanitize();
                Ok(parsed)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error),
        }
    }

    pub fn save(&self) -> io::Result<()> {
        let mut copy = self.clone();
        copy.sanitize();
        fs::create_dir_all(profiles::data_dir()?)?;
        let mut bytes = serde_json::to_vec_pretty(&copy).map_err(io::Error::other)?;
        bytes.push(b'\n');
        profiles::write_atomic(&Self::path()?, &bytes)
    }

    pub fn sanitize(&mut self) {
        self.version = 1;
        self.active_border_color &= 0x00FF_FFFF;
        self.inactive_border_color &= 0x00FF_FFFF;
        self.caption_color &= 0x00FF_FFFF;
        if self.caption_mode == ColorMode::Hide {
            self.caption_mode = ColorMode::System;
        }
    }

    pub fn has_visual_rules(&self) -> bool {
        self.enabled
            && (self.backdrop != WinBackdrop::System
                || self.dark_titlebar != DarkTitlebar::System
                || self.corners != WinCorners::System
                || self.border_mode != ColorMode::System
                || self.caption_mode != ColorMode::System)
    }
}

fn rgb_to_colorref(rgb: u32) -> u32 {
    let r = (rgb >> 16) & 0xff;
    let g = (rgb >> 8) & 0xff;
    let b = rgb & 0xff;
    (b << 16) | (g << 8) | r
}

fn dwm_set_u32(hwnd: HWND, attr: i32, val: u32) {
    unsafe {
        let _ = DwmSetWindowAttribute(
            hwnd,
            attr as u32,
            (&val as *const u32).cast::<c_void>(),
            size_of::<u32>() as u32,
        );
    }
}

fn dwm_set_bool(hwnd: HWND, attr: i32, val: bool) {
    let v: BOOL = i32::from(val);
    unsafe {
        let _ = DwmSetWindowAttribute(
            hwnd,
            attr as u32,
            (&v as *const BOOL).cast::<c_void>(),
            size_of::<BOOL>() as u32,
        );
    }
}

#[derive(Clone, Copy, Default)]
struct AppliedAttrs {
    backdrop: bool,
    dark: bool,
    corners: bool,
    border: bool,
    caption: bool,
}

#[derive(Default)]
pub(crate) struct WinStylerEngine {
    applied: HashMap<isize, AppliedAttrs>,
    pinned_topmost: HashSet<isize>,
    last_styled_count: usize,
}

impl WinStylerEngine {
    pub fn styled_count(&self) -> usize {
        self.last_styled_count
    }

    pub fn pinned_count(&self) -> usize {
        self.pinned_topmost
            .iter()
            .filter(|&&h| unsafe { IsWindow(h as HWND) } != 0)
            .count()
    }

    pub fn tick(&mut self, cfg: &WinStyleConfig, self_hwnd: HWND) {
        self.applied
            .retain(|&h, _| unsafe { IsWindow(h as HWND) } != 0);
        self.pinned_topmost
            .retain(|&h| unsafe { IsWindow(h as HWND) } != 0);

        if !cfg.has_visual_rules() {
            self.restore_styles_only();
            return;
        }

        let fg = unsafe { GetForegroundWindow() };
        let fg_root = if fg.is_null() {
            fg
        } else {
            unsafe { GetAncestor(fg, GA_ROOTOWNER) }
        };

        let candidates = if cfg.scope == StyleScope::ForegroundOnly {
            if is_eligible_app_window(fg, self_hwnd) {
                vec![fg]
            } else if is_eligible_app_window(fg_root, self_hwnd) {
                vec![fg_root]
            } else {
                Vec::new()
            }
        } else {
            enum_app_windows(self_hwnd)
        };

        let active_set: HashSet<isize> = candidates.iter().map(|&h| h as isize).collect();
        let to_release: Vec<isize> = self
            .applied
            .keys()
            .copied()
            .filter(|h| !active_set.contains(h))
            .collect();
        for handle in to_release {
            if let Some(attrs) = self.applied.remove(&handle) {
                revert_window_attrs(handle as HWND, attrs);
            }
        }

        for hwnd in candidates {
            let is_active = hwnd == fg || hwnd == fg_root;
            let entry = self.applied.entry(hwnd as isize).or_default();
            apply_window_attrs(hwnd, cfg, is_active, entry);
        }
        self.last_styled_count = self.applied.len();
    }

    /// Закрепляет или открепляет активное окно поверх всех (`Ctrl+Alt+T`).
    pub fn toggle_foreground_topmost(&mut self, self_hwnd: HWND) -> Option<(String, bool)> {
        let fg = unsafe { GetForegroundWindow() };
        let hwnd = if fg.is_null() {
            return None;
        } else {
            let root = unsafe { GetAncestor(fg, GA_ROOT) };
            if root.is_null() { fg } else { root }
        };
        if !is_eligible_app_window(hwnd, self_hwnd) || unsafe { IsHungAppWindow(hwnd) } != 0 {
            return None;
        }
        let ex = unsafe { GetWindowLongPtrW(hwnd, GWL_EXSTYLE) } as u32;
        let currently_top = (ex & WS_EX_TOPMOST) != 0;
        let next = !currently_top;
        let insert_after = if next { HWND_TOPMOST } else { HWND_NOTOPMOST };
        let ok = unsafe {
            SetWindowPos(
                hwnd,
                insert_after,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_ASYNCWINDOWPOS,
            )
        } != 0;
        if !ok {
            return None;
        }
        if next {
            self.pinned_topmost.insert(hwnd as isize);
        } else {
            self.pinned_topmost.remove(&(hwnd as isize));
        }
        let title = window_title(hwnd);
        Some((title, next))
    }

    fn restore_styles_only(&mut self) {
        for (handle, attrs) in self.applied.drain() {
            let hwnd = handle as HWND;
            if unsafe { IsWindow(hwnd) } != 0 {
                revert_window_attrs(hwnd, attrs);
            }
        }
        self.last_styled_count = 0;
    }

    pub fn restore_all(&mut self) {
        self.restore_styles_only();
        for handle in self.pinned_topmost.drain() {
            let hwnd = handle as HWND;
            if unsafe { IsWindow(hwnd) != 0 && IsHungAppWindow(hwnd) == 0 } {
                unsafe {
                    SetWindowPos(
                        hwnd,
                        HWND_NOTOPMOST,
                        0,
                        0,
                        0,
                        0,
                        SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_ASYNCWINDOWPOS,
                    );
                }
            }
        }
    }
}

impl Drop for WinStylerEngine {
    fn drop(&mut self) {
        self.restore_all();
    }
}

fn apply_window_attrs(
    hwnd: HWND,
    cfg: &WinStyleConfig,
    is_active: bool,
    tracked: &mut AppliedAttrs,
) {
    if unsafe { IsHungAppWindow(hwnd) } != 0 {
        return;
    }
    if cfg.backdrop != WinBackdrop::System {
        dwm_set_u32(hwnd, DWMWA_SYSTEMBACKDROP_TYPE, cfg.backdrop.dwm_value());
        tracked.backdrop = true;
    } else if tracked.backdrop {
        dwm_set_u32(hwnd, DWMWA_SYSTEMBACKDROP_TYPE, 0);
        tracked.backdrop = false;
    }

    match cfg.dark_titlebar {
        DarkTitlebar::ForceDark => {
            dwm_set_bool(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, true);
            tracked.dark = true;
        }
        DarkTitlebar::ForceLight => {
            dwm_set_bool(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, false);
            tracked.dark = true;
        }
        DarkTitlebar::System if tracked.dark => {
            // При снятии возвращаем системное правило через тёмный/светлый режим Windows.
            dwm_set_bool(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, false);
            tracked.dark = false;
        }
        DarkTitlebar::System => {}
    }

    if cfg.corners != WinCorners::System {
        dwm_set_u32(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            cfg.corners.dwm_value(),
        );
        tracked.corners = true;
    } else if tracked.corners {
        dwm_set_u32(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, 0);
        tracked.corners = false;
    }

    match cfg.border_mode {
        ColorMode::Custom => {
            let color = if is_active {
                cfg.active_border_color
            } else {
                cfg.inactive_border_color
            };
            dwm_set_u32(hwnd, DWMWA_BORDER_COLOR, rgb_to_colorref(color));
            tracked.border = true;
        }
        ColorMode::Hide => {
            dwm_set_u32(hwnd, DWMWA_BORDER_COLOR, DWMWA_COLOR_NONE);
            tracked.border = true;
        }
        ColorMode::System if tracked.border => {
            dwm_set_u32(hwnd, DWMWA_BORDER_COLOR, DWMWA_COLOR_DEFAULT);
            tracked.border = false;
        }
        ColorMode::System => {}
    }

    match cfg.caption_mode {
        ColorMode::Custom => {
            dwm_set_u32(
                hwnd,
                DWMWA_CAPTION_COLOR,
                rgb_to_colorref(cfg.caption_color),
            );
            tracked.caption = true;
        }
        ColorMode::System | ColorMode::Hide if tracked.caption => {
            dwm_set_u32(hwnd, DWMWA_CAPTION_COLOR, DWMWA_COLOR_DEFAULT);
            tracked.caption = false;
        }
        _ => {}
    }
}

fn revert_window_attrs(hwnd: HWND, attrs: AppliedAttrs) {
    if unsafe { IsHungAppWindow(hwnd) } != 0 {
        return;
    }
    if attrs.backdrop {
        dwm_set_u32(hwnd, DWMWA_SYSTEMBACKDROP_TYPE, 0);
    }
    if attrs.corners {
        dwm_set_u32(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, 0);
    }
    if attrs.border {
        dwm_set_u32(hwnd, DWMWA_BORDER_COLOR, DWMWA_COLOR_DEFAULT);
    }
    if attrs.caption {
        dwm_set_u32(hwnd, DWMWA_CAPTION_COLOR, DWMWA_COLOR_DEFAULT);
    }
}

fn window_class(hwnd: HWND) -> String {
    let mut buf = [0u16; 64];
    let len = unsafe { GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    String::from_utf16_lossy(&buf[..len.max(0) as usize])
}

fn window_title(hwnd: HWND) -> String {
    let mut buf = [0u16; 128];
    let len = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    let text = String::from_utf16_lossy(&buf[..len.max(0) as usize]);
    if text.trim().is_empty() {
        "Окно".into()
    } else {
        text
    }
}

fn is_cloaked(hwnd: HWND) -> bool {
    let mut cloaked = 0u32;
    let hr = unsafe {
        DwmGetWindowAttribute(
            hwnd,
            DWMWA_CLOAKED as u32,
            (&mut cloaked as *mut u32).cast::<c_void>(),
            size_of::<u32>() as u32,
        )
    };
    hr == 0 && cloaked != 0
}

fn is_eligible_app_window(hwnd: HWND, self_hwnd: HWND) -> bool {
    if hwnd.is_null() || hwnd == self_hwnd {
        return false;
    }
    if unsafe { IsWindowVisible(hwnd) } == 0 || unsafe { IsIconic(hwnd) } != 0 {
        return false;
    }
    if is_cloaked(hwnd) {
        return false;
    }
    let style = unsafe { GetWindowLongPtrW(hwnd, GWL_STYLE) } as u32;
    let ex_style = unsafe { GetWindowLongPtrW(hwnd, GWL_EXSTYLE) } as u32;
    if (style & WS_CAPTION) == 0 || (ex_style & WS_EX_TOOLWINDOW) != 0 {
        return false;
    }
    let mut pid = 0u32;
    unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
    if pid == std::process::id() {
        return false;
    }
    let cls = window_class(hwnd);
    !matches!(
        cls.as_str(),
        "TaktSystemStudio"
            | "Shell_TrayWnd"
            | "Shell_SecondaryTrayWnd"
            | "Progman"
            | "WorkerW"
            | "CabinetWClass"
            | "Windows.UI.Core.CoreWindow"
    )
}

fn enum_app_windows(self_hwnd: HWND) -> Vec<HWND> {
    struct Ctx {
        self_hwnd: HWND,
        out: Vec<HWND>,
    }
    let mut ctx = Ctx {
        self_hwnd,
        out: Vec::new(),
    };
    unsafe extern "system" fn visit(hwnd: HWND, param: LPARAM) -> BOOL {
        let ctx = unsafe { &mut *(param as *mut Ctx) };
        if is_eligible_app_window(hwnd, ctx.self_hwnd) {
            ctx.out.push(hwnd);
        }
        1
    }
    unsafe { EnumWindows(Some(visit), (&mut ctx as *mut Ctx) as LPARAM) };
    ctx.out
}

// ---- Громкость колёсиком и средней кнопкой над панелью задач ------------------

const WM_TAKT_VOL_STEP: u32 = WM_APP + 0x71;
static WHEEL_HOOK_HANDLE: AtomicIsize = AtomicIsize::new(0);
static WHEEL_WORKER_TID: AtomicU32 = AtomicU32::new(0);
static WHEEL_ENABLED: AtomicBool = AtomicBool::new(false);

fn is_taskbar_class_at(pt: POINT) -> bool {
    let wnd = unsafe { WindowFromPoint(pt) };
    if wnd.is_null() {
        return false;
    }
    let root = unsafe { GetAncestor(wnd, GA_ROOT) };
    let target = if root.is_null() { wnd } else { root };
    let mut buf = [0u16; 32];
    let len = unsafe { GetClassNameW(target, buf.as_mut_ptr(), buf.len() as i32) };
    let name = &buf[..len.max(0) as usize];
    const TRAY: [u16; 13] = [
        b'S' as u16,
        b'h' as u16,
        b'e' as u16,
        b'l' as u16,
        b'l' as u16,
        b'_' as u16,
        b'T' as u16,
        b'r' as u16,
        b'a' as u16,
        b'y' as u16,
        b'W' as u16,
        b'n' as u16,
        b'd' as u16,
    ];
    const SEC_TRAY: [u16; 22] = [
        b'S' as u16,
        b'h' as u16,
        b'e' as u16,
        b'l' as u16,
        b'l' as u16,
        b'_' as u16,
        b'S' as u16,
        b'e' as u16,
        b'c' as u16,
        b'o' as u16,
        b'n' as u16,
        b'd' as u16,
        b'a' as u16,
        b'r' as u16,
        b'y' as u16,
        b'T' as u16,
        b'r' as u16,
        b'a' as u16,
        b'y' as u16,
        b'W' as u16,
        b'n' as u16,
        b'd' as u16,
    ];
    name == TRAY || name == SEC_TRAY
}

fn send_volume_key(vk: u16) {
    let inputs = [
        INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: vk,
                    wScan: 0,
                    dwFlags: 0,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        },
        INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: vk,
                    wScan: 0,
                    dwFlags: KEYEVENTF_KEYUP,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        },
    ];
    unsafe {
        SendInput(
            inputs.len() as u32,
            inputs.as_ptr(),
            size_of::<INPUT>() as i32,
        );
    }
}

unsafe extern "system" fn low_level_mouse_proc(
    code: i32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if code >= 0 && lparam != 0 && WHEEL_ENABLED.load(Ordering::Relaxed) {
        let info = unsafe { &*(lparam as *const MSLLHOOKSTRUCT) };
        let msg = wparam as u32;
        if (msg == WM_MOUSEWHEEL || msg == WM_MBUTTONDOWN) && is_taskbar_class_at(info.pt) {
            let tid = WHEEL_WORKER_TID.load(Ordering::Acquire);
            if tid != 0 {
                let kind: WPARAM = if msg == WM_MBUTTONDOWN {
                    0
                } else {
                    let delta = (info.mouseData >> 16) as i16;
                    if delta >= 0 { 1 } else { 2 }
                };
                unsafe { PostThreadMessageW(tid, WM_TAKT_VOL_STEP, kind, 0) };
                return 1;
            }
        }
    }
    let next = WHEEL_HOOK_HANDLE.load(Ordering::Acquire) as HHOOK;
    unsafe { CallNextHookEx(next, code, wparam, lparam) }
}

#[derive(Default)]
pub(crate) struct WheelVolumeHook {
    join: Option<JoinHandle<()>>,
}

impl WheelVolumeHook {
    pub fn set_enabled(&mut self, enabled: bool) {
        WHEEL_ENABLED.store(enabled, Ordering::Release);
        if enabled
            && self.join.is_none()
            && let Ok(join) = std::thread::Builder::new()
                .name("takt-wheel-vol".into())
                .spawn(move || {
                    let tid = unsafe { GetCurrentThreadId() };
                    WHEEL_WORKER_TID.store(tid, Ordering::Release);
                    let hook = unsafe {
                        SetWindowsHookExW(WH_MOUSE_LL, Some(low_level_mouse_proc), null_mut(), 0)
                    };
                    WHEEL_HOOK_HANDLE.store(hook as isize, Ordering::Release);
                    let mut msg = MSG::default();
                    while unsafe { GetMessageW(&mut msg, null_mut(), 0, 0) } > 0 {
                        if msg.message == WM_TAKT_VOL_STEP {
                            match msg.wParam {
                                0 => send_volume_key(VK_VOLUME_MUTE),
                                1 => send_volume_key(VK_VOLUME_UP),
                                2 => send_volume_key(VK_VOLUME_DOWN),
                                _ => {}
                            }
                        } else {
                            unsafe {
                                TranslateMessage(&msg);
                                DispatchMessageW(&msg);
                            }
                        }
                    }
                    WHEEL_WORKER_TID.store(0, Ordering::Release);
                    let old = WHEEL_HOOK_HANDLE.swap(0, Ordering::AcqRel) as HHOOK;
                    if !old.is_null() {
                        unsafe { UnhookWindowsHookEx(old) };
                    }
                })
        {
            self.join = Some(join);
        }
    }

    pub fn stop(&mut self) {
        WHEEL_ENABLED.store(false, Ordering::Release);
        if let Some(join) = self.join.take() {
            let tid = WHEEL_WORKER_TID.load(Ordering::Acquire);
            if tid != 0 {
                unsafe { PostThreadMessageW(tid, WM_QUIT, 0, 0) };
            }
            let _ = join.join();
        }
    }
}

impl Drop for WheelVolumeHook {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr::null;
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;

    struct TestWindow(HWND);
    impl Drop for TestWindow {
        fn drop(&mut self) {
            unsafe { DestroyWindow(self.0) };
        }
    }

    fn create_test_window(visible: bool) -> TestWindow {
        unsafe extern "system" fn proc(
            hwnd: HWND,
            msg: u32,
            wparam: WPARAM,
            lparam: LPARAM,
        ) -> LRESULT {
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        let instance = unsafe { GetModuleHandleW(null()) };
        let cls = crate::system::wide("TaktWinStylerTest");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(proc),
            hInstance: instance,
            lpszClassName: cls.as_ptr(),
            ..Default::default()
        };
        unsafe { RegisterClassW(&wc) };
        let flags = WS_OVERLAPPEDWINDOW | if visible { WS_VISIBLE } else { 0 };
        let hwnd = unsafe {
            CreateWindowExW(
                0,
                cls.as_ptr(),
                crate::system::wide("Test").as_ptr(),
                flags,
                -4000,
                -4000,
                200,
                160,
                null_mut(),
                null_mut(),
                instance,
                null(),
            )
        };
        assert!(!hwnd.is_null());
        TestWindow(hwnd)
    }

    #[test]
    fn config_sanitizes_and_roundtrips() {
        let mut cfg = WinStyleConfig {
            version: 9,
            enabled: true,
            backdrop: WinBackdrop::Acrylic,
            dark_titlebar: DarkTitlebar::ForceDark,
            corners: WinCorners::RoundSmall,
            border_mode: ColorMode::Custom,
            active_border_color: 0xAABB_CCDD,
            inactive_border_color: 0x1122_3344,
            caption_mode: ColorMode::Hide,
            caption_color: 0xFF01_0203,
            scope: StyleScope::ForegroundOnly,
            hotkey_topmost: true,
        };
        cfg.sanitize();
        assert_eq!(cfg.version, 1);
        assert_eq!(cfg.active_border_color, 0x00BB_CCDD);
        assert_eq!(cfg.caption_mode, ColorMode::System);
        assert!(cfg.has_visual_rules());

        let json = serde_json::to_vec(&cfg).unwrap();
        let parsed: WinStyleConfig = serde_json::from_slice(&json).unwrap();
        assert_eq!(parsed, cfg);
    }

    #[test]
    fn rgb_to_colorref_swaps_red_and_blue() {
        assert_eq!(rgb_to_colorref(0x112233), 0x0033_2211);
    }

    #[test]
    fn apply_and_revert_attrs_work_on_real_hwnd() {
        let w = create_test_window(false);
        let cfg = WinStyleConfig {
            enabled: true,
            backdrop: WinBackdrop::MicaAlt,
            dark_titlebar: DarkTitlebar::ForceDark,
            corners: WinCorners::Sharp,
            border_mode: ColorMode::Custom,
            active_border_color: 0x0060_CDFF,
            caption_mode: ColorMode::Custom,
            caption_color: 0x001E_1E1E,
            ..WinStyleConfig::default()
        };
        let mut tracked = AppliedAttrs::default();
        apply_window_attrs(w.0, &cfg, true, &mut tracked);
        assert!(
            tracked.backdrop
                && tracked.dark
                && tracked.corners
                && tracked.border
                && tracked.caption
        );
        revert_window_attrs(w.0, tracked);
    }
}
