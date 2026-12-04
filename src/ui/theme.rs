//! Оформление окна Такта: тема, материал, акцент, углы, плотность, навигация и
//! анимация. Хранится в файле настроек Такта и применяется без перезапуска. Оболочку
//! Windows оно не меняет.

use super::gfx::Color;
use crate::media::Fit;
use crate::profiles;
use serde::{Deserialize, Serialize};
use std::io;
use std::ptr::null_mut;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use windows_sys::Win32::Foundation::{FreeLibrary, HWND};
use windows_sys::Win32::Graphics::Dwm::{
    DWM_BB_BLURREGION, DWM_BB_ENABLE, DWM_BLURBEHIND, DwmEnableBlurBehindWindow,
    DwmExtendFrameIntoClientArea, DwmSetWindowAttribute,
};
use windows_sys::Win32::Graphics::Gdi::{
    COLOR_BTNFACE, COLOR_GRAYTEXT, COLOR_HIGHLIGHT, COLOR_HIGHLIGHTTEXT, COLOR_WINDOW,
    COLOR_WINDOWTEXT, CreateRectRgn, GetSysColor, HRGN,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
use windows_sys::Win32::System::Registry::{
    HKEY_CURRENT_USER, RRF_RT_REG_BINARY, RRF_RT_REG_DWORD, RegGetValueW,
};
use windows_sys::Win32::UI::Accessibility::{HCF_HIGHCONTRASTON, HIGHCONTRASTW};
use windows_sys::Win32::UI::Controls::MARGINS;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GWL_EXSTYLE, GetWindowLongW, LWA_ALPHA, SPI_GETCLIENTAREAANIMATION, SPI_GETHIGHCONTRAST,
    SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER,
    SetLayeredWindowAttributes, SetWindowLongW, SetWindowPos, SystemParametersInfoW, WS_EX_LAYERED,
};
use windows_sys::core::w;

const FILE: &str = "ui-style.v1.json";

macro_rules! choice {
    ($name:ident { $($variant:ident => $label:literal),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub(crate) enum $name {
            #[default]
            $($variant),+
        }

        impl $name {
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            pub fn label(self) -> &'static str {
                match self {
                    $(Self::$variant => $label),+
                }
            }
        }
    };
}

choice!(ThemeMode {
    System => "Как в Windows",
    Light => "Светлая",
    Dark => "Тёмная",
});

choice!(Material {
    Mica => "Mica",
    MicaAlt => "Mica Alt",
    Acrylic => "Акрил",
    Solid => "Сплошной",
});

choice!(Accent {
    System => "Как в Windows",
    Takt => "Такт",
    Orange => "Оранжевый",
    Magenta => "Малиновый",
    Gold => "Золотой",
    Graphite => "Графит",
    Custom => "Свой цвет",
});

choice!(Corners {
    System => "Как в Windows",
    Round => "Скруглённые",
    Small => "Малые",
    Square => "Прямые",
});

choice!(Density {
    Standard => "Стандартная",
    Compact => "Компактная",
});

choice!(NavMode {
    Auto => "По ширине окна",
    Expanded => "Развёрнута",
    Compact => "Только значки",
});

choice!(Motion {
    System => "Как в Windows",
    ColorOnly => "Только смена цвета",
    Off => "Выключена",
});

// Без `#[default]` у первого варианта макрос не собрался бы, поэтому порядок
// вариантов в `choice!` и есть значение по умолчанию.

impl Accent {
    /// Готовые наборы: (тёмная, светлая).
    fn preset(self) -> Option<(u32, u32)> {
        Some(match self {
            Self::Takt => (0x83E0C1, 0x0B6E58),
            Self::Orange => (0xFF9E5E, 0xB84A00),
            Self::Magenta => (0xFF8CCB, 0xB0006B),
            Self::Gold => (0xFFD45C, 0x8A5D00),
            Self::Graphite => (0xB4C3C7, 0x4C5A5E),
            Self::System | Self::Custom => return None,
        })
    }

    /// Образец для плитки выбора.
    pub fn swatch(self, dark: bool, custom: u32) -> Color {
        match self {
            Self::System => {
                Color::hex(system_accent(dark).unwrap_or(if dark { 0x60CDFF } else { 0x005FB8 }))
            }
            Self::Custom => Color::hex(custom),
            other => {
                let (d, l) = other.preset().unwrap_or((0x60CDFF, 0x005FB8));
                Color::hex(if dark { d } else { l })
            }
        }
    }
}

/// Фоновое изображение или GIF внутри окна Такта.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct AppBackground {
    pub enabled: bool,
    pub image: String,
    pub fit: Fit,
    /// Непрозрачность картинки над материалом окна, %.
    pub opacity: u8,
    /// Сила размытия картинки, 0–100%.
    pub blur: u8,
    /// Затемнение/тонировка фона окна, 0–100%.
    pub dim: u8,
    /// Цвет затемнения, 0x00RRGGBB.
    pub dim_color: u32,
    /// Проигрывать анимацию GIF; выключенная показывает первый кадр.
    pub animate: bool,
}

impl Default for AppBackground {
    fn default() -> Self {
        Self {
            enabled: false,
            image: String::new(),
            fit: Fit::Cover,
            opacity: 85,
            blur: 0,
            dim: 0,
            dim_color: 0,
            animate: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Style {
    pub theme: ThemeMode,
    pub material: Material,
    pub accent: Accent,
    /// Свой цвет акцента 0xRRGGBB.
    pub custom: u32,
    pub corners: Corners,
    pub density: Density,
    pub nav: NavMode,
    pub motion: Motion,
    /// Сохранять материал и прозрачность, когда окно неактивно.
    pub keep_inactive: bool,
    /// Дополнительная прозрачность окна целиком, 0–80%.
    pub transparency: u8,
    pub background: AppBackground,
}

impl Default for Style {
    fn default() -> Self {
        Self {
            theme: ThemeMode::System,
            material: Material::Mica,
            accent: Accent::System,
            custom: 0x83E0C1,
            corners: Corners::System,
            density: Density::Standard,
            nav: NavMode::Auto,
            motion: Motion::System,
            keep_inactive: true,
            transparency: 0,
            background: AppBackground::default(),
        }
    }
}

impl Style {
    pub const MAX_TRANSPARENCY: u8 = 80;

    pub fn sanitize(&mut self) {
        self.custom &= 0x00ff_ffff;
        self.transparency = self.transparency.min(Self::MAX_TRANSPARENCY);
        self.background.opacity = self.background.opacity.min(100);
        self.background.blur = self.background.blur.min(100);
        self.background.dim = self.background.dim.min(100);
        self.background.dim_color &= 0x00ff_ffff;
        self.background.image = self.background.image.trim().trim_matches('"').to_string();
    }

    pub fn load() -> Self {
        let mut style: Self = profiles::data_dir()
            .ok()
            .and_then(|dir| std::fs::read(dir.join(FILE)).ok())
            .and_then(|data| serde_json::from_slice(&data).ok())
            .unwrap_or_default();
        style.sanitize();
        style
    }

    pub fn save(&self) -> io::Result<()> {
        let mut clean = self.clone();
        clean.sanitize();
        let dir = profiles::data_dir()?;
        std::fs::create_dir_all(&dir)?;
        let data = serde_json::to_vec_pretty(&clean).map_err(io::Error::other)?;
        profiles::write_atomic(&dir.join(FILE), &data)
    }
}

/// Итоговые цвета и размеры для текущего оформления.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Tokens {
    pub dark: bool,
    pub high_contrast: bool,
    pub material_paused: Option<&'static str>,
    /// Материал DWM не используется: фон окна рисует сам Такт.
    pub solid: bool,
    pub window: Color,
    pub text: Color,
    pub text2: Color,
    pub text3: Color,
    pub layer: Color,
    pub layer_stroke: Color,
    pub card: Color,
    pub card_hover: Color,
    pub card_press: Color,
    pub card_stroke: Color,
    pub ctrl: Color,
    pub ctrl_hover: Color,
    pub ctrl_press: Color,
    pub ctrl_disabled: Color,
    pub ctrl_stroke: Color,
    pub ctrl_stroke_bottom: Color,
    pub strong: Color,
    pub subtle_hover: Color,
    pub subtle_press: Color,
    pub divider: Color,
    pub accent: Color,
    pub accent_hover: Color,
    pub accent_press: Color,
    pub accent_disabled: Color,
    pub on_accent: Color,
    pub on_accent_disabled: Color,
    pub focus_inner: Color,
    pub flyout: Color,
    pub smoke: Color,
    pub ok: (Color, Color),
    pub warn: (Color, Color),
    pub err: (Color, Color),
    pub info_bg: Color,
    pub compact: bool,
    /// Движение (бегунки, раскрытие) и плавная смена цвета.
    pub motion_move: bool,
    pub motion_fade: bool,
}

impl Tokens {
    pub fn control_h(&self) -> f32 {
        if self.compact { 24.0 } else { 32.0 }
    }

    pub fn nav_row(&self) -> f32 {
        if self.compact { 32.0 } else { 36.0 }
    }

    pub fn card_min(&self) -> f32 {
        if self.compact { 48.0 } else { 68.0 }
    }

    pub fn card_pad(&self) -> f32 {
        if self.compact { 8.0 } else { 16.0 }
    }

    pub fn card_gap(&self) -> f32 {
        if self.compact { 2.0 } else { 4.0 }
    }

    pub fn resolve(style: &Style, backdrop_ok: bool) -> Self {
        let high_contrast = high_contrast();
        let dark = match style.theme {
            ThemeMode::Dark => true,
            ThemeMode::Light => false,
            ThemeMode::System => !apps_light(),
        };
        let motion_system = client_animation();
        let (motion_move, motion_fade) = match style.motion {
            Motion::System => (motion_system, motion_system),
            Motion::ColorOnly => (false, true),
            Motion::Off => (false, false),
        };
        let compact = style.density == Density::Compact;
        if high_contrast {
            return Self::high_contrast(compact);
        }
        let material_paused = if !transparency_enabled() {
            Some("Эффекты прозрачности выключены в Windows. Пока используется сплошной фон.")
        } else if style.material == Material::Acrylic && energy_saver() {
            Some("Экономия энергии приостановила акрил. Пока используется сплошной фон.")
        } else {
            None
        };
        let solid = style.material == Material::Solid || !backdrop_ok || material_paused.is_some();
        let accent = accent_color(style, dark);
        let w = Color::WHITE;
        let k = Color::BLACK;
        if dark {
            Self {
                dark,
                high_contrast,
                material_paused,
                solid,
                window: Color::hex(0x202020),
                text: w,
                text2: w.fade(0.786),
                text3: w.fade(0.363),
                layer: Color::hexa(0x3A3A3A, 0.30),
                layer_stroke: k.fade(0.10),
                card: w.fade(0.0512),
                card_hover: w.fade(0.0837),
                card_press: w.fade(0.0326),
                card_stroke: k.fade(0.10),
                ctrl: w.fade(0.0605),
                ctrl_hover: w.fade(0.0837),
                ctrl_press: w.fade(0.0326),
                ctrl_disabled: w.fade(0.0419),
                ctrl_stroke: w.fade(0.0698),
                ctrl_stroke_bottom: w.fade(0.093),
                strong: w.fade(0.544),
                subtle_hover: w.fade(0.0605),
                subtle_press: w.fade(0.0419),
                divider: w.fade(0.0837),
                accent,
                accent_hover: accent.fade(0.9),
                accent_press: accent.fade(0.8),
                accent_disabled: w.fade(0.1581),
                on_accent: k,
                on_accent_disabled: w.fade(0.53),
                focus_inner: k.fade(0.7),
                flyout: Color::hex(0x2C2C2C),
                smoke: k.fade(0.3),
                ok: (Color::hex(0x6CCB5F), Color::hex(0x393D1B)),
                warn: (Color::hex(0xFCE100), Color::hex(0x433519)),
                err: (Color::hex(0xFF99A4), Color::hex(0x442726)),
                info_bg: w.fade(0.0326),
                compact,
                motion_move,
                motion_fade,
            }
        } else {
            Self {
                dark,
                high_contrast,
                material_paused,
                solid,
                window: Color::hex(0xF3F3F3),
                text: k.fade(0.896),
                text2: k.fade(0.606),
                text3: k.fade(0.361),
                layer: w.fade(0.5),
                layer_stroke: k.fade(0.0578),
                card: w.fade(0.7),
                card_hover: Color::hexa(0xF9F9F9, 0.5),
                card_press: Color::hexa(0xF9F9F9, 0.3),
                card_stroke: k.fade(0.0578),
                ctrl: w.fade(0.7),
                ctrl_hover: Color::hexa(0xF9F9F9, 0.5),
                ctrl_press: Color::hexa(0xF9F9F9, 0.3),
                ctrl_disabled: Color::hexa(0xF9F9F9, 0.3),
                ctrl_stroke: k.fade(0.0578),
                ctrl_stroke_bottom: k.fade(0.1622),
                strong: k.fade(0.446),
                subtle_hover: k.fade(0.0373),
                subtle_press: k.fade(0.0241),
                divider: k.fade(0.0803),
                accent,
                accent_hover: accent.fade(0.9),
                accent_press: accent.fade(0.8),
                accent_disabled: k.fade(0.2169),
                on_accent: w,
                on_accent_disabled: w,
                focus_inner: w.fade(0.7),
                flyout: Color::hex(0xFCFCFC),
                smoke: k.fade(0.3),
                ok: (Color::hex(0x0F7B0F), Color::hex(0xDFF6DD)),
                warn: (Color::hex(0x9D5D00), Color::hex(0xFFF4CE)),
                err: (Color::hex(0xC42B1C), Color::hex(0xFDE7E9)),
                info_bg: Color::hexa(0xF6F6F6, 0.5),
                compact,
                motion_move,
                motion_fade,
            }
        }
    }

    /// Высокая контрастность: системные цвета, без материала и полупрозрачности.
    fn high_contrast(compact: bool) -> Self {
        let sys = |index| {
            let bgr = unsafe { GetSysColor(index) };
            Color::hex((bgr & 0xff) << 16 | (bgr & 0xff00) | (bgr >> 16) & 0xff)
        };
        let bg = sys(COLOR_WINDOW);
        let fg = sys(COLOR_WINDOWTEXT);
        let hi = sys(COLOR_HIGHLIGHT);
        let hi_text = sys(COLOR_HIGHLIGHTTEXT);
        let gray = sys(COLOR_GRAYTEXT);
        let face = sys(COLOR_BTNFACE);
        Self {
            dark: bg.luminance() < 0.5,
            high_contrast: true,
            material_paused: Some(
                "Включена контрастная тема Windows. Пока используются системные цвета и сплошной фон.",
            ),
            solid: true,
            window: bg,
            text: fg,
            text2: fg,
            text3: gray,
            layer: bg,
            layer_stroke: fg,
            card: bg,
            card_hover: face,
            card_press: face,
            card_stroke: fg,
            ctrl: bg,
            ctrl_hover: face,
            ctrl_press: face,
            ctrl_disabled: bg,
            ctrl_stroke: fg,
            ctrl_stroke_bottom: fg,
            strong: fg,
            subtle_hover: face,
            subtle_press: face,
            divider: fg,
            accent: hi,
            accent_hover: hi,
            accent_press: hi,
            accent_disabled: gray,
            on_accent: hi_text,
            on_accent_disabled: bg,
            focus_inner: bg,
            flyout: bg,
            smoke: Color::CLEAR,
            ok: (fg, bg),
            warn: (fg, bg),
            err: (fg, bg),
            info_bg: bg,
            compact,
            motion_move: false,
            motion_fade: false,
        }
    }

    /// Цвет очистки кадра с учётом прозрачности сплошного фона.
    pub fn clear_for(&self, style: &Style, active: bool) -> Color {
        let translucent =
            !self.high_contrast && style.transparency > 0 && (active || style.keep_inactive);
        if self.solid && !translucent {
            self.window
        } else {
            Color::CLEAR
        }
    }
}

fn accent_color(style: &Style, dark: bool) -> Color {
    let base = style.accent.swatch(dark, style.custom);
    readable(base, dark)
}

/// Сдвигает яркость акцента, пока контраст с фоном окна и с текстом на акценте
/// не станет не ниже 4,5:1.
pub(super) fn readable(color: Color, dark: bool) -> Color {
    let (window, ink, toward) = if dark {
        (Color::hex(0x202020), Color::BLACK, Color::WHITE)
    } else {
        (Color::hex(0xF3F3F3), Color::WHITE, Color::BLACK)
    };
    let mut c = color;
    for _ in 0..24 {
        if c.contrast(window) >= 4.5 && c.contrast(ink) >= 4.5 {
            break;
        }
        c = c.mix(toward, 0.08);
    }
    c
}

fn read_dword(path: windows_sys::core::PCWSTR, name: windows_sys::core::PCWSTR) -> Option<u32> {
    let mut value = 0u32;
    let mut size = 4u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            path,
            name,
            RRF_RT_REG_DWORD,
            null_mut(),
            (&mut value as *mut u32).cast(),
            &mut size,
        )
    };
    (status == 0).then_some(value)
}

fn apps_light() -> bool {
    read_dword(
        w!("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize"),
        w!("AppsUseLightTheme"),
    )
    .is_none_or(|v| v != 0)
}

fn transparency_enabled() -> bool {
    read_dword(
        w!("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize"),
        w!("EnableTransparency"),
    )
    .is_none_or(|value| value != 0)
}

fn energy_saver() -> bool {
    let mut status = SYSTEM_POWER_STATUS::default();
    (unsafe { GetSystemPowerStatus(&mut status) }) != 0 && status.SystemStatusFlag != 0
}

/// Акцент Windows: светлый вариант палитры для тёмной темы, тёмный — для светлой.
pub(super) fn system_accent(dark: bool) -> Option<u32> {
    let mut data = [0u8; 32];
    let mut size = data.len() as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            w!("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Accent"),
            w!("AccentPalette"),
            RRF_RT_REG_BINARY,
            null_mut(),
            data.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if status != 0 || size < 32 {
        return None;
    }
    // Восемь цветов RGBA: Light3, Light2, Light1, Base, Dark1, Dark2, Dark3, запас.
    let index = if dark { 1 } else { 4 };
    let c = &data[index * 4..index * 4 + 3];
    Some(u32::from(c[0]) << 16 | u32::from(c[1]) << 8 | u32::from(c[2]))
}

fn high_contrast() -> bool {
    let mut access = HIGHCONTRASTW {
        cbSize: size_of::<HIGHCONTRASTW>() as u32,
        dwFlags: 0,
        lpszDefaultScheme: null_mut(),
    };
    unsafe {
        SystemParametersInfoW(
            SPI_GETHIGHCONTRAST,
            access.cbSize,
            (&mut access as *mut HIGHCONTRASTW).cast(),
            0,
        );
    }
    access.dwFlags & HCF_HIGHCONTRASTON != 0
}

fn client_animation() -> bool {
    let mut enabled = 1i32;
    unsafe {
        SystemParametersInfoW(
            SPI_GETCLIENTAREAANIMATION,
            0,
            (&mut enabled as *mut i32).cast(),
            0,
        );
    }
    enabled != 0
}

const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
const DWMWA_CAPTION_COLOR: u32 = 35;
const DWMWA_TEXT_COLOR: u32 = 36;
const DWMWA_SYSTEMBACKDROP_TYPE: u32 = 38;
const DWMWA_COLOR_NONE: u32 = 0xffff_fffe;
const DWMWA_COLOR_DEFAULT: u32 = 0xffff_ffff;

static BLUR_BEHIND_ON: AtomicBool = AtomicBool::new(false);

fn empty_region() -> HRGN {
    static REGION: OnceLock<isize> = OnceLock::new();
    *REGION.get_or_init(|| unsafe { CreateRectRgn(0, 0, 0, 0) } as isize) as HRGN
}

fn set_blur_behind_empty(hwnd: HWND, on: bool) {
    let was = BLUR_BEHIND_ON.swap(on, Ordering::AcqRel);
    if was == on {
        return;
    }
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

fn set_layered_alpha(hwnd: HWND, alpha: Option<u8>) {
    // SAFETY: Вызов из потока главного окна. Win32 получает только HWND и скаляры,
    // WS_EX_LAYERED запрашивается перед установкой альфы.
    unsafe {
        let ex = GetWindowLongW(hwnd, GWL_EXSTYLE) as u32;
        match alpha {
            Some(a) => {
                if ex & WS_EX_LAYERED == 0 {
                    SetWindowLongW(hwnd, GWL_EXSTYLE, (ex | WS_EX_LAYERED) as i32);
                }
                SetLayeredWindowAttributes(hwnd, 0, a, LWA_ALPHA);
            }
            None if ex & WS_EX_LAYERED != 0 => {
                SetWindowLongW(hwnd, GWL_EXSTYLE, (ex & !WS_EX_LAYERED) as i32);
                SetWindowPos(
                    hwnd,
                    null_mut(),
                    0,
                    0,
                    0,
                    0,
                    SWP_FRAMECHANGED | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
                );
            }
            None => {}
        }
    }
}

/// Применяет прозрачность окна в зависимости от материала и состояния активности.
pub(super) fn apply_transparency(hwnd: HWND, style: &Style, tokens: &Tokens, active: bool) {
    if hwnd.is_null() {
        return;
    }
    let t = if tokens.high_contrast || (!active && !style.keep_inactive) {
        0
    } else {
        style.transparency.min(Style::MAX_TRANSPARENCY)
    };
    if tokens.solid {
        set_layered_alpha(hwnd, None);
        set_blur_behind_empty(hwnd, t > 0);
    } else {
        set_blur_behind_empty(hwnd, false);
        let alpha = (t > 0).then(|| ((100 - u32::from(t)) * 255 / 100) as u8);
        set_layered_alpha(hwnd, alpha);
    }
}

fn set_attr(hwnd: HWND, attribute: u32, value: u32) -> bool {
    unsafe { DwmSetWindowAttribute(hwnd, attribute, (&value as *const u32).cast(), 4) == 0 }
}

/// Применяет тему, углы и материал к окну. Возвращает, принял ли DWM материал.
pub(super) fn apply_window(hwnd: HWND, style: &Style, tokens: &Tokens, active: bool) -> bool {
    set_attr(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, u32::from(tokens.dark));
    // В прозрачных материалах подавляем фон заголовка DWM (NONE), чтобы он не
    // рисовал непрозрачную полосу поверх материала и своей строки заголовка.
    let caption_color = if tokens.solid {
        DWMWA_COLOR_DEFAULT
    } else {
        DWMWA_COLOR_NONE
    };
    set_attr(hwnd, DWMWA_CAPTION_COLOR, caption_color);
    set_attr(hwnd, DWMWA_TEXT_COLOR, DWMWA_COLOR_DEFAULT);
    let corner = match style.corners {
        Corners::System => 0,
        Corners::Square => 1,
        Corners::Round => 2,
        Corners::Small => 3,
    };
    set_attr(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, corner);
    let backdrop = if tokens.solid {
        1
    } else {
        match style.material {
            Material::Mica => 2,
            Material::Acrylic => 3,
            Material::MicaAlt => 4,
            Material::Solid => 1,
        }
    };
    let accepted = set_attr(hwnd, DWMWA_SYSTEMBACKDROP_TYPE, backdrop);
    let margins = MARGINS {
        cxLeftWidth: -1,
        cxRightWidth: -1,
        cyTopHeight: -1,
        cyBottomHeight: -1,
    };
    let extended = unsafe { DwmExtendFrameIntoClientArea(hwnd, &margins) } == 0;
    let resolved_solid = style.material == Material::Solid
        || !accepted
        || !extended
        || tokens.material_paused.is_some();
    let mut effective = *tokens;
    effective.solid = resolved_solid;
    apply_transparency(hwnd, style, &effective, active);
    set_menu_theme(tokens.dark);
    accepted && extended
}

/// Тёмные всплывающие меню Windows для тёмной темы окна (uxtheme, порядковые 135/136).
fn set_menu_theme(dark: bool) {
    unsafe {
        let module = LoadLibraryW(w!("uxtheme.dll"));
        if module.is_null() {
            return;
        }
        if let Some(set_mode) = GetProcAddress(module, 135usize as *const u8) {
            let set_mode: unsafe extern "system" fn(i32) -> i32 = std::mem::transmute(set_mode);
            set_mode(if dark { 2 } else { 3 });
        }
        if let Some(flush) = GetProcAddress(module, 136usize as *const u8) {
            let flush: unsafe extern "system" fn() = std::mem::transmute(flush);
            flush();
        }
        FreeLibrary(module);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn style_defaults_and_legacy_deserialization_keep_inactive_enabled() {
        let def = Style::default();
        assert!(def.keep_inactive);
        assert_eq!(def.transparency, 0);
        assert!(!def.background.enabled);

        let legacy: Style = serde_json::from_str(r#"{"theme":"dark","material":"acrylic"}"#)
            .expect("legacy ui-style.v1.json deserializes");
        assert_eq!(legacy.theme, ThemeMode::Dark);
        assert_eq!(legacy.material, Material::Acrylic);
        assert!(legacy.keep_inactive);
        assert_eq!(legacy.transparency, 0);
        assert_eq!(legacy.background, AppBackground::default());
    }

    #[test]
    fn style_sanitize_clamps_ranges_and_trims_image_path() {
        let mut style = Style {
            custom: 0xff12_3456,
            transparency: 250,
            background: AppBackground {
                enabled: true,
                image: "  \"C:\\wallpapers\\bg.gif\"  ".into(),
                fit: Fit::Cover,
                opacity: 200,
                blur: 150,
                dim: 120,
                dim_color: 0xffaa_bbcc,
                animate: true,
            },
            ..Style::default()
        };
        style.sanitize();
        assert_eq!(style.custom, 0x0012_3456);
        assert_eq!(style.transparency, Style::MAX_TRANSPARENCY);
        assert_eq!(style.background.image, r"C:\wallpapers\bg.gif");
        assert_eq!(style.background.opacity, 100);
        assert_eq!(style.background.blur, 100);
        assert_eq!(style.background.dim, 100);
        assert_eq!(style.background.dim_color, 0x00aa_bbcc);
    }
}
