//! Живые эффекты оболочки: прозрачность окон Проводника и панели задач.
//!
//! Механизм подтверждён на Windows 11 26H1 (сборка 28000): слой `WS_EX_LAYERED` с
//! общей альфой работает на окнах `CabinetWClass` и на обеих панелях задач, а
//! `SetWindowCompositionAttribute` подмешивает цвет под XAML-заливку панели
//! (оттенок получается приглушённым). «Чистый» прозрачный фон при непрозрачных
//! значках без доступа к разметке панели недостижим, поэтому он не обещается.
//!
//! Эффекты действуют, пока работает процесс Такта. Движок помнит, какие окна он
//! менял, и возвращает их в исходное состояние при отключении и выходе.

use crate::media::IRect;
use crate::{backdrop, glass, profiles, reg, taskbar_shape as shape, uia};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Graphics::Dwm::{DWMWA_CLOAKED, DwmGetWindowAttribute};
use windows_sys::Win32::Graphics::Gdi::{
    GetMonitorInfoW, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromWindow, SetWindowRgn,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Registry::HKEY_CURRENT_USER;
use windows_sys::Win32::UI::HiDpi::GetDpiForWindow;
use windows_sys::Win32::UI::WindowsAndMessaging::*;
use windows_sys::core::{BOOL, w};

/// Ниже этого значения окно становится трудно найти и нажать.
pub(crate) const MIN_OPACITY: u8 = 20;
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE: &str = "Takt";
/// Через сколько тиков повторно отправлять оттенок: Explorer может сбросить его сам.
const TINT_HEARTBEAT: u64 = 20;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Tint {
    #[default]
    Off,
    Gradient,
    Acrylic,
}

impl Tint {
    pub const ALL: [Self; 3] = [Self::Off, Self::Gradient, Self::Acrylic];

    pub fn label(self) -> &'static str {
        match self {
            Self::Off => "Нет",
            Self::Gradient => "Сплошной цвет",
            Self::Acrylic => "Акрил",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Targets {
    #[default]
    All,
    Primary,
    Secondary,
}

impl Targets {
    pub const ALL: [Self; 3] = [Self::All, Self::Primary, Self::Secondary];

    pub fn label(self) -> &'static str {
        match self {
            Self::All => "Все панели",
            Self::Primary => "Только основная",
            Self::Secondary => "Только дополнительные",
        }
    }

    fn includes(self, primary: bool) -> bool {
        match self {
            Self::All => true,
            Self::Primary => primary,
            Self::Secondary => !primary,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct ExplorerFx {
    pub enabled: bool,
    /// Непрозрачность активного окна, %.
    pub active: u8,
    /// Непрозрачность окна без фокуса, %.
    pub inactive: u8,
    pub skip_maximized: bool,
    /// Подложка под прозрачным фоном окна: цвет, изображение или GIF.
    pub background: backdrop::Settings,
}

impl Default for ExplorerFx {
    fn default() -> Self {
        Self {
            enabled: false,
            active: 90,
            inactive: 75,
            skip_maximized: false,
            background: backdrop::Settings::default(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct TaskbarFx {
    pub enabled: bool,
    /// Непрозрачность панели целиком (вместе со значками), %.
    pub opacity: u8,
    pub maximized_own: bool,
    pub maximized_opacity: u8,
    pub reveal_on_hover: bool,
    pub tint: Tint,
    /// Цвет оттенка 0x00RRGGBB.
    pub tint_color: u32,
    pub tint_strength: u8,
    pub targets: Targets,
    /// Скругление, отступы, зазор от края и «док» (область окна панели).
    pub shape: shape::Shape,
    /// Свой фон панели: цвет, картинка или GIF под значками. Прозрачность и размытие
    /// относятся только к фону, значки остаются чёткими.
    pub background: backdrop::Settings,
}

impl Default for TaskbarFx {
    fn default() -> Self {
        Self {
            enabled: false,
            opacity: 70,
            maximized_own: false,
            maximized_opacity: 100,
            reveal_on_hover: true,
            tint: Tint::Off,
            tint_color: 0x0083_E0C1,
            tint_strength: 60,
            targets: Targets::All,
            shape: shape::Shape::default(),
            background: backdrop::Settings::default(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Effects {
    pub version: u8,
    pub explorer: ExplorerFx,
    pub taskbar: TaskbarFx,
    /// Свой фон контекстных меню (современное меню Windows 11 и классические `#32768`).
    pub menu_background: backdrop::Settings,
    /// Оставаться в трее при закрытии окна, пока включён хотя бы один эффект.
    pub background: bool,
}

impl Default for Effects {
    fn default() -> Self {
        Self {
            version: 1,
            explorer: ExplorerFx::default(),
            taskbar: TaskbarFx::default(),
            menu_background: backdrop::Settings::default(),
            background: true,
        }
    }
}

impl Effects {
    fn path() -> io::Result<PathBuf> {
        Ok(profiles::data_dir()?.join("shell-effects.v1.json"))
    }

    pub fn load() -> io::Result<Self> {
        match fs::read(Self::path()?) {
            Ok(bytes) => Self::parse(&bytes),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error),
        }
    }

    fn parse(bytes: &[u8]) -> io::Result<Self> {
        let bytes = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
        let mut parsed: Self = serde_json::from_slice(bytes).map_err(io::Error::other)?;
        if parsed.version != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Неизвестная версия настроек эффектов.",
            ));
        }
        parsed.sanitize();
        Ok(parsed)
    }

    pub fn save(&self) -> io::Result<()> {
        let mut copy = self.clone();
        copy.sanitize();
        fs::create_dir_all(profiles::data_dir()?)?;
        let mut bytes = serde_json::to_vec_pretty(&copy).map_err(io::Error::other)?;
        bytes.push(b'\n');
        profiles::write_atomic(&Self::path()?, &bytes)
    }

    /// Приводит значения к допустимым границам (файл могли отредактировать вручную).
    pub fn sanitize(&mut self) {
        let clamp = |value: &mut u8| *value = (*value).clamp(MIN_OPACITY, 100);
        clamp(&mut self.explorer.active);
        clamp(&mut self.explorer.inactive);
        clamp(&mut self.taskbar.opacity);
        clamp(&mut self.taskbar.maximized_opacity);
        self.taskbar.tint_strength = self.taskbar.tint_strength.min(100);
        self.taskbar.tint_color &= 0x00ff_ffff;
        self.taskbar.shape.sanitize();
        self.taskbar.background.sanitize();
        self.menu_background.sanitize();
        self.explorer.background.sanitize();
        self.version = 1;
    }

    /// Нужен ли работающий движок.
    pub fn active(&self) -> bool {
        self.explorer.enabled
            || self.explorer.background.enabled
            || self.taskbar.enabled
            || self.taskbar.background.enabled
            || self.menu_background.enabled
            || !self.taskbar.shape.is_noop()
    }

    /// Нужен ли быстрый опрос положения курсора.
    pub fn wants_fast_tick(&self) -> bool {
        self.taskbar.enabled && self.taskbar.reveal_on_hover
    }
}

pub(crate) fn autostart_enabled() -> bool {
    reg::get_string(HKEY_CURRENT_USER, RUN_KEY, RUN_VALUE)
        .ok()
        .flatten()
        .is_some_and(|value| !value.trim().is_empty())
}

pub(crate) fn set_autostart(enabled: bool) -> io::Result<()> {
    if enabled {
        let exe = std::env::current_exe()?;
        let portable = if profiles::is_portable() {
            " --portable"
        } else {
            ""
        };
        reg::set_string(
            HKEY_CURRENT_USER,
            RUN_KEY,
            RUN_VALUE,
            &format!("\"{}\" --background{portable}", exe.display()),
        )
    } else {
        reg::delete_value(HKEY_CURRENT_USER, RUN_KEY, RUN_VALUE)
    }
}

/// Запуск без окна: только значок в трее и работа эффектов.
pub(crate) fn background_requested() -> bool {
    std::env::args_os().skip(1).any(|arg| arg == "--background")
}

pub(crate) struct Classes {
    pub explorer: &'static str,
    pub tray: &'static str,
    pub secondary: &'static str,
}

pub(crate) const SHELL_CLASSES: Classes = Classes {
    explorer: "CabinetWClass",
    tray: "Shell_TrayWnd",
    secondary: "Shell_SecondaryTrayWnd",
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Stats {
    pub explorer_found: usize,
    pub explorer_applied: usize,
    pub taskbars_found: usize,
    pub taskbars_applied: usize,
    pub taskbars_shaped: usize,
}

/// Поверхность, которой управляет движок.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Explorer,
    Taskbar,
}

struct Touched {
    kind: Kind,
    /// Слой добавили мы, значит и снимать его нам.
    layered_added: bool,
    alpha: u8,
    tint: Option<(u32, u32)>,
    tint_tick: u64,
    /// Форма панели, которую выставили мы.
    shape: Option<shape::Applied>,
    /// Окно не принимает изменения (например, запущено с правами администратора).
    failed: bool,
}

/// Исходная полоса панели, её край и масштаб монитора.
type StripSource = fn(HWND) -> Option<(shape::Edge, shape::Rect, f64)>;
type ItemsSource = fn(HWND) -> Option<Vec<uia::Item>>;

/// Как долго можно пользоваться прочитанными границами значков.
const ITEMS_TTL: Duration = Duration::from_millis(500);

#[derive(Default)]
pub(crate) struct Engine {
    touched: HashMap<isize, Touched>,
    tick: u64,
    stats: Stats,
    probe: Option<uia::Probe>,
    probe_unavailable: bool,
    items: HashMap<isize, (Instant, Option<Vec<uia::Item>>)>,
    /// Подмена источников геометрии: тесты не должны трогать настоящую панель.
    strip_source: Option<StripSource>,
    items_source: Option<ItemsSource>,
    /// Подложки под окнами Проводника.
    backdrop: backdrop::Manager,
    /// Своя подложка панели задач: поток с окнами-наложениями.
    glass: glass::Glass,
    /// Главное окно: ему подложки отправляют сообщения о событиях.
    notify: isize,
}

/// Полоса панели на её мониторе. Рабочая область не меняется от размера окна панели.
fn real_strip(hwnd: HWND) -> Option<(shape::Edge, shape::Rect, f64)> {
    let monitor = unsafe { MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) };
    let mut info: MONITORINFO = unsafe { std::mem::zeroed() };
    info.cbSize = size_of::<MONITORINFO>() as u32;
    if unsafe { GetMonitorInfoW(monitor, &mut info) } == 0 {
        return None;
    }
    let (edge, strip) = shape::strip(info.rcMonitor.into(), info.rcWork.into())?;
    let dpi = unsafe { GetDpiForWindow(hwnd) }.max(96);
    Some((edge, strip, f64::from(dpi) / 96.0))
}

fn to_alpha(percent: u8) -> u8 {
    (u32::from(percent.min(100)) * 255 / 100) as u8
}

fn abgr(rgb: u32, strength: u8) -> u32 {
    let alpha = u32::from(strength.min(100)) * 255 / 100;
    let (red, green, blue) = ((rgb >> 16) & 0xff, (rgb >> 8) & 0xff, rgb & 0xff);
    alpha << 24 | blue << 16 | green << 8 | red
}

struct Scan {
    classes: [Vec<u16>; 3],
    explorer: Vec<HWND>,
    primary: Vec<HWND>,
    secondary: Vec<HWND>,
    /// Мониторы, на которых есть развёрнутое окно приложения.
    maximized: HashSet<isize>,
}

unsafe extern "system" fn scan_window(hwnd: HWND, param: LPARAM) -> BOOL {
    let scan = unsafe { &mut *(param as *mut Scan) };
    if unsafe { IsWindowVisible(hwnd) } == 0 {
        return 1;
    }
    let mut buffer = [0u16; 64];
    let len = unsafe { GetClassNameW(hwnd, buffer.as_mut_ptr(), buffer.len() as i32) };
    let name = &buffer[..len.max(0) as usize];
    let is_explorer = name == scan.classes[0].as_slice();
    if is_explorer {
        scan.explorer.push(hwnd);
    } else if name == scan.classes[1].as_slice() {
        scan.primary.push(hwnd);
        return 1;
    } else if name == scan.classes[2].as_slice() {
        scan.secondary.push(hwnd);
        return 1;
    }
    if unsafe { IsZoomed(hwnd) } != 0 && unsafe { IsIconic(hwnd) } == 0 {
        let mut cloaked = 0u32;
        let hr = unsafe {
            DwmGetWindowAttribute(
                hwnd,
                DWMWA_CLOAKED as u32,
                (&mut cloaked as *mut u32).cast::<c_void>(),
                4,
            )
        };
        if hr < 0 || cloaked == 0 {
            let monitor = unsafe { MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) };
            scan.maximized.insert(monitor as isize);
        }
    }
    1
}

fn scan(classes: &Classes) -> Scan {
    let mut scan = Scan {
        classes: [
            classes.explorer.encode_utf16().collect(),
            classes.tray.encode_utf16().collect(),
            classes.secondary.encode_utf16().collect(),
        ],
        explorer: Vec::new(),
        primary: Vec::new(),
        secondary: Vec::new(),
        maximized: HashSet::new(),
    };
    unsafe { EnumWindows(Some(scan_window), (&mut scan as *mut Scan) as LPARAM) };
    // Пока открыто меню «Пуск», `EnumWindows` перестаёт перечислять окно основной панели,
    // хотя оно на месте. Без дополнения движок решил бы, что панели нет, и снял бы с неё
    // наложение. Поэтому панели добавляются ещё и прямым поиском по классу.
    add_found(&mut scan.primary, classes.tray);
    add_found(&mut scan.secondary, classes.secondary);
    scan
}

/// Дополняет список окнами класса, которые перечисление пропустило.
fn add_found(list: &mut Vec<HWND>, class: &str) {
    let name: Vec<u16> = class.encode_utf16().chain([0]).collect();
    let mut after: HWND = std::ptr::null_mut();
    loop {
        after =
            unsafe { FindWindowExW(std::ptr::null_mut(), after, name.as_ptr(), std::ptr::null()) };
        if after.is_null() {
            break;
        }
        if unsafe { IsWindowVisible(after) } != 0 && !list.contains(&after) {
            list.push(after);
        }
    }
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

type SetCompositionAttribute = unsafe extern "system" fn(HWND, *mut CompositionData) -> BOOL;

fn composition_api() -> Option<SetCompositionAttribute> {
    static API: OnceLock<Option<SetCompositionAttribute>> = OnceLock::new();
    *API.get_or_init(|| unsafe {
        let user32 = GetModuleHandleW(w!("user32.dll"));
        if user32.is_null() {
            return None;
        }
        GetProcAddress(user32, c"SetWindowCompositionAttribute".as_ptr().cast()).map(|function| {
            std::mem::transmute::<unsafe extern "system" fn() -> isize, SetCompositionAttribute>(
                function,
            )
        })
    })
}

/// Отправляет политику акцента окну. Состояние 0 снимает акцент.
fn set_accent(hwnd: HWND, state: u32, color: u32) -> bool {
    let Some(api) = composition_api() else {
        return false;
    };
    let mut policy = AccentPolicy {
        state,
        flags: 2,
        color,
        animation: 0,
    };
    let mut data = CompositionData {
        attribute: 19,
        data: (&mut policy as *mut AccentPolicy).cast(),
        size: size_of::<AccentPolicy>() as u32,
    };
    unsafe { api(hwnd, &mut data) != 0 }
}

fn ex_style(hwnd: HWND) -> u32 {
    unsafe { GetWindowLongW(hwnd, GWL_EXSTYLE) as u32 }
}

fn set_ex_style(hwnd: HWND, style: u32) {
    unsafe {
        SetWindowLongW(hwnd, GWL_EXSTYLE, style as i32);
        SetWindowPos(
            hwnd,
            std::ptr::null_mut(),
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
        );
    }
}

impl Engine {
    pub fn stats(&self) -> Stats {
        self.stats
    }

    pub fn touched_count(&self) -> usize {
        self.touched.len()
    }

    /// Главное окно, которому подложки отправляют сообщения.
    pub fn set_notify(&mut self, hwnd: HWND) {
        self.notify = hwnd as isize;
    }

    /// Каталог, где подложка хранит исходные значения окон на случай аварии.
    pub fn persist_in(&mut self, dir: &std::path::Path) {
        self.backdrop.persist_in(dir);
    }

    pub fn backdrop_active(&self) -> bool {
        self.backdrop.is_active()
    }

    pub fn backdrop_status(&self) -> backdrop::Status {
        self.backdrop.status()
    }

    pub fn glass_status(&self) -> glass::Status {
        self.glass.status()
    }

    pub fn glass_active(&self) -> bool {
        self.glass.is_active()
    }

    pub fn backdrop_wants_animation(&self) -> bool {
        self.backdrop.wants_animation()
    }

    /// Окно Проводника сдвинулось, изменило размер или порядок.
    pub fn backdrop_follow(&mut self) {
        self.backdrop.follow();
    }

    /// Фоновая подготовка изображения закончилась.
    pub fn backdrop_job_done(&mut self) {
        self.backdrop.poll();
    }

    /// Смена кадра GIF. `true`, если кадр сменился.
    pub fn backdrop_animate(&mut self) -> bool {
        self.backdrop.animate()
    }

    /// Один проход: приводит окна в соответствие с настройками.
    pub fn tick(&mut self, cfg: &Effects, classes: &Classes) {
        self.tick += 1;
        self.touched
            .retain(|&handle, _| unsafe { IsWindow(handle as HWND) } != 0);
        let scan = scan(classes);
        let foreground = unsafe { GetForegroundWindow() };
        let foreground_owner = if foreground.is_null() {
            foreground
        } else {
            unsafe { GetAncestor(foreground, GA_ROOTOWNER) }
        };
        let mut stats = Stats {
            explorer_found: scan.explorer.len(),
            taskbars_found: scan.primary.len() + scan.secondary.len(),
            ..Stats::default()
        };

        for &hwnd in &scan.explorer {
            let fx = &cfg.explorer;
            let maximized = unsafe { IsZoomed(hwnd) } != 0;
            let percent = if !fx.enabled || (fx.skip_maximized && maximized) {
                100
            } else if hwnd == foreground || hwnd == foreground_owner {
                fx.active
            } else {
                fx.inactive
            };
            if self.set_alpha(hwnd, Kind::Explorer, percent) && percent < 100 {
                stats.explorer_applied += 1;
            }
        }
        if !cfg.explorer.enabled {
            self.release(Kind::Explorer);
        }
        self.backdrop.sync(
            &cfg.explorer.background,
            &scan.explorer,
            self.notify as HWND,
        );

        let mut cursor = POINT { x: 0, y: 0 };
        let has_cursor = unsafe { GetCursorPos(&mut cursor) } != 0;
        let trays = scan
            .primary
            .iter()
            .map(|&hwnd| (hwnd, true))
            .chain(scan.secondary.iter().map(|&hwnd| (hwnd, false)));
        let mut glass_targets: Vec<glass::TargetSpec> = Vec::new();
        for (hwnd, primary) in trays {
            let fx = &cfg.taskbar;
            let targeted = fx.targets.includes(primary);
            if self.set_shape(hwnd, targeted.then_some(&fx.shape)) {
                stats.taskbars_shaped += 1;
            }
            if targeted && fx.background.enabled {
                // Свой фон заменяет и прозрачность панели целиком, и оттенок: слой и
                // акцент на настоящей панели мешали бы наложению.
                glass_targets.push(self.glass_target(hwnd));
                self.set_alpha(hwnd, Kind::Taskbar, 100);
                self.set_tint(hwnd, Kind::Taskbar, Tint::Off, 0, 0);
                continue;
            }
            if !fx.enabled || !targeted {
                self.heal_hidden(hwnd);
                self.set_alpha(hwnd, Kind::Taskbar, 100);
                self.set_tint(hwnd, Kind::Taskbar, Tint::Off, 0, 0);
                continue;
            }
            let mut bounds = RECT::default();
            let hovered = has_cursor
                && unsafe { GetWindowRect(hwnd, &mut bounds) } != 0
                && cursor.x >= bounds.left
                && cursor.x < bounds.right
                && cursor.y >= bounds.top
                && cursor.y < bounds.bottom;
            let monitor = unsafe { MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) };
            let maximized = scan.maximized.contains(&(monitor as isize));
            let percent = if fx.reveal_on_hover && hovered {
                100
            } else if fx.maximized_own && maximized {
                fx.maximized_opacity
            } else {
                fx.opacity
            };
            if self.set_alpha(hwnd, Kind::Taskbar, percent) && percent < 100 {
                stats.taskbars_applied += 1;
            }
            self.set_tint(
                hwnd,
                Kind::Taskbar,
                fx.tint,
                fx.tint_color,
                fx.tint_strength,
            );
        }
        let glass_spec = glass::Spec {
            targets: glass_targets,
            layer: cfg.taskbar.background.clone(),
            menu: cfg
                .menu_background
                .enabled
                .then(|| cfg.menu_background.clone()),
        };
        self.glass
            .sync((!glass_spec.is_empty()).then_some(glass_spec));
        if !cfg.taskbar.enabled && !cfg.taskbar.background.enabled && cfg.taskbar.shape.is_noop() {
            self.release(Kind::Taskbar);
        }
        self.stats = stats;
    }

    /// Панель, которую прошлый запуск спрятал (альфа 1) и не успел вернуть, а охранник
    /// не сработал, возвращается без участия пользователя. Альфа 1 больше ничем не
    /// ставится, поэтому по ней оставшееся после Такта состояние узнаётся надёжно.
    fn heal_hidden(&self, hwnd: HWND) {
        let (mut key, mut alpha, mut flags) = (0u32, 0u8, 0u32);
        let layered = ex_style(hwnd) & WS_EX_LAYERED != 0;
        // SAFETY: Указатели Win32 ведут к трём локальным выходным значениям.
        // Результаты читаются только после успешного GetLayeredWindowAttributes.
        if layered
            && unsafe { GetLayeredWindowAttributes(hwnd, &mut key, &mut alpha, &mut flags) } != 0
            && flags & LWA_ALPHA != 0
            && alpha == glass::HIDDEN_ALPHA
        {
            glass::restore_real(hwnd, true);
        }
    }

    /// Форма панели для наложения: те же острова и радиус, что у области окна.
    fn glass_target(&self, hwnd: HWND) -> glass::TargetSpec {
        let mask = self
            .touched
            .get(&(hwnd as isize))
            .and_then(|touched| touched.shape.as_ref())
            .map(|applied| glass::Mask {
                // Область окна включает правый и нижний край острова.
                islands: applied
                    .plan
                    .islands
                    .iter()
                    .map(|rect| IRect::new(rect.left, rect.top, rect.right + 1, rect.bottom + 1))
                    .collect(),
                radius: applied.plan.radius,
            })
            .unwrap_or_default();
        glass::TargetSpec {
            hwnd: hwnd as isize,
            mask,
        }
    }

    /// Явный сброс по просьбе пользователя: снимает слой и акцент у всех окон
    /// поверхности, даже если их изменил прошлый запуск Такта, не успевший вернуть
    /// состояние (например, процесс завершили в диспетчере задач).
    pub fn force_reset(&mut self, kind: Kind, classes: &Classes) {
        if kind == Kind::Taskbar {
            self.glass.stop();
        }
        self.release(kind);
        let scan = scan(classes);
        if kind == Kind::Explorer {
            self.backdrop.force_reset(&scan.explorer);
        }
        let windows: Vec<HWND> = match kind {
            Kind::Explorer => scan.explorer,
            Kind::Taskbar => scan.primary.into_iter().chain(scan.secondary).collect(),
        };
        for hwnd in windows {
            if kind == Kind::Taskbar {
                set_accent(hwnd, 0, 0);
                // Прошлый запуск мог оставить область и увеличенный размер окна.
                let source = self.strip_source.unwrap_or(real_strip);
                match source(hwnd) {
                    Some((_, strip, _)) => shape::reset(hwnd, strip),
                    None => unsafe {
                        SetWindowRgn(hwnd, std::ptr::null_mut(), 1);
                    },
                }
            }
            let style = ex_style(hwnd);
            if style & WS_EX_LAYERED != 0 {
                set_ex_style(hwnd, style & !WS_EX_LAYERED);
            }
        }
    }

    /// Возвращает все изменённые окна в исходное состояние.
    pub fn restore_all(&mut self) {
        let handles: Vec<isize> = self.touched.keys().copied().collect();
        for handle in handles {
            self.restore(handle);
        }
        self.backdrop.restore_all();
        self.glass.stop();
        self.stats = Stats::default();
    }

    fn release(&mut self, kind: Kind) {
        let handles: Vec<isize> = self
            .touched
            .iter()
            .filter(|(_, touched)| touched.kind == kind)
            .map(|(&handle, _)| handle)
            .collect();
        for handle in handles {
            self.restore(handle);
        }
    }

    fn restore(&mut self, handle: isize) {
        let Some(touched) = self.touched.remove(&handle) else {
            return;
        };
        let hwnd = handle as HWND;
        if unsafe { IsWindow(hwnd) } == 0 {
            return;
        }
        if touched.tint.is_some() {
            set_accent(hwnd, 0, 0);
        }
        if let Some(applied) = &touched.shape {
            shape::reset(hwnd, applied.original);
        }
        if touched.layered_added {
            set_ex_style(hwnd, ex_style(hwnd) & !WS_EX_LAYERED);
        }
    }

    /// Забывает окно, если с ним больше нечего возвращать.
    fn prune(&mut self, handle: isize) {
        let idle = self.touched.get(&handle).is_some_and(|touched| {
            !touched.layered_added
                && touched.tint.is_none()
                && touched.shape.is_none()
                && !touched.failed
        });
        if idle {
            self.touched.remove(&handle);
        }
    }

    /// Границы значков панели с кэшем на полсекунды. `None`, если UI Automation не помогла.
    fn items_for(&mut self, hwnd: HWND) -> Option<Vec<uia::Item>> {
        let handle = hwnd as isize;
        if let Some((read_at, items)) = self.items.get(&handle)
            && read_at.elapsed() < ITEMS_TTL
        {
            return items.clone();
        }
        let items = match self.items_source {
            Some(source) => source(hwnd),
            None => {
                if self.probe.is_none() && !self.probe_unavailable {
                    self.probe = uia::Probe::new();
                    self.probe_unavailable = self.probe.is_none();
                }
                self.probe.as_ref().and_then(|probe| probe.items(handle))
            }
        };
        self.items.insert(handle, (Instant::now(), items.clone()));
        items
    }

    /// Применяет или снимает форму панели. `true`, если форма сейчас выставлена.
    fn set_shape(&mut self, hwnd: HWND, wanted: Option<&shape::Shape>) -> bool {
        let handle = hwnd as isize;
        let active = wanted.filter(|shape| !shape.is_noop());
        let geometry = active.and_then(|_| (self.strip_source.unwrap_or(real_strip))(hwnd));
        let (Some(config), Some((edge, strip, scale))) = (active, geometry) else {
            // Форма выключена, либо панель в автоскрытии или стоит сбоку: возвращаем как было.
            if let Some(applied) = self
                .touched
                .get_mut(&handle)
                .and_then(|touched| touched.shape.take())
            {
                shape::reset(hwnd, applied.original);
            }
            self.prune(handle);
            return false;
        };
        let items = if config.mode == shape::Mode::Dock {
            self.items_for(hwnd)
        } else {
            None
        };
        let plan = shape::plan(strip, edge, config, scale, items.as_deref());
        let previous = self
            .touched
            .get(&handle)
            .and_then(|touched| touched.shape.as_ref());
        match shape::apply(hwnd, &plan, strip, previous) {
            Some(applied) => {
                let entry = self.touched.entry(handle).or_insert(Touched {
                    kind: Kind::Taskbar,
                    layered_added: false,
                    alpha: 255,
                    tint: None,
                    tint_tick: 0,
                    shape: None,
                    failed: false,
                });
                entry.shape = Some(applied);
                true
            }
            None => false,
        }
    }

    /// Выставляет общую непрозрачность окна. `true`, если окно в нужном состоянии.
    fn set_alpha(&mut self, hwnd: HWND, kind: Kind, percent: u8) -> bool {
        let handle = hwnd as isize;
        let style = ex_style(hwnd);
        let had_layer = style & WS_EX_LAYERED != 0;
        if percent >= 100 {
            if let Some(touched) = self.touched.get_mut(&handle) {
                if touched.layered_added {
                    set_ex_style(hwnd, style & !WS_EX_LAYERED);
                    touched.layered_added = false;
                }
                touched.alpha = 255;
                self.prune(handle);
            }
            return true;
        }
        let alpha = to_alpha(percent);
        let known = self.touched.get(&handle);
        match known {
            Some(touched) if touched.failed => return false,
            Some(touched) if touched.alpha == alpha && had_layer => return true,
            // Слой уже занят другой программой: не вмешиваемся.
            None if had_layer => return false,
            Some(touched) if !touched.layered_added && had_layer => return false,
            _ => {}
        }
        if !had_layer {
            set_ex_style(hwnd, style | WS_EX_LAYERED);
        }
        // SAFETY: HWND и параметры альфы передаются по значению. Здесь слой уже
        // принадлежит движку либо только что запрошен, а результат Win32 проверяется.
        let applied = unsafe { SetLayeredWindowAttributes(hwnd, 0, alpha, LWA_ALPHA) } != 0;
        if !applied {
            if !had_layer {
                set_ex_style(hwnd, style);
            }
            self.touched.insert(
                handle,
                Touched {
                    kind,
                    layered_added: false,
                    alpha: 255,
                    tint: None,
                    tint_tick: 0,
                    shape: None,
                    failed: true,
                },
            );
            return false;
        }
        let entry = self.touched.entry(handle).or_insert(Touched {
            kind,
            layered_added: false,
            alpha,
            tint: None,
            tint_tick: 0,
            shape: None,
            failed: false,
        });
        entry.layered_added |= !had_layer;
        entry.alpha = alpha;
        true
    }

    fn set_tint(&mut self, hwnd: HWND, kind: Kind, tint: Tint, rgb: u32, strength: u8) {
        let handle = hwnd as isize;
        let wanted = match tint {
            Tint::Off => None,
            _ if strength == 0 => None,
            Tint::Gradient => Some((1, abgr(rgb, strength))),
            Tint::Acrylic => Some((4, abgr(rgb, strength))),
        };
        let current = self.touched.get(&handle);
        let applied = current.and_then(|touched| touched.tint);
        let fresh = current.is_some_and(|touched| self.tick - touched.tint_tick < TINT_HEARTBEAT);
        if applied == wanted && (wanted.is_none() || fresh) {
            return;
        }
        match wanted {
            Some((state, color)) => {
                if set_accent(hwnd, state, color) {
                    let entry = self.touched.entry(handle).or_insert(Touched {
                        kind,
                        layered_added: false,
                        alpha: 255,
                        tint: None,
                        tint_tick: 0,
                        shape: None,
                        failed: false,
                    });
                    entry.tint = wanted;
                    entry.tint_tick = self.tick;
                }
            }
            None => {
                if applied.is_some() {
                    set_accent(hwnd, 0, 0);
                    if let Some(touched) = self.touched.get_mut(&handle) {
                        touched.tint = None;
                    }
                    self.prune(handle);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;

    static NEXT_CLASS: AtomicU32 = AtomicU32::new(0);

    /// Набор уникальных классов, чтобы параллельные тесты не пересекались и не трогали
    /// настоящий Проводник и панель задач.
    struct TestClasses {
        explorer: &'static str,
        tray: &'static str,
        secondary: &'static str,
    }

    fn leak(name: String) -> &'static str {
        Box::leak(name.into_boxed_str())
    }

    fn test_classes() -> TestClasses {
        let id = NEXT_CLASS.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        TestClasses {
            explorer: leak(format!("TaktTestCabinet_{pid}_{id}")),
            tray: leak(format!("TaktTestTray_{pid}_{id}")),
            secondary: leak(format!("TaktTestSecondary_{pid}_{id}")),
        }
    }

    impl TestClasses {
        fn classes(&self) -> Classes {
            Classes {
                explorer: self.explorer,
                tray: self.tray,
                secondary: self.secondary,
            }
        }
    }

    struct TestWindow(HWND);

    impl Drop for TestWindow {
        fn drop(&mut self) {
            unsafe { DestroyWindow(self.0) };
        }
    }

    fn window(class: &str, extra_style: u32) -> TestWindow {
        let name: Vec<u16> = class.encode_utf16().chain([0]).collect();
        unsafe {
            let instance = GetModuleHandleW(std::ptr::null());
            let window_class = WNDCLASSW {
                hInstance: instance,
                lpszClassName: name.as_ptr(),
                lpfnWndProc: Some(DefWindowProcW),
                ..std::mem::zeroed()
            };
            RegisterClassW(&window_class);
            let hwnd = CreateWindowExW(
                WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | extra_style,
                name.as_ptr(),
                name.as_ptr(),
                WS_POPUP | WS_VISIBLE,
                -4000,
                -4000,
                60,
                60,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                instance,
                std::ptr::null(),
            );
            assert!(!hwnd.is_null(), "тестовое окно не создано");
            TestWindow(hwnd)
        }
    }

    fn alpha_of(hwnd: HWND) -> Option<u8> {
        let (mut key, mut alpha, mut flags) = (0u32, 0u8, 0u32);
        (unsafe { GetLayeredWindowAttributes(hwnd, &mut key, &mut alpha, &mut flags) } != 0)
            .then_some(alpha)
    }

    #[test]
    fn explorer_windows_get_inactive_opacity_and_are_restored() {
        let names = test_classes();
        let classes = names.classes();
        let target = window(names.explorer, 0);
        let mut cfg = Effects::default();
        cfg.explorer.enabled = true;
        cfg.explorer.inactive = 60;
        let mut engine = Engine::default();

        engine.tick(&cfg, &classes);
        assert_eq!(alpha_of(target.0), Some(153));
        assert_eq!(engine.stats().explorer_found, 1);
        assert_eq!(engine.stats().explorer_applied, 1);

        cfg.explorer.inactive = 40;
        engine.tick(&cfg, &classes);
        assert_eq!(alpha_of(target.0), Some(102));

        cfg.explorer.enabled = false;
        engine.tick(&cfg, &classes);
        assert_eq!(
            ex_style(target.0) & WS_EX_LAYERED,
            0,
            "слой должен сниматься"
        );
        assert_eq!(engine.touched_count(), 0);
    }

    #[test]
    fn full_opacity_does_not_leave_a_layer_behind() {
        let names = test_classes();
        let classes = names.classes();
        let target = window(names.explorer, 0);
        let mut cfg = Effects::default();
        cfg.explorer.enabled = true;
        cfg.explorer.inactive = 100;
        let mut engine = Engine::default();
        engine.tick(&cfg, &classes);
        assert_eq!(ex_style(target.0) & WS_EX_LAYERED, 0);
        assert_eq!(engine.touched_count(), 0);

        cfg.explorer.inactive = 50;
        engine.tick(&cfg, &classes);
        assert_ne!(ex_style(target.0) & WS_EX_LAYERED, 0);
        cfg.explorer.inactive = 100;
        engine.tick(&cfg, &classes);
        assert_eq!(ex_style(target.0) & WS_EX_LAYERED, 0);
        assert_eq!(engine.touched_count(), 0);
    }

    #[test]
    fn a_layer_owned_by_another_program_is_never_touched() {
        let names = test_classes();
        let classes = names.classes();
        let foreign = window(names.explorer, WS_EX_LAYERED);
        assert!(unsafe { SetLayeredWindowAttributes(foreign.0, 0, 200, LWA_ALPHA) } != 0);
        let mut cfg = Effects::default();
        cfg.explorer.enabled = true;
        cfg.explorer.inactive = 30;
        let mut engine = Engine::default();

        engine.tick(&cfg, &classes);
        assert_eq!(alpha_of(foreign.0), Some(200));
        assert_eq!(engine.touched_count(), 0);

        cfg.explorer.enabled = false;
        engine.tick(&cfg, &classes);
        assert_ne!(
            ex_style(foreign.0) & WS_EX_LAYERED,
            0,
            "чужой слой должен остаться"
        );
        assert_eq!(alpha_of(foreign.0), Some(200));
    }

    #[test]
    fn taskbar_targets_select_primary_or_secondary_panels() {
        let names = test_classes();
        let classes = names.classes();
        let primary = window(names.tray, 0);
        let secondary = window(names.secondary, 0);
        let mut cfg = Effects::default();
        cfg.taskbar.enabled = true;
        cfg.taskbar.opacity = 50;
        cfg.taskbar.reveal_on_hover = false;
        let mut engine = Engine::default();

        engine.tick(&cfg, &classes);
        assert_eq!(alpha_of(primary.0), Some(127));
        assert_eq!(alpha_of(secondary.0), Some(127));
        assert_eq!(engine.stats().taskbars_found, 2);

        cfg.taskbar.targets = Targets::Primary;
        engine.tick(&cfg, &classes);
        assert_eq!(alpha_of(primary.0), Some(127));
        assert_eq!(
            ex_style(secondary.0) & WS_EX_LAYERED,
            0,
            "вторичная должна вернуться"
        );

        cfg.taskbar.targets = Targets::Secondary;
        engine.tick(&cfg, &classes);
        assert_eq!(ex_style(primary.0) & WS_EX_LAYERED, 0);
        assert_eq!(alpha_of(secondary.0), Some(127));

        engine.restore_all();
        assert_eq!(ex_style(secondary.0) & WS_EX_LAYERED, 0);
        assert_eq!(engine.touched_count(), 0);
    }

    #[test]
    fn taskbar_tint_is_sent_and_withdrawn() {
        let names = test_classes();
        let classes = names.classes();
        let primary = window(names.tray, 0);
        let mut cfg = Effects::default();
        cfg.taskbar.enabled = true;
        cfg.taskbar.opacity = 100;
        cfg.taskbar.reveal_on_hover = false;
        cfg.taskbar.tint = Tint::Gradient;
        cfg.taskbar.tint_color = 0x00ff_8000;
        cfg.taskbar.tint_strength = 50;
        let mut engine = Engine::default();

        engine.tick(&cfg, &classes);
        let touched = engine
            .touched
            .get(&(primary.0 as isize))
            .expect("оттенок записан");
        assert_eq!(touched.tint, Some((1, 0x7f00_80ff)));
        assert_eq!(
            ex_style(primary.0) & WS_EX_LAYERED,
            0,
            "при 100% слой не нужен"
        );

        cfg.taskbar.tint = Tint::Off;
        engine.tick(&cfg, &classes);
        assert_eq!(engine.touched_count(), 0);
    }

    #[test]
    fn explicit_reset_clears_leftovers_of_a_previous_run_on_one_surface_only() {
        let names = test_classes();
        let classes = names.classes();
        // Слой остался от прошлого запуска, который не успел вернуть окно.
        let tray = window(names.tray, WS_EX_LAYERED);
        assert!(unsafe { SetLayeredWindowAttributes(tray.0, 0, 60, LWA_ALPHA) } != 0);
        let explorer = window(names.explorer, WS_EX_LAYERED);
        assert!(unsafe { SetLayeredWindowAttributes(explorer.0, 0, 90, LWA_ALPHA) } != 0);

        let mut engine = Engine::default();
        engine.force_reset(Kind::Taskbar, &classes);
        assert_eq!(ex_style(tray.0) & WS_EX_LAYERED, 0, "панель сброшена");
        assert_ne!(
            ex_style(explorer.0) & WS_EX_LAYERED,
            0,
            "сброс панели не трогает Проводник"
        );
        engine.force_reset(Kind::Explorer, &classes);
        assert_eq!(ex_style(explorer.0) & WS_EX_LAYERED, 0);
    }

    /// Движок с подменённой геометрией: тесты не должны трогать настоящую панель.
    fn engine_with(strip: StripSource, items: Option<ItemsSource>) -> Engine {
        Engine {
            strip_source: Some(strip),
            items_source: items,
            ..Engine::default()
        }
    }

    fn fake_strip(_: HWND) -> Option<(shape::Edge, shape::Rect, f64)> {
        let original = shape::Rect {
            left: -5000,
            top: -5000,
            right: -4600,
            bottom: -4952,
        };
        Some((shape::Edge::Bottom, original, 1.0))
    }

    fn no_strip(_: HWND) -> Option<(shape::Edge, shape::Rect, f64)> {
        None
    }

    fn fake_items(_: HWND) -> Option<Vec<uia::Item>> {
        Some(vec![
            uia::Item {
                left: -4900,
                right: -4800,
                tray: false,
            },
            uia::Item {
                left: -4700,
                right: -4650,
                tray: true,
            },
        ])
    }

    fn region_box(hwnd: HWND) -> Option<(i32, i32, i32, i32)> {
        use windows_sys::Win32::Graphics::Gdi::{GetWindowRgnBox, NULLREGION};
        let mut bounds = RECT::default();
        (unsafe { GetWindowRgnBox(hwnd, &mut bounds) } > NULLREGION).then_some((
            bounds.left,
            bounds.top,
            bounds.right,
            bounds.bottom,
        ))
    }

    fn rect_of(hwnd: HWND) -> (i32, i32, i32, i32) {
        let mut bounds = RECT::default();
        unsafe { GetWindowRect(hwnd, &mut bounds) };
        (bounds.left, bounds.top, bounds.right, bounds.bottom)
    }

    #[test]
    fn taskbar_shape_is_applied_switched_and_fully_withdrawn() {
        let names = test_classes();
        let classes = names.classes();
        let tray = window(names.tray, 0);
        let mut engine = engine_with(fake_strip, Some(fake_items));
        let mut cfg = Effects::default();
        cfg.taskbar.shape = shape::Shape {
            enabled: true,
            mode: shape::Mode::Full,
            radius: 10,
            side_margin: 20,
            edge_gap: 6,
            dock_padding: 10,
            tray_island: true,
            ..shape::Shape::default()
        };

        engine.tick(&cfg, &classes);
        assert_eq!(
            rect_of(tray.0),
            (-5000, -5012, -4600, -4952),
            "окно выше на 2 × зазор"
        );
        assert_eq!(region_box(tray.0), Some((20, 6, 380, 54)));
        assert_eq!(engine.stats().taskbars_shaped, 1);
        assert_eq!(ex_style(tray.0) & WS_EX_LAYERED, 0, "форма не требует слоя");

        // «Док»: два острова вокруг значков и трея вместо одной плашки.
        cfg.taskbar.shape.mode = shape::Mode::Dock;
        engine.tick(&cfg, &classes);
        assert_eq!(
            region_box(tray.0),
            Some((90, 6, 360, 54)),
            "границы значков → из UI Automation"
        );

        // Выключили форму: окно и область вернулись, записей не осталось.
        cfg.taskbar.shape.enabled = false;
        engine.tick(&cfg, &classes);
        assert_eq!(rect_of(tray.0), (-5000, -5000, -4600, -4952));
        assert_eq!(region_box(tray.0), None);
        assert_eq!(engine.touched_count(), 0);
    }

    #[test]
    fn shape_and_opacity_work_together_and_each_is_withdrawn_alone() {
        let names = test_classes();
        let classes = names.classes();
        let tray = window(names.tray, 0);
        let mut engine = engine_with(fake_strip, None);
        let mut cfg = Effects::default();
        cfg.taskbar.enabled = true;
        cfg.taskbar.opacity = 50;
        cfg.taskbar.reveal_on_hover = false;
        cfg.taskbar.shape.enabled = true;
        engine.tick(&cfg, &classes);
        assert_eq!(alpha_of(tray.0), Some(127));
        assert!(region_box(tray.0).is_some());

        cfg.taskbar.enabled = false; // прозрачность выключена, форма остаётся
        engine.tick(&cfg, &classes);
        assert_eq!(ex_style(tray.0) & WS_EX_LAYERED, 0);
        assert!(region_box(tray.0).is_some());
        assert_eq!(engine.touched_count(), 1);

        engine.restore_all();
        assert_eq!(region_box(tray.0), None);
        assert_eq!(rect_of(tray.0), (-5000, -5000, -4600, -4952));
    }

    #[test]
    fn a_taskbar_that_cannot_be_shaped_is_left_alone() {
        // Автоскрытие или вертикальная панель: рабочая область не даёт полосу.
        let names = test_classes();
        let classes = names.classes();
        let tray = window(names.tray, 0);
        let before = rect_of(tray.0);
        let mut engine = engine_with(no_strip, None);
        let mut cfg = Effects::default();
        cfg.taskbar.shape.enabled = true;
        engine.tick(&cfg, &classes);
        assert_eq!(rect_of(tray.0), before);
        assert_eq!(region_box(tray.0), None);
        assert_eq!(engine.touched_count(), 0);
        assert_eq!(engine.stats().taskbars_shaped, 0);
    }

    #[test]
    fn explicit_reset_removes_a_shape_left_by_a_previous_run() {
        let names = test_classes();
        let classes = names.classes();
        let tray = window(names.tray, 0);
        let mut first = engine_with(fake_strip, None);
        let mut cfg = Effects::default();
        cfg.taskbar.shape.enabled = true;
        first.tick(&cfg, &classes);
        assert!(region_box(tray.0).is_some());
        drop(first); // как будто процесс завершили, не вернув окно

        let mut second = engine_with(fake_strip, None);
        second.force_reset(Kind::Taskbar, &classes);
        assert_eq!(region_box(tray.0), None);
        assert_eq!(rect_of(tray.0), (-5000, -5000, -4600, -4952));
    }

    #[test]
    fn dead_windows_are_forgotten() {
        let names = test_classes();
        let classes = names.classes();
        let target = window(names.explorer, 0);
        let mut cfg = Effects::default();
        cfg.explorer.enabled = true;
        cfg.explorer.inactive = 50;
        let mut engine = Engine::default();
        engine.tick(&cfg, &classes);
        assert_eq!(engine.touched_count(), 1);
        drop(target);
        engine.tick(&cfg, &classes);
        assert_eq!(engine.touched_count(), 0);
    }

    #[test]
    fn colour_and_opacity_conversions_are_exact() {
        assert_eq!(to_alpha(100), 255);
        assert_eq!(to_alpha(50), 127);
        assert_eq!(to_alpha(20), 51);
        assert_eq!(abgr(0x0011_2233, 100), 0xff33_2211);
        assert_eq!(abgr(0x0011_2233, 0), 0x0033_2211);
    }

    #[test]
    fn settings_are_clamped_and_unknown_versions_rejected() {
        let mut cfg = Effects::default();
        cfg.explorer.active = 3;
        cfg.taskbar.opacity = 250;
        cfg.taskbar.tint_strength = 200;
        cfg.taskbar.tint_color = 0xff12_3456;
        cfg.sanitize();
        assert_eq!(cfg.explorer.active, MIN_OPACITY);
        assert_eq!(cfg.taskbar.opacity, 100);
        assert_eq!(cfg.taskbar.tint_strength, 100);
        assert_eq!(cfg.taskbar.tint_color, 0x0012_3456);

        let json = serde_json::to_vec(&cfg).unwrap();
        assert_eq!(Effects::parse(&json).unwrap(), cfg);
        // Частичный файл доукомплектовывается значениями по умолчанию.
        let partial = Effects::parse(br#"{"explorer":{"enabled":true}}"#).unwrap();
        assert!(partial.explorer.enabled);
        assert_eq!(partial.explorer.active, 90);
        assert!(Effects::parse(br#"{"version":2}"#).is_err());
        assert!(Effects::parse(br#"{"unknown":1}"#).is_err());
    }

    #[test]
    fn an_own_taskbar_background_runs_the_overlay_worker_and_stops_with_it() {
        let names = test_classes();
        let classes = names.classes();
        let tray = window(names.tray, 0);
        let mut engine = engine_with(no_strip, None);
        let mut cfg = Effects::default();
        cfg.taskbar.background.enabled = true;
        assert!(cfg.active(), "фон панели включает движок");

        engine.tick(&cfg, &classes);
        assert!(engine.glass_active(), "поток наложений запущен");
        // Свой фон заменяет прозрачность панели целиком: слоя на панели нет.
        assert_eq!(ex_style(tray.0) & WS_EX_LAYERED, 0);

        cfg.taskbar.background.enabled = false;
        engine.tick(&cfg, &classes);
        assert!(!engine.glass_active(), "без фона поток остановлен");
        assert_eq!(ex_style(tray.0) & WS_EX_LAYERED, 0, "панель не тронута");
    }

    #[test]
    fn a_menu_background_alone_keeps_the_worker_running() {
        let names = test_classes();
        let classes = names.classes();
        let mut engine = engine_with(no_strip, None);
        let mut cfg = Effects::default();
        cfg.menu_background.enabled = true;
        assert!(cfg.active());
        engine.tick(&cfg, &classes);
        assert!(engine.glass_active());
        engine.restore_all();
        assert!(!engine.glass_active(), "выход возвращает всё");
    }

    #[test]
    fn background_settings_round_trip_and_old_files_still_load() {
        let mut cfg = Effects::default();
        cfg.taskbar.background.enabled = true;
        cfg.taskbar.background.see_through = 200;
        cfg.taskbar.background.blur_behind = true;
        cfg.menu_background.enabled = true;
        cfg.menu_background.dim = 250;
        cfg.taskbar.shape.inset_top = 90;
        cfg.taskbar.shape.side_shift = -5000;
        cfg.sanitize();
        assert_eq!(
            cfg.taskbar.background.see_through,
            backdrop::Settings::MAX_SEE_THROUGH,
            "прозрачность фона ограничена: на 100% фона не видно"
        );
        assert_eq!(cfg.menu_background.dim, 100);
        assert_eq!(cfg.taskbar.shape.inset_top, shape::Shape::MAX_INSET);
        assert_eq!(cfg.taskbar.shape.side_shift, -shape::Shape::MAX_SHIFT);
        let json = serde_json::to_vec(&cfg).unwrap();
        assert_eq!(Effects::parse(&json).unwrap(), cfg);

        // Файл, записанный до появления фона панели и меню.
        let old = Effects::parse(
            br#"{"version":1,"taskbar":{"enabled":true,"shape":{"enabled":true}},"background":true}"#,
        )
        .unwrap();
        assert!(!old.taskbar.background.enabled);
        assert!(!old.menu_background.enabled);
        assert_eq!(old.taskbar.shape.inset_top, 0);
    }
}
