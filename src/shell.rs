use crate::{profiles, reg, system};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io;
use std::mem::size_of;
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU8, Ordering};

use windows_sys::Win32::Devices::Display::*;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Graphics::Dwm::{DWMWA_EXTENDED_FRAME_BOUNDS, DwmGetWindowAttribute};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::Registry::*;
use windows_sys::Win32::UI::HiDpi::{GetDpiForMonitor, MDT_EFFECTIVE_DPI};
use windows_sys::Win32::UI::Shell::{
    ABM_GETSTATE, ABM_GETTASKBARPOS, ABM_SETSTATE, ABS_AUTOHIDE, APPBARDATA, SHAppBarMessage,
};
use windows_sys::Win32::UI::WindowsAndMessaging::*;
use windows_sys::core::w;

const EXPLORER_ADV_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced";
const SEARCH_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Search";
const VERB_OWNER: &str = "Takt/SystemStudio/ShellVerb/v1";
const VERB_PREFIX: &str = "TaktVerb_";

/// HWND_BROADCAST может ждать каждое занятое окно по отдельности. Записи и
/// проверка реестра остаются последовательными. В фоне только уведомление,
/// причём на время текущей рассылки достаточно одного следующего запроса.
#[derive(Default)]
struct TrayRefresh(AtomicU8);

impl TrayRefresh {
    const IDLE: u8 = 0;
    const SENDING: u8 = 1;
    const PENDING: u8 = 2;

    fn request(&self) -> bool {
        self.0.swap(Self::PENDING, Ordering::AcqRel) == Self::IDLE
    }

    fn deliver(&self, mut broadcast: impl FnMut()) {
        loop {
            self.0.swap(Self::SENDING, Ordering::AcqRel);
            broadcast();
            if self
                .0
                .compare_exchange(
                    Self::SENDING,
                    Self::IDLE,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                return;
            }
        }
    }
}

fn refresh_tray() {
    static REFRESH: TrayRefresh = TrayRefresh(AtomicU8::new(TrayRefresh::IDLE));
    let send = || REFRESH.deliver(|| system::broadcast_setting_change("TraySettings"));
    if REFRESH.request()
        && std::thread::Builder::new()
            .name("takt-tray-refresh".into())
            .spawn(send)
            .is_err()
    {
        // Если Windows не смогла создать поток, сохраняем доставку изменений.
        send();
    }
}

fn taskbar_data() -> io::Result<APPBARDATA> {
    let hwnd = unsafe { FindWindowW(w!("Shell_TrayWnd"), null()) };
    if hwnd.is_null() {
        return Err(io::Error::other("Штатная панель задач недоступна."));
    }
    Ok(APPBARDATA {
        cbSize: size_of::<APPBARDATA>() as u32,
        hWnd: hwnd,
        ..APPBARDATA::default()
    })
}

pub(crate) fn auto_hide() -> io::Result<bool> {
    Ok(unsafe { SHAppBarMessage(ABM_GETSTATE, &mut taskbar_data()?) } & ABS_AUTOHIDE as usize != 0)
}

pub(crate) fn set_auto_hide(enabled: bool) -> io::Result<()> {
    let mut data = taskbar_data()?;
    let state = unsafe { SHAppBarMessage(ABM_GETSTATE, &mut data) };
    let state = if enabled {
        state | ABS_AUTOHIDE as usize
    } else {
        state & !(ABS_AUTOHIDE as usize)
    };
    data.lParam = state as isize;
    unsafe { SHAppBarMessage(ABM_SETSTATE, &mut data) };
    if auto_hide()? != enabled {
        return Err(io::Error::other(
            "Windows не подтвердила автоскрытие панели задач.",
        ));
    }
    Ok(())
}

pub(crate) fn taskbar_rect() -> Option<(i32, i32, i32, i32, u32)> {
    let mut data = taskbar_data().ok()?;
    let ok = unsafe { SHAppBarMessage(ABM_GETTASKBARPOS, &mut data) };
    if ok == 0 {
        return None;
    }
    Some((
        data.rc.left,
        data.rc.top,
        data.rc.right - data.rc.left,
        data.rc.bottom - data.rc.top,
        data.uEdge,
    ))
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct WindowsBuild {
    pub display_version: String,
    pub build: u32,
    pub ubr: u32,
}

impl WindowsBuild {
    pub fn label(&self) -> String {
        if self.build == 0 {
            "Windows".into()
        } else if self.display_version.is_empty() {
            format!("Windows · сборка {}.{}", self.build, self.ubr)
        } else {
            format!(
                "Windows 11 {} · сборка {}.{}",
                self.display_version, self.build, self.ubr
            )
        }
    }
}

fn read_hklm_string(subkey: &str, name: &str) -> Option<String> {
    let mut handle = null_mut();
    let opened = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            system::wide(subkey).as_ptr(),
            0,
            KEY_QUERY_VALUE | KEY_WOW64_64KEY,
            &mut handle,
        )
    };
    if opened != ERROR_SUCCESS {
        return None;
    }
    let mut kind = 0u32;
    let mut buf = [0u16; 256];
    let mut bytes = (buf.len() * 2) as u32;
    let code = unsafe {
        let res = RegQueryValueExW(
            handle,
            system::wide(name).as_ptr(),
            null(),
            &mut kind,
            buf.as_mut_ptr().cast(),
            &mut bytes,
        );
        RegCloseKey(handle);
        res
    };
    if code != ERROR_SUCCESS || !matches!(kind, REG_SZ | REG_EXPAND_SZ) {
        return None;
    }
    let count = (bytes as usize / 2).min(buf.len());
    Some(from_wide(&buf[..count]))
}

fn read_hklm_dword(subkey: &str, name: &str) -> Option<u32> {
    let mut handle = null_mut();
    let opened = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            system::wide(subkey).as_ptr(),
            0,
            KEY_QUERY_VALUE | KEY_WOW64_64KEY,
            &mut handle,
        )
    };
    if opened != ERROR_SUCCESS {
        return None;
    }
    let mut kind = 0u32;
    let mut value = 0u32;
    let mut size = size_of::<u32>() as u32;
    let code = unsafe {
        let res = RegQueryValueExW(
            handle,
            system::wide(name).as_ptr(),
            null(),
            &mut kind,
            (&mut value as *mut u32).cast(),
            &mut size,
        );
        RegCloseKey(handle);
        res
    };
    (code == ERROR_SUCCESS && kind == REG_DWORD && size == size_of::<u32>() as u32).then_some(value)
}

pub(crate) fn windows_build() -> WindowsBuild {
    let key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let display_version = read_hklm_string(key, "DisplayVersion").unwrap_or_default();
    let build = read_hklm_string(key, "CurrentBuildNumber")
        .and_then(|value| value.parse::<u32>().ok())
        .unwrap_or(0);
    let ubr = read_hklm_dword(key, "UBR").unwrap_or(0);
    WindowsBuild {
        display_version,
        build,
        ubr,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CapabilityStatus {
    Available,
    Research,
}

#[derive(Clone, Debug)]
pub(crate) struct CapabilityItem {
    pub surface: &'static str,
    pub title: &'static str,
    pub status: CapabilityStatus,
    pub reason: String,
}

#[derive(Clone, Debug)]
pub(crate) struct ShellInventory {
    pub build: WindowsBuild,
    pub capabilities: Vec<CapabilityItem>,
}

/// Inventories available vs research-only Windows shell capabilities without modifying the OS.
pub(crate) fn inventory() -> ShellInventory {
    let build = windows_build();
    let taskbar_ok = taskbar_rect().is_some();

    let capabilities = vec![
        CapabilityItem {
            surface: "Проводник и панель задач",
            title: "Стилизация WinUI 3 / UWP XAML и UxTheme-перехваты (takt_tap.dll)",
            status: CapabilityStatus::Available,
            reason: "Перехваты Delay-Load IAT UxTheme.dll, сабклассинг SysHeader32/ScrollBar/SysTreeView32 и XAML Diagnostics правят вкладки, Command Bar, колонки и скроллбары."
                .into(),
        },
        CapabilityItem {
            surface: "Панель задач",
            title: "Автоскрытие и кнопки панели",
            status: if taskbar_ok {
                CapabilityStatus::Available
            } else {
                CapabilityStatus::Research
            },
            reason: if taskbar_ok {
                "SHAppBarMessage и параметры HKCU Explorer\\Advanced доступны.".into()
            } else {
                "Shell_TrayWnd не обнаружен в текущей сессии.".into()
            },
        },
        CapabilityItem {
            surface: "Оболочка и темы",
            title: "Прозрачность, анимации и компактный Проводник",
            status: CapabilityStatus::Available,
            reason: "SystemParametersInfo, EnableTransparency и UseCompactMode подтверждены."
                .into(),
        },
        CapabilityItem {
            surface: "Контекстное меню",
            title: "Свои команды, скрытие пунктов, классическое меню",
            status: CapabilityStatus::Available,
            reason: "HKCU\\Software\\Classes и Shell Extensions\\Blocked работают без прав администратора."
                .into(),
        },
        CapabilityItem {
            surface: "Проводник",
            title: "Прозрачность окон (активных и неактивных)",
            status: CapabilityStatus::Available,
            reason: "Слой WS_EX_LAYERED подтверждён на окнах CabinetWClass; действует, пока работает Такт."
                .into(),
        },
        CapabilityItem {
            surface: "Панель задач",
            title: "Прозрачность панели целиком и цветовой оттенок",
            status: CapabilityStatus::Available,
            reason: "Слой и SetWindowCompositionAttribute подтверждены на обеих панелях; оттенок приглушён XAML-заливкой."
                .into(),
        },
        CapabilityItem {
            surface: "Дисплеи",
            title: "Профили мониторов по пути устройства",
            status: CapabilityStatus::Available,
            reason: "QueryDisplayConfig и GetDpiForMonitor дают путь, масштаб и частоту.".into(),
        },
        CapabilityItem {
            surface: "Панель задач",
            title: "Форма: скругление, зазор, обрезка, сдвиг и док по значкам",
            status: CapabilityStatus::Available,
            reason: "SetWindowRgn обрезает видимую часть панели и пропускает клики сквозь вырезанное; подтверждено на сборке 28000."
                .into(),
        },
        CapabilityItem {
            surface: "Панель задач",
            title: "Свой фон: картинка, GIF, размытие, прозрачность только фона",
            status: CapabilityStatus::Available,
            reason: "Содержимое панели снимает Windows Graphics Capture, заливка вычитается, а поверх идёт окно-наложение; значки остаются чёткими."
                .into(),
        },
        CapabilityItem {
            surface: "Проводник",
            title: "Свой фон окон: цвет, картинка, GIF, размытие, прозрачность",
            status: CapabilityStatus::Available,
            reason: "Прозрачные области окна показывают подложку Такта; takt_tap.dll также стилизует вкладки, Command Bar, колонки и скроллбары."
                .into(),
        },
        CapabilityItem {
            surface: "Контекстное меню",
            title: "Свой фон современных и классических меню",
            status: CapabilityStatus::Available,
            reason: "Окна классических (#32768) и современных меню Windows 11 (PopupWindowSiteBridge, Xaml_WindowedPopupClass) снимаются так же, как панель; меню самого Такта не затрагиваются."
                .into(),
        },
        CapabilityItem {
            surface: "Параметры панели",
            title: "положение панели (сверху, сбоку) и её ширина",
            status: CapabilityStatus::Research,
            reason: "Проводник возвращает окну панели ширину и положение; штатное положение меняется только в параметрах Windows."
                .into(),
        },
        CapabilityItem {
            surface: "Современное ПКМ",
            title: "свои команды на верхнем уровне современного меню (IExplorerCommand)",
            status: CapabilityStatus::Research,
            reason: "нужна идентичность пакета (MSIX/sparse); свой фон и скрытие пунктов работают."
                .into(),
        },
    ];

    ShellInventory {
        build,
        capabilities,
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Monitor {
    pub name: String,
    pub device: String,
    pub device_path: String,
    pub primary: bool,
    pub width: i32,
    pub height: i32,
    pub scale_percent: u32,
    pub refresh_hz: Option<f64>,
}

fn from_wide(text: &[u16]) -> String {
    let end = text
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(text.len());
    String::from_utf16_lossy(&text[..end])
}

struct DisplayDetails {
    name: String,
    device_path: String,
    hz: f64,
}

fn display_names() -> HashMap<String, DisplayDetails> {
    let flag = QDC_ONLY_ACTIVE_PATHS;
    let mut result: HashMap<String, DisplayDetails> = HashMap::new();
    for _ in 0..3 {
        let (mut path_count, mut mode_count) = (0, 0);
        if unsafe { GetDisplayConfigBufferSizes(flag, &mut path_count, &mut mode_count) }
            != ERROR_SUCCESS
        {
            break;
        }
        let mut paths = vec![DISPLAYCONFIG_PATH_INFO::default(); path_count as usize];
        let mut modes = vec![DISPLAYCONFIG_MODE_INFO::default(); mode_count as usize];
        let status = unsafe {
            QueryDisplayConfig(
                flag,
                &mut path_count,
                paths.as_mut_ptr(),
                &mut mode_count,
                modes.as_mut_ptr(),
                null_mut(),
            )
        };
        if status == ERROR_INSUFFICIENT_BUFFER {
            continue;
        }
        if status != ERROR_SUCCESS {
            break;
        }
        for path in paths.iter().take(path_count as usize) {
            let mut source = DISPLAYCONFIG_SOURCE_DEVICE_NAME {
                header: DISPLAYCONFIG_DEVICE_INFO_HEADER {
                    r#type: DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME,
                    size: size_of::<DISPLAYCONFIG_SOURCE_DEVICE_NAME>() as u32,
                    adapterId: path.sourceInfo.adapterId,
                    id: path.sourceInfo.id,
                },
                ..Default::default()
            };
            let mut target = DISPLAYCONFIG_TARGET_DEVICE_NAME {
                header: DISPLAYCONFIG_DEVICE_INFO_HEADER {
                    r#type: DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_NAME,
                    size: size_of::<DISPLAYCONFIG_TARGET_DEVICE_NAME>() as u32,
                    adapterId: path.targetInfo.adapterId,
                    id: path.targetInfo.id,
                },
                ..Default::default()
            };
            if unsafe { DisplayConfigGetDeviceInfo(&mut source.header) } == 0
                && unsafe { DisplayConfigGetDeviceInfo(&mut target.header) } == 0
            {
                let rate = path.targetInfo.refreshRate;
                let hz = f64::from(rate.Numerator) / f64::from(rate.Denominator.max(1));
                let name = from_wide(&target.monitorFriendlyDeviceName);
                let device_path = from_wide(&target.monitorDevicePath);
                result
                    .entry(from_wide(&source.viewGdiDeviceName))
                    .and_modify(|entry| {
                        if !name.is_empty() && entry.name != name {
                            entry.name.push_str(" / ");
                            entry.name.push_str(&name);
                        }
                        if entry.device_path.is_empty() && !device_path.is_empty() {
                            entry.device_path.clone_from(&device_path);
                        }
                    })
                    .or_insert(DisplayDetails {
                        name,
                        device_path,
                        hz,
                    });
            }
        }
        break;
    }
    result
}

unsafe extern "system" fn collect_monitor(
    handle: HMONITOR,
    _: HDC,
    _: *mut RECT,
    param: LPARAM,
) -> i32 {
    let mut info = MONITORINFOEXW::default();
    info.monitorInfo.cbSize = size_of::<MONITORINFOEXW>() as u32;
    if unsafe { GetMonitorInfoW(handle, &mut info.monitorInfo) } != 0 {
        let monitors = unsafe { &mut *(param as *mut Vec<Monitor>) };
        let rect = info.monitorInfo.rcMonitor;
        let (mut dpi_x, mut dpi_y) = (96u32, 96u32);
        let scale_percent =
            if unsafe { GetDpiForMonitor(handle, MDT_EFFECTIVE_DPI, &mut dpi_x, &mut dpi_y) } >= 0
                && dpi_x >= 96
            {
                (dpi_x * 100 + 48) / 96
            } else {
                100
            };
        monitors.push(Monitor {
            name: String::new(),
            device: from_wide(&info.szDevice),
            device_path: String::new(),
            primary: info.monitorInfo.dwFlags & MONITORINFOF_PRIMARY != 0,
            width: rect.right - rect.left,
            height: rect.bottom - rect.top,
            scale_percent,
            refresh_hz: None,
        });
    }
    1
}

pub(crate) fn monitors() -> io::Result<Vec<Monitor>> {
    let mut monitors: Vec<Monitor> = Vec::new();
    if unsafe {
        EnumDisplayMonitors(
            null_mut(),
            null(),
            Some(collect_monitor),
            (&mut monitors as *mut Vec<Monitor>) as LPARAM,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let names = display_names();
    for monitor in &mut monitors {
        if let Some(details) = names.get(&monitor.device) {
            monitor.name.clone_from(&details.name);
            monitor.device_path.clone_from(&details.device_path);
            monitor.refresh_hz = (details.hz > 0.0).then_some(details.hz);
        }
        if monitor.name.is_empty() {
            monitor.name = monitor.device.trim_start_matches(r"\\.\").to_owned();
        }
        if monitor.device_path.is_empty() {
            monitor.device_path.clone_from(&monitor.device);
        }
    }
    monitors.sort_by(|a, b| {
        b.primary
            .cmp(&a.primary)
            .then_with(|| a.device.cmp(&b.device))
    });
    Ok(monitors)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MonitorProfile {
    pub device_path: String,
    pub friendly_name: String,
    #[serde(default)]
    pub note: String,
    #[serde(default = "default_true")]
    pub game_pause_enabled: bool,
    #[serde(default = "default_taskbar_pref")]
    pub taskbar_preference: String,
}

fn default_true() -> bool {
    true
}

fn default_taskbar_pref() -> String {
    "system".into()
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MonitorStore {
    pub version: u8,
    pub profiles: Vec<MonitorProfile>,
}

impl MonitorStore {
    fn path() -> io::Result<PathBuf> {
        Ok(profiles::data_dir()?.join("monitor-profiles.v1.json"))
    }

    pub fn load() -> io::Result<Self> {
        let path = Self::path()?;
        match fs::read(&path) {
            Ok(bytes) => {
                let parsed: Self = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
                if parsed.version != 1 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Неизвестная версия профилей дисплеев.",
                    ));
                }
                Ok(parsed)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self {
                version: 1,
                profiles: Vec::new(),
            }),
            Err(error) => Err(error),
        }
    }

    pub fn save(&self) -> io::Result<()> {
        fs::create_dir_all(profiles::data_dir()?)?;
        let mut bytes = serde_json::to_vec_pretty(&Self {
            version: 1,
            profiles: self.profiles.clone(),
        })
        .map_err(io::Error::other)?;
        bytes.push(b'\n');
        profiles::write_atomic(&Self::path()?, &bytes)
    }

    pub fn sync_connected(&mut self, connected: &[Monitor]) {
        for monitor in connected {
            if let Some(existing) = self
                .profiles
                .iter_mut()
                .find(|profile| profile.device_path == monitor.device_path)
            {
                existing.friendly_name.clone_from(&monitor.name);
            } else {
                self.profiles.push(MonitorProfile {
                    device_path: monitor.device_path.clone(),
                    friendly_name: monitor.name.clone(),
                    note: format!(
                        "{}×{} · {}%",
                        monitor.width, monitor.height, monitor.scale_percent
                    ),
                    game_pause_enabled: true,
                    taskbar_preference: default_taskbar_pref(),
                });
            }
        }
    }

    pub fn match_monitors<'a>(
        &'a self,
        connected: &[Monitor],
    ) -> (Vec<(usize, &'a MonitorProfile)>, Vec<&'a MonitorProfile>) {
        let mut matched = Vec::new();
        let mut unmatched = Vec::new();
        for profile in &self.profiles {
            if let Some(index) = connected
                .iter()
                .position(|monitor| monitor.device_path == profile.device_path)
            {
                matched.push((index, profile));
            } else {
                unmatched.push(profile);
            }
        }
        (matched, unmatched)
    }

    /// Manually remaps an unmatched monitor profile (e.g., from another PC) to a connected display.
    pub fn remap(&mut self, from_device_path: &str, target: &Monitor) -> bool {
        if let Some(source) = self
            .profiles
            .iter()
            .position(|profile| profile.device_path == from_device_path)
        {
            self.profiles
                .retain(|profile| profile.device_path != target.device_path);
            let idx = source.min(self.profiles.len().saturating_sub(1));
            if let Some(profile) = self.profiles.get_mut(idx) {
                profile.device_path.clone_from(&target.device_path);
                profile.friendly_name.clone_from(&target.name);
                return true;
            }
        }
        false
    }
}

const END_TASK_KEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced\TaskbarDeveloperSettings";
const CABINET_STATE_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\CabinetState";

/// Описание одного значения реестра, которым управляет `ShellSettings`.
struct Spec {
    key: &'static str,
    name: &'static str,
    default: u32,
    min: u32,
    max: u32,
}

const fn spec(key: &'static str, name: &'static str, default: u32, min: u32, max: u32) -> Spec {
    Spec {
        key,
        name,
        default,
        min,
        max,
    }
}

/// Порядок совпадает с `ShellSettings::values`. Все имена подтверждены в
/// `SettingsHandlers_DesktopTaskbar.dll` / `Taskbar.dll` / `shell32.dll` сборки 28000.
const SPECS: [Spec; SETTING_COUNT] = [
    spec(EXPLORER_ADV_KEY, "TaskbarAl", 1, 0, 1),
    spec(SEARCH_KEY, "SearchboxTaskbarMode", 2, 0, 3),
    spec(EXPLORER_ADV_KEY, "ShowTaskViewButton", 1, 0, 1),
    spec(EXPLORER_ADV_KEY, "TaskbarDa", 1, 0, 1),
    spec(EXPLORER_ADV_KEY, "MMTaskbarEnabled", 1, 0, 1),
    spec(EXPLORER_ADV_KEY, "UseCompactMode", 0, 0, 1),
    spec(EXPLORER_ADV_KEY, "TaskbarGlomLevel", 0, 0, 2),
    spec(EXPLORER_ADV_KEY, "MMTaskbarGlomLevel", 0, 0, 2),
    spec(EXPLORER_ADV_KEY, "MMTaskbarMode", 0, 0, 2),
    spec(EXPLORER_ADV_KEY, "TaskbarBadges", 1, 0, 1),
    spec(EXPLORER_ADV_KEY, "TaskbarFlashing", 1, 0, 1),
    spec(EXPLORER_ADV_KEY, "ShowSecondsInSystemClock", 0, 0, 1),
    spec(EXPLORER_ADV_KEY, "TaskbarSd", 0, 0, 1),
    spec(END_TASK_KEY, "TaskbarEndTask", 0, 0, 1),
    spec(EXPLORER_ADV_KEY, "TaskbarSi", 1, 0, 2),
    spec(EXPLORER_ADV_KEY, "ExtendedUIHoverTime", 400, 0, 5000),
    spec(EXPLORER_ADV_KEY, "LastActiveClick", 0, 0, 1),
    spec(EXPLORER_ADV_KEY, "HideFileExt", 1, 0, 1),
    spec(EXPLORER_ADV_KEY, "Hidden", 2, 1, 2),
    spec(EXPLORER_ADV_KEY, "LaunchTo", 2, 1, 2),
    spec(EXPLORER_ADV_KEY, "AutoCheckSelect", 0, 0, 1),
    spec(CABINET_STATE_KEY, "FullPath", 0, 0, 1),
];
const SETTING_COUNT: usize = 22;
/// Версия набора полей. В профилях и журналах Такта 0.5 её нет (читается как 0).
const SETTINGS_REVISION: u8 = 3;

fn default_one() -> u32 {
    1
}

fn default_two() -> u32 {
    2
}

fn default_hover_ms() -> u32 {
    400
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ShellSettings {
    pub taskbar_center: bool,
    pub search_mode: u32,
    pub task_view: bool,
    pub widgets: bool,
    pub multi_monitor_taskbar: bool,
    pub explorer_compact: bool,
    /// Объединение кнопок: 0 — всегда, 1 — при нехватке места, 2 — никогда.
    #[serde(default)]
    pub grouping: u32,
    /// То же для дополнительных мониторов.
    #[serde(default)]
    pub grouping_secondary: u32,
    /// Где показывать кнопки: 0 — на всех панелях, 1 — на основной и там, где окно,
    /// 2 — только там, где окно.
    #[serde(default)]
    pub multi_monitor_mode: u32,
    #[serde(default = "default_true")]
    pub badges: bool,
    #[serde(default = "default_true")]
    pub flashing: bool,
    #[serde(default)]
    pub clock_seconds: bool,
    /// Угол «Показать рабочий стол» у правого края панели.
    #[serde(default)]
    pub show_desktop_corner: bool,
    /// Команда «Завершить задачу» в меню кнопки приложения.
    #[serde(default)]
    pub end_task: bool,
    /// Размер панели задач (`TaskbarSi`: 0 — маленькая, 1 — обычная, 2 — крупная).
    #[serde(default = "default_one")]
    pub taskbar_size: u32,
    /// Задержка предпросмотра при наведении (`ExtendedUIHoverTime`, мс).
    #[serde(default = "default_hover_ms")]
    pub hover_preview_delay: u32,
    /// Клик по сгруппированной иконке открывает последнее активное окно.
    #[serde(default)]
    pub last_active_click: bool,
    /// Скрывать расширения зарегистрированных типов файлов (`HideFileExt`).
    #[serde(default = "default_true")]
    pub hide_file_ext: bool,
    /// Скрытые файлы и папки (`Hidden`: 1 — показывать, 2 — скрывать).
    #[serde(default = "default_two")]
    pub show_hidden: u32,
    /// Начальная папка Проводника (`LaunchTo`: 1 — Этот компьютер, 2 — Главная).
    #[serde(default = "default_two")]
    pub launch_to: u32,
    /// Флажки для выбора элементов в Проводнике (`AutoCheckSelect`).
    #[serde(default)]
    pub auto_check_select: bool,
    /// Полный путь в заголовке Проводника (`CabinetState\FullPath`).
    #[serde(default)]
    pub full_path_title: bool,
    /// 0 — запись из Такта 0.5 без расширенных полей.
    #[serde(default)]
    pub revision: u8,
}

impl ShellSettings {
    fn values(self) -> [u32; SETTING_COUNT] {
        [
            u32::from(self.taskbar_center),
            self.search_mode,
            u32::from(self.task_view),
            u32::from(self.widgets),
            u32::from(self.multi_monitor_taskbar),
            u32::from(self.explorer_compact),
            self.grouping,
            self.grouping_secondary,
            self.multi_monitor_mode,
            u32::from(self.badges),
            u32::from(self.flashing),
            u32::from(self.clock_seconds),
            u32::from(self.show_desktop_corner),
            u32::from(self.end_task),
            self.taskbar_size,
            self.hover_preview_delay,
            u32::from(self.last_active_click),
            u32::from(self.hide_file_ext),
            self.show_hidden,
            self.launch_to,
            u32::from(self.auto_check_select),
            u32::from(self.full_path_title),
        ]
    }

    fn from_values(values: [u32; SETTING_COUNT]) -> Self {
        Self {
            taskbar_center: values[0] != 0,
            search_mode: values[1],
            task_view: values[2] != 0,
            widgets: values[3] != 0,
            multi_monitor_taskbar: values[4] != 0,
            explorer_compact: values[5] != 0,
            grouping: values[6],
            grouping_secondary: values[7],
            multi_monitor_mode: values[8],
            badges: values[9] != 0,
            flashing: values[10] != 0,
            clock_seconds: values[11] != 0,
            show_desktop_corner: values[12] != 0,
            end_task: values[13] != 0,
            taskbar_size: values[14],
            hover_preview_delay: values[15],
            last_active_click: values[16] != 0,
            hide_file_ext: values[17] != 0,
            show_hidden: values[18],
            launch_to: values[19],
            auto_check_select: values[20] != 0,
            full_path_title: values[21] != 0,
            revision: SETTINGS_REVISION,
        }
    }

    /// Значения Windows по умолчанию для всех параметров.
    fn defaults() -> Self {
        Self::from_values(SPECS.map(|spec| spec.default))
    }

    fn clamped(self) -> Self {
        let mut values = self.values();
        for (value, spec) in values.iter_mut().zip(&SPECS) {
            *value = (*value).clamp(spec.min, spec.max);
        }
        Self::from_values(values)
    }

    /// Для профиля без расширенных полей берёт их из текущих настроек, чтобы импорт
    /// не менял то, о чём профиль ничего не знает.
    pub fn completed_from(self, current: Self) -> Self {
        if self.revision >= SETTINGS_REVISION {
            return self;
        }
        let mut values = self.values();
        let now = current.values();
        if self.revision < 2 {
            values[6..14].copy_from_slice(&now[6..14]);
        }
        if self.revision < 3 {
            values[14..].copy_from_slice(&now[14..]);
        }
        Self::from_values(values)
    }

    pub fn read() -> io::Result<Self> {
        let mut values = [0u32; SETTING_COUNT];
        for (value, spec) in values.iter_mut().zip(&SPECS) {
            *value = system::read_hkcu_dword(spec.key, spec.name)?
                .unwrap_or(spec.default)
                .clamp(spec.min, spec.max);
        }
        Ok(Self::from_values(values))
    }

    fn journal_path() -> io::Result<PathBuf> {
        Ok(profiles::data_dir()?.join("shell-change.v1.json"))
    }

    pub fn has_undo() -> bool {
        Self::journal_path().is_ok_and(|path| path.is_file())
    }

    fn write_diff(before: Self, after: Self) -> io::Result<()> {
        let (old, new) = (before.values(), after.values());
        let mut applied: Vec<(usize, u32)> = Vec::new();
        let result = (|| {
            for (index, spec) in SPECS.iter().enumerate() {
                if old[index] != new[index] {
                    applied.push((index, old[index]));
                    system::write_hkcu_dword(spec.key, spec.name, new[index])?;
                }
            }
            if Self::read()?.values() != new {
                return Err(io::Error::other(
                    "Windows не подтвердила параметры оболочки.",
                ));
            }
            Ok(())
        })();
        if let Err(error) = result {
            for (index, previous) in applied.into_iter().rev() {
                let spec = &SPECS[index];
                let _ = system::write_hkcu_dword(spec.key, spec.name, previous);
            }
            refresh_tray();
            return Err(error);
        }
        refresh_tray();
        Ok(())
    }

    pub fn apply(before: Self, after: Self) -> io::Result<()> {
        let after = after.clamped();
        if before.values() == after.values() {
            return Ok(());
        }
        if Self::read()?.values() != before.values() {
            return Err(io::Error::other(
                "Параметры оболочки изменились в Windows. Обновите экран.",
            ));
        }
        let path = Self::journal_path()?;
        fs::create_dir_all(profiles::data_dir()?)?;
        let journal = ShellJournal { before, after };
        let previous = fs::read(&path).ok();
        profiles::write_atomic(
            &path,
            &serde_json::to_vec(&journal).map_err(io::Error::other)?,
        )?;
        if let Err(error) = Self::write_diff(before, after) {
            match previous {
                Some(bytes) => {
                    let _ = profiles::write_atomic(&path, &bytes);
                }
                None => {
                    let _ = fs::remove_file(&path);
                }
            }
            return Err(error);
        }
        Ok(())
    }

    pub fn undo() -> io::Result<()> {
        let path = Self::journal_path()?;
        let journal: ShellJournal =
            serde_json::from_slice(&fs::read(&path)?).map_err(io::Error::other)?;
        let current = Self::read()?;
        let (before, after, now) = (
            journal.before.values(),
            journal.after.values(),
            current.values(),
        );
        // Откатываем только то, что изменил Такт и что с тех пор не менялось.
        let mut target = now;
        for index in 0..SETTING_COUNT {
            if before[index] != after[index] && now[index] == after[index] {
                target[index] = before[index];
            }
        }
        Self::write_diff(current, Self::from_values(target))?;
        fs::remove_file(path)
    }

    pub fn differences(self, other: Self) -> usize {
        self.values()
            .into_iter()
            .zip(other.values())
            .filter(|(left, right)| left != right)
            .count()
    }
}

impl Default for ShellSettings {
    fn default() -> Self {
        Self::defaults()
    }
}

#[derive(Serialize, Deserialize)]
struct ShellJournal {
    before: ShellSettings,
    after: ShellSettings,
}

const NOTIFY_KEY: &str = r"Control Panel\NotifyIconSettings";

/// Приложение из списка значков области уведомлений (Параметры → Панель задач).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TrayIcon {
    pub id: String,
    pub name: String,
    pub path: String,
    /// `true`, если значок всегда показан на панели, а не спрятан в переполнении.
    pub promoted: bool,
}

/// Убирает префикс известной папки `{GUID}\` из пути, которым Windows помечает значки.
fn display_path(path: &str) -> &str {
    match path
        .strip_prefix('{')
        .and_then(|rest| rest.split_once("}\\"))
    {
        Some((_, tail)) => tail,
        None => path,
    }
}

fn list_tray_icons_under(base: &str) -> io::Result<Vec<TrayIcon>> {
    let Some(root) = reg::Key::open_read(HKEY_CURRENT_USER, base)? else {
        return Ok(Vec::new());
    };
    let mut icons = Vec::new();
    for id in root.subkeys()? {
        let Some(entry) = reg::Key::open_read(HKEY_CURRENT_USER, &format!(r"{base}\{id}"))? else {
            continue;
        };
        let path = entry.string("ExecutablePath")?.unwrap_or_default();
        let tooltip = entry.string("InitialTooltip")?.unwrap_or_default();
        let shown = display_path(&path);
        let name = if tooltip.trim().is_empty() {
            shown
                .rsplit(['\\', '/'])
                .next()
                .filter(|name| !name.is_empty())
                .unwrap_or(&id)
                .to_owned()
        } else {
            tooltip.trim().to_owned()
        };
        icons.push(TrayIcon {
            promoted: entry.dword("IsPromoted")?.unwrap_or(0) != 0,
            path: shown.to_owned(),
            name,
            id,
        });
    }
    icons.sort_by_cached_key(|icon| (icon.name.to_lowercase(), icon.id.clone()));
    Ok(icons)
}

fn set_tray_promoted_under(base: &str, id: &str, promoted: bool) -> io::Result<()> {
    if id.is_empty() || !id.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Некорректный идентификатор значка.",
        ));
    }
    let path = format!(r"{base}\{id}");
    if reg::Key::open_read(HKEY_CURRENT_USER, &path)?.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Значок больше не зарегистрирован в Windows.",
        ));
    }
    reg::set_dword(HKEY_CURRENT_USER, &path, "IsPromoted", u32::from(promoted))?;
    let confirmed = reg::get_dword(HKEY_CURRENT_USER, &path, "IsPromoted")?.unwrap_or(0) != 0;
    if confirmed != promoted {
        return Err(io::Error::other("Windows не подтвердила настройку значка."));
    }
    Ok(())
}

pub(crate) fn tray_icons() -> io::Result<Vec<TrayIcon>> {
    list_tray_icons_under(NOTIFY_KEY)
}

pub(crate) fn set_tray_promoted(id: &str, promoted: bool) -> io::Result<()> {
    set_tray_promoted_under(NOTIFY_KEY, id, promoted)?;
    refresh_tray();
    Ok(())
}

pub(crate) fn set_all_tray_promoted(icons: &[TrayIcon], promoted: bool) -> io::Result<()> {
    set_tray_batch(NOTIFY_KEY, icons, promoted, refresh_tray)
}

fn set_tray_batch(
    base: &str,
    icons: &[TrayIcon],
    promoted: bool,
    refresh: impl FnOnce(),
) -> io::Result<()> {
    let mut changed = false;
    let mut failures = 0;
    let mut first = None;
    for icon in icons.iter().filter(|icon| icon.promoted != promoted) {
        match set_tray_promoted_under(base, &icon.id, promoted) {
            Ok(()) => changed = true,
            Err(err) => {
                failures += 1;
                first.get_or_insert(err);
            }
        }
    }
    if changed {
        refresh();
    }
    if let Some(error) = first {
        return Err(io::Error::new(
            error.kind(),
            format!("Не удалось изменить значков: {failures}. {error}"),
        ));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum VerbScope {
    DesktopBackground,
    Folders,
    Files,
}

impl VerbScope {
    pub const ALL: [Self; 3] = [Self::DesktopBackground, Self::Folders, Self::Files];

    pub fn label(self) -> &'static str {
        match self {
            Self::DesktopBackground => "Рабочий стол (фон)",
            Self::Folders => "Папки",
            Self::Files => "Файлы",
        }
    }

    fn base_subkey(self) -> &'static str {
        match self {
            Self::DesktopBackground => r"Software\Classes\Directory\Background\shell",
            Self::Folders => r"Software\Classes\Directory\shell",
            Self::Files => r"Software\Classes\*\shell",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ContextVerb {
    pub scope: VerbScope,
    pub id: String,
    pub label: String,
    pub command: String,
}

fn valid_verb_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 32
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
}

fn read_hkcu_sz(subkey: &str, name: Option<&str>) -> io::Result<Option<String>> {
    let mut handle = null_mut();
    let opened = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            system::wide(subkey).as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut handle,
        )
    };
    if opened == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if opened != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(opened as i32));
    }
    let val_name = name.map(system::wide);
    let val_ptr = val_name.as_ref().map_or(null(), |v| v.as_ptr());
    let mut kind = 0u32;
    let mut buf = [0u16; 1024];
    let mut bytes = (buf.len() * 2) as u32;
    let code = unsafe {
        let res = RegQueryValueExW(
            handle,
            val_ptr,
            null(),
            &mut kind,
            buf.as_mut_ptr().cast(),
            &mut bytes,
        );
        RegCloseKey(handle);
        res
    };
    if code == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if code != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    if !matches!(kind, REG_SZ | REG_EXPAND_SZ) {
        return Ok(None);
    }
    let count = (bytes as usize / 2).min(buf.len());
    Ok(Some(from_wide(&buf[..count])))
}

fn write_hkcu_sz(subkey: &str, name: Option<&str>, value: &str) -> io::Result<()> {
    let mut handle = null_mut();
    let created = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            system::wide(subkey).as_ptr(),
            0,
            null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            null(),
            &mut handle,
            null_mut(),
        )
    };
    if created != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(created as i32));
    }
    let val_name = name.map(system::wide);
    let val_ptr = val_name.as_ref().map_or(null(), |v| v.as_ptr());
    let data = system::wide(value);
    let code = unsafe {
        let res = RegSetValueExW(
            handle,
            val_ptr,
            0,
            REG_SZ,
            data.as_ptr().cast(),
            (data.len() * 2) as u32,
        );
        RegCloseKey(handle);
        res
    };
    if code != ERROR_SUCCESS {
        Err(io::Error::from_raw_os_error(code as i32))
    } else {
        Ok(())
    }
}

fn list_verbs_under(scope: VerbScope, base_subkey: &str) -> io::Result<Vec<ContextVerb>> {
    let mut handle = null_mut();
    let opened = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            system::wide(base_subkey).as_ptr(),
            0,
            KEY_ENUMERATE_SUB_KEYS,
            &mut handle,
        )
    };
    if opened == ERROR_FILE_NOT_FOUND {
        return Ok(Vec::new());
    }
    if opened != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(opened as i32));
    }
    let mut result = Vec::new();
    for index in 0..512 {
        let mut name = [0u16; 256];
        let mut len = name.len() as u32;
        let code = unsafe {
            RegEnumKeyExW(
                handle,
                index,
                name.as_mut_ptr(),
                &mut len,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        if code == ERROR_NO_MORE_ITEMS {
            break;
        }
        if code != ERROR_SUCCESS {
            break;
        }
        let key_name = String::from_utf16_lossy(&name[..len as usize]);
        if let Some(id) = key_name.strip_prefix(VERB_PREFIX) {
            let verb_key = format!(r"{base_subkey}\{key_name}");
            if read_hkcu_sz(&verb_key, Some("TaktOwner"))?.as_deref() == Some(VERB_OWNER) {
                let label = read_hkcu_sz(&verb_key, None)?.unwrap_or_else(|| id.to_owned());
                let command =
                    read_hkcu_sz(&format!(r"{verb_key}\command"), None)?.unwrap_or_default();
                result.push(ContextVerb {
                    scope,
                    id: id.to_owned(),
                    label,
                    command,
                });
            }
        }
    }
    unsafe { RegCloseKey(handle) };
    Ok(result)
}

fn install_verb_under(base_subkey: &str, id: &str, label: &str, command: &str) -> io::Result<()> {
    if !valid_verb_id(id) || label.trim().is_empty() || command.trim().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Некорректные данные команды контекстного меню.",
        ));
    }
    let verb_key = format!(r"{base_subkey}\{VERB_PREFIX}{id}");
    if let Some(owner) = read_hkcu_sz(&verb_key, Some("TaktOwner"))?
        && owner != VERB_OWNER
    {
        return Err(io::Error::other("Ключ меню уже занят другой программой."));
    }
    write_hkcu_sz(&verb_key, None, label.trim())?;
    write_hkcu_sz(&verb_key, Some("TaktOwner"), VERB_OWNER)?;
    write_hkcu_sz(&format!(r"{verb_key}\command"), None, command.trim())?;
    let verified = read_hkcu_sz(&verb_key, Some("TaktOwner"))?.as_deref() == Some(VERB_OWNER)
        && read_hkcu_sz(&format!(r"{verb_key}\command"), None)?.as_deref() == Some(command.trim());
    if !verified {
        return Err(io::Error::other(
            "Windows не подтвердила регистрацию команды меню.",
        ));
    }
    Ok(())
}

fn remove_verb_under(base_subkey: &str, id: &str) -> io::Result<()> {
    if !valid_verb_id(id) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Некорректный идентификатор команды меню.",
        ));
    }
    let verb_key = format!(r"{base_subkey}\{VERB_PREFIX}{id}");
    match read_hkcu_sz(&verb_key, Some("TaktOwner"))? {
        Some(owner) if owner == VERB_OWNER => {}
        Some(_) => {
            return Err(io::Error::other(
                "Команда не принадлежит Такту. Удаление остановлено.",
            ));
        }
        None => return Ok(()),
    }
    let code = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, system::wide(&verb_key).as_ptr()) };
    if code != ERROR_SUCCESS && code != ERROR_FILE_NOT_FOUND {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    Ok(())
}

pub(crate) fn install_takt_verb(scope: VerbScope) -> io::Result<()> {
    let exe = std::env::current_exe()?;
    let cmd = format!("\"{}\"", exe.display());
    install_verb_under(scope.base_subkey(), "OpenTakt", "Открыть Такт", &cmd)
}

pub(crate) fn remove_takt_verb(scope: VerbScope) -> io::Result<()> {
    remove_verb_under(scope.base_subkey(), "OpenTakt")
}

pub(crate) fn has_takt_verb(scope: VerbScope) -> bool {
    list_verbs_under(scope, scope.base_subkey())
        .ok()
        .is_some_and(|items| items.iter().any(|item| item.id == "OpenTakt"))
}

pub(crate) fn foreground_fullscreen(own_window: HWND) -> bool {
    let hwnd = unsafe { GetForegroundWindow() };
    if hwnd.is_null() || hwnd == own_window || unsafe { IsWindowVisible(hwnd) } == 0 {
        return false;
    }
    let style = unsafe { GetWindowLongW(hwnd, GWL_STYLE) } as u32;
    if style & WS_CAPTION == WS_CAPTION {
        return false;
    }
    let mut class = [0u16; 64];
    unsafe { GetClassNameW(hwnd, class.as_mut_ptr(), class.len() as i32) };
    if matches!(
        from_wide(&class).as_str(),
        "Progman" | "WorkerW" | "Shell_TrayWnd" | "Shell_SecondaryTrayWnd"
    ) {
        return false;
    }
    let mut frame = RECT::default();
    let dwm = unsafe {
        DwmGetWindowAttribute(
            hwnd,
            DWMWA_EXTENDED_FRAME_BOUNDS as u32,
            (&mut frame as *mut RECT).cast(),
            size_of::<RECT>() as u32,
        )
    };
    if dwm < 0 && unsafe { GetWindowRect(hwnd, &mut frame) } == 0 {
        return false;
    }
    let mut info = MONITORINFO {
        cbSize: size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    let target = unsafe { MonitorFromWindow(hwnd, MONITOR_DEFAULTTONULL) };
    if target.is_null() || unsafe { GetMonitorInfoW(target, &mut info) } == 0 {
        return false;
    }
    covers_display(frame, info.rcMonitor)
}

fn covers_display(frame: RECT, screen: RECT) -> bool {
    const MARGIN: u32 = 2;
    frame.left.abs_diff(screen.left) <= MARGIN
        && frame.top.abs_diff(screen.top) <= MARGIN
        && frame.right.abs_diff(screen.right) <= MARGIN
        && frame.bottom.abs_diff(screen.bottom) <= MARGIN
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interactive_desktop_displays_and_inventory_are_readable() {
        let found = monitors().unwrap();
        assert!(found.iter().all(|monitor| {
            monitor.width > 0
                && monitor.height > 0
                && !monitor.name.is_empty()
                && monitor.scale_percent >= 100
        }));
        let inv = inventory();
        assert!(!inv.capabilities.is_empty());
        assert!(
            inv.capabilities
                .iter()
                .any(|item| item.status == CapabilityStatus::Research)
        );
        let mut seen_titles = std::collections::HashSet::new();
        for item in &inv.capabilities {
            assert!(
                seen_titles.insert((item.surface, item.title)),
                "duplicate capability: {} / {}",
                item.surface,
                item.title
            );
        }
        if taskbar_rect().is_some() {
            assert!(
                !inv.capabilities
                    .iter()
                    .any(|item| item.surface == "Панель задач"
                        && item.status == CapabilityStatus::Research)
            );
        }
        let settings = ShellSettings::read().unwrap();
        assert!(settings.search_mode <= 3);
    }

    #[test]
    fn fullscreen_on_a_secondary_monitor_accounts_for_desktop_coordinates() {
        let screen = RECT {
            left: -1920,
            top: 0,
            right: 0,
            bottom: 1080,
        };
        assert!(covers_display(screen, screen));
        assert!(!covers_display(
            RECT {
                bottom: 1032,
                ..screen
            },
            screen
        ));
    }

    #[test]
    fn monitor_profiles_match_by_device_path_and_support_manual_remap() {
        let local = Monitor {
            name: "Main".into(),
            device: r"\\.\DISPLAY1".into(),
            device_path: r"\\?\DISPLAY#DEL1234#5&1".into(),
            primary: true,
            width: 2560,
            height: 1440,
            scale_percent: 150,
            refresh_hz: Some(144.0),
        };
        let mut store = MonitorStore {
            version: 1,
            profiles: vec![MonitorProfile {
                device_path: r"\\?\DISPLAY#OLD9999#1".into(),
                friendly_name: "Old PC Monitor".into(),
                note: "from export".into(),
                game_pause_enabled: true,
                taskbar_preference: "system".into(),
            }],
        };
        let (matched, unmatched) = store.match_monitors(std::slice::from_ref(&local));
        assert!(matched.is_empty());
        assert_eq!(unmatched.len(), 1);
        assert!(store.remap(r"\\?\DISPLAY#OLD9999#1", &local));
        let (matched, unmatched) = store.match_monitors(&[local]);
        assert_eq!(matched.len(), 1);
        assert!(unmatched.is_empty());
    }

    #[test]
    fn context_verb_lifecycle_works_in_isolated_test_key() {
        let test_base = format!(r"Software\TaktTest\Verbs_{}", std::process::id());
        install_verb_under(&test_base, "TestCmd", "Тест Такта", r#""C:\takt.exe""#).unwrap();
        let listed = list_verbs_under(VerbScope::Files, &test_base).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].label, "Тест Такта");
        remove_verb_under(&test_base, "TestCmd").unwrap();
        assert!(
            list_verbs_under(VerbScope::Files, &test_base)
                .unwrap()
                .is_empty()
        );
        // Только собственный подраздел: соседние тесты используют свои.
        reg::cleanup_test_key(&test_base);
    }

    #[test]
    fn settings_table_roundtrips_and_clamps_every_field() {
        let defaults = ShellSettings::default();
        assert_eq!(defaults.values().len(), SPECS.len());
        assert_eq!(ShellSettings::from_values(defaults.values()), defaults);

        let wild = ShellSettings {
            search_mode: 99,
            grouping: 7,
            grouping_secondary: 7,
            multi_monitor_mode: 7,
            ..defaults
        };
        let clamped = wild.clamped();
        assert_eq!(clamped.search_mode, 3);
        assert_eq!(clamped.grouping, 2);
        assert_eq!(clamped.grouping_secondary, 2);
        assert_eq!(clamped.multi_monitor_mode, 2);
        assert_eq!(wild.differences(clamped), 4);
        assert_eq!(defaults.differences(defaults), 0);
    }

    #[test]
    fn old_profiles_and_journals_without_new_fields_still_load() {
        let old = r#"{"taskbar_center":false,"search_mode":1,"task_view":false,"widgets":false,"multi_monitor_taskbar":true,"explorer_compact":true}"#;
        let parsed: ShellSettings = serde_json::from_str(old).unwrap();
        assert_eq!(parsed.revision, 0);
        assert!(
            parsed.badges && parsed.flashing,
            "значки и мигание включены по умолчанию"
        );
        assert!(!parsed.clock_seconds && !parsed.show_desktop_corner && !parsed.end_task);

        // Импорт старого профиля не должен трогать расширенные поля.
        let current = ShellSettings {
            grouping: 2,
            clock_seconds: true,
            end_task: true,
            badges: false,
            ..ShellSettings::default()
        };
        let completed = parsed.completed_from(current);
        assert_eq!(completed.revision, SETTINGS_REVISION);
        assert!(!completed.taskbar_center, "поля профиля сохраняются");
        assert_eq!(completed.search_mode, 1);
        assert_eq!(completed.grouping, 2);
        assert!(completed.clock_seconds && completed.end_task && !completed.badges);
        assert_eq!(parsed.completed_from(current), completed);
        // Профиль новой версии применяется как есть.
        assert_eq!(
            completed.completed_from(ShellSettings::default()),
            completed
        );
        // Поля rev 3 сохраняют свои значения по умолчанию на старых профилях.
        assert_eq!(parsed.taskbar_size, 1);
        assert_eq!(parsed.hover_preview_delay, 400);
        assert!(!parsed.full_path_title);
        // Неизвестные поля по-прежнему отвергаются.
        assert!(serde_json::from_str::<ShellSettings>(r#"{"surprise":1}"#).is_err());
    }

    #[test]
    fn a_busy_shell_gets_one_followup_and_can_be_notified_again() {
        let refresh = TrayRefresh::default();
        assert!(refresh.request());
        let mut calls = 0;
        refresh.deliver(|| {
            calls += 1;
            if calls == 1 {
                for _ in 0..90 {
                    assert!(!refresh.request());
                }
            }
        });
        assert_eq!(calls, 2);
        assert!(refresh.request());
        refresh.deliver(|| calls += 1);
        assert_eq!(calls, 3);
    }

    #[test]
    fn tray_icons_are_listed_named_and_toggled_in_an_isolated_key() {
        let base = format!(r"Software\TaktTest\Tray_{}", std::process::id());
        let entries: [(&str, &str, &str, Option<u32>); 4] = [
            (
                "100",
                "Proxifier",
                r"{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}\Proxifier\Proxifier.exe",
                None,
            ),
            (
                "200",
                "",
                r"C:\Users\me\AppData\Local\Notion\Notion.exe",
                Some(1),
            ),
            (
                "300",
                "",
                r"{F38BF404-1D43-42F2-9305-67DE0B28FC23}\explorer.exe",
                Some(0),
            ),
            ("400", "  Tablet  ", "", None),
        ];
        for (id, tooltip, path, promoted) in entries {
            let key = format!(r"{base}\{id}");
            reg::set_string(HKEY_CURRENT_USER, &key, "ExecutablePath", path).unwrap();
            if !tooltip.is_empty() {
                reg::set_string(HKEY_CURRENT_USER, &key, "InitialTooltip", tooltip).unwrap();
            }
            if let Some(value) = promoted {
                reg::set_dword(HKEY_CURRENT_USER, &key, "IsPromoted", value).unwrap();
            }
        }

        let icons = list_tray_icons_under(&base).unwrap();
        let names: Vec<&str> = icons.iter().map(|icon| icon.name.as_str()).collect();
        assert_eq!(names, ["explorer.exe", "Notion.exe", "Proxifier", "Tablet"]);
        let notion = icons.iter().find(|icon| icon.id == "200").unwrap();
        assert!(notion.promoted);
        assert_eq!(notion.path, r"C:\Users\me\AppData\Local\Notion\Notion.exe");
        let proxifier = icons.iter().find(|icon| icon.id == "100").unwrap();
        assert!(
            !proxifier.promoted,
            "нет значения IsPromoted — значок скрыт"
        );
        assert_eq!(
            proxifier.path, r"Proxifier\Proxifier.exe",
            "GUID известной папки скрыт"
        );

        set_tray_promoted_under(&base, "100", true).unwrap();
        set_tray_promoted_under(&base, "200", false).unwrap();
        let icons = list_tray_icons_under(&base).unwrap();
        assert!(icons.iter().find(|icon| icon.id == "100").unwrap().promoted);
        assert!(!icons.iter().find(|icon| icon.id == "200").unwrap().promoted);

        let mut calls = 0;
        set_tray_batch(&base, &icons, true, || calls += 1).unwrap();
        let mut visible = list_tray_icons_under(&base).unwrap();
        assert!(visible.iter().all(|icon| icon.promoted));
        set_tray_batch(&base, &visible, true, || calls += 1).unwrap();
        assert_eq!(calls, 1);
        visible[0].id = "999".into();
        let error = set_tray_batch(&base, &visible, false, || calls += 1).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert_eq!(calls, 2);
        assert_eq!(
            list_tray_icons_under(&base)
                .unwrap()
                .iter()
                .filter(|icon| icon.promoted)
                .count(),
            1
        );

        assert!(
            set_tray_promoted_under(&base, "12x", true).is_err(),
            "нецифровой id отвергается"
        );
        assert!(set_tray_promoted_under(&base, r"..\evil", true).is_err());
        assert_eq!(
            set_tray_promoted_under(&base, "999", true)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound,
            "значок не создаётся из воздуха"
        );
        assert!(
            list_tray_icons_under(r"Software\TaktTest\NoSuchKey")
                .unwrap()
                .is_empty()
        );
        reg::cleanup_test_key(&base);
    }
}
