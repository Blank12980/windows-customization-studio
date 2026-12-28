//! Модуль оптимизации ПО и отзывчивости системы:
//! - безопасная разгрузка рабочего набора памяти (`K32EmptyWorkingSet`);
//! - управление EcoQoS (`ProcessPowerThrottling`) и приоритетом фоновых процессов;
//! - RAII-таймер высокой точности (`winmm.dll!timeBeginPeriod(1)`);
//! - обратимые твики отзывчивости Windows (HKCU с журналом отката `optimizer-change.v1.json`)
//!   и точечные системные профили (MMCSS Games, Delivery Optimization, схема питания
//!   «Максимальная производительность») через отдельный повышенный запуск `--takt-opt`.

use crate::{profiles, reg, system};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::ffi::c_void;
use std::fs;
use std::io;
use std::mem::size_of;
use std::path::PathBuf;
use windows_sys::Win32::Foundation::{CloseHandle, FreeLibrary, HANDLE, HMODULE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::ProcessStatus::{
    K32EmptyWorkingSet, K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
};
use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
use windows_sys::Win32::System::Threading::{
    BELOW_NORMAL_PRIORITY_CLASS, GetPriorityClass, HIGH_PRIORITY_CLASS, IDLE_PRIORITY_CLASS,
    NORMAL_PRIORITY_CLASS, OpenProcess, PROCESS_POWER_THROTTLING_CURRENT_VERSION,
    PROCESS_POWER_THROTTLING_EXECUTION_SPEED, PROCESS_POWER_THROTTLING_STATE,
    PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_INFORMATION,
    PROCESS_SET_QUOTA, ProcessPowerThrottling, SetPriorityClass, SetProcessInformation,
};
use windows_sys::Win32::UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    SPI_SETMOUSE, SPIF_SENDCHANGE, SPIF_UPDATEINIFILE, SW_HIDE, SystemParametersInfoW,
};
use windows_sys::core::w;

const DESKTOP_KEY: &str = r"Control Panel\Desktop";
const MOUSE_KEY: &str = r"Control Panel\Mouse";
const SERIALIZE_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\Serialize";
const EXPLORER_POL_KEY: &str = r"Software\Policies\Microsoft\Windows\Explorer";
const CONTENT_DELIVERY_KEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager";
const GAMEBAR_KEY: &str = r"Software\Microsoft\GameBar";
const EXPLORER_ADV_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced";

const HKLM_GAMES_KEY: &str =
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games";
const HKLM_SYSPROF_KEY: &str =
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile";
const HKLM_DELIVERY_OPT_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct TrimReport {
    pub trimmed_processes: usize,
    pub reclaimed_mib: u64,
    pub ram_before_pct: u32,
    pub ram_after_pct: u32,
}

pub(crate) fn trim_all_working_sets() -> TrimReport {
    let mem_before = system::memory().ok();
    let ram_before_pct = mem_before.map_or(0, |m| u32::from(m.percent_used()));

    let mut trimmed = 0usize;
    let mut reclaimed_bytes = 0u64;
    let self_pid = std::process::id();

    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap != -1isize as HANDLE && !snap.is_null() {
        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..unsafe { std::mem::zeroed() }
        };
        let mut has = unsafe { Process32FirstW(snap, &mut entry) } != 0;
        while has {
            let pid = entry.th32ProcessID;
            if pid > 4 && pid != self_pid {
                let proc_h = unsafe {
                    OpenProcess(
                        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA,
                        0,
                        pid,
                    )
                };
                if !proc_h.is_null() {
                    let mut pmc_before = PROCESS_MEMORY_COUNTERS {
                        cb: size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
                        ..unsafe { std::mem::zeroed() }
                    };
                    let mut pmc_after = pmc_before;
                    let got_before = unsafe {
                        K32GetProcessMemoryInfo(
                            proc_h,
                            &mut pmc_before,
                            size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
                        )
                    } != 0;
                    if unsafe { K32EmptyWorkingSet(proc_h) } != 0 {
                        trimmed += 1;
                        if got_before
                            && unsafe {
                                K32GetProcessMemoryInfo(
                                    proc_h,
                                    &mut pmc_after,
                                    size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
                                )
                            } != 0
                        {
                            reclaimed_bytes = reclaimed_bytes.saturating_add(
                                pmc_before
                                    .WorkingSetSize
                                    .saturating_sub(pmc_after.WorkingSetSize)
                                    as u64,
                            );
                        }
                    }
                    unsafe { CloseHandle(proc_h) };
                }
            }
            has = unsafe { Process32NextW(snap, &mut entry) } != 0;
        }
        unsafe { CloseHandle(snap) };
    }

    let ram_after_pct = system::memory()
        .ok()
        .map_or(ram_before_pct, |m| u32::from(m.percent_used()));
    TrimReport {
        trimmed_processes: trimmed,
        reclaimed_mib: reclaimed_bytes / (1024 * 1024),
        ram_before_pct,
        ram_after_pct,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProcPriority {
    Normal,
    BelowNormal,
    Idle,
    High,
}

impl ProcPriority {
    pub fn label(self) -> &'static str {
        match self {
            Self::Normal => "Обычный",
            Self::BelowNormal => "Ниже среднего",
            Self::Idle => "Экономия (Eco)",
            Self::High => "Высокий",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProcEntry {
    pub pid: u32,
    pub name: String,
    pub ram_mib: u64,
    pub priority: ProcPriority,
    pub eco_mode: bool,
}

fn is_critical_process(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "system"
            | "registry"
            | "smss.exe"
            | "csrss.exe"
            | "wininit.exe"
            | "services.exe"
            | "lsass.exe"
            | "winlogon.exe"
            | "dwm.exe"
            | "explorer.exe"
            | "svchost.exe"
            | "memory compression"
            | "takt.exe"
            | "audiodg.exe"
            | "fontdrvhost.exe"
    )
}

pub(crate) fn list_top_processes(limit: usize) -> Vec<ProcEntry> {
    let mut by_name: HashMap<String, ProcEntry> = HashMap::new();
    let self_pid = std::process::id();
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == -1isize as HANDLE || snap.is_null() {
        return Vec::new();
    }
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..unsafe { std::mem::zeroed() }
    };
    let mut has = unsafe { Process32FirstW(snap, &mut entry) } != 0;
    while has {
        let pid = entry.th32ProcessID;
        let len = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
        if pid > 4 && pid != self_pid && !is_critical_process(&name) {
            let proc_h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
            if !proc_h.is_null() {
                let mut pmc = PROCESS_MEMORY_COUNTERS {
                    cb: size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
                    ..unsafe { std::mem::zeroed() }
                };
                if unsafe {
                    K32GetProcessMemoryInfo(
                        proc_h,
                        &mut pmc,
                        size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
                    )
                } != 0
                {
                    let mib = (pmc.WorkingSetSize as u64) / (1024 * 1024);
                    let cls = unsafe { GetPriorityClass(proc_h) };
                    let priority = match cls {
                        x if x == IDLE_PRIORITY_CLASS => ProcPriority::Idle,
                        x if x == BELOW_NORMAL_PRIORITY_CLASS => ProcPriority::BelowNormal,
                        x if x == HIGH_PRIORITY_CLASS => ProcPriority::High,
                        _ => ProcPriority::Normal,
                    };
                    let eco = cls == IDLE_PRIORITY_CLASS;
                    let key = name.to_ascii_lowercase();
                    by_name
                        .entry(key)
                        .and_modify(|cur| {
                            cur.ram_mib += mib;
                            if mib > cur.ram_mib / 2 {
                                cur.pid = pid;
                                cur.priority = priority;
                                cur.eco_mode = eco;
                            }
                        })
                        .or_insert(ProcEntry {
                            pid,
                            name,
                            ram_mib: mib,
                            priority,
                            eco_mode: eco,
                        });
                }
                unsafe { CloseHandle(proc_h) };
            }
        }
        has = unsafe { Process32NextW(snap, &mut entry) } != 0;
    }
    unsafe { CloseHandle(snap) };
    let mut list: Vec<ProcEntry> = by_name.into_values().collect();
    list.sort_unstable_by(|a, b| b.ram_mib.cmp(&a.ram_mib).then_with(|| a.name.cmp(&b.name)));
    list.truncate(limit);
    list
}

pub(crate) fn set_process_eco(pid: u32, enable: bool) -> io::Result<()> {
    if pid <= 4 || pid == std::process::id() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Нельзя менять системный процесс.",
        ));
    }
    let h = unsafe { OpenProcess(PROCESS_SET_INFORMATION | PROCESS_QUERY_INFORMATION, 0, pid) };
    if h.is_null() {
        return Err(io::Error::last_os_error());
    }
    let mut state = PROCESS_POWER_THROTTLING_STATE {
        Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        ControlMask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
        StateMask: if enable {
            PROCESS_POWER_THROTTLING_EXECUTION_SPEED
        } else {
            0
        },
    };
    let ok_throttle = unsafe {
        SetProcessInformation(
            h,
            ProcessPowerThrottling,
            (&mut state as *mut PROCESS_POWER_THROTTLING_STATE).cast::<c_void>(),
            size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
        )
    } != 0;
    let prio = if enable {
        IDLE_PRIORITY_CLASS
    } else {
        NORMAL_PRIORITY_CLASS
    };
    let ok_prio = unsafe { SetPriorityClass(h, prio) } != 0;
    let err = io::Error::last_os_error();
    unsafe { CloseHandle(h) };
    if ok_throttle || ok_prio {
        Ok(())
    } else {
        Err(err)
    }
}

// ---- RAII-таймер высокой точности (1 мс) ----------------------------------------

#[derive(Default)]
pub(crate) struct HighResTimer {
    active: bool,
    winmm: isize,
}

impl HighResTimer {
    pub fn is_active(&self) -> bool {
        self.active
    }

    pub fn set_enabled(&mut self, enable: bool) -> bool {
        if enable == self.active {
            return self.active;
        }
        if enable {
            let m = unsafe { LoadLibraryW(w!("winmm.dll")) };
            if m.is_null() {
                return false;
            }
            if let Some(p) = unsafe { GetProcAddress(m, c"timeBeginPeriod".as_ptr().cast()) } {
                let f: unsafe extern "system" fn(u32) -> u32 = unsafe { std::mem::transmute(p) };
                if unsafe { f(1) } == 0 {
                    self.winmm = m as isize;
                    self.active = true;
                    return true;
                }
            }
            unsafe { FreeLibrary(m) };
            false
        } else {
            self.release();
            false
        }
    }

    fn release(&mut self) {
        if self.active && self.winmm != 0 {
            let m = self.winmm as HMODULE;
            if let Some(p) = unsafe { GetProcAddress(m, c"timeEndPeriod".as_ptr().cast()) } {
                let f: unsafe extern "system" fn(u32) -> u32 = unsafe { std::mem::transmute(p) };
                unsafe { f(1) };
            }
            unsafe { FreeLibrary(m) };
        }
        self.winmm = 0;
        self.active = false;
    }
}

impl Drop for HighResTimer {
    fn drop(&mut self) {
        self.release();
    }
}

// ---- Обратимые твики отзывчивости и телеметрии (HKCU + журнал) -----------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct OptSettings {
    /// Быстрое открытие меню (MenuShowDelay = 20 мс вместо 400 мс).
    pub fast_menus: bool,
    /// Убрать стартовую задержку автозапуска (`StartupDelayInMSec = 0`).
    pub zero_startup_delay: bool,
    /// Отключить акселерацию указателя мыши («Повышенная точность»).
    pub disable_mouse_accel: bool,
    /// Убрать веб-подсказки Bing из поиска Windows.
    pub disable_bing_search: bool,
    /// Отключить советы, рекламу и рекомендации Windows (`ContentDeliveryManager`).
    pub disable_tips_ads: bool,
    /// Игровой режим Windows (`AutoGameModeEnabled = 1`).
    pub game_mode: bool,
    /// Отключить «стряхивание» окон (`DisallowShaking = 1`).
    pub disable_shake: bool,
    /// Ускорить завершение зависших программ (`WaitToKillAppTimeout = 2000`).
    pub fast_app_shutdown: bool,
}

impl OptSettings {
    pub fn preset_gaming() -> Self {
        Self {
            fast_menus: true,
            zero_startup_delay: true,
            disable_mouse_accel: true,
            disable_bing_search: true,
            disable_tips_ads: true,
            game_mode: true,
            disable_shake: true,
            fast_app_shutdown: true,
        }
    }

    pub fn preset_low_latency() -> Self {
        Self {
            fast_menus: true,
            zero_startup_delay: true,
            disable_mouse_accel: true,
            disable_bing_search: false,
            disable_tips_ads: false,
            game_mode: true,
            disable_shake: false,
            fast_app_shutdown: true,
        }
    }

    pub fn differences(self, other: Self) -> usize {
        [
            self.fast_menus != other.fast_menus,
            self.zero_startup_delay != other.zero_startup_delay,
            self.disable_mouse_accel != other.disable_mouse_accel,
            self.disable_bing_search != other.disable_bing_search,
            self.disable_tips_ads != other.disable_tips_ads,
            self.game_mode != other.game_mode,
            self.disable_shake != other.disable_shake,
            self.fast_app_shutdown != other.fast_app_shutdown,
        ]
        .into_iter()
        .filter(|&x| x)
        .count()
    }

    pub fn read() -> io::Result<Self> {
        let menu_delay = reg::get_string(HKEY_CURRENT_USER, DESKTOP_KEY, "MenuShowDelay")?
            .and_then(|s| s.trim().parse::<u32>().ok())
            .unwrap_or(400);
        let startup_delay = system::read_hkcu_dword(SERIALIZE_KEY, "StartupDelayInMSec")?;
        let mouse_speed = reg::get_string(HKEY_CURRENT_USER, MOUSE_KEY, "MouseSpeed")?
            .and_then(|s| s.trim().parse::<u32>().ok())
            .unwrap_or(1);
        let bing = system::read_hkcu_dword(EXPLORER_POL_KEY, "DisableSearchBoxSuggestions")?;
        let tips1 =
            system::read_hkcu_dword(CONTENT_DELIVERY_KEY, "SubscribedContent-338389Enabled")?;
        let tips2 = system::read_hkcu_dword(CONTENT_DELIVERY_KEY, "SystemPaneSuggestionsEnabled")?;
        let game = system::read_hkcu_dword(GAMEBAR_KEY, "AutoGameModeEnabled")?;
        let shake = system::read_hkcu_dword(EXPLORER_ADV_KEY, "DisallowShaking")?;
        let kill_wait = reg::get_string(HKEY_CURRENT_USER, DESKTOP_KEY, "WaitToKillAppTimeout")?
            .and_then(|s| s.trim().parse::<u32>().ok())
            .unwrap_or(20000);

        Ok(Self {
            fast_menus: menu_delay <= 50,
            zero_startup_delay: startup_delay == Some(0),
            disable_mouse_accel: mouse_speed == 0,
            disable_bing_search: bing == Some(1),
            disable_tips_ads: tips1 == Some(0) && tips2 == Some(0),
            game_mode: game == Some(1),
            disable_shake: shake == Some(1),
            fast_app_shutdown: kill_wait <= 3000,
        })
    }

    fn journal_path() -> io::Result<PathBuf> {
        Ok(profiles::data_dir()?.join("optimizer-change.v1.json"))
    }

    pub fn has_undo() -> bool {
        Self::journal_path().is_ok_and(|p| p.is_file())
    }

    pub fn apply(before: Self, after: Self) -> io::Result<()> {
        if before == after {
            return Ok(());
        }
        let path = Self::journal_path()?;
        fs::create_dir_all(profiles::data_dir()?)?;
        let journal = OptJournal { before, after };
        profiles::write_atomic(
            &path,
            &serde_json::to_vec(&journal).map_err(io::Error::other)?,
        )?;
        write_opt_diff(before, after)
    }

    pub fn undo() -> io::Result<()> {
        let path = Self::journal_path()?;
        let journal: OptJournal =
            serde_json::from_slice(&fs::read(&path)?).map_err(io::Error::other)?;
        let current = Self::read()?;
        write_opt_diff(current, journal.before)?;
        fs::remove_file(path)
    }
}

#[derive(Serialize, Deserialize)]
struct OptJournal {
    before: OptSettings,
    after: OptSettings,
}

fn write_opt_diff(before: OptSettings, after: OptSettings) -> io::Result<()> {
    if before.fast_menus != after.fast_menus {
        reg::set_string(
            HKEY_CURRENT_USER,
            DESKTOP_KEY,
            "MenuShowDelay",
            if after.fast_menus { "20" } else { "400" },
        )?;
    }
    if before.zero_startup_delay != after.zero_startup_delay {
        if after.zero_startup_delay {
            system::write_hkcu_dword(SERIALIZE_KEY, "StartupDelayInMSec", 0)?;
        } else {
            reg::delete_value(HKEY_CURRENT_USER, SERIALIZE_KEY, "StartupDelayInMSec")?;
        }
    }
    if before.disable_mouse_accel != after.disable_mouse_accel {
        if after.disable_mouse_accel {
            reg::set_string(HKEY_CURRENT_USER, MOUSE_KEY, "MouseSpeed", "0")?;
            reg::set_string(HKEY_CURRENT_USER, MOUSE_KEY, "MouseThreshold1", "0")?;
            reg::set_string(HKEY_CURRENT_USER, MOUSE_KEY, "MouseThreshold2", "0")?;
            let mut params = [0i32, 0, 0];
            unsafe {
                SystemParametersInfoW(
                    SPI_SETMOUSE,
                    0,
                    params.as_mut_ptr().cast::<c_void>(),
                    SPIF_UPDATEINIFILE | SPIF_SENDCHANGE,
                );
            }
        } else {
            reg::set_string(HKEY_CURRENT_USER, MOUSE_KEY, "MouseSpeed", "1")?;
            reg::set_string(HKEY_CURRENT_USER, MOUSE_KEY, "MouseThreshold1", "6")?;
            reg::set_string(HKEY_CURRENT_USER, MOUSE_KEY, "MouseThreshold2", "10")?;
            let mut params = [6i32, 10, 1];
            unsafe {
                SystemParametersInfoW(
                    SPI_SETMOUSE,
                    0,
                    params.as_mut_ptr().cast::<c_void>(),
                    SPIF_UPDATEINIFILE | SPIF_SENDCHANGE,
                );
            }
        }
    }
    if before.disable_bing_search != after.disable_bing_search {
        if after.disable_bing_search {
            system::write_hkcu_dword(EXPLORER_POL_KEY, "DisableSearchBoxSuggestions", 1)?;
        } else {
            reg::delete_value(
                HKEY_CURRENT_USER,
                EXPLORER_POL_KEY,
                "DisableSearchBoxSuggestions",
            )?;
        }
    }
    if before.disable_tips_ads != after.disable_tips_ads {
        let v = u32::from(!after.disable_tips_ads);
        for name in [
            "SubscribedContent-338389Enabled",
            "SubscribedContent-310093Enabled",
            "SubscribedContent-338393Enabled",
            "SystemPaneSuggestionsEnabled",
            "SoftLandingEnabled",
        ] {
            system::write_hkcu_dword(CONTENT_DELIVERY_KEY, name, v)?;
        }
    }
    if before.game_mode != after.game_mode {
        system::write_hkcu_dword(
            GAMEBAR_KEY,
            "AutoGameModeEnabled",
            u32::from(after.game_mode),
        )?;
    }
    if before.disable_shake != after.disable_shake {
        system::write_hkcu_dword(
            EXPLORER_ADV_KEY,
            "DisallowShaking",
            u32::from(after.disable_shake),
        )?;
    }
    if before.fast_app_shutdown != after.fast_app_shutdown {
        if after.fast_app_shutdown {
            reg::set_string(
                HKEY_CURRENT_USER,
                DESKTOP_KEY,
                "WaitToKillAppTimeout",
                "2000",
            )?;
            reg::set_string(HKEY_CURRENT_USER, DESKTOP_KEY, "HungAppTimeout", "2000")?;
        } else {
            reg::set_string(
                HKEY_CURRENT_USER,
                DESKTOP_KEY,
                "WaitToKillAppTimeout",
                "20000",
            )?;
            reg::set_string(HKEY_CURRENT_USER, DESKTOP_KEY, "HungAppTimeout", "5000")?;
        }
    }
    system::broadcast_setting_change("Environment");
    Ok(())
}

// ---- Системные оптимизации HKLM (повышение прав по запросу) ------------------

pub(crate) fn is_gaming_mmcss_enabled() -> bool {
    reg::get_dword(HKEY_LOCAL_MACHINE, HKLM_GAMES_KEY, "Priority")
        .ok()
        .flatten()
        == Some(6)
        && reg::get_dword(HKEY_LOCAL_MACHINE, HKLM_SYSPROF_KEY, "SystemResponsiveness")
            .ok()
            .flatten()
            == Some(10)
}

pub(crate) fn is_delivery_opt_disabled() -> bool {
    reg::get_dword(HKEY_LOCAL_MACHINE, HKLM_DELIVERY_OPT_KEY, "DODownloadMode")
        .ok()
        .flatten()
        == Some(0)
}

pub(crate) fn run_elevated_action(arg: &str) -> io::Result<()> {
    let exe = std::env::current_exe()?;
    let file_w = system::wide(exe.as_os_str());
    let params_w = system::wide(format!("--takt-opt {arg}"));
    let verb_w = system::wide("runas");
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: verb_w.as_ptr(),
        lpFile: file_w.as_ptr(),
        lpParameters: params_w.as_ptr(),
        nShow: SW_HIDE,
        ..unsafe { std::mem::zeroed() }
    };
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if !info.hProcess.is_null() {
        unsafe {
            windows_sys::Win32::System::Threading::WaitForSingleObject(info.hProcess, 15_000);
            CloseHandle(info.hProcess);
        }
    }
    Ok(())
}

pub(crate) fn helper_mode() -> Option<i32> {
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() != Some("--takt-opt") {
        return None;
    }
    let cmd = args.next().unwrap_or_default();
    let res = match cmd.as_str() {
        "gaming" => apply_hklm_gaming(true),
        "undo-gaming" => apply_hklm_gaming(false),
        "ultimate-plan" => apply_ultimate_plan(),
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput, "unknown arg")),
    };
    Some(if res.is_ok() { 0 } else { 1 })
}

fn apply_hklm_gaming(enable: bool) -> io::Result<()> {
    if enable {
        reg::set_dword(HKEY_LOCAL_MACHINE, HKLM_GAMES_KEY, "GPU Priority", 8)?;
        reg::set_dword(HKEY_LOCAL_MACHINE, HKLM_GAMES_KEY, "Priority", 6)?;
        reg::set_string(
            HKEY_LOCAL_MACHINE,
            HKLM_GAMES_KEY,
            "Scheduling Category",
            "High",
        )?;
        reg::set_dword(
            HKEY_LOCAL_MACHINE,
            HKLM_SYSPROF_KEY,
            "SystemResponsiveness",
            10,
        )?;
        reg::set_dword(
            HKEY_LOCAL_MACHINE,
            HKLM_DELIVERY_OPT_KEY,
            "DODownloadMode",
            0,
        )?;
    } else {
        reg::set_dword(HKEY_LOCAL_MACHINE, HKLM_GAMES_KEY, "GPU Priority", 2)?;
        reg::set_dword(HKEY_LOCAL_MACHINE, HKLM_GAMES_KEY, "Priority", 2)?;
        reg::set_string(
            HKEY_LOCAL_MACHINE,
            HKLM_GAMES_KEY,
            "Scheduling Category",
            "Medium",
        )?;
        reg::set_dword(
            HKEY_LOCAL_MACHINE,
            HKLM_SYSPROF_KEY,
            "SystemResponsiveness",
            20,
        )?;
        let _ = reg::delete_value(HKEY_LOCAL_MACHINE, HKLM_DELIVERY_OPT_KEY, "DODownloadMode");
    }
    Ok(())
}

fn apply_ultimate_plan() -> io::Result<()> {
    let status = std::process::Command::new("powercfg")
        .args(["/duplicatescheme", "e9a42b02-d5df-448d-aa00-03f14749eb61"])
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other("powercfg не смог добавить схему питания"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opt_settings_presets_and_diffs_work() {
        let def = OptSettings::default();
        let g = OptSettings::preset_gaming();
        assert_eq!(def.differences(g), 8);
        assert_eq!(g.differences(g), 0);
        let ll = OptSettings::preset_low_latency();
        assert!(ll.fast_menus && ll.disable_mouse_accel && !ll.disable_bing_search);
    }

    #[test]
    fn high_res_timer_toggles_and_releases_cleanly() {
        let mut t = HighResTimer::default();
        assert!(!t.is_active());
        assert!(t.set_enabled(true));
        assert!(t.is_active());
        assert!(!t.set_enabled(false));
        assert!(!t.is_active());
    }

    #[test]
    fn process_listing_excludes_critical_and_trims_smoke() {
        let procs = list_top_processes(6);
        assert!(procs.len() <= 6);
        assert!(!procs.iter().any(|p| is_critical_process(&p.name)));
        let rep = trim_all_working_sets();
        assert!(rep.ram_before_pct > 0);
    }
}
