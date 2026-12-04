//! Интеграция с DPI-обходом: Flowseal zapret (`winws.exe`), bol-van zapret2 (`winws2.exe`)
//! и ValdikSS GoodbyeDPI (`goodbyedpi.exe`). Управление службами Windows, прямое
//! редактирование пользовательских списков доменов/IP с откатом и переключатель Game Filter.

use super::svc::{self, ServiceInfo};
use crate::killswitch::procs::RawProc;
use crate::{dns, profiles, system};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::io;
use std::mem::size_of;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::ptr::null;
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, HWND, WAIT_OBJECT_0};
use windows_sys::Win32::System::Com::{
    COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
};
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};
use windows_sys::Win32::UI::Shell::{
    SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows_sys::core::w;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DpiKind {
    FlowsealZapret,
    Zapret2,
    GoodbyeDpi,
}

impl DpiKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::FlowsealZapret => "Flowseal zapret (winws)",
            Self::Zapret2 => "bol-van zapret2 (winws2)",
            Self::GoodbyeDpi => "ValdikSS GoodbyeDPI",
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct DpiInstall {
    pub kind: DpiKind,
    pub root: PathBuf,
    pub release: String,
    pub service_bat: Option<PathBuf>,
    pub game_filter: Option<bool>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct UserListsSummary {
    pub root: Option<PathBuf>,
    pub kind: Option<DpiKind>,
    pub include_count: usize,
    pub exclude_count: usize,
    pub ipset_exclude_count: usize,
    pub include_preview: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct DpiSnapshot {
    pub installs: Vec<DpiInstall>,
    pub zapret_service: ServiceInfo,
    pub zapret_strategy: Option<String>,
    pub goodbyedpi_service: ServiceInfo,
    pub windivert_drivers: Vec<ServiceInfo>,
    pub running_winws: Vec<(u32, PathBuf)>,
    pub running_winws2: Vec<(u32, PathBuf)>,
    pub running_goodbyedpi: Vec<(u32, PathBuf)>,
    pub lists: UserListsSummary,
}

impl DpiSnapshot {
    pub fn primary_zapret(&self) -> Option<&DpiInstall> {
        self.installs
            .iter()
            .find(|i| matches!(i.kind, DpiKind::FlowsealZapret | DpiKind::Zapret2))
    }

    pub fn primary_goodbyedpi(&self) -> Option<&DpiInstall> {
        self.installs.iter().find(|i| i.kind == DpiKind::GoodbyeDpi)
    }

    pub fn any_zapret_running(&self) -> bool {
        !self.running_winws.is_empty()
            || !self.running_winws2.is_empty()
            || self.zapret_service.state.is_running()
    }

    pub fn any_goodbyedpi_running(&self) -> bool {
        !self.running_goodbyedpi.is_empty() || self.goodbyedpi_service.state.is_running()
    }

    pub fn any_windivert_running(&self) -> bool {
        self.windivert_drivers.iter().any(|d| d.state.is_running())
    }
}

fn read_flowseal_version(root: &Path) -> Option<String> {
    let text = fs::read_to_string(root.join("service.bat")).ok()?;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("set \"LOCAL_VERSION=")
            && let Some(ver) = rest.split('"').next()
            && !ver.is_empty()
        {
            return Some(ver.to_owned());
        }
        if let Some(rest) = trimmed.strip_prefix("set LOCAL_VERSION=")
            && !rest.trim().is_empty()
        {
            return Some(rest.trim().to_owned());
        }
    }
    None
}

fn collect_scripts(root: &Path) -> (Vec<PathBuf>, Option<PathBuf>) {
    let mut templates = Vec::new();
    let mut service_bat = None;
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("bat") || e.eq_ignore_ascii_case("cmd"))
            {
                let name = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if name == "service.bat" {
                    service_bat = Some(p);
                } else {
                    templates.push(p);
                }
            }
        }
    }
    templates.sort();
    (templates, service_bat)
}

fn inspect_candidate_dir(dir: &Path) -> Option<DpiInstall> {
    if !dir.is_dir() {
        return None;
    }
    let winws2 = [
        dir.join("bin").join("winws2.exe"),
        dir.join("zapret-winws").join("winws2.exe"),
        dir.join("winws2.exe"),
    ]
    .into_iter()
    .find(|p| p.is_file());

    if winws2.is_some() {
        let (_, service_bat) = collect_scripts(dir);
        let release = read_flowseal_version(dir).unwrap_or_else(|| {
            dir.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("zapret2")
                .to_owned()
        });
        return Some(DpiInstall {
            kind: DpiKind::Zapret2,
            root: dir.to_path_buf(),
            release,
            service_bat,
            game_filter: None,
        });
    }

    let winws = [
        dir.join("bin").join("winws.exe"),
        dir.join("zapret-winws").join("winws.exe"),
    ]
    .into_iter()
    .find(|p| p.is_file());
    if winws.is_some() {
        let (_, service_bat) = collect_scripts(dir);
        let release = read_flowseal_version(dir).unwrap_or_else(|| {
            dir.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("zapret")
                .to_owned()
        });
        let game_filter = service_bat
            .as_ref()
            .map(|_| dir.join("utils").join("game_filter.enabled").is_file());
        return Some(DpiInstall {
            kind: DpiKind::FlowsealZapret,
            root: dir.to_path_buf(),
            release,
            service_bat,
            game_filter,
        });
    }

    let goodbyedpi = [
        dir.join("x86_64").join("goodbyedpi.exe"),
        dir.join("x86").join("goodbyedpi.exe"),
        dir.join("goodbyedpi.exe"),
    ]
    .into_iter()
    .find(|p| p.is_file());
    if goodbyedpi.is_some() {
        let (templates, _) = collect_scripts(dir);
        let service_bat = templates
            .iter()
            .find(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.to_ascii_lowercase().starts_with("service_install"))
            })
            .cloned();
        let release = dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("GoodbyeDPI")
            .to_owned();
        return Some(DpiInstall {
            kind: DpiKind::GoodbyeDpi,
            root: dir.to_path_buf(),
            release,
            service_bat,
            game_filter: None,
        });
    }
    None
}

fn push_install_or_nested(dir: PathBuf, seen: &mut Vec<PathBuf>, out: &mut Vec<DpiInstall>) {
    if let Some(inst) = inspect_candidate_dir(&dir) {
        if !seen.contains(&inst.root) {
            seen.push(inst.root.clone());
            out.push(inst);
        }
        return;
    }
    if let Ok(entries) = fs::read_dir(&dir) {
        for entry in entries.flatten().take(16) {
            let sub = entry.path();
            if sub.is_dir()
                && let Some(inst) = inspect_candidate_dir(&sub)
                && !seen.contains(&inst.root)
            {
                seen.push(inst.root.clone());
                out.push(inst);
            }
        }
    }
}

fn service_root_dir(bin: &Path) -> Option<PathBuf> {
    let parent = bin.parent()?;
    let parent_name = parent
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if matches!(
        parent_name.as_str(),
        "bin" | "x86_64" | "x86" | "zapret-winws"
    ) {
        parent.parent().map(Path::to_path_buf)
    } else {
        Some(parent.to_path_buf())
    }
}

pub(crate) fn discover_dpi_installs(
    zapret_svc: Option<&ServiceInfo>,
    goodbyedpi_svc: Option<&ServiceInfo>,
) -> Vec<DpiInstall> {
    let mut seen = Vec::new();
    let mut out = Vec::new();

    for svc_opt in [zapret_svc, goodbyedpi_svc].into_iter().flatten() {
        if let Some(bin) = &svc_opt.binary_path
            && let Some(root) = service_root_dir(bin)
        {
            push_install_or_nested(root, &mut seen, &mut out);
        }
    }

    if let Ok(data) = profiles::data_dir() {
        for base in [
            data.join("portable").join("flowseal-zapret"),
            data.join("portable").join("zapret2"),
            data.join("portable").join("goodbyedpi"),
            data.join("downloads")
                .join("Flowseal")
                .join("zapret-discord-youtube"),
            data.join("downloads").join("ValdikSS").join("GoodbyeDPI"),
        ] {
            if let Ok(entries) = fs::read_dir(&base) {
                for entry in entries.flatten() {
                    push_install_or_nested(entry.path(), &mut seen, &mut out);
                }
            }
        }
    }

    let mut scan_roots = vec![PathBuf::from(r"C:\")];
    if let Some(home) = env::var_os("USERPROFILE") {
        let home = PathBuf::from(home);
        scan_roots.push(home.join("Downloads"));
        scan_roots.push(home.join("Desktop"));
        scan_roots.push(home.join("Documents"));
    }
    for root in scan_roots {
        if let Ok(entries) = fs::read_dir(&root) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir()
                    && p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                        let low = n.to_ascii_lowercase();
                        low.contains("zapret") || low.contains("goodbyedpi")
                    })
                {
                    push_install_or_nested(p, &mut seen, &mut out);
                }
            }
        }
    }

    out
}

fn read_nonempty_lines(path: &Path) -> Vec<String> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with(';'))
        .map(str::to_owned)
        .collect()
}

pub(crate) fn summarize_lists(inst: &DpiInstall) -> UserListsSummary {
    let (inc_path, exc_path, ip_path) = list_paths(&inst.root, inst.kind);
    let inc = read_nonempty_lines(&inc_path);
    let exc = exc_path
        .as_deref()
        .map(read_nonempty_lines)
        .unwrap_or_default();
    let ip = ip_path
        .as_deref()
        .map(read_nonempty_lines)
        .unwrap_or_default();
    UserListsSummary {
        root: Some(inst.root.clone()),
        kind: Some(inst.kind),
        include_count: inc.len(),
        exclude_count: exc.len(),
        ipset_exclude_count: ip.len(),
        include_preview: inc.into_iter().take(4).collect(),
    }
}

fn list_paths(root: &Path, kind: DpiKind) -> (PathBuf, Option<PathBuf>, Option<PathBuf>) {
    match kind {
        DpiKind::GoodbyeDpi => (root.join("russia-blacklist.txt"), None, None),
        DpiKind::FlowsealZapret | DpiKind::Zapret2 => {
            let lists = root.join("lists");
            (
                lists.join("list-general-user.txt"),
                Some(lists.join("list-exclude-user.txt")),
                Some(lists.join("ipset-exclude-user.txt")),
            )
        }
    }
}

pub(crate) fn collect_snapshot(procs: &HashMap<u32, RawProc>) -> DpiSnapshot {
    let zapret_service = svc::query_service("zapret");
    let zapret_strategy = if zapret_service.state.is_installed() {
        svc::read_service_reg_str("zapret", "zapret-discord-youtube")
    } else {
        None
    };
    let goodbyedpi_service = svc::query_service("GoodbyeDPI");
    let windivert_drivers: Vec<ServiceInfo> = ["WinDivert", "WinDivert14", "WinDivert64"]
        .into_iter()
        .map(svc::query_service)
        .filter(|s| s.state.is_installed() || s.state.is_running())
        .collect();

    let installs = discover_dpi_installs(Some(&zapret_service), Some(&goodbyedpi_service));
    let running_winws = svc::find_processes(procs, &["winws.exe"], &[]);
    let running_winws2 = svc::find_processes(procs, &["winws2.exe"], &[]);
    let running_goodbyedpi = svc::find_processes(procs, &["goodbyedpi.exe"], &[]);

    let lists = installs.first().map(summarize_lists).unwrap_or_default();

    DpiSnapshot {
        installs,
        zapret_service,
        zapret_strategy,
        goodbyedpi_service,
        windivert_drivers,
        running_winws,
        running_winws2,
        running_goodbyedpi,
        lists,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DpiListTarget {
    Include,
    Exclude,
    IpsetExclude,
}

fn validate_ip_or_cidr(input: &str) -> io::Result<String> {
    let trimmed = input.trim();
    if let Some((ip_s, prefix_s)) = trimmed.split_once('/') {
        let ip: IpAddr = ip_s.trim().parse().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Введите корректный IPv4/IPv6 или CIDR (например 192.0.2.0/24).",
            )
        })?;
        let prefix: u8 = prefix_s
            .trim()
            .parse()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Некорректная маска CIDR."))?;
        let max_prefix = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > max_prefix {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Префикс CIDR превышает длину адреса.",
            ));
        }
        Ok(format!("{ip}/{prefix}"))
    } else {
        let ip: IpAddr = trimmed.parse().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Введите корректный IPv4/IPv6 адрес или CIDR.",
            )
        })?;
        Ok(ip.to_string())
    }
}

#[derive(Serialize, Deserialize)]
struct DpiListRollback {
    target_path: PathBuf,
    prev_content: Option<String>,
    written_sha256: String,
}

fn rollback_path_in(data_root: &Path) -> PathBuf {
    data_root.join("dpi-lists-rollback.v1.json")
}

pub(crate) fn can_rollback_user_lists() -> bool {
    profiles::data_dir()
        .map(|d| rollback_path_in(&d).is_file())
        .unwrap_or(false)
}

fn sha_str(text: &str) -> String {
    format!("{:x}", Sha256::digest(text.as_bytes()))
}

pub(crate) fn add_list_entry_in(
    root: &Path,
    kind: DpiKind,
    target: DpiListTarget,
    raw: &str,
    data_root: &Path,
) -> io::Result<String> {
    let (inc_path, exc_path_opt, ip_path_opt) = list_paths(root, kind);
    let (target_path, entry, peer_path) = match target {
        DpiListTarget::Include => (inc_path, dns::domain(raw)?, exc_path_opt),
        DpiListTarget::Exclude => {
            let p = exc_path_opt.ok_or_else(|| {
                io::Error::other("Отдельный файл исключений поддерживается только для zapret.")
            })?;
            (p, dns::domain(raw)?, Some(inc_path))
        }
        DpiListTarget::IpsetExclude => {
            let p = ip_path_opt.ok_or_else(|| {
                io::Error::other("ipset-exclude поддерживается только для zapret.")
            })?;
            (p, validate_ip_or_cidr(raw)?, None)
        }
    };

    if let Some(peer) = peer_path
        && read_nonempty_lines(&peer).iter().any(|x| x == &entry)
    {
        return Err(io::Error::other(format!(
            "Конфликт: {entry} уже находится в противоположном списке."
        )));
    }

    if let Some(parent) = target_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::create_dir_all(data_root)?;
    let prev_content = fs::read_to_string(&target_path).ok();
    let mut lines = prev_content
        .as_deref()
        .map(|s| s.lines().map(str::to_owned).collect::<Vec<_>>())
        .unwrap_or_default();
    if lines.iter().any(|l| l.trim().eq_ignore_ascii_case(&entry)) {
        return Ok(format!("{entry} уже присутствует в списке."));
    }
    lines.push(entry.clone());
    let next_content = lines.join("\n") + "\n";

    let rb = DpiListRollback {
        target_path: target_path.clone(),
        prev_content,
        written_sha256: sha_str(&next_content),
    };
    profiles::write_atomic(
        &rollback_path_in(data_root),
        &serde_json::to_vec_pretty(&rb).map_err(io::Error::other)?,
    )?;
    profiles::write_atomic(&target_path, next_content.as_bytes())?;
    Ok(format!("Добавлено в {}: {entry}", target_path.display()))
}

pub(crate) fn add_list_entry(
    root: &Path,
    kind: DpiKind,
    target: DpiListTarget,
    raw: &str,
) -> io::Result<String> {
    add_list_entry_in(root, kind, target, raw, &profiles::data_dir()?)
}

pub(crate) fn rollback_user_lists_in(data_root: &Path) -> io::Result<()> {
    let rb_path = rollback_path_in(data_root);
    let rb: DpiListRollback =
        serde_json::from_slice(&fs::read(&rb_path)?).map_err(io::Error::other)?;
    if let Ok(cur) = fs::read_to_string(&rb.target_path)
        && sha_str(&cur) != rb.written_sha256
    {
        return Err(io::Error::other(
            "Список DPI изменён вне Такта. Откат остановлен.",
        ));
    }
    match rb.prev_content {
        Some(prev) => profiles::write_atomic(&rb.target_path, prev.as_bytes())?,
        None if rb.target_path.exists() => fs::remove_file(&rb.target_path)?,
        None => {}
    }
    fs::remove_file(rb_path)
}

pub(crate) fn rollback_user_lists() -> io::Result<()> {
    rollback_user_lists_in(&profiles::data_dir()?)
}

pub(crate) fn toggle_game_filter(root: &Path) -> io::Result<bool> {
    let utils = root.join("utils");
    fs::create_dir_all(&utils)?;
    let flag = utils.join("game_filter.enabled");
    if flag.is_file() {
        fs::remove_file(&flag)?;
        Ok(false)
    } else {
        profiles::write_atomic(&flag, b"ENABLED\n")?;
        Ok(true)
    }
}

pub(crate) fn launch_service_script(hwnd: HWND, script: &Path) -> io::Result<()> {
    if !script.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Скрипт управления службой не найден.",
        ));
    }
    let dir = script.parent().unwrap_or_else(|| Path::new("."));
    let file_w = system::wide(script);
    let dir_w = system::wide(dir);
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        hwnd,
        lpVerb: w!("runas"),
        lpFile: file_w.as_ptr(),
        lpParameters: null(),
        lpDirectory: dir_w.as_ptr(),
        nShow: SW_SHOWNORMAL,
        ..Default::default()
    };
    let result = unsafe {
        let hr = CoInitializeEx(
            null(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
        );
        if hr < 0 {
            return Err(io::Error::other("Не удалось инициализировать COM."));
        }
        let res = if ShellExecuteExW(&mut info) == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        };
        CoUninitialize();
        res
    };
    if let Err(err) = result {
        if err.raw_os_error() == Some(ERROR_CANCELLED as i32) {
            return Err(io::Error::other("Запрос прав администратора отменён."));
        }
        return Err(err);
    }
    if !info.hProcess.is_null() {
        let mut code = 0u32;
        unsafe {
            let _ = WaitForSingleObject(info.hProcess, INFINITE) == WAIT_OBJECT_0
                && GetExitCodeProcess(info.hProcess, &mut code) != 0;
            CloseHandle(info.hProcess);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_zapret_zapret2_and_goodbyedpi_structures() {
        let root = env::temp_dir().join(format!("takt-dpi-detect-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);

        let z1 = root.join("zapret-flow");
        fs::create_dir_all(z1.join("bin")).unwrap();
        fs::write(z1.join("bin").join("winws.exe"), b"MZ").unwrap();
        fs::write(z1.join("service.bat"), "set \"LOCAL_VERSION=1.9.7\"\n").unwrap();
        fs::write(z1.join("general (ALT).bat"), "start winws.exe\n").unwrap();

        let z2 = root.join("zapret-v2");
        fs::create_dir_all(z2.join("zapret-winws")).unwrap();
        fs::write(z2.join("zapret-winws").join("winws2.exe"), b"MZ").unwrap();
        fs::write(
            z2.join("preset2_example.cmd"),
            "winws2.exe --lua-desync=fake\n",
        )
        .unwrap();

        let gd = root.join("goodbyedpi");
        fs::create_dir_all(gd.join("x86_64")).unwrap();
        fs::write(gd.join("x86_64").join("goodbyedpi.exe"), b"MZ").unwrap();
        fs::write(gd.join("1_russia_blacklist.cmd"), "goodbyedpi.exe -9\n").unwrap();

        let i1 = inspect_candidate_dir(&z1).unwrap();
        assert_eq!(i1.kind, DpiKind::FlowsealZapret);
        assert_eq!(i1.release, "1.9.7");
        assert_eq!(i1.game_filter, Some(false));
        assert!(toggle_game_filter(&z1).unwrap());
        assert!(!toggle_game_filter(&z1).unwrap());

        let i2 = inspect_candidate_dir(&z2).unwrap();
        assert_eq!(i2.kind, DpiKind::Zapret2);

        let i3 = inspect_candidate_dir(&gd).unwrap();
        assert_eq!(i3.kind, DpiKind::GoodbyeDpi);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn adds_validates_and_rolls_back_dpi_lists() {
        let root = env::temp_dir().join(format!("takt-dpi-lists-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let data = root.join("data");
        let zap = root.join("zap");
        fs::create_dir_all(zap.join("lists")).unwrap();
        fs::write(
            zap.join("lists").join("list-general-user.txt"),
            "example.com\n",
        )
        .unwrap();

        assert!(
            add_list_entry_in(
                &zap,
                DpiKind::FlowsealZapret,
                DpiListTarget::Include,
                "bad domain!",
                &data
            )
            .is_err()
        );
        assert!(
            add_list_entry_in(
                &zap,
                DpiKind::FlowsealZapret,
                DpiListTarget::Exclude,
                "example.com",
                &data
            )
            .is_err()
        );
        assert!(
            add_list_entry_in(
                &zap,
                DpiKind::FlowsealZapret,
                DpiListTarget::IpsetExclude,
                "999.0.0.1",
                &data
            )
            .is_err()
        );

        add_list_entry_in(
            &zap,
            DpiKind::FlowsealZapret,
            DpiListTarget::IpsetExclude,
            "192.0.2.0/24",
            &data,
        )
        .unwrap();
        assert!(
            fs::read_to_string(zap.join("lists").join("ipset-exclude-user.txt"))
                .unwrap()
                .contains("192.0.2.0/24")
        );
        rollback_user_lists_in(&data).unwrap();
        assert!(!zap.join("lists").join("ipset-exclude-user.txt").exists());

        add_list_entry_in(
            &zap,
            DpiKind::FlowsealZapret,
            DpiListTarget::Include,
            "sub.example.org",
            &data,
        )
        .unwrap();
        assert!(
            fs::read_to_string(zap.join("lists").join("list-general-user.txt"))
                .unwrap()
                .contains("sub.example.org")
        );
        rollback_user_lists_in(&data).unwrap();
        assert_eq!(
            fs::read_to_string(zap.join("lists").join("list-general-user.txt")).unwrap(),
            "example.com\n"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
