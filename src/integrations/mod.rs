//! Единый слой интеграции Такта с внешними проектами:
//! DPI-инструменты (Flowseal zapret, bol-van zapret2, GoodbyeDPI), tg-ws-proxy,
//! FluentCleaner, Filee, Antigravity Unlocker, QuickLook/ShareX, диагностика лицензии Windows
//! и расширяемые пользовательские JSON-манифесты («etc»).

pub(crate) mod activation;
pub(crate) mod ag_unlocker;
pub(crate) mod cleaner;
pub(crate) mod custom;
pub(crate) mod dpi;
pub(crate) mod filee;
pub(crate) mod svc;
pub(crate) mod tg_proxy;

use crate::killswitch::procs;
use crate::network;
use std::collections::HashMap;
use std::env;
use std::net::IpAddr;
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConflictSeverity {
    Info,
    Warning,
    Error,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IntegrationConflict {
    pub severity: ConflictSeverity,
    pub title: String,
    pub detail: String,
    pub target_area: ConflictArea,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConflictArea {
    Strategy,
    Proxy,
    Dns,
    KillSwitch,
    Explorer,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct DesktopToolsSnapshot {
    pub quicklook_exe: Option<PathBuf>,
    pub quicklook_running: bool,
    pub sharex_exe: Option<PathBuf>,
    pub sharex_running: bool,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct IntegrationSnapshot {
    pub dpi: dpi::DpiSnapshot,
    pub tg_proxy: tg_proxy::TgProxySnapshot,
    pub cleaner: cleaner::CleanerSnapshot,
    pub filee: filee::FileeSnapshot,
    pub ag_unlocker: ag_unlocker::AgSnapshot,
    pub license: activation::LicenseSnapshot,
    pub desktop: DesktopToolsSnapshot,
    pub custom: Vec<custom::CustomIntegrationStatus>,
    pub active_vpns: Vec<String>,
    pub conflicts: Vec<IntegrationConflict>,
}

fn collect_desktop_tools(all_procs: &HashMap<u32, procs::RawProc>) -> DesktopToolsSnapshot {
    let mut quicklook_exe = None;
    let mut sharex_exe = None;
    if let Some(local) = env::var_os("LOCALAPPDATA") {
        let p = PathBuf::from(&local)
            .join("Programs")
            .join("QuickLook")
            .join("QuickLook.exe");
        if p.is_file() {
            quicklook_exe = Some(p);
        }
    }
    if let Some(pf) = env::var_os("ProgramFiles") {
        let pf = PathBuf::from(pf);
        if quicklook_exe.is_none() {
            let q = pf.join("QuickLook").join("QuickLook.exe");
            if q.is_file() {
                quicklook_exe = Some(q);
            }
        }
        let sx = pf.join("ShareX").join("ShareX.exe");
        if sx.is_file() {
            sharex_exe = Some(sx);
        }
    }
    let quicklook_running = !svc::find_processes(all_procs, &["quicklook.exe"], &[]).is_empty();
    let sharex_running = !svc::find_processes(all_procs, &["sharex.exe"], &[]).is_empty();
    DesktopToolsSnapshot {
        quicklook_exe,
        quicklook_running,
        sharex_exe,
        sharex_running,
    }
}

pub(crate) fn collect_all(
    ks_active: bool,
    ks_services: &[String],
    takt_dns_rules: &[(String, IpAddr)],
    cached_license: Option<activation::LicenseSnapshot>,
) -> IntegrationSnapshot {
    let all_procs = procs::snapshot_processes();
    let dpi = dpi::collect_snapshot(&all_procs);
    let tg_proxy = tg_proxy::collect_snapshot(&all_procs);
    let cleaner = cleaner::collect_snapshot();
    let filee = filee::collect_snapshot(&all_procs);
    let ag_unlocker = ag_unlocker::collect_snapshot(&all_procs);
    let license = cached_license.unwrap_or_else(activation::inspect);
    let desktop = collect_desktop_tools(&all_procs);
    let manifests = custom::manifests_dir()
        .map(|d| custom::load_manifests_in(&d))
        .unwrap_or_default();
    let custom = custom::inspect_custom(&manifests, &all_procs);
    let active_vpns: Vec<String> = network::adapters()
        .unwrap_or_default()
        .into_iter()
        .filter(|a| a.is_vpn || a.kind == "Туннель")
        .map(|a| a.name)
        .collect();

    let mut snap = IntegrationSnapshot {
        dpi,
        tg_proxy,
        cleaner,
        filee,
        ag_unlocker,
        license,
        desktop,
        custom,
        active_vpns,
        conflicts: Vec::new(),
    };
    snap.conflicts = audit_conflicts(&snap, ks_active, ks_services, takt_dns_rules);
    snap
}

pub(crate) fn audit_conflicts(
    snap: &IntegrationSnapshot,
    ks_active: bool,
    ks_services: &[String],
    takt_dns_rules: &[(String, IpAddr)],
) -> Vec<IntegrationConflict> {
    let mut out = Vec::new();
    let zapret_on = snap.dpi.any_zapret_running();
    let goodbye_on = snap.dpi.any_goodbyedpi_running();

    if zapret_on && goodbye_on {
        out.push(IntegrationConflict {
            severity: ConflictSeverity::Error,
            title: "Конфликт WinDivert: zapret и GoodbyeDPI запущены одновременно.".into(),
            detail: "Два перехватчика DPI на базе WinDivert мешают друг другу. Остановите одну из служб.".into(),
            target_area: ConflictArea::Strategy,
        });
    } else if snap.dpi.any_windivert_running() && !zapret_on && !goodbye_on {
        out.push(IntegrationConflict {
            severity: ConflictSeverity::Warning,
            title: "Драйвер WinDivert активен без процесса zapret или GoodbyeDPI.".into(),
            detail: "Возможен конфликт с другим фильтром или зависший драйвер ядра.".into(),
            target_area: ConflictArea::Strategy,
        });
    }

    if (zapret_on || goodbye_on) && !snap.active_vpns.is_empty() {
        out.push(IntegrationConflict {
            severity: ConflictSeverity::Info,
            title: "DPI-обход работает одновременно с VPN.".into(),
            detail: format!(
                "Активный туннель ({}) обычно шифрует трафик целиком; при сбоях проверьте исключения.",
                snap.active_vpns.join(", ")
            ),
            target_area: ConflictArea::Strategy,
        });
    }

    if snap.ag_unlocker.is_unlocker_present()
        && ks_active
        && ks_services.iter().any(|s| s.eq_ignore_ascii_case("Gemini"))
    {
        out.push(IntegrationConflict {
            severity: ConflictSeverity::Warning,
            title: "AI Unlocker и Kill Switch (Gemini) могут конфликтовать.".into(),
            detail: "Kill Switch блокирует прямой трафик к доменам Google/Antigravity без VPN-туннеля, тогда как AI Unlocker маршрутизирует его локально.".into(),
            target_area: ConflictArea::KillSwitch,
        });
    }

    let ag_dns_overlap: Vec<&str> = takt_dns_rules
        .iter()
        .map(|(d, _)| d.as_str())
        .filter(|d| {
            matches!(
                *d,
                "google.com"
                    | "googleapis.com"
                    | "generativelanguage.googleapis.com"
                    | "antigravity.google"
            ) || d.ends_with(".googleapis.com")
                || d.ends_with(".google.com")
        })
        .collect();
    if snap.ag_unlocker.is_unlocker_present() && !ag_dns_overlap.is_empty() {
        out.push(IntegrationConflict {
            severity: ConflictSeverity::Warning,
            title: "Правила DNS (NRPT) пересекаются с AI Unlocker.".into(),
            detail: format!(
                "Для доменов {} задано правило NRPT Такта — убедитесь, что оно не перехватывает локальную маршрутизацию Antigravity.",
                ag_dns_overlap.join(", ")
            ),
            target_area: ConflictArea::Dns,
        });
    }

    if !snap.tg_proxy.running_pids.is_empty() && !snap.tg_proxy.port_listening {
        let port = snap.tg_proxy.config.as_ref().map_or(1443, |c| c.port);
        out.push(IntegrationConflict {
            severity: ConflictSeverity::Warning,
            title: format!("tg-ws-proxy запущен, но порт {port} не отвечает."),
            detail: "Проверьте config.json (без BOM) и перезапустите процесс tg-ws-proxy.".into(),
            target_area: ConflictArea::Proxy,
        });
    }

    if snap.filee.is_installed() && snap.filee.cli_exe.is_none() {
        out.push(IntegrationConflict {
            severity: ConflictSeverity::Info,
            title: "Filee установлен без CLI-команды filee в PATH.".into(),
            detail: "Для быстрой конвертации из Такта и ПКМ включите добавление filee в PATH при установке.".into(),
            target_area: ConflictArea::Explorer,
        });
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn detects_windivert_ag_unlocker_and_tg_proxy_conflicts() {
        let mut snap = IntegrationSnapshot::default();
        snap.dpi
            .running_winws
            .push((101, PathBuf::from("winws.exe")));
        snap.dpi
            .running_goodbyedpi
            .push((202, PathBuf::from("goodbyedpi.exe")));
        snap.ag_unlocker.unlocker_exe = Some(PathBuf::from("AI_Unlocker.exe"));
        snap.tg_proxy.running_pids.push(303);
        snap.tg_proxy.port_listening = false;

        let conflicts = audit_conflicts(
            &snap,
            true,
            &["Gemini".into()],
            &[(
                "googleapis.com".into(),
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            )],
        );

        assert!(
            conflicts
                .iter()
                .any(|c| c.target_area == ConflictArea::Strategy
                    && c.severity == ConflictSeverity::Error)
        );
        assert!(
            conflicts
                .iter()
                .any(|c| c.target_area == ConflictArea::KillSwitch)
        );
        assert!(conflicts.iter().any(|c| c.target_area == ConflictArea::Dns));
        assert!(
            conflicts
                .iter()
                .any(|c| c.target_area == ConflictArea::Proxy)
        );
    }
}
