//! Ядро фаервола на базе Windows Filtering Platform (WFP):
//! - Разрешает внешний трафик к IP VPN-сервера (вес 15).
//! - Разрешает трафик к ИИ-адресам на активных туннельных интерфейсах по LUID (вес 10).
//! - Блокирует трафик к ИИ-адресам (IPv4 и IPv6) на всех остальных интерфейсах (вес 5).
//!
//! Динамическая сессия (`FWPM_SESSION_FLAG_DYNAMIC`) гарантирует автоматическое снятие правил
//! Windows BFE при аварийном завершении демона или перезагрузке.

use super::domains;
use crate::system::wide;
use std::collections::BTreeSet;
use std::env;
use std::io;
use std::mem::zeroed;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0,
    FWP_FILTER_ENUM_OVERLAPPING, FWP_MATCH_EQUAL, FWP_MATCH_RANGE, FWP_RANGE_TYPE, FWP_RANGE0,
    FWP_UINT8, FWP_UINT16, FWP_UINT64, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK,
    FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK, FWP_VALUE0, FWPM_CONDITION_ALE_APP_ID,
    FWPM_CONDITION_IP_LOCAL_INTERFACE, FWPM_CONDITION_IP_PROTOCOL,
    FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0,
    FWPM_FILTER_CONDITION0, FWPM_FILTER_ENUM_TEMPLATE0, FWPM_FILTER0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_PROVIDER0,
    FWPM_SESSION_FLAG_DYNAMIC, FWPM_SESSION0, FWPM_SUBLAYER0, FwpmEngineClose0, FwpmEngineOpen0,
    FwpmFilterAdd0, FwpmFilterCreateEnumHandle0, FwpmFilterDeleteById0,
    FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFreeMemory0, FwpmGetAppIdFromFileName0,
    FwpmProviderAdd0, FwpmProviderDeleteByKey0, FwpmSubLayerAdd0, FwpmSubLayerDeleteByKey0,
    FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0,
};
use windows_sys::core::GUID;

const TAKT_KS_PROVIDER_GUID: GUID = GUID::from_u128(0x7e4d_9a10_4b22_4c3e_9f11_22a8_0054_9101);
const TAKT_KS_SUBLAYER_GUID: GUID = GUID::from_u128(0x7e4d_9a10_4b22_4c3e_9f11_22a8_0054_9102);

const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;
const FWP_E_PROVIDER_NOT_FOUND: u32 = 0x8032_0005;
const FWP_E_SUBLAYER_NOT_FOUND: u32 = 0x8032_0007;
const FWP_E_FILTER_NOT_FOUND: u32 = 0x8032_0003;

const WEIGHT_PERMIT_ENDPOINT: u8 = 15;
const WEIGHT_PERMIT_LAN: u8 = 12;
const WEIGHT_PERMIT_TUNNEL: u8 = 10;
const WEIGHT_BLOCK_TARGET: u8 = 5;

const LAN_ALLOW_V4: &[&str] = &[
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "127.0.0.0/8",
];
const LAN_ALLOW_V6: &[&str] = &[
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "::ffff:127.0.0.0/104",
    "::ffff:10.0.0.0/104",
    "::ffff:172.16.0.0/108",
    "::ffff:192.168.0.0/112",
];

const IP_PROTO_UDP: u8 = 17;
const HIGH_UDP_MIN_PORT: u16 = 1024;
const HIGH_UDP_MAX_PORT: u16 = 65535;

/// Находит исполняемые файлы браузеров и Claude Desktop для строгой блокировки UDP вне туннеля.
pub(crate) fn detect_browser_and_claude_exes() -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push_if_file = |p: PathBuf| {
        if p.is_file() {
            let key = p.to_string_lossy().to_ascii_lowercase();
            if seen.insert(key) {
                found.push(p);
            }
        }
    };
    let rels = [
        r"Google\Chrome\Application\chrome.exe",
        r"Microsoft\Edge\Application\msedge.exe",
        r"Mozilla Firefox\firefox.exe",
        r"AnthropicClaude\claude.exe",
    ];
    for var in [
        "ProgramW6432",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "LOCALAPPDATA",
    ] {
        if let Some(root) = env::var_os(var) {
            let root = PathBuf::from(root);
            for rel in rels {
                push_if_file(root.join(rel));
            }
        }
    }
    if let Some(local) = env::var_os("LOCALAPPDATA") {
        let packages = PathBuf::from(local).join("AnthropicClaude");
        if let Ok(entries) = std::fs::read_dir(packages) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("app-"))
                {
                    push_if_file(p.join("claude.exe"));
                }
            }
        }
    }
    // MSIX Claude Desktop
    if let Ok(out) = std::process::Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "(Get-AppxPackage -Name Claude -ErrorAction SilentlyContinue | Select-Object -First 1).InstallLocation",
        ])
        .creation_flags(0x0800_0000)
        .output()
        && out.status.success()
    {
        let loc = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if !loc.is_empty() {
            push_if_file(PathBuf::from(loc).join("app").join("claude.exe"));
        }
    }
    found
}

/// Находит все установленные и запущенные исполняемые файлы Claude (Desktop MSIX/Squirrel и CLI)
/// для полной блокировки прямого трафика (TCP + UDP) вне туннеля и loopback в WFP.
pub(crate) fn detect_claude_exes() -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push_if_file = |p: PathBuf| {
        if p.is_file() {
            let key = p.to_string_lossy().to_ascii_lowercase();
            if seen.insert(key) {
                found.push(p);
            }
        }
    };

    // Squirrel (%LOCALAPPDATA%\AnthropicClaude\claude.exe и app-*\claude.exe)
    if let Some(local) = env::var_os("LOCALAPPDATA") {
        let packages = PathBuf::from(local).join("AnthropicClaude");
        push_if_file(packages.join("claude.exe"));
        if let Ok(entries) = std::fs::read_dir(packages) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("app-"))
                {
                    push_if_file(p.join("claude.exe"));
                }
            }
        }
    }

    // Claude Code CLI (%USERPROFILE%\.local\bin\claude.exe и PATH)
    if let Some(home) = env::var_os("USERPROFILE") {
        push_if_file(
            PathBuf::from(home)
                .join(".local")
                .join("bin")
                .join("claude.exe"),
        );
    }
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            push_if_file(dir.join("claude.exe"));
        }
    }

    // MSIX (Claude и AnthropicPBC.Claude) через PowerShell
    if let Ok(out) = std::process::Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-AppxPackage -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'Claude' -or $_.Name -eq 'AnthropicPBC.Claude' } | ForEach-Object { $_.InstallLocation }",
        ])
        .creation_flags(0x0800_0000)
        .output()
        && out.status.success()
    {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let loc = line.trim();
            if !loc.is_empty() {
                let app = PathBuf::from(loc).join("app");
                push_if_file(app.join("Claude.exe"));
                push_if_file(app.join("claude.exe"));
            }
        }
    }

    // Прямой обход ProgramFiles\WindowsApps (доступен повышенному демону)
    for var in ["ProgramW6432", "ProgramFiles"] {
        if let Some(root) = env::var_os(var) {
            let wa = PathBuf::from(root).join("WindowsApps");
            if let Ok(entries) = std::fs::read_dir(wa) {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                    if name.starts_with("claude_") || name.starts_with("anthropicpbc.claude_") {
                        let app = entry.path().join("app");
                        push_if_file(app.join("Claude.exe"));
                        push_if_file(app.join("claude.exe"));
                    }
                }
            }
        }
    }

    // Запущенные прямо сейчас процессы claude.exe (включая расширение VS Code)
    let procs = super::procs::snapshot_processes();
    for info in procs.values() {
        let base = super::procs::exe_basename(&info.path);
        if base.eq_ignore_ascii_case("claude.exe") {
            let p = PathBuf::from(&info.path);
            if p.is_absolute() {
                push_if_file(p);
            }
        }
    }

    found
}

/// Возвращает все исполняемые файлы для `WFP App-Lock` согласно включённым сервисам и их настройкам.
pub(crate) fn detect_app_lock_exes(
    enabled: &BTreeSet<String>,
    store: &crate::ai_services::AiServicesStore,
) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push_if_file = |p: PathBuf| {
        if p.is_file() {
            let key = p.to_string_lossy().to_ascii_lowercase();
            if seen.insert(key) {
                found.push(p);
            }
        }
    };

    if enabled.iter().any(|s| s.eq_ignore_ascii_case("Claude"))
        && store.effective_app_lock("Claude")
    {
        for p in detect_claude_exes() {
            push_if_file(p);
        }
    }

    let locked_keys: BTreeSet<String> = enabled
        .iter()
        .filter(|k| store.effective_app_lock(k))
        .cloned()
        .collect();
    if locked_keys.is_empty() {
        return found;
    }

    for key in &locked_keys {
        let (exe, _, _) = store.launch_spec(key);
        let trimmed = exe.trim();
        if !trimmed.is_empty() {
            push_if_file(PathBuf::from(trimmed));
        }
    }

    let procs = super::procs::snapshot_processes();
    for info in procs.values() {
        if let Some(cat) = super::procs::category_for_executable_path_with_store(&info.path, store)
            && locked_keys.contains(&cat)
        {
            let p = PathBuf::from(&info.path);
            if p.is_absolute() {
                push_if_file(p);
            }
        }
    }

    found
}

use std::os::windows::process::CommandExt;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct WfpRulePlan {
    pub allow_v4: Vec<(u32, u32)>,
    pub allow_v6: Vec<([u8; 16], u8)>,
    pub allow_lan_v4: Vec<(u32, u32)>,
    pub allow_lan_v6: Vec<([u8; 16], u8)>,
    pub tunnel_luids: Vec<u64>,
    pub block_v4: Vec<(u32, u32)>,
    pub block_v6: Vec<([u8; 16], u8)>,
    pub block_webrtc_udp: bool,
    pub strict_udp_app_paths: Vec<PathBuf>,
    pub strict_all_app_paths: Vec<PathBuf>,
}

impl WfpRulePlan {
    pub fn total_filters(&self) -> usize {
        let stun_rules = if self.block_webrtc_udp {
            (domains::STUN_UDP_PORTS.len() + 1) * 2
        } else {
            0
        };
        self.allow_v4.len()
            + self.allow_v6.len()
            + self.allow_lan_v4.len()
            + self.allow_lan_v6.len()
            + (self.tunnel_luids.len() * 2)
            + self.block_v4.len()
            + self.block_v6.len()
            + stun_rules
            + (self.strict_udp_app_paths.len() * 2)
            + (self.strict_all_app_paths.len() * 2)
    }
}

pub(crate) fn plan_rules(
    targets: &BTreeSet<String>,
    vpn_endpoints: &BTreeSet<String>,
    tunnel_luids: &BTreeSet<u64>,
) -> WfpRulePlan {
    plan_rules_ex(targets, vpn_endpoints, tunnel_luids, false, &[], &[])
}

pub(crate) fn plan_rules_ex(
    targets: &BTreeSet<String>,
    vpn_endpoints: &BTreeSet<String>,
    tunnel_luids: &BTreeSet<u64>,
    block_webrtc_udp: bool,
    strict_udp_app_paths: &[PathBuf],
    strict_all_app_paths: &[PathBuf],
) -> WfpRulePlan {
    let mut plan = WfpRulePlan {
        tunnel_luids: tunnel_luids.iter().copied().collect(),
        block_webrtc_udp,
        strict_udp_app_paths: strict_udp_app_paths.to_vec(),
        strict_all_app_paths: strict_all_app_paths.to_vec(),
        ..Default::default()
    };
    if !targets.is_empty()
        || block_webrtc_udp
        || !strict_udp_app_paths.is_empty()
        || !strict_all_app_paths.is_empty()
    {
        for cidr in LAN_ALLOW_V4 {
            if let Some(v4) = domains::parse_target_v4(cidr) {
                plan.allow_lan_v4.push(v4);
            }
        }
        for cidr in LAN_ALLOW_V6 {
            if let Some(v6) = domains::parse_target_v6(cidr) {
                plan.allow_lan_v6.push(v6);
            }
        }
    }
    for ep in vpn_endpoints {
        if !domains::is_numeric_ip(ep) {
            continue;
        }
        if let Some(v4) = domains::parse_target_v4(ep) {
            plan.allow_v4.push(v4);
        } else if let Some(v6) = domains::parse_target_v6(ep) {
            plan.allow_v6.push(v6);
        }
    }
    for target in targets {
        if let Some(v4) = domains::parse_target_v4(target) {
            plan.block_v4.push(v4);
        } else if let Some(v6) = domains::parse_target_v6(target) {
            plan.block_v6.push(v6);
        }
    }
    plan
}

fn wfp_err(what: &str, code: u32) -> io::Error {
    io::Error::other(format!("{what} (WFP 0x{code:08x})"))
}

pub(crate) struct WfpController {
    engine: HANDLE,
    filter_ids: Vec<u64>,
    applied_targets: BTreeSet<String>,
    applied_endpoints: BTreeSet<String>,
    applied_luids: BTreeSet<u64>,
}

// SAFETY: Контроллер владеет дескриптором сессии BFE без привязки к потоку.
// Передача переносит право закрыть его. Демон сериализует доступ через Mutex.
unsafe impl Send for WfpController {}

impl WfpController {
    pub fn open() -> io::Result<Self> {
        let mut session_name = wide("Takt KillSwitch Session");
        let mut session_desc = wide("Динамическая сессия защиты трафика ИИ");
        let session = FWPM_SESSION0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: session_name.as_mut_ptr(),
                description: session_desc.as_mut_ptr(),
            },
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            txnWaitTimeoutInMSec: 15_000,
            ..Default::default()
        };
        let mut engine: HANDLE = null_mut();
        // SAFETY: Структура сессии и её строки UTF-16 с NUL живут до конца вызова.
        // `engine` — доступный для записи HANDLE, владение принимаем после успеха.
        let rc = unsafe { FwpmEngineOpen0(null(), 10, null(), &session, &mut engine) };
        if rc != ERROR_SUCCESS || engine.is_null() {
            return Err(wfp_err("Не удалось открыть движок WFP", rc));
        }

        let mut ctl = Self {
            engine,
            filter_ids: Vec::new(),
            applied_targets: BTreeSet::new(),
            applied_endpoints: BTreeSet::new(),
            applied_luids: BTreeSet::new(),
        };
        ctl.ensure_provider_and_sublayer()?;
        Ok(ctl)
    }

    fn ensure_provider_and_sublayer(&mut self) -> io::Result<()> {
        let mut prov_name = wide("Takt KillSwitch Provider");
        let mut prov_desc = wide("Поставщик правил Kill Switch Такт");
        let provider = FWPM_PROVIDER0 {
            providerKey: TAKT_KS_PROVIDER_GUID,
            displayData: FWPM_DISPLAY_DATA0 {
                name: prov_name.as_mut_ptr(),
                description: prov_desc.as_mut_ptr(),
            },
            flags: 0,
            ..Default::default()
        };
        // SAFETY: Сессия открыта, структура и строки провайдера живут до возврата WFP.
        let rc = unsafe { FwpmProviderAdd0(self.engine, &provider, null_mut()) };
        if rc != ERROR_SUCCESS && rc != FWP_E_ALREADY_EXISTS {
            return Err(wfp_err("Не удалось зарегистрировать провайдер WFP", rc));
        }

        let mut provider_key = TAKT_KS_PROVIDER_GUID;
        let mut sub_name = wide("Takt KillSwitch Sublayer");
        let mut sub_desc = wide("Приоритетный подслой правил Kill Switch Такт");
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: TAKT_KS_SUBLAYER_GUID,
            displayData: FWPM_DISPLAY_DATA0 {
                name: sub_name.as_mut_ptr(),
                description: sub_desc.as_mut_ptr(),
            },
            flags: 0,
            providerKey: &mut provider_key,
            weight: 0xFFFF,
            ..Default::default()
        };
        // SAFETY: Структура подслоя, GUID провайдера и строки доступны на время вызова.
        let rc = unsafe { FwpmSubLayerAdd0(self.engine, &sublayer, null_mut()) };
        if rc != ERROR_SUCCESS && rc != FWP_E_ALREADY_EXISTS {
            return Err(wfp_err("Не удалось зарегистрировать подслой WFP", rc));
        }
        Ok(())
    }

    pub fn apply(
        &mut self,
        targets: &BTreeSet<String>,
        vpn_endpoints: &BTreeSet<String>,
        tunnel_luids: &BTreeSet<u64>,
        block_webrtc_udp: bool,
        strict_udp_app_paths: &[PathBuf],
        strict_all_app_paths: &[PathBuf],
    ) -> io::Result<usize> {
        let plan = plan_rules_ex(
            targets,
            vpn_endpoints,
            tunnel_luids,
            block_webrtc_udp,
            strict_udp_app_paths,
            strict_all_app_paths,
        );
        // SAFETY: `&mut self` даёт исключительный доступ к открытой сессии на всю транзакцию.
        let rc = unsafe { FwpmTransactionBegin0(self.engine, 0) };
        if rc != ERROR_SUCCESS {
            return Err(wfp_err("Не удалось начать транзакцию WFP", rc));
        }

        let res = (|| -> io::Result<Vec<u64>> {
            for &id in &self.filter_ids {
                // SAFETY: ID получен от WFP для этой сессии и передаётся по значению.
                let del_rc = unsafe { FwpmFilterDeleteById0(self.engine, id) };
                if del_rc != ERROR_SUCCESS && del_rc != FWP_E_FILTER_NOT_FOUND {
                    return Err(wfp_err("Не удалось удалить старый фильтр WFP", del_rc));
                }
            }
            let mut new_ids = Vec::with_capacity(plan.total_filters());
            self.add_plan_filters(&plan, &mut new_ids)?;
            Ok(new_ids)
        })();

        match res {
            Ok(new_ids) => {
                // SAFETY: Транзакция начата на `self.engine`, который остаётся открытым.
                let commit_rc = unsafe { FwpmTransactionCommit0(self.engine) };
                if commit_rc != ERROR_SUCCESS {
                    // SAFETY: Откат запрашивается на той же открытой сессии.
                    let _ = unsafe { FwpmTransactionAbort0(self.engine) };
                    return Err(wfp_err(
                        "Не удалось зафиксировать транзакцию WFP",
                        commit_rc,
                    ));
                }
                self.filter_ids = new_ids;
                self.applied_targets = targets.clone();
                self.applied_endpoints = vpn_endpoints.clone();
                self.applied_luids = tunnel_luids.clone();
                Ok(self.filter_ids.len())
            }
            Err(err) => {
                // SAFETY: Сессия открыта, транзакция начата и ещё не зафиксирована.
                let _ = unsafe { FwpmTransactionAbort0(self.engine) };
                Err(err)
            }
        }
    }

    /// Добавляет вновь отрезолвленные IP-адреса CDN без полного перестроения правил.
    pub fn add_target_ips(&mut self, fresh_ips: &BTreeSet<String>) -> io::Result<usize> {
        let delta: BTreeSet<String> = fresh_ips
            .iter()
            .filter(|ip| {
                !self.applied_targets.contains(*ip) && !self.applied_endpoints.contains(*ip)
            })
            .cloned()
            .collect();
        if delta.is_empty() {
            return Ok(0);
        }
        let delta_plan = plan_rules(&delta, &BTreeSet::new(), &BTreeSet::new());
        // SAFETY: `&mut self` удерживает исключительный доступ к открытой сессии.
        let rc = unsafe { FwpmTransactionBegin0(self.engine, 0) };
        if rc != ERROR_SUCCESS {
            return Err(wfp_err("Не удалось начать транзакцию WFP", rc));
        }
        let mut added_ids = Vec::new();
        let res = self.add_plan_filters(&delta_plan, &mut added_ids);
        if let Err(err) = res {
            // SAFETY: Транзакция открыта на этой сессии.
            let _ = unsafe { FwpmTransactionAbort0(self.engine) };
            return Err(err);
        }
        // SAFETY: Дескриптор той же сессии действителен до завершения транзакции.
        let commit_rc = unsafe { FwpmTransactionCommit0(self.engine) };
        if commit_rc != ERROR_SUCCESS {
            // SAFETY: При ошибке фиксации откат запрашивается на открытой сессии.
            let _ = unsafe { FwpmTransactionAbort0(self.engine) };
            return Err(wfp_err(
                "Не удалось зафиксировать обновление адресов WFP",
                commit_rc,
            ));
        }
        let count = added_ids.len();
        self.filter_ids.extend(added_ids);
        self.applied_targets.extend(delta);
        Ok(count)
    }

    pub fn applied_luids(&self) -> &BTreeSet<u64> {
        &self.applied_luids
    }

    fn add_plan_filters(&self, plan: &WfpRulePlan, out_ids: &mut Vec<u64>) -> io::Result<()> {
        for &(addr, mask) in &plan.allow_v4 {
            out_ids.push(self.add_v4_filter(
                "Takt KS Allow VPN Endpoint v4",
                addr,
                mask,
                FWP_ACTION_PERMIT,
                WEIGHT_PERMIT_ENDPOINT,
            )?);
        }
        for &(addr, prefix) in &plan.allow_v6 {
            out_ids.push(self.add_v6_filter(
                "Takt KS Allow VPN Endpoint v6",
                addr,
                prefix,
                FWP_ACTION_PERMIT,
                WEIGHT_PERMIT_ENDPOINT,
            )?);
        }
        for &(addr, mask) in &plan.allow_lan_v4 {
            out_ids.push(self.add_v4_filter(
                "Takt KS Allow LAN v4",
                addr,
                mask,
                FWP_ACTION_PERMIT,
                WEIGHT_PERMIT_LAN,
            )?);
        }
        for &(addr, prefix) in &plan.allow_lan_v6 {
            out_ids.push(self.add_v6_filter(
                "Takt KS Allow LAN v6",
                addr,
                prefix,
                FWP_ACTION_PERMIT,
                WEIGHT_PERMIT_LAN,
            )?);
        }
        for &luid in &plan.tunnel_luids {
            out_ids.push(self.add_iface_filter(
                "Takt KS Allow Tunnel v4",
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                luid,
            )?);
            out_ids.push(self.add_iface_filter(
                "Takt KS Allow Tunnel v6",
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                luid,
            )?);
        }
        for &(addr, mask) in &plan.block_v4 {
            out_ids.push(self.add_v4_filter(
                "Takt KS Block AI v4",
                addr,
                mask,
                FWP_ACTION_BLOCK,
                WEIGHT_BLOCK_TARGET,
            )?);
        }
        for &(addr, prefix) in &plan.block_v6 {
            out_ids.push(self.add_v6_filter(
                "Takt KS Block AI v6",
                addr,
                prefix,
                FWP_ACTION_BLOCK,
                WEIGHT_BLOCK_TARGET,
            )?);
        }
        if plan.block_webrtc_udp {
            for &port in domains::STUN_UDP_PORTS {
                out_ids.push(self.add_udp_port_block(
                    "Takt KS Block STUN UDP v4",
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    port,
                )?);
                out_ids.push(self.add_udp_port_block(
                    "Takt KS Block STUN UDP v6",
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    port,
                )?);
            }
            let (low, high) = domains::STUN_UDP_PORT_RANGE;
            out_ids.push(self.add_udp_port_range_block(
                "Takt KS Block WebRTC STUN Range v4",
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                low,
                high,
            )?);
            out_ids.push(self.add_udp_port_range_block(
                "Takt KS Block WebRTC STUN Range v6",
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                low,
                high,
            )?);
        }
        for exe_path in &plan.strict_udp_app_paths {
            if let Ok(id) = self.add_app_udp_block(
                "Takt KS Block App Direct UDP v4",
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                exe_path,
            ) {
                out_ids.push(id);
            }
            if let Ok(id) = self.add_app_udp_block(
                "Takt KS Block App Direct UDP v6",
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                exe_path,
            ) {
                out_ids.push(id);
            }
        }
        for exe_path in &plan.strict_all_app_paths {
            if let Ok(id) = self.add_app_all_block(
                "Takt KS Block Claude Direct All v4",
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                exe_path,
            ) {
                out_ids.push(id);
            }
            if let Ok(id) = self.add_app_all_block(
                "Takt KS Block Claude Direct All v6",
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                exe_path,
            ) {
                out_ids.push(id);
            }
        }
        Ok(())
    }

    fn udp_protocol_condition() -> FWPM_FILTER_CONDITION0 {
        FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_PROTOCOL,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT8,
                // SAFETY: C-union допускает нулевую инициализацию, активное поле `uint8`.
                Anonymous: unsafe {
                    let mut u = zeroed::<windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0_0>();
                    u.uint8 = IP_PROTO_UDP;
                    u
                },
            },
        }
    }

    fn port_u16_value(port: u16) -> FWP_VALUE0 {
        FWP_VALUE0 {
            r#type: FWP_UINT16,
            // SAFETY: C-union допускает нулевую инициализацию, активное поле `uint16`.
            Anonymous: unsafe {
                let mut u = zeroed::<
                    windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_VALUE0_0,
                >();
                u.uint16 = port;
                u
            },
        }
    }

    fn add_udp_port_block(&self, label: &str, layer: GUID, port: u16) -> io::Result<u64> {
        let mut conds = [
            Self::udp_protocol_condition(),
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT16,
                    // SAFETY: C-union допускает нулевую инициализацию, активное поле `uint16`.
                    Anonymous: unsafe {
                        let mut u = zeroed::<windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0_0>();
                        u.uint16 = port;
                        u
                    },
                },
            },
        ];
        self.add_filter(
            label,
            layer,
            FWP_ACTION_BLOCK,
            WEIGHT_BLOCK_TARGET,
            &mut conds,
        )
    }

    fn add_udp_port_range_block(
        &self,
        label: &str,
        layer: GUID,
        low: u16,
        high: u16,
    ) -> io::Result<u64> {
        let mut range = FWP_RANGE0 {
            valueLow: Self::port_u16_value(low),
            valueHigh: Self::port_u16_value(high),
        };
        let mut conds = [
            Self::udp_protocol_condition(),
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                matchType: FWP_MATCH_RANGE,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_RANGE_TYPE,
                    // SAFETY: `range` живёт до возврата `add_filter`.
                    Anonymous: unsafe {
                        let mut u = zeroed::<windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0_0>();
                        u.rangeValue = &mut range;
                        u
                    },
                },
            },
        ];
        self.add_filter(
            label,
            layer,
            FWP_ACTION_BLOCK,
            WEIGHT_BLOCK_TARGET,
            &mut conds,
        )
    }

    fn add_app_udp_block(&self, label: &str, layer: GUID, exe_path: &Path) -> io::Result<u64> {
        let mut app_id: *mut FWP_BYTE_BLOB = null_mut();
        let path_w = wide(exe_path);
        // SAFETY: `path_w` — UTF-16 с завершающим NUL; `app_id` выделяется WFP и освобождается ниже.
        let rc = unsafe { FwpmGetAppIdFromFileName0(path_w.as_ptr(), &mut app_id) };
        if rc != ERROR_SUCCESS || app_id.is_null() {
            return Err(wfp_err("Не удалось получить AppId приложения для WFP", rc));
        }
        let mut range = FWP_RANGE0 {
            valueLow: Self::port_u16_value(HIGH_UDP_MIN_PORT),
            valueHigh: Self::port_u16_value(HIGH_UDP_MAX_PORT),
        };
        let mut conds = [
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    // SAFETY: `app_id` валиден до вызова `FwpmFreeMemory0` после `add_filter`.
                    Anonymous: unsafe {
                        let mut u = zeroed::<windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0_0>();
                        u.byteBlob = app_id;
                        u
                    },
                },
            },
            Self::udp_protocol_condition(),
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                matchType: FWP_MATCH_RANGE,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_RANGE_TYPE,
                    // SAFETY: `range` живёт до возврата `add_filter`.
                    Anonymous: unsafe {
                        let mut u = zeroed::<windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0_0>();
                        u.rangeValue = &mut range;
                        u
                    },
                },
            },
        ];
        let res = self.add_filter(
            label,
            layer,
            FWP_ACTION_BLOCK,
            WEIGHT_BLOCK_TARGET,
            &mut conds,
        );
        // SAFETY: Освобождаем память, выделенную `FwpmGetAppIdFromFileName0`.
        unsafe { FwpmFreeMemory0((&mut app_id as *mut *mut FWP_BYTE_BLOB).cast()) };
        res
    }

    fn add_app_all_block(&self, label: &str, layer: GUID, exe_path: &Path) -> io::Result<u64> {
        let mut app_id: *mut FWP_BYTE_BLOB = null_mut();
        let path_w = wide(exe_path);
        // SAFETY: `path_w` — UTF-16 с завершающим NUL; `app_id` выделяется WFP и освобождается ниже.
        let rc = unsafe { FwpmGetAppIdFromFileName0(path_w.as_ptr(), &mut app_id) };
        if rc != ERROR_SUCCESS || app_id.is_null() {
            return Err(wfp_err("Не удалось получить AppId Claude для WFP", rc));
        }
        let mut cond = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_APP_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_BYTE_BLOB_TYPE,
                // SAFETY: `app_id` валиден до вызова `FwpmFreeMemory0` после `add_filter`.
                Anonymous: unsafe {
                    let mut u = zeroed::<windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0_0>();
                    u.byteBlob = app_id;
                    u
                },
            },
        };
        let res = self.add_filter(
            label,
            layer,
            FWP_ACTION_BLOCK,
            WEIGHT_BLOCK_TARGET,
            std::slice::from_mut(&mut cond),
        );
        // SAFETY: Освобождаем память, выделенную `FwpmGetAppIdFromFileName0`.
        unsafe { FwpmFreeMemory0((&mut app_id as *mut *mut FWP_BYTE_BLOB).cast()) };
        res
    }

    fn add_v4_filter(
        &self,
        label: &str,
        addr: u32,
        mask: u32,
        action: u32,
        weight: u8,
    ) -> io::Result<u64> {
        let mut addr_mask = FWP_V4_ADDR_AND_MASK { addr, mask };
        let mut cond = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_V4_ADDR_MASK,
                // SAFETY: Нулевая инициализация допустима для C-union. Тег задаёт
                // активное поле `v4AddrMask`, а `addr_mask` живёт до возврата `add_filter`.
                Anonymous: unsafe {
                    let mut u = zeroed::<windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0_0>();
                    u.v4AddrMask = &mut addr_mask;
                    u
                },
            },
        };
        self.add_filter(
            label,
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            action,
            weight,
            std::slice::from_mut(&mut cond),
        )
    }

    fn add_v6_filter(
        &self,
        label: &str,
        addr: [u8; 16],
        prefix: u8,
        action: u32,
        weight: u8,
    ) -> io::Result<u64> {
        let mut addr_mask = FWP_V6_ADDR_AND_MASK {
            addr,
            prefixLength: prefix,
        };
        let mut cond = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_V6_ADDR_MASK,
                // SAFETY: Нулевая инициализация допустима для C-union. Тег задаёт
                // активное поле `v6AddrMask`, а `addr_mask` живёт до возврата `add_filter`.
                Anonymous: unsafe {
                    let mut u = zeroed::<windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0_0>();
                    u.v6AddrMask = &mut addr_mask;
                    u
                },
            },
        };
        self.add_filter(
            label,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            action,
            weight,
            std::slice::from_mut(&mut cond),
        )
    }

    fn add_iface_filter(&self, label: &str, layer: GUID, luid: u64) -> io::Result<u64> {
        let mut luid_val = luid;
        let mut cond = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT64,
                // SAFETY: Нулевая инициализация допустима для C-union. WFP читает
                // `uint64` по указателю на `luid_val`, который живёт до возврата `add_filter`.
                Anonymous: unsafe {
                    let mut u = zeroed::<windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0_0>();
                    u.uint64 = &mut luid_val;
                    u
                },
            },
        };
        self.add_filter(
            label,
            layer,
            FWP_ACTION_PERMIT,
            WEIGHT_PERMIT_TUNNEL,
            std::slice::from_mut(&mut cond),
        )
    }

    fn add_filter(
        &self,
        label: &str,
        layer: GUID,
        action_type: u32,
        weight: u8,
        conds: &mut [FWPM_FILTER_CONDITION0],
    ) -> io::Result<u64> {
        let mut name = wide(label);
        let mut provider_key = TAKT_KS_PROVIDER_GUID;
        let mut filter = FWPM_FILTER0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: name.as_mut_ptr(),
                description: null_mut(),
            },
            providerKey: &mut provider_key,
            layerKey: layer,
            subLayerKey: TAKT_KS_SUBLAYER_GUID,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                // SAFETY: C-union допускает нулевую инициализацию, а тег `FWP_UINT8`
                // соответствует записанному полю `uint8`.
                Anonymous: unsafe {
                    let mut u = zeroed::<windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_VALUE0_0>();
                    u.uint8 = weight;
                    u
                },
            },
            numFilterConditions: conds.len() as u32,
            filterCondition: conds.as_mut_ptr(),
            ..Default::default()
        };
        filter.action.r#type = action_type;

        let mut id = 0u64;
        // SAFETY: Сессия открыта. Имя с NUL, GUID и ровно одно условие со своим
        // значением живут до возврата WFP. `id` доступен для записи результата.
        let rc = unsafe { FwpmFilterAdd0(self.engine, &filter, null_mut(), &mut id) };
        if rc != ERROR_SUCCESS {
            return Err(wfp_err("Не удалось добавить фильтр WFP", rc));
        }
        Ok(id)
    }

    /// Пересчитывает фактическое количество фильтров провайдера Такт в ядре BFE.
    pub fn kernel_rule_count(&self) -> usize {
        self.count_layer(FWPM_LAYER_ALE_AUTH_CONNECT_V4)
            + self.count_layer(FWPM_LAYER_ALE_AUTH_CONNECT_V6)
    }

    fn count_layer(&self, layer: GUID) -> usize {
        let mut provider_key = TAKT_KS_PROVIDER_GUID;
        let tmpl = FWPM_FILTER_ENUM_TEMPLATE0 {
            providerKey: &mut provider_key,
            layerKey: layer,
            enumType: FWP_FILTER_ENUM_OVERLAPPING,
            actionMask: 0xFFFF_FFFF,
            ..Default::default()
        };
        let mut enum_handle: HANDLE = null_mut();
        // SAFETY: Шаблон и его GUID живут до конца вызова, `enum_handle` — выходной HANDLE.
        if unsafe { FwpmFilterCreateEnumHandle0(self.engine, &tmpl, &mut enum_handle) }
            != ERROR_SUCCESS
            || enum_handle.is_null()
        {
            return 0;
        }
        let mut total = 0usize;
        loop {
            let mut entries: *mut *mut FWPM_FILTER0 = null_mut();
            let mut returned = 0u32;
            // SAFETY: Перечислитель создан на этой сессии. WFP пишет только в два
            // локальных выходных параметра и сам выделяет массив результатов.
            let rc = unsafe {
                FwpmFilterEnum0(self.engine, enum_handle, 256, &mut entries, &mut returned)
            };
            if rc != ERROR_SUCCESS || returned == 0 {
                if !entries.is_null() {
                    // SAFETY: Это выходной указатель WFP. Освобождаем весь массив
                    // через адрес указателя. Записи по отдельности освобождать нельзя.
                    unsafe {
                        FwpmFreeMemory0((&mut entries as *mut *mut *mut FWPM_FILTER0).cast())
                    };
                }
                break;
            }
            total += returned as usize;
            // SAFETY: Освобождаем страницу, выделенную WFP, ровно один раз.
            unsafe { FwpmFreeMemory0((&mut entries as *mut *mut *mut FWPM_FILTER0).cast()) };
            if returned < 256 {
                break;
            }
        }
        // SAFETY: Перечислитель принадлежит этой открытой сессии, страницы уже освобождены.
        unsafe { FwpmFilterDestroyEnumHandle0(self.engine, enum_handle) };
        total
    }

    pub fn clear_filters(&mut self) {
        if self.engine.is_null() || self.filter_ids.is_empty() {
            return;
        }
        // SAFETY: Сессия открыта, `&mut self` исключает одновременный доступ к ней.
        if unsafe { FwpmTransactionBegin0(self.engine, 0) } == ERROR_SUCCESS {
            for &id in &self.filter_ids {
                // SAFETY: ID получен на этой сессии и передаётся по значению.
                let _ = unsafe { FwpmFilterDeleteById0(self.engine, id) };
            }
            // SAFETY: Транзакция успешно начата выше на том же дескрипторе.
            if unsafe { FwpmTransactionCommit0(self.engine) } != ERROR_SUCCESS {
                // SAFETY: Сессия остаётся открытой для попытки отката.
                let _ = unsafe { FwpmTransactionAbort0(self.engine) };
            }
        }
        self.filter_ids.clear();
        self.applied_targets.clear();
        self.applied_endpoints.clear();
        self.applied_luids.clear();
    }

    pub fn teardown(&mut self) {
        if self.engine.is_null() {
            return;
        }
        self.clear_filters();
        // SAFETY: Сессия ещё открыта, указатель на GUID действителен до возврата.
        let rc = unsafe { FwpmSubLayerDeleteByKey0(self.engine, &TAKT_KS_SUBLAYER_GUID) };
        let _ = rc == ERROR_SUCCESS || rc == FWP_E_SUBLAYER_NOT_FOUND;
        // SAFETY: Сессия ещё открыта, указатель на GUID действителен до возврата.
        let rc = unsafe { FwpmProviderDeleteByKey0(self.engine, &TAKT_KS_PROVIDER_GUID) };
        let _ = rc == ERROR_SUCCESS || rc == FWP_E_PROVIDER_NOT_FOUND;
        // SAFETY: Контроллер владеет дескриптором и обнуляет его сразу после вызова.
        unsafe { FwpmEngineClose0(self.engine) };
        self.engine = null_mut();
    }
}

impl Drop for WfpController {
    fn drop(&mut self) {
        self.teardown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_plan_splits_v4_v6_endpoints_and_tunnels() {
        let targets = BTreeSet::from([
            "160.79.104.0/23".to_owned(),
            "2607:6bc0::/48".to_owned(),
            "1.2.3.4".to_owned(),
        ]);
        let endpoints = BTreeSet::from(["203.0.113.7".to_owned(), "2001:db8::1".to_owned()]);
        let luids = BTreeSet::from([0x0006_0000_0000_0001u64]);

        let plan = plan_rules(&targets, &endpoints, &luids);
        assert_eq!(plan.allow_v4, vec![(0xCB00_7107, 0xFFFF_FFFF)]);
        assert_eq!(plan.allow_v6.len(), 1);
        assert_eq!(plan.tunnel_luids, vec![0x0006_0000_0000_0001u64]);
        assert_eq!(plan.block_v4.len(), 2);
        assert_eq!(plan.block_v6.len(), 1);
        assert_eq!(plan.allow_lan_v4.len(), LAN_ALLOW_V4.len());
        assert_eq!(plan.allow_lan_v6.len(), LAN_ALLOW_V6.len());
        let base_total = 7 + LAN_ALLOW_V4.len() + LAN_ALLOW_V6.len();
        assert_eq!(plan.total_filters(), base_total);
        let weights = [
            std::hint::black_box(WEIGHT_PERMIT_ENDPOINT),
            std::hint::black_box(WEIGHT_PERMIT_LAN),
            std::hint::black_box(WEIGHT_PERMIT_TUNNEL),
            std::hint::black_box(WEIGHT_BLOCK_TARGET),
        ];
        assert!(weights[0] > weights[1] && weights[1] > weights[2] && weights[2] > weights[3]);

        let apps = vec![PathBuf::from(
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        )];
        let claude_apps = vec![PathBuf::from(
            r"C:\Users\u\AppData\Local\AnthropicClaude\claude.exe",
        )];
        let webrtc_plan = plan_rules_ex(&targets, &endpoints, &luids, true, &apps, &claude_apps);
        assert_eq!(webrtc_plan.allow_lan_v4.len(), LAN_ALLOW_V4.len());
        assert_eq!(webrtc_plan.allow_lan_v6.len(), LAN_ALLOW_V6.len());
        assert_eq!(webrtc_plan.total_filters(), base_total + 8 + 2 + 2);
        let app_lock_only = plan_rules_ex(&targets, &endpoints, &luids, false, &[], &claude_apps);
        assert_eq!(app_lock_only.allow_lan_v4.len(), LAN_ALLOW_V4.len());
        assert_eq!(app_lock_only.allow_lan_v6.len(), LAN_ALLOW_V6.len());
        assert_eq!(app_lock_only.total_filters(), base_total + 2);
    }
}
