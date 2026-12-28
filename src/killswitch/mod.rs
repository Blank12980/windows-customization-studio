//! Kill Switch для ИИ-сервисов на Windows:
//! - Ядро фаервола на Windows Filtering Platform (`wfp`)
//! - Определение VPN-туннеля, System Proxy, зонд утечек и внешний IP (`net`)
//! - Поиск и заморозка ИИ-процессов без затрагивания терминальных CLI (`procs`)
//! - Списки ИИ-сервисов, подсетей и парсинг VPN-ссылок (`domains`)
//! - Повышенный фоновый демон и CLI (`daemon`)

pub(crate) mod daemon;
pub(crate) mod domains;
pub(crate) mod net;
pub(crate) mod procs;
pub(crate) mod wfp;

use crate::profiles;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub(crate) use daemon::{
    Command, cli_mode, daemon_mode, ensure_daemon, is_daemon_alive, local_idle_snapshot,
    run_full_self_test, send_command,
};
pub(crate) use net::{GeoIpInfo, TunnelMode};
pub(crate) use procs::ProcessInfoItem;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TunnelEvent {
    None,
    Dropped,
    Restored,
}

/// Определяет реальный обрыв туннеля с задержкой 4 с, чтобы короткие переподключения
/// VPN-клиента не вызывали лишнюю заморозку процессов.
#[derive(Clone, Debug, Default)]
pub(crate) struct TunnelWatch {
    was_up: bool,
    down_since: Option<f64>,
}

impl TunnelWatch {
    pub const GRACE_SECS: f64 = 4.0;

    pub fn reset(&mut self) {
        self.was_up = false;
        self.down_since = None;
    }

    pub fn update(
        &mut self,
        is_vpn: bool,
        live: bool,
        breached: bool,
        now_secs: f64,
    ) -> TunnelEvent {
        if is_vpn {
            self.was_up = true;
            self.down_since = None;
            return if breached {
                TunnelEvent::Restored
            } else {
                TunnelEvent::None
            };
        }
        if !(live && self.was_up && !breached) {
            self.was_up = false;
            self.down_since = None;
            return TunnelEvent::None;
        }
        let Some(since) = self.down_since else {
            self.down_since = Some(now_secs);
            return TunnelEvent::None;
        };
        if now_secs - since < Self::GRACE_SECS {
            return TunnelEvent::None;
        }
        self.was_up = false;
        self.down_since = None;
        TunnelEvent::Dropped
    }
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct KillSwitchConfig {
    #[serde(default = "domains::default_enabled_services")]
    pub services: Vec<String>,
    #[serde(default = "default_true")]
    pub auto_freeze: bool,
    #[serde(default)]
    pub prevented_leak_count: u64,
    /// Только имя хоста или IP VPN-сервера (ключи и UUID из ссылки никогда не сохраняются).
    #[serde(default)]
    pub custom_vpn_endpoint: Option<String>,
    /// Кэш адресов VPN-сервера на случай, если при падении туннеля DNS недоступен.
    #[serde(default)]
    pub custom_vpn_ips: Vec<String>,
    #[serde(default = "default_true")]
    pub sound_alerts: bool,
    #[serde(default = "default_true")]
    pub show_external_ip: bool,
    /// Пользовательские домены, которые защищаются Kill Switch и маршрутизируются через Split TUN.
    #[serde(default)]
    pub custom_domains: Vec<String>,
    /// Блокировать прямые UDP-запросы STUN/TURN (порты 3478, 3479, 5349, 19302–19309) вне туннеля.
    #[serde(default = "default_true")]
    pub block_webrtc_udp: bool,
    /// Строгий режим: блокировать весь прямой UDP (порты 1024–65535) для браузеров и Claude Desktop при Full TUN.
    #[serde(default)]
    pub strict_browser_udp_block: bool,
    /// Блокировать общие подсети Cloudflare в WFP при активном Full TUN.
    #[serde(default)]
    pub block_cloudflare_cidrs: bool,
}

impl Default for KillSwitchConfig {
    fn default() -> Self {
        Self {
            services: domains::default_enabled_services(),
            auto_freeze: true,
            prevented_leak_count: 0,
            custom_vpn_endpoint: None,
            custom_vpn_ips: Vec::new(),
            sound_alerts: true,
            show_external_ip: true,
            custom_domains: Vec::new(),
            block_webrtc_udp: true,
            strict_browser_udp_block: false,
            block_cloudflare_cidrs: false,
        }
    }
}

impl KillSwitchConfig {
    pub fn path_in(data_dir: &Path) -> PathBuf {
        data_dir.join("killswitch-config.v1.json")
    }

    pub fn frozen_path_in(data_dir: &Path) -> PathBuf {
        data_dir.join("killswitch-frozen.v1.json")
    }

    pub fn load_from(data_dir: &Path) -> Self {
        let path = Self::path_in(data_dir);
        let Ok(bytes) = fs::read(&path) else {
            return Self::default();
        };
        let Ok(mut cfg) = serde_json::from_slice::<Self>(&bytes) else {
            return Self::default();
        };
        let mut changed = false;
        let normalized = domains::normalize_service_keys(&cfg.services);
        if normalized != cfg.services {
            cfg.services = normalized;
            changed = true;
        }
        if let Some(stored) = cfg.custom_vpn_endpoint.clone() {
            let safe = domains::parse_endpoint_host(&stored)
                .filter(|host| !domains::is_protected_ai_host(host));
            if safe.as_deref() != Some(stored.as_str()) {
                cfg.custom_vpn_endpoint = safe;
                cfg.custom_vpn_ips.clear();
                changed = true;
            }
        }
        let normalized_custom = domains::normalize_custom_domains(&cfg.custom_domains);
        if normalized_custom != cfg.custom_domains {
            cfg.custom_domains = normalized_custom;
            changed = true;
        }
        if changed {
            let _ = cfg.save_to(data_dir);
        }
        cfg
    }

    pub fn load() -> Self {
        match profiles::data_dir() {
            Ok(dir) => Self::load_from(&dir),
            Err(_) => Self::default(),
        }
    }

    pub fn save_to(&self, data_dir: &Path) -> io::Result<()> {
        fs::create_dir_all(data_dir)?;
        let mut bytes = serde_json::to_vec_pretty(self).map_err(io::Error::other)?;
        bytes.push(b'\n');
        profiles::write_atomic(&Self::path_in(data_dir), &bytes)
    }

    pub fn save(&self) -> io::Result<()> {
        let dir = profiles::data_dir()?;
        self.save_to(&dir)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct KillSwitchState {
    pub is_guard_active: bool,
    pub is_paused: bool,
    pub pause_remaining_seconds: u32,
    pub current_interface: String,
    pub is_vpn: bool,
    pub tunnel_mode: TunnelMode,
    pub is_breached: bool,
    pub frozen_pids: Vec<u32>,
    pub protected_processes: Vec<ProcessInfoItem>,
    pub prevented_leak_count: u64,
    pub rule_count: usize,
    pub leak_probe_passed: Option<bool>,
    pub last_breach_epoch: Option<u64>,
    pub enabled_services: Vec<String>,
    pub auto_freeze: bool,
    pub custom_vpn_endpoint: Option<String>,
    pub vpn_endpoint_ips: Vec<String>,
    #[serde(default)]
    pub custom_domains: Vec<String>,
    #[serde(default = "default_true")]
    pub block_webrtc_udp: bool,
    #[serde(default)]
    pub strict_browser_udp_block: bool,
    #[serde(default)]
    pub block_cloudflare_cidrs: bool,
    #[serde(default)]
    pub stun_probe_passed: Option<bool>,
    #[serde(default)]
    pub stun_leaked_ip: Option<String>,
    #[serde(default)]
    pub vpn_managed_running: bool,
    #[serde(default)]
    pub vpn_managed_pid: Option<u32>,
    #[serde(default)]
    pub vpn_managed_profile: Option<String>,
    #[serde(default)]
    pub vpn_managed_mode: Option<String>,
    #[serde(default)]
    pub vpn_managed_error: Option<String>,
    pub last_error: Option<String>,
    pub daemon_running: bool,
}

impl Default for KillSwitchState {
    fn default() -> Self {
        Self {
            is_guard_active: false,
            is_paused: false,
            pause_remaining_seconds: 0,
            current_interface: "unknown".into(),
            is_vpn: false,
            tunnel_mode: TunnelMode::None,
            is_breached: false,
            frozen_pids: Vec::new(),
            protected_processes: Vec::new(),
            prevented_leak_count: 0,
            rule_count: 0,
            leak_probe_passed: None,
            last_breach_epoch: None,
            enabled_services: domains::default_enabled_services(),
            auto_freeze: true,
            custom_vpn_endpoint: None,
            vpn_endpoint_ips: Vec::new(),
            custom_domains: Vec::new(),
            block_webrtc_udp: true,
            strict_browser_udp_block: false,
            block_cloudflare_cidrs: false,
            stun_probe_passed: None,
            stun_leaked_ip: None,
            vpn_managed_running: false,
            vpn_managed_pid: None,
            vpn_managed_profile: None,
            vpn_managed_mode: None,
            vpn_managed_error: None,
            last_error: None,
            daemon_running: false,
        }
    }
}

impl KillSwitchState {
    /// Фаервол реально фильтрует трафик прямо сейчас.
    pub fn is_firewall_live(&self) -> bool {
        self.is_guard_active
            && !self.is_paused
            && self.rule_count > 0
            && self.leak_probe_passed != Some(false)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TestLineKind {
    Ok,
    Warn,
    Fail,
    Info,
}

#[derive(Clone, Debug)]
pub(crate) struct SelfTestReport {
    pub passed: bool,
    pub lines: Vec<(TestLineKind, String)>,
    pub verdict: String,
    pub state: Option<KillSwitchState>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_tunnel_blinks_are_not_drops() {
        let mut watch = TunnelWatch::default();
        assert_eq!(watch.update(true, true, false, 0.0), TunnelEvent::None);
        assert_eq!(watch.update(false, true, false, 1.0), TunnelEvent::None);
        assert_eq!(watch.update(false, true, false, 3.0), TunnelEvent::None);
        assert_eq!(watch.update(true, true, false, 3.5), TunnelEvent::None);

        // Длительный обрыв >= 4 с срабатывает ровно один раз.
        assert_eq!(watch.update(false, true, false, 4.0), TunnelEvent::None);
        assert_eq!(watch.update(false, true, false, 7.5), TunnelEvent::None);
        assert_eq!(watch.update(false, true, false, 8.0), TunnelEvent::Dropped);
        assert_eq!(watch.update(false, true, true, 8.5), TunnelEvent::None);
        assert_eq!(watch.update(true, true, true, 9.0), TunnelEvent::Restored);

        // Включение при уже опущенном VPN не считается обрывом.
        watch.reset();
        assert_eq!(watch.update(false, true, false, 10.0), TunnelEvent::None);
        assert_eq!(watch.update(false, true, false, 60.0), TunnelEvent::None);

        // Потеря туннеля во время паузы не считается обрывом.
        assert_eq!(watch.update(true, true, false, 61.0), TunnelEvent::None);
        assert_eq!(watch.update(false, false, false, 62.0), TunnelEvent::None);
        assert_eq!(watch.update(false, true, false, 70.0), TunnelEvent::None);
    }

    #[test]
    fn config_round_trip_and_sanitizes_legacy_full_vpn_link() {
        let dir = std::env::temp_dir().join(format!("takt-ks-cfg-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let raw = r#"{
            "services": ["claude", "Gemini"],
            "custom_vpn_endpoint": "vless://secret-uuid@vpn.example.org:443?security=reality#My"
        }"#;
        fs::write(KillSwitchConfig::path_in(&dir), raw).unwrap();
        let loaded = KillSwitchConfig::load_from(&dir);
        assert_eq!(loaded.services, vec!["Claude", "Gemini"]);
        assert_eq!(
            loaded.custom_vpn_endpoint.as_deref(),
            Some("vpn.example.org")
        );
        assert!(loaded.auto_freeze);
        assert!(loaded.sound_alerts);
        assert!(loaded.show_external_ip);
        let _ = fs::remove_dir_all(&dir);
    }
}
