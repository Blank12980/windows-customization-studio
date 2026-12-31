use super::kit::TextInput;
use super::*;
use crate::{
    ai, claude_env, diag, dns, http, integrations, killswitch, menu, network, port_diag, profiles,
    proxy, transfer, vpn,
};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub(super) const WORK_DONE: u32 = WM_APP + 4;
pub(super) const DOWNLOAD_TIMER: usize = 2;
pub(super) const NETWORK_TIMER: usize = 3;
pub(super) const KILLSWITCH_TIMER: usize = 6;
pub(super) const LEDGER_DNS: WPARAM = 16;
const ADAPTERS: WPARAM = 17;
const TCP: WPARAM = 18;
pub(super) const EFFECTS_WRITE: WPARAM = 19;
pub(super) const VPN_CMD: WPARAM = 20;
pub(super) const VPN_PING: WPARAM = 21;
pub(super) const CLAUDE_AUDIT: WPARAM = 22;
pub(super) const CLAUDE_ACTION: WPARAM = 23;
pub(super) const LAST_JOB: WPARAM = CLAUDE_ACTION;

type Job<T> = Option<Receiver<io::Result<T>>>;

fn completed<T>(slot: &mut Job<T>) -> Option<io::Result<T>> {
    let result = match slot.as_ref()?.try_recv() {
        Ok(result) => result,
        Err(mpsc::TryRecvError::Empty) => return None,
        Err(mpsc::TryRecvError::Disconnected) => Err(io::Error::other("Фоновая задача прервана.")),
    };
    *slot = None;
    Some(result)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Field {
    Url,
    Sha,
    Base,
    Model,
    Key,
    Release,
    Domains,
    Scenario,
    StrategyGoal,
    DnsName,
    DnsServer,
    ProxyUrl,
    ProxyDomains,
    BenchUrl,
    SqmRouter,
    SqmPass,
    KsVpnEndpoint,
    CustomDomains,
    VpnName,
    VpnConfig,
    VpnPort,
    DpiListItem,
    TgProxyHost,
    TgProxyPort,
    TgProxySecret,
    MenuLabel,
    MenuCommand,
    MenuIcon,
    MenuExt,
    MenuFilter,
    TrayFilter,
    AiSvcDomains,
    AiSvcCidrs,
    AiSvcProcesses,
    AiSvcLaunchExe,
    AiSvcLaunchArgs,
    AiNewName,
    AiNewDomains,
    AiNewCidrs,
    AiNewProcesses,
    AiNewLaunchExe,
    AiNewLaunchArgs,
}

impl Field {
    pub(super) const ALL: [Self; 42] = [
        Self::Url,
        Self::Sha,
        Self::Base,
        Self::Model,
        Self::Key,
        Self::Release,
        Self::Domains,
        Self::Scenario,
        Self::StrategyGoal,
        Self::DnsName,
        Self::DnsServer,
        Self::ProxyUrl,
        Self::ProxyDomains,
        Self::BenchUrl,
        Self::SqmRouter,
        Self::SqmPass,
        Self::KsVpnEndpoint,
        Self::CustomDomains,
        Self::VpnName,
        Self::VpnConfig,
        Self::VpnPort,
        Self::DpiListItem,
        Self::TgProxyHost,
        Self::TgProxyPort,
        Self::TgProxySecret,
        Self::MenuLabel,
        Self::MenuCommand,
        Self::MenuIcon,
        Self::MenuExt,
        Self::MenuFilter,
        Self::TrayFilter,
        Self::AiSvcDomains,
        Self::AiSvcCidrs,
        Self::AiSvcProcesses,
        Self::AiSvcLaunchExe,
        Self::AiSvcLaunchArgs,
        Self::AiNewName,
        Self::AiNewDomains,
        Self::AiNewCidrs,
        Self::AiNewProcesses,
        Self::AiNewLaunchExe,
        Self::AiNewLaunchArgs,
    ];

    /// Поле со скрытым вводом.
    pub(super) fn password(self) -> bool {
        matches!(self, Self::Key | Self::SqmPass)
    }

    pub(super) fn hint(self) -> &'static str {
        match self {
            Self::Url => "HTTPS-адрес файла",
            Self::Sha => "Необязательный опубликованный SHA-256",
            Self::Base => "https://api.openai.com/v1",
            Self::Model => "ID модели",
            Self::Key => "Ключ API",
            Self::Release => "Версия выбранной сборки",
            Self::Domains => "example.org, example.net",
            Self::Scenario => "Сценарий (игры, видео, звонки)",
            Self::StrategyGoal => "Например: YouTube (TLS+QUIC) и Discord, обход сброса соединения",
            Self::DnsName => "example.org",
            Self::DnsServer => "IPv4 или IPv6 адрес DNS",
            Self::ProxyUrl => "http://хост:порт или socks5://хост:порт",
            Self::ProxyDomains => "Все сайты, если список пуст",
            Self::BenchUrl => "HTTPS-адрес тестового файла для замера (3 повтора)",
            Self::SqmRouter => "Адрес OpenWrt (например http://192.168.1.1)",
            Self::SqmPass => "Пароль root роутера OpenWrt",
            Self::KsVpnEndpoint => "vless://… , ss://… , trojan://… , vmess://… или IP:порт",
            Self::CustomDomains => "example.org, api.example.net (через запятую)",
            Self::VpnName => "Название профиля (необязательно)",
            Self::VpnConfig => {
                "vless://, trojan://, ss://, vmess://, hy2://, socks5://, http://, WireGuard .conf, JSON"
            }
            Self::VpnPort => "10809 (не 7890)",
            Self::DpiListItem => "Домен (youtube.com) или IP/CIDR для ipset-exclude",
            Self::TgProxyHost => "127.0.0.1 или 0.0.0.0",
            Self::TgProxyPort => "1443",
            Self::TgProxySecret => "32 hex-символа (или нажмите «Новый secret»)",
            Self::MenuLabel => "Например: Открыть в Блокноте",
            Self::MenuCommand => "Например: notepad.exe \"%1\"",
            Self::MenuIcon => r"Необязательно: C:\путь\программа.exe,0 или файл .ico",
            Self::MenuFilter | Self::TrayFilter => "Часть названия или пути",
            Self::MenuExt => "Только для файлов: .txt; .md (пусто — все файлы)",
            Self::AiSvcDomains | Self::AiNewDomains => {
                "api.example.com, app.example.com (через запятую)"
            }
            Self::AiSvcCidrs | Self::AiNewCidrs => "203.0.113.0/24, 198.51.100.10 (необязательно)",
            Self::AiSvcProcesses | Self::AiNewProcesses => "myapp.exe, helper.exe (необязательно)",
            Self::AiSvcLaunchExe | Self::AiNewLaunchExe => {
                r"C:\путь\к\программе.exe (необязательно)"
            }
            Self::AiSvcLaunchArgs | Self::AiNewLaunchArgs => {
                "--proxy={proxy} (необязательно, без shell)"
            }
            Self::AiNewName => "Например: LM Studio, Kiro IDE, мой прокси-сервис",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum ChannelChoice {
    #[default]
    Auto,
    MultiWan,
    Adapter(u64),
}

#[derive(Default)]
pub(super) struct KillSwitchUi {
    pub state: killswitch::KillSwitchState,
    pub config: killswitch::KillSwitchConfig,
    pub external_ip: String,
    pub external_country: String,
    pub last_geo: Option<killswitch::GeoIpInfo>,
    pub last_ip_key: String,
    pub last_ip_fetch: Option<Instant>,
    pub last_idle_scan: Option<Instant>,
    pub last_self_test: Option<killswitch::SelfTestReport>,
    pub was_breached: bool,
    pub has_initial_state: bool,
    pub poll_job: Option<Receiver<io::Result<killswitch::KillSwitchState>>>,
    pub cmd_job: Option<Receiver<io::Result<KsCmdWork>>>,
    pub test_job: Option<Receiver<io::Result<killswitch::SelfTestReport>>>,
    pub ip_job: Option<Receiver<io::Result<Option<killswitch::GeoIpInfo>>>>,
}

pub(super) struct KsCmdWork {
    pub message: String,
    pub error: bool,
    pub state: Option<killswitch::KillSwitchState>,
    pub sync_vpn_field: bool,
}

type VpnPingResult = Vec<(String, Option<u32>)>;

#[derive(Default)]
pub(super) struct VpnUi {
    pub store: vpn::VpnStore,
    pub singbox_exe: Option<PathBuf>,
    pub singbox_version: Option<String>,
    pub local_runner: vpn::core_bin::LocalProxyRunner,
    pub health: vpn::health::HealthTracker,
    pub connect_best_after_ping: bool,
    pub last_error: Option<String>,
    pub cmd_job: Option<Receiver<io::Result<VpnCmdWork>>>,
    pub ping_job: Option<Receiver<io::Result<VpnPingResult>>>,
}

pub(super) enum VpnCmdWork {
    CoreInstalled {
        exe: PathBuf,
        version: Option<String>,
    },
    ConnectedManaged {
        message: String,
        error: bool,
        state: Option<killswitch::KillSwitchState>,
    },
    Disconnected {
        message: String,
        state: Option<killswitch::KillSwitchState>,
    },
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum AiEnvTab {
    #[default]
    Services,
    General,
    Audit,
}

#[derive(Default)]
pub(super) struct ClaudeEnvUi {
    pub desktop: claude_env::ClaudeDesktopInfo,
    pub code: claude_env::ClaudeCodeStatus,
    pub env_snapshot: Option<claude_env::LocalEnvSnapshot>,
    pub unproxied: Vec<claude_env::UnproxiedService>,
    pub audit: Vec<claude_env::AuditItem>,
    pub has_audit: bool,
    pub audit_job: Option<Receiver<io::Result<ClaudeAuditWork>>>,
    pub action_job: Option<Receiver<io::Result<ClaudeActionWork>>>,
}

pub(super) struct ClaudeAuditWork {
    pub desktop: claude_env::ClaudeDesktopInfo,
    pub code: claude_env::ClaudeCodeStatus,
    pub env_snapshot: claude_env::LocalEnvSnapshot,
    pub unproxied: Vec<claude_env::UnproxiedService>,
    pub audit: Vec<claude_env::AuditItem>,
    pub geo: Option<killswitch::GeoIpInfo>,
}

pub(super) struct ClaudeActionWork {
    pub message: String,
    pub error: bool,
    pub refresh: bool,
}

struct FieldInputs([TextInput; Field::ALL.len()]);

impl Default for FieldInputs {
    fn default() -> Self {
        Self(std::array::from_fn(|_| TextInput::default()))
    }
}

#[derive(Default)]
pub(super) struct Tools {
    inputs: FieldInputs,
    ai_initialized: bool,
    pub adapters: Vec<network::Adapter>,
    adapter_sample: Option<Instant>,
    pub adapter_job: Job<(Instant, Vec<network::Adapter>)>,
    pub tcp_job: Job<(network::TcpDiagnostics, Option<String>)>,
    pub tcp_error: Option<String>,
    pub ledger_dns: Job<dns::Rules>,
    pub dns_error: Option<String>,
    pub proxy_has_auth: bool,
    pub channel_store: network::ChannelStore,
    pub channel_choice: ChannelChoice,
    pub speed_limit_mib: u64,
    pub download: Option<Download>,
    pub last_download: Option<transfer::Report>,
    pub template: Option<ai::Template>,
    pub draft: Option<ai::Draft>,
    pub active_zapret: Option<ai::ActiveZapretProfile>,
    pub strategy_target: ai::StrategyTarget,
    pub generated_strategy: Option<ai::GeneratedStrategy>,
    pub strategy_dry_run: Option<ai::DryRunReport>,
    pub use_vault_key: bool,
    pub include_diag_in_ai: bool,
    pub ai_test_report: Option<ai::TestReport>,
    pub ai_job: Option<Receiver<io::Result<AiWork>>>,
    pub dns_job: Option<Receiver<io::Result<DnsWork>>>,
    pub dns_review: Option<dns::Review>,
    pub dns_audit: Option<dns::DnsAudit>,
    pub takt_dns_rules: Vec<(String, std::net::IpAddr)>,
    pub browser: proxy::Browser,
    pub socks5_remote_dns: bool,
    pub disable_quic: bool,
    pub disable_webrtc_leak: bool,
    pub proxy_apps: Vec<proxy::AppSupport>,
    pub bench_job: Option<Receiver<io::Result<BenchWork>>>,
    pub benchmarks: diag::BenchmarkStore,
    pub tcp_diag: Option<network::TcpDiagnostics>,
    pub sqm_job: Option<Receiver<io::Result<SqmWork>>>,
    pub sqm_state: Option<diag::SqmSettings>,
    pub explorer_job: Option<Receiver<io::Result<()>>>,
    pub ks: KillSwitchUi,
    pub vpn: VpnUi,
    pub claude: ClaudeEnvUi,
    pub ai_services: crate::ai_services::AiServicesStore,
    pub ai_env_tab: AiEnvTab,
    pub ai_selected_service: String,
    pub ai_adding_custom: bool,
    pub svc_chromium_flags: bool,
    pub new_svc_enable: bool,
    pub new_svc_app_lock: bool,
    pub new_svc_chromium_flags: bool,
    pub integrations: Option<integrations::IntegrationSnapshot>,
    pub integrations_checked_at: Option<Instant>,
    pub integrations_job: Option<Receiver<io::Result<integrations::IntegrationSnapshot>>>,
    pub integration_action_job: Option<Receiver<io::Result<IntegrationActionWork>>>,
    pub opt_proc_job: Option<Receiver<io::Result<OptProcWork>>>,
    pub opt_elevated_job: Option<Receiver<io::Result<OptElevatedWork>>>,
    pub menu_job: Option<Receiver<io::Result<menu::Inventory>>>,
    pub pending_auto_install: Option<(usize, usize)>,
    pub github_latest: HashMap<&'static str, String>,
    pub custom_selected: usize,
}

pub(super) struct OptProcWork {
    pub ram: Option<Capacity>,
    pub procs: Vec<optimizer::ProcEntry>,
    pub hklm_gaming: bool,
    pub trim_note: Option<String>,
    pub feedback: Option<String>,
}

pub(super) struct OptElevatedWork {
    pub hklm_gaming: bool,
    pub message: String,
}

pub(super) struct IntegrationActionWork {
    pub message: String,
    pub error: bool,
    pub refresh_integrations: bool,
    pub refresh_disk: bool,
    pub updated_github_tag: Option<(&'static str, String)>,
}

pub(super) enum AiWork {
    Tested(ai::TestReport),
    Drafted(ai::Draft),
    StrategyGenerated(ai::GeneratedStrategy),
    StrategyDryRun(ai::DryRunReport),
}

pub(super) struct DnsWork {
    review: dns::Review,
    rules: Vec<(String, std::net::IpAddr)>,
    audit: dns::DnsAudit,
    status: &'static str,
}

pub(super) struct BenchWork {
    after: bool,
    report: diag::BenchmarkReport,
}

pub(super) struct SqmWork {
    settings: diag::SqmSettings,
    status: &'static str,
}

pub(super) struct Download {
    pub control: Arc<transfer::Control>,
    pub started: Instant,
    status: Receiver<io::Result<transfer::Report>>,
    pub canceling: bool,
}

impl Tools {
    pub fn init(&mut self) {
        self.socks5_remote_dns = true;
        self.disable_webrtc_leak = true;
        self.channel_store = network::ChannelStore::load().unwrap_or_default();
        self.benchmarks = diag::BenchmarkStore::load();
        let ks_cfg = killswitch::KillSwitchConfig::load();
        if let Some(host) = &ks_cfg.custom_vpn_endpoint {
            self.set(Field::KsVpnEndpoint, host);
        }
        if !ks_cfg.custom_domains.is_empty() {
            self.set(Field::CustomDomains, &ks_cfg.custom_domains.join(", "));
        }
        self.ks.external_ip = if ks_cfg.show_external_ip {
            "…".into()
        } else {
            "IP скрыт".into()
        };
        self.ks.external_country = if ks_cfg.show_external_ip {
            "определение…".into()
        } else {
            "проверка IP отключена".into()
        };
        self.ks.state.enabled_services = ks_cfg.services.clone();
        self.ks.state.auto_freeze = ks_cfg.auto_freeze;
        self.ks.state.prevented_leak_count = ks_cfg.prevented_leak_count;
        self.ks.state.custom_vpn_endpoint = ks_cfg.custom_vpn_endpoint.clone();
        self.ks.state.vpn_endpoint_ips = ks_cfg.custom_vpn_ips.clone();
        self.ks.state.custom_domains = ks_cfg.custom_domains.clone();
        self.ks.state.block_webrtc_udp = ks_cfg.block_webrtc_udp;
        self.ks.state.strict_browser_udp_block = ks_cfg.strict_browser_udp_block;
        self.ks.state.block_cloudflare_cidrs = ks_cfg.block_cloudflare_cidrs;
        self.ks.config = ks_cfg;

        if let Ok(dir) = profiles::data_dir() {
            let store = vpn::VpnStore::load_from(&dir);
            self.set(Field::VpnPort, &store.local_proxy_port.to_string());
            self.vpn.singbox_exe =
                vpn::core_bin::locate_singbox(store.custom_singbox_path.as_deref());
            self.vpn.store = store;
            self.ai_services = crate::ai_services::AiServicesStore::load_from(&dir);
        } else {
            self.set(Field::VpnPort, &vpn::DEFAULT_LOCAL_PROXY_PORT.to_string());
        }
        if self.ai_selected_service.is_empty() {
            self.ai_selected_service = "Claude".into();
        }
        self.new_svc_enable = true;
        self.sync_selected_service_fields();
        let cc_path = claude_env::claude_code_settings_path();
        self.claude.code = claude_env::read_claude_code_status(&cc_path);
    }

    pub(super) fn set_ai_env_tab(&mut self, tab: u8) {
        self.ai_env_tab = match tab {
            1 => AiEnvTab::General,
            2 => AiEnvTab::Audit,
            _ => AiEnvTab::Services,
        };
    }

    pub(super) fn select_ai_service(&mut self, key: String) {
        self.ai_selected_service = key;
        self.ai_adding_custom = false;
        self.sync_selected_service_fields();
    }

    pub(super) fn sync_selected_service_fields(&mut self) {
        let key = self.ai_selected_service.clone();
        if let Some(c) = self.ai_services.find_custom(&key).cloned() {
            self.set(Field::AiSvcDomains, &c.domains.join(", "));
            self.set(Field::AiSvcCidrs, &c.cidrs.join(", "));
            self.set(Field::AiSvcProcesses, &c.processes.join(", "));
            self.set(Field::AiSvcLaunchExe, &c.launch_exe);
            self.set(Field::AiSvcLaunchArgs, &c.launch_args);
            self.svc_chromium_flags = c.chromium_proxy_flags;
        } else if let Some(ov) = self.ai_services.overrides.get(&key).cloned() {
            self.set(Field::AiSvcDomains, &ov.extra_domains.join(", "));
            self.set(Field::AiSvcCidrs, &ov.extra_cidrs.join(", "));
            self.set(Field::AiSvcProcesses, &ov.extra_processes.join(", "));
            self.set(Field::AiSvcLaunchExe, &ov.launch_exe);
            self.set(Field::AiSvcLaunchArgs, &ov.launch_args);
            self.svc_chromium_flags = ov.chromium_proxy_flags;
        } else {
            self.set(Field::AiSvcDomains, "");
            self.set(Field::AiSvcCidrs, "");
            self.set(Field::AiSvcProcesses, "");
            self.set(Field::AiSvcLaunchExe, "");
            self.set(Field::AiSvcLaunchArgs, "");
            self.svc_chromium_flags = false;
        }
    }

    /// Поле изменено пользователем. `true`, если от этого устарел черновик или фильтр.
    pub fn input_edited(&mut self, field: Field) -> bool {
        let draft = matches!(field, Field::Release | Field::Domains | Field::Scenario);
        let dns = matches!(field, Field::DnsName | Field::DnsServer);
        let filter = matches!(field, Field::MenuFilter | Field::TrayFilter);
        (draft && self.draft.take().is_some())
            || (dns && self.dns_review.take().is_some())
            || filter
    }

    pub(super) fn input(&self, field: Field) -> &TextInput {
        &self.inputs.0[field as usize]
    }

    pub(super) fn input_mut(&mut self, field: Field) -> &mut TextInput {
        &mut self.inputs.0[field as usize]
    }

    pub(super) fn get(&self, field: Field) -> String {
        self.inputs.0[field as usize].text.trim().to_owned()
    }

    pub(super) fn set(&mut self, field: Field, value: &str) {
        self.inputs.0[field as usize].set(value);
    }

    pub(super) fn channel_label(&self) -> String {
        match self.channel_choice {
            ChannelChoice::Auto => "Канал: Авто ▾".into(),
            ChannelChoice::MultiWan => "Канал: Мульти-WAN ▾".into(),
            ChannelChoice::Adapter(id) => self
                .adapters
                .iter()
                .find(|a| a.id == id)
                .map_or_else(|| "Канал: Авто ▾".into(), |a| format!("{} ▾", a.name)),
        }
    }
}

pub(super) fn spawn<T: Send + 'static>(
    hwnd: HWND,
    index: WPARAM,
    job: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<Receiver<io::Result<T>>> {
    background::spawn(
        "takt-work",
        job,
        background::notify(hwnd as usize, WORK_DONE, index),
    )
}

impl App {
    pub(super) fn refresh_network(&mut self) {
        if self.tools.adapter_job.is_none() {
            match spawn(self.hwnd, ADAPTERS, || {
                let adapters = network::adapters()?;
                Ok((Instant::now(), adapters))
            }) {
                Ok(rx) => self.tools.adapter_job = Some(rx),
                Err(error) => self.report(Err(error), ""),
            }
        }
    }

    fn apply_adapters(&mut self, sampled: Instant, mut adapters: Vec<network::Adapter>) {
        if self.page == Page::Network && self.sampling_active() {
            if let Some(previous) = self.tools.adapter_sample.replace(sampled) {
                let elapsed = sampled.saturating_duration_since(previous);
                for adapter in &mut adapters {
                    if let Some(prior) = self.tools.adapters.iter().find(|p| p.id == adapter.id) {
                        adapter.update_rates(prior, elapsed);
                    }
                }
            }
        } else {
            self.tools.adapter_sample = None;
        }
        self.tools.adapters = adapters;
    }

    pub(super) fn refresh_ledger_dns(&mut self) {
        if self.hwnd.is_null() || self.tools.ledger_dns.is_some() || self.tools.dns_job.is_some() {
            return;
        }
        match spawn(self.hwnd, LEDGER_DNS, dns::list_takt_rules) {
            Ok(rx) => self.tools.ledger_dns = Some(rx),
            Err(error) => self.tools.dns_error = Some(error.to_string()),
        }
    }

    fn update_conflicts(&mut self) {
        if let Some(snap) = self.tools.integrations.as_mut() {
            snap.conflicts = integrations::audit_conflicts(
                snap,
                self.tools.ks.state.is_guard_active,
                &self.tools.ks.config.services,
                &self.tools.takt_dns_rules,
            );
        }
    }

    fn refresh_tcp(&mut self) {
        if self.tools.tcp_job.is_none() {
            match spawn(self.hwnd, TCP, || {
                Ok((network::read_tcp_diagnostics()?, None))
            }) {
                Ok(rx) => self.tools.tcp_job = Some(rx),
                Err(error) => self.tools.tcp_error = Some(error.to_string()),
            }
        }
    }

    pub(super) fn refresh_net_diag(&mut self) {
        self.refresh_network();
        self.ledger_flags.tcp = diag::has_tcp_rollback();
        self.refresh_tcp();
        if self.tools.get(Field::SqmPass).is_empty()
            && let Ok(Some(pw)) = diag::load_sqm_password()
        {
            self.tools.set(Field::SqmPass, &pw);
        }
    }

    pub(super) fn start_tcp_change(&mut self, undo: bool) -> io::Result<()> {
        if self.tools.tcp_job.is_some() {
            return Err(io::Error::other("Дождитесь завершения операции TCP."));
        }
        let hwnd = self.hwnd as usize;
        self.tools.tcp_job = Some(spawn(self.hwnd, TCP, move || {
            let (snapshot, message) = if undo {
                diag::rollback_tcp_ecn(hwnd as HWND)?
            } else {
                diag::toggle_tcp_ecn(hwnd as HWND)?
            };
            Ok((snapshot, Some(message)))
        })?);
        self.feedback = Some((false, "Ожидаем подтверждение Windows для TCP ECN…".into()));
        Ok(())
    }

    pub(super) fn refresh_ai(&mut self) {
        self.tools.active_zapret = ai::ActiveZapretProfile::load();
        if self.tools.ai_initialized {
            return;
        }
        self.tools.ai_initialized = true;
        match ai::Settings::load() {
            Ok(settings) => {
                self.tools.set(Field::Base, &settings.base_url);
                self.tools.set(Field::Model, &settings.model_id);
                self.tools.use_vault_key = settings.use_windows_vault;
                if settings.use_windows_vault
                    && let Ok(Some(key)) = ai::Settings::load_vault_key()
                {
                    self.tools.set(Field::Key, &key);
                }
            }
            Err(error) => self.report(Err(error), ""),
        }
    }

    fn ai_settings(&self) -> ai::Settings {
        ai::Settings {
            base_url: self.tools.get(Field::Base),
            model_id: self.tools.get(Field::Model),
            use_windows_vault: self.tools.use_vault_key,
        }
    }

    pub(super) fn command_tools(&mut self, action: Action) -> io::Result<()> {
        match action {
            Action::RunTransfer => self.run_transfer()?,
            Action::PauseTransfer => {
                if let Some(job) = &self.tools.download {
                    let (_, _, paused, _) = job.control.snapshot();
                    job.control.manual(!paused);
                }
            }
            Action::CancelTransfer => {
                if let Some(job) = &mut self.tools.download {
                    job.control.cancel();
                    job.canceling = true;
                }
            }
            Action::SelectChannel => {
                let mut labels: Vec<(String, ChannelChoice)> = vec![
                    ("Системный маршрут (авто)".into(), ChannelChoice::Auto),
                    (
                        "Мульти-WAN (подтверждённые каналы)".into(),
                        ChannelChoice::MultiWan,
                    ),
                ];
                for adapter in &self.tools.adapters {
                    if !adapter.ipv4.is_empty() {
                        labels.push((
                            format!("{} · {}", adapter.name, adapter.kind),
                            ChannelChoice::Adapter(adapter.id),
                        ));
                    }
                }
                let opts = labels
                    .iter()
                    .map(|(text, ch)| (text.as_str(), *ch == self.tools.channel_choice));
                if let Some(idx) = self.popup_for(action, opts) {
                    self.tools.channel_choice = labels[idx].1;
                }
            }
            Action::SpeedLimit => {
                let speeds = [0u64, 2, 5, 10, 25];
                let labels = ["Без лимита", "2 МиБ/с", "5 МиБ/с", "10 МиБ/с", "25 МиБ/с"];
                let opts = speeds
                    .iter()
                    .zip(labels)
                    .map(|(&s, label)| (label, s == self.tools.speed_limit_mib));
                if let Some(idx) = self.popup_for(action, opts) {
                    self.tools.speed_limit_mib = speeds[idx];
                    if let Some(job) = &self.tools.download {
                        job.control.set_limit_bps(speeds[idx] * 1024 * 1024);
                    }
                }
            }
            Action::BenchBefore | Action::BenchAfter => {
                if self.tools.bench_job.is_some() {
                    return Ok(());
                }
                let url = http::endpoint(&self.tools.get(Field::BenchUrl))?;
                let after = action == Action::BenchAfter;
                self.tools.bench_job = Some(spawn(self.hwnd, 4, move || {
                    Ok(BenchWork {
                        after,
                        report: diag::run_benchmark(&url, 3)?,
                    })
                })?);
                self.feedback = Some((false, "Выполняется серия замеров (3×)…".into()));
            }
            Action::ConfigureChannel => {
                if self.tools.adapters.is_empty() {
                    return Err(io::Error::other("Активные адаптеры не обнаружены."));
                }
                let choices: Vec<(String, u64)> = self
                    .tools
                    .adapters
                    .iter()
                    .map(|a| {
                        let cfg = self.tools.channel_store.get(a.id);
                        let wan = cfg.is_some_and(|c| c.independent_wan);
                        let metered = cfg.is_some_and(|c| c.metered);
                        (
                            format!(
                                "{} · WAN:{} · Лимит:{}",
                                a.name,
                                if wan { "да" } else { "нет" },
                                if metered { "моб" } else { "без" }
                            ),
                            a.id,
                        )
                    })
                    .collect();
                let opts = choices.iter().map(|(label, _)| (label.as_str(), false));
                if let Some(idx) = self.popup_for(action, opts) {
                    let adapter = &self.tools.adapters[idx];
                    let prev = self.tools.channel_store.get(adapter.id).cloned();
                    let next_wan = !prev.as_ref().is_some_and(|c| c.independent_wan);
                    let next_metered = adapter.kind == "Мобильный";
                    self.tools.channel_store.upsert(network::ChannelConfig {
                        luid: adapter.id,
                        name: adapter.name.clone(),
                        independent_wan: next_wan,
                        metered: next_metered,
                        quota_mib: if next_metered { Some(500) } else { None },
                        used_bytes: prev.map_or(0, |c| c.used_bytes),
                        enabled: true,
                    });
                    self.tools.channel_store.save()?;
                    self.feedback = Some((
                        false,
                        format!(
                            "{}: независимый WAN {}.",
                            adapter.name,
                            if next_wan {
                                "подтверждён"
                            } else {
                                "снят"
                            }
                        ),
                    ));
                }
            }
            Action::SqmCheck | Action::SqmApply | Action::SqmRollback => {
                if self.tools.sqm_job.is_some() {
                    return Ok(());
                }
                let router = self.tools.get(Field::SqmRouter);
                let pass = self.tools.get(Field::SqmPass);
                if !pass.is_empty() {
                    let _ = diag::save_sqm_password("root", &pass);
                }
                let op = if action == Action::SqmCheck {
                    0
                } else if action == Action::SqmRollback {
                    3
                } else {
                    let opts = [
                        (diag::SqmProfile::Cake.label(), false),
                        (diag::SqmProfile::FqCodel.label(), false),
                    ];
                    match self.popup_for(action, opts.into_iter()) {
                        Some(0) => 1,
                        Some(1) => 2,
                        _ => return Ok(()),
                    }
                };
                self.tools.sqm_job = Some(spawn(self.hwnd, 5, move || {
                    let (settings, status) = match op {
                        0 => (
                            diag::read_sqm(&router, "root", &pass)?,
                            "Настройки SQM прочитаны с роутера.",
                        ),
                        1 => (
                            diag::apply_sqm_profile(
                                &router,
                                "root",
                                &pass,
                                diag::SqmProfile::Cake,
                            )?,
                            "Профиль SQM CAKE применён и подтверждён.",
                        ),
                        2 => (
                            diag::apply_sqm_profile(
                                &router,
                                "root",
                                &pass,
                                diag::SqmProfile::FqCodel,
                            )?,
                            "Профиль SQM fq_codel применён и подтверждён.",
                        ),
                        _ => (
                            diag::rollback_sqm("root", &pass)?,
                            "Предыдущий профиль SQM восстановлен.",
                        ),
                    };
                    Ok(SqmWork { settings, status })
                })?);
                self.feedback = Some((false, "Обращаемся к OpenWrt ubus…".into()));
            }
            Action::TcpEcnToggle => self.start_tcp_change(false)?,
            Action::TcpEcnUndo => self.start_tcp_change(true)?,
            Action::AiSave => {
                let settings = self.ai_settings();
                settings.save()?;
                if self.tools.use_vault_key {
                    ai::Settings::save_vault_key(&self.tools.get(Field::Key))?;
                }
                self.feedback = Some((false, "Настройки провайдера ИИ сохранены.".into()));
            }
            Action::AiVaultToggle => {
                self.tools.use_vault_key = !self.tools.use_vault_key;
                if self.tools.use_vault_key {
                    let key = self.tools.get(Field::Key);
                    if !key.is_empty() {
                        ai::Settings::save_vault_key(&key)?;
                    }
                } else {
                    ai::Settings::delete_vault_key()?;
                }
                let settings = self.ai_settings();
                if settings.save().is_ok() {
                    self.feedback = Some((
                        false,
                        if self.tools.use_vault_key {
                            "Ключ будет храниться в локальном хранилище Windows."
                        } else {
                            "Ключ удалён из хранилища и остаётся только в памяти сеанса."
                        }
                        .into(),
                    ));
                }
            }
            Action::AiImport | Action::AiExport => {
                let export = action == Action::AiExport;
                if let Some(path) = profiles::pick_ai_settings(self.hwnd, export)? {
                    if export {
                        self.ai_settings().export_to(&path)?;
                        self.feedback = Some((
                            false,
                            "Адрес и модель ИИ экспортированы без ключа API.".into(),
                        ));
                    } else {
                        let imported = ai::Settings::import_from(&path)?;
                        self.tools.set(Field::Base, &imported.base_url);
                        self.tools.set(Field::Model, &imported.model_id);
                        self.tools.set(Field::Key, "");
                        self.tools.use_vault_key = false;
                        self.feedback = Some((
                            false,
                            "Настройки ИИ загружены. Введите ключ API заново.".into(),
                        ));
                    }
                }
            }
            Action::AiCheck | Action::SuggestDraft => {
                self.run_ai(action == Action::SuggestDraft)?
            }
            Action::DetectZapret => {
                let installs = ai::detect_installs();
                if installs.is_empty() {
                    return Err(io::Error::other(
                        "Локальные сборки zapret не найдены. Выберите .bat/.cmd вручную.",
                    ));
                }
                let mut choices = Vec::new();
                for inst in &installs {
                    let folder = inst
                        .root
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("zapret");
                    for tpl in &inst.templates {
                        choices.push((
                            format!(
                                "{} · {} ({}, {})",
                                tpl.file_name().unwrap_or_default().to_string_lossy(),
                                inst.engine.label(),
                                inst.release,
                                folder
                            ),
                            inst.release.clone(),
                            tpl.clone(),
                        ));
                    }
                }
                if choices.is_empty() {
                    return Err(io::Error::other(
                        "В папке zapret не найдено BAT/CMD-шаблонов.",
                    ));
                }
                let opts = choices.iter().map(|(label, _, _)| (label.as_str(), false));
                if let Some(idx) = self.popup_for(action, opts) {
                    let (_, release, path) = &choices[idx];
                    self.tools.set(Field::Release, release);
                    self.tools.template = Some(ai::Template::read(path, release)?);
                    self.tools.draft = None;
                    self.feedback = Some((
                        false,
                        format!("Выбран шаблон {} ({release}).", path.display()),
                    ));
                }
            }
            Action::PickTemplate => {
                if let Some(path) = profiles::pick_template(self.hwnd)? {
                    self.tools.template =
                        Some(ai::Template::read(&path, &self.tools.get(Field::Release))?);
                    self.tools.draft = None;
                }
            }
            Action::StrategyDiagConsent => {
                self.tools.include_diag_in_ai = !self.tools.include_diag_in_ai;
            }
            Action::ExportDraft => {
                if let Some(draft) = self.tools.draft.as_ref()
                    && let Some(path) = profiles::pick_draft(self.hwnd)?
                {
                    draft.export(&path)?;
                    self.feedback = Some((false, "Черновик экспортирован в JSON.".into()));
                }
            }
            Action::ApplyDraft => {
                let draft = self
                    .tools
                    .draft
                    .as_ref()
                    .ok_or_else(|| io::Error::other("Сначала соберите черновик."))?;
                let tpl = self
                    .tools
                    .template
                    .as_ref()
                    .ok_or_else(|| io::Error::other("Выберите шаблон профиля."))?;
                ai::apply_draft(draft, &tpl.path)?;
                self.tools.active_zapret = ai::ActiveZapretProfile::load();
                self.feedback = Some((
                    false,
                    "Списки доменов профиля применены с сохранением отката.".into(),
                ));
            }
            Action::RollbackDraft => {
                ai::rollback_draft()?;
                self.tools.active_zapret = ai::ActiveZapretProfile::load();
                self.feedback = Some((false, "Предыдущие списки zapret восстановлены.".into()));
            }
            Action::StrategyEngine => {
                let options = [
                    (
                        ai::StrategyTarget::Auto.label(),
                        self.tools.strategy_target == ai::StrategyTarget::Auto,
                    ),
                    (
                        ai::StrategyTarget::ZapretV2.label(),
                        self.tools.strategy_target == ai::StrategyTarget::ZapretV2,
                    ),
                    (
                        ai::StrategyTarget::ZapretV1.label(),
                        self.tools.strategy_target == ai::StrategyTarget::ZapretV1,
                    ),
                ];
                if let Some(idx) = self.popup_for(action, options.into_iter()) {
                    self.tools.strategy_target = [
                        ai::StrategyTarget::Auto,
                        ai::StrategyTarget::ZapretV2,
                        ai::StrategyTarget::ZapretV1,
                    ][idx];
                }
            }
            Action::GenerateStrategy => self.run_strategy_ai()?,
            Action::CopyStrategy => {
                let strat = self
                    .tools
                    .generated_strategy
                    .as_ref()
                    .ok_or_else(|| io::Error::other("Сначала создайте стратегию через ИИ."))?;
                super::chrome::set_clipboard(&strat.to_command_line());
                self.feedback = Some((
                    false,
                    "Командная строка стратегии скопирована в буфер обмена.".into(),
                ));
            }
            Action::SaveStrategyBat => {
                let strat = self
                    .tools
                    .generated_strategy
                    .as_ref()
                    .ok_or_else(|| io::Error::other("Сначала создайте стратегию через ИИ."))?;
                if let Some(path) = profiles::pick_strategy_bat(self.hwnd)? {
                    strat.save_bat(&path)?;
                    self.feedback = Some((
                        false,
                        format!("Скрипт стратегии сохранён: {}", path.display()),
                    ));
                }
            }
            Action::DryRunStrategy => {
                let strat = self
                    .tools
                    .generated_strategy
                    .clone()
                    .ok_or_else(|| io::Error::other("Сначала создайте стратегию через ИИ."))?;
                let root = self.zapret_root_for(strat.engine).ok_or_else(|| {
                    io::Error::other("Локальная папка zapret с winws/winws2 не найдена.")
                })?;
                self.tools.strategy_dry_run = None;
                self.tools.ai_job = Some(spawn(self.hwnd, 2, move || {
                    ai::dry_run_strategy(&strat, &root).map(AiWork::StrategyDryRun)
                })?);
                self.feedback = Some((false, "Проверяем стратегию через --dry-run…".into()));
            }
            Action::DnsReview => self.review_dns()?,
            Action::DnsApply => self.change_dns(dns::Change::Apply)?,
            Action::DnsRemove => self.change_dns(dns::Change::Remove)?,
            Action::DnsAuditBtn => {
                self.tools.dns_audit = Some(dns::audit_dns());
                self.feedback = Some((
                    false,
                    "Выполнена сверка системного DNS и браузерного DoH.".into(),
                ));
            }
            Action::DnsBrowserSys => {
                let b = if matches!(self.tools.browser, proxy::Browser::Edge) {
                    proxy::Browser::Edge
                } else {
                    proxy::Browser::Chrome
                };
                dns::launch_browser_system_dns(b)?;
                self.feedback = Some((
                    false,
                    format!("{} запущен без DoH для работы правил NRPT.", b.label()),
                ));
            }
            Action::ProxyBrowser => {
                let options = proxy::Browser::ALL
                    .iter()
                    .map(|&browser| (browser.label(), browser == self.tools.browser));
                if let Some(index) = self.popup_for(action, options) {
                    self.tools.browser = proxy::Browser::ALL[index];
                }
            }
            Action::ProxySocksDns => {
                self.tools.socks5_remote_dns = !self.tools.socks5_remote_dns;
            }
            Action::ProxyWebRtcToggle => {
                self.tools.disable_webrtc_leak = !self.tools.disable_webrtc_leak;
            }
            Action::ProxyFillTaktVpn => {
                let url = self.tools.vpn.store.local_proxy_url();
                self.tools.set(Field::ProxyUrl, &url);
                self.feedback = Some((
                    false,
                    format!("Подставлен локальный прокси VPN Такта: {url}."),
                ));
            }
            Action::ProxyAuth => {
                self.tools.proxy_has_auth = proxy::has_local_auth();
                if self.tools.proxy_has_auth {
                    proxy::clear_local_auth()?;
                    self.tools.proxy_has_auth = false;
                    self.feedback = Some((
                        false,
                        "Локальные учётные данные прокси удалены из хранилища Windows.".into(),
                    ));
                } else {
                    let ep = self.tools.get(Field::ProxyUrl);
                    let host = ep.split("://").nth(1).unwrap_or("proxy");
                    proxy::save_local_auth(host, "session-local")?;
                    self.tools.proxy_has_auth = true;
                    self.feedback = Some((
                        false,
                        "Маркер локальных данных прокси сохранён в Windows (не экспортируется)."
                            .into(),
                    ));
                }
            }
            Action::ProxyProcesses => {
                self.tools.proxy_apps = proxy::inspect_running_apps()?;
                self.feedback = Some((
                    false,
                    format!(
                        "Проверено процессов: {} (поддержка адаптеров показана ниже).",
                        self.tools.proxy_apps.len()
                    ),
                ));
            }
            Action::ProxyLaunch => {
                self.proxy_profile()?.launch()?;
                self.feedback = Some((false, "Приложение запущено с параметрами профиля.".into()));
            }
            Action::ProxyImport | Action::ProxyExport => {
                let export = action == Action::ProxyExport;
                if let Some(path) = profiles::pick_proxy(self.hwnd, export)? {
                    if export {
                        self.proxy_profile()?.export(&path)?;
                        self.feedback = Some((false, "Профиль прокси экспортирован.".into()));
                    } else {
                        let profile = proxy::Profile::import(&path)?;
                        self.tools.browser = profile.browser;
                        self.tools.socks5_remote_dns = profile.socks5_remote_dns;
                        self.tools.disable_quic = profile.disable_quic_for_http;
                        self.tools.disable_webrtc_leak = profile.disable_webrtc_leak;
                        self.tools.set(Field::ProxyUrl, &profile.endpoint);
                        self.tools
                            .set(Field::ProxyDomains, &profile.domains.join(", "));
                        self.feedback = Some((
                            false,
                            "Профиль загружен. Для применения откройте приложение.".into(),
                        ));
                    }
                }
            }
            Action::VpnInstallCore
            | Action::VpnConnectToggle
            | Action::VpnConnectBest
            | Action::VpnAddConfig
            | Action::VpnImportFile
            | Action::VpnPasteClipboard
            | Action::VpnPingAll
            | Action::VpnMode
            | Action::VpnSavePort
            | Action::VpnAutoPickPort
            | Action::VpnSaveDomains
            | Action::VpnToggleAutoKs
            | Action::VpnToggleBlockStun => self.command_vpn(action)?,
            Action::ClaudeRunAudit
            | Action::ClaudeApplyPrivacy
            | Action::ClaudeCopyReport
            | Action::ClaudeRestartAllUnproxied
            | Action::ClaudeRestartViaProxy
            | Action::ClaudeOpenTimeSettings
            | Action::ClaudeOpenRegionSettings
            | Action::ClaudeBindProxy
            | Action::ClaudeUnbindProxy
            | Action::ClaudeLaunchDesktop
            | Action::ClaudeRepairShortcuts
            | Action::ClaudeOpenConfigDir
            | Action::ClaudeToggleMode
            | Action::ClaudeRefreshStatus
            | Action::AiEnvQuickToggle
            | Action::AiEnvPickVpnProfile
            | Action::AiEnvPickService
            | Action::AiSvcToggleEnabled
            | Action::AiSvcToggleAppLock
            | Action::AiSvcToggleAutoFreeze
            | Action::AiSvcToggleChromiumFlags
            | Action::AiSvcSaveConfig
            | Action::AiSvcLaunchProxy
            | Action::AiSvcExportJson
            | Action::AiSvcResetOrDelete
            | Action::AiNewToggleForm
            | Action::AiNewToggleEnable
            | Action::AiNewToggleAppLock
            | Action::AiNewToggleChromiumFlags
            | Action::AiNewCreate
            | Action::AiNewImportJson => self.command_claude_env(action)?,
            Action::KsToggleGuard
            | Action::KsPause
            | Action::KsUnpause
            | Action::KsSelfTest
            | Action::KsSaveVpn
            | Action::KsClearVpn
            | Action::KsSaveCustomDomains
            | Action::KsToggleWebRtcUdp
            | Action::KsToggleStrictUdp
            | Action::KsToggleCloudflareCidrs
            | Action::KsAutoFreeze
            | Action::KsSoundAlerts
            | Action::KsShowExternalIp
            | Action::KsFreezeNow
            | Action::KsResumeNow
            | Action::KsResetStats => self.command_killswitch(action)?,
            _ => unreachable!(),
        }
        Ok(())
    }

    pub(super) fn killswitch_timer(&self) {
        if self.hwnd.is_null() {
            return;
        }
        unsafe {
            let active =
                self.tools.ks.state.is_guard_active || self.tools.ks.state.vpn_managed_running;
            let need = matches!(self.page, Page::KillSwitch | Page::Vpn | Page::AiEnv) || active;
            if need && self.visible() {
                SetTimer(self.hwnd, KILLSWITCH_TIMER, 1000, None);
            } else if !active {
                KillTimer(self.hwnd, KILLSWITCH_TIMER);
            } else {
                // Защита активна, даже если окно свёрнуто — отслеживаем обрывы VPN для уведомлений.
                SetTimer(self.hwnd, KILLSWITCH_TIMER, 1500, None);
            }
        }
    }

    pub(super) fn refresh_killswitch(&mut self, force: bool) {
        if self.tools.ks.poll_job.is_some() || self.tools.ks.cmd_job.is_some() {
            return;
        }
        let Ok(data_dir) = profiles::data_dir() else {
            return;
        };
        if !force
            && !self.tools.ks.state.is_guard_active
            && self
                .tools
                .ks
                .last_idle_scan
                .is_some_and(|t| t.elapsed() < Duration::from_secs(2))
        {
            return;
        }
        if !self.tools.ks.state.is_guard_active {
            self.tools.ks.last_idle_scan = Some(Instant::now());
        }
        let cfg = self.tools.ks.config.clone();
        if let Ok(rx) = spawn(self.hwnd, 7, move || {
            if killswitch::is_daemon_alive(&data_dir)
                && let Ok(resp) = killswitch::send_command(
                    &data_dir,
                    killswitch::Command::Status,
                    Duration::from_secs(2),
                )
                && let Some(st) = resp.state
            {
                return Ok(st);
            }
            Ok(killswitch::local_idle_snapshot(&cfg))
        }) {
            self.tools.ks.poll_job = Some(rx);
        }
    }

    pub(super) fn poll_killswitch_tick(&mut self) {
        self.refresh_killswitch(false);
    }

    fn apply_ks_state(&mut self, state: killswitch::KillSwitchState) {
        let was_breached = self.tools.ks.was_breached;
        if self.tools.ks.has_initial_state {
            if state.is_breached && !was_breached {
                self.notify_balloon(
                    "Такт Kill Switch: VPN упал",
                    &format!(
                        "Прямой трафик к ИИ закрыт фаерволом WFP. Заморожено процессов: {}.",
                        state.frozen_pids.len()
                    ),
                    true,
                    self.tools.ks.config.sound_alerts,
                );
            } else if !state.is_breached && was_breached && state.is_vpn {
                self.notify_balloon(
                    "Такт Kill Switch: туннель восстановлен",
                    "Процессы ИИ возобновляют работу.",
                    false,
                    self.tools.ks.config.sound_alerts,
                );
            }
        }
        self.tools.ks.has_initial_state = true;
        self.tools.ks.was_breached = state.is_breached;
        self.tools.ks.config.services = state.enabled_services.clone();
        self.tools.ks.config.auto_freeze = state.auto_freeze;
        self.tools.ks.config.prevented_leak_count = state.prevented_leak_count;
        self.tools.ks.config.custom_vpn_endpoint = state.custom_vpn_endpoint.clone();
        self.tools.ks.config.custom_domains = state.custom_domains.clone();
        self.tools.ks.config.block_webrtc_udp = state.block_webrtc_udp;
        self.tools.ks.config.strict_browser_udp_block = state.strict_browser_udp_block;
        self.tools.ks.config.block_cloudflare_cidrs = state.block_cloudflare_cidrs;
        self.tools.ks.state = state;
        self.update_conflicts();
        self.killswitch_timer();
        self.refresh_ks_external_ip();
    }

    fn active_vpn_proxy_addr(&self) -> Option<String> {
        let active =
            self.tools.ks.state.vpn_managed_running || self.tools.vpn.local_runner.pid().is_some();
        active.then(|| format!("127.0.0.1:{}", self.tools.vpn.store.local_proxy_port))
    }

    fn refresh_ks_external_ip(&mut self) {
        if !self.tools.ks.config.show_external_ip {
            self.tools.ks.external_ip = "IP скрыт".into();
            self.tools.ks.external_country = "проверка IP отключена".into();
            return;
        }
        if self.tools.ks.ip_job.is_some() {
            return;
        }
        let proxy_addr = self.active_vpn_proxy_addr();
        let key = format!(
            "{}|{}|{}|{}",
            self.tools.ks.state.current_interface,
            self.tools.ks.state.is_vpn,
            self.tools.ks.state.is_breached,
            proxy_addr.as_deref().unwrap_or("")
        );
        let ready = self
            .tools
            .ks
            .last_ip_fetch
            .is_none_or(|t| t.elapsed() > Duration::from_secs(3));
        if key == self.tools.ks.last_ip_key || !ready {
            return;
        }
        self.tools.ks.last_ip_key = key;
        self.tools.ks.last_ip_fetch = Some(Instant::now());
        if let Ok(rx) = spawn(self.hwnd, 10, move || {
            Ok(killswitch::net::fetch_public_ip_via_proxy(
                proxy_addr.as_deref(),
            ))
        }) {
            self.tools.ks.ip_job = Some(rx);
        }
    }

    pub(super) fn apply_ks_services_list(&mut self, active: Vec<String>) -> io::Result<()> {
        let normalized = killswitch::domains::normalize_service_keys(&active);
        self.tools.ks.config.services = normalized.clone();
        self.tools.ks.state.enabled_services = normalized.clone();
        self.tools.ks.config.save()?;

        let data_dir = profiles::data_dir()?;
        if killswitch::is_daemon_alive(&data_dir) && self.tools.ks.cmd_job.is_none() {
            self.tools.ks.cmd_job = Some(spawn(self.hwnd, 8, move || {
                let resp = killswitch::send_command(
                    &data_dir,
                    killswitch::Command::Configure {
                        services: Some(normalized),
                        auto_freeze: None,
                        custom_vpn_endpoint: None,
                        custom_domains: None,
                        block_webrtc_udp: None,
                        strict_browser_udp_block: None,
                        block_cloudflare_cidrs: None,
                        reload_ai_services: Some(true),
                    },
                    Duration::from_secs(20),
                )?;
                Ok(KsCmdWork {
                    message: resp.message,
                    error: !resp.success,
                    state: resp.state,
                    sync_vpn_field: false,
                })
            })?);
        }
        Ok(())
    }

    pub(super) fn notify_daemon_ai_services_changed(&mut self) -> io::Result<()> {
        let data_dir = profiles::data_dir()?;
        if killswitch::is_daemon_alive(&data_dir) && self.tools.ks.cmd_job.is_none() {
            self.tools.ks.cmd_job = Some(spawn(self.hwnd, 8, move || {
                let resp = killswitch::send_command(
                    &data_dir,
                    killswitch::Command::Configure {
                        services: None,
                        auto_freeze: None,
                        custom_vpn_endpoint: None,
                        custom_domains: None,
                        block_webrtc_udp: None,
                        strict_browser_udp_block: None,
                        block_cloudflare_cidrs: None,
                        reload_ai_services: Some(true),
                    },
                    Duration::from_secs(20),
                )?;
                Ok(KsCmdWork {
                    message: resp.message,
                    error: !resp.success,
                    state: resp.state,
                    sync_vpn_field: false,
                })
            })?);
        }
        Ok(())
    }

    pub(super) fn toggle_ks_service(&mut self, idx: usize) -> io::Result<()> {
        let Some(svc) = killswitch::domains::SERVICES.get(idx) else {
            return Ok(());
        };
        let mut active: Vec<String> = self.tools.ks.config.services.clone();
        if let Some(pos) = active.iter().position(|k| k == svc.key) {
            active.remove(pos);
        } else {
            active.push(svc.key.to_owned());
        }
        self.apply_ks_services_list(active)
    }

    pub(super) fn disable_ks_sync(&mut self) -> io::Result<()> {
        let data_dir = profiles::data_dir()?;
        if killswitch::is_daemon_alive(&data_dir) {
            let resp = killswitch::send_command(
                &data_dir,
                killswitch::Command::DisableGuard,
                Duration::from_secs(10),
            )?;
            if let Some(st) = resp.state {
                self.apply_ks_state(st);
            }
        }
        Ok(())
    }

    fn command_killswitch(&mut self, action: Action) -> io::Result<()> {
        let data_dir = profiles::data_dir()?;
        let hwnd = self.hwnd as usize;
        match action {
            Action::KsToggleGuard => {
                if self.tools.ks.cmd_job.is_some() {
                    return Ok(());
                }
                let turn_on = !self.tools.ks.state.is_guard_active;
                let msg = if turn_on {
                    "Запускаем службу защиты и применяем фильтры WFP…"
                } else {
                    "Выключаем защиту и снимаем правила WFP…"
                };
                self.tools.ks.cmd_job = Some(spawn(self.hwnd, 8, move || {
                    if turn_on {
                        killswitch::ensure_daemon(hwnd as HWND, &data_dir)?;
                        let resp = killswitch::send_command(
                            &data_dir,
                            killswitch::Command::EnableGuard,
                            Duration::from_secs(25),
                        )?;
                        Ok(KsCmdWork {
                            message: resp.message,
                            error: !resp.success,
                            state: resp.state,
                            sync_vpn_field: false,
                        })
                    } else if killswitch::is_daemon_alive(&data_dir) {
                        let resp = killswitch::send_command(
                            &data_dir,
                            killswitch::Command::DisableGuard,
                            Duration::from_secs(10),
                        )?;
                        Ok(KsCmdWork {
                            message: resp.message,
                            error: !resp.success,
                            state: resp.state,
                            sync_vpn_field: false,
                        })
                    } else {
                        Ok(KsCmdWork {
                            message: "Защита уже выключена.".into(),
                            error: false,
                            state: None,
                            sync_vpn_field: false,
                        })
                    }
                })?);
                self.feedback = Some((false, msg.into()));
            }
            Action::KsPause => {
                if self.tools.ks.cmd_job.is_some() || !self.tools.ks.state.is_guard_active {
                    return Ok(());
                }
                let opts = [
                    ("5 минут", 300u32),
                    ("15 минут (по умолчанию)", 900),
                    ("30 минут", 1800),
                    ("1 час", 3600),
                ];
                let labels = opts.iter().map(|(l, _)| (*l, false));
                let Some(idx) = self.popup_for(action, labels) else {
                    return Ok(());
                };
                let seconds = opts[idx].1;
                self.tools.ks.cmd_job = Some(spawn(self.hwnd, 8, move || {
                    let resp = killswitch::send_command(
                        &data_dir,
                        killswitch::Command::Pause { seconds },
                        Duration::from_secs(10),
                    )?;
                    Ok(KsCmdWork {
                        message: resp.message,
                        error: !resp.success,
                        state: resp.state,
                        sync_vpn_field: false,
                    })
                })?);
                self.feedback = Some((false, "Ставим защиту на паузу…".into()));
            }
            Action::KsUnpause => {
                if self.tools.ks.cmd_job.is_some() {
                    return Ok(());
                }
                self.tools.ks.cmd_job = Some(spawn(self.hwnd, 8, move || {
                    let resp = killswitch::send_command(
                        &data_dir,
                        killswitch::Command::Unpause,
                        Duration::from_secs(20),
                    )?;
                    Ok(KsCmdWork {
                        message: resp.message,
                        error: !resp.success,
                        state: resp.state,
                        sync_vpn_field: false,
                    })
                })?);
                self.feedback = Some((false, "Возобновляем защиту WFP…".into()));
            }
            Action::KsSelfTest => {
                if self.tools.ks.test_job.is_some() {
                    return Ok(());
                }
                let cfg = self.tools.ks.config.clone();
                self.tools.ks.test_job = Some(spawn(self.hwnd, 9, move || {
                    Ok(killswitch::run_full_self_test(&data_dir, &cfg))
                })?);
                self.feedback = Some((
                    false,
                    "Проверяем фильтры WFP в ядре и зонд прямого соединения…".into(),
                ));
            }
            Action::KsSaveVpn | Action::KsClearVpn => {
                if self.tools.ks.cmd_job.is_some() {
                    return Ok(());
                }
                let raw = if action == Action::KsClearVpn {
                    self.tools.set(Field::KsVpnEndpoint, "");
                    String::new()
                } else {
                    self.tools.get(Field::KsVpnEndpoint)
                };
                if killswitch::is_daemon_alive(&data_dir) {
                    self.tools.ks.cmd_job = Some(spawn(self.hwnd, 8, move || {
                        let resp = killswitch::send_command(
                            &data_dir,
                            killswitch::Command::Configure {
                                services: None,
                                auto_freeze: None,
                                custom_vpn_endpoint: Some(raw),
                                custom_domains: None,
                                block_webrtc_udp: None,
                                strict_browser_udp_block: None,
                                block_cloudflare_cidrs: None,
                                reload_ai_services: None,
                            },
                            Duration::from_secs(20),
                        )?;
                        Ok(KsCmdWork {
                            message: resp.message,
                            error: !resp.success,
                            state: resp.state,
                            sync_vpn_field: true,
                        })
                    })?);
                    self.feedback = Some((false, "Обновляем белый список VPN-сервера…".into()));
                } else {
                    let mut cfg = self.tools.ks.config.clone();
                    if raw.trim().is_empty() {
                        cfg.custom_vpn_endpoint = None;
                        cfg.custom_vpn_ips.clear();
                        cfg.save_to(&data_dir)?;
                        self.tools.ks.config = cfg;
                        self.tools.ks.state.custom_vpn_endpoint = None;
                        self.tools.ks.state.vpn_endpoint_ips.clear();
                        self.feedback = Some((false, "Пользовательский VPN-сервер удалён.".into()));
                    } else {
                        let host =
                            killswitch::domains::parse_endpoint_host(&raw).ok_or_else(|| {
                                io::Error::other(
                                    "Не удалось распознать адрес VPN-сервера в этой строке.",
                                )
                            })?;
                        if killswitch::domains::is_protected_ai_host(&host) {
                            return Err(io::Error::other(format!(
                                "{host} — адрес ИИ-сервиса, его нельзя добавить в белый список."
                            )));
                        }
                        self.tools.set(Field::KsVpnEndpoint, &host);
                        self.tools.ks.cmd_job = Some(spawn(self.hwnd, 8, move || {
                            let (_, ips) = killswitch::domains::resolve_endpoint_ips(&host);
                            let list: Vec<String> = ips.into_iter().collect();
                            cfg.custom_vpn_endpoint = Some(host.clone());
                            cfg.custom_vpn_ips = list.clone();
                            cfg.save_to(&data_dir)?;
                            let msg = if list.is_empty() {
                                format!("Сервер {host} сохранён, но его адрес пока не резолвится.")
                            } else {
                                format!("Сервер {host} сохранён: {}.", list.join(", "))
                            };
                            Ok(KsCmdWork {
                                message: msg,
                                error: false,
                                state: Some(killswitch::local_idle_snapshot(&cfg)),
                                sync_vpn_field: true,
                            })
                        })?);
                        self.feedback = Some((false, "Определяем IP-адреса VPN-сервера…".into()));
                    }
                }
            }
            Action::KsSaveCustomDomains => {
                self.save_custom_domains_common()?;
            }
            Action::KsToggleWebRtcUdp => {
                let next = !self.tools.ks.config.block_webrtc_udp;
                self.tools.ks.config.block_webrtc_udp = next;
                self.tools.ks.state.block_webrtc_udp = next;
                self.tools.ks.config.save()?;
                if killswitch::is_daemon_alive(&data_dir) && self.tools.ks.cmd_job.is_none() {
                    self.tools.ks.cmd_job = Some(spawn(self.hwnd, 8, move || {
                        let resp = killswitch::send_command(
                            &data_dir,
                            killswitch::Command::Configure {
                                services: None,
                                auto_freeze: None,
                                custom_vpn_endpoint: None,
                                custom_domains: None,
                                block_webrtc_udp: Some(next),
                                strict_browser_udp_block: None,
                                block_cloudflare_cidrs: None,
                                reload_ai_services: None,
                            },
                            Duration::from_secs(20),
                        )?;
                        Ok(KsCmdWork {
                            message: resp.message,
                            error: !resp.success,
                            state: resp.state,
                            sync_vpn_field: false,
                        })
                    })?);
                }
            }
            Action::KsToggleStrictUdp => {
                let next = !self.tools.ks.config.strict_browser_udp_block;
                self.tools.ks.config.strict_browser_udp_block = next;
                self.tools.ks.state.strict_browser_udp_block = next;
                self.tools.ks.config.save()?;
                if killswitch::is_daemon_alive(&data_dir) && self.tools.ks.cmd_job.is_none() {
                    self.tools.ks.cmd_job = Some(spawn(self.hwnd, 8, move || {
                        let resp = killswitch::send_command(
                            &data_dir,
                            killswitch::Command::Configure {
                                services: None,
                                auto_freeze: None,
                                custom_vpn_endpoint: None,
                                custom_domains: None,
                                block_webrtc_udp: None,
                                strict_browser_udp_block: Some(next),
                                block_cloudflare_cidrs: None,
                                reload_ai_services: None,
                            },
                            Duration::from_secs(20),
                        )?;
                        Ok(KsCmdWork {
                            message: resp.message,
                            error: !resp.success,
                            state: resp.state,
                            sync_vpn_field: false,
                        })
                    })?);
                }
            }
            Action::KsToggleCloudflareCidrs => {
                let next = !self.tools.ks.config.block_cloudflare_cidrs;
                self.tools.ks.config.block_cloudflare_cidrs = next;
                self.tools.ks.state.block_cloudflare_cidrs = next;
                self.tools.ks.config.save()?;
                if killswitch::is_daemon_alive(&data_dir) && self.tools.ks.cmd_job.is_none() {
                    self.tools.ks.cmd_job = Some(spawn(self.hwnd, 8, move || {
                        let resp = killswitch::send_command(
                            &data_dir,
                            killswitch::Command::Configure {
                                services: None,
                                auto_freeze: None,
                                custom_vpn_endpoint: None,
                                custom_domains: None,
                                block_webrtc_udp: None,
                                strict_browser_udp_block: None,
                                block_cloudflare_cidrs: Some(next),
                                reload_ai_services: None,
                            },
                            Duration::from_secs(20),
                        )?;
                        Ok(KsCmdWork {
                            message: resp.message,
                            error: !resp.success,
                            state: resp.state,
                            sync_vpn_field: false,
                        })
                    })?);
                }
            }
            Action::KsAutoFreeze => {
                let next = !self.tools.ks.config.auto_freeze;
                self.tools.ks.config.auto_freeze = next;
                self.tools.ks.state.auto_freeze = next;
                self.tools.ks.config.save()?;
                if killswitch::is_daemon_alive(&data_dir) && self.tools.ks.cmd_job.is_none() {
                    self.tools.ks.cmd_job = Some(spawn(self.hwnd, 8, move || {
                        let resp = killswitch::send_command(
                            &data_dir,
                            killswitch::Command::Configure {
                                services: None,
                                auto_freeze: Some(next),
                                custom_vpn_endpoint: None,
                                custom_domains: None,
                                block_webrtc_udp: None,
                                strict_browser_udp_block: None,
                                block_cloudflare_cidrs: None,
                                reload_ai_services: None,
                            },
                            Duration::from_secs(10),
                        )?;
                        Ok(KsCmdWork {
                            message: resp.message,
                            error: !resp.success,
                            state: resp.state,
                            sync_vpn_field: false,
                        })
                    })?);
                }
            }
            Action::KsSoundAlerts => {
                self.tools.ks.config.sound_alerts = !self.tools.ks.config.sound_alerts;
                self.tools.ks.config.save()?;
            }
            Action::KsShowExternalIp => {
                let next = !self.tools.ks.config.show_external_ip;
                self.tools.ks.config.show_external_ip = next;
                self.tools.ks.last_ip_key.clear();
                self.tools.ks.last_ip_fetch = None;
                self.tools.ks.config.save()?;
                self.refresh_ks_external_ip();
            }
            Action::KsFreezeNow => {
                if self.tools.ks.cmd_job.is_some() {
                    return Ok(());
                }
                let caller = std::process::id();
                self.tools.ks.cmd_job = Some(spawn(self.hwnd, 8, move || {
                    killswitch::ensure_daemon(hwnd as HWND, &data_dir)?;
                    let resp = killswitch::send_command(
                        &data_dir,
                        killswitch::Command::Freeze { caller_pid: caller },
                        Duration::from_secs(10),
                    )?;
                    Ok(KsCmdWork {
                        message: resp.message,
                        error: !resp.success,
                        state: resp.state,
                        sync_vpn_field: false,
                    })
                })?);
                self.feedback = Some((false, "Приостанавливаем процессы ИИ…".into()));
            }
            Action::KsResumeNow => {
                if self.tools.ks.cmd_job.is_some() {
                    return Ok(());
                }
                if killswitch::is_daemon_alive(&data_dir) {
                    self.tools.ks.cmd_job = Some(spawn(self.hwnd, 8, move || {
                        let resp = killswitch::send_command(
                            &data_dir,
                            killswitch::Command::Resume,
                            Duration::from_secs(10),
                        )?;
                        Ok(KsCmdWork {
                            message: resp.message,
                            error: !resp.success,
                            state: resp.state,
                            sync_vpn_field: false,
                        })
                    })?);
                    self.feedback = Some((false, "Возобновляем процессы ИИ…".into()));
                } else {
                    let thawed = killswitch::procs::resume_all_frozen_local(
                        &killswitch::KillSwitchConfig::frozen_path_in(&data_dir),
                    );
                    self.tools.ks.state.frozen_pids.clear();
                    self.tools.ks.state.is_breached = false;
                    self.refresh_killswitch(true);
                    self.feedback = Some((false, format!("Разморожено процессов: {thawed}.")));
                }
            }
            Action::KsResetStats => {
                let count = self.tools.ks.state.prevented_leak_count;
                let prompt = wide(format!(
                    "Обнулить счётчик перехваченных обрывов VPN (сейчас {count})? Вернуть прежнее значение будет нельзя."
                ));
                let confirm = unsafe {
                    MessageBoxW(
                        self.hwnd,
                        prompt.as_ptr(),
                        w!("Сброс статистики"),
                        MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2,
                    )
                };
                if confirm != IDYES {
                    return Ok(());
                }
                self.tools.ks.config.prevented_leak_count = 0;
                self.tools.ks.state.prevented_leak_count = 0;
                self.tools.ks.state.last_breach_epoch = None;
                self.tools.ks.config.save()?;
                if killswitch::is_daemon_alive(&data_dir) && self.tools.ks.cmd_job.is_none() {
                    self.tools.ks.cmd_job = Some(spawn(self.hwnd, 8, move || {
                        let resp = killswitch::send_command(
                            &data_dir,
                            killswitch::Command::ResetStats,
                            Duration::from_secs(5),
                        )?;
                        Ok(KsCmdWork {
                            message: resp.message,
                            error: !resp.success,
                            state: resp.state,
                            sync_vpn_field: false,
                        })
                    })?);
                } else {
                    self.feedback = Some((false, "Счётчик обрывов VPN сброшен.".into()));
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn proxy_profile(&self) -> io::Result<proxy::Profile> {
        proxy::Profile::with_full_options(
            self.tools.browser,
            &self.tools.get(Field::ProxyUrl),
            &self.tools.get(Field::ProxyDomains),
            self.tools.socks5_remote_dns,
            self.tools.disable_quic,
            self.tools.disable_webrtc_leak,
        )
    }

    fn review_dns(&mut self) -> io::Result<()> {
        if self.tools.dns_job.is_some() {
            return Ok(());
        }
        let name = dns::domain(&self.tools.get(Field::DnsName))?;
        let server = self.tools.get(Field::DnsServer);
        let proposed = (!server.is_empty())
            .then(|| dns::server(&server))
            .transpose()?;
        self.tools.dns_review = None;
        self.tools.dns_job = Some(spawn(self.hwnd, 3, move || {
            let (review, rules) = dns::review(name, proposed)?;
            Ok(DnsWork {
                review,
                rules,
                audit: dns::audit_dns(),
                status: "Состояние DNS перечитано.",
            })
        })?);
        self.feedback = Some((
            false,
            "Читаем локальные и действующие правила Windows…".into(),
        ));
        Ok(())
    }

    fn change_dns(&mut self, change: dns::Change) -> io::Result<()> {
        let review = self
            .tools
            .dns_review
            .take()
            .ok_or_else(|| io::Error::other("Сначала проверьте правило."))?;
        let hwnd = self.hwnd as usize;
        self.tools.dns_job = Some(spawn(self.hwnd, 3, move || {
            dns::elevate(hwnd as HWND, change, &review)?;
            let status = match change {
                dns::Change::Apply => "Windows подтвердила применение DNS.",
                dns::Change::Remove => "Локальное правило Такта удалено.",
            };
            let (review, rules) = dns::review(review.name, review.proposed)?;
            Ok(DnsWork {
                review,
                rules,
                audit: dns::audit_dns(),
                status,
            })
        })?);
        self.feedback = Some((false, "Ожидаем подтверждение Windows…".into()));
        Ok(())
    }

    fn run_ai(&mut self, draft: bool) -> io::Result<()> {
        let settings = self.ai_settings();
        let key = self.tools.get(Field::Key);
        let scenario = self.tools.get(Field::Scenario);
        let diag_summary = if draft && self.tools.include_diag_in_ai {
            self.tools.benchmarks.before.as_ref().map(|b| {
                format!(
                    "goodput={:.1}Mbps idle_p95={:.1}ms loaded_p95={:.1}ms loss={:.1}%",
                    b.goodput_mbps, b.idle_p95_ms, b.loaded_p95_ms, b.loss_percent
                )
            })
        } else {
            None
        };
        let proposed = if draft {
            let template = self
                .tools
                .template
                .clone()
                .ok_or_else(|| io::Error::other("Выберите локальный шаблон."))?;
            let release = self.tools.get(Field::Release);
            if release != template.engine_release {
                return Err(io::Error::other(
                    "Версия шаблона изменилась. Выберите его снова.",
                ));
            }
            Some((template, self.tools.get(Field::Domains)))
        } else {
            None
        };
        if draft {
            self.tools.draft = None;
        } else {
            self.tools.ai_test_report = None;
        }
        self.tools.ai_job = Some(spawn(self.hwnd, 2, move || {
            if let Some((template, scope)) = proposed {
                settings
                    .propose_with_context(
                        &key,
                        &template,
                        &scope,
                        &scenario,
                        diag_summary.as_deref(),
                    )
                    .map(AiWork::Drafted)
            } else {
                settings.test(&key).map(AiWork::Tested)
            }
        })?);
        self.feedback = Some((false, "Ожидаем ответ провайдера…".into()));
        Ok(())
    }

    pub(super) fn resolved_strategy_engine(&self) -> ai::EngineGen {
        let detected = self.tools.template.as_ref().map(|t| t.engine).or_else(|| {
            self.tools.integrations.as_ref().and_then(|s| {
                if s.dpi
                    .installs
                    .iter()
                    .any(|i| i.kind == integrations::dpi::DpiKind::Zapret2)
                {
                    Some(ai::EngineGen::ZapretV2)
                } else if s
                    .dpi
                    .installs
                    .iter()
                    .any(|i| i.kind == integrations::dpi::DpiKind::FlowsealZapret)
                {
                    Some(ai::EngineGen::ZapretV1)
                } else {
                    None
                }
            })
        });
        self.tools.strategy_target.resolve(detected)
    }

    pub(super) fn zapret_root_cached(&self, engine: ai::EngineGen) -> Option<std::path::PathBuf> {
        if let Some(tpl) = &self.tools.template
            && let Some(dir) = tpl.path.parent()
            && ai::find_winws_exe(dir, engine).is_some()
        {
            return Some(dir.to_path_buf());
        }
        let target_kind = match engine {
            ai::EngineGen::ZapretV1 => integrations::dpi::DpiKind::FlowsealZapret,
            ai::EngineGen::ZapretV2 | ai::EngineGen::Unknown => integrations::dpi::DpiKind::Zapret2,
        };
        if let Some(snap) = &self.tools.integrations {
            for inst in &snap.dpi.installs {
                if inst.kind == target_kind && ai::find_winws_exe(&inst.root, engine).is_some() {
                    return Some(inst.root.clone());
                }
            }
            for inst in &snap.dpi.installs {
                if inst.kind != integrations::dpi::DpiKind::GoodbyeDpi
                    && ai::find_winws_exe(&inst.root, engine).is_some()
                {
                    return Some(inst.root.clone());
                }
            }
        }
        None
    }

    fn zapret_root_for(&self, engine: ai::EngineGen) -> Option<std::path::PathBuf> {
        if let Some(cached) = self.zapret_root_cached(engine) {
            return Some(cached);
        }
        for inst in ai::detect_installs() {
            if ai::find_winws_exe(&inst.root, engine).is_some() {
                return Some(inst.root);
            }
        }
        None
    }

    fn run_strategy_ai(&mut self) -> io::Result<()> {
        let settings = self.ai_settings();
        let key = self.tools.get(Field::Key);
        let goal = self.tools.get(Field::StrategyGoal);
        let domains_raw = self.tools.get(Field::Domains);
        let engine = self.resolved_strategy_engine();
        let zapret_root = self.zapret_root_for(engine);
        let diag_summary = if self.tools.include_diag_in_ai {
            self.tools.benchmarks.before.as_ref().map(|b| {
                format!(
                    "goodput={:.1}Mbps idle_p95={:.1}ms loaded_p95={:.1}ms loss={:.1}%",
                    b.goodput_mbps, b.idle_p95_ms, b.loaded_p95_ms, b.loss_percent
                )
            })
        } else {
            None
        };
        self.tools.generated_strategy = None;
        self.tools.strategy_dry_run = None;
        self.tools.ai_job = Some(spawn(self.hwnd, 2, move || {
            settings
                .generate_strategy(
                    &key,
                    engine,
                    &goal,
                    &domains_raw,
                    zapret_root.as_deref(),
                    diag_summary.as_deref(),
                )
                .map(AiWork::StrategyGenerated)
        })?);
        self.feedback = Some((
            false,
            format!("Генерируем стратегию {} через ИИ…", engine.label()),
        ));
        Ok(())
    }

    fn build_route(&self) -> io::Result<transfer::RouteOptions> {
        match self.tools.channel_choice {
            ChannelChoice::Auto => Ok(transfer::RouteOptions::SystemDefault),
            ChannelChoice::Adapter(luid) => {
                let adapter = self
                    .tools
                    .adapters
                    .iter()
                    .find(|a| a.id == luid)
                    .ok_or_else(|| io::Error::other("Выбранный адаптер больше недоступен."))?;
                Ok(transfer::RouteOptions::SingleAdapter(
                    transfer::ChannelTarget {
                        luid: adapter.id,
                        name: adapter.name.clone(),
                        index: Some(adapter.index),
                        bind_ip: adapter.ipv4.first().copied(),
                        quota_remaining: self.tools.channel_store.remaining_quota(adapter.id),
                    },
                ))
            }
            ChannelChoice::MultiWan => {
                let eligible = self
                    .tools
                    .channel_store
                    .eligible_multi_wan(&self.tools.adapters);
                if eligible.is_empty() {
                    return Err(io::Error::other(
                        "Нет подтверждённых каналов WAN. Настройте их в «Диагностике и SQM».",
                    ));
                }
                Ok(transfer::RouteOptions::MultiWan(
                    eligible
                        .into_iter()
                        .map(|a| transfer::ChannelTarget {
                            luid: a.id,
                            name: a.name.clone(),
                            index: Some(a.index),
                            bind_ip: a.ipv4.first().copied(),
                            quota_remaining: self.tools.channel_store.remaining_quota(a.id),
                        })
                        .collect(),
                ))
            }
        }
    }

    fn run_transfer(&mut self) -> io::Result<()> {
        let url = http::endpoint(&self.tools.get(Field::Url))?;
        let checksum = self.tools.get(Field::Sha);
        let checksum = (!checksum.is_empty()).then_some(checksum);
        let name = url
            .path_segments()
            .and_then(|mut parts| parts.next_back())
            .filter(|name| {
                !name.is_empty()
                    && name.len() < 90
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            })
            .unwrap_or("download.bin");
        let Some(path) = profiles::pick_download(self.hwnd, name)? else {
            return Ok(());
        };
        let route = self.build_route()?;
        self.start_transfer(move |control| {
            transfer::download_with_route(&url, &path, checksum.as_deref(), control, &route)
        })
    }

    pub(super) fn run_release(&mut self, source: catalogue::ReleaseSource) -> io::Result<()> {
        self.navigate(Page::Network);
        self.run_release_stay(source)
    }

    pub(super) fn run_release_stay(&mut self, source: catalogue::ReleaseSource) -> io::Result<()> {
        self.start_transfer(move |control| source.download(control))?;
        self.feedback = Some((
            false,
            "Проверяем и загружаем релиз издателя с GitHub…".into(),
        ));
        Ok(())
    }

    fn start_transfer(
        &mut self,
        job: impl FnOnce(&transfer::Control) -> io::Result<transfer::Report> + Send + 'static,
    ) -> io::Result<()> {
        let control = Arc::new(transfer::Control::default());
        control.set_limit_bps(self.tools.speed_limit_mib * 1024 * 1024);
        control.set_game_limit_bps(self.game_limit_kib * 1024);
        let worker = Arc::clone(&control);
        control.game(self.fullscreen || self.manual_pause);
        let status = spawn(self.hwnd, 1, move || job(&worker))?;
        self.tools.last_download = None;
        self.tools.download = Some(Download {
            control,
            status,
            started: Instant::now(),
            canceling: false,
        });
        self.feedback = None;
        self.transfer_timer();
        Ok(())
    }

    pub(super) fn transfer_timer(&self) {
        if self.hwnd.is_null() {
            return;
        }
        unsafe {
            if matches!(self.page, Page::Network | Page::Catalogue)
                && self.tools.download.is_some()
                && !self.fullscreen
                && self.visible()
            {
                SetTimer(self.hwnd, DOWNLOAD_TIMER, 400, None);
            } else {
                KillTimer(self.hwnd, DOWNLOAD_TIMER);
            }
        }
    }

    pub(super) fn network_timer(&mut self) {
        if self.hwnd.is_null() {
            return;
        }
        unsafe {
            if self.page == Page::Network && self.sampling_active() {
                if self.tools.adapter_sample.is_none() {
                    self.refresh_network();
                }
                SetTimer(self.hwnd, NETWORK_TIMER, 1500, None);
            } else {
                KillTimer(self.hwnd, NETWORK_TIMER);
                self.tools.adapter_sample = None;
            }
        }
    }

    pub(super) fn work_finished(&mut self, which: WPARAM) {
        match which {
            EFFECTS_WRITE => {
                if let Some(Err(error)) = completed(&mut self.effects_writer) {
                    self.feedback =
                        Some((true, format!("Настройки эффектов не сохранены. {error}")));
                    self.invalidate();
                }
                return;
            }
            LEDGER_DNS => {
                let Some(result) = completed(&mut self.tools.ledger_dns) else {
                    return;
                };
                match result {
                    Ok(rules) => {
                        self.tools.dns_error = None;
                        self.tools.takt_dns_rules = rules;
                        self.update_conflicts();
                    }
                    Err(error) => self.tools.dns_error = Some(error.to_string()),
                }
            }
            ADAPTERS => {
                let Some(result) = completed(&mut self.tools.adapter_job) else {
                    return;
                };
                match result {
                    Ok((time, adapters)) => self.apply_adapters(time, adapters),
                    Err(error) if matches!(self.page, Page::NetDiag | Page::Network) => {
                        self.report(Err(error), "")
                    }
                    Err(_) => return,
                }
            }
            TCP => {
                let Some(result) = completed(&mut self.tools.tcp_job) else {
                    return;
                };
                self.ledger_flags.tcp = diag::has_tcp_rollback();
                match result {
                    Ok((diag, message)) => {
                        self.tools.tcp_diag = Some(diag);
                        self.tools.tcp_error = None;
                        if let Some(message) = message {
                            self.feedback = Some((false, message));
                        }
                    }
                    Err(error) => {
                        self.tools.tcp_error = Some(error.to_string());
                        self.report(Err(error), "");
                    }
                }
            }
            1 => {
                if let Some(job) = self.tools.download.take() {
                    match job.status.try_recv() {
                        Ok(Ok(report)) => {
                            if !report.per_channel_bytes.is_empty() {
                                for (luid, name, used) in &report.per_channel_bytes {
                                    self.tools.channel_store.record_usage(*luid, name, *used);
                                }
                                let _ = self.tools.channel_store.save();
                            }
                            if let Some((g, i)) = self.tools.pending_auto_install.take()
                                && let Some(entry) =
                                    catalogue::GROUPS.get(g).and_then(|(_, items)| items.get(i))
                            {
                                let path = report.path.clone();
                                let hwnd = self.hwnd as usize;
                                self.tools.last_download = Some(report);
                                if let Ok(rx) = spawn(self.hwnd, 12, move || {
                                    let out = catalogue::run_artifact_adapter(
                                        entry,
                                        &path,
                                        hwnd as HWND,
                                    )?;
                                    Ok(IntegrationActionWork {
                                        message: format!(
                                            "{}: {} · SHA-256 {}",
                                            entry.name,
                                            out.message,
                                            &out.sha256[..12]
                                        ),
                                        error: matches!(
                                            out.status,
                                            catalogue::InstallStatus::PartialFailure(_)
                                        ),
                                        refresh_integrations: true,
                                        refresh_disk: false,
                                        updated_github_tag: None,
                                    })
                                }) {
                                    self.tools.integration_action_job = Some(rx);
                                    self.feedback = Some((
                                        false,
                                        format!("Загружено, устанавливаем {}…", entry.name),
                                    ));
                                }
                            } else {
                                self.feedback =
                                    Some((false, format!("Сохранено в {}", report.path.display())));
                                self.tools.last_download = Some(report);
                            }
                        }
                        Ok(Err(error)) => {
                            self.tools.pending_auto_install = None;
                            self.report(Err(error), "");
                        }
                        Err(mpsc::TryRecvError::Disconnected) => {
                            self.tools.pending_auto_install = None;
                            self.report(Err(io::Error::other("Загрузка прервана.")), "")
                        }
                        Err(mpsc::TryRecvError::Empty) => self.tools.download = Some(job),
                    }
                    self.transfer_timer();
                }
            }
            2 => {
                if let Some(job) = self.tools.ai_job.take() {
                    match job.try_recv() {
                        Ok(Ok(AiWork::Drafted(draft))) => {
                            self.tools.draft = Some(draft);
                            self.feedback = Some((
                                false,
                                "Черновик проверен. Можно применить или экспортировать JSON."
                                    .into(),
                            ));
                        }
                        Ok(Ok(AiWork::Tested(report))) => {
                            self.feedback = Some((
                                false,
                                format!(
                                    "HTTP {} · {} мс · модель {} ответила: {}",
                                    report.status, report.elapsed_ms, report.model, report.reply
                                ),
                            ));
                            self.tools.ai_test_report = Some(report);
                        }
                        Ok(Ok(AiWork::StrategyGenerated(strategy))) => {
                            let count = strategy.profiles.len();
                            let engine_label = strategy.engine.label();
                            self.tools.generated_strategy = Some(strategy);
                            self.tools.strategy_dry_run = None;
                            self.feedback = Some((
                                false,
                                format!(
                                    "Стратегия {engine_label} готова (профилей: {count}). Можно скопировать или сохранить в .bat."
                                ),
                            ));
                        }
                        Ok(Ok(AiWork::StrategyDryRun(report))) => {
                            self.feedback = Some((
                                !report.ok,
                                if report.ok {
                                    "Проверка --dry-run прошла успешно.".into()
                                } else {
                                    format!(
                                        "--dry-run вернул код {}: {}",
                                        report.exit_code, report.output
                                    )
                                },
                            ));
                            self.tools.strategy_dry_run = Some(report);
                        }
                        Ok(Err(error)) => self.report(Err(error), ""),
                        Err(mpsc::TryRecvError::Disconnected) => {
                            self.report(Err(io::Error::other("Запрос прерван.")), "")
                        }
                        Err(mpsc::TryRecvError::Empty) => self.tools.ai_job = Some(job),
                    }
                }
            }
            3 => {
                if let Some(job) = self.tools.dns_job.take() {
                    match job.try_recv() {
                        Ok(Ok(work)) => {
                            self.tools.dns_review = Some(work.review);
                            // Ручная проверка новее любого фонового чтения журнала.
                            self.tools.ledger_dns = None;
                            self.tools.dns_error = None;
                            self.tools.takt_dns_rules = work.rules;
                            self.update_conflicts();
                            self.tools.dns_audit = Some(work.audit);
                            self.feedback = Some((false, work.status.into()));
                        }
                        Ok(Err(error)) => self.report(Err(error), ""),
                        Err(mpsc::TryRecvError::Disconnected) => {
                            self.report(Err(io::Error::other("Чтение DNS прервано.")), "")
                        }
                        Err(mpsc::TryRecvError::Empty) => self.tools.dns_job = Some(job),
                    }
                }
            }
            4 => {
                if let Some(job) = self.tools.bench_job.take() {
                    match job.try_recv() {
                        Ok(Ok(work)) => {
                            let msg = format!(
                                "Замер завершён: {:.1} Мбит/с · задержка под нагрузкой p95 {:.1} мс.",
                                work.report.goodput_mbps, work.report.loaded_p95_ms
                            );
                            if work.after {
                                self.tools.benchmarks.after = Some(work.report);
                            } else {
                                self.tools.benchmarks.before = Some(work.report);
                            }
                            let _ = self.tools.benchmarks.save();
                            self.feedback = Some((false, msg));
                        }
                        Ok(Err(error)) => self.report(Err(error), ""),
                        Err(mpsc::TryRecvError::Disconnected) => {
                            self.report(Err(io::Error::other("Замер прерван.")), "")
                        }
                        Err(mpsc::TryRecvError::Empty) => self.tools.bench_job = Some(job),
                    }
                }
            }
            5 => {
                if let Some(job) = self.tools.sqm_job.take() {
                    match job.try_recv() {
                        Ok(Ok(work)) => {
                            self.tools.sqm_state = Some(work.settings);
                            self.feedback = Some((false, work.status.into()));
                        }
                        Ok(Err(error)) => self.report(Err(error), ""),
                        Err(mpsc::TryRecvError::Disconnected) => {
                            self.report(Err(io::Error::other("Запрос SQM прерван.")), "")
                        }
                        Err(mpsc::TryRecvError::Empty) => self.tools.sqm_job = Some(job),
                    }
                }
            }
            6 => {
                if let Some(job) = self.tools.explorer_job.take() {
                    match job.try_recv() {
                        Ok(Ok(())) => {
                            self.feedback = Some((
                                false,
                                "Проводник перезапущен. Параметры меню перечитаны.".into(),
                            ));
                            self.after_explorer_restart();
                        }
                        Ok(Err(error)) => self.report(Err(error), ""),
                        Err(mpsc::TryRecvError::Disconnected) => {
                            self.report(Err(io::Error::other("Перезапуск Проводника прерван.")), "")
                        }
                        Err(mpsc::TryRecvError::Empty) => self.tools.explorer_job = Some(job),
                    }
                }
            }
            7 => {
                if let Some(job) = self.tools.ks.poll_job.take() {
                    match job.try_recv() {
                        Ok(Ok(state)) => self.apply_ks_state(state),
                        Ok(Err(error)) => self.report(Err(error), ""),
                        Err(mpsc::TryRecvError::Disconnected) => {
                            self.report(Err(io::Error::other("Опрос службы защиты прерван.")), "")
                        }
                        Err(mpsc::TryRecvError::Empty) => self.tools.ks.poll_job = Some(job),
                    }
                }
            }
            8 => {
                if let Some(job) = self.tools.ks.cmd_job.take() {
                    match job.try_recv() {
                        Ok(Ok(work)) => {
                            if let Some(st) = work.state {
                                if work.sync_vpn_field {
                                    let host = st.custom_vpn_endpoint.as_deref().unwrap_or("");
                                    self.tools.set(Field::KsVpnEndpoint, host);
                                }
                                self.apply_ks_state(st);
                            }
                            self.feedback = Some((work.error, work.message));
                        }
                        Ok(Err(error)) => self.report(Err(error), ""),
                        Err(mpsc::TryRecvError::Disconnected) => self
                            .report(Err(io::Error::other("Команда службы защиты прервана.")), ""),
                        Err(mpsc::TryRecvError::Empty) => self.tools.ks.cmd_job = Some(job),
                    }
                }
            }
            9 => {
                if let Some(job) = self.tools.ks.test_job.take() {
                    match job.try_recv() {
                        Ok(Ok(report)) => {
                            if let Some(st) = report.state.clone() {
                                self.apply_ks_state(st);
                            }
                            self.feedback = Some((!report.passed, report.verdict.clone()));
                            self.tools.ks.last_self_test = Some(report);
                            if self.tools.claude.audit_job.is_none() {
                                self.refresh_claude_env(false);
                            }
                        }
                        Ok(Err(error)) => self.report(Err(error), ""),
                        Err(mpsc::TryRecvError::Disconnected) => {
                            self.report(Err(io::Error::other("Самопроверка прервана.")), "")
                        }
                        Err(mpsc::TryRecvError::Empty) => self.tools.ks.test_job = Some(job),
                    }
                }
            }
            10 => {
                if let Some(job) = self.tools.ks.ip_job.take() {
                    match job.try_recv() {
                        Ok(Ok(Some(info))) => {
                            self.tools.ks.external_ip = info.ip.clone();
                            self.tools.ks.external_country = info.label.clone();
                            self.tools.ks.last_geo = Some(info);
                        }
                        Ok(Ok(None)) | Ok(Err(_)) | Err(mpsc::TryRecvError::Disconnected) => {
                            self.tools.ks.external_ip = "IP не определён".into();
                            self.tools.ks.external_country = "страна не определена".into();
                            self.tools.ks.last_geo = None;
                        }
                        Err(mpsc::TryRecvError::Empty) => self.tools.ks.ip_job = Some(job),
                    }
                }
            }
            11 => {
                if let Some(job) = self.tools.integrations_job.take() {
                    match job.try_recv() {
                        Ok(Ok(snap)) => {
                            if let Some(cfg) = &snap.tg_proxy.config {
                                if self.tools.get(Field::TgProxyHost).is_empty() {
                                    self.tools.set(Field::TgProxyHost, &cfg.host);
                                }
                                if self.tools.get(Field::TgProxyPort).is_empty() {
                                    self.tools.set(Field::TgProxyPort, &cfg.port.to_string());
                                }
                                if self.tools.get(Field::TgProxySecret).is_empty() {
                                    self.tools.set(Field::TgProxySecret, &cfg.secret);
                                }
                            } else {
                                if self.tools.get(Field::TgProxyHost).is_empty() {
                                    self.tools.set(Field::TgProxyHost, "127.0.0.1");
                                }
                                if self.tools.get(Field::TgProxyPort).is_empty() {
                                    self.tools.set(Field::TgProxyPort, "1443");
                                }
                            }
                            if self.tools.custom_selected >= snap.custom.len() {
                                self.tools.custom_selected = 0;
                            }
                            self.tools.integrations = Some(snap);
                            self.update_conflicts();
                            self.tools.integrations_checked_at = Some(Instant::now());
                            self.ledger_flags.dpi_lists =
                                integrations::dpi::can_rollback_user_lists();
                        }
                        Ok(Err(error)) => self.report(Err(error), ""),
                        Err(mpsc::TryRecvError::Disconnected) => {}
                        Err(mpsc::TryRecvError::Empty) => {
                            self.tools.integrations_job = Some(job);
                        }
                    }
                }
            }
            12 => {
                if let Some(job) = self.tools.integration_action_job.take() {
                    match job.try_recv() {
                        Ok(Ok(work)) => {
                            if let Some((repo, tag)) = work.updated_github_tag {
                                self.tools.github_latest.insert(repo, tag);
                            }
                            if work.refresh_disk {
                                self.disk = system::system_disk().ok();
                            }
                            if work.refresh_integrations {
                                self.refresh_integrations(true, false);
                            }
                            self.read_ledger();
                            self.feedback = Some((work.error, work.message));
                        }
                        Ok(Err(error)) => self.report(Err(error), ""),
                        Err(mpsc::TryRecvError::Disconnected) => {
                            self.report(Err(io::Error::other("Задача интеграции прервана.")), "")
                        }
                        Err(mpsc::TryRecvError::Empty) => {
                            self.tools.integration_action_job = Some(job);
                        }
                    }
                }
            }
            13 => {
                if let Some(job) = self.tools.opt_proc_job.take() {
                    match job.try_recv() {
                        Ok(Ok(work)) => {
                            if let Some(ram) = work.ram {
                                self.ram = Some(ram);
                            }
                            self.opt_procs = work.procs;
                            self.opt_hklm_gaming = work.hklm_gaming;
                            if let Some(note) = work.trim_note {
                                self.opt_trim_note = Some(note);
                            }
                            if let Some(msg) = work.feedback {
                                self.feedback = Some((false, msg));
                            }
                        }
                        Ok(Err(error)) => self.report(Err(error), ""),
                        Err(mpsc::TryRecvError::Disconnected) => {}
                        Err(mpsc::TryRecvError::Empty) => {
                            self.tools.opt_proc_job = Some(job);
                        }
                    }
                }
            }
            14 => {
                if let Some(job) = self.tools.opt_elevated_job.take() {
                    match job.try_recv() {
                        Ok(Ok(work)) => {
                            self.opt_hklm_gaming = work.hklm_gaming;
                            self.feedback = Some((false, work.message));
                        }
                        Ok(Err(error)) => self.report(Err(error), ""),
                        Err(mpsc::TryRecvError::Disconnected) => {
                            self.report(Err(io::Error::other("Повышенная задача прервана.")), "");
                        }
                        Err(mpsc::TryRecvError::Empty) => {
                            self.tools.opt_elevated_job = Some(job);
                        }
                    }
                }
            }
            15 => {
                if let Some(job) = self.tools.menu_job.take() {
                    match job.try_recv() {
                        Ok(Ok(inventory)) => {
                            self.menu_inv = Some(inventory);
                            self.invalidate();
                        }
                        Ok(Err(error)) => {
                            self.menu_inv = None;
                            self.feedback =
                                Some((true, format!("Меню не удалось прочитать. {error}")));
                        }
                        Err(mpsc::TryRecvError::Disconnected) => {}
                        Err(mpsc::TryRecvError::Empty) => {
                            self.tools.menu_job = Some(job);
                        }
                    }
                }
            }
            VPN_CMD => {
                if let Some(job) = self.tools.vpn.cmd_job.take() {
                    match job.try_recv() {
                        Ok(Ok(work)) => match work {
                            VpnCmdWork::CoreInstalled { exe, version } => {
                                self.tools.vpn.singbox_exe = Some(exe);
                                self.tools.vpn.singbox_version = version.clone();
                                self.tools.vpn.last_error = None;
                                self.feedback = Some((
                                    false,
                                    format!(
                                        "Ядро sing-box установлено{}.",
                                        version
                                            .as_deref()
                                            .map_or_else(String::new, |v| format!(" ({v})"))
                                    ),
                                ));
                            }
                            VpnCmdWork::ConnectedManaged {
                                message,
                                error,
                                state,
                            } => {
                                if let Some(st) = state {
                                    self.apply_ks_state(st);
                                }
                                if let Some(id) = self.tools.vpn.store.active_profile_id.clone() {
                                    if error {
                                        self.tools.vpn.health.record_failure(&id);
                                    } else {
                                        self.tools.vpn.health.record_success(&id);
                                    }
                                }
                                self.tools.vpn.last_error = error.then(|| message.clone());
                                self.tools.ks.last_ip_key.clear();
                                self.tools.ks.last_ip_fetch = None;
                                self.feedback = Some((error, message));
                            }
                            VpnCmdWork::Disconnected { message, state } => {
                                if let Some(st) = state {
                                    self.apply_ks_state(st);
                                }
                                self.tools.vpn.last_error = None;
                                self.tools.ks.last_ip_key.clear();
                                self.tools.ks.last_ip_fetch = None;
                                self.feedback = Some((false, message));
                            }
                        },
                        Ok(Err(error)) => {
                            let msg = error.to_string();
                            self.tools.vpn.last_error = Some(msg.clone());
                            self.report(Err(error), "");
                        }
                        Err(mpsc::TryRecvError::Disconnected) => {
                            self.report(Err(io::Error::other("Операция VPN прервана.")), "")
                        }
                        Err(mpsc::TryRecvError::Empty) => self.tools.vpn.cmd_job = Some(job),
                    }
                }
            }
            VPN_PING => {
                if let Some(job) = self.tools.vpn.ping_job.take() {
                    match job.try_recv() {
                        Ok(Ok(results)) => {
                            let mut reachable = 0usize;
                            for (id, ms) in results {
                                if ms.is_some() {
                                    self.tools.vpn.health.record_success(&id);
                                } else {
                                    self.tools.vpn.health.record_failure(&id);
                                }
                                if let Some(p) = self
                                    .tools
                                    .vpn
                                    .store
                                    .profiles
                                    .iter_mut()
                                    .find(|x| x.id == id)
                                {
                                    p.last_ping_ms = ms;
                                    if ms.is_some() {
                                        reachable += 1;
                                    }
                                }
                            }
                            if let Ok(dir) = profiles::data_dir() {
                                let _ = self.tools.vpn.store.save_to(&dir);
                            }
                            let auto_connect =
                                std::mem::take(&mut self.tools.vpn.connect_best_after_ping);
                            if auto_connect {
                                let picked = self
                                    .tools
                                    .vpn
                                    .health
                                    .pick_best_profile(
                                        &self.tools.vpn.store.profiles,
                                        Instant::now(),
                                    )
                                    .filter(|p| p.last_ping_ms.is_some())
                                    .map(|p| (p.id.clone(), p.name.clone(), p.last_ping_ms));
                                if let Some((id, name, ms)) = picked {
                                    self.tools.vpn.store.active_profile_id = Some(id);
                                    if let Ok(dir) = profiles::data_dir() {
                                        let _ = self.tools.vpn.store.save_to(&dir);
                                    }
                                    match self.start_active_vpn_connection() {
                                        Ok(()) => {
                                            let ping = ms.unwrap_or(0);
                                            if let Some((err, msg)) = &mut self.feedback
                                                && !*err
                                            {
                                                *msg =
                                                    format!("Выбран «{name}» ({ping} мс). {msg}");
                                            }
                                        }
                                        Err(e) => self.report(Err(e), ""),
                                    }
                                } else {
                                    self.feedback = Some((
                                        true,
                                        "Ни один VPN-сервер не ответил на TCP-пинг.".into(),
                                    ));
                                }
                            } else {
                                self.feedback = Some((
                                    false,
                                    format!(
                                        "Проверка пинга завершена. Ответили серверов: {reachable}."
                                    ),
                                ));
                            }
                        }
                        Ok(Err(error)) => {
                            self.tools.vpn.connect_best_after_ping = false;
                            self.report(Err(error), "");
                        }
                        Err(mpsc::TryRecvError::Disconnected) => {
                            self.tools.vpn.connect_best_after_ping = false;
                            self.report(Err(io::Error::other("Проверка пинга прервана.")), "")
                        }
                        Err(mpsc::TryRecvError::Empty) => self.tools.vpn.ping_job = Some(job),
                    }
                }
            }
            CLAUDE_AUDIT => {
                if let Some(job) = self.tools.claude.audit_job.take() {
                    match job.try_recv() {
                        Ok(Ok(work)) => {
                            if let Some(info) = work.geo {
                                self.tools.ks.external_ip = info.ip.clone();
                                self.tools.ks.external_country = info.label.clone();
                                self.tools.ks.last_geo = Some(info);
                            }
                            self.tools.claude.desktop = work.desktop;
                            self.tools.claude.code = work.code;
                            self.tools.claude.env_snapshot = Some(work.env_snapshot);
                            self.tools.claude.unproxied = work.unproxied;
                            self.tools.claude.audit = work.audit;
                            self.tools.claude.has_audit = true;
                        }
                        Ok(Err(error)) => self.report(Err(error), ""),
                        Err(mpsc::TryRecvError::Disconnected) => {}
                        Err(mpsc::TryRecvError::Empty) => self.tools.claude.audit_job = Some(job),
                    }
                }
            }
            CLAUDE_ACTION => {
                if let Some(job) = self.tools.claude.action_job.take() {
                    match job.try_recv() {
                        Ok(Ok(work)) => {
                            self.feedback = Some((work.error, work.message));
                            if work.refresh {
                                self.refresh_claude_env(true);
                            }
                        }
                        Ok(Err(error)) => self.report(Err(error), ""),
                        Err(mpsc::TryRecvError::Disconnected) => self
                            .report(Err(io::Error::other("Действие среды Claude прервано.")), ""),
                        Err(mpsc::TryRecvError::Empty) => {
                            self.tools.claude.action_job = Some(job);
                        }
                    }
                }
            }
            _ => {}
        }
        self.update_ui();
    }

    pub(super) fn refresh_integrations(&mut self, force: bool, refresh_license: bool) {
        if self.tools.integrations_job.is_some() {
            return;
        }
        if !force
            && self
                .tools
                .integrations_checked_at
                .is_some_and(|t| t.elapsed() < Duration::from_secs(10))
        {
            return;
        }
        let ks_active = self.tools.ks.state.is_guard_active;
        let ks_services = self.tools.ks.config.services.clone();
        let dns_rules = self.tools.takt_dns_rules.clone();
        let cached_license = if refresh_license {
            None
        } else {
            self.tools.integrations.as_ref().map(|s| s.license.clone())
        };
        if let Ok(rx) = spawn(self.hwnd, 11, move || {
            Ok(integrations::collect_all(
                ks_active,
                &ks_services,
                &dns_rules,
                cached_license,
            ))
        }) {
            self.tools.integrations_job = Some(rx);
        }
    }

    pub(super) fn command_integrations(&mut self, action: Action) -> io::Result<()> {
        let hwnd = self.hwnd as usize;
        match action {
            Action::RefreshIntegrations => {
                self.refresh_integrations(true, true);
                self.feedback = Some((false, "Обновляем статус программ и служб…".into()));
            }
            Action::ActivationRefresh => {
                self.refresh_integrations(true, true);
                self.feedback = Some((false, "Проверяем статус лицензии Windows…".into()));
            }
            Action::ActivationKeyDialog => {
                integrations::activation::open_product_key_dialog(self.hwnd)?;
                self.feedback = Some((false, "Открыт штатный диалог ввода ключа Windows.".into()));
            }
            Action::CheckGithubUpdate => {
                let entry = self.catalogue_entry();
                let repo = entry
                    .github_repo()
                    .ok_or_else(|| io::Error::other("У этой записи нет GitHub-репозитория."))?;
                let allow_pre = entry.release().is_some_and(|r| r.allow_prerelease);
                let name = entry.name;
                self.tools.integration_action_job = Some(spawn(self.hwnd, 12, move || {
                    let tag = catalogue::github_latest_tag(repo, allow_pre)?;
                    Ok(IntegrationActionWork {
                        message: format!("{name}: последний релиз на GitHub — {tag}"),
                        error: false,
                        refresh_integrations: false,
                        refresh_disk: false,
                        updated_github_tag: Some((repo, tag)),
                    })
                })?);
                self.feedback = Some((false, format!("Запрашиваем релиз {repo} на GitHub…")));
            }
            Action::ImportManifest => {
                if let Some(src) = profiles::pick_integration_manifest(self.hwnd)? {
                    let imported = integrations::custom::import_manifest(&src)?;
                    self.refresh_integrations(true, false);
                    self.feedback =
                        Some((false, format!("Манифест «{}» подключён.", imported.name)));
                }
            }
            Action::OpenManifestsDir => {
                let dir = integrations::custom::manifests_dir()?;
                let _ = integrations::custom::ensure_example_manifest(&dir)?;
                system::open_settings(self.hwnd, &dir.to_string_lossy())?;
                self.feedback = Some((false, "Открыта папка пользовательских манифестов.".into()));
            }
            Action::CustomLaunch => {
                let status = self
                    .tools
                    .integrations
                    .as_ref()
                    .and_then(|s| s.custom.get(self.tools.custom_selected))
                    .ok_or_else(|| io::Error::other("Пользовательская интеграция не выбрана."))?;
                let name = status.manifest.name.clone();
                integrations::custom::launch_custom(status)?;
                self.refresh_integrations(true, false);
                self.feedback = Some((false, format!("Запущено: {name}")));
            }
            Action::CustomOpenConfig => {
                let status = self
                    .tools
                    .integrations
                    .as_ref()
                    .and_then(|s| s.custom.get(self.tools.custom_selected))
                    .ok_or_else(|| io::Error::other("Пользовательская интеграция не выбрана."))?;
                integrations::custom::open_config(self.hwnd, status)?;
                self.feedback = Some((false, "Открыт файл конфигурации интеграции.".into()));
            }
            Action::CustomCheckUpdate => {
                let manifest = self
                    .tools
                    .integrations
                    .as_ref()
                    .and_then(|s| s.custom.get(self.tools.custom_selected))
                    .map(|s| s.manifest.clone())
                    .ok_or_else(|| io::Error::other("Пользовательская интеграция не выбрана."))?;
                self.tools.integration_action_job = Some(spawn(self.hwnd, 12, move || {
                    let tag = integrations::custom::check_github_update(&manifest)?;
                    Ok(IntegrationActionWork {
                        message: format!("{}: последний релиз на GitHub — {tag}", manifest.name),
                        error: false,
                        refresh_integrations: false,
                        refresh_disk: false,
                        updated_github_tag: None,
                    })
                })?);
                self.feedback = Some((false, "Проверяем релиз на GitHub…".into()));
            }
            Action::JumpToIntegration => match self.catalogue_entry().name {
                "Flowseal zapret" | "bol-van zapret2 (winws2)" | "GoodbyeDPI" => {
                    self.go(Page::Strategy);
                }
                "Telegram fix · tg-ws-proxy" => self.go(Page::Proxy),
                "FluentCleaner" => self.go(Page::Storage),
                "Filee" | "QuickLook" | "ShareX" => self.go(Page::ExplorerFx),
                "Активация Windows" => self.go(Page::Appearance),
                "Antigravity Unlocker · confeden" => self.go(Page::Dns),
                _ => {}
            },
            Action::DpiZapretStart
            | Action::DpiZapretStop
            | Action::DpiZapretRestart
            | Action::DpiGoodbyeStart
            | Action::DpiGoodbyeStop => {
                let (svc_name, op) = match action {
                    Action::DpiZapretStart => ("zapret", "start"),
                    Action::DpiZapretStop => ("zapret", "stop"),
                    Action::DpiZapretRestart => ("zapret", "restart"),
                    Action::DpiGoodbyeStart => ("GoodbyeDPI", "start"),
                    Action::DpiGoodbyeStop => ("GoodbyeDPI", "stop"),
                    _ => unreachable!(),
                };
                self.tools.integration_action_job = Some(spawn(self.hwnd, 12, move || {
                    integrations::svc::control_service_elevated(hwnd as HWND, svc_name, op)?;
                    let after = integrations::svc::query_service(svc_name);
                    Ok(IntegrationActionWork {
                        message: format!(
                            "Служба {svc_name}: {}.",
                            after.state.label().to_lowercase()
                        ),
                        error: false,
                        refresh_integrations: true,
                        refresh_disk: false,
                        updated_github_tag: None,
                    })
                })?);
                self.feedback = Some((false, format!("Выполняем {op} для службы {svc_name}…")));
            }
            Action::DpiToggleGameFilter => {
                let root = self
                    .tools
                    .integrations
                    .as_ref()
                    .and_then(|s| {
                        s.dpi
                            .installs
                            .iter()
                            .find(|i| i.kind == integrations::dpi::DpiKind::FlowsealZapret)
                    })
                    .map(|i| i.root.clone())
                    .ok_or_else(|| io::Error::other("Сборка Flowseal zapret не найдена."))?;
                let enabled = integrations::dpi::toggle_game_filter(&root)?;
                self.refresh_integrations(true, false);
                self.feedback = Some((
                    false,
                    if enabled {
                        "Game Filter включён (перезапустите службу zapret, если она активна)."
                    } else {
                        "Game Filter выключен."
                    }
                    .into(),
                ));
            }
            Action::DpiOpenServiceBat => {
                let script = self
                    .tools
                    .integrations
                    .as_ref()
                    .and_then(|s| {
                        s.dpi
                            .primary_zapret()
                            .or_else(|| s.dpi.primary_goodbyedpi())
                    })
                    .and_then(|i| i.service_bat.clone())
                    .ok_or_else(|| io::Error::other("Скрипт службы не найден."))?;
                self.tools.integration_action_job = Some(spawn(self.hwnd, 12, move || {
                    integrations::dpi::launch_service_script(hwnd as HWND, &script)?;
                    Ok(IntegrationActionWork {
                        message: "Скрипт службы завершён, состояние перечитано.".into(),
                        error: false,
                        refresh_integrations: true,
                        refresh_disk: false,
                        updated_github_tag: None,
                    })
                })?);
                self.feedback = Some((false, "Открыт скрипт управления службой DPI…".into()));
            }
            Action::DpiOpenFolder => {
                let root = self
                    .tools
                    .integrations
                    .as_ref()
                    .and_then(|s| {
                        s.dpi
                            .primary_zapret()
                            .or_else(|| s.dpi.primary_goodbyedpi())
                    })
                    .map(|i| i.root.clone())
                    .ok_or_else(|| io::Error::other("Папка DPI-сборки не найдена."))?;
                system::open_settings(self.hwnd, &root.to_string_lossy())?;
            }
            Action::DpiAddInclude | Action::DpiAddExclude | Action::DpiAddIpset => {
                let (root, kind) = self
                    .tools
                    .integrations
                    .as_ref()
                    .and_then(|s| {
                        s.dpi
                            .lists
                            .root
                            .as_ref()
                            .zip(s.dpi.lists.kind)
                            .map(|(r, k)| (r.clone(), k))
                    })
                    .ok_or_else(|| {
                        io::Error::other("Сначала найдите сборку zapret или GoodbyeDPI.")
                    })?;
                let target = match action {
                    Action::DpiAddInclude => integrations::dpi::DpiListTarget::Include,
                    Action::DpiAddExclude => integrations::dpi::DpiListTarget::Exclude,
                    Action::DpiAddIpset => integrations::dpi::DpiListTarget::IpsetExclude,
                    _ => unreachable!(),
                };
                let value = self.tools.get(Field::DpiListItem);
                let msg = integrations::dpi::add_list_entry(&root, kind, target, &value)?;
                self.tools.set(Field::DpiListItem, "");
                self.refresh_integrations(true, false);
                self.read_ledger();
                self.feedback = Some((false, msg));
            }
            Action::DpiRollbackLists => {
                integrations::dpi::rollback_user_lists()?;
                self.refresh_integrations(true, false);
                self.read_ledger();
                self.feedback = Some((false, "Предыдущий список DPI восстановлен.".into()));
            }
            Action::TgProxyStartStop => {
                let snap = self
                    .tools
                    .integrations
                    .as_ref()
                    .map(|s| s.tg_proxy.clone())
                    .ok_or_else(|| io::Error::other("Состояние tg-ws-proxy ещё не прочитано."))?;
                if !snap.running_pids.is_empty() {
                    let count = integrations::tg_proxy::stop_proxy(&snap.running_pids)?;
                    self.refresh_integrations(true, false);
                    self.feedback = Some((
                        false,
                        format!("Остановлено процессов tg-ws-proxy: {count}."),
                    ));
                } else if let Some(exe) = &snap.executable {
                    integrations::tg_proxy::start_proxy(exe)?;
                    self.refresh_integrations(true, false);
                    self.feedback = Some((false, "tg-ws-proxy запущен.".into()));
                } else {
                    return Err(io::Error::other("Исполняемый файл tg-ws-proxy не найден."));
                }
            }
            Action::TgProxyGenSecret => {
                let sec = integrations::tg_proxy::generate_secret();
                self.tools.set(Field::TgProxySecret, &sec);
                self.feedback = Some((false, "Сгенерирован новый 32-символьный secret.".into()));
            }
            Action::TgProxySaveConfig | Action::TgProxyApplyTelegram => {
                let snap = self
                    .tools
                    .integrations
                    .as_ref()
                    .map(|s| s.tg_proxy.clone())
                    .unwrap_or_default();
                let cfg_path = snap
                    .config_path
                    .clone()
                    .or_else(|| {
                        integrations::tg_proxy::resolve_config_path(snap.executable.as_deref())
                    })
                    .ok_or_else(|| io::Error::other("Путь к config.json недоступен."))?;
                let port: u16 =
                    self.tools.get(Field::TgProxyPort).parse().map_err(|_| {
                        io::Error::other("Укажите корректный номер порта (1..65535).")
                    })?;
                let mut cfg = snap.config.unwrap_or_default();
                cfg.host = self.tools.get(Field::TgProxyHost);
                cfg.port = port;
                cfg.secret = self.tools.get(Field::TgProxySecret);
                let saved = integrations::tg_proxy::save_config(&cfg_path, &cfg)?;
                self.tools.set(Field::TgProxyHost, &saved.host);
                self.tools.set(Field::TgProxyPort, &saved.port.to_string());
                self.tools.set(Field::TgProxySecret, &saved.secret);
                self.refresh_integrations(true, false);
                if action == Action::TgProxyApplyTelegram {
                    let uri = integrations::tg_proxy::open_in_telegram(self.hwnd, &saved)?;
                    self.feedback = Some((false, format!("Открыто в Telegram: {uri}")));
                } else {
                    self.feedback =
                        Some((false, format!("Сохранено без BOM: {}", cfg_path.display())));
                }
            }
            Action::TgProxyOpenFolder => {
                let dir = self
                    .tools
                    .integrations
                    .as_ref()
                    .and_then(|s| s.tg_proxy.install_dir.clone())
                    .ok_or_else(|| io::Error::other("Папка tg-ws-proxy не найдена."))?;
                system::open_settings(self.hwnd, &dir.to_string_lossy())?;
            }
            Action::CleanerLaunch => {
                let snap = self
                    .tools
                    .integrations
                    .as_ref()
                    .map(|s| s.cleaner.clone())
                    .ok_or_else(|| io::Error::other("FluentCleaner не найден."))?;
                integrations::cleaner::launch_gui(self.hwnd, &snap)?;
                self.feedback = Some((false, "Запущен FluentCleaner.".into()));
            }
            Action::CleanerAutoRun => {
                let classic = self
                    .tools
                    .integrations
                    .as_ref()
                    .and_then(|s| s.cleaner.classic_exe.clone())
                    .ok_or_else(|| io::Error::other("FluentCleaner.Classic.exe не найден."))?;
                let prompt = wide(
                    "Запустить тихую очистку FluentCleaner (/AUTO) по сохранённому профилю? Результаты запишутся в auto.log.",
                );
                let confirm = unsafe {
                    MessageBoxW(
                        self.hwnd,
                        prompt.as_ptr(),
                        w!("FluentCleaner /AUTO"),
                        MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2,
                    )
                };
                if confirm != IDYES {
                    return Ok(());
                }
                self.tools.integration_action_job = Some(spawn(self.hwnd, 12, move || {
                    let (code, log) = integrations::cleaner::run_silent_auto(&classic)?;
                    let reclaimed = log
                        .and_then(|l| l.last_reclaimed)
                        .unwrap_or_else(|| "см. auto.log".into());
                    Ok(IntegrationActionWork {
                        message: format!("FluentCleaner /AUTO завершён (код {code}). {reclaimed}"),
                        error: code != 0,
                        refresh_integrations: true,
                        refresh_disk: true,
                        updated_github_tag: None,
                    })
                })?);
                self.feedback = Some((
                    false,
                    "Выполняется тихая очистка FluentCleaner /AUTO…".into(),
                ));
            }
            Action::CleanerOpenLog => {
                let path = self
                    .tools
                    .integrations
                    .as_ref()
                    .and_then(|s| s.cleaner.auto_log.as_ref())
                    .map(|l| l.log_path.clone())
                    .ok_or_else(|| io::Error::other("Журнал auto.log не найден."))?;
                system::open_settings(self.hwnd, &path.to_string_lossy())?;
            }
            Action::FileeLaunch => {
                let exe = self
                    .tools
                    .integrations
                    .as_ref()
                    .and_then(|s| s.filee.gui_exe.clone())
                    .ok_or_else(|| io::Error::other("Filee.exe не найден."))?;
                system::open_settings(self.hwnd, &exe.to_string_lossy())?;
                self.feedback = Some((false, "Запущен Filee.".into()));
            }
            Action::FileeConvert => {
                let cli = self
                    .tools
                    .integrations
                    .as_ref()
                    .and_then(|s| s.filee.cli_exe.clone())
                    .ok_or_else(|| io::Error::other("CLI filee не найден."))?;
                let Some(input) = profiles::pick_any_file(self.hwnd)? else {
                    return Ok(());
                };
                let src_ext = input.extension().and_then(|e| e.to_str()).unwrap_or("png");
                let formats = integrations::filee::query_formats(Some(&cli), src_ext);
                let labels: Vec<(String, bool)> = formats
                    .iter()
                    .map(|f| (format!("Конвертировать в .{f}"), false))
                    .collect();
                let Some(idx) =
                    self.popup_for(action, labels.iter().map(|(l, b)| (l.as_str(), *b)))
                else {
                    return Ok(());
                };
                let target_ext = formats[idx].clone();
                self.tools.integration_action_job = Some(spawn(self.hwnd, 12, move || {
                    let msg = integrations::filee::convert_file(&cli, &input, &target_ext)?;
                    Ok(IntegrationActionWork {
                        message: msg,
                        error: false,
                        refresh_integrations: false,
                        refresh_disk: false,
                        updated_github_tag: None,
                    })
                })?);
                self.feedback = Some((false, "Конвертируем файл через Filee CLI…".into()));
            }
            Action::FileeAddMenu => {
                let cli = self
                    .tools
                    .integrations
                    .as_ref()
                    .and_then(|s| s.filee.cli_exe.clone())
                    .ok_or_else(|| io::Error::other("CLI filee не найден."))?;
                let targets = ["pdf", "png", "jpg", "webp"];
                let labels: Vec<(String, bool)> = targets
                    .iter()
                    .map(|ext| {
                        (
                            format!("Добавить «Конвертировать в {}»", ext.to_uppercase()),
                            false,
                        )
                    })
                    .collect();
                let Some(idx) =
                    self.popup_for(action, labels.iter().map(|(l, b)| (l.as_str(), *b)))
                else {
                    return Ok(());
                };
                integrations::filee::install_context_menu_preset(
                    &self.menu_hive,
                    &cli,
                    targets[idx],
                )?;
                self.read_menu();
                self.read_ledger();
                self.feedback = Some((
                    false,
                    format!(
                        "Команда Filee (→ .{}) добавлена в контекстное меню.",
                        targets[idx]
                    ),
                ));
            }
            Action::QuickLookLaunch => {
                let exe = self
                    .tools
                    .integrations
                    .as_ref()
                    .and_then(|s| s.desktop.quicklook_exe.clone())
                    .ok_or_else(|| io::Error::other("QuickLook.exe не найден."))?;
                system::open_settings(self.hwnd, &exe.to_string_lossy())?;
                self.refresh_integrations(true, false);
                self.feedback = Some((false, "Запущен QuickLook.".into()));
            }
            Action::AgLaunch => {
                let snap = self
                    .tools
                    .integrations
                    .as_ref()
                    .map(|s| s.ag_unlocker.clone())
                    .ok_or_else(|| io::Error::other("AI Unlocker не найден."))?;
                integrations::ag_unlocker::launch(&snap)?;
                self.refresh_integrations(true, false);
                self.feedback = Some((false, "Запущен AI Unlocker.".into()));
            }
            Action::AgOpenFolder => {
                let dir = self
                    .tools
                    .integrations
                    .as_ref()
                    .and_then(|s| s.ag_unlocker.unlocker_dir.clone())
                    .ok_or_else(|| io::Error::other("Папка AI Unlocker не найдена."))?;
                system::open_settings(self.hwnd, &dir.to_string_lossy())?;
            }
            _ => {}
        }
        Ok(())
    }

    // ---- Встроенный VPN (sing-box) ------------------------------------------

    pub(super) fn vpn_is_connected_any(&self) -> bool {
        self.tools.ks.state.vpn_managed_running || self.tools.vpn.local_runner.pid().is_some()
    }

    pub(super) fn vpn_active_summary(&self) -> Option<String> {
        if self.tools.ks.state.vpn_managed_running {
            let name = self
                .tools
                .ks
                .state
                .vpn_managed_profile
                .as_deref()
                .unwrap_or("профиль");
            let mode = self
                .tools
                .ks
                .state
                .vpn_managed_mode
                .as_deref()
                .unwrap_or("TUN");
            return Some(format!("{name} · {mode}"));
        }
        if let Some(name) = &self.tools.vpn.local_runner.profile_name {
            return Some(format!(
                "{name} · Локальный прокси 127.0.0.1:{}",
                self.tools.vpn.local_runner.port
            ));
        }
        None
    }

    pub(super) fn refresh_vpn_meta(&mut self) {
        let custom = self.tools.vpn.store.custom_singbox_path.clone();
        self.tools.vpn.singbox_exe = vpn::core_bin::locate_singbox(custom.as_deref());
        if let Some(exe) = &self.tools.vpn.singbox_exe
            && self.tools.vpn.singbox_version.is_none()
        {
            self.tools.vpn.singbox_version = vpn::core_bin::singbox_version(exe);
        }
        let _ = self.tools.vpn.local_runner.is_running();
    }

    fn save_custom_domains_common(&mut self) -> io::Result<()> {
        let raw = self.tools.get(Field::CustomDomains);
        let norm = killswitch::domains::normalize_custom_domains(&[raw]);
        self.tools.set(Field::CustomDomains, &norm.join(", "));
        self.tools.ks.config.custom_domains = norm.clone();
        self.tools.ks.state.custom_domains = norm.clone();
        self.tools.ks.config.save()?;
        let data_dir = profiles::data_dir()?;
        if killswitch::is_daemon_alive(&data_dir) && self.tools.ks.cmd_job.is_none() {
            self.tools.ks.cmd_job = Some(spawn(self.hwnd, 8, move || {
                let resp = killswitch::send_command(
                    &data_dir,
                    killswitch::Command::Configure {
                        services: None,
                        auto_freeze: None,
                        custom_vpn_endpoint: None,
                        custom_domains: Some(norm),
                        block_webrtc_udp: None,
                        strict_browser_udp_block: None,
                        block_cloudflare_cidrs: None,
                        reload_ai_services: None,
                    },
                    Duration::from_secs(20),
                )?;
                Ok(KsCmdWork {
                    message: resp.message,
                    error: !resp.success,
                    state: resp.state,
                    sync_vpn_field: false,
                })
            })?);
            self.feedback = Some((false, "Обновляем пользовательские домены…".into()));
        } else {
            self.feedback = Some((
                false,
                format!(
                    "Сохранено пользовательских доменов: {}.",
                    self.tools.ks.config.custom_domains.len()
                ),
            ));
        }
        Ok(())
    }

    fn import_vpn_text(&mut self, raw: &str) -> io::Result<()> {
        let name_field = self.tools.get(Field::VpnName);
        let name_override = (!name_field.is_empty()).then_some(name_field.as_str());
        let parsed = vpn::parser::parse_batch(raw, name_override);
        let data_dir = profiles::data_dir()?;
        let mut secrets = vpn::load_secrets(&data_dir).unwrap_or_default();
        let mut added = 0usize;
        let mut last_err = None;
        for item in parsed {
            match item {
                Ok(cfg) => {
                    secrets.insert(cfg.meta.id.clone(), cfg.raw_secret);
                    self.tools.vpn.store.upsert_profile(cfg.meta);
                    added += 1;
                }
                Err(e) => last_err = Some(e),
            }
        }
        if added == 0 {
            return Err(
                last_err.unwrap_or_else(|| io::Error::other("Не удалось разобрать конфиг VPN."))
            );
        }
        vpn::save_secrets(&data_dir, &secrets)?;
        self.tools.vpn.store.save_to(&data_dir)?;
        self.tools.set(Field::VpnName, "");
        self.tools.set(Field::VpnConfig, "");
        self.feedback = Some((
            false,
            format!("Добавлено профилей VPN: {added} (секреты зашифрованы DPAPI)."),
        ));
        Ok(())
    }

    pub(super) fn vpn_select_profile(&mut self, idx: usize) -> io::Result<()> {
        let Some(p) = self.tools.vpn.store.profiles.get(idx) else {
            return Ok(());
        };
        self.tools.vpn.store.active_profile_id = Some(p.id.clone());
        let name = p.name.clone();
        self.tools.vpn.store.save_to(&profiles::data_dir()?)?;
        self.feedback = Some((false, format!("Выбран профиль VPN: {name}.")));
        Ok(())
    }

    pub(super) fn vpn_delete_profile(&mut self, idx: usize) -> io::Result<()> {
        let Some(id) = self.tools.vpn.store.profiles.get(idx).map(|p| p.id.clone()) else {
            return Ok(());
        };
        let data_dir = profiles::data_dir()?;
        self.tools.vpn.store.remove_profile(&id);
        let live_ids: HashSet<String> = self
            .tools
            .vpn
            .store
            .profiles
            .iter()
            .map(|p| p.id.clone())
            .collect();
        self.tools.vpn.health.retain_ids(&live_ids);
        self.tools.vpn.store.save_to(&data_dir)?;
        let mut secrets = vpn::load_secrets(&data_dir).unwrap_or_default();
        if secrets.remove(&id).is_some() {
            let _ = vpn::save_secrets(&data_dir, &secrets);
        }
        self.feedback = Some((false, "Профиль VPN удалён.".into()));
        Ok(())
    }

    pub(super) fn vpn_ping_profile(&mut self, idx: usize) -> io::Result<()> {
        if self.tools.vpn.ping_job.is_some() {
            return Ok(());
        }
        let Some(p) = self.tools.vpn.store.profiles.get(idx) else {
            return Ok(());
        };
        let target = (p.id.clone(), p.server.clone(), p.port);
        self.tools.vpn.ping_job = Some(spawn(self.hwnd, VPN_PING, move || {
            let ms = vpn::core_bin::ping_server(&target.1, target.2, Duration::from_millis(1500));
            Ok(vec![(target.0, ms)])
        })?);
        self.feedback = Some((false, "Измеряем задержку до VPN-сервера…".into()));
        Ok(())
    }

    pub(super) fn disconnect_vpn_sync(&mut self) -> io::Result<()> {
        self.tools.vpn.local_runner.stop();
        let data_dir = profiles::data_dir()?;
        if killswitch::is_daemon_alive(&data_dir) {
            let resp = killswitch::send_command(
                &data_dir,
                killswitch::Command::VpnStop,
                Duration::from_secs(10),
            )?;
            if let Some(st) = resp.state {
                self.apply_ks_state(st);
            }
        }
        Ok(())
    }

    fn start_vpn_ping_all(&mut self) -> io::Result<()> {
        if self.tools.vpn.ping_job.is_some() {
            return Ok(());
        }
        let list: Vec<(String, String, u16)> = self
            .tools
            .vpn
            .store
            .profiles
            .iter()
            .map(|p| (p.id.clone(), p.server.clone(), p.port))
            .collect();
        if list.is_empty() {
            self.tools.vpn.connect_best_after_ping = false;
            return Err(io::Error::other(
                "Сначала добавьте хотя бы один профиль VPN.",
            ));
        }
        self.tools.vpn.ping_job = Some(spawn(self.hwnd, VPN_PING, move || {
            let res = list
                .into_iter()
                .map(|(id, host, port)| {
                    let ms = vpn::core_bin::ping_server(&host, port, Duration::from_millis(1500));
                    (id, ms)
                })
                .collect();
            Ok(res)
        })?);
        self.feedback = Some((false, "Проверяем задержку серверов…".into()));
        Ok(())
    }

    fn flush_routed_dns_cache(&self) {
        let services: BTreeSet<String> = self.tools.ks.config.services.iter().cloned().collect();
        let mut custom = self.tools.ks.config.custom_domains.clone();
        custom.extend(self.tools.ai_services.extra_domains_for_enabled(&services));
        let all_domains = killswitch::domains::all_routed_domains(&services, &custom);
        let _ = killswitch::net::flush_dns_cache_for_domains(&all_domains);
    }

    fn start_active_vpn_connection(&mut self) -> io::Result<()> {
        let data_dir = profiles::data_dir()?;
        let exe = self
            .tools
            .vpn
            .singbox_exe
            .clone()
            .ok_or_else(|| io::Error::other("Сначала скачайте или укажите sing-box.exe."))?;
        let active = self
            .tools
            .vpn
            .store
            .active_profile()
            .cloned()
            .ok_or_else(|| io::Error::other("Выберите или добавьте профиль VPN."))?;

        let port = self.tools.vpn.store.local_proxy_port;
        let diag = port_diag::diagnose_local_tcp_port(port);
        if diag != port_diag::PortDiag::Available {
            return Err(io::Error::other(format!(
                "{} Нажмите «Свободный порт» или укажите другой.",
                diag.summary(port)
            )));
        }

        let secrets = vpn::load_secrets(&data_dir)?;
        let raw_secret = secrets.get(&active.id).ok_or_else(|| {
            io::Error::other("Секрет профиля не найден в DPAPI-хранилище. Добавьте конфиг заново.")
        })?;
        let parsed = vpn::parser::parse_single(raw_secret, Some(&active.name))?;
        let mut server_ip_set = BTreeSet::<String>::new();
        if active.server != "unknown" && active.server != "custom" {
            server_ip_set.extend(killswitch::domains::resolve_hosts(
                std::slice::from_ref(&active.server),
                Duration::from_secs(3),
            ));
        }
        // Исключаем все сохранённые IP-адреса прокси-профилей из TUN и добавляем их в белый список WFP,
        // чтобы браузеры с тем же или другим прокси не попадали в двойное туннелирование в Full TUN.
        for p in &self.tools.vpn.store.profiles {
            if killswitch::domains::is_numeric_ip(&p.server)
                && !killswitch::domains::is_protected_ai_host(&p.server)
            {
                server_ip_set.insert(p.server.clone());
            }
        }
        let server_ips: Vec<String> = server_ip_set.into_iter().collect();
        let services: BTreeSet<String> = self.tools.ks.config.services.iter().cloned().collect();
        let mut merged_custom_domains = self.tools.ks.config.custom_domains.clone();
        merged_custom_domains.extend(self.tools.ai_services.extra_domains_for_enabled(&services));
        let extra_cidrs: Vec<String> = self
            .tools
            .ai_services
            .extra_cidrs_for_enabled(&services)
            .into_iter()
            .collect();
        let mode = self.tools.vpn.store.routing_mode;
        let routed_ipv4_addrs: Vec<String> = if mode == vpn::TunnelRoutingMode::SplitTun {
            let mut host_set = BTreeSet::<String>::new();
            for h in killswitch::domains::hosts_for(&services) {
                host_set.insert(h.to_owned());
            }
            for h in killswitch::domains::split_tun_extra_hosts(&services) {
                host_set.insert(h.to_owned());
            }
            for dom in &merged_custom_domains {
                host_set.insert(dom.clone());
            }
            let names: Vec<String> = host_set.into_iter().collect();
            killswitch::domains::resolve_hosts(&names, Duration::from_secs(5))
                .into_iter()
                .filter(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok() && !server_ips.contains(ip))
                .collect()
        } else {
            Vec::new()
        };
        let cfg_json = vpn::config_gen::generate_singbox_config(&vpn::config_gen::GenOptions {
            target: &parsed.target,
            mode,
            local_port: port,
            services: &services,
            custom_domains: &merged_custom_domains,
            extra_cidrs: &extra_cidrs,
            server_ips: &server_ips,
            routed_ipv4_addrs: &routed_ipv4_addrs,
            physical_dns_ipv4: killswitch::net::primary_physical_dns_ipv4(),
            block_stun_udp: self.tools.vpn.store.block_stun_udp,
        });
        let runtime_path = vpn::VpnStore::runtime_config_path_in(&data_dir);
        if let Some(parent) = runtime_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let bytes = serde_json::to_vec_pretty(&cfg_json).map_err(io::Error::other)?;
        profiles::write_atomic(&runtime_path, &bytes)?;

        if mode.needs_elevation() {
            let hwnd = self.hwnd as usize;
            let auto_ks = self.tools.vpn.store.auto_killswitch;
            let mode_label = mode.short_label().to_owned();
            let prof_name = active.name.clone();
            let owner_pid = std::process::id();
            self.tools.vpn.cmd_job = Some(spawn(self.hwnd, VPN_CMD, move || {
                if let Err(e) = vpn::core_bin::validate_config(&exe, &runtime_path) {
                    let _ = std::fs::remove_file(&runtime_path);
                    return Err(e);
                }
                killswitch::ensure_daemon(hwnd as HWND, &data_dir)?;
                let resp = killswitch::send_command(
                    &data_dir,
                    killswitch::Command::VpnStart {
                        singbox_exe: exe.to_string_lossy().into_owned(),
                        config_path: runtime_path.to_string_lossy().into_owned(),
                        profile_name: prof_name,
                        mode_label,
                        server_ips,
                        owner_pid: Some(owner_pid),
                    },
                    Duration::from_secs(20),
                )?;
                let mut final_state = resp.state;
                let mut message = resp.message;
                let mut error = !resp.success;
                if resp.success
                    && auto_ks
                    && let Ok(ks_resp) = killswitch::send_command(
                        &data_dir,
                        killswitch::Command::EnableGuard,
                        Duration::from_secs(25),
                    )
                {
                    final_state = ks_resp.state;
                    message = format!("{message} {}", ks_resp.message);
                    error = !ks_resp.success;
                }
                Ok(VpnCmdWork::ConnectedManaged {
                    message,
                    error,
                    state: final_state,
                })
            })?);
            self.feedback = Some((false, "Запускаем TUN-туннель sing-box…".into()));
        } else {
            let active_id = active.id.clone();
            let res = self.tools.vpn.local_runner.start(
                &exe,
                runtime_path,
                active.id,
                active.name.clone(),
                port,
                server_ips,
            );
            match res {
                Ok(()) => {
                    self.tools.vpn.health.record_success(&active_id);
                    self.flush_routed_dns_cache();
                    self.tools.vpn.last_error = None;
                    self.feedback = Some((
                        false,
                        format!("Локальный прокси VPN запущен: http://127.0.0.1:{port}."),
                    ));
                }
                Err(e) => {
                    self.tools.vpn.health.record_failure(&active_id);
                    self.tools.vpn.last_error = Some(e.to_string());
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    fn command_vpn(&mut self, action: Action) -> io::Result<()> {
        let data_dir = profiles::data_dir()?;
        match action {
            Action::VpnInstallCore => {
                if self.tools.vpn.cmd_job.is_some() {
                    return Ok(());
                }
                self.tools.vpn.cmd_job = Some(spawn(self.hwnd, VPN_CMD, move || {
                    let exe = vpn::core_bin::install_singbox_from_github()?;
                    let version = vpn::core_bin::singbox_version(&exe);
                    Ok(VpnCmdWork::CoreInstalled { exe, version })
                })?);
                self.feedback = Some((
                    false,
                    "Скачиваем sing-box с GitHub Releases и проверяем SHA-256…".into(),
                ));
            }
            Action::VpnAddConfig => {
                let raw = self.tools.get(Field::VpnConfig);
                self.import_vpn_text(&raw)?;
            }
            Action::VpnPasteClipboard => {
                let text = chrome::clipboard()
                    .ok_or_else(|| io::Error::other("Буфер обмена пуст или не содержит текст."))?;
                self.import_vpn_text(&text)?;
            }
            Action::VpnImportFile => {
                if let Some(path) = profiles::pick_vpn_config(self.hwnd)? {
                    let raw = std::fs::read_to_string(&path)?;
                    self.import_vpn_text(&raw)?;
                }
            }
            Action::VpnPingAll => {
                self.tools.vpn.connect_best_after_ping = false;
                self.start_vpn_ping_all()?;
            }
            Action::VpnConnectBest => {
                if self.tools.vpn.cmd_job.is_some() || self.tools.vpn.ping_job.is_some() {
                    return Ok(());
                }
                self.tools.vpn.connect_best_after_ping = true;
                self.start_vpn_ping_all()?;
                self.feedback = Some((false, "Подбираем лучший VPN-сервер по пингу…".into()));
            }
            Action::VpnMode => {
                let opts = vpn::TunnelRoutingMode::ALL
                    .iter()
                    .map(|m| (m.label(), *m == self.tools.vpn.store.routing_mode));
                if let Some(idx) = self.popup_for(action, opts) {
                    self.tools.vpn.store.routing_mode = vpn::TunnelRoutingMode::ALL[idx];
                    self.tools.vpn.store.save_to(&data_dir)?;
                }
            }
            Action::VpnSavePort => {
                let parsed = self
                    .tools
                    .get(Field::VpnPort)
                    .parse::<u16>()
                    .map_err(|_| io::Error::other("Введите номер порта от 1024 до 65535."))?;
                let port = vpn::validate_local_port(parsed)?;
                self.tools.vpn.store.local_proxy_port = port;
                self.tools.vpn.store.save_to(&data_dir)?;
                let diag = port_diag::diagnose_local_tcp_port(port);
                if diag == port_diag::PortDiag::Available {
                    self.feedback = Some((
                        false,
                        format!("Локальный порт прокси VPN сохранён: {port} (свободен)."),
                    ));
                } else {
                    self.feedback = Some((
                        true,
                        format!("Порт {port} сохранён, но: {}", diag.summary(port)),
                    ));
                }
            }
            Action::VpnAutoPickPort => {
                let port = port_diag::pick_free_local_port(vpn::DEFAULT_LOCAL_PROXY_PORT)
                    .ok_or_else(|| {
                        io::Error::other(
                            "Не удалось найти свободный локальный порт в диапазонах 10809–10899 и 18080–18180.",
                        )
                    })?;
                self.tools.vpn.store.local_proxy_port = port;
                self.tools.vpn.store.save_to(&data_dir)?;
                self.tools.set(Field::VpnPort, &port.to_string());
                self.feedback = Some((false, format!("Выбран свободный локальный порт: {port}.")));
            }
            Action::VpnSaveDomains => {
                self.save_custom_domains_common()?;
            }
            Action::VpnToggleAutoKs => {
                self.tools.vpn.store.auto_killswitch = !self.tools.vpn.store.auto_killswitch;
                self.tools.vpn.store.save_to(&data_dir)?;
            }
            Action::VpnToggleBlockStun => {
                self.tools.vpn.store.block_stun_udp = !self.tools.vpn.store.block_stun_udp;
                self.tools.vpn.store.save_to(&data_dir)?;
            }
            Action::VpnConnectToggle => {
                if self.tools.vpn.cmd_job.is_some() {
                    return Ok(());
                }
                if self.vpn_is_connected_any() {
                    self.tools.vpn.local_runner.stop();
                    self.flush_routed_dns_cache();
                    if killswitch::is_daemon_alive(&data_dir) {
                        self.tools.vpn.cmd_job = Some(spawn(self.hwnd, VPN_CMD, move || {
                            let resp = killswitch::send_command(
                                &data_dir,
                                killswitch::Command::VpnStop,
                                Duration::from_secs(10),
                            )?;
                            Ok(VpnCmdWork::Disconnected {
                                message: resp.message,
                                state: resp.state,
                            })
                        })?);
                        self.feedback = Some((false, "Отключаем VPN-туннель…".into()));
                    } else {
                        self.feedback = Some((false, "Локальный прокси VPN остановлен.".into()));
                    }
                    return Ok(());
                }

                self.start_active_vpn_connection()?;
            }
            _ => {}
        }
        Ok(())
    }

    // ---- Среда Claude -------------------------------------------------------

    pub(super) fn refresh_claude_env(&mut self, run_stun: bool) {
        if self.tools.claude.audit_job.is_some() {
            return;
        }
        let ks_state = self.tools.ks.state.clone();
        let mut geo = self.tools.ks.last_geo.clone();
        let local_proxy_port = self.tools.vpn.store.local_proxy_port;
        let proxy_addr = self.active_vpn_proxy_addr();
        if let Ok(rx) = spawn(self.hwnd, CLAUDE_AUDIT, move || {
            let desktop = claude_env::detect_claude_desktop();
            let code =
                claude_env::read_claude_code_status(&claude_env::claude_code_settings_path());
            if run_stun || geo.is_none() {
                geo = killswitch::net::fetch_public_ip_via_proxy(proxy_addr.as_deref());
            }
            let env_snapshot = claude_env::collect_local_env_snapshot(local_proxy_port);
            let tunnel_or_guard_active =
                ks_state.is_vpn || ks_state.is_firewall_live() || proxy_addr.is_some();
            let unproxied = claude_env::collect_unproxied_services(
                &ks_state.enabled_services,
                &env_snapshot,
                tunnel_or_guard_active,
            );
            let audit = claude_env::run_audit(
                &ks_state,
                &code,
                geo.as_ref(),
                &env_snapshot,
                local_proxy_port,
                run_stun,
                Some(&desktop),
            );
            Ok(ClaudeAuditWork {
                desktop,
                code,
                env_snapshot,
                unproxied,
                audit,
                geo,
            })
        }) {
            self.tools.claude.audit_job = Some(rx);
        }
    }

    pub(super) fn claude_restart_service(&mut self, idx: usize) -> io::Result<()> {
        if self.tools.claude.action_job.is_some() {
            return Ok(());
        }
        let Some(svc) = self.tools.claude.unproxied.get(idx).cloned() else {
            return Ok(());
        };
        let local_proxy = self
            .vpn_is_connected_any()
            .then(|| self.tools.vpn.store.local_proxy_url());
        let name = svc.category.clone();
        self.tools.claude.action_job = Some(spawn(self.hwnd, CLAUDE_ACTION, move || {
            let msg = claude_env::restart_unproxied_service(&svc, local_proxy.as_deref())?;
            std::thread::sleep(Duration::from_millis(400));
            Ok(ClaudeActionWork {
                message: msg,
                error: false,
                refresh: true,
            })
        })?);
        self.feedback = Some((false, format!("Перезапускаем {name}…")));
        Ok(())
    }

    pub(super) fn claude_toggle_switch(&mut self, idx: usize) -> io::Result<()> {
        let Some(&sw) = claude_env::ClaudeCodeSwitch::ALL.get(idx) else {
            return Ok(());
        };
        let path = claude_env::claude_code_settings_path();
        let next = !self.tools.claude.code.switch_on(sw);
        claude_env::set_claude_code_switch(&path, sw, next)?;
        self.tools.claude.code = claude_env::read_claude_code_status(&path);
        self.feedback = Some((
            false,
            format!(
                "{}: {}.",
                sw.label(),
                if next {
                    "включено"
                } else {
                    "выключено"
                }
            ),
        ));
        Ok(())
    }

    fn command_claude_env(&mut self, action: Action) -> io::Result<()> {
        match action {
            Action::ClaudeRunAudit => {
                self.refresh_claude_env(true);
                self.feedback = Some((false, "Выполняем аудит среды Claude и STUN-зонд…".into()));
            }
            Action::ClaudeRestartAllUnproxied => {
                if self.tools.claude.action_job.is_some() {
                    return Ok(());
                }
                let targets: Vec<claude_env::UnproxiedService> = self
                    .tools
                    .claude
                    .unproxied
                    .iter()
                    .filter(|s| s.can_auto_restart)
                    .cloned()
                    .collect();
                if targets.is_empty() {
                    return Err(io::Error::other(
                        "Нет сервисов, которые можно перезапустить автоматически.",
                    ));
                }
                let manual: Vec<String> = self
                    .tools
                    .claude
                    .unproxied
                    .iter()
                    .filter(|s| !s.can_auto_restart)
                    .map(|s| s.category.clone())
                    .collect();
                let local_proxy = self
                    .vpn_is_connected_any()
                    .then(|| self.tools.vpn.store.local_proxy_url());
                self.tools.claude.action_job = Some(spawn(self.hwnd, CLAUDE_ACTION, move || {
                    let mut restarted = Vec::new();
                    let mut errors = Vec::new();
                    for svc in &targets {
                        match claude_env::restart_unproxied_service(svc, local_proxy.as_deref()) {
                            Ok(_) => restarted.push(svc.category.clone()),
                            Err(e) => errors.push(format!("{}: {e}", svc.category)),
                        }
                    }
                    std::thread::sleep(Duration::from_millis(400));
                    let mut parts = Vec::new();
                    if !restarted.is_empty() {
                        parts.push(format!("Перезапущено: {}.", restarted.join(", ")));
                    }
                    if !manual.is_empty() {
                        parts.push(format!(
                            "Перезапустите вручную в терминале: {}.",
                            manual.join(", ")
                        ));
                    }
                    if !errors.is_empty() {
                        parts.push(format!("Ошибки: {}.", errors.join("; ")));
                    }
                    Ok(ClaudeActionWork {
                        message: parts.join(" "),
                        error: !errors.is_empty(),
                        refresh: true,
                    })
                })?);
                self.feedback = Some((false, "Перезапускаем сервисы, идущие мимо туннеля…".into()));
            }
            Action::ClaudeRestartViaProxy => {
                if self.tools.claude.action_job.is_some() {
                    return Ok(());
                }
                if !self.vpn_is_connected_any() {
                    return Err(io::Error::other("Сначала подключите встроенный VPN Такта."));
                }
                let desktop = self.tools.claude.desktop.clone();
                let proxy = self.tools.vpn.store.local_proxy_url();
                self.tools.claude.action_job = Some(spawn(self.hwnd, CLAUDE_ACTION, move || {
                    let msg = claude_env::restart_claude_desktop_via_proxy(&desktop, &proxy)?;
                    std::thread::sleep(Duration::from_millis(500));
                    Ok(ClaudeActionWork {
                        message: msg,
                        error: false,
                        refresh: true,
                    })
                })?);
                self.feedback = Some((
                    false,
                    "Перезапускаем Claude Desktop через локальный прокси Такта…".into(),
                ));
            }
            Action::ClaudeOpenTimeSettings => {
                system::open_settings(self.hwnd, "ms-settings:dateandtime")?;
            }
            Action::ClaudeOpenRegionSettings => {
                system::open_settings(self.hwnd, "ms-settings:regionlanguage")?;
            }
            Action::ClaudeCopyReport => {
                let snap = self.tools.claude.env_snapshot.as_ref().ok_or_else(|| {
                    io::Error::other("Сначала нажмите «Запустить аудит», чтобы собрать данные.")
                })?;
                let report = claude_env::format_sanitized_report(
                    &self.tools.claude.desktop,
                    &self.tools.claude.code,
                    snap,
                    &self.tools.claude.audit,
                    self.tools.ks.last_geo.as_ref(),
                );
                chrome::set_clipboard(&report);
                self.feedback = Some((
                    false,
                    "Санитизированная сводка среды скопирована в буфер обмена.".into(),
                ));
            }
            Action::ClaudeApplyPrivacy => {
                let path = claude_env::claude_code_settings_path();
                let added = claude_env::apply_recommended_privacy(&path)?;
                self.tools.claude.code = claude_env::read_claude_code_status(&path);
                self.feedback = Some((
                    false,
                    if added.is_empty() {
                        "Все рекомендуемые переключатели приватности уже включены.".into()
                    } else {
                        format!(
                            "Обновлено параметров приватности в settings.json: {}.",
                            added.len()
                        )
                    },
                ));
                self.refresh_claude_env(false);
            }
            Action::ClaudeBindProxy => {
                let url = self.tools.vpn.store.local_proxy_url();
                let path = claude_env::claude_code_settings_path();
                let reachable =
                    claude_env::is_tcp_port_listening(self.tools.vpn.store.local_proxy_port);
                claude_env::set_claude_code_proxy(&path, Some(&url))?;
                self.tools.claude.code = claude_env::read_claude_code_status(&path);
                self.feedback = Some((
                    !reachable,
                    if reachable {
                        format!("Прокси {url} записан в settings.json и отвечает.")
                    } else {
                        format!(
                            "Прокси {url} записан в settings.json (сейчас порт не слушает — запустите VPN)."
                        )
                    },
                ));
            }
            Action::ClaudeUnbindProxy => {
                let path = claude_env::claude_code_settings_path();
                claude_env::set_claude_code_proxy(&path, None)?;
                self.tools.claude.code = claude_env::read_claude_code_status(&path);
                self.feedback = Some((false, "Прокси удалён из ~/.claude/settings.json.".into()));
            }
            Action::ClaudeOpenConfigDir => {
                let path = claude_env::claude_code_settings_path();
                let dir = path.parent().unwrap_or_else(|| std::path::Path::new("."));
                let _ = std::fs::create_dir_all(dir);
                system::open_settings(self.hwnd, &dir.to_string_lossy())?;
            }
            Action::ClaudeLaunchDesktop => {
                let desktop = self.tools.claude.desktop.clone();
                let proxy = self
                    .vpn_is_connected_any()
                    .then(|| self.tools.vpn.store.local_proxy_url());
                claude_env::launch_claude_desktop(&desktop, proxy.as_deref())?;
                self.feedback = Some((false, "Запущен Claude Desktop.".into()));
            }
            Action::ClaudeRepairShortcuts => {
                if self.tools.claude.action_job.is_some() {
                    return Ok(());
                }
                let desktop = self.tools.claude.desktop.clone();
                self.tools.claude.action_job = Some(spawn(self.hwnd, CLAUDE_ACTION, move || {
                    let msg = claude_env::repair_desktop_shortcuts(&desktop)?;
                    Ok(ClaudeActionWork {
                        message: msg,
                        error: false,
                        refresh: true,
                    })
                })?);
                self.feedback = Some((false, "Проверяем ярлыки Claude Desktop…".into()));
            }
            Action::ClaudeRefreshStatus => {
                let cc_path = claude_env::claude_code_settings_path();
                self.tools.claude.code = claude_env::read_claude_code_status(&cc_path);
                self.tools.ks.last_ip_key.clear();
                self.tools.ks.last_ip_fetch = None;
                self.refresh_killswitch(true);
                self.refresh_claude_env(false);
                let target_proxy = self.tools.vpn.store.local_proxy_url();
                let st_label = match self.tools.claude.code.proxy_bind_state(&target_proxy) {
                    claude_env::ProxyBindState::MatchedCurrent => {
                        format!("Прокси Такта ({target_proxy}) уже привязан в settings.json.")
                    }
                    claude_env::ProxyBindState::MatchedLegacy => format!(
                        "Прокси {target_proxy} найден, но запись устарела (ALL_PROXY или нет no_proxy)."
                    ),
                    claude_env::ProxyBindState::Different => format!(
                        "В settings.json указан другой прокси: {}.",
                        self.tools
                            .claude
                            .code
                            .proxy_url
                            .as_deref()
                            .unwrap_or("неизвестно")
                    ),
                    claude_env::ProxyBindState::Unset => {
                        "Прокси в settings.json сейчас не задан.".into()
                    }
                };
                self.feedback = Some((false, format!("Статус обновлён. {st_label}")));
            }
            Action::AiEnvQuickToggle => {
                let vpn_on = self.vpn_is_connected_any();
                let ks_on = self.tools.ks.state.is_guard_active;
                if vpn_on && ks_on {
                    self.disconnect_vpn_sync()?;
                    self.disable_ks_sync()?;
                    self.feedback = Some((
                        false,
                        "Среда ИИ выключена: VPN отключён, правила Kill Switch сняты.".into(),
                    ));
                } else if !vpn_on {
                    if self.tools.vpn.singbox_exe.is_none() {
                        return Err(io::Error::other(
                            "Сначала скачайте sing-box в разделе «VPN и туннель» или вкладке «Общие настройки».",
                        ));
                    }
                    if self.tools.vpn.store.active_profile().is_none() {
                        return Err(io::Error::other(
                            "Сначала добавьте профиль VPN в разделе «VPN и туннель».",
                        ));
                    }
                    if !self.tools.vpn.store.auto_killswitch {
                        self.tools.vpn.store.auto_killswitch = true;
                        let data_dir = profiles::data_dir()?;
                        self.tools.vpn.store.save_to(&data_dir)?;
                    }
                    self.start_active_vpn_connection()?;
                } else {
                    self.command_killswitch(Action::KsToggleGuard)?;
                }
            }
            Action::AiEnvPickVpnProfile => {
                if self.tools.vpn.store.profiles.is_empty() {
                    return Ok(());
                }
                let labels: Vec<(String, bool)> = self
                    .tools
                    .vpn
                    .store
                    .profiles
                    .iter()
                    .map(|p| {
                        let ping = p
                            .last_ping_ms
                            .map_or_else(|| "—".into(), |ms| format!("{ms} мс"));
                        let selected = self.tools.vpn.store.active_profile_id.as_deref()
                            == Some(p.id.as_str());
                        (
                            format!("{} [{}] · {ping}", p.name, p.protocol.label()),
                            selected,
                        )
                    })
                    .collect();
                if let Some(idx) =
                    self.popup_for(action, labels.iter().map(|(l, b)| (l.as_str(), *b)))
                {
                    let id = self.tools.vpn.store.profiles[idx].id.clone();
                    let name = self.tools.vpn.store.profiles[idx].name.clone();
                    self.tools.vpn.store.active_profile_id = Some(id);
                    let data_dir = profiles::data_dir()?;
                    self.tools.vpn.store.save_to(&data_dir)?;
                    self.feedback = Some((false, format!("Выбран профиль VPN: {name}.")));
                }
            }
            Action::AiEnvPickService => {
                let keys = self.tools.ai_services.all_service_keys();
                let labels: Vec<(String, bool)> = keys
                    .iter()
                    .map(|k| {
                        let on = self.tools.ks.config.services.iter().any(|s| s == k);
                        let mark = if on { "● " } else { "○ " };
                        (
                            format!("{mark}{}", self.tools.ai_services.service_title(k)),
                            *k == self.tools.ai_selected_service,
                        )
                    })
                    .collect();
                if let Some(idx) =
                    self.popup_for(action, labels.iter().map(|(l, b)| (l.as_str(), *b)))
                {
                    self.tools.select_ai_service(keys[idx].clone());
                }
            }
            Action::AiSvcToggleEnabled => {
                let key = self.tools.ai_selected_service.clone();
                let mut active = self.tools.ks.config.services.clone();
                if let Some(pos) = active.iter().position(|k| k == &key) {
                    active.remove(pos);
                } else {
                    active.push(key.clone());
                }
                self.apply_ks_services_list(active)?;
            }
            Action::AiSvcToggleAppLock => {
                let key = self.tools.ai_selected_service.clone();
                let next = !self.tools.ai_services.effective_app_lock(&key);
                if let Some(c) = self.tools.ai_services.find_custom_mut(&key) {
                    c.app_lock = next;
                } else {
                    self.tools.ai_services.override_mut(&key).app_lock = Some(next);
                    self.tools.ai_services.prune_empty_override(&key);
                }
                let data_dir = profiles::data_dir()?;
                self.tools.ai_services.save_to(&data_dir)?;
                self.notify_daemon_ai_services_changed()?;
                self.feedback = Some((
                    false,
                    format!(
                        "WFP App-Lock для «{}» {}.",
                        self.tools.ai_services.service_title(&key),
                        if next {
                            "включён"
                        } else {
                            "выключен"
                        }
                    ),
                ));
            }
            Action::AiSvcToggleAutoFreeze => {
                let key = self.tools.ai_selected_service.clone();
                let next = !self.tools.ai_services.effective_auto_freeze(&key, true);
                if let Some(c) = self.tools.ai_services.find_custom_mut(&key) {
                    c.auto_freeze = next;
                } else {
                    self.tools.ai_services.override_mut(&key).auto_freeze = Some(next);
                    self.tools.ai_services.prune_empty_override(&key);
                }
                let data_dir = profiles::data_dir()?;
                self.tools.ai_services.save_to(&data_dir)?;
                self.feedback = Some((
                    false,
                    format!(
                        "Авто-заморозка для «{}» {}.",
                        self.tools.ai_services.service_title(&key),
                        if next {
                            "включена"
                        } else {
                            "выключена"
                        }
                    ),
                ));
            }
            Action::AiSvcToggleChromiumFlags => {
                self.tools.svc_chromium_flags = !self.tools.svc_chromium_flags;
            }
            Action::AiSvcSaveConfig => {
                let key = self.tools.ai_selected_service.clone();
                let domains_list = killswitch::domains::normalize_custom_domains(&[self
                    .tools
                    .get(Field::AiSvcDomains)]);
                let cidrs_list =
                    crate::ai_services::normalize_cidrs(&self.tools.get(Field::AiSvcCidrs));
                let procs_list = crate::ai_services::normalize_process_names(
                    &self.tools.get(Field::AiSvcProcesses),
                );
                let launch_exe = self
                    .tools
                    .get(Field::AiSvcLaunchExe)
                    .trim()
                    .trim_matches('"')
                    .to_owned();
                let launch_args = self.tools.get(Field::AiSvcLaunchArgs).trim().to_owned();
                let chromium_flags = self.tools.svc_chromium_flags;

                if let Some(c) = self.tools.ai_services.find_custom_mut(&key) {
                    c.domains = domains_list;
                    c.cidrs = cidrs_list;
                    c.processes = procs_list;
                    c.launch_exe = launch_exe;
                    c.launch_args = launch_args;
                    c.chromium_proxy_flags = chromium_flags;
                } else {
                    let ov = self.tools.ai_services.override_mut(&key);
                    ov.extra_domains = domains_list;
                    ov.extra_cidrs = cidrs_list;
                    ov.extra_processes = procs_list;
                    ov.launch_exe = launch_exe;
                    ov.launch_args = launch_args;
                    ov.chromium_proxy_flags = chromium_flags;
                    self.tools.ai_services.prune_empty_override(&key);
                }
                let data_dir = profiles::data_dir()?;
                self.tools.ai_services.save_to(&data_dir)?;
                self.tools.sync_selected_service_fields();
                self.notify_daemon_ai_services_changed()?;
                self.feedback = Some((
                    false,
                    format!(
                        "Конфигурация сервиса «{}» сохранена.",
                        self.tools.ai_services.service_title(&key)
                    ),
                ));
            }
            Action::AiSvcLaunchProxy => {
                let key = self.tools.ai_selected_service.clone();
                let (exe, args, chromium_flags) = self.tools.ai_services.launch_spec(&key);
                let proxy = self.tools.vpn.store.local_proxy_url();
                crate::ai_services::launch_service_via_proxy(exe, args, chromium_flags, &proxy)?;
                self.feedback = Some((
                    false,
                    format!(
                        "Запущен «{}» через прокси {proxy}.",
                        self.tools.ai_services.service_title(&key)
                    ),
                ));
            }
            Action::AiSvcExportJson => {
                let key = self.tools.ai_selected_service.clone();
                let json = self.tools.ai_services.export_service_json(&key)?;
                chrome::set_clipboard(&json);
                self.feedback = Some((
                    false,
                    format!(
                        "JSON-конфиг сервиса «{}» скопирован в буфер обмена.",
                        self.tools.ai_services.service_title(&key)
                    ),
                ));
            }
            Action::AiSvcResetOrDelete => {
                let key = self.tools.ai_selected_service.clone();
                let data_dir = profiles::data_dir()?;
                if self.tools.ai_services.is_custom(&key) {
                    let title = self.tools.ai_services.service_title(&key);
                    self.tools.ai_services.custom.retain(|c| c.key != key);
                    self.tools.ai_services.save_to(&data_dir)?;
                    let mut active = self.tools.ks.config.services.clone();
                    active.retain(|k| k != &key);
                    self.apply_ks_services_list(active)?;
                    self.tools.select_ai_service("Claude".into());
                    self.feedback = Some((false, format!("Сервис «{title}» удалён.")));
                } else {
                    self.tools.ai_services.overrides.remove(&key);
                    self.tools.ai_services.save_to(&data_dir)?;
                    self.tools.sync_selected_service_fields();
                    self.notify_daemon_ai_services_changed()?;
                    self.feedback = Some((
                        false,
                        format!(
                            "Дополнительные настройки «{}» сброшены.",
                            self.tools.ai_services.service_title(&key)
                        ),
                    ));
                }
            }
            Action::AiNewToggleForm => {
                self.tools.ai_adding_custom = !self.tools.ai_adding_custom;
            }
            Action::AiNewToggleEnable => {
                self.tools.new_svc_enable = !self.tools.new_svc_enable;
            }
            Action::AiNewToggleAppLock => {
                self.tools.new_svc_app_lock = !self.tools.new_svc_app_lock;
            }
            Action::AiNewToggleChromiumFlags => {
                self.tools.new_svc_chromium_flags = !self.tools.new_svc_chromium_flags;
            }
            Action::AiNewCreate => {
                let title = self.tools.get(Field::AiNewName).trim().to_owned();
                if title.is_empty() {
                    return Err(io::Error::other("Укажите название нового сервиса ИИ."));
                }
                let key =
                    crate::ai_services::make_custom_key(&title, &self.tools.ai_services.custom);
                let svc = crate::ai_services::CustomAiService {
                    key: key.clone(),
                    badge: crate::ai_services::make_badge(&title),
                    title: title.clone(),
                    domains: killswitch::domains::normalize_custom_domains(&[self
                        .tools
                        .get(Field::AiNewDomains)]),
                    cidrs: crate::ai_services::normalize_cidrs(&self.tools.get(Field::AiNewCidrs)),
                    processes: crate::ai_services::normalize_process_names(
                        &self.tools.get(Field::AiNewProcesses),
                    ),
                    app_lock: self.tools.new_svc_app_lock,
                    auto_freeze: true,
                    launch_exe: self
                        .tools
                        .get(Field::AiNewLaunchExe)
                        .trim()
                        .trim_matches('"')
                        .to_owned(),
                    launch_args: self.tools.get(Field::AiNewLaunchArgs).trim().to_owned(),
                    chromium_proxy_flags: self.tools.new_svc_chromium_flags,
                };
                self.tools.ai_services.custom.push(svc);
                let data_dir = profiles::data_dir()?;
                self.tools.ai_services.save_to(&data_dir)?;
                if self.tools.new_svc_enable {
                    let mut active = self.tools.ks.config.services.clone();
                    active.push(key.clone());
                    self.apply_ks_services_list(active)?;
                } else {
                    self.notify_daemon_ai_services_changed()?;
                }
                for f in [
                    Field::AiNewName,
                    Field::AiNewDomains,
                    Field::AiNewCidrs,
                    Field::AiNewProcesses,
                    Field::AiNewLaunchExe,
                    Field::AiNewLaunchArgs,
                ] {
                    self.tools.set(f, "");
                }
                self.tools.new_svc_app_lock = false;
                self.tools.new_svc_chromium_flags = false;
                self.tools.select_ai_service(key);
                self.feedback = Some((false, format!("Добавлен сервис ИИ: «{title}».")));
            }
            Action::AiNewImportJson => {
                let raw = chrome::clipboard().ok_or_else(|| {
                    io::Error::other("Буфер обмена пуст. Скопируйте JSON конфига сервиса.")
                })?;
                let svc = self.tools.ai_services.import_custom_service_json(&raw)?;
                let data_dir = profiles::data_dir()?;
                self.tools.ai_services.save_to(&data_dir)?;
                let mut active = self.tools.ks.config.services.clone();
                active.push(svc.key.clone());
                self.apply_ks_services_list(active)?;
                self.tools.select_ai_service(svc.key);
                self.feedback = Some((false, format!("Импортирован сервис ИИ: «{}».", svc.title)));
            }
            Action::ClaudeToggleMode => {
                let running = !self.tools.claude.desktop.running_pids.is_empty();
                let next = match self.tools.claude.desktop.deployment.mode {
                    Some(claude_env::DeploymentMode::ThirdParty) => {
                        claude_env::DeploymentMode::Subscription
                    }
                    _ => claude_env::DeploymentMode::ThirdParty,
                };
                let dir = claude_env::claude_3p_dir()
                    .ok_or_else(|| io::Error::other("Не найден каталог APPDATA."))?;
                claude_env::set_deployment_mode_in(&dir, next, running)?;
                self.feedback = Some((
                    false,
                    format!("Режим Claude Desktop переключён на {}.", next.label()),
                ));
                self.refresh_claude_env(false);
            }
            _ => {}
        }
        Ok(())
    }
}
