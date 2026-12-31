//! Чистая среда для Claude на Windows (без модификации бинарников и `app.asar`):
//! - Приватность и привязка прокси в Claude Code (`~/.claude/settings.json`)
//! - Обнаружение Claude Desktop (MSIX/Squirrel), режим `1p`/`3p`, починка битых ярлыков и безопасный запуск
//! - Аудит готовности среды (порт 7890, туннель/Kill Switch, UDP/WebRTC STUN, регион/часовой пояс, телеметрия)

use crate::killswitch::{self, KillSwitchState, net::GeoIpInfo};
use crate::system::wide;
use crate::{port_diag, profiles};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::{self, Read};
use std::mem::{size_of, zeroed};
use std::net::{SocketAddr, TcpStream};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr::null_mut;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HWND, LPARAM};
use windows_sys::Win32::System::Registry::{
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_ENUMERATE_SUB_KEYS, KEY_QUERY_VALUE, REG_DWORD,
    REG_EXPAND_SZ, REG_MULTI_SZ, REG_SZ, RegCloseKey, RegEnumKeyExW, RegOpenKeyExW,
    RegQueryValueExW,
};
use windows_sys::Win32::System::SystemInformation::{
    GetSystemInfo, GlobalMemoryStatusEx, MEMORYSTATUSEX, SYSTEM_INFO,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, OpenProcess, PROCESS_TERMINATE, TerminateProcess, WaitForSingleObject,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetSystemMetrics, GetWindowThreadProcessId, PostMessageW, SM_CMONITORS,
    SM_REMOTESESSION, WM_CLOSE,
};

const NO_PROXY_VALUE: &str = "localhost,127.0.0.1,::1,.local";
const CLASH_PORT: u16 = 7890;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum ClaudeCodeSwitch {
    NonessentialTraffic,
    Telemetry,
    ErrorReporting,
    FeedbackSurvey,
    FeedbackCommand,
    GrowthBook,
    GitInstructions,
}

impl ClaudeCodeSwitch {
    pub const ALL: [Self; 7] = [
        Self::NonessentialTraffic,
        Self::Telemetry,
        Self::ErrorReporting,
        Self::FeedbackSurvey,
        Self::FeedbackCommand,
        Self::GrowthBook,
        Self::GitInstructions,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::NonessentialTraffic => "Отключить необязательный трафик",
            Self::Telemetry => "Отключить телеметрию и статистику",
            Self::ErrorReporting => "Отключить отчёты об ошибках",
            Self::FeedbackSurvey => "Отключить опросы качества",
            Self::FeedbackCommand => "Отключить команду /feedback",
            Self::GrowthBook => "Отключить запросы GrowthBook",
            Self::GitInstructions => "Не отправлять git-статус в контекст модели",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::NonessentialTraffic => {
                "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC — отключает фоновую телеметрию, автообновления и Remote Control."
            }
            Self::Telemetry => {
                "DISABLE_TELEMETRY и DO_NOT_TRACK — блокирует отправку событий использования и метрик."
            }
            Self::ErrorReporting => {
                "DISABLE_ERROR_REPORTING — запрещает отправку отчётов об ошибках и сбоях."
            }
            Self::FeedbackSurvey => {
                "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY — скрывает всплывающие опросы о сессии."
            }
            Self::FeedbackCommand => {
                "DISABLE_FEEDBACK_COMMAND — отключает команды /feedback, /bug и /share."
            }
            Self::GrowthBook => {
                "DISABLE_GROWTHBOOK — отключает загрузку удалённых флагов и экспериментов."
            }
            Self::GitInstructions => {
                "CLAUDE_CODE_DISABLE_GIT_INSTRUCTIONS — убирает ветку, имя автора и статус git из запроса к модели."
            }
        }
    }

    pub fn vars(self) -> &'static [&'static str] {
        match self {
            Self::NonessentialTraffic => &["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"],
            Self::Telemetry => &["DISABLE_TELEMETRY", "DO_NOT_TRACK"],
            Self::ErrorReporting => &["DISABLE_ERROR_REPORTING"],
            Self::FeedbackSurvey => &["CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY"],
            Self::FeedbackCommand => &["DISABLE_FEEDBACK_COMMAND"],
            Self::GrowthBook => &["DISABLE_GROWTHBOOK"],
            Self::GitInstructions => &["CLAUDE_CODE_DISABLE_GIT_INSTRUCTIONS"],
        }
    }

    pub fn recommended(self) -> bool {
        !matches!(self, Self::GitInstructions)
    }

    fn is_any_nonempty(var: &str) -> bool {
        matches!(
            var,
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"
                | "DISABLE_TELEMETRY"
                | "DISABLE_ERROR_REPORTING"
        )
    }
}

fn env_var_is_on(env_map: &Map<String, Value>, var: &str) -> bool {
    let val = match env_map.get(var) {
        Some(Value::String(s)) => s.trim(),
        Some(Value::Bool(true)) => "1",
        Some(Value::Number(n)) if n.as_u64() == Some(1) => "1",
        _ => "",
    };
    if ClaudeCodeSwitch::is_any_nonempty(var) {
        !val.is_empty()
    } else {
        matches!(
            val.to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    }
}

pub(crate) fn claude_code_settings_path() -> PathBuf {
    if let Some(dir) = env::var_os("CLAUDE_CONFIG_DIR").filter(|s| !s.is_empty()) {
        return PathBuf::from(dir).join("settings.json");
    }
    let home = env::var_os("USERPROFILE")
        .or_else(|| env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".claude").join("settings.json")
}

struct JsonFileDoc {
    has_bom: bool,
    crlf: bool,
    trailing_newline: bool,
    indent: String,
    root: Map<String, Value>,
}

fn detect_indent(text: &str) -> String {
    for line in text.lines() {
        let trimmed = line.trim_start_matches([' ', '\t']);
        if trimmed.starts_with('"') && trimmed.len() < line.len() {
            return line[..line.len() - trimmed.len()].to_owned();
        }
    }
    "  ".into()
}

fn format_json_with_indent(val: &Value, indent: &str) -> io::Result<String> {
    if indent == "  " {
        return serde_json::to_string_pretty(val).map_err(io::Error::other);
    }
    let mut buf = Vec::new();
    let formatter = serde_json::ser::PrettyFormatter::with_indent(indent.as_bytes());
    let mut ser = serde_json::Serializer::with_formatter(&mut buf, formatter);
    val.serialize(&mut ser).map_err(io::Error::other)?;
    String::from_utf8(buf).map_err(io::Error::other)
}

fn read_json_doc(path: &Path) -> io::Result<JsonFileDoc> {
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(JsonFileDoc {
                has_bom: false,
                crlf: false,
                trailing_newline: true,
                indent: "  ".into(),
                root: Map::new(),
            });
        }
        Err(e) => return Err(e),
    };
    let has_bom = raw.starts_with('\u{feff}');
    let text = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let crlf = text.contains("\r\n");
    let trailing_newline = text.is_empty() || text.ends_with('\n');
    let indent = detect_indent(text);
    let root = if text.trim().is_empty() {
        Map::new()
    } else {
        let parsed: Value = serde_json::from_str(text).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Файл настроек содержит некорректный JSON и оставлен без изменений.",
            )
        })?;
        parsed.as_object().cloned().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Корневой элемент JSON должен быть объектом.",
            )
        })?
    };
    Ok(JsonFileDoc {
        has_bom,
        crlf,
        trailing_newline,
        indent,
        root,
    })
}

fn write_json_doc(path: &Path, doc: &JsonFileDoc) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut rendered = format_json_with_indent(&Value::Object(doc.root.clone()), &doc.indent)?;
    if doc.trailing_newline {
        rendered.push('\n');
    }
    if doc.crlf {
        rendered = rendered.replace('\n', "\r\n");
    }
    let mut bytes = Vec::with_capacity(rendered.len() + 3);
    if doc.has_bom {
        bytes.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
    }
    bytes.extend_from_slice(rendered.as_bytes());
    profiles::write_atomic(path, &bytes)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProxyBindState {
    Unset,
    MatchedCurrent,
    MatchedLegacy,
    Different,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct ClaudeCodeStatus {
    pub switches: [bool; 7],
    pub proxy_url: Option<String>,
    pub has_all_proxy: bool,
    pub has_no_proxy_upper: bool,
    pub has_no_proxy_lower: bool,
    pub has_custom_base_url: bool,
    pub error: Option<String>,
}

impl ClaudeCodeStatus {
    pub fn switch_on(&self, sw: ClaudeCodeSwitch) -> bool {
        let idx = ClaudeCodeSwitch::ALL
            .iter()
            .position(|&s| s == sw)
            .unwrap_or(0);
        self.switches[idx]
    }

    pub fn proxy_bind_state(&self, target_proxy: &str) -> ProxyBindState {
        let Some(current) = self
            .proxy_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return ProxyBindState::Unset;
        };
        let norm = |s: &str| {
            let trimmed = s.trim().trim_end_matches('/');
            url::Url::parse(trimmed)
                .map(|u| u.as_str().trim_end_matches('/').to_ascii_lowercase())
                .unwrap_or_else(|_| trimmed.to_ascii_lowercase())
        };
        if norm(current) != norm(target_proxy) {
            return ProxyBindState::Different;
        }
        if self.has_all_proxy || !self.has_no_proxy_upper || !self.has_no_proxy_lower {
            ProxyBindState::MatchedLegacy
        } else {
            ProxyBindState::MatchedCurrent
        }
    }
}

pub(crate) fn read_claude_code_status(path: &Path) -> ClaudeCodeStatus {
    let mut st = ClaudeCodeStatus::default();
    let doc = match read_json_doc(path) {
        Ok(d) => d,
        Err(e) => {
            st.error = Some(e.to_string());
            return st;
        }
    };
    let empty = Map::new();
    let env_map = match doc.root.get("env") {
        None => &empty,
        Some(Value::Object(m)) => m,
        Some(_) => {
            st.error = Some("Поле env в settings.json имеет неверный формат.".into());
            return st;
        }
    };
    for (i, sw) in ClaudeCodeSwitch::ALL.iter().enumerate() {
        st.switches[i] = sw.vars().iter().any(|v| env_var_is_on(env_map, v));
    }
    st.proxy_url = env_map
        .get("HTTPS_PROXY")
        .or_else(|| env_map.get("HTTP_PROXY"))
        .or_else(|| env_map.get("ALL_PROXY"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    st.has_all_proxy = env_map.contains_key("ALL_PROXY") || env_map.contains_key("all_proxy");
    st.has_no_proxy_upper = env_map
        .get("NO_PROXY")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    st.has_no_proxy_lower = env_map
        .get("no_proxy")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    st.has_custom_base_url = env_map
        .get("ANTHROPIC_BASE_URL")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    st
}

pub(crate) fn set_claude_code_switch(
    path: &Path,
    sw: ClaudeCodeSwitch,
    on: bool,
) -> io::Result<()> {
    let mut doc = read_json_doc(path)?;
    let mut env_map = match doc.root.get("env") {
        None => Map::new(),
        Some(Value::Object(m)) => m.clone(),
        Some(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Поле env в settings.json должно быть объектом.",
            ));
        }
    };
    for var in sw.vars() {
        if on {
            env_map.insert((*var).to_owned(), Value::String("1".into()));
        } else {
            env_map.remove(*var);
        }
    }
    if env_map.is_empty() {
        doc.root.remove("env");
    } else {
        doc.root.insert("env".into(), Value::Object(env_map));
    }
    write_json_doc(path, &doc)
}

pub(crate) fn apply_recommended_privacy(path: &Path) -> io::Result<Vec<&'static str>> {
    let mut doc = read_json_doc(path)?;
    let mut env_map = match doc.root.get("env") {
        None => Map::new(),
        Some(Value::Object(m)) => m.clone(),
        Some(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Поле env в settings.json должно быть объектом.",
            ));
        }
    };
    let mut changed = Vec::new();
    for sw in ClaudeCodeSwitch::ALL {
        if !sw.recommended() {
            continue;
        }
        for &var in sw.vars() {
            if !env_var_is_on(&env_map, var) {
                env_map.insert(var.to_owned(), Value::String("1".into()));
                changed.push(var);
            }
        }
    }
    if !changed.is_empty() {
        doc.root.insert("env".into(), Value::Object(env_map));
        write_json_doc(path, &doc)?;
    }
    Ok(changed)
}

pub(crate) fn set_claude_code_proxy(path: &Path, proxy_url: Option<&str>) -> io::Result<()> {
    let mut doc = read_json_doc(path)?;
    let mut env_map = match doc.root.get("env") {
        None => Map::new(),
        Some(Value::Object(m)) => m.clone(),
        Some(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Поле env в settings.json должно быть объектом.",
            ));
        }
    };

    const PROXY_KEYS: &[&str] = &[
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
    ];

    match proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let parsed = url::Url::parse(raw).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "Некорректный URL прокси.")
            })?;
            if !matches!(parsed.scheme(), "http" | "socks5") {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Поддерживаются только прокси http:// или socks5://.",
                ));
            }
            if parsed.port() == Some(CLASH_PORT) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Порт 7890 помечается Claude Desktop как признак Clash. Выберите другой порт (например, 10809).",
                ));
            }
            let normalized = parsed.as_str().trim_end_matches('/').to_owned();
            env_map.insert("HTTP_PROXY".into(), Value::String(normalized.clone()));
            env_map.insert("HTTPS_PROXY".into(), Value::String(normalized));
            env_map.insert("NO_PROXY".into(), Value::String(NO_PROXY_VALUE.into()));
            env_map.insert("no_proxy".into(), Value::String(NO_PROXY_VALUE.into()));
            for obsolete in ["ALL_PROXY", "all_proxy", "http_proxy", "https_proxy"] {
                env_map.remove(obsolete);
            }
        }
        None => {
            for k in PROXY_KEYS {
                env_map.remove(*k);
            }
        }
    }

    if env_map.is_empty() {
        doc.root.remove("env");
    } else {
        doc.root.insert("env".into(), Value::Object(env_map));
    }
    write_json_doc(path, &doc)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum DesktopInstallKind {
    #[default]
    None,
    Msix,
    Squirrel,
}

impl DesktopInstallKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::None => "Не установлен",
            Self::Msix => "MSIX (Windows Store / Appx)",
            Self::Squirrel => "Squirrel (классический)",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum DeploymentMode {
    #[serde(rename = "1p")]
    Subscription,
    #[serde(rename = "3p")]
    ThirdParty,
}

impl DeploymentMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Subscription => "1p (подписка claude.ai)",
            Self::ThirdParty => "3p (сторонний API)",
        }
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct DeploymentModeInfo {
    pub mode: Option<DeploymentMode>,
    pub configured_3p: bool,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct ClaudeDesktopInfo {
    pub installed: bool,
    pub install_kind: DesktopInstallKind,
    pub version: Option<String>,
    pub install_dir: Option<PathBuf>,
    pub package_family: Option<String>,
    pub running_pids: Vec<u32>,
    pub running_with_proxy_flag: Option<bool>,
    pub cli_path: Option<PathBuf>,
    pub deployment: DeploymentModeInfo,
}

fn find_claude_cli() -> Option<PathBuf> {
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            for name in ["claude.exe", "claude.cmd"] {
                let c = dir.join(name);
                if c.is_file() {
                    return Some(c);
                }
            }
        }
    }
    if let Some(home) = env::var_os("USERPROFILE").map(PathBuf::from) {
        let local_bin = home.join(".local").join("bin").join("claude.exe");
        if local_bin.is_file() {
            return Some(local_bin);
        }
    }
    None
}

pub(crate) fn read_deployment_mode_in(claude_3p_dir: &Path) -> DeploymentModeInfo {
    let config_path = claude_3p_dir.join("claude_desktop_config.json");
    let meta_path = claude_3p_dir.join("configLibrary").join("_meta.json");
    let configured_3p = read_json_doc(&meta_path)
        .ok()
        .and_then(|d| {
            d.root
                .get("appliedId")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .is_some_and(|id| {
            !id.is_empty()
                && claude_3p_dir
                    .join("configLibrary")
                    .join(format!("{id}.json"))
                    .is_file()
        });
    let mode = read_json_doc(&config_path).ok().map(|d| {
        if !configured_3p || d.root.get("deploymentMode").and_then(Value::as_str) == Some("1p") {
            DeploymentMode::Subscription
        } else {
            DeploymentMode::ThirdParty
        }
    });
    DeploymentModeInfo {
        mode,
        configured_3p,
    }
}

pub(crate) fn set_deployment_mode_in(
    claude_3p_dir: &Path,
    mode: DeploymentMode,
    claude_running: bool,
) -> io::Result<()> {
    if claude_running {
        return Err(io::Error::other(
            "Закройте Claude Desktop перед переключением режима 1p/3p (иначе он перезапишет файл).",
        ));
    }
    let info = read_deployment_mode_in(claude_3p_dir);
    if !info.configured_3p {
        return Err(io::Error::other(
            "В Claude Desktop не настроен профиль стороннего API (configLibrary/_meta.json).",
        ));
    }
    let path = claude_3p_dir.join("claude_desktop_config.json");
    let mut doc = read_json_doc(&path)?;
    let val = match mode {
        DeploymentMode::Subscription => "1p",
        DeploymentMode::ThirdParty => "3p",
    };
    doc.root
        .insert("deploymentMode".into(), Value::String(val.into()));
    write_json_doc(&path, &doc)
}

pub(crate) fn claude_3p_dir() -> Option<PathBuf> {
    env::var_os("APPDATA").map(|r| PathBuf::from(r).join("Claude-3p"))
}

fn is_claude_desktop_exe(path: &str) -> bool {
    if !killswitch::procs::exe_basename(path).eq_ignore_ascii_case("claude.exe") {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    !lower.contains(".vscode")
        && !lower.contains("\\claude-code\\")
        && !lower.contains("\\.local\\bin\\")
}

pub(crate) fn detect_claude_desktop() -> ClaudeDesktopInfo {
    let mut info = ClaudeDesktopInfo {
        cli_path: find_claude_cli(),
        deployment: claude_3p_dir()
            .map(|d| read_deployment_mode_in(&d))
            .unwrap_or_default(),
        ..Default::default()
    };

    // Проверяем запущенные процессы claude.exe (исключая расширения VS Code и CLI).
    let all = killswitch::procs::snapshot_processes();
    info.running_pids = all
        .iter()
        .filter(|(_, p)| is_claude_desktop_exe(&p.path))
        .map(|(&pid, _)| pid)
        .collect();
    info.running_pids.sort_unstable();
    let mut proxy_flag: Option<bool> = None;
    for &pid in &info.running_pids {
        let Some(cmd) = port_diag::read_process_command_line(pid) else {
            continue;
        };
        let lower = cmd.to_ascii_lowercase();
        if lower.contains("--type=") {
            continue;
        }
        let has_flag = lower.contains("--proxy-server=");
        proxy_flag = Some(proxy_flag.unwrap_or(false) || has_flag);
        if has_flag {
            break;
        }
    }
    info.running_with_proxy_flag = proxy_flag;

    // MSIX (Get-AppxPackage -Name Claude).
    if let Ok(out) = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$p = Get-AppxPackage -Name Claude -ErrorAction SilentlyContinue | Sort-Object { try { [version]$_.Version } catch { [version]'0.0' } } -Descending | Select-Object -First 1; if ($p) { [pscustomobject]@{ Version=[string]$p.Version; Family=[string]$p.PackageFamilyName; Location=[string]$p.InstallLocation } | ConvertTo-Json -Compress }",
        ])
        .stdin(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        && out.status.success()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        let trimmed = text.trim().trim_start_matches('\u{feff}');
        if !trimmed.is_empty()
            && let Ok(val) = serde_json::from_str::<Value>(trimmed)
            && let Some(loc) = val.get("Location").and_then(Value::as_str)
            && !loc.is_empty()
        {
            let app_dir = PathBuf::from(loc).join("app");
            if app_dir.join("claude.exe").is_file() {
                info.installed = true;
                info.install_kind = DesktopInstallKind::Msix;
                info.install_dir = Some(app_dir);
                info.version = val
                    .get("Version")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                info.package_family = val
                    .get("Family")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                return info;
            }
        }
    }

    // Squirrel (%LOCALAPPDATA%\AnthropicClaude\claude.exe).
    if let Some(local) = env::var_os("LOCALAPPDATA").map(PathBuf::from) {
        let sq = local.join("AnthropicClaude");
        if sq.join("claude.exe").is_file() {
            info.installed = true;
            info.install_kind = DesktopInstallKind::Squirrel;
            info.install_dir = Some(sq.clone());
            if let Ok(entries) = fs::read_dir(&sq) {
                let mut versions: Vec<String> = entries
                    .flatten()
                    .filter_map(|e| {
                        let name = e.file_name().to_string_lossy().into_owned();
                        name.strip_prefix("app-").map(str::to_owned)
                    })
                    .collect();
                versions.sort();
                info.version = versions.pop();
            }
        }
    }

    info
}

pub(crate) fn repair_desktop_shortcuts(info: &ClaudeDesktopInfo) -> io::Result<String> {
    let Some(family) = info.package_family.as_deref().filter(|s| !s.is_empty()) else {
        return Err(io::Error::other(
            "Починка ярлыков нужна только для MSIX-установки Claude Desktop.",
        ));
    };
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let backup_dir = profiles::data_dir()?
        .join("backups")
        .join("claude-shortcuts")
        .join(ts.to_string());
    let script = r#"
$ErrorActionPreference = 'Stop'
$expected = "$env:TAKT_CLAUDE_FAMILY!Claude"
$backup = $env:TAKT_BACKUP_DIR
$shell = New-Object -ComObject Shell.Application
$ws = New-Object -ComObject WScript.Shell
function Get-Aumid($p) {
  try {
    $f = $shell.Namespace((Split-Path -Parent $p))
    $it = $f.ParseName((Split-Path -Leaf $p))
    if ($it) { return [string]$it.ExtendedProperty('System.AppUserModel.ID') }
  } catch {}
  return ''
}
$validStart = $null
foreach ($d in @((Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs'), (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs'))) {
  if (-not (Test-Path -LiteralPath $d)) { continue }
  foreach ($f in (Get-ChildItem -LiteralPath $d -Recurse -Force -Filter '*.lnk' -ErrorAction SilentlyContinue)) {
    if ((Get-Aumid $f.FullName) -eq $expected) { $validStart = $f.FullName; break }
  }
  if ($validStart) { break }
}
$fixed = 0
foreach ($d in @([Environment]::GetFolderPath('DesktopDirectory'), [Environment]::GetFolderPath('CommonDesktopDirectory')) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique) {
  foreach ($f in (Get-ChildItem -LiteralPath $d -Force -Filter '*.lnk' -ErrorAction SilentlyContinue)) {
    $target = try { [string]$ws.CreateShortcut($f.FullName).TargetPath } catch { '' }
    $aumid = Get-Aumid $f.FullName
    if ($target -match '(?i)\\WindowsApps\\Claude_[^\\]+\\app\\claude\.exe$' -and $aumid -ne $expected) {
      if (-not $validStart) { throw 'Не найден эталонный ярлык Claude в меню Пуск.' }
      New-Item -ItemType Directory -Force -Path $backup | Out-Null
      Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $backup $f.Name) -Force
      Copy-Item -LiteralPath $validStart -Destination $f.FullName -Force
      $fixed++
    }
  }
}
Write-Output $fixed
"#;
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .env("TAKT_CLAUDE_FAMILY", family)
        .env("TAKT_BACKUP_DIR", &backup_dir)
        .stdin(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(io::Error::other(format!(
            "Не удалось проверить ярлыки: {}",
            err.trim().chars().take(240).collect::<String>()
        )));
    }
    let count: usize = String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .unwrap_or(0);
    if count == 0 {
        Ok("Битых ярлыков Claude Desktop на рабочем столе не найдено.".into())
    } else {
        Ok(format!(
            "Исправлено ярлыков Claude Desktop: {count}. Резервная копия сохранена в данных Такта."
        ))
    }
}

pub(crate) fn find_claude_msix_alias_for(package_family: Option<&str>) -> Option<PathBuf> {
    let local = env::var_os("LOCALAPPDATA")?;
    let wa = PathBuf::from(local).join("Microsoft").join("WindowsApps");
    let prefers_msstore =
        package_family.is_some_and(|f| f.to_ascii_lowercase().starts_with("anthropicpbc.claude"));
    let names = if prefers_msstore {
        ["claude-desktop-msstore.exe", "claude-desktop.exe"]
    } else {
        ["claude-desktop.exe", "claude-desktop-msstore.exe"]
    };
    for name in names {
        let p = wa.join(name);
        if fs::symlink_metadata(&p).is_ok() {
            return Some(p);
        }
    }
    None
}

pub(crate) fn find_claude_msix_alias() -> Option<PathBuf> {
    find_claude_msix_alias_for(None)
}

fn spawn_claude_with_proxy(exe: &Path, local_proxy: Option<&str>) -> io::Result<()> {
    let mut cmd = Command::new(exe);
    if let Some(proxy) = local_proxy.map(str::trim).filter(|s| !s.is_empty()) {
        cmd.arg(format!("--proxy-server={proxy}"))
            .arg("--proxy-bypass-list=localhost;127.0.0.1;[::1];*.local")
            .arg("--force-webrtc-ip-handling-policy=disable_non_proxied_udp")
            .arg("--enforce-webrtc-ip-permission-check")
            .env("HTTP_PROXY", proxy)
            .env("HTTPS_PROXY", proxy)
            .env("NO_PROXY", NO_PROXY_VALUE)
            .env("no_proxy", NO_PROXY_VALUE)
            .env_remove("ALL_PROXY")
            .env_remove("all_proxy");
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok(())
}

pub(crate) fn launch_claude_desktop(
    info: &ClaudeDesktopInfo,
    local_proxy: Option<&str>,
) -> io::Result<()> {
    match info.install_kind {
        DesktopInstallKind::Msix => {
            if local_proxy.is_some_and(|s| !s.trim().is_empty())
                && let Some(alias) = find_claude_msix_alias_for(info.package_family.as_deref())
            {
                return spawn_claude_with_proxy(&alias, local_proxy);
            }
            let family = info
                .package_family
                .as_deref()
                .ok_or_else(|| io::Error::other("Не определён PackageFamilyName Claude MSIX."))?;
            Command::new("explorer.exe")
                .arg(format!("shell:AppsFolder\\{family}!Claude"))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?;
            Ok(())
        }
        DesktopInstallKind::Squirrel => {
            let dir = info
                .install_dir
                .as_deref()
                .ok_or_else(|| io::Error::other("Не найдена папка Claude Desktop."))?;
            spawn_claude_with_proxy(&dir.join("claude.exe"), local_proxy)
        }
        DesktopInstallKind::None => Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Claude Desktop не обнаружен на этом ПК.",
        )),
    }
}

pub(crate) fn is_tcp_port_listening(port: u16) -> bool {
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok()
}

fn read_reg_string(
    hive: windows_sys::Win32::System::Registry::HKEY,
    subkey: &str,
    name: &str,
) -> Option<String> {
    let mut handle = null_mut();
    if unsafe { RegOpenKeyExW(hive, wide(subkey).as_ptr(), 0, KEY_QUERY_VALUE, &mut handle) }
        != ERROR_SUCCESS
    {
        return None;
    }
    let mut kind = 0u32;
    let mut bytes = 0u32;
    let rc = unsafe {
        RegQueryValueExW(
            handle,
            wide(name).as_ptr(),
            null_mut(),
            &mut kind,
            null_mut(),
            &mut bytes,
        )
    };
    if rc != ERROR_SUCCESS
        || !matches!(kind, REG_SZ | REG_EXPAND_SZ)
        || !(2..=2048).contains(&bytes)
    {
        unsafe { RegCloseKey(handle) };
        return None;
    }
    let mut buf = vec![0u16; (bytes as usize).div_ceil(2)];
    let rc = unsafe {
        let r = RegQueryValueExW(
            handle,
            wide(name).as_ptr(),
            null_mut(),
            &mut kind,
            buf.as_mut_ptr().cast(),
            &mut bytes,
        );
        RegCloseKey(handle);
        r
    };
    if rc != ERROR_SUCCESS {
        return None;
    }
    let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..end]))
}

pub(crate) fn windows_timezone_key() -> Option<String> {
    read_reg_string(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\TimeZoneInformation",
        "TimeZoneKeyName",
    )
}

pub(crate) fn windows_locale_name() -> Option<String> {
    read_reg_string(
        HKEY_CURRENT_USER,
        r"Control Panel\International",
        "LocaleName",
    )
}

fn read_reg_dword(
    hive: windows_sys::Win32::System::Registry::HKEY,
    subkey: &str,
    name: &str,
) -> Option<u32> {
    let mut handle = null_mut();
    if unsafe { RegOpenKeyExW(hive, wide(subkey).as_ptr(), 0, KEY_QUERY_VALUE, &mut handle) }
        != ERROR_SUCCESS
    {
        return None;
    }
    let mut kind = 0u32;
    let mut val = 0u32;
    let mut bytes = size_of::<u32>() as u32;
    let rc = unsafe {
        let r = RegQueryValueExW(
            handle,
            wide(name).as_ptr(),
            null_mut(),
            &mut kind,
            (&mut val as *mut u32).cast(),
            &mut bytes,
        );
        RegCloseKey(handle);
        r
    };
    (rc == ERROR_SUCCESS && kind == REG_DWORD && bytes == size_of::<u32>() as u32).then_some(val)
}

fn read_reg_multi_sz(
    hive: windows_sys::Win32::System::Registry::HKEY,
    subkey: &str,
    name: &str,
) -> Vec<String> {
    let mut handle = null_mut();
    if unsafe { RegOpenKeyExW(hive, wide(subkey).as_ptr(), 0, KEY_QUERY_VALUE, &mut handle) }
        != ERROR_SUCCESS
    {
        return Vec::new();
    }
    let mut kind = 0u32;
    let mut bytes = 0u32;
    let wname = wide(name);
    let rc = unsafe {
        RegQueryValueExW(
            handle,
            wname.as_ptr(),
            null_mut(),
            &mut kind,
            null_mut(),
            &mut bytes,
        )
    };
    if rc != ERROR_SUCCESS || kind != REG_MULTI_SZ || !(2..=4096).contains(&bytes) {
        unsafe { RegCloseKey(handle) };
        return Vec::new();
    }
    let mut buf = vec![0u16; (bytes as usize).div_ceil(2)];
    let rc = unsafe {
        let r = RegQueryValueExW(
            handle,
            wname.as_ptr(),
            null_mut(),
            &mut kind,
            buf.as_mut_ptr().cast(),
            &mut bytes,
        );
        RegCloseKey(handle);
        r
    };
    if rc != ERROR_SUCCESS {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut start = 0usize;
    while start < buf.len() {
        let Some(rel_end) = buf[start..].iter().position(|&c| c == 0) else {
            break;
        };
        if rel_end == 0 {
            break;
        }
        let s = String::from_utf16_lossy(&buf[start..start + rel_end]);
        if !s.is_empty() {
            out.push(s);
        }
        start += rel_end + 1;
    }
    out
}

fn count_reg_subkeys(hive: windows_sys::Win32::System::Registry::HKEY, subkey: &str) -> usize {
    let mut handle = null_mut();
    if unsafe {
        RegOpenKeyExW(
            hive,
            wide(subkey).as_ptr(),
            0,
            KEY_ENUMERATE_SUB_KEYS,
            &mut handle,
        )
    } != ERROR_SUCCESS
    {
        return 0;
    }
    let mut count = 0usize;
    let mut name_buf = [0u16; 256];
    loop {
        let mut name_len = name_buf.len() as u32;
        let rc = unsafe {
            RegEnumKeyExW(
                handle,
                count as u32,
                name_buf.as_mut_ptr(),
                &mut name_len,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        if rc != ERROR_SUCCESS {
            break;
        }
        count += 1;
        if count >= 2000 {
            break;
        }
    }
    unsafe { RegCloseKey(handle) };
    count
}

fn os_version_summary() -> String {
    const CV_KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let display = read_reg_string(HKEY_LOCAL_MACHINE, CV_KEY, "DisplayVersion");
    let build = read_reg_string(HKEY_LOCAL_MACHINE, CV_KEY, "CurrentBuildNumber")
        .or_else(|| read_reg_string(HKEY_LOCAL_MACHINE, CV_KEY, "CurrentBuild"));
    let ubr = read_reg_dword(HKEY_LOCAL_MACHINE, CV_KEY, "UBR");
    let build_num: u32 = build.as_deref().and_then(|s| s.parse().ok()).unwrap_or(0);
    let product = if build_num >= 22000 {
        "Windows 11"
    } else if build_num > 0 {
        "Windows 10"
    } else {
        "Windows"
    };
    let ver = display.unwrap_or_default();
    match (ver.is_empty(), build, ubr) {
        (false, Some(b), Some(u)) => format!("{product} {ver} ({b}.{u})"),
        (false, Some(b), None) => format!("{product} {ver} ({b})"),
        (true, Some(b), Some(u)) => format!("{product} ({b}.{u})"),
        (true, Some(b), None) => format!("{product} ({b})"),
        _ => product.into(),
    }
}

fn read_system_proxy_summary() -> Option<String> {
    const INET_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    let enabled = read_reg_dword(HKEY_CURRENT_USER, INET_KEY, "ProxyEnable").unwrap_or(0) != 0;
    let server = read_reg_string(HKEY_CURRENT_USER, INET_KEY, "ProxyServer")
        .map(|s| port_diag::sanitize_proxy_url(&s))
        .filter(|s| !s.is_empty());
    let pac = read_reg_string(HKEY_CURRENT_USER, INET_KEY, "AutoConfigURL")
        .map(|s| port_diag::sanitize_proxy_url(&s))
        .filter(|s| !s.is_empty());
    match (enabled, server, pac) {
        (true, Some(srv), Some(p)) => Some(format!("{srv} · PAC: {p}")),
        (true, Some(srv), None) => Some(srv),
        (_, _, Some(p)) => Some(format!("PAC: {p}")),
        _ => None,
    }
}

pub(crate) fn parse_hosts_ai_entries(content: &str) -> Vec<String> {
    const KEYWORDS: &[&str] = &[
        "anthropic",
        "claude",
        "openai",
        "chatgpt",
        "cursor",
        "googleapis",
        "gemini",
    ];
    let mut entries = Vec::new();
    for line in content.lines() {
        let stripped = line.split('#').next().unwrap_or("").trim();
        if stripped.is_empty() {
            continue;
        }
        let lower = stripped.to_ascii_lowercase();
        if KEYWORDS.iter().any(|kw| lower.contains(kw)) {
            let compact = stripped.split_whitespace().collect::<Vec<_>>().join(" ");
            if !compact.is_empty() {
                entries.push(compact);
            }
        }
    }
    entries
}

fn read_hosts_ai_entries() -> Vec<String> {
    let win_dir = env::var_os("SystemRoot")
        .or_else(|| env::var_os("WINDIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let path = win_dir
        .join("System32")
        .join("drivers")
        .join("etc")
        .join("hosts");
    fs::read_to_string(path)
        .map(|s| parse_hosts_ai_entries(&s))
        .unwrap_or_default()
}

#[derive(Clone, Debug, Default)]
pub(crate) struct LocalEnvSnapshot {
    pub locale_name: String,
    pub country: String,
    pub ui_languages: Vec<String>,
    pub timezone_key: String,
    pub os_summary: String,
    pub cpu_threads: u32,
    pub ram_gib: u32,
    pub monitor_count: i32,
    pub is_rdp: bool,
    pub is_elevated: bool,
    pub system_proxy: Option<String>,
    pub hosts_ai_entries: Vec<String>,
    pub user_root_ca_count: usize,
    pub proxy_listeners: Vec<(u16, &'static str, String)>,
    pub stale_proxy_env: Vec<port_diag::StaleProxyFinding>,
    pub ai_egress: Vec<port_diag::ProcessEgressSummary>,
    pub physical_ipv6: Vec<(String, String)>,
}

pub(crate) fn collect_local_env_snapshot(local_proxy_port: u16) -> LocalEnvSnapshot {
    const KNOWN_PROXY_PORTS: &[(u16, &str)] = &[
        (7890, "Clash"),
        (7891, "Clash SOCKS"),
        (7897, "Clash Verge"),
        (2080, "NekoBox"),
        (10808, "v2rayN"),
        (10809, "Такт"),
        (12334, "Hiddify"),
    ];

    let mut sys_info: SYSTEM_INFO = unsafe { zeroed() };
    unsafe { GetSystemInfo(&mut sys_info) };
    let mut mem = MEMORYSTATUSEX {
        dwLength: size_of::<MEMORYSTATUSEX>() as u32,
        ..unsafe { zeroed() }
    };
    let ram_gib = if unsafe { GlobalMemoryStatusEx(&mut mem) } != 0 {
        (mem.ullTotalPhys / (1024 * 1024 * 1024)).max(1) as u32
    } else {
        0
    };
    let monitor_count = unsafe { GetSystemMetrics(SM_CMONITORS) }.max(1);
    let is_rdp = unsafe { GetSystemMetrics(SM_REMOTESESSION) } != 0;

    let listeners = port_diag::tcp_listeners();
    let procs = killswitch::procs::snapshot_processes();
    let mut proxy_listeners = Vec::new();
    for &(port, label) in KNOWN_PROXY_PORTS {
        if let Some(owner) = port_diag::find_port_owner_in(port, &listeners, &procs) {
            proxy_listeners.push((port, label, format!("{} (PID {})", owner.name, owner.pid)));
        }
    }

    let country = read_reg_string(
        HKEY_CURRENT_USER,
        r"Control Panel\International\Geo",
        "Name",
    )
    .or_else(|| {
        read_reg_string(
            HKEY_CURRENT_USER,
            r"Control Panel\International",
            "sCountry",
        )
    })
    .unwrap_or_else(|| "—".into());

    LocalEnvSnapshot {
        locale_name: windows_locale_name().unwrap_or_else(|| "—".into()),
        country,
        ui_languages: read_reg_multi_sz(
            HKEY_CURRENT_USER,
            r"Control Panel\International\User Profile",
            "Languages",
        ),
        timezone_key: windows_timezone_key().unwrap_or_else(|| "—".into()),
        os_summary: os_version_summary(),
        cpu_threads: sys_info.dwNumberOfProcessors,
        ram_gib,
        monitor_count,
        is_rdp,
        is_elevated: killswitch::daemon::is_elevated(),
        system_proxy: read_system_proxy_summary(),
        hosts_ai_entries: read_hosts_ai_entries(),
        user_root_ca_count: count_reg_subkeys(
            HKEY_CURRENT_USER,
            r"SOFTWARE\Microsoft\SystemCertificates\Root\Certificates",
        ),
        proxy_listeners,
        stale_proxy_env: port_diag::inspect_stale_proxy_env(&listeners),
        ai_egress: port_diag::inspect_ai_process_egress(local_proxy_port),
        physical_ipv6: killswitch::net::physical_global_ipv6_adapters(),
    }
}

pub(crate) fn format_sanitized_report(
    desktop: &ClaudeDesktopInfo,
    code: &ClaudeCodeStatus,
    snap: &LocalEnvSnapshot,
    audit: &[AuditItem],
    geo: Option<&GeoIpInfo>,
) -> String {
    let mut lines = vec![
        "Такт — сводка среды Claude (только чтение)".to_owned(),
        format!("ОС: {}", snap.os_summary),
        format!(
            "Локаль / страна / языки: {} / {} / {}",
            snap.locale_name,
            snap.country,
            if snap.ui_languages.is_empty() {
                "—".into()
            } else {
                snap.ui_languages.join(", ")
            }
        ),
        format!("Часовой пояс: {}", snap.timezone_key),
        format!(
            "Оборудование: {} потоков ЦП, {} ГиБ ОЗУ, мониторов: {}",
            snap.cpu_threads, snap.ram_gib, snap.monitor_count
        ),
        format!(
            "Сеанс: RDP={}, повышенные права={}",
            if snap.is_rdp { "да" } else { "нет" },
            if snap.is_elevated { "да" } else { "нет" }
        ),
        format!(
            "Claude Desktop: {} {} (процессов: {})",
            desktop.install_kind.label(),
            desktop.version.as_deref().unwrap_or(""),
            desktop.running_pids.len()
        ),
        format!(
            "Claude Code прокси: {}",
            code.proxy_url
                .as_deref()
                .map(port_diag::sanitize_proxy_url)
                .unwrap_or_else(|| "не задан".into())
        ),
        format!(
            "Системный прокси Windows: {}",
            snap.system_proxy.as_deref().unwrap_or("выключен")
        ),
        format!("Пользовательские корневые CA: {}", snap.user_root_ca_count),
    ];
    if let Some(g) = geo {
        lines.push(format!("Внешний IP (регион): {} ({})", g.ip, g.label));
    }
    if !snap.proxy_listeners.is_empty() {
        let p: Vec<String> = snap
            .proxy_listeners
            .iter()
            .map(|(port, lbl, owner)| format!("{port} ({lbl}: {owner})"))
            .collect();
        lines.push(format!("Активные прокси-порты: {}", p.join(", ")));
    }
    if !snap.hosts_ai_entries.is_empty() {
        lines.push(format!(
            "Записи ИИ в hosts: {}",
            snap.hosts_ai_entries.len()
        ));
    }
    if !snap.stale_proxy_env.is_empty() {
        lines.push(format!(
            "Устаревших переменных прокси: {}",
            snap.stale_proxy_env.len()
        ));
    }
    lines.push(String::new());
    lines.push("Аудит:".to_owned());
    for item in audit {
        let tag = match item.status {
            AuditStatus::Ok => "OK",
            AuditStatus::Warn => "WARN",
            AuditStatus::Fail => "FAIL",
            AuditStatus::Info => "INFO",
        };
        lines.push(format!("[{tag}] {} — {}", item.title, item.detail));
    }

    let mut report = lines.join("\n");
    if let Ok(profile) = env::var("USERPROFILE")
        && !profile.is_empty()
    {
        report = report.replace(&profile, "%USERPROFILE%");
    }
    if let Ok(user) = env::var("USERNAME")
        && user.len() >= 2
    {
        report = report.replace(&user, "<user>");
    }
    report
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AuditStatus {
    Ok,
    Warn,
    Fail,
    Info,
}

#[derive(Clone, Debug)]
pub(crate) struct AuditItem {
    pub status: AuditStatus,
    pub title: String,
    pub detail: String,
}

pub(crate) fn region_mismatch_warning(
    geo: Option<&GeoIpInfo>,
    win_tz: Option<&str>,
    win_locale: Option<&str>,
) -> Option<String> {
    let geo = geo?;
    let cc = geo.country_code.as_deref()?.to_ascii_uppercase();
    if matches!(cc.as_str(), "RU" | "BY" | "KZ") {
        return None;
    }
    let tz_is_cis = win_tz.is_some_and(|t| {
        let l = t.to_ascii_lowercase();
        l.contains("russian")
            || l.contains("vladivostok")
            || l.contains("ekaterinburg")
            || l.contains("kaliningrad")
            || l.contains("novosibirsk")
            || l.contains("omsk")
            || l.contains("samara")
            || l.contains("tomsk")
            || l.contains("yakutsk")
            || l.contains("irkutsk")
            || l.contains("magadan")
            || l.contains("sakhalin")
            || l.contains("kamchatka")
            || l.contains("belarus")
    });
    let locale_is_ru = win_locale.is_some_and(|loc| loc.to_ascii_lowercase().starts_with("ru"));
    if tz_is_cis || locale_is_ru {
        let ip_tz = geo.timezone.as_deref().unwrap_or("не определён");
        return Some(format!(
            "Внешний IP относится к стране {cc} (пояс {ip_tz}), а в Windows указаны пояс «{}» и локаль «{}». Claude Desktop считывает локаль (d18/d19/d20) и часовой пояс (d21).",
            win_tz.unwrap_or("?"),
            win_locale.unwrap_or("?")
        ));
    }
    None
}

pub(crate) fn plural_connections(n: usize) -> &'static str {
    let mod100 = n % 100;
    let mod10 = n % 10;
    if (11..=14).contains(&mod100) {
        "прямых соединений"
    } else if mod10 == 1 {
        "прямое соединение"
    } else if (2..=4).contains(&mod10) {
        "прямых соединения"
    } else {
        "прямых соединений"
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UnproxiedService {
    pub category: String,
    pub reason: String,
    pub pids: Vec<u32>,
    pub launch_targets: Vec<String>,
    pub can_auto_restart: bool,
}

pub(crate) fn collect_unproxied_services(
    enabled_services: &[String],
    snap: &LocalEnvSnapshot,
    tunnel_or_guard_active: bool,
) -> Vec<UnproxiedService> {
    let mut by_cat = BTreeMap::<String, UnproxiedService>::new();
    let all_procs = killswitch::procs::snapshot_processes();

    if tunnel_or_guard_active {
        for eg in &snap.ai_egress {
            if !matches!(
                eg.kind,
                port_diag::EgressKind::Physical | port_diag::EgressKind::Mixed
            ) {
                continue;
            }
            if !enabled_services
                .iter()
                .any(|s| s.eq_ignore_ascii_case(&eg.category))
            {
                continue;
            }
            let adapter_text = if eg.physical_adapters.is_empty() {
                "физический адаптер".into()
            } else {
                eg.physical_adapters.join(", ")
            };
            let reason = format!(
                "{} {} мимо туннеля ({adapter_text})",
                eg.physical_sockets,
                plural_connections(eg.physical_sockets)
            );
            by_cat.insert(
                eg.category.clone(),
                UnproxiedService {
                    category: eg.category.clone(),
                    reason,
                    pids: eg.all_pids.clone(),
                    launch_targets: eg.gui_root_exes.clone(),
                    can_auto_restart: !eg.gui_root_exes.is_empty() && !eg.cli_only,
                },
            );
        }
    }

    for finding in &snap.stale_proxy_env {
        let Some(pid) = finding.pid else {
            continue;
        };
        let exe = finding.exe_path.as_deref().unwrap_or("");
        let cat = killswitch::procs::category_for_executable_path(exe)
            .map(str::to_owned)
            .unwrap_or_else(|| killswitch::procs::exe_basename(exe).to_owned());
        if cat.is_empty() {
            continue;
        }
        let stale_note = format!(
            "устаревшая {} ({})",
            finding.var_name,
            finding.reason.label()
        );
        let is_cli = killswitch::procs::is_interactive_cli_process(pid, &all_procs);
        if let Some(existing) = by_cat.get_mut(&cat) {
            if !existing.pids.contains(&pid) {
                existing.pids.push(pid);
            }
            if !existing.reason.contains(&finding.var_name) {
                existing.reason = format!("{}; {stale_note}", existing.reason);
            }
            if !is_cli
                && !exe.is_empty()
                && Path::new(exe).is_absolute()
                && !existing.launch_targets.iter().any(|t| t == exe)
            {
                existing.launch_targets.push(exe.to_owned());
                existing.can_auto_restart = true;
            }
        } else {
            let launch_targets = if !is_cli && !exe.is_empty() && Path::new(exe).is_absolute() {
                vec![exe.to_owned()]
            } else {
                Vec::new()
            };
            let can_auto_restart = !launch_targets.is_empty();
            by_cat.insert(
                cat.clone(),
                UnproxiedService {
                    category: cat,
                    reason: stale_note,
                    pids: vec![pid],
                    launch_targets,
                    can_auto_restart,
                },
            );
        }
    }

    by_cat.into_values().collect()
}

enum LaunchSpec {
    MsixAumid(String),
    ClaudeProxyExe(PathBuf),
    Exe(PathBuf),
}

fn resolve_msix_aumid_for_exe(exe_path: &str) -> io::Result<String> {
    let script = r#"
$ErrorActionPreference = 'Stop'
$target = [System.IO.Path]::GetFullPath($env:TAKT_MSIX_EXE).ToLowerInvariant()
foreach ($p in Get-AppxPackage -ErrorAction SilentlyContinue) {
  if (-not $p.InstallLocation) { continue }
  $root = [System.IO.Path]::GetFullPath($p.InstallLocation).ToLowerInvariant().TrimEnd('\') + '\'
  if ($target.StartsWith($root)) {
    $manifestPath = Join-Path $p.InstallLocation 'AppxManifest.xml'
    if (Test-Path -LiteralPath $manifestPath) {
      [xml]$xml = Get-Content -LiteralPath $manifestPath -Raw
      $app = $xml.Package.Applications.Application | Select-Object -First 1
      if ($app -and $app.Id) {
        Write-Output "$($p.PackageFamilyName)!$($app.Id)"
        exit 0
      }
    }
  }
}
exit 1
"#;
    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", script])
        .env("TAKT_MSIX_EXE", exe_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    let mut child = cmd.spawn()?;
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        match child.try_wait()? {
            Some(st) => break st,
            None if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(40)),
            None => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Не удалось определить AUMID MSIX-приложения за отведённое время.",
                ));
            }
        }
    };
    let mut stdout = String::new();
    if let Some(out) = child.stdout.take() {
        let _ = out.take(4096).read_to_string(&mut stdout);
    }
    let aumid = stdout.trim().trim_start_matches('\u{feff}');
    if status.success() && aumid.contains('!') {
        Ok(aumid.to_owned())
    } else {
        Err(io::Error::other(
            "Не удалось определить точку запуска MSIX-приложения.",
        ))
    }
}

unsafe extern "system" fn close_target_window(hwnd: HWND, lparam: LPARAM) -> i32 {
    let target_pids = unsafe { &*(lparam as *const BTreeSet<u32>) };
    let mut win_pid = 0u32;
    unsafe { GetWindowThreadProcessId(hwnd, &mut win_pid) };
    if target_pids.contains(&win_pid) {
        unsafe { PostMessageW(hwnd, WM_CLOSE, 0, 0) };
    }
    1
}

pub(crate) fn restart_unproxied_service(
    svc: &UnproxiedService,
    local_proxy: Option<&str>,
) -> io::Result<String> {
    if !svc.can_auto_restart || svc.launch_targets.is_empty() {
        return Err(io::Error::other(format!(
            "{} запущен как консольный CLI — перезапустите его вручную в терминале.",
            svc.category
        )));
    }

    // Определяем точки повторного запуска до завершения процессов.
    let mut specs = Vec::new();
    let has_proxy = local_proxy.is_some_and(|s| !s.trim().is_empty());
    for exe in &svc.launch_targets {
        if svc.category.eq_ignore_ascii_case("Claude")
            && has_proxy
            && exe.to_ascii_lowercase().contains("\\windowsapps\\")
            && let Some(alias) = find_claude_msix_alias()
        {
            specs.push(LaunchSpec::ClaudeProxyExe(alias));
        } else if exe.to_ascii_lowercase().contains("\\windowsapps\\") {
            specs.push(LaunchSpec::MsixAumid(resolve_msix_aumid_for_exe(exe)?));
        } else if killswitch::procs::exe_basename(exe).eq_ignore_ascii_case("claude.exe")
            && has_proxy
        {
            specs.push(LaunchSpec::ClaudeProxyExe(PathBuf::from(exe)));
        } else {
            specs.push(LaunchSpec::Exe(PathBuf::from(exe)));
        }
    }

    let before = killswitch::procs::snapshot_processes();
    let my_pid = std::process::id();
    let mut targets: Vec<(u32, u64)> = Vec::new();
    let mut pid_set = BTreeSet::<u32>::new();
    for &pid in &svc.pids {
        if pid <= 4 || pid == my_pid {
            continue;
        }
        let Some(info) = before.get(&pid) else {
            continue;
        };
        if killswitch::procs::is_interactive_cli_process(pid, &before) {
            continue;
        }
        targets.push((pid, info.creation_time));
        pid_set.insert(pid);
    }

    // Мягкое закрытие окон через WM_CLOSE.
    if !pid_set.is_empty() {
        let ptr = (&pid_set as *const BTreeSet<u32>) as LPARAM;
        // SAFETY: `pid_set` живёт на стеке всё время синхронного вызова `EnumWindows`.
        unsafe { EnumWindows(Some(close_target_window), ptr) };
    }

    let grace_deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < grace_deadline {
        let now_procs = killswitch::procs::snapshot_processes();
        let any_alive = targets.iter().any(|&(pid, ctime)| {
            now_procs
                .get(&pid)
                .is_some_and(|p| p.creation_time == ctime)
        });
        if !any_alive {
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }

    // Завершаем оставшиеся зависшие процессы с проверкой `creation_time`.
    let remaining = killswitch::procs::snapshot_processes();
    for &(pid, ctime) in &targets {
        if remaining.get(&pid).is_none_or(|p| p.creation_time != ctime) {
            continue;
        }
        // SAFETY: Открываем целевой процесс только при совпадении `creation_time` (защита от повторного использования PID).
        let h = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
        if !h.is_null() {
            unsafe {
                let _ = TerminateProcess(h, 0);
                let _ = WaitForSingleObject(h, 1500);
                CloseHandle(h);
            }
        }
    }

    for spec in specs {
        match spec {
            LaunchSpec::MsixAumid(aumid) => {
                Command::new("explorer.exe")
                    .arg(format!("shell:AppsFolder\\{aumid}"))
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()?;
            }
            LaunchSpec::ClaudeProxyExe(path) => {
                spawn_claude_with_proxy(&path, local_proxy)?;
            }
            LaunchSpec::Exe(path) => {
                let mut cmd = Command::new(path);
                if let Some(proxy) = local_proxy.map(str::trim).filter(|s| !s.is_empty()) {
                    cmd.env("HTTP_PROXY", proxy)
                        .env("HTTPS_PROXY", proxy)
                        .env("NO_PROXY", NO_PROXY_VALUE)
                        .env("no_proxy", NO_PROXY_VALUE)
                        .env_remove("ALL_PROXY")
                        .env_remove("all_proxy");
                }
                cmd.stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()?;
            }
        }
    }
    std::thread::sleep(Duration::from_millis(600));
    Ok(format!("Перезапущен сервис {}.", svc.category))
}

pub(crate) fn restart_claude_desktop_via_proxy(
    info: &ClaudeDesktopInfo,
    local_proxy: &str,
) -> io::Result<String> {
    if !info.installed {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Claude Desktop не обнаружен на этом ПК.",
        ));
    }
    let before = killswitch::procs::snapshot_processes();
    let my_pid = std::process::id();
    let mut targets: Vec<(u32, u64)> = Vec::new();
    let mut pid_set = BTreeSet::<u32>::new();
    let mut candidate_pids: BTreeSet<u32> = info.running_pids.iter().copied().collect();
    for (&pid, p) in &before {
        if is_claude_desktop_exe(&p.path) {
            candidate_pids.insert(pid);
        }
    }
    for pid in candidate_pids {
        if pid <= 4 || pid == my_pid {
            continue;
        }
        if let Some(p) = before.get(&pid) {
            targets.push((pid, p.creation_time));
            pid_set.insert(pid);
        }
    }
    if !pid_set.is_empty() {
        let ptr = (&pid_set as *const BTreeSet<u32>) as LPARAM;
        // SAFETY: `pid_set` живёт на стеке всё время синхронного вызова `EnumWindows`.
        unsafe { EnumWindows(Some(close_target_window), ptr) };
        let grace_deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < grace_deadline {
            let now_procs = killswitch::procs::snapshot_processes();
            let any_alive = targets.iter().any(|&(pid, ctime)| {
                now_procs
                    .get(&pid)
                    .is_some_and(|p| p.creation_time == ctime)
            });
            if !any_alive {
                break;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
        let remaining = killswitch::procs::snapshot_processes();
        for &(pid, ctime) in &targets {
            if remaining.get(&pid).is_none_or(|p| p.creation_time != ctime) {
                continue;
            }
            // SAFETY: Завершаем процесс только при совпадении `creation_time`.
            let h = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
            if !h.is_null() {
                unsafe {
                    let _ = TerminateProcess(h, 0);
                    let _ = WaitForSingleObject(h, 1500);
                    CloseHandle(h);
                }
            }
        }
    }
    launch_claude_desktop(info, Some(local_proxy))?;
    Ok("Claude Desktop перезапущен через локальный прокси Такта.".into())
}

pub(crate) fn run_audit(
    ks_state: &KillSwitchState,
    cc_status: &ClaudeCodeStatus,
    geo: Option<&GeoIpInfo>,
    snap: &LocalEnvSnapshot,
    local_proxy_port: u16,
    run_stun: bool,
    desktop: Option<&ClaudeDesktopInfo>,
) -> Vec<AuditItem> {
    let mut items = Vec::new();

    // 1. Порт 7890 (Clash fingerprint) и прочие прослушиваемые прокси-порты.
    if let Some((_, _, owner)) = snap
        .proxy_listeners
        .iter()
        .find(|(p, _, _)| *p == CLASH_PORT)
    {
        items.push(AuditItem {
            status: AuditStatus::Warn,
            title: "Порт 7890 занят (метка Clash)".into(),
            detail: format!(
                "На 127.0.0.1:7890 отвечает {owner}. Claude Desktop может отмечать этот порт как признак прокси. Используйте порт 10809 или другой нестандартный."
            ),
        });
    } else if is_tcp_port_listening(CLASH_PORT) {
        items.push(AuditItem {
            status: AuditStatus::Warn,
            title: "Порт 7890 занят (метка Clash)".into(),
            detail: "На 127.0.0.1:7890 отвечает локальный прокси — Claude Desktop может отмечать этот порт как признак прокси. Используйте порт 10809 или другой нестандартный.".into(),
        });
    } else {
        items.push(AuditItem {
            status: AuditStatus::Ok,
            title: "Порт 7890 свободен".into(),
            detail: "Стандартный порт Clash/NekoBox не прослушивается.".into(),
        });
    }

    let other_proxies: Vec<String> = snap
        .proxy_listeners
        .iter()
        .filter(|(p, _, _)| *p != CLASH_PORT && *p != local_proxy_port)
        .map(|(p, lbl, owner)| format!("{p} ({lbl}: {owner})"))
        .collect();
    if !other_proxies.is_empty() {
        items.push(AuditItem {
            status: AuditStatus::Info,
            title: "Обнаружены сторонние локальные прокси-порты".into(),
            detail: other_proxies.join(", "),
        });
    }

    // 2. VPN-туннель и Kill Switch для Claude.
    let claude_selected = ks_state
        .enabled_services
        .iter()
        .any(|s| s.eq_ignore_ascii_case("Claude"));
    if ks_state.is_firewall_live() && claude_selected && ks_state.is_vpn {
        items.push(AuditItem {
            status: AuditStatus::Ok,
            title: "Туннель и WFP Kill Switch активны для Claude".into(),
            detail: format!(
                "Маршрут идёт через интерфейс {}. WFP App-Lock блокирует весь прямой TCP/UDP трафик claude.exe вне туннеля и loopback.",
                ks_state.current_interface
            ),
        });
    } else if ks_state.is_firewall_live() && claude_selected {
        items.push(AuditItem {
            status: AuditStatus::Warn,
            title: "Kill Switch блокирует прямой трафик к Claude, но VPN-туннель не поднят".into(),
            detail:
                "WFP App-Lock блокирует весь прямой трафик claude.exe. Подключите VPN (встроенный или системный TUN), чтобы Claude работал через туннель."
                    .into(),
        });
    } else {
        items.push(AuditItem {
            status: AuditStatus::Fail,
            title: "Защита WFP Kill Switch для Claude не включена".into(),
            detail: "Включите защиту на странице «Защита ИИ (Kill Switch)» с отмеченным сервисом Claude.".into(),
        });
    }

    // 3. Живые сокеты запущенных процессов ИИ.
    for eg in &snap.ai_egress {
        match eg.kind {
            port_diag::EgressKind::Physical | port_diag::EgressKind::Mixed => {
                let status = if ks_state.is_firewall_live() || ks_state.is_vpn {
                    AuditStatus::Fail
                } else {
                    AuditStatus::Warn
                };
                let adapter_text = if eg.physical_adapters.is_empty() {
                    "физический адаптер".into()
                } else {
                    eg.physical_adapters.join(", ")
                };
                items.push(AuditItem {
                    status,
                    title: format!("{}: есть прямые сокеты мимо туннеля", eg.category),
                    detail: format!(
                        "Открыто {} {} ({adapter_text}). Перезапустите приложение, чтобы закрыть соединения, открытые до VPN.",
                        eg.physical_sockets,
                        plural_connections(eg.physical_sockets)
                    ),
                });
            }
            port_diag::EgressKind::Tunnel => {
                items.push(AuditItem {
                    status: AuditStatus::Ok,
                    title: format!("{}: соединения идут через VPN-туннель", eg.category),
                    detail: format!("Активных сокетов в туннеле: {}.", eg.tunnel_sockets),
                });
            }
            port_diag::EgressKind::LocalProxy => {
                items.push(AuditItem {
                    status: AuditStatus::Ok,
                    title: format!("{}: трафик идёт через локальный прокси", eg.category),
                    detail: format!(
                        "Сокетов к 127.0.0.1:{local_proxy_port}: {}.",
                        eg.local_proxy_sockets
                    ),
                });
            }
            port_diag::EgressKind::Idle => {}
        }
    }

    // 4. System Proxy без TUN.
    if ks_state.tunnel_mode == killswitch::TunnelMode::SystemProxy {
        items.push(AuditItem {
            status: AuditStatus::Warn,
            title: "Активен System Proxy без TUN".into(),
            detail: "Системный прокси не перехватывает UDP и не даёт авто-заморозке сработать при обрыве. Используйте режим Split TUN или Full TUN.".into(),
        });
    }

    // 5. WebRTC / UDP STUN-зонд.
    if run_stun {
        let stun = killswitch::net::stun_leak_probe();
        if !stun.leaking.is_empty() {
            let text: Vec<String> = stun
                .leaking
                .iter()
                .map(|(i, ip)| format!("{i} → {ip}"))
                .collect();
            items.push(AuditItem {
                status: AuditStatus::Fail,
                title: "Обнаружена утечка UDP/WebRTC STUN".into(),
                detail: format!(
                    "Физический интерфейс отвечает напрямую: {}. Включите блокировку STUN/WebRTC UDP в Kill Switch или используйте TUN.",
                    text.join(", ")
                ),
            });
        } else if !stun.blocked.is_empty() || !stun.timed_out.is_empty() {
            items.push(AuditItem {
                status: AuditStatus::Ok,
                title: "Утечка UDP/WebRTC STUN не зафиксирована".into(),
                detail: if ks_state.block_webrtc_udp {
                    "Прямой трафик на стандартные порты STUN/TURN блокируется правилами WFP.".into()
                } else {
                    "Прямые ответы STUN не получены, но для гарантии включите блокировку WebRTC UDP в Kill Switch.".into()
                },
            });
        }
    } else if ks_state.block_webrtc_udp {
        items.push(AuditItem {
            status: AuditStatus::Ok,
            title: "Блокировка STUN/WebRTC UDP включена".into(),
            detail: "Нажмите «Запустить аудит», чтобы выполнить активный STUN-зонд.".into(),
        });
    }

    // 6. Глобальный IPv6 на физических адаптерах.
    if !snap.physical_ipv6.is_empty() {
        let adapters: BTreeSet<&str> = snap.physical_ipv6.iter().map(|(n, _)| n.as_str()).collect();
        let list: Vec<&str> = adapters.into_iter().collect();
        items.push(AuditItem {
            status: AuditStatus::Warn,
            title: "Глобальный IPv6 на физическом адаптере".into(),
            detail: format!(
                "Адаптеры {} имеют маршрутизируемый IPv6 — возможен обход IPv4-туннеля.",
                list.join(", ")
            ),
        });
    }

    // 7. Устаревшие переменные прокси в реестре и запущенных процессах.
    if !snap.stale_proxy_env.is_empty() {
        let preview: Vec<String> = snap
            .stale_proxy_env
            .iter()
            .take(4)
            .map(|f| {
                format!(
                    "{}: {}={} ({})",
                    f.source,
                    f.var_name,
                    f.sanitized_value,
                    f.reason.label()
                )
            })
            .collect();
        let extra = snap.stale_proxy_env.len().saturating_sub(4);
        let tail = if extra > 0 {
            format!(" и ещё {extra}")
        } else {
            String::new()
        };
        items.push(AuditItem {
            status: AuditStatus::Warn,
            title: "Найдены устаревшие переменные прокси".into(),
            detail: format!(
                "{}{tail}. Перезапустите указанные процессы или очистите переменные реестра.",
                preview.join("; ")
            ),
        });
    } else {
        items.push(AuditItem {
            status: AuditStatus::Ok,
            title: "Устаревших переменных прокси не найдено".into(),
            detail: "В реестре и запущенных процессах ИИ нет ссылок на неактивные локальные порты."
                .into(),
        });
    }

    // 8. etc/hosts и пользовательские корневые сертификаты CA.
    if !snap.hosts_ai_entries.is_empty() {
        items.push(AuditItem {
            status: AuditStatus::Warn,
            title: "Переопределения ИИ-доменов в файле hosts".into(),
            detail: format!(
                "Найдено строк: {} ({}). Проверьте, не устарели ли записи.",
                snap.hosts_ai_entries.len(),
                snap.hosts_ai_entries
                    .iter()
                    .take(3)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
        });
    }
    if snap.user_root_ca_count > 0 {
        items.push(AuditItem {
            status: AuditStatus::Info,
            title: "Пользовательские корневые сертификаты (CA)".into(),
            detail: format!(
                "В CurrentUser\\Root установлено сертификатов: {}. Обычно это корпоративный прокси или инструмент отладки HTTPS.",
                snap.user_root_ca_count
            ),
        });
    }

    // 9. Согласованность страны IP, часового пояса, локали и языков UI.
    let win_tz = (!snap.timezone_key.is_empty() && snap.timezone_key != "—")
        .then_some(snap.timezone_key.as_str());
    let win_loc = (!snap.locale_name.is_empty() && snap.locale_name != "—")
        .then_some(snap.locale_name.as_str());
    if let Some(warn) = region_mismatch_warning(geo, win_tz, win_loc) {
        let langs = if snap.ui_languages.is_empty() {
            String::new()
        } else {
            format!(" Языки UI: {}.", snap.ui_languages.join(", "))
        };
        items.push(AuditItem {
            status: AuditStatus::Warn,
            title: "Несоответствие региона IP и настроек Windows".into(),
            detail: format!("{warn}{langs} Страна Windows: {}.", snap.country),
        });
    } else if let Some(g) = geo {
        items.push(AuditItem {
            status: AuditStatus::Info,
            title: "Регион внешнего IP".into(),
            detail: format!(
                "{} ({}) · пояс Windows: {} · локаль: {} · страна: {}",
                g.ip,
                g.label,
                win_tz.unwrap_or("?"),
                win_loc.unwrap_or("?"),
                snap.country
            ),
        });
    }

    // 10. Телеметрия Claude Code (особенно при заданном ANTHROPIC_BASE_URL).
    if let Some(err) = &cc_status.error {
        items.push(AuditItem {
            status: AuditStatus::Warn,
            title: "Не удалось прочитать ~/.claude/settings.json".into(),
            detail: err.clone(),
        });
    } else {
        let nonessential = cc_status.switch_on(ClaudeCodeSwitch::NonessentialTraffic);
        let tel = cc_status.switch_on(ClaudeCodeSwitch::Telemetry);
        let err_rep = cc_status.switch_on(ClaudeCodeSwitch::ErrorReporting);
        if nonessential || (tel && err_rep) {
            items.push(AuditItem {
                status: AuditStatus::Ok,
                title: "Телеметрия Claude Code отключена".into(),
                detail: "Основные переменные приватности записаны в settings.json.".into(),
            });
        } else if cc_status.has_custom_base_url {
            items.push(AuditItem {
                status: AuditStatus::Fail,
                title: "Задан ANTHROPIC_BASE_URL, но телеметрия не выключена".into(),
                detail: "Даже при стороннем API-адресе события Claude Code уходят на api.anthropic.com. Нажмите «Применить рекомендуемую приватность».".into(),
            });
        } else {
            items.push(AuditItem {
                status: AuditStatus::Warn,
                title: "Телеметрия Claude Code частично или полностью включена".into(),
                detail: "Нажмите «Применить рекомендуемую приватность», чтобы отключить отправку статистики и отчётов об ошибках.".into(),
            });
        }
    }

    if desktop.and_then(|d| d.running_with_proxy_flag) == Some(false)
        && ks_state.is_firewall_live()
        && ks_state.vpn_managed_mode.as_deref() != Some("Full TUN")
    {
        items.push(AuditItem {
            status: AuditStatus::Warn,
            title: "Claude Desktop запущен без прокси Такта (--proxy-server)".into(),
            detail: format!(
                "В Split TUN фаервол WFP App-Lock блокирует прямые запросы Claude.exe к сторонним доменам (GitHub/uv для MCP-расширений, OAuth, удалённые MCP — ERR_NETWORK_ACCESS_DENIED). Нажмите «Через прокси Такта», чтобы направить 100% трафика через 127.0.0.1:{local_proxy_port}."
            ),
        });
    }

    items
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_bom_crlf_indent_and_unknown_keys_in_settings_json() {
        let dir = std::env::temp_dir().join(format!("takt-claude-env-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("settings.json");
        let initial = "\u{feff}{\r\n    \"model\": \"claude-sonnet-4-5\",\r\n    \"env\": {\r\n        \"CUSTOM_TOKEN\": \"keep-me\",\r\n        \"DISABLE_TELEMETRY\": \"0\"\r\n    }\r\n}\r\n";
        fs::write(&file, initial).unwrap();

        // Any non-empty value for DISABLE_TELEMETRY (even "0") counts as ON in Claude Code.
        let st = read_claude_code_status(&file);
        assert!(st.switch_on(ClaudeCodeSwitch::Telemetry));

        // Turning Telemetry OFF removes both DISABLE_TELEMETRY and DO_NOT_TRACK, keeps CUSTOM_TOKEN.
        set_claude_code_switch(&file, ClaudeCodeSwitch::Telemetry, false).unwrap();
        let raw_after = fs::read_to_string(&file).unwrap();
        assert!(raw_after.starts_with('\u{feff}'));
        assert!(raw_after.contains("\r\n    \"model\""));
        assert!(raw_after.contains("CUSTOM_TOKEN"));
        assert!(!raw_after.contains("DISABLE_TELEMETRY"));

        // Apply recommended privacy and verify switches turn on.
        apply_recommended_privacy(&file).unwrap();
        let st2 = read_claude_code_status(&file);
        assert!(st2.switch_on(ClaudeCodeSwitch::NonessentialTraffic));
        assert!(st2.switch_on(ClaudeCodeSwitch::Telemetry));
        assert!(st2.switch_on(ClaudeCodeSwitch::GrowthBook));
        assert!(!st2.switch_on(ClaudeCodeSwitch::GitInstructions));

        // Port 7890 must be refused; 10809 must succeed, strip ALL_PROXY/all_proxy, set no_proxy, and clear cleanly.
        assert!(set_claude_code_proxy(&file, Some("http://127.0.0.1:7890")).is_err());
        let mut seed = read_json_doc(&file).unwrap();
        let mut seed_env = seed
            .root
            .get("env")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        seed_env.insert(
            "ALL_PROXY".into(),
            Value::String("http://127.0.0.1:9999".into()),
        );
        seed_env.insert(
            "all_proxy".into(),
            Value::String("http://127.0.0.1:9999".into()),
        );
        seed.root.insert("env".into(), Value::Object(seed_env));
        write_json_doc(&file, &seed).unwrap();

        set_claude_code_proxy(&file, Some("http://127.0.0.1:10809")).unwrap();
        assert_eq!(
            read_claude_code_status(&file).proxy_url.as_deref(),
            Some("http://127.0.0.1:10809")
        );
        let bound_env = read_json_doc(&file)
            .unwrap()
            .root
            .get("env")
            .and_then(Value::as_object)
            .cloned()
            .unwrap();
        assert_eq!(
            bound_env.get("HTTP_PROXY").and_then(Value::as_str),
            Some("http://127.0.0.1:10809")
        );
        assert_eq!(
            bound_env.get("HTTPS_PROXY").and_then(Value::as_str),
            Some("http://127.0.0.1:10809")
        );
        assert_eq!(
            bound_env.get("NO_PROXY").and_then(Value::as_str),
            Some(NO_PROXY_VALUE)
        );
        assert_eq!(
            bound_env.get("no_proxy").and_then(Value::as_str),
            Some(NO_PROXY_VALUE)
        );
        assert!(!bound_env.contains_key("ALL_PROXY"));
        assert!(!bound_env.contains_key("all_proxy"));

        assert_eq!(
            read_claude_code_status(&file).proxy_bind_state("http://127.0.0.1:10809/"),
            ProxyBindState::MatchedCurrent
        );
        assert_eq!(
            read_claude_code_status(&file).proxy_bind_state("http://127.0.0.1:10810"),
            ProxyBindState::Different
        );
        let mut legacy = read_json_doc(&file).unwrap();
        let mut legacy_env = legacy
            .root
            .get("env")
            .and_then(Value::as_object)
            .cloned()
            .unwrap();
        legacy_env.insert(
            "ALL_PROXY".into(),
            Value::String("http://127.0.0.1:10809".into()),
        );
        legacy.root.insert("env".into(), Value::Object(legacy_env));
        write_json_doc(&file, &legacy).unwrap();
        assert_eq!(
            read_claude_code_status(&file).proxy_bind_state("http://127.0.0.1:10809"),
            ProxyBindState::MatchedLegacy
        );

        let mut no_lower = read_json_doc(&file).unwrap();
        let mut no_lower_env = no_lower
            .root
            .get("env")
            .and_then(Value::as_object)
            .cloned()
            .unwrap();
        no_lower_env.remove("ALL_PROXY");
        no_lower_env.remove("no_proxy");
        no_lower
            .root
            .insert("env".into(), Value::Object(no_lower_env));
        write_json_doc(&file, &no_lower).unwrap();
        assert_eq!(
            read_claude_code_status(&file).proxy_bind_state("http://127.0.0.1:10809"),
            ProxyBindState::MatchedLegacy
        );

        set_claude_code_proxy(&file, None).unwrap();
        let cleared_st = read_claude_code_status(&file);
        assert!(cleared_st.proxy_url.is_none());
        assert_eq!(
            cleared_st.proxy_bind_state("http://127.0.0.1:10809"),
            ProxyBindState::Unset
        );
        let cleared_env = read_json_doc(&file)
            .unwrap()
            .root
            .get("env")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        for k in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "NO_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
            "no_proxy",
        ] {
            assert!(!cleared_env.contains_key(k), "key {k} should be removed");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn deployment_mode_requires_3p_profile_and_closed_app() {
        let dir = std::env::temp_dir().join(format!("takt-claude-mode-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("configLibrary")).unwrap();
        fs::write(
            dir.join("claude_desktop_config.json"),
            r#"{"theme":"dark","deploymentMode":"3p"}"#,
        )
        .unwrap();
        assert!(!read_deployment_mode_in(&dir).configured_3p);
        assert!(set_deployment_mode_in(&dir, DeploymentMode::Subscription, false).is_err());

        fs::write(
            dir.join("configLibrary").join("_meta.json"),
            r#"{"appliedId":"prof1"}"#,
        )
        .unwrap();
        fs::write(dir.join("configLibrary").join("prof1.json"), "{}").unwrap();
        assert!(read_deployment_mode_in(&dir).configured_3p);
        assert!(set_deployment_mode_in(&dir, DeploymentMode::Subscription, true).is_err());

        set_deployment_mode_in(&dir, DeploymentMode::Subscription, false).unwrap();
        let saved = fs::read_to_string(dir.join("claude_desktop_config.json")).unwrap();
        assert!(saved.contains("\"theme\": \"dark\""));
        assert!(saved.contains("\"deploymentMode\": \"1p\""));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn region_mismatch_detects_non_cis_ip_with_russian_windows_settings() {
        let nl = GeoIpInfo {
            ip: "198.51.100.1".into(),
            country_code: Some("NL".into()),
            country_name: Some("Amsterdam".into()),
            timezone: Some("Europe/Amsterdam".into()),
            label: "NL · Amsterdam".into(),
        };
        assert!(
            region_mismatch_warning(Some(&nl), Some("Russian Standard Time"), Some("ru-RU"))
                .is_some()
        );
        assert!(
            region_mismatch_warning(Some(&nl), Some("W. Europe Standard Time"), Some("en-US"))
                .is_none()
        );

        let ru = GeoIpInfo {
            ip: "109.126.5.40".into(),
            country_code: Some("RU".into()),
            country_name: Some("Vladivostok".into()),
            timezone: Some("Asia/Vladivostok".into()),
            label: "RU · Vladivostok".into(),
        };
        assert!(
            region_mismatch_warning(Some(&ru), Some("Russian Standard Time"), Some("ru-RU"))
                .is_none()
        );
    }

    #[test]
    fn parse_hosts_ai_entries_ignores_comments_and_unrelated_hosts() {
        let content = "\
# api.anthropic.com commented out
127.0.0.1 localhost
1.2.3.4   api.anthropic.com   # custom
::1 claude.ai
5.6.7.8 example.com
";
        assert_eq!(
            parse_hosts_ai_entries(content),
            vec!["1.2.3.4 api.anthropic.com", "::1 claude.ai"]
        );
    }

    #[test]
    fn sanitized_report_redacts_username_and_profile_path() {
        let user = env::var("USERNAME").unwrap_or_default();
        let profile = env::var("USERPROFILE").unwrap_or_default();
        let snap = LocalEnvSnapshot {
            locale_name: "en-US".into(),
            country: "US".into(),
            timezone_key: "UTC".into(),
            os_summary: "Windows 11 24H2 (26100.1)".into(),
            stale_proxy_env: vec![port_diag::StaleProxyFinding {
                source: format!("claude.exe at {profile}\\AppData"),
                var_name: "HTTPS_PROXY".into(),
                sanitized_value: "http://127.0.0.1:19999".into(),
                reason: port_diag::StaleProxyReason::DeadLocalPort(19999),
                pid: Some(1234),
                exe_path: Some(format!("{profile}\\AppData\\claude.exe")),
            }],
            ..Default::default()
        };
        let audit = vec![AuditItem {
            status: AuditStatus::Warn,
            title: "Test".into(),
            detail: format!("path={profile}\\foo user={user}"),
        }];
        let report = format_sanitized_report(
            &ClaudeDesktopInfo::default(),
            &ClaudeCodeStatus::default(),
            &snap,
            &audit,
            None,
        );
        if !profile.is_empty() {
            assert!(!report.contains(&profile));
            assert!(report.contains("%USERPROFILE%"));
        }
        if user.len() >= 2 {
            assert!(!report.contains(&user));
            assert!(report.contains("<user>"));
        }
    }

    #[test]
    fn run_audit_flags_stale_proxy_and_physical_egress() {
        let ks = KillSwitchState {
            is_guard_active: true,
            rule_count: 10,
            is_vpn: true,
            enabled_services: vec!["Claude".into()],
            ..Default::default()
        };
        let snap = LocalEnvSnapshot {
            stale_proxy_env: vec![port_diag::StaleProxyFinding {
                source: "claude.exe (PID 100)".into(),
                var_name: "HTTPS_PROXY".into(),
                sanitized_value: "http://127.0.0.1:19999".into(),
                reason: port_diag::StaleProxyReason::DeadLocalPort(19999),
                pid: Some(100),
                exe_path: Some(r"C:\Users\u\AppData\Local\AnthropicClaude\claude.exe".into()),
            }],
            ai_egress: vec![port_diag::ProcessEgressSummary {
                category: "Claude".into(),
                kind: port_diag::EgressKind::Physical,
                tunnel_sockets: 0,
                physical_sockets: 2,
                local_proxy_sockets: 0,
                physical_adapters: vec!["Ethernet 2".into()],
                tunnel_adapters: vec!["takt-tun".into()],
                all_pids: vec![100],
                bypassing_pids: vec![100],
                gui_root_exes: vec![r"C:\Users\u\AppData\Local\AnthropicClaude\claude.exe".into()],
                cli_only: false,
            }],
            ..Default::default()
        };
        let items = run_audit(
            &ks,
            &ClaudeCodeStatus::default(),
            None,
            &snap,
            10809,
            false,
            None,
        );
        assert!(items.iter().any(|i| i.status == AuditStatus::Fail
            && i.title.contains("прямые сокеты")
            && i.detail.contains("2 прямых соединения (Ethernet 2)")
            && !i.detail.contains("takt-tun")));
        assert!(
            items
                .iter()
                .any(|i| i.status == AuditStatus::Warn && i.title.contains("устаревшие переменные"))
        );
    }

    #[test]
    fn plural_connections_and_collect_unproxied_services_work() {
        assert_eq!(plural_connections(1), "прямое соединение");
        assert_eq!(plural_connections(2), "прямых соединения");
        assert_eq!(plural_connections(4), "прямых соединения");
        assert_eq!(plural_connections(5), "прямых соединений");
        assert_eq!(plural_connections(11), "прямых соединений");
        assert_eq!(plural_connections(21), "прямое соединение");
        assert_eq!(plural_connections(22), "прямых соединения");

        let snap = LocalEnvSnapshot {
            ai_egress: vec![
                port_diag::ProcessEgressSummary {
                    category: "ChatGPT".into(),
                    kind: port_diag::EgressKind::Mixed,
                    tunnel_sockets: 3,
                    physical_sockets: 2,
                    local_proxy_sockets: 0,
                    physical_adapters: vec!["Ethernet 2".into()],
                    tunnel_adapters: vec!["takt-tun".into()],
                    all_pids: vec![200, 201],
                    bypassing_pids: vec![200],
                    gui_root_exes: vec![r"C:\Program Files\WindowsApps\OpenAI\ChatGPT.exe".into()],
                    cli_only: false,
                },
                port_diag::ProcessEgressSummary {
                    category: "Cursor".into(),
                    kind: port_diag::EgressKind::Physical,
                    tunnel_sockets: 0,
                    physical_sockets: 1,
                    local_proxy_sockets: 0,
                    physical_adapters: vec!["Ethernet 2".into()],
                    tunnel_adapters: Vec::new(),
                    all_pids: vec![300],
                    bypassing_pids: vec![300],
                    gui_root_exes: Vec::new(),
                    cli_only: true,
                },
            ],
            stale_proxy_env: vec![port_diag::StaleProxyFinding {
                source: "claude.exe (PID 400)".into(),
                var_name: "HTTPS_PROXY".into(),
                sanitized_value: "http://127.0.0.1:19999".into(),
                reason: port_diag::StaleProxyReason::DeadLocalPort(19999),
                pid: Some(400),
                exe_path: Some(r"C:\Users\u\AppData\Local\AnthropicClaude\claude.exe".into()),
            }],
            ..Default::default()
        };
        let enabled = vec!["Claude".into(), "ChatGPT".into()];
        let list = collect_unproxied_services(&enabled, &snap, true);
        assert_eq!(list.len(), 2); // Cursor skipped (not enabled)
        let chatgpt = list.iter().find(|s| s.category == "ChatGPT").unwrap();
        assert!(chatgpt.can_auto_restart);
        assert!(
            chatgpt
                .reason
                .contains("2 прямых соединения мимо туннеля (Ethernet 2)")
        );
        let claude = list.iter().find(|s| s.category == "Claude").unwrap();
        assert!(claude.reason.contains("HTTPS_PROXY"));
    }

    #[test]
    fn audit_warns_when_claude_desktop_lacks_proxy_flag_in_split_tun() {
        let mut ks = KillSwitchState {
            is_guard_active: true,
            rule_count: 10,
            vpn_managed_mode: Some("Split TUN".into()),
            ..Default::default()
        };
        let snap = LocalEnvSnapshot::default();
        let desk_no_proxy = ClaudeDesktopInfo {
            installed: true,
            running_pids: vec![1234],
            running_with_proxy_flag: Some(false),
            ..Default::default()
        };
        let desk_with_proxy = ClaudeDesktopInfo {
            running_with_proxy_flag: Some(true),
            ..desk_no_proxy.clone()
        };
        let warn_items = run_audit(
            &ks,
            &ClaudeCodeStatus::default(),
            None,
            &snap,
            10809,
            false,
            Some(&desk_no_proxy),
        );
        assert!(
            warn_items
                .iter()
                .any(|i| i.status == AuditStatus::Warn && i.title.contains("--proxy-server"))
        );

        let ok_items = run_audit(
            &ks,
            &ClaudeCodeStatus::default(),
            None,
            &snap,
            10809,
            false,
            Some(&desk_with_proxy),
        );
        assert!(!ok_items.iter().any(|i| i.title.contains("--proxy-server")));

        ks.vpn_managed_mode = Some("Full TUN".into());
        let full_tun_items = run_audit(
            &ks,
            &ClaudeCodeStatus::default(),
            None,
            &snap,
            10809,
            false,
            Some(&desk_no_proxy),
        );
        assert!(
            !full_tun_items
                .iter()
                .any(|i| i.title.contains("--proxy-server"))
        );
    }
}
