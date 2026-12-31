//! Гибкое хранилище настроек сервисов ИИ и пользовательских профилей сервисов (`ai-services.v1.json`).
//!
//! Позволяет расширять встроенные сервисы (Claude, Cursor, ChatGPT, Gemini и др.)
//! дополнительными доменами, CIDR, процессами, правилами `WFP App-Lock`, авто-заморозкой
//! и параметрами запуска через локальный прокси, а также создавать/импортировать/экспортировать
//! собственные конфиги сервисов.

use crate::killswitch::domains;
use crate::profiles;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const NO_PROXY_VALUE: &str = "localhost,127.0.0.1,::1,.local";
const CUSTOM_KEY_PREFIX: &str = "custom:";

const BLOCKED_PROCESS_BASENAMES: &[&str] = &[
    "takt.exe",
    "explorer.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "conhost.exe",
    "openconsole.exe",
    "windowsterminal.exe",
    "wt.exe",
    "bash.exe",
    "sh.exe",
    "zsh.exe",
    "fish.exe",
    "wsl.exe",
    "wslhost.exe",
    "git-bash.exe",
    "mintty.exe",
    "tasklist.exe",
    "svchost.exe",
    "csrss.exe",
    "lsass.exe",
    "winlogon.exe",
    "services.exe",
    "dwm.exe",
    "system",
    "smss.exe",
    "wininit.exe",
];

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ServiceOverride {
    #[serde(default)]
    pub extra_domains: Vec<String>,
    #[serde(default)]
    pub extra_cidrs: Vec<String>,
    #[serde(default)]
    pub extra_processes: Vec<String>,
    #[serde(default)]
    pub app_lock: Option<bool>,
    #[serde(default)]
    pub auto_freeze: Option<bool>,
    #[serde(default)]
    pub launch_exe: String,
    #[serde(default)]
    pub launch_args: String,
    #[serde(default)]
    pub chromium_proxy_flags: bool,
}

impl ServiceOverride {
    pub fn is_empty(&self) -> bool {
        self.extra_domains.is_empty()
            && self.extra_cidrs.is_empty()
            && self.extra_processes.is_empty()
            && self.app_lock.is_none()
            && self.auto_freeze.is_none()
            && self.launch_exe.trim().is_empty()
            && self.launch_args.trim().is_empty()
            && !self.chromium_proxy_flags
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CustomAiService {
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub badge: String,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub cidrs: Vec<String>,
    #[serde(default)]
    pub processes: Vec<String>,
    #[serde(default)]
    pub app_lock: bool,
    #[serde(default = "default_true")]
    pub auto_freeze: bool,
    #[serde(default)]
    pub launch_exe: String,
    #[serde(default)]
    pub launch_args: String,
    #[serde(default)]
    pub chromium_proxy_flags: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct AiServicesStore {
    #[serde(default)]
    pub overrides: BTreeMap<String, ServiceOverride>,
    #[serde(default)]
    pub custom: Vec<CustomAiService>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PortableServiceConfig {
    #[serde(default = "portable_schema_v1")]
    schema: u32,
    title: String,
    #[serde(default)]
    badge: String,
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    cidrs: Vec<String>,
    #[serde(default)]
    processes: Vec<String>,
    #[serde(default)]
    app_lock: bool,
    #[serde(default = "default_true")]
    auto_freeze: bool,
    #[serde(default)]
    launch_exe: String,
    #[serde(default)]
    launch_args: String,
    #[serde(default)]
    chromium_proxy_flags: bool,
}

fn portable_schema_v1() -> u32 {
    1
}

/// Проверяет формат ключа пользовательского сервиса (`custom:<slug>`).
pub(crate) fn is_valid_custom_key(key: &str) -> bool {
    let Some(rest) = key.strip_prefix(CUSTOM_KEY_PREFIX) else {
        return false;
    };
    !rest.is_empty()
        && rest.len() <= 40
        && rest
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

pub(crate) fn make_badge(title: &str) -> String {
    let chars: Vec<char> = title
        .trim()
        .chars()
        .filter(|c| c.is_alphanumeric())
        .take(2)
        .collect();
    if chars.is_empty() {
        return "AI".into();
    }
    chars.into_iter().flat_map(char::to_uppercase).collect()
}

pub(crate) fn make_custom_key(title: &str, existing: &[CustomAiService]) -> String {
    let mut slug = String::new();
    let mut last_dash = false;
    for ch in title.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !slug.is_empty() {
            slug.push('-');
            last_dash = true;
        }
        if slug.len() >= 28 {
            break;
        }
    }
    let trimmed = slug.trim_matches('-');
    let base = if trimmed.is_empty() {
        // Короткий стабильный FNV-1a хэш для чисто кириллических названий.
        let mut h: u32 = 0x811c_9dc5;
        for b in title.trim().as_bytes() {
            h ^= u32::from(*b);
            h = h.wrapping_mul(0x0100_0193);
        }
        format!("svc-{h:08x}")
    } else {
        trimmed.to_owned()
    };

    let candidate = format!("{CUSTOM_KEY_PREFIX}{base}");
    if !existing.iter().any(|c| c.key == candidate) {
        return candidate;
    }
    for n in 2..=999 {
        let with_num = format!("{CUSTOM_KEY_PREFIX}{base}-{n}");
        if !existing.iter().any(|c| c.key == with_num) {
            return with_num;
        }
    }
    format!("{CUSTOM_KEY_PREFIX}{base}-x")
}

/// Нормализует список CIDR или одиночных IPv4/IPv6 (через запятую, `;` или пробелы).
pub(crate) fn normalize_cidrs(raw: &str) -> Vec<String> {
    let mut out = BTreeSet::new();
    for token in raw.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((ip_str, prefix_str)) = trimmed.split_once('/') {
            let Ok(ip) = ip_str.parse::<IpAddr>() else {
                continue;
            };
            let Ok(prefix) = prefix_str.parse::<u8>() else {
                continue;
            };
            let max = match ip {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            if prefix <= max {
                out.insert(format!("{ip}/{prefix}"));
            }
        } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
            let bits = match ip {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            out.insert(format!("{ip}/{bits}"));
        }
    }
    out.into_iter().collect()
}

/// Нормализует безопасные имена `.exe` (отбрасывает пути, системные процессы и оболочки).
pub(crate) fn normalize_process_names(raw: &str) -> Vec<String> {
    let mut out = BTreeSet::new();
    for token in raw.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
        let trimmed = token.trim().trim_matches('"');
        if trimmed.is_empty()
            || trimmed.contains('\\')
            || trimmed.contains('/')
            || trimmed.contains("..")
        {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if BLOCKED_PROCESS_BASENAMES.contains(&lower.as_str()) {
            continue;
        }
        if lower.len() > 128
            || !lower
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            continue;
        }
        if lower.ends_with(".exe") && lower.len() > 4 {
            out.insert(lower);
        }
    }
    out.into_iter().collect()
}

/// Безопасный разбор аргументов запуска с учётом кавычек (без вызова shell).
pub(crate) fn split_launch_args(raw: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut in_token = false;
    for ch in raw.chars() {
        match quote {
            Some(q) if ch == q => {
                quote = None;
            }
            Some(_) => {
                cur.push(ch);
            }
            None if ch == '"' || ch == '\'' => {
                quote = Some(ch);
                in_token = true;
            }
            None if ch.is_whitespace() => {
                if in_token {
                    args.push(std::mem::take(&mut cur));
                    in_token = false;
                }
            }
            None => {
                cur.push(ch);
                in_token = true;
            }
        }
    }
    if in_token {
        args.push(cur);
    }
    args
}

/// Запускает указанный исполняемый файл с переменными прокси Такта (без `ALL_PROXY`).
pub(crate) fn launch_service_via_proxy(
    exe: &str,
    args_raw: &str,
    chromium_flags: bool,
    proxy_url: &str,
) -> io::Result<()> {
    let exe_trimmed = exe.trim().trim_matches('"');
    if exe_trimmed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Не указан путь к исполняемому файлу сервиса.",
        ));
    }
    let path = Path::new(exe_trimmed);
    if !path.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("Файл не найден: {exe_trimmed}"),
        ));
    }
    let proxy = proxy_url.trim();
    if proxy.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Адрес локального прокси пуст.",
        ));
    }
    let mut cmd = Command::new(path);
    if chromium_flags {
        cmd.arg(format!("--proxy-server={proxy}"))
            .arg("--proxy-bypass-list=localhost;127.0.0.1;[::1];*.local")
            .arg("--force-webrtc-ip-handling-policy=disable_non_proxied_udp")
            .arg("--enforce-webrtc-ip-permission-check");
    }
    for arg in split_launch_args(args_raw) {
        cmd.arg(arg.replace("{proxy}", proxy));
    }
    cmd.env("HTTP_PROXY", proxy)
        .env("HTTPS_PROXY", proxy)
        .env("NO_PROXY", NO_PROXY_VALUE)
        .env("no_proxy", NO_PROXY_VALUE)
        .env_remove("ALL_PROXY")
        .env_remove("all_proxy")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok(())
}

impl AiServicesStore {
    pub fn path_in(data_dir: &Path) -> PathBuf {
        data_dir.join("ai-services.v1.json")
    }

    pub fn load_from(data_dir: &Path) -> Self {
        let path = Self::path_in(data_dir);
        let Ok(bytes) = fs::read(&path) else {
            return Self::default();
        };
        let Ok(mut store) = serde_json::from_slice::<Self>(&bytes) else {
            return Self::default();
        };
        store.sanitize();
        store
    }

    pub fn save_to(&self, data_dir: &Path) -> io::Result<()> {
        let mut clean = self.clone();
        clean.sanitize();
        let path = Self::path_in(data_dir);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let bytes = serde_json::to_vec_pretty(&clean).map_err(io::Error::other)?;
        profiles::write_atomic(&path, &bytes)
    }

    pub fn sanitize(&mut self) {
        let mut cleaned_overrides = BTreeMap::new();
        for (key, mut ov) in std::mem::take(&mut self.overrides) {
            let canonical = domains::SERVICES
                .iter()
                .find(|s| s.key.eq_ignore_ascii_case(&key))
                .map(|s| s.key.to_owned());
            let Some(canonical) = canonical else {
                continue;
            };
            ov.extra_domains = domains::normalize_custom_domains(&ov.extra_domains);
            ov.extra_cidrs = normalize_cidrs(&ov.extra_cidrs.join(","));
            ov.extra_processes = normalize_process_names(&ov.extra_processes.join(","));
            ov.launch_exe = ov.launch_exe.trim().trim_matches('"').to_owned();
            ov.launch_args = ov.launch_args.trim().to_owned();
            if !ov.is_empty() {
                cleaned_overrides.insert(canonical, ov);
            }
        }
        self.overrides = cleaned_overrides;

        let mut seen = BTreeSet::new();
        let mut cleaned_custom = Vec::new();
        for mut svc in std::mem::take(&mut self.custom) {
            svc.title = svc.title.trim().to_owned();
            if svc.title.is_empty() {
                continue;
            }
            if !is_valid_custom_key(&svc.key) || !seen.insert(svc.key.clone()) {
                svc.key = make_custom_key(&svc.title, &cleaned_custom);
                seen.insert(svc.key.clone());
            }
            if svc.badge.trim().is_empty() {
                svc.badge = make_badge(&svc.title);
            } else {
                svc.badge = svc.badge.trim().chars().take(3).collect();
            }
            svc.domains = domains::normalize_custom_domains(&svc.domains);
            svc.cidrs = normalize_cidrs(&svc.cidrs.join(","));
            svc.processes = normalize_process_names(&svc.processes.join(","));
            svc.launch_exe = svc.launch_exe.trim().trim_matches('"').to_owned();
            svc.launch_args = svc.launch_args.trim().to_owned();
            cleaned_custom.push(svc);
        }
        self.custom = cleaned_custom;
    }

    pub fn is_custom(&self, key: &str) -> bool {
        self.custom.iter().any(|c| c.key == key)
    }

    pub fn find_custom(&self, key: &str) -> Option<&CustomAiService> {
        self.custom.iter().find(|c| c.key == key)
    }

    pub fn find_custom_mut(&mut self, key: &str) -> Option<&mut CustomAiService> {
        self.custom.iter_mut().find(|c| c.key == key)
    }

    pub fn service_title(&self, key: &str) -> String {
        if let Some(svc) = domains::SERVICES
            .iter()
            .find(|s| s.key.eq_ignore_ascii_case(key))
        {
            return svc.title.to_owned();
        }
        if let Some(c) = self.find_custom(key) {
            return c.title.clone();
        }
        key.to_owned()
    }

    pub fn service_badge(&self, key: &str) -> String {
        if let Some(svc) = domains::SERVICES
            .iter()
            .find(|s| s.key.eq_ignore_ascii_case(key))
        {
            return svc.badge.to_owned();
        }
        if let Some(c) = self.find_custom(key) {
            return c.badge.clone();
        }
        "AI".into()
    }

    pub fn all_service_keys(&self) -> Vec<String> {
        let mut keys: Vec<String> = domains::SERVICES.iter().map(|s| s.key.to_owned()).collect();
        for c in &self.custom {
            keys.push(c.key.clone());
        }
        keys
    }

    pub fn effective_app_lock(&self, key: &str) -> bool {
        if let Some(c) = self.find_custom(key) {
            return c.app_lock;
        }
        if let Some(ov) = self.overrides.get(key)
            && let Some(val) = ov.app_lock
        {
            return val;
        }
        key.eq_ignore_ascii_case("Claude")
    }

    pub fn effective_auto_freeze(&self, key: &str, global_auto_freeze: bool) -> bool {
        if !global_auto_freeze {
            return false;
        }
        if let Some(c) = self.find_custom(key) {
            return c.auto_freeze;
        }
        self.overrides
            .get(key)
            .and_then(|ov| ov.auto_freeze)
            .unwrap_or(true)
    }

    pub fn launch_spec(&self, key: &str) -> (&str, &str, bool) {
        if let Some(c) = self.find_custom(key) {
            return (&c.launch_exe, &c.launch_args, c.chromium_proxy_flags);
        }
        if let Some(ov) = self.overrides.get(key) {
            return (&ov.launch_exe, &ov.launch_args, ov.chromium_proxy_flags);
        }
        ("", "", false)
    }

    pub fn extra_domains_for_enabled(&self, enabled: &BTreeSet<String>) -> Vec<String> {
        let mut out = BTreeSet::new();
        for key in enabled {
            if let Some(ov) = self.overrides.get(key) {
                for d in &ov.extra_domains {
                    out.insert(d.clone());
                }
            }
            if let Some(c) = self.find_custom(key) {
                for d in &c.domains {
                    out.insert(d.clone());
                }
            }
        }
        out.into_iter().collect()
    }

    pub fn extra_cidrs_for_enabled(&self, enabled: &BTreeSet<String>) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for key in enabled {
            if let Some(ov) = self.overrides.get(key) {
                for c in &ov.extra_cidrs {
                    out.insert(c.clone());
                }
            }
            if let Some(c) = self.find_custom(key) {
                for cidr in &c.cidrs {
                    out.insert(cidr.clone());
                }
            }
        }
        out
    }

    pub fn export_service_json(&self, key: &str) -> io::Result<String> {
        let portable = if let Some(c) = self.find_custom(key) {
            PortableServiceConfig {
                schema: 1,
                title: c.title.clone(),
                badge: c.badge.clone(),
                domains: c.domains.clone(),
                cidrs: c.cidrs.clone(),
                processes: c.processes.clone(),
                app_lock: c.app_lock,
                auto_freeze: c.auto_freeze,
                launch_exe: c.launch_exe.clone(),
                launch_args: c.launch_args.clone(),
                chromium_proxy_flags: c.chromium_proxy_flags,
            }
        } else if let Some(svc) = domains::SERVICES
            .iter()
            .find(|s| s.key.eq_ignore_ascii_case(key))
        {
            let ov = self.overrides.get(svc.key);
            let mut doms: BTreeSet<String> = svc.hosts.iter().map(|h| (*h).to_owned()).collect();
            let mut cidrs: BTreeSet<String> = svc.cidrs.iter().map(|c| (*c).to_owned()).collect();
            let mut procs = BTreeSet::new();
            if let Some(ov) = ov {
                doms.extend(ov.extra_domains.iter().cloned());
                cidrs.extend(ov.extra_cidrs.iter().cloned());
                procs.extend(ov.extra_processes.iter().cloned());
            }
            PortableServiceConfig {
                schema: 1,
                title: svc.title.to_owned(),
                badge: svc.badge.to_owned(),
                domains: doms.into_iter().collect(),
                cidrs: cidrs.into_iter().collect(),
                processes: procs.into_iter().collect(),
                app_lock: self.effective_app_lock(svc.key),
                auto_freeze: ov.and_then(|o| o.auto_freeze).unwrap_or(true),
                launch_exe: ov.map(|o| o.launch_exe.clone()).unwrap_or_default(),
                launch_args: ov.map(|o| o.launch_args.clone()).unwrap_or_default(),
                chromium_proxy_flags: ov.is_some_and(|o| o.chromium_proxy_flags),
            }
        } else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("Сервис не найден: {key}"),
            ));
        };
        serde_json::to_string_pretty(&portable).map_err(io::Error::other)
    }

    pub fn import_custom_service_json(&mut self, raw: &str) -> io::Result<CustomAiService> {
        let parsed: PortableServiceConfig = serde_json::from_str(raw.trim()).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Некорректный JSON конфига сервиса: {e}"),
            )
        })?;
        let title = parsed.title.trim().to_owned();
        if title.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "В JSON отсутствует поле title.",
            ));
        }
        let key = make_custom_key(&title, &self.custom);
        let svc = CustomAiService {
            key,
            badge: if parsed.badge.trim().is_empty() {
                make_badge(&title)
            } else {
                parsed.badge.trim().chars().take(3).collect()
            },
            title,
            domains: domains::normalize_custom_domains(&parsed.domains),
            cidrs: normalize_cidrs(&parsed.cidrs.join(",")),
            processes: normalize_process_names(&parsed.processes.join(",")),
            app_lock: parsed.app_lock,
            auto_freeze: parsed.auto_freeze,
            launch_exe: parsed.launch_exe.trim().trim_matches('"').to_owned(),
            launch_args: parsed.launch_args.trim().to_owned(),
            chromium_proxy_flags: parsed.chromium_proxy_flags,
        };
        self.custom.push(svc.clone());
        Ok(svc)
    }

    pub fn override_mut(&mut self, key: &str) -> &mut ServiceOverride {
        self.overrides.entry(key.to_owned()).or_default()
    }

    pub fn prune_empty_override(&mut self, key: &str) {
        if self
            .overrides
            .get(key)
            .is_some_and(ServiceOverride::is_empty)
        {
            self.overrides.remove(key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_cidrs_and_processes_filter_unsafe_values() {
        assert_eq!(
            normalize_cidrs("1.2.3.4, 10.0.0.0/8; 2001:db8::1 bad 999.0.0.1/8 1.2.3.0/33"),
            vec!["1.2.3.4/32", "10.0.0.0/8", "2001:db8::1/128"]
        );
        assert_eq!(
            normalize_process_names(
                "MyAI.exe, ../evil.exe, cmd.exe, powershell.exe, takt.exe, notes.txt, sub\\app.exe, lmstudio.exe"
            ),
            vec!["lmstudio.exe", "myai.exe"]
        );
    }

    #[test]
    fn make_custom_key_generates_unique_valid_slugs() {
        let mut list = Vec::new();
        let k1 = make_custom_key("LM Studio", &list);
        assert_eq!(k1, "custom:lm-studio");
        assert!(is_valid_custom_key(&k1));
        list.push(CustomAiService {
            key: k1,
            title: "LM Studio".into(),
            badge: "LM".into(),
            domains: vec![],
            cidrs: vec![],
            processes: vec![],
            app_lock: false,
            auto_freeze: true,
            launch_exe: String::new(),
            launch_args: String::new(),
            chromium_proxy_flags: false,
        });
        let k2 = make_custom_key("LM Studio", &list);
        assert_eq!(k2, "custom:lm-studio-2");
        let k_ru = make_custom_key("Мой локальный ИИ", &list);
        assert!(is_valid_custom_key(&k_ru));
        assert!(k_ru.starts_with("custom:svc-"));
    }

    #[test]
    fn store_round_trip_export_import_and_app_lock_defaults() {
        let dir = std::env::temp_dir().join(format!("takt-ai-services-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut store = AiServicesStore::default();
        assert!(store.effective_app_lock("Claude"));
        assert!(!store.effective_app_lock("Cursor"));

        let ov = store.override_mut("Cursor");
        ov.extra_domains = vec!["my-cursor.example.com".into()];
        ov.extra_cidrs = vec!["203.0.113.0/24".into()];
        ov.extra_processes = vec!["cursor-helper.exe".into()];
        ov.app_lock = Some(true);
        assert!(store.effective_app_lock("Cursor"));

        let raw = r#"{
            "title": "Kiro IDE",
            "domains": ["kiro.dev", "api.kiro.dev"],
            "cidrs": ["198.51.100.10"],
            "processes": ["kiro.exe", "cmd.exe"],
            "app_lock": true,
            "auto_freeze": false,
            "launch_exe": "",
            "launch_args": "--proxy={proxy} \"hello world\"",
            "chromium_proxy_flags": true
        }"#;
        let imported = store.import_custom_service_json(raw).unwrap();
        assert_eq!(imported.key, "custom:kiro-ide");
        assert_eq!(imported.processes, vec!["kiro.exe"]);
        assert!(store.effective_app_lock(&imported.key));
        assert!(!store.effective_auto_freeze(&imported.key, true));

        store.save_to(&dir).unwrap();
        let loaded = AiServicesStore::load_from(&dir);
        assert_eq!(loaded, store);

        let enabled = BTreeSet::from(["Cursor".to_owned(), imported.key.clone()]);
        let extra_doms = loaded.extra_domains_for_enabled(&enabled);
        assert!(extra_doms.contains(&"my-cursor.example.com".to_owned()));
        assert!(extra_doms.contains(&"kiro.dev".to_owned()));
        let extra_cidrs = loaded.extra_cidrs_for_enabled(&enabled);
        assert!(extra_cidrs.contains("203.0.113.0/24"));
        assert!(extra_cidrs.contains("198.51.100.10/32"));

        let exported = loaded.export_service_json(&imported.key).unwrap();
        assert!(exported.contains("\"title\": \"Kiro IDE\""));

        assert_eq!(
            split_launch_args("--proxy={proxy} \"hello world\" 'a b'"),
            vec!["--proxy={proxy}", "hello world", "a b"]
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
