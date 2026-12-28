use crate::{cred, dns, profiles};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read};
use std::mem::size_of;
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use url::Host;
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};

const CRED_SLOT: &str = "proxy-auth";

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Browser {
    #[default]
    Chrome,
    Edge,
    Firefox,
    VsCode,
}

impl Browser {
    pub const ALL: [Self; 4] = [Self::Chrome, Self::Edge, Self::Firefox, Self::VsCode];

    pub fn label(self) -> &'static str {
        match self {
            Self::Chrome => "Google Chrome",
            Self::Edge => "Microsoft Edge",
            Self::Firefox => "Mozilla Firefox",
            Self::VsCode => "Visual Studio Code",
        }
    }

    pub fn supports_pac(self) -> bool {
        !matches!(self, Self::VsCode)
    }

    pub fn executable(self) -> io::Result<PathBuf> {
        let relative = match self {
            Self::Chrome => r"Google\Chrome\Application\chrome.exe",
            Self::Edge => r"Microsoft\Edge\Application\msedge.exe",
            Self::Firefox => r"Mozilla Firefox\firefox.exe",
            Self::VsCode => r"Programs\Microsoft VS Code\Code.exe",
        };
        let mut candidates: Vec<PathBuf> = [
            "ProgramW6432",
            "ProgramFiles",
            "ProgramFiles(x86)",
            "LOCALAPPDATA",
        ]
        .iter()
        .filter_map(std::env::var_os)
        .map(|root| PathBuf::from(root).join(relative))
        .collect();
        if self == Self::VsCode
            && let Some(pf) = std::env::var_os("ProgramFiles")
        {
            candidates.push(PathBuf::from(pf).join(r"Microsoft VS Code\Code.exe"));
        }
        candidates
            .into_iter()
            .find(|path| path.is_absolute() && path.is_file())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("{} не найден в стандартных папках установки.", self.label()),
                )
            })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scheme {
    Http,
    Socks5,
}

impl Scheme {
    fn prefix(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Socks5 => "socks5",
        }
    }

    fn pac(self) -> &'static str {
        match self {
            Self::Http => "PROXY",
            Self::Socks5 => "SOCKS5",
        }
    }
}

struct Endpoint {
    scheme: Scheme,
    host: String,
    port: u16,
    authority: String,
}

impl Endpoint {
    fn parse(text: &str) -> io::Result<Self> {
        fn bad() -> io::Error {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Введите http://хост:порт или socks5://хост:порт без логина и пароля.",
            )
        }
        let (scheme, authority) = text.trim().split_once("://").ok_or_else(bad)?;
        let scheme = match scheme.to_ascii_lowercase().as_str() {
            "http" => Scheme::Http,
            "socks5" => Scheme::Socks5,
            _ => return Err(bad()),
        };
        let (host, port) = authority.rsplit_once(':').ok_or_else(bad)?;
        let port = port
            .parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
            .ok_or_else(bad)?;
        let (clean_host, bracketed) =
            if let Some(ip) = host.strip_prefix('[').and_then(|ip| ip.strip_suffix(']')) {
                let parsed = ip.parse::<Ipv6Addr>().map_err(|_| bad())?.to_string();
                (parsed.clone(), format!("[{parsed}]"))
            } else {
                match Host::parse(host).map_err(|_| bad())? {
                    Host::Ipv4(ip) => {
                        let s = ip.to_string();
                        (s.clone(), s)
                    }
                    Host::Domain(name)
                        if name.len() <= 253
                            && name.split('.').all(|label| {
                                !label.is_empty()
                                    && label.len() <= 63
                                    && !label.starts_with('-')
                                    && !label.ends_with('-')
                                    && label
                                        .bytes()
                                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                            }) =>
                    {
                        let s = name.to_ascii_lowercase();
                        (s.clone(), s)
                    }
                    _ => return Err(bad()),
                }
            };
        Ok(Self {
            scheme,
            host: clean_host,
            port,
            authority: format!("{bracketed}:{port}"),
        })
    }

    fn url(&self) -> String {
        format!("{}://{}", self.scheme.prefix(), self.authority)
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Profile {
    version: u8,
    pub browser: Browser,
    pub endpoint: String,
    pub domains: Vec<String>,
    #[serde(default = "default_true")]
    pub socks5_remote_dns: bool,
    #[serde(default)]
    pub disable_quic_for_http: bool,
    #[serde(default = "default_true")]
    pub disable_webrtc_leak: bool,
}

impl Profile {
    #[cfg(test)]
    pub fn new(browser: Browser, endpoint: &str, names: &str) -> io::Result<Self> {
        Self::with_full_options(browser, endpoint, names, true, false, true)
    }

    pub fn with_full_options(
        browser: Browser,
        endpoint: &str,
        names: &str,
        socks5_remote_dns: bool,
        disable_quic_for_http: bool,
        disable_webrtc_leak: bool,
    ) -> io::Result<Self> {
        let endpoint = Endpoint::parse(endpoint)?.url();
        let domains = names
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|item| !item.is_empty())
            .map(dns::domain)
            .collect::<io::Result<BTreeSet<_>>>()?;
        if domains.len() > 32 || domains.iter().map(String::len).sum::<usize>() > 1800 {
            return Err(io::Error::other(
                "Список доменов ограничен 32 записями и 1800 символами.",
            ));
        }
        if !browser.supports_pac() && !domains.is_empty() {
            return Err(io::Error::other(
                "VS Code принимает только общий прокси (оставьте список доменов пустым).",
            ));
        }
        Ok(Self {
            version: 1,
            browser,
            endpoint,
            domains: domains.into_iter().collect(),
            socks5_remote_dns,
            disable_quic_for_http,
            disable_webrtc_leak,
        })
    }

    pub fn import(path: &Path) -> io::Result<Self> {
        const LIMIT: u64 = 16_384;
        let mut data = Vec::new();
        File::open(path)?.take(LIMIT + 1).read_to_end(&mut data)?;
        if data.len() as u64 > LIMIT {
            return Err(io::Error::other("Профиль прокси больше 16 КиБ."));
        }
        let draft: Self =
            serde_json::from_slice(data.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&data))
                .map_err(|_| io::Error::other("Некорректный JSON профиля прокси."))?;
        if draft.version != 1 {
            return Err(io::Error::other("Версия профиля прокси не поддерживается."));
        }
        // Each entry must be a domain. A JSON entry cannot expand into several domains.
        let domains = draft
            .domains
            .iter()
            .map(|name| dns::domain(name))
            .collect::<io::Result<Vec<_>>>()?;
        Self::with_full_options(
            draft.browser,
            &draft.endpoint,
            &domains.join(","),
            draft.socks5_remote_dns,
            draft.disable_quic_for_http,
            draft.disable_webrtc_leak,
        )
    }

    pub fn export(&self, path: &Path) -> io::Result<()> {
        profiles::write_atomic(
            path,
            &serde_json::to_vec_pretty(self).map_err(io::Error::other)?,
        )
    }

    fn pac_script(&self, endpoint: &Endpoint) -> io::Result<String> {
        let names = serde_json::to_string(&self.domains).map_err(io::Error::other)?;
        Ok(format!(
            "function FindProxyForURL(url, host) {{\
                host = host.toLowerCase().replace(/\\.$/, '');\
                var domains = {names};\
                for (var i = 0; i < domains.length; ++i) {{\
                    var d = domains[i];\
                    if (host === d || host.slice(-d.length - 1) === '.' + d) \
                        return '{} {}';\
                }}\
                return 'DIRECT';\
            }}",
            endpoint.scheme.pac(),
            endpoint.authority,
        ))
    }

    pub(crate) fn proxy_arg(&self) -> io::Result<String> {
        let endpoint = Endpoint::parse(&self.endpoint)?;
        if self.domains.is_empty() {
            return Ok(format!("--proxy-server={}", endpoint.url()));
        }
        let mut argument = String::from("--proxy-pac-url=data:application/x-ns-proxy-autoconfig,");
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        for byte in self.pac_script(&endpoint)?.bytes() {
            if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
                argument.push(byte as char);
            } else {
                argument.push('%');
                argument.push(HEX[(byte >> 4) as usize] as char);
                argument.push(HEX[(byte & 15) as usize] as char);
            }
        }
        Ok(argument)
    }

    pub(crate) fn chromium_extra_args(&self) -> io::Result<Vec<String>> {
        let endpoint = Endpoint::parse(&self.endpoint)?;
        let mut extra = Vec::new();
        if endpoint.scheme == Scheme::Socks5 && self.socks5_remote_dns && self.domains.is_empty() {
            extra.push(format!(
                "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE {}",
                endpoint.host
            ));
        }
        if endpoint.scheme == Scheme::Http && self.disable_quic_for_http {
            extra.push("--disable-quic".into());
        }
        if self.disable_webrtc_leak {
            extra.push("--force-webrtc-ip-handling-policy=disable_non_proxied_udp".into());
            extra.push("--enforce-webrtc-ip-permission-check".into());
        }
        Ok(extra)
    }

    pub(crate) fn write_chromium_webrtc_prefs(&self, profile_dir: &Path) -> io::Result<()> {
        if !self.disable_webrtc_leak {
            return Ok(());
        }
        let default_dir = profile_dir.join("Default");
        fs::create_dir_all(&default_dir)?;
        let prefs_path = default_dir.join("Preferences");
        let mut root = match fs::read(&prefs_path) {
            Ok(bytes) => serde_json::from_slice::<serde_json::Value>(&bytes)
                .ok()
                .and_then(|v| v.as_object().cloned())
                .unwrap_or_default(),
            Err(_) => serde_json::Map::new(),
        };
        let mut webrtc = root
            .get("webrtc")
            .and_then(serde_json::Value::as_object)
            .cloned()
            .unwrap_or_default();
        webrtc.insert(
            "ip_handling_policy".into(),
            serde_json::json!("disable_non_proxied_udp"),
        );
        webrtc.insert("multiple_routes_enabled".into(), serde_json::json!(false));
        webrtc.insert("nonproxied_udp_enabled".into(), serde_json::json!(false));
        root.insert("webrtc".into(), serde_json::Value::Object(webrtc));
        let bytes = serde_json::to_vec_pretty(&serde_json::Value::Object(root))
            .map_err(io::Error::other)?;
        profiles::write_atomic(&prefs_path, &bytes)
    }

    pub(crate) fn firefox_user_js(&self, pac_path: Option<&Path>) -> io::Result<String> {
        let endpoint = Endpoint::parse(&self.endpoint)?;
        let mut lines = Vec::new();
        if let Some(pac) = pac_path {
            let url = url::Url::from_file_path(pac)
                .map_err(|_| io::Error::other("Неверный путь к файлу PAC для Firefox."))?;
            lines.push("user_pref(\"network.proxy.type\", 2);".into());
            lines.push(format!(
                "user_pref(\"network.proxy.autoconfig_url\", \"{url}\");"
            ));
        } else {
            lines.push("user_pref(\"network.proxy.type\", 1);".into());
            match endpoint.scheme {
                Scheme::Http => {
                    lines.push(format!(
                        "user_pref(\"network.proxy.http\", \"{}\");",
                        endpoint.host
                    ));
                    lines.push(format!(
                        "user_pref(\"network.proxy.http_port\", {});",
                        endpoint.port
                    ));
                    lines.push(format!(
                        "user_pref(\"network.proxy.ssl\", \"{}\");",
                        endpoint.host
                    ));
                    lines.push(format!(
                        "user_pref(\"network.proxy.ssl_port\", {});",
                        endpoint.port
                    ));
                }
                Scheme::Socks5 => {
                    lines.push(format!(
                        "user_pref(\"network.proxy.socks\", \"{}\");",
                        endpoint.host
                    ));
                    lines.push(format!(
                        "user_pref(\"network.proxy.socks_port\", {});",
                        endpoint.port
                    ));
                    lines.push("user_pref(\"network.proxy.socks_version\", 5);".into());
                }
            }
        }
        lines.push(format!(
            "user_pref(\"network.proxy.socks_remote_dns\", {});",
            self.socks5_remote_dns
        ));
        if endpoint.scheme == Scheme::Http && self.disable_quic_for_http {
            lines.push("user_pref(\"network.http.http3.enable\", false);".into());
        }
        if self.disable_webrtc_leak {
            lines.push(
                "user_pref(\"media.peerconnection.ice.proxy_only_if_behind_proxy\", true);".into(),
            );
            lines
                .push("user_pref(\"media.peerconnection.ice.default_address_only\", true);".into());
            lines.push("user_pref(\"media.peerconnection.ice.no_host\", true);".into());
        }
        Ok(lines.join("\n") + "\n")
    }

    pub fn launch(&self) -> io::Result<()> {
        let executable = self.browser.executable()?;
        let proxy = self.proxy_arg()?;
        let fingerprint = format!("{:x}", Sha256::digest(proxy.as_bytes()));
        let slug = match self.browser {
            Browser::Chrome => "chrome",
            Browser::Edge => "edge",
            Browser::Firefox => "firefox",
            Browser::VsCode => "vscode",
        };
        let data = profiles::data_dir()?
            .join("browser-profiles")
            .join(slug)
            .join(&fingerprint[..24]);
        fs::create_dir_all(&data)?;
        match self.browser {
            Browser::Chrome | Browser::Edge => {
                self.write_chromium_webrtc_prefs(&data)?;
                let mut directory = OsString::from("--user-data-dir=");
                directory.push(data);
                let mut cmd = Command::new(executable);
                cmd.args([
                    "--no-first-run",
                    "--disable-background-mode",
                    "--new-window",
                ])
                .arg(proxy);
                for arg in self.chromium_extra_args()? {
                    cmd.arg(arg);
                }
                cmd.arg(directory)
                    .arg("about:blank")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()?;
            }
            Browser::Firefox => {
                let endpoint = Endpoint::parse(&self.endpoint)?;
                let pac_path = if self.domains.is_empty() {
                    None
                } else {
                    let path = data.join("takt-proxy.pac");
                    profiles::write_atomic(&path, self.pac_script(&endpoint)?.as_bytes())?;
                    Some(path)
                };
                let user_js = self.firefox_user_js(pac_path.as_deref())?;
                profiles::write_atomic(&data.join("user.js"), user_js.as_bytes())?;
                Command::new(executable)
                    .arg("-no-remote")
                    .arg("-profile")
                    .arg(&data)
                    .arg("about:blank")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()?;
            }
            Browser::VsCode => {
                let mut user_dir = OsString::from("--user-data-dir=");
                user_dir.push(data);
                Command::new(executable)
                    .arg(proxy)
                    .arg(user_dir)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()?;
            }
        }
        Ok(())
    }
}

pub(crate) fn save_local_auth(user: &str, secret: &str) -> io::Result<()> {
    if user.trim().is_empty() || secret.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Укажите логин и пароль для локального хранилища.",
        ));
    }
    cred::save(CRED_SLOT, user.trim(), secret)
}

pub(crate) fn has_local_auth() -> bool {
    cred::exists(CRED_SLOT)
}

pub(crate) fn clear_local_auth() -> io::Result<()> {
    cred::delete(CRED_SLOT)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AppSupport {
    pub exe: String,
    pub supported: bool,
    pub note: &'static str,
}

/// Enumerates running processes and reports whether a documented proxy/DNS adapter exists.
pub(crate) fn inspect_running_apps() -> io::Result<Vec<AppSupport>> {
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return Err(io::Error::last_os_error());
    }
    struct Guard(windows_sys::Win32::Foundation::HANDLE);
    impl Drop for Guard {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }
    let _guard = Guard(snap);
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut names = BTreeSet::new();
    let mut ok = unsafe { Process32FirstW(snap, &mut entry) } != 0;
    while ok {
        let end = entry
            .szExeFile
            .iter()
            .position(|c| *c == 0)
            .unwrap_or(entry.szExeFile.len());
        let name = String::from_utf16_lossy(&entry.szExeFile[..end]);
        if !name.is_empty() && !name.eq_ignore_ascii_case("[System Process]") {
            names.insert(name);
        }
        ok = unsafe { Process32NextW(snap, &mut entry) } != 0;
    }
    let mut items: Vec<AppSupport> = names
        .into_iter()
        .map(|exe| {
            let lower = exe.to_ascii_lowercase();
            let (supported, note) = match lower.as_str() {
                "chrome.exe" | "msedge.exe" => (
                    true,
                    "Адаптер Chromium: прокси, PAC по доменам и отключение DoH",
                ),
                "firefox.exe" => (true, "Адаптер Firefox: user.js и PAC по доменам"),
                "code.exe" => (true, "Адаптер VS Code: --proxy-server (без PAC)"),
                _ => (
                    false,
                    "Нет адаптера процесса — используются системные правила или штатные настройки",
                ),
            };
            AppSupport {
                exe,
                supported,
                note,
            }
        })
        .collect();
    items.sort_by(|a, b| {
        b.supported
            .cmp(&a.supported)
            .then_with(|| a.exe.cmp(&b.exe))
    });
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::{TcpListener, TcpStream};
    use std::time::{Duration, Instant, SystemTime};

    #[test]
    fn only_accepts_proxy_authorities_and_canonicalizes_domain_lists() {
        let config = Profile::new(
            Browser::Edge,
            "SOCKS5://[2001:DB8::1]:1080",
            "EXAMPLE.TEST, example.test, независимый.рф",
        )
        .unwrap();
        assert_eq!(config.endpoint, "socks5://[2001:db8::1]:1080");
        assert_eq!(config.domains.len(), 2);
        assert!(
            config
                .proxy_arg()
                .unwrap()
                .starts_with("--proxy-pac-url=data:")
        );
        for address in [
            "http://user@proxy.test:80",
            "socks5://x.test:1/abc",
            "https://x.test:10",
            "http://bad.test:0",
            "http://:123",
            "http://x%40test:123",
        ] {
            assert!(
                Profile::new(Browser::Chrome, address, "").is_err(),
                "{address}"
            );
        }
        let all = Profile::new(Browser::Chrome, "http://localhost:8080", "").unwrap();
        assert_eq!(
            all.proxy_arg().unwrap(),
            "--proxy-server=http://localhost:8080"
        );
        let socks_all = Profile::with_full_options(
            Browser::Chrome,
            "socks5://127.0.0.1:1080",
            "",
            true,
            false,
            true,
        )
        .unwrap();
        assert_eq!(
            socks_all.chromium_extra_args().unwrap(),
            vec![
                "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
                "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                "--enforce-webrtc-ip-permission-check",
            ]
        );
        let no_webrtc = Profile::with_full_options(
            Browser::Chrome,
            "socks5://127.0.0.1:1080",
            "",
            true,
            false,
            false,
        )
        .unwrap();
        assert_eq!(
            no_webrtc.chromium_extra_args().unwrap(),
            vec!["--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"]
        );
        assert!(Profile::new(Browser::VsCode, "http://127.0.0.1:8080", "example.org").is_err());
    }

    #[test]
    fn generates_firefox_user_js_and_excludes_credentials_from_json() {
        let ff = Profile::new(Browser::Firefox, "socks5://127.0.0.1:1080", "example.org").unwrap();
        let pac = PathBuf::from(r"C:\Temp\takt-proxy.pac");
        let js = ff.firefox_user_js(Some(&pac)).unwrap();
        assert!(js.contains("\"network.proxy.type\", 2"));
        assert!(js.contains("\"network.proxy.socks_remote_dns\", true"));
        assert!(js.contains("media.peerconnection.ice.proxy_only_if_behind_proxy"));
        assert!(js.contains("media.peerconnection.ice.no_host"));
        let json = serde_json::to_string(&ff).unwrap();
        assert!(!json.contains("password") && !json.contains("secret"));
    }

    #[test]
    fn legacy_profile_json_defaults_webrtc_protection_on() {
        let stamp = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "takt-proxy-leg-{}-{stamp}.json",
            std::process::id()
        ));
        fs::write(
            &path,
            r#"{"version":1,"browser":"chrome","endpoint":"socks5://127.0.0.1:10809","domains":[]}"#,
        )
        .unwrap();
        let loaded = Profile::import(&path).unwrap();
        assert!(loaded.disable_webrtc_leak);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn exports_and_revalidates_a_portable_profile() {
        let config =
            Profile::new(Browser::Edge, "http://proxy.test:80", "one.test,two.test").unwrap();
        let stamp = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("takt-proxy-{}-{stamp}.json", std::process::id()));
        config.export(&path).unwrap();
        assert_eq!(Profile::import(&path).unwrap(), config);
        fs::write(&path, r#"{"version":1,"browser":"chrome","endpoint":"http://proxy.test:80","domains":["one.test,two.test"]}"#).unwrap();
        assert!(Profile::import(&path).is_err());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn enumerates_running_processes_without_failing() {
        let apps = inspect_running_apps().unwrap();
        assert!(!apps.is_empty());
    }

    fn socks_target(mut stream: &TcpStream) -> io::Result<String> {
        let mut negotiation = [0u8; 2];
        stream.read_exact(&mut negotiation)?;
        let mut methods = vec![0; negotiation[1] as usize];
        stream.read_exact(&mut methods)?;
        if negotiation[0] != 5 || !methods.contains(&0) {
            return Err(io::Error::other("Unexpected SOCKS5 negotiation"));
        }
        stream.write_all(&[5, 0])?;
        let mut command = [0u8; 5];
        stream.read_exact(&mut command)?;
        if command[..4] != [5, 1, 0, 3] {
            return Err(io::Error::other("Expected SOCKS5 CONNECT with remote DNS"));
        }
        let mut address = vec![0; command[4] as usize + 2];
        stream.read_exact(&mut address)?;
        stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])?;
        String::from_utf8(address[..address.len() - 2].to_vec()).map_err(io::Error::other)
    }

    fn fixture(
        socks: bool,
        expected: &'static str,
        marker: &'static str,
    ) -> (u16, std::thread::JoinHandle<io::Result<()>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let task = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(18);
            while Instant::now() < deadline {
                let (mut stream, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(20));
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                stream.set_nonblocking(false)?;
                stream.set_read_timeout(Some(Duration::from_secs(3)))?;
                stream.set_write_timeout(Some(Duration::from_secs(3)))?;
                let target = if socks {
                    socks_target(&stream)?
                } else {
                    String::new()
                };
                let mut reader = BufReader::new(&stream);
                let mut request = String::new();
                reader.read_line(&mut request)?;
                let found = request.contains("/takt-smoke")
                    && (target == expected || request.contains(expected));
                if found {
                    let body = format!("<html><body>{marker}</body></html>");
                    write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )?;
                    return Ok(());
                }
                let _ = stream.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
            Err(io::Error::other(
                "Fixture never observed the expected browser route",
            ))
        });
        (port, task)
    }

    #[test]
    #[ignore = "uses a local Chrome installation and a fresh test profile in dev/"]
    fn chrome_routes_selected_domains_over_http_and_socks5() {
        let executable = Browser::Chrome.executable().unwrap();
        let stamp = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("dev")
            .join(format!("proxy-smoke-{stamp}"));
        fs::create_dir_all(&root).unwrap();
        for (name, socks, via_proxy) in [
            ("http", false, true),
            ("socks5", true, true),
            ("direct", false, false),
        ] {
            let marker = "TAKT_PROXY_SMOKE";
            let expected = if socks {
                "chosen.takt.invalid"
            } else if via_proxy {
                "http://chosen.takt.invalid/takt-smoke"
            } else {
                "GET /takt-smoke "
            };
            let (port, worker) = fixture(socks, expected, marker);
            let endpoint = if via_proxy {
                format!("{name}://127.0.0.1:{port}")
            } else {
                "http://127.0.0.1:1".into()
            };
            let config = Profile::new(Browser::Chrome, &endpoint, "takt.invalid").unwrap();
            let (config, url) = if via_proxy {
                (config, "http://chosen.takt.invalid/takt-smoke".into())
            } else {
                (
                    Profile::new(Browser::Chrome, &endpoint, "chosen.takt.invalid").unwrap(),
                    format!("http://direct.takt.invalid:{port}/takt-smoke"),
                )
            };
            let mut profile = OsString::from("--user-data-dir=");
            profile.push(root.join(name));
            let output = Command::new(&executable)
                .args([
                    "--headless",
                    "--no-first-run",
                    "--disable-background-networking",
                    "--disable-component-update",
                    "--disable-extensions",
                    "--disable-features=HttpsUpgrades",
                    "--no-default-browser-check",
                    "--disable-sync",
                    "--timeout=10000",
                    "--dump-dom",
                    "--host-resolver-rules=MAP direct.takt.invalid 127.0.0.1",
                ])
                .arg(profile)
                .arg(config.proxy_arg().unwrap())
                .arg(url)
                .output()
                .unwrap();
            let status = worker.join().unwrap();
            assert!(
                status.is_ok(),
                "{name}: {status:?}, browser {}, {:?}, {:?}",
                output.status,
                String::from_utf8_lossy(&output.stdout)
                    .chars()
                    .take(450)
                    .collect::<String>(),
                String::from_utf8_lossy(&output.stderr)
                    .chars()
                    .take(1400)
                    .collect::<String>()
            );
        }
    }
}
