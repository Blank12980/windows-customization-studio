//! Список защищаемых ИИ-сервисов, статические подсети, разбор ссылок VPN и резолв DNS.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug)]
pub(crate) struct AiService {
    pub key: &'static str,
    pub title: &'static str,
    pub badge: &'static str,
    pub hosts: &'static [&'static str],
    pub cidrs: &'static [&'static str],
    pub uses_cloudflare: bool,
}

/// Опубликованные диапазоны Cloudflare (https://www.cloudflare.com/ips/).
pub(crate) const CLOUDFLARE_CIDRS: &[&str] = &[
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    "8.6.112.0/24",
    "8.47.69.0/24",
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
];

/// Адреса Copilot из https://api.github.com/meta (без общих подсетей GitHub вроде 140.82.112.0/20).
pub(crate) const COPILOT_CIDRS: &[&str] = &[
    "20.207.73.89/32",
    "4.187.247.160/28",
    "4.186.157.192/28",
    "135.235.149.144/28",
    "20.85.130.105/32",
    "20.27.177.121/32",
    "20.27.163.208/28",
    "20.200.245.249/32",
    "20.87.245.9/32",
    "20.205.243.169/32",
    "20.247.166.64/28",
    "20.6.7.16/28",
    "57.155.223.240/28",
    "20.233.83.153/32",
    "4.237.22.41/32",
    "4.196.32.112/28",
    "4.195.217.80/28",
    "4.228.31.153/32",
    "4.172.7.153/32",
    "4.249.131.160/32",
    "48.202.248.32/32",
    "40.121.125.208/28",
    "40.121.125.32/28",
    "40.121.125.192/28",
    "40.121.125.176/28",
    "40.121.125.144/28",
    "40.121.125.160/28",
    "40.121.125.128/28",
    "48.204.201.0/32",
    "20.199.39.224/32",
    "20.217.135.9/32",
    "52.140.63.241/32",
    "52.175.140.176/32",
    "4.208.26.201/32",
    "4.207.215.240/28",
    "4.209.112.0/28",
    "4.209.111.112/28",
    "74.158.248.0/28",
    "4.225.11.192/32",
    "172.130.201.80/28",
    "4.225.187.240/28",
    "172.130.153.16/28",
    "172.130.45.112/28",
    "4.225.189.240/28",
    "172.130.18.192/28",
    "172.130.99.48/28",
    "20.250.119.64/32",
    "74.161.79.192/28",
    "4.163.8.144/28",
    "20.208.89.80/28",
    "20.26.156.217/32",
    "20.26.58.32/28",
    "20.26.68.64/28",
    "4.159.108.160/28",
    "4.234.31.32/28",
    "4.159.197.192/28",
    "4.234.31.128/28",
    "4.158.254.48/28",
    "4.234.47.112/28",
    "20.254.76.112/28",
    "138.91.182.224/32",
    "20.29.134.26/32",
    "4.149.173.80/28",
    "172.194.155.208/28",
    "48.200.82.112/28",
    "48.202.10.80/28",
    "172.194.218.192/28",
    "172.139.64.112/28",
    "48.202.91.176/28",
    "57.166.80.144/28",
    "20.64.190.224/28",
    "172.182.252.128/32",
    "4.236.95.112/28",
    "20.169.109.160/28",
    "20.172.24.160/28",
    "13.107.5.93/32",
    "140.82.112.21/32",
    "140.82.112.22/32",
    "140.82.113.21/32",
    "140.82.113.22/32",
    "140.82.114.21/32",
    "140.82.114.22/32",
    "140.82.121.21/32",
    "140.82.121.22/32",
    "13.107.13.93/32",
];

pub(crate) const SERVICES: &[AiService] = &[
    AiService {
        key: "Claude",
        title: "Claude (Desktop / CLI)",
        badge: "C",
        hosts: &[
            "api.anthropic.com",
            "claude.ai",
            "a.claude.ai",
            "api.claude.ai",
            "assets.claude.ai",
            "claude.site",
            "claudeusercontent.com",
            "cdn.anthropic.com",
            "statsig.anthropic.com",
            "console.anthropic.com",
            "claude.com",
            "platform.claude.com",
            "code.claude.com",
            "sso.claude.com",
            "downloads.claude.ai",
            "mcp-proxy.anthropic.com",
            "assets-proxy.anthropic.com",
            "s-cdn.anthropic.com",
            "a-cdn.anthropic.com",
            "bridge.claudeusercontent.com",
        ],
        cidrs: &["160.79.104.0/23", "2607:6bc0::/48"],
        uses_cloudflare: true,
    },
    AiService {
        key: "Cursor",
        title: "Cursor IDE & Agent",
        badge: "Cu",
        hosts: &[
            "cursor.com",
            "cursor.sh",
            "api2.cursor.sh",
            "repo42.cursor.sh",
            "auth.cursor.sh",
            "telemetry.cursor.sh",
            "api3.cursor.sh",
            "api4.cursor.sh",
            "api5.cursor.sh",
            "agent.api5.cursor.sh",
            "agent.global.api5.cursor.sh",
            "agent.us.api5.cursor.sh",
            "agentn.api5.cursor.sh",
            "agentn.global.api5.cursor.sh",
            "agentn.us.api5.cursor.sh",
            "us-asia.gcpp.cursor.sh",
            "us-eu.gcpp.cursor.sh",
            "us-only.gcpp.cursor.sh",
            "authenticate.cursor.sh",
            "authenticator.cursor.sh",
            "authentication.cursor.sh",
            "prod.authentication.cursor.sh",
            "marketplace.cursorapi.com",
        ],
        cidrs: &[],
        uses_cloudflare: true,
    },
    AiService {
        key: "ChatGPT",
        title: "ChatGPT & Codex",
        badge: "G",
        hosts: &[
            "api.openai.com",
            "chatgpt.com",
            "chat.openai.com",
            "auth.openai.com",
            "platform.openai.com",
            "cdn.oaistatic.com",
            "ab.chatgpt.com",
            "persistent.oaistatic.com",
            "updates.oaistatic.com",
            "auth-cdn.oaistatic.com",
            "ws.chatgpt.com",
            "realtime.chatgpt.com",
            "codex-cloud-backend.chatgpt.com",
            "codex-portals.api.openai.com",
            "web-sandbox.oaiusercontent.com",
            "files.oaiusercontent.com",
            "cdn.openai.com",
            "learn.chatgpt.com",
            "developers.openai.com",
        ],
        cidrs: &[],
        uses_cloudflare: true,
    },
    AiService {
        key: "Gemini",
        title: "Google Gemini & Antigravity",
        badge: "Ge",
        hosts: &[
            "generativelanguage.googleapis.com",
            "gemini.google.com",
            "aistudio.google.com",
            "alkalimakersuite-pa.clients6.google.com",
            "cloudcode-pa.googleapis.com",
            "daily-cloudcode-pa.googleapis.com",
            "antigravity.google",
            "oauth2.googleapis.com",
            "accounts.google.com",
        ],
        cidrs: &[
            "142.250.0.0/15",
            "172.217.0.0/16",
            "216.58.192.0/19",
            "74.125.0.0/16",
            "64.233.160.0/19",
            "173.194.0.0/16",
            "108.177.0.0/17",
            "209.85.128.0/17",
            "172.253.0.0/16",
            "2607:f8b0::/32",
            "2a00:1450::/32",
            "2404:6800::/32",
            "2800:3f0::/32",
            "2001:4860::/32",
            "2c0f:fb50::/32",
        ],
        uses_cloudflare: false,
    },
    AiService {
        key: "Copilot",
        title: "GitHub Copilot",
        badge: "Co",
        hosts: &[
            "api.githubcopilot.com",
            "copilot-proxy.githubusercontent.com",
            "default.exp-tas.com",
            "api.individual.githubcopilot.com",
            "api.business.githubcopilot.com",
            "api.enterprise.githubcopilot.com",
            "proxy.individual.githubcopilot.com",
            "proxy.business.githubcopilot.com",
            "proxy.enterprise.githubcopilot.com",
            "telemetry.individual.githubcopilot.com",
            "copilot-telemetry.githubusercontent.com",
        ],
        cidrs: COPILOT_CIDRS,
        uses_cloudflare: false,
    },
    AiService {
        key: "VSCode",
        title: "Visual Studio Code",
        badge: "VS",
        hosts: &[
            "marketplace.visualstudio.com",
            "update.code.visualstudio.com",
            "code.visualstudio.com",
            "vscode.dev",
            "main.vscode-cdn.net",
            "default.exp-tas.com",
            "api.githubcopilot.com",
            "api.individual.githubcopilot.com",
            "api.business.githubcopilot.com",
            "proxy.individual.githubcopilot.com",
            "proxy.business.githubcopilot.com",
            "copilot-proxy.githubusercontent.com",
        ],
        cidrs: COPILOT_CIDRS,
        uses_cloudflare: false,
    },
    AiService {
        key: "Other",
        title: "Другие (Perplexity, OpenRouter…)",
        badge: "⋯",
        hosts: &[
            "perplexity.ai",
            "api.perplexity.ai",
            "openrouter.ai",
            "api.groq.com",
            "api.deepseek.com",
            "chat.deepseek.com",
            "api.mistral.ai",
            "api.elevenlabs.io",
        ],
        cidrs: &[],
        uses_cloudflare: true,
    },
];

pub(crate) const DEFAULT_ENABLED_SERVICES: &[&str] = &["Claude", "Cursor", "ChatGPT"];

/// Стандартные UDP-порты STUN/TURN, используемые WebRTC для определения реального IP.
pub(crate) const STUN_UDP_PORTS: &[u16] = &[3478, 3479, 5349];
pub(crate) const STUN_UDP_PORT_RANGE: (u16, u16) = (19302, 19309);
pub(crate) const STUN_PROBE_SERVERS: &[(&str, u16)] = &[
    ("stun.l.google.com", 19302),
    ("stun.stunprotocol.org", 3478),
];

/// Выделенные хосты hCaptcha (обычно 2 IP `/32`), нужные только для `Split TUN` при активном Claude,
/// без глобальной блокировки в WFP (чтобы не затрагивать сторонние сайты и браузеры).
pub(crate) const CLAUDE_CAPTCHA_HOSTS: &[&str] = &[
    "hcaptcha.com",
    "js.hcaptcha.com",
    "api.hcaptcha.com",
    "newassets.hcaptcha.com",
    "assets.hcaptcha.com",
    "imgs.hcaptcha.com",
    "imgs2.hcaptcha.com",
    "imgs3.hcaptcha.com",
];

pub(crate) fn all_service_keys() -> Vec<&'static str> {
    SERVICES.iter().map(|s| s.key).collect()
}

pub(crate) fn default_enabled_services() -> Vec<String> {
    DEFAULT_ENABLED_SERVICES
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

pub(crate) fn normalize_service_keys(keys: &[String]) -> Vec<String> {
    let mut out: Vec<String> = SERVICES
        .iter()
        .filter(|s| keys.iter().any(|k| k.eq_ignore_ascii_case(s.key)))
        .map(|s| s.key.to_owned())
        .collect();
    let mut custom_seen = BTreeSet::new();
    for raw in keys {
        let lower = raw.trim().to_ascii_lowercase();
        if crate::ai_services::is_valid_custom_key(&lower) && custom_seen.insert(lower.clone()) {
            out.push(lower);
        }
    }
    out
}

fn selected_services(keys: &BTreeSet<String>) -> Vec<&'static AiService> {
    SERVICES.iter().filter(|s| keys.contains(s.key)).collect()
}

pub(crate) fn hosts_for(keys: &BTreeSet<String>) -> Vec<&'static str> {
    selected_services(keys)
        .into_iter()
        .flat_map(|s| s.hosts.iter().copied())
        .collect()
}

pub(crate) fn static_cidrs(keys: &BTreeSet<String>) -> BTreeSet<String> {
    static_cidrs_with_cf(keys, false)
}

pub(crate) fn static_cidrs_with_cf(
    keys: &BTreeSet<String>,
    include_cloudflare: bool,
) -> BTreeSet<String> {
    let chosen = selected_services(keys);
    let mut out: BTreeSet<String> = chosen
        .iter()
        .flat_map(|s| s.cidrs.iter().copied())
        .map(str::to_owned)
        .collect();
    if include_cloudflare && chosen.iter().any(|s| s.uses_cloudflare) {
        out.extend(CLOUDFLARE_CIDRS.iter().copied().map(str::to_owned));
    }
    out
}

pub(crate) fn is_numeric_ip(text: &str) -> bool {
    text.parse::<IpAddr>().is_ok()
}

pub(crate) fn is_acceptable_host(text: &str) -> bool {
    if is_numeric_ip(text) {
        return true;
    }
    if text.len() > 253 || !text.contains('.') {
        return false;
    }
    text.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn host_candidate(input: &str) -> Option<String> {
    let mut str = input.trim();
    let has_scheme = str.contains("://");
    if let Some((_, rest)) = str.split_once("://") {
        str = rest;
    }
    if !has_scheme && str.contains('/') {
        return None;
    }
    for sep in ['#', '?', '/'] {
        if let Some((head, _)) = str.split_once(sep) {
            str = head;
        }
    }
    if let Some((_, after_at)) = str.rsplit_once('@') {
        str = after_at;
    }
    if let Some(after_open) = str.strip_prefix('[') {
        let (inside, _) = after_open.split_once(']')?;
        str = inside;
    } else if let Some((head, _)) = str.rsplit_once(':')
        && !head.contains(':')
    {
        str = head;
    }
    let lower = str.to_ascii_lowercase();
    if matches!(lower.as_str(), "0.0.0.0" | "::" | "any") {
        return None;
    }
    is_acceptable_host(&lower).then_some(lower)
}

fn decode_base64(input: &str) -> Option<String> {
    let mut body = input.replace('-', "+").replace('_', "/");
    while !body.len().is_multiple_of(4) {
        body.push('=');
    }
    let mut out = Vec::with_capacity(body.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for byte in body.bytes() {
        let val = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            b' ' | b'\t' | b'\r' | b'\n' => continue,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Извлекает имя хоста или IP-адрес сервера из ссылки VLESS, Trojan, Shadowsocks, VMess, URL или host[:port].
pub(crate) fn parse_endpoint_host(input: &str) -> Option<String> {
    let trimmed = input.trim();
    if trimmed.is_empty()
        || trimmed.len() > 4096
        || trimmed.contains('\n')
        || trimmed.contains('\r')
    {
        return None;
    }
    if let Some(host) = host_candidate(trimmed) {
        return Some(host);
    }
    let (_, mut body) = trimmed.split_once("://")?;
    for sep in ['#', '?'] {
        if let Some((head, _)) = body.split_once(sep) {
            body = head;
        }
    }
    let decoded = decode_base64(body)?;
    if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(&decoded)
        && let Some(address) = map.get("add").and_then(serde_json::Value::as_str)
    {
        let lower = address.trim().to_ascii_lowercase();
        return is_acceptable_host(&lower).then_some(lower);
    }
    host_candidate(&decoded)
}

/// Проверяет, относится ли хост к одному из защищаемых ИИ-сервисов.
pub(crate) fn is_protected_ai_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    SERVICES.iter().flat_map(|s| s.hosts.iter()).any(|h| {
        lower == *h
            || lower
                .strip_suffix(h)
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

fn is_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !v4.is_loopback() && !v4.is_link_local() && !v4.is_unspecified(),
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            let is_link_local = (seg[0] & 0xffc0) == 0xfe80;
            !v6.is_loopback() && !v6.is_unspecified() && !is_link_local
        }
    }
}

pub(crate) fn resolve_host(host: &str) -> Vec<IpAddr> {
    let Ok(addrs) = (host, 443u16).to_socket_addrs() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for addr in addrs {
        let ip = addr.ip();
        if is_routable_ip(ip) && !out.contains(&ip) {
            out.push(ip);
        }
    }
    out
}

pub(crate) fn resolve_hosts(names: &[String], timeout: Duration) -> BTreeSet<String> {
    let mut ips = BTreeSet::new();
    if names.is_empty() {
        return ips;
    }
    let (tx, rx) = mpsc::channel::<Vec<IpAddr>>();
    let mut pending = 0usize;
    let mut seen_hosts = BTreeSet::new();

    for name in names {
        if let Ok(ip) = name.parse::<IpAddr>() {
            if is_routable_ip(ip) {
                ips.insert(ip.to_string());
            }
            continue;
        }
        if !seen_hosts.insert(name.as_str()) {
            continue;
        }
        let tx = tx.clone();
        let host = name.clone();
        if thread::Builder::new()
            .name("takt-ks-dns".into())
            .stack_size(512 * 1024)
            .spawn(move || {
                let _ = tx.send(resolve_host(&host));
            })
            .is_ok()
        {
            pending += 1;
        }
    }
    drop(tx);

    let deadline = Instant::now() + timeout;
    while pending > 0 {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        match rx.recv_timeout(remaining) {
            Ok(resolved) => {
                pending -= 1;
                for ip in resolved {
                    ips.insert(ip.to_string());
                }
            }
            Err(_) => break,
        }
    }
    ips
}

pub(crate) fn resolve_host_ips_with_custom(
    services: &BTreeSet<String>,
    custom_domains: &[String],
) -> BTreeSet<String> {
    let mut names: Vec<String> = hosts_for(services).into_iter().map(str::to_owned).collect();
    for dom in custom_domains {
        if !names.iter().any(|n| n.eq_ignore_ascii_case(dom)) {
            names.push(dom.clone());
        }
    }
    resolve_hosts(&names, Duration::from_secs(5))
}

/// Нормализует пользовательские домены (принимает разделение запятой, пробелами или переводами строк).
pub(crate) fn normalize_custom_domains(raw: &[String]) -> Vec<String> {
    let mut out = BTreeSet::new();
    for item in raw {
        for token in item.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
            let trimmed = token.trim().trim_start_matches("*.").trim_end_matches('.');
            if trimmed.is_empty() {
                continue;
            }
            if let Some(host) = parse_endpoint_host(trimmed)
                && !is_numeric_ip(&host)
                && is_acceptable_host(&host)
            {
                out.insert(host);
            }
        }
    }
    out.into_iter().collect()
}

/// Полный список доменных суффиксов для Split TUN (выбранные ИИ-сервисы + пользовательские домены).
pub(crate) fn all_routed_domains(
    services: &BTreeSet<String>,
    custom_domains: &[String],
) -> Vec<String> {
    let mut out = BTreeSet::new();
    for host in hosts_for(services) {
        out.insert(host.to_ascii_lowercase());
    }
    for dom in normalize_custom_domains(custom_domains) {
        out.insert(dom);
    }
    out.into_iter().collect()
}

/// Дополнительные хосты (только для резолва в `Split TUN`, не для глобальной блокировки WFP).
pub(crate) fn split_tun_extra_hosts(services: &BTreeSet<String>) -> Vec<&'static str> {
    if services.contains("Claude") {
        CLAUDE_CAPTCHA_HOSTS.to_vec()
    } else {
        Vec::new()
    }
}

/// Доменные суффиксы для `Split TUN` (`dns.rules` и `route.rules`), включая `hcaptcha.com` для Claude.
pub(crate) fn split_tun_domains(
    services: &BTreeSet<String>,
    custom_domains: &[String],
) -> Vec<String> {
    let mut out: BTreeSet<String> = all_routed_domains(services, custom_domains)
        .into_iter()
        .collect();
    if services.contains("Claude") {
        out.insert("hcaptcha.com".to_owned());
    }
    out.into_iter().collect()
}

pub(crate) fn resolve_endpoint_ips(input: &str) -> (String, BTreeSet<String>) {
    let Some(host) = parse_endpoint_host(input) else {
        return (String::new(), BTreeSet::new());
    };
    if is_numeric_ip(&host) {
        let mut set = BTreeSet::new();
        set.insert(host.clone());
        return (host, set);
    }
    let resolved = resolve_hosts(std::slice::from_ref(&host), Duration::from_secs(5));
    let ips = resolved.into_iter().filter(|s| is_numeric_ip(s)).collect();
    (host, ips)
}

pub(crate) fn probe_ipv4_for(
    among: &BTreeSet<String>,
    services: &BTreeSet<String>,
) -> Option<Ipv4Addr> {
    probe_ipv4(among, services)
}

/// Выбирает IPv4-адрес для зонда прямого соединения, пропуская IPv6 и Fake-IP (198.18.0.0/15).
pub(crate) fn probe_ipv4(
    among: &BTreeSet<String>,
    services: &BTreeSet<String>,
) -> Option<Ipv4Addr> {
    for candidate in among {
        if let Ok(v4) = candidate.parse::<Ipv4Addr>() {
            let [a, b, _, _] = v4.octets();
            if a == 198 && (b == 18 || b == 19) {
                continue;
            }
            return Some(v4);
        }
    }
    services
        .contains("Claude")
        .then_some(Ipv4Addr::new(160, 79, 104, 10))
}

/// Разбирает IPv4 или IPv4/CIDR в `(addr_host_order, mask_host_order)` для WFP `FWP_V4_ADDR_AND_MASK`.
pub(crate) fn parse_target_v4(entry: &str) -> Option<(u32, u32)> {
    let (ip_str, prefix) = match entry.split_once('/') {
        Some((ip, p)) => (ip, p.parse::<u8>().ok()?),
        None => (entry, 32),
    };
    if prefix > 32 {
        return None;
    }
    let ip: Ipv4Addr = ip_str.parse().ok()?;
    let mask = if prefix == 0 {
        0u32
    } else {
        !0u32 << (32 - prefix)
    };
    let addr = u32::from(ip) & mask;
    Some((addr, mask))
}

/// Разбирает IPv6 или IPv6/CIDR в `(addr_bytes, prefix_length)` для WFP `FWP_V6_ADDR_AND_MASK`.
pub(crate) fn parse_target_v6(entry: &str) -> Option<([u8; 16], u8)> {
    let (ip_str, prefix) = match entry.split_once('/') {
        Some((ip, p)) => (ip, p.parse::<u8>().ok()?),
        None => (entry, 128),
    };
    if prefix > 128 {
        return None;
    }
    let ip: Ipv6Addr = ip_str.parse().ok()?;
    let mut bytes = ip.octets();
    let full = usize::from(prefix / 8);
    let rem = prefix % 8;
    if full < 16 {
        if rem != 0 {
            bytes[full] &= !0u8 << (8 - rem);
            for b in &mut bytes[full + 1..] {
                *b = 0;
            }
        } else {
            for b in &mut bytes[full..] {
                *b = 0;
            }
        }
    }
    Some((bytes, prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_selection_controls_ranges() {
        let claude_key = BTreeSet::from(["Claude".to_owned()]);
        let claude = static_cidrs(&claude_key);
        assert!(claude.contains("160.79.104.0/23"));
        assert!(!claude.contains("104.16.0.0/13"));
        assert!(!claude.contains("142.250.0.0/15"));

        let claude_cf = static_cidrs_with_cf(&claude_key, true);
        assert!(claude_cf.contains("160.79.104.0/23"));
        assert!(claude_cf.contains("104.16.0.0/13"));

        let claude_hosts = hosts_for(&claude_key);
        assert!(claude_hosts.contains(&"claude.ai"));
        assert!(claude_hosts.contains(&"api.anthropic.com"));
        assert!(!claude_hosts.contains(&"accounts.google.com"));
        assert!(!claude_hosts.contains(&"hcaptcha.com"));
        assert!(split_tun_extra_hosts(&claude_key).contains(&"imgs.hcaptcha.com"));
        let split_doms = split_tun_domains(&claude_key, &[]);
        assert!(split_doms.contains(&"hcaptcha.com".to_owned()));
        assert!(split_doms.contains(&"claude.ai".to_owned()));

        let gemini = static_cidrs(&BTreeSet::from(["Gemini".to_owned()]));
        assert!(gemini.contains("142.250.0.0/15"));

        let normalized = normalize_service_keys(&[
            "claude".into(),
            "custom:my-tool".into(),
            "CUSTOM:my-tool".into(),
            "custom:../bad".into(),
            "unknown".into(),
        ]);
        assert_eq!(normalized, vec!["Claude", "custom:my-tool"]);
        assert!(gemini.contains("2001:4860::/32"));
        assert!(!gemini.contains("104.16.0.0/13"));

        assert!(static_cidrs(&BTreeSet::new()).is_empty());
        assert!(
            hosts_for(&BTreeSet::from(["Copilot".to_owned()])).contains(&"api.githubcopilot.com")
        );
    }

    #[test]
    fn copilot_ranges_exclude_shared_github_blocks() {
        for key in ["Copilot", "VSCode"] {
            let ranges = static_cidrs(&BTreeSet::from([key.to_owned()]));
            assert!(ranges.contains("140.82.112.22/32"));
            assert!(ranges.contains("20.250.119.64/32"));
            assert!(!ranges.contains("140.82.112.0/20"));
        }
    }

    #[test]
    fn parses_vpn_endpoints_and_rejects_hostile_inputs() {
        assert_eq!(
            parse_endpoint_host("203.0.113.10:443").as_deref(),
            Some("203.0.113.10")
        );
        assert_eq!(
            parse_endpoint_host("vless://uuid-1234@vpn.example.org:443?security=reality#MyVPN")
                .as_deref(),
            Some("vpn.example.org")
        );
        assert_eq!(
            parse_endpoint_host(
                "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpwYXNzd29yZA@198.51.100.42:8388#Server"
            )
            .as_deref(),
            Some("198.51.100.42")
        );
        assert_eq!(
            parse_endpoint_host("ss://YWVzLTI1Ni1nY206cGFzc0AxLjIuMy40OjQ0Mw==#name").as_deref(),
            Some("1.2.3.4")
        );
        assert_eq!(
            parse_endpoint_host("trojan://password@proxy.example.net:443").as_deref(),
            Some("proxy.example.net")
        );
        assert_eq!(
            parse_endpoint_host("   192.0.2.1   ").as_deref(),
            Some("192.0.2.1")
        );
        assert_eq!(
            parse_endpoint_host("http://203.0.113.83:2096/abc/def").as_deref(),
            Some("203.0.113.83")
        );
        assert_eq!(
            parse_endpoint_host("[2001:db8::1]:443").as_deref(),
            Some("2001:db8::1")
        );
        // VMess JSON base64: {"v":"2","add":"vpn.example.org","port":"443","id":"x"}
        let vmess =
            "vmess://eyJ2IjoiMiIsImFkZCI6InZwbi5leGFtcGxlLm9yZyIsInBvcnQiOiI0NDMiLCJpZCI6IngifQ==";
        assert_eq!(
            parse_endpoint_host(vmess).as_deref(),
            Some("vpn.example.org")
        );

        for bad in [
            "1.2.3.4 } pass out quick all #",
            "a.b\npass out all",
            "any",
            "{ 0.0.0.0/0 }",
            "0.0.0.0/0",
            "<rubilnik_ai_targets>",
            "ss://!!!!",
            "",
        ] {
            assert_eq!(parse_endpoint_host(bad), None, "accepted: {bad}");
        }
    }

    #[test]
    fn ai_hosts_cannot_be_allowlisted_as_vpn() {
        assert!(is_protected_ai_host("claude.ai"));
        assert!(is_protected_ai_host("API.Anthropic.com"));
        assert!(is_protected_ai_host("edge.chatgpt.com"));
        assert!(!is_protected_ai_host("vpn.example.org"));
        assert!(!is_protected_ai_host("notclaude.ai"));
    }

    #[test]
    fn probe_target_skips_ipv6_and_fake_ips() {
        let ips = BTreeSet::from([
            "2606:4700::1".to_owned(),
            "198.18.0.5".to_owned(),
            "198.19.3.3".to_owned(),
            "104.18.2.2".to_owned(),
        ]);
        assert_eq!(
            probe_ipv4(&ips, &BTreeSet::from(["Cursor".to_owned()])),
            Some(Ipv4Addr::new(104, 18, 2, 2))
        );
        assert_eq!(
            probe_ipv4(
                &BTreeSet::from(["198.18.0.5".to_owned()]),
                &BTreeSet::from(["Claude".to_owned()])
            ),
            Some(Ipv4Addr::new(160, 79, 104, 10))
        );
        assert_eq!(
            probe_ipv4(&BTreeSet::new(), &BTreeSet::from(["Cursor".to_owned()])),
            None
        );
    }

    #[test]
    fn slow_dns_respects_timeout() {
        let names: Vec<String> = (0..12)
            .map(|i| format!("no-such-host-{i}.invalid"))
            .collect();
        let started = Instant::now();
        let ips = resolve_hosts(&names, Duration::from_secs(2));
        assert!(ips.is_empty());
        assert!(started.elapsed() < Duration::from_secs(4));
        assert!(resolve_hosts(&[], Duration::from_secs(1)).is_empty());
        assert_eq!(
            resolve_hosts(&["203.0.113.9".to_owned()], Duration::from_secs(1)),
            BTreeSet::from(["203.0.113.9".to_owned()])
        );
    }

    #[test]
    fn cidr_parsing_computes_host_order_masks() {
        assert_eq!(
            parse_target_v4("160.79.104.0/23"),
            Some((0xA04F_6800, 0xFFFF_FE00))
        );
        assert_eq!(parse_target_v4("0.0.0.0/0"), Some((0, 0)));
        assert_eq!(parse_target_v4("1.2.3.4"), Some((0x0102_0304, 0xFFFF_FFFF)));
        assert_eq!(parse_target_v4("1.2.3.4/33"), None);

        let (v6, p) = parse_target_v6("2001:4860::/32").unwrap();
        assert_eq!(p, 32);
        assert_eq!(&v6[..4], &[0x20, 0x01, 0x48, 0x60]);
    }

    #[test]
    fn normalizes_custom_domains_and_combines_with_services() {
        let custom = normalize_custom_domains(&[
            "https://Example.Org/path, *.sub.test.dev:443\n192.168.1.1 bad".into(),
            "example.org".into(),
        ]);
        assert_eq!(custom, vec!["example.org", "sub.test.dev"]);

        let combined = all_routed_domains(&BTreeSet::from(["Claude".to_owned()]), &custom);
        assert!(combined.contains(&"claude.ai".to_owned()));
        assert!(combined.contains(&"example.org".to_owned()));
        assert!(combined.contains(&"sub.test.dev".to_owned()));
    }
}
