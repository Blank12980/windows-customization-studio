//! Разбор ссылок VPN (`vless://`, `trojan://`, `ss://`, `vmess://`, `hysteria2://`/`hy2://`),
//! WireGuard `.conf` и JSON-конфигов `sing-box` с проверкой полей.

use super::{VpnProfileMeta, VpnProtocol};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io;
use url::Url;

#[derive(Clone, Debug)]
pub(crate) enum SingBoxTarget {
    Outbound(Value),
    Endpoint(Value),
    FullConfig(Value),
}

#[derive(Clone, Debug)]
pub(crate) struct ParsedConfig {
    pub meta: VpnProfileMeta,
    pub target: SingBoxTarget,
    pub raw_secret: String,
}

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

fn has_ctrl_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn make_profile_id(seed: &str) -> String {
    let digest = Sha256::digest(seed.as_bytes());
    let mut hex = String::with_capacity(12);
    for b in &digest[..6] {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn decode_percent(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((h << 4) | l);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_base64_lossy(input: &str) -> Option<Vec<u8>> {
    let mut body = input.trim().replace('-', "+").replace('_', "/");
    body.retain(|c| !matches!(c, ' ' | '\t' | '\r' | '\n'));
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
    Some(out)
}

fn query_map(url: &Url) -> HashMap<String, String> {
    url.query_pairs()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
        .collect()
}

fn clean_host(host: &str) -> String {
    host.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase()
}

fn valid_server_host(host: &str) -> bool {
    !host.is_empty() && host.len() <= 253 && !has_ctrl_chars(host) && !host.contains(' ')
}

fn build_transport(params: &HashMap<String, String>) -> (Option<Value>, String) {
    let net = params
        .get("type")
        .or_else(|| params.get("net"))
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "tcp".into());
    match net.as_str() {
        "ws" | "websocket" => {
            let mut obj = Map::new();
            obj.insert("type".into(), json!("ws"));
            if let Some(p) = params.get("path").filter(|s| !s.is_empty()) {
                obj.insert("path".into(), json!(p));
            }
            if let Some(h) = params.get("host").filter(|s| !s.is_empty()) {
                obj.insert("headers".into(), json!({ "Host": h }));
            }
            (Some(Value::Object(obj)), "ws".into())
        }
        "grpc" => {
            let mut obj = Map::new();
            obj.insert("type".into(), json!("grpc"));
            if let Some(sn) = params
                .get("servicename")
                .or_else(|| params.get("path"))
                .filter(|s| !s.is_empty())
            {
                obj.insert("service_name".into(), json!(sn));
            }
            (Some(Value::Object(obj)), "grpc".into())
        }
        "httpupgrade" => {
            let mut obj = Map::new();
            obj.insert("type".into(), json!("httpupgrade"));
            if let Some(p) = params.get("path").filter(|s| !s.is_empty()) {
                obj.insert("path".into(), json!(p));
            }
            if let Some(h) = params.get("host").filter(|s| !s.is_empty()) {
                obj.insert("host".into(), json!(h));
            }
            (Some(Value::Object(obj)), "httpupgrade".into())
        }
        _ => (None, "tcp".into()),
    }
}

fn build_tls(
    params: &HashMap<String, String>,
    server: &str,
    default_tls: bool,
) -> io::Result<(Option<Value>, String)> {
    let sec = params
        .get("security")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| {
            if default_tls {
                "tls".into()
            } else {
                "none".into()
            }
        });
    if sec.is_empty() || sec == "none" {
        return Ok((None, "none".into()));
    }
    let sni = params
        .get("sni")
        .or_else(|| params.get("peer"))
        .filter(|s| !s.is_empty())
        .map(|s| s.to_owned())
        .unwrap_or_else(|| server.to_owned());
    let mut tls = Map::new();
    tls.insert("enabled".into(), json!(true));
    tls.insert("server_name".into(), json!(sni));

    if let Some(alpn) = params.get("alpn").filter(|s| !s.is_empty()) {
        let list: Vec<&str> = alpn
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if !list.is_empty() {
            tls.insert("alpn".into(), json!(list));
        }
    }

    if let Some(insecure) = params
        .get("insecure")
        .or_else(|| params.get("allowinsecure"))
        && matches!(insecure.as_str(), "1" | "true")
    {
        tls.insert("insecure".into(), json!(true));
    }

    let fp = params
        .get("fp")
        .filter(|s| !s.is_empty())
        .map(String::as_str);

    if sec == "reality" {
        let pbk = params
            .get("pbk")
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| bad("В ссылке REALITY отсутствует параметр pbk (public_key)."))?;
        let sid = params.get("sid").cloned().unwrap_or_default();
        tls.insert(
            "utls".into(),
            json!({
                "enabled": true,
                "fingerprint": fp.unwrap_or("chrome")
            }),
        );
        tls.insert(
            "reality".into(),
            json!({
                "enabled": true,
                "public_key": pbk.trim(),
                "short_id": sid.trim()
            }),
        );
        Ok((Some(Value::Object(tls)), "reality".into()))
    } else {
        if let Some(fingerprint) = fp {
            tls.insert(
                "utls".into(),
                json!({
                    "enabled": true,
                    "fingerprint": fingerprint
                }),
            );
        }
        Ok((Some(Value::Object(tls)), "tls".into()))
    }
}

fn name_from_fragment(url: &Url, fallback: &str) -> String {
    url.fragment()
        .map(decode_percent)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && !has_ctrl_chars(s))
        .unwrap_or_else(|| fallback.to_owned())
}

fn parse_vless(raw: &str, name_override: Option<&str>) -> io::Result<ParsedConfig> {
    let url = Url::parse(raw).map_err(|_| bad("Некорректная ссылка vless://."))?;
    let uuid = decode_percent(url.username());
    if uuid.trim().is_empty() || has_ctrl_chars(&uuid) {
        return Err(bad("В ссылке vless:// не указан UUID."));
    }
    let server = clean_host(url.host_str().ok_or_else(|| bad("В vless:// нет хоста."))?);
    if !valid_server_host(&server) {
        return Err(bad("Недопустимый адрес сервера в vless://."));
    }
    let port = url
        .port()
        .filter(|&p| p != 0)
        .ok_or_else(|| bad("В ссылке vless:// не указан корректный порт."))?;
    let params = query_map(&url);
    let (tls, security) = build_tls(&params, &server, false)?;
    let (transport, transport_label) = build_transport(&params);

    let mut obj = Map::new();
    obj.insert("type".into(), json!("vless"));
    obj.insert("tag".into(), json!("proxy"));
    obj.insert("server".into(), json!(server));
    obj.insert("server_port".into(), json!(port));
    obj.insert("uuid".into(), json!(uuid.trim()));
    obj.insert("packet_encoding".into(), json!("xudp"));
    if let Some(flow) = params.get("flow").filter(|s| !s.trim().is_empty()) {
        obj.insert("flow".into(), json!(flow.trim()));
    }
    if let Some(t) = tls {
        obj.insert("tls".into(), t);
    }
    if let Some(tr) = transport {
        obj.insert("transport".into(), tr);
    }

    let name = name_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| name_from_fragment(&url, &format!("VLESS {server}:{port}")));
    Ok(ParsedConfig {
        meta: VpnProfileMeta {
            id: make_profile_id(&format!("vless:{server}:{port}:{uuid}:{security}")),
            name,
            protocol: VpnProtocol::Vless,
            server,
            port,
            security,
            transport: transport_label,
            last_ping_ms: None,
        },
        target: SingBoxTarget::Outbound(Value::Object(obj)),
        raw_secret: raw.trim().to_owned(),
    })
}

fn parse_trojan(raw: &str, name_override: Option<&str>) -> io::Result<ParsedConfig> {
    let url = Url::parse(raw).map_err(|_| bad("Некорректная ссылка trojan://."))?;
    let password = decode_percent(url.username());
    if password.is_empty() || has_ctrl_chars(&password) {
        return Err(bad("В ссылке trojan:// не указан пароль."));
    }
    let server = clean_host(
        url.host_str()
            .ok_or_else(|| bad("В trojan:// нет хоста."))?,
    );
    if !valid_server_host(&server) {
        return Err(bad("Недопустимый адрес сервера в trojan://."));
    }
    let port = url
        .port()
        .filter(|&p| p != 0)
        .ok_or_else(|| bad("В ссылке trojan:// не указан корректный порт."))?;
    let params = query_map(&url);
    let (tls, security) = build_tls(&params, &server, true)?;
    let (transport, transport_label) = build_transport(&params);

    let mut obj = Map::new();
    obj.insert("type".into(), json!("trojan"));
    obj.insert("tag".into(), json!("proxy"));
    obj.insert("server".into(), json!(server));
    obj.insert("server_port".into(), json!(port));
    obj.insert("password".into(), json!(password));
    if let Some(t) = tls {
        obj.insert("tls".into(), t);
    }
    if let Some(tr) = transport {
        obj.insert("transport".into(), tr);
    }

    let name = name_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| name_from_fragment(&url, &format!("Trojan {server}:{port}")));
    Ok(ParsedConfig {
        meta: VpnProfileMeta {
            id: make_profile_id(&format!("trojan:{server}:{port}:{password}")),
            name,
            protocol: VpnProtocol::Trojan,
            server,
            port,
            security,
            transport: transport_label,
            last_ping_ms: None,
        },
        target: SingBoxTarget::Outbound(Value::Object(obj)),
        raw_secret: raw.trim().to_owned(),
    })
}

fn split_host_port(authority: &str) -> io::Result<(String, u16)> {
    let trimmed = authority.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| bad("Некорректный IPv6-адрес сервера."))?;
        let port_str = after
            .strip_prefix(':')
            .ok_or_else(|| bad("Не указан порт после IPv6-адреса."))?;
        let port = port_str
            .parse::<u16>()
            .ok()
            .filter(|&p| p != 0)
            .ok_or_else(|| bad("Некорректный порт сервера."))?;
        Ok((clean_host(host), port))
    } else {
        let (host, port_str) = trimmed
            .rsplit_once(':')
            .ok_or_else(|| bad("Адрес сервера должен быть в формате хост:порт."))?;
        let port = port_str
            .parse::<u16>()
            .ok()
            .filter(|&p| p != 0)
            .ok_or_else(|| bad("Некорректный порт сервера."))?;
        let host = clean_host(host);
        if !valid_server_host(&host) {
            return Err(bad("Недопустимый адрес сервера."));
        }
        Ok((host, port))
    }
}

fn parse_shadowsocks(raw: &str, name_override: Option<&str>) -> io::Result<ParsedConfig> {
    let rest = raw
        .strip_prefix("ss://")
        .or_else(|| raw.strip_prefix("SS://"))
        .ok_or_else(|| bad("Некорректная ссылка ss://."))?;
    let (body_no_frag, frag) = match rest.split_once('#') {
        Some((h, f)) => (h, Some(decode_percent(f).trim().to_owned())),
        None => (rest, None),
    };
    let (body, _) = body_no_frag.split_once('?').unwrap_or((body_no_frag, ""));

    let (method, password, server, port) = if let Some((userinfo, hostport)) = body.rsplit_once('@')
    {
        let (srv, p) = split_host_port(hostport)?;
        let decoded = decode_percent(userinfo);
        let (m, pw) = if let Some(pair) = decoded.split_once(':') {
            (pair.0.to_owned(), pair.1.to_owned())
        } else {
            let bytes = decode_base64_lossy(&decoded)
                .ok_or_else(|| bad("Не удалось декодировать метод/пароль Shadowsocks."))?;
            let text =
                String::from_utf8(bytes).map_err(|_| bad("Некорректная кодировка Shadowsocks."))?;
            let (m, pw) = text
                .split_once(':')
                .ok_or_else(|| bad("Некорректный формат метода и пароля Shadowsocks."))?;
            (m.to_owned(), pw.to_owned())
        };
        (m, pw, srv, p)
    } else {
        let bytes = decode_base64_lossy(body)
            .ok_or_else(|| bad("Не удалось декодировать legacy-ссылку ss://."))?;
        let text = String::from_utf8(bytes).map_err(|_| bad("Некорректная кодировка ss://."))?;
        let (creds, hostport) = text
            .rsplit_once('@')
            .ok_or_else(|| bad("В ссылке ss:// отсутствует разделитель @."))?;
        let (m, pw) = creds
            .split_once(':')
            .ok_or_else(|| bad("В ссылке ss:// отсутствует метод шифрования."))?;
        let (srv, p) = split_host_port(hostport)?;
        (m.to_owned(), pw.to_owned(), srv, p)
    };

    if method.trim().is_empty() || password.is_empty() {
        return Err(bad("В ссылке ss:// не указаны метод или пароль."));
    }
    let outbound = json!({
        "type": "shadowsocks",
        "tag": "proxy",
        "server": server,
        "server_port": port,
        "method": method.trim(),
        "password": password,
    });
    let name = name_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| frag.filter(|s| !s.is_empty() && !has_ctrl_chars(s)))
        .unwrap_or_else(|| format!("SS {server}:{port}"));
    Ok(ParsedConfig {
        meta: VpnProfileMeta {
            id: make_profile_id(&format!("ss:{server}:{port}:{method}")),
            name,
            protocol: VpnProtocol::Shadowsocks,
            server,
            port,
            security: method,
            transport: "tcp/udp".into(),
            last_ping_ms: None,
        },
        target: SingBoxTarget::Outbound(outbound),
        raw_secret: raw.trim().to_owned(),
    })
}

fn parse_vmess(raw: &str, name_override: Option<&str>) -> io::Result<ParsedConfig> {
    let body = raw
        .strip_prefix("vmess://")
        .or_else(|| raw.strip_prefix("VMESS://"))
        .ok_or_else(|| bad("Некорректная ссылка vmess://."))?;
    let (body, _) = body.split_once('#').unwrap_or((body, ""));
    let bytes = decode_base64_lossy(body)
        .ok_or_else(|| bad("Не удалось декодировать base64 ссылки vmess://."))?;
    let obj: Value = serde_json::from_slice(&bytes)
        .map_err(|_| bad("Некорректный JSON внутри ссылки vmess://."))?;
    let map = obj
        .as_object()
        .ok_or_else(|| bad("Ожидался JSON-объект внутри ссылки vmess://."))?;

    let server = map
        .get("add")
        .and_then(Value::as_str)
        .map(clean_host)
        .filter(|s| valid_server_host(s))
        .ok_or_else(|| bad("В vmess:// отсутствует корректное поле add."))?;
    let port = match map.get("port") {
        Some(Value::Number(n)) => n.as_u64().and_then(|v| u16::try_from(v).ok()),
        Some(Value::String(s)) => s.trim().parse::<u16>().ok(),
        _ => None,
    }
    .filter(|&p| p != 0)
    .ok_or_else(|| bad("В vmess:// отсутствует корректный порт."))?;
    let uuid = map
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| bad("В vmess:// отсутствует поле id (UUID)."))?;
    let alter_id = match map.get("aid") {
        Some(Value::Number(n)) => n.as_u64().unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse::<u64>().unwrap_or(0),
        _ => 0,
    };
    let security = map
        .get("scy")
        .or_else(|| map.get("security"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("auto");

    let mut params = HashMap::new();
    if let Some(net) = map.get("net").and_then(Value::as_str) {
        params.insert("type".into(), net.to_owned());
    }
    if let Some(path) = map.get("path").and_then(Value::as_str) {
        params.insert("path".into(), path.to_owned());
    }
    if let Some(host) = map.get("host").and_then(Value::as_str) {
        params.insert("host".into(), host.to_owned());
    }
    if let Some(sni) = map.get("sni").and_then(Value::as_str) {
        params.insert("sni".into(), sni.to_owned());
    }
    let tls_on = map
        .get("tls")
        .and_then(Value::as_str)
        .is_some_and(|t| t.eq_ignore_ascii_case("tls"));
    if tls_on {
        params.insert("security".into(), "tls".into());
    }

    let (tls, sec_label) = build_tls(&params, &server, false)?;
    let (transport, transport_label) = build_transport(&params);

    let mut out = Map::new();
    out.insert("type".into(), json!("vmess"));
    out.insert("tag".into(), json!("proxy"));
    out.insert("server".into(), json!(server));
    out.insert("server_port".into(), json!(port));
    out.insert("uuid".into(), json!(uuid));
    out.insert("alter_id".into(), json!(alter_id));
    out.insert("security".into(), json!(security));
    out.insert("packet_encoding".into(), json!("xudp"));
    if let Some(t) = tls {
        out.insert("tls".into(), t);
    }
    if let Some(tr) = transport {
        out.insert("transport".into(), tr);
    }

    let ps = map
        .get("ps")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !has_ctrl_chars(s))
        .map(str::to_owned);
    let name = name_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or(ps)
        .unwrap_or_else(|| format!("VMess {server}:{port}"));
    Ok(ParsedConfig {
        meta: VpnProfileMeta {
            id: make_profile_id(&format!("vmess:{server}:{port}:{uuid}")),
            name,
            protocol: VpnProtocol::Vmess,
            server,
            port,
            security: sec_label,
            transport: transport_label,
            last_ping_ms: None,
        },
        target: SingBoxTarget::Outbound(Value::Object(out)),
        raw_secret: raw.trim().to_owned(),
    })
}

fn parse_hysteria2(raw: &str, name_override: Option<&str>) -> io::Result<ParsedConfig> {
    let url = Url::parse(raw).map_err(|_| bad("Некорректная ссылка hysteria2://."))?;
    let password = decode_percent(url.username());
    let auth = if password.is_empty() {
        url.password().map(decode_percent).unwrap_or_default()
    } else {
        password
    };
    if auth.is_empty() || has_ctrl_chars(&auth) {
        return Err(bad("В ссылке hysteria2:// не указан пароль."));
    }
    let server = clean_host(
        url.host_str()
            .ok_or_else(|| bad("В hysteria2:// нет хоста."))?,
    );
    if !valid_server_host(&server) {
        return Err(bad("Недопустимый адрес сервера в hysteria2://."));
    }
    let port = url.port().unwrap_or(443);
    if port == 0 {
        return Err(bad("Некорректный порт в hysteria2://."));
    }
    let params = query_map(&url);
    let sni = params
        .get("sni")
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| server.clone());
    let mut tls = Map::new();
    tls.insert("enabled".into(), json!(true));
    tls.insert("server_name".into(), json!(sni));
    if let Some(insecure) = params.get("insecure")
        && matches!(insecure.as_str(), "1" | "true")
    {
        tls.insert("insecure".into(), json!(true));
    }
    let mut obj = Map::new();
    obj.insert("type".into(), json!("hysteria2"));
    obj.insert("tag".into(), json!("proxy"));
    obj.insert("server".into(), json!(server));
    obj.insert("server_port".into(), json!(port));
    obj.insert("password".into(), json!(auth));
    obj.insert("tls".into(), Value::Object(tls));
    if let (Some(obfs), Some(obfs_pw)) = (params.get("obfs"), params.get("obfs-password"))
        && !obfs.trim().is_empty()
    {
        obj.insert(
            "obfs".into(),
            json!({
                "type": obfs.trim(),
                "password": obfs_pw,
            }),
        );
    }

    let name = name_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| name_from_fragment(&url, &format!("Hysteria2 {server}:{port}")));
    Ok(ParsedConfig {
        meta: VpnProfileMeta {
            id: make_profile_id(&format!("hy2:{server}:{port}:{auth}")),
            name,
            protocol: VpnProtocol::Hysteria2,
            server,
            port,
            security: "tls".into(),
            transport: "quic".into(),
            last_ping_ms: None,
        },
        target: SingBoxTarget::Outbound(Value::Object(obj)),
        raw_secret: raw.trim().to_owned(),
    })
}

fn parse_wireguard(raw: &str, name_override: Option<&str>) -> io::Result<ParsedConfig> {
    let mut section = "";
    let mut private_key = None;
    let mut addresses: Vec<String> = Vec::new();
    let mut mtu: Option<u32> = None;

    let mut public_key = None;
    let mut preshared_key = None;
    let mut endpoint = None;
    let mut allowed_ips: Vec<String> = Vec::new();
    let mut keepalive: Option<u32> = None;

    for line in raw.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let lower = trimmed.to_ascii_lowercase();
            section = if lower == "[interface]" {
                "interface"
            } else if lower == "[peer]" {
                "peer"
            } else {
                ""
            };
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match (section, key.as_str()) {
            ("interface", "privatekey") => private_key = Some(val.to_owned()),
            ("interface", "address") => {
                addresses.extend(
                    val.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned),
                );
            }
            ("interface", "mtu") => mtu = val.parse::<u32>().ok(),
            ("peer", "publickey") => public_key = Some(val.to_owned()),
            ("peer", "presharedkey") => preshared_key = Some(val.to_owned()),
            ("peer", "endpoint") => endpoint = Some(val.to_owned()),
            ("peer", "allowedips") => {
                allowed_ips.extend(
                    val.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned),
                );
            }
            ("peer", "persistentkeepalive") => keepalive = val.parse::<u32>().ok(),
            _ => {}
        }
    }

    let private_key = private_key
        .filter(|s| !s.is_empty())
        .ok_or_else(|| bad("В конфиге WireGuard отсутствует PrivateKey."))?;
    let public_key = public_key
        .filter(|s| !s.is_empty())
        .ok_or_else(|| bad("В конфиге WireGuard отсутствует PublicKey."))?;
    let endpoint = endpoint
        .filter(|s| !s.is_empty())
        .ok_or_else(|| bad("В конфиге WireGuard отсутствует Endpoint."))?;
    let (server, port) = split_host_port(&endpoint)?;
    if addresses.is_empty() {
        return Err(bad("В конфиге WireGuard отсутствует Address."));
    }
    if allowed_ips.is_empty() {
        allowed_ips = vec!["0.0.0.0/0".into(), "::/0".into()];
    }

    let mut peer = Map::new();
    peer.insert("address".into(), json!(server));
    peer.insert("port".into(), json!(port));
    peer.insert("public_key".into(), json!(public_key));
    if let Some(psk) = preshared_key.filter(|s| !s.is_empty()) {
        peer.insert("pre_shared_key".into(), json!(psk));
    }
    peer.insert("allowed_ips".into(), json!(allowed_ips));
    if let Some(ka) = keepalive.filter(|&k| k > 0) {
        peer.insert("persistent_keepalive_interval".into(), json!(ka));
    }

    let mut ep = Map::new();
    ep.insert("type".into(), json!("wireguard"));
    ep.insert("tag".into(), json!("proxy"));
    ep.insert("system".into(), json!(false));
    ep.insert("address".into(), json!(addresses));
    ep.insert("private_key".into(), json!(private_key));
    ep.insert("peers".into(), json!([Value::Object(peer)]));
    if let Some(m) = mtu.filter(|&v| (576..=9000).contains(&v)) {
        ep.insert("mtu".into(), json!(m));
    }

    let name = name_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("WireGuard {server}:{port}"));
    Ok(ParsedConfig {
        meta: VpnProfileMeta {
            id: make_profile_id(&format!("wg:{server}:{port}:{public_key}")),
            name,
            protocol: VpnProtocol::WireGuard,
            server,
            port,
            security: "noise".into(),
            transport: "udp".into(),
            last_ping_ms: None,
        },
        target: SingBoxTarget::Endpoint(Value::Object(ep)),
        raw_secret: raw.trim().to_owned(),
    })
}

fn parse_singbox_json(raw: &str, name_override: Option<&str>) -> io::Result<ParsedConfig> {
    let val: Value = serde_json::from_str(raw.trim_start_matches('\u{feff}'))
        .map_err(|_| bad("Некорректный JSON конфигурации sing-box."))?;
    let map = val
        .as_object()
        .ok_or_else(|| bad("Ожидался JSON-объект sing-box."))?;

    let is_full = map.contains_key("inbounds")
        || map.contains_key("outbounds")
        || map.contains_key("route")
        || map.contains_key("endpoints");

    let (target, server, port, label) = if is_full {
        let extracted_ep = map
            .get("endpoints")
            .and_then(Value::as_array)
            .and_then(|arr| arr.iter().find(|e| e.get("type").is_some()));
        let extracted_ob = map
            .get("outbounds")
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter().find(|o| {
                    o.get("type").and_then(Value::as_str).is_some_and(|t| {
                        !matches!(t, "direct" | "block" | "dns" | "selector" | "urltest")
                    })
                })
            });
        if let Some(ep) = extracted_ep.cloned() {
            let mut m = ep.as_object().cloned().unwrap_or_default();
            m.insert("tag".into(), json!("proxy"));
            let (srv, p) = extract_peer_host_port(&m);
            let lbl = m
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("endpoint")
                .to_owned();
            (SingBoxTarget::Endpoint(Value::Object(m)), srv, p, lbl)
        } else if let Some(ob) = extracted_ob.cloned() {
            let mut m = ob.as_object().cloned().unwrap_or_default();
            m.insert("tag".into(), json!("proxy"));
            let srv = m
                .get("server")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_owned();
            let p = m
                .get("server_port")
                .and_then(Value::as_u64)
                .and_then(|v| u16::try_from(v).ok())
                .unwrap_or(443);
            let lbl = m
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("json")
                .to_owned();
            (SingBoxTarget::Outbound(Value::Object(m)), srv, p, lbl)
        } else {
            (
                SingBoxTarget::FullConfig(val.clone()),
                "custom".into(),
                443,
                "full-config".into(),
            )
        }
    } else {
        let mut m = map.clone();
        let kind = m
            .get("type")
            .and_then(Value::as_str)
            .ok_or_else(|| bad("В JSON-объекте sing-box отсутствует поле type."))?
            .to_owned();
        m.insert("tag".into(), json!("proxy"));
        if kind.eq_ignore_ascii_case("wireguard") {
            let (srv, p) = extract_peer_host_port(&m);
            (SingBoxTarget::Endpoint(Value::Object(m)), srv, p, kind)
        } else {
            let srv = m
                .get("server")
                .and_then(Value::as_str)
                .unwrap_or("custom")
                .to_owned();
            let p = m
                .get("server_port")
                .and_then(Value::as_u64)
                .and_then(|v| u16::try_from(v).ok())
                .unwrap_or(443);
            (SingBoxTarget::Outbound(Value::Object(m)), srv, p, kind)
        }
    };

    let name = name_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("JSON {label} {server}:{port}"));
    Ok(ParsedConfig {
        meta: VpnProfileMeta {
            id: make_profile_id(&format!("json:{raw}")),
            name,
            protocol: VpnProtocol::SingBoxJson,
            server,
            port,
            security: label,
            transport: "custom".into(),
            last_ping_ms: None,
        },
        target,
        raw_secret: raw.trim().to_owned(),
    })
}

fn extract_peer_host_port(map: &Map<String, Value>) -> (String, u16) {
    if let Some(peer) = map
        .get("peers")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
    {
        let srv = peer
            .get("address")
            .or_else(|| peer.get("server"))
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned();
        let port = peer
            .get("port")
            .or_else(|| peer.get("server_port"))
            .and_then(Value::as_u64)
            .and_then(|v| u16::try_from(v).ok())
            .unwrap_or(51820);
        return (srv, port);
    }
    let srv = map
        .get("server")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let port = map
        .get("server_port")
        .and_then(Value::as_u64)
        .and_then(|v| u16::try_from(v).ok())
        .unwrap_or(51820);
    (srv, port)
}

fn build_socks_config(
    raw: &str,
    host: &str,
    port: u16,
    username: Option<String>,
    password: Option<String>,
    name_override: Option<&str>,
    fragment: Option<&str>,
) -> io::Result<ParsedConfig> {
    if !valid_server_host(host) {
        return Err(bad("Некорректный адрес SOCKS5-сервера."));
    }
    if port == 0 {
        return Err(bad("Укажите порт SOCKS5-сервера (1–65535)."));
    }
    let mut ob = Map::new();
    ob.insert("type".into(), json!("socks"));
    ob.insert("tag".into(), json!("proxy"));
    ob.insert("server".into(), json!(host));
    ob.insert("server_port".into(), json!(port));
    ob.insert("version".into(), json!("5"));
    let has_auth = username.as_deref().is_some_and(|u| !u.is_empty());
    if let Some(u) = username.filter(|s| !s.is_empty()) {
        ob.insert("username".into(), json!(u));
    }
    if let Some(p) = password.filter(|s| !s.is_empty()) {
        ob.insert("password".into(), json!(p));
    }
    let name = name_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            fragment
                .map(decode_percent)
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| format!("SOCKS5 {host}:{port}"));
    Ok(ParsedConfig {
        meta: VpnProfileMeta {
            id: make_profile_id(&format!("socks5:{host}:{port}:{raw}")),
            name,
            protocol: VpnProtocol::Socks5,
            server: host.to_owned(),
            port,
            security: if has_auth { "auth" } else { "none" }.into(),
            transport: "tcp+udp".into(),
            last_ping_ms: None,
        },
        target: SingBoxTarget::Outbound(Value::Object(ob)),
        raw_secret: raw.trim().to_owned(),
    })
}

fn parse_socks(raw: &str, name_override: Option<&str>) -> io::Result<ParsedConfig> {
    let lower = raw.to_ascii_lowercase();
    let normalized = if lower.starts_with("socks5h://") {
        format!("socks5://{}", &raw["socks5h://".len()..])
    } else if lower.starts_with("socks://") {
        format!("socks5://{}", &raw["socks://".len()..])
    } else {
        raw.to_owned()
    };
    let url = Url::parse(&normalized).map_err(|_| bad("Некорректная ссылка socks5://."))?;
    let host = clean_host(
        url.host_str()
            .ok_or_else(|| bad("В ссылке socks5:// отсутствует адрес сервера."))?,
    );
    let port = url
        .port()
        .ok_or_else(|| bad("В ссылке socks5:// отсутствует порт сервера."))?;
    let user = (!url.username().is_empty()).then(|| decode_percent(url.username()));
    let pass = url.password().map(decode_percent);
    build_socks_config(raw, &host, port, user, pass, name_override, url.fragment())
}

fn parse_http_proxy(raw: &str, name_override: Option<&str>) -> io::Result<ParsedConfig> {
    let url = Url::parse(raw).map_err(|_| bad("Некорректная ссылка http:// или https://."))?;
    let is_https = url.scheme().eq_ignore_ascii_case("https");
    let host = clean_host(
        url.host_str()
            .ok_or_else(|| bad("В ссылке прокси отсутствует адрес сервера."))?,
    );
    if !valid_server_host(&host) {
        return Err(bad("Некорректный адрес HTTP-прокси."));
    }
    let port = url
        .port_or_known_default()
        .ok_or_else(|| bad("В ссылке прокси отсутствует порт сервера."))?;
    let user = (!url.username().is_empty()).then(|| decode_percent(url.username()));
    let pass = url.password().map(decode_percent);
    let has_auth = user.as_deref().is_some_and(|u| !u.is_empty());

    let mut ob = Map::new();
    ob.insert("type".into(), json!("http"));
    ob.insert("tag".into(), json!("proxy"));
    ob.insert("server".into(), json!(host));
    ob.insert("server_port".into(), json!(port));
    if let Some(u) = user.filter(|s| !s.is_empty()) {
        ob.insert("username".into(), json!(u));
    }
    if let Some(p) = pass.filter(|s| !s.is_empty()) {
        ob.insert("password".into(), json!(p));
    }
    if is_https {
        ob.insert(
            "tls".into(),
            json!({ "enabled": true, "server_name": host }),
        );
    }
    let name = name_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            url.fragment()
                .map(decode_percent)
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| format!("{} {host}:{port}", if is_https { "HTTPS" } else { "HTTP" }));
    let security = if is_https {
        "tls"
    } else if has_auth {
        "auth"
    } else {
        "none"
    };
    Ok(ParsedConfig {
        meta: VpnProfileMeta {
            id: make_profile_id(&format!("http:{is_https}:{host}:{port}:{raw}")),
            name,
            protocol: VpnProtocol::Http,
            server: host,
            port,
            security: security.into(),
            transport: "http".into(),
            last_ping_ms: None,
        },
        target: SingBoxTarget::Outbound(Value::Object(ob)),
        raw_secret: raw.trim().to_owned(),
    })
}

fn parse_colon_proxy(raw: &str, name_override: Option<&str>) -> Option<io::Result<ParsedConfig>> {
    if raw.contains("://") || raw.contains(' ') || raw.contains('\t') || raw.contains('\n') {
        return None;
    }
    let parts: Vec<&str> = raw.split(':').collect();
    if parts.len() != 4 {
        return None;
    }
    let host = clean_host(parts[0]);
    if !valid_server_host(&host) {
        return None;
    }
    let port = parts[1].parse::<u16>().ok()?;
    if port == 0 || parts[2].is_empty() || parts[3].is_empty() {
        return None;
    }
    Some(build_socks_config(
        raw,
        &host,
        port,
        Some(parts[2].to_owned()),
        Some(parts[3].to_owned()),
        name_override,
        None,
    ))
}

pub(crate) fn parse_single(raw: &str, name_override: Option<&str>) -> io::Result<ParsedConfig> {
    let trimmed = raw.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() {
        return Err(bad(
            "Введите ссылку VPN/прокси, конфиг WireGuard или JSON sing-box.",
        ));
    }
    if trimmed.len() > 256 * 1024 {
        return Err(bad("Размер конфига VPN превышает 256 КиБ."));
    }
    if trimmed.starts_with('{') {
        return parse_singbox_json(trimmed, name_override);
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("[interface]") && lower.contains("[peer]") {
        return parse_wireguard(trimmed, name_override);
    }
    if lower.starts_with("vless://") {
        return parse_vless(trimmed, name_override);
    }
    if lower.starts_with("trojan://") {
        return parse_trojan(trimmed, name_override);
    }
    if lower.starts_with("ss://") {
        return parse_shadowsocks(trimmed, name_override);
    }
    if lower.starts_with("vmess://") {
        return parse_vmess(trimmed, name_override);
    }
    if lower.starts_with("hysteria2://") || lower.starts_with("hy2://") {
        return parse_hysteria2(trimmed, name_override);
    }
    if lower.starts_with("socks5://")
        || lower.starts_with("socks5h://")
        || lower.starts_with("socks://")
    {
        return parse_socks(trimmed, name_override);
    }
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return parse_http_proxy(trimmed, name_override);
    }
    if let Some(res) = parse_colon_proxy(trimmed, name_override) {
        return res;
    }
    Err(bad(
        "Неподдерживаемый формат. Используйте vless://, trojan://, ss://, vmess://, hysteria2://, socks5://, http://, https://, host:port:user:pass, WireGuard .conf или JSON sing-box.",
    ))
}

/// Разбирает либо один многострочный конфиг (WireGuard / JSON), либо несколько ссылок по строкам.
pub(crate) fn parse_batch(raw: &str, name_override: Option<&str>) -> Vec<io::Result<ParsedConfig>> {
    let trimmed = raw.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() {
        return vec![Err(bad(
            "Введите ссылку VPN, конфиг WireGuard или JSON sing-box.",
        ))];
    }
    let lower = trimmed.to_ascii_lowercase();
    if trimmed.starts_with('{') || (lower.contains("[interface]") && lower.contains("[peer]")) {
        return vec![parse_single(trimmed, name_override)];
    }
    let lines: Vec<&str> = trimmed
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    let single = lines.len() == 1;
    lines
        .into_iter()
        .map(|line| parse_single(line, single.then_some(name_override).flatten()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vless_reality_vision_link() {
        let link = "vless://11111111-2222-3333-4444-555555555555@vpn.example.org:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.cloudflare.com&fp=chrome&pbk=PUBKEY123&sid=abcd12&type=tcp#Helsinki%20Node";
        let parsed = parse_single(link, None).unwrap();
        assert_eq!(parsed.meta.protocol, VpnProtocol::Vless);
        assert_eq!(parsed.meta.name, "Helsinki Node");
        assert_eq!(parsed.meta.server, "vpn.example.org");
        assert_eq!(parsed.meta.port, 443);
        assert_eq!(parsed.meta.security, "reality");
        if let SingBoxTarget::Outbound(v) = parsed.target {
            assert_eq!(v["type"], "vless");
            assert_eq!(v["flow"], "xtls-rprx-vision");
            assert_eq!(v["tls"]["reality"]["public_key"], "PUBKEY123");
            assert_eq!(v["tls"]["reality"]["short_id"], "abcd12");
            assert_eq!(v["tls"]["utls"]["fingerprint"], "chrome");
        } else {
            panic!("expected Outbound");
        }
    }

    #[test]
    fn parses_trojan_ss_vmess_hy2_and_wireguard() {
        let tr = parse_single(
            "trojan://secret@tr.example.org:8443?sni=cdn.example.org&type=ws&path=/ws#TR",
            None,
        )
        .unwrap();
        assert_eq!(tr.meta.protocol, VpnProtocol::Trojan);
        assert_eq!(tr.meta.transport, "ws");

        let ss = parse_single("ss://YWVzLTI1Ni1nY206cGFzcw@203.0.113.10:8388#SS1", None).unwrap();
        assert_eq!(ss.meta.protocol, VpnProtocol::Shadowsocks);
        assert_eq!(ss.meta.server, "203.0.113.10");

        let ss_legacy = parse_single(
            "ss://YWVzLTI1Ni1nY206cGFzc0AxOTguNTEuMTAwLjI6NDQz#SSL",
            None,
        )
        .unwrap();
        assert_eq!(ss_legacy.meta.server, "198.51.100.2");
        assert_eq!(ss_legacy.meta.port, 443);

        // {"v":"2","ps":"VM1","add":"vm.example.org","port":"443","id":"abcd","aid":"0","net":"ws","path":"/p","tls":"tls"}
        let vmess = parse_single(
            "vmess://eyJ2IjoiMiIsInBzIjoiVk0xIiwiYWRkIjoidm0uZXhhbXBsZS5vcmciLCJwb3J0IjoiNDQzIiwiaWQiOiJhYmNkIiwiYWlkIjoiMCIsIm5ldCI6IndzIiwicGF0aCI6Ii9wIiwidGxzIjoidGxzIn0=",
            None,
        )
        .unwrap();
        assert_eq!(vmess.meta.protocol, VpnProtocol::Vmess);
        assert_eq!(vmess.meta.name, "VM1");

        let hy2 = parse_single(
            "hy2://pw@hy.example.org:443?sni=hy.example.org&obfs=salamander&obfs-password=opw#HY",
            None,
        )
        .unwrap();
        assert_eq!(hy2.meta.protocol, VpnProtocol::Hysteria2);

        let wg_conf = "[Interface]\nPrivateKey = priv==\nAddress = 10.0.0.2/32\nMTU = 1420\n\n[Peer]\nPublicKey = pub==\nEndpoint = 198.51.100.9:51820\nAllowedIPs = 0.0.0.0/0, ::/0\n";
        let wg = parse_single(wg_conf, Some("Home WG")).unwrap();
        assert_eq!(wg.meta.protocol, VpnProtocol::WireGuard);
        assert_eq!(wg.meta.name, "Home WG");
        assert!(matches!(wg.target, SingBoxTarget::Endpoint(_)));
    }

    #[test]
    fn parses_batch_and_rejects_broken_inputs() {
        let batch = parse_batch(
            "vless://u@a.example.org:443?security=tls#A\n\n# comment\ntrojan://p@b.example.org:443#B",
            None,
        );
        assert_eq!(batch.len(), 2);
        assert!(batch[0].is_ok() && batch[1].is_ok());

        assert!(parse_single("vless://u@a.example.org:443?security=reality#NoPbk", None).is_err());
        assert!(parse_single("ftp://not-a-vpn.example.org", None).is_err());
        assert!(parse_single("", None).is_err());
    }

    #[test]
    fn parses_socks5_http_https_and_colon_proxies() {
        let s5 = parse_single("socks5://user:p%40ss@1.2.3.4:1080#USA%20Node", None).unwrap();
        assert_eq!(s5.meta.protocol, VpnProtocol::Socks5);
        assert_eq!(s5.meta.name, "USA Node");
        assert_eq!(s5.meta.security, "auth");
        if let SingBoxTarget::Outbound(v) = s5.target {
            assert_eq!(v["type"], "socks");
            assert_eq!(v["version"], "5");
            assert_eq!(v["username"], "user");
            assert_eq!(v["password"], "p@ss");
            assert_eq!(v["server_port"], 1080);
        } else {
            panic!("expected Outbound");
        }

        let s5h = parse_single("socks5h://proxy.example.org:1080", None).unwrap();
        assert_eq!(s5h.meta.protocol, VpnProtocol::Socks5);
        assert_eq!(s5h.meta.security, "none");

        let hp = parse_single("https://u:p@proxy.example.org:8443#HTTPS", None).unwrap();
        assert_eq!(hp.meta.protocol, VpnProtocol::Http);
        assert_eq!(hp.meta.security, "tls");
        if let SingBoxTarget::Outbound(v) = hp.target {
            assert_eq!(v["type"], "http");
            assert_eq!(v["tls"]["enabled"], true);
            assert_eq!(v["tls"]["server_name"], "proxy.example.org");
        } else {
            panic!("expected Outbound");
        }

        let colon = parse_single("203.0.113.5:1080:myuser:mypass", Some("Colon")).unwrap();
        assert_eq!(colon.meta.protocol, VpnProtocol::Socks5);
        assert_eq!(colon.meta.name, "Colon");
        assert_eq!(colon.meta.server, "203.0.113.5");
        assert_eq!(colon.meta.port, 1080);
        if let SingBoxTarget::Outbound(v) = colon.target {
            assert_eq!(v["username"], "myuser");
            assert_eq!(v["password"], "mypass");
        } else {
            panic!("expected Outbound");
        }
    }
}
