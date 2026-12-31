//! Генерация конфигурации `sing-box` 1.14 (IPv4-only TUN/DNS для стабильной работы с
//! IPv4-прокси, префиксный `Split TUN` через `route_address` для совместимости с DPI-обходом
//! и WireGuard в корневом массиве `endpoints`).

use super::TunnelRoutingMode;
use super::parser::SingBoxTarget;
use crate::killswitch::domains;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr};

const PRIVATE_IPV4_EXCLUDES: &[&str] = &[
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
];

const DEFAULT_OUTBOUND_CONNECT_TIMEOUT: &str = "15s";

const FALLBACK_DIRECT_DNS_IPV4: Ipv4Addr = Ipv4Addr::new(9, 9, 9, 9);

pub(crate) struct GenOptions<'a> {
    pub target: &'a SingBoxTarget,
    pub mode: TunnelRoutingMode,
    pub local_port: u16,
    pub services: &'a BTreeSet<String>,
    pub custom_domains: &'a [String],
    pub extra_cidrs: &'a [String],
    pub server_ips: &'a [String],
    pub routed_ipv4_addrs: &'a [String],
    pub physical_dns_ipv4: Option<Ipv4Addr>,
    pub block_stun_udp: bool,
}

fn ip_to_cidr(ip: &str) -> Option<String> {
    if let Ok(v4) = ip.parse::<Ipv4Addr>() {
        Some(format!("{v4}/32"))
    } else if let Ok(v6) = ip.parse::<Ipv6Addr>() {
        Some(format!("{v6}/128"))
    } else {
        None
    }
}

fn is_ipv4_cidr(cidr: &str) -> bool {
    let addr = cidr.split('/').next().unwrap_or("");
    addr.parse::<Ipv4Addr>().is_ok()
}

fn is_socks_or_http(target: &SingBoxTarget) -> bool {
    matches!(
        target,
        SingBoxTarget::Outbound(v)
            if matches!(v.get("type").and_then(Value::as_str), Some("socks" | "http"))
    )
}

pub(crate) fn generate_singbox_config(opts: &GenOptions<'_>) -> Value {
    if let SingBoxTarget::FullConfig(full) = opts.target {
        return full.clone();
    }

    let mut effective_services = opts.services.clone();
    if effective_services.is_empty() {
        effective_services.insert("Claude".to_owned());
    }
    let routed_domains = domains::split_tun_domains(&effective_services, opts.custom_domains);
    let server_cidrs: Vec<String> = opts
        .server_ips
        .iter()
        .filter_map(|s| ip_to_cidr(s))
        .collect();
    let server_v4_cidrs: BTreeSet<String> = server_cidrs
        .iter()
        .filter(|c| is_ipv4_cidr(c))
        .cloned()
        .collect();

    let direct_dns_ip = opts
        .physical_dns_ipv4
        .filter(|ip| {
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !crate::killswitch::net::is_takt_tun_ipv4(*ip)
        })
        .unwrap_or(FALLBACK_DIRECT_DNS_IPV4);
    let public_dns_cidr = (opts.mode.needs_elevation()
        && !crate::killswitch::net::is_private_ipv4(direct_dns_ip))
    .then(|| format!("{direct_dns_ip}/32"));

    let mut split_v4_set = BTreeSet::<String>::new();
    for c in domains::static_cidrs(&effective_services) {
        if is_ipv4_cidr(&c)
            && !server_v4_cidrs.contains(&c)
            && public_dns_cidr.as_deref() != Some(c.as_str())
        {
            split_v4_set.insert(c);
        }
    }
    for c in opts.extra_cidrs {
        if is_ipv4_cidr(c)
            && !server_v4_cidrs.contains(c)
            && public_dns_cidr.as_deref() != Some(c.as_str())
        {
            split_v4_set.insert(c.clone());
        }
    }
    for ip in opts.routed_ipv4_addrs {
        if let Ok(v4) = ip.parse::<Ipv4Addr>() {
            let cidr = format!("{v4}/32");
            if !server_v4_cidrs.contains(&cidr) && public_dns_cidr.as_deref() != Some(cidr.as_str())
            {
                split_v4_set.insert(cidr);
            }
        }
    }
    let split_v4_cidrs: Vec<String> = split_v4_set.into_iter().collect();

    // В режиме TUN нельзя использовать `type: "local"`: после `auto_route` Windows направляет
    // системные DNS-запросы в `takt-tun`, что создаёт бесконечную DNS-петлю.
    // Для TUN ходим напрямую по UDP:53 на DNS физического адаптера (или 9.9.9.9);
    // `strategy: "ipv4_only"` предотвращает ERR_CONNECTION_RESET при работе через IPv4-прокси.
    let local_dns_server = if opts.mode.needs_elevation() {
        json!({
            "tag": "local-dns",
            "type": "udp",
            "server": direct_dns_ip.to_string(),
            "server_port": 53
        })
    } else {
        json!({
            "tag": "local-dns",
            "type": "local"
        })
    };
    let dns_servers = json!([
        local_dns_server,
        {
            "tag": "remote-dns",
            "type": "https",
            "server": "1.1.1.1",
            "detour": "proxy"
        }
    ]);

    let dns_rules = match opts.mode {
        TunnelRoutingMode::SplitTun if !routed_domains.is_empty() => {
            json!([{ "domain_suffix": routed_domains, "server": "remote-dns" }])
        }
        _ => json!([]),
    };
    let dns_final = match opts.mode {
        TunnelRoutingMode::FullTun => "remote-dns",
        TunnelRoutingMode::SplitTun | TunnelRoutingMode::LocalProxy => "local-dns",
    };

    let mut exclude_v4 =
        Vec::<String>::with_capacity(PRIVATE_IPV4_EXCLUDES.len() + server_v4_cidrs.len() + 1);
    for &p in PRIVATE_IPV4_EXCLUDES {
        exclude_v4.push(p.to_owned());
    }
    for c in &server_v4_cidrs {
        exclude_v4.push(c.clone());
    }
    if let Some(ref dns_cidr) = public_dns_cidr
        && !exclude_v4.iter().any(|c| c == dns_cidr)
    {
        exclude_v4.push(dns_cidr.clone());
    }

    let mut inbounds = vec![json!({
        "type": "mixed",
        "tag": "mixed-in",
        "listen": "127.0.0.1",
        "listen_port": opts.local_port
    })];
    if opts.mode.needs_elevation() {
        let mut tun = serde_json::Map::new();
        tun.insert("type".into(), json!("tun"));
        tun.insert("tag".into(), json!("tun-in"));
        tun.insert("interface_name".into(), json!("takt-tun"));
        // Только IPv4: IPv6-адрес на `takt-tun` перехватывает AAAA-трафик (Claude, YouTube)
        // и вызывает ERR_CONNECTION_RESET при работе через IPv4-only прокси.
        tun.insert("address".into(), json!(["172.19.0.1/30"]));
        tun.insert("auto_route".into(), json!(true));
        // `strict_route: false` не конфликтует с WinDivert (zapret) и локальной сетью.
        tun.insert("strict_route".into(), json!(false));
        tun.insert("stack".into(), json!("mixed"));
        if opts.mode == TunnelRoutingMode::SplitTun && !split_v4_cidrs.is_empty() {
            // Маршрутизируем в `takt-tun` только подсети и IP выбранных ИИ-сервисов;
            // остальной трафик (YouTube и др.) идёт напрямую через физический адаптер.
            tun.insert("route_address".into(), json!(split_v4_cidrs));
        }
        tun.insert("route_exclude_address".into(), json!(exclude_v4));
        inbounds.push(Value::Object(tun));
    }

    let mut rules: Vec<Value> = vec![
        json!({ "action": "sniff" }),
        json!({ "protocol": "dns", "action": "hijack-dns" }),
    ];
    if is_socks_or_http(opts.target) {
        // Отклоняем QUIC (UDP:443), чтобы Electron/Chromium сразу шли по TCP HTTP/2.
        rules.push(json!({
            "network": "udp",
            "port": 443,
            "action": "reject"
        }));
    }
    rules.push(json!({ "ip_is_private": true, "outbound": "direct" }));
    if let Some(ref dns_cidr) = public_dns_cidr {
        rules.push(json!({ "ip_cidr": [dns_cidr], "outbound": "direct" }));
    }
    if !server_cidrs.is_empty() {
        rules.push(json!({ "ip_cidr": server_cidrs, "outbound": "direct" }));
    }
    if opts.block_stun_udp {
        rules.push(json!({
            "network": "udp",
            "port": domains::STUN_UDP_PORTS,
            "action": "reject"
        }));
        rules.push(json!({
            "network": "udp",
            "port_range": [format!("{}:{}", domains::STUN_UDP_PORT_RANGE.0, domains::STUN_UDP_PORT_RANGE.1)],
            "action": "reject"
        }));
    }

    let route_final = match opts.mode {
        TunnelRoutingMode::SplitTun => {
            rules.push(json!({ "inbound": ["mixed-in"], "outbound": "proxy" }));
            rules.push(json!({
                "process_name": [
                    "claude.exe",
                    "Claude.exe",
                    "claude-desktop.exe",
                    "claude-desktop-msstore.exe"
                ],
                "outbound": "proxy"
            }));
            if !routed_domains.is_empty() {
                rules.push(json!({ "domain_suffix": routed_domains, "outbound": "proxy" }));
            }
            if !split_v4_cidrs.is_empty() {
                rules.push(json!({ "ip_cidr": split_v4_cidrs, "outbound": "proxy" }));
            }
            "direct"
        }
        TunnelRoutingMode::FullTun | TunnelRoutingMode::LocalProxy => "proxy",
    };

    let mut root = serde_json::Map::new();
    root.insert("log".into(), json!({ "level": "warn", "timestamp": true }));
    root.insert(
        "dns".into(),
        json!({
            "servers": dns_servers,
            "rules": dns_rules,
            "strategy": "ipv4_only",
            "final": dns_final
        }),
    );
    root.insert("inbounds".into(), Value::Array(inbounds));

    match opts.target {
        SingBoxTarget::Outbound(ob) => {
            let mut outbound = ob.clone();
            if let Some(map) = outbound.as_object_mut()
                && !map.contains_key("connect_timeout")
            {
                map.insert(
                    "connect_timeout".into(),
                    json!(DEFAULT_OUTBOUND_CONNECT_TIMEOUT),
                );
            }
            root.insert(
                "outbounds".into(),
                json!([outbound, { "type": "direct", "tag": "direct" }]),
            );
        }
        SingBoxTarget::Endpoint(ep) => {
            root.insert("endpoints".into(), json!([ep]));
            root.insert(
                "outbounds".into(),
                json!([{ "type": "direct", "tag": "direct" }]),
            );
        }
        SingBoxTarget::FullConfig(_) => unreachable!(),
    }

    root.insert(
        "route".into(),
        json!({
            "auto_detect_interface": true,
            "default_domain_resolver": { "server": "local-dns" },
            "rules": rules,
            "final": route_final
        }),
    );

    Value::Object(root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vpn::parser::parse_single;

    #[test]
    fn generates_singbox_1_14_split_tun_without_legacy_fields() {
        let parsed = parse_single(
            "vless://11111111-2222-3333-4444-555555555555@vpn.example.org:443?security=tls#T",
            None,
        )
        .unwrap();
        let services = BTreeSet::from(["Claude".to_owned()]);
        let custom = vec!["my-service.example".to_owned()];
        let routed_v4 = vec!["198.51.100.42".to_owned(), "203.0.113.7".to_owned()];
        let cfg = generate_singbox_config(&GenOptions {
            target: &parsed.target,
            mode: TunnelRoutingMode::SplitTun,
            local_port: 10809,
            services: &services,
            custom_domains: &custom,
            extra_cidrs: &["198.51.100.0/24".to_owned()],
            server_ips: &["203.0.113.7".to_owned()],
            routed_ipv4_addrs: &routed_v4,
            physical_dns_ipv4: Some(Ipv4Addr::new(192, 168, 0, 1)),
            block_stun_udp: true,
        });

        let text = serde_json::to_string(&cfg).unwrap();
        assert!(!text.contains("\"sniff_override_destination\""));
        assert!(!text.contains("\"address\":\"local\""));
        assert_eq!(cfg["dns"]["servers"][0]["type"], "udp");
        assert_eq!(cfg["dns"]["servers"][0]["server"], "192.168.0.1");
        assert_eq!(cfg["dns"]["servers"][0]["server_port"], 53);
        assert_eq!(cfg["dns"]["strategy"], "ipv4_only");
        assert_eq!(cfg["dns"]["final"], "local-dns");
        assert_eq!(cfg["inbounds"][1]["interface_name"], "takt-tun");
        assert_eq!(cfg["inbounds"][1]["address"], json!(["172.19.0.1/30"]));
        assert_eq!(cfg["inbounds"][1]["strict_route"], false);

        let route_addr = cfg["inbounds"][1]["route_address"].as_array().unwrap();
        assert!(route_addr.contains(&json!("160.79.104.0/23")));
        assert!(!route_addr.contains(&json!("104.16.0.0/13")));
        assert!(!route_addr.contains(&json!("172.64.0.0/13")));
        assert!(route_addr.contains(&json!("198.51.100.42/32")));
        assert!(route_addr.contains(&json!("198.51.100.0/24")));
        assert!(!route_addr.contains(&json!("203.0.113.7/32")));
        assert!(
            !route_addr
                .iter()
                .any(|v| v.as_str().is_some_and(|s| s.contains(':')))
        );

        let exclude = cfg["inbounds"][1]["route_exclude_address"]
            .as_array()
            .unwrap();
        assert!(exclude.contains(&json!("127.0.0.0/8")));
        assert!(exclude.contains(&json!("192.168.0.0/16")));
        assert!(exclude.contains(&json!("203.0.113.7/32")));
        assert_eq!(cfg["outbounds"][0]["connect_timeout"], "15s");
        assert!(
            cfg["dns"]["rules"][0]["domain_suffix"]
                .as_array()
                .unwrap()
                .contains(&json!("hcaptcha.com"))
        );

        assert_eq!(
            cfg["route"]["default_domain_resolver"]["server"],
            "local-dns"
        );
        assert_eq!(cfg["route"]["final"], "direct");
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| {
            r["domain_suffix"]
                .as_array()
                .is_some_and(|a| a.contains(&json!("hcaptcha.com")))
        }));
        assert!(rules.iter().any(|r| r["action"] == "sniff"));
        assert!(rules.iter().any(|r| r["action"] == "hijack-dns"));
        assert!(rules.iter().any(|r| {
            r["process_name"].as_array().is_some_and(|a| {
                a.contains(&json!("claude.exe")) && a.contains(&json!("Claude.exe"))
            })
        }));
        assert!(
            rules
                .iter()
                .any(|r| r["action"] == "reject" && r["network"] == "udp")
        );
        assert!(
            !rules
                .iter()
                .any(|r| r["action"] == "reject" && r["port"] == 443)
        );
        assert!(rules.iter().any(|r| {
            r["ip_cidr"]
                .as_array()
                .is_some_and(|a| a.contains(&json!("203.0.113.7/32")))
        }));
        assert!(text.contains("my-service.example"));
        assert!(text.contains("claude.ai"));
    }

    #[test]
    fn socks_and_http_reject_quic_udp_443_and_wireguard_uses_endpoints() {
        let socks = parse_single("socks5://u:p@198.51.100.9:1080#S", None).unwrap();
        let cfg_s = generate_singbox_config(&GenOptions {
            target: &socks.target,
            mode: TunnelRoutingMode::SplitTun,
            local_port: 10809,
            services: &BTreeSet::from(["Claude".to_owned()]),
            custom_domains: &[],
            extra_cidrs: &[],
            server_ips: &["198.51.100.9".to_owned()],
            routed_ipv4_addrs: &[],
            physical_dns_ipv4: Some(Ipv4Addr::new(192, 168, 0, 1)),
            block_stun_udp: true,
        });
        assert_eq!(cfg_s["outbounds"][0]["connect_timeout"], "15s");
        assert!(
            cfg_s["route"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| { r["network"] == "udp" && r["port"] == 443 && r["action"] == "reject" })
        );

        let wg_conf = "[Interface]\nPrivateKey = priv==\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = pub==\nEndpoint = 198.51.100.9:51820\nAllowedIPs = 0.0.0.0/0\n";
        let parsed = parse_single(wg_conf, None).unwrap();
        let cfg = generate_singbox_config(&GenOptions {
            target: &parsed.target,
            mode: TunnelRoutingMode::LocalProxy,
            local_port: 10809,
            services: &BTreeSet::new(),
            custom_domains: &[],
            extra_cidrs: &[],
            server_ips: &[],
            routed_ipv4_addrs: &[],
            physical_dns_ipv4: None,
            block_stun_udp: true,
        });
        assert_eq!(cfg["endpoints"][0]["type"], "wireguard");
        assert_eq!(cfg["inbounds"].as_array().unwrap().len(), 1);
        assert_eq!(cfg["inbounds"][0]["type"], "mixed");
        assert_eq!(cfg["dns"]["servers"][0]["type"], "local");
        assert_eq!(cfg["route"]["final"], "proxy");

        let cfg_fallback = generate_singbox_config(&GenOptions {
            target: &socks.target,
            mode: TunnelRoutingMode::FullTun,
            local_port: 10809,
            services: &BTreeSet::from(["Claude".to_owned()]),
            custom_domains: &[],
            extra_cidrs: &[],
            server_ips: &["198.51.100.9".to_owned()],
            routed_ipv4_addrs: &[],
            physical_dns_ipv4: None,
            block_stun_udp: true,
        });
        assert_eq!(cfg_fallback["dns"]["servers"][0]["type"], "udp");
        assert_eq!(cfg_fallback["dns"]["servers"][0]["server"], "9.9.9.9");
        assert_eq!(cfg_fallback["dns"]["servers"][0]["server_port"], 53);
        assert!(
            cfg_fallback["inbounds"][1]["route_exclude_address"]
                .as_array()
                .unwrap()
                .contains(&json!("9.9.9.9/32"))
        );
        assert!(
            cfg_fallback["route"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["ip_cidr"] == json!(["9.9.9.9/32"]) && r["outbound"] == "direct")
        );
    }
}
