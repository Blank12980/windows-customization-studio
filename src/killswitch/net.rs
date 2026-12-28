//! Проверка маршрута Windows, определение VPN-туннеля и System Proxy, активный зонд
//! прямого трафика, проверка доступности API через туннель и определение внешнего IP.

use crate::system::wide;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::ffi::c_void;
use std::io;
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr::{addr_of, null, null_mut};
use std::sync::OnceLock;
use std::time::Duration;
use url::Url;
use windows_sys::Win32::Foundation::{ERROR_SUCCESS, GetLastError};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetBestRoute2, GetIfTable2, GetIpForwardTable2, GetUnicastIpAddressTable,
    IF_TYPE_PPP, IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL, MIB_IF_ROW2, MIB_IF_TABLE2,
    MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_UNICASTIPADDRESS_ROW, MIB_UNICASTIPADDRESS_TABLE,
};
use windows_sys::Win32::NetworkManagement::Ndis::{IfOperStatusUp, NET_LUID_LH};
use windows_sys::Win32::Networking::WinHttp::*;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, FD_SET, FIONBIO, IN_ADDR, IN_ADDR_0, INVALID_SOCKET, IP_UNICAST_IF,
    IPPROTO_IP, IPPROTO_TCP, IPPROTO_UDP, SO_ERROR, SOCK_DGRAM, SOCK_STREAM, SOCKADDR, SOCKADDR_IN,
    SOCKADDR_INET, SOL_SOCKET, TIMEVAL, WSADATA, WSAEACCES, WSAECONNREFUSED, WSAECONNRESET,
    WSAEHOSTUNREACH, WSAENETUNREACH, WSAEWOULDBLOCK, WSAGetLastError, WSAStartup, bind,
    closesocket, connect, getsockopt, ioctlsocket, recv, select, send, setsockopt, socket,
};
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Registry::{
    HKEY_CURRENT_USER, KEY_QUERY_VALUE, REG_DWORD, REG_EXPAND_SZ, REG_SZ, RegCloseKey,
    RegOpenKeyExW, RegQueryValueExW,
};
use windows_sys::core::w;

/// Литеральный IPv4 из диапазона Anthropic: проверка маршрута никогда не вызывает DNS.
pub(crate) const ROUTE_PROBE_ADDRESS: Ipv4Addr = Ipv4Addr::new(160, 79, 104, 10);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum TunnelMode {
    Tun,
    SystemProxy,
    #[default]
    None,
}

impl TunnelMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Tun => "TUN",
            Self::SystemProxy => "System Proxy",
            Self::None => "Нет",
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct RouteStatus {
    pub interface_name: String,
    pub is_vpn: bool,
    pub tunnel_mode: TunnelMode,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GeoIpInfo {
    pub ip: String,
    pub country_code: Option<String>,
    pub country_name: Option<String>,
    pub timezone: Option<String>,
    pub label: String,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct StunProbeReport {
    /// Пары `(имя_интерфейса, обнаруженный_публичный_IP)`.
    pub leaking: Vec<(String, String)>,
    /// Интерфейсы, где ядро/стек явно отклонили UDP STUN.
    pub blocked: Vec<String>,
    /// Интерфейсы, от которых ответ STUN не пришёл (в т.ч. при тихом drop в WFP).
    pub timed_out: Vec<String>,
    /// Интерфейсы, на которых зонд не удалось запустить.
    pub untested: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProbeResult {
    /// Рукопожатие завершилось: трафик прошёл мимо туннеля.
    Connected,
    /// Соединение отклонено (фаерволом или стеком).
    Blocked,
    /// Проверить не удалось (таймаут, нет интерфейса или сокета).
    Unavailable,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct LeakProbeReport {
    pub leaking: Vec<String>,
    pub blocked: Vec<String>,
    pub untested: Vec<String>,
}

struct IfTable(*mut MIB_IF_TABLE2);
impl Drop for IfTable {
    fn drop(&mut self) {
        unsafe { FreeMibTable(self.0.cast()) };
    }
}

struct FwdTable(*mut MIB_IPFORWARD_TABLE2);
impl Drop for FwdTable {
    fn drop(&mut self) {
        unsafe { FreeMibTable(self.0.cast()) };
    }
}

fn utf16_z(units: &[u16]) -> String {
    let end = units.iter().position(|c| *c == 0).unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

fn has_vpn_keyword(lower: &str) -> bool {
    const KEYWORDS: &[&str] = &[
        "takt-tun",
        "takt",
        "vpn",
        "wintun",
        "wireguard",
        "amnezia",
        "openvpn",
        "tap-windows",
        "tap-nordlynx",
        "nordlynx",
        "sing-box",
        "singbox",
        "clash",
        "mihomo",
        "v2ray",
        "xray",
        "nekoray",
        "nekobox",
        "hiddify",
        "tailscale",
        "zerotier",
        "cloudflare warp",
        "warp",
        "mullvad",
        "proton",
        "outline",
        "shadowsocks",
        "tun2socks",
        "anyconnect",
        "fortinet",
        "fortissl",
        "globalprotect",
        "palo alto",
        "pulse secure",
        "radmin",
        "softether",
        "ikev2",
        "sstp",
        "l2tp",
    ];
    KEYWORDS.iter().any(|kw| lower.contains(kw))
}

fn is_windows_pseudo_or_vm(lower: &str) -> bool {
    const EXCLUDE: &[&str] = &[
        "teredo",
        "isatap",
        "6to4",
        "ip-https",
        "iphttps",
        "kernel debug",
        "loopback",
        "hyper-v",
        "vethernet",
        "vmware",
        "virtualbox",
        "vbox",
        "docker",
        "wsl",
    ];
    EXCLUDE.iter().any(|ex| lower.contains(ex))
}

/// Определяет, является ли сетевой адаптер VPN/TUN-туннелем (унифицировано для всего приложения).
pub(crate) fn is_tunnel_adapter(if_type: u32, alias: &str, desc: &str) -> bool {
    let alias_l = alias.to_ascii_lowercase();
    let desc_l = desc.to_ascii_lowercase();
    let combined = format!("{alias_l} {desc_l}");
    if has_vpn_keyword(&combined) {
        return true;
    }
    if is_windows_pseudo_or_vm(&combined) {
        return false;
    }
    matches!(if_type, IF_TYPE_TUNNEL | IF_TYPE_PPP)
}

#[derive(Clone)]
struct IfEntry {
    luid: u64,
    if_type: u32,
    alias: String,
    desc: String,
    is_up: bool,
    is_filter: bool,
    is_tunnel: bool,
}

impl IfEntry {
    fn display_name(&self) -> String {
        if self.alias.is_empty() {
            self.desc.clone()
        } else {
            self.alias.clone()
        }
    }
}

fn list_if_entries() -> Vec<IfEntry> {
    let mut raw = null_mut();
    if unsafe { GetIfTable2(&mut raw) } != ERROR_SUCCESS || raw.is_null() {
        return Vec::new();
    }
    let table = IfTable(raw);
    let rows = unsafe {
        std::slice::from_raw_parts(
            addr_of!((*table.0).Table).cast::<MIB_IF_ROW2>(),
            (*table.0).NumEntries as usize,
        )
    };
    const FILTER_INTERFACE: u8 = 2;
    rows.iter()
        .map(|row| {
            let alias = utf16_z(&row.Alias);
            let desc = utf16_z(&row.Description);
            let flags = row.InterfaceAndOperStatusFlags._bitfield;
            let is_tunnel = is_tunnel_adapter(row.Type, &alias, &desc);
            IfEntry {
                luid: unsafe { row.InterfaceLuid.Value },
                if_type: row.Type,
                alias,
                desc,
                is_up: row.OperStatus == IfOperStatusUp,
                is_filter: flags & FILTER_INTERFACE != 0,
                is_tunnel,
            }
        })
        .collect()
}

fn read_hkcu_dword(subkey: &str, name: &str) -> Option<u32> {
    let mut handle = null_mut();
    if unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            wide(subkey).as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut handle,
        )
    } != ERROR_SUCCESS
    {
        return None;
    }
    let mut kind = 0u32;
    let mut val = 0u32;
    let mut size = 4u32;
    let code = unsafe {
        let rc = RegQueryValueExW(
            handle,
            wide(name).as_ptr(),
            null_mut(),
            &mut kind,
            (&mut val as *mut u32).cast(),
            &mut size,
        );
        RegCloseKey(handle);
        rc
    };
    (code == ERROR_SUCCESS && kind == REG_DWORD && size == 4).then_some(val)
}

fn read_hkcu_string(subkey: &str, name: &str) -> Option<String> {
    let mut handle = null_mut();
    if unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            wide(subkey).as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut handle,
        )
    } != ERROR_SUCCESS
    {
        return None;
    }
    let mut kind = 0u32;
    let mut bytes = 0u32;
    let code = unsafe {
        RegQueryValueExW(
            handle,
            wide(name).as_ptr(),
            null_mut(),
            &mut kind,
            null_mut(),
            &mut bytes,
        )
    };
    if code != ERROR_SUCCESS
        || !matches!(kind, REG_SZ | REG_EXPAND_SZ)
        || !(2..=16384).contains(&bytes)
    {
        unsafe { RegCloseKey(handle) };
        return None;
    }
    let mut buf = vec![0u16; (bytes as usize).div_ceil(2)];
    let code = unsafe {
        let rc = RegQueryValueExW(
            handle,
            wide(name).as_ptr(),
            null_mut(),
            &mut kind,
            buf.as_mut_ptr().cast(),
            &mut bytes,
        );
        RegCloseKey(handle);
        rc
    };
    if code != ERROR_SUCCESS {
        return None;
    }
    Some(utf16_z(&buf))
}

/// Проверяет, включён ли системный прокси или PAC в настройках Windows (Internet Settings).
pub(crate) fn check_system_proxy_active() -> bool {
    const KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    let proxy_on = read_hkcu_dword(KEY, "ProxyEnable") == Some(1)
        && read_hkcu_string(KEY, "ProxyServer").is_some_and(|s| !s.trim().is_empty());
    let pac_on = read_hkcu_string(KEY, "AutoConfigURL").is_some_and(|s| !s.trim().is_empty());
    proxy_on || pac_on
}

/// Запрашивает у таблицы маршрутизации Windows, через какой интерфейс пойдёт трафик к `target`.
pub(crate) fn check_route(target: Ipv4Addr) -> RouteStatus {
    let mut dst: SOCKADDR_INET = unsafe { zeroed() };
    dst.Ipv4 = SOCKADDR_IN {
        sin_family: AF_INET,
        sin_port: 0,
        sin_addr: IN_ADDR {
            S_un: IN_ADDR_0 {
                S_addr: u32::from_ne_bytes(target.octets()),
            },
        },
        sin_zero: [0; 8],
    };
    let mut best_route: MIB_IPFORWARD_ROW2 = unsafe { zeroed() };
    let mut best_src: SOCKADDR_INET = unsafe { zeroed() };
    let luid_zero: NET_LUID_LH = unsafe { zeroed() };
    let rc = unsafe {
        GetBestRoute2(
            &luid_zero,
            0,
            null(),
            &dst,
            0,
            &mut best_route,
            &mut best_src,
        )
    };
    if rc != ERROR_SUCCESS {
        return RouteStatus {
            interface_name: "unknown".into(),
            is_vpn: false,
            tunnel_mode: TunnelMode::None,
        };
    }

    let luid = unsafe { best_route.InterfaceLuid.Value };
    let entries = list_if_entries();
    let entry = entries.iter().find(|e| e.luid == luid);
    let iface_name = entry
        .map(IfEntry::display_name)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("if#{}", best_route.InterfaceIndex));
    let has_tun = entry.is_some_and(|e| e.is_tunnel);

    let tunnel_mode = if has_tun {
        TunnelMode::Tun
    } else if check_system_proxy_active() {
        TunnelMode::SystemProxy
    } else {
        TunnelMode::None
    };

    RouteStatus {
        interface_name: iface_name,
        is_vpn: has_tun,
        tunnel_mode,
    }
}

/// LUID всех активных (поднятых) туннельных интерфейсов для правил WFP.
pub(crate) fn tunnel_luids() -> BTreeSet<u64> {
    list_if_entries()
        .into_iter()
        .filter(|e| {
            e.is_up && !e.is_filter && e.if_type != IF_TYPE_SOFTWARE_LOOPBACK && e.is_tunnel
        })
        .map(|e| e.luid)
        .collect()
}

/// Физические (не туннельные и не виртуальные) интерфейсы с маршрутизируемым IPv4.
pub(crate) fn physical_interfaces() -> Vec<(String, u32, Ipv4Addr)> {
    let adapters = crate::network::adapters().unwrap_or_default();
    let mut out = Vec::new();
    for a in adapters {
        if a.is_vpn {
            continue;
        }
        let lower = a.name.to_ascii_lowercase();
        if is_windows_pseudo_or_vm(&lower) {
            continue;
        }
        if let Some(ip) = a
            .ipv4
            .iter()
            .copied()
            .find(|ip| !ip.is_loopback() && !ip.is_link_local() && !ip.is_unspecified())
        {
            out.push((a.name, a.index, ip));
        }
    }
    out
}

/// Проверяет, принадлежит ли IPv4-адрес служебной подсети `takt-tun` (`172.19.0.0/30`).
pub(crate) fn is_takt_tun_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 172 && o[1] == 19 && o[2] == 0 && (o[3] & !3) == 0
}

/// Выбирает первый пригодный физический IPv4 DNS-сервер (пропуская loopback, link-local, `0.0.0.0` и `takt-tun`).
pub(crate) fn pick_physical_dns_ipv4(candidates: &[IpAddr]) -> Option<Ipv4Addr> {
    candidates.iter().copied().find_map(|addr| match addr {
        IpAddr::V4(v4)
            if !v4.is_unspecified()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !is_takt_tun_ipv4(v4) =>
        {
            Some(v4)
        }
        _ => None,
    })
}

/// Возвращает IPv4 DNS-сервер основного физического адаптера (для обхода DNS-петли в TUN на Windows).
pub(crate) fn primary_physical_dns_ipv4() -> Option<Ipv4Addr> {
    let mut candidates: Vec<_> = crate::network::adapters()
        .unwrap_or_default()
        .into_iter()
        .filter(|a| !a.is_vpn && !is_windows_pseudo_or_vm(&a.name.to_ascii_lowercase()))
        .collect();
    candidates.sort_by_key(|a| {
        (
            a.gateways.is_empty(),
            a.route_metric.unwrap_or(u32::MAX),
            a.index,
        )
    });
    candidates
        .iter()
        .find_map(|a| pick_physical_dns_ipv4(&a.dns_servers))
}

/// `true`, только если произвольный публичный IPv4 (не входящий в Split TUN) уходит в VPN-туннель.
pub(crate) fn has_full_tunnel_default_route() -> bool {
    check_route(Ipv4Addr::new(9, 9, 9, 9)).is_vpn
}

pub(crate) fn is_private_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10
        || o[0] == 127
        || o[0] == 0
        || o[0] >= 224
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 169 && o[1] == 254)
        || (o[0] == 100 && (64..=127).contains(&o[1]))
        || (o[0] == 198 && (18..=19).contains(&o[1]))
}

/// Хостовые маршруты `/32` со шлюзом на физическом интерфейсе, которые VPN-клиент прописывает для своего сервера.
pub(crate) fn vpn_endpoint_host_routes() -> BTreeSet<String> {
    let mut raw = null_mut();
    if unsafe { GetIpForwardTable2(AF_INET, &mut raw) } != ERROR_SUCCESS || raw.is_null() {
        return BTreeSet::new();
    }
    let table = FwdTable(raw);
    let rows = unsafe {
        std::slice::from_raw_parts(
            addr_of!((*table.0).Table).cast::<MIB_IPFORWARD_ROW2>(),
            (*table.0).NumEntries as usize,
        )
    };
    let if_map: HashMap<u64, IfEntry> =
        list_if_entries().into_iter().map(|e| (e.luid, e)).collect();

    let mut out = BTreeSet::new();
    for row in rows {
        if row.DestinationPrefix.PrefixLength != 32 || row.Loopback {
            continue;
        }
        let luid = unsafe { row.InterfaceLuid.Value };
        let Some(iface) = if_map.get(&luid) else {
            continue;
        };
        if iface.is_tunnel || iface.if_type == IF_TYPE_SOFTWARE_LOOPBACK {
            continue;
        }
        let has_gw = unsafe {
            if row.NextHop.si_family == AF_INET {
                let b = row.NextHop.Ipv4.sin_addr.S_un.S_un_b;
                !Ipv4Addr::new(b.s_b1, b.s_b2, b.s_b3, b.s_b4).is_unspecified()
            } else {
                false
            }
        };
        if !has_gw {
            continue;
        }
        let dest = unsafe {
            if row.DestinationPrefix.Prefix.si_family == AF_INET {
                let b = row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_un_b;
                Ipv4Addr::new(b.s_b1, b.s_b2, b.s_b3, b.s_b4)
            } else {
                continue;
            }
        };
        if is_private_ipv4(dest) {
            continue;
        }
        out.insert(dest.to_string());
    }
    out
}

fn ensure_wsa() {
    static WSA: OnceLock<i32> = OnceLock::new();
    WSA.get_or_init(|| unsafe {
        let mut data: WSADATA = zeroed();
        WSAStartup(0x0202, &mut data)
    });
}

/// Пробует TCP-рукопожатие к `ip:port` напрямую через указанный интерфейс (`IP_UNICAST_IF` + `bind`).
pub(crate) fn probe_direct(
    ip: Ipv4Addr,
    port: u16,
    if_index: u32,
    local_ip: Option<Ipv4Addr>,
    timeout: Duration,
) -> ProbeResult {
    if if_index == 0 {
        return ProbeResult::Unavailable;
    }
    ensure_wsa();
    let raw = unsafe { socket(AF_INET as i32, SOCK_STREAM, IPPROTO_TCP) };
    if raw == INVALID_SOCKET {
        return ProbeResult::Unavailable;
    }
    let result = unsafe {
        let be_index = if_index.to_be();
        if setsockopt(
            raw,
            IPPROTO_IP,
            IP_UNICAST_IF,
            (&be_index as *const u32).cast(),
            size_of::<u32>() as i32,
        ) != 0
        {
            closesocket(raw);
            return ProbeResult::Unavailable;
        }

        if let Some(local) = local_ip {
            let local_sa = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: 0,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(local.octets()),
                    },
                },
                sin_zero: [0; 8],
            };
            if bind(
                raw,
                (&local_sa as *const SOCKADDR_IN).cast::<SOCKADDR>(),
                size_of::<SOCKADDR_IN>() as i32,
            ) != 0
            {
                closesocket(raw);
                return ProbeResult::Unavailable;
            }
        }

        let mut nonblocking = 1u32;
        if ioctlsocket(raw, FIONBIO, &mut nonblocking) != 0 {
            closesocket(raw);
            return ProbeResult::Unavailable;
        }

        let remote_sa = SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: port.to_be(),
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(ip.octets()),
                },
            },
            sin_zero: [0; 8],
        };
        let rc = connect(
            raw,
            (&remote_sa as *const SOCKADDR_IN).cast::<SOCKADDR>(),
            size_of::<SOCKADDR_IN>() as i32,
        );
        if rc == 0 {
            ProbeResult::Connected
        } else {
            let err = WSAGetLastError();
            if err != WSAEWOULDBLOCK {
                ProbeResult::Blocked
            } else {
                let mut write_set: FD_SET = zeroed();
                write_set.fd_count = 1;
                write_set.fd_array[0] = raw;
                let mut except_set: FD_SET = zeroed();
                except_set.fd_count = 1;
                except_set.fd_array[0] = raw;
                let tv = TIMEVAL {
                    tv_sec: timeout.as_secs() as i32,
                    tv_usec: timeout.subsec_micros() as i32,
                };
                let ready = select(0, null_mut(), &mut write_set, &mut except_set, &tv);
                if ready <= 0 {
                    ProbeResult::Unavailable
                } else {
                    let mut so_error = 0i32;
                    let mut len = size_of::<i32>() as i32;
                    if getsockopt(
                        raw,
                        SOL_SOCKET,
                        SO_ERROR,
                        (&mut so_error as *mut i32).cast(),
                        &mut len,
                    ) != 0
                    {
                        ProbeResult::Unavailable
                    } else if so_error == 0 {
                        ProbeResult::Connected
                    } else {
                        ProbeResult::Blocked
                    }
                }
            }
        }
    };
    unsafe { closesocket(raw) };
    result
}

/// Проверяет, что трафик к ИИ-адресу не может уйти напрямую ни через один физический интерфейс.
pub(crate) fn leak_probe(probe_ip: Ipv4Addr) -> LeakProbeReport {
    let mut report = LeakProbeReport::default();
    for (name, if_index, local_ip) in physical_interfaces() {
        match probe_direct(
            probe_ip,
            443,
            if_index,
            Some(local_ip),
            Duration::from_millis(1500),
        ) {
            ProbeResult::Connected => report.leaking.push(name),
            ProbeResult::Blocked => report.blocked.push(name),
            ProbeResult::Unavailable => report.untested.push(name),
        }
    }
    report
}

struct WinHttpHandle(*mut c_void);
impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { WinHttpCloseHandle(self.0) };
        }
    }
}

fn winhttp_get(
    url_str: &str,
    timeout_ms: i32,
    no_proxy: bool,
    proxy_server: Option<&str>,
    user_agent: &str,
) -> io::Result<(u16, Vec<u8>)> {
    let url = Url::parse(url_str).map_err(|_| io::Error::other("Неверный URL"))?;
    let host = url
        .host_str()
        .ok_or_else(|| io::Error::other("Нет хоста"))?;
    let mut path = url.path().to_owned();
    if path.is_empty() {
        path.push('/');
    }
    if let Some(q) = url.query() {
        path.push('?');
        path.push_str(q);
    }
    let proxy_w = proxy_server.map(wide);
    let bypass_w = proxy_server.map(|_| wide("<local>"));
    let session = if let (Some(pw), Some(bw)) = (proxy_w.as_ref(), bypass_w.as_ref()) {
        unsafe {
            WinHttpOpen(
                wide(user_agent).as_ptr(),
                WINHTTP_ACCESS_TYPE_NAMED_PROXY,
                pw.as_ptr(),
                bw.as_ptr(),
                0,
            )
        }
    } else {
        let access = if no_proxy {
            WINHTTP_ACCESS_TYPE_NO_PROXY
        } else {
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY
        };
        unsafe { WinHttpOpen(wide(user_agent).as_ptr(), access, null(), null(), 0) }
    };
    if session.is_null() {
        return Err(io::Error::last_os_error());
    }
    let session = WinHttpHandle(session);
    unsafe {
        WinHttpSetTimeouts(session.0, timeout_ms, timeout_ms, timeout_ms, timeout_ms);
    }
    let conn = unsafe {
        WinHttpConnect(
            session.0,
            wide(host.trim_start_matches('[').trim_end_matches(']')).as_ptr(),
            url.port_or_known_default().unwrap_or(443),
            0,
        )
    };
    if conn.is_null() {
        return Err(io::Error::last_os_error());
    }
    let conn = WinHttpHandle(conn);
    let flags = if url.scheme() == "https" {
        WINHTTP_FLAG_SECURE
    } else {
        0
    };
    let req = unsafe {
        WinHttpOpenRequest(
            conn.0,
            wide("GET").as_ptr(),
            wide(&path).as_ptr(),
            null(),
            null(),
            null(),
            flags,
        )
    };
    if req.is_null() {
        return Err(io::Error::last_os_error());
    }
    let req = WinHttpHandle(req);
    unsafe {
        let disabled: u32 = WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION;
        WinHttpSetOption(
            req.0,
            WINHTTP_OPTION_DISABLE_FEATURE,
            (&disabled as *const u32).cast(),
            size_of::<u32>() as u32,
        );
        if WinHttpSendRequest(req.0, null(), 0, null(), 0, 0, 0) == 0 {
            return Err(io::Error::last_os_error());
        }
        if WinHttpReceiveResponse(req.0, null_mut()) == 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let mut status = 0u32;
    let mut len = size_of::<u32>() as u32;
    let ok = unsafe {
        WinHttpQueryHeaders(
            req.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            null(),
            (&mut status as *mut u32).cast(),
            &mut len,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::from_raw_os_error(
            unsafe { GetLastError() } as i32
        ));
    }
    let mut body = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let mut read_len = 0u32;
        if unsafe {
            WinHttpReadData(
                req.0,
                chunk.as_mut_ptr().cast(),
                chunk.len() as u32,
                &mut read_len,
            )
        } == 0
        {
            break;
        }
        if read_len == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..read_len as usize]);
        if body.len() >= 65536 {
            break;
        }
    }
    Ok((status as u16, body))
}

/// HTTP-статус запроса через системный маршрут (без прокси), аналог `curl --noproxy * -m 8`.
pub(crate) fn http_status_direct(url: &str) -> Option<u16> {
    winhttp_get(url, 8000, true, None, "Takt/0.4")
        .ok()
        .map(|(code, _)| code)
        .filter(|c| *c > 0)
}

fn fetch_public_ip_inner(proxy_addr: Option<&str>) -> Option<GeoIpInfo> {
    if let Ok((200, body)) = winhttp_get(
        "https://ipinfo.io/json",
        3500,
        false,
        proxy_addr,
        "Takt/1.0",
    ) && let Ok(serde_json::Value::Object(map)) = serde_json::from_slice(&body)
        && let Some(ip) = map.get("ip").and_then(serde_json::Value::as_str)
        && ip.parse::<IpAddr>().is_ok()
    {
        let code = map
            .get("country")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let city = map
            .get("city")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let timezone = map
            .get("timezone")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let label = match (&code, &city) {
            (Some(c), Some(n)) if !c.is_empty() && !n.is_empty() => format!("{c} · {n}"),
            (Some(c), _) if !c.is_empty() => c.clone(),
            (_, Some(n)) if !n.is_empty() => n.clone(),
            _ => "страна не определена".into(),
        };
        return Some(GeoIpInfo {
            ip: ip.to_owned(),
            country_code: code,
            country_name: city,
            timezone,
            label,
        });
    }
    if let Ok((200, body)) = winhttp_get(
        "https://ipapi.co/json/",
        3500,
        false,
        proxy_addr,
        "curl/8.4.0",
    ) && let Ok(serde_json::Value::Object(map)) = serde_json::from_slice(&body)
        && let Some(ip) = map.get("ip").and_then(serde_json::Value::as_str)
        && ip.parse::<IpAddr>().is_ok()
    {
        let code = map
            .get("country_code")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let name = map
            .get("country_name")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let timezone = map
            .get("timezone")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let label = match (&code, &name) {
            (Some(c), Some(n)) if !c.is_empty() && !n.is_empty() => format!("{c} · {n}"),
            (_, Some(n)) if !n.is_empty() => n.clone(),
            (Some(c), _) if !c.is_empty() => c.clone(),
            _ => "страна не определена".into(),
        };
        return Some(GeoIpInfo {
            ip: ip.to_owned(),
            country_code: code,
            country_name: name,
            timezone,
            label,
        });
    }
    if let Ok((200, body)) =
        winhttp_get("https://api.ipify.org", 2500, false, proxy_addr, "Takt/1.0")
    {
        let text = String::from_utf8_lossy(&body).trim().to_owned();
        if !text.is_empty() && text.len() < 46 && text.parse::<IpAddr>().is_ok() {
            return Some(GeoIpInfo {
                ip: text,
                country_code: None,
                country_name: None,
                timezone: None,
                label: "страна не определена".into(),
            });
        }
    }
    None
}

/// Определяет внешний IP через указанный локальный прокси VPN (с откатом на прямой маршрут).
pub(crate) fn fetch_public_ip_via_proxy(proxy_addr: Option<&str>) -> Option<GeoIpInfo> {
    if let Some(proxy) = proxy_addr.map(str::trim).filter(|s| !s.is_empty())
        && let Some(info) = fetch_public_ip_inner(Some(proxy))
    {
        return Some(info);
    }
    fetch_public_ip_inner(None)
}

const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;

/// Формирует 20-байтный RFC 5389 STUN Binding Request.
pub(crate) fn build_stun_request(tx_id: [u8; 12]) -> [u8; 20] {
    let mut pkt = [0u8; 20];
    pkt[0..2].copy_from_slice(&0x0001u16.to_be_bytes()); // Binding Request
    pkt[2..4].copy_from_slice(&0x0000u16.to_be_bytes()); // Length = 0
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt[8..20].copy_from_slice(&tx_id);
    pkt
}

/// Извлекает IPv4 из ответа STUN (`XOR-MAPPED-ADDRESS` или `MAPPED-ADDRESS`).
pub(crate) fn parse_stun_mapped_ipv4(buf: &[u8], expected_tx: [u8; 12]) -> Option<Ipv4Addr> {
    if buf.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
    let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    let cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if msg_type != 0x0101 || cookie != STUN_MAGIC_COOKIE || buf[8..20] != expected_tx {
        return None;
    }
    let end = (20 + msg_len).min(buf.len());
    let mut pos = 20usize;
    let mut mapped_fallback = None;
    while pos + 4 <= end {
        let attr_type = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let attr_len = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
        pos += 4;
        if pos + attr_len > end {
            break;
        }
        let val = &buf[pos..pos + attr_len];
        if attr_len >= 8 && val[1] == 0x01 {
            // IPv4 family
            let raw = u32::from_be_bytes([val[4], val[5], val[6], val[7]]);
            if attr_type == 0x0020 {
                // XOR-MAPPED-ADDRESS
                return Some(Ipv4Addr::from(raw ^ STUN_MAGIC_COOKIE));
            } else if attr_type == 0x0001 {
                mapped_fallback = Some(Ipv4Addr::from(raw));
            }
        }
        pos += attr_len.next_multiple_of(4);
    }
    mapped_fallback
}

enum StunOutcome {
    Leaked(Ipv4Addr),
    Blocked,
    TimedOut,
    Unavailable,
}

fn stun_probe_on_interface(
    server_ip: Ipv4Addr,
    port: u16,
    if_index: u32,
    local_ip: Ipv4Addr,
    timeout: Duration,
) -> StunOutcome {
    if if_index == 0 {
        return StunOutcome::Unavailable;
    }
    ensure_wsa();
    let mut tx_id = [0u8; 12];
    unsafe {
        let _ = BCryptGenRandom(
            null_mut(),
            tx_id.as_mut_ptr(),
            tx_id.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        );
    }
    let req = build_stun_request(tx_id);

    let raw = unsafe { socket(AF_INET as i32, SOCK_DGRAM, IPPROTO_UDP) };
    if raw == INVALID_SOCKET {
        return StunOutcome::Unavailable;
    }
    let outcome = unsafe {
        let be_index = if_index.to_be();
        if setsockopt(
            raw,
            IPPROTO_IP,
            IP_UNICAST_IF,
            (&be_index as *const u32).cast(),
            size_of::<u32>() as i32,
        ) != 0
        {
            closesocket(raw);
            return StunOutcome::Unavailable;
        }
        let local_sa = SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 0,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(local_ip.octets()),
                },
            },
            sin_zero: [0; 8],
        };
        if bind(
            raw,
            (&local_sa as *const SOCKADDR_IN).cast::<SOCKADDR>(),
            size_of::<SOCKADDR_IN>() as i32,
        ) != 0
        {
            closesocket(raw);
            return StunOutcome::Unavailable;
        }
        let mut nonblocking = 1u32;
        if ioctlsocket(raw, FIONBIO, &mut nonblocking) != 0 {
            closesocket(raw);
            return StunOutcome::Unavailable;
        }
        let remote_sa = SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: port.to_be(),
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(server_ip.octets()),
                },
            },
            sin_zero: [0; 8],
        };
        if connect(
            raw,
            (&remote_sa as *const SOCKADDR_IN).cast::<SOCKADDR>(),
            size_of::<SOCKADDR_IN>() as i32,
        ) != 0
        {
            closesocket(raw);
            return StunOutcome::Blocked;
        }
        let sent = send(raw, req.as_ptr().cast(), req.len() as i32, 0);
        if sent < 0 {
            let err = WSAGetLastError();
            if matches!(
                err,
                WSAEACCES | WSAENETUNREACH | WSAEHOSTUNREACH | WSAECONNREFUSED | WSAECONNRESET
            ) {
                StunOutcome::Blocked
            } else {
                StunOutcome::Unavailable
            }
        } else {
            let mut read_set: FD_SET = zeroed();
            read_set.fd_count = 1;
            read_set.fd_array[0] = raw;
            let tv = TIMEVAL {
                tv_sec: timeout.as_secs() as i32,
                tv_usec: timeout.subsec_micros() as i32,
            };
            let ready = select(0, &mut read_set, null_mut(), null_mut(), &tv);
            if ready == 0 {
                StunOutcome::TimedOut
            } else if ready < 0 {
                StunOutcome::Unavailable
            } else {
                let mut buf = [0u8; 512];
                let got = recv(raw, buf.as_mut_ptr().cast(), buf.len() as i32, 0);
                if got < 0 {
                    let err = WSAGetLastError();
                    if matches!(err, WSAEACCES | WSAECONNRESET | WSAECONNREFUSED) {
                        StunOutcome::Blocked
                    } else {
                        StunOutcome::Unavailable
                    }
                } else if let Some(ip) = parse_stun_mapped_ipv4(&buf[..got as usize], tx_id) {
                    StunOutcome::Leaked(ip)
                } else {
                    StunOutcome::TimedOut
                }
            }
        }
    };
    unsafe { closesocket(raw) };
    outcome
}

/// Проверяет утечку реального IPv4 через прямой UDP STUN-запрос на физических интерфейсах.
pub(crate) fn stun_leak_probe() -> StunProbeReport {
    let mut report = StunProbeReport::default();
    let target = super::domains::STUN_PROBE_SERVERS
        .iter()
        .find_map(|&(host, port)| {
            let ips = super::domains::resolve_hosts(&[host.to_owned()], Duration::from_secs(2));
            ips.into_iter()
                .find_map(|s| s.parse::<Ipv4Addr>().ok())
                .map(|ip| (ip, port))
        })
        .unwrap_or((Ipv4Addr::new(74, 125, 250, 129), 19302));

    for (name, if_index, local_ip) in physical_interfaces() {
        match stun_probe_on_interface(
            target.0,
            target.1,
            if_index,
            local_ip,
            Duration::from_millis(1200),
        ) {
            StunOutcome::Leaked(ip) => report.leaking.push((name, ip.to_string())),
            StunOutcome::Blocked => report.blocked.push(name),
            StunOutcome::TimedOut => report.timed_out.push(name),
            StunOutcome::Unavailable => report.untested.push(name),
        }
    }
    report
}

struct UnicastIpTable(*mut MIB_UNICASTIPADDRESS_TABLE);
impl Drop for UnicastIpTable {
    fn drop(&mut self) {
        // SAFETY: Указатель получен от `GetUnicastIpAddressTable`.
        unsafe { FreeMibTable(self.0.cast()) };
    }
}

/// Карта `InterfaceLuid -> (имя_адаптера, это_туннель)` для сопоставления локальных сокетов.
pub(crate) fn interface_luid_tunnel_map() -> HashMap<u64, (String, bool)> {
    list_if_entries()
        .into_iter()
        .map(|e| (e.luid, (e.display_name(), e.is_tunnel)))
        .collect()
}

pub(crate) fn is_global_unicast_ipv6(ip: Ipv6Addr) -> bool {
    let seg0 = ip.segments()[0];
    let is_link_local = (seg0 & 0xFFC0) == 0xFE80;
    let is_ula = (seg0 & 0xFE00) == 0xFC00;
    let is_v4_mapped = ip.to_ipv4_mapped().is_some();
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && !is_link_local
        && !is_ula
        && !is_v4_mapped
}

/// Физические активные адаптеры, имеющие глобальный unicast IPv6 (возможный обход IPv4-туннеля).
pub(crate) fn physical_global_ipv6_adapters() -> Vec<(String, String)> {
    let physical: HashMap<u64, String> = list_if_entries()
        .into_iter()
        .filter(|e| {
            e.is_up && !e.is_filter && !e.is_tunnel && e.if_type != IF_TYPE_SOFTWARE_LOOPBACK
        })
        .map(|e| (e.luid, e.display_name()))
        .collect();
    if physical.is_empty() {
        return Vec::new();
    }
    let mut raw: *mut MIB_UNICASTIPADDRESS_TABLE = null_mut();
    // SAFETY: Запрашиваем таблицу unicast IPv6; память освобождается в `Drop for UnicastIpTable`.
    if unsafe { GetUnicastIpAddressTable(AF_INET6, &mut raw) } != ERROR_SUCCESS || raw.is_null() {
        return Vec::new();
    }
    let table = UnicastIpTable(raw);
    // SAFETY: `table.0` проверен на non-null и содержит `NumEntries` строк.
    let rows = unsafe {
        std::slice::from_raw_parts(
            addr_of!((*table.0).Table).cast::<MIB_UNICASTIPADDRESS_ROW>(),
            (*table.0).NumEntries as usize,
        )
    };
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for row in rows {
        // SAFETY: `InterfaceLuid.Value` соответствует тому же 64-битному LUID; запрошена `AF_INET6`.
        let luid = unsafe { row.InterfaceLuid.Value };
        let Some(name) = physical.get(&luid) else {
            continue;
        };
        let octets = unsafe { row.Address.Ipv6.sin6_addr.u.Byte };
        let ip = Ipv6Addr::from(octets);
        if is_global_unicast_ipv6(ip) && seen.insert((name.clone(), ip)) {
            out.push((name.clone(), ip.to_string()));
        }
    }
    out
}

/// Точечный сброс кэша DNS-клиента Windows для указанных доменов (без очистки всего системного кэша).
pub(crate) fn flush_dns_cache_for_domains(domains: &[String]) -> usize {
    type FlushEntryFn = unsafe extern "system" fn(*const u16) -> i32;
    static FLUSH_FN: OnceLock<Option<FlushEntryFn>> = OnceLock::new();

    let Some(&flush) = FLUSH_FN
        .get_or_init(|| {
            // SAFETY: Загружаем системную `dnsapi.dll` и получаем экспорт `DnsFlushResolverCacheEntry_W`.
            let dll = unsafe { LoadLibraryW(w!("dnsapi.dll")) };
            if dll.is_null() {
                return None;
            }
            let sym =
                unsafe { GetProcAddress(dll, c"DnsFlushResolverCacheEntry_W".as_ptr().cast()) }?;
            Some(unsafe {
                std::mem::transmute::<unsafe extern "system" fn() -> isize, FlushEntryFn>(sym)
            })
        })
        .as_ref()
    else {
        return 0;
    };

    let mut seen = BTreeSet::new();
    let mut count = 0usize;
    for raw in domains {
        let host = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() || host.contains('*') || host.parse::<IpAddr>().is_ok() {
            continue;
        }
        if !seen.insert(host.clone()) {
            continue;
        }
        let w = wide(&host);
        // SAFETY: `w` — валидная NUL-terminated UTF-16 строка домена.
        unsafe {
            let _ = flush(w.as_ptr());
        }
        count += 1;
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_addresses_are_not_vpn_endpoints() {
        assert!(is_private_ipv4(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(is_private_ipv4(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(is_private_ipv4(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(is_private_ipv4(Ipv4Addr::new(198, 18, 0, 1)));
        assert!(is_private_ipv4(Ipv4Addr::new(169, 254, 1, 1)));
        assert!(!is_private_ipv4(Ipv4Addr::new(203, 0, 113, 7)));
    }

    #[test]
    fn tunnel_adapter_detection_recognizes_vpn_and_excludes_teredo() {
        assert!(is_tunnel_adapter(1, "AmneziaVPN", "AmneziaWintun"));
        assert!(is_tunnel_adapter(1, "WireGuard Tunnel", "WireGuard Tunnel"));
        assert!(is_tunnel_adapter(53, "sing-box", "sing-box tun"));
        assert!(is_tunnel_adapter(IF_TYPE_TUNNEL, "utun0", "OpenVPN Wintun"));
        assert!(!is_tunnel_adapter(
            IF_TYPE_TUNNEL,
            "Teredo Tunneling Pseudo-Interface",
            "Microsoft Teredo Tunneling Adapter"
        ));
        assert!(!is_tunnel_adapter(
            1,
            "vEthernet (WSL)",
            "Hyper-V Virtual Ethernet Adapter"
        ));
    }

    #[test]
    fn probe_distinguishes_blocked_from_unavailable() {
        assert_eq!(
            probe_direct(
                Ipv4Addr::new(192, 0, 2, 1),
                443,
                0,
                None,
                Duration::from_millis(200)
            ),
            ProbeResult::Unavailable
        );
        // Порт 9 (discard) на loopback обычно сразу отвечает отказом (WSAECONNREFUSED).
        let res = probe_direct(
            Ipv4Addr::new(127, 0, 0, 1),
            9,
            1,
            Some(Ipv4Addr::new(127, 0, 0, 1)),
            Duration::from_millis(300),
        );
        assert_ne!(res, ProbeResult::Connected);
    }

    #[test]
    fn stun_request_and_xor_mapped_ipv4_round_trip() {
        let tx = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let req = build_stun_request(tx);
        assert_eq!(&req[0..2], &[0x00, 0x01]);
        assert_eq!(&req[4..8], &[0x21, 0x12, 0xA4, 0x42]);
        assert_eq!(&req[8..20], &tx);

        // Build Binding Success Response with XOR-MAPPED-ADDRESS for 109.126.5.40:54321
        let mut resp = vec![0u8; 32];
        resp[0..2].copy_from_slice(&0x0101u16.to_be_bytes());
        resp[2..4].copy_from_slice(&12u16.to_be_bytes());
        resp[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        resp[8..20].copy_from_slice(&tx);
        resp[20..22].copy_from_slice(&0x0020u16.to_be_bytes());
        resp[22..24].copy_from_slice(&8u16.to_be_bytes());
        resp[25] = 0x01; // IPv4
        let xor_port = 54321u16 ^ 0x2112u16;
        resp[26..28].copy_from_slice(&xor_port.to_be_bytes());
        let ip_u32 = u32::from(Ipv4Addr::new(109, 126, 5, 40));
        resp[28..32].copy_from_slice(&(ip_u32 ^ STUN_MAGIC_COOKIE).to_be_bytes());

        assert_eq!(
            parse_stun_mapped_ipv4(&resp, tx),
            Some(Ipv4Addr::new(109, 126, 5, 40))
        );
        // Wrong transaction ID must be rejected
        assert_eq!(parse_stun_mapped_ipv4(&resp, [0u8; 12]), None);
    }

    #[test]
    fn global_unicast_ipv6_classification() {
        assert!(is_global_unicast_ipv6(
            "2001:4860:4860::8888".parse().unwrap()
        ));
        assert!(is_global_unicast_ipv6("2a00:1450:4001::1".parse().unwrap()));
        assert!(!is_global_unicast_ipv6("::".parse().unwrap()));
        assert!(!is_global_unicast_ipv6("::1".parse().unwrap()));
        assert!(!is_global_unicast_ipv6("fe80::1".parse().unwrap()));
        assert!(!is_global_unicast_ipv6("fc00::1".parse().unwrap()));
        assert!(!is_global_unicast_ipv6("fd12:3456::1".parse().unwrap()));
        assert!(!is_global_unicast_ipv6("ff02::1".parse().unwrap()));
        assert!(!is_global_unicast_ipv6("::ffff:192.0.2.1".parse().unwrap()));
    }

    #[test]
    fn picks_first_valid_physical_dns_ipv4() {
        let candidates = vec![
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)),
            IpAddr::V6("2001:4860:4860::8888".parse().unwrap()),
            IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        ];
        assert_eq!(
            pick_physical_dns_ipv4(&candidates),
            Some(Ipv4Addr::new(192, 168, 0, 1))
        );
        assert_eq!(pick_physical_dns_ipv4(&candidates[..6]), None);
        assert!(is_takt_tun_ipv4(Ipv4Addr::new(172, 19, 0, 2)));
        assert!(!is_takt_tun_ipv4(Ipv4Addr::new(172, 19, 0, 4)));
    }
}
