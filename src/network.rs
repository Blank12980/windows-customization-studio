use crate::probe::ProbeCommand;
use crate::profiles;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::os::windows::io::{FromRawSocket, RawSocket};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr::{addr_of, null_mut};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GAA_FLAG_INCLUDE_GATEWAYS, GetAdaptersAddresses, GetIfTable2, GetIpForwardTable2,
    IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211, IF_TYPE_PPP, IF_TYPE_SOFTWARE_LOOPBACK,
    IF_TYPE_TUNNEL, IF_TYPE_WWANPP, IF_TYPE_WWANPP2, IP_ADAPTER_ADDRESSES_LH, MIB_IF_ROW2,
    MIB_IF_TABLE2, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, IN_ADDR, IN_ADDR_0, INVALID_SOCKET, IP_UNICAST_IF, IPPROTO_IP,
    IPPROTO_TCP, SOCK_STREAM, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ADDRESS, bind,
    closesocket, connect, setsockopt, socket,
};
use windows_sys::Win32::System::Registry::{
    HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_WOW64_64KEY, REG_DWORD, RegCloseKey, RegOpenKeyExW,
    RegQueryValueExW,
};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

#[derive(Clone, Debug)]
pub(crate) struct Adapter {
    pub id: u64,
    pub name: String,
    pub kind: &'static str,
    pub index: u32,
    pub link: u64,
    pub received: u64,
    pub sent: u64,
    pub mtu: u32,
    pub rates: Option<(u64, u64)>,
    pub ipv4: Vec<Ipv4Addr>,
    pub ipv6: Vec<Ipv6Addr>,
    pub dns_servers: Vec<IpAddr>,
    pub gateways: Vec<IpAddr>,
    pub route_metric: Option<u32>,
    pub is_vpn: bool,
    hardware: bool,
}

impl Adapter {
    pub fn update_rates(&mut self, previous: &Self, elapsed: Duration) {
        let seconds = elapsed.as_secs_f64();
        if seconds >= 0.1
            && let (Some(down), Some(up)) = (
                self.received.checked_sub(previous.received),
                self.sent.checked_sub(previous.sent),
            )
        {
            self.rates = Some(((down as f64 / seconds) as u64, (up as f64 / seconds) as u64));
        }
    }
}

struct Table(*mut MIB_IF_TABLE2);

impl Drop for Table {
    fn drop(&mut self) {
        unsafe {
            FreeMibTable(self.0.cast());
        }
    }
}

struct ForwardTable(*mut MIB_IPFORWARD_TABLE2);

impl Drop for ForwardTable {
    fn drop(&mut self) {
        unsafe {
            FreeMibTable(self.0.cast());
        }
    }
}

fn sockaddr_to_ip(addr: SOCKET_ADDRESS) -> Option<IpAddr> {
    if addr.lpSockaddr.is_null() || addr.iSockaddrLength < 16 {
        return None;
    }
    let family = unsafe { (*addr.lpSockaddr).sa_family };
    if family == AF_INET {
        let sin = unsafe { &*(addr.lpSockaddr.cast::<SOCKADDR_IN>()) };
        let bytes = unsafe { sin.sin_addr.S_un.S_un_b };
        Some(IpAddr::V4(Ipv4Addr::new(
            bytes.s_b1, bytes.s_b2, bytes.s_b3, bytes.s_b4,
        )))
    } else if family == AF_INET6 && addr.iSockaddrLength >= 28 {
        let sin6 = unsafe { &*(addr.lpSockaddr.cast::<SOCKADDR_IN6>()) };
        let bytes = unsafe { sin6.sin6_addr.u.Byte };
        Some(IpAddr::V6(Ipv6Addr::from(bytes)))
    } else {
        None
    }
}

#[derive(Default)]
struct ExtraInfo {
    ipv4: Vec<Ipv4Addr>,
    ipv6: Vec<Ipv6Addr>,
    dns: Vec<IpAddr>,
    gateways: Vec<IpAddr>,
}

fn adapter_addresses() -> HashMap<u64, ExtraInfo> {
    let mut map = HashMap::new();
    let mut size = 32_768u32;
    let mut buf = vec![0u8; size as usize];
    for _ in 0..3 {
        let code = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                GAA_FLAG_INCLUDE_GATEWAYS,
                null_mut(),
                buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut size,
            )
        };
        if code == ERROR_BUFFER_OVERFLOW {
            buf.resize(size as usize, 0);
            continue;
        }
        if code != ERROR_SUCCESS {
            return map;
        }
        let mut ptr = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        while !ptr.is_null() {
            let row = unsafe { &*ptr };
            let luid = unsafe { row.Luid.Value };
            let mut info = ExtraInfo::default();
            let mut u = row.FirstUnicastAddress;
            while !u.is_null() {
                let item = unsafe { &*u };
                match sockaddr_to_ip(item.Address) {
                    Some(IpAddr::V4(v4)) if !v4.is_link_local() => info.ipv4.push(v4),
                    Some(IpAddr::V6(v6)) if !v6.is_unicast_link_local() => info.ipv6.push(v6),
                    _ => {}
                }
                u = item.Next;
            }
            let mut d = row.FirstDnsServerAddress;
            while !d.is_null() {
                let item = unsafe { &*d };
                if let Some(ip) = sockaddr_to_ip(item.Address) {
                    info.dns.push(ip);
                }
                d = item.Next;
            }
            let mut g = row.FirstGatewayAddress;
            while !g.is_null() {
                let item = unsafe { &*g };
                if let Some(ip) = sockaddr_to_ip(item.Address) {
                    info.gateways.push(ip);
                }
                g = item.Next;
            }
            map.insert(luid, info);
            ptr = row.Next;
        }
        break;
    }
    map
}

fn default_route_metrics() -> HashMap<u64, u32> {
    let mut map = HashMap::new();
    let mut raw = null_mut();
    if unsafe { GetIpForwardTable2(AF_INET, &mut raw) } != ERROR_SUCCESS || raw.is_null() {
        return map;
    }
    let table = ForwardTable(raw);
    let rows = unsafe {
        std::slice::from_raw_parts(
            addr_of!((*table.0).Table).cast::<MIB_IPFORWARD_ROW2>(),
            (*table.0).NumEntries as usize,
        )
    };
    for row in rows {
        if row.DestinationPrefix.PrefixLength == 0 {
            let luid = unsafe { row.InterfaceLuid.Value };
            map.entry(luid)
                .and_modify(|m: &mut u32| *m = (*m).min(row.Metric))
                .or_insert(row.Metric);
        }
    }
    map
}

pub(crate) fn adapters() -> io::Result<Vec<Adapter>> {
    let mut raw = null_mut();
    let result = unsafe { GetIfTable2(&mut raw) };
    if result != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    if raw.is_null() {
        return Ok(Vec::new());
    }
    let table = Table(raw);
    let rows = unsafe {
        std::slice::from_raw_parts(
            addr_of!((*table.0).Table).cast::<MIB_IF_ROW2>(),
            (*table.0).NumEntries as usize,
        )
    };
    let extras = adapter_addresses();
    let metrics = default_route_metrics();
    let mut adapters = Vec::new();
    for row in rows {
        const HARDWARE_INTERFACE: u8 = 1;
        const FILTER_INTERFACE: u8 = 2;
        let flags = row.InterfaceAndOperStatusFlags._bitfield;
        if row.OperStatus != IfOperStatusUp
            || row.Type == IF_TYPE_SOFTWARE_LOOPBACK
            || flags & FILTER_INTERFACE != 0
        {
            continue;
        }
        let kind = match row.Type {
            IF_TYPE_ETHERNET_CSMACD => "Ethernet",
            IF_TYPE_IEEE80211 => "Wi-Fi",
            IF_TYPE_WWANPP | IF_TYPE_WWANPP2 => "Мобильный",
            IF_TYPE_TUNNEL | IF_TYPE_PPP => "Туннель",
            _ => "Сеть",
        };
        let name = |units: &[u16]| {
            let last = units.iter().position(|c| *c == 0).unwrap_or(units.len());
            String::from_utf16_lossy(&units[..last])
        };
        let alias = name(&row.Alias);
        let desc = name(&row.Description);
        let id = unsafe { row.InterfaceLuid.Value };
        let extra = extras.get(&id);
        let is_vpn = crate::killswitch::net::is_tunnel_adapter(row.Type, &alias, &desc);
        adapters.push(Adapter {
            id,
            name: if alias.is_empty() { desc } else { alias },
            kind,
            index: row.InterfaceIndex,
            link: row.ReceiveLinkSpeed,
            received: row.InOctets,
            sent: row.OutOctets,
            mtu: row.Mtu,
            rates: None,
            ipv4: extra.map_or_else(Vec::new, |e| e.ipv4.clone()),
            ipv6: extra.map_or_else(Vec::new, |e| e.ipv6.clone()),
            dns_servers: extra.map_or_else(Vec::new, |e| e.dns.clone()),
            gateways: extra.map_or_else(Vec::new, |e| e.gateways.clone()),
            route_metric: metrics.get(&id).copied(),
            is_vpn,
            hardware: flags & HARDWARE_INTERFACE != 0,
        });
    }
    adapters.sort_unstable_by_key(|adapter| (!adapter.hardware, adapter.index));
    Ok(adapters)
}

pub(crate) fn system_dns_summary() -> Vec<String> {
    adapters()
        .unwrap_or_default()
        .into_iter()
        .filter(|adapter| !adapter.dns_servers.is_empty())
        .map(|adapter| {
            let dns = adapter
                .dns_servers
                .iter()
                .take(3)
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            format!("{} ({}) → {}", adapter.name, adapter.kind, dns)
        })
        .collect()
}

#[derive(Clone, Debug)]
pub(crate) struct TcpDiagnostics {
    pub autotuning: String,
    pub ecn: String,
    pub rsc: String,
    pub smb_multichannel: String,
    pub delivery_opt: String,
    pub mptcp_note: &'static str,
}

fn read_hklm_dword(subkey: &str, name: &str) -> Option<u32> {
    let mut handle = null_mut();
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            crate::system::wide(subkey).as_ptr(),
            0,
            KEY_QUERY_VALUE | KEY_WOW64_64KEY,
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
        let res = RegQueryValueExW(
            handle,
            crate::system::wide(name).as_ptr(),
            null_mut(),
            &mut kind,
            (&mut val as *mut u32).cast(),
            &mut size,
        );
        RegCloseKey(handle);
        res
    };
    (code == ERROR_SUCCESS && kind == REG_DWORD && size == 4).then_some(val)
}

/// Reads local Windows TCP, offload, SMB Multichannel, and Delivery Optimization parameters.
pub(crate) fn read_tcp_diagnostics() -> io::Result<TcpDiagnostics> {
    let mut autotuning = "неизвестно".to_owned();
    let mut ecn = "неизвестно".to_owned();
    let mut rsc = "неизвестно".to_owned();

    let out = Command::new("netsh")
        .args(["interface", "tcp", "show", "global"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .probe_output(8)?;
    if !out.status.success() {
        return Err(io::Error::other(
            "Не удалось прочитать настройки TCP через netsh.",
        ));
    }
    {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            if let Some((_, rhs)) = line.split_once(':') {
                let lower = line.to_ascii_lowercase();
                let val = rhs.trim().to_owned();
                if lower.contains("auto-tuning") || lower.contains("автонастройк") {
                    autotuning = val;
                } else if lower.contains("ecn") {
                    ecn = val;
                } else if lower.contains("receive segment coalescing") || lower.contains("rsc") {
                    rsc = val;
                }
            }
        }
    }

    let smb = read_hklm_dword(
        r"SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters",
        "EnableMultiChannel",
    );
    let smb_multichannel = match smb {
        Some(0) => "отключён".into(),
        _ => "включён по умолчанию (локальная сеть)".into(),
    };
    let do_mode = read_hklm_dword(
        r"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization",
        "DODownloadMode",
    );
    let delivery_opt = match do_mode {
        Some(v) => format!("политика DODownloadMode = {v}"),
        None => "по умолчанию (обновления Windows)".into(),
    };

    Ok(TcpDiagnostics {
        autotuning,
        ecn,
        rsc,
        smb_multichannel,
        delivery_opt,
        mptcp_note: "MPTCP и bonding одного потока требуют поддержки на обоих концах / шлюзе (отдельный этап).",
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ChannelConfig {
    pub luid: u64,
    pub name: String,
    pub independent_wan: bool,
    pub metered: bool,
    pub quota_mib: Option<u64>,
    pub used_bytes: u64,
    pub enabled: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ChannelStore {
    pub version: u8,
    pub channels: Vec<ChannelConfig>,
}

impl ChannelStore {
    fn path() -> io::Result<PathBuf> {
        Ok(profiles::data_dir()?.join("channels.v1.json"))
    }

    pub fn load() -> io::Result<Self> {
        Self::load_from(&Self::path()?)
    }

    pub fn load_from(path: &Path) -> io::Result<Self> {
        match fs::read(path) {
            Ok(bytes) => {
                let parsed: Self = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
                if parsed.version != 1 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Неизвестная версия настроек каналов.",
                    ));
                }
                Ok(parsed)
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Self {
                version: 1,
                channels: Vec::new(),
            }),
            Err(err) => Err(err),
        }
    }

    pub fn save(&self) -> io::Result<()> {
        fs::create_dir_all(profiles::data_dir()?)?;
        self.save_to(&Self::path()?)
    }

    pub fn save_to(&self, path: &Path) -> io::Result<()> {
        let payload = Self {
            version: 1,
            channels: self.channels.clone(),
        };
        let mut bytes = serde_json::to_vec_pretty(&payload).map_err(io::Error::other)?;
        bytes.push(b'\n');
        profiles::write_atomic(path, &bytes)
    }

    pub fn get(&self, luid: u64) -> Option<&ChannelConfig> {
        self.channels.iter().find(|c| c.luid == luid)
    }

    pub fn upsert(&mut self, cfg: ChannelConfig) {
        if let Some(existing) = self.channels.iter_mut().find(|c| c.luid == cfg.luid) {
            *existing = cfg;
        } else {
            self.channels.push(cfg);
        }
    }

    pub fn record_usage(&mut self, luid: u64, name: &str, bytes: u64) {
        if let Some(existing) = self.channels.iter_mut().find(|c| c.luid == luid) {
            existing.used_bytes = existing.used_bytes.saturating_add(bytes);
        } else {
            self.channels.push(ChannelConfig {
                luid,
                name: name.into(),
                independent_wan: false,
                metered: false,
                quota_mib: None,
                used_bytes: bytes,
                enabled: true,
            });
        }
    }

    pub fn remaining_quota(&self, luid: u64) -> Option<u64> {
        let cfg = self.get(luid)?;
        let quota_bytes = cfg.quota_mib?.saturating_mul(1024 * 1024);
        Some(quota_bytes.saturating_sub(cfg.used_bytes))
    }

    pub fn eligible_multi_wan<'a>(&self, all: &'a [Adapter]) -> Vec<&'a Adapter> {
        all.iter()
            .filter(|a| {
                !a.ipv4.is_empty()
                    && !a.is_vpn
                    && self.get(a.id).is_some_and(|cfg| {
                        cfg.enabled
                            && cfg.independent_wan
                            && cfg
                                .quota_mib
                                .is_none_or(|mib| cfg.used_bytes < mib.saturating_mul(1024 * 1024))
                    })
            })
            .collect()
    }
}

/// Local TCP/HTTP CONNECT forwarder bound to a specific Windows interface via bind + IP_UNICAST_IF.
pub(crate) struct BoundProxy {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    transferred: Arc<AtomicU64>,
    worker: Option<JoinHandle<()>>,
}

impl BoundProxy {
    pub fn start(bind_ip: Option<Ipv4Addr>, if_index: Option<u32>) -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let transferred = Arc::new(AtomicU64::new(0));
        let bytes_bg = Arc::clone(&transferred);
        let worker = thread::Builder::new()
            .name("takt-bound-proxy".into())
            .spawn(move || {
                while !stop_bg.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let counter = Arc::clone(&bytes_bg);
                            let _ = thread::Builder::new().name("takt-proxy-conn".into()).spawn(
                                move || {
                                    let _ = handle_proxy_client(stream, bind_ip, if_index, counter);
                                },
                            );
                        }
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
            })?;
        Ok(Self {
            addr,
            stop,
            transferred,
            worker: Some(worker),
        })
    }

    pub fn proxy_authority(&self) -> String {
        self.addr.to_string()
    }

    pub fn bytes_transferred(&self) -> u64 {
        self.transferred.load(Ordering::Relaxed)
    }
}

impl Drop for BoundProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(150));
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

fn connect_bound(
    target: &str,
    bind_ip: Option<Ipv4Addr>,
    if_index: Option<u32>,
) -> io::Result<TcpStream> {
    let addrs: Vec<SocketAddr> = target.to_socket_addrs()?.collect();
    let remote = addrs
        .into_iter()
        .find(|a| a.is_ipv4())
        .ok_or_else(|| io::Error::other("IPv4-адрес узла не найден."))?;
    if bind_ip.is_none() && if_index.is_none() {
        return TcpStream::connect_timeout(&remote, Duration::from_secs(8));
    }
    let SocketAddr::V4(remote_v4) = remote else {
        unreachable!();
    };
    let raw = unsafe { socket(AF_INET as i32, SOCK_STREAM, IPPROTO_TCP) };
    if raw == INVALID_SOCKET {
        return Err(io::Error::last_os_error());
    }
    let configure_and_connect = || -> io::Result<()> {
        if let Some(index) = if_index {
            let be_index = index.to_be();
            let rc = unsafe {
                setsockopt(
                    raw,
                    IPPROTO_IP,
                    IP_UNICAST_IF,
                    (&be_index as *const u32).cast(),
                    std::mem::size_of::<u32>() as i32,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        if let Some(ip) = bind_ip {
            let local_sa = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: 0,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(ip.octets()),
                    },
                },
                sin_zero: [0; 8],
            };
            let rc = unsafe {
                bind(
                    raw,
                    (&local_sa as *const SOCKADDR_IN).cast::<SOCKADDR>(),
                    std::mem::size_of::<SOCKADDR_IN>() as i32,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        let remote_sa = SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: remote_v4.port().to_be(),
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(remote_v4.ip().octets()),
                },
            },
            sin_zero: [0; 8],
        };
        let rc = unsafe {
            connect(
                raw,
                (&remote_sa as *const SOCKADDR_IN).cast::<SOCKADDR>(),
                std::mem::size_of::<SOCKADDR_IN>() as i32,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    };
    if let Err(err) = configure_and_connect() {
        unsafe { closesocket(raw) };
        return Err(err);
    }
    Ok(unsafe { TcpStream::from_raw_socket(raw as RawSocket) })
}

fn handle_proxy_client(
    mut client: TcpStream,
    bind_ip: Option<Ipv4Addr>,
    if_index: Option<u32>,
    counter: Arc<AtomicU64>,
) -> io::Result<()> {
    client.set_nonblocking(false)?;
    client.set_read_timeout(Some(Duration::from_secs(15)))?;
    client.set_write_timeout(Some(Duration::from_secs(15)))?;
    let mut reader = BufReader::new(client.try_clone()?);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line)? == 0 {
        return Ok(());
    }
    let mut header_lines = Vec::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        header_lines.push(line);
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 3 {
        return Ok(());
    }
    if parts[0].eq_ignore_ascii_case("CONNECT") {
        let mut upstream = connect_bound(parts[1], bind_ip, if_index)?;
        client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
        let mut u_read = upstream.try_clone()?;
        let mut c_write = client.try_clone()?;
        let cnt_a = Arc::clone(&counter);
        let t1 = thread::spawn(move || {
            let mut buf = [0u8; 32 * 1024];
            while let Ok(n) = u_read.read(&mut buf) {
                if n == 0 {
                    break;
                }
                cnt_a.fetch_add(n as u64, Ordering::Relaxed);
                if c_write.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        });
        let mut buf = [0u8; 32 * 1024];
        while let Ok(n) = reader.read(&mut buf) {
            if n == 0 {
                break;
            }
            counter.fetch_add(n as u64, Ordering::Relaxed);
            if upstream.write_all(&buf[..n]).is_err() {
                break;
            }
        }
        let _ = t1.join();
    } else {
        let parsed = url::Url::parse(parts[1]).map_err(|_| io::Error::other("Неверный URL"))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| io::Error::other("Нет хоста"))?;
        let port = parsed.port_or_known_default().unwrap_or(80);
        let mut upstream = connect_bound(&format!("{host}:{port}"), bind_ip, if_index)?;
        let mut path = parsed.path().to_owned();
        if let Some(q) = parsed.query() {
            path.push('?');
            path.push_str(q);
        }
        write!(upstream, "{} {} {}\r\n", parts[0], path, parts[2])?;
        for line in header_lines {
            if !line.to_ascii_lowercase().starts_with("proxy-connection:") {
                upstream.write_all(line.as_bytes())?;
            }
        }
        upstream.write_all(b"Connection: close\r\n\r\n")?;
        let mut buf = [0u8; 32 * 1024];
        while let Ok(n) = upstream.read(&mut buf) {
            if n == 0 {
                break;
            }
            counter.fetch_add(n as u64, Ordering::Relaxed);
            if client.write_all(&buf[..n]).is_err() {
                break;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_store_tracks_quotas_and_multi_wan_eligibility() {
        let dir = std::env::temp_dir().join(format!("takt-chan-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("channels.json");
        let mut store = ChannelStore::load_from(&path).unwrap();
        store.upsert(ChannelConfig {
            luid: 101,
            name: "Ethernet".into(),
            independent_wan: true,
            metered: false,
            quota_mib: Some(10),
            used_bytes: 0,
            enabled: true,
        });
        store.upsert(ChannelConfig {
            luid: 102,
            name: "USB Modem".into(),
            independent_wan: true,
            metered: true,
            quota_mib: Some(1),
            used_bytes: 1024 * 1024,
            enabled: true,
        });
        store.save_to(&path).unwrap();
        let loaded = ChannelStore::load_from(&path).unwrap();
        assert_eq!(loaded.remaining_quota(101), Some(10 * 1024 * 1024));
        assert_eq!(loaded.remaining_quota(102), Some(0));

        let fake = |id: u64, name: &str| Adapter {
            id,
            name: name.into(),
            kind: "Ethernet",
            index: 1,
            link: 1_000_000_000,
            received: 0,
            sent: 0,
            mtu: 1500,
            rates: None,
            ipv4: vec![Ipv4Addr::new(192, 168, 1, 2)],
            ipv6: Vec::new(),
            dns_servers: Vec::new(),
            gateways: Vec::new(),
            route_metric: Some(10),
            is_vpn: false,
            hardware: true,
        };
        let adapters = [fake(101, "Ethernet"), fake(102, "USB Modem")];
        let eligible = loaded.eligible_multi_wan(&adapters);
        assert_eq!(eligible.len(), 1);
        assert_eq!(eligible[0].id, 101);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bound_proxy_forwards_loopback_http_and_counts_bytes() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let target_addr = server.local_addr().unwrap();
        let srv_thread = thread::spawn(move || {
            let (mut sock, _) = server.accept().unwrap();
            let mut reader = BufReader::new(&sock);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert!(line.starts_with("GET /ping"));
            loop {
                line.clear();
                if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                    break;
                }
            }
            drop(reader);
            let _ = sock.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong",
            );
        });
        let proxy = BoundProxy::start(None, None).unwrap();
        let mut client = TcpStream::connect(proxy.proxy_authority()).unwrap();
        write!(
            client,
            "GET http://{target_addr}/ping HTTP/1.1\r\nHost: {target_addr}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();
        assert!(resp.ends_with("pong"));
        assert!(proxy.bytes_transferred() >= 4);
        srv_thread.join().unwrap();
    }
}
