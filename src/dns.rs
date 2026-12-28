use crate::probe::ProbeCommand;
use crate::{network, profiles, system::wide};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::ffi::OsString;
use std::fs;
use std::io;
use std::net::IpAddr;
use std::os::windows::{ffi::OsStringExt, process::CommandExt};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::ptr::null;
use url::Host;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_CANCELLED, ERROR_SUCCESS, HWND, WAIT_OBJECT_0,
};
use windows_sys::Win32::System::Com::{
    COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
};
use windows_sys::Win32::System::Registry::{
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_ENUMERATE_SUB_KEYS, KEY_QUERY_VALUE,
    KEY_WOW64_64KEY, REG_EXPAND_SZ, REG_MULTI_SZ, REG_SZ, RegCloseKey, RegEnumKeyExW,
    RegOpenKeyExW, RegQueryValueExW,
};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, GetExitCodeProcess, INFINITE, WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::{
    SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;
use windows_sys::core::w;

const OWNER: &str = "Takt/SystemStudio/DNS/v1";
const HELPER: &str = "--takt-dns";
const PS_INIT: &str = r#"
$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
$PSModuleAutoLoadingPreference = 'None'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
Import-Module "$PSHOME\Modules\Microsoft.PowerShell.Utility\Microsoft.PowerShell.Utility.psd1"
Import-Module "$PSHOME\Modules\DnsClient\DnsClient.psd1"
"#;
const PS_READ: &str = r#"
function Entry($r) {
    @{
        id = [string]$r.Name
        names = @($r.Namespace)
        servers = @(([string[]]$r.NameServers -join ',') -split '[,;\s]+' | Where-Object { $_ })
        label = [string]$r.DisplayName
        comment = [string]$r.Comment
        has_options = [bool]($r.DirectAccessEnabled -or $r.DnsSecEnabled -or $r.DnsSecValidationRequired -or $r.DnsSecQueryIPsecRequired -or $r.IPsecCARestriction)
    }
}
$local = @(DnsClient\Get-DnsClientNrptRule | ForEach-Object { Entry $_ })
$effective = @(DnsClient\Get-DnsClientNrptPolicy -Effective | ForEach-Object { Entry $_ })
ConvertTo-Json -InputObject @{local=$local;effective=$effective} -Depth 5 -Compress
"#;
const PS_ADD: &str = r#"
$n = $env:TAKT_DNS_DOMAIN
$ruleParams = @{
    Namespace = [string[]]@($n, ".$n")
    NameServers = $env:TAKT_DNS_SERVER
    DisplayName = "Takt DNS $n"
    Comment = 'Takt/SystemStudio/DNS/v1'
}
$item = DnsClient\Add-DnsClientNrptRule @ruleParams -PassThru -Confirm:$false
[string]$item.Name
"#;
const PS_SET: &str = r#"
DnsClient\Set-DnsClientNrptRule -Name $env:TAKT_DNS_ID -NameServers $env:TAKT_DNS_SERVER -Confirm:$false
"#;
const PS_REMOVE: &str = r#"
DnsClient\Remove-DnsClientNrptRule -Name $env:TAKT_DNS_ID -Force -Confirm:$false
"#;

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

pub(crate) fn domain(input: &str) -> io::Result<String> {
    let input = input.trim().strip_suffix('.').unwrap_or(input.trim());
    let parsed = Host::parse(input);
    if let Ok(Host::Domain(name)) = parsed
        && name.len() <= 253
        && name.contains('.')
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return Ok(name.to_ascii_lowercase());
    }
    Err(invalid("Введите домен вида example.org, без URL и маски."))
}

pub(crate) fn server(input: &str) -> io::Result<IpAddr> {
    input
        .trim()
        .parse()
        .ok()
        .filter(|ip: &IpAddr| !ip.is_unspecified() && !ip.is_multicast())
        .filter(|ip| *ip != IpAddr::V4(std::net::Ipv4Addr::BROADCAST))
        .ok_or_else(|| invalid("Введите один IPv4 или IPv6 адрес DNS-сервера."))
}

fn covers(parent: &str, child: &str) -> bool {
    parent.eq_ignore_ascii_case(child)
        || child
            .strip_suffix(parent)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn overlaps(namespace: &str, name: &str) -> bool {
    if namespace == "." {
        return true;
    }
    let alias = namespace.trim_end_matches('.').to_ascii_lowercase();
    match alias.strip_prefix('.') {
        Some(suffix) => covers(suffix, name) || covers(name, suffix),
        None => covers(name, &alias),
    }
}

fn guid(value: &str) -> bool {
    if value.len() != 38 || !value.starts_with('{') || !value.ends_with('}') {
        return false;
    }
    value.as_bytes()[1..37]
        .iter()
        .enumerate()
        .all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                *byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

#[derive(Clone, Debug, Deserialize)]
struct Entry {
    id: String,
    names: Vec<String>,
    servers: Vec<String>,
    label: String,
    comment: String,
    has_options: bool,
}

impl Entry {
    fn exact_scope(&self, domain: &str) -> bool {
        self.names.len() == 2
            && self.names.iter().any(|part| part == domain)
            && self
                .names
                .iter()
                .any(|part| part.strip_prefix('.') == Some(domain))
    }

    fn matches(&self, name: &str) -> bool {
        self.names.iter().any(|namespace| overlaps(namespace, name))
    }

    fn owned(&self, name: &str) -> bool {
        guid(&self.id)
            && self.comment == OWNER
            && self.label == format!("Takt DNS {name}")
            && self.exact_scope(name)
            && self.single_server().is_some()
            && !self.has_options
    }

    fn takt_domain(&self) -> Option<String> {
        if !guid(&self.id) || self.comment != OWNER || self.has_options {
            return None;
        }
        let dom = self.label.strip_prefix("Takt DNS ")?;
        self.exact_scope(dom).then(|| dom.to_owned())
    }

    fn single_server(&self) -> Option<IpAddr> {
        if let [value] = self.servers.as_slice() {
            return server(value).ok();
        }
        None
    }
}

#[derive(Debug, Deserialize)]
struct State {
    local: Vec<Entry>,
    effective: Vec<Entry>,
}

#[derive(Debug)]
pub(crate) struct Review {
    pub name: String,
    pub proposed: Option<IpAddr>,
    pub current: Option<IpAddr>,
    pub effective: bool,
    pub conflict: Option<String>,
    pub gpo_conflict: bool,
    pub active_vpns: Vec<String>,
    guard: String,
}

impl Review {
    pub fn can_apply(&self) -> bool {
        self.conflict.is_none()
            && !self.gpo_conflict
            && self.proposed.is_some()
            && (self.current != self.proposed || !self.effective)
    }
}

fn read_gpo_namespaces() -> Vec<String> {
    let subkey = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";
    let mut handle = std::ptr::null_mut();
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            wide(subkey).as_ptr(),
            0,
            KEY_ENUMERATE_SUB_KEYS | KEY_WOW64_64KEY,
            &mut handle,
        )
    } != ERROR_SUCCESS
    {
        return Vec::new();
    }
    let mut namespaces = Vec::new();
    for index in 0..512 {
        let mut name = [0u16; 256];
        let mut len = name.len() as u32;
        if unsafe {
            RegEnumKeyExW(
                handle,
                index,
                name.as_mut_ptr(),
                &mut len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        } != ERROR_SUCCESS
        {
            break;
        }
        let key_name = String::from_utf16_lossy(&name[..len as usize]);
        let mut sub = std::ptr::null_mut();
        if unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                wide(format!(r"{subkey}\{key_name}")).as_ptr(),
                0,
                KEY_QUERY_VALUE | KEY_WOW64_64KEY,
                &mut sub,
            )
        } == ERROR_SUCCESS
        {
            let mut kind = 0u32;
            let mut buf = [0u16; 512];
            let mut bytes = (buf.len() * 2) as u32;
            let code = unsafe {
                RegQueryValueExW(
                    sub,
                    w!("Name"),
                    null(),
                    &mut kind,
                    buf.as_mut_ptr().cast(),
                    &mut bytes,
                )
            };
            if code == ERROR_SUCCESS && matches!(kind, REG_SZ | REG_MULTI_SZ | REG_EXPAND_SZ) {
                let text = String::from_utf16_lossy(&buf[..(bytes as usize / 2).min(buf.len())]);
                for part in text.split('\0').filter(|s| !s.trim().is_empty()) {
                    namespaces.push(part.trim().to_owned());
                }
            }
            unsafe { RegCloseKey(sub) };
        }
    }
    unsafe { RegCloseKey(handle) };
    namespaces
}

fn check_gpo_overlap(gpo_namespaces: &[String], domain_name: &str) -> bool {
    gpo_namespaces.iter().any(|ns| overlaps(ns, domain_name))
}

fn active_vpn_names() -> Vec<String> {
    network::adapters()
        .unwrap_or_default()
        .into_iter()
        .filter(|adapter| adapter.kind == "Туннель")
        .map(|adapter| adapter.name)
        .collect()
}

impl State {
    fn effective(&self, name: &str, server: IpAddr) -> bool {
        let suffix = format!(".{name}");
        [name, &suffix].into_iter().all(|namespace| {
            let mut entries = self
                .effective
                .iter()
                .filter(|entry| entry.names.iter().any(|part| part == namespace));
            entries
                .next()
                .is_some_and(|row| row.single_server() == Some(server))
                && entries.next().is_none()
        })
    }

    fn own(&self, name: &str) -> Option<&Entry> {
        let mut result = self.local.iter().filter(|entry| entry.owned(name));
        let entry = result.next()?;
        result.next().is_none().then_some(entry)
    }

    fn takt_rules(&self) -> Vec<(String, IpAddr)> {
        let mut rules: Vec<_> = self
            .local
            .iter()
            .filter_map(|entry| Some((entry.takt_domain()?, entry.single_server()?)))
            .collect();
        rules.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        rules
    }

    fn review(&self, name: String, proposed: Option<IpAddr>) -> Review {
        let own = self.own(&name);
        let current = own.and_then(Entry::single_server);
        let effective = current.is_some_and(|server| self.effective(&name, server));
        let relevant_local = self.local.iter().filter(|entry| entry.matches(&name));
        let relevant_effective = self.effective.iter().filter(|entry| entry.matches(&name));
        let conflict = relevant_local
            .clone()
            .find(|entry| own.is_none_or(|own| own.id != entry.id))
            .or_else(|| {
                relevant_effective.clone().find(|entry| {
                    !effective
                        || entry.single_server() != current
                        || entry.has_options
                        || entry
                            .names
                            .iter()
                            .any(|part| part != &name && part.strip_prefix('.') != Some(&name))
                })
            })
            .and_then(|entry| {
                entry
                    .names
                    .iter()
                    .find(|part| overlaps(part, &name))
                    .cloned()
            });
        let gpo_conflict = check_gpo_overlap(&read_gpo_namespaces(), &name);
        let active_vpns = active_vpn_names();
        let mut keys: Vec<_> = relevant_local
            .map(|e| (1, e))
            .chain(relevant_effective.map(|e| (2, e)))
            .map(|(kind, e)| {
                format!(
                    "{kind}|{:?}|{:?}|{:?}|{:?}|{:?}|{}",
                    e.id, e.names, e.servers, e.label, e.comment, e.has_options
                )
            })
            .collect();
        keys.sort_unstable();
        let guard = format!("{:x}", Sha256::digest(keys.join("\n")));
        Review {
            name,
            proposed,
            current,
            effective,
            conflict,
            gpo_conflict,
            active_vpns,
            guard,
        }
    }
}

fn shell(script: &str, env: &[(&str, &str)]) -> io::Result<String> {
    let mut buffer = vec![0; 32768];
    let len = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if len == 0 || len >= buffer.len() {
        return Err(io::Error::last_os_error());
    }
    let path = PathBuf::from(OsString::from_wide(&buffer[..len]))
        .join(r"WindowsPowerShell\v1.0\powershell.exe");
    let mut command = Command::new(path);
    command
        .creation_flags(CREATE_NO_WINDOW)
        .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command"])
        .arg(format!("{PS_INIT}\n{script}"))
        .envs(env.iter().copied());
    let output = if script == PS_READ {
        command.probe_output(15)?
    } else {
        command.output()?
    };
    if !output.status.success() {
        return Err(io::Error::other(
            "Клиент DNS Windows не смог выполнить запрос NRPT.",
        ));
    }
    String::from_utf8(output.stdout).map_err(io::Error::other)
}

fn read() -> io::Result<State> {
    serde_json::from_str(shell(PS_READ, &[])?.trim_start_matches('\u{feff}').trim())
        .map_err(|_| io::Error::other("Не удалось прочитать таблицу DNS Windows."))
}

pub(crate) type Rules = Vec<(String, IpAddr)>;

pub(crate) fn review(name: String, proposed: Option<IpAddr>) -> io::Result<(Review, Rules)> {
    let state = read()?;
    Ok((state.review(name, proposed), state.takt_rules()))
}

pub(crate) fn list_takt_rules() -> io::Result<Rules> {
    Ok(read()?.takt_rules())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BrowserDohState {
    pub browser: &'static str,
    pub mode: String,
    pub bypasses_system_nrpt: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct DnsAudit {
    pub adapter_dns: Vec<String>,
    pub browsers: Vec<BrowserDohState>,
}

fn read_policy_doh(subkey: &str) -> Option<String> {
    for root in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
        let mut handle = std::ptr::null_mut();
        if unsafe {
            RegOpenKeyExW(
                root,
                wide(subkey).as_ptr(),
                0,
                KEY_QUERY_VALUE | KEY_WOW64_64KEY,
                &mut handle,
            )
        } == ERROR_SUCCESS
        {
            let mut kind = 0u32;
            let mut buf = [0u16; 128];
            let mut bytes = (buf.len() * 2) as u32;
            let code = unsafe {
                let res = RegQueryValueExW(
                    handle,
                    w!("DnsOverHttpsMode"),
                    null(),
                    &mut kind,
                    buf.as_mut_ptr().cast(),
                    &mut bytes,
                );
                RegCloseKey(handle);
                res
            };
            if code == ERROR_SUCCESS && kind == REG_SZ {
                let end = buf
                    .iter()
                    .take((bytes as usize / 2).min(buf.len()))
                    .position(|c| *c == 0)
                    .unwrap_or((bytes as usize / 2).min(buf.len()));
                return Some(String::from_utf16_lossy(&buf[..end]));
            }
        }
    }
    None
}

fn parse_doh_from_local_state(json_bytes: &[u8]) -> Option<String> {
    let val: serde_json::Value = serde_json::from_slice(json_bytes).ok()?;
    val.pointer("/dns_over_https/mode")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
}

pub(crate) fn audit_dns() -> DnsAudit {
    let adapter_dns = network::system_dns_summary();
    let local_app = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let specs = [
        (
            "Google Chrome",
            r"SOFTWARE\Policies\Google\Chrome",
            r"Google\Chrome\User Data\Local State",
        ),
        (
            "Microsoft Edge",
            r"SOFTWARE\Policies\Microsoft\Edge",
            r"Microsoft\Edge\User Data\Local State",
        ),
    ];
    let mut browsers = Vec::new();
    for (label, policy_key, state_rel) in specs {
        let policy = read_policy_doh(policy_key);
        let local_state = local_app
            .as_ref()
            .and_then(|root| fs::read(root.join(state_rel)).ok())
            .and_then(|bytes| parse_doh_from_local_state(&bytes));
        let mode = policy.or(local_state).unwrap_or_else(|| "automatic".into());
        let bypasses_system_nrpt = matches!(mode.as_str(), "automatic" | "secure");
        browsers.push(BrowserDohState {
            browser: label,
            mode,
            bypasses_system_nrpt,
        });
    }
    DnsAudit {
        adapter_dns,
        browsers,
    }
}

/// Launches Chrome or Edge in an isolated Takt profile with DoH disabled so Windows NRPT applies.
pub(crate) fn launch_browser_system_dns(browser: crate::proxy::Browser) -> io::Result<()> {
    if !matches!(
        browser,
        crate::proxy::Browser::Chrome | crate::proxy::Browser::Edge
    ) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Отключение DoH для системного DNS поддержано для Chrome и Edge.",
        ));
    }
    let executable = browser.executable()?;
    let slug = match browser {
        crate::proxy::Browser::Chrome => "chrome-sysdns",
        crate::proxy::Browser::Edge => "edge-sysdns",
        _ => unreachable!(),
    };
    let data = profiles::data_dir()?.join("browser-profiles").join(slug);
    fs::create_dir_all(&data)?;
    let mut directory = OsString::from("--user-data-dir=");
    directory.push(data);
    Command::new(executable)
        .args([
            "--no-first-run",
            "--disable-background-mode",
            "--new-window",
            "--disable-features=DnsOverHttps",
        ])
        .arg(directory)
        .arg("about:blank")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok(())
}

#[derive(Clone, Copy)]
pub(crate) enum Change {
    Apply,
    Remove,
}

fn rollback(name: &str, id: &str, requested: IpAddr, previous: Option<IpAddr>) -> bool {
    let found = read().ok().is_some_and(|current| {
        current.local.iter().any(|entry| {
            entry.id == id && entry.owned(name) && entry.single_server() == Some(requested)
        })
    });
    if !found {
        return false;
    }
    let applied = if let Some(previous) = previous {
        shell(
            PS_SET,
            &[
                ("TAKT_DNS_ID", id),
                ("TAKT_DNS_SERVER", &previous.to_string()),
            ],
        )
        .is_ok()
    } else {
        shell(PS_REMOVE, &[("TAKT_DNS_ID", id)]).is_ok()
    };
    applied
        && read().is_ok_and(|state| {
            match (state.local.iter().find(|entry| entry.id == id), previous) {
                (None, None) => true,
                (Some(entry), Some(ip)) => entry.owned(name) && entry.single_server() == Some(ip),
                _ => false,
            }
        })
}

fn mutate(change: Change, name: String, requested: Option<IpAddr>, guard: &str) -> io::Result<i32> {
    let state = read()?;
    let review = state.review(name.clone(), requested);
    if review.guard != guard {
        return Ok(10);
    }
    let own = state.own(&name);
    match change {
        Change::Remove => {
            let Some(own) = own else {
                return Ok(10);
            };
            shell(PS_REMOVE, &[("TAKT_DNS_ID", &own.id)])?;
            Ok(if read()?.local.iter().any(|entry| entry.id == own.id) {
                12
            } else {
                0
            })
        }
        Change::Apply => {
            if !review.can_apply() {
                return Ok(10);
            }
            let requested = requested.unwrap();
            let ip = requested.to_string();
            let id = if let Some(own) = own {
                shell(
                    PS_SET,
                    &[("TAKT_DNS_ID", &own.id), ("TAKT_DNS_SERVER", &ip)],
                )?;
                own.id.clone()
            } else {
                shell(
                    PS_ADD,
                    &[("TAKT_DNS_DOMAIN", &name), ("TAKT_DNS_SERVER", &ip)],
                )?
                .trim()
                .to_owned()
            };
            if read().ok().is_some_and(|after| {
                after
                    .review(name.clone(), Some(requested))
                    .conflict
                    .is_none()
                    && after.effective(&name, requested)
                    && after
                        .own(&name)
                        .is_some_and(|own| own.id == id && own.single_server() == Some(requested))
            }) {
                return Ok(0);
            }
            Ok(
                if guid(&id) && rollback(&name, &id, requested, review.current) {
                    11
                } else {
                    12
                },
            )
        }
    }
}

pub(crate) fn helper_mode() -> Option<i32> {
    let mut args = std::env::args_os().skip(1);
    if args.next()?.as_os_str() != HELPER {
        return None;
    }
    let status = (|| {
        let values = args
            .map(|arg| arg.into_string().ok())
            .collect::<Option<Vec<_>>>()?;
        let [op, domain_input, ip, guard] = values.as_slice() else {
            return None;
        };
        let name = domain(domain_input)
            .ok()
            .filter(|name| name == domain_input)?;
        let (change, requested) = match op.as_str() {
            "apply" => (Change::Apply, Some(server(ip).ok()?)),
            "remove" if ip == "-" => (Change::Remove, None),
            _ => return None,
        };
        if guard.len() != 64 || !guard.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        Some(mutate(change, name, requested, guard).unwrap_or(13))
    })();
    Some(status.unwrap_or(13))
}

pub(crate) fn elevate(owner: HWND, change: Change, review: &Review) -> io::Result<()> {
    let params = match change {
        Change::Apply => format!(
            "{HELPER} apply {} {} {}",
            review.name,
            review
                .proposed
                .ok_or_else(|| invalid("Введите адрес DNS-сервера."))?,
            review.guard
        ),
        Change::Remove => format!("{HELPER} remove {} - {}", review.name, review.guard),
    };
    let executable = wide(std::env::current_exe()?);
    let params = wide(params);
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        hwnd: owner,
        lpVerb: w!("runas"),
        lpFile: executable.as_ptr(),
        lpParameters: params.as_ptr(),
        nShow: SW_HIDE,
        ..Default::default()
    };
    let result = unsafe {
        let hr = CoInitializeEx(
            null(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
        );
        if hr < 0 {
            return Err(io::Error::other(format!(
                "Не удалось запустить операцию Windows (0x{:08x}).",
                hr as u32
            )));
        }
        let result = if ShellExecuteExW(&mut info) == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        };
        CoUninitialize();
        result
    };
    if let Err(error) = result {
        if error.raw_os_error() == Some(ERROR_CANCELLED as i32) {
            return Err(io::Error::other("Запрос прав администратора отменён."));
        }
        return Err(error);
    }
    if info.hProcess.is_null() {
        return Err(io::Error::other(
            "Windows не вернула состояние операции DNS.",
        ));
    }
    let mut code = 13;
    let ok = unsafe {
        let ok = WaitForSingleObject(info.hProcess, INFINITE) == WAIT_OBJECT_0
            && GetExitCodeProcess(info.hProcess, &mut code) != 0;
        CloseHandle(info.hProcess);
        ok
    };
    match (ok, code) {
        (true, 0) => Ok(()),
        (true, 10) => Err(io::Error::other(
            "Правило изменилось или конфликтует. Проверьте его снова.",
        )),
        (true, 11) => Err(io::Error::other(
            "Windows не подтвердила действие правила. Изменение отменено.",
        )),
        (true, 12) => Err(io::Error::other(
            "Windows не подтвердила состояние правила. Проверьте его снова.",
        )),
        _ => Err(io::Error::other(
            "Операция DNS не завершилась. Проверьте состояние правила.",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(names: &[&str], managed: bool) -> Entry {
        Entry {
            id: "{f0eb6fe0-824c-48b7-a30b-a849d285f63b}".into(),
            names: names.iter().map(ToString::to_string).collect(),
            servers: vec!["192.0.2.53".into()],
            label: if managed {
                "Takt DNS example.test".into()
            } else {
                String::new()
            },
            comment: if managed { OWNER.into() } else { String::new() },
            has_options: false,
        }
    }

    #[test]
    fn validates_idna_addresses_and_dns_label_boundaries() {
        assert_eq!(domain(" Пример.РФ. ").unwrap(), "xn--e1afmkfd.xn--p1ai");
        for input in [
            "*.example.test",
            "https://example.test",
            "example.test,other.test",
            "192.0.2.1",
            "no-tld",
            "a-.test",
        ] {
            assert!(domain(input).is_err(), "{input}");
        }
        for input in ["1.1.1.1:53", "::", "224.0.0.53", "255.255.255.255"] {
            assert!(server(input).is_err(), "{input}");
        }
        assert!(overlaps(".test.example.org", "one.test.example.org"));
        assert!(overlaps("one.test.example.org", "test.example.org"));
        assert!(!overlaps("test.example.org", "one.test.example.org"));
        assert!(!overlaps(".example.org", "notexample.org"));
    }

    #[test]
    fn previews_both_namespaces_and_blocks_conflicts_or_unowned_entries() {
        let owned = entry(&["example.test", ".example.test"], true);
        let mut state = State {
            local: vec![owned.clone()],
            effective: vec![
                entry(&["example.test"], false),
                entry(&[".example.test"], false),
            ],
        };
        assert_eq!(
            state.takt_rules(),
            vec![("example.test".into(), server("192.0.2.53").unwrap())]
        );
        let proposed = server("192.0.2.54").unwrap();
        let mut review = state.review("example.test".into(), Some(proposed));
        assert!(review.effective && review.can_apply());
        assert_eq!(review.current, Some(server("192.0.2.53").unwrap()));
        review.gpo_conflict = true;
        assert!(!review.can_apply());
        state
            .effective
            .push(entry(&[".private.example.test"], false));
        let blocked = state.review("example.test".into(), Some(proposed));
        assert!(!blocked.can_apply());
        assert_ne!(review.guard, blocked.guard);
        state.local[0].has_options = true;
        assert!(state.own("example.test").is_none());
    }

    #[test]
    fn parses_gpo_overlaps_and_browser_doh_local_state() {
        assert!(check_gpo_overlap(
            &[".corp.example".into()],
            "app.corp.example"
        ));
        assert!(!check_gpo_overlap(&[".corp.example".into()], "public.org"));
        assert_eq!(
            parse_doh_from_local_state(br#"{"dns_over_https":{"mode":"secure"}}"#),
            Some("secure".into())
        );
        assert_eq!(parse_doh_from_local_state(br#"{}"#), None);
    }

    #[test]
    fn reads_local_and_effective_windows_policy_without_writes() {
        let state = read().unwrap();
        assert!(!state.review("takt-smoke.test".to_owned(), None).can_apply());
    }
}
