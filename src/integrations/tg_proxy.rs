//! Интеграция с `Flowseal/tg-ws-proxy` и Telegram Desktop:
//! обнаружение exe, чтение/запись `config.json` (строго UTF-8 без BOM с сохранением
//! неизвестных полей и резервной копией), генерация secret, проверка порта и ссылка `tg://proxy`.

use super::svc;
use crate::killswitch::procs::RawProc;
use crate::{profiles, system};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::io;
use std::net::IpAddr;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TgProxyConfig {
    pub host: String,
    pub port: u16,
    pub secret: String,
    pub dc_ip: Vec<String>,
    pub extra: Map<String, Value>,
}

impl Default for TgProxyConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".into(),
            port: 1443,
            secret: String::new(),
            dc_ip: Vec::new(),
            extra: Map::new(),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct TgProxySnapshot {
    pub executable: Option<PathBuf>,
    pub install_dir: Option<PathBuf>,
    pub version: Option<String>,
    pub config_path: Option<PathBuf>,
    pub config: Option<TgProxyConfig>,
    pub running_pids: Vec<u32>,
    pub port_listening: bool,
    pub telegram_installed: bool,
}

fn find_tg_proxy_exe() -> Option<(PathBuf, Option<String>)> {
    if let Ok(data) = profiles::data_dir() {
        for base in [
            data.join("portable").join("tg-ws-proxy"),
            data.join("downloads").join("Flowseal").join("tg-ws-proxy"),
        ] {
            if let Ok(entries) = fs::read_dir(&base) {
                let mut dirs: Vec<PathBuf> = entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| p.is_dir())
                    .collect();
                dirs.sort();
                dirs.reverse();
                for dir in dirs {
                    if let Ok(files) = fs::read_dir(&dir) {
                        for f in files.flatten() {
                            let p = f.path();
                            let name = p
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or_default()
                                .to_ascii_lowercase();
                            if p.is_file()
                                && name.starts_with("tgwsproxy")
                                && name.ends_with(".exe")
                            {
                                let ver =
                                    dir.file_name().and_then(|n| n.to_str()).map(str::to_owned);
                                return Some((p, ver));
                            }
                        }
                    }
                }
            }
        }
    }

    let mut dirs = Vec::new();
    if let Some(local) = env::var_os("LOCALAPPDATA") {
        dirs.push(PathBuf::from(local).join("TgWsProxy"));
    }
    if let Some(roaming) = env::var_os("APPDATA") {
        dirs.push(PathBuf::from(roaming).join("TgWsProxy"));
    }
    if let Some(home) = env::var_os("USERPROFILE") {
        let home = PathBuf::from(home);
        dirs.push(home.join("Downloads"));
        dirs.push(home.join("Desktop"));
    }
    for dir in dirs {
        if let Ok(files) = fs::read_dir(dir) {
            for f in files.flatten() {
                let p = f.path();
                if p.is_file()
                    && p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                        let lower = n.to_ascii_lowercase();
                        lower.starts_with("tgwsproxy") && lower.ends_with(".exe")
                    })
                {
                    return Some((p, None));
                }
            }
        }
    }
    None
}

pub(crate) fn resolve_config_path(exe: Option<&Path>) -> Option<PathBuf> {
    if let Some(exe) = exe
        && let Some(parent) = exe.parent()
    {
        let portable_dir = parent.join("TgWsProxy_data");
        if portable_dir.is_dir() {
            return Some(portable_dir.join("config.json"));
        }
    }
    env::var_os("APPDATA").map(|r| PathBuf::from(r).join("TgWsProxy").join("config.json"))
}

pub(crate) fn parse_config(bytes: &[u8]) -> io::Result<TgProxyConfig> {
    let clean = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let Value::Object(mut map) = serde_json::from_slice::<Value>(clean).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidData, "Некорректный JSON config.json.")
    })?
    else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "config.json должен быть JSON-объектом.",
        ));
    };

    let host = map
        .remove("host")
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| "127.0.0.1".into());
    let port = map
        .remove("port")
        .and_then(|v| v.as_u64())
        .and_then(|n| u16::try_from(n).ok())
        .filter(|&p| p != 0)
        .unwrap_or(1443);
    let secret = map
        .remove("secret")
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default();
    let dc_ip = map
        .remove("dc_ip")
        .and_then(|v| v.as_array().cloned())
        .map(|arr| {
            arr.into_iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();

    Ok(TgProxyConfig {
        host,
        port,
        secret,
        dc_ip,
        extra: map,
    })
}

pub(crate) fn validate_config(cfg: &TgProxyConfig) -> io::Result<TgProxyConfig> {
    let host = cfg.host.trim();
    let host_ok = host == "localhost" || host.parse::<IpAddr>().is_ok();
    if !host_ok {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Хост должен быть IP-адресом (например 127.0.0.1 или 0.0.0.0) или localhost.",
        ));
    }
    if cfg.port == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Порт должен быть в диапазоне 1..65535.",
        ));
    }
    let secret = cfg.secret.trim().to_ascii_lowercase();
    if !secret.is_empty() && (secret.len() != 32 || !secret.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Secret должен быть пустым или состоять из 32 hex-символов.",
        ));
    }
    Ok(TgProxyConfig {
        host: host.to_owned(),
        port: cfg.port,
        secret,
        dc_ip: cfg.dc_ip.clone(),
        extra: cfg.extra.clone(),
    })
}

pub(crate) fn save_config_in(
    path: &Path,
    cfg: &TgProxyConfig,
    backup_root: &Path,
) -> io::Result<TgProxyConfig> {
    let clean = validate_config(cfg)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    if path.is_file()
        && let Ok(prev) = fs::read(path)
    {
        let _ = fs::create_dir_all(backup_root);
        let _ = profiles::write_atomic(&backup_root.join("tg-ws-proxy-config.bak.json"), &prev);
    }
    let mut map = clean.extra.clone();
    map.insert("host".into(), Value::String(clean.host.clone()));
    map.insert("port".into(), Value::Number(clean.port.into()));
    if !clean.secret.is_empty() {
        map.insert("secret".into(), Value::String(clean.secret.clone()));
    }
    if !clean.dc_ip.is_empty() {
        map.insert(
            "dc_ip".into(),
            Value::Array(clean.dc_ip.iter().cloned().map(Value::String).collect()),
        );
    }
    let mut bytes = serde_json::to_vec_pretty(&Value::Object(map)).map_err(io::Error::other)?;
    bytes.push(b'\n');
    // Пишем строго в UTF-8 без BOM.
    profiles::write_atomic(path, &bytes)?;
    Ok(clean)
}

pub(crate) fn save_config(path: &Path, cfg: &TgProxyConfig) -> io::Result<TgProxyConfig> {
    save_config_in(path, cfg, &profiles::data_dir()?)
}

pub(crate) fn generate_secret() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let seq = NEXT.fetch_add(1, Ordering::Relaxed);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let tick = Instant::now();
    let ptr_addr = (&seq as *const u64) as usize;
    let mut hasher = Sha256::new();
    hasher.update(now.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(seq.to_le_bytes());
    hasher.update(ptr_addr.to_le_bytes());
    hasher.update(format!("{tick:?}").as_bytes());
    format!("{:x}", hasher.finalize())[..32].to_owned()
}

pub(crate) fn telegram_proxy_url(cfg: &TgProxyConfig) -> io::Result<String> {
    let clean = validate_config(cfg)?;
    if clean.secret.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Укажите или сгенерируйте 32-символьный secret перед подключением к Telegram.",
        ));
    }
    let server = if clean.host == "0.0.0.0" {
        "127.0.0.1"
    } else {
        clean.host.as_str()
    };
    Ok(format!(
        "tg://proxy?server={server}&port={}&secret={}",
        clean.port, clean.secret
    ))
}

pub(crate) fn open_in_telegram(owner: HWND, cfg: &TgProxyConfig) -> io::Result<String> {
    let uri = telegram_proxy_url(cfg)?;
    system::open_settings(owner, &uri)?;
    Ok(uri)
}

pub(crate) fn start_proxy(exe: &Path) -> io::Result<()> {
    if !exe.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Исполняемый файл tg-ws-proxy не найден.",
        ));
    }
    let mut cmd = Command::new(exe);
    if let Some(dir) = exe.parent() {
        cmd.current_dir(dir);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()?;
    Ok(())
}

pub(crate) fn stop_proxy(pids: &[u32]) -> io::Result<usize> {
    svc::stop_processes(pids)
}

fn has_telegram_desktop() -> bool {
    let mut candidates = Vec::new();
    if let Some(roaming) = env::var_os("APPDATA") {
        candidates.push(PathBuf::from(roaming).join(r"Telegram Desktop\Telegram.exe"));
    }
    if let Some(local) = env::var_os("LOCALAPPDATA") {
        candidates.push(PathBuf::from(local).join(r"Telegram Desktop\Telegram.exe"));
    }
    candidates.into_iter().any(|p| p.is_file())
}

pub(crate) fn collect_snapshot(procs: &HashMap<u32, RawProc>) -> TgProxySnapshot {
    let found_procs = svc::find_processes(procs, &[], &["tgwsproxy", "tg-ws-proxy"]);
    let running_pids: Vec<u32> = found_procs.iter().map(|(pid, _)| *pid).collect();
    let (executable, version) = find_tg_proxy_exe().map_or_else(
        || (found_procs.first().map(|(_, p)| p.clone()), None),
        |(p, v)| (Some(p), v),
    );
    let install_dir = executable
        .as_ref()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    let config_path = resolve_config_path(executable.as_deref());
    let config = config_path
        .as_ref()
        .and_then(|p| fs::read(p).ok())
        .and_then(|bytes| parse_config(&bytes).ok());

    let port_listening = if let Some(cfg) = &config {
        svc::tcp_port_listening(&cfg.host, cfg.port)
    } else if !running_pids.is_empty() {
        svc::tcp_port_listening("127.0.0.1", 1443)
    } else {
        false
    };

    TgProxySnapshot {
        executable,
        install_dir,
        version,
        config_path,
        config,
        running_pids,
        port_listening,
        telegram_installed: has_telegram_desktop(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bom_preserves_unknown_keys_and_writes_no_bom() {
        let dir = env::temp_dir().join(format!("takt-tgproxy-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let backup = dir.join("bak");

        let mut raw = vec![0xEF, 0xBB, 0xBF];
        raw.extend_from_slice(
            br#"{"host":"0.0.0.0","port":1443,"secret":"0123456789abcdef0123456789abcdef","cfproxy":true,"verbose":false}"#,
        );
        fs::write(&cfg_path, &raw).unwrap();

        let mut cfg = parse_config(&fs::read(&cfg_path).unwrap()).unwrap();
        assert_eq!(cfg.host, "0.0.0.0");
        assert_eq!(cfg.port, 1443);
        assert_eq!(cfg.extra.get("cfproxy"), Some(&Value::Bool(true)));
        assert_eq!(
            telegram_proxy_url(&cfg).unwrap(),
            "tg://proxy?server=127.0.0.1&port=1443&secret=0123456789abcdef0123456789abcdef"
        );

        cfg.port = 2080;
        save_config_in(&cfg_path, &cfg, &backup).unwrap();
        let saved = fs::read(&cfg_path).unwrap();
        assert!(!saved.starts_with(&[0xEF, 0xBB, 0xBF]));
        assert!(backup.join("tg-ws-proxy-config.bak.json").is_file());

        let reparsed = parse_config(&saved).unwrap();
        assert_eq!(reparsed.port, 2080);
        assert_eq!(reparsed.extra.get("cfproxy"), Some(&Value::Bool(true)));
        assert_eq!(reparsed.extra.get("verbose"), Some(&Value::Bool(false)));

        let generated = generate_secret();
        assert_eq!(generated.len(), 32);
        assert!(generated.bytes().all(|b| b.is_ascii_hexdigit()));

        cfg.secret = "invalid".into();
        assert!(validate_config(&cfg).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
