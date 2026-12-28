//! Встроенный VPN-клиент на базе `sing-box` 1.14:
//! - Менеджер профилей с шифрованием секретов через Windows DPAPI (`vpn-secrets.v1.bin`)
//! - Парсер ссылок `vless://`, `trojan://`, `ss://`, `vmess://`, `hysteria2://`, WireGuard `.conf` и JSON (`parser`)
//! - Генератор конфигурации `sing-box` 1.14 без устаревших полей (`config_gen`)
//! - Поиск, загрузка с GitHub (SHA-256), проверка `check -c`, TCP-пинг и локальный прокси-раннер (`core_bin`)

pub(crate) mod config_gen;
pub(crate) mod core_bin;
pub(crate) mod health;
pub(crate) mod parser;

use crate::profiles;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::Path;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};

pub(crate) const DEFAULT_LOCAL_PROXY_PORT: u16 = 10809;
pub(crate) const CLASH_FINGERPRINT_PORT: u16 = 7890;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum VpnProtocol {
    #[default]
    Vless,
    Trojan,
    Shadowsocks,
    Vmess,
    Hysteria2,
    WireGuard,
    Socks5,
    Http,
    SingBoxJson,
}

impl VpnProtocol {
    pub fn label(self) -> &'static str {
        match self {
            Self::Vless => "VLESS",
            Self::Trojan => "Trojan",
            Self::Shadowsocks => "Shadowsocks",
            Self::Vmess => "VMess",
            Self::Hysteria2 => "Hysteria2",
            Self::WireGuard => "WireGuard",
            Self::Socks5 => "SOCKS5",
            Self::Http => "HTTP",
            Self::SingBoxJson => "sing-box JSON",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum TunnelRoutingMode {
    #[default]
    SplitTun,
    FullTun,
    LocalProxy,
}

impl TunnelRoutingMode {
    pub const ALL: [Self; 3] = [Self::SplitTun, Self::FullTun, Self::LocalProxy];

    pub fn label(self) -> &'static str {
        match self {
            Self::SplitTun => "Только Claude и нужные домены (Split TUN)",
            Self::FullTun => "Весь трафик (TUN)",
            Self::LocalProxy => "Локальный прокси без TUN",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::SplitTun => "Split TUN",
            Self::FullTun => "Full TUN",
            Self::LocalProxy => "Локальный прокси",
        }
    }

    pub fn needs_elevation(self) -> bool {
        matches!(self, Self::SplitTun | Self::FullTun)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct VpnProfileMeta {
    pub id: String,
    pub name: String,
    pub protocol: VpnProtocol,
    pub server: String,
    pub port: u16,
    #[serde(default)]
    pub security: String,
    #[serde(default)]
    pub transport: String,
    #[serde(default)]
    pub last_ping_ms: Option<u32>,
}

fn default_version() -> u32 {
    1
}

fn default_port() -> u16 {
    DEFAULT_LOCAL_PROXY_PORT
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct VpnStore {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub profiles: Vec<VpnProfileMeta>,
    #[serde(default)]
    pub active_profile_id: Option<String>,
    #[serde(default)]
    pub routing_mode: TunnelRoutingMode,
    #[serde(default = "default_port")]
    pub local_proxy_port: u16,
    #[serde(default = "default_true")]
    pub auto_killswitch: bool,
    #[serde(default = "default_true")]
    pub block_stun_udp: bool,
    #[serde(default)]
    pub custom_singbox_path: Option<String>,
}

impl Default for VpnStore {
    fn default() -> Self {
        Self {
            version: 1,
            profiles: Vec::new(),
            active_profile_id: None,
            routing_mode: TunnelRoutingMode::SplitTun,
            local_proxy_port: DEFAULT_LOCAL_PROXY_PORT,
            auto_killswitch: true,
            block_stun_udp: true,
            custom_singbox_path: None,
        }
    }
}

pub(crate) fn validate_local_port(port: u16) -> io::Result<u16> {
    if port < 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Порт локального прокси должен быть в диапазоне 1024–65535.",
        ));
    }
    if port == CLASH_FINGERPRINT_PORT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Порт 7890 не рекомендуется: приложения могут определять его как признак Clash. Выберите другой порт, например 10809.",
        ));
    }
    Ok(port)
}

impl VpnStore {
    pub fn config_path_in(data_dir: &Path) -> std::path::PathBuf {
        data_dir.join("vpn-configs.v1.json")
    }

    pub fn secrets_path_in(data_dir: &Path) -> std::path::PathBuf {
        data_dir.join("vpn-secrets.v1.bin")
    }

    pub fn runtime_config_path_in(data_dir: &Path) -> std::path::PathBuf {
        data_dir.join("vpn").join("runtime-config.json")
    }

    pub fn load_from(data_dir: &Path) -> Self {
        let Ok(bytes) = fs::read(Self::config_path_in(data_dir)) else {
            return Self::default();
        };
        let mut store = serde_json::from_slice::<Self>(&bytes).unwrap_or_default();
        if store.version == 0 {
            store.version = 1;
        }
        if store.local_proxy_port < 1024 || store.local_proxy_port == CLASH_FINGERPRINT_PORT {
            store.local_proxy_port = DEFAULT_LOCAL_PROXY_PORT;
        }
        if let Some(id) = &store.active_profile_id
            && !store.profiles.iter().any(|p| &p.id == id)
        {
            store.active_profile_id = store.profiles.first().map(|p| p.id.clone());
        }
        store
    }

    pub fn save_to(&self, data_dir: &Path) -> io::Result<()> {
        fs::create_dir_all(data_dir)?;
        let mut bytes = serde_json::to_vec_pretty(self).map_err(io::Error::other)?;
        bytes.push(b'\n');
        profiles::write_atomic(&Self::config_path_in(data_dir), &bytes)
    }

    pub fn active_profile(&self) -> Option<&VpnProfileMeta> {
        let id = self.active_profile_id.as_deref()?;
        self.profiles.iter().find(|p| p.id == id)
    }

    pub fn local_proxy_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.local_proxy_port)
    }

    pub fn upsert_profile(&mut self, meta: VpnProfileMeta) {
        if let Some(existing) = self.profiles.iter_mut().find(|p| p.id == meta.id) {
            *existing = meta;
        } else {
            let id = meta.id.clone();
            self.profiles.push(meta);
            if self.active_profile_id.is_none() {
                self.active_profile_id = Some(id);
            }
        }
    }

    pub fn remove_profile(&mut self, id: &str) -> bool {
        let before = self.profiles.len();
        self.profiles.retain(|p| p.id != id);
        if self.active_profile_id.as_deref() == Some(id) {
            self.active_profile_id = self.profiles.first().map(|p| p.id.clone());
        }
        self.profiles.len() != before
    }
}

/// Шифрует байты для текущего пользователя Windows через DPAPI (`CRYPTPROTECT_UI_FORBIDDEN`).
pub(crate) fn dpapi_protect(plaintext: &[u8]) -> io::Result<Vec<u8>> {
    let len = u32::try_from(plaintext.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Слишком большой секрет."))?;
    let mut input_copy = plaintext.to_vec();
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: len,
        pbData: if input_copy.is_empty() {
            null_mut()
        } else {
            input_copy.as_mut_ptr()
        },
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    // SAFETY: `in_blob.pbData` валиден для `cbData` байт на время вызова; `out_blob` выделяется Windows
    // и освобождается ниже через `LocalFree`.
    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            null(),
            null(),
            null(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    input_copy.fill(0);
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if out_blob.pbData.is_null() {
        return Err(io::Error::other("DPAPI вернул пустой буфер."));
    }
    // SAFETY: При успешном вызове `out_blob.pbData` указывает на `cbData` байт памяти LocalAlloc.
    let encrypted = unsafe {
        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let vec = slice.to_vec();
        LocalFree(out_blob.pbData.cast());
        vec
    };
    Ok(encrypted)
}

/// Расшифровывает байты текущего пользователя Windows через DPAPI (`CRYPTPROTECT_UI_FORBIDDEN`).
pub(crate) fn dpapi_unprotect(ciphertext: &[u8]) -> io::Result<Vec<u8>> {
    let len = u32::try_from(ciphertext.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Слишком большой буфер."))?;
    let mut input_copy = ciphertext.to_vec();
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: len,
        pbData: if input_copy.is_empty() {
            null_mut()
        } else {
            input_copy.as_mut_ptr()
        },
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    // SAFETY: `in_blob.pbData` валиден на время вызова; `out_blob` выделяется Windows, копируется
    // в Vec, обнуляется и освобождается через `LocalFree`.
    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            null_mut(),
            null(),
            null(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if out_blob.pbData.is_null() {
        return Err(io::Error::other("DPAPI вернул пустой результат."));
    }
    // SAFETY: `out_blob.pbData` валиден для `cbData` байт; очищаем открытый текст перед `LocalFree`.
    let decrypted = unsafe {
        let slice = std::slice::from_raw_parts_mut(out_blob.pbData, out_blob.cbData as usize);
        let vec = slice.to_vec();
        slice.fill(0);
        LocalFree(out_blob.pbData.cast());
        vec
    };
    Ok(decrypted)
}

pub(crate) fn load_secrets(data_dir: &Path) -> io::Result<HashMap<String, String>> {
    let path = VpnStore::secrets_path_in(data_dir);
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(HashMap::new()),
        Err(e) => return Err(e),
    };
    let mut plain = dpapi_unprotect(&bytes)?;
    let parsed = serde_json::from_slice::<HashMap<String, String>>(&plain)
        .map_err(|_| io::Error::other("Не удалось разобрать хранилище секретов VPN."));
    plain.fill(0);
    parsed
}

pub(crate) fn save_secrets(data_dir: &Path, secrets: &HashMap<String, String>) -> io::Result<()> {
    fs::create_dir_all(data_dir)?;
    let mut plain = serde_json::to_vec(secrets).map_err(io::Error::other)?;
    let encrypted = dpapi_protect(&plain);
    plain.fill(0);
    let encrypted = encrypted?;
    profiles::write_atomic(&VpnStore::secrets_path_in(data_dir), &encrypted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_round_trip_and_secrets_file_is_not_plaintext() {
        let secret = "vless://11111111-2222-3333-4444-555555555555@vpn.example.org:443#Test";
        let enc = dpapi_protect(secret.as_bytes()).unwrap();
        assert_ne!(enc, secret.as_bytes());
        assert!(
            !String::from_utf8_lossy(&enc).contains("11111111-2222"),
            "DPAPI output leaked plaintext UUID"
        );
        let mut dec = dpapi_unprotect(&enc).unwrap();
        assert_eq!(dec, secret.as_bytes());
        dec.fill(0);

        let dir = std::env::temp_dir().join(format!("takt-vpn-dpapi-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut map = HashMap::new();
        map.insert("prof1".to_owned(), secret.to_owned());
        save_secrets(&dir, &map).unwrap();
        let raw_file = fs::read(VpnStore::secrets_path_in(&dir)).unwrap();
        assert!(!String::from_utf8_lossy(&raw_file).contains("11111111-2222"));
        let loaded = load_secrets(&dir).unwrap();
        assert_eq!(loaded.get("prof1").map(String::as_str), Some(secret));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn port_validation_blocks_clash_port_7890_and_privileged_ports() {
        assert!(validate_local_port(0).is_err());
        assert!(validate_local_port(80).is_err());
        assert!(validate_local_port(7890).is_err());
        assert_eq!(validate_local_port(10809).unwrap(), 10809);
    }

    #[test]
    fn store_round_trip_and_sanitizes_invalid_ports() {
        let dir = std::env::temp_dir().join(format!("takt-vpn-store-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut store = VpnStore::default();
        store.upsert_profile(VpnProfileMeta {
            id: "a1".into(),
            name: "Main".into(),
            protocol: VpnProtocol::Vless,
            server: "vpn.example.org".into(),
            port: 443,
            security: "reality".into(),
            transport: "tcp".into(),
            last_ping_ms: Some(42),
        });
        store.save_to(&dir).unwrap();
        let loaded = VpnStore::load_from(&dir);
        assert_eq!(loaded.profiles.len(), 1);
        assert_eq!(loaded.active_profile_id.as_deref(), Some("a1"));

        fs::write(
            VpnStore::config_path_in(&dir),
            r#"{"local_proxy_port": 7890, "profiles": []}"#,
        )
        .unwrap();
        let sanitized = VpnStore::load_from(&dir);
        assert_eq!(sanitized.local_proxy_port, DEFAULT_LOCAL_PROXY_PORT);
        let _ = fs::remove_dir_all(&dir);
    }
}
