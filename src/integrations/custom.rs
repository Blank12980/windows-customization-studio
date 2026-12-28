//! Расширяемый слой пользовательских интеграций («etc») через локальные JSON-манифесты
//! в `<data_dir>/integrations/*.json`. Позволяет подключать сторонние утилиты с проверкой
//! процесса, службы SCM, наличия файла, конфига, версии CLI и обновлений на GitHub.

use super::svc::{self, ServiceInfo};
use crate::killswitch::procs::RawProc;
use crate::probe::ProbeCommand;
use crate::{catalogue, profiles, system};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::env;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

const MAX_MANIFEST_BYTES: usize = 32 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CustomManifest {
    pub schema_version: u8,
    pub id: String,
    pub name: String,
    pub vendor: String,
    #[serde(default = "default_category")]
    pub category: String,
    #[serde(default)]
    pub description: String,
    pub homepage_url: String,
    #[serde(default)]
    pub github_repo: Option<String>,
    #[serde(default)]
    pub winget_id: Option<String>,
    #[serde(default)]
    pub process_names: Vec<String>,
    #[serde(default)]
    pub service_name: Option<String>,
    #[serde(default)]
    pub executable_paths: Vec<String>,
    #[serde(default)]
    pub config_path: Option<String>,
    #[serde(default)]
    pub launch_args: Vec<String>,
    #[serde(default)]
    pub cli_version_cmd: Vec<String>,
}

fn default_category() -> String {
    "Другое".into()
}

#[derive(Clone, Debug)]
pub(crate) struct CustomIntegrationStatus {
    pub manifest: CustomManifest,
    pub executable: Option<PathBuf>,
    pub config_file: Option<PathBuf>,
    pub running_pids: Vec<u32>,
    pub service: Option<ServiceInfo>,
    pub cli_version: Option<String>,
}

impl CustomManifest {
    pub fn validate(&self) -> io::Result<()> {
        if self.schema_version != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Поддерживается только schema_version = 1.",
            ));
        }
        if self.id.is_empty()
            || self.id.len() > 64
            || !self
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Поле id должно содержать только ASCII буквы, цифры, '-' или '_'.",
            ));
        }
        if self.name.trim().is_empty()
            || self.name.len() > 80
            || self.vendor.trim().is_empty()
            || self.vendor.len() > 80
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Укажите корректные name и vendor.",
            ));
        }
        if !self.homepage_url.starts_with("https://")
            || self.homepage_url.chars().any(char::is_control)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "homepage_url должен начинаться с https://.",
            ));
        }
        if let Some(repo) = &self.github_repo {
            let valid = repo.split_once('/').is_some_and(|(o, r)| {
                !o.is_empty()
                    && !r.is_empty()
                    && o.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                    && r.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            });
            if !valid {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "github_repo должен иметь формат owner/repo.",
                ));
            }
        }
        if let Some(pkg) = &self.winget_id {
            let valid = pkg.split('.').all(|p| {
                !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            });
            if !valid {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Некорректный winget_id.",
                ));
            }
        }
        for proc_name in &self.process_names {
            if proc_name.is_empty()
                || proc_name.contains(['\\', '/', ':', '*'])
                || proc_name.chars().any(char::is_control)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Некорректное имя процесса в process_names.",
                ));
            }
        }
        for raw_path in self.executable_paths.iter().chain(self.config_path.iter()) {
            if raw_path.is_empty()
                || raw_path.contains("..")
                || raw_path.chars().any(char::is_control)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Небезопасный путь в манифесте.",
                ));
            }
        }
        for arg in &self.launch_args {
            if arg.chars().any(char::is_control) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Управляющие символы в launch_args запрещены.",
                ));
            }
        }
        if self.cli_version_cmd.len() > 4
            || self
                .cli_version_cmd
                .iter()
                .any(|s| s.is_empty() || s.chars().any(char::is_control))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cli_version_cmd должен содержать от 0 до 4 безопасных аргументов.",
            ));
        }
        Ok(())
    }

    pub fn parse(bytes: &[u8]) -> io::Result<Self> {
        let clean = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
        let m: Self = serde_json::from_slice(clean).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Ошибка JSON манифеста: {e}"),
            )
        })?;
        m.validate()?;
        Ok(m)
    }
}

pub(crate) fn manifests_dir() -> io::Result<PathBuf> {
    Ok(profiles::data_dir()?.join("integrations"))
}

pub(crate) fn expand_safe_env(pattern: &str) -> PathBuf {
    let mut out = pattern.to_owned();
    for var in ["LOCALAPPDATA", "APPDATA", "ProgramFiles", "USERPROFILE"] {
        let token = format!("%{var}%");
        if out.contains(&token)
            && let Some(val) = env::var_os(var)
        {
            out = out.replace(&token, &val.to_string_lossy());
        }
    }
    PathBuf::from(out)
}

pub(crate) fn load_manifests_in(dir: &Path) -> Vec<CustomManifest> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if !p.is_file()
            || !p
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        {
            continue;
        }
        let mut bytes = Vec::new();
        if let Ok(file) = File::open(&p)
            && file
                .take((MAX_MANIFEST_BYTES + 1) as u64)
                .read_to_end(&mut bytes)
                .is_ok()
            && bytes.len() <= MAX_MANIFEST_BYTES
            && let Ok(manifest) = CustomManifest::parse(&bytes)
            && !out
                .iter()
                .any(|existing: &CustomManifest| existing.id == manifest.id)
        {
            out.push(manifest);
        }
    }
    out.sort_by_key(|a| a.name.to_lowercase());
    out
}

pub(crate) fn import_manifest(src: &Path) -> io::Result<CustomManifest> {
    let mut bytes = Vec::new();
    File::open(src)?
        .take((MAX_MANIFEST_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_MANIFEST_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Файл манифеста превышает 32 КиБ.",
        ));
    }
    let manifest = CustomManifest::parse(&bytes)?;
    let dir = manifests_dir()?;
    fs::create_dir_all(&dir)?;
    let target = dir.join(format!("{}.json", manifest.id));
    let mut pretty = serde_json::to_vec_pretty(&manifest).map_err(io::Error::other)?;
    pretty.push(b'\n');
    profiles::write_atomic(&target, &pretty)?;
    Ok(manifest)
}

pub(crate) fn ensure_example_manifest(dir: &Path) -> io::Result<PathBuf> {
    fs::create_dir_all(dir)?;
    let example_path = dir.join("example-integration.json.example");
    if !example_path.exists() {
        let example = CustomManifest {
            schema_version: 1,
            id: "byedpi-local".into(),
            name: "ByeDPI (пример)".into(),
            vendor: "romanvht".into(),
            category: "Сеть".into(),
            description: "Пример пользовательского манифеста: переименуйте в .json и укажите пути."
                .into(),
            homepage_url: "https://github.com/hufrea/byedpi".into(),
            github_repo: Some("hufrea/byedpi".into()),
            winget_id: None,
            process_names: vec!["ciadpi.exe".into()],
            service_name: None,
            executable_paths: vec![r"%USERPROFILE%\Downloads\byedpi\ciadpi.exe".into()],
            config_path: None,
            launch_args: vec!["--port".into(), "1080".into()],
            cli_version_cmd: vec![],
        };
        let mut bytes = serde_json::to_vec_pretty(&example).map_err(io::Error::other)?;
        bytes.push(b'\n');
        profiles::write_atomic(&example_path, &bytes)?;
    }
    Ok(example_path)
}

pub(crate) fn inspect_custom(
    manifests: &[CustomManifest],
    procs: &HashMap<u32, RawProc>,
) -> Vec<CustomIntegrationStatus> {
    manifests
        .iter()
        .cloned()
        .map(|manifest| {
            let executable = manifest
                .executable_paths
                .iter()
                .map(|p| expand_safe_env(p))
                .find(|p| p.is_file());
            let config_file = manifest
                .config_path
                .as_deref()
                .map(expand_safe_env)
                .filter(|p| p.exists());
            let exact: Vec<&str> = manifest.process_names.iter().map(String::as_str).collect();
            let running_pids = if exact.is_empty() {
                Vec::new()
            } else {
                svc::find_processes(procs, &exact, &[])
                    .into_iter()
                    .map(|(pid, _)| pid)
                    .collect()
            };
            let service = manifest
                .service_name
                .as_deref()
                .map(svc::query_service)
                .filter(|s| s.state.is_installed());
            let cli_version = if let Some((bin, args)) = manifest.cli_version_cmd.split_first() {
                Command::new(expand_safe_env(bin))
                    .args(args)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .creation_flags(CREATE_NO_WINDOW)
                    .probe_output(5)
                    .ok()
                    .filter(|o| o.status.success())
                    .and_then(|o| {
                        String::from_utf8_lossy(&o.stdout)
                            .lines()
                            .map(str::trim)
                            .find(|l| !l.is_empty())
                            .map(|l| l.chars().take(60).collect())
                    })
            } else {
                None
            };
            CustomIntegrationStatus {
                manifest,
                executable,
                config_file,
                running_pids,
                service,
                cli_version,
            }
        })
        .collect()
}

pub(crate) fn launch_custom(status: &CustomIntegrationStatus) -> io::Result<()> {
    let exe = status.executable.as_ref().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("Исполняемый файл {} не найден.", status.manifest.name),
        )
    })?;
    let mut cmd = Command::new(exe);
    if let Some(parent) = exe.parent() {
        cmd.current_dir(parent);
    }
    cmd.args(&status.manifest.launch_args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok(())
}

pub(crate) fn open_config(owner: HWND, status: &CustomIntegrationStatus) -> io::Result<()> {
    let cfg = status.config_file.as_ref().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "Файл конфигурации из манифеста не найден.",
        )
    })?;
    system::open_settings(owner, &cfg.to_string_lossy())
}

pub(crate) fn check_github_update(manifest: &CustomManifest) -> io::Result<String> {
    let repo = manifest
        .github_repo
        .as_deref()
        .ok_or_else(|| io::Error::other("В манифесте не указан github_repo."))?;
    catalogue::github_latest_tag(repo, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_loads_and_rejects_unsafe_custom_manifests() {
        let dir = env::temp_dir().join(format!("takt-custom-int-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let example = ensure_example_manifest(&dir).unwrap();
        assert!(example.is_file());
        // .example не должен загружаться как активный манифест
        assert!(load_manifests_in(&dir).is_empty());

        let valid_json = br#"{
            "schema_version": 1,
            "id": "my-tool",
            "name": "My Tool",
            "vendor": "Author",
            "homepage_url": "https://example.org",
            "github_repo": "owner/repo",
            "process_names": ["tool.exe"],
            "executable_paths": ["%LOCALAPPDATA%\\MyTool\\tool.exe"]
        }"#;
        fs::write(dir.join("my-tool.json"), valid_json).unwrap();
        let loaded = load_manifests_in(&dir);
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].id, "my-tool");

        // Отклоняет небезопасный путь и не-HTTPS URL и неизвестные поля
        assert!(CustomManifest::parse(br#"{"schema_version":1,"id":"x","name":"n","vendor":"v","homepage_url":"http://x","executable_paths":[]}"#).is_err());
        assert!(CustomManifest::parse(br#"{"schema_version":1,"id":"x","name":"n","vendor":"v","homepage_url":"https://x","executable_paths":["..\\evil.exe"]}"#).is_err());
        assert!(CustomManifest::parse(br#"{"schema_version":1,"id":"x","name":"n","vendor":"v","homepage_url":"https://x","unknown":1}"#).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
