//! Официальная read-only диагностика лицензии Windows и запуск штатных инструментов
//! (`ms-settings:activation`, `slui.exe 3`, справка Microsoft).
//! Неофициальные скрипты обхода лицензирования не используются.

use crate::probe::ProbeCommand;
use crate::system;
use serde::Deserialize;
use std::ffi::OsString;
use std::io;
use std::mem::size_of;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HWND};
use windows_sys::Win32::System::Registry::{
    HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_WOW64_64KEY, REG_DWORD, REG_EXPAND_SZ, REG_SZ,
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW,
};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

#[derive(Clone, Debug, Default)]
pub(crate) struct LicenseSnapshot {
    pub edition: String,
    pub build: String,
    pub status: String,
    pub activated: Option<bool>,
    pub channel: String,
    pub partial_key: Option<String>,
    pub grace_note: Option<String>,
}

fn read_hklm_str(subkey: &str, name: &str) -> Option<String> {
    let mut handle = null_mut();
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            system::wide(subkey).as_ptr(),
            0,
            KEY_QUERY_VALUE | KEY_WOW64_64KEY,
            &mut handle,
        )
    } != ERROR_SUCCESS
    {
        return None;
    }
    let mut kind = 0u32;
    let mut buf = [0u16; 256];
    let mut bytes = (buf.len() * 2) as u32;
    let code = unsafe {
        let res = RegQueryValueExW(
            handle,
            system::wide(name).as_ptr(),
            null(),
            &mut kind,
            buf.as_mut_ptr().cast(),
            &mut bytes,
        );
        RegCloseKey(handle);
        res
    };
    if code != ERROR_SUCCESS || !matches!(kind, REG_SZ | REG_EXPAND_SZ) {
        return None;
    }
    let count = (bytes as usize / 2).min(buf.len());
    let end = buf[..count].iter().position(|c| *c == 0).unwrap_or(count);
    let val = OsString::from_wide(&buf[..end])
        .to_string_lossy()
        .trim()
        .to_owned();
    (!val.is_empty()).then_some(val)
}

fn read_hklm_dword(subkey: &str, name: &str) -> Option<u32> {
    let mut handle = null_mut();
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            system::wide(subkey).as_ptr(),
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
    let mut size = size_of::<u32>() as u32;
    let code = unsafe {
        let res = RegQueryValueExW(
            handle,
            system::wide(name).as_ptr(),
            null(),
            &mut kind,
            (&mut val as *mut u32).cast(),
            &mut size,
        );
        RegCloseKey(handle);
        res
    };
    (code == ERROR_SUCCESS && kind == REG_DWORD && size == 4).then_some(val)
}

#[derive(Deserialize)]
struct RawLicensingRow {
    #[serde(rename = "Name")]
    name: Option<String>,
    #[serde(rename = "Description")]
    description: Option<String>,
    #[serde(rename = "LicenseStatus")]
    license_status: Option<u32>,
    #[serde(rename = "PartialProductKey")]
    partial_product_key: Option<String>,
    #[serde(rename = "GracePeriodRemaining")]
    grace_period_remaining: Option<u64>,
}

pub(crate) fn channel_from_description(desc: &str) -> &'static str {
    let up = desc.to_ascii_uppercase();
    if up.contains("OEM") {
        "OEM"
    } else if up.contains("VOLUME_KMS") || up.contains("KMSCLIENT") {
        "Volume KMS"
    } else if up.contains("VOLUME_MAK") {
        "Volume MAK"
    } else if up.contains("VOLUME") {
        "Volume"
    } else if up.contains("RETAIL") {
        "Retail"
    } else {
        "Стандартный"
    }
}

pub(crate) fn parse_licensing_json(
    json_text: &str,
    edition: String,
    build: String,
) -> io::Result<LicenseSnapshot> {
    let trimmed = json_text.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(LicenseSnapshot {
            edition,
            build,
            status: "Ключ лицензии не обнаружен".into(),
            activated: Some(false),
            channel: "Нет".into(),
            partial_key: None,
            grace_note: None,
        });
    }
    let row: RawLicensingRow = serde_json::from_str(trimmed)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Некорректный JSON лицензии."))?;
    let (status_label, activated) = match row.license_status {
        Some(1) => ("Активирована".to_owned(), Some(true)),
        Some(2..=4) | Some(6) => ("Льготный период".to_owned(), Some(false)),
        Some(5) => ("Требуется активация (уведомление)".to_owned(), Some(false)),
        Some(0) => ("Не лицензирована".to_owned(), Some(false)),
        Some(other) => (format!("Код состояния {other}"), None),
        None => ("Неизвестно".to_owned(), None),
    };
    let channel = row
        .description
        .as_deref()
        .map_or("Неизвестно", channel_from_description)
        .to_owned();
    let grace_note = row
        .grace_period_remaining
        .filter(|&mins| mins > 0 && activated == Some(false))
        .map(|mins| {
            let days = mins / (60 * 24);
            format!("Осталось льготного периода: {days} дн.")
        });
    let final_edition = row.name.filter(|n| !n.trim().is_empty()).unwrap_or(edition);
    Ok(LicenseSnapshot {
        edition: final_edition,
        build,
        status: status_label,
        activated,
        channel,
        partial_key: row.partial_product_key.filter(|k| !k.trim().is_empty()),
        grace_note,
    })
}

fn system_exe(name: &str) -> io::Result<PathBuf> {
    let mut buf = vec![0u16; 32_768];
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len == 0 || len >= buf.len() {
        return Err(io::Error::last_os_error());
    }
    Ok(PathBuf::from(OsString::from_wide(&buf[..len])).join(name))
}

pub(crate) fn inspect() -> LicenseSnapshot {
    let cv = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let product = read_hklm_str(cv, "ProductName").unwrap_or_else(|| "Windows".into());
    let display_ver = read_hklm_str(cv, "DisplayVersion").unwrap_or_default();
    let build_num = read_hklm_str(cv, "CurrentBuildNumber").unwrap_or_default();
    let ubr = read_hklm_dword(cv, "UBR")
        .map(|u| format!(".{u}"))
        .unwrap_or_default();
    let build = if display_ver.is_empty() {
        format!("{build_num}{ubr}")
    } else {
        format!("{display_ver} ({build_num}{ubr})")
    };

    let ps_script = concat!(
        "$ErrorActionPreference='Stop';",
        "$PSModuleAutoLoadingPreference='None';",
        "[Console]::OutputEncoding=[Text.Encoding]::UTF8;",
        "$p=Get-CimInstance -ClassName SoftwareLicensingProduct ",
        "-Filter \"ApplicationId='55c92734-d682-4d71-98e3-d6ec3f16059f' AND PartialProductKey IS NOT NULL\" | ",
        "Sort-Object @{Expression={$_.LicenseStatus -eq 1};Descending=$true} | Select-Object -First 1 ",
        "Name,Description,LicenseStatus,PartialProductKey,GracePeriodRemaining;",
        "if($p){$p|ConvertTo-Json -Compress}else{'null'}"
    );
    let ps_path = system_exe(r"WindowsPowerShell\v1.0\powershell.exe")
        .unwrap_or_else(|_| PathBuf::from("powershell.exe"));
    let out = Command::new(ps_path)
        .args(["-NoProfile", "-NonInteractive", "-Command", ps_script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .probe_output(15);

    match out {
        Ok(o) if o.status.success() => {
            let text = String::from_utf8_lossy(&o.stdout);
            parse_licensing_json(&text, product.clone(), build.clone()).unwrap_or(LicenseSnapshot {
                edition: product,
                build,
                status: "Не удалось разобрать ответ CIM".into(),
                activated: None,
                channel: "—".into(),
                partial_key: None,
                grace_note: None,
            })
        }
        _ => LicenseSnapshot {
            edition: product,
            build,
            status: "Не проверено (служба лицензирования недоступна)".into(),
            activated: None,
            channel: "—".into(),
            partial_key: None,
            grace_note: None,
        },
    }
}

pub(crate) fn open_product_key_dialog(owner: HWND) -> io::Result<()> {
    let slui = system_exe("slui.exe")?;
    let mut cmd = Command::new(slui);
    cmd.arg("3");
    let _ = owner;
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cim_licensing_payloads_for_retail_and_notification() {
        let retail = r#"{"Name":"Windows(R), Professional edition","Description":"Windows(R) Operating System, RETAIL channel","LicenseStatus":1,"PartialProductKey":"3V66T","GracePeriodRemaining":0}"#;
        let snap =
            parse_licensing_json(retail, "Windows 11".into(), "26H1 (28000)".into()).unwrap();
        assert_eq!(snap.activated, Some(true));
        assert_eq!(snap.status, "Активирована");
        assert_eq!(snap.channel, "Retail");
        assert_eq!(snap.partial_key.as_deref(), Some("3V66T"));

        let notif = r#"{"Name":"Windows","Description":"VOLUME_KMSCLIENT channel","LicenseStatus":5,"PartialProductKey":"XXXXX","GracePeriodRemaining":4320}"#;
        let snap2 = parse_licensing_json(notif, "Windows 11".into(), "28000".into()).unwrap();
        assert_eq!(snap2.activated, Some(false));
        assert_eq!(snap2.channel, "Volume KMS");
        assert!(snap2.grace_note.is_some());
    }
}
