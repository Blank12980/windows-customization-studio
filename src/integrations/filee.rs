//! Интеграция с `KnifeLemon/Filee`:
//! поиск GUI и CLI (`filee` / `filee-cli.exe`), чтение поддерживаемых форматов,
//! быстрая конвертация и добавление команды в контекстное меню Windows.

use super::svc;
use crate::killswitch::procs::RawProc;
use crate::{menu, profiles};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::io;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

#[derive(Clone, Debug, Default)]
pub(crate) struct FileeSnapshot {
    pub gui_exe: Option<PathBuf>,
    pub cli_exe: Option<PathBuf>,
    pub cli_version: Option<String>,
    pub running_pids: Vec<u32>,
}

impl FileeSnapshot {
    pub fn is_installed(&self) -> bool {
        self.gui_exe.is_some() || self.cli_exe.is_some()
    }
}

fn find_cli_in_path() -> Option<PathBuf> {
    let out = Command::new("where.exe")
        .arg("filee")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_file())
}

fn query_cli_version(cli: &Path) -> Option<String> {
    let out = Command::new(cli)
        .arg("version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(|l| l.chars().take(60).collect())
}

pub(crate) fn collect_snapshot(procs: &HashMap<u32, RawProc>) -> FileeSnapshot {
    let mut gui_exe = None;
    let mut cli_exe = None;

    let mut candidate_dirs = Vec::new();
    if let Some(local) = env::var_os("LOCALAPPDATA") {
        let local = PathBuf::from(local);
        candidate_dirs.push(local.join("Programs").join("Filee"));
        candidate_dirs.push(local.join("Filee"));
    }
    if let Some(pf) = env::var_os("ProgramFiles") {
        candidate_dirs.push(PathBuf::from(pf).join("Filee"));
    }
    if let Ok(data) = profiles::data_dir() {
        let port = data.join("portable").join("filee");
        if let Ok(entries) = fs::read_dir(&port) {
            for e in entries.flatten() {
                if e.path().is_dir() {
                    candidate_dirs.push(e.path());
                }
            }
        }
    }

    for dir in candidate_dirs {
        if gui_exe.is_none() {
            let p = dir.join("Filee.exe");
            if p.is_file() {
                gui_exe = Some(p);
            }
        }
        if cli_exe.is_none() {
            for rel in [
                dir.join("filee.exe"),
                dir.join("filee-cli.exe"),
                dir.join("cli").join("filee.exe"),
                dir.join("cli").join("filee-cli.exe"),
            ] {
                if rel.is_file() {
                    cli_exe = Some(rel);
                    break;
                }
            }
        }
    }

    if cli_exe.is_none() {
        cli_exe = find_cli_in_path();
    }
    let cli_version = cli_exe.as_deref().and_then(query_cli_version);
    let running_pids = svc::find_processes(procs, &["filee.exe"], &[])
        .into_iter()
        .map(|(pid, _)| pid)
        .collect();

    FileeSnapshot {
        gui_exe,
        cli_exe,
        cli_version,
        running_pids,
    }
}

pub(crate) fn validate_ext(ext: &str) -> io::Result<String> {
    let clean = ext.trim().trim_start_matches('.').to_ascii_lowercase();
    if clean.is_empty() || clean.len() > 16 || !clean.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Недопустимое расширение файла.",
        ));
    }
    Ok(clean)
}

pub(crate) fn parse_formats_output(text: &str, source_ext: &str) -> Vec<String> {
    let mut out = Vec::new();
    for token in text.split(|c: char| !c.is_ascii_alphanumeric()) {
        let low = token.to_ascii_lowercase();
        if (2..=6).contains(&low.len())
            && low != source_ext
            && !matches!(
                low.as_str(),
                "from" | "to" | "for" | "file" | "formats" | "supported"
            )
            && !out.contains(&low)
        {
            out.push(low);
        }
    }
    if out.is_empty() {
        fallback_formats(source_ext)
    } else {
        out.truncate(12);
        out
    }
}

fn fallback_formats(ext: &str) -> Vec<String> {
    let list: &[&str] = match ext {
        "heic" | "heif" | "webp" | "avif" | "bmp" | "tiff" | "tif" | "png" | "jpg" | "jpeg" => {
            &["jpg", "png", "webp", "pdf"]
        }
        "docx" | "doc" | "pptx" | "xlsx" | "odt" | "rtf" | "md" | "txt" | "html" => {
            &["pdf", "docx", "txt", "html"]
        }
        "mp4" | "mov" | "mkv" | "avi" | "webm" => &["mp4", "mp3", "gif", "webm"],
        "wav" | "flac" | "ogg" | "m4a" | "mp3" => &["mp3", "wav", "ogg", "flac"],
        _ => &["pdf", "png", "jpg", "webp"],
    };
    list.iter()
        .filter(|&&item| item != ext)
        .map(|&s| s.to_owned())
        .collect()
}

pub(crate) fn query_formats(cli: Option<&Path>, source_ext: &str) -> Vec<String> {
    let Ok(clean) = validate_ext(source_ext) else {
        return vec!["pdf".into(), "png".into(), "jpg".into()];
    };
    if let Some(cli_bin) = cli
        && let Ok(out) = Command::new(cli_bin)
            .args(["formats", &clean])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        && out.status.success()
    {
        return parse_formats_output(&String::from_utf8_lossy(&out.stdout), &clean);
    }
    fallback_formats(&clean)
}

pub(crate) fn convert_file(cli: &Path, input: &Path, target_ext: &str) -> io::Result<String> {
    if !input.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Исходный файл для конвертации не найден.",
        ));
    }
    let ext = validate_ext(target_ext)?;
    let out = Command::new(cli)
        .arg("convert")
        .arg(input)
        .args(["--to", &ext])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    if out.status.success() {
        Ok(format!(
            "Filee: файл {} конвертирован в .{ext}.",
            input
                .file_name()
                .map_or_else(String::new, |n| n.to_string_lossy().into_owned())
        ))
    } else {
        let err_line = String::from_utf8_lossy(&out.stderr)
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or("Filee CLI вернул ошибку.")
            .chars()
            .take(120)
            .collect::<String>();
        Err(io::Error::other(err_line))
    }
}

pub(crate) fn install_context_menu_preset(
    hive: &menu::Hive,
    cli: &Path,
    target_ext: &str,
) -> io::Result<()> {
    let ext = validate_ext(target_ext)?;
    let cmd = menu::Command {
        id: format!("takt-filee-{ext}"),
        label: format!("Filee: конвертировать в {}", ext.to_uppercase()),
        command: format!("\"{}\" convert \"%1\" --to {ext}", cli.display()),
        icon: cli.display().to_string(),
        scope: menu::Scope::Files,
        position: menu::Position::Default,
        extensions: Vec::new(),
        shift_only: false,
        separator_before: false,
        separator_after: false,
        visible: true,
    };
    menu::save_command(hive, &cmd)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_extensions_and_parses_formats() {
        assert_eq!(validate_ext(".PNG").unwrap(), "png");
        assert!(validate_ext("png & calc").is_err());
        assert!(validate_ext("").is_err());
        let parsed =
            parse_formats_output("Supported formats for heic: jpg, png, webp, avif", "heic");
        assert_eq!(parsed, vec!["jpg", "png", "webp", "avif"]);
    }
}
