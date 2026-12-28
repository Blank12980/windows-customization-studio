//! Интеграция с `KnifeLemon/Filee`:
//! поиск GUI и CLI (`filee` / `filee-cli.exe`), чтение поддерживаемых форматов,
//! быстрая конвертация и добавление команды в контекстное меню Windows.

use super::svc;
use crate::killswitch::procs::{RawProc, is_pe_console_subsystem};
use crate::probe::ProbeCommand;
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

/// Проверяет, что бинарник является консольным `.exe` (подсистема PE CUI), чтобы
/// регистронезависимая NTFS не запустила GUI `Filee.exe` вместо CLI.
pub(crate) fn is_safe_cli_binary(path: &Path) -> bool {
    path.is_file()
        && path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
        && is_pe_console_subsystem(path)
}

fn resolve_cli_from_wrapper(path: &Path) -> Option<PathBuf> {
    let ext = path.extension().and_then(|e| e.to_str())?;
    if !ext.eq_ignore_ascii_case("cmd") && !ext.eq_ignore_ascii_case("bat") {
        return None;
    }
    let dir = path.parent()?;
    [
        dir.join("filee-cli.exe"),
        dir.parent()
            .map_or_else(|| dir.join("filee-cli.exe"), |p| p.join("filee-cli.exe")),
    ]
    .into_iter()
    .find(|candidate| is_safe_cli_binary(candidate))
}

fn find_cli_in_path() -> Option<PathBuf> {
    for query in ["filee-cli", "filee"] {
        let Ok(out) = Command::new("where.exe")
            .arg(query)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .probe_output(5)
        else {
            continue;
        };
        if !out.status.success() {
            continue;
        }
        for line in String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
        {
            let p = PathBuf::from(line);
            if is_safe_cli_binary(&p) {
                return Some(p);
            }
            if let Some(resolved) = resolve_cli_from_wrapper(&p) {
                return Some(resolved);
            }
        }
    }
    None
}

fn query_cli_version(cli: &Path) -> Option<String> {
    if !is_safe_cli_binary(cli) {
        return None;
    }
    let out = Command::new(cli)
        .arg("version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .probe_output(5)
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

fn candidate_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(local) = env::var_os("LOCALAPPDATA") {
        let local = PathBuf::from(local);
        dirs.push(local.join("Programs").join("Filee"));
        dirs.push(local.join("Filee"));
    }
    if let Some(pf) = env::var_os("ProgramFiles") {
        dirs.push(PathBuf::from(pf).join("Filee"));
    }
    if let Ok(data) = profiles::data_dir() {
        let port = data.join("portable").join("filee");
        if let Ok(entries) = fs::read_dir(&port) {
            for e in entries.flatten() {
                if e.path().is_dir() {
                    dirs.push(e.path());
                }
            }
        }
    }
    dirs
}

fn find_cli_in_dir(dir: &Path, gui_exe: Option<&Path>) -> Option<PathBuf> {
    for rel in [
        dir.join("filee-cli.exe"),
        dir.join("cli").join("filee-cli.exe"),
        dir.join("cli").join("filee.exe"),
    ] {
        let same_as_gui = gui_exe.is_some_and(|g| {
            g.to_string_lossy()
                .eq_ignore_ascii_case(&rel.to_string_lossy())
        });
        if !same_as_gui && is_safe_cli_binary(&rel) {
            return Some(rel);
        }
    }
    None
}

pub(crate) fn probe_cli_version() -> Option<String> {
    if let Some(cli) = find_cli_in_path() {
        return query_cli_version(&cli);
    }
    for dir in candidate_dirs() {
        let gui = dir.join("Filee.exe");
        let gui_ref = gui.is_file().then_some(gui.as_path());
        if let Some(cli) = find_cli_in_dir(&dir, gui_ref) {
            return query_cli_version(&cli);
        }
    }
    None
}

pub(crate) fn collect_snapshot(procs: &HashMap<u32, RawProc>) -> FileeSnapshot {
    let mut gui_exe = None;
    let mut cli_exe = None;

    for dir in candidate_dirs() {
        if gui_exe.is_none() {
            let p = dir.join("Filee.exe");
            if p.is_file() {
                gui_exe = Some(p);
            }
        }
        if cli_exe.is_none() {
            cli_exe = find_cli_in_dir(&dir, gui_exe.as_deref());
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
        && is_safe_cli_binary(cli_bin)
        && let Ok(out) = Command::new(cli_bin)
            .args(["formats", &clean])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .probe_output(5)
        && out.status.success()
    {
        return parse_formats_output(&String::from_utf8_lossy(&out.stdout), &clean);
    }
    fallback_formats(&clean)
}

pub(crate) fn convert_file(cli: &Path, input: &Path, target_ext: &str) -> io::Result<String> {
    if !is_safe_cli_binary(cli) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Указанный файл Filee не является консольным CLI.",
        ));
    }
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

    #[test]
    fn rejects_non_console_and_gui_named_binaries_as_cli() {
        let dir = env::temp_dir().join(format!("takt-filee-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let gui_named = dir.join("Filee.exe");
        let _ = fs::write(&gui_named, b"not-a-pe");
        assert!(!is_safe_cli_binary(&gui_named));
        assert!(find_cli_in_dir(&dir, Some(&gui_named)).is_none());

        // В C:\Windows\System32\notepad.exe подсистема GUI (2), а раннер тестов — CUI (3).
        let notepad = Path::new(r"C:\Windows\System32\notepad.exe");
        if notepad.is_file() {
            assert!(!is_safe_cli_binary(notepad));
        }
        if let Ok(exe) = env::current_exe() {
            assert!(is_safe_cli_binary(&exe));
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
