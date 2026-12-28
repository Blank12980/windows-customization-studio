//! Интеграция с `builtbybel/FluentCleaner`:
//! поиск Modern/Classic версий, чтение `%APPDATA%\FluentCleaner\auto.log`,
//! проверка задачи планировщика `FluentCleaner AutoClean` и тихий запуск `/AUTO`.

use crate::probe::ProbeCommand;
use crate::{profiles, system};
use std::env;
use std::fs;
use std::io;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

#[derive(Clone, Debug, Default)]
pub(crate) struct AutoLogSummary {
    pub log_path: PathBuf,
    pub last_run: Option<String>,
    pub last_reclaimed: Option<String>,
    pub total_lines: usize,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct CleanerSnapshot {
    pub modern_exe: Option<PathBuf>,
    pub classic_exe: Option<PathBuf>,
    pub version: Option<String>,
    pub auto_log: Option<AutoLogSummary>,
    pub scheduled_task: Option<String>,
}

impl CleanerSnapshot {
    pub fn installed(&self) -> bool {
        self.modern_exe.is_some() || self.classic_exe.is_some()
    }

    pub fn edition_label(&self) -> &'static str {
        match (&self.modern_exe, &self.classic_exe) {
            (Some(_), Some(_)) => "Modern + Classic (/AUTO)",
            (None, Some(_)) => "Classic (/AUTO)",
            (Some(_), None) => "Modern",
            (None, None) => "Не установлен",
        }
    }
}

fn scan_dir_for_exes(dir: &Path, modern: &mut Option<PathBuf>, classic: &mut Option<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_file() {
            let name = p
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            if name == "fluentcleaner.classic.exe" && classic.is_none() {
                *classic = Some(p);
            } else if name == "fluentcleaner.exe" && modern.is_none() {
                *modern = Some(p);
            }
        } else if p.is_dir()
            && let Ok(sub) = fs::read_dir(&p)
        {
            for child in sub.flatten().take(32) {
                let cp = child.path();
                if cp.is_file() {
                    let name = cp
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    if name == "fluentcleaner.classic.exe" && classic.is_none() {
                        *classic = Some(cp);
                    } else if name == "fluentcleaner.exe" && modern.is_none() {
                        *modern = Some(cp);
                    }
                }
            }
        }
    }
}

pub(crate) fn auto_log_path() -> Option<PathBuf> {
    env::var_os("APPDATA").map(|r| PathBuf::from(r).join("FluentCleaner").join("auto.log"))
}

pub(crate) fn parse_auto_log(text: &str, path: PathBuf) -> AutoLogSummary {
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let total_lines = lines.len();
    let last_run = lines
        .iter()
        .rev()
        .find(|line| {
            let l = line.trim_start_matches('[');
            l.len() >= 10
                && l.as_bytes()[0..4].iter().all(u8::is_ascii_digit)
                && matches!(l.as_bytes()[4], b'-' | b'.' | b'/')
        })
        .map(|s| s.chars().take(80).collect());
    let last_reclaimed = lines
        .iter()
        .rev()
        .find(|line| {
            let low = line.to_ascii_lowercase();
            low.contains("reclaimed")
                || low.contains("freed")
                || low.contains("cleaned")
                || low.contains("total")
                || low.contains(" mb")
                || low.contains(" gb")
                || low.contains(" kb")
                || low.contains(" mib")
                || low.contains("освобож")
        })
        .map(|s| s.chars().take(96).collect());
    AutoLogSummary {
        log_path: path,
        last_run,
        last_reclaimed,
        total_lines,
    }
}

fn read_auto_log() -> Option<AutoLogSummary> {
    let path = auto_log_path()?;
    if !path.is_file() {
        return None;
    }
    let bytes = fs::read(&path).ok()?;
    let tail = if bytes.len() > 64 * 1024 {
        &bytes[bytes.len() - 64 * 1024..]
    } else {
        &bytes
    };
    Some(parse_auto_log(&String::from_utf8_lossy(tail), path))
}

fn query_scheduled_task() -> Option<String> {
    let out = Command::new("schtasks.exe")
        .args(["/Query", "/TN", "FluentCleaner AutoClean", "/FO", "LIST"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .probe_output(5)
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let next = text
        .lines()
        .find(|l| l.contains("Next Run") || l.contains("Следующее"))
        .and_then(|l| l.split_once(':'))
        .map(|(_, v)| v.trim().to_owned())
        .filter(|v| !v.is_empty());
    Some(match next {
        Some(t) => format!("Задача активна (след.: {t})"),
        None => "Задача FluentCleaner AutoClean активна".into(),
    })
}

pub(crate) fn collect_snapshot() -> CleanerSnapshot {
    let mut modern = None;
    let mut classic = None;
    let mut version = None;

    if let Ok(data) = profiles::data_dir() {
        let base = data.join("portable").join("fluentcleaner");
        if let Ok(entries) = fs::read_dir(base) {
            for e in entries.flatten() {
                if e.path().is_dir() {
                    scan_dir_for_exes(&e.path(), &mut modern, &mut classic);
                    if version.is_none() && (modern.is_some() || classic.is_some()) {
                        version = e.file_name().to_str().map(str::to_owned);
                    }
                }
            }
        }
    }

    if let Some(local) = env::var_os("LOCALAPPDATA") {
        let local = PathBuf::from(local);
        scan_dir_for_exes(&local.join("FluentCleaner"), &mut modern, &mut classic);
        let wg_pkgs = local.join(r"Microsoft\WinGet\Packages");
        if let Ok(entries) = fs::read_dir(wg_pkgs) {
            for e in entries.flatten() {
                if e.file_name()
                    .to_string_lossy()
                    .to_ascii_lowercase()
                    .starts_with("builtbybel.fluentcleaner")
                {
                    scan_dir_for_exes(&e.path(), &mut modern, &mut classic);
                }
            }
        }
    }
    if let Some(pf) = env::var_os("ProgramFiles") {
        scan_dir_for_exes(
            &PathBuf::from(pf).join("FluentCleaner"),
            &mut modern,
            &mut classic,
        );
    }

    let auto_log = read_auto_log();
    let scheduled_task = if modern.is_some() || classic.is_some() || auto_log.is_some() {
        query_scheduled_task()
    } else {
        None
    };

    CleanerSnapshot {
        modern_exe: modern,
        classic_exe: classic,
        version,
        auto_log,
        scheduled_task,
    }
}

pub(crate) fn launch_gui(owner: HWND, snap: &CleanerSnapshot) -> io::Result<()> {
    let exe = snap
        .modern_exe
        .as_ref()
        .or(snap.classic_exe.as_ref())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "FluentCleaner не найден."))?;
    system::open_settings(owner, &exe.to_string_lossy())
}

pub(crate) fn run_silent_auto(classic_exe: &Path) -> io::Result<(i32, Option<AutoLogSummary>)> {
    if !classic_exe.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "FluentCleaner.Classic.exe не найден (тихий режим /AUTO доступен в версии Classic).",
        ));
    }
    let status = Command::new(classic_exe)
        .arg("/AUTO")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status()?;
    Ok((status.code().unwrap_or(-1), read_auto_log()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fluentcleaner_auto_log() {
        let sample = "\
[2026-12-01 09:00:00] FluentCleaner /AUTO started\n\
[2026-12-01 09:00:04] Windows Temp cleaned: 140 MB\n\
[2026-12-04 04:15:10] Total reclaimed: 325.4 MB\n";
        let summary = parse_auto_log(sample, PathBuf::from(r"C:\auto.log"));
        assert_eq!(summary.total_lines, 3);
        assert!(summary.last_run.as_deref().unwrap().contains("2026-12-04"));
        assert!(
            summary
                .last_reclaimed
                .as_deref()
                .unwrap()
                .contains("325.4 MB")
        );
    }
}
