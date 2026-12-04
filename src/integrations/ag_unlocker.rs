//! Интеграция с `confeden/Antigravity` (`AI_Unlocker`) на уровне жизненного цикла и
//! аудита совместимости с правилами NRPT и Kill Switch Такта (без реализации обхода внутри Такта).

use super::svc::{self, ServiceInfo};
use crate::killswitch::procs::RawProc;
use crate::profiles;
use std::collections::HashMap;
use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Clone, Debug, Default)]
pub(crate) struct AgSnapshot {
    pub unlocker_exe: Option<PathBuf>,
    pub unlocker_dir: Option<PathBuf>,
    pub installed_version: Option<String>,
    pub running_pids: Vec<u32>,
    pub service: Option<ServiceInfo>,
    pub antigravity_installed: bool,
}

impl AgSnapshot {
    pub fn is_unlocker_present(&self) -> bool {
        self.unlocker_exe.is_some()
            || self
                .service
                .as_ref()
                .is_some_and(|s| s.state.is_installed())
            || !self.running_pids.is_empty()
    }

    pub fn is_active(&self) -> bool {
        !self.running_pids.is_empty() || self.service.as_ref().is_some_and(|s| s.state.is_running())
    }
}

fn find_unlocker_in_dir(dir: &Path) -> Option<PathBuf> {
    for name in [
        "AI_Unlocker.exe",
        "ag-unlocker.exe",
        "AntigravityUnlocker.exe",
    ] {
        let p = dir.join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

pub(crate) fn collect_snapshot(procs: &HashMap<u32, RawProc>) -> AgSnapshot {
    let mut unlocker_exe = None;
    let mut installed_version = None;

    let mut dirs = Vec::new();
    if let Some(home) = env::var_os("USERPROFILE") {
        dirs.push(
            PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("ag-unlocker"),
        );
    }
    if let Some(local) = env::var_os("LOCALAPPDATA") {
        let local = PathBuf::from(local);
        dirs.push(local.join("Programs").join("AI_Unlocker"));
        dirs.push(local.join("AI_Unlocker"));
        dirs.push(local.join("ag-unlocker"));
    }
    if let Some(pf) = env::var_os("ProgramFiles") {
        dirs.push(PathBuf::from(pf).join("AI_Unlocker"));
    }
    if let Ok(data) = profiles::data_dir() {
        for base in [
            data.join("portable").join("antigravity-unlocker"),
            data.join("downloads").join("confeden").join("Antigravity"),
        ] {
            if let Ok(entries) = fs::read_dir(&base) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        if installed_version.is_none() {
                            installed_version =
                                p.file_name().and_then(|n| n.to_str()).map(str::to_owned);
                        }
                        dirs.push(p);
                    }
                }
            }
        }
    }

    for dir in dirs {
        if let Some(exe) = find_unlocker_in_dir(&dir) {
            unlocker_exe = Some(exe);
            break;
        }
    }

    let service = ["ag-unlocker", "AI_Unlocker", "AntigravityUnlocker"]
        .into_iter()
        .map(svc::query_service)
        .find(|s| s.state.is_installed());

    if unlocker_exe.is_none()
        && let Some(svc_info) = &service
        && let Some(bin) = &svc_info.binary_path
    {
        unlocker_exe = Some(bin.clone());
    }

    let running_procs = svc::find_processes(
        procs,
        &["ai_unlocker.exe", "ag-unlocker.exe", "ag_unlocker.exe"],
        &["ai_unlocker", "ag-unlocker"],
    );
    let running_pids: Vec<u32> = running_procs.iter().map(|(pid, _)| *pid).collect();
    if unlocker_exe.is_none() {
        unlocker_exe = running_procs.into_iter().next().map(|(_, p)| p);
    }
    let unlocker_dir = unlocker_exe
        .as_deref()
        .and_then(Path::parent)
        .map(Path::to_path_buf);

    let antigravity_exe = env::var_os("LOCALAPPDATA")
        .map(|l| {
            PathBuf::from(l)
                .join("Programs")
                .join("Antigravity")
                .join("Antigravity.exe")
        })
        .filter(|p| p.is_file());

    AgSnapshot {
        unlocker_exe,
        unlocker_dir,
        installed_version,
        running_pids,
        service,
        antigravity_installed: antigravity_exe.is_some(),
    }
}

pub(crate) fn launch(snap: &AgSnapshot) -> io::Result<()> {
    let exe = snap
        .unlocker_exe
        .as_ref()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "AI Unlocker не найден."))?;
    let dir = exe.parent().unwrap_or_else(|| Path::new("."));
    Command::new(exe)
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok(())
}
