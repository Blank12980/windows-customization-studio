use crate::shell::{MonitorProfile, ShellSettings};
use crate::system::{PowerId, PowerPlan, Tuning, wide};
use serde::{Deserialize, Serialize};
use std::env;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::mem::size_of;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::Storage::FileSystem::{
    MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
};
use windows_sys::Win32::UI::Controls::Dialogs::*;
use windows_sys::core::w;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn portable_dir(exe: &Path) -> io::Result<PathBuf> {
    exe.parent()
        .map(|root| root.join("takt-data"))
        .ok_or_else(|| invalid("Расположение портативного приложения недоступно."))
}

pub(crate) fn is_portable() -> bool {
    env::args_os().skip(1).any(|arg| arg == "--portable")
}

pub(crate) fn data_dir() -> io::Result<PathBuf> {
    if is_portable() {
        portable_dir(&env::current_exe()?)
    } else {
        env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .map(|root| root.join("Takt"))
            .ok_or_else(|| invalid("Каталог локальных настроек недоступен."))
    }
}

pub(crate) fn write_atomic(path: &Path, contents: &[u8]) -> io::Result<()> {
    static NEXT_TEMP: AtomicU32 = AtomicU32::new(0);
    let (stage, mut file) = loop {
        let tag = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let name = format!(".takt-{}-{tag:08x}.tmp", std::process::id());
        let stage = path.with_file_name(name);
        match OpenOptions::new().write(true).create_new(true).open(&stage) {
            Ok(file) => break (stage, file),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    };
    let wrote = file.write_all(contents).and_then(|()| file.sync_all());
    drop(file);
    let result = wrote.and_then(|()| {
        let moved = unsafe {
            MoveFileExW(
                wide(&stage).as_ptr(),
                wide(path).as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if moved == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    });
    if result.is_err() {
        let _ = fs::remove_file(stage);
    }
    result
}

const LIMIT: u64 = 128 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GameProfile {
    pub auto_pause_fullscreen: bool,
    #[serde(default)]
    pub transfer_limit_kib_s: Option<u64>,
}

impl Default for GameProfile {
    fn default() -> Self {
        Self {
            auto_pause_fullscreen: true,
            transfer_limit_kib_s: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CatalogueRef {
    pub name: String,
    #[serde(default)]
    pub package: Option<String>,
    pub channel: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Profile {
    schema_version: u8,
    power_plan: String,
    minimize_animation: bool,
    show_window_while_dragging: bool,
    taskbar_auto_hide: Option<bool>,
    #[serde(default)]
    pub transparency: Option<bool>,
    #[serde(default)]
    pub shell_settings: Option<ShellSettings>,
    #[serde(default)]
    pub game_profile: Option<GameProfile>,
    #[serde(default)]
    pub monitor_profiles: Vec<MonitorProfile>,
    #[serde(default)]
    pub catalogue_items: Vec<CatalogueRef>,
}

pub(crate) struct ProfilePreview {
    pub tuning: Tuning,
    pub shell_settings: Option<ShellSettings>,
    pub game_profile: Option<GameProfile>,
    pub monitor_profiles: Vec<MonitorProfile>,
    pub diff_lines: Vec<String>,
    pub skipped: Vec<String>,
}

impl Profile {
    pub fn export_v2(
        path: &Path,
        state: Tuning,
        shell_settings: Option<ShellSettings>,
        game_profile: Option<GameProfile>,
        monitor_profiles: Vec<MonitorProfile>,
        catalogue_items: Vec<CatalogueRef>,
    ) -> io::Result<()> {
        let profile = Self {
            schema_version: 2,
            power_plan: format!("{:032x}", state.power.0),
            minimize_animation: state.animate,
            show_window_while_dragging: state.full_drag,
            taskbar_auto_hide: state.taskbar_auto_hide,
            transparency: state.transparency,
            shell_settings,
            game_profile,
            monitor_profiles,
            catalogue_items,
        };
        let mut bytes = serde_json::to_vec_pretty(&profile).map_err(io::Error::other)?;
        bytes.push(b'\n');
        write_atomic(path, &bytes)
    }

    pub fn import(path: &Path) -> io::Result<Self> {
        let mut bytes = Vec::new();
        File::open(path)?.take(LIMIT + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > LIMIT {
            return Err(invalid("Профиль больше 128 КиБ."));
        }
        Self::parse(&bytes)
    }

    fn parse(bytes: &[u8]) -> io::Result<Self> {
        let bytes = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
        let profile: Self = serde_json::from_slice(bytes).map_err(io::Error::other)?;
        if !matches!(profile.schema_version, 1 | 2) {
            return Err(invalid("Эта версия профиля не поддерживается."));
        }
        if profile.power_plan.len() != 32
            || !profile.power_plan.bytes().all(|c| c.is_ascii_hexdigit())
        {
            return Err(invalid("Профиль содержит неправильный GUID схемы питания."));
        }
        if profile.schema_version == 1
            && (profile.transparency.is_some()
                || profile.shell_settings.is_some()
                || profile.game_profile.is_some()
                || !profile.monitor_profiles.is_empty()
                || !profile.catalogue_items.is_empty())
        {
            return Err(invalid(
                "Поля версии 2 не допускаются при schema_version=1.",
            ));
        }
        Ok(profile)
    }

    pub fn preview_diff(
        &self,
        current: Tuning,
        plans: &[PowerPlan],
        current_shell: Option<ShellSettings>,
    ) -> ProfilePreview {
        let mut skipped = Vec::new();
        let mut diff_lines = Vec::new();
        let power_id = PowerId(u128::from_str_radix(&self.power_plan, 16).unwrap());
        let power = if power_id == current.power || plans.iter().any(|plan| plan.id == power_id) {
            if power_id != current.power {
                let name = plans
                    .iter()
                    .find(|plan| plan.id == power_id)
                    .map_or("новая схема", |plan| plan.name.as_str());
                diff_lines.push(format!("Схема питания → {name}"));
            }
            power_id
        } else {
            skipped.push("схема питания отсутствует".into());
            current.power
        };
        if self.minimize_animation != current.animate {
            diff_lines.push(format!(
                "Анимация окон: {} → {}",
                if current.animate {
                    "вкл"
                } else {
                    "выкл"
                },
                if self.minimize_animation {
                    "вкл"
                } else {
                    "выкл"
                }
            ));
        }
        if self.show_window_while_dragging != current.full_drag {
            diff_lines.push(format!(
                "Перетаскивание содержимого: {} → {}",
                if current.full_drag {
                    "вкл"
                } else {
                    "выкл"
                },
                if self.show_window_while_dragging {
                    "вкл"
                } else {
                    "выкл"
                }
            ));
        }
        if self.taskbar_auto_hide.is_some() && current.taskbar_auto_hide.is_none() {
            skipped.push("штатная панель недоступна".into());
        }
        let taskbar_auto_hide = current
            .taskbar_auto_hide
            .map(|value| self.taskbar_auto_hide.unwrap_or(value));
        if taskbar_auto_hide != current.taskbar_auto_hide {
            diff_lines.push(format!(
                "Автоскрытие панели: {} → {}",
                if current.taskbar_auto_hide == Some(true) {
                    "вкл"
                } else {
                    "выкл"
                },
                if taskbar_auto_hide == Some(true) {
                    "вкл"
                } else {
                    "выкл"
                }
            ));
        }
        if self.transparency.is_some() && current.transparency.is_none() {
            skipped.push("прозрачность Windows недоступна".into());
        }
        let transparency = current
            .transparency
            .map(|value| self.transparency.unwrap_or(value));
        if transparency != current.transparency {
            diff_lines.push(format!(
                "Прозрачность Windows: {} → {}",
                if current.transparency == Some(true) {
                    "вкл"
                } else {
                    "выкл"
                },
                if transparency == Some(true) {
                    "вкл"
                } else {
                    "выкл"
                }
            ));
        }
        // Профиль Такта 0.5 не знает о расширенных полях панели и не должен их менять.
        let shell_settings = match (self.shell_settings, current_shell) {
            (Some(target), Some(current)) => Some(target.completed_from(current)),
            (target, _) => target,
        };
        if let (Some(target_shell), Some(cur_shell)) = (shell_settings, current_shell)
            && target_shell != cur_shell
        {
            diff_lines.push(format!(
                "Параметры панели/Проводника: изменений {}",
                cur_shell.differences(target_shell)
            ));
        }
        if !self.monitor_profiles.is_empty() {
            diff_lines.push(format!(
                "Профили дисплеев в файле: {}",
                self.monitor_profiles.len()
            ));
        }
        if !self.catalogue_items.is_empty() {
            diff_lines.push(format!(
                "Выбранных программ каталога: {}",
                self.catalogue_items.len()
            ));
        }
        ProfilePreview {
            tuning: Tuning {
                power,
                animate: self.minimize_animation,
                full_drag: self.show_window_while_dragging,
                taskbar_auto_hide,
                transparency,
            },
            shell_settings,
            game_profile: self.game_profile,
            monitor_profiles: self.monitor_profiles.clone(),
            diff_lines,
            skipped,
        }
    }
}

pub(crate) fn pick_file(hwnd: HWND, export: bool) -> io::Result<Option<PathBuf>> {
    pick_dialog(
        hwnd,
        export,
        w!("Профиль Такта (*.json)\0*.json\0\0"),
        w!("json"),
        if export {
            w!("Экспорт профиля Такта")
        } else {
            w!("Импорт профиля Такта")
        },
        "takt-profile.json",
    )
}

pub(crate) fn pick_cursor(hwnd: HWND) -> io::Result<Option<PathBuf>> {
    pick_dialog(
        hwnd,
        false,
        w!("Курсоры Windows (*.cur;*.ani)\0*.cur;*.ani\0\0"),
        w!("cur"),
        w!("Выбрать курсор"),
        "",
    )
}

pub(crate) fn pick_download(hwnd: HWND, name: &str) -> io::Result<Option<PathBuf>> {
    pick_dialog(
        hwnd,
        true,
        w!("Все файлы (*.*)\0*.*\0\0"),
        std::ptr::null(),
        w!("Сохранить загрузку"),
        name,
    )
}

pub(crate) fn pick_installer(hwnd: HWND) -> io::Result<Option<PathBuf>> {
    pick_dialog(
        hwnd,
        false,
        w!(
            "Установщики и архивы (*.exe;*.msi;*.msix;*.msixbundle;*.zip)\0*.exe;*.msi;*.msix;*.msixbundle;*.zip\0\0"
        ),
        std::ptr::null(),
        w!("Выбрать установщик или portable-архив"),
        "",
    )
}

pub(crate) fn pick_template(hwnd: HWND) -> io::Result<Option<PathBuf>> {
    pick_dialog(
        hwnd,
        false,
        w!("Локальный шаблон (*.bat;*.cmd)\0*.bat;*.cmd\0\0"),
        std::ptr::null(),
        w!("Выбрать шаблон профиля"),
        "",
    )
}

pub(crate) fn pick_image(hwnd: HWND) -> io::Result<Option<PathBuf>> {
    pick_dialog(
        hwnd,
        false,
        w!("Изображения и GIF\0*.png;*.jpg;*.jpeg;*.bmp;*.gif;*.webp\0Все файлы\0*.*\0\0"),
        std::ptr::null(),
        w!("Выбрать фоновое изображение"),
        "",
    )
}

pub(crate) fn pick_draft(hwnd: HWND) -> io::Result<Option<PathBuf>> {
    pick_dialog(
        hwnd,
        true,
        w!("Черновик JSON (*.json)\0*.json\0\0"),
        w!("json"),
        w!("Экспортировать черновик zapret"),
        "takt-zapret-draft.json",
    )
}

pub(crate) fn pick_ai_settings(hwnd: HWND, export: bool) -> io::Result<Option<PathBuf>> {
    pick_dialog(
        hwnd,
        export,
        w!("Настройки ИИ (*.json)\0*.json\0\0"),
        w!("json"),
        if export {
            w!("Экспортировать настройки ИИ")
        } else {
            w!("Импортировать настройки ИИ")
        },
        "takt-ai-settings.json",
    )
}

pub(crate) fn pick_proxy(hwnd: HWND, export: bool) -> io::Result<Option<PathBuf>> {
    pick_dialog(
        hwnd,
        export,
        w!("Профиль прокси (*.json)\0*.json\0\0"),
        w!("json"),
        if export {
            w!("Экспортировать профиль прокси")
        } else {
            w!("Импортировать профиль прокси")
        },
        "takt-proxy.json",
    )
}

pub(crate) fn pick_any_file(hwnd: HWND) -> io::Result<Option<PathBuf>> {
    pick_dialog(
        hwnd,
        false,
        w!("Все файлы (*.*)\0*.*\0\0"),
        std::ptr::null(),
        w!("Выбрать файл для конвертации Filee"),
        "",
    )
}

pub(crate) fn pick_integration_manifest(hwnd: HWND) -> io::Result<Option<PathBuf>> {
    pick_dialog(
        hwnd,
        false,
        w!("Манифест интеграции (*.json)\0*.json\0\0"),
        w!("json"),
        w!("Импортировать манифест интеграции"),
        "",
    )
}

pub(crate) fn pick_prompt_txt(hwnd: HWND) -> io::Result<Option<PathBuf>> {
    pick_dialog(
        hwnd,
        true,
        w!("Текст (*.txt)\0*.txt\0Все файлы (*.*)\0*.*\0\0"),
        w!("txt"),
        w!("Сохранить промпт для ИИ-агента"),
        "takt-pc-cleanup-prompt.txt",
    )
}

pub(crate) fn pick_strategy_bat(hwnd: HWND) -> io::Result<Option<PathBuf>> {
    pick_dialog(
        hwnd,
        true,
        w!("Пакетный файл (*.bat)\0*.bat\0Все файлы (*.*)\0*.*\0\0"),
        w!("bat"),
        w!("Сохранить стратегию zapret в .bat"),
        "takt-ai-strategy.bat",
    )
}

pub(crate) fn pick_vpn_config(hwnd: HWND) -> io::Result<Option<PathBuf>> {
    pick_dialog(
        hwnd,
        false,
        w!(
            "Конфиги VPN (*.conf;*.json;*.txt;*.uri)\0*.conf;*.json;*.txt;*.uri\0Все файлы (*.*)\0*.*\0\0"
        ),
        std::ptr::null(),
        w!("Импортировать конфиг VPN"),
        "",
    )
}

fn pick_dialog(
    hwnd: HWND,
    export: bool,
    filter: windows_sys::core::PCWSTR,
    extension: windows_sys::core::PCWSTR,
    title: windows_sys::core::PCWSTR,
    default_name: &str,
) -> io::Result<Option<PathBuf>> {
    let mut buffer = vec![0u16; 32_768];
    if export {
        let suggested = wide(default_name);
        buffer[..suggested.len()].copy_from_slice(&suggested);
    }
    let mut dialog = OPENFILENAMEW {
        lStructSize: size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: hwnd,
        lpstrFile: buffer.as_mut_ptr(),
        nMaxFile: buffer.len() as u32,
        lpstrFilter: filter,
        lpstrDefExt: extension,
        lpstrTitle: title,
        Flags: OFN_EXPLORER
            | OFN_NOCHANGEDIR
            | OFN_PATHMUSTEXIST
            | if export {
                OFN_OVERWRITEPROMPT
            } else {
                OFN_FILEMUSTEXIST
            },
        ..Default::default()
    };
    unsafe {
        let ok = if export {
            GetSaveFileNameW(&mut dialog)
        } else {
            GetOpenFileNameW(&mut dialog)
        };
        if ok != 0 {
            let end = buffer
                .iter()
                .position(|unit| *unit == 0)
                .unwrap_or(buffer.len());
            Ok(Some(OsString::from_wide(&buffer[..end]).into()))
        } else {
            let code = CommDlgExtendedError();
            if code == 0 {
                Ok(None)
            } else {
                Err(io::Error::other(format!(
                    "Диалог файлов Windows завершился с ошибкой 0x{code:x}."
                )))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_skips_an_uninstalled_plan_and_unsupported_taskbar() {
        let profile = Profile::parse(br#"{"schema_version":1,"power_plan":"00000000000000000000000000000002","minimize_animation":false,"show_window_while_dragging":true,"taskbar_auto_hide":true}"#).unwrap();
        let current = Tuning {
            power: PowerId(1),
            animate: true,
            full_drag: false,
            taskbar_auto_hide: None,
            transparency: Some(true),
        };
        let preview = profile.preview_diff(current, &[], None);
        assert_eq!(
            preview.tuning,
            Tuning {
                power: current.power,
                animate: false,
                full_drag: true,
                taskbar_auto_hide: None,
                transparency: Some(true),
            }
        );
        assert_eq!(preview.skipped.len(), 2);
        assert!(preview.diff_lines.len() >= 2);
    }

    #[test]
    fn import_rejects_future_versions_and_malformed_ids() {
        let profile = br#"{"schema_version":1,"power_plan":"bad","minimize_animation":false,"show_window_while_dragging":true}"#;
        assert!(Profile::parse(profile).is_err());
        assert!(Profile::parse(br#"{"schema_version":3,"power_plan":"00000000000000000000000000000000","minimize_animation":false,"show_window_while_dragging":true}"#).is_err());
        assert!(Profile::parse(br#"{"schema_version":1,"power_plan":"00000000000000000000000000000000","minimize_animation":false,"show_window_while_dragging":true,"transparency":false}"#).is_err());
    }

    #[test]
    fn v2_profile_roundtrip_preserves_shell_and_game_settings() {
        let dir = std::env::temp_dir().join(format!("takt-prof-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("v2.json");
        let state = Tuning {
            power: PowerId(7),
            animate: false,
            full_drag: true,
            taskbar_auto_hide: Some(true),
            transparency: Some(false),
        };
        let shell = ShellSettings {
            taskbar_center: false,
            search_mode: 1,
            task_view: false,
            widgets: false,
            multi_monitor_taskbar: true,
            explorer_compact: true,
            grouping: 2,
            clock_seconds: true,
            ..ShellSettings::default()
        };
        Profile::export_v2(
            &path,
            state,
            Some(shell),
            Some(GameProfile {
                auto_pause_fullscreen: true,
                transfer_limit_kib_s: Some(2048),
            }),
            Vec::new(),
            vec![CatalogueRef {
                name: "ShareX".into(),
                package: Some("ShareX.ShareX".into()),
                channel: "WinGet".into(),
            }],
        )
        .unwrap();
        let loaded = Profile::import(&path).unwrap();
        assert_eq!(loaded.schema_version, 2);
        assert_eq!(loaded.shell_settings, Some(shell));
        assert_eq!(loaded.catalogue_items.len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }
}
