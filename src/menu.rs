//! Менеджер контекстного меню Проводника (ПКМ).
//!
//! Что умеет и чем это подтверждено на сборке 28000:
//! - скрывать и возвращать обработчики расширений через
//!   `HKCU\...\Shell Extensions\Blocked` (значение с CLSID);
//! - скрывать статические пункты через переопределение `LegacyDisable` в HKCU;
//! - создавать собственные команды (значок, позиция, только с Shift, разделители,
//!   фильтр расширений) в `HKCU\Software\Classes`;
//! - включать классическое меню сразу (подмена CLSID `{86ca1aa0-…}`).
//!
//! Всё, что создал Такт, помечено, и только помеченное он снимает. Чужие записи
//! показываются как «заблокировано вне Такта» и не изменяются.

use crate::reg::{self, Key};
use crate::system::wide;
use std::collections::HashSet;
use std::io;
use std::os::windows::process::CommandExt;
use std::process::Command as Process;
use std::time::{Duration, Instant};

use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_SET_VALUE,
};
use windows_sys::Win32::UI::Shell::SHLoadIndirectString;
use windows_sys::Win32::UI::WindowsAndMessaging::FindWindowW;
use windows_sys::core::w;

const OWNER: &str = "Takt/SystemStudio/ShellVerb/v1";
const VERB_PREFIX: &str = "TaktVerb_";
const HIDDEN_MARK: &str = "TaktHidden";
const CLASSIC_CLSID: &str = "{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Где хранятся записи. Для тестов подменяется изолированными ключами.
pub(crate) struct Hive {
    user_classes: String,
    machine_classes: Option<(HKEY, String)>,
    user_blocked: String,
    machine_blocked: Option<(HKEY, String)>,
    packaged_index: Option<(HKEY, String)>,
}

impl Hive {
    pub fn system() -> Self {
        Self {
            user_classes: r"Software\Classes".into(),
            machine_classes: Some((HKEY_LOCAL_MACHINE, r"SOFTWARE\Classes".into())),
            user_blocked: r"Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked"
                .into(),
            machine_blocked: Some((
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked".into(),
            )),
            packaged_index: Some((
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Classes\PackagedCom\ClassIndex".into(),
            )),
        }
    }

    #[cfg(test)]
    pub(crate) fn isolated(root: &str) -> Self {
        Self {
            user_classes: format!(r"{root}\user\Classes"),
            machine_classes: Some((HKEY_CURRENT_USER, format!(r"{root}\machine\Classes"))),
            user_blocked: format!(r"{root}\user\Blocked"),
            machine_blocked: Some((HKEY_CURRENT_USER, format!(r"{root}\machine\Blocked"))),
            packaged_index: Some((HKEY_CURRENT_USER, format!(r"{root}\machine\Packaged"))),
        }
    }

    fn user_path(&self, relative: &str) -> String {
        format!(r"{}\{relative}", self.user_classes)
    }

    fn machine_path(&self, relative: &str) -> Option<(HKEY, String)> {
        self.machine_classes
            .as_ref()
            .map(|(root, base)| (*root, format!(r"{base}\{relative}")))
    }

    /// Имена подразделов из пользовательской и машинной частей без повторов.
    fn subkeys(&self, relative: &str) -> io::Result<Vec<String>> {
        let mut names: Vec<String> = Vec::new();
        let mut seen = HashSet::new();
        let mut sources = vec![(HKEY_CURRENT_USER, self.user_path(relative))];
        sources.extend(self.machine_path(relative));
        for (root, path) in sources {
            if let Some(key) = Key::open_read(root, &path)? {
                for name in key.subkeys()? {
                    if seen.insert(name.to_lowercase()) {
                        names.push(name);
                    }
                }
            }
        }
        Ok(names)
    }

    /// Значение с приоритетом пользовательской части, как в объединённом HKCR.
    fn string(&self, relative: &str, name: &str) -> io::Result<Option<String>> {
        if let Some(value) = reg::get_string(HKEY_CURRENT_USER, &self.user_path(relative), name)? {
            return Ok(Some(value));
        }
        match self.machine_path(relative) {
            Some((root, path)) => reg::get_string(root, &path, name),
            None => Ok(None),
        }
    }

    fn has_value(&self, relative: &str, name: &str) -> io::Result<(bool, bool)> {
        let in_user = Key::open_read(HKEY_CURRENT_USER, &self.user_path(relative))?
            .map(|key| key.has_value(name))
            .transpose()?
            .unwrap_or(false);
        let in_machine = match self.machine_path(relative) {
            Some((root, path)) => Key::open_read(root, &path)?
                .map(|key| key.has_value(name))
                .transpose()?
                .unwrap_or(false),
            None => false,
        };
        Ok((in_user, in_machine))
    }
}

/// Где собственная команда появляется в меню.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Scope {
    DesktopBackground,
    Folders,
    Files,
    Drives,
    AllObjects,
}

impl Scope {
    pub const ALL: [Self; 5] = [
        Self::DesktopBackground,
        Self::Folders,
        Self::Files,
        Self::Drives,
        Self::AllObjects,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::DesktopBackground => "Фон папки и рабочего стола",
            Self::Folders => "Папки",
            Self::Files => "Файлы",
            Self::Drives => "Диски",
            Self::AllObjects => "Файлы и папки",
        }
    }

    fn class(self) -> &'static str {
        match self {
            Self::DesktopBackground => r"Directory\Background",
            Self::Folders => "Directory",
            Self::Files => "*",
            Self::Drives => "Drive",
            Self::AllObjects => "AllFilesystemObjects",
        }
    }

    fn shell(self) -> String {
        format!(r"{}\shell", self.class())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Position {
    #[default]
    Default,
    Top,
    Bottom,
}

impl Position {
    pub const ALL: [Self; 3] = [Self::Default, Self::Top, Self::Bottom];

    pub fn label(self) -> &'static str {
        match self {
            Self::Default => "Обычная",
            Self::Top => "Сверху",
            Self::Bottom => "Снизу",
        }
    }

    fn registry(self) -> Option<&'static str> {
        match self {
            Self::Default => None,
            Self::Top => Some("Top"),
            Self::Bottom => Some("Bottom"),
        }
    }

    fn from_registry(text: Option<&str>) -> Self {
        match text.map(str::to_ascii_lowercase).as_deref() {
            Some("top") => Self::Top,
            Some("bottom") => Self::Bottom,
            _ => Self::Default,
        }
    }
}

/// Собственная команда меню, созданная Тактом.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Command {
    pub id: String,
    pub scope: Scope,
    pub label: String,
    pub command: String,
    pub icon: String,
    /// Расширения вида `.txt` (только для области «Файлы»).
    pub extensions: Vec<String>,
    pub position: Position,
    pub shift_only: bool,
    pub separator_before: bool,
    pub separator_after: bool,
    pub visible: bool,
}

impl Command {
    pub fn blank(id: String) -> Self {
        Self {
            id,
            scope: Scope::Files,
            label: String::new(),
            command: String::new(),
            icon: String::new(),
            extensions: Vec::new(),
            position: Position::Default,
            shift_only: false,
            separator_before: false,
            separator_after: false,
            visible: true,
        }
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 32
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

/// Разбирает ввод вида `.txt; md, .Log` в список `[".txt", ".md", ".log"]`.
pub(crate) fn parse_extensions(text: &str) -> Result<Vec<String>, String> {
    let mut result: Vec<String> = Vec::new();
    for part in text.split([';', ',', ' ', '\t']) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let body = part.trim_start_matches('.');
        if body.is_empty()
            || body.len() > 16
            || !body
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_+-".contains(&byte))
        {
            return Err(format!("Недопустимое расширение «{part}»."));
        }
        let extension = format!(".{}", body.to_ascii_lowercase());
        if !result.contains(&extension) {
            result.push(extension);
        }
    }
    Ok(result)
}

pub(crate) fn format_extensions(extensions: &[String]) -> String {
    extensions.join("; ")
}

fn applies_to(extensions: &[String]) -> String {
    extensions
        .iter()
        .map(|extension| format!("System.FileExtension:=\"{extension}\""))
        .collect::<Vec<_>>()
        .join(" OR ")
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.to_owned())
}

fn validate(command: &Command) -> io::Result<()> {
    if !valid_id(&command.id) {
        return Err(invalid("Некорректный идентификатор команды."));
    }
    let label = command.label.trim();
    if label.is_empty() || label.chars().count() > 80 {
        return Err(invalid("Название должно содержать от 1 до 80 символов."));
    }
    let line = command.command.trim();
    if line.is_empty() || line.chars().count() > 1000 {
        return Err(invalid("Команда должна содержать от 1 до 1000 символов."));
    }
    let plain = |text: &str| !text.chars().any(|ch| ch.is_control());
    if !plain(label) || !plain(line) || !plain(&command.icon) {
        return Err(invalid("Поля не должны содержать управляющих символов."));
    }
    if command.icon.chars().count() > 260 {
        return Err(invalid("Путь к значку слишком длинный."));
    }
    if !command.extensions.is_empty() && command.scope != Scope::Files {
        return Err(invalid("Фильтр расширений действует только для файлов."));
    }
    Ok(())
}

fn verb_path(hive: &Hive, scope: Scope, id: &str) -> String {
    hive.user_path(&format!(r"{}\{VERB_PREFIX}{id}", scope.shell()))
}

fn put_flag(key: &Key, name: &str, on: bool) -> io::Result<()> {
    if on {
        key.set_string(name, "")
    } else {
        key.delete_value(name)
    }
}

/// Создаёт или обновляет собственную команду.
pub(crate) fn save_command(hive: &Hive, command: &Command) -> io::Result<()> {
    validate(command)?;
    let path = verb_path(hive, command.scope, &command.id);
    if let Some(existing) = Key::open_read(HKEY_CURRENT_USER, &path)?
        && existing.string("TaktOwner")?.as_deref() != Some(OWNER)
    {
        return Err(io::Error::other("Ключ меню уже занят другой программой."));
    }
    let key = Key::create(HKEY_CURRENT_USER, &path)?;
    key.set_string("", command.label.trim())?;
    key.set_string("TaktOwner", OWNER)?;
    let icon = command.icon.trim();
    if icon.is_empty() {
        key.delete_value("Icon")?;
    } else {
        key.set_string("Icon", icon)?;
    }
    match command.position.registry() {
        Some(position) => key.set_string("Position", position)?,
        None => key.delete_value("Position")?,
    }
    put_flag(&key, "Extended", command.shift_only)?;
    put_flag(&key, "SeparatorBefore", command.separator_before)?;
    put_flag(&key, "SeparatorAfter", command.separator_after)?;
    put_flag(&key, "LegacyDisable", !command.visible)?;
    if command.extensions.is_empty() {
        key.delete_value("AppliesTo")?;
        key.delete_value("TaktExt")?;
    } else {
        key.set_string("AppliesTo", &applies_to(&command.extensions))?;
        key.set_string("TaktExt", &format_extensions(&command.extensions))?;
    }
    drop(key);
    reg::set_string(
        HKEY_CURRENT_USER,
        &format!(r"{path}\command"),
        "",
        command.command.trim(),
    )?;
    let saved = list_commands(hive)?
        .into_iter()
        .find(|item| item.scope == command.scope && item.id == command.id);
    match saved {
        Some(item)
            if item.command == command.command.trim() && item.label == command.label.trim() =>
        {
            Ok(())
        }
        _ => Err(io::Error::other(
            "Windows не подтвердила регистрацию команды меню.",
        )),
    }
}

pub(crate) fn delete_command(hive: &Hive, scope: Scope, id: &str) -> io::Result<()> {
    if !valid_id(id) {
        return Err(invalid("Некорректный идентификатор команды."));
    }
    let path = verb_path(hive, scope, id);
    match Key::open_read(HKEY_CURRENT_USER, &path)? {
        None => return Ok(()),
        Some(key) if key.string("TaktOwner")?.as_deref() == Some(OWNER) => {}
        Some(_) => {
            return Err(io::Error::other(
                "Команда не принадлежит Такту. Удаление остановлено.",
            ));
        }
    }
    reg::delete_tree(HKEY_CURRENT_USER, &path)
}

pub(crate) fn set_command_visible(
    hive: &Hive,
    scope: Scope,
    id: &str,
    visible: bool,
) -> io::Result<()> {
    if !valid_id(id) {
        return Err(invalid("Некорректный идентификатор команды."));
    }
    let path = verb_path(hive, scope, id);
    let Some(key) = Key::open(
        HKEY_CURRENT_USER,
        &path,
        windows_sys::Win32::System::Registry::KEY_READ | KEY_SET_VALUE,
    )?
    else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Команда не найдена.",
        ));
    };
    if key.string("TaktOwner")?.as_deref() != Some(OWNER) {
        return Err(io::Error::other("Команда не принадлежит Такту."));
    }
    put_flag(&key, "LegacyDisable", !visible)?;
    if key.has_value("LegacyDisable")? == visible {
        return Err(io::Error::other("Windows не подтвердила изменение пункта."));
    }
    Ok(())
}

pub(crate) fn list_commands(hive: &Hive) -> io::Result<Vec<Command>> {
    let mut commands = Vec::new();
    for scope in Scope::ALL {
        let base = hive.user_path(&scope.shell());
        let Some(root) = Key::open_read(HKEY_CURRENT_USER, &base)? else {
            continue;
        };
        for name in root.subkeys()? {
            let Some(id) = name.strip_prefix(VERB_PREFIX) else {
                continue;
            };
            let path = format!(r"{base}\{name}");
            let Some(key) = Key::open_read(HKEY_CURRENT_USER, &path)? else {
                continue;
            };
            if key.string("TaktOwner")?.as_deref() != Some(OWNER) {
                continue;
            }
            let extensions =
                parse_extensions(&key.string("TaktExt")?.unwrap_or_default()).unwrap_or_default();
            commands.push(Command {
                id: id.to_owned(),
                scope,
                label: key.string("")?.unwrap_or_else(|| id.to_owned()),
                command: reg::get_string(HKEY_CURRENT_USER, &format!(r"{path}\command"), "")?
                    .unwrap_or_default(),
                icon: key.string("Icon")?.unwrap_or_default(),
                extensions,
                position: Position::from_registry(key.string("Position")?.as_deref()),
                shift_only: key.has_value("Extended")?,
                separator_before: key.has_value("SeparatorBefore")?,
                separator_after: key.has_value("SeparatorAfter")?,
                visible: !key.has_value("LegacyDisable")?,
            });
        }
    }
    commands.sort_by_cached_key(|command| (command.label.to_lowercase(), command.id.clone()));
    Ok(commands)
}

/// Свободный идентификатор вида `c1`, `c2`, …
pub(crate) fn next_id(commands: &[Command]) -> String {
    (1..)
        .map(|number| format!("c{number}"))
        .find(|id| !commands.iter().any(|command| command.id == *id))
        .expect("бесконечный диапазон")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ItemKind {
    /// Обработчик расширения оболочки, скрывается через `Shell Extensions\Blocked`.
    Handler { clsid: String },
    /// Статический пункт `...\shell\<имя>`; один и тот же пункт часто лежит сразу в
    /// нескольких классах, поэтому скрывается везде одновременно.
    Verb {
        targets: Vec<(&'static str, String)>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Item {
    pub kind: ItemKind,
    pub title: String,
    pub detail: String,
    pub visible: bool,
    /// Скрыт или заблокирован вне Такта: менять нельзя.
    pub locked: bool,
}

/// Классы, в которых Проводник ищет пункты меню.
const GROUPS: [(&str, &str); 6] = [
    ("*", "файлы"),
    ("AllFilesystemObjects", "файлы и папки"),
    ("Directory", "папки"),
    (r"Directory\Background", "фон папки"),
    ("Folder", "папки и диски"),
    ("Drive", "диски"),
];

/// Пункты, которые нельзя скрывать: от них зависит открытие папок.
const PROTECTED_VERBS: [&str; 2] = ["open", "explore"];

/// Пункты современного меню Windows 11 из пакетов приложений. Показываются только
/// если соответствующий класс зарегистрирован на этом компьютере.
const PACKAGED: [(&str, &str); 7] = [
    (
        "{9F156763-7844-4DC4-B2B1-901F640F5155}",
        "Windows Terminal: «Открыть в Терминале»",
    ),
    (
        "{CA6CC9F1-867A-481E-951E-A28C5E4F01EA}",
        "Блокнот: «Изменить в Блокноте»",
    ),
    (
        "{2430F218-B743-4FD6-97BF-5C76541B4AE9}",
        "Paint: «Изменить в Paint»",
    ),
    (
        "{1C6DF0C0-192A-4451-BE36-6A59A86A692E}",
        "Visual Studio Code: «Открыть с помощью Code»",
    ),
    (
        "{BFE0E2A4-C70C-4AD7-AC3D-10D1ECEBB5B4}",
        "Фотографии: «Изменить в приложении «Фотографии»»",
    ),
    (
        "{8AB635F8-9A67-4698-AB99-784AD929F3B4}",
        "Clipchamp: «Изменить в Clipchamp»",
    ),
    (
        "{CB3B0003-8088-4EDE-8769-8B354AB2FF8C}",
        "Copilot: «Спросить Copilot»",
    ),
];

/// Разворачивает строки вида `@shell32.dll,-8506` и убирает `&`-акселераторы.
fn resolve_label(raw: &str, fallback: &str) -> String {
    let text = if raw.starts_with('@') {
        let source = wide(raw);
        let mut buffer = [0u16; 256];
        let hr = unsafe {
            SHLoadIndirectString(
                source.as_ptr(),
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                std::ptr::null_mut(),
            )
        };
        if hr < 0 {
            String::new()
        } else {
            let end = buffer
                .iter()
                .position(|unit| *unit == 0)
                .unwrap_or(buffer.len());
            String::from_utf16_lossy(&buffer[..end])
        }
    } else {
        raw.to_owned()
    };
    let mut clean = String::new();
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '&' {
            if chars.peek() == Some(&'&') {
                clean.push('&');
                chars.next();
            }
        } else {
            clean.push(ch);
        }
    }
    let clean = clean.trim();
    if clean.is_empty() || clean.starts_with('@') {
        fallback.to_owned()
    } else {
        clean.to_owned()
    }
}

fn is_guid(text: &str) -> bool {
    text.len() == 38
        && text.starts_with('{')
        && text.ends_with('}')
        && text[1..37]
            .bytes()
            .enumerate()
            .all(|(index, byte)| match index {
                8 | 13 | 18 | 23 => byte == b'-',
                _ => byte.is_ascii_hexdigit(),
            })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Block {
    No,
    Ours,
    Other,
}

fn block_state(hive: &Hive, clsid: &str) -> io::Result<Block> {
    if let Some(key) = Key::open_read(HKEY_CURRENT_USER, &hive.user_blocked)?
        && key.has_value(clsid)?
    {
        return Ok(if key.string(clsid)?.as_deref() == Some(OWNER) {
            Block::Ours
        } else {
            Block::Other
        });
    }
    if let Some((root, path)) = &hive.machine_blocked
        && let Some(key) = Key::open_read(*root, path)?
        && key.has_value(clsid)?
    {
        return Ok(Block::Other);
    }
    Ok(Block::No)
}

fn handler_clsid(hive: &Hive, group: &str, name: &str) -> io::Result<Option<String>> {
    let relative = format!(r"{group}\shellex\ContextMenuHandlers\{name}");
    let value = hive.string(&relative, "")?.unwrap_or_default();
    Ok(if is_guid(value.trim()) {
        Some(value.trim().to_owned())
    } else if is_guid(name) {
        Some(name.to_owned())
    } else {
        None
    })
}

/// Подписи, которые пользователь видит в меню, для известных системных обработчиков.
/// Реестр хранит для них только английские технические имена.
fn known_title(clsid: &str) -> Option<&'static str> {
    Some(match clsid.to_ascii_lowercase().as_str() {
        "{f3d06e7c-1e45-4a26-847e-f9fcdee59be0}" => "Копировать как путь",
        "{e2bf9676-5f8f-435c-97eb-11607a5bedf7}" => "Поделиться",
        "{7ba4c740-9e81-11cf-99d3-00aa004ae837}" => "Отправить",
        "{c2fbb630-2971-11d1-a18c-00c04fd75d13}" => "Копировать в папку…",
        "{c2fbb631-2971-11d1-a18c-00c04fd75d13}" => "Переместить в папку…",
        "{a2a9545d-a0c2-42b4-9708-a0b2badd77c8}" | "{470c0ebd-5d73-4d58-9ced-e91e22e23282}" => {
            "Закрепить на начальном экране"
        }
        "{90aa3a4e-1cba-4233-b8bb-535773d48449}" => "Закрепить на панели задач",
        "{f81e9010-6ea4-11ce-a7ff-00aa003ca9f6}" => "Предоставить доступ к",
        "{596ab062-b4d2-4215-9f74-e9109b0a8153}" => "Восстановить прежнюю версию",
        "{09799afb-ad67-11d1-abcd-00c04fc30936}" => "Открыть с помощью",
        "{d969a300-e7ff-11d0-a93b-00a0c90f2719}" => "Создать",
        "{09a47860-11b0-4da5-afa5-26d86198a780}" => "Проверка Microsoft Defender",
        "{cb3d0f55-bc2c-4c1a-85ed-23ed75b5106b}" => "OneDrive",
        _ => return None,
    })
}

fn handler_items(hive: &Hive) -> io::Result<Vec<Item>> {
    struct Seen {
        clsid: String,
        title: String,
        technical: String,
        library: String,
        groups: Vec<&'static str>,
    }
    let mut seen: Vec<Seen> = Vec::new();
    for (group, group_label) in GROUPS {
        let relative = format!(r"{group}\shellex\ContextMenuHandlers");
        for name in hive.subkeys(&relative)? {
            let Some(clsid) = handler_clsid(hive, group, &name)? else {
                continue;
            };
            if let Some(existing) = seen
                .iter_mut()
                .find(|entry| entry.clsid.eq_ignore_ascii_case(&clsid))
            {
                if !existing.groups.contains(&group_label) {
                    existing.groups.push(group_label);
                }
                continue;
            }
            let friendly = hive
                .string(&format!(r"CLSID\{clsid}"), "")?
                .unwrap_or_default();
            let friendly = friendly.trim();
            let server = hive
                .string(&format!(r"CLSID\{clsid}\InprocServer32"), "")?
                .unwrap_or_default();
            let library = server
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or_default()
                .to_owned();
            let technical = if friendly.is_empty() || is_guid(friendly) {
                name.trim()
            } else {
                friendly
            };
            let title = match known_title(&clsid) {
                Some(known) => known.to_owned(),
                None if technical.is_empty() => clsid.clone(),
                None => technical.to_owned(),
            };
            seen.push(Seen {
                title,
                technical: technical.to_owned(),
                library,
                groups: vec![group_label],
                clsid,
            });
        }
    }
    let mut items = Vec::new();
    for entry in seen {
        let state = block_state(hive, &entry.clsid)?;
        let mut detail = entry.groups.join(", ");
        for part in [&entry.library, &entry.technical] {
            if !part.is_empty() && *part != entry.title && !detail.contains(part.as_str()) {
                detail.push_str(" · ");
                detail.push_str(part);
            }
        }
        items.push(Item {
            kind: ItemKind::Handler { clsid: entry.clsid },
            title: entry.title,
            detail,
            visible: state == Block::No,
            locked: state == Block::Other,
        });
    }
    // Пункты современного меню из пакетов: только если класс есть на этом компьютере.
    if let Some((root, base)) = &hive.packaged_index {
        for (clsid, title) in PACKAGED {
            let known = items.iter().any(|item| {
                matches!(&item.kind, ItemKind::Handler { clsid: other } if other.eq_ignore_ascii_case(clsid))
            });
            if known || Key::open_read(*root, &format!(r"{base}\{clsid}"))?.is_none() {
                continue;
            }
            let state = block_state(hive, clsid)?;
            items.push(Item {
                kind: ItemKind::Handler {
                    clsid: clsid.to_owned(),
                },
                title: title.to_owned(),
                detail: "современное меню Windows 11 · пакет приложения".to_owned(),
                visible: state == Block::No,
                locked: state == Block::Other,
            });
        }
    }
    Ok(items)
}

fn verb_items(hive: &Hive) -> io::Result<Vec<Item>> {
    struct Seen {
        item: Item,
        groups: Vec<&'static str>,
        command: String,
    }
    let mut seen: Vec<Seen> = Vec::new();
    for (group, group_label) in GROUPS {
        let relative = format!(r"{group}\shell");
        for name in hive.subkeys(&relative)? {
            if name.starts_with(VERB_PREFIX)
                || PROTECTED_VERBS
                    .iter()
                    .any(|verb| name.eq_ignore_ascii_case(verb))
            {
                continue;
            }
            let verb = format!(r"{relative}\{name}");
            let (user_off, machine_off) = hive.has_value(&verb, "LegacyDisable")?;
            // Пункт, уже выключенный самой Windows, пользователю не интересен.
            if machine_off && !user_off {
                continue;
            }
            let raw = hive
                .string(&verb, "MUIVerb")?
                .filter(|text| !text.trim().is_empty())
                .or(hive.string(&verb, "")?)
                .unwrap_or_default();
            let ours = user_off
                && reg::get_string(HKEY_CURRENT_USER, &hive.user_path(&verb), HIDDEN_MARK)?
                    .is_some();
            let title = resolve_label(&raw, &name);
            let command = hive
                .string(&format!(r"{verb}\command"), "")?
                .unwrap_or_default();
            let locked = (user_off && !ours) || machine_off;
            if let Some(entry) = seen
                .iter_mut()
                .find(|entry| entry.item.title.to_lowercase() == title.to_lowercase())
            {
                if let ItemKind::Verb { targets } = &mut entry.item.kind {
                    targets.push((group, name));
                }
                entry.item.visible &= !user_off;
                entry.item.locked |= locked;
                if !entry.groups.contains(&group_label) {
                    entry.groups.push(group_label);
                }
                continue;
            }
            seen.push(Seen {
                item: Item {
                    kind: ItemKind::Verb {
                        targets: vec![(group, name.clone())],
                    },
                    title,
                    detail: String::new(),
                    visible: !user_off,
                    locked,
                },
                groups: vec![group_label],
                command: if command.is_empty() { name } else { command },
            });
        }
    }
    Ok(seen
        .into_iter()
        .map(|mut entry| {
            entry.item.detail = format!("{} · {}", entry.groups.join(", "), entry.command);
            entry.item
        })
        .collect())
}

/// Мгновенный снимок меню.
pub(crate) struct Inventory {
    pub classic: bool,
    pub items: Vec<Item>,
    pub commands: Vec<Command>,
}

pub(crate) fn inventory(hive: &Hive) -> io::Result<Inventory> {
    let mut items = handler_items(hive)?;
    items.extend(verb_items(hive)?);
    items.sort_by_cached_key(|item| item.title.to_lowercase());
    Ok(Inventory {
        classic: classic_enabled(hive),
        items,
        commands: list_commands(hive)?,
    })
}

/// Скрывает или возвращает системный пункт. Чужие блокировки не снимаются.
pub(crate) fn set_visible(hive: &Hive, item: &Item, visible: bool) -> io::Result<()> {
    if item.locked {
        return Err(io::Error::other(
            "Пункт скрыт вне Такта. Такт его не меняет.",
        ));
    }
    match &item.kind {
        ItemKind::Handler { clsid } => {
            if !is_guid(clsid) {
                return Err(invalid("Некорректный CLSID."));
            }
            if visible {
                if block_state(hive, clsid)? == Block::Ours {
                    reg::delete_value(HKEY_CURRENT_USER, &hive.user_blocked, clsid)?;
                }
            } else {
                reg::set_string(HKEY_CURRENT_USER, &hive.user_blocked, clsid, OWNER)?;
            }
            if (block_state(hive, clsid)? == Block::No) != visible {
                return Err(io::Error::other("Windows не подтвердила изменение пункта."));
            }
            Ok(())
        }
        ItemKind::Verb { targets } => {
            for (group, name) in targets {
                set_verb_visible(hive, group, name, visible)?;
            }
            Ok(())
        }
    }
}

fn set_verb_visible(hive: &Hive, group: &str, name: &str, visible: bool) -> io::Result<()> {
    if PROTECTED_VERBS
        .iter()
        .any(|verb| name.eq_ignore_ascii_case(verb))
    {
        return Err(invalid("Этот пункт скрывать нельзя."));
    }
    let relative = format!(r"{group}\shell\{name}");
    let path = hive.user_path(&relative);
    if visible {
        let Some(key) = Key::open(
            HKEY_CURRENT_USER,
            &path,
            windows_sys::Win32::System::Registry::KEY_READ | KEY_SET_VALUE,
        )?
        else {
            return Ok(());
        };
        if key.has_value(HIDDEN_MARK)? {
            key.delete_value("LegacyDisable")?;
            key.delete_value(HIDDEN_MARK)?;
            let empty = key.value_names()?.is_empty() && key.subkeys()?.is_empty();
            drop(key);
            if empty {
                reg::delete_tree(HKEY_CURRENT_USER, &path)?;
            }
        }
    } else {
        let key = Key::create(HKEY_CURRENT_USER, &path)?;
        key.set_string("LegacyDisable", "")?;
        key.set_string(HIDDEN_MARK, "1")?;
    }
    let (user_off, machine_off) = hive.has_value(&relative, "LegacyDisable")?;
    if (user_off || machine_off) == visible {
        return Err(io::Error::other("Windows не подтвердила изменение пункта."));
    }
    Ok(())
}

fn classic_path(hive: &Hive) -> String {
    hive.user_path(&format!(r"CLSID\{CLASSIC_CLSID}"))
}

/// Включено ли классическое меню по умолчанию (подмена CLSID с пустым сервером).
pub(crate) fn classic_enabled(hive: &Hive) -> bool {
    reg::get_string(
        HKEY_CURRENT_USER,
        &format!(r"{}\InprocServer32", classic_path(hive)),
        "",
    )
    .ok()
    .flatten()
    .is_some_and(|value| value.is_empty())
}

pub(crate) fn set_classic(hive: &Hive, enabled: bool) -> io::Result<()> {
    let path = classic_path(hive);
    let server = format!(r"{path}\InprocServer32");
    if enabled {
        reg::set_string(HKEY_CURRENT_USER, &server, "", "")?;
    } else if let Some(key) = Key::open_read(HKEY_CURRENT_USER, &path)? {
        let ours =
            key.subkeys()?.len() == 1 && key.value_names()?.is_empty() && classic_enabled(hive);
        drop(key);
        if !ours {
            return Err(io::Error::other(
                "Ключ классического меню изменён вне Такта. Удаление остановлено.",
            ));
        }
        reg::delete_tree(HKEY_CURRENT_USER, &path)?;
    }
    if classic_enabled(hive) != enabled {
        return Err(io::Error::other("Windows не подтвердила режим меню."));
    }
    Ok(())
}

/// Перезапускает Проводник, чтобы меню перечиталось. Блокирует поток до 8 секунд.
pub(crate) fn restart_explorer() -> io::Result<()> {
    let before = unsafe { FindWindowW(w!("Shell_TrayWnd"), std::ptr::null()) } as isize;
    let status = Process::new("taskkill")
        .args(["/F", "/IM", "explorer.exe"])
        .creation_flags(CREATE_NO_WINDOW)
        .status()?;
    if !status.success() {
        return Err(io::Error::other("Не удалось завершить Проводник."));
    }
    let started = Instant::now();
    // Windows поднимает оболочку сама; ждём появления новой панели задач.
    while started.elapsed() < Duration::from_secs(6) {
        std::thread::sleep(Duration::from_millis(200));
        let now = unsafe { FindWindowW(w!("Shell_TrayWnd"), std::ptr::null()) } as isize;
        if now != 0 && now != before {
            return Ok(());
        }
    }
    Process::new("explorer.exe")
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn isolated(name: &str) -> (Hive, String) {
        let root = format!(r"Software\TaktTest\Menu_{name}_{}", std::process::id());
        (Hive::isolated(&root), root)
    }

    fn cleanup(root: &str) {
        reg::cleanup_test_key(root);
    }

    fn sample() -> Command {
        Command {
            id: "c1".into(),
            scope: Scope::Files,
            label: "Открыть в Блокноте".into(),
            command: r#"notepad.exe "%1""#.into(),
            icon: r"C:\Windows\notepad.exe,0".into(),
            extensions: vec![".txt".into(), ".md".into()],
            position: Position::Top,
            shift_only: true,
            separator_before: true,
            separator_after: false,
            visible: true,
        }
    }

    fn verb(titles: &Item) -> &Vec<(&'static str, String)> {
        match &titles.kind {
            ItemKind::Verb { targets } => targets,
            ItemKind::Handler { .. } => panic!("ожидался статический пункт"),
        }
    }

    #[test]
    fn custom_command_lifecycle_writes_the_expected_registry_layout() {
        let (hive, root) = isolated("cmd");
        let command = sample();
        save_command(&hive, &command).unwrap();

        let path = verb_path(&hive, Scope::Files, "c1");
        let key = Key::open_read(HKEY_CURRENT_USER, &path).unwrap().unwrap();
        assert_eq!(
            key.string("").unwrap().as_deref(),
            Some("Открыть в Блокноте")
        );
        assert_eq!(key.string("Position").unwrap().as_deref(), Some("Top"));
        assert_eq!(
            key.string("AppliesTo").unwrap().as_deref(),
            Some(r#"System.FileExtension:=".txt" OR System.FileExtension:=".md""#)
        );
        assert!(key.has_value("Extended").unwrap());
        assert!(key.has_value("SeparatorBefore").unwrap());
        assert!(!key.has_value("SeparatorAfter").unwrap());
        assert!(!key.has_value("LegacyDisable").unwrap());
        drop(key);
        assert_eq!(
            reg::get_string(HKEY_CURRENT_USER, &format!(r"{path}\command"), "")
                .unwrap()
                .as_deref(),
            Some(r#"notepad.exe "%1""#)
        );

        let listed = list_commands(&hive).unwrap();
        assert_eq!(listed, vec![command.clone()]);

        // Скрытие не удаляет определение, а возврат восстанавливает его.
        set_command_visible(&hive, Scope::Files, "c1", false).unwrap();
        assert!(!list_commands(&hive).unwrap()[0].visible);
        set_command_visible(&hive, Scope::Files, "c1", true).unwrap();
        assert_eq!(list_commands(&hive).unwrap(), vec![command.clone()]);

        // Правка: снятые параметры удаляются из реестра, а не остаются от прошлой версии.
        let edited = Command {
            label: "Блокнот".into(),
            extensions: Vec::new(),
            position: Position::Default,
            shift_only: false,
            separator_before: false,
            icon: String::new(),
            ..command
        };
        save_command(&hive, &edited).unwrap();
        let key = Key::open_read(HKEY_CURRENT_USER, &path).unwrap().unwrap();
        for stale in [
            "AppliesTo",
            "TaktExt",
            "Position",
            "Extended",
            "SeparatorBefore",
            "Icon",
        ] {
            assert!(
                !key.has_value(stale).unwrap(),
                "значение {stale} должно удаляться"
            );
        }
        drop(key);
        assert_eq!(list_commands(&hive).unwrap(), vec![edited]);

        assert_eq!(next_id(&list_commands(&hive).unwrap()), "c2");
        delete_command(&hive, Scope::Files, "c1").unwrap();
        delete_command(&hive, Scope::Files, "c1").unwrap();
        assert!(list_commands(&hive).unwrap().is_empty());
        cleanup(&root);
    }

    #[test]
    fn foreign_keys_are_never_overwritten_or_deleted() {
        let (hive, root) = isolated("foreign");
        let path = verb_path(&hive, Scope::Folders, "c1");
        reg::set_string(HKEY_CURRENT_USER, &path, "", "Чужая команда").unwrap();
        let command = Command {
            scope: Scope::Folders,
            extensions: Vec::new(),
            ..sample()
        };
        assert!(save_command(&hive, &command).is_err());
        assert!(delete_command(&hive, Scope::Folders, "c1").is_err());
        assert!(set_command_visible(&hive, Scope::Folders, "c1", false).is_err());
        assert_eq!(
            reg::get_string(HKEY_CURRENT_USER, &path, "")
                .unwrap()
                .as_deref(),
            Some("Чужая команда")
        );
        assert!(
            list_commands(&hive).unwrap().is_empty(),
            "чужое не считается командой Такта"
        );
        cleanup(&root);
    }

    #[test]
    fn invalid_commands_are_rejected_before_any_write() {
        let (hive, root) = isolated("invalid");
        let bad = |change: fn(&mut Command)| {
            let mut command = sample();
            change(&mut command);
            assert!(save_command(&hive, &command).is_err());
        };
        bad(|c| c.id = "../evil".into());
        bad(|c| c.id = String::new());
        bad(|c| c.label = "   ".into());
        bad(|c| c.command = String::new());
        bad(|c| c.label = "a\nb".into());
        bad(|c| c.command = "x".repeat(1001));
        bad(|c| c.scope = Scope::Folders); // фильтр расширений только для файлов
        assert!(list_commands(&hive).unwrap().is_empty());
        assert!(
            Key::open_read(HKEY_CURRENT_USER, &root).unwrap().is_none(),
            "ничего не записано"
        );
    }

    #[test]
    fn extensions_are_normalised_and_validated() {
        assert_eq!(
            parse_extensions(" .TXT; md, .md  log ").unwrap(),
            [".txt", ".md", ".log"]
        );
        assert!(parse_extensions("").unwrap().is_empty());
        assert!(parse_extensions(r#".a"b"#).is_err());
        assert!(parse_extensions("...").is_err());
        assert!(parse_extensions(&format!(".{}", "x".repeat(17))).is_err());
        assert_eq!(format_extensions(&[".a".into(), ".b".into()]), ".a; .b");
        assert_eq!(applies_to(&[".a".into()]), r#"System.FileExtension:=".a""#);
    }

    #[test]
    fn handlers_are_listed_merged_deduplicated_and_hidden_reversibly() {
        let (hive, root) = isolated("handlers");
        let machine = |path: &str| hive.machine_path(path).unwrap();
        let clsid = "{23170F69-40C1-278A-1000-000100020000}";
        // Один обработчик зарегистрирован в двух классах; имя берётся из CLSID.
        for group in ["*", "Directory"] {
            let (r, p) = machine(&format!(r"{group}\shellex\ContextMenuHandlers\7-Zip"));
            reg::set_string(r, &p, "", clsid).unwrap();
        }
        let (r, p) = machine(&format!(r"CLSID\{clsid}"));
        reg::set_string(r, &p, "", "7-Zip Shell Extension").unwrap();
        let (r, p) = machine(&format!(r"CLSID\{clsid}\InprocServer32"));
        reg::set_string(r, &p, "", r"C:\Program Files\7-Zip\7-zip.dll").unwrap();
        // Обработчик, у которого имя ключа и есть CLSID, без дружественного имени.
        let bare = "{11111111-2222-3333-4444-555555555555}";
        let (r, p) = machine(&format!(r"Drive\shellex\ContextMenuHandlers\{bare}"));
        Key::create(r, &p).unwrap();
        // Не-GUID без значения пропускается.
        let (r, p) = machine(r"*\shellex\ContextMenuHandlers\Junk");
        Key::create(r, &p).unwrap();

        let items = handler_items(&hive).unwrap();
        assert_eq!(items.len(), 2);
        let zip = items
            .iter()
            .find(|i| i.title == "7-Zip Shell Extension")
            .unwrap();
        assert_eq!(zip.detail, "файлы, папки · 7-zip.dll");
        assert!(zip.visible && !zip.locked);
        assert!(items.iter().any(|i| i.title == bare));

        set_visible(&hive, zip, false).unwrap();
        let after = handler_items(&hive).unwrap();
        let zip_hidden = after
            .iter()
            .find(|i| i.title == "7-Zip Shell Extension")
            .unwrap();
        assert!(!zip_hidden.visible && !zip_hidden.locked);
        assert_eq!(
            reg::get_string(HKEY_CURRENT_USER, &hive.user_blocked, clsid)
                .unwrap()
                .as_deref(),
            Some(OWNER)
        );
        set_visible(&hive, zip_hidden, true).unwrap();
        assert!(handler_items(&hive).unwrap().iter().all(|i| i.visible));
        assert!(
            !Key::open_read(HKEY_CURRENT_USER, &hive.user_blocked)
                .unwrap()
                .unwrap()
                .has_value(clsid)
                .unwrap()
        );

        // Блокировка, сделанная не Тактом (политика или другая программа), неприкосновенна.
        let (mr, mp) = hive.machine_blocked.clone().unwrap();
        reg::set_string(mr, &mp, bare, "").unwrap();
        let locked = handler_items(&hive).unwrap();
        let policy = locked.iter().find(|i| i.title == bare).unwrap();
        assert!(!policy.visible && policy.locked);
        assert!(set_visible(&hive, policy, true).is_err());
        cleanup(&root);
    }

    #[test]
    fn well_known_system_handlers_get_the_caption_users_see_in_the_menu() {
        let (hive, root) = isolated("known");
        let (r, p) = hive
            .machine_path(r"AllFilesystemObjects\shellex\ContextMenuHandlers\CopyAsPathMenu")
            .unwrap();
        reg::set_string(r, &p, "", "{f3d06e7c-1e45-4a26-847e-f9fcdee59be0}").unwrap();
        let (r, p) = hive
            .machine_path(r"CLSID\{f3d06e7c-1e45-4a26-847e-f9fcdee59be0}")
            .unwrap();
        reg::set_string(r, &p, "", "Copy as Path Menu").unwrap();
        let items = handler_items(&hive).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].title, "Копировать как путь");
        assert!(
            items[0].detail.contains("Copy as Path Menu"),
            "техническое имя остаётся в подробностях: {}",
            items[0].detail
        );
        cleanup(&root);
    }

    #[test]
    fn packaged_items_appear_only_when_the_class_is_registered() {
        let (hive, root) = isolated("packaged");
        assert!(handler_items(&hive).unwrap().is_empty());
        let (r, base) = hive.packaged_index.clone().unwrap();
        reg::set_string(
            r,
            &format!(r"{base}\{{9F156763-7844-4DC4-B2B1-901F640F5155}}"),
            "",
            "",
        )
        .unwrap();
        let items = handler_items(&hive).unwrap();
        assert_eq!(items.len(), 1);
        assert!(items[0].title.starts_with("Windows Terminal"));
        set_visible(&hive, &items[0], false).unwrap();
        assert!(!handler_items(&hive).unwrap()[0].visible);
        cleanup(&root);
    }

    #[test]
    fn the_same_verb_in_several_classes_is_one_row_hidden_everywhere() {
        let (hive, root) = isolated("verbs");
        let machine = |path: &str| hive.machine_path(path).unwrap();
        // Один и тот же пункт в трёх классах (как «Открыть окно PowerShell здесь»).
        for group in ["Directory", r"Directory\Background", "Drive"] {
            let (r, p) = machine(&format!(r"{group}\shell\git_gui"));
            reg::set_string(r, &p, "", "Open Git &GUI here").unwrap();
            let (r, p) = machine(&format!(r"{group}\shell\git_gui\command"));
            reg::set_string(r, &p, "", "git-gui.exe").unwrap();
        }
        // Выключенный самой Windows пункт и защищённые пункты в список не попадают.
        let (r, p) = machine(r"Directory\shell\find");
        reg::set_string(r, &p, "LegacyDisable", "").unwrap();
        for protected in ["open", "explore"] {
            let (r, p) = machine(&format!(r"Folder\shell\{protected}"));
            Key::create(r, &p).unwrap();
        }
        // Собственные команды Такта не попадают в список системных пунктов.
        save_command(
            &hive,
            &Command {
                scope: Scope::Folders,
                extensions: Vec::new(),
                ..sample()
            },
        )
        .unwrap();

        let items = verb_items(&hive).unwrap();
        assert_eq!(items.len(), 1, "find, open/explore и TaktVerb_ исключены");
        let git = &items[0];
        assert_eq!(git.title, "Open Git GUI here");
        assert_eq!(verb(git).len(), 3, "три класса — одна строка");
        assert_eq!(git.detail, "папки, фон папки, диски · git-gui.exe");
        assert!(git.visible && !git.locked);

        set_visible(&hive, git, false).unwrap();
        for group in ["Directory", r"Directory\Background", "Drive"] {
            let overlay = hive.user_path(&format!(r"{group}\shell\git_gui"));
            assert_eq!(
                reg::get_string(HKEY_CURRENT_USER, &overlay, "LegacyDisable")
                    .unwrap()
                    .as_deref(),
                Some(""),
                "оверлей в {group}"
            );
        }
        let hidden = verb_items(&hive).unwrap();
        assert!(!hidden[0].visible && !hidden[0].locked);
        // Системное определение не тронуто.
        let (r, p) = machine(r"Directory\shell\git_gui");
        assert_eq!(
            reg::get_string(r, &p, "").unwrap().as_deref(),
            Some("Open Git &GUI here")
        );

        set_visible(&hive, &hidden[0], true).unwrap();
        assert!(verb_items(&hive).unwrap()[0].visible);
        for group in ["Directory", r"Directory\Background", "Drive"] {
            let overlay = hive.user_path(&format!(r"{group}\shell\git_gui"));
            assert!(
                Key::open_read(HKEY_CURRENT_USER, &overlay)
                    .unwrap()
                    .is_none(),
                "пустое переопределение в {group} удалено"
            );
        }

        let protected = Item {
            kind: ItemKind::Verb {
                targets: vec![("Folder", "open".into())],
            },
            title: "open".into(),
            detail: String::new(),
            visible: true,
            locked: false,
        };
        assert!(set_visible(&hive, &protected, false).is_err());
        cleanup(&root);
    }

    #[test]
    fn a_verb_disabled_by_another_tool_in_hkcu_is_shown_as_locked() {
        let (hive, root) = isolated("lockedverb");
        let (r, p) = hive.machine_path(r"Drive\shell\wipe").unwrap();
        reg::set_string(r, &p, "", "Стереть").unwrap();
        reg::set_string(
            HKEY_CURRENT_USER,
            &hive.user_path(r"Drive\shell\wipe"),
            "LegacyDisable",
            "",
        )
        .unwrap();
        let items = verb_items(&hive).unwrap();
        assert_eq!(items.len(), 1);
        assert!(!items[0].visible && items[0].locked);
        assert!(set_visible(&hive, &items[0], true).is_err());
        cleanup(&root);
    }

    #[test]
    fn overlay_with_foreign_values_survives_unhiding() {
        let (hive, root) = isolated("overlay");
        let (r, p) = hive.machine_path(r"Drive\shell\wipe").unwrap();
        reg::set_string(r, &p, "", "Стереть").unwrap();
        // Пользователь сам добавил в HKCU значение к этому пункту.
        reg::set_string(
            HKEY_CURRENT_USER,
            &hive.user_path(r"Drive\shell\wipe"),
            "Icon",
            "x.ico",
        )
        .unwrap();
        let item = verb_items(&hive).unwrap().remove(0);
        set_visible(&hive, &item, false).unwrap();
        let hidden = verb_items(&hive).unwrap().remove(0);
        set_visible(&hive, &hidden, true).unwrap();
        assert_eq!(
            reg::get_string(
                HKEY_CURRENT_USER,
                &hive.user_path(r"Drive\shell\wipe"),
                "Icon"
            )
            .unwrap()
            .as_deref(),
            Some("x.ico"),
            "чужие значения остаются"
        );
        cleanup(&root);
    }

    #[test]
    fn classic_menu_toggle_only_removes_its_own_key() {
        let (hive, root) = isolated("classic");
        assert!(!classic_enabled(&hive));
        set_classic(&hive, true).unwrap();
        assert!(classic_enabled(&hive));
        set_classic(&hive, true).unwrap();
        set_classic(&hive, false).unwrap();
        assert!(!classic_enabled(&hive));
        assert!(
            Key::open_read(HKEY_CURRENT_USER, &classic_path(&hive))
                .unwrap()
                .is_none()
        );
        set_classic(&hive, false).unwrap();

        // Если рядом есть чужие данные, ключ не удаляется.
        set_classic(&hive, true).unwrap();
        reg::set_string(HKEY_CURRENT_USER, &classic_path(&hive), "Custom", "keep").unwrap();
        assert!(set_classic(&hive, false).is_err());
        assert!(classic_enabled(&hive));
        cleanup(&root);
    }

    #[test]
    fn labels_resolve_resource_strings_and_strip_accelerators() {
        assert_eq!(
            resolve_label("Open Git &GUI here", "x"),
            "Open Git GUI here"
        );
        assert_eq!(resolve_label("Tom && Jerry", "x"), "Tom & Jerry");
        assert_eq!(resolve_label("   ", "fallback"), "fallback");
        assert_eq!(
            resolve_label("@no_such_library.dll,-1", "fallback"),
            "fallback"
        );
        // Строка ресурса shell32 существует во всех версиях Windows.
        let resolved = resolve_label("@shell32.dll,-8506", "fallback");
        assert_ne!(resolved, "fallback");
        assert!(!resolved.starts_with('@') && !resolved.contains('&'));
        assert!(is_guid("{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}"));
        assert!(!is_guid("{86ca1aa0-34aa-4e8b-a509-50c905bae2a}"));
        assert!(!is_guid("Sharing"));
    }

    #[test]
    fn the_real_system_menu_can_be_inventoried_read_only() {
        let inventory = inventory(&Hive::system()).unwrap();
        assert!(
            !inventory.items.is_empty(),
            "на Windows всегда есть пункты меню"
        );
        assert!(inventory.items.iter().all(|item| !item.title.is_empty()));
        assert!(
            inventory.items.iter().all(|item| match &item.kind {
                ItemKind::Verb { targets } => targets
                    .iter()
                    .all(|(_, name)| !name.starts_with(VERB_PREFIX)),
                ItemKind::Handler { .. } => true,
            }),
            "команды Такта не считаются системными"
        );
        // Одна строка на название: дублей по классам быть не должно.
        let mut titles: Vec<String> = inventory
            .items
            .iter()
            .filter(|item| matches!(item.kind, ItemKind::Verb { .. }))
            .map(|item| item.title.to_lowercase())
            .collect();
        let total = titles.len();
        titles.sort();
        titles.dedup();
        assert_eq!(titles.len(), total);
    }
}
