use crate::probe::ProbeCommand;
use crate::{http, profiles, system, transfer};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::env;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::mem::size_of;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr::{null, null_mut};
use url::Url;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_CANCELLED, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, HWND, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
    WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    WinVerifyTrust,
};
use windows_sys::Win32::System::Registry::{
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_ENUMERATE_SUB_KEYS, KEY_QUERY_VALUE,
    KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_DWORD, REG_EXPAND_SZ, REG_SZ, RegCloseKey, RegEnumKeyExW,
    RegOpenKeyExW, RegQueryValueExW,
};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, GetExitCodeProcess, INFINITE, WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::{
    SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

pub(crate) const CATALOGUE_VERSION: &str = "2026.12.1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InstallerKind {
    WinGet,
    GitHubExe,
    GitHubPortableExe,
    GitHubMsi,
    GitHubPortableZip,
    VendorOnly,
    WindowsActivation,
}

impl InstallerKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::WinGet => "Пакет WinGet",
            Self::GitHubExe => "GitHub Release · EXE-установщик",
            Self::GitHubPortableExe => "GitHub Release · Portable EXE",
            Self::GitHubMsi => "GitHub Release · MSI-установщик",
            Self::GitHubPortableZip => "GitHub Release · Portable ZIP",
            Self::VendorOnly => "Сайт / установщик издателя",
            Self::WindowsActivation => "Штатный раздел Windows",
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum CliProbe {
    Rust,
    NodeNvm,
    Python,
    DotNet,
    Codex,
    Claude,
    Filee,
}

#[derive(Clone, Copy)]
pub(crate) struct DetectHint {
    pub display_names: &'static [&'static str],
    pub publisher: Option<&'static str>,
    pub msix_prefix: Option<&'static str>,
    pub portable_slug: Option<&'static str>,
    pub cli: Option<CliProbe>,
}

const fn hint(
    display_names: &'static [&'static str],
    publisher: Option<&'static str>,
    msix_prefix: Option<&'static str>,
    portable_slug: Option<&'static str>,
    cli: Option<CliProbe>,
) -> DetectHint {
    DetectHint {
        display_names,
        publisher,
        msix_prefix,
        portable_slug,
        cli,
    }
}

pub(crate) struct Entry {
    pub name: &'static str,
    pub vendor: &'static str,
    pub url: &'static str,
    pub fallback_url: &'static str,
    pub package: Option<&'static str>,
    pub channel: &'static str,
    pub installer_kind: InstallerKind,
    pub note: &'static str,
    pub detect_hint: DetectHint,
}

#[allow(clippy::too_many_arguments)]
const fn entry(
    name: &'static str,
    vendor: &'static str,
    url: &'static str,
    fallback_url: &'static str,
    package: Option<&'static str>,
    channel: &'static str,
    installer_kind: InstallerKind,
    note: &'static str,
    detect_hint: DetectHint,
) -> Entry {
    Entry {
        name,
        vendor,
        url,
        fallback_url,
        package,
        channel,
        installer_kind,
        note,
        detect_hint,
    }
}

#[derive(Clone, Copy)]
pub(crate) struct ReleaseSource {
    pub repository: &'static str,
    prefix: &'static str,
    suffix: &'static str,
    pub allow_prerelease: bool,
    require_sha256: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct ReleaseMeta {
    pub tag_name: String,
    pub asset_name: String,
    pub download_url: Url,
    pub sha256: Option<String>,
}

impl Entry {
    pub fn release(&self) -> Option<ReleaseSource> {
        let arm = cfg!(target_arch = "aarch64");
        let (repository, prefix, suffix, allow_prerelease, require_sha256) = match self.name {
            "Filee" => (
                "KnifeLemon/Filee",
                "Filee-",
                if arm {
                    "-win-arm64-Setup.exe"
                } else {
                    "-win-Setup.exe"
                },
                false,
                true,
            ),
            "FluentCleaner" => (
                "builtbybel/FluentCleaner",
                "FluentCleaner-",
                ".zip",
                false,
                false,
            ),
            "ArtCraft Launcher" => (
                "storytold/craft-launcher",
                "artcraft-launcher-",
                if arm {
                    "-windows-arm64.msi"
                } else {
                    "-windows-x64.msi"
                },
                false,
                true,
            ),
            "Flowseal zapret" => (
                "Flowseal/zapret-discord-youtube",
                "zapret-discord-youtube-",
                ".zip",
                false,
                true,
            ),
            "GoodbyeDPI" => ("ValdikSS/GoodbyeDPI", "goodbyedpi-", ".zip", true, false),
            "Telegram fix · tg-ws-proxy" => (
                "Flowseal/tg-ws-proxy",
                "TgWsProxy_",
                if arm {
                    "windows_arm64.exe"
                } else {
                    "windows.exe"
                },
                false,
                true,
            ),
            "Antigravity Unlocker · confeden" => (
                "confeden/Antigravity",
                "AI_Unlocker_setup-",
                ".exe",
                false,
                true,
            ),
            "sing-box" => (
                "SagerNet/sing-box",
                "sing-box-",
                if arm {
                    "-windows-arm64.zip"
                } else {
                    "-windows-amd64.zip"
                },
                false,
                true,
            ),
            _ => return None,
        };
        Some(ReleaseSource {
            repository,
            prefix,
            suffix,
            allow_prerelease,
            require_sha256,
        })
    }

    pub fn github_repo(&self) -> Option<&'static str> {
        if let Some(rel) = self.release() {
            return Some(rel.repository);
        }
        match self.name {
            "bol-van zapret2 (winws2)" => Some("bol-van/zapret2"),
            _ => None,
        }
    }

    pub fn slug(&self) -> &'static str {
        self.detect_hint.portable_slug.unwrap_or("app")
    }
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    browser_download_url: String,
    state: String,
    digest: Option<String>,
}

fn safe_component(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 120
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && !value.ends_with('.')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
}

fn fetch_github_release(repository: &str, allow_prerelease: bool) -> io::Result<Release> {
    let endpoint = if allow_prerelease {
        format!("https://api.github.com/repos/{repository}/releases?per_page=5")
    } else {
        format!("https://api.github.com/repos/{repository}/releases/latest")
    };
    let url = http::endpoint(&endpoint)?;
    let client = http::Client::new(&url)?;
    let response = client.request(
        "GET",
        &url,
        "Accept: application/vnd.github+json\r\nX-GitHub-Api-Version: 2026-03-10\r\n",
        &[],
    )?;
    if response.status != 200 {
        return Err(io::Error::other(format!(
            "GitHub вернул HTTP {}. Резервная страница релизов доступна в каталоге.",
            response.status
        )));
    }
    const LIMIT: u64 = 2 * 1024 * 1024;
    let mut body = Vec::new();
    response.take(LIMIT + 1).read_to_end(&mut body)?;
    if body.len() as u64 > LIMIT {
        return Err(io::Error::other("Метаданные релиза превышают 2 МиБ."));
    }
    if allow_prerelease {
        let list: Vec<Release> = serde_json::from_slice(&body)
            .map_err(|_| io::Error::other("GitHub вернул неизвестный формат релиза."))?;
        list.into_iter()
            .find(|r| !r.draft && safe_component(&r.tag_name))
            .ok_or_else(|| io::Error::other("На GitHub не найден подходящий релиз."))
    } else {
        serde_json::from_slice(&body)
            .map_err(|_| io::Error::other("GitHub вернул неизвестный формат релиза."))
    }
}

pub(crate) fn github_latest_tag(repository: &str, allow_prerelease: bool) -> io::Result<String> {
    let release = fetch_github_release(repository, allow_prerelease)?;
    if !allow_prerelease && release.prerelease {
        return Err(io::Error::other(
            "Последний релиз является предварительным.",
        ));
    }
    if !safe_component(&release.tag_name) {
        return Err(io::Error::other("Небезопасное имя тега релиза GitHub."));
    }
    Ok(release.tag_name)
}

impl ReleaseSource {
    fn select<'a>(&self, release: &'a Release) -> io::Result<(&'a Asset, Url, Option<&'a str>)> {
        if release.draft
            || (!self.allow_prerelease && release.prerelease)
            || !safe_component(&release.tag_name)
        {
            return Err(io::Error::other(
                "GitHub не вернул стабильную версию с подходящим тегом.",
            ));
        }
        let candidates: Vec<&'a Asset> = release
            .assets
            .iter()
            .filter(|asset| {
                asset.state == "uploaded"
                    && asset.name.starts_with(self.prefix)
                    && asset.name.ends_with(self.suffix)
                    && safe_component(&asset.name)
            })
            .collect();
        let asset = if candidates.len() == 1 {
            candidates[0]
        } else if candidates.len() > 1 && self.repository == "builtbybel/FluentCleaner" {
            candidates
                .iter()
                .copied()
                .find(|a| a.name.contains("win-x64"))
                .or_else(|| {
                    candidates
                        .iter()
                        .copied()
                        .find(|a| a.name.contains("Classic"))
                })
                .unwrap_or(candidates[0])
        } else {
            return Err(io::Error::other(
                "Подходящий файл для Windows не найден. Откройте страницу издателя.",
            ));
        };
        let url = http::endpoint(&asset.browser_download_url)?;
        let expected = format!(
            "https://github.com/{}/releases/download/{}/{}",
            self.repository, release.tag_name, asset.name
        );
        if !url.as_str().eq_ignore_ascii_case(&expected) {
            return Err(io::Error::other(
                "Адрес файла отличается от адреса релиза издателя.",
            ));
        }
        let digest = asset
            .digest
            .as_deref()
            .and_then(|hash| hash.strip_prefix("sha256:"))
            .filter(|hash| hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit()));
        if self.require_sha256 && digest.is_none() {
            return Err(io::Error::other(
                "У релиза нет SHA-256. Откройте страницу издателя.",
            ));
        }
        Ok((asset, url, digest))
    }

    pub fn fetch_latest(self) -> io::Result<ReleaseMeta> {
        let release = fetch_github_release(self.repository, self.allow_prerelease)?;
        let (asset, download_url, digest) = self.select(&release)?;
        let asset_name = asset.name.clone();
        let sha256 = digest.map(str::to_owned);
        Ok(ReleaseMeta {
            tag_name: release.tag_name,
            asset_name,
            download_url,
            sha256,
        })
    }

    pub fn download(self, control: &transfer::Control) -> io::Result<transfer::Report> {
        control.checkpoint()?;
        let meta = self.fetch_latest()?;
        control.checkpoint()?;
        let folder = profiles::data_dir()?
            .join("downloads")
            .join(self.repository)
            .join(&meta.tag_name);
        fs::create_dir_all(&folder)?;
        let target = folder.join(&meta.asset_name);
        if target.is_file() {
            let actual_sha = file_sha256(&target)?;
            let size = fs::metadata(&target)?.len();
            let valid = match &meta.sha256 {
                Some(expected) => actual_sha.eq_ignore_ascii_case(expected),
                None => size > 0,
            };
            if valid {
                return Ok(transfer::Report {
                    path: target,
                    bytes: size,
                    segmented: false,
                    resumed: size,
                    elapsed: std::time::Duration::ZERO,
                    sha256: actual_sha,
                    per_channel_bytes: Vec::new(),
                });
            }
            let _ = fs::remove_file(&target);
        }
        transfer::download(&meta.download_url, &target, meta.sha256.as_deref(), control)
    }
}

pub(crate) const GROUPS: &[(&str, &[Entry])] = &[
    (
        "Утилиты",
        &[
            entry(
                "ShareX",
                "ShareX Team",
                "https://github.com/ShareX/ShareX/releases/latest",
                "https://getsharex.com/downloads",
                Some("ShareX.ShareX"),
                "WinGet / GitHub",
                InstallerKind::WinGet,
                "Скриншоты и запись экрана. Доступны инвентаризация WinGet и быстрый запуск.",
                hint(
                    &["ShareX"],
                    Some("ShareX"),
                    Some("ShareX"),
                    Some("sharex"),
                    None,
                ),
            ),
            entry(
                "OpenScreen",
                "OpenScreen",
                "https://getopenscreen.com/download/",
                "https://getopenscreen.com/",
                None,
                "Сайт издателя",
                InstallerKind::VendorOnly,
                "Запись экрана. Устанавливается с официальной страницы издателя.",
                hint(
                    &["OpenScreen"],
                    Some("OpenScreen"),
                    None,
                    Some("openscreen"),
                    None,
                ),
            ),
            entry(
                "Filee",
                "KnifeLemon",
                "https://github.com/KnifeLemon/Filee/releases/latest",
                "https://github.com/KnifeLemon/Filee/releases",
                Some("KnifeLemon.Filee"),
                "WinGet / GitHub · SHA-256",
                InstallerKind::GitHubExe,
                "Офлайн-конвертер файлов с CLI `filee` и интеграцией в Проводник.",
                hint(
                    &["Filee"],
                    Some("KnifeLemon"),
                    None,
                    Some("filee"),
                    Some(CliProbe::Filee),
                ),
            ),
            entry(
                "FluentCleaner",
                "Builtbybel",
                "https://github.com/builtbybel/FluentCleaner/releases/latest",
                "https://github.com/builtbybel/FluentCleaner/releases",
                Some("Builtbybel.FluentCleaner"),
                "WinGet / GitHub · ZIP",
                InstallerKind::WinGet,
                "Уборка Windows. Поддерживает WinGet, portable ZIP и тихий режим /AUTO.",
                hint(
                    &["FluentCleaner"],
                    Some("Builtbybel"),
                    None,
                    Some("fluentcleaner"),
                    None,
                ),
            ),
            entry(
                "QuickLook",
                "QL-Win",
                "https://github.com/QL-Win/QuickLook/releases/latest",
                "https://github.com/QL-Win/QuickLook/releases",
                Some("QL-Win.QuickLook"),
                "WinGet / Microsoft Store",
                InstallerKind::WinGet,
                "Быстрый просмотр файлов по пробелу. Поддерживает MSIX и WinGet.",
                hint(
                    &["QuickLook"],
                    Some("QL-Win"),
                    Some("PaddyXu.QuickLook"),
                    Some("quicklook"),
                    None,
                ),
            ),
            entry(
                "ArtCraft Launcher",
                "storytold",
                "https://github.com/storytold/craft-launcher/releases/latest",
                "https://github.com/storytold/craft-launcher/releases",
                None,
                "GitHub Release · MSI",
                InstallerKind::GitHubMsi,
                "Официальный MSI от storytold с проверкой SHA-256 (источник отличен от одноимённых сборок).",
                hint(
                    &["ArtCraft", "craft-launcher"],
                    Some("storytold"),
                    None,
                    Some("artcraft"),
                    None,
                ),
            ),
        ],
    ),
    (
        "Браузеры и общение",
        &[
            entry(
                "Google Chrome",
                "Google LLC",
                "https://www.google.com/chrome/",
                "https://www.google.com/chrome/thank-you.html",
                Some("Google.Chrome"),
                "WinGet · Stable",
                InstallerKind::WinGet,
                "Браузер и целевой клиент для изолированного прокси-профиля Такта.",
                hint(
                    &["Google Chrome"],
                    Some("Google"),
                    None,
                    Some("chrome"),
                    None,
                ),
            ),
            entry(
                "Telegram Desktop",
                "Telegram FZ-LLC",
                "https://desktop.telegram.org/",
                "https://github.com/telegramdesktop/tdesktop/releases",
                Some("Telegram.TelegramDesktop"),
                "WinGet · Desktop",
                InstallerKind::WinGet,
                "Настольный клиент Telegram с проверкой запуска после установки.",
                hint(
                    &["Telegram Desktop"],
                    Some("Telegram"),
                    Some("TelegramMessengerLLP.TelegramDesktop"),
                    Some("telegram"),
                    None,
                ),
            ),
            entry(
                "Discord",
                "Discord Inc.",
                "https://discord.com/download",
                "https://discord.com/api/downloads/distributions/app/installers/latest?channel=stable&platform=win&arch=x64",
                Some("Discord.Discord"),
                "WinGet · Stable",
                InstallerKind::WinGet,
                "Голосовое и текстовое общение.",
                hint(&["Discord"], Some("Discord"), None, Some("discord"), None),
            ),
        ],
    ),
    (
        "Игры, звук и драйверы",
        &[
            entry(
                "Steam",
                "Valve Corporation",
                "https://store.steampowered.com/about/",
                "https://cdn.fastly.steamstatic.com/client/installer/SteamSetup.exe",
                Some("Valve.Steam"),
                "WinGet",
                InstallerKind::WinGet,
                "Игровой клиент Valve.",
                hint(&["Steam"], Some("Valve"), None, Some("steam"), None),
            ),
            entry(
                "FACEIT",
                "FACEIT Ltd.",
                "https://www.faceit.com/",
                "https://www.faceit.com/en/client",
                None,
                "Сайт издателя",
                InstallerKind::VendorOnly,
                "Клиент FACEIT. Устанавливается собственным установщиком издателя.",
                hint(&["FACEIT"], Some("FACEIT"), None, Some("faceit"), None),
            ),
            entry(
                "FACEIT Anti-Cheat",
                "FACEIT Ltd.",
                "https://www.faceit.com/en/anti-cheat",
                "https://www.faceit.com/en/anti-cheat",
                None,
                "Установщик издателя",
                InstallerKind::VendorOnly,
                "Драйвер уровня ядра: используется только штатный диалог и обслуживание издателя.",
                hint(
                    &["FACEIT Anti-Cheat", "FACEIT AC"],
                    Some("FACEIT"),
                    None,
                    Some("faceit-ac"),
                    None,
                ),
            ),
            entry(
                "NVIDIA Drivers",
                "NVIDIA Corporation",
                "https://www.nvidia.com/en-us/drivers/",
                "https://www.nvidia.com/Download/index.aspx",
                None,
                "Драйверы GPU · Game Ready / Studio",
                InstallerKind::VendorOnly,
                "Подбор по модели GPU и выбор канала (Game Ready или Studio) на странице NVIDIA.",
                hint(
                    &["NVIDIA Graphics Driver", "NVIDIA App"],
                    Some("NVIDIA"),
                    None,
                    Some("nvidia"),
                    None,
                ),
            ),
            entry(
                "Voicemeeter Banana",
                "VB-Audio Software",
                "https://vb-audio.com/Voicemeeter/banana.htm",
                "https://vb-audio.com/Voicemeeter/",
                None,
                "Аудиодрайвер VB-Audio",
                InstallerKind::VendorOnly,
                "Виртуальный микшер и WDM/KS/ASIO-драйвер. Обслуживается штатным установщиком.",
                hint(
                    &["Voicemeeter"],
                    Some("VB-Audio"),
                    None,
                    Some("voicemeeter"),
                    None,
                ),
            ),
            entry(
                "VB-CABLE",
                "VB-Audio Software",
                "https://vb-audio.com/Cable/",
                "https://vb-audio.com/Cable/",
                None,
                "Виртуальное аудиоустройство",
                InstallerKind::VendorOnly,
                "Виртуальный аудиокабель. Требует распаковки и штатного установщика VB-Audio.",
                hint(
                    &["VB-CABLE", "VBCABLE"],
                    Some("VB-Audio"),
                    None,
                    Some("vbcable"),
                    None,
                ),
            ),
        ],
    ),
    (
        "Инструменты разработки",
        &[
            entry(
                "Codex",
                "OpenAI",
                "https://learn.chatgpt.com/docs/app",
                "https://developers.openai.com/codex",
                None,
                "Канал OpenAI (App / CLI)",
                InstallerKind::VendorOnly,
                "Уточняйте канал: настольное приложение Windows или CLI-агент.",
                hint(
                    &["Codex"],
                    Some("OpenAI"),
                    Some("OpenAI.Codex"),
                    Some("codex"),
                    Some(CliProbe::Codex),
                ),
            ),
            entry(
                "Claude Code",
                "Anthropic",
                "https://code.claude.com/docs/en/setup",
                "https://docs.anthropic.com/",
                None,
                "Официальный установщик / npm",
                InstallerKind::VendorOnly,
                "CLI-агент разработки. Проверка версии через команду claude.",
                hint(
                    &["Claude Code"],
                    Some("Anthropic"),
                    None,
                    Some("claude-code"),
                    Some(CliProbe::Claude),
                ),
            ),
            entry(
                "Google Antigravity",
                "Google",
                "https://antigravity.google/download",
                "https://antigravity.google/",
                None,
                "Сайт издателя",
                InstallerKind::VendorOnly,
                "Среда разработки Google Antigravity.",
                hint(
                    &["Antigravity"],
                    Some("Google"),
                    None,
                    Some("antigravity"),
                    None,
                ),
            ),
            entry(
                "Visual Studio Code",
                "Microsoft Corporation",
                "https://code.visualstudio.com/Download",
                "https://code.visualstudio.com/docs/setup/windows",
                Some("Microsoft.VisualStudioCode"),
                "WinGet · Stable",
                InstallerKind::WinGet,
                "Редактор кода с поддержкой прокси-запуска из Такта.",
                hint(
                    &["Visual Studio Code"],
                    Some("Microsoft"),
                    None,
                    Some("vscode"),
                    None,
                ),
            ),
            entry(
                "nvm-windows",
                "Corey Butler",
                "https://github.com/nvm-windows/nvm/releases/latest",
                "https://github.com/coreybutler/nvm-windows/releases",
                Some("CoreyButler.NVMforWindows"),
                "WinGet / GitHub",
                InstallerKind::WinGet,
                "Менеджер версий Node.js. После установки проверяет node и nvm.",
                hint(
                    &["NVM for Windows"],
                    Some("Corey Butler"),
                    None,
                    Some("nvm"),
                    Some(CliProbe::NodeNvm),
                ),
            ),
            entry(
                "Docker Desktop",
                "Docker Inc.",
                "https://docs.docker.com/desktop/setup/install/windows-install/",
                "https://www.docker.com/products/docker-desktop/",
                Some("Docker.DockerDesktop"),
                "WinGet · WSL2/Hyper-V",
                InstallerKind::WinGet,
                "Контейнеры Windows/WSL2. После установки может потребоваться перезагрузка.",
                hint(
                    &["Docker Desktop"],
                    Some("Docker"),
                    None,
                    Some("docker"),
                    None,
                ),
            ),
            entry(
                ".NET SDK / Runtime",
                "Microsoft Corporation",
                "https://dotnet.microsoft.com/download",
                "https://dotnet.microsoft.com/en-us/download/dotnet",
                None,
                "Сайт Microsoft · SDK vs Runtime",
                InstallerKind::VendorOnly,
                "Отличайте SDK (для сборки) от Runtime (только запуск). Проверка через dotnet --list-sdks.",
                hint(
                    &["Microsoft .NET SDK", ".NET SDK"],
                    Some("Microsoft"),
                    None,
                    Some("dotnet"),
                    Some(CliProbe::DotNet),
                ),
            ),
            entry(
                "Visual Studio Installer",
                "Microsoft Corporation",
                "https://visualstudio.microsoft.com/downloads/",
                "https://learn.microsoft.com/en-us/visualstudio/install/install-visual-studio",
                None,
                "Microsoft · Build Tools / IDE",
                InstallerKind::VendorOnly,
                "Для сборки Rust/C++ на Windows выберите нагрузку Desktop development with C++.",
                hint(
                    &["Visual Studio"],
                    Some("Microsoft"),
                    None,
                    Some("vs-installer"),
                    None,
                ),
            ),
            entry(
                "Rust и Cargo",
                "The Rust Project",
                "https://rustup.rs/",
                "https://forge.rust-lang.org/infra/other-installation-methods.html",
                Some("Rustlang.Rustup"),
                "WinGet · rustup",
                InstallerKind::WinGet,
                "Cargo и rustc поставляются через rustup. После установки проверяет rustc и cargo.",
                hint(
                    &["rustup"],
                    Some("Rust"),
                    None,
                    Some("rustup"),
                    Some(CliProbe::Rust),
                ),
            ),
            entry(
                "Python (стабильный)",
                "Python Software Foundation",
                "https://www.python.org/downloads/windows/",
                "https://www.python.org/downloads/",
                None,
                "Стабильный релиз PSF (не pre-release)",
                InstallerKind::VendorOnly,
                "Выбирайте стабильную ветку на python.org (избегайте alpha/beta/rc). Проверка через py/python.",
                hint(
                    &["Python 3.", "Python Launcher"],
                    Some("Python Software Foundation"),
                    Some("PythonSoftwareFoundation.Python"),
                    Some("python"),
                    Some(CliProbe::Python),
                ),
            ),
        ],
    ),
    (
        "Сторонние релизы",
        &[
            entry(
                "Flowseal zapret",
                "Flowseal",
                "https://github.com/Flowseal/zapret-discord-youtube/releases",
                "https://github.com/Flowseal/zapret-discord-youtube",
                None,
                "GitHub Release · Portable ZIP",
                InstallerKind::GitHubPortableZip,
                "Сборка zapret (winws) с service.bat, списками и Game Filter.",
                hint(
                    &["zapret-discord-youtube"],
                    Some("Flowseal"),
                    None,
                    Some("flowseal-zapret"),
                    None,
                ),
            ),
            entry(
                "bol-van zapret2 (winws2)",
                "bol-van",
                "https://github.com/bol-van/zapret-win-bundle",
                "https://github.com/bol-van/zapret2/releases",
                None,
                "GitHub · win-bundle (winws2)",
                InstallerKind::GitHubPortableZip,
                "Движок zapret2 (winws2.exe + Lua-десинк). Скачайте win-bundle ZIP со страницы издателя.",
                hint(
                    &["zapret2", "zapret-win-bundle"],
                    Some("bol-van"),
                    None,
                    Some("zapret2"),
                    None,
                ),
            ),
            entry(
                "GoodbyeDPI",
                "ValdikSS",
                "https://github.com/ValdikSS/GoodbyeDPI/releases",
                "https://github.com/ValdikSS/GoodbyeDPI",
                None,
                "GitHub Release · Portable ZIP",
                InstallerKind::GitHubPortableZip,
                "Классический обход DPI на WinDivert со службой GoodbyeDPI и пресетами .cmd.",
                hint(
                    &["GoodbyeDPI"],
                    Some("ValdikSS"),
                    None,
                    Some("goodbyedpi"),
                    None,
                ),
            ),
            entry(
                "Telegram fix · tg-ws-proxy",
                "Flowseal",
                "https://github.com/Flowseal/tg-ws-proxy/releases",
                "https://github.com/Flowseal/tg-ws-proxy",
                None,
                "GitHub Release · Portable EXE",
                InstallerKind::GitHubPortableExe,
                "Локальный WebSocket-прокси для Telegram Desktop (config.json, порт и ссылка tg://proxy).",
                hint(
                    &["TgWsProxy"],
                    Some("Flowseal"),
                    None,
                    Some("tg-ws-proxy"),
                    None,
                ),
            ),
            entry(
                "Antigravity Unlocker · confeden",
                "confeden",
                "https://github.com/confeden/Antigravity/releases",
                "https://github.com/confeden/Antigravity",
                None,
                "GitHub Release · EXE",
                InstallerKind::GitHubExe,
                "Сторонний релиз с проверкой опубликованного SHA-256.",
                hint(
                    &["AI_Unlocker", "Antigravity Unlocker"],
                    Some("confeden"),
                    None,
                    Some("antigravity-unlocker"),
                    None,
                ),
            ),
            entry(
                "sing-box",
                "SagerNet",
                "https://github.com/SagerNet/sing-box/releases",
                "https://sing-box.sagernet.org/",
                None,
                "GitHub Release · Portable ZIP",
                InstallerKind::GitHubPortableZip,
                "Универсальное ядро VPN/TUN для встроенного туннелирования Такта (VLESS, Trojan, SS, VMess, Hysteria2, WireGuard).",
                hint(
                    &["sing-box"],
                    Some("SagerNet"),
                    None,
                    Some("sing-box"),
                    None,
                ),
            ),
        ],
    ),
    (
        "Windows",
        &[entry(
            "Активация Windows",
            "Microsoft Corporation",
            "https://support.microsoft.com/en-us/windows/activation/activate-windows",
            "https://support.microsoft.com/ru-ru/windows",
            None,
            "Параметры Windows · ms-settings:activation",
            InstallerKind::WindowsActivation,
            "Штатная страница активации Windows и справка Microsoft по цифровой лицензии и ключу.",
            hint(&[], None, None, None, None),
        )],
    ),
];

pub(crate) fn find_entry(name: &str) -> Option<&'static Entry> {
    GROUPS
        .iter()
        .flat_map(|(_, entries)| entries.iter())
        .find(|entry| entry.name.eq_ignore_ascii_case(name))
}

pub(crate) fn winget_path() -> Option<PathBuf> {
    let path = PathBuf::from(env::var_os("LOCALAPPDATA")?)
        .join("Microsoft")
        .join("WindowsApps")
        .join("winget.exe");
    path.exists().then_some(path)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PackageAction {
    Inspect,
    Download,
    Install,
    Upgrade,
    Repair,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum InstanceSource {
    WinGet,
    Registry,
    Msix,
    Portable,
    Cli,
}

impl InstanceSource {
    pub fn label(self) -> &'static str {
        match self {
            Self::WinGet => "WinGet",
            Self::Registry => "Реестр Windows",
            Self::Msix => "MSIX / Store",
            Self::Portable => "Портативно (Такт)",
            Self::Cli => "CLI (PATH)",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InstalledInstance {
    pub source: InstanceSource,
    pub name: String,
    pub version: String,
    pub available: Option<String>,
    pub arch: String,
    pub scope: String,
    pub channel: String,
    pub install_path: Option<PathBuf>,
    pub executable: Option<PathBuf>,
    pub product_code: Option<String>,
}

impl InstalledInstance {
    pub fn summary(&self) -> String {
        let mut parts = vec![format!("{} · {}", self.source.label(), self.version)];
        if let Some(avail) = &self.available {
            parts.push(format!("доступно {avail}"));
        }
        parts.push(self.arch.clone());
        parts.push(self.scope.clone());
        if let Some(code) = &self.product_code {
            parts.push(code.clone());
        }
        parts.join(" · ")
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Installed {
    Missing,
    Present {
        version: String,
        available: Option<String>,
    },
    Ambiguous,
}

impl Installed {
    pub fn label(&self) -> String {
        match self {
            Self::Missing => "Программа не установлена".into(),
            Self::Present {
                version,
                available: Some(available),
            } => format!("Установлена {version} · доступна {available}"),
            Self::Present {
                version,
                available: None,
            } => format!("Установлена {version}"),
            Self::Ambiguous => "Найдено несколько установленных экземпляров".into(),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct InventoryResult {
    pub summary: Installed,
    pub instances: Vec<InstalledInstance>,
    pub selected: usize,
}

impl InventoryResult {
    pub fn active(&self) -> Option<&InstalledInstance> {
        self.instances.get(self.selected)
    }
}

pub(crate) struct Outcome {
    pub message: String,
    pub installed: Option<Installed>,
    pub inventory: Option<InventoryResult>,
}

fn winget() -> io::Result<Command> {
    let executable =
        winget_path().ok_or_else(|| io::Error::other("Windows Package Manager недоступен."))?;
    let mut command = Command::new(executable);
    command
        .stdin(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    Ok(command)
}

fn rows(text: &str, package: &str) -> Option<Installed> {
    let mut matches = text.lines().filter_map(|line| {
        let tokens = line.split_whitespace().collect::<Vec<_>>();
        let index = tokens
            .iter()
            .position(|item| item.eq_ignore_ascii_case(package))?;
        let version = tokens.get(index + 1)?.to_string();
        if index == 0 || tokens.len() > index + 4 || !tokens.last()?.eq_ignore_ascii_case("winget")
        {
            return None;
        }
        let available = tokens
            .get(index + 2)
            .filter(|value| !value.eq_ignore_ascii_case("winget"))
            .map(ToString::to_string);
        Some(Installed::Present { version, available })
    });
    let first = matches.next()?;
    Some(if matches.next().is_some() {
        Installed::Ambiguous
    } else {
        first
    })
}

fn inspect(package: &str) -> io::Result<Installed> {
    let result = winget()?
        .args([
            "list",
            "--id",
            package,
            "--exact",
            "--source",
            "winget",
            "--disable-interactivity",
        ])
        .probe_output(30)?;
    if result.status.code().map(|code| code as u32) == Some(0x8a150014) {
        return Ok(Installed::Missing);
    }
    if !result.status.success() {
        return Err(io::Error::other(format!(
            "WinGet не смог проверить версию (0x{:08x}).",
            result.status.code().unwrap_or(-1) as u32
        )));
    }
    rows(&String::from_utf8_lossy(&result.stdout), package)
        .ok_or_else(|| io::Error::other("Строка установленной версии WinGet не распознана."))
}

fn from_wide(buf: &[u16]) -> String {
    let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

fn read_reg_str(hkey: windows_sys::Win32::System::Registry::HKEY, name: &str) -> Option<String> {
    let mut kind = 0u32;
    let mut buf = [0u16; 512];
    let mut bytes = (buf.len() * 2) as u32;
    let code = unsafe {
        RegQueryValueExW(
            hkey,
            system::wide(name).as_ptr(),
            null(),
            &mut kind,
            buf.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    if code != ERROR_SUCCESS || !matches!(kind, REG_SZ | REG_EXPAND_SZ) {
        return None;
    }
    let count = (bytes as usize / 2).min(buf.len());
    let text = from_wide(&buf[..count]).trim().to_owned();
    (!text.is_empty()).then_some(text)
}

fn read_reg_dword(hkey: windows_sys::Win32::System::Registry::HKEY, name: &str) -> Option<u32> {
    let mut kind = 0u32;
    let mut val = 0u32;
    let mut size = size_of::<u32>() as u32;
    let code = unsafe {
        RegQueryValueExW(
            hkey,
            system::wide(name).as_ptr(),
            null(),
            &mut kind,
            (&mut val as *mut u32).cast(),
            &mut size,
        )
    };
    (code == ERROR_SUCCESS && kind == REG_DWORD && size == 4).then_some(val)
}

fn looks_like_guid(text: &str) -> bool {
    text.len() == 38 && text.starts_with('{') && text.ends_with('}')
}

fn clean_icon_exe(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    let candidate = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().unwrap_or("")
    } else {
        trimmed.split(',').next().unwrap_or("")
    };
    let path = PathBuf::from(candidate.trim());
    (path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
        && path.is_file())
    .then_some(path)
}

fn scan_uninstall_instances(hint: &DetectHint) -> Vec<InstalledInstance> {
    if hint.display_names.is_empty() {
        return Vec::new();
    }
    let subkey = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";
    let roots = [
        (HKEY_CURRENT_USER, KEY_WOW64_64KEY, "Пользователь", "x64"),
        (HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY, "Компьютер", "x64"),
        (HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY, "Компьютер", "x86"),
    ];
    let mut found = Vec::new();
    for (root, view, scope, arch) in roots {
        let mut handle = null_mut();
        let opened = unsafe {
            RegOpenKeyExW(
                root,
                system::wide(subkey).as_ptr(),
                0,
                KEY_ENUMERATE_SUB_KEYS | view,
                &mut handle,
            )
        };
        if opened != ERROR_SUCCESS {
            continue;
        }
        for index in 0..4096 {
            let mut key_buf = [0u16; 256];
            let mut len = key_buf.len() as u32;
            let code = unsafe {
                RegEnumKeyExW(
                    handle,
                    index,
                    key_buf.as_mut_ptr(),
                    &mut len,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            };
            if code == ERROR_NO_MORE_ITEMS || code != ERROR_SUCCESS {
                break;
            }
            let key_name = String::from_utf16_lossy(&key_buf[..len as usize]);
            let full = format!(r"{subkey}\{key_name}");
            let mut item = null_mut();
            if unsafe {
                RegOpenKeyExW(
                    root,
                    system::wide(&full).as_ptr(),
                    0,
                    KEY_QUERY_VALUE | view,
                    &mut item,
                )
            } != ERROR_SUCCESS
            {
                continue;
            }
            let display_name = read_reg_str(item, "DisplayName").unwrap_or_default();
            let publisher = read_reg_str(item, "Publisher").unwrap_or_default();
            let matches_name = hint.display_names.iter().any(|needle| {
                display_name
                    .to_ascii_lowercase()
                    .contains(&needle.to_ascii_lowercase())
            });
            let matches_pub = hint.publisher.is_none_or(|pub_filter| {
                publisher
                    .to_ascii_lowercase()
                    .contains(&pub_filter.to_ascii_lowercase())
                    || publisher.is_empty()
            });
            if matches_name && matches_pub {
                let version =
                    read_reg_str(item, "DisplayVersion").unwrap_or_else(|| "установлена".into());
                let install_path = read_reg_str(item, "InstallLocation").map(PathBuf::from);
                let executable = read_reg_str(item, "DisplayIcon").and_then(|s| clean_icon_exe(&s));
                let is_msi = read_reg_dword(item, "WindowsInstaller") == Some(1)
                    && looks_like_guid(&key_name);
                found.push(InstalledInstance {
                    source: InstanceSource::Registry,
                    name: display_name,
                    version,
                    available: None,
                    arch: arch.into(),
                    scope: scope.into(),
                    channel: if is_msi {
                        "MSI"
                    } else {
                        "Установщик"
                    }
                    .into(),
                    install_path,
                    executable,
                    product_code: is_msi.then_some(key_name),
                });
            }
            unsafe { RegCloseKey(item) };
        }
        unsafe { RegCloseKey(handle) };
    }
    found
}

fn scan_msix_instances(hint: &DetectHint) -> Vec<InstalledInstance> {
    let Some(prefix) = hint.msix_prefix else {
        return Vec::new();
    };
    let subkey = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
    let mut handle = null_mut();
    if unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            system::wide(subkey).as_ptr(),
            0,
            KEY_ENUMERATE_SUB_KEYS,
            &mut handle,
        )
    } != ERROR_SUCCESS
    {
        return Vec::new();
    }
    let mut found = Vec::new();
    for index in 0..2048 {
        let mut buf = [0u16; 256];
        let mut len = buf.len() as u32;
        if unsafe {
            RegEnumKeyExW(
                handle,
                index,
                buf.as_mut_ptr(),
                &mut len,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        } != ERROR_SUCCESS
        {
            break;
        }
        let full_name = String::from_utf16_lossy(&buf[..len as usize]);
        if full_name
            .to_ascii_lowercase()
            .starts_with(&prefix.to_ascii_lowercase())
        {
            let parts: Vec<&str> = full_name.split('_').collect();
            let version = parts.get(1).copied().unwrap_or("MSIX").to_owned();
            let arch = parts.get(2).copied().unwrap_or("x64").to_owned();
            let mut sub = null_mut();
            let install_path = if unsafe {
                RegOpenKeyExW(
                    HKEY_CURRENT_USER,
                    system::wide(format!(r"{subkey}\{full_name}")).as_ptr(),
                    0,
                    KEY_QUERY_VALUE,
                    &mut sub,
                )
            } == ERROR_SUCCESS
            {
                let p = read_reg_str(sub, "PackageRootFolder").map(PathBuf::from);
                unsafe { RegCloseKey(sub) };
                p
            } else {
                None
            };
            found.push(InstalledInstance {
                source: InstanceSource::Msix,
                name: parts.first().copied().unwrap_or(&full_name).to_owned(),
                version,
                available: None,
                arch,
                scope: "Пользователь".into(),
                channel: "MSIX".into(),
                install_path,
                executable: None,
                product_code: Some(full_name),
            });
        }
    }
    unsafe { RegCloseKey(handle) };
    found
}

#[derive(Serialize, Deserialize)]
struct PortableMeta {
    name: String,
    version: String,
    executable: Option<String>,
}

fn scan_portable_instances(hint: &DetectHint) -> Vec<InstalledInstance> {
    let Some(slug) = hint.portable_slug else {
        return Vec::new();
    };
    let Ok(base) = profiles::data_dir().map(|d| d.join("portable").join(slug)) else {
        return Vec::new();
    };
    let Ok(entries) = fs::read_dir(&base) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let meta_path = path.join(".takt-portable.json");
        if let Ok(bytes) = fs::read(&meta_path)
            && let Ok(meta) = serde_json::from_slice::<PortableMeta>(&bytes)
        {
            let exe = meta
                .executable
                .map(|rel| path.join(rel))
                .filter(|p| p.is_file());
            found.push(InstalledInstance {
                source: InstanceSource::Portable,
                name: meta.name,
                version: meta.version,
                available: None,
                arch: std::env::consts::ARCH.into(),
                scope: "Портативно".into(),
                channel: "Portable".into(),
                install_path: Some(path),
                executable: exe,
                product_code: None,
            });
        }
    }
    found
}

fn run_cli_probe(cmd: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(cmd)
        .args(args)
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
    let line = text
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .or_else(|| {
            let err = String::from_utf8_lossy(&out.stderr);
            err.lines()
                .map(str::trim)
                .find(|line| !line.is_empty())
                .map(|_| "")
        })?;
    if line.is_empty() {
        let err = String::from_utf8_lossy(&out.stderr);
        err.lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .map(str::to_owned)
    } else {
        Some(line.to_owned())
    }
}

pub(crate) fn parse_cli_version(probe: CliProbe) -> Option<String> {
    match probe {
        CliProbe::Rust => {
            let rustc = run_cli_probe("rustc", &["--version"])?;
            let cargo = run_cli_probe("cargo", &["--version"]);
            Some(match cargo {
                Some(c) => format!("{rustc} · {c}"),
                None => rustc,
            })
        }
        CliProbe::NodeNvm => {
            let nvm = run_cli_probe("nvm", &["version"]);
            let node = run_cli_probe("node", &["--version"]);
            match (nvm, node) {
                (Some(nv), Some(nd)) => Some(format!("nvm {nv} · node {nd}")),
                (Some(nv), None) => Some(format!("nvm {nv}")),
                (None, Some(nd)) => Some(format!("node {nd}")),
                (None, None) => None,
            }
        }
        CliProbe::Python => {
            run_cli_probe("py", &["--version"]).or_else(|| run_cli_probe("python", &["--version"]))
        }
        CliProbe::DotNet => {
            let out = Command::new("dotnet")
                .arg("--list-sdks")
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
            let sdks: Vec<&str> = text
                .lines()
                .filter_map(|line| line.split_whitespace().next())
                .collect();
            if sdks.is_empty() {
                run_cli_probe("dotnet", &["--version"]).map(|v| format!("Runtime {v}"))
            } else {
                Some(format!("SDK {}", sdks.join(", ")))
            }
        }
        CliProbe::Codex => run_cli_probe("codex", &["--version"]),
        CliProbe::Claude => run_cli_probe("claude", &["--version"]),
        CliProbe::Filee => crate::integrations::filee::probe_cli_version(),
    }
}

/// Runs multi-source inventory (WinGet, Uninstall registry, MSIX, portable, CLI) for a catalogue entry.
pub(crate) fn inspect_entry(entry: &Entry) -> io::Result<InventoryResult> {
    let mut instances = Vec::new();
    if let Some(package) = entry.package
        && winget_path().is_some()
        && let Ok(winget_state) = inspect(package)
    {
        match winget_state {
            Installed::Present { version, available } => {
                instances.push(InstalledInstance {
                    source: InstanceSource::WinGet,
                    name: entry.name.into(),
                    version,
                    available,
                    arch: std::env::consts::ARCH.into(),
                    scope: "WinGet".into(),
                    channel: entry.channel.into(),
                    install_path: None,
                    executable: None,
                    product_code: Some(package.into()),
                });
            }
            Installed::Ambiguous => {
                instances.push(InstalledInstance {
                    source: InstanceSource::WinGet,
                    name: entry.name.into(),
                    version: "несколько в WinGet".into(),
                    available: None,
                    arch: std::env::consts::ARCH.into(),
                    scope: "WinGet".into(),
                    channel: entry.channel.into(),
                    install_path: None,
                    executable: None,
                    product_code: Some(package.into()),
                });
            }
            Installed::Missing => {}
        }
    }
    instances.extend(scan_uninstall_instances(&entry.detect_hint));
    instances.extend(scan_msix_instances(&entry.detect_hint));
    instances.extend(scan_portable_instances(&entry.detect_hint));
    if let Some(cli) = entry.detect_hint.cli
        && let Some(ver) = parse_cli_version(cli)
    {
        instances.push(InstalledInstance {
            source: InstanceSource::Cli,
            name: entry.name.into(),
            version: ver,
            available: None,
            arch: std::env::consts::ARCH.into(),
            scope: "PATH".into(),
            channel: entry.channel.into(),
            install_path: None,
            executable: None,
            product_code: None,
        });
    }
    let summary = if instances.is_empty() {
        Installed::Missing
    } else if instances.len() > 1 {
        Installed::Ambiguous
    } else {
        Installed::Present {
            version: instances[0].version.clone(),
            available: instances[0].available.clone(),
        }
    };
    Ok(InventoryResult {
        summary,
        instances,
        selected: 0,
    })
}

pub(crate) fn run_package(package: &str, action: PackageAction) -> io::Result<Outcome> {
    use PackageAction::*;
    if action == Inspect {
        let installed = inspect(package)?;
        return Ok(Outcome {
            message: "Состояние проверено через WinGet.".into(),
            installed: Some(installed),
            inventory: None,
        });
    }
    let before = if action == Download {
        None
    } else {
        Some(inspect(package)?)
    };
    match (&before, action) {
        (Some(Installed::Ambiguous), _) => {
            return Err(io::Error::other(
                "Откройте установщик издателя, чтобы выбрать экземпляр.",
            ));
        }
        (Some(Installed::Missing), Upgrade | Repair) => {
            return Err(io::Error::other("Сначала установите программу."));
        }
        (Some(Installed::Present { .. }), Install) => {
            return Err(io::Error::other("Программа уже установлена."));
        }
        _ => {}
    }
    let mut command = winget()?;
    command
        .arg(match action {
            Download => "download",
            Install => "install",
            Upgrade => "upgrade",
            Repair => "repair",
            Inspect => unreachable!(),
        })
        .args([
            "--id",
            package,
            "--exact",
            "--source",
            "winget",
            "--disable-interactivity",
        ]);
    let directory = if action == Download {
        let folder = profiles::data_dir()?.join("downloads").join(package);
        fs::create_dir_all(&folder)?;
        command.arg("--download-directory").arg(&folder);
        Some(folder)
    } else {
        command.arg("--interactive");
        None
    };
    let output = command.output()?;
    let safe_exit = output.status.code().unwrap_or(-1) as u32;
    append_operation_log(&format!(
        "{action:?} winget:{package} status=0x{safe_exit:08x}"
    ));
    if matches!(safe_exit, 1641 | 3010) {
        return Ok(Outcome {
            message: "Установщик запросил перезагрузку. После неё проверьте версию.".into(),
            installed: None,
            inventory: None,
        });
    }
    if matches!(safe_exit, 1602) {
        return Err(io::Error::other("Установка отменена пользователем."));
    }
    if output.status.success() {
        if let Some(directory) = directory {
            return Ok(Outcome {
                message: format!("WinGet завершил загрузку: {}", directory.display()),
                installed: None,
                inventory: None,
            });
        }
        let after = inspect(package).map_err(|error| {
            io::Error::other(format!(
                "Установщик завершился, проверка версии недоступна. {error}"
            ))
        })?;
        if !matches!(&after, Installed::Present { .. }) {
            return Err(io::Error::other(
                "Установщик завершился, но версия программы не подтверждена.",
            ));
        }
        if action == Upgrade
            && let (
                Some(Installed::Present {
                    version: previous, ..
                }),
                Installed::Present {
                    version: current, ..
                },
            ) = (&before, &after)
            && previous == current
        {
            return Err(io::Error::other(
                "Установщик завершился, но WinGet сообщает прежнюю версию.",
            ));
        }
        Ok(Outcome {
            message: format!("Операция завершена. {}", after.label()),
            installed: Some(after),
            inventory: None,
        })
    } else {
        let code = safe_exit;
        let details = [&output.stderr, &output.stdout]
            .into_iter()
            .find_map(|bytes| {
                let text = String::from_utf8_lossy(bytes);
                text.lines()
                    .map(str::trim)
                    .rev()
                    .find(|line| line.chars().any(char::is_alphanumeric))
                    .map(|line| {
                        line.chars()
                            .filter(|c| !c.is_control())
                            .take(140)
                            .collect::<String>()
                    })
            });
        Err(io::Error::other(format!(
            "WinGet не завершил операцию (0x{code:08x}). {}",
            details.as_deref().unwrap_or("Подробности недоступны.")
        )))
    }
}

fn append_operation_log(line: &str) {
    if let Ok(root) = profiles::data_dir()
        && fs::create_dir_all(&root).is_ok()
    {
        let _ = OpenOptions::new()
            .create(true)
            .append(true)
            .open(root.join("package-operations.log"))
            .and_then(|mut file| writeln!(file, "{line}"));
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SignatureStatus {
    Valid,
    Unsigned,
    Invalid(u32),
}

impl SignatureStatus {
    pub fn label(self) -> String {
        match self {
            Self::Valid => "Цифровая подпись Windows действительна".into(),
            Self::Unsigned => "Файл без цифровой подписи Authenticode".into(),
            Self::Invalid(code) => format!("Проверка подписи вернула 0x{code:08x}"),
        }
    }
}

/// Verifies Authenticode signature via WinVerifyTrust without modifying Windows trust policy.
pub(crate) fn verify_authenticode(path: &Path) -> SignatureStatus {
    let wide_path = system::wide(path);
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: wide_path.as_ptr(),
        hFile: null_mut(),
        pgKnownSubject: null_mut(),
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        pPolicyCallbackData: null_mut(),
        pSIPClientData: null_mut(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        hWVTStateData: null_mut(),
        pwszURLReference: null_mut(),
        dwProvFlags: 0,
        dwUIContext: 0,
        pSignatureSettings: null_mut(),
    };
    let status = unsafe {
        WinVerifyTrust(
            null_mut(),
            &mut action,
            (&mut data as *mut WINTRUST_DATA).cast(),
        )
    } as u32;
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        WinVerifyTrust(
            null_mut(),
            &mut action,
            (&mut data as *mut WINTRUST_DATA).cast(),
        );
    }
    match status {
        0 => SignatureStatus::Valid,
        0x800B0100 => SignatureStatus::Unsigned, // TRUST_E_NOSIGNATURE
        other => SignatureStatus::Invalid(other),
    }
}

/// Validates ZIP entries from Central Directory before invoking tar.exe (prevents ZIP-slip & bombs).
pub(crate) fn validate_zip_archive(path: &Path) -> io::Result<Vec<String>> {
    const MAX_UNCOMPRESSED: u64 = 512 * 1024 * 1024;
    const MAX_ENTRIES: usize = 8192;
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    if !(22..=512 * 1024 * 1024).contains(&len) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Некорректный размер ZIP-архива.",
        ));
    }
    let tail_len = len.min(65_557) as usize;
    file.seek(SeekFrom::End(-(tail_len as i64)))?;
    let mut tail = vec![0u8; tail_len];
    file.read_exact(&mut tail)?;
    let eocd_pos = tail
        .windows(4)
        .rposition(|w| w == [0x50, 0x4b, 0x05, 0x06])
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Не найдена структура ZIP."))?;
    if eocd_pos + 22 > tail.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Повреждённый заголовок ZIP.",
        ));
    }
    let eocd = &tail[eocd_pos..];
    let entry_count = u16::from_le_bytes([eocd[10], eocd[11]]) as usize;
    let cd_size = u32::from_le_bytes([eocd[12], eocd[13], eocd[14], eocd[15]]) as u64;
    let cd_offset = u32::from_le_bytes([eocd[16], eocd[17], eocd[18], eocd[19]]) as u64;
    if entry_count > MAX_ENTRIES
        || cd_offset.saturating_add(cd_size) > len
        || cd_size > 16 * 1024 * 1024
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Архив превышает допустимые пределы каталога.",
        ));
    }
    file.seek(SeekFrom::Start(cd_offset))?;
    let mut cd = vec![0u8; cd_size as usize];
    file.read_exact(&mut cd)?;
    let mut pos = 0usize;
    let mut total_uncompressed = 0u64;
    let mut names = Vec::with_capacity(entry_count);
    while pos + 46 <= cd.len() {
        if &cd[pos..pos + 4] != b"\x50\x4b\x01\x02" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Повреждённая запись ZIP.",
            ));
        }
        let flags = u16::from_le_bytes([cd[pos + 8], cd[pos + 9]]);
        if flags & 1 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Зашифрованные ZIP-архивы не поддерживаются.",
            ));
        }
        let uncompressed =
            u32::from_le_bytes([cd[pos + 24], cd[pos + 25], cd[pos + 26], cd[pos + 27]]) as u64;
        total_uncompressed = total_uncompressed.saturating_add(uncompressed);
        if total_uncompressed > MAX_UNCOMPRESSED {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Распакованный объём ZIP превышает 512 МиБ.",
            ));
        }
        let name_len = u16::from_le_bytes([cd[pos + 28], cd[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([cd[pos + 30], cd[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([cd[pos + 32], cd[pos + 33]]) as usize;
        let header_end = pos + 46 + name_len + extra_len + comment_len;
        if header_end > cd.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Обрезанная запись ZIP.",
            ));
        }
        let name = String::from_utf8(cd[pos + 46..pos + 46 + name_len].to_vec()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "Некорректное имя файла в ZIP.")
        })?;
        let bad_path = name.starts_with('/')
            || name.starts_with('\\')
            || name.contains(':')
            || name.contains('\0')
            || name.split(['/', '\\']).any(|seg| seg == "..");
        if bad_path {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Опасный путь внутри ZIP отклонен: {name}"),
            ));
        }
        names.push(name);
        pos = header_end;
    }
    Ok(names)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum InstallStatus {
    Installed,
    Cancelled,
    RebootRequired,
    PartialFailure(String),
}

pub(crate) struct AdapterOutcome {
    pub status: InstallStatus,
    pub signature: SignatureStatus,
    pub sha256: String,
    pub message: String,
    pub inventory: InventoryResult,
}

fn file_sha256(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn system_exe(name: &str) -> io::Result<PathBuf> {
    let mut buf = vec![0u16; 32_768];
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len == 0 || len >= buf.len() {
        return Err(io::Error::last_os_error());
    }
    Ok(PathBuf::from(OsString::from_wide(&buf[..len])).join(name))
}

fn launch_and_wait(file: &Path, args: Option<&str>) -> io::Result<u32> {
    let file_w = system::wide(file);
    let args_w = args.map(system::wide);
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        hwnd: null_mut(),
        lpVerb: null(),
        lpFile: file_w.as_ptr(),
        lpParameters: args_w.as_ref().map_or(null(), |a| a.as_ptr()),
        nShow: SW_SHOWNORMAL,
        ..Default::default()
    };
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_CANCELLED as i32) {
            return Ok(1602);
        }
        return Err(err);
    }
    if info.hProcess.is_null() {
        return Ok(0);
    }
    let mut code = 0u32;
    let ok = unsafe {
        let res = WaitForSingleObject(info.hProcess, INFINITE) == WAIT_OBJECT_0
            && GetExitCodeProcess(info.hProcess, &mut code) != 0;
        CloseHandle(info.hProcess);
        res
    };
    if !ok {
        return Err(io::Error::other(
            "Не удалось дождаться завершения установщика.",
        ));
    }
    Ok(code)
}

pub(crate) fn install_portable_exe_to(
    entry: &Entry,
    artifact: &Path,
    data_root: &Path,
) -> io::Result<PathBuf> {
    let tag = artifact
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .filter(|s| safe_component(s))
        .unwrap_or("local");
    let dest = data_root.join("portable").join(entry.slug()).join(tag);
    fs::create_dir_all(&dest)?;
    let file_name = artifact
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::other("Некорректное имя EXE-файла."))?;
    let target_exe = dest.join(file_name);
    fs::copy(artifact, &target_exe)?;
    let meta = PortableMeta {
        name: entry.name.into(),
        version: tag.into(),
        executable: Some(file_name.to_owned()),
    };
    profiles::write_atomic(
        &dest.join(".takt-portable.json"),
        &serde_json::to_vec_pretty(&meta).map_err(io::Error::other)?,
    )?;
    Ok(target_exe)
}

/// Runs the MSI/EXE/MSIX/Portable ZIP installer adapter, verifies signature/hash, and re-inventories.
pub(crate) fn run_artifact_adapter(
    entry: &Entry,
    artifact: &Path,
    owner_hwnd: HWND,
) -> io::Result<AdapterOutcome> {
    let _ = owner_hwnd;
    if !artifact.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Файл установщика или архива не найден.",
        ));
    }
    let sha256 = file_sha256(artifact)?;
    let signature = verify_authenticode(artifact);
    let ext = artifact
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();

    let status = match ext.as_str() {
        "msi" => {
            let msiexec = system_exe("msiexec.exe")?;
            let quoted = format!("/i \"{}\"", artifact.display());
            let code = launch_and_wait(&msiexec, Some(&quoted))?;
            match code {
                0 => InstallStatus::Installed,
                1602 => InstallStatus::Cancelled,
                1641 | 3010 => InstallStatus::RebootRequired,
                other => {
                    InstallStatus::PartialFailure(format!("msiexec завершился с кодом {other}"))
                }
            }
        }
        "exe" if entry.installer_kind == InstallerKind::GitHubPortableExe => {
            install_portable_exe_to(entry, artifact, &profiles::data_dir()?)?;
            InstallStatus::Installed
        }
        "exe" | "msix" | "msixbundle" => {
            let code = launch_and_wait(artifact, None)?;
            match code {
                0 => InstallStatus::Installed,
                1602 => InstallStatus::Cancelled,
                1641 | 3010 => InstallStatus::RebootRequired,
                other => InstallStatus::PartialFailure(format!("Установщик вернул код {other}")),
            }
        }
        "zip" => {
            let entries = validate_zip_archive(artifact)?;
            let tag = artifact
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .filter(|s| safe_component(s))
                .unwrap_or("local");
            let dest = profiles::data_dir()?
                .join("portable")
                .join(entry.slug())
                .join(tag);
            fs::create_dir_all(&dest)?;
            let tar = system_exe("tar.exe")?;
            let out = Command::new(tar)
                .args(["-xf"])
                .arg(artifact)
                .arg("-C")
                .arg(&dest)
                .stdin(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .output()?;
            if !out.status.success() {
                return Err(io::Error::other(
                    "tar.exe не смог распаковать portable-архив.",
                ));
            }
            let exe = entries
                .iter()
                .find(|name| name.to_ascii_lowercase().ends_with(".exe") && !name.contains('/'))
                .cloned();
            let meta = PortableMeta {
                name: entry.name.into(),
                version: tag.into(),
                executable: exe,
            };
            profiles::write_atomic(
                &dest.join(".takt-portable.json"),
                &serde_json::to_vec_pretty(&meta).map_err(io::Error::other)?,
            )?;
            InstallStatus::Installed
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Поддерживаются только MSI, EXE, MSIX и portable ZIP.",
            ));
        }
    };

    append_operation_log(&format!(
        "adapter:{} file={} sha256={} sig={:?} status={:?}",
        entry.name,
        artifact.display(),
        sha256,
        signature,
        status
    ));

    let inventory = inspect_entry(entry)?;
    let message = match &status {
        InstallStatus::Installed => {
            format!(
                "Адаптер завершён ({}) · {}",
                signature.label(),
                inventory.summary.label()
            )
        }
        InstallStatus::Cancelled => "Установка отменена пользователем.".into(),
        InstallStatus::RebootRequired => {
            "Установщик запросил перезагрузку Windows для завершения.".into()
        }
        InstallStatus::PartialFailure(detail) => format!("Частичный сбой: {detail}"),
    };
    Ok(AdapterOutcome {
        status,
        signature,
        sha256,
        message,
        inventory,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BatchOp {
    Inspect,
    Upgrade,
}

#[derive(Clone, Debug)]
pub(crate) struct BatchPreviewItem {
    pub group: usize,
    pub index: usize,
    pub name: &'static str,
    pub channel: &'static str,
    pub supported_op: Option<&'static str>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum BatchItemStatus {
    Ok(String),
    Skipped(String),
    Failed(String),
}

pub(crate) struct BatchReport {
    pub results: Vec<(String, BatchItemStatus)>,
}

impl BatchReport {
    pub fn summary(&self) -> String {
        let ok = self
            .results
            .iter()
            .filter(|(_, s)| matches!(s, BatchItemStatus::Ok(_)))
            .count();
        let skipped = self
            .results
            .iter()
            .filter(|(_, s)| matches!(s, BatchItemStatus::Skipped(_)))
            .count();
        let failed = self
            .results
            .iter()
            .filter(|(_, s)| matches!(s, BatchItemStatus::Failed(_)))
            .count();
        format!("Пакет: выполнено {ok}, пропущено {skipped}, ошибок {failed}")
    }
}

pub(crate) fn preview_batch(
    selected: &BTreeSet<(usize, usize)>,
    op: BatchOp,
) -> Vec<BatchPreviewItem> {
    selected
        .iter()
        .filter_map(|&(g, i)| {
            let entry = GROUPS.get(g)?.1.get(i)?;
            let supported_op = match (op, entry.package) {
                (BatchOp::Inspect, _) => Some("Инвентаризация"),
                (BatchOp::Upgrade, Some(_)) => Some("Обновление WinGet"),
                (BatchOp::Upgrade, None) => None,
            };
            Some(BatchPreviewItem {
                group: g,
                index: i,
                name: entry.name,
                channel: entry.channel,
                supported_op,
            })
        })
        .collect()
}

pub(crate) fn run_batch(selected: &BTreeSet<(usize, usize)>, op: BatchOp) -> BatchReport {
    let preview = preview_batch(selected, op);
    let mut results = Vec::with_capacity(preview.len());
    for item in preview {
        let entry = &GROUPS[item.group].1[item.index];
        let status = match op {
            BatchOp::Inspect => match inspect_entry(entry) {
                Ok(inv) => BatchItemStatus::Ok(inv.summary.label()),
                Err(err) => BatchItemStatus::Failed(err.to_string()),
            },
            BatchOp::Upgrade => match entry.package {
                Some(pkg) => match run_package(pkg, PackageAction::Upgrade) {
                    Ok(out) => BatchItemStatus::Ok(out.message),
                    Err(err) => BatchItemStatus::Failed(err.to_string()),
                },
                None => BatchItemStatus::Skipped(
                    "Нет пакета WinGet — используйте страницу издателя".into(),
                ),
            },
        };
        results.push((entry.name.to_owned(), status));
    }
    BatchReport { results }
}

/// Launches the installed program if an executable path was discovered.
pub(crate) fn post_install_launch(
    entry: &Entry,
    instance: Option<&InstalledInstance>,
) -> io::Result<()> {
    if let Some(inst) = instance
        && let Some(exe) = &inst.executable
        && exe.is_file()
    {
        return system::open_settings(null_mut(), &exe.to_string_lossy());
    }
    if let Some(inst) = instance
        && let Some(dir) = &inst.install_path
        && let Some(exe) = find_main_exe(dir, entry.name)
    {
        return system::open_settings(null_mut(), &exe.to_string_lossy());
    }
    let guesses: &[&str] = match entry.name {
        "ShareX" => &[r"%ProgramFiles%\ShareX\ShareX.exe"],
        "Filee" => &[r"%LOCALAPPDATA%\Programs\Filee\Filee.exe"],
        "FluentCleaner" => &[
            r"%LOCALAPPDATA%\FluentCleaner\FluentCleaner.exe",
            r"%ProgramFiles%\FluentCleaner\FluentCleaner.exe",
        ],
        "QuickLook" => &[
            r"%LOCALAPPDATA%\Programs\QuickLook\QuickLook.exe",
            r"%ProgramFiles%\QuickLook\QuickLook.exe",
        ],
        "Telegram Desktop" => &[r"%APPDATA%\Telegram Desktop\Telegram.exe"],
        "Discord" => &[r"%LOCALAPPDATA%\Discord\Update.exe"],
        "Visual Studio Code" => &[r"%LOCALAPPDATA%\Programs\Microsoft VS Code\Code.exe"],
        "Google Antigravity" => &[r"%LOCALAPPDATA%\Programs\Antigravity\Antigravity.exe"],
        "Antigravity Unlocker · confeden" => &[
            r"%LOCALAPPDATA%\Programs\AI_Unlocker\AI_Unlocker.exe",
            r"%LOCALAPPDATA%\AI_Unlocker\AI_Unlocker.exe",
            r"%USERPROFILE%\.local\share\ag-unlocker\ag-unlocker.exe",
        ],
        _ => &[],
    };
    for raw in guesses {
        let expanded = expand_env(raw);
        let path = PathBuf::from(expanded);
        if path.is_file() {
            return system::open_settings(null_mut(), &path.to_string_lossy());
        }
    }
    Err(io::Error::other(
        "Исполняемый файл не обнаружен. Проверьте установку или откройте папку.",
    ))
}

pub(crate) fn post_install_open_folder(
    entry: &Entry,
    instance: Option<&InstalledInstance>,
) -> io::Result<()> {
    if let Some(inst) = instance {
        if let Some(dir) = &inst.install_path
            && dir.exists()
        {
            return system::open_settings(null_mut(), &dir.to_string_lossy());
        }
        if let Some(exe) = &inst.executable
            && let Some(parent) = exe.parent()
        {
            return system::open_settings(null_mut(), &parent.to_string_lossy());
        }
    }
    if let Some(slug) = entry.detect_hint.portable_slug
        && let Ok(dir) = profiles::data_dir().map(|d| d.join("portable").join(slug))
        && dir.exists()
    {
        return system::open_settings(null_mut(), &dir.to_string_lossy());
    }
    Err(io::Error::other(
        "Папка установки этой программы не найдена.",
    ))
}

pub(crate) fn post_install_check_version(entry: &Entry) -> io::Result<String> {
    if let Some(cli) = entry.detect_hint.cli {
        if let Some(ver) = parse_cli_version(cli) {
            return Ok(format!("{} · {ver}", entry.name));
        }
        return Err(io::Error::other(format!(
            "Команда {} не найдена в PATH.",
            entry.name
        )));
    }
    let inv = inspect_entry(entry)?;
    Ok(inv.summary.label())
}

fn expand_env(pattern: &str) -> String {
    let mut out = pattern.to_owned();
    for var in ["LOCALAPPDATA", "APPDATA", "ProgramFiles", "USERPROFILE"] {
        let token = format!("%{var}%");
        if out.contains(&token)
            && let Some(val) = env::var_os(var)
        {
            out = out.replace(&token, &val.to_string_lossy());
        }
    }
    out
}

fn find_main_exe(dir: &Path, name: &str) -> Option<PathBuf> {
    let needle = name
        .split_whitespace()
        .next()
        .unwrap_or(name)
        .to_ascii_lowercase();
    let mut fallback = None;
    let search_dirs = [
        dir.to_path_buf(),
        dir.join("x86_64"),
        dir.join("bin"),
        dir.join("cli"),
        dir.join("zapret-winws"),
    ];
    for folder in search_dirs {
        let Ok(entries) = fs::read_dir(&folder) else {
            continue;
        };
        for item in entries.flatten() {
            let p = item.path();
            if p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
            {
                let fname = p.file_name()?.to_string_lossy().to_ascii_lowercase();
                if fname.contains(&needle) && !fname.contains("unins") {
                    return Some(p);
                }
                if fallback.is_none() && !fname.contains("unins") {
                    fallback = Some(p);
                }
            }
        }
    }
    fallback
}

/// Discovers local zapret directories in Takt portable/downloads and common Windows folders.
pub(crate) fn detect_zapret_installs() -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    let mut push_if_zapret = |dir: PathBuf| {
        if dir.is_dir()
            && (dir.join("bin").join("winws.exe").is_file()
                || dir.join("bin").join("winws2.exe").is_file()
                || dir.join("service.bat").is_file())
            && !candidates.contains(&dir)
        {
            candidates.push(dir);
        }
    };
    if let Ok(data) = profiles::data_dir() {
        for sub in [
            data.join("portable").join("flowseal-zapret"),
            data.join("downloads")
                .join("Flowseal")
                .join("zapret-discord-youtube"),
        ] {
            if let Ok(entries) = fs::read_dir(sub) {
                for entry in entries.flatten() {
                    push_if_zapret(entry.path());
                }
            }
        }
    }
    let mut roots = vec![PathBuf::from(r"C:\")];
    if let Some(home) = env::var_os("USERPROFILE") {
        let home = PathBuf::from(home);
        roots.push(home.join("Downloads"));
        roots.push(home.join("Desktop"));
    }
    for root in roots {
        if let Ok(entries) = fs::read_dir(root) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir()
                    && path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.to_ascii_lowercase().contains("zapret"))
                {
                    push_if_zapret(path);
                }
            }
        }
    }
    candidates
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn parses_versions_without_assuming_localized_table_headers() {
        let current = rows(
            "Nombre Identificador Versión Disponible Origen\nMicrosoft Visual Studio Code (User) Microsoft.VisualStudioCode 1.118.1 1.148.0 winget",
            "Microsoft.VisualStudioCode",
        );
        assert_eq!(
            current,
            Some(Installed::Present {
                version: "1.118.1".into(),
                available: Some("1.148.0".into())
            })
        );
        assert_eq!(
            rows(
                "Foo Example.App 1.0 winget\nFoo Example.App 2.0 winget",
                "Example.App"
            ),
            Some(Installed::Ambiguous)
        );
        assert_eq!(rows("Not found: Example.App", "Example.App"), None);
    }

    #[test]
    fn chooses_only_the_expected_windows_asset_with_a_published_hash() {
        let source = ReleaseSource {
            repository: "Example/Product",
            prefix: "Product-",
            suffix: "-x64.msi",
            allow_prerelease: false,
            require_sha256: true,
        };
        let sha = "a".repeat(64);
        let release_url =
            "https://github.com/Example/Product/releases/download/v3/Product-v3-x64.msi";
        let mut release = Release {
            tag_name: "v3".into(),
            draft: false,
            prerelease: false,
            assets: vec![Asset {
                state: "uploaded".into(),
                name: "Product-v3-x64.msi".into(),
                browser_download_url: release_url.into(),
                digest: Some(format!("sha256:{sha}")),
            }],
        };
        let (_, url, digest) = source.select(&release).unwrap();
        assert_eq!(url.as_str(), release_url);
        assert_eq!(digest, Some(sha.as_str()));
        release.assets[0].browser_download_url = release_url.replace("github.com", "example.org");
        assert!(source.select(&release).is_err());
        release.assets[0].browser_download_url = release_url.into();
        release.assets[0].digest = None;
        assert!(source.select(&release).is_err());
        release.assets[0].digest = Some(format!("sha256:{sha}"));
        release.prerelease = true;
        assert!(source.select(&release).is_err());
        release.prerelease = false;
        release.assets[0].name = "Product-v3-arm64.msi".into();
        assert!(source.select(&release).is_err());

        // Optional prerelease & unsigned legacy GitHub releases (e.g. GoodbyeDPI / FluentCleaner)
        let opt_source = ReleaseSource {
            repository: "Example/Legacy",
            prefix: "Legacy-",
            suffix: ".zip",
            allow_prerelease: true,
            require_sha256: false,
        };
        let legacy_release = Release {
            tag_name: "0.2.3rc3".into(),
            draft: false,
            prerelease: true,
            assets: vec![Asset {
                state: "uploaded".into(),
                name: "Legacy-0.2.3rc3.zip".into(),
                browser_download_url:
                    "https://github.com/Example/Legacy/releases/download/0.2.3rc3/Legacy-0.2.3rc3.zip"
                        .into(),
                digest: None,
            }],
        };
        let (_, _, opt_digest) = opt_source.select(&legacy_release).unwrap();
        assert!(opt_digest.is_none());
    }

    #[test]
    fn built_in_catalogue_has_unique_names_and_safe_arguments() {
        let mut names = HashSet::new();
        assert_eq!(GROUPS.len(), 6);
        for (_, sources) in GROUPS {
            for source in *sources {
                assert!(names.insert(source.name));
                assert!(source.url.starts_with("https://"));
                assert!(source.fallback_url.starts_with("https://"));
                assert!(!source.vendor.is_empty());
                assert!(!source.channel.is_empty());
                assert!(!source.note.is_empty());
                if let Some(package) = source.package {
                    assert!(package.split('.').all(|part| !part.is_empty()
                        && part.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')));
                }
            }
        }
    }

    fn build_single_entry_zip(filename: &str, payload: &[u8]) -> Vec<u8> {
        let name = filename.as_bytes();
        let mut out = Vec::new();
        // Local file header
        out.extend_from_slice(b"\x50\x4b\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(payload);
        let cd_offset = out.len() as u32;
        // Central directory header
        out.extend_from_slice(b"\x50\x4b\x01\x02");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(name);
        let cd_size = out.len() as u32 - cd_offset;
        // EOCD
        out.extend_from_slice(b"\x50\x4b\x05\x06");
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn zip_validator_accepts_safe_entries_and_blocks_traversal() {
        let dir = env::temp_dir().join(format!("takt-zip-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let good = dir.join("good.zip");
        let bad = dir.join("bad.zip");
        fs::write(&good, build_single_entry_zip("bin/app.txt", b"hello")).unwrap();
        fs::write(&bad, build_single_entry_zip("../evil.txt", b"boom")).unwrap();
        assert_eq!(validate_zip_archive(&good).unwrap(), vec!["bin/app.txt"]);
        assert!(validate_zip_archive(&bad).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn portable_exe_adapter_copies_without_blocking_launch() {
        let dir = env::temp_dir().join(format!("takt-pexe-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let src_dir = dir.join("src").join("1.2.3");
        fs::create_dir_all(&src_dir).unwrap();
        let exe = src_dir.join("TgWsProxy_windows.exe");
        fs::write(&exe, b"MZfake").unwrap();

        let data_root = dir.join("data");
        let tg_entry = GROUPS
            .iter()
            .flat_map(|(_, items)| items.iter())
            .find(|e| e.name == "Telegram fix · tg-ws-proxy")
            .unwrap();
        assert_eq!(tg_entry.installer_kind, InstallerKind::GitHubPortableExe);
        let installed_exe = install_portable_exe_to(tg_entry, &exe, &data_root).unwrap();
        assert!(installed_exe.is_file());
        assert!(
            installed_exe
                .parent()
                .unwrap()
                .join(".takt-portable.json")
                .is_file()
        );
        assert!(
            GROUPS
                .iter()
                .flat_map(|(_, i)| i.iter())
                .any(|e| e.name == "bol-van zapret2 (winws2)")
        );
        assert!(
            GROUPS
                .iter()
                .flat_map(|(_, i)| i.iter())
                .any(|e| e.name == "GoodbyeDPI")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn batch_preview_and_report_track_supported_and_skipped_items() {
        let mut selected = BTreeSet::new();
        selected.insert((0, 0)); // ShareX (WinGet)
        selected.insert((0, 1)); // OpenScreen (VendorOnly)
        let preview = preview_batch(&selected, BatchOp::Upgrade);
        assert_eq!(preview.len(), 2);
        assert!(preview[0].supported_op.is_some());
        assert!(preview[1].supported_op.is_none());
        let report = BatchReport {
            results: vec![
                ("ShareX".into(), BatchItemStatus::Ok("ok".into())),
                ("OpenScreen".into(), BatchItemStatus::Skipped("skip".into())),
            ],
        };
        assert!(
            report
                .summary()
                .contains("выполнено 1, пропущено 1, ошибок 0")
        );
    }
}
