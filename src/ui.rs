mod bg;
mod chrome;
mod fx;
mod gfx;
mod kit;
mod ledger;
mod pages;
mod pages_tools;
mod popup_menu;
mod preview;
mod rows;
mod theme;
mod work;

use crate::system::{self, Capacity, CpuTimes, PowerPlan, StartupItem, TempReport, Tuning, wide};
use crate::{
    backdrop, background, catalogue, diag, effects, input_style, integrations, menu, optimizer,
    profiles, shell, win_styler,
};
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::io;
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::Accessibility::{HWINEVENTHOOK, SetWinEventHook, UnhookWinEvent};
use windows_sys::Win32::UI::Controls::WM_MOUSELEAVE;
use windows_sys::Win32::UI::HiDpi::*;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::*;
use windows_sys::Win32::UI::WindowsAndMessaging::*;
use windows_sys::core::w;

/// Без `WS_CAPTION`: иначе в Windows 11 при материалах Mica/Акрил и расширенной
/// рамке DWM рисует поверх/под прозрачным клиентом родную 30px-полосу заголовка
/// и дублирующиеся системные кнопки `- □ ×`.
const STYLE: WINDOW_STYLE =
    WS_POPUP | WS_THICKFRAME | WS_MINIMIZEBOX | WS_MAXIMIZEBOX | WS_SYSMENU | WS_CLIPCHILDREN;
/// Начальный размер клиентской области, DIP.
const START_W: i32 = 1200;
const START_H: i32 = 780;
/// Минимальная клиентская область окна, DIP.
const MIN_WIDTH: i32 = 500;
const MIN_HEIGHT: i32 = 480;
const TIMER: usize = 1;
const SAMPLE_MS: u32 = 1500;
const HISTORY: usize = 40;
const SCAN_DONE: u32 = WM_APP + 1;
const FOREGROUND_CHANGED: u32 = WM_APP + 2;
const CATALOGUE_DONE: u32 = WM_APP + 3;
const TRAY_MSG: u32 = WM_APP + 5;
const SHOW_REQUEST: u32 = WM_APP + 6;
const EFFECTS_TIMER: usize = 4;
const ANIMATION_TIMER: usize = 5;
/// Мигание каретки в поле ввода.
const CARET_TIMER: usize = 7;
/// Кадры плавных переходов интерфейса.
const FRAME_TIMER: usize = 8;
/// Смена кадров фонового GIF окна Такта.
const APP_BG_TIMER: usize = 9;
/// Отложенное сохранение конфигурации эффектов на диск.
const EFFECTS_SAVE_TIMER: usize = 10;
/// Отложенная тяжёлая инициализация после первого показа окна.
const STARTUP_TIMER: usize = 11;
const RENDER_RETRY: usize = 12;
const EFFECTS_PREVIEW_TIMER: usize = 13;
const STARTUP_PAGE: usize = 7;
const HOTKEY_TOPMOST: i32 = 0x544B;
const WM_DWMCOLORIZATIONCOLORCHANGED: u32 = 0x0320;
static FOREGROUND_NOTIFY: AtomicUsize = AtomicUsize::new(0);
static TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum Page {
    Overview,
    SecSystem,
    SecShell,
    SecNet,
    SecAi,
    Personalize,
    Tuning,
    Storage,
    Startup,
    Appearance,
    Catalogue,
    InputStyle,
    Network,
    NetDiag,
    Dns,
    Proxy,
    Vpn,
    KillSwitch,
    AiEnv,
    Ai,
    Strategy,
    ExplorerFx,
    TaskbarFx,
    TaskbarOptions,
    TrayIcons,
    ContextMenu,
    MenuEditor,
    WindowStyle,
    Optimizer,
}

impl Page {
    const ALL: [Self; 29] = [
        Self::Overview,
        Self::SecSystem,
        Self::SecShell,
        Self::SecNet,
        Self::SecAi,
        Self::Personalize,
        Self::Tuning,
        Self::Storage,
        Self::Startup,
        Self::Appearance,
        Self::Catalogue,
        Self::InputStyle,
        Self::Network,
        Self::NetDiag,
        Self::Dns,
        Self::Proxy,
        Self::Vpn,
        Self::KillSwitch,
        Self::AiEnv,
        Self::Ai,
        Self::Strategy,
        Self::ExplorerFx,
        Self::TaskbarFx,
        Self::TaskbarOptions,
        Self::TrayIcons,
        Self::ContextMenu,
        Self::MenuEditor,
        Self::WindowStyle,
        Self::Optimizer,
    ];
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[repr(u16)]
enum Action {
    Refresh = 101,
    SavePerfSnapshot,
    PowerPlan,
    WindowAnimation,
    FullDrag,
    Transparency,
    Apply,
    Undo,
    VisualSettings,
    RestrainedPreset,
    Scan,
    StorageCopyPrompt,
    StorageSavePrompt,
    Cleanup,
    StorageSense,
    StartupSettings,
    Previous,
    Next,
    AutoHide,
    AppearanceApply,
    AppearanceUndo,
    ImportProfile,
    ExportProfile,
    TaskbarSettings,
    GameModePolicy,
    GamePause,
    Activation,
    ActivationHelp,
    RemapMonitor,
    CatalogueGroup,
    Publisher,
    Download,
    DownloadAndInstall,
    CheckGithubUpdate,
    RefreshIntegrations,
    ImportManifest,
    OpenManifestsDir,
    CustomLaunch,
    CustomOpenConfig,
    CustomCheckUpdate,
    JumpToIntegration,
    Upgrade,
    InstallArtifact,
    InspectPackage,
    InstallPackage,
    RepairPackage,
    PostInstall,
    BatchRun,
    InstalledApps,
    DpiZapretStart,
    DpiZapretStop,
    DpiZapretRestart,
    DpiGoodbyeStart,
    DpiGoodbyeStop,
    DpiToggleGameFilter,
    DpiOpenServiceBat,
    DpiOpenFolder,
    DpiAddInclude,
    DpiAddExclude,
    DpiAddIpset,
    DpiRollbackLists,
    TgProxyStartStop,
    TgProxySaveConfig,
    TgProxyGenSecret,
    TgProxyApplyTelegram,
    TgProxyOpenFolder,
    CleanerLaunch,
    CleanerAutoRun,
    CleanerOpenLog,
    FileeLaunch,
    FileeConvert,
    FileeAddMenu,
    QuickLookLaunch,
    AgLaunch,
    AgOpenFolder,
    ActivationRefresh,
    ActivationKeyDialog,
    CursorSettings,
    PreviewCursor,
    UndoCursor,
    PickFont,
    UndoFont,
    FontsSettings,
    RunTransfer,
    PauseTransfer,
    CancelTransfer,
    SelectChannel,
    SpeedLimit,
    BenchBefore,
    BenchAfter,
    ConfigureChannel,
    SqmCheck,
    SqmApply,
    SqmRollback,
    TcpEcnToggle,
    TcpEcnUndo,
    DnsReview,
    DnsApply,
    DnsRemove,
    DnsAuditBtn,
    DnsBrowserSys,
    ProxyBrowser,
    ProxySocksDns,
    ProxyAuth,
    ProxyProcesses,
    ProxyLaunch,
    ProxyImport,
    ProxyExport,
    ProxyWebRtcToggle,
    ProxyFillTaktVpn,
    VpnInstallCore,
    VpnConnectToggle,
    VpnConnectBest,
    VpnAddConfig,
    VpnImportFile,
    VpnPasteClipboard,
    VpnPingAll,
    VpnMode,
    VpnSavePort,
    VpnAutoPickPort,
    VpnSaveDomains,
    VpnToggleAutoKs,
    VpnToggleBlockStun,
    KsToggleGuard,
    KsPause,
    KsUnpause,
    KsSelfTest,
    KsSaveVpn,
    KsClearVpn,
    KsSaveCustomDomains,
    KsToggleWebRtcUdp,
    KsToggleStrictUdp,
    KsToggleCloudflareCidrs,
    KsAutoFreeze,
    KsSoundAlerts,
    KsShowExternalIp,
    KsFreezeNow,
    KsResumeNow,
    KsResetStats,
    ClaudeRunAudit,
    ClaudeApplyPrivacy,
    ClaudeCopyReport,
    ClaudeRestartAllUnproxied,
    ClaudeRestartViaProxy,
    ClaudeOpenTimeSettings,
    ClaudeOpenRegionSettings,
    ClaudeBindProxy,
    ClaudeUnbindProxy,
    ClaudeLaunchDesktop,
    ClaudeRepairShortcuts,
    ClaudeOpenConfigDir,
    ClaudeToggleMode,
    ClaudeRefreshStatus,
    AiEnvQuickToggle,
    AiEnvPickVpnProfile,
    AiEnvPickService,
    AiSvcToggleEnabled,
    AiSvcToggleAppLock,
    AiSvcToggleAutoFreeze,
    AiSvcToggleChromiumFlags,
    AiSvcSaveConfig,
    AiSvcLaunchProxy,
    AiSvcExportJson,
    AiSvcResetOrDelete,
    AiNewToggleForm,
    AiNewToggleEnable,
    AiNewToggleAppLock,
    AiNewToggleChromiumFlags,
    AiNewCreate,
    AiNewImportJson,
    AiSave,
    AiCheck,
    AiVaultToggle,
    AiImport,
    AiExport,
    DetectZapret,
    PickTemplate,
    SuggestDraft,
    ExportDraft,
    StrategyDiagConsent,
    ApplyDraft,
    RollbackDraft,
    StrategyEngine,
    GenerateStrategy,
    CopyStrategy,
    SaveStrategyBat,
    DryRunStrategy,
    ExplorerReset,
    ExplorerPreset,
    TaskbarReset,
    TaskbarPreset,
    WindowStyleReset,
    OptApply,
    OptUndo,
    OptTrimRam,
    OptPresetGaming,
    OptPresetLatency,
    OptRefreshProcs,
    OptElevatedGaming,
    OptUltimatePlan,
    TbApply,
    TbUndo,
    TrayAll,
    TrayNone,
    MenuAdd,
    MenuEdit,
    MenuDelete,
    MenuRestart,
    MenuScope,
    MenuPosition,
    MenuSave,
    MenuCancel,
}

impl Action {
    fn initial(self) -> &'static str {
        use Action::*;
        match self {
            Refresh => "Обновить",
            SavePerfSnapshot => "Снимок метрик",
            PowerPlan => "Выбрать схему",
            WindowAnimation => "Анимация окон",
            FullDrag => "Перетаскивание окон",
            Transparency => "Прозрачность",
            Apply => "Применить",
            Undo => "Отменить последнее",
            VisualSettings => "Цвета и прозрачность ↗",
            RestrainedPreset => "Сдержанный интерфейс",
            Scan => "Сканировать",
            StorageCopyPrompt => "Скопировать промпт",
            StorageSavePrompt => "Сохранить в .txt…",
            Cleanup => "Рекомендации Windows ↗",
            StorageSense => "Контроль памяти ↗",
            StartupSettings => "Параметры автозагрузки ↗",
            Previous => "Назад",
            Next => "Далее",
            AutoHide => "Автоскрытие панели",
            AppearanceApply => "Применить",
            AppearanceUndo => "Отменить последнее",
            ImportProfile => "Импорт профиля",
            ExportProfile => "Экспорт профиля",
            TaskbarSettings => "Панель ↗",
            GameModePolicy => "Игровой профиль ▾",
            GamePause => "Пауза замеров",
            Activation => "Активация Windows ↗",
            ActivationHelp => "Справка Microsoft ↗",
            RemapMonitor => "Сопоставить дисплей",
            CatalogueGroup => "Выбрать группу ▾",
            Publisher => "Страница ↗",
            Download => "Скачать",
            DownloadAndInstall => "Скачать и установить",
            CheckGithubUpdate => "Проверить GitHub",
            RefreshIntegrations => "Обновить",
            ImportManifest => "Манифест +",
            OpenManifestsDir => "Папка манифестов",
            CustomLaunch => "Запустить",
            CustomOpenConfig => "Конфиг",
            CustomCheckUpdate => "Проверить GitHub",
            JumpToIntegration => "Открыть в разделе",
            Upgrade => "Обновить",
            InstallArtifact => "Установщик / ZIP",
            InspectPackage => "Проверить",
            InstallPackage => "Установить",
            RepairPackage => "Восстановить",
            PostInstall => "Действия ▾",
            BatchRun => "Пакетно ▾",
            InstalledApps => "Программы Windows ↗",
            DpiZapretStart => "Запустить zapret",
            DpiZapretStop => "Остановить zapret",
            DpiZapretRestart => "Перезапустить",
            DpiGoodbyeStart => "Запустить GoodbyeDPI",
            DpiGoodbyeStop => "Остановить GoodbyeDPI",
            DpiToggleGameFilter => "Game Filter",
            DpiOpenServiceBat => "service.bat",
            DpiOpenFolder => "Папка сборки",
            DpiAddInclude => "+ Include",
            DpiAddExclude => "+ Exclude",
            DpiAddIpset => "+ IP (ipset)",
            DpiRollbackLists => "Откатить списки",
            TgProxyStartStop => "Запустить",
            TgProxySaveConfig => "Сохранить config.json",
            TgProxyGenSecret => "Новый secret",
            TgProxyApplyTelegram => "Открыть в Telegram ↗",
            TgProxyOpenFolder => "Папка",
            CleanerLaunch => "Открыть FluentCleaner",
            CleanerAutoRun => "Тихая очистка (/AUTO)",
            CleanerOpenLog => "Открыть auto.log",
            FileeLaunch => "Открыть Filee",
            FileeConvert => "Конвертировать…",
            FileeAddMenu => "Добавить в ПКМ",
            QuickLookLaunch => "Запустить QuickLook",
            AgLaunch => "Открыть AI Unlocker",
            AgOpenFolder => "Папка",
            ActivationRefresh => "Проверить лицензию",
            ActivationKeyDialog => "Ввести ключ ↗",
            CursorSettings => "Курсор ↗",
            PreviewCursor => "Примерить CUR / ANI",
            UndoCursor => "Вернуть схему Windows",
            PickFont => "Выбрать семейство",
            UndoFont => "Восстановить шрифт",
            FontsSettings => "Шрифты Windows ↗",
            RunTransfer => "Скачать файл",
            PauseTransfer => "Пауза",
            CancelTransfer => "Стоп",
            SelectChannel => "Канал: Авто ▾",
            SpeedLimit => "Лимит ▾",
            BenchBefore => "Замер «До»",
            BenchAfter => "Замер «После»",
            ConfigureChannel => "Каналы WAN ▾",
            SqmCheck => "Чтение SQM",
            SqmApply => "SQM профиль ▾",
            SqmRollback => "Откат SQM",
            TcpEcnToggle => "Переключить TCP ECN",
            TcpEcnUndo => "Откатить TCP ECN",
            DnsReview => "Проверить",
            DnsApply => "Применить",
            DnsRemove => "Удалить Такта",
            DnsAuditBtn => "Аудит DoH",
            DnsBrowserSys => "Без DoH",
            ProxyBrowser => "Выбрать клиент",
            ProxySocksDns => "DNS SOCKS5: удал.",
            ProxyAuth => "Пароль: нет",
            ProxyProcesses => "Процессы",
            ProxyLaunch => "Открыть клиент",
            ProxyImport => "Импорт JSON",
            ProxyExport => "Экспорт JSON",
            ProxyWebRtcToggle => "Анти-WebRTC: вкл",
            ProxyFillTaktVpn => "Прокси VPN Такта",
            VpnInstallCore => "Скачать sing-box",
            VpnConnectToggle => "Подключить VPN",
            VpnConnectBest => "Лучший сервер",
            VpnAddConfig => "Добавить конфиг",
            VpnImportFile => "Из файла…",
            VpnPasteClipboard => "Из буфера",
            VpnPingAll => "Проверить пинг",
            VpnMode => "Режим туннеля ▾",
            VpnSavePort => "Сохранить порт",
            VpnAutoPickPort => "Свободный порт",
            VpnSaveDomains => "Сохранить домены",
            VpnToggleAutoKs => "Авто-Kill Switch",
            VpnToggleBlockStun => "Блокировать STUN UDP",
            KsToggleGuard => "Включить защиту",
            KsPause => "Пауза ▾",
            KsUnpause => "Возобновить защиту",
            KsSelfTest => "Проверить защиту",
            KsSaveVpn => "Применить",
            KsClearVpn => "Очистить",
            KsSaveCustomDomains => "Сохранить домены",
            KsToggleWebRtcUdp => "Блокировать STUN/WebRTC UDP",
            KsToggleStrictUdp => "Строгая блокировка UDP",
            KsToggleCloudflareCidrs => "Общие подсети Cloudflare",
            KsAutoFreeze => "Авто-заморозка",
            KsSoundAlerts => "Звук уведомлений",
            KsShowExternalIp => "Показывать внешний IP",
            KsFreezeNow => "Заморозить вручную",
            KsResumeNow => "Разморозить процессы",
            KsResetStats => "Обнулить",
            ClaudeRunAudit => "Запустить аудит",
            ClaudeApplyPrivacy => "Применить приватность",
            ClaudeCopyReport => "Скопировать сводку",
            ClaudeRestartAllUnproxied => "Перезапустить сервисы",
            ClaudeRestartViaProxy => "Перезапустить через прокси",
            ClaudeOpenTimeSettings => "Дата и время Windows",
            ClaudeOpenRegionSettings => "Язык и регион Windows",
            ClaudeBindProxy => "Привязать прокси Такта",
            ClaudeUnbindProxy => "Отвязать прокси",
            ClaudeLaunchDesktop => "Запустить Claude Desktop",
            ClaudeRepairShortcuts => "Починить ярлыки",
            ClaudeOpenConfigDir => "Открыть .claude",
            ClaudeToggleMode => "Переключить 1p / 3p",
            ClaudeRefreshStatus => "Обновить статус",
            AiEnvQuickToggle => "Включить среду ИИ",
            AiEnvPickVpnProfile => "Профиль VPN ▾",
            AiEnvPickService => "Сервис ▾",
            AiSvcToggleEnabled => "Включён в туннель",
            AiSvcToggleAppLock => "WFP App-Lock",
            AiSvcToggleAutoFreeze => "Авто-заморозка",
            AiSvcToggleChromiumFlags => "Флаги Chromium",
            AiSvcSaveConfig => "Сохранить",
            AiSvcLaunchProxy => "Запустить через прокси",
            AiSvcExportJson => "Экспорт JSON",
            AiSvcResetOrDelete => "Сбросить настройки",
            AiNewToggleForm => "+ Добавить сервис",
            AiNewToggleEnable => "Включить сразу",
            AiNewToggleAppLock => "WFP App-Lock",
            AiNewToggleChromiumFlags => "Флаги Chromium",
            AiNewCreate => "Создать сервис",
            AiNewImportJson => "Импорт JSON",
            AiSave => "Сохранить",
            AiCheck => "Проверить модель",
            AiVaultToggle => "Ключ в Windows",
            AiImport => "Импорт",
            AiExport => "Экспорт",
            DetectZapret => "Найти zapret ▾",
            PickTemplate => "Выбрать шаблон",
            SuggestDraft => "Собрать черновик",
            ExportDraft => "Экспорт JSON",
            StrategyDiagConsent => "Сводка сети: нет",
            ApplyDraft => "Применить профиль",
            RollbackDraft => "Откатить",
            StrategyEngine => "Движок ИИ ▾",
            GenerateStrategy => "Создать стратегию ИИ",
            CopyStrategy => "Копировать",
            SaveStrategyBat => "Сохранить .bat…",
            DryRunStrategy => "Проверить --dry-run",
            ExplorerReset => "Вернуть как было",
            ExplorerPreset => "Пресет ▾",
            TaskbarReset => "Сбросить эффекты",
            TaskbarPreset => "Пресет панели ▾",
            WindowStyleReset => "Сбросить стили окон",
            OptApply => "Применить",
            OptUndo => "Отменить последнее",
            OptTrimRam => "Освободить RAM сейчас",
            OptPresetGaming => "Игровой пресет",
            OptPresetLatency => "Минимальная задержка",
            OptRefreshProcs => "Обновить процессы",
            OptElevatedGaming => "Игровой MMCSS + DO (HKLM)",
            OptUltimatePlan => "Схема «Макс. производительность»",
            TbApply => "Применить",
            TbUndo => "Откатить",
            TrayAll => "Показать все",
            TrayNone => "Скрыть все",
            MenuAdd => "Добавить команду",
            MenuEdit => "Изменить",
            MenuDelete => "Удалить",
            MenuRestart => "Перезапустить Проводник",
            MenuScope => "Где показывать ▾",
            MenuPosition => "Позиция ▾",
            MenuSave => "Сохранить",
            MenuCancel => "Отмена",
        }
    }
}

enum Scan {
    Idle,
    Working(Receiver<io::Result<TempReport>>),
    Ready(TempReport),
    Error(String),
}

enum CatalogueJob {
    Package(&'static str, Receiver<io::Result<catalogue::Outcome>>),
    Inventory(
        &'static str,
        Receiver<io::Result<catalogue::InventoryResult>>,
    ),
    Batch(Receiver<io::Result<catalogue::BatchReport>>),
}

struct App {
    hwnd: HWND,
    page: Page,
    dpi: u32,
    gfx: gfx::Gfx,
    style: theme::Style,
    tokens: theme::Tokens,
    /// DWM принял материал окна (Windows 11 22H2 и новее).
    backdrop_ok: bool,
    ui: kit::UiState,
    /// Последний нарисованный кадр: по нему разбираются мышь и клавиатура.
    scene: kit::Scene,
    running_timer: bool,
    game_hook: HWINEVENTHOOK,
    fullscreen: bool,
    manual_pause: bool,
    game_limit_kib: u64,
    previous: Option<CpuTimes>,
    cpu: VecDeque<u8>,
    ram: Option<Capacity>,
    disk: Option<(String, Capacity)>,
    self_metrics: system::SelfMetrics,
    tuning: Option<Tuning>,
    draft: Option<Tuning>,
    profile_diff: Vec<String>,
    plans: Vec<PowerPlan>,
    undo: bool,
    monitors: Vec<shell::Monitor>,
    monitor_store: shell::MonitorStore,
    shell_inventory: Option<shell::ShellInventory>,
    shell_current: Option<shell::ShellSettings>,
    shell_draft: Option<shell::ShellSettings>,
    shell_undo: bool,
    catalogue_group: usize,
    catalogue_index: usize,
    package_manager: bool,
    catalogue_job: Option<CatalogueJob>,
    installed: Option<catalogue::Installed>,
    inventory_detail: Option<catalogue::InventoryResult>,
    batch_selected: BTreeSet<(usize, usize)>,
    tools: work::Tools,
    cursor_preview: bool,
    font_family: Option<String>,
    font_undo: bool,
    startup: Vec<StartupItem>,
    startup_page: usize,
    startup_partial: bool,
    scan: Scan,
    feedback: Option<(bool, String)>,
    effects: effects::Effects,
    engine: effects::Engine,
    animation_running: bool,
    effects_interval: u32,
    autostart: bool,
    tray_icons: Vec<shell::TrayIcon>,
    autohide: Option<bool>,
    menu_hive: menu::Hive,
    menu_inv: Option<menu::Inventory>,
    menu_edit: Option<fx::MenuDraft>,
    /// Своя команда меню, к которой относятся «Изменить» и «Удалить».
    menu_selected: Option<usize>,
    ledger_flags: ledger::LedgerFlags,
    ledger_undone: Vec<ledger::Undone>,
    frame_timer: bool,
    render_retry_ms: u32,
    tray_shown: bool,
    quit: bool,
    app_bg: bg::AppBg,
    app_bg_timer_on: bool,
    active: bool,
    maximized: bool,
    opaque_preview: bool,
    win_style: win_styler::WinStyleConfig,
    win_styler: win_styler::WinStylerEngine,
    wheel_volume: win_styler::WheelVolumeHook,
    opt_current: Option<optimizer::OptSettings>,
    opt_draft: Option<optimizer::OptSettings>,
    opt_undo: bool,
    opt_hklm_gaming: bool,
    opt_procs: Vec<optimizer::ProcEntry>,
    opt_trim_note: Option<String>,
    effects_save_pending: Option<effects::Effects>,
    effects_writer: Option<Receiver<io::Result<()>>>,
    effects_preview_pending: bool,
    high_res_timer: optimizer::HighResTimer,
    hotkey_registered: bool,
    last_fg_tick: Option<Instant>,
}

impl App {
    fn new(dpi: u32) -> io::Result<Self> {
        let gfx = gfx::Gfx::new()
            .map_err(|error| io::Error::other(format!("Direct2D недоступен. {error}")))?;
        let style = theme::Style::load();
        let tokens = theme::Tokens::resolve(&style, true);
        Ok(Self {
            hwnd: null_mut(),
            page: Page::Overview,
            dpi,
            gfx,
            style,
            tokens,
            backdrop_ok: true,
            ui: kit::UiState::default(),
            scene: kit::Scene::default(),
            running_timer: false,
            game_hook: null_mut(),
            fullscreen: false,
            manual_pause: false,
            game_limit_kib: 0,
            previous: None,
            cpu: VecDeque::with_capacity(HISTORY),
            ram: None,
            disk: None,
            self_metrics: system::self_metrics(),
            tuning: None,
            draft: None,
            profile_diff: Vec::new(),
            plans: Vec::new(),
            undo: false,
            monitors: Vec::new(),
            monitor_store: shell::MonitorStore::load().unwrap_or_default(),
            shell_inventory: None,
            shell_current: None,
            shell_draft: None,
            shell_undo: false,
            catalogue_group: 0,
            catalogue_index: 0,
            package_manager: false,
            catalogue_job: None,
            installed: None,
            inventory_detail: None,
            batch_selected: BTreeSet::new(),
            tools: work::Tools::default(),
            cursor_preview: false,
            font_family: None,
            font_undo: false,
            startup: Vec::new(),
            startup_page: 0,
            startup_partial: false,
            scan: Scan::Idle,
            feedback: None,
            effects: effects::Effects::default(),
            engine: effects::Engine::default(),
            animation_running: false,
            effects_interval: 0,
            autostart: false,
            tray_icons: Vec::new(),
            autohide: None,
            menu_hive: menu::Hive::system(),
            menu_inv: None,
            menu_edit: None,
            menu_selected: None,
            ledger_flags: ledger::LedgerFlags::default(),
            ledger_undone: Vec::new(),
            frame_timer: false,
            render_retry_ms: 0,
            tray_shown: false,
            quit: false,
            app_bg: bg::AppBg::default(),
            app_bg_timer_on: false,
            active: true,
            maximized: false,
            opaque_preview: false,
            win_style: win_styler::WinStyleConfig::default(),
            win_styler: win_styler::WinStylerEngine::default(),
            wheel_volume: win_styler::WheelVolumeHook::default(),
            opt_current: None,
            opt_draft: None,
            opt_undo: false,
            opt_hklm_gaming: false,
            opt_procs: Vec::new(),
            opt_trim_note: None,
            effects_save_pending: None,
            effects_writer: None,
            effects_preview_pending: false,
            high_res_timer: optimizer::HighResTimer::default(),
            hotkey_registered: false,
            last_fg_tick: None,
        })
    }

    fn init(&mut self, hwnd: HWND) -> io::Result<()> {
        self.hwnd = hwnd;
        self.dpi = unsafe { GetDpiForWindow(hwnd) }.max(96);
        self.maximized = unsafe { IsZoomed(hwnd) } != 0;
        self.apply_style();
        // Своя строка заголовка: рамку нужно пересчитать сразу.
        unsafe {
            SetWindowPos(
                hwnd,
                null_mut(),
                0,
                0,
                0,
                0,
                SWP_FRAMECHANGED | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }
        self.tools.init();
        TASKBAR_CREATED.store(
            unsafe { RegisterWindowMessageW(w!("TaskbarCreated")) },
            Ordering::Relaxed,
        );
        match effects::Effects::load() {
            Ok(config) => self.effects = config,
            Err(error) => {
                self.feedback = Some((true, format!("Настройки эффектов не прочитаны. {error}")));
            }
        }
        if let Ok(ws) = win_styler::WinStyleConfig::load() {
            self.win_style = ws;
        }
        if let Ok(dir) = profiles::data_dir() {
            self.engine.persist_in(&dir);
        }
        self.autostart = effects::autostart_enabled();
        self.disk = system::system_disk().ok();
        // Отладочная сборка открывает страницу из TAKT_UI_PAGE: так страницы
        // проверяются без нажатий мышью по экрану.
        if cfg!(debug_assertions)
            && let Ok(name) = std::env::var("TAKT_UI_PAGE")
            && let Some(page) = Page::ALL.iter().find(|p| format!("{p:?}") == name)
        {
            self.navigate(*page);
        }
        self.update_ui();
        if unsafe { SetTimer(hwnd, STARTUP_TIMER, 30, None) } == 0 {
            self.complete_startup();
        }
        Ok(())
    }

    fn complete_startup(&mut self) {
        if self.hwnd.is_null() {
            return;
        }
        unsafe { KillTimer(self.hwnd, STARTUP_TIMER) };
        self.read_monitors();
        if self.page == Page::Optimizer {
            self.read_optimizer();
        }
        if self.visible() {
            self.read_ledger();
        }
        self.sync_global_hooks();
        FOREGROUND_NOTIFY.store(self.hwnd as usize, Ordering::Relaxed);
        if self.game_hook.is_null() {
            self.game_hook = unsafe {
                SetWinEventHook(
                    EVENT_SYSTEM_FOREGROUND,
                    EVENT_SYSTEM_FOREGROUND,
                    null_mut(),
                    Some(foreground_event),
                    0,
                    0,
                    WINEVENT_OUTOFCONTEXT,
                )
            };
        }
        self.fullscreen = shell::foreground_fullscreen(self.hwnd);
        self.sync_view_timers();
        self.refresh_killswitch(true);
        self.effects_tick();
        self.effects_timer();
        self.update_ui();
    }

    /// Применяет оформление: тема, материал, углы окна, прозрачность и фон.
    fn apply_style(&mut self) {
        let wanted = theme::Tokens::resolve(&self.style, true);
        if !self.hwnd.is_null() {
            self.backdrop_ok = theme::apply_window(self.hwnd, &self.style, &wanted, self.active);
        }
        self.tokens = theme::Tokens::resolve(&self.style, self.backdrop_ok);
        self.app_bg.sync(&self.style.background, self.hwnd);
        self.app_bg_timer();
        self.invalidate();
    }

    fn visible(&self) -> bool {
        !self.hwnd.is_null()
            && unsafe { IsIconic(self.hwnd) == 0 && IsWindowVisible(self.hwnd) != 0 }
    }

    fn sampling_active(&self) -> bool {
        !self.fullscreen && !self.manual_pause && self.visible()
    }

    fn sync_view_timers(&mut self) {
        self.timer();
        self.transfer_timer();
        self.network_timer();
        self.killswitch_timer();
        self.caret_timer();
        self.app_bg_timer();
        if !self.visible() || self.fullscreen {
            self.set_frame_timer(false);
        }
    }

    pub(super) fn app_bg_timer(&mut self) {
        let delay = if self.style.background.enabled
            && self.style.background.animate
            && !self.fullscreen
            && !self.tokens.high_contrast
            && self.visible()
        {
            self.app_bg.next_delay_ms()
        } else {
            None
        };
        if let Some(ms) = delay {
            if unsafe { SetTimer(self.hwnd, APP_BG_TIMER, ms, None) } != 0 {
                self.app_bg_timer_on = true;
            }
        } else if self.app_bg_timer_on {
            unsafe { KillTimer(self.hwnd, APP_BG_TIMER) };
            self.app_bg_timer_on = false;
        }
    }

    fn sample(&mut self) {
        self.ram = system::memory().ok();
        self.self_metrics = system::self_metrics();
        let current = CpuTimes::read().ok();
        if let Some(activity) = current
            .zip(self.previous)
            .and_then(|(now, then)| now.activity_since(then))
        {
            if self.cpu.len() == HISTORY {
                self.cpu.pop_front();
            }
            self.cpu.push_back(activity);
        } else if current.is_none() {
            self.cpu.clear();
        }
        self.previous = current;
    }

    fn timer(&mut self) {
        let active = self.page == Page::Overview && self.sampling_active();
        if active == self.running_timer {
            return;
        }
        if active {
            self.sample();
            self.running_timer = unsafe { SetTimer(self.hwnd, TIMER, SAMPLE_MS, None) } != 0;
        } else {
            unsafe { KillTimer(self.hwnd, TIMER) };
            self.running_timer = false;
            self.previous = None;
            self.cpu.clear();
        }
    }

    fn popup_for<'a>(
        &self,
        action: Action,
        items: impl Iterator<Item = (&'a str, bool)>,
    ) -> Option<usize> {
        self.popup_for_target(kit::Target::Act(action), items)
    }

    fn popup_for_target<'a>(
        &self,
        target: kit::Target,
        items: impl Iterator<Item = (&'a str, bool)>,
    ) -> Option<usize> {
        let r = self.scene.rect_of(target).unwrap_or_default();
        let at = self.anchor(target);
        popup_menu::show(
            self.hwnd,
            at,
            r.w,
            r.h,
            self.dpi,
            &self.style,
            &self.tokens,
            items,
        )
    }

    fn popup_at<'a>(
        &self,
        x: i32,
        y: i32,
        min_width_dip: f32,
        items: impl Iterator<Item = (&'a str, bool)>,
    ) -> Option<usize> {
        popup_menu::show(
            self.hwnd,
            (x, y),
            min_width_dip,
            self.tokens.control_h(),
            self.dpi,
            &self.style,
            &self.tokens,
            items,
        )
    }

    fn enabled(&self, action: Action) -> bool {
        use Action::*;
        match action {
            PowerPlan => self.draft.is_some() && !self.plans.is_empty(),
            WindowAnimation | FullDrag | RestrainedPreset => self.draft.is_some(),
            Transparency => self.draft.and_then(|d| d.transparency).is_some(),
            Apply | AppearanceApply => self.draft.is_some() && self.draft != self.tuning,
            Undo | AppearanceUndo => self.undo,
            AutoHide => self
                .draft
                .and_then(|draft| draft.taskbar_auto_hide)
                .is_some(),
            ImportProfile | ExportProfile => self.tuning.is_some(),
            RemapMonitor => {
                !self.monitors.is_empty()
                    && !self
                        .monitor_store
                        .match_monitors(&self.monitors)
                        .1
                        .is_empty()
            }
            UndoCursor => self.cursor_preview,
            PickFont => self.font_family.is_some(),
            UndoFont => self.font_undo,
            Download if self.catalogue_entry().release().is_some() => self.tools.download.is_none(),
            DownloadAndInstall => {
                self.catalogue_entry().release().is_some()
                    && self.tools.download.is_none()
                    && self.tools.integration_action_job.is_none()
            }
            CheckGithubUpdate => {
                self.catalogue_entry().github_repo().is_some()
                    && self.tools.integration_action_job.is_none()
            }
            RefreshIntegrations => self.tools.integrations_job.is_none(),
            ImportManifest | OpenManifestsDir => true,
            CustomLaunch => self
                .tools
                .integrations
                .as_ref()
                .and_then(|s| s.custom.get(self.tools.custom_selected))
                .is_some_and(|c| c.executable.is_some()),
            CustomOpenConfig => self
                .tools
                .integrations
                .as_ref()
                .and_then(|s| s.custom.get(self.tools.custom_selected))
                .is_some_and(|c| c.config_file.is_some()),
            CustomCheckUpdate => {
                self.tools.integration_action_job.is_none()
                    && self
                        .tools
                        .integrations
                        .as_ref()
                        .and_then(|s| s.custom.get(self.tools.custom_selected))
                        .is_some_and(|c| c.manifest.github_repo.is_some())
            }
            DpiZapretStart | DpiZapretStop | DpiZapretRestart => {
                self.tools.integration_action_job.is_none()
                    && self
                        .tools
                        .integrations
                        .as_ref()
                        .is_some_and(|s| s.dpi.zapret_service.state.is_installed())
            }
            DpiGoodbyeStart | DpiGoodbyeStop => {
                self.tools.integration_action_job.is_none()
                    && self
                        .tools
                        .integrations
                        .as_ref()
                        .is_some_and(|s| s.dpi.goodbyedpi_service.state.is_installed())
            }
            DpiToggleGameFilter => self
                .tools
                .integrations
                .as_ref()
                .and_then(|s| {
                    s.dpi
                        .installs
                        .iter()
                        .find(|i| i.kind == integrations::dpi::DpiKind::FlowsealZapret)
                })
                .is_some_and(|i| i.game_filter.is_some()),
            DpiOpenServiceBat => {
                self.tools.integration_action_job.is_none()
                    && self
                        .tools
                        .integrations
                        .as_ref()
                        .and_then(|s| {
                            s.dpi
                                .primary_zapret()
                                .or_else(|| s.dpi.primary_goodbyedpi())
                        })
                        .and_then(|i| i.service_bat.as_ref())
                        .is_some()
            }
            DpiOpenFolder => self
                .tools
                .integrations
                .as_ref()
                .and_then(|s| {
                    s.dpi
                        .primary_zapret()
                        .or_else(|| s.dpi.primary_goodbyedpi())
                })
                .is_some(),
            DpiAddInclude | DpiAddExclude | DpiAddIpset => self
                .tools
                .integrations
                .as_ref()
                .and_then(|s| s.dpi.lists.root.as_ref())
                .is_some(),
            DpiRollbackLists => self.ledger_flags.dpi_lists,
            TgProxyStartStop => self.tools.integrations.as_ref().is_some_and(|s| {
                s.tg_proxy.executable.is_some() || !s.tg_proxy.running_pids.is_empty()
            }),
            TgProxySaveConfig | TgProxyApplyTelegram => self
                .tools
                .integrations
                .as_ref()
                .is_some_and(|s| s.tg_proxy.config_path.is_some()),
            TgProxyGenSecret => true,
            TgProxyOpenFolder => self
                .tools
                .integrations
                .as_ref()
                .and_then(|s| s.tg_proxy.install_dir.as_ref())
                .is_some(),
            CleanerLaunch => self
                .tools
                .integrations
                .as_ref()
                .is_some_and(|s| s.cleaner.installed()),
            CleanerAutoRun => {
                self.tools.integration_action_job.is_none()
                    && self
                        .tools
                        .integrations
                        .as_ref()
                        .and_then(|s| s.cleaner.classic_exe.as_ref())
                        .is_some()
            }
            CleanerOpenLog => self
                .tools
                .integrations
                .as_ref()
                .and_then(|s| s.cleaner.auto_log.as_ref())
                .is_some(),
            FileeLaunch => self
                .tools
                .integrations
                .as_ref()
                .and_then(|s| s.filee.gui_exe.as_ref())
                .is_some(),
            FileeConvert | FileeAddMenu => {
                self.tools.integration_action_job.is_none()
                    && self
                        .tools
                        .integrations
                        .as_ref()
                        .and_then(|s| s.filee.cli_exe.as_ref())
                        .is_some()
            }
            QuickLookLaunch => self
                .tools
                .integrations
                .as_ref()
                .and_then(|s| s.desktop.quicklook_exe.as_ref())
                .is_some(),
            AgLaunch => self
                .tools
                .integrations
                .as_ref()
                .and_then(|s| s.ag_unlocker.unlocker_exe.as_ref())
                .is_some(),
            AgOpenFolder => self
                .tools
                .integrations
                .as_ref()
                .and_then(|s| s.ag_unlocker.unlocker_dir.as_ref())
                .is_some(),
            ActivationRefresh => self.tools.integrations_job.is_none(),
            ActivationKeyDialog => true,
            InspectPackage => self.catalogue_job.is_none(),
            InstallArtifact => self.catalogue_job.is_none(),
            BatchRun => self.catalogue_job.is_none() && !self.batch_selected.is_empty(),
            Download | Upgrade | InstallPackage | RepairPackage => {
                self.package_manager
                    && self.catalogue_job.is_none()
                    && self.catalogue_entry().package.is_some()
                    && !matches!(
                        (action, &self.installed),
                        (
                            InstallPackage,
                            Some(
                                catalogue::Installed::Present { .. }
                                    | catalogue::Installed::Ambiguous,
                            ),
                        ) | (
                            Upgrade | RepairPackage,
                            Some(catalogue::Installed::Missing | catalogue::Installed::Ambiguous),
                        )
                    )
            }
            RunTransfer => self.tools.download.is_none(),
            PauseTransfer | CancelTransfer => self
                .tools
                .download
                .as_ref()
                .is_some_and(|job| !job.canceling),
            BenchBefore | BenchAfter => self.tools.bench_job.is_none(),
            SqmCheck | SqmApply => self.tools.sqm_job.is_none(),
            SqmRollback => self.tools.sqm_job.is_none() && diag::has_sqm_rollback(),
            TcpEcnToggle => self.tools.tcp_job.is_none(),
            TcpEcnUndo => self.tools.tcp_job.is_none() && self.ledger_flags.tcp,
            AiCheck | AiSave | PickTemplate | DetectZapret | GenerateStrategy => {
                self.tools.ai_job.is_none()
            }
            SuggestDraft => self.tools.ai_job.is_none() && self.tools.template.is_some(),
            ExportDraft => self.tools.draft.is_some(),
            ApplyDraft => self.tools.draft.is_some() && self.tools.template.is_some(),
            RollbackDraft => crate::ai::can_rollback_draft(),
            CopyStrategy | SaveStrategyBat => self.tools.generated_strategy.is_some(),
            DryRunStrategy => {
                self.tools.ai_job.is_none()
                    && self
                        .tools
                        .generated_strategy
                        .as_ref()
                        .is_some_and(|s| self.zapret_root_cached(s.engine).is_some())
            }
            DnsReview => self.tools.dns_job.is_none(),
            DnsApply => {
                self.tools.dns_job.is_none()
                    && self
                        .tools
                        .dns_review
                        .as_ref()
                        .is_some_and(crate::dns::Review::can_apply)
            }
            DnsRemove => {
                self.tools.dns_job.is_none()
                    && self
                        .tools
                        .dns_review
                        .as_ref()
                        .is_some_and(|rule| rule.current.is_some())
            }
            KsToggleGuard
            | KsPause
            | KsUnpause
            | KsSaveVpn
            | KsClearVpn
            | KsSaveCustomDomains
            | KsToggleWebRtcUdp
            | KsToggleStrictUdp
            | KsToggleCloudflareCidrs
            | KsFreezeNow
            | KsResumeNow => self.tools.ks.cmd_job.is_none(),
            KsSelfTest => self.tools.ks.test_job.is_none() && self.tools.ks.cmd_job.is_none(),
            KsResetStats => {
                self.tools.ks.cmd_job.is_none() && self.tools.ks.state.prevented_leak_count > 0
            }
            VpnInstallCore | VpnPingAll => {
                self.tools.vpn.cmd_job.is_none() && self.tools.vpn.ping_job.is_none()
            }
            VpnConnectBest => {
                self.tools.vpn.singbox_exe.is_some()
                    && !self.tools.vpn.store.profiles.is_empty()
                    && !self.vpn_is_connected_any()
                    && self.tools.vpn.cmd_job.is_none()
                    && self.tools.vpn.ping_job.is_none()
            }
            VpnAutoPickPort => self.tools.vpn.cmd_job.is_none(),
            VpnConnectToggle => {
                self.tools.vpn.cmd_job.is_none()
                    && (self.vpn_is_connected_any()
                        || (self.tools.vpn.singbox_exe.is_some()
                            && self.tools.vpn.store.active_profile().is_some()))
            }
            ClaudeRunAudit => self.tools.claude.audit_job.is_none(),
            ClaudeCopyReport => {
                self.tools.claude.has_audit && self.tools.claude.env_snapshot.is_some()
            }
            ClaudeRestartAllUnproxied => {
                self.tools.claude.action_job.is_none()
                    && self
                        .tools
                        .claude
                        .unproxied
                        .iter()
                        .any(|s| s.can_auto_restart)
            }
            ClaudeRestartViaProxy => {
                self.tools.claude.action_job.is_none()
                    && self.tools.claude.desktop.installed
                    && self.vpn_is_connected_any()
            }
            ClaudeOpenTimeSettings | ClaudeOpenRegionSettings => true,
            ClaudeApplyPrivacy
            | ClaudeBindProxy
            | ClaudeUnbindProxy
            | ClaudeLaunchDesktop
            | ClaudeRepairShortcuts
            | ClaudeToggleMode
            | ClaudeRefreshStatus => self.tools.claude.action_job.is_none(),
            AiEnvQuickToggle => self.tools.vpn.cmd_job.is_none() && self.tools.ks.cmd_job.is_none(),
            AiEnvPickVpnProfile => !self.tools.vpn.store.profiles.is_empty(),
            AiEnvPickService
            | AiSvcToggleEnabled
            | AiSvcToggleAppLock
            | AiSvcToggleAutoFreeze
            | AiSvcToggleChromiumFlags
            | AiSvcSaveConfig
            | AiSvcExportJson
            | AiSvcResetOrDelete
            | AiNewToggleForm
            | AiNewToggleEnable
            | AiNewToggleAppLock
            | AiNewToggleChromiumFlags
            | AiNewCreate
            | AiNewImportJson => true,
            AiSvcLaunchProxy => {
                let (exe, _, _) = self
                    .tools
                    .ai_services
                    .launch_spec(&self.tools.ai_selected_service);
                !exe.trim().is_empty()
            }
            TbApply => self.shell_draft.is_some() && self.shell_draft != self.shell_current,
            TbUndo => self.shell_undo,
            OptApply => self
                .opt_current
                .zip(self.opt_draft)
                .is_some_and(|(a, b)| a != b),
            OptUndo => self.opt_undo,
            OptTrimRam | OptRefreshProcs => self.tools.opt_proc_job.is_none(),
            OptElevatedGaming | OptUltimatePlan => self.tools.opt_elevated_job.is_none(),
            WindowStyleReset => {
                self.win_style != win_styler::WinStyleConfig::default()
                    || self.win_styler.styled_count() > 0
                    || self.win_styler.pinned_count() > 0
            }
            MenuEdit | MenuDelete => self.selected_command().is_some(),
            MenuRestart => self.tools.explorer_job.is_none(),
            Scan => !matches!(self.scan, crate::ui::Scan::Working(_)),
            Previous => self.startup_page > 0,
            Next => (self.startup_page + 1) * STARTUP_PAGE < self.startup.len(),
            _ => true,
        }
    }

    fn button_title(&self, action: Action, accessible: bool) -> String {
        let flag = |name: &str, enabled: Option<bool>| {
            let value = match enabled {
                Some(true) => "Включено",
                Some(false) => "Выключено",
                None => "Недоступно",
            };
            if accessible {
                format!("{name}. {value}")
            } else {
                value.into()
            }
        };
        match action {
            Action::WindowAnimation => flag("Анимация окон", self.draft.map(|d| d.animate)),
            Action::FullDrag => flag(
                "Показывать окно при перетаскивании",
                self.draft.map(|d| d.full_drag),
            ),
            Action::Transparency => flag(
                "Прозрачность Windows",
                self.draft.and_then(|d| d.transparency),
            ),
            Action::AutoHide => flag(
                "Автоскрытие панели",
                self.draft.and_then(|d| d.taskbar_auto_hide),
            ),
            Action::GameModePolicy => match self.game_limit_kib {
                0 => "Игровой профиль: пауза ▾".into(),
                kib => format!("Игровой: лимит {} МиБ/с ▾", kib / 1024),
            },
            Action::GamePause if self.manual_pause => "Возобновить замеры".into(),
            Action::BatchRun => format!("Пакет ({}) ▾", self.batch_selected.len()),
            Action::SelectChannel => self.tools.channel_label(),
            Action::SpeedLimit => {
                if self.tools.speed_limit_mib == 0 {
                    "Лимит: Нет ▾".into()
                } else {
                    format!("Лимит: {} МиБ/с ▾", self.tools.speed_limit_mib)
                }
            }
            Action::ProxyBrowser => format!("{} ▾", self.tools.browser.label()),
            Action::ProxySocksDns => {
                if self.tools.socks5_remote_dns {
                    "DNS SOCKS5: удал.".into()
                } else {
                    "DNS SOCKS5: система".into()
                }
            }
            Action::ProxyAuth => {
                if self.tools.proxy_has_auth {
                    "Пароль: в Windows".into()
                } else {
                    "Пароль: нет".into()
                }
            }
            Action::ProxyWebRtcToggle => {
                if self.tools.disable_webrtc_leak {
                    "Анти-WebRTC: вкл".into()
                } else {
                    "Анти-WebRTC: выкл".into()
                }
            }
            Action::VpnConnectToggle if self.vpn_is_connected_any() => "Отключить VPN".into(),
            Action::VpnConnectToggle if self.tools.vpn.cmd_job.is_some() => "Подключаем…".into(),
            Action::VpnConnectBest
                if self.tools.vpn.ping_job.is_some() && self.tools.vpn.connect_best_after_ping =>
            {
                "Подбираем…".into()
            }
            Action::VpnInstallCore if self.tools.vpn.cmd_job.is_some() => "Загружаем…".into(),
            Action::VpnPingAll if self.tools.vpn.ping_job.is_some() => "Проверка…".into(),
            Action::VpnMode => format!("{} ▾", self.tools.vpn.store.routing_mode.short_label()),
            Action::ClaudeRunAudit if self.tools.claude.audit_job.is_some() => "Аудит…".into(),
            Action::AiVaultToggle => {
                if self.tools.use_vault_key {
                    "Ключ: в Windows ✓".into()
                } else {
                    "Ключ: только сеанс".into()
                }
            }
            Action::StrategyDiagConsent => {
                if self.tools.include_diag_in_ai {
                    "Сводка сети: да ✓".into()
                } else {
                    "Сводка сети: нет".into()
                }
            }
            Action::StrategyEngine => format!("Движок: {} ▾", self.tools.strategy_target.label()),
            Action::Download if self.catalogue_entry().release().is_some() => {
                "Скачать релиз".into()
            }
            Action::TgProxyStartStop
                if self
                    .tools
                    .integrations
                    .as_ref()
                    .is_some_and(|s| !s.tg_proxy.running_pids.is_empty()) =>
            {
                "Остановить".into()
            }
            Action::DpiToggleGameFilter => {
                let on = self
                    .tools
                    .integrations
                    .as_ref()
                    .and_then(|s| {
                        s.dpi
                            .installs
                            .iter()
                            .find(|i| i.kind == integrations::dpi::DpiKind::FlowsealZapret)
                    })
                    .and_then(|i| i.game_filter);
                match on {
                    Some(true) => "Game Filter: вкл".into(),
                    Some(false) => "Game Filter: выкл".into(),
                    None => "Game Filter".into(),
                }
            }
            Action::RefreshIntegrations if self.tools.integrations_job.is_some() => {
                "Обновляем…".into()
            }
            Action::ActivationRefresh if self.tools.integrations_job.is_some() => {
                "Проверяем…".into()
            }
            Action::PauseTransfer
                if self
                    .tools
                    .download
                    .as_ref()
                    .is_some_and(|job| job.control.snapshot().2) =>
            {
                "Продолжить".into()
            }
            Action::MenuScope => format!(
                "Где: {} ▾",
                self.menu_edit
                    .as_ref()
                    .map_or("—", |draft| draft.command.scope.label())
            ),
            Action::MenuPosition => format!(
                "Позиция: {} ▾",
                self.menu_edit
                    .as_ref()
                    .map_or("—", |draft| draft.command.position.label())
            ),
            Action::MenuRestart if self.tools.explorer_job.is_some() => "Перезапуск…".into(),
            Action::KsToggleGuard if self.tools.ks.state.is_guard_active => {
                "Выключить защиту".into()
            }
            Action::KsSelfTest if self.tools.ks.test_job.is_some() => "Проверка…".into(),
            Action::OptTrimRam if self.tools.opt_proc_job.is_some() => "Освобождаем…".into(),
            Action::OptRefreshProcs if self.tools.opt_proc_job.is_some() => "Обновляем…".into(),
            Action::OptElevatedGaming | Action::OptUltimatePlan
                if self.tools.opt_elevated_job.is_some() =>
            {
                "Выполняем…".into()
            }
            Action::PowerPlan => "Выбрать схему  ▾".into(),
            Action::Scan if matches!(self.scan, Scan::Working(_)) => "Сканирование…".into(),
            _ => action.initial().into(),
        }
    }

    /// Состояние изменилось: кадр соберётся заново при следующей отрисовке.
    fn update_ui(&mut self) {
        self.invalidate();
    }

    fn invalidate(&self) {
        if !self.hwnd.is_null() {
            unsafe { InvalidateRect(self.hwnd, null(), 0) };
        }
    }

    fn read_tuning(&mut self) {
        match Tuning::read() {
            Ok(current) => {
                if self.tuning != Some(current) {
                    if self.draft.is_some() && self.draft != self.tuning {
                        self.feedback = Some((
                            true,
                            "Параметры изменились вне приложения. Черновик сброшен.".into(),
                        ));
                    }
                    self.draft = Some(current);
                    self.profile_diff.clear();
                }
                self.tuning = Some(current);
                match system::plans() {
                    Ok(plans) => self.plans = plans,
                    Err(error) => {
                        self.plans.clear();
                        self.feedback =
                            Some((true, format!("Не удалось прочитать схемы питания. {error}")));
                    }
                }
            }
            Err(error) => {
                self.tuning = None;
                self.draft = None;
                self.plans.clear();
                self.feedback = Some((
                    true,
                    format!("Не удалось прочитать параметры Windows. {error}"),
                ));
            }
        }
        self.undo = system::has_undo();
    }

    fn read_shell_surface(&mut self) {
        self.read_monitors();
        self.shell_inventory = Some(shell::inventory());
        match shell::ShellSettings::read() {
            Ok(cur) => {
                self.shell_current = Some(cur);
                if self.shell_draft.is_none() {
                    self.shell_draft = Some(cur);
                }
            }
            Err(err) => self.report(Err(err), ""),
        }
        self.shell_undo = shell::ShellSettings::has_undo();
    }

    fn navigate(&mut self, page: Page) {
        if page == self.page {
            return;
        }
        self.page = page;
        self.feedback = None;
        self.ui.scroll = 0.0;
        self.ui.focus = None;
        self.ui.hover = None;
        self.ui.press = None;
        self.ui.drag = None;
        self.refresh(false);
        self.sync_view_timers();
        self.invalidate();
    }

    fn refresh(&mut self, manual: bool) {
        self.feedback = manual.then(|| (false, "Данные обновлены.".into()));
        match self.page {
            Page::Overview => {
                self.disk = system::system_disk().ok();
                self.ram = system::memory().ok();
                self.self_metrics = system::self_metrics();
                self.read_ledger();
            }
            Page::SecShell => self.autostart = effects::autostart_enabled(),
            Page::SecSystem | Page::SecNet | Page::SecAi | Page::Personalize => {}
            Page::Tuning => self.read_tuning(),
            Page::Storage => {
                self.disk = system::system_disk().ok();
                self.refresh_integrations(manual, false);
            }
            Page::Startup => {
                (self.startup, self.startup_partial) = system::startup();
                self.startup_page = self
                    .startup_page
                    .min(self.startup.len().saturating_sub(1) / STARTUP_PAGE);
            }
            Page::Appearance => {
                self.read_tuning();
                self.read_monitors();
                self.shell_inventory = Some(shell::inventory());
                self.refresh_integrations(manual, manual);
            }
            Page::ExplorerFx => {
                self.read_shell_values();
                self.shell_inventory = Some(shell::inventory());
                self.refresh_integrations(manual, false);
            }
            Page::TaskbarFx => self.shell_inventory = Some(shell::inventory()),
            Page::TaskbarOptions => {
                self.read_shell_surface();
                self.autohide = shell::auto_hide().ok();
            }
            Page::TrayIcons => self.read_tray_icons(),
            Page::ContextMenu => {
                self.read_menu_async();
                self.shell_inventory = Some(shell::inventory());
            }
            Page::MenuEditor => {}
            Page::Catalogue => {
                self.package_manager = catalogue::winget_path().is_some();
                self.refresh_integrations(manual, manual);
            }
            Page::InputStyle => self.read_font(),
            Page::Network => self.refresh_network(),
            Page::NetDiag => self.refresh_net_diag(),
            Page::Dns => {
                if !manual {
                    self.refresh_ledger_dns();
                }
                if manual && let Err(error) = self.command_tools(Action::DnsReview) {
                    self.report(Err(error), "");
                }
                self.refresh_integrations(manual, false);
            }
            Page::Proxy => {
                self.tools.proxy_has_auth = crate::proxy::has_local_auth();
                self.refresh_integrations(manual, false);
            }
            Page::Vpn => {
                if manual {
                    self.tools.ks.last_ip_key.clear();
                    self.tools.ks.last_ip_fetch = None;
                }
                self.refresh_vpn_meta();
                self.refresh_killswitch(true);
            }
            Page::KillSwitch => {
                if manual {
                    self.tools.ks.last_ip_key.clear();
                    self.tools.ks.last_ip_fetch = None;
                }
                self.refresh_killswitch(true);
                self.refresh_integrations(manual, false);
            }
            Page::AiEnv => {
                if manual {
                    self.tools.ks.last_ip_key.clear();
                    self.tools.ks.last_ip_fetch = None;
                }
                self.refresh_killswitch(true);
                self.refresh_claude_env(manual);
            }
            Page::Ai => self.refresh_ai(),
            Page::Strategy => {
                self.refresh_ai();
                self.refresh_integrations(manual, false);
            }
            Page::WindowStyle => {}
            Page::Optimizer => self.read_optimizer(),
        }
    }

    pub(super) fn read_optimizer(&mut self) {
        match optimizer::OptSettings::read() {
            Ok(cur) => {
                self.opt_current = Some(cur);
                if self.opt_draft.is_none() {
                    self.opt_draft = Some(cur);
                }
            }
            Err(err) => self.report(Err(err), ""),
        }
        self.opt_undo = optimizer::OptSettings::has_undo();
        if !self.hwnd.is_null()
            && self.tools.opt_proc_job.is_none()
            && let Ok(rx) = work::spawn(self.hwnd, 13, || {
                Ok(work::OptProcWork {
                    ram: system::memory().ok(),
                    procs: optimizer::list_top_processes(12),
                    hklm_gaming: optimizer::is_gaming_mmcss_enabled()
                        && optimizer::is_delivery_opt_disabled(),
                    trim_note: None,
                    feedback: None,
                })
            })
        {
            self.tools.opt_proc_job = Some(rx);
        }
    }

    pub(super) fn sync_global_hooks(&mut self) {
        self.wheel_volume
            .set_enabled(self.effects.taskbar.wheel_volume);
        let mut prefs: HashMap<String, String> = HashMap::new();
        for m in &self.monitors {
            if let Some(p) = self
                .monitor_store
                .profiles
                .iter()
                .find(|p| p.device_path == m.device_path)
            {
                prefs.insert(m.device.clone(), p.taskbar_preference.clone());
            }
        }
        self.engine.set_monitor_preferences(prefs);
        if !self.hwnd.is_null() {
            if self.win_style.hotkey_topmost && !self.hotkey_registered {
                self.hotkey_registered = unsafe {
                    RegisterHotKey(
                        self.hwnd,
                        HOTKEY_TOPMOST,
                        MOD_CONTROL | MOD_ALT,
                        b'T' as u32,
                    )
                } != 0;
            } else if !self.win_style.hotkey_topmost && self.hotkey_registered {
                unsafe { UnregisterHotKey(self.hwnd, HOTKEY_TOPMOST) };
                self.hotkey_registered = false;
            }
        }
    }

    fn read_monitors(&mut self) {
        match shell::monitors() {
            Ok(monitors) => {
                let before = self.monitor_store.profiles.clone();
                self.monitor_store.sync_connected(&monitors);
                if self.monitor_store.profiles != before {
                    let _ = self.monitor_store.save();
                }
                self.monitors = monitors;
            }
            Err(error) => {
                self.monitors.clear();
                self.feedback = Some((true, format!("Дисплеи недоступны. {error}")));
            }
        }
    }

    fn read_font(&mut self) {
        self.font_family = input_style::current_family().ok();
        self.font_undo = input_style::can_undo_font();
    }

    fn preview_cursor(&mut self) -> io::Result<()> {
        if let Some(path) = profiles::pick_cursor(self.hwnd)? {
            input_style::preview_arrow(&path)?;
            self.cursor_preview = true;
            self.feedback = Some((false, "Указатель изменён для текущего сеанса Такта.".into()));
        }
        Ok(())
    }

    fn pick_font(&mut self) -> io::Result<()> {
        if let Some(family) = input_style::choose_font(self.hwnd)? {
            let prompt = wide(format!(
                "Установить семейство «{family}» для классических элементов Windows? Размеры шрифтов сохранятся."
            ));
            let confirm = unsafe {
                MessageBoxW(
                    self.hwnd,
                    prompt.as_ptr(),
                    w!("Шрифт Windows"),
                    MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2,
                )
            };
            if confirm == IDYES {
                let result = input_style::apply_font(&family);
                self.read_font();
                result?;
                self.feedback = Some((
                    false,
                    "Windows подтвердила изменение классических шрифтов.".into(),
                ));
            }
        }
        Ok(())
    }

    fn catalogue_entry(&self) -> &'static catalogue::Entry {
        &catalogue::GROUPS[self.catalogue_group].1[self.catalogue_index]
    }

    fn pick_catalogue(&mut self, action: Action) {
        let previous = (self.catalogue_group, self.catalogue_index);
        if action == Action::CatalogueGroup {
            let options = catalogue::GROUPS
                .iter()
                .enumerate()
                .map(|(index, (label, _))| (*label, index == self.catalogue_group));
            if let Some(index) = self.popup_for(action, options)
                && index != self.catalogue_group
            {
                self.catalogue_group = index;
                self.catalogue_index = 0;
            }
        } else {
            let options = catalogue::GROUPS[self.catalogue_group]
                .1
                .iter()
                .enumerate()
                .map(|(index, entry)| (entry.name, index == self.catalogue_index));
            if let Some(index) = self.popup_for(action, options) {
                self.catalogue_index = index;
            }
        }
        if previous != (self.catalogue_group, self.catalogue_index) {
            self.installed = None;
            self.inventory_detail = None;
        }
    }

    fn start_package_job(&mut self, action: catalogue::PackageAction) {
        let entry = self.catalogue_entry();
        if action == catalogue::PackageAction::Inspect {
            let name = entry.name;
            match background::spawn(
                "inventory",
                move || catalogue::inspect_entry(entry),
                background::notify(self.hwnd as usize, CATALOGUE_DONE, 0),
            ) {
                Ok(receive) => {
                    self.catalogue_job = Some(CatalogueJob::Inventory(name, receive));
                    self.feedback = Some((false, format!("Проверяем источники для {name}…")));
                }
                Err(error) => self.report(Err(error), ""),
            }
            return;
        }
        let Some(package) = entry.package else {
            return;
        };
        let result = background::spawn(
            "winget",
            move || catalogue::run_package(package, action),
            background::notify(self.hwnd as usize, CATALOGUE_DONE, 0),
        );
        match result {
            Ok(receive) => {
                self.catalogue_job = Some(CatalogueJob::Package(package, receive));
                self.feedback = Some((false, format!("WinGet обрабатывает {}…", entry.name)));
            }
            Err(error) => self.report(Err(error), ""),
        }
    }

    fn finish_package_job(&mut self) {
        let Some(job) = self.catalogue_job.take() else {
            return;
        };
        match job {
            CatalogueJob::Package(package, rx) => match rx.try_recv() {
                Ok(Ok(outcome)) => {
                    if self.catalogue_entry().package == Some(package) {
                        if let Some(inst) = outcome.installed {
                            self.installed = Some(inst);
                        }
                        if outcome.inventory.is_some() {
                            self.inventory_detail = outcome.inventory;
                        }
                    }
                    self.feedback = Some((false, outcome.message));
                }
                Ok(Err(error)) => self.feedback = Some((true, error.to_string())),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.feedback = Some((true, "Задача WinGet прервана.".into()));
                }
                Err(mpsc::TryRecvError::Empty) => {
                    self.catalogue_job = Some(CatalogueJob::Package(package, rx));
                    return;
                }
            },
            CatalogueJob::Inventory(name, rx) => match rx.try_recv() {
                Ok(Ok(inv)) => {
                    if self.catalogue_entry().name == name {
                        self.installed = Some(inv.summary.clone());
                        let count = inv.instances.len();
                        self.inventory_detail = Some(inv);
                        self.feedback = Some((
                            false,
                            format!("Инвентаризация {name}: найдено экземпляров — {count}."),
                        ));
                    }
                }
                Ok(Err(error)) => self.feedback = Some((true, error.to_string())),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.feedback = Some((true, "Инвентаризация прервана.".into()));
                }
                Err(mpsc::TryRecvError::Empty) => {
                    self.catalogue_job = Some(CatalogueJob::Inventory(name, rx));
                    return;
                }
            },
            CatalogueJob::Batch(rx) => match rx.try_recv() {
                Ok(Ok(report)) => {
                    self.feedback = Some((false, report.summary()));
                }
                Ok(Err(error)) => self.feedback = Some((true, error.to_string())),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.feedback = Some((true, "Пакетная задача прервана.".into()));
                }
                Err(mpsc::TryRecvError::Empty) => {
                    self.catalogue_job = Some(CatalogueJob::Batch(rx));
                    return;
                }
            },
        }
        self.update_ui();
    }

    fn run_artifact_adapter(&mut self) -> io::Result<()> {
        let entry = self.catalogue_entry();
        let Some(path) = profiles::pick_installer(self.hwnd)? else {
            return Ok(());
        };
        let outcome = catalogue::run_artifact_adapter(entry, &path, self.hwnd)?;
        self.installed = Some(outcome.inventory.summary.clone());
        self.inventory_detail = Some(outcome.inventory);
        let prefix = format!(
            "{} · SHA-256 {} · ",
            outcome.signature.label(),
            &outcome.sha256[..12]
        );
        self.feedback = Some((
            matches!(outcome.status, catalogue::InstallStatus::PartialFailure(_)),
            format!("{prefix}{}", outcome.message),
        ));
        Ok(())
    }

    fn post_install_menu(&mut self) -> io::Result<()> {
        let entry = self.catalogue_entry();
        let mut items: Vec<(String, usize)> = vec![
            ("Запустить программу".into(), 0),
            ("Открыть папку установки".into(), 1),
            ("Проверить фактическую версию / CLI".into(), 2),
        ];
        let instances = self
            .inventory_detail
            .as_ref()
            .map(|inv| inv.instances.clone())
            .unwrap_or_default();
        if instances.len() > 1 {
            for (idx, inst) in instances.iter().enumerate() {
                items.push((format!("Выбрать экземпляр: {}", inst.summary()), 10 + idx));
            }
        }
        let opts = items.iter().map(|(label, _)| (label.as_str(), false));
        let Some(chosen) = self.popup_for(Action::PostInstall, opts) else {
            return Ok(());
        };
        let code = items[chosen].1;
        let active = self.inventory_detail.as_ref().and_then(|inv| inv.active());
        match code {
            0 => {
                catalogue::post_install_launch(entry, active)?;
                self.feedback = Some((false, format!("Запущено: {}", entry.name)));
            }
            1 => {
                catalogue::post_install_open_folder(entry, active)?;
                self.feedback = Some((false, "Открыта папка установки.".into()));
            }
            2 => {
                let ver = catalogue::post_install_check_version(entry)?;
                self.feedback = Some((false, ver));
            }
            n if n >= 10 => {
                if let Some(inv) = &mut self.inventory_detail {
                    inv.selected = n - 10;
                    if let Some(inst) = inv.active().cloned() {
                        inv.summary = catalogue::Installed::Present {
                            version: inst.version.clone(),
                            available: inst.available.clone(),
                        };
                        self.installed = Some(inv.summary.clone());
                        self.feedback =
                            Some((false, format!("Выбран экземпляр: {}", inst.summary())));
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn batch_menu(&mut self) -> io::Result<()> {
        let preview_items =
            catalogue::preview_batch(&self.batch_selected, catalogue::BatchOp::Upgrade);
        let preview_summary: String = preview_items
            .iter()
            .take(5)
            .map(|p| {
                format!(
                    "{} ({} → {})",
                    p.name,
                    p.channel,
                    p.supported_op.unwrap_or("только сайт")
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        let opts = [
            ("Проверить выбранные (инвентаризация)", false),
            ("Обновить выбранные через WinGet", false),
            ("Очистить выбор пакета", false),
        ];
        let Some(choice) = self.popup_for(Action::BatchRun, opts.into_iter()) else {
            return Ok(());
        };
        if choice == 2 {
            self.batch_selected.clear();
            self.feedback = Some((false, "Список пакетных операций очищен.".into()));
            return Ok(());
        }
        let op = if choice == 0 {
            catalogue::BatchOp::Inspect
        } else {
            catalogue::BatchOp::Upgrade
        };
        let selected = self.batch_selected.clone();
        let receive = background::spawn(
            "batch",
            move || Ok(catalogue::run_batch(&selected, op)),
            background::notify(self.hwnd as usize, CATALOGUE_DONE, 0),
        )?;
        self.catalogue_job = Some(CatalogueJob::Batch(receive));
        self.feedback = Some((false, format!("Запуск пакета: {preview_summary}")));
        Ok(())
    }

    fn profile_file(&mut self, export: bool) -> io::Result<()> {
        let Some(current) = self.tuning else {
            return Ok(());
        };
        let Some(path) = profiles::pick_file(self.hwnd, export)? else {
            return Ok(());
        };
        if export {
            let cat_refs: Vec<profiles::CatalogueRef> = self
                .batch_selected
                .iter()
                .filter_map(|&(g, i)| {
                    let e = catalogue::GROUPS.get(g)?.1.get(i)?;
                    Some(profiles::CatalogueRef {
                        name: e.name.into(),
                        package: e.package.map(str::to_owned),
                        channel: e.channel.into(),
                    })
                })
                .collect();
            let shell_now = shell::ShellSettings::read().ok();
            profiles::Profile::export_v2(
                &path,
                current,
                shell_now,
                Some(profiles::GameProfile {
                    auto_pause_fullscreen: true,
                    transfer_limit_kib_s: (self.game_limit_kib > 0).then_some(self.game_limit_kib),
                }),
                self.monitor_store.profiles.clone(),
                cat_refs,
            )?;
            self.feedback = Some((false, "Профиль (v2) экспортирован в JSON.".into()));
        } else {
            let profile = profiles::Profile::import(&path)?;
            let shell_now = shell::ShellSettings::read().ok();
            let preview = profile.preview_diff(current, &self.plans, shell_now);
            self.draft = Some(preview.tuning);
            if let Some(s) = preview.shell_settings {
                self.shell_draft = Some(s);
            }
            if let Some(gp) = preview.game_profile {
                self.game_limit_kib = gp.transfer_limit_kib_s.unwrap_or(0);
            }
            if !preview.monitor_profiles.is_empty() {
                for mp in preview.monitor_profiles {
                    if !self
                        .monitor_store
                        .profiles
                        .iter()
                        .any(|p| p.device_path == mp.device_path)
                    {
                        self.monitor_store.profiles.push(mp);
                    }
                }
                let _ = self.monitor_store.save();
            }
            self.profile_diff = preview.diff_lines;
            self.feedback = Some(if preview.skipped.is_empty() {
                (
                    false,
                    "Профиль загружен в черновик. Разница показана перед записью.".into(),
                )
            } else {
                (
                    true,
                    format!(
                        "Пропущены поля: {}. Остальное в черновике.",
                        preview.skipped.join(", ")
                    ),
                )
            });
        }
        Ok(())
    }

    fn pick_plan(&mut self) {
        let Some(draft) = self.draft else {
            return;
        };
        let choices = self
            .plans
            .iter()
            .map(|plan| (plan.name.as_str(), plan.id == draft.power));
        if let Some(selected) = self.popup_for(Action::PowerPlan, choices) {
            self.draft = Some(Tuning {
                power: self.plans[selected].id,
                ..draft
            });
        }
    }

    fn start_scan(&mut self) {
        if matches!(self.scan, Scan::Working(_)) {
            return;
        }
        match background::spawn(
            "temp-scan",
            system::scan_temp,
            background::notify(self.hwnd as usize, SCAN_DONE, 0),
        ) {
            Ok(receive) => self.scan = Scan::Working(receive),
            Err(error) => self.scan = Scan::Error(error.to_string()),
        }
    }

    fn finished_scan(&mut self) {
        if let Scan::Working(receiver) = &self.scan {
            match receiver.try_recv() {
                Ok(Ok(report)) => self.scan = Scan::Ready(report),
                Ok(Err(error)) => self.scan = Scan::Error(error.to_string()),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.scan = Scan::Error("Сканирование прервано.".into())
                }
                Err(mpsc::TryRecvError::Empty) => return,
            }
            self.update_ui();
        }
    }

    fn command(&mut self, action: Action) {
        use Action::*;
        if !self.enabled(action) {
            return;
        }
        {
            match action {
                Refresh => self.refresh(true),
                SavePerfSnapshot => {
                    let result = profiles::data_dir().and_then(|dir| {
                        std::fs::create_dir_all(&dir)?;
                        let mode = if self.fullscreen {
                            "fullscreen"
                        } else if self.manual_pause {
                            "paused"
                        } else {
                            "active"
                        };
                        system::save_perf_snapshot(
                            &dir.join("perf-metrics.v1.json"),
                            self.cpu.back().copied(),
                            mode,
                        )
                    });
                    self.report(result, "Снимок метрик сохранён в perf-metrics.v1.json.");
                }
                PowerPlan => self.pick_plan(),
                WindowAnimation => {
                    if let Some(draft) = &mut self.draft {
                        draft.animate = !draft.animate;
                    }
                }
                FullDrag => {
                    if let Some(draft) = &mut self.draft {
                        draft.full_drag = !draft.full_drag;
                    }
                }
                Transparency => {
                    if let Some(draft) = &mut self.draft {
                        draft.transparency = draft.transparency.map(|v| !v);
                    }
                }
                RestrainedPreset => {
                    if let Some(draft) = self.draft {
                        self.draft = Some(draft.restrained_ui());
                        self.feedback = Some((
                            false,
                            "Сценарий «Сдержанный интерфейс» подготовлен. Нажмите «Применить»."
                                .into(),
                        ));
                    }
                }
                AutoHide => {
                    if let Some(draft) = &mut self.draft {
                        draft.taskbar_auto_hide = draft.taskbar_auto_hide.map(|value| !value);
                    }
                }
                Apply | AppearanceApply => {
                    let Some((before, after)) = self.tuning.zip(self.draft) else {
                        return;
                    };
                    let result = system::apply(before, after);
                    self.tuning = None;
                    self.draft = None;
                    self.profile_diff.clear();
                    self.read_tuning();
                    self.report(result, "Изменения применены и подтверждены Windows.");
                }
                Undo | AppearanceUndo => {
                    let result = system::undo();
                    self.tuning = None;
                    self.draft = None;
                    self.read_tuning();
                    self.report(result, "Предыдущие настройки восстановлены.");
                }
                VisualSettings => self.link("ms-settings:colors"),
                TaskbarSettings => self.link("ms-settings:taskbar"),
                CursorSettings => self.link("ms-settings:easeofaccess-mousepointer"),
                FontsSettings => self.link("ms-settings:fonts"),
                Activation => self.link("ms-settings:activation"),
                ActivationHelp => self.link(
                    "https://support.microsoft.com/en-us/windows/activation/activate-windows",
                ),
                ExplorerReset | ExplorerPreset | TaskbarReset | TaskbarPreset
                | WindowStyleReset | OptApply | OptUndo | OptTrimRam | OptPresetGaming
                | OptPresetLatency | OptRefreshProcs | OptElevatedGaming | OptUltimatePlan
                | TbApply | TbUndo | TrayAll | TrayNone | MenuAdd | MenuEdit | MenuDelete
                | MenuRestart | MenuScope | MenuPosition | MenuSave | MenuCancel => {
                    if let Err(error) = self.command_fx(action) {
                        self.report(Err(error), "");
                    }
                }
                RemapMonitor => {
                    let unmatched: Vec<String> = self
                        .monitor_store
                        .match_monitors(&self.monitors)
                        .1
                        .into_iter()
                        .map(|p| p.device_path.clone())
                        .collect();
                    if let Some(from_path) = unmatched.first() {
                        let opts: Vec<(String, bool)> = self
                            .monitors
                            .iter()
                            .map(|m| (format!("{} ({}×{})", m.name, m.width, m.height), m.primary))
                            .collect();
                        let iter = opts.iter().map(|(l, b)| (l.as_str(), *b));
                        if let Some(idx) = self.popup_for(action, iter) {
                            self.monitor_store.remap(from_path, &self.monitors[idx]);
                            let res = self.monitor_store.save();
                            self.report(res, "Импортированный профиль сопоставлен с монитором.");
                        }
                    }
                }
                GameModePolicy => {
                    let choices = [
                        ("Пауза загрузок при полноэкранной игре", 0u64),
                        ("Игровой лимит: 2 МиБ/с", 2048),
                        ("Игровой лимит: 5 МиБ/с", 5120),
                    ];
                    let opts = choices
                        .iter()
                        .map(|&(label, val)| (label, val == self.game_limit_kib));
                    if let Some(idx) = self.popup_for(action, opts) {
                        self.game_limit_kib = choices[idx].1;
                        if let Some(job) = &self.tools.download {
                            job.control.set_game_limit_bps(self.game_limit_kib * 1024);
                        }
                    }
                }
                CatalogueGroup => self.pick_catalogue(action),
                Publisher => {
                    let entry = self.catalogue_entry();
                    if entry.installer_kind == catalogue::InstallerKind::WindowsActivation {
                        self.link("ms-settings:activation");
                    } else {
                        self.link(entry.url);
                    }
                }
                Download if let Some(release) = self.catalogue_entry().release() => {
                    self.tools.pending_auto_install = None;
                    if let Err(error) = self.run_release(release) {
                        self.report(Err(error), "");
                    }
                }
                DownloadAndInstall => {
                    if let Some(release) = self.catalogue_entry().release() {
                        self.tools.pending_auto_install =
                            Some((self.catalogue_group, self.catalogue_index));
                        if let Err(error) = self.run_release_stay(release) {
                            self.tools.pending_auto_install = None;
                            self.report(Err(error), "");
                        }
                    }
                }
                CheckGithubUpdate | RefreshIntegrations | ImportManifest | OpenManifestsDir
                | CustomLaunch | CustomOpenConfig | CustomCheckUpdate | JumpToIntegration
                | DpiZapretStart | DpiZapretStop | DpiZapretRestart | DpiGoodbyeStart
                | DpiGoodbyeStop | DpiToggleGameFilter | DpiOpenServiceBat | DpiOpenFolder
                | DpiAddInclude | DpiAddExclude | DpiAddIpset | DpiRollbackLists
                | TgProxyStartStop | TgProxySaveConfig | TgProxyGenSecret
                | TgProxyApplyTelegram | TgProxyOpenFolder | CleanerLaunch | CleanerAutoRun
                | CleanerOpenLog | FileeLaunch | FileeConvert | FileeAddMenu | QuickLookLaunch
                | AgLaunch | AgOpenFolder | ActivationRefresh | ActivationKeyDialog => {
                    if let Err(error) = self.command_integrations(action) {
                        self.report(Err(error), "");
                    }
                }
                Download | Upgrade | InspectPackage | InstallPackage | RepairPackage => {
                    use catalogue::PackageAction as Operation;
                    self.start_package_job(match action {
                        Download => Operation::Download,
                        Upgrade => Operation::Upgrade,
                        InspectPackage => Operation::Inspect,
                        InstallPackage => Operation::Install,
                        RepairPackage => Operation::Repair,
                        _ => unreachable!(),
                    });
                }
                InstallArtifact => {
                    if let Err(error) = self.run_artifact_adapter() {
                        self.report(Err(error), "");
                    }
                }
                PostInstall => {
                    if let Err(error) = self.post_install_menu() {
                        self.report(Err(error), "");
                    }
                }
                BatchRun => {
                    if let Err(error) = self.batch_menu() {
                        self.report(Err(error), "");
                    }
                }
                InstalledApps => self.link("ms-settings:appsfeatures"),
                RunTransfer
                | PauseTransfer
                | CancelTransfer
                | SelectChannel
                | SpeedLimit
                | BenchBefore
                | BenchAfter
                | ConfigureChannel
                | SqmCheck
                | SqmApply
                | SqmRollback
                | TcpEcnToggle
                | TcpEcnUndo
                | AiSave
                | AiCheck
                | AiVaultToggle
                | AiImport
                | AiExport
                | DetectZapret
                | PickTemplate
                | SuggestDraft
                | ExportDraft
                | StrategyDiagConsent
                | ApplyDraft
                | RollbackDraft
                | StrategyEngine
                | GenerateStrategy
                | CopyStrategy
                | SaveStrategyBat
                | DryRunStrategy
                | DnsReview
                | DnsApply
                | DnsRemove
                | DnsAuditBtn
                | DnsBrowserSys
                | ProxyBrowser
                | ProxySocksDns
                | ProxyAuth
                | ProxyProcesses
                | ProxyLaunch
                | ProxyImport
                | ProxyExport
                | ProxyWebRtcToggle
                | ProxyFillTaktVpn
                | VpnInstallCore
                | VpnConnectToggle
                | VpnConnectBest
                | VpnAddConfig
                | VpnImportFile
                | VpnPasteClipboard
                | VpnPingAll
                | VpnMode
                | VpnSavePort
                | VpnAutoPickPort
                | VpnSaveDomains
                | VpnToggleAutoKs
                | VpnToggleBlockStun
                | KsToggleGuard
                | KsPause
                | KsUnpause
                | KsSelfTest
                | KsSaveVpn
                | KsClearVpn
                | KsSaveCustomDomains
                | KsToggleWebRtcUdp
                | KsToggleStrictUdp
                | KsToggleCloudflareCidrs
                | KsAutoFreeze
                | KsSoundAlerts
                | KsShowExternalIp
                | KsFreezeNow
                | KsResumeNow
                | KsResetStats
                | ClaudeRunAudit
                | ClaudeApplyPrivacy
                | ClaudeCopyReport
                | ClaudeRestartAllUnproxied
                | ClaudeRestartViaProxy
                | ClaudeOpenTimeSettings
                | ClaudeOpenRegionSettings
                | ClaudeBindProxy
                | ClaudeUnbindProxy
                | ClaudeLaunchDesktop
                | ClaudeRepairShortcuts
                | ClaudeOpenConfigDir
                | ClaudeToggleMode
                | ClaudeRefreshStatus
                | AiEnvQuickToggle
                | AiEnvPickVpnProfile
                | AiEnvPickService
                | AiSvcToggleEnabled
                | AiSvcToggleAppLock
                | AiSvcToggleAutoFreeze
                | AiSvcToggleChromiumFlags
                | AiSvcSaveConfig
                | AiSvcLaunchProxy
                | AiSvcExportJson
                | AiSvcResetOrDelete
                | AiNewToggleForm
                | AiNewToggleEnable
                | AiNewToggleAppLock
                | AiNewToggleChromiumFlags
                | AiNewCreate
                | AiNewImportJson => {
                    if let Err(error) = self.command_tools(action) {
                        self.report(Err(error), "");
                    }
                }
                PreviewCursor => {
                    if let Err(error) = self.preview_cursor() {
                        self.report(Err(error), "");
                    }
                }
                UndoCursor => {
                    let result = input_style::restore_cursors();
                    if result.is_ok() {
                        self.cursor_preview = false;
                    }
                    self.report(result, "Схема указателей Windows восстановлена.");
                }
                PickFont => {
                    if let Err(error) = self.pick_font() {
                        self.report(Err(error), "");
                    }
                }
                UndoFont => {
                    let result = input_style::undo_font();
                    self.read_font();
                    self.report(result, "Классические шрифты Windows восстановлены.");
                }
                ImportProfile | ExportProfile => {
                    if let Err(error) = self.profile_file(action == ExportProfile) {
                        self.report(Err(error), "");
                    }
                }
                GamePause => {
                    self.manual_pause = !self.manual_pause;
                    self.timer();
                    self.network_timer();
                    if let Some(job) = &self.tools.download {
                        job.control.game(self.fullscreen || self.manual_pause);
                    }
                    self.feedback = Some((
                        false,
                        if self.manual_pause {
                            "Замеры ресурсов приостановлены."
                        } else {
                            "Ручная пауза снята."
                        }
                        .into(),
                    ));
                }
                Scan => self.start_scan(),
                StorageCopyPrompt => {
                    chrome::set_clipboard(system::AGENT_CLEANUP_PROMPT);
                    self.feedback = Some((
                        false,
                        "Промпт для ИИ-агента скопирован в буфер обмена.".into(),
                    ));
                }
                StorageSavePrompt => match profiles::pick_prompt_txt(self.hwnd) {
                    Ok(Some(path)) => {
                        match profiles::write_atomic(&path, system::AGENT_CLEANUP_PROMPT.as_bytes())
                        {
                            Ok(()) => {
                                self.feedback =
                                    Some((false, format!("Промпт сохранён: {}", path.display())));
                            }
                            Err(error) => self.feedback = Some((true, error.to_string())),
                        }
                    }
                    Ok(None) => {}
                    Err(error) => self.feedback = Some((true, error.to_string())),
                },
                Cleanup => self.link("ms-settings:storagerecommendations"),
                StorageSense => self.link("ms-settings:storagepolicies"),
                StartupSettings => self.link("ms-settings:startupapps"),
                Previous => self.startup_page = self.startup_page.saturating_sub(1),
                Next => self.startup_page += 1,
            }
        }
        self.update_ui();
    }

    fn report(&mut self, result: io::Result<()>, success: &str) {
        self.feedback = Some(match result {
            Ok(()) => (false, success.into()),
            Err(error) => (true, error.to_string()),
        });
    }

    fn link(&mut self, uri: &str) {
        self.report(
            system::open_settings(self.hwnd, uri),
            if uri.starts_with("https://") {
                "Запрошено открытие страницы в браузере."
            } else {
                "Запрошено открытие параметров Windows."
            },
        );
    }
}

impl Drop for App {
    fn drop(&mut self) {
        // Окна Проводника и панель обязаны вернуться в исходное состояние.
        self.engine.restore_all();
        self.win_styler.restore_all();
        self.wheel_volume.set_enabled(false);
        self.high_res_timer.set_enabled(false);
        self.tools.vpn.local_runner.stop();
        if self.tools.ks.state.vpn_managed_running
            && let Ok(data_dir) = profiles::data_dir()
        {
            let _ = crate::killswitch::send_command(
                &data_dir,
                crate::killswitch::Command::VpnStop,
                Duration::from_millis(1500),
            );
        }
        if self.hotkey_registered && !self.hwnd.is_null() {
            unsafe { UnregisterHotKey(self.hwnd, HOTKEY_TOPMOST) };
            self.hotkey_registered = false;
        }
        self.tray_remove();
        if let Some(job) = &self.tools.download {
            job.control.cancel();
        }
        if self.cursor_preview {
            let _ = input_style::restore_cursors();
        }
        FOREGROUND_NOTIFY.store(0, Ordering::Relaxed);
        if !self.game_hook.is_null() {
            unsafe { UnhookWinEvent(self.game_hook) };
        }
    }
}

unsafe extern "system" fn foreground_event(
    _: HWINEVENTHOOK,
    _: u32,
    _: HWND,
    _: i32,
    _: i32,
    _: u32,
    _: u32,
) {
    let hwnd = FOREGROUND_NOTIFY.load(Ordering::Relaxed) as HWND;
    if !hwnd.is_null() {
        unsafe { PostMessageW(hwnd, FOREGROUND_CHANGED, 0, 0) };
    }
}

struct RunLock(HANDLE);

impl Drop for RunLock {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

/// Имя замка единственного экземпляра. В отладочной сборке переменная `TAKT_INSTANCE`
/// даёт тестовому экземпляру своё имя, чтобы он работал рядом с обычным Тактом.
fn instance_lock_name() -> Vec<u16> {
    let mut name = String::from("Local\\Takt.SystemStudio");
    if cfg!(debug_assertions)
        && let Ok(suffix) = std::env::var("TAKT_INSTANCE")
        && !suffix.is_empty()
    {
        name.push('.');
        name.push_str(&suffix);
    }
    system::wide(name)
}

/// Диалоги и TrackPopupMenu запускают вложенный цикл сообщений, пока основной
/// обработчик ещё держит &mut App. Сохраняем только сигналы без указателей.
struct WindowState {
    app: RefCell<App>,
    pending: RefCell<Vec<(u32, WPARAM)>>,
}

impl WindowState {
    fn borrow_for(&self, message: u32, index: WPARAM) -> Option<std::cell::RefMut<'_, App>> {
        if let Ok(app) = self.app.try_borrow_mut() {
            return Some(app);
        }
        let key = match message {
            work::WORK_DONE if (1..=work::LAST_JOB).contains(&index) => (message, index),
            CATALOGUE_DONE
            | SCAN_DONE
            | bg::MSG_APP_BG
            | backdrop::MSG_JOB
            | backdrop::MSG_FOLLOW
            | FOREGROUND_CHANGED
            | SHOW_REQUEST => (message, 0),
            _ => return None,
        };
        let mut pending = self.pending.borrow_mut();
        if !pending.contains(&key) {
            pending.push(key);
        }
        None
    }

    fn deliver_pending(&self, hwnd: HWND) {
        let pending = std::mem::take(&mut *self.pending.borrow_mut());
        for (message, index) in pending {
            // Цикл окна уже вернул управление. Канал заново проверяется
            // через try_recv, даже если сообщение к этому моменту устарело.
            unsafe { SendMessageW(hwnd, message, index, 0) };
        }
    }
}

pub(super) fn run() -> io::Result<()> {
    unsafe {
        let class = w!("TaktSystemStudio");
        let lock_name = instance_lock_name();
        let handle = CreateMutexW(null(), 0, lock_name.as_ptr());
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let already_running = GetLastError() == ERROR_ALREADY_EXISTS;
        let _lock = RunLock(handle);
        if already_running {
            // Такт уже работает (возможно, свёрнут в трей): показываем его окно.
            let existing = FindWindowW(class, null());
            if !existing.is_null() && !effects::background_requested() {
                PostMessageW(existing, SHOW_REQUEST, 0, 0);
            }
            return Ok(());
        }

        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let title = w!("Такт");
        let instance = GetModuleHandleW(null());
        let window_class = WNDCLASSW {
            style: CS_DBLCLKS,
            hInstance: instance,
            lpszClassName: class,
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            hIcon: LoadIconW(null_mut(), IDI_APPLICATION),
            lpfnWndProc: Some(window_message),
            ..zeroed()
        };
        if RegisterClassW(&window_class) == 0 {
            return Err(io::Error::last_os_error());
        }
        let dpi = GetDpiForSystem().max(96);
        let mut bounds = RECT {
            left: 0,
            top: 0,
            right: START_W * dpi as i32 / 96,
            bottom: START_H * dpi as i32 / 96,
        };
        AdjustWindowRectExForDpi(&mut bounds, STYLE, 0, WS_EX_APPWINDOW, dpi);
        let state = WindowState {
            app: RefCell::new(App::new(dpi)?),
            pending: RefCell::default(),
        };
        let hwnd = CreateWindowExW(
            WS_EX_APPWINDOW,
            class,
            title,
            STYLE,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            bounds.right - bounds.left,
            START_H * dpi as i32 / 96 + frame_thickness(dpi),
            null_mut(),
            null_mut(),
            instance,
            (&state as *const WindowState).cast(),
        );
        if hwnd.is_null() {
            return Err(io::Error::last_os_error());
        }
        if let Err(error) = state.app.borrow_mut().init(hwnd) {
            DestroyWindow(hwnd);
            return Err(error);
        }
        if effects::background_requested() {
            state.app.borrow_mut().start_in_tray();
        } else {
            ShowWindow(hwnd, SW_SHOWNORMAL);
            UpdateWindow(hwnd);
        }
        let mut message = MSG::default();
        loop {
            state.deliver_pending(hwnd);
            match GetMessageW(&mut message, null_mut(), 0, 0) {
                -1 => {
                    let error = io::Error::last_os_error();
                    DestroyWindow(hwnd);
                    return Err(error);
                }
                0 => return state.app.borrow_mut().flush_effects(),
                _ => {
                    TranslateMessage(&message);
                    DispatchMessageW(&message);
                }
            }
        }
    }
}

fn lparam_point(lparam: LPARAM) -> (i32, i32) {
    (lparam as i16 as i32, (lparam >> 16) as i16 as i32)
}

/// Толщина рамки изменения размера сверху, в пикселях.
fn frame_thickness(dpi: u32) -> i32 {
    unsafe {
        GetSystemMetricsForDpi(SM_CYFRAME, dpi) + GetSystemMetricsForDpi(SM_CXPADDEDBORDER, dpi)
    }
}

unsafe extern "system" fn window_message(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    unsafe {
        match message {
            WM_NCCREATE => {
                let create = &*(lparam as *const CREATESTRUCTW);
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, create.lpCreateParams as isize);
            }
            WM_NCCALCSIZE if wparam != 0 => {
                // Строка заголовка своя: верх клиентской области совпадает с верхом окна,
                // боковые и нижняя рамки остаются системными.
                let params = &mut *(lparam as *mut NCCALCSIZE_PARAMS);
                let top = params.rgrc[0].top;
                let result = DefWindowProcW(hwnd, message, wparam, lparam);
                params.rgrc[0].top = top;
                if IsZoomed(hwnd) != 0 {
                    params.rgrc[0].top += frame_thickness(GetDpiForWindow(hwnd).max(96));
                }
                return result;
            }
            WM_DESTROY => {
                KillTimer(hwnd, TIMER);
                KillTimer(hwnd, work::DOWNLOAD_TIMER);
                KillTimer(hwnd, work::NETWORK_TIMER);
                KillTimer(hwnd, work::KILLSWITCH_TIMER);
                KillTimer(hwnd, EFFECTS_TIMER);
                KillTimer(hwnd, ANIMATION_TIMER);
                KillTimer(hwnd, CARET_TIMER);
                KillTimer(hwnd, FRAME_TIMER);
                KillTimer(hwnd, APP_BG_TIMER);
                KillTimer(hwnd, EFFECTS_SAVE_TIMER);
                KillTimer(hwnd, STARTUP_TIMER);
                KillTimer(hwnd, RENDER_RETRY);
                KillTimer(hwnd, EFFECTS_PREVIEW_TIMER);
                PostQuitMessage(0);
                return 0;
            }
            WM_ERASEBKGND => return 1,
            WM_GETMINMAXINFO => {
                let dpi = GetDpiForWindow(hwnd).max(96);
                let frame = frame_thickness(dpi);
                let mut area = RECT {
                    left: 0,
                    top: 0,
                    right: MIN_WIDTH * dpi as i32 / 96,
                    bottom: MIN_HEIGHT * dpi as i32 / 96,
                };
                AdjustWindowRectExForDpi(&mut area, STYLE, 0, WS_EX_APPWINDOW, dpi);
                let info = &mut *(lparam as *mut MINMAXINFO);
                info.ptMinTrackSize = POINT {
                    x: area.right - area.left,
                    y: MIN_HEIGHT * dpi as i32 / 96 + frame,
                };
                let monitor = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
                let mut mi: MONITORINFO = zeroed();
                mi.cbSize = size_of::<MONITORINFO>() as u32;
                if GetMonitorInfoW(monitor, &mut mi) != 0 {
                    let work = mi.rcWork;
                    let mon = mi.rcMonitor;
                    info.ptMaxPosition = POINT {
                        x: work.left - mon.left - frame,
                        y: work.top - mon.top - frame,
                    };
                    info.ptMaxSize = POINT {
                        x: (work.right - work.left) + frame * 2,
                        y: (work.bottom - work.top) + frame * 2,
                    };
                }
                return 0;
            }
            WM_DPICHANGED => {
                let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const WindowState;
                if let Some(state) = ptr.as_ref()
                    && let Ok(mut app) = state.app.try_borrow_mut()
                {
                    app.dpi = (wparam as u32 & 0xffff).max(96);
                }
                let area = &*(lparam as *const RECT);
                SetWindowPos(
                    hwnd,
                    null_mut(),
                    area.left,
                    area.top,
                    area.right - area.left,
                    area.bottom - area.top,
                    SWP_NOZORDER | SWP_NOACTIVATE,
                );
                return 0;
            }
            _ => {}
        }
        // SAFETY: run хранит WindowState по стабильному адресу до завершения
        // цикла окна. Вложенным вызовам нельзя выдавать вторую ссылку &mut App.
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const WindowState;
        if let Some(state) = ptr.as_ref()
            && let Some(mut app) = state.borrow_for(message, wparam)
            && !app.hwnd.is_null()
        {
            match message {
                WM_NCHITTEST => {
                    let hit = DefWindowProcW(hwnd, message, wparam, lparam);
                    if hit != HTCLIENT as isize {
                        return hit;
                    }
                    let (sx, sy) = lparam_point(lparam);
                    let mut point = POINT { x: sx, y: sy };
                    ScreenToClient(hwnd, &mut point);
                    let frame = frame_thickness(app.dpi);
                    if IsZoomed(hwnd) == 0 && point.y < frame {
                        let mut rect = RECT::default();
                        GetClientRect(hwnd, &mut rect);
                        return if point.x < frame * 2 {
                            HTTOPLEFT as isize
                        } else if point.x > rect.right - frame * 2 {
                            HTTOPRIGHT as isize
                        } else {
                            HTTOP as isize
                        };
                    }
                    let (dx, dy) = (app.dip(point.x), app.dip(point.y));
                    if app.scene.max_btn.contains(dx, dy) {
                        return HTMAXBUTTON as isize;
                    }
                    if app.is_caption(dx, dy) {
                        return HTCAPTION as isize;
                    }
                    return HTCLIENT as isize;
                }
                WM_NCMOUSEMOVE => {
                    if wparam as u32 == HTMAXBUTTON {
                        let mut event = TRACKMOUSEEVENT {
                            cbSize: size_of::<TRACKMOUSEEVENT>() as u32,
                            dwFlags: TME_NONCLIENT | TME_LEAVE,
                            hwndTrack: hwnd,
                            dwHoverTime: 0,
                        };
                        TrackMouseEvent(&mut event);
                        if app.ui.hover != Some(kit::Target::WinMax) {
                            app.ui.hover = Some(kit::Target::WinMax);
                            app.invalidate();
                        }
                        return 0;
                    }
                    if app.ui.hover == Some(kit::Target::WinMax) {
                        app.ui.hover = None;
                        app.invalidate();
                    }
                }
                WM_NCMOUSELEAVE => {
                    if app.ui.hover == Some(kit::Target::WinMax)
                        || app.ui.press == Some(kit::Target::WinMax)
                    {
                        if app.ui.hover == Some(kit::Target::WinMax) {
                            app.ui.hover = None;
                        }
                        if app.ui.press == Some(kit::Target::WinMax) {
                            app.ui.press = None;
                        }
                        app.invalidate();
                    }
                    return 0;
                }
                WM_NCLBUTTONDOWN if wparam as u32 == HTMAXBUTTON => {
                    app.ui.press = Some(kit::Target::WinMax);
                    app.ui.hover = Some(kit::Target::WinMax);
                    app.invalidate();
                    return 0;
                }
                WM_NCLBUTTONUP if wparam as u32 == HTMAXBUTTON => {
                    if app.ui.press.take() == Some(kit::Target::WinMax) {
                        app.activate(kit::Target::WinMax);
                    }
                    app.invalidate();
                    return 0;
                }
                WM_PAINT => {
                    app.paint();
                    return 0;
                }
                WM_SETCURSOR if (lparam & 0xffff) as u32 == HTCLIENT => {
                    let cursor = if app.cursor_is_text() {
                        IDC_IBEAM
                    } else {
                        IDC_ARROW
                    };
                    SetCursor(LoadCursorW(null_mut(), cursor));
                    return 1;
                }
                WM_MOUSEMOVE => {
                    let mut event = TRACKMOUSEEVENT {
                        cbSize: size_of::<TRACKMOUSEEVENT>() as u32,
                        dwFlags: TME_LEAVE,
                        hwndTrack: hwnd,
                        dwHoverTime: 0,
                    };
                    TrackMouseEvent(&mut event);
                    let (x, y) = lparam_point(lparam);
                    let (x, y) = (app.dip(x), app.dip(y));
                    app.mouse_move(x, y);
                    return 0;
                }
                WM_MOUSELEAVE => {
                    app.mouse_leave();
                    return 0;
                }
                WM_LBUTTONDOWN | WM_LBUTTONDBLCLK => {
                    let (x, y) = lparam_point(lparam);
                    let (x, y) = (app.dip(x), app.dip(y));
                    app.mouse_down(x, y, message == WM_LBUTTONDBLCLK);
                    return 0;
                }
                WM_LBUTTONUP => {
                    let (x, y) = lparam_point(lparam);
                    let (x, y) = (app.dip(x), app.dip(y));
                    app.mouse_up(x, y);
                    return 0;
                }
                WM_CAPTURECHANGED => {
                    app.lost_capture();
                    return 0;
                }
                WM_XBUTTONUP => {
                    if (wparam >> 16) as u16 == 1 {
                        app.activate(kit::Target::Back);
                    }
                    return 1;
                }
                WM_MOUSEWHEEL => {
                    app.wheel((wparam >> 16) as i16 as i32);
                    return 0;
                }
                WM_KEYDOWN | WM_SYSKEYDOWN => {
                    if app.key_down(wparam as u16) {
                        return 0;
                    }
                }
                WM_CHAR => {
                    app.char_input(wparam as u16);
                    return 0;
                }
                WM_SYSCOMMAND if (wparam & 0xFFF0) == SC_MINIMIZE as usize => {
                    app.opaque_preview = true;
                    InvalidateRect(hwnd, null(), 0);
                    app.paint();
                }
                WM_NCACTIVATE => {
                    let activating = wparam != 0;
                    app.active = activating;
                    if !app.style.keep_inactive && app.style.transparency > 0 {
                        theme::apply_transparency(hwnd, &app.style, &app.tokens, app.active);
                    }
                    app.invalidate();
                    if !activating
                        && app.style.keep_inactive
                        && !app.tokens.high_contrast
                        && IsIconic(hwnd) == 0
                    {
                        return DefWindowProcW(hwnd, message, 1, lparam);
                    }
                }
                WM_ACTIVATE => {
                    app.active = (wparam & 0xffff) != 0;
                    app.caret_timer();
                    if app.active && app.opaque_preview && IsIconic(hwnd) == 0 {
                        app.opaque_preview = false;
                    }
                    if !app.style.keep_inactive && app.style.transparency > 0 {
                        theme::apply_transparency(hwnd, &app.style, &app.tokens, app.active);
                    }
                    app.invalidate();
                }
                WM_SIZE => {
                    app.maximized = IsZoomed(hwnd) != 0;
                    app.sync_view_timers();
                    if wparam as u32 == SIZE_MINIMIZED {
                        app.opaque_preview = true;
                    } else {
                        if app.opaque_preview {
                            app.opaque_preview = false;
                        }
                        app.invalidate();
                    }
                    return 0;
                }
                WM_TIMER if wparam == TIMER => {
                    if !app.running_timer {
                        return 0;
                    }
                    app.sample();
                    app.invalidate();
                    return 0;
                }
                WM_TIMER if wparam == CARET_TIMER => {
                    if app.active && app.visible() {
                        app.ui.caret_on = !app.ui.caret_on;
                        app.invalidate();
                    }
                    return 0;
                }
                WM_TIMER if wparam == FRAME_TIMER => {
                    if app.frame_timer {
                        app.invalidate();
                    }
                    return 0;
                }
                WM_TIMER if wparam == RENDER_RETRY => {
                    KillTimer(hwnd, RENDER_RETRY);
                    if app.render_retry_ms != 0 && app.visible() {
                        app.invalidate();
                    }
                    return 0;
                }
                WM_TIMER if wparam == work::DOWNLOAD_TIMER => {
                    app.invalidate();
                    return 0;
                }
                WM_TIMER if wparam == work::NETWORK_TIMER => {
                    if app.page == Page::Network && app.sampling_active() {
                        app.refresh_network();
                    }
                    return 0;
                }
                WM_TIMER if wparam == work::KILLSWITCH_TIMER => {
                    app.poll_killswitch_tick();
                    return 0;
                }
                WM_CLOSE => {
                    if app.hide_to_tray_on_close() {
                        return 0;
                    }
                }
                TRAY_MSG => {
                    app.tray_message((lparam & 0xffff) as u32);
                    return 0;
                }
                SHOW_REQUEST => {
                    app.show_window();
                    return 0;
                }
                WM_TIMER if wparam == EFFECTS_TIMER => {
                    if app.effects_interval != 0 {
                        app.effects_tick();
                    }
                    return 0;
                }
                WM_TIMER if wparam == EFFECTS_PREVIEW_TIMER => {
                    KillTimer(hwnd, EFFECTS_PREVIEW_TIMER);
                    if std::mem::take(&mut app.effects_preview_pending) {
                        app.sync_shell_effects(true);
                    }
                    return 0;
                }
                WM_TIMER if wparam == ANIMATION_TIMER => {
                    if app.animation_running {
                        app.backdrop_message(0);
                    }
                    return 0;
                }
                WM_TIMER if wparam == APP_BG_TIMER => {
                    if !app.app_bg_timer_on || !app.visible() {
                        return 0;
                    }
                    if let Some(delay) = app.app_bg.advance() {
                        SetTimer(hwnd, APP_BG_TIMER, delay, None);
                        app.invalidate();
                    } else {
                        app.app_bg_timer();
                    }
                    return 0;
                }
                WM_TIMER if wparam == STARTUP_TIMER => {
                    app.complete_startup();
                    return 0;
                }
                WM_TIMER if wparam == EFFECTS_SAVE_TIMER => {
                    app.work_finished(work::EFFECTS_WRITE);
                    if app.effects_writer.is_none() {
                        KillTimer(hwnd, EFFECTS_SAVE_TIMER);
                        app.save_effects_async();
                    }
                    return 0;
                }
                bg::MSG_APP_BG => {
                    {
                        let App { app_bg, style, .. } = &mut *app;
                        app_bg.poll(&style.background, hwnd);
                    }
                    app.app_bg_timer();
                    app.invalidate();
                    return 0;
                }
                backdrop::MSG_FOLLOW | backdrop::MSG_JOB => {
                    app.backdrop_message(message);
                    return 0;
                }
                WM_HOTKEY if wparam as i32 == HOTKEY_TOPMOST => {
                    if let Some((title, pinned)) = app.win_styler.toggle_foreground_topmost(hwnd) {
                        app.feedback = Some((
                            false,
                            if pinned {
                                format!("Окно «{title}» закреплено поверх всех (Ctrl+Alt+T).")
                            } else {
                                format!("Окно «{title}» откреплено.")
                            },
                        ));
                        app.invalidate();
                    }
                    return 0;
                }
                _ if message != 0 && message == TASKBAR_CREATED.load(Ordering::Relaxed) => {
                    // Проводник перезапустился: сбрасываем устаревшие хэндлы и ждём XAML-инициализации.
                    app.tray_recreate();
                    app.engine.on_explorer_restart(1200);
                    app.effects_timer();
                    app.effects_tick();
                    return 0;
                }
                WM_SYSCOLORCHANGE
                | WM_THEMECHANGED
                | WM_SETTINGCHANGE
                | WM_DWMCOLORIZATIONCOLORCHANGED => {
                    let tokens = theme::Tokens::resolve(&app.style, app.backdrop_ok);
                    if tokens != app.tokens {
                        app.apply_style();
                    }
                }
                WM_POWERBROADCAST if wparam as u32 == PBT_APMPOWERSTATUSCHANGE => {
                    let tokens = theme::Tokens::resolve(&app.style, app.backdrop_ok);
                    if tokens != app.tokens {
                        app.apply_style();
                    }
                }
                SCAN_DONE => {
                    app.finished_scan();
                    return 0;
                }
                CATALOGUE_DONE => {
                    app.finish_package_job();
                    return 0;
                }
                work::WORK_DONE => {
                    app.work_finished(wparam);
                    return 0;
                }
                FOREGROUND_CHANGED => {
                    let fullscreen = shell::foreground_fullscreen(hwnd);
                    let fullscreen_changed = app.fullscreen != fullscreen;
                    if fullscreen_changed {
                        app.fullscreen = fullscreen;
                        if let Some(job) = &app.tools.download {
                            job.control.game(fullscreen || app.manual_pause);
                        }
                        app.sync_view_timers();
                        app.effects_timer();
                        app.animation_timer();
                        app.invalidate();
                    }
                    // Смена активного окна сразу меняет прозрачность активных и неактивных окон.
                    if !app.fullscreen {
                        let needs_effects = app.effects.explorer.enabled
                            || app.effects.explorer.background.enabled
                            || app.effects.taskbar.enabled
                            || app.effects.taskbar.background.enabled;
                        let throttled_ok = fullscreen_changed
                            || app
                                .last_fg_tick
                                .is_none_or(|t| t.elapsed() >= Duration::from_millis(80));
                        if (needs_effects || (fullscreen_changed && app.effects.active()))
                            && throttled_ok
                        {
                            app.last_fg_tick = Some(Instant::now());
                            app.effects_tick();
                        } else if app.win_style.enabled
                            && (app.win_style.has_visual_rules()
                                || app.win_styler.styled_count() > 0)
                            && throttled_ok
                        {
                            app.last_fg_tick = Some(Instant::now());
                            let App {
                                win_styler,
                                win_style,
                                ..
                            } = &mut *app;
                            win_styler.tick(win_style, hwnd);
                        }
                    }
                    return 0;
                }
                WM_DISPLAYCHANGE if app.page == Page::Appearance => {
                    app.read_monitors();
                    app.sync_global_hooks();
                    app.invalidate();
                }
                _ => {}
            }
        }
        DefWindowProcW(hwnd, message, wparam, lparam)
    }
}

impl App {
    fn paint(&mut self) {
        let mut paint: PAINTSTRUCT = unsafe { zeroed() };
        unsafe { BeginPaint(self.hwnd, &mut paint) };
        let (w, h) = self.client();
        if w > 0 && h > 0 {
            let (wd, hd) = (self.dip(w), self.dip(h));
            let mut scene = self.build_scene(wd, hd);
            let max = (scene.content_h - scene.view.h).max(0.0);
            if self.ui.scroll > max {
                self.ui.scroll = max;
                scene = self.build_scene(wd, hd);
            }
            let needs_opaque = self.opaque_preview
                || (!self.tokens.solid
                    && !self.tokens.high_contrast
                    && !self.active
                    && !self.style.keep_inactive);
            let clear = if needs_opaque {
                self.tokens.window
            } else {
                self.tokens.clear_for(&self.style, self.active)
            };
            let solid_translucent = self.tokens.solid
                && !self.tokens.high_contrast
                && self.style.transparency > 0
                && (self.active || self.style.keep_inactive);
            let trans_scale = if solid_translucent {
                1.0 - f32::from(self.style.transparency.min(theme::Style::MAX_TRANSPARENCY)) / 100.0
            } else {
                1.0
            };
            let underlay = solid_translucent.then(|| self.tokens.window.fade(trans_scale));
            let bg_draw = (!self.tokens.high_contrast && self.style.background.enabled)
                .then(|| {
                    self.app_bg.current(
                        self.style.background.fit,
                        (f32::from(self.style.background.opacity) / 100.0) * trans_scale,
                    )
                })
                .flatten();
            let dim = (!self.tokens.high_contrast && self.style.background.dim > 0).then(|| {
                gfx::Color::hex(self.style.background.dim_color)
                    .fade((f32::from(self.style.background.dim) / 100.0) * trans_scale)
            });
            let drawn = self.gfx.render(
                self.hwnd as isize,
                self.dpi,
                (w as u32, h as u32),
                clear,
                underlay,
                bg_draw,
                dim,
                &scene.items,
            );
            if self.scene.ledger != scene.ledger {
                let indexed = |target| {
                    matches!(
                        target,
                        kit::Target::Undo(_) | kit::Target::UndoAll | kit::Target::LedgerPage(_)
                    )
                };
                if self.ui.press.is_some_and(indexed) {
                    self.ui.press = None;
                }
                if self.ui.focus.is_some_and(indexed) {
                    self.ui.focus = None;
                }
            }
            self.scene = scene;
            if drawn {
                if self.render_retry_ms != 0 {
                    unsafe { KillTimer(self.hwnd, RENDER_RETRY) };
                    self.render_retry_ms = 0;
                }
            } else {
                // Не ставим WM_PAINT в бесконечный цикл при потере устройства.
                self.render_retry_ms = (self.render_retry_ms * 2).clamp(50, 2000);
                unsafe { SetTimer(self.hwnd, RENDER_RETRY, self.render_retry_ms, None) };
            }
        }
        unsafe { EndPaint(self.hwnd, &paint) };
        let live = self.ui.anim.take_live()
            && self.render_retry_ms == 0
            && !self.fullscreen
            && self.visible();
        self.set_frame_timer(live);
    }

    fn set_frame_timer(&mut self, live: bool) {
        if live != self.frame_timer {
            if live {
                self.frame_timer = unsafe { SetTimer(self.hwnd, FRAME_TIMER, 16, None) } != 0;
            } else {
                unsafe { KillTimer(self.hwnd, FRAME_TIMER) };
                self.frame_timer = false;
            }
        }
    }

    /// Каретка мигает, пока фокус в поле ввода.
    fn caret_timer(&mut self) {
        let text = matches!(
            self.ui.focus,
            Some(kit::Target::Search | kit::Target::Field(_))
        );
        unsafe {
            if text && self.active && !self.fullscreen && self.visible() {
                SetTimer(
                    self.hwnd,
                    CARET_TIMER,
                    GetCaretBlinkTime().clamp(300, 1200),
                    None,
                );
            } else if !self.hwnd.is_null() {
                KillTimer(self.hwnd, CARET_TIMER);
            }
        }
        self.ui.caret_on = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_input_edits_by_characters_and_words() {
        let mut input = kit::TextInput::default();
        input.insert("привет мир");
        assert_eq!(input.caret, "привет мир".len());
        input.key(VK_BACK, false, true);
        assert_eq!(input.text, "привет ");
        input.key(VK_LEFT, false, false);
        input.insert("!");
        assert_eq!(input.text, "привет! ");
        input.select_all();
        input.insert("x");
        assert_eq!(input.text, "x");
    }

    #[test]
    fn every_page_belongs_to_a_section() {
        for page in Page::ALL {
            let info = chrome::info(page);
            assert!(!info.title.is_empty());
            let section = chrome::section(page);
            assert!(
                chrome::SECTIONS.iter().any(|(p, ..)| *p == section)
                    || section == Page::Personalize,
                "{page:?}"
            );
        }
    }

    #[test]
    fn explorer_palette_shows_transparency_and_obeys_surface_modes() -> io::Result<()> {
        use fx::id::*;
        let mut app = App::new(96)?;
        app.effects.explorer = effects::ExplorerFx::default();
        let rows = app.rows_explorer();
        let palette = EX_HOVER_COLOR..=EX_COLUMNS_TRANSPARENCY;
        assert_eq!(
            rows.iter()
                .filter(|r| palette.contains(&r.id) && !r.enabled)
                .count(),
            8
        );
        let fx = &mut app.effects.explorer;
        fx.dll_enhance = true;
        fx.hover.opacity = 7;
        fx.selection.color = 0x123456;
        fx.header_style = effects::ExplorerHeaderStyle::Transparent;
        fx.command_bar = effects::ExplorerCommandBar::System;
        let rows = app.rows_explorer();
        let row = |id| rows.iter().find(|r| r.id == id).unwrap();
        assert!(matches!(
            row(EX_HOVER_TRANSPARENCY).kind,
            rows::Kind::Slider { value: 93, .. }
        ));
        assert_eq!(row(EX_SELECTION_COLOR).kind, rows::Kind::Color(0x123456));
        assert!(row(EX_HOVER_COLOR).enabled && row(EX_SELECTION_TRANSPARENCY).enabled);
        assert!(!row(EX_COLUMNS_COLOR).enabled && !row(EX_COMMANDS_TRANSPARENCY).enabled);
        Ok(())
    }

    #[test]
    fn fluent_layout_keeps_controls_inside_the_window() -> io::Result<()> {
        let mut app = App::new(96)?;
        app.ui.history.push(Page::Overview);
        app.style = theme::Style::default();
        for density in theme::Density::ALL {
            app.style.density = *density;
            app.tokens = theme::Tokens::resolve(&app.style, true);
            for width in [500.0, 800.0, 1008.0, 1200.0] {
                for page in Page::ALL {
                    app.page = page;
                    let scene = app.build_scene(width, 480.0);
                    for (target, rect) in &scene.focus[scene.scroll_focus.clone()] {
                        assert!(
                            rect.x >= scene.view.x && rect.r() <= width + 0.1,
                            "{page:?}, {density:?}, {width} DIP: {target:?} at {rect:?}"
                        );
                    }
                }
            }
        }
        Ok(())
    }

    #[test]
    fn navigation_overlay_owns_pointer_and_keyboard_input() -> io::Result<()> {
        use kit::Target;
        let mut app = App::new(96)?;
        app.style = theme::Style::default();
        app.page = Page::Personalize;
        let closed = app.build_scene(500.0, 600.0);
        assert!(!closed.scroll_focus.is_empty());
        app.ui.nav_open = true;
        let open = app.build_scene(500.0, 600.0);
        assert!(open.scroll_focus.is_empty());
        assert!(open.rect_of(Target::Search).is_some());
        assert!(open.hits.iter().all(|hit| {
            matches!(
                hit.target,
                Target::NavToggle
                    | Target::Nav(_)
                    | Target::Search
                    | Target::WinMin
                    | Target::WinMax
                    | Target::WinClose
            )
        }));
        Ok(())
    }

    #[test]
    fn personalize_page_exposes_background_and_inactive_transparency_controls() -> io::Result<()> {
        use kit::Target;
        let mut app = App::new(96)?;
        app.style = theme::Style::default();
        app.page = Page::Personalize;
        let rows = app.rows_personalize();
        assert!(rows.iter().any(|r| r.title.contains("неактивно")));
        assert!(rows.iter().any(|r| r.title.contains("Прозрачность окна")));
        assert!(rows.iter().any(|r| r.title.contains("Затемнение")));
        assert!(rows.iter().any(|r| r.title.contains("Фоновое изображение")));
        assert!(rows.iter().any(|r| r.title.contains("Размытие")));
        let scene = app.build_scene(1200.0, 900.0);
        assert!(scene.hits.iter().any(|h| h.target == Target::WinMin));
        assert!(scene.hits.iter().any(|h| h.target == Target::WinMax));
        assert!(scene.hits.iter().any(|h| h.target == Target::WinClose));
        assert!(!scene.max_btn.is_empty());
        Ok(())
    }

    #[test]
    fn disabled_controls_are_skipped_and_search_results_get_focus() -> io::Result<()> {
        use kit::Target;
        let mut app = App::new(96)?;
        app.style = theme::Style::default();
        app.page = Page::ExplorerFx;
        let disabled = app
            .rows_explorer()
            .into_iter()
            .find(|row| !row.enabled && matches!(row.kind, rows::Kind::Slider { .. }))
            .expect("opacity has a dependency on the main switch");
        let scene = app.build_scene(1200.0, 780.0);
        assert!(scene.rect_of(Target::Slide(disabled.id)).is_none());
        assert!(scene.rect_of(Target::Back).is_none());
        app.ui.search.set("проводник");
        app.ui.focus = Some(Target::Search);
        app.scene = app.build_scene(1200.0, 780.0);
        app.key_down(VK_DOWN);
        assert_eq!(app.ui.focus, Some(Target::SearchHit(0)));
        let scene = app.build_scene(1200.0, 780.0);
        assert!(scene.rect_of(Target::SearchHit(0)).is_some());
        Ok(())
    }

    #[test]
    fn overview_rolls_back_one_menu_command_and_can_restore_it() -> io::Result<()> {
        use crate::{menu, reg};
        use windows_sys::Win32::System::Registry::HKEY_CURRENT_USER;

        let root = format!(r"Software\TaktTests\Overview-{}", std::process::id());
        let result = (|| {
            let mut app = App::new(96)?;
            app.menu_hive = menu::Hive::isolated(&root);
            let mut first = menu::Command::blank("item1".into());
            first.label = "Открыть заметку".into();
            first.command = "notepad.exe".into();
            let mut second = first.clone();
            second.id = "item2".into();
            second.label = "Открыть черновик".into();
            menu::save_command(&app.menu_hive, &first)?;
            menu::save_command(&app.menu_hive, &second)?;
            app.read_menu();
            let index = app
                .ledger()
                .iter()
                .position(|entry| entry.title == first.label)
                .expect("the Overview lists the installed command");
            app.ledger_undo(index);
            assert_eq!(menu::list_commands(&app.menu_hive)?, vec![second.clone()]);
            assert!(app.feedback.as_ref().is_some_and(|(error, _)| !error));
            app.ledger_redo(0);
            let restored = menu::list_commands(&app.menu_hive)?;
            assert!(restored.contains(&first) && restored.contains(&second));
            Ok(())
        })();
        let cleanup = reg::delete_tree(HKEY_CURRENT_USER, &root);
        result.and(cleanup)
    }

    #[test]
    fn offscreen_content_keeps_focus_but_needs_no_draw_or_animation() -> io::Result<()> {
        use gfx::{Align, Font, Rect};
        let mut app = App::new(96)?;
        app.tokens.motion_move = true;
        let mut ui = kit::Ui::new(app.tokens, &app.gfx, &app.ui, Rect::new(0., 0., 500., 480.));
        let row = Rect::new(0., 550., 400., 32.);
        ui.text(
            row,
            "Скрыто прокруткой",
            Font::BODY,
            app.tokens.text,
            Align::Left,
        );
        ui.progress(10., row.y, 100., None);
        ui.hit(row, kit::Target::Search, kit::HitKind::Text, true);
        assert_eq!(ui.scene.focus.len(), 1);
        assert!(ui.scene.hits.is_empty());
        assert!(ui.scene.items.is_empty());
        assert!(!app.ui.anim.take_live());
        ui.progress(10., 100., 100., None);
        assert!(app.ui.anim.take_live());
        Ok(())
    }

    #[test]
    fn refreshed_ledger_never_reuses_a_button_for_a_different_change() -> io::Result<()> {
        let mut app = App::new(96)?;
        app.tools
            .takt_dns_rules
            .push(("demo.test".into(), [192, 0, 2, 1].into()));
        app.scene = app.build_scene(1200., 780.);
        app.tools.takt_dns_rules.clear();
        app.ledger_flags.sqm = true;
        app.activate(kit::Target::LedgerPage(0));
        assert_eq!(app.page, Page::Overview);
        assert!(
            app.feedback
                .as_ref()
                .is_some_and(|(failed, message)| *failed && message.contains("Журнал"))
        );
        Ok(())
    }

    #[test]
    fn failed_ledger_scan_keeps_last_snapshot_and_allows_retry() -> io::Result<()> {
        let mut app = App::new(96)?;
        let (sender, rx) = mpsc::channel();
        app.tools.ledger_dns = Some(rx);
        app.tools
            .takt_dns_rules
            .push(("demo.test".into(), [192, 0, 2, 1].into()));
        app.work_finished(work::LEDGER_DNS);
        assert!(app.tools.ledger_dns.is_some());
        sender.send(Err(io::Error::other("timeout"))).unwrap();
        app.work_finished(work::LEDGER_DNS);
        assert!(app.tools.ledger_dns.is_none());
        assert_eq!(app.tools.takt_dns_rules.len(), 1);
        assert_eq!(app.tools.dns_error.as_deref(), Some("timeout"));
        let (sender, rx) = mpsc::channel();
        app.tools.ledger_dns = Some(rx);
        sender.send(Ok(Vec::new())).unwrap();
        app.work_finished(work::LEDGER_DNS);
        assert!(app.tools.takt_dns_rules.is_empty());
        assert!(app.tools.dns_error.is_none());
        Ok(())
    }

    #[test]
    fn nested_dispatch_retains_notifications_once_and_ignores_foreign_messages() -> io::Result<()> {
        let state = WindowState {
            app: RefCell::new(App::new(96)?),
            pending: RefCell::default(),
        };
        let borrow = state.app.borrow_mut();
        for _ in 0..32 {
            assert!(state.borrow_for(work::WORK_DONE, 3).is_none());
            assert!(state.borrow_for(work::WORK_DONE, usize::MAX).is_none());
            assert!(state.borrow_for(bg::MSG_APP_BG, 0).is_none());
            assert!(state.borrow_for(WM_PAINT, 0).is_none());
        }
        drop(borrow);
        assert_eq!(
            *state.pending.borrow(),
            vec![(work::WORK_DONE, 3), (bg::MSG_APP_BG, 0)]
        );
        assert!(state.borrow_for(work::WORK_DONE, 3).is_some());
        Ok(())
    }

    #[test]
    fn hidden_window_stops_sampling_and_caret() -> io::Result<()> {
        let mut app = App::new(96)?;
        let window = unsafe {
            CreateWindowExW(
                0,
                w!("STATIC"),
                null(),
                WS_POPUP,
                0,
                0,
                64,
                64,
                null_mut(),
                null_mut(),
                GetModuleHandleW(null()),
                null(),
            )
        };
        assert!(!window.is_null());
        app.hwnd = window;
        app.ui.focus = Some(kit::Target::Search);
        app.timer();
        app.caret_timer();
        let caret = unsafe { KillTimer(window, CARET_TIMER) };
        unsafe { DestroyWindow(window) };
        app.hwnd = null_mut();
        assert!(!app.running_timer);
        assert_eq!(caret, 0);
        Ok(())
    }

    #[test]
    fn pending_shell_save_waits_for_the_writer_and_preserves_the_final_value() -> io::Result<()> {
        let mut app = App::new(96)?;
        let (sender, writer) = mpsc::channel();
        app.effects_writer = Some(writer);
        let mut final_value = effects::Effects::default();
        final_value.taskbar.opacity = 67;
        app.effects_save_pending = Some(final_value.clone());
        app.save_effects_async();
        app.work_finished(work::EFFECTS_WRITE);
        assert!(app.effects_writer.is_some());
        assert_eq!(app.effects_save_pending.as_ref(), Some(&final_value));
        sender
            .send(Err(io::Error::other("test write error")))
            .unwrap();
        app.work_finished(work::EFFECTS_WRITE);
        assert!(app.effects_writer.is_none());
        assert_eq!(app.effects_save_pending.take(), Some(final_value));
        assert!(
            app.feedback
                .as_ref()
                .is_some_and(|(failed, msg)| *failed && msg.contains("test write error"))
        );
        let (sender, writer) = mpsc::channel();
        app.effects_writer = Some(writer);
        sender.send(Ok(())).unwrap();
        app.flush_effects()?;
        assert!(app.effects_writer.is_none());
        Ok(())
    }

    #[test]
    fn panicking_worker_reports_a_result_instead_of_leaving_controls_busy() -> io::Result<()> {
        let rx = work::spawn::<()>(null_mut(), 1, || panic!("synthetic failure"))?;
        let result = rx.recv_timeout(Duration::from_secs(3));
        assert!(matches!(result, Ok(Err(_))));
        Ok(())
    }

    #[test]
    fn invalid_render_target_requests_recovery() -> io::Result<()> {
        let mut app = App::new(96)?;
        assert!(
            !app.gfx
                .render(0, 96, (64, 64), app.tokens.window, None, None, None, &[])
        );
        let window = unsafe {
            CreateWindowExW(
                0,
                w!("STATIC"),
                null(),
                WS_POPUP,
                0,
                0,
                64,
                64,
                null_mut(),
                null_mut(),
                GetModuleHandleW(null()),
                null(),
            )
        };
        assert!(!window.is_null());
        let recovered = app.gfx.render(
            window as isize,
            96,
            (64, 64),
            app.tokens.window,
            None,
            None,
            None,
            &[],
        );
        let resized = app.gfx.render(
            window as isize,
            144,
            (96, 96),
            app.tokens.window,
            None,
            None,
            None,
            &[],
        );
        unsafe { DestroyWindow(window) };
        assert!(recovered && resized);
        Ok(())
    }

    #[test]
    fn custom_frame_style_omits_native_caption_and_keeps_snap_controls() {
        assert_eq!(STYLE & WS_CAPTION, 0);
        for flag in [
            WS_POPUP,
            WS_THICKFRAME,
            WS_MINIMIZEBOX,
            WS_MAXIMIZEBOX,
            WS_SYSMENU,
        ] {
            assert_ne!(STYLE & flag, 0, "missing style flag {flag:#x}");
        }
    }
}
