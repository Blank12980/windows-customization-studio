//! Страницы «Прозрачность Проводника», «Панель задач», «Значки в трее» и
//! «Контекстное меню», а также работа Такта в трее.

use super::kit::{Target, icon};
use super::rows::{Event, Kind, Row};
use super::work::Field;
use super::*;
use crate::{backdrop, effects, media, menu, optimizer, shell, taskbar_shape, win_styler};
use windows_sys::Win32::UI::Controls::Dialogs::{
    CC_FULLOPEN, CC_RGBINIT, CHOOSECOLORW, ChooseColorW,
};
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIIF_NOSOUND, NIIF_WARNING, NIM_ADD,
    NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW, Shell_NotifyIconW,
};

/// Идентификаторы строк. Диапазоны не пересекаются, чтобы события не путались.
pub(super) mod id {
    pub const EX_ENABLED: u32 = 101;
    pub const EX_ACTIVE: u32 = 102;
    pub const EX_INACTIVE: u32 = 103;
    pub const EX_SKIP_MAX: u32 = 104;
    pub const BG_TRAY: u32 = 105;
    pub const BG_AUTOSTART: u32 = 106;
    pub const EX_COMPACT: u32 = 107;
    pub const BD_ENABLED: u32 = 110;
    pub const BD_SOURCE: u32 = 111;
    pub const BD_COLOR: u32 = 112;
    pub const BD_IMAGE: u32 = 113;
    pub const BD_FIT: u32 = 114;
    pub const BD_ATTACH: u32 = 115;
    pub const BD_OPACITY: u32 = 116;
    pub const BD_BLUR: u32 = 117;
    pub const BD_DIM: u32 = 118;
    pub const BD_DIM_COLOR: u32 = 119;
    pub const BD_HEADER: u32 = 120;
    pub const BD_ANIMATE: u32 = 121;
    pub const BD_RESET: u32 = 122;
    pub const BD_SEE: u32 = 123;
    pub const BD_BEHIND: u32 = 124;
    pub const EX_DLL_ENABLED: u32 = 130;
    pub const EX_DLL_CMDBAR: u32 = 131;
    pub const EX_DLL_HEADER: u32 = 132;
    pub const EX_DLL_SCROLL: u32 = 133;
    pub const EX_DLL_SELECT: u32 = 134;
    pub const EX_DLL_CHROME_ALPHA: u32 = 135;
    pub const EX_DLL_TAB_ALPHA: u32 = 136;
    pub const EX_HOVER_COLOR: u32 = 137;
    pub const EX_HOVER_TRANSPARENCY: u32 = 138;
    pub const EX_SELECTION_COLOR: u32 = 139;
    pub const EX_SELECTION_TRANSPARENCY: u32 = 140;
    pub const EX_COMMANDS_COLOR: u32 = 141;
    pub const EX_COMMANDS_TRANSPARENCY: u32 = 142;
    pub const EX_COLUMNS_COLOR: u32 = 143;
    pub const EX_COLUMNS_TRANSPARENCY: u32 = 144;
    /// Строки фона панели задач идут подряд от этого номера (порядок — `BgField`).
    pub const TB_BG_BASE: u32 = 260;
    /// То же для фона контекстного меню.
    pub const MENU_BG_BASE: u32 = 280;

    pub const TB_ENABLED: u32 = 201;
    pub const TB_OPACITY: u32 = 202;
    pub const TB_HOVER: u32 = 203;
    pub const TB_MAX_OWN: u32 = 204;
    pub const TB_MAX_OPACITY: u32 = 205;
    pub const TB_TINT: u32 = 206;
    pub const TB_COLOR: u32 = 207;
    pub const TB_STRENGTH: u32 = 208;
    pub const TB_TARGETS: u32 = 209;
    pub const SH_ENABLED: u32 = 240;
    pub const SH_MODE: u32 = 241;
    pub const SH_RADIUS: u32 = 242;
    pub const SH_GAP: u32 = 243;
    pub const SH_MARGIN: u32 = 244;
    pub const SH_PADDING: u32 = 245;
    pub const SH_TRAY: u32 = 246;
    pub const SH_INSET_TOP: u32 = 247;
    pub const SH_INSET_BOTTOM: u32 = 248;
    pub const SH_SHIFT: u32 = 249;
    pub const SH_DYN_MAX: u32 = 250;
    pub const SH_BORDER_ON: u32 = 251;
    pub const SH_BORDER_COLOR: u32 = 252;
    pub const SH_BORDER_ALPHA: u32 = 253;
    pub const SH_BORDER_WIDTH: u32 = 254;
    pub const SH_STRIP_TOP: u32 = 255;
    pub const TB_BG_HOVER: u32 = 310;
    pub const TB_BG_MAX_OWN: u32 = 311;
    pub const TB_BG_MAX_SEE: u32 = 312;
    pub const TB_XAML_NATIVE: u32 = 313;
    pub const TB_XAML_HIDE_BORDER: u32 = 314;
    pub const TB_XAML_SPACING: u32 = 315;
    pub const TB_XAML_INDICATOR: u32 = 316;
    pub const TB_XAML_COMPACT_TRAY: u32 = 317;
    pub const TB_WHEEL_VOL: u32 = 318;
    pub const TB_ALIGN: u32 = 220;
    pub const TB_SEARCH: u32 = 221;
    pub const TB_TASKVIEW: u32 = 222;
    pub const TB_WIDGETS: u32 = 223;
    pub const TB_GROUPING: u32 = 224;
    pub const TB_GROUPING2: u32 = 225;
    pub const TB_MM_MODE: u32 = 226;
    pub const TB_MULTIMON: u32 = 227;
    pub const TB_BADGES: u32 = 228;
    pub const TB_FLASH: u32 = 229;
    pub const TB_SECONDS: u32 = 230;
    pub const TB_DESKTOP: u32 = 231;
    pub const TB_ENDTASK: u32 = 232;
    pub const TB_AUTOHIDE: u32 = 233;
    pub const TB_SETTINGS: u32 = 235;
    pub const TB_OPT_SIZE: u32 = 330;
    pub const TB_OPT_HOVER_DELAY: u32 = 331;
    pub const TB_OPT_LAST_ACTIVE: u32 = 332;
    pub const TB_OPT_HIDE_EXT: u32 = 333;
    pub const TB_OPT_HIDDEN: u32 = 334;
    pub const TB_OPT_LAUNCH: u32 = 335;
    pub const TB_OPT_CHECKBOX: u32 = 336;
    pub const TB_OPT_FULLPATH: u32 = 337;

    pub const WS_ENABLED: u32 = 430;
    pub const WS_BACKDROP: u32 = 431;
    pub const WS_DARK: u32 = 432;
    pub const WS_CORNERS: u32 = 433;
    pub const WS_BORDER_MODE: u32 = 434;
    pub const WS_ACTIVE_BORDER: u32 = 435;
    pub const WS_INACTIVE_BORDER: u32 = 436;
    pub const WS_CAPTION_MODE: u32 = 437;
    pub const WS_CAPTION_COLOR: u32 = 438;
    pub const WS_SCOPE: u32 = 439;
    pub const WS_HOTKEY_TOPMOST: u32 = 440;

    pub const OPT_TIMER_1MS: u32 = 460;
    pub const OPT_FAST_MENUS: u32 = 461;
    pub const OPT_ZERO_DELAY: u32 = 462;
    pub const OPT_MOUSE_ACCEL: u32 = 463;
    pub const OPT_BING: u32 = 464;
    pub const OPT_TIPS_ADS: u32 = 465;
    pub const OPT_GAME_MODE: u32 = 466;
    pub const OPT_NO_SHAKE: u32 = 467;
    pub const OPT_FAST_SHUTDOWN: u32 = 468;

    pub const OPT_PROC_BASE: u32 = 7000;
    pub const STARTUP_TOGGLE_BASE: u32 = 8000;
    pub const MON_PREF_BASE: u32 = 9000;

    pub const MENU_CLASSIC: u32 = 301;
    pub const MENU_OPENTAKT: u32 = 302;
    pub const MENU_ITEM: u32 = 1000;
    pub const MENU_CMD: u32 = 5000;
    pub const TRAY_ICON: u32 = 1000;

    pub const APP_KEEP_INACTIVE: u32 = 401;
    pub const APP_TRANSPARENCY: u32 = 402;
    pub const APP_DIM: u32 = 403;
    pub const APP_DIM_COLOR: u32 = 404;
    pub const APP_BG_ENABLED: u32 = 410;
    pub const APP_BG_IMAGE: u32 = 411;
    pub const APP_BG_FIT: u32 = 412;
    pub const APP_BG_OPACITY: u32 = 413;
    pub const APP_BG_BLUR: u32 = 414;
    pub const APP_BG_ANIMATE: u32 = 415;
}

const TRAY_UID: u32 = 1;
const SEARCH: [&str; 4] = ["Скрыт", "Только значок", "Поле поиска", "Поле и метка"];
const GROUPING: [&str; 3] = [
    "Всегда объединять",
    "Объединять при нехватке места",
    "Не объединять",
];
const MM_MODE: [&str; 3] = [
    "На всех панелях",
    "На основной и там, где окно",
    "Только там, где окно",
];

/// Черновик редактируемой команды меню.
pub(super) struct MenuDraft {
    pub command: menu::Command,
    pub editing: bool,
    pub original_scope: menu::Scope,
}

fn pct(value: u8) -> Kind {
    Kind::Slider {
        value: i32::from(value),
        min: i32::from(effects::MIN_OPACITY),
        max: 100,
        unit: "%",
    }
}

/// Ползунок процентов, который доходит до нуля.
fn percent(value: u8) -> Kind {
    Kind::Slider {
        value: i32::from(value),
        min: 0,
        max: 100,
        unit: "%",
    }
}

/// Имя файла для подсказки: полный путь в строку не помещается.
fn file_label(path: &str) -> String {
    std::path::Path::new(path).file_name().map_or_else(
        || path.to_string(),
        |name| name.to_string_lossy().into_owned(),
    )
}

fn pixels(value: i32, max: i32) -> Kind {
    Kind::Slider {
        value,
        min: 0,
        max,
        unit: " px",
    }
}

fn explorer_paint(
    fx: &mut effects::ExplorerFx,
    row: u32,
) -> Option<(&mut effects::ExplorerPaint, bool)> {
    use id::*;
    match row {
        EX_HOVER_COLOR | EX_HOVER_TRANSPARENCY => Some((&mut fx.hover, row == EX_HOVER_COLOR)),
        EX_SELECTION_COLOR | EX_SELECTION_TRANSPARENCY => {
            Some((&mut fx.selection, row == EX_SELECTION_COLOR))
        }
        EX_COMMANDS_COLOR | EX_COMMANDS_TRANSPARENCY => {
            Some((&mut fx.commands, row == EX_COMMANDS_COLOR))
        }
        EX_COLUMNS_COLOR | EX_COLUMNS_TRANSPARENCY => {
            Some((&mut fx.columns, row == EX_COLUMNS_COLOR))
        }
        _ => None,
    }
}

/// Новое значение ползунка по событию. Второй элемент — нужно ли сохранить сейчас.
fn slider_range(event: Event, current: i32, min: i32, max: i32) -> Option<(i32, bool)> {
    let clamp = |value: i32| value.clamp(min, max);
    match event {
        Event::Set(value) => Some((clamp(value), false)).filter(|(v, _)| *v != current),
        Event::Step(delta) => {
            Some((clamp(current.saturating_add(delta)), true)).filter(|(v, _)| *v != current)
        }
        Event::Commit => Some((current, true)),
        Event::Activate => None,
    }
}

/// То же для процентов непрозрачности.
fn slider(event: Event, current: u8, min: u8) -> Option<(u8, bool)> {
    slider_range(event, i32::from(current), i32::from(min), 100)
        .map(|(value, save)| (value as u8, save))
}

fn bgr(rgb: u32) -> u32 {
    (rgb & 0xff) << 16 | (rgb & 0xff00) | (rgb >> 16) & 0xff
}

/// Чей фон правит группа строк «Свой фон».
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BgTarget {
    Explorer,
    Taskbar,
    Menu,
}

/// Поля группы «Свой фон». Порядок задаёт номера строк панели задач.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BgField {
    Enabled,
    Source,
    Color,
    Image,
    Fit,
    Attach,
    See,
    Opacity,
    Blur,
    Dim,
    DimColor,
    Animate,
    Behind,
}

impl BgField {
    const ALL: [Self; 13] = [
        Self::Enabled,
        Self::Source,
        Self::Color,
        Self::Image,
        Self::Fit,
        Self::Attach,
        Self::See,
        Self::Opacity,
        Self::Blur,
        Self::Dim,
        Self::DimColor,
        Self::Animate,
        Self::Behind,
    ];
}

/// Номер строки поля. Для Проводника — прежние номера, чтобы ничего не сдвинулось.
fn bg_id(target: BgTarget, field: BgField) -> u32 {
    use id::*;
    match target {
        BgTarget::Explorer => match field {
            BgField::Enabled => BD_ENABLED,
            BgField::Source => BD_SOURCE,
            BgField::Color => BD_COLOR,
            BgField::Image => BD_IMAGE,
            BgField::Fit => BD_FIT,
            BgField::Attach => BD_ATTACH,
            BgField::See => BD_SEE,
            BgField::Opacity => BD_OPACITY,
            BgField::Blur => BD_BLUR,
            BgField::Dim => BD_DIM,
            BgField::DimColor => BD_DIM_COLOR,
            BgField::Animate => BD_ANIMATE,
            // У Проводника размытия заднего плана нет; номер нужен только для разбора.
            BgField::Behind => BD_BEHIND,
        },
        BgTarget::Taskbar => TB_BG_BASE + field as u32,
        BgTarget::Menu => MENU_BG_BASE + field as u32,
    }
}

fn bg_route(row: u32) -> Option<(BgTarget, BgField)> {
    [BgTarget::Explorer, BgTarget::Taskbar, BgTarget::Menu]
        .into_iter()
        .find_map(|target| {
            BgField::ALL
                .into_iter()
                .find(|&field| bg_id(target, field) == row)
                .map(|field| (target, field))
        })
}

impl App {
    /// Текст поиска в нижнем регистре; пусто, если на странице нет поиска.
    fn filter_text(&self) -> String {
        let field = match self.page {
            Page::ContextMenu => Field::MenuFilter,
            Page::TrayIcons => Field::TrayFilter,
            _ => return String::new(),
        };
        self.tools.get(field).to_lowercase()
    }

    /// Значок карточки для строки (шапки групп и отдельные карточки).
    pub(super) fn row_icon(row: u32) -> Option<char> {
        use id::*;
        Some(match row {
            EX_ENABLED => icon::EXPLORER,
            BD_ENABLED => icon::IMAGE,
            r if r == TB_BG_BASE || r == MENU_BG_BASE => icon::IMAGE,
            EX_COMPACT => icon::LIST,
            BD_RESET => icon::UNDO,
            SH_ENABLED => icon::TASKBAR,
            TB_ENABLED => icon::VIEW,
            TB_TARGETS => icon::DISPLAY,
            BG_TRAY => icon::TRAY,
            BG_AUTOSTART => icon::POWER,
            MENU_CLASSIC => icon::LIST,
            MENU_OPENTAKT => icon::ADD,
            TB_ALIGN | TB_AUTOHIDE => icon::TASKBAR,
            TB_SEARCH => icon::SEARCH,
            TB_TASKVIEW => icon::VIEW,
            TB_WIDGETS => icon::APPS,
            TB_GROUPING | TB_GROUPING2 => icon::LIST,
            TB_MULTIMON | TB_MM_MODE | TB_DESKTOP => icon::DISPLAY,
            TB_BADGES => icon::INFO,
            TB_FLASH => icon::WARNING,
            TB_SECONDS => icon::HISTORY,
            TB_ENDTASK => icon::STOP,
            TB_SETTINGS => icon::OPEN,
            APP_KEEP_INACTIVE => icon::VIEW,
            APP_TRANSPARENCY => icon::BACKGROUND,
            APP_DIM => icon::COLOR,
            APP_BG_ENABLED => icon::IMAGE,
            EX_DLL_ENABLED => icon::EXPLORER,
            TB_XAML_NATIVE | TB_WHEEL_VOL | TB_OPT_SIZE => icon::TASKBAR,
            TB_OPT_HOVER_DELAY => icon::HISTORY,
            TB_OPT_HIDE_EXT | TB_OPT_HIDDEN | TB_OPT_LAUNCH | TB_OPT_CHECKBOX | TB_OPT_FULLPATH => {
                icon::EXPLORER
            }
            WS_ENABLED | WS_BACKDROP | WS_HOTKEY_TOPMOST => icon::DISPLAY,
            OPT_TIMER_1MS => icon::TUNE,
            OPT_FAST_MENUS | OPT_GAME_MODE => icon::GAME,
            _ => return None,
        })
    }

    /// Номер строки-переключателя видимости своей команды меню.
    pub(super) fn menu_cmd_row(index: usize) -> u32 {
        id::MENU_CMD + index as u32
    }

    /// Читает параметры панели Windows. Черновик сохраняет несохранённые правки.
    pub(super) fn read_shell_values(&mut self) {
        match shell::ShellSettings::read() {
            Ok(current) => {
                self.shell_current = Some(current);
                match &mut self.shell_draft {
                    Some(draft) => draft.explorer_compact = current.explorer_compact,
                    None => self.shell_draft = Some(current),
                }
            }
            Err(error) => self.report(Err(error), ""),
        }
        self.shell_undo = shell::ShellSettings::has_undo();
    }

    // ---- движок эффектов -------------------------------------------------

    pub(super) fn effects_tick(&mut self) {
        if (self.win_style.has_visual_rules() && !self.hwnd.is_null())
            || self.win_styler.styled_count() > 0
        {
            self.win_styler.tick(&self.win_style, self.hwnd);
        }
        self.sync_shell_effects(false);
    }

    pub(super) fn sync_shell_effects(&mut self, incremental: bool) {
        if !self.effects.active()
            && self.engine.touched_count() == 0
            && !self.engine.backdrop_active()
            && !self.engine.glass_active()
            && !self.engine.shell_style_active()
        {
            self.animation_timer();
            return;
        }
        let before = (
            self.engine.stats(),
            self.engine.backdrop_status(),
            self.engine.glass_status(),
        );
        self.engine.set_notify(self.hwnd);
        let was_settling = self.engine.taskbar_settling();
        if incremental {
            self.engine
                .apply_changes(&self.effects, &effects::SHELL_CLASSES);
        } else {
            self.engine.tick(&self.effects, &effects::SHELL_CLASSES);
        }
        if was_settling != self.engine.taskbar_settling() {
            self.effects_timer();
        }
        self.animation_timer();
        if before
            != (
                self.engine.stats(),
                self.engine.backdrop_status(),
                self.engine.glass_status(),
            )
            && matches!(self.page, Page::ExplorerFx | Page::TaskbarFx)
        {
            self.sync_rows();
        }
    }

    /// Таймер смены кадров GIF работает, пока есть что анимировать.
    pub(super) fn animation_timer(&mut self) {
        let want = self.engine.backdrop_wants_animation() && !self.fullscreen;
        if want && !self.animation_running {
            self.animation_running =
                unsafe { SetTimer(self.hwnd, ANIMATION_TIMER, backdrop::ANIM_POLL_MS, None) } != 0;
        } else if !want && self.animation_running {
            unsafe { KillTimer(self.hwnd, ANIMATION_TIMER) };
            self.animation_running = false;
        }
    }

    /// Сообщения подложек: слежение за окнами, готовность картинки, смена кадра.
    pub(super) fn backdrop_message(&mut self, message: u32) {
        match message {
            backdrop::MSG_FOLLOW => self.engine.backdrop_follow(),
            backdrop::MSG_JOB => {
                self.engine.backdrop_job_done();
                self.animation_timer();
                if self.page == Page::ExplorerFx {
                    self.sync_rows();
                }
            }
            _ => {
                self.engine.backdrop_animate();
            }
        }
    }

    /// Запускает или останавливает таймер движка. На время полноэкранного приложения
    /// движок молчит и ничего не трогает.
    pub(super) fn effects_timer(&mut self) {
        let want = (self.effects.active() || self.win_style.has_visual_rules()) && !self.fullscreen;
        let interval = if self.effects.wants_fast_tick() || self.engine.taskbar_settling() {
            220
        } else {
            1000
        };
        if want && self.effects_interval != interval {
            if unsafe { SetTimer(self.hwnd, EFFECTS_TIMER, interval, None) } != 0 {
                self.effects_interval = interval;
            }
        } else if !want && self.effects_interval != 0 {
            unsafe { KillTimer(self.hwnd, EFFECTS_TIMER) };
            self.effects_interval = 0;
        }
    }

    /// В каждый момент пишется один снимок, следующий заменяется последним
    /// подтверждённым выбором. Черновое положение ползунка в файл не попадает.
    pub(super) fn save_effects_async(&mut self) {
        if self.effects_writer.is_some() {
            return;
        }
        let Some(snapshot) = self.effects_save_pending.take() else {
            return;
        };
        match work::spawn(self.hwnd, work::EFFECTS_WRITE, move || snapshot.save()) {
            Ok(job) => self.effects_writer = Some(job),
            Err(error) => {
                self.feedback = Some((
                    true,
                    format!("Не удалось запустить сохранение эффектов. {error}"),
                ));
                self.invalidate();
            }
        }
    }

    /// Перед выходом и синхронным откатом из журнала исключаем позднюю
    /// перезапись новой конфигурации предыдущей фоновой операцией.
    pub(super) fn flush_effects(&mut self) -> io::Result<()> {
        if let Some(writer) = &self.effects_writer {
            let result = match writer.recv_timeout(Duration::from_secs(3)) {
                Ok(result) => result,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    Err(io::Error::other("Сохранение эффектов прервано."))
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "Не удалось дождаться сохранения эффектов.",
                    ));
                }
            };
            self.effects_writer = None;
            if self.effects_save_pending.is_none() {
                return result;
            }
        }
        if let Some(snapshot) = &self.effects_save_pending {
            snapshot.save()?;
            self.effects_save_pending = None;
        }
        Ok(())
    }

    pub(super) fn effects_changed(&mut self, save: bool) {
        self.effects.sanitize();
        // Окно рисует ползунок сразу, а оболочка получает последнее значение
        // за интервал. При отпускании применяем остаток без ожидания таймера.
        if !save && !self.hwnd.is_null() && matches!(self.ui.drag, Some(kit::Drag::Slider { .. })) {
            if !self.effects_preview_pending {
                self.effects_preview_pending =
                    unsafe { SetTimer(self.hwnd, EFFECTS_PREVIEW_TIMER, 32, None) } != 0;
            }
            if self.effects_preview_pending {
                return;
            }
        }
        if std::mem::take(&mut self.effects_preview_pending) {
            unsafe { KillTimer(self.hwnd, EFFECTS_PREVIEW_TIMER) };
        }
        if save {
            self.effects_save_pending = Some(self.effects.clone());
            if (self.hwnd.is_null()
                || unsafe { SetTimer(self.hwnd, EFFECTS_SAVE_TIMER, 250, None) } == 0)
                && let Err(error) = self.flush_effects()
            {
                self.feedback = Some((true, format!("Настройки эффектов не сохранены. {error}")));
            }
            self.wheel_volume
                .set_enabled(self.effects.taskbar.wheel_volume);
            self.sync_shell_effects(true);
        } else {
            self.sync_global_hooks();
            self.effects_tick();
        }
        self.effects_timer();
    }

    /// Строки страниц строятся заново на каждый кадр: достаточно перерисовать.
    pub(super) fn sync_rows(&self) {
        self.invalidate();
    }

    pub(super) fn rows_explorer(&self) -> Vec<Row> {
        use id::*;
        let fx = &self.effects.explorer;
        let bd = &fx.background;
        let stats = self.engine.stats();
        let mut rows = vec![
            Row::expander("Прозрачность", true),
            Row::new(
                EX_ENABLED,
                "Прозрачные окна Проводника",
                "Окна папок просвечивают. Работает, пока запущен Такт.",
                Kind::Toggle(fx.enabled),
            ),
            Row::new(
                EX_ACTIVE,
                "Активное окно",
                if fx.enabled {
                    "Окно, с которым вы работаете. 100% — без прозрачности."
                } else {
                    "Доступно, когда включены прозрачные окна."
                },
                pct(fx.active),
            )
            .enabled_if(fx.enabled),
            Row::new(
                EX_INACTIVE,
                "Окно без фокуса",
                if fx.enabled {
                    "Остальные окна Проводника. Меньше процентов — прозрачнее."
                } else {
                    "Доступно, когда включены прозрачные окна."
                },
                pct(fx.inactive),
            )
            .enabled_if(fx.enabled),
            Row::new(
                EX_SKIP_MAX,
                "Не менять развёрнутые окна",
                if fx.enabled {
                    "Развёрнутое на весь экран окно остаётся непрозрачным."
                } else {
                    "Доступно, когда включены прозрачные окна."
                },
                Kind::Toggle(fx.skip_maximized),
            )
            .enabled_if(fx.enabled),
        ];
        if fx.enabled {
            rows.push(Row::info(format!(
                "Окон Проводника: {} · с эффектом: {}",
                stats.explorer_found, stats.explorer_applied
            )));
        }
        let mut background = self.background_rows(BgTarget::Explorer);
        // Заголовок окна — часть группы «Свой фон», перед служебными строками.
        let at = background
            .iter()
            .position(|row| matches!(row.kind, Kind::Info(_)))
            .unwrap_or(background.len());
        background.insert(
            at,
            Row::new(
                BD_HEADER,
                "Заголовок окна",
                if bd.enabled {
                    "Прозрачный показывает подложку и за вкладками. Системный оставляет материал Windows."
                } else {
                    "Доступно, когда включён свой фон."
                },
                Kind::Choice(bd.header.label().into()),
            )
            .enabled_if(bd.enabled),
        );
        rows.extend(background);
        if bd.enabled {
            let status = self.engine.backdrop_status();
            rows.push(Row::info(format!(
                "Подложек: {} · видно: {}{}{}",
                status.surfaces,
                status.visible,
                if status.frames > 1 {
                    format!(" · кадров GIF: {}", status.frames)
                } else {
                    String::new()
                },
                if status.preparing {
                    " · готовится изображение…"
                } else {
                    ""
                },
            )));
            if let Some(error) = status.error {
                rows.push(Row::info(format!("Изображение не показано. {error}")));
            }
        }
        rows.extend([
            Row::expander("Оформление элементов Проводника", true),
            Row::new(
                EX_DLL_ENABLED,
                "Оформлять элементы Проводника",
                "Включает цвета и стили ниже через takt_tap.dll. Собственный фон окна работает отдельно.",
                Kind::Toggle(fx.dll_enhance),
            ),
            Row::new(
                EX_DLL_CMDBAR,
                "Панель команд",
                "Строка с кнопками «Создать», «Сортировать» и «Просмотреть».",
                Kind::Choice(fx.command_bar.label().into()),
            )
            .enabled_if(fx.dll_enhance),
            Row::new(
                EX_DLL_HEADER,
                "Панель заголовков колонок",
                "Имя | Дата изменения | Тип | Размер — без чёрной заливки и обрезанного шеврона.",
                Kind::Choice(fx.header_style.label().into()),
            )
            .enabled_if(fx.dll_enhance),
            Row::new(
                EX_DLL_SCROLL,
                "Полосы прокрутки и дерево",
                "Тонкий скроллбар Fluent вместо серого системного.",
                Kind::Choice(fx.scrollbar_style.label().into()),
            )
            .enabled_if(fx.dll_enhance),
            Row::new(
                EX_DLL_SELECT,
                "Подсветка выделения и наведения",
                "Для папок в дереве навигации и элементов списка файлов.",
                Kind::Choice(fx.selection_style.label().into()),
            )
            .enabled_if(fx.dll_enhance),
            Row::new(
                EX_DLL_CHROME_ALPHA,
                "Плотность стекла адресной строки",
                "Тонировка области пути над панелью команд.",
                Kind::Slider {
                    value: i32::from(fx.chrome_alpha),
                    min: 0,
                    max: 160,
                    unit: "",
                },
            )
            .enabled_if(fx.dll_enhance),
            Row::new(
                EX_DLL_TAB_ALPHA,
                "Выделение активной вкладки",
                "Плотность фона выбранной вкладки.",
                Kind::Slider {
                    value: i32::from(fx.selected_tab_alpha),
                    min: 16,
                    max: 180,
                    unit: "",
                },
            )
            .enabled_if(fx.dll_enhance),
        ]);
        rows.push(Row::expander("Цвета и прозрачность", true));
        let selection = fx.selection_style != effects::ExplorerSelectionStyle::System;
        for (color_id, alpha_id, label, setting, available, hint) in [
            (
                EX_HOVER_COLOR,
                EX_HOVER_TRANSPARENCY,
                "наведения",
                &fx.hover,
                selection
                    || fx.header_style != effects::ExplorerHeaderStyle::System
                    || fx.command_bar == effects::ExplorerCommandBar::Glass,
                "Для подсветки папок выберите «Пилюля Fluent» или «Мягкое стекло».",
            ),
            (
                EX_SELECTION_COLOR,
                EX_SELECTION_TRANSPARENCY,
                "выделения",
                &fx.selection,
                selection,
                "Выберите «Пилюля Fluent» или «Мягкое стекло».",
            ),
            (
                EX_COMMANDS_COLOR,
                EX_COMMANDS_TRANSPARENCY,
                "панели команд",
                &fx.commands,
                fx.command_bar == effects::ExplorerCommandBar::Glass,
                "Выберите «Стеклянная» для панели команд.",
            ),
            (
                EX_COLUMNS_COLOR,
                EX_COLUMNS_TRANSPARENCY,
                "заголовков колонок",
                &fx.columns,
                fx.header_style == effects::ExplorerHeaderStyle::Glass,
                "Выберите «Стекло» для заголовков колонок.",
            ),
        ] {
            let enabled = fx.dll_enhance && available;
            let why = if fx.dll_enhance {
                hint
            } else {
                "Включите «Оформлять элементы Проводника»."
            };
            rows.push(
                Row::new(
                    color_id,
                    format!("Цвет {label}"),
                    if enabled {
                        "Выберите оттенок заливки."
                    } else {
                        why
                    },
                    Kind::Color(setting.color),
                )
                .enabled_if(enabled),
            );
            rows.push(
                Row::new(
                    alpha_id,
                    format!("Прозрачность {label}"),
                    if enabled {
                        "100% скрывает заливку."
                    } else {
                        why
                    },
                    percent(100 - setting.opacity),
                )
                .enabled_if(enabled),
            );
        }
        if fx.dll_enhance {
            let st = self.engine.dll_status();
            rows.push(Row::info(if let Some(err) = st.error {
                format!("takt_tap.dll: {err}")
            } else {
                format!(
                    "takt_tap.dll · UxTheme {} · окон {} · списков и заголовков {} · свойств WinUI 3 {}",
                    if st.uxtheme_hooked {
                        "перехвачен"
                    } else {
                        "ожидание"
                    },
                    st.subclassed_explorers,
                    st.subclassed_headers,
                    st.winui3_styled_nodes,
                )
            }));
        }
        rows.extend([
            Row::header("Вид Проводника"),
            Row::new(
                EX_COMPACT,
                "Компактный вид",
                if self.shell_current.is_some() {
                    "Уплотнённые отступы в списках файлов. Параметр Windows, применяется сразу."
                } else {
                    "Не удалось прочитать параметр Windows. Обновите страницу клавишей F5."
                },
                Kind::Toggle(self.shell_current.is_some_and(|s| s.explorer_compact)),
            )
            .enabled_if(self.shell_current.is_some()),
            Row::header("Если что-то пошло не так"),
            Row::new(
                BD_RESET,
                "Вернуть окнам обычный вид",
                "Если Такт закрыли аварийно, окна могли остаться прозрачными без подложки.",
                Kind::Button("Сбросить".into()),
            ),
        ]);
        rows
    }

    /// Группа «Работа в фоне» на странице «Оболочка»: касается всех эффектов.
    pub(super) fn rows_background_work(&self) -> Vec<Row> {
        use id::*;
        vec![
            Row::new(
                BG_TRAY,
                "Оставаться в трее при закрытии окна",
                "Пока эффекты включены, закрытие окна прячет Такт в трей, и эффекты продолжают работать.",
                Kind::Toggle(self.effects.background),
            ),
            Row::new(
                BG_AUTOSTART,
                "Запускать вместе с Windows",
                "Такт стартует без окна, остаётся только значок в трее.",
                Kind::Toggle(self.autostart),
            ),
        ]
    }

    fn layer(&self, target: BgTarget) -> &backdrop::Settings {
        match target {
            BgTarget::Explorer => &self.effects.explorer.background,
            BgTarget::Taskbar => &self.effects.taskbar.background,
            BgTarget::Menu => &self.effects.menu_background,
        }
    }

    fn layer_mut(&mut self, target: BgTarget) -> &mut backdrop::Settings {
        match target {
            BgTarget::Explorer => &mut self.effects.explorer.background,
            BgTarget::Taskbar => &mut self.effects.taskbar.background,
            BgTarget::Menu => &mut self.effects.menu_background,
        }
    }

    /// Подпись привязки: у панели картинка привязана к самой панели, а не к окну.
    fn attach_label(target: BgTarget, attach: backdrop::Attach) -> &'static str {
        match (target, attach) {
            (BgTarget::Taskbar, backdrop::Attach::Window) => "К панели",
            (BgTarget::Menu, backdrop::Attach::Window) => "К меню",
            _ => attach.label(),
        }
    }

    /// Группа «Свой фон»: одинаковая для окон Проводника и панели задач.
    fn background_rows(&self, target: BgTarget) -> Vec<Row> {
        let bd = self.layer(target);
        let image = bd.source == backdrop::Source::Image;
        let hint = |text: String, needs_image: bool| {
            if !bd.enabled {
                "Доступно, когда включён свой фон.".into()
            } else if needs_image && !image {
                "Доступно, когда в строке «Что показывать» выбрана картинка.".into()
            } else {
                text
            }
        };
        let (what, area) = match target {
            BgTarget::Explorer => ("окон", "окно"),
            BgTarget::Taskbar => ("панели", "панель"),
            BgTarget::Menu => ("меню", "меню"),
        };
        let row = |field: BgField, title: &str, text: String, kind: Kind| {
            let text = match field {
                BgField::Enabled => text,
                BgField::DimColor if bd.enabled && bd.dim == 0 => {
                    "Доступно, когда затемнение больше 0%.".into()
                }
                _ => hint(
                    text,
                    matches!(
                        field,
                        BgField::Image
                            | BgField::Fit
                            | BgField::Attach
                            | BgField::Opacity
                            | BgField::Blur
                            | BgField::Animate
                    ),
                ),
            };
            Row::new(bg_id(target, field), title, text, kind)
        };
        let mut rows = vec![
            Row::expander(
                match target {
                    BgTarget::Explorer => "Фон окон",
                    BgTarget::Taskbar => "Фон панели",
                    BgTarget::Menu => "Фон меню",
                },
                true,
            ),
            row(
                BgField::Enabled,
                match target {
                    BgTarget::Explorer => "Свой фон окон",
                    BgTarget::Taskbar => "Свой фон панели",
                    BgTarget::Menu => "Свой фон меню",
                },
                match target {
                    BgTarget::Explorer => "Фон списка файлов, дерева и строки состояния становится прозрачным, под окном появляется подложка. Текст и значки остаются чёткими.".to_string(),
                    BgTarget::Taskbar => "Картинка, GIF или цвет вместо заливки панели. Значки, текст и часы остаются чёткими. Работает, пока запущен Такт.".to_string(),
                    BgTarget::Menu => "Картинка, GIF или цвет вместо заливки меню Windows 11 и классических меню. Текст и значки пунктов остаются чёткими. Работает, пока запущен Такт.".to_string(),
                },
                Kind::Toggle(bd.enabled),
            ),
            row(
                BgField::Source,
                "Что показывать",
                "Сплошной цвет или картинка. GIF проигрывается как анимация.".to_string(),
                Kind::Choice(bd.source.label().into()),
            )
            .enabled_if(bd.enabled),
            row(
                BgField::Color,
                "Цвет подложки",
                format!("Под картинкой, а без картинки — сам фон {what}."),
                Kind::Color(bd.color),
            )
            .enabled_if(bd.enabled),
            row(
                BgField::Image,
                "Файл изображения",
                if bd.image.is_empty() {
                    "Не выбран. PNG, JPEG, BMP, WebP и GIF.".to_string()
                } else {
                    format!("Сейчас: {}", file_label(&bd.image))
                },
                Kind::Button("Выбрать файл…".into()),
            )
            .enabled_if(bd.enabled && image),
            row(
                BgField::Fit,
                "Подгонка",
                format!("Как картинка заполняет {area}."),
                Kind::Choice(bd.fit.label().into()),
            )
            .enabled_if(bd.enabled && image),
            row(
                BgField::Attach,
                "Привязка картинки",
                match target {
                    BgTarget::Explorer => "К окну: картинка едет вместе с окном. К экрану: окно показывает часть общей картинки, как стекло.".to_string(),
                    BgTarget::Taskbar => "К панели: картинка занимает всю панель. К экрану: панель показывает свою часть общей картинки, как стекло.".to_string(),
                    BgTarget::Menu => "К меню: картинка занимает всё меню. К экрану: меню показывает свою часть общей картинки, как стекло.".to_string(),
                },
                Kind::Choice(Self::attach_label(target, bd.attach).into()),
            )
            .enabled_if(bd.enabled && image),
            row(
                BgField::See,
                "Прозрачность фона",
                match target {
                    BgTarget::Explorer => "Сквозь подложку видно рабочий стол и окна позади. Содержимое окна остаётся чётким.".to_string(),
                    BgTarget::Taskbar => "Сквозь фон видно рабочий стол и окна позади. Значки остаются непрозрачными, прозрачность относится только к фону.".to_string(),
                    BgTarget::Menu => "Сквозь фон меню видно окна позади. Текст и значки пунктов остаются непрозрачными, прозрачность относится только к фону.".to_string(),
                },
                Kind::Slider {
                    value: i32::from(bd.see_through),
                    min: 0,
                    max: i32::from(backdrop::Settings::MAX_SEE_THROUGH),
                    unit: "%",
                },
            )
            .enabled_if(bd.enabled),
            row(
                BgField::Opacity,
                "Прозрачность картинки",
                "Меньше процентов — сильнее проступает цвет подложки. Содержимое от этого не меняется.".to_string(),
                percent(bd.image_opacity),
            )
            .enabled_if(bd.enabled && image),
            row(
                BgField::Blur,
                "Размытие",
                "Размывает только картинку. Содержимое остаётся резким.".to_string(),
                percent(bd.blur),
            )
            .enabled_if(bd.enabled && image),
            row(
                BgField::Dim,
                "Затемнение",
                "Помогает читать текст на яркой картинке.".to_string(),
                percent(bd.dim),
            )
            .enabled_if(bd.enabled),
            row(
                BgField::DimColor,
                "Цвет затемнения",
                "Чёрный затемняет, белый осветляет.".to_string(),
                Kind::Color(bd.dim_color),
            )
            .enabled_if(bd.enabled && bd.dim > 0),
            row(
                BgField::Animate,
                "Анимация GIF",
                "Выключенная показывает первый кадр и не нагружает процессор.".to_string(),
                Kind::Toggle(bd.animate),
            )
            .enabled_if(bd.enabled && image),
        ];
        if target != BgTarget::Explorer {
            rows.push(
                row(
                    BgField::Behind,
                    "Размывать то, что за фоном",
                    "Сквозь прозрачный фон виден размытый рабочий стол и окна, как в акриле. Нужна прозрачность фона больше нуля."
                        .to_string(),
                    Kind::Toggle(bd.blur_behind),
                )
                .enabled_if(bd.enabled && bd.see_through > 0),
            );
        }
        rows
    }

    /// Выбор из списка для полей группы «Свой фон».
    fn background_choice(&mut self, target: BgTarget, field: BgField, row: u32, event: Event) {
        let bd = self.layer(target);
        let (labels, current): (Vec<&str>, usize) = match field {
            BgField::Source => (
                backdrop::Source::ALL.map(backdrop::Source::label).to_vec(),
                backdrop::Source::ALL
                    .iter()
                    .position(|v| *v == bd.source)
                    .unwrap_or(0),
            ),
            BgField::Fit => (
                media::Fit::ALL.map(media::Fit::label).to_vec(),
                media::Fit::ALL
                    .iter()
                    .position(|v| *v == bd.fit)
                    .unwrap_or(0),
            ),
            _ => (
                backdrop::Attach::ALL
                    .map(|attach| Self::attach_label(target, attach))
                    .to_vec(),
                backdrop::Attach::ALL
                    .iter()
                    .position(|v| *v == bd.attach)
                    .unwrap_or(0),
            ),
        };
        let Some(index) = self.choose(row, &labels, current, event) else {
            return;
        };
        let bd = self.layer_mut(target);
        match field {
            BgField::Source => bd.source = backdrop::Source::ALL[index],
            BgField::Fit => bd.fit = media::Fit::ALL[index],
            _ => bd.attach = backdrop::Attach::ALL[index],
        }
        self.effects_changed(true);
    }

    /// События группы «Свой фон». `false`, если строка не из этой группы.
    fn background_event(&mut self, row: u32, event: Event) -> bool {
        let Some((target, field)) = bg_route(row) else {
            return false;
        };
        let activate = event == Event::Activate;
        match field {
            BgField::Enabled | BgField::Animate | BgField::Behind if activate => {
                let mut auto_dll = false;
                {
                    let bd = self.layer_mut(target);
                    match field {
                        BgField::Enabled => {
                            bd.enabled ^= true;
                            if target == BgTarget::Explorer && bd.enabled {
                                auto_dll = true;
                            }
                        }
                        BgField::Animate => bd.animate ^= true,
                        _ => bd.blur_behind ^= true,
                    }
                }
                if auto_dll {
                    self.effects.explorer.dll_enhance = true;
                }
                self.effects_changed(true);
            }
            BgField::Source | BgField::Fit | BgField::Attach => {
                self.background_choice(target, field, row, event);
            }
            BgField::Color | BgField::DimColor if activate => {
                let bd = self.layer(target);
                let current = if field == BgField::Color {
                    bd.color
                } else {
                    bd.dim_color
                };
                if let Some(color) = self.pick_color(current) {
                    let bd = self.layer_mut(target);
                    if field == BgField::Color {
                        bd.color = color;
                    } else {
                        bd.dim_color = color;
                    }
                    self.effects_changed(true);
                }
            }
            BgField::Image if activate => match profiles::pick_image(self.hwnd) {
                Ok(Some(path)) => {
                    let bd = self.layer_mut(target);
                    bd.image = path.display().to_string();
                    bd.source = backdrop::Source::Image;
                    self.effects_changed(true);
                }
                Ok(None) => {}
                Err(error) => self.report(Err(error), ""),
            },
            BgField::See | BgField::Opacity | BgField::Blur | BgField::Dim => {
                let max = if field == BgField::See {
                    i32::from(backdrop::Settings::MAX_SEE_THROUGH)
                } else {
                    100
                };
                let bd = self.layer_mut(target);
                let slot = match field {
                    BgField::See => &mut bd.see_through,
                    BgField::Opacity => &mut bd.image_opacity,
                    BgField::Blur => &mut bd.blur,
                    _ => &mut bd.dim,
                };
                if let Some((value, save)) = slider_range(event, i32::from(*slot), 0, max) {
                    *slot = value as u8;
                    self.effects_changed(save);
                }
            }
            _ => {}
        }
        true
    }

    pub(super) fn rows_taskbar(&self) -> Vec<Row> {
        use id::*;
        let fx = &self.effects.taskbar;
        let own_background = fx.background.enabled;
        // Свой фон заменяет прозрачность панели целиком и оттенок.
        let live = fx.enabled && !own_background;
        let tinted = live && fx.tint != effects::Tint::Off;
        let shape = &fx.shape;
        let shaped = shape.enabled;
        let dock = shape.mode == taskbar_shape::Mode::Dock;
        let stats = self.engine.stats();
        let mut rows = self.background_rows(BgTarget::Taskbar);
        if own_background {
            let glass = self.engine.glass_status();
            rows.extend([
                Row::new(
                    TB_BG_HOVER,
                    "Проявлять фон при наведении",
                    "Делает свой фон плотнее, когда курсор над панелью задач.",
                    Kind::Toggle(fx.bg_reveal_on_hover),
                ),
                Row::new(
                    TB_BG_MAX_OWN,
                    "Своя прозрачность при развёрнутом окне",
                    "Когда на том же мониторе окно развёрнуто на весь экран.",
                    Kind::Toggle(fx.bg_maximized_own),
                ),
                Row::new(
                    TB_BG_MAX_SEE,
                    "Прозрачность фона при развёрнутом окне",
                    "Меньше процентов — плотнее фон на весь экран.",
                    Kind::Slider {
                        value: i32::from(fx.bg_maximized_see_through),
                        min: 0,
                        max: i32::from(backdrop::Settings::MAX_SEE_THROUGH),
                        unit: "%",
                    },
                )
                .enabled_if(fx.bg_maximized_own),
            ]);
            rows.push(Row::info(format!(
                "Панелей с фоном: {} · видно: {}{}{}",
                glass.overlays,
                glass.visible,
                if glass.frames > 1 {
                    format!(" · кадров GIF: {}", glass.frames)
                } else {
                    String::new()
                },
                if glass.preparing {
                    " · готовится изображение…"
                } else {
                    ""
                },
            )));
            if let Some(error) = glass.error {
                rows.push(Row::info(format!("Фон показан не полностью. {error}")));
            }
        }
        let shape_hint = |text: &'static str, needs_dock: Option<bool>| -> &'static str {
            if !shaped {
                "Доступно, когда включено «Менять форму панели»."
            } else {
                match needs_dock {
                    Some(true) if !dock => "Работает в режиме «Док по значкам».",
                    Some(false) if dock => "Работает в режиме «Во всю ширину».",
                    _ => text,
                }
            }
        };
        rows.extend([
            Row::expander("Форма панели", true),
            Row::new(
                SH_ENABLED,
                "Менять форму панели",
                "Скругление, зазор от края монитора и сужение до значков. Применяется сразу.",
                Kind::Toggle(shape.enabled),
            ),
            Row::new(
                SH_MODE,
                "Режим",
                shape_hint("«Док по значкам» сужает панель до приложений, трей становится отдельным островом.", None),
                Kind::Choice(shape.mode.label().into()),
            )
            .enabled_if(shaped),
            Row::new(
                SH_RADIUS,
                "Скругление углов",
                shape_hint("0 — прямые углы. Радиус не больше половины высоты панели.", None),
                pixels(
                    i32::from(shape.radius),
                    i32::from(taskbar_shape::Shape::MAX_RADIUS),
                ),
            )
            .enabled_if(shaped),
            Row::new(
                SH_GAP,
                "Зазор от края монитора",
                shape_hint("Панель «парит» над краем, как остров. Значки остаются по центру.", None),
                pixels(
                    i32::from(shape.edge_gap),
                    i32::from(taskbar_shape::Shape::MAX_GAP),
                ),
            )
            .enabled_if(shaped),
            Row::new(
                SH_INSET_TOP,
                "Обрезка сверху",
                shape_hint("Делает плашку тоньше сверху. Значки остаются на своих местах.", None),
                pixels(
                    i32::from(shape.inset_top),
                    i32::from(taskbar_shape::Shape::MAX_INSET),
                ),
            )
            .enabled_if(shaped),
            Row::new(
                SH_INSET_BOTTOM,
                "Обрезка снизу",
                shape_hint("Делает плашку тоньше снизу. Вместе с зазором задаёт высоту над краем.", None),
                pixels(
                    i32::from(shape.inset_bottom),
                    i32::from(taskbar_shape::Shape::MAX_INSET),
                ),
            )
            .enabled_if(shaped),
            Row::new(
                SH_MARGIN,
                "Отступ по бокам",
                shape_hint("Сужает панель с обеих сторон.", Some(false)),
                pixels(
                    i32::from(shape.side_margin),
                    i32::from(taskbar_shape::Shape::MAX_MARGIN),
                ),
            )
            .enabled_if(shaped && !dock),
            Row::new(
                SH_SHIFT,
                "Сдвиг вдоль края",
                shape_hint("Двигает плашку влево (минус) или вправо (плюс), не меняя ширины. Значки остаются на месте.", Some(false)),
                Kind::Slider {
                    value: i32::from(shape.side_shift),
                    min: -i32::from(taskbar_shape::Shape::MAX_SHIFT),
                    max: i32::from(taskbar_shape::Shape::MAX_SHIFT),
                    unit: " px",
                },
            )
            .enabled_if(shaped && !dock),
            Row::new(
                SH_PADDING,
                "Поля вокруг значков",
                shape_hint("Расстояние от значков до края острова.", Some(true)),
                pixels(
                    i32::from(shape.dock_padding),
                    i32::from(taskbar_shape::Shape::MAX_PADDING),
                ),
            )
            .enabled_if(shaped && dock),
            Row::new(
                SH_TRAY,
                "Отдельный остров для трея и часов",
                shape_hint("Если выключить, область уведомлений и часы не видны.", Some(true)),
                Kind::Toggle(shape.tray_island),
            )
            .enabled_if(shaped && dock),
            Row::new(
                SH_DYN_MAX,
                "Возвращать полную ширину для развёрнутых окон",
                shape_hint("Автоматически убирает островки, когда окно на мониторе развёрнуто.", None),
                Kind::Toggle(shape.dynamic_maximized),
            )
            .enabled_if(shaped),
            Row::new(
                SH_BORDER_ON,
                "Тонкая рамка (контур) островов",
                "Добавляет контур вокруг скруглённой панели или дока (видно со «Своим фоном»).",
                Kind::Toggle(shape.border_enabled),
            )
            .enabled_if(shaped),
            Row::new(
                SH_BORDER_COLOR,
                "Цвет контура островов",
                "Обычно белый с низкой плотностью в тёмной теме.",
                Kind::Color(shape.border_color),
            )
            .enabled_if(shaped && shape.border_enabled),
            Row::new(
                SH_BORDER_ALPHA,
                "Плотность контура",
                "От 10% до 100%.",
                Kind::Slider {
                    value: i32::from(shape.border_opacity),
                    min: 10,
                    max: 100,
                    unit: "%",
                },
            )
            .enabled_if(shaped && shape.border_enabled),
            Row::new(
                SH_BORDER_WIDTH,
                "Толщина контура",
                "От 1 до 3 px.",
                Kind::Slider {
                    value: i32::from(shape.border_width),
                    min: 1,
                    max: 3,
                    unit: " px",
                },
            )
            .enabled_if(shaped && shape.border_enabled),
            Row::new(
                SH_STRIP_TOP,
                "Скрывать верхнюю 1px-полосу панели",
                "Убирает светлую разделительную линию Windows на верхнем краю панели (со «Своим фоном»).",
                Kind::Toggle(shape.strip_top_line),
            ),
            Row::info(
                "Автоскрытие поддерживается со «Своим фоном». Обрезка формы действует при закреплённой панели.",
            ),
        ]);
        if live || shaped {
            rows.push(Row::info(format!(
                "Панелей найдено: {} · прозрачность: {} · форма: {}",
                stats.taskbars_found, stats.taskbars_applied, stats.taskbars_shaped
            )));
        }
        rows.extend([
            Row::expander("XAML-стилизация и управление (takt_tap.dll)", true),
            Row::new(
                TB_XAML_NATIVE,
                "Нативная XAML-стилизация панели (UWP)",
                "Меняет системную заливку, индикаторы приложений, отступы значков и убирает 1px границу внутри Explorer.",
                Kind::Toggle(fx.xaml_native),
            ),
            Row::new(
                TB_XAML_HIDE_BORDER,
                "Скрывать системную границу XAML",
                "Убирает BackgroundStroke внутри разметки Windows 11.",
                Kind::Toggle(fx.xaml_hide_border),
            )
            .enabled_if(fx.xaml_native),
            Row::new(
                TB_XAML_SPACING,
                "Отступ между значками",
                "Расстояние по горизонтали для TaskListButton.",
                Kind::Slider {
                    value: i32::from(fx.xaml_icon_spacing),
                    min: -4,
                    max: 16,
                    unit: " px",
                },
            )
            .enabled_if(fx.xaml_native),
            Row::new(
                TB_XAML_INDICATOR,
                "Индикатор запущенных приложений",
                "Внешний вид полоски под активными окнами.",
                Kind::Choice(fx.xaml_indicator.label().into()),
            )
            .enabled_if(fx.xaml_native),
            Row::new(
                TB_XAML_COMPACT_TRAY,
                "Компактный системный трей",
                "Уменьшает внутренние поля SystemTrayFrame.",
                Kind::Toggle(fx.xaml_compact_tray),
            )
            .enabled_if(fx.xaml_native),
            Row::new(
                TB_WHEEL_VOL,
                "Громкость колёсиком мыши над панелью",
                "Прокрутка над панелью задач регулирует громкость, средняя кнопка — звук вкл./выкл.",
                Kind::Toggle(fx.wheel_volume),
            ),
        ]);
        if fx.xaml_native {
            let st = self.engine.dll_status();
            rows.push(Row::info(format!(
                "UWP XAML панель: деревьев {} · стилизовано узлов {}",
                st.uwp_trees, st.uwp_taskbar_nodes
            )));
        }
        rows.extend([
            Row::header("Панели"),
            Row::new(
                TB_TARGETS,
                "Какие панели менять",
                "Относится к фону, форме и прозрачности. Основная — на главном мониторе.",
                Kind::Choice(fx.targets.label().into()),
            ),
            Row::expander("Старый способ", false),
            Row::new(
                TB_ENABLED,
                "Прозрачность панели целиком",
                if own_background {
                    "Не действует, пока включён свой фон: он прозрачнее и не трогает значки."
                } else {
                    "Значки тоже бледнеют. Свой фон выше делает прозрачным только фон."
                },
                Kind::Toggle(fx.enabled),
            )
            .enabled_if(!own_background || fx.enabled),
            Row::new(
                TB_OPACITY,
                "Прозрачность панели",
                "Меньше процентов — прозрачнее. Пока курсор не на панели.",
                pct(fx.opacity),
            )
            .enabled_if(live),
            Row::new(
                TB_HOVER,
                "Показывать полностью при наведении",
                "Курсор над панелью делает её непрозрачной.",
                Kind::Toggle(fx.reveal_on_hover),
            )
            .enabled_if(live),
            Row::new(
                TB_MAX_OWN,
                "Отдельная прозрачность при развёрнутом окне",
                "Когда на том же мониторе есть окно, развёрнутое на весь экран.",
                Kind::Toggle(fx.maximized_own),
            )
            .enabled_if(live),
            Row::new(
                TB_MAX_OPACITY,
                "Прозрачность при развёрнутом окне",
                "Используется вместо обычной, пока окно развёрнуто.",
                pct(fx.maximized_opacity),
            )
            .enabled_if(live && fx.maximized_own),
            Row::new(
                TB_TINT,
                "Оттенок фона",
                "Цвет подмешивается под заливку панели, поэтому выглядит приглушённым.",
                Kind::Choice(fx.tint.label().into()),
            )
            .enabled_if(live),
            Row::new(
                TB_COLOR,
                "Цвет оттенка",
                "Нажмите, чтобы выбрать цвет.",
                Kind::Color(fx.tint_color),
            )
            .enabled_if(tinted),
            Row::new(
                TB_STRENGTH,
                "Сила оттенка",
                "0% — без оттенка.",
                Kind::Slider {
                    value: i32::from(fx.tint_strength),
                    min: 0,
                    max: 100,
                    unit: "%",
                },
            )
            .enabled_if(tinted),
        ]);
        rows
    }

    pub(super) fn rows_options(&self) -> Vec<Row> {
        self.rows_options_for(self.shell_draft)
    }

    /// Строки параметров панели для набора `settings` (черновик или текущий).
    pub(super) fn rows_options_for(&self, settings: Option<shell::ShellSettings>) -> Vec<Row> {
        use id::*;
        let mut rows = Vec::new();
        match settings {
            Some(s) => {
                let name = |list: &[&str], index: u32| {
                    list.get(index as usize).copied().unwrap_or("—").to_owned()
                };
                rows.extend([
                    Row::header("Значки и поиск"),
                    Row::new(
                        TB_ALIGN,
                        "Выравнивание значков",
                        "Положение кнопки «Пуск» и приложений.",
                        Kind::Choice(
                            if s.taskbar_center {
                                "По центру"
                            } else {
                                "Слева"
                            }
                            .into(),
                        ),
                    ),
                    Row::new(
                        TB_SEARCH,
                        "Поиск на панели",
                        "Вид поиска рядом с кнопкой «Пуск».",
                        Kind::Choice(name(&SEARCH, s.search_mode)),
                    ),
                    Row::new(
                        TB_TASKVIEW,
                        "Кнопка «Представление задач»",
                        "Рабочие столы и список окон.",
                        Kind::Toggle(s.task_view),
                    ),
                    Row::new(
                        TB_WIDGETS,
                        "Кнопка «Виджеты»",
                        "Панель виджетов у левого края.",
                        Kind::Toggle(s.widgets),
                    ),
                    Row::header("Кнопки приложений"),
                    Row::new(
                        TB_GROUPING,
                        "Объединение кнопок",
                        "Как группировать окна одного приложения на основной панели.",
                        Kind::Choice(name(&GROUPING, s.grouping)),
                    ),
                    Row::new(
                        TB_GROUPING2,
                        "Объединение кнопок на других мониторах",
                        "То же для дополнительных панелей.",
                        Kind::Choice(name(&GROUPING, s.grouping_secondary)),
                    ),
                    Row::new(
                        TB_BADGES,
                        "Значки уведомлений на кнопках",
                        "Счётчики и отметки на кнопках приложений.",
                        Kind::Toggle(s.badges),
                    ),
                    Row::new(
                        TB_FLASH,
                        "Мигание кнопок приложений",
                        "Приложение может привлекать внимание миганием.",
                        Kind::Toggle(s.flashing),
                    ),
                    Row::new(
                        TB_ENDTASK,
                        "«Завершить задачу» в меню кнопки",
                        "Команда в контекстном меню кнопки приложения.",
                        Kind::Toggle(s.end_task),
                    ),
                    Row::header("Несколько мониторов"),
                    Row::new(
                        TB_MULTIMON,
                        "Панель на всех мониторах",
                        "Показывать панель задач на каждом мониторе.",
                        Kind::Toggle(s.multi_monitor_taskbar),
                    ),
                    Row::new(
                        TB_MM_MODE,
                        "Кнопки приложений на нескольких мониторах",
                        if s.multi_monitor_taskbar {
                            "На каких панелях видны кнопки открытых окон."
                        } else {
                            "Доступно, когда панель показывается на всех мониторах."
                        },
                        Kind::Choice(name(&MM_MODE, s.multi_monitor_mode)),
                    )
                    .enabled_if(s.multi_monitor_taskbar),
                    Row::header("Часы и угол"),
                    Row::new(
                        TB_SECONDS,
                        "Секунды в часах",
                        "Показывать секунды в системных часах.",
                        Kind::Toggle(s.clock_seconds),
                    ),
                    Row::new(
                        TB_DESKTOP,
                        "Угол «Показать рабочий стол»",
                        "Нажатие у правого края панели сворачивает окна.",
                        Kind::Toggle(s.show_desktop_corner),
                    ),
                    Row::header("Размер, задержки и Проводник"),
                    Row::new(
                        TB_OPT_SIZE,
                        "Размер панели задач",
                        "Маленькая, обычная или крупная панель (`TaskbarSi`).",
                        Kind::Choice(
                            match s.taskbar_size {
                                0 => "Маленькая",
                                2 => "Крупная",
                                _ => "Обычная",
                            }
                            .into(),
                        ),
                    ),
                    Row::new(
                        TB_OPT_HOVER_DELAY,
                        "Задержка предпросмотра при наведении",
                        "Через сколько миллисекунд всплывает эскиз окна.",
                        Kind::Choice(
                            match s.hover_preview_delay {
                                0..=100 => "Мгновенно (0 мс)",
                                101..=800 => "Обычно (400 мс)",
                                _ => "Медленно (1500 мс)",
                            }
                            .into(),
                        ),
                    ),
                    Row::new(
                        TB_OPT_LAST_ACTIVE,
                        "Клик открывает последнее активное окно",
                        "Удобно переключает группу окон без миниатюр (`LastActiveClick`).",
                        Kind::Toggle(s.last_active_click),
                    ),
                    Row::new(
                        TB_OPT_HIDE_EXT,
                        "Скрывать расширения известных файлов",
                        "Отключите, чтобы видеть .exe, .dll и .json целиком.",
                        Kind::Toggle(s.hide_file_ext),
                    ),
                    Row::new(
                        TB_OPT_HIDDEN,
                        "Скрытые файлы и папки",
                        "Отображение системных/скрытых файлов в Проводнике.",
                        Kind::Choice(
                            if s.show_hidden == 1 {
                                "Показывать"
                            } else {
                                "Скрывать"
                            }
                            .into(),
                        ),
                    ),
                    Row::new(
                        TB_OPT_LAUNCH,
                        "Открывать Проводник на разделе",
                        "Стартовая страница новых вкладок Проводника.",
                        Kind::Choice(
                            if s.launch_to == 1 {
                                "Этот компьютер"
                            } else {
                                "Главная"
                            }
                            .into(),
                        ),
                    ),
                    Row::new(
                        TB_OPT_CHECKBOX,
                        "Флажки для выбора элементов",
                        "Чекбоксы при наведении на файлы и папки (`AutoCheckSelect`).",
                        Kind::Toggle(s.auto_check_select),
                    ),
                    Row::new(
                        TB_OPT_FULLPATH,
                        "Полный путь в заголовке Проводника",
                        "Показывать полный путь папки в заголовке (`FullPath`).",
                        Kind::Toggle(s.full_path_title),
                    ),
                ]);
            }
            None => rows.push(Row::info("Параметры панели Windows сейчас недоступны.")),
        }
        rows.extend([
            Row::header("Сразу, без «Применить»"),
            Row::new(
                TB_AUTOHIDE,
                "Автоскрытие панели",
                "Скрывать панель, пока курсор не у края экрана.",
                Kind::Toggle(self.autohide.unwrap_or(false)),
            )
            .enabled_if(self.autohide.is_some()),
            Row::new(
                TB_SETTINGS,
                "Положение и размер панели",
                "Меняются в штатных параметрах Windows.",
                Kind::Button("Параметры Windows ↗".into()),
            ),
        ]);
        rows
    }

    pub(super) fn rows_tray(&self) -> Vec<Row> {
        let filter = self.filter_text();
        let mut rows = vec![
            Row::header("Значки приложений"),
            Row::info("Включённый значок всегда виден на панели, остальные — в меню переполнения."),
        ];
        let before = rows.len();
        for (index, icon) in self.tray_icons.iter().enumerate() {
            if !Self::matches(&filter, &icon.name, &icon.path) {
                continue;
            }
            rows.push(Row::new(
                id::TRAY_ICON + index as u32,
                icon.name.clone(),
                icon.path.clone(),
                Kind::Toggle(icon.promoted),
            ));
        }
        if rows.len() == before {
            rows.push(Row::info(if self.tray_icons.is_empty() {
                "Приложений со значками в трее не найдено.".to_owned()
            } else {
                format!("Ничего не найдено по запросу «{filter}».")
            }));
        }
        rows
    }

    /// Подходит ли строка под запрос поиска (`filter` уже в нижнем регистре).
    fn matches(filter: &str, title: &str, hint: &str) -> bool {
        filter.is_empty()
            || title.to_lowercase().contains(filter)
            || hint.to_lowercase().contains(filter)
    }

    pub(super) fn row_matches(filter: &str, title: &str, hint: &str) -> bool {
        Self::matches(filter, title, hint)
    }

    pub(super) fn rows_menu_general(&self) -> Vec<Row> {
        let mut rows = vec![
            Row::header("Общее"),
            Row::new(
                id::MENU_CLASSIC,
                "Классическое меню сразу",
                "Без шага «Показать дополнительные параметры». Нужен перезапуск Проводника.",
                Kind::Toggle(self.menu_inv.as_ref().is_some_and(|inv| inv.classic)),
            )
            .enabled_if(self.menu_inv.is_some()),
            Row::new(
                id::MENU_OPENTAKT,
                "Пункт «Открыть Такт» в меню",
                "Добавляет или убирает команду для выбранной области меню.",
                Kind::Button("Выбрать область ▾".into()),
            ),
        ];
        rows.extend(self.background_rows(BgTarget::Menu));
        rows.push(Row::info(
            "Фон действует на современное меню Windows 11 (Проводник, рабочий стол, панель задач) и классические меню программ. Меню самого Такта не меняется.",
        ));
        rows
    }

    pub(super) fn rows_menu_items(&self) -> Vec<Row> {
        let filter = self.filter_text();
        let mut rows = Vec::new();
        let Some(inventory) = &self.menu_inv else {
            rows.push(Row::info("Меню не удалось прочитать."));
            return rows;
        };
        for (index, item) in inventory.items.iter().enumerate() {
            if !Self::matches(&filter, &item.title, &item.detail) {
                continue;
            }
            let hint = if item.locked {
                format!(
                    "{} · скрыт вне Такта, поэтому Такт его не меняет",
                    item.detail
                )
            } else {
                item.detail.clone()
            };
            rows.push(
                Row::new(
                    id::MENU_ITEM + index as u32,
                    item.title.clone(),
                    hint,
                    Kind::Toggle(item.visible),
                )
                .enabled_if(!item.locked),
            );
        }
        if rows.is_empty() && !filter.is_empty() {
            rows.push(Row::info(format!(
                "Ничего не найдено по запросу «{filter}»."
            )));
        }
        rows
    }

    // ---- события строк ---------------------------------------------------

    /// Событие строки параметра со страницы.
    pub(super) fn row_event(&mut self, row: u32, event: Event) {
        match self.page {
            Page::ExplorerFx | Page::SecShell => self.explorer_event(row, event),
            Page::TaskbarFx => self.taskbar_event(row, event),
            Page::TaskbarOptions => self.options_event(row, event),
            Page::TrayIcons => self.tray_event(row, event),
            Page::ContextMenu => self.menu_event(row, event),
            Page::Personalize => self.personalize_event(row, event),
            Page::WindowStyle => self.window_style_event(row, event),
            Page::Optimizer => self.optimizer_event(row, event),
            Page::Startup => self.startup_event(row, event),
            Page::Appearance => self.displays_event(row, event),
            _ => {}
        }
        self.invalidate();
    }

    pub(super) fn rows_personalize(&self) -> Vec<Row> {
        use id::*;
        let bg = &self.style.background;
        let mut rows = vec![
            Row::header("Фон и прозрачность"),
            Row::new(
                APP_KEEP_INACTIVE,
                "Сохранять прозрачность, когда окно неактивно",
                "Материал окна и прозрачность не пропадают при переключении на другое окно.",
                Kind::Toggle(self.style.keep_inactive),
            ),
            Row::new(
                APP_TRANSPARENCY,
                "Прозрачность окна",
                "0% — стандартная плотность. Больше процентов — окно сильнее просвечивает.",
                Kind::Slider {
                    value: i32::from(self.style.transparency),
                    min: 0,
                    max: i32::from(theme::Style::MAX_TRANSPARENCY),
                    unit: "%",
                },
            ),
            Row::new(
                APP_DIM,
                "Затемнение фона",
                "Затемняет или тонирует фон окна, чтобы текст и карточки оставались чёткими.",
                percent(bg.dim),
            ),
            Row::new(
                APP_DIM_COLOR,
                "Цвет затемнения",
                if bg.dim > 0 {
                    "Чёрный затемняет, белый осветляет."
                } else {
                    "Доступно, когда затемнение больше 0%."
                },
                Kind::Color(bg.dim_color),
            )
            .enabled_if(bg.dim > 0),
            Row::expander("Фоновое изображение", true),
            Row::new(
                APP_BG_ENABLED,
                "Фоновое изображение или GIF",
                "Картинка или анимированный GIF на фоне окна Такта поверх материала.",
                Kind::Toggle(bg.enabled),
            ),
            Row::new(
                APP_BG_IMAGE,
                "Файл изображения",
                if !bg.enabled {
                    "Доступно, когда включено фоновое изображение.".to_string()
                } else if bg.image.is_empty() {
                    "Не выбран. PNG, JPEG, BMP, WebP и GIF.".to_string()
                } else {
                    format!("Сейчас: {}", file_label(&bg.image))
                },
                Kind::Button("Выбрать файл…".into()),
            )
            .enabled_if(bg.enabled),
            Row::new(
                APP_BG_FIT,
                "Подгонка",
                if bg.enabled {
                    "Как картинка заполняет окно."
                } else {
                    "Доступно, когда включено фоновое изображение."
                },
                Kind::Choice(bg.fit.label().into()),
            )
            .enabled_if(bg.enabled),
            Row::new(
                APP_BG_OPACITY,
                "Непрозрачность картинки",
                "Меньше процентов — сильнее проступает материал или цвет окна.",
                percent(bg.opacity),
            )
            .enabled_if(bg.enabled),
            Row::new(
                APP_BG_BLUR,
                "Размытие",
                "Размывает фоновую картинку или GIF. Содержимое окна остаётся резким.",
                percent(bg.blur),
            )
            .enabled_if(bg.enabled),
            Row::new(
                APP_BG_ANIMATE,
                "Анимация GIF",
                "Выключенная показывает первый кадр и не нагружает процессор.",
                Kind::Toggle(bg.animate),
            )
            .enabled_if(bg.enabled),
        ];
        if bg.enabled && !bg.image.is_empty() {
            let status = self.app_bg.status();
            let mut info = if status.preparing {
                "Готовится изображение…".to_string()
            } else if status.frames > 1 {
                format!("Кадров GIF: {}", status.frames)
            } else if status.frames == 1 {
                "Изображение загружено".to_string()
            } else {
                String::new()
            };
            if let Some(error) = status.error {
                info = format!("Изображение не показано. {error}");
            }
            if !info.is_empty() {
                rows.push(Row::info(info));
            }
        }
        rows
    }

    fn save_style(&mut self) {
        if let Err(error) = self.style.save() {
            self.feedback = Some((true, format!("Оформление не сохранено. {error}")));
        }
    }

    fn personalize_event(&mut self, row: u32, event: Event) {
        use id::*;
        let activate = event == Event::Activate;
        match row {
            APP_KEEP_INACTIVE if activate => {
                self.style.keep_inactive ^= true;
                self.save_style();
                self.apply_style();
            }
            APP_BG_ENABLED if activate => {
                self.style.background.enabled ^= true;
                self.save_style();
                self.apply_style();
            }
            APP_BG_ANIMATE if activate => {
                self.style.background.animate ^= true;
                self.save_style();
                self.apply_style();
            }
            APP_BG_IMAGE if activate => match profiles::pick_image(self.hwnd) {
                Ok(Some(path)) => {
                    self.style.background.image = path.display().to_string();
                    self.style.background.enabled = true;
                    self.save_style();
                    self.apply_style();
                }
                Ok(None) => {}
                Err(error) => self.report(Err(error), ""),
            },
            APP_BG_FIT => {
                let labels = media::Fit::ALL.map(media::Fit::label);
                let current = media::Fit::ALL
                    .iter()
                    .position(|f| *f == self.style.background.fit)
                    .unwrap_or(0);
                if let Some(index) = self.choose(row, &labels, current, event) {
                    self.style.background.fit = media::Fit::ALL[index];
                    self.save_style();
                    self.apply_style();
                }
            }
            APP_DIM_COLOR if activate => {
                if let Some(color) = self.pick_color(self.style.background.dim_color) {
                    self.style.background.dim_color = color;
                    self.save_style();
                    self.apply_style();
                }
            }
            APP_TRANSPARENCY => {
                if let Some((value, save)) = slider_range(
                    event,
                    i32::from(self.style.transparency),
                    0,
                    i32::from(theme::Style::MAX_TRANSPARENCY),
                ) {
                    self.style.transparency = value as u8;
                    if save {
                        self.save_style();
                        self.apply_style();
                    } else {
                        theme::apply_transparency(
                            self.hwnd,
                            &self.style,
                            &self.tokens,
                            self.active,
                        );
                    }
                }
            }
            APP_DIM | APP_BG_OPACITY | APP_BG_BLUR => {
                let is_blur = row == APP_BG_BLUR;
                let slot = match row {
                    APP_DIM => &mut self.style.background.dim,
                    APP_BG_OPACITY => &mut self.style.background.opacity,
                    _ => &mut self.style.background.blur,
                };
                if let Some((value, save)) = slider_range(event, i32::from(*slot), 0, 100) {
                    *slot = value as u8;
                    if save {
                        self.save_style();
                        if is_blur {
                            self.apply_style();
                        }
                    }
                }
            }
            _ => {}
        }
    }

    /// Всплывающее меню выбора под строкой. `Step` переключает соседний вариант.
    pub(super) fn rows_window_style(&self) -> Vec<Row> {
        use id::*;
        let ws = &self.win_style;
        let on = ws.enabled;
        let mut rows = vec![
            Row::header("Глобальный стиль сторонних окон (DWM)"),
            Row::new(
                WS_ENABLED,
                "Применять стиль к окнам программ",
                "Меняет материал, углы, заголовок и рамки сторонних окон, пока запущен Такт. При выходе всё возвращается.",
                Kind::Toggle(on),
            ),
            Row::new(
                WS_SCOPE,
                "Область действия",
                "Применять ко всем видимым окнам или только к активному окну.",
                Kind::Choice(ws.scope.label().into()),
            )
            .enabled_if(on),
            Row::new(
                WS_BACKDROP,
                "Материал подложки окна",
                "Принудительно задаёт Mica, Mica Alt или Акрил через DWM.",
                Kind::Choice(ws.backdrop.label().into()),
            )
            .enabled_if(on),
            Row::new(
                WS_DARK,
                "Тёмный/светлый заголовок",
                "Переопределяет цвет шапки у классических Win32-приложений.",
                Kind::Choice(ws.dark_titlebar.label().into()),
            )
            .enabled_if(on),
            Row::new(
                WS_CORNERS,
                "Скругление углов окон",
                "Обычные, малый радиус или острые углы.",
                Kind::Choice(ws.corners.label().into()),
            )
            .enabled_if(on),
            Row::header("Рамки и заголовок"),
            Row::new(
                WS_BORDER_MODE,
                "Режим рамки окон",
                "Свой цвет активной/неактивной рамки или полное скрытие границ (Windows 11).",
                Kind::Choice(ws.border_mode.label().into()),
            )
            .enabled_if(on),
            Row::new(
                WS_ACTIVE_BORDER,
                "Цвет рамки активного окна",
                "Подсвечивает окно в фокусе.",
                Kind::Color(ws.active_border_color),
            )
            .enabled_if(on && ws.border_mode == win_styler::ColorMode::Custom),
            Row::new(
                WS_INACTIVE_BORDER,
                "Цвет рамки неактивных окон",
                "Приглушённый цвет остальных окон.",
                Kind::Color(ws.inactive_border_color),
            )
            .enabled_if(on && ws.border_mode == win_styler::ColorMode::Custom),
            Row::new(
                WS_CAPTION_MODE,
                "Цвет полосы заголовка",
                "Кастомный цвет заголовка окна (DWMWA_CAPTION_COLOR).",
                Kind::Choice(ws.caption_mode.label().into()),
            )
            .enabled_if(on),
            Row::new(
                WS_CAPTION_COLOR,
                "Цвет заголовка",
                "Применяется к верхней полосе окна.",
                Kind::Color(ws.caption_color),
            )
            .enabled_if(on && ws.caption_mode == win_styler::ColorMode::Custom),
            Row::header("Управление окнами"),
            Row::new(
                WS_HOTKEY_TOPMOST,
                "Горячая клавиша «Поверх всех окон» (Ctrl+Alt+T)",
                "Нажатие Ctrl+Alt+T закрепляет или открепляет активное окно поверх остальных.",
                Kind::Toggle(ws.hotkey_topmost),
            ),
        ];
        if on || self.win_styler.pinned_count() > 0 {
            rows.push(Row::info(format!(
                "Стилизовано окон: {} · закреплено поверх всех: {}",
                self.win_styler.styled_count(),
                self.win_styler.pinned_count()
            )));
        }
        rows
    }

    fn window_style_event(&mut self, row: u32, event: Event) {
        use id::*;
        let activate = event == Event::Activate;
        let mut save = false;
        match row {
            WS_ENABLED if activate => {
                self.win_style.enabled ^= true;
                save = true;
            }
            WS_HOTKEY_TOPMOST if activate => {
                self.win_style.hotkey_topmost ^= true;
                save = true;
            }
            WS_SCOPE => {
                let labels = win_styler::StyleScope::ALL.map(win_styler::StyleScope::label);
                let cur = win_styler::StyleScope::ALL
                    .iter()
                    .position(|v| *v == self.win_style.scope)
                    .unwrap_or(0);
                if let Some(i) = self.choose(row, &labels, cur, event) {
                    self.win_style.scope = win_styler::StyleScope::ALL[i];
                    save = true;
                }
            }
            WS_BACKDROP => {
                let labels = win_styler::WinBackdrop::ALL.map(win_styler::WinBackdrop::label);
                let cur = win_styler::WinBackdrop::ALL
                    .iter()
                    .position(|v| *v == self.win_style.backdrop)
                    .unwrap_or(0);
                if let Some(i) = self.choose(row, &labels, cur, event) {
                    self.win_style.backdrop = win_styler::WinBackdrop::ALL[i];
                    save = true;
                }
            }
            WS_DARK => {
                let labels = win_styler::DarkTitlebar::ALL.map(win_styler::DarkTitlebar::label);
                let cur = win_styler::DarkTitlebar::ALL
                    .iter()
                    .position(|v| *v == self.win_style.dark_titlebar)
                    .unwrap_or(0);
                if let Some(i) = self.choose(row, &labels, cur, event) {
                    self.win_style.dark_titlebar = win_styler::DarkTitlebar::ALL[i];
                    save = true;
                }
            }
            WS_CORNERS => {
                let labels = win_styler::WinCorners::ALL.map(win_styler::WinCorners::label);
                let cur = win_styler::WinCorners::ALL
                    .iter()
                    .position(|v| *v == self.win_style.corners)
                    .unwrap_or(0);
                if let Some(i) = self.choose(row, &labels, cur, event) {
                    self.win_style.corners = win_styler::WinCorners::ALL[i];
                    save = true;
                }
            }
            WS_BORDER_MODE => {
                let labels = win_styler::ColorMode::BORDER_ALL.map(win_styler::ColorMode::label);
                let cur = win_styler::ColorMode::BORDER_ALL
                    .iter()
                    .position(|v| *v == self.win_style.border_mode)
                    .unwrap_or(0);
                if let Some(i) = self.choose(row, &labels, cur, event) {
                    self.win_style.border_mode = win_styler::ColorMode::BORDER_ALL[i];
                    save = true;
                }
            }
            WS_CAPTION_MODE => {
                let labels = win_styler::ColorMode::CAPTION_ALL.map(win_styler::ColorMode::label);
                let cur = win_styler::ColorMode::CAPTION_ALL
                    .iter()
                    .position(|v| *v == self.win_style.caption_mode)
                    .unwrap_or(0);
                if let Some(i) = self.choose(row, &labels, cur, event) {
                    self.win_style.caption_mode = win_styler::ColorMode::CAPTION_ALL[i];
                    save = true;
                }
            }
            WS_ACTIVE_BORDER if activate => {
                if let Some(c) = self.pick_color(self.win_style.active_border_color) {
                    self.win_style.active_border_color = c;
                    save = true;
                }
            }
            WS_INACTIVE_BORDER if activate => {
                if let Some(c) = self.pick_color(self.win_style.inactive_border_color) {
                    self.win_style.inactive_border_color = c;
                    save = true;
                }
            }
            WS_CAPTION_COLOR if activate => {
                if let Some(c) = self.pick_color(self.win_style.caption_color) {
                    self.win_style.caption_color = c;
                    save = true;
                }
            }
            _ => {}
        }
        if save {
            self.win_style.sanitize();
            if let Err(err) = self.win_style.save() {
                self.feedback = Some((true, format!("Не удалось сохранить стили окон: {err}")));
            }
            self.effects_changed(false);
        }
    }

    pub(super) fn rows_optimizer(&self) -> Vec<Row> {
        use id::*;
        let mut rows = vec![
            Row::header("Отклик в реальном времени (до выхода из Такта)"),
            Row::new(
                OPT_TIMER_1MS,
                "Таймер высокой точности (1 мс)",
                "Вызывает timeBeginPeriod(1): снижает джиттер ввода, кадров и аудио. Автоматически снимается при выходе.",
                Kind::Toggle(self.high_res_timer.is_active()),
            ),
            Row::header("Твики отзывчивости Windows (HKCU, с откатом)"),
        ];
        if let Some(d) = self.opt_draft {
            rows.extend([
                Row::new(
                    OPT_FAST_MENUS,
                    "Мгновенное открытие меню (MenuShowDelay = 20 мс)",
                    "Убирает 400-мс задержку при открытии вложенных меню.",
                    Kind::Toggle(d.fast_menus),
                ),
                Row::new(
                    OPT_ZERO_DELAY,
                    "Нулевая задержка автозапуска (StartupDelayInMSec = 0)",
                    "Программы после входа стартуют без искусственной паузы.",
                    Kind::Toggle(d.zero_startup_delay),
                ),
                Row::new(
                    OPT_MOUSE_ACCEL,
                    "Отключить акселерацию мыши (1:1 ввод)",
                    "Отключает «Повышенную точность установки указателя».",
                    Kind::Toggle(d.disable_mouse_accel),
                ),
                Row::new(
                    OPT_BING,
                    "Отключить веб-поиск Bing в меню «Пуск»",
                    "Убирает сетевые запросы и задержку при локальном поиске.",
                    Kind::Toggle(d.disable_bing_search),
                ),
                Row::new(
                    OPT_TIPS_ADS,
                    "Отключить советы и рекомендации Windows",
                    "Выключает рекламные блоки ContentDeliveryManager.",
                    Kind::Toggle(d.disable_tips_ads),
                ),
                Row::new(
                    OPT_GAME_MODE,
                    "Игровой режим Windows",
                    "Приоритизирует полноэкранные игры (AutoGameModeEnabled).",
                    Kind::Toggle(d.game_mode),
                ),
                Row::new(
                    OPT_NO_SHAKE,
                    "Отключить Aero Shake (сворачивание при встряхивании)",
                    "Перетаскивание окна не сворачивает остальные окна.",
                    Kind::Toggle(d.disable_shake),
                ),
                Row::new(
                    OPT_FAST_SHUTDOWN,
                    "Ускорить закрытие зависших программ (2 с)",
                    "WaitToKillAppTimeout = 2000 мс вместо 20 000 мс.",
                    Kind::Toggle(d.fast_app_shutdown),
                ),
            ]);
        } else {
            rows.push(Row::info("Не удалось прочитать параметры оптимизации."));
        }
        rows
    }

    fn optimizer_event(&mut self, row: u32, event: Event) {
        use id::*;
        if event != Event::Activate {
            return;
        }
        if row == OPT_TIMER_1MS {
            let next = !self.high_res_timer.is_active();
            let active = self.high_res_timer.set_enabled(next);
            self.feedback = Some((
                false,
                if active {
                    "Таймер Windows переключён на 1 мс."
                } else {
                    "Системное разрешение таймера восстановлено."
                }
                .into(),
            ));
            return;
        }
        if row >= OPT_PROC_BASE {
            let idx = (row - OPT_PROC_BASE) as usize;
            if let Some(p) = self.opt_procs.get_mut(idx) {
                let pid = p.pid;
                let next_eco = !p.eco_mode;
                p.eco_mode = next_eco;
                let res = optimizer::set_process_eco(pid, next_eco);
                if res.is_err()
                    && let Some(p) = self.opt_procs.get_mut(idx)
                {
                    p.eco_mode = !next_eco;
                }
                self.report(
                    res,
                    if next_eco {
                        "Для процесса включён режим EcoQoS."
                    } else {
                        "Процессу возвращён обычный приоритет."
                    },
                );
            }
            return;
        }
        if let Some(d) = &mut self.opt_draft {
            let flag = match row {
                OPT_FAST_MENUS => &mut d.fast_menus,
                OPT_ZERO_DELAY => &mut d.zero_startup_delay,
                OPT_MOUSE_ACCEL => &mut d.disable_mouse_accel,
                OPT_BING => &mut d.disable_bing_search,
                OPT_TIPS_ADS => &mut d.disable_tips_ads,
                OPT_GAME_MODE => &mut d.game_mode,
                OPT_NO_SHAKE => &mut d.disable_shake,
                OPT_FAST_SHUTDOWN => &mut d.fast_app_shutdown,
                _ => return,
            };
            *flag = !*flag;
        }
    }

    fn startup_event(&mut self, row: u32, event: Event) {
        if event != Event::Activate || row < id::STARTUP_TOGGLE_BASE {
            return;
        }
        let idx = (row - id::STARTUP_TOGGLE_BASE) as usize;
        if let Some(item) = self.startup.get(idx)
            && item.can_toggle
        {
            let target = !item.enabled;
            let name = item.name.clone();
            let res = system::toggle_startup(&name, target);
            (self.startup, self.startup_partial) = system::startup();
            self.report(
                res,
                if target {
                    "Запись автозагрузки включена."
                } else {
                    "Запись автозагрузки отключена (без удаления)."
                },
            );
        }
    }

    fn displays_event(&mut self, row: u32, event: Event) {
        if row < id::MON_PREF_BASE {
            return;
        }
        let idx = (row - id::MON_PREF_BASE) as usize;
        let Some(m) = self.monitors.get(idx).cloned() else {
            return;
        };
        let cur_pref = self
            .monitor_store
            .profiles
            .iter()
            .find(|p| p.device_path == m.device_path)
            .map_or("system", |p| p.taskbar_preference.as_str());
        let opts = [
            ("Как в настройках панели", "system"),
            ("Всегда эффекты", "always"),
            ("Никогда не трогать", "never"),
        ];
        let labels = [opts[0].0, opts[1].0, opts[2].0];
        let cur = opts.iter().position(|o| o.1 == cur_pref).unwrap_or(0);
        if let Some(chosen) = self.choose(row, &labels, cur, event) {
            if let Some(p) = self
                .monitor_store
                .profiles
                .iter_mut()
                .find(|p| p.device_path == m.device_path)
            {
                p.taskbar_preference = opts[chosen].1.into();
            }
            let res = self.monitor_store.save();
            self.sync_global_hooks();
            self.effects_changed(false);
            self.report(res, "Правило панели задач для монитора сохранено.");
        }
    }

    /// Всплывающее меню выбора под строкой. `Step` переключает соседний вариант.
    fn choose(&self, row: u32, labels: &[&str], current: usize, event: Event) -> Option<usize> {
        match event {
            Event::Step(delta) => {
                let count = labels.len() as i32;
                Some((current as i32 + delta).rem_euclid(count.max(1)) as usize)
            }
            Event::Activate => {
                let (x, y) = self.anchor(Target::Row(row));
                select_popup_at(
                    self.hwnd,
                    x,
                    y,
                    labels
                        .iter()
                        .enumerate()
                        .map(|(index, label)| (*label, index == current)),
                )
            }
            _ => None,
        }
    }

    pub(super) fn pick_color(&self, current: u32) -> Option<u32> {
        let mut custom = [0u32; 16];
        let mut chooser = CHOOSECOLORW {
            lStructSize: size_of::<CHOOSECOLORW>() as u32,
            hwndOwner: self.hwnd,
            rgbResult: bgr(current),
            lpCustColors: custom.as_mut_ptr(),
            Flags: CC_FULLOPEN | CC_RGBINIT,
            ..unsafe { zeroed() }
        };
        (unsafe { ChooseColorW(&mut chooser) } != 0).then(|| bgr(chooser.rgbResult) & 0x00ff_ffff)
    }

    fn explorer_event(&mut self, row: u32, event: Event) {
        use id::*;
        if self.background_event(row, event) {
            return;
        }
        match row {
            EX_ENABLED if event == Event::Activate => {
                self.effects.explorer.enabled ^= true;
                self.effects_changed(true);
            }
            EX_SKIP_MAX if event == Event::Activate => {
                self.effects.explorer.skip_maximized ^= true;
                self.effects_changed(true);
            }
            EX_DLL_ENABLED if event == Event::Activate => {
                self.effects.explorer.dll_enhance ^= true;
                self.effects_changed(true);
            }
            EX_HOVER_COLOR..=EX_COLUMNS_TRANSPARENCY if self.effects.explorer.dll_enhance => {
                let Some((paint, is_color)) = explorer_paint(&mut self.effects.explorer, row)
                else {
                    return;
                };
                if is_color {
                    let current = paint.color;
                    if event == Event::Activate
                        && let Some(color) = self.pick_color(current)
                        && let Some((setting, _)) = explorer_paint(&mut self.effects.explorer, row)
                    {
                        setting.color = color;
                        self.effects_changed(true);
                    }
                } else if let Some((value, save)) = slider(event, 100 - paint.opacity, 0) {
                    paint.opacity = 100 - value;
                    self.effects_changed(save);
                }
            }
            EX_DLL_CMDBAR => {
                let labels =
                    effects::ExplorerCommandBar::ALL.map(effects::ExplorerCommandBar::label);
                let cur = effects::ExplorerCommandBar::ALL
                    .iter()
                    .position(|v| *v == self.effects.explorer.command_bar)
                    .unwrap_or(0);
                if let Some(i) = self.choose(row, &labels, cur, event) {
                    self.effects.explorer.command_bar = effects::ExplorerCommandBar::ALL[i];
                    self.effects_changed(true);
                }
            }
            EX_DLL_HEADER => {
                let labels =
                    effects::ExplorerHeaderStyle::ALL.map(effects::ExplorerHeaderStyle::label);
                let cur = effects::ExplorerHeaderStyle::ALL
                    .iter()
                    .position(|v| *v == self.effects.explorer.header_style)
                    .unwrap_or(0);
                if let Some(i) = self.choose(row, &labels, cur, event) {
                    self.effects.explorer.header_style = effects::ExplorerHeaderStyle::ALL[i];
                    self.effects_changed(true);
                }
            }
            EX_DLL_SCROLL => {
                let labels = effects::ExplorerScrollbarStyle::ALL
                    .map(effects::ExplorerScrollbarStyle::label);
                let cur = effects::ExplorerScrollbarStyle::ALL
                    .iter()
                    .position(|v| *v == self.effects.explorer.scrollbar_style)
                    .unwrap_or(0);
                if let Some(i) = self.choose(row, &labels, cur, event) {
                    self.effects.explorer.scrollbar_style = effects::ExplorerScrollbarStyle::ALL[i];
                    self.effects_changed(true);
                }
            }
            EX_DLL_SELECT => {
                let labels = effects::ExplorerSelectionStyle::ALL
                    .map(effects::ExplorerSelectionStyle::label);
                let cur = effects::ExplorerSelectionStyle::ALL
                    .iter()
                    .position(|v| *v == self.effects.explorer.selection_style)
                    .unwrap_or(0);
                if let Some(i) = self.choose(row, &labels, cur, event) {
                    self.effects.explorer.selection_style = effects::ExplorerSelectionStyle::ALL[i];
                    self.effects_changed(true);
                }
            }
            EX_DLL_CHROME_ALPHA => {
                if let Some((v, save)) =
                    slider_range(event, i32::from(self.effects.explorer.chrome_alpha), 0, 160)
                {
                    self.effects.explorer.chrome_alpha = v as u8;
                    self.effects_changed(save);
                }
            }
            EX_DLL_TAB_ALPHA => {
                if let Some((v, save)) = slider_range(
                    event,
                    i32::from(self.effects.explorer.selected_tab_alpha),
                    16,
                    180,
                ) {
                    self.effects.explorer.selected_tab_alpha = v as u8;
                    self.effects_changed(save);
                }
            }
            EX_COMPACT if event == Event::Activate => {
                let result = shell::ShellSettings::read().and_then(|current| {
                    let next = shell::ShellSettings {
                        explorer_compact: !current.explorer_compact,
                        ..current
                    };
                    shell::ShellSettings::apply(current, next)
                });
                self.read_shell_values();
                self.report(
                    result,
                    "Вид Проводника переключён. Откройте окно папки заново, если оно не изменилось.",
                );
            }
            EX_ACTIVE | EX_INACTIVE => {
                let target = if row == EX_ACTIVE {
                    &mut self.effects.explorer.active
                } else {
                    &mut self.effects.explorer.inactive
                };
                if let Some((value, save)) = slider(event, *target, effects::MIN_OPACITY) {
                    *target = value;
                    self.effects_changed(save);
                }
            }
            BD_HEADER => {
                let bd = &self.effects.explorer.background;
                let labels = backdrop::Header::ALL.map(backdrop::Header::label);
                let current = backdrop::Header::ALL
                    .iter()
                    .position(|v| *v == bd.header)
                    .unwrap_or(0);
                if let Some(index) = self.choose(row, &labels, current, event) {
                    self.effects.explorer.background.header = backdrop::Header::ALL[index];
                    self.effects_changed(true);
                }
            }
            BD_RESET if event == Event::Activate => {
                self.engine
                    .force_reset(effects::Kind::Explorer, &effects::SHELL_CLASSES);
                self.effects.explorer.background.enabled = false;
                self.effects_changed(true);
                self.report(Ok(()), "Окна Проводника возвращены к обычному виду.");
            }
            BG_TRAY if event == Event::Activate => {
                self.effects.background ^= true;
                self.effects_changed(true);
            }
            BG_AUTOSTART if event == Event::Activate => {
                let result = effects::set_autostart(!self.autostart);
                self.autostart = effects::autostart_enabled();
                self.report(
                    result,
                    if self.autostart {
                        "Такт будет запускаться вместе с Windows в трее."
                    } else {
                        "Автозапуск Такта выключен."
                    },
                );
            }
            _ => {}
        }
    }

    fn taskbar_event(&mut self, row: u32, event: Event) {
        use id::*;
        let activate = event == Event::Activate;
        match row {
            TB_ENABLED if activate => {
                self.effects.taskbar.enabled ^= true;
                self.effects_changed(true);
            }
            TB_HOVER if activate => {
                self.effects.taskbar.reveal_on_hover ^= true;
                self.effects_changed(true);
            }
            TB_MAX_OWN if activate => {
                self.effects.taskbar.maximized_own ^= true;
                self.effects_changed(true);
            }
            TB_OPACITY | TB_MAX_OPACITY | TB_STRENGTH => {
                let fx = &mut self.effects.taskbar;
                let (target, min) = match row {
                    TB_OPACITY => (&mut fx.opacity, effects::MIN_OPACITY),
                    TB_MAX_OPACITY => (&mut fx.maximized_opacity, effects::MIN_OPACITY),
                    _ => (&mut fx.tint_strength, 0),
                };
                if let Some((value, save)) = slider(event, *target, min) {
                    *target = value;
                    self.effects_changed(save);
                }
            }
            TB_TINT => {
                let labels = effects::Tint::ALL.map(effects::Tint::label);
                let current = effects::Tint::ALL
                    .iter()
                    .position(|tint| *tint == self.effects.taskbar.tint)
                    .unwrap_or(0);
                if let Some(index) = self.choose(row, &labels, current, event) {
                    self.effects.taskbar.tint = effects::Tint::ALL[index];
                    self.effects_changed(true);
                }
            }
            TB_TARGETS => {
                let labels = effects::Targets::ALL.map(effects::Targets::label);
                let current = effects::Targets::ALL
                    .iter()
                    .position(|target| *target == self.effects.taskbar.targets)
                    .unwrap_or(0);
                if let Some(index) = self.choose(row, &labels, current, event) {
                    self.effects.taskbar.targets = effects::Targets::ALL[index];
                    self.effects_changed(true);
                }
            }
            TB_COLOR if activate => {
                if let Some(color) = self.pick_color(self.effects.taskbar.tint_color) {
                    self.effects.taskbar.tint_color = color;
                    self.effects_changed(true);
                }
            }
            SH_ENABLED if activate => {
                self.effects.taskbar.shape.enabled ^= true;
                self.effects_changed(true);
            }
            SH_TRAY if activate => {
                self.effects.taskbar.shape.tray_island ^= true;
                self.effects_changed(true);
            }
            SH_DYN_MAX if activate => {
                self.effects.taskbar.shape.dynamic_maximized ^= true;
                self.effects_changed(true);
            }
            SH_BORDER_ON if activate => {
                self.effects.taskbar.shape.border_enabled ^= true;
                self.effects_changed(true);
            }
            SH_BORDER_COLOR if activate => {
                if let Some(c) = self.pick_color(self.effects.taskbar.shape.border_color) {
                    self.effects.taskbar.shape.border_color = c;
                    self.effects_changed(true);
                }
            }
            SH_BORDER_ALPHA => {
                if let Some((v, save)) = slider_range(
                    event,
                    i32::from(self.effects.taskbar.shape.border_opacity),
                    10,
                    100,
                ) {
                    self.effects.taskbar.shape.border_opacity = v as u8;
                    self.effects_changed(save);
                }
            }
            SH_BORDER_WIDTH => {
                if let Some((v, save)) = slider_range(
                    event,
                    i32::from(self.effects.taskbar.shape.border_width),
                    1,
                    3,
                ) {
                    self.effects.taskbar.shape.border_width = v as u8;
                    self.effects_changed(save);
                }
            }
            SH_STRIP_TOP if activate => {
                self.effects.taskbar.shape.strip_top_line ^= true;
                self.effects_changed(true);
            }
            TB_BG_HOVER if activate => {
                self.effects.taskbar.bg_reveal_on_hover ^= true;
                self.effects_changed(true);
            }
            TB_BG_MAX_OWN if activate => {
                self.effects.taskbar.bg_maximized_own ^= true;
                self.effects_changed(true);
            }
            TB_BG_MAX_SEE => {
                if let Some((v, save)) = slider_range(
                    event,
                    i32::from(self.effects.taskbar.bg_maximized_see_through),
                    0,
                    i32::from(backdrop::Settings::MAX_SEE_THROUGH),
                ) {
                    self.effects.taskbar.bg_maximized_see_through = v as u8;
                    self.effects_changed(save);
                }
            }
            TB_XAML_NATIVE if activate => {
                self.effects.taskbar.xaml_native ^= true;
                self.effects_changed(true);
            }
            TB_XAML_HIDE_BORDER if activate => {
                self.effects.taskbar.xaml_hide_border ^= true;
                self.effects_changed(true);
            }
            TB_XAML_SPACING => {
                if let Some((v, save)) = slider_range(
                    event,
                    i32::from(self.effects.taskbar.xaml_icon_spacing),
                    -4,
                    16,
                ) {
                    self.effects.taskbar.xaml_icon_spacing = v as i8;
                    self.effects_changed(save);
                }
            }
            TB_XAML_INDICATOR => {
                let labels = effects::TaskbarIndicator::ALL.map(effects::TaskbarIndicator::label);
                let cur = effects::TaskbarIndicator::ALL
                    .iter()
                    .position(|v| *v == self.effects.taskbar.xaml_indicator)
                    .unwrap_or(0);
                if let Some(i) = self.choose(row, &labels, cur, event) {
                    self.effects.taskbar.xaml_indicator = effects::TaskbarIndicator::ALL[i];
                    self.effects_changed(true);
                }
            }
            TB_XAML_COMPACT_TRAY if activate => {
                self.effects.taskbar.xaml_compact_tray ^= true;
                self.effects_changed(true);
            }
            TB_WHEEL_VOL if activate => {
                self.effects.taskbar.wheel_volume ^= true;
                self.effects_changed(true);
            }
            SH_MODE => {
                let labels = taskbar_shape::Mode::ALL.map(taskbar_shape::Mode::label);
                let current = taskbar_shape::Mode::ALL
                    .iter()
                    .position(|mode| *mode == self.effects.taskbar.shape.mode)
                    .unwrap_or(0);
                if let Some(index) = self.choose(row, &labels, current, event) {
                    self.effects.taskbar.shape.mode = taskbar_shape::Mode::ALL[index];
                    self.effects_changed(true);
                }
            }
            SH_RADIUS | SH_GAP | SH_MARGIN | SH_PADDING | SH_INSET_TOP | SH_INSET_BOTTOM
            | SH_SHIFT => {
                let shape = &mut self.effects.taskbar.shape;
                let (current, min, max) = match row {
                    SH_RADIUS => (
                        i32::from(shape.radius),
                        0,
                        i32::from(taskbar_shape::Shape::MAX_RADIUS),
                    ),
                    SH_GAP => (
                        i32::from(shape.edge_gap),
                        0,
                        i32::from(taskbar_shape::Shape::MAX_GAP),
                    ),
                    SH_MARGIN => (
                        i32::from(shape.side_margin),
                        0,
                        i32::from(taskbar_shape::Shape::MAX_MARGIN),
                    ),
                    SH_INSET_TOP => (
                        i32::from(shape.inset_top),
                        0,
                        i32::from(taskbar_shape::Shape::MAX_INSET),
                    ),
                    SH_INSET_BOTTOM => (
                        i32::from(shape.inset_bottom),
                        0,
                        i32::from(taskbar_shape::Shape::MAX_INSET),
                    ),
                    SH_SHIFT => (
                        i32::from(shape.side_shift),
                        -i32::from(taskbar_shape::Shape::MAX_SHIFT),
                        i32::from(taskbar_shape::Shape::MAX_SHIFT),
                    ),
                    _ => (
                        i32::from(shape.dock_padding),
                        0,
                        i32::from(taskbar_shape::Shape::MAX_PADDING),
                    ),
                };
                if let Some((value, save)) = slider_range(event, current, min, max) {
                    match row {
                        SH_RADIUS => shape.radius = value as u8,
                        SH_GAP => shape.edge_gap = value as u8,
                        SH_MARGIN => shape.side_margin = value as u16,
                        SH_INSET_TOP => shape.inset_top = value as u8,
                        SH_INSET_BOTTOM => shape.inset_bottom = value as u8,
                        SH_SHIFT => shape.side_shift = value as i16,
                        _ => shape.dock_padding = value as u8,
                    }
                    self.effects_changed(save);
                }
            }
            _ => {}
        }
    }

    fn options_event(&mut self, row: u32, event: Event) {
        use id::*;
        let activate = event == Event::Activate;
        match row {
            TB_AUTOHIDE if activate => {
                let target = !self.autohide.unwrap_or(false);
                let result = shell::set_auto_hide(target);
                self.autohide = shell::auto_hide().ok();
                self.report(
                    result,
                    if target {
                        "Автоскрытие панели включено."
                    } else {
                        "Автоскрытие панели выключено."
                    },
                );
            }
            TB_SETTINGS if activate => self.link("ms-settings:taskbar"),
            TB_ALIGN | TB_SEARCH | TB_GROUPING | TB_GROUPING2 | TB_MM_MODE => {
                let Some(mut draft) = self.shell_draft else {
                    return;
                };
                let picked = match row {
                    TB_ALIGN => self
                        .choose(
                            row,
                            &["По центру", "Слева"],
                            usize::from(!draft.taskbar_center),
                            event,
                        )
                        .map(|index| draft.taskbar_center = index == 0),
                    TB_SEARCH => self
                        .choose(row, &SEARCH, draft.search_mode as usize, event)
                        .map(|index| draft.search_mode = index as u32),
                    TB_GROUPING => self
                        .choose(row, &GROUPING, draft.grouping as usize, event)
                        .map(|index| draft.grouping = index as u32),
                    TB_GROUPING2 => self
                        .choose(row, &GROUPING, draft.grouping_secondary as usize, event)
                        .map(|index| draft.grouping_secondary = index as u32),
                    _ => self
                        .choose(row, &MM_MODE, draft.multi_monitor_mode as usize, event)
                        .map(|index| draft.multi_monitor_mode = index as u32),
                };
                if picked.is_some() {
                    self.shell_draft = Some(draft);
                }
            }
            TB_TASKVIEW | TB_WIDGETS | TB_MULTIMON | TB_BADGES | TB_FLASH | TB_SECONDS
            | TB_DESKTOP | TB_ENDTASK | TB_OPT_LAST_ACTIVE | TB_OPT_HIDE_EXT | TB_OPT_CHECKBOX
            | TB_OPT_FULLPATH
                if activate =>
            {
                if let Some(draft) = &mut self.shell_draft {
                    let flag = match row {
                        TB_TASKVIEW => &mut draft.task_view,
                        TB_WIDGETS => &mut draft.widgets,
                        TB_MULTIMON => &mut draft.multi_monitor_taskbar,
                        TB_BADGES => &mut draft.badges,
                        TB_FLASH => &mut draft.flashing,
                        TB_SECONDS => &mut draft.clock_seconds,
                        TB_DESKTOP => &mut draft.show_desktop_corner,
                        TB_OPT_LAST_ACTIVE => &mut draft.last_active_click,
                        TB_OPT_HIDE_EXT => &mut draft.hide_file_ext,
                        TB_OPT_CHECKBOX => &mut draft.auto_check_select,
                        TB_OPT_FULLPATH => &mut draft.full_path_title,
                        _ => &mut draft.end_task,
                    };
                    *flag = !*flag;
                }
            }
            TB_OPT_SIZE | TB_OPT_HOVER_DELAY | TB_OPT_HIDDEN | TB_OPT_LAUNCH => {
                let Some(mut draft) = self.shell_draft else {
                    return;
                };
                let picked = match row {
                    TB_OPT_SIZE => self
                        .choose(
                            row,
                            &["Маленькая", "Обычная", "Крупная"],
                            (draft.taskbar_size as usize).min(2),
                            event,
                        )
                        .map(|i| draft.taskbar_size = i as u32),
                    TB_OPT_HOVER_DELAY => {
                        let cur = match draft.hover_preview_delay {
                            0..=100 => 0,
                            101..=800 => 1,
                            _ => 2,
                        };
                        self.choose(
                            row,
                            &["Мгновенно (0 мс)", "Обычно (400 мс)", "Медленно (1500 мс)"],
                            cur,
                            event,
                        )
                        .map(|i| {
                            draft.hover_preview_delay = match i {
                                0 => 0,
                                1 => 400,
                                _ => 1500,
                            }
                        })
                    }
                    TB_OPT_HIDDEN => self
                        .choose(
                            row,
                            &["Показывать", "Скрывать"],
                            usize::from(draft.show_hidden != 1),
                            event,
                        )
                        .map(|i| draft.show_hidden = if i == 0 { 1 } else { 2 }),
                    _ => self
                        .choose(
                            row,
                            &["Этот компьютер", "Главная"],
                            usize::from(draft.launch_to != 1),
                            event,
                        )
                        .map(|i| draft.launch_to = if i == 0 { 1 } else { 2 }),
                };
                if picked.is_some() {
                    self.shell_draft = Some(draft);
                }
            }
            _ => {}
        }
    }

    fn tray_event(&mut self, row: u32, event: Event) {
        if event != Event::Activate || row < id::TRAY_ICON {
            return;
        }
        let Some(icon) = self.tray_icons.get((row - id::TRAY_ICON) as usize).cloned() else {
            return;
        };
        let result = shell::set_tray_promoted(&icon.id, !icon.promoted);
        self.read_tray_icons();
        self.report(
            result,
            if icon.promoted {
                "Значок убран в переполнение."
            } else {
                "Значок всегда виден на панели."
            },
        );
    }

    pub(super) fn read_tray_icons(&mut self) {
        match shell::tray_icons() {
            Ok(icons) => self.tray_icons = icons,
            Err(error) => {
                self.tray_icons.clear();
                self.feedback = Some((true, format!("Значки трея недоступны. {error}")));
            }
        }
    }

    pub(super) fn read_menu(&mut self) {
        self.tools.menu_job = None;
        match menu::inventory(&self.menu_hive) {
            Ok(inventory) => self.menu_inv = Some(inventory),
            Err(error) => {
                self.menu_inv = None;
                self.feedback = Some((true, format!("Меню не удалось прочитать. {error}")));
            }
        }
    }

    pub(super) fn read_menu_async(&mut self) {
        if self.hwnd.is_null() {
            self.read_menu();
            return;
        }
        if self.tools.menu_job.is_some() {
            return;
        }
        match work::spawn(self.hwnd, 15, || menu::inventory(&menu::Hive::system())) {
            Ok(rx) => self.tools.menu_job = Some(rx),
            Err(err) => self.report(Err(err), ""),
        }
    }

    pub(super) fn after_explorer_restart(&mut self) {
        self.engine.on_explorer_restart(1000);
        self.effects_timer();
        self.effects_tick();
        self.read_menu();
    }

    fn menu_event(&mut self, row: u32, event: Event) {
        if self.background_event(row, event) {
            return;
        }
        if event != Event::Activate {
            return;
        }
        let hive = &self.menu_hive;
        if row == id::MENU_OPENTAKT {
            let (x, y) = self.anchor(Target::Row(row));
            let labels: Vec<(String, bool)> = shell::VerbScope::ALL
                .iter()
                .map(|&scope| {
                    let present = shell::has_takt_verb(scope);
                    let action = if present {
                        "убрать"
                    } else {
                        "добавить"
                    };
                    (
                        format!("{}: {action} «Открыть Такт»", scope.label()),
                        present,
                    )
                })
                .collect();
            let choice = select_popup_at(
                self.hwnd,
                x,
                y,
                labels
                    .iter()
                    .map(|(label, present)| (label.as_str(), *present)),
            );
            if let Some(index) = choice {
                let scope = shell::VerbScope::ALL[index];
                let result = if shell::has_takt_verb(scope) {
                    shell::remove_takt_verb(scope)
                } else {
                    shell::install_takt_verb(scope)
                };
                self.read_menu();
                self.report(result, "Меню обновлено. Пункт изменится сразу.");
            }
        } else if row == id::MENU_CLASSIC {
            let target = !self.menu_inv.as_ref().is_some_and(|inv| inv.classic);
            let result = menu::set_classic(hive, target);
            self.read_menu();
            self.report(
                result,
                if target {
                    "Классическое меню включено. Перезапустите Проводник, чтобы оно вступило в силу."
                } else {
                    "Классическое меню выключено. Перезапустите Проводник, чтобы вернуть новое."
                },
            );
        } else if row >= id::MENU_CMD {
            let Some(command) = self
                .menu_inv
                .as_ref()
                .and_then(|inv| inv.commands.get((row - id::MENU_CMD) as usize))
                .cloned()
            else {
                return;
            };
            let result =
                menu::set_command_visible(hive, command.scope, &command.id, !command.visible);
            self.read_menu();
            self.report(result, "Команда обновлена. Пункт меню изменится сразу.");
        } else if row >= id::MENU_ITEM {
            let Some(item) = self
                .menu_inv
                .as_ref()
                .and_then(|inv| inv.items.get((row - id::MENU_ITEM) as usize))
                .cloned()
            else {
                return;
            };
            let result = menu::set_visible(hive, &item, !item.visible);
            self.read_menu();
            self.report(
                result,
                if item.visible {
                    "Пункт скрыт. Если он ещё виден, перезапустите Проводник."
                } else {
                    "Пункт возвращён в меню."
                },
            );
        }
    }

    pub(super) fn selected_command(&self) -> Option<menu::Command> {
        let selected = self.menu_selected?;
        self.menu_inv.as_ref()?.commands.get(selected).cloned()
    }

    // ---- кнопки новых страниц -------------------------------------------

    pub(super) fn command_fx(&mut self, action: Action) -> io::Result<()> {
        use Action::*;
        match action {
            ExplorerReset => {
                self.effects.explorer.enabled = false;
                self.effects.explorer.background.enabled = false;
                self.effects.explorer.dll_enhance = false;
                self.effects_changed(true);
                self.engine
                    .force_reset(effects::Kind::Explorer, &effects::SHELL_CLASSES);
                self.feedback = Some((false, "Окна Проводника возвращены как были.".into()));
            }
            ExplorerPreset => {
                let presets: [(&str, u8, u8); 3] = [
                    ("Лёгкая: 90% / 80%", 90, 80),
                    ("Средняя: 80% / 65%", 80, 65),
                    ("Сильная: 60% / 40%", 60, 40),
                ];
                let choice = select_popup(
                    self.hwnd,
                    self.button(action),
                    presets.iter().map(|(label, ..)| (*label, false)),
                );
                if let Some(index) = choice {
                    let fx = &mut self.effects.explorer;
                    (fx.enabled, fx.active, fx.inactive) =
                        (true, presets[index].1, presets[index].2);
                    fx.dll_enhance = true;
                    self.effects_changed(true);
                    self.feedback = Some((false, "Пресет применён к окнам Проводника.".into()));
                }
            }
            TaskbarReset => {
                self.effects.taskbar.enabled = false;
                self.effects.taskbar.background.enabled = false;
                self.effects.taskbar.shape.enabled = false;
                self.effects.taskbar.xaml_native = false;
                self.effects.taskbar.wheel_volume = false;
                self.effects_changed(true);
                self.engine
                    .force_reset(effects::Kind::Taskbar, &effects::SHELL_CLASSES);
                self.feedback = Some((
                    false,
                    "Панель задач возвращена как была: слой, оттенок, форма и XAML сняты.".into(),
                ));
            }
            TaskbarPreset => {
                let presets = [
                    "Плавающий док с контуром",
                    "Прозрачное стекло без границ",
                    "Компактный стиль + XAML-индикаторы",
                    "Сбросить все эффекты",
                ];
                let choice = select_popup(
                    self.hwnd,
                    self.button(action),
                    presets.iter().map(|l| (*l, false)),
                );
                if let Some(idx) = choice {
                    let tb = &mut self.effects.taskbar;
                    match idx {
                        0 => {
                            tb.background.enabled = true;
                            tb.background.see_through = 65;
                            tb.background.blur_behind = true;
                            tb.shape.enabled = true;
                            tb.shape.mode = taskbar_shape::Mode::Dock;
                            tb.shape.radius = 12;
                            tb.shape.edge_gap = 6;
                            tb.shape.border_enabled = true;
                            tb.shape.border_opacity = 32;
                            tb.shape.strip_top_line = true;
                            tb.wheel_volume = true;
                        }
                        1 => {
                            tb.background.enabled = true;
                            tb.background.see_through = 82;
                            tb.background.blur_behind = true;
                            tb.shape.enabled = true;
                            tb.shape.mode = taskbar_shape::Mode::Full;
                            tb.shape.radius = 0;
                            tb.shape.edge_gap = 0;
                            tb.shape.strip_top_line = true;
                            tb.xaml_native = true;
                            tb.xaml_hide_border = true;
                        }
                        2 => {
                            tb.xaml_native = true;
                            tb.xaml_hide_border = true;
                            tb.xaml_indicator = effects::TaskbarIndicator::WidePill;
                            tb.xaml_icon_spacing = 4;
                            tb.xaml_compact_tray = true;
                            tb.wheel_volume = true;
                        }
                        _ => {
                            *tb = effects::TaskbarFx::default();
                            self.engine
                                .force_reset(effects::Kind::Taskbar, &effects::SHELL_CLASSES);
                        }
                    }
                    self.effects_changed(true);
                    self.feedback = Some((false, format!("Применён пресет: {}.", presets[idx])));
                }
            }
            WindowStyleReset => {
                self.win_style = win_styler::WinStyleConfig::default();
                let res = self.win_style.save();
                self.win_styler.restore_all();
                self.sync_global_hooks();
                self.effects_changed(false);
                self.report(res, "Кастомизация сторонних окон и закрепление сняты.");
            }
            OptApply => {
                if let Some((before, after)) = self.opt_current.zip(self.opt_draft) {
                    let res = optimizer::OptSettings::apply(before, after);
                    self.opt_draft = None;
                    self.read_optimizer();
                    self.read_ledger();
                    self.report(res, "Параметры оптимизации применены.");
                }
            }
            OptUndo => {
                let res = optimizer::OptSettings::undo();
                self.opt_draft = None;
                self.read_optimizer();
                self.read_ledger();
                self.report(res, "Оптимизации отзывчивости возвращены.");
            }
            OptTrimRam => {
                if !self.hwnd.is_null() && self.tools.opt_proc_job.is_none() {
                    self.tools.opt_proc_job = Some(work::spawn(self.hwnd, 13, || {
                        let rep = optimizer::trim_all_working_sets();
                        let msg = format!(
                            "Обработано процессов: {}, освобождено ≈{} МиБ (RAM: {}% → {}%).",
                            rep.trimmed_processes,
                            rep.reclaimed_mib,
                            rep.ram_before_pct,
                            rep.ram_after_pct
                        );
                        Ok(work::OptProcWork {
                            ram: system::memory().ok(),
                            procs: optimizer::list_top_processes(12),
                            hklm_gaming: optimizer::is_gaming_mmcss_enabled()
                                && optimizer::is_delivery_opt_disabled(),
                            trim_note: Some(msg.clone()),
                            feedback: Some(msg),
                        })
                    })?);
                    self.feedback = Some((false, "Освобождаем память…".into()));
                }
            }
            OptPresetGaming => {
                self.opt_draft = Some(optimizer::OptSettings::preset_gaming());
                self.feedback = Some((
                    false,
                    "Подготовлен игровой пресет. Нажмите «Применить» внизу экрана.".into(),
                ));
            }
            OptPresetLatency => {
                self.opt_draft = Some(optimizer::OptSettings::preset_low_latency());
                self.feedback = Some((
                    false,
                    "Подготовлен пресет низкой задержки. Нажмите «Применить».".into(),
                ));
            }
            OptRefreshProcs => {
                if !self.hwnd.is_null() && self.tools.opt_proc_job.is_none() {
                    self.tools.opt_proc_job = Some(work::spawn(self.hwnd, 13, || {
                        Ok(work::OptProcWork {
                            ram: system::memory().ok(),
                            procs: optimizer::list_top_processes(12),
                            hklm_gaming: optimizer::is_gaming_mmcss_enabled()
                                && optimizer::is_delivery_opt_disabled(),
                            trim_note: None,
                            feedback: Some("Список процессов обновлён.".into()),
                        })
                    })?);
                    self.feedback = Some((false, "Обновляем список процессов…".into()));
                }
            }
            OptElevatedGaming => {
                if !self.hwnd.is_null() && self.tools.opt_elevated_job.is_none() {
                    let active = self.opt_hklm_gaming;
                    self.tools.opt_elevated_job = Some(work::spawn(self.hwnd, 14, move || {
                        let arg = if active { "undo-gaming" } else { "gaming" };
                        optimizer::run_elevated_action(arg)?;
                        Ok(work::OptElevatedWork {
                            hklm_gaming: optimizer::is_gaming_mmcss_enabled()
                                && optimizer::is_delivery_opt_disabled(),
                            message: if active {
                                "Системные параметры MMCSS и Delivery Optimization возвращены по умолчанию."
                                    .into()
                            } else {
                                "Применён игровой приоритет MMCSS (GPU/Audio/CPU) и отключена отдача Delivery Optimization."
                                    .into()
                            },
                        })
                    })?);
                    self.feedback = Some((false, "Применяем системные параметры (UAC)…".into()));
                }
            }
            OptUltimatePlan => {
                if !self.hwnd.is_null() && self.tools.opt_elevated_job.is_none() {
                    self.tools.opt_elevated_job = Some(work::spawn(self.hwnd, 14, || {
                        optimizer::run_elevated_action("ultimate-plan")?;
                        Ok(work::OptElevatedWork {
                            hklm_gaming: optimizer::is_gaming_mmcss_enabled()
                                && optimizer::is_delivery_opt_disabled(),
                            message: "Схема питания «Максимальная производительность» добавлена (доступна в «Настройке Windows»)."
                                .into(),
                        })
                    })?);
                    self.feedback = Some((false, "Добавляем схему питания (UAC)…".into()));
                }
            }
            TbApply => {
                if let Some((before, after)) = self.shell_current.zip(self.shell_draft) {
                    let result = shell::ShellSettings::apply(before, after);
                    self.shell_draft = None;
                    self.read_shell_values();
                    self.report(result, "Параметры панели применены и подтверждены Windows.");
                }
            }
            TbUndo => {
                let result = shell::ShellSettings::undo();
                self.shell_draft = None;
                self.read_shell_values();
                self.report(result, "Параметры панели восстановлены.");
            }
            TrayAll | TrayNone => {
                let show = action == TrayAll;
                let result = shell::set_all_tray_promoted(&self.tray_icons, show);
                self.read_tray_icons();
                self.report(result, "Значки трея обновлены.");
            }
            MenuAdd => {
                let commands = self
                    .menu_inv
                    .as_ref()
                    .map(|inv| inv.commands.clone())
                    .unwrap_or_default();
                self.open_editor(menu::Command::blank(menu::next_id(&commands)), false);
            }
            MenuEdit => match self.selected_command() {
                Some(command) => self.open_editor(command, true),
                None => {
                    self.feedback = Some((true, "Выберите команду Такта в списке.".into()));
                }
            },
            MenuDelete => {
                let Some(command) = self.selected_command() else {
                    self.feedback = Some((true, "Выберите команду Такта в списке.".into()));
                    return Ok(());
                };
                let prompt = wide(format!("Удалить команду «{}» из меню?", command.label));
                let answer = unsafe {
                    MessageBoxW(
                        self.hwnd,
                        prompt.as_ptr(),
                        w!("Контекстное меню"),
                        MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2,
                    )
                };
                if answer == IDYES {
                    let result = menu::delete_command(&self.menu_hive, command.scope, &command.id);
                    self.read_menu();
                    self.report(result, "Команда удалена.");
                }
            }
            MenuRestart => {
                let answer = unsafe {
                    MessageBoxW(
                        self.hwnd,
                        w!(
                            "Проводник будет перезапущен: окна папок закроются, панель задач и рабочий стол ненадолго исчезнут. Продолжить?"
                        ),
                        w!("Перезапуск Проводника"),
                        MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2,
                    )
                };
                if answer == IDYES {
                    self.engine.prepare_explorer_restart();
                    self.tools.explorer_job =
                        Some(work::spawn(self.hwnd, 6, menu::restart_explorer)?);
                    self.feedback = Some((false, "Перезапускаем Проводник…".into()));
                }
            }
            MenuScope => {
                let Some(draft) = &self.menu_edit else {
                    return Ok(());
                };
                let current = draft.command.scope;
                let choice = select_popup(
                    self.hwnd,
                    self.button(action),
                    menu::Scope::ALL
                        .iter()
                        .map(|scope| (scope.label(), *scope == current)),
                );
                if let Some(index) = choice
                    && let Some(draft) = &mut self.menu_edit
                {
                    draft.command.scope = menu::Scope::ALL[index];
                }
            }
            MenuPosition => {
                let Some(draft) = &self.menu_edit else {
                    return Ok(());
                };
                let current = draft.command.position;
                let choice = select_popup(
                    self.hwnd,
                    self.button(action),
                    menu::Position::ALL
                        .iter()
                        .map(|position| (position.label(), *position == current)),
                );
                if let Some(index) = choice
                    && let Some(draft) = &mut self.menu_edit
                {
                    draft.command.position = menu::Position::ALL[index];
                }
            }
            MenuSave => self.save_editor()?,
            MenuCancel => {
                self.menu_edit = None;
                self.navigate(Page::ContextMenu);
            }
            _ => {}
        }
        Ok(())
    }

    fn open_editor(&mut self, command: menu::Command, editing: bool) {
        self.tools.set(Field::MenuLabel, &command.label);
        self.tools.set(Field::MenuCommand, &command.command);
        self.tools.set(Field::MenuIcon, &command.icon);
        self.tools.set(
            Field::MenuExt,
            &menu::format_extensions(&command.extensions),
        );
        self.menu_edit = Some(MenuDraft {
            original_scope: command.scope,
            command,
            editing,
        });
        self.navigate(Page::MenuEditor);
    }

    fn save_editor(&mut self) -> io::Result<()> {
        let Some(draft) = &self.menu_edit else {
            return Ok(());
        };
        let mut command = draft.command.clone();
        let (editing, original_scope) = (draft.editing, draft.original_scope);
        command.label = self.tools.get(Field::MenuLabel);
        command.command = self.tools.get(Field::MenuCommand);
        command.icon = self.tools.get(Field::MenuIcon);
        command.extensions = menu::parse_extensions(&self.tools.get(Field::MenuExt))
            .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;
        menu::save_command(&self.menu_hive, &command)?;
        if editing && original_scope != command.scope {
            menu::delete_command(&self.menu_hive, original_scope, &command.id)?;
        }
        self.menu_edit = None;
        self.read_menu();
        self.navigate(Page::ContextMenu);
        self.feedback = Some((
            false,
            format!(
                "Команда «{}» сохранена. Пункт появится в меню сразу, без перезапуска.",
                command.label.trim()
            ),
        ));
        Ok(())
    }

    // ---- работа в трее ---------------------------------------------------

    pub(super) fn hide_to_tray_on_close(&mut self) -> bool {
        let keep_alive = (self.effects.active() && self.effects.background)
            || self.tools.ks.state.is_guard_active;
        if self.quit || !keep_alive {
            return false;
        }
        self.tray_add();
        if !self.tray_shown {
            return false;
        }
        unsafe { ShowWindow(self.hwnd, SW_HIDE) };
        self.sync_view_timers();
        system::trim_working_set();
        true
    }

    /// Запуск с ключом `--background`: окно не показывается.
    pub(super) fn start_in_tray(&mut self) {
        self.tray_add();
        if !self.tray_shown {
            self.show_window();
        }
    }

    fn tray_data(&self) -> NOTIFYICONDATAW {
        let mut data: NOTIFYICONDATAW = unsafe { zeroed() };
        data.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
        data.hWnd = self.hwnd;
        data.uID = TRAY_UID;
        data
    }

    pub(super) fn tray_add(&mut self) {
        if self.tray_shown {
            return;
        }
        let mut data = self.tray_data();
        data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        data.uCallbackMessage = TRAY_MSG;
        data.hIcon = unsafe { LoadIconW(null_mut(), IDI_APPLICATION) };
        for (slot, unit) in data
            .szTip
            .iter_mut()
            .zip("Такт — эффекты Проводника и панели задач".encode_utf16())
        {
            *slot = unit;
        }
        self.tray_shown = unsafe { Shell_NotifyIconW(NIM_ADD, &data) } != 0;
    }

    pub(super) fn tray_remove(&mut self) {
        if self.tray_shown {
            let data = self.tray_data();
            unsafe { Shell_NotifyIconW(NIM_DELETE, &data) };
            self.tray_shown = false;
        }
    }

    /// Проводник перезапустился: значок трея нужно создать заново.
    pub(super) fn tray_recreate(&mut self) {
        if self.tray_shown {
            self.tray_shown = false;
            self.tray_add();
            if !self.tray_shown && !self.visible() {
                self.show_window();
            }
        }
    }

    pub(super) fn notify_balloon(&mut self, title: &str, body: &str, warning: bool, sound: bool) {
        if !self.tray_shown {
            self.tray_add();
        }
        if !self.tray_shown {
            return;
        }
        let mut data = self.tray_data();
        data.uFlags = NIF_INFO;
        data.dwInfoFlags =
            if warning { NIIF_WARNING } else { NIIF_INFO } | if sound { 0 } else { NIIF_NOSOUND };
        for (slot, unit) in data
            .szInfoTitle
            .iter_mut()
            .take(63)
            .zip(title.encode_utf16())
        {
            *slot = unit;
        }
        for (slot, unit) in data.szInfo.iter_mut().take(255).zip(body.encode_utf16()) {
            *slot = unit;
        }
        unsafe { Shell_NotifyIconW(NIM_MODIFY, &data) };
    }

    pub(super) fn show_window(&mut self) {
        let was_hidden = !self.visible();
        self.tray_remove();
        unsafe {
            ShowWindow(self.hwnd, SW_SHOW);
            ShowWindow(self.hwnd, SW_RESTORE);
            SetForegroundWindow(self.hwnd);
        }
        self.active = unsafe { GetForegroundWindow() } == self.hwnd;
        if was_hidden && self.page == Page::Overview {
            self.read_ledger();
        }
        self.sync_view_timers();
        self.invalidate();
    }

    pub(super) fn tray_message(&mut self, mouse: u32) {
        match mouse {
            WM_LBUTTONUP | WM_LBUTTONDBLCLK => self.show_window(),
            WM_RBUTTONUP | WM_CONTEXTMENU => self.tray_menu(),
            _ => {}
        }
    }

    fn tray_menu(&mut self) {
        let items: [(u32, &str, bool); 3] = [
            (1, "Открыть Такт", false),
            (2, "Прозрачность Проводника", self.effects.explorer.enabled),
            (3, "Прозрачность панели задач", self.effects.taskbar.enabled),
        ];
        let command = unsafe {
            let popup = CreatePopupMenu();
            if popup.is_null() {
                return;
            }
            for (command, label, checked) in items {
                let flags = MF_STRING | if checked { MF_CHECKED } else { MF_UNCHECKED };
                AppendMenuW(popup, flags, command as usize, wide(label).as_ptr());
            }
            AppendMenuW(popup, MF_SEPARATOR, 0, null());
            AppendMenuW(popup, MF_STRING, 4, wide("Выйти").as_ptr());
            let mut point = POINT { x: 0, y: 0 };
            GetCursorPos(&mut point);
            // Без этого меню трея не закрывается щелчком вне него.
            SetForegroundWindow(self.hwnd);
            let command = TrackPopupMenu(
                popup,
                TPM_RETURNCMD | TPM_RIGHTBUTTON,
                point.x,
                point.y,
                0,
                self.hwnd,
                null(),
            );
            PostMessageW(self.hwnd, WM_NULL, 0, 0);
            DestroyMenu(popup);
            command
        };
        match command {
            1 => self.show_window(),
            2 => {
                self.effects.explorer.enabled ^= true;
                self.effects_changed(true);
            }
            3 => {
                self.effects.taskbar.enabled ^= true;
                self.effects_changed(true);
            }
            4 => {
                self.quit = true;
                unsafe { PostMessageW(self.hwnd, WM_CLOSE, 0, 0) };
            }
            _ => {}
        }
    }
}
