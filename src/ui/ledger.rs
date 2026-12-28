//! Журнал изменений для «Обзора»: что Такт меняет сейчас, сколько это живёт и как
//! откатить. Записи собираются из настоящего состояния, а не из истории действий.

use super::*;
use crate::{ai, diag, integrations, menu};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Undo {
    ExplorerFx,
    ExplorerBg,
    ExplorerDll,
    TaskbarBg,
    TaskbarFx,
    TaskbarShape,
    TaskbarXaml,
    WheelVolume,
    WindowStyler,
    MenuBg,
    Tuning,
    ShellOptions,
    Optimizer,
    HighResTimer,
    Cursor,
    Font,
    ClassicMenu,
    HiddenItem(usize),
    TaktVerb(shell::VerbScope),
    MenuCommand(usize),
    Tcp,
    Sqm,
    Zapret,
    DpiLists,
    Dns,
    Vpn,
    KillSwitch,
    Autostart,
}

#[derive(PartialEq, Eq)]
pub(super) struct Entry {
    pub kind: Undo,
    pub title: String,
    pub detail: String,
    pub life: &'static str,
    pub page: Page,
    /// Откат одной кнопкой; иначе — только ссылка на страницу.
    pub direct: bool,
}

/// Откаченная в этом сеансе запись, которую можно вернуть.
pub(super) struct Undone {
    pub title: String,
    pub restore: Restore,
}

pub(super) enum Restore {
    Flag(Undo),
    Autostart,
    ClassicMenu,
    Item(menu::Item),
    Verb(shell::VerbScope),
    MenuCommand(menu::Command),
    /// Вернуть нельзя: Windows хранит только один шаг отката.
    None,
}

const LIVE: &str = "Пока работает Такт";
const WINDOWS: &str = "Параметр Windows, до отката";

impl App {
    pub(super) fn ledger(&self) -> Vec<Entry> {
        let mut out = Vec::new();
        let mut push = |kind, title: &str, detail: String, life, page, direct| {
            out.push(Entry {
                kind,
                title: title.into(),
                detail,
                life,
                page,
                direct,
            })
        };
        let fx = &self.effects;
        if fx.explorer.enabled {
            push(
                Undo::ExplorerFx,
                "Прозрачные окна Проводника",
                format!(
                    "Активное окно {}%, без фокуса {}%",
                    fx.explorer.active, fx.explorer.inactive
                ),
                LIVE,
                Page::ExplorerFx,
                true,
            );
        }
        let bg = |settings: &backdrop::Settings| {
            if settings.source == backdrop::Source::Image && !settings.image.is_empty() {
                let name = std::path::Path::new(&settings.image)
                    .file_name()
                    .map_or_else(
                        || settings.image.clone(),
                        |n| n.to_string_lossy().into_owned(),
                    );
                format!(
                    "Картинка {name}, прозрачность фона {}%",
                    settings.see_through
                )
            } else {
                format!(
                    "Цвет #{:06X}, прозрачность фона {}%",
                    settings.color, settings.see_through
                )
            }
        };
        if fx.explorer.background.enabled {
            push(
                Undo::ExplorerBg,
                "Свой фон окон Проводника",
                bg(&fx.explorer.background),
                LIVE,
                Page::ExplorerFx,
                true,
            );
        }
        if fx.explorer.dll_enhance {
            push(
                Undo::ExplorerDll,
                "Исправления Проводника (takt_tap.dll)",
                format!(
                    "Панель команд: {}, заголовки: {}, скроллбар: {}",
                    fx.explorer.command_bar.label().to_lowercase(),
                    fx.explorer.header_style.label().to_lowercase(),
                    fx.explorer.scrollbar_style.label().to_lowercase(),
                ),
                LIVE,
                Page::ExplorerFx,
                true,
            );
        }
        if fx.taskbar.background.enabled {
            push(
                Undo::TaskbarBg,
                "Свой фон панели задач",
                bg(&fx.taskbar.background),
                LIVE,
                Page::TaskbarFx,
                true,
            );
        }
        if fx.taskbar.enabled && !fx.taskbar.background.enabled {
            push(
                Undo::TaskbarFx,
                "Прозрачность панели целиком",
                format!(
                    "Непрозрачность {}%, {}",
                    fx.taskbar.opacity,
                    fx.taskbar.targets.label().to_lowercase()
                ),
                LIVE,
                Page::TaskbarFx,
                true,
            );
        }
        if fx.taskbar.shape.enabled {
            let shape = &fx.taskbar.shape;
            push(
                Undo::TaskbarShape,
                "Форма панели задач",
                format!(
                    "{}, скругление {} px, зазор {} px",
                    shape.mode.label(),
                    shape.radius,
                    shape.edge_gap
                ),
                LIVE,
                Page::TaskbarFx,
                true,
            );
        }
        if fx.menu_background.enabled {
            push(
                Undo::MenuBg,
                "Свой фон контекстного меню",
                bg(&fx.menu_background),
                LIVE,
                Page::ContextMenu,
                true,
            );
        }
        if fx.taskbar.xaml_native {
            push(
                Undo::TaskbarXaml,
                "XAML-стилизация панели задач (takt_tap.dll)",
                format!(
                    "Индикатор: {}, отступ {} px",
                    fx.taskbar.xaml_indicator.label().to_lowercase(),
                    fx.taskbar.xaml_icon_spacing
                ),
                LIVE,
                Page::TaskbarFx,
                true,
            );
        }
        if fx.taskbar.wheel_volume {
            push(
                Undo::WheelVolume,
                "Громкость колёсиком над панелью задач",
                "Прокрутка и средняя кнопка над панелью управляют звуком".into(),
                LIVE,
                Page::TaskbarFx,
                true,
            );
        }
        if self.win_style.enabled {
            push(
                Undo::WindowStyler,
                "Кастомизация сторонних окон (DWM)",
                format!(
                    "{}, {}",
                    self.win_style.backdrop.label(),
                    self.win_style.corners.label().to_lowercase()
                ),
                LIVE,
                Page::WindowStyle,
                true,
            );
        }
        if self.high_res_timer.is_active() {
            push(
                Undo::HighResTimer,
                "Таймер Windows высокой точности (1 мс)",
                "Уменьшает задержку планировщика, снимается при выходе".into(),
                LIVE,
                Page::Optimizer,
                true,
            );
        }
        if self.cursor_preview {
            push(
                Undo::Cursor,
                "Примерка указателя",
                "Своя стрелка до выхода из Такта".into(),
                LIVE,
                Page::InputStyle,
                true,
            );
        }
        if self.ledger_flags.tuning {
            push(
                Undo::Tuning,
                "Параметры Windows из «Настройки»",
                "Последний записанный набор: схема питания, анимация, прозрачность".into(),
                WINDOWS,
                Page::Tuning,
                true,
            );
        }
        if self.ledger_flags.optimizer {
            push(
                Undo::Optimizer,
                "Оптимизации отзывчивости Windows",
                "Последний сохранённый профиль реестра в «Оптимизации ПО»".into(),
                WINDOWS,
                Page::Optimizer,
                true,
            );
        }
        if self.ledger_flags.shell {
            push(
                Undo::ShellOptions,
                "Параметры панели задач",
                "Последний набор, записанный кнопкой «Применить»".into(),
                WINDOWS,
                Page::TaskbarOptions,
                true,
            );
        }
        if self.ledger_flags.font {
            push(
                Undo::Font,
                "Шрифт классических элементов",
                format!(
                    "Семейство {}",
                    self.font_family.as_deref().unwrap_or("изменено Тактом")
                ),
                WINDOWS,
                Page::InputStyle,
                true,
            );
        }
        if let Some(inventory) = &self.menu_inv {
            if inventory.classic {
                push(
                    Undo::ClassicMenu,
                    "Классическое контекстное меню",
                    "Без шага «Показать дополнительные параметры»".into(),
                    WINDOWS,
                    Page::ContextMenu,
                    true,
                );
            }
            for (index, item) in inventory.items.iter().enumerate() {
                if item.visible || item.locked {
                    continue;
                }
                push(
                    Undo::HiddenItem(index),
                    &item.title,
                    "Пункт меню скрыт Тактом".into(),
                    WINDOWS,
                    Page::ContextMenu,
                    true,
                );
            }
            for (index, command) in inventory.commands.iter().enumerate() {
                push(
                    Undo::MenuCommand(index),
                    command.label.as_str(),
                    format!("Своя команда меню · {}", command.scope.label()),
                    WINDOWS,
                    Page::ContextMenu,
                    true,
                );
            }
        }
        for &scope in &self.ledger_flags.verbs {
            push(
                Undo::TaktVerb(scope),
                "Пункт «Открыть Такт» в меню",
                scope.label().into(),
                WINDOWS,
                Page::ContextMenu,
                true,
            );
        }
        if self.autostart {
            push(
                Undo::Autostart,
                "Запуск вместе с Windows",
                "Такт стартует без окна, со значком в трее".into(),
                WINDOWS,
                Page::SecShell,
                true,
            );
        }
        for (domain, ip) in &self.tools.takt_dns_rules {
            push(
                Undo::Dns,
                "Правило DNS",
                format!("{domain} и поддомены → {ip}. Удаление требует прав администратора"),
                WINDOWS,
                Page::Dns,
                false,
            );
        }
        if self.ledger_flags.tcp {
            push(
                Undo::Tcp,
                "TCP ECN",
                "Изменён Тактом. Откат требует прав администратора".into(),
                WINDOWS,
                Page::NetDiag,
                true,
            );
        }
        if self.ledger_flags.sqm {
            push(
                Undo::Sqm,
                "Очередь SQM на роутере",
                "Для отката нужен пароль роутера на странице «Диагностика и SQM»".into(),
                "На роутере, до отката",
                Page::NetDiag,
                false,
            );
        }
        if self.ledger_flags.zapret {
            push(
                Undo::Zapret,
                "Списки доменов zapret",
                "Черновик применён к папке zapret".into(),
                "В папке zapret, до отката",
                Page::Strategy,
                true,
            );
        }
        if self.ledger_flags.dpi_lists {
            push(
                Undo::DpiLists,
                "Пользовательский список DPI",
                "Прямая правка списков zapret / GoodbyeDPI".into(),
                "В папке сборки, до отката",
                Page::Strategy,
                true,
            );
        }
        if self.vpn_is_connected_any() {
            let detail = self
                .vpn_active_summary()
                .unwrap_or_else(|| "Подключён встроенный sing-box".into());
            push(
                Undo::Vpn,
                "Встроенный VPN (sing-box)",
                detail,
                "Пока запущен Такт",
                Page::Vpn,
                true,
            );
        }
        if self.tools.ks.state.is_guard_active {
            let ks = &self.tools.ks.state;
            push(
                Undo::KillSwitch,
                "Защита ИИ (Kill Switch)",
                format!(
                    "Фильтров WFP: {}, сервисов: {}",
                    ks.rule_count,
                    ks.enabled_services.len()
                ),
                "До выключения или перезагрузки",
                Page::KillSwitch,
                true,
            );
        }
        out
    }

    /// Перечитывает признаки отката, которые хранятся вне Такта.
    pub(super) fn read_ledger(&mut self) {
        self.ledger_flags = LedgerFlags {
            tuning: system::has_undo(),
            shell: shell::ShellSettings::has_undo(),
            optimizer: optimizer::OptSettings::has_undo(),
            font: input_style::can_undo_font(),
            tcp: diag::has_tcp_rollback(),
            sqm: diag::has_sqm_rollback(),
            zapret: ai::can_rollback_draft(),
            dpi_lists: integrations::dpi::can_rollback_user_lists(),
            verbs: shell::VerbScope::ALL
                .iter()
                .copied()
                .filter(|scope| shell::has_takt_verb(*scope))
                .collect(),
        };
        self.autostart = effects::autostart_enabled();
        self.font_family = input_style::current_family().ok();
        self.refresh_ledger_dns();
        self.read_menu_async();
    }

    fn rollback(&mut self, kind: Undo) -> io::Result<Restore> {
        match kind {
            Undo::ExplorerFx
            | Undo::ExplorerBg
            | Undo::ExplorerDll
            | Undo::TaskbarBg
            | Undo::TaskbarFx
            | Undo::TaskbarShape
            | Undo::TaskbarXaml
            | Undo::WheelVolume
            | Undo::MenuBg => {
                self.set_ledger_effect(kind, false)?;
                Ok(Restore::Flag(kind))
            }
            Undo::WindowStyler => {
                self.win_style.enabled = false;
                self.win_style.save()?;
                self.win_styler.restore_all();
                self.sync_global_hooks();
                Ok(Restore::Flag(Undo::WindowStyler))
            }
            Undo::HighResTimer => {
                self.high_res_timer.set_enabled(false);
                Ok(Restore::Flag(Undo::HighResTimer))
            }
            Undo::Tuning => system::undo().map(|()| Restore::None),
            Undo::Optimizer => {
                let res = optimizer::OptSettings::undo();
                self.opt_draft = None;
                self.read_optimizer();
                res.map(|()| Restore::None)
            }
            Undo::ShellOptions => {
                let result = shell::ShellSettings::undo();
                self.shell_draft = None;
                self.read_shell_surface();
                result.map(|()| Restore::None)
            }
            Undo::Cursor => {
                input_style::restore_cursors()?;
                self.cursor_preview = false;
                Ok(Restore::None)
            }
            Undo::Font => input_style::undo_font().map(|()| Restore::None),
            Undo::ClassicMenu => {
                menu::set_classic(&self.menu_hive, false).map(|()| Restore::ClassicMenu)
            }
            Undo::HiddenItem(index) => {
                let item = self
                    .menu_inv
                    .as_ref()
                    .and_then(|inventory| inventory.items.get(index))
                    .ok_or_else(|| io::Error::other("Пункт меню больше недоступен."))?;
                menu::set_visible(&self.menu_hive, item, true)?;
                Ok(Restore::Item(item.clone()))
            }
            Undo::TaktVerb(scope) => {
                shell::remove_takt_verb(scope)?;
                Ok(Restore::Verb(scope))
            }
            Undo::MenuCommand(index) => {
                let command = self
                    .menu_inv
                    .as_ref()
                    .and_then(|inventory| inventory.commands.get(index))
                    .ok_or_else(|| io::Error::other("Команда меню больше недоступна."))?;
                menu::delete_command(&self.menu_hive, command.scope, &command.id)?;
                Ok(Restore::MenuCommand(command.clone()))
            }
            Undo::Tcp => Err(io::Error::other("Откат TCP выполняется отдельно.")),
            Undo::Zapret => ai::rollback_draft().map(|()| Restore::None),
            Undo::DpiLists => integrations::dpi::rollback_user_lists().map(|()| Restore::None),
            Undo::Vpn => self.disconnect_vpn_sync().map(|()| Restore::None),
            Undo::KillSwitch => self.disable_ks_sync().map(|()| Restore::None),
            Undo::Autostart => effects::set_autostart(false).map(|()| Restore::Autostart),
            Undo::Sqm | Undo::Dns => Ok(Restore::None),
        }
    }

    fn set_ledger_effect(&mut self, kind: Undo, enabled: bool) -> io::Result<()> {
        let mut next = self.effects.clone();
        let flag = match kind {
            Undo::ExplorerFx => &mut next.explorer.enabled,
            Undo::ExplorerBg => &mut next.explorer.background.enabled,
            Undo::ExplorerDll => &mut next.explorer.dll_enhance,
            Undo::TaskbarBg => &mut next.taskbar.background.enabled,
            Undo::TaskbarFx => &mut next.taskbar.enabled,
            Undo::TaskbarShape => &mut next.taskbar.shape.enabled,
            Undo::TaskbarXaml => &mut next.taskbar.xaml_native,
            Undo::WheelVolume => &mut next.taskbar.wheel_volume,
            Undo::MenuBg => &mut next.menu_background.enabled,
            _ => return Err(io::Error::other("Эффект больше недоступен.")),
        };
        *flag = enabled;
        self.flush_effects()?;
        next.save()?;
        self.effects = next;
        self.effects_changed(false);
        Ok(())
    }

    pub(super) fn ledger_undo(&mut self, index: usize) {
        let entries = self.ledger();
        let Some(entry) = entries.get(index) else {
            return;
        };
        if !entry.direct {
            self.go(entry.page);
            return;
        }
        if entry.kind == Undo::Tcp {
            if let Err(err) = self.start_tcp_change(true) {
                self.report(Err(err), "");
            }
            return;
        }
        let title = entry.title.clone();
        let result = self.rollback(entry.kind);
        self.read_ledger();
        match result {
            Ok(restore) => {
                self.ledger_undone.push(Undone {
                    title: title.clone(),
                    restore,
                });
                self.feedback = Some((false, format!("Откачено: {title}.")));
            }
            Err(error) => {
                self.feedback = Some((true, format!("{title}: откат не выполнен. {error}")));
            }
        }
    }

    pub(super) fn ledger_undo_all(&mut self) {
        let entries = self.ledger();
        let mut done = 0;
        let mut failed = Vec::new();
        for entry in entries
            .iter()
            .filter(|e| e.direct && !matches!(e.kind, Undo::Tcp))
        {
            match self.rollback(entry.kind) {
                Ok(restore) => {
                    done += 1;
                    self.ledger_undone.push(Undone {
                        title: entry.title.clone(),
                        restore,
                    });
                }
                Err(error) => failed.push(format!("{} ({error})", entry.title)),
            }
        }
        self.read_ledger();
        self.feedback = Some(if failed.is_empty() {
            (false, format!("Откачено изменений: {done}."))
        } else {
            (
                true,
                format!("Откачено: {done}. Не удалось: {}.", failed.join("; ")),
            )
        });
    }

    pub(super) fn ledger_redo(&mut self, index: usize) {
        if self
            .ledger_undone
            .get(index)
            .is_none_or(|entry| matches!(entry.restore, Restore::None))
        {
            return;
        }
        let undone = self.ledger_undone.remove(index);
        let result = match &undone.restore {
            Restore::Flag(Undo::WindowStyler) => {
                self.win_style.enabled = true;
                let res = self.win_style.save();
                self.sync_global_hooks();
                self.effects_changed(false);
                res
            }
            Restore::Flag(Undo::HighResTimer) => {
                self.high_res_timer.set_enabled(true);
                Ok(())
            }
            Restore::Flag(kind) => self.set_ledger_effect(*kind, true),
            Restore::Autostart => effects::set_autostart(true),
            Restore::ClassicMenu => menu::set_classic(&self.menu_hive, true),
            Restore::Item(item) => menu::set_visible(&self.menu_hive, item, false),
            Restore::Verb(scope) => shell::install_takt_verb(*scope),
            Restore::MenuCommand(command) => {
                menu::list_commands(&self.menu_hive).and_then(|commands| {
                    if commands
                        .iter()
                        .any(|current| current.id == command.id && current.scope == command.scope)
                    {
                        Err(io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            "Этот ID команды уже занят.",
                        ))
                    } else {
                        menu::save_command(&self.menu_hive, command)
                    }
                })
            }
            Restore::None => unreachable!(),
        };
        let success = format!("Возвращено: {}.", undone.title);
        if result.is_err() {
            self.ledger_undone.insert(index, undone);
        }
        self.read_ledger();
        self.report(result, &success);
    }
}

/// Признаки отката, прочитанные при открытии «Обзора».
#[derive(Default)]
pub(super) struct LedgerFlags {
    pub tuning: bool,
    pub shell: bool,
    pub optimizer: bool,
    pub font: bool,
    pub tcp: bool,
    pub sqm: bool,
    pub zapret: bool,
    pub dpi_lists: bool,
    pub verbs: Vec<shell::VerbScope>,
}
