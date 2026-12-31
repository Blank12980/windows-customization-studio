//! Страницы: каркас (заголовок, InfoBar, колонка предпросмотра, полоса
//! «Применить»), «Обзор», страницы разделов, «Система», оболочка и «Персонализация».

use super::chrome::{self, info};
use super::gfx::{Align, Color, Font, Item, Rect};
use super::kit::{Btn, Ctl, HitKind, Setting, Severity, StyleOp, Target, Ui, icon};
use super::theme::{self, Accent, Corners, Density, Material, Motion, NavMode, ThemeMode};
use super::work::Field;
use super::*;

/// Кнопка из действия: подпись, значок, цель, вид, доступность.
pub(super) type Act = (String, Option<char>, Target, Btn, bool);

const PREVIEW_W: f32 = 320.0;

impl App {
    pub(super) fn act(&self, action: Action, glyph: Option<char>, kind: Btn) -> Act {
        (
            self.button_title(action, false),
            glyph,
            Target::Act(action),
            kind,
            self.enabled(action),
        )
    }

    pub(super) fn has_preview(&self) -> bool {
        matches!(
            self.page,
            Page::ExplorerFx
                | Page::TaskbarFx
                | Page::ContextMenu
                | Page::WindowStyle
                | Page::InputStyle
                | Page::Personalize
        )
    }

    fn has_bottom_bar(&self) -> bool {
        match self.page {
            Page::Tuning
            | Page::TaskbarOptions
            | Page::Appearance
            | Page::MenuEditor
            | Page::Optimizer => true,
            Page::Catalogue => !self.batch_selected.is_empty(),
            _ => false,
        }
    }

    /// Высота, которую закрывает прилипшая полоса внизу страницы.
    fn bottom_reserve(&self, view: Rect) -> f32 {
        match (self.has_bottom_bar(), view.w < 680.0) {
            (false, _) => 0.0,
            (true, true) => 80.0 + self.tokens.control_h(),
            (true, false) => 80.0,
        }
    }

    /// Страница целиком. Возвращает высоту документа для прокрутки.
    pub(super) fn build_page(&self, ui: &mut Ui, view: Rect) -> f32 {
        let t = ui.t;
        let pad = if t.compact { 24.0 } else { 36.0 };
        let preview = self.has_preview();
        let side = preview && view.w >= 860.0 && view.r() >= 1100.0;
        let max_w = if preview {
            1000.0 + 24.0 + PREVIEW_W
        } else {
            1000.0
        };
        let total = (view.w - 2.0 * pad).min(max_w).max(160.0);
        let x0 = view.x + pad;
        let top = view.y + if t.compact { 16.0 } else { 24.0 };
        ui.x = x0;
        ui.w = total;
        ui.y = top - self.ui.scroll;
        let reserve = self.bottom_reserve(view);
        let scroll_view = Rect::new(view.x, view.y, view.w, view.h - reserve);
        let clip = ui.push_clip(scroll_view);
        let scroll_focus = ui.scene.focus.len();
        self.header(ui);
        let column_top = ui.y;
        let col_w = if side {
            total - PREVIEW_W - 24.0
        } else {
            total
        };
        ui.w = col_w;
        self.feedback_bar(ui);
        if preview && !side {
            let h = self.preview_height();
            self.preview(ui, Rect::new(ui.x, ui.y, col_w.min(560.0), h));
            ui.y += h + 12.0;
        }
        match self.page {
            Page::Overview => self.page_overview(ui),
            Page::SecSystem | Page::SecShell | Page::SecNet | Page::SecAi => self.page_section(ui),
            Page::Tuning => self.page_tuning(ui),
            Page::Storage => self.page_storage(ui),
            Page::Startup => self.page_startup(ui),
            Page::ExplorerFx => self.page_explorer(ui),
            Page::TaskbarFx => self.page_taskbar(ui),
            Page::TaskbarOptions => self.page_options(ui),
            Page::TrayIcons => self.page_tray(ui),
            Page::ContextMenu => self.page_menu(ui),
            Page::MenuEditor => self.page_menu_editor(ui),
            Page::WindowStyle => self.page_window_style(ui),
            Page::Optimizer => self.page_optimizer(ui),
            Page::InputStyle => self.page_input(ui),
            Page::Appearance => self.page_displays(ui),
            Page::Network => self.page_network(ui),
            Page::NetDiag => self.page_net_diag(ui),
            Page::Dns => self.page_dns(ui),
            Page::Proxy => self.page_proxy(ui),
            Page::Vpn => self.page_vpn(ui),
            Page::KillSwitch => self.page_killswitch(ui),
            Page::AiEnv => self.page_ai_env(ui),
            Page::Ai => self.page_ai(ui),
            Page::Strategy => self.page_strategy(ui),
            Page::Catalogue => self.page_catalogue(ui),
            Page::Personalize => self.page_personalize(ui),
        }
        let end = ui.y + self.ui.scroll;
        if side {
            let h = self.preview_height();
            let py = column_top.max(view.y + 12.0);
            self.preview(ui, Rect::new(x0 + col_w + 24.0, py, PREVIEW_W, h));
        }
        ui.scene.scroll_view = scroll_view;
        ui.scene.scroll_focus = scroll_focus..ui.scene.focus.len();
        ui.pop_clip(clip);
        if reserve > 0.0 {
            let bar = Rect::new(x0, scroll_view.b() + 4.0, total, reserve - 16.0);
            self.bottom_bar(ui, bar, view.w < 680.0);
        }
        let end = if side {
            end.max(column_top + self.ui.scroll + self.preview_height())
        } else {
            end
        };
        end - view.y + 36.0 + reserve
    }

    fn header_actions(&self) -> Vec<Act> {
        use Action::*;
        match self.page {
            Page::Overview
            | Page::Tuning
            | Page::Network
            | Page::NetDiag
            | Page::Dns
            | Page::KillSwitch
            | Page::AiEnv => {
                vec![(
                    "Обновить".into(),
                    Some(icon::REFRESH),
                    Target::Act(Refresh),
                    Btn::Standard,
                    true,
                )]
            }
            Page::Startup => vec![self.act(StartupSettings, None, Btn::Standard)],
            Page::ExplorerFx => vec![
                self.act(ExplorerPreset, None, Btn::Standard),
                self.act(ExplorerReset, Some(icon::UNDO), Btn::Standard),
            ],
            Page::TaskbarFx => vec![
                self.act(TaskbarPreset, None, Btn::Standard),
                self.act(TaskbarReset, Some(icon::UNDO), Btn::Standard),
            ],
            Page::WindowStyle => vec![self.act(WindowStyleReset, Some(icon::UNDO), Btn::Standard)],
            Page::Optimizer => vec![
                self.act(OptTrimRam, Some(icon::DRIVE), Btn::Accent),
                self.act(OptRefreshProcs, Some(icon::REFRESH), Btn::Standard),
            ],
            Page::TrayIcons => vec![
                self.act(TrayAll, None, Btn::Standard),
                self.act(TrayNone, None, Btn::Standard),
            ],
            Page::ContextMenu => vec![self.act(MenuAdd, Some(icon::ADD), Btn::Accent)],
            Page::Catalogue => vec![
                self.act(RefreshIntegrations, Some(icon::REFRESH), Btn::Standard),
                self.act(ImportManifest, Some(icon::ADD), Btn::Standard),
                self.act(InstalledApps, None, Btn::Standard),
            ],
            Page::Personalize => vec![(
                "Сбросить оформление".into(),
                Some(icon::UNDO),
                Target::Style(StyleOp::Reset),
                Btn::Standard,
                self.style != theme::Style::default(),
            )],
            _ => Vec::new(),
        }
    }

    /// Заголовок страницы: хлебные крошки, кнопки справа, описание.
    fn header(&self, ui: &mut Ui) {
        let t = ui.t;
        let mut chain = vec![self.page];
        let mut at = info(self.page).parent;
        while let Some(parent) = at {
            chain.push(parent);
            at = info(parent).parent;
        }
        chain.reverse();
        let actions = self.header_actions();
        let actions_w: f32 = actions.iter().map(|a| ui.button_w(&a.0, a.1) + 8.0).sum();
        let stacked = actions_w > 0.0 && ui.w - actions_w < 280.0;
        let title_w = if stacked {
            ui.w
        } else {
            ui.w - actions_w - 8.0
        };
        let font = Font::TITLE;
        let chevron = 28.0;
        let full: f32 = chain
            .iter()
            .map(|p| ui.text_w(info(*p).title, font))
            .sum::<f32>()
            + chevron * (chain.len() - 1) as f32;
        let shown: Vec<Page> = if full <= title_w {
            chain.clone()
        } else {
            vec![self.page]
        };
        let y = ui.y;
        let mut x = ui.x;
        for (i, page) in shown.iter().enumerate() {
            let title = info(*page).title;
            let last = i + 1 == shown.len();
            let w = ui.text_w(title, font).min(title_w - (x - ui.x)).max(0.0);
            if last {
                ui.text(
                    Rect::new(x, y, w + 2.0, 40.0),
                    title,
                    font,
                    t.text,
                    Align::Left,
                );
            } else {
                let target = Target::Go(*page);
                let hover = ui.hover_t(target);
                ui.text(
                    Rect::new(x, y, w + 2.0, 40.0),
                    title,
                    font,
                    t.text2.mix(t.text, hover),
                    Align::Left,
                );
                ui.hit(Rect::new(x, y, w, 40.0), target, HitKind::Press, true);
                if ui.focused(target) {
                    ui.ring(Rect::new(x, y + 2.0, w, 36.0), 4.0);
                }
                x += w;
                ui.glyph(
                    Rect::new(x, y + 4.0, chevron, 36.0),
                    icon::CHEVRON_RIGHT,
                    16,
                    t.text2,
                );
                x += chevron;
            }
        }
        ui.y += 40.0;
        if !actions.is_empty() {
            let h = t.control_h();
            if stacked {
                ui.y += 8.0;
                ui.y += ui.buttons(ui.x, ui.y, ui.w, &actions);
            } else {
                ui.buttons(
                    ui.x + ui.w - actions_w + 8.0,
                    y + (40.0 - h) / 2.0,
                    actions_w,
                    &actions,
                );
            }
        }
        ui.y += 4.0;
        let desc = info(self.page).desc;
        let h = ui.para(ui.x, ui.y, ui.w, desc, Font::BODY, t.text2);
        ui.y += h + if t.compact { 12.0 } else { 20.0 };
    }

    /// Итог последнего действия — InfoBar сверху страницы.
    fn feedback_bar(&self, ui: &mut Ui) {
        if let Some((error, text)) = &self.feedback {
            let (sev, title) = if *error {
                (Severity::Error, "Не выполнено.")
            } else if text.ends_with('…') {
                (Severity::Info, "")
            } else {
                (Severity::Success, "Готово.")
            };
            ui.info_bar(sev, title, text, None, Some(Target::Dismiss));
            ui.y += 4.0;
        }
    }

    /// Возможности, которые на этой сборке ещё не реализованы, — одним InfoBar.
    fn research_bar(&self, ui: &mut Ui, surface: &str) {
        let Some(inventory) = &self.shell_inventory else {
            return;
        };
        let items: Vec<String> = inventory
            .capabilities
            .iter()
            .filter(|item| {
                item.status == shell::CapabilityStatus::Research && item.surface == surface
            })
            .map(|item| format!("{} — {}", item.title, item.reason))
            .collect();
        if !items.is_empty() {
            ui.info_bar(
                Severity::Info,
                "Ограничения Windows 11",
                &items.join("; "),
                None,
                None,
            );
        }
    }

    // ---- общие формы --------------------------------------------------------

    /// Начало карточки-формы: поля идут с отступом внутри.
    pub(super) fn form_begin(&self, ui: &mut Ui) -> (usize, f32, f32, f32) {
        let start = ui.card_begin();
        let saved = (start.0, start.1, ui.x, ui.w);
        ui.x += 16.0;
        ui.w -= 32.0;
        ui.y += 16.0;
        saved
    }

    pub(super) fn form_end(&self, ui: &mut Ui, saved: (usize, f32, f32, f32)) {
        ui.y += 16.0 - 12.0;
        ui.x = saved.2;
        ui.w = saved.3;
        ui.card_end((saved.0, saved.1), ui.t.card);
        ui.y += ui.t.card_gap() + 4.0;
    }

    /// Подпись и поле ввода; у пароля — кнопка «Показать».
    pub(super) fn form_field(&self, ui: &mut Ui, label: &str, field: Field) {
        let t = ui.t;
        ui.text(
            Rect::new(ui.x, ui.y, ui.w, 20.0),
            label,
            Font::BODY,
            t.text,
            Align::Left,
        );
        ui.y += 24.0;
        let h = t.control_h();
        let password = field.password();
        let reveal = self.ui.reveal.contains(&field);
        let w = ui.w.min(720.0) - if password { 40.0 } else { 0.0 };
        let enabled = self.field_enabled(field);
        ui.text_box(
            Rect::new(ui.x, ui.y, w, h),
            Target::Field(field),
            self.tools.input(field),
            field.hint(),
            password && !reveal,
            enabled,
        );
        if password {
            ui.button(
                Rect::new(ui.x + w + 8.0, ui.y, 32.0, h),
                "",
                Some(icon::VIEW),
                Target::Reveal(field),
                if reveal { Btn::Standard } else { Btn::Subtle },
                true,
            );
        }
        ui.y += h + 12.0;
    }

    fn field_enabled(&self, field: Field) -> bool {
        match field {
            Field::Release | Field::Domains | Field::Scenario => self.tools.ai_job.is_none(),
            Field::DnsName | Field::DnsServer => self.tools.dns_job.is_none(),
            _ => true,
        }
    }

    /// Ряд кнопок действий внутри формы.
    pub(super) fn form_buttons(&self, ui: &mut Ui, items: &[Act]) {
        let h = ui.buttons(ui.x, ui.y, ui.w, items);
        ui.y += h + 12.0;
    }

    // ---- полоса снизу -------------------------------------------------------

    fn bottom_bar(&self, ui: &mut Ui, r: Rect, stacked: bool) {
        let t = ui.t;
        ui.fill(
            Rect::new(r.x, r.y + 2.0, r.w, r.h),
            8.0,
            Color::BLACK.fade(0.12),
        );
        ui.fill(r, 8.0, t.flyout);
        ui.stroke(r, 8.0, t.card_stroke, 1.0);
        let (title, sub, buttons): (String, String, Vec<Act>) = match self.page {
            Page::Tuning | Page::Appearance => {
                let changes = self
                    .tuning
                    .zip(self.draft)
                    .map_or(0, |(a, b)| a.differences(b));
                let (undo, apply) = if self.page == Page::Tuning {
                    (Action::Undo, Action::Apply)
                } else {
                    (Action::AppearanceUndo, Action::AppearanceApply)
                };
                (
                    changes_title(changes),
                    self.tuning_diff(),
                    vec![
                        self.act(undo, Some(icon::UNDO), Btn::Standard),
                        self.act(apply, None, Btn::Accent),
                    ],
                )
            }
            Page::TaskbarOptions => {
                let changes = self.options_changes();
                (
                    changes_title(changes.len()),
                    changes.join("; "),
                    vec![
                        (
                            "Отменить последнее".into(),
                            Some(icon::UNDO),
                            Target::Act(Action::TbUndo),
                            Btn::Standard,
                            self.enabled(Action::TbUndo),
                        ),
                        self.act(Action::TbApply, None, Btn::Accent),
                    ],
                )
            }
            Page::MenuEditor => (
                if self.menu_edit.as_ref().is_some_and(|d| d.editing) {
                    "Изменение команды".into()
                } else {
                    "Новая команда".into()
                },
                "Пункт появится в меню сразу, без перезапуска Проводника.".into(),
                vec![
                    self.act(Action::MenuCancel, None, Btn::Standard),
                    self.act(Action::MenuSave, None, Btn::Accent),
                ],
            ),
            Page::Optimizer => {
                let count = self
                    .opt_current
                    .zip(self.opt_draft)
                    .map_or(0, |(a, b)| a.differences(b));
                (
                    changes_title(count),
                    if count > 0 {
                        "Настройки применятся к HKCU с сохранением отката.".into()
                    } else {
                        "Измените переключатели выше или выберите пресет.".into()
                    },
                    vec![
                        self.act(Action::OptUndo, Some(icon::UNDO), Btn::Standard),
                        self.act(Action::OptApply, None, Btn::Accent),
                    ],
                )
            }
            _ => (
                format!("В пакете программ: {}", self.batch_selected.len()),
                "Проверка или обновление выбранных через WinGet.".into(),
                vec![self.act(Action::BatchRun, None, Btn::Accent)],
            ),
        };
        let buttons_w = buttons
            .iter()
            .map(|b| ui.button_w(&b.0, b.1) + 8.0)
            .sum::<f32>()
            - 8.0;
        let text_w = r.w - 32.0 - if stacked { 0.0 } else { buttons_w + 12.0 };
        let ty = r.y + 12.0;
        ui.text(
            Rect::new(r.x + 16.0, ty, text_w, 20.0),
            &title,
            Font::STRONG,
            t.text,
            Align::Left,
        );
        ui.text(
            Rect::new(r.x + 16.0, ty + 20.0, text_w, 18.0),
            &sub,
            Font::CAPTION,
            t.text2,
            Align::Left,
        );
        let bh = t.control_h();
        let by = if stacked {
            r.b() - bh - 12.0
        } else {
            r.cy() - bh / 2.0
        };
        ui.buttons(r.r() - 16.0 - buttons_w, by, buttons_w.ceil(), &buttons);
    }

    // ---- обзор --------------------------------------------------------------

    pub(super) fn dns_status(&self, ui: &mut Ui) {
        if self.tools.ledger_dns.is_some() {
            ui.status(icon::INFO, "Читаем правила DNS Windows…", ui.t.text2);
        } else if let Some(error) = &self.tools.dns_error {
            ui.status(
                icon::WARNING,
                &format!("Не удалось обновить правила DNS. {error}"),
                ui.t.text2,
            );
        }
    }

    fn page_overview(&self, ui: &mut Ui) {
        let entries = self.ledger();
        ui.group("Журнал изменений");
        self.dns_status(ui);
        let direct = entries
            .iter()
            .filter(|e| e.direct && e.kind != super::ledger::Undo::Tcp)
            .count();
        if entries.is_empty() && self.tools.ledger_dns.is_none() && self.tools.dns_error.is_none() {
            ui.setting(
                Setting::new(
                    "Такт сейчас ничего не меняет",
                    "Здесь появятся эффекты оболочки, параметры Windows и правила, которые можно откатить.",
                    Ctl::None,
                )
                .icon(icon::CHECK),
            );
        } else if !entries.is_empty() {
            ui.setting(
                Setting::new(
                    format!("Действует изменений: {}", entries.len()),
                    "«Откатить всё» снимает эффекты и возвращает параметры Windows. TCP ECN и правила DNS откатываются по одному: им нужны права администратора.",
                    Ctl::Button("Откатить всё".into(), Target::UndoAll, Btn::Standard),
                )
                .icon(icon::HISTORY)
                .enabled(direct > 0),
            );
            for (i, entry) in entries.iter().enumerate() {
                let place = chrome::info(entry.page).title;
                let mut buttons = vec![(
                    "Где настроить".to_string(),
                    Target::LedgerPage(i),
                    Btn::Subtle,
                    true,
                )];
                if entry.direct {
                    let enabled = entry.kind != ledger::Undo::Tcp || self.tools.tcp_job.is_none();
                    buttons.push(("Откатить".into(), Target::Undo(i), Btn::Standard, enabled));
                }
                ui.setting(
                    Setting::new(
                        entry.title.clone(),
                        format!("{}. {} · {place}", entry.detail, entry.life),
                        Ctl::Buttons(buttons),
                    )
                    .icon(chrome::info(entry.page).icon),
                );
            }
        }
        ui.scene.ledger = entries;
        if !self.ledger_undone.is_empty() {
            ui.group("Откачено в этом сеансе");
            for (i, undone) in self.ledger_undone.iter().enumerate() {
                let can = !matches!(undone.restore, super::ledger::Restore::None);
                ui.setting(
                    Setting::new(
                        undone.title.clone(),
                        if can {
                            "Можно вернуть, пока Такт открыт."
                        } else {
                            "Windows хранит один шаг отката: вернуть можно, только настроив заново."
                        },
                        Ctl::Button("Вернуть".into(), Target::Redo(i), Btn::Standard),
                    )
                    .icon(icon::UNDO)
                    .enabled(can),
                );
            }
        }
        ui.group("Показания");
        self.readings(ui);
        ui.setting(
            Setting::new(
                "Пауза замеров",
                if self.fullscreen {
                    "Сейчас замеры стоят сами: открыто полноэкранное приложение."
                } else {
                    "Останавливает замеры ЦП и памяти и загрузки Такта. Снимается вручную."
                },
                Ctl::Toggle(self.manual_pause, Target::Act(Action::GamePause)),
            )
            .icon(icon::PAUSE),
        );
        ui.setting(
            Setting::new(
                "Снимок метрик",
                "Сохраняет текущие показания в файл perf-metrics.v1.json в папке данных Такта.",
                Ctl::Button(
                    "Сохранить".into(),
                    Target::Act(Action::SavePerfSnapshot),
                    Btn::Standard,
                ),
            )
            .icon(icon::SAVE),
        );
        ui.group("Проверить");
        ui.link_card(
            icon::POWER,
            "Автозагрузка",
            "Какие программы запускаются вместе с Windows.",
            Target::Go(Page::Startup),
        );
        ui.link_card(
            icon::DRIVE,
            "Хранилище",
            "Свободное место и временные файлы старше 7 дней.",
            Target::Go(Page::Storage),
        );
        ui.link_card(
            icon::TUNE,
            "Настройка Windows",
            "Схема питания, анимация и прозрачность.",
            Target::Go(Page::Tuning),
        );
    }

    fn readings(&self, ui: &mut Ui) {
        let t = ui.t;
        let start = ui.card_begin();
        let x = ui.x + 16.0;
        let w = ui.w - 32.0;
        let col = w / 3.0;
        let cpu = self
            .cpu
            .back()
            .map_or_else(|| "—".into(), |v| format!("{v}%"));
        let cpu_note = if self.fullscreen || self.manual_pause {
            "Замеры на паузе".to_owned()
        } else if self.cpu.is_empty() {
            "Первый замер…".into()
        } else {
            "Нагрузка сейчас".into()
        };
        let (ram, ram_note) = self.ram.map_or_else(
            || ("—".into(), "Память недоступна".into()),
            |v| {
                (
                    format!("{}%", v.percent_used()),
                    format!("{} из {}", system::size(v.used()), system::size(v.total)),
                )
            },
        );
        let (drive, disk, disk_note) = self.disk.as_ref().map_or_else(
            || {
                (
                    "Системный диск".into(),
                    "—".into(),
                    "Место недоступно".into(),
                )
            },
            |(root, v)| {
                (
                    format!("Диск {}", root.trim_end_matches('\\')),
                    system::size(v.available),
                    "Свободно".into(),
                )
            },
        );
        let y = ui.y + 16.0;
        for (i, (name, value, note)) in [
            ("Процессор".to_owned(), cpu, cpu_note),
            ("Память".to_owned(), ram, ram_note),
            (drive, disk, disk_note),
        ]
        .iter()
        .enumerate()
        {
            let cx = x + col * i as f32;
            ui.text(
                Rect::new(cx, y, col - 12.0, 16.0),
                name,
                Font::CAPTION,
                t.text2,
                Align::Left,
            );
            ui.text(
                Rect::new(cx, y + 18.0, col - 12.0, 36.0),
                value,
                Font::TITLE,
                t.text,
                Align::Left,
            );
            ui.text(
                Rect::new(cx, y + 56.0, col - 12.0, 16.0),
                note,
                Font::CAPTION,
                t.text2,
                Align::Left,
            );
        }
        ui.hline(x, y + 88.0, w, t.divider);
        let chart = Rect::new(x + 40.0, y + 128.0, w - 40.0, 64.0);
        ui.text(
            Rect::new(x, y + 98.0, w, 16.0),
            "Нагрузка ЦП · последняя минута",
            Font::CAPTION,
            t.text2,
            Align::Left,
        );
        for (i, label) in ["100%", "50%", "0%"].iter().enumerate() {
            let ly = chart.y + chart.h * i as f32 / 2.0;
            ui.text(
                Rect::new(x, ly - 8.0, 34.0, 16.0),
                label,
                Font::CAPTION,
                t.text2,
                Align::Right,
            );
            ui.hline(chart.x, ly, chart.w, t.divider);
        }
        let used = self.cpu.len();
        if used > 1 {
            let points: Vec<(f32, f32)> = self
                .cpu
                .iter()
                .enumerate()
                .map(|(i, v)| {
                    (
                        chart.x + chart.w * (HISTORY - used + i) as f32 / (HISTORY - 1) as f32,
                        chart.b() - chart.h * f32::from(*v) / 100.0,
                    )
                })
                .collect();
            let last = points[points.len() - 1];
            ui.scene.items.push(Item::Poly {
                points,
                color: t.accent,
                width: 2.0,
                fill: (!t.high_contrast).then_some((t.accent.fade(0.18), chart.b())),
            });
            ui.scene.items.push(Item::Ellipse {
                c: last,
                rx: 3.0,
                ry: 3.0,
                color: t.accent,
            });
        }
        let own = format!(
            "Сам Такт: память {} (частная {}), файл программы {}",
            system::size(self.self_metrics.working_set_bytes),
            system::size(self.self_metrics.private_bytes),
            system::size(self.self_metrics.exe_bytes),
        );
        ui.text(
            Rect::new(x, chart.b() + 10.0, w, 16.0),
            &own,
            Font::CAPTION,
            t.text2,
            Align::Left,
        );
        ui.y = chart.b() + 10.0 + 16.0 + 16.0;
        ui.card_end(start, t.card);
        ui.y += t.card_gap();
    }

    // ---- страницы разделов --------------------------------------------------

    fn page_section(&self, ui: &mut Ui) {
        let pages: &[(Page, &str)] = match self.page {
            Page::SecSystem => &[
                (
                    Page::Tuning,
                    "Схема питания, анимация окон и прозрачность Windows.",
                ),
                (Page::Storage, "Свободное место и временные файлы."),
                (
                    Page::Startup,
                    "Программы, которые стартуют вместе с Windows.",
                ),
                (
                    Page::Optimizer,
                    "Сброс памяти, EcoQoS процессов, таймер 1 мс и отзывчивость системы.",
                ),
            ],
            Page::SecShell => &[
                (
                    Page::ExplorerFx,
                    "Прозрачность окон, свой фон и вид списков файлов.",
                ),
                (Page::TaskbarFx, "Свой фон, прозрачность и форма панели."),
                (
                    Page::TaskbarOptions,
                    "Кнопки, поиск, часы и другие параметры Windows.",
                ),
                (
                    Page::WindowStyle,
                    "Mica, акрил, тёмный заголовок, рамки и закрепление поверх всех.",
                ),
                (
                    Page::TrayIcons,
                    "Какие значки всегда видны в области уведомлений.",
                ),
                (
                    Page::ContextMenu,
                    "Фон меню, скрытие пунктов и свои команды.",
                ),
                (
                    Page::InputStyle,
                    "Примерка указателя и шрифт классических элементов.",
                ),
                (
                    Page::Appearance,
                    "Дисплеи, автоскрытие панели и перенос настроек.",
                ),
            ],
            Page::SecNet => &[
                (
                    Page::Network,
                    "Адаптеры, канал WAN, лимит и загрузка файлов.",
                ),
                (Page::NetDiag, "Замеры «До / После», TCP и SQM на роутере."),
                (Page::Dns, "Свой DNS-сервер для домена и проверка DoH."),
                (Page::Proxy, "Прокси только для выбранного приложения."),
                (
                    Page::Vpn,
                    "Свои конфиги VPN и прокси (VLESS, WireGuard, Trojan, SS, VMess, Hysteria2, SOCKS5, HTTP) и Split TUN.",
                ),
                (
                    Page::KillSwitch,
                    "Защита трафика ИИ: только через VPN-туннель, анти-WebRTC/UDP и заморозка процессов.",
                ),
            ],
            _ => &[
                (
                    Page::AiEnv,
                    "Единый центр: VPN, Kill Switch, профили сервисов ИИ (вкл. свои конфиги), Claude Desktop/Code и аудит утечек.",
                ),
                (Page::Ai, "Адрес провайдера, модель и ключ API."),
                (
                    Page::Strategy,
                    "Черновик профиля zapret с обратимым применением.",
                ),
            ],
        };
        ui.space(8.0);
        for (page, desc) in pages {
            let i = info(*page);
            ui.link_card(i.icon, i.title, desc, Target::Go(*page));
        }
        if self.page == Page::SecShell {
            ui.group("Работа в фоне");
            let rows = self.rows_background_work();
            ui.rows(&rows, &|id| fx_icon(id), &|_| None);
        }
    }

    // ---- система -------------------------------------------------------------

    fn plan_name(&self, settings: Option<Tuning>) -> String {
        match settings {
            Some(settings) => self
                .plans
                .iter()
                .find(|plan| plan.id == settings.power)
                .map_or("Активная схема Windows".into(), |plan| {
                    plan.name.clone()
                }),
            None => "Схема недоступна".into(),
        }
    }

    /// «Было → станет» для параметров страницы «Настройка» и «Дисплеи».
    fn tuning_diff(&self) -> String {
        let (Some(a), Some(b)) = (self.tuning, self.draft) else {
            return String::new();
        };
        let flag = |v: bool| if v { "вкл." } else { "откл." };
        let mut out = Vec::new();
        if a.power != b.power {
            out.push(format!(
                "схема: {} → {}",
                self.plan_name(Some(a)),
                self.plan_name(Some(b))
            ));
        }
        if a.animate != b.animate {
            out.push(format!(
                "анимация: {} → {}",
                flag(a.animate),
                flag(b.animate)
            ));
        }
        if a.full_drag != b.full_drag {
            out.push(format!(
                "окно при перетаскивании: {} → {}",
                flag(a.full_drag),
                flag(b.full_drag)
            ));
        }
        if let (Some(x), Some(y)) = (a.transparency, b.transparency)
            && x != y
        {
            out.push(format!("прозрачность: {} → {}", flag(x), flag(y)));
        }
        if let (Some(x), Some(y)) = (a.taskbar_auto_hide, b.taskbar_auto_hide)
            && x != y
        {
            out.push(format!("автоскрытие: {} → {}", flag(x), flag(y)));
        }
        if !self.profile_diff.is_empty() {
            out.push(format!("импорт: {}", self.profile_diff.join("; ")));
        }
        out.join("; ")
    }

    fn page_tuning(&self, ui: &mut Ui) {
        let (current, draft) = (self.tuning, self.draft);
        let Some(d) = draft else {
            ui.info_bar(
                Severity::Error,
                "Параметры Windows не прочитаны.",
                "Нажмите «Обновить». Если ошибка повторится, параметры недоступны этой учётной записи.",
                None,
                None,
            );
            return;
        };
        let flag = |v: bool| if v { "Вкл." } else { "Откл." }.to_owned();
        let was = |changed: bool, text: String| changed.then_some(text);
        ui.group("Питание и анимация");
        ui.setting(
            Setting::new(
                "Схема питания",
                "Активная схема Windows.",
                Ctl::Combo(self.plan_name(draft), Target::Act(Action::PowerPlan)),
            )
            .icon(icon::POWER)
            .enabled(self.enabled(Action::PowerPlan))
            .was(was(
                current.is_some_and(|c| c.power != d.power),
                self.plan_name(current),
            )),
        );
        ui.setting(
            Setting::new(
                "Анимация окон",
                "Переходы при сворачивании и восстановлении окон.",
                Ctl::Toggle(d.animate, Target::Act(Action::WindowAnimation)),
            )
            .icon(icon::TUNE)
            .was(current.and_then(|c| was(c.animate != d.animate, flag(c.animate)))),
        );
        ui.setting(
            Setting::new(
                "Показывать окно при перетаскивании",
                "Если выключить, Windows покажет только контур окна.",
                Ctl::Toggle(d.full_drag, Target::Act(Action::FullDrag)),
            )
            .icon(icon::VIEW)
            .was(current.and_then(|c| was(c.full_drag != d.full_drag, flag(c.full_drag)))),
        );
        ui.setting(
            Setting::new(
                "Прозрачность эффектов Windows",
                if d.transparency.is_some() {
                    "Общий параметр Windows. Прозрачность окон Проводника — на странице «Проводник»."
                } else {
                    "Windows не сообщила значение этого параметра, поэтому он недоступен."
                },
                Ctl::Toggle(d.transparency.unwrap_or(false), Target::Act(Action::Transparency)),
            )
            .icon(icon::COLOR)
            .enabled(d.transparency.is_some())
            .was(current.and_then(|c| {
                let (x, y) = (c.transparency?, d.transparency?);
                was(x != y, flag(x))
            })),
        );
        ui.group("Сценарии");
        ui.setting(
            Setting::new(
                "Сдержанный интерфейс",
                "Готовит в черновике выключенную анимацию и прозрачность. Запишется кнопкой «Применить».",
                Ctl::Button("Подготовить".into(), Target::Act(Action::RestrainedPreset), Btn::Standard),
            )
            .icon(icon::TUNE),
        );
        ui.setting(
            Setting::new(
                "Цвета и прозрачность Windows",
                "Открывает параметры персонализации Windows.",
                Ctl::Button(
                    "Открыть ↗".into(),
                    Target::Act(Action::VisualSettings),
                    Btn::Standard,
                ),
            )
            .icon(icon::BRUSH),
        );
    }

    fn page_storage(&self, ui: &mut Ui) {
        let t = ui.t;
        let start = ui.card_begin();
        let x = ui.x + 16.0;
        let w = ui.w - 32.0;
        let (title, value, used) = self.disk.as_ref().map_or_else(
            || ("Системный диск".into(), "Показания недоступны".into(), 0),
            |(root, v)| {
                (
                    format!("Системный диск {}", root.trim_end_matches('\\')),
                    format!(
                        "{} свободно из {}",
                        system::size(v.available),
                        system::size(v.total)
                    ),
                    v.percent_used(),
                )
            },
        );
        ui.glyph(
            Rect::new(x, ui.y + 16.0, 20.0, 20.0),
            icon::DRIVE,
            20,
            t.text,
        );
        ui.text(
            Rect::new(x + 36.0, ui.y + 16.0, w - 36.0, 20.0),
            &title,
            Font::BODY,
            t.text,
            Align::Left,
        );
        ui.text(
            Rect::new(x + 36.0, ui.y + 38.0, w - 36.0, 28.0),
            &value,
            Font::SUBTITLE,
            t.text,
            Align::Left,
        );
        let bar_y = ui.y + 76.0;
        ui.fill(
            Rect::new(x + 36.0, bar_y, w - 36.0, 6.0),
            3.0,
            t.strong.fade(0.35),
        );
        if used > 0 {
            ui.fill(
                Rect::new(
                    x + 36.0,
                    bar_y,
                    ((w - 36.0) * f32::from(used) / 100.0).max(6.0),
                    6.0,
                ),
                3.0,
                t.accent,
            );
        }
        ui.text(
            Rect::new(x + 36.0, bar_y + 10.0, w - 36.0, 16.0),
            &format!("Занято {used}%"),
            Font::CAPTION,
            t.text2,
            Align::Left,
        );
        ui.y = bar_y + 10.0 + 16.0 + 16.0;
        ui.card_end(start, t.card);
        ui.y += t.card_gap();
        ui.group("Временные файлы");
        let (state, working) = match &self.scan {
            Scan::Idle => (
                "Оценка ещё не рассчитана. Объём считается по логическому размеру файлов."
                    .to_owned(),
                false,
            ),
            Scan::Working(_) => (
                "Читаем папку временных файлов. Можно продолжать работу.".into(),
                true,
            ),
            Scan::Ready(report) => {
                let prefix = if report.partial || report.errors > 0 {
                    "Найдено не менее"
                } else {
                    "Найдено"
                };
                let note = if report.partial {
                    format!(
                        " Достигнут предел сканирования, ошибок чтения: {}.",
                        report.errors
                    )
                } else if report.errors > 0 {
                    format!(" Не удалось прочитать элементов: {}.", report.errors)
                } else {
                    " Удалить их можно в рекомендациях Windows.".into()
                };
                (
                    format!(
                        "{prefix} {} в {} файлах.{note}",
                        system::size(report.bytes),
                        report.files
                    ),
                    false,
                )
            }
            Scan::Error(error) => (format!("Не удалось просканировать папку. {error}"), false),
        };
        ui.setting(
            Setting::new(
                "Временные файлы старше 7 дней",
                state,
                Ctl::Button(
                    self.button_title(Action::Scan, false),
                    Target::Act(Action::Scan),
                    Btn::Accent,
                ),
            )
            .icon(icon::FOLDER)
            .enabled(self.enabled(Action::Scan)),
        );
        if working {
            ui.progress(ui.x + 8.0, ui.y + 2.0, ui.w - 16.0, None);
            ui.y += 12.0;
        }
        ui.group("Очистка через ИИ-агент (харнесс)");
        let form = self.form_begin(ui);
        self.status_line(
            ui,
            "Классические программы очистки часто уступают ИИ-агентам и харнессам",
            t.text,
        );
        let note_h = ui.para(
            ui.x,
            ui.y,
            ui.w,
            "Утилиты очистки действуют по жёстким шаблонам и плохо различают проекты, кэши разработки, Docker, виртуальные среды и модели ИИ. Вместо слепой автоочистки Такт предлагает двухэтапный промпт для ИИ-агента (Claude Code, Codex, Antigravity, Cursor и др.): на первом этапе агент только читает диски и строит автономный report.html + manifest.json с массовым выбором и оценкой последствий, и только после вашего подтверждения удаляет выбранное.",
            Font::CAPTION,
            t.text2,
        );
        ui.y += note_h + 8.0;
        self.caption_line(
            ui,
            &format!(
                "Готовый промпт ({} символов): анализ дисков, отчёт HTML без сети и компактный второй этап с проверкой SHA-256.",
                system::AGENT_CLEANUP_PROMPT.chars().count()
            ),
        );
        self.form_buttons(
            ui,
            &[
                self.act(Action::StorageCopyPrompt, Some(icon::COPY), Btn::Accent),
                self.act(Action::StorageSavePrompt, Some(icon::SAVE), Btn::Standard),
            ],
        );
        self.form_end(ui, form);
        ui.group("Очистка в Windows");
        ui.setting(
            Setting::new(
                "Рекомендации по очистке",
                "Windows покажет крупные и неиспользуемые файлы.",
                Ctl::Button(
                    "Открыть ↗".into(),
                    Target::Act(Action::Cleanup),
                    Btn::Standard,
                ),
            )
            .icon(icon::DELETE),
        );
        ui.setting(
            Setting::new(
                "Контроль памяти",
                "Автоматическая очистка временных файлов и корзины.",
                Ctl::Button(
                    "Открыть ↗".into(),
                    Target::Act(Action::StorageSense),
                    Btn::Standard,
                ),
            )
            .icon(icon::DRIVE),
        );
        ui.group("Интеграция · FluentCleaner");
        let cleaner = self.tools.integrations.as_ref().map(|s| &s.cleaner);
        if let Some(c) = cleaner
            && (c.installed() || c.auto_log.is_some())
        {
            let form = self.form_begin(ui);
            let mut summary = format!(
                "Редакция: {}{}",
                c.edition_label(),
                c.version
                    .as_deref()
                    .map_or_else(String::new, |v| format!(" · версия {v}"))
            );
            if let Some(task) = &c.scheduled_task {
                summary.push_str(&format!(" · {task}"));
            }
            self.status_line(ui, &summary, t.text);
            if let Some(log) = &c.auto_log {
                let mut log_line = format!("Журнал auto.log (строк: {})", log.total_lines);
                if let Some(run) = &log.last_run {
                    log_line.push_str(&format!(" · {run}"));
                }
                if let Some(rec) = &log.last_reclaimed {
                    log_line.push_str(&format!(" · {rec}"));
                }
                self.caption_line(ui, &log_line);
            } else {
                self.caption_line(
                    ui,
                    "Режим /AUTO очищает сохранённый профиль FluentCleaner без открытия GUI.",
                );
            }
            self.form_buttons(
                ui,
                &[
                    self.act(Action::CleanerLaunch, Some(icon::OPEN), Btn::Standard),
                    self.act(Action::CleanerAutoRun, Some(icon::DELETE), Btn::Accent),
                    self.act(Action::CleanerOpenLog, Some(icon::LIST), Btn::Standard),
                ],
            );
            if self.tools.integration_action_job.is_some() {
                ui.progress(ui.x, ui.y + 4.0, ui.w, None);
                ui.y += 14.0;
            }
            self.form_end(ui, form);
        } else {
            ui.link_card(
                icon::APPS,
                "FluentCleaner не обнаружен",
                "Откройте «Программы и интеграции», чтобы установить FluentCleaner через WinGet или portable ZIP.",
                Target::Go(Page::Catalogue),
            );
        }
    }

    fn page_startup(&self, ui: &mut Ui) {
        let t = ui.t;
        ui.space(4.0);
        if self.startup.is_empty() {
            ui.info_bar(
                Severity::Info,
                "",
                if self.startup_partial {
                    "Часть ключей Run недоступна для чтения."
                } else {
                    "В проверенных ключах Run записей нет."
                },
                None,
                None,
            );
            return;
        }
        let start = self.startup_page * STARTUP_PAGE;
        let rows: Vec<rows::Row> = self
            .startup
            .iter()
            .enumerate()
            .skip(start)
            .take(STARTUP_PAGE)
            .map(|(idx, e)| {
                let title = if e.name.is_empty() {
                    "(без имени)".to_owned()
                } else {
                    e.name.clone()
                };
                if e.can_toggle {
                    rows::Row::new(
                        super::fx::id::STARTUP_TOGGLE_BASE + idx as u32,
                        title,
                        format!("{} · StartupApproved\\Run", e.source),
                        rows::Kind::Toggle(e.enabled),
                    )
                } else {
                    rows::Row::new(
                        super::fx::id::STARTUP_TOGGLE_BASE + idx as u32,
                        title,
                        format!("{} · системный ключ (только чтение)", e.source),
                        rows::Kind::Info(if e.enabled { "Вкл." } else { "Выкл." }.into()),
                    )
                }
            })
            .collect();
        ui.rows(&rows, &|_| Some(icon::POWER), &|_| None);
        ui.space(8.0);
        let h = t.control_h();
        let y = ui.y;
        let mut x = ui.x;
        x += ui.button_at(
            (x, y),
            "Назад",
            Some(icon::BACK),
            Target::Act(Action::Previous),
            Btn::Standard,
            self.enabled(Action::Previous),
        ) + 8.0;
        x += ui.button_at(
            (x, y),
            "Далее",
            None,
            Target::Act(Action::Next),
            Btn::Standard,
            self.enabled(Action::Next),
        ) + 16.0;
        let caption = format!(
            "{}–{} из {}{}",
            start + 1,
            (start + STARTUP_PAGE).min(self.startup.len()),
            self.startup.len(),
            if self.startup_partial {
                " · частичные данные"
            } else {
                ""
            }
        );
        ui.text(
            Rect::new(x, y, ui.w - (x - ui.x), h),
            &caption,
            Font::CAPTION,
            t.text2,
            Align::Left,
        );
        ui.y += h;
    }

    // ---- оболочка ----------------------------------------------------------

    fn page_explorer(&self, ui: &mut Ui) {
        self.research_bar(ui, "Проводник");
        let rows = self.rows_explorer();
        ui.rows(&rows, &|id| fx_icon(id), &|_| None);
        ui.group("Утилиты для Проводника");
        if let Some(snap) = &self.tools.integrations {
            let form = self.form_begin(ui);
            let f = &snap.filee;
            let filee_status = if f.is_installed() {
                format!(
                    "Filee: {} · CLI: {}{}",
                    if f.running_pids.is_empty() {
                        "установлен"
                    } else {
                        "запущен"
                    },
                    f.cli_version.as_deref().unwrap_or(if f.cli_exe.is_some() {
                        "доступен"
                    } else {
                        "не в PATH"
                    }),
                    if f.gui_exe.is_some() {
                        " · Ctrl+перетаскивание"
                    } else {
                        ""
                    }
                )
            } else {
                "Filee не обнаружен (офлайн-конвертер файлов для Проводника).".into()
            };
            self.status_line(ui, &filee_status, ui.t.text);
            let ql_status = if snap.desktop.quicklook_exe.is_some() {
                format!(
                    "QuickLook: {} · предпросмотр файлов по пробелу",
                    if snap.desktop.quicklook_running {
                        "работает в фоне"
                    } else {
                        "остановлен"
                    }
                )
            } else {
                "QuickLook не обнаружен".into()
            };
            let sx_status = if snap.desktop.sharex_exe.is_some() {
                format!(
                    " · ShareX: {}",
                    if snap.desktop.sharex_running {
                        "работает"
                    } else {
                        "установлен"
                    }
                )
            } else {
                String::new()
            };
            self.caption_line(ui, &format!("{ql_status}{sx_status}"));
            self.form_buttons(
                ui,
                &[
                    self.act(Action::FileeLaunch, Some(icon::OPEN), Btn::Standard),
                    self.act(Action::FileeConvert, Some(icon::EDIT), Btn::Accent),
                    self.act(Action::FileeAddMenu, Some(icon::ADD), Btn::Standard),
                    self.act(Action::QuickLookLaunch, Some(icon::VIEW), Btn::Standard),
                ],
            );
            self.form_end(ui, form);
            if !f.is_installed() && snap.desktop.quicklook_exe.is_none() {
                ui.link_card(
                    icon::APPS,
                    "Установить Filee или QuickLook",
                    "Доступны в разделе «Программы и интеграции» через WinGet и GitHub Releases.",
                    Target::Go(Page::Catalogue),
                );
            }
        } else {
            ui.status(
                icon::INFO,
                "Проверяем установленные утилиты Проводника (Filee, QuickLook, ShareX)…",
                ui.t.text2,
            );
        }
    }

    fn page_taskbar(&self, ui: &mut Ui) {
        let rows = self.rows_taskbar();
        ui.rows(&rows, &|id| fx_icon(id), &|_| None);
    }

    fn page_options(&self, ui: &mut Ui) {
        let rows = self.rows_options();
        let current = self.rows_options_for(self.shell_current);
        let was = |id: u32| {
            let draft = rows.iter().find(|r| r.id == id)?;
            let before = current.iter().find(|r| r.id == id)?;
            (draft.kind != before.kind && (id < 233 || (330..=337).contains(&id)))
                .then(|| kind_text(&before.kind))
        };
        ui.rows(&rows, &|id| fx_icon(id), &was);
        self.research_bar(ui, "Параметры панели");
    }

    /// Строки «было» для полосы «Применить» на странице «Параметры панели».
    fn options_changes(&self) -> Vec<String> {
        let rows = self.rows_options();
        let current = self.rows_options_for(self.shell_current);
        rows.iter()
            .filter(|r| r.id < 233 || (330..=337).contains(&r.id))
            .filter_map(|r| {
                let before = current.iter().find(|c| c.id == r.id)?;
                (before.kind != r.kind).then(|| {
                    format!(
                        "{}: {} → {}",
                        r.title,
                        kind_text(&before.kind),
                        kind_text(&r.kind)
                    )
                })
            })
            .collect()
    }

    fn filter_box(&self, ui: &mut Ui, field: Field) {
        let t = ui.t;
        let h = t.control_h();
        let w = ui.w.min(420.0);
        ui.text_box(
            Rect::new(ui.x, ui.y, w, h),
            Target::Field(field),
            self.tools.input(field),
            "Найти по названию или пути",
            false,
            true,
        );
        if self.tools.input(field).text.is_empty() {
            ui.glyph(
                Rect::new(ui.x + w - 32.0, ui.y, 24.0, h),
                icon::FILTER,
                12,
                t.text2,
            );
        }
        ui.y += h + 4.0;
    }

    fn page_tray(&self, ui: &mut Ui) {
        self.filter_box(ui, Field::TrayFilter);
        let rows = self.rows_tray();
        // Значки программ показываются монограммой, а не логотипом.
        ui.rows(&rows, &|_| None, &|_| None);
    }

    fn page_menu(&self, ui: &mut Ui) {
        let t = ui.t;
        self.research_bar(ui, "Современное ПКМ");
        let general = self.rows_menu_general();
        ui.rows(&general, &|id| fx_icon(id), &|_| None);
        ui.group("Команды Такта");
        match &self.menu_inv {
            None => ui.status(icon::WARNING, "Меню не удалось прочитать.", t.warn.0),
            Some(inv) if inv.commands.is_empty() => ui.setting(
                Setting::new(
                    "Своих команд пока нет",
                    "Нажмите «Добавить команду» вверху страницы.",
                    Ctl::None,
                )
                .icon(icon::ADD),
            ),
            Some(inv) => {
                let filter = self.tools.get(Field::MenuFilter).to_lowercase();
                for (i, command) in inv.commands.iter().enumerate() {
                    let place = format!("{} · {}", command.scope.label(), command.command);
                    if !Self::row_matches(&filter, &command.label, &place) {
                        continue;
                    }
                    // Команда и её видимость — одна карточка с вложенной строкой.
                    let start = ui.card_begin();
                    ui.setting_in(
                        Setting::new(
                            command.label.clone(),
                            place,
                            Ctl::Buttons(vec![
                                (
                                    "Изменить".into(),
                                    Target::CmdEdit(i as u16),
                                    Btn::Subtle,
                                    true,
                                ),
                                (
                                    "Удалить".into(),
                                    Target::CmdDelete(i as u16),
                                    Btn::Subtle,
                                    true,
                                ),
                            ]),
                        )
                        .icon(icon::EDIT),
                        0.0,
                        false,
                    );
                    ui.setting_in(
                        Setting::new(
                            "Показывать в меню",
                            if command.visible {
                                "Пункт виден в меню."
                            } else {
                                "Пункт скрыт, команда сохранена."
                            },
                            Ctl::Toggle(command.visible, Target::Row(fx_menu_cmd_id(i))),
                        ),
                        52.0 - t.card_pad(),
                        true,
                    );
                    ui.card_end(start, t.card);
                    ui.y += t.card_gap();
                }
            }
        }
        ui.group("Пункты Проводника и программ");
        self.filter_box(ui, Field::MenuFilter);
        let items = self.rows_menu_items();
        ui.rows(&items, &|_| None, &|_| None);
        ui.group("Проводник");
        ui.setting(
            Setting::new(
                "Перезапустить Проводник",
                "Нужен для классического меню и скрытых пунктов. Окна папок закроются, панель задач ненадолго исчезнет.",
                Ctl::Button(self.button_title(Action::MenuRestart, false), Target::Act(Action::MenuRestart), Btn::Standard),
            )
            .icon(icon::REFRESH)
            .enabled(self.enabled(Action::MenuRestart)),
        );
    }

    fn page_input(&self, ui: &mut Ui) {
        ui.group("Указатель");
        ui.setting(
            Setting::new(
                "Основной указатель",
                if self.cursor_preview {
                    "Сейчас примерена своя стрелка. Она действует до выхода из Такта."
                } else {
                    "Файл CUR или ANI заменяет стрелку до выхода из Такта."
                },
                Ctl::Buttons(vec![
                    (
                        "Примерить CUR / ANI".into(),
                        Target::Act(Action::PreviewCursor),
                        Btn::Standard,
                        true,
                    ),
                    (
                        "Вернуть".into(),
                        Target::Act(Action::UndoCursor),
                        Btn::Standard,
                        self.cursor_preview,
                    ),
                ]),
            )
            .icon(icon::MOUSE),
        );
        ui.group("Шрифт классических элементов");
        let family = self.font_family.as_deref().unwrap_or("недоступно");
        ui.setting(
            Setting::new(
                "Заголовки, меню и сообщения Win32",
                format!("Сейчас: {family}. Меняется семейство; размеры и оформление WinUI сохраняются. Перед записью Такт спросит подтверждение."),
                Ctl::Buttons(vec![
                    ("Выбрать семейство".into(), Target::Act(Action::PickFont), Btn::Standard, self.enabled(Action::PickFont)),
                    ("Восстановить".into(), Target::Act(Action::UndoFont), Btn::Standard, self.font_undo),
                ]),
            )
            .icon(icon::FONT),
        );
        ui.group("Параметры Windows");
        ui.setting(
            Setting::new(
                "Указатель мыши",
                "Размер и цвет указателя в параметрах Windows.",
                Ctl::Button(
                    "Открыть ↗".into(),
                    Target::Act(Action::CursorSettings),
                    Btn::Standard,
                ),
            )
            .icon(icon::MOUSE),
        );
        ui.setting(
            Setting::new(
                "Шрифты",
                "Установленные шрифты в параметрах Windows.",
                Ctl::Button(
                    "Открыть ↗".into(),
                    Target::Act(Action::FontsSettings),
                    Btn::Standard,
                ),
            )
            .icon(icon::FONT),
        );
    }

    fn page_displays(&self, ui: &mut Ui) {
        let t = ui.t;
        let build = self.shell_inventory.as_ref().map_or_else(
            || "Дисплеи".into(),
            |inv| format!("Дисплеи · {}", inv.build.label()),
        );
        ui.group(&build);
        if self.monitors.is_empty() {
            ui.status(icon::WARNING, "Данные о дисплеях недоступны.", t.warn.0);
        } else {
            let start = ui.card_begin();
            for (i, m) in self.monitors.iter().enumerate() {
                let detail = match m.refresh_hz {
                    Some(hz) => format!(
                        "{} × {} · {:.0} Гц · масштаб {}%",
                        m.width, m.height, hz, m.scale_percent
                    ),
                    None => format!("{} × {} · масштаб {}%", m.width, m.height, m.scale_percent),
                };
                let s = Setting::new(
                    format!(
                        "{}{}",
                        m.name,
                        if m.primary {
                            " · основной"
                        } else {
                            ""
                        }
                    ),
                    detail,
                    Ctl::None,
                )
                .icon(icon::DISPLAY);
                ui.setting_in(s, 0.0, i > 0);
            }
            ui.card_end(start, t.card);
            ui.y += t.card_gap();
            let pref_rows: Vec<rows::Row> = self
                .monitors
                .iter()
                .enumerate()
                .map(|(i, m)| {
                    let cur = self
                        .monitor_store
                        .profiles
                        .iter()
                        .find(|p| p.device_path == m.device_path)
                        .map_or("system", |p| p.taskbar_preference.as_str());
                    let label = match cur {
                        "always" => "Всегда эффекты",
                        "never" => "Никогда не трогать",
                        _ => "Как в настройках панели",
                    };
                    rows::Row::new(
                        super::fx::id::MON_PREF_BASE + i as u32,
                        format!("Эффекты панели на {}", m.name),
                        format!(
                            "Устройство {} · работает независимо от глобального фильтра.",
                            m.device
                        ),
                        rows::Kind::Choice(label.into()),
                    )
                })
                .collect();
            ui.rows(&pref_rows, &|_| Some(icon::DISPLAY), &|_| None);
        }
        if self.enabled(Action::RemapMonitor) {
            ui.info_bar(
                Severity::Warning,
                "Профиль дисплея не сопоставлен.",
                "После импорта один из профилей не нашёл свой монитор.",
                Some(("Сопоставить", Target::Act(Action::RemapMonitor))),
                None,
            );
        }
        ui.group("Панель задач");
        let current = self.tuning.and_then(|c| c.taskbar_auto_hide);
        let draft = self.draft.and_then(|d| d.taskbar_auto_hide);
        ui.setting(
            Setting::new(
                "Автоскрытие панели задач",
                "Общий параметр Windows для всех дисплеев. Запишется кнопкой «Применить».",
                Ctl::Toggle(draft.unwrap_or(false), Target::Act(Action::AutoHide)),
            )
            .icon(icon::TASKBAR)
            .enabled(draft.is_some())
            .was(match (current, draft) {
                (Some(a), Some(b)) if a != b => Some(if a { "Вкл." } else { "Откл." }.into()),
                _ => None,
            }),
        );
        ui.setting(
            Setting::new(
                "Положение и размер панели",
                "Меняются в параметрах Windows.",
                Ctl::Button(
                    "Открыть ↗".into(),
                    Target::Act(Action::TaskbarSettings),
                    Btn::Standard,
                ),
            )
            .icon(icon::TASKBAR),
        );
        ui.group("Игры");
        let label = match self.game_limit_kib {
            0 => "Пауза загрузок".to_owned(),
            kib => format!("Лимит {} МиБ/с", kib / 1024),
        };
        ui.setting(
            Setting::new(
                "Игровой профиль",
                "Что делать с загрузками Такта, пока открыта полноэкранная игра.",
                Ctl::Combo(label, Target::Act(Action::GameModePolicy)),
            )
            .icon(icon::GAME),
        );
        ui.group("Перенос настроек");
        ui.setting(
            Setting::new(
                "Профиль Такта",
                if profiles::is_portable() {
                    "Портативный режим: данные лежат в takt-data рядом с программой. Импорт сначала показывает разницу."
                } else {
                    "Экспорт сохраняет параметры, оформление панели, профили дисплеев и пакет программ. Импорт сначала показывает разницу."
                },
                Ctl::Buttons(vec![
                    ("Импорт".into(), Target::Act(Action::ImportProfile), Btn::Standard, self.enabled(Action::ImportProfile)),
                    ("Экспорт".into(), Target::Act(Action::ExportProfile), Btn::Standard, self.enabled(Action::ExportProfile)),
                ]),
            )
            .icon(icon::SAVE),
        );
        if !self.profile_diff.is_empty() {
            ui.info_bar(
                Severity::Info,
                "Разница после импорта.",
                &self.profile_diff.join("; "),
                None,
                None,
            );
        }
        ui.group("Windows");
        let form = self.form_begin(ui);
        if let Some(lic) = self.tools.integrations.as_ref().map(|s| &s.license)
            && !lic.edition.is_empty()
        {
            let key_part = lic
                .partial_key
                .as_deref()
                .map_or_else(String::new, |k| format!(" · ключ …{k}"));
            self.status_line(
                ui,
                &format!(
                    "{} · {} ({}{key_part})",
                    lic.edition, lic.status, lic.channel
                ),
                t.text,
            );
            let mut detail = format!("Сборка: {}", lic.build);
            if let Some(grace) = &lic.grace_note {
                detail.push_str(&format!(" · {grace}"));
            }
            self.caption_line(ui, &detail);
        } else {
            self.status_line(
                ui,
                "Диагностика лицензии Windows (SoftwareLicensingProduct, только чтение).",
                t.text,
            );
        }
        self.form_buttons(
            ui,
            &[
                self.act(
                    Action::ActivationRefresh,
                    Some(icon::REFRESH),
                    Btn::Standard,
                ),
                self.act(Action::Activation, Some(icon::KEY), Btn::Standard),
                self.act(Action::ActivationKeyDialog, None, Btn::Standard),
                self.act(Action::ActivationHelp, None, Btn::Standard),
            ],
        );
        self.form_end(ui, form);
    }

    fn page_window_style(&self, ui: &mut Ui) {
        let rows = self.rows_window_style();
        ui.rows(&rows, &|id| fx_icon(id), &|_| None);
    }

    fn page_optimizer(&self, ui: &mut Ui) {
        let t = ui.t;
        ui.group("Память и быстрые профили");
        let form = self.form_begin(ui);
        let ram_text = match self.ram {
            Some(m) => format!(
                "Оперативная память: {}% занято (свободно {:.1} ГиБ из {:.1} ГиБ)",
                m.percent_used(),
                (m.total.saturating_sub(m.used())) as f64 / (1024.0 * 1024.0 * 1024.0),
                m.total as f64 / (1024.0 * 1024.0 * 1024.0),
            ),
            None => "Данные об ОЗУ недоступны.".into(),
        };
        self.status_line(ui, &ram_text, t.text);
        let hklm_gaming = self.opt_hklm_gaming;
        self.caption_line(
            ui,
            &format!(
                "MMCSS Игры и Delivery Optimization: {}{}",
                if hklm_gaming {
                    "включён игровой профиль"
                } else {
                    "по умолчанию Windows"
                },
                self.opt_trim_note
                    .as_deref()
                    .map_or_else(String::new, |s| format!(" · {s}"))
            ),
        );
        self.form_buttons(
            ui,
            &[
                self.act(Action::OptTrimRam, Some(icon::DRIVE), Btn::Accent),
                self.act(Action::OptPresetGaming, Some(icon::GAME), Btn::Standard),
                self.act(Action::OptPresetLatency, Some(icon::TUNE), Btn::Standard),
                self.act(Action::OptElevatedGaming, Some(icon::SHIELD), Btn::Standard),
                self.act(Action::OptUltimatePlan, None, Btn::Standard),
            ],
        );
        self.form_end(ui, form);

        let rows = self.rows_optimizer();
        ui.rows(&rows, &|id| fx_icon(id), &|_| None);

        ui.group("Тяжёлые фоновые процессы (EcoQoS)");
        if self.opt_procs.is_empty() {
            ui.status(icon::INFO, "Сторонних процессов не найдено.", t.text2);
        } else {
            let proc_rows: Vec<rows::Row> = self
                .opt_procs
                .iter()
                .enumerate()
                .map(|(i, p)| {
                    rows::Row::new(
                        super::fx::id::OPT_PROC_BASE + i as u32,
                        format!("{} · {} МиБ", p.name, p.ram_mib),
                        format!(
                            "PID {} · приоритет: {}. Включите EcoQoS, чтобы перевести процесс в энергоэффективный режим.",
                            p.pid,
                            p.priority.label()
                        ),
                        rows::Kind::Toggle(p.eco_mode),
                    )
                })
                .collect();
            ui.rows(&proc_rows, &|_| Some(icon::POWER), &|_| None);
        }
    }

    // ---- персонализация ------------------------------------------------------

    fn page_personalize(&self, ui: &mut Ui) {
        let t = ui.t;
        let s = &self.style;
        ui.group("Цвет и материал");
        self.segmented_card(
            ui,
            icon::BRUSH,
            "Тема",
            "Светлая, тёмная или как в Windows.",
            ThemeMode::ALL
                .iter()
                .map(|m| {
                    (
                        m.label().to_owned(),
                        Target::Style(StyleOp::Theme(*m)),
                        *m == s.theme,
                    )
                })
                .collect(),
        );
        // Материал: плитки выбора.
        let start = ui.card_begin();
        let pad = t.card_pad();
        let y0 = ui.y;
        ui.glyph(
            Rect::new(ui.x + pad, ui.y + pad, 20.0, 20.0),
            icon::BACKGROUND,
            20,
            t.text,
        );
        ui.text(
            Rect::new(ui.x + pad + 36.0, ui.y + pad, ui.w - 80.0, 20.0),
            "Материал окна",
            Font::BODY,
            t.text,
            Align::Left,
        );
        let note = if !self.backdrop_ok {
            "Эта версия Windows не поддерживает материалы окна, поэтому доступен только сплошной фон."
        } else {
            t.material_paused.unwrap_or("Mica окрашивается обоями, Mica Alt — заметнее, акрил просвечивает окна позади. Сплошной — без материала.")
        };
        let nh = ui.para(
            ui.x + pad + 36.0,
            ui.y + pad + 20.0,
            ui.w - pad * 2.0 - 36.0,
            note,
            Font::CAPTION,
            t.text2,
        );
        ui.y = y0 + pad + 20.0 + nh + 12.0;
        let tile_w = ((ui.w - 2.0 * pad - 36.0 - 3.0 * 8.0) / 4.0).clamp(88.0, 150.0);
        let mut x = ui.x + pad + 36.0;
        for m in Material::ALL {
            if x + tile_w > ui.x + ui.w - pad + 1.0 {
                x = ui.x + pad + 36.0;
                ui.y += 84.0 + 8.0;
            }
            let enabled = *m == Material::Solid || self.backdrop_ok;
            self.material_tile(
                ui,
                Rect::new(x, ui.y, tile_w, 84.0),
                *m,
                *m == s.material,
                enabled,
            );
            x += tile_w + 8.0;
        }
        ui.y += 84.0 + pad;
        ui.card_end(start, t.card);
        ui.y += t.card_gap();
        // Акцент: образцы цвета.
        let start = ui.card_begin();
        let y0 = ui.y;
        ui.glyph(
            Rect::new(ui.x + pad, ui.y + pad, 20.0, 20.0),
            icon::COLOR,
            20,
            t.text,
        );
        ui.text(
            Rect::new(ui.x + pad + 36.0, ui.y + pad, ui.w - 80.0, 20.0),
            "Цвет акцента",
            Font::BODY,
            t.text,
            Align::Left,
        );
        let nh = ui.para(
            ui.x + pad + 36.0,
            ui.y + pad + 20.0,
            ui.w - pad * 2.0 - 36.0,
            "Один цвет на всё окно. Если контраста с фоном не хватает, Такт сдвигает яркость.",
            Font::CAPTION,
            t.text2,
        );
        ui.y = y0 + pad + 20.0 + nh + 12.0;
        let mut x = ui.x + pad + 36.0;
        for a in Accent::ALL {
            if x + 40.0 > ui.x + ui.w - pad {
                x = ui.x + pad + 36.0;
                ui.y += 48.0;
            }
            let target = if *a == Accent::Custom {
                Target::Style(StyleOp::Custom)
            } else {
                Target::Style(StyleOp::Accent(*a))
            };
            let color = theme::readable(a.swatch(t.dark, s.custom), t.dark);
            let r = Rect::new(x, ui.y, 40.0, 40.0);
            let selected = *a == s.accent;
            let hover = ui.hover_t(target);
            ui.fill(r.inset(4.0, 4.0), 4.0, color.mix(t.text, hover * 0.10));
            if *a == Accent::System {
                ui.glyph(
                    r,
                    icon::SYSTEM,
                    12,
                    if color.luminance() > 0.4 {
                        Color::BLACK
                    } else {
                        Color::WHITE
                    },
                );
            } else if *a == Accent::Custom {
                ui.glyph(
                    r,
                    icon::EDIT,
                    12,
                    if color.luminance() > 0.4 {
                        Color::BLACK
                    } else {
                        Color::WHITE
                    },
                );
            }
            if selected {
                ui.stroke(r, 6.0, t.text, 2.0);
            }
            ui.hit(r, target, HitKind::Press, true);
            if ui.focused(target) {
                ui.ring(r, 6.0);
            }
            x += 48.0;
        }
        ui.y += 40.0 + 4.0;
        let label = Accent::ALL
            .iter()
            .find(|a| **a == s.accent)
            .map_or("", |a| a.label());
        ui.text(
            Rect::new(ui.x + pad + 36.0, ui.y, ui.w - 80.0, 16.0),
            label,
            Font::CAPTION,
            t.text2,
            Align::Left,
        );
        ui.y += 16.0 + pad;
        ui.card_end(start, t.card);
        ui.y += t.card_gap();
        let rows = self.rows_personalize();
        ui.rows(&rows, &|id| fx_icon(id), &|_| None);
        ui.group("Форма и плотность");
        self.segmented_card(
            ui,
            icon::DISPLAY,
            "Углы окна",
            "Скругление углов окна Такта. Задаёт Windows.",
            Corners::ALL
                .iter()
                .map(|c| {
                    (
                        c.label().to_owned(),
                        Target::Style(StyleOp::Corners(*c)),
                        *c == s.corners,
                    )
                })
                .collect(),
        );
        self.segmented_card(
            ui,
            icon::LIST,
            "Плотность",
            "Компактная уменьшает высоту строк и кнопок.",
            Density::ALL
                .iter()
                .map(|d| {
                    (
                        d.label().to_owned(),
                        Target::Style(StyleOp::Density(*d)),
                        *d == s.density,
                    )
                })
                .collect(),
        );
        self.segmented_card(
            ui,
            icon::MENU,
            "Навигация",
            "По ширине окна: на узком окне остаются значки, на очень узком — кнопка меню.",
            NavMode::ALL
                .iter()
                .map(|n| {
                    (
                        n.label().to_owned(),
                        Target::Style(StyleOp::Nav(*n)),
                        *n == s.nav,
                    )
                })
                .collect(),
        );
        ui.group("Движение");
        self.segmented_card(
            ui,
            icon::PLAY,
            "Анимация",
            "«Как в Windows» следует параметру «Эффекты анимации». Переходы с клавиатуры не анимируются.",
            Motion::ALL.iter().map(|m| (m.label().to_owned(), Target::Style(StyleOp::Motion(*m)), *m == s.motion)).collect(),
        );
    }

    fn material_tile(&self, ui: &mut Ui, r: Rect, m: Material, selected: bool, enabled: bool) {
        let t = ui.t;
        let target = Target::Style(StyleOp::Material(m));
        let hover = ui.hover_t(target);
        ui.fill(
            r,
            8.0,
            if enabled {
                t.ctrl.mix(t.ctrl_hover, hover)
            } else {
                t.ctrl_disabled
            },
        );
        ui.stroke(
            r,
            8.0,
            if selected { t.accent } else { t.ctrl_stroke },
            if selected { 2.0 } else { 1.0 },
        );
        let sample = Rect::new(r.x + 8.0, r.y + 8.0, r.w - 16.0, r.h - 36.0);
        let base = if t.dark {
            Color::hex(0x202020)
        } else {
            Color::hex(0xF3F3F3)
        };
        let tint = match m {
            Material::Mica => base.mix(Color::hex(0x3A6B80), 0.25),
            Material::MicaAlt => base.mix(Color::hex(0x3A6B80), 0.45),
            Material::Acrylic => base.mix(Color::hex(0x8090A0), 0.35),
            Material::Solid => base,
        };
        ui.fill(sample, 4.0, if enabled { tint } else { tint.fade(0.4) });
        if m == Material::Acrylic {
            ui.fill(
                Rect::new(
                    sample.x + 6.0,
                    sample.y + 6.0,
                    sample.w * 0.5,
                    sample.h - 12.0,
                ),
                3.0,
                Color::WHITE.fade(0.12),
            );
        }
        ui.text(
            Rect::new(r.x + 8.0, r.b() - 26.0, r.w - 28.0, 20.0),
            m.label(),
            Font::BODY,
            if enabled { t.text } else { t.text3 },
            Align::Left,
        );
        if selected {
            ui.glyph(
                Rect::new(r.r() - 24.0, r.b() - 26.0, 16.0, 20.0),
                icon::CHECK,
                12,
                t.accent,
            );
        }
        ui.hit(r, target, HitKind::Press, enabled);
        if ui.focused(target) {
            ui.ring(r, 8.0);
        }
    }

    /// Карточка с переключателем вариантов справа (или под текстом на узком окне).
    pub(super) fn segmented_card(
        &self,
        ui: &mut Ui,
        glyph: char,
        title: &str,
        desc: &str,
        options: Vec<(String, Target, bool)>,
    ) {
        let t = ui.t;
        let pad = t.card_pad();
        let h_ctl = t.control_h();
        let widths: Vec<f32> = options
            .iter()
            .map(|o| ui.text_w(&o.0, Font::BODY) + 24.0)
            .collect();
        let seg_w: f32 = widths.iter().sum::<f32>() + 4.0;
        let inner_w = ui.w - 2.0 * pad;
        let narrow = ui.scene.view.w < 640.0 || inner_w - 36.0 - seg_w - 24.0 < 200.0;
        let max_seg_w = if seg_w <= inner_w - 36.0 {
            inner_w - 36.0
        } else {
            inner_w
        };
        let mut lines = vec![0.0];
        for w in &widths {
            let line = lines.last_mut().expect("at least one row");
            if *line > 0.0 && *line + w + 4.0 > max_seg_w {
                lines.push(*w);
            } else {
                *line += w;
            }
        }
        let group_h = lines.len() as f32 * (h_ctl + 8.0) - 4.0;
        let text_w = if narrow {
            ui.w - 2.0 * pad - 36.0
        } else {
            ui.w - 2.0 * pad - 36.0 - seg_w - 24.0
        };
        let desc_h = ui.para_h(text_w, desc, Font::CAPTION);
        let text_h = 20.0 + desc_h;
        let h = if narrow {
            pad + text_h + 8.0 + group_h + pad
        } else {
            (2.0 * pad + text_h)
                .max(t.card_min())
                .max(h_ctl + 4.0 + 2.0 * pad)
        };
        let r = Rect::new(ui.x, ui.y, ui.w, h);
        ui.fill(r, 4.0, t.card);
        ui.stroke(r, 4.0, t.card_stroke, 1.0);
        let ty = if narrow {
            r.y + pad
        } else {
            r.y + (h - text_h) / 2.0
        };
        ui.glyph(Rect::new(r.x + pad, ty, 20.0, 20.0), glyph, 20, t.text);
        ui.text(
            Rect::new(r.x + pad + 36.0, ty, text_w, 20.0),
            title,
            Font::BODY,
            t.text,
            Align::Left,
        );
        ui.para(
            r.x + pad + 36.0,
            ty + 20.0,
            text_w,
            desc,
            Font::CAPTION,
            t.text2,
        );
        let (sx, mut sy) = if narrow {
            let indent = if seg_w <= inner_w - 36.0 { 36.0 } else { 0.0 };
            (r.x + pad + indent, r.y + pad + text_h + 8.0)
        } else {
            (r.r() - pad - seg_w, r.cy() - (h_ctl + 4.0) / 2.0)
        };
        let mut line = lines.into_iter();
        let mut outer = Rect::new(sx, sy, line.next().unwrap_or(0.0) + 4.0, h_ctl + 4.0);
        ui.fill(outer, 6.0, t.ctrl);
        ui.stroke(outer, 6.0, t.ctrl_stroke, 1.0);
        let mut x = sx + 2.0;
        for ((label, target, selected), w) in options.iter().zip(widths) {
            if x + w > outer.r() - 1.0 {
                sy += h_ctl + 8.0;
                x = sx + 2.0;
                outer = Rect::new(sx, sy, line.next().unwrap_or(w) + 4.0, h_ctl + 4.0);
                ui.fill(outer, 6.0, t.ctrl);
                ui.stroke(outer, 6.0, t.ctrl_stroke, 1.0);
            }
            let item = Rect::new(x, sy + 2.0, w, h_ctl);
            let hover = ui.hover_t(*target);
            if ui.pressed(*target) {
                ui.fill(item, 4.0, t.subtle_press);
            } else if *selected {
                ui.fill(
                    item,
                    4.0,
                    if t.dark {
                        Color::WHITE.fade(0.09)
                    } else {
                        Color::WHITE
                    },
                );
                ui.stroke(item, 4.0, t.ctrl_stroke, 1.0);
                ui.fill(
                    Rect::new(item.cx() - 8.0, item.b() - 4.0, 16.0, 3.0),
                    1.5,
                    t.accent,
                );
            } else {
                ui.fill(item, 4.0, Color::CLEAR.mix(t.subtle_hover, hover));
            }
            ui.text(
                item,
                label,
                if *selected { Font::STRONG } else { Font::BODY },
                if *selected { t.text } else { t.text2 },
                Align::Center,
            );
            ui.hit(item, *target, HitKind::Press, true);
            if ui.focused(*target) {
                ui.ring(item, 4.0);
            }
            x += w;
        }
        ui.y += h + t.card_gap();
    }

    /// Изменение оформления окна: сохраняется и применяется сразу.
    pub(super) fn style_op(&mut self, op: StyleOp) {
        let s = &mut self.style;
        match op {
            StyleOp::Theme(v) => s.theme = v,
            StyleOp::Material(v) => s.material = v,
            StyleOp::Accent(v) => s.accent = v,
            StyleOp::Custom => {
                if let Some(color) = self.pick_color(self.style.custom) {
                    self.style.custom = color;
                    self.style.accent = Accent::Custom;
                } else {
                    return;
                }
            }
            StyleOp::Corners(v) => s.corners = v,
            StyleOp::Density(v) => s.density = v,
            StyleOp::Nav(v) => s.nav = v,
            StyleOp::Motion(v) => s.motion = v,
            StyleOp::Reset => *s = theme::Style::default(),
        }
        if let Err(error) = self.style.save() {
            self.feedback = Some((true, format!("Оформление не сохранено. {error}")));
        }
        self.apply_style();
    }
}

fn changes_title(count: usize) -> String {
    match count {
        0 => "Изменений нет".into(),
        n => format!("Изменений к применению: {n}"),
    }
}

/// Значение строки параметра текстом (для «Было: …»).
fn kind_text(kind: &rows::Kind) -> String {
    match kind {
        rows::Kind::Toggle(on) => if *on { "Вкл." } else { "Откл." }.into(),
        rows::Kind::Choice(text) | rows::Kind::Button(text) | rows::Kind::Info(text) => {
            text.clone()
        }
        rows::Kind::Slider { value, unit, .. } => format!("{value}{unit}"),
        rows::Kind::Color(rgb) => format!("#{rgb:06X}"),
        rows::Kind::Header => String::new(),
    }
}

fn fx_icon(id: u32) -> Option<char> {
    App::row_icon(id)
}

fn fx_menu_cmd_id(index: usize) -> u32 {
    App::menu_cmd_row(index)
}
