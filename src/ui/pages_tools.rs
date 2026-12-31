//! Страницы-инструменты: сеть и загрузки, диагностика, DNS, прокси, ИИ, черновик
//! zapret, каталог программ и редактор команды меню.

use super::gfx::{Align, Color, Font, Rect};
use super::kit::{Btn, Ctl, HitKind, Setting, Severity, Target, Ui, icon};
use super::pages::Act;
use super::work::Field;
use super::*;
use crate::{catalogue, claude_env, diag, integrations, killswitch};

fn plural_rules(n: usize) -> &'static str {
    let mod100 = n % 100;
    let mod10 = n % 10;
    if (11..=14).contains(&mod100) {
        "правил"
    } else if mod10 == 1 {
        "правило"
    } else if (2..=4).contains(&mod10) {
        "правила"
    } else {
        "правил"
    }
}

impl App {
    pub(super) fn status_line(&self, ui: &mut Ui, text: &str, color: Color) {
        let h = ui.para(ui.x, ui.y, ui.w, text, Font::BODY, color);
        ui.y += h + 8.0;
    }

    pub(super) fn caption_line(&self, ui: &mut Ui, text: &str) {
        let h = ui.para(ui.x, ui.y, ui.w, text, Font::CAPTION, ui.t.text2);
        ui.y += h + 8.0;
    }

    pub(super) fn render_conflicts(
        &self,
        ui: &mut Ui,
        filter_area: Option<integrations::ConflictArea>,
    ) {
        let Some(snap) = &self.tools.integrations else {
            return;
        };
        let mut shown = 0usize;
        for c in &snap.conflicts {
            if let Some(area) = filter_area
                && c.target_area != area
            {
                continue;
            }
            if shown >= 3 {
                break;
            }
            let sev = match c.severity {
                integrations::ConflictSeverity::Info => Severity::Info,
                integrations::ConflictSeverity::Warning => Severity::Warning,
                integrations::ConflictSeverity::Error => Severity::Error,
            };
            let target_page = match c.target_area {
                integrations::ConflictArea::Strategy => Page::Strategy,
                integrations::ConflictArea::Proxy => Page::Proxy,
                integrations::ConflictArea::Dns => Page::Dns,
                integrations::ConflictArea::KillSwitch => Page::KillSwitch,
                integrations::ConflictArea::Explorer => Page::ExplorerFx,
            };
            let btn = if filter_area.is_none() {
                Some(("Открыть", Target::Go(target_page)))
            } else {
                None
            };
            ui.info_bar(sev, &c.title, &c.detail, btn, None);
            shown += 1;
        }
    }

    // ---- сеть и загрузки ----------------------------------------------------

    pub(super) fn page_network(&self, ui: &mut Ui) {
        let t = ui.t;
        ui.group("Загрузка файла");
        let form = self.form_begin(ui);
        self.form_field(ui, "Адрес файла", Field::Url);
        self.form_field(ui, "SHA-256 (необязательно)", Field::Sha);
        let pause = self.act(Action::PauseTransfer, Some(icon::PAUSE), Btn::Standard);
        self.form_buttons(
            ui,
            &[
                self.act(Action::RunTransfer, Some(icon::DOWNLOAD), Btn::Accent),
                pause,
                self.act(Action::CancelTransfer, Some(icon::STOP), Btn::Standard),
                self.act(Action::SelectChannel, None, Btn::Standard),
                self.act(Action::SpeedLimit, None, Btn::Standard),
            ],
        );
        if let Some(job) = &self.tools.download {
            let (done, total, manual, game) = job.control.snapshot();
            let state = if job.canceling {
                "Останавливаем"
            } else if game {
                if self.game_limit_kib > 0 {
                    "Игровой лимит"
                } else {
                    "Игровая пауза"
                }
            } else if manual {
                "На паузе"
            } else if total > 0 && done >= total {
                "Проверяем файл"
            } else {
                "Загружаем"
            };
            let count = if total == 0 {
                system::size(done)
            } else {
                format!("{} из {}", system::size(done), system::size(total))
            };
            ui.progress(
                ui.x,
                ui.y + 4.0,
                ui.w,
                (total > 0).then_some(done as f32 / total as f32),
            );
            ui.y += 14.0;
            self.status_line(
                ui,
                &format!("{state} · {count} · {:.0} с. Окно можно закрыть: загрузка продолжится, пока работает Такт.", job.started.elapsed().as_secs_f64()),
                t.text,
            );
        } else if let Some(report) = &self.tools.last_download {
            let mode = if report.segmented {
                "По диапазонам"
            } else {
                "Один поток"
            };
            self.status_line(
                ui,
                &format!(
                    "Последняя загрузка: {mode} · {} · {:.2} с · продолжено {}",
                    system::size(report.bytes),
                    report.elapsed.as_secs_f64(),
                    system::size(report.resumed)
                ),
                t.text,
            );
            self.caption_line(ui, &format!("SHA-256 {}", report.sha256));
        } else {
            self.caption_line(ui, "Части сохраняются для продолжения. Канал — системный маршрут, отдельный адаптер или Мульти-WAN.");
        }
        self.form_end(ui, form);
        ui.group("Активные адаптеры");
        if self.tools.adapters.is_empty() {
            ui.status(
                icon::INFO,
                if self.tools.adapter_job.is_some() {
                    "Читаем список сетевых адаптеров…"
                } else {
                    "Сведения об активных адаптерах отсутствуют."
                },
                t.text2,
            );
            return;
        }
        let start = ui.card_begin();
        for (i, adapter) in self.tools.adapters.iter().enumerate() {
            let vpn = if adapter.is_vpn { " · VPN" } else { "" };
            let wan = if self
                .tools
                .channel_store
                .get(adapter.id)
                .is_some_and(|c| c.independent_wan)
            {
                " · WAN"
            } else {
                ""
            };
            let speed = if adapter.link > 0 {
                format!("{} Мбит/с · MTU {}", adapter.link / 1_000_000, adapter.mtu)
            } else {
                "Скорость неизвестна".into()
            };
            let detail = format!(
                "{speed} · DNS {}{} · IPv6 {}{}",
                adapter.dns_servers.len(),
                if adapter.gateways.is_empty() {
                    ""
                } else {
                    " · шлюз"
                },
                adapter.ipv6.len(),
                adapter
                    .route_metric
                    .map_or_else(String::new, |m| format!(" · метрика {m}")),
            );
            let rates = adapter.rates.map_or_else(String::new, |(down, up)| {
                format!("↓ {}/с  ↑ {}/с", system::size(down), system::size(up))
            });
            let s = Setting::new(
                format!("{} · {}{vpn}{wan}", adapter.name, adapter.kind),
                detail,
                Ctl::Value(rates),
            )
            .icon(icon::NETWORK);
            ui.setting_in(s, 0.0, i > 0);
        }
        ui.card_end(start, t.card);
        ui.y += t.card_gap();
    }

    // ---- диагностика ----------------------------------------------------------

    pub(super) fn page_net_diag(&self, ui: &mut Ui) {
        let t = ui.t;
        ui.group("Скорость и задержка «До / После»");
        let form = self.form_begin(ui);
        self.form_field(ui, "Тестовый файл (HTTPS)", Field::BenchUrl);
        self.form_buttons(
            ui,
            &[
                self.act(Action::BenchBefore, None, Btn::Accent),
                self.act(Action::BenchAfter, None, Btn::Standard),
                self.act(Action::ConfigureChannel, None, Btn::Standard),
            ],
        );
        if self.tools.bench_job.is_some() {
            ui.progress(ui.x, ui.y + 4.0, ui.w, None);
            ui.y += 14.0;
            self.status_line(
                ui,
                "Идёт серия из трёх замеров. Остальная работа не блокируется.",
                t.text,
            );
        }
        self.form_end(ui, form);
        let b = &self.tools.benchmarks;
        if b.before.is_some() || b.after.is_some() {
            let cell = |r: Option<&diag::BenchmarkReport>,
                        f: &dyn Fn(&diag::BenchmarkReport) -> String| {
                r.map_or_else(|| "—".to_owned(), f)
            };
            let (before, after) = (b.before.as_ref(), b.after.as_ref());
            let delta = |a: Option<f64>, c: Option<f64>, unit: &str| match (a, c) {
                (Some(a), Some(c)) => format!("{:+.1} {unit}", c - a),
                _ => "—".into(),
            };
            let rows = vec![
                vec![
                    "Скорость, Мбит/с".into(),
                    cell(before, &|r| format!("{:.1}", r.goodput_mbps)),
                    cell(after, &|r| format!("{:.1}", r.goodput_mbps)),
                    b.compare().map_or("—".into(), |d| {
                        format!("{:+.1} Мбит/с", d.speed_diff_mbps)
                    }),
                ],
                vec![
                    "Задержка в покое p50 / p95, мс".into(),
                    cell(before, &|r| {
                        format!("{:.1} / {:.1}", r.idle_p50_ms, r.idle_p95_ms)
                    }),
                    cell(after, &|r| {
                        format!("{:.1} / {:.1}", r.idle_p50_ms, r.idle_p95_ms)
                    }),
                    delta(
                        before.map(|r| r.idle_p95_ms),
                        after.map(|r| r.idle_p95_ms),
                        "мс",
                    ),
                ],
                vec![
                    "Задержка под нагрузкой p95, мс".into(),
                    cell(before, &|r| format!("{:.1}", r.loaded_p95_ms)),
                    cell(after, &|r| format!("{:.1}", r.loaded_p95_ms)),
                    b.compare()
                        .map_or("—".into(), |d| format!("{:+.1} мс", d.loaded_p95_diff_ms)),
                ],
                vec![
                    "Джиттер, мс".into(),
                    cell(before, &|r| format!("{:.1}", r.jitter_ms)),
                    cell(after, &|r| format!("{:.1}", r.jitter_ms)),
                    b.compare()
                        .map_or("—".into(), |d| format!("{:+.1} мс", d.jitter_diff_ms)),
                ],
                vec![
                    "Потери, %".into(),
                    cell(before, &|r| format!("{:.1}", r.loss_percent)),
                    cell(after, &|r| format!("{:.1}", r.loss_percent)),
                    delta(
                        before.map(|r| r.loss_percent),
                        after.map(|r| r.loss_percent),
                        "%",
                    ),
                ],
                vec![
                    "Загрузка ЦП, %".into(),
                    cell(before, &|r| {
                        r.cpu_percent.map_or("—".into(), |c| c.to_string())
                    }),
                    cell(after, &|r| {
                        r.cpu_percent.map_or("—".into(), |c| c.to_string())
                    }),
                    "".into(),
                ],
            ];
            ui.table(
                &[
                    ("Показатель", 0.40, Align::Left),
                    ("До", 0.20, Align::Right),
                    ("После", 0.20, Align::Right),
                    ("Разница", 0.20, Align::Right),
                ],
                &rows,
                None,
            );
            if let Some(d) = b.compare()
                && !d.same_target
            {
                ui.status(
                    icon::WARNING,
                    "Замеры сделаны на разных адресах: сравнение неточно.",
                    t.warn.0,
                );
            }
            if let Some(hint) = after.or(before).and_then(|r| r.bottleneck_hints.first()) {
                ui.status(icon::INFO, hint, t.text2);
            }
        }
        ui.group("TCP и SMB");
        let tcp = self.tools.tcp_diag.as_ref().map_or_else(
            || "Параметры TCP пока недоступны".into(),
            |d| {
                format!(
                    "AutoTuning {} · ECN {} · RSC {} · SMB {} · оптимизация доставки {} · {}",
                    d.autotuning, d.ecn, d.rsc, d.smb_multichannel, d.delivery_opt, d.mptcp_note
                )
            },
        );
        if let Some(error) = &self.tools.tcp_error {
            ui.status(icon::WARNING, error, t.text2);
        } else if self.tools.tcp_job.is_some() {
            ui.status(icon::INFO, "Проверяем параметры TCP…", t.text2);
        }
        ui.setting(
            Setting::new(
                "TCP ECN",
                format!("{tcp}. Переключение и откат спрашивают права администратора."),
                Ctl::Buttons(vec![
                    (
                        "Переключить".into(),
                        Target::Act(Action::TcpEcnToggle),
                        Btn::Standard,
                        self.enabled(Action::TcpEcnToggle),
                    ),
                    (
                        "Откатить".into(),
                        Target::Act(Action::TcpEcnUndo),
                        Btn::Standard,
                        self.enabled(Action::TcpEcnUndo),
                    ),
                ]),
            )
            .icon(icon::DIAG),
        );
        ui.group("SQM на роутере OpenWrt");
        let form = self.form_begin(ui);
        self.form_field(ui, "Адрес роутера", Field::SqmRouter);
        self.form_field(ui, "Пароль root", Field::SqmPass);
        self.form_buttons(
            ui,
            &[
                self.act(Action::SqmCheck, None, Btn::Standard),
                self.act(Action::SqmApply, None, Btn::Standard),
                self.act(Action::SqmRollback, Some(icon::UNDO), Btn::Standard),
            ],
        );
        if self.tools.sqm_job.is_some() {
            ui.progress(ui.x, ui.y + 4.0, ui.w, None);
            ui.y += 14.0;
        }
        let sqm = self.tools.sqm_state.as_ref().map_or_else(
            || "Прочитайте текущую очередь, чтобы увидеть настройки. Пароль хранится в памяти или в хранилище Windows.".into(),
            |s| {
                format!(
                    "Интерфейс {}: SQM {} · {} / {} кбит/с · {} ({})",
                    s.interface,
                    if s.enabled { "включён" } else { "выключен" },
                    s.download_kbit,
                    s.upload_kbit,
                    s.qdisc,
                    s.script
                )
            },
        );
        self.caption_line(ui, &sqm);
        self.form_end(ui, form);
    }

    // ---- DNS ----------------------------------------------------------------

    pub(super) fn page_dns(&self, ui: &mut Ui) {
        let t = ui.t;
        self.render_conflicts(ui, Some(integrations::ConflictArea::Dns));
        ui.group("Правило для домена");
        let form = self.form_begin(ui);
        self.form_field(ui, "Домен", Field::DnsName);
        self.form_field(
            ui,
            "DNS-сервер (пусто — только проверить или удалить)",
            Field::DnsServer,
        );
        self.form_buttons(
            ui,
            &[
                self.act(Action::DnsReview, None, Btn::Standard),
                (
                    "Применить".into(),
                    Some(icon::SHIELD),
                    Target::Act(Action::DnsApply),
                    Btn::Accent,
                    self.enabled(Action::DnsApply),
                ),
                (
                    "Удалить правило Такта".into(),
                    None,
                    Target::Act(Action::DnsRemove),
                    Btn::Standard,
                    self.enabled(Action::DnsRemove),
                ),
            ],
        );
        if self.tools.dns_job.is_some() {
            ui.progress(ui.x, ui.y + 4.0, ui.w, None);
            ui.y += 14.0;
        }
        self.caption_line(
            ui,
            "Запись в таблицу NRPT требует прав администратора: Windows спросит подтверждение.",
        );
        self.form_end(ui, form);
        if let Some(rule) = &self.tools.dns_review {
            let current = match rule.current {
                Some(ip) if rule.effective => format!("Сейчас действует {ip}."),
                Some(ip) => format!("В правиле Такта {ip}, но Windows его не подтвердила."),
                None => "У Такта нет правила для этого домена.".into(),
            };
            let next = match (&rule.conflict, rule.proposed) {
                (Some(_), _) => String::new(),
                (None, Some(ip)) if rule.can_apply() => format!(" Новый DNS: {ip}."),
                _ => String::new(),
            };
            ui.setting(
                Setting::new(
                    format!("{} и поддомены", rule.name),
                    format!("{current}{next}"),
                    Ctl::None,
                )
                .icon(icon::GLOBE),
            );
            if rule.gpo_conflict {
                ui.info_bar(
                    Severity::Error,
                    "Конфликт с политикой.",
                    "Корпоративная политика GPO (DnsPolicyConfig) задаёт свои правила.",
                    None,
                    None,
                );
            } else if let Some(conflict) = &rule.conflict {
                ui.info_bar(
                    Severity::Warning,
                    "Пересечение.",
                    &format!("Существующее правило Windows: {conflict}."),
                    None,
                    None,
                );
            }
            if !rule.active_vpns.is_empty() {
                ui.info_bar(
                    Severity::Warning,
                    "Активен VPN.",
                    &format!(
                        "{} может перекрывать системный DNS.",
                        rule.active_vpns.join(", ")
                    ),
                    None,
                    None,
                );
            }
        }
        ui.group("Правила Такта");
        self.dns_status(ui);
        if self.tools.takt_dns_rules.is_empty()
            && self.tools.ledger_dns.is_none()
            && self.tools.dns_error.is_none()
        {
            ui.status(
                icon::INFO,
                "Сохранённых правил нет. Список обновляется после проверки домена.",
                t.text2,
            );
        } else if !self.tools.takt_dns_rules.is_empty() {
            let start = ui.card_begin();
            for (i, (domain, ip)) in self.tools.takt_dns_rules.iter().enumerate() {
                let s = Setting::new(
                    domain.clone(),
                    format!("Домен и поддомены → {ip}"),
                    Ctl::Button("Открыть".into(), Target::DnsOpen(i as u16), Btn::Standard),
                )
                .icon(icon::GLOBE);
                ui.setting_in(s, 0.0, i > 0);
            }
            ui.card_end(start, t.card);
            ui.y += t.card_gap();
        }
        ui.group("Браузеры и DoH");
        ui.setting(
            Setting::new(
                "Аудит DoH",
                "Сверяет системный DNS адаптеров и режим DoH браузеров. Браузер с DoH обходит правила NRPT.",
                Ctl::Button("Проверить".into(), Target::Act(Action::DnsAuditBtn), Btn::Standard),
            )
            .icon(icon::SEARCH),
        );
        if let Some(audit) = &self.tools.dns_audit {
            let sys = if audit.adapter_dns.is_empty() {
                "Системный DNS: активных записей нет.".into()
            } else {
                format!("Системный DNS: {}", audit.adapter_dns.join(" · "))
            };
            ui.status(icon::INFO, &sys, t.text2);
            let doh = audit
                .browsers
                .iter()
                .map(|b| format!("{}: DoH {}", b.browser, b.mode))
                .collect::<Vec<_>>()
                .join(" · ");
            if !doh.is_empty() {
                ui.status(icon::INFO, &doh, t.text2);
            }
        }
        ui.setting(
            Setting::new(
                "Браузер без DoH",
                "Запускает Chrome или Edge с системным DNS, чтобы правила NRPT действовали.",
                Ctl::Button(
                    "Запустить".into(),
                    Target::Act(Action::DnsBrowserSys),
                    Btn::Standard,
                ),
            )
            .icon(icon::OPEN),
        );
        if let Some(ag) = self
            .tools
            .integrations
            .as_ref()
            .map(|s| &s.ag_unlocker)
            .filter(|a| a.is_unlocker_present())
        {
            ui.group("Совместимость · Antigravity Unlocker");
            let form = self.form_begin(ui);
            let svc_state = ag
                .service
                .as_ref()
                .map_or("служба не найдена", |s| s.state.label());
            let proc_state = if ag.running_pids.is_empty() {
                "процесс не запущен".to_owned()
            } else {
                format!("процесс активен (PID {})", ag.running_pids[0])
            };
            let ver = ag
                .installed_version
                .as_deref()
                .map_or_else(String::new, |v| format!(" · версия {v}"));
            let client = if ag.antigravity_installed {
                "клиент Antigravity найден"
            } else {
                "клиент Antigravity не найден"
            };
            self.status_line(
                ui,
                &format!("AI Unlocker: {proc_state} · {svc_state}{ver}"),
                t.text,
            );
            self.caption_line(
                ui,
                &format!("{client}. Следите, чтобы правила NRPT для googleapis.com не перекрывали локальный маршрут."),
            );
            self.form_buttons(
                ui,
                &[
                    self.act(Action::AgLaunch, Some(icon::OPEN), Btn::Standard),
                    self.act(Action::AgOpenFolder, Some(icon::FOLDER), Btn::Standard),
                ],
            );
            self.form_end(ui, form);
        }
    }

    // ---- прокси ---------------------------------------------------------------

    pub(super) fn page_proxy(&self, ui: &mut Ui) {
        let t = ui.t;
        ui.group("Маршрут");
        let form = self.form_begin(ui);
        ui.text(
            Rect::new(ui.x, ui.y, ui.w, 20.0),
            "Клиент",
            Font::BODY,
            t.text,
            Align::Left,
        );
        ui.y += 24.0;
        let label = self.tools.browser.label();
        let w = ui.combo_w(label);
        ui.combo(
            Rect::new(ui.x, ui.y, w, t.control_h()),
            label,
            Target::Act(Action::ProxyBrowser),
            true,
        );
        ui.y += t.control_h() + 12.0;
        self.form_field(ui, "Прокси", Field::ProxyUrl);
        self.form_field(ui, "Домены через прокси", Field::ProxyDomains);
        self.form_buttons(
            ui,
            &[
                self.act(Action::ProxyLaunch, Some(icon::PLAY), Btn::Accent),
                self.act(Action::ProxyFillTaktVpn, Some(icon::GLOBE), Btn::Standard),
                self.act(Action::ProxyImport, None, Btn::Standard),
                self.act(Action::ProxyExport, None, Btn::Standard),
            ],
        );
        self.form_end(ui, form);
        let notice = if self.tools.get(Field::ProxyUrl).starts_with("http://") {
            "HTTP-прокси не передаёт UDP: QUIC и WebRTC идут в обход."
        } else if self.tools.socks5_remote_dns {
            "SOCKS5 с разрешением имён на прокси: запросы DNS не утекают."
        } else {
            "SOCKS5 с разрешением имён через систему."
        };
        ui.info_bar(
            Severity::Info,
            "",
            &format!("{notice} Chrome, Edge и Firefox принимают список доменов (PAC), VS Code — общий прокси."),
            None,
            None,
        );
        ui.group("Параметры");
        ui.setting(
            Setting::new(
                "DNS через SOCKS5",
                "Имена сайтов разрешает прокси, а не система.",
                Ctl::Toggle(
                    self.tools.socks5_remote_dns,
                    Target::Act(Action::ProxySocksDns),
                ),
            )
            .icon(icon::GLOBE),
        );
        ui.setting(
            Setting::new(
                "Защита от утечки WebRTC",
                "Передаёт флаги disable_non_proxied_udp, пишет Default/Preferences (Chromium) и media.peerconnection.ice.* (Firefox).",
                Ctl::Toggle(
                    self.tools.disable_webrtc_leak,
                    Target::Act(Action::ProxyWebRtcToggle),
                ),
            )
            .icon(icon::SHIELD),
        );
        let has_auth = self.tools.proxy_has_auth;
        ui.setting(
            Setting::new(
                "Учётные данные прокси",
                if has_auth {
                    "Маркер сохранён в хранилище Windows. В JSON не экспортируется."
                } else {
                    "Не сохранены. Экспорт JSON переносит только маршрут."
                },
                Ctl::Button(
                    if has_auth {
                        "Удалить"
                    } else {
                        "Сохранить"
                    }
                    .into(),
                    Target::Act(Action::ProxyAuth),
                    Btn::Standard,
                ),
            )
            .icon(icon::LOCK),
        );
        ui.group("Запущенные клиенты");
        ui.setting(
            Setting::new(
                "Проверить процессы",
                "Какие запущенные приложения Такт умеет запускать с прокси.",
                Ctl::Button(
                    "Проверить".into(),
                    Target::Act(Action::ProxyProcesses),
                    Btn::Standard,
                ),
            )
            .icon(icon::LIST),
        );
        if !self.tools.proxy_apps.is_empty() {
            let rows: Vec<Vec<String>> = self
                .tools
                .proxy_apps
                .iter()
                .map(|a| {
                    vec![
                        a.exe.clone(),
                        if a.supported {
                            "Поддерживается".into()
                        } else {
                            "Нет адаптера".into()
                        },
                        a.note.into(),
                    ]
                })
                .collect();
            ui.table(
                &[
                    ("Процесс", 0.34, Align::Left),
                    ("Прокси", 0.22, Align::Left),
                    ("Примечание", 0.44, Align::Left),
                ],
                &rows,
                Some(2),
            );
        }
        ui.group("tg-ws-proxy · Telegram");
        self.render_conflicts(ui, Some(integrations::ConflictArea::Proxy));
        if let Some(tg) = self.tools.integrations.as_ref().map(|s| &s.tg_proxy) {
            if tg.executable.is_some() || !tg.running_pids.is_empty() || tg.config.is_some() {
                let form = self.form_begin(ui);
                let run_state = if tg.running_pids.is_empty() {
                    "Остановлен".to_owned()
                } else {
                    format!("Работает (PID {})", tg.running_pids[0])
                };
                let port_state = if tg.port_listening {
                    "порт отвечает"
                } else {
                    "порт не слушает"
                };
                let desktop = if tg.telegram_installed {
                    "Telegram Desktop найден"
                } else {
                    "Telegram Desktop не найден"
                };
                self.status_line(
                    ui,
                    &format!(
                        "{run_state} · {port_state}{} · {desktop}",
                        tg.version
                            .as_deref()
                            .map_or_else(String::new, |v| format!(" · {v}"))
                    ),
                    t.text,
                );
                self.form_field(ui, "Хост (host)", Field::TgProxyHost);
                self.form_field(ui, "Порт (port)", Field::TgProxyPort);
                self.form_field(ui, "Секрет (32 hex)", Field::TgProxySecret);
                self.form_buttons(
                    ui,
                    &[
                        self.act(Action::TgProxyStartStop, Some(icon::PLAY), Btn::Accent),
                        self.act(Action::TgProxySaveConfig, Some(icon::SAVE), Btn::Standard),
                        self.act(Action::TgProxyGenSecret, Some(icon::KEY), Btn::Standard),
                        self.act(
                            Action::TgProxyApplyTelegram,
                            Some(icon::OPEN),
                            Btn::Standard,
                        ),
                        self.act(Action::TgProxyOpenFolder, Some(icon::FOLDER), Btn::Standard),
                    ],
                );
                self.caption_line(
                    ui,
                    "Файл config.json сохраняется строго в UTF-8 без BOM с резервной копией и сохранением остальных ключей.",
                );
                self.form_end(ui, form);
            } else {
                ui.link_card(
                    icon::APPS,
                    "Установить tg-ws-proxy",
                    "Скачайте portable EXE из раздела «Программы и интеграции» — Такт настроит config.json и ссылку tg://proxy.",
                    Target::Go(Page::Catalogue),
                );
            }
        } else {
            ui.status(icon::INFO, "Проверяем состояние tg-ws-proxy…", t.text2);
        }
    }

    // ---- ИИ -----------------------------------------------------------------

    pub(super) fn page_ai(&self, ui: &mut Ui) {
        let t = ui.t;
        ui.group("Провайдер");
        let form = self.form_begin(ui);
        self.form_field(ui, "Адрес API (Base URL)", Field::Base);
        self.form_field(ui, "Модель", Field::Model);
        self.form_field(ui, "Ключ API", Field::Key);
        self.form_buttons(
            ui,
            &[
                self.act(Action::AiCheck, None, Btn::Accent),
                self.act(Action::AiSave, Some(icon::SAVE), Btn::Standard),
                (
                    "Импорт".into(),
                    None,
                    Target::Act(Action::AiImport),
                    Btn::Standard,
                    true,
                ),
                (
                    "Экспорт".into(),
                    None,
                    Target::Act(Action::AiExport),
                    Btn::Standard,
                    true,
                ),
            ],
        );
        if self.tools.ai_job.is_some() {
            ui.progress(ui.x, ui.y + 4.0, ui.w, None);
            ui.y += 14.0;
            self.status_line(ui, "Ждём ответ провайдера.", t.text);
        }
        self.caption_line(
            ui,
            "Экспорт переносит адрес и модель. После импорта ключ вводится заново.",
        );
        self.form_end(ui, form);
        ui.setting(
            Setting::new(
                "Хранить ключ в Windows",
                "Ключ сохраняется в хранилище учётных данных Windows. Выключено — только в памяти сеанса.",
                Ctl::Toggle(self.tools.use_vault_key, Target::Act(Action::AiVaultToggle)),
            )
            .icon(icon::LOCK),
        );
        if let Some(rep) = &self.tools.ai_test_report {
            ui.info_bar(
                Severity::Success,
                "Модель ответила.",
                &format!(
                    "HTTP {} · {} мс · {} · «{}»",
                    rep.status, rep.elapsed_ms, rep.model, rep.reply
                ),
                None,
                None,
            );
        }
    }

    // ---- черновик zapret -----------------------------------------------------

    fn step(
        &self,
        ui: &mut Ui,
        number: u32,
        title: &str,
        done: bool,
        body: &dyn Fn(&Self, &mut Ui),
    ) {
        let t = ui.t;
        let start = ui.card_begin();
        let y0 = ui.y + 16.0;
        let circle = Rect::new(ui.x + 16.0, y0, 28.0, 28.0);
        if done {
            ui.fill(circle, 14.0, t.accent);
            ui.glyph(circle, icon::CHECK, 12, t.on_accent);
        } else {
            ui.stroke(circle, 14.0, t.strong, 1.0);
            ui.text(
                circle,
                &number.to_string(),
                Font::STRONG,
                t.text,
                Align::Center,
            );
        }
        ui.text(
            Rect::new(ui.x + 56.0, y0, ui.w - 72.0, 28.0),
            title,
            Font::STRONG,
            t.text,
            Align::Left,
        );
        let saved = (ui.x, ui.w);
        ui.x += 56.0;
        ui.w -= 72.0;
        ui.y = y0 + 36.0;
        body(self, ui);
        ui.x = saved.0;
        ui.w = saved.1;
        ui.y += 4.0;
        ui.card_end(start, t.card);
        ui.y += t.card_gap() + 4.0;
    }

    pub(super) fn page_strategy(&self, ui: &mut Ui) {
        let t = ui.t;
        self.render_conflicts(ui, Some(integrations::ConflictArea::Strategy));
        ui.group("Службы и списки DPI (без ИИ)");
        if let Some(dpi) = self.tools.integrations.as_ref().map(|s| &s.dpi) {
            let form = self.form_begin(ui);
            let builds = if dpi.installs.is_empty() {
                "Сборки zapret / zapret2 / GoodbyeDPI не найдены".to_owned()
            } else {
                dpi.installs
                    .iter()
                    .map(|i| format!("{} ({})", i.kind.label(), i.release))
                    .collect::<Vec<_>>()
                    .join(" · ")
            };
            self.status_line(ui, &builds, t.text);
            let drv = if dpi.windivert_drivers.is_empty() {
                "WinDivert не загружен".to_owned()
            } else {
                dpi.windivert_drivers
                    .iter()
                    .map(|d| format!("{} ({})", d.name, d.state.label().to_lowercase()))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let strat = dpi
                .zapret_strategy
                .as_deref()
                .map_or_else(String::new, |s| format!(" · стратегия {s}"));
            let gf = dpi
                .installs
                .iter()
                .find_map(|i| i.game_filter)
                .map_or("", |on| {
                    if on {
                        " · Game Filter: вкл"
                    } else {
                        " · Game Filter: выкл"
                    }
                });
            self.caption_line(
                ui,
                &format!(
                    "Служба zapret: {}{strat} · GoodbyeDPI: {} · {drv}{gf}",
                    dpi.zapret_service.state.label(),
                    dpi.goodbyedpi_service.state.label()
                ),
            );
            let mut svc_btns = vec![
                self.act(Action::DpiZapretStart, Some(icon::PLAY), Btn::Standard),
                self.act(Action::DpiZapretStop, Some(icon::STOP), Btn::Standard),
                self.act(Action::DpiZapretRestart, Some(icon::REFRESH), Btn::Standard),
            ];
            if dpi.goodbyedpi_service.state.is_installed() {
                svc_btns.push(self.act(Action::DpiGoodbyeStart, Some(icon::PLAY), Btn::Standard));
                svc_btns.push(self.act(Action::DpiGoodbyeStop, Some(icon::STOP), Btn::Standard));
            }
            svc_btns.push(self.act(Action::DpiToggleGameFilter, Some(icon::GAME), Btn::Standard));
            svc_btns.push(self.act(Action::DpiOpenServiceBat, Some(icon::SHIELD), Btn::Standard));
            svc_btns.push(self.act(Action::DpiOpenFolder, Some(icon::FOLDER), Btn::Standard));
            self.form_buttons(ui, &svc_btns);
            if self.tools.integration_action_job.is_some() {
                ui.progress(ui.x, ui.y + 4.0, ui.w, None);
                ui.y += 14.0;
            }
            if dpi.lists.root.is_some() {
                self.form_field(
                    ui,
                    "Быстрое добавление в пользовательский список",
                    Field::DpiListItem,
                );
                self.form_buttons(
                    ui,
                    &[
                        self.act(Action::DpiAddInclude, Some(icon::ADD), Btn::Accent),
                        self.act(Action::DpiAddExclude, None, Btn::Standard),
                        self.act(Action::DpiAddIpset, None, Btn::Standard),
                        self.act(Action::DpiRollbackLists, Some(icon::UNDO), Btn::Standard),
                    ],
                );
                let inc_preview = if dpi.lists.include_preview.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", dpi.lists.include_preview.join(", "))
                };
                self.caption_line(
                    ui,
                    &format!(
                        "Include: {}{inc_preview} · Exclude: {} · ipset-exclude: {}",
                        dpi.lists.include_count,
                        dpi.lists.exclude_count,
                        dpi.lists.ipset_exclude_count
                    ),
                );
            }
            self.form_end(ui, form);
        } else {
            ui.status(icon::INFO, "Сканируем службы и сборки DPI…", t.text2);
        }
        ui.group("ИИ-генератор стратегий zapret2 (winws2)");
        {
            let form = self.form_begin(ui);
            let resolved = self.resolved_strategy_engine();
            let exe_ready = self.zapret_root_cached(resolved).is_some();
            self.status_line(
                ui,
                &format!(
                    "Целевой движок: {} · локальный бинарник: {}",
                    resolved.label(),
                    if exe_ready {
                        "найден (доступен --dry-run)"
                    } else {
                        "не найден (будет сформирован CLI и .bat)"
                    }
                ),
                t.text,
            );
            self.caption_line(
                ui,
                "ИИ формирует проверенный набор опций winws2 (--wf-*, --filter-l7, --payload, --lua-desync) по справочнику bol-van/zapret2 без произвольных команд.",
            );
            self.form_field(
                ui,
                "Цель стратегии (сервисы и симптомы)",
                Field::StrategyGoal,
            );
            self.form_buttons(
                ui,
                &[
                    self.act(Action::StrategyEngine, Some(icon::TUNE), Btn::Standard),
                    self.act(Action::GenerateStrategy, Some(icon::AI), Btn::Accent),
                    self.act(Action::CopyStrategy, Some(icon::COPY), Btn::Standard),
                    self.act(Action::SaveStrategyBat, Some(icon::SAVE), Btn::Standard),
                    self.act(Action::DryRunStrategy, Some(icon::PLAY), Btn::Standard),
                ],
            );
            if self.tools.ai_job.is_some() && self.tools.generated_strategy.is_none() {
                ui.progress(ui.x, ui.y + 4.0, ui.w, None);
                ui.y += 14.0;
            }
            if let Some(strat) = &self.tools.generated_strategy {
                self.status_line(
                    ui,
                    &format!("{} · {}", strat.title, strat.engine.label()),
                    t.text,
                );
                if !strat.summary.is_empty() {
                    self.caption_line(ui, &strat.summary);
                }
                if !strat.global_args.is_empty() {
                    self.caption_line(
                        ui,
                        &format!("Глобальные параметры: {}", strat.global_args.join(" ")),
                    );
                }
                for (idx, prof) in strat.profiles.iter().enumerate() {
                    let mut line = format!("Профиль {}: {}", idx + 1, prof.name);
                    if !prof.filters.is_empty() {
                        line.push_str(&format!(" · фильтры: {}", prof.filters.join(" ")));
                    }
                    line.push_str(&format!(" · действия: {}", prof.actions.join(" ")));
                    if !prof.note.is_empty() {
                        line.push_str(&format!(" ({})", prof.note));
                    }
                    self.caption_line(ui, &line);
                }
                for warn in &strat.warnings {
                    self.status_line(ui, &format!("Внимание: {warn}"), t.warn.0);
                }
                if let Some(dr) = &self.tools.strategy_dry_run {
                    self.status_line(
                        ui,
                        &format!(
                            "--dry-run ({}): {}",
                            if dr.ok { "успех" } else { "ошибка" },
                            dr.output
                        ),
                        if dr.ok { t.ok.0 } else { t.err.0 },
                    );
                }
            }
            self.form_end(ui, form);
        }
        ui.group("ИИ-редактор черновика zapret");
        ui.space(4.0);
        let has_release = !self.tools.get(Field::Release).is_empty();
        self.step(
            ui,
            1,
            "Движок",
            has_release || self.tools.template.is_some(),
            &|app, ui| {
                app.form_buttons(
                    ui,
                    &[app.act(Action::DetectZapret, Some(icon::SEARCH), Btn::Standard)],
                );
                app.form_field(ui, "Релиз движка", Field::Release);
            },
        );
        self.step(
            ui,
            2,
            "Шаблон",
            self.tools.template.is_some(),
            &|app, ui| {
                app.form_buttons(
                    ui,
                    &[app.act(Action::PickTemplate, Some(icon::FOLDER), Btn::Standard)],
                );
                let text = app.tools.template.as_ref().map_or_else(
                    || "Выберите BAT/CMD-файл или найдите установленный zapret на шаге 1.".into(),
                    |tpl| {
                        let miss = if tpl.missing_files.is_empty() {
                            "файлы на месте".into()
                        } else {
                            format!("нет файлов: {}", tpl.missing_files.join(", "))
                        };
                        format!(
                            "{} · {} · {} · {miss}",
                            tpl.file_name,
                            tpl.engine.label(),
                            tpl.engine_release
                        )
                    },
                );
                app.caption_line(ui, &text);
            },
        );
        let has_domains = !self.tools.get(Field::Domains).is_empty();
        self.step(ui, 3, "Домены и сценарий", has_domains, &|app, ui| {
            app.form_field(ui, "Домены через запятую", Field::Domains);
            app.form_field(ui, "Сценарий", Field::Scenario);
            let t = ui.t;
            let cy = ui.y + 10.0;
            ui.checkbox(
                ui.x,
                cy,
                app.tools.include_diag_in_ai,
                "Передать провайдеру сводку сети",
                Target::Act(Action::StrategyDiagConsent),
                true,
            );
            ui.y += 28.0;
            let h = ui.para(
                ui.x,
                ui.y,
                ui.w,
                "Провайдер получит только шаблон, релиз, сценарий, домены и — если отмечено — сводку сети.",
                Font::CAPTION,
                t.text2,
            );
            ui.y += h + 8.0;
        });
        self.step(ui, 4, "Черновик", self.tools.draft.is_some(), &|app, ui| {
            let t = ui.t;
            let items: Vec<Act> = vec![
                app.act(Action::SuggestDraft, None, Btn::Accent),
                app.act(Action::ExportDraft, None, Btn::Standard),
                app.act(Action::ApplyDraft, None, Btn::Standard),
                app.act(Action::RollbackDraft, Some(icon::UNDO), Btn::Standard),
            ];
            app.form_buttons(ui, &items);
            if app.tools.ai_job.is_some() {
                ui.progress(ui.x, ui.y + 4.0, ui.w, None);
                ui.y += 14.0;
                app.status_line(ui, "Собираем черновик.", t.text);
            }
            if let Some(draft) = &app.tools.draft {
                let diff = draft.diff_against(app.tools.active_zapret.as_ref());
                app.status_line(
                    ui,
                    &format!(
                        "{} · {} ({}) · {}",
                        draft.template_file,
                        draft.engine_generation,
                        draft.engine_release,
                        diff.summary()
                    ),
                    t.text,
                );
                app.caption_line(ui, &format!("Область: {}", draft.scope.join(", ")));
                let excluded = if draft.exceptions.is_empty() { "нет".into() } else { draft.exceptions.join(", ") };
                app.caption_line(ui, &format!("Исключения: {excluded}"));
                let why = if !draft.rationale.is_empty() {
                    format!("Почему так: {}", draft.rationale)
                } else if !draft.missing_files.is_empty() {
                    format!("Отсутствуют файлы: {}", draft.missing_files.join(", "))
                } else {
                    "Совместимость движка и пересечения областей проверены локально.".into()
                };
                app.caption_line(ui, &why);
            } else if app.tools.ai_job.is_none() {
                app.caption_line(ui, "Одинаковый проверенный черновик даёт одинаковый JSON. Применение сохраняет откат.");
            }
        });
    }

    // ---- каталог --------------------------------------------------------------

    pub(super) fn page_catalogue(&self, ui: &mut Ui) {
        let t = ui.t;
        self.render_conflicts(ui, None);
        if let Some(snap) = &self.tools.integrations {
            ui.group("Сводка интеграций");
            let card = ui.card_begin();
            let cx0 = ui.x + 16.0;
            let cw = ui.w - 32.0;
            let col = cw / 3.0;
            let cy = ui.y + 16.0;
            let dpi_val = if snap.dpi.any_zapret_running() {
                "zapret активен"
            } else if snap.dpi.any_goodbyedpi_running() {
                "GoodbyeDPI"
            } else if !snap.dpi.installs.is_empty() {
                "Готов"
            } else {
                "Нет сборок"
            };
            let dpi_note = format!(
                "Сборок: {} · WinDivert: {}",
                snap.dpi.installs.len(),
                if snap.dpi.any_windivert_running() {
                    "вкл"
                } else {
                    "выкл"
                }
            );
            let net_val = if !snap.tg_proxy.running_pids.is_empty() {
                "tg-ws-proxy"
            } else if snap.ag_unlocker.is_active() {
                "AI Unlocker"
            } else if snap.tg_proxy.executable.is_some() || snap.ag_unlocker.is_unlocker_present() {
                "Настроено"
            } else {
                "Не найдено"
            };
            let net_note = format!(
                "tg-proxy: {} · unlocker: {}",
                if snap.tg_proxy.port_listening {
                    "порт ок"
                } else if snap.tg_proxy.executable.is_some() {
                    "стоп"
                } else {
                    "нет"
                },
                if snap.ag_unlocker.is_unlocker_present() {
                    "да"
                } else {
                    "нет"
                }
            );
            let util_val = if snap.license.activated == Some(true) {
                "Windows ок"
            } else if !snap.license.status.is_empty() {
                "Лицензия !"
            } else {
                "Проверка…"
            };
            let util_note = format!(
                "Cleaner: {} · Filee: {}",
                if snap.cleaner.installed() {
                    "да"
                } else {
                    "нет"
                },
                if snap.filee.is_installed() {
                    "да"
                } else {
                    "нет"
                }
            );
            let mut max_bottom = cy + 68.0;
            for (i, (label, val, note)) in [
                ("DPI-обход", dpi_val, dpi_note),
                ("Прокси и разблок.", net_val, net_note),
                ("Утилиты и ОС", util_val, util_note),
            ]
            .iter()
            .enumerate()
            {
                let x = cx0 + col * i as f32;
                ui.text(
                    Rect::new(x, cy, col - 10.0, 16.0),
                    label,
                    Font::CAPTION,
                    t.text2,
                    Align::Left,
                );
                ui.text(
                    Rect::new(x, cy + 18.0, col - 10.0, 28.0),
                    val,
                    Font::STRONG,
                    t.text,
                    Align::Left,
                );
                let nh = ui.para(x, cy + 48.0, col - 10.0, note, Font::CAPTION, t.text2);
                max_bottom = max_bottom.max(cy + 48.0 + nh);
            }
            ui.y = max_bottom + 12.0;
            ui.card_end(card, t.card);
            ui.y += t.card_gap();
        }
        let h = t.control_h();
        let group = catalogue::GROUPS[self.catalogue_group].0;
        ui.text(
            Rect::new(ui.x, ui.y, ui.w, 20.0),
            "Группа",
            Font::BODY,
            t.text,
            Align::Left,
        );
        ui.y += 24.0;
        let w = ui.combo_w(group);
        ui.combo(
            Rect::new(ui.x, ui.y, w, h),
            group,
            Target::Act(Action::CatalogueGroup),
            true,
        );
        ui.text(
            Rect::new(ui.x + w + 12.0, ui.y, ui.w - w - 12.0, h),
            &format!("Каталог {}", catalogue::CATALOGUE_VERSION),
            Font::CAPTION,
            t.text2,
            Align::Left,
        );
        ui.y += h + 16.0;
        let wide = ui.w >= 760.0;
        let list_w = if wide { (ui.w * 0.4).floor() } else { ui.w };
        let top = ui.y;
        let (x0, w0) = (ui.x, ui.w);
        // Список программ группы.
        ui.w = list_w;
        let start = ui.card_begin();
        let entries = catalogue::GROUPS[self.catalogue_group].1;
        let row_h = if t.compact { 44.0 } else { 52.0 };
        for (i, entry) in entries.iter().enumerate() {
            let r = Rect::new(ui.x, ui.y, ui.w, row_h);
            let target = Target::CatEntry(i as u16);
            let selected = i == self.catalogue_index;
            let hover = ui.hover_t(target);
            if i > 0 {
                ui.hline(r.x, r.y, r.w, t.divider);
            }
            let fill = if selected {
                t.subtle_hover
            } else {
                Color::CLEAR.mix(t.subtle_hover, hover)
            };
            ui.fill(r.inset(4.0, 4.0), 4.0, fill);
            if selected {
                ui.fill(Rect::new(r.x + 4.0, r.cy() - 8.0, 3.0, 16.0), 1.5, t.accent);
            }
            ui.hit(r, target, HitKind::Press, true);
            if ui.focused(target) {
                ui.ring(r.inset(4.0, 4.0), 4.0);
            }
            ui.monogram(Rect::new(r.x + 16.0, r.cy() - 16.0, 32.0, 32.0), entry.name);
            ui.text(
                Rect::new(r.x + 60.0, r.y + row_h / 2.0 - 18.0, r.w - 110.0, 20.0),
                entry.name,
                Font::BODY,
                t.text,
                Align::Left,
            );
            ui.text(
                Rect::new(r.x + 60.0, r.y + row_h / 2.0 + 2.0, r.w - 110.0, 16.0),
                &format!("{} · {}", entry.vendor, entry.channel),
                Font::CAPTION,
                t.text2,
                Align::Left,
            );
            let batch = self.batch_selected.contains(&(self.catalogue_group, i));
            ui.checkbox(
                r.r() - 36.0,
                r.cy(),
                batch,
                "",
                Target::CatBatch(i as u16),
                true,
            );
            ui.y += row_h;
        }
        ui.card_end(start, t.card);
        let list_bottom = ui.y;
        // Подробности выбранной программы.
        if wide {
            ui.x = x0 + list_w + 16.0;
            ui.w = w0 - list_w - 16.0;
            ui.y = top;
        } else {
            ui.y += 16.0;
        }
        let app = self.catalogue_entry();
        let form = self.form_begin(ui);
        ui.monogram(Rect::new(ui.x, ui.y, 48.0, 48.0), app.name);
        ui.text(
            Rect::new(ui.x + 64.0, ui.y, ui.w - 64.0, 28.0),
            app.name,
            Font::SUBTITLE,
            t.text,
            Align::Left,
        );
        ui.text(
            Rect::new(ui.x + 64.0, ui.y + 28.0, ui.w - 64.0, 18.0),
            &format!(
                "{} · {} · {}",
                app.vendor,
                app.channel,
                app.installer_kind.label()
            ),
            Font::CAPTION,
            t.text2,
            Align::Left,
        );
        ui.y += 60.0;
        self.status_line(ui, app.note, t.text);
        let state = if let Some(inv) = &self.inventory_detail {
            if let Some(inst) = inv.active() {
                format!(
                    "{} · найдено экземпляров: {}",
                    inst.summary(),
                    inv.instances.len()
                )
            } else {
                inv.summary.label()
            }
        } else {
            self.installed.as_ref().map_or_else(
                || format!("Источник: {} (резерв: {})", app.url, app.fallback_url),
                catalogue::Installed::label,
            )
        };
        self.caption_line(ui, &state);
        if let Some(repo) = app.github_repo()
            && let Some(tag) = self.tools.github_latest.get(repo)
        {
            self.caption_line(ui, &format!("Последний релиз GitHub ({repo}): {tag}"));
        }
        if !self.package_manager && app.package.is_some() {
            self.caption_line(
                ui,
                "WinGet не найден: установка через него недоступна, остаётся GitHub или сайт.",
            );
        }
        let mut items: Vec<Act> = Vec::new();
        if app.release().is_some() {
            items.push(self.act(
                Action::DownloadAndInstall,
                Some(icon::DOWNLOAD),
                Btn::Accent,
            ));
        }
        items.push(self.act(
            Action::InstallPackage,
            None,
            if app.release().is_none() {
                Btn::Accent
            } else {
                Btn::Standard
            },
        ));
        items.push(self.act(Action::Upgrade, None, Btn::Standard));
        items.push(self.act(Action::Download, Some(icon::DOWNLOAD), Btn::Standard));
        if app.github_repo().is_some() {
            items.push(self.act(
                Action::CheckGithubUpdate,
                Some(icon::REFRESH),
                Btn::Standard,
            ));
        }
        items.push(self.act(Action::InspectPackage, None, Btn::Standard));
        items.push(self.act(Action::RepairPackage, None, Btn::Standard));
        items.push(self.act(Action::InstallArtifact, None, Btn::Standard));
        items.push(self.act(Action::PostInstall, None, Btn::Standard));
        items.push(self.act(Action::Publisher, None, Btn::Standard));
        self.form_buttons(ui, &items);
        if let Some(job) = &self.tools.download {
            let (done, total, _, _) = job.control.snapshot();
            ui.progress(
                ui.x,
                ui.y + 4.0,
                ui.w,
                (total > 0).then_some(done as f32 / total as f32),
            );
            ui.y += 14.0;
        } else if self.catalogue_job.is_some() || self.tools.integration_action_job.is_some() {
            ui.progress(ui.x, ui.y + 4.0, ui.w, None);
            ui.y += 14.0;
            self.caption_line(
                ui,
                "Задача выполняется в фоне. Результат подтверждается повторной проверкой.",
            );
        }
        self.render_catalogue_integration_card(ui, app.name);
        self.form_end(ui, form);
        ui.x = x0;
        ui.w = w0;
        ui.y = ui.y.max(list_bottom + t.card_gap());

        // Пользовательские JSON-манифесты интеграций («etc»).
        ui.group("Пользовательские интеграции (JSON · etc)");
        let custom_form = self.form_begin(ui);
        if let Some(snap) = &self.tools.integrations {
            if snap.custom.is_empty() {
                self.caption_line(
                    ui,
                    "Подключите сторонние утилиты без пересборки Такта через JSON-манифесты (папка integrations/).",
                );
            } else {
                for (i, item) in snap.custom.iter().enumerate() {
                    let r = Rect::new(ui.x, ui.y, ui.w, 44.0);
                    let target = Target::CustomEntry(i as u16);
                    let selected = i == self.tools.custom_selected;
                    if i > 0 {
                        ui.hline(r.x, r.y, r.w, t.divider);
                    }
                    let fill = if selected {
                        t.subtle_hover
                    } else {
                        Color::CLEAR.mix(t.subtle_hover, ui.hover_t(target))
                    };
                    ui.fill(r.inset(2.0, 2.0), 4.0, fill);
                    if selected {
                        ui.fill(Rect::new(r.x + 2.0, r.cy() - 8.0, 3.0, 16.0), 1.5, t.accent);
                    }
                    ui.hit(r, target, HitKind::Press, true);
                    if ui.focused(target) {
                        ui.ring(r.inset(2.0, 2.0), 4.0);
                    }
                    let status_text = format!(
                        "{} · {}{}{}",
                        item.manifest.vendor,
                        if !item.running_pids.is_empty() {
                            "запущен"
                        } else if item.executable.is_some() {
                            "готов"
                        } else {
                            "exe не найден"
                        },
                        item.service.as_ref().map_or_else(String::new, |s| format!(
                            " · служба: {}",
                            s.state.label()
                        )),
                        item.cli_version
                            .as_deref()
                            .map_or_else(String::new, |v| format!(" · {v}"))
                    );
                    ui.text(
                        Rect::new(r.x + 12.0, r.y + 4.0, r.w - 24.0, 18.0),
                        &format!("{} [{}]", item.manifest.name, item.manifest.category),
                        Font::BODY,
                        t.text,
                        Align::Left,
                    );
                    ui.text(
                        Rect::new(r.x + 12.0, r.y + 22.0, r.w - 24.0, 16.0),
                        &status_text,
                        Font::CAPTION,
                        t.text2,
                        Align::Left,
                    );
                    ui.y += 44.0;
                }
                ui.y += 8.0;
            }
        } else {
            self.caption_line(ui, "Загружаем пользовательские манифесты…");
        }
        self.form_buttons(
            ui,
            &[
                self.act(Action::CustomLaunch, Some(icon::PLAY), Btn::Accent),
                self.act(Action::CustomOpenConfig, Some(icon::EDIT), Btn::Standard),
                self.act(
                    Action::CustomCheckUpdate,
                    Some(icon::REFRESH),
                    Btn::Standard,
                ),
                self.act(Action::ImportManifest, Some(icon::ADD), Btn::Standard),
                self.act(Action::OpenManifestsDir, Some(icon::FOLDER), Btn::Standard),
            ],
        );
        self.form_end(ui, custom_form);
    }

    fn render_catalogue_integration_card(&self, ui: &mut Ui, app_name: &str) {
        let Some(snap) = &self.tools.integrations else {
            return;
        };
        let t = ui.t;
        let (title, status, buttons): (&str, String, Vec<Act>) = match app_name {
            "Flowseal zapret" | "bol-van zapret2 (winws2)" => (
                "Живая интеграция · DPI",
                format!(
                    "Служба zapret: {} · WinDivert: {} · сборок: {}",
                    snap.dpi.zapret_service.state.label(),
                    if snap.dpi.any_windivert_running() {
                        "активен"
                    } else {
                        "нет"
                    },
                    snap.dpi.installs.len()
                ),
                vec![
                    self.act(Action::DpiZapretStart, Some(icon::PLAY), Btn::Standard),
                    self.act(Action::DpiZapretStop, Some(icon::STOP), Btn::Standard),
                    self.act(Action::JumpToIntegration, Some(icon::OPEN), Btn::Standard),
                ],
            ),
            "GoodbyeDPI" => (
                "Живая интеграция · GoodbyeDPI",
                format!(
                    "Служба GoodbyeDPI: {} · процесс: {}",
                    snap.dpi.goodbyedpi_service.state.label(),
                    if snap.dpi.running_goodbyedpi.is_empty() {
                        "не запущен"
                    } else {
                        "активен"
                    }
                ),
                vec![
                    self.act(Action::DpiGoodbyeStart, Some(icon::PLAY), Btn::Standard),
                    self.act(Action::DpiGoodbyeStop, Some(icon::STOP), Btn::Standard),
                    self.act(Action::JumpToIntegration, Some(icon::OPEN), Btn::Standard),
                ],
            ),
            "Telegram fix · tg-ws-proxy" => (
                "Живая интеграция · tg-ws-proxy",
                format!(
                    "Процесс: {} · порт: {} · конфиг: {}",
                    if snap.tg_proxy.running_pids.is_empty() {
                        "остановлен"
                    } else {
                        "работает"
                    },
                    if snap.tg_proxy.port_listening {
                        "отвечает"
                    } else {
                        "не слушает"
                    },
                    if snap.tg_proxy.config.is_some() {
                        "найден"
                    } else {
                        "нет"
                    }
                ),
                vec![
                    self.act(Action::TgProxyStartStop, Some(icon::PLAY), Btn::Standard),
                    self.act(
                        Action::TgProxyApplyTelegram,
                        Some(icon::LINK),
                        Btn::Standard,
                    ),
                    self.act(Action::JumpToIntegration, Some(icon::OPEN), Btn::Standard),
                ],
            ),
            "Antigravity Unlocker · confeden" => (
                "Живая интеграция · AI Unlocker",
                format!(
                    "Статус: {} · служба: {} · Antigravity: {}",
                    if snap.ag_unlocker.is_active() {
                        "активен"
                    } else if snap.ag_unlocker.is_unlocker_present() {
                        "установлен"
                    } else {
                        "не найден"
                    },
                    snap.ag_unlocker
                        .service
                        .as_ref()
                        .map_or("нет", |s| s.state.label()),
                    if snap.ag_unlocker.antigravity_installed {
                        "да"
                    } else {
                        "нет"
                    }
                ),
                vec![
                    self.act(Action::AgLaunch, Some(icon::PLAY), Btn::Standard),
                    self.act(Action::AgOpenFolder, Some(icon::FOLDER), Btn::Standard),
                    self.act(Action::JumpToIntegration, Some(icon::GLOBE), Btn::Standard),
                ],
            ),
            "FluentCleaner" => (
                "Живая интеграция · FluentCleaner",
                format!(
                    "Редакция: {}{}",
                    snap.cleaner.edition_label(),
                    snap.cleaner
                        .auto_log
                        .as_ref()
                        .and_then(|l| l.last_reclaimed.as_deref())
                        .map_or_else(String::new, |r| format!(" · {r}"))
                ),
                vec![
                    self.act(Action::CleanerLaunch, Some(icon::OPEN), Btn::Standard),
                    self.act(Action::CleanerAutoRun, Some(icon::DELETE), Btn::Standard),
                    self.act(Action::JumpToIntegration, Some(icon::DRIVE), Btn::Standard),
                ],
            ),
            "Filee" => (
                "Живая интеграция · Filee",
                format!(
                    "CLI: {} · процесс: {}",
                    snap.filee
                        .cli_version
                        .as_deref()
                        .unwrap_or(if snap.filee.cli_exe.is_some() {
                            "найден"
                        } else {
                            "не найден"
                        }),
                    if snap.filee.running_pids.is_empty() {
                        "не запущен"
                    } else {
                        "работает"
                    }
                ),
                vec![
                    self.act(Action::FileeLaunch, Some(icon::OPEN), Btn::Standard),
                    self.act(Action::FileeConvert, Some(icon::EDIT), Btn::Standard),
                    self.act(Action::FileeAddMenu, Some(icon::ADD), Btn::Standard),
                ],
            ),
            "QuickLook" => (
                "Живая интеграция · QuickLook",
                format!(
                    "Состояние: {}",
                    if snap.desktop.quicklook_running {
                        "работает в фоне"
                    } else if snap.desktop.quicklook_exe.is_some() {
                        "установлен"
                    } else {
                        "не найден"
                    }
                ),
                vec![
                    self.act(Action::QuickLookLaunch, Some(icon::PLAY), Btn::Standard),
                    self.act(
                        Action::JumpToIntegration,
                        Some(icon::EXPLORER),
                        Btn::Standard,
                    ),
                ],
            ),
            "ShareX" => (
                "Живая интеграция · ShareX",
                format!(
                    "Состояние: {}",
                    if snap.desktop.sharex_running {
                        "работает"
                    } else if snap.desktop.sharex_exe.is_some() {
                        "установлен"
                    } else {
                        "не найден"
                    }
                ),
                vec![self.act(
                    Action::JumpToIntegration,
                    Some(icon::EXPLORER),
                    Btn::Standard,
                )],
            ),
            "Активация Windows" => (
                "Живая интеграция · Лицензия Windows",
                format!(
                    "{} · {} ({})",
                    snap.license.edition, snap.license.status, snap.license.channel
                ),
                vec![
                    self.act(
                        Action::ActivationRefresh,
                        Some(icon::REFRESH),
                        Btn::Standard,
                    ),
                    self.act(Action::ActivationKeyDialog, Some(icon::KEY), Btn::Standard),
                    self.act(Action::JumpToIntegration, Some(icon::OPEN), Btn::Standard),
                ],
            ),
            _ => return,
        };
        ui.hline(ui.x, ui.y, ui.w, t.divider);
        ui.y += 10.0;
        self.status_line(ui, title, t.text);
        self.caption_line(ui, &status);
        self.form_buttons(ui, &buttons);
    }

    // ---- редактор команды меню ------------------------------------------------

    pub(super) fn page_menu_editor(&self, ui: &mut Ui) {
        let t = ui.t;
        let Some(draft) = &self.menu_edit else {
            ui.info_bar(
                Severity::Info,
                "",
                "Откройте команду со страницы «Контекстное меню».",
                Some(("Перейти", Target::Go(Page::ContextMenu))),
                None,
            );
            return;
        };
        let command = &draft.command;
        ui.group("Пункт меню");
        let form = self.form_begin(ui);
        self.form_field(ui, "Название", Field::MenuLabel);
        self.form_field(ui, "Команда", Field::MenuCommand);
        self.form_field(ui, "Значок (необязательно)", Field::MenuIcon);
        self.caption_line(ui, "Подстановки: %1 — выбранный файл или папка, %V — текущая папка или фон. Пример: notepad.exe \"%1\".");
        self.form_end(ui, form);
        ui.group("Где показывать");
        let form = self.form_begin(ui);
        let h = t.control_h();
        let scope = command.scope.label();
        let position = command.position.label();
        let sw = ui.combo_w(scope);
        let pw = ui.combo_w(position);
        ui.text(
            Rect::new(ui.x, ui.y, sw, 20.0),
            "Область",
            Font::BODY,
            t.text,
            Align::Left,
        );
        ui.text(
            Rect::new(ui.x + sw + 16.0, ui.y, pw, 20.0),
            "Позиция",
            Font::BODY,
            t.text,
            Align::Left,
        );
        ui.y += 24.0;
        ui.combo(
            Rect::new(ui.x, ui.y, sw, h),
            scope,
            Target::Act(Action::MenuScope),
            true,
        );
        ui.combo(
            Rect::new(ui.x + sw + 16.0, ui.y, pw, h),
            position,
            Target::Act(Action::MenuPosition),
            true,
        );
        ui.y += h + 12.0;
        self.form_field(ui, "Расширения файлов", Field::MenuExt);
        self.caption_line(
            ui,
            "Расширения работают только для области «Файлы». Пусто — для всех файлов.",
        );
        for (i, (label, on)) in [
            ("Только с зажатой клавишей Shift", command.shift_only),
            ("Разделитель перед пунктом", command.separator_before),
            ("Разделитель после пункта", command.separator_after),
        ]
        .iter()
        .enumerate()
        {
            ui.checkbox(
                ui.x,
                ui.y + 14.0,
                *on,
                label,
                Target::MenuOpt(i as u8),
                true,
            );
            ui.y += 32.0;
        }
        ui.y += 8.0;
        self.form_end(ui, form);
        ui.group("Как будет выглядеть");
        let label = self.tools.get(Field::MenuLabel);
        let label = if label.is_empty() {
            "Без названия".to_owned()
        } else {
            label
        };
        let r = Rect::new(
            ui.x,
            ui.y,
            ui.w.min(320.0),
            40.0 + if command.separator_before { 9.0 } else { 0.0 }
                + if command.separator_after { 9.0 } else { 0.0 },
        );
        ui.fill(r, 8.0, t.flyout);
        ui.stroke(r, 8.0, t.card_stroke, 1.0);
        let mut y = r.y + 4.0;
        if command.separator_before {
            ui.hline(r.x + 4.0, y + 4.0, r.w - 8.0, t.divider);
            y += 9.0;
        }
        let item = Rect::new(r.x + 4.0, y, r.w - 8.0, 32.0);
        ui.fill(item, 4.0, t.subtle_hover);
        ui.fill(
            Rect::new(item.x + 10.0, item.cy() - 6.0, 12.0, 12.0),
            2.0,
            t.text2.fade(0.6),
        );
        ui.text(
            Rect::new(item.x + 32.0, item.y, item.w - 40.0, item.h),
            &label,
            Font::BODY,
            t.text,
            Align::Left,
        );
        if command.separator_after {
            ui.hline(r.x + 4.0, item.b() + 4.0, r.w - 8.0, t.divider);
        }
        ui.y = r.b() + 8.0;
        if command.shift_only {
            ui.status(
                icon::INFO,
                "Пункт виден, только если открыть меню с зажатой клавишей Shift.",
                t.text2,
            );
        }
    }

    /// Флажки параметров команды меню в редакторе.
    pub(super) fn toggle_menu_option(&mut self, index: u8) {
        if let Some(draft) = &mut self.menu_edit {
            let c = &mut draft.command;
            match index {
                0 => c.shift_only = !c.shift_only,
                1 => c.separator_before = !c.separator_before,
                _ => c.separator_after = !c.separator_after,
            }
        }
    }

    // ---- VPN и туннель (sing-box) -------------------------------------------

    pub(super) fn page_vpn(&self, ui: &mut Ui) {
        let t = ui.t;
        let v = &self.tools.vpn;
        let connected = self.vpn_is_connected_any();

        if let Some(err) =
            v.last_error
                .as_deref()
                .or(self.tools.ks.state.vpn_managed_error.as_deref())
        {
            ui.info_bar(Severity::Error, "Ошибка VPN.", err, None, None);
        } else if connected {
            let summary = self
                .vpn_active_summary()
                .unwrap_or_else(|| "Подключён".into());
            ui.info_bar(
                Severity::Success,
                "VPN подключён.",
                &format!(
                    "{summary}. Локальный прокси: {}.",
                    v.store.local_proxy_url()
                ),
                None,
                None,
            );
        } else if v.singbox_exe.is_none() {
            ui.info_bar(
                Severity::Warning,
                "Ядро sing-box не найдено.",
                "Нажмите «Скачать sing-box», чтобы загрузить официальный релиз с проверкой SHA-256.",
                None,
                None,
            );
        } else {
            ui.info_bar(
                Severity::Info,
                "VPN отключён.",
                "Выберите профиль и режим маршрутизации («Split TUN» пропускает через VPN только Claude и ваши домены).",
                None,
                None,
            );
        }

        let is_plain_proxy = v.store.active_profile().is_some_and(|p| {
            matches!(
                p.protocol,
                crate::vpn::VpnProtocol::Socks5 | crate::vpn::VpnProtocol::Http
            ) || p.security.eq_ignore_ascii_case("socks")
                || p.security.eq_ignore_ascii_case("http")
        });
        if v.store.routing_mode == crate::vpn::TunnelRoutingMode::FullTun && is_plain_proxy {
            ui.info_bar(
                Severity::Warning,
                "Full TUN с SOCKS5/HTTP-прокси может перегружать сервер.",
                "В Full TUN весь фоновый трафик Windows и браузеров открывает десятки отдельных TCP-соединений на прокси, что часто упирается в лимит подключений, ломает капчу и браузеры с тем же прокси (а также конфликтует с zapret/winws). Для SOCKS5/HTTP рекомендуем «Split TUN» или «Локальный прокси».",
                None,
                None,
            );
        }

        ui.group("Состояние туннеля");
        let card = ui.card_begin();
        let x = ui.x + 16.0;
        let w = ui.w - 32.0;
        let col = w / 3.0;
        let y = ui.y + 16.0;

        let core_val = if v.singbox_exe.is_some() {
            "Готово".into()
        } else {
            "Не найдено".into()
        };
        let core_note = v
            .singbox_version
            .clone()
            .unwrap_or_else(|| "SagerNet/sing-box 1.14".into());

        let active_val = if connected {
            "Подключён".into()
        } else {
            "Отключён".into()
        };
        let active_note = self
            .vpn_active_summary()
            .or_else(|| v.store.active_profile().map(|p| p.name.clone()))
            .unwrap_or_else(|| "Профиль не выбран".into());

        let proxy_val = format!("127.0.0.1:{}", v.store.local_proxy_port);
        let proxy_note = format!("Режим: {}", v.store.routing_mode.short_label());

        let mut max_h = 18.0f32;
        for (i, (label, value, note)) in [
            ("Ядро sing-box", core_val, core_note),
            ("Туннель", active_val, active_note),
            ("Локальный прокси", proxy_val, proxy_note),
        ]
        .iter()
        .enumerate()
        {
            let cx = x + col * i as f32;
            ui.text(
                Rect::new(cx, y, col - 12.0, 16.0),
                label,
                Font::CAPTION,
                t.text2,
                Align::Left,
            );
            ui.text(
                Rect::new(cx, y + 18.0, col - 12.0, 32.0),
                value,
                Font::SUBTITLE,
                t.text,
                Align::Left,
            );
            let h = ui.para(cx, y + 52.0, col - 12.0, note, Font::CAPTION, t.text2);
            if h > max_h {
                max_h = h;
            }
        }
        ui.y = y + 52.0 + max_h + 12.0;
        ui.hline(x, ui.y, w, t.divider);
        ui.y += 12.0;

        let saved_x = ui.x;
        let saved_w = ui.w;
        ui.x = x;
        ui.w = w;
        let mut actions = vec![self.act(Action::VpnConnectToggle, Some(icon::GLOBE), Btn::Accent)];
        actions.push(self.act(Action::VpnConnectBest, Some(icon::PLAY), Btn::Standard));
        actions.push(self.act(Action::VpnMode, None, Btn::Standard));
        if v.singbox_exe.is_none() {
            actions.push(self.act(Action::VpnInstallCore, Some(icon::DOWNLOAD), Btn::Standard));
        }
        actions.push(self.act(Action::VpnPingAll, Some(icon::DIAG), Btn::Standard));
        self.form_buttons(ui, &actions);
        if v.cmd_job.is_some() || v.ping_job.is_some() {
            ui.progress(ui.x, ui.y + 2.0, ui.w, None);
            ui.y += 12.0;
        }
        ui.x = saved_x;
        ui.w = saved_w;
        ui.card_end(card, t.card);
        ui.y += t.card_gap();

        ui.group("Профили VPN");
        if v.store.profiles.is_empty() {
            ui.status(
                icon::INFO,
                "Список профилей пуст. Добавьте ссылку vless://, trojan://, ss://, vmess://, hysteria2://, socks5://, http://, host:port:user:pass, конфиг WireGuard или JSON ниже.",
                t.text2,
            );
        } else {
            let start = ui.card_begin();
            for (i, p) in v.store.profiles.iter().enumerate() {
                let selected = v.store.active_profile_id.as_deref() == Some(p.id.as_str());
                let ping_text = match p.last_ping_ms {
                    Some(ms) => format!("{ms} мс"),
                    None => "пинг —".into(),
                };
                let bench_note = v
                    .health
                    .remaining_cooldown(&p.id)
                    .map_or_else(String::new, |rem| {
                        format!(" · пауза {} мин", rem.div_ceil(60))
                    });
                let title = if selected {
                    format!("● {} [{}]", p.name, p.protocol.label())
                } else {
                    format!("{} [{}]", p.name, p.protocol.label())
                };
                let desc = format!(
                    "{}:{} · {} · {} · {ping_text}{bench_note}",
                    p.server,
                    p.port,
                    if p.security.is_empty() {
                        "—"
                    } else {
                        p.security.as_str()
                    },
                    if p.transport.is_empty() {
                        "—"
                    } else {
                        p.transport.as_str()
                    },
                );
                let s = Setting::new(
                    title,
                    desc,
                    Ctl::Buttons(vec![
                        (
                            if selected {
                                "Выбран"
                            } else {
                                "Выбрать"
                            }
                            .into(),
                            Target::VpnSelect(i as u16),
                            if selected { Btn::Accent } else { Btn::Standard },
                            !selected,
                        ),
                        (
                            "Пинг".into(),
                            Target::VpnPing(i as u16),
                            Btn::Standard,
                            v.ping_job.is_none(),
                        ),
                        (
                            "Удалить".into(),
                            Target::VpnDelete(i as u16),
                            Btn::Standard,
                            true,
                        ),
                    ]),
                )
                .icon(icon::GLOBE);
                ui.setting_in(s, 0.0, i > 0);
            }
            ui.card_end(start, t.card);
            ui.y += t.card_gap();
        }

        ui.group("Добавить конфиг VPN");
        let form = self.form_begin(ui);
        self.form_field(ui, "Название профиля (необязательно)", Field::VpnName);
        self.form_field(
            ui,
            "Ссылка или конфиг (vless://, trojan://, ss://, vmess://, hy2://, socks5://, http://, WireGuard .conf, JSON)",
            Field::VpnConfig,
        );
        self.form_buttons(
            ui,
            &[
                self.act(Action::VpnAddConfig, Some(icon::ADD), Btn::Accent),
                self.act(Action::VpnImportFile, Some(icon::FOLDER), Btn::Standard),
                self.act(Action::VpnPasteClipboard, Some(icon::COPY), Btn::Standard),
            ],
        );
        self.caption_line(
            ui,
            "Секреты (UUID, пароли, ключи WireGuard) шифруются через Windows DPAPI и не сохраняются открытым текстом в JSON.",
        );
        self.form_end(ui, form);

        ui.group("Маршрутизация и защита от утечек");
        let rform = self.form_begin(ui);
        self.form_field(
            ui,
            "Локальный порт mixed-прокси (порт 7890 запрещён)",
            Field::VpnPort,
        );
        self.form_field(
            ui,
            "Пользовательские домены (Split TUN и WFP Kill Switch)",
            Field::CustomDomains,
        );
        self.form_buttons(
            ui,
            &[
                self.act(Action::VpnSavePort, Some(icon::SAVE), Btn::Standard),
                self.act(Action::VpnAutoPickPort, Some(icon::SEARCH), Btn::Standard),
                self.act(Action::VpnSaveDomains, Some(icon::SAVE), Btn::Standard),
            ],
        );
        self.caption_line(
            ui,
            "Список доменов общий со страницей «Защита ИИ (Kill Switch)»: домены направляются в VPN в режиме Split TUN и блокируются WFP без туннеля.",
        );
        self.form_end(ui, rform);

        ui.setting(
            Setting::new(
                "Автоматически включать Kill Switch",
                "Включает фаервол WFP при запуске TUN и добавляет IP VPN-сервера в белый список.",
                Ctl::Toggle(
                    v.store.auto_killswitch,
                    Target::Act(Action::VpnToggleAutoKs),
                ),
            )
            .icon(icon::SHIELD),
        );
        ui.setting(
            Setting::new(
                "Блокировать STUN/TURN UDP в ядре sing-box",
                "Отклоняет пакеты WebRTC STUN/TURN (порты 3478, 3479, 5349, 19302–19309).",
                Ctl::Toggle(
                    v.store.block_stun_udp,
                    Target::Act(Action::VpnToggleBlockStun),
                ),
            )
            .icon(icon::LOCK),
        );
    }

    // ---- Защита ИИ (Kill Switch) -------------------------------------------

    pub(super) fn page_killswitch(&self, ui: &mut Ui) {
        let t = ui.t;
        self.render_conflicts(ui, Some(integrations::ConflictArea::KillSwitch));
        let ks = &self.tools.ks;
        let st = &ks.state;
        let live = st.is_firewall_live();

        if st.is_breached {
            ui.info_bar(
                Severity::Error,
                "Утечка пресечена.",
                &format!(
                    "VPN упал, прямой трафик к ИИ закрыт фаерволом WFP. Заморожено процессов: {}.",
                    st.frozen_pids.len()
                ),
                None,
                None,
            );
        } else if st.is_paused {
            let m = st.pause_remaining_seconds / 60;
            let s = st.pause_remaining_seconds % 60;
            ui.info_bar(
                Severity::Warning,
                "Защита на паузе.",
                &format!("Осталось {m:02}:{s:02}. Правила фаервола WFP временно сняты."),
                None,
                None,
            );
        } else if st.is_guard_active && !live {
            let msg = st
                .last_error
                .as_deref()
                .unwrap_or("Правила не подтверждены в ядре WFP. Нажмите «Проверить защиту».");
            ui.info_bar(Severity::Error, "Фаервол не работает.", msg, None, None);
        } else if st.is_guard_active {
            if st.is_vpn {
                ui.info_bar(
                    Severity::Success,
                    "Защита включена.",
                    "Трафик к выбранным ИИ-сервисам разрешён только через VPN-туннель.",
                    None,
                    None,
                );
            } else {
                ui.info_bar(
                    Severity::Warning,
                    "Туннеля нет.",
                    "Прямой трафик к выбранным ИИ-сервисам сейчас заблокирован фаерволом WFP.",
                    None,
                    None,
                );
            }
        } else {
            ui.info_bar(
                Severity::Info,
                "Защита выключена.",
                "Прямой трафик к ИИ не блокируется. Включение защиты запускает повышенную службу WFP.",
                None,
                None,
            );
        }

        if st.is_guard_active
            && !st.is_paused
            && st.tunnel_mode == killswitch::TunnelMode::SystemProxy
        {
            ui.info_bar(
                Severity::Warning,
                "Режим System Proxy.",
                "VPN работает как системный прокси без TUN: прямой трафик к ИИ блокируется, но авто-заморозка при обрыве не сработает. Включите режим TUN в VPN-клиенте.",
                None,
                None,
            );
        }

        if !self.tools.claude.unproxied.is_empty() && (st.is_vpn || live) {
            let names: Vec<&str> = self
                .tools
                .claude
                .unproxied
                .iter()
                .map(|s| s.category.as_str())
                .collect();
            let any_auto = self
                .tools
                .claude
                .unproxied
                .iter()
                .any(|s| s.can_auto_restart);
            let btn = if any_auto {
                Some((
                    "Перезапустить",
                    Target::Act(Action::ClaudeRestartAllUnproxied),
                ))
            } else {
                Some(("Открыть", Target::Go(Page::AiEnv)))
            };
            ui.info_bar(
                Severity::Warning,
                "Есть сервисы мимо туннеля.",
                &format!(
                    "{}. Перезапустите их, чтобы закрыть соединения, открытые до включения VPN.",
                    names.join(", ")
                ),
                btn,
                None,
            );
        }

        ui.group("Состояние защиты");
        let card = ui.card_begin();
        let x = ui.x + 16.0;
        let w = ui.w - 32.0;
        let col = w / 3.0;
        let y = ui.y + 16.0;

        let vpn_val = if st.is_vpn {
            "Активен".into()
        } else if st.tunnel_mode == killswitch::TunnelMode::SystemProxy {
            "Прокси".into()
        } else {
            "Нет".into()
        };
        let vpn_note = format!("Интерфейс: {}", st.current_interface);

        let fw_val = if live {
            format!("{} {}", st.rule_count, plural_rules(st.rule_count))
        } else if st.is_paused {
            "На паузе".into()
        } else if st.is_guard_active {
            "Сбой".into()
        } else {
            "Выкл.".into()
        };
        let fw_note = if ks.config.show_external_ip {
            format!("Внешний IP: {} ({})", ks.external_ip, ks.external_country)
        } else {
            "Проверка внешнего IP отключена".into()
        };

        let freeze_val = if !st.frozen_pids.is_empty() {
            format!("{} проц.", st.frozen_pids.len())
        } else if ks.config.auto_freeze {
            "Готова".into()
        } else {
            "Выкл.".into()
        };
        let freeze_note = format!(
            "Процессов ИИ: {} · обрывов VPN: {}",
            st.protected_processes.len(),
            st.prevented_leak_count
        );

        let mut max_h = 18.0f32;
        for (i, (label, value, note)) in [
            ("VPN-туннель", vpn_val, vpn_note),
            ("Фаервол WFP", fw_val, fw_note),
            ("Авто-заморозка", freeze_val, freeze_note),
        ]
        .iter()
        .enumerate()
        {
            let cx = x + col * i as f32;
            ui.text(
                Rect::new(cx, y, col - 12.0, 16.0),
                label,
                Font::CAPTION,
                t.text2,
                Align::Left,
            );
            ui.text(
                Rect::new(cx, y + 18.0, col - 12.0, 32.0),
                value,
                Font::SUBTITLE,
                t.text,
                Align::Left,
            );
            let h = ui.para(cx, y + 52.0, col - 12.0, note, Font::CAPTION, t.text2);
            if h > max_h {
                max_h = h;
            }
        }
        ui.y = y + 52.0 + max_h + 12.0;
        ui.hline(x, ui.y, w, t.divider);
        ui.y += 12.0;

        let mut actions = Vec::new();
        if st.is_breached {
            actions.push(self.act(Action::KsResumeNow, Some(icon::PLAY), Btn::Accent));
            actions.push(self.act(Action::KsToggleGuard, Some(icon::POWER), Btn::Standard));
        } else if st.is_paused {
            actions.push(self.act(Action::KsUnpause, Some(icon::PLAY), Btn::Accent));
            actions.push(self.act(Action::KsToggleGuard, Some(icon::POWER), Btn::Standard));
        } else if st.is_guard_active {
            actions.push(self.act(Action::KsToggleGuard, Some(icon::POWER), Btn::Accent));
            actions.push(self.act(Action::KsPause, Some(icon::PAUSE), Btn::Standard));
        } else {
            actions.push(self.act(Action::KsToggleGuard, Some(icon::SHIELD), Btn::Accent));
        }
        actions.push(self.act(Action::KsSelfTest, Some(icon::DIAG), Btn::Standard));

        let saved_x = ui.x;
        let saved_w = ui.w;
        ui.x = x;
        ui.w = w;
        self.form_buttons(ui, &actions);
        if ks.cmd_job.is_some() || ks.test_job.is_some() {
            ui.progress(ui.x, ui.y + 2.0, ui.w, None);
            ui.y += 12.0;
        }
        ui.x = saved_x;
        ui.w = saved_w;
        ui.card_end(card, t.card);
        ui.y += t.card_gap();

        ui.group("Защищаемые ИИ-сервисы");
        let start = ui.card_begin();
        for (i, svc) in killswitch::domains::SERVICES.iter().enumerate() {
            let on = st.enabled_services.iter().any(|k| k == svc.key);
            let status_text = if !on {
                "Выключен"
            } else if st.is_breached {
                "На паузе"
            } else if live {
                "Защищён"
            } else {
                "Выбран"
            };
            let cf_note = if svc.uses_cloudflare {
                " · через Cloudflare"
            } else {
                ""
            };
            let s = Setting::new(
                format!("[{}] {}", svc.badge, svc.title),
                format!(
                    "{status_text} · доменов: {} · диапазонов: {}{cf_note}",
                    svc.hosts.len(),
                    svc.cidrs.len()
                ),
                Ctl::Toggle(on, Target::KsService(i as u8)),
            )
            .icon(icon::SHIELD);
            ui.setting_in(s, 0.0, i > 0);
        }
        ui.card_end(start, t.card);
        ui.y += t.card_gap();

        ui.group("Белый список VPN-сервера");
        let form = self.form_begin(ui);
        self.form_field(
            ui,
            "Ссылка или адрес VPN-сервера (VLESS, Shadowsocks, Trojan, VMess или IP:порт)",
            Field::KsVpnEndpoint,
        );
        self.form_buttons(
            ui,
            &[
                self.act(Action::KsSaveVpn, Some(icon::SAVE), Btn::Standard),
                self.act(Action::KsClearVpn, Some(icon::DELETE), Btn::Standard),
            ],
        );
        self.caption_line(
            ui,
            "Сохраняется только имя хоста или IP-адрес сервера — ключи, пароли и UUID из ссылки не записываются.",
        );
        let custom_line = match &st.custom_vpn_endpoint {
            Some(host) if !host.is_empty() => format!("Пользовательский сервер: {host}"),
            _ => "Пользовательский сервер не задан (используется автоопределение по маршрутам)."
                .into(),
        };
        let ips_line = if st.vpn_endpoint_ips.is_empty() {
            "Адреса в белом списке: нет".into()
        } else {
            format!("Адреса в белом списке: {}", st.vpn_endpoint_ips.join(", "))
        };
        self.status_line(ui, &format!("{custom_line} · {ips_line}"), t.text2);
        self.form_end(ui, form);

        ui.group("Пользовательские защищаемые домены");
        let dform = self.form_begin(ui);
        self.form_field(
            ui,
            "Дополнительные домены (блокируются WFP вне VPN и идут в Split TUN)",
            Field::CustomDomains,
        );
        self.form_buttons(
            ui,
            &[self.act(Action::KsSaveCustomDomains, Some(icon::SAVE), Btn::Standard)],
        );
        self.caption_line(
            ui,
            "Например: my-api.example.com, internal.example.org. IP-адреса обновляются при включении защиты и каждые 60 с.",
        );
        self.form_end(ui, dform);

        ui.group("Параметры защиты");
        ui.setting(
            Setting::new(
                "Блокировать STUN/WebRTC UDP",
                "Режет прямой UDP на портах 3478, 3479, 5349 и 19302–19309 вне VPN-туннеля (защита от утечки IP через WebRTC).",
                Ctl::Toggle(
                    ks.config.block_webrtc_udp,
                    Target::Act(Action::KsToggleWebRtcUdp),
                ),
            )
            .icon(icon::SHIELD),
        );
        ui.setting(
            Setting::new(
                "Строгая блокировка UDP для браузеров и Claude",
                "Блокирует прямой UDP (1024–65535) для Chrome, Edge и Firefox только при активном Full TUN. В Split TUN и без Full TUN не затрагивает браузеры и браузерные VPN.",
                Ctl::Toggle(
                    ks.config.strict_browser_udp_block,
                    Target::Act(Action::KsToggleStrictUdp),
                ),
            )
            .icon(icon::LOCK),
        );
        ui.setting(
            Setting::new(
                "Блокировать общие подсети Cloudflare (только Full TUN)",
                "Добавляет общие диапазоны Cloudflare в WFP при Full TUN. В Split TUN и без Full TUN не применяется, чтобы не нарушать работу сайтов, DoH и браузерных VPN.",
                Ctl::Toggle(
                    ks.config.block_cloudflare_cidrs,
                    Target::Act(Action::KsToggleCloudflareCidrs),
                ),
            )
            .icon(icon::GLOBE),
        );
        ui.setting(
            Setting::new(
                "Авто-заморозка процессов",
                "Приостанавливает окна ИИ (NtSuspendProcess) при обрыве VPN дольше 4 с. CLI в терминале и встроенные терминалы IDE не замораживаются.",
                Ctl::Toggle(ks.config.auto_freeze, Target::Act(Action::KsAutoFreeze)),
            )
            .icon(icon::PAUSE),
        );
        ui.setting(
            Setting::new(
                "Звук уведомлений",
                "Звуковой сигнал при обрыве и восстановлении VPN-туннеля.",
                Ctl::Toggle(ks.config.sound_alerts, Target::Act(Action::KsSoundAlerts)),
            )
            .icon(icon::INFO),
        );
        ui.setting(
            Setting::new(
                "Показывать внешний IP",
                "Запрос к ipinfo.io (запасные ipapi.co и api.ipify.org) при смене маршрута или кнопке «Обновить».",
                Ctl::Toggle(ks.config.show_external_ip, Target::Act(Action::KsShowExternalIp)),
            )
            .icon(icon::GLOBE),
        );
        ui.setting(
            Setting::new(
                "Перехвачено обрывов VPN",
                format!("Всего зафиксировано обрывов: {}.", st.prevented_leak_count),
                Ctl::Button(
                    "Обнулить".into(),
                    Target::Act(Action::KsResetStats),
                    Btn::Standard,
                ),
            )
            .icon(icon::HISTORY)
            .enabled(self.enabled(Action::KsResetStats)),
        );

        ui.group("Процессы ИИ и диагностика");
        let probe_label = match st.leak_probe_passed {
            Some(true) => "отклонён",
            Some(false) => "прошёл",
            None => "не проверялся",
        };
        ui.setting(
            Setting::new(
                "Состояние службы и процессов",
                format!(
                    "Служба WFP: {} · режим: {} · зонд прямого трафика: {probe_label}.",
                    if st.daemon_running {
                        "работает"
                    } else {
                        "не запущена"
                    },
                    st.tunnel_mode.label()
                ),
                Ctl::Buttons(vec![
                    (
                        "Заморозить вручную".into(),
                        Target::Act(Action::KsFreezeNow),
                        Btn::Standard,
                        self.enabled(Action::KsFreezeNow),
                    ),
                    (
                        "Разморозить процессы".into(),
                        Target::Act(Action::KsResumeNow),
                        Btn::Standard,
                        self.enabled(Action::KsResumeNow),
                    ),
                ]),
            )
            .icon(icon::LIST),
        );

        if let Some(report) = &ks.last_self_test {
            for (kind, line) in &report.lines {
                let (glyph, color) = match kind {
                    killswitch::TestLineKind::Ok => (icon::CHECK, t.ok.0),
                    killswitch::TestLineKind::Warn => (icon::WARNING, t.warn.0),
                    killswitch::TestLineKind::Fail => (icon::ERROR, t.err.0),
                    killswitch::TestLineKind::Info => (icon::INFO, t.text2),
                };
                ui.status(glyph, line, color);
            }
        }

        if st.protected_processes.is_empty() {
            ui.status(
                icon::INFO,
                "Процессы выбранных ИИ-сервисов сейчас не запущены.",
                t.text2,
            );
        } else {
            let rows: Vec<Vec<String>> = st
                .protected_processes
                .iter()
                .map(|p| {
                    let frozen = st.frozen_pids.contains(&p.pid) || p.is_frozen;
                    vec![
                        p.pid.to_string(),
                        p.name.clone(),
                        p.category.clone(),
                        if frozen {
                            "На паузе"
                        } else {
                            "Работает"
                        }
                        .into(),
                    ]
                })
                .collect();
            ui.table(
                &[
                    ("PID", 0.14, Align::Right),
                    ("Процесс", 0.42, Align::Left),
                    ("Сервис", 0.24, Align::Left),
                    ("Состояние", 0.20, Align::Left),
                ],
                &rows,
                Some(1),
            );
        }
    }

    // ---- Среда ИИ -----------------------------------------------------------

    pub(super) fn page_ai_env(&self, ui: &mut Ui) {
        let t = ui.t;
        let ce = &self.tools.claude;
        let desk = &ce.desktop;
        let vpn_store = &self.tools.vpn.store;
        let ks = &self.tools.ks;
        let ks_st = &ks.state;
        let vpn_on = self.vpn_is_connected_any();
        let ks_on = ks_st.is_guard_active;
        let ks_live = ks_st.is_firewall_live();
        let all_keys = self.tools.ai_services.all_service_keys();
        let enabled_count = ks.config.services.len();
        let total_count = all_keys.len();
        let sel_key = self.tools.ai_selected_service.as_str();
        let sel_title = self.tools.ai_services.service_title(sel_key);
        let sel_enabled = ks.config.services.iter().any(|k| k == sel_key);
        let sel_is_custom = self.tools.ai_services.is_custom(sel_key);
        let sel_is_claude = sel_key.eq_ignore_ascii_case("Claude");
        let proxy_url = vpn_store.local_proxy_url();

        // 1. Hero-карточка готовности среды ИИ (1 клик)
        let card = ui.card_begin();
        let x = ui.x + 16.0;
        let w = ui.w - 32.0;
        let col = w / 3.0;
        let y = ui.y + 16.0;

        let vpn_val = if vpn_on {
            "Подключён"
        } else if vpn_store.profiles.is_empty() {
            "Нет профиля"
        } else {
            "Отключён"
        };
        let vpn_note = vpn_store
            .active_profile()
            .map(|p| {
                format!(
                    "{} · {} · :{}",
                    p.name,
                    vpn_store.routing_mode.short_label(),
                    vpn_store.local_proxy_port
                )
            })
            .unwrap_or_else(|| "Добавьте конфиг во вкладке «Общие»".into());

        let ks_val = if ks_st.is_paused {
            "Пауза"
        } else if ks_live {
            "Активен"
        } else if ks_on {
            "Сбой WFP"
        } else {
            "Выключен"
        };
        let ks_note = if ks_live {
            format!(
                "{} правил WFP · {}",
                ks_st.rule_count, ks_st.current_interface
            )
        } else {
            format!("Интерфейс: {}", ks_st.current_interface)
        };

        let svc_val = format!("{enabled_count} из {total_count}");
        let custom_cnt = self.tools.ai_services.custom.len();
        let svc_note = if custom_cnt > 0 {
            format!("Вкл. сервисов · своих: {custom_cnt}")
        } else {
            format!("Выбран: {sel_title}")
        };

        let mut max_h = 18.0f32;
        for (i, (label, value, note)) in [
            ("VPN-туннель", vpn_val.to_owned(), vpn_note),
            ("Защита ИИ (WFP)", ks_val.to_owned(), ks_note),
            ("Сервисы ИИ", svc_val, svc_note),
        ]
        .iter()
        .enumerate()
        {
            let cx = x + col * i as f32;
            ui.text(
                Rect::new(cx, y, col - 12.0, 16.0),
                label,
                Font::CAPTION,
                t.text2,
                Align::Left,
            );
            ui.text(
                Rect::new(cx, y + 18.0, col - 12.0, 32.0),
                value,
                Font::SUBTITLE,
                t.text,
                Align::Left,
            );
            let h = ui.para(cx, y + 52.0, col - 12.0, note, Font::CAPTION, t.text2);
            if h > max_h {
                max_h = h;
            }
        }
        ui.y = y + 52.0 + max_h + 12.0;
        ui.hline(x, ui.y, w, t.divider);
        ui.y += 12.0;

        let saved_x = ui.x;
        let saved_w = ui.w;
        ui.x = x;
        ui.w = w;
        let quick_label = if vpn_on && ks_on {
            "Отключить среду ИИ"
        } else if vpn_on {
            "Включить Kill Switch"
        } else {
            "Включить среду ИИ"
        };
        let profile_label = vpn_store
            .active_profile()
            .map(|p| format!("VPN: {} ▾", p.name))
            .unwrap_or_else(|| "Нет профилей VPN".into());
        let mode_label = format!("Режим: {} ▾", vpn_store.routing_mode.short_label());
        self.form_buttons(
            ui,
            &[
                (
                    quick_label.into(),
                    Some(if vpn_on && ks_on {
                        icon::POWER
                    } else {
                        icon::SHIELD
                    }),
                    Target::Act(Action::AiEnvQuickToggle),
                    if self.tools.ai_env_tab == crate::ui::work::AiEnvTab::Audit {
                        Btn::Standard
                    } else {
                        Btn::Accent
                    },
                    self.enabled(Action::AiEnvQuickToggle),
                ),
                (
                    profile_label,
                    Some(icon::GLOBE),
                    Target::Act(Action::AiEnvPickVpnProfile),
                    Btn::Standard,
                    self.enabled(Action::AiEnvPickVpnProfile),
                ),
                (
                    mode_label,
                    None,
                    Target::Act(Action::VpnMode),
                    Btn::Standard,
                    true,
                ),
                (
                    "Обновить статус".into(),
                    Some(icon::REFRESH),
                    Target::Act(Action::ClaudeRefreshStatus),
                    Btn::Standard,
                    self.enabled(Action::ClaudeRefreshStatus),
                ),
            ],
        );
        if self.tools.vpn.cmd_job.is_some() || ks.cmd_job.is_some() || ce.action_job.is_some() {
            ui.progress(ui.x, ui.y + 2.0, ui.w, None);
            ui.y += 12.0;
        }
        ui.x = saved_x;
        ui.w = saved_w;
        ui.card_end(card, t.card);
        ui.y += t.card_gap();

        // 2. Контекстные подсказки (показываются только когда есть действие)
        if vpn_store.profiles.is_empty() {
            ui.info_bar(
                Severity::Info,
                "Профили VPN ещё не добавлены.",
                "Добавьте ссылку VLESS, WireGuard, Trojan, SOCKS5 или HTTP в разделе «VPN и туннель», чтобы включать среду ИИ одной кнопкой.",
                Some(("Открыть VPN", Target::Go(Page::Vpn))),
                None,
            );
        }
        if !ce.unproxied.is_empty() {
            let names: Vec<&str> = ce.unproxied.iter().map(|s| s.category.as_str()).collect();
            let any_auto = ce.unproxied.iter().any(|s| s.can_auto_restart);
            let btn = any_auto.then_some((
                "Перезапустить все",
                Target::Act(Action::ClaudeRestartAllUnproxied),
            ));
            ui.info_bar(
                Severity::Warning,
                "Требуется перезапуск сервисов.",
                &format!(
                    "{}: есть соединения мимо туннеля или устаревшие переменные прокси.",
                    names.join(", ")
                ),
                btn,
                None,
            );
        }
        if desk.running_with_proxy_flag == Some(false)
            && ks_live
            && ks_st.vpn_managed_mode.as_deref() != Some("Full TUN")
        {
            ui.info_bar(
                Severity::Warning,
                "Claude Desktop запущен без --proxy-server.",
                "В Split TUN WFP App-Lock блокирует загрузку MCP-расширений (uv/GitHub) и сторонних хостов из Claude.exe (ERR_NETWORK_ACCESS_DENIED).",
                Some((
                    "Через прокси Такта",
                    Target::Act(Action::ClaudeRestartViaProxy),
                )),
                None,
            );
        }

        // 3. Переключатель вкладок
        ui.space(8.0);
        let active_tab = self.tools.ai_env_tab;
        self.segmented_card(
            ui,
            icon::TUNE,
            "Разделы среды ИИ",
            "Настраивайте каждый сервис отдельно, управляйте общими параметрами VPN/Kill Switch или проверяйте утечки.",
            vec![
                (
                    "Сервисы ИИ".into(),
                    Target::AiEnvTab(0),
                    active_tab == crate::ui::work::AiEnvTab::Services,
                ),
                (
                    "Общие настройки".into(),
                    Target::AiEnvTab(1),
                    active_tab == crate::ui::work::AiEnvTab::General,
                ),
                (
                    "Аудит и система".into(),
                    Target::AiEnvTab(2),
                    active_tab == crate::ui::work::AiEnvTab::Audit,
                ),
            ],
        );
        ui.y += t.card_gap();

        match active_tab {
            crate::ui::work::AiEnvTab::Services => {
                self.ai_env_tab_services(
                    ui,
                    &all_keys,
                    sel_key,
                    &sel_title,
                    sel_enabled,
                    sel_is_custom,
                    sel_is_claude,
                    &proxy_url,
                );
            }
            crate::ui::work::AiEnvTab::General => {
                self.ai_env_tab_general(ui);
            }
            crate::ui::work::AiEnvTab::Audit => {
                self.ai_env_tab_audit(ui);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn ai_env_tab_services(
        &self,
        ui: &mut Ui,
        all_keys: &[String],
        sel_key: &str,
        sel_title: &str,
        sel_enabled: bool,
        sel_is_custom: bool,
        sel_is_claude: bool,
        proxy_url: &str,
    ) {
        let t = ui.t;
        let ce = &self.tools.claude;
        let desk = &ce.desktop;
        let ks = &self.tools.ks;

        // Выбор сервиса и добавление своего
        ui.group("Сервис ИИ");
        let pform = self.form_begin(ui);
        let mark = if sel_enabled { "● " } else { "○ " };
        let picker_buttons = vec![
            (
                format!("{mark}{sel_title} ▾"),
                Some(icon::LIST),
                Target::Act(Action::AiEnvPickService),
                Btn::Standard,
                true,
            ),
            (
                if self.tools.ai_adding_custom {
                    "Скрыть форму".into()
                } else {
                    "+ Добавить сервис".into()
                },
                Some(icon::ADD),
                Target::Act(Action::AiNewToggleForm),
                Btn::Standard,
                true,
            ),
            (
                "Импорт JSON".into(),
                Some(icon::COPY),
                Target::Act(Action::AiNewImportJson),
                Btn::Standard,
                true,
            ),
        ];
        self.form_buttons(ui, &picker_buttons);

        let chips: Vec<(String, Option<char>, Target, Btn, bool)> = all_keys
            .iter()
            .enumerate()
            .map(|(i, k)| {
                let on = ks.config.services.iter().any(|s| s == k);
                let active = k == sel_key;
                let badge = self.tools.ai_services.service_badge(k);
                let short = if self.tools.ai_services.is_custom(k) {
                    self.tools.ai_services.service_title(k)
                } else {
                    k.clone()
                };
                let label = format!("{} {} {}", if on { "●" } else { "○" }, badge, short);
                (
                    label,
                    None,
                    Target::AiServicePick(i as u16),
                    if active { Btn::Standard } else { Btn::Subtle },
                    true,
                )
            })
            .collect();
        self.form_buttons(ui, &chips);
        self.caption_line(
            ui,
            "● — включён в VPN Split TUN и WFP Kill Switch. Выберите любой сервис ниже или добавьте свой конфиг.",
        );
        self.form_end(ui, pform);

        // Форма создания своего сервиса
        if self.tools.ai_adding_custom {
            ui.group("Новый пользовательский сервис ИИ");
            let nform = self.form_begin(ui);
            self.form_field(ui, "Название сервиса", Field::AiNewName);
            self.form_field(
                ui,
                "Домены (через запятую или пробел, без https://)",
                Field::AiNewDomains,
            );
            self.form_field(ui, "IP / подсети CIDR (необязательно)", Field::AiNewCidrs);
            self.form_field(
                ui,
                "Имена процессов .exe (необязательно, напр. kiro.exe)",
                Field::AiNewProcesses,
            );
            self.form_field(
                ui,
                "Путь к .exe для запуска через прокси (необязательно)",
                Field::AiNewLaunchExe,
            );
            self.form_field(
                ui,
                "Аргументы запуска (необязательно, поддерживается {proxy})",
                Field::AiNewLaunchArgs,
            );
            self.form_buttons(
                ui,
                &[
                    (
                        format!(
                            "Включить сразу: {}",
                            if self.tools.new_svc_enable {
                                "да"
                            } else {
                                "нет"
                            }
                        ),
                        None,
                        Target::Act(Action::AiNewToggleEnable),
                        Btn::Standard,
                        true,
                    ),
                    (
                        format!(
                            "WFP App-Lock: {}",
                            if self.tools.new_svc_app_lock {
                                "да"
                            } else {
                                "нет"
                            }
                        ),
                        None,
                        Target::Act(Action::AiNewToggleAppLock),
                        Btn::Standard,
                        true,
                    ),
                    (
                        format!(
                            "Флаги Chromium: {}",
                            if self.tools.new_svc_chromium_flags {
                                "да"
                            } else {
                                "нет"
                            }
                        ),
                        None,
                        Target::Act(Action::AiNewToggleChromiumFlags),
                        Btn::Standard,
                        true,
                    ),
                ],
            );
            self.form_buttons(
                ui,
                &[
                    (
                        "Создать сервис".into(),
                        Some(icon::ADD),
                        Target::Act(Action::AiNewCreate),
                        Btn::Standard,
                        true,
                    ),
                    (
                        "Импорт JSON из буфера".into(),
                        Some(icon::COPY),
                        Target::Act(Action::AiNewImportJson),
                        Btn::Standard,
                        true,
                    ),
                    (
                        "Отмена".into(),
                        None,
                        Target::Act(Action::AiNewToggleForm),
                        Btn::Subtle,
                        true,
                    ),
                ],
            );
            self.form_end(ui, nform);
        }

        // Карточка основных переключателей выбранного сервиса
        ui.group(&format!("Параметры сервиса: {sel_title}"));
        let app_lock_on = self.tools.ai_services.effective_app_lock(sel_key);
        let auto_freeze_on = self.tools.ai_services.effective_auto_freeze(sel_key, true);
        let start = ui.card_begin();
        ui.setting_in(
            Setting::new(
                "Включён в туннель и Kill Switch",
                "Домены и подсети сервиса идут через Split TUN и блокируются WFP вне VPN.",
                Ctl::Toggle(sel_enabled, Target::Act(Action::AiSvcToggleEnabled)),
            )
            .icon(icon::SHIELD),
            0.0,
            false,
        );
        ui.setting_in(
            Setting::new(
                "Изоляция WFP App-Lock",
                "Блокирует весь прямой TCP/UDP трафик процессов этого сервиса вне туннеля (для Claude Desktop нужен запуск через прокси Такта).",
                Ctl::Toggle(app_lock_on, Target::Act(Action::AiSvcToggleAppLock)),
            )
            .icon(icon::LOCK),
            0.0,
            true,
        );
        ui.setting_in(
            Setting::new(
                "Авто-заморозка при обрыве VPN",
                "Ставит GUI-процессы сервиса на паузу при падении туннеля (терминальные CLI не затрагиваются).",
                Ctl::Toggle(auto_freeze_on, Target::Act(Action::AiSvcToggleAutoFreeze)),
            )
            .icon(icon::PAUSE),
            0.0,
            true,
        );
        ui.card_end(start, t.card);
        ui.y += t.card_gap();

        // Специальные карточки для Claude
        if sel_is_claude {
            ui.group("Claude Desktop");
            let desk_summary = if desk.installed {
                let mode_text = match desk.deployment.mode {
                    Some(m) => m.label().to_owned(),
                    None => "не определён".into(),
                };
                format!(
                    "{} {} · режим: {mode_text}{} · процессов: {}. Такт не модифицирует claude.exe и app.asar.",
                    desk.install_kind.label(),
                    desk.version.as_deref().unwrap_or(""),
                    if desk.deployment.configured_3p {
                        ""
                    } else {
                        " (профиль 3p не настроен)"
                    },
                    desk.running_pids.len(),
                )
            } else {
                "Claude Desktop не обнаружен на этом ПК.".into()
            };
            ui.setting(
                Setting::new(
                    "Управление Claude Desktop",
                    format!(
                        "{desk_summary} Перезапуск через Такт передаёт --proxy-server={proxy_url}."
                    ),
                    Ctl::Buttons(vec![
                        (
                            "Через прокси Такта".into(),
                            Target::Act(Action::ClaudeRestartViaProxy),
                            Btn::Standard,
                            self.enabled(Action::ClaudeRestartViaProxy),
                        ),
                        (
                            "Запустить".into(),
                            Target::Act(Action::ClaudeLaunchDesktop),
                            Btn::Standard,
                            desk.installed,
                        ),
                        (
                            "Починить ярлыки".into(),
                            Target::Act(Action::ClaudeRepairShortcuts),
                            Btn::Standard,
                            desk.install_kind == claude_env::DesktopInstallKind::Msix,
                        ),
                        (
                            "Переключить 1p / 3p".into(),
                            Target::Act(Action::ClaudeToggleMode),
                            Btn::Standard,
                            desk.deployment.configured_3p && desk.running_pids.is_empty(),
                        ),
                    ]),
                )
                .icon(icon::APPS),
            );

            ui.group("Claude Code (~/.claude/settings.json)");
            if let Some(err) = &ce.code.error {
                ui.info_bar(Severity::Error, "Ошибка settings.json.", err, None, None);
            }
            let bind_state = ce.code.proxy_bind_state(proxy_url);
            let (proxy_desc, bind_btn_label, bind_btn_enabled) = match bind_state {
                claude_env::ProxyBindState::MatchedCurrent => (
                    format!(
                        "Статус: уже привязан ✓ ({proxy_url}). Записаны HTTP_PROXY, HTTPS_PROXY, NO_PROXY и no_proxy (без ALL_PROXY)."
                    ),
                    "Уже привязан ✓",
                    false,
                ),
                claude_env::ProxyBindState::MatchedLegacy => (
                    format!(
                        "Статус: найден {proxy_url}, но запись устарела (остался ALL_PROXY или нет строчной no_proxy). Нажмите «Обновить запись»."
                    ),
                    "Обновить запись",
                    ce.code.error.is_none(),
                ),
                claude_env::ProxyBindState::Different => (
                    format!(
                        "Статус: указан другой прокси ({}). Целевой прокси Такта: {proxy_url}.",
                        ce.code.proxy_url.as_deref().unwrap_or("—")
                    ),
                    "Заменить на Такт",
                    ce.code.error.is_none(),
                ),
                claude_env::ProxyBindState::Unset => (
                    format!(
                        "Статус: не задан. Привязка записывает HTTP_PROXY, HTTPS_PROXY, NO_PROXY и no_proxy ({proxy_url})."
                    ),
                    "Привязать прокси Такта",
                    ce.code.error.is_none(),
                ),
            };
            let mut proxy_desc = proxy_desc;
            if let Some(cli) = &desk.cli_path {
                proxy_desc.push_str(&format!(" CLI: {}.", cli.display()));
            } else {
                proxy_desc.push_str(" CLI: claude не найден в PATH.");
            }
            ui.setting(
                Setting::new(
                    "Прокси для Claude Code",
                    proxy_desc,
                    Ctl::Buttons(vec![
                        (
                            bind_btn_label.into(),
                            Target::Act(Action::ClaudeBindProxy),
                            Btn::Standard,
                            bind_btn_enabled,
                        ),
                        (
                            "Обновить статус".into(),
                            Target::Act(Action::ClaudeRefreshStatus),
                            Btn::Standard,
                            self.enabled(Action::ClaudeRefreshStatus),
                        ),
                        (
                            "Отвязать".into(),
                            Target::Act(Action::ClaudeUnbindProxy),
                            Btn::Standard,
                            ce.code.error.is_none() && ce.code.proxy_url.is_some(),
                        ),
                        (
                            "Открыть .claude".into(),
                            Target::Act(Action::ClaudeOpenConfigDir),
                            Btn::Standard,
                            true,
                        ),
                    ]),
                )
                .icon(icon::LINK),
            );

            ui.group("Приватность Claude Code");
            let pstart = ui.card_begin();
            for (i, &sw) in claude_env::ClaudeCodeSwitch::ALL.iter().enumerate() {
                let on = ce.code.switch_on(sw);
                let s = Setting::new(
                    sw.label(),
                    sw.description(),
                    Ctl::Toggle(on, Target::ClaudeSwitch(i as u8)),
                )
                .icon(icon::SHIELD)
                .enabled(ce.code.error.is_none());
                ui.setting_in(s, 0.0, i > 0);
            }
            ui.card_end(pstart, t.card);
            ui.y += t.card_gap();
            let pf = self.form_begin(ui);
            self.form_buttons(
                ui,
                &[self.act(
                    Action::ClaudeApplyPrivacy,
                    Some(icon::SHIELD),
                    Btn::Standard,
                )],
            );
            self.form_end(ui, pf);
        }

        // Гибкая настройка доменов, процессов и запуска для любого сервиса
        ui.group(&format!("Гибкая настройка: {sel_title}"));
        let eform = self.form_begin(ui);
        if !sel_is_custom
            && let Some(builtin) = killswitch::domains::SERVICES
                .iter()
                .find(|s| s.key.eq_ignore_ascii_case(sel_key))
        {
            self.caption_line(
                ui,
                &format!(
                    "Встроено: {} доменов, {} подсетей CIDR{}. Ниже можно добавить свои правила поверх встроенных.",
                    builtin.hosts.len(),
                    builtin.cidrs.len(),
                    if builtin.uses_cloudflare {
                        " · использует Cloudflare"
                    } else {
                        ""
                    }
                ),
            );
        }
        self.form_field(
            ui,
            if sel_is_custom {
                "Домены сервиса (через запятую или пробел)"
            } else {
                "Дополнительные домены (поверх встроенных)"
            },
            Field::AiSvcDomains,
        );
        self.form_field(
            ui,
            if sel_is_custom {
                "IP / подсети CIDR (через запятую)"
            } else {
                "Дополнительные IP / подсети CIDR"
            },
            Field::AiSvcCidrs,
        );
        self.form_field(
            ui,
            if sel_is_custom {
                "Имена процессов .exe (для защиты, App-Lock и заморозки)"
            } else {
                "Дополнительные имена процессов .exe"
            },
            Field::AiSvcProcesses,
        );
        self.form_field(
            ui,
            "Путь к исполняемому файлу для запуска через прокси",
            Field::AiSvcLaunchExe,
        );
        self.form_field(
            ui,
            "Аргументы запуска (поддерживается {proxy}, без shell)",
            Field::AiSvcLaunchArgs,
        );
        self.form_buttons(
            ui,
            &[
                (
                    format!(
                        "Флаги Chromium / анти-WebRTC: {}",
                        if self.tools.svc_chromium_flags {
                            "вкл"
                        } else {
                            "выкл"
                        }
                    ),
                    None,
                    Target::Act(Action::AiSvcToggleChromiumFlags),
                    Btn::Standard,
                    true,
                ),
                (
                    "Сохранить конфиг".into(),
                    Some(icon::SAVE),
                    Target::Act(Action::AiSvcSaveConfig),
                    Btn::Standard,
                    true,
                ),
                (
                    "Запустить через прокси".into(),
                    Some(icon::PLAY),
                    Target::Act(Action::AiSvcLaunchProxy),
                    Btn::Standard,
                    self.enabled(Action::AiSvcLaunchProxy),
                ),
                (
                    "Экспорт JSON".into(),
                    Some(icon::COPY),
                    Target::Act(Action::AiSvcExportJson),
                    Btn::Standard,
                    true,
                ),
                (
                    if sel_is_custom {
                        "Удалить сервис".into()
                    } else {
                        "Сбросить доп. настройки".into()
                    },
                    Some(icon::DELETE),
                    Target::Act(Action::AiSvcResetOrDelete),
                    Btn::Standard,
                    true,
                ),
            ],
        );
        self.form_end(ui, eform);
    }

    fn ai_env_tab_general(&self, ui: &mut Ui) {
        let t = ui.t;
        let v = &self.tools.vpn;
        let ks = &self.tools.ks;

        ui.group("VPN и маршрутизация");
        let start = ui.card_begin();
        ui.setting_in(
            Setting::new(
                "Активный профиль VPN",
                v.store
                    .active_profile()
                    .map(|p| format!("{}:{} ({})", p.server, p.port, p.protocol.label()))
                    .unwrap_or_else(|| {
                        "Профиль не выбран — добавьте в разделе «VPN и туннель».".into()
                    }),
                Ctl::Button(
                    v.store
                        .active_profile()
                        .map(|p| format!("{} ▾", p.name))
                        .unwrap_or_else(|| "Нет профилей".into()),
                    Target::Act(Action::AiEnvPickVpnProfile),
                    Btn::Standard,
                ),
            )
            .icon(icon::GLOBE)
            .enabled(self.enabled(Action::AiEnvPickVpnProfile)),
            0.0,
            false,
        );
        ui.setting_in(
            Setting::new(
                "Режим маршрутизации",
                "Split TUN направляет через VPN только выбранные ИИ-сервисы и их домены; Full TUN — весь трафик системы.",
                Ctl::Button(
                    format!("{} ▾", v.store.routing_mode.short_label()),
                    Target::Act(Action::VpnMode),
                    Btn::Standard,
                ),
            )
            .icon(icon::NETWORK),
            0.0,
            true,
        );
        ui.setting_in(
            Setting::new(
                "Авто-включение Kill Switch при запуске VPN",
                "Автоматически активирует WFP-защиту ИИ при старте туннеля.",
                Ctl::Toggle(
                    v.store.auto_killswitch,
                    Target::Act(Action::VpnToggleAutoKs),
                ),
            )
            .icon(icon::SHIELD),
            0.0,
            true,
        );
        ui.setting_in(
            Setting::new(
                "Блокировать STUN/UDP в sing-box",
                "Отклоняет прямые WebRTC STUN-запросы внутри туннеля.",
                Ctl::Toggle(
                    v.store.block_stun_udp,
                    Target::Act(Action::VpnToggleBlockStun),
                ),
            )
            .icon(icon::LOCK),
            0.0,
            true,
        );
        ui.card_end(start, t.card);
        ui.y += t.card_gap();

        let pform = self.form_begin(ui);
        self.form_field(ui, "Локальный порт прокси VPN (не 7890)", Field::VpnPort);
        self.form_buttons(
            ui,
            &[
                self.act(Action::VpnSavePort, Some(icon::SAVE), Btn::Standard),
                self.act(Action::VpnAutoPickPort, Some(icon::TUNE), Btn::Standard),
            ],
        );
        self.form_end(ui, pform);
        ui.link_card(
            icon::GLOBE,
            "Все профили VPN и добавление конфигов",
            "Импорт VLESS, WireGuard, Trojan, SS, VMess, Hysteria2, SOCKS5, HTTP и проверка пинга.",
            Target::Go(Page::Vpn),
        );

        ui.group("Защита ИИ (Kill Switch)");
        let kstart = ui.card_begin();
        ui.setting_in(
            Setting::new(
                "Фаервол WFP Kill Switch",
                if ks.state.is_firewall_live() {
                    format!("Активен: {} правил WFP.", ks.state.rule_count)
                } else {
                    "Выключен. Включите для блокировки прямого трафика ИИ мимо VPN.".into()
                },
                Ctl::Toggle(ks.state.is_guard_active, Target::Act(Action::KsToggleGuard)),
            )
            .icon(icon::SHIELD),
            0.0,
            false,
        );
        ui.setting_in(
            Setting::new(
                "Блокировать STUN/WebRTC UDP",
                "Режет прямой UDP на портах 3478, 3479, 5349 и 19302–19309 вне туннеля.",
                Ctl::Toggle(
                    ks.config.block_webrtc_udp,
                    Target::Act(Action::KsToggleWebRtcUdp),
                ),
            )
            .icon(icon::SHIELD),
            0.0,
            true,
        );
        ui.setting_in(
            Setting::new(
                "Авто-заморозка процессов ИИ при обрыве VPN",
                "Общая настройка паузы GUI-процессов (можно переопределить для каждого сервиса).",
                Ctl::Toggle(ks.config.auto_freeze, Target::Act(Action::KsAutoFreeze)),
            )
            .icon(icon::PAUSE),
            0.0,
            true,
        );
        ui.setting_in(
            Setting::new(
                "Строгая блокировка UDP для браузеров (только Full TUN)",
                "В Split TUN и без Full TUN не затрагивает браузеры и браузерные VPN.",
                Ctl::Toggle(
                    ks.config.strict_browser_udp_block,
                    Target::Act(Action::KsToggleStrictUdp),
                ),
            )
            .icon(icon::LOCK),
            0.0,
            true,
        );
        ui.setting_in(
            Setting::new(
                "Общие подсети Cloudflare в WFP (только Full TUN)",
                "По умолчанию выключено, чтобы не затрагивать сторонние сайты и DoH.",
                Ctl::Toggle(
                    ks.config.block_cloudflare_cidrs,
                    Target::Act(Action::KsToggleCloudflareCidrs),
                ),
            )
            .icon(icon::GLOBE),
            0.0,
            true,
        );
        ui.setting_in(
            Setting::new(
                "Звуковые уведомления об обрыве VPN",
                "Сигнал при падении туннеля во время активной защиты.",
                Ctl::Toggle(ks.config.sound_alerts, Target::Act(Action::KsSoundAlerts)),
            )
            .icon(icon::INFO),
            0.0,
            true,
        );
        ui.card_end(kstart, t.card);
        ui.y += t.card_gap();

        let dform = self.form_begin(ui);
        self.form_field(
            ui,
            "Общие пользовательские домены (действуют для всех режимов)",
            Field::CustomDomains,
        );
        self.form_buttons(
            ui,
            &[self.act(Action::KsSaveCustomDomains, Some(icon::SAVE), Btn::Standard)],
        );
        self.form_end(ui, dform);
        ui.link_card(
            icon::SHIELD,
            "Подробно о Kill Switch, белый список и самопроверка",
            "Журнал процессов ИИ, белый список IP VPN-сервера, ручная заморозка и диагностика WFP.",
            Target::Go(Page::KillSwitch),
        );
    }

    fn ai_env_tab_audit(&self, ui: &mut Ui) {
        let t = ui.t;
        let ce = &self.tools.claude;

        if !ce.unproxied.is_empty() {
            ui.group("Сервисы, требующие перезапуска");
            let rstart = ui.card_begin();
            for (i, svc) in ce.unproxied.iter().enumerate() {
                let desc = if svc.can_auto_restart {
                    svc.reason.clone()
                } else {
                    format!(
                        "{}. Консольный CLI — перезапустите вручную в терминале.",
                        svc.reason
                    )
                };
                let s = Setting::new(
                    svc.category.clone(),
                    desc,
                    Ctl::Button(
                        "Перезапустить".into(),
                        Target::RestartService(i as u8),
                        Btn::Standard,
                    ),
                )
                .icon(icon::WARNING)
                .enabled(svc.can_auto_restart && ce.action_job.is_none());
                ui.setting_in(s, 0.0, i > 0);
            }
            ui.card_end(rstart, t.card);
            ui.y += t.card_gap();
        }

        ui.group("Аудит готовности среды и утечек");
        let card = ui.card_begin();
        let x = ui.x + 16.0;
        let w = ui.w - 32.0;
        ui.y += 12.0;
        let saved_x = ui.x;
        let saved_w = ui.w;
        ui.x = x;
        ui.w = w;
        self.form_buttons(
            ui,
            &[
                self.act(Action::ClaudeRunAudit, Some(icon::DIAG), Btn::Accent),
                self.act(
                    Action::ClaudeApplyPrivacy,
                    Some(icon::SHIELD),
                    Btn::Standard,
                ),
                self.act(Action::ClaudeCopyReport, Some(icon::COPY), Btn::Standard),
            ],
        );
        if ce.audit_job.is_some() {
            ui.progress(ui.x, ui.y + 2.0, ui.w, None);
            ui.y += 12.0;
        }
        if !ce.has_audit {
            self.caption_line(
                ui,
                "Аудит проверяет порт 7890 (метка Clash), туннель и Kill Switch для Claude, утечку UDP/WebRTC STUN, соответствие пояса/локали Windows и телеметрию Claude Code.",
            );
        } else {
            for item in &ce.audit {
                let (glyph, color) = match item.status {
                    claude_env::AuditStatus::Ok => (icon::CHECK, t.ok.0),
                    claude_env::AuditStatus::Warn => (icon::WARNING, t.warn.0),
                    claude_env::AuditStatus::Fail => (icon::ERROR, t.err.0),
                    claude_env::AuditStatus::Info => (icon::INFO, t.text2),
                };
                ui.status(glyph, &format!("{} — {}", item.title, item.detail), color);
            }
        }
        ui.x = saved_x;
        ui.w = saved_w;
        ui.card_end(card, t.card);
        ui.y += t.card_gap();

        ui.group("Инспектор среды Windows (только чтение)");
        if let Some(snap) = &ce.env_snapshot {
            let listeners_text = if snap.proxy_listeners.is_empty() {
                "нет известных".into()
            } else {
                snap.proxy_listeners
                    .iter()
                    .map(|(port, lbl, owner)| format!("{port} ({lbl}: {owner})"))
                    .collect::<Vec<_>>()
                    .join(" · ")
            };
            let egress_text = if snap.ai_egress.is_empty() {
                "процессы ИИ не запущены".into()
            } else {
                snap.ai_egress
                    .iter()
                    .map(|e| {
                        let kind = match e.kind {
                            crate::port_diag::EgressKind::Tunnel => {
                                format!("туннель ({})", e.tunnel_sockets)
                            }
                            crate::port_diag::EgressKind::Physical => {
                                format!("напрямую ({})", e.physical_sockets)
                            }
                            crate::port_diag::EgressKind::Mixed => format!(
                                "смешанный ({} прям. / {} тун.)",
                                e.physical_sockets, e.tunnel_sockets
                            ),
                            crate::port_diag::EgressKind::LocalProxy => {
                                format!("прокси ({})", e.local_proxy_sockets)
                            }
                            crate::port_diag::EgressKind::Idle => "ожидание".into(),
                        };
                        format!("{}: {kind}", e.category)
                    })
                    .collect::<Vec<_>>()
                    .join(" · ")
            };
            let rows = vec![
                vec!["ОС".into(), snap.os_summary.clone()],
                vec![
                    "Локаль и страна".into(),
                    format!("{} · страна: {}", snap.locale_name, snap.country),
                ],
                vec![
                    "Языки интерфейса".into(),
                    if snap.ui_languages.is_empty() {
                        "—".into()
                    } else {
                        snap.ui_languages.join(", ")
                    },
                ],
                vec!["Часовой пояс Windows".into(), snap.timezone_key.clone()],
                vec![
                    "ЦП / ОЗУ / мониторы".into(),
                    format!(
                        "{} потоков · {} ГиБ · {} мон.",
                        snap.cpu_threads, snap.ram_gib, snap.monitor_count
                    ),
                ],
                vec![
                    "Сеанс".into(),
                    format!(
                        "RDP: {} · права администратора: {}",
                        if snap.is_rdp { "да" } else { "нет" },
                        if snap.is_elevated { "да" } else { "нет" }
                    ),
                ],
                vec![
                    "Системный прокси Windows".into(),
                    snap.system_proxy
                        .clone()
                        .unwrap_or_else(|| "выключен".into()),
                ],
                vec!["Локальные прокси-порты".into(), listeners_text],
                vec!["Сокеты ИИ-процессов".into(), egress_text],
                vec![
                    "Устаревшие переменные прокси".into(),
                    if snap.stale_proxy_env.is_empty() {
                        "не найдены".into()
                    } else {
                        format!("{} шт.", snap.stale_proxy_env.len())
                    },
                ],
                vec![
                    "Записи ИИ в hosts".into(),
                    if snap.hosts_ai_entries.is_empty() {
                        "нет".into()
                    } else {
                        format!("{} строк", snap.hosts_ai_entries.len())
                    },
                ],
                vec![
                    "Глобальный IPv6 (физ. адаптер)".into(),
                    if snap.physical_ipv6.is_empty() {
                        "нет".into()
                    } else {
                        snap.physical_ipv6
                            .iter()
                            .map(|(n, _)| n.clone())
                            .collect::<std::collections::BTreeSet<_>>()
                            .into_iter()
                            .collect::<Vec<_>>()
                            .join(", ")
                    },
                ],
                vec![
                    "Корневые CA пользователя".into(),
                    snap.user_root_ca_count.to_string(),
                ],
            ];
            ui.table(
                &[
                    ("Параметр", 0.36, Align::Left),
                    ("Значение", 0.64, Align::Left),
                ],
                &rows,
                Some(1),
            );
            self.caption_line(
                ui,
                "Показывает реальные локальные параметры системы без подмены. Такт не подменяет локаль, язык, страну или часовой пояс для обхода региональных ограничений — при необходимости откройте официальные параметры Windows ниже.",
            );
            let sform = self.form_begin(ui);
            self.form_buttons(
                ui,
                &[
                    self.act(
                        Action::ClaudeOpenTimeSettings,
                        Some(icon::OPEN),
                        Btn::Standard,
                    ),
                    self.act(
                        Action::ClaudeOpenRegionSettings,
                        Some(icon::OPEN),
                        Btn::Standard,
                    ),
                ],
            );
            self.form_end(ui, sform);
        } else {
            ui.status(
                icon::INFO,
                "Нажмите «Запустить аудит», чтобы собрать снимок локальных параметров Windows.",
                t.text2,
            );
        }
    }
}
