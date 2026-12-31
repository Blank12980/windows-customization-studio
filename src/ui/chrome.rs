//! Каркас окна: строка заголовка, навигация по разделам, поиск параметров, сборка
//! кадра и разбор мыши и клавиатуры.

use super::gfx::{Align, Color, Font, Rect};
use super::kit::{Btn, Drag, Edit, HitKind, Scene, Target, TextInput, Ui, icon};
use super::rows::Event;
use super::work::Field;
use super::*;
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, OpenClipboard, SetClipboardData,
};
use windows_sys::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};

/// Высота собственной строки заголовка, DIP.
pub(super) const TITLE_H: f32 = 48.0;
const PANE_W: f32 = 272.0;
const RAIL_W: f32 = 48.0;
const CF_UNICODETEXT: u32 = 13;

pub(super) struct PageInfo {
    pub title: &'static str,
    pub desc: &'static str,
    pub icon: char,
    pub parent: Option<Page>,
}

/// Разделы навигации.
pub(super) const SECTIONS: [(Page, &str, char); 6] = [
    (Page::Overview, "Обзор", icon::HOME),
    (Page::SecSystem, "Система", icon::SYSTEM),
    (Page::SecShell, "Оболочка", icon::SHELL),
    (Page::SecNet, "Сеть", icon::NETWORK),
    (Page::SecAi, "ИИ", icon::AI),
    (Page::Catalogue, "Программы", icon::APPS),
];

pub(super) fn info(page: Page) -> PageInfo {
    let p = |title, desc, icon, parent| PageInfo {
        title,
        desc,
        icon,
        parent,
    };
    use Page::*;
    match page {
        Overview => p(
            "Обзор",
            "Что Такт меняет сейчас, где это настраивается и как откатить. Ниже — показания системы.",
            icon::HOME,
            None,
        ),
        SecSystem => p(
            "Система",
            "Параметры Windows, место на диске и программы автозагрузки.",
            icon::SYSTEM,
            None,
        ),
        SecShell => p(
            "Оболочка",
            "Проводник, панель задач, меню и вид Windows. Эффекты работают, пока запущен Такт.",
            icon::SHELL,
            None,
        ),
        SecNet => p(
            "Сеть",
            "Загрузки, замеры, правила DNS и прокси для отдельных приложений.",
            icon::NETWORK,
            None,
        ),
        SecAi => p(
            "ИИ",
            "Подключение провайдера ИИ и черновик профиля zapret.",
            icon::AI,
            None,
        ),
        Personalize => p(
            "Персонализация",
            "Вид окна Такта: тема, материал, фон с картинкой или GIF, размытие, прозрачность, акцент, углы, плотность и анимация.",
            icon::BRUSH,
            None,
        ),
        Tuning => p(
            "Настройка Windows",
            "Схема питания, анимация и прозрачность. Параметры записываются кнопкой «Применить», последний набор можно отменить.",
            icon::TUNE,
            Some(SecSystem),
        ),
        Storage => p(
            "Хранилище",
            "Свободное место, временные файлы и промпт для безопасной двухэтапной очистки ПК через ИИ-агент.",
            icon::DRIVE,
            Some(SecSystem),
        ),
        Startup => p(
            "Автозагрузка",
            "Записи Run в реестре. Элементы пользователя (HKCU) можно включать и выключать прямо здесь.",
            icon::POWER,
            Some(SecSystem),
        ),
        Optimizer => p(
            "Оптимизация ПО",
            "Очистка рабочего набора RAM, EcoQoS для процессов, таймер 1 мс и обратимые твики отзывчивости Windows.",
            icon::TUNE,
            Some(SecSystem),
        ),
        ExplorerFx => p(
            "Проводник",
            "Прозрачность окон, свой фон с картинкой или GIF и вид списков. Эффекты работают, пока запущен Такт, и снимаются при выходе.",
            icon::EXPLORER,
            Some(SecShell),
        ),
        TaskbarFx => p(
            "Панель задач",
            "Свой фон, прозрачность только фона и форма панели: скругление, зазор, обрезка и док по значкам. Действует сразу, пока работает Такт.",
            icon::TASKBAR,
            Some(SecShell),
        ),
        TaskbarOptions => p(
            "Параметры панели",
            "Группировка кнопок, поиск, часы и другие параметры Windows. Записываются кнопкой «Применить» и проверяются чтением реестра.",
            icon::LIST,
            Some(SecShell),
        ),
        TrayIcons => p(
            "Значки в трее",
            "Какие значки приложений всегда видны в области уведомлений. Изменение записывается сразу.",
            icon::TRAY,
            Some(SecShell),
        ),
        ContextMenu => p(
            "Контекстное меню",
            "Свой фон меню, скрытие пунктов, свои команды и классическое меню сразу. Такт возвращает только то, что скрыл сам.",
            icon::LIST,
            Some(SecShell),
        ),
        MenuEditor => p(
            "Команда меню",
            "Название, команда, значок и область, где пункт показывается. Команда запускается без прав администратора.",
            icon::EDIT,
            Some(ContextMenu),
        ),
        WindowStyle => p(
            "Окна и DWM",
            "Глобальная кастомизация окон программ: Mica, акрил, тёмный заголовок, скругление, рамки и закрепление поверх всех.",
            icon::DISPLAY,
            Some(SecShell),
        ),
        InputStyle => p(
            "Курсор и шрифты",
            "Временная примерка указателя и семейство шрифтов классических элементов Windows.",
            icon::MOUSE,
            Some(SecShell),
        ),
        Appearance => p(
            "Дисплеи и профиль",
            "Подключённые дисплеи, автоскрытие панели, игровой профиль и перенос настроек в файл.",
            icon::DISPLAY,
            Some(SecShell),
        ),
        Network => p(
            "Сеть и загрузки",
            "Адаптеры, выбор канала WAN, лимит скорости и загрузка частями с продолжением.",
            icon::DOWNLOAD,
            Some(SecNet),
        ),
        NetDiag => p(
            "Диагностика и SQM",
            "Замеры задержки и скорости «До / После», TCP и очередь SQM на роутере OpenWrt.",
            icon::DIAG,
            Some(SecNet),
        ),
        Dns => p(
            "Правила DNS",
            "Свой DNS-сервер для домена и его поддоменов (таблица NRPT), сверка с GPO, VPN и DoH браузеров.",
            icon::GLOBE,
            Some(SecNet),
        ),
        Proxy => p(
            "Прокси приложений",
            "Запуск Chrome, Edge, Firefox или VS Code с прокси, только для выбранных доменов.",
            icon::LINK,
            Some(SecNet),
        ),
        Vpn => p(
            "VPN и туннель",
            "Отдельные конфиги VPN (VLESS, Trojan, SS, VMess, Hysteria2, WireGuard, JSON) и встроенное туннелирование sing-box.",
            icon::GLOBE,
            Some(SecNet),
        ),
        KillSwitch => p(
            "Защита ИИ (Kill Switch)",
            "Трафик к выбранным ИИ-сервисам разрешён только через VPN-туннель; при обрыве туннеля процессы можно автоматически ставить на паузу.",
            icon::SHIELD,
            Some(SecNet),
        ),
        AiEnv => p(
            "Среда ИИ",
            "Единый центр для работы с ИИ: VPN, Kill Switch, гибкие профили сервисов (Claude, Cursor, ChatGPT, Gemini и свои), прокси-запуск и аудит утечек.",
            icon::SHIELD,
            Some(SecAi),
        ),
        Ai => p(
            "Подключение ИИ",
            "Провайдер, совместимый с OpenAI Chat Completions. Ключ хранится в памяти сеанса или в хранилище Windows.",
            icon::AI,
            Some(SecAi),
        ),
        Strategy => p(
            "Zapret и DPI-обход",
            "Управление службами zapret, zapret2, GoodbyeDPI, пользовательскими списками и черновиком ИИ.",
            icon::KEY,
            Some(SecAi),
        ),
        Catalogue => p(
            "Программы и интеграции",
            "Установка, проверка обновлений GitHub/WinGet, живой статус служб и быстрое управление подключёнными проектами.",
            icon::APPS,
            None,
        ),
    }
}

/// Какой пункт навигации подсвечен на странице.
pub(super) fn section(page: Page) -> Page {
    use Page::*;
    match page {
        Overview => Overview,
        SecSystem | Tuning | Storage | Startup | Optimizer => SecSystem,
        SecShell | ExplorerFx | TaskbarFx | TaskbarOptions | TrayIcons | ContextMenu
        | MenuEditor | WindowStyle | InputStyle | Appearance => SecShell,
        SecNet | Network | NetDiag | Dns | Proxy | Vpn | KillSwitch => SecNet,
        SecAi | AiEnv | Ai | Strategy => SecAi,
        Catalogue => Catalogue,
        Personalize => Personalize,
    }
}

/// Поиск параметров: название и страница.
const INDEX: &[(&str, Page)] = &[
    ("Журнал изменений и откат", Page::Overview),
    ("Пауза замеров", Page::Overview),
    ("Снимок метрик", Page::Overview),
    ("Схема питания", Page::Tuning),
    ("Анимация окон", Page::Tuning),
    ("Показывать окно при перетаскивании", Page::Tuning),
    ("Прозрачность эффектов Windows", Page::Tuning),
    ("Сдержанный интерфейс", Page::Tuning),
    ("Временные файлы", Page::Storage),
    ("Промпт для ИИ-агента по очистке ПК", Page::Storage),
    ("Свободное место на диске", Page::Storage),
    ("Записи автозагрузки", Page::Startup),
    ("Прозрачные окна Проводника", Page::ExplorerFx),
    ("Свой фон окон Проводника", Page::ExplorerFx),
    (
        "Исправление вкладок и полос Проводника (takt_tap.dll)",
        Page::ExplorerFx,
    ),
    ("Скроллбар и заголовки колонок Проводника", Page::ExplorerFx),
    ("Заголовок окна Проводника", Page::ExplorerFx),
    ("Компактный вид Проводника", Page::ExplorerFx),
    ("Свой фон панели задач", Page::TaskbarFx),
    ("Форма панели: скругление, контур и зазор", Page::TaskbarFx),
    ("Динамическая панель при развёрнутом окне", Page::TaskbarFx),
    ("XAML-стилизация панели задач и индикаторы", Page::TaskbarFx),
    (
        "Громкость колёсиком мыши над панелью задач",
        Page::TaskbarFx,
    ),
    ("Док по значкам", Page::TaskbarFx),
    ("Прозрачность панели целиком", Page::TaskbarFx),
    ("Окна и DWM: Mica, акрил, рамки и углы", Page::WindowStyle),
    ("Поверх всех окон (Ctrl+Alt+T)", Page::WindowStyle),
    ("Оптимизация ПО: RAM, EcoQoS, таймер 1 мс", Page::Optimizer),
    (
        "Отзывчивость Windows, MMCSS и игровой пресет",
        Page::Optimizer,
    ),
    ("Размер панели и расширения файлов", Page::TaskbarOptions),
    ("Выравнивание значков", Page::TaskbarOptions),
    ("Поиск на панели", Page::TaskbarOptions),
    ("Объединение кнопок", Page::TaskbarOptions),
    ("Секунды в часах", Page::TaskbarOptions),
    ("Автоскрытие панели", Page::TaskbarOptions),
    ("Виджеты и представление задач", Page::TaskbarOptions),
    ("Значки в области уведомлений", Page::TrayIcons),
    ("Классическое контекстное меню", Page::ContextMenu),
    ("Свой фон контекстного меню", Page::ContextMenu),
    ("Скрыть пункт меню", Page::ContextMenu),
    ("Добавить команду в меню", Page::ContextMenu),
    ("Перезапустить Проводник", Page::ContextMenu),
    ("Указатель мыши", Page::InputStyle),
    ("Шрифт классических элементов", Page::InputStyle),
    ("Дисплеи", Page::Appearance),
    ("Импорт и экспорт профиля", Page::Appearance),
    ("Игровой профиль", Page::Appearance),
    ("Активация Windows", Page::Appearance),
    ("Работа в трее", Page::SecShell),
    ("Запуск вместе с Windows", Page::SecShell),
    ("Загрузка файла", Page::Network),
    ("Канал и Мульти-WAN", Page::Network),
    ("Лимит скорости загрузки", Page::Network),
    ("Замер «До / После»", Page::NetDiag),
    ("TCP ECN", Page::NetDiag),
    ("SQM на роутере OpenWrt", Page::NetDiag),
    ("DNS для домена", Page::Dns),
    ("Аудит DoH браузеров", Page::Dns),
    ("Прокси для браузера", Page::Proxy),
    ("Защита от утечки WebRTC в браузере", Page::Proxy),
    ("VPN и туннель (sing-box)", Page::Vpn),
    (
        "Добавить конфиг VPN (VLESS, WireGuard, Trojan, SS)",
        Page::Vpn,
    ),
    ("Split TUN и локальный прокси", Page::Vpn),
    ("Защита ИИ (Kill Switch)", Page::KillSwitch),
    ("Блокировка трафика ИИ без VPN", Page::KillSwitch),
    ("Блокировка WebRTC / STUN UDP", Page::KillSwitch),
    ("Пользовательские защищаемые домены", Page::KillSwitch),
    ("Заморозка процессов ИИ", Page::KillSwitch),
    ("Белый список VPN-сервера", Page::KillSwitch),
    ("Среда ИИ: сервисы, VPN, Kill Switch и аудит", Page::AiEnv),
    ("Среда Claude: приватность и аудит", Page::AiEnv),
    ("Добавить свой сервис ИИ", Page::AiEnv),
    ("Отключить телеметрию Claude Code", Page::AiEnv),
    ("Починить ярлыки Claude Desktop", Page::AiEnv),
    ("Режим Claude Desktop 1p / 3p", Page::AiEnv),
    ("Ключ API", Page::Ai),
    ("Проверить модель ИИ", Page::Ai),
    ("Шаблон zapret", Page::Strategy),
    ("Создать стратегию zapret2 через ИИ", Page::Strategy),
    ("Служба zapret и GoodbyeDPI", Page::Strategy),
    ("zapret2 winws2", Page::Strategy),
    ("tg-ws-proxy и Telegram", Page::Proxy),
    ("FluentCleaner и очистка", Page::Storage),
    ("Filee конвертер и QuickLook", Page::ExplorerFx),
    ("Лицензия и ключ Windows", Page::Appearance),
    ("Интеграции и пользовательские JSON", Page::Catalogue),
    ("Установить программу через WinGet", Page::Catalogue),
    ("Тема окна", Page::Personalize),
    ("Материал окна: Mica, акрил", Page::Personalize),
    ("Фоновое изображение и GIF окна", Page::Personalize),
    (
        "Прозрачность, размытие и затемнение окна",
        Page::Personalize,
    ),
    ("Прозрачность неактивного окна", Page::Personalize),
    ("Цвет акцента", Page::Personalize),
    ("Плотность и углы", Page::Personalize),
    ("Анимация интерфейса", Page::Personalize),
];

fn crumb_path(page: Page) -> String {
    let mut parts = vec![info(page).title];
    let mut at = info(page).parent;
    while let Some(parent) = at {
        parts.push(info(parent).title);
        at = info(parent).parent;
    }
    parts.reverse();
    parts.join(" › ")
}

impl App {
    /// Результаты поиска параметров (не больше восьми).
    pub(super) fn search_hits(&self) -> Vec<(&'static str, Page)> {
        let query = self.ui.search.text.trim().to_lowercase();
        if query.is_empty() {
            return Vec::new();
        }
        let mut found: Vec<(&'static str, Page)> = Vec::new();
        let mut push = |label: &'static str, page: Page| {
            if !found.iter().any(|(l, p)| *l == label && *p == page) {
                found.push((label, page));
            }
        };
        for page in Page::ALL {
            let i = info(page);
            if i.title.to_lowercase().contains(&query) {
                push(i.title, page);
            }
        }
        for (label, page) in INDEX {
            if label.to_lowercase().contains(&query)
                || info(*page).title.to_lowercase().contains(&query)
            {
                push(label, *page);
            }
        }
        found.truncate(8);
        found
    }

    /// Ширина панели навигации и раскрыта ли она поверх содержимого.
    pub(super) fn pane(&self, width: f32) -> (f32, bool) {
        let docked = match self.style.nav {
            _ if width <= 640.0 => 0.0,
            theme::NavMode::Expanded if width >= 800.0 => PANE_W,
            theme::NavMode::Auto if width >= 1008.0 => PANE_W,
            _ => RAIL_W,
        };
        (docked, self.ui.nav_open && docked < PANE_W)
    }

    /// Собирает весь кадр: заголовок, навигацию, страницу и всплывающие части.
    pub(super) fn build_scene(&self, width: f32, height: f32) -> Scene {
        let full = Rect::new(0.0, 0.0, width, height);
        let mut ui = Ui::new(self.tokens, &self.gfx, &self.ui, full);
        ui.scene.title_h = TITLE_H;
        let t = self.tokens;
        let (pane, overlay) = self.pane(width);
        let view = Rect::new(pane, TITLE_H, width - pane, height - TITLE_H);
        ui.scene.view = view;
        // Слой содержимого: скруглён только левый верхний угол.
        ui.fill(
            Rect::new(view.x, view.y, view.w + 16.0, view.h + 16.0),
            if pane > 0.0 { 8.0 } else { 0.0 },
            t.layer,
        );
        ui.stroke(
            Rect::new(view.x, view.y, view.w + 16.0, view.h + 16.0),
            if pane > 0.0 { 8.0 } else { 0.0 },
            t.layer_stroke,
            1.0,
        );
        self.title_bar(&mut ui, width, pane);
        // Под раскрытой поверх содержимого панелью узкая полоса не рисуется:
        // иначе пункты навигации попали бы в обход клавишей Tab дважды.
        if pane > 0.0 && !overlay {
            self.nav_items(&mut ui, pane, height);
        }
        let chrome_focus = ui.scene.focus.len();
        let chrome_hits = ui.scene.hits.len();
        let saved = ui.push_clip(view);
        let doc = self.build_page(&mut ui, view);
        ui.pop_clip(saved);
        ui.scene.content_h = doc;
        self.scrollbar(&mut ui, view, doc);
        if overlay {
            ui.scene.focus.truncate(chrome_focus);
            ui.scene.hits.truncate(chrome_hits);
            ui.scene.scroll_focus = 0..0;
            // Раскрытая поверх содержимого панель с полупрозрачной подложкой.
            ui.fill(
                Rect::new(pane, TITLE_H, width - pane, height - TITLE_H),
                0.0,
                t.smoke,
            );
            let r = Rect::new(0.0, TITLE_H, PANE_W, height - TITLE_H);
            ui.fill(r, 8.0, t.flyout);
            ui.stroke(r, 8.0, t.card_stroke, 1.0);
            self.nav_items(&mut ui, PANE_W, height);
        }
        self.search_flyout(&mut ui, if overlay { PANE_W } else { pane });
        ui.scene
    }

    fn title_bar(&self, ui: &mut Ui, width: f32, pane: f32) {
        let t = self.tokens;
        let mut x = 8.0;
        let can_back = !self.ui.history.is_empty();
        ui.button(
            Rect::new(x, 8.0, 40.0, 32.0),
            "",
            Some(icon::BACK),
            Target::Back,
            Btn::Subtle,
            can_back,
        );
        x += 44.0;
        if pane < PANE_W {
            ui.button(
                Rect::new(x, 8.0, 40.0, 32.0),
                "",
                Some(icon::MENU),
                Target::NavToggle,
                Btn::Subtle,
                true,
            );
            x += 44.0;
        }
        x += 4.0;
        let cap_ink = if self.active { t.text } else { t.text2 };
        mark(ui, Rect::new(x, 16.0, 16.0, 16.0), t.accent, t.on_accent);
        ui.text(
            Rect::new(x + 28.0, 0.0, (width - x - 146.0).max(40.0), TITLE_H),
            "Такт",
            Font::CAPTION,
            cap_ink,
            Align::Left,
        );
        let btn_w = 46.0;
        let max_r = Rect::new(width - 2.0 * btn_w, 0.0, btn_w, TITLE_H);
        ui.scene.max_btn = max_r;
        let btns = [
            (
                Rect::new(width - 3.0 * btn_w, 0.0, btn_w, TITLE_H),
                Target::WinMin,
                icon::WIN_MIN,
                false,
            ),
            (
                max_r,
                Target::WinMax,
                if self.maximized {
                    icon::WIN_RESTORE
                } else {
                    icon::WIN_MAX
                },
                false,
            ),
            (
                Rect::new(width - btn_w, 0.0, btn_w, TITLE_H),
                Target::WinClose,
                icon::WIN_CLOSE,
                true,
            ),
        ];
        for (r, target, glyph, close) in btns {
            let hover = ui.hover_t(target);
            let press = ui.pressed(target);
            let fill = if close {
                if press {
                    Color::hex(0xB22417)
                } else {
                    Color::CLEAR.mix(Color::hex(0xC42B1C), hover)
                }
            } else if press {
                t.subtle_press
            } else {
                Color::CLEAR.mix(t.subtle_hover, hover)
            };
            let ink = if close && (press || hover > 0.25) {
                Color::WHITE
            } else {
                cap_ink
            };
            ui.fill(r, 0.0, fill);
            ui.glyph(r, glyph, 10, ink);
            ui.hit(r, target, HitKind::Caption, false);
        }
    }

    fn nav_items(&self, ui: &mut Ui, pane: f32, height: f32) {
        let t = self.tokens;
        let wide = pane >= PANE_W;
        let row = t.nav_row();
        let mut y = TITLE_H + 4.0;
        if wide {
            let r = Rect::new(16.0, y, pane - 32.0, t.control_h());
            ui.text_box(
                r,
                Target::Search,
                &self.ui.search,
                "Поиск параметра",
                false,
                true,
            );
            if self.ui.search.text.is_empty() {
                ui.glyph(
                    Rect::new(r.r() - 32.0, r.y, 24.0, r.h),
                    icon::SEARCH,
                    12,
                    t.text2,
                );
            }
            y += t.control_h() + 12.0;
        } else {
            ui.button(
                Rect::new(4.0, y, 40.0, row),
                "",
                Some(icon::SEARCH),
                Target::NavToggle,
                Btn::Subtle,
                true,
            );
            y += row + 8.0;
        }
        let current = section(self.page);
        for (page, label, glyph) in SECTIONS {
            nav_item(
                ui,
                Rect::new(4.0, y, pane - 8.0, row),
                label,
                glyph,
                page,
                current == page,
                wide,
            );
            y += row + 4.0;
        }
        let bottom = (height - row - 8.0).max(y + 8.0);
        nav_item(
            ui,
            Rect::new(4.0, bottom, pane - 8.0, row),
            "Персонализация",
            icon::BRUSH,
            Page::Personalize,
            current == Page::Personalize,
            wide,
        );
    }

    fn search_flyout(&self, ui: &mut Ui, pane: f32) {
        if !matches!(self.ui.focus, Some(Target::Search | Target::SearchHit(_))) || pane < PANE_W {
            return;
        }
        let hits = self.search_hits();
        if self.ui.search.text.trim().is_empty() {
            return;
        }
        let t = self.tokens;
        let x = 16.0;
        let y = TITLE_H + 4.0 + t.control_h() + 4.0;
        let w = (pane - 32.0).max(320.0);
        let row = 48.0;
        let h = if hits.is_empty() {
            48.0
        } else {
            hits.len() as f32 * row
        } + 8.0;
        let r = Rect::new(x, y, w, h);
        ui.fill(
            Rect::new(r.x + 1.0, r.y + 2.0, r.w, r.h),
            8.0,
            Color::BLACK.fade(0.18),
        );
        ui.fill(r, 8.0, t.flyout);
        ui.stroke(r, 8.0, t.card_stroke, 1.0);
        if hits.is_empty() {
            ui.text(
                Rect::new(x + 16.0, y + 4.0, w - 32.0, 44.0),
                "Ничего не найдено",
                Font::BODY,
                t.text2,
                Align::Left,
            );
            return;
        }
        for (i, (label, page)) in hits.iter().enumerate() {
            let item = Rect::new(x + 4.0, y + 4.0 + i as f32 * row, w - 8.0, row);
            let target = Target::SearchHit(i as u8);
            let hover = ui.hover_t(target);
            let fill = if i == 0 && self.ui.hover.is_none() {
                t.subtle_hover
            } else {
                Color::CLEAR.mix(t.subtle_hover, hover)
            };
            ui.fill(item, 4.0, fill);
            ui.glyph(
                Rect::new(item.x + 8.0, item.y, 20.0, item.h),
                info(*page).icon,
                16,
                t.text,
            );
            ui.text(
                Rect::new(item.x + 40.0, item.y + 6.0, item.w - 48.0, 20.0),
                label,
                Font::BODY,
                t.text,
                Align::Left,
            );
            ui.text(
                Rect::new(item.x + 40.0, item.y + 26.0, item.w - 48.0, 16.0),
                &crumb_path(*page),
                Font::CAPTION,
                t.text2,
                Align::Left,
            );
            ui.hit(item, target, HitKind::Press, true);
            if ui.focused(target) {
                ui.ring(item, 4.0);
            }
        }
    }

    fn scrollbar(&self, ui: &mut Ui, view: Rect, doc: f32) {
        if doc <= view.h + 1.0 {
            return;
        }
        let t = self.tokens;
        let track = view.h - 8.0;
        let thumb = (track * view.h / doc).max(32.0);
        let max = doc - view.h;
        let y = view.y + 4.0 + (track - thumb) * (self.ui.scroll / max).clamp(0.0, 1.0);
        let active = self.ui.hover == Some(Target::Thumb)
            || matches!(self.ui.drag, Some(Drag::Thumb { .. }));
        let w = if active { 6.0 } else { 3.0 };
        let r = Rect::new(view.r() - 4.0 - w, y, w, thumb);
        ui.fill(r, w / 2.0, t.text2.fade(if active { 0.8 } else { 0.5 }));
        ui.hit(
            Rect::new(view.r() - 14.0, y, 14.0, thumb),
            Target::Thumb,
            HitKind::Thumb,
            false,
        );
    }

    // ---- ввод ---------------------------------------------------------------

    pub(super) fn dip(&self, px: i32) -> f32 {
        px as f32 * 96.0 / self.dpi as f32
    }

    pub(super) fn max_scroll(&self) -> f32 {
        (self.scene.content_h - self.scene.view.h).max(0.0)
    }

    pub(super) fn scroll_by(&mut self, delta: f32) {
        let next = (self.ui.scroll + delta).clamp(0.0, self.max_scroll());
        if (next - self.ui.scroll).abs() > 0.1 {
            self.ui.scroll = next;
            self.invalidate();
        }
    }

    pub(super) fn mouse_move(&mut self, x: f32, y: f32) {
        match self.ui.drag {
            Some(Drag::Slider {
                row,
                ref mut last_value,
                x0,
                x1,
                min,
                max,
            }) => {
                let ratio = ((x - x0) / (x1 - x0).max(1.0)).clamp(0.0, 1.0);
                let value = min + (ratio * (max - min) as f32).round() as i32;
                if last_value.replace(value) == Some(value) {
                    return;
                }
                self.row_event(row, Event::Set(value));
                return;
            }
            Some(Drag::Thumb {
                start_y,
                start_scroll,
            }) => {
                let view = self.scene.view;
                let doc = self.scene.content_h.max(1.0);
                let track = view.h - 8.0;
                let thumb = (track * view.h / doc).max(32.0);
                let max = self.max_scroll();
                let per = max / (track - thumb).max(1.0);
                self.ui.scroll = (start_scroll + (y - start_y) * per).clamp(0.0, max);
                self.invalidate();
                return;
            }
            Some(Drag::Text(target)) => {
                self.text_click(target, x, true);
                self.invalidate();
                return;
            }
            None => {}
        }
        let over = self.scene.hit(x, y).map(|hit| hit.target);
        if over != self.ui.hover {
            self.ui.hover = over;
            self.invalidate();
        }
    }

    pub(super) fn mouse_leave(&mut self) {
        if self.ui.hover.is_some() && self.ui.drag.is_none() {
            self.ui.hover = None;
            self.invalidate();
        }
    }

    pub(super) fn mouse_down(&mut self, x: f32, y: f32, double: bool) {
        self.ui.focus_visible = false;
        let Some(hit) = self.scene.hit(x, y) else {
            if self.ui.focus.is_some() {
                self.set_focus(None);
            }
            if self.ui.nav_open {
                self.ui.nav_open = false;
                self.invalidate();
            }
            return;
        };
        self.ui.press = Some(hit.target);
        self.ui.hover = Some(hit.target);
        unsafe { SetCapture(self.hwnd) };
        match hit.kind {
            HitKind::Slider { x0, x1, min, max } => {
                if let Target::Slide(row) = hit.target {
                    self.set_focus(Some(hit.target));
                    self.ui.drag = Some(Drag::Slider {
                        row,
                        last_value: None,
                        x0,
                        x1,
                        min,
                        max,
                    });
                    self.mouse_move(x, y);
                }
            }
            HitKind::Thumb => {
                self.ui.drag = Some(Drag::Thumb {
                    start_y: y,
                    start_scroll: self.ui.scroll,
                });
            }
            HitKind::Text => {
                self.set_focus(Some(hit.target));
                if double {
                    if let Some(input) = self.input_mut(hit.target) {
                        input.select_all();
                    }
                } else {
                    let shift = unsafe { GetKeyState(VK_SHIFT as i32) } < 0;
                    self.text_click(hit.target, x, shift);
                    self.ui.drag = Some(Drag::Text(hit.target));
                }
            }
            HitKind::Press => {
                if !matches!(hit.target, Target::Nav(_) | Target::SearchHit(_)) {
                    self.ui.focus = Some(hit.target);
                    self.caret_timer();
                }
            }
            HitKind::Caption => {}
        }
        self.invalidate();
    }

    pub(super) fn mouse_up(&mut self, x: f32, y: f32) {
        if matches!(self.ui.drag, Some(Drag::Slider { .. })) {
            self.mouse_move(x, y);
        }
        let drag = self.ui.drag.take();
        let pressed = self.ui.press.take();
        unsafe { ReleaseCapture() };
        if let Some(Drag::Slider { row, .. }) = drag {
            self.row_event(row, Event::Commit);
            return;
        }
        if drag.is_some() {
            self.invalidate();
            return;
        }
        let over = self.scene.hit(x, y).map(|hit| hit.target);
        if let Some(target) = pressed
            && over == Some(target)
        {
            self.activate(target);
        }
        self.ui.hover = self.scene.hit(x, y).map(|hit| hit.target);
        self.invalidate();
    }

    pub(super) fn lost_capture(&mut self) {
        self.ui.press = None;
        if let Some(Drag::Slider { row, .. }) = self.ui.drag.take() {
            self.row_event(row, Event::Commit);
        }
        self.invalidate();
    }

    pub(super) fn wheel(&mut self, delta: i32) {
        if self.pane(self.dip(self.client().0)).1 {
            return;
        }
        self.scroll_by(-(delta as f32) / 120.0 * 48.0 * 1.5);
        let (x, y) = self.cursor_dip();
        self.ui.hover = self.scene.hit(x, y).map(|hit| hit.target);
    }

    fn cursor_dip(&self) -> (f32, f32) {
        let mut point = POINT::default();
        unsafe {
            GetCursorPos(&mut point);
            ScreenToClient(self.hwnd, &mut point);
        }
        (self.dip(point.x), self.dip(point.y))
    }

    /// Курсор: текстовый над полями ввода.
    pub(super) fn cursor_is_text(&self) -> bool {
        let (x, y) = self.cursor_dip();
        self.scene
            .hit(x, y)
            .is_some_and(|hit| hit.kind == HitKind::Text)
    }

    /// Область перетаскивания окна: строка заголовка вне кнопок.
    pub(super) fn is_caption(&self, x: f32, y: f32) -> bool {
        y < TITLE_H && self.scene.hit(x, y).is_none()
    }

    pub(super) fn set_focus(&mut self, target: Option<Target>) {
        self.ui.focus = target;
        self.ui.caret_on = true;
        self.caret_timer();
        if let Some(target) = target {
            self.reveal(target);
        }
        self.invalidate();
    }

    /// Прокручивает страницу так, чтобы элемент был виден.
    fn reveal(&mut self, target: Target) {
        let Some((_, r)) = self.scene.focus[self.scene.scroll_focus.clone()]
            .iter()
            .find(|(t, _)| *t == target)
            .copied()
        else {
            return;
        };
        let view = self.scene.scroll_view;
        let bottom = view.b() - 12.0;
        if r.y < view.y + 12.0 {
            self.scroll_by(r.y - view.y - 12.0);
        } else if r.b() > bottom {
            self.scroll_by(r.b() - bottom);
        }
    }

    fn input_mut(&mut self, target: Target) -> Option<&mut TextInput> {
        match target {
            Target::Search => Some(&mut self.ui.search),
            Target::Field(field) => Some(self.tools.input_mut(field)),
            _ => None,
        }
    }

    fn is_password(&self, target: Target) -> bool {
        matches!(target, Target::Field(f) if f.password() && !self.ui.reveal.contains(&f))
    }

    fn input(&self, target: Target) -> Option<&TextInput> {
        match target {
            Target::Search => Some(&self.ui.search),
            Target::Field(field) => Some(self.tools.input(field)),
            _ => None,
        }
    }

    /// Ставит каретку под точку `x` поля ввода.
    fn text_click(&mut self, target: Target, x: f32, select: bool) {
        let Some(r) = self.scene.rect_of(target) else {
            return;
        };
        let password = self.is_password(target);
        let Some((shown, scroll)) = self
            .input(target)
            .map(|i| (i.shown(password), i.scroll.get()))
        else {
            return;
        };
        let index16 = self
            .gfx
            .hit_index(&shown, Font::BODY, x - (r.x + 11.0) + scroll);
        let shown_byte = TextInput::byte_at(&shown, index16);
        if let Some(input) = self.input_mut(target) {
            let byte = input.source_byte(password, shown_byte);
            input.move_to(byte, select);
        }
        self.ui.caret_on = true;
    }

    /// Обход клавишей Tab.
    fn tab(&mut self, back: bool) {
        let mut order: Vec<Target> = self.scene.focus.iter().map(|(t, _)| *t).collect();
        if let (Some(search), Some(first_result)) = (
            order.iter().position(|t| *t == Target::Search),
            order.iter().position(|t| matches!(t, Target::SearchHit(_))),
        ) {
            let count = order.len() - first_result;
            order[search + 1..].rotate_right(count);
        }
        if order.is_empty() {
            return;
        }
        let at = self
            .ui
            .focus
            .and_then(|f| order.iter().position(|t| *t == f));
        let next = match at {
            None if back => order.len() - 1,
            None => 0,
            Some(i) if back => (i + order.len() - 1) % order.len(),
            Some(i) => (i + 1) % order.len(),
        };
        self.ui.focus_visible = true;
        let target = order[next];
        if let Some(input) = self.input_mut(target) {
            input.select_all();
        }
        self.set_focus(Some(target));
    }

    /// Соседний пункт навигации стрелками.
    fn nav_step(&mut self, forward: bool) -> bool {
        let Some(Target::Nav(current)) = self.ui.focus else {
            return false;
        };
        let order: Vec<Page> = self
            .scene
            .focus
            .iter()
            .filter_map(|(t, _)| {
                if let Target::Nav(p) = t {
                    Some(*p)
                } else {
                    None
                }
            })
            .collect();
        if let Some(i) = order.iter().position(|p| *p == current) {
            let next = if forward {
                (i + 1).min(order.len() - 1)
            } else {
                i.saturating_sub(1)
            };
            self.ui.focus = Some(Target::Nav(order[next]));
            self.ui.focus_visible = true;
            self.invalidate();
        }
        true
    }

    pub(super) fn key_down(&mut self, vk: u16) -> bool {
        let shift = unsafe { GetKeyState(VK_SHIFT as i32) } < 0;
        let ctrl = unsafe { GetKeyState(VK_CONTROL as i32) } < 0;
        let alt = unsafe { GetKeyState(VK_MENU as i32) } < 0;
        if vk == VK_TAB {
            self.tab(shift);
            return true;
        }
        if alt && vk == VK_LEFT {
            self.activate(Target::Back);
            return true;
        }
        if alt {
            return false;
        }
        if ctrl && vk == u16::from(b'F') {
            if self.pane(self.dip(self.client().0)).0 < PANE_W {
                self.ui.nav_open = true;
            }
            self.ui.search.select_all();
            self.ui.focus_visible = true;
            self.set_focus(Some(Target::Search));
            return true;
        }
        if vk == VK_F5 {
            self.command(Action::Refresh);
            return true;
        }
        let focus = self.ui.focus;
        if matches!(focus, Some(Target::Search | Target::SearchHit(_)))
            && matches!(vk, VK_UP | VK_DOWN)
        {
            let count = self.search_hits().len();
            if count > 0 {
                let next = match (focus, vk) {
                    (Some(Target::SearchHit(i)), VK_DOWN) => {
                        Target::SearchHit((i + 1).min(count as u8 - 1))
                    }
                    (Some(Target::SearchHit(i)), VK_UP) if i > 0 => Target::SearchHit(i - 1),
                    (_, VK_DOWN) => Target::SearchHit(0),
                    _ => Target::Search,
                };
                self.ui.focus_visible = true;
                self.set_focus(Some(next));
                return true;
            }
        }
        // Поля ввода.
        if let Some(target) = focus
            && matches!(target, Target::Search | Target::Field(_))
        {
            if vk == VK_ESCAPE {
                if target == Target::Search {
                    self.ui.search.set("");
                    self.ui.nav_open = false;
                }
                self.set_focus(None);
                return true;
            }
            if vk == VK_RETURN {
                if target == Target::Search {
                    if let Some((_, page)) = self.search_hits().first().copied() {
                        self.open_search(page);
                    }
                } else if let Target::Field(field) = target {
                    self.field_enter(field);
                }
                return true;
            }
            if ctrl && matches!(vk, 0x41 | 0x43 | 0x56 | 0x58) {
                let password = self.is_password(target);
                let Some(input) = self.input_mut(target) else {
                    return true;
                };
                let mut changed = false;
                match vk {
                    0x41 => input.select_all(),
                    0x43 if !password => set_clipboard(input.selected()),
                    0x58 if !password => {
                        set_clipboard(input.selected());
                        changed = input.erase(false, false);
                    }
                    0x56 => {
                        if let Some(text) = clipboard() {
                            input.insert(&text);
                            changed = true;
                        }
                    }
                    _ => {}
                }
                if changed {
                    self.text_changed(target);
                }
                self.ui.caret_on = true;
                self.invalidate();
                return true;
            }
            let Some(input) = self.input_mut(target) else {
                return false;
            };
            match input.key(vk, shift, ctrl) {
                Edit::Changed => {
                    self.text_changed(target);
                    self.ui.caret_on = true;
                    self.invalidate();
                    return true;
                }
                Edit::Moved => {
                    self.ui.caret_on = true;
                    self.invalidate();
                    return true;
                }
                Edit::None => {
                    if matches!(vk, VK_BACK | VK_DELETE) {
                        return true;
                    }
                }
            }
        }
        match vk {
            VK_ESCAPE => {
                if self.ui.nav_open {
                    self.ui.nav_open = false;
                    self.set_focus(Some(Target::NavToggle));
                } else if matches!(focus, Some(Target::SearchHit(_))) {
                    self.ui.search.set("");
                    self.set_focus(Some(Target::Search));
                } else if self.feedback.is_some() {
                    self.feedback = None;
                    self.invalidate();
                }
                true
            }
            VK_RETURN | VK_SPACE => {
                if let Some(target) = focus {
                    self.ui.focus_visible = true;
                    self.activate(target);
                }
                true
            }
            VK_LEFT | VK_RIGHT => {
                let dir = if vk == VK_LEFT { -1 } else { 1 };
                match focus {
                    Some(Target::Slide(row)) => {
                        self.row_event(row, Event::Step(dir * if shift { 1 } else { 5 }));
                        self.invalidate();
                    }
                    Some(Target::Row(row)) => {
                        self.row_event(row, Event::Step(dir));
                        self.invalidate();
                    }
                    _ => {}
                }
                true
            }
            VK_UP | VK_DOWN => {
                if !self.nav_step(vk == VK_DOWN) {
                    self.scroll_by(if vk == VK_UP { -48.0 } else { 48.0 });
                }
                true
            }
            VK_PRIOR | VK_NEXT => {
                let page = self.scene.view.h - 48.0;
                self.scroll_by(if vk == VK_PRIOR { -page } else { page });
                true
            }
            VK_HOME if ctrl || focus.is_none() => {
                self.scroll_by(-self.ui.scroll);
                true
            }
            VK_END if ctrl || focus.is_none() => {
                self.scroll_by(self.max_scroll());
                true
            }
            _ => false,
        }
    }

    pub(super) fn char_input(&mut self, ch: u16) {
        let Some(target) = self.ui.focus else {
            return;
        };
        if ch < 0x20 || ch == 0x7f {
            return;
        }
        let Some(c) = char::from_u32(u32::from(ch)) else {
            return;
        };
        if let Some(input) = self.input_mut(target) {
            input.insert(&c.to_string());
            self.text_changed(target);
            self.ui.caret_on = true;
            self.invalidate();
        }
    }

    fn text_changed(&mut self, target: Target) {
        match target {
            Target::Search => {
                self.ui.hover = None;
            }
            Target::Field(field) if self.tools.input_edited(field) => self.feedback = None,
            _ => {}
        }
    }

    fn open_search(&mut self, page: Page) {
        self.ui.search.set("");
        self.ui.nav_open = false;
        self.set_focus(None);
        self.go(page);
    }

    /// Enter в поле: главное действие формы.
    fn field_enter(&mut self, field: Field) {
        let action = match field {
            Field::Url | Field::Sha => Some(Action::RunTransfer),
            Field::BenchUrl => Some(Action::BenchBefore),
            Field::DnsName | Field::DnsServer => Some(Action::DnsReview),
            Field::Base | Field::Model | Field::Key => Some(Action::AiSave),
            Field::StrategyGoal => Some(Action::GenerateStrategy),
            Field::KsVpnEndpoint => Some(Action::KsSaveVpn),
            Field::DpiListItem => Some(Action::DpiAddInclude),
            Field::TgProxyHost | Field::TgProxyPort | Field::TgProxySecret => {
                Some(Action::TgProxySaveConfig)
            }
            Field::MenuLabel | Field::MenuCommand | Field::MenuIcon | Field::MenuExt => {
                Some(Action::MenuSave)
            }
            _ => None,
        };
        if let Some(action) = action {
            self.command(action);
        }
    }

    /// Переход на страницу с историей для кнопки «Назад».
    pub(super) fn go(&mut self, page: Page) {
        if page == self.page {
            return;
        }
        self.ui.history.push(self.page);
        if self.ui.history.len() > 32 {
            self.ui.history.remove(0);
        }
        self.navigate(page);
    }

    /// Нажатие на элемент сцены.
    pub(super) fn activate(&mut self, target: Target) {
        if matches!(
            target,
            Target::Undo(_) | Target::UndoAll | Target::LedgerPage(_)
        ) && (self.page != Page::Overview || self.scene.ledger != self.ledger())
        {
            // До следующего WM_PAINT индекс может указывать на другую операцию.
            self.feedback = Some((true, "Журнал обновился. Выберите изменение ещё раз.".into()));
            self.invalidate();
            return;
        }
        match target {
            Target::Nav(page) => {
                self.ui.nav_open = false;
                self.go(page);
                self.ui.focus = Some(Target::Nav(page));
            }
            Target::Go(page) => self.go(page),
            Target::Back => {
                if let Some(page) = self.ui.history.pop() {
                    self.navigate(page);
                }
            }
            Target::NavToggle => {
                self.ui.nav_open = !self.ui.nav_open;
                if self.ui.nav_open {
                    self.set_focus(Some(Target::Search));
                } else {
                    self.set_focus(Some(Target::NavToggle));
                }
            }
            Target::Search | Target::Field(_) => self.set_focus(Some(target)),
            Target::SearchHit(i) => {
                if let Some((_, page)) = self.search_hits().get(usize::from(i)).copied() {
                    self.open_search(page);
                }
            }
            Target::Act(action) => self.command(action),
            Target::Row(row) => self.row_event(row, Event::Activate),
            Target::Slide(_) | Target::Thumb => {}
            Target::WinMin => unsafe {
                PostMessageW(self.hwnd, WM_SYSCOMMAND, SC_MINIMIZE as WPARAM, 0);
            },
            Target::WinMax => unsafe {
                let cmd = if self.maximized {
                    SC_RESTORE
                } else {
                    SC_MAXIMIZE
                };
                PostMessageW(self.hwnd, WM_SYSCOMMAND, cmd as WPARAM, 0);
            },
            Target::WinClose => unsafe {
                PostMessageW(self.hwnd, WM_CLOSE, 0, 0);
            },
            Target::Reveal(field) => {
                if !self.ui.reveal.remove(&field) {
                    self.ui.reveal.insert(field);
                }
            }
            Target::Expand(id, default_open) => {
                let open = self.ui.expanded.get(&id).copied().unwrap_or(default_open);
                self.ui.expanded.insert(id, !open);
            }
            Target::Style(op) => self.style_op(op),
            Target::LedgerPage(i) => {
                if let Some(entry) = self.ledger().get(i) {
                    self.go(entry.page);
                }
            }
            Target::Undo(i) => self.ledger_undo(i),
            Target::Redo(i) => self.ledger_redo(i),
            Target::UndoAll => self.ledger_undo_all(),
            Target::Dismiss => self.feedback = None,
            Target::CmdEdit(i) | Target::CmdDelete(i) => {
                self.menu_selected = Some(usize::from(i));
                let action = if matches!(target, Target::CmdEdit(_)) {
                    Action::MenuEdit
                } else {
                    Action::MenuDelete
                };
                self.command(action);
            }
            Target::CatEntry(i) => {
                let i = usize::from(i);
                if i != self.catalogue_index {
                    self.catalogue_index = i;
                    self.installed = None;
                    self.inventory_detail = None;
                }
            }
            Target::CatBatch(i) => {
                let key = (self.catalogue_group, usize::from(i));
                if !self.batch_selected.remove(&key) {
                    self.batch_selected.insert(key);
                }
            }
            Target::CustomEntry(i) => {
                self.tools.custom_selected = usize::from(i);
            }
            Target::MenuOpt(i) => self.toggle_menu_option(i),
            Target::DnsOpen(i) => {
                if let Some((domain, ip)) = self.tools.takt_dns_rules.get(usize::from(i)).cloned() {
                    self.tools.set(Field::DnsName, &domain);
                    self.tools.set(Field::DnsServer, &ip.to_string());
                    if let Err(error) = self.command_tools(Action::DnsReview) {
                        self.report(Err(error), "");
                    }
                }
            }
            Target::KsService(i) => {
                if let Err(error) = self.toggle_ks_service(usize::from(i)) {
                    self.report(Err(error), "");
                }
            }
            Target::VpnSelect(i) => {
                if let Err(error) = self.vpn_select_profile(usize::from(i)) {
                    self.report(Err(error), "");
                }
            }
            Target::VpnDelete(i) => {
                if let Err(error) = self.vpn_delete_profile(usize::from(i)) {
                    self.report(Err(error), "");
                }
            }
            Target::VpnPing(i) => {
                if let Err(error) = self.vpn_ping_profile(usize::from(i)) {
                    self.report(Err(error), "");
                }
            }
            Target::ClaudeSwitch(i) => {
                if let Err(error) = self.claude_toggle_switch(usize::from(i)) {
                    self.report(Err(error), "");
                }
            }
            Target::RestartService(i) => {
                if let Err(error) = self.claude_restart_service(usize::from(i)) {
                    self.report(Err(error), "");
                }
            }
            Target::AiEnvTab(tab) => {
                self.tools.set_ai_env_tab(tab);
            }
            Target::AiServicePick(idx) => {
                let keys = self.tools.ai_services.all_service_keys();
                if let Some(key) = keys.get(usize::from(idx)).cloned() {
                    self.tools.select_ai_service(key);
                }
            }
        }
        self.invalidate();
    }

    /// Точка для всплывающего меню под элементом, в экранных координатах.
    pub(super) fn anchor(&self, target: Target) -> (i32, i32) {
        let r = self.scene.rect_of(target).unwrap_or_default();
        let scale = self.dpi as f32 / 96.0;
        let mut point = POINT {
            x: (r.x * scale) as i32,
            y: ((r.b() + 2.0) * scale) as i32,
        };
        unsafe { ClientToScreen(self.hwnd, &mut point) };
        (point.x, point.y)
    }

    pub(super) fn client(&self) -> (i32, i32) {
        let mut rect = RECT::default();
        unsafe { GetClientRect(self.hwnd, &mut rect) };
        (rect.right, rect.bottom)
    }
}

fn nav_item(
    ui: &mut Ui,
    r: Rect,
    label: &str,
    glyph: char,
    page: Page,
    selected: bool,
    wide: bool,
) {
    let t = ui.t;
    let target = Target::Nav(page);
    let hover = ui.hover_t(target);
    let fill = if ui.pressed(target) {
        t.subtle_press
    } else if selected {
        t.subtle_hover.mix(t.subtle_hover.fade(1.4), hover)
    } else {
        Color::CLEAR.mix(t.subtle_hover, hover)
    };
    let item = if wide {
        r
    } else {
        Rect::new(r.x, r.y, 40.0, r.h)
    };
    ui.fill(item, 4.0, fill);
    if selected {
        ui.fill(Rect::new(item.x, item.cy() - 8.0, 3.0, 16.0), 1.5, t.accent);
    }
    ui.glyph(
        Rect::new(item.x + 12.0, item.y, 16.0, item.h),
        glyph,
        16,
        t.text,
    );
    if wide {
        ui.text(
            Rect::new(item.x + 44.0, item.y, item.w - 52.0, item.h),
            label,
            Font::BODY,
            t.text,
            Align::Left,
        );
    }
    ui.hit(item, target, HitKind::Press, true);
    if ui.focused(target) {
        ui.ring(item, 4.0);
    }
}

/// Знак Такта: скруглённый квадрат цвета акцента с тремя столбиками.
pub(super) fn mark(ui: &mut Ui, r: Rect, fill: Color, ink: Color) {
    let s = r.w / 16.0;
    ui.fill(r, 3.0 * s, fill);
    for (i, h) in [5.0, 9.0, 7.0].into_iter().enumerate() {
        let x = r.x + (4.0 + i as f32 * 3.0) * s;
        let b = r.y + 12.0 * s;
        ui.fill(Rect::new(x, b - h * s, 2.0 * s, h * s), s, ink);
    }
}

pub(super) fn clipboard() -> Option<String> {
    unsafe {
        if OpenClipboard(null_mut()) == 0 {
            return None;
        }
        let handle = GetClipboardData(CF_UNICODETEXT);
        let mut text = None;
        if !handle.is_null() {
            let data = GlobalLock(handle) as *const u16;
            if !data.is_null() {
                let mut len = 0;
                while *data.add(len) != 0 && len < 65_536 {
                    len += 1;
                }
                text = Some(String::from_utf16_lossy(std::slice::from_raw_parts(
                    data, len,
                )));
                GlobalUnlock(handle);
            }
        }
        CloseClipboard();
        text
    }
}

pub(super) fn set_clipboard(text: &str) {
    if text.is_empty() {
        return;
    }
    let data: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();
    unsafe {
        if OpenClipboard(null_mut()) == 0 {
            return;
        }
        EmptyClipboard();
        let memory = GlobalAlloc(GMEM_MOVEABLE, data.len() * 2);
        if !memory.is_null() {
            let target = GlobalLock(memory) as *mut u16;
            if !target.is_null() {
                std::ptr::copy_nonoverlapping(data.as_ptr(), target, data.len());
                GlobalUnlock(memory);
                SetClipboardData(CF_UNICODETEXT, memory);
            }
        }
        CloseClipboard();
    }
}
