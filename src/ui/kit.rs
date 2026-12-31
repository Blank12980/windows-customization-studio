//! Элементы интерфейса Fluent 2 в непосредственном режиме.
//!
//! Каждый кадр страница заново описывает себя: элементы добавляют команды
//! отрисовки и области нажатия в сцену. Наведение, нажатие, фокус и прокрутка
//! хранятся в `UiState`, поэтому сцену можно перестраивать сколько угодно.

use super::gfx::{Align, Color, Font, Gfx, Item, Rect};
use super::rows::{Kind, Row};
use super::theme::{Accent, Corners, Density, Material, Motion, NavMode, ThemeMode, Tokens};
use super::work::Field;
use super::{Action, Page};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::ops::{Range, RangeInclusive};
use std::time::Instant;

/// Значки Segoe Fluent Icons.
pub(super) mod icon {
    pub const MENU: char = '\u{E700}';
    pub const BACK: char = '\u{E72B}';
    pub const HOME: char = '\u{E80F}';
    pub const SYSTEM: char = '\u{E770}';
    pub const SHELL: char = '\u{E8A9}';
    pub const NETWORK: char = '\u{E968}';
    pub const AI: char = '\u{E99A}';
    pub const APPS: char = '\u{E71D}';
    pub const BRUSH: char = '\u{E771}';
    pub const SEARCH: char = '\u{E721}';
    pub const CHEVRON_RIGHT: char = '\u{E76C}';
    pub const CHEVRON_DOWN: char = '\u{E70D}';
    pub const CHEVRON_UP: char = '\u{E70E}';
    pub const CHECK: char = '\u{E73E}';
    pub const CLOSE: char = '\u{E711}';
    pub const INFO: char = '\u{E946}';
    pub const WARNING: char = '\u{E7BA}';
    pub const ERROR: char = '\u{E783}';
    pub const OPEN: char = '\u{E8A7}';
    pub const UNDO: char = '\u{E7A7}';
    pub const REFRESH: char = '\u{E72C}';
    pub const DELETE: char = '\u{E74D}';
    pub const ADD: char = '\u{E710}';
    pub const EDIT: char = '\u{E70F}';
    pub const FOLDER: char = '\u{E8B7}';
    pub const DOWNLOAD: char = '\u{E896}';
    pub const PLAY: char = '\u{E768}';
    pub const PAUSE: char = '\u{E769}';
    pub const STOP: char = '\u{E71A}';
    pub const SHIELD: char = '\u{EA18}';
    pub const LOCK: char = '\u{E72E}';
    pub const VIEW: char = '\u{E890}';
    pub const EXPLORER: char = '\u{EC50}';
    pub const TASKBAR: char = '\u{E90E}';
    pub const MOUSE: char = '\u{E962}';
    pub const FONT: char = '\u{E8D2}';
    pub const DISPLAY: char = '\u{E7F4}';
    pub const TRAY: char = '\u{E7E7}';
    pub const LIST: char = '\u{EA37}';
    pub const DRIVE: char = '\u{EDA2}';
    pub const POWER: char = '\u{E7E8}';
    pub const TUNE: char = '\u{E9E9}';
    pub const DIAG: char = '\u{E9D9}';
    pub const GLOBE: char = '\u{E774}';
    pub const LINK: char = '\u{E71B}';
    pub const KEY: char = '\u{E8D7}';
    pub const FILTER: char = '\u{E71C}';
    pub const IMAGE: char = '\u{EB9F}';
    pub const COLOR: char = '\u{E790}';
    pub const HISTORY: char = '\u{E81C}';
    pub const SAVE: char = '\u{E74E}';
    pub const COPY: char = '\u{E8C8}';
    pub const GAME: char = '\u{E7FC}';
    pub const BACKGROUND: char = '\u{E91B}';
    pub const WIN_MIN: char = '\u{E921}';
    pub const WIN_MAX: char = '\u{E922}';
    pub const WIN_RESTORE: char = '\u{E923}';
    pub const WIN_CLOSE: char = '\u{E8BB}';
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum StyleOp {
    Theme(ThemeMode),
    Material(Material),
    Accent(Accent),
    Custom,
    Corners(Corners),
    Density(Density),
    Nav(NavMode),
    Motion(Motion),
    Reset,
}

/// Что делает нажатие на элемент.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Target {
    /// Пункт навигации.
    Nav(Page),
    /// Ссылка на страницу: карточка раздела, хлебные крошки, «Где настроить».
    Go(Page),
    Back,
    NavToggle,
    Search,
    SearchHit(u8),
    Act(Action),
    /// Строка списка параметров: переключатель, список, цвет, кнопка.
    Row(u32),
    /// Ползунок строки списка параметров.
    Slide(u32),
    Field(Field),
    Reveal(Field),
    /// Шапка раскрывающейся группы и её состояние по умолчанию.
    Expand(u32, bool),
    Style(StyleOp),
    LedgerPage(usize),
    Undo(usize),
    Redo(usize),
    UndoAll,
    Dismiss,
    CmdEdit(u16),
    CmdDelete(u16),
    CatEntry(u16),
    CatBatch(u16),
    CustomEntry(u16),
    DnsOpen(u16),
    KsService(u8),
    VpnSelect(u16),
    VpnDelete(u16),
    VpnPing(u16),
    ClaudeSwitch(u8),
    RestartService(u8),
    AiEnvTab(u8),
    AiServicePick(u16),
    /// Флажок параметра команды в редакторе меню.
    MenuOpt(u8),
    Thumb,
    WinMin,
    WinMax,
    WinClose,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum HitKind {
    Press,
    Slider {
        x0: f32,
        x1: f32,
        min: i32,
        max: i32,
    },
    Text,
    Thumb,
    Caption,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Hit {
    pub r: Rect,
    pub target: Target,
    pub kind: HitKind,
}

#[derive(Default)]
pub(super) struct Scene {
    pub items: Vec<Item>,
    pub ledger: Vec<super::ledger::Entry>,
    pub hits: Vec<Hit>,
    /// Порядок обхода клавишей Tab и полные (не обрезанные) границы.
    pub focus: Vec<(Target, Rect)>,
    pub scroll_focus: Range<usize>,
    pub scroll_view: Rect,
    pub content_h: f32,
    pub view: Rect,
    pub title_h: f32,
    /// Прямоугольник кнопки «Развернуть» для Snap Layouts (`HTMAXBUTTON`).
    pub max_btn: Rect,
}

impl Scene {
    pub fn hit(&self, x: f32, y: f32) -> Option<Hit> {
        self.hits
            .iter()
            .rev()
            .find(|hit| hit.r.contains(x, y))
            .copied()
    }

    pub fn rect_of(&self, target: Target) -> Option<Rect> {
        self.focus
            .iter()
            .find(|(t, _)| *t == target)
            .map(|(_, r)| *r)
            .or_else(|| self.hits.iter().find(|h| h.target == target).map(|h| h.r))
    }
}

/// Однострочное поле ввода: текст, каретка и выделение (индексы в байтах UTF-8).
#[derive(Clone, Debug, Default)]
pub(super) struct TextInput {
    pub text: String,
    pub caret: usize,
    pub anchor: usize,
    pub scroll: Cell<f32>,
}

pub(super) enum Edit {
    Changed,
    Moved,
    None,
}

impl TextInput {
    pub fn set(&mut self, value: &str) {
        self.text = value.replace(['\r', '\n'], " ");
        self.caret = self.text.len();
        self.anchor = self.caret;
        self.scroll.set(0.0);
    }

    pub fn range(&self) -> (usize, usize) {
        (self.caret.min(self.anchor), self.caret.max(self.anchor))
    }

    pub fn selected(&self) -> &str {
        let (a, b) = self.range();
        &self.text[a..b]
    }

    pub fn select_all(&mut self) {
        self.anchor = 0;
        self.caret = self.text.len();
    }

    pub fn insert(&mut self, value: &str) {
        let clean: String = value
            .chars()
            .map(|c| {
                if c == '\r' || c == '\n' || c == '\t' {
                    ' '
                } else {
                    c
                }
            })
            .filter(|c| !c.is_control())
            .collect();
        let (a, b) = self.range();
        let room =
            2048usize.saturating_sub(self.text.chars().count() - self.text[a..b].chars().count());
        let clean: String = clean.chars().take(room).collect();
        self.text.replace_range(a..b, &clean);
        self.caret = a + clean.len();
        self.anchor = self.caret;
    }

    fn prev(&self, from: usize, word: bool) -> usize {
        let head = &self.text[..from];
        if !word {
            return head.char_indices().next_back().map_or(0, |(i, _)| i);
        }
        let mut chars = head.char_indices().rev().peekable();
        while chars.peek().is_some_and(|(_, c)| c.is_whitespace()) {
            chars.next();
        }
        let mut at = 0;
        for (i, c) in chars {
            if c.is_whitespace() {
                break;
            }
            at = i;
        }
        at
    }

    fn next(&self, from: usize, word: bool) -> usize {
        let tail = &self.text[from..];
        if !word {
            return tail.chars().next().map_or(from, |c| from + c.len_utf8());
        }
        let mut seen_word = false;
        for (i, c) in tail.char_indices() {
            if c.is_whitespace() {
                if seen_word {
                    return from + i;
                }
            } else {
                seen_word = true;
            }
        }
        self.text.len()
    }

    pub fn move_to(&mut self, pos: usize, select: bool) {
        self.caret = pos.min(self.text.len());
        if !select {
            self.anchor = self.caret;
        }
    }

    pub fn erase(&mut self, forward: bool, word: bool) -> bool {
        let (a, b) = self.range();
        if a != b {
            self.text.replace_range(a..b, "");
            self.caret = a;
        } else if forward {
            let end = self.next(self.caret, word);
            if end == self.caret {
                return false;
            }
            self.text.replace_range(self.caret..end, "");
        } else {
            let start = self.prev(self.caret, word);
            if start == self.caret {
                return false;
            }
            self.text.replace_range(start..self.caret, "");
            self.caret = start;
        }
        self.anchor = self.caret;
        true
    }

    /// Клавиши редактирования. Буфер обмена и символы обрабатывает окно.
    pub fn key(&mut self, vk: u16, shift: bool, ctrl: bool) -> Edit {
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::*;
        match vk {
            VK_LEFT => {
                let (a, _) = self.range();
                let pos = if !shift && a != self.caret.max(self.anchor) && !ctrl {
                    a
                } else {
                    self.prev(self.caret, ctrl)
                };
                self.move_to(pos, shift);
                Edit::Moved
            }
            VK_RIGHT => {
                let (_, b) = self.range();
                let pos = if !shift && b != self.caret.min(self.anchor) && !ctrl {
                    b
                } else {
                    self.next(self.caret, ctrl)
                };
                self.move_to(pos, shift);
                Edit::Moved
            }
            VK_HOME => {
                self.move_to(0, shift);
                Edit::Moved
            }
            VK_END => {
                self.move_to(self.text.len(), shift);
                Edit::Moved
            }
            VK_BACK => {
                if self.erase(false, ctrl) {
                    Edit::Changed
                } else {
                    Edit::None
                }
            }
            VK_DELETE => {
                if self.erase(true, ctrl) {
                    Edit::Changed
                } else {
                    Edit::None
                }
            }
            _ => Edit::None,
        }
    }

    /// Индекс UTF-16 для байтового индекса.
    pub fn utf16_at(text: &str, byte: usize) -> usize {
        text[..byte.min(text.len())].encode_utf16().count()
    }

    /// Байтовый индекс для индекса UTF-16.
    pub fn byte_at(text: &str, utf16: usize) -> usize {
        let mut count = 0;
        for (i, c) in text.char_indices() {
            if count >= utf16 {
                return i;
            }
            count += c.len_utf16();
        }
        text.len()
    }

    /// Текст для отрисовки (пароль показывается точками).
    pub fn shown(&self, password: bool) -> String {
        if password {
            "•".repeat(self.text.chars().count())
        } else {
            self.text.clone()
        }
    }

    /// Байтовый индекс в отображаемом тексте (у пароля символы другой длины).
    pub fn shown_index(&self, password: bool, byte: usize) -> usize {
        if password {
            self.text[..byte.min(self.text.len())].chars().count() * '•'.len_utf8()
        } else {
            byte
        }
    }

    pub fn source_byte(&self, password: bool, shown_byte: usize) -> usize {
        if password {
            let chars = shown_byte / '•'.len_utf8();
            self.text
                .char_indices()
                .nth(chars)
                .map_or(self.text.len(), |(i, _)| i)
        } else {
            shown_byte.min(self.text.len())
        }
    }
}

struct Track {
    from: f32,
    to: f32,
    start: Instant,
    ms: f32,
}

/// Плавные переходы: смена цвета при наведении и ход бегунков.
#[derive(Default)]
pub(super) struct Anim {
    tracks: RefCell<HashMap<(Target, u8), Track>>,
    live: Cell<bool>,
}

impl Anim {
    /// Текущее значение величины, которая движется к `to` за `ms` миллисекунд.
    pub fn value(&self, key: (Target, u8), to: f32, ms: f32, enabled: bool) -> f32 {
        let now = Instant::now();
        let mut tracks = self.tracks.borrow_mut();
        let Some(track) = tracks.get_mut(&key) else {
            tracks.insert(
                key,
                Track {
                    from: to,
                    to,
                    start: now,
                    ms,
                },
            );
            return to;
        };
        if track.from == to && track.to == to {
            return to;
        }
        if !enabled || (track.to - to).abs() > f32::EPSILON {
            *track = Track {
                from: if enabled { Self::at(track, now) } else { to },
                to,
                start: now,
                ms,
            };
        }
        let value = Self::at(track, now);
        if (value - track.to).abs() > 0.001 {
            self.live.set(true);
            value
        } else {
            track.from = track.to;
            track.to
        }
    }

    fn at(track: &Track, now: Instant) -> f32 {
        let t =
            (now.duration_since(track.start).as_secs_f32() * 1000.0 / track.ms.max(1.0)).min(1.0);
        // Для cubic-bezier(0, 0, 0, 1) координата времени равна u³.
        let u = t.cbrt();
        let eased = u * u * (3.0 - 2.0 * u);
        track.from + (track.to - track.from) * eased
    }

    /// Запрашивает следующий кадр: нужен, если хоть что-то ещё движется.
    pub fn take_live(&self) -> bool {
        self.live.replace(false)
    }

    pub fn mark_live(&self) {
        self.live.set(true);
    }
}

pub(super) enum Drag {
    Slider {
        row: u32,
        last_value: Option<i32>,
        x0: f32,
        x1: f32,
        min: i32,
        max: i32,
    },
    Thumb {
        start_y: f32,
        start_scroll: f32,
    },
    Text(Target),
}

pub(super) struct UiState {
    pub hover: Option<Target>,
    pub press: Option<Target>,
    pub focus: Option<Target>,
    pub focus_visible: bool,
    pub scroll: f32,
    pub expanded: HashMap<u32, bool>,
    pub search: TextInput,
    pub nav_open: bool,
    pub history: Vec<Page>,
    pub caret_on: bool,
    pub drag: Option<Drag>,
    pub reveal: HashSet<Field>,
    pub anim: Anim,
    pub started: Instant,
}

impl Default for UiState {
    fn default() -> Self {
        Self {
            hover: None,
            press: None,
            focus: None,
            focus_visible: false,
            scroll: 0.0,
            expanded: HashMap::new(),
            search: TextInput::default(),
            nav_open: false,
            history: Vec::new(),
            caret_on: true,
            drag: None,
            reveal: HashSet::new(),
            anim: Anim::default(),
            started: Instant::now(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Btn {
    Standard,
    Accent,
    Subtle,
}

/// Элемент управления в правой части карточки параметра.
pub(super) enum Ctl {
    None,
    Toggle(bool, Target),
    Combo(String, Target),
    Slider {
        value: i32,
        min: i32,
        max: i32,
        unit: &'static str,
        id: u32,
    },
    Button(String, Target, Btn),
    Buttons(Vec<(String, Target, Btn, bool)>),
    Swatch(u32, Target),
    /// Вся карточка ведёт на страницу; справа шеврон.
    Link(Target),
    Value(String),
}

/// Карточка параметра.
pub(super) struct Setting {
    pub icon: Option<char>,
    pub title: String,
    pub desc: String,
    pub enabled: bool,
    pub ctl: Ctl,
    /// Отметка «изменено»: что было до черновика.
    pub was: Option<String>,
}

impl Setting {
    pub fn new(title: impl Into<String>, desc: impl Into<String>, ctl: Ctl) -> Self {
        Self {
            icon: None,
            title: title.into(),
            desc: desc.into(),
            enabled: true,
            ctl,
            was: None,
        }
    }

    pub fn icon(mut self, glyph: char) -> Self {
        self.icon = Some(glyph);
        self
    }

    pub fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    pub fn was(mut self, was: Option<String>) -> Self {
        self.was = was;
        self
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Severity {
    Info,
    Success,
    Warning,
    Error,
}

pub(super) struct Ui<'a> {
    pub t: Tokens,
    pub g: &'a Gfx,
    pub s: &'a UiState,
    pub scene: Scene,
    clip: Rect,
    pub x: f32,
    pub y: f32,
    pub w: f32,
}

impl<'a> Ui<'a> {
    pub fn new(t: Tokens, g: &'a Gfx, s: &'a UiState, full: Rect) -> Self {
        Self {
            t,
            g,
            s,
            scene: Scene::default(),
            clip: full,
            x: 0.0,
            y: 0.0,
            w: full.w,
        }
    }

    // ---- примитивы ----------------------------------------------------------

    fn visible(&self, r: Rect) -> bool {
        !r.intersect(self.clip).is_empty()
    }

    pub fn fill(&mut self, r: Rect, radius: f32, color: Color) {
        if color.a <= 0.0 || !self.visible(r) {
            return;
        }
        self.scene.items.push(Item::Fill { r, radius, color });
    }

    pub fn stroke(&mut self, r: Rect, radius: f32, color: Color, width: f32) {
        if color.a <= 0.0 || !self.visible(r) {
            return;
        }
        self.scene.items.push(Item::Stroke {
            r,
            radius,
            color,
            width,
        });
    }

    pub fn hline(&mut self, x: f32, y: f32, w: f32, color: Color) {
        self.fill(Rect::new(x, y, w, 1.0), 0.0, color);
    }

    pub fn text(&mut self, r: Rect, text: &str, font: Font, color: Color, align: Align) {
        if text.is_empty() || color.a <= 0.0 || !self.visible(r) {
            return;
        }
        self.scene.items.push(Item::Text {
            r,
            text: text.to_owned(),
            font,
            color,
            align,
            wrap: false,
        });
    }

    /// Переносимый текст; возвращает высоту.
    pub fn para(&mut self, x: f32, y: f32, w: f32, text: &str, font: Font, color: Color) -> f32 {
        if text.is_empty() {
            return 0.0;
        }
        let m = self.g.measure(text, font, true, w);
        let h = (m.lines.max(1) as f32 * font.line()).max(m.h);
        if !self.visible(Rect::new(x, y, w, h)) {
            return h;
        }
        self.scene.items.push(Item::Text {
            r: Rect::new(x, y, w, h),
            text: text.to_owned(),
            font,
            color,
            align: Align::Left,
            wrap: true,
        });
        h
    }

    pub fn para_h(&self, w: f32, text: &str, font: Font) -> f32 {
        if text.is_empty() {
            return 0.0;
        }
        let m = self.g.measure(text, font, true, w);
        (m.lines.max(1) as f32 * font.line()).max(m.h)
    }

    pub fn glyph(&mut self, r: Rect, glyph: char, size: u16, color: Color) {
        if !self.visible(r) {
            return;
        }
        self.text(
            r,
            &glyph.to_string(),
            Font::icon(size),
            color,
            Align::Center,
        );
    }

    pub fn text_w(&self, text: &str, font: Font) -> f32 {
        self.g.measure(text, font, false, 0.0).w
    }

    pub fn push_clip(&mut self, r: Rect) -> Rect {
        let previous = self.clip;
        self.clip = r.intersect(previous);
        self.scene.items.push(Item::Clip(self.clip));
        previous
    }

    pub fn pop_clip(&mut self, previous: Rect) {
        self.clip = previous;
        self.scene.items.push(Item::Unclip);
    }

    pub fn hit(&mut self, r: Rect, target: Target, kind: HitKind, focusable: bool) {
        if focusable {
            self.scene.focus.push((target, r));
        } else if !matches!(kind, HitKind::Thumb | HitKind::Caption) {
            return;
        }
        let visible = r.intersect(self.clip);
        if !visible.is_empty() {
            self.scene.hits.push(Hit {
                r: visible,
                target,
                kind,
            });
        }
    }

    // ---- состояние ----------------------------------------------------------

    pub fn hovered(&self, target: Target) -> bool {
        self.s.hover == Some(target)
    }

    pub fn pressed(&self, target: Target) -> bool {
        self.s.press == Some(target) && self.s.hover == Some(target)
    }

    pub fn focused(&self, target: Target) -> bool {
        self.s.focus == Some(target) && self.s.focus_visible
    }

    /// Плавное наведение: 0 — нет, 1 — курсор над элементом.
    pub fn hover_t(&self, target: Target) -> f32 {
        let to = if self.hovered(target) { 1.0 } else { 0.0 };
        self.s.anim.value((target, 0), to, 83.0, self.t.motion_fade)
    }

    pub fn ring(&mut self, r: Rect, radius: f32) {
        self.stroke(r.inset(-3.0, -3.0), radius + 3.0, self.t.text, 2.0);
        self.stroke(r.inset(-1.0, -1.0), radius + 1.0, self.t.focus_inner, 1.0);
    }

    /// Заливка и обводка элемента управления с более тёмным нижним краем.
    fn control_box(&mut self, r: Rect, fill: Color) {
        self.fill(r, 4.0, fill);
        self.stroke(r, 4.0, self.t.ctrl_stroke, 1.0);
        self.fill(
            Rect::new(r.x + 3.0, r.b() - 1.0, r.w - 6.0, 1.0),
            0.0,
            self.t.ctrl_stroke_bottom,
        );
    }

    // ---- кнопки ---------------------------------------------------------------

    /// Разбирает подпись: «… ▾» — выпадающая, «… ↗» — внешняя ссылка.
    fn label_parts(label: &str) -> (&str, Option<char>) {
        if let Some(head) = label.strip_suffix('▾') {
            (head.trim_end(), Some(icon::CHEVRON_DOWN))
        } else if let Some(head) = label.strip_suffix('↗') {
            (head.trim_end(), Some(icon::OPEN))
        } else {
            (label, None)
        }
    }

    pub fn button_w(&self, label: &str, glyph: Option<char>) -> f32 {
        let (text, trail) = Self::label_parts(label);
        let mut w = self.text_w(text, Font::BODY) + 24.0;
        if glyph.is_some() {
            w += if text.is_empty() { 8.0 } else { 24.0 };
        }
        if trail.is_some() {
            w += 20.0;
        }
        w.max(if text.is_empty() { 32.0 } else { 64.0 }).ceil()
    }

    pub fn button(
        &mut self,
        r: Rect,
        label: &str,
        glyph: Option<char>,
        target: Target,
        kind: Btn,
        enabled: bool,
    ) {
        let t = self.t;
        let hover = self.hover_t(target);
        let press = self.pressed(target);
        let (text, trail) = Self::label_parts(label);
        let ink = match kind {
            Btn::Accent if !enabled => t.on_accent_disabled,
            Btn::Accent => t.on_accent,
            _ if !enabled => t.text3,
            _ if press => t.text2,
            _ => t.text,
        };
        match kind {
            Btn::Standard => {
                let fill = if !enabled {
                    t.ctrl_disabled
                } else if press {
                    t.ctrl_press
                } else {
                    t.ctrl.mix(t.ctrl_hover, hover)
                };
                self.control_box(r, fill);
            }
            Btn::Accent => {
                let fill = if !enabled {
                    t.accent_disabled
                } else if press {
                    t.accent_press
                } else {
                    t.accent.mix(t.accent_hover, hover)
                };
                self.fill(r, 4.0, fill);
                if enabled {
                    self.fill(
                        Rect::new(r.x + 3.0, r.b() - 1.0, r.w - 6.0, 1.0),
                        0.0,
                        Color::BLACK.fade(0.14),
                    );
                }
            }
            Btn::Subtle => {
                let fill = if !enabled {
                    Color::CLEAR
                } else if press {
                    t.subtle_press
                } else {
                    Color::CLEAR.mix(t.subtle_hover, hover)
                };
                self.fill(r, 4.0, fill);
            }
        }
        let tw = if text.is_empty() {
            0.0
        } else {
            self.text_w(text, Font::BODY)
        };
        let total = tw
            + glyph.map_or(0.0, |_| if text.is_empty() { 16.0 } else { 24.0 })
            + trail.map_or(0.0, |_| 20.0);
        let mut x = (r.cx() - total / 2.0).max(r.x + 8.0);
        if let Some(g) = glyph {
            self.glyph(Rect::new(x, r.y, 16.0, r.h), g, 16, ink);
            x += if text.is_empty() { 16.0 } else { 24.0 };
        }
        if !text.is_empty() {
            let room = (r.r() - 8.0 - trail.map_or(0.0, |_| 20.0) - x).max(0.0);
            self.text(
                Rect::new(x, r.y, room.min(tw + 1.0), r.h),
                text,
                Font::BODY,
                ink,
                Align::Left,
            );
            x += tw.min(room);
        }
        if let Some(g) = trail {
            self.glyph(
                Rect::new(x + 8.0, r.y, 12.0, r.h),
                g,
                12,
                if enabled { t.text2 } else { t.text3 },
            );
        }
        self.hit(r, target, HitKind::Press, enabled);
        if enabled && self.focused(target) {
            self.ring(r, 4.0);
        }
    }

    /// Кнопка по ширине подписи; возвращает ширину.
    pub fn button_at(
        &mut self,
        (x, y): (f32, f32),
        label: &str,
        glyph: Option<char>,
        target: Target,
        kind: Btn,
        enabled: bool,
    ) -> f32 {
        let w = self.button_w(label, glyph);
        let h = self.t.control_h();
        self.button(Rect::new(x, y, w, h), label, glyph, target, kind, enabled);
        w
    }

    /// Ряд кнопок с переносом; возвращает высоту ряда.
    pub fn buttons(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        items: &[(String, Option<char>, Target, Btn, bool)],
    ) -> f32 {
        let h = self.t.control_h();
        let (mut cx, mut cy) = (x, y);
        for (label, glyph, target, kind, enabled) in items {
            let bw = self.button_w(label, *glyph);
            if cx > x && cx + bw > x + w {
                cx = x;
                cy += h + 8.0;
            }
            self.button(
                Rect::new(cx, cy, bw, h),
                label,
                *glyph,
                *target,
                *kind,
                *enabled,
            );
            cx += bw + 8.0;
        }
        cy + h - y
    }

    // ---- элементы управления ------------------------------------------------

    pub fn toggle_w(&self) -> f32 {
        self.text_w("Откл.", Font::BODY)
            .max(self.text_w("Вкл.", Font::BODY))
            + 12.0
            + 40.0
    }

    /// Переключатель с подписью «Вкл.» / «Откл.» слева, выровненный по правому краю.
    pub fn toggle(&mut self, right: f32, cy: f32, on: bool, target: Target, enabled: bool) -> Rect {
        let t = self.t;
        let w = self.toggle_w();
        let area = Rect::new(right - w, cy - 16.0, w, 32.0);
        let pill = Rect::new(right - 40.0, cy - 10.0, 40.0, 20.0);
        let hover = self.hover_t(target);
        let press = self.pressed(target);
        let pos = self.s.anim.value(
            (target, 1),
            if on { 1.0 } else { 0.0 },
            167.0,
            t.motion_move,
        );
        let label = if on { "Вкл." } else { "Откл." };
        self.text(
            Rect::new(area.x, area.y, w - 52.0, 32.0),
            label,
            Font::BODY,
            if enabled { t.text } else { t.text3 },
            Align::Right,
        );
        let knob_d = if !enabled || !t.motion_move {
            12.0
        } else if press {
            14.0
        } else {
            12.0 + 2.0 * hover
        };
        if on {
            let fill = if !enabled {
                t.accent_disabled
            } else if press {
                t.accent_press
            } else {
                t.accent.mix(t.accent_hover, hover)
            };
            self.fill(pill, 10.0, fill);
        } else {
            let fill = if !enabled {
                Color::CLEAR
            } else if press {
                t.ctrl_press
            } else {
                t.ctrl.mix(t.ctrl_hover, hover)
            };
            self.fill(pill, 10.0, fill);
            self.stroke(pill, 10.0, if enabled { t.strong } else { t.text3 }, 1.0);
        }
        let knob_color = if on {
            if enabled {
                t.on_accent
            } else {
                t.on_accent_disabled
            }
        } else if enabled {
            t.text2
        } else {
            t.text3
        };
        let cx = pill.x + 10.0 + 20.0 * pos;
        self.scene.items.push(Item::Ellipse {
            c: (cx, cy),
            rx: knob_d / 2.0,
            ry: knob_d / 2.0,
            color: knob_color,
        });
        self.hit(area, target, HitKind::Press, enabled);
        if enabled && self.focused(target) {
            self.ring(pill, 10.0);
        }
        area
    }

    pub fn combo_w(&self, text: &str) -> f32 {
        (self.text_w(text, Font::BODY) + 11.0 + 40.0)
            .clamp(160.0, 300.0)
            .ceil()
    }

    pub fn combo(&mut self, r: Rect, text: &str, target: Target, enabled: bool) {
        let t = self.t;
        let hover = self.hover_t(target);
        let press = self.pressed(target);
        let fill = if !enabled {
            t.ctrl_disabled
        } else if press {
            t.ctrl_press
        } else {
            t.ctrl.mix(t.ctrl_hover, hover)
        };
        self.control_box(r, fill);
        let ink = if enabled { t.text } else { t.text3 };
        self.text(
            Rect::new(r.x + 11.0, r.y, r.w - 11.0 - 36.0, r.h),
            text,
            Font::BODY,
            ink,
            Align::Left,
        );
        self.glyph(
            Rect::new(r.r() - 32.0, r.y, 20.0, r.h),
            icon::CHEVRON_DOWN,
            12,
            if enabled { t.text2 } else { t.text3 },
        );
        self.hit(r, target, HitKind::Press, enabled);
        if enabled && self.focused(target) {
            self.ring(r, 4.0);
        }
    }

    pub const SLIDER_W: f32 = 236.0;

    /// Ползунок: значение текстом слева, дорожка справа.
    fn slider(
        &mut self,
        r: Rect,
        value: i32,
        range: RangeInclusive<i32>,
        unit: &str,
        id: u32,
        enabled: bool,
    ) {
        let t = self.t;
        let (min, max) = range.into_inner();
        let target = Target::Slide(id);
        let label = format!("{value}{unit}");
        self.text(
            Rect::new(r.x, r.y, 56.0, r.h),
            &label,
            Font::BODY,
            if enabled { t.text } else { t.text3 },
            Align::Right,
        );
        let x0 = r.x + 68.0 + 10.0;
        let x1 = r.r() - 10.0;
        let cy = r.cy();
        let ratio = ((value - min) as f32 / (max - min).max(1) as f32).clamp(0.0, 1.0);
        let thumb_x = x0 + (x1 - x0) * ratio;
        let accent = if enabled { t.accent } else { t.accent_disabled };
        self.fill(
            Rect::new(x0, cy - 2.0, x1 - x0, 4.0),
            2.0,
            if enabled { t.strong } else { t.text3 },
        );
        if min < 0 {
            let zero = x0 + (x1 - x0) * (-min as f32 / (max - min).max(1) as f32);
            let (a, b) = if thumb_x < zero {
                (thumb_x, zero)
            } else {
                (zero, thumb_x)
            };
            self.fill(Rect::new(a, cy - 2.0, b - a, 4.0), 2.0, accent);
        } else {
            self.fill(Rect::new(x0, cy - 2.0, thumb_x - x0, 4.0), 2.0, accent);
        }
        let hover = self.hover_t(target);
        let dragging = matches!(self.s.drag, Some(Drag::Slider { row, .. }) if row == id);
        let inner = if !enabled || !t.motion_move {
            12.0
        } else if dragging || self.pressed(target) {
            10.0
        } else {
            12.0 + 2.0 * hover
        };
        let outer = if t.dark {
            Color::hex(0x454545)
        } else {
            Color::WHITE
        };
        self.scene.items.push(Item::Ellipse {
            c: (thumb_x, cy),
            rx: 10.0,
            ry: 10.0,
            color: if t.high_contrast { t.window } else { outer },
        });
        self.stroke(
            Rect::new(thumb_x - 10.0, cy - 10.0, 20.0, 20.0),
            10.0,
            t.ctrl_stroke_bottom,
            1.0,
        );
        self.scene.items.push(Item::Ellipse {
            c: (thumb_x, cy),
            rx: inner / 2.0,
            ry: inner / 2.0,
            color: accent,
        });
        let hit = Rect::new(x0 - 10.0, r.y, x1 - x0 + 20.0, r.h);
        self.hit(hit, target, HitKind::Slider { x0, x1, min, max }, enabled);
        if enabled && self.focused(target) {
            self.ring(Rect::new(thumb_x - 10.0, cy - 10.0, 20.0, 20.0), 10.0);
        }
    }

    pub fn swatch(&mut self, right: f32, cy: f32, rgb: u32, target: Target, enabled: bool) -> Rect {
        let t = self.t;
        let sw = Rect::new(right - 32.0, cy - 12.0, 32.0, 24.0);
        let label = format!("#{rgb:06X}");
        let lw = self.text_w(&label, Font::BODY);
        let area = Rect::new(sw.x - lw - 10.0, cy - 16.0, lw + 10.0 + 32.0, 32.0);
        self.text(
            Rect::new(area.x, area.y, lw + 2.0, 32.0),
            &label,
            Font::BODY,
            if enabled { t.text } else { t.text3 },
            Align::Left,
        );
        let color = Color::hex(rgb);
        self.fill(sw, 4.0, if enabled { color } else { color.fade(0.4) });
        let hover = self.hover_t(target);
        self.stroke(sw, 4.0, t.ctrl_stroke.mix(t.strong, hover * 0.6), 1.0);
        self.hit(area, target, HitKind::Press, enabled);
        if enabled && self.focused(target) {
            self.ring(sw, 4.0);
        }
        area
    }

    pub fn checkbox(
        &mut self,
        x: f32,
        cy: f32,
        checked: bool,
        label: &str,
        target: Target,
        enabled: bool,
    ) -> f32 {
        let t = self.t;
        let b = Rect::new(x, cy - 10.0, 20.0, 20.0);
        let hover = self.hover_t(target);
        if checked {
            let fill = if !enabled {
                t.accent_disabled
            } else if self.pressed(target) {
                t.accent_press
            } else {
                t.accent.mix(t.accent_hover, hover)
            };
            self.fill(b, 4.0, fill);
            self.glyph(
                b,
                icon::CHECK,
                12,
                if enabled {
                    t.on_accent
                } else {
                    t.on_accent_disabled
                },
            );
        } else {
            self.fill(b, 4.0, t.ctrl.mix(t.ctrl_hover, hover));
            self.stroke(b, 4.0, if enabled { t.strong } else { t.text3 }, 1.0);
        }
        let lw = if label.is_empty() {
            0.0
        } else {
            self.text_w(label, Font::BODY) + 8.0
        };
        if !label.is_empty() {
            self.text(
                Rect::new(x + 28.0, cy - 16.0, lw, 32.0),
                label,
                Font::BODY,
                if enabled { t.text } else { t.text3 },
                Align::Left,
            );
        }
        let area = Rect::new(x, cy - 16.0, 28.0 + lw, 32.0);
        self.hit(area, target, HitKind::Press, enabled);
        if enabled && self.focused(target) {
            self.ring(b, 4.0);
        }
        area.w
    }

    /// Поле ввода. `input` — его состояние, `focused` — получает ли оно ввод.
    pub fn text_box(
        &mut self,
        r: Rect,
        target: Target,
        input: &TextInput,
        placeholder: &str,
        password: bool,
        enabled: bool,
    ) {
        let t = self.t;
        let has_focus = self.s.focus == Some(target);
        let hover = self.hover_t(target);
        let fill = if !enabled {
            t.ctrl_disabled
        } else if has_focus {
            if t.dark {
                Color::hexa(0x1E1E1E, 0.7)
            } else {
                Color::WHITE
            }
        } else {
            t.ctrl.mix(t.ctrl_hover, hover)
        };
        self.fill(r, 4.0, fill);
        self.stroke(r, 4.0, t.ctrl_stroke, 1.0);
        if has_focus && enabled {
            self.fill(
                Rect::new(r.x + 1.0, r.b() - 2.0, r.w - 2.0, 2.0),
                0.0,
                t.accent,
            );
        } else {
            self.fill(
                Rect::new(r.x + 3.0, r.b() - 1.0, r.w - 6.0, 1.0),
                0.0,
                t.strong.fade(0.9),
            );
        }
        let inner = Rect::new(r.x + 11.0, r.y, r.w - 22.0, r.h);
        let shown = input.shown(password);
        let saved = self.push_clip(inner);
        if shown.is_empty() {
            self.text(inner, placeholder, Font::BODY, t.text2, Align::Left);
            if has_focus && self.s.caret_on {
                self.fill(Rect::new(inner.x, r.cy() - 9.0, 1.0, 18.0), 0.0, t.text);
            }
        } else {
            let caret_b = input.shown_index(password, input.caret);
            let anchor_b = input.shown_index(password, input.anchor);
            let caret_x = self
                .g
                .caret_x(&shown, Font::BODY, TextInput::utf16_at(&shown, caret_b));
            let mut scroll = input.scroll.get();
            if has_focus {
                if caret_x - scroll > inner.w - 2.0 {
                    scroll = caret_x - inner.w + 2.0;
                } else if caret_x < scroll {
                    scroll = caret_x;
                }
            }
            let full = self.text_w(&shown, Font::BODY);
            scroll = scroll.clamp(0.0, (full - inner.w + 2.0).max(0.0));
            input.scroll.set(scroll);
            let x = inner.x - scroll;
            if has_focus && caret_b != anchor_b {
                let ax = self
                    .g
                    .caret_x(&shown, Font::BODY, TextInput::utf16_at(&shown, anchor_b));
                let (a, b) = if ax < caret_x {
                    (ax, caret_x)
                } else {
                    (caret_x, ax)
                };
                self.fill(
                    Rect::new(x + a, r.cy() - 10.0, b - a, 20.0),
                    0.0,
                    t.accent.fade(0.45),
                );
            }
            self.scene.items.push(Item::Text {
                r: Rect::new(x, r.y, full + 4.0, r.h),
                text: shown,
                font: Font::BODY,
                color: if enabled { t.text } else { t.text3 },
                align: Align::Left,
                wrap: false,
            });
            if has_focus && self.s.caret_on {
                self.fill(Rect::new(x + caret_x, r.cy() - 9.0, 1.0, 18.0), 0.0, t.text);
            }
        }
        self.pop_clip(saved);
        self.hit(r, target, HitKind::Text, enabled);
        if enabled && self.focused(target) && !has_focus {
            self.ring(r, 4.0);
        }
    }

    /// Индикатор выполнения: `Some(доля)` или бегущий отрезок.
    pub fn progress(&mut self, x: f32, y: f32, w: f32, value: Option<f32>) {
        if !self.visible(Rect::new(x, y, w, 3.0)) {
            return;
        }
        let t = self.t;
        self.fill(Rect::new(x, y + 1.0, w, 1.0), 0.0, t.strong.fade(0.6));
        match value {
            Some(v) => {
                let v = v.clamp(0.0, 1.0);
                self.fill(Rect::new(x, y, (w * v).max(3.0), 3.0), 1.5, t.accent);
            }
            None if !t.motion_move => {
                self.fill(Rect::new(x, y, w * 0.35, 3.0), 1.5, t.accent);
            }
            None => {
                let phase = (self.s.started.elapsed().as_secs_f32() / 1.6).fract();
                let seg = w * 0.35;
                let sx = x - seg + (w + seg) * phase;
                let a = sx.max(x);
                let b = (sx + seg).min(x + w);
                if b > a {
                    self.fill(Rect::new(a, y, b - a, 3.0), 1.5, t.accent);
                }
                self.s.anim.mark_live();
            }
        }
    }

    /// Квадрат с первой буквой названия вместо логотипа программы.
    pub fn monogram(&mut self, r: Rect, name: &str) {
        let t = self.t;
        let letter: String = name
            .chars()
            .find(|c| c.is_alphanumeric())
            .map(|c| c.to_uppercase().collect())
            .unwrap_or_else(|| "·".into());
        self.fill(r, 4.0, t.accent.fade(0.16));
        self.stroke(r, 4.0, t.card_stroke, 1.0);
        self.text(r, &letter, Font::STRONG, t.text, Align::Center);
    }

    // ---- раскладка ----------------------------------------------------------

    pub fn space(&mut self, h: f32) {
        self.y += h;
    }

    /// Заголовок группы карточек.
    pub fn group(&mut self, title: &str) {
        self.y += if self.t.compact { 20.0 } else { 28.0 };
        let h = self.para(self.x, self.y, self.w, title, Font::STRONG, self.t.text);
        self.y += h + 8.0;
    }

    /// Начинает карточку: фон добавится в `card_end` под содержимым.
    pub fn card_begin(&mut self) -> (usize, f32) {
        (self.scene.items.len(), self.y)
    }

    pub fn card_end(&mut self, start: (usize, f32), fill: Color) {
        let r = Rect::new(self.x, start.1, self.w, self.y - start.1);
        if !self.visible(r) {
            return;
        }
        let stroke = self.t.card_stroke;
        self.scene.items.insert(
            start.0,
            Item::Stroke {
                r,
                radius: 4.0,
                color: stroke,
                width: 1.0,
            },
        );
        self.scene.items.insert(
            start.0,
            Item::Fill {
                r,
                radius: 4.0,
                color: fill,
            },
        );
    }

    fn ctl_size(&self, ctl: &Ctl) -> (f32, f32) {
        let h = self.t.control_h();
        match ctl {
            Ctl::None => (0.0, 0.0),
            Ctl::Toggle(..) => (self.toggle_w(), 32.0),
            Ctl::Combo(text, _) => (self.combo_w(text), h),
            Ctl::Slider { .. } => (Self::SLIDER_W, 32.0),
            Ctl::Button(label, ..) => (self.button_w(label, None), h),
            Ctl::Buttons(list) => (
                list.iter()
                    .map(|(l, ..)| self.button_w(l, None) + 8.0)
                    .sum::<f32>()
                    - 8.0,
                h,
            ),
            Ctl::Swatch(rgb, _) => (self.text_w(&format!("#{rgb:06X}"), Font::BODY) + 42.0, 32.0),
            Ctl::Link(_) => (16.0, 16.0),
            Ctl::Value(text) => (self.text_w(text, Font::BODY).min(280.0), 20.0),
        }
    }

    /// Рисует элемент управления, прижатый к правому краю `right`, по центру `cy`.
    fn ctl(&mut self, ctl: &Ctl, right: f32, cy: f32, w: f32, enabled: bool) {
        let t = self.t;
        let h = t.control_h();
        match ctl {
            Ctl::None | Ctl::Link(_) => {}
            Ctl::Toggle(on, target) => {
                self.toggle(right, cy, *on, *target, enabled);
            }
            Ctl::Combo(text, target) => {
                self.combo(
                    Rect::new(right - w, cy - h / 2.0, w, h),
                    text,
                    *target,
                    enabled,
                );
            }
            Ctl::Slider {
                value,
                min,
                max,
                unit,
                id,
            } => {
                self.slider(
                    Rect::new(right - w, cy - 16.0, w, 32.0),
                    *value,
                    *min..=*max,
                    unit,
                    *id,
                    enabled,
                );
            }
            Ctl::Button(label, target, kind) => {
                self.button(
                    Rect::new(right - w, cy - h / 2.0, w, h),
                    label,
                    None,
                    *target,
                    *kind,
                    enabled,
                );
            }
            Ctl::Buttons(list) => {
                let mut x = right - w;
                for (label, target, kind, on) in list {
                    let bw = self.button_w(label, None);
                    self.button(
                        Rect::new(x, cy - h / 2.0, bw, h),
                        label,
                        None,
                        *target,
                        *kind,
                        enabled && *on,
                    );
                    x += bw + 8.0;
                }
            }
            Ctl::Swatch(rgb, target) => {
                self.swatch(right, cy, *rgb, *target, enabled);
            }
            Ctl::Value(text) => {
                self.text(
                    Rect::new(right - w, cy - 10.0, w, 20.0),
                    text,
                    Font::BODY,
                    if enabled { t.text2 } else { t.text3 },
                    Align::Right,
                );
            }
        }
    }

    /// Высота и раскладка строки параметра шириной `w` начиная с `x`.
    fn setting_body(&mut self, s: &Setting, x: f32, w: f32, measure_only: bool) -> f32 {
        let t = self.t;
        let pad = t.card_pad();
        let (cw, ch) = self.ctl_size(&s.ctl);
        let icon_w = if s.icon.is_some() { 36.0 } else { 0.0 };
        let mark_w = if s.was.is_some() { 14.0 } else { 0.0 };
        let inner_w = w - 2.0 * pad;
        let narrow = cw > 0.0
            && !matches!(s.ctl, Ctl::Link(_))
            && (self.scene.view.w < 640.0 || inner_w - icon_w - cw < 200.0);
        let text_x = x + pad + icon_w;
        let text_w = if narrow {
            inner_w - icon_w
        } else {
            (w - 2.0 * pad - icon_w - if cw > 0.0 { cw + 24.0 } else { 0.0 }).max(80.0)
        };
        let desc = match &s.was {
            Some(was) if s.desc.is_empty() => format!("Было: {was}"),
            Some(was) => format!("Было: {was}. {}", s.desc),
            None => s.desc.clone(),
        };
        let title_h = self.para_h(text_w - mark_w, &s.title, Font::BODY).max(20.0);
        let desc_h = self.para_h(text_w, &desc, Font::CAPTION);
        let text_h = title_h + desc_h;
        let h = if narrow {
            pad + text_h + 8.0 + ch.max(32.0) + pad
        } else {
            (2.0 * pad + text_h).max(t.card_min()).max(ch + 2.0 * pad)
        };
        if measure_only {
            return h;
        }
        let y = self.y;
        let ink = if s.enabled { t.text } else { t.text3 };
        let ink2 = if s.enabled { t.text2 } else { t.text3 };
        let text_top = if narrow {
            y + pad
        } else {
            y + (h - text_h) / 2.0
        };
        if let Some(glyph) = s.icon {
            self.glyph(
                Rect::new(x + pad, text_top, 20.0, title_h.min(20.0)),
                glyph,
                20,
                ink,
            );
        }
        if s.was.is_some() {
            self.scene.items.push(Item::Ellipse {
                c: (text_x + 3.0, text_top + 10.0),
                rx: 3.0,
                ry: 3.0,
                color: t.accent,
            });
        }
        self.para(
            text_x + mark_w,
            text_top,
            text_w - mark_w,
            &s.title,
            Font::BODY,
            ink,
        );
        self.para(
            text_x,
            text_top + title_h,
            text_w,
            &desc,
            Font::CAPTION,
            ink2,
        );
        if narrow {
            let cy = y + pad + text_h + 8.0 + ch.max(32.0) / 2.0;
            let left = if cw <= inner_w - icon_w {
                text_x
            } else {
                x + pad
            };
            let width = cw.min(inner_w);
            self.ctl(&s.ctl, left + width, cy, width, s.enabled);
        } else {
            self.ctl(&s.ctl, x + w - pad, y + h / 2.0, cw, s.enabled);
        }
        h
    }

    /// Отдельная карточка параметра.
    pub fn setting(&mut self, s: Setting) {
        let t = self.t;
        let x = self.x;
        let w = self.w;
        let h = self.setting_body(&s, x, w, true);
        let r = Rect::new(x, self.y, w, h);
        let mut fill = t.card;
        if let Ctl::Link(target) = s.ctl {
            let hover = self.hover_t(target);
            fill = if self.pressed(target) {
                t.card_press
            } else {
                t.card.mix(t.card_hover, hover)
            };
        }
        self.fill(r, 4.0, fill);
        self.stroke(r, 4.0, t.card_stroke, 1.0);
        if let Ctl::Link(target) = s.ctl {
            self.glyph(
                Rect::new(r.r() - t.card_pad() - 16.0, r.y, 16.0, h),
                icon::CHEVRON_RIGHT,
                12,
                t.text2,
            );
            self.hit(r, target, HitKind::Press, s.enabled);
        }
        self.setting_body(&s, x, w, false);
        if let Ctl::Link(target) = s.ctl
            && self.focused(target)
        {
            self.ring(r, 4.0);
        }
        self.y += h + t.card_gap();
    }

    /// Строка внутри общей карточки (раскрывающейся или группы).
    pub fn setting_in(&mut self, s: Setting, indent: f32, divider: bool) {
        let x = self.x + indent;
        let w = self.w - indent;
        if divider {
            self.hline(self.x, self.y, self.w, self.t.divider);
            self.y += 1.0;
        }
        let h = self.setting_body(&s, x, w, false);
        self.y += h;
    }

    pub fn link_card(&mut self, glyph: char, title: &str, desc: &str, target: Target) {
        self.setting(Setting::new(title, desc, Ctl::Link(target)).icon(glyph));
    }

    /// Строка состояния под карточкой: значок и вторичный текст.
    pub fn status(&mut self, glyph: char, text: &str, color: Color) {
        let x = self.x + 4.0;
        let h = self.para_h(self.w - 32.0, text, Font::CAPTION).max(16.0);
        self.glyph(Rect::new(x, self.y + 2.0, 16.0, 16.0), glyph, 12, color);
        self.para(
            x + 24.0,
            self.y + 2.0,
            self.w - 32.0,
            text,
            Font::CAPTION,
            self.t.text2,
        );
        self.y += h + 8.0;
    }

    /// InfoBar: значок, заголовок, текст, необязательное действие и закрытие.
    pub fn info_bar(
        &mut self,
        sev: Severity,
        title: &str,
        text: &str,
        action: Option<(&str, Target)>,
        dismiss: Option<Target>,
    ) {
        let t = self.t;
        let (fg, bg, glyph) = match sev {
            Severity::Info => (t.accent, t.info_bg, icon::INFO),
            Severity::Success => (t.ok.0, t.ok.1, icon::CHECK),
            Severity::Warning => (t.warn.0, t.warn.1, icon::WARNING),
            Severity::Error => (t.err.0, t.err.1, icon::ERROR),
        };
        let x = self.x;
        let w = self.w;
        let right_w = dismiss.map_or(0.0, |_| 40.0)
            + action.map_or(0.0, |(label, _)| self.button_w(label, None) + 12.0);
        let text_x = x + 48.0;
        let text_w = (w - 48.0 - 12.0 - right_w).max(120.0);
        let title_w = if title.is_empty() {
            0.0
        } else {
            self.text_w(title, Font::STRONG)
        };
        // Заголовок и текст в одну строку, если текст короткий; иначе текст под заголовком.
        let inline = !title.is_empty()
            && title_w + 40.0 < text_w
            && self.para_h(text_w - title_w - 12.0, text, Font::BODY) <= 20.0;
        let body_h = if title.is_empty() {
            self.para_h(text_w, text, Font::BODY)
        } else if inline {
            20.0
        } else {
            20.0 + self.para_h(text_w, text, Font::BODY)
        }
        .max(20.0);
        let h = (body_h + 28.0).max(48.0);
        let r = Rect::new(x, self.y, w, h);
        self.fill(r, 4.0, bg);
        self.stroke(r, 4.0, t.card_stroke, 1.0);
        self.fill(Rect::new(x + 16.0, self.y + 15.0, 18.0, 18.0), 9.0, fg);
        self.glyph(
            Rect::new(x + 16.0, self.y + 15.0, 18.0, 18.0),
            glyph,
            10,
            if t.dark { Color::BLACK } else { Color::WHITE },
        );
        let y = self.y + 14.0;
        if title.is_empty() {
            self.para(text_x, y, text_w, text, Font::BODY, t.text);
        } else if inline {
            self.text(
                Rect::new(text_x, y, title_w + 2.0, 20.0),
                title,
                Font::STRONG,
                t.text,
                Align::Left,
            );
            self.para(
                text_x + title_w + 12.0,
                y,
                text_w - title_w - 12.0,
                text,
                Font::BODY,
                t.text,
            );
        } else {
            self.text(
                Rect::new(text_x, y, text_w, 20.0),
                title,
                Font::STRONG,
                t.text,
                Align::Left,
            );
            self.para(text_x, y + 20.0, text_w, text, Font::BODY, t.text);
        }
        let mut right = r.r() - 8.0;
        if let Some(target) = dismiss {
            let b = Rect::new(right - 32.0, self.y + 8.0, 32.0, 32.0);
            self.button(b, "", Some(icon::CLOSE), target, Btn::Subtle, true);
            right -= 40.0;
        }
        if let Some((label, target)) = action {
            let bw = self.button_w(label, None);
            let bh = t.control_h();
            self.button(
                Rect::new(right - bw, self.y + (48.0 - bh) / 2.0, bw, bh),
                label,
                None,
                target,
                Btn::Standard,
                true,
            );
        }
        self.y += h + 8.0;
    }

    /// Таблица: заголовки столбцов и строки. `cols` — доли ширины.
    pub fn table(
        &mut self,
        cols: &[(&str, f32, Align)],
        rows: &[Vec<String>],
        muted_col: Option<usize>,
    ) {
        let t = self.t;
        let x = self.x;
        let w = self.w;
        let row_h = if t.compact { 36.0 } else { 44.0 };
        let start = self.card_begin();
        let widths: Vec<f32> = cols.iter().map(|(_, f, _)| (w - 32.0) * f).collect();
        let mut cx = x + 16.0;
        for (i, (title, _, align)) in cols.iter().enumerate() {
            self.text(
                Rect::new(cx, self.y, widths[i] - 12.0, 36.0),
                title,
                Font::CAPTION,
                t.text2,
                *align,
            );
            cx += widths[i];
        }
        self.y += 36.0;
        for row in rows {
            self.hline(x, self.y, w, t.divider);
            let mut cx = x + 16.0;
            for (i, cell) in row.iter().enumerate().take(cols.len()) {
                let color = if Some(i) == muted_col {
                    t.text2
                } else {
                    t.text
                };
                let font = if Some(i) == muted_col {
                    Font::CAPTION
                } else {
                    Font::BODY
                };
                self.text(
                    Rect::new(cx, self.y, widths[i] - 12.0, row_h),
                    cell,
                    font,
                    color,
                    cols[i].2,
                );
                cx += widths[i];
            }
            self.y += row_h;
        }
        self.card_end(start, t.card);
        self.y += t.card_gap();
    }

    /// Строки списка параметров страницы в виде карточек Fluent.
    ///
    /// Заголовок группы — текст над карточками; заголовок раскрывающейся группы
    /// превращает следующую строку в шапку общей карточки, а остальные строки до
    /// следующего заголовка — во вложенные строки. Служебные строки — подписи.
    pub fn rows(
        &mut self,
        rows: &[Row],
        icons: &dyn Fn(u32) -> Option<char>,
        was: &dyn Fn(u32) -> Option<String>,
    ) {
        let t = self.t;
        let mut i = 0;
        while i < rows.len() {
            let row = &rows[i];
            match &row.kind {
                Kind::Header => {
                    self.group(&row.title);
                    if row.id >= super::rows::EXPANDER
                        && let Some(head) = rows.get(i + 1)
                        && !matches!(head.kind, Kind::Header | Kind::Info(_))
                    {
                        let collapsed_default = row.id == super::rows::EXPANDER_CLOSED;
                        let open = *self.s.expanded.get(&head.id).unwrap_or(&!collapsed_default);
                        let mut end = i + 2;
                        while end < rows.len()
                            && !matches!(rows[end].kind, Kind::Header | Kind::Info(_))
                        {
                            end += 1;
                        }
                        let children = &rows[i + 2..end];
                        let start = self.card_begin();
                        let chevron = !children.is_empty();
                        let head_setting = self.row_setting(head, icons(head.id), was(head.id));
                        let y0 = self.y;
                        let inset = if chevron { 48.0 } else { 0.0 };
                        let saved_w = self.w;
                        self.w -= inset;
                        let h = self.setting_body(&head_setting, self.x, self.w, true);
                        self.setting_body(&head_setting, self.x, self.w, false);
                        self.w = saved_w;
                        self.y += h;
                        if chevron {
                            let target = Target::Expand(head.id, !collapsed_default);
                            let b = Rect::new(
                                self.x + self.w - 44.0,
                                y0 + (h - 32.0) / 2.0,
                                32.0,
                                32.0,
                            );
                            self.button(b, "", None, target, Btn::Subtle, true);
                            let progress = self.s.anim.value(
                                (target, 2),
                                if open { 1.0 } else { 0.0 },
                                250.0,
                                t.motion_move,
                            );
                            if progress < 1.0 {
                                self.glyph(b, icon::CHEVRON_DOWN, 16, t.text.fade(1.0 - progress));
                            }
                            if progress > 0.0 {
                                self.glyph(b, icon::CHEVRON_UP, 16, t.text.fade(progress));
                            }
                        }
                        if open {
                            for child in children {
                                let s = self.row_setting(child, None, was(child.id));
                                self.setting_in(s, 52.0 - t.card_pad(), true);
                            }
                        }
                        self.card_end(start, t.card);
                        self.y += t.card_gap();
                        i = end;
                        continue;
                    }
                }
                Kind::Info(text) => {
                    self.y += 4.0;
                    self.status(icon::INFO, text, t.text2);
                }
                _ => {
                    let s = self.row_setting(row, icons(row.id), was(row.id));
                    self.setting(s);
                }
            }
            i += 1;
        }
    }

    pub fn row_setting(&self, row: &Row, glyph: Option<char>, was: Option<String>) -> Setting {
        let ctl = match &row.kind {
            Kind::Toggle(on) => Ctl::Toggle(*on, Target::Row(row.id)),
            Kind::Choice(text) => Ctl::Combo(text.clone(), Target::Row(row.id)),
            Kind::Slider {
                value,
                min,
                max,
                unit,
            } => Ctl::Slider {
                value: *value,
                min: *min,
                max: *max,
                unit,
                id: row.id,
            },
            Kind::Color(rgb) => Ctl::Swatch(*rgb, Target::Row(row.id)),
            Kind::Button(label) => Ctl::Button(label.clone(), Target::Row(row.id), Btn::Standard),
            Kind::Header | Kind::Info(_) => Ctl::None,
        };
        let mut s = Setting::new(row.title.clone(), row.hint.clone(), ctl)
            .enabled(row.enabled)
            .was(was);
        s.icon = glyph;
        s
    }
}
