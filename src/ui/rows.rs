//! Описание строк параметров страниц: переключатель, выбор, ползунок, цвет, кнопка.
//!
//! Страницы собирают список `Row`, а `kit::Ui::rows` рисует его карточками Fluent.
//! События строк приходят как `Event` и разбираются в `fx.rs`.

/// Идентификатор заголовка раскрывающейся группы: следующая строка становится
/// шапкой общей карточки, остальные — её вложенными строками.
pub(super) const EXPANDER: u32 = 1;
/// То же, но группа по умолчанию свёрнута.
pub(super) const EXPANDER_CLOSED: u32 = 2;

#[derive(Clone, Debug, PartialEq)]
pub(super) enum Kind {
    /// Заголовок группы.
    Header,
    Toggle(bool),
    /// Значение выбирается во всплывающем меню.
    Choice(String),
    /// Ползунок; `unit` дописывается к значению («%», « px»).
    Slider {
        value: i32,
        min: i32,
        max: i32,
        unit: &'static str,
    },
    /// Цвет 0x00RRGGBB.
    Color(u32),
    Button(String),
    /// Строка с пояснением, без действия.
    Info(String),
}

#[derive(Clone, Debug, PartialEq)]
pub(super) struct Row {
    /// Устойчивый идентификатор для маршрутизации событий на странице.
    pub id: u32,
    pub title: String,
    pub hint: String,
    pub kind: Kind,
    pub enabled: bool,
}

impl Row {
    pub fn new(id: u32, title: impl Into<String>, hint: impl Into<String>, kind: Kind) -> Self {
        Self {
            id,
            title: title.into(),
            hint: hint.into(),
            kind,
            enabled: true,
        }
    }

    pub fn header(title: impl Into<String>) -> Self {
        Self::new(0, title, "", Kind::Header)
    }

    /// Заголовок раскрывающейся группы.
    pub fn expander(title: impl Into<String>, open: bool) -> Self {
        Self::new(
            if open { EXPANDER } else { EXPANDER_CLOSED },
            title,
            "",
            Kind::Header,
        )
    }

    pub fn info(title: impl Into<String>) -> Self {
        let title = title.into();
        Self::new(0, title.clone(), "", Kind::Info(title))
    }

    pub fn enabled_if(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Event {
    /// Нажатие или Пробел/Enter на строке.
    Activate,
    /// Новое значение ползунка (перетаскивание).
    Set(i32),
    /// Клавиши ← → : для ползунка шаг в процентах, для выбора — соседний вариант.
    Step(i32),
    /// Перетаскивание закончено: значение можно сохранять.
    Commit,
}
