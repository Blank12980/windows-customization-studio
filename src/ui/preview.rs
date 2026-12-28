//! Схемы для колонки предпросмотра. Это фигуры, а не снимки экрана: без обоев,
//! логотипов и значков Microsoft.

use super::chrome;
use super::gfx::{Align, Color, Font, Item, Rect};
use super::kit::Ui;
use super::*;
use crate::taskbar_shape;

/// «Рабочий стол» схемы: нейтральный фон с парой фигур, чтобы прозрачность была видна.
fn desktop(ui: &mut Ui, r: Rect) {
    let t = ui.t;
    let base = if t.dark {
        Color::hex(0x2B3A40)
    } else {
        Color::hex(0xC9D6DA)
    };
    ui.fill(r, 6.0, base);
    let saved = ui.push_clip(r);
    let shape = t.accent.fade(0.55);
    ui.fill(
        Rect::new(r.x + r.w * 0.08, r.y + r.h * 0.12, r.w * 0.34, r.h * 0.42),
        6.0,
        shape,
    );
    let sun = r.w.min(r.h) * 0.22;
    ui.scene.items.push(Item::Ellipse {
        c: (r.x + r.w * 0.8, r.y + r.h * 0.3),
        rx: sun,
        ry: sun,
        color: if t.dark {
            Color::hex(0xE8C37A).fade(0.8)
        } else {
            Color::hex(0xB7863A).fade(0.7)
        },
    });
    ui.fill(
        Rect::new(r.x + r.w * 0.55, r.y + r.h * 0.62, r.w * 0.38, r.h * 0.22),
        6.0,
        shape.fade(0.6),
    );
    ui.pop_clip(saved);
}

/// Окно Проводника на схеме: строка заголовка, панель папок и строки файлов.
fn explorer_window(
    ui: &mut Ui,
    r: Rect,
    alpha: f32,
    body: Option<Color>,
    active: bool,
    fx: &crate::effects::ExplorerFx,
) {
    let t = ui.t;
    let frame = if t.dark {
        Color::hex(0x202020)
    } else {
        Color::hex(0xF3F3F3)
    };
    let fill = body.unwrap_or(frame).fade(alpha);
    ui.fill(r, 6.0, fill);
    ui.stroke(
        r,
        6.0,
        if active {
            t.strong.fade(0.5)
        } else {
            t.card_stroke
        },
        1.0,
    );
    let ink = t.text.fade(0.55 * alpha.max(0.35));
    ui.fill(Rect::new(r.x, r.y, r.w, 18.0), 6.0, frame.fade(alpha));
    ui.fill(Rect::new(r.x + 8.0, r.y + 7.0, 34.0, 4.0), 2.0, ink);
    let side = r.w * 0.26;
    let mut top = r.y + 22.0;
    let paint = |setting: &crate::effects::ExplorerPaint| {
        Color::hex(setting.color).fade(f32::from(setting.opacity) / 100.0)
    };
    let custom = fx.dll_enhance && fx.selection_style != effects::ExplorerSelectionStyle::System;
    if fx.dll_enhance {
        if fx.command_bar != effects::ExplorerCommandBar::Hidden {
            let tint = if fx.command_bar == effects::ExplorerCommandBar::Glass {
                paint(&fx.commands)
            } else {
                frame
            };
            ui.fill(Rect::new(r.x + 1.0, top - 4.0, r.w - 2.0, 11.0), 0.0, tint);
            for j in 0..5 {
                ui.fill(
                    Rect::new(r.x + 8.0 + 14.0 * j as f32, top, 6.0, 4.0),
                    1.5,
                    ink,
                );
            }
            top += 11.0;
        }
        let columns = match fx.header_style {
            effects::ExplorerHeaderStyle::System => frame,
            effects::ExplorerHeaderStyle::Glass => paint(&fx.columns),
            effects::ExplorerHeaderStyle::Transparent => frame.fade(0.0),
        };
        ui.fill(
            Rect::new(r.x + side, top - 4.0, r.w - side - 1.0, 10.0),
            0.0,
            columns,
        );
        for j in 0..3 {
            let step = (r.w - side) / 3.0;
            ui.fill(
                Rect::new(r.x + side + 6.0 + step * j as f32, top, step * 0.53, 2.0),
                1.0,
                ink,
            );
        }
        top += 10.0;
    }
    for i in 0..4 {
        let y = top + 5.0 + i as f32 * 14.0;
        if y + 6.0 > r.b() - 6.0 {
            break;
        }
        if custom && i == 0 {
            ui.fill(
                Rect::new(r.x + 3.0, y - 4.0, side - 6.0, 12.0),
                3.0,
                paint(&fx.selection),
            );
        }
        ui.fill(Rect::new(r.x + 8.0, y, side - 18.0, 4.0), 2.0, ink);
    }
    ui.fill(
        Rect::new(r.x + side, r.y + 22.0, 1.0, r.h - 28.0),
        0.0,
        t.divider,
    );
    for i in 0..6 {
        let y = top + 5.0 + i as f32 * 14.0;
        if y + 6.0 > r.b() - 6.0 {
            break;
        }
        if custom && i < 2 {
            let tint = if i == 0 { &fx.selection } else { &fx.hover };
            ui.fill(
                Rect::new(r.x + side + 3.0, y - 3.0, r.w - side - 7.0, 12.0),
                3.0,
                paint(tint),
            );
            if i == 0
                && tint.opacity > 0
                && fx.selection_style == effects::ExplorerSelectionStyle::FluentPill
            {
                ui.fill(
                    Rect::new(r.x + side + 5.0, y - 1.0, 2.0, 8.0),
                    1.0,
                    Color::hex(tint.color),
                );
            }
        }
        let w = (r.w - side - 24.0) * if i % 2 == 0 { 0.8 } else { 0.6 };
        ui.fill(
            Rect::new(r.x + side + 10.0, y, 8.0, 6.0),
            1.5,
            t.accent.fade(alpha),
        );
        ui.fill(
            Rect::new(r.x + side + 24.0, y + 1.0, w - 14.0, 4.0),
            2.0,
            ink,
        );
    }
}

/// Карточка предпросмотра с подписью «Схема, а не снимок экрана».
fn frame(ui: &mut Ui, r: Rect, title: &str) -> Rect {
    let t = ui.t;
    ui.fill(r, 8.0, t.card);
    ui.stroke(r, 8.0, t.card_stroke, 1.0);
    ui.text(
        Rect::new(r.x + 16.0, r.y + 12.0, r.w - 32.0, 28.0),
        title,
        Font::SUBTITLE,
        t.text,
        Align::Left,
    );
    ui.text(
        Rect::new(r.x + 16.0, r.y + 40.0, r.w - 32.0, 16.0),
        "Схема, а не снимок экрана",
        Font::CAPTION,
        t.text2,
        Align::Left,
    );
    Rect::new(r.x + 16.0, r.y + 64.0, r.w - 32.0, r.h - 80.0)
}

impl App {
    pub(super) fn preview_height(&self) -> f32 {
        match self.page {
            Page::ContextMenu => 360.0,
            Page::InputStyle => 300.0,
            Page::Personalize => 300.0,
            _ => 300.0,
        }
    }

    /// Рисует схему эффекта текущей страницы в прямоугольнике `r`.
    pub(super) fn preview(&self, ui: &mut Ui, r: Rect) {
        match self.page {
            Page::ExplorerFx => self.preview_explorer(ui, r),
            Page::TaskbarFx => self.preview_taskbar(ui, r),
            Page::ContextMenu => self.preview_menu(ui, r),
            Page::InputStyle => self.preview_input(ui, r),
            Page::WindowStyle => self.preview_window_style(ui, r),
            Page::Personalize => self.preview_window(ui, r),
            _ => {}
        }
    }

    fn preview_explorer(&self, ui: &mut Ui, r: Rect) {
        let t = ui.t;
        let fx = &self.effects.explorer;
        let inner = frame(ui, r, "Окна Проводника");
        let scene = Rect::new(inner.x, inner.y, inner.w, inner.h - 28.0);
        desktop(ui, scene);
        let (active, inactive) = if fx.enabled {
            (f32::from(fx.active) / 100.0, f32::from(fx.inactive) / 100.0)
        } else {
            (1.0, 1.0)
        };
        let bd = &fx.background;
        let body = bd.enabled.then(|| Color::hex(bd.color));
        let see = if bd.enabled {
            1.0 - f32::from(bd.see_through) / 100.0
        } else {
            1.0
        };
        explorer_window(
            ui,
            Rect::new(
                scene.x + 14.0,
                scene.y + 14.0,
                scene.w * 0.62,
                scene.h * 0.62,
            ),
            inactive * see,
            body,
            false,
            fx,
        );
        explorer_window(
            ui,
            Rect::new(
                scene.x + scene.w * 0.30,
                scene.y + scene.h * 0.30,
                scene.w * 0.64,
                scene.h * 0.62,
            ),
            active * see,
            body,
            true,
            fx,
        );
        let label = if fx.enabled {
            format!("Активное {}% · без фокуса {}%", fx.active, fx.inactive)
        } else {
            "Прозрачность выключена".into()
        };
        ui.text(
            Rect::new(inner.x, scene.b() + 6.0, inner.w, 20.0),
            &label,
            Font::CAPTION,
            t.text2,
            Align::Left,
        );
    }

    fn preview_taskbar(&self, ui: &mut Ui, r: Rect) {
        let t = ui.t;
        let fx = &self.effects.taskbar;
        let shape = &fx.shape;
        let bd = &fx.background;
        let inner = frame(ui, r, "Панель задач");
        let scene = Rect::new(inner.x, inner.y, inner.w, inner.h - 28.0);
        desktop(ui, scene);
        // Масштаб: схема шириной ~270 DIP изображает экран шириной ~1600 px.
        let k = scene.w / 1600.0 * 2.2;
        let bar_h = 24.0;
        let (fill, icons_alpha) = if bd.enabled {
            (
                Color::hex(bd.color).fade(1.0 - f32::from(bd.see_through) / 100.0 * 0.9),
                1.0,
            )
        } else if fx.enabled {
            let a = f32::from(fx.opacity) / 100.0;
            (
                Color::hex(if t.dark { 0x1C1C1C } else { 0xEEEEEE }).fade(0.92 * a),
                a,
            )
        } else {
            (
                Color::hex(if t.dark { 0x1C1C1C } else { 0xEEEEEE }).fade(0.92),
                1.0,
            )
        };
        let ink = if bd.enabled && Color::hex(bd.color).luminance() > 0.5 || !t.dark && !bd.enabled
        {
            Color::BLACK.fade(0.7 * icons_alpha)
        } else {
            Color::WHITE.fade(0.85 * icons_alpha)
        };
        let shaped = shape.enabled;
        let gap = if shaped {
            f32::from(shape.edge_gap) * k
        } else {
            0.0
        };
        let inset_top = if shaped {
            f32::from(shape.inset_top) * k * 0.6
        } else {
            0.0
        };
        let inset_bottom = if shaped {
            f32::from(shape.inset_bottom) * k * 0.6
        } else {
            0.0
        };
        let radius = if shaped {
            (f32::from(shape.radius) * k).min(bar_h / 2.0)
        } else {
            0.0
        };
        let y = scene.b() - bar_h - gap + inset_top;
        let h = (bar_h - inset_top - inset_bottom).max(8.0);
        let icon = |ui: &mut Ui, x: f32| {
            ui.fill(
                Rect::new(x, scene.b() - bar_h - gap + bar_h / 2.0 - 5.0, 10.0, 10.0),
                2.5,
                ink,
            );
        };
        let center = scene.cx();
        let border_col = (shaped && shape.border_enabled)
            .then(|| Color::hex(shape.border_color).fade(f32::from(shape.border_opacity) / 100.0));
        let border_w = f32::from(shape.border_width.max(1)) * 0.7;
        if shaped && shape.mode == taskbar_shape::Mode::Dock {
            let pad = f32::from(shape.dock_padding) * k + 6.0;
            let icons_w = 6.0 * 14.0;
            let island = Rect::new(center - icons_w / 2.0 - pad, y, icons_w + 2.0 * pad, h);
            ui.fill(island, radius, fill);
            if let Some(bc) = border_col {
                ui.stroke(island, radius, bc, border_w);
            }
            if shape.tray_island {
                let tray = Rect::new(scene.r() - 64.0 - gap.min(16.0), y, 56.0, h);
                ui.fill(tray, radius, fill);
                if let Some(bc) = border_col {
                    ui.stroke(tray, radius, bc, border_w);
                }
                ui.fill(
                    Rect::new(tray.x + 10.0, tray.cy() - 2.0, 36.0, 4.0),
                    2.0,
                    ink,
                );
            }
        } else {
            let margin = if shaped {
                f32::from(shape.side_margin) * k
            } else {
                0.0
            };
            let shift = if shaped {
                f32::from(shape.side_shift) * k
            } else {
                0.0
            };
            let bar = Rect::new(scene.x + margin + shift, y, scene.w - 2.0 * margin, h);
            let saved = ui.push_clip(scene);
            ui.fill(bar, radius, fill);
            if let Some(bc) = border_col {
                ui.stroke(bar, radius, bc, border_w);
            }
            ui.fill(
                Rect::new(bar.r() - 50.0, bar.cy() - 2.0, 36.0, 4.0),
                2.0,
                ink,
            );
            ui.pop_clip(saved);
        }
        for i in 0..6 {
            icon(ui, center - 6.0 * 7.0 + i as f32 * 14.0 + 2.0);
        }
        let label = match (bd.enabled, shaped) {
            (true, true) => format!("Свой фон · {}", shape.mode.label()),
            (true, false) => "Свой фон".into(),
            (false, true) => format!("Форма: {}", shape.mode.label()),
            (false, false) if fx.enabled => format!("Прозрачность панели {}%", fx.opacity),
            _ => "Эффекты выключены".into(),
        };
        ui.text(
            Rect::new(inner.x, scene.b() + 6.0, inner.w, 20.0),
            &label,
            Font::CAPTION,
            t.text2,
            Align::Left,
        );
    }

    fn preview_menu(&self, ui: &mut Ui, r: Rect) {
        let t = ui.t;
        let inner = frame(ui, r, "Контекстное меню");
        let scene = Rect::new(inner.x, inner.y, inner.w, inner.h - 28.0);
        desktop(ui, scene);
        let bd = &self.effects.menu_background;
        let classic = self.menu_inv.as_ref().is_some_and(|inv| inv.classic);
        let base = if t.dark {
            Color::hex(0x2C2C2C)
        } else {
            Color::hex(0xF9F9F9)
        };
        let fill = if bd.enabled {
            Color::hex(bd.color).fade(1.0 - f32::from(bd.see_through) / 100.0 * 0.9)
        } else {
            base
        };
        let light = if bd.enabled {
            Color::hex(bd.color).luminance() > 0.5
        } else {
            !t.dark
        };
        let ink = if light {
            Color::BLACK.fade(0.85)
        } else {
            Color::WHITE.fade(0.9)
        };
        let menu = Rect::new(
            scene.x + 24.0,
            scene.y + 14.0,
            (scene.w - 48.0).min(220.0),
            scene.h - 28.0,
        );
        ui.fill(
            Rect::new(menu.x + 1.0, menu.y + 3.0, menu.w, menu.h),
            8.0,
            Color::BLACK.fade(0.2),
        );
        ui.fill(menu, 8.0, fill);
        ui.stroke(menu, 8.0, t.card_stroke, 1.0);
        let mut items: Vec<String> = Vec::new();
        if let Some(inv) = &self.menu_inv {
            items.extend(
                inv.commands
                    .iter()
                    .filter(|c| c.visible)
                    .take(3)
                    .map(|c| c.label.clone()),
            );
        }
        let mut y = menu.y + 8.0;
        if !classic {
            for i in 0..4 {
                ui.fill(
                    Rect::new(menu.x + 12.0 + i as f32 * 26.0, y + 4.0, 16.0, 16.0),
                    3.0,
                    ink.fade(0.5),
                );
            }
            y += 28.0;
            ui.fill(
                Rect::new(menu.x + 4.0, y, menu.w - 8.0, 1.0),
                0.0,
                ink.fade(0.2),
            );
            y += 6.0;
        }
        let standard = ["Открыть", "Открыть с помощью", "Свойства"];
        let row = 24.0;
        for (i, label) in standard
            .iter()
            .map(|s| s.to_string())
            .chain(items.iter().cloned())
            .enumerate()
        {
            if y + row > menu.b() - (if classic { 4.0 } else { 30.0 }) {
                break;
            }
            let own = i >= standard.len();
            if own {
                ui.fill(
                    Rect::new(menu.x + 4.0, y + 1.0, menu.w - 8.0, row - 2.0),
                    4.0,
                    t.accent.fade(0.18),
                );
            }
            ui.fill(
                Rect::new(menu.x + 12.0, y + row / 2.0 - 5.0, 10.0, 10.0),
                2.0,
                ink.fade(0.5),
            );
            ui.text(
                Rect::new(menu.x + 32.0, y, menu.w - 40.0, row),
                &label,
                Font::CAPTION,
                ink,
                Align::Left,
            );
            y += row;
        }
        if !classic {
            let last = Rect::new(menu.x + 4.0, menu.b() - 30.0, menu.w - 8.0, 26.0);
            ui.fill(
                Rect::new(menu.x + 4.0, last.y - 3.0, menu.w - 8.0, 1.0),
                0.0,
                ink.fade(0.2),
            );
            ui.text(
                Rect::new(last.x + 28.0, last.y, last.w - 32.0, last.h),
                "Показать дополнительные параметры",
                Font::CAPTION,
                ink,
                Align::Left,
            );
        }
        let label = format!(
            "{} · {}",
            if classic {
                "Классическое меню"
            } else {
                "Меню Windows 11"
            },
            if bd.enabled {
                "свой фон"
            } else {
                "фон Windows"
            }
        );
        ui.text(
            Rect::new(inner.x, scene.b() + 6.0, inner.w, 20.0),
            &label,
            Font::CAPTION,
            t.text2,
            Align::Left,
        );
    }

    fn preview_input(&self, ui: &mut Ui, r: Rect) {
        let t = ui.t;
        let inner = frame(ui, r, "Курсор и сообщение");
        let scene = Rect::new(inner.x, inner.y, inner.w, inner.h - 28.0);
        desktop(ui, scene);
        let dialog = Rect::new(
            scene.x + 18.0,
            scene.y + 18.0,
            scene.w - 70.0,
            scene.h - 50.0,
        );
        let base = if t.dark {
            Color::hex(0x2B2B2B)
        } else {
            Color::hex(0xFFFFFF)
        };
        let ink = if t.dark {
            Color::WHITE.fade(0.9)
        } else {
            Color::BLACK.fade(0.85)
        };
        ui.fill(dialog, 6.0, base);
        ui.stroke(dialog, 6.0, t.card_stroke, 1.0);
        ui.text(
            Rect::new(dialog.x + 10.0, dialog.y + 4.0, dialog.w - 20.0, 20.0),
            "Такт",
            Font::CAPTION,
            ink,
            Align::Left,
        );
        let family = self.font_family.as_deref().unwrap_or("Segoe UI");
        ui.para(
            dialog.x + 10.0,
            dialog.y + 30.0,
            dialog.w - 20.0,
            &format!("Текст сообщений: {family}"),
            Font::CAPTION,
            ink,
        );
        let button = Rect::new(dialog.r() - 70.0, dialog.b() - 30.0, 60.0, 22.0);
        ui.fill(button, 4.0, t.accent);
        ui.text(button, "ОК", Font::CAPTION, t.on_accent, Align::Center);
        // Стрелка указателя.
        let (x, y) = (scene.r() - 44.0, scene.b() - 54.0);
        let points = vec![
            (x, y),
            (x, y + 26.0),
            (x + 7.0, y + 20.0),
            (x + 12.0, y + 30.0),
            (x + 16.0, y + 28.0),
            (x + 11.0, y + 18.0),
            (x + 19.0, y + 18.0),
            (x, y),
        ];
        let arrow = if self.cursor_preview {
            t.accent
        } else {
            Color::WHITE
        };
        ui.scene.items.push(Item::Poly {
            points,
            color: Color::BLACK,
            width: 1.5,
            fill: Some((arrow, y + 30.0)),
        });
        let label = if self.cursor_preview {
            "Своя стрелка до выхода из Такта"
        } else {
            "Стрелка Windows"
        };
        ui.text(
            Rect::new(inner.x, scene.b() + 6.0, inner.w, 20.0),
            label,
            Font::CAPTION,
            t.text2,
            Align::Left,
        );
    }

    /// Окно Такта в уменьшенном виде с текущим оформлением.
    fn preview_window(&self, ui: &mut Ui, r: Rect) {
        let t = ui.t;
        let inner = frame(ui, r, "Окно Такта");
        let scene = Rect::new(inner.x, inner.y, inner.w, inner.h - 28.0);
        desktop(ui, scene);
        let win = Rect::new(
            scene.x + 14.0,
            scene.y + 12.0,
            scene.w - 28.0,
            scene.h - 24.0,
        );
        let radius = match self.style.corners {
            theme::Corners::Square => 0.0,
            theme::Corners::Small => 2.0,
            _ => 6.0,
        };
        let base = if t.dark {
            Color::hex(0x202020)
        } else {
            Color::hex(0xF3F3F3)
        };
        let trans =
            1.0 - f32::from(self.style.transparency.min(theme::Style::MAX_TRANSPARENCY)) / 100.0;
        let tint = match self.style.material {
            theme::Material::Solid => base.fade(trans),
            theme::Material::Mica => base.mix(t.accent, 0.06).fade(trans),
            theme::Material::MicaAlt => base.mix(t.accent, 0.12).fade(trans),
            theme::Material::Acrylic => base.fade(0.86 * trans),
        };
        ui.fill(win, radius, tint);
        let bg = &self.style.background;
        if bg.enabled && !bg.image.is_empty() {
            let op = (f32::from(bg.opacity) / 100.0) * trans;
            let saved = ui.push_clip(win);
            ui.fill(
                Rect::new(win.x, win.y + win.h * 0.25, win.w * 0.65, win.h * 0.75),
                radius,
                t.accent.fade(0.35 * op),
            );
            ui.scene.items.push(Item::Ellipse {
                c: (win.x + win.w * 0.72, win.y + win.h * 0.36),
                rx: win.w * 0.24,
                ry: win.w * 0.24,
                color: Color::hex(0x70B5F9).fade(0.35 * op),
            });
            ui.pop_clip(saved);
        }
        if bg.dim > 0 {
            ui.fill(
                win,
                radius,
                Color::hex(bg.dim_color).fade((f32::from(bg.dim) / 100.0) * trans),
            );
        }
        ui.stroke(win, radius, t.card_stroke, 1.0);
        chrome::mark(
            ui,
            Rect::new(win.x + 8.0, win.y + 6.0, 10.0, 10.0),
            t.accent,
            t.on_accent,
        );
        ui.text(
            Rect::new(win.x + 24.0, win.y + 2.0, 60.0, 18.0),
            "Такт",
            Font::CAPTION,
            t.text,
            Align::Left,
        );
        let nav_w = if self.style.nav == theme::NavMode::Compact {
            22.0
        } else {
            win.w * 0.3
        };
        let row = if t.compact { 14.0 } else { 18.0 };
        for i in 0..4 {
            let y = win.y + 26.0 + i as f32 * (row + 3.0);
            if i == 1 {
                ui.fill(
                    Rect::new(win.x + 4.0, y, nav_w - 8.0, row),
                    3.0,
                    t.subtle_hover,
                );
                ui.fill(
                    Rect::new(win.x + 4.0, y + row / 2.0 - 4.0, 2.0, 8.0),
                    1.0,
                    t.accent,
                );
            }
            ui.fill(
                Rect::new(win.x + 10.0, y + row / 2.0 - 3.0, 6.0, 6.0),
                1.5,
                t.text2,
            );
            if nav_w > 30.0 {
                ui.fill(
                    Rect::new(win.x + 22.0, y + row / 2.0 - 2.0, nav_w - 34.0, 4.0),
                    2.0,
                    t.text2.fade(0.6),
                );
            }
        }
        let layer = Rect::new(win.x + nav_w, win.y + 22.0, win.w - nav_w, win.h - 22.0);
        ui.fill(layer, 6.0_f32.min(radius.max(4.0)), t.layer);
        let gap = if t.compact { 3.0 } else { 5.0 };
        let card_h = if t.compact { 22.0 } else { 30.0 };
        for i in 0..3 {
            let c = Rect::new(
                layer.x + 10.0,
                layer.y + 12.0 + i as f32 * (card_h + gap),
                layer.w - 20.0,
                card_h,
            );
            if c.b() > layer.b() - 4.0 {
                break;
            }
            ui.fill(c, 3.0, t.card);
            ui.stroke(c, 3.0, t.card_stroke, 1.0);
            ui.fill(
                Rect::new(c.x + 8.0, c.cy() - 2.0, c.w * 0.4, 4.0),
                2.0,
                t.text2.fade(0.7),
            );
            let pill = Rect::new(c.r() - 30.0, c.cy() - 6.0, 22.0, 12.0);
            if i == 0 {
                ui.fill(pill, 6.0, t.accent);
                ui.scene.items.push(Item::Ellipse {
                    c: (pill.r() - 6.0, pill.cy()),
                    rx: 3.5,
                    ry: 3.5,
                    color: t.on_accent,
                });
            } else {
                ui.stroke(pill, 6.0, t.strong, 1.0);
                ui.scene.items.push(Item::Ellipse {
                    c: (pill.x + 6.0, pill.cy()),
                    rx: 3.0,
                    ry: 3.0,
                    color: t.text2,
                });
            }
        }
        let bg_note = if self.style.background.enabled && !self.style.background.image.is_empty() {
            " · фон"
        } else {
            ""
        };
        let label = format!(
            "{} · {} · {}{bg_note}",
            if t.dark {
                "Тёмная"
            } else {
                "Светлая"
            },
            if t.solid {
                "Сплошной"
            } else {
                self.style.material.label()
            },
            self.style.density.label().to_lowercase()
        );
        ui.text(
            Rect::new(inner.x, scene.b() + 6.0, inner.w, 20.0),
            &label,
            Font::CAPTION,
            t.text2,
            Align::Left,
        );
    }

    fn preview_window_style(&self, ui: &mut Ui, r: Rect) {
        let t = ui.t;
        let ws = &self.win_style;
        let inner = frame(ui, r, "Сторонние окна (DWM)");
        let scene = Rect::new(inner.x, inner.y, inner.w, inner.h - 28.0);
        desktop(ui, scene);

        let dark = match ws.dark_titlebar {
            win_styler::DarkTitlebar::ForceDark => true,
            win_styler::DarkTitlebar::ForceLight => false,
            win_styler::DarkTitlebar::System => t.dark,
        };
        let radius = if !ws.enabled {
            8.0
        } else {
            match ws.corners {
                win_styler::WinCorners::System | win_styler::WinCorners::Round => 8.0,
                win_styler::WinCorners::RoundSmall => 4.0,
                win_styler::WinCorners::Sharp => 0.0,
            }
        };
        let mut body = Color::hex(if dark { 0x1F1F1F } else { 0xF5F5F5 });
        if ws.enabled {
            body = match ws.backdrop {
                win_styler::WinBackdrop::System => body,
                win_styler::WinBackdrop::Mica => body.mix(Color::hex(0x3B6880), 0.22),
                win_styler::WinBackdrop::MicaAlt => body.mix(Color::hex(0x3B6880), 0.38),
                win_styler::WinBackdrop::Acrylic => body.mix(Color::hex(0x708090), 0.30),
            };
        }
        let inactive = Rect::new(
            scene.x + 16.0,
            scene.y + 16.0,
            scene.w * 0.56,
            scene.h * 0.54,
        );
        ui.fill(inactive, radius, body.fade(0.9));
        if ws.enabled && ws.border_mode == win_styler::ColorMode::Custom {
            ui.stroke(inactive, radius, Color::hex(ws.inactive_border_color), 1.5);
        } else {
            ui.stroke(inactive, radius, Color::WHITE.fade(0.18), 1.0);
        }

        let active_rc = Rect::new(
            scene.x + scene.w * 0.26,
            scene.y + scene.h * 0.30,
            scene.w * 0.66,
            scene.h * 0.60,
        );
        ui.fill(active_rc, radius, body.fade(0.96));
        let cap_h = 22.0;
        let cap_color = if ws.enabled && ws.caption_mode == win_styler::ColorMode::Custom {
            Color::hex(ws.caption_color)
        } else if dark {
            Color::hex(0x2B2B2B)
        } else {
            Color::hex(0xE8E8E8)
        };
        ui.fill(
            Rect::new(active_rc.x, active_rc.y, active_rc.w, cap_h),
            radius,
            cap_color,
        );
        if ws.enabled && ws.border_mode != win_styler::ColorMode::Hide {
            let stroke = if ws.border_mode == win_styler::ColorMode::Custom {
                Color::hex(ws.active_border_color)
            } else {
                Color::WHITE.fade(0.28)
            };
            ui.stroke(active_rc, radius, stroke, 1.5);
        } else if !ws.enabled {
            ui.stroke(active_rc, radius, Color::WHITE.fade(0.25), 1.0);
        }
        ui.fill(
            Rect::new(active_rc.x + 10.0, active_rc.y + 9.0, 52.0, 4.0),
            2.0,
            if dark {
                Color::WHITE.fade(0.7)
            } else {
                Color::BLACK.fade(0.7)
            },
        );

        let label = if ws.enabled {
            format!("{} · {}", ws.backdrop.label(), ws.corners.label())
        } else {
            "Стилизация сторонних окон выключена".into()
        };
        ui.text(
            Rect::new(inner.x, scene.b() + 6.0, inner.w, 20.0),
            &label,
            Font::CAPTION,
            t.text2,
            Align::Left,
        );
    }
}
