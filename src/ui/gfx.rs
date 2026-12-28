//! Отрисовка через Direct2D и DirectWrite.
//!
//! Окно рисуется с альфой (премультиплицированные цвета), поэтому материал DWM —
//! Mica, Mica Alt или акрил — просвечивает сквозь полупрозрачные слои. GDI альфу не
//! пишет и для этого не годится. Все координаты — в DIP: цель знает DPI окна.

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};

use windows::Win32::Foundation::HWND as WinHwnd;
use windows::Win32::Graphics::Direct2D::Common::*;
use windows::Win32::Graphics::Direct2D::*;
use windows::Win32::Graphics::DirectWrite::*;
use windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT_B8G8R8A8_UNORM;
use windows::core::{BOOL, HSTRING};
use windows_numerics::Vector2;

/// Цвет с прямой (не премультиплицированной) альфой.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(super) struct Color {
    pub r: f32,
    pub g: f32,
    pub b: f32,
    pub a: f32,
}

impl Color {
    pub const CLEAR: Self = Self::hexa(0, 0.0);
    pub const BLACK: Self = Self::hex(0x000000);
    pub const WHITE: Self = Self::hex(0xFFFFFF);

    pub const fn hex(rgb: u32) -> Self {
        Self::hexa(rgb, 1.0)
    }

    pub const fn hexa(rgb: u32, a: f32) -> Self {
        Self {
            r: ((rgb >> 16) & 0xff) as f32 / 255.0,
            g: ((rgb >> 8) & 0xff) as f32 / 255.0,
            b: (rgb & 0xff) as f32 / 255.0,
            a,
        }
    }

    /// Тот же цвет с умноженной прозрачностью.
    pub fn fade(self, a: f32) -> Self {
        Self {
            a: self.a * a,
            ..self
        }
    }

    pub fn mix(self, other: Self, t: f32) -> Self {
        let t = t.clamp(0.0, 1.0);
        let l = |a: f32, b: f32| a + (b - a) * t;
        Self {
            r: l(self.r, other.r),
            g: l(self.g, other.g),
            b: l(self.b, other.b),
            a: l(self.a, other.a),
        }
    }

    /// Относительная яркость по WCAG.
    pub fn luminance(self) -> f32 {
        let f = |v: f32| {
            if v <= 0.039_28 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * f(self.r) + 0.7152 * f(self.g) + 0.0722 * f(self.b)
    }

    pub fn contrast(self, other: Self) -> f32 {
        let (a, b) = (self.luminance(), other.luminance());
        (a.max(b) + 0.05) / (a.min(b) + 0.05)
    }

    fn d2d(self) -> D2D1_COLOR_F {
        D2D1_COLOR_F {
            r: self.r,
            g: self.g,
            b: self.b,
            a: self.a,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(super) struct Rect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl Rect {
    pub const fn new(x: f32, y: f32, w: f32, h: f32) -> Self {
        Self { x, y, w, h }
    }

    pub fn r(self) -> f32 {
        self.x + self.w
    }

    pub fn b(self) -> f32 {
        self.y + self.h
    }

    pub fn cy(self) -> f32 {
        self.y + self.h / 2.0
    }

    pub fn cx(self) -> f32 {
        self.x + self.w / 2.0
    }

    pub fn contains(self, x: f32, y: f32) -> bool {
        x >= self.x && x < self.r() && y >= self.y && y < self.b()
    }

    pub fn inset(self, dx: f32, dy: f32) -> Self {
        Self::new(
            self.x + dx,
            self.y + dy,
            self.w - 2.0 * dx,
            self.h - 2.0 * dy,
        )
    }

    pub fn intersect(self, o: Self) -> Self {
        let x = self.x.max(o.x);
        let y = self.y.max(o.y);
        let r = self.r().min(o.r());
        let b = self.b().min(o.b());
        Self::new(x, y, (r - x).max(0.0), (b - y).max(0.0))
    }

    pub fn is_empty(self) -> bool {
        self.w <= 0.0 || self.h <= 0.0
    }

    fn d2d(self) -> D2D_RECT_F {
        D2D_RECT_F {
            left: self.x,
            top: self.y,
            right: self.r(),
            bottom: self.b(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Face {
    Ui,
    Icons,
}

/// Шрифт: размер в DIP, насыщенность, семейство.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct Font {
    pub size: u16,
    pub weight: u16,
    pub face: Face,
}

impl Font {
    pub const CAPTION: Self = Self::ui(12, 400);
    pub const BODY: Self = Self::ui(14, 400);
    pub const STRONG: Self = Self::ui(14, 600);
    pub const SUBTITLE: Self = Self::ui(20, 600);
    pub const TITLE: Self = Self::ui(28, 600);

    pub const fn ui(size: u16, weight: u16) -> Self {
        Self {
            size,
            weight,
            face: Face::Ui,
        }
    }

    pub const fn icon(size: u16) -> Self {
        Self {
            size,
            weight: 400,
            face: Face::Icons,
        }
    }

    /// Высота строки по шкале Fluent.
    pub fn line(self) -> f32 {
        match self.size {
            0..=12 => 16.0,
            13..=14 => 20.0,
            15..=20 => 28.0,
            _ => 36.0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Align {
    Left,
    Center,
    Right,
}

/// Команда отрисовки. Сцена собирается заново на каждый кадр.
#[derive(Clone, Debug)]
pub(super) enum Item {
    Fill {
        r: Rect,
        radius: f32,
        color: Color,
    },
    Stroke {
        r: Rect,
        radius: f32,
        color: Color,
        width: f32,
    },
    Ellipse {
        c: (f32, f32),
        rx: f32,
        ry: f32,
        color: Color,
    },
    /// Однострочный текст центрируется по вертикали и обрезается многоточием;
    /// многострочный выравнивается по верху.
    Text {
        r: Rect,
        text: String,
        font: Font,
        color: Color,
        align: Align,
        wrap: bool,
    },
    /// Ломаная; с `fill` — ещё и залитая до линии `base`.
    Poly {
        points: Vec<(f32, f32)>,
        color: Color,
        width: f32,
        fill: Option<(Color, f32)>,
    },
    Clip(Rect),
    Unclip,
}

#[derive(Clone, PartialEq, Eq)]
struct LayoutKey {
    text: String,
    font: Font,
    align: Align,
    wrap: bool,
    trim: bool,
    width: u32,
}

fn layout_hash(text: &str, font: Font, align: Align, wrap: bool, trim: bool, width: u32) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    text.hash(&mut h);
    font.hash(&mut h);
    align.hash(&mut h);
    wrap.hash(&mut h);
    trim.hash(&mut h);
    width.hash(&mut h);
    h.finish()
}

/// Размеры текста.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Metrics {
    pub w: f32,
    pub h: f32,
    pub lines: u32,
}

/// Кадр фонового изображения для отрисовки в Direct2D.
pub(super) struct BgDraw<'a> {
    pub serial: u64,
    pub width: u32,
    pub height: u32,
    pub frame_index: usize,
    pub frame_count: usize,
    pub bgra: &'a [u8],
    pub fit: crate::media::Fit,
    pub opacity: f32,
}

struct BgCache {
    serial: u64,
    bitmaps: Vec<Option<ID2D1Bitmap>>,
}

type LayoutBucket = Vec<(LayoutKey, IDWriteTextLayout, Metrics)>;
const MAX_LAYOUTS: usize = 3000;

pub(super) struct Gfx {
    d2d: ID2D1Factory,
    dw: IDWriteFactory,
    target: Option<ID2D1HwndRenderTarget>,
    brush: Option<ID2D1SolidColorBrush>,
    bg_cache: Option<BgCache>,
    size: (u32, u32),
    formats: RefCell<HashMap<(Font, Align, bool, bool), IDWriteTextFormat>>,
    layouts: RefCell<HashMap<u64, LayoutBucket>>,
    layout_order: RefCell<VecDeque<u64>>,
    text_family: HSTRING,
    display_family: HSTRING,
    icon_family: HSTRING,
}

impl Gfx {
    pub fn new() -> windows::core::Result<Self> {
        unsafe {
            let d2d: ID2D1Factory = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, None)?;
            let dw: IDWriteFactory = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED)?;
            let mut collection = None;
            dw.GetSystemFontCollection(&mut collection, false)?;
            let has = |name: &str| {
                collection.as_ref().is_some_and(|c| {
                    let mut index = 0;
                    let mut exists = BOOL(0);
                    c.FindFamilyName(&HSTRING::from(name), &mut index, &mut exists)
                        .is_ok()
                        && exists.as_bool()
                })
            };
            let variable = has("Segoe UI Variable Text");
            let pick = |first: &str, fallback: &str| {
                HSTRING::from(if variable { first } else { fallback })
            };
            let icon_family = HSTRING::from(if has("Segoe Fluent Icons") {
                "Segoe Fluent Icons"
            } else {
                "Segoe MDL2 Assets"
            });
            Ok(Self {
                d2d,
                dw,
                target: None,
                brush: None,
                bg_cache: None,
                size: (0, 0),
                formats: RefCell::new(HashMap::new()),
                layouts: RefCell::new(HashMap::new()),
                layout_order: RefCell::default(),
                text_family: pick("Segoe UI Variable Text", "Segoe UI"),
                display_family: pick("Segoe UI Variable Display", "Segoe UI"),
                icon_family,
            })
        }
    }

    fn format(
        &self,
        font: Font,
        align: Align,
        wrap: bool,
        trim: bool,
    ) -> Option<IDWriteTextFormat> {
        let key = (font, align, wrap, trim);
        if let Some(format) = self.formats.borrow().get(&key) {
            return Some(format.clone());
        }
        let family = match font.face {
            Face::Icons => &self.icon_family,
            Face::Ui if font.size >= 28 => &self.display_family,
            Face::Ui => &self.text_family,
        };
        let format = unsafe {
            let format = self
                .dw
                .CreateTextFormat(
                    family,
                    None,
                    DWRITE_FONT_WEIGHT(i32::from(font.weight)),
                    DWRITE_FONT_STYLE_NORMAL,
                    DWRITE_FONT_STRETCH_NORMAL,
                    f32::from(font.size),
                    &HSTRING::from("ru-RU"),
                )
                .ok()?;
            let _ = format.SetTextAlignment(match align {
                Align::Left => DWRITE_TEXT_ALIGNMENT_LEADING,
                Align::Center => DWRITE_TEXT_ALIGNMENT_CENTER,
                Align::Right => DWRITE_TEXT_ALIGNMENT_TRAILING,
            });
            let _ = format.SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_NEAR);
            let _ = format.SetWordWrapping(if wrap {
                DWRITE_WORD_WRAPPING_WRAP
            } else {
                DWRITE_WORD_WRAPPING_NO_WRAP
            });
            if trim && !wrap {
                let trimming = DWRITE_TRIMMING {
                    granularity: DWRITE_TRIMMING_GRANULARITY_CHARACTER,
                    delimiter: 0,
                    delimiterCount: 0,
                };
                if let Ok(sign) = self.dw.CreateEllipsisTrimmingSign(&format) {
                    let _ = format.SetTrimming(&trimming, &sign);
                }
            }
            format
        };
        self.formats.borrow_mut().insert(key, format.clone());
        Some(format)
    }

    fn layout(
        &self,
        text: &str,
        font: Font,
        align: Align,
        wrap: bool,
        trim: bool,
        width: f32,
    ) -> Option<(IDWriteTextLayout, Metrics)> {
        let width_q = (width.max(0.0) * 4.0) as u32;
        let hash = layout_hash(text, font, align, wrap, trim, width_q);
        if let Some(bucket) = self.layouts.borrow().get(&hash)
            && let Some((_, layout, metrics)) = bucket.iter().find(|(k, _, _)| {
                k.width == width_q
                    && k.font == font
                    && k.align == align
                    && k.wrap == wrap
                    && k.trim == trim
                    && k.text == text
            })
        {
            return Some((layout.clone(), *metrics));
        }
        let format = self.format(font, align, wrap, trim)?;
        let utf16: Vec<u16> = text.encode_utf16().collect();
        let layout = unsafe {
            self.dw
                .CreateTextLayout(&utf16, &format, width.max(1.0), 10_000.0)
                .ok()?
        };
        let mut m = DWRITE_TEXT_METRICS::default();
        unsafe { layout.GetMetrics(&mut m).ok()? };
        let metrics = Metrics {
            w: m.widthIncludingTrailingWhitespace,
            h: m.height,
            lines: m.lineCount,
        };
        // При изменении ширины окна вытесняем по одной старой раскладке.
        // Массовое освобождение тысяч COM-объектов задерживало один кадр.
        let mut cache = self.layouts.borrow_mut();
        let mut order = self.layout_order.borrow_mut();
        if order.len() >= MAX_LAYOUTS
            && let Some(oldest) = order.pop_front()
            && let Some(bucket) = cache.get_mut(&oldest)
        {
            if bucket.len() == 1 {
                cache.remove(&oldest);
            } else {
                bucket.remove(0);
            }
        }
        let key = LayoutKey {
            text: text.to_owned(),
            font,
            align,
            wrap,
            trim,
            width: width_q,
        };
        cache
            .entry(hash)
            .or_default()
            .push((key, layout.clone(), metrics));
        order.push_back(hash);
        Some((layout, metrics))
    }

    /// Размер текста: однострочного (`wrap == false`) или переносимого по ширине.
    pub fn measure(&self, text: &str, font: Font, wrap: bool, width: f32) -> Metrics {
        if text.is_empty() {
            return Metrics {
                w: 0.0,
                h: font.line(),
                lines: 1,
            };
        }
        self.layout(
            text,
            font,
            Align::Left,
            wrap,
            false,
            if wrap { width } else { 10_000.0 },
        )
        .map_or(
            Metrics {
                w: text.chars().count() as f32 * f32::from(font.size) * 0.55,
                h: font.line(),
                lines: 1,
            },
            |(_, m)| m,
        )
    }

    /// Смещение по x до позиции `index` (в UTF-16) в однострочном тексте.
    pub fn caret_x(&self, text: &str, font: Font, index: usize) -> f32 {
        if text.is_empty() || index == 0 {
            return 0.0;
        }
        let Some((layout, _)) = self.layout(text, font, Align::Left, false, false, 10_000.0) else {
            return 0.0;
        };
        let (mut x, mut y) = (0.0, 0.0);
        let mut hit = DWRITE_HIT_TEST_METRICS::default();
        unsafe {
            let _ = layout.HitTestTextPosition(index as u32, false, &mut x, &mut y, &mut hit);
        }
        x
    }

    /// Позиция (в UTF-16) под точкой `x` однострочного текста.
    pub fn hit_index(&self, text: &str, font: Font, x: f32) -> usize {
        if text.is_empty() {
            return 0;
        }
        let Some((layout, _)) = self.layout(text, font, Align::Left, false, false, 10_000.0) else {
            return 0;
        };
        let mut trailing = BOOL(0);
        let mut inside = BOOL(0);
        let mut hit = DWRITE_HIT_TEST_METRICS::default();
        unsafe {
            let _ = layout.HitTestPoint(x, 1.0, &mut trailing, &mut inside, &mut hit);
        }
        hit.textPosition as usize + usize::from(trailing.as_bool()) * hit.length as usize
    }

    /// Рисует сцену. `false`, если цель потеряна и кадр нужно повторить.
    #[allow(clippy::too_many_arguments)]
    pub fn render(
        &mut self,
        hwnd: isize,
        dpi: u32,
        size: (u32, u32),
        clear: Color,
        underlay: Option<Color>,
        bg: Option<BgDraw<'_>>,
        dim: Option<Color>,
        items: &[Item],
    ) -> bool {
        if size.0 == 0 || size.1 == 0 {
            return true;
        }
        if self.target.is_none() {
            let props = D2D1_RENDER_TARGET_PROPERTIES {
                r#type: D2D1_RENDER_TARGET_TYPE_DEFAULT,
                pixelFormat: D2D1_PIXEL_FORMAT {
                    format: DXGI_FORMAT_B8G8R8A8_UNORM,
                    alphaMode: D2D1_ALPHA_MODE_PREMULTIPLIED,
                },
                dpiX: 0.0,
                dpiY: 0.0,
                usage: D2D1_RENDER_TARGET_USAGE_NONE,
                minLevel: D2D1_FEATURE_LEVEL_DEFAULT,
            };
            let hwnd_props = D2D1_HWND_RENDER_TARGET_PROPERTIES {
                hwnd: WinHwnd(hwnd as *mut _),
                pixelSize: D2D_SIZE_U {
                    width: size.0,
                    height: size.1,
                },
                presentOptions: D2D1_PRESENT_OPTIONS_NONE,
            };
            match unsafe { self.d2d.CreateHwndRenderTarget(&props, &hwnd_props) } {
                Ok(target) => {
                    let Ok(brush) =
                        (unsafe { target.CreateSolidColorBrush(&Color::WHITE.d2d(), None) })
                    else {
                        return false;
                    };
                    self.brush = Some(brush);
                    self.target = Some(target);
                    self.bg_cache = None;
                    self.size = size;
                }
                Err(_) => return false,
            }
        }
        let (Some(target), Some(brush)) = (self.target.clone(), self.brush.clone()) else {
            self.discard_device();
            return false;
        };
        let bitmap = match bg.as_ref() {
            Some(bg) => self.ensure_bg_bitmap(&target, bg),
            None => {
                self.bg_cache = None;
                None
            }
        };
        let scale = 96.0 / dpi.max(96) as f32;
        let full = Rect::new(0.0, 0.0, size.0 as f32 * scale, size.1 as f32 * scale);
        unsafe {
            if self.size != size {
                if target
                    .Resize(&D2D_SIZE_U {
                        width: size.0,
                        height: size.1,
                    })
                    .is_err()
                {
                    self.discard_device();
                    return false;
                }
                self.size = size;
            }
            target.SetDpi(dpi as f32, dpi as f32);
            target.BeginDraw();
            target.SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE);
            target.SetAntialiasMode(D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
            target.Clear(Some(&clear.d2d()));
            if let Some(color) = underlay
                && color.a > 0.0
            {
                brush.SetColor(&color.d2d());
                target.FillRectangle(&full.d2d(), &brush);
            }
            if let (Some(bg), Some(bitmap)) = (bg.as_ref(), bitmap.as_ref())
                && bg.opacity > 0.0
            {
                let parts = crate::media::blits(
                    bg.fit,
                    (bg.width, bg.height),
                    (size.0 as i32, size.1 as i32),
                    crate::media::IRect::new(0, 0, size.0 as i32, size.1 as i32),
                );
                let opacity = bg.opacity.clamp(0.0, 1.0);
                for part in parts {
                    let dst = D2D_RECT_F {
                        left: part.dst.left as f32 * scale,
                        top: part.dst.top as f32 * scale,
                        right: part.dst.right as f32 * scale,
                        bottom: part.dst.bottom as f32 * scale,
                    };
                    let src = D2D_RECT_F {
                        left: part.src.left as f32,
                        top: part.src.top as f32,
                        right: part.src.right as f32,
                        bottom: part.src.bottom as f32,
                    };
                    target.DrawBitmap(
                        bitmap,
                        Some(&dst),
                        opacity,
                        D2D1_BITMAP_INTERPOLATION_MODE_LINEAR,
                        Some(&src),
                    );
                }
            }
            if let Some(dim_color) = dim
                && dim_color.a > 0.0
            {
                brush.SetColor(&dim_color.d2d());
                target.FillRectangle(&full.d2d(), &brush);
            }
            let mut clip_stack = vec![full];
            for item in items {
                self.draw(&target, &brush, item, &mut clip_stack);
            }
            while clip_stack.len() > 1 {
                target.PopAxisAlignedClip();
                clip_stack.pop();
            }
            if target.EndDraw(None, None).is_err() {
                self.discard_device();
                return false;
            }
        }
        true
    }

    fn discard_device(&mut self) {
        self.bg_cache = None;
        self.brush = None;
        self.target = None;
        self.size = (0, 0);
    }

    fn ensure_bg_bitmap(
        &mut self,
        target: &ID2D1HwndRenderTarget,
        bg: &BgDraw<'_>,
    ) -> Option<ID2D1Bitmap> {
        if bg.width == 0 || bg.height == 0 || bg.frame_count == 0 {
            return None;
        }
        let pitch = bg.width.checked_mul(4)?;
        if (pitch as usize).checked_mul(bg.height as usize)? != bg.bgra.len() {
            return None;
        }
        let reset = self
            .bg_cache
            .as_ref()
            .is_none_or(|c| c.serial != bg.serial || c.bitmaps.len() != bg.frame_count);
        if reset {
            self.bg_cache = Some(BgCache {
                serial: bg.serial,
                bitmaps: vec![None; bg.frame_count],
            });
        }
        let cache = self.bg_cache.as_mut()?;
        let slot = cache.bitmaps.get_mut(bg.frame_index)?;
        if let Some(bmp) = slot {
            return Some(bmp.clone());
        }
        let props = D2D1_BITMAP_PROPERTIES {
            pixelFormat: D2D1_PIXEL_FORMAT {
                format: DXGI_FORMAT_B8G8R8A8_UNORM,
                alphaMode: D2D1_ALPHA_MODE_PREMULTIPLIED,
            },
            dpiX: 96.0,
            dpiY: 96.0,
        };
        let created = unsafe {
            target.CreateBitmap(
                D2D_SIZE_U {
                    width: bg.width,
                    height: bg.height,
                },
                Some(bg.bgra.as_ptr().cast()),
                pitch,
                &props,
            )
        }
        .ok()?;
        *slot = Some(created.clone());
        Some(created)
    }

    fn draw(
        &self,
        target: &ID2D1HwndRenderTarget,
        brush: &ID2D1SolidColorBrush,
        item: &Item,
        clip_stack: &mut Vec<Rect>,
    ) {
        let active_clip = clip_stack
            .last()
            .copied()
            .unwrap_or(Rect::new(0.0, 0.0, 1e6, 1e6));
        let paint = |color: Color| unsafe { brush.SetColor(&color.d2d()) };
        unsafe {
            match item {
                Item::Fill { r, radius, color } => {
                    if color.a <= 0.0 || r.is_empty() || active_clip.intersect(*r).is_empty() {
                        return;
                    }
                    paint(*color);
                    if *radius > 0.0 {
                        target.FillRoundedRectangle(
                            &D2D1_ROUNDED_RECT {
                                rect: r.d2d(),
                                radiusX: *radius,
                                radiusY: *radius,
                            },
                            brush,
                        );
                    } else {
                        target.FillRectangle(&r.d2d(), brush);
                    }
                }
                Item::Stroke {
                    r,
                    radius,
                    color,
                    width,
                } => {
                    if color.a <= 0.0 || r.is_empty() || active_clip.intersect(*r).is_empty() {
                        return;
                    }
                    paint(*color);
                    let inner = r.inset(width / 2.0, width / 2.0);
                    target.DrawRoundedRectangle(
                        &D2D1_ROUNDED_RECT {
                            rect: inner.d2d(),
                            radiusX: (radius - width / 2.0).max(0.0),
                            radiusY: (radius - width / 2.0).max(0.0),
                        },
                        brush,
                        *width,
                        None,
                    );
                }
                Item::Ellipse { c, rx, ry, color } => {
                    let bounds = Rect::new(c.0 - rx, c.1 - ry, rx * 2.0, ry * 2.0);
                    if color.a <= 0.0 || active_clip.intersect(bounds).is_empty() {
                        return;
                    }
                    paint(*color);
                    target.FillEllipse(
                        &D2D1_ELLIPSE {
                            point: Vector2 { X: c.0, Y: c.1 },
                            radiusX: *rx,
                            radiusY: *ry,
                        },
                        brush,
                    );
                }
                Item::Text {
                    r,
                    text,
                    font,
                    color,
                    align,
                    wrap,
                } => {
                    if text.is_empty()
                        || color.a <= 0.0
                        || r.w <= 0.0
                        || active_clip.intersect(*r).is_empty()
                    {
                        return;
                    }
                    let Some((layout, m)) = self.layout(text, *font, *align, *wrap, true, r.w)
                    else {
                        return;
                    };
                    let y = if *wrap { r.y } else { r.y + (r.h - m.h) / 2.0 };
                    paint(*color);
                    target.DrawTextLayout(
                        Vector2 {
                            X: r.x,
                            Y: y.round(),
                        },
                        &layout,
                        brush,
                        D2D1_DRAW_TEXT_OPTIONS_NONE,
                    );
                }
                Item::Poly {
                    points,
                    color,
                    width,
                    fill,
                } => {
                    if points.len() < 2 {
                        return;
                    }
                    if let Some((fill, base)) = fill
                        && let Ok(path) = self.d2d.CreatePathGeometry()
                        && let Ok(sink) = path.Open()
                    {
                        let first = points[0];
                        sink.BeginFigure(
                            Vector2 {
                                X: first.0,
                                Y: *base,
                            },
                            D2D1_FIGURE_BEGIN_FILLED,
                        );
                        let mut line: Vec<Vector2> =
                            points.iter().map(|p| Vector2 { X: p.0, Y: p.1 }).collect();
                        line.push(Vector2 {
                            X: points[points.len() - 1].0,
                            Y: *base,
                        });
                        sink.AddLines(&line);
                        sink.EndFigure(D2D1_FIGURE_END_CLOSED);
                        if sink.Close().is_ok() {
                            paint(*fill);
                            target.FillGeometry(&path, brush, None);
                        }
                    }
                    paint(*color);
                    for pair in points.windows(2) {
                        target.DrawLine(
                            Vector2 {
                                X: pair[0].0,
                                Y: pair[0].1,
                            },
                            Vector2 {
                                X: pair[1].0,
                                Y: pair[1].1,
                            },
                            brush,
                            *width,
                            None,
                        );
                    }
                }
                Item::Clip(r) => {
                    target.PushAxisAlignedClip(&r.d2d(), D2D1_ANTIALIAS_MODE_ALIASED);
                    clip_stack.push(active_clip.intersect(*r));
                }
                Item::Unclip => {
                    if clip_stack.len() > 1 {
                        target.PopAxisAlignedClip();
                        clip_stack.pop();
                    }
                }
            }
        }
    }
}
