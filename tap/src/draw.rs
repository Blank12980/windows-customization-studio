//! Программная отрисовка элементов Проводника с премультиплицированной альфой.
//!
//! Обычные функции GDI (`FillRect`, `RoundRect`, `ExtTextOut`) обнуляют альфа-канал,
//! из-за чего DWM оставляет чёрные дыры на прозрачном фоне Проводника. Все примитивы
//! здесь рисуются в 32-битный DIB (`BI_RGB`, премультиплицированный BGRA) и переносятся
//! на целевой DC через `BitBlt(SRCCOPY)` или `AlphaBlend`.

use std::cell::RefCell;
use std::ffi::c_void;
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::RECT;
use windows_sys::Win32::Graphics::Gdi::*;

pub struct Canvas32 {
    pub dc: HDC,
    pub bitmap: HBITMAP,
    previous: HGDIOBJ,
    bits: *mut u8,
    pub width: i32,
    pub height: i32,
}

impl Canvas32 {
    pub fn new(width: i32, height: i32) -> Option<Self> {
        if width <= 0 || height <= 0 {
            return None;
        }
        unsafe {
            let screen = GetDC(null_mut());
            let mut info: BITMAPINFO = std::mem::zeroed();
            info.bmiHeader.biSize = size_of::<BITMAPINFOHEADER>() as u32;
            info.bmiHeader.biWidth = width;
            info.bmiHeader.biHeight = -height;
            info.bmiHeader.biPlanes = 1;
            info.bmiHeader.biBitCount = 32;
            info.bmiHeader.biCompression = BI_RGB;
            let mut bits: *mut c_void = null_mut();
            let bitmap = CreateDIBSection(screen, &info, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
            let dc = CreateCompatibleDC(screen);
            ReleaseDC(null_mut(), screen);
            if bitmap.is_null() || bits.is_null() || dc.is_null() {
                if !bitmap.is_null() {
                    DeleteObject(bitmap);
                }
                if !dc.is_null() {
                    DeleteDC(dc);
                }
                return None;
            }
            let previous = SelectObject(dc, bitmap);
            Some(Self {
                dc,
                bitmap,
                previous,
                bits: bits.cast(),
                width,
                height,
            })
        }
    }

    pub fn pixels_mut(&mut self) -> &mut [u8] {
        let len = self.width as usize * self.height as usize * 4;
        unsafe { std::slice::from_raw_parts_mut(self.bits, len) }
    }

    pub fn clear_rect_transparent(&mut self, width: i32, height: i32) {
        let w = width.clamp(0, self.width) as usize * 4;
        let h = height.clamp(0, self.height) as usize;
        let stride = self.width as usize * 4;
        let pixels = self.pixels_mut();
        for y in 0..h {
            let row = y * stride;
            pixels[row..row + w].fill(0);
        }
    }

    /// Рисует сглаженный скруглённый прямоугольник с премультиплицированной альфой поверх буфера.
    pub fn blend_round_rect(
        &mut self,
        rect: RECT,
        radius: f32,
        fill_rgb: u32,
        fill_alpha: u8,
        border: Option<(u32, u8)>,
    ) {
        let left = rect.left.max(0);
        let top = rect.top.max(0);
        let right = rect.right.min(self.width);
        let bottom = rect.bottom.min(self.height);
        let has_border = border.is_some_and(|b| b.1 > 0);
        if right <= left || bottom <= top || (fill_alpha == 0 && !has_border) {
            return;
        }
        // Быстрый целочисленный путь для прямоугольников без скругления и рамки.
        if radius <= 0.5 && !has_border {
            self.blend_rect(rect, fill_rgb, fill_alpha);
            return;
        }
        let rw = (rect.right - rect.left) as f32;
        let rh = (rect.bottom - rect.top) as f32;
        let half_w = rw * 0.5;
        let half_h = rh * 0.5;
        let r = radius.max(0.0).min(half_w).min(half_h);
        let cx = rect.left as f32 + half_w;
        let cy = rect.top as f32 + half_h;

        let fr = ((fill_rgb >> 16) & 0xff) as f32;
        let fg = ((fill_rgb >> 8) & 0xff) as f32;
        let fb = (fill_rgb & 0xff) as f32;
        let fa = f32::from(fill_alpha) / 255.0;

        let (br, bg, bb, ba) = match border {
            Some((rgb, a)) if a > 0 => (
                ((rgb >> 16) & 0xff) as f32,
                ((rgb >> 8) & 0xff) as f32,
                (rgb & 0xff) as f32,
                f32::from(a) / 255.0,
            ),
            _ => (0.0, 0.0, 0.0, 0.0),
        };

        let a_u32 = u32::from(fill_alpha);
        let inv_u32 = 255 - a_u32;
        let sr_u32 = ((fill_rgb >> 16) & 0xff) * a_u32;
        let sg_u32 = ((fill_rgb >> 8) & 0xff) * a_u32;
        let sb_u32 = (fill_rgb & 0xff) * a_u32;

        // Граница угловых полос: только там требуется sqrt().
        let corner_pad = (r.ceil() as i32 + 1).max(1);
        let y_mid_start = (rect.top + corner_pad).clamp(top, bottom);
        let y_mid_end = (rect.bottom - corner_pad).clamp(top, bottom);
        let x_mid_start = (rect.left + corner_pad).clamp(left, right);
        let x_mid_end = (rect.right - corner_pad).clamp(left, right);

        let w = self.width as usize;
        let pixels = self.pixels_mut();

        let blend_aa = |pixels: &mut [u8], idx: usize, dist: f32| {
            let cov = (0.5 - dist).clamp(0.0, 1.0);
            if cov <= 0.0 {
                return;
            }
            let mut src_a = fa * cov;
            let mut src_r = fr * src_a;
            let mut src_g = fg * src_a;
            let mut src_b = fb * src_a;
            if ba > 0.0 {
                let ring =
                    ((0.5 - dist).clamp(0.0, 1.0) - (-0.5 - dist).clamp(0.0, 1.0)).clamp(0.0, 1.0);
                if ring > 0.0 {
                    let b_a = ba * ring;
                    let inv_b = 1.0 - b_a;
                    src_r = br * b_a + src_r * inv_b;
                    src_g = bg * b_a + src_g * inv_b;
                    src_b = bb * b_a + src_b * inv_b;
                    src_a = b_a + src_a * inv_b;
                }
            }
            let inv = 1.0 - src_a;
            pixels[idx] = (src_b + f32::from(pixels[idx]) * inv).clamp(0.0, 255.0) as u8;
            pixels[idx + 1] = (src_g + f32::from(pixels[idx + 1]) * inv).clamp(0.0, 255.0) as u8;
            pixels[idx + 2] = (src_r + f32::from(pixels[idx + 2]) * inv).clamp(0.0, 255.0) as u8;
            pixels[idx + 3] =
                (src_a * 255.0 + f32::from(pixels[idx + 3]) * inv).clamp(0.0, 255.0) as u8;
        };

        for y in top..bottom {
            let py = y as f32 + 0.5;
            let row = y as usize * w * 4;
            let in_mid_y =
                !has_border && y >= y_mid_start && y < y_mid_end && x_mid_start < x_mid_end;
            if in_mid_y {
                for x in left..x_mid_start {
                    let px = x as f32 + 0.5;
                    let qx = (px - cx).abs() - (half_w - r);
                    let qy = (py - cy).abs() - (half_h - r);
                    let out_d = (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt();
                    blend_aa(
                        pixels,
                        row + x as usize * 4,
                        out_d + qx.max(qy).min(0.0) - r,
                    );
                }
                if a_u32 > 0 {
                    for x in x_mid_start..x_mid_end {
                        let idx = row + x as usize * 4;
                        pixels[idx] =
                            ((sb_u32 + u32::from(pixels[idx]) * inv_u32 + 127) / 255) as u8;
                        pixels[idx + 1] =
                            ((sg_u32 + u32::from(pixels[idx + 1]) * inv_u32 + 127) / 255) as u8;
                        pixels[idx + 2] =
                            ((sr_u32 + u32::from(pixels[idx + 2]) * inv_u32 + 127) / 255) as u8;
                        pixels[idx + 3] =
                            ((a_u32 * 255 + u32::from(pixels[idx + 3]) * inv_u32 + 127) / 255)
                                as u8;
                    }
                }
                for x in x_mid_end..right {
                    let px = x as f32 + 0.5;
                    let qx = (px - cx).abs() - (half_w - r);
                    let qy = (py - cy).abs() - (half_h - r);
                    let out_d = (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt();
                    blend_aa(
                        pixels,
                        row + x as usize * 4,
                        out_d + qx.max(qy).min(0.0) - r,
                    );
                }
            } else {
                for x in left..right {
                    let px = x as f32 + 0.5;
                    let qx = (px - cx).abs() - (half_w - r);
                    let qy = (py - cy).abs() - (half_h - r);
                    let out_d = if qx > 0.0 && qy > 0.0 {
                        (qx * qx + qy * qy).sqrt()
                    } else {
                        qx.max(0.0).max(qy.max(0.0))
                    };
                    blend_aa(
                        pixels,
                        row + x as usize * 4,
                        out_d + qx.max(qy).min(0.0) - r,
                    );
                }
            }
        }
    }

    /// Вертикальная или горизонтальная линия толщиной 1 px.
    pub fn blend_rect(&mut self, rect: RECT, rgb: u32, alpha: u8) {
        if alpha == 0 {
            return;
        }
        let left = rect.left.max(0);
        let top = rect.top.max(0);
        let right = rect.right.min(self.width);
        let bottom = rect.bottom.min(self.height);
        if right <= left || bottom <= top {
            return;
        }
        let a = u32::from(alpha);
        let inv = 255 - a;
        let sr = ((rgb >> 16) & 0xff) * a;
        let sg = ((rgb >> 8) & 0xff) * a;
        let sb = (rgb & 0xff) * a;
        let w = self.width as usize;
        let pixels = self.pixels_mut();
        for y in top..bottom {
            let row = y as usize * w * 4;
            for x in left..right {
                let idx = row + x as usize * 4;
                pixels[idx] = ((sb + u32::from(pixels[idx]) * inv + 127) / 255) as u8;
                pixels[idx + 1] = ((sg + u32::from(pixels[idx + 1]) * inv + 127) / 255) as u8;
                pixels[idx + 2] = ((sr + u32::from(pixels[idx + 2]) * inv + 127) / 255) as u8;
                pixels[idx + 3] = ((a * 255 + u32::from(pixels[idx + 3]) * inv + 127) / 255) as u8;
            }
        }
    }

    /// Рисует чёткий сглаженный шеврон сортировки (`^` или `v`) по центру `rect`.
    pub fn draw_chevron(&mut self, rect: RECT, up: bool, rgb: u32, alpha: u8) {
        let cx = (rect.left + rect.right) as f32 * 0.5;
        let cy = (rect.top + rect.bottom) as f32 * 0.5;
        let half_span = 3.6f32;
        let left = (cx - half_span - 2.0).floor() as i32;
        let right = (cx + half_span + 2.0).ceil() as i32;
        let top = (cy - 3.5).floor() as i32;
        let bottom = (cy + 3.5).ceil() as i32;

        let x0 = left.max(0);
        let y0 = top.max(0);
        let x1 = right.min(self.width);
        let y1 = bottom.min(self.height);
        if x1 <= x0 || y1 <= y0 || alpha == 0 {
            return;
        }
        let fr = ((rgb >> 16) & 0xff) as f32;
        let fg = ((rgb >> 8) & 0xff) as f32;
        let fb = (rgb & 0xff) as f32;
        let fa = f32::from(alpha) / 255.0;
        let w = self.width as usize;
        let pixels = self.pixels_mut();

        for y in y0..y1 {
            let py = y as f32 + 0.5;
            let row = y as usize * w * 4;
            for x in x0..x1 {
                let px = x as f32 + 0.5;
                let dx = (px - cx).abs();
                if dx > half_span + 1.0 {
                    continue;
                }
                let expected_y = if up {
                    cy - 1.6 + dx * 0.72
                } else {
                    cy + 1.6 - dx * 0.72
                };
                let dist = (py - expected_y).abs() * 0.8;
                let cov = (1.15 - dist).clamp(0.0, 1.0);
                if cov <= 0.0 {
                    continue;
                }
                let sa = fa * cov;
                let inv = 1.0 - sa;
                let idx = row + x as usize * 4;
                pixels[idx] = (fb * sa + f32::from(pixels[idx]) * inv).clamp(0.0, 255.0) as u8;
                pixels[idx + 1] =
                    (fg * sa + f32::from(pixels[idx + 1]) * inv).clamp(0.0, 255.0) as u8;
                pixels[idx + 2] =
                    (fr * sa + f32::from(pixels[idx + 2]) * inv).clamp(0.0, 255.0) as u8;
                pixels[idx + 3] =
                    (sa * 255.0 + f32::from(pixels[idx + 3]) * inv).clamp(0.0, 255.0) as u8;
            }
        }
    }
}

impl Drop for Canvas32 {
    fn drop(&mut self) {
        unsafe {
            SelectObject(self.dc, self.previous);
            DeleteObject(self.bitmap);
            DeleteDC(self.dc);
        }
    }
}

thread_local! {
    static SCRATCH: RefCell<Option<Canvas32>> = const { RefCell::new(None) };
}

pub fn with_scratch<R>(width: i32, height: i32, f: impl FnOnce(&mut Canvas32) -> R) -> Option<R> {
    if width <= 0 || height <= 0 {
        return None;
    }
    SCRATCH.with(|slot| {
        if let Ok(mut guard) = slot.try_borrow_mut() {
            let need_new = guard
                .as_ref()
                .is_none_or(|c| c.width < width || c.height < height);
            if need_new {
                let w = width.max(64);
                let h = height.max(32);
                *guard = Canvas32::new(w, h);
            }
            guard.as_mut().map(f)
        } else {
            // Защита от повторного входа (вложенная отрисовка UxTheme/GDI на том же потоке).
            let mut temp = Canvas32::new(width.max(32), height.max(24))?;
            Some(f(&mut temp))
        }
    })
}

/// Заливает `rect` на целевом DC полностью прозрачным (`0x00000000`, включая альфа-канал!).
pub fn fill_clear(hdc: HDC, rect: RECT) {
    let w = rect.right - rect.left;
    let h = rect.bottom - rect.top;
    if w <= 0 || h <= 0 {
        return;
    }
    let _ = with_scratch(w, h, |canvas| {
        canvas.clear_rect_transparent(w, h);
        unsafe { BitBlt(hdc, rect.left, rect.top, w, h, canvas.dc, 0, 0, SRCCOPY) };
    });
}

/// Очищает `rect` до прозрачного, рисует сглаженную пилюлю (и опциональную акцентную
/// полоску слева), затем переносит `BitBlt(SRCCOPY)` в `hdc`.
pub fn draw_pill_clear(
    hdc: HDC,
    rect: RECT,
    radius: f32,
    fill_rgb: u32,
    fill_alpha: u8,
    border: Option<(u32, u8)>,
    accent_bar: Option<u32>,
) {
    let w = rect.right - rect.left;
    let h = rect.bottom - rect.top;
    if w <= 0 || h <= 0 {
        return;
    }
    let _ = with_scratch(w, h, |canvas| {
        for y in 0..h as usize {
            let row = y * canvas.width as usize * 4;
            canvas.pixels_mut()[row..row + w as usize * 4].fill(0);
        }
        let local = RECT {
            left: 0,
            top: 0,
            right: w,
            bottom: h,
        };
        canvas.blend_round_rect(local, radius, fill_rgb, fill_alpha, border);
        if let Some(accent) = accent_bar {
            let bar_h = (h - 10).max(8).min(h - 2);
            let bar_top = (h - bar_h) / 2;
            let bar = RECT {
                left: 3,
                top: bar_top,
                right: 6,
                bottom: bar_top + bar_h,
            };
            canvas.blend_round_rect(bar, 1.5, accent, 255, None);
        }
        unsafe { BitBlt(hdc, rect.left, rect.top, w, h, canvas.dc, 0, 0, SRCCOPY) };
    });
}

/// Рисует в `hdc` сглаженный шеврон поверх прозрачного фона `rect`.
pub fn draw_chevron_over(hdc: HDC, rect: RECT, up: bool, rgb: u32, alpha: u8) {
    let w = rect.right - rect.left;
    let h = rect.bottom - rect.top;
    if w <= 0 || h <= 0 {
        return;
    }
    let _ = with_scratch(w, h, |canvas| {
        for y in 0..h as usize {
            let row = y * canvas.width as usize * 4;
            canvas.pixels_mut()[row..row + w as usize * 4].fill(0);
        }
        canvas.draw_chevron(
            RECT {
                left: 0,
                top: 0,
                right: w,
                bottom: h,
            },
            up,
            rgb,
            alpha,
        );
        let blend = BLENDFUNCTION {
            BlendOp: AC_SRC_OVER as u8,
            BlendFlags: 0,
            SourceConstantAlpha: 255,
            AlphaFormat: AC_SRC_ALPHA as u8,
        };
        unsafe { AlphaBlend(hdc, rect.left, rect.top, w, h, canvas.dc, 0, 0, w, h, blend) };
    });
}

/// Исправляет альфа-канал пикселей, нарисованных GDI поверх `Canvas32`, если альфа 0 при ненулевом RGB.
pub fn fix_gdi_text_alpha(canvas: &mut Canvas32, rect: RECT) {
    let left = rect.left.max(0);
    let top = rect.top.max(0);
    let right = rect.right.min(canvas.width);
    let bottom = rect.bottom.min(canvas.height);
    if right <= left || bottom <= top {
        return;
    }
    let w = canvas.width as usize;
    let pixels = canvas.pixels_mut();
    for y in top..bottom {
        let row = y as usize * w * 4;
        for x in left..right {
            let idx = row + x as usize * 4;
            if pixels[idx + 3] == 0 && (pixels[idx] | pixels[idx + 1] | pixels[idx + 2]) != 0 {
                let max_c = pixels[idx].max(pixels[idx + 1]).max(pixels[idx + 2]);
                pixels[idx + 3] = max_c;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sort_arrow_preserves_the_column_color_around_it() {
        let mut canvas = Canvas32::new(14, 8).unwrap();
        let area = RECT {
            left: 0,
            top: 0,
            right: 14,
            bottom: 8,
        };
        canvas.clear_rect_transparent(14, 8);
        canvas.blend_rect(area, 0x145477, 255);
        draw_chevron_over(canvas.dc, area, true, 0xffffff, 210);
        unsafe {
            GdiFlush();
        }
        let pixels = canvas.pixels_mut();
        assert_eq!(&pixels[..4], &[0x77, 0x54, 0x14, 255]);
        assert!(pixels.as_chunks::<4>().0.iter().any(|p| p[2] > 0x14));
    }

    #[test]
    fn blend_round_rect_fast_and_rounded_paths_stay_premultiplied() {
        let mut c = Canvas32::new(48, 24).expect("Canvas32 created");
        c.clear_rect_transparent(48, 24);
        // Быстрый путь (radius == 0, без рамки)
        c.blend_round_rect(
            RECT {
                left: 2,
                top: 2,
                right: 12,
                bottom: 10,
            },
            0.0,
            0x0080_4020,
            128,
            None,
        );
        // Оптимизированный путь со скруглением и без рамки
        c.blend_round_rect(
            RECT {
                left: 16,
                top: 2,
                right: 44,
                bottom: 20,
            },
            4.0,
            0x00FF_FFFF,
            100,
            None,
        );
        for chunk in c.pixels_mut().as_chunks::<4>().0 {
            assert!(chunk[0] <= chunk[3] && chunk[1] <= chunk[3] && chunk[2] <= chunk[3]);
        }
        // Центр прямоугольника без скругления получил альфу 128
        let idx = (5usize * 48 + 6) * 4;
        assert_eq!(c.pixels_mut()[idx + 3], 128);
        // Центр скруглённой пилюли получил альфу ~100
        let p_idx = (11usize * 48 + 30) * 4;
        assert!((98..=102).contains(&c.pixels_mut()[p_idx + 3]));
    }
}
