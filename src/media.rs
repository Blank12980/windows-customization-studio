//! Изображения для подложки окон Проводника: загрузка (в том числе GIF), подготовка
//! (прозрачность изображения, размытие, затемнение) и расчёт подгонки под окно.
//!
//! Модуль не обращается к Windows. Размытие и затемнение считаются один раз на
//! исходном размере кадров и сохраняются готовыми к показу, а при каждой
//! перерисовке остаётся только масштабирование.

use image::imageops::{self, FilterType};
use image::{AnimationDecoder, ImageDecoder, ImageFormat};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{Cursor, Read};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

/// Файл больше этого размера не читается.
pub(crate) const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Крупные неподвижные картинки уменьшаются до этой стороны.
pub(crate) const MAX_STILL_SIDE: u32 = 1920;
/// Кадры GIF уменьшаются до этой стороны, пока не уложатся в бюджет памяти.
pub(crate) const MAX_GIF_SIDE: u32 = 1280;
/// Предел памяти под кадры одной анимации.
pub(crate) const FRAME_BUDGET_BYTES: usize = 160 * 1024 * 1024;
const MAX_GIF_FRAMES: usize = 4096;
const MAX_DECODE_SIDE: u32 = 16384;
const MAX_DECODE_BYTES: u64 = 256 * 1024 * 1024;
/// Слишком короткая задержка кадра делает анимацию нагрузкой на процессор.
pub(crate) const MIN_DELAY_MS: u32 = 40;
const DEFAULT_DELAY_MS: u32 = 100;
/// Нижняя граница стороны кадра при подгонке под бюджет памяти.
#[cfg_attr(not(test), allow(dead_code))]
const MIN_GIF_SIDE: u32 = 240;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Fit {
    /// Заполнить окно целиком, лишнее обрезается.
    #[default]
    Cover,
    /// Показать картинку целиком, остаток закрасить цветом фона.
    Contain,
    /// Растянуть без сохранения пропорций.
    Stretch,
    /// Исходный размер по центру.
    Center,
    /// Повторять в исходном размере.
    Tile,
}

impl Fit {
    pub const ALL: [Self; 5] = [
        Self::Cover,
        Self::Contain,
        Self::Stretch,
        Self::Center,
        Self::Tile,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Cover => "Заполнить",
            Self::Contain => "Вписать",
            Self::Stretch => "Растянуть",
            Self::Center => "По центру",
            Self::Tile => "Мозаика",
        }
    }
}

pub(crate) struct Frame {
    /// Прямой (непремультиплицированный) RGBA, 8 бит на канал.
    pub rgba: Vec<u8>,
    pub delay_ms: u32,
}

pub(crate) struct Media {
    pub width: u32,
    pub height: u32,
    pub frames: Vec<Frame>,
}

impl Media {
    #[cfg(test)]
    pub fn is_animated(&self) -> bool {
        self.frames.len() > 1
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let file = fs::File::open(path).map_err(|error| format!("Файл недоступен: {error}."))?;
        let meta = file
            .metadata()
            .map_err(|error| format!("Файл недоступен: {error}."))?;
        if !meta.is_file() {
            return Err("Это не файл.".into());
        }
        if meta.len() > MAX_FILE_BYTES {
            return Err(format!(
                "Файл больше {} МБ.",
                MAX_FILE_BYTES / (1024 * 1024)
            ));
        }
        let mut bytes = Vec::with_capacity(meta.len() as usize);
        file.take(MAX_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| format!("Файл не прочитан: {error}."))?;
        Self::decode(&bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() as u64 > MAX_FILE_BYTES {
            return Err(format!(
                "Файл больше {} МБ.",
                MAX_FILE_BYTES / (1024 * 1024)
            ));
        }
        match image::guess_format(bytes) {
            Ok(ImageFormat::Gif) => decode_gif(bytes),
            Ok(format) => decode_still(bytes, format),
            Err(_) => Err("Формат не распознан. Подходят PNG, JPEG, BMP, GIF и WebP.".into()),
        }
    }
}

fn describe(error: image::ImageError) -> String {
    format!("Изображение не открылось: {error}.")
}

/// Размер после уменьшения так, чтобы большая сторона не превышала `max`.
pub(crate) fn scale_to(width: u32, height: u32, max: u32) -> (u32, u32) {
    let longest = width.max(height);
    if longest <= max || longest == 0 {
        return (width.max(1), height.max(1));
    }
    let scale = f64::from(max) / f64::from(longest);
    (
        ((f64::from(width) * scale).round() as u32).max(1),
        ((f64::from(height) * scale).round() as u32).max(1),
    )
}

fn decode_limits() -> image::Limits {
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_DECODE_SIDE);
    limits.max_image_height = Some(MAX_DECODE_SIDE);
    limits.max_alloc = Some(MAX_DECODE_BYTES);
    limits
}

fn check_canvas(decoder: &impl ImageDecoder) -> Result<(), String> {
    let (w, h) = decoder.dimensions();
    if w == 0
        || h == 0
        || w > MAX_DECODE_SIDE
        || h > MAX_DECODE_SIDE
        || u64::from(w) * u64::from(h) * 4 > MAX_DECODE_BYTES
        || decoder.total_bytes() > MAX_DECODE_BYTES
    {
        return Err("Изображение слишком большое для обработки.".into());
    }
    Ok(())
}

fn decode_still(bytes: &[u8], format: ImageFormat) -> Result<Media, String> {
    let mut reader = image::ImageReader::with_format(Cursor::new(bytes), format);
    reader.limits(decode_limits());
    let decoder = reader.into_decoder().map_err(describe)?;
    check_canvas(&decoder)?;
    let mut rgba = image::DynamicImage::from_decoder(decoder)
        .map_err(describe)?
        .into_rgba8();
    let (width, height) = scale_to(rgba.width(), rgba.height(), MAX_STILL_SIDE);
    if (width, height) != rgba.dimensions() {
        rgba = imageops::resize(&rgba, width, height, FilterType::Triangle);
    }
    Ok(Media {
        width,
        height,
        frames: vec![Frame {
            rgba: rgba.into_raw(),
            delay_ms: 0,
        }],
    })
}

/// Сторона кадра, при которой `count` кадров умещаются в бюджет памяти.
#[cfg(test)]
fn gif_side_for(width: u32, height: u32, count: usize) -> u32 {
    let mut side = MAX_GIF_SIDE;
    loop {
        let (w, h) = scale_to(width, height, side);
        let total = count.saturating_mul(w as usize * h as usize * 4);
        if total <= FRAME_BUDGET_BYTES || side <= MIN_GIF_SIDE {
            return side;
        }
        side = (side * 4 / 5).max(MIN_GIF_SIDE);
    }
}

/// Прореживает кадры вдвое, суммируя задержки, пока они не уложатся в бюджет.
fn decimate(frames: &mut Vec<Frame>) {
    let mut kept = Vec::with_capacity(frames.len() / 2 + 1);
    let mut iter = std::mem::take(frames).into_iter();
    while let Some(mut first) = iter.next() {
        if let Some(second) = iter.next() {
            first.delay_ms = first.delay_ms.saturating_add(second.delay_ms);
        }
        kept.push(first);
    }
    *frames = kept;
}

fn decode_gif(bytes: &[u8]) -> Result<Media, String> {
    let mut decoder = image::codecs::gif::GifDecoder::new(Cursor::new(bytes)).map_err(describe)?;
    check_canvas(&decoder)?;
    decoder.set_limits(decode_limits()).map_err(describe)?;
    let (width, height) = decoder.dimensions();
    let (target_w, target_h) = scale_to(width, height, MAX_GIF_SIDE);

    let mut frames: Vec<Frame> = Vec::new();
    let mut total_bytes = 0usize;
    let mut keep_every = 1usize;
    let mut seen = 0usize;

    for frame in decoder.into_frames() {
        let frame = frame.map_err(describe)?;
        let (numerator, denominator) = frame.delay().numer_denom_ms();
        let delay = numerator
            .checked_div(denominator)
            .unwrap_or(DEFAULT_DELAY_MS)
            .max(MIN_DELAY_MS);
        seen += 1;
        if !(seen - 1).is_multiple_of(keep_every) {
            if let Some(last) = frames.last_mut() {
                last.delay_ms = last.delay_ms.saturating_add(delay);
            }
            continue;
        }
        let mut buffer = frame.into_buffer();
        if buffer.dimensions() != (target_w, target_h) {
            buffer = imageops::resize(&buffer, target_w, target_h, FilterType::Triangle);
        }
        let rgba = buffer.into_raw();
        total_bytes = total_bytes.saturating_add(rgba.len());
        frames.push(Frame {
            rgba,
            delay_ms: delay,
        });
        if frames.len() > MAX_GIF_FRAMES || total_bytes > FRAME_BUDGET_BYTES {
            decimate(&mut frames);
            total_bytes = frames.iter().map(|f| f.rgba.len()).sum();
            keep_every = keep_every.saturating_mul(2);
        }
    }
    if frames.is_empty() {
        return Err("В GIF нет кадров.".into());
    }
    Ok(Media {
        width: target_w,
        height: target_h,
        frames,
    })
}

/// Как подготовить кадры: цвет подложки, прозрачность картинки, размытие и затемнение.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Look {
    /// Цвет под картинкой, 0x00RRGGBB.
    pub base: u32,
    /// Непрозрачность картинки над цветом, %.
    pub opacity: u8,
    /// Сила размытия, 0–100.
    pub blur: u8,
    /// Сила затемнения, 0–100.
    pub dim: u8,
    /// Цвет затемнения, 0x00RRGGBB.
    pub dim_color: u32,
}

/// Готовые к показу кадры: непрозрачный BGRA, строки сверху вниз.
pub(crate) struct Prepared {
    pub width: u32,
    pub height: u32,
    pub frames: Vec<PreparedFrame>,
}

pub(crate) struct PreparedFrame {
    pub bgra: Vec<u8>,
    pub delay_ms: u32,
}

fn channels(rgb: u32) -> [u32; 3] {
    [(rgb >> 16) & 0xff, (rgb >> 8) & 0xff, rgb & 0xff]
}

fn mix(from: u32, to: u32, percent: u32) -> u32 {
    (from * (100 - percent) + to * percent + 50) / 100
}

/// Сплошной цвет с затемнением: один пиксель, который окно растягивает.
pub(crate) fn prepare_color(look: &Look) -> Prepared {
    let base = channels(look.base);
    let dim = channels(look.dim_color);
    let percent = u32::from(look.dim.min(100));
    let [red, green, blue] = [0, 1, 2].map(|i| mix(base[i], dim[i], percent) as u8);
    Prepared {
        width: 1,
        height: 1,
        frames: vec![PreparedFrame {
            bgra: vec![blue, green, red, 255],
            delay_ms: 0,
        }],
    }
}

pub(crate) fn prepare(media: &Media, look: &Look, cancelled: &AtomicBool) -> Option<Prepared> {
    let process = |frame: &Frame| {
        if cancelled.load(Ordering::Relaxed) {
            return None;
        }
        Some(PreparedFrame {
            bgra: prepare_frame(&frame.rgba, media.width, media.height, look),
            delay_ms: frame.delay_ms,
        })
    };
    let frames = if media.frames.len() >= 4 {
        let threads = std::thread::available_parallelism()
            .map_or(2, usize::from)
            .div_ceil(2)
            .clamp(1, 4)
            .min(media.frames.len());
        let chunk_size = media.frames.len().div_ceil(threads);
        std::thread::scope(|scope| {
            let handles: Vec<_> = media
                .frames
                .chunks(chunk_size)
                .map(|chunk| {
                    scope.spawn(move || chunk.iter().map(process).collect::<Option<Vec<_>>>())
                })
                .collect();
            let mut out = Vec::with_capacity(media.frames.len());
            for handle in handles {
                // Не отдаём неполную анимацию. Граница фоновой задачи
                // превратит сбой подготовки в ошибку всего изображения.
                out.extend(
                    handle
                        .join()
                        .unwrap_or_else(|err| std::panic::resume_unwind(err))?,
                );
            }
            Some(out)
        })?
    } else {
        media
            .frames
            .iter()
            .map(process)
            .collect::<Option<Vec<_>>>()?
    };
    (!cancelled.load(Ordering::Relaxed)).then_some(Prepared {
        width: media.width,
        height: media.height,
        frames,
    })
}

fn prepare_frame(rgba: &[u8], width: u32, height: u32, look: &Look) -> Vec<u8> {
    let (w, h) = (width as usize, height as usize);
    let base = channels(look.base);
    let opacity = u32::from(look.opacity.min(100));
    let mut out = vec![0u8; w * h * 4];
    for (pixel, source) in out
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(rgba.as_chunks::<4>().0)
    {
        // Вес картинки: её собственная альфа, умноженная на заданную непрозрачность.
        let weight = u32::from(source[3]) * opacity / 100;
        let red = (u32::from(source[0]) * weight + base[0] * (255 - weight) + 127) / 255;
        let green = (u32::from(source[1]) * weight + base[1] * (255 - weight) + 127) / 255;
        let blue = (u32::from(source[2]) * weight + base[2] * (255 - weight) + 127) / 255;
        pixel.copy_from_slice(&[blue as u8, green as u8, red as u8, 255]);
    }
    let sigma = f64::from(look.blur.min(100)) / 100.0 * 0.05 * f64::from(width.min(height));
    if sigma >= 0.5 {
        gaussian_blur(&mut out, w, h, sigma);
    }
    let percent = u32::from(look.dim.min(100));
    if percent > 0 {
        let dim = channels(look.dim_color);
        let (red, green, blue) = (dim[0], dim[1], dim[2]);
        for pixel in out.as_chunks_mut::<4>().0 {
            pixel[0] = mix(u32::from(pixel[0]), blue, percent) as u8;
            pixel[1] = mix(u32::from(pixel[1]), green, percent) as u8;
            pixel[2] = mix(u32::from(pixel[2]), red, percent) as u8;
        }
    }
    out
}

/// Радиусы трёх последовательных блочных размытий, приближающих гауссово с `sigma`.
fn box_radii(sigma: f64) -> [usize; 3] {
    let passes = 3.0;
    let ideal = (12.0 * sigma * sigma / passes + 1.0).sqrt();
    let mut lower = ideal.floor() as i64;
    if lower % 2 == 0 {
        lower -= 1;
    }
    lower = lower.max(1);
    let upper = lower + 2;
    let lower_f = lower as f64;
    let split = ((12.0 * sigma * sigma
        - passes * lower_f * lower_f
        - 4.0 * passes * lower_f
        - 3.0 * passes)
        / (-4.0 * lower_f - 4.0))
        .round() as i64;
    [0, 1, 2].map(|pass| {
        let size = if pass < split { lower } else { upper };
        ((size - 1) / 2).max(0) as usize
    })
}

/// Горизонтальное скользящее среднее: строки обрабатываются последовательно.
fn box_pass_horizontal(
    src: &[u8],
    dst: &mut [u8],
    width: usize,
    height: usize,
    radius: usize,
    channels: usize,
) {
    if radius == 0 || width == 0 || height == 0 {
        dst.copy_from_slice(src);
        return;
    }
    let channels = channels.min(4);
    let size = (2 * radius + 1) as u32;
    let half = size / 2;
    let last = width - 1;
    let row_stride = width * 4;
    for y in 0..height {
        let origin = y * row_stride;
        let src_row = &src[origin..origin + row_stride];
        let dst_row = &mut dst[origin..origin + row_stride];
        let mut sum = [0u32; 4];
        for (c, slot) in sum.iter_mut().enumerate().take(channels) {
            *slot = (radius as u32 + 1) * u32::from(src_row[c]);
        }
        for k in 1..=radius {
            let off = k.min(last) * 4;
            for (c, slot) in sum.iter_mut().enumerate().take(channels) {
                *slot += u32::from(src_row[off + c]);
            }
        }
        for x in 0..width {
            let dst_off = x * 4;
            let add_off = (x + radius + 1).min(last) * 4;
            let drop_off = x.saturating_sub(radius) * 4;
            for (c, slot) in sum.iter_mut().enumerate().take(channels) {
                dst_row[dst_off + c] = ((*slot + half) / size) as u8;
                *slot = *slot + u32::from(src_row[add_off + c]) - u32::from(src_row[drop_off + c]);
            }
            if channels < 4 {
                dst_row[dst_off + 3] = src_row[dst_off + 3];
            }
        }
    }
}

/// Вертикальное скользящее среднее в порядке строк (дружественно к кэшу L1).
fn box_pass_vertical(
    src: &[u8],
    dst: &mut [u8],
    width: usize,
    height: usize,
    radius: usize,
    channels: usize,
) {
    if radius == 0 || width == 0 || height == 0 {
        dst.copy_from_slice(src);
        return;
    }
    let channels = channels.min(4);
    let size = (2 * radius + 1) as u32;
    let half = size / 2;
    let last = height - 1;
    let row_stride = width * 4;
    let mut sums = vec![[0u32; 4]; width];
    let row0 = &src[..row_stride];
    for (x, slot) in sums.iter_mut().enumerate() {
        let off = x * 4;
        for c in 0..channels {
            slot[c] = (radius as u32 + 1) * u32::from(row0[off + c]);
        }
    }
    for k in 1..=radius {
        let row = &src[k.min(last) * row_stride..][..row_stride];
        for (x, slot) in sums.iter_mut().enumerate() {
            let off = x * 4;
            for c in 0..channels {
                slot[c] += u32::from(row[off + c]);
            }
        }
    }
    for y in 0..height {
        let add_row = &src[(y + radius + 1).min(last) * row_stride..][..row_stride];
        let drop_row = &src[y.saturating_sub(radius) * row_stride..][..row_stride];
        let src_row = &src[y * row_stride..][..row_stride];
        let dst_row = &mut dst[y * row_stride..][..row_stride];
        for (x, slot) in sums.iter_mut().enumerate() {
            let off = x * 4;
            for c in 0..channels {
                dst_row[off + c] = ((slot[c] + half) / size) as u8;
                slot[c] = slot[c] + u32::from(add_row[off + c]) - u32::from(drop_row[off + c]);
            }
            if channels < 4 {
                dst_row[off + 3] = src_row[off + 3];
            }
        }
    }
}

fn blur_channels_direct(bgra: &mut [u8], width: usize, height: usize, sigma: f64, channels: usize) {
    if width == 0 || height == 0 || sigma <= 0.0 {
        return;
    }
    let mut scratch = vec![0u8; bgra.len()];
    for radius in box_radii(sigma) {
        let radius = radius
            .min(width.saturating_sub(1))
            .min(height.saturating_sub(1));
        box_pass_horizontal(bgra, &mut scratch, width, height, radius, channels);
        box_pass_vertical(&scratch, bgra, width, height, radius, channels);
    }
}

fn blur_channels(bgra: &mut [u8], width: usize, height: usize, sigma: f64, channels: usize) {
    if width == 0 || height == 0 || sigma <= 0.0 {
        return;
    }
    let channels = channels.min(4);
    if sigma >= 3.5 && width >= 256 && height >= 256 {
        let factor = if sigma >= 10.0 && width >= 512 && height >= 512 {
            4usize
        } else {
            2usize
        };
        let sw = (width / factor).max(1);
        let sh = (height / factor).max(1);
        let area = (factor * factor) as u32;
        let half = area / 2;
        let mut small = vec![0u8; sw * sh * 4];
        for sy in 0..sh {
            let y_base = sy * factor;
            for sx in 0..sw {
                let x_base = sx * factor;
                let mut acc = [0u32; 4];
                for dy in 0..factor {
                    let row = &bgra[(y_base + dy) * width * 4..];
                    for dx in 0..factor {
                        let off = (x_base + dx) * 4;
                        for (c, slot) in acc.iter_mut().enumerate().take(channels) {
                            *slot += u32::from(row[off + c]);
                        }
                    }
                }
                let dst_off = (sy * sw + sx) * 4;
                for (c, &sum) in acc.iter().enumerate().take(channels) {
                    small[dst_off + c] = ((sum + half) / area) as u8;
                }
                if channels < 4 {
                    small[dst_off + 3] = 255;
                }
            }
        }
        blur_channels_direct(&mut small, sw, sh, sigma / factor as f64, channels);
        let x_lut: Vec<(usize, usize, u32)> = (0..width)
            .map(|x| {
                let u = ((x as f64 + 0.5) * (sw as f64) / (width as f64) - 0.5)
                    .clamp(0.0, (sw - 1) as f64);
                let x0 = u.floor() as usize;
                let x1 = (x0 + 1).min(sw - 1);
                let fx = ((u - x0 as f64) * 256.0).round() as u32;
                (x0, x1, fx)
            })
            .collect();
        for y in 0..height {
            let v = ((y as f64 + 0.5) * (sh as f64) / (height as f64) - 0.5)
                .clamp(0.0, (sh - 1) as f64);
            let y0 = v.floor() as usize;
            let y1 = (y0 + 1).min(sh - 1);
            let fy = ((v - y0 as f64) * 256.0).round() as u32;
            let wy0 = 256 - fy;
            let wy1 = fy;
            let r0 = &small[y0 * sw * 4..][..sw * 4];
            let r1 = &small[y1 * sw * 4..][..sw * 4];
            let dst_row = &mut bgra[y * width * 4..][..width * 4];
            for (x, &(x0, x1, fx)) in x_lut.iter().enumerate() {
                let wx0 = 256 - fx;
                let wx1 = fx;
                let off00 = x0 * 4;
                let off10 = x1 * 4;
                let dst_off = x * 4;
                for c in 0..channels {
                    let top = u32::from(r0[off00 + c]) * wx0 + u32::from(r0[off10 + c]) * wx1;
                    let bot = u32::from(r1[off00 + c]) * wx0 + u32::from(r1[off10 + c]) * wx1;
                    dst_row[dst_off + c] = ((top * wy0 + bot * wy1 + (1 << 15)) >> 16) as u8;
                }
            }
        }
        return;
    }
    blur_channels_direct(bgra, width, height, sigma, channels);
}

/// Гауссово размытие приближением из трёх блочных проходов по обеим осям.
pub(crate) fn gaussian_blur(bgra: &mut [u8], width: usize, height: usize, sigma: f64) {
    blur_channels(bgra, width, height, sigma, 3);
}

/// Гауссово размытие всех четырёх каналов премультиплицированного BGRA.
pub(crate) fn gaussian_blur_premul(bgra: &mut [u8], width: usize, height: usize, sigma: f64) {
    blur_channels(bgra, width, height, sigma, 4);
}

/// Целочисленный прямоугольник: левый и верхний края включены, правый и нижний нет.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct IRect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl IRect {
    pub fn new(left: i32, top: i32, right: i32, bottom: i32) -> Self {
        Self {
            left,
            top,
            right,
            bottom,
        }
    }

    pub fn width(self) -> i32 {
        self.right - self.left
    }

    pub fn height(self) -> i32 {
        self.bottom - self.top
    }

    fn intersect(self, other: Self) -> Option<Self> {
        let result = Self::new(
            self.left.max(other.left),
            self.top.max(other.top),
            self.right.min(other.right),
            self.bottom.min(other.bottom),
        );
        (result.width() > 0 && result.height() > 0).then_some(result)
    }
}

/// Один вызов копирования: часть картинки `src` в область окна `dst`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Blit {
    pub src: IRect,
    pub dst: IRect,
}

/// Верхний предел числа плиток в режиме «Мозаика».
const MAX_TILES: usize = 4096;

/// Где окажется картинка на холсте (экране или самом окне) и какие её части видны в
/// окне `window` (в координатах холста). Результат задаёт области окна, которые надо
/// закрасить; остальное окно остаётся цветом фона.
pub(crate) fn blits(fit: Fit, image: (u32, u32), canvas: (i32, i32), window: IRect) -> Vec<Blit> {
    let (iw, ih) = (image.0 as i32, image.1 as i32);
    if iw <= 0 || ih <= 0 || canvas.0 <= 0 || canvas.1 <= 0 {
        return Vec::new();
    }
    if fit == Fit::Tile {
        return tile_blits(iw, ih, window);
    }
    let (cw, ch) = (f64::from(canvas.0), f64::from(canvas.1));
    let (fw, fh) = (f64::from(iw), f64::from(ih));
    let (dest_w, dest_h) = match fit {
        Fit::Cover => {
            let scale = (cw / fw).max(ch / fh);
            (fw * scale, fh * scale)
        }
        Fit::Contain => {
            let scale = (cw / fw).min(ch / fh);
            (fw * scale, fh * scale)
        }
        Fit::Stretch => (cw, ch),
        Fit::Center | Fit::Tile => (fw, fh),
    };
    let dest_x = (cw - dest_w) / 2.0;
    let dest_y = (ch - dest_h) / 2.0;
    let dest = IRect::new(
        dest_x.round() as i32,
        dest_y.round() as i32,
        (dest_x + dest_w).round() as i32,
        (dest_y + dest_h).round() as i32,
    );
    let Some(visible) = dest.intersect(window) else {
        return Vec::new();
    };
    let sx = fw / f64::from(dest.width().max(1));
    let sy = fh / f64::from(dest.height().max(1));
    let map_x = |x: i32| (f64::from(x - dest.left) * sx).round().clamp(0.0, fw) as i32;
    let map_y = |y: i32| (f64::from(y - dest.top) * sy).round().clamp(0.0, fh) as i32;
    let src = IRect::new(
        map_x(visible.left),
        map_y(visible.top),
        map_x(visible.right),
        map_y(visible.bottom),
    );
    if src.width() <= 0 || src.height() <= 0 {
        return Vec::new();
    }
    vec![Blit {
        src,
        dst: IRect::new(
            visible.left - window.left,
            visible.top - window.top,
            visible.right - window.left,
            visible.bottom - window.top,
        ),
    }]
}

fn tile_blits(iw: i32, ih: i32, window: IRect) -> Vec<Blit> {
    let first_col = window.left.div_euclid(iw);
    let first_row = window.top.div_euclid(ih);
    let mut result = Vec::new();
    let mut row = first_row;
    while row * ih < window.bottom {
        let mut col = first_col;
        while col * iw < window.right {
            let tile = IRect::new(col * iw, row * ih, (col + 1) * iw, (row + 1) * ih);
            if let Some(visible) = tile.intersect(window) {
                result.push(Blit {
                    src: IRect::new(
                        visible.left - tile.left,
                        visible.top - tile.top,
                        visible.right - tile.left,
                        visible.bottom - tile.top,
                    ),
                    dst: IRect::new(
                        visible.left - window.left,
                        visible.top - window.top,
                        visible.right - window.left,
                        visible.bottom - window.top,
                    ),
                });
                if result.len() > MAX_TILES {
                    return Vec::new();
                }
            }
            col += 1;
        }
        row += 1;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rgba(width: u32, height: u32, color: [u8; 4]) -> Vec<u8> {
        std::iter::repeat_n(color, (width * height) as usize)
            .flatten()
            .collect()
    }

    fn look() -> Look {
        Look {
            base: 0x00_20_40_60,
            opacity: 100,
            blur: 0,
            dim: 0,
            dim_color: 0,
        }
    }

    #[test]
    fn scale_keeps_aspect_and_never_enlarges() {
        assert_eq!(scale_to(1000, 500, 2000), (1000, 500));
        assert_eq!(scale_to(4000, 2000, 2000), (2000, 1000));
        assert_eq!(scale_to(1000, 4000, 2000), (500, 2000));
        assert_eq!(scale_to(0, 0, 100), (1, 1));
    }

    #[test]
    fn opaque_image_replaces_the_base_color() {
        let out = prepare_frame(&rgba(2, 2, [200, 100, 50, 255]), 2, 2, &look());
        assert_eq!(&out[..4], &[50, 100, 200, 255], "порядок каналов BGRA");
    }

    #[test]
    fn image_opacity_blends_with_the_base_color() {
        let mut half = look();
        half.opacity = 0;
        let out = prepare_frame(&rgba(1, 1, [200, 100, 50, 255]), 1, 1, &half);
        assert_eq!(
            &out[..4],
            &[0x60, 0x40, 0x20, 255],
            "виден только цвет фона"
        );

        half.opacity = 50;
        let out = prepare_frame(&rgba(1, 1, [255, 255, 255, 255]), 1, 1, &half);
        // Примерно середина между белым и красным каналом фона (0x20).
        assert!(
            (i32::from(out[2]) - 143).abs() <= 1,
            "красный канал {}",
            out[2]
        );
    }

    #[test]
    fn transparent_pixels_show_the_base_color() {
        let out = prepare_frame(&rgba(1, 1, [255, 0, 0, 0]), 1, 1, &look());
        assert_eq!(&out[..4], &[0x60, 0x40, 0x20, 255]);
    }

    #[test]
    fn dim_moves_every_pixel_toward_the_dim_color() {
        let mut dark = look();
        dark.dim = 100;
        dark.dim_color = 0x00_00_00_00;
        let out = prepare_frame(&rgba(2, 1, [200, 100, 50, 255]), 2, 1, &dark);
        assert_eq!(&out[..4], &[0, 0, 0, 255]);

        dark.dim = 50;
        let out = prepare_frame(&rgba(1, 1, [200, 100, 50, 255]), 1, 1, &dark);
        assert_eq!(&out[..3], &[25, 50, 100]);
    }

    #[test]
    fn blur_keeps_a_flat_color_and_softens_an_edge() {
        let mut flat = rgba(32, 32, [80, 120, 160, 255]);
        let mut bgra: Vec<u8> = flat
            .as_chunks::<4>()
            .0
            .iter()
            .flat_map(|p| [p[2], p[1], p[0], 255])
            .collect();
        gaussian_blur(&mut bgra, 32, 32, 4.0);
        assert!(
            bgra.as_chunks::<4>()
                .0
                .iter()
                .all(|p| *p == [160, 120, 80, 255])
        );
        flat.clear();

        // Левая половина чёрная, правая белая: после размытия у границы серые значения.
        let mut edge = vec![0u8; 32 * 32 * 4];
        for y in 0..32 {
            for x in 0..32 {
                let value = if x < 16 { 0 } else { 255 };
                edge[(y * 32 + x) * 4..][..4].copy_from_slice(&[value, value, value, 255]);
            }
        }
        gaussian_blur(&mut edge, 32, 32, 3.0);
        let near = edge[(16 * 32 + 15) * 4];
        let far_left = edge[(16 * 32) * 4];
        let far_right = edge[(16 * 32 + 31) * 4];
        assert!(near > 20 && near < 235, "граница размыта: {near}");
        assert!(
            far_left < 10 && far_right > 245,
            "дальние края почти не тронуты"
        );
    }

    #[test]
    fn blur_radii_grow_with_sigma() {
        let small: usize = box_radii(2.0).iter().sum();
        let large: usize = box_radii(20.0).iter().sum();
        assert!(large > small * 4);
        assert_eq!(box_radii(0.1).iter().sum::<usize>(), 0);
    }

    #[test]
    fn solid_color_is_a_single_dimmed_pixel() {
        let mut solid = look();
        solid.dim = 50;
        solid.dim_color = 0;
        let prepared = prepare_color(&solid);
        assert_eq!((prepared.width, prepared.height), (1, 1));
        assert_eq!(&prepared.frames[0].bgra, &[0x30, 0x20, 0x10, 255]);
    }

    #[test]
    fn cover_fills_the_window_and_crops_the_overflow() {
        // Картинка 200×100 на холсте 100×100: масштаб 1, по бокам обрезается по 50.
        let out = blits(
            Fit::Cover,
            (200, 100),
            (100, 100),
            IRect::new(0, 0, 100, 100),
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].dst, IRect::new(0, 0, 100, 100));
        assert_eq!(out[0].src, IRect::new(50, 0, 150, 100));
    }

    #[test]
    fn contain_leaves_bars_that_stay_the_base_color() {
        let out = blits(
            Fit::Contain,
            (200, 100),
            (100, 100),
            IRect::new(0, 0, 100, 100),
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].dst, IRect::new(0, 25, 100, 75));
        assert_eq!(out[0].src, IRect::new(0, 0, 200, 100));
    }

    #[test]
    fn stretch_maps_the_whole_image() {
        let out = blits(
            Fit::Stretch,
            (50, 20),
            (100, 100),
            IRect::new(0, 0, 100, 100),
        );
        assert_eq!(out[0].src, IRect::new(0, 0, 50, 20));
        assert_eq!(out[0].dst, IRect::new(0, 0, 100, 100));
    }

    #[test]
    fn center_uses_the_original_size() {
        let out = blits(
            Fit::Center,
            (40, 20),
            (100, 100),
            IRect::new(0, 0, 100, 100),
        );
        assert_eq!(out[0].dst, IRect::new(30, 40, 70, 60));
        assert_eq!(out[0].src, IRect::new(0, 0, 40, 20));
    }

    #[test]
    fn a_window_over_part_of_the_canvas_sees_only_its_part() {
        // Привязка к экрану: холст 200×100, окно в правой половине.
        let out = blits(
            Fit::Stretch,
            (200, 100),
            (200, 100),
            IRect::new(100, 0, 200, 100),
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].src, IRect::new(100, 0, 200, 100));
        assert_eq!(out[0].dst, IRect::new(0, 0, 100, 100));
        // Окно целиком за пределами картинки ничего не показывает.
        let none = blits(Fit::Center, (10, 10), (200, 200), IRect::new(0, 0, 20, 20));
        assert!(none.is_empty());
    }

    #[test]
    fn tiles_repeat_at_the_original_size() {
        let out = blits(Fit::Tile, (30, 30), (100, 100), IRect::new(0, 0, 70, 40));
        // 3 колонки (30+30+10) и 2 строки (30+10).
        assert_eq!(out.len(), 6);
        let covered: i32 = out.iter().map(|b| b.dst.width() * b.dst.height()).sum();
        assert_eq!(covered, 70 * 40);
        // Окно со смещением начинает с середины плитки.
        let shifted = blits(Fit::Tile, (30, 30), (100, 100), IRect::new(15, 0, 45, 30));
        assert_eq!(shifted[0].src, IRect::new(15, 0, 30, 30));
        assert_eq!(shifted[0].dst, IRect::new(0, 0, 15, 30));
    }

    #[test]
    fn a_one_pixel_tile_does_not_explode() {
        assert!(
            blits(
                Fit::Tile,
                (1, 1),
                (1000, 1000),
                IRect::new(0, 0, 1000, 1000)
            )
            .is_empty()
        );
    }

    fn two_frame_gif() -> Vec<u8> {
        use image::codecs::gif::{GifEncoder, Repeat};
        use image::{Delay, Frame as GifFrame, RgbaImage};
        let mut bytes = Vec::new();
        {
            let mut encoder = GifEncoder::new(&mut bytes);
            encoder.set_repeat(Repeat::Infinite).unwrap();
            for color in [[255, 0, 0, 255], [0, 0, 255, 255]] {
                let image = RgbaImage::from_pixel(8, 6, image::Rgba(color));
                let delay = Delay::from_numer_denom_ms(80, 1);
                encoder
                    .encode_frame(GifFrame::from_parts(image, 0, 0, delay))
                    .unwrap();
            }
        }
        bytes
    }

    #[test]
    fn oversized_gif_canvas_is_rejected_before_decoding() {
        let mut bytes = two_frame_gif();
        bytes[6..8].copy_from_slice(&65535u16.to_le_bytes());
        assert!(Media::decode(&bytes).is_err());
    }

    #[test]
    fn animated_gif_keeps_frames_and_delays() {
        let media = Media::decode(&two_frame_gif()).expect("GIF читается");
        assert!(media.is_animated());
        assert_eq!((media.width, media.height), (8, 6));
        assert_eq!(media.frames.len(), 2);
        assert!(media.frames.iter().all(|frame| frame.delay_ms == 80));
        assert_eq!(&media.frames[0].rgba[..3], &[255, 0, 0]);
        assert_eq!(&media.frames[1].rgba[..3], &[0, 0, 255]);
    }

    #[test]
    fn short_gif_delays_are_raised_to_the_minimum() {
        use image::codecs::gif::GifEncoder;
        use image::{Delay, Frame as GifFrame, RgbaImage};
        let mut bytes = Vec::new();
        {
            let mut encoder = GifEncoder::new(&mut bytes);
            for _ in 0..2 {
                let image = RgbaImage::from_pixel(4, 4, image::Rgba([1, 2, 3, 255]));
                encoder
                    .encode_frame(GifFrame::from_parts(
                        image,
                        0,
                        0,
                        Delay::from_numer_denom_ms(10, 1),
                    ))
                    .unwrap();
            }
        }
        let media = Media::decode(&bytes).unwrap();
        assert!(media.frames.iter().all(|f| f.delay_ms >= MIN_DELAY_MS));
    }

    #[test]
    fn png_is_decoded_as_a_single_frame() {
        let image = image::RgbaImage::from_pixel(5, 3, image::Rgba([9, 8, 7, 255]));
        let mut bytes = Vec::new();
        image
            .write_to(&mut Cursor::new(&mut bytes), ImageFormat::Png)
            .unwrap();
        let media = Media::decode(&bytes).unwrap();
        assert!(!media.is_animated());
        assert_eq!((media.width, media.height), (5, 3));
    }

    #[test]
    fn garbage_is_rejected_with_a_readable_message() {
        let error = Media::decode(b"definitely not an image").err().unwrap();
        assert!(error.contains("PNG"), "{error}");
        assert!(Media::load(Path::new("Z:/нет/такого/файла.png")).is_err());
    }

    #[test]
    fn decimation_halves_frames_and_keeps_total_time() {
        let mut frames: Vec<Frame> = (0..5)
            .map(|_| Frame {
                rgba: vec![0; 4],
                delay_ms: 50,
            })
            .collect();
        let before: u32 = frames.iter().map(|f| f.delay_ms).sum();
        decimate(&mut frames);
        assert_eq!(frames.len(), 3);
        assert_eq!(frames.iter().map(|f| f.delay_ms).sum::<u32>(), before);
    }

    #[test]
    fn gif_side_shrinks_to_fit_the_memory_budget() {
        assert_eq!(gif_side_for(640, 480, 10), MAX_GIF_SIDE.min(MAX_GIF_SIDE));
        let many = gif_side_for(1920, 1080, 400);
        assert!((MIN_GIF_SIDE..MAX_GIF_SIDE).contains(&many));
    }

    #[test]
    fn gaussian_blur_premul_blurs_alpha_and_keeps_flat_color() {
        let mut flat: Vec<u8> = std::iter::repeat_n([80u8, 120, 160, 200], 16 * 16)
            .flatten()
            .collect();
        gaussian_blur_premul(&mut flat, 16, 16, 3.0);
        assert!(
            flat.as_chunks::<4>()
                .0
                .iter()
                .all(|p| *p == [80, 120, 160, 200])
        );

        let mut edge = vec![0u8; 32 * 32 * 4];
        for y in 0..32 {
            for x in 16..32 {
                edge[(y * 32 + x) * 4..][..4].copy_from_slice(&[255, 255, 255, 255]);
            }
        }
        gaussian_blur_premul(&mut edge, 32, 32, 3.0);
        let near_alpha = edge[(16 * 32 + 15) * 4 + 3];
        let far_left_alpha = edge[(16 * 32) * 4 + 3];
        let far_right_alpha = edge[(16 * 32 + 31) * 4 + 3];
        assert!(
            near_alpha > 20 && near_alpha < 235,
            "alpha edge blurred: {near_alpha}"
        );
        assert!(far_left_alpha < 10 && far_right_alpha > 245);
    }

    #[test]
    fn blur_softens_a_vertical_edge_and_pyramid_keeps_flat_and_edges() {
        let mut v_edge = vec![0u8; 32 * 32 * 4];
        for y in 16..32 {
            for x in 0..32 {
                v_edge[(y * 32 + x) * 4..][..4].copy_from_slice(&[255, 255, 255, 42]);
            }
        }
        gaussian_blur(&mut v_edge, 32, 32, 3.0);
        let near = v_edge[(15 * 32 + 16) * 4];
        let far_top = v_edge[16 * 4];
        let far_bottom = v_edge[(31 * 32 + 16) * 4];
        assert!(near > 20 && near < 235, "вертикальная граница: {near}");
        assert!(far_top < 10 && far_bottom > 245);
        assert_eq!(v_edge[(20 * 32 + 5) * 4 + 3], 42, "альфа не тронута");

        for sigma in [4.0, 12.0] {
            let mut flat: Vec<u8> = std::iter::repeat_n([80u8, 120, 160, 77], 512 * 512)
                .flatten()
                .collect();
            gaussian_blur(&mut flat, 512, 512, sigma);
            assert!(
                flat.as_chunks::<4>()
                    .0
                    .iter()
                    .all(|p| *p == [80, 120, 160, 77]),
                "flat color preserved at sigma={sigma}"
            );

            let mut split = vec![0u8; 512 * 512 * 4];
            for y in 0..512 {
                for x in 256..512 {
                    split[(y * 512 + x) * 4..][..4].copy_from_slice(&[240, 200, 160, 200]);
                }
            }
            gaussian_blur_premul(&mut split, 512, 512, sigma);
            let near_val = split[(256 * 512 + 255) * 4];
            let near_a = split[(256 * 512 + 255) * 4 + 3];
            let far_left = split[(256 * 512) * 4];
            let far_right = split[(256 * 512 + 511) * 4];
            assert!(
                near_val > 20 && near_val < 220 && near_a > 20 && near_a < 185,
                "pyramid blurred edge at sigma={sigma}: b={near_val} a={near_a}"
            );
            assert!(far_left < 5 && far_right > 235);
        }
    }
}
