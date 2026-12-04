//! Асинхронная загрузка и подготовка фонового изображения или GIF окна Такта.

use super::gfx::BgDraw;
use super::theme::AppBackground;
use crate::backdrop;
use crate::media::{self, Fit, Media};
use std::path::Path;
use std::sync::{Arc, Mutex};
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_APP};

/// Фоновая подготовка изображения окна закончилась.
pub(super) const MSG_APP_BG: u32 = WM_APP + 12;

/// Кадр, готовый для Direct2D (`DXGI_FORMAT_B8G8R8A8_UNORM`, премультиплицированная альфа).
pub(super) struct BgFrame {
    pub bgra: Vec<u8>,
    pub delay_ms: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct BgStatus {
    pub frames: usize,
    pub preparing: bool,
    pub error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PrepKey {
    path: String,
    stamp: (u64, u64),
    blur: u8,
}

struct JobResult {
    key: PrepKey,
    media: Option<Arc<Media>>,
    frames: Result<Vec<BgFrame>, String>,
}

/// Состояние фонового изображения окна Такта и кэш декодированных кадров.
#[derive(Default)]
pub(super) struct AppBg {
    media: Option<(String, (u64, u64), Arc<Media>)>,
    wanted: Option<PrepKey>,
    ready: Option<PrepKey>,
    job: Option<Arc<Mutex<Option<JobResult>>>>,
    frames: Vec<BgFrame>,
    width: u32,
    height: u32,
    frame_index: usize,
    serial: u64,
    error: Option<String>,
}

/// Переводит прямой RGBA в премультиплицированный BGRA для Direct2D.
pub(super) fn rgba_to_premul_bgra(rgba: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; rgba.len()];
    for (dst, src) in out
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(rgba.as_chunks::<4>().0)
    {
        let a = u32::from(src[3]);
        dst[0] = ((u32::from(src[2]) * a + 127) / 255) as u8;
        dst[1] = ((u32::from(src[1]) * a + 127) / 255) as u8;
        dst[2] = ((u32::from(src[0]) * a + 127) / 255) as u8;
        dst[3] = src[3];
    }
    out
}

/// Готовит кадры картинки с учётом размытия.
pub(super) fn prepare_frames(media: &Media, blur: u8) -> Vec<BgFrame> {
    let (w, h) = (media.width as usize, media.height as usize);
    let sigma = f64::from(blur.min(100)) / 100.0 * 0.05 * f64::from(media.width.min(media.height));
    media
        .frames
        .iter()
        .map(|frame| {
            let mut bgra = rgba_to_premul_bgra(&frame.rgba);
            if sigma >= 0.5 {
                media::gaussian_blur_premul(&mut bgra, w, h, sigma);
            }
            BgFrame {
                bgra,
                delay_ms: frame.delay_ms,
            }
        })
        .collect()
}

impl AppBg {
    pub fn status(&self) -> BgStatus {
        BgStatus {
            frames: self.frames.len(),
            preparing: self.job.is_some(),
            error: self.error.clone(),
        }
    }

    /// Синхронизирует загрузку и подготовку фона с настройками.
    pub fn sync(&mut self, cfg: &AppBackground, notify: HWND) {
        if !cfg.enabled || cfg.image.is_empty() {
            let had = !self.frames.is_empty() || self.error.is_some();
            self.frames.clear();
            self.width = 0;
            self.height = 0;
            self.frame_index = 0;
            self.wanted = None;
            self.ready = None;
            self.error = None;
            if had {
                self.serial = self.serial.wrapping_add(1);
            }
            return;
        }
        if !cfg.animate {
            self.frame_index = 0;
        }
        let key = PrepKey {
            path: cfg.image.clone(),
            stamp: backdrop::file_stamp(&cfg.image),
            blur: cfg.blur,
        };
        self.wanted = Some(key.clone());
        if self.ready.as_ref() == Some(&key) || self.job.is_some() {
            return;
        }
        let cached = self
            .media
            .as_ref()
            .filter(|(path, stamp, _)| *path == key.path && *stamp == key.stamp)
            .map(|(_, _, media)| Arc::clone(media));
        let slot = Arc::new(Mutex::new(None));
        let worker_slot = Arc::clone(&slot);
        let notify_raw = notify as isize;
        std::thread::spawn(move || {
            let (media, frames) = match cached {
                Some(media) => (Some(Arc::clone(&media)), Ok(media)),
                None => match Media::load(Path::new(&key.path)) {
                    Ok(media) => {
                        let media = Arc::new(media);
                        (Some(Arc::clone(&media)), Ok(media))
                    }
                    Err(error) => (None, Err(error)),
                },
            };
            let frames = frames.map(|media| prepare_frames(&media, key.blur));
            if let Ok(mut guard) = worker_slot.lock() {
                *guard = Some(JobResult { key, media, frames });
            }
            if notify_raw != 0 {
                unsafe { PostMessageW(notify_raw as HWND, MSG_APP_BG, 0, 0) };
            }
        });
        self.job = Some(slot);
    }

    /// Забирает готовые кадры из фонового потока. `true`, если состояние обновилось.
    pub fn poll(&mut self, cfg: &AppBackground, notify: HWND) -> bool {
        let result = self
            .job
            .as_ref()
            .and_then(|slot| slot.lock().ok().and_then(|mut guard| guard.take()));
        let Some(result) = result else {
            return false;
        };
        self.job = None;
        if let Some(media) = result.media {
            self.width = media.width;
            self.height = media.height;
            self.media = Some((result.key.path.clone(), result.key.stamp, media));
        }
        self.ready = Some(result.key);
        self.frame_index = 0;
        self.serial = self.serial.wrapping_add(1);
        match result.frames {
            Ok(frames) => {
                self.frames = frames;
                self.error = None;
            }
            Err(error) => {
                self.frames.clear();
                self.error = Some(error);
            }
        }
        if self.wanted != self.ready {
            self.sync(cfg, notify);
        }
        true
    }

    /// Текущий кадр для отрисовки в Direct2D.
    pub fn current(&self, fit: Fit, opacity: f32) -> Option<BgDraw<'_>> {
        if self.frames.is_empty() || self.width == 0 || self.height == 0 {
            return None;
        }
        let index = self.frame_index % self.frames.len();
        Some(BgDraw {
            serial: self.serial,
            width: self.width,
            height: self.height,
            frame_index: index,
            frame_count: self.frames.len(),
            bgra: &self.frames[index].bgra,
            fit,
            opacity,
        })
    }

    /// Переключает на следующий кадр анимации и возвращает задержку до следующего.
    pub fn advance(&mut self) -> Option<u32> {
        if self.frames.len() < 2 {
            return None;
        }
        self.frame_index = (self.frame_index + 1) % self.frames.len();
        Some(
            self.frames[self.frame_index]
                .delay_ms
                .max(media::MIN_DELAY_MS),
        )
    }

    /// Задержка текущего кадра, если изображение анимировано.
    pub fn next_delay_ms(&self) -> Option<u32> {
        if self.frames.len() < 2 {
            return None;
        }
        let index = self.frame_index % self.frames.len();
        Some(self.frames[index].delay_ms.max(media::MIN_DELAY_MS))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::media::Frame;

    #[test]
    fn rgba_to_premul_bgra_swaps_channels_and_premultiplies() {
        let out = rgba_to_premul_bgra(&[200, 100, 50, 255, 200, 100, 50, 0, 255, 128, 0, 128]);
        assert_eq!(&out[0..4], &[50, 100, 200, 255]);
        assert_eq!(&out[4..8], &[0, 0, 0, 0]);
        // 128/255 * 255 ≈ 128, 128/255 * 128 ≈ 64
        assert_eq!(out[8], 0);
        assert!((i32::from(out[9]) - 64).abs() <= 1);
        assert!((i32::from(out[10]) - 128).abs() <= 1);
        assert_eq!(out[11], 128);
    }

    #[test]
    fn prepare_frames_applies_blur_and_advance_loops_gif_frames() {
        let media = Media {
            width: 32,
            height: 32,
            frames: vec![
                Frame {
                    rgba: vec![255; 32 * 32 * 4],
                    delay_ms: 60,
                },
                Frame {
                    rgba: vec![0; 32 * 32 * 4],
                    delay_ms: 10,
                },
            ],
        };
        let frames = prepare_frames(&media, 50);
        assert_eq!(frames.len(), 2);

        let mut bg = AppBg {
            frames,
            width: 32,
            height: 32,
            serial: 1,
            ..Default::default()
        };
        assert_eq!(bg.next_delay_ms(), Some(60));
        assert_eq!(bg.current(Fit::Cover, 0.8).unwrap().frame_index, 0);
        assert_eq!(bg.advance(), Some(media::MIN_DELAY_MS));
        assert_eq!(bg.current(Fit::Cover, 0.8).unwrap().frame_index, 1);
        assert_eq!(bg.advance(), Some(60));
        assert_eq!(bg.current(Fit::Cover, 0.8).unwrap().frame_index, 0);
    }
}
