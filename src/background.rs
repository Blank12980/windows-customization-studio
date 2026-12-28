//! Одно задание — один результат. Сигнал окну всегда следует за записью в канал.

use crate::media::Media;
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;
use windows_sys::Win32::Foundation::{ERROR_NOT_ENOUGH_QUOTA, GetLastError, HWND};
use windows_sys::Win32::UI::WindowsAndMessaging::PostMessageW;

pub(crate) fn spawn<T: Send + 'static>(
    name: &'static str,
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
    notify: impl FnOnce() + Send + 'static,
) -> io::Result<Receiver<io::Result<T>>> {
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name(name.into())
        .spawn(move || {
            // После паники состояние задания не используется повторно. В UI не
            // пересылаем содержимое panic payload: там могут быть данные пользователя.
            let result = catch_unwind(AssertUnwindSafe(work)).unwrap_or_else(|_| {
                Err(io::Error::other(format!(
                    "Фоновая задача {name} аварийно завершилась."
                )))
            });
            if tx.send(result).is_ok() {
                notify();
            }
        })?;
    Ok(rx)
}

pub(crate) fn notify(hwnd: usize, message: u32, index: usize) -> impl FnOnce() + Send {
    move || {
        if hwnd == 0 {
            return;
        }
        for delay in [0, 10, 50, 200] {
            if delay > 0 {
                std::thread::sleep(Duration::from_millis(delay));
            }
            // В очередь уходят только числа. Окно к этому моменту могло закрыться.
            if unsafe { PostMessageW(hwnd as HWND, message, index, 0) } != 0
                || unsafe { GetLastError() } != ERROR_NOT_ENOUGH_QUOTA
            {
                break;
            }
        }
    }
}

/// Ключ остаётся на стороне потребителя, чтобы сопоставить даже ошибку
/// декодирования с актуальным выбором файла и параметров.
pub(crate) struct ImageJob<K, T> {
    pub key: K,
    result: Receiver<io::Result<(Arc<Media>, T)>>,
}

impl<K, T: Send + 'static> ImageJob<K, T> {
    pub fn start(
        key: K,
        path: String,
        cached: Option<Arc<Media>>,
        prepare: impl FnOnce(&Media) -> T + Send + 'static,
        notify: impl FnOnce() + Send + 'static,
    ) -> io::Result<Self> {
        let result = spawn(
            "takt-image",
            move || {
                use windows_sys::Win32::System::Threading::{
                    GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_BELOW_NORMAL,
                };
                unsafe { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL) };
                let media = match cached {
                    Some(media) => media,
                    None => Arc::new(
                        Media::load(std::path::Path::new(&path)).map_err(io::Error::other)?,
                    ),
                };
                let output = prepare(&media);
                Ok((media, output))
            },
            notify,
        )?;
        Ok(Self { key, result })
    }

    pub fn poll(&self) -> Option<io::Result<(Arc<Media>, T)>> {
        match self.result.try_recv() {
            Ok(result) => Some(result),
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => {
                Some(Err(io::Error::other("Подготовка изображения прервана.")))
            }
        }
    }
}
