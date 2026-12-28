//! Содержимое окна через Windows Graphics Capture.
//!
//! В отличие от `PrintWindow`, который заставляет Проводник заново рисовать XAML на
//! каждый снимок (около 37 мс процессорного времени на снимок вместе с Проводником и
//! DWM), этот способ присылает кадр только тогда, когда содержимое окна изменилось:
//! в покое кадров нет совсем. Кадр приходит с настоящим альфа-каналом
//! (премультиплицированный BGRA): вне области окна он прозрачен, заливка панели
//! почти непрозрачна, значки непрозрачны. Захват не зависит от слоя окна, поэтому
//! работает и для панели, спрятанной альфой 1/255.

use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use windows::Foundation::TypedEventHandler;
use windows::Graphics::Capture::{
    Direct3D11CaptureFramePool, GraphicsCaptureItem, GraphicsCaptureSession,
};
use windows::Graphics::DirectX::Direct3D11::IDirect3DDevice;
use windows::Graphics::DirectX::DirectXPixelFormat;
use windows::Win32::Foundation::{HMODULE, HWND};
use windows::Win32::Graphics::Direct3D::{D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_WARP};
use windows::Win32::Graphics::Direct3D11::{
    D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAP_READ,
    D3D11_MAPPED_SUBRESOURCE, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D,
};
use windows::Win32::Graphics::Dxgi::IDXGIDevice;
use windows::Win32::System::WinRT::Direct3D11::{
    CreateDirect3D11DeviceFromDXGIDevice, IDirect3DDxgiInterfaceAccess,
};
use windows::Win32::System::WinRT::Graphics::Capture::IGraphicsCaptureItemInterop;
use windows::Win32::System::WinRT::{RO_INIT_MULTITHREADED, RoInitialize, RoUninitialize};
use windows::core::{IInspectable, Interface, factory};
use windows_sys::Win32::UI::WindowsAndMessaging::{PostThreadMessageW, WM_APP};

/// У меню отдельный лимит: зависание службы при закрытии всплывающего
/// окна не должно исчерпать все места для захвата панелей.
static BARS: AtomicUsize = AtomicUsize::new(0);
static POPUPS: AtomicUsize = AtomicUsize::new(0);

struct Permit(&'static AtomicUsize);

impl Permit {
    fn acquire(counter: &'static AtomicUsize) -> Option<Self> {
        let mut current = counter.load(Ordering::Acquire);
        loop {
            if current >= 8 {
                return None;
            }
            match counter.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(Self(counter)),
                Err(actual) => current = actual,
            }
        }
    }
}
impl Drop for Permit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct Apartment;
impl Drop for Apartment {
    fn drop(&mut self) {
        // SAFETY: Владелец создаётся только после RoInitialize в том же потоке.
        unsafe { RoUninitialize() };
    }
}

struct Slot {
    frame: Vec<u8>,
    fresh: bool,
    progress: Instant,
}

/// Только передача готовых пикселей. Ни один вызов WGC, включая Close,
/// не выполняется в потоке наложений или с захваченным мьютексом.
pub(crate) struct Feed {
    slot: Arc<Mutex<Slot>>,
    cancelled: Arc<AtomicBool>,
    worker: JoinHandle<()>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Poll {
    Frame,
    Idle,
    Lost,
}

impl Feed {
    pub fn start(
        hwnd: isize,
        pid: u32,
        width: i32,
        height: i32,
        owner: u32,
        taskbar: bool,
    ) -> Option<Self> {
        let permit = Permit::acquire(if taskbar { &BARS } else { &POPUPS })?;
        Self::spawn(move |slot, cancelled| {
            let _permit = permit;
            if unsafe { RoInitialize(RO_INIT_MULTITHREADED) }.is_err() {
                return;
            }
            let _apartment = Apartment;
            let Some(device) = Device::new() else { return };
            let mut actual_pid = 0;
            unsafe {
                windows_sys::Win32::UI::WindowsAndMessaging::GetWindowThreadProcessId(
                    hwnd as _,
                    &mut actual_pid,
                )
            };
            if cancelled.load(Ordering::Acquire) || actual_pid == 0 || actual_pid != pid {
                return;
            }
            let Some(mut source) = Grabber::new(&device, hwnd, width, height) else {
                return;
            };
            let mut pixels = Vec::new();
            let mut failures = 0;
            let mut pending = false;
            while !cancelled.load(Ordering::Acquire) {
                let ready = source.take_ready();
                let updated = ready && source.latest(&mut pixels);
                if updated {
                    failures = 0;
                    pending = true;
                } else if ready {
                    failures += 1;
                    if failures >= 3 {
                        break;
                    }
                }
                if cancelled.load(Ordering::Acquire) {
                    break;
                }
                let mut wake = false;
                if let Ok(mut current) = slot.try_lock() {
                    current.progress = Instant::now();
                    if pending {
                        pending = false;
                        std::mem::swap(&mut current.frame, &mut pixels);
                        wake = !current.fresh;
                        current.fresh = true;
                    }
                }
                if wake && owner != 0 {
                    unsafe { PostThreadMessageW(owner, WM_APP, 0, 0) };
                }
                thread::park_timeout(Duration::from_millis(if pending { 1 } else { 125 }));
            }
        })
    }

    fn spawn(run: impl FnOnce(Arc<Mutex<Slot>>, Arc<AtomicBool>) + Send + 'static) -> Option<Self> {
        let slot = Arc::new(Mutex::new(Slot {
            frame: Vec::new(),
            fresh: false,
            progress: Instant::now(),
        }));
        let cancelled = Arc::new(AtomicBool::new(false));
        let (output, stop) = (Arc::clone(&slot), Arc::clone(&cancelled));
        let worker = thread::Builder::new()
            .name("takt-capture".into())
            .spawn(move || run(output, stop))
            .ok()?;
        Some(Self {
            slot,
            cancelled,
            worker,
        })
    }

    #[cfg(test)]
    pub(crate) fn stalled() -> (
        Self,
        std::sync::mpsc::Sender<()>,
        std::sync::mpsc::Receiver<bool>,
    ) {
        let (resume, gate) = std::sync::mpsc::channel();
        let (done, closed) = std::sync::mpsc::channel();
        let feed = Self::spawn(move |_, stop| {
            let resumed = gate.recv_timeout(Duration::from_secs(3)).is_ok();
            let _ = done.send(resumed && stop.load(Ordering::Acquire));
        })
        .unwrap();
        (feed, resume, closed)
    }

    pub fn poll(&self, out: &mut Vec<u8>) -> Poll {
        if self.worker.is_finished() {
            return Poll::Lost;
        }
        let Ok(mut slot) = self.slot.try_lock() else {
            return Poll::Idle;
        };
        if slot.progress.elapsed() >= Duration::from_millis(900) {
            return Poll::Lost;
        }
        if !slot.fresh {
            return Poll::Idle;
        }
        std::mem::swap(&mut slot.frame, out);
        slot.fresh = false;
        Poll::Frame
    }
}

impl Drop for Feed {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        self.worker.thread().unpark();
        // Не ждём Close: служба захвата Windows может не отвечать. Сеанс и
        // разрешение принадлежат рабочему потоку до фактического завершения.
    }
}

struct Device {
    d3d: ID3D11Device,
    context: ID3D11DeviceContext,
    winrt: IDirect3DDevice,
}

impl Device {
    fn new() -> Option<Self> {
        let mut created = None;
        for driver in [D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_WARP] {
            let mut device = None;
            let mut context = None;
            let result = unsafe {
                D3D11CreateDevice(
                    None,
                    driver,
                    HMODULE::default(),
                    D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                    None,
                    D3D11_SDK_VERSION,
                    Some(&mut device),
                    None,
                    Some(&mut context),
                )
            };
            if result.is_ok()
                && let (Some(device), Some(context)) = (device, context)
            {
                created = Some((device, context));
                break;
            }
        }
        let (d3d, context) = created?;
        let dxgi: IDXGIDevice = d3d.cast().ok()?;
        let winrt: IDirect3DDevice = unsafe { CreateDirect3D11DeviceFromDXGIDevice(&dxgi) }
            .ok()?
            .cast()
            .ok()?;
        Some(Self {
            d3d,
            context,
            winrt,
        })
    }
}

/// Захват одного окна. Живёт, пока нужен, и закрывает сеанс при удалении.
struct Grabber {
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    pool: Direct3D11CaptureFramePool,
    session: GraphicsCaptureSession,
    token: i64,
    ready: Arc<AtomicBool>,
    width: i32,
    height: i32,
    staging: Option<ID3D11Texture2D>,
}

impl Grabber {
    /// Обратный вызов только будит поток, владеющий сеансом.
    pub fn new(device: &Device, hwnd: isize, width: i32, height: i32) -> Option<Self> {
        let interop = factory::<GraphicsCaptureItem, IGraphicsCaptureItemInterop>().ok()?;
        let item: GraphicsCaptureItem =
            unsafe { interop.CreateForWindow(HWND(hwnd as *mut c_void)) }.ok()?;
        let pool = Direct3D11CaptureFramePool::CreateFreeThreaded(
            &device.winrt,
            DirectXPixelFormat::B8G8R8A8UIntNormalized,
            2,
            windows::Graphics::SizeInt32 {
                Width: width,
                Height: height,
            },
        )
        .ok()?;
        let ready = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&ready);
        let worker = thread::current();
        let token = pool
            .FrameArrived(
                &TypedEventHandler::<Direct3D11CaptureFramePool, IInspectable>::new(move |_, _| {
                    if !flag.swap(true, Ordering::AcqRel) {
                        worker.unpark();
                    }
                    Ok(())
                }),
            )
            .ok()?;
        let session = pool.CreateCaptureSession(&item).ok()?;
        // Без этого вокруг панели рисуется рамка захвата.
        let _ = session.SetIsBorderRequired(false);
        let _ = session.SetIsCursorCaptureEnabled(false);
        session.StartCapture().ok()?;
        Some(Self {
            device: device.d3d.clone(),
            context: device.context.clone(),
            pool,
            session,
            token,
            ready,
            width,
            height,
            staging: None,
        })
    }

    /// Пришёл ли новый кадр с прошлого вызова.
    pub fn take_ready(&self) -> bool {
        self.ready.swap(false, Ordering::AcqRel)
    }

    /// Копирует последний кадр в `out` (BGRA, премультиплицированный, строки сверху
    /// вниз, `width × height`). `false`, если кадра нет или он другого размера.
    pub fn latest(&mut self, out: &mut Vec<u8>) -> bool {
        let mut newest = None;
        // В пуле два буфера. При непрерывном потоке не задерживаем отмену.
        for _ in 0..2 {
            let Ok(frame) = self.pool.TryGetNextFrame() else {
                break;
            };
            newest = Some(frame);
        }
        let Some(frame) = newest else {
            return false;
        };
        if !frame
            .ContentSize()
            .is_ok_and(|size| (size.Width, size.Height) == (self.width, self.height))
        {
            return false;
        }
        let Ok(surface) = frame.Surface() else {
            return false;
        };
        let Ok(access) = surface.cast::<IDirect3DDxgiInterfaceAccess>() else {
            return false;
        };
        let Ok(texture) = (unsafe { access.GetInterface::<ID3D11Texture2D>() }) else {
            return false;
        };
        let mut description = D3D11_TEXTURE2D_DESC::default();
        unsafe { texture.GetDesc(&mut description) };
        if description.Width as i32 != self.width || description.Height as i32 != self.height {
            return false;
        }
        if self.staging.is_none() {
            let mut staging_description = description;
            staging_description.Usage = D3D11_USAGE_STAGING;
            staging_description.BindFlags = 0;
            staging_description.CPUAccessFlags = D3D11_CPU_ACCESS_READ.0 as u32;
            staging_description.MiscFlags = 0;
            let mut staging = None;
            if unsafe {
                self.device
                    .CreateTexture2D(&staging_description, None, Some(&mut staging))
            }
            .is_err()
            {
                return false;
            }
            self.staging = staging;
        }
        let Some(staging) = self.staging.as_ref() else {
            return false;
        };
        unsafe { self.context.CopyResource(staging, &texture) };
        let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
        if unsafe {
            self.context
                .Map(staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
        }
        .is_err()
        {
            return false;
        }
        let (width, height) = (self.width as usize, self.height as usize);
        out.clear();
        out.reserve(width * height * 4);
        for row in 0..height {
            let line = unsafe {
                std::slice::from_raw_parts(
                    (mapped.pData as *const u8).add(row * mapped.RowPitch as usize),
                    width * 4,
                )
            };
            out.extend_from_slice(line);
        }
        unsafe { self.context.Unmap(staging, 0) };
        true
    }
}

impl Drop for Grabber {
    fn drop(&mut self) {
        let _ = self.pool.RemoveFrameArrived(self.token);
        let _ = self.session.Close();
        let _ = self.pool.Close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watchdog_distinguishes_a_quiet_stream_from_a_stuck_worker() {
        let (feed, resume, closed) = Feed::stalled();
        let mut pixels = vec![4];
        assert_eq!(feed.poll(&mut pixels), Poll::Idle);
        {
            let mut slot = feed.slot.try_lock().unwrap();
            slot.frame = vec![1, 2, 3];
            slot.fresh = true;
            assert_eq!(feed.poll(&mut pixels), Poll::Idle);
        }
        assert_eq!(feed.poll(&mut pixels), Poll::Frame);
        assert_eq!(pixels, [1, 2, 3]);
        assert_eq!(feed.poll(&mut pixels), Poll::Idle);
        feed.slot.try_lock().unwrap().progress = Instant::now() - Duration::from_secs(2);
        assert_eq!(feed.poll(&mut pixels), Poll::Lost);
        drop(feed);
        resume.send(()).unwrap();
        assert!(closed.recv_timeout(Duration::from_secs(2)).unwrap());
    }

    #[test]
    fn capture_capacity_is_bounded_and_separate_for_popups() {
        static TEST_POPUPS: AtomicUsize = AtomicUsize::new(0);
        static TEST_BARS: AtomicUsize = AtomicUsize::new(0);
        let mut permits: Vec<_> = (0..8)
            .map(|_| Permit::acquire(&TEST_POPUPS).unwrap())
            .collect();
        assert!(Permit::acquire(&TEST_POPUPS).is_none());
        assert!(Permit::acquire(&TEST_BARS).is_some());
        permits.pop();
        assert!(Permit::acquire(&TEST_POPUPS).is_some());
        drop(permits);
        assert_eq!(TEST_POPUPS.load(Ordering::Acquire), 0);
    }
}
