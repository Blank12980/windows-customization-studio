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
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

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
use windows::Win32::System::WinRT::{RO_INIT_MULTITHREADED, RoInitialize};
use windows::core::{IInspectable, Interface, factory};
use windows_sys::Win32::UI::WindowsAndMessaging::{PostThreadMessageW, WM_APP};

/// Устройство Direct3D, одно на поток.
pub(crate) struct Device {
    d3d: ID3D11Device,
    context: ID3D11DeviceContext,
    winrt: IDirect3DDevice,
}

impl Device {
    /// Готовит WinRT в этом потоке и создаёт устройство. Аппаратное, а если его нет,
    /// программное.
    pub fn new() -> Option<Self> {
        unsafe {
            // Повторная инициализация в том же режиме безвредна.
            let _ = RoInitialize(RO_INIT_MULTITHREADED);
        }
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
pub(crate) struct Grabber {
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
    /// Начинает захват окна `hwnd` размером `width × height`. После каждого нового
    /// кадра в очередь потока `thread_id` отправляется `WM_APP`.
    pub fn new(
        device: &Device,
        hwnd: isize,
        width: i32,
        height: i32,
        thread_id: u32,
    ) -> Option<Self> {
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
        let token = pool
            .FrameArrived(
                &TypedEventHandler::<Direct3D11CaptureFramePool, IInspectable>::new(move |_, _| {
                    flag.store(true, Ordering::Release);
                    if thread_id != 0 {
                        unsafe { PostThreadMessageW(thread_id, WM_APP, 0, 0) };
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
        while let Ok(frame) = self.pool.TryGetNextFrame() {
            newest = Some(frame);
        }
        let Some(frame) = newest else {
            return false;
        };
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
