//! Наблюдатель XAML для панели задач Windows 11.
//!
//! Библиотеку загружает в `explorer.exe` сама среда XAML по запросу
//! `InitializeXamlDiagnosticsEx` (так же работают Visual Studio и TranslucentTB).
//! Она видит дерево элементов панели и умеет менять заливку фона.
//!
//! Главное правило: код выполняется внутри оболочки, поэтому ни одно исключение или
//! паника не должны выйти наружу. Каждая точка входа защищена `guard`.

#![allow(non_snake_case)]

mod xaml;

use std::ffi::c_void;
use std::fs::OpenOptions;
use std::io::Write;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock};

use windows::UI::Core::{CoreDispatcher, CoreDispatcherPriority, DispatchedHandler};
use windows::Win32::Foundation::RECT;
use windows::Win32::Foundation::{
    CLASS_E_CLASSNOTAVAILABLE, CLASS_E_NOAGGREGATION, E_FAIL, E_POINTER, S_FALSE, S_OK,
};
use windows::Win32::System::Com::{CoTaskMemFree, IClassFactory, IClassFactory_Impl};
use windows::Win32::System::Ole::{IObjectWithSite, IObjectWithSite_Impl};
use windows::Win32::System::Threading::GetCurrentThreadId;
use windows::core::{BOOL, BSTR, GUID, HRESULT, IUnknown, Interface, Ref, Result, implement};
use xaml::{
    IVisualTreeService, IVisualTreeServiceCallback, IVisualTreeServiceCallback_Impl,
    IXamlDiagnostics, MUTATION_ADD, ParentChildRelation, VisualElement, bstr,
};

/// Идентификатор класса наблюдателя. Совпадает с тем, что передаёт Такт.
pub const TAP_CLSID: GUID = GUID::from_u128(0xa5d8e6b1_3c27_4f5e_9a6d_7b1e2f4c8d90);

/// Журнал рядом с настройками Такта. Путь приходит в строке инициализации.
static LOG_PATH: OnceLock<PathBuf> = OnceLock::new();
static LOG_LINES: AtomicU32 = AtomicU32::new(0);
const LOG_LIMIT: u32 = 6000;

fn log(line: impl AsRef<str>) {
    let Some(path) = LOG_PATH.get() else {
        return;
    };
    if LOG_LINES.fetch_add(1, Ordering::Relaxed) >= LOG_LIMIT {
        return;
    }
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() % 100_000);
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(file, "[{stamp}] {}", line.as_ref());
    }
}

/// Выполняет код так, чтобы паника не пересекла границу библиотеки.
fn guard<T>(fallback: T, action: impl FnOnce() -> T) -> T {
    catch_unwind(AssertUnwindSafe(action)).unwrap_or_else(|_| {
        log("ПАНИКА перехвачена, оболочка не затронута");
        fallback
    })
}

#[implement(IClassFactory)]
struct Factory;

impl IClassFactory_Impl for Factory_Impl {
    fn CreateInstance(
        &self,
        outer: Ref<'_, IUnknown>,
        iid: *const GUID,
        object: *mut *mut c_void,
    ) -> Result<()> {
        guard(Err(E_FAIL.into()), || {
            if outer.as_ref().is_some() {
                return Err(CLASS_E_NOAGGREGATION.into());
            }
            let tap: IObjectWithSite = Tap::default().into();
            unsafe { tap.query(iid, object).ok() }
        })
    }

    fn LockServer(&self, _lock: BOOL) -> Result<()> {
        Ok(())
    }
}

#[derive(Default)]
#[implement(IObjectWithSite)]
struct Tap {
    site: Mutex<Option<IUnknown>>,
}

impl IObjectWithSite_Impl for Tap_Impl {
    fn SetSite(&self, site: Ref<'_, IUnknown>) -> Result<()> {
        guard(Err(E_FAIL.into()), || {
            let site: Option<IUnknown> = site.as_ref().cloned();
            if let Ok(mut slot) = self.site.lock() {
                *slot = site.clone();
            }
            match site {
                Some(site) => start(&site),
                None => Ok(()),
            }
        })
    }

    fn GetSite(&self, iid: *const GUID, site: *mut *mut c_void) -> Result<()> {
        guard(Err(E_FAIL.into()), || {
            let held = self.site.lock().ok().and_then(|slot| slot.clone());
            match held {
                Some(held) => unsafe { held.query(iid, site).ok() },
                None => Err(E_FAIL.into()),
            }
        })
    }
}

/// Хранит наблюдателя живым, пока жив процесс.
struct Held(#[allow(dead_code)] IVisualTreeServiceCallback);

// Наблюдатель — наш объект на атомарных счётчиках; передача между потоками безопасна.
unsafe impl Send for Held {}

static WATCHERS: Mutex<Vec<Held>> = Mutex::new(Vec::new());

fn start(site: &IUnknown) -> Result<()> {
    let diagnostics: IXamlDiagnostics = site.cast()?;
    let mut raw: *mut u16 = std::ptr::null_mut();
    let data = if unsafe { diagnostics.GetInitializationData(&mut raw) }.is_ok() && !raw.is_null() {
        // Строку выделила среда XAML; BSTR владеет ею и освободит при падении из области.
        let owned = unsafe { BSTR::from_raw(raw) };
        owned.to_string()
    } else {
        String::new()
    };
    if !data.is_empty() {
        let _ = LOG_PATH.set(PathBuf::from(&data).join("tap.log"));
    }
    log(format!(
        "наблюдатель подключён на потоке {}; данные инициализации: {data}",
        unsafe { GetCurrentThreadId() }
    ));
    probe(&diagnostics);
    let service: IVisualTreeService = diagnostics.cast()?;
    let watcher: IVisualTreeServiceCallback = Watcher {
        events: AtomicU32::new(0),
    }
    .into();
    unsafe { service.AdviseVisualTreeChange(watcher.as_raw()).ok()? };
    if let Ok(mut held) = WATCHERS.lock() {
        held.push(Held(watcher));
    }
    log("подписка на изменения дерева оформлена");
    Ok(())
}

/// Диагностика устройства контекста: чей это диспетчер и есть ли здесь элементы панели.
fn probe(diagnostics: &IXamlDiagnostics) {
    let mut dispatcher: *mut c_void = std::ptr::null_mut();
    let result = unsafe { diagnostics.GetDispatcher(&mut dispatcher) };
    log(format!("GetDispatcher: {result:?} объект={dispatcher:p}"));
    if !dispatcher.is_null() {
        // Объект принадлежит нам после успешного вызова: дальше счётчиком ссылок владеет обёртка.
        let inspectable = unsafe { windows::core::IInspectable::from_raw(dispatcher) };
        log(format!(
            "  класс диспетчера: {}",
            inspectable
                .GetRuntimeClassName()
                .map_or_else(|error| format!("ошибка {error}"), |name| name.to_string())
        ));
        match inspectable.cast::<CoreDispatcher>() {
            Ok(core) => {
                log(format!(
                    "  HasThreadAccess в SetSite: {:?}",
                    core.HasThreadAccess()
                ));
                let handler = DispatchedHandler::new(|| {
                    log(format!(
                        "  код на потоке диспетчера: {}",
                        unsafe { GetCurrentThreadId() }
                    ));
                    Ok(())
                });
                let queued = core.RunAsync(CoreDispatcherPriority::Normal, &handler);
                log(format!("  RunAsync: {:?}", queued.map(|_| ())));
            }
            Err(error) => log(format!("  это не CoreDispatcher: {error}")),
        }
    }
    let areas = [
        (
            "клиентская область 0,0,300,60",
            RECT {
                left: 0,
                top: 0,
                right: 300,
                bottom: 60,
            },
        ),
        (
            "экранные координаты основной панели",
            RECT {
                left: 700,
                top: 1040,
                right: 1000,
                bottom: 1070,
            },
        ),
        (
            "экранные координаты второй панели",
            RECT {
                left: -1500,
                top: 1045,
                right: -1200,
                bottom: 1075,
            },
        ),
    ];
    for (label, rect) in areas {
        let mut count = 0u32;
        let mut handles: *mut u64 = std::ptr::null_mut();
        let result = unsafe { diagnostics.HitTest(rect, &mut count, &mut handles) };
        log(format!("HitTest {label}: {result:?}, элементов: {count}"));
        if count > 0 && !handles.is_null() {
            let found = unsafe { std::slice::from_raw_parts(handles, count as usize) };
            log(format!(
                "  дескрипторы: {:?}",
                &found[..found.len().min(12)]
            ));
            unsafe { CoTaskMemFree(Some(handles as *const c_void)) };
        }
    }
}

#[implement(IVisualTreeServiceCallback)]
struct Watcher {
    events: AtomicU32,
}

impl IVisualTreeServiceCallback_Impl for Watcher_Impl {
    unsafe fn OnVisualTreeChange(
        &self,
        relation: ParentChildRelation,
        element: VisualElement,
        mutation: i32,
    ) -> HRESULT {
        guard(S_OK, || {
            let number = self.events.fetch_add(1, Ordering::Relaxed);
            let sign = if mutation == MUTATION_ADD { '+' } else { '-' };
            log(format!(
                "{sign} #{number} t={} h={} parent={} type={} name={} children={}",
                unsafe { GetCurrentThreadId() },
                element.handle,
                relation.parent,
                bstr(element.type_name),
                bstr(element.name),
                element.children
            ));
            S_OK
        })
    }
}

/// Стандартная точка входа COM, которую вызывает среда XAML.
///
/// # Safety
/// Указатели должны быть либо нулевыми, либо указывать на корректные `GUID` и
/// записываемую ячейку для интерфейса; так их передаёт COM.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllGetClassObject(
    class: *const GUID,
    iid: *const GUID,
    object: *mut *mut c_void,
) -> HRESULT {
    guard(E_FAIL, || unsafe {
        if class.is_null() || iid.is_null() || object.is_null() {
            return E_POINTER;
        }
        *object = std::ptr::null_mut();
        if *class != TAP_CLSID {
            return CLASS_E_CLASSNOTAVAILABLE;
        }
        let factory: IClassFactory = Factory.into();
        factory.query(iid, object)
    })
}

/// Библиотека остаётся в процессе навсегда: на ней висят подписки XAML.
#[unsafe(no_mangle)]
pub extern "system" fn DllCanUnloadNow() -> HRESULT {
    S_FALSE
}
