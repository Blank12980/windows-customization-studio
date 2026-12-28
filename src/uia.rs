//! Границы значков панели задач через UI Automation.
//!
//! На сборке 28000 дерево панели выглядит так: окно `Shell_*TrayWnd` → панель
//! `Windows.UI.Input.InputSite.WindowClass` → `TaskbarFrame` (кнопки «Пуск», поиск,
//! приложения) и рядом кнопки `SystemTrayIcon` (трей и часы).

use std::collections::{HashMap, HashSet};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::HWND;
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
    CoUninitialize,
};
use windows::Win32::UI::Accessibility::{
    CUIAutomation, IUIAutomation, IUIAutomationElement, IUIAutomationTreeWalker,
};

/// Кнопка панели: горизонтальные границы в экранных пикселях.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Item {
    pub left: i32,
    pub right: i32,
    /// Кнопка области уведомлений или часов.
    pub tray: bool,
}

const SITE_CLASS: &str = "Windows.UI.Input.InputSite.WindowClass";
/// Защита от неожиданно огромного дерева.
const CHILD_LIMIT: usize = 256;

pub(crate) struct Probe {
    automation: IUIAutomation,
    walker: IUIAutomationTreeWalker,
}

fn class(element: &IUIAutomationElement) -> String {
    unsafe { element.CurrentClassName() }
        .map(|text| text.to_string())
        .unwrap_or_default()
}

fn automation_id(element: &IUIAutomationElement) -> String {
    unsafe { element.CurrentAutomationId() }
        .map(|text| text.to_string())
        .unwrap_or_default()
}

impl Probe {
    /// Создаёт клиент UI Automation в потоке интерфейса. `None`, если COM недоступен.
    pub fn new() -> Option<Self> {
        unsafe {
            // Поток интерфейса может быть уже инициализирован: тогда вызов безвреден.
            let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            let automation: IUIAutomation =
                CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER).ok()?;
            let walker = automation.ControlViewWalker().ok()?;
            Some(Self { automation, walker })
        }
    }

    fn children(&self, parent: &IUIAutomationElement) -> Vec<IUIAutomationElement> {
        let mut found = Vec::new();
        let mut next = unsafe { self.walker.GetFirstChildElement(parent) }.ok();
        while let Some(element) = next {
            next = unsafe { self.walker.GetNextSiblingElement(&element) }.ok();
            found.push(element);
            if found.len() >= CHILD_LIMIT {
                break;
            }
        }
        found
    }

    /// Кнопки панели `hwnd` (основной или дополнительной). `None`, если дерево не разобрано.
    pub fn items(&self, hwnd: isize) -> Option<Vec<Item>> {
        let mut win_rect = windows_sys::Win32::Foundation::RECT {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        if unsafe {
            windows_sys::Win32::UI::WindowsAndMessaging::GetWindowRect(
                hwnd as windows_sys::Win32::Foundation::HWND,
                &mut win_rect,
            )
        } == 0
            || win_rect.right - win_rect.left < 32
        {
            return None;
        }
        let min_x = win_rect.left - 8;
        let max_x = win_rect.right + 8;
        let root = unsafe { self.automation.ElementFromHandle(HWND(hwnd as *mut _)) }.ok()?;
        let mut items = Vec::new();
        let mut push = |element: &IUIAutomationElement, tray: bool| {
            if let Ok(rect) = unsafe { element.CurrentBoundingRectangle() }
                && rect.right - rect.left >= 4
                && rect.right > min_x
                && rect.left < max_x
            {
                items.push(Item {
                    left: rect.left,
                    right: rect.right,
                    tray,
                });
            }
        };
        for site in self.children(&root) {
            if class(&site) != SITE_CLASS {
                continue;
            }
            for child in self.children(&site) {
                match automation_id(&child).as_str() {
                    "TaskbarFrame" => {
                        for button in self.children(&child) {
                            push(&button, false);
                        }
                    }
                    "SystemTrayIcon" => push(&child, true),
                    _ => {}
                }
            }
        }
        (!items.is_empty()).then_some(items)
    }
}

const MAX_TRANSIENT_MISSES: u8 = 4;

struct CacheEntry {
    updated: Instant,
    items: Option<Vec<Item>>,
    misses: u8,
}

fn merge_probe_result(
    prev: Option<&CacheEntry>,
    fresh: Option<Vec<Item>>,
    now: Instant,
) -> CacheEntry {
    if fresh.is_some() {
        return CacheEntry {
            updated: now,
            items: fresh,
            misses: 0,
        };
    }
    if let Some(old) = prev
        && old.items.is_some()
        && old.misses < MAX_TRANSIENT_MISSES
    {
        return CacheEntry {
            updated: now,
            items: old.items.clone(),
            misses: old.misses + 1,
        };
    }
    CacheEntry {
        updated: now,
        items: None,
        misses: prev.map_or(1, |p| p.misses.saturating_add(1)),
    }
}

type ItemCache = Arc<Mutex<HashMap<isize, CacheEntry>>>;

/// Асинхронный фоновый опрос UI Automation, чтобы UI-поток Такта никогда не
/// зависал на межпроцессных COM-запросах к Проводнику.
pub(crate) struct AsyncProbe {
    tx: Option<Sender<isize>>,
    cache: ItemCache,
    inflight: Arc<Mutex<HashSet<isize>>>,
    join: Option<JoinHandle<()>>,
}

impl AsyncProbe {
    pub fn new() -> Self {
        let (tx, rx) = mpsc::channel::<isize>();
        let cache: ItemCache = Arc::new(Mutex::new(HashMap::new()));
        let inflight: Arc<Mutex<HashSet<isize>>> = Arc::new(Mutex::new(HashSet::new()));
        let worker_cache = Arc::clone(&cache);
        let worker_inflight = Arc::clone(&inflight);
        let join = std::thread::Builder::new()
            .name("takt-uia-probe".into())
            .spawn(move || {
                let probe = Probe::new();
                while let Ok(first) = rx.recv() {
                    let mut batch = vec![first];
                    while let Ok(next) = rx.try_recv() {
                        if !batch.contains(&next) {
                            batch.push(next);
                        }
                    }
                    for handle in batch {
                        let items = probe.as_ref().and_then(|p| p.items(handle));
                        if let Ok(mut map) = worker_cache.lock() {
                            let merged =
                                merge_probe_result(map.get(&handle), items, Instant::now());
                            map.insert(handle, merged);
                        }
                        if let Ok(mut set) = worker_inflight.lock() {
                            set.remove(&handle);
                        }
                    }
                }
                unsafe { CoUninitialize() };
            })
            .ok();
        Self {
            tx: join.is_some().then_some(tx),
            cache,
            inflight,
            join,
        }
    }

    pub fn clear(&self) {
        if let Ok(mut map) = self.cache.lock() {
            map.clear();
        }
        if let Ok(mut set) = self.inflight.lock() {
            set.clear();
        }
    }

    pub fn cached_or_request(&self, hwnd: isize, ttl: Duration) -> Option<Vec<Item>> {
        let mut stale = true;
        let cached = if let Ok(mut map) = self.cache.lock() {
            if map.len() > 8 {
                map.retain(|&h, _| unsafe {
                    windows_sys::Win32::UI::WindowsAndMessaging::IsWindow(
                        h as windows_sys::Win32::Foundation::HWND,
                    ) != 0
                });
            }
            if let Some(entry) = map.get(&hwnd) {
                stale = entry.updated.elapsed() >= ttl;
                entry.items.clone()
            } else {
                None
            }
        } else {
            None
        };
        if stale
            && let Some(tx) = &self.tx
            && let Ok(mut set) = self.inflight.lock()
            && set.insert(hwnd)
            && tx.send(hwnd).is_err()
        {
            set.remove(&hwnd);
        }
        cached
    }
}

impl Drop for AsyncProbe {
    fn drop(&mut self) {
        self.tx = None;
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::UI::WindowsAndMessaging::FindWindowW;
    use windows_sys::core::w;

    #[test]
    fn the_real_taskbar_exposes_buttons_with_sane_bounds() {
        let hwnd = unsafe { FindWindowW(w!("Shell_TrayWnd"), std::ptr::null()) };
        if hwnd.is_null() {
            return; // нет оболочки в этом сеансе
        }
        let probe = Probe::new().expect("UI Automation доступен в интерактивном сеансе");
        let items = probe.items(hwnd as isize).expect("панель разобрана");
        assert!(items.iter().all(|item| item.right > item.left));
        assert!(
            items.iter().any(|item| !item.tray),
            "кнопки приложений найдены"
        );
        assert!(items.iter().any(|item| item.tray), "область трея найдена");
        // Трей правее приложений.
        let apps_end = items.iter().filter(|i| !i.tray).map(|i| i.right).max();
        let tray_start = items.iter().filter(|i| i.tray).map(|i| i.left).min();
        assert!(apps_end <= tray_start);
    }

    #[test]
    fn transient_uia_misses_keep_last_known_dock_bounds() {
        let now = Instant::now();
        let sample = vec![Item {
            left: 100,
            right: 200,
            tray: false,
        }];
        let mut entry = merge_probe_result(None, Some(sample.clone()), now);
        assert_eq!(entry.items, Some(sample.clone()));
        assert_eq!(entry.misses, 0);

        for miss in 1..=MAX_TRANSIENT_MISSES {
            entry = merge_probe_result(Some(&entry), None, now);
            assert_eq!(entry.items, Some(sample.clone()));
            assert_eq!(entry.misses, miss);
        }

        entry = merge_probe_result(Some(&entry), None, now);
        assert_eq!(entry.items, None);
        assert_eq!(entry.misses, MAX_TRANSIENT_MISSES + 1);

        entry = merge_probe_result(Some(&entry), Some(sample.clone()), now);
        assert_eq!(entry.items, Some(sample));
        assert_eq!(entry.misses, 0);
    }
}
