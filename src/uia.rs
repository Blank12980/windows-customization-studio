//! Границы значков панели задач через UI Automation.
//!
//! На сборке 28000 дерево панели выглядит так: окно `Shell_*TrayWnd` → панель
//! `Windows.UI.Input.InputSite.WindowClass` → `TaskbarFrame` (кнопки «Пуск», поиск,
//! приложения) и рядом кнопки `SystemTrayIcon` (трей и часы).

use windows::Win32::Foundation::HWND;
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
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
        let root = unsafe { self.automation.ElementFromHandle(HWND(hwnd as *mut _)) }.ok()?;
        let mut items = Vec::new();
        let mut push = |element: &IUIAutomationElement, tray: bool| {
            if let Ok(rect) = unsafe { element.CurrentBoundingRectangle() }
                && rect.right > rect.left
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
}
