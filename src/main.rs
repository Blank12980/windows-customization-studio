#![cfg_attr(not(test), windows_subsystem = "windows")]

mod ai;
mod backdrop;
mod catalogue;
mod cred;
mod diag;
mod dns;
mod effects;
mod glass;
mod http;
mod input_style;
mod integrations;
mod killswitch;
mod media;
mod menu;
mod network;
mod profiles;
mod proxy;
mod reg;
mod shell;
mod system;
mod taskbar_shape;
mod transfer;
mod ui;
mod uia;
mod wgc;

fn main() {
    if let Some(code) = glass::guard_mode() {
        std::process::exit(code);
    }
    if let Some(code) = dns::helper_mode() {
        std::process::exit(code);
    }
    if let Some(code) = diag::helper_mode() {
        std::process::exit(code);
    }
    if let Some(code) = integrations::svc::helper_mode() {
        std::process::exit(code);
    }
    if let Some(code) = killswitch::daemon_mode() {
        std::process::exit(code);
    }
    if let Some(code) = killswitch::cli_mode() {
        std::process::exit(code);
    }
    if let Err(error) = ui::run() {
        let title = system::wide("Такт");
        let message = system::wide(format!("Не удалось запустить приложение.\n{error}"));
        unsafe {
            windows_sys::Win32::UI::WindowsAndMessaging::MessageBoxW(
                std::ptr::null_mut(),
                message.as_ptr(),
                title.as_ptr(),
                windows_sys::Win32::UI::WindowsAndMessaging::MB_ICONERROR,
            );
        }
    }
}
