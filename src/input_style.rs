use crate::{profiles, system::wide};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::Graphics::Gdi::LOGFONTW;
use windows_sys::Win32::UI::Controls::Dialogs::{
    CF_FORCEFONTEXIST, CF_INITTOLOGFONTSTRUCT, CF_NOSIZESEL, CF_NOSTYLESEL, CF_SCREENFONTS,
    CHOOSEFONTW, ChooseFontW, CommDlgExtendedError,
};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

fn checked(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn metrics() -> io::Result<NONCLIENTMETRICSW> {
    let mut data = NONCLIENTMETRICSW {
        cbSize: size_of::<NONCLIENTMETRICSW>() as u32,
        ..Default::default()
    };
    checked(unsafe {
        SystemParametersInfoW(
            SPI_GETNONCLIENTMETRICS,
            data.cbSize,
            (&mut data as *mut NONCLIENTMETRICSW).cast(),
            0,
        )
    })?;
    Ok(data)
}

fn faces(data: &mut NONCLIENTMETRICSW) -> [&mut LOGFONTW; 5] {
    [
        &mut data.lfMessageFont,
        &mut data.lfMenuFont,
        &mut data.lfStatusFont,
        &mut data.lfCaptionFont,
        &mut data.lfSmCaptionFont,
    ]
}

fn family(font: &LOGFONTW) -> String {
    let end = font
        .lfFaceName
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(font.lfFaceName.len());
    String::from_utf16_lossy(&font.lfFaceName[..end])
}

fn current_faces(data: &mut NONCLIENTMETRICSW) -> [String; 5] {
    faces(data).map(|font| family(font))
}

pub(crate) fn current_family() -> io::Result<String> {
    Ok(family(&metrics()?.lfMessageFont))
}

fn set_faces(data: &mut NONCLIENTMETRICSW, names: &[String; 5]) -> io::Result<()> {
    for (font, name) in faces(data).into_iter().zip(names) {
        let units = wide(name);
        if units.len() > font.lfFaceName.len() || units.len() <= 1 || name.contains('\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Неправильное имя семейства шрифта.",
            ));
        }
        font.lfFaceName.fill(0);
        font.lfFaceName[..units.len()].copy_from_slice(&units);
    }
    checked(unsafe {
        SystemParametersInfoW(
            SPI_SETNONCLIENTMETRICS,
            data.cbSize,
            (data as *mut NONCLIENTMETRICSW).cast(),
            SPIF_UPDATEINIFILE | SPIF_SENDCHANGE,
        )
    })
}

pub(crate) fn choose_font(hwnd: HWND) -> io::Result<Option<String>> {
    let mut font = metrics()?.lfMessageFont;
    let mut dialog = CHOOSEFONTW {
        lStructSize: size_of::<CHOOSEFONTW>() as u32,
        hwndOwner: hwnd,
        lpLogFont: &mut font,
        Flags: CF_SCREENFONTS
            | CF_INITTOLOGFONTSTRUCT
            | CF_FORCEFONTEXIST
            | CF_NOSTYLESEL
            | CF_NOSIZESEL,
        ..Default::default()
    };
    if unsafe { ChooseFontW(&mut dialog) } != 0 {
        Ok(Some(family(&font)))
    } else {
        let error = unsafe { CommDlgExtendedError() };
        if error == 0 {
            Ok(None)
        } else {
            Err(io::Error::other(format!(
                "Диалог выбора шрифта завершился с ошибкой 0x{error:x}."
            )))
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Record {
    before: [String; 5],
    after: [String; 5],
}

fn journal() -> io::Result<PathBuf> {
    Ok(profiles::data_dir()?.join("font-change.v1.json"))
}

pub(crate) fn can_undo_font() -> bool {
    journal().is_ok_and(|path| path.is_file())
}

pub(crate) fn apply_font(selected: &str) -> io::Result<()> {
    let mut data = metrics()?;
    let before = current_faces(&mut data);
    let after = std::array::from_fn(|_| selected.to_owned());
    if before == after {
        return Ok(());
    }
    let record = Record { before, after };
    let path = journal()?;
    fs::create_dir_all(profiles::data_dir()?)?;
    let previous = match fs::read(&path) {
        Ok(bytes) => Some(bytes),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    profiles::write_atomic(
        &path,
        &serde_json::to_vec(&record).map_err(io::Error::other)?,
    )?;
    let result = set_faces(&mut data, &record.after).and_then(|()| {
        if current_faces(&mut metrics()?) != record.after {
            return Err(io::Error::other("Windows не подтвердила семейство шрифта."));
        }
        Ok(())
    });
    if let Err(error) = result {
        let restored = metrics().and_then(|mut current| set_faces(&mut current, &record.before));
        if restored.is_err()
            || metrics()
                .ok()
                .is_none_or(|mut data| current_faces(&mut data) != record.before)
        {
            return Err(io::Error::other(format!(
                "{error} Автоматический откат не подтверждён."
            )));
        }
        let saved = match previous {
            Some(bytes) => profiles::write_atomic(&path, &bytes),
            None => fs::remove_file(&path),
        };
        if let Err(journal_error) = saved {
            return Err(io::Error::other(format!(
                "{error} Журнал не восстановлен. {journal_error}"
            )));
        }
        return Err(error);
    }
    Ok(())
}

pub(crate) fn undo_font() -> io::Result<()> {
    let path = journal()?;
    let saved: Record = serde_json::from_slice(&fs::read(&path)?).map_err(io::Error::other)?;
    let mut data = metrics()?;
    let current = current_faces(&mut data);
    if current != saved.after && current != saved.before {
        return Err(io::Error::other(
            "Семейства шрифтов изменились вне Такта. Откат остановлен.",
        ));
    }
    if current != saved.before {
        set_faces(&mut data, &saved.before)?;
        if current_faces(&mut metrics()?) != saved.before {
            return Err(io::Error::other(
                "Windows не подтвердила восстановление шрифтов.",
            ));
        }
    }
    fs::remove_file(path)
}

pub(crate) fn preview_arrow(path: &Path) -> io::Result<()> {
    let ext = path
        .extension()
        .and_then(|ext| ext.to_str())
        .unwrap_or_default();
    if !ext.eq_ignore_ascii_case("cur") && !ext.eq_ignore_ascii_case("ani") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Нужен курсор в формате CUR или ANI.",
        ));
    }
    let meta = fs::metadata(path)?;
    if !meta.is_file() || meta.len() > 8 * 1024 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Нужен файл курсора размером до 8 МиБ.",
        ));
    }
    let cursor = unsafe { LoadCursorFromFileW(wide(path).as_ptr()) };
    if cursor.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SetSystemCursor takes ownership of this non-shared cursor.
    checked(unsafe { SetSystemCursor(cursor, OCR_NORMAL) })
}

pub(crate) fn restore_cursors() -> io::Result<()> {
    checked(unsafe { SystemParametersInfoW(SPI_SETCURSORS, 0, null_mut(), 0) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classic_font_families_can_be_read() {
        let names = current_faces(&mut metrics().unwrap());
        assert!(names.iter().all(|entry| !entry.is_empty()));
    }
}
