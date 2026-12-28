//! Небольшая RAII-обёртка над реестром Windows для параметров оболочки.
//!
//! Все функции работают с именем значения `""` как со значением по умолчанию.

use crate::system::wide;
use std::io;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Registry::*;

fn check(code: u32) -> io::Result<()> {
    if code == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

pub(crate) struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        unsafe { RegCloseKey(self.0) };
    }
}

impl Key {
    /// Открывает существующий раздел. `Ok(None)`, если раздела нет.
    pub fn open(root: HKEY, path: &str, access: u32) -> io::Result<Option<Self>> {
        let mut handle = null_mut();
        let code = unsafe { RegOpenKeyExW(root, wide(path).as_ptr(), 0, access, &mut handle) };
        match code {
            ERROR_SUCCESS => Ok(Some(Self(handle))),
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(None),
            other => Err(io::Error::from_raw_os_error(other as i32)),
        }
    }

    pub fn open_read(root: HKEY, path: &str) -> io::Result<Option<Self>> {
        Self::open(root, path, KEY_READ)
    }

    /// Создаёт раздел (или открывает существующий) с правом записи.
    pub fn create(root: HKEY, path: &str) -> io::Result<Self> {
        let mut handle = null_mut();
        check(unsafe {
            RegCreateKeyExW(
                root,
                wide(path).as_ptr(),
                0,
                null(),
                REG_OPTION_NON_VOLATILE,
                KEY_READ | KEY_WRITE,
                null(),
                &mut handle,
                null_mut(),
            )
        })?;
        Ok(Self(handle))
    }

    pub fn subkeys(&self) -> io::Result<Vec<String>> {
        let mut names = Vec::new();
        for index in 0..u32::MAX {
            let mut buffer = [0u16; 256];
            let mut len = buffer.len() as u32;
            let code = unsafe {
                RegEnumKeyExW(
                    self.0,
                    index,
                    buffer.as_mut_ptr(),
                    &mut len,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            };
            match code {
                ERROR_SUCCESS => names.push(String::from_utf16_lossy(&buffer[..len as usize])),
                ERROR_NO_MORE_ITEMS => break,
                other => return Err(io::Error::from_raw_os_error(other as i32)),
            }
        }
        Ok(names)
    }

    pub fn value_names(&self) -> io::Result<Vec<String>> {
        let mut names = Vec::new();
        for index in 0..u32::MAX {
            let mut buffer = vec![0u16; 16384];
            let mut len = buffer.len() as u32;
            let code = unsafe {
                RegEnumValueW(
                    self.0,
                    index,
                    buffer.as_mut_ptr(),
                    &mut len,
                    null(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            };
            match code {
                ERROR_SUCCESS => names.push(String::from_utf16_lossy(&buffer[..len as usize])),
                ERROR_NO_MORE_ITEMS => break,
                other => return Err(io::Error::from_raw_os_error(other as i32)),
            }
        }
        Ok(names)
    }

    fn query(&self, name: &str) -> io::Result<Option<(u32, Vec<u8>)>> {
        let name = wide(name);
        let mut kind = 0u32;
        let mut size = 0u32;
        let code = unsafe {
            RegQueryValueExW(
                self.0,
                name.as_ptr(),
                null(),
                &mut kind,
                null_mut(),
                &mut size,
            )
        };
        if code == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        check(code)?;
        // Значение может вырасти между двумя вызовами, поэтому читаем с запасом.
        let mut data = vec![0u8; size as usize + 2];
        let mut capacity = data.len() as u32;
        let code = unsafe {
            RegQueryValueExW(
                self.0,
                name.as_ptr(),
                null(),
                &mut kind,
                data.as_mut_ptr(),
                &mut capacity,
            )
        };
        if code == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        check(code)?;
        data.truncate(capacity as usize);
        Ok(Some((kind, data)))
    }

    pub fn has_value(&self, name: &str) -> io::Result<bool> {
        let name = wide(name);
        let code = unsafe {
            RegQueryValueExW(
                self.0,
                name.as_ptr(),
                null(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        match code {
            ERROR_SUCCESS | ERROR_MORE_DATA => Ok(true),
            ERROR_FILE_NOT_FOUND => Ok(false),
            other => Err(io::Error::from_raw_os_error(other as i32)),
        }
    }

    /// Строка REG_SZ/REG_EXPAND_SZ без раскрытия переменных. Другие типы дают `Ok(None)`.
    pub fn string(&self, name: &str) -> io::Result<Option<String>> {
        Ok(self.query(name)?.and_then(|(kind, data)| {
            if !matches!(kind, REG_SZ | REG_EXPAND_SZ) {
                return None;
            }
            let units: Vec<u16> = data
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&pair| u16::from_le_bytes(pair))
                .take_while(|unit| *unit != 0)
                .collect();
            Some(String::from_utf16_lossy(&units))
        }))
    }

    pub fn dword(&self, name: &str) -> io::Result<Option<u32>> {
        Ok(self.query(name)?.and_then(|(kind, data)| {
            (kind == REG_DWORD && data.len() >= 4)
                .then(|| u32::from_le_bytes([data[0], data[1], data[2], data[3]]))
        }))
    }

    pub fn binary(&self, name: &str) -> io::Result<Option<Vec<u8>>> {
        Ok(self
            .query(name)?
            .and_then(|(kind, data)| (kind == REG_BINARY).then_some(data)))
    }

    pub fn set_string(&self, name: &str, value: &str) -> io::Result<()> {
        let data = wide(value);
        check(unsafe {
            RegSetValueExW(
                self.0,
                wide(name).as_ptr(),
                0,
                REG_SZ,
                data.as_ptr().cast(),
                (data.len() * 2) as u32,
            )
        })
    }

    pub fn set_dword(&self, name: &str, value: u32) -> io::Result<()> {
        check(unsafe {
            RegSetValueExW(
                self.0,
                wide(name).as_ptr(),
                0,
                REG_DWORD,
                (&value as *const u32).cast(),
                4,
            )
        })
    }

    pub fn set_binary(&self, name: &str, value: &[u8]) -> io::Result<()> {
        check(unsafe {
            RegSetValueExW(
                self.0,
                wide(name).as_ptr(),
                0,
                REG_BINARY,
                value.as_ptr(),
                value.len() as u32,
            )
        })
    }

    /// Удаляет значение. Отсутствие значения не считается ошибкой.
    pub fn delete_value(&self, name: &str) -> io::Result<()> {
        let code = unsafe { RegDeleteValueW(self.0, wide(name).as_ptr()) };
        if code == ERROR_FILE_NOT_FOUND {
            Ok(())
        } else {
            check(code)
        }
    }
}

/// Удаляет раздел вместе с подразделами. Отсутствие раздела не считается ошибкой.
pub(crate) fn delete_tree(root: HKEY, path: &str) -> io::Result<()> {
    let code = unsafe { RegDeleteTreeW(root, wide(path).as_ptr()) };
    if matches!(code, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) {
        Ok(())
    } else {
        check(code)
    }
}

pub(crate) fn get_string(root: HKEY, path: &str, name: &str) -> io::Result<Option<String>> {
    match Key::open_read(root, path)? {
        Some(key) => key.string(name),
        None => Ok(None),
    }
}

pub(crate) fn get_dword(root: HKEY, path: &str, name: &str) -> io::Result<Option<u32>> {
    match Key::open_read(root, path)? {
        Some(key) => key.dword(name),
        None => Ok(None),
    }
}

pub(crate) fn set_string(root: HKEY, path: &str, name: &str, value: &str) -> io::Result<()> {
    Key::create(root, path)?.set_string(name, value)
}

pub(crate) fn set_dword(root: HKEY, path: &str, name: &str, value: u32) -> io::Result<()> {
    Key::create(root, path)?.set_dword(name, value)
}

pub(crate) fn delete_value(root: HKEY, path: &str, name: &str) -> io::Result<()> {
    match Key::open(root, path, KEY_SET_VALUE)? {
        Some(key) => key.delete_value(name),
        None => Ok(()),
    }
}

/// Уборка тестового корня: удаляет собственный подраздел, а общий родитель только
/// если он опустел (иначе параллельные тесты мешали бы друг другу).
#[cfg(test)]
pub(crate) fn cleanup_test_key(path: &str) {
    let _ = delete_tree(HKEY_CURRENT_USER, path);
    unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, wide(r"Software\TaktTest").as_ptr()) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_roundtrip_in_an_isolated_key() {
        let base = format!(r"Software\TaktTest\Reg_{}", std::process::id());
        set_string(HKEY_CURRENT_USER, &base, "", "по умолчанию").unwrap();
        set_string(HKEY_CURRENT_USER, &base, "Имя", "значение с юникодом ✓").unwrap();
        set_dword(HKEY_CURRENT_USER, &base, "Число", 0xDEAD_BEEF).unwrap();
        let sub = format!(r"{base}\дочерний");
        set_dword(HKEY_CURRENT_USER, &sub, "X", 1).unwrap();
        Key::create(HKEY_CURRENT_USER, &base)
            .unwrap()
            .set_binary("Байт", &[2, 0, 0, 3])
            .unwrap();
        assert_eq!(
            Key::open_read(HKEY_CURRENT_USER, &base)
                .unwrap()
                .unwrap()
                .binary("Байт")
                .unwrap(),
            Some(vec![2, 0, 0, 3])
        );

        assert_eq!(
            get_string(HKEY_CURRENT_USER, &base, "").unwrap().as_deref(),
            Some("по умолчанию")
        );
        assert_eq!(
            get_string(HKEY_CURRENT_USER, &base, "Имя")
                .unwrap()
                .as_deref(),
            Some("значение с юникодом ✓")
        );
        assert_eq!(
            get_dword(HKEY_CURRENT_USER, &base, "Число").unwrap(),
            Some(0xDEAD_BEEF)
        );
        // Тип значения проверяется: DWORD не читается как строка.
        assert_eq!(get_string(HKEY_CURRENT_USER, &base, "Число").unwrap(), None);

        let key = Key::open_read(HKEY_CURRENT_USER, &base).unwrap().unwrap();
        assert_eq!(key.subkeys().unwrap(), vec!["дочерний".to_owned()]);
        let mut names = key.value_names().unwrap();
        names.sort();
        assert_eq!(names, vec!["", "Байт", "Имя", "Число"]);
        assert!(key.has_value("Имя").unwrap());
        assert!(!key.has_value("нет").unwrap());
        drop(key);

        delete_value(HKEY_CURRENT_USER, &base, "Имя").unwrap();
        delete_value(HKEY_CURRENT_USER, &base, "Имя").unwrap();
        assert_eq!(get_string(HKEY_CURRENT_USER, &base, "Имя").unwrap(), None);

        // Чистим только собственный подраздел: другие тесты используют соседние.
        delete_tree(HKEY_CURRENT_USER, &base).unwrap();
        delete_tree(HKEY_CURRENT_USER, &base).unwrap();
        assert!(Key::open_read(HKEY_CURRENT_USER, &base).unwrap().is_none());
        cleanup_test_key(&base);
    }
}
