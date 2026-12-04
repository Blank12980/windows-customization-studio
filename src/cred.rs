use crate::system::wide;
use std::io;
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, GetLastError};
use windows_sys::Win32::Security::Credentials::{
    CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredFree, CredReadW,
    CredWriteW,
};

const PREFIX: &str = "Takt/SystemStudio/";

fn target(slot: &str) -> io::Result<Vec<u16>> {
    if slot.is_empty()
        || slot.len() > 32
        || !slot
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"-_".contains(&byte))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Некорректное имя ячейки хранилища учётных данных.",
        ));
    }
    Ok(wide(format!("{PREFIX}{slot}")))
}

/// Saves a local-machine-only generic credential in Windows Credential Manager.
pub(crate) fn save(slot: &str, user: &str, secret: &str) -> io::Result<()> {
    let target_name = target(slot)?;
    let user_name = wide(if user.is_empty() { "takt" } else { user });
    let mut blob = secret.as_bytes().to_vec();
    let cred = CREDENTIALW {
        Flags: 0,
        Type: CRED_TYPE_GENERIC,
        TargetName: target_name.as_ptr().cast_mut(),
        Comment: null_mut(),
        LastWritten: Default::default(),
        CredentialBlobSize: u32::try_from(blob.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Слишком длинный секрет."))?,
        CredentialBlob: if blob.is_empty() {
            null_mut()
        } else {
            blob.as_mut_ptr()
        },
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        AttributeCount: 0,
        Attributes: null_mut(),
        TargetAlias: null_mut(),
        UserName: user_name.as_ptr().cast_mut(),
    };
    let ok = unsafe { CredWriteW(&cred, 0) };
    blob.fill(0);
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Reads `(username, secret)` for a Takt slot from Windows Credential Manager.
pub(crate) fn load(slot: &str) -> io::Result<Option<(String, String)>> {
    let target_name = target(slot)?;
    let mut ptr = null_mut();
    let ok = unsafe { CredReadW(target_name.as_ptr(), CRED_TYPE_GENERIC, 0, &mut ptr) };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        if code == ERROR_NOT_FOUND {
            return Ok(None);
        }
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    struct Guard(*mut CREDENTIALW);
    impl Drop for Guard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CredFree(self.0.cast()) };
            }
        }
    }
    let _guard = Guard(ptr);
    let cred = unsafe { &*ptr };
    let user = if cred.UserName.is_null() {
        String::new()
    } else {
        let mut len = 0usize;
        unsafe {
            while *cred.UserName.add(len) != 0 && len < 1024 {
                len += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(cred.UserName, len))
        }
    };
    let secret = if cred.CredentialBlob.is_null() || cred.CredentialBlobSize == 0 {
        String::new()
    } else {
        let bytes = unsafe {
            std::slice::from_raw_parts(cred.CredentialBlob, cred.CredentialBlobSize as usize)
        };
        String::from_utf8(bytes.to_vec()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "Некорректная кодировка ключа.")
        })?
    };
    Ok(Some((user, secret)))
}

/// Deletes a Takt slot from Windows Credential Manager if it exists.
pub(crate) fn delete(slot: &str) -> io::Result<()> {
    let target_name = target(slot)?;
    let ok = unsafe { CredDeleteW(target_name.as_ptr(), CRED_TYPE_GENERIC, 0) };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        if code == ERROR_NOT_FOUND {
            return Ok(());
        }
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    Ok(())
}

pub(crate) fn exists(slot: &str) -> bool {
    load(slot).ok().flatten().is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stores_reads_and_deletes_local_credential() {
        let slot = format!("test-cred-{}", std::process::id());
        let _ = delete(&slot);
        assert_eq!(load(&slot).unwrap(), None);
        save(&slot, "takt-user", "secret-token-123").unwrap();
        assert!(exists(&slot));
        assert_eq!(
            load(&slot).unwrap(),
            Some(("takt-user".into(), "secret-token-123".into()))
        );
        delete(&slot).unwrap();
        assert_eq!(load(&slot).unwrap(), None);
        assert!(save("INVALID/SLOT", "u", "s").is_err());
    }
}
