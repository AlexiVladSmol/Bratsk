//! Синтетические тестовые записи диспетчера учётных данных Windows.
//!
//! Общий модуль для модульных тестов `src/secrets.rs` и интеграционного
//! набора `tests/credentials_windows.rs`. Все записи имеют уникальный
//! тестовый префикс и удаляются RAII-стражем, в том числе при панике.
//! Реальные учётные данные не читаются и не изменяются.

use std::io;
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};

use windows_sys::Win32::Foundation::{GetLastError, ERROR_NOT_FOUND};
use windows_sys::Win32::Security::Credentials::{
    CredDeleteW, CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
};

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn last_error() -> io::Error {
    io::Error::from_raw_os_error(unsafe { GetLastError() } as i32)
}

/// Удаление только синтетической тестовой записи; отсутствие — не ошибка.
fn raw_delete(key: &str) -> io::Result<()> {
    let target = wide(key);
    let ok = unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) };
    if ok == 0 && unsafe { GetLastError() } != ERROR_NOT_FOUND {
        return Err(last_error());
    }
    Ok(())
}

/// Независимое от рабочего кода чтение сырых байтов записи: нужно, чтобы
/// убедиться, что ошибка чтения не перезаписала и не удалила запись.
pub fn raw_read(key: &str) -> io::Result<Option<Vec<u8>>> {
    let target = wide(key);
    let mut cred: *mut CREDENTIALW = ptr::null_mut();
    let ok = unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred) };
    if ok == 0 {
        if unsafe { GetLastError() } == ERROR_NOT_FOUND {
            return Ok(None);
        }
        return Err(last_error());
    }
    let blob = unsafe {
        let c = &*cred;
        let blob = if c.CredentialBlobSize == 0 || c.CredentialBlob.is_null() {
            Vec::new()
        } else {
            std::slice::from_raw_parts(c.CredentialBlob, c.CredentialBlobSize as usize).to_vec()
        };
        CredFree(cred as *const _);
        blob
    };
    Ok(Some(blob))
}

/// Запись произвольных байтов как «Общие учётные данные» Windows.
/// Используется только для создания синтетических повреждённых записей.
pub fn raw_write(key: &str, blob: Option<&mut [u8]>) -> io::Result<()> {
    let target = wide(key);
    let mut user = wide("bratsk");
    let (size, data) = match blob {
        Some(bytes) => {
            (bytes.len() as u32, if bytes.is_empty() { ptr::null_mut() } else { bytes.as_mut_ptr() })
        }
        None => (0, ptr::null_mut()),
    };
    let cred = CREDENTIALW {
        Type: CRED_TYPE_GENERIC,
        TargetName: target.as_ptr() as *mut u16,
        CredentialBlobSize: size,
        CredentialBlob: data,
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        UserName: user.as_mut_ptr(),
        ..Default::default()
    };
    if unsafe { CredWriteW(&cred, 0) } == 0 {
        return Err(last_error());
    }
    Ok(())
}

static NEXT_KEY: AtomicUsize = AtomicUsize::new(0);

/// Уникальный синтетический ключ, который удаляется при выходе из теста,
/// в том числе при панике.
pub struct TestCredential(String);

impl TestCredential {
    pub fn new(label: &str) -> Self {
        let n = NEXT_KEY.fetch_add(1, Ordering::Relaxed);
        let key = format!("Bratsk/__test_{}_{}_{}__", std::process::id(), n, label);
        let _ = raw_delete(&key);
        Self(key)
    }

    pub fn key(&self) -> &str {
        &self.0
    }
}

impl Drop for TestCredential {
    fn drop(&mut self) {
        let _ = raw_delete(&self.0);
    }
}
