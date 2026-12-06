//! Хранение паролей вне файла настроек.
//!
//! Windows: диспетчер учётных данных («Учётные данные Windows», запись
//! `Bratsk/<профиль>`), шифруется ОС и привязан к пользователю.
//! Linux: постоянная коллекция Secret Service в пользовательском сеансе D-Bus.
//! Прочие ОС: только память процесса — пароль не сохраняется
//! между запусками, о чём пишется предупреждение.

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex};

pub trait SecretStore: Send + Sync {
    fn get(&self, key: &str) -> io::Result<Option<String>>;
    fn set(&self, key: &str, secret: &str) -> io::Result<()>;
    /// Отсутствие записи — не ошибка.
    fn delete(&self, key: &str) -> io::Result<()>;
    /// Сохраняются ли секреты между запусками.
    fn persistent(&self) -> bool;
}

/// Хранилище в памяти (тесты; ОС без поддержки).
#[derive(Default)]
pub struct MemoryStore(Mutex<HashMap<String, String>>);

impl SecretStore for MemoryStore {
    fn get(&self, key: &str) -> io::Result<Option<String>> {
        Ok(self.0.lock().unwrap().get(key).cloned())
    }
    fn set(&self, key: &str, secret: &str) -> io::Result<()> {
        self.0.lock().unwrap().insert(key.to_string(), secret.to_string());
        Ok(())
    }
    fn delete(&self, key: &str) -> io::Result<()> {
        self.0.lock().unwrap().remove(key);
        Ok(())
    }
    fn persistent(&self) -> bool {
        false
    }
}

/// Ключ записи для профиля.
pub fn profile_key(profile_name: &str) -> String {
    format!("Bratsk/{profile_name}")
}

pub fn default_secret_store() -> Arc<dyn SecretStore> {
    #[cfg(windows)]
    {
        Arc::new(windows::CredentialManager)
    }
    #[cfg(target_os = "linux")]
    {
        Arc::new(linux::SecretServiceStore)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Arc::new(MemoryStore::default())
    }
}

#[cfg(target_os = "linux")]
pub mod linux;

#[cfg(windows)]
pub mod windows {
    use std::io;

    use windows_sys::Win32::Foundation::{GetLastError, ERROR_NOT_FOUND};
    use windows_sys::Win32::Security::Credentials::{
        CredDeleteW, CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE,
        CRED_TYPE_GENERIC,
    };

    use super::SecretStore;

    /// Диспетчер учётных данных Windows (тип «Общие учётные данные»).
    pub struct CredentialManager;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn last_error(what: &str) -> io::Error {
        let code = unsafe { GetLastError() };
        let e = io::Error::from_raw_os_error(code as i32);
        io::Error::new(e.kind(), format!("{what}: {e}"))
    }

    impl SecretStore for CredentialManager {
        fn get(&self, key: &str) -> io::Result<Option<String>> {
            let target = wide(key);
            let mut cred: *mut CREDENTIALW = std::ptr::null_mut();
            let ok = unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred) };
            if ok == 0 {
                if unsafe { GetLastError() } == ERROR_NOT_FOUND {
                    return Ok(None);
                }
                return Err(last_error("чтение пароля из диспетчера учётных данных"));
            }
            // Пароль хранится как UTF-16 без завершающего нуля.
            let secret = unsafe {
                let c = &*cred;
                let n = c.CredentialBlobSize as usize / 2;
                let words = std::slice::from_raw_parts(c.CredentialBlob as *const u16, n);
                let s = String::from_utf16_lossy(words);
                CredFree(cred as *const _);
                s
            };
            Ok(Some(secret))
        }

        fn set(&self, key: &str, secret: &str) -> io::Result<()> {
            let mut target = wide(key);
            let mut user = wide("bratsk");
            let mut blob: Vec<u16> = secret.encode_utf16().collect();
            let cred = CREDENTIALW {
                Type: CRED_TYPE_GENERIC,
                TargetName: target.as_mut_ptr(),
                CredentialBlobSize: (blob.len() * 2) as u32,
                CredentialBlob: blob.as_mut_ptr() as *mut u8,
                Persist: CRED_PERSIST_LOCAL_MACHINE,
                UserName: user.as_mut_ptr(),
                ..Default::default()
            };
            let ok = unsafe { CredWriteW(&cred, 0) };
            // Затираем копию пароля в памяти.
            blob.iter_mut().for_each(|w| *w = 0);
            if ok == 0 {
                return Err(last_error("запись пароля в диспетчер учётных данных"));
            }
            Ok(())
        }

        fn delete(&self, key: &str) -> io::Result<()> {
            let target = wide(key);
            let ok = unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) };
            if ok == 0 && unsafe { GetLastError() } != ERROR_NOT_FOUND {
                return Err(last_error("удаление пароля из диспетчера учётных данных"));
            }
            Ok(())
        }

        fn persistent(&self) -> bool {
            true
        }
    }
}
