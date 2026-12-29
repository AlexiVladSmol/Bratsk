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

    fn os_error(what: &str, code: u32) -> io::Error {
        let e = io::Error::from_raw_os_error(code as i32);
        io::Error::new(e.kind(), format!("{what}: {e}"))
    }

    fn invalid_secret(reason: &str) -> io::Error {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Повреждённые данные пароля в диспетчере учётных данных: {reason}."),
        )
    }

    // Счётчик фактических вызовов `CredFree` в текущем потоке. Существует
    // только в модульных тестах (`#[cfg(test)]`), в релизе отсутствует.
    // Привязка к потоку исключает гонки между параллельными тестами.
    #[cfg(test)]
    thread_local! {
        static CRED_FREE_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// Сбрасывает счётчик вызовов `CredFree` текущего потока (модульные тесты).
    ///
    /// Для `mod tests` в этом файле: импортировать
    /// `super::windows::{cred_free_calls, reset_cred_free_calls}`, вызвать
    /// `reset_cred_free_calls()` перед операцией и `cred_free_calls()` после
    /// неё. Счётчик принадлежит текущему потоку, параллельные тесты не влияют.
    #[cfg(test)]
    #[allow(dead_code)]
    pub(super) fn reset_cred_free_calls() {
        CRED_FREE_CALLS.with(|calls| calls.set(0));
    }

    /// Число фактических вызовов `CredFree` в текущем потоке (модульные тесты).
    #[cfg(test)]
    #[allow(dead_code)]
    pub(super) fn cred_free_calls() -> usize {
        CRED_FREE_CALLS.with(std::cell::Cell::get)
    }

    /// Учитывает фактический вызов `CredFree` (модульные тесты).
    #[cfg(test)]
    fn record_cred_free() {
        CRED_FREE_CALLS.with(|calls| calls.set(calls.get().saturating_add(1)));
    }

    /// Освобождает запись, полученную через `CredReadW`, ровно один раз.
    struct CredentialGuard(*mut CREDENTIALW);

    impl Drop for CredentialGuard {
        fn drop(&mut self) {
            unsafe { CredFree(self.0 as *const _) };
            #[cfg(test)]
            record_cred_free();
        }
    }

    /// Затирает элементы буфера стандартными средствами без `unsafe`.
    ///
    /// Компилятор вправе оптимизировать запись нулей, если значение больше
    /// не читается; для гарантированного затирания нужен `zeroize`, который
    /// сейчас несовместим с MSRV проекта.
    fn wipe_words(words: &mut [u16]) {
        words.fill(0);
        std::hint::black_box(words);
    }

    /// Декодирует blob пароля (UTF-16LE без завершающего нуля).
    ///
    /// `size == 0` — пустой пароль; `blob` при этом не разыменовывается и
    /// может быть пустым. При `size > 0` указатель не может быть пустым, а
    /// выравнивание не требуется: байты читаются как `u8` и собираются в
    /// `u16` вручную. Нечётная длина и повреждённый UTF-16 — явная ошибка без
    /// значения пароля в тексте.
    ///
    /// # Safety
    ///
    /// Если `size` не равно нулю, `blob` должен быть пригоден для чтения
    /// `size` байт. Если `size == 0`, `blob` не используется.
    pub(super) unsafe fn decode_credential_blob(blob: *const u8, size: u32) -> io::Result<String> {
        if size == 0 {
            return Ok(String::new());
        }
        if blob.is_null() {
            return Err(invalid_secret("ненулевая длина без данных"));
        }
        if size & 1 != 0 {
            return Err(invalid_secret("нечётная длина"));
        }
        let bytes = unsafe { std::slice::from_raw_parts(blob, size as usize) };
        let mut words = Vec::with_capacity(bytes.len() / 2);
        let mut rest = bytes;
        while let [lo, hi, tail @ ..] = rest {
            words.push(u16::from_le_bytes([*lo, *hi]));
            rest = tail;
        }
        let result = String::from_utf16(&words);
        // Временный буфер с паролем затирается на всех путях выхода.
        wipe_words(&mut words);
        match result {
            Ok(secret) => Ok(secret),
            Err(_) => Err(invalid_secret("неверная кодировка UTF-16")),
        }
    }

    impl SecretStore for CredentialManager {
        fn get(&self, key: &str) -> io::Result<Option<String>> {
            let target = wide(key);
            let mut cred: *mut CREDENTIALW = std::ptr::null_mut();
            let ok = unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred) };
            if ok == 0 {
                let code = unsafe { GetLastError() };
                if code == ERROR_NOT_FOUND {
                    return Ok(None);
                }
                return Err(os_error("чтение пароля из диспетчера учётных данных", code));
            }
            if cred.is_null() {
                return Err(io::Error::other(
                    "чтение пароля из диспетчера учётных данных: пустой указатель на запись",
                ));
            }
            // Ресурс освобождается ровно один раз при любом исходе декодирования.
            let guard = CredentialGuard(cred);
            let (blob, size) = {
                let c = unsafe { &*guard.0 };
                (c.CredentialBlob as *const u8, c.CredentialBlobSize)
            };
            let secret = unsafe { decode_credential_blob(blob, size) }?;
            Ok(Some(secret))
        }

        fn set(&self, key: &str, secret: &str) -> io::Result<()> {
            let mut target = wide(key);
            let mut user = wide("bratsk");
            let mut blob: Vec<u16> = secret.encode_utf16().collect();
            let Some(size) = u32::try_from(blob.len()).ok().and_then(|n| n.checked_mul(2)) else {
                wipe_words(&mut blob);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "пароль слишком длинный для диспетчера учётных данных",
                ));
            };
            let cred = CREDENTIALW {
                Type: CRED_TYPE_GENERIC,
                TargetName: target.as_mut_ptr(),
                CredentialBlobSize: size,
                CredentialBlob: blob.as_mut_ptr() as *mut u8,
                Persist: CRED_PERSIST_LOCAL_MACHINE,
                UserName: user.as_mut_ptr(),
                ..Default::default()
            };
            let ok = unsafe { CredWriteW(&cred, 0) };
            // Затираем копию пароля в памяти.
            wipe_words(&mut blob);
            if ok == 0 {
                let code = unsafe { GetLastError() };
                return Err(os_error("запись пароля в диспетчер учётных данных", code));
            }
            Ok(())
        }

        fn delete(&self, key: &str) -> io::Result<()> {
            let target = wide(key);
            let ok = unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) };
            if ok == 0 {
                let code = unsafe { GetLastError() };
                if code != ERROR_NOT_FOUND {
                    return Err(os_error("удаление пароля из диспетчера учётных данных", code));
                }
            }
            Ok(())
        }

        fn persistent(&self) -> bool {
            true
        }
    }
}

#[cfg(all(test, windows))]
#[path = "../tests/support/credentials_windows.rs"]
mod credentials_windows_test_support;

#[cfg(all(test, windows))]
mod tests {
    use super::credentials_windows_test_support::{raw_read, raw_write, TestCredential};
    use super::windows::{cred_free_calls, decode_credential_blob, reset_cred_free_calls, CredentialManager};
    use super::SecretStore;
    use std::io;
    use std::ptr;

    fn utf16le(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
    }

    fn assert_invalid_without_value(context: &str, err: io::Error, marker: &str) {
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{context}");
        let display = err.to_string();
        let debug = format!("{err:?}");
        assert!(!display.is_empty(), "{context}: ошибка должна быть содержательной");
        if !marker.is_empty() {
            assert!(
                !display.contains(marker) && !debug.contains(marker),
                "{context}: ошибка не должна раскрывать значение секрета: {display} / {debug}"
            );
        }
    }

    #[test]
    fn decoder_accepts_zero_length_with_null_or_dangling_pointer() {
        // Нулевая длина не должна разыменовывать указатель: ни пустой, ни заведомо
        // недоступный ненулевой указатель не читаются.
        let dangling = ptr::NonNull::<u8>::dangling().as_ptr();
        for blob in [ptr::null(), dangling as *const u8] {
            let secret = unsafe { decode_credential_blob(blob, 0) }.unwrap();
            assert_eq!(secret, "");
        }
    }

    #[test]
    fn decoder_rejects_nonzero_length_with_null_pointer() {
        for size in [1u32, 2, 3, 4] {
            let err = unsafe { decode_credential_blob(ptr::null(), size) }
                .expect_err("ненулевая длина без данных должна давать явную ошибку");
            assert_invalid_without_value("null-blob", err, "");
        }
    }

    #[test]
    fn decoder_reads_unaligned_utf16le_bytes() {
        for secret in ["SYNTHETIC_ASCII_SECRET", "пароль с пробелом и 🔑 — 𐍈"] {
            let bytes = utf16le(secret);
            // Буфер с запасом в один байт позволяет выбрать нечётный адрес
            // независимо от выравнивания выделенного Vec<u8>.
            let mut buf = vec![0xA5u8; bytes.len() + 1];
            let offset = if (buf.as_ptr() as usize) & 1 == 0 { 1 } else { 0 };
            buf[offset..offset + bytes.len()].copy_from_slice(&bytes);
            let blob = unsafe { buf.as_ptr().add(offset) };
            assert_eq!(
                (blob as usize) % std::mem::align_of::<u16>(),
                1,
                "указатель должен быть невыровненным для u16"
            );
            let decoded = unsafe { decode_credential_blob(blob, bytes.len() as u32) }.unwrap();
            assert_eq!(decoded, secret);
        }
    }

    #[test]
    fn decoder_rejects_odd_length_without_leaking_value() {
        let marker = "SYNTHETIC_ODD_SECRET";
        let mut bytes = utf16le(marker);
        bytes.push(0xAA);
        let err = unsafe { decode_credential_blob(bytes.as_ptr(), bytes.len() as u32) }
            .expect_err("нечётная длина должна давать явную ошибку");
        assert_invalid_without_value("odd-length", err, marker);

        let one_byte = [0x41u8];
        let err = unsafe { decode_credential_blob(one_byte.as_ptr(), 1) }
            .expect_err("длина 1 байт должна давать явную ошибку");
        assert_invalid_without_value("one-byte", err, marker);
    }

    #[test]
    fn decoder_rejects_broken_utf16_without_leaking_value() {
        let marker = "SYNTHETIC_BAD_UTF16";
        let valid = utf16le(marker);
        let cases: [(&str, &[u8]); 4] = [
            ("unpaired-high", &[0x00, 0xD8]),
            ("unpaired-low", &[0x00, 0xDC]),
            ("reversed-pair", &[0x00, 0xDC, 0x00, 0xD8]),
            ("high-then-high", &[0x00, 0xD8, 0x00, 0xD8]),
        ];
        for (label, suffix) in cases {
            let mut bytes = valid.clone();
            bytes.extend_from_slice(suffix);
            let err = unsafe { decode_credential_blob(bytes.as_ptr(), bytes.len() as u32) }
                .expect_err("повреждённое UTF-16 должно давать явную ошибку");
            assert_invalid_without_value(label, err, marker);
        }
    }

    #[test]
    fn get_success_frees_credential_exactly_once() {
        let manager = CredentialManager;
        let key = TestCredential::new("get-success");
        let secret = "SYNTHETIC_GET_SUCCESS";
        manager.set(key.key(), secret).unwrap();

        reset_cred_free_calls();
        let read = manager.get(key.key()).unwrap();
        let calls = cred_free_calls();

        assert_eq!(read.as_deref(), Some(secret));
        assert_eq!(calls, 1, "успешное чтение должно освобождать запись ровно один раз");
    }

    #[test]
    fn get_empty_record_frees_credential_exactly_once() {
        let manager = CredentialManager;
        let key = TestCredential::new("get-empty");
        manager.set(key.key(), "").unwrap();

        reset_cred_free_calls();
        let read = manager.get(key.key()).unwrap();
        let calls = cred_free_calls();

        assert_eq!(read.as_deref(), Some(""));
        assert_eq!(calls, 1, "чтение пустой записи должно освобождать её ровно один раз");
    }

    #[test]
    fn get_missing_record_does_not_free_credential() {
        let manager = CredentialManager;
        let key = TestCredential::new("get-missing");
        manager.delete(key.key()).unwrap();

        reset_cred_free_calls();
        let read = manager.get(key.key()).unwrap();
        let calls = cred_free_calls();

        assert_eq!(read, None);
        assert_eq!(calls, 0, "отсутствие записи не должно вызывать CredFree");
    }

    #[test]
    fn get_corrupted_record_reports_error_and_frees_exactly_once() {
        let manager = CredentialManager;
        let marker = "SYNTHETIC_CORRUPTED_GET";
        let mut odd = utf16le(marker);
        odd.push(0xAA); // нечётная длина: последний байт не образует UTF-16 unit
        let mut broken_utf16 = utf16le(marker);
        broken_utf16.extend_from_slice(&[0x00, 0xD8]); // одиночный старший суррогат

        for (label, mut blob) in [("get-corrupt-odd", odd), ("get-corrupt-utf16", broken_utf16)] {
            let key = TestCredential::new(label);
            raw_write(key.key(), Some(&mut blob))
                .expect("синтетическая повреждённая запись должна записаться");
            let stored = raw_read(key.key()).unwrap().expect("синтетическая запись должна читаться");
            assert_eq!(stored, blob);

            // Счётчик и чтение выполняются на одном потоке: thread_local
            // изолирует измерение от остальных тестов.
            reset_cred_free_calls();
            let before = cred_free_calls();
            let err = manager.get(key.key()).expect_err("повреждённая запись должна давать ошибку");
            let delta = cred_free_calls() - before;

            assert_invalid_without_value(label, err, marker);
            assert_eq!(
                delta, 1,
                "ошибочное чтение должно освобождать запись ровно один раз на том же потоке"
            );
            // Ошибка чтения не удаляет и не перезаписывает запись.
            assert_eq!(raw_read(key.key()).unwrap().as_deref(), Some(stored.as_slice()));

            // Явное удаление после ошибки; TestCredential удалит запись и при панике.
            manager.delete(key.key()).unwrap();
            assert_eq!(raw_read(key.key()).unwrap(), None);
        }
    }

    #[test]
    fn cred_free_counter_is_isolated_between_threads() {
        let manager = CredentialManager;
        let key = TestCredential::new("get-thread-isolation");
        let secret = "SYNTHETIC_THREAD_ISOLATION";
        manager.set(key.key(), secret).unwrap();
        let target = key.key().to_owned();

        reset_cred_free_calls();
        let child_calls = std::thread::scope(|scope| {
            scope
                .spawn(move || {
                    let manager = CredentialManager;
                    reset_cred_free_calls();
                    let read = manager.get(&target).unwrap();
                    assert_eq!(read.as_deref(), Some(secret));
                    cred_free_calls()
                })
                .join()
                .expect("поток чтения не должен паниковать")
        });

        assert_eq!(child_calls, 1, "вызов CredFree в другом потоке учитывается в нём");
        assert_eq!(
            cred_free_calls(),
            0,
            "чтение в параллельном потоке не должно менять счётчик текущего потока"
        );

        reset_cred_free_calls();
        assert_eq!(manager.get(key.key()).unwrap().as_deref(), Some(secret));
        assert_eq!(cred_free_calls(), 1, "собственное чтение по-прежнему измеряется точно");
    }
}
