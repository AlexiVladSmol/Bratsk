//! Диспетчер учётных данных Windows (запускается в CI на windows-latest).
//!
//! Все записи синтетические: ключи имеют уникальный тестовый префикс и
//! удаляются RAII-стражем. Реальные учётные данные не читаются и не меняются.
#![cfg(windows)]

use std::io;

use bratsk_app::secrets::windows::CredentialManager;
use bratsk_app::SecretStore;

#[cfg(test)]
#[path = "support/credentials_windows.rs"]
mod support;

use support::{raw_read, raw_write, TestCredential};

/// Ошибка декодирования должна быть явной и не содержать сохранённое значение.
fn assert_error_hides_value(err: io::Error, marker: &str) {
    let display = err.to_string();
    let debug = format!("{err:?}");
    assert!(!display.is_empty(), "ошибка должна быть содержательной");
    assert!(
        !display.contains(marker) && !debug.contains(marker),
        "ошибка не должна раскрывать значение секрета: {display} / {debug}"
    );
}

#[test]
fn set_get_delete() {
    let s = CredentialManager;
    let key = TestCredential::new("roundtrip");
    let pw = "пароль с пробелом и 🔑";
    s.set(key.key(), pw).unwrap();
    assert_eq!(s.get(key.key()).unwrap().as_deref(), Some(pw));
    s.set(key.key(), "второй").unwrap();
    assert_eq!(s.get(key.key()).unwrap().as_deref(), Some("второй"));
    s.delete(key.key()).unwrap();
    assert_eq!(s.get(key.key()).unwrap(), None);
    s.delete(key.key()).unwrap(); // повторное удаление — не ошибка
    assert!(s.persistent());
}

#[test]
fn empty_password_roundtrip() {
    let s = CredentialManager;
    let key = TestCredential::new("empty");
    s.set(key.key(), "").unwrap();
    assert_eq!(raw_read(key.key()).unwrap(), Some(Vec::new()));
    assert_eq!(s.get(key.key()).unwrap().as_deref(), Some(""));
    s.delete(key.key()).unwrap();
    assert_eq!(s.get(key.key()).unwrap(), None);
}

#[test]
fn zero_length_with_null_blob_is_read_without_dereference() {
    let s = CredentialManager;
    let key = TestCredential::new("null-blob");
    raw_write(key.key(), None).expect("Windows должен принимать нулевую длину с пустым указателем");
    assert_eq!(raw_read(key.key()).unwrap(), Some(Vec::new()));
    // Нулевая длина не должна приводить к обращению к пустому указателю.
    assert_eq!(s.get(key.key()).unwrap().as_deref(), Some(""));
}

#[test]
fn odd_length_blob_is_rejected_without_touching_record() {
    let s = CredentialManager;
    let marker = "SYNTHETIC_ODD_SECRET";
    let key = TestCredential::new("odd");
    let mut blob: Vec<u8> = marker.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    blob.push(0xAA); // нечётная длина: последний байт не образует UTF-16 unit
    raw_write(key.key(), Some(&mut blob)).unwrap();
    let stored = raw_read(key.key()).unwrap().unwrap();
    assert_eq!(stored.len() % 2, 1);

    let err = s.get(key.key()).expect_err("нечётная длина должна давать явную ошибку");
    assert_error_hides_value(err, marker);

    // Ошибка чтения не удаляет и не перезаписывает запись.
    assert_eq!(raw_read(key.key()).unwrap().as_deref(), Some(stored.as_slice()));
    assert!(s.get(key.key()).is_err());
    assert_eq!(raw_read(key.key()).unwrap().as_deref(), Some(stored.as_slice()));

    // Удаление повреждённой тестовой записи работает.
    s.delete(key.key()).unwrap();
    assert_eq!(raw_read(key.key()).unwrap(), None);
    assert_eq!(s.get(key.key()).unwrap(), None);
}

#[test]
fn invalid_utf16_blob_is_rejected_without_touching_record() {
    let s = CredentialManager;
    let marker = "SYNTHETIC_BAD_UTF16";
    let valid: Vec<u8> = marker.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    // 0xD800 — одиночный старший суррогат, 0xDC00 — одиночный младший,
    // [0xDC00, 0xD800] — суррогаты в обратном порядке.
    let cases: [(&str, &[u8]); 3] = [
        ("unpaired-high", &[0x00, 0xD8]),
        ("unpaired-low", &[0x00, 0xDC]),
        ("reversed-pair", &[0x00, 0xDC, 0x00, 0xD8]),
    ];

    for (label, suffix) in cases {
        let key = TestCredential::new(label);
        let mut blob = valid.clone();
        blob.extend_from_slice(suffix);
        raw_write(key.key(), Some(&mut blob)).unwrap();
        let stored = raw_read(key.key()).unwrap().unwrap();
        assert_eq!(stored.len() % 2, 0);
        // Сырая запись действительно содержит невалидную UTF-16.
        let units: Vec<u16> =
            stored.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
        assert!(String::from_utf16(&units).is_err());

        let err = s.get(key.key()).expect_err("повреждённое UTF-16 должно давать явную ошибку");
        assert_error_hides_value(err, marker);
        assert_eq!(raw_read(key.key()).unwrap().as_deref(), Some(stored.as_slice()));
        assert!(s.get(key.key()).is_err());
        assert_eq!(raw_read(key.key()).unwrap().as_deref(), Some(stored.as_slice()));

        s.delete(key.key()).unwrap();
        assert_eq!(raw_read(key.key()).unwrap(), None);
    }
}
