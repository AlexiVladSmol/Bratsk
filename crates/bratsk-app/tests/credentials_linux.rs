//! Запускать scripts/test-secret-service-linux.sh: отдельный D-Bus и тестовый keyring.
#![cfg(target_os = "linux")]

use bratsk_app::secrets::linux::SecretServiceStore;
use bratsk_app::SecretStore;
use secret_service::blocking::SecretService;
use secret_service::EncryptionType;

#[test]
#[ignore = "requires an isolated Secret Service; run scripts/test-secret-service-linux.sh"]
fn secret_service_integration() {
    let key = std::env::var("BRATSK_SECRET_TEST_KEY").expect("isolated test key required");
    let phase = std::env::var("BRATSK_SECRET_TEST_PHASE").expect("test phase required");
    let store = SecretServiceStore;
    assert!(store.persistent());
    match phase.as_str() {
        "write" => {
            // Exercise the provider contract explicitly; fixtures contain no user secrets.
            let service = SecretService::connect(EncryptionType::Dh).expect("encrypted session");
            let collection = service.get_default_collection().expect("default collection");
            collection.ensure_unlocked().expect("unlocked collection");
            collection
                .search_items(std::collections::HashMap::from([
                    ("application", "bratsk"),
                    ("profile", key.as_str()),
                ]))
                .expect("collection search");
            store.delete(&key).unwrap();
            assert_eq!(store.get(&key).unwrap(), None);
            store.set(&key, "пароль с пробелом и 🔑").unwrap();
        }
        "replace" => {
            assert_eq!(store.get(&key).unwrap().as_deref(), Some("пароль с пробелом и 🔑"));
            assert_eq!(store.get(&format!("{key}-other")).unwrap(), None);
            store.set(&key, "второй пароль").unwrap();
            store.set(&format!("{key}-other"), "другой профиль").unwrap();
        }
        "delete" => {
            assert_eq!(store.get(&key).unwrap().as_deref(), Some("второй пароль"));
            store.delete(&key).unwrap();
            assert_eq!(store.get(&key).unwrap(), None);
            store.delete(&key).unwrap();
            assert_eq!(store.get(&format!("{key}-other")).unwrap().as_deref(), Some("другой профиль"));
            store.delete(&format!("{key}-other")).unwrap();
        }
        "locked" => {
            store.set(&key, "keep-when-locked").unwrap();
            let service = SecretService::connect(EncryptionType::Dh).unwrap();
            let collection = service.get_default_collection().unwrap();
            collection.lock().unwrap();
            assert!(collection.is_locked().unwrap());
            for error in [
                store.get(&key).unwrap_err(),
                store.set(&key, "lost").unwrap_err(),
                store.delete(&key).unwrap_err(),
            ] {
                assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
                assert!(!error.to_string().contains("keep-when-locked"));
            }
        }
        "after-lock" => {
            assert_eq!(store.get(&key).unwrap().as_deref(), Some("keep-when-locked"));
            store.delete(&key).unwrap();
        }
        "read-after-lock" => {
            assert_eq!(store.get(&key).unwrap().as_deref(), Some("keep-when-locked"));
        }
        "repeat" => {
            // KWallet 6 rejects DH public keys shorter than 128 bytes. A key with
            // leading zero bytes occurred about once in 256 connections before
            // secret-service 6 padded it; 500 attempts make a regression visible.
            for attempt in 1..=500 {
                let service = SecretService::connect(EncryptionType::Dh)
                    .unwrap_or_else(|error| panic!("подключение {attempt} из 500: {error}"));
                let collection = service.get_default_collection().expect("default collection");
                collection.ensure_unlocked().expect("unlocked collection");
            }
        }
        "no-default" | "missing-default" => {
            if phase == "no-default" {
                let service = SecretService::connect(EncryptionType::Dh).unwrap();
                service.get_default_collection().unwrap().delete().unwrap();
            }
            for error in [
                store.get(&key).unwrap_err(),
                store.set(&key, "not-stored").unwrap_err(),
                store.delete(&key).unwrap_err(),
            ] {
                assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
            }
        }
        "unavailable" => {
            assert!(store.get(&key).is_err());
            assert!(store.set(&key, "not-stored").is_err());
            assert!(store.delete(&key).is_err());
        }
        _ => panic!("unknown test phase"),
    }
}
