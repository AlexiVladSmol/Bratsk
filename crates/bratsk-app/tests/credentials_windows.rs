//! Диспетчер учётных данных Windows (запускается в CI на windows-latest).
#![cfg(windows)]

use bratsk_app::secrets::windows::CredentialManager;
use bratsk_app::SecretStore;

#[test]
fn set_get_delete() {
    let s = CredentialManager;
    let key = format!("Bratsk/тест-{}", std::process::id());
    let pw = "пароль с пробелом и 🔑";
    s.set(&key, pw).unwrap();
    assert_eq!(s.get(&key).unwrap().as_deref(), Some(pw));
    s.set(&key, "второй").unwrap();
    assert_eq!(s.get(&key).unwrap().as_deref(), Some("второй"));
    s.delete(&key).unwrap();
    assert_eq!(s.get(&key).unwrap(), None);
    s.delete(&key).unwrap(); // повторное удаление — не ошибка
    assert!(s.persistent());
}
