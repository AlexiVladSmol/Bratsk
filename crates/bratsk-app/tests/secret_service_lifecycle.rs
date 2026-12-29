//! P1.6 (#17): жизненный цикл соединения Secret Service.
//!
//! Запускать только явно: `cargo test -p bratsk-app --test secret_service_lifecycle -- --ignored --test-threads=1`.
//! Тест сам поднимает изолированные D-Bus и GNOME Keyring во временном каталоге
//! и использует только синтетические пароли; пользовательское хранилище не
//! затрагивается. На машинах без `dbus-daemon`, `dbus-monitor`, `gdbus` и
//! `gnome-keyring-daemon` тест следует пропустить с указанной причиной.
#![cfg(target_os = "linux")]

#[allow(dead_code)]
#[path = "support/secret_service_bus.rs"]
mod secret_service_bus;

use std::time::{Duration, Instant};

use bratsk_app::secrets::linux::SecretServiceStore;
use bratsk_app::SecretStore;
use secret_service_bus::{require_tool, HelloMonitor, IsolatedBus};

const SECRET_A: &str = "synthetic-p17-secret-a";
const SECRET_B: &str = "synthetic-p17-secret-b";
const SECRET_C: &str = "synthetic-p17-secret-c";
const SECRET_D: &str = "synthetic-p17-secret-d";
const OTHER_SECRET: &str = "synthetic-p17-other-secret";

#[test]
#[ignore = "requires dbus-daemon, dbus-monitor, gdbus and gnome-keyring-daemon"]
fn secret_service_connection_is_reused_reconnects_and_does_not_cache_passwords() {
    for tool in ["dbus-daemon", "dbus-monitor", "gdbus", "gnome-keyring-daemon", "timeout"] {
        require_tool(tool);
    }
    let work = tempfile::tempdir().unwrap();
    let bus = IsolatedBus::start(work.path().to_path_buf());

    let key = "Bratsk/integration-p17";
    let other = "Bratsk/integration-p17-other";

    // Подготовка выполняется отдельным экземпляром до включения монитора,
    // чтобы его счётчик видел только соединения проверяемого экземпляра.
    let prep = SecretServiceStore;
    prep.delete(key).unwrap();
    prep.delete(other).unwrap();
    drop(prep);

    let store = SecretServiceStore;
    let monitor = HelloMonitor::start();
    let before = monitor.count();

    // Пять последовательных операций обязаны переиспользовать одно соединение,
    // а не устанавливать новое подключение к D-Bus на каждый вызов.
    store.set(key, SECRET_A).unwrap();
    assert_eq!(store.get(key).unwrap().as_deref(), Some(SECRET_A));
    assert_eq!(store.get(key).unwrap().as_deref(), Some(SECRET_A));
    store.set(key, SECRET_B).unwrap();
    assert_eq!(store.get(key).unwrap().as_deref(), Some(SECRET_B));
    assert_eq!(store.get(other).unwrap(), None);
    store.set(other, OTHER_SECRET).unwrap();

    let after = monitor.finish();
    let connections = after.saturating_sub(before);
    assert_eq!(
        connections, 1,
        "последовательные операции SecretServiceStore должны использовать одно \
         соединение с D-Bus, новых подключений: {connections}"
    );

    // Запись пароля живёт только в хранилище: внешнее изменение обязано быть
    // видно следующему чтению, без бессрочного кэша значений в процессе.
    let second = SecretServiceStore;
    second.set(key, SECRET_C).unwrap();
    assert_eq!(store.get(key).unwrap().as_deref(), Some(SECRET_C));
    assert_eq!(store.get(other).unwrap().as_deref(), Some(OTHER_SECRET));
    second.set(other, "synthetic-p17-other-updated").unwrap();
    assert_eq!(store.get(other).unwrap().as_deref(), Some("synthetic-p17-other-updated"));

    // Разрыв D-Bus: соединение, закэшированное хранилищем, становится мёртвым.
    // После подъёма нового сеанса с тем же адресом и хранилищем на диске
    // повторный доступ обязан восстановить соединение и не потерять пароль.
    let bus = bus.restart();
    let monitor = HelloMonitor::start();
    let before = monitor.count();
    assert_eq!(
        store.get(key).unwrap().as_deref(),
        Some(SECRET_C),
        "после разрыва D-Bus пароль должен читаться через восстановленное соединение"
    );
    store.set(key, SECRET_D).unwrap();
    assert_eq!(store.get(key).unwrap().as_deref(), Some(SECRET_D));
    assert_eq!(store.get(other).unwrap().as_deref(), Some("synthetic-p17-other-updated"));
    let after = monitor.finish();
    let reconnect_connections = after.saturating_sub(before);
    assert_eq!(
        reconnect_connections, 1,
        "после переподключения операции должны снова использовать одно соединение, \
         новых подключений: {reconnect_connections}"
    );

    store.delete(key).unwrap();
    store.delete(other).unwrap();
    assert_eq!(store.get(key).unwrap(), None);
    assert_eq!(store.get(other).unwrap(), None);
    drop(bus);
}

#[test]
#[ignore = "requires dbus-daemon, dbus-monitor, gdbus, gnome-keyring-daemon and kill"]
fn secret_service_method_timeout_is_not_retried_with_reconnect() {
    for tool in ["dbus-daemon", "dbus-monitor", "gdbus", "gnome-keyring-daemon", "timeout", "kill"] {
        require_tool(tool);
    }
    let work = tempfile::tempdir().unwrap();
    let bus = IsolatedBus::start(work.path().to_path_buf());

    let key = "Bratsk/integration-p17-timeout";
    let store = SecretServiceStore::with_connection_ttl(Duration::from_secs(30));
    store.set(key, SECRET_A).unwrap();
    assert_eq!(store.connections_opened(), 1, "подготовка открыла одно соединение");

    // Зависший сервис: первый вызов обязан упереться в таймаут метода (5 с),
    // но не должен считаться разрывом соединения и запускать новое подключение
    // с повторным ожиданием (иначе суммарное ожидание превышает бюджет выхода).
    bus.suspend_keyring();
    let started = Instant::now();
    let err = store.get(key).expect_err("зависший Secret Service должен дать ошибку по таймауту");
    let elapsed = started.elapsed();
    bus.resume_keyring();

    assert!(
        elapsed >= Duration::from_secs(4),
        "операция должна была дождаться таймаута метода, а не завершиться сразу: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(8),
        "таймаут метода не должен приводить к переподключению и второму ожиданию: {elapsed:?}"
    );
    assert_eq!(store.connections_opened(), 1, "таймаут метода не должен открывать новое D-Bus-соединение");
    assert!(!err.to_string().contains(SECRET_A), "ошибка не должна содержать секрет: {err}");

    // После возобновления службы кэшированное соединение должно остаться
    // пригодным: данные читаются без нового подключения.
    assert_eq!(
        store.get(key).unwrap().as_deref(),
        Some(SECRET_A),
        "после возобновления Secret Service пароль должен читаться"
    );
    assert_eq!(
        store.connections_opened(),
        1,
        "после таймаута и восстановления службы соединение переиспользуется"
    );
    store.delete(key).unwrap();
    drop(bus);
}
