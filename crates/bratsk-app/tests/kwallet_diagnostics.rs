//! Диагностика KWallet/Secret Service (#48): включение только в
//! диагностической сборке по явному флагу, фиксированная схема события и
//! отсутствие утечек значений и ошибок.
//!
//! Проверка не требует D-Bus: недоступная шина даёт детерминированный отказ
//! подключения в дочернем процессе. Дочерний тест запускает те же операции
//! `SecretStore` и проверяет сохранение штатных ошибок.
#![cfg(target_os = "linux")]

use std::io::ErrorKind;
use std::process::{Command, Output};
use std::time::Duration;

use bratsk_app::secrets::linux::SecretServiceStore;
use bratsk_app::SecretStore;

const CHILD_ENV: &str = "BRATSK_KWALLET_DIAGNOSTICS_CHILD";
const CONFIRM_CHILD_ENV: &str = "BRATSK_KWALLET_DIAGNOSTICS_CONFIRM_CHILD";
const PROFILE_MARKER: &str = "Bratsk/synthetic-diagnostics-profile-marker";
const SECRET_MARKER: &str = "SYNTHETIC_DIAGNOSTICS_SECRET_MARKER";
const PHASE_MARKER: &str = "SYNTHETIC_DIAGNOSTICS_PHASE_MARKER";
const SERIES_MARKER: &str = "SYNTHETIC_DIAGNOSTICS_SERIES_MARKER";
const BUS_MARKER: &str = "synthetic-diagnostics-missing-bus-marker";
const SERVICE_ERROR: &str =
    "Не удалось обратиться к Secret Service. Проверьте пользовательский сеанс D-Bus и службу хранения паролей.";

const DIAGNOSTICS_ENV: [&str; 9] = [
    CHILD_ENV,
    CONFIRM_CHILD_ENV,
    "BRATSK_KWALLET_DIAGNOSTICS",
    "BRATSK_KWALLET_DIAGNOSTICS_PHASE",
    "BRATSK_SECRET_TEST_PHASE",
    "BRATSK_KWALLET_TEST_PHASE",
    "BRATSK_KWALLET_DIAGNOSTICS_SERIES",
    "BRATSK_SECRET_TEST_SERIES",
    "BRATSK_KWALLET_SERIES",
];

#[cfg(feature = "kwallet-diagnostics")]
const EVENT_KEYS: [&str; 9] =
    ["event", "series", "operation", "phase", "kind", "stage", "category", "dbus_code", "duration_ms"];

#[cfg(feature = "kwallet-diagnostics")]
#[allow(dead_code)]
#[path = "support/secret_service_proxy_bus.rs"]
mod secret_service_proxy_bus;

#[cfg(feature = "kwallet-diagnostics")]
const CONFIRM_PROFILE_MARKER: &str = "Bratsk/synthetic-confirmation-profile-marker";
#[cfg(feature = "kwallet-diagnostics")]
const CONFIRM_INITIAL_MARKER: &str = "SYNTHETIC_CONFIRMATION_INITIAL_MARKER";
#[cfg(feature = "kwallet-diagnostics")]
const CONFIRM_REPLACED_MARKER: &str = "SYNTHETIC_CONFIRMATION_REPLACED_MARKER";

#[test]
#[ignore = "служебный дочерний тест; запускается проверками диагностики"]
fn diagnostics_child_operations() {
    if std::env::var_os(CHILD_ENV).is_none() {
        return;
    }
    let store = SecretServiceStore::with_connection_ttl(Duration::from_secs(30));
    let errors = [
        store.get(PROFILE_MARKER).err(),
        store.set(PROFILE_MARKER, SECRET_MARKER).err(),
        store.delete(PROFILE_MARKER).err(),
    ];
    for error in errors {
        let error = error.expect("недоступная шина должна возвращать ошибку");
        assert_eq!(error.kind(), ErrorKind::Other);
        assert_eq!(error.to_string(), SERVICE_ERROR);
        assert!(!error.to_string().contains(SECRET_MARKER));
        assert!(!error.to_string().contains(PROFILE_MARKER));
    }
}

fn combined_output(output: &Output) -> String {
    format!("{}\n{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr))
}

fn run_child(extra_env: &[(&str, &str)]) -> Output {
    let work = tempfile::tempdir().expect("временный каталог");
    for sub in ["data", "config", "cache", "runtime"] {
        std::fs::create_dir_all(work.path().join(sub)).expect("временный XDG-каталог");
    }
    let mut command = Command::new(std::env::current_exe().expect("текущий тестовый бинарник"));
    command.args(["--ignored", "--exact", "diagnostics_child_operations", "--nocapture", "--test-threads=1"]);
    for name in DIAGNOSTICS_ENV {
        command.env_remove(name);
    }
    command.env(CHILD_ENV, "1");
    command.env("HOME", work.path());
    command.env("XDG_DATA_HOME", work.path().join("data"));
    command.env("XDG_CONFIG_HOME", work.path().join("config"));
    command.env("XDG_CACHE_HOME", work.path().join("cache"));
    command.env("XDG_RUNTIME_DIR", work.path().join("runtime"));
    command.env("DBUS_SESSION_BUS_ADDRESS", format!("unix:path={}", work.path().join(BUS_MARKER).display()));
    for (name, value) in extra_env {
        command.env(name, value);
    }
    let output = command.output().expect("запуск дочернего теста");
    assert!(output.status.success(), "дочерний тест завершился ошибкой: {}", combined_output(&output));
    output
}

fn event_lines(text: &str) -> Vec<&str> {
    text.lines().map(str::trim).filter(|line| line.starts_with("event=secret_store")).collect()
}

#[cfg(feature = "kwallet-diagnostics")]
fn assert_event(line: &str, operation: &str, kind: &str, phase: &str, series: &str) {
    let pairs: Vec<(&str, &str)> =
        line.split_whitespace().map(|token| token.split_once('=').expect("поле=значение")).collect();
    let keys: Vec<&str> = pairs.iter().map(|(key, _)| *key).collect();
    assert_eq!(keys, EVENT_KEYS, "набор и порядок полей события: {line}");
    assert_eq!(pairs[0].1, "secret_store");
    assert_eq!(pairs[1].1, series);
    assert_eq!(pairs[2].1, operation);
    assert_eq!(pairs[3].1, phase);
    assert_eq!(pairs[4].1, kind);
    assert_eq!(pairs[5].1, "connect_bus");
    assert_eq!(pairs[6].1, "connection");
    assert_eq!(pairs[7].1, "unknown");
    assert!(pairs[8].1.parse::<u64>().is_ok(), "duration_ms должен быть числом: {line}");
}

fn assert_no_markers(text: &str, markers: &[&str]) {
    for marker in markers {
        assert!(!text.contains(marker), "маркер {marker:?} не должен попадать в вывод: {text}");
    }
}

#[cfg(not(feature = "kwallet-diagnostics"))]
#[test]
fn default_build_never_emits_diagnostics() {
    let output = run_child(&[
        ("BRATSK_KWALLET_DIAGNOSTICS", "1"),
        ("BRATSK_KWALLET_DIAGNOSTICS_PHASE", "write"),
        ("BRATSK_KWALLET_DIAGNOSTICS_SERIES", "42"),
    ]);
    let text = combined_output(&output);
    assert!(event_lines(&text).is_empty(), "обычная сборка не должна печатать диагностику: {text}");
    assert!(!text.contains("event=secret_store"));
    assert_no_markers(
        &text,
        &[PROFILE_MARKER, SECRET_MARKER, PHASE_MARKER, SERIES_MARKER, BUS_MARKER, SERVICE_ERROR],
    );
}

#[cfg(feature = "kwallet-diagnostics")]
#[test]
fn diagnostics_require_explicit_flag() {
    for env in
        [Vec::new(), vec![("BRATSK_KWALLET_DIAGNOSTICS", "0")], vec![("BRATSK_KWALLET_DIAGNOSTICS", "true")]]
    {
        let output = run_child(&env);
        let text = combined_output(&output);
        assert!(
            event_lines(&text).is_empty(),
            "диагностика должна включаться только значением 1: {env:?}: {text}"
        );
    }
}

#[cfg(feature = "kwallet-diagnostics")]
#[test]
fn diagnostics_event_has_allowed_fields_and_no_leaks() {
    let output = run_child(&[
        ("BRATSK_KWALLET_DIAGNOSTICS", "1"),
        ("BRATSK_KWALLET_DIAGNOSTICS_PHASE", "write"),
        ("BRATSK_KWALLET_DIAGNOSTICS_SERIES", "42"),
    ]);
    let text = combined_output(&output);
    let lines = event_lines(&text);
    assert_eq!(lines.len(), 3, "по одной операции get/set/delete: {text}");
    for (index, (line, kind)) in lines.iter().zip(["get", "set", "delete"]).enumerate() {
        let operation = (index + 1).to_string();
        assert_event(line, &operation, kind, "write", "42");
    }
    assert_eq!(text.matches("event=secret_store").count(), 3, "лишние диагностические строки: {text}");
    assert_no_markers(
        &text,
        &[PROFILE_MARKER, SECRET_MARKER, PHASE_MARKER, SERIES_MARKER, BUS_MARKER, "unix:path", SERVICE_ERROR],
    );
}

#[cfg(feature = "kwallet-diagnostics")]
#[test]
fn diagnostics_whitelist_phase_and_series_aliases() {
    let output = run_child(&[
        ("BRATSK_KWALLET_DIAGNOSTICS", "1"),
        ("BRATSK_KWALLET_DIAGNOSTICS_PHASE", PHASE_MARKER),
        ("BRATSK_KWALLET_DIAGNOSTICS_SERIES", SERIES_MARKER),
    ]);
    let text = combined_output(&output);
    let lines = event_lines(&text);
    assert_eq!(lines.len(), 3, "{text}");
    for (index, (line, kind)) in lines.iter().zip(["get", "set", "delete"]).enumerate() {
        let operation = (index + 1).to_string();
        assert_event(line, &operation, kind, "unknown", "1");
    }
    assert_no_markers(
        &text,
        &[PROFILE_MARKER, SECRET_MARKER, PHASE_MARKER, SERIES_MARKER, BUS_MARKER, SERVICE_ERROR],
    );

    let output = run_child(&[
        ("BRATSK_KWALLET_DIAGNOSTICS", "1"),
        ("BRATSK_SECRET_TEST_PHASE", "replace"),
        ("BRATSK_SECRET_TEST_SERIES", "7"),
    ]);
    let text = combined_output(&output);
    let lines = event_lines(&text);
    assert_eq!(lines.len(), 3, "{text}");
    for (index, (line, kind)) in lines.iter().zip(["get", "set", "delete"]).enumerate() {
        let operation = (index + 1).to_string();
        assert_event(line, &operation, kind, "replace", "7");
    }
    assert_no_markers(
        &text,
        &[PROFILE_MARKER, SECRET_MARKER, PHASE_MARKER, SERIES_MARKER, BUS_MARKER, SERVICE_ERROR],
    );
}

#[cfg(feature = "kwallet-diagnostics")]
#[test]
#[ignore = "служебный дочерний тест подтверждения; запускается проверкой диагностики"]
fn diagnostics_confirmation_child() {
    if std::env::var_os(CONFIRM_CHILD_ENV).is_none() {
        return;
    }
    use secret_service_proxy_bus::{Fault, ProxyBus};

    const COLLECTION: &str = "org.freedesktop.Secret.Collection";
    const ITEM: &str = "org.freedesktop.Secret.Item";

    let bus = ProxyBus::start();
    let store = SecretServiceStore::with_connection_ttl(Duration::from_secs(30));
    let assert_primary_error = |error: std::io::Error| {
        assert_eq!(error.kind(), ErrorKind::Other, "первичная ошибка сервиса сохраняется");
        let text = error.to_string();
        for marker in [
            CONFIRM_PROFILE_MARKER,
            CONFIRM_INITIAL_MARKER,
            CONFIRM_REPLACED_MARKER,
            "injected after apply",
            "injected before apply",
        ] {
            assert!(!text.contains(marker), "ошибка не должна содержать {marker:?}: {text}");
        }
    };

    // 1. Подготовка: соединение кэшировано, запись A существует.
    store.set(CONFIRM_PROFILE_MARKER, CONFIRM_INITIAL_MARKER).unwrap();

    // 2. Ошибка после применения CreateItem; контрольный поиск недоступен.
    //    Оба этапа должны попасть в события одной операции, без unfinished.
    bus.arm_faults(&[
        Fault::new(COLLECTION, "CreateItem", "error_after_apply"),
        Fault::new(COLLECTION, "SearchItems", "error_before_apply"),
    ]);
    let error = store
        .set(CONFIRM_PROFILE_MARKER, CONFIRM_REPLACED_MARKER)
        .expect_err("без контрольного поиска запись нельзя считать успешной");
    assert_primary_error(error);
    bus.clear_faults();

    // 3. Восстановление кэшированного соединения и значения.
    store.set(CONFIRM_PROFILE_MARKER, CONFIRM_INITIAL_MARKER).unwrap();

    // 4. Ошибка после применения CreateItem; контрольное чтение секрета
    //    недоступно. События: create_item, затем read той же операции.
    bus.arm_faults(&[
        Fault::new(COLLECTION, "CreateItem", "error_after_apply"),
        Fault::new(ITEM, "GetSecret", "error_before_apply"),
    ]);
    let error = store
        .set(CONFIRM_PROFILE_MARKER, CONFIRM_REPLACED_MARKER)
        .expect_err("без контрольного чтения запись нельзя считать успешной");
    assert_primary_error(error);
    bus.clear_faults();

    // 5. Подготовка к удалению.
    store.set(CONFIRM_PROFILE_MARKER, CONFIRM_REPLACED_MARKER).unwrap();

    // 6. Ошибка после применения Delete; контрольный поиск подтверждает
    //    отсутствие записи. События: delete, затем complete.
    bus.arm_faults(&[Fault::new(ITEM, "Delete", "error_after_apply")]);
    store.delete(CONFIRM_PROFILE_MARKER).expect("подтверждённое отсутствие записи — успех удаления");
    bus.clear_faults();

    // 7. Повторная запись для проверки неуспешного подтверждения удаления.
    store.set(CONFIRM_PROFILE_MARKER, CONFIRM_REPLACED_MARKER).unwrap();

    // 8. Ошибка до применения Delete; контрольный поиск видит запись и
    //    сохраняет первичную ошибку. Событие одно: delete; complete быть не должно.
    bus.arm_faults(&[Fault::new(ITEM, "Delete", "error_before_apply")]);
    let error = store.delete(CONFIRM_PROFILE_MARKER).expect_err("запись осталась, удаление не подтверждено");
    assert_primary_error(error);
    bus.clear_faults();

    // Убеждаемся, что сервис жив и запись не удалена (только чтение).
    assert_eq!(store.get(CONFIRM_PROFILE_MARKER).unwrap().as_deref(), Some(CONFIRM_REPLACED_MARKER));
}

#[cfg(feature = "kwallet-diagnostics")]
fn run_confirmation_child() -> Output {
    let mut command = Command::new(std::env::current_exe().expect("текущий тестовый бинарник"));
    command.args([
        "--ignored",
        "--exact",
        "diagnostics_confirmation_child",
        "--nocapture",
        "--test-threads=1",
    ]);
    for name in DIAGNOSTICS_ENV {
        command.env_remove(name);
    }
    command.env(CONFIRM_CHILD_ENV, "1");
    command.env("BRATSK_KWALLET_DIAGNOSTICS", "1");
    command.env("BRATSK_KWALLET_DIAGNOSTICS_PHASE", "write-stress");
    command.env("BRATSK_KWALLET_DIAGNOSTICS_SERIES", "9");
    command.env_remove("DBUS_SESSION_BUS_ADDRESS");
    let output = command.output().expect("запуск дочернего теста подтверждения");
    assert!(
        output.status.success(),
        "дочерний тест подтверждения завершился ошибкой: {}",
        combined_output(&output)
    );
    output
}

#[cfg(feature = "kwallet-diagnostics")]
fn assert_confirmation_event(
    line: &str,
    operation: &str,
    kind: &str,
    stage: &str,
    category: &str,
    dbus_code: &str,
) {
    let pairs: Vec<(&str, &str)> =
        line.split_whitespace().map(|token| token.split_once('=').expect("поле=значение")).collect();
    let keys: Vec<&str> = pairs.iter().map(|(key, _)| *key).collect();
    assert_eq!(keys, EVENT_KEYS, "набор и порядок полей события: {line}");
    assert_eq!(pairs[0].1, "secret_store");
    assert_eq!(pairs[1].1, "9");
    assert_eq!(pairs[2].1, operation);
    assert_eq!(pairs[3].1, "write-stress");
    assert_eq!(pairs[4].1, kind);
    assert_eq!(pairs[5].1, stage);
    assert_eq!(pairs[6].1, category);
    assert_eq!(pairs[7].1, dbus_code);
    assert!(pairs[8].1.parse::<u64>().is_ok(), "duration_ms должен быть числом: {line}");
}

#[cfg(feature = "kwallet-diagnostics")]
#[test]
#[ignore = "requires dbus-daemon, gnome-keyring-daemon, gdbus, timeout and python3-gi"]
fn diagnostics_confirmation_emits_safe_events() {
    let output = run_confirmation_child();
    let text = combined_output(&output);
    let lines = event_lines(&text);
    let expected = [
        ("1", "set", "complete", "ok", "unknown"),
        ("2", "set", "create_item", "dbus", "service_unknown"),
        ("2", "set", "search", "dbus", "service_unknown"),
        ("3", "set", "complete", "ok", "unknown"),
        ("4", "set", "create_item", "dbus", "service_unknown"),
        ("4", "set", "read", "dbus", "service_unknown"),
        ("5", "set", "complete", "ok", "unknown"),
        ("6", "delete", "delete", "dbus", "service_unknown"),
        ("6", "delete", "complete", "ok", "unknown"),
        ("7", "set", "complete", "ok", "unknown"),
        ("8", "delete", "delete", "dbus", "service_unknown"),
        ("9", "get", "complete", "ok", "unknown"),
    ];
    assert_eq!(lines.len(), expected.len(), "неожиданный набор событий подтверждения: {text}");
    for (line, (operation, kind, stage, category, dbus_code)) in lines.iter().zip(expected) {
        assert_confirmation_event(line, operation, kind, stage, category, dbus_code);
    }
    assert_eq!(text.matches("event=secret_store").count(), expected.len(), "лишние строки: {text}");
    assert!(!text.contains("stage=unfinished"), "после события не должно быть unfinished: {text}");
    assert_no_markers(
        &text,
        &[
            CONFIRM_PROFILE_MARKER,
            CONFIRM_INITIAL_MARKER,
            CONFIRM_REPLACED_MARKER,
            "injected after apply",
            "injected before apply",
            "org.freedesktop.DBus.Error",
            "ServiceUnknown",
        ],
    );
}
