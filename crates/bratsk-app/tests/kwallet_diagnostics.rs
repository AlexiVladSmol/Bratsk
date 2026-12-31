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
const PROFILE_MARKER: &str = "Bratsk/synthetic-diagnostics-profile-marker";
const SECRET_MARKER: &str = "SYNTHETIC_DIAGNOSTICS_SECRET_MARKER";
const PHASE_MARKER: &str = "SYNTHETIC_DIAGNOSTICS_PHASE_MARKER";
const SERIES_MARKER: &str = "SYNTHETIC_DIAGNOSTICS_SERIES_MARKER";
const BUS_MARKER: &str = "synthetic-diagnostics-missing-bus-marker";
const SERVICE_ERROR: &str =
    "Не удалось обратиться к Secret Service. Проверьте пользовательский сеанс D-Bus и службу хранения паролей.";

const DIAGNOSTICS_ENV: [&str; 8] = [
    CHILD_ENV,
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
