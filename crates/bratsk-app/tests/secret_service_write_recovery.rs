//! Experiment 3 for KWallet #48: connection recovery and safe error handling
//! with write-state confirmation. No blind repeated writes.
//!
//! Run explicitly against the isolated synthetic keyring:
//! `cargo test --locked -p bratsk-app --test secret_service_write_recovery -- \
//!  --ignored --exact write_failure_confirms_state_without_blind_rewrite --nocapture --test-threads=1`
//!
//! The test uses a private outer D-Bus, a private inner D-Bus with GNOME
//! Keyring, private XDG directories, synthetic values only and the same DH
//! encryption as the application. The test proxy only forwards the protocol
//! and injects controlled D-Bus errors.
#![cfg(target_os = "linux")]

#[allow(dead_code)]
#[path = "support/secret_service_proxy_bus.rs"]
mod secret_service_proxy_bus;

use std::io::ErrorKind;
use std::time::Duration;

use bratsk_app::secrets::linux::SecretServiceStore;
use bratsk_app::SecretStore;
use secret_service_proxy_bus::{Fault, ProxyBus};

const SERVICE: &str = "org.freedesktop.Secret.Service";
const COLLECTION: &str = "org.freedesktop.Secret.Collection";
const ITEM: &str = "org.freedesktop.Secret.Item";

const VALUE_A_V1: &str = "bratsk-exp3-a-v1";
const VALUE_A_V2: &str = "bratsk-exp3-a-v2";
const VALUE_A_V3: &str = "bratsk-exp3-a-v3";
const VALUE_A_V4: &str = "bratsk-exp3-a-v4";
const VALUE_A_V5: &str = "bratsk-exp3-a-v5";
const VALUE_A_DUPLICATE: &str = "bratsk-exp3-a-duplicate";
const VALUE_A_NEXT: &str = "bratsk-exp3-a-next";
const VALUE_B_V1: &str = "bratsk-exp3-b-v1";
const KEY_A: &str = "Bratsk/private-exp3-a";
const KEY_B: &str = "Bratsk/private-exp3-b";

fn delta(before: u64, after: u64) -> u64 {
    after.saturating_sub(before)
}

fn assert_value(bus: &ProxyBus, key: &str, expected: Option<&str>) {
    let (matches, value) = bus.direct_search(key);
    assert_eq!(matches, usize::from(expected.is_some()), "число записей профиля {key}");
    assert_eq!(value.as_deref(), expected, "значение профиля {key}");
}

fn assert_service_error(error: &std::io::Error) {
    assert_eq!(error.kind(), ErrorKind::Other, "первичная ошибка сервиса сохраняется");
    assert!(!error.to_string().contains("bratsk-exp3"), "ошибка не должна содержать значение: {error}");
}

#[test]
#[ignore = "requires dbus-daemon, gnome-keyring-daemon, gdbus, timeout and python3-gi"]
fn write_failure_confirms_state_without_blind_rewrite() {
    let bus = ProxyBus::start();
    let store = SecretServiceStore::with_connection_ttl(Duration::from_secs(30));

    // Исходное состояние: два независимых синтетических профиля.
    store.set(KEY_A, VALUE_A_V1).unwrap();
    store.set(KEY_B, VALUE_B_V1).unwrap();
    assert_eq!(store.connections_opened(), 1, "подготовка использует одно соединение");
    assert_value(&bus, KEY_A, Some(VALUE_A_V1));
    assert_value(&bus, KEY_B, Some(VALUE_B_V1));
    assert_eq!(store.get(KEY_A).unwrap().as_deref(), Some(VALUE_A_V1));
    assert_eq!(store.connections_opened(), 1, "чтение переиспользует соединение");

    // 1. Чтение после ошибки соединения восстанавливается и не пишет.
    let search_forwarded_before = bus.stat("forwarded", COLLECTION, "SearchItems");
    let create_before = bus.stat("forwarded", COLLECTION, "CreateItem");
    let delete_before = bus.stat("forwarded", ITEM, "Delete");
    let connections_before = store.connections_opened();
    bus.arm_faults(&[Fault::new(COLLECTION, "SearchItems", "error_before_apply")]);
    assert_eq!(store.get(KEY_A).unwrap().as_deref(), Some(VALUE_A_V1));
    assert!(
        bus.stat("forwarded", COLLECTION, "SearchItems") > search_forwarded_before,
        "чтение должно быть повторено после восстановления соединения"
    );
    assert_eq!(delta(create_before, bus.stat("forwarded", COLLECTION, "CreateItem")), 0);
    assert_eq!(delta(delete_before, bus.stat("forwarded", ITEM, "Delete")), 0);
    assert_eq!(store.connections_opened(), connections_before + 1, "должно открыться одно новое соединение");
    bus.clear_faults();

    // 2. Отказ до записи (на получении default-коллекции) не приводит к
    //    автоматической записи: соединение восстанавливается, первичная
    //    ошибка сохраняется, состояние не меняется; следующая явная запись
    //    проходит по восстановленному соединению ровно один раз.
    let alias_seen_before = bus.stat("seen", SERVICE, "ReadAlias");
    let create_seen_before = bus.stat("seen", COLLECTION, "CreateItem");
    let create_forwarded_before = bus.stat("forwarded", COLLECTION, "CreateItem");
    let connections_before = store.connections_opened();
    bus.arm_faults(&[Fault::new(SERVICE, "ReadAlias", "error_before_apply")]);
    let error =
        store.set(KEY_A, VALUE_A_V2).expect_err("отказ до записи не должен повторяться автоматически");
    assert_service_error(&error);
    assert!(
        bus.stat("seen", SERVICE, "ReadAlias") >= alias_seen_before + 2,
        "после сбоя соединение должно быть открыто заново и проверено"
    );
    assert_eq!(
        delta(create_seen_before, bus.stat("seen", COLLECTION, "CreateItem")),
        0,
        "при отказе до create_item запись не должна отправляться автоматически"
    );
    assert_eq!(
        delta(create_forwarded_before, bus.stat("forwarded", COLLECTION, "CreateItem")),
        0,
        "при отказе до create_item нет фактической записи"
    );
    assert_eq!(store.connections_opened(), connections_before + 1, "должно открыться одно новое соединение");
    bus.clear_faults();
    assert_value(&bus, KEY_A, Some(VALUE_A_V1));
    assert_value(&bus, KEY_B, Some(VALUE_B_V1));

    // Явная повторная попытка после восстановления соединения выполняется
    // один раз и использует уже восстановленное соединение.
    let create_forwarded_before = bus.stat("forwarded", COLLECTION, "CreateItem");
    let connections_before = store.connections_opened();
    store.set(KEY_A, VALUE_A_V2).expect("явная запись после восстановления соединения");
    assert_eq!(
        delta(create_forwarded_before, bus.stat("forwarded", COLLECTION, "CreateItem")),
        1,
        "явная запись выполняется ровно один раз"
    );
    assert_eq!(store.connections_opened(), connections_before, "восстановленное соединение переиспользуется");
    assert_value(&bus, KEY_A, Some(VALUE_A_V2));
    assert_value(&bus, KEY_B, Some(VALUE_B_V1));

    // 3. Ошибка после применения CreateItem: состояние подтверждается
    //    чтением; повторного CreateItem нет, дублей и удаления нет.
    let create_seen_before = bus.stat("seen", COLLECTION, "CreateItem");
    let create_forwarded_before = bus.stat("forwarded", COLLECTION, "CreateItem");
    let delete_before = bus.stat("forwarded", ITEM, "Delete");
    let search_forwarded_before = bus.stat("forwarded", COLLECTION, "SearchItems");
    let get_secret_before = bus.stat("forwarded", ITEM, "GetSecret");
    bus.arm_faults(&[Fault::new(COLLECTION, "CreateItem", "error_after_apply")]);
    let result = store.set(KEY_A, VALUE_A_V3);
    assert_eq!(
        delta(create_seen_before, bus.stat("seen", COLLECTION, "CreateItem")),
        1,
        "CreateItem не должен повторяться после ошибки с неизвестным результатом"
    );
    assert_eq!(
        delta(create_forwarded_before, bus.stat("forwarded", COLLECTION, "CreateItem")),
        1,
        "запись должна быть отправлена ровно один раз"
    );
    assert_eq!(delta(delete_before, bus.stat("forwarded", ITEM, "Delete")), 0, "данные не удаляются");
    let confirmation_reads = delta(search_forwarded_before, bus.stat("forwarded", COLLECTION, "SearchItems"))
        + delta(get_secret_before, bus.stat("forwarded", ITEM, "GetSecret"));
    match &result {
        Ok(()) => assert!(
            confirmation_reads > 0,
            "успешный результат после сбоя допустим только после подтверждения чтением"
        ),
        Err(error) => assert_service_error(error),
    }
    bus.clear_faults();
    assert_value(&bus, KEY_A, Some(VALUE_A_V3));
    assert_value(&bus, KEY_B, Some(VALUE_B_V1));

    // 4. Ошибка до применения CreateItem: запись не повторяется, исходная
    //    ошибка сохраняется, прежнее значение не меняется.
    let create_seen_before = bus.stat("seen", COLLECTION, "CreateItem");
    let create_forwarded_before = bus.stat("forwarded", COLLECTION, "CreateItem");
    let delete_before = bus.stat("forwarded", ITEM, "Delete");
    bus.arm_faults(&[Fault::new(COLLECTION, "CreateItem", "error_before_apply")]);
    let error = store.set(KEY_A, VALUE_A_V4).expect_err("ошибка до применения записи должна быть возвращена");
    assert_eq!(
        delta(create_seen_before, bus.stat("seen", COLLECTION, "CreateItem")),
        1,
        "CreateItem не должен повторяться"
    );
    assert_eq!(
        delta(create_forwarded_before, bus.stat("forwarded", COLLECTION, "CreateItem")),
        0,
        "повторная запись при неизвестном результате запрещена"
    );
    assert_eq!(delta(delete_before, bus.stat("forwarded", ITEM, "Delete")), 0);
    assert_service_error(&error);
    bus.clear_faults();
    assert_value(&bus, KEY_A, Some(VALUE_A_V3));
    assert_value(&bus, KEY_B, Some(VALUE_B_V1));

    // 5. Ошибка после применения записи и недоступное контрольное чтение:
    //    результат не подменяется успехом, повторной записи и удаления нет,
    //    фактически сохранённое значение остаётся на месте.
    let create_seen_before = bus.stat("seen", COLLECTION, "CreateItem");
    let create_forwarded_before = bus.stat("forwarded", COLLECTION, "CreateItem");
    let delete_before = bus.stat("forwarded", ITEM, "Delete");
    bus.arm_faults(&[
        Fault::new(COLLECTION, "CreateItem", "error_after_apply"),
        Fault { interface: COLLECTION, method: "SearchItems", mode: "error_before_apply", remaining: 6 },
        Fault { interface: SERVICE, method: "SearchItems", mode: "error_before_apply", remaining: 6 },
        Fault { interface: ITEM, method: "GetSecret", mode: "error_before_apply", remaining: 6 },
    ]);
    let error = store.set(KEY_A, VALUE_A_V5).expect_err("без подтверждения запись нельзя считать успешной");
    assert_service_error(&error);
    assert_eq!(
        delta(create_seen_before, bus.stat("seen", COLLECTION, "CreateItem")),
        1,
        "CreateItem не должен повторяться при недоступном контрольном чтении"
    );
    assert_eq!(
        delta(create_forwarded_before, bus.stat("forwarded", COLLECTION, "CreateItem")),
        1,
        "запись применяется ровно один раз"
    );
    assert_eq!(
        delta(delete_before, bus.stat("forwarded", ITEM, "Delete")),
        0,
        "данные не удаляются до проверки"
    );
    bus.clear_faults();
    assert_value(&bus, KEY_A, Some(VALUE_A_V5));
    assert_value(&bus, KEY_B, Some(VALUE_B_V1));

    // 6. Ошибка до применения удаления: удаление не повторяется, запись
    //    остаётся, соседний профиль не затрагивается.
    let delete_seen_before = bus.stat("seen", ITEM, "Delete");
    let delete_forwarded_before = bus.stat("forwarded", ITEM, "Delete");
    let create_before = bus.stat("forwarded", COLLECTION, "CreateItem");
    bus.arm_faults(&[Fault::new(ITEM, "Delete", "error_before_apply")]);
    let error = store.delete(KEY_B).expect_err("ошибка до удаления должна быть возвращена");
    assert_service_error(&error);
    assert_eq!(
        delta(delete_seen_before, bus.stat("seen", ITEM, "Delete")),
        1,
        "удаление не должно повторяться"
    );
    assert_eq!(
        delta(delete_forwarded_before, bus.stat("forwarded", ITEM, "Delete")),
        0,
        "слепое повторное удаление запрещено"
    );
    assert_eq!(delta(create_before, bus.stat("forwarded", COLLECTION, "CreateItem")), 0);
    bus.clear_faults();
    assert_value(&bus, KEY_B, Some(VALUE_B_V1));
    assert_value(&bus, KEY_A, Some(VALUE_A_V5));

    // 7. Ошибка после применения удаления: удаление не повторяется,
    //    отсутствие подтверждается чтением, остальные записи целы.
    let delete_seen_before = bus.stat("seen", ITEM, "Delete");
    let delete_forwarded_before = bus.stat("forwarded", ITEM, "Delete");
    let create_before = bus.stat("forwarded", COLLECTION, "CreateItem");
    let search_forwarded_before = bus.stat("forwarded", COLLECTION, "SearchItems");
    bus.arm_faults(&[Fault::new(ITEM, "Delete", "error_after_apply")]);
    let result = store.delete(KEY_B);
    assert_eq!(
        delta(delete_seen_before, bus.stat("seen", ITEM, "Delete")),
        1,
        "Delete не должен повторяться после ошибки с неизвестным результатом"
    );
    assert_eq!(
        delta(delete_forwarded_before, bus.stat("forwarded", ITEM, "Delete")),
        1,
        "удаление применяется ровно один раз"
    );
    assert_eq!(delta(create_before, bus.stat("forwarded", COLLECTION, "CreateItem")), 0);
    match &result {
        Ok(()) => assert!(
            delta(search_forwarded_before, bus.stat("forwarded", COLLECTION, "SearchItems")) > 0,
            "успех удаления после сбоя допустим только после подтверждения чтением"
        ),
        Err(error) => assert_service_error(error),
    }
    bus.clear_faults();
    assert_value(&bus, KEY_B, None);
    assert_value(&bus, KEY_A, Some(VALUE_A_V5));

    // 8. Дубликаты не скрываются подтверждением и не удаляются вслепую:
    //    при неоднозначном состоянии запись не повторяется и не считается
    //    успешной, обе записи остаются до явной очистки.
    bus.direct_create(KEY_A, VALUE_A_DUPLICATE);
    let (duplicate_count, duplicate_value) = bus.direct_search(KEY_A);
    assert_eq!(duplicate_count, 2, "подготовлен дубликат профиля");
    assert_eq!(duplicate_value, None, "при двух записях значение не выбирается однозначно");
    let create_seen_before = bus.stat("seen", COLLECTION, "CreateItem");
    let create_forwarded_before = bus.stat("forwarded", COLLECTION, "CreateItem");
    let delete_before = bus.stat("forwarded", ITEM, "Delete");
    bus.arm_faults(&[Fault::new(COLLECTION, "CreateItem", "error_before_apply")]);
    let error = store.set(KEY_A, VALUE_A_NEXT).expect_err("при дубликатах запись нельзя считать успешной");
    assert_service_error(&error);
    assert_eq!(
        delta(create_seen_before, bus.stat("seen", COLLECTION, "CreateItem")),
        1,
        "CreateItem не должен повторяться при дубликатах"
    );
    assert_eq!(
        delta(create_forwarded_before, bus.stat("forwarded", COLLECTION, "CreateItem")),
        0,
        "повторная запись при дубликатах запрещена"
    );
    assert_eq!(
        delta(delete_before, bus.stat("forwarded", ITEM, "Delete")),
        0,
        "дубликаты не удаляются до проверки"
    );
    bus.clear_faults();
    let (duplicate_count, duplicate_value) = bus.direct_search(KEY_A);
    assert_eq!(duplicate_count, 2, "подтверждение не должно исправлять или удалять дубликаты");
    assert_eq!(duplicate_value, None);
    assert_value(&bus, KEY_B, None);

    // 8a. Дубликаты, один из которых равен ожидаемому значению, и отказ до
    //     применения CreateItem: наличие подходящей записи не превращает
    //     первичную ошибку в успех; запись и удаление не выполняются, дубликаты
    //     остаются до явной очистки.
    let create_seen_before = bus.stat("seen", COLLECTION, "CreateItem");
    let create_forwarded_before = bus.stat("forwarded", COLLECTION, "CreateItem");
    let delete_before = bus.stat("forwarded", ITEM, "Delete");
    bus.arm_faults(&[Fault::new(COLLECTION, "CreateItem", "error_before_apply")]);
    let error = store
        .set(KEY_A, VALUE_A_DUPLICATE)
        .expect_err("отказ до записи при дубликатах не должен считать существующее значение успехом");
    assert_service_error(&error);
    assert_eq!(
        delta(create_seen_before, bus.stat("seen", COLLECTION, "CreateItem")),
        1,
        "CreateItem не должен повторяться при дубликатах и отказе до записи"
    );
    assert_eq!(
        delta(create_forwarded_before, bus.stat("forwarded", COLLECTION, "CreateItem")),
        0,
        "при отказе до записи новая запись не создаётся"
    );
    assert_eq!(delta(delete_before, bus.stat("forwarded", ITEM, "Delete")), 0);
    bus.clear_faults();
    assert_eq!(bus.direct_search(KEY_A), (2, None), "подтверждение не должно удалять или скрывать дубликаты");
    assert_eq!(
        bus.direct_search_values(KEY_A),
        vec![VALUE_A_DUPLICATE.to_string(), VALUE_A_V5.to_string()],
        "одна запись равна ожидаемому значению, вторая сохраняет прежнее"
    );
    let read_error = store.get(KEY_A).expect_err("чтение не должно скрывать дубликаты");
    assert_eq!(read_error.kind(), ErrorKind::Other);
    assert!(
        !read_error.to_string().contains("bratsk-exp3"),
        "ошибка чтения дубликатов не должна содержать значения: {read_error}"
    );

    // 9. Очистка тестовых записей и повторная проверка отсутствия.
    bus.clear_faults();
    store.delete(KEY_A).unwrap();
    assert_value(&bus, KEY_A, None);
    assert_value(&bus, KEY_B, None);
    assert_eq!(store.get(KEY_A).unwrap(), None);
    assert_eq!(store.get(KEY_B).unwrap(), None);
}
