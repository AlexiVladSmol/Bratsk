# Код-ревью PR #38 (`7d88da8`) и разбор сбоя KWallet 5 — Gemini Helium

- **PR:** https://github.com/AlexiVladSmol/Bratsk/pull/38
- **Актуальный HEAD SHA:** `7d88da80d998e52a6eb90e737095878d1c06e57b` (база `main`: `e69115751605b69e86043cfdd0ba6c46bc229e42`)
- **Анализируемый сбой CI:** https://github.com/AlexiVladSmol/Bratsk/actions/runs/52532228733/job/162528359686 (`kwallet / KWallet 5 persistence and locking`)
- **Модель:** Gemini Helium

---

## 1. Код-ревью PR #38 (`7d88da80`) и оценка влияния на KWallet 5

### Изменённые файлы в PR (`e6911575..7d88da80`)
- `.github/workflows/release-linux.yml` (+263/-1)
- `crates/bratsk-platform/tests/group_cleanup.rs` (+689/-0)
- `crates/bratsk-platform/tests/release_workflow_cleanup.rs` (+452/-0)
- `crates/bratsk-platform/tests/support/mod.rs` (+484/-62)
- `docs/reviews/PR38_5d890e5.md` (+85/-0)
- `docs/reviews/PR38_a4edfea.md` (+95/-0)

### Проверка очистки при `INT`/`TERM`, ранней инициализации и сохранения кода выхода
- Ловушки `trap 'exit 130' INT` и `trap 'exit 143' TERM` передают управление в `on_exit()`, где сохраняется `$status`, снимаются `set -e` и `EXIT`-ловушка, игнорируются повторные `INT`/`TERM` (`trap '' INT TERM`), останавливаются вспомогательные процессы (`monitor_pid`, `tail_pid`) и при `finished == 0` вызывается `stop_test()`.
- `stop_session()` проверяет числовой формат `SID > 1`, исключает собственную сессию (`target_sid != self_sid`), отфильтровывает `Z`/`X`, отправляет `TERM` и при необходимости добивает `KILL`.
- `stop_test()` обрабатывает как штатный случай с готовым `$sidfile`, так и ранний `INT`/`TERM` (через `descendant_pids()` и повторное чтение `$sidfile` в цикле ожидания и после `wait "$pid"`).
- При штатном завершении `cargo test` с ненулевым `rc` проверка оставшихся процессов не перезаписывает исходный код выхода (`if (( rc == 0 )); then rc=1; fi`), после чего выставляется `finished=1` и выполняется `exit "$rc"`.

### Способны ли изменения PR #38 повлиять на CI job KWallet 5?
- **Нет.** `.github/workflows/release-linux.yml` не вызывается из `CI` (`.github/workflows/ci.yml` запускает `.github/workflows/test-kwallet.yml`).
- Файлы `.github/workflows/test-kwallet.yml`, `scripts/test-kwallet-linux.sh`, `scripts/tests/kwallet_session.py`, `crates/bratsk-app/**`, `crates/bratsk-core/**`, `crates/bratsk-platform/src/**`, `Cargo.toml` и `Cargo.lock` не изменялись.
- Job KWallet 5 собирает только `cargo test --locked -p bratsk-app --test credentials_linux --no-run`, поэтому тесты из `crates/bratsk-platform/tests/` не компилируются и не запускаются.

---

## 2. Разбор сбоя KWallet 5 (`runs/52532228733/job/162528359686`)

### Подтверждённые факты из журналов и GitHub Actions
1. **Конфигурация job (`.github/workflows/test-kwallet.yml`):** контейнер `ubuntu:24.04`, демон `kwalletd5`, пакеты `libkf5wallet-bin libqca-qt5-2-plugins`. Шаг `Test encrypted wallet in isolated sessions` упал за 5 с (`13:38:21Z -> 13:38:26Z`).
2. **Журнал `kwallet-5-log` (`7d88da8`):**
   - Сборка `credentials_linux` завершилась за `3.81s`.
   - В фазе `write` зарегистрирован владелец `org.freedesktop.secrets` (`kwalletd5`), прошли первый прогон `missing-default` (`0.14s`), `CreateCollection`, мастер создания кошелька и `wait_for(unlocked)`.
   - Второй запуск бинарника (`BRATSK_SECRET_TEST_PHASE=write`) упал за **`0.19s`** на `crates/bratsk-app/tests/credentials_linux.rs:30:55` (`store.set(&key, "пароль с пробелом и 🔑").unwrap()`). Вызовы `connect`, `get_default_collection`, `ensure_unlocked`, `search_items`, `store.delete(&key)` и `store.get(&key) == None` до него завершились успешно.
   - Вернулась ошибка `Custom { kind: Other, error: "Не удалось обратиться к Secret Service. Проверьте пользовательский сеанс D-Bus и службу хранения паролей." }` — ветка `_ =>` в `service_error()` (`crates/bratsk-app/src/secrets/linux.rs:15-30`), то есть ошибка не являлась `Locked`, `Prompt` или `NoResult`.
   - Длительность `0.19s` показывает, что 5-секундный таймаут `method_timeout(Duration::from_secs(5))` не срабатывал.
   - `RUST_BACKTRACE=1` отсутствует в reusable workflow `.github/workflows/test-kwallet.yml` (он не наследует `env` из `.github/workflows/ci.yml`).
   - В `write.log` — только 4 предупреждения Qt/KF5 (`kf.i18n: 0 instead of 1 arguments...`, два `Using kwallet without parent window!`, `QWizard::field: No such field 'key'`). Статус процесса `kwalletd5` до `daemon.terminate()` (`scripts/tests/kwallet_session.py:213`) не фиксируется.
3. **Статистика по 80 последним запускам GitHub Actions:**
   - Зафиксировано **2 сбоя KWallet 5** (оба на PR #38 и оба в `store.set(...)` с `ErrorKind::Other`) и **0 сбоев KWallet 6**:
     - `7d88da8` (`runs/52532228733/job/162528359686`): фаза `write`, `credentials_linux.rs:30:55`, **`0.19s`**;
     - `810c787` (`runs/52516562758/job/162475138512`): фаза `replace`, `credentials_linux.rs:36:66`, **`0.15s`** (после успешной фазы `write` и первых проверок `replace`; в `replace.log` — только `Using kwallet without parent window!`).
4. **Сопоставление с успешными проверками (отдельные запуски):**
   - На том же SHA `7d88da8` в `Linux release` (`runs/52532228700/job/162528358821`) KWallet 5 прошёл все фазы, включая `repeat` (500 DH-подключений за `23.08s`) и `unavailable`. Это указывает на плавающий характер сбоя.
   - `KWallet 6` (`debian:13-slim`, `kwalletd6`, `libqca-qt6-plugins`) и `Secret Service persistence` (`gnome-keyring-daemon` на `ubuntu-24.04`) проверяют другие реализации; успех в отдельных запусках не доказывает полную невосприимчивость KWallet 6 к аналогичному дефекту.

### Подтверждённое расхождение в исходном коде `secret-service 6.0.0`, `KDE/kwallet` и `KDE/qca` (основная гипотеза)
Прямая сверка исходного кода зависимостей выявила конкретную несовместимость padding общего секрета DH:
1. **`secret-service 6.0.0` (`src/session.rs`):** в `derive_shared()` всегда дополняет `common_secret` нулями слева до **128 байт** (`to_padded_bytes(&common_secret)`) перед вызовом `HKDF-SHA256`.
2. **`KDE/qca` (`plugins/qca-ossl/qca-ossl.cpp:2742-2747`):** `DH_compute_key(...)` записывает big-endian общий секрет **без ведущих нулей**, а `result.resize(ret)` обрезает `commonSecret` до `< 128` байт, когда старший байт равен `0x00` (вероятность ~`1/256 ≈ 0.39%` на каждое `OpenSession`).
3. **`KDE/kwallet` `v5.115.0` (`src/runtime/kwalletd/kwalletfreedesktopservice.cpp:430-431`):** передаёт этот `commonSecret` напрямую в `QCA::HKDF().makeKey(commonSecret, {}, {}, FDO_SECRETS_CIPHER_KEY_SIZE)` **без** дополнения до 128 байт. (В `KDE/kwallet` `master` это исправлено через `deriveSymmetricKeyFromDhSecret(commonSecret)` → `normalizeUnsignedDhValue(...)`, но в `v5.115.0` и `v6.13.0` исправления ещё не было.)
4. **Механизм отказа в `store.set()` при прохождении `repeat`:**
   - При коротком `commonSecret` сам вызов `OpenSession` завершается успешно. Фаза `repeat` (`credentials_linux.rs:68-78`) выполняет 500 `SecretService::connect(EncryptionType::Dh)` + `get_default_collection()` + `ensure_unlocked()`, но **не вызывает `store.set()` / `create_item()`**, поэтому расхождение ключей не обнаруживается.
   - Когда `store.set()` вызывает `CreateItem`, `kwalletd5` расшифровывает секрет другим ключом (`kwalletfreedesktopsession.cpp:127-141`). Проверка PKCS#7 завершается сбоем (`cipher.ok() == false` с вероятностью `255/256`), `desecret()` возвращает `false`, и `kwalletfreedesktopcollection.cpp:173-176` мгновенно отвечает вводящей в заблуждение ошибкой D-Bus `org.freedesktop.DBus.Error.InvalidObjectPath: "Can't find session ..."`.
   - Побочный дефект: в `kwalletfreedesktopcollection.cpp:163-169` элемент регистрируется в `itemAttributes()` и `pushNewItem()` *до* проверки `desecret()`.

*(Дополнительно в `KDE/qca/src/qca_tools.cpp:848-896` `BigInteger::fromArray()` интерпретирует старший бит `0x80` как знак, а `BigInteger::toArray()` выполняет обратный `negate_binary`; в `KDE/kwallet` `master` также добавили `decodeUnsignedDhValue()`. Основной источник редкого вероятностного сбоя ~1/256 — именно отсутствие padding `commonSecret` перед `HKDF`.)*

### Альтернативные недоказанные гипотезы
- Кратковременный `MethodError` или аварийное завершение `kwalletd5` во время `CreateItem` (нельзя полностью исключить без `daemon.poll()` и имени ошибки D-Bus).
- Транзиентный сбой `connect()` / `OpenSession` внутри `store.set()` (скрыт общим `ErrorKind::Other`).

---

## 3. Достаточность данных и минимальные безопасные диагностические проверки

- **Данных из журнала `job/162528359686` недостаточно для строгого доказательства первопричины:** `service_error()` скрывает вариант `secret_service::Error` и D-Bus `ErrorName`, поэтому по текущему артефакту невозможно подтвердить, что вернулось именно `InvalidObjectPath: "Can't find session ..."`, а не иная ошибка или падение `kwalletd5`.
- **Минимальные безопасные проверки (без вывода секретов, паролей, ключей и тел D-Bus сообщений):**
  1. В тестовой диагностике `credentials_linux.rs` (для `store.set`) фиксировать только безопасные метаданные: этап (`bus_connect` / `open_session_dh` / `default_collection` / `ensure_unlocked` / `create_item`), дискриминант `secret_service::Error` и для `zbus::Error::MethodError` — только `ErrorName` (без текста и аргументов).
  2. В `.github/workflows/test-kwallet.yml` добавить `RUST_BACKTRACE: 1`, а в `scripts/tests/kwallet_session.py:208-211` перед `daemon.terminate()` выводить `daemon.poll()`, наличие владельца `org.freedesktop.secrets` и флаг `unlocked()`.
  3. В изолированном контейнере `ubuntu:24.04` с `kwalletd5` прогнать 500–1000 итераций `connect(EncryptionType::Dh)` + `create_item` (с фиксированной тестовой заглушкой), фиксируя частоту отказов, этап, `ErrorName` и только булев факт `shared_secret_leading_zero` / длину общего секрета (без печати самих байтов).
  4. При подтверждении `InvalidObjectPath` — либо предусмотреть клиентский обход для старых `kwalletd` (переустановка DH-сессии / повтор), либо зафиксировать ограничение совместимости со сборками `kwallet` без `deriveSymmetricKeyFromDhSecret`.

---

## 4. Оставшиеся риски, приоритеты и итоговый вердикт

### Риски и приоритеты
1. **`P2` (вне diff PR #38, отдельная задача):** плавающий отказ `kwallet / KWallet 5 persistence and locking` на `store.set()` и нехватка безопасной диагностики.
   - **Файлы:** `crates/bratsk-app/src/secrets/linux.rs:15-30`, `crates/bratsk-app/tests/credentials_linux.rs:30, 36, 68-78`, `scripts/tests/kwallet_session.py:208-213`, `.github/workflows/test-kwallet.yml`.
2. **`P3` (в PR #38):** в `stop_test()` (`.github/workflows/release-linux.yml:197-214`) список `descendants` собирается один раз до `kill -TERM "$pid"` и повторно используется для `kill -KILL` без перепроверки; сохраняется узкая гонка между `fork()` в `setsid --fork --wait` и записью `$sidfile`.
3. **`P3` (в PR #38):** целочисленный `$SECONDS` при `+1` даёт реальное окно `0..1s` (`release-linux.yml:268`), `leftover_pids` дублирует `session_pids` без фильтра `X`, а ветка `Err` у `try_wait` в `crates/bratsk-platform/tests/support/mod.rs` не покрыта тестом напрямую.

### Итоговый вердикт
- **По коду PR #38 (`7d88da80`): Approve** (блокирующих замечаний нет, оставшиеся пункты — неблокирующие `P3`).
- **По статусу CI:** сбой `kwallet / KWallet 5 persistence and locking` (`job/162528359686`) **не вызван изменениями PR #38**. Для слияния можно перезапустить упавший CI job, а диагностику и решение несовместимости DH-padding между `secret-service 6.0.0` и `kwalletd5`/`qca-ossl` вынести в отдельную задачу.
- Код проекта не изменялся, тесты не запускались.
