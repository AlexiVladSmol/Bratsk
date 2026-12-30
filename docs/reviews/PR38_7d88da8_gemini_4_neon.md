# Код-ревью PR #38 (`7d88da8`) и разбор сбоя KWallet 5 — Gemini 4 Neon

- **PR:** https://github.com/AlexiVladSmol/Bratsk/pull/38
- **Актуальный HEAD SHA:** `7d88da80d998e52a6eb90e737095878d1c06e57b` (база `main`: `e69115751605b69e86043cfdd0ba6c46bc229e42`)
- **Анализируемый сбой CI:** https://github.com/AlexiVladSmol/Bratsk/actions/runs/52532228733/job/162528359686 (`kwallet / KWallet 5 persistence and locking`)
- **Модель:** Gemini 4 Neon

---

## 1. Код-ревью PR #38 (`7d88da80`) и оценка влияния на KWallet 5

### Изменённые файлы в PR (`e6911575..7d88da80`)
- `.github/workflows/release-linux.yml` (+263/-1)
- `crates/bratsk-platform/tests/support/mod.rs` (+484/-62)
- `crates/bratsk-platform/tests/group_cleanup.rs` (+689/-0)
- `crates/bratsk-platform/tests/release_workflow_cleanup.rs` (+452/-0)
- `docs/reviews/PR38_5d890e5.md` (+85/-0)
- `docs/reviews/PR38_a4edfea.md` (+95/-0)

### Очистка при `INT`/`TERM`, ранняя инициализация и сохранение кода выхода
- **Перехват сигналов и сохранение кода выхода (`.github/workflows/release-linux.yml:229-242, 251-265, 293, 301`):**
  - `trap 'exit 130' INT` и `trap 'exit 143' TERM` прерывают `wait "$test_pid"` (`260`) и передают управление в `on_exit()` со статусом `130`/`143`.
  - В `on_exit()` сохраняется `local status=$?`, снимается `set -e`, отключается `EXIT`-ловушка и игнорируются повторные `INT`/`TERM` (`trap '' INT TERM`, `233`), останавливаются `monitor_pid` и `tail_pid`, при `finished == 0` вызывается `stop_test`, после чего возвращается `exit "$status"` (`238`).
  - При штатном завершении `cargo test` с ненулевым кодом `rc` (`261`) последующая проверка остатков не перезаписывает `rc` (при `rc == 0` и живых остатках выставляется `rc=1`, `289-291`); `finished=1` (`293`) отключает повторный `stop_test` в `on_exit`, и шаг завершается с `exit "$rc"` (`301`).
- **Очистка тестовой сессии и ранней инициализации (`.github/workflows/release-linux.yml:114-228`):**
  - `stop_session()` (`138-168`) проверяет числовой формат `SID > 1`, запрещает сигналить собственной сессии `own_sid` (`144-147`), отфильтровывает `Z`/`X` (`136`), отправляет `TERM`, ждёт и добивает `KILL`.
  - `stop_test()` (`185-228`) при наличии `$sidfile` останавливает сессию, а при раннем `INT`/`TERM` (до записи `printf "%s\n" "$$" > "$sidfile"`, `255`) собирает потомков `test_pid` через `descendant_pids()` (`169-184, 197`), посылает `TERM` потомкам и `test_pid`, перечитывает `$sidfile` в цикле ожидания (`203-211`), добивает `KILL`, ждёт `wait "$pid"` (`221`) и повторно проверяет `$sidfile` (`222-227`).
- **Сохранение частичного вывода при незакрытых каналах (`crates/bratsk-platform/tests/support/mod.rs:373-463, 586-603`):**
  - `spawn_reader()` (`394-416`) читает `stdout`/`stderr` чанками по 8 KiB сразу в `Arc<Mutex<Vec<u8>>>`; при `RecvTimeoutError::Timeout`, ошибке чтения или разрыве `collect_one()` (`418-448`) возвращает `partial_snapshot`. Общий `deadline` ограничивает суммарное ожидание обоих каналов одним окном `CLEANUP_WITHIN`.
- **Регрессионные тесты (`release_workflow_cleanup.rs`, `group_cleanup.rs:460-536`):**
  - `release_workflow_cleanup.rs` извлекает шаг `Test Rust workspace` напрямую из `.github/workflows/release-linux.yml`, запускает его в отдельной сессии `/usr/bin/setsid --wait` и проверяет `TERM` (143), `INT` (130), ранний `TERM` (143), ранний `INT` (130) и сохранение кода ошибки `cargo` (7) с контролем отсутствия живых процессов `sleep 300`.
  - `group_cleanup.rs` покрывает `status.success()` и таймаут при незакрытых трубах с проверкой сохранности частичных маркеров `stdout`/`stderr`.

### Способны ли изменения PR #38 повлиять на CI job KWallet 5?
- **Нет.** Изменения полностью изолированы от `kwallet / KWallet 5 persistence and locking`:
  - `.github/workflows/release-linux.yml` не участвует в workflow `CI` (`.github/workflows/ci.yml:14-15` вызывает `.github/workflows/test-kwallet.yml`).
  - `.github/workflows/test-kwallet.yml`, `scripts/test-kwallet-linux.sh`, `scripts/tests/kwallet_session.py`, `crates/bratsk-app/**`, `crates/bratsk-core/**`, `crates/bratsk-platform/src/**`, `Cargo.toml` и `Cargo.lock` не менялись.
  - В job KWallet 5 выполняется `cargo test --locked -p bratsk-app --test credentials_linux --no-run` (`scripts/test-kwallet-linux.sh:11`), поэтому интеграционные тесты из `crates/bratsk-platform/tests/` даже не компилируются и не запускаются.

---

## 2. Разбор сбоя KWallet 5 (`runs/52532228733/job/162528359686`)

### Факты из журнала, конфигурации и кода
1. **Конфигурация job (`.github/workflows/test-kwallet.yml:19-22, 41-50`):**
   - Контейнер `ubuntu:24.04`, демон `kwalletd5`, пакеты `libkf5wallet-bin libqca-qt5-2-plugins`.
   - Запускается `bash scripts/test-kwallet-linux.sh 2>&1 | tee "$RUNNER_TEMP/kwallet.log"`.
   - Шаг 7 (`Test encrypted wallet in isolated sessions`) завершился с `exit code 1` за 5 с (`13:38:21Z -> 13:38:26Z`); артефакт `kwallet-5-log` (`18149126739`) загружен.
2. **Точная последовательность из артефакта `kwallet-5-log` (`18149126739`):**
   - Сборка `credentials_linux` прошла за `3.81s`.
   - Запустилась фаза `write` (`scripts/test-kwallet-linux.sh:41-47`).
   - `PASS Secret Service owner: kwalletd5` — демон зарегистрировал `org.freedesktop.secrets`, его PID совпал с `daemon.pid` (`kwallet_session.py:165-176`).
   - Первый запуск бинарника (`missing-default`, `kwallet_session.py:179`) прошёл (`0.14s`).
   - `CreateCollection`, прохождение мастера (`prompt(..., create=True)`) и `wait_for(unlocked)` (`kwallet_session.py:180-196`) завершились без ошибок.
   - Второй запуск бинарника (`BRATSK_SECRET_TEST_PHASE=write`, `kwallet_session.py:199`) упал за **`0.19s`** на `crates/bratsk-app/tests/credentials_linux.rs:30:55`:
     - строки `19-27` (`SecretService::connect(EncryptionType::Dh)`, `get_default_collection`, `ensure_unlocked`, `search_items`), строка `28` (`store.delete(&key)`) и строка `29` (`store.get(&key) == None`) **прошли**;
     - строка `30` (`store.set(&key, "пароль с пробелом и 🔑").unwrap()`) вернула:
       `Custom { kind: Other, error: "Не удалось обратиться к Secret Service. Проверьте пользовательский сеанс D-Bus и службу хранения паролей." }`.
   - Длительность `0.19s` показывает, что 5-секундный D-Bus таймаут `method_timeout(Duration::from_secs(5))` (`crates/bratsk-app/src/secrets/linux.rs:33`) **не срабатывал**.
   - `ErrorKind::Other` означает, что в `service_error()` (`crates/bratsk-app/src/secrets/linux.rs:15-30`) сработала ветка `_ =>` (то есть ошибка не была `Error::Locked`, `Error::Prompt` или `Error::NoResult`).
   - Бэктрейс отсутствует (`note: run with RUST_BACKTRACE=1`), так как reusable workflow `.github/workflows/test-kwallet.yml` не наследует `env.RUST_BACKTRACE` из `.github/workflows/ci.yml:11`.
   - Вывод `write.log` (`kwallet_session.py:208-211`) содержит только 4 строки предупреждений Qt/KF5:
     - `kf.i18n: 0 instead of 1 arguments to message "<html><head/><body><..." supplied before conversion`
     - `Using kwallet without parent window!` (дважды)
     - `QWizard::field: No such field 'key'`
     Явного сообщения об ошибке Secret Service или падения `kwalletd5` нет; при успешных прогонах `write.log` не выводится.
3. **Дополнительный факт из истории PR #38:**
   - На раннем коммите `810c7878` этого же PR job `kwallet / KWallet 5 persistence and locking` в CI (`runs/52516562758/job/162475138512`, артефакт `18143310758`) также упал с **той же ошибкой `ErrorKind::Other`** за **`0.15s`**, но в фазе `replace` на строке `crates/bratsk-app/tests/credentials_linux.rs:36:66` (`store.set(&format!("{key}-other"), "другой профиль").unwrap()`), после успешных `write` и строк `33-35`. В `replace.log` была только одна строка `Using kwallet without parent window!`.
   - По 4 коммитам PR #38 из 8 запусков KWallet 5 (CI + Linux release): 6 прошли, 2 упали — оба в `store.set(...)` за `0.15–0.19s` с `ErrorKind::Other`.

### Сопоставление с успешными проверками (отдельные запуски)
- **Linux release → `kwallet / KWallet 5` (`runs/52532228700/job/162528358821`):** на том же SHA `7d88da80` и том же `.github/workflows/test-kwallet.yml` прошёл все 7 фаз (включая `write`, `replace` и `repeat` — 500 DH-подключений за `23.08s`) и `unavailable`. Расхождение идентичных запусков на одном коммите указывает на **недетерминированный (плавающий)** характер сбоя.
- **KWallet 6 (`job/162528359345` в CI и `job/162528358835` в Linux release):** другой контейнер (`debian:13-slim`), `kwalletd6` и `libqca-qt6-plugins`. Успех в отдельных запусках не доказывает ни полную невосприимчивость KWallet 6, ни исключительную привязку к `kwalletd5`, хотя сбои пока наблюдались только на KWallet 5.
- **Secret Service persistence (`job/162528358935` в CI и шаг `Test persistent Linux credentials` в `release` `job/162528358401`):** тестирует `gnome-keyring-daemon` на хосте `ubuntu-24.04` без Xvfb/AT-SPI и без `kwalletd5`/QCA.
- **Особенности фазы `repeat` (`crates/bratsk-app/tests/credentials_linux.rs:68-78`):** `repeat` 500 раз вызывает `SecretService::connect(EncryptionType::Dh)` + `get_default_collection()` + `ensure_unlocked()`, но **не вызывает `store.set()` / `collection.create_item()`** (и `get_secret()`), поэтому проверяет только handshake `OpenSession`, а не шифрованную запись `CreateItem`.

### Гипотезы (не доказаны текущими данными)
1. **H1 (вероятностное расхождение DH/AES-128-CBC при `create_item` между `secret-service 6.0.0` и `kwalletd5`/QCA5):** каждый вызов `store.set()` открывает новую DH-сессию (`crates/bratsk-app/src/secrets/linux.rs:32-36, 69`) и передаёт шифротекст в `create_item` (`73`). Редкий краевой случай (например, ведущие нулевые байты общего секрета DH/ключа/IV или сбой расшифровки/PKCS7 на `CreateItem`) не проявляется в `repeat` (где нет `create_item`), но может с вероятностью порядка ~1/256 мгновенно возвращать ошибку в `store.set()`. Согласуется с обоими падениями в `store.set()` на PR #38, но **не доказано**.
2. **H2 (кратковременная ошибка D-Bus/состояния или падение `kwalletd5` на `CreateItem`):** `kwalletd5` мог вернуть `MethodError` (например, из-за гонки сохранения Blowfish-кошелька) или аварийно завершиться; так как `kwallet_session.py:213` вызывает `daemon.terminate()` без предварительной проверки `daemon.poll()`, статус процесса `kwalletd5` в момент отказа неизвестен.
3. **H3 (транзиентный отказ `connect()` / `OpenSession` внутри `store.set()`):** `service_error()` сворачивает ошибки `zbus::Builder::build`, `OpenSession`, `get_default_collection`, `ensure_unlocked` и `create_item` в один `ErrorKind::Other`, поэтому нельзя полностью исключить редкий сбой на этапе `connect()`.

---

## 3. Достаточность данных и минимальные безопасные диагностические проверки

- **Данных недостаточно для вывода о первопричине:** `service_error()` (`crates/bratsk-app/src/secrets/linux.rs:15-30`) корректно не выводит сырые ответы D-Bus, но при этом не фиксируются безопасные метаданные (этап отказа внутри `set()`, вариант `secret_service::Error`, имя D-Bus ошибки), а `kwallet_session.py` не записывает состояние демона `kwalletd5` до его принудительной остановки.
- **Минимальные безопасные проверки (без вывода секретов, паролей, ключей и тел D-Bus сообщений):**
  1. **Безопасная классификация этапа и типа ошибки в тестовой диагностике (`credentials_linux.rs`):** при сбое `store.set` выводить только: этап (`bus_connect` / `open_session_dh` / `default_collection` / `ensure_unlocked` / `create_item`), дискриминант `secret_service::Error` (`Zbus`/`Crypto`/`Parse`/`Locked`/`Prompt`/`NoResult`), и для `zbus::Error::MethodError(name, ..)` — только D-Bus `ErrorName` (без тела сообщения и аргументов).
  2. **Статус `kwalletd5` и `RUST_BACKTRACE=1` (`test-kwallet.yml`, `kwallet_session.py`):**
     - добавить `RUST_BACKTRACE: 1` в `env` шага в `.github/workflows/test-kwallet.yml`;
     - в `scripts/tests/kwallet_session.py:208-211` до `daemon.terminate()` выводить `daemon.poll()`, наличие владельца `org.freedesktop.secrets` и флаг `unlocked()`;
     - при диагностическом запуске писать только заголовки D-Bus ошибок (`type='error'`, поля `sender`/`error_name`, без payload) либо `QT_LOGGING_RULES="kf.wallet.kwalletd.warning=true"`.
  3. **Воспроизводящий стресс-цикл записи на KWallet 5:** в изолированном контейнере `ubuntu:24.04` с `kwalletd5` выполнить 500–1000 итераций `SecretService::connect(EncryptionType::Dh)` + `create_item` (с фиксированной тестовой заглушкой, без секретов), фиксируя частоту сбоев, этап, вариант ошибки, D-Bus `ErrorName` и факт ведущего нуля/длины публичных ключей (без вывода самих ключей).

---

## 4. Оставшиеся риски, приоритеты и итоговый вердикт

### Замечания и риски
1. **`P2` (вне diff PR #38, для отдельной задачи) · Плавающий отказ `kwallet / KWallet 5 persistence and locking` на `store.set()` и нехватка диагностики.**
   - **Файлы и строки:** `crates/bratsk-app/src/secrets/linux.rs:15-30, 68-76`, `crates/bratsk-app/tests/credentials_linux.rs:30, 36, 68-78`, `scripts/tests/kwallet_session.py:208-213`, `.github/workflows/test-kwallet.yml:41-50`.
   - **Сценарий:** периодический отказ `store.set()` с `ErrorKind::Other` за `0.15–0.19s` (2 из 8 прогонов KWallet 5 на PR #38) без данных о точном этапе и варианте ошибки.
2. **`P3` (в PR #38) · Узкое окно гонки раннего `INT`/`TERM` и устаревший список `descendants` в `stop_test()`.**
   - **Файлы и строки:** `.github/workflows/release-linux.yml:185-228` (`197, 201, 212-214`), `crates/bratsk-platform/tests/release_workflow_cleanup.rs:40-46, 328-339`.
   - **Сценарий:** `descendants` собирается один раз до `kill -TERM "$pid"` (`197, 201`). `setsid --fork --wait` при `SIGTERM` завершается немедленно, не пересылая сигнал дочернему процессу: если `fork()` произошёл строго между `197` и `201` до записи `$sidfile`, потомок не попадёт в `descendants`. Кроме того, `kill -KILL "${descendants[@]}"` (`213`) после ожидания до 2 с использует неперепроверенный список PID. Тест `FAKE_SETSID_SH` подменяет `setsid` и не воспроизводит гонку реального `setsid --fork`.
3. **`P3` (в PR #38) · Незначительные шероховатости в `release-linux.yml` и тестовой обвязке.**
   - **Файлы и строки:** `.github/workflows/release-linux.yml:152, 159, 202, 268-273` (целочисленный `$SECONDS` даёт для `+1` реальное окно `0..1s`, `leftover_pids` дублирует `session_pids` без фильтра `X`), `crates/bratsk-platform/tests/support/mod.rs:275-309, 561-603` (остаточное 20ms-окно до `snapshot_recorded` перед `try_wait`, непокрытая ветка `try_wait` `Err`, потоки чтения при `status.success()` с незакрытой трубой не `join`-ятся после `kill_recorded`), `crates/bratsk-platform/tests/release_workflow_cleanup.rs:368-370` (`early_sid = Some(step_sid)` дублирует `step_session`), `crates/bratsk-platform/tests/group_cleanup.rs:255, 500-512` (при панике `try_wait` в `drive_worker` не очищается `escape.pids`).

### Итоговый вердикт
- **По коду PR #38 (`7d88da80`): Approve (блокирующих замечаний нет).** Замечания прошлого ревью закрыты, очистка при `INT`/`TERM` и ранней инициализации, сохранение кода выхода и частичного вывода при незакрытых каналах реализованы корректно и покрыты тестами; оставшиеся пункты в diff — неблокирующие `P3`.
- **По статусу CI:** сбой `kwallet / KWallet 5 persistence and locking` (`job/162528359686`) **не вызван изменениями PR #38**, но представляет собой повторяющийся плавающий отказ KWallet 5 с недоказанной пока первопричиной. Для слияния PR #38 достаточно перезапустить упавший CI job, а диагностику и исправление KWallet 5 вынести в отдельную задачу с безопасными проверками из раздела 3.
