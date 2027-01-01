# Ревью PR #107 — `GUI: постоянные ошибки и повтор восстановления` (#78)

- **Репозиторий:** `AlexiVladSmol/Bratsk`
- **Base / Head:** `main` (`bfbe4cc`, сейчас `main` на `098fa74` с вмерженным #106) ← `d8af7af` (8 коммитов: `deedda9`, `b4bbbce`, `68f288c`, `4e74295`, `b2c5044`, `cd70e64`, `9803f6f`, `d8af7af`)
- **Статус PR:** open, draft; `git merge-tree` против текущего `origin/main` (`098fa74`) — **0 конфликтов**
- **CI:** 24 check-runs — **23 `success`**, 1 `skipped` (`publish`), 0 `failure`, 0 `pending`
- **Изменённые файлы (8, `+3139/-255`):** `crates/bratsk-app/src/engine.rs`, `crates/bratsk-app/src/lib.rs`, `crates/bratsk-app/tests/recovery_retry.rs`, `crates/bratsk-core/src/config.rs`, `crates/bratsk-core/src/lib.rs`, `crates/bratsk-gui/src/app.rs`, `crates/bratsk-gui/src/main.rs`, `crates/bratsk-platform/src/journal.rs`
- **Вердикт:** **CHANGES_REQUESTED** (3 конкретных P2 по потере постоянной ошибки, неполной маскировке на старте и TOCTOU-гонке `start`/`retry`, плюс 2 необязательных P3)

## Что проверено и выполнено хорошо

- **Маскирование секретов (основной контур):** `credential_redaction_secrets` + `redact_secrets_in_text` заменяют значения от длинных к коротким (не разрезая `user:pass` и `Basic`-токены); движок хранит секреты всех профилей и несохранённой формы и повторно очищает `Status::Failed`, `RecoveryEvent` и `recovery.failure` при обновлении. В UI редактируются отображение в `top_bar`, `form_error`, `log_panel`, копирование в буфер (`Скопировать` копирует уже `display`), экспорт журнала и входящие строки `log_lines` в `poll()`.
- **Журнал изменений (`journal.rs`):** `SystemChanges::begin_with_redactor` маскирует тексты ошибок во всех `warn!`/`info!` и в `Drop`.
- **Повтор отката:** отдельный поток `bratsk-recover`, защита от двойного запуска (`retry_running`), таймаут `RECOVERY_RETRY_TIMEOUT` (5 с) с сохранением `retry_running = true` до реального завершения потока, блокировка кнопки «Старт» и «Повторить откат» во время выполнения.
- **Тесты:** покрыты утечки секретов во всех вариантах `Status` и `RecoveryEvent`, копирование и экспорт журнала, регрессии повтора отката и таймаута.

## Замечания

### P2 (исправить до мержа)

1. **Обычное уведомление молча затирает постоянную ошибку (`crates/bratsk-gui/src/app.rs:648-653, 668, 1026-1030`):**
   - `notify()` безусловно перезаписывает единственный слот `self.notice`. Если активна ошибка (`is_error == true`), любое информационное сообщение (`is_error == false` — копирование адреса, сохранение журнала, переключение с несохранёнными изменениями, разбор URI) заменяет её и через 8 секунд исчезает из `poll()` без ручного закрытия.
   - Аналогично в `process_recovery_events()` ветка `RecoveryEvent::Recovered` сбрасывает `self.notice = None`, даже если в этот момент отображалась другая ошибка (например, сбой сохранения настроек).
   - Предложение: хранить постоянную ошибку отдельно от временного информационного уведомления (либо не позволять `is_error == false` перезаписывать активную ошибку и сбрасывать в `Recovered` только ошибку восстановления).

2. **Пропущена маскировка `r.undone` и `Err(e)` при стартовом отчёте (`crates/bratsk-gui/src/main.rs:524-535`):**
   - В ветке `Ok(Some(r)) if r.is_clean()` строка `r.undone.join("; ")` (строка 527), в ветке `Ok(Some(r))` само поле `r.undone` (строка 532) и в ветке `Err(e)` ошибка журнала (строка 535) пишутся в лог без `engine.redact_text(...)` — при том, что `r.failed` уже маскируется, а `engine.rs` и `app.rs` редактируют и `undone`, и `JournalError`.
   - Предложение: пропустить `r.undone` и `e.to_string()` через `engine.redact_text(...)`.

3. **TOCTOU-гонка между `start_recovery_retry()` и `start_with_policy()` (`crates/bratsk-app/src/engine.rs:412-436, 473-482`):**
   - `start_recovery_retry` проверяет `state`, отпускает мьютекс `state`, затем берёт `recovery` и ставит `retry_running = true`.
   - `start_with_policy` проверяет `recovery.retry_running`, отпускает `recovery`, затем берёт `state` и запускает движок.
   - При одновременном вызове оба проходят проверки и стартуют параллельно (блокировка файла журнала не даст повредить данные, но даст неожиданный `AlreadyRunning`).
   - Предложение: удерживать оба мьютекса в едином порядке (`state` → `recovery`) в обоих методах (в `update_redacted_state` и `apply_recovery_retry_result` эти замки не вкладываются, поэтому deadlock невозможен).

### P3 (необязательные)

4. **`sync_redaction_to_engine()` на каждом кадре (`crates/bratsk-gui/src/app.rs`):** вызывается из `top_bar`, `log_panel`, `update`, `poll`, `notify` и каждый раз пересчитывает `base64`-токены, клонирует и сортирует список секретов всех профилей и перепроверяет `Status::Failed` и очередь событий. Имеет смысл обновлять список только при изменении профилей или учётных данных формы.
5. **Короткие учётные данные (`crates/bratsk-core/src/config.rs:42-71`):** поведение унаследовано от прежнего `redact_secrets` — при логине/пароле длиной 1–2 символа замена на `***` исказит обычный текст сообщений.
