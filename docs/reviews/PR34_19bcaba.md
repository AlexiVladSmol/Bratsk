# Ревью PR #34 — совместная проверка #27–32 с исправлениями CI из #33

- **Модель рецензента:** Gemini Helium
- **Ветка:** `fix/9-14-wave1-validation` → `fix/1-2-ci-validation` *(проверочная ветка, не сливать в промежуточную ветку)*
- **Базовый SHA:** `bd7f1761a3771073403b5eb492f8326562568864`
- **Проверенный SHA:** `19bcaba40b8fdc97932a05b6e47f5180c2206ae9`
- **Включённые PR:** #27 (`66b44c5`), #28 (`7661609`), #29 (`a6e5957`), #30 (`f44e65f`), #31 (`71c2e9f`), #32 (`d5b8f68`)
- **Вердикт:** `APPROVE` *(с неблокирующими замечаниями)*

## Блокеры

Отсутствуют.

## Замечания

1. **`P2` · `RecoveryApp::execute` не сверяет изменение вторичного флага относительно экрана подтверждения.**
   - **Место:** `crates/bratsk-gui/src/main.rs:154-179, 305-368`
   - **Сценарий поломки:** перед запуском действия `execute()` обновляет `flags` (`main.rs:158`), но отменяет операцию только при пропаже *первичного* файла (`RecoverPending && !flags.marker` или `RestoreBackup && !flags.backup`). Если после показа экрана подтверждения (`confirm_ui`) файл состояния изменился извне:
     - пользователь подтвердил `RecoverPending` с текстом «Настройки будут восстановлены из резервной копии» (`main.rs:313`), а `.bak` был удалён → `Settings::recover_pending` молча сбросит настройки к значениям по умолчанию (и наоборот: если `.bak` появился, восстановит из него вместо сброса);
     - пользователь подтвердил `RestoreBackup` без предупреждения об удалении паролей (`main.rs:352`), а `.pending` появился извне → `Settings::restore_backup` удалит затронутые пароли без повторного подтверждения.
   - **Влияние:** фактический эффект подтверждённого действия может отличаться от того, что пользователь увидел и подтвердил на экране `confirm_ui`.
   - **Ожидаемое исправление:** сохранить `previous = self.cached_flags(ctx)` до вызова `self.refresh_flags(ctx)`; если `flags.backup != previous.backup` (для `RecoverPending`) или `flags.marker != previous.marker` (для `RestoreBackup`), обновить кэш, не выполнять операцию и вывести сообщение с просьбой подтвердить действие заново. Дополнительно при желании можно добавить кнопку «Обновить» для ручного перечитывания флагов.

2. **`P3` · Дублирующаяся проверка `self.shutdown.close_requested()` в `external_consent_modal`.**
   - **Место:** `crates/bratsk-gui/src/app.rs:480-490`
   - **Сценарий поломки:** в ветке `Some(true)` после разрешения конфликта слияния #30 и #32 осталась недостижимая повторная ветка `else if self.shutdown.close_requested()` (строка 489 повторяет строку 480). Функционального дефекта нет, ветка мёртвая.
   - **Ожидаемое исправление:** удалить строки 489–490.

3. **`P3` · `SessionShutdownHook` остаётся `Send + Sync`, несмотря на контракт потока-владельца Win32.**
   - **Место:** `crates/bratsk-platform/src/emergency/window.rs:64-66` (использование в `crates/bratsk-gui/src/main.rs:565-569, 608`)
   - **Сценарий поломки:** текущая точка вызова безопасна (слот освобождается в главном UI-потоке после возврата `eframe::run_native`, а `WM_NCDESTROY` снимает подкласс ещё в UI-потоке). Однако единственное поле `hwnd: usize` позволяет типу автоматически реализовывать `Send + Sync`, поэтому будущий код может случайно переместить и сбросить хранитель из другого потока до уничтожения окна.
   - **Ожидаемое исправление:** при развитии модуля проверять `GetCurrentThreadId()` в `Drop` либо не полагаться на `Send` для `SessionShutdownHook` вне текущего паттерна удержания в `main`.

## Проверка запрошенных пунктов

1. **Единый `ShutdownController` в `RecoveryApp` и `BratskApp` — OK.**
   - `RecoveryApp` принимает общие `Arc<Engine>` и `Arc<app::ShutdownController>`, вызывает `shutdown.attach(&cc.egui_ctx)` (`crates/bratsk-gui/src/main.rs:115`), закрывает окно при `close_requested()` (`main.rs:430-432`) и вызывает `self.shutdown.stop_and_wait()` в `on_exit` (`main.rs:453`).
   - `BratskApp` использует тот же контроллер с `close_sent` (`crates/bratsk-gui/src/app.rs:1113-1118`) и `stop_and_wait()` в `on_exit` (`app.rs:1148-1151`), а `main()` страхуется общим `ExitState` под одним `Mutex` (`main.rs:605, 610`, `app.rs:78-97`).
2. **Запрет запуска через окно внешнего доступа при закрытии — OK.**
   - Проверка `!self.shutdown.close_requested()` присутствует в `can_start` (`app.rs:573-577`), `request_start()` (`app.rs:393-397, 411-414`), `external_consent_modal()` (`app.rs:422-426, 478-493`) и `BratskApp::ui()` (`app.rs:1113-1116`).
   - При узкой гонке между проверкой на UI-потоке и входом в `engine.start()` следующий кадр остановит движок, а `on_exit` выполнит откат для нового `session_generation` (`app.rs:143-147`).
3. **Независимая регистрация сигналов Unix — OK.**
   - `watch_shutdown_signals_with` (`main.rs:1769-1824`) регистрирует `SIGINT` и `SIGTERM` независимо как `Option<Signal>`, выходит только если недоступны оба и сбрасывает закрытый поток в `None`, исключая busy loop в `tokio::select!`.
4. **Контракт потока Win32 — OK.**
   - Подробно зафиксирован в `crates/bratsk-platform/src/emergency/window.rs:54-63`; фактический `Drop` в `main.rs:608` выполняется после возврата `eframe::run_native` в главном потоке.
5. **Кэш признаков восстановления — OK (см. замечание #1).**
   - `cached_flags` (`main.rs:136-146`) хранит снимок в `ctx.data` и убирает обращения к ФС на каждом кадре; `execute()` перечитывает флаги до и после действия (`main.rs:158, 181`).
6. **Пропуск чтения неизменённых профилей при внешних изменениях и откате — OK.**
   - `save_with` (`crates/bratsk-app/src/settings.rs:1265-1303`) проверяет `self.secret_baseline.matches(key, want.as_deref())` по каждому ключу отдельно; удалённые (`removed_keys`), неизвестные, изменившиеся и ручные (`settings.rs:923-925`) ключи всегда перечитываются из хранилища.
   - Внешние обновления неизменённых профилей не читаются и не затираются; откат изменённого профиля восстанавливает фактически прочитанное `current` (`settings.rs:1284, 1295`).
   - `self.secret_baseline.replace_from(&desired)` (`settings.rs:1486`) выполняется только после записи файла, удалений и снятия `.pending`. `Clone` (`settings.rs:162-167`) делает глубокую копию `entries`, `Debug` (`settings.rs:169-173`) выводит только количество записей, открытые пароли в `SecretBaseline` не хранятся.
7. **Разрешение конфликтов GUI и сохранность тестовых сценариев — OK.**
   - `crates/bratsk-gui/src/app.rs`: 0 потерь относительно `d5b8f68` и `f44e65f` (+19 функций, включая `confirming_external_consent_after_close_request_does_not_start`).
   - `crates/bratsk-gui/src/main.rs`: 0 потерь относительно `f44e65f`; относительно `71c2e9f` адаптированы только сигнатуры вспомогательных `test_engine` и `recovery_app` под общие `Arc<Engine>`/`Arc<ShutdownController>` (+36 функций, включая `both_signal_registrations_failed_returns_without_hang_or_panic` и `child_sigint_registration_failure_handles_sigterm`).
   - `crates/bratsk-app/src/engine.rs`: 0 потерь относительно `d5b8f68` и `f44e65f`.
   - `crates/bratsk-app/tests/secret_store_skips.rs` и `crates/bratsk-app/tests/settings_durability.rs`: 0 потерь относительно `71c2e9f`.

## Что сделано хорошо

- Совместная проверка #27–#32 прошла все **9/9** задач GitHub Actions, включая сквозной тест `Squid/Dante/stunnel`.
- Поключевое сравнение `SecretBaseline` безопасно сочетает пропуск лишних чтений с сохранением внешних изменений и корректным откатом по фактическому значению из хранилища.
- Аккуратное объединение жизненного цикла `RecoveryApp` и `BratskApp` вокруг общего `ShutdownController`, независимая обработка `SIGINT`/`SIGTERM` с защитой от busy loop и строгий запрет запуска через окно внешнего доступа при закрытии.

## Статус CI для `19bcaba4`

- Успешно (9/9):
  - `Windows — тесты, clippy, сборка` (`check-run/162327080107`)
  - `Linux — тесты и clippy` (`check-run/162327080036`)
  - `Linux — сквозной тест (Squid, Dante, stunnel)` (`check-run/162327080098`)
  - `Linux — GNOME system proxy and recovery` (`check-run/162327080591`)
  - `Linux — Secret Service persistence` (`check-run/162327079728`)
  - `kde-proxy / KDE 5 proxy and recovery` (`check-run/162327080249`)
  - `kde-proxy / KDE 6 proxy and recovery` (`check-run/162327080356`)
  - `kwallet / KWallet 5 persistence and locking` (`check-run/162327080413`)
  - `kwallet / KWallet 6 persistence and locking` (`check-run/162327080083`)

## Пределы проверки

- Статический анализ исходного кода и diff по `19bcaba40b8fdc97932a05b6e47f5180c2206ae9`, сравнение наборов функций и тестов с родительскими ветками (`d5b8f68`, `f44e65f`, `71c2e9f`), статусы check-runs получены через GitHub API.
- Локальный запуск `cargo test` и реальный выход из сеанса Windows не выполнялись.
