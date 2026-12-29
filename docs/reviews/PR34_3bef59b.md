# Повторное ревью PR #34 (`19bcaba...3bef59b`) — совместная проверка #27–32 с исправлениями CI из #33

- **Модель рецензента:** Gemini Helium
- **Ветка:** `fix/9-14-wave1-validation` → `fix/1-2-ci-validation` *(проверочная ветка, не сливать в промежуточную ветку)*
- **Базовый SHA:** `bd7f1761a3771073403b5eb492f8326562568864`
- **Проверенный SHA:** `3bef59bbb67af16d99b541d1de947f793fb7c13d`
- **Предыдущее ревью:** `docs/reviews/PR34_19bcaba.md` (`19bcaba40b8fdc97932a05b6e47f5180c2206ae9`)
- **Вердикт:** `APPROVE` *(все 3 замечания закрыты; ожидается завершение оставшихся проверок CI)*

## Проверка замечаний из `PR34_19bcaba.md`

1. **`P2` · Изменение `.bak` или `.pending` после экрана подтверждения — закрыто.**
   - **Место:** `crates/bratsk-gui/src/main.rs:154-182`
   - **Реализация:** до `self.refresh_flags(ctx)` сохраняется `previous = self.cached_flags(ctx)`. После проверки отсутствия первичного файла (`RecoverPending && !flags.marker`, `RestoreBackup && !flags.backup`) условие `if flags != previous` обновляет кэш, сбрасывает `self.confirm`, не изменяет файлы и пароли и просит пользователя подтвердить действие заново (работает для `RecoverPending`, `RestoreBackup` и `Reset`).
   - **Тесты:** добавлены 4 целевых теста:
     - `recover_pending_refuses_when_backup_disappears_after_confirmation_then_resets_only_after_new_confirmation`
     - `recover_pending_refuses_when_backup_appears_after_confirmation_then_restores_only_after_new_confirmation`
     - `restore_backup_refuses_when_pending_appears_after_confirmation_and_remove_marker_only_after_new_confirmation`
     - `restore_backup_refuses_when_pending_disappears_after_confirmation_and_restores_only_after_new_confirmation`

2. **`P3` · Дублирующаяся проверка `self.shutdown.close_requested()` в `external_consent_modal` — закрыто.**
   - **Место:** `crates/bratsk-gui/src/app.rs:478-492`
   - **Реализация:** удалена только недостижимая повторная ветка. Основная проверка `if self.shutdown.close_requested()` (строка 480) осталась первой в ветке `Some(true)` и по-прежнему запрещает `self.engine.start_with_external_access(&self.settings)` при завершении работы.

3. **`P3` · Привязка `SessionShutdownHook` к UI-потоку и запрет `Send`/`Sync` — закрыто.**
   - **Место:** `crates/bratsk-platform/src/emergency/window.rs:64-72, 126, 252-274`, `crates/bratsk-gui/src/main.rs:572-619`
   - **Реализация:** в `SessionShutdownHook` добавлено поле `_owner_thread_only: PhantomData<*const ()>`, делающее тип `!Send` и `!Sync`. Слот в `main.rs` переведён с `Arc<Mutex<...>>` на `Rc<RefCell<...>>`, что закрепляет хранитель за главным UI-потоком на уровне типов.
   - **Compile-time проверки:** добавлены две раздельные проверки (`AmbiguousIfSend` и `AmbiguousIfSync`). Так как модуль `window` подключён под `#[cfg(windows)]` (`crates/bratsk-platform/src/emergency.rs:16-17`), их реальная компиляция подтверждается задачей `Windows — тесты, clippy, сборка`.

## Блокеры и новые замечания

Не обнаружены.

## Статус CI для `3bef59bb` (на момент сохранения)

- Успешно (6/9):
  - `Linux — сквозной тест (Squid, Dante, stunnel)` (`check-run/162348111848`)
  - `Linux — GNOME system proxy and recovery` (`check-run/162348111831`)
  - `Linux — Secret Service persistence` (`check-run/162348111793`)
  - `kde-proxy / KDE 5 proxy and recovery` (`check-run/162348112072`)
  - `kde-proxy / KDE 6 proxy and recovery` (`check-run/162348111806`)
  - `kwallet / KWallet 6 persistence and locking` (`check-run/162348111640`)
- В процессе (3/9):
  - `Windows — тесты, clippy, сборка` (`check-run/162348111755`)
  - `Linux — тесты и clippy` (`check-run/162348111918`)
  - `kwallet / KWallet 5 persistence and locking` (`check-run/162348111861`)

## Что сделано хорошо

- Минимальный, точный diff по всем трём замечаниям без побочных изменений.
- Защита экрана подтверждения `RecoveryApp` покрыта четырьмя сценариями на появление и исчезновение `.bak`/`.pending` с проверкой неизменности файлов и секретов до нового подтверждения.
- Контракт потока-владельца Win32 переведён с документации на проверку компилятором (`PhantomData<*const ()>`, `Rc<RefCell<...>>`, compile-time тесты `!Send`/`!Sync`).

## Пределы проверки

- Проверен полный diff `19bcaba40b8fdc97932a05b6e47f5180c2206ae9..3bef59bbb67af16d99b541d1de947f793fb7c13d` по `app.rs`, `main.rs` и `emergency/window.rs`, статусы check-runs получены через GitHub API.
- Локальный запуск `cargo test` и реальный выход из сеанса Windows не выполнялись; итоговый прогон Windows CI (`check-run/162348111755`) на момент сохранения ещё выполняется.
