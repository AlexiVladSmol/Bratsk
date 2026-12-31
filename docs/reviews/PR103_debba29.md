# Ревью PR #103 — `Профили: импорт и экспорт без паролей` (#69)

- **Статус PR:** `open`, `DRAFT`, `mergeable: true`, `mergeable_state: clean`
- **Целевая ветка:** `main` (`96b770c610ea777731699d58861c884fd204fc9a` / `96b770c`, **0 конфликтов**)
- **Проверенный HEAD:** `debba292e313dcb13129adac8be037214db9e254` (`debba29`)
- **Коммиты в PR (2):**
  - `969248d` — `feat(profiles): импорт и экспорт профилей без паролей (#69)`
  - `debba29` — `test(profiles): проверить импорт и экспорт без паролей (#69)`
- **Изменённые файлы (10, +1730/-12):** `Cargo.lock`, `crates/bratsk-app/src/settings.rs`, `crates/bratsk-app/tests/profile_transfer.rs`, `crates/bratsk-cli/Cargo.toml`, `crates/bratsk-cli/src/main.rs`, `crates/bratsk-cli/tests/profile_transfer.rs`, `crates/bratsk-core/src/config.rs`, `crates/bratsk-core/src/lib.rs`, `crates/bratsk-core/tests/profile_transfer.rs`, `crates/bratsk-gui/src/app.rs`
- **Вердикт:** `CHANGES_REQUESTED`

## Блокеры / требуемые правки

1. **P2 — небезопасная и продублированная атомарная запись в CLI (`crates/bratsk-cli/src/main.rs:125-153`):**
   - `write_config_atomic` создаёт временный файл с предсказуемым именем `.{name}.{pid}.tmp` через `.create(true).truncate(true)` (без `.create_new(true)`, счётчика последовательности и `sync_all()` родительского каталога), хотя в этом же PR в `crates/bratsk-core/src/config.rs:381` уже реализован более безопасный `write_text_atomic`.
   - При наличии существующего файла или симлинка по пути `.{name}.{pid}.tmp` на Unix `OpenOptions::open` перейдёт по нему и перезапишет цель (а обновляемый `bratsk.toml` может содержать существующие пароли).
   - **Рекомендация:** переиспользовать общий безопасный хелпер атомарной записи из `bratsk-core::config` (с `create_new(true)`, счётчиком, `0o600` и `sync_all()` каталога).
2. **P2 — GUI перезаписывает ошибку сохранения уведомлением об успехе (`crates/bratsk-gui/src/app.rs:922-940, 960-976`):**
   - В `import_profiles_from`, если `self.save_settings()` возвращает `false` (остановлено фоновое сохранение), `save_settings()` ставит красное уведомление об ошибке, но `import_profiles_from` всё равно возвращает `Ok(report)`, и `pick_import_profiles` **немедленно перезаписывает** ошибку обычным сообщением «Импортировано профилей: N», хотя изменения не сохранены на диск.
   - **Рекомендация:** учитывать результат `save_settings()` (вернуть ошибку или показать явное предупреждение, что профили добавлены только в память и не сохранены).

## Необязательные замечания (P3)

1. **`crates/bratsk-cli/src/main.rs:183-185`:** при указанном `--output` функция `export_profiles_toml` вызывается дважды (один раз напрямую, второй — внутри `write_profiles_file`).
2. **`crates/bratsk-core/src/config.rs:442`:** `read_profiles_file` читает файл через `fs::read(path)` без ограничения максимального размера.

## Что хорошо сделано

- Экспорт принудительно очищает `password = None` и валидирует список профилей; ошибки TOML маскируют значения в кавычках через `toml_error`/`mask_quoted`.
- При импорте пароли отбрасываются с подсчётом `ignored_passwords`, конфликты имён разрешаются суффиксами ` (2)`, ` (3)`, ….
- В `settings.rs:891` очищается `secret_baseline` для импортированных имён и в `app.rs` снимаются совпавшие имена из `self.removed`, поэтому на следующем сохранении старый пароль для переиспользованного имени удаляется из хранилища безопасно.

## Пересечения с открытыми PR

- **PR #100 (`28f2994`):** 2 текстовых конфликта в `crates/bratsk-gui/src/app.rs`.
- **PR #101 (`0db473f`):** 5 текстовых конфликтов в `crates/bratsk-gui/src/app.rs`.
- **PR #102 (`cfb80cb`):** 0 конфликтов.

## Статус CI (`debba292e313dcb13129adac8be037214db9e254`)

- **24 check-runs:** **23 `success`**, **1 `skipped`** (`publish`), **0 `failure`**, **0 `pending`**.

## Метод проверки

- Статический анализ production-diff `96b770c..debba29` (`config.rs`, `lib.rs`, `settings.rs`, `cli/main.rs`, `cli/Cargo.toml`, `gui/app.rs`), проверка взаимодействия с `save_settings()` и `secret_baseline`, `git merge-tree` против PR #100–#102 и статусы CI через GitHub REST API. Код репозитория не изменялся, тесты локально не запускались.
