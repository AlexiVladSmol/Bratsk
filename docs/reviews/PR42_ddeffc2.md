# Повторное ревью PR #42 (Issue #15) — Linux: изоляция настроек и журнала пользователя

- **Модель рецензента:** Gemini Helium
- **Ветка:** `fix/15-user-isolation` → `main`
- **Диапазон повторного ревью:** `0547773849` → `ddeffc2006` *(код от `3adf0aafcc`)*
- **Проверенный SHA:** `ddeffc20061389ab07b99fe08ae2820cbade3329` *(сверено)*
- **Предыдущее ревью:** `PR42_0547773.md`
- **Изменённые файлы в доработке:** `crates/bratsk-platform/src/lib.rs`, `crates/bratsk-platform/tests/private_fs_hardening.rs`
- **Вердикт:** `APPROVE`

## Блокеры

Отсутствуют.

## Статус замечаний из `PR42_0547773.md`

1. **`P3` · Закрыто** — `create_file()` больше не усекает файл до проверки владельца и типа.
   - `crates/bratsk-platform/src/lib.rs:313-316`: `open_secure(path, false, true, true, false)` вызывается с `truncate = false`, далее выполняется `validate_open_file(&file, path)?`, `file.set_permissions(0o600)?` и только после этого `file.set_len(0)?`.
   - Покрыто тестами `create_file_truncates_existing_owned_file_and_tightens_mode`, `create_file_does_not_truncate_before_validation` и `create_file_rejects_owned_read_only_file_without_truncation` в `crates/bratsk-platform/tests/private_fs_hardening.rs`.

2. **`P3` · Закрыто** — `tighten_file()` открывает файл только на чтение.
   - `crates/bratsk-platform/src/lib.rs:378`: `open_secure(path, true, false, false, false)` (`O_RDONLY | O_NOFOLLOW | O_NONBLOCK`) позволяет вызывать `fchmod` на собственных файлах `0o400`/`0o444` и не даёт сырой `ENXIO` на FIFO без читателя (возвращается `ErrorKind::InvalidInput`).
   - Покрыто тестами `tighten_file_tightens_owned_read_only_files`, обновлённым `fifo_does_not_block_private_fs_operations` и гонкой `tighten_file_fifo_swap_does_not_expose_raw_enxio`.

3. **`P3` *(ограничение)* · Без изменений** — Резервный путь `temp_dir()/bratsk-{uid}-{kind}` (`crates/bratsk-platform/src/lib.rs:443-453`) используется только при одновременном отсутствии `HOME`, `XDG_*` и валидного `XDG_RUNTIME_DIR` (fail-closed, без утечки данных).

## Новые замечания

Не обнаружены.

## Статус CI для `ddeffc2006`

- Успешно (9/9):
  - `Linux — тесты и clippy` (`check-run/162636662214`)
  - `Windows — тесты, clippy, сборка` (`check-run/162636662302`)
  - `Linux — сквозной тест (Squid, Dante, stunnel)` (`check-run/162636662438`)
  - `Linux — GNOME system proxy and recovery` (`check-run/162636662327`)
  - `Linux — Secret Service persistence` (`check-run/162636662319`)
  - `kde-proxy / KDE 5 proxy and recovery` (`check-run/162636662779`)
  - `kde-proxy / KDE 6 proxy and recovery` (`check-run/162636662608`)
  - `kwallet / KWallet 5 persistence and locking` (`check-run/162636662705`)
  - `kwallet / KWallet 6 persistence and locking` (`check-run/162636662452`)

## Пределы проверки

- Статический анализ полного diff `3adf0aa..ddeffc2006` (`crates/bratsk-platform/src/lib.rs` и добавленных/изменённых проверок в `crates/bratsk-platform/tests/private_fs_hardening.rs`) и статусов check-runs через GitHub API.
- Локальная сборка и прогон тестов не выполнялись.
