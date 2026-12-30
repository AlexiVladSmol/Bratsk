# Ревью PR #89 (Issue #55) — Унифицировать значения `listen` и `bypass` по умолчанию

- **Модель рецензента:** Gemini Helium
- **Ветка:** `feature/55-shared-defaults` → `main`
- **Базовый SHA:** `e69115751605b69e86043cfdd0ba6c46bc229e42`
- **Проверенный SHA:** `d0d9fd24dfa4463fffe4bbb3656564a60a37e28c` *(сверено)*
- **Изменённые файлы:** `crates/bratsk-app/src/settings.rs`, `crates/bratsk-app/tests/defaults.rs`, `crates/bratsk-core/src/config.rs`, `crates/bratsk-core/src/lib.rs`, `crates/bratsk-core/tests/defaults.rs`
- **Вердикт:** `APPROVE` *(по коду; перед слиянием проверить/перезапустить упавший `kwallet / KWallet 5`)*

## Блокеры

По коду отсутствуют. В CI завершилась ошибкой только `kwallet / KWallet 5 persistence and locking` (PR не затрагивает KWallet).

## Проверка изменений

- **Единый источник значений по умолчанию (`crates/bratsk-core/src/config.rs:125-137`, `crates/bratsk-core/src/lib.rs:19`):** `default_listen()` и `default_bypass()` сделаны публичными с doc-комментариями и реэкспортированы из корня `bratsk-core`. Сами значения не изменились (`127.0.0.1:18080`, на Linux `localhost;127.0.0.0/8;::1`, на остальных ОС `<local>;localhost;127.*;[::1]`).
- **Удаление дублирования (`crates/bratsk-app/src/settings.rs:15`):** локальные копии `default_listen()` и `default_bypass()` удалены и заменены импортом `bratsk_core::config::{default_bypass, default_listen}`. Поиск по `crates/` не нашёл других реализаций `fn default_listen` / `fn default_bypass`.
- **Регрессионные тесты (`crates/bratsk-core/tests/defaults.rs` — 6 тестов, `crates/bratsk-app/tests/defaults.rs` — 8 тестов):** проверяют совпадение дефолтов CLI и GUI, отсутствие файла настроек, старые конфигурации без полей, частичные переопределения, явный пустой `bypass = ""`, отказ при отсутствии `[listen]` и round-trip сохранения/перезагрузки `Settings`.

## Замечания

По коду замечаний нет.

## Статус CI для `d0d9fd24df`

- Успешно (8/9):
  - `Linux — тесты и clippy` (`check-run/162844223492`)
  - `Windows — тесты, clippy, сборка` (`check-run/162844224049`)
  - `Linux — сквозной тест (Squid, Dante, stunnel)` (`check-run/162844223832`)
  - `Linux — GNOME system proxy and recovery` (`check-run/162844223977`)
  - `Linux — Secret Service persistence` (`check-run/162844224078`)
  - `kde-proxy / KDE 5 proxy and recovery` (`check-run/162844224380`)
  - `kde-proxy / KDE 6 proxy and recovery` (`check-run/162844223987`)
  - `kwallet / KWallet 6 persistence and locking` (`check-run/162844223885`)
- Ошибка (1/9):
  - `kwallet / KWallet 5 persistence and locking` (`check-run/162844224363`, exit code 1)
  - *PR #89 не затрагивает KWallet; похоже на периодический сбой, рекомендуется проверить/перезапустить перед слиянием.*

## Пределы проверки

- Статический анализ полного diff `main..d0d9fd24df`, обоих новых тестовых файлов, поиска дублей по `crates/` и статусов/аннотаций check-runs через GitHub API.
- Локальная сборка и прогон тестов не выполнялись.
