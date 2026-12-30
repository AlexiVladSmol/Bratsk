# Ревью PR #97 — `GUI: выбор CA-файла и предупреждение WPAD` (#77)

- **Статус PR:** `open`, `DRAFT`, `mergeable: true`, `mergeable_state: clean`
- **Целевая ветка:** `main` (`0761dd3e461b04ad003af65e9c54f26542f1dd3b` / `0761dd3`; `merge-base` совпадает с `origin/main`, **0 конфликтов**)
- **Проверенный HEAD:** `2ef98ac010829f075aae1074a788cf537acd8317` (`2ef98ac`)
- **Новые коммиты после `c367e06` (2):**
  - `9ec8985` — `docs(reviews): add review of PR #97 at c367e06 [skip ci]`
  - `2ef98ac` — `Merge main into feature/77-ca-wpad` (родители: `9ec8985`, `0761dd3`)
- **Изменённые файлы относительно `origin/main` (5, +843/-7):** `Cargo.lock` (+36/-0), `crates/bratsk-gui/Cargo.toml` (+1/-0), `crates/bratsk-gui/src/app.rs` (+389/-6), `crates/bratsk-gui/src/form.rs` (+373/-1), `docs/reviews/PR97_c367e06.md` (+44/-0)
- **Вердикт:** `APPROVE`

## Блокеры

Отсутствуют.

## Проверка изменений относительно `c367e06`

- `git diff c367e06..2ef98ac` по всем 4 файлам кода и зависимостей (`Cargo.lock`, `crates/bratsk-gui/Cargo.toml`, `crates/bratsk-gui/src/app.rs`, `crates/bratsk-gui/src/form.rs`) пуст (`0` байт).
- Итоговый патч `origin/main..2ef98ac` по этим 4 файлам побайтово идентичен ранее одобренному `37308a7..c367e06` (`37144` байта); сам `origin/main` (включая влитые PR #46, #95 и #96) эти файлы не затрагивал.
- Слияние `2ef98ac` принесло только актуальный `main` и архивное ревью `PR97_c367e06.md` `[skip ci]`.

## Актуальные замечания (P3, не блокеры) и пересечения

1. **`WPAD_WARNING` (`crates/bratsk-gui/src/app.rs:45, 760`):** формулировка описывает поведение Windows, но показывается во всех ОС в режиме `SystemProxy`.
2. **Семантический конфликт с открытым PR #99 (`85e5cc7`):** `git merge-tree` даёт `0` текстовых конфликтов, но PR #97 использует `YELLOW` (`crates/bratsk-gui/src/app.rs:760`), тогда как PR #99 полностью удаляет `YELLOW` в пользу `palette.warning` (`16` вхождений). После слияния обоих понадобится заменить `YELLOW` на `palette.warning`.
3. **Текстовые конфликты с открытым PR #98 (`0cc5c43`):** `3` конфликта (`crates/bratsk-gui/src/app.rs` — 1, `crates/bratsk-gui/src/form.rs` — 2).

## Статус CI (`2ef98ac010829f075aae1074a788cf537acd8317`)

- **24 check-runs:** **23 `success`**, **1 `skipped`** (`publish`), **0 `failure`**, **0 `pending`**.

## Метод проверки

- Повторный статический разбор: сверка коммитов и diff `c367e06..2ef98ac`, побайтовая сверка патча `origin/main..2ef98ac` с `37308a7..c367e06`, `git merge-tree` против `origin/main` (`0761dd3`), PR #98 (`0cc5c43`) и PR #99 (`85e5cc7`), проверка метаданных PR и check-runs через GitHub REST API. Код репозитория не изменялся, тесты локально не запускались.
