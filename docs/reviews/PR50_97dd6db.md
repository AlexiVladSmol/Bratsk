# Повторное ревью PR #50 — Правило очистки временных сборок для агентов

- **Модель рецензента:** Gemini Helium
- **Ветка:** `docs/agent-cleanup-policy` → `main`
- **Диапазон повторного ревью:** `84515f3e51` → `97dd6db20a` *(код от `f961566b67`)*
- **Проверенный SHA:** `97dd6db20a0ac71e3b9aeb944f2b6a8a27f505ae` *(сверено)*
- **Предыдущее ревью:** `PR50_84515f3.md`
- **Изменённые файлы в доработке:** `.opencode/agents/bratsk-code.md`, `.opencode/agents/bratsk-tests.md`, `AGENTS.md`
- **Вердикт:** `APPROVE`

## Блокеры

Отсутствуют.

## Статус замечаний из `PR50_84515f3.md`

1. **`P2` · Закрыто** — Устранена гонка при параллельном старте агентов и защищены активные сеансы «между командами».
   - `AGENTS.md:88-127`: явно ограничены допустимые кандидаты (отдельные временные `target/`/`CARGO_TARGET_DIR` вне зарегистрированных `git worktree`, без `~/.cargo`/`sccache`), запрещено удалять `target/` из `git worktree list --porcelain` и каталоги любых живых/неизвестных сеансов **включая сеансы между командами** (отсутствие `cargo`/открытых файлов не доказывает завершение).
   - Добавлены проверка владения + совокупность признаков завершения (не один `mtime`) и сериализация параллельных очисток общей блокировкой (например, `flock` вне очищаемых каталогов); при занятой блокировке или сомнении очистка пропускается.

2. **`P3` · Закрыто** — Добавлено требование отчитываться об удалениях и убрано дублирование правила.
   - `AGENTS.md:124-126`: требуется перечислить удалённые пути и освобождённый размер либо явно указать отсутствие удалений.
   - `.opencode/agents/bratsk-code.md:17-20` и `.opencode/agents/bratsk-tests.md:14-17`: 7-строчный повтор заменён короткой 4-строчной ссылкой на раздел `AGENTS.md` с требованием отчёта.

## Новые замечания

Не обнаружены.

## Статус CI для `97dd6db20a` *(на момент проверки)*

- Успешно (8/9):
  - `Linux — тесты и clippy` (`check-run/162757550519`)
  - `Linux — сквозной тест (Squid, Dante, stunnel)` (`check-run/162757549870`)
  - `Linux — GNOME system proxy and recovery` (`check-run/162757550632`)
  - `Linux — Secret Service persistence` (`check-run/162757550386`)
  - `kde-proxy / KDE 5 proxy and recovery` (`check-run/162757550896`)
  - `kde-proxy / KDE 6 proxy and recovery` (`check-run/162757551189`)
  - `kwallet / KWallet 5 persistence and locking` (`check-run/162757551117`)
  - `kwallet / KWallet 6 persistence and locking` (`check-run/162757550598`)
- В процессе (1/9):
  - `Windows — тесты, clippy, сборка` (`check-run/162757550537`)

## Пределы проверки

- Статический анализ полного diff `f961566..97dd6db20a` (`.opencode/agents/bratsk-code.md`, `.opencode/agents/bratsk-tests.md`, `AGENTS.md`) и статусов check-runs через GitHub API.
- `opencode debug agents` и очистка на хосте не запускались.
