# Повторное ревью PR #38 (Issue #37) — Linux release · исправить завершение тестовых процессов GNOME/KDE и сохранить диагностику

- **Модель рецензента:** Gemini Helium
- **Ветка:** `fix/37-linux-release` → `main`
- **Базовый SHA:** `e69115751605b69e86043cfdd0ba6c46bc229e42`
- **Проверенный диапазон:** `63c2858...a4edfeae33888731ba6ce1f4a2b75e39b47a19ff` *(после `PR38_5d890e5.md`)*
- **Проверенный SHA:** `a4edfeae33888731ba6ce1f4a2b75e39b47a19ff` *(сверено)*
- **Изменённые файлы (`63c2858..a4edfea`):** `.github/workflows/release-linux.yml`, `crates/bratsk-platform/tests/support/mod.rs`, `crates/bratsk-platform/tests/group_cleanup.rs`
- **Вердикт:** `APPROVE` *(с неблокирующими замечаниями)*

## Блокеры

Отсутствуют.

## Статус замечаний из `PR38_5d890e5.md`

1. **`P2` · `wait_with_output()` до очистки потомков и отсутствие `kill_recorded` в ветке `Err(e)` (`support/mod.rs`) — ЗАКРЫТО.**
   - `run_worker` (`crates/bratsk-platform/tests/support/mod.rs:465-579`) читает `stdout`/`stderr` в отдельных потоках (`spawn_reader`, `356-367`) с общим дедлайном `Instant::now() + CLEANUP_WITHIN` (`OutputReaders::collect`, `369-420`).
   - Ветки таймаута (`529-536`) и ошибки `try_wait` (`538-545`) вызывают `terminate_worker` (`443-461`): `kill_group(pid)` выполняется до `child.wait()`, затем `child.kill()`, `child.wait()` и `kill_recorded(path, snapshot)`.
   - На ненулевом коде выхода (`566-578`) `kill_recorded(path, &recorded_snapshot)` вызывается *до* `readers.collect(...)`, поэтому потомок, удерживающий `stdout`/`stderr`, не блокирует завершение.
   - На успешном выходе (`548-565`) ожидание труб ограничено `CLEANUP_WITHIN`; при незакрытых трубах вызывается `kill_recorded` и возвращается `Err`.

2. **`P2` · Внешний `kill -9` без `--` и двойной вызов в `kill_pids` (`support/mod.rs`) — ЗАКРЫТО.**
   - `kill_pids` (`crates/bratsk-platform/tests/support/mod.rs:204-241`) делает один вызов `/bin/sh -c 'kill -s KILL -- "$1" >/dev/null 2>&1' sh "$pid"` на каждый проверенный PID, без обращения к внешним `kill`/`sh` из `PATH`, и возвращает `Result<(), String>`.
   - Предварительная фильтрация `verified_target` (`179-200`) проверяет `pid > 1`, отсутствие в `ancestor_pids()` (`149-165`), состояние не `Z`/`X`, `stat.pgrp != own_group` и совпадение эффективного UID (`effective_uid_of`, `171-175`).

3. **`P3` · Отсутствие защиты от `pid == 0` в `kill_group` (`support/mod.rs`) — ЗАКРЫТО.**
   - `kill_group` (`crates/bratsk-platform/tests/support/mod.rs:319-339`) возвращает `Ok(())` при `pid <= 1`, отказывается сигналить собственному PID или `own_pgrp()` (`323-325`), использует встроенный `kill -s KILL --` через `/bin/sh` и возвращает `Result<(), String>`.

4. **`P3` · Очистка `tail_pid` и фильтрация зомби в `leftover_pids()` (`release-linux.yml`) — ЗАКРЫТО ЧАСТИЧНО *(см. замечание #1 ниже)*.**
   - Фильтрация зомби исправлена: `ps -eo pid=,sid=,stat= | awk -v s="$sid" '$2 == s && $3 !~ /^Z/ { print $1 }'` (`.github/workflows/release-linux.yml:149`).
   - Остановка `monitor_pid` и `tail_pid` при завершении шага и при `EXIT`/`INT`/`TERM` реализована через `stop_tail`, `cleanup_processes`, `on_exit` и ловушки `EXIT`/`INT`/`TERM` (`93-119`), код возврата `130`/`143` и `$rc` (`179`) сохраняется.
   - Однако при `INT`/`TERM` обработчик `on_exit()` не завершает `test_pid` и отдельную сессию из `$sidfile`.

5. **`P3` · Непокрытый путь `run_worker` в `group_cleanup.rs` — ЗАКРЫТО.**
   - `fake_kill_env` (`crates/bratsk-platform/tests/group_cleanup.rs:62-71`) подменяет в `PATH` и `kill`, и `sh` (`FAKE_KILL_SH`/`FAKE_SH_SH`, `34-54`); тесты сериализованы через `TEST_LOCK` (`28-32`).
   - Добавлены `kill_group_zero_is_ignored_safely` (`352-373`), `kill_pids_ignores_zero_and_own_pid` (`376-397`), `run_worker_timeout_cleans_descendant_without_external_kill` (`400-425`) и `run_worker_nonzero_exit_cleans_descendant_without_hang` (`428-453`).
   - В `run_worker_timeout_target`/`run_worker_nonzero_target` (`503-523`) потомок `spawn_holding_descendant` (`486-499`) намеренно удерживает `stdout`/`stderr` и запускается в собственной группе (`process_group(0)`), а `drive_worker` (`257-258`) снимает `leftovers` *до* резервной очистки (`263`), поэтому проверяется именно работа самого `run_worker`.

## Оценка рисков из описания PR

- **Риск повторного использования PID при раннем отказе `tail` (`.github/workflows/release-linux.yml:93-104, 126-127`) — отсутствует.**
  - `stdbuf -o0 tail -n +1 -f "$log" &` запускается прямым дочерним процессом оболочки шага. Даже при немедленном отказе процесс остаётся зомби до `wait "$pid"` внутри `stop_tail()` (`98`), поэтому ОС не может переиспользовать его PID раньше очистки. Обнуление `tail_pid=""` до вызова `stop_process` (`102-103`) исключает повторный сигнал, а `pkill -TERM -P "$pid"` / `kill "$pid"` для зомби безопасны (`|| true`).
- **Парсинг `/proc/<pid>/stat` (`crates/bratsk-platform/tests/support/mod.rs:46-56`) — корректно.**
  - После `rsplit_once(')')` (пропускает `pid` и `(comm)` целиком) индексы `0` (`state`, поле 3), `1` (`ppid`, поле 4), `2` (`pgrp`, поле 5) и `19` (`starttime`, поле 22) соответствуют формату Linux procfs.
- **Остаточная тестовая сессия при `INT`/`TERM` — подтверждённое неблокирующее замечание (`P2`).**

## Замечания

1. **`P2` · При `INT`/`TERM` `on_exit()` не останавливает `test_pid` и отдельную сессию из `$sidfile`.**
   - **Место:** `.github/workflows/release-linux.yml:111-119, 129-139`
   - **Сценарий поломки:** `setsid --fork --wait bash -c '...'` (`129-135`) выводит `timeout`/`cargo test` и его потомков в новую сессию и новую группу процессов. Когда оболочка шага получает `INT` (130) или `TERM` (143), `wait "$test_pid"` прерывается, а `on_exit()` (`111-116`) вызывает только `cleanup_processes` (`monitor_pid` и `tail_pid`) и завершается с кодом `130`/`143`, не посылая сигнал в `test_pid` или в сессию из `$sidfile`. В GitHub Actions runner при отмене job сам завершает процессы шага, поэтому риск в CI ограничен (возможна краткая задержка завершения отсоединённой сессии при отмене по группе оболочки), но при локальном/ручном запуске или частичной отмене сессия с `cargo test` остаётся жить до внешней очистки.
   - **Вариант исправления:** внутри `on_exit()` при живом `test_pid` (или `status` = `130`/`143`) прочитать `$sidfile` и отправить `TERM` (с коротким ожиданием и `KILL`) живым не-зомби PID этой сессии; на случай раннего `TERM` до записи `"$$" > "$sidfile"` (`132`) дополнительно остановить потомков `test_pid` и сам `test_pid`, сохранив исходный `exit "$status"`.

2. **`P3` · Остаточное окно переиспользования PID в `kill_recorded` и TOCTOU в `kill_pids`.**
   - **Место:** `crates/bratsk-platform/tests/support/mod.rs:209-222, 269-277, 523-528, 555-560, 569-573`
   - **Сценарий поломки:** `snapshot_recorded` (`525`) опрашивает pidfile раз в `20 ms`. Если worker записал новый PID и успел завершиться или зависнуть между последним снимком и `try_wait()` (`528`), `snapshot.get(&pid)` вернёт `None`, и проверка `starttime` (`272-277`) будет пропущена (остаются проверки `verified_target`: `pid > 1`, не предок, не своя группа, тот же `euid`, процесс жив). Кроме того, между `verified_target` (`210`, `269`) и выполнением встроенного `kill` внутри `/bin/sh` (`217-222`) остаётся минимальное POSIX-окно TOCTOU, неустранимое без `pidfd_send_signal`.
   - **Вариант исправления:** допустимо оставить как есть для тестовой обвязки Linux; при желании на путях `555-560`/`569-573` риск уже минимален благодаря `verified_target`.

3. **`P3` · Непокрытые ветки `run_worker` и потеря частичного вывода при таймауте закрытия трубы.**
   - **Место:** `crates/bratsk-platform/tests/support/mod.rs:369-392, 538-545, 551-565`
   - **Сценарий поломки:** ветки `try_wait` `Err(error)` (`538-545`) и `status.success()` с незакрытыми трубами (`551-565`) не покрыты `group_cleanup.rs` (ожидаемо без инъекции отказов). В `collect_one` (`390-392`) при `RecvTimeoutError::Timeout` уже прочитанные байты остаются внутри заблокированного `pipe.read_to_end`, поэтому в диагностике при действительно незакрытой трубе `stdout`/`stderr` будут пустыми.
   - **Вариант исправления:** неблокирующе; при необходимости читать чанками в общий буфер под `Mutex` вместо возврата `Vec<u8>` только по EOF.

## Что сделано хорошо

- Четыре из пяти прошлых замечаний закрыты полностью и без лишних зависимостей или `unsafe`, включая отказ от внешних `kill`/`sh` из `PATH`, защиту `kill_group`/`kill_pids` и фильтрацию зомби.
- Ограниченное по времени чтение `stdout`/`stderr` в `run_worker` с завершением записанных потомков до блокирующего сбора вывода на ненулевом коде выхода устраняет зависание.
- Регрессионные тесты `group_cleanup.rs` надёжно изолируют группы процессов, проверяют очистку *до* резервной уборки драйвера и подтверждают сохранение маркеров `stdout`/`stderr` при таймауте и ненулевом выходе.

## Статус CI для `a4edfeae`

- Успешно (21/21 запущенных проверок; `publish` пропущен — `check-run/162507102047`):
  - `release` (`check-run/162503227575`)
  - `Release CLI — Squid / Dante / TLS` (`check-run/162506026160`)
  - `Archive smoke (ubuntu:24.04, x11)` (`check-run/162506026421`)
  - `Archive smoke (ubuntu:22.04, x11)` (`check-run/162506026404`)
  - `Archive smoke (debian:13-slim, x11)` (`check-run/162506026247`)
  - `Archive smoke (ubuntu:24.04, wayland)` (`check-run/162506026200`)
  - `Archive smoke (debian:13-slim, wayland)` (`check-run/162506026198`)
  - `Archive smoke (ubuntu:22.04, wayland)` (`check-run/162506026195`)
  - `Linux — тесты и clippy` (`check-run/162503227061`)
  - `Windows — тесты, clippy, сборка` (`check-run/162503227518`)
  - `Linux — сквозной тест (Squid, Dante, stunnel)` (`check-run/162503228065`)
  - `Linux — GNOME system proxy and recovery` (`check-run/162503227587`)
  - `Linux — Secret Service persistence` (`check-run/162503227813`)
  - `kde-proxy / KDE 5 proxy and recovery` (`check-run/162503228398`, `check-run/162503227792`)
  - `kde-proxy / KDE 6 proxy and recovery` (`check-run/162503228086`, `check-run/162503227787`)
  - `kwallet / KWallet 5 persistence and locking` (`check-run/162503228146`, `check-run/162503227968`)
  - `kwallet / KWallet 6 persistence and locking` (`check-run/162503228088`, `check-run/162503227805`)

## Пределы проверки

- Статический анализ diff `63c2858..a4edfeae33888731ba6ce1f4a2b75e39b47a19ff` и полного содержимого `.github/workflows/release-linux.yml` (в части шага тестов), `crates/bratsk-platform/tests/support/mod.rs` и `crates/bratsk-platform/tests/group_cleanup.rs`; статусы check-runs получены через GitHub API.
- Локальная сборка и прогон тестов не выполнялись.
