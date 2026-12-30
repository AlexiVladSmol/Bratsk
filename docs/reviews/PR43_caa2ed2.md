# Ревью PR #43 (Issue #24) — Подключение: общий таймаут перебора адресов

- **Модель рецензента:** Gemini Helium
- **Ветка:** `fix/24-connection-budget` → `main`
- **Базовый SHA:** `e69115751605b69e86043cfdd0ba6c46bc229e42`
- **Проверенный SHA:** `caa2ed25372dfa9ea4b649251b48918b321b0377` *(сверено)*
- **Изменённые файлы:** `crates/bratsk-platform/Cargo.toml`, `crates/bratsk-platform/src/protect.rs`, `crates/bratsk-platform/src/protect/budget_tests.rs`, `crates/bratsk-platform/src/routing.rs`, `crates/bratsk-platform/tests/protect_budget.rs`
- **Вердикт:** `APPROVE` *(с неблокирующими замечаниями)*

## Блокеры

Отсутствуют.

## Проверка изменений

- **Общий бюджет (`crates/bratsk-platform/src/protect.rs:81-125`):** `dial()` вычисляет единый `deadline = Instant::now() + self.connect_timeout` и делит остаток поровну между оставшимися адресами (`remaining / share_count`). Например, для 3 адресов и бюджета 300 мс каждая попытка получает по 100 мс, и доступный третий адрес успевает подключиться.
- **Неблокирующее обновление маршрутов (`crates/bratsk-platform/src/routing.rs:131-225`):** `refresh_rows()` выполняет `table.snapshot()` в `spawn_blocking`, не удерживая `self.cache` на время медленного системного вызова; `tokio::sync::Mutex<()>` не даёт множеству одновременных `dial()` исчерпать пул blocking-потоков.
- **Отмена и очистка:** при отмене `dial` `TcpSocket::connect` сбрасывается и сокет закрывается; оставшаяся после отмены blocking-задача снимка маршрутов корректно отмечена в описании PR.
- **Тесты (`protect/budget_tests.rs`, `tests/protect_budget.rs`):** используют управляемое время (`start_paused = true`), слушатели с `backlog = 0` и проверку отсутствия оставшихся `SYN_SENT` через `/proc/net/tcp{,6}`; тест `slow_route_snapshot_does_not_block_async_tasks` на `current_thread` надёжно ловит блокировку async-потока.

## Замечания

1. **`P2` · Гонка `invalidate()` / `set_excluded()` со снимком маршрутов перезаписывает кэш устаревшей таблицей.**
   - **Место:** `crates/bratsk-platform/src/routing.rs:153-179, 210-224`
   - **Сценарий поломки:** оба пути — синхронный `route_for()` (`173-174`) и асинхронный `refresh_rows()` (`217-221`) — вызывают `table.snapshot()` без удержания `self.cache`, а затем безусловно выполняют `*cache.lock().unwrap() = Some((Instant::now(), rows.clone()))`. Если во время медленного снимка (включая `spawn_blocking`, продолжающий работу после отмены `dial`) вызывается `set_excluded()` (`153-156`) или `invalidate()` (`162-164`), устаревший снимок после завершения запишется обратно в кэш как свежий на весь `CACHE_TTL` (2 с). Аналогичная гонка возможна между одновременными `route_for()` и `refresh_rows()`.
   - **Вариант исправления:** хранить в `self.cache` монотонный счётчик `generation: u64` (вместе с `Option<(Instant, Arc<Vec<RouteRow>>)>`). Перед запуском `snapshot()` считывать `gen`, в `invalidate()` увеличивать `gen` и очищать кэш, а при сохранении результата писать в кэш только если `state.generation == gen`.

2. **`P3` · `resolve()` не входит в общий бюджет `connect_timeout` и не дедуплицирует адреса.**
   - **Место:** `crates/bratsk-platform/src/protect.rs:56, 66-74, 101-106`
   - **Сценарий поломки:** предсуществующее ограничение — `self.resolve(host, port).await?` (`101`) выполняется до расчёта `deadline` (`105`), поэтому зависшее DNS-разрешение для незакреплённого хоста не ограничивается `connect_timeout`. Кроме того, `resolve()` (`73`) не удаляет дубликаты (а `pin_host` на `56` вызывает `dedup()` без предварительного удаления непоследовательных повторов), из-за чего повторяющиеся недоступные адреса забирают лишние доли бюджета.
   - **Вариант исправления:** при необходимости включить `resolve()` внутрь общего `deadline` и дедуплицировать список IP с сохранением порядка.

3. **`P3` · Целочисленное деление `remaining / share_count` может обнулить таймаут в самом хвосте бюджета.**
   - **Место:** `crates/bratsk-platform/src/protect.rs:117-119`
   - **Сценарий поломки:** если `remaining` в наносекундах меньше `remaining_ips`, `remaining / share_count` даст `Duration::ZERO`, и `timeout(Duration::ZERO, ...)` сразу вернёт `TimedOut` (на практике несущественно).

## Что сделано хорошо

- Элегантное деление остатка бюджета между оставшимися IP без новых зависимостей в runtime (`test-util` добавлен только в `[dev-dependencies]`).
- Сериализация обновления таблицы маршрутов через `tokio::sync::Mutex<()>` защищает пул blocking-потоков и убирает длительную блокировку `self.cache`.
- Очень сильные детерминированные тесты (управляемое время, `backlog = 0`, проверка `/proc/net/tcp{,6}`, `current_thread`-проверка тиков).

## Статус CI для `caa2ed2537`

- Успешно (9/9):
  - `Linux — тесты и clippy` (`check-run/162548633032`)
  - `Windows — тесты, clippy, сборка` (`check-run/162548632996`)
  - `Linux — сквозной тест (Squid, Dante, stunnel)` (`check-run/162548632962`)
  - `Linux — GNOME system proxy and recovery` (`check-run/162548633110`)
  - `Linux — Secret Service persistence` (`check-run/162548632387`)
  - `kde-proxy / KDE 5 proxy and recovery` (`check-run/162548633706`)
  - `kde-proxy / KDE 6 proxy and recovery` (`check-run/162548633019`)
  - `kwallet / KWallet 5 persistence and locking` (`check-run/162548633049`)
  - `kwallet / KWallet 6 persistence and locking` (`check-run/162548633123`)

## Пределы проверки

- Статический анализ полного `protect.rs`, изменённой части `routing.rs`, `Cargo.toml` и ключевых проверок `protect/budget_tests.rs` и `tests/protect_budget.rs` для `caa2ed25372dfa9ea4b649251b48918b321b0377` от `e69115751605b69e86043cfdd0ba6c46bc229e42`; статусы check-runs получены через GitHub API.
- Локальная сборка и прогон тестов не выполнялись.
