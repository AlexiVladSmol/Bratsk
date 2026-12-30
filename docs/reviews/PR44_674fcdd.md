# Ревью PR #44 (Issue #19) — TLS: срок жизни буфера пересылки

- **Модель рецензента:** Gemini Helium
- **Ветка:** `fix/19-tls-buffer` → `fix/18-relay-stats`
- **Базовый SHA:** `9929492832` *(ветка PR #36)*
- **Проверенный SHA:** `674fcdd0950641bfd912dd8084c716a13a6924d0` *(сверено)*
- **Изменённые файлы:** `crates/bratsk-core/src/tls_split.rs`, `crates/bratsk-core/tests/relay_accounting.rs`
- **Вердикт:** `APPROVE` *(с неблокирующими замечаниями)*

## Блокеры

Отсутствуют.

## Проверка изменений

- **Освобождение буфера до длительной пересылки (`crates/bratsk-core/src/tls_split.rs:26-41, 45-96`):** вся работа с буфером префикса (`Vec<u8> prefix`) и стековым буфером чтения (`chunk: [u8; 4096]` в `fill` на строке `163`) вынесена в `forward_prefix()`. После `forward_prefix(...).await?` её состояние полностью уничтожается до запуска `tokio::io::copy(reader, &mut accounted).await?` (`38`).
- **Ленивый рост буфера (`tls_split.rs:65-76, 162-178`):** `prefix` создаётся с `capacity = 6` и растёт по мере поступления байт не выше `size`, с защитой от переполнения `saturating_mul(2)` и проверкой `new_len > buf.capacity()` перед `buf.reserve_exact(capacity - buf.len())` (без риска underflow). Обычные и короткие потоки не выделяют крупный 16-КиБ буфер.
- **Разделение на месте и счётчики (`tls_split.rs:79-95, 189-198`):** вместо двух дополнительных `Vec` из `split()` вторая запись формируется на месте через `prefix.copy_within(first_len.., 5)`. Инварианты границ выполняются: `split_cut()` требует `valid_header` и `bytes.len() >= 7`, поэтому `first_len >= 6 > 5` и `remaining >= 1`. `writer.skip = RECORD_HEADER_LEN` (`5`) выставляется перед второй записью и точно исключает синтетический заголовок из прикладного счётчика `AccountingWriter`.
- **Поведение вложенного TLS (`crates/bratsk-core/tests/relay_accounting.rs:1597-1700`):** тест `protected_proxy_keeps_current_nested_tls_split_and_counts` фиксирует сохранение текущего разделения внутреннего ClientHello и точность счётчиков `bytes_up`/`bytes_down`/`failed`.

## Замечания

1. **`P3` · Тестовый `alloc_probe::Allocator` не переопределяет `GlobalAlloc::realloc`.**
   - **Место:** `crates/bratsk-core/src/tls_split.rs:313-342`
   - **Сценарий:** `Vec::reserve_exact()` (`173`) использует `realloc`. Дефолтный `GlobalAlloc::realloc` перенаправляет в `alloc`/`dealloc`, но если системный аллокатор расширит блок на месте через переопределённый путь или изменится реализация, отслеживание переходов `old_size < LARGE` ↔ `new_size >= LARGE` будет надёжнее с явным `realloc`. На корректность production-кода не влияет.

2. **`P3` · `STATE.try_with` внутри `#[global_allocator]` в unit-тестах.**
   - **Место:** `crates/bratsk-core/src/tls_split.rs:303-342`
   - **Сценарий:** использование `thread_local!` (`STATE.try_with`) внутри глобального аллокатора ограничено `#[cfg(test)]` и безопасно при `const`-инициализированном `Cell` (при завершении потока вернёт `Err`), а все проверки корректно выполняются на `flavor = "current_thread"`. Тем не менее паттерн остаётся чувствительным к возможным будущим изменениям рантайма тестов.

## Что сделано хорошо

- Чистая декомпозиция `forward_prefix()` гарантирует освобождение буфера на уровне границ `await` без ручного `drop`.
- Устранены две лишние аллокации при разделении TLS ClientHello и раннее выделение 16 КиБ для не-TLS трафика.
- Сильные тесты в `tls_split.rs` (включая проверку освобождения буфера во время приостановленного `tokio::io::copy` и сравнение памяти обычных/TLS-туннелей).

## Статус CI для `674fcdd095`

- Успешно (9/9):
  - `Linux — тесты и clippy` (`check-run/162678354060`)
  - `Windows — тесты, clippy, сборка` (`check-run/162678355141`)
  - `Linux — сквозной тест (Squid, Dante, stunnel)` (`check-run/162678354248`)
  - `Linux — GNOME system proxy and recovery` (`check-run/162678353474`)
  - `Linux — Secret Service persistence` (`check-run/162678354469`)
  - `kde-proxy / KDE 5 proxy and recovery` (`check-run/162678354479`)
  - `kde-proxy / KDE 6 proxy and recovery` (`check-run/162678354322`)
  - `kwallet / KWallet 5 persistence and locking` (`check-run/162678354407`)
  - `kwallet / KWallet 6 persistence and locking` (`check-run/162678354281`)

## Пределы проверки

- Статический анализ полного production-кода `crates/bratsk-core/src/tls_split.rs`, `alloc_probe`, ключевых тестов в `tls_split.rs` и полного diff `crates/bratsk-core/tests/relay_accounting.rs` относительно `fix/18-relay-stats` (`9929492832`); статусы check-runs получены через GitHub API.
- Локальная сборка и прогон тестов не выполнялись.
