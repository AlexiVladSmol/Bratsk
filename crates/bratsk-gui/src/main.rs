//! Bratsk — окно приложения.
// В релизной сборке под Windows не показываем консольное окно.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod app;
mod form;
mod util;

use std::sync::Arc;

#[cfg(unix)]
use bratsk_app::Engine;
use bratsk_app::{default_secret_store, LogBuffer, Settings};
use tracing::{error, info, warn};
use tracing_subscriber::prelude::*;
use tracing_subscriber::EnvFilter;

fn main() -> eframe::Result {
    let log = LogBuffer::new(5000);
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        EnvFilter::new(
            // Служебные сообщения графической библиотеки пользователю не нужны.
            "warn,eframe=error,egui_glow=error,winit=error,bratsk=debug,bratsk_core=debug,\
             bratsk_platform=debug,bratsk_app=debug",
        )
    });
    tracing_subscriber::registry()
        .with(filter)
        .with(log.layer())
        .with(tracing_subscriber::fmt::layer().with_target(false).with_writer(std::io::stderr))
        .init();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("bratsk-net")
        .enable_all()
        .build()
        .expect("не удалось запустить сетевой поток");

    let secrets = default_secret_store();
    let settings_path = Settings::default_path();
    let settings = Settings::load(&settings_path, secrets.as_ref()).unwrap_or_else(|e| {
        error!("не удалось прочитать настройки ({e}) — используются настройки по умолчанию");
        Settings::default()
    });
    info!("Bratsk {} — настройки: {}", env!("CARGO_PKG_VERSION"), settings_path.display());

    let (engine, recovered) = app::engine_with_recovery(
        rt.handle().clone(),
        bratsk_platform::default_state_dir(),
        bratsk_platform::system_ops(),
    );
    match recovered {
        Ok(Some(r)) if r.is_clean() => {
            warn!(
                "прошлый сеанс завершился аварийно — системные настройки восстановлены: {}",
                r.undone.join("; ")
            )
        }
        Ok(Some(r)) => warn!("восстановление после сбоя: откатано {:?}, ошибки {:?}", r.undone, r.failed),
        Ok(None) => {}
        Err(e) => warn!("проверка журнала изменений: {e}"),
    }

    let shutdown = Arc::new(app::ShutdownController::new(engine.clone()));

    // Завершение сеанса Windows: обработчик консоли/выхода синхронно проходит
    // через тот же единый путь остановки движка с ограниченным бюджетом.
    #[cfg(windows)]
    {
        let shutdown = shutdown.clone();
        bratsk_platform::emergency::set_shutdown_hook(move || {
            let _ = shutdown.stop_and_wait();
        });
        bratsk_platform::emergency::install_console_handler();
    }

    // SIGINT/SIGTERM в Linux: отменить работу, попросить окно закрыться и
    // запустить ограниченный откат в отдельном потоке, даже если цикл окна
    // завис. Повторный откат не выполняется благодаря общему бюджету.
    #[cfg(unix)]
    {
        let signal_engine = engine.clone();
        let signal_shutdown = shutdown.clone();
        rt.spawn(watch_shutdown_signals(signal_engine, signal_shutdown));
    }

    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("Bratsk — клиент прокси-серверов")
            .with_app_id("io.github.AlexeiSmol.bratsk")
            .with_icon(
                eframe::icon_data::from_png_bytes(include_bytes!(
                    "../../../assets/linux/share/icons/hicolor/256x256/apps/io.github.AlexeiSmol.bratsk.png"
                ))
                .expect("встроенный значок Bratsk должен быть корректным PNG"),
            )
            .with_inner_size([1000.0, 720.0])
            .with_min_inner_size([760.0, 520.0]),
        ..Default::default()
    };
    let app_engine = engine.clone();
    let app_shutdown = shutdown.clone();
    // Оконный обработчик завершения сеанса Windows живёт столько же, сколько
    // окно/приложение; слот в main удерживает RAII-объект и после возврата
    // цикла событий, пока окно гарантированно уже уничтожено.
    #[cfg(windows)]
    let window_hook_slot: Arc<
        std::sync::Mutex<Option<bratsk_platform::emergency::window::SessionShutdownHook>>,
    > = Arc::new(std::sync::Mutex::new(None));
    #[cfg(windows)]
    let window_hook_install = window_hook_slot.clone();
    let result = eframe::run_native(
        "Bratsk",
        options,
        Box::new(move |cc| {
            #[cfg(windows)]
            {
                let hook_shutdown = app_shutdown.clone();
                let hook = bratsk_platform::emergency::window::SessionShutdownHook::install(cc, move || {
                    let _ = hook_shutdown.handle_session_event(app::SessionEndEvent::Confirmed);
                });
                match hook {
                    Ok(hook) => {
                        *window_hook_install.lock().unwrap_or_else(|e| e.into_inner()) = Some(hook);
                    }
                    Err(e) => error!("не удалось установить обработчик завершения сеанса Windows: {e}"),
                }
            }
            Ok(Box::new(app::BratskApp::new(
                cc,
                app_engine,
                app_shutdown,
                settings,
                settings_path,
                secrets,
                log,
            )))
        }),
    );
    // Подстраховка, если on_exit не успел или окно ещё не создано: тот же
    // контроллер с общим дедлайном, без второго отката и без бесконечного
    // ожидания блокирующих операций при завершении процесса.
    let _ = shutdown.stop_and_wait();
    #[cfg(windows)]
    {
        let _ = window_hook_slot.lock().unwrap_or_else(|e| e.into_inner()).take();
    }
    rt.shutdown_timeout(shutdown.remaining_budget());
    result
}

#[cfg(unix)]
async fn watch_shutdown_signals(engine: Arc<Engine>, shutdown: Arc<app::ShutdownController>) {
    watch_shutdown_signals_with(engine, shutdown, tokio::signal::unix::signal).await
}

#[cfg(unix)]
async fn watch_shutdown_signals_with<F>(
    engine: Arc<Engine>,
    shutdown: Arc<app::ShutdownController>,
    mut register: F,
) where
    F: FnMut(tokio::signal::unix::SignalKind) -> std::io::Result<tokio::signal::unix::Signal>,
{
    use tokio::signal::unix::SignalKind;
    let mut sigint = match register(SignalKind::interrupt()) {
        Ok(s) => Some(s),
        Err(e) => {
            warn!("не удалось установить обработчик SIGINT: {e}");
            None
        }
    };
    let mut sigterm = match register(SignalKind::terminate()) {
        Ok(s) => Some(s),
        Err(e) => {
            warn!("не удалось установить обработчик SIGTERM: {e}");
            None
        }
    };
    if sigint.is_none() && sigterm.is_none() {
        warn!("обработчики SIGINT и SIGTERM недоступны — завершение по сигналу не отслеживается");
        return;
    }
    let mut rollback_started = false;
    loop {
        let (name, alive) = tokio::select! {
            r = async {
                match sigint.as_mut() {
                    Some(signal) => ("SIGINT", signal.recv().await.is_some()),
                    None => std::future::pending().await,
                }
            } => r,
            r = async {
                match sigterm.as_mut() {
                    Some(signal) => ("SIGTERM", signal.recv().await.is_some()),
                    None => std::future::pending().await,
                }
            } => r,
        };
        if !alive {
            // Закрытый поток больше не опрашиваем: иначе select сразу
            // возвращал бы None и превращался в busy loop. Ждём оставшийся
            // сигнал, а при отсутствии обоих выходим.
            if name == "SIGINT" {
                sigint = None;
            } else {
                sigterm = None;
            }
            if sigint.is_none() && sigterm.is_none() {
                break;
            }
            continue;
        }
        info!("получен {name}: остановка Bratsk и закрытие окна");
        engine.stop();
        shutdown.request_close();
        if !rollback_started {
            rollback_started = true;
            // `stop_and_wait` использует `rt.block_on`, поэтому его нельзя
            // вызывать на worker-потоке Tokio; отдельный поток также
            // гарантирует ограниченный откат при зависшем цикле окна.
            let rollback_shutdown = shutdown.clone();
            if let Err(e) = std::thread::Builder::new().name("bratsk-shutdown".into()).spawn(move || {
                let _ = rollback_shutdown.stop_and_wait();
            }) {
                warn!("не удалось запустить ограниченный откат при сигнале: {e}");
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::app::test_support::*;
    use bratsk_app::engine::ShutdownOutcome;
    use bratsk_app::Status;
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    const CHILD_TIMEOUT: Duration = Duration::from_secs(30);

    /// `Waker::noop` стабилизирован в Rust 1.85, а проект объявляет
    /// `rust-version = "1.80"`. Считающая реализация `std::task::Wake`
    /// использует безопасный API, доступный с Rust 1.51, не является
    /// no-op-заглушкой и не требует подавления Clippy.
    struct CountingWake {
        wakes: std::sync::atomic::AtomicUsize,
    }

    impl std::task::Wake for CountingWake {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.wakes.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    fn test_waker() -> std::task::Waker {
        std::task::Waker::from(Arc::new(CountingWake { wakes: std::sync::atomic::AtomicUsize::new(0) }))
    }

    fn send_signal(signal: &str) {
        let pid = std::process::id().to_string();
        let status = Command::new("sh")
            .arg("-c")
            .arg(format!("kill -{signal} {pid}"))
            .status()
            .expect("не удалось выполнить kill");
        assert!(status.success(), "сигнал {signal} самому себе не отправлен");
    }

    /// Дочерний процесс запускает ровно один тест; сигналы остаются внутри него.
    /// Ожидание ограничено таймаутом, чтобы зависший тест не подвесил прогон.
    fn run_isolated_child(test_name: &str) {
        let exe = std::env::current_exe().expect("текущий тестовый бинарник");
        let mut child = Command::new(exe)
            .args(["--ignored", "--exact", test_name, "--nocapture"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("не удалось запустить дочерний тест");
        let stdout = child.stdout.take().expect("stdout дочернего теста");
        let stderr = child.stderr.take().expect("stderr дочернего теста");
        let stdout_reader = thread::spawn(move || {
            let mut stdout = stdout;
            let mut buf = Vec::new();
            let _ = stdout.read_to_end(&mut buf);
            buf
        });
        let stderr_reader = thread::spawn(move || {
            let mut stderr = stderr;
            let mut buf = Vec::new();
            let _ = stderr.read_to_end(&mut buf);
            buf
        });
        let started = Instant::now();
        let status = loop {
            match child.try_wait().expect("не удалось опросить дочерний тест") {
                Some(status) => break status,
                None if started.elapsed() >= CHILD_TIMEOUT => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let stdout = stdout_reader.join().unwrap_or_default();
                    let stderr = stderr_reader.join().unwrap_or_default();
                    panic!(
                        "дочерний тест {test_name} превысил таймаут {CHILD_TIMEOUT:?}\nstdout:\n{}\nstderr:\n{}",
                        String::from_utf8_lossy(&stdout),
                        String::from_utf8_lossy(&stderr)
                    );
                }
                None => thread::sleep(Duration::from_millis(20)),
            }
        };
        let stdout = stdout_reader.join().unwrap_or_default();
        let stderr = stderr_reader.join().unwrap_or_default();
        assert!(
            status.success(),
            "дочерний тест {test_name} завершился неуспешно: {status:?}\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&stdout),
            String::from_utf8_lossy(&stderr)
        );
    }

    fn spawn_watch(
        rt: &tokio::runtime::Runtime,
        engine: &Arc<Engine>,
        shutdown: &Arc<app::ShutdownController>,
    ) -> tokio::task::JoinHandle<()> {
        rt.spawn(watch_shutdown_signals(engine.clone(), shutdown.clone()))
    }

    fn spawn_watch_with<F>(
        rt: &tokio::runtime::Runtime,
        engine: &Arc<Engine>,
        shutdown: &Arc<app::ShutdownController>,
        register: F,
    ) -> tokio::task::JoinHandle<()>
    where
        F: FnMut(tokio::signal::unix::SignalKind) -> std::io::Result<tokio::signal::unix::Signal>
            + Send
            + 'static,
    {
        rt.spawn(watch_shutdown_signals_with(engine.clone(), shutdown.clone(), register))
    }

    fn capture_logs<R>(f: impl FnOnce() -> R) -> (R, Vec<bratsk_app::LogLine>) {
        let buffer = LogBuffer::new(64);
        let subscriber = tracing_subscriber::registry().with(buffer.layer());
        let result = tracing::subscriber::with_default(subscriber, f);
        (result, buffer.since(0))
    }

    /// P3 ревью B04: отказ регистрации обоих сигналов обрабатывается без
    /// паники, зависания и busy loop, с отдельным сообщением по каждому
    /// сигналу. Сигнальный драйвер уже остановленного runtime даёт обе
    /// ошибки `signal()` без реальных сигналов процессу. На исходной версии
    /// функция выходит после ошибки SIGINT и не пытается ставить SIGTERM,
    /// поэтому тест падает на проверке сообщения SIGTERM.
    #[test]
    fn both_signal_registrations_failed_returns_without_hang_or_panic() {
        let rt = runtime();
        let dir = TempDir::new("signal-register-both-failed");
        let ops = FakeOps::new(prior_proxy());
        let engine = make_engine(&rt, dir.path(), ops.clone());
        let shutdown = Arc::new(app::ShutdownController::new(engine.clone()));
        let dead_rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let handle = dead_rt.handle().clone();
        dead_rt.shutdown_timeout(Duration::from_millis(50));
        thread::sleep(Duration::from_millis(20));

        let waker = test_waker();
        let mut task_context = std::task::Context::from_waker(&waker);

        let _entered = handle.enter();
        let mut watcher = Box::pin(watch_shutdown_signals(engine.clone(), shutdown.clone()));
        let started = Instant::now();
        let (poll, logs) = capture_logs(|| std::future::Future::poll(watcher.as_mut(), &mut task_context));
        let elapsed = started.elapsed();

        assert!(
            matches!(poll, std::task::Poll::Ready(())),
            "при отказе обоих обработчиков задача должна завершиться, а не ждать или крутиться"
        );
        assert!(elapsed < Duration::from_secs(1), "не должно быть busy loop: {elapsed:?}");
        let failures: Vec<&str> = logs
            .iter()
            .filter(|l| l.level == tracing::Level::WARN || l.level == tracing::Level::ERROR)
            .map(|l| l.message.as_str())
            .collect();
        assert!(
            failures.iter().any(|m| m.contains("SIGINT")),
            "должна быть зафиксирована ошибка SIGINT: {logs:?}"
        );
        assert!(
            failures.iter().any(|m| m.contains("SIGTERM")),
            "независимая регистрация должна обработать и отказ SIGTERM: {logs:?}"
        );
        assert!(!shutdown.close_requested());
        assert_eq!(engine.status(), Status::Stopped);
        assert!(ops.writes().is_empty());
    }

    #[test]
    fn sigint_and_sigterm_each_restore_prior_proxy_once() {
        run_isolated_child("tests::child_sigint_stops_and_restores");
        run_isolated_child("tests::child_sigterm_stops_and_restores");
    }

    /// P3 ревью B04: отказ регистрации SIGINT не мешает рабочему SIGTERM
    /// выполнить единый выход, и наоборот. Проверка идёт в изолированном
    /// дочернем процессе, сигнал посылается только самому себе.
    #[test]
    fn sigint_registration_failure_keeps_sigterm_exit_path() {
        run_isolated_child("tests::child_sigint_registration_failure_handles_sigterm");
    }

    #[test]
    fn sigterm_registration_failure_keeps_sigint_exit_path() {
        run_isolated_child("tests::child_sigterm_registration_failure_handles_sigint");
    }

    #[test]
    fn competing_signals_and_window_close_do_not_double_rollback() {
        run_isolated_child("tests::child_competing_exit_events");
    }

    #[test]
    fn signal_during_start_never_publishes_running() {
        run_isolated_child("tests::child_sigterm_during_proxy_read_rolls_back_without_running");
        run_isolated_child("tests::child_sigterm_during_proxy_write_rolls_back_without_running");
    }

    #[test]
    fn signal_restore_failure_keeps_journal_for_next_start() {
        run_isolated_child("tests::child_sigterm_restore_failure_keeps_journal");
    }

    #[test]
    fn signal_timeout_is_not_success_and_next_start_recovers() {
        run_isolated_child("tests::child_sigterm_timeout_keeps_journal_for_restart");
    }

    fn run_signal_success(signal: &str) {
        let rt = runtime();
        let dir = TempDir::new("signal-success");
        let prior = prior_proxy();
        let ops = FakeOps::new(prior.clone());
        let engine = make_engine(&rt, dir.path(), ops.clone());
        let shutdown = Arc::new(app::ShutdownController::new(engine.clone()));
        let watch = spawn_watch(&rt, &engine, &shutdown);

        engine.start(&test_settings()).unwrap();
        wait_for(&engine, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
        let installed = ops.current();
        assert_ne!(installed, prior);
        assert!(journal_exists(dir.path()));

        thread::sleep(Duration::from_millis(150));
        send_signal(signal);
        let status = wait_inactive(&engine, Duration::from_secs(5));
        assert_eq!(status, Status::Stopped);
        assert!(shutdown.close_requested(), "сигнал {signal} должен запросить закрытие окна");

        assert_eq!(shutdown.stop_and_wait(), ShutdownOutcome::Completed);
        assert_eq!(ops.current(), prior, "полный прежний прокси восстановлен");
        assert!(!journal_exists(dir.path()), "журнал удалён после штатного отката");
        let writes = ops.writes();
        assert_eq!(writes, vec![installed.clone(), prior.clone()]);
        assert_eq!(shutdown.stop_and_wait(), ShutdownOutcome::Completed);
        assert_eq!(ops.writes(), writes, "повторный выход не пишет прокси снова");

        watch.abort();
        rt.shutdown_timeout(Duration::from_millis(200));
    }

    #[test]
    #[ignore = "запускается изолированным дочерним процессом"]
    fn child_sigint_stops_and_restores() {
        run_signal_success("INT");
    }

    #[test]
    #[ignore = "запускается изолированным дочерним процессом"]
    fn child_sigterm_stops_and_restores() {
        run_signal_success("TERM");
    }

    fn run_single_registration_failure(failed: &'static str, working: &'static str, signal: &str) {
        use tokio::signal::unix::SignalKind;

        let logs = LogBuffer::new(256);
        let subscriber = tracing_subscriber::registry().with(logs.layer());
        tracing::subscriber::set_global_default(subscriber)
            .expect("в изолированном дочернем процессе нет другого глобального подписчика");

        let rt = runtime();
        let dir = TempDir::new("signal-single-registration-failure");
        let prior = prior_proxy();
        let ops = FakeOps::new(prior.clone());
        let engine = make_engine(&rt, dir.path(), ops.clone());
        let shutdown = Arc::new(app::ShutdownController::new(engine.clone()));

        let calls = Arc::new(std::sync::Mutex::new(Vec::<&'static str>::new()));
        let recorded = calls.clone();
        let watch = spawn_watch_with(&rt, &engine, &shutdown, move |kind| {
            let name = if kind == SignalKind::interrupt() { "SIGINT" } else { "SIGTERM" };
            recorded.lock().unwrap_or_else(|e| e.into_inner()).push(name);
            if name == failed {
                Err(std::io::Error::other("синтетический отказ регистрации обработчика"))
            } else {
                tokio::signal::unix::signal(kind)
            }
        });

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let registered = calls.lock().unwrap_or_else(|e| e.into_inner()).clone();
            if registered.len() == 2 {
                assert_eq!(registered, vec!["SIGINT", "SIGTERM"]);
                break;
            }
            assert!(
                Instant::now() < deadline,
                "ожидались попытки регистрации SIGINT и SIGTERM: {registered:?}"
            );
            thread::sleep(Duration::from_millis(10));
        }

        let failure_logs: Vec<String> = logs
            .since(0)
            .into_iter()
            .filter(|l| l.level == tracing::Level::WARN || l.level == tracing::Level::ERROR)
            .map(|l| l.message)
            .collect();
        assert!(
            failure_logs.iter().any(|m| m.contains(failed) && m.contains("не удалось установить обработчик")),
            "отказ регистрации {failed} должен быть зафиксирован: {failure_logs:?}"
        );
        assert!(
            !failure_logs
                .iter()
                .any(|m| m.contains(working) && m.contains("не удалось установить обработчик")),
            "рабочий {working} не должен попадать в ошибку регистрации: {failure_logs:?}"
        );

        engine.start(&test_settings()).unwrap();
        wait_for(&engine, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
        let installed = ops.current();
        assert_ne!(installed, prior);
        assert!(journal_exists(dir.path()));

        send_signal(signal);
        let status = wait_inactive(&engine, Duration::from_secs(5));
        assert_eq!(status, Status::Stopped);
        assert!(shutdown.close_requested(), "рабочий {working} должен запросить закрытие окна");

        assert_eq!(shutdown.stop_and_wait(), ShutdownOutcome::Completed);
        assert_eq!(ops.current(), prior, "полный прежний прокси восстановлен");
        assert!(!journal_exists(dir.path()), "журнал удалён после штатного отката");
        let writes = ops.writes();
        assert_eq!(writes, vec![installed.clone(), prior.clone()]);
        assert_eq!(shutdown.stop_and_wait(), ShutdownOutcome::Completed);
        assert_eq!(ops.writes(), writes, "повторный выход не пишет прокси снова");

        let all_logs = logs.since(0);
        assert!(
            all_logs.iter().any(|l| l.message.contains(&format!("получен {working}"))),
            "рабочий {working} должен быть обработан: {all_logs:?}"
        );

        watch.abort();
        rt.shutdown_timeout(Duration::from_millis(200));
    }

    #[test]
    #[ignore = "запускается изолированным дочерним процессом"]
    fn child_sigint_registration_failure_handles_sigterm() {
        run_single_registration_failure("SIGINT", "SIGTERM", "TERM");
    }

    #[test]
    #[ignore = "запускается изолированным дочерним процессом"]
    fn child_sigterm_registration_failure_handles_sigint() {
        run_single_registration_failure("SIGTERM", "SIGINT", "INT");
    }

    #[test]
    #[ignore = "запускается изолированным дочерним процессом"]
    fn child_competing_exit_events() {
        let rt = runtime();
        let dir = TempDir::new("signal-competing");
        let prior = prior_proxy();
        let ops = FakeOps::new(prior.clone());
        let restore_gate = Gate::new();
        {
            let prior = prior.clone();
            ops.block_next_write(move |s| s == &prior, restore_gate.clone());
        }
        let engine = make_engine(&rt, dir.path(), ops.clone());
        let shutdown = Arc::new(app::ShutdownController::new(engine.clone()));
        let watch = spawn_watch(&rt, &engine, &shutdown);

        engine.start(&test_settings()).unwrap();
        wait_for(&engine, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
        let installed = ops.current();
        assert_ne!(installed, prior);

        thread::sleep(Duration::from_millis(150));
        send_signal("INT");
        send_signal("TERM");
        send_signal("INT");
        assert!(restore_gate.wait_reached(Duration::from_secs(5)), "сигналы должны дойти до отката");
        assert_eq!(engine.status(), Status::Stopping);
        assert!(shutdown.close_requested());

        let closer = {
            let shutdown = shutdown.clone();
            thread::spawn(move || shutdown.stop_and_wait())
        };
        thread::sleep(Duration::from_millis(50));
        assert!(engine.start(&test_settings()).is_err(), "во время уже идущего отката новый запуск запрещён");
        restore_gate.release();

        assert_eq!(closer.join().unwrap(), ShutdownOutcome::Completed);
        assert_eq!(shutdown.stop_and_wait(), ShutdownOutcome::Completed);
        let status = wait_inactive(&engine, Duration::from_secs(5));
        assert_eq!(status, Status::Stopped);
        assert_eq!(ops.current(), prior);
        assert!(!journal_exists(dir.path()));
        let writes = ops.writes();
        assert_eq!(writes, vec![installed, prior], "ровно один откат на все события выхода");

        // Сигнал после завершения выхода не вызывает второй откат.
        send_signal("TERM");
        thread::sleep(Duration::from_millis(100));
        assert_eq!(shutdown.stop_and_wait(), ShutdownOutcome::Completed);
        assert_eq!(ops.writes(), writes);
        assert_eq!(engine.status(), Status::Stopped);

        watch.abort();
        rt.shutdown_timeout(Duration::from_millis(200));
    }

    #[test]
    #[ignore = "запускается изолированным дочерним процессом"]
    fn child_sigterm_during_proxy_read_rolls_back_without_running() {
        let rt = runtime();
        let dir = TempDir::new("signal-read");
        let prior = prior_proxy();
        let ops = FakeOps::new(prior.clone());
        let read_gate = Gate::new();
        ops.block_next_read(read_gate.clone());
        let restore_gate = Gate::new();
        {
            let prior = prior.clone();
            ops.block_next_write(move |s| s == &prior, restore_gate.clone());
        }
        let engine = make_engine(&rt, dir.path(), ops.clone());
        let shutdown = Arc::new(app::ShutdownController::new(engine.clone()));
        let watch = spawn_watch(&rt, &engine, &shutdown);

        engine.start(&test_settings()).unwrap();
        assert!(read_gate.wait_reached(Duration::from_secs(5)), "запуск должен дойти до чтения прокси");
        assert_eq!(engine.status(), Status::Starting);
        assert!(ops.writes().is_empty(), "до чтения прокси ещё не записывался");

        thread::sleep(Duration::from_millis(150));
        send_signal("TERM");
        wait_for(&engine, |s| *s == Status::Stopping, Duration::from_secs(5));
        read_gate.release();

        assert!(restore_gate.wait_reached(Duration::from_secs(5)), "поздняя запись обязана откатиться");
        let observed = engine.status();
        assert!(!matches!(observed, Status::Running { .. }), "Running недопустим: {observed:?}");
        restore_gate.release();

        let status = wait_inactive(&engine, Duration::from_secs(5));
        assert_eq!(status, Status::Stopped);
        assert_eq!(ops.current(), prior);
        assert!(!journal_exists(dir.path()));
        let writes = ops.writes();
        assert!(writes.len() >= 2, "ожидались запись прокси и откат: {writes:?}");
        assert_ne!(writes[0], prior);
        assert_eq!(writes.last(), Some(&prior));
        assert!(shutdown.close_requested());
        assert_eq!(shutdown.stop_and_wait(), ShutdownOutcome::Completed);

        watch.abort();
        rt.shutdown_timeout(Duration::from_millis(200));
    }

    #[test]
    #[ignore = "запускается изолированным дочерним процессом"]
    fn child_sigterm_during_proxy_write_rolls_back_without_running() {
        let rt = runtime();
        let dir = TempDir::new("signal-write");
        let prior = prior_proxy();
        let ops = FakeOps::new(prior.clone());
        let write_gate = Gate::new();
        {
            let prior = prior.clone();
            ops.block_next_write(move |s| s != &prior, write_gate.clone());
        }
        let restore_gate = Gate::new();
        {
            let prior = prior.clone();
            ops.block_next_write(move |s| s == &prior, restore_gate.clone());
        }
        let engine = make_engine(&rt, dir.path(), ops.clone());
        let shutdown = Arc::new(app::ShutdownController::new(engine.clone()));
        let watch = spawn_watch(&rt, &engine, &shutdown);

        engine.start(&test_settings()).unwrap();
        assert!(write_gate.wait_reached(Duration::from_secs(5)), "запуск должен дойти до записи прокси");
        assert_eq!(engine.status(), Status::Starting);
        assert_eq!(ops.current(), prior, "запись прокси ещё удерживается");

        thread::sleep(Duration::from_millis(150));
        send_signal("TERM");
        wait_for(&engine, |s| *s == Status::Stopping, Duration::from_secs(5));
        write_gate.release();

        assert!(
            restore_gate.wait_reached(Duration::from_secs(5)),
            "отмена во время записи обязана откатить прокси"
        );
        let observed = engine.status();
        assert!(!matches!(observed, Status::Running { .. }), "Running недопустим: {observed:?}");
        restore_gate.release();

        let status = wait_inactive(&engine, Duration::from_secs(5));
        assert_eq!(status, Status::Stopped);
        assert_eq!(ops.current(), prior);
        assert!(!journal_exists(dir.path()));
        let writes = ops.writes();
        assert!(writes.len() >= 2, "ожидались запись прокси и откат: {writes:?}");
        assert_ne!(writes[0], prior);
        assert_eq!(writes.last(), Some(&prior));
        assert!(shutdown.close_requested());
        assert_eq!(shutdown.stop_and_wait(), ShutdownOutcome::Completed);

        watch.abort();
        rt.shutdown_timeout(Duration::from_millis(200));
    }

    #[test]
    #[ignore = "запускается изолированным дочерним процессом"]
    fn child_sigterm_restore_failure_keeps_journal() {
        let rt = runtime();
        let dir = TempDir::new("signal-failure");
        let prior = prior_proxy();
        let ops = FakeOps::new(prior.clone());
        let engine = make_engine(&rt, dir.path(), ops.clone());
        let shutdown = Arc::new(app::ShutdownController::new(engine.clone()));
        let watch = spawn_watch(&rt, &engine, &shutdown);

        engine.start(&test_settings()).unwrap();
        wait_for(&engine, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
        let installed = ops.current();
        ops.fail_next_write(
            {
                let prior = prior.clone();
                move |s| s == &prior
            },
            std::io::ErrorKind::PermissionDenied,
            "синтетический отказ восстановления",
        );

        thread::sleep(Duration::from_millis(150));
        send_signal("TERM");
        let status = wait_inactive(&engine, Duration::from_secs(5));
        match &status {
            Status::Failed(message) => assert!(!message.is_empty(), "ошибка должна быть описана"),
            other => panic!("ошибка отката не должна скрываться как успех: {other:?}"),
        }
        assert_eq!(ops.current(), installed, "неудачная запись не восстановила прокси");
        assert!(journal_exists(dir.path()), "журнал остаётся для следующего запуска");
        let writes = ops.writes();
        assert_eq!(writes, vec![installed.clone(), prior.clone()]);
        assert!(shutdown.close_requested());
        assert_eq!(shutdown.stop_and_wait(), ShutdownOutcome::Completed);
        assert_eq!(engine.status(), status, "повторный выход не затирает ошибку");
        assert_eq!(ops.writes(), writes);

        let restart_ops = FakeOps::new(ops.current());
        let restarted = make_engine(&rt, dir.path(), restart_ops.clone());
        let report = restarted.recover().unwrap().expect("журнал должен восстановиться при запуске");
        assert!(report.is_clean(), "{:?}", report.failed);
        assert_eq!(report.undone.len(), 1);
        assert_eq!(restart_ops.current(), prior);
        assert_eq!(restart_ops.writes(), vec![prior.clone()]);
        assert!(!journal_exists(dir.path()));
        assert!(restarted.recover().unwrap().is_none());
        assert_eq!(restart_ops.current(), prior);
        assert_eq!(restart_ops.writes(), vec![prior]);

        watch.abort();
        rt.shutdown_timeout(Duration::from_millis(200));
    }

    #[test]
    #[ignore = "запускается изолированным дочерним процессом"]
    fn child_sigterm_timeout_keeps_journal_for_restart() {
        let rt = runtime();
        let dir = TempDir::new("signal-timeout");
        let restart_dir = TempDir::new("signal-timeout-restart");
        let prior = prior_proxy();
        let ops = FakeOps::new(prior.clone());
        let engine = make_engine(&rt, dir.path(), ops.clone());
        let shutdown = Arc::new(app::ShutdownController::new(engine.clone()));
        let watch = spawn_watch(&rt, &engine, &shutdown);

        engine.start(&test_settings()).unwrap();
        wait_for(&engine, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
        let installed = ops.current();
        assert!(journal_exists(dir.path()));
        std::fs::copy(dir.path().join("journal.json"), restart_dir.path().join("journal.json")).unwrap();

        let restore_gate = Gate::new();
        {
            let prior = prior.clone();
            ops.block_next_write(move |s| s == &prior, restore_gate.clone());
        }
        thread::sleep(Duration::from_millis(150));
        send_signal("TERM");

        let started = Instant::now();
        let outcome = shutdown.stop_and_wait();
        let elapsed = started.elapsed();
        assert_eq!(outcome, ShutdownOutcome::TimedOut, "таймаут нельзя выдавать за успех");
        assert!(
            elapsed >= Duration::from_secs(1),
            "ожидание должно использовать бюджет выхода, а не завершаться мгновенно: {elapsed:?}"
        );
        assert_eq!(engine.status(), Status::Stopping, "статус остаётся Stopping");
        assert_eq!(ops.current(), installed, "откат ещё не завершён");
        assert!(journal_exists(dir.path()), "журнал сохранён до завершения отката");
        assert!(shutdown.close_requested());

        restore_gate.release();
        let status = wait_inactive(&engine, Duration::from_secs(5));
        assert_eq!(status, Status::Stopped);
        assert_eq!(ops.current(), prior);
        assert!(!journal_exists(dir.path()));
        assert_eq!(shutdown.stop_and_wait(), ShutdownOutcome::Completed);

        let restart_ops = FakeOps::new(installed);
        let restarted = make_engine(&rt, restart_dir.path(), restart_ops.clone());
        let report = restarted.recover().unwrap().expect("сохранённый журнал должен восстановиться");
        assert!(report.is_clean(), "{:?}", report.failed);
        assert_eq!(report.undone.len(), 1);
        assert_eq!(restart_ops.current(), prior);
        assert_eq!(restart_ops.writes(), vec![prior.clone()]);
        assert!(!journal_exists(restart_dir.path()));
        assert!(restarted.recover().unwrap().is_none());
        assert_eq!(restart_ops.writes(), vec![prior]);

        watch.abort();
        rt.shutdown_timeout(Duration::from_millis(200));
    }
}
