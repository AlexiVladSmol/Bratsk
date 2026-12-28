//! Bratsk — окно приложения.
// В релизной сборке под Windows не показываем консольное окно.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod app;
mod form;
mod util;

use std::sync::Arc;

use bratsk_app::{default_secret_store, Engine, LogBuffer, Settings};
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

    let engine = Arc::new(Engine::new(
        rt.handle().clone(),
        bratsk_platform::default_state_dir(),
        bratsk_platform::system_ops(),
    ));
    match engine.recover() {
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

    // SIGINT/SIGTERM в Linux: отменить работу и попросить окно закрыться;
    // окончательный откат выполняет единый путь on_exit/stop_and_wait.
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
    let result = eframe::run_native(
        "Bratsk",
        options,
        Box::new(move |cc| {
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
    rt.shutdown_timeout(shutdown.remaining_budget());
    result
}

#[cfg(unix)]
async fn watch_shutdown_signals(engine: Arc<Engine>, shutdown: Arc<app::ShutdownController>) {
    use tokio::signal::unix::{signal, SignalKind};
    let mut sigint = match signal(SignalKind::interrupt()) {
        Ok(s) => s,
        Err(e) => {
            warn!("не удалось установить обработчик SIGINT: {e}");
            return;
        }
    };
    let mut sigterm = match signal(SignalKind::terminate()) {
        Ok(s) => s,
        Err(e) => {
            warn!("не удалось установить обработчик SIGTERM: {e}");
            return;
        }
    };
    loop {
        let (name, alive) = tokio::select! {
            r = sigint.recv() => ("SIGINT", r.is_some()),
            r = sigterm.recv() => ("SIGTERM", r.is_some()),
        };
        if !alive {
            break;
        }
        info!("получен {name}: остановка Bratsk и закрытие окна");
        engine.stop();
        shutdown.request_close();
    }
}
