//! Bratsk — окно приложения.
// В релизной сборке под Windows не показываем консольное окно.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod app;
mod form;
mod util;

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
    if let Some(e) = &settings.file_load_error {
        error!(
            "файл настроек повреждён ({e}); автосохранение заблокировано, чтобы не затереть оригинал. \
             Исправьте {} или выполните явный сброс.",
            settings_path.display()
        );
    }
    info!("Bratsk {} — настройки: {}", env!("CARGO_PKG_VERSION"), settings_path.display());

    let engine =
        Engine::new(rt.handle().clone(), bratsk_platform::default_state_dir(), bratsk_platform::system_ops());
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
    let result = eframe::run_native(
        "Bratsk",
        options,
        Box::new(move |cc| {
            Ok(Box::new(app::BratskApp::new(cc, engine, settings, settings_path, secrets, log)))
        }),
    );
    drop(rt);
    result
}
