//! Bratsk — окно приложения.
// В релизной сборке под Windows не показываем консольное окно.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod app;
mod form;
mod local_proxy;
mod palette;
mod util;

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bratsk_app::settings::{backup_path, corrupt_backup_path, pending_path};
use bratsk_app::{default_secret_store, Engine, LogBuffer, SecretStore, Settings};
use eframe::egui::{self, RichText};
use tracing::{error, info, warn};
use tracing_subscriber::prelude::*;
use tracing_subscriber::EnvFilter;

fn path_present(path: &Path) -> bool {
    path.try_exists().unwrap_or_default()
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct RecoveryFlags {
    marker: bool,
    backup: bool,
}

fn read_recovery_flags(settings_path: &Path) -> RecoveryFlags {
    RecoveryFlags {
        marker: path_present(&pending_path(settings_path)),
        backup: path_present(&backup_path(settings_path)),
    }
}

fn recovery_flags_id(settings_path: &Path) -> egui::Id {
    egui::Id::unique(("bratsk-recovery-flags", settings_path.to_path_buf()))
}

fn store_recovery_flags(ctx: &egui::Context, settings_path: &Path, flags: RecoveryFlags) {
    ctx.data_mut(|data| data.insert_temp(recovery_flags_id(settings_path), flags));
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RecoveryAction {
    RecoverPending,
    RestoreBackup,
    Reset,
}

/// Ограничивает удаление секретов при явном восстановлении пространством ключей
/// Bratsk: маркер — файл в каталоге настроек, и произвольный ключ из него не
/// должен приводить к удалению чужих записей хранилища.
struct RecoverySecrets {
    inner: Arc<dyn SecretStore>,
}

impl SecretStore for RecoverySecrets {
    fn get(&self, key: &str) -> io::Result<Option<String>> {
        self.inner.get(key)
    }

    fn set(&self, key: &str, secret: &str) -> io::Result<()> {
        self.inner.set(key, secret)
    }

    fn delete(&self, key: &str) -> io::Result<()> {
        if !key.starts_with("Bratsk/") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "маркер незавершённого сохранения ссылается на ключ вне хранилища Bratsk; \
                 удаление паролей остановлено, выберите явный сброс",
            ));
        }
        self.inner.delete(key)
    }

    fn persistent(&self) -> bool {
        self.inner.persistent()
    }
}

/// Окно явного восстановления настроек: показывается вместо обычной формы,
/// если загрузка настроек выявила повреждённый файл или незавершённое сохранение.
/// Файлы и пароли изменяются только после явного подтверждения пользователя.
struct RecoveryApp {
    /// Движок остаётся остановленным до явного восстановления; доступ к нему
    /// нужен проверкам, что обычный запуск не происходит.
    #[allow(dead_code)]
    engine: Arc<Engine>,
    shutdown: Arc<app::ShutdownController>,
    settings_path: PathBuf,
    secrets: Arc<dyn SecretStore>,
    error: String,
    confirm: Option<RecoveryAction>,
    notice: Option<String>,
    resolved: bool,
    resolved_note: Option<String>,
}

impl RecoveryApp {
    fn new(
        cc: &eframe::CreationContext<'_>,
        engine: Arc<Engine>,
        shutdown: Arc<app::ShutdownController>,
        settings_path: PathBuf,
        secrets: Arc<dyn SecretStore>,
        error: String,
    ) -> Self {
        shutdown.attach(&cc.egui_ctx);
        cc.egui_ctx.set_pixels_per_point(cc.egui_ctx.pixels_per_point().max(1.0));
        cc.egui_ctx.all_styles_mut(|style| {
            style.spacing.item_spacing = egui::vec2(8.0, 6.0);
            style.spacing.button_padding = egui::vec2(10.0, 4.0);
        });
        let flags = read_recovery_flags(&settings_path);
        store_recovery_flags(&cc.egui_ctx, &settings_path, flags);
        Self {
            engine,
            shutdown,
            settings_path,
            secrets,
            error,
            confirm: None,
            notice: None,
            resolved: false,
            resolved_note: None,
        }
    }

    fn cached_flags(&self, ctx: &egui::Context) -> RecoveryFlags {
        let id = recovery_flags_id(&self.settings_path);
        if let Some(flags) = ctx.data(|data| data.get_temp::<RecoveryFlags>(id)) {
            return flags;
        }
        // Прямая конструкция без `RecoveryApp::new` (например, в тестах):
        // заполняем снимок один раз, дальше кадры читают только кэш.
        let flags = read_recovery_flags(&self.settings_path);
        store_recovery_flags(ctx, &self.settings_path, flags);
        flags
    }

    fn refresh_flags(&self, ctx: &egui::Context) -> RecoveryFlags {
        let flags = read_recovery_flags(&self.settings_path);
        store_recovery_flags(ctx, &self.settings_path, flags);
        flags
    }

    fn execute(&mut self, action: RecoveryAction, ctx: &egui::Context) {
        self.confirm = None;
        // Перепроверяем доступность исходных файлов непосредственно перед
        // изменяющим действием, чтобы не опираться на устаревший снимок экрана.
        let previous = self.cached_flags(ctx);
        let flags = self.refresh_flags(ctx);
        let unavailable = match action {
            RecoveryAction::RecoverPending if !flags.marker => Some(format!(
                "Действие не выполнено: маркер {} не найден; файлы не изменены.",
                pending_path(&self.settings_path).display()
            )),
            RecoveryAction::RestoreBackup if !flags.backup => Some(format!(
                "Действие не выполнено: резервная копия {} не найдена; файлы не изменены.",
                backup_path(&self.settings_path).display()
            )),
            _ => None,
        };
        if let Some(message) = unavailable {
            self.notice = Some(message);
            return;
        }
        if flags != previous {
            self.notice = Some(format!(
                "Действие не выполнено: после подтверждения изменились признаки восстановления \
                 (маркер: {}, резервная копия: {}); файлы не изменены, пароли не изменены. \
                 Проверьте актуальные последствия и подтвердите действие заново.",
                if flags.marker { "найден" } else { "не найден" },
                if flags.backup { "найдена" } else { "не найдена" },
            ));
            return;
        }
        let secrets = RecoverySecrets { inner: self.secrets.clone() };
        let result = match action {
            RecoveryAction::RecoverPending => Settings::recover_pending(&self.settings_path, &secrets),
            RecoveryAction::RestoreBackup => Settings::restore_backup(&self.settings_path, &secrets),
            RecoveryAction::Reset => Settings::reset_corrupt(&self.settings_path),
        };
        // Обновляем признаки состояния файлов после любой попытки действия.
        self.refresh_flags(ctx);
        match result {
            Ok(settings) => {
                if let Some(detail) = settings.file_load_error {
                    error!("после восстановления настройки всё ещё требуют решения: {detail}");
                    self.notice = Some(format!("Настройки пока не согласованы: {detail}"));
                    return;
                }
                self.resolved = true;
                self.notice = None;
                self.resolved_note = if settings.secret_load_errors.is_empty() {
                    None
                } else {
                    Some(format!(
                        "Файл настроек согласован, но не все пароли удалось загрузить ({}). \
                         Разблокируйте хранилище паролей при следующем запуске Bratsk.",
                        settings.secret_load_errors.len()
                    ))
                };
                info!("настройки восстановлены; обычная форма будет доступна после перезапуска");
            }
            Err(e) => {
                error!("не удалось восстановить настройки: {e}");
                self.notice = Some(format!("Действие не выполнено: {e}"));
            }
        }
    }

    fn path_line(ui: &mut egui::Ui, label: &str, path: &Path) {
        ui.label(label);
        ui.add(egui::Label::new(RichText::new(path.display().to_string()).monospace()).wrap());
    }

    fn recovery_ui(&mut self, ui: &mut egui::Ui) {
        let palette = palette::current(ui);
        ui.colored_label(palette.error, RichText::new("Не удалось безопасно загрузить настройки.").strong());
        ui.add_space(4.0);
        ui.label(
            "Файл настроек повреждён или прошлое сохранение было прервано. Профили, пароли и файл \
             настроек могут не соответствовать друг другу. Обычная форма и автосохранение \
             заблокированы, чтобы не использовать несогласованный набор и не изменить исходные \
             файлы без вашего решения.",
        );
        ui.add_space(6.0);
        ui.label("Причина:");
        ui.add(egui::Label::new(RichText::new(&self.error).monospace()).wrap());
        ui.add_space(8.0);
        ui.strong("Файлы");
        Self::path_line(ui, "Настройки:", &self.settings_path);
        Self::path_line(ui, "Резервная копия без паролей:", &backup_path(&self.settings_path));
        Self::path_line(
            ui,
            "Копия текущего файла при восстановлении или сбросе:",
            &corrupt_backup_path(&self.settings_path),
        );
        Self::path_line(ui, "Маркер незавершённого сохранения:", &pending_path(&self.settings_path));
        let flags = self.cached_flags(ui.ctx());
        ui.label(format!(
            "Маркер: {} · резервная копия: {}",
            if flags.marker { "найден" } else { "не найден" },
            if flags.backup { "найдена" } else { "не найдена" }
        ));

        if let Some(notice) = &self.notice {
            ui.add_space(6.0);
            ui.add(egui::Label::new(RichText::new(notice).color(palette.error)).wrap());
        }

        ui.add_space(8.0);
        if let Some(action) = self.confirm {
            self.confirm_ui(ui, action);
            return;
        }

        ui.strong("Выберите действие");
        let marker = flags.marker;
        let backup = flags.backup;
        let mut chosen = None;
        let mut exit = false;

        if marker {
            let label = if backup {
                "Восстановить после прерванного сохранения из резервной копии"
            } else {
                "Восстановить после прерванного сохранения (резервная копия не найдена — будут настройки по умолчанию)"
            };
            if ui.button(label).clicked() {
                chosen = Some(RecoveryAction::RecoverPending);
            }
            ui.weak("Затронутые пароли будут удалены из хранилища; их потребуется ввести повторно.");
        } else if backup {
            if ui.button("Восстановить из резервной копии").clicked() {
                chosen = Some(RecoveryAction::RestoreBackup);
            }
        } else {
            ui.weak(format!(
                "Восстановление из копии недоступно: {} не найдена.",
                backup_path(&self.settings_path).display()
            ));
        }

        if ui
            .button("Явный сброс к настройкам по умолчанию")
            .on_hover_text("Текущий файл будет сохранён как копия .corrupt, а не удалён")
            .clicked()
        {
            chosen = Some(RecoveryAction::Reset);
        }
        if ui
            .button("Выйти без изменений")
            .on_hover_text("Файлы настроек, резервные копии и пароли не изменяются")
            .clicked()
        {
            exit = true;
        }

        if exit {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
        }
        if let Some(action) = chosen {
            self.notice = None;
            self.confirm = Some(action);
        }
    }

    fn confirm_ui(&mut self, ui: &mut egui::Ui, action: RecoveryAction) {
        let palette = palette::current(ui);
        let flags = self.cached_flags(ui.ctx());
        let marker = flags.marker;
        let backup = flags.backup;
        ui.heading("Подтверждение");
        match action {
            RecoveryAction::RecoverPending => {
                ui.label("Восстановление после прерванного сохранения:");
                if backup {
                    ui.label(format!(
                        "Настройки будут восстановлены из резервной копии {}.",
                        backup_path(&self.settings_path).display()
                    ));
                } else {
                    ui.colored_label(
                        palette.warning,
                        format!(
                            "Резервная копия {} не найдена — будут возвращены настройки по \
                             умолчанию.",
                            backup_path(&self.settings_path).display()
                        ),
                    );
                }
                ui.label(format!(
                    "Текущий файл настроек (если существует) будет сохранён в {} и не будет удалён.",
                    corrupt_backup_path(&self.settings_path).display()
                ));
                ui.label(format!(
                    "Маркер {} и временный файл будут удалены только после успешного восстановления.",
                    pending_path(&self.settings_path).display()
                ));
                ui.colored_label(
                    palette.error,
                    "Внимание: затронутые пароли при восстановлении удаляются из хранилища \
                     паролей, и их потребуется ввести повторно. Неизменённые профили сохранят \
                     свои пароли.",
                );
            }
            RecoveryAction::RestoreBackup => {
                ui.label(format!(
                    "Настройки будут восстановлены из резервной копии {}.",
                    backup_path(&self.settings_path).display()
                ));
                ui.label(format!(
                    "Текущий файл настроек (если существует) будет сохранён в {} и не будет удалён.",
                    corrupt_backup_path(&self.settings_path).display()
                ));
                if marker {
                    ui.colored_label(
                        palette.warning,
                        format!(
                            "Обнаружен маркер {}: восстановление снимет его.",
                            pending_path(&self.settings_path).display()
                        ),
                    );
                }
                ui.colored_label(
                    palette.error,
                    "Внимание: если при восстановлении обнаружен маркер незавершённого сохранения, \
                     затронутые пароли удаляются из хранилища паролей, и их потребуется ввести \
                     повторно. Резервная копия не содержит паролей; остальные пароли загружаются \
                     из хранилища.",
                );
            }
            RecoveryAction::Reset => {
                ui.label(format!(
                    "Текущий файл настроек (если существует) будет перемещён в {} и не будет удалён.",
                    corrupt_backup_path(&self.settings_path).display()
                ));
                ui.label(format!(
                    "Маркер {} и временный файл будут удалены, Bratsk вернётся к настройкам по \
                     умолчанию; профили из файла не сохранятся. Пароли из хранилища сброс не удаляет.",
                    pending_path(&self.settings_path).display()
                ));
                ui.colored_label(
                    palette.warning,
                    "Если нужно сохранить возможность вернуться к текущим настройкам, сначала \
                     закройте окно без изменений и сохраните копию файлов вручную.",
                );
            }
        }

        ui.add_space(8.0);
        let confirm_label = match action {
            RecoveryAction::RecoverPending | RecoveryAction::RestoreBackup => "Подтвердить восстановление",
            RecoveryAction::Reset => "Подтвердить сброс",
        };
        let mut confirm = false;
        let mut cancel = false;
        ui.horizontal(|ui| {
            if ui.button(confirm_label).clicked() {
                confirm = true;
            }
            if ui.button("Отменить").clicked() {
                cancel = true;
            }
        });
        if cancel {
            self.confirm = None;
        }
        if confirm {
            self.execute(action, ui.ctx());
        }
    }

    fn resolved_ui(&mut self, ui: &mut egui::Ui) {
        let palette = palette::current(ui);
        ui.colored_label(palette.success, RichText::new("Настройки восстановлены и согласованы.").strong());
        ui.add_space(6.0);
        ui.label(
            "Обычная форма и автосохранение станут доступны после повторного запуска Bratsk — \
             закройте окно и запустите Bratsk снова.",
        );
        if let Some(note) = &self.resolved_note {
            ui.add_space(6.0);
            ui.add(egui::Label::new(RichText::new(note).color(palette.warning)).wrap());
        }
        ui.add_space(8.0);
        if ui.button("Закрыть").clicked() {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }
}

impl eframe::App for RecoveryApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        if self.shutdown.close_requested() {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
        }
        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                ui.add_space(8.0);
                ui.heading("Bratsk — восстановление настроек");
                ui.separator();
                if self.resolved {
                    self.resolved_ui(ui);
                } else {
                    self.recovery_ui(ui);
                }
            });
        });
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if self.resolved {
            info!("настройки восстановлены; окно восстановления закрыто");
        } else {
            info!("окно восстановления настроек закрыто без изменений");
        }
        let _ = self.shutdown.stop_and_wait();
    }
}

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
    let loaded = Settings::load(&settings_path, secrets.as_ref());
    let recovery_error = match &loaded {
        Ok(s) => s.file_load_error.clone(),
        Err(e) => Some(format!("не удалось прочитать настройки: {e}")),
    };
    let settings = match loaded {
        Ok(s) => s,
        Err(e) => {
            error!("не удалось прочитать настройки ({e}) — используются настройки по умолчанию");
            Settings::default()
        }
    };
    if let Some(e) = &settings.file_load_error {
        error!(
            "файл настроек повреждён ({e}); автосохранение заблокировано, чтобы не затереть оригинал. \
             Исправьте {} или выполните явный сброс.",
            settings_path.display()
        );
    }
    if recovery_error.is_some() {
        warn!("требуется явное восстановление настроек; обычная форма и автосохранение заблокированы");
    }
    info!("Bratsk {} — настройки: {}", env!("CARGO_PKG_VERSION"), settings_path.display());

    let (engine, recovered) = app::engine_with_recovery_and_profiles(
        rt.handle().clone(),
        bratsk_platform::default_state_dir(),
        bratsk_platform::system_ops(),
        &settings.profiles,
    );
    match recovered {
        Ok(Some(r)) if r.is_clean() => {
            let undone: Vec<String> = r.undone.iter().map(|item| engine.redact_text(item)).collect();
            warn!(
                "прошлый сеанс завершился аварийно — системные настройки восстановлены: {}",
                undone.join("; ")
            )
        }
        Ok(Some(r)) => {
            let undone: Vec<String> = r.undone.iter().map(|item| engine.redact_text(item)).collect();
            let failed: Vec<String> = r.failed.iter().map(|message| engine.redact_text(message)).collect();
            warn!("восстановление после сбоя: откатано {:?}, ошибки {:?}", undone, failed);
        }
        Ok(None) => {}
        Err(e) => {
            let error = engine.redact_text(&e.to_string());
            warn!("проверка журнала изменений: {error}");
        }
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
    // цикла событий, пока окно гарантированно уже уничтожено. Слот привязан к
    // главному потоку: `SessionShutdownHook` намеренно `!Send`/`!Sync`, а
    // `AppCreator` у `eframe::run_native` не требует `Send`.
    #[cfg(windows)]
    let window_hook_slot: std::rc::Rc<
        std::cell::RefCell<Option<bratsk_platform::emergency::window::SessionShutdownHook>>,
    > = std::rc::Rc::new(std::cell::RefCell::new(None));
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
                        *window_hook_install.borrow_mut() = Some(hook);
                    }
                    Err(e) => error!("не удалось установить обработчик завершения сеанса Windows: {e}"),
                }
            }
            if let Some(error) = recovery_error {
                Ok(Box::new(RecoveryApp::new(cc, app_engine, app_shutdown, settings_path, secrets, error)))
            } else {
                Ok(Box::new(app::BratskApp::new(
                    cc,
                    app_engine,
                    app_shutdown,
                    settings,
                    settings_path,
                    secrets,
                    log,
                )))
            }
        }),
    );
    // Подстраховка, если on_exit не успел или окно ещё не создано: тот же
    // контроллер с общим дедлайном, без второго отката и без бесконечного
    // ожидания блокирующих операций при завершении процесса.
    let _ = shutdown.stop_and_wait();
    #[cfg(windows)]
    {
        let _ = window_hook_slot.borrow_mut().take();
    }
    rt.shutdown_timeout(shutdown.remaining_budget());
    result
}

#[cfg(test)]
mod recovery_tests {
    use super::*;
    use std::collections::{HashMap, HashSet};
    use std::fs;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::time::Duration;

    use bratsk_app::engine::ShutdownOutcome;
    use bratsk_app::Status;
    use bratsk_core::{ProxyKind, ProxyProfile};
    use eframe::App as _;

    use crate::app::test_support::{
        journal_exists, make_engine, prior_proxy, runtime, test_settings, wait_for, FakeOps,
    };

    const OLD_OFFICE: &str = "synthetic-gui-old-office-secret";
    const OLD_HOME: &str = "synthetic-gui-old-home-secret";
    const NEW_OFFICE: &str = "synthetic-gui-new-office-secret";
    const FOREIGN_SECRET: &str = "synthetic-gui-foreign-secret";
    const ORPHAN_SECRET: &str = "synthetic-gui-orphan-secret";
    const ALL_SECRETS: [&str; 5] = [OLD_OFFICE, OLD_HOME, NEW_OFFICE, FOREIGN_SECRET, ORPHAN_SECRET];

    static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let n = NEXT_DIR.fetch_add(1, Ordering::SeqCst);
            let path =
                std::env::temp_dir().join(format!("bratsk-gui-recovery-{}-{n}-{tag}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[derive(Default)]
    struct StoreState {
        map: HashMap<String, String>,
        sets: Vec<(String, String)>,
        deletes: Vec<String>,
        fail_delete: HashSet<String>,
    }

    /// Имитация хранилища паролей: только память, синтетические значения.
    #[derive(Default)]
    struct SpyStore(Mutex<StoreState>);

    impl SpyStore {
        fn value(&self, key: &str) -> Option<String> {
            self.0.lock().unwrap().map.get(key).cloned()
        }

        fn put(&self, key: &str, value: &str) {
            self.0.lock().unwrap().map.insert(key.into(), value.into());
        }

        fn fail_delete(&self, key: &str) {
            self.0.lock().unwrap().fail_delete.insert(key.into());
        }

        fn allow_delete(&self, key: &str) {
            self.0.lock().unwrap().fail_delete.remove(key);
        }

        fn snapshot(&self) -> HashMap<String, String> {
            self.0.lock().unwrap().map.clone()
        }

        fn sets(&self) -> Vec<(String, String)> {
            self.0.lock().unwrap().sets.clone()
        }

        fn deletes(&self) -> Vec<String> {
            self.0.lock().unwrap().deletes.clone()
        }

        fn clear_log(&self) {
            let mut s = self.0.lock().unwrap();
            s.sets.clear();
            s.deletes.clear();
        }
    }

    impl SecretStore for SpyStore {
        fn get(&self, key: &str) -> io::Result<Option<String>> {
            Ok(self.0.lock().unwrap().map.get(key).cloned())
        }

        fn set(&self, key: &str, secret: &str) -> io::Result<()> {
            let mut s = self.0.lock().unwrap();
            s.sets.push((key.into(), secret.into()));
            s.map.insert(key.into(), secret.into());
            Ok(())
        }

        fn delete(&self, key: &str) -> io::Result<()> {
            let mut s = self.0.lock().unwrap();
            s.deletes.push(key.into());
            if s.fail_delete.contains(key) {
                return Err(io::Error::other("synthetic delete failure"));
            }
            s.map.remove(key);
            Ok(())
        }

        fn persistent(&self) -> bool {
            true
        }
    }

    fn profile(name: &str, password: Option<&str>) -> ProxyProfile {
        ProxyProfile {
            name: name.into(),
            kind: ProxyKind::Http,
            host: "10.0.0.5".into(),
            port: 3128,
            username: Some("ivan".into()),
            password: password.map(Into::into),
            tls: false,
            tls_server_name: None,
            tls_ca_file: None,
            tls_split: true,
        }
    }

    fn seed_two_profiles(path: &Path, store: &Arc<SpyStore>) -> Settings {
        let mut v1 = Settings { listen: "127.0.0.1:19091".parse().unwrap(), ..Settings::default() };
        v1.profiles.push(profile("office", Some(OLD_OFFICE)));
        v1.profiles.push(profile("home", Some(OLD_HOME)));
        v1.active_profile = Some("office".into());
        v1.save(path, store.as_ref(), &[]).unwrap();
        let mut v2 = v1.clone();
        v2.listen = "127.0.0.1:19092".parse().unwrap();
        v2.save(path, store.as_ref(), &[]).unwrap();
        store.clear_log();
        v2
    }

    fn write_pending(path: &Path, keys: &[&str]) {
        let list = keys.iter().map(|key| format!("\"{key}\"")).collect::<Vec<_>>().join(", ");
        fs::write(pending_path(path), format!("version = 1\nsecret_keys = [{list}]\n")).unwrap();
    }

    fn test_engine(rt: &tokio::runtime::Runtime, dir: &Path) -> Arc<Engine> {
        Arc::new(Engine::new(
            rt.handle().clone(),
            dir.join("state"),
            Arc::new(bratsk_platform::journal::UnsupportedOps),
        ))
    }

    fn shared_shutdown(engine: &Arc<Engine>) -> Arc<app::ShutdownController> {
        Arc::new(app::ShutdownController::new(engine.clone()))
    }

    fn recovery_app(
        engine: Arc<Engine>,
        shutdown: Arc<app::ShutdownController>,
        path: &Path,
        store: &Arc<SpyStore>,
        error: String,
    ) -> RecoveryApp {
        let secrets: Arc<dyn SecretStore> = store.clone();
        RecoveryApp {
            engine,
            shutdown,
            settings_path: path.to_path_buf(),
            secrets,
            error,
            confirm: None,
            notice: None,
            resolved: false,
            resolved_note: None,
        }
    }

    fn requests_close(output: &egui::FullOutput) -> bool {
        output
            .viewport_output
            .values()
            .any(|v| v.commands.iter().any(|c| matches!(c, egui::ViewportCommand::Close)))
    }

    fn dir_snapshot(dir: &Path) -> HashMap<PathBuf, Vec<u8>> {
        fn walk(dir: &Path, out: &mut HashMap<PathBuf, Vec<u8>>) {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    walk(&path, out);
                } else {
                    out.insert(path.clone(), fs::read(&path).unwrap());
                }
            }
        }
        let mut out = HashMap::new();
        walk(dir, &mut out);
        out
    }

    fn render(app: &mut RecoveryApp, ctx: &egui::Context, events: Vec<egui::Event>) -> egui::FullOutput {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1200.0, 900.0))),
            focused: true,
            events,
            ..Default::default()
        };
        let mut frame = eframe::Frame::_new_kittest();
        let mut output = ctx.run_ui(input, |ui| app.ui(ui, &mut frame));
        output.textures_delta.clear();
        output
    }

    fn collect_texts(shape: &egui::Shape, out: &mut Vec<(String, egui::Rect)>) {
        match shape {
            egui::Shape::Text(text) => {
                let rect = egui::Rect::from_min_size(text.pos, text.galley.size());
                out.push((text.galley.text().to_string(), rect));
            }
            egui::Shape::Vec(shapes) => {
                for shape in shapes {
                    collect_texts(shape, out);
                }
            }
            _ => {}
        }
    }

    fn texts(output: &egui::FullOutput) -> Vec<(String, egui::Rect)> {
        let mut out = Vec::new();
        for clipped in &output.shapes {
            collect_texts(&clipped.shape, &mut out);
        }
        out
    }

    fn normalize(text: &str) -> String {
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    fn ui_text(output: &egui::FullOutput) -> String {
        texts(output).into_iter().map(|(text, _)| text).collect::<Vec<_>>().join("\n")
    }

    fn find_label_pos(output: &egui::FullOutput, label: &str) -> Option<egui::Pos2> {
        let needle = normalize(label);
        texts(output)
            .into_iter()
            .find(|(text, _)| normalize(text).contains(&needle))
            .map(|(_, rect)| rect.center())
    }

    fn click_label(app: &mut RecoveryApp, ctx: &egui::Context, label: &str) -> egui::FullOutput {
        let output = render(app, ctx, Vec::new());
        let pos = find_label_pos(&output, label).unwrap_or_else(|| {
            panic!("не найдена кнопка «{label}»; отрисованные тексты:\n{}", ui_text(&output))
        });
        let _ = render(app, ctx, vec![egui::Event::PointerMoved(pos)]);
        let _ = render(
            app,
            ctx,
            vec![egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed: true,
                modifiers: egui::Modifiers::default(),
            }],
        );
        render(
            app,
            ctx,
            vec![egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: egui::Modifiers::default(),
            }],
        )
    }

    fn assert_no_secret_in_text(text: &str, place: &str) {
        for secret in ALL_SECRETS {
            assert!(!text.contains(secret), "секрет в {place}: {text}");
        }
    }

    fn assert_no_secret_in_dir(dir: &Path, context: &str) {
        for (path, bytes) in dir_snapshot(dir) {
            let text = String::from_utf8_lossy(&bytes);
            assert_no_secret_in_text(&text, &format!("{context}: {}", path.display()));
        }
    }

    fn assert_stopped(app: &RecoveryApp) {
        assert!(
            matches!(app.engine.status(), bratsk_app::Status::Stopped),
            "движок не должен запускаться до разрешения настроек: {:?}",
            app.engine.status()
        );
    }

    fn assert_requests_new_confirmation(notice: &str, context: &str) {
        assert_no_secret_in_text(notice, context);
        let lower = notice.to_lowercase();
        assert!(
            lower.contains("подтверд"),
            "{context}: сообщение должно ясно просить новое явное подтверждение: {notice}"
        );
    }

    fn assert_cached_flags(
        app: &RecoveryApp,
        ctx: &egui::Context,
        marker: bool,
        backup: bool,
        context: &str,
    ) {
        let flags = app.cached_flags(ctx);
        assert_eq!(flags.marker, marker, "{context}: неверный кэш маркера");
        assert_eq!(flags.backup, backup, "{context}: неверный кэш резервной копии");
    }

    #[test]
    fn recovery_ui_warns_and_requires_single_explicit_confirmation_without_autostart() {
        let dir = TempDir::new("confirm");
        let path = dir.path().join("settings.toml");
        let store = Arc::new(SpyStore::default());
        seed_two_profiles(&path, &store);
        store.put("Bratsk/office", NEW_OFFICE);
        write_pending(&path, &["Bratsk/office"]);

        let loaded = Settings::load(&path, store.as_ref()).unwrap();
        let error = loaded.file_load_error.clone().expect("маркер должен давать ошибку загрузки");
        let files_before = dir_snapshot(dir.path());
        let secrets_before = store.snapshot();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let engine = test_engine(&rt, dir.path());
        let shutdown = shared_shutdown(&engine);
        let mut app = recovery_app(engine, shutdown, &path, &store, error);
        let ctx = egui::Context::default();
        store.clear_log();

        let output = render(&mut app, &ctx, Vec::new());
        let screen = ui_text(&output);
        assert!(screen.contains("Bratsk — восстановление настроек"), "{screen}");
        assert!(screen.contains("Не удалось безопасно загрузить настройки"), "{screen}");
        assert!(screen.contains("незавершён"), "ошибка загрузки должна быть показана: {screen}");
        for path_to_show in [
            path.display().to_string(),
            backup_path(&path).display().to_string(),
            corrupt_backup_path(&path).display().to_string(),
            pending_path(&path).display().to_string(),
        ] {
            assert!(screen.contains(&path_to_show), "нет пути {path_to_show} в экране: {screen}");
        }
        assert!(screen.contains("Маркер: найден · резервная копия: найдена"), "{screen}");
        assert!(screen.contains("Выйти без изменений"), "{screen}");
        assert_no_secret_in_text(&screen, "экран восстановления");
        assert_stopped(&app);
        assert_eq!(dir_snapshot(dir.path()), files_before, "открытие экрана не должно менять файлы");
        assert_eq!(store.snapshot(), secrets_before, "открытие экрана не должно менять секреты");
        assert!(store.sets().is_empty(), "не должно быть записи секретов: {:?}", store.sets());
        assert!(store.deletes().is_empty(), "не должно быть удаления секретов: {:?}", store.deletes());

        click_label(&mut app, &ctx, "Восстановить после прерванного сохранения из резервной копии");
        assert!(matches!(app.confirm, Some(RecoveryAction::RecoverPending)));
        assert_stopped(&app);
        assert_eq!(dir_snapshot(dir.path()), files_before, "выбор действия не должен менять файлы");
        assert_eq!(store.snapshot(), secrets_before, "выбор действия не должен менять секреты");

        let output = render(&mut app, &ctx, Vec::new());
        let confirm = normalize(&ui_text(&output));
        assert!(confirm.contains("Подтверждение"), "{confirm}");
        assert!(confirm.contains("Внимание"), "нужно предупреждение о паролях: {confirm}");
        assert!(confirm.contains("затронутые пароли"), "{confirm}");
        assert!(confirm.contains("удаляются из хранилища паролей"), "{confirm}");
        assert!(confirm.contains("потребуется ввести повторно"), "{confirm}");
        assert!(confirm.contains("Подтвердить восстановление"), "{confirm}");
        assert!(confirm.contains("Отменить"), "{confirm}");
        assert_no_secret_in_text(&confirm, "подтверждение восстановления");
        assert_eq!(dir_snapshot(dir.path()), files_before, "экран подтверждения не меняет файлы");
        assert_eq!(store.snapshot(), secrets_before, "экран подтверждения не меняет секреты");

        click_label(&mut app, &ctx, "Подтвердить восстановление");
        assert!(app.resolved, "после подтверждения восстановление должно завершиться");
        assert!(app.confirm.is_none());
        assert!(app.notice.is_none(), "{:?}", app.notice);
        assert_stopped(&app);
        assert_eq!(store.deletes(), vec!["Bratsk/office".to_string()]);
        assert_env_not_written_in_store(&store, "после восстановления");
        assert_eq!(store.value("Bratsk/office"), None);
        assert_eq!(store.value("Bratsk/home").as_deref(), Some(OLD_HOME));
        assert!(!pending_path(&path).exists(), "маркер должен быть снят");
        assert_eq!(fs::read(&path).unwrap(), fs::read(backup_path(&path)).unwrap());
        assert!(corrupt_backup_path(&path).exists(), "текущий файл сохранён в .corrupt");
        assert_no_secret_in_dir(dir.path(), "после восстановления через GUI");

        let output = render(&mut app, &ctx, Vec::new());
        let resolved_screen = normalize(&ui_text(&output));
        assert!(resolved_screen.contains("Настройки восстановлены и согласованы"), "{resolved_screen}");
        assert!(resolved_screen.contains("после повторного запуска"), "{resolved_screen}");
        assert!(resolved_screen.contains("Закрыть"), "{resolved_screen}");
        assert!(
            !resolved_screen.contains("Подтвердить восстановление"),
            "после успеха повторное подтверждение недоступно: {resolved_screen}"
        );
        assert_no_secret_in_text(&resolved_screen, "экран после восстановления");

        let reopened = Settings::load(&path, store.as_ref()).unwrap();
        assert!(reopened.file_load_error.is_none(), "{:?}", reopened.file_load_error);
        assert!(reopened.secret_load_errors.is_empty(), "{:?}", reopened.secret_load_errors);
        assert_eq!(reopened.listen.port(), 19091);
        let office = reopened.profiles.iter().find(|p| p.name == "office").unwrap();
        assert_eq!(office.password, None);
        let home = reopened.profiles.iter().find(|p| p.name == "home").unwrap();
        assert_eq!(home.password.as_deref(), Some(OLD_HOME));

        let before_close = dir_snapshot(dir.path());
        let secrets_at_close = store.snapshot();
        let output = click_label(&mut app, &ctx, "Закрыть");
        assert!(
            output
                .viewport_output
                .values()
                .any(|v| v.commands.iter().any(|c| matches!(c, egui::ViewportCommand::Close))),
            "кнопка «Закрыть» должна запросить закрытие окна"
        );
        assert_eq!(dir_snapshot(dir.path()), before_close, "закрытие не должно писать файлы");
        assert_eq!(store.snapshot(), secrets_at_close, "секреты не меняются");
        assert_stopped(&app);
    }

    fn assert_env_not_written_in_store(store: &SpyStore, context: &str) {
        assert!(
            !store.sets().iter().any(|(key, _)| key.starts_with("Bratsk/")),
            "{context}: восстановление не должно записывать пароли: {:?}",
            store.sets()
        );
    }

    #[test]
    fn cancel_and_exit_without_changes_write_nothing() {
        let dir = TempDir::new("cancel");
        let path = dir.path().join("settings.toml");
        let store = Arc::new(SpyStore::default());
        seed_two_profiles(&path, &store);
        store.put("Bratsk/office", NEW_OFFICE);
        write_pending(&path, &["Bratsk/office"]);

        let loaded = Settings::load(&path, store.as_ref()).unwrap();
        let error = loaded.file_load_error.clone().unwrap();
        let files_before = dir_snapshot(dir.path());
        let secrets_before = store.snapshot();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let engine = test_engine(&rt, dir.path());
        let shutdown = shared_shutdown(&engine);
        let mut app = recovery_app(engine, shutdown, &path, &store, error);
        let ctx = egui::Context::default();
        store.clear_log();

        click_label(&mut app, &ctx, "Восстановить после прерванного сохранения из резервной копии");
        assert!(matches!(app.confirm, Some(RecoveryAction::RecoverPending)));
        click_label(&mut app, &ctx, "Отменить");
        assert!(app.confirm.is_none());
        assert!(!app.resolved);
        assert_stopped(&app);
        assert_eq!(dir_snapshot(dir.path()), files_before, "отмена не должна менять файлы");
        assert_eq!(store.snapshot(), secrets_before, "отмена не должна менять секреты");
        assert!(store.sets().is_empty());
        assert!(store.deletes().is_empty());

        let output = click_label(&mut app, &ctx, "Выйти без изменений");
        assert!(
            output
                .viewport_output
                .values()
                .any(|v| v.commands.iter().any(|c| matches!(c, egui::ViewportCommand::Close))),
            "выход без изменений должен запросить закрытие окна"
        );
        assert!(!app.resolved);
        assert_stopped(&app);
        assert_eq!(dir_snapshot(dir.path()), files_before, "выход не должен менять файлы");
        assert_eq!(store.snapshot(), secrets_before, "выход не должен менять секреты");
        assert!(store.sets().is_empty());
        assert!(store.deletes().is_empty());

        <RecoveryApp as eframe::App>::on_exit(&mut app, None);
        assert_stopped(&app);
        assert_eq!(dir_snapshot(dir.path()), files_before, "закрытие окна не должно менять файлы");
        assert_eq!(store.snapshot(), secrets_before, "закрытие окна не должно менять секреты");

        let reopened = Settings::load(&path, store.as_ref()).unwrap();
        let reopened_err = reopened
            .file_load_error
            .as_deref()
            .expect("после отказа маркер должен по-прежнему требовать восстановления");
        assert!(reopened_err.contains("незавершён"), "{reopened_err}");
        assert_no_secret_in_text(reopened_err, "ошибка повторного открытия");
    }

    #[test]
    fn restore_backup_action_recovers_corrupt_file_without_touching_secrets() {
        let dir = TempDir::new("restore");
        let path = dir.path().join("settings.toml");
        let store = Arc::new(SpyStore::default());
        seed_two_profiles(&path, &store);
        let corrupt = b"this is not valid toml {{{{";
        fs::write(&path, corrupt).unwrap();
        let backup_before = fs::read(backup_path(&path)).unwrap();
        let secrets_before = store.snapshot();

        let loaded = Settings::load(&path, store.as_ref()).unwrap();
        let error = loaded.file_load_error.clone().expect("повреждённый файл даёт ошибку");
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let engine = test_engine(&rt, dir.path());
        let shutdown = shared_shutdown(&engine);
        let mut app = recovery_app(engine, shutdown, &path, &store, error);
        let ctx = egui::Context::default();
        store.clear_log();

        let output = render(&mut app, &ctx, Vec::new());
        let screen = normalize(&ui_text(&output));
        assert!(screen.contains("Маркер: не найден · резервная копия: найдена"), "{screen}");
        assert!(screen.contains("Восстановить из резервной копии"), "{screen}");
        assert!(!screen.contains("Восстановить после прерванного сохранения"), "{screen}");

        click_label(&mut app, &ctx, "Восстановить из резервной копии");
        assert!(matches!(app.confirm, Some(RecoveryAction::RestoreBackup)));
        assert_eq!(fs::read(&path).unwrap(), corrupt, "выбор действия не меняет файл");
        assert_eq!(store.snapshot(), secrets_before, "выбор действия не меняет секреты");

        let output = render(&mut app, &ctx, Vec::new());
        let confirm = normalize(&ui_text(&output));
        assert!(confirm.contains("Подтвердить восстановление"), "{confirm}");
        assert!(confirm.contains("затронутые пароли"), "{confirm}");
        assert!(confirm.contains("потребуется ввести повторно"), "{confirm}");
        assert_no_secret_in_text(&confirm, "подтверждение резервной копии");

        click_label(&mut app, &ctx, "Подтвердить восстановление");
        assert!(app.resolved, "восстановление из резервной копии должно завершиться");
        assert_stopped(&app);
        assert_eq!(fs::read(&path).unwrap(), backup_before, "должна вернуться резервная копия");
        assert_eq!(fs::read(corrupt_backup_path(&path)).unwrap(), corrupt);
        assert!(store.deletes().is_empty(), "без маркера пароли не удаляются: {:?}", store.deletes());
        assert!(store.sets().is_empty(), "восстановление не записывает пароли: {:?}", store.sets());
        assert_eq!(store.snapshot(), secrets_before);
        assert_no_secret_in_dir(dir.path(), "после восстановления из резервной копии");

        let reopened = Settings::load(&path, store.as_ref()).unwrap();
        assert!(reopened.file_load_error.is_none(), "{:?}", reopened.file_load_error);
        assert!(reopened.secret_load_errors.is_empty(), "{:?}", reopened.secret_load_errors);
        assert_eq!(reopened.listen.port(), 19091);
        assert_eq!(reopened.profiles[0].password.as_deref(), Some(OLD_OFFICE));
        assert_eq!(reopened.profiles[1].password.as_deref(), Some(OLD_HOME));
    }

    #[test]
    fn reset_action_requires_confirmation_and_preserves_secrets_and_corrupt_copy() {
        let dir = TempDir::new("reset");
        let path = dir.path().join("settings.toml");
        let store = Arc::new(SpyStore::default());
        seed_two_profiles(&path, &store);
        store.put("Bratsk/office", NEW_OFFICE);
        write_pending(&path, &["Bratsk/office"]);
        let current = fs::read(&path).unwrap();
        let secrets_before = store.snapshot();
        let files_before = dir_snapshot(dir.path());

        let loaded = Settings::load(&path, store.as_ref()).unwrap();
        let error = loaded.file_load_error.clone().unwrap();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let engine = test_engine(&rt, dir.path());
        let shutdown = shared_shutdown(&engine);
        let mut app = recovery_app(engine, shutdown, &path, &store, error);
        let ctx = egui::Context::default();
        store.clear_log();

        click_label(&mut app, &ctx, "Явный сброс к настройкам по умолчанию");
        assert!(matches!(app.confirm, Some(RecoveryAction::Reset)));
        assert_eq!(dir_snapshot(dir.path()), files_before, "выбор сброса не меняет файлы");
        let output = render(&mut app, &ctx, Vec::new());
        let confirm = normalize(&ui_text(&output));
        assert!(confirm.contains("Подтвердить сброс"), "{confirm}");
        assert!(confirm.contains("Пароли из хранилища сброс не удаляет"), "{confirm}");
        assert!(confirm.contains("не будет удалён"), "{confirm}");
        assert_no_secret_in_text(&confirm, "подтверждение сброса");

        click_label(&mut app, &ctx, "Подтвердить сброс");
        assert!(app.resolved, "явный сброс должен завершиться");
        assert_stopped(&app);
        assert!(!path.exists(), "файл настроек должен быть перенесён");
        assert!(!pending_path(&path).exists(), "маркер должен быть снят");
        assert_eq!(fs::read(corrupt_backup_path(&path)).unwrap(), current);
        assert_eq!(store.snapshot(), secrets_before, "сброс не должен менять пароли");
        assert!(store.sets().is_empty());
        assert!(store.deletes().is_empty());
        assert_no_secret_in_dir(dir.path(), "после явного сброса");

        let reopened = Settings::load(&path, store.as_ref()).unwrap();
        assert_eq!(reopened, Settings::default());
        assert!(reopened.file_load_error.is_none());
        assert!(reopened.secret_load_errors.is_empty());
    }

    #[test]
    fn failed_recovery_action_shows_notice_without_partial_changes_and_reopens_blocked() {
        let dir = TempDir::new("failure");
        let path = dir.path().join("settings.toml");
        let store = Arc::new(SpyStore::default());
        seed_two_profiles(&path, &store);
        store.put("Bratsk/office", NEW_OFFICE);
        store.put("OtherApp/account", FOREIGN_SECRET);
        store.put("Bratsk/orphan", ORPHAN_SECRET);
        write_pending(&path, &["Bratsk/office", "OtherApp/account", "Bratsk/orphan"]);
        let files_before = dir_snapshot(dir.path());
        let secrets_before = store.snapshot();

        let loaded = Settings::load(&path, store.as_ref()).unwrap();
        let error = loaded.file_load_error.clone().unwrap();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let engine = test_engine(&rt, dir.path());
        let shutdown = shared_shutdown(&engine);
        let mut app = recovery_app(engine, shutdown, &path, &store, error);
        let ctx = egui::Context::default();
        store.clear_log();

        click_label(&mut app, &ctx, "Восстановить после прерванного сохранения из резервной копии");
        click_label(&mut app, &ctx, "Подтвердить восстановление");
        assert!(!app.resolved, "отказ не должен считаться успешным восстановлением");
        assert!(app.confirm.is_none());
        assert_stopped(&app);
        let notice = app.notice.clone().expect("ошибка действия должна показываться пользователю");
        assert!(notice.contains("Действие не выполнено"), "{notice}");
        assert_no_secret_in_text(&notice, "уведомление об ошибке");
        assert_eq!(dir_snapshot(dir.path()), files_before, "отказ не должен менять файлы");
        assert_eq!(store.snapshot(), secrets_before, "отказ не должен частично удалять секреты");
        assert!(store.sets().is_empty());
        assert!(
            store.deletes().is_empty(),
            "при отказе нельзя удалять даже подтверждённый ключ: {:?}",
            store.deletes()
        );
        assert_eq!(store.value("OtherApp/account").as_deref(), Some(FOREIGN_SECRET));
        assert_eq!(store.value("Bratsk/orphan").as_deref(), Some(ORPHAN_SECRET));
        assert_eq!(store.value("Bratsk/office").as_deref(), Some(NEW_OFFICE));

        let output = render(&mut app, &ctx, Vec::new());
        let screen = normalize(&ui_text(&output));
        assert!(screen.contains("Действие не выполнено"), "уведомление должно остаться на экране: {screen}");
        assert!(screen.contains("Подтвердить восстановление") || screen.contains("Восстановить"));
        assert_no_secret_in_text(&screen, "экран после ошибки");

        let reopened = Settings::load(&path, store.as_ref()).unwrap();
        let reopened_err = reopened
            .file_load_error
            .as_deref()
            .expect("повторное открытие должно снова требовать восстановления");
        assert!(reopened_err.contains("незавершён"), "{reopened_err}");
        let reopened_engine = test_engine(&rt, dir.path());
        let reopened_shutdown = shared_shutdown(&reopened_engine);
        let mut reopened_app =
            recovery_app(reopened_engine, reopened_shutdown, &path, &store, reopened_err.to_string());
        let reopened_ctx = egui::Context::default();
        let output = render(&mut reopened_app, &reopened_ctx, Vec::new());
        let screen = normalize(&ui_text(&output));
        assert!(screen.contains("Не удалось безопасно загрузить настройки"), "{screen}");
        assert!(screen.contains("незавершён"), "{screen}");
        assert_no_secret_in_text(&screen, "повторно открытый экран восстановления");
        assert_eq!(dir_snapshot(dir.path()), files_before);
        assert_eq!(store.snapshot(), secrets_before);
    }

    #[test]
    fn failed_secret_delete_keeps_gui_unresolved_and_reports_error_without_secrets() {
        let dir = TempDir::new("delete-fail");
        let path = dir.path().join("settings.toml");
        let store = Arc::new(SpyStore::default());
        seed_two_profiles(&path, &store);
        store.put("Bratsk/office", NEW_OFFICE);
        write_pending(&path, &["Bratsk/office"]);
        let current_before = fs::read(&path).unwrap();
        let backup_before = fs::read(backup_path(&path)).unwrap();
        let marker_before = fs::read(pending_path(&path)).unwrap();
        let secrets_before = store.snapshot();
        assert_ne!(current_before, backup_before, "текущий файл и резервная копия должны различаться");

        let loaded = Settings::load(&path, store.as_ref()).unwrap();
        let error = loaded.file_load_error.clone().unwrap();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let engine = test_engine(&rt, dir.path());
        let shutdown = shared_shutdown(&engine);
        let mut app = recovery_app(engine, shutdown, &path, &store, error);
        let ctx = egui::Context::default();
        store.clear_log();
        store.fail_delete("Bratsk/office");

        click_label(&mut app, &ctx, "Восстановить после прерванного сохранения из резервной копии");
        click_label(&mut app, &ctx, "Подтвердить восстановление");
        assert!(!app.resolved, "отказ удаления пароля не должен считаться успешным восстановлением");
        assert!(app.confirm.is_none());
        assert_stopped(&app);
        let notice = app.notice.clone().expect("ошибка удаления должна показываться");
        assert!(notice.contains("Действие не выполнено"), "{notice}");
        assert_no_secret_in_text(&notice, "ошибка удаления пароля");

        // Замена файла уже состоялась, но маркер и `.corrupt` сохранены для безопасного повтора.
        assert_eq!(
            fs::read(&path).unwrap(),
            backup_before,
            "после успешной замены файл настроек должен совпадать с резервной копией"
        );
        assert_eq!(
            fs::read(corrupt_backup_path(&path)).unwrap(),
            current_before,
            "прежний текущий файл должен быть сохранён в .corrupt"
        );
        assert_eq!(fs::read(backup_path(&path)).unwrap(), backup_before, ".bak не должен меняться");
        assert_eq!(
            fs::read(pending_path(&path)).unwrap(),
            marker_before,
            "маркер должен остаться до успешного удаления паролей"
        );
        assert!(!path.with_extension("toml.restore.tmp").exists());
        assert_no_secret_in_dir(dir.path(), "после отказа удаления пароля");

        assert_eq!(store.snapshot(), secrets_before, "секрет не должен удаляться при отказе");
        assert!(store.sets().is_empty());
        assert_eq!(store.deletes(), vec!["Bratsk/office".to_string()]);
        assert_eq!(store.value("Bratsk/office").as_deref(), Some(NEW_OFFICE));

        let output = render(&mut app, &ctx, Vec::new());
        let screen = normalize(&ui_text(&output));
        assert!(screen.contains("Действие не выполнено"), "{screen}");
        assert!(screen.contains("Не удалось безопасно загрузить настройки"), "{screen}");
        assert!(
            !screen.contains("Настройки восстановлены и согласованы"),
            "не должно показываться ложное восстановление: {screen}"
        );
        assert!(screen.contains("Восстановить после прерванного сохранения"), "{screen}");
        assert_no_secret_in_text(&screen, "экран после ошибки удаления пароля");

        let reopened = Settings::load(&path, store.as_ref()).unwrap();
        let reopened_err =
            reopened.file_load_error.as_deref().expect("маркер должен по-прежнему требовать восстановления");
        assert!(reopened_err.contains("незавершён"), "{reopened_err}");
        assert!(reopened.secret_load_errors.contains_key("office"));
        assert_eq!(store.snapshot(), secrets_before, "повторное открытие не меняет секреты");

        // После устранения сбоя удаления повтор в том же окне завершает восстановление.
        store.allow_delete("Bratsk/office");
        store.clear_log();
        click_label(&mut app, &ctx, "Восстановить после прерванного сохранения из резервной копии");
        click_label(&mut app, &ctx, "Подтвердить восстановление");
        assert!(app.resolved, "повторное восстановление должно завершиться успешно");
        assert!(app.confirm.is_none());
        assert!(app.notice.is_none(), "{:?}", app.notice);
        assert_stopped(&app);
        assert!(!pending_path(&path).exists(), "маркер должен быть снят после успешного повтора");
        assert_eq!(fs::read(&path).unwrap(), backup_before);
        assert_eq!(
            fs::read(corrupt_backup_path(&path)).unwrap(),
            current_before,
            ".corrupt с прежним текущим файлом должен сохраниться"
        );
        assert_eq!(fs::read(backup_path(&path)).unwrap(), backup_before);
        assert!(!path.with_extension("toml.tmp").exists());
        assert_eq!(store.deletes(), vec!["Bratsk/office".to_string()]);
        assert!(store.sets().is_empty());
        assert_eq!(store.value("Bratsk/office"), None);
        assert_eq!(store.value("Bratsk/home").as_deref(), Some(OLD_HOME));
        assert_no_secret_in_dir(dir.path(), "после успешного повтора восстановления");

        let output = render(&mut app, &ctx, Vec::new());
        let resolved_screen = normalize(&ui_text(&output));
        assert!(resolved_screen.contains("Настройки восстановлены и согласованы"), "{resolved_screen}");
        assert!(!resolved_screen.contains("Действие не выполнено"), "{resolved_screen}");
        assert_no_secret_in_text(&resolved_screen, "экран после повтора");

        let reloaded = Settings::load(&path, store.as_ref()).unwrap();
        assert!(reloaded.file_load_error.is_none(), "{:?}", reloaded.file_load_error);
        assert!(reloaded.secret_load_errors.is_empty(), "{:?}", reloaded.secret_load_errors);
        assert_eq!(reloaded.listen.port(), 19091);
        let office = reloaded.profiles.iter().find(|p| p.name == "office").unwrap();
        assert_eq!(office.password, None);
        let home = reloaded.profiles.iter().find(|p| p.name == "home").unwrap();
        assert_eq!(home.password.as_deref(), Some(OLD_HOME));
    }

    #[test]
    fn recovery_secrets_wrapper_refuses_keys_outside_bratsk_namespace() {
        let store = Arc::new(SpyStore::default());
        store.put("OtherApp/account", FOREIGN_SECRET);
        store.put("Bratsk/office", OLD_OFFICE);
        let inner: Arc<dyn SecretStore> = store.clone();
        let wrapped = RecoverySecrets { inner };

        let err = wrapped.delete("OtherApp/account").unwrap_err();
        assert!(err.to_string().contains("вне хранилища Bratsk"), "{err}");
        assert_eq!(store.value("OtherApp/account").as_deref(), Some(FOREIGN_SECRET));
        assert!(store.deletes().is_empty(), "запрещённый ключ не должен доходить до хранилища");

        let err = wrapped.delete("BratskX/office").unwrap_err();
        assert!(err.to_string().contains("вне хранилища Bratsk"), "{err}");
        assert!(store.deletes().is_empty(), "{:?}", store.deletes());

        assert_eq!(wrapped.get("OtherApp/account").unwrap().as_deref(), Some(FOREIGN_SECRET));
        wrapped.set("Bratsk/new", NEW_OFFICE).unwrap();
        assert_eq!(wrapped.get("Bratsk/new").unwrap().as_deref(), Some(NEW_OFFICE));

        wrapped.delete("Bratsk/office").unwrap();
        assert_eq!(store.value("Bratsk/office"), None);
        assert_eq!(store.deletes(), vec!["Bratsk/office".to_string()]);
    }

    #[test]
    fn shared_controller_stops_recovery_app_without_repeated_rollback() {
        let dir = TempDir::new("shared-stop");
        let path = dir.path().join("settings.toml");
        let store = Arc::new(SpyStore::default());
        seed_two_profiles(&path, &store);
        store.put("Bratsk/office", NEW_OFFICE);
        write_pending(&path, &["Bratsk/office"]);
        let loaded = Settings::load(&path, store.as_ref()).unwrap();
        let error = loaded.file_load_error.clone().expect("маркер должен требовать восстановления");
        let files_before = dir_snapshot(dir.path());
        let secrets_before = store.snapshot();

        let engine_dir = TempDir::new("shared-stop-engine");
        let rt = runtime();
        let prior = prior_proxy();
        let ops = FakeOps::new(prior.clone());
        let engine = make_engine(&rt, engine_dir.path(), ops.clone());
        let shutdown = shared_shutdown(&engine);
        let mut app = recovery_app(engine.clone(), shutdown.clone(), &path, &store, error);

        engine.start(&test_settings()).unwrap();
        wait_for(&engine, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
        let installed = ops.current();
        assert_ne!(installed, prior);
        assert!(journal_exists(engine_dir.path()));

        assert_eq!(shutdown.stop_and_wait(), ShutdownOutcome::Completed);
        assert_eq!(engine.status(), Status::Stopped);
        assert_eq!(ops.current(), prior, "общий контроллер должен восстановить прежний прокси");
        assert!(!journal_exists(engine_dir.path()));
        let writes = ops.writes();
        assert_eq!(writes, vec![installed.clone(), prior.clone()], "ровно одна установка и один откат");

        <RecoveryApp as eframe::App>::on_exit(&mut app, None);
        assert_eq!(shutdown.stop_and_wait(), ShutdownOutcome::Completed);
        assert_eq!(ops.writes(), writes, "повторный выход не должен запускать второй откат");
        assert_eq!(engine.status(), Status::Stopped);
        assert!(!journal_exists(engine_dir.path()));
        assert!(!app.resolved);
        assert_stopped(&app);
        assert_eq!(dir_snapshot(dir.path()), files_before, "остановка окна не должна менять файлы");
        assert_eq!(store.snapshot(), secrets_before, "остановка окна не должна менять секреты");
        assert!(store.sets().is_empty(), "{:?}", store.sets());
        assert!(store.deletes().is_empty(), "{:?}", store.deletes());
    }

    #[test]
    fn close_requested_closes_recovery_window_without_changes() {
        let dir = TempDir::new("close-request");
        let path = dir.path().join("settings.toml");
        let store = Arc::new(SpyStore::default());
        seed_two_profiles(&path, &store);
        store.put("Bratsk/office", NEW_OFFICE);
        write_pending(&path, &["Bratsk/office"]);
        let loaded = Settings::load(&path, store.as_ref()).unwrap();
        let error = loaded.file_load_error.clone().unwrap();
        let files_before = dir_snapshot(dir.path());
        let secrets_before = store.snapshot();

        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let engine = test_engine(&rt, dir.path());
        let shutdown = shared_shutdown(&engine);
        let mut app = recovery_app(engine, shutdown.clone(), &path, &store, error);
        let ctx = egui::Context::default();
        store.clear_log();

        let output = render(&mut app, &ctx, Vec::new());
        assert!(!requests_close(&output), "до запроса закрытия окно не закрывается");
        assert!(!shutdown.close_requested());

        shutdown.request_close();
        assert!(shutdown.close_requested());

        let output = render(&mut app, &ctx, Vec::new());
        assert!(
            requests_close(&output),
            "RecoveryApp должен закрыть окно по close_requested: {}",
            ui_text(&output)
        );
        assert!(!app.resolved);
        assert_stopped(&app);
        assert_eq!(dir_snapshot(dir.path()), files_before, "закрытие без подтверждения не меняет файлы");
        assert_eq!(store.snapshot(), secrets_before, "закрытие без подтверждения не меняет секреты");
        assert!(store.sets().is_empty(), "{:?}", store.sets());
        assert!(store.deletes().is_empty(), "{:?}", store.deletes());
        assert_no_secret_in_text(&ui_text(&output), "экран после close_requested");

        <RecoveryApp as eframe::App>::on_exit(&mut app, None);
        assert_eq!(dir_snapshot(dir.path()), files_before);
        assert_eq!(store.snapshot(), secrets_before);
        let reopened = Settings::load(&path, store.as_ref()).unwrap();
        let reopened_err =
            reopened.file_load_error.as_deref().expect("закрытие без подтверждения не снимает маркер");
        assert!(reopened_err.contains("незавершён"), "{reopened_err}");
    }

    #[test]
    fn unconfirmed_recovery_action_survives_shared_controller_stop_without_changes() {
        let dir = TempDir::new("unconfirmed-stop");
        let path = dir.path().join("settings.toml");
        let store = Arc::new(SpyStore::default());
        seed_two_profiles(&path, &store);
        store.put("Bratsk/office", NEW_OFFICE);
        write_pending(&path, &["Bratsk/office"]);
        let loaded = Settings::load(&path, store.as_ref()).unwrap();
        let error = loaded.file_load_error.clone().unwrap();
        let files_before = dir_snapshot(dir.path());
        let secrets_before = store.snapshot();

        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let engine = test_engine(&rt, dir.path());
        let shutdown = shared_shutdown(&engine);
        let mut app = recovery_app(engine, shutdown.clone(), &path, &store, error);
        let ctx = egui::Context::default();
        store.clear_log();

        click_label(&mut app, &ctx, "Восстановить после прерванного сохранения из резервной копии");
        assert!(matches!(app.confirm, Some(RecoveryAction::RecoverPending)));
        assert_eq!(
            dir_snapshot(dir.path()),
            files_before,
            "выбор действия без подтверждения не меняет файлы"
        );
        assert_eq!(store.snapshot(), secrets_before, "выбор действия без подтверждения не меняет секреты");

        shutdown.request_close();
        assert_eq!(shutdown.stop_and_wait(), ShutdownOutcome::Completed);
        assert_stopped(&app);
        assert!(!app.resolved, "остановка без подтверждения не должна считаться восстановлением");
        assert!(matches!(app.confirm, Some(RecoveryAction::RecoverPending)));
        assert!(app.notice.is_none(), "{:?}", app.notice);
        assert_eq!(dir_snapshot(dir.path()), files_before, "остановка без подтверждения не меняет файлы");
        assert_eq!(store.snapshot(), secrets_before, "остановка без подтверждения не меняет секреты");
        assert!(store.sets().is_empty(), "{:?}", store.sets());
        assert!(store.deletes().is_empty(), "{:?}", store.deletes());

        let output = render(&mut app, &ctx, Vec::new());
        let screen = normalize(&ui_text(&output));
        assert!(screen.contains("Подтверждение"), "{screen}");
        assert!(
            !screen.contains("Настройки восстановлены и согласованы"),
            "без подтверждения восстановление не должно завершаться: {screen}"
        );
        assert_no_secret_in_text(&screen, "экран после остановки без подтверждения");
        assert!(requests_close(&output), "close_requested должен закрывать окно восстановления");

        <RecoveryApp as eframe::App>::on_exit(&mut app, None);
        assert_eq!(dir_snapshot(dir.path()), files_before, "on_exit без подтверждения не меняет файлы");
        assert_eq!(store.snapshot(), secrets_before, "on_exit без подтверждения не меняет секреты");
        assert!(store.sets().is_empty(), "{:?}", store.sets());
        assert!(store.deletes().is_empty(), "{:?}", store.deletes());

        let reopened = Settings::load(&path, store.as_ref()).unwrap();
        let reopened_err =
            reopened.file_load_error.as_deref().expect("после остановки без подтверждения маркер остаётся");
        assert!(reopened_err.contains("незавершён"), "{reopened_err}");
    }

    #[test]
    fn cached_recovery_flags_between_frames_and_stale_pending_refusal_refresh_after_action() {
        let dir = TempDir::new("cache-stale-pending");
        let path = dir.path().join("settings.toml");
        let store = Arc::new(SpyStore::default());
        seed_two_profiles(&path, &store);
        store.put("Bratsk/office", NEW_OFFICE);
        write_pending(&path, &["Bratsk/office"]);

        let loaded = Settings::load(&path, store.as_ref()).unwrap();
        let error = loaded.file_load_error.clone().expect("маркер должен требовать восстановления");
        let secrets_before = store.snapshot();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let engine = test_engine(&rt, dir.path());
        let shutdown = shared_shutdown(&engine);
        let mut app = recovery_app(engine, shutdown, &path, &store, error);
        let ctx = egui::Context::default();
        store.clear_log();

        let output = render(&mut app, &ctx, Vec::new());
        let screen = normalize(&ui_text(&output));
        assert!(screen.contains("Маркер: найден · резервная копия: найдена"), "{screen}");
        assert!(screen.contains("Восстановить после прерванного сохранения из резервной копии"), "{screen}");
        assert_cached_flags(&app, &ctx, true, true, "первый кадр с маркером");

        // Внешнее изменение после первого кадра: маркер исчез. Обычные кадры
        // обязаны читать только кэш и не обращаться к ФС заново.
        fs::remove_file(pending_path(&path)).unwrap();
        let files_after_external = dir_snapshot(dir.path());
        let output = render(&mut app, &ctx, Vec::new());
        let cached_screen = normalize(&ui_text(&output));
        assert!(
            cached_screen.contains("Маркер: найден · резервная копия: найдена"),
            "кадр не должен перечитывать файлы: {cached_screen}"
        );
        assert!(
            cached_screen.contains("Восстановить после прерванного сохранения из резервной копии"),
            "{cached_screen}"
        );
        assert_eq!(dir_snapshot(dir.path()), files_after_external, "кадр не должен менять файлы");
        assert_eq!(store.snapshot(), secrets_before, "кадр не должен менять секреты");
        assert!(store.sets().is_empty(), "{:?}", store.sets());
        assert!(store.deletes().is_empty(), "{:?}", store.deletes());
        assert_cached_flags(&app, &ctx, true, true, "кадр после внешнего удаления маркера");

        click_label(&mut app, &ctx, "Восстановить после прерванного сохранения из резервной копии");
        assert!(matches!(app.confirm, Some(RecoveryAction::RecoverPending)));
        assert_cached_flags(&app, &ctx, true, true, "экран подтверждения использует кэш");

        click_label(&mut app, &ctx, "Подтвердить восстановление");
        assert!(!app.resolved, "устаревшее действие не должно считаться выполненным");
        assert!(app.confirm.is_none());
        assert_stopped(&app);
        let notice = app.notice.clone().expect("отказ по устаревшему состоянию должен показываться");
        assert!(notice.contains("Действие не выполнено"), "{notice}");
        assert!(notice.contains(&pending_path(&path).display().to_string()), "{notice}");
        assert!(notice.contains("не найден"), "{notice}");
        assert!(notice.contains("файлы не изменены"), "{notice}");
        assert_no_secret_in_text(&notice, "отказ по исчезнувшему маркеру");
        assert_cached_flags(&app, &ctx, false, true, "отказ по исчезнувшему маркеру обновляет кэш");
        assert_eq!(dir_snapshot(dir.path()), files_after_external, "отказ не должен менять файлы");
        assert_eq!(store.snapshot(), secrets_before, "отказ не должен менять секреты");
        assert!(store.sets().is_empty(), "{:?}", store.sets());
        assert!(store.deletes().is_empty(), "{:?}", store.deletes());

        let output = render(&mut app, &ctx, Vec::new());
        let screen = normalize(&ui_text(&output));
        assert!(screen.contains("Действие не выполнено"), "{screen}");
        assert!(screen.contains("Маркер: не найден · резервная копия: найдена"), "{screen}");
        assert!(screen.contains("Восстановить из резервной копии"), "{screen}");
        assert!(!screen.contains("Восстановить после прерванного сохранения"), "{screen}");
        assert_no_secret_in_text(&screen, "экран после отказа по устаревшему маркеру");
    }

    #[test]
    fn cached_backup_flag_between_frames_and_stale_restore_refusal_refresh_after_action() {
        let dir = TempDir::new("cache-stale-backup");
        let path = dir.path().join("settings.toml");
        let store = Arc::new(SpyStore::default());
        seed_two_profiles(&path, &store);
        let corrupt = b"this is not valid toml {{{{";
        fs::write(&path, corrupt).unwrap();
        let loaded = Settings::load(&path, store.as_ref()).unwrap();
        let error = loaded.file_load_error.clone().expect("повреждённый файл даёт ошибку");
        let secrets_before = store.snapshot();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let engine = test_engine(&rt, dir.path());
        let shutdown = shared_shutdown(&engine);
        let mut app = recovery_app(engine, shutdown, &path, &store, error);
        let ctx = egui::Context::default();
        store.clear_log();

        let output = render(&mut app, &ctx, Vec::new());
        let screen = normalize(&ui_text(&output));
        assert!(screen.contains("Маркер: не найден · резервная копия: найдена"), "{screen}");
        assert!(screen.contains("Восстановить из резервной копии"), "{screen}");
        assert_cached_flags(&app, &ctx, false, true, "первый кадр с резервной копией");

        // Внешнее удаление резервной копии после первого кадра.
        fs::remove_file(backup_path(&path)).unwrap();
        let files_after_external = dir_snapshot(dir.path());
        assert_no_secret_in_dir(dir.path(), "после внешнего удаления резервной копии");
        let output = render(&mut app, &ctx, Vec::new());
        let cached_screen = normalize(&ui_text(&output));
        assert!(
            cached_screen.contains("Маркер: не найден · резервная копия: найдена"),
            "кадр не должен перечитывать файлы: {cached_screen}"
        );
        assert!(cached_screen.contains("Восстановить из резервной копии"), "{cached_screen}");
        assert_eq!(dir_snapshot(dir.path()), files_after_external, "кадр не должен менять файлы");
        assert_eq!(store.snapshot(), secrets_before, "кадр не должен менять секреты");
        assert_cached_flags(&app, &ctx, false, true, "кадр после внешнего удаления резервной копии");

        click_label(&mut app, &ctx, "Восстановить из резервной копии");
        assert!(matches!(app.confirm, Some(RecoveryAction::RestoreBackup)));
        assert_cached_flags(&app, &ctx, false, true, "экран подтверждения использует кэш");

        click_label(&mut app, &ctx, "Подтвердить восстановление");
        assert!(!app.resolved, "устаревшее действие не должно считаться выполненным");
        assert!(app.confirm.is_none());
        assert_stopped(&app);
        let notice = app.notice.clone().expect("отказ по устаревшему состоянию должен показываться");
        assert!(notice.contains("Действие не выполнено"), "{notice}");
        assert!(notice.contains(&backup_path(&path).display().to_string()), "{notice}");
        assert!(notice.contains("не найдена"), "{notice}");
        assert!(notice.contains("файлы не изменены"), "{notice}");
        assert_no_secret_in_text(&notice, "отказ по исчезнувшей резервной копии");
        assert_cached_flags(&app, &ctx, false, false, "отказ по исчезнувшей резервной копии обновляет кэш");
        assert_eq!(fs::read(&path).unwrap(), corrupt, "повреждённый файл не должен меняться");
        assert_eq!(dir_snapshot(dir.path()), files_after_external, "отказ не должен менять файлы");
        assert!(!corrupt_backup_path(&path).exists(), "отказ не должен создавать .corrupt");
        assert_eq!(store.snapshot(), secrets_before, "отказ не должен менять секреты");
        assert!(store.sets().is_empty(), "{:?}", store.sets());
        assert!(store.deletes().is_empty(), "{:?}", store.deletes());

        let output = render(&mut app, &ctx, Vec::new());
        let screen = normalize(&ui_text(&output));
        assert!(screen.contains("Действие не выполнено"), "{screen}");
        assert!(screen.contains("Маркер: не найден · резервная копия: не найдена"), "{screen}");
        assert!(screen.contains("Восстановление из копии недоступно"), "{screen}");
        assert!(!screen.contains("Восстановить из резервной копии"), "{screen}");
        assert_no_secret_in_text(&screen, "экран после отказа по устаревшей резервной копии");
    }

    #[test]
    fn cached_flags_are_refreshed_after_successful_recovery_action() {
        let dir = TempDir::new("cache-refresh-success");
        let path = dir.path().join("settings.toml");
        let store = Arc::new(SpyStore::default());
        seed_two_profiles(&path, &store);
        store.put("Bratsk/office", NEW_OFFICE);
        write_pending(&path, &["Bratsk/office"]);
        let loaded = Settings::load(&path, store.as_ref()).unwrap();
        let error = loaded.file_load_error.clone().expect("маркер должен требовать восстановления");
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let engine = test_engine(&rt, dir.path());
        let shutdown = shared_shutdown(&engine);
        let mut app = recovery_app(engine, shutdown, &path, &store, error);
        let ctx = egui::Context::default();
        store.clear_log();

        let _ = render(&mut app, &ctx, Vec::new());
        assert_cached_flags(&app, &ctx, true, true, "исходный кадр");

        click_label(&mut app, &ctx, "Восстановить после прерванного сохранения из резервной копии");
        click_label(&mut app, &ctx, "Подтвердить восстановление");
        assert!(app.resolved, "восстановление должно завершиться: {:?}", app.notice);
        assert_cached_flags(&app, &ctx, false, true, "после успешного действия кэш должен снять маркер");
        assert!(!pending_path(&path).exists(), "маркер должен быть снят");
    }

    #[test]
    fn recover_pending_refuses_when_backup_disappears_after_confirmation_then_resets_only_after_new_confirmation(
    ) {
        let dir = TempDir::new("pending-backup-gone");
        let path = dir.path().join("settings.toml");
        let store = Arc::new(SpyStore::default());
        seed_two_profiles(&path, &store);
        store.put("Bratsk/office", NEW_OFFICE);
        write_pending(&path, &["Bratsk/office"]);

        let loaded = Settings::load(&path, store.as_ref()).unwrap();
        let error = loaded.file_load_error.clone().expect("маркер должен требовать восстановления");
        let current_before = fs::read(&path).unwrap();
        let secrets_before = store.snapshot();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let engine = test_engine(&rt, dir.path());
        let shutdown = shared_shutdown(&engine);
        let mut app = recovery_app(engine, shutdown, &path, &store, error);
        let ctx = egui::Context::default();
        store.clear_log();

        let output = render(&mut app, &ctx, Vec::new());
        let screen = normalize(&ui_text(&output));
        assert!(screen.contains("Маркер: найден · резервная копия: найдена"), "{screen}");
        assert!(screen.contains("Восстановить после прерванного сохранения из резервной копии"), "{screen}");

        click_label(&mut app, &ctx, "Восстановить после прерванного сохранения из резервной копии");
        assert!(matches!(app.confirm, Some(RecoveryAction::RecoverPending)));
        let output = render(&mut app, &ctx, Vec::new());
        let confirm = normalize(&ui_text(&output));
        assert!(confirm.contains("Настройки будут восстановлены из резервной копии"), "{confirm}");
        assert!(confirm.contains("затронутые пароли"), "{confirm}");
        assert!(!confirm.contains("будут возвращены настройки по умолчанию"), "{confirm}");
        assert_cached_flags(&app, &ctx, true, true, "экран подтверждения с резервной копией");
        let files_at_confirm = dir_snapshot(dir.path());
        assert_eq!(store.snapshot(), secrets_before);

        // Внешнее удаление .bak после показа экрана подтверждения меняет
        // последствия RecoverPending: вместо восстановления из копии будут
        // возвращены настройки по умолчанию.
        fs::remove_file(backup_path(&path)).unwrap();
        assert!(!backup_path(&path).exists());
        let files_after_external = dir_snapshot(dir.path());
        assert_ne!(files_after_external, files_at_confirm, ".bak должен исчезнуть из каталога");
        assert_eq!(store.snapshot(), secrets_before, "внешнее удаление .bak не меняет секреты");

        // Обычный кадр экрана подтверждения обязан читать кэш и не опрашивать
        // диск: пользователь ещё видит прежние последствия до нажатия кнопки.
        let output = render(&mut app, &ctx, Vec::new());
        let cached_confirm = normalize(&ui_text(&output));
        assert!(
            cached_confirm.contains("Настройки будут восстановлены из резервной копии"),
            "{cached_confirm}"
        );
        assert_cached_flags(&app, &ctx, true, true, "кадр подтверждения после удаления .bak");
        assert_eq!(dir_snapshot(dir.path()), files_after_external, "кадр не должен менять файлы");
        assert_eq!(store.snapshot(), secrets_before, "кадр не должен менять секреты");
        assert!(store.sets().is_empty(), "{:?}", store.sets());
        assert!(store.deletes().is_empty(), "{:?}", store.deletes());

        click_label(&mut app, &ctx, "Подтвердить восстановление");
        assert!(!app.resolved, "действие с изменившимся .bak не должно выполняться");
        assert!(app.confirm.is_none());
        assert_stopped(&app);
        let notice = app.notice.clone().expect("отмена из-за исчезновения .bak должна быть сообщена");
        assert_requests_new_confirmation(&notice, "отмена RecoverPending после исчезновения .bak");
        assert_cached_flags(&app, &ctx, true, false, "отказ должен обновить кэш резервной копии");
        assert_eq!(dir_snapshot(dir.path()), files_after_external, "отказ не должен менять файлы");
        assert_eq!(fs::read(&path).unwrap(), current_before, "текущий файл не должен меняться");
        assert!(pending_path(&path).exists(), "маркер должен сохраниться до нового подтверждения");
        assert!(!backup_path(&path).exists(), ".bak не должен появиться при отказе");
        assert!(!corrupt_backup_path(&path).exists(), "отказ не должен создавать .corrupt");
        assert_eq!(store.snapshot(), secrets_before, "секреты должны сохраниться до нового подтверждения");
        assert_eq!(store.value("Bratsk/office").as_deref(), Some(NEW_OFFICE));
        assert!(store.sets().is_empty(), "{:?}", store.sets());
        assert!(store.deletes().is_empty(), "{:?}", store.deletes());

        let output = render(&mut app, &ctx, Vec::new());
        let screen = normalize(&ui_text(&output));
        assert!(screen.contains("Маркер: найден · резервная копия: не найдена"), "{screen}");
        assert!(
            screen.contains(
                "Восстановить после прерванного сохранения (резервная копия не найдена — будут настройки по умолчанию)"
            ),
            "{screen}"
        );
        assert!(!screen.contains("Настройки восстановлены и согласованы"), "{screen}");
        assert_no_secret_in_text(&screen, "экран после отказа по исчезнувшему .bak");

        click_label(
            &mut app,
            &ctx,
            "Восстановить после прерванного сохранения (резервная копия не найдена — будут настройки по умолчанию)",
        );
        assert!(matches!(app.confirm, Some(RecoveryAction::RecoverPending)));
        let output = render(&mut app, &ctx, Vec::new());
        let confirm = normalize(&ui_text(&output));
        assert!(confirm.contains("не найдена"), "{confirm}");
        assert!(confirm.contains("будут возвращены настройки по умолчанию"), "{confirm}");
        assert!(confirm.contains("затронутые пароли"), "{confirm}");
        assert_eq!(
            dir_snapshot(dir.path()),
            files_after_external,
            "новый экран подтверждения не должен менять файлы"
        );
        assert_eq!(store.snapshot(), secrets_before, "новый экран подтверждения не меняет секреты");
        assert!(store.sets().is_empty(), "{:?}", store.sets());
        assert!(store.deletes().is_empty(), "{:?}", store.deletes());

        click_label(&mut app, &ctx, "Подтвердить восстановление");
        assert!(app.resolved, "только новое подтверждение должно выполнить действие: {:?}", app.notice);
        assert!(app.confirm.is_none());
        assert!(app.notice.is_none(), "{:?}", app.notice);
        assert_stopped(&app);
        assert_cached_flags(&app, &ctx, false, false, "после успешного RecoverPending без резервной копии");
        assert!(!pending_path(&path).exists(), "маркер должен быть снят после нового подтверждения");
        assert!(!backup_path(&path).exists(), ".bak не должен появиться при сбросе без копии");
        assert!(!path.exists(), "текущий файл должен быть перенесён в .corrupt");
        assert_eq!(fs::read(corrupt_backup_path(&path)).unwrap(), current_before);
        assert_eq!(store.deletes(), vec!["Bratsk/office".to_string()]);
        assert!(store.sets().is_empty(), "{:?}", store.sets());
        assert_eq!(store.value("Bratsk/office"), None);
        assert_eq!(store.value("Bratsk/home").as_deref(), Some(OLD_HOME));
        assert_no_secret_in_dir(dir.path(), "после успешного RecoverPending без резервной копии");

        let reopened = Settings::load(&path, store.as_ref()).unwrap();
        assert_eq!(reopened, Settings::default());
        assert!(reopened.file_load_error.is_none(), "{:?}", reopened.file_load_error);
        assert!(reopened.secret_load_errors.is_empty(), "{:?}", reopened.secret_load_errors);
    }

    #[test]
    fn recover_pending_refuses_when_backup_appears_after_confirmation_then_restores_only_after_new_confirmation(
    ) {
        let dir = TempDir::new("pending-backup-appeared");
        let path = dir.path().join("settings.toml");
        let store = Arc::new(SpyStore::default());
        seed_two_profiles(&path, &store);
        store.put("Bratsk/office", NEW_OFFICE);
        write_pending(&path, &["Bratsk/office"]);
        let backup_bytes = fs::read(backup_path(&path)).unwrap();
        fs::remove_file(backup_path(&path)).unwrap();

        let loaded = Settings::load(&path, store.as_ref()).unwrap();
        let error = loaded.file_load_error.clone().expect("маркер должен требовать восстановления");
        let current_before = fs::read(&path).unwrap();
        let secrets_before = store.snapshot();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let engine = test_engine(&rt, dir.path());
        let shutdown = shared_shutdown(&engine);
        let mut app = recovery_app(engine, shutdown, &path, &store, error);
        let ctx = egui::Context::default();
        store.clear_log();

        let output = render(&mut app, &ctx, Vec::new());
        let screen = normalize(&ui_text(&output));
        assert!(screen.contains("Маркер: найден · резервная копия: не найдена"), "{screen}");
        assert!(
            screen.contains(
                "Восстановить после прерванного сохранения (резервная копия не найдена — будут настройки по умолчанию)"
            ),
            "{screen}"
        );

        click_label(
            &mut app,
            &ctx,
            "Восстановить после прерванного сохранения (резервная копия не найдена — будут настройки по умолчанию)",
        );
        assert!(matches!(app.confirm, Some(RecoveryAction::RecoverPending)));
        let output = render(&mut app, &ctx, Vec::new());
        let confirm = normalize(&ui_text(&output));
        assert!(confirm.contains("не найдена"), "{confirm}");
        assert!(confirm.contains("будут возвращены настройки по умолчанию"), "{confirm}");
        assert!(!confirm.contains("Настройки будут восстановлены из резервной копии"), "{confirm}");
        assert_cached_flags(&app, &ctx, true, false, "экран подтверждения без резервной копии");

        // Внешнее появление .bak после показа экрана подтверждения меняет
        // последствия RecoverPending: настройки будут восстановлены из копии.
        fs::write(backup_path(&path), &backup_bytes).unwrap();
        assert!(backup_path(&path).exists());
        let files_after_external = dir_snapshot(dir.path());
        assert_eq!(store.snapshot(), secrets_before, "внешнее появление .bak не меняет секреты");

        // Обычный кадр читает кэш и не переключает последствия до действия.
        let output = render(&mut app, &ctx, Vec::new());
        let cached_confirm = normalize(&ui_text(&output));
        assert!(cached_confirm.contains("будут возвращены настройки по умолчанию"), "{cached_confirm}");
        assert!(
            !cached_confirm.contains("Настройки будут восстановлены из резервной копии"),
            "кадр не должен перечитывать .bak: {cached_confirm}"
        );
        assert_cached_flags(&app, &ctx, true, false, "кадр подтверждения после появления .bak");
        assert_eq!(dir_snapshot(dir.path()), files_after_external, "кадр не должен менять файлы");
        assert_eq!(store.snapshot(), secrets_before, "кадр не должен менять секреты");
        assert!(store.sets().is_empty(), "{:?}", store.sets());
        assert!(store.deletes().is_empty(), "{:?}", store.deletes());

        click_label(&mut app, &ctx, "Подтвердить восстановление");
        assert!(!app.resolved, "действие с появившимся .bak не должно выполняться");
        assert!(app.confirm.is_none());
        assert_stopped(&app);
        let notice = app.notice.clone().expect("отмена из-за появления .bak должна быть сообщена");
        assert_requests_new_confirmation(&notice, "отмена RecoverPending после появления .bak");
        assert_cached_flags(&app, &ctx, true, true, "отказ должен обновить кэш резервной копии");
        assert_eq!(dir_snapshot(dir.path()), files_after_external, "отказ не должен менять файлы");
        assert_eq!(fs::read(&path).unwrap(), current_before, "текущий файл не должен меняться");
        assert!(pending_path(&path).exists(), "маркер должен сохраниться до нового подтверждения");
        assert!(backup_path(&path).exists(), ".bak не должен удаляться при отказе");
        assert_eq!(fs::read(backup_path(&path)).unwrap(), backup_bytes);
        assert!(!corrupt_backup_path(&path).exists(), "отказ не должен создавать .corrupt");
        assert_eq!(store.snapshot(), secrets_before, "секреты должны сохраниться до нового подтверждения");
        assert_eq!(store.value("Bratsk/office").as_deref(), Some(NEW_OFFICE));
        assert!(store.sets().is_empty(), "{:?}", store.sets());
        assert!(store.deletes().is_empty(), "{:?}", store.deletes());

        let output = render(&mut app, &ctx, Vec::new());
        let screen = normalize(&ui_text(&output));
        assert!(screen.contains("Маркер: найден · резервная копия: найдена"), "{screen}");
        assert!(screen.contains("Восстановить после прерванного сохранения из резервной копии"), "{screen}");
        assert!(!screen.contains("Настройки восстановлены и согласованы"), "{screen}");
        assert_no_secret_in_text(&screen, "экран после отказа по появившемуся .bak");

        click_label(&mut app, &ctx, "Восстановить после прерванного сохранения из резервной копии");
        assert!(matches!(app.confirm, Some(RecoveryAction::RecoverPending)));
        let output = render(&mut app, &ctx, Vec::new());
        let confirm = normalize(&ui_text(&output));
        assert!(confirm.contains("Настройки будут восстановлены из резервной копии"), "{confirm}");
        assert!(
            confirm.contains(&backup_path(&path).display().to_string()),
            "новое подтверждение должно показывать актуальную резервную копию: {confirm}"
        );
        assert!(!confirm.contains("будут возвращены настройки по умолчанию"), "{confirm}");
        assert!(confirm.contains("затронутые пароли"), "{confirm}");
        assert_eq!(
            dir_snapshot(dir.path()),
            files_after_external,
            "новый экран подтверждения не должен менять файлы"
        );
        assert_eq!(store.snapshot(), secrets_before, "новый экран подтверждения не меняет секреты");
        assert!(store.sets().is_empty(), "{:?}", store.sets());
        assert!(store.deletes().is_empty(), "{:?}", store.deletes());

        click_label(&mut app, &ctx, "Подтвердить восстановление");
        assert!(app.resolved, "только новое подтверждение должно выполнить действие: {:?}", app.notice);
        assert!(app.confirm.is_none());
        assert!(app.notice.is_none(), "{:?}", app.notice);
        assert_stopped(&app);
        assert_cached_flags(&app, &ctx, false, true, "после успешного RecoverPending из резервной копии");
        assert!(!pending_path(&path).exists(), "маркер должен быть снят после нового подтверждения");
        assert!(backup_path(&path).exists(), "резервная копия должна остаться на месте");
        assert_eq!(fs::read(&path).unwrap(), backup_bytes, "должна вернуться резервная копия");
        assert_eq!(fs::read(corrupt_backup_path(&path)).unwrap(), current_before);
        assert_eq!(store.deletes(), vec!["Bratsk/office".to_string()]);
        assert!(store.sets().is_empty(), "{:?}", store.sets());
        assert_eq!(store.value("Bratsk/office"), None);
        assert_eq!(store.value("Bratsk/home").as_deref(), Some(OLD_HOME));
        assert_no_secret_in_dir(dir.path(), "после успешного RecoverPending из резервной копии");

        let reopened = Settings::load(&path, store.as_ref()).unwrap();
        assert!(reopened.file_load_error.is_none(), "{:?}", reopened.file_load_error);
        assert!(reopened.secret_load_errors.is_empty(), "{:?}", reopened.secret_load_errors);
        assert_eq!(reopened.listen.port(), 19091);
        let office = reopened.profiles.iter().find(|p| p.name == "office").unwrap();
        assert_eq!(office.password, None);
        let home = reopened.profiles.iter().find(|p| p.name == "home").unwrap();
        assert_eq!(home.password.as_deref(), Some(OLD_HOME));
    }

    #[test]
    fn restore_backup_refuses_when_pending_appears_after_confirmation_and_remove_marker_only_after_new_confirmation(
    ) {
        let dir = TempDir::new("restore-pending-appeared");
        let path = dir.path().join("settings.toml");
        let store = Arc::new(SpyStore::default());
        seed_two_profiles(&path, &store);
        store.put("Bratsk/office", NEW_OFFICE);
        let corrupt = b"this is not valid toml {{{{";
        fs::write(&path, corrupt).unwrap();
        let backup_before = fs::read(backup_path(&path)).unwrap();
        let secrets_before = store.snapshot();

        let loaded = Settings::load(&path, store.as_ref()).unwrap();
        let error = loaded.file_load_error.clone().expect("повреждённый файл даёт ошибку");
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let engine = test_engine(&rt, dir.path());
        let shutdown = shared_shutdown(&engine);
        let mut app = recovery_app(engine, shutdown, &path, &store, error);
        let ctx = egui::Context::default();
        store.clear_log();

        let output = render(&mut app, &ctx, Vec::new());
        let screen = normalize(&ui_text(&output));
        assert!(screen.contains("Маркер: не найден · резервная копия: найдена"), "{screen}");
        assert!(screen.contains("Восстановить из резервной копии"), "{screen}");

        click_label(&mut app, &ctx, "Восстановить из резервной копии");
        assert!(matches!(app.confirm, Some(RecoveryAction::RestoreBackup)));
        let output = render(&mut app, &ctx, Vec::new());
        let confirm = normalize(&ui_text(&output));
        assert!(confirm.contains("Настройки будут восстановлены из резервной копии"), "{confirm}");
        assert!(
            !confirm.contains("Обнаружен маркер"),
            "до появления маркера предупреждение о нём не показывается: {confirm}"
        );
        assert_cached_flags(&app, &ctx, false, true, "экран подтверждения без маркера");

        // Внешнее появление .pending после экрана подтверждения меняет
        // последствия RestoreBackup: затронутые пароли будут удалены.
        write_pending(&path, &["Bratsk/office"]);
        assert!(pending_path(&path).exists());
        let files_after_external = dir_snapshot(dir.path());
        assert_eq!(store.snapshot(), secrets_before, "внешний маркер не меняет секреты");

        // Обычный кадр читает кэш и не показывает новые последствия до действия.
        let output = render(&mut app, &ctx, Vec::new());
        let cached_confirm = normalize(&ui_text(&output));
        assert!(
            !cached_confirm.contains("Обнаружен маркер"),
            "кадр не должен перечитывать .pending: {cached_confirm}"
        );
        assert_cached_flags(&app, &ctx, false, true, "кадр подтверждения после появления маркера");
        assert_eq!(dir_snapshot(dir.path()), files_after_external, "кадр не должен менять файлы");
        assert_eq!(store.snapshot(), secrets_before, "кадр не должен менять секреты");
        assert!(store.sets().is_empty(), "{:?}", store.sets());
        assert!(store.deletes().is_empty(), "{:?}", store.deletes());

        click_label(&mut app, &ctx, "Подтвердить восстановление");
        assert!(!app.resolved, "действие с появившимся .pending не должно выполняться");
        assert!(app.confirm.is_none());
        assert_stopped(&app);
        let notice = app.notice.clone().expect("отмена из-за появления .pending должна быть сообщена");
        assert_requests_new_confirmation(&notice, "отмена RestoreBackup после появления .pending");
        assert_cached_flags(&app, &ctx, true, true, "отказ должен обновить кэш маркера");
        assert_eq!(dir_snapshot(dir.path()), files_after_external, "отказ не должен менять файлы");
        assert_eq!(fs::read(&path).unwrap(), corrupt, "повреждённый файл не должен меняться");
        assert!(pending_path(&path).exists(), ".pending должен сохраниться до нового подтверждения");
        assert_eq!(fs::read(backup_path(&path)).unwrap(), backup_before, ".bak не должен меняться");
        assert!(!corrupt_backup_path(&path).exists(), "отказ не должен создавать .corrupt");
        assert_eq!(store.snapshot(), secrets_before, "секреты должны сохраниться до нового подтверждения");
        assert_eq!(store.value("Bratsk/office").as_deref(), Some(NEW_OFFICE));
        assert!(store.sets().is_empty(), "{:?}", store.sets());
        assert!(store.deletes().is_empty(), "{:?}", store.deletes());

        let output = render(&mut app, &ctx, Vec::new());
        let screen = normalize(&ui_text(&output));
        assert!(screen.contains("Маркер: найден · резервная копия: найдена"), "{screen}");
        assert!(screen.contains("Восстановить после прерванного сохранения из резервной копии"), "{screen}");
        assert!(!screen.contains("Настройки восстановлены и согласованы"), "{screen}");
        assert_no_secret_in_text(&screen, "экран после отказа по появившемуся .pending");

        click_label(&mut app, &ctx, "Восстановить после прерванного сохранения из резервной копии");
        assert!(matches!(app.confirm, Some(RecoveryAction::RecoverPending)));
        let output = render(&mut app, &ctx, Vec::new());
        let confirm = normalize(&ui_text(&output));
        assert!(confirm.contains("Настройки будут восстановлены из резервной копии"), "{confirm}");
        assert!(
            confirm.contains("Маркер")
                && confirm.contains("будут удалены только после успешного восстановления"),
            "подтверждение RecoverPending должно явно назвать маркер и условие его удаления: {confirm}"
        );
        assert!(confirm.contains(&pending_path(&path).display().to_string()), "{confirm}");
        assert!(confirm.contains("затронутые пароли"), "{confirm}");
        assert_eq!(
            dir_snapshot(dir.path()),
            files_after_external,
            "новый экран подтверждения не должен менять файлы"
        );
        assert_eq!(store.snapshot(), secrets_before, "новый экран подтверждения не меняет секреты");
        assert!(store.sets().is_empty(), "{:?}", store.sets());
        assert!(store.deletes().is_empty(), "{:?}", store.deletes());

        click_label(&mut app, &ctx, "Подтвердить восстановление");
        assert!(app.resolved, "только новое подтверждение должно выполнить действие: {:?}", app.notice);
        assert!(app.confirm.is_none());
        assert!(app.notice.is_none(), "{:?}", app.notice);
        assert_stopped(&app);
        assert_cached_flags(&app, &ctx, false, true, "после успешного восстановления маркер снят");
        assert!(!pending_path(&path).exists(), ".pending должен исчезнуть после нового подтверждения");
        assert_eq!(fs::read(&path).unwrap(), backup_before, "должна вернуться резервная копия");
        assert_eq!(fs::read(corrupt_backup_path(&path)).unwrap(), corrupt);
        assert_eq!(store.deletes(), vec!["Bratsk/office".to_string()]);
        assert!(store.sets().is_empty(), "{:?}", store.sets());
        assert_eq!(store.value("Bratsk/office"), None);
        assert_eq!(store.value("Bratsk/home").as_deref(), Some(OLD_HOME));
        assert_no_secret_in_dir(dir.path(), "после успешного восстановления с маркером");

        let reopened = Settings::load(&path, store.as_ref()).unwrap();
        assert!(reopened.file_load_error.is_none(), "{:?}", reopened.file_load_error);
        assert!(reopened.secret_load_errors.is_empty(), "{:?}", reopened.secret_load_errors);
        assert_eq!(reopened.listen.port(), 19091);
        let office = reopened.profiles.iter().find(|p| p.name == "office").unwrap();
        assert_eq!(office.password, None);
        let home = reopened.profiles.iter().find(|p| p.name == "home").unwrap();
        assert_eq!(home.password.as_deref(), Some(OLD_HOME));
    }

    #[test]
    fn restore_backup_refuses_when_pending_disappears_after_confirmation_and_restores_only_after_new_confirmation(
    ) {
        let dir = TempDir::new("restore-pending-gone");
        let path = dir.path().join("settings.toml");
        let store = Arc::new(SpyStore::default());
        seed_two_profiles(&path, &store);
        store.put("Bratsk/office", NEW_OFFICE);
        write_pending(&path, &["Bratsk/office"]);
        let corrupt = b"this is not valid toml {{{{";
        fs::write(&path, corrupt).unwrap();
        let backup_before = fs::read(backup_path(&path)).unwrap();
        let secrets_before = store.snapshot();

        let loaded = Settings::load(&path, store.as_ref()).unwrap();
        let error = loaded.file_load_error.clone().expect("маркер должен требовать восстановления");
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let engine = test_engine(&rt, dir.path());
        let shutdown = shared_shutdown(&engine);
        let mut app = recovery_app(engine, shutdown, &path, &store, error);
        let ctx = egui::Context::default();
        store.clear_log();

        // Проверяем симметричное условие execute(): экран подтверждения
        // RestoreBackup показывает найденный маркер и предупреждает об удалении
        // затронутых паролей, поэтому исчезновение маркера до действия тоже
        // меняет последствия и требует нового подтверждения.
        let _ = render(&mut app, &ctx, Vec::new());
        assert_cached_flags(&app, &ctx, true, true, "исходный кадр с маркером и копией");
        app.confirm = Some(RecoveryAction::RestoreBackup);
        let output = render(&mut app, &ctx, Vec::new());
        let confirm = normalize(&ui_text(&output));
        assert!(confirm.contains("Настройки будут восстановлены из резервной копии"), "{confirm}");
        assert!(confirm.contains("Обнаружен маркер"), "{confirm}");
        assert!(confirm.contains("затронутые пароли"), "{confirm}");

        fs::remove_file(pending_path(&path)).unwrap();
        assert!(!pending_path(&path).exists());
        let files_after_external = dir_snapshot(dir.path());
        assert_eq!(store.snapshot(), secrets_before, "внешнее удаление маркера не меняет секреты");

        let output = render(&mut app, &ctx, Vec::new());
        let cached_confirm = normalize(&ui_text(&output));
        assert!(
            cached_confirm.contains("Обнаружен маркер"),
            "кадр не должен перечитывать .pending: {cached_confirm}"
        );
        assert_cached_flags(&app, &ctx, true, true, "кадр подтверждения после удаления маркера");

        click_label(&mut app, &ctx, "Подтвердить восстановление");
        assert!(!app.resolved, "действие с исчезнувшим .pending не должно выполняться");
        assert!(app.confirm.is_none());
        assert_stopped(&app);
        let notice = app.notice.clone().expect("отмена из-за исчезновения .pending должна быть сообщена");
        assert_requests_new_confirmation(&notice, "отмена RestoreBackup после исчезновения .pending");
        assert_cached_flags(&app, &ctx, false, true, "отказ должен обновить кэш маркера");
        assert_eq!(dir_snapshot(dir.path()), files_after_external, "отказ не должен менять файлы");
        assert_eq!(fs::read(&path).unwrap(), corrupt, "повреждённый файл не должен меняться");
        assert!(!pending_path(&path).exists(), ".pending не должен появиться при отказе");
        assert_eq!(fs::read(backup_path(&path)).unwrap(), backup_before, ".bak не должен меняться");
        assert!(!corrupt_backup_path(&path).exists(), "отказ не должен создавать .corrupt");
        assert_eq!(store.snapshot(), secrets_before, "секреты должны сохраниться до нового подтверждения");
        assert_eq!(store.value("Bratsk/office").as_deref(), Some(NEW_OFFICE));
        assert!(store.sets().is_empty(), "{:?}", store.sets());
        assert!(store.deletes().is_empty(), "{:?}", store.deletes());

        let output = render(&mut app, &ctx, Vec::new());
        let screen = normalize(&ui_text(&output));
        assert!(screen.contains("Маркер: не найден · резервная копия: найдена"), "{screen}");
        assert!(screen.contains("Восстановить из резервной копии"), "{screen}");
        assert!(!screen.contains("Настройки восстановлены и согласованы"), "{screen}");
        assert_no_secret_in_text(&screen, "экран после отказа по исчезнувшему .pending");

        click_label(&mut app, &ctx, "Восстановить из резервной копии");
        assert!(matches!(app.confirm, Some(RecoveryAction::RestoreBackup)));
        let output = render(&mut app, &ctx, Vec::new());
        let confirm = normalize(&ui_text(&output));
        assert!(confirm.contains("Настройки будут восстановлены из резервной копии"), "{confirm}");
        assert!(
            !confirm.contains("Обнаружен маркер"),
            "новое подтверждение не должно предупреждать об исчезнувшем маркере: {confirm}"
        );
        assert_eq!(
            dir_snapshot(dir.path()),
            files_after_external,
            "новый экран подтверждения не должен менять файлы"
        );
        assert_eq!(store.snapshot(), secrets_before, "новый экран подтверждения не меняет секреты");

        click_label(&mut app, &ctx, "Подтвердить восстановление");
        assert!(app.resolved, "только новое подтверждение должно выполнить действие: {:?}", app.notice);
        assert!(app.confirm.is_none());
        assert!(app.notice.is_none(), "{:?}", app.notice);
        assert_stopped(&app);
        assert_cached_flags(&app, &ctx, false, true, "после успешного RestoreBackup без маркера");
        assert!(!pending_path(&path).exists(), ".pending должен отсутствовать");
        assert_eq!(fs::read(&path).unwrap(), backup_before, "должна вернуться резервная копия");
        assert_eq!(fs::read(corrupt_backup_path(&path)).unwrap(), corrupt);
        assert!(store.deletes().is_empty(), "без маркера пароли не удаляются: {:?}", store.deletes());
        assert!(store.sets().is_empty(), "{:?}", store.sets());
        assert_eq!(store.snapshot(), secrets_before, "секреты не должны меняться");
        assert_eq!(store.value("Bratsk/office").as_deref(), Some(NEW_OFFICE));
        assert_eq!(store.value("Bratsk/home").as_deref(), Some(OLD_HOME));
        assert_no_secret_in_dir(dir.path(), "после успешного RestoreBackup без маркера");

        let reopened = Settings::load(&path, store.as_ref()).unwrap();
        assert!(reopened.file_load_error.is_none(), "{:?}", reopened.file_load_error);
        assert!(reopened.secret_load_errors.is_empty(), "{:?}", reopened.secret_load_errors);
        assert_eq!(reopened.listen.port(), 19091);
        let office = reopened.profiles.iter().find(|p| p.name == "office").unwrap();
        assert_eq!(office.password.as_deref(), Some(NEW_OFFICE));
        let home = reopened.profiles.iter().find(|p| p.name == "home").unwrap();
        assert_eq!(home.password.as_deref(), Some(OLD_HOME));
    }

    /// Отчёт стартового восстановления и ошибка журнала могут содержать
    /// секреты (имя адаптера, путь с секретом); `Engine::redact_text` обязан
    /// их маскировать до записи в журнал приложения.
    #[test]
    fn startup_recovery_report_and_journal_error_are_redacted_by_engine() {
        const SECRET_PASS: &str = "synthetic-main-startup-secret";
        let rt = runtime();
        let dir = TempDir::new("startup-report-redaction");
        let ops = FakeOps::new(prior_proxy());
        let (mut changes, report) =
            bratsk_platform::SystemChanges::begin(dir.path(), ops.clone()).expect("начало журнала");
        assert!(report.is_none());
        changes.register_tun_adapter(&format!("адаптер-{SECRET_PASS}")).expect("запись адаптера в журнал");
        changes.keep_journal_for_recovery();

        let redaction_profile = profile("redaction", Some(SECRET_PASS));
        let engine = Engine::new(rt.handle().clone(), dir.path().to_path_buf(), ops);
        engine.set_redaction_profiles(std::slice::from_ref(&redaction_profile));
        let recovered = engine.recover().expect("recover не падает").expect("журнал должен быть найден");
        assert!(recovered.is_clean(), "{:?}", recovered.failed);
        assert_eq!(recovered.undone.len(), 1, "{:?}", recovered.undone);
        assert!(
            recovered.undone[0].contains(SECRET_PASS),
            "отчёт движка хранит исходный текст undone: {:?}",
            recovered.undone
        );
        let masked_undone = engine.redact_text(&recovered.undone[0]);
        assert!(!masked_undone.contains(SECRET_PASS), "undone не замаскирован: {masked_undone}");
        assert!(masked_undone.contains("***"), "в undone нет маскировки: {masked_undone}");

        let blocked_parent = dir.path().join(SECRET_PASS);
        std::fs::create_dir_all(&blocked_parent).unwrap();
        let blocked_state = blocked_parent.join("state");
        std::fs::write(&blocked_state, b"not a directory").unwrap();
        let err_engine = Engine::new(rt.handle().clone(), blocked_state, FakeOps::new(prior_proxy()));
        err_engine.set_redaction_profiles(std::slice::from_ref(&redaction_profile));
        let error = err_engine.recover().expect_err("файл вместо каталога журнала должен дать ошибку");
        let raw = error.to_string();
        assert!(raw.contains(SECRET_PASS), "ошибка журнала содержит путь с секретом: {raw}");
        let masked_error = err_engine.redact_text(&raw);
        assert!(!masked_error.contains(SECRET_PASS), "ошибка журнала не замаскирована: {masked_error}");
        assert!(masked_error.contains("***"), "в ошибке журнала нет маскировки: {masked_error}");
    }

    /// `main()` монолитен, поэтому регрессия проверяет его production-часть:
    /// стартовые warn! получают только замаскированные `undone`, `failed` и
    /// ошибку журнала.
    #[test]
    fn startup_recovery_log_sites_redact_undone_failed_and_journal_error() {
        let source = include_str!("main.rs");
        let marker = "mod recovery_tests";
        let production = &source[..source.find(marker).expect("модуль recovery_tests")];
        let undone_redaction = "r.undone.iter().map(|item| engine.redact_text(item)).collect()";
        assert_eq!(
            production.matches(undone_redaction).count(),
            2,
            "обе ветки стартового отчёта обязаны маскировать r.undone"
        );
        assert!(
            production.contains(
                "let failed: Vec<String> = r.failed.iter().map(|message| engine.redact_text(message)).collect();"
            ),
            "ошибки стартового отчёта должны маскироваться"
        );
        assert!(
            production.contains("let error = engine.redact_text(&e.to_string());"),
            "ошибка чтения журнала на старте должна маскироваться"
        );
        assert!(!production.contains("r.undone.join(\"; \")"), "сырой r.undone не должен попадать в лог");
        assert!(!production.contains("r.undone, failed"), "сырой r.undone не должен попадать в лог");
        assert!(
            !production.contains("warn!(\"проверка журнала изменений: {e}\")"),
            "сырая ошибка журнала не должна попадать в лог"
        );
    }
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

#[cfg(test)]
mod theme_tests {
    //! #79: окно восстановления использует палитру светлой и тёмной темы,
    //! переключение темы отражается на цветах без перезапуска, а настройка
    //! интервалов конструктора сохраняется для обеих тем.

    use super::*;
    use crate::app::test_support::{make_engine, prior_proxy, runtime, FakeOps, TempDir};
    use crate::palette::{Palette, DARK, LIGHT};
    use bratsk_app::secrets::MemoryStore;
    use egui::{Color32, Theme, ThemePreference};

    fn recovery_fixture() -> (tokio::runtime::Runtime, TempDir, RecoveryApp) {
        let rt = runtime();
        let dir = TempDir::new("theme-recovery");
        let engine = make_engine(&rt, dir.path(), FakeOps::new(prior_proxy()));
        let shutdown = Arc::new(app::ShutdownController::new(engine.clone()));
        let app = RecoveryApp {
            engine,
            shutdown,
            settings_path: dir.path().join("settings.toml"),
            secrets: Arc::new(MemoryStore::default()),
            error: "синтетическая ошибка загрузки".into(),
            confirm: None,
            notice: None,
            resolved: false,
            resolved_note: None,
        };
        (rt, dir, app)
    }

    fn render(app: &mut RecoveryApp, ctx: &egui::Context, events: Vec<egui::Event>) -> egui::FullOutput {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1200.0, 900.0))),
            focused: true,
            events,
            ..Default::default()
        };
        let mut frame = eframe::Frame::_new_kittest();
        let mut output = ctx.run_ui(input, |ui| eframe::App::ui(app, ui, &mut frame));
        output.textures_delta.clear();
        output
    }

    #[derive(Clone, Debug)]
    struct RenderedText {
        text: String,
        sections: Vec<(String, egui::TextFormat)>,
        fallback_color: Color32,
        override_text_color: Option<Color32>,
    }

    fn collect_text(shape: &egui::Shape, out: &mut Vec<RenderedText>) {
        match shape {
            egui::Shape::Text(text) => {
                let job = &text.galley.job;
                let sections = job
                    .sections
                    .iter()
                    .map(|section| {
                        let range = section.byte_range.start.0..section.byte_range.end.0;
                        (job.text[range].to_string(), section.format.clone())
                    })
                    .collect();
                out.push(RenderedText {
                    text: job.text.clone(),
                    sections,
                    fallback_color: text.fallback_color,
                    override_text_color: text.override_text_color,
                });
            }
            egui::Shape::Vec(shapes) => {
                for shape in shapes {
                    collect_text(shape, out);
                }
            }
            _ => {}
        }
    }

    fn rendered_texts(output: &egui::FullOutput) -> Vec<RenderedText> {
        let mut out = Vec::new();
        for clipped in &output.shapes {
            collect_text(&clipped.shape, &mut out);
        }
        out
    }

    fn normalize(text: &str) -> String {
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    fn find_text<'a>(texts: &'a [RenderedText], needle: &str) -> &'a RenderedText {
        let needle = normalize(needle);
        texts.iter().find(|text| normalize(&text.text).contains(&needle)).unwrap_or_else(|| {
            panic!(
                "не найден текст «{needle}»; отрисовано: {:#?}",
                texts.iter().map(|t| &t.text).collect::<Vec<_>>()
            )
        })
    }

    fn section_color(text: &RenderedText, needle: &str) -> Color32 {
        let needle = normalize(needle);
        let (_, format) = text
            .sections
            .iter()
            .find(|(section, _)| normalize(section).contains(&needle))
            .unwrap_or_else(|| panic!("в «{}» нет секции «{needle}»: {:?}", text.text, text.sections));
        if let Some(color) = text.override_text_color {
            color
        } else if format.color == Color32::PLACEHOLDER {
            text.fallback_color
        } else {
            format.color
        }
    }

    fn themes() -> [(&'static str, ThemePreference, Palette); 2] {
        [("light", ThemePreference::Light, LIGHT), ("dark", ThemePreference::Dark, DARK)]
    }

    #[test]
    fn recovery_ui_uses_palette_in_both_themes_and_switches_live() {
        let (_rt, _dir, mut app) = recovery_fixture();
        let ctx = egui::Context::default();
        ctx.all_styles_mut(|style| style.animation_time = 0.0);

        for (theme, preference, palette) in themes() {
            ctx.set_theme(preference);
            app.confirm = None;
            app.resolved = false;
            app.resolved_note = None;
            app.notice = Some("синтетическое уведомление".into());

            let output = render(&mut app, &ctx, Vec::new());
            let texts = rendered_texts(&output);
            let heading = find_text(&texts, "Не удалось безопасно загрузить настройки");
            assert_eq!(
                section_color(heading, "Не удалось безопасно загрузить настройки"),
                palette.error,
                "{theme}: заголовок ошибки должен использовать error из палитры"
            );
            let notice = find_text(&texts, "синтетическое уведомление");
            assert_eq!(section_color(notice, "синтетическое уведомление"), palette.error);

            app.notice = None;
            app.confirm = Some(RecoveryAction::RecoverPending);
            let output = render(&mut app, &ctx, Vec::new());
            let texts = rendered_texts(&output);
            let backup_warning = find_text(&texts, "не найдена — будут возвращены настройки по умолчанию");
            assert_eq!(
                section_color(backup_warning, "не найдена — будут возвращены"),
                palette.warning,
                "{theme}: предупреждение об отсутствии резервной копии"
            );
            let danger = find_text(&texts, "Внимание: затронутые пароли");
            assert_eq!(
                section_color(danger, "Внимание: затронутые пароли"),
                palette.error,
                "{theme}: предупреждение об удалении паролей должно быть error"
            );

            app.confirm = None;
            app.resolved = true;
            app.resolved_note = Some("синтетическая заметка".into());
            let output = render(&mut app, &ctx, Vec::new());
            let texts = rendered_texts(&output);
            let success = find_text(&texts, "Настройки восстановлены и согласованы");
            assert_eq!(
                section_color(success, "Настройки восстановлены и согласованы"),
                palette.success,
                "{theme}: успешное завершение восстановления должно быть success"
            );
            let note = find_text(&texts, "синтетическая заметка");
            assert_eq!(
                section_color(note, "синтетическая заметка"),
                palette.warning,
                "{theme}: заметка после восстановления должна быть warning"
            );
        }
    }

    #[test]
    fn recovery_constructor_keeps_spacing_for_both_themes() {
        let rt = runtime();
        let dir = TempDir::new("theme-recovery-spacing");
        let engine = make_engine(&rt, dir.path(), FakeOps::new(prior_proxy()));
        let shutdown = Arc::new(app::ShutdownController::new(engine.clone()));
        let cc = eframe::CreationContext::_new_kittest(egui::Context::default());
        let _recovery = RecoveryApp::new(
            &cc,
            engine,
            shutdown,
            dir.path().join("settings.toml"),
            Arc::new(MemoryStore::default()),
            "синтетическая ошибка".into(),
        );
        for theme in [Theme::Light, Theme::Dark] {
            let style = cc.egui_ctx.style_of(theme);
            assert_eq!(
                style.spacing.item_spacing,
                egui::vec2(8.0, 6.0),
                "интервалы окна восстановления должны сохраняться для {theme:?}"
            );
            assert_eq!(
                style.spacing.button_padding,
                egui::vec2(10.0, 4.0),
                "отступы кнопок окна восстановления должны сохраняться для {theme:?}"
            );
        }
    }
}
