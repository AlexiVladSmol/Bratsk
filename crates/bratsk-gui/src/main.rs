//! Bratsk — окно приложения.
// В релизной сборке под Windows не показываем консольное окно.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod app;
mod form;
mod util;

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bratsk_app::settings::{backup_path, corrupt_backup_path, pending_path};
use bratsk_app::{default_secret_store, Engine, LogBuffer, SecretStore, Settings};
use eframe::egui::{self, Color32, RichText};
use tracing::{error, info, warn};
use tracing_subscriber::prelude::*;
use tracing_subscriber::EnvFilter;

const RED: Color32 = Color32::from_rgb(0xd1, 0x3b, 0x3b);
const YELLOW: Color32 = Color32::from_rgb(0xd2, 0x99, 0x22);
const GREEN: Color32 = Color32::from_rgb(0x2e, 0xa0, 0x43);

fn path_present(path: &Path) -> bool {
    path.try_exists().unwrap_or_default()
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
    engine: Engine,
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
        engine: Engine,
        settings_path: PathBuf,
        secrets: Arc<dyn SecretStore>,
        error: String,
    ) -> Self {
        cc.egui_ctx.set_pixels_per_point(cc.egui_ctx.pixels_per_point().max(1.0));
        let mut style = (*cc.egui_ctx.global_style()).clone();
        style.spacing.item_spacing = egui::vec2(8.0, 6.0);
        style.spacing.button_padding = egui::vec2(10.0, 4.0);
        cc.egui_ctx.set_global_style(style);
        Self {
            engine,
            settings_path,
            secrets,
            error,
            confirm: None,
            notice: None,
            resolved: false,
            resolved_note: None,
        }
    }

    fn marker_present(&self) -> bool {
        path_present(&pending_path(&self.settings_path))
    }

    fn backup_present(&self) -> bool {
        path_present(&backup_path(&self.settings_path))
    }

    fn execute(&mut self, action: RecoveryAction) {
        self.confirm = None;
        let secrets = RecoverySecrets { inner: self.secrets.clone() };
        let result = match action {
            RecoveryAction::RecoverPending => Settings::recover_pending(&self.settings_path, &secrets),
            RecoveryAction::RestoreBackup => Settings::restore_backup(&self.settings_path, &secrets),
            RecoveryAction::Reset => Settings::reset_corrupt(&self.settings_path),
        };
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
        ui.colored_label(RED, RichText::new("Не удалось безопасно загрузить настройки.").strong());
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
        ui.label(format!(
            "Маркер: {} · резервная копия: {}",
            if self.marker_present() { "найден" } else { "не найден" },
            if self.backup_present() { "найдена" } else { "не найдена" }
        ));

        if let Some(notice) = &self.notice {
            ui.add_space(6.0);
            ui.add(egui::Label::new(RichText::new(notice).color(RED)).wrap());
        }

        ui.add_space(8.0);
        if let Some(action) = self.confirm {
            self.confirm_ui(ui, action);
            return;
        }

        ui.strong("Выберите действие");
        let marker = self.marker_present();
        let backup = self.backup_present();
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
        let marker = self.marker_present();
        let backup = self.backup_present();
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
                        YELLOW,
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
                    RED,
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
                        YELLOW,
                        format!(
                            "Обнаружен маркер {}: восстановление снимет его.",
                            pending_path(&self.settings_path).display()
                        ),
                    );
                }
                ui.colored_label(
                    RED,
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
                    YELLOW,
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
            self.execute(action);
        }
    }

    fn resolved_ui(&mut self, ui: &mut egui::Ui) {
        ui.colored_label(GREEN, RichText::new("Настройки восстановлены и согласованы.").strong());
        ui.add_space(6.0);
        ui.label(
            "Обычная форма и автосохранение станут доступны после повторного запуска Bratsk — \
             закройте окно и запустите Bratsk снова.",
        );
        if let Some(note) = &self.resolved_note {
            ui.add_space(6.0);
            ui.add(egui::Label::new(RichText::new(note).color(YELLOW)).wrap());
        }
        ui.add_space(8.0);
        if ui.button("Закрыть").clicked() {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }
}

impl eframe::App for RecoveryApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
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
        self.engine.shutdown(Duration::from_secs(5));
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
            if let Some(error) = recovery_error {
                Ok(Box::new(RecoveryApp::new(cc, engine, settings_path, secrets, error)))
            } else {
                Ok(Box::new(app::BratskApp::new(cc, engine, settings, settings_path, secrets, log)))
            }
        }),
    );
    drop(rt);
    result
}
