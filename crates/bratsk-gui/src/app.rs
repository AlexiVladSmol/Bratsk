//! Главное окно.
//!
//! ┌ верх: статус, Старт/Стоп, активный профиль, режим, статистика ┐
//! │ слева: профили │ центр: редактор профиля, «Приложения», доп.   │
//! └ низ: окно лога (фильтр, поиск, очистка, сохранение в файл)    ┘

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bratsk_app::{Engine, LogBuffer, LogLine, Mode, SecretStore, Settings, Status};
use bratsk_core::inbound::check_listen_policy;
use bratsk_core::ProxyKind;
use eframe::egui::{self, Color32, RichText};
use tokio::sync::oneshot;
use tracing::{error, info, Level};

use crate::form::ProfileForm;
use crate::util;

const GREEN: Color32 = Color32::from_rgb(0x2e, 0xa0, 0x43);
const YELLOW: Color32 = Color32::from_rgb(0xd2, 0x99, 0x22);
const RED: Color32 = Color32::from_rgb(0xd1, 0x3b, 0x3b);
const GRAY: Color32 = Color32::from_rgb(0x8a, 0x8a, 0x8a);

enum Check {
    Running(oneshot::Receiver<Result<Duration, String>>),
    Done(Result<Duration, String>),
}

/// Запрос разового согласия на запуск с конкретным внешним адресом.
/// Согласие не сохраняется и не переносится на другой профиль или адрес.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ExternalStartRequest {
    listen: SocketAddr,
    profile: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LogFilter {
    Errors,
    Warnings,
    Info,
    Debug,
}

impl LogFilter {
    fn label(self) -> &'static str {
        match self {
            LogFilter::Errors => "Только ошибки",
            LogFilter::Warnings => "Предупреждения",
            LogFilter::Info => "Обычный",
            LogFilter::Debug => "Подробный",
        }
    }
    fn shows(self, l: Level) -> bool {
        let max = match self {
            LogFilter::Errors => Level::ERROR,
            LogFilter::Warnings => Level::WARN,
            LogFilter::Info => Level::INFO,
            LogFilter::Debug => Level::TRACE,
        };
        l <= max
    }
}

pub struct BratskApp {
    engine: Engine,
    settings: Settings,
    settings_path: PathBuf,
    secrets: Arc<dyn SecretStore>,
    /// Имена удалённых/переименованных профилей — их пароли стираются при сохранении.
    removed: Vec<String>,

    selected: Option<usize>,
    form: Option<ProfileForm>,
    form_error: Option<String>,
    checks: HashMap<String, Check>,

    log: LogBuffer,
    log_lines: Vec<LogLine>,
    log_seq: u64,
    log_filter: LogFilter,
    log_search: String,

    notice: Option<(String, bool, Instant)>,
    /// Ожидающее разовое согласие на запуск с внешним адресом.
    pending_external_start: Option<ExternalStartRequest>,
}

impl BratskApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        engine: Engine,
        settings: Settings,
        settings_path: PathBuf,
        secrets: Arc<dyn SecretStore>,
        log: LogBuffer,
    ) -> Self {
        cc.egui_ctx.set_pixels_per_point(cc.egui_ctx.pixels_per_point().max(1.0));
        let mut style = (*cc.egui_ctx.global_style()).clone();
        style.spacing.item_spacing = egui::vec2(8.0, 6.0);
        style.spacing.button_padding = egui::vec2(10.0, 4.0);
        cc.egui_ctx.set_global_style(style);

        let selected = settings
            .active_profile
            .as_ref()
            .and_then(|n| settings.profiles.iter().position(|p| &p.name == n))
            .or(if settings.profiles.is_empty() { None } else { Some(0) });
        let form = selected.map(|i| ProfileForm::from_profile(&settings.profiles[i]));
        Self {
            engine,
            settings,
            settings_path,
            secrets,
            removed: Vec::new(),
            selected,
            form,
            form_error: None,
            checks: HashMap::new(),
            log,
            log_lines: Vec::new(),
            log_seq: 0,
            log_filter: LogFilter::Info,
            log_search: String::new(),
            notice: None,
            pending_external_start: None,
        }
    }

    fn notify(&mut self, text: impl Into<String>, is_error: bool) {
        self.notice = Some((text.into(), is_error, Instant::now()));
    }

    fn save_settings(&mut self) -> bool {
        match self.settings.save(&self.settings_path, self.secrets.as_ref(), &self.removed) {
            Ok(()) => {
                self.removed.clear();
                true
            }
            Err(e) => {
                error!("не удалось сохранить настройки: {e}");
                self.notify(format!("Не удалось сохранить настройки: {e}"), true);
                false
            }
        }
    }

    fn form_dirty(&self) -> bool {
        match (&self.form, self.selected) {
            (Some(f), Some(i)) => *f != ProfileForm::from_profile(&self.settings.profiles[i]),
            (Some(_), None) => true,
            _ => false,
        }
    }

    fn request_start(&mut self) {
        let Some(profile) = self.settings.active().map(|p| p.name.clone()) else {
            self.notify("не выбран профиль подключения", true);
            return;
        };
        let listen = self.settings.listen;
        if check_listen_policy(listen, false).is_err() {
            // Разовое согласие: адрес и профиль фиксируются в запросе и
            // сверяются перед запуском; в настройках ничего не сохраняется.
            self.pending_external_start = Some(ExternalStartRequest { listen, profile });
            return;
        }
        if let Err(e) = self.engine.start(&self.settings) {
            self.notify(e, true);
        }
    }

    fn external_consent_modal(&mut self, ctx: &egui::Context) {
        let Some(req) = self.pending_external_start.clone() else { return };
        if self.settings.listen != req.listen
            || self.settings.active_profile.as_deref() != Some(req.profile.as_str())
        {
            self.pending_external_start = None;
            self.notify(
                "Адрес или профиль изменились — подтвердите разрешение на внешний доступ заново",
                true,
            );
            return;
        }

        let mut decision = None;
        let response = egui::Modal::new(egui::Id::unique("external_access_confirm")).show(ctx, |ui| {
            ui.set_max_width(460.0);
            ui.heading("Внешний доступ к локальному прокси");
            ui.add_space(4.0);
            if req.listen.ip().is_unspecified() {
                ui.label(format!(
                    "Адрес {} принимает подключения на всех сетевых интерфейсах этого компьютера.",
                    req.listen
                ));
            } else {
                ui.label(format!("Адрес {} доступен другим устройствам в сети.", req.listen));
            }
            ui.label(format!("Профиль: «{}».", req.profile));
            ui.colored_label(
                RED,
                "Другие устройства смогут подключиться к прокси Bratsk и использовать его \
                 с вашими учётными данными прокси-сервера.",
            );
            ui.label(
                "Разрешение действует только на этот запуск и не сохраняется. \
                 При смене профиля или адреса его нужно подтвердить заново.",
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button("Отмена").clicked() {
                    decision = Some(false);
                }
                if ui
                    .add(egui::Button::new(RichText::new("Разрешить запуск").color(Color32::WHITE)).fill(RED))
                    .clicked()
                {
                    decision = Some(true);
                }
            });
        });
        if decision.is_none() && response.should_close() {
            decision = Some(false);
        }
        match decision {
            Some(true) => {
                self.pending_external_start = None;
                if self.settings.listen != req.listen
                    || self.settings.active_profile.as_deref() != Some(req.profile.as_str())
                {
                    self.notify(
                        "Адрес или профиль изменились — подтвердите разрешение на внешний доступ заново",
                        true,
                    );
                } else if let Err(e) = self.engine.start_with_external_access(&self.settings) {
                    self.notify(e, true);
                }
            }
            Some(false) => {
                self.pending_external_start = None;
                self.notify(
                    format!(
                        "Запуск отменён: адрес {} доступен другим устройствам, \
                         для него требуется явное разрешение",
                        req.listen
                    ),
                    false,
                );
            }
            None => {}
        }
    }

    fn poll(&mut self) {
        let new = self.log.since(self.log_seq);
        if let Some(last) = new.last() {
            self.log_seq = last.seq;
        }
        self.log_lines.extend(new);
        let excess = self.log_lines.len().saturating_sub(5000);
        self.log_lines.drain(..excess);

        for check in self.checks.values_mut() {
            if let Check::Running(rx) = check {
                match rx.try_recv() {
                    Ok(r) => *check = Check::Done(r),
                    Err(oneshot::error::TryRecvError::Closed) => {
                        *check = Check::Done(Err("проверка прервана".into()))
                    }
                    Err(oneshot::error::TryRecvError::Empty) => {}
                }
            }
        }
        if let Some((_, _, t)) = &self.notice {
            if t.elapsed() > Duration::from_secs(8) {
                self.notice = None;
            }
        }
    }

    // ---------- верхняя панель ----------

    fn top_bar(&mut self, ui: &mut egui::Ui) {
        let status = self.engine.status();
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.heading(RichText::new("Bratsk").strong());
            ui.separator();
            let (color, text) = match &status {
                Status::Stopped => (GRAY, "Остановлено".to_string()),
                Status::Starting => (YELLOW, "Запуск…".to_string()),
                Status::Stopping => (YELLOW, "Остановка, восстановление настроек…".to_string()),
                Status::Running { profile, listen, mode, .. } => {
                    (GREEN, format!("Работает · «{profile}» · {} · {listen}", mode.label()))
                }
                Status::Failed(e) => (RED, format!("Ошибка: {e}")),
            };
            let (rect, _) = ui.allocate_exact_size(egui::vec2(14.0, 14.0), egui::Sense::hover());
            ui.painter().circle_filled(rect.center(), 6.0, color);
            ui.add(egui::Label::new(RichText::new(text).color(color)).truncate());

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let active = status.is_active();
                let stop = ui.add_enabled(
                    active && status != Status::Stopping,
                    egui::Button::new(RichText::new("Стоп").size(15.0)),
                );
                if stop.clicked() {
                    self.engine.stop();
                }
                let mode_error = self.settings.mode.platform_unavailable_reason();
                let secret_error = self
                    .settings
                    .active_profile
                    .as_ref()
                    .and_then(|name| self.settings.secret_load_errors.get(name));
                let can_start = !active
                    && self.settings.active().is_some()
                    && mode_error.is_none()
                    && secret_error.is_none();
                let start = ui
                    .add_enabled(
                        can_start,
                        egui::Button::new(RichText::new("Старт").size(15.0).color(Color32::WHITE))
                            .fill(if can_start { GREEN } else { GRAY }),
                    )
                    .on_disabled_hover_text(
                        mode_error
                            .or(secret_error.map(String::as_str))
                            .unwrap_or("Выберите профиль подключения"),
                    );
                if start.clicked() {
                    if self.form_dirty() {
                        self.notify(
                            "В профиле есть несохранённые изменения — запуск с сохранённой версией",
                            false,
                        );
                    }
                    self.request_start();
                }
            });
        });

        ui.horizontal(|ui| {
            let running = self.engine.status().is_active();
            ui.label("Профиль:");
            let current = self.settings.active_profile.clone().unwrap_or_else(|| "— не выбран —".into());
            ui.add_enabled_ui(!running, |ui| {
                egui::ComboBox::from_id_salt("active_profile").selected_text(current).width(200.0).show_ui(
                    ui,
                    |ui| {
                        let names: Vec<String> =
                            self.settings.profiles.iter().map(|p| p.name.clone()).collect();
                        for n in names {
                            let sel = self.settings.active_profile.as_deref() == Some(&n);
                            if ui.selectable_label(sel, &n).clicked() && !sel {
                                self.settings.active_profile = Some(n);
                                self.pending_external_start = None;
                                self.save_settings();
                            }
                        }
                    },
                );
                ui.label("Режим:");
                egui::ComboBox::from_id_salt("mode")
                    .selected_text(self.settings.mode.label())
                    .width(200.0)
                    .show_ui(ui, |ui| {
                        for m in [Mode::SystemProxy, Mode::LocalOnly, Mode::FullTunnel] {
                            let r = ui.add_enabled(
                                m.platform_unavailable_reason().is_none(),
                                egui::Button::selectable(self.settings.mode == m, m.label()),
                            );
                            let r = r.on_disabled_hover_text(m.platform_unavailable_reason().unwrap_or(""));
                            if r.clicked() && self.settings.mode != m {
                                self.settings.mode = m;
                                self.save_settings();
                            }
                        }
                    });
            })
            .response
            .on_disabled_hover_text("Остановите, чтобы сменить профиль или режим");

            if let (Some(s), Status::Running { since, .. }) = (self.engine.stats(), &status) {
                ui.separator();
                ui.label(format!(
                    "соединений: {} (всего {}, ошибок {}) · отправлено {} · получено {} · {}",
                    s.active,
                    s.total,
                    s.failed,
                    util::bytes(s.bytes_up),
                    util::bytes(s.bytes_down),
                    util::uptime(since.elapsed())
                ));
            }
        });

        if !self.settings.secret_load_errors.is_empty() {
            ui.colored_label(YELLOW, "Не удалось загрузить пароли. Разблокируйте хранилище и перезапустите Bratsk. Сохранение настроек приостановлено.");
        }
        if let Some(reason) = self.settings.mode.platform_unavailable_reason() {
            ui.colored_label(YELLOW, reason);
        }
        if let Some((text, is_error, _)) = &self.notice {
            ui.colored_label(if *is_error { RED } else { YELLOW }, text);
        }
        ui.add_space(4.0);
    }

    // ---------- список профилей ----------

    fn profiles_panel(&mut self, ui: &mut egui::Ui) {
        ui.add_space(6.0);
        ui.heading("Профили");
        ui.add_space(4.0);
        let mut clicked = None;
        egui::ScrollArea::vertical()
            .auto_shrink([false, true])
            .max_height(ui.available_height() - 110.0)
            .show(ui, |ui| {
                for (i, p) in self.settings.profiles.iter().enumerate() {
                    let active = self.settings.active_profile.as_deref() == Some(&p.name);
                    let (mark, mark_color) = match self.checks.get(&p.name) {
                        Some(Check::Running(_)) => (" — проверка…", ui.visuals().weak_text_color()),
                        Some(Check::Done(Ok(_))) => (" — OK", GREEN),
                        Some(Check::Done(Err(_))) => (" — ошибка", RED),
                        None => ("", GRAY),
                    };
                    let fmt = |color| egui::TextFormat { color, ..Default::default() };
                    let mut text = egui::text::LayoutJob::default();
                    text.append(&p.name, 0.0, fmt(ui.visuals().strong_text_color()));
                    if active {
                        text.append(" (активный)", 0.0, fmt(GREEN));
                    }
                    text.append(mark, 0.0, fmt(mark_color));
                    text.append(
                        &format!("\n{} · {}:{}", p.kind_label(), p.host, p.port),
                        0.0,
                        fmt(ui.visuals().weak_text_color()),
                    );
                    let r = ui.add_sized(
                        [ui.available_width(), 38.0],
                        egui::Button::selectable(self.selected == Some(i), text),
                    );
                    if r.clicked() {
                        clicked = Some(i);
                    }
                }
                if self.settings.profiles.is_empty() {
                    ui.weak("Профилей пока нет.\nНажмите «Добавить».");
                }
            });
        if let Some(i) = clicked {
            if self.form_dirty() {
                self.notify("Несохранённые изменения профиля отменены", false);
            }
            self.selected = Some(i);
            self.form = Some(ProfileForm::from_profile(&self.settings.profiles[i]));
            self.form_error = None;
        }

        ui.add_space(6.0);
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            if ui.button("Добавить").clicked() {
                self.selected = None;
                self.form = Some(ProfileForm::new_profile(&self.settings.profiles));
                self.form_error = None;
            }
            let running_name = match self.engine.status() {
                Status::Running { profile, .. } => Some(profile),
                _ => None,
            };
            let can_delete = self.selected.is_some_and(|i| {
                running_name.as_deref() != Some(self.settings.profiles[i].name.as_str())
                    || !self.engine.status().is_active()
            });
            if ui
                .add_enabled(can_delete, egui::Button::new("Удалить"))
                .on_disabled_hover_text("Нельзя удалить работающий профиль")
                .clicked()
            {
                if let Some(i) = self.selected.take() {
                    let p = self.settings.profiles.remove(i);
                    if self.settings.active_profile.as_deref() == Some(&p.name) {
                        self.settings.active_profile = self.settings.profiles.first().map(|p| p.name.clone());
                    }
                    self.pending_external_start = None;
                    self.checks.remove(&p.name);
                    self.removed.push(p.name.clone());
                    self.form = None;
                    if self.save_settings() {
                        info!("профиль «{}» удалён", p.name);
                    }
                }
            }
            if ui
                .add_enabled(!self.settings.profiles.is_empty(), egui::Button::new("Проверить все"))
                .on_hover_text(format!("Открыть тестовый туннель до {}", self.settings.check_target))
                .clicked()
            {
                for p in self.settings.profiles.clone() {
                    let rx = self.engine.check(p.clone(), self.settings.check_target.clone());
                    self.checks.insert(p.name, Check::Running(rx));
                }
            }
        });
    }

    // ---------- редактор профиля ----------

    fn editor(&mut self, ui: &mut egui::Ui) {
        let Some(form) = self.form.as_mut() else {
            ui.add_space(20.0);
            ui.vertical_centered(|ui| {
                ui.weak("Выберите профиль слева или добавьте новый.");
            });
            return;
        };
        ui.heading(if form.original_name.is_some() {
            "Профиль подключения"
        } else {
            "Новый профиль"
        });
        ui.add_space(4.0);

        egui::Grid::new("profile_form").num_columns(2).spacing([12.0, 8.0]).striped(false).show(ui, |ui| {
            ui.label("Название");
            ui.add(egui::TextEdit::singleline(&mut form.name).desired_width(280.0));
            ui.end_row();

            ui.label("Тип подключения");
            ui.horizontal(|ui| {
                ui.radio_value(&mut form.kind, ProxyKind::Http, "HTTP (Squid, 3proxy)");
                ui.radio_value(&mut form.kind, ProxyKind::Socks5, "SOCKS5 (Dante, ssh -D)");
            });
            ui.end_row();

            ui.label("IP-адрес / имя");
            ui.add(egui::TextEdit::singleline(&mut form.host).hint_text("10.0.0.5").desired_width(280.0));
            ui.end_row();

            ui.label("Порт");
            ui.add(egui::TextEdit::singleline(&mut form.port).desired_width(80.0));
            ui.end_row();

            ui.label("Логин");
            ui.add(
                egui::TextEdit::singleline(&mut form.username)
                    .hint_text("не обязательно")
                    .desired_width(280.0),
            );
            ui.end_row();

            ui.label("Пароль");
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut form.password)
                        .password(!form.show_password)
                        .desired_width(248.0),
                );
                ui.checkbox(&mut form.show_password, "показать");
            });
            ui.end_row();

            ui.label("Шифрование");
            ui.checkbox(&mut form.tls, "TLS до прокси-сервера (рекомендуется)");
            ui.end_row();

            if form.tls {
                ui.label("Имя в сертификате");
                ui.add(
                    egui::TextEdit::singleline(&mut form.tls_server_name)
                        .hint_text("если отличается от адреса")
                        .desired_width(280.0),
                );
                ui.end_row();

                ui.label("Корневой сертификат");
                ui.add(
                    egui::TextEdit::singleline(&mut form.tls_ca_file)
                        .hint_text("путь к .pem вашего УЦ, если нужен")
                        .desired_width(280.0),
                );
                ui.end_row();
            }
        });

        if !form.username.trim().is_empty() && !form.tls {
            ui.colored_label(
                YELLOW,
                "Внимание: без TLS логин и пароль передаются прокси-серверу в открытом виде.",
            );
        }
        if form.kind == ProxyKind::Http {
            ui.weak("Squid по умолчанию пропускает CONNECT только на порт 443 — см. docs/proxy-servers.md.");
        }
        if let Some(e) = &self.form_error {
            ui.colored_label(RED, e);
        }

        ui.add_space(6.0);
        let mut save = false;
        let mut cancel = false;
        let mut check = false;
        ui.horizontal(|ui| {
            save = ui.button("Сохранить").clicked();
            cancel = ui.button("Отменить").clicked();
            check = ui.button("Проверить").on_hover_text("Сохранить и открыть тестовый туннель").clicked();
            let name = self.form.as_ref().and_then(|f| f.original_name.clone());
            if let Some(c) = name.and_then(|n| self.checks.get(&n)) {
                match c {
                    Check::Running(_) => {
                        ui.spinner();
                        ui.label("проверка…");
                    }
                    Check::Done(Ok(d)) => {
                        ui.colored_label(GREEN, format!("прокси работает, {} мс", d.as_millis()));
                    }
                    Check::Done(Err(e)) => {
                        ui.colored_label(RED, format!("ошибка: {e}"));
                    }
                }
            }
        });

        if cancel {
            self.form = self.selected.map(|i| ProfileForm::from_profile(&self.settings.profiles[i]));
            self.form_error = None;
        }
        if save || check {
            self.commit_form();
            if check && self.form_error.is_none() {
                if let Some(i) = self.selected {
                    let p = self.settings.profiles[i].clone();
                    let rx = self.engine.check(p.clone(), self.settings.check_target.clone());
                    self.checks.insert(p.name, Check::Running(rx));
                }
            }
        }
    }

    fn commit_form(&mut self) {
        let Some(form) = self.form.as_ref() else { return };
        let profile = match form.to_profile(&self.settings.profiles) {
            Ok(p) => p,
            Err(e) => {
                self.form_error = Some(e);
                return;
            }
        };
        self.form_error = None;
        let name = profile.name.clone();
        match form.original_name.clone() {
            Some(old) => {
                let i = self.settings.profiles.iter().position(|p| p.name == old).expect("профиль из формы");
                if old != name {
                    self.removed.push(old.clone());
                    self.checks.remove(&old);
                    if self.settings.active_profile.as_deref() == Some(&old) {
                        self.settings.active_profile = Some(name.clone());
                    }
                }
                self.settings.profiles[i] = profile;
                self.selected = Some(i);
            }
            None => {
                self.settings.profiles.push(profile);
                self.selected = Some(self.settings.profiles.len() - 1);
                if self.settings.active_profile.is_none() {
                    self.settings.active_profile = Some(name.clone());
                }
            }
        }
        self.pending_external_start = None;
        self.form = self.selected.map(|i| ProfileForm::from_profile(&self.settings.profiles[i]));
        if self.save_settings() {
            info!("профиль «{name}» сохранён");
            if let Status::Running { profile, .. } = self.engine.status() {
                if profile == name {
                    self.notify("Изменения профиля вступят в силу после перезапуска (Стоп → Старт)", false);
                }
            }
        }
    }

    // ---------- приложения и дополнительные настройки ----------

    fn apps_section(&mut self, ui: &mut egui::Ui) {
        egui::CollapsingHeader::new(RichText::new("Приложения").strong())
            .id_salt("apps")
            .default_open(false)
            .show(ui, |ui| {
                ui.weak(
                    "Здесь будет список программ, которые используют сеть, с выбором для каждой: \
                     «Через прокси», «Напрямую» или «Заблокировать» (этап 6).",
                );
                egui::Grid::new("apps_grid").num_columns(4).striped(true).spacing([24.0, 4.0]).show(
                    ui,
                    |ui| {
                        for h in ["Приложение", "Соединений", "Трафик", "Действие"]
                        {
                            ui.label(RichText::new(h).strong());
                        }
                        ui.end_row();
                        ui.weak("—");
                        ui.weak("—");
                        ui.weak("—");
                        ui.weak("через прокси (по умолчанию)");
                        ui.end_row();
                    },
                );
                if self.settings.mode == Mode::SystemProxy {
                    ui.add_space(4.0);
                    ui.weak(
                        "В режиме «Системный прокси» через Bratsk идут программы, которые учитывают \
                         системные настройки прокси Windows, GNOME или KDE Plasma. \
                         Весь TCP-трафик перехватывается в режиме «Полный перехват» (этап 4).",
                    );
                }
            });
    }

    fn advanced_section(&mut self, ui: &mut egui::Ui) {
        let running = self.engine.status().is_active();
        egui::CollapsingHeader::new(RichText::new("Дополнительно").strong()).id_salt("advanced").show(
            ui,
            |ui| {
                ui.add_enabled_ui(!running, |ui| {
                    let mut changed = false;
                    egui::Grid::new("adv").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                        ui.label("Локальный прокси");
                        let mut s = self.settings.listen.to_string();
                        if ui.add(egui::TextEdit::singleline(&mut s).desired_width(180.0)).changed() {
                            if let Ok(a) = s.trim().parse::<SocketAddr>() {
                                if self.settings.listen != a {
                                    self.pending_external_start = None;
                                }
                                self.settings.listen = a;
                                changed = true;
                            }
                        }
                        ui.end_row();
                        ui.label("Без прокси для");
                        changed |= ui
                            .add(egui::TextEdit::singleline(&mut self.settings.bypass).desired_width(360.0))
                            .on_hover_text(if cfg!(target_os = "linux") {
                                "Адреса через «;»: localhost;127.0.0.0/8;::1;*.corp.ru"
                            } else {
                                "Адреса через «;», формат Windows: <local>;10.*;*.corp.ru"
                            })
                            .changed();
                        ui.end_row();
                        ui.label("Адрес для проверки");
                        changed |= ui
                            .add(
                                egui::TextEdit::singleline(&mut self.settings.check_target)
                                    .desired_width(180.0),
                            )
                            .changed();
                        ui.end_row();
                    });
                    if changed {
                        self.save_settings();
                    }
                })
                .response
                .on_disabled_hover_text("Остановите, чтобы изменить");
                ui.weak(format!("Файл настроек: {}", self.settings_path.display()));
                #[cfg(target_os = "linux")]
                ui.weak("Пароли: Secret Service (хранилище паролей вашего рабочего стола).");
                if !self.secrets.persistent() {
                    ui.colored_label(YELLOW, "Пароли на этой ОС пока не сохраняются между запусками.");
                }
            },
        );
    }

    // ---------- окно лога ----------

    fn log_panel(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.strong("Журнал");
            egui::ComboBox::from_id_salt("log_filter").selected_text(self.log_filter.label()).show_ui(
                ui,
                |ui| {
                    for f in [LogFilter::Errors, LogFilter::Warnings, LogFilter::Info, LogFilter::Debug] {
                        ui.selectable_value(&mut self.log_filter, f, f.label());
                    }
                },
            );
            ui.add(egui::TextEdit::singleline(&mut self.log_search).hint_text("поиск").desired_width(180.0));
            if ui.button("Очистить").clicked() {
                self.log.clear();
                self.log_lines.clear();
            }
            if ui.button("Сохранить в файл").clicked() {
                match self.export_log() {
                    Ok(p) => self.notify(format!("Журнал сохранён: {}", p.display()), false),
                    Err(e) => self.notify(format!("Не удалось сохранить журнал: {e}"), true),
                }
            }
        });
        ui.separator();

        let search = self.log_search.to_lowercase();
        let filter = self.log_filter;
        let rows: Vec<&LogLine> = self
            .log_lines
            .iter()
            .filter(|l| filter.shows(l.level))
            .filter(|l| search.is_empty() || l.message.to_lowercase().contains(&search))
            .collect();
        let row_h = ui.text_style_height(&egui::TextStyle::Monospace);
        egui::ScrollArea::vertical().auto_shrink([false, false]).stick_to_bottom(true).show_rows(
            ui,
            row_h,
            rows.len(),
            |ui, range| {
                for l in &rows[range] {
                    let color = match l.level {
                        Level::ERROR => RED,
                        Level::WARN => YELLOW,
                        Level::INFO => ui.visuals().text_color(),
                        _ => GRAY,
                    };
                    ui.label(RichText::new(l.to_string()).monospace().color(color));
                }
            },
        );
    }

    fn export_log(&self) -> std::io::Result<PathBuf> {
        let dir = bratsk_app::config_dir().join("logs");
        std::fs::create_dir_all(&dir)?;
        let path = dir.join(format!("bratsk-{}.log", chrono::Local::now().format("%Y%m%d-%H%M%S")));
        let text: String = self.log_lines.iter().map(|l| format!("{l}\n")).collect();
        std::fs::write(&path, text)?;
        Ok(path)
    }
}

impl eframe::App for BratskApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.poll();
        // Статус и статистика обновляются из сетевого потока — перерисовываем периодически.
        let ctx = ui.ctx().clone();
        ctx.request_repaint_after(Duration::from_millis(500));

        egui::Panel::top("top").show(ui, |ui| self.top_bar(ui));
        egui::Panel::bottom("log")
            .resizable(true)
            .default_size(230.0)
            .min_size(90.0)
            .show(ui, |ui| self.log_panel(ui));
        egui::Panel::left("profiles")
            .resizable(true)
            .default_size(240.0)
            .min_size(180.0)
            .show(ui, |ui| self.profiles_panel(ui));
        egui::CentralPanel::default_margins().show(ui, |ui| {
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                ui.add_space(6.0);
                self.editor(ui);
                ui.add_space(10.0);
                ui.separator();
                self.apps_section(ui);
                self.advanced_section(ui);
            });
        });
        self.external_consent_modal(&ctx);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        // Закрытие окна: остановить и дождаться восстановления системного прокси.
        self.engine.shutdown(Duration::from_secs(5));
    }
}

#[cfg(test)]
mod tests {
    //! B05 (#13): сценарии окна без запуска приложения.
    //!
    //! Проверяем только состояние окна и `Engine` с имитацией `SystemOps`:
    //! реальная привязка к wildcard или внешнему адресу не выполняется.

    use super::*;
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    use bratsk_app::secrets::MemoryStore;
    use bratsk_core::ProxyProfile;
    use bratsk_platform::{RouteSpec, SystemOps, SystemProxyState};

    #[derive(Default)]
    struct FakeOps {
        state: Mutex<SystemProxyState>,
        writes: AtomicUsize,
    }

    impl SystemOps for FakeOps {
        fn read_system_proxy(&self) -> io::Result<SystemProxyState> {
            Ok(self.state.lock().unwrap().clone())
        }
        fn write_system_proxy(&self, s: &SystemProxyState) -> io::Result<()> {
            self.writes.fetch_add(1, Ordering::SeqCst);
            *self.state.lock().unwrap() = s.clone();
            Ok(())
        }
        fn add_route(&self, _: &RouteSpec) -> io::Result<()> {
            Ok(())
        }
        fn delete_route(&self, _: &RouteSpec) -> io::Result<()> {
            Ok(())
        }
        fn remove_tun_adapter(&self, _: &str) -> io::Result<()> {
            Ok(())
        }
    }

    impl FakeOps {
        fn is_untouched(&self) -> bool {
            self.writes.load(Ordering::SeqCst) == 0
                && *self.state.lock().unwrap() == SystemProxyState::default()
        }
    }

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(tag: &str) -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "bratsk-gui-test-{tag}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn profile(name: &str) -> ProxyProfile {
        ProxyProfile {
            name: name.into(),
            kind: ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port: 1080,
            username: None,
            password: None,
            tls: false,
            tls_server_name: None,
            tls_ca_file: None,
        }
    }

    fn settings(listen: SocketAddr, mode: Mode, names: &[&str]) -> Settings {
        let active = names.first().map(|n| (*n).to_string());
        Settings {
            listen,
            mode,
            active_profile: active,
            profiles: names.iter().map(|n| profile(n)).collect(),
            ..Settings::default()
        }
    }

    fn build_app(
        rt: &tokio::runtime::Runtime,
        dir: &Path,
        ops: Arc<FakeOps>,
        settings: Settings,
    ) -> BratskApp {
        let mut engine = Engine::new(rt.handle().clone(), dir.join("state"), ops);
        engine.protect = false;
        let selected = settings
            .active_profile
            .as_ref()
            .and_then(|n| settings.profiles.iter().position(|p| &p.name == n))
            .or(if settings.profiles.is_empty() { None } else { Some(0) });
        let form = selected.map(|i| ProfileForm::from_profile(&settings.profiles[i]));
        let secrets: Arc<dyn SecretStore> = Arc::new(MemoryStore::default());
        BratskApp {
            engine,
            settings,
            settings_path: dir.join("settings.toml"),
            secrets,
            removed: Vec::new(),
            selected,
            form,
            form_error: None,
            checks: HashMap::new(),
            log: LogBuffer::new(128),
            log_lines: Vec::new(),
            log_seq: 0,
            log_filter: LogFilter::Info,
            log_search: String::new(),
            notice: None,
            pending_external_start: None,
        }
    }

    fn wait_status(app: &BratskApp, pred: impl Fn(&Status) -> bool, timeout: Duration) -> Status {
        let started = Instant::now();
        loop {
            let s = app.engine.status();
            if pred(&s) {
                return s;
            }
            assert!(started.elapsed() < timeout, "не дождались статуса, сейчас {s:?}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn ipv6_loopback_available() -> bool {
        match std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0)) {
            Ok(l) => {
                drop(l);
                true
            }
            Err(_) => false,
        }
    }

    #[test]
    fn loopback_ipv4_and_ipv6_start_without_consent() {
        let rt = tokio::runtime::Runtime::new().unwrap();

        // Обычный IPv4 loopback в режиме системного прокси: адрес сервера — 127.0.0.1:port.
        let dir = TestDir::new("v4");
        let ops = Arc::new(FakeOps::default());
        let listen: SocketAddr = (Ipv4Addr::LOCALHOST, 0).into();
        let mut app = build_app(&rt, dir.path(), ops.clone(), settings(listen, Mode::SystemProxy, &["тест"]));
        app.request_start();
        assert!(app.pending_external_start.is_none(), "для 127.0.0.1 согласие не требуется");
        let st = wait_status(&app, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
        let running = match st {
            Status::Running { listen, .. } => listen,
            other => panic!("ожидали Running, получили {other:?}"),
        };
        assert_eq!(running.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        let now = ops.state.lock().unwrap().clone();
        assert!(now.enabled, "системный прокси должен включаться");
        assert_eq!(now.server.as_deref(), Some(running.to_string().as_str()));
        app.engine.shutdown(Duration::from_secs(5));
        assert_eq!(app.engine.status(), Status::Stopped);
        assert_eq!(*ops.state.lock().unwrap(), SystemProxyState::default(), "системный прокси восстановлен");

        // IPv6 loopback (в т.ч. IPv6-only окружение) — без согласия.
        if !ipv6_loopback_available() {
            eprintln!("ПРОПУСК GUI IPv6 loopback: ОС не дала открыть [::1]");
            return;
        }
        let dir6 = TestDir::new("v6");
        let ops6 = Arc::new(FakeOps::default());
        let listen6: SocketAddr = (Ipv6Addr::LOCALHOST, 0).into();
        let mut app6 =
            build_app(&rt, dir6.path(), ops6.clone(), settings(listen6, Mode::SystemProxy, &["тест"]));
        app6.request_start();
        assert!(app6.pending_external_start.is_none(), "для [::1] согласие не требуется");
        let st = wait_status(&app6, |s| matches!(s, Status::Running { .. }), Duration::from_secs(5));
        let running = match st {
            Status::Running { listen, .. } => listen,
            other => panic!("ожидали Running для [::1], получили {other:?}"),
        };
        assert_eq!(running.ip(), IpAddr::V6(Ipv6Addr::LOCALHOST));
        let now = ops6.state.lock().unwrap().clone();
        assert!(now.enabled);
        assert_eq!(
            now.server.as_deref(),
            Some(running.to_string().as_str()),
            "для [::1] системный прокси должен указывать на [::1]:port"
        );
        app6.engine.shutdown(Duration::from_secs(5));
        assert_eq!(*ops6.state.lock().unwrap(), SystemProxyState::default());
    }

    #[test]
    fn external_and_wildcard_require_one_time_consent_without_side_effects() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let cases: Vec<(&str, SocketAddr)> = vec![
            ("IPv4 wildcard 0.0.0.0", (Ipv4Addr::UNSPECIFIED, 0).into()),
            ("IPv6 wildcard ::", (Ipv6Addr::UNSPECIFIED, 0).into()),
            ("внешний IPv4 192.0.2.1", SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 0)),
            ("внешний IPv6 2001:db8::1", SocketAddr::new(IpAddr::V6("2001:db8::1".parse().unwrap()), 0)),
        ];

        for (label, listen) in cases {
            let dir = TestDir::new("consent");
            let ops = Arc::new(FakeOps::default());
            let initial = settings(listen, Mode::SystemProxy, &["тест"]);
            let mut app = build_app(&rt, dir.path(), ops.clone(), initial.clone());

            app.request_start();
            assert_eq!(
                app.pending_external_start,
                Some(ExternalStartRequest { listen, profile: "тест".into() }),
                "{label}: должно быть запрошено разовое согласие"
            );
            assert_eq!(app.engine.status(), Status::Stopped, "{label}: без согласия запуск запрещён");
            assert!(ops.is_untouched(), "{label}: системные настройки не должны меняться");
            assert_eq!(app.settings.listen, initial.listen, "{label}: адрес не должен меняться");
            assert!(
                !app.settings_path.exists(),
                "{label}: согласие и настройки не должны сохраняться на диск"
            );
        }
    }

    #[test]
    fn pending_consent_is_reset_on_listen_or_profile_change_and_renders_headless() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let dir = TestDir::new("reset");
        let ops = Arc::new(FakeOps::default());
        let listen: SocketAddr = (Ipv4Addr::UNSPECIFIED, 0).into();
        let mut app =
            build_app(&rt, dir.path(), ops.clone(), settings(listen, Mode::SystemProxy, &["тест", "второй"]));

        app.request_start();
        assert!(app.pending_external_start.is_some());
        let ctx = egui::Context::default();
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1024.0, 768.0))),
            ..Default::default()
        };
        let mut out = ctx.run_ui(input, |ctx| app.external_consent_modal(ctx));
        out.textures_delta.clear();
        assert!(app.pending_external_start.is_some(), "без решения согласие остаётся ожидающим");
        assert_eq!(app.engine.status(), Status::Stopped);
        assert!(ops.is_untouched());

        // Смена адреса сбрасывает согласие и не запускает прокси.
        app.settings.listen = "127.0.0.1:0".parse().unwrap();
        app.external_consent_modal(&ctx);
        assert!(app.pending_external_start.is_none(), "смена адреса должна сбросить согласие");
        assert_eq!(app.engine.status(), Status::Stopped);
        let (msg, is_error, _) = app.notice.clone().expect("должно быть уведомление о сбросе");
        assert!(is_error && msg.contains("заново"), "неожиданное уведомление: {msg}");

        // Новый запрос и смена профиля снова сбрасывают согласие.
        app.settings.listen = listen;
        app.request_start();
        assert!(app.pending_external_start.is_some());
        app.settings.active_profile = Some("второй".into());
        app.external_consent_modal(&ctx);
        assert!(app.pending_external_start.is_none(), "смена профиля должна сбросить согласие");
        assert_eq!(app.engine.status(), Status::Stopped);
        assert!(ops.is_untouched());

        // Сохранение профиля формой тоже сбрасывает ожидающее согласие.
        app.request_start();
        assert!(app.pending_external_start.is_some());
        app.selected = Some(1);
        app.form = Some(ProfileForm::from_profile(&app.settings.profiles[1]));
        app.form.as_mut().unwrap().host = "127.0.0.2".into();
        app.commit_form();
        assert!(app.pending_external_start.is_none(), "сохранение формы профиля должно сбрасывать согласие");
        assert_eq!(app.engine.status(), Status::Stopped);
    }

    #[test]
    fn explicit_consent_does_not_persist_and_default_start_still_refuses() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let dir = TestDir::new("oneshot");
        let ops = Arc::new(FakeOps::default());
        // 192.0.2.1 — внешний адрес из TEST-NET-1; привязка к нему не выполняется
        // (ОС вернёт ошибку), поэтому wildcard/внешний слушатель не открывается.
        let listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 0);
        let s = settings(listen, Mode::SystemProxy, &["тест"]);
        let mut app = build_app(&rt, dir.path(), ops.clone(), s.clone());

        app.request_start();
        assert_eq!(app.pending_external_start, Some(ExternalStartRequest { listen, profile: "тест".into() }));
        assert!(ops.is_untouched());

        // Путь подтверждения модального окна — явный вызов с разовым разрешением.
        app.engine
            .start_with_external_access(&app.settings)
            .expect("явный запуск должен проходить правило адреса");
        let st = wait_status(&app, |st| !st.is_active(), Duration::from_secs(5));
        match st {
            Status::Failed(msg) => {
                assert!(!msg.is_empty());
                assert!(
                    !msg.contains("доступен другим устройствам"),
                    "явное разрешение должно обходить правило адреса, получено: {msg}"
                );
            }
            Status::Stopped => {}
            other => panic!("неожиданный статус после явного запуска на внешнем адресе: {other:?}"),
        }
        assert!(ops.is_untouched(), "внешний адрес не должен менять системные настройки");

        // Следующий обычный запрос снова требует согласия: оно не сохранилось.
        app.request_start();
        assert_eq!(
            app.pending_external_start,
            Some(ExternalStartRequest { listen, profile: "тест".into() }),
            "согласие должно быть однократным"
        );
        assert!(!app.engine.status().is_active());

        // И обычный start движка тоже по-прежнему отказывает.
        let err = app.engine.start(&s).expect_err("обычный start обязан отказать");
        assert!(
            err.contains("доступен другим устройствам") && !err.contains("не удалось занять"),
            "ожидали отказ правила доступа до привязки, получено: {err}"
        );
        assert!(ops.is_untouched());
        assert!(!app.settings_path.exists(), "разовое согласие не пишется в настройки");
    }

    #[test]
    fn start_without_active_profile_is_reported_without_consent() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let dir = TestDir::new("noprofile");
        let ops = Arc::new(FakeOps::default());
        let listen: SocketAddr = (Ipv4Addr::UNSPECIFIED, 0).into();
        let mut s = settings(listen, Mode::SystemProxy, &["тест"]);
        s.active_profile = None;
        let mut app = build_app(&rt, dir.path(), ops.clone(), s);
        app.request_start();
        assert!(app.pending_external_start.is_none());
        assert_eq!(app.engine.status(), Status::Stopped);
        assert!(ops.is_untouched());
        let (msg, is_error, _) = app.notice.clone().expect("должно быть уведомление");
        assert!(is_error && msg.contains("профиль"));
    }
}
