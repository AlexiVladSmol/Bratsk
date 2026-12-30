//! Семантическая палитра интерфейса для светлой и тёмной темы egui.
//!
//! Цвета подобраны с контрастом не ниже 4,5:1 относительно фона панелей и
//! кнопок соответствующей темы. Для заливки кнопок с белым текстом
//! используются отдельные поля: яркий цвет статуса на тёмной теме может быть
//! слишком светлым для белой надписи.

use eframe::egui::{self, Color32};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Palette {
    /// Успешное состояние, активный профиль, успешная проверка.
    pub(crate) success: Color32,
    /// Предупреждение, промежуточное состояние, незавершённый раздел.
    pub(crate) warning: Color32,
    /// Ошибка и опасное действие.
    pub(crate) error: Color32,
    /// Нейтральное состояние (остановлено, отладочный журнал).
    pub(crate) muted: Color32,
    /// Фон кнопки успешного действия с белым текстом.
    pub(crate) success_fill: Color32,
    /// Фон кнопки опасного действия с белым текстом.
    pub(crate) error_fill: Color32,
    /// Фон неактивной кнопки с белым текстом.
    pub(crate) neutral_fill: Color32,
    /// Текст на цветной заливке кнопок.
    pub(crate) on_fill: Color32,
    /// Подложка бейджа предупреждения/незавершённого раздела.
    pub(crate) warning_bg: Color32,
}

/// Светлая тема: тёмные насыщенные оттенки на фоне #f8f8f8.
pub(crate) const LIGHT: Palette = Palette {
    success: Color32::from_rgb(0x14, 0x6c, 0x2e),
    warning: Color32::from_rgb(0x7d, 0x52, 0x00),
    error: Color32::from_rgb(0xb4, 0x23, 0x18),
    muted: Color32::from_rgb(0x57, 0x60, 0x6a),
    success_fill: Color32::from_rgb(0x14, 0x6c, 0x2e),
    error_fill: Color32::from_rgb(0xb4, 0x23, 0x18),
    neutral_fill: Color32::from_rgb(0x57, 0x60, 0x6a),
    on_fill: Color32::WHITE,
    warning_bg: Color32::from_rgb(0xff, 0xf4, 0xce),
};

/// Тёмная тема: светлые оттенки на фоне #1b1b1b.
pub(crate) const DARK: Palette = Palette {
    success: Color32::from_rgb(0x3f, 0xb9, 0x50),
    warning: Color32::from_rgb(0xe3, 0xb3, 0x41),
    error: Color32::from_rgb(0xff, 0x7b, 0x72),
    muted: Color32::from_rgb(0x9d, 0xa7, 0xb3),
    success_fill: Color32::from_rgb(0x23, 0x86, 0x36),
    error_fill: Color32::from_rgb(0xc9, 0x3c, 0x37),
    neutral_fill: Color32::from_rgb(0x63, 0x6c, 0x78),
    on_fill: Color32::WHITE,
    warning_bg: Color32::from_rgb(0x3a, 0x2d, 0x12),
};

impl Palette {
    pub(crate) const fn for_dark_mode(dark_mode: bool) -> Self {
        if dark_mode {
            DARK
        } else {
            LIGHT
        }
    }

    pub(crate) fn for_visuals(visuals: &egui::Visuals) -> Self {
        Self::for_dark_mode(visuals.dark_mode)
    }
}

/// Палитра, соответствующая текущей теме переданного `Ui`.
pub(crate) fn current(ui: &egui::Ui) -> Palette {
    Palette::for_visuals(ui.visuals())
}
