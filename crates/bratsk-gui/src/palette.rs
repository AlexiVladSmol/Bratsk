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
    /// Фон выбранной строки списка профилей. Подобран так, чтобы все
    /// семантические цвета (success, warning, error, muted) сохраняли на нём
    /// контраст не ниже 4,5:1 в соответствующей теме.
    pub(crate) selected_bg: Color32,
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
    selected_bg: Color32::from_rgb(0xdc, 0xe8, 0xf5),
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
    selected_bg: Color32::from_rgb(0x1c, 0x34, 0x44),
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

#[cfg(test)]
mod tests {
    use super::*;

    fn channel(value: u8) -> f64 {
        let value = f64::from(value) / 255.0;
        if value <= 0.04045 {
            value / 12.92
        } else {
            ((value + 0.055) / 1.055).powf(2.4)
        }
    }

    fn relative_luminance(color: Color32) -> f64 {
        0.2126 * channel(color.r()) + 0.7152 * channel(color.g()) + 0.0722 * channel(color.b())
    }

    fn contrast_ratio(a: Color32, b: Color32) -> f64 {
        let (hi, lo) = {
            let (la, lb) = (relative_luminance(a), relative_luminance(b));
            if la >= lb {
                (la, lb)
            } else {
                (lb, la)
            }
        };
        (hi + 0.05) / (lo + 0.05)
    }

    fn palette_in_frame(ctx: &egui::Context, system_theme: Option<egui::Theme>) -> Palette {
        let mut seen = None;
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(320.0, 200.0))),
            system_theme,
            ..Default::default()
        };
        let output = ctx.run_ui(input, |ui| {
            seen = Some(current(ui));
        });
        output.drop_without_applying_deltas();
        seen.expect("палитра должна определиться в кадре")
    }

    #[test]
    fn palette_selection_follows_visuals_and_runtime_theme_switches() {
        assert_eq!(Palette::for_dark_mode(false), LIGHT);
        assert_eq!(Palette::for_dark_mode(true), DARK);
        assert_eq!(Palette::for_visuals(&egui::Visuals::light()), LIGHT);
        assert_eq!(Palette::for_visuals(&egui::Visuals::dark()), DARK);

        let ctx = egui::Context::default();
        ctx.set_theme(egui::ThemePreference::Light);
        assert_eq!(palette_in_frame(&ctx, None), LIGHT);
        ctx.set_theme(egui::ThemePreference::Dark);
        assert_eq!(palette_in_frame(&ctx, None), DARK);

        // В режиме «как в системе» смена системной темы должна подхватываться
        // без перезапуска и без ручного выбора темы в приложении.
        ctx.set_theme(egui::ThemePreference::System);
        assert_eq!(palette_in_frame(&ctx, Some(egui::Theme::Light)), LIGHT);
        assert_eq!(palette_in_frame(&ctx, Some(egui::Theme::Dark)), DARK);
        assert_eq!(palette_in_frame(&ctx, Some(egui::Theme::Light)), LIGHT);
    }

    #[test]
    fn semantic_colors_are_distinct_in_both_themes() {
        for palette in [LIGHT, DARK] {
            let states = [palette.success, palette.warning, palette.error, palette.muted];
            for i in 0..states.len() {
                for j in i + 1..states.len() {
                    assert_ne!(
                        states[i], states[j],
                        "семантические состояния должны различаться цветом: {palette:?}"
                    );
                }
            }
            assert_ne!(palette.success_fill, palette.error_fill);
            assert_ne!(palette.success_fill, palette.neutral_fill);
            assert_ne!(palette.error_fill, palette.neutral_fill);
        }
        assert_ne!(LIGHT.success, DARK.success);
        assert_ne!(LIGHT.warning, DARK.warning);
        assert_ne!(LIGHT.error, DARK.error);
        assert_ne!(LIGHT.muted, DARK.muted);
        assert_ne!(LIGHT.warning_bg, DARK.warning_bg);
        assert_ne!(LIGHT.selected_bg, DARK.selected_bg);
    }

    #[test]
    fn semantic_text_and_button_fills_meet_contrast_on_theme_surfaces() {
        let cases = [("light", LIGHT, egui::Visuals::light()), ("dark", DARK, egui::Visuals::dark())];
        for (theme, palette, visuals) in cases {
            let surfaces = [
                ("panel_fill", visuals.panel_fill),
                ("window_fill", visuals.window_fill),
                ("widgets.noninteractive.bg_fill", visuals.widgets.noninteractive.bg_fill),
                ("widgets.inactive.weak_bg_fill", visuals.widgets.inactive.weak_bg_fill),
                ("widgets.open.weak_bg_fill", visuals.widgets.open.weak_bg_fill),
                ("selected_bg", palette.selected_bg),
            ];
            for (surface_name, surface) in surfaces {
                for (state, foreground) in [
                    ("success", palette.success),
                    ("warning", palette.warning),
                    ("error", palette.error),
                    ("muted", palette.muted),
                ] {
                    let ratio = contrast_ratio(foreground, surface);
                    assert!(
                        ratio >= 4.5,
                        "{theme}: {state} на {surface_name} имеет контраст {ratio:.2} (< 4,5)"
                    );
                }
            }

            for (fill_name, fill) in [
                ("success_fill", palette.success_fill),
                ("error_fill", palette.error_fill),
                ("neutral_fill", palette.neutral_fill),
            ] {
                let ratio = contrast_ratio(palette.on_fill, fill);
                assert!(ratio >= 4.5, "{theme}: текст на {fill_name} имеет контраст {ratio:.2} (< 4,5)");
            }

            let badge = contrast_ratio(palette.warning, palette.warning_bg);
            assert!(badge >= 4.5, "{theme}: текст бейджа «в разработке» имеет контраст {badge:.2} (< 4,5)");
            assert_ne!(
                palette.warning_bg, visuals.panel_fill,
                "{theme}: подложка бейджа должна отличаться от фона панели"
            );
            assert_ne!(
                palette.selected_bg, visuals.panel_fill,
                "{theme}: фон выбранной строки должен отличаться от фона панели"
            );
            assert_ne!(
                palette.selected_bg, visuals.selection.bg_fill,
                "{theme}: фон выбранной строки должен быть подобран палитрой, а не взят из selection"
            );
        }
    }
}
