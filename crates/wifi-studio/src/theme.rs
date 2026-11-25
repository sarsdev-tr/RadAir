// SPDX-License-Identifier: GPL-3.0-or-later
//! Locked DESIGN.md Industrial Tactical Telemetry tokens (`#0B0D10` dark slate, 0px/2px geometry, 1px hairline borders).

use egui::{
    Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Shadow, Stroke, Style,
    TextStyle, Visuals,
};
use wifi_core::{Band, FrameKind, ObservationSeverity};

/// Exact color constants matching `DESIGN.md` YAML front matter.
pub struct ThemeTokens;

impl ThemeTokens {
    pub const BG_CANVAS: Color32 = Color32::from_rgb(0x0B, 0x0D, 0x10);
    pub const BG_PANEL: Color32 = Color32::from_rgb(0x11, 0x14, 0x19);
    pub const BG_ELEVATED: Color32 = Color32::from_rgb(0x17, 0x1B, 0x22);
    pub const BG_HOVER: Color32 = Color32::from_rgb(0x1E, 0x24, 0x2E);
    pub const BG_INPUT: Color32 = Color32::from_rgb(0x0E, 0x11, 0x16);

    pub const BORDER_HAIRLINE: Color32 = Color32::from_rgb(0x22, 0x27, 0x30);
    pub const BORDER_STRONG: Color32 = Color32::from_rgb(0x32, 0x3A, 0x46);
    pub const BORDER_FOCUS: Color32 = Color32::from_rgb(0x38, 0xBD, 0xF8);

    pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(0xE6, 0xEA, 0xF0);
    pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(0x94, 0x9E, 0xAE);
    pub const TEXT_MUTED: Color32 = Color32::from_rgb(0x5E, 0x67, 0x75);

    pub const ACCENT_PRIMARY: Color32 = Color32::from_rgb(0x0E, 0xA5, 0xE9);
    pub const ACCENT_PRIMARY_INK: Color32 = Color32::from_rgb(0x08, 0x12, 0x1A);

    pub const STATUS_HEALTHY: Color32 = Color32::from_rgb(0x10, 0xB9, 0x81);
    pub const STATUS_WARNING: Color32 = Color32::from_rgb(0xF5, 0x9E, 0x0B);
    pub const STATUS_CRITICAL: Color32 = Color32::from_rgb(0xEF, 0x44, 0x44);

    pub const BAND_24GHZ: Color32 = Color32::from_rgb(0x02, 0x84, 0xC7);
    pub const BAND_5GHZ: Color32 = Color32::from_rgb(0x0D, 0x94, 0x88);
    pub const BAND_6GHZ: Color32 = Color32::from_rgb(0xD9, 0x77, 0x06);

    pub const TREEMAP_DATA: Color32 = Color32::from_rgb(0x1D, 0x4E, 0xD8);
    pub const TREEMAP_MGMT: Color32 = Color32::from_rgb(0x0F, 0x76, 0x6E);
    pub const TREEMAP_CTRL: Color32 = Color32::from_rgb(0x47, 0x55, 0x69);
    pub const TREEMAP_RETRY: Color32 = Color32::from_rgb(0xD9, 0x77, 0x06);

    pub fn band_color(band: Band) -> Color32 {
        match band {
            Band::Band24Ghz => Self::BAND_24GHZ,
            Band::Band5Ghz => Self::BAND_5GHZ,
            Band::Band6Ghz => Self::BAND_6GHZ,
            Band::Unknown => Self::TREEMAP_CTRL,
        }
    }

    pub fn severity_color(sev: ObservationSeverity) -> Color32 {
        match sev {
            ObservationSeverity::Critical => Self::STATUS_CRITICAL,
            ObservationSeverity::Warning => Self::STATUS_WARNING,
            ObservationSeverity::Info => Self::ACCENT_PRIMARY,
        }
    }

    pub fn frame_kind_color(kind: FrameKind, has_retry: bool) -> Color32 {
        if has_retry {
            return Self::TREEMAP_RETRY;
        }
        match kind {
            FrameKind::Data => Self::TREEMAP_DATA,
            FrameKind::Management => Self::TREEMAP_MGMT,
            FrameKind::Control => Self::TREEMAP_CTRL,
        }
    }
}

/// Applies DESIGN.md fonts (system UI & tabular monospace fallback) and `egui::Style`.
pub fn apply_industrial_theme(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    // Load crisp system UI + Mono fonts when available on the host OS
    #[cfg(windows)]
    let (sans_candidates, mono_candidates) = (
        [
            r"C:\Windows\Fonts\segoeui.ttf",
            r"C:\Windows\Fonts\arial.ttf",
        ],
        [
            r"C:\Windows\Fonts\CascadiaMono.ttf",
            r"C:\Windows\Fonts\consola.ttf",
        ],
    );
    #[cfg(target_os = "linux")]
    let (sans_candidates, mono_candidates) = (
        [
            "/usr/share/fonts/truetype/inter/Inter-Regular.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        ],
        [
            "/usr/share/fonts/truetype/jetbrains-mono/JetBrainsMono-Regular.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        ],
    );
    #[cfg(not(any(windows, target_os = "linux")))]
    let (sans_candidates, mono_candidates) = (
        ["/System/Library/Fonts/SFNS.ttf"],
        ["/System/Library/Fonts/Menlo.ttc"],
    );

    for path in sans_candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert("host_sans".into(), FontData::from_owned(bytes).into());
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .insert(0, "host_sans".into());
            break;
        }
    }
    for path in mono_candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert("host_mono".into(), FontData::from_owned(bytes).into());
            fonts
                .families
                .entry(FontFamily::Monospace)
                .or_default()
                .insert(0, "host_mono".into());
            break;
        }
    }
    ctx.set_fonts(fonts);

    let mut style = Style::default();
    style.spacing.item_spacing = egui::vec2(6.0, 6.0);
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    style.spacing.window_margin = egui::Margin::same(10);
    style.spacing.interact_size.y = 28.0;

    style.text_styles = [
        (
            TextStyle::Heading,
            FontId::new(15.0, FontFamily::Proportional),
        ),
        (TextStyle::Body, FontId::new(13.0, FontFamily::Proportional)),
        (
            TextStyle::Button,
            FontId::new(12.5, FontFamily::Proportional),
        ),
        (
            TextStyle::Small,
            FontId::new(11.0, FontFamily::Proportional),
        ),
        (
            TextStyle::Monospace,
            FontId::new(12.5, FontFamily::Monospace),
        ),
    ]
    .into();

    let mut visuals = Visuals::dark();
    visuals.override_text_color = Some(ThemeTokens::TEXT_PRIMARY);
    visuals.panel_fill = ThemeTokens::BG_PANEL;
    visuals.window_fill = ThemeTokens::BG_PANEL;
    visuals.extreme_bg_color = ThemeTokens::BG_INPUT;
    visuals.faint_bg_color = ThemeTokens::BG_CANVAS;
    visuals.code_bg_color = ThemeTokens::BG_INPUT;

    visuals.window_corner_radius = CornerRadius::ZERO;
    visuals.menu_corner_radius = CornerRadius::same(2);
    visuals.window_shadow = Shadow::NONE;
    visuals.popup_shadow = Shadow::NONE;
    visuals.window_stroke = Stroke::new(1.0_f32, ThemeTokens::BORDER_HAIRLINE);

    // 1px constant borders across all interaction states -> zero layout shift!
    let r2 = CornerRadius::same(2);
    visuals.widgets.noninteractive.bg_fill = ThemeTokens::BG_PANEL;
    visuals.widgets.noninteractive.weak_bg_fill = ThemeTokens::BG_PANEL;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, ThemeTokens::BORDER_HAIRLINE);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, ThemeTokens::TEXT_SECONDARY);
    visuals.widgets.noninteractive.corner_radius = r2;

    visuals.widgets.inactive.bg_fill = ThemeTokens::BG_ELEVATED;
    visuals.widgets.inactive.weak_bg_fill = ThemeTokens::BG_ELEVATED;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, ThemeTokens::BORDER_STRONG);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, ThemeTokens::TEXT_PRIMARY);
    visuals.widgets.inactive.corner_radius = r2;

    visuals.widgets.hovered.bg_fill = ThemeTokens::BG_HOVER;
    visuals.widgets.hovered.weak_bg_fill = ThemeTokens::BG_HOVER;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, ThemeTokens::BORDER_STRONG);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, ThemeTokens::TEXT_PRIMARY);
    visuals.widgets.hovered.corner_radius = r2;
    visuals.widgets.hovered.expansion = 0.0;

    visuals.widgets.active.bg_fill = ThemeTokens::BG_INPUT;
    visuals.widgets.active.weak_bg_fill = ThemeTokens::BG_INPUT;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, ThemeTokens::BORDER_FOCUS);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, ThemeTokens::TEXT_PRIMARY);
    visuals.widgets.active.corner_radius = r2;
    visuals.widgets.active.expansion = 0.0;

    visuals.widgets.open.bg_fill = ThemeTokens::BG_ELEVATED;
    visuals.widgets.open.weak_bg_fill = ThemeTokens::BG_ELEVATED;
    visuals.widgets.open.bg_stroke = Stroke::new(1.0_f32, ThemeTokens::ACCENT_PRIMARY);
    visuals.widgets.open.fg_stroke = Stroke::new(1.0_f32, ThemeTokens::TEXT_PRIMARY);
    visuals.widgets.open.corner_radius = r2;

    visuals.selection.bg_fill = ThemeTokens::ACCENT_PRIMARY.gamma_multiply(0.28);
    visuals.selection.stroke = Stroke::new(1.0_f32, ThemeTokens::BORDER_FOCUS);

    style.visuals = visuals;
    ctx.set_style(style);
}
