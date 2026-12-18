// SPDX-License-Identifier: GPL-3.0-or-later
//! OKLCH Golden Ratio UI theme tokens and embedded IBM Plex typography.
//!
//! Surface lightness rises subtly (`#070B0E` -> `#0B1013` -> `#12181C` -> `#1B2228` -> `#222C32`)
//! at `H0 = 238 deg` so panels separate tonally without heavy grid borders. Semantic hues step
//! by the Golden Angle (`theta = 360 / phi^2 = 137.508 deg`, `phi = 1.618034`) in OKLCH space
//! so adjacent chart, alert, and frame categories keep perceptual balance and WCAG AA contrast.

use egui::{
    Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Shadow, Stroke, Style,
    TextStyle, Visuals,
};
use wifi_core::{Band, FrameKind, ObservationSeverity};

const IBM_PLEX_SANS_REG: &[u8] = include_bytes!("../../../assets/fonts/IBMPlexSans-Regular.ttf");
const IBM_PLEX_SANS_SEMI: &[u8] = include_bytes!("../../../assets/fonts/IBMPlexSans-SemiBold.ttf");
const IBM_PLEX_MONO_REG: &[u8] = include_bytes!("../../../assets/fonts/IBMPlexMono-Regular.ttf");

/// Returns a `FontFamily` alias for IBM Plex Sans SemiBold headings and active labels.
pub fn semibold_family() -> FontFamily {
    FontFamily::Name("plex_semibold".into())
}

/// Golden Ratio OKLCH color constants for the desktop dark theme (`H0 = 238 deg`, step `137.508 deg`).
pub struct ThemeTokens;

impl ThemeTokens {
    pub const BG_INPUT: Color32 = Color32::from_rgb(0x07, 0x0B, 0x0E);
    pub const BG_CANVAS: Color32 = Color32::from_rgb(0x0B, 0x10, 0x13);
    pub const BG_PANEL: Color32 = Color32::from_rgb(0x12, 0x18, 0x1C);
    pub const BG_ELEVATED: Color32 = Color32::from_rgb(0x1B, 0x22, 0x28);
    pub const BG_HOVER: Color32 = Color32::from_rgb(0x22, 0x2C, 0x32);

    pub const BORDER_HAIRLINE: Color32 = Color32::from_rgb(0x25, 0x2E, 0x34);
    pub const BORDER_STRONG: Color32 = Color32::from_rgb(0x3D, 0x48, 0x50);
    pub const BORDER_FOCUS: Color32 = Color32::from_rgb(0x56, 0xC3, 0xFF);

    pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(0xE1, 0xE7, 0xEB);
    pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(0xA8, 0xB1, 0xB7);
    pub const TEXT_MUTED: Color32 = Color32::from_rgb(0x7F, 0x89, 0x90);

    // Golden-angle hue sequence starting at H0 = 238 deg (OKLCH).
    pub const ACCENT_PRIMARY: Color32 = Color32::from_rgb(0x30, 0xB0, 0xF4);
    pub const ACCENT_PRIMARY_INK: Color32 = Color32::from_rgb(0x04, 0x0A, 0x10);

    pub const STATUS_CRITICAL: Color32 = Color32::from_rgb(0xEE, 0x60, 0x72);
    pub const STATUS_HEALTHY: Color32 = Color32::from_rgb(0x55, 0xBF, 0x7B);
    pub const ACCENT_FCS: Color32 = Color32::from_rgb(0xA5, 0x93, 0xF8);
    pub const STATUS_WARNING: Color32 = Color32::from_rgb(0xF7, 0xA5, 0x3C);

    pub const BAND_24GHZ: Color32 = Color32::from_rgb(0x30, 0xB0, 0xF4);
    pub const BAND_5GHZ: Color32 = Color32::from_rgb(0x00, 0xB4, 0xC4);
    pub const BAND_6GHZ: Color32 = Color32::from_rgb(0xF7, 0xA5, 0x3C);

    pub const TREEMAP_DATA: Color32 = Color32::from_rgb(0x00, 0x7D, 0xBC);
    pub const TREEMAP_MGMT: Color32 = Color32::from_rgb(0x00, 0x86, 0x94);
    pub const TREEMAP_CTRL: Color32 = Color32::from_rgb(0x49, 0x58, 0x62);
    pub const TREEMAP_RETRY: Color32 = Color32::from_rgb(0xCB, 0x7E, 0x00);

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

/// Applies the unified embedded IBM Plex superfamily and Golden Ratio OKLCH `egui::Style`.
pub fn apply_industrial_theme(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    fonts.font_data.insert(
        "ibm_plex_sans".into(),
        FontData::from_static(IBM_PLEX_SANS_REG).into(),
    );
    fonts.font_data.insert(
        "ibm_plex_sans_semi".into(),
        FontData::from_static(IBM_PLEX_SANS_SEMI).into(),
    );
    fonts.font_data.insert(
        "ibm_plex_mono".into(),
        FontData::from_static(IBM_PLEX_MONO_REG).into(),
    );

    fonts
        .families
        .entry(FontFamily::Proportional)
        .or_default()
        .insert(0, "ibm_plex_sans".into());
    fonts
        .families
        .entry(FontFamily::Monospace)
        .or_default()
        .insert(0, "ibm_plex_mono".into());
    fonts
        .families
        .entry(semibold_family())
        .or_default()
        .extend(["ibm_plex_sans_semi".to_owned(), "ibm_plex_sans".to_owned()]);

    ctx.set_fonts(fonts);

    let mut style = Style::default();
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    style.spacing.window_margin = egui::Margin::same(12);
    style.spacing.menu_margin = egui::Margin::same(6);
    style.spacing.interact_size.y = 28.0;
    style.interaction.show_tooltips_only_when_still = true;
    style.interaction.tooltip_delay = 0.45;

    style.text_styles = [
        (TextStyle::Heading, FontId::new(15.5, semibold_family())),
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
    // Leave override_text_color unset so TextEdit hint_text uses egui's muted weak_text_color().
    visuals.override_text_color = None;

    visuals.panel_fill = ThemeTokens::BG_PANEL;
    visuals.window_fill = ThemeTokens::BG_ELEVATED;
    visuals.extreme_bg_color = ThemeTokens::BG_INPUT;
    visuals.faint_bg_color = ThemeTokens::BG_CANVAS;
    visuals.code_bg_color = ThemeTokens::BG_INPUT;

    let r4 = CornerRadius::same(4);
    let drop_shadow = Shadow {
        offset: [0, 4],
        blur: 14,
        spread: 0,
        color: Color32::from_black_alpha(115),
    };
    visuals.window_corner_radius = r4;
    visuals.menu_corner_radius = r4;
    visuals.window_shadow = drop_shadow;
    visuals.popup_shadow = drop_shadow;
    visuals.window_stroke = Stroke::new(1.0_f32, ThemeTokens::BORDER_HAIRLINE);

    // Clear foreground defaults + visible checkbox/control frames with zero layout shift.
    visuals.widgets.noninteractive.bg_fill = ThemeTokens::BG_PANEL;
    visuals.widgets.noninteractive.weak_bg_fill = ThemeTokens::BG_PANEL;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, ThemeTokens::BORDER_HAIRLINE);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, ThemeTokens::TEXT_PRIMARY);
    visuals.widgets.noninteractive.corner_radius = r4;

    visuals.widgets.inactive.bg_fill = ThemeTokens::BG_ELEVATED;
    visuals.widgets.inactive.weak_bg_fill = ThemeTokens::BG_ELEVATED;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, ThemeTokens::BORDER_STRONG);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, ThemeTokens::TEXT_PRIMARY);
    visuals.widgets.inactive.corner_radius = r4;

    visuals.widgets.hovered.bg_fill = ThemeTokens::BG_HOVER;
    visuals.widgets.hovered.weak_bg_fill = ThemeTokens::BG_HOVER;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, ThemeTokens::BORDER_STRONG);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, ThemeTokens::TEXT_PRIMARY);
    visuals.widgets.hovered.corner_radius = r4;
    visuals.widgets.hovered.expansion = 0.0;

    visuals.widgets.active.bg_fill = ThemeTokens::BG_INPUT;
    visuals.widgets.active.weak_bg_fill = ThemeTokens::BG_INPUT;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, ThemeTokens::BORDER_FOCUS);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, ThemeTokens::TEXT_PRIMARY);
    visuals.widgets.active.corner_radius = r4;
    visuals.widgets.active.expansion = 0.0;

    visuals.widgets.open.bg_fill = ThemeTokens::BG_HOVER;
    visuals.widgets.open.weak_bg_fill = ThemeTokens::BG_HOVER;
    visuals.widgets.open.bg_stroke = Stroke::new(1.0_f32, ThemeTokens::ACCENT_PRIMARY);
    visuals.widgets.open.fg_stroke = Stroke::new(1.0_f32, ThemeTokens::TEXT_PRIMARY);
    visuals.widgets.open.corner_radius = r4;

    visuals.selection.bg_fill = ThemeTokens::ACCENT_PRIMARY.gamma_multiply(0.24);
    visuals.selection.stroke = Stroke::new(1.0_f32, ThemeTokens::BORDER_FOCUS);

    style.visuals = visuals;
    ctx.set_style(style);
}
