// SPDX-License-Identifier: GPL-3.0-or-later
//! Shared 8-state industrial widgets, semantic badges, progress bar and 3-part error banner.

use egui::{Button, Color32, CornerRadius, Margin, RichText, Stroke, Ui};
use wifi_capture::{ActionableCaptureError, CaptureProgress};
use wifi_core::{ConfidenceBadgeInfo, ConfidenceLevel};

use crate::theme::ThemeTokens;
use crate::ui::help_text::{MetricHelpKey, help_text};

/// Primary high-contrast CTA button (Signal Cyan fill, deep ink text).
pub fn primary_button(ui: &mut Ui, label: &str, height: f32) -> egui::Response {
    let btn = Button::new(
        RichText::new(label)
            .strong()
            .color(ThemeTokens::ACCENT_PRIMARY_INK),
    )
    .fill(ThemeTokens::ACCENT_PRIMARY)
    .stroke(Stroke::new(1.0_f32, ThemeTokens::ACCENT_PRIMARY))
    .corner_radius(CornerRadius::same(2))
    .min_size(egui::vec2(0.0, height));
    ui.add(btn)
}

/// Secondary crisp-bordered industrial button (`1px` constant border across all states).
pub fn industrial_button(ui: &mut Ui, label: &str, active: bool) -> egui::Response {
    let (fill, border, text_col) = if active {
        (
            ThemeTokens::ACCENT_PRIMARY.gamma_multiply(0.18),
            ThemeTokens::ACCENT_PRIMARY,
            ThemeTokens::TEXT_PRIMARY,
        )
    } else {
        (
            ThemeTokens::BG_ELEVATED,
            ThemeTokens::BORDER_STRONG,
            ThemeTokens::TEXT_PRIMARY,
        )
    };
    let btn = Button::new(RichText::new(label).color(text_col))
        .fill(fill)
        .stroke(Stroke::new(1.0_f32, border))
        .corner_radius(CornerRadius::same(2))
        .min_size(egui::vec2(0.0, 28.0));
    ui.add(btn)
}

/// Danger/Stop industrial toggle button.
pub fn stop_button(ui: &mut Ui, label: &str) -> egui::Response {
    let btn = Button::new(
        RichText::new(label)
            .strong()
            .color(ThemeTokens::TEXT_PRIMARY),
    )
    .fill(ThemeTokens::STATUS_CRITICAL.gamma_multiply(0.25))
    .stroke(Stroke::new(1.0_f32, ThemeTokens::STATUS_CRITICAL))
    .corner_radius(CornerRadius::same(2))
    .min_size(egui::vec2(0.0, 28.0));
    ui.add(btn)
}

/// Primary top-level view tab with bottom Signal Cyan active bar.
pub fn mode_tab(ui: &mut Ui, label: &str, selected: bool) -> egui::Response {
    let (fill, text_col, border) = if selected {
        (
            ThemeTokens::BG_ELEVATED,
            ThemeTokens::ACCENT_PRIMARY,
            ThemeTokens::ACCENT_PRIMARY,
        )
    } else {
        (
            ThemeTokens::BG_PANEL,
            ThemeTokens::TEXT_SECONDARY,
            ThemeTokens::BORDER_HAIRLINE,
        )
    };
    let btn = Button::new(RichText::new(label).color(text_col).strong())
        .fill(fill)
        .stroke(Stroke::new(1.0_f32, border))
        .corner_radius(CornerRadius::same(2))
        .min_size(egui::vec2(0.0, 28.0));
    ui.add(btn)
}

/// Non-color-only semantic badge (`[CRIT]`, `[WARN]`, `[OK]`).
pub fn status_badge(ui: &mut Ui, text: &str, color: Color32) {
    egui::Frame::new()
        .fill(color.gamma_multiply(0.16))
        .stroke(Stroke::new(1.0_f32, color))
        .corner_radius(CornerRadius::same(2))
        .inner_margin(Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(text).monospace().size(11.0).color(color));
        });
}

/// Maps `ConfidenceLevel` to industrial semantic status color.
pub fn confidence_color(level: ConfidenceLevel) -> Color32 {
    match level {
        ConfidenceLevel::High => ThemeTokens::STATUS_HEALTHY,
        ConfidenceLevel::Medium => ThemeTokens::STATUS_WARNING,
        ConfidenceLevel::Low => ThemeTokens::STATUS_CRITICAL,
    }
}

/// Renders a color+text confidence badge (`[CONF: HIGH|MED|LOW]`) with coverage/loss tooltip.
pub fn confidence_badge(ui: &mut Ui, info: &ConfidenceBadgeInfo) {
    let col = confidence_color(info.level);
    egui::Frame::new()
        .fill(col.gamma_multiply(0.16))
        .stroke(Stroke::new(1.0_f32, col))
        .corner_radius(CornerRadius::same(2))
        .inner_margin(Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.label(
                RichText::new(info.level.tag())
                    .monospace()
                    .size(11.0)
                    .color(col),
            )
            .on_hover_text(&info.detail_tooltip);
        });
}

/// Renders a compact framed English guidance strip when "Explain" mode is enabled.
pub fn explain_banner(ui: &mut Ui, enabled: bool, key: MetricHelpKey) {
    if !enabled {
        return;
    }
    egui::Frame::new()
        .fill(ThemeTokens::ACCENT_PRIMARY.gamma_multiply(0.08))
        .stroke(Stroke::new(
            1.0_f32,
            ThemeTokens::ACCENT_PRIMARY.gamma_multiply(0.45),
        ))
        .corner_radius(CornerRadius::same(2))
        .inner_margin(Margin::symmetric(8, 4))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.add(
                egui::Label::new(
                    RichText::new(help_text(key))
                        .size(11.5)
                        .color(ThemeTokens::TEXT_SECONDARY),
                )
                .wrap(),
            );
        });
    ui.add_space(4.0);
}

/// Determinate loading progress bar with live byte + packet counters (Synsation Parts 02–04).
pub fn loading_progress_panel(ui: &mut Ui, prog: &CaptureProgress, label: &str) {
    ui.centered_and_justified(|ui| {
        egui::Frame::new()
            .fill(ThemeTokens::BG_PANEL)
            .stroke(Stroke::new(1.0_f32, ThemeTokens::BORDER_STRONG))
            .inner_margin(Margin::same(20))
            .show(ui, |ui| {
                ui.set_max_width(480.0);
                ui.label(
                    RichText::new(format!("LOADING — {label}"))
                        .strong()
                        .size(14.0)
                        .color(ThemeTokens::TEXT_PRIMARY),
                );
                ui.add_space(10.0);
                let frac = prog.fraction();
                ui.add(
                    egui::ProgressBar::new(frac)
                        .desired_width(440.0)
                        .show_percentage(),
                );
                ui.add_space(8.0);
                let mb_read = prog.bytes_read as f64 / (1024.0 * 1024.0);
                let mb_total = prog.total_bytes as f64 / (1024.0 * 1024.0);
                ui.label(
                    RichText::new(format!(
                        "{mb_read:.2} MB / {mb_total:.2} MB  |  {} frames decoded",
                        prog.packets_read,
                    ))
                    .monospace()
                    .size(12.0)
                    .color(ThemeTokens::TEXT_SECONDARY),
                );
            });
    });
}

/// Synsation 3-part actionable error banner (What happened / Why / What to do next + recovery actions).
pub enum ErrorBannerAction {
    None,
    OpenOfflineFile,
    LoadSample,
    #[cfg(windows)]
    RelaunchAdmin,
    Dismiss,
}

pub fn actionable_error_banner(ui: &mut Ui, err: &ActionableCaptureError) -> ErrorBannerAction {
    let mut action = ErrorBannerAction::None;
    egui::Frame::new()
        .fill(ThemeTokens::STATUS_CRITICAL.gamma_multiply(0.10))
        .stroke(Stroke::new(1.0_f32, ThemeTokens::STATUS_CRITICAL))
        .corner_radius(CornerRadius::ZERO)
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                status_badge(ui, "ERROR", ThemeTokens::STATUS_CRITICAL);
                ui.label(
                    RichText::new(&err.what_happened)
                        .strong()
                        .color(ThemeTokens::TEXT_PRIMARY),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if industrial_button(ui, "Dismiss", false).clicked() {
                        action = ErrorBannerAction::Dismiss;
                    }
                    #[cfg(windows)]
                    if err.requires_elevation
                        && primary_button(ui, "Relaunch as Admin (UAC)", 28.0).clicked()
                    {
                        action = ErrorBannerAction::RelaunchAdmin;
                    }
                    if err.can_fallback_to_offline {
                        if industrial_button(ui, "Load Sample Trace", false).clicked() {
                            action = ErrorBannerAction::LoadSample;
                        }
                        if primary_button(ui, "Open .pcapng File", 28.0).clicked() {
                            action = ErrorBannerAction::OpenOfflineFile;
                        }
                    }
                });
            });
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!("Why: {}", err.why_it_happened))
                    .size(12.0)
                    .color(ThemeTokens::TEXT_SECONDARY),
            );
            ui.label(
                RichText::new(format!("Next step: {}", err.what_to_do_next))
                    .size(12.0)
                    .color(ThemeTokens::TEXT_PRIMARY),
            );
        });
    action
}

/// Truncates `s` to at most `max_chars` Unicode scalars with a trailing ellipsis when `max_chars > 3`.
pub fn truncate_label(s: &str, max_chars: usize) -> String {
    if max_chars <= 3 || s.chars().count() <= max_chars {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Copies `value` into the OS/egui clipboard and sets a short `status_notice` confirmation.
pub fn copy_text_with_notice(
    ctx: &egui::Context,
    status_notice: &mut Option<String>,
    label: &str,
    value: &str,
) {
    ctx.copy_text(value.to_owned());
    *status_notice = Some(format!("Copied {label}: {value}"));
}

/// Compact 18px bordered copy button for BSSID / SSID / OUI / Hex fields.
pub fn compact_copy_button(ui: &mut Ui, tooltip: &str) -> bool {
    ui.add(
        Button::new(
            RichText::new("Copy")
                .monospace()
                .size(10.0)
                .color(ThemeTokens::ACCENT_PRIMARY),
        )
        .fill(ThemeTokens::BG_ELEVATED)
        .stroke(Stroke::new(1.0_f32, ThemeTokens::BORDER_STRONG))
        .corner_radius(CornerRadius::same(2))
        .min_size(egui::vec2(0.0, 18.0)),
    )
    .on_hover_text(tooltip)
    .clicked()
}
