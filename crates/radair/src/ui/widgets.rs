// SPDX-License-Identifier: GPL-3.0-or-later
//! Shared desktop UI widgets, status badges, progress bar, and error banner.

use egui::{Align2, Button, Color32, CornerRadius, Margin, Pos2, RichText, Stroke, Ui};
use wifi_capture::{ActionableCaptureError, CaptureProgress};
use wifi_core::{ConfidenceBadgeInfo, ConfidenceLevel, ObservationKind};

use crate::theme::ThemeTokens;
use crate::ui::help_text::{MetricHelpKey, help_text};

/// Single-container segmented switcher eliminating multi-button borders ("button soup").
pub fn segmented_control<T: Copy + PartialEq>(
    ui: &mut Ui,
    options: &[(T, &str, &str)],
    current: &mut T,
) -> bool {
    let mut changed = false;
    egui::Frame::new()
        .fill(ThemeTokens::BG_INPUT)
        .stroke(Stroke::new(1.0_f32, ThemeTokens::BORDER_HAIRLINE))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::same(2))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                for &(val, label, tip) in options {
                    let selected = *current == val;
                    let text = RichText::new(label)
                        .font(egui::FontId::new(
                            11.5,
                            if selected {
                                crate::theme::semibold_family()
                            } else {
                                egui::FontFamily::Proportional
                            },
                        ))
                        .color(if selected {
                            ThemeTokens::TEXT_PRIMARY
                        } else {
                            ThemeTokens::TEXT_SECONDARY
                        });
                    let resp = ui
                        .add(
                            Button::new(text)
                                .fill(if selected {
                                    ThemeTokens::BG_ELEVATED
                                } else {
                                    Color32::TRANSPARENT
                                })
                                .stroke(Stroke::NONE)
                                .corner_radius(CornerRadius::same(3))
                                .min_size(egui::vec2(0.0, 22.0)),
                        )
                        .on_hover_text(tip);
                    if resp.clicked() && !selected {
                        *current = val;
                        changed = true;
                    }
                }
            });
        });
    changed
}

/// Primary high-contrast CTA button (Golden Ratio Cyan fill, deep ink text).
pub fn primary_button(ui: &mut Ui, label: &str, height: f32) -> egui::Response {
    let btn = Button::new(
        RichText::new(label)
            .font(egui::FontId::new(12.5, crate::theme::semibold_family()))
            .color(ThemeTokens::ACCENT_PRIMARY_INK),
    )
    .fill(ThemeTokens::ACCENT_PRIMARY)
    .stroke(Stroke::new(1.0_f32, ThemeTokens::ACCENT_PRIMARY))
    .corner_radius(CornerRadius::same(4))
    .min_size(egui::vec2(0.0, height));
    ui.add(btn)
}

/// Secondary crisp-bordered industrial button (`1px` constant border across all states).
pub fn industrial_button(ui: &mut Ui, label: &str, active: bool) -> egui::Response {
    industrial_button_sized(ui, label, active, 26.0)
}

/// Compact secondary button (`22px` height) for dense toolbars and inline action strips.
pub fn compact_button(ui: &mut Ui, label: &str, active: bool) -> egui::Response {
    industrial_button_sized(ui, label, active, 22.0)
}

/// Secondary crisp-bordered industrial button with an explicit minimum height.
pub fn industrial_button_height(
    ui: &mut Ui,
    label: &str,
    active: bool,
    height: f32,
) -> egui::Response {
    industrial_button_sized(ui, label, active, height)
}

fn styled_industrial_button(label: &str, active: bool, min_height: f32) -> Button<'_> {
    let (fill, border, text_col) = if active {
        (
            ThemeTokens::ACCENT_PRIMARY.gamma_multiply(0.16),
            ThemeTokens::ACCENT_PRIMARY,
            ThemeTokens::TEXT_PRIMARY,
        )
    } else {
        (
            ThemeTokens::BG_ELEVATED,
            ThemeTokens::BORDER_HAIRLINE,
            ThemeTokens::TEXT_PRIMARY,
        )
    };
    Button::new(RichText::new(label).color(text_col))
        .fill(fill)
        .stroke(Stroke::new(1.0_f32, border))
        .corner_radius(CornerRadius::same(4))
        .min_size(egui::vec2(0.0, min_height))
}

fn industrial_button_sized(
    ui: &mut Ui,
    label: &str,
    active: bool,
    min_height: f32,
) -> egui::Response {
    ui.add(styled_industrial_button(label, active, min_height))
}

/// Draws a crisp downward vector chevron (`v`) without relying on OS font glyphs.
pub fn paint_chevron_down(painter: &egui::Painter, center: egui::Pos2, size: f32, color: Color32) {
    let half_w = size * 0.45;
    let half_h = size * 0.25;
    let stroke = Stroke::new(1.3_f32, color);
    painter.line_segment(
        [
            egui::pos2(center.x - half_w, center.y - half_h),
            egui::pos2(center.x, center.y + half_h),
        ],
        stroke,
    );
    painter.line_segment(
        [
            egui::pos2(center.x, center.y + half_h),
            egui::pos2(center.x + half_w, center.y - half_h),
        ],
        stroke,
    );
}

/// Draws a crisp geometric clipboard/copy icon (`2` overlapping rectangles).
pub fn paint_copy_icon(painter: &egui::Painter, center: egui::Pos2, size: f32, color: Color32) {
    let s = size * 0.5;
    let front = egui::Rect::from_min_max(
        egui::pos2(center.x - s * 0.35, center.y - s * 0.25),
        egui::pos2(center.x + s * 0.85, center.y + s * 0.95),
    );
    let back_top_left = egui::pos2(center.x - s * 0.85, center.y - s * 0.80);
    let back_top_right = egui::pos2(center.x + s * 0.30, center.y - s * 0.80);
    let back_bot_left = egui::pos2(center.x - s * 0.85, center.y + s * 0.40);
    let stroke = Stroke::new(1.15_f32, color);
    painter.line_segment([back_bot_left, back_top_left], stroke);
    painter.line_segment([back_top_left, back_top_right], stroke);
    painter.rect_stroke(
        front,
        CornerRadius::same(1),
        stroke,
        egui::StrokeKind::Middle,
    );
}

/// Top command-bar menu trigger with painted vector chevron and whisper-quiet hover fill.
pub fn menu_trigger_button(
    ui: &mut Ui,
    label: &str,
    active: bool,
    add_contents: impl FnOnce(&mut Ui),
) -> egui::Response {
    let padded = format!("{label}   ");
    let (fill, text_col) = if active {
        (
            ThemeTokens::ACCENT_PRIMARY.gamma_multiply(0.16),
            ThemeTokens::ACCENT_PRIMARY,
        )
    } else {
        (Color32::TRANSPARENT, ThemeTokens::TEXT_PRIMARY)
    };
    let btn = Button::new(RichText::new(padded).color(text_col))
        .fill(fill)
        .stroke(if active {
            Stroke::new(1.0_f32, ThemeTokens::ACCENT_PRIMARY.gamma_multiply(0.65))
        } else {
            Stroke::NONE
        })
        .corner_radius(CornerRadius::same(4))
        .min_size(egui::vec2(0.0, 26.0));
    let resp = egui::menu::menu_custom_button(ui, btn, add_contents).response;
    let chev_center = egui::pos2(resp.rect.right() - 10.0, resp.rect.center().y + 0.5);
    let chev_col = if active || resp.hovered() {
        ThemeTokens::ACCENT_PRIMARY
    } else {
        ThemeTokens::TEXT_SECONDARY
    };
    paint_chevron_down(ui.painter(), chev_center, 7.0, chev_col);
    resp
}

/// Menu row with left-aligned action label and right-aligned muted shortcut hint.
pub fn menu_item_with_shortcut(ui: &mut Ui, label: &str, shortcut: &str) -> egui::Response {
    let row_h = 24.0;
    let desired = egui::vec2(ui.available_width().max(180.0), row_h);
    let (rect, resp) = ui.allocate_exact_size(desired, egui::Sense::click());
    if resp.hovered() && ui.is_enabled() {
        ui.painter()
            .rect_filled(rect, CornerRadius::same(3), ThemeTokens::BG_HOVER);
    }
    let text_col = if !ui.is_enabled() {
        ThemeTokens::TEXT_MUTED.gamma_multiply(0.65)
    } else {
        ThemeTokens::TEXT_PRIMARY
    };
    ui.painter().text(
        egui::pos2(rect.min.x + 8.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        label,
        egui::FontId::proportional(12.5),
        text_col,
    );
    if !shortcut.is_empty() {
        ui.painter().text(
            egui::pos2(rect.max.x - 8.0, rect.center().y),
            egui::Align2::RIGHT_CENTER,
            shortcut,
            egui::FontId::monospace(11.0),
            ThemeTokens::TEXT_MUTED,
        );
    }
    resp
}

/// Hover-only borderless copy icon button for dense tables and key-value rows.
pub fn hover_copy_icon_button(ui: &mut Ui, row_hovered: bool, tooltip: &str) -> bool {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(20.0, 20.0), egui::Sense::click());
    if row_hovered || resp.hovered() {
        if resp.hovered() {
            ui.painter()
                .rect_filled(rect, CornerRadius::same(3), ThemeTokens::BG_HOVER);
        }
        let col = if resp.hovered() {
            ThemeTokens::ACCENT_PRIMARY
        } else {
            ThemeTokens::TEXT_MUTED
        };
        paint_copy_icon(ui.painter(), rect.center(), 10.0, col);
    }
    resp.on_hover_text(tooltip).clicked()
}

/// Danger/Stop industrial toggle button.
pub fn stop_button(ui: &mut Ui, label: &str) -> egui::Response {
    let btn = Button::new(
        RichText::new(label)
            .font(egui::FontId::new(12.5, crate::theme::semibold_family()))
            .color(ThemeTokens::TEXT_PRIMARY),
    )
    .fill(ThemeTokens::STATUS_CRITICAL.gamma_multiply(0.22))
    .stroke(Stroke::new(1.0_f32, ThemeTokens::STATUS_CRITICAL))
    .corner_radius(CornerRadius::same(4))
    .min_size(egui::vec2(0.0, 26.0));
    ui.add(btn)
}

/// Primary top-level view tab with tonal surface highlight and crisp active bottom indicator.
pub fn mode_tab(ui: &mut Ui, label: &str, selected: bool) -> egui::Response {
    let enabled = ui.is_enabled();
    let (fill, text_col) = if selected && enabled {
        (ThemeTokens::BG_ELEVATED, ThemeTokens::TEXT_PRIMARY)
    } else if !enabled {
        (Color32::TRANSPARENT, ThemeTokens::TEXT_MUTED)
    } else {
        (Color32::TRANSPARENT, ThemeTokens::TEXT_SECONDARY)
    };
    let text = if selected {
        RichText::new(label)
            .font(egui::FontId::new(12.5, crate::theme::semibold_family()))
            .color(text_col)
    } else {
        RichText::new(label).color(text_col)
    };
    let btn = Button::new(text)
        .fill(fill)
        .stroke(Stroke::NONE)
        .corner_radius(CornerRadius::same(4))
        .min_size(egui::vec2(0.0, 26.0));
    let resp = ui.add(btn);
    if selected && enabled {
        let y = resp.rect.bottom() - 1.5;
        ui.painter().line_segment(
            [
                egui::pos2(resp.rect.left() + 6.0, y),
                egui::pos2(resp.rect.right() - 6.0, y),
            ],
            Stroke::new(2.0_f32, ThemeTokens::ACCENT_PRIMARY),
        );
    }
    resp
}

/// Renders a subtle semantic dot indicator plus text without an enclosing border box.
pub fn status_dot_label(ui: &mut Ui, text: &str, color: Color32) -> egui::Response {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 5.0;
        let (rect, _) = ui.allocate_exact_size(egui::vec2(8.0, 14.0), egui::Sense::hover());
        ui.painter().circle_filled(rect.center(), 3.0, color);
        ui.label(
            RichText::new(text)
                .monospace()
                .size(11.0)
                .color(ThemeTokens::TEXT_SECONDARY),
        )
    })
    .inner
}

/// Draws a proportionally weighted multi-column table row with per-cell horizontal clipping.
pub fn weighted_row(
    ui: &mut Ui,
    row_height: f32,
    weights: &[f32],
    mut render_col: impl FnMut(usize, &mut Ui),
) {
    if weights.is_empty() {
        return;
    }
    let gap = 6.0_f32;
    let total_gaps = gap * (weights.len().saturating_sub(1)) as f32;
    let avail_w = (ui.available_width() - total_gaps).max(weights.len() as f32 * 16.0);
    let sum_w: f32 = weights.iter().copied().sum::<f32>().max(0.001);
    let parent_clip = ui.clip_rect();

    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = gap;
        ui.spacing_mut().interact_size.y = row_height.min(22.0);
        for (idx, &w) in weights.iter().enumerate() {
            let col_w = (avail_w * (w / sum_w)).max(16.0);
            ui.allocate_ui_with_layout(
                egui::vec2(col_w, row_height),
                egui::Layout::left_to_right(egui::Align::Center),
                |cell_ui| {
                    cell_ui.set_min_size(egui::vec2(col_w, row_height));
                    let clip = cell_ui.max_rect().intersect(parent_clip);
                    cell_ui.set_clip_rect(clip);
                    cell_ui.set_max_width(col_w);
                    render_col(idx, cell_ui);
                },
            );
        }
    });
}

/// Non-color-only semantic badge (`[CRIT]`, `[WARN]`, `[OK]`).
fn status_badge(ui: &mut Ui, text: &str, color: Color32) {
    egui::Frame::new()
        .fill(color.gamma_multiply(0.16))
        .stroke(Stroke::new(1.0_f32, color))
        .corner_radius(CornerRadius::same(2))
        .inner_margin(Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(text).monospace().size(11.0).color(color));
        });
}

/// Human-readable short name for an RF or WIDS observation kind.
pub fn friendly_observation_name(kind: ObservationKind) -> &'static str {
    match kind {
        ObservationKind::BusyBssid => "Busy AP",
        ObservationKind::TopTalker => "Top Talker",
        ObservationKind::HighRetryRate => "High Retry",
        ObservationKind::HighMgmtOverhead => "High Mgmt",
        ObservationKind::NonStandard24Ghz => "Non-Std 2.4G",
        ObservationKind::Wide24GhzChannel => "Wide 2.4G 40M",
        ObservationKind::WeakSecurity => "Weak Security",
        ObservationKind::SecurityMismatch => "Security Mismatch",
        ObservationKind::HpPrinterDirectRisk => "HP Wi-Fi Direct",
        ObservationKind::DeauthFlood => "Deauth Flood",
        ObservationKind::BeaconFlood => "Beacon Flood",
        ObservationKind::AuthFlood => "Auth Flood",
        ObservationKind::EvilTwinSuspect => "Evil Twin",
        ObservationKind::TsfEvilTwin => "TSF Evil Twin",
        ObservationKind::StickyClient => "Sticky Client",
        ObservationKind::MissingPmf => "Missing PMF",
    }
}

/// Maps `ConfidenceLevel` to industrial semantic status color.
pub fn confidence_color(level: ConfidenceLevel) -> Color32 {
    match level {
        ConfidenceLevel::High => ThemeTokens::STATUS_HEALTHY,
        ConfidenceLevel::Medium => ThemeTokens::STATUS_WARNING,
        ConfidenceLevel::Low => ThemeTokens::STATUS_CRITICAL,
    }
}

/// Renders a calm semantic dot + confidence indicator (`Conf: High|Medium|Low`) with coverage/loss tooltip.
pub fn confidence_badge(ui: &mut Ui, info: &ConfidenceBadgeInfo) {
    let col = confidence_color(info.level);
    status_dot_label(ui, &format!("Conf: {}", info.label), col).on_hover_text(&info.detail_tooltip);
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

/// Determinate loading progress bar with live byte and packet counters.
pub fn loading_progress_panel(ui: &mut Ui, prog: &CaptureProgress, label: &str) {
    ui.centered_and_justified(|ui| {
        egui::Frame::new()
            .fill(ThemeTokens::BG_PANEL)
            .stroke(Stroke::new(1.0_f32, ThemeTokens::BORDER_STRONG))
            .inner_margin(Margin::same(20))
            .show(ui, |ui| {
                ui.set_max_width(480.0);
                ui.label(
                    RichText::new(format!("Loading {label}"))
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

/// Actionable error banner displaying summary, cause, next step, and recovery actions.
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
            ui.horizontal_wrapped(|ui| {
                status_badge(ui, "Error", ThemeTokens::STATUS_CRITICAL);
                ui.label(
                    RichText::new(&err.what_happened)
                        .strong()
                        .color(ThemeTokens::TEXT_PRIMARY),
                );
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
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                if err.can_fallback_to_offline {
                    if primary_button(ui, "Open .pcapng File", 26.0).clicked() {
                        action = ErrorBannerAction::OpenOfflineFile;
                    }
                    if industrial_button(ui, "Load Sample Trace", false).clicked() {
                        action = ErrorBannerAction::LoadSample;
                    }
                }
                #[cfg(windows)]
                if err.requires_elevation
                    && primary_button(ui, "Relaunch as Admin (UAC)", 26.0).clicked()
                {
                    action = ErrorBannerAction::RelaunchAdmin;
                }
                if industrial_button(ui, "Dismiss", false).clicked() {
                    action = ErrorBannerAction::Dismiss;
                }
            });
        });
    action
}

/// Truncates `s` to at most `max_chars` Unicode scalars with clean ASCII ellipsis.
pub fn truncate_label(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars || max_chars <= 2 {
        return s.to_owned();
    }
    if max_chars <= 5 {
        let mut out: String = s.chars().take(max_chars.saturating_sub(2)).collect();
        out.push_str("..");
        return out;
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(3)).collect();
    out.push_str("...");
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
    *status_notice = Some(format!("Copied {label}: {}", truncate_label(value, 64)));
}

/// Compact hover/inline copy icon button (deprecated visible `[Copy]` text wrapper).
#[allow(dead_code)]
pub fn compact_copy_button(ui: &mut Ui, tooltip: &str) -> bool {
    hover_copy_icon_button(ui, true, tooltip)
}

#[derive(Clone, Copy)]
struct PointerTooltipState {
    key: u64,
    still_since: f64,
    last_pos: Pos2,
    anchor_pos: Pos2,
    visible: bool,
}

/// Shows a cursor-anchored tooltip only after the pointer rests (`delay_secs`) over `hover_key`.
/// Automatically flips quadrants near viewport edges and re-anchors if the cursor moves far inside a large region.
pub fn show_delayed_pointer_tooltip(
    ctx: &egui::Context,
    scope_id: egui::Id,
    hover_key: Option<u64>,
    delay_secs: f64,
    add_contents: impl FnOnce(&mut Ui),
) {
    let any_down = ctx.input(|i| i.pointer.any_down());
    let pointer_pos = ctx.input(|i| i.pointer.hover_pos());
    let (Some(key), Some(cursor)) = (hover_key.filter(|_| !any_down), pointer_pos) else {
        ctx.data_mut(|d| d.remove::<PointerTooltipState>(scope_id));
        return;
    };

    let now = ctx.input(|i| i.time);
    let mut state = ctx
        .data(|d| d.get_temp::<PointerTooltipState>(scope_id))
        .filter(|prev| prev.key == key)
        .unwrap_or(PointerTooltipState {
            key,
            still_since: now,
            last_pos: cursor,
            anchor_pos: cursor,
            visible: false,
        });

    if !state.visible {
        if state.last_pos.distance(cursor) > 5.0 {
            state.still_since = now;
            state.last_pos = cursor;
            state.anchor_pos = cursor;
        } else {
            state.last_pos = cursor;
        }
        if now - state.still_since < delay_secs {
            ctx.data_mut(|d| d.insert_temp(scope_id, state));
            ctx.request_repaint_after(std::time::Duration::from_millis(60));
            return;
        }
        state.visible = true;
        state.anchor_pos = cursor;
    } else if state.anchor_pos.distance(cursor) > 48.0 {
        state.visible = false;
        state.still_since = now;
        state.last_pos = cursor;
        state.anchor_pos = cursor;
        ctx.data_mut(|d| d.insert_temp(scope_id, state));
        ctx.request_repaint_after(std::time::Duration::from_millis(60));
        return;
    } else {
        state.last_pos = cursor;
    }

    ctx.data_mut(|d| d.insert_temp(scope_id, state));

    let screen = ctx.screen_rect().shrink(10.0);
    let anchor = state.anchor_pos;
    let flip_x = anchor.x > screen.max.x - 360.0;
    let flip_y = anchor.y > screen.max.y - 165.0;
    let pivot = match (flip_x, flip_y) {
        (false, false) => Align2::LEFT_TOP,
        (true, false) => Align2::RIGHT_TOP,
        (false, true) => Align2::LEFT_BOTTOM,
        (true, true) => Align2::RIGHT_BOTTOM,
    };
    let offset = egui::vec2(
        if flip_x { -14.0 } else { 14.0 },
        if flip_y { -12.0 } else { 16.0 },
    );

    egui::Area::new(scope_id.with("popup"))
        .order(egui::Order::Tooltip)
        .interactable(false)
        .pivot(pivot)
        .fixed_pos(anchor + offset)
        .constrain_to(screen)
        .show(ctx, |ui| {
            egui::Frame::popup(&ctx.style())
                .fill(ThemeTokens::BG_ELEVATED)
                .stroke(Stroke::new(1.0_f32, ThemeTokens::BORDER_STRONG))
                .corner_radius(CornerRadius::same(4))
                .inner_margin(Margin::symmetric(10, 8))
                .show(ui, |ui| {
                    ui.set_max_width(330.0);
                    add_contents(ui);
                });
        });
}
