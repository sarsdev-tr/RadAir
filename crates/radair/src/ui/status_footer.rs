// SPDX-License-Identifier: GPL-3.0-or-later
//! 26px Status Footer showing trace source, frame counters, confidence, warnings, and active filter.

use egui::RichText;
use wifi_core::{RfPolicyProfile, confidence_for_trace};

use crate::state::RadAirState;
use crate::theme::ThemeTokens;
use crate::ui::widgets::{confidence_badge, status_dot_label, truncate_label};

fn footer_dot(ui: &mut egui::Ui) {
    ui.label(
        RichText::new("·")
            .monospace()
            .size(11.0)
            .color(ThemeTokens::TEXT_MUTED),
    );
}

pub fn show(ui: &mut egui::Ui, state: &mut RadAirState) {
    ui.horizontal_centered(|ui| {
        ui.spacing_mut().item_spacing.x = 8.0;

        // Right-aligned status items first so left summary truncates without colliding.
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if state.analyzer.policy.profile != RfPolicyProfile::Default {
                ui.label(
                    RichText::new(format!("Policy: {}", state.analyzer.policy.profile.label()))
                        .monospace()
                        .size(11.0)
                        .color(ThemeTokens::TEXT_SECONDARY),
                );
            }
            if state.is_live_capturing {
                status_dot_label(ui, "Live capture", ThemeTokens::STATUS_HEALTHY);
            }
            if !state.filter_invalid_tokens.is_empty() {
                ui.label(
                    RichText::new("Invalid filter")
                        .monospace()
                        .size(11.0)
                        .color(ThemeTokens::STATUS_WARNING),
                )
                .on_hover_text(format!(
                    "Ignored invalid token(s): {}",
                    state.filter_invalid_tokens.join(", ")
                ));
            } else if !state.filter_text.trim().is_empty() {
                let short = truncate_label(state.filter_text.trim(), 28);
                ui.label(
                    RichText::new(format!("Filter: {short}"))
                        .monospace()
                        .size(11.0)
                        .color(ThemeTokens::ACCENT_PRIMARY),
                )
                .on_hover_text(format!("Active filter: {}", state.filter_text));
            }

            // Left telemetry fills remaining width cleanly with truncation guards.
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                ui.set_clip_rect(ui.max_rect());
                let src = truncate_label(&state.source_label, 38);
                ui.label(
                    RichText::new(src)
                        .monospace()
                        .size(11.0)
                        .color(ThemeTokens::TEXT_PRIMARY),
                )
                .on_hover_text(&state.source_label);

                let bad_fcs = state.analyzer.store.filtered_bad_fcs_packets;
                let total_valid = state.snapshot.tree.total_packets;
                let seen_total = total_valid.saturating_add(bad_fcs);
                let frames_summary = if bad_fcs > 0 {
                    format!("{total_valid} / {seen_total} frames ({bad_fcs} bad FCS)")
                } else {
                    format!("{total_valid} frames")
                };
                footer_dot(ui);
                ui.label(
                    RichText::new(frames_summary)
                        .monospace()
                        .size(11.0)
                        .color(if bad_fcs > 0 {
                            ThemeTokens::TEXT_SECONDARY
                        } else {
                            ThemeTokens::TEXT_MUTED
                        }),
                )
                .on_hover_text(if bad_fcs > 0 {
                    "Valid analyzed frames / total captured frames (bad FCS excluded by FCS filter)"
                } else {
                    "Analyzed frames in current filter and time slice"
                });

                if total_valid > 0 {
                    footer_dot(ui);
                    let conf = confidence_for_trace(&state.snapshot.quality);
                    confidence_badge(ui, &conf);
                }

                if state.analyzer.parse_errors > 0 {
                    footer_dot(ui);
                    ui.label(
                        RichText::new(format!("{} parse err", state.analyzer.parse_errors))
                            .monospace()
                            .size(11.0)
                            .color(ThemeTokens::STATUS_WARNING),
                    );
                }

                if state.dropped_raw_packets > 0 {
                    footer_dot(ui);
                    ui.label(
                        RichText::new(format!("Buffer cap: -{} oldest", state.dropped_raw_packets))
                            .monospace()
                            .size(11.0)
                            .color(ThemeTokens::STATUS_WARNING),
                    )
                    .on_hover_text(format!(
                        "{} oldest raw packets evicted (>250k cap); enable Ring Recording in Capture menu to retain full traces.",
                        state.dropped_raw_packets
                    ));
                }

                if state.ring_writer.is_some() || state.ring_recorded_packets > 0 {
                    footer_dot(ui);
                    let file_count = state
                        .ring_writer
                        .as_ref()
                        .map_or(0, |r| r.retained_files().len());
                    ui.label(
                        RichText::new(format!(
                            "Ring: {} pkts ({file_count} files)",
                            state.ring_recorded_packets
                        ))
                        .monospace()
                        .size(11.0)
                        .color(ThemeTokens::ACCENT_PRIMARY),
                    )
                    .on_hover_text(format!(
                        "Rotating .pcapng ring directory: {}",
                        state.ring_record_dir.display()
                    ));
                }

                if let Some(ref notice) = state.status_notice {
                    footer_dot(ui);
                    let max_chars = ((ui.available_width() / 7.0).floor() as usize).max(16);
                    let short = truncate_label(notice, max_chars);
                    ui.label(
                        RichText::new(short)
                            .size(11.0)
                            .color(ThemeTokens::STATUS_HEALTHY),
                    )
                    .on_hover_text(notice);
                }
            });
        });
    });
}
