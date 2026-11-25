// SPDX-License-Identifier: GPL-3.0-or-later
//! 24px Status Footer showing packet totals, Bad FCS count (Partial state), active slice and export trigger.

use egui::{RichText, Ui};
use wifi_core::confidence_for_trace;

use crate::state::RadAirState;
use crate::theme::ThemeTokens;
use crate::ui::widgets::{confidence_badge, industrial_button};

pub fn show(ui: &mut Ui, state: &mut RadAirState) {
    ui.horizontal_centered(|ui| {
        ui.label(
            RichText::new(&state.source_label)
                .monospace()
                .size(11.5)
                .color(ThemeTokens::TEXT_PRIMARY),
        );
        ui.separator();

        ui.label(
            RichText::new(format!("Frames: {}", state.snapshot.tree.total_packets))
                .monospace()
                .size(11.5)
                .color(ThemeTokens::TEXT_SECONDARY),
        );

        if state.snapshot.tree.total_packets > 0 {
            ui.separator();
            let conf = confidence_for_trace(&state.snapshot.quality);
            confidence_badge(ui, &conf);
        }

        if state.analyzer.store.filtered_bad_fcs_packets > 0 {
            ui.separator();
            ui.label(
                RichText::new(format!(
                    "Filtered Bad FCS: {}",
                    state.analyzer.store.filtered_bad_fcs_packets
                ))
                .monospace()
                .size(11.5)
                .color(ThemeTokens::STATUS_WARNING),
            );
        }

        if state.analyzer.parse_errors > 0 {
            ui.separator();
            ui.label(
                RichText::new(format!("Parse Errors: {}", state.analyzer.parse_errors))
                    .monospace()
                    .size(11.5)
                    .color(ThemeTokens::STATUS_WARNING),
            );
        }

        if state.dropped_raw_packets > 0 {
            ui.separator();
            let cap_label = if state.spilled_raw_packets > 0 {
                format!(
                    "Buffer Cap: {} spilled -> .pcapng (>250k)",
                    state.spilled_raw_packets
                )
            } else {
                format!(
                    "Buffer Cap: {} oldest evicted (>250k)",
                    state.dropped_raw_packets
                )
            };
            ui.label(
                RichText::new(cap_label)
                    .monospace()
                    .size(11.0)
                    .color(ThemeTokens::STATUS_WARNING),
            );
        }

        if state.ring_writer.is_some() || state.ring_recorded_packets > 0 {
            ui.separator();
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
            ui.separator();
            ui.label(
                RichText::new(notice)
                    .size(11.5)
                    .color(ThemeTokens::STATUS_HEALTHY),
            );
        }

        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if !state.raw_packets.is_empty()
                && industrial_button(ui, "Export (.pcapng)", false).clicked()
            {
                state.export_filtered_pcapng();
            }
            if state.snapshot.tree.total_packets > 0
                && industrial_button(ui, "Report (.html/.md/.json/.csv)", false)
                    .on_hover_text("Export RF Health Audit Report as HTML, Markdown, JSON, or CSV")
                    .clicked()
            {
                state.export_audit_report();
            }
            if !state.filter_text.is_empty() {
                ui.label(
                    RichText::new(format!("Filter: '{}'", state.filter_text))
                        .monospace()
                        .size(11.0)
                        .color(ThemeTokens::ACCENT_PRIMARY),
                );
            }
        });
    });
}
