// SPDX-License-Identifier: GPL-3.0-or-later
//! Empty state view showing detected wireless hardware and primary entry actions.

use std::collections::HashMap;
use std::path::Path;

use egui::{CornerRadius, FontId, Margin, RichText, Stroke, Ui};

use crate::state::RadAirState;
use crate::theme::{ThemeTokens, semibold_family};
use crate::ui::widgets::{
    industrial_button, industrial_button_height, primary_button, status_dot_label,
};

pub(crate) fn disambiguate_recent_labels(paths: &[String]) -> Vec<String> {
    let mut name_counts: HashMap<String, usize> = HashMap::new();
    for path_str in paths {
        let fname = Path::new(path_str)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(path_str.as_str())
            .to_owned();
        *name_counts.entry(fname).or_default() += 1;
    }

    paths
        .iter()
        .map(|path_str| {
            let p = Path::new(path_str);
            let fname = p
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(path_str.as_str());
            if name_counts.get(fname).copied().unwrap_or(0) > 1
                && let Some(parent_name) = p
                    .parent()
                    .and_then(|par| par.file_name())
                    .and_then(|n| n.to_str())
            {
                return format!("{parent_name}/{fname}");
            }
            fname.to_owned()
        })
        .collect()
}

pub fn show(ui: &mut Ui, state: &mut RadAirState) {
    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let avail_w = ui.available_width();
            let card_w = 720.0_f32.min((avail_w - 32.0).max(320.0));
            let side_pad = ((avail_w - card_w) * 0.5).max(0.0);
            ui.add_space(40.0);
            ui.horizontal(|ui| {
                if side_pad > 0.0 {
                    ui.add_space(side_pad);
                }
                egui::Frame::new()
                    .fill(ThemeTokens::BG_PANEL)
                    .stroke(Stroke::NONE)
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(Margin::same(24))
                    .show(ui, |ui| {
                        ui.set_width((card_w - 48.0).max(272.0));
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new("802.11 Airtime, Treemap & 0xDD Forensics")
                                    .font(FontId::new(17.0, semibold_family()))
                                    .color(ThemeTokens::TEXT_PRIMARY),
                            );
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(
                                    "Measure channel occupancy, QBSS unexplained gaps, and 0xDD vendor mutations.",
                                )
                                .size(13.0)
                                .color(ThemeTokens::TEXT_SECONDARY),
                            );

                            ui.add_space(18.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 8.0;
                                if primary_button(ui, "Open Capture...", 32.0)
                                    .on_hover_text(
                                        "Open a local .pcap, .pcapng, or .cap trace file (Ctrl+O)",
                                    )
                                    .clicked()
                                    && let Some(path) = rfd::FileDialog::new()
                                        .add_filter("802.11 Capture", &["pcapng", "pcap", "cap"])
                                        .pick_file()
                                {
                                    state.start_loading_file(path);
                                }
                                if !state.adapters.is_empty() {
                                    let can_capture = state.selected_adapter_supports_monitor();
                                    let disabled_note = state
                                        .adapters
                                        .get(state.selected_adapter_idx)
                                        .map(|a| a.status_note.as_str())
                                        .unwrap_or(
                                            "Monitor Mode is not supported on this interface.",
                                        );
                                    let clicked = ui
                                        .add_enabled_ui(can_capture, |ui| {
                                            industrial_button_height(
                                                ui,
                                                "Start Live Capture",
                                                false,
                                                32.0,
                                            )
                                            .on_hover_text(
                                                "Start live 802.11 capture in Monitor Mode on the selected interface (Space)",
                                            )
                                            .on_disabled_hover_text(disabled_note)
                                            .clicked()
                                        })
                                        .inner;
                                    if clicked {
                                        state.start_live_capture();
                                    }
                                }
                                if industrial_button_height(
                                    ui,
                                    "Remote Sensor",
                                    state.show_remote_modal,
                                    32.0,
                                )
                                .on_hover_text(
                                    "Stream live Radiotap frames from a remote Linux sensor or FIFO pipe",
                                )
                                .clicked()
                                {
                                    state.show_remote_modal = true;
                                }
                                let sample_btn_label = format!(
                                    "Load Sample ({})",
                                    wifi_core::synth_pcap::SAMPLE_PACKET_COUNT
                                );
                                if industrial_button_height(ui, &sample_btn_label, false, 32.0)
                                    .on_hover_text(
                                        "Load built-in synthetic 802.11 capture with RF congestion, WIDS alerts, IE clusters, and WPA2-PSK frames",
                                    )
                                    .clicked()
                                {
                                    state.load_sample_capture();
                                }
                            });

                            ui.add_space(22.0);
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("Wireless Interfaces")
                                        .font(FontId::new(12.0, semibold_family()))
                                        .color(ThemeTokens::TEXT_SECONDARY),
                                );
                                if industrial_button(ui, "Refresh", false)
                                    .on_hover_text(
                                        "Re-scan available wireless adapters and Monitor Mode support",
                                    )
                                    .clicked()
                                {
                                    state.refresh_adapters();
                                }
                            });
                            ui.add_space(6.0);

                            egui::Frame::new()
                                .fill(ThemeTokens::BG_INPUT)
                                .stroke(Stroke::NONE)
                                .corner_radius(CornerRadius::same(4))
                                .inner_margin(Margin::same(12))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    if state.adapters.is_empty() {
                                        ui.label(
                                            RichText::new(
                                                "No active Wi-Fi interfaces detected. Offline .pcap/.pcapng analysis remains fully operational.",
                                            )
                                            .size(12.0)
                                            .color(ThemeTokens::TEXT_MUTED),
                                        );
                                    } else {
                                        for (i, ad) in state.adapters.iter().enumerate() {
                                            ui.horizontal_wrapped(|ui| {
                                                let selected = i == state.selected_adapter_idx;
                                                if ui
                                                    .radio(
                                                        selected,
                                                        RichText::new(&ad.description).font(
                                                            FontId::new(13.0, semibold_family()),
                                                        ),
                                                    )
                                                    .on_hover_text(format!("ID: {}", ad.id_guid))
                                                    .clicked()
                                                {
                                                    state.selected_adapter_idx = i;
                                                }
                                                if ad.monitor_supported {
                                                    if ad.status_note.contains("Experimental") {
                                                        status_dot_label(
                                                            ui,
                                                            "Experimental",
                                                            ThemeTokens::STATUS_WARNING,
                                                        );
                                                    } else {
                                                        status_dot_label(
                                                            ui,
                                                            "Ready",
                                                            ThemeTokens::STATUS_HEALTHY,
                                                        );
                                                    }
                                                } else {
                                                    status_dot_label(
                                                        ui,
                                                        "Offline only",
                                                        ThemeTokens::STATUS_WARNING,
                                                    );
                                                }
                                                if let Some(ch) = ad.current_channel {
                                                    ui.label(
                                                        RichText::new(format!("·  CH {ch}"))
                                                            .monospace()
                                                            .size(11.5)
                                                            .color(ThemeTokens::TEXT_SECONDARY),
                                                    );
                                                }
                                            });
                                            ui.indent(("adapter_meta", i), |ui| {
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(&ad.status_note)
                                                            .size(11.5)
                                                            .color(ThemeTokens::TEXT_MUTED),
                                                    )
                                                    .wrap(),
                                                )
                                                .on_hover_text(format!("Adapter ID: {}", ad.id_guid));
                                            });
                                            if i + 1 < state.adapters.len() {
                                                ui.add_space(6.0);
                                            }
                                        }
                                    }
                                });

                            if !state.config.recent_files.is_empty() {
                                ui.add_space(18.0);
                                ui.label(
                                    RichText::new("Recent Traces")
                                        .font(FontId::new(12.0, semibold_family()))
                                        .color(ThemeTokens::TEXT_SECONDARY),
                                );
                                ui.add_space(6.0);
                                let recent: Vec<String> =
                                    state.config.recent_files.iter().take(6).cloned().collect();
                                let labels = disambiguate_recent_labels(&recent);
                                egui::Frame::new()
                                    .fill(ThemeTokens::BG_INPUT)
                                    .stroke(Stroke::NONE)
                                    .corner_radius(CornerRadius::same(4))
                                    .inner_margin(Margin::same(12))
                                    .show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        ui.horizontal_wrapped(|ui| {
                                            ui.spacing_mut().item_spacing = egui::vec2(8.0, 6.0);
                                            for (path_str, lbl) in recent.iter().zip(labels.iter())
                                            {
                                                if industrial_button(ui, lbl, false)
                                                    .on_hover_text(path_str)
                                                    .clicked()
                                                {
                                                    state.start_loading_file(
                                                        std::path::PathBuf::from(path_str),
                                                    );
                                                }
                                            }
                                        });
                                    });
                            }
                        });
                    });
            });
            ui.add_space(24.0);
        });
}
