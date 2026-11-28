// SPDX-License-Identifier: GPL-3.0-or-later
//! Synsation Part 08 Empty State: displays detected RF hardware + clear primary actions.

use egui::{CornerRadius, Margin, RichText, Stroke, Ui};

use crate::state::RadAirState;
use crate::theme::ThemeTokens;
use crate::ui::widgets::{industrial_button, primary_button, status_dot_label};

pub fn show(ui: &mut Ui, state: &mut RadAirState) {
    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let avail_w = ui.available_width();
            let card_w = 760.0_f32.min((avail_w - 32.0).max(320.0));
            let side_pad = ((avail_w - card_w) * 0.5).max(0.0);
            ui.add_space(36.0);
            ui.horizontal(|ui| {
                if side_pad > 0.0 {
                    ui.add_space(side_pad);
                }
                egui::Frame::new()
                    .fill(ThemeTokens::BG_PANEL)
                    .stroke(Stroke::new(1.0_f32, ThemeTokens::BORDER_HAIRLINE))
                    .corner_radius(CornerRadius::ZERO)
                    .inner_margin(Margin::same(24))
                    .show(ui, |ui| {
                        ui.set_width((card_w - 48.0).max(272.0));
                        ui.vertical(|ui| {
                ui.label(
                    RichText::new("802.11 Airtime, Treemap & 0xDD Forensics")
                        .strong()
                        .size(16.0)
                        .color(ThemeTokens::TEXT_PRIMARY),
                );
                ui.add_space(6.0);
                ui.label(
                    RichText::new(
                        format!(
                            "Open a .pcap/.pcapng trace, load the built-in {} RF capture frames, or start live Monitor Mode capture on a supported wireless adapter.",
                            wifi_core::synth_pcap::SAMPLE_PACKET_COUNT
                        ),
                    )
                    .size(13.0)
                    .color(ThemeTokens::TEXT_SECONDARY),
                );

                ui.add_space(16.0);
                ui.horizontal_wrapped(|ui| {
                    let sample_btn_label = format!(
                        "Load Sample Trace ({} Frames)",
                        wifi_core::synth_pcap::SAMPLE_PACKET_COUNT
                    );
                    if primary_button(ui, &sample_btn_label, 36.0)
                        .on_hover_text(
                            "Load built-in synthetic 802.11 capture with RF congestion, WIDS alerts, IE clusters, and WPA2-PSK frames",
                        )
                        .clicked()
                    {
                        state.load_sample_capture();
                    }
                    if industrial_button(ui, "Open .pcap / .pcapng", false)
                        .on_hover_text("Open a local .pcap, .pcapng, or .cap capture file (Ctrl+O)")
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
                            .unwrap_or("Monitor Mode is not supported on this interface.");
                        let clicked = ui
                            .add_enabled_ui(can_capture, |ui| {
                                industrial_button(ui, "Start Live Monitor Capture", false)
                                    .on_hover_text("Start live 802.11 capture in Monitor Mode on the selected interface")
                                    .on_disabled_hover_text(disabled_note)
                                    .clicked()
                            })
                            .inner;
                        if clicked {
                            state.start_live_capture();
                        }
                    }
                    if industrial_button(ui, "Remote Sensor (SSH / TCP)", state.show_remote_modal)
                        .on_hover_text("Stream live Radiotap frames from a remote Linux sensor or FIFO pipe")
                        .clicked()
                    {
                        state.show_remote_modal = true;
                    }
                });

                ui.add_space(20.0);
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Wireless Interfaces")
                            .size(11.5)
                            .strong()
                            .color(ThemeTokens::TEXT_SECONDARY),
                    );
                    if industrial_button(ui, "Refresh", false)
                        .on_hover_text("Re-scan available wireless adapters and Monitor Mode support")
                        .clicked()
                    {
                        state.refresh_adapters();
                    }
                });
                ui.add_space(6.0);

                egui::Frame::new()
                    .fill(ThemeTokens::BG_INPUT)
                    .stroke(Stroke::new(1.0_f32, ThemeTokens::BORDER_HAIRLINE))
                    .inner_margin(Margin::same(10))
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
                                        .radio(selected, RichText::new(&ad.description).strong())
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
                                            RichText::new(format!("CH {ch}"))
                                                .monospace()
                                                .size(11.5)
                                                .color(ThemeTokens::TEXT_SECONDARY),
                                        );
                                    }
                                });
                                ui.indent(("adapter_meta", i), |ui| {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(format!(
                                                "ID: {}  |  {}",
                                                ad.id_guid, ad.status_note
                                            ))
                                            .monospace()
                                            .size(11.0)
                                            .color(ThemeTokens::TEXT_MUTED),
                                        )
                                        .wrap(),
                                    );
                                });
                                ui.add_space(4.0);
                            }
                        }
                    });

                if !state.config.recent_files.is_empty() {
                    ui.add_space(16.0);
                    ui.label(
                        RichText::new("Recent Traces")
                            .size(11.5)
                            .strong()
                            .color(ThemeTokens::TEXT_SECONDARY),
                    );
                    ui.add_space(6.0);
                    let recent = state.config.recent_files.clone();
                    egui::Frame::new()
                        .fill(ThemeTokens::BG_INPUT)
                        .stroke(Stroke::new(1.0_f32, ThemeTokens::BORDER_HAIRLINE))
                        .inner_margin(Margin::same(10))
                        .show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                for path_str in recent.iter().take(6) {
                                    let p = std::path::Path::new(path_str);
                                    let name = p
                                        .file_name()
                                        .and_then(|n| n.to_str())
                                        .unwrap_or(path_str.as_str());
                                    if industrial_button(ui, name, false)
                                        .on_hover_text(path_str)
                                        .clicked()
                                    {
                                        state.start_loading_file(std::path::PathBuf::from(path_str));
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
