// SPDX-License-Identifier: GPL-3.0-or-later
//! Modal dialogs triggered from the top bar (About, Filter Help, WPA Keyring, Remote Sensor, Diff).

use egui::{Color32, CornerRadius, FontId, RichText, TextEdit, Ui};

use crate::state::RadAirState;
use crate::theme::{ThemeTokens, semibold_family};
use crate::ui::widgets::{compact_button, industrial_button, primary_button};

pub fn show_all_modals(ctx: &egui::Context, state: &mut RadAirState) {
    let any_open = state.show_about_modal
        || state.show_filter_help
        || state.show_wpa_modal
        || state.show_remote_modal
        || state.show_diff_modal;
    if any_open {
        let screen = ctx.screen_rect();
        let scrim = egui::Area::new(egui::Id::new("modal_backdrop_scrim"))
            .order(egui::Order::Middle)
            .fixed_pos(screen.min)
            .interactable(true)
            .show(ctx, |ui| {
                let r = ui
                    .allocate_exact_size(screen.size(), egui::Sense::click())
                    .1;
                ui.painter()
                    .rect_filled(screen, 0.0, Color32::from_black_alpha(150));
                r
            })
            .inner;
        if scrim.clicked() {
            state.show_about_modal = false;
            state.show_filter_help = false;
            state.show_wpa_modal = false;
            state.show_remote_modal = false;
            if state.show_diff_modal {
                state.cancel_diff_worker();
                state.show_diff_modal = false;
            }
        }
    }
    if state.show_about_modal {
        show_about_modal(ctx, state);
    }
    if state.show_filter_help {
        show_filter_help_modal(ctx, state);
    }
    if state.show_wpa_modal {
        show_wpa_modal(ctx, state);
    }
    if state.show_remote_modal {
        show_remote_modal(ctx, state);
    }
    if state.show_diff_modal {
        show_diff_modal(ctx, state);
    }
}

fn modal_frame(ctx: &egui::Context) -> egui::Frame {
    egui::Frame::window(&ctx.style())
        .fill(ThemeTokens::BG_ELEVATED)
        .stroke(egui::Stroke::new(1.0_f32, ThemeTokens::BORDER_STRONG))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(egui::Margin::same(16))
}

fn show_about_modal(ctx: &egui::Context, state: &mut RadAirState) {
    let mut open = state.show_about_modal;
    let mut close_clicked = false;
    egui::Window::new("About RadAir")
        .open(&mut open)
        .order(egui::Order::Foreground)
        .fade_in(false)
        .frame(modal_frame(ctx))
        .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
        .collapsible(false)
        .resizable(false)
        .default_width(480.0)
        .show(ctx, |ui| {
            ui.label(
                RichText::new(format!(
                    "RadAir {} - IEEE 802.11 Airtime, Treemap & Vendor-IE Analyzer",
                    env!("CARGO_PKG_VERSION")
                ))
                .strong()
                .size(13.0),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new("Copyright (C) 2026 Mustafa Semih Arslan")
                    .monospace()
                    .size(11.5),
            );
            ui.label(
                RichText::new("License: GNU General Public License v3.0 or later (GPL-3.0-or-later)")
                    .monospace()
                    .size(11.5)
                    .color(ThemeTokens::ACCENT_PRIMARY),
            );
            ui.add_space(6.0);
            ui.label(
                RichText::new(
                    "This program comes with ABSOLUTELY NO WARRANTY; for details see the LICENSE file distributed with the source tree.\n\
                     This is free software, and you are welcome to redistribute it under certain conditions under the GNU GPL v3+.\n\
                     Windows Npcap Runtime is NOT bundled; install Npcap separately if using experimental Windows live capture.",
                )
                .size(11.5)
                .color(ThemeTokens::TEXT_SECONDARY),
            );
            ui.add_space(10.0);
            ui.label(
                RichText::new("Keyboard Shortcuts")
                    .font(FontId::new(11.5, semibold_family()))
                    .color(ThemeTokens::TEXT_SECONDARY),
            );
            ui.add_space(4.0);
            egui::Grid::new("about_shortcuts_grid")
                .num_columns(2)
                .spacing([18.0, 4.0])
                .show(ui, |ui| {
                    for (k, v) in [
                        ("Ctrl+O", "Open trace file"),
                        ("Ctrl+F", "Focus filter box"),
                        ("1 - 5", "Switch primary view"),
                        ("Space", "Start / stop live capture"),
                        ("Backspace", "Step up treemap level"),
                        ("Esc", "Close dialog or inspector"),
                    ] {
                        ui.label(
                            RichText::new(k)
                                .monospace()
                                .size(11.5)
                                .color(ThemeTokens::ACCENT_PRIMARY),
                        );
                        ui.label(
                            RichText::new(v)
                                .size(11.5)
                                .color(ThemeTokens::TEXT_PRIMARY),
                        );
                        ui.end_row();
                    }
                });
            ui.add_space(12.0);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if primary_button(ui, "Close", 26.0)
                    .on_hover_text("Close dialog (Esc)")
                    .clicked()
                {
                    close_clicked = true;
                }
            });
        });
    state.show_about_modal = open && !close_clicked;
}

fn show_filter_help_modal(ctx: &egui::Context, state: &mut RadAirState) {
    let mut open = state.show_filter_help;
    let mut close_clicked = false;
    egui::Window::new("Filter DSL v2 Reference")
        .open(&mut open)
        .order(egui::Order::Foreground)
        .fade_in(false)
        .frame(modal_frame(ctx))
        .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
        .collapsible(false)
        .resizable(false)
        .default_width(540.0)
        .show(ctx, |ui| {
            ui.label(
                RichText::new("Boolean logic: () grouping · space / AND / && · OR / || · ! / - negation · quotes for spaces")
                    .size(11.5)
                    .color(ThemeTokens::TEXT_SECONDARY),
            );
            ui.add_space(8.0);
            egui::Grid::new("filter_dsl_help_grid")
                .num_columns(2)
                .spacing([14.0, 5.0])
                .show(ui, |ui| {
                    for (syntax, meaning) in [
                        ("Free text (Apple, eduroam)", "Matches SSID, BSSID, or vendor"),
                        ("ssid:\"name\" · bssid:<hex> · sta:<mac>", "Target network or station MAC"),
                        ("ch:<num> · band:2.4|5|6 · bw:20|40|80|160|320", "Radio channel, band, or width"),
                        ("phy:11b|n|ac|ax|be · ie:0xdd · oui:<hex>", "PHY generation, Vendor IE, or OUI"),
                        ("sec:open|wep|wpa2|wpa3|weak", "Security posture"),
                        ("rssi>-65 · rssi>=-70 · retry>40 · airtime>10", "Signal, retry, and airtime thresholds"),
                        ("warn:any · wids:any", "RF health or WIDS intrusion alerts"),
                        ("type:mgmt|data|ctrl · subtype:deauth · decrypted:true", "Frame-level filters (Packets view)"),
                    ] {
                        ui.label(
                            RichText::new(syntax)
                                .monospace()
                                .size(11.0)
                                .color(ThemeTokens::ACCENT_PRIMARY),
                        );
                        ui.label(
                            RichText::new(meaning)
                                .size(11.5)
                                .color(ThemeTokens::TEXT_PRIMARY),
                        );
                        ui.end_row();
                    }
                });
            ui.add_space(10.0);
            ui.label(
                RichText::new("Click an example to apply:")
                    .size(11.0)
                    .color(ThemeTokens::TEXT_MUTED),
            );
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                for example in [
                    "(band:5 OR band:6) !ssid:\"Guest WiFi\" rssi>=-70",
                    "sec:weak",
                    "retry>40 warn:any",
                    "type:mgmt subtype:deauth",
                ] {
                    if compact_button(ui, example, state.filter_text == example).clicked() {
                        state.filter_text = example.to_owned();
                        state.rebuild_snapshot();
                        close_clicked = true;
                    }
                }
            });
            ui.add_space(10.0);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if primary_button(ui, "Close", 26.0)
                    .on_hover_text("Close dialog (Esc)")
                    .clicked()
                {
                    close_clicked = true;
                }
            });
        });
    state.show_filter_help = open && !close_clicked;
}

fn show_wpa_modal(ctx: &egui::Context, state: &mut RadAirState) {
    let mut open = state.show_wpa_modal;
    let mut close_clicked = false;
    egui::Window::new("WPA2/WPA3 Keyring (CCMP / GCMP-128 / GCMP-256)")
        .open(&mut open)
        .order(egui::Order::Foreground)
        .fade_in(false)
        .frame(modal_frame(ctx))
        .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
        .collapsible(false)
        .resizable(false)
        .default_width(500.0)
        .show(ctx, |ui| {
            ui.label(
                RichText::new(
                    "Enter semicolon-separated entries (SSID:passphrase, PMK:<64-hex>, or TK:<BSSID>:<STA>:<32-or-64-hex>):",
                )
                .size(12.0),
            );
            ui.label(
                RichText::new(
                    "PSK/PMK derives PTK & unwraps M3 GTK · TK registers direct 16B/32B pairwise key · Demo: Corp-Voice:radair2026",
                )
                .monospace()
                .size(11.0)
                .color(ThemeTokens::TEXT_SECONDARY),
            );
            let wpa_edit = ui.add(
                TextEdit::singleline(&mut state.wpa_psk_input)
                    .password(true)
                    .desired_width(420.0)
                    .hint_text("Corp-WiFi:secretpass123")
                    .font(egui::TextStyle::Monospace),
            );
            if wpa_edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                state.apply_wpa_psk();
                wifi_core::crypto_wpa::zeroize_string(&mut state.wpa_psk_input);
            }
            if let Some(ref err) = state.wpa_modal_error {
                ui.label(
                    RichText::new(err)
                        .size(11.5)
                        .color(ThemeTokens::STATUS_CRITICAL),
                );
            }
            if let Some(summary) = state.analyzer.wpa_decryptor.configured_summary() {
                ui.label(
                    RichText::new(summary)
                        .monospace()
                        .size(11.5)
                        .color(ThemeTokens::STATUS_HEALTHY),
                );
            }
            ui.add_space(10.0);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if primary_button(ui, "Apply Key", 26.0)
                    .on_hover_text("Apply passphrase or key entries (Enter)")
                    .clicked()
                {
                    state.apply_wpa_psk();
                    wifi_core::crypto_wpa::zeroize_string(&mut state.wpa_psk_input);
                }
                if industrial_button(ui, "Clear Keys", false)
                    .on_hover_text("Remove all configured decryption keys")
                    .clicked()
                {
                    wifi_core::crypto_wpa::zeroize_string(&mut state.wpa_psk_input);
                    state.apply_wpa_psk();
                }
                if industrial_button(ui, "Close", false)
                    .on_hover_text("Close dialog (Esc)")
                    .clicked()
                {
                    close_clicked = true;
                }
            });
        });
    state.show_wpa_modal = open && !close_clicked;
}

fn show_remote_modal(ctx: &egui::Context, state: &mut RadAirState) {
    let mut open = state.show_remote_modal;
    let mut close_clicked = false;
    egui::Window::new("Remote 802.11 Sensor (SSH / TCP / Pipe)")
        .open(&mut open)
        .order(egui::Order::Foreground)
        .fade_in(false)
        .frame(modal_frame(ctx))
        .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
        .collapsible(false)
        .resizable(false)
        .default_width(470.0)
        .show(ctx, |ui| {
            ui.label(
                RichText::new(
                    "Stream live Radiotap (.pcap/.pcapng) traffic from a remote Linux sensor or local pipe:",
                )
                .size(12.0),
            );
            let remote_edit = ui.add(
                TextEdit::singleline(&mut state.remote_sensor_input)
                    .desired_width(440.0)
                    .hint_text("ssh://root@192.168.1.50/wlan0@36  or  tcp://127.0.0.1:5555")
                    .font(egui::TextStyle::Monospace),
            );
            if remote_edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                state.start_remote_capture();
            }
            ui.label(
                RichText::new(
                    "Examples (separate multiple sensors with ';' to merge streams simultaneously):\n\
                     • ssh://root@192.168.1.50/wlan0@36\n\
                     • tcp://192.168.1.50:5555; tcp://192.168.1.51:5555\n\
                     • fifo:///tmp/radair.pcap",
                )
                .monospace()
                .size(11.0)
                .color(ThemeTokens::TEXT_SECONDARY),
            );
            if !state.config.saved_remote_sensors.is_empty() {
                ui.add_space(4.0);
                ui.label(
                    RichText::new("Recent saved sensors:")
                        .size(11.0)
                        .color(ThemeTokens::TEXT_SECONDARY),
                );
                let saved = state.config.saved_remote_sensors.clone();
                ui.horizontal_wrapped(|ui| {
                    for uri in saved.iter().take(4) {
                        if industrial_button(ui, uri, state.remote_sensor_input == *uri).clicked() {
                            state.remote_sensor_input = uri.clone();
                        }
                    }
                });
            }
            ui.add_space(10.0);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if primary_button(ui, "Connect & Stream", 26.0)
                    .on_hover_text("Connect and begin streaming remote Radiotap frames (Enter)")
                    .clicked()
                {
                    state.start_remote_capture();
                }
                if industrial_button(ui, "Close", false)
                    .on_hover_text("Close dialog (Esc)")
                    .clicked()
                {
                    close_clicked = true;
                }
            });
        });
    state.show_remote_modal &= open && !close_clicked;
}

fn show_diff_modal(ctx: &egui::Context, state: &mut RadAirState) {
    let mut open = state.show_diff_modal;
    let mut close_clicked = false;
    egui::Window::new("Before / After RF Trace Diff")
        .open(&mut open)
        .order(egui::Order::Foreground)
        .fade_in(false)
        .frame(modal_frame(ctx))
        .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
        .collapsible(false)
        .resizable(true)
        .default_width(640.0)
        .show(ctx, |ui| {
            ui.label(
                RichText::new(format!("Baseline (Before): {}", state.source_label))
                    .monospace()
                    .size(11.5)
                    .color(ThemeTokens::TEXT_PRIMARY),
            );
            if let Some(ref target) = state.diff_target_label {
                ui.label(
                    RichText::new(format!("Comparison (After): {target}"))
                        .monospace()
                        .size(11.5)
                        .color(ThemeTokens::ACCENT_PRIMARY),
                );
            }
            if state.snapshot.tree.total_packets == 0 {
                ui.label(
                    RichText::new(
                        "Tip: Open or capture a baseline trace first so Before vs After deltas are meaningful.",
                    )
                    .size(11.5)
                    .color(ThemeTokens::STATUS_WARNING),
                );
            }
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                if primary_button(ui, "Compare File...", 26.0)
                    .on_hover_text("Select an After .pcap/.pcapng trace to compare against baseline")
                    .clicked()
                    && let Some(path) = rfd::FileDialog::new()
                        .add_filter("802.11 Capture", &["pcapng", "pcap", "cap"])
                        .pick_file()
                {
                    state.compare_against_file(&path);
                }
                if industrial_button(ui, "Compare vs Sample", false)
                    .on_hover_text("Compare baseline against the built-in sample capture")
                    .clicked()
                {
                    state.compare_against_sample();
                }
                let export_clicked = ui
                    .add_enabled_ui(state.diff_report.is_some(), |ui| {
                        industrial_button(ui, "Export Markdown", false)
                            .on_hover_text("Save Before / After diff summary as Markdown")
                            .clicked()
                    })
                    .inner;
                if export_clicked {
                    state.export_diff_markdown();
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if industrial_button(ui, "Close", false)
                        .on_hover_text("Close dialog (Esc)")
                        .clicked()
                    {
                        close_clicked = true;
                    }
                });
            });

            if state.diff_in_progress {
                ui.add_space(6.0);
                ui.label(
                    RichText::new("Comparing trace in background...")
                        .size(11.5)
                        .color(ThemeTokens::ACCENT_PRIMARY),
                );
            }

            if let Some(ref err) = state.diff_error {
                ui.add_space(6.0);
                ui.label(
                    RichText::new(err)
                        .size(11.5)
                        .color(ThemeTokens::STATUS_CRITICAL),
                );
            }

            if let Some(report) = state.diff_report.clone() {
                ui.add_space(8.0);
                ui.separator();
                ui.label(
                    RichText::new(format!(
                        "Packets: {} -> {}   |   Retry: {:.1}% -> {:.1}% ({:+.1}%)   |   Mgmt: {:.1}% -> {:.1}% ({:+.1}%)",
                        report.before_packets,
                        report.after_packets,
                        report.before_retry_pct,
                        report.after_retry_pct,
                        report.delta_retry_pct,
                        report.before_mgmt_pct,
                        report.after_mgmt_pct,
                        report.delta_mgmt_pct,
                    ))
                    .monospace()
                    .size(11.5),
                );
                ui.label(
                    RichText::new(format!(
                        "BSSIDs: +{} added / -{} removed   |   Observations: {} resolved / {} new",
                        report.added_bssids.len(),
                        report.removed_bssids.len(),
                        report.resolved_observations.len(),
                        report.new_observations.len(),
                    ))
                    .monospace()
                    .size(11.0)
                    .color(ThemeTokens::TEXT_SECONDARY),
                );
                ui.add_space(6.0);
                egui::ScrollArea::both()
                    .max_height(280.0)
                    .show(ui, |ui| {
                        for ch in &report.channels {
                            ui.label(
                                RichText::new(format!(
                                    "{:<6} CH {:>3}  Util {:>5.1}% -> {:>5.1}% ({:+.1}%)   Retry delta {:+.1}%   Pkts {} -> {}",
                                    ch.band.label(),
                                    ch.channel,
                                    ch.before_util_pct,
                                    ch.after_util_pct,
                                    ch.delta_util_pct,
                                    ch.delta_retry_pct,
                                    ch.before_packets,
                                    ch.after_packets,
                                ))
                                .monospace()
                                .size(11.0),
                            );
                        }
                        render_diff_list(
                            ui,
                            "Added BSSIDs",
                            ThemeTokens::ACCENT_PRIMARY,
                            "+",
                            &report.added_bssids,
                            8,
                            "added",
                            |(mac, ssid)| format!("{mac} ({ssid})"),
                        );
                        render_diff_list(
                            ui,
                            "Removed BSSIDs",
                            ThemeTokens::TEXT_SECONDARY,
                            "-",
                            &report.removed_bssids,
                            8,
                            "removed",
                            |(mac, ssid)| format!("{mac} ({ssid})"),
                        );
                        render_diff_list(
                            ui,
                            "Resolved Findings",
                            ThemeTokens::STATUS_HEALTHY,
                            "-",
                            &report.resolved_observations,
                            12,
                            "resolved",
                            |item| item.clone(),
                        );
                        render_diff_list(
                            ui,
                            "New Findings",
                            ThemeTokens::STATUS_WARNING,
                            "+",
                            &report.new_observations,
                            12,
                            "new",
                            |item| item.clone(),
                        );
                    });
            }
        });
    let next_open = open && !close_clicked;
    if !next_open {
        state.cancel_diff_worker();
    }
    state.show_diff_modal = next_open;
}

#[allow(clippy::too_many_arguments)]
fn render_diff_list<T>(
    ui: &mut Ui,
    heading: &str,
    color: Color32,
    prefix: &str,
    items: &[T],
    limit: usize,
    more_label: &str,
    fmt_item: impl Fn(&T) -> String,
) {
    if items.is_empty() {
        return;
    }
    ui.add_space(4.0);
    ui.label(RichText::new(heading).size(11.0).strong().color(color));
    for item in items.iter().take(limit) {
        ui.label(RichText::new(format!("  {prefix} {}", fmt_item(item))).size(11.0));
    }
    if items.len() > limit {
        ui.label(
            RichText::new(format!(
                "  ... (+{} more {more_label})",
                items.len() - limit
            ))
            .size(11.0)
            .color(ThemeTokens::TEXT_MUTED),
        );
    }
}
