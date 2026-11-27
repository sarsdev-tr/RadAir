// SPDX-License-Identifier: GPL-3.0-or-later
//! View Tab 3: `0xDD` Vendor-IE Detective Matrix showing OUI, Entropy, and Byte-Mutation state.

use egui::{CornerRadius, Margin, RichText, Sense, Stroke, Ui};
use wifi_core::VendorIeTimelineRecord;

use crate::state::{RadAirState, SelectedEntity};
use crate::theme::ThemeTokens;
use crate::ui::help_text::{MetricHelpKey, help_text};
use crate::ui::widgets::{
    compact_copy_button, copy_text_with_notice, explain_banner, industrial_button, status_badge,
};

pub fn show(ui: &mut Ui, state: &mut RadAirState) {
    explain_banner(ui, state.config.explain_mode, MetricHelpKey::ViewVendorIe);
    let keys: Vec<wifi_core::VendorIeKey> = state
        .matching_vendor_ie_records()
        .into_iter()
        .map(|rec| rec.key)
        .collect();

    let mutating_cnt = keys
        .iter()
        .filter(|k| {
            state
                .analyzer
                .vendor_tracker
                .get(k)
                .is_some_and(VendorIeTimelineRecord::has_mutating_bytes)
        })
        .count();

    ui.horizontal(|ui| {
        ui.label(
            RichText::new(format!(
                "{} unique (BSSID, OUI, Type) streams  ·  {} mutating payloads",
                keys.len(),
                mutating_cnt
            ))
            .monospace()
            .size(12.0)
            .color(ThemeTokens::TEXT_SECONDARY),
        )
        .on_hover_text(
            "Tracks byte-level differences across 0xDD Vendor-IE payloads for each (BSSID, OUI, Type) stream. \
             Shannon Entropy (0.0–8.0 bits/byte) flags encrypted or random telemetry (>6.5 b/B).",
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if !keys.is_empty() && industrial_button(ui, "Export JSONL", false).clicked() {
                state.export_vendor_ie_dialog(true);
            }
            if !keys.is_empty() && industrial_button(ui, "Export CSV", false).clicked() {
                state.export_vendor_ie_dialog(false);
            }
        });
    });
    ui.add_space(6.0);

    egui::Frame::new()
        .fill(ThemeTokens::BG_ELEVATED)
        .stroke(Stroke::new(1.0_f32, ThemeTokens::BORDER_HAIRLINE))
        .inner_margin(Margin::symmetric(8, 5))
        .show(ui, |ui| {
            ui.columns(7, |cols| {
                cols[0]
                    .label(
                        RichText::new("STATE / MUTATION")
                            .size(10.5)
                            .strong()
                            .color(ThemeTokens::TEXT_SECONDARY),
                    )
                    .on_hover_text(help_text(MetricHelpKey::VendorIeMutation));
                cols[1].label(
                    RichText::new("BSSID / SSID")
                        .size(10.5)
                        .strong()
                        .color(ThemeTokens::TEXT_SECONDARY),
                );
                cols[2].label(
                    RichText::new("OUI & VENDOR")
                        .size(10.5)
                        .strong()
                        .color(ThemeTokens::TEXT_SECONDARY),
                );
                cols[3].label(
                    RichText::new("SIGNATURE / TYPE")
                        .size(10.5)
                        .strong()
                        .color(ThemeTokens::TEXT_SECONDARY),
                );
                cols[4].label(
                    RichText::new("SEEN / LENGTH")
                        .size(10.5)
                        .strong()
                        .color(ThemeTokens::TEXT_SECONDARY),
                );
                cols[5]
                    .label(
                        RichText::new("ENTROPY")
                            .size(10.5)
                            .strong()
                            .color(ThemeTokens::TEXT_SECONDARY),
                    )
                    .on_hover_text(help_text(MetricHelpKey::VendorIeEntropy));
                cols[6].label(
                    RichText::new("SUMMARY / ASCII")
                        .size(10.5)
                        .strong()
                        .color(ThemeTokens::TEXT_SECONDARY),
                );
            });
        });

    let mut selected_vendor_click: Option<wifi_core::VendorIeKey> = None;
    let mut copy_action: Option<(&'static str, String)> = None;
    egui::ScrollArea::vertical()
        .id_salt("vendor_ie_scroll")
        .auto_shrink([false, false])
        .show_rows(ui, 42.0, keys.len(), |ui, row_range| {
            for vis_idx in row_range {
                let Some(&key) = keys.get(vis_idx) else {
                    continue;
                };
                let Some(rec) = state.analyzer.vendor_tracker.get(&key) else {
                    continue;
                };
                let bssid_str = rec.key.bssid.to_string();
                let oui_hex = format!(
                    "{:02X}:{:02X}:{:02X}",
                    rec.key.oui[0], rec.key.oui[1], rec.key.oui[2]
                );
                let is_selected = matches!(state.selected, SelectedEntity::VendorIe(k) if k == key);
                let fill = if is_selected {
                    ThemeTokens::ACCENT_PRIMARY.gamma_multiply(0.14)
                } else {
                    ThemeTokens::BG_PANEL
                };
                let border = if is_selected {
                    ThemeTokens::BORDER_FOCUS
                } else {
                    ThemeTokens::BORDER_HAIRLINE
                };

                let resp = egui::Frame::new()
                    .fill(fill)
                    .stroke(Stroke::new(1.0_f32, border))
                    .corner_radius(CornerRadius::ZERO)
                    .inner_margin(Margin::symmetric(8, 5))
                    .show(ui, |ui| {
                        ui.columns(7, |cols| {
                            // 1. Mutation Status
                            cols[0].horizontal(|ui| {
                                if rec.has_mutating_bytes() {
                                    status_badge(ui, "MUTATING", ThemeTokens::STATUS_WARNING);
                                } else if rec.signature_name.is_none() {
                                    status_badge(ui, "UNKNOWN", ThemeTokens::ACCENT_PRIMARY);
                                } else {
                                    status_badge(ui, "STATIC", ThemeTokens::TEXT_MUTED);
                                }
                            });

                            // 2. BSSID / SSID
                            let ssid = state
                                .analyzer
                                .catalog
                                .get(&rec.key.bssid)
                                .map(|m| m.ssid.as_str())
                                .unwrap_or("—");
                            cols[1].vertical(|ui| {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(&bssid_str)
                                            .monospace()
                                            .size(11.5)
                                            .color(ThemeTokens::TEXT_PRIMARY),
                                    );
                                    if compact_copy_button(ui, "Copy BSSID to clipboard") {
                                        copy_action = Some(("BSSID", bssid_str.clone()));
                                    }
                                });
                                ui.label(
                                    RichText::new(ssid)
                                        .monospace()
                                        .size(11.0)
                                        .color(ThemeTokens::TEXT_SECONDARY),
                                );
                            });

                            // 3. OUI & Vendor
                            cols[2].vertical(|ui| {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(&oui_hex)
                                            .monospace()
                                            .size(11.5)
                                            .color(ThemeTokens::TEXT_PRIMARY),
                                    );
                                    if compact_copy_button(ui, "Copy OUI prefix to clipboard") {
                                        copy_action = Some(("OUI", oui_hex.clone()));
                                    }
                                });
                                ui.label(
                                    RichText::new(&rec.vendor_name)
                                        .monospace()
                                        .size(11.0)
                                        .color(ThemeTokens::TEXT_SECONDARY),
                                );
                            });

                            // 4. Signature & Type
                            cols[3].label(
                                RichText::new(format!(
                                    "{} · {}\n{}",
                                    rec.key.vendor_type_label(),
                                    rec.signature_name.as_deref().unwrap_or("Unknown Vendor IE"),
                                    rec.category
                                ))
                                .monospace()
                                .size(11.0)
                                .color(ThemeTokens::TEXT_SECONDARY),
                            );

                            // 5. Seen & Length
                            cols[4].label(
                                RichText::new(format!(
                                    "{}x  ({}..={} B)",
                                    rec.seen_count, rec.min_len, rec.max_len
                                ))
                                .monospace()
                                .size(11.5)
                                .color(ThemeTokens::TEXT_PRIMARY),
                            );

                            // 6. Shannon Entropy
                            cols[5].label(
                                RichText::new(format!("{:.2} b/B", rec.entropy_bits))
                                    .monospace()
                                    .size(11.5)
                                    .color(if rec.entropy_bits > 6.5 {
                                        ThemeTokens::STATUS_WARNING
                                    } else {
                                        ThemeTokens::TEXT_SECONDARY
                                    }),
                            );

                            // 7. Summary / ASCII
                            let summary = if !rec.ascii_strings.is_empty() {
                                format!("ASCII: {}", rec.ascii_strings.join(", "))
                            } else if rec.has_mutating_bytes() {
                                format!("Mutating offsets: {:?}", rec.mutating_offsets())
                            } else if !rec.fields.is_empty() {
                                rec.fields
                                    .iter()
                                    .take(2)
                                    .map(|f| format!("{}={}", f.name, f.value))
                                    .collect::<Vec<_>>()
                                    .join(" | ")
                            } else {
                                "Static byte payload".into()
                            };
                            cols[6].label(
                                RichText::new(summary)
                                    .monospace()
                                    .size(11.0)
                                    .color(ThemeTokens::TEXT_PRIMARY),
                            );
                        });
                    })
                    .response
                    .interact(Sense::click());

                let vendor_name_copy = rec.vendor_name.clone();
                resp.context_menu(|ui| {
                    if ui.button("Copy BSSID").clicked() {
                        copy_action = Some(("BSSID", bssid_str.clone()));
                        ui.close_menu();
                    }
                    if ui.button("Copy OUI").clicked() {
                        copy_action = Some(("OUI", oui_hex.clone()));
                        ui.close_menu();
                    }
                    if ui.button("Copy Vendor Name").clicked() {
                        copy_action = Some(("Vendor", vendor_name_copy.clone()));
                        ui.close_menu();
                    }
                });

                if resp.clicked() {
                    selected_vendor_click = Some(key);
                }
            }
        });
    if let Some((label, value)) = copy_action {
        copy_text_with_notice(ui.ctx(), &mut state.status_notice, label, &value);
    }
    if let Some(key) = selected_vendor_click {
        state.select_entity(SelectedEntity::VendorIe(key), true);
    }
}
