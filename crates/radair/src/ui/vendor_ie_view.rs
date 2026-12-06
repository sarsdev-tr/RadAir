// SPDX-License-Identifier: GPL-3.0-or-later
//! View Tab 3: `0xDD` Vendor-IE Detective Matrix showing OUI, Entropy, and Byte-Mutation state.

use egui::{CornerRadius, Margin, RichText, Sense, Stroke, Ui};

use crate::state::{RadAirState, SelectedEntity};
use crate::theme::ThemeTokens;
use crate::ui::help_text::{MetricHelpKey, help_text};
use crate::ui::widgets::{
    compact_copy_button, copy_text_with_notice, explain_banner, industrial_button,
    status_dot_label, weighted_row,
};

const VENDOR_COL_WEIGHTS: [f32; 7] = [0.85, 1.50, 1.35, 1.45, 0.90, 0.70, 1.65];

pub fn show(ui: &mut Ui, state: &mut RadAirState) {
    explain_banner(ui, state.config.explain_mode, MetricHelpKey::ViewVendorIe);
    state.ensure_vendor_ie_keys_cache();
    let (keys_len, mutating_cnt) = state
        .cached_vendor_ie_keys
        .as_ref()
        .map_or((0, 0), |c| (c.keys.len(), c.mutating_count));

    ui.horizontal(|ui| {
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if keys_len > 0
                && industrial_button(ui, "Export JSONL", false)
                    .on_hover_text("Export tracked 0xDD Vendor-IE streams as JSON Lines")
                    .clicked()
            {
                state.export_vendor_ie_dialog(true);
            }
            if keys_len > 0
                && industrial_button(ui, "Export CSV", false)
                    .on_hover_text("Export tracked 0xDD Vendor-IE streams as RFC 4180 CSV")
                    .clicked()
            {
                state.export_vendor_ie_dialog(false);
            }
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(format!(
                            "{} unique (BSSID, OUI, Type) streams  ·  {} mutating payloads",
                            keys_len, mutating_cnt
                        ))
                        .monospace()
                        .size(12.0)
                        .color(ThemeTokens::TEXT_SECONDARY),
                    )
                    .truncate(),
                )
                .on_hover_text(
                    "Tracks byte-level differences across 0xDD Vendor-IE payloads for each (BSSID, OUI, Type) stream. \
                     Shannon Entropy (0.0-8.0 bits/byte) flags encrypted or random telemetry (>6.5 b/B).",
                );
            });
        });
    });
    ui.add_space(6.0);

    egui::Frame::new()
        .fill(ThemeTokens::BG_ELEVATED)
        .stroke(Stroke::new(1.0_f32, ThemeTokens::BORDER_HAIRLINE))
        .corner_radius(CornerRadius::ZERO)
        .inner_margin(Margin::symmetric(8, 5))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            weighted_row(ui, 20.0, &VENDOR_COL_WEIGHTS, |idx, col_ui| match idx {
                0 => {
                    col_ui
                        .add(
                            egui::Label::new(
                                RichText::new("Mutation")
                                    .size(11.0)
                                    .strong()
                                    .color(ThemeTokens::TEXT_SECONDARY),
                            )
                            .truncate(),
                        )
                        .on_hover_text(help_text(MetricHelpKey::VendorIeMutation));
                }
                1 => {
                    col_ui.add(
                        egui::Label::new(
                            RichText::new("BSSID / SSID")
                                .size(11.0)
                                .strong()
                                .color(ThemeTokens::TEXT_SECONDARY),
                        )
                        .truncate(),
                    );
                }
                2 => {
                    col_ui.add(
                        egui::Label::new(
                            RichText::new("OUI & Vendor")
                                .size(11.0)
                                .strong()
                                .color(ThemeTokens::TEXT_SECONDARY),
                        )
                        .truncate(),
                    );
                }
                3 => {
                    col_ui.add(
                        egui::Label::new(
                            RichText::new("Signature / Type")
                                .size(11.0)
                                .strong()
                                .color(ThemeTokens::TEXT_SECONDARY),
                        )
                        .truncate(),
                    );
                }
                4 => {
                    col_ui.add(
                        egui::Label::new(
                            RichText::new("Seen / Length")
                                .size(11.0)
                                .strong()
                                .color(ThemeTokens::TEXT_SECONDARY),
                        )
                        .truncate(),
                    );
                }
                5 => {
                    col_ui
                        .add(
                            egui::Label::new(
                                RichText::new("Entropy")
                                    .size(11.0)
                                    .strong()
                                    .color(ThemeTokens::TEXT_SECONDARY),
                            )
                            .truncate(),
                        )
                        .on_hover_text(help_text(MetricHelpKey::VendorIeEntropy));
                }
                6 => {
                    col_ui.add(
                        egui::Label::new(
                            RichText::new("Summary / ASCII")
                                .size(11.0)
                                .strong()
                                .color(ThemeTokens::TEXT_SECONDARY),
                        )
                        .truncate(),
                    );
                }
                _ => {}
            });
        });

    let keys: &[wifi_core::VendorIeKey] = state
        .cached_vendor_ie_keys
        .as_ref()
        .map_or(&[], |c| c.keys.as_slice());
    let vendor_tracker = &state.analyzer.vendor_tracker;
    let selected_entity = &state.selected;
    let mut selected_vendor_click: Option<wifi_core::VendorIeKey> = None;
    let mut copy_action: Option<(&'static str, String)> = None;
    egui::ScrollArea::vertical()
        .id_salt("vendor_ie_scroll")
        .auto_shrink([false, false])
        .show_rows(ui, 46.0, keys.len(), |ui, row_range| {
            for vis_idx in row_range {
                let Some(&key) = keys.get(vis_idx) else {
                    continue;
                };
                let Some(rec) = vendor_tracker.get(&key) else {
                    continue;
                };
                let bssid_str = rec.key.bssid.to_string();
                let oui_hex = format!(
                    "{:02X}:{:02X}:{:02X}",
                    rec.key.oui[0], rec.key.oui[1], rec.key.oui[2]
                );
                let is_selected =
                    matches!(*selected_entity, SelectedEntity::VendorIe(k) if k == key);
                let row_rect = egui::Rect::from_min_size(
                    ui.cursor().min,
                    egui::vec2(ui.available_width(), 46.0),
                );
                let resp = ui.interact(
                    row_rect,
                    ui.make_persistent_id(("vendor_ie_row", key)),
                    Sense::click(),
                );
                let fill = if is_selected {
                    ThemeTokens::ACCENT_PRIMARY.gamma_multiply(0.14)
                } else if resp.hovered() {
                    ThemeTokens::BG_HOVER
                } else {
                    ThemeTokens::BG_PANEL
                };
                let border = if is_selected {
                    ThemeTokens::BORDER_FOCUS
                } else {
                    ThemeTokens::BORDER_HAIRLINE
                };

                egui::Frame::new()
                    .fill(fill)
                    .stroke(Stroke::new(1.0_f32, border))
                    .corner_radius(CornerRadius::ZERO)
                    .inner_margin(Margin::symmetric(8, 4))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        weighted_row(ui, 38.0, &VENDOR_COL_WEIGHTS, |idx, col_ui| match idx {
                            0 => {
                                if rec.has_mutating_bytes() {
                                    status_dot_label(
                                        col_ui,
                                        "Mutating",
                                        ThemeTokens::STATUS_WARNING,
                                    )
                                    .on_hover_text("Payload bytes change across frames");
                                } else if rec.signature_name.is_none() {
                                    status_dot_label(
                                        col_ui,
                                        "Unknown",
                                        ThemeTokens::ACCENT_PRIMARY,
                                    )
                                    .on_hover_text("Unrecognized Vendor-IE signature");
                                } else {
                                    status_dot_label(col_ui, "Static", ThemeTokens::TEXT_MUTED)
                                        .on_hover_text("Identical bytes observed across frames");
                                }
                            }
                            1 => {
                                let ssid = state
                                    .analyzer
                                    .catalog
                                    .get(&rec.key.bssid)
                                    .map(|m| m.ssid.as_str())
                                    .unwrap_or("—");
                                col_ui.vertical(|ui| {
                                    ui.spacing_mut().interact_size.y = 15.0;
                                    ui.spacing_mut().item_spacing.y = 1.0;
                                    ui.horizontal(|ui| {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(&bssid_str)
                                                    .monospace()
                                                    .size(11.5)
                                                    .color(ThemeTokens::TEXT_PRIMARY),
                                            )
                                            .truncate(),
                                        )
                                        .on_hover_text(&bssid_str);
                                        if compact_copy_button(ui, "Copy BSSID to clipboard") {
                                            copy_action = Some(("BSSID", bssid_str.clone()));
                                        }
                                    });
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(ssid)
                                                .monospace()
                                                .size(11.0)
                                                .color(ThemeTokens::TEXT_SECONDARY),
                                        )
                                        .truncate(),
                                    )
                                    .on_hover_text(ssid);
                                });
                            }
                            2 => {
                                col_ui.vertical(|ui| {
                                    ui.spacing_mut().interact_size.y = 15.0;
                                    ui.spacing_mut().item_spacing.y = 1.0;
                                    ui.horizontal(|ui| {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(&oui_hex)
                                                    .monospace()
                                                    .size(11.5)
                                                    .color(ThemeTokens::TEXT_PRIMARY),
                                            )
                                            .truncate(),
                                        );
                                        if compact_copy_button(ui, "Copy OUI prefix to clipboard") {
                                            copy_action = Some(("OUI", oui_hex.clone()));
                                        }
                                    });
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&rec.vendor_name)
                                                .monospace()
                                                .size(11.0)
                                                .color(ThemeTokens::TEXT_SECONDARY),
                                        )
                                        .truncate(),
                                    )
                                    .on_hover_text(&rec.vendor_name);
                                });
                            }
                            3 => {
                                let sig_line = format!(
                                    "{} · {}",
                                    rec.key.vendor_type_label(),
                                    rec.signature_name.as_deref().unwrap_or("Unknown Vendor IE"),
                                );
                                col_ui.vertical(|ui| {
                                    ui.spacing_mut().interact_size.y = 15.0;
                                    ui.spacing_mut().item_spacing.y = 1.0;
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&sig_line)
                                                .monospace()
                                                .size(11.0)
                                                .color(ThemeTokens::TEXT_PRIMARY),
                                        )
                                        .truncate(),
                                    )
                                    .on_hover_text(&sig_line);
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&rec.category)
                                                .monospace()
                                                .size(10.5)
                                                .color(ThemeTokens::TEXT_SECONDARY),
                                        )
                                        .truncate(),
                                    );
                                });
                            }
                            4 => {
                                let len_text = format!(
                                    "{}x  ({}..={} B)",
                                    rec.seen_count, rec.min_len, rec.max_len
                                );
                                col_ui
                                    .add(
                                        egui::Label::new(
                                            RichText::new(&len_text)
                                                .monospace()
                                                .size(11.5)
                                                .color(ThemeTokens::TEXT_PRIMARY),
                                        )
                                        .truncate(),
                                    )
                                    .on_hover_text(&len_text);
                            }
                            5 => {
                                let ent_text = format!("{:.2} b/B", rec.entropy_bits);
                                col_ui.add(
                                    egui::Label::new(
                                        RichText::new(ent_text).monospace().size(11.5).color(
                                            if rec.entropy_bits > 6.5 {
                                                ThemeTokens::STATUS_WARNING
                                            } else {
                                                ThemeTokens::TEXT_SECONDARY
                                            },
                                        ),
                                    )
                                    .truncate(),
                                );
                            }
                            6 => {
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
                                col_ui
                                    .add(
                                        egui::Label::new(
                                            RichText::new(&summary)
                                                .monospace()
                                                .size(11.0)
                                                .color(ThemeTokens::TEXT_PRIMARY),
                                        )
                                        .truncate(),
                                    )
                                    .on_hover_text(&summary);
                            }
                            _ => {}
                        });
                    });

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
