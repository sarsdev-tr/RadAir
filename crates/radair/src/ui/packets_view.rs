// SPDX-License-Identifier: GPL-3.0-or-later
//! View Tab 4: Virtualized Raw Frames Table + Wireshark-style Colorized Hex & ASCII Dissector.

use egui::{CornerRadius, Margin, RichText, Sense, Stroke, Ui};
use wifi_core::{FrameKind, FrameSubtype, ParsedFrame, parse_80211_frame};

use crate::state::{RadAirState, SelectedEntity};
use crate::theme::ThemeTokens;
use crate::ui::help_text::MetricHelpKey;
use crate::ui::widgets::{
    compact_button, compact_copy_button, copy_text_with_notice, explain_banner, industrial_button,
    status_dot_label, weighted_row,
};

const PKT_COL_WEIGHTS: [f32; 9] = [0.45, 0.75, 0.95, 1.15, 2.35, 1.05, 0.65, 1.35, 0.45];

pub fn show(ui: &mut Ui, state: &mut RadAirState) {
    explain_banner(ui, state.config.explain_mode, MetricHelpKey::ViewPackets);
    let total_raw = state.raw_packets.len();
    let visible_count = state.cached_packet_indices.len();

    // 1. Summary & Region Color Legend Strip
    ui.horizontal_wrapped(|ui| {
        ui.label(
            RichText::new(format!(
                "{visible_count} / {total_raw} raw frames (Active filter & time window)"
            ))
            .monospace()
            .size(12.0)
            .color(ThemeTokens::TEXT_SECONDARY),
        );
        ui.separator();
        status_dot_label(ui, "Radiotap", ThemeTokens::ACCENT_PRIMARY)
            .on_hover_text("Radiotap PHY metadata header bytes");
        status_dot_label(ui, "802.11 MAC", ThemeTokens::TREEMAP_MGMT)
            .on_hover_text("IEEE 802.11 MAC header bytes");
        status_dot_label(ui, "Payload / IEs", ThemeTokens::TEXT_PRIMARY)
            .on_hover_text("Management IEs or encrypted/plaintext MSDU body");
        status_dot_label(ui, "4B FCS", ThemeTokens::STATUS_HEALTHY)
            .on_hover_text("4-byte CRC-32 Frame Check Sequence trailer");
    });
    ui.add_space(6.0);

    if state.cached_packet_indices.is_empty() {
        ui.centered_and_justified(|ui| {
            ui.label(
                RichText::new("No raw frames match the current filter or time window.")
                    .size(13.0)
                    .color(ThemeTokens::TEXT_MUTED),
            );
        });
        return;
    }

    // 2. Column Headers (9 proportionally weighted columns)
    egui::Frame::new()
        .fill(ThemeTokens::BG_ELEVATED)
        .stroke(Stroke::new(1.0_f32, ThemeTokens::BORDER_HAIRLINE))
        .corner_radius(CornerRadius::ZERO)
        .inner_margin(Margin::symmetric(8, 5))
        .show(ui, |ui| {
            let titles = [
                "#",
                "Time (s)",
                "Channel",
                "Subtype",
                "TA → BSSID",
                "PHY / Rate",
                "RSSI",
                "Airtime / Len",
                "FCS",
            ];
            weighted_row(ui, 20.0, &PKT_COL_WEIGHTS, |idx, col_ui| {
                if let Some(&title) = titles.get(idx) {
                    pkt_hdr(col_ui, title);
                }
            });
        });

    let has_selection = state.selected_packet_idx.is_some();
    let avail_h = ui.available_height();
    let dissector_h = if has_selection {
        240.0_f32.min((avail_h * 0.45).max(160.0))
    } else {
        0.0
    };
    let table_h = if has_selection {
        (avail_h - dissector_h - 10.0).max(120.0)
    } else {
        avail_h.max(120.0)
    };

    let first_ts = state
        .analyzer
        .store
        .first_ts_us
        .or_else(|| state.raw_packets.front().map(|(t, _)| *t))
        .unwrap_or(0);

    let total_rows = state.cached_packet_indices.len();

    // 3. Virtualized Frame List
    egui::ScrollArea::vertical()
        .id_salt("packets_table_scroll")
        .max_height(table_h)
        .auto_shrink([false, false])
        .show_rows(ui, 28.0, total_rows, |ui, row_range| {
            for vis_idx in row_range {
                let Some(&raw_idx) = state.cached_packet_indices.get(vis_idx) else {
                    continue;
                };
                let Some((ts_us, data)) = state.raw_packets.get(raw_idx) else {
                    continue;
                };
                let prev_ampdu = prev_valid_ampdu_ref(state, raw_idx);
                let parsed = parse_80211_frame(data, *ts_us, prev_ampdu).ok();
                let is_selected = state.selected_packet_idx == Some(raw_idx);

                let row_rect = egui::Rect::from_min_size(
                    ui.cursor().min,
                    egui::vec2(ui.available_width(), 28.0),
                );
                let resp = ui.interact(
                    row_rect,
                    ui.make_persistent_id(("pkt_row", raw_idx)),
                    Sense::click(),
                );
                let fill = if is_selected {
                    ThemeTokens::ACCENT_PRIMARY.gamma_multiply(0.16)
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
                    .inner_margin(Margin::symmetric(8, 3))
                    .show(ui, |ui| {
                        weighted_row(ui, 22.0, &PKT_COL_WEIGHTS, |idx, col_ui| match idx {
                            0 => {
                                col_ui.add(
                                    egui::Label::new(
                                        RichText::new(format!("{}", raw_idx + 1))
                                            .monospace()
                                            .size(11.0)
                                            .color(ThemeTokens::TEXT_SECONDARY),
                                    )
                                    .truncate(),
                                );
                            }
                            1 => {
                                let rel_s = ts_us.saturating_sub(first_ts) as f64 / 1_000_000.0;
                                col_ui.add(
                                    egui::Label::new(
                                        RichText::new(format!("{rel_s:.4}"))
                                            .monospace()
                                            .size(11.0)
                                            .color(ThemeTokens::TEXT_PRIMARY),
                                    )
                                    .truncate(),
                                );
                            }
                            2 => {
                                if let Some(ref f) = parsed {
                                    col_ui.add(
                                        egui::Label::new(
                                            RichText::new(format!(
                                                "CH {} ({})",
                                                f.channel,
                                                f.band.label()
                                            ))
                                            .monospace()
                                            .size(11.0)
                                            .color(ThemeTokens::band_color(f.band)),
                                        )
                                        .truncate(),
                                    );
                                } else {
                                    col_ui.add(
                                        egui::Label::new(
                                            RichText::new("ERR")
                                                .monospace()
                                                .size(11.0)
                                                .color(ThemeTokens::STATUS_CRITICAL),
                                        )
                                        .truncate(),
                                    );
                                }
                            }
                            3 => {
                                if let Some(ref f) = parsed {
                                    let kind_col = match (f.kind, f.retry) {
                                        (_, true) => ThemeTokens::TREEMAP_RETRY,
                                        (FrameKind::Data, false) => ThemeTokens::TREEMAP_DATA,
                                        (FrameKind::Management, false) => ThemeTokens::TREEMAP_MGMT,
                                        (FrameKind::Control, false) => ThemeTokens::TREEMAP_CTRL,
                                    };
                                    let subtype_txt = if f.retry {
                                        format!("{} [R]", f.subtype.label())
                                    } else {
                                        f.subtype.label().to_owned()
                                    };
                                    col_ui
                                        .add(
                                            egui::Label::new(
                                                RichText::new(&subtype_txt)
                                                    .monospace()
                                                    .size(11.0)
                                                    .color(kind_col),
                                            )
                                            .truncate(),
                                        )
                                        .on_hover_text(&subtype_txt);
                                }
                            }
                            4 => {
                                if let Some(ref f) = parsed {
                                    let ta = f
                                        .transmitter
                                        .map(|m| m.to_string())
                                        .unwrap_or_else(|| "—".into());
                                    let bssid = f
                                        .bssid
                                        .map(|m| m.to_string())
                                        .or_else(|| {
                                            (f.kind == FrameKind::Control)
                                                .then_some(f.receiver)
                                                .flatten()
                                                .map(|r| format!("{r} (RA)"))
                                        })
                                        .unwrap_or_else(|| "—".into());
                                    let addr_pair = format!("{ta} → {bssid}");
                                    col_ui
                                        .add(
                                            egui::Label::new(
                                                RichText::new(&addr_pair)
                                                    .monospace()
                                                    .size(10.5)
                                                    .color(ThemeTokens::TEXT_SECONDARY),
                                            )
                                            .truncate(),
                                        )
                                        .on_hover_text(addr_pair);
                                }
                            }
                            5 => {
                                if let Some(ref f) = parsed {
                                    col_ui.add(
                                        egui::Label::new(
                                            RichText::new(format!(
                                                "{} {:.1}M",
                                                f.airtime.phy.short_label(),
                                                f.airtime.rate_kbps as f64 / 1000.0
                                            ))
                                            .monospace()
                                            .size(11.0)
                                            .color(ThemeTokens::TEXT_PRIMARY),
                                        )
                                        .truncate(),
                                    );
                                }
                            }
                            6 => {
                                if let Some(ref f) = parsed {
                                    let rssi_txt = f
                                        .rssi_dbm
                                        .map(|r| format!("{r} dBm"))
                                        .unwrap_or_else(|| "—".into());
                                    col_ui.add(
                                        egui::Label::new(
                                            RichText::new(rssi_txt)
                                                .monospace()
                                                .size(11.0)
                                                .color(ThemeTokens::TEXT_PRIMARY),
                                        )
                                        .truncate(),
                                    );
                                }
                            }
                            7 => {
                                if let Some(ref f) = parsed {
                                    let cached_meta = state.packet_meta_at(raw_idx);
                                    let disp_airtime_us = cached_meta
                                        .map(|m| m.airtime_total_us)
                                        .unwrap_or(f.airtime.total_us);
                                    let sub_tag =
                                        if cached_meta.is_some_and(|m| m.is_ampdu_subframe) {
                                            " [AMPDU]"
                                        } else {
                                            ""
                                        };
                                    let air_txt = format!(
                                        "{} us{sub_tag} / {} B",
                                        disp_airtime_us,
                                        data.len()
                                    );
                                    col_ui
                                        .add(
                                            egui::Label::new(
                                                RichText::new(&air_txt)
                                                    .monospace()
                                                    .size(11.0)
                                                    .color(ThemeTokens::TEXT_PRIMARY),
                                            )
                                            .truncate(),
                                        )
                                        .on_hover_text(&air_txt);
                                }
                            }
                            8 => {
                                if let Some(ref f) = parsed {
                                    let (fcs_txt, fcs_col) = if f.bad_fcs {
                                        ("BAD", ThemeTokens::STATUS_CRITICAL)
                                    } else {
                                        ("OK", ThemeTokens::STATUS_HEALTHY)
                                    };
                                    col_ui.add(
                                        egui::Label::new(
                                            RichText::new(fcs_txt)
                                                .monospace()
                                                .size(11.0)
                                                .strong()
                                                .color(fcs_col),
                                        )
                                        .truncate(),
                                    );
                                }
                            }
                            _ => {}
                        });
                    });

                if resp.clicked() {
                    state.selected_packet_idx = Some(raw_idx);
                }
            }
        });

    if has_selection {
        ui.add_space(6.0);
        // 4. Bottom Wire-Level Hex + ASCII Dissector Panel
        show_hex_dissector(ui, state, first_ts, dissector_h);
    }
}

fn pkt_hdr(ui: &mut Ui, text: &str) {
    ui.add(
        egui::Label::new(
            RichText::new(text)
                .size(11.0)
                .strong()
                .color(ThemeTokens::TEXT_SECONDARY),
        )
        .truncate(),
    );
}

fn prev_valid_ampdu_ref(state: &RadAirState, raw_idx: usize) -> Option<u32> {
    raw_idx
        .checked_sub(1)
        .and_then(|prev_idx| state.packet_meta_at(prev_idx))
        .filter(|meta| !meta.bad_fcs)
        .and_then(|meta| meta.ampdu_ref)
}

fn show_hex_dissector(ui: &mut Ui, state: &mut RadAirState, first_ts: u64, panel_h: f32) {
    let Some(raw_idx) = state.selected_packet_idx else {
        return;
    };
    let prev_ampdu = prev_valid_ampdu_ref(state, raw_idx);
    let Some((ts_us, data)) = state.raw_packets.get(raw_idx) else {
        return;
    };
    let data = data.clone();
    let ts_us = *ts_us;
    let parsed = parse_80211_frame(&data, ts_us, prev_ampdu).ok();

    egui::Frame::new()
        .fill(ThemeTokens::BG_INPUT)
        .stroke(Stroke::new(1.0_f32, ThemeTokens::BORDER_STRONG))
        .corner_radius(CornerRadius::ZERO)
        .inner_margin(Margin::same(8))
        .show(ui, |ui| {
            ui.set_min_height((panel_h - 16.0).max(120.0));
            ui.horizontal_wrapped(|ui| {
                let rel_s = ts_us.saturating_sub(first_ts) as f64 / 1_000_000.0;
                ui.label(
                    RichText::new(format!(
                        "Frame #{}  ·  +{rel_s:.6}s  ·  {} bytes",
                        raw_idx + 1,
                        data.len(),
                    ))
                    .monospace()
                    .strong()
                    .size(12.0)
                    .color(ThemeTokens::ACCENT_PRIMARY),
                );

                if let Some(ref f) = parsed {
                    let mut flags = Vec::new();
                    if f.retry {
                        flags.push("Retry");
                    }
                    if f.protected {
                        flags.push("Protected");
                    }
                    if f.to_ds {
                        flags.push("ToDS");
                    }
                    if f.from_ds {
                        flags.push("FromDS");
                    }
                    if f.bad_fcs {
                        flags.push("BadFCS");
                    }
                    let flag_str = if flags.is_empty() {
                        "—".to_owned()
                    } else {
                        flags.join("|")
                    };
                    let seq_str = f
                        .sequence_number
                        .map(|s| format!("Seq {s}"))
                        .unwrap_or_else(|| "NoSeq".into());
                    ui.label(
                        RichText::new(format!(
                            "·  CH {} ({})  ·  {} ({})  ·  {}  ·  {}  ·  Airtime {} us ({}+{} us)",
                            f.channel,
                            f.band.label(),
                            f.subtype.label(),
                            f.kind.label(),
                            seq_str,
                            flag_str,
                            f.airtime.total_us,
                            f.airtime.preamble_us,
                            f.airtime.payload_us,
                        ))
                        .monospace()
                        .size(11.5)
                        .color(ThemeTokens::TEXT_SECONDARY),
                    );
                }

                let bssid_opt = parsed.as_ref().and_then(|f| f.bssid);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if compact_button(ui, "×", false)
                        .on_hover_text("Close frame dissector")
                        .clicked()
                    {
                        state.selected_packet_idx = None;
                    }
                    if let Some(bssid) = bssid_opt {
                        let bssid_str = bssid.to_string();
                        if industrial_button(ui, "Inspect BSSID", false).clicked() {
                            state.select_entity(SelectedEntity::Bssid(bssid), true);
                        }
                        if industrial_button(ui, "Copy BSSID", false)
                            .on_hover_text("Copy frame BSSID to clipboard")
                            .clicked()
                        {
                            copy_text_with_notice(
                                ui.ctx(),
                                &mut state.status_notice,
                                "BSSID",
                                &bssid_str,
                            );
                        }
                    }
                    if industrial_button(ui, "Copy Hex", false)
                        .on_hover_text("Copy raw frame hex dump to clipboard")
                        .clicked()
                    {
                        let hex_dump = format_hex_bytes(&data);
                        copy_text_with_notice(
                            ui.ctx(),
                            &mut state.status_notice,
                            "frame hex",
                            &hex_dump,
                        );
                    }
                });
            });

            if let Some(ref f) = parsed {
                let mut mgmt_notes = Vec::new();
                if let Some(code) = f.reason_code {
                    mgmt_notes.push(format!(
                        "Reason {code}: {}",
                        wifi_core::ieee80211_reason_label(code)
                    ));
                }
                if let Some(code) = f.status_code {
                    mgmt_notes.push(format!(
                        "Status {code}: {}",
                        wifi_core::ieee80211_status_label(code)
                    ));
                }
                if let (Some(cat), Some(code)) = (f.action_category, f.action_code) {
                    mgmt_notes.push(format!(
                        "Action ({cat}/{code}): {}",
                        wifi_core::ieee80211_action_label(cat, code)
                    ));
                }
                if let Some(bi) = f.beacon_interval_tu {
                    mgmt_notes.push(format!("BeaconInt={bi} TU"));
                }
                if let Some(tsf) = f.beacon_tsf_us {
                    mgmt_notes.push(format!("TSF={tsf} us"));
                }
                if !mgmt_notes.is_empty() {
                    ui.label(
                        RichText::new(mgmt_notes.join("  ·  "))
                            .monospace()
                            .size(11.0)
                            .color(ThemeTokens::ACCENT_PRIMARY),
                    );
                }
            }

            ui.separator();

            let needs_decrypt = parsed
                .as_ref()
                .is_some_and(|f| f.protected && f.kind == FrameKind::Data);
            let decrypted_payload = if needs_decrypt {
                state.cached_decrypted_packet(raw_idx, &data).cloned()
            } else {
                None
            };

            if let Some((ref pt_bytes, ref pt_summary, cipher_label)) = decrypted_payload {
                ui.horizontal_wrapped(|ui| {
                    status_dot_label(
                        ui,
                        &format!("Decrypted ({cipher_label})"),
                        ThemeTokens::STATUS_HEALTHY,
                    );
                    ui.label(
                        RichText::new(pt_summary)
                            .monospace()
                            .size(11.5)
                            .color(ThemeTokens::TEXT_PRIMARY),
                    );
                    if compact_copy_button(ui, "Copy decrypted plaintext hex to clipboard") {
                        let pt_hex = format_hex_bytes(pt_bytes);
                        copy_text_with_notice(
                            ui.ctx(),
                            &mut state.status_notice,
                            "decrypted hex",
                            &pt_hex,
                        );
                    }
                });
                let preview_len = pt_bytes.len().min(96);
                let hex_preview: Vec<String> = pt_bytes[..preview_len]
                    .iter()
                    .map(|b| format!("{b:02X}"))
                    .collect();
                let ascii_preview: String = pt_bytes[..preview_len]
                    .iter()
                    .map(|&b| {
                        if b.is_ascii_graphic() || b == b' ' {
                            b as char
                        } else {
                            '.'
                        }
                    })
                    .collect();
                ui.label(
                    RichText::new(format!("{}  |  {}", hex_preview.join(" "), ascii_preview))
                        .monospace()
                        .size(11.0)
                        .color(ThemeTokens::STATUS_HEALTHY),
                );
                ui.separator();
            }

            let (rt_len, mac_hdr_end, fcs_start, bad_fcs) = if let Some(ref f) = parsed {
                let rt = f.radiotap.header_len.min(data.len());
                let fcs = if f.has_fcs_at_end && data.len() >= rt + 14 {
                    data.len() - 4
                } else {
                    data.len()
                };
                let mac_len = compute_mac_header_len(f, &data[rt..fcs]);
                let mac_end = (rt + mac_len).min(fcs);
                (rt, mac_end, fcs, f.bad_fcs)
            } else {
                (0, 0, data.len(), false)
            };

            let row_count = data.len().div_ceil(16).max(1);
            egui::ScrollArea::both()
                .id_salt(("packet_hex_scroll", raw_idx))
                .auto_shrink([false, false])
                .show_rows(ui, 18.0, row_count, |ui, row_range| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    for row_idx in row_range {
                        let chunk_start = row_idx * 16;
                        if chunk_start >= data.len() {
                            break;
                        }
                        let end = (chunk_start + 16).min(data.len());
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format!("{chunk_start:04X}:"))
                                    .monospace()
                                    .size(11.5)
                                    .color(ThemeTokens::TEXT_MUTED),
                            );

                            for i in 0..16 {
                                if i == 8 {
                                    ui.add_space(6.0);
                                }
                                let abs = chunk_start + i;
                                if abs < end {
                                    let b = data[abs];
                                    let (col, region) =
                                        byte_region(abs, rt_len, mac_hdr_end, fcs_start, bad_fcs);
                                    ui.label(
                                        RichText::new(format!("{b:02X}"))
                                            .monospace()
                                            .size(11.5)
                                            .color(col),
                                    )
                                    .on_hover_text(format!(
                                        "Offset 0x{abs:04X} ({abs}) = 0x{b:02X} ({b})\n{region}"
                                    ));
                                } else {
                                    ui.label(
                                        RichText::new("  ")
                                            .monospace()
                                            .size(11.5)
                                            .color(ThemeTokens::TEXT_MUTED),
                                    );
                                }
                            }

                            ui.add_space(8.0);
                            let mut ascii = String::with_capacity(end - chunk_start + 4);
                            ascii.push('|');
                            ascii.push(' ');
                            for &b in &data[chunk_start..end] {
                                ascii.push(if b.is_ascii_graphic() || b == b' ' {
                                    b as char
                                } else {
                                    '.'
                                });
                            }
                            ascii.push(' ');
                            ascii.push('|');
                            ui.label(
                                RichText::new(ascii)
                                    .monospace()
                                    .size(11.5)
                                    .color(ThemeTokens::TEXT_SECONDARY),
                            );
                        });
                    }
                });
        });
}

fn compute_mac_header_len(f: &ParsedFrame, mpdu: &[u8]) -> usize {
    let order_bit = mpdu.len() >= 2 && (u16::from_le_bytes([mpdu[0], mpdu[1]]) & 0x8000) != 0;
    let base_len = match f.kind {
        FrameKind::Control => match f.subtype {
            FrameSubtype::Ack | FrameSubtype::Cts => 10,
            _ => 16,
        },
        FrameKind::Management => {
            if order_bit {
                28 // 24B + 4B +HTC
            } else {
                24
            }
        }
        FrameKind::Data => {
            let mut len = 24;
            if f.to_ds && f.from_ds {
                len += 6; // Address 4
            }
            if matches!(f.subtype, FrameSubtype::QosData | FrameSubtype::QosNull) {
                len += 2; // QoS Control
                if order_bit {
                    len += 4; // +HTC
                }
            }
            len
        }
    };
    if f.radiotap.has_datapad
        && matches!(f.kind, FrameKind::Management | FrameKind::Data)
        && !matches!(f.subtype, FrameSubtype::NullData | FrameSubtype::QosNull)
    {
        let pad = (4 - (base_len % 4)) % 4;
        if mpdu.len() >= base_len + pad {
            return base_len + pad;
        }
    }
    base_len
}

fn byte_region(
    offset: usize,
    rt_len: usize,
    mac_hdr_end: usize,
    fcs_start: usize,
    bad_fcs: bool,
) -> (egui::Color32, &'static str) {
    if offset < rt_len {
        (ThemeTokens::ACCENT_PRIMARY, "Radiotap Header")
    } else if offset < mac_hdr_end {
        (ThemeTokens::TREEMAP_MGMT, "802.11 MAC Header")
    } else if offset < fcs_start {
        (ThemeTokens::TEXT_PRIMARY, "Frame Body / IEs")
    } else {
        (
            if bad_fcs {
                ThemeTokens::STATUS_CRITICAL
            } else {
                ThemeTokens::STATUS_HEALTHY
            },
            "4-byte FCS (CRC-32)",
        )
    }
}

fn format_hex_bytes(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}
