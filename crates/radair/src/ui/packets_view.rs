// SPDX-License-Identifier: GPL-3.0-or-later
//! View Tab 4: Virtualized Raw Frames Table + Wireshark-style Colorized Hex & ASCII Dissector.

use std::sync::Arc;

use egui::{CornerRadius, Margin, RichText, Sense, Stroke, Ui};
use wifi_core::{Band, FcsFilterMode, FrameKind, FrameSubtype, ParsedFrame, parse_80211_frame};

use crate::state::{RadAirState, SelectedEntity};
use crate::theme::ThemeTokens;
use crate::ui::help_text::MetricHelpKey;
use crate::ui::widgets::{
    compact_button, copy_text_with_notice, explain_banner, hover_copy_icon_button,
    industrial_button, status_dot_label, weighted_row,
};

const PKT_COL_WEIGHTS: [f32; 9] = [0.45, 0.75, 0.95, 1.15, 2.35, 1.05, 0.65, 1.35, 0.45];

pub fn show(ui: &mut Ui, state: &mut RadAirState) {
    state.ensure_packet_indices();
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
        status_dot_label(ui, "4B FCS", ThemeTokens::ACCENT_FCS)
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

    // 2. Column Headers (9 proportionally weighted columns, borderless tonal strip)
    let pkt_hdr_resp = egui::Frame::new()
        .fill(ThemeTokens::BG_CANVAS)
        .stroke(Stroke::NONE)
        .corner_radius(CornerRadius::ZERO)
        .inner_margin(Margin::symmetric(8, 5))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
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
        })
        .response;
    ui.painter().hline(
        pkt_hdr_resp.rect.x_range(),
        pkt_hdr_resp.rect.bottom(),
        Stroke::new(1.0_f32, ThemeTokens::BORDER_HAIRLINE),
    );

    if state
        .selected_packet_idx
        .is_some_and(|i| i >= state.raw_packets.len())
    {
        state.selected_packet_idx = None;
    }
    let has_selection = state.selected_packet_idx.is_some();
    let avail_h = ui.available_height();
    let min_dissector_h = (avail_h * 0.45).min(160.0);
    let max_dissector_h = (avail_h * 0.65).max(min_dissector_h);
    let dissector_h_id = egui::Id::new("packets_dissector_h");
    let dissector_h = if has_selection {
        ui.data(|d| d.get_temp::<f32>(dissector_h_id))
            .unwrap_or_else(|| 270.0_f32.min(max_dissector_h))
            .clamp(min_dissector_h, max_dissector_h)
    } else {
        0.0
    };
    let table_h = if has_selection {
        (avail_h - dissector_h - 23.0).max(80.0)
    } else {
        avail_h.max(100.0)
    };

    let first_ts = state
        .analyzer
        .store
        .first_ts_us
        .or_else(|| state.raw_packets.front().map(|(t, _, _)| *t))
        .unwrap_or(0);

    let total_rows = state.cached_packet_indices.len();

    enum FrameRowAction {
        SetFilter(String),
        InspectBssid(wifi_core::MacAddr),
        Copy(&'static str, String),
    }
    let mut pending_action: Option<FrameRowAction> = None;
    let mut pending_selection: Option<usize> = None;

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
                let Some((ts_us, data, _)) = state.raw_packets.get(raw_idx) else {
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
                resp.context_menu(|ui| {
                    if let Some(ref f) = parsed {
                        if let Some(bssid) = f.bssid {
                            if ui.button(format!("Filter: BSSID {bssid}")).clicked() {
                                pending_action =
                                    Some(FrameRowAction::SetFilter(format!("bssid:{bssid}")));
                                ui.close_menu();
                            }
                            if ui.button(format!("Filter: Exclude {bssid}")).clicked() {
                                pending_action =
                                    Some(FrameRowAction::SetFilter(format!("!bssid:{bssid}")));
                                ui.close_menu();
                            }
                            if ui.button("Inspect BSSID").clicked() {
                                pending_action = Some(FrameRowAction::InspectBssid(bssid));
                                ui.close_menu();
                            }
                        }
                        let band_tok = match f.band {
                            Band::Band24Ghz => Some("2.4"),
                            Band::Band5Ghz => Some("5"),
                            Band::Band6Ghz => Some("6"),
                            Band::Unknown => None,
                        };
                        if ui
                            .button(format!("Filter: CH {} ({})", f.channel, f.band.label()))
                            .clicked()
                        {
                            let expr = match band_tok {
                                Some(bt) => format!("band:{bt} ch:{}", f.channel),
                                None => format!("ch:{}", f.channel),
                            };
                            pending_action = Some(FrameRowAction::SetFilter(expr));
                            ui.close_menu();
                        }
                        let sub_lbl = f.subtype.label();
                        let sub_token = if sub_lbl.contains(' ') {
                            format!("subtype:\"{}\"", sub_lbl.to_ascii_lowercase())
                        } else {
                            format!("subtype:{}", sub_lbl.to_ascii_lowercase())
                        };
                        if ui.button(format!("Filter: {sub_lbl}")).clicked() {
                            pending_action = Some(FrameRowAction::SetFilter(sub_token));
                            ui.close_menu();
                        }
                        ui.separator();
                        if let Some(bssid) = f.bssid
                            && ui.button("Copy BSSID").clicked()
                        {
                            pending_action = Some(FrameRowAction::Copy("BSSID", bssid.to_string()));
                            ui.close_menu();
                        }
                        if let Some(ta) = f.transmitter
                            && ui.button("Copy TA").clicked()
                        {
                            pending_action = Some(FrameRowAction::Copy("TA", ta.to_string()));
                            ui.close_menu();
                        }
                    }
                    if ui.button("Copy Hex").clicked() {
                        pending_action =
                            Some(FrameRowAction::Copy("frame hex", format_hex_bytes(data)));
                        ui.close_menu();
                    }
                });

                let ctx_open = resp.context_menu_opened();
                let is_active_row = is_selected || ctx_open;
                let fill = if is_active_row {
                    ThemeTokens::ACCENT_PRIMARY.gamma_multiply(0.16)
                } else if resp.hovered() {
                    ThemeTokens::BG_HOVER
                } else if let Some(ref f) = parsed {
                    if f.bad_fcs
                        || matches!(f.subtype, FrameSubtype::Deauth | FrameSubtype::Disassoc)
                    {
                        ThemeTokens::STATUS_CRITICAL.gamma_multiply(0.11)
                    } else if f.retry {
                        ThemeTokens::STATUS_WARNING.gamma_multiply(0.09)
                    } else if vis_idx % 2 == 1 {
                        ThemeTokens::BG_PANEL
                    } else {
                        ThemeTokens::BG_CANVAS
                    }
                } else if vis_idx % 2 == 1 {
                    ThemeTokens::BG_PANEL
                } else {
                    ThemeTokens::BG_CANVAS
                };

                let row_frame = egui::Frame::new()
                    .fill(fill)
                    .stroke(Stroke::NONE)
                    .corner_radius(CornerRadius::ZERO)
                    .inner_margin(Margin::symmetric(8, 3))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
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
                    })
                    .response;
                if is_active_row {
                    ui.painter().rect_filled(
                        egui::Rect::from_min_max(
                            row_frame.rect.min,
                            egui::pos2(row_frame.rect.min.x + 2.0, row_frame.rect.max.y),
                        ),
                        CornerRadius::ZERO,
                        ThemeTokens::ACCENT_PRIMARY,
                    );
                }

                if resp.clicked() {
                    pending_selection = Some(raw_idx);
                }
            }
        });

    if let Some(raw_idx) = pending_selection {
        state.selected_packet_idx = Some(raw_idx);
        if !has_selection {
            ui.ctx().request_repaint();
        }
    }
    if let Some(action) = pending_action {
        match action {
            FrameRowAction::SetFilter(expr) => {
                state.filter_text = expr;
                state.rebuild_snapshot();
            }
            FrameRowAction::InspectBssid(bssid) => {
                state.select_entity(SelectedEntity::Bssid(bssid), true);
            }
            FrameRowAction::Copy(label, val) => {
                copy_text_with_notice(ui.ctx(), &mut state.status_notice, label, &val);
            }
        }
    }

    if has_selection {
        let (split_rect, split_resp) = ui.allocate_exact_size(
            egui::vec2(ui.available_width().max(60.0), 5.0),
            Sense::click_and_drag(),
        );
        let line_col = if split_resp.hovered() || split_resp.dragged() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::ResizeVertical);
            ThemeTokens::ACCENT_PRIMARY
        } else {
            ThemeTokens::BORDER_HAIRLINE
        };
        ui.painter().line_segment(
            [
                egui::pos2(split_rect.left(), split_rect.center().y),
                egui::pos2(split_rect.right(), split_rect.center().y),
            ],
            Stroke::new(1.0_f32, line_col),
        );
        if split_resp.dragged() {
            let next_h =
                (dissector_h - split_resp.drag_delta().y).clamp(min_dissector_h, max_dissector_h);
            ui.data_mut(|d| d.insert_temp(dissector_h_id, next_h));
        }

        // 4. Bottom Wireshark-style 2-Pane Split: Packet Details (Left) <-> Packet Bytes (Right)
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct FrameSpans {
    total: (usize, usize),
    radiotap: (usize, usize),
    mac_hdr: (usize, usize),
    fixed_params: Option<(usize, usize)>,
    ies_group: Option<(usize, usize)>,
    ie_spans: Vec<(usize, usize)>,
    body_or_payload: Option<(usize, usize)>,
    fcs: Option<(usize, usize)>,
    bad_fcs: bool,
}

impl FrameSpans {
    fn innermost_span_for_byte(&self, offset: usize) -> Option<(usize, usize)> {
        if let Some(&span) = self
            .ie_spans
            .iter()
            .find(|&&(s, e)| offset >= s && offset < e)
        {
            return Some(span);
        }
        [
            self.fixed_params,
            Some(self.radiotap),
            Some(self.mac_hdr),
            self.body_or_payload,
            self.fcs,
        ]
        .into_iter()
        .flatten()
        .find(|&(s, e)| s < e && offset >= s && offset < e)
    }

    fn region_color_and_name(&self, offset: usize) -> (egui::Color32, &'static str) {
        if offset < self.radiotap.1 {
            (ThemeTokens::ACCENT_PRIMARY, "Radiotap Header")
        } else if offset < self.mac_hdr.1 {
            (ThemeTokens::TREEMAP_MGMT, "802.11 MAC Header")
        } else if self.fcs.is_some_and(|(s, _)| offset >= s) {
            (
                if self.bad_fcs {
                    ThemeTokens::STATUS_CRITICAL
                } else {
                    ThemeTokens::ACCENT_FCS
                },
                "4-byte FCS (CRC-32)",
            )
        } else {
            (ThemeTokens::TEXT_PRIMARY, "Frame Body / IEs")
        }
    }
}

fn compute_frame_spans(data: &[u8], parsed: Option<&ParsedFrame>) -> FrameSpans {
    let total = (0, data.len());
    let Some(f) = parsed else {
        return FrameSpans {
            total,
            radiotap: (0, 0),
            mac_hdr: (0, 0),
            fixed_params: None,
            ies_group: None,
            ie_spans: Vec::new(),
            body_or_payload: (!data.is_empty()).then_some(total),
            fcs: None,
            bad_fcs: false,
        };
    };

    let rt_len = f.radiotap.header_len.min(data.len());
    let fcs_start = if f.has_fcs_at_end && data.len() >= rt_len + 14 {
        data.len() - 4
    } else {
        data.len()
    };
    let mac_len = compute_mac_header_len(f, &data[rt_len..fcs_start]);
    let mac_hdr_end = (rt_len + mac_len).min(fcs_start);

    let mut cursor = mac_hdr_end;
    let fixed_len = if f.kind == FrameKind::Management && !f.protected {
        match f.subtype {
            FrameSubtype::Beacon | FrameSubtype::ProbeResponse => 12usize,
            FrameSubtype::AssocRequest => 4usize,
            FrameSubtype::AssocResponse | FrameSubtype::ReassocResponse => 6usize,
            FrameSubtype::ReassocRequest => 10usize,
            FrameSubtype::Deauth | FrameSubtype::Disassoc => 2usize,
            FrameSubtype::Auth => 6usize,
            FrameSubtype::Action => 2usize,
            _ => 0usize,
        }
    } else {
        0usize
    };
    let fixed_params = if fixed_len > 0 && cursor < fcs_start {
        let end = (cursor + fixed_len).min(fcs_start);
        let span = (cursor, end);
        cursor = end;
        Some(span)
    } else {
        None
    };

    let mut ie_spans = Vec::new();
    let ies_group = if let Some(ref parsed_ies) = f.ies
        && !parsed_ies.ies.is_empty()
        && cursor < fcs_start
    {
        let start = cursor;
        for ie in &parsed_ies.ies {
            let end = (cursor + ie.raw_payload.len().saturating_add(2)).min(fcs_start);
            if end > cursor {
                ie_spans.push((cursor, end));
                cursor = end;
            }
        }
        (cursor > start).then_some((start, cursor))
    } else {
        None
    };

    let body_or_payload = (cursor < fcs_start).then_some((cursor, fcs_start));
    let fcs = (fcs_start < data.len()).then_some((fcs_start, data.len()));

    FrameSpans {
        total,
        radiotap: (0, rt_len),
        mac_hdr: (rt_len, mac_hdr_end),
        fixed_params,
        ies_group,
        ie_spans,
        body_or_payload,
        fcs,
        bad_fcs: f.bad_fcs,
    }
}

fn layer_node(
    ui: &mut Ui,
    id: egui::Id,
    title: &str,
    span: (usize, usize),
    default_open: bool,
    selected_range: &mut Option<(usize, usize)>,
    add_body: impl FnOnce(&mut Ui, &mut Option<(usize, usize)>),
) {
    let state = egui::collapsing_header::CollapsingState::load_with_default_open(
        ui.ctx(),
        id,
        default_open,
    );
    let is_sel = *selected_range == Some(span);
    let hdr_res = state.show_header(ui, |ui| {
        let text = RichText::new(title)
            .monospace()
            .size(11.5)
            .strong()
            .color(if is_sel {
                ThemeTokens::TEXT_PRIMARY
            } else {
                ThemeTokens::TEXT_SECONDARY
            });
        let resp = ui
            .add(egui::SelectableLabel::new(is_sel, text))
            .on_hover_text(format!(
                "Bytes {}..{} ({} B)",
                span.0,
                span.1,
                span.1.saturating_sub(span.0)
            ));
        if resp.clicked() {
            *selected_range = if is_sel { None } else { Some(span) };
        }
    });
    hdr_res.body(|ui| add_body(ui, selected_range));
}

fn tree_kv(ui: &mut Ui, label: &str, val: &str) {
    ui.add(
        egui::Label::new(
            RichText::new(format!("{label}: {val}"))
                .monospace()
                .size(11.0)
                .color(ThemeTokens::TEXT_PRIMARY),
        )
        .wrap(),
    );
}

#[derive(Clone)]
struct CachedHexDissector {
    trace_epoch: u64,
    abs_pkt_idx: u64,
    fcs_mode: FcsFilterMode,
    ts_us: u64,
    data: Arc<[u8]>,
    parsed: Option<ParsedFrame>,
    spans: FrameSpans,
}

fn show_hex_dissector(ui: &mut Ui, state: &mut RadAirState, first_ts: u64, panel_h: f32) {
    let Some(raw_idx) = state.selected_packet_idx else {
        return;
    };
    let packet_key = (
        state.trace_epoch,
        state.dropped_raw_packets.saturating_add(raw_idx as u64),
    );
    let dissector_cache_id = ui.make_persistent_id("radair_hex_dissector_cache");
    let cached = ui
        .data(|d| d.get_temp::<CachedHexDissector>(dissector_cache_id))
        .filter(|c| {
            c.trace_epoch == packet_key.0
                && c.abs_pkt_idx == packet_key.1
                && c.fcs_mode == state.fcs_mode
        });
    let entry = if let Some(hit) = cached {
        hit
    } else {
        let prev_ampdu = prev_valid_ampdu_ref(state, raw_idx);
        let Some((ts_us, raw, _)) = state.raw_packets.get(raw_idx) else {
            return;
        };
        let data: Arc<[u8]> = Arc::from(raw.as_slice());
        let ts_us = *ts_us;
        let parsed = parse_80211_frame(&data, ts_us, prev_ampdu).ok();
        let spans = compute_frame_spans(&data, parsed.as_ref());
        let built = CachedHexDissector {
            trace_epoch: packet_key.0,
            abs_pkt_idx: packet_key.1,
            fcs_mode: state.fcs_mode,
            ts_us,
            data,
            parsed,
            spans,
        };
        ui.data_mut(|d| d.insert_temp(dissector_cache_id, built.clone()));
        built
    };
    let data = &entry.data;
    let ts_us = entry.ts_us;
    let parsed = &entry.parsed;
    let spans = &entry.spans;

    let cached_meta = state.packet_meta_at(raw_idx);
    let needs_decrypt = parsed
        .as_ref()
        .is_some_and(|f| f.protected && f.kind == FrameKind::Data);
    let decrypted_payload = if needs_decrypt {
        state.cached_decrypted_packet(raw_idx, data).cloned()
    } else {
        None
    };

    let sel_id = ui.make_persistent_id(("pkt_byte_sel", packet_key));
    let mut selected_range = ui
        .data(|d| d.get_temp::<Option<(usize, usize)>>(sel_id))
        .flatten()
        .filter(|&(s, e)| s < e && e <= data.len());

    let inner_h = (panel_h - 16.0).max(40.0);
    let dis_resp = egui::Frame::new()
        .fill(ThemeTokens::BG_INPUT)
        .stroke(Stroke::NONE)
        .corner_radius(CornerRadius::ZERO)
        .inner_margin(Margin::same(8))
        .show(ui, |ui| {
            ui.set_min_height(inner_h);
            ui.set_max_height(inner_h);
            ui.horizontal(|ui| {
                let rel_s = ts_us.saturating_sub(first_ts) as f64 / 1_000_000.0;
                let mut summary = format!(
                    "Frame #{}  ·  +{rel_s:.6}s  ·  {} B",
                    raw_idx + 1,
                    data.len(),
                );
                if let Some(f) = parsed {
                    let seq_str = f
                        .sequence_number
                        .map(|s| format!("Seq {s}"))
                        .unwrap_or_else(|| "NoSeq".into());
                    let disp_airtime_us = cached_meta
                        .map(|m| m.airtime_total_us)
                        .unwrap_or(f.airtime.total_us);
                    let ampdu_tag = if cached_meta.is_some_and(|m| m.is_ampdu_subframe) {
                        " [AMPDU]"
                    } else {
                        ""
                    };
                    summary.push_str(&format!(
                        "  ·  CH {} ({})  ·  {}  ·  {seq_str}  ·  {disp_airtime_us} us{ampdu_tag}",
                        f.channel,
                        f.band.label(),
                        f.subtype.label(),
                    ));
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
                        let hex_dump = format_hex_bytes(data);
                        copy_text_with_notice(
                            ui.ctx(),
                            &mut state.status_notice,
                            "frame hex",
                            &hex_dump,
                        );
                    }
                    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(&summary)
                                    .monospace()
                                    .strong()
                                    .size(11.5)
                                    .color(ThemeTokens::ACCENT_PRIMARY),
                            )
                            .truncate(),
                        )
                        .on_hover_text(&summary);
                    });
                });
            });

            ui.separator();

            let body_h = ui.available_height().max(0.0);
            let total_w = ui.available_width().max(293.0);
            let max_left = (total_w - 153.0).clamp(140.0, 560.0);
            let left_w = (total_w * 0.46).clamp(140.0, max_left);
            let right_w = (total_w - left_w - 13.0).max(140.0);

            ui.horizontal(|ui| {
                // Left Bottom Pane: Packet Details Protocol Tree
                ui.allocate_ui_with_layout(
                    egui::vec2(left_w, body_h),
                    egui::Layout::top_down(egui::Align::Min),
                    |left_ui| {
                        left_ui.set_min_height(body_h);
                        left_ui.set_max_height(body_h);
                        egui::ScrollArea::vertical()
                            .id_salt(("pkt_details_tree", packet_key))
                            .max_height(body_h)
                            .auto_shrink([false, false])
                            .show(left_ui, |ui| {
                                let rel_s = ts_us.saturating_sub(first_ts) as f64 / 1_000_000.0;
                                layer_node(
                                    ui,
                                    ui.make_persistent_id(("tree_frame", packet_key)),
                                    &format!("Frame #{}: {} bytes on wire", raw_idx + 1, data.len()),
                                    spans.total,
                                    true,
                                    &mut selected_range,
                                    |ui, _| {
                                        tree_kv(ui, "Arrival Time", &format!("+{rel_s:.6} s"));
                                        if let Some(f) = parsed {
                                            let disp_us = cached_meta
                                                .map(|m| m.airtime_total_us)
                                                .unwrap_or(f.airtime.total_us);
                                            let ampdu_note =
                                                if cached_meta.is_some_and(|m| m.is_ampdu_subframe) {
                                                    " [A-MPDU subframe]"
                                                } else {
                                                    ""
                                                };
                                            tree_kv(
                                                ui,
                                                "Airtime",
                                                &format!(
                                                    "{disp_us} us (preamble {} + payload {}){ampdu_note}",
                                                    f.airtime.preamble_us, f.airtime.payload_us
                                                ),
                                            );
                                            tree_kv(ui, "On-Air Bytes", &format!("{}", f.on_air_bytes));
                                        }
                                    },
                                );

                                if let Some(f) = parsed {
                                    let rt_len = spans.radiotap.1 - spans.radiotap.0;
                                    layer_node(
                                        ui,
                                        ui.make_persistent_id(("tree_rt", packet_key)),
                                        &format!("Radiotap Header ({rt_len} bytes)"),
                                        spans.radiotap,
                                        false,
                                        &mut selected_range,
                                        |ui, _| {
                                            let freq = f
                                                .radiotap
                                                .freq_mhz
                                                .map(|m| format!("{m} MHz"))
                                                .unwrap_or_else(|| "—".into());
                                            tree_kv(
                                                ui,
                                                "Channel / Band",
                                                &format!("CH {} ({}) · {freq}", f.channel, f.band.label()),
                                            );
                                            tree_kv(
                                                ui,
                                                "PHY / Rate / BW",
                                                &format!(
                                                    "{} · {:.1} Mbps · {} MHz · {} SS · GI {} ns",
                                                    f.airtime.phy.short_label(),
                                                    f.airtime.rate_kbps as f64 / 1000.0,
                                                    f.airtime.bw_mhz,
                                                    f.airtime.nss,
                                                    f.airtime.gi_ns
                                                ),
                                            );
                                            if let Some(mcs) = f.airtime.mcs_index {
                                                tree_kv(ui, "MCS Index", &mcs.to_string());
                                            }
                                            let rssi = f
                                                .rssi_dbm
                                                .map(|r| format!("{r} dBm"))
                                                .unwrap_or_else(|| "—".into());
                                            let noise = f
                                                .radiotap
                                                .noise_dbm
                                                .map(|n| format!("{n} dBm"))
                                                .unwrap_or_else(|| "—".into());
                                            let ant = f
                                                .radiotap
                                                .antenna
                                                .map(|a| format!("Ant {a}"))
                                                .unwrap_or_else(|| "—".into());
                                            tree_kv(ui, "RSSI / Noise / Ant", &format!("{rssi} / {noise} / {ant}"));
                                            tree_kv(
                                                ui,
                                                "RT Flags",
                                                &format!(
                                                    "FCS={} · Datapad={} · ShortPreamble={} · BadFCS={}",
                                                    f.radiotap.has_fcs_at_end,
                                                    f.radiotap.has_datapad,
                                                    f.radiotap.short_preamble,
                                                    f.bad_fcs
                                                ),
                                            );
                                        },
                                    );

                                    let mac_len = spans.mac_hdr.1 - spans.mac_hdr.0;
                                    layer_node(
                                        ui,
                                        ui.make_persistent_id(("tree_mac", packet_key)),
                                        &format!(
                                            "IEEE 802.11 MAC Header ({mac_len} bytes): {}",
                                            f.subtype.label()
                                        ),
                                        spans.mac_hdr,
                                        true,
                                        &mut selected_range,
                                        |ui, _| {
                                            tree_kv(
                                                ui,
                                                "Type / Subtype",
                                                &format!("{} / {}", f.kind.label(), f.subtype.label()),
                                            );
                                            let mut active_flags = Vec::new();
                                            if f.retry {
                                                active_flags.push("Retry");
                                            }
                                            if f.protected {
                                                active_flags.push("Protected");
                                            }
                                            if f.to_ds {
                                                active_flags.push("ToDS");
                                            }
                                            if f.from_ds {
                                                active_flags.push("FromDS");
                                            }
                                            let flags_txt = if active_flags.is_empty() {
                                                "None".to_owned()
                                            } else {
                                                active_flags.join(" · ")
                                            };
                                            tree_kv(ui, "Flags", &flags_txt);
                                            if let Some(ra) = f.receiver {
                                                tree_kv(ui, "Receiver (RA)", &ra.to_string());
                                            }
                                            if let Some(ta) = f.transmitter {
                                                tree_kv(ui, "Transmitter (TA)", &ta.to_string());
                                            }
                                            if let Some(bss) = f.bssid {
                                                tree_kv(ui, "BSSID", &bss.to_string());
                                            }
                                            if let Some(seq) = f.sequence_number {
                                                tree_kv(
                                                    ui,
                                                    "Sequence / Frag",
                                                    &format!("{seq} / {}", f.fragment_number.unwrap_or(0)),
                                                );
                                            }
                                            if let Some(tid) = f.qos_tid {
                                                tree_kv(ui, "QoS TID", &tid.to_string());
                                            }
                                        },
                                    );

                                    if let Some(fixed_span) = spans.fixed_params {
                                        let fixed_len = fixed_span.1 - fixed_span.0;
                                        layer_node(
                                            ui,
                                            ui.make_persistent_id(("tree_fixed", packet_key)),
                                            &format!("Fixed Management Parameters ({fixed_len} bytes)"),
                                            fixed_span,
                                            true,
                                            &mut selected_range,
                                            |ui, _| {
                                                if let Some(tsf) = f.beacon_tsf_us {
                                                    tree_kv(ui, "Timestamp (TSF)", &format!("{tsf} us"));
                                                }
                                                if let Some(bi) = f.beacon_interval_tu {
                                                    tree_kv(ui, "Beacon Interval", &format!("{bi} TU"));
                                                }
                                                if let Some(code) = f.reason_code {
                                                    tree_kv(
                                                        ui,
                                                        "Reason Code",
                                                        &format!(
                                                            "{code} ({})",
                                                            wifi_core::ieee80211_reason_label(code)
                                                        ),
                                                    );
                                                }
                                                if let Some(code) = f.status_code {
                                                    tree_kv(
                                                        ui,
                                                        "Status Code",
                                                        &format!(
                                                            "{code} ({})",
                                                            wifi_core::ieee80211_status_label(code)
                                                        ),
                                                    );
                                                }
                                                if let (Some(alg), Some(seq)) = (f.auth_algorithm, f.auth_seq) {
                                                    tree_kv(ui, "Auth Alg / Seq", &format!("{alg} / #{seq}"));
                                                }
                                                if let Some(aid) = f.assoc_id {
                                                    tree_kv(ui, "Association ID", &format!("0x{aid:04X}"));
                                                }
                                                if let (Some(cat), Some(code)) = (f.action_category, f.action_code) {
                                                    tree_kv(
                                                        ui,
                                                        "Action",
                                                        &format!(
                                                            "({cat}/{code}) {}",
                                                            wifi_core::ieee80211_action_label(cat, code)
                                                        ),
                                                    );
                                                }
                                            },
                                        );
                                    }

                                    if let Some(ies_span) = spans.ies_group
                                        && let Some(ref parsed_ies) = f.ies
                                    {
                                        layer_node(
                                            ui,
                                            ui.make_persistent_id(("tree_ies", packet_key)),
                                            &format!(
                                                "Tagged Information Elements ({})",
                                                parsed_ies.ies.len()
                                            ),
                                            ies_span,
                                            true,
                                            &mut selected_range,
                                            |ui, sel| {
                                                for (ie, &span) in
                                                    parsed_ies.ies.iter().zip(spans.ie_spans.iter())
                                                {
                                                    let ie_sel = *sel == Some(span);
                                                    let lbl = match ie.ext_id {
                                                        Some(ext) => format!(
                                                            "[0xFF/0x{ext:02X}] {}: {}",
                                                            ie.name, ie.summary
                                                        ),
                                                        None => format!(
                                                            "[0x{:02X}] {}: {}",
                                                            ie.tag_id, ie.name, ie.summary
                                                        ),
                                                    };
                                                    if ui
                                                        .add(egui::SelectableLabel::new(
                                                            ie_sel,
                                                            RichText::new(lbl)
                                                                .monospace()
                                                                .size(11.0)
                                                                .color(if ie_sel {
                                                                    ThemeTokens::TEXT_PRIMARY
                                                                } else {
                                                                    ThemeTokens::TEXT_SECONDARY
                                                                }),
                                                        ))
                                                        .on_hover_text(format!(
                                                            "Bytes {}..{} ({} B)",
                                                            span.0,
                                                            span.1,
                                                            span.1 - span.0
                                                        ))
                                                        .clicked()
                                                    {
                                                        *sel = if ie_sel { None } else { Some(span) };
                                                    }
                                                }
                                            },
                                        );
                                    }

                                    if let Some(body_span) = spans.body_or_payload {
                                        let body_len = body_span.1 - body_span.0;
                                        let body_title = if decrypted_payload.is_some() {
                                            format!("Encrypted Body + Decrypted Payload ({body_len} B)")
                                        } else {
                                            format!("Frame Body / Payload ({body_len} bytes)")
                                        };
                                        layer_node(
                                            ui,
                                            ui.make_persistent_id(("tree_body", packet_key)),
                                            &body_title,
                                            body_span,
                                            decrypted_payload.is_some(),
                                            &mut selected_range,
                                            |ui, _| {
                                                if let Some((ref pt_bytes, ref pt_summary, cipher_label)) =
                                                    decrypted_payload
                                                {
                                                    let pt_row_hovered = ui.rect_contains_pointer(
                                                        egui::Rect::from_min_size(
                                                            ui.cursor().min,
                                                            egui::vec2(ui.available_width(), 22.0),
                                                        ),
                                                    );
                                                    ui.horizontal_wrapped(|ui| {
                                                        status_dot_label(
                                                            ui,
                                                            &format!("Decrypted ({cipher_label})"),
                                                            ThemeTokens::STATUS_HEALTHY,
                                                        );
                                                        if hover_copy_icon_button(
                                                            ui,
                                                            pt_row_hovered,
                                                            "Copy decrypted plaintext hex to clipboard",
                                                        ) {
                                                            let pt_hex = format_hex_bytes(pt_bytes);
                                                            copy_text_with_notice(
                                                                ui.ctx(),
                                                                &mut state.status_notice,
                                                                "decrypted hex",
                                                                &pt_hex,
                                                            );
                                                        }
                                                    });
                                                    tree_kv(ui, "LLC / Payload", pt_summary);
                                                    let preview_len = pt_bytes.len().min(64);
                                                    let hex_preview = format_hex_bytes(&pt_bytes[..preview_len]);
                                                    ui.add(
                                                        egui::Label::new(
                                                            RichText::new(hex_preview)
                                                                .monospace()
                                                                .size(10.5)
                                                                .color(ThemeTokens::STATUS_HEALTHY),
                                                        )
                                                        .wrap(),
                                                    );
                                                } else if f.protected {
                                                    tree_kv(
                                                        ui,
                                                        "Status",
                                                        "Protected MSDU (configure PSK/PMK/TK in Analyze -> WPA Keyring)",
                                                    );
                                                } else {
                                                    tree_kv(ui, "Bytes", &format!("{}..{}", body_span.0, body_span.1));
                                                }
                                            },
                                        );
                                    }

                                    if let Some(fcs_span) = spans.fcs {
                                        let fcs_status = if f.bad_fcs { "BAD" } else { "OK" };
                                        layer_node(
                                            ui,
                                            ui.make_persistent_id(("tree_fcs", packet_key)),
                                            &format!("Frame Check Sequence (4 bytes: {fcs_status})"),
                                            fcs_span,
                                            false,
                                            &mut selected_range,
                                            |ui, _| {
                                                let crc_hex = format_hex_bytes(&data[fcs_span.0..fcs_span.1]);
                                                tree_kv(ui, "CRC-32 Bytes", &crc_hex);
                                            },
                                        );
                                    }
                                }
                            });
                    },
                );

                ui.separator();

                // Right Bottom Pane: Packet Bytes (Synchronized Hex + ASCII)
                ui.allocate_ui_with_layout(
                    egui::vec2(right_w, body_h),
                    egui::Layout::top_down(egui::Align::Min),
                    |right_ui| {
                        right_ui.set_min_height(body_h);
                        right_ui.set_max_height(body_h);
                        let row_count = data.len().div_ceil(16).max(1);
                        egui::ScrollArea::both()
                            .id_salt(("packet_hex_scroll", packet_key))
                            .max_height(body_h)
                            .auto_shrink([false, false])
                            .show_rows(right_ui, 18.0, row_count, |ui, row_range| {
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
                                                let in_sel = selected_range
                                                    .is_some_and(|(s, e)| abs >= s && abs < e);
                                                let (col, region) = spans.region_color_and_name(abs);
                                                let mut rt = RichText::new(format!("{b:02X}"))
                                                    .monospace()
                                                    .size(11.5)
                                                    .color(if in_sel {
                                                        ThemeTokens::TEXT_PRIMARY
                                                    } else {
                                                        col
                                                    });
                                                if in_sel {
                                                    rt = rt
                                                        .strong()
                                                        .background_color(ThemeTokens::ACCENT_PRIMARY.gamma_multiply(0.32));
                                                }
                                                if ui
                                                    .add(egui::Label::new(rt).sense(Sense::click()))
                                                    .on_hover_text(format!(
                                                        "Offset 0x{abs:04X} ({abs}) = 0x{b:02X} ({b})\n{region}\nClick to highlight enclosing field"
                                                    ))
                                                    .clicked()
                                                {
                                                    selected_range = spans.innermost_span_for_byte(abs);
                                                }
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
                                        let row_hits_sel = selected_range
                                            .is_some_and(|(s, e)| chunk_start < e && end > s);
                                        if !row_hits_sel {
                                            let mut ascii =
                                                String::with_capacity(end - chunk_start + 4);
                                            ascii.push_str("| ");
                                            for &b in &data[chunk_start..end] {
                                                ascii.push(if b.is_ascii_graphic() || b == b' ' {
                                                    b as char
                                                } else {
                                                    '.'
                                                });
                                            }
                                            ascii.push_str(" |");
                                            ui.label(
                                                RichText::new(ascii)
                                                    .monospace()
                                                    .size(11.5)
                                                    .color(ThemeTokens::TEXT_SECONDARY),
                                            );
                                        } else {
                                            ui.horizontal(|ui| {
                                                ui.spacing_mut().item_spacing.x = 0.0;
                                                ui.label(
                                                    RichText::new("| ")
                                                        .monospace()
                                                        .size(11.5)
                                                        .color(ThemeTokens::TEXT_SECONDARY),
                                                );
                                                for (rel, &b) in
                                                    data[chunk_start..end].iter().enumerate()
                                                {
                                                    let abs = chunk_start + rel;
                                                    let ch = if b.is_ascii_graphic() || b == b' ' {
                                                        b as char
                                                    } else {
                                                        '.'
                                                    };
                                                    let in_sel = selected_range
                                                        .is_some_and(|(s, e)| abs >= s && abs < e);
                                                    let mut rt = RichText::new(ch.to_string())
                                                        .monospace()
                                                        .size(11.5)
                                                        .color(if in_sel {
                                                            ThemeTokens::TEXT_PRIMARY
                                                        } else {
                                                            ThemeTokens::TEXT_SECONDARY
                                                        });
                                                    if in_sel {
                                                        rt = rt.strong().background_color(
                                                            ThemeTokens::ACCENT_PRIMARY
                                                                .gamma_multiply(0.32),
                                                        );
                                                    }
                                                    ui.label(rt);
                                                }
                                                ui.label(
                                                    RichText::new(" |")
                                                        .monospace()
                                                        .size(11.5)
                                                        .color(ThemeTokens::TEXT_SECONDARY),
                                                );
                                            });
                                        }
                                    });
                                }
                            });
                    },
                );
            });
        })
        .response;
    ui.painter().hline(
        dis_resp.rect.x_range(),
        dis_resp.rect.top(),
        Stroke::new(1.0_f32, ThemeTokens::BORDER_HAIRLINE),
    );

    ui.data_mut(|d| d.insert_temp(sel_id, selected_range));
}

fn compute_mac_header_len(f: &ParsedFrame, mpdu: &[u8]) -> usize {
    let fc = if mpdu.len() >= 2 {
        u16::from_le_bytes([mpdu[0], mpdu[1]])
    } else {
        0
    };
    let order_bit = (fc & 0x8000) != 0;
    let is_qos_data = matches!(f.kind, FrameKind::Data)
        && (matches!(f.subtype, FrameSubtype::QosData | FrameSubtype::QosNull)
            || (((fc >> 4) & 0x0F) & 0x08) != 0);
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
            if is_qos_data {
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

fn format_hex_bytes(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len().saturating_mul(3));
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        let _ = write!(out, "{b:02X}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_frame_spans_maps_beacon_ies_and_data_fcs_contiguously() {
        let mut state = RadAirState::new_headless(wifi_core::RfPolicyProfile::Default);
        state.load_sample_capture();
        let mut saw_beacon = false;
        let mut saw_data = false;

        for (ts_us, raw, _) in &state.raw_packets {
            let Ok(parsed) = parse_80211_frame(raw, *ts_us, None) else {
                continue;
            };
            let spans = compute_frame_spans(raw, Some(&parsed));
            assert_eq!(spans.total, (0, raw.len()));
            assert_eq!(spans.radiotap.0, 0);
            assert_eq!(spans.radiotap.1, spans.mac_hdr.0);
            assert!(spans.mac_hdr.1 > spans.mac_hdr.0);

            if parsed.subtype == FrameSubtype::Beacon && !saw_beacon {
                let fixed = spans.fixed_params.expect("beacon fixed params");
                assert_eq!(fixed.0, spans.mac_hdr.1);
                assert_eq!(fixed.1 - fixed.0, 12);
                let ies_group = spans.ies_group.expect("beacon must expose IE spans");
                assert_eq!(ies_group.0, fixed.1);
                assert!(!spans.ie_spans.is_empty());
                assert_eq!(spans.ie_spans[0].0, ies_group.0);
                assert_eq!(
                    spans.innermost_span_for_byte(spans.ie_spans[0].0),
                    Some(spans.ie_spans[0])
                );
                assert_eq!(spans.innermost_span_for_byte(fixed.0), Some(fixed));
                saw_beacon = true;
            }

            if parsed.kind == FrameKind::Data && !saw_data {
                let fcs = spans.fcs.expect("data frame carries 4B FCS");
                assert_eq!(fcs.1 - fcs.0, 4);
                assert_eq!(spans.innermost_span_for_byte(fcs.0), Some(fcs));
                saw_data = true;
            }

            if saw_beacon && saw_data {
                break;
            }
        }

        assert!(
            saw_beacon && saw_data,
            "sample capture must exercise both Beacon and Data spans"
        );
    }

    #[test]
    fn compute_frame_spans_handles_unparsed_and_empty_frames() {
        let empty = compute_frame_spans(&[], None);
        assert_eq!(empty.total, (0, 0));
        assert_eq!(empty.radiotap, (0, 0));
        assert_eq!(empty.mac_hdr, (0, 0));
        assert_eq!(empty.body_or_payload, None);
        assert_eq!(empty.fcs, None);
        assert_eq!(empty.innermost_span_for_byte(0), None);

        let raw = [0xAAu8, 0xBB, 0xCC];
        let unparsed = compute_frame_spans(&raw, None);
        assert_eq!(unparsed.total, (0, 3));
        assert_eq!(unparsed.radiotap, (0, 0));
        assert_eq!(unparsed.mac_hdr, (0, 0));
        assert_eq!(unparsed.body_or_payload, Some((0, 3)));
        assert_eq!(unparsed.fcs, None);
        assert_eq!(unparsed.innermost_span_for_byte(1), Some((0, 3)));
        assert_eq!(unparsed.innermost_span_for_byte(3), None);
    }

    #[test]
    fn compute_frame_spans_handles_qos_other_wds_and_htc_header_lengths() {
        for (fc_bytes, expected_hdr_len) in [
            ([0x98u8, 0x00u8], 26usize), // QoS subtype 9 (Other(2, 9))
            ([0x88u8, 0x03u8], 32usize), // 4-addr WDS QoS Data
            ([0x88u8, 0x80u8], 30usize), // QoS Data + +HTC Order
            ([0x88u8, 0x83u8], 36usize), // 4-addr WDS QoS Data + +HTC Order
        ] {
            let mut raw = vec![0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00]; // 8B radiotap (no FCS flag)
            raw.extend_from_slice(&fc_bytes);
            raw.resize(8 + expected_hdr_len + 4, 0xAB); // header + 4B MSDU payload
            let parsed = parse_80211_frame(&raw, 1_000, None).expect("parse synthetic QoS frame");
            let spans = compute_frame_spans(&raw, Some(&parsed));
            assert_eq!(spans.radiotap, (0, 8));
            assert_eq!(
                spans.mac_hdr,
                (8, 8 + expected_hdr_len),
                "unexpected MAC header span for FC {fc_bytes:02X?}"
            );
            assert_eq!(
                spans.body_or_payload,
                Some((8 + expected_hdr_len, 8 + expected_hdr_len + 4))
            );
        }
    }
}
