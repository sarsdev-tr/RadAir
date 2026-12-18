// SPDX-License-Identifier: GPL-3.0-or-later
//! View Tab 2: 8-column Networks & Channels Table with 10-nibble Physical AP Grouping.

use egui::{CornerRadius, Margin, RichText, Sense, Stroke, Ui};
use std::collections::BTreeSet;
use wifi_core::{BssidNode, MacAddr};

use crate::state::{
    NetworkRow, NetworkSortColumn, NetworksSubView, RadAirState, SelectedEntity, resolve_bssid_row,
};
use crate::theme::{ThemeTokens, semibold_family};
use crate::ui::help_text::MetricHelpKey;
use crate::ui::widgets::{
    copy_text_with_notice, explain_banner, hover_copy_icon_button, industrial_button,
    segmented_control, status_dot_label, weighted_row,
};

const BSSID_COL_WEIGHTS: [f32; 8] = [0.75, 1.55, 1.80, 1.05, 0.70, 0.75, 1.15, 1.35];
const STATION_COL_WEIGHTS: [f32; 7] = [1.65, 1.10, 1.15, 1.60, 1.40, 0.85, 1.10];

pub fn show(ui: &mut Ui, state: &mut RadAirState) {
    explain_banner(ui, state.config.explain_mode, MetricHelpKey::ViewNetworks);
    let total_bssids: usize = state
        .snapshot
        .tree
        .channels
        .iter()
        .flat_map(|ch| ch.physical_aps.iter())
        .map(|ap| ap.bssids.len())
        .sum();

    let total_stations = state.analyzer.station_tracker.len();
    let cached_counts = if state.networks_subview == NetworksSubView::StationsProbes {
        let (stations, clusters) = state.cached_matching_stations_and_clusters();
        Some((stations.len(), clusters.len()))
    } else {
        state
            .cached_station_clusters
            .as_ref()
            .filter(|c| {
                c.snapshot_epoch == state.snapshot_epoch && c.filter_text == state.filter_text
            })
            .map(|c| (c.stations.len(), c.clusters.len()))
    };

    ui.horizontal_wrapped(|ui| {
        let sta_tab_lbl = match cached_counts {
            Some((vis_cnt, _)) => format!("Stations ({vis_cnt})"),
            None => format!("Stations ({total_stations})"),
        };
        let _ = segmented_control(
            ui,
            &[
                (
                    NetworksSubView::GroupedAp,
                    "Grouped AP",
                    "Groups co-located virtual BSSIDs sharing the same first 10 MAC hex nibbles on the same RF band",
                ),
                (
                    NetworksSubView::FlatBssid,
                    "Flat BSSID",
                    "Flat sortable list of all observed BSSIDs across channels",
                ),
                (
                    NetworksSubView::StationsProbes,
                    sta_tab_lbl.as_str(),
                    "Inspects client stations, Probe Request SSID histories, and IE-fingerprinted Randomized-MAC clusters",
                ),
            ],
            &mut state.networks_subview,
        );
        ui.add_space(6.0);
        let summary_txt = match cached_counts {
            Some((vis_cnt, cl_cnt)) => {
                let sta_summary = if vis_cnt != total_stations {
                    format!("{vis_cnt}/{total_stations} STAs")
                } else {
                    format!("{vis_cnt} STAs")
                };
                format!(
                    "{} BSSID · {} Channels · {} · {} IE Clusters",
                    total_bssids,
                    state.snapshot.tree.channels.len(),
                    sta_summary,
                    cl_cnt,
                )
            }
            None => format!(
                "{} BSSID · {} Channels · {} STAs",
                total_bssids,
                state.snapshot.tree.channels.len(),
                total_stations,
            ),
        };
        ui.label(
            RichText::new(summary_txt)
                .monospace()
                .size(12.0)
                .color(ThemeTokens::TEXT_SECONDARY),
        );
    });

    ui.add_space(6.0);

    if state.networks_subview == NetworksSubView::StationsProbes {
        show_stations_and_clusters(ui, state);
        return;
    }

    // Header Row (Exact 8 clickable sortable columns, borderless tonal strip)
    let hdr_resp = egui::Frame::new()
        .fill(ThemeTokens::BG_CANVAS)
        .stroke(Stroke::NONE)
        .corner_radius(CornerRadius::ZERO)
        .inner_margin(Margin::symmetric(8, 5))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            weighted_row(ui, 20.0, &BSSID_COL_WEIGHTS, |idx, col_ui| match idx {
                0 => hdr(col_ui, state, NetworkSortColumn::Status, "Status"),
                1 => hdr(col_ui, state, NetworkSortColumn::Ssid, "SSID / AP"),
                2 => hdr(col_ui, state, NetworkSortColumn::Bssid, "BSSID & Vendor"),
                3 => hdr(col_ui, state, NetworkSortColumn::Channel, "Channel"),
                4 => hdr(col_ui, state, NetworkSortColumn::Phy, "PHY"),
                5 => hdr(col_ui, state, NetworkSortColumn::Rssi, "RSSI"),
                6 => hdr(col_ui, state, NetworkSortColumn::Security, "Security"),
                7 => hdr(col_ui, state, NetworkSortColumn::Airtime, "Airtime / Retry"),
                _ => {}
            });
        })
        .response;
    ui.painter().hline(
        hdr_resp.rect.x_range(),
        hdr_resp.rect.bottom(),
        Stroke::new(1.0_f32, ThemeTokens::BORDER_HAIRLINE),
    );

    state.ensure_network_rows_cache();
    static EMPTY_CRITICAL: BTreeSet<MacAddr> = BTreeSet::new();
    let (rows, critical_bssids): (&[NetworkRow], &BTreeSet<MacAddr>) =
        match state.cached_network_rows.as_ref() {
            Some(c) => (c.rows.as_slice(), &c.critical_bssids),
            None => (&[], &EMPTY_CRITICAL),
        };
    let tree = &state.snapshot.tree;
    let selected_bssid = match state.selected {
        SelectedEntity::Bssid(mac) => Some(mac),
        _ => None,
    };

    let (clicked_bssid, copy_action) = egui::ScrollArea::vertical()
        .id_salt("networks_scroll")
        .auto_shrink([false, false])
        .show_rows(ui, 40.0, rows.len(), |ui, row_range| {
            let mut clicked: Option<wifi_core::MacAddr> = None;
            let mut copy_req: Option<(&'static str, String)> = None;
            for vis_idx in row_range {
                let Some(row) = rows.get(vis_idx).copied() else {
                    continue;
                };
                match row {
                    NetworkRow::ApHeader {
                        count,
                        key,
                        ch,
                        band,
                        airtime_pct,
                    } => {
                        let ap_resp = egui::Frame::new()
                            .fill(ThemeTokens::BG_INPUT)
                            .stroke(Stroke::NONE)
                            .inner_margin(Margin::symmetric(8, 3))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.set_min_height(34.0);
                                ui.set_max_height(34.0);
                                ui.horizontal_centered(|ui| {
                                    let ssid_cnt_lbl = if count == 1 {
                                        "1 SSID".to_owned()
                                    } else {
                                        format!("{count} SSIDs")
                                    };
                                    ui.label(
                                        RichText::new(&ssid_cnt_lbl)
                                            .size(11.0)
                                            .family(semibold_family())
                                            .color(ThemeTokens::ACCENT_PRIMARY),
                                    );
                                    let ap_lbl = format!(
                                        "Physical Radio {key}  ·  CH {ch} ({})  ·  Total Airtime {airtime_pct:.1}%",
                                        band.label()
                                    );
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&ap_lbl)
                                                .monospace()
                                                .size(11.5)
                                                .color(ThemeTokens::TEXT_SECONDARY),
                                        )
                                        .truncate(),
                                    )
                                    .on_hover_text(&ap_lbl);
                                });
                            })
                            .response;
                        ui.painter().hline(
                            ap_resp.rect.x_range(),
                            ap_resp.rect.bottom(),
                            Stroke::new(1.0_f32, ThemeTokens::BORDER_HAIRLINE),
                        );
                    }
                    NetworkRow::Bssid {
                        ch_idx,
                        ap_idx,
                        bssid_idx,
                    } => {
                        if let Some(node) = resolve_bssid_row(tree, ch_idx, ap_idx, bssid_idx) {
                            let (row_clicked, row_copy) = draw_bssid_row(
                                ui,
                                vis_idx,
                                node,
                                selected_bssid == Some(node.meta.bssid),
                                critical_bssids.contains(&node.meta.bssid),
                            );
                            if row_clicked {
                                clicked = Some(node.meta.bssid);
                            }
                            if row_copy.is_some() {
                                copy_req = row_copy;
                            }
                        }
                    }
                }
            }
            (clicked, copy_req)
        })
        .inner;

    if let Some((label, value)) = copy_action {
        copy_text_with_notice(ui.ctx(), &mut state.status_notice, label, &value);
    }
    if let Some(mac) = clicked_bssid {
        state.select_entity(SelectedEntity::Bssid(mac), false);
    }
}

fn hdr(ui: &mut Ui, state: &mut RadAirState, col: NetworkSortColumn, text: &str) {
    let is_active = state.sort_column == col;
    let color = if is_active {
        ThemeTokens::ACCENT_PRIMARY
    } else {
        ThemeTokens::TEXT_SECONDARY
    };
    let resp = ui
        .horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            let lbl_resp = ui.add(
                egui::Label::new(RichText::new(text).size(11.0).strong().color(color))
                    .sense(Sense::click())
                    .truncate(),
            );
            let arrow_clicked = if is_active {
                let (arrow_rect, arrow_resp) =
                    ui.allocate_exact_size(egui::vec2(8.0, 12.0), Sense::click());
                let c = arrow_rect.center();
                let s = 3.2_f32;
                let stroke = Stroke::new(1.3_f32, color);
                if state.sort_descending {
                    ui.painter().line_segment(
                        [egui::pos2(c.x - s, c.y - 1.5), egui::pos2(c.x, c.y + 2.0)],
                        stroke,
                    );
                    ui.painter().line_segment(
                        [egui::pos2(c.x, c.y + 2.0), egui::pos2(c.x + s, c.y - 1.5)],
                        stroke,
                    );
                } else {
                    ui.painter().line_segment(
                        [egui::pos2(c.x - s, c.y + 2.0), egui::pos2(c.x, c.y - 1.5)],
                        stroke,
                    );
                    ui.painter().line_segment(
                        [egui::pos2(c.x, c.y - 1.5), egui::pos2(c.x + s, c.y + 2.0)],
                        stroke,
                    );
                }
                arrow_resp.clicked()
            } else {
                false
            };
            lbl_resp.clicked() || arrow_clicked
        })
        .inner;
    if resp {
        state.toggle_sort(col);
    }
}

fn draw_bssid_row(
    ui: &mut Ui,
    vis_idx: usize,
    b: &BssidNode,
    is_selected: bool,
    has_critical_obs: bool,
) -> (bool, Option<(&'static str, String)>) {
    let mut copy_req: Option<(&'static str, String)> = None;
    let bssid_str = b.meta.bssid.to_string();
    let row_rect =
        egui::Rect::from_min_size(ui.cursor().min, egui::vec2(ui.available_width(), 40.0));
    let row_id = ui.make_persistent_id(("bssid_row", b.meta.bssid));
    let row_resp = ui.interact(row_rect, row_id, Sense::click());
    let row_hovered = row_resp.hovered();
    let fill = if is_selected {
        ThemeTokens::ACCENT_PRIMARY.gamma_multiply(0.14)
    } else if row_hovered {
        ThemeTokens::BG_HOVER
    } else if vis_idx % 2 == 1 {
        ThemeTokens::BG_PANEL
    } else {
        ThemeTokens::BG_CANVAS
    };

    let frame_resp = egui::Frame::new()
        .fill(fill)
        .stroke(Stroke::NONE)
        .corner_radius(CornerRadius::ZERO)
        .inner_margin(Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.style_mut().interaction.selectable_labels = false;
            weighted_row(ui, 34.0, &BSSID_COL_WEIGHTS, |idx, col_ui| match idx {
                0 => {
                    let retry = b.counters.retry_pct();
                    if has_critical_obs || b.airtime_pct_of_channel > 50.0 || retry > 40.0 {
                        status_dot_label(col_ui, "Crit", ThemeTokens::STATUS_CRITICAL)
                            .on_hover_text("Critical channel utilization, retry, or WIDS alert");
                    } else if b.warning_count > 0 {
                        status_dot_label(
                            col_ui,
                            &format!("Warn {}", b.warning_count),
                            ThemeTokens::STATUS_WARNING,
                        )
                        .on_hover_text("RF/security warning alerts observed on this BSSID");
                    } else {
                        col_ui.label(
                            RichText::new("OK")
                                .size(11.0)
                                .color(ThemeTokens::TEXT_MUTED),
                        );
                    }
                }
                1 => {
                    let title = if let Some(ref host) = b.meta.ap_hostname {
                        format!("{} [{}]", b.meta.ssid, host)
                    } else {
                        b.meta.ssid.clone()
                    };
                    col_ui
                        .add(
                            egui::Label::new(
                                RichText::new(&title)
                                    .strong()
                                    .color(ThemeTokens::TEXT_PRIMARY),
                            )
                            .truncate(),
                        )
                        .on_hover_text(&title);
                }
                2 => {
                    col_ui.vertical(|ui| {
                        ui.spacing_mut().interact_size.y = 15.0;
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(&bssid_str)
                                        .monospace()
                                        .size(11.0)
                                        .color(ThemeTokens::TEXT_SECONDARY),
                                )
                                .truncate(),
                            )
                            .on_hover_text(&bssid_str);
                            if hover_copy_icon_button(ui, row_hovered, "Copy BSSID to clipboard") {
                                copy_req = Some(("BSSID", bssid_str.clone()));
                            }
                        });
                        ui.add(
                            egui::Label::new(
                                RichText::new(&b.meta.vendor_short)
                                    .monospace()
                                    .size(10.5)
                                    .color(ThemeTokens::TEXT_MUTED),
                            )
                            .truncate(),
                        )
                        .on_hover_text(&b.meta.vendor_short);
                    });
                }
                3 => {
                    let ch_line1 = format!("CH {} ({})", b.meta.channel, b.meta.band.label());
                    let ch_line2 = format!("{} MHz", b.meta.channel_width_mhz);
                    col_ui.vertical(|ui| {
                        ui.spacing_mut().interact_size.y = 15.0;
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.add(
                            egui::Label::new(
                                RichText::new(&ch_line1)
                                    .monospace()
                                    .size(11.0)
                                    .color(ThemeTokens::band_color(b.meta.band)),
                            )
                            .truncate(),
                        );
                        ui.add(
                            egui::Label::new(
                                RichText::new(&ch_line2)
                                    .monospace()
                                    .size(10.5)
                                    .color(ThemeTokens::band_color(b.meta.band)),
                            )
                            .truncate(),
                        );
                    });
                }
                4 => {
                    col_ui.add(
                        egui::Label::new(
                            RichText::new(b.meta.max_phy.short_label())
                                .monospace()
                                .size(11.5)
                                .color(ThemeTokens::TEXT_PRIMARY),
                        )
                        .truncate(),
                    );
                }
                5 => {
                    let rssi_str = b
                        .counters
                        .avg_rssi_dbm()
                        .map(|r| format!("{r} dBm"))
                        .unwrap_or_else(|| "—".into());
                    let rssi_col = match b.counters.avg_rssi_dbm() {
                        Some(r) if r >= -65 => ThemeTokens::STATUS_HEALTHY,
                        Some(r) if r >= -78 => ThemeTokens::STATUS_WARNING,
                        Some(_) => ThemeTokens::STATUS_CRITICAL,
                        None => ThemeTokens::TEXT_MUTED,
                    };
                    col_ui.add(
                        egui::Label::new(
                            RichText::new(rssi_str)
                                .monospace()
                                .size(11.5)
                                .color(rssi_col),
                        )
                        .truncate(),
                    );
                }
                6 => {
                    let sec_lbl = b.meta.security.label();
                    let amends = b.meta.amendments.to_tags().join("/");
                    let sec_col = if b.meta.security.is_weak() {
                        ThemeTokens::STATUS_WARNING
                    } else {
                        ThemeTokens::TEXT_PRIMARY
                    };
                    col_ui.vertical(|ui| {
                        ui.spacing_mut().interact_size.y = 15.0;
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.add(
                            egui::Label::new(
                                RichText::new(sec_lbl).monospace().size(11.0).color(sec_col),
                            )
                            .truncate(),
                        );
                        ui.add(
                            egui::Label::new(
                                RichText::new(&amends).monospace().size(10.5).color(sec_col),
                            )
                            .truncate(),
                        )
                        .on_hover_text(&amends);
                    });
                }
                7 => {
                    let air_line1 = format!(
                        "{:.1}% ({:.1} ms)",
                        b.airtime_pct_of_channel,
                        b.counters.total_airtime_us as f64 / 1000.0
                    );
                    let air_line2 = format!(
                        "Retry {:.1}% ({} pkt)",
                        b.counters.retry_pct(),
                        b.counters.packet_count
                    );
                    col_ui.vertical(|ui| {
                        ui.spacing_mut().interact_size.y = 15.0;
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.add(
                            egui::Label::new(
                                RichText::new(&air_line1)
                                    .monospace()
                                    .size(11.0)
                                    .color(ThemeTokens::TEXT_PRIMARY),
                            )
                            .truncate(),
                        )
                        .on_hover_text(&air_line1);
                        ui.add(
                            egui::Label::new(
                                RichText::new(&air_line2)
                                    .monospace()
                                    .size(10.5)
                                    .color(ThemeTokens::TEXT_SECONDARY),
                            )
                            .truncate(),
                        )
                        .on_hover_text(&air_line2);
                    });
                }
                _ => {}
            });
        })
        .response;

    if is_selected {
        ui.painter().rect_filled(
            egui::Rect::from_min_max(
                frame_resp.rect.min,
                egui::pos2(frame_resp.rect.min.x + 2.0, frame_resp.rect.max.y),
            ),
            CornerRadius::ZERO,
            ThemeTokens::ACCENT_PRIMARY,
        );
    }

    row_resp.context_menu(|ui| {
        if ui.button("Copy BSSID").clicked() {
            copy_req = Some(("BSSID", bssid_str.clone()));
            ui.close_menu();
        }
        if ui.button("Copy SSID").clicked() {
            copy_req = Some(("SSID", b.meta.ssid.clone()));
            ui.close_menu();
        }
        if ui.button("Copy Vendor (OUI)").clicked() {
            copy_req = Some(("Vendor (OUI)", b.meta.vendor_short.clone()));
            ui.close_menu();
        }
    });

    (row_resp.clicked(), copy_req)
}

fn show_stations_and_clusters(ui: &mut Ui, state: &mut RadAirState) {
    let selected_mac = match state.selected {
        SelectedEntity::ProbeStation(m) | SelectedEntity::Client { client: m, .. } => Some(m),
        _ => None,
    };
    let _ = state.cached_matching_stations_and_clusters();
    let Some(cache) = state.cached_station_clusters.as_ref() else {
        return;
    };
    let clusters = &cache.clusters;
    let stations = &cache.stations;
    let mut clicked_cluster_mac: Option<wifi_core::MacAddr> = None;

    if !clusters.is_empty() {
        egui::Frame::new()
            .fill(ThemeTokens::BG_ELEVATED)
            .stroke(Stroke::new(1.0_f32, ThemeTokens::STATUS_WARNING))
            .corner_radius(CornerRadius::ZERO)
            .inner_margin(Margin::symmetric(8, 6))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    let cluster_lbl = if clusters.len() == 1 {
                        "1 IE Cluster".to_owned()
                    } else {
                        format!("{} IE Clusters", clusters.len())
                    };
                    status_dot_label(ui, &cluster_lbl, ThemeTokens::STATUS_WARNING);
                    ui.label(
                        RichText::new(
                            "Stations sharing identical Probe/Assoc structural IE fingerprints (possible MAC randomization):",
                        )
                        .size(11.5)
                        .color(ThemeTokens::TEXT_SECONDARY),
                    );
                });
                ui.add_space(4.0);
                egui::ScrollArea::vertical()
                    .id_salt("ie_clusters_scroll")
                    .max_height(130.0)
                    .show(ui, |ui| {
                        for cl in clusters {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    RichText::new(format!(
                                        "[{}] {} MACs ({} LAA)",
                                        cl.fingerprint,
                                        cl.macs.len(),
                                        cl.randomized_count
                                    ))
                                    .monospace()
                                    .size(11.0)
                                    .color(ThemeTokens::ACCENT_PRIMARY),
                                );
                                if !cl.shared_probed_ssids.is_empty() {
                                    ui.label(
                                        RichText::new(format!(
                                            "Probed: {}",
                                            cl.shared_probed_ssids.join(", ")
                                        ))
                                        .monospace()
                                        .size(11.0)
                                        .color(ThemeTokens::TEXT_PRIMARY),
                                    );
                                }
                                for &mac in cl.macs.iter().take(8) {
                                    if industrial_button(ui, &mac.to_string(), selected_mac == Some(mac))
                                        .clicked()
                                    {
                                        clicked_cluster_mac = Some(mac);
                                    }
                                }
                                if cl.macs.len() > 8 {
                                    ui.label(format!("+{} more in Stations", cl.macs.len() - 8));
                                }
                            });
                        }
                    });
            });
        ui.add_space(6.0);
    }

    if stations.is_empty() {
        ui.centered_and_justified(|ui| {
            ui.label(
                RichText::new(
                    "No client stations or Probe Requests observed matching filter/slice.",
                )
                .size(13.0)
                .color(ThemeTokens::TEXT_MUTED),
            );
        });
        return;
    }

    let sta_hdr_resp = egui::Frame::new()
        .fill(ThemeTokens::BG_CANVAS)
        .stroke(Stroke::NONE)
        .corner_radius(CornerRadius::ZERO)
        .inner_margin(Margin::symmetric(8, 5))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            let titles = [
                "Station MAC",
                "Vendor (OUI)",
                "IE Fingerprint",
                "Probed SSIDs",
                "Associated APs",
                "Probes / Pkts",
                "Last CH / RSSI",
            ];
            weighted_row(ui, 20.0, &STATION_COL_WEIGHTS, |idx, col_ui| {
                if let Some(&lbl) = titles.get(idx) {
                    col_ui.add(
                        egui::Label::new(
                            RichText::new(lbl)
                                .size(11.0)
                                .strong()
                                .color(ThemeTokens::TEXT_SECONDARY),
                        )
                        .truncate(),
                    );
                }
            });
        })
        .response;
    ui.painter().hline(
        sta_hdr_resp.rect.x_range(),
        sta_hdr_resp.rect.bottom(),
        Stroke::new(1.0_f32, ThemeTokens::BORDER_HAIRLINE),
    );

    let (clicked_sta, sta_copy_action) = egui::ScrollArea::vertical()
        .id_salt("stations_probes_scroll")
        .auto_shrink([false, false])
        .show_rows(ui, 32.0, stations.len(), |ui, row_range| {
            let mut clicked = None;
            let mut copy_req: Option<(&'static str, String)> = None;
            for vis_idx in row_range {
                let Some(sta) = stations.get(vis_idx) else {
                    continue;
                };
                let is_sel = selected_mac == Some(sta.mac);
                let row_rect = egui::Rect::from_min_size(
                    ui.cursor().min,
                    egui::vec2(ui.available_width(), 32.0),
                );
                let row_resp = ui.interact(
                    row_rect,
                    ui.make_persistent_id(("station_row", sta.mac)),
                    Sense::click(),
                );
                let row_hovered = row_resp.hovered();
                let mac_lbl = sta.mac.to_string();
                let vendor_copy = sta.vendor_short.clone();
                row_resp.context_menu(|ui| {
                    if ui.button("Copy Station MAC").clicked() {
                        copy_req = Some(("Station MAC", mac_lbl.clone()));
                        ui.close_menu();
                    }
                    if ui.button("Copy Vendor (OUI)").clicked() {
                        copy_req = Some(("Vendor (OUI)", vendor_copy.clone()));
                        ui.close_menu();
                    }
                });
                let fill = if is_sel {
                    ThemeTokens::ACCENT_PRIMARY.gamma_multiply(0.14)
                } else if row_hovered {
                    ThemeTokens::BG_HOVER
                } else if vis_idx % 2 == 1 {
                    ThemeTokens::BG_PANEL
                } else {
                    ThemeTokens::BG_CANVAS
                };
                let sta_frame = egui::Frame::new()
                    .fill(fill)
                    .stroke(Stroke::NONE)
                    .corner_radius(CornerRadius::ZERO)
                    .inner_margin(Margin::symmetric(8, 3))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        weighted_row(ui, 26.0, &STATION_COL_WEIGHTS, |idx, col_ui| match idx {
                            0 => {
                                col_ui.horizontal(|ui| {
                                    let (mac_tag, mac_col, mac_tip) = if sta.is_randomized_mac {
                                        (
                                            "LAA",
                                            ThemeTokens::STATUS_WARNING,
                                            "Locally administered (randomized) MAC address",
                                        )
                                    } else {
                                        (
                                            "OUI",
                                            ThemeTokens::STATUS_HEALTHY,
                                            "Universal burned-in OUI MAC address",
                                        )
                                    };
                                    status_dot_label(ui, mac_tag, mac_col).on_hover_text(mac_tip);
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&mac_lbl)
                                                .monospace()
                                                .size(11.0)
                                                .color(ThemeTokens::TEXT_PRIMARY),
                                        )
                                        .truncate(),
                                    )
                                    .on_hover_text(&mac_lbl);
                                    if hover_copy_icon_button(
                                        ui,
                                        row_hovered,
                                        "Copy Station MAC to clipboard",
                                    ) {
                                        copy_req = Some(("Station MAC", mac_lbl.clone()));
                                    }
                                });
                            }
                            1 => {
                                col_ui
                                    .add(
                                        egui::Label::new(
                                            RichText::new(&sta.vendor_short)
                                                .monospace()
                                                .size(11.0)
                                                .color(ThemeTokens::TEXT_SECONDARY),
                                        )
                                        .truncate(),
                                    )
                                    .on_hover_text(&sta.vendor_short);
                            }
                            2 => {
                                let fp_txt = sta.ie_fingerprint.as_deref().unwrap_or("—");
                                col_ui.add(
                                    egui::Label::new(
                                        RichText::new(fp_txt)
                                            .monospace()
                                            .size(11.0)
                                            .color(ThemeTokens::ACCENT_PRIMARY),
                                    )
                                    .truncate(),
                                );
                            }
                            3 => {
                                let probed = if sta.probed_ssids.is_empty() {
                                    if sta.broadcast_probe_count > 0 {
                                        String::from("<Wildcard Probe>")
                                    } else {
                                        String::from("—")
                                    }
                                } else {
                                    sta.probed_ssids
                                        .iter()
                                        .cloned()
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                };
                                col_ui
                                    .add(
                                        egui::Label::new(
                                            RichText::new(&probed)
                                                .monospace()
                                                .size(11.0)
                                                .color(ThemeTokens::TEXT_PRIMARY),
                                        )
                                        .truncate(),
                                    )
                                    .on_hover_text(&probed);
                            }
                            4 => {
                                let assoc = if sta.associated_bssids.is_empty() {
                                    String::from("Unassociated")
                                } else {
                                    sta.associated_bssids
                                        .iter()
                                        .map(|b| b.to_string())
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                };
                                col_ui
                                    .add(
                                        egui::Label::new(
                                            RichText::new(&assoc)
                                                .monospace()
                                                .size(10.5)
                                                .color(ThemeTokens::TEXT_SECONDARY),
                                        )
                                        .truncate(),
                                    )
                                    .on_hover_text(&assoc);
                            }
                            5 => {
                                col_ui.add(
                                    egui::Label::new(
                                        RichText::new(format!(
                                            "{} / {}",
                                            sta.probe_req_count, sta.total_frames
                                        ))
                                        .monospace()
                                        .size(11.0)
                                        .color(ThemeTokens::TEXT_PRIMARY),
                                    )
                                    .truncate(),
                                );
                            }
                            6 => {
                                let rssi = sta
                                    .last_rssi_dbm
                                    .map(|r| format!("{r} dBm"))
                                    .unwrap_or_else(|| "—".into());
                                col_ui.add(
                                    egui::Label::new(
                                        RichText::new(format!("CH {} · {rssi}", sta.last_channel))
                                            .monospace()
                                            .size(11.0)
                                            .color(ThemeTokens::band_color(sta.last_band)),
                                    )
                                    .truncate(),
                                );
                            }
                            _ => {}
                        });
                    })
                    .response;
                if is_sel {
                    ui.painter().rect_filled(
                        egui::Rect::from_min_max(
                            sta_frame.rect.min,
                            egui::pos2(sta_frame.rect.min.x + 2.0, sta_frame.rect.max.y),
                        ),
                        CornerRadius::ZERO,
                        ThemeTokens::ACCENT_PRIMARY,
                    );
                }
                if row_resp.clicked() {
                    clicked = Some(sta.mac);
                }
            }
            (clicked, copy_req)
        })
        .inner;

    if let Some((label, value)) = sta_copy_action {
        copy_text_with_notice(ui.ctx(), &mut state.status_notice, label, &value);
    }
    if let Some(mac) = clicked_sta.or(clicked_cluster_mac) {
        state.select_entity(SelectedEntity::ProbeStation(mac), false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::build_network_rows;

    fn sample_tree() -> wifi_core::NodeTree {
        let mut state = RadAirState::new();
        state.load_sample_capture();
        state.snapshot.tree.clone()
    }

    #[test]
    fn grouped_and_flat_rows_resolve_without_cloning_and_handle_oob() {
        let tree = sample_tree();
        let expected_bssids: Vec<&BssidNode> = tree
            .channels
            .iter()
            .flat_map(|ch| ch.physical_aps.iter())
            .flat_map(|ap| ap.bssids.iter())
            .collect();
        assert!(!expected_bssids.is_empty());

        let grouped = build_network_rows(&tree, true, NetworkSortColumn::Airtime, true);
        let flat = build_network_rows(&tree, false, NetworkSortColumn::Airtime, true);

        let grouped_bssid_count = grouped
            .iter()
            .filter(|r| matches!(r, NetworkRow::Bssid { .. }))
            .count();
        let header_count = grouped
            .iter()
            .filter(|r| matches!(r, NetworkRow::ApHeader { .. }))
            .count();

        assert_eq!(grouped_bssid_count, expected_bssids.len());
        assert!(
            header_count >= 1,
            "sample capture must include multi-BSSID physical APs with ApHeader rows"
        );
        assert_eq!(flat.len(), expected_bssids.len());
        assert!(flat.iter().all(|r| matches!(r, NetworkRow::Bssid { .. })));

        // Verify ApHeader placement directly precedes `count` Bssid rows belonging to that AP key
        for (idx, row) in grouped.iter().enumerate() {
            if let NetworkRow::ApHeader { count, key, .. } = *row {
                assert!(count > 1);
                for offset in 1..=count {
                    let NetworkRow::Bssid {
                        ch_idx,
                        ap_idx,
                        bssid_idx,
                    } = grouped[idx + offset]
                    else {
                        panic!("expected Bssid row immediately after ApHeader");
                    };
                    let node = resolve_bssid_row(&tree, ch_idx, ap_idx, bssid_idx)
                        .expect("grouped Bssid index must resolve");
                    assert_eq!(node.meta.physical_ap, key);
                }
            }
        }

        // Verify flat resolution covers the exact same BSSID set
        let resolved_macs: Vec<wifi_core::MacAddr> = flat
            .iter()
            .map(|row| match *row {
                NetworkRow::Bssid {
                    ch_idx,
                    ap_idx,
                    bssid_idx,
                } => {
                    resolve_bssid_row(&tree, ch_idx, ap_idx, bssid_idx)
                        .expect("flat Bssid index must resolve")
                        .meta
                        .bssid
                }
                NetworkRow::ApHeader { .. } => unreachable!(),
            })
            .collect();
        for b in &expected_bssids {
            assert!(resolved_macs.contains(&b.meta.bssid));
        }

        // Out-of-bounds indices must safely return None
        assert!(resolve_bssid_row(&tree, usize::MAX, 0, 0).is_none());
        assert!(resolve_bssid_row(&tree, 0, usize::MAX, 0).is_none());
        assert!(resolve_bssid_row(&tree, 0, 0, usize::MAX).is_none());
    }

    #[test]
    fn flat_rows_respect_ascending_and_descending_sort_orders() {
        let tree = sample_tree();

        let desc_rows = build_network_rows(&tree, false, NetworkSortColumn::Airtime, true);
        let desc_airtime: Vec<u64> = desc_rows
            .iter()
            .filter_map(|r| match *r {
                NetworkRow::Bssid {
                    ch_idx,
                    ap_idx,
                    bssid_idx,
                } => resolve_bssid_row(&tree, ch_idx, ap_idx, bssid_idx)
                    .map(|b| b.counters.total_airtime_us),
                NetworkRow::ApHeader { .. } => None,
            })
            .collect();
        assert!(desc_airtime.windows(2).all(|w| w[0] >= w[1]));

        let asc_rows = build_network_rows(&tree, false, NetworkSortColumn::Airtime, false);
        let asc_airtime: Vec<u64> = asc_rows
            .iter()
            .filter_map(|r| match *r {
                NetworkRow::Bssid {
                    ch_idx,
                    ap_idx,
                    bssid_idx,
                } => resolve_bssid_row(&tree, ch_idx, ap_idx, bssid_idx)
                    .map(|b| b.counters.total_airtime_us),
                NetworkRow::ApHeader { .. } => None,
            })
            .collect();
        assert!(asc_airtime.windows(2).all(|w| w[0] <= w[1]));

        let ssid_asc = build_network_rows(&tree, false, NetworkSortColumn::Ssid, false);
        let ssids: Vec<String> = ssid_asc
            .iter()
            .filter_map(|r| match *r {
                NetworkRow::Bssid {
                    ch_idx,
                    ap_idx,
                    bssid_idx,
                } => resolve_bssid_row(&tree, ch_idx, ap_idx, bssid_idx)
                    .map(|b| b.meta.ssid.to_ascii_lowercase()),
                NetworkRow::ApHeader { .. } => None,
            })
            .collect();
        assert!(ssids.windows(2).all(|w| w[0] <= w[1]));
    }

    #[test]
    fn grouped_rows_respect_sort_column_for_ap_group_ordering() {
        let tree = sample_tree();
        let grouped_ssid = build_network_rows(&tree, true, NetworkSortColumn::Ssid, false);
        let group_first_ssids: Vec<String> = grouped_ssid
            .iter()
            .enumerate()
            .filter_map(|(idx, row)| match row {
                NetworkRow::ApHeader { .. } => match grouped_ssid.get(idx + 1).copied()? {
                    NetworkRow::Bssid {
                        ch_idx,
                        ap_idx,
                        bssid_idx,
                    } => resolve_bssid_row(&tree, ch_idx, ap_idx, bssid_idx)
                        .map(|b| b.meta.ssid.to_ascii_lowercase()),
                    _ => None,
                },
                NetworkRow::Bssid { .. } => None,
            })
            .collect();
        assert!(!group_first_ssids.is_empty());
        assert!(group_first_ssids.windows(2).all(|w| w[0] <= w[1]));
    }
}
