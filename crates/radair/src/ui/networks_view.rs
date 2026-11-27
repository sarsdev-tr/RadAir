// SPDX-License-Identifier: GPL-3.0-or-later
//! View Tab 2: 8-column Networks & Channels Table with 10-nibble Physical AP Grouping.

use egui::{CornerRadius, Margin, RichText, Sense, Stroke, Ui};
use wifi_core::{BssidNode, ObservationEngine};

use crate::state::{
    NetworkRow, NetworkSortColumn, NetworksSubView, RadAirState, SelectedEntity,
    build_network_rows_with_critical, resolve_bssid_row,
};
use crate::theme::ThemeTokens;
use crate::ui::help_text::MetricHelpKey;
use crate::ui::widgets::{
    compact_copy_button, copy_text_with_notice, explain_banner, industrial_button, status_badge,
};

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

    ui.horizontal(|ui| {
        if industrial_button(
            ui,
            "Physical AP Grouped (10-Nibble)",
            state.networks_subview == NetworksSubView::GroupedAp,
        )
        .on_hover_text(
            "Groups co-located virtual BSSIDs sharing the same first 10 MAC hex nibbles (40-bit prefix) on the same RF band.",
        )
        .clicked()
        {
            state.networks_subview = NetworksSubView::GroupedAp;
        }
        if industrial_button(
            ui,
            "Flat BSSID Table",
            state.networks_subview == NetworksSubView::FlatBssid,
        )
        .clicked()
        {
            state.networks_subview = NetworksSubView::FlatBssid;
        }
        let sta_tab_lbl = match cached_counts {
            Some((vis_cnt, _)) => format!("Stations & IE Clusters ({vis_cnt})"),
            None => format!("Stations & IE Clusters ({total_stations})"),
        };
        if industrial_button(
            ui,
            &sta_tab_lbl,
            state.networks_subview == NetworksSubView::StationsProbes,
        )
        .on_hover_text(
            "Inspects client stations, Probe Request SSID histories, and IE-fingerprinted Randomized-MAC clusters.",
        )
        .clicked()
        {
            state.networks_subview = NetworksSubView::StationsProbes;
        }
        ui.separator();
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

    // Header Row (Exact 8 clickable sortable columns per DESIGN.md)
    egui::Frame::new()
        .fill(ThemeTokens::BG_ELEVATED)
        .stroke(Stroke::new(1.0_f32, ThemeTokens::BORDER_HAIRLINE))
        .corner_radius(CornerRadius::ZERO)
        .inner_margin(Margin::symmetric(8, 5))
        .show(ui, |ui| {
            ui.columns(8, |cols| {
                hdr(&mut cols[0], state, NetworkSortColumn::Status, "STATUS");
                hdr(
                    &mut cols[1],
                    state,
                    NetworkSortColumn::Ssid,
                    "SSID / AP NAME",
                );
                hdr(
                    &mut cols[2],
                    state,
                    NetworkSortColumn::Bssid,
                    "BSSID & VENDOR",
                );
                hdr(
                    &mut cols[3],
                    state,
                    NetworkSortColumn::Channel,
                    "CHANNEL (WIDTH)",
                );
                hdr(&mut cols[4], state, NetworkSortColumn::Phy, "PHY");
                hdr(&mut cols[5], state, NetworkSortColumn::Rssi, "RSSI");
                hdr(&mut cols[6], state, NetworkSortColumn::Security, "SECURITY");
                hdr(
                    &mut cols[7],
                    state,
                    NetworkSortColumn::Airtime,
                    "AIRTIME / RETRY",
                );
            });
        });

    let critical_bssids = ObservationEngine::critical_bssids(&state.snapshot.observations);
    let rows = build_network_rows_with_critical(
        &state.snapshot.tree,
        state.networks_subview == NetworksSubView::GroupedAp,
        state.sort_column,
        state.sort_descending,
        &critical_bssids,
    );
    let selected_bssid = match state.selected {
        SelectedEntity::Bssid(mac) => Some(mac),
        _ => None,
    };

    let (clicked_bssid, copy_action) = egui::ScrollArea::vertical()
        .id_salt("networks_scroll")
        .auto_shrink([false, false])
        .show_rows(ui, 44.0, rows.len(), |ui, row_range| {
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
                        egui::Frame::new()
                            .fill(ThemeTokens::BG_INPUT)
                            .stroke(Stroke::new(1.0_f32, ThemeTokens::BORDER_HAIRLINE))
                            .inner_margin(Margin::symmetric(8, 4))
                            .show(ui, |ui| {
                                ui.set_min_height(34.0);
                                ui.set_max_height(34.0);
                                ui.horizontal_centered(|ui| {
                                    status_badge(
                                        ui,
                                        &format!("{count} SSID"),
                                        ThemeTokens::ACCENT_PRIMARY,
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
                            });
                    }
                    NetworkRow::Bssid {
                        ch_idx,
                        ap_idx,
                        bssid_idx,
                    } => {
                        if let Some(node) =
                            resolve_bssid_row(&state.snapshot.tree, ch_idx, ap_idx, bssid_idx)
                        {
                            let (row_clicked, row_copy) = draw_bssid_row(
                                ui,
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
    let label = if is_active {
        let arrow = if state.sort_descending {
            " ▼"
        } else {
            " ▲"
        };
        format!("{text}{arrow}")
    } else {
        text.to_owned()
    };
    let color = if is_active {
        ThemeTokens::ACCENT_PRIMARY
    } else {
        ThemeTokens::TEXT_SECONDARY
    };
    let resp = ui
        .add(
            egui::Label::new(RichText::new(label).size(10.5).strong().color(color))
                .sense(Sense::click()),
        )
        .on_hover_text("Click to sort");
    if resp.clicked() {
        state.toggle_sort(col);
    }
}

fn draw_bssid_row(
    ui: &mut Ui,
    b: &BssidNode,
    is_selected: bool,
    has_critical_obs: bool,
) -> (bool, Option<(&'static str, String)>) {
    let mut copy_req: Option<(&'static str, String)> = None;
    let bssid_str = b.meta.bssid.to_string();
    let row_rect =
        egui::Rect::from_min_size(ui.cursor().min, egui::vec2(ui.available_width(), 44.0));
    let row_resp = ui.interact(
        row_rect,
        ui.make_persistent_id(("bssid_row", b.meta.bssid)),
        Sense::click(),
    );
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
    let fill = if is_selected {
        ThemeTokens::ACCENT_PRIMARY.gamma_multiply(0.14)
    } else if row_resp.hovered() {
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
            ui.set_min_height(34.0);
            ui.set_max_height(34.0);
            ui.columns(8, |cols| {
                // 1. Status
                cols[0].horizontal(|ui| {
                    let retry = b.counters.retry_pct();
                    if has_critical_obs || b.airtime_pct_of_channel > 50.0 || retry > 40.0 {
                        status_badge(ui, "CRIT", ThemeTokens::STATUS_CRITICAL);
                    } else if b.warning_count > 0 {
                        status_badge(
                            ui,
                            &format!("WARN {}", b.warning_count),
                            ThemeTokens::STATUS_WARNING,
                        );
                    } else {
                        status_badge(ui, "OK", ThemeTokens::STATUS_HEALTHY);
                    }
                });

                // 2. SSID / Hostname
                let title = if let Some(ref host) = b.meta.ap_hostname {
                    format!("{} [{}]", b.meta.ssid, host)
                } else {
                    b.meta.ssid.clone()
                };
                cols[1]
                    .add(
                        egui::Label::new(
                            RichText::new(&title)
                                .strong()
                                .color(ThemeTokens::TEXT_PRIMARY),
                        )
                        .truncate(),
                    )
                    .on_hover_text(&title);

                // 3. BSSID & Vendor
                cols[2].vertical(|ui| {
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
                        );
                        if compact_copy_button(ui, "Copy BSSID to clipboard") {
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

                // 4. Channel & Width
                let ch_line1 = format!("CH {} ({})", b.meta.channel, b.meta.band.label());
                let ch_line2 = format!("{} MHz", b.meta.channel_width_mhz);
                cols[3].vertical(|ui| {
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

                // 5. PHY
                cols[4].add(
                    egui::Label::new(
                        RichText::new(b.meta.max_phy.short_label())
                            .monospace()
                            .size(11.5)
                            .color(ThemeTokens::TEXT_PRIMARY),
                    )
                    .truncate(),
                );

                // 6. RSSI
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
                cols[5].add(
                    egui::Label::new(
                        RichText::new(rssi_str)
                            .monospace()
                            .size(11.5)
                            .color(rssi_col),
                    )
                    .truncate(),
                );

                // 7. Security & Amendments
                let sec_lbl = b.meta.security.label();
                let amends = b.meta.amendments.to_tags().join("/");
                let sec_col = if b.meta.security.is_weak() {
                    ThemeTokens::STATUS_WARNING
                } else {
                    ThemeTokens::TEXT_PRIMARY
                };
                cols[6].vertical(|ui| {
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

                // 8. Airtime % & Retry %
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
                cols[7].vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 1.0;
                    ui.add(
                        egui::Label::new(
                            RichText::new(&air_line1)
                                .monospace()
                                .size(11.0)
                                .color(ThemeTokens::TEXT_PRIMARY),
                        )
                        .truncate(),
                    );
                    ui.add(
                        egui::Label::new(
                            RichText::new(&air_line2)
                                .monospace()
                                .size(10.5)
                                .color(ThemeTokens::TEXT_SECONDARY),
                        )
                        .truncate(),
                    );
                });
            });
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
                    status_badge(
                        ui,
                        &format!("{} IE CLUSTERS", clusters.len()),
                        ThemeTokens::STATUS_WARNING,
                    );
                    ui.label(
                        RichText::new(
                            "Stations sharing identical Probe/Assoc structural IE fingerprints (possible MAC randomization):",
                        )
                        .size(11.5)
                        .color(ThemeTokens::TEXT_SECONDARY),
                    );
                });
                ui.add_space(4.0);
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
                        for &mac in &cl.macs {
                            if industrial_button(ui, &mac.to_string(), selected_mac == Some(mac))
                                .clicked()
                            {
                                clicked_cluster_mac = Some(mac);
                            }
                        }
                    });
                }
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

    egui::Frame::new()
        .fill(ThemeTokens::BG_ELEVATED)
        .stroke(Stroke::new(1.0_f32, ThemeTokens::BORDER_HAIRLINE))
        .corner_radius(CornerRadius::ZERO)
        .inner_margin(Margin::symmetric(8, 5))
        .show(ui, |ui| {
            ui.columns(7, |cols| {
                for (idx, lbl) in [
                    "STATION MAC / TYPE",
                    "VENDOR (OUI)",
                    "IE FINGERPRINT",
                    "PROBED SSIDs",
                    "ASSOCIATED APs",
                    "PROBES / PKTS",
                    "LAST CH / RSSI",
                ]
                .into_iter()
                .enumerate()
                {
                    cols[idx].add(
                        egui::Label::new(
                            RichText::new(lbl)
                                .size(10.5)
                                .strong()
                                .color(ThemeTokens::TEXT_SECONDARY),
                        )
                        .truncate(),
                    );
                }
            });
        });

    let clicked_sta = egui::ScrollArea::vertical()
        .id_salt("stations_probes_scroll")
        .auto_shrink([false, false])
        .show_rows(ui, 36.0, stations.len(), |ui, row_range| {
            let mut clicked = None;
            for vis_idx in row_range {
                let Some(sta) = stations.get(vis_idx) else {
                    continue;
                };
                let is_sel = selected_mac == Some(sta.mac);
                let row_rect = egui::Rect::from_min_size(
                    ui.cursor().min,
                    egui::vec2(ui.available_width(), 36.0),
                );
                let row_resp = ui.interact(
                    row_rect,
                    ui.make_persistent_id(("station_row", sta.mac)),
                    Sense::click(),
                );
                let fill = if is_sel {
                    ThemeTokens::ACCENT_PRIMARY.gamma_multiply(0.14)
                } else if row_resp.hovered() {
                    ThemeTokens::BG_HOVER
                } else {
                    ThemeTokens::BG_PANEL
                };
                let border = if is_sel {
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
                        ui.set_min_height(26.0);
                        ui.set_max_height(26.0);
                        ui.columns(7, |cols| {
                            cols[0].horizontal(|ui| {
                                if sta.is_randomized_mac {
                                    status_badge(ui, "LAA", ThemeTokens::STATUS_WARNING);
                                } else {
                                    status_badge(ui, "OUI", ThemeTokens::STATUS_HEALTHY);
                                }
                                let mac_lbl = sta.mac.to_string();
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
                            });
                            cols[1].add(
                                egui::Label::new(
                                    RichText::new(&sta.vendor_short)
                                        .monospace()
                                        .size(11.0)
                                        .color(ThemeTokens::TEXT_SECONDARY),
                                )
                                .truncate(),
                            );
                            let fp_txt = sta.ie_fingerprint.as_deref().unwrap_or("—");
                            cols[2].add(
                                egui::Label::new(
                                    RichText::new(fp_txt)
                                        .monospace()
                                        .size(11.0)
                                        .color(ThemeTokens::ACCENT_PRIMARY),
                                )
                                .truncate(),
                            );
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
                            cols[3]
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
                            let assoc = if sta.associated_bssids.is_empty() {
                                String::from("Unassociated")
                            } else {
                                sta.associated_bssids
                                    .iter()
                                    .map(|b| b.to_string())
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            };
                            cols[4]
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
                            cols[5].add(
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
                            let rssi = sta
                                .last_rssi_dbm
                                .map(|r| format!("{r} dBm"))
                                .unwrap_or_else(|| "—".into());
                            cols[6].add(
                                egui::Label::new(
                                    RichText::new(format!("CH {} · {rssi}", sta.last_channel))
                                        .monospace()
                                        .size(11.0)
                                        .color(ThemeTokens::band_color(sta.last_band)),
                                )
                                .truncate(),
                            );
                        });
                    });
                if row_resp.clicked() {
                    clicked = Some(sta.mac);
                }
            }
            clicked
        })
        .inner;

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
