// SPDX-License-Identifier: GPL-3.0-or-later
//! View Tab 2: 8-column Networks & Channels Table with 10-nibble Physical AP Grouping.

use std::collections::BTreeSet;

use egui::{CornerRadius, Margin, RichText, Sense, Stroke, Ui};
use wifi_core::{
    BssidNode, FilterQuery, FingerprintCluster, MacAddr, ObservationEngine, StationProfile,
    filter::FilterPredicate,
};

use crate::state::{NetworkSortColumn, NetworksSubView, RadAirState, SelectedEntity};
use crate::theme::ThemeTokens;
use crate::ui::help_text::MetricHelpKey;
use crate::ui::widgets::{explain_banner, industrial_button, status_badge};

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum NetworkRow {
    ApHeader {
        count: usize,
        key: wifi_core::PhysicalApKey,
        ch: u8,
        band: wifi_core::Band,
        airtime_pct: f32,
    },
    Bssid {
        ch_idx: usize,
        ap_idx: usize,
        bssid_idx: usize,
    },
}

pub(crate) fn resolve_bssid_row(
    tree: &wifi_core::NodeTree,
    ch_idx: usize,
    ap_idx: usize,
    bssid_idx: usize,
) -> Option<&BssidNode> {
    tree.channels
        .get(ch_idx)
        .and_then(|ch| ch.physical_aps.get(ap_idx))
        .and_then(|ap| ap.bssids.get(bssid_idx))
}

#[cfg_attr(not(test), allow(dead_code))]
fn build_network_rows(
    tree: &wifi_core::NodeTree,
    group_by_physical_ap: bool,
    sort_column: NetworkSortColumn,
    sort_descending: bool,
) -> Vec<NetworkRow> {
    let empty_critical = BTreeSet::new();
    build_network_rows_with_critical(
        tree,
        group_by_physical_ap,
        sort_column,
        sort_descending,
        &empty_critical,
    )
}

pub(crate) fn build_network_rows_with_critical(
    tree: &wifi_core::NodeTree,
    group_by_physical_ap: bool,
    sort_column: NetworkSortColumn,
    sort_descending: bool,
    critical_bssids: &BTreeSet<MacAddr>,
) -> Vec<NetworkRow> {
    let mut rows: Vec<NetworkRow> = Vec::new();
    if group_by_physical_ap {
        struct ApGroupEntry<'a> {
            ch_idx: usize,
            ap_idx: usize,
            ap: &'a wifi_core::PhysicalApGroupNode,
            bssids: Vec<(usize, &'a BssidNode)>,
        }

        let mut ap_groups: Vec<ApGroupEntry<'_>> = tree
            .channels
            .iter()
            .enumerate()
            .flat_map(|(ch_idx, ch)| {
                ch.physical_aps.iter().enumerate().map(move |(ap_idx, ap)| {
                    let mut ap_bssids: Vec<(usize, &BssidNode)> =
                        ap.bssids.iter().enumerate().collect();
                    ap_bssids.sort_by(|(_, a), (_, b)| {
                        cmp_bssid_nodes(a, b, sort_column, sort_descending, critical_bssids)
                    });
                    ApGroupEntry {
                        ch_idx,
                        ap_idx,
                        ap,
                        bssids: ap_bssids,
                    }
                })
            })
            .collect();
        ap_groups.sort_by(|a, b| match (a.bssids.first(), b.bssids.first()) {
            (Some((_, na)), Some((_, nb))) => {
                cmp_bssid_nodes(na, nb, sort_column, sort_descending, critical_bssids)
                    .then_with(|| a.ap.key.cmp(&b.ap.key))
            }
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => a.ap.key.cmp(&b.ap.key),
        });
        for entry in ap_groups {
            if entry.ap.bssids.len() > 1 {
                rows.push(NetworkRow::ApHeader {
                    count: entry.ap.bssids.len(),
                    key: entry.ap.key,
                    ch: entry.ap.primary_channel,
                    band: entry.ap.band,
                    airtime_pct: entry.ap.airtime_pct_of_channel,
                });
            }
            for (bssid_idx, _) in entry.bssids {
                rows.push(NetworkRow::Bssid {
                    ch_idx: entry.ch_idx,
                    ap_idx: entry.ap_idx,
                    bssid_idx,
                });
            }
        }
    } else {
        let mut bssid_refs: Vec<(usize, usize, usize, &BssidNode)> = tree
            .channels
            .iter()
            .enumerate()
            .flat_map(|(ch_idx, ch)| {
                ch.physical_aps
                    .iter()
                    .enumerate()
                    .flat_map(move |(ap_idx, ap)| {
                        ap.bssids
                            .iter()
                            .enumerate()
                            .map(move |(bssid_idx, b)| (ch_idx, ap_idx, bssid_idx, b))
                    })
            })
            .collect();
        bssid_refs.sort_by(|(_, _, _, a), (_, _, _, b)| {
            cmp_bssid_nodes(a, b, sort_column, sort_descending, critical_bssids)
        });
        for (ch_idx, ap_idx, bssid_idx, _) in bssid_refs {
            rows.push(NetworkRow::Bssid {
                ch_idx,
                ap_idx,
                bssid_idx,
            });
        }
    }
    rows
}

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
    let visible_stations = matching_stations(state);
    let visible_station_count = visible_stations.len();
    let clusters = state.matching_fingerprint_clusters();
    let cluster_count = clusters.len();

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
        if industrial_button(
            ui,
            &format!("Stations & IE Clusters ({visible_station_count})"),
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
        let sta_summary = if visible_station_count != total_stations {
            format!("{visible_station_count}/{total_stations} STAs")
        } else {
            format!("{visible_station_count} STAs")
        };
        ui.label(
            RichText::new(format!(
                "{} BSSID · {} Channels · {} · {} IE Clusters",
                total_bssids,
                state.snapshot.tree.channels.len(),
                sta_summary,
                cluster_count,
            ))
            .monospace()
            .size(12.0)
            .color(ThemeTokens::TEXT_SECONDARY),
        );
    });

    ui.add_space(6.0);

    if state.networks_subview == NetworksSubView::StationsProbes {
        show_stations_and_clusters(ui, state, &clusters, &visible_stations);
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

    let clicked_bssid = egui::ScrollArea::vertical()
        .id_salt("networks_scroll")
        .auto_shrink([false, false])
        .show_rows(ui, 44.0, rows.len(), |ui, row_range| {
            let mut clicked: Option<wifi_core::MacAddr> = None;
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
                            && draw_bssid_row(
                                ui,
                                node,
                                selected_bssid == Some(node.meta.bssid),
                                critical_bssids.contains(&node.meta.bssid),
                            )
                        {
                            clicked = Some(node.meta.bssid);
                        }
                    }
                }
            }
            clicked
        })
        .inner;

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

fn bssid_severity_rank(b: &BssidNode, critical_bssids: &BTreeSet<MacAddr>) -> u8 {
    if critical_bssids.contains(&b.meta.bssid)
        || b.airtime_pct_of_channel > 50.0
        || b.counters.retry_pct() > 40.0
    {
        3
    } else if b.warning_count > 0 || b.meta.security.is_weak() {
        2
    } else {
        1
    }
}

fn cmp_bssid_nodes(
    a: &BssidNode,
    b: &BssidNode,
    col: NetworkSortColumn,
    desc: bool,
    critical_bssids: &BTreeSet<MacAddr>,
) -> std::cmp::Ordering {
    let ord = match col {
        NetworkSortColumn::Status => bssid_severity_rank(a, critical_bssids)
            .cmp(&bssid_severity_rank(b, critical_bssids))
            .then_with(|| a.warning_count.cmp(&b.warning_count)),
        NetworkSortColumn::Ssid => a
            .meta
            .ssid
            .to_ascii_lowercase()
            .cmp(&b.meta.ssid.to_ascii_lowercase()),
        NetworkSortColumn::Bssid => a.meta.bssid.cmp(&b.meta.bssid),
        NetworkSortColumn::Channel => a
            .meta
            .band
            .cmp(&b.meta.band)
            .then_with(|| a.meta.channel.cmp(&b.meta.channel))
            .then_with(|| a.meta.channel_width_mhz.cmp(&b.meta.channel_width_mhz)),
        NetworkSortColumn::Phy => a.meta.max_phy.cmp(&b.meta.max_phy),
        NetworkSortColumn::Rssi => a
            .counters
            .avg_rssi_dbm()
            .unwrap_or(i8::MIN)
            .cmp(&b.counters.avg_rssi_dbm().unwrap_or(i8::MIN)),
        NetworkSortColumn::Security => a.meta.security.label().cmp(b.meta.security.label()),
        NetworkSortColumn::Airtime => a
            .counters
            .total_airtime_us
            .cmp(&b.counters.total_airtime_us),
    };
    if desc { ord.reverse() } else { ord }
}

fn draw_bssid_row(ui: &mut Ui, b: &BssidNode, is_selected: bool, has_critical_obs: bool) -> bool {
    let row_rect =
        egui::Rect::from_min_size(ui.cursor().min, egui::vec2(ui.available_width(), 44.0));
    let row_resp = ui.interact(
        row_rect,
        ui.make_persistent_id(("bssid_row", b.meta.bssid)),
        Sense::click(),
    );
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
                    ui.add(
                        egui::Label::new(
                            RichText::new(b.meta.bssid.to_string())
                                .monospace()
                                .size(11.0)
                                .color(ThemeTokens::TEXT_SECONDARY),
                        )
                        .truncate(),
                    );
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

    row_resp.clicked()
}

fn station_matches_filter(
    state: &RadAirState,
    sta: &StationProfile,
    query: &FilterQuery,
    time_sliced: bool,
    active_stations: &BTreeSet<MacAddr>,
    warn_bssids: &BTreeSet<MacAddr>,
    wids_bssids: &BTreeSet<MacAddr>,
) -> bool {
    let slice_ok = !time_sliced || active_stations.contains(&sta.mac);
    if !slice_ok {
        return false;
    }
    if query.is_empty() {
        return true;
    }
    let mac_str = sta.mac.to_string().to_ascii_lowercase();
    let vendor_str = sta.vendor_short.to_ascii_lowercase();
    let any_assoc_bssid = |pred: &FilterPredicate| {
        sta.associated_bssids
            .iter()
            .any(|&b| state.eval_bssid_predicate(b, pred, warn_bssids, wids_bssids) == Some(true))
    };
    query
        .eval_kleene(|pred| match pred {
            FilterPredicate::FrameKindMatch(_)
            | FilterPredicate::SubtypeContains(_)
            | FilterPredicate::DecryptedOnly => None,
            FilterPredicate::FreeText(q) => Some(
                mac_str.contains(q)
                    || vendor_str.contains(q)
                    || sta
                        .probed_ssids
                        .iter()
                        .any(|s| s.to_ascii_lowercase().contains(q))
                    || any_assoc_bssid(pred),
            ),
            FilterPredicate::SsidContains(q) => Some(
                sta.probed_ssids
                    .iter()
                    .any(|s| s.to_ascii_lowercase().contains(q))
                    || any_assoc_bssid(pred),
            ),
            FilterPredicate::BssidContains(q) => Some(
                mac_str.contains(q)
                    || sta
                        .associated_bssids
                        .iter()
                        .any(|b| b.to_string().to_ascii_lowercase().contains(q)),
            ),
            FilterPredicate::StationContains(q) => Some(mac_str.contains(q)),
            FilterPredicate::VendorContains(q) => Some(vendor_str.contains(q)),
            FilterPredicate::Channel(ch) => Some(sta.last_channel == *ch),
            FilterPredicate::Band(b) => Some(sta.last_band == *b),
            FilterPredicate::MinRssiDbm(min_dbm) => {
                Some(sta.last_rssi_dbm.is_some_and(|r| r >= *min_dbm))
            }
            FilterPredicate::MaxRssiDbm(max_dbm) => {
                Some(sta.last_rssi_dbm.is_some_and(|r| r <= *max_dbm))
            }
            _ => Some(any_assoc_bssid(pred)),
        })
        .unwrap_or(true)
}

pub(crate) fn matching_stations(state: &RadAirState) -> Vec<StationProfile> {
    let query = FilterQuery::parse(&state.filter_text);
    let time_sliced = state.time_range_start_us.is_some() || state.time_range_end_us.is_some();
    let active_stations: BTreeSet<MacAddr> = state
        .snapshot
        .slice
        .by_station
        .keys()
        .map(|&(_, sta)| sta)
        .chain(state.snapshot.slice.active_probe_stations.iter().copied())
        .collect();
    let (warn_bssids, wids_bssids) = state.active_warning_and_wids_bssids();
    let mut stations: Vec<StationProfile> = state
        .analyzer
        .station_tracker
        .profiles()
        .filter(|p| {
            station_matches_filter(
                state,
                p,
                &query,
                time_sliced,
                &active_stations,
                &warn_bssids,
                &wids_bssids,
            )
        })
        .cloned()
        .collect();
    stations.sort_by(|a, b| {
        b.total_frames
            .cmp(&a.total_frames)
            .then_with(|| b.probe_req_count.cmp(&a.probe_req_count))
            .then_with(|| a.mac.cmp(&b.mac))
    });
    stations
}

fn show_stations_and_clusters(
    ui: &mut Ui,
    state: &mut RadAirState,
    clusters: &[FingerprintCluster],
    stations: &[StationProfile],
) {
    let selected_mac = match state.selected {
        SelectedEntity::ProbeStation(m) | SelectedEntity::Client { client: m, .. } => Some(m),
        _ => None,
    };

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
                                state.select_entity(SelectedEntity::ProbeStation(mac), false);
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

    if let Some(mac) = clicked_sta {
        state.select_entity(SelectedEntity::ProbeStation(mac), false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
