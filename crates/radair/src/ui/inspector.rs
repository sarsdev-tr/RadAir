// SPDX-License-Identifier: GPL-3.0-or-later
//! 360px right-hand context inspector drawer (hidden when nothing is selected).

use egui::{Margin, RichText, Stroke, Ui};
use wifi_core::{ByteRole, DecodedIe, MacAddr, VendorIeKey, confidence_for_channel};

use crate::state::{InspectorTab, RadAirState, SelectedEntity};
use crate::theme::{ThemeTokens, semibold_family};
use crate::ui::help_text::{MetricHelpKey, help_text};
use crate::ui::widgets::{
    compact_button, confidence_badge, copy_text_with_notice, explain_banner,
    friendly_observation_name, hover_copy_icon_button, industrial_button, mode_tab,
    status_dot_label, truncate_label,
};

pub fn show(ui: &mut Ui, state: &mut RadAirState) {
    let selected = state.selected.clone();
    if selected == SelectedEntity::None {
        return;
    }
    if state.what_if_enabled && state.what_if_config.is_active() {
        let _ = state.ensure_what_if_cache();
    }

    // Top Header + Close Button
    ui.horizontal(|ui| {
        let heading = match &selected {
            SelectedEntity::None => String::new(),
            SelectedEntity::Channel(band, ch) => format!("Channel {ch} ({})", band.label()),
            SelectedEntity::Bssid(bssid) => state
                .analyzer
                .catalog
                .get(bssid)
                .map(|m| format!("AP: {}", m.ssid))
                .unwrap_or_else(|| bssid.to_string()),
            SelectedEntity::Client { client, .. } | SelectedEntity::ProbeStation(client) => {
                format!("Station: {client}")
            }
            SelectedEntity::VendorIe(k) => {
                format!(
                    "0xDD {:02X}:{:02X}:{:02X} ({})",
                    k.oui[0],
                    k.oui[1],
                    k.oui[2],
                    k.vendor_type_label()
                )
            }
        };
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if compact_button(ui, "×", false)
                .on_hover_text("Close inspector (Esc)")
                .clicked()
            {
                state.selected = SelectedEntity::None;
            }
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(&heading)
                            .strong()
                            .size(14.0)
                            .color(ThemeTokens::TEXT_PRIMARY),
                    )
                    .truncate(),
                )
                .on_hover_text(&heading);
            });
        });
    });

    ui.add_space(6.0);
    // 3 compact entity-aware sub-tabs fitting cleanly on a single row at 320-360 px
    let (tab1, tab2, tab3) = match &selected {
        SelectedEntity::Client { .. } => ("Overview", "PHY & Airtime", "Forensics"),
        SelectedEntity::ProbeStation(_) => ("Overview", "Radio & APs", "IE Profile"),
        SelectedEntity::VendorIe(_) => ("Overview", "Fields & TLV", "Hex & Diff"),
        _ => ("Overview", "PHY & Airtime", "IE & Hex"),
    };
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        if mode_tab(
            ui,
            tab1,
            state.inspector_tab == InspectorTab::OverviewHealth,
        )
        .clicked()
        {
            state.inspector_tab = InspectorTab::OverviewHealth;
        }
        if mode_tab(ui, tab2, state.inspector_tab == InspectorTab::AirtimePhy).clicked() {
            state.inspector_tab = InspectorTab::AirtimePhy;
        }
        if mode_tab(ui, tab3, state.inspector_tab == InspectorTab::IeHex).clicked() {
            state.inspector_tab = InspectorTab::IeHex;
        }
    });

    ui.separator();

    if state.what_if_enabled && state.what_if_config.is_active() {
        status_dot_label(ui, "What-If simulated", ThemeTokens::ACCENT_PRIMARY);
        ui.add_space(4.0);
    }

    explain_banner(
        ui,
        state.config.explain_mode,
        MetricHelpKey::InspectorDrawer,
    );

    egui::ScrollArea::vertical()
        .id_salt("inspector_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| match &selected {
            SelectedEntity::None => {}
            SelectedEntity::Channel(band, ch) => show_channel_inspector(ui, state, *band, *ch),
            SelectedEntity::Bssid(bssid) => show_bssid_inspector(ui, state, *bssid),
            SelectedEntity::Client { bssid, client } => {
                show_client_inspector(ui, state, *bssid, *client)
            }
            SelectedEntity::ProbeStation(client) => {
                show_probe_station_inspector(ui, state, *client)
            }
            SelectedEntity::VendorIe(key) => show_vendor_ie_inspector(ui, state, *key),
        });
}

fn show_channel_inspector(ui: &mut Ui, state: &mut RadAirState, band: wifi_core::Band, ch_num: u8) {
    let Some(ch) = state
        .active_tree()
        .channels
        .iter()
        .find(|c| c.band == band && c.channel == ch_num)
        .cloned()
    else {
        ui.label("No channel telemetry in this time slice.");
        return;
    };

    match state.inspector_tab {
        InspectorTab::OverviewHealth => {
            kv_row(
                ui,
                "Channel / Band",
                &format!("CH {} ({})", ch.channel, ch.band.label()),
            );
            kv_row(ui, "Channel Util", &format!("{:.1}%", ch.utilization_pct));
            kv_row(ui, "Physical Radios", &format!("{}", ch.physical_aps.len()));
            let conf = confidence_for_channel(&state.snapshot.quality, band, ch_num);
            ui.horizontal_wrapped(|ui| {
                confidence_badge(ui, &conf);
                if state.config.explain_mode {
                    ui.label(
                        RichText::new("Confidence?")
                            .size(11.0)
                            .color(ThemeTokens::ACCENT_PRIMARY),
                    )
                    .on_hover_text(help_text(MetricHelpKey::MeasurementConfidence));
                }
            });
            let cov_src = match state.snapshot.quality.coverage_source.label() {
                "inferred_buckets" => "inferred from 1s buckets",
                "dwell_csv" => "from dwell log",
                "radiotap" => "from radiotap dwell",
                other => other,
            };
            kv_row(
                ui,
                "Dwell Coverage",
                &format!("{:.1}% ({cov_src})", conf.coverage_pct),
            );
            kv_row(ui, "Est. Seq Loss", &format!("{:.1}%", conf.est_loss_pct));
            if state.config.explain_mode {
                ui.add(
                    egui::Label::new(
                        RichText::new(format!(
                            "{} {}",
                            help_text(MetricHelpKey::DwellCoverage),
                            help_text(MetricHelpKey::SequenceLoss)
                        ))
                        .size(10.5)
                        .color(ThemeTokens::TEXT_MUTED),
                    )
                    .wrap(),
                );
            }
            kv_row(
                ui,
                "Rate-Missing",
                &format!("{:.1}%", conf.rate_estimated_pct),
            );
            if let Some(u) = state
                .unexplained
                .channels
                .iter()
                .find(|c| c.band == band && c.channel == ch_num)
            {
                ui.add_space(4.0);
                kv_row(
                    ui,
                    "QBSS Median / PHY",
                    &format!(
                        "{:.1}% / {:.1}%",
                        u.qbss_median_util_pct, u.computed_util_pct
                    ),
                );
                kv_row(
                    ui,
                    "Unexplained Gap",
                    &format!("{:.1} pp", u.unexplained_pct),
                );
                ui.add(
                    egui::Label::new(
                        RichText::new(u.diagnostic_note)
                            .size(11.0)
                            .color(ThemeTokens::TEXT_SECONDARY),
                    )
                    .wrap(),
                );
            }
            ui.add_space(8.0);
            show_matching_observations(ui, state, Some((band, ch_num)), None, None);
        }
        InspectorTab::AirtimePhy => {
            show_airtime_breakdown(ui, &ch.counters);
        }
        InspectorTab::IeHex => {
            ui.add(
                egui::Label::new(
                    RichText::new(
                        "Select a BSSID in this channel to inspect its IEs and 0xDD vendor bytes.",
                    )
                    .size(12.0)
                    .color(ThemeTokens::TEXT_SECONDARY),
                )
                .wrap(),
            );
            ui.add_space(6.0);
            for ap in &ch.physical_aps {
                for b in &ap.bssids {
                    let full = format!("{} ({})", b.meta.ssid, b.meta.bssid);
                    if industrial_button(ui, &truncate_label(&full, 36), false)
                        .on_hover_text(&full)
                        .clicked()
                    {
                        state.select_entity(SelectedEntity::Bssid(b.meta.bssid), true);
                    }
                }
            }
        }
    }
}

fn find_bssid_node(tree: &wifi_core::NodeTree, bssid: MacAddr) -> Option<&wifi_core::BssidNode> {
    tree.channels
        .iter()
        .flat_map(|ch| ch.physical_aps.iter())
        .flat_map(|ap| ap.bssids.iter())
        .find(|b| b.meta.bssid == bssid)
}

fn show_bssid_inspector(ui: &mut Ui, state: &mut RadAirState, bssid: MacAddr) {
    let Some(node) = find_bssid_node(state.active_tree(), bssid).cloned() else {
        ui.label("Selected BSSID has no frames in this time slice.");
        return;
    };

    match state.inspector_tab {
        InspectorTab::OverviewHealth => {
            kv_row_copyable(ui, &mut state.status_notice, "SSID", &node.meta.ssid);
            kv_row_copyable(
                ui,
                &mut state.status_notice,
                "BSSID",
                &node.meta.bssid.to_string(),
            );
            kv_row_copyable(
                ui,
                &mut state.status_notice,
                "Vendor (OUI)",
                &node.meta.vendor_short,
            );
            if let Some(ref host) = node.meta.ap_hostname {
                kv_row(ui, "AP Hostname", host);
            }
            kv_row(
                ui,
                "Channel / Width",
                &format!(
                    "CH {} ({}) · {} MHz",
                    node.meta.channel,
                    node.meta.band.label(),
                    node.meta.channel_width_mhz
                ),
            );
            kv_row(ui, "Security", node.meta.security.label());
            kv_row(ui, "Amendments", &node.meta.amendments.to_tags().join(" "));
            let ch_conf =
                confidence_for_channel(&state.snapshot.quality, node.meta.band, node.meta.channel);
            confidence_badge(ui, &ch_conf);
            if let Some(bi) = node.meta.beacon_interval_tu {
                kv_row(
                    ui,
                    "Beacon Interval",
                    &format!("{bi} TU ({:.1} ms)", f32::from(bi) * 1.024),
                );
            }
            if node.meta.decloaked_from_hidden {
                status_dot_label(ui, "Hidden SSID de-cloaked", ThemeTokens::ACCENT_PRIMARY);
            }
            if node.meta.is_nontransmitted_mbssid {
                status_dot_label(ui, "6 GHz Multi-BSSID (0x47)", ThemeTokens::BAND_6GHZ);
            }
            if node.meta.tsf_skew_detected {
                status_dot_label(
                    ui,
                    &format!("TSF clock skew ({}x)", node.meta.tsf_rollback_count),
                    ThemeTokens::STATUS_CRITICAL,
                );
            }
            if let Some(color) = node.meta.bss_color {
                kv_row(ui, "Wi-Fi 6 BSS Color", &color.to_string());
            }
            if let Some(mld) = node.meta.mld_mac {
                let mld_label = match node.meta.mld_link_id {
                    Some(link) => format!("{mld} (link {link})"),
                    None => mld.to_string(),
                };
                kv_row_copyable(ui, &mut state.status_notice, "Wi-Fi 7 MLD MAC", &mld_label);
            }
            if let Some(bm) = node.meta.eht_disabled_subchannel_bitmap
                && bm != 0
            {
                kv_row(ui, "EHT Punctured Subchannels", &format!("0x{bm:04X}"));
            }
            if !node.meta.is_hidden_ssid
                && !node.meta.ssid.trim().is_empty()
                && node.meta.ssid != "<Unknown SSID>"
            {
                let ssid = node.meta.ssid.clone();
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| match state.is_bssid_authorized(&ssid, bssid) {
                    Some(true) => {
                        status_dot_label(ui, "Authorized AP", ThemeTokens::STATUS_HEALTHY);
                        if industrial_button(ui, "Revoke Allowlist", false)
                            .on_hover_text(
                                "Remove this BSSID from the persistent SSID allowlist in config.toml",
                            )
                            .clicked()
                        {
                            state.revoke_authorized_bssid_for_ssid(&ssid, bssid);
                        }
                    }
                    Some(false) => {
                        status_dot_label(ui, "Unauthorized rogue", ThemeTokens::STATUS_CRITICAL);
                        if industrial_button(ui, "Authorize BSSID", false)
                            .on_hover_text(
                                "Add this BSSID to the trusted SSID allowlist in config.toml",
                            )
                            .clicked()
                        {
                            state.authorize_bssid_for_ssid(&ssid, bssid);
                        }
                    }
                    None => {
                        status_dot_label(ui, "Allowlist: unconfigured", ThemeTokens::TEXT_MUTED);
                        if industrial_button(ui, "Authorize BSSID", false)
                            .on_hover_text(
                                "Create an SSID allowlist in config.toml and trust this BSSID",
                            )
                            .clicked()
                        {
                            state.authorize_bssid_for_ssid(&ssid, bssid);
                        }
                    }
                });
            }

            // Multi-BSSID siblings sharing the same 10-nibble PhysicalApKey in the active view
            let siblings: Vec<(MacAddr, String)> = state
                .active_tree()
                .channels
                .iter()
                .flat_map(|ch| ch.physical_aps.iter())
                .flat_map(|ap| ap.bssids.iter())
                .filter(|b| {
                    b.meta.physical_ap == node.meta.physical_ap
                        && b.meta.band == node.meta.band
                        && b.meta.bssid != bssid
                })
                .map(|b| (b.meta.bssid, b.meta.ssid.clone()))
                .collect();

            if !siblings.is_empty() {
                ui.add_space(10.0);
                ui.label(
                    RichText::new(format!("Co-located Radio VAPs ({})", node.meta.physical_ap))
                        .size(11.0)
                        .strong()
                        .color(ThemeTokens::TEXT_SECONDARY),
                )
                .on_hover_text(
                    "BSSIDs sharing the first 10 MAC hex nibbles on the same band are grouped as virtual APs on the same physical radio.",
                );
                for (sib, sib_ssid) in siblings {
                    let full = format!("{sib_ssid} ({sib})");
                    if industrial_button(ui, &truncate_label(&full, 36), false)
                        .on_hover_text(&full)
                        .clicked()
                    {
                        state.select_entity(SelectedEntity::Bssid(sib), false);
                    }
                }
            }

            ui.add_space(10.0);
            show_matching_observations(ui, state, None, Some(bssid), None);
        }
        InspectorTab::AirtimePhy => {
            kv_row(ui, "Max PHY", node.meta.max_phy.short_label());
            kv_row(
                ui,
                "Channel Share",
                &format!("{:.1}%", node.airtime_pct_of_channel),
            );
            if let (Some(sta_cnt), Some(util)) =
                (node.meta.qbss_station_count, node.meta.qbss_util_pct)
            {
                kv_row(ui, "QBSS Load", &format!("{sta_cnt} STA · {util:.1}%"));
            }
            ui.add_space(6.0);
            show_airtime_breakdown(ui, &node.counters);

            if !node.clients.is_empty() {
                ui.add_space(10.0);
                ui.label(
                    RichText::new(format!("Associated Stations ({})", node.clients.len()))
                        .size(11.0)
                        .strong()
                        .color(ThemeTokens::TEXT_SECONDARY),
                );
                for cl in &node.clients {
                    let lbl = format!(
                        "{} ({}) - {:.1}% · Retry {:.0}%",
                        cl.vendor_short,
                        cl.mac,
                        cl.airtime_pct_of_channel,
                        cl.counters.retry_pct()
                    );
                    if industrial_button(ui, &truncate_label(&lbl, 36), false)
                        .on_hover_text(&lbl)
                        .clicked()
                    {
                        state.select_entity(
                            SelectedEntity::Client {
                                bssid,
                                client: cl.mac,
                            },
                            false,
                        );
                    }
                }
            }
        }
        InspectorTab::IeHex => {
            if node.meta.has_truncated_ie {
                status_dot_label(ui, "Partial: truncated IE", ThemeTokens::STATUS_WARNING);
                ui.add_space(4.0);
            }
            ui.label(
                RichText::new(format!(
                    "Information Elements ({})",
                    node.meta.latest_ies.len()
                ))
                .size(11.0)
                .strong()
                .color(ThemeTokens::TEXT_SECONDARY),
            );
            ui.add_space(4.0);
            for (idx, ie) in node.meta.latest_ies.iter().enumerate() {
                render_ie_entry(ui, &mut state.status_notice, bssid, ie, idx);
            }

            // Also list tracked 0xDD records for this BSSID with mutation highlights
            let mut_records: Vec<_> = state
                .analyzer
                .vendor_tracker
                .records()
                .filter(|r| r.key.bssid == bssid)
                .cloned()
                .collect();
            if !mut_records.is_empty() {
                ui.add_space(10.0);
                ui.label(
                    RichText::new("0xDD Payload Mutation Forensics")
                        .size(11.0)
                        .strong()
                        .color(ThemeTokens::ACCENT_PRIMARY),
                );
                for rec in &mut_records {
                    render_vendor_mutation_card(ui, rec);
                }
            }
        }
    }
}

fn show_client_inspector(
    ui: &mut Ui,
    state: &mut RadAirState,
    bssid: MacAddr,
    client_mac: MacAddr,
) {
    let (ap_ssid, cl) = match find_bssid_node(state.active_tree(), bssid) {
        Some(ap) => (
            Some(ap.meta.ssid.clone()),
            ap.clients.iter().find(|c| c.mac == client_mac).cloned(),
        ),
        None => (None, None),
    };
    if let Some(ref ssid) = ap_ssid {
        let back_full = format!("← Back to AP ({ssid})");
        if industrial_button(ui, &truncate_label(&back_full, 32), false)
            .on_hover_text(format!("Back to AP {ssid} ({bssid})"))
            .clicked()
        {
            state.select_entity(SelectedEntity::Bssid(bssid), false);
        }
        ui.add_space(6.0);
    }

    let Some(cl) = cl else {
        kv_row_copyable(
            ui,
            &mut state.status_notice,
            "Station MAC",
            &client_mac.to_string(),
        );
        ui.add_space(4.0);
        ui.add(
            egui::Label::new(
                RichText::new("Station observed zero frames in this time slice.")
                    .size(11.5)
                    .color(ThemeTokens::TEXT_MUTED),
            )
            .wrap(),
        );
        ui.add_space(6.0);
        show_station_forensics_block(ui, state, client_mac);
        ui.add_space(8.0);
        show_matching_observations(ui, state, None, None, Some(client_mac));
        return;
    };

    match state.inspector_tab {
        InspectorTab::OverviewHealth => {
            kv_row_copyable(
                ui,
                &mut state.status_notice,
                "Station MAC",
                &cl.mac.to_string(),
            );
            kv_row_copyable(ui, &mut state.status_notice, "Vendor", &cl.vendor_short);
            kv_row(
                ui,
                "Channel Share",
                &format!("{:.1}%", cl.airtime_pct_of_channel),
            );
            ui.add_space(8.0);
            show_matching_observations(ui, state, None, None, Some(client_mac));
        }
        InspectorTab::AirtimePhy => {
            kv_row(
                ui,
                "Channel Share",
                &format!("{:.1}%", cl.airtime_pct_of_channel),
            );
            ui.add_space(6.0);
            show_airtime_breakdown(ui, &cl.counters);
        }
        InspectorTab::IeHex => {
            show_station_forensics_block(ui, state, client_mac);
        }
    }
}

fn render_station_mac_badge(ui: &mut Ui, is_randomized_mac: bool) {
    if is_randomized_mac {
        status_dot_label(ui, "Randomized (LAA)", ThemeTokens::STATUS_WARNING)
            .on_hover_text("Locally administered (randomized) client MAC address");
    } else {
        status_dot_label(ui, "Burned-in OUI", ThemeTokens::STATUS_HEALTHY)
            .on_hover_text("Hardware IEEE OUI burned-in MAC address");
    }
}

fn render_station_identity_rows(
    ui: &mut Ui,
    status_notice: &mut Option<String>,
    profile: &wifi_core::StationProfile,
) {
    kv_row_copyable(ui, status_notice, "OUI / Identity", &profile.vendor_short);
    kv_row(
        ui,
        "Probe Requests",
        &format!(
            "{} directed/wildcard ({} total pkts)",
            profile.probe_req_count, profile.total_frames
        ),
    );
}

fn render_station_ie_details(
    ui: &mut Ui,
    state: &mut RadAirState,
    profile: &wifi_core::StationProfile,
    peers: &[MacAddr],
) {
    if let Some(ref fp) = profile.ie_fingerprint {
        kv_row_copyable(ui, &mut state.status_notice, "IE Fingerprint", fp);
    }
    if let Some(ref sig) = profile.ie_signature_summary {
        kv_row(ui, "IE Signature", sig);
    }
    render_station_ie_peers(ui, state, peers);
}

fn show_probe_station_inspector(ui: &mut Ui, state: &mut RadAirState, client_mac: MacAddr) {
    kv_row_copyable(
        ui,
        &mut state.status_notice,
        "Station MAC",
        &client_mac.to_string(),
    );
    let Some(profile) = state.analyzer.station_tracker.get(&client_mac).cloned() else {
        ui.add_space(4.0);
        ui.add(
            egui::Label::new(
                RichText::new("Station profile was evicted or is unavailable.")
                    .size(11.5)
                    .color(ThemeTokens::TEXT_MUTED),
            )
            .wrap(),
        );
        return;
    };

    match state.inspector_tab {
        InspectorTab::OverviewHealth => {
            ui.horizontal(|ui| {
                render_station_mac_badge(ui, profile.is_randomized_mac);
            });
            ui.add_space(4.0);
            render_station_identity_rows(ui, &mut state.status_notice, &profile);
            render_station_probed_ssids(ui, &profile);
            ui.add_space(8.0);
            show_matching_observations(ui, state, None, None, Some(client_mac));
            render_roaming_log(ui, state, client_mac);
        }
        InspectorTab::AirtimePhy => {
            kv_row(
                ui,
                "Last Band / Channel",
                &format!(
                    "{} · CH {}",
                    profile.last_band.label(),
                    profile.last_channel
                ),
            );
            let rssi = profile
                .last_rssi_dbm
                .map(|r| format!("{r} dBm"))
                .unwrap_or_else(|| "—".into());
            kv_row(ui, "Last RSSI", &rssi);
            kv_row(
                ui,
                "Frames Observed",
                &format!(
                    "{} total ({} probe reqs, {} wildcard)",
                    profile.total_frames, profile.probe_req_count, profile.broadcast_probe_count
                ),
            );
            render_station_associated_bssids(ui, state, &profile, true);
        }
        InspectorTab::IeHex => {
            let peers = state
                .analyzer
                .station_tracker
                .peers_sharing_fingerprint(client_mac);
            if profile.ie_fingerprint.is_none() && peers.is_empty() {
                ui.add_space(4.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            "No IE fingerprint / cluster peers observed for this station.",
                        )
                        .size(11.5)
                        .color(ThemeTokens::TEXT_MUTED),
                    )
                    .wrap(),
                );
                return;
            }
            render_station_ie_details(ui, state, &profile, &peers);
        }
    }
}

fn show_station_forensics_block(ui: &mut Ui, state: &mut RadAirState, client_mac: MacAddr) {
    let Some(profile) = state.analyzer.station_tracker.get(&client_mac).cloned() else {
        return;
    };
    let peers = state
        .analyzer
        .station_tracker
        .peers_sharing_fingerprint(client_mac);

    ui.separator();
    ui.horizontal(|ui| {
        ui.label(
            RichText::new("Station Forensics")
                .size(11.0)
                .strong()
                .color(ThemeTokens::TEXT_SECONDARY),
        );
        render_station_mac_badge(ui, profile.is_randomized_mac);
    });
    render_station_identity_rows(ui, &mut state.status_notice, &profile);
    render_station_ie_details(ui, state, &profile, &peers);
    render_station_probed_ssids(ui, &profile);
    render_station_associated_bssids(ui, state, &profile, false);
    render_roaming_log(ui, state, client_mac);
}

fn render_roaming_log(ui: &mut Ui, state: &RadAirState, client_mac: MacAddr) {
    let roam_events: Vec<wifi_core::RoamEvent> = state
        .analyzer
        .roaming_tracker
        .events_for_station(client_mac)
        .into_iter()
        .cloned()
        .collect();
    if roam_events.is_empty() {
        return;
    }
    ui.add_space(6.0);
    ui.label(
        RichText::new(format!(
            "Roaming & Disconnect Log ({} / {} trace total)",
            roam_events.len(),
            state.analyzer.roaming_tracker.event_count()
        ))
        .size(11.0)
        .strong()
        .color(ThemeTokens::TEXT_SECONDARY),
    );
    if roam_events.len() > 12 {
        ui.label(
            RichText::new(format!("Showing latest 12 of {} events", roam_events.len()))
                .size(10.5)
                .color(ThemeTokens::TEXT_MUTED),
        );
    }
    for ev in roam_events.iter().rev().take(12) {
        let col = match ev.mechanism {
            wifi_core::RoamMechanism::Deauthenticated
            | wifi_core::RoamMechanism::Disassociated
            | wifi_core::RoamMechanism::AuthFailed
            | wifi_core::RoamMechanism::AssocFailed => ThemeTokens::STATUS_CRITICAL,
            wifi_core::RoamMechanism::FastTransition11r
            | wifi_core::RoamMechanism::BtmAssisted11v
            | wifi_core::RoamMechanism::RrmAssisted11k => ThemeTokens::STATUS_HEALTHY,
            wifi_core::RoamMechanism::StandardAssoc => ThemeTokens::ACCENT_PRIMARY,
        };
        ui.horizontal_wrapped(|ui| {
            status_dot_label(ui, ev.mechanism.label(), col);
            ui.label(
                RichText::new(&ev.detail)
                    .monospace()
                    .size(11.0)
                    .color(ThemeTokens::TEXT_PRIMARY),
            );
        });
    }
}

fn render_station_ie_peers(ui: &mut Ui, state: &mut RadAirState, peers: &[MacAddr]) {
    if peers.is_empty() {
        return;
    }
    ui.add_space(6.0);
    egui::Frame::new()
        .fill(ThemeTokens::STATUS_WARNING.gamma_multiply(0.10))
        .stroke(Stroke::NONE)
        .inner_margin(Margin::same(8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            status_dot_label(
                ui,
                &format!("Cluster peers ({})", peers.len()),
                ThemeTokens::STATUS_WARNING,
            );
            ui.add_space(3.0);
            ui.add(
                egui::Label::new(
                    RichText::new("Other MAC addresses sharing this exact IE fingerprint:")
                        .size(11.5)
                        .color(ThemeTokens::TEXT_SECONDARY),
                )
                .wrap(),
            );
            for &peer in peers {
                if industrial_button(ui, &peer.to_string(), false).clicked() {
                    state.select_entity(SelectedEntity::ProbeStation(peer), false);
                }
            }
        });
}

fn render_station_probed_ssids(ui: &mut Ui, profile: &wifi_core::StationProfile) {
    if profile.probed_ssids.is_empty() {
        return;
    }
    ui.add_space(6.0);
    ui.label(
        RichText::new(format!("Probed SSIDs ({})", profile.probed_ssids.len()))
            .size(11.0)
            .strong()
            .color(ThemeTokens::TEXT_SECONDARY),
    );
    for ssid in &profile.probed_ssids {
        ui.add(
            egui::Label::new(
                RichText::new(format!("  • {ssid}"))
                    .monospace()
                    .size(11.5)
                    .color(ThemeTokens::TEXT_PRIMARY),
            )
            .wrap(),
        );
    }
}

fn render_station_associated_bssids(
    ui: &mut Ui,
    state: &mut RadAirState,
    profile: &wifi_core::StationProfile,
    show_empty_notice: bool,
) {
    if profile.associated_bssids.is_empty() {
        if show_empty_notice {
            ui.add_space(6.0);
            ui.add(
                egui::Label::new(
                    RichText::new("No associated BSSIDs observed.")
                        .size(11.5)
                        .color(ThemeTokens::TEXT_MUTED),
                )
                .wrap(),
            );
        }
        return;
    }
    ui.add_space(6.0);
    ui.label(
        RichText::new(format!(
            "Associated BSSIDs ({})",
            profile.associated_bssids.len()
        ))
        .size(11.0)
        .strong()
        .color(ThemeTokens::TEXT_SECONDARY),
    );
    for bss in &profile.associated_bssids {
        let ssid_lbl = state
            .analyzer
            .catalog
            .get(bss)
            .map(|m| m.ssid.as_str())
            .unwrap_or("Unknown AP");
        let full = format!("{ssid_lbl} ({bss})");
        if industrial_button(ui, &truncate_label(&full, 36), false)
            .on_hover_text(&full)
            .clicked()
        {
            state.select_entity(SelectedEntity::Bssid(*bss), false);
        }
    }
}

fn show_vendor_ie_inspector(ui: &mut Ui, state: &mut RadAirState, key: VendorIeKey) {
    let Some(rec) = state.analyzer.vendor_tracker.get(&key).cloned() else {
        kv_row_copyable(
            ui,
            &mut state.status_notice,
            "BSSID",
            &key.bssid.to_string(),
        );
        ui.add_space(4.0);
        ui.add(
            egui::Label::new(
                RichText::new("Vendor IE record was evicted or is unavailable.")
                    .size(11.5)
                    .color(ThemeTokens::TEXT_MUTED),
            )
            .wrap(),
        );
        return;
    };

    match state.inspector_tab {
        InspectorTab::OverviewHealth => {
            kv_row_copyable(
                ui,
                &mut state.status_notice,
                "BSSID",
                &rec.key.bssid.to_string(),
            );
            let oui_hex = format!(
                "{:02X}:{:02X}:{:02X}",
                rec.key.oui[0], rec.key.oui[1], rec.key.oui[2]
            );
            kv_row_copyable(ui, &mut state.status_notice, "OUI", &oui_hex);
            kv_row(ui, "Vendor Type", &rec.key.vendor_type_label());
            kv_row_copyable(ui, &mut state.status_notice, "Vendor", &rec.vendor_name);
            if let Some(ref sig) = rec.signature_name {
                kv_row(ui, "Signature", sig);
            }
            kv_row(
                ui,
                "Observed",
                &format!(
                    "{} frames ({}..={} B)",
                    rec.seen_count, rec.min_len, rec.max_len
                ),
            );
            kv_row(
                ui,
                "Entropy",
                &format!("{:.2} bits/byte (0-8 scale)", rec.entropy_bits),
            );
        }
        InspectorTab::AirtimePhy => {
            kv_row(
                ui,
                "Length Range",
                &format!(
                    "{}..={} B ({} frames)",
                    rec.min_len, rec.max_len, rec.seen_count
                ),
            );
            kv_row(
                ui,
                "Entropy",
                &format!("{:.2} bits/byte (0-8 scale)", rec.entropy_bits),
            );
            if !rec.fields.is_empty() {
                ui.add_space(6.0);
                for f in &rec.fields {
                    kv_row(ui, &f.name, &f.value);
                }
            }
            if !rec.ascii_strings.is_empty() {
                ui.add_space(6.0);
                kv_row(ui, "ASCII Strings", &rec.ascii_strings.join(", "));
            }
            if !rec.tlv_candidates.is_empty() {
                ui.add_space(6.0);
                kv_row(ui, "TLV Structure", &rec.tlv_candidates.join("; "));
            }
            if rec.fields.is_empty()
                && rec.ascii_strings.is_empty()
                && rec.tlv_candidates.is_empty()
            {
                ui.add_space(6.0);
                ui.add(
                    egui::Label::new(
                        RichText::new("No structured fields, ASCII strings, or TLVs decoded for this Vendor IE.")
                            .size(11.5)
                            .color(ThemeTokens::TEXT_MUTED),
                    )
                    .wrap(),
                );
            }
        }
        InspectorTab::IeHex => {
            render_vendor_mutation_card(ui, &rec);
        }
    }

    ui.add_space(8.0);
    if industrial_button(ui, "Inspect Parent BSSID", false).clicked() {
        state.select_entity(SelectedEntity::Bssid(rec.key.bssid), false);
    }
}

fn render_ie_entry(
    ui: &mut Ui,
    status_notice: &mut Option<String>,
    bssid: MacAddr,
    ie: &DecodedIe,
    idx: usize,
) {
    let summary_trunc = truncate_label(&ie.summary, 36);
    let header = match ie.ext_id {
        Some(ext) => format!("[0xFF/0x{ext:02X}] {} - {summary_trunc}", ie.name),
        None => format!("[0x{:02X}] {} - {summary_trunc}", ie.tag_id, ie.name),
    };
    egui::CollapsingHeader::new(RichText::new(header).monospace().size(11.5))
        .id_salt(("ie_item", bssid, idx, ie.tag_id, ie.ext_id))
        .show(ui, |ui| {
            if !ie.summary.is_empty() {
                ui.add(
                    egui::Label::new(
                        RichText::new(&ie.summary)
                            .size(11.5)
                            .color(ThemeTokens::TEXT_PRIMARY),
                    )
                    .wrap(),
                );
                ui.add_space(4.0);
            }
            let hex_str = ie
                .raw_payload
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .join(" ");
            let row_hovered = ui.rect_contains_pointer(egui::Rect::from_min_size(
                ui.cursor().min,
                egui::vec2(ui.available_width(), 22.0),
            ));
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Hex:")
                        .size(10.5)
                        .color(ThemeTokens::TEXT_MUTED),
                );
                if hover_copy_icon_button(ui, row_hovered, "Copy IE hex payload to clipboard") {
                    copy_text_with_notice(ui.ctx(), status_notice, "IE hex", &hex_str);
                }
            });
            ui.add(
                egui::Label::new(
                    RichText::new(hex_str)
                        .monospace()
                        .size(11.0)
                        .color(ThemeTokens::TEXT_SECONDARY),
                )
                .wrap(),
            );
        });
}

fn render_vendor_mutation_card(ui: &mut Ui, rec: &wifi_core::VendorIeTimelineRecord) {
    egui::Frame::new()
        .fill(ThemeTokens::BG_INPUT)
        .stroke(Stroke::NONE)
        .inner_margin(Margin::same(8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format!(
                        "{:02X}:{:02X}:{:02X} Type {}",
                        rec.key.oui[0],
                        rec.key.oui[1],
                        rec.key.oui[2],
                        rec.key.vendor_type_label()
                    ))
                    .monospace()
                    .strong()
                    .color(ThemeTokens::TEXT_PRIMARY),
                );
                if rec.has_mutating_bytes() {
                    status_dot_label(ui, "Mutating", ThemeTokens::STATUS_WARNING);
                } else {
                    status_dot_label(ui, "Static", ThemeTokens::TEXT_MUTED);
                }
            });

            if !rec.fields.is_empty() {
                ui.add_space(4.0);
                for f in &rec.fields {
                    kv_row(ui, &f.name, &f.value);
                }
            }
            if !rec.ascii_strings.is_empty() {
                ui.add_space(4.0);
                kv_row(ui, "ASCII Strings", &rec.ascii_strings.join(", "));
            }
            if !rec.tlv_candidates.is_empty() {
                kv_row(ui, "TLV Structure", &rec.tlv_candidates.join("; "));
            }

            ui.add_space(6.0);
            ui.label(
                RichText::new("Hex Dump (Amber = Mutating Byte, Muted = 0x00)")
                    .size(10.5)
                    .color(ThemeTokens::TEXT_SECONDARY),
            );
            // Render hex bytes 8 per row with explicit byte role coloring
            for chunk_start in (0..rec.latest_body.len()).step_by(8) {
                let end = (chunk_start + 8).min(rec.latest_body.len());
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(format!("{chunk_start:02X}:"))
                            .monospace()
                            .size(11.0)
                            .color(ThemeTokens::TEXT_MUTED),
                    );
                    for i in chunk_start..end {
                        let b = rec.latest_body[i];
                        let role = rec.byte_roles.get(i).copied().unwrap_or(ByteRole::Static);
                        let col = match role {
                            ByteRole::Mutating => ThemeTokens::STATUS_WARNING,
                            ByteRole::ZeroPadding => ThemeTokens::TEXT_MUTED,
                            ByteRole::Static => ThemeTokens::TEXT_PRIMARY,
                        };
                        let resp = ui.label(
                            RichText::new(format!("{b:02X}"))
                                .monospace()
                                .size(11.5)
                                .color(col),
                        );
                        if role == ByteRole::Mutating {
                            let base = rec.baseline_body.get(i).copied().unwrap_or(0);
                            resp.on_hover_text(format!(
                                "Offset {i}: Init=0x{base:02X} -> Last=0x{b:02X} (MUTATING)"
                            ));
                        }
                    }
                });
            }
        });
    ui.add_space(4.0);
}

fn show_airtime_breakdown(ui: &mut Ui, c: &wifi_core::AirtimeCounters) {
    kv_row(
        ui,
        "Total Airtime",
        &format!(
            "{} us ({:.2} ms)",
            c.total_airtime_us,
            c.total_airtime_us as f64 / 1000.0
        ),
    );
    kv_row(ui, "Data", &format!("{} us", c.data_airtime_us));
    kv_row(ui, "Management", &format!("{} us", c.mgmt_airtime_us));
    kv_row(ui, "Control", &format!("{} us", c.ctrl_airtime_us));
    kv_row(
        ui,
        "Retransmissions",
        &format!(
            "{} us ({} / {} pkt = {:.1}%)",
            c.retry_airtime_us,
            c.retry_count,
            c.packet_count,
            c.retry_pct()
        ),
    );
    if let Some(rssi) = c.avg_rssi_dbm() {
        kv_row(ui, "Avg RSSI", &format!("{rssi} dBm"));
    }
}

fn show_matching_observations(
    ui: &mut Ui,
    state: &RadAirState,
    ch: Option<(wifi_core::Band, u8)>,
    bssid: Option<MacAddr>,
    sta: Option<MacAddr>,
) {
    let matches: Vec<_> = state
        .active_observations()
        .iter()
        .filter(|o| {
            ch.is_some_and(|(b, c)| o.band == b && o.channel == c)
                || bssid.is_some_and(|b| o.bssid == Some(b))
                || sta.is_some_and(|s| o.station_mac == Some(s))
        })
        .collect();

    if matches.is_empty() {
        status_dot_label(ui, "Healthy - no alerts", ThemeTokens::STATUS_HEALTHY);
        return;
    }

    ui.label(
        RichText::new(format!("RF Observations ({})", matches.len()))
            .size(11.0)
            .strong()
            .color(ThemeTokens::TEXT_SECONDARY),
    );
    ui.add_space(4.0);
    for obs in matches {
        let col = ThemeTokens::severity_color(obs.severity);
        egui::Frame::new()
            .fill(ThemeTokens::BG_ELEVATED)
            .stroke(Stroke::new(1.0_f32, col.gamma_multiply(0.32)))
            .corner_radius(egui::CornerRadius::same(4))
            .inner_margin(Margin::same(8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    RichText::new(friendly_observation_name(obs.kind))
                        .size(11.0)
                        .family(semibold_family())
                        .color(col),
                );
                ui.add_space(2.0);
                ui.add(egui::Label::new(RichText::new(&obs.title).strong().size(12.0)).wrap());
                ui.add(
                    egui::Label::new(
                        RichText::new(format!("Why: {}", obs.reason))
                            .size(11.5)
                            .color(ThemeTokens::TEXT_SECONDARY),
                    )
                    .wrap(),
                );
                ui.add(
                    egui::Label::new(
                        RichText::new(format!("Action: {}", obs.recommendation))
                            .size(11.5)
                            .color(ThemeTokens::TEXT_PRIMARY),
                    )
                    .wrap(),
                );
            });
        ui.add_space(4.0);
    }
}

fn kv_row(ui: &mut Ui, key: &str, val: &str) {
    ui.horizontal(|ui| {
        ui.add_sized(
            [116.0, 16.0],
            egui::Label::new(
                RichText::new(key)
                    .size(11.5)
                    .color(ThemeTokens::TEXT_SECONDARY),
            )
            .truncate(),
        );
        ui.add(
            egui::Label::new(
                RichText::new(val)
                    .monospace()
                    .size(12.0)
                    .color(ThemeTokens::TEXT_PRIMARY),
            )
            .wrap(),
        );
    });
}

fn kv_row_copyable(ui: &mut Ui, status_notice: &mut Option<String>, key: &str, val: &str) {
    let row_hovered = ui.rect_contains_pointer(egui::Rect::from_min_size(
        ui.cursor().min,
        egui::vec2(ui.available_width(), 22.0),
    ));
    ui.horizontal(|ui| {
        ui.add_sized(
            [116.0, 16.0],
            egui::Label::new(
                RichText::new(key)
                    .size(11.5)
                    .color(ThemeTokens::TEXT_SECONDARY),
            )
            .truncate(),
        );
        ui.add(
            egui::Label::new(
                RichText::new(val)
                    .monospace()
                    .size(12.0)
                    .color(ThemeTokens::TEXT_PRIMARY),
            )
            .wrap(),
        );
        if hover_copy_icon_button(ui, row_hovered, &format!("Copy {key} to clipboard")) {
            copy_text_with_notice(ui.ctx(), status_notice, key, val);
        }
    });
}
