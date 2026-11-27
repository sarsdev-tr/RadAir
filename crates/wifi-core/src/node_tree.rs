// SPDX-License-Identifier: GPL-3.0-or-later
//! Hierarchical `NodeTree` (`Channel -> PhysicalAP (10-nibble) -> BSSID -> Client`) built from time-slices.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use wifi_oui::OuiDatabase;

use crate::buckets::{AirtimeCounters, TimeSliceSummary};
use crate::filter::{BssidFilterContext, FilterQuery};
use crate::ie::{DecodedIe, ParsedIeList};
use crate::ieee80211::ParsedFrame;
use crate::model::{AmendmentFlags, Band, MacAddr, PhyMode, PhysicalApKey, SecurityLevel};
use crate::vendor_ie::DecodedVendorIe;

/// Persistent metadata learned from Beacon/Probe/Assoc frames for a single BSSID.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BssidMetadata {
    pub bssid: MacAddr,
    pub physical_ap: PhysicalApKey,
    pub band: Band,
    pub channel: u8,
    pub channel_width_mhz: u16,
    pub ssid: String,
    pub is_hidden_ssid: bool,
    pub decloaked_from_hidden: bool,
    pub is_nontransmitted_mbssid: bool,
    pub beacon_interval_tu: Option<u16>,
    pub last_beacon_tsf_us: Option<u64>,
    pub last_beacon_rx_ts_us: Option<u64>,
    pub tsf_rollback_count: u32,
    pub tsf_skew_detected: bool,
    pub vendor_short: String,
    pub ap_hostname: Option<String>,
    pub country_code: Option<String>,
    pub security: SecurityLevel,
    pub mfp_required: bool,
    pub observed_securities: BTreeSet<SecurityLevel>,
    pub security_flap_detected: bool,
    pub last_beacon_channel: Option<(Band, u8)>,
    pub seen_beacon_channels: BTreeSet<(Band, u8)>,
    pub channel_oscillation_detected: bool,
    pub max_phy: PhyMode,
    pub bss_color: Option<u8>,
    pub qbss_station_count: Option<u16>,
    pub qbss_util_pct: Option<f32>,
    pub amendments: AmendmentFlags,
    pub latest_ies: Vec<DecodedIe>,
    pub latest_vendor_ies: Vec<DecodedVendorIe>,
    pub ie_tags: Vec<u8>,
    pub vendor_ouis: Vec<[u8; 3]>,
    pub has_truncated_ie: bool,
}

impl BssidMetadata {
    pub fn from_bssid(bssid: MacAddr, band: Band, channel: u8) -> Self {
        let oui_db = OuiDatabase::embedded();
        let vendor_short = oui_db
            .lookup_mac(bssid.0)
            .map(|e| e.short_name.to_owned())
            .unwrap_or_else(|| "Unknown".into());
        Self {
            bssid,
            physical_ap: bssid.physical_ap_key(),
            band,
            channel,
            channel_width_mhz: 20,
            ssid: String::from("<Unknown SSID>"),
            is_hidden_ssid: false,
            decloaked_from_hidden: false,
            is_nontransmitted_mbssid: false,
            beacon_interval_tu: None,
            last_beacon_tsf_us: None,
            last_beacon_rx_ts_us: None,
            tsf_rollback_count: 0,
            tsf_skew_detected: false,
            vendor_short,
            ap_hostname: None,
            country_code: None,
            security: SecurityLevel::Unknown,
            mfp_required: false,
            observed_securities: BTreeSet::new(),
            security_flap_detected: false,
            last_beacon_channel: None,
            seen_beacon_channels: BTreeSet::new(),
            channel_oscillation_detected: false,
            max_phy: PhyMode::Dsss11b,
            bss_color: None,
            qbss_station_count: None,
            qbss_util_pct: None,
            amendments: AmendmentFlags::default(),
            latest_ies: Vec::new(),
            latest_vendor_ies: Vec::new(),
            ie_tags: Vec::new(),
            vendor_ouis: Vec::new(),
            has_truncated_ie: false,
        }
    }

    pub fn update_from_frame(&mut self, frame: &ParsedFrame) {
        if frame.band != Band::Unknown {
            self.band = frame.band;
        }
        let frame_ch = if matches!(
            frame.subtype,
            crate::FrameSubtype::Beacon | crate::FrameSubtype::ProbeResponse
        ) {
            frame.beacon_advertised_channel()
        } else {
            frame.channel
        };
        if frame_ch > 0 {
            self.channel = frame_ch;
        }
        if frame.airtime.phy > self.max_phy {
            self.max_phy = frame.airtime.phy;
        }
        let beacon_ch = frame.beacon_advertised_channel();
        if frame.subtype == crate::FrameSubtype::Beacon
            && beacon_ch > 0
            && frame.band != Band::Unknown
            && frame.ies.as_ref().is_none_or(|ies| !ies.ie_truncated)
        {
            let ch_key = (frame.band, beacon_ch);
            if self
                .last_beacon_channel
                .is_some_and(|(lb, lch)| lb == frame.band && lch != beacon_ch)
                && self.seen_beacon_channels.contains(&ch_key)
            {
                self.channel_oscillation_detected = true;
            }
            if self.seen_beacon_channels.len() < 16 {
                self.seen_beacon_channels.insert(ch_key);
            }
            self.last_beacon_channel = Some(ch_key);

            if let Some(bi) = frame.beacon_interval_tu
                && bi > 0
            {
                self.beacon_interval_tu = Some(bi);
            }
            if let Some(tsf) = frame.beacon_tsf_us
                && tsf > 0
            {
                if let (Some(prev_tsf), Some(prev_rx)) =
                    (self.last_beacon_tsf_us, self.last_beacon_rx_ts_us)
                    && frame.capture_ts_us >= prev_rx
                {
                    let rx_delta = frame.capture_ts_us.saturating_sub(prev_rx);
                    // Detect dual-transmitter clock alternation: backwards TSF jump > 500ms
                    // or > 5s clock divergence inside a short capture gap (< 5s).
                    let backwards = tsf.saturating_add(500_000) < prev_tsf;
                    let forward_jump = rx_delta < 5_000_000
                        && tsf > prev_tsf
                        && (tsf - prev_tsf).abs_diff(rx_delta) > 5_000_000;
                    if backwards || forward_jump {
                        self.tsf_rollback_count = self.tsf_rollback_count.saturating_add(1);
                        if self.tsf_rollback_count >= 2 {
                            self.tsf_skew_detected = true;
                        }
                    }
                }
                self.last_beacon_tsf_us = Some(tsf);
                self.last_beacon_rx_ts_us = Some(frame.capture_ts_us);
            }
        }
        if matches!(
            frame.subtype,
            crate::FrameSubtype::Beacon | crate::FrameSubtype::ProbeResponse
        ) && let Some(ref ies) = frame.ies
        {
            self.apply_ies(ies);
        } else if matches!(
            frame.subtype,
            crate::FrameSubtype::AssocRequest | crate::FrameSubtype::ReassocRequest
        ) && let Some(ref ies) = frame.ies
            && let Some(ref ssid) = ies.ssid
            && !ies.is_hidden_ssid
            && !ssid.is_empty()
            && (self.is_hidden_ssid || self.ssid == "<Unknown SSID>")
        {
            if self.is_hidden_ssid {
                self.decloaked_from_hidden = true;
            }
            self.ssid = ssid.clone();
            self.is_hidden_ssid = false;
        }
    }

    fn apply_ies(&mut self, ies: &ParsedIeList) {
        if let Some(ref ssid) = ies.ssid
            && (!ies.is_hidden_ssid || self.ssid == "<Unknown SSID>")
        {
            if self.is_hidden_ssid && !ies.is_hidden_ssid && !ssid.is_empty() {
                self.decloaked_from_hidden = true;
            }
            self.ssid = ssid.clone();
            self.is_hidden_ssid = ies.is_hidden_ssid;
        }
        if let Some(ch) = ies
            .ds_channel
            .or(ies.ht_primary_channel)
            .or(ies.he_6ghz_primary_channel)
            && self.channel == 0
        {
            self.channel = ch;
        }
        if self.band == Band::Unknown && self.channel > 0 {
            let has_6ghz_caps = ies.he_6ghz_primary_channel.is_some()
                || ies
                    .ies
                    .iter()
                    .any(|ie| ie.tag_id == 0xFF && ie.ext_id == Some(59));
            self.band = if has_6ghz_caps {
                Band::Band6Ghz
            } else {
                Band::from_channel(self.channel)
            };
        }
        if ies.channel_width_mhz > self.channel_width_mhz {
            self.channel_width_mhz = ies.channel_width_mhz;
        }
        if let Some(phy) = ies.max_phy
            && phy > self.max_phy
        {
            self.max_phy = phy;
        }
        if ies.country_code.is_some() {
            self.country_code.clone_from(&ies.country_code);
        }
        if ies.ap_hostname.is_some() {
            self.ap_hostname.clone_from(&ies.ap_hostname);
        }
        if ies.bss_color.is_some() {
            self.bss_color = ies.bss_color;
        }
        if let Some(qbss) = ies.qbss_load {
            self.qbss_station_count = Some(qbss.station_count);
            self.qbss_util_pct = Some(qbss.utilization_pct);
        }
        let resolved_sec = ies.security.resolved_level();
        if !ies.ie_truncated {
            self.observed_securities.insert(resolved_sec);
            if self.observed_securities.len() > 1 {
                self.security_flap_detected = true;
            }
            self.security = resolved_sec;
            self.mfp_required = ies.security.mfp_required;
        } else if self.observed_securities.is_empty() {
            // Preserve previously confirmed security when a clipped frame drops RSN; only use
            // best-effort fallback when no untruncated beacon/probe has been seen yet.
            self.security = resolved_sec;
            self.mfp_required = ies.security.mfp_required;
        }
        self.amendments = ies.amendments;
        self.latest_ies.clone_from(&ies.ies);
        self.latest_vendor_ies.clone_from(&ies.vendor_ies);
        self.ie_tags = ies.ies.iter().map(|ie| ie.tag_id).collect();
        self.vendor_ouis = ies.vendor_ies.iter().map(|v| v.oui).collect();
        if ies.ie_truncated {
            self.has_truncated_ie = true;
        }
    }
}

/// Client station node inside a BSSID.
#[derive(Debug, Clone)]
pub struct ClientNode {
    pub mac: MacAddr,
    pub vendor_short: String,
    pub bssid: MacAddr,
    pub band: Band,
    pub channel: u8,
    pub counters: AirtimeCounters,
    pub airtime_pct_of_channel: f32,
}

/// Virtual AP / BSSID node.
#[derive(Debug, Clone)]
pub struct BssidNode {
    pub meta: BssidMetadata,
    pub counters: AirtimeCounters,
    pub airtime_pct_of_channel: f32,
    pub clients: Vec<ClientNode>,
    pub warning_count: usize,
}

/// Physical radio grouping (all BSSIDs sharing first 10 MAC hex nibbles on the same RF band).
#[derive(Debug, Clone)]
pub struct PhysicalApGroupNode {
    pub key: PhysicalApKey,
    pub band: Band,
    pub primary_channel: u8,
    pub label: String,
    pub total_airtime_us: u64,
    pub airtime_pct_of_channel: f32,
    pub bssids: Vec<BssidNode>,
}

/// Channel node aggregating physical APs and channel utilization metrics.
#[derive(Debug, Clone)]
pub struct ChannelNode {
    pub band: Band,
    pub channel: u8,
    pub counters: AirtimeCounters,
    pub active_window_us: u64,
    pub utilization_pct: f32,
    pub mgmt_pct_of_channel: f32,
    pub physical_aps: Vec<PhysicalApGroupNode>,
}

/// Complete hierarchical view generated from a [`TimeSliceSummary`] and [`FilterQuery`].
#[derive(Debug, Clone, Default)]
pub struct NodeTree {
    pub window_us: u64,
    pub total_airtime_us: u64,
    pub total_packets: u64,
    pub total_retries: u64,
    pub total_bad_fcs: u64,
    pub overall_mgmt_pct: f32,
    pub overall_retry_pct: f32,
    pub channels: Vec<ChannelNode>,
}

impl NodeTree {
    pub fn build(
        slice: &TimeSliceSummary,
        catalog: &BTreeMap<MacAddr, BssidMetadata>,
        filter: &FilterQuery,
        warning_counts_by_bssid: &BTreeMap<MacAddr, usize>,
    ) -> Self {
        Self::build_with_wids(
            slice,
            catalog,
            filter,
            warning_counts_by_bssid,
            &std::collections::BTreeSet::new(),
        )
    }

    pub fn build_with_wids(
        slice: &TimeSliceSummary,
        catalog: &BTreeMap<MacAddr, BssidMetadata>,
        filter: &FilterQuery,
        warning_counts_by_bssid: &BTreeMap<MacAddr, usize>,
        wids_bssids: &std::collections::BTreeSet<MacAddr>,
    ) -> Self {
        let oui_db = OuiDatabase::embedded();
        Self::build_with_wids_and_oui(
            slice,
            catalog,
            filter,
            warning_counts_by_bssid,
            wids_bssids,
            oui_db,
        )
    }

    pub fn build_with_wids_and_oui(
        slice: &TimeSliceSummary,
        catalog: &BTreeMap<MacAddr, BssidMetadata>,
        filter: &FilterQuery,
        warning_counts_by_bssid: &BTreeMap<MacAddr, usize>,
        wids_bssids: &std::collections::BTreeSet<MacAddr>,
        oui_db: &OuiDatabase,
    ) -> Self {
        let mut channel_map: BTreeMap<(Band, u8), Vec<BssidNode>> = BTreeMap::new();
        let bucket_us = if slice.bucket_duration_us > 0 {
            slice.bucket_duration_us
        } else {
            crate::buckets::BUCKET_DURATION_US
        };

        let mut clients_by_ch_bssid: BTreeMap<
            (Band, u8, MacAddr),
            Vec<(MacAddr, AirtimeCounters)>,
        > = BTreeMap::new();
        for (&(band, ch, bssid, sta), counters) in &slice.by_channel_station {
            clients_by_ch_bssid
                .entry((band, ch, bssid))
                .or_default()
                .push((sta, counters.clone()));
        }

        let mut clients_by_bssid: BTreeMap<MacAddr, Vec<(MacAddr, AirtimeCounters)>> =
            BTreeMap::new();
        if clients_by_ch_bssid.is_empty() {
            for (&(bssid, sta), counters) in &slice.by_station {
                clients_by_bssid
                    .entry(bssid)
                    .or_default()
                    .push((sta, counters.clone()));
            }
        }

        let entries: Vec<((Band, u8, MacAddr), &AirtimeCounters)> =
            if !slice.by_channel_bssid.is_empty() {
                slice
                    .by_channel_bssid
                    .iter()
                    .map(|(&k, cnt)| (k, cnt))
                    .collect()
            } else {
                slice
                    .by_bssid
                    .iter()
                    .map(|(&bssid, cnt)| {
                        let (band, ch) = catalog
                            .get(&bssid)
                            .map_or((Band::Unknown, 0), |m| (m.band, m.channel));
                        ((band, ch, bssid), cnt)
                    })
                    .collect()
            };

        for ((band, channel, bssid), counters) in entries {
            let mut meta = catalog
                .get(&bssid)
                .cloned()
                .unwrap_or_else(|| BssidMetadata::from_bssid(bssid, band, channel));
            if channel > 0 {
                meta.band = band;
                meta.channel = channel;
            }
            if let Some(entry) = oui_db.lookup_mac(bssid.0) {
                meta.vendor_short.clear();
                meta.vendor_short.push_str(entry.short_name);
            }

            let ch_key = (meta.band, meta.channel);
            let active_buckets = slice
                .channel_active_buckets
                .get(&ch_key)
                .copied()
                .unwrap_or(1)
                .max(1);
            let active_window_us = (active_buckets * bucket_us).min(slice.window_us.max(bucket_us));
            let airtime_pct = ((counters.total_airtime_us as f64 / active_window_us.max(1) as f64)
                * 100.0)
                .min(100.0) as f32;
            let warn_cnt = warning_counts_by_bssid.get(&bssid).copied().unwrap_or(0);

            let filter_ctx = BssidFilterContext {
                ssid: &meta.ssid,
                bssid,
                vendor_short: &meta.vendor_short,
                channel: meta.channel,
                band: meta.band,
                channel_width_mhz: meta.channel_width_mhz,
                max_phy: meta.max_phy,
                security: meta.security,
                avg_rssi_dbm: counters.avg_rssi_dbm(),
                retry_pct: counters.retry_pct(),
                airtime_pct,
                ie_tags: &meta.ie_tags,
                vendor_ouis: &meta.vendor_ouis,
                has_warnings: warn_cnt > 0,
                has_wids: wids_bssids.contains(&bssid),
            };

            if !filter.matches_bssid(&filter_ctx) {
                continue;
            }

            let raw_clients = clients_by_ch_bssid
                .remove(&(band, channel, bssid))
                .or_else(|| clients_by_bssid.remove(&bssid))
                .unwrap_or_default();
            let mut clients: Vec<ClientNode> = raw_clients
                .into_iter()
                .map(|(sta, sta_cnt)| {
                    let sta_pct = ((sta_cnt.total_airtime_us as f64
                        / active_window_us.max(1) as f64)
                        * 100.0)
                        .min(100.0) as f32;
                    let vendor_short = oui_db
                        .lookup_mac(sta.0)
                        .map(|e| e.short_name.to_owned())
                        .unwrap_or_else(|| "Client".into());
                    ClientNode {
                        mac: sta,
                        vendor_short,
                        bssid,
                        band: meta.band,
                        channel: meta.channel,
                        counters: sta_cnt,
                        airtime_pct_of_channel: sta_pct,
                    }
                })
                .collect();
            clients.sort_by(|a, b| {
                b.counters
                    .total_airtime_us
                    .cmp(&a.counters.total_airtime_us)
            });

            channel_map.entry(ch_key).or_default().push(BssidNode {
                meta,
                counters: counters.clone(),
                airtime_pct_of_channel: airtime_pct,
                clients,
                warning_count: warn_cnt,
            });
        }

        // Also include channels from `slice.by_channel` that had traffic without matched BSSIDs if filter is empty
        if filter.is_empty() {
            for &ch_key in slice.by_channel.keys() {
                channel_map.entry(ch_key).or_default();
            }
        }

        let mut channels = Vec::new();
        for ((band, channel), bssids) in channel_map {
            let ch_counters = slice
                .by_channel
                .get(&(band, channel))
                .cloned()
                .unwrap_or_default();
            let active_buckets = slice
                .channel_active_buckets
                .get(&(band, channel))
                .copied()
                .unwrap_or(1)
                .max(1);
            let bucket_us = if slice.bucket_duration_us > 0 {
                slice.bucket_duration_us
            } else {
                crate::buckets::BUCKET_DURATION_US
            };
            let active_window_us = (active_buckets * bucket_us).min(slice.window_us.max(bucket_us));
            let utilization_pct =
                ((ch_counters.total_airtime_us as f64 / active_window_us.max(1) as f64) * 100.0)
                    .min(100.0) as f32;
            let mgmt_pct_of_channel = if ch_counters.total_airtime_us > 0 {
                ((ch_counters.mgmt_airtime_us as f64 / ch_counters.total_airtime_us as f64) * 100.0)
                    as f32
            } else {
                0.0
            };

            // Group BSSIDs by (PhysicalApKey, Band) - 10-nibble strategy
            let mut phys_groups: BTreeMap<(PhysicalApKey, Band), Vec<BssidNode>> = BTreeMap::new();
            for b in bssids {
                phys_groups
                    .entry((b.meta.physical_ap, b.meta.band))
                    .or_default()
                    .push(b);
            }

            let mut physical_aps: Vec<PhysicalApGroupNode> = phys_groups
                .into_iter()
                .map(|((key, grp_band), mut group_bssids)| {
                    group_bssids.sort_by(|a, b| {
                        b.counters
                            .total_airtime_us
                            .cmp(&a.counters.total_airtime_us)
                    });
                    let total_airtime_us: u64 = group_bssids
                        .iter()
                        .map(|b| b.counters.total_airtime_us)
                        .sum();
                    let airtime_pct = ((total_airtime_us as f64 / active_window_us.max(1) as f64)
                        * 100.0)
                        .min(100.0) as f32;
                    let first = &group_bssids[0];
                    let label = first
                        .meta
                        .ap_hostname
                        .clone()
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| {
                            if group_bssids.len() > 1 {
                                format!("{} ({} SSIDs)", first.meta.ssid, group_bssids.len())
                            } else {
                                first.meta.ssid.clone()
                            }
                        });
                    PhysicalApGroupNode {
                        key,
                        band: grp_band,
                        primary_channel: first.meta.channel,
                        label,
                        total_airtime_us,
                        airtime_pct_of_channel: airtime_pct,
                        bssids: group_bssids,
                    }
                })
                .collect();

            physical_aps.sort_by_key(|a| std::cmp::Reverse(a.total_airtime_us));

            channels.push(ChannelNode {
                band,
                channel,
                counters: ch_counters,
                active_window_us,
                utilization_pct,
                mgmt_pct_of_channel,
                physical_aps,
            });
        }

        channels.sort_by(|a, b| {
            b.counters
                .total_airtime_us
                .cmp(&a.counters.total_airtime_us)
        });

        let total_airtime_us = slice.totals.total_airtime_us;
        let overall_mgmt_pct = if total_airtime_us > 0 {
            ((slice.totals.mgmt_airtime_us as f64 / total_airtime_us as f64) * 100.0) as f32
        } else {
            0.0
        };

        NodeTree {
            window_us: slice.window_us,
            total_airtime_us,
            total_packets: slice.totals.packet_count,
            total_retries: slice.totals.retry_count,
            total_bad_fcs: slice.totals.bad_fcs_count,
            overall_mgmt_pct,
            overall_retry_pct: slice.totals.retry_pct(),
            channels,
        }
    }

    /// Flattens all visible BSSIDs across channels ordered by descending airtime.
    pub fn all_bssids(&self) -> Vec<&BssidNode> {
        let mut out = Vec::new();
        for ch in &self.channels {
            for ap in &ch.physical_aps {
                for b in &ap.bssids {
                    out.push(b);
                }
            }
        }
        out.sort_by(|a, b| {
            b.counters
                .total_airtime_us
                .cmp(&a.counters.total_airtime_us)
        });
        out
    }
}
