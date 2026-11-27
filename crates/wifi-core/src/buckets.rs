// SPDX-License-Identifier: GPL-3.0-or-later
//! Time-bucketed airtime and traffic aggregation (`PacketTimeBucket`, 1-second buckets).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::ieee80211::ParsedFrame;
use crate::model::{Band, FcsFilterMode, FrameKind, FrameSubtype, MacAddr, PhyMode, SecurityLevel};
use crate::observations::{ObservationPolicy, ObservationSeverity};

/// Default bucket resolution: 1 second (1,000,000 microseconds).
pub const BUCKET_DURATION_US: u64 = 1_000_000;

/// Rolling maximum number of 1-second buckets retained in memory (1 hour at 1s resolution).
pub const MAX_TIME_BUCKETS: usize = 3_600;

const MAX_WIDS_ENTRIES_PER_BUCKET: usize = 512;
const MAX_CHANNELS_PER_BUCKET: usize = 64;
const MAX_BEACON_BSSIDS_PER_CHANNEL_BUCKET: usize = 128;
const MAX_SLICE_ENTITIES: usize = 16_384;

/// Counters aggregated inside a single `(time_bucket, entity)` slice.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AirtimeCounters {
    pub total_airtime_us: u64,
    pub data_airtime_us: u64,
    pub mgmt_airtime_us: u64,
    pub ctrl_airtime_us: u64,
    pub retry_airtime_us: u64,
    pub mgmt_retry_airtime_us: u64,
    pub ctrl_retry_airtime_us: u64,
    pub legacy_11b_airtime_us: u64,
    pub legacy_11b_mgmt_airtime_us: u64,
    pub legacy_11b_data_airtime_us: u64,
    pub legacy_11b_beacon_airtime_us: u64,
    pub legacy_11b_beacon_packets: u64,
    pub legacy_11b_retry_airtime_us: u64,
    pub legacy_11b_mgmt_retry_airtime_us: u64,
    pub legacy_11b_packets: u64,
    pub beacon_airtime_us: u64,
    pub beacon_count: u64,
    pub packet_count: u64,
    pub retry_count: u64,
    pub bad_fcs_count: u64,
    pub byte_count: u64,
    pub rssi_sum: i64,
    pub rssi_samples: u64,
    pub max_rssi_dbm: Option<i8>,
}

impl AirtimeCounters {
    pub fn record(&mut self, frame: &ParsedFrame) {
        let us = frame.airtime.total_us;
        self.total_airtime_us += us;
        match frame.kind {
            FrameKind::Data => self.data_airtime_us += us,
            FrameKind::Management => self.mgmt_airtime_us += us,
            FrameKind::Control => self.ctrl_airtime_us += us,
        }
        let is_11b = frame.airtime.phy == PhyMode::Dsss11b;
        if is_11b {
            self.legacy_11b_airtime_us += us;
            self.legacy_11b_packets += 1;
            match frame.kind {
                FrameKind::Management => self.legacy_11b_mgmt_airtime_us += us,
                FrameKind::Data => self.legacy_11b_data_airtime_us += us,
                FrameKind::Control => {}
            }
            if frame.subtype == FrameSubtype::Beacon {
                self.legacy_11b_beacon_airtime_us += us;
                self.legacy_11b_beacon_packets += 1;
            }
        }
        if frame.subtype == FrameSubtype::Beacon {
            self.beacon_airtime_us += us;
            self.beacon_count += 1;
        }
        if frame.retry {
            self.retry_airtime_us += us;
            self.retry_count += 1;
            match frame.kind {
                FrameKind::Management => self.mgmt_retry_airtime_us += us,
                FrameKind::Control => self.ctrl_retry_airtime_us += us,
                FrameKind::Data => {}
            }
            if is_11b {
                self.legacy_11b_retry_airtime_us += us;
                if frame.kind == FrameKind::Management {
                    self.legacy_11b_mgmt_retry_airtime_us += us;
                }
            }
        }
        if frame.bad_fcs {
            self.bad_fcs_count += 1;
        }
        self.packet_count += 1;
        self.byte_count += frame.on_air_bytes as u64;
        if let Some(rssi) = frame.rssi_dbm {
            self.rssi_sum += i64::from(rssi);
            self.rssi_samples += 1;
            self.max_rssi_dbm = Some(self.max_rssi_dbm.map_or(rssi, |m| m.max(rssi)));
        }
    }

    pub fn merge_from(&mut self, other: &AirtimeCounters) {
        self.total_airtime_us += other.total_airtime_us;
        self.data_airtime_us += other.data_airtime_us;
        self.mgmt_airtime_us += other.mgmt_airtime_us;
        self.ctrl_airtime_us += other.ctrl_airtime_us;
        self.retry_airtime_us += other.retry_airtime_us;
        self.mgmt_retry_airtime_us += other.mgmt_retry_airtime_us;
        self.ctrl_retry_airtime_us += other.ctrl_retry_airtime_us;
        self.legacy_11b_airtime_us += other.legacy_11b_airtime_us;
        self.legacy_11b_mgmt_airtime_us += other.legacy_11b_mgmt_airtime_us;
        self.legacy_11b_data_airtime_us += other.legacy_11b_data_airtime_us;
        self.legacy_11b_beacon_airtime_us += other.legacy_11b_beacon_airtime_us;
        self.legacy_11b_beacon_packets += other.legacy_11b_beacon_packets;
        self.legacy_11b_retry_airtime_us += other.legacy_11b_retry_airtime_us;
        self.legacy_11b_mgmt_retry_airtime_us += other.legacy_11b_mgmt_retry_airtime_us;
        self.legacy_11b_packets += other.legacy_11b_packets;
        self.beacon_airtime_us += other.beacon_airtime_us;
        self.beacon_count += other.beacon_count;
        self.packet_count += other.packet_count;
        self.retry_count += other.retry_count;
        self.bad_fcs_count += other.bad_fcs_count;
        self.byte_count += other.byte_count;
        self.rssi_sum += other.rssi_sum;
        self.rssi_samples += other.rssi_samples;
        if let Some(other_max) = other.max_rssi_dbm {
            self.max_rssi_dbm = Some(self.max_rssi_dbm.map_or(other_max, |m| m.max(other_max)));
        }
    }

    /// Subtracts `child` counters from `self` using saturating arithmetic for parent remainder nodes.
    pub fn saturating_sub_counters(&self, child: &AirtimeCounters) -> AirtimeCounters {
        AirtimeCounters {
            total_airtime_us: self.total_airtime_us.saturating_sub(child.total_airtime_us),
            data_airtime_us: self.data_airtime_us.saturating_sub(child.data_airtime_us),
            mgmt_airtime_us: self.mgmt_airtime_us.saturating_sub(child.mgmt_airtime_us),
            ctrl_airtime_us: self.ctrl_airtime_us.saturating_sub(child.ctrl_airtime_us),
            retry_airtime_us: self.retry_airtime_us.saturating_sub(child.retry_airtime_us),
            mgmt_retry_airtime_us: self
                .mgmt_retry_airtime_us
                .saturating_sub(child.mgmt_retry_airtime_us),
            ctrl_retry_airtime_us: self
                .ctrl_retry_airtime_us
                .saturating_sub(child.ctrl_retry_airtime_us),
            legacy_11b_airtime_us: self
                .legacy_11b_airtime_us
                .saturating_sub(child.legacy_11b_airtime_us),
            legacy_11b_mgmt_airtime_us: self
                .legacy_11b_mgmt_airtime_us
                .saturating_sub(child.legacy_11b_mgmt_airtime_us),
            legacy_11b_data_airtime_us: self
                .legacy_11b_data_airtime_us
                .saturating_sub(child.legacy_11b_data_airtime_us),
            legacy_11b_beacon_airtime_us: self
                .legacy_11b_beacon_airtime_us
                .saturating_sub(child.legacy_11b_beacon_airtime_us),
            legacy_11b_beacon_packets: self
                .legacy_11b_beacon_packets
                .saturating_sub(child.legacy_11b_beacon_packets),
            legacy_11b_retry_airtime_us: self
                .legacy_11b_retry_airtime_us
                .saturating_sub(child.legacy_11b_retry_airtime_us),
            legacy_11b_mgmt_retry_airtime_us: self
                .legacy_11b_mgmt_retry_airtime_us
                .saturating_sub(child.legacy_11b_mgmt_retry_airtime_us),
            legacy_11b_packets: self
                .legacy_11b_packets
                .saturating_sub(child.legacy_11b_packets),
            beacon_airtime_us: self
                .beacon_airtime_us
                .saturating_sub(child.beacon_airtime_us),
            beacon_count: self.beacon_count.saturating_sub(child.beacon_count),
            packet_count: self.packet_count.saturating_sub(child.packet_count),
            retry_count: self.retry_count.saturating_sub(child.retry_count),
            bad_fcs_count: self.bad_fcs_count.saturating_sub(child.bad_fcs_count),
            byte_count: self.byte_count.saturating_sub(child.byte_count),
            rssi_sum: self.rssi_sum.saturating_sub(child.rssi_sum),
            rssi_samples: self.rssi_samples.saturating_sub(child.rssi_samples),
            max_rssi_dbm: self.max_rssi_dbm,
        }
    }

    pub fn avg_rssi_dbm(&self) -> Option<i8> {
        if self.rssi_samples == 0 {
            None
        } else {
            let avg = self.rssi_sum / self.rssi_samples as i64;
            Some(avg.clamp(i64::from(i8::MIN), i64::from(i8::MAX)) as i8)
        }
    }

    pub fn retry_pct(&self) -> f32 {
        if self.packet_count == 0 {
            0.0
        } else {
            (self.retry_count as f32 / self.packet_count as f32) * 100.0
        }
    }
}

/// One fixed-duration (`1s`) bucket of traffic metrics (`PacketTimeBucket`).
#[derive(Debug, Clone, Default)]
pub struct PacketTimeBucket {
    pub bucket_index: u64,
    pub totals: AirtimeCounters,
    pub by_channel: BTreeMap<(Band, u8), AirtimeCounters>,
    pub by_bssid: BTreeMap<MacAddr, AirtimeCounters>,
    pub by_channel_bssid: BTreeMap<(Band, u8, MacAddr), AirtimeCounters>,
    pub by_station: BTreeMap<(MacAddr, MacAddr), AirtimeCounters>, // (bssid, client_mac)
    pub by_channel_station: BTreeMap<(Band, u8, MacAddr, MacAddr), AirtimeCounters>,
    pub deauth_disassoc_count: u64,
    pub auth_frame_count: u64,
    pub probe_req_count: u64,
    pub deauth_by_bssid: BTreeMap<MacAddr, u64>,
    pub auth_by_bssid: BTreeMap<MacAddr, u64>,
    pub beacon_bssids_by_channel: BTreeMap<(Band, u8), BTreeSet<MacAddr>>,
    pub security_by_bssid: BTreeMap<MacAddr, SecurityLevel>,
    pub security_flap_bssids: BTreeSet<MacAddr>,
    pub beacon_first_channel_by_bssid: BTreeMap<MacAddr, (Band, u8)>,
    pub beacon_last_channel_by_bssid: BTreeMap<MacAddr, (Band, u8)>,
    pub beacon_seen_channels_by_bssid: BTreeMap<MacAddr, BTreeSet<(Band, u8)>>,
    pub channel_flap_bssids: BTreeSet<MacAddr>,
    pub probe_stations: BTreeSet<MacAddr>,
    pub qbss_utils_by_channel: BTreeMap<(Band, u8), Vec<f32>>,
}

impl PacketTimeBucket {
    /// Returns the highest WIDS or RF-anomaly severity observed in this 1-second bucket
    /// evaluated against the supplied [`ObservationPolicy`].
    pub fn alert_severity_with_policy(
        &self,
        policy: &ObservationPolicy,
    ) -> Option<ObservationSeverity> {
        let deauth_warn = (policy.deauth_peak_threshold * 2 / 5).max(2);
        if self.deauth_disassoc_count >= policy.deauth_peak_threshold
            || self
                .beacon_bssids_by_channel
                .values()
                .any(|s| s.len() >= policy.beacon_flood_threshold)
        {
            Some(ObservationSeverity::Critical)
        } else if self.deauth_disassoc_count >= deauth_warn
            || self.auth_frame_count >= policy.auth_peak_threshold
            || (self.totals.packet_count >= 50 && self.totals.retry_pct() > policy.high_retry_pct)
        {
            Some(ObservationSeverity::Warning)
        } else {
            None
        }
    }

    /// Returns the highest WIDS or RF-anomaly severity observed in this 1-second bucket
    /// using [`ObservationPolicy::default`].
    pub fn alert_severity(&self) -> Option<ObservationSeverity> {
        self.alert_severity_with_policy(&ObservationPolicy::default())
    }
}

/// Output produced by slicing [`TimeSeriesStore`] over `[start_us, end_us]`.
#[derive(Debug, Clone, Default)]
pub struct TimeSliceSummary {
    pub start_us: u64,
    pub end_us: u64,
    pub window_us: u64,
    pub bucket_duration_us: u64,
    pub totals: AirtimeCounters,
    pub by_channel: BTreeMap<(Band, u8), AirtimeCounters>,
    pub channel_active_buckets: BTreeMap<(Band, u8), u64>,
    pub by_bssid: BTreeMap<MacAddr, AirtimeCounters>,
    pub by_channel_bssid: BTreeMap<(Band, u8, MacAddr), AirtimeCounters>,
    pub by_station: BTreeMap<(MacAddr, MacAddr), AirtimeCounters>,
    pub by_channel_station: BTreeMap<(Band, u8, MacAddr, MacAddr), AirtimeCounters>,
    pub deauth_disassoc_count: u64,
    pub peak_deauth_per_sec: u64,
    pub auth_frame_count: u64,
    pub peak_auth_per_sec: u64,
    pub deauth_by_bssid: BTreeMap<MacAddr, (u64, u64)>,
    pub auth_by_bssid: BTreeMap<MacAddr, (u64, u64)>,
    pub peak_beacon_bssids_per_sec_by_channel: BTreeMap<(Band, u8), usize>,
    pub alert_buckets: BTreeMap<u64, ObservationSeverity>,
    pub security_flap_bssids: BTreeSet<MacAddr>,
    pub channel_flap_bssids: BTreeSet<MacAddr>,
    pub active_probe_stations: BTreeSet<MacAddr>,
}

/// Time-indexed bucket store enabling interactive timeline range selection without re-parsing packets.
#[derive(Debug, Clone)]
pub struct TimeSeriesStore {
    pub bucket_duration_us: u64,
    pub fcs_mode: FcsFilterMode,
    pub first_ts_us: Option<u64>,
    pub last_ts_us: Option<u64>,
    pub total_seen_packets: u64,
    pub filtered_bad_fcs_packets: u64,
    buckets: BTreeMap<u64, PacketTimeBucket>,
}

impl Default for TimeSeriesStore {
    fn default() -> Self {
        Self::new(BUCKET_DURATION_US, FcsFilterMode::AcceptValidOnly)
    }
}

impl TimeSeriesStore {
    pub fn new(bucket_duration_us: u64, fcs_mode: FcsFilterMode) -> Self {
        Self {
            bucket_duration_us: bucket_duration_us.max(100_000),
            fcs_mode,
            first_ts_us: None,
            last_ts_us: None,
            total_seen_packets: 0,
            filtered_bad_fcs_packets: 0,
            buckets: BTreeMap::new(),
        }
    }

    pub fn clear(&mut self) {
        self.first_ts_us = None;
        self.last_ts_us = None;
        self.total_seen_packets = 0;
        self.filtered_bad_fcs_packets = 0;
        self.buckets.clear();
    }

    pub fn bucket_count(&self) -> usize {
        self.buckets.len()
    }

    pub fn buckets(&self) -> &BTreeMap<u64, PacketTimeBucket> {
        &self.buckets
    }

    /// Returns references to all 1-second buckets overlapping `[start_rel_us, end_rel_us]`.
    pub fn buckets_in_range(
        &self,
        start_rel_us: Option<u64>,
        end_rel_us: Option<u64>,
    ) -> Vec<&PacketTimeBucket> {
        if let (Some(s), Some(e)) = (start_rel_us, end_rel_us)
            && s > e
        {
            return Vec::new();
        }
        let Some(&last_idx) = self.buckets.keys().next_back() else {
            return Vec::new();
        };
        let bucket_dur = self.bucket_duration_us.max(100_000);
        let lo_idx = start_rel_us.map_or(0, |s| s / bucket_dur);
        let hi_idx = end_rel_us.map_or(last_idx, |e| e / bucket_dur);
        if lo_idx > hi_idx {
            return Vec::new();
        }
        self.buckets
            .range(lo_idx..=hi_idx)
            .map(|(_, b)| b)
            .collect()
    }

    /// Inserts a parsed frame if accepted by `fcs_mode`. Returns `true` if included.
    pub fn record(&mut self, frame: &ParsedFrame) -> bool {
        self.total_seen_packets += 1;
        match self.fcs_mode {
            FcsFilterMode::AcceptValidOnly if frame.bad_fcs => {
                self.filtered_bad_fcs_packets += 1;
                return false;
            }
            FcsFilterMode::AcceptCorruptOnly if !frame.bad_fcs => {
                return false;
            }
            _ => {}
        }

        let origin = *self.first_ts_us.get_or_insert(frame.capture_ts_us);
        self.last_ts_us = Some(
            self.last_ts_us
                .map_or(frame.capture_ts_us, |t| t.max(frame.capture_ts_us)),
        );

        let bucket_dur = self.bucket_duration_us.max(100_000);
        let rel_us = frame.capture_ts_us.saturating_sub(origin);
        let bucket_idx = rel_us / bucket_dur;

        if !self.buckets.contains_key(&bucket_idx) && self.buckets.len() >= MAX_TIME_BUCKETS {
            if let Some(&oldest_idx) = self.buckets.keys().next()
                && bucket_idx < oldest_idx
            {
                return false;
            }
            self.buckets.pop_first();
        }

        let bucket = self
            .buckets
            .entry(bucket_idx)
            .or_insert_with(|| PacketTimeBucket {
                bucket_index: bucket_idx,
                ..Default::default()
            });

        bucket.totals.record(frame);
        if frame.channel > 0 {
            let ch_key = (frame.band, frame.channel);
            if bucket.by_channel.contains_key(&ch_key)
                || bucket.by_channel.len() < MAX_CHANNELS_PER_BUCKET
            {
                bucket.by_channel.entry(ch_key).or_default().record(frame);
            }
        }
        match frame.subtype {
            FrameSubtype::Deauth | FrameSubtype::Disassoc => {
                bucket.deauth_disassoc_count += 1;
                if let Some(bss) = frame.bssid.or(frame.transmitter)
                    && (bucket.deauth_by_bssid.contains_key(&bss)
                        || bucket.deauth_by_bssid.len() < MAX_WIDS_ENTRIES_PER_BUCKET)
                {
                    *bucket.deauth_by_bssid.entry(bss).or_insert(0) += 1;
                }
            }
            FrameSubtype::Auth => {
                bucket.auth_frame_count += 1;
                if let Some(bss) = frame.bssid.or(frame.receiver)
                    && (bucket.auth_by_bssid.contains_key(&bss)
                        || bucket.auth_by_bssid.len() < MAX_WIDS_ENTRIES_PER_BUCKET)
                {
                    *bucket.auth_by_bssid.entry(bss).or_insert(0) += 1;
                }
            }
            FrameSubtype::ProbeRequest => {
                bucket.probe_req_count += 1;
                if let Some(sta) = frame.transmitter
                    && !sta.is_broadcast()
                    && !sta.is_multicast()
                    && sta != MacAddr::ZERO
                    && bucket.probe_stations.len() < MAX_WIDS_ENTRIES_PER_BUCKET
                {
                    bucket.probe_stations.insert(sta);
                }
            }
            FrameSubtype::Beacon => {
                if frame.channel > 0
                    && let Some(bss) = frame.bssid.or(frame.transmitter)
                {
                    let ch_key = (frame.band, frame.channel);
                    let beacon_ch = frame.beacon_advertised_channel();
                    let beacon_ch_key = (frame.band, beacon_ch);
                    if bucket.beacon_bssids_by_channel.contains_key(&ch_key)
                        || bucket.beacon_bssids_by_channel.len() < MAX_CHANNELS_PER_BUCKET
                    {
                        let set = bucket.beacon_bssids_by_channel.entry(ch_key).or_default();
                        if set.len() < MAX_BEACON_BSSIDS_PER_CHANNEL_BUCKET {
                            set.insert(bss);
                        }
                    }
                    if frame.band != Band::Unknown
                        && beacon_ch > 0
                        && let Some(bssid) = frame.bssid
                        && frame.ies.as_ref().is_none_or(|ies| !ies.ie_truncated)
                        && (bucket.beacon_last_channel_by_bssid.contains_key(&bssid)
                            || bucket.beacon_last_channel_by_bssid.len()
                                < MAX_WIDS_ENTRIES_PER_BUCKET)
                    {
                        bucket
                            .beacon_first_channel_by_bssid
                            .entry(bssid)
                            .or_insert(beacon_ch_key);
                        let prev = bucket
                            .beacon_last_channel_by_bssid
                            .insert(bssid, beacon_ch_key);
                        let seen = bucket
                            .beacon_seen_channels_by_bssid
                            .entry(bssid)
                            .or_default();
                        if prev.is_some_and(|(pb, pch)| {
                            pb == beacon_ch_key.0 && pch != beacon_ch_key.1
                        }) && seen.contains(&beacon_ch_key)
                            && bucket.channel_flap_bssids.len() < MAX_WIDS_ENTRIES_PER_BUCKET
                        {
                            bucket.channel_flap_bssids.insert(bssid);
                        }
                        if seen.len() < 16 {
                            seen.insert(beacon_ch_key);
                        }
                    }
                    if beacon_ch > 0
                        && let Some(ref ies) = frame.ies
                        && let Some(qbss) = ies.qbss_load
                        && (bucket.qbss_utils_by_channel.contains_key(&beacon_ch_key)
                            || bucket.qbss_utils_by_channel.len() < MAX_CHANNELS_PER_BUCKET)
                    {
                        let list = bucket
                            .qbss_utils_by_channel
                            .entry(beacon_ch_key)
                            .or_default();
                        if list.len() < 64 {
                            list.push(qbss.utilization_pct);
                        }
                    }
                }
            }
            _ => {}
        }
        if matches!(
            frame.subtype,
            FrameSubtype::Beacon | FrameSubtype::ProbeResponse
        ) && let Some(ref ies) = frame.ies
            && !ies.ie_truncated
            && let Some(bss) = frame.bssid
        {
            let sec = ies.security.resolved_level();
            if let Some(&prev_sec) = bucket.security_by_bssid.get(&bss) {
                if prev_sec != sec
                    && bucket.security_flap_bssids.len() < MAX_WIDS_ENTRIES_PER_BUCKET
                {
                    bucket.security_flap_bssids.insert(bss);
                }
            } else if bucket.security_by_bssid.len() < MAX_WIDS_ENTRIES_PER_BUCKET {
                bucket.security_by_bssid.insert(bss, sec);
            }
        }
        if let Some(bssid) = frame.bssid {
            if bucket.by_bssid.contains_key(&bssid) || bucket.by_bssid.len() < 512 {
                bucket.by_bssid.entry(bssid).or_default().record(frame);
            }
            if frame.channel > 0 {
                let cb_key = (frame.band, frame.channel, bssid);
                if bucket.by_channel_bssid.contains_key(&cb_key)
                    || bucket.by_channel_bssid.len() < 512
                {
                    bucket
                        .by_channel_bssid
                        .entry(cb_key)
                        .or_default()
                        .record(frame);
                }
            }
            if let Some(sta) = frame.station_mac
                && sta != bssid
                && (bucket.by_station.contains_key(&(bssid, sta)) || bucket.by_station.len() < 512)
            {
                bucket
                    .by_station
                    .entry((bssid, sta))
                    .or_default()
                    .record(frame);
            }
            if frame.channel > 0
                && let Some(sta) = frame.station_mac
                && sta != bssid
            {
                let cs_key = (frame.band, frame.channel, bssid, sta);
                if bucket.by_channel_station.contains_key(&cs_key)
                    || bucket.by_channel_station.len() < 512
                {
                    bucket
                        .by_channel_station
                        .entry(cs_key)
                        .or_default()
                        .record(frame);
                }
            }
        }
        true
    }

    /// Returns all 1-second bucket indices with an active WIDS or high-retry alert across the store
    /// evaluated against [`ObservationPolicy::default`].
    pub fn all_alert_buckets(&self) -> BTreeMap<u64, ObservationSeverity> {
        self.all_alert_buckets_with_policy(&ObservationPolicy::default())
    }

    /// Returns all 1-second bucket indices with an active WIDS or high-retry alert evaluated
    /// against `policy`.
    pub fn all_alert_buckets_with_policy(
        &self,
        policy: &ObservationPolicy,
    ) -> BTreeMap<u64, ObservationSeverity> {
        self.buckets
            .iter()
            .filter_map(|(&idx, b)| b.alert_severity_with_policy(policy).map(|sev| (idx, sev)))
            .collect()
    }

    /// Aggregates all buckets overlapping the relative microsecond window `[start_us, end_us]`
    /// using [`ObservationPolicy::default`].
    pub fn slice(&self, start_rel_us: Option<u64>, end_rel_us: Option<u64>) -> TimeSliceSummary {
        self.slice_with_policy(start_rel_us, end_rel_us, &ObservationPolicy::default())
    }

    /// Aggregates all buckets overlapping the relative microsecond window `[start_us, end_us]`,
    /// scoring alert markers with `policy`.
    pub fn slice_with_policy(
        &self,
        start_rel_us: Option<u64>,
        end_rel_us: Option<u64>,
        policy: &ObservationPolicy,
    ) -> TimeSliceSummary {
        if let (Some(s), Some(e)) = (start_rel_us, end_rel_us)
            && s > e
        {
            return TimeSliceSummary::default();
        }
        let Some((&first_idx, &last_idx)) = self
            .buckets
            .keys()
            .next()
            .zip(self.buckets.keys().next_back())
        else {
            return TimeSliceSummary::default();
        };

        let bucket_dur = self.bucket_duration_us.max(100_000);
        let lo_idx = start_rel_us.map(|u| u / bucket_dur).unwrap_or(first_idx);
        let hi_idx = end_rel_us.map(|u| u / bucket_dur).unwrap_or(last_idx);
        if lo_idx > hi_idx {
            return TimeSliceSummary::default();
        }

        let mut summary = TimeSliceSummary {
            start_us: lo_idx.saturating_mul(bucket_dur),
            end_us: hi_idx.saturating_add(1).saturating_mul(bucket_dur),
            window_us: (hi_idx - lo_idx)
                .saturating_add(1)
                .saturating_mul(bucket_dur),
            bucket_duration_us: bucket_dur,
            ..Default::default()
        };

        let mut channel_bucket_sets: BTreeMap<(Band, u8), BTreeSet<u64>> = BTreeMap::new();
        let mut seen_sec_by_bssid: BTreeMap<MacAddr, SecurityLevel> = BTreeMap::new();
        let mut last_ch_by_bssid: BTreeMap<MacAddr, (Band, u8)> = BTreeMap::new();
        let mut seen_chs_by_bssid: BTreeMap<MacAddr, BTreeSet<(Band, u8)>> = BTreeMap::new();
        for (&idx, bucket) in self.buckets.range(lo_idx..=hi_idx) {
            summary.totals.merge_from(&bucket.totals);
            summary.deauth_disassoc_count += bucket.deauth_disassoc_count;
            summary.peak_deauth_per_sec = summary
                .peak_deauth_per_sec
                .max(bucket.deauth_disassoc_count);
            summary.auth_frame_count += bucket.auth_frame_count;
            summary.peak_auth_per_sec = summary.peak_auth_per_sec.max(bucket.auth_frame_count);
            if let Some(sev) = bucket.alert_severity_with_policy(policy) {
                summary.alert_buckets.insert(idx, sev);
            }
            for &bss in &bucket.security_flap_bssids {
                if summary.security_flap_bssids.len() < MAX_SLICE_ENTITIES {
                    summary.security_flap_bssids.insert(bss);
                }
            }
            for (&bss, &sec) in &bucket.security_by_bssid {
                if let Some(&prev_sec) = seen_sec_by_bssid.get(&bss) {
                    if prev_sec != sec && summary.security_flap_bssids.len() < MAX_SLICE_ENTITIES {
                        summary.security_flap_bssids.insert(bss);
                    }
                } else if seen_sec_by_bssid.len() < MAX_SLICE_ENTITIES {
                    seen_sec_by_bssid.insert(bss, sec);
                }
            }
            for &bss in &bucket.channel_flap_bssids {
                if summary.channel_flap_bssids.len() < MAX_SLICE_ENTITIES {
                    summary.channel_flap_bssids.insert(bss);
                }
            }
            for &sta in &bucket.probe_stations {
                if summary.active_probe_stations.len() < MAX_SLICE_ENTITIES {
                    summary.active_probe_stations.insert(sta);
                }
            }
            for (&bss, &first_ch) in &bucket.beacon_first_channel_by_bssid {
                let last_ch = bucket
                    .beacon_last_channel_by_bssid
                    .get(&bss)
                    .copied()
                    .unwrap_or(first_ch);
                for (step_idx, step_ch) in [first_ch, last_ch].into_iter().enumerate() {
                    if step_idx == 1 && first_ch == last_ch {
                        continue;
                    }
                    if last_ch_by_bssid
                        .get(&bss)
                        .is_some_and(|&(pb, pch)| pb == step_ch.0 && pch != step_ch.1)
                        && seen_chs_by_bssid
                            .get(&bss)
                            .is_some_and(|s| s.contains(&step_ch))
                        && summary.channel_flap_bssids.len() < MAX_SLICE_ENTITIES
                    {
                        summary.channel_flap_bssids.insert(bss);
                    }
                    if last_ch_by_bssid.contains_key(&bss)
                        || last_ch_by_bssid.len() < MAX_SLICE_ENTITIES
                    {
                        last_ch_by_bssid.insert(bss, step_ch);
                        let seen = seen_chs_by_bssid.entry(bss).or_default();
                        if seen.len() < 16 {
                            seen.insert(step_ch);
                        }
                    }
                }
            }
            for (&bssid, &cnt) in &bucket.deauth_by_bssid {
                if summary.deauth_by_bssid.contains_key(&bssid)
                    || summary.deauth_by_bssid.len() < MAX_SLICE_ENTITIES
                {
                    let entry = summary.deauth_by_bssid.entry(bssid).or_insert((0, 0));
                    entry.0 += cnt;
                    entry.1 = entry.1.max(cnt);
                }
            }
            for (&bssid, &cnt) in &bucket.auth_by_bssid {
                if summary.auth_by_bssid.contains_key(&bssid)
                    || summary.auth_by_bssid.len() < MAX_SLICE_ENTITIES
                {
                    let entry = summary.auth_by_bssid.entry(bssid).or_insert((0, 0));
                    entry.0 += cnt;
                    entry.1 = entry.1.max(cnt);
                }
            }
            for (&ch_key, bssids) in &bucket.beacon_bssids_by_channel {
                let peak = summary
                    .peak_beacon_bssids_per_sec_by_channel
                    .entry(ch_key)
                    .or_insert(0);
                *peak = (*peak).max(bssids.len());
            }
            for (&ch_key, counters) in &bucket.by_channel {
                summary
                    .by_channel
                    .entry(ch_key)
                    .or_default()
                    .merge_from(counters);
                channel_bucket_sets.entry(ch_key).or_default().insert(idx);
            }
            for (&bssid, counters) in &bucket.by_bssid {
                if summary.by_bssid.contains_key(&bssid)
                    || summary.by_bssid.len() < MAX_SLICE_ENTITIES
                {
                    summary
                        .by_bssid
                        .entry(bssid)
                        .or_default()
                        .merge_from(counters);
                }
            }
            for (&cb_key, counters) in &bucket.by_channel_bssid {
                if summary.by_channel_bssid.contains_key(&cb_key)
                    || summary.by_channel_bssid.len() < MAX_SLICE_ENTITIES
                {
                    summary
                        .by_channel_bssid
                        .entry(cb_key)
                        .or_default()
                        .merge_from(counters);
                }
            }
            for (&sta_key, counters) in &bucket.by_station {
                if summary.by_station.contains_key(&sta_key)
                    || summary.by_station.len() < MAX_SLICE_ENTITIES
                {
                    summary
                        .by_station
                        .entry(sta_key)
                        .or_default()
                        .merge_from(counters);
                }
            }
            for (&cs_key, counters) in &bucket.by_channel_station {
                if summary.by_channel_station.contains_key(&cs_key)
                    || summary.by_channel_station.len() < MAX_SLICE_ENTITIES
                {
                    summary
                        .by_channel_station
                        .entry(cs_key)
                        .or_default()
                        .merge_from(counters);
                }
            }
        }

        for (ch_key, set) in channel_bucket_sets {
            summary
                .channel_active_buckets
                .insert(ch_key, set.len() as u64);
        }

        summary
    }
}
