// SPDX-License-Identifier: GPL-3.0-or-later
//! Sequence-number gap loss estimation, channel dwell coverage tracking, and rate-fallback metrics.

use std::collections::BTreeMap;

use crate::buckets::TimeSliceSummary;
use crate::ieee80211::ParsedFrame;
use crate::json_min::{escape_json_string, finite_f32};
use crate::model::{Band, FrameKind, MacAddr, PhyMode};
use crate::provenance::{MacPseudonymizer, format_mac_opt};

/// Maximum sequence-number forward jump treated as contiguous packet loss within one dwell.
/// Jumps above this threshold reset the baseline as an out-of-dwell discontinuity.
pub const MAX_CONTIGUOUS_SEQ_GAP: u16 = 64;

/// Maximum per-transmitter sequence-state entries retained to bound memory on dense captures.
pub const MAX_SEQ_TRACKERS: usize = 32_768;

/// Maximum per-channel dwell log segments retained in memory.
pub const MAX_DWELL_SEGMENTS: usize = 100_000;

/// Sequence-number space key per 802.11 transmitter: Mgmt, Non-QoS Data, or QoS TID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeqCategory {
    Management,
    NonQosData,
    QosTid(u8),
}

/// Source used to compute channel listening time (`listened_us`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoverageSource {
    DwellLog,
    InferredBuckets,
}

impl CoverageSource {
    pub fn label(self) -> &'static str {
        match self {
            Self::DwellLog => "dwell_log",
            Self::InferredBuckets => "inferred_buckets",
        }
    }
}

/// Single contiguous listening window on one RF channel from a `.dwell.csv` sidecar or live hopper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelDwellSegment {
    pub start_ts_us: u64,
    pub end_ts_us: u64,
    pub band: Band,
    pub channel: u8,
    /// Channel width in MHz, or zero when the capture backend cannot confirm it.
    pub width_mhz: u16,
    pub ok: bool,
}

#[derive(Debug, Clone, Copy)]
struct LastSeqState {
    seen: u64,
    seq: u16,
    ch_key: (Band, u8),
    dwell_epoch: Option<usize>,
}

#[derive(Debug, Clone, Default)]
pub struct LossAccumulator {
    pub observed_seq_frames: u64,
    pub expected_seq_frames: u64,
    pub est_missed_frames: u64,
    pub duplicate_retries: u64,
    pub discontinuities: u64,
    pub total_frames: u64,
    pub rate_estimated_frames: u64,
}

impl LossAccumulator {
    pub fn est_loss_pct(&self) -> f32 {
        if self.expected_seq_frames == 0 {
            0.0
        } else {
            ((self.est_missed_frames as f64 / self.expected_seq_frames as f64) * 100.0)
                .clamp(0.0, 100.0) as f32
        }
    }

    pub fn rate_estimated_pct(&self) -> f32 {
        if self.total_frames == 0 {
            0.0
        } else {
            ((self.rate_estimated_frames as f64 / self.total_frames as f64) * 100.0)
                .clamp(0.0, 100.0) as f32
        }
    }
}

type SeqKey = (MacAddr, Option<MacAddr>, SeqCategory);

/// Tracks sequence-number gaps within continuous same-channel dwell intervals and rate fallbacks.
#[derive(Debug, Clone, Default)]
pub struct SequenceLossTracker {
    seq_order: std::collections::BTreeSet<(u64, SeqKey)>,
    seq_states: BTreeMap<SeqKey, LastSeqState>,
    pub overall: LossAccumulator,
    pub by_channel: BTreeMap<(Band, u8), LossAccumulator>,
    pub by_transmitter: BTreeMap<MacAddr, LossAccumulator>,
    pub rate_estimated_by_phy: BTreeMap<PhyMode, u64>,
    pub parse_errors: u64,
}

impl SequenceLossTracker {
    pub fn clear(&mut self) {
        self.seq_order.clear();
        self.seq_states.clear();
        self.overall = LossAccumulator::default();
        self.by_channel.clear();
        self.by_transmitter.clear();
        self.rate_estimated_by_phy.clear();
        self.parse_errors = 0;
    }

    /// Finds the dwell segment index covering `ts_us` on `(band, channel)` if present.
    pub fn find_dwell_epoch(
        dwell_segments: &[ChannelDwellSegment],
        ts_us: u64,
        band: Band,
        channel: u8,
    ) -> Option<usize> {
        if dwell_segments.is_empty() || channel == 0 {
            return None;
        }
        // Binary search the last segment starting at or before `ts_us`.
        let pos = dwell_segments.partition_point(|s| s.start_ts_us <= ts_us);
        for back in 0..4 {
            let Some(idx) = pos.checked_sub(back + 1) else {
                break;
            };
            let seg = dwell_segments[idx];
            if seg.start_ts_us <= ts_us
                && ts_us <= seg.end_ts_us
                && seg.ok
                && seg.channel == channel
                && (seg.band == band || band == Band::Unknown)
            {
                return Some(idx);
            }
        }
        None
    }

    /// Observes one parsed, FCS-accepted frame for loss and missing-rate tracking.
    pub fn observe_frame(&mut self, frame: &ParsedFrame, dwell_epoch: Option<usize>) {
        let ch_key = (frame.band, frame.channel);
        self.overall.total_frames += 1;
        if frame.airtime.estimated {
            self.overall.rate_estimated_frames += 1;
            *self
                .rate_estimated_by_phy
                .entry(frame.airtime.phy)
                .or_insert(0) += 1;
        }
        if frame.channel > 0 {
            let ch_acc = self.by_channel.entry(ch_key).or_default();
            ch_acc.total_frames += 1;
            if frame.airtime.estimated {
                ch_acc.rate_estimated_frames += 1;
            }
        }

        let Some(seq) = frame.sequence_number else {
            return;
        };
        let Some(tx) = frame.transmitter else {
            return;
        };
        if tx.is_broadcast() || tx.is_multicast() || tx == MacAddr::ZERO {
            return;
        }
        let category = match frame.kind {
            FrameKind::Management => SeqCategory::Management,
            FrameKind::Data => match frame.qos_tid {
                Some(tid) => SeqCategory::QosTid(tid),
                None => SeqCategory::NonQosData,
            },
            FrameKind::Control => return,
        };

        let rx_key = if matches!(category, SeqCategory::QosTid(_)) {
            frame
                .receiver
                .filter(|r| !r.is_broadcast() && !r.is_multicast())
        } else {
            None
        };
        let key = (tx, rx_key, category);
        let prev_opt = self.seq_states.get(&key).copied();
        let is_frag_continuation = frame.fragment_number.unwrap_or(0) > 0 && !frame.retry;
        let mut should_update_state = true;
        let mut delta_obs = 0u64;
        let mut delta_exp = 0u64;
        let mut delta_miss = 0u64;
        let mut delta_dup = 0u64;
        let mut delta_disc = 0u64;

        match prev_opt {
            None => {
                delta_obs = 1;
                delta_exp = 1;
            }
            Some(prev) => {
                if prev.ch_key != ch_key || prev.dwell_epoch != dwell_epoch {
                    delta_obs = 1;
                    delta_exp = 1;
                    delta_disc = 1;
                } else {
                    let delta = ((seq & 0x0FFF) + 4096 - (prev.seq & 0x0FFF)) & 0x0FFF;
                    if delta == 0 {
                        if is_frag_continuation {
                            delta_obs = 1;
                            delta_exp = 1;
                        } else {
                            delta_dup = 1;
                        }
                    } else if frame.retry && delta > (4096 - MAX_CONTIGUOUS_SEQ_GAP) {
                        // Out-of-order Block Ack selective retry behind current highest seq: do not rewind baseline.
                        delta_dup = 1;
                        should_update_state = false;
                    } else if delta <= MAX_CONTIGUOUS_SEQ_GAP {
                        delta_obs = 1;
                        delta_exp = u64::from(delta);
                        delta_miss = u64::from(delta - 1);
                    } else {
                        delta_obs = 1;
                        delta_exp = 1;
                        delta_disc = 1;
                    }
                }
            }
        }
        let seen = self.overall.total_frames;
        let evicted = crate::touch_lru_map(
            &mut self.seq_states,
            &mut self.seq_order,
            MAX_SEQ_TRACKERS,
            key,
            prev_opt.map(|p| p.seen),
            seen,
        );
        if let Some((old_tx, _, _)) = evicted
            && old_tx != tx
            && self
                .seq_states
                .range((old_tx, None, SeqCategory::Management)..)
                .next()
                .is_none_or(|(k, _)| k.0 != old_tx)
        {
            self.by_transmitter.remove(&old_tx);
        }
        if should_update_state {
            self.seq_states.insert(
                key,
                LastSeqState {
                    seen,
                    seq,
                    ch_key,
                    dwell_epoch,
                },
            );
        } else if let Some(prev) = self.seq_states.get_mut(&key) {
            prev.seen = seen;
        }

        for acc in [
            Some(&mut self.overall),
            (frame.channel > 0).then(|| self.by_channel.entry(ch_key).or_default()),
            Some(self.by_transmitter.entry(tx).or_default()),
        ]
        .into_iter()
        .flatten()
        {
            acc.observed_seq_frames += delta_obs;
            acc.expected_seq_frames += delta_exp;
            acc.est_missed_frames += delta_miss;
            acc.duplicate_retries += delta_dup;
            acc.discontinuities += delta_disc;
        }
    }
}

/// Per-channel measurement coverage and loss quality metrics.
#[derive(Debug, Clone)]
pub struct ChannelQualitySummary {
    pub band: Band,
    pub channel: u8,
    pub listened_us: u64,
    pub coverage_pct: f32,
    pub total_frames: u64,
    pub expected_seq_frames: u64,
    pub observed_seq_frames: u64,
    pub est_missed_frames: u64,
    pub est_loss_pct: f32,
    pub rate_estimated_frames: u64,
    pub rate_estimated_pct: f32,
    pub discontinuities: u64,
}

/// Per-transmitter top-loss breakdown row.
#[derive(Debug, Clone)]
pub struct TransmitterLossSummary {
    pub transmitter: MacAddr,
    pub observed_seq_frames: u64,
    pub expected_seq_frames: u64,
    pub est_missed_frames: u64,
    pub est_loss_pct: f32,
    pub discontinuities: u64,
}

/// Aggregate capture quality & coverage summary attached to `analyze` and GUI indicators.
#[derive(Debug, Clone)]
pub struct MeasurementQualitySummary {
    pub coverage_source: CoverageSource,
    pub trace_duration_us: u64,
    pub listened_us: u64,
    pub coverage_pct: f32,
    pub total_valid_frames: u64,
    pub parse_errors: u64,
    pub expected_seq_frames: u64,
    pub observed_seq_frames: u64,
    pub est_missed_frames: u64,
    pub est_loss_pct: f32,
    pub duplicate_retries: u64,
    pub discontinuities: u64,
    pub rate_estimated_frames: u64,
    pub rate_estimated_pct: f32,
    pub rate_estimated_by_phy: BTreeMap<String, u64>,
    pub channels: Vec<ChannelQualitySummary>,
    pub top_loss_transmitters: Vec<TransmitterLossSummary>,
}

impl MeasurementQualitySummary {
    /// Builds a deterministic quality summary, aligning frame totals and avoiding capture-wide
    /// sequence-loss carryover when `is_sliced` is true.
    pub fn build_for_slice(
        tracker: &SequenceLossTracker,
        slice: &TimeSliceSummary,
        dwell_segments: &[ChannelDwellSegment],
        non_empty_bucket_count: usize,
        is_sliced: bool,
    ) -> Self {
        let slice_dur_us = slice.window_us.max(slice.bucket_duration_us.max(1));
        let mut dwell_by_ch: BTreeMap<(Band, u8), u64> = BTreeMap::new();
        let mut dwell_total_us = 0u64;
        let is_valid_dwell =
            |s: &ChannelDwellSegment| s.ok && s.channel > 0 && s.end_ts_us > s.start_ts_us;
        let has_dwell = dwell_segments.iter().any(is_valid_dwell);

        let trace_duration_us = if has_dwell {
            let min_s = dwell_segments
                .iter()
                .filter(|s| is_valid_dwell(s))
                .map(|s| s.start_ts_us)
                .min()
                .unwrap_or(0);
            let max_e = dwell_segments
                .iter()
                .filter(|s| is_valid_dwell(s))
                .map(|s| s.end_ts_us)
                .max()
                .unwrap_or(0);
            max_e.saturating_sub(min_s).max(slice_dur_us)
        } else {
            slice_dur_us
        };

        if has_dwell {
            for seg in dwell_segments.iter().filter(|s| is_valid_dwell(s)) {
                let dur = seg.end_ts_us.saturating_sub(seg.start_ts_us);
                dwell_total_us = dwell_total_us.saturating_add(dur);
                let slot = dwell_by_ch.entry((seg.band, seg.channel)).or_insert(0);
                *slot = slot.saturating_add(dur);
            }
        }

        let coverage_source = if has_dwell {
            CoverageSource::DwellLog
        } else {
            CoverageSource::InferredBuckets
        };

        let inferred_total_us = (non_empty_bucket_count as u64)
            .saturating_mul(slice.bucket_duration_us.max(1))
            .min(trace_duration_us);
        let listened_us = if has_dwell {
            dwell_total_us.min(trace_duration_us)
        } else {
            inferred_total_us
        };
        let coverage_pct = if trace_duration_us == 0 {
            0.0
        } else {
            ((listened_us as f64 / trace_duration_us as f64) * 100.0).clamp(0.0, 100.0) as f32
        };

        let mut all_ch_keys: Vec<(Band, u8)> = if is_sliced {
            slice
                .by_channel
                .keys()
                .chain(slice.channel_active_buckets.keys())
                .chain(dwell_by_ch.keys())
                .copied()
                .filter(|&(_, ch)| ch > 0)
                .collect()
        } else {
            tracker
                .by_channel
                .keys()
                .chain(slice.channel_active_buckets.keys())
                .chain(dwell_by_ch.keys())
                .copied()
                .filter(|&(_, ch)| ch > 0)
                .collect()
        };
        all_ch_keys.sort();
        all_ch_keys.dedup();

        let mut channels = Vec::with_capacity(all_ch_keys.len());
        for (band, ch) in all_ch_keys {
            let acc = if is_sliced {
                LossAccumulator::default()
            } else {
                tracker
                    .by_channel
                    .get(&(band, ch))
                    .cloned()
                    .unwrap_or_default()
            };
            let ch_total_frames = if is_sliced {
                slice
                    .by_channel
                    .get(&(band, ch))
                    .map_or(0, |c| c.packet_count)
            } else {
                acc.total_frames
            };
            let ch_listened_us = if has_dwell {
                dwell_by_ch
                    .get(&(band, ch))
                    .copied()
                    .unwrap_or(0)
                    .min(trace_duration_us)
            } else {
                slice
                    .channel_active_buckets
                    .get(&(band, ch))
                    .copied()
                    .unwrap_or(0)
                    .saturating_mul(slice.bucket_duration_us)
                    .min(trace_duration_us)
            };
            let ch_cov = if trace_duration_us == 0 {
                0.0
            } else {
                ((ch_listened_us as f64 / trace_duration_us as f64) * 100.0).clamp(0.0, 100.0)
                    as f32
            };
            channels.push(ChannelQualitySummary {
                band,
                channel: ch,
                listened_us: ch_listened_us,
                coverage_pct: ch_cov,
                total_frames: ch_total_frames,
                expected_seq_frames: acc.expected_seq_frames,
                observed_seq_frames: acc.observed_seq_frames,
                est_missed_frames: acc.est_missed_frames,
                est_loss_pct: acc.est_loss_pct(),
                rate_estimated_frames: acc.rate_estimated_frames,
                rate_estimated_pct: acc.rate_estimated_pct(),
                discontinuities: acc.discontinuities,
            });
        }

        if is_sliced {
            return Self {
                coverage_source,
                trace_duration_us,
                listened_us,
                coverage_pct,
                total_valid_frames: slice.totals.packet_count,
                parse_errors: 0,
                expected_seq_frames: 0,
                observed_seq_frames: 0,
                est_missed_frames: 0,
                est_loss_pct: 0.0,
                duplicate_retries: 0,
                discontinuities: 0,
                rate_estimated_frames: 0,
                rate_estimated_pct: 0.0,
                rate_estimated_by_phy: BTreeMap::new(),
                channels,
                top_loss_transmitters: Vec::new(),
            };
        }

        let rate_estimated_by_phy: BTreeMap<String, u64> = tracker
            .rate_estimated_by_phy
            .iter()
            .map(|(phy, &cnt)| (phy.short_label().to_owned(), cnt))
            .collect();

        let mut top_loss_transmitters: Vec<TransmitterLossSummary> = tracker
            .by_transmitter
            .iter()
            .filter(|(_, acc)| acc.est_missed_frames > 0)
            .map(|(&tx, acc)| TransmitterLossSummary {
                transmitter: tx,
                observed_seq_frames: acc.observed_seq_frames,
                expected_seq_frames: acc.expected_seq_frames,
                est_missed_frames: acc.est_missed_frames,
                est_loss_pct: acc.est_loss_pct(),
                discontinuities: acc.discontinuities,
            })
            .collect();
        top_loss_transmitters.sort_by(|a, b| {
            b.est_missed_frames
                .cmp(&a.est_missed_frames)
                .then_with(|| a.transmitter.cmp(&b.transmitter))
        });
        top_loss_transmitters.truncate(20);

        Self {
            coverage_source,
            trace_duration_us,
            listened_us,
            coverage_pct,
            total_valid_frames: tracker.overall.total_frames,
            parse_errors: tracker.parse_errors,
            expected_seq_frames: tracker.overall.expected_seq_frames,
            observed_seq_frames: tracker.overall.observed_seq_frames,
            est_missed_frames: tracker.overall.est_missed_frames,
            est_loss_pct: tracker.overall.est_loss_pct(),
            duplicate_retries: tracker.overall.duplicate_retries,
            discontinuities: tracker.overall.discontinuities,
            rate_estimated_frames: tracker.overall.rate_estimated_frames,
            rate_estimated_pct: tracker.overall.rate_estimated_pct(),
            rate_estimated_by_phy,
            channels,
            top_loss_transmitters,
        }
    }

    pub fn channel_quality(&self, band: Band, channel: u8) -> Option<&ChannelQualitySummary> {
        self.channels
            .iter()
            .find(|c| c.band == band && c.channel == channel)
    }

    /// Serializes measurement quality as a JSON object string (optionally pseudonymizing TX MACs).
    pub fn to_json_object(&self, pseudo: Option<&MacPseudonymizer>) -> String {
        use std::fmt::Write;
        let mut out = String::new();
        let _ = writeln!(out, "{{");
        let _ = writeln!(
            out,
            "    \"coverage_source\": \"{}\",\n    \"trace_duration_us\": {},\n    \"listened_us\": {},\n    \"coverage_pct\": {:.2},\n    \"total_valid_frames\": {},\n    \"parse_errors\": {},\n    \"expected_seq_frames\": {},\n    \"observed_seq_frames\": {},\n    \"est_missed_frames\": {},\n    \"est_loss_pct\": {:.2},\n    \"duplicate_retries\": {},\n    \"discontinuities\": {},\n    \"rate_estimated_frames\": {},\n    \"rate_estimated_pct\": {:.2},",
            escape_json_string(self.coverage_source.label()),
            self.trace_duration_us,
            self.listened_us,
            finite_f32(self.coverage_pct),
            self.total_valid_frames,
            self.parse_errors,
            self.expected_seq_frames,
            self.observed_seq_frames,
            self.est_missed_frames,
            finite_f32(self.est_loss_pct),
            self.duplicate_retries,
            self.discontinuities,
            self.rate_estimated_frames,
            finite_f32(self.rate_estimated_pct),
        );
        let _ = write!(out, "    \"channels\": [");
        for (i, c) in self.channels.iter().enumerate() {
            let comma = if i + 1 < self.channels.len() { "," } else { "" };
            let _ = write!(
                out,
                "{{\"band\":\"{}\",\"channel\":{},\"listened_us\":{},\"coverage_pct\":{:.2},\"total_frames\":{},\"expected_seq_frames\":{},\"observed_seq_frames\":{},\"est_missed_frames\":{},\"est_loss_pct\":{:.2},\"rate_estimated_frames\":{},\"rate_estimated_pct\":{:.2}}}{comma}",
                escape_json_string(c.band.label()),
                c.channel,
                c.listened_us,
                finite_f32(c.coverage_pct),
                c.total_frames,
                c.expected_seq_frames,
                c.observed_seq_frames,
                c.est_missed_frames,
                finite_f32(c.est_loss_pct),
                c.rate_estimated_frames,
                finite_f32(c.rate_estimated_pct),
            );
        }
        let _ = writeln!(out, "],");
        let _ = write!(out, "    \"top_loss_transmitters\": [");
        for (i, t) in self.top_loss_transmitters.iter().enumerate() {
            let comma = if i + 1 < self.top_loss_transmitters.len() {
                ","
            } else {
                ""
            };
            let mac_s = format_mac_opt(t.transmitter, pseudo);
            let _ = write!(
                out,
                "{{\"transmitter\":\"{}\",\"observed_seq_frames\":{},\"expected_seq_frames\":{},\"est_missed_frames\":{},\"est_loss_pct\":{:.2}}}{comma}",
                escape_json_string(&mac_s),
                t.observed_seq_frames,
                t.expected_seq_frames,
                t.est_missed_frames,
                finite_f32(t.est_loss_pct),
            );
        }
        let _ = writeln!(out, "]");
        let _ = write!(out, "  }}");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::airtime::calculate_frame_airtime;
    use crate::model::FrameSubtype;
    use crate::radiotap_ext::RadiotapInfo;

    fn dummy_frame(
        ts_us: u64,
        band: Band,
        channel: u8,
        tx: MacAddr,
        seq: u16,
        tid: Option<u8>,
    ) -> ParsedFrame {
        let rt = RadiotapInfo {
            header_len: 8,
            freq_mhz: Some(if channel <= 13 { 2412 } else { 5180 }),
            rate_500kbps: Some(48),
            ..Default::default()
        };
        ParsedFrame {
            capture_ts_us: ts_us,
            band,
            channel,
            rssi_dbm: Some(-50),
            bad_fcs: false,
            has_fcs_at_end: false,
            ampdu_ref: None,
            kind: FrameKind::Data,
            subtype: if tid.is_some() {
                FrameSubtype::QosData
            } else {
                FrameSubtype::Data
            },
            retry: false,
            to_ds: false,
            from_ds: true,
            protected: false,
            sequence_number: Some(seq),
            fragment_number: None,
            qos_tid: tid,
            receiver: Some(MacAddr([0x11; 6])),
            transmitter: Some(tx),
            bssid: Some(tx),
            station_mac: Some(MacAddr([0x11; 6])),
            beacon_tsf_us: None,
            beacon_interval_tu: None,
            reason_code: None,
            status_code: None,
            auth_algorithm: None,
            auth_seq: None,
            assoc_id: None,
            action_category: None,
            action_code: None,
            on_air_bytes: 128,
            airtime: calculate_frame_airtime(&rt, 128, FrameKind::Data, false),
            ies: None,
            radiotap: rt,
        }
    }

    #[test]
    fn computes_sequence_loss_modulo_4096_ignoring_retries_and_resets_across_dwells() {
        let mut tracker = SequenceLossTracker::default();
        let tx = MacAddr([0x02, 0x00, 0x00, 0x00, 0x01, 0x01]);
        // Same dwell epoch=Some(0): seq 4094, then wrap to 1 (missed 4095, 0 => 2 missed), then retry seq 1
        tracker.observe_frame(
            &dummy_frame(1_000, Band::Band5Ghz, 36, tx, 4094, Some(0)),
            Some(0),
        );
        tracker.observe_frame(
            &dummy_frame(2_000, Band::Band5Ghz, 36, tx, 1, Some(0)),
            Some(0),
        );
        tracker.observe_frame(
            &dummy_frame(2_100, Band::Band5Ghz, 36, tx, 1, Some(0)),
            Some(0),
        );
        assert_eq!(tracker.overall.observed_seq_frames, 2);
        assert_eq!(tracker.overall.expected_seq_frames, 4);
        assert_eq!(tracker.overall.est_missed_frames, 2);
        assert_eq!(tracker.overall.duplicate_retries, 1);

        // Dwell switch to epoch Some(2) with big jump -> discontinuity reset, no false missed burst
        tracker.observe_frame(
            &dummy_frame(500_000, Band::Band5Ghz, 36, tx, 200, Some(0)),
            Some(2),
        );
        assert_eq!(tracker.overall.est_missed_frames, 2);
        assert_eq!(tracker.overall.discontinuities, 1);
    }

    #[test]
    fn isolates_qos_sequences_per_receiver_and_handles_out_of_order_block_ack_retries() {
        let mut tracker = SequenceLossTracker::default();
        let ap = MacAddr([0x02, 0xAA, 0x00, 0x00, 0x00, 0x01]);
        let sta1 = MacAddr([0x02, 0xBB, 0x00, 0x00, 0x00, 0x11]);
        let sta2 = MacAddr([0x02, 0xBB, 0x00, 0x00, 0x00, 0x22]);

        let mut f1 = dummy_frame(1_000, Band::Band5Ghz, 36, ap, 100, Some(0));
        f1.receiver = Some(sta1);
        let mut f2 = dummy_frame(2_000, Band::Band5Ghz, 36, ap, 500, Some(0));
        f2.receiver = Some(sta2);
        let mut f3 = dummy_frame(3_000, Band::Band5Ghz, 36, ap, 102, Some(0));
        f3.receiver = Some(sta1);
        let mut f4 = dummy_frame(4_000, Band::Band5Ghz, 36, ap, 103, Some(0));
        f4.receiver = Some(sta1);
        let mut f_ba_retry = dummy_frame(5_000, Band::Band5Ghz, 36, ap, 101, Some(0));
        f_ba_retry.receiver = Some(sta1);
        f_ba_retry.retry = true;
        let mut f5 = dummy_frame(6_000, Band::Band5Ghz, 36, ap, 104, Some(0));
        f5.receiver = Some(sta1);

        for f in [&f1, &f2, &f3, &f4, &f_ba_retry, &f5] {
            tracker.observe_frame(f, Some(0));
        }

        // Only seq 101 was initially skipped before 102; sta2's seq 500 and BA retry 101 must not fabricate loss/discontinuities.
        assert_eq!(tracker.overall.est_missed_frames, 1);
        assert_eq!(tracker.overall.duplicate_retries, 1);
        assert_eq!(tracker.overall.discontinuities, 0);
    }

    #[test]
    fn evicts_oldest_sequence_baseline_at_capacity_so_new_flows_track() {
        let mut tracker = SequenceLossTracker::default();
        for i in 0..MAX_SEQ_TRACKERS as u32 {
            let mac = MacAddr([
                0x02,
                0x00,
                ((i >> 24) & 0xFF) as u8,
                ((i >> 16) & 0xFF) as u8,
                ((i >> 8) & 0xFF) as u8,
                (i & 0xFF) as u8,
            ]);
            tracker.observe_frame(
                &dummy_frame(1_000 + u64::from(i), Band::Band5Ghz, 36, mac, 10, Some(0)),
                Some(0),
            );
        }
        assert_eq!(tracker.seq_states.len(), MAX_SEQ_TRACKERS);

        // New transmitter beyond MAX_SEQ_TRACKERS must evict the oldest entry and track a 2-frame gap.
        let fresh = MacAddr([0x02, 0xFF, 0xEE, 0xDD, 0xCC, 0xBB]);
        tracker.observe_frame(
            &dummy_frame(500_000, Band::Band5Ghz, 36, fresh, 100, Some(0)),
            Some(0),
        );
        tracker.observe_frame(
            &dummy_frame(501_000, Band::Band5Ghz, 36, fresh, 103, Some(0)),
            Some(0),
        );
        assert_eq!(tracker.seq_states.len(), MAX_SEQ_TRACKERS);
        assert_eq!(tracker.overall.est_missed_frames, 2);
    }

    #[test]
    fn dwell_summary_saturates_ignores_failed_zero_ts_and_caps_overlap() {
        use crate::buckets::TimeSeriesStore;

        let store = TimeSeriesStore::default();
        let slice = store.slice(None, None);
        let tracker = SequenceLossTracker::default();

        // Failed zero-ts tune must not collapse coverage on Unix-epoch dwell rows; overlapping rows cap to trace_duration_us.
        let base = 1_700_000_000_000_000u64;
        let segs = vec![
            ChannelDwellSegment {
                start_ts_us: 0,
                end_ts_us: 0,
                band: Band::Band5Ghz,
                channel: 36,
                width_mhz: 20,
                ok: false,
            },
            ChannelDwellSegment {
                start_ts_us: base,
                end_ts_us: base + 1_000_000,
                band: Band::Band5Ghz,
                channel: 36,
                width_mhz: 20,
                ok: true,
            },
            ChannelDwellSegment {
                start_ts_us: base,
                end_ts_us: base + 1_000_000,
                band: Band::Band5Ghz,
                channel: 36,
                width_mhz: 20,
                ok: true,
            },
        ];
        let summary = MeasurementQualitySummary::build_for_slice(&tracker, &slice, &segs, 1, false);
        assert_eq!(summary.trace_duration_us, 1_000_000);
        assert!((summary.coverage_pct - 100.0).abs() < 0.01);
        assert_eq!(summary.channels[0].listened_us, 1_000_000);

        // Extreme durations saturate instead of panicking or wrapping.
        let huge = vec![
            ChannelDwellSegment {
                start_ts_us: 0,
                end_ts_us: 10_000_000_000_000_000_000,
                band: Band::Band5Ghz,
                channel: 36,
                width_mhz: 20,
                ok: true,
            },
            ChannelDwellSegment {
                start_ts_us: 0,
                end_ts_us: 10_000_000_000_000_000_000,
                band: Band::Band5Ghz,
                channel: 36,
                width_mhz: 20,
                ok: true,
            },
        ];
        let huge_summary =
            MeasurementQualitySummary::build_for_slice(&tracker, &slice, &huge, 1, false);
        assert_eq!(
            huge_summary.channels[0].listened_us,
            10_000_000_000_000_000_000
        );
    }
}
