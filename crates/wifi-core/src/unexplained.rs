// SPDX-License-Identifier: GPL-3.0-or-later
//! Unexplained Occupancy (`AP QBSS Load - computed 802.11 PHY airtime`) and 1s channel timeline export.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Write;

use crate::AnalysisSnapshot;
use crate::buckets::TimeSeriesStore;
use crate::json_min::{escape_json_string, finite_f32};
use crate::loss::ChannelDwellSegment;
use crate::model::Band;
use crate::provenance::{ProvenanceMetadata, escape_csv_cell};
use crate::quality::{ConfidenceLevel, confidence_for_channel};

/// Per-second, per-channel computed vs. AP-reported channel occupancy telemetry.
#[derive(Debug, Clone)]
pub struct TimelineChannelPoint {
    pub sec_idx: u64,
    pub start_ts_us: u64,
    pub band: Band,
    pub channel: u8,
    pub listened_us: u64,
    pub airtime_us: u64,
    pub computed_util_pct: f32,
    pub qbss_median_util_pct: Option<f32>,
    pub qbss_max_util_pct: Option<f32>,
    pub unexplained_pct: Option<f32>,
    pub frames: u64,
    pub retry_pct: f32,
}

/// Channel-level summary contrasting AP QBSS channel load against RadAir PHY airtime.
#[derive(Debug, Clone)]
pub struct UnexplainedChannelSummary {
    pub band: Band,
    pub channel: u8,
    pub qbss_samples: usize,
    pub listened_us: u64,
    pub computed_util_pct: f32,
    pub qbss_median_util_pct: f32,
    pub qbss_max_util_pct: f32,
    pub unexplained_pct: f32,
    pub signed_gap_pct: f32,
    pub coverage_pct: f32,
    pub est_loss_pct: f32,
    pub confidence: ConfidenceLevel,
    pub diagnostic_note: &'static str,
}

/// Complete Unexplained Occupancy & per-second timeline analysis for a capture/slice.
#[derive(Debug, Clone, Default)]
pub struct UnexplainedOccupancyReport {
    pub timeline_points: Vec<TimelineChannelPoint>,
    pub channels: Vec<UnexplainedChannelSummary>,
}

/// Computes median of a slice of finite floats without panicking.
pub fn median_f32(values: &[f32]) -> Option<f32> {
    if values.is_empty() {
        return None;
    }
    let mut sorted: Vec<f32> = values.iter().copied().filter(|v| v.is_finite()).collect();
    if sorted.is_empty() {
        return None;
    }
    sorted.sort_by(f32::total_cmp);
    let mid = sorted.len() / 2;
    if sorted.len().is_multiple_of(2) {
        Some((sorted[mid - 1] + sorted[mid]) * 0.5)
    } else {
        Some(sorted[mid])
    }
}

fn classify_unexplained_gap(unexplained_pct: f32) -> &'static str {
    if unexplained_pct < 5.0 {
        "Aligned (<5 pp gap)"
    } else if unexplained_pct <= 15.0 {
        "Moderate unexplained occupancy (5-15 pp): check missed capture frames, hidden co-channel nodes, or adjacent bleed"
    } else {
        "High unexplained occupancy (>15 pp): potential non-802.11 RF energy, hidden co-channel transmitters, or receiver blind spot; verify with spectrum analyzer"
    }
}

struct DwellBucketIndex {
    has_dwells: bool,
    by_band_ch: BTreeMap<(u64, Band, u8), u64>,
    by_ch_any_band: BTreeMap<(u64, u8), u64>,
}

fn preaggregate_dwell_by_bucket(
    dwell_segments: &[ChannelDwellSegment],
    bucket_indices: &[u64],
    origin: u64,
    bucket_dur: u64,
) -> DwellBucketIndex {
    if !dwell_segments
        .iter()
        .any(|s| s.ok && s.channel > 0 && s.end_ts_us > s.start_ts_us)
    {
        return DwellBucketIndex {
            has_dwells: false,
            by_band_ch: BTreeMap::new(),
            by_ch_any_band: BTreeMap::new(),
        };
    }
    let mut by_band_ch: BTreeMap<(u64, Band, u8), u64> = BTreeMap::new();
    let mut by_ch_any_band: BTreeMap<(u64, u8), u64> = BTreeMap::new();
    if !bucket_indices.is_empty() && bucket_dur > 0 {
        for s in dwell_segments {
            if !s.ok || s.channel == 0 || s.end_ts_us <= s.start_ts_us || s.end_ts_us <= origin {
                continue;
            }
            let rel_start = s.start_ts_us.saturating_sub(origin);
            let rel_end = s.end_ts_us.saturating_sub(origin);
            let b_start = rel_start / bucket_dur;
            let b_end = rel_end.saturating_sub(1) / bucket_dur;
            let pos = bucket_indices.partition_point(|&idx| idx < b_start);
            for &b_idx in &bucket_indices[pos..] {
                if b_idx > b_end {
                    break;
                }
                let sec_start = origin.saturating_add(b_idx.saturating_mul(bucket_dur));
                let sec_end = sec_start.saturating_add(bucket_dur);
                let lo = s.start_ts_us.max(sec_start);
                let hi = s.end_ts_us.min(sec_end);
                if hi > lo {
                    let overlap = hi - lo;
                    let slot = by_band_ch.entry((b_idx, s.band, s.channel)).or_insert(0);
                    *slot = (*slot).saturating_add(overlap).min(bucket_dur);
                    let any_slot = by_ch_any_band.entry((b_idx, s.channel)).or_insert(0);
                    *any_slot = (*any_slot).saturating_add(overlap).min(bucket_dur);
                }
            }
        }
    }
    DwellBucketIndex {
        has_dwells: true,
        by_band_ch,
        by_ch_any_band,
    }
}

impl DwellBucketIndex {
    fn listened_us(&self, bucket_index: u64, band: Band, channel: u8, fallback_us: u64) -> u64 {
        if !self.has_dwells {
            return fallback_us;
        }
        if band == Band::Unknown {
            self.by_ch_any_band
                .get(&(bucket_index, channel))
                .copied()
                .unwrap_or(0)
        } else {
            self.by_band_ch
                .get(&(bucket_index, band, channel))
                .copied()
                .unwrap_or(0)
        }
    }
}

/// Evaluates per-second channel occupancy and AP-QBSS vs. PHY airtime unexplained gaps.
pub fn compute_unexplained_occupancy(
    snap: &AnalysisSnapshot,
    store: &TimeSeriesStore,
    start_rel_us: Option<u64>,
    end_rel_us: Option<u64>,
    dwell_segments: &[ChannelDwellSegment],
) -> UnexplainedOccupancyReport {
    let bucket_dur = store.bucket_duration_us.max(100_000);
    let origin = store.first_ts_us.unwrap_or(0);
    let buckets = store.buckets_in_range(start_rel_us, end_rel_us);
    let is_sliced = start_rel_us.is_some() || end_rel_us.is_some();
    let bucket_indices: Vec<u64> = buckets.iter().map(|b| b.bucket_index).collect();
    let dwell_index =
        preaggregate_dwell_by_bucket(dwell_segments, &bucket_indices, origin, bucket_dur);

    let mut timeline_points = Vec::new();
    let mut qbss_all_by_ch: BTreeMap<(Band, u8), Vec<f32>> = BTreeMap::new();
    let mut slice_listened_by_ch: BTreeMap<(Band, u8), u64> = BTreeMap::new();

    for bucket in buckets {
        let sec_start_ts = origin.saturating_add(bucket.bucket_index.saturating_mul(bucket_dur));
        let mut ch_keys: BTreeSet<(Band, u8)> = bucket.by_channel.keys().copied().collect();
        ch_keys.extend(bucket.qbss_utils_by_channel.keys().copied());

        for (band, channel) in ch_keys {
            if channel == 0 {
                continue;
            }
            let counters = bucket
                .by_channel
                .get(&(band, channel))
                .cloned()
                .unwrap_or_default();
            let qbss_vals = bucket.qbss_utils_by_channel.get(&(band, channel));
            let listened_us =
                dwell_index.listened_us(bucket.bucket_index, band, channel, bucket_dur);
            if listened_us == 0 && counters.total_airtime_us == 0 {
                continue;
            }
            *slice_listened_by_ch.entry((band, channel)).or_insert(0) += listened_us;
            let computed_util_pct = if listened_us == 0 {
                0.0
            } else {
                ((counters.total_airtime_us as f64 / listened_us as f64) * 100.0).min(100.0) as f32
            };
            let qbss_median = qbss_vals.and_then(|v| median_f32(v));
            let qbss_max = qbss_vals.and_then(|v| {
                v.iter()
                    .copied()
                    .filter(|x| x.is_finite())
                    .max_by(f32::total_cmp)
            });
            if let Some(vals) = qbss_vals {
                qbss_all_by_ch
                    .entry((band, channel))
                    .or_default()
                    .extend_from_slice(vals);
            }
            let unexplained_pct = if listened_us > 0 {
                qbss_median.map(|rep| (rep - computed_util_pct).max(0.0))
            } else {
                None
            };
            timeline_points.push(TimelineChannelPoint {
                sec_idx: bucket.bucket_index,
                start_ts_us: sec_start_ts,
                band,
                channel,
                listened_us,
                airtime_us: counters.total_airtime_us,
                computed_util_pct,
                qbss_median_util_pct: qbss_median,
                qbss_max_util_pct: qbss_max,
                unexplained_pct,
                frames: counters.packet_count,
                retry_pct: counters.retry_pct(),
            });
        }
    }

    // Fallback: if full-trace time-bucket QBSS values were empty but BSSID metadata captured QBSS Load, include them.
    if !is_sliced {
        for ch in &snap.tree.channels {
            let entry = qbss_all_by_ch.entry((ch.band, ch.channel)).or_default();
            if entry.is_empty() {
                for ap in &ch.physical_aps {
                    for b in &ap.bssids {
                        if let Some(u) = b.meta.qbss_util_pct {
                            entry.push(u);
                        }
                    }
                }
            }
        }
    }

    let mut channels = Vec::new();
    for ch in &snap.tree.channels {
        let Some(vals) = qbss_all_by_ch.get(&(ch.band, ch.channel)) else {
            continue;
        };
        let Some(qbss_med) = median_f32(vals) else {
            continue;
        };
        let qbss_max = vals
            .iter()
            .copied()
            .filter(|x| x.is_finite())
            .max_by(f32::total_cmp)
            .unwrap_or(qbss_med);

        let ch_q = snap.quality.channel_quality(ch.band, ch.channel);
        let listened_us = if dwell_index.has_dwells
            && let Some(q) = ch_q
            && q.listened_us > 0
        {
            q.listened_us
        } else if is_sliced && dwell_index.has_dwells {
            slice_listened_by_ch
                .get(&(ch.band, ch.channel))
                .copied()
                .filter(|&v| v > 0)
                .unwrap_or(ch.active_window_us)
                .max(1)
        } else {
            ch.active_window_us.max(1)
        };
        let computed_util_pct = ((snap
            .slice
            .by_channel
            .get(&(ch.band, ch.channel))
            .unwrap_or(&ch.counters)
            .total_airtime_us as f64
            / listened_us as f64)
            * 100.0)
            .min(100.0) as f32;
        let signed_gap_pct = qbss_med - computed_util_pct;
        let unexplained_pct = signed_gap_pct.max(0.0);
        let conf = confidence_for_channel(&snap.quality, ch.band, ch.channel);
        channels.push(UnexplainedChannelSummary {
            band: ch.band,
            channel: ch.channel,
            qbss_samples: vals.len(),
            listened_us,
            computed_util_pct,
            qbss_median_util_pct: qbss_med,
            qbss_max_util_pct: qbss_max,
            unexplained_pct,
            signed_gap_pct,
            coverage_pct: conf.coverage_pct,
            est_loss_pct: conf.est_loss_pct,
            confidence: conf.level,
            diagnostic_note: classify_unexplained_gap(unexplained_pct),
        });
    }

    channels.sort_by(|a, b| {
        b.unexplained_pct
            .total_cmp(&a.unexplained_pct)
            .then_with(|| (a.band, a.channel).cmp(&(b.band, b.channel)))
    });

    UnexplainedOccupancyReport {
        timeline_points,
        channels,
    }
}

impl UnexplainedOccupancyReport {
    /// Streams per-second channel timeline (`radair timeline --format csv`).
    pub fn write_timeline_csv<W: Write>(
        &self,
        w: &mut W,
        provenance: Option<&ProvenanceMetadata>,
    ) -> std::io::Result<()> {
        if let Some(p) = provenance {
            w.write_all(p.to_csv_comment_header().as_bytes())?;
        }
        writeln!(
            w,
            "sec_idx,start_ts_us,band,channel,listened_us,airtime_us,computed_util_pct,qbss_median_util_pct,qbss_max_util_pct,unexplained_pct,frames,retry_pct"
        )?;
        for pt in &self.timeline_points {
            let opt_f = |v: Option<f32>| v.map_or_else(String::new, |x| format!("{x:.2}"));
            writeln!(
                w,
                "{},{},{},{},{},{},{:.2},{},{},{},{},{:.2}",
                pt.sec_idx,
                pt.start_ts_us,
                escape_csv_cell(pt.band.label()),
                pt.channel,
                pt.listened_us,
                pt.airtime_us,
                pt.computed_util_pct,
                opt_f(pt.qbss_median_util_pct),
                opt_f(pt.qbss_max_util_pct),
                opt_f(pt.unexplained_pct),
                pt.frames,
                pt.retry_pct
            )?;
        }
        Ok(())
    }

    /// Streams per-second channel timeline (`radair timeline --format jsonl`).
    pub fn write_timeline_jsonl<W: Write>(&self, w: &mut W) -> std::io::Result<()> {
        for pt in &self.timeline_points {
            let opt_f = |v: Option<f32>| {
                v.filter(|x| x.is_finite())
                    .map_or_else(|| "null".to_owned(), |x| format!("{x:.2}"))
            };
            writeln!(
                w,
                "{{\"sec_idx\":{},\"start_ts_us\":{},\"band\":\"{}\",\"channel\":{},\"listened_us\":{},\"airtime_us\":{},\"computed_util_pct\":{:.2},\"qbss_median_util_pct\":{},\"qbss_max_util_pct\":{},\"unexplained_pct\":{},\"frames\":{},\"retry_pct\":{:.2}}}",
                pt.sec_idx,
                pt.start_ts_us,
                escape_json_string(pt.band.label()),
                pt.channel,
                pt.listened_us,
                pt.airtime_us,
                finite_f32(pt.computed_util_pct),
                opt_f(pt.qbss_median_util_pct),
                opt_f(pt.qbss_max_util_pct),
                opt_f(pt.unexplained_pct),
                pt.frames,
                finite_f32(pt.retry_pct)
            )?;
        }
        Ok(())
    }

    pub fn to_markdown(&self, provenance: Option<&ProvenanceMetadata>) -> String {
        let mut md = String::new();
        let _ = writeln!(md, "# RadAir Unexplained Occupancy Report\n");
        if let Some(p) = provenance {
            let _ = write!(md, "{}", p.to_markdown_block());
        }
        if self.channels.is_empty() {
            let _ = writeln!(
                md,
                "No AP beacons carrying 802.11e QBSS Load (Tag 0x0B) were observed in this slice.\n"
            );
            return md;
        }
        let _ = writeln!(
            md,
            "| Band | CH | QBSS Samples | Computed Airtime (%) | AP QBSS Median (%) | Unexplained (%) | Coverage (%) | Est Loss (%) | Confidence | Assessment |"
        );
        let _ = writeln!(
            md,
            "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |"
        );
        for c in &self.channels {
            let _ = writeln!(
                md,
                "| {} | {} | {} | {:.1} | {:.1} | {:.1} | {:.1} | {:.1} | {} | {} |",
                c.band.label(),
                c.channel,
                c.qbss_samples,
                c.computed_util_pct,
                c.qbss_median_util_pct,
                c.unexplained_pct,
                c.coverage_pct,
                c.est_loss_pct,
                c.confidence.label(),
                c.diagnostic_note
            );
        }
        md
    }

    pub fn to_csv(&self, provenance: Option<&ProvenanceMetadata>) -> String {
        let mut csv =
            provenance.map_or_else(String::new, ProvenanceMetadata::to_csv_comment_header);
        csv.push_str("band,channel,qbss_samples,listened_us,computed_util_pct,qbss_median_util_pct,qbss_max_util_pct,unexplained_pct,signed_gap_pct,coverage_pct,est_loss_pct,confidence,diagnostic_note\n");
        for c in &self.channels {
            let _ = writeln!(
                csv,
                "{},{},{},{},{:.2},{:.2},{:.2},{:.2},{:.2},{:.2},{:.2},{},{}",
                escape_csv_cell(c.band.label()),
                c.channel,
                c.qbss_samples,
                c.listened_us,
                c.computed_util_pct,
                c.qbss_median_util_pct,
                c.qbss_max_util_pct,
                c.unexplained_pct,
                c.signed_gap_pct,
                c.coverage_pct,
                c.est_loss_pct,
                c.confidence.label(),
                escape_csv_cell(c.diagnostic_note)
            );
        }
        csv
    }

    pub fn to_json_array(&self) -> String {
        let mut out = String::from("[");
        for (i, c) in self.channels.iter().enumerate() {
            let comma = if i + 1 < self.channels.len() { "," } else { "" };
            let _ = write!(
                out,
                "{{\"band\":\"{}\",\"channel\":{},\"qbss_samples\":{},\"listened_us\":{},\"computed_util_pct\":{:.2},\"qbss_median_util_pct\":{:.2},\"qbss_max_util_pct\":{:.2},\"unexplained_pct\":{:.2},\"signed_gap_pct\":{:.2},\"coverage_pct\":{:.2},\"est_loss_pct\":{:.2},\"confidence\":\"{}\",\"diagnostic_note\":\"{}\"}}{comma}",
                escape_json_string(c.band.label()),
                c.channel,
                c.qbss_samples,
                c.listened_us,
                finite_f32(c.computed_util_pct),
                finite_f32(c.qbss_median_util_pct),
                finite_f32(c.qbss_max_util_pct),
                finite_f32(c.unexplained_pct),
                finite_f32(c.signed_gap_pct),
                finite_f32(c.coverage_pct),
                finite_f32(c.est_loss_pct),
                c.confidence.label(),
                escape_json_string(c.diagnostic_note)
            );
        }
        out.push(']');
        out
    }

    pub fn to_json(&self, provenance: Option<&ProvenanceMetadata>) -> String {
        let prov = provenance.map_or_else(|| "null".to_owned(), ProvenanceMetadata::to_json_object);
        format!(
            "{{\n  \"provenance\": {prov},\n  \"channels\": {}\n}}\n",
            self.to_json_array()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::FcsFilterMode;
    use crate::synth_pcap::generate_sample_pcapng_bytes;
    use crate::{CaptureAnalyzer, FilterQuery};

    #[test]
    fn detects_positive_unexplained_occupancy_on_sample_capture() {
        let bytes = generate_sample_pcapng_bytes();
        let mut az = CaptureAnalyzer::new(FcsFilterMode::AcceptValidOnly);
        let _ = az.ingest_capture_bytes(&bytes).expect("sample");
        let snap = az.snapshot(None, None, &FilterQuery::default());
        let report =
            compute_unexplained_occupancy(&snap, &az.store, None, None, &az.dwell_segments);
        let bad = ChannelDwellSegment {
            start_ts_us: 0,
            end_ts_us: 1,
            band: Band::Band5Ghz,
            channel: 36,
            width_mhz: 20,
            ok: false,
        };
        let fallback = compute_unexplained_occupancy(&snap, &az.store, None, None, &[bad]);
        assert_eq!(fallback.to_json_array(), report.to_json_array());
        assert_eq!(
            fallback.timeline_points[0].listened_us,
            report.timeline_points[0].listened_us
        );
        assert!(!report.channels.is_empty());
        assert!(!report.timeline_points.is_empty());
        // Sample capture sets QBSS 160/255 (~62.7%) on one BSSID with low observed packet count -> gap > 0
        assert!(
            report
                .channels
                .iter()
                .any(|c| c.qbss_median_util_pct > c.computed_util_pct)
        );
    }

    #[test]
    fn filtered_bssid_compares_qbss_against_channel_wide_airtime() {
        let bytes = generate_sample_pcapng_bytes();
        let mut az = CaptureAnalyzer::new(FcsFilterMode::AcceptValidOnly);
        let _ = az.ingest_capture_bytes(&bytes).expect("sample");
        let full_snap = az.snapshot(None, None, &FilterQuery::default());
        let full_report =
            compute_unexplained_occupancy(&full_snap, &az.store, None, None, &az.dwell_segments);

        // Pick a channel with QBSS telemetry and filter to a single BSSID on that channel.
        let target_ch = full_report
            .channels
            .first()
            .expect("sample has unexplained channel");
        let bssid = full_snap
            .tree
            .channels
            .iter()
            .find(|c| c.band == target_ch.band && c.channel == target_ch.channel)
            .and_then(|c| c.physical_aps.first())
            .and_then(|p| p.bssids.first())
            .map(|b| b.meta.bssid)
            .expect("channel has BSSID");

        let filtered_snap = az.snapshot(None, None, &FilterQuery::parse(&format!("bssid:{bssid}")));
        let filtered_report = compute_unexplained_occupancy(
            &filtered_snap,
            &az.store,
            None,
            None,
            &az.dwell_segments,
        );
        let filtered_ch = filtered_report
            .channels
            .iter()
            .find(|c| c.band == target_ch.band && c.channel == target_ch.channel)
            .expect("filtered channel still reports QBSS occupancy");
        assert!(
            (filtered_ch.computed_util_pct - target_ch.computed_util_pct).abs() < 0.01,
            "filtered computed util ({}) should match channel-wide util ({})",
            filtered_ch.computed_util_pct,
            target_ch.computed_util_pct
        );
    }
}
