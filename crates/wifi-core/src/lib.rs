// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure Rust, GUI-independent IEEE 802.11 analysis core for RadAir.

pub mod airtime;
pub mod buckets;
pub mod crypto_wpa;
pub mod diff;
pub mod filter;
pub mod frame_export;
pub mod ie;
pub mod ieee80211;
pub mod json_min;
pub mod loss;
pub mod mcs_table;
pub mod merge;
pub mod model;
pub mod node_tree;
pub mod observations;
pub mod prescription;
pub mod provenance;
pub mod qbss;
pub mod quality;
pub mod radiotap_ext;
pub mod roaming;
pub mod station_forensics;
pub mod synth_pcap;
pub mod treemap;
pub mod unexplained;
pub mod vendor_ie;
pub mod what_if;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Cursor;

use pcap_file::DataLink;
use pcap_file::pcap::PcapReader;
use pcap_file::pcapng::blocks::interface_description::{
    InterfaceDescriptionBlock, InterfaceDescriptionOption,
};
use pcap_file::pcapng::{Block, PcapNgReader};

pub use airtime::{AirtimeResult, calculate_frame_airtime};
pub use buckets::{
    AirtimeCounters, BUCKET_DURATION_US, MAX_TIME_BUCKETS, PacketTimeBucket, TimeSeriesStore,
    TimeSliceSummary,
};
pub use crypto_wpa::Wpa2Decryptor;
pub use diff::{ChannelDiff, TraceDiffReport, diff_snapshots};
pub use filter::FilterQuery;
pub use frame_export::{
    FRAME_EXPORT_CSV_HEADER, FrameExportRow, write_frame_csv_row, write_frame_jsonl_row,
};
pub use ie::{
    DecodedIe, IeExtId, IeId, NonTransmittedBssidProfile, ParsedIeList, QbssLoad, SecurityInfo,
    derive_nontransmitted_bssid,
};
pub use ieee80211::{
    ParsedFrame, ieee80211_action_label, ieee80211_reason_label, ieee80211_status_label,
    parse_80211_frame,
};
pub use json_min::{JsonVal, escape_json_string, parse_json};
pub use loss::{
    ChannelDwellSegment, ChannelQualitySummary, CoverageSource, MAX_CONTIGUOUS_SEQ_GAP,
    MeasurementQualitySummary, SeqCategory, SequenceLossTracker, TransmitterLossSummary,
};
pub use model::{
    AkmSuite, AmendmentFlags, Band, CipherSuite, FcsFilterMode, FrameKind, FrameSubtype, MacAddr,
    PhyMode, PhysicalApKey, SecurityLevel,
};
pub use node_tree::{
    BssidMetadata, BssidNode, ChannelNode, ClientNode, NodeTree, PhysicalApGroupNode,
};
pub use observations::{
    Observation, ObservationEngine, ObservationKind, ObservationPolicy, ObservationSeverity,
    RfPolicyProfile,
};
pub use prescription::{PrescriptionItem, PrescriptionReport, build_prescription_report};
pub use provenance::{
    MacPseudonymizer, ProvenanceMetadata, anonymize_macs_in_text, escape_csv_cell, format_mac_opt,
    sha256_hex_bytes, to_lower_hex,
};
pub use qbss::{MAX_QBSS_SAMPLES, QbssSample, QbssSeriesStore};
pub use quality::{
    ConfidenceBadgeInfo, ConfidenceLevel, confidence_for_channel, confidence_for_trace,
    evaluate_confidence,
};
pub use radiotap_ext::{HeInfo, HePpduFormat, RadiotapInfo, parse_radiotap};
pub use roaming::{RoamEvent, RoamMechanism, RoamingTracker};
pub use station_forensics::{
    FingerprintCluster, MAX_TRACKED_STATIONS, StationForensicsTracker, StationProfile,
};
pub use treemap::{TreemapCell, TreemapItem, TreemapRect, layout_squarified};
pub use unexplained::{
    TimelineChannelPoint, UnexplainedChannelSummary, UnexplainedOccupancyReport,
    compute_unexplained_occupancy,
};
pub use vendor_ie::{
    ByteRole, DecodedVendorField, DecodedVendorIe, MAX_VENDOR_IE_BODY_BYTES, MAX_VENDOR_IE_KEYS,
    VendorIeKey, VendorIeMutationTracker, VendorIeTimelineRecord, decode_vendor_ie,
};
pub use what_if::{
    WhatIfBssidDelta, WhatIfChannelDelta, WhatIfClientDelta, WhatIfConfig, WhatIfResult,
    WhatIfScenarioReport, WhatIfValidationReport, WhatIfValidationRow, bootstrap_what_if_interval,
    simulate_what_if, validate_what_if_before_after,
};
pub use wifi_oui;

/// Core parsing and analysis errors.
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Truncated 802.11/Radiotap frame: {0}")]
    TruncatedFrame(&'static str),
    #[error("Unsupported Radiotap version: {0}")]
    InvalidRadiotapVersion(u8),
    #[error("Unsupported link layer type {0:?}; expected IEEE802_11_RADIOTAP (127)")]
    UnsupportedDatalink(DataLink),
    #[error("Capture file parse error: {0}")]
    CaptureFormat(String),
}

/// Maximum unique BSSID entries retained in `CaptureAnalyzer::catalog` to bound memory.
pub const MAX_TRACKED_BSSIDS: usize = 4_096;

/// Complete, stateful RF capture analyzer ingesting Radiotap packets into
/// time-buckets, BSSID metadata, Vendor-IE mutation forensics, and observations.
#[derive(Debug, Clone)]
pub struct CaptureAnalyzer {
    pub store: TimeSeriesStore,
    pub catalog: BTreeMap<MacAddr, BssidMetadata>,
    pub vendor_tracker: VendorIeMutationTracker,
    pub station_tracker: StationForensicsTracker,
    pub roaming_tracker: RoamingTracker,
    pub wpa_decryptor: Wpa2Decryptor,
    pub loss_tracker: SequenceLossTracker,
    pub qbss_store: QbssSeriesStore,
    pub dwell_segments: Vec<ChannelDwellSegment>,
    pending_dwell: Option<ChannelDwellSegment>,
    pub policy: ObservationPolicy,
    pub parse_errors: u64,
    prev_ampdu_ref: Option<u32>,
    catalog_last_seen_seq: BTreeMap<MacAddr, u64>,
    catalog_seq_index: BTreeSet<(u64, MacAddr)>,
    ingest_seq: u64,
}

impl Default for CaptureAnalyzer {
    fn default() -> Self {
        Self::new(FcsFilterMode::AcceptValidOnly)
    }
}

impl CaptureAnalyzer {
    pub fn new(fcs_mode: FcsFilterMode) -> Self {
        Self {
            store: TimeSeriesStore::new(BUCKET_DURATION_US, fcs_mode),
            catalog: BTreeMap::new(),
            vendor_tracker: VendorIeMutationTracker::new(),
            station_tracker: StationForensicsTracker::new(),
            roaming_tracker: RoamingTracker::new(),
            wpa_decryptor: Wpa2Decryptor::default(),
            loss_tracker: SequenceLossTracker::default(),
            qbss_store: QbssSeriesStore::default(),
            dwell_segments: Vec::new(),
            pending_dwell: None,
            policy: ObservationPolicy::default(),
            parse_errors: 0,
            prev_ampdu_ref: None,
            catalog_last_seen_seq: BTreeMap::new(),
            catalog_seq_index: BTreeSet::new(),
            ingest_seq: 0,
        }
    }

    pub fn clear(&mut self) {
        self.store.clear();
        self.catalog.clear();
        self.vendor_tracker.clear();
        self.station_tracker.clear();
        self.roaming_tracker.clear();
        self.wpa_decryptor.pending_anonces_reset_preserve_psk();
        self.loss_tracker.clear();
        self.qbss_store.clear();
        self.dwell_segments.clear();
        self.pending_dwell = None;
        self.parse_errors = 0;
        self.prev_ampdu_ref = None;
        self.catalog_last_seen_seq.clear();
        self.catalog_seq_index.clear();
        self.ingest_seq = 0;
    }

    /// Replaces dwell log segments (sorted chronologically) loaded from a `.dwell.csv` sidecar.
    pub fn set_dwell_segments(&mut self, mut segs: Vec<ChannelDwellSegment>) {
        segs.sort_by_key(|s| (s.start_ts_us, s.end_ts_us));
        if segs.len() > loss::MAX_DWELL_SEGMENTS {
            let trim = segs.len() - loss::MAX_DWELL_SEGMENTS;
            segs.drain(..trim);
        }
        self.dwell_segments = segs;
        self.pending_dwell = None;
    }

    /// Extracts completed dwell segments and any in-progress live dwell segment for state preservation.
    pub fn take_dwell_state(&mut self) -> (Vec<ChannelDwellSegment>, Option<ChannelDwellSegment>) {
        (
            std::mem::take(&mut self.dwell_segments),
            self.pending_dwell.take(),
        )
    }

    /// Restores previously saved dwell segments and pending dwell segment (e.g. after FCS re-ingest).
    pub fn restore_dwell_state(
        &mut self,
        segs: Vec<ChannelDwellSegment>,
        pending: Option<ChannelDwellSegment>,
    ) {
        self.set_dwell_segments(segs);
        self.pending_dwell = pending;
    }

    /// Records a live channel tune/hop event into the dwell segment timeline.
    pub fn record_channel_switch(
        &mut self,
        ts_us: u64,
        channel_or_freq: u32,
        width_mhz: u16,
        ok: bool,
    ) {
        let (band, channel) = if channel_or_freq >= 2400 {
            let (b, c) = Band::from_freq_mhz(channel_or_freq.min(u32::from(u16::MAX)) as u16);
            (
                if b == Band::Unknown && channel_or_freq >= 5925 {
                    Band::Band6Ghz
                } else {
                    b
                },
                c,
            )
        } else {
            let ch = channel_or_freq.min(255) as u8;
            (Band::from_channel(ch), ch)
        };
        if let Some(mut prev) = self.pending_dwell.take() {
            prev.end_ts_us = ts_us.max(prev.start_ts_us);
            if self.dwell_segments.len() >= loss::MAX_DWELL_SEGMENTS {
                self.dwell_segments.remove(0);
            }
            self.dwell_segments.push(prev);
        }
        self.pending_dwell = Some(ChannelDwellSegment {
            start_ts_us: ts_us,
            end_ts_us: ts_us,
            band,
            channel,
            width_mhz,
            ok,
        });
    }

    /// Finalizes any open live dwell segment at capture stop.
    pub fn finish_pending_dwell(&mut self, end_ts_us: u64) {
        if let Some(mut prev) = self.pending_dwell.take() {
            prev.end_ts_us = end_ts_us.max(prev.start_ts_us);
            if self.dwell_segments.len() >= loss::MAX_DWELL_SEGMENTS {
                self.dwell_segments.remove(0);
            }
            self.dwell_segments.push(prev);
        }
    }

    fn touch_catalog_lru(&mut self, bssid: MacAddr) {
        if let Some(old_seq) = self.catalog_last_seen_seq.insert(bssid, self.ingest_seq) {
            self.catalog_seq_index.remove(&(old_seq, bssid));
        } else if self.catalog.len() >= MAX_TRACKED_BSSIDS
            && let Some((_, lru_bssid)) = self.catalog_seq_index.pop_first()
        {
            self.catalog.remove(&lru_bssid);
            self.catalog_last_seen_seq.remove(&lru_bssid);
        }
        self.catalog_seq_index.insert((self.ingest_seq, bssid));
    }

    /// Computes capture-wide or slice-wide measurement coverage, sequence loss, and missing-rate metrics.
    pub fn measurement_quality(&self, slice: &TimeSliceSummary) -> MeasurementQualitySummary {
        self.measurement_quality_for_slice(slice, false)
    }

    fn measurement_quality_for_slice(
        &self,
        slice: &TimeSliceSummary,
        clip_dwell_to_slice: bool,
    ) -> MeasurementQualitySummary {
        let mut all_dwells = self.effective_dwell_segments();
        if clip_dwell_to_slice && !all_dwells.is_empty() {
            let origin = self.store.first_ts_us.unwrap_or(0);
            let clip_start = origin.saturating_add(slice.start_us);
            let clip_end = origin.saturating_add(slice.end_us);
            for seg in &mut all_dwells {
                seg.start_ts_us = seg.start_ts_us.max(clip_start);
                seg.end_ts_us = seg.end_ts_us.min(clip_end);
            }
            all_dwells.retain(|s| s.end_ts_us > s.start_ts_us);
        }
        let non_empty_buckets = self
            .store
            .buckets()
            .keys()
            .filter(|&&idx| {
                let rel_start = idx.saturating_mul(self.store.bucket_duration_us);
                let rel_end = (idx + 1).saturating_mul(self.store.bucket_duration_us);
                rel_start < slice.end_us && rel_end > slice.start_us
            })
            .count()
            .max(usize::from(slice.totals.packet_count > 0));
        MeasurementQualitySummary::build(&self.loss_tracker, slice, &all_dwells, non_empty_buckets)
    }

    /// Returns all effective dwell segments (including any in-progress pending segment).
    pub fn effective_dwell_segments(&self) -> Vec<ChannelDwellSegment> {
        let mut all = self.dwell_segments.clone();
        if let Some(mut pend) = self.pending_dwell {
            let latest = self.store.last_ts_us.unwrap_or(pend.start_ts_us);
            pend.end_ts_us = latest.max(pend.start_ts_us);
            all.push(pend);
        }
        all
    }

    /// Ingests one raw packet bearing a Radiotap header.
    pub fn ingest_radiotap_packet(&mut self, raw: &[u8], ts_us: u64) -> Option<ParsedFrame> {
        let Ok(mut frame) = parse_80211_frame(raw, ts_us, self.prev_ampdu_ref) else {
            self.parse_errors += 1;
            self.loss_tracker.parse_errors += 1;
            return None;
        };

        // Resolve RTS/BAR/BA Control frames only when one endpoint is already a known AP BSSID,
        // preventing AP->STA control traffic from polluting the AP catalog with client MACs.
        if frame.kind == FrameKind::Control && frame.bssid.is_none() {
            if let Some(rx) = frame.receiver
                && self.catalog.contains_key(&rx)
            {
                frame.bssid = Some(rx);
                frame.station_mac = frame.transmitter.filter(|t| *t != rx);
            } else if let Some(tx) = frame.transmitter
                && self.catalog.contains_key(&tx)
            {
                frame.bssid = Some(tx);
                frame.station_mac = frame.receiver.filter(|r| *r != tx);
            }
        }

        if (frame.channel == 0 || frame.band == Band::Unknown)
            && let Some(bssid) = frame.bssid
            && let Some(meta) = self.catalog.get(&bssid)
        {
            if frame.channel == 0 && meta.channel > 0 {
                frame.channel = meta.channel;
            }
            if frame.band == Band::Unknown {
                frame.band = if meta.band != Band::Unknown {
                    meta.band
                } else {
                    Band::from_channel(frame.channel)
                };
            }
        }

        let accepted = self.store.record(&frame);
        if accepted {
            if frame.kind == FrameKind::Data && !frame.protected && !frame.bad_fcs {
                let mpdu_with_fcs = raw.get(frame.radiotap.header_len..).unwrap_or(&[]);
                let mpdu = if frame.has_fcs_at_end && mpdu_with_fcs.len() >= 14 {
                    &mpdu_with_fcs[..mpdu_with_fcs.len() - 4]
                } else {
                    mpdu_with_fcs
                };
                self.wpa_decryptor
                    .observe_mpdu(mpdu, frame.bssid, frame.station_mac);
            }
            self.prev_ampdu_ref = frame.ampdu_ref;
            self.ingest_seq = self.ingest_seq.saturating_add(1);
            let dwell_epoch = if self.pending_dwell.is_some() {
                Some(self.dwell_segments.len())
            } else {
                SequenceLossTracker::find_dwell_epoch(
                    &self.dwell_segments,
                    frame.capture_ts_us,
                    frame.band,
                    frame.channel,
                )
            };
            self.loss_tracker.observe_frame(&frame, dwell_epoch);
            self.qbss_store.observe_frame(&frame);
            self.station_tracker.observe_frame(&frame, self.ingest_seq);
            self.roaming_tracker.observe_frame(&frame, self.ingest_seq);
            if let Some(bssid) = frame.bssid {
                self.touch_catalog_lru(bssid);
                if let Some(meta) = self.catalog.get_mut(&bssid) {
                    meta.update_from_frame(&frame);
                } else {
                    let mut meta = BssidMetadata::from_bssid(bssid, frame.band, frame.channel);
                    meta.update_from_frame(&frame);
                    self.catalog.insert(bssid, meta);
                }

                // Register Wi-Fi 6E/7 non-transmitted BSSID profiles carried inside Tag 0x47
                if frame.subtype == FrameSubtype::Beacon
                    && let Some(ref ies) = frame.ies
                    && !ies.non_transmitted_bssids.is_empty()
                {
                    let adv_ch = frame.beacon_advertised_channel();
                    let ref_width = self
                        .catalog
                        .get(&bssid)
                        .map(|m| m.channel_width_mhz)
                        .unwrap_or(20);
                    let ref_phy = self
                        .catalog
                        .get(&bssid)
                        .map(|m| m.max_phy)
                        .unwrap_or(frame.airtime.phy);
                    let mbssid_profiles: Vec<_> = ies
                        .non_transmitted_bssids
                        .iter()
                        .map(|prof| {
                            (
                                derive_nontransmitted_bssid(
                                    bssid,
                                    prof.max_bssid_indicator,
                                    prof.bssid_index,
                                ),
                                prof.ssid.clone(),
                                prof.is_hidden_ssid,
                                prof.security,
                                prof.mfp_required,
                            )
                        })
                        .collect();
                    for (virt_bssid, prof_ssid, prof_hidden, prof_sec, prof_mfp) in mbssid_profiles
                    {
                        if virt_bssid == bssid {
                            continue;
                        }
                        self.touch_catalog_lru(virt_bssid);
                        let entry = self.catalog.entry(virt_bssid).or_insert_with(|| {
                            BssidMetadata::from_bssid(virt_bssid, frame.band, adv_ch)
                        });
                        entry.is_nontransmitted_mbssid = true;
                        entry.channel = adv_ch;
                        entry.band = frame.band;
                        entry.channel_width_mhz = entry.channel_width_mhz.max(ref_width);
                        entry.max_phy = entry.max_phy.max(ref_phy);
                        if !prof_hidden || entry.ssid == "<Unknown SSID>" {
                            entry.ssid = prof_ssid;
                            entry.is_hidden_ssid = prof_hidden;
                        }
                        entry.security = prof_sec;
                        entry.mfp_required = prof_mfp;
                    }
                }

                if matches!(
                    frame.subtype,
                    FrameSubtype::Beacon | FrameSubtype::ProbeResponse
                ) && let Some(ref ies) = frame.ies
                {
                    for vie in &ies.vendor_ies {
                        self.vendor_tracker.observe(bssid, vie);
                    }
                }
            }
        }
        Some(frame)
    }

    /// Reads an in-memory `.pcapng` or `.pcap` buffer and ingests every Radiotap frame.
    pub fn ingest_capture_bytes(&mut self, bytes: &[u8]) -> Result<usize, CoreError> {
        visit_capture_frames(bytes, |ts_us, data| {
            self.ingest_radiotap_packet(data, ts_us);
        })
    }

    /// Produces a filtered [`NodeTree`] + [`Observation`] snapshot over `[start_rel_us, end_rel_us]`.
    pub fn snapshot(
        &self,
        start_rel_us: Option<u64>,
        end_rel_us: Option<u64>,
        filter: &FilterQuery,
    ) -> AnalysisSnapshot {
        let slice = self.store.slice(start_rel_us, end_rel_us);
        // Evaluate global unfiltered observations for accurate warning badges & channel context
        let mut full_tree = NodeTree::build(
            &slice,
            &self.catalog,
            &FilterQuery::default(),
            &BTreeMap::new(),
        );
        let all_observations =
            ObservationEngine::evaluate_with_policy(&full_tree, &slice, &self.policy);
        let warn_map = ObservationEngine::warning_counts_by_bssid(&all_observations);
        let wids_bssids: BTreeSet<MacAddr> = all_observations
            .iter()
            .filter(|o| o.kind.is_wids())
            .filter_map(|o| o.bssid)
            .collect();
        let (tree, observations) = if filter.is_empty() {
            for ch in &mut full_tree.channels {
                for ap in &mut ch.physical_aps {
                    for b in &mut ap.bssids {
                        b.warning_count = warn_map.get(&b.meta.bssid).copied().unwrap_or(0);
                    }
                }
            }
            (full_tree, all_observations)
        } else {
            let filtered_tree =
                NodeTree::build_with_wids(&slice, &self.catalog, filter, &warn_map, &wids_bssids);
            let filtered_obs = ObservationEngine::filter_for_tree(all_observations, &filtered_tree);
            (filtered_tree, filtered_obs)
        };
        let quality = self
            .measurement_quality_for_slice(&slice, start_rel_us.is_some() || end_rel_us.is_some());
        AnalysisSnapshot {
            slice,
            tree,
            observations,
            quality,
        }
    }
}

/// Extracts `(capture_ts_us, raw_bytes)` pairs from an in-memory `.pcapng` or `.pcap` buffer.
pub fn extract_raw_packets_from_bytes(bytes: &[u8]) -> Result<Vec<(u64, Vec<u8>)>, CoreError> {
    let mut out = Vec::new();
    visit_capture_frames(bytes, |ts_us, data| out.push((ts_us, data.to_vec())))?;
    Ok(out)
}

/// PCAPNG Interface Description Block link and timestamp resolution metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PcapNgIfaceMeta {
    pub linktype: DataLink,
    pub tsresol: Option<u8>,
    pub tsoffset_s: u64,
}

impl PcapNgIfaceMeta {
    /// Extracts linktype, `if_tsresol`, and `if_tsoffset` from an IDB block.
    pub fn from_idb(idb: &InterfaceDescriptionBlock<'_>) -> Self {
        let mut tsresol = None;
        let mut tsoffset_s = 0u64;
        for opt in &idb.options {
            match opt {
                InterfaceDescriptionOption::IfTsResol(r) => tsresol = Some(*r),
                InterfaceDescriptionOption::IfTsOffset(off) => tsoffset_s = *off,
                _ => {}
            }
        }
        Self {
            linktype: idb.linktype,
            tsresol,
            tsoffset_s,
        }
    }

    /// Converts raw 64-bit EPB timestamp ticks into microseconds honoring `if_tsresol` (default `10^-6` us).
    pub fn epb_ts_us(&self, raw_ticks: u64) -> u64 {
        let resol = self.tsresol.unwrap_or(6);
        let ticks_us = if (resol & 0x80) == 0 {
            let p = resol & 0x7F;
            if p == 6 {
                u128::from(raw_ticks)
            } else if p > 6 {
                let diff = p - 6;
                if diff > 38 {
                    0
                } else {
                    u128::from(raw_ticks) / 10u128.pow(u32::from(diff))
                }
            } else {
                u128::from(raw_ticks).saturating_mul(10u128.pow(u32::from(6 - p)))
            }
        } else {
            let p = u32::from(resol & 0x7F);
            if p >= 128 {
                0
            } else {
                u128::from(raw_ticks).saturating_mul(1_000_000) >> p
            }
        };
        ticks_us
            .saturating_add(u128::from(self.tsoffset_s).saturating_mul(1_000_000))
            .min((u64::MAX / 2) as u128) as u64
    }
}

fn visit_capture_frames(
    bytes: &[u8],
    mut on_frame: impl FnMut(u64, &[u8]),
) -> Result<usize, CoreError> {
    // Detect PCAPNG Section Header Block magic (0x0A0D0D0A) vs classic PCAP.
    if bytes.starts_with(&[0x0A, 0x0D, 0x0D, 0x0A]) {
        let mut reader = PcapNgReader::new(Cursor::new(bytes))
            .map_err(|e| CoreError::CaptureFormat(e.to_string()))?;
        let mut interfaces: Vec<PcapNgIfaceMeta> = Vec::new();
        let mut count = 0usize;
        while let Some(block) = reader.next_block() {
            match block.map_err(|e| CoreError::CaptureFormat(e.to_string()))? {
                Block::SectionHeader(_) => {
                    interfaces.clear();
                }
                Block::InterfaceDescription(idb) => {
                    interfaces.push(PcapNgIfaceMeta::from_idb(&idb));
                }
                Block::EnhancedPacket(epb) => {
                    let iface = if interfaces.is_empty() {
                        PcapNgIfaceMeta {
                            linktype: DataLink::IEEE802_11_RADIOTAP,
                            tsresol: None,
                            tsoffset_s: 0,
                        }
                    } else {
                        *interfaces.get(epb.interface_id as usize).ok_or_else(|| {
                            CoreError::CaptureFormat(format!(
                                "PCAPNG packet references unknown interface_id {}",
                                epb.interface_id
                            ))
                        })?
                    };
                    if iface.linktype != DataLink::IEEE802_11_RADIOTAP {
                        return Err(CoreError::UnsupportedDatalink(iface.linktype));
                    }
                    let raw_ticks = epb.timestamp.as_nanos().min(u128::from(u64::MAX)) as u64;
                    let ts_us = iface.epb_ts_us(raw_ticks);
                    on_frame(ts_us, &epb.data);
                    count += 1;
                }
                Block::SimplePacket(spb) => {
                    let link = interfaces
                        .first()
                        .map(|m| m.linktype)
                        .unwrap_or(DataLink::IEEE802_11_RADIOTAP);
                    if link != DataLink::IEEE802_11_RADIOTAP {
                        return Err(CoreError::UnsupportedDatalink(link));
                    }
                    on_frame(0, &spb.data);
                    count += 1;
                }
                _ => {}
            }
        }
        Ok(count)
    } else {
        let mut reader = PcapReader::new(Cursor::new(bytes))
            .map_err(|e| CoreError::CaptureFormat(e.to_string()))?;
        let link = reader.header().datalink;
        if link != DataLink::IEEE802_11_RADIOTAP {
            return Err(CoreError::UnsupportedDatalink(link));
        }
        let mut count = 0usize;
        while let Some(pkt) = reader.next_packet() {
            let pkt = pkt.map_err(|e| CoreError::CaptureFormat(e.to_string()))?;
            let ts_us = pkt.timestamp.as_micros().min((u64::MAX / 2) as u128) as u64;
            on_frame(ts_us, &pkt.data);
            count += 1;
        }
        Ok(count)
    }
}

/// Immutable UI-ready analysis snapshot derived from a time slice and filter.
#[derive(Debug, Clone)]
pub struct AnalysisSnapshot {
    pub slice: TimeSliceSummary,
    pub tree: NodeTree,
    pub observations: Vec<Observation>,
    pub quality: MeasurementQualitySummary,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::synth_pcap::{
        SynthPhy, SynthRadio, build_radiotap_frame, generate_sample_pcapng_bytes,
    };

    #[test]
    fn radiotap_strips_fcs_and_marks_bad_fcs_frames() {
        // Construct a minimal 24-byte Beacon header + 2-byte SSID IE ("AB") + trailing 4-byte FCS
        let mut mpdu = vec![
            0x80, 0x00, 0x00, 0x00, // FC Beacon + Dur
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // DA
            0xAA, 0xBB, 0xCC, 0x00, 0x00, 0x01, // SA
            0xAA, 0xBB, 0xCC, 0x00, 0x00, 0x01, // BSSID
            0x00, 0x00, // Seq
        ];
        mpdu.extend_from_slice(&[0u8; 8]); // TSFT fixed
        mpdu.extend_from_slice(&100u16.to_le_bytes()); // Beacon interval
        mpdu.extend_from_slice(&0x0401u16.to_le_bytes()); // CapInfo
        mpdu.extend_from_slice(&[0x00, 0x02, b'A', b'B']); // SSID IE "AB" (exact end before FCS)

        let raw = build_radiotap_frame(
            SynthRadio {
                tsft_us: 1000,
                freq_mhz: 2412,
                rssi_dbm: -50,
                bad_fcs: true,
                ampdu_ref: None,
                phy: SynthPhy::Legacy { rate_500kbps: 2 },
            },
            &mpdu,
        );

        let parsed = parse_80211_frame(&raw, 1000, None).expect("parse frame");
        assert!(parsed.has_fcs_at_end);
        assert!(parsed.bad_fcs);
        assert_eq!(parsed.on_air_bytes, mpdu.len() + 4);
        let ies = parsed.ies.expect("beacon IEs");
        assert_eq!(ies.ssid.as_deref(), Some("AB"));
        assert!(
            !ies.ie_truncated,
            "4-byte FCS must be stripped before IE parse"
        );
        assert_eq!(ies.ies.len(), 1);
    }

    #[test]
    fn calculates_exact_80211b_and_vht80_airtime() {
        // 802.11b 1 Mbps, long preamble, 300 bytes total on air = 192 + 2400 = 2592 us
        let rt_11b = RadiotapInfo {
            freq_mhz: Some(2412),
            chan_flags: 0x00A0,
            rate_500kbps: Some(2),
            ..Default::default()
        };
        let air_b = calculate_frame_airtime(&rt_11b, 300, FrameKind::Management, false);
        assert_eq!(air_b.phy, PhyMode::Dsss11b);
        assert_eq!(air_b.preamble_us, 192);
        assert_eq!(air_b.payload_us, 2400);
        assert_eq!(air_b.total_us, 2592);

        // VHT 80 MHz MCS 9 2SS Short GI: rate = 866_700 kbps
        // 1500 bytes = 12,000 bits -> ~13.846 us -> 4 symbols * 3.6 us = 14.4 -> ceil 15 us
        // First MPDU preamble: 36 + 4*2 = 44 us -> total 59 us; Subframe: 0 + 15 = 15 us
        let rt_vht = RadiotapInfo {
            freq_mhz: Some(5180),
            chan_flags: 0x0140,
            vht: Some(crate::radiotap_ext::VhtInfo {
                mcs_index: 9,
                nss: 2,
                bw_mhz: 80,
                short_gi: true,
            }),
            ..Default::default()
        };
        let first = calculate_frame_airtime(&rt_vht, 1500, FrameKind::Data, false);
        assert_eq!(first.rate_kbps, 866_700);
        assert_eq!(first.preamble_us, 44);
        assert_eq!(first.payload_us, 15);
        assert_eq!(first.total_us, 59);

        let sub = calculate_frame_airtime(&rt_vht, 1500, FrameKind::Data, true);
        assert_eq!(sub.preamble_us, 0);
        assert_eq!(sub.payload_us, 15);
        assert_eq!(sub.total_us, 15);

        // EHT (Wi-Fi 7) 320 MHz MCS 13 2SS -> Eht11be path wired through mcs_table::eht_kbps
        let rt_eht = RadiotapInfo {
            freq_mhz: Some(6115),
            chan_flags: 0x0140,
            he: Some(crate::radiotap_ext::HeInfo {
                mcs_index: 13,
                nss: 2,
                bw_mhz: 320,
                gi_ns: 800,
                ..Default::default()
            }),
            ..Default::default()
        };
        let eht = calculate_frame_airtime(&rt_eht, 1500, FrameKind::Data, false);
        assert_eq!(eht.phy, PhyMode::Eht11be);
        assert!(eht.rate_kbps > 0);
        assert!(eht.total_us > 0);
    }

    #[test]
    fn decodes_vendor_ies_and_detects_unknown_byte_mutations() {
        let mut tracker = VendorIeMutationTracker::new();
        let bssid = MacAddr([0xDE, 0xAD, 0xBE, 0x00, 0x00, 0x01]);

        for counter in 1u8..=5 {
            let mut raw = vec![0xDE, 0xAD, 0xBE, 0x01, 0xCA, 0xFE, 0x01, counter];
            raw.extend_from_slice(b"FW_2.4.1");
            let decoded = decode_vendor_ie(&raw);
            assert!(decoded.ascii_strings.contains(&"FW_2.4.1".to_owned()));
            tracker.observe(bssid, &decoded);
        }

        let rec = tracker
            .get(&VendorIeKey {
                bssid,
                oui: [0xDE, 0xAD, 0xBE],
                vendor_type: Some(0x01),
            })
            .expect("tracked record");
        assert_eq!(rec.seen_count, 5);
        assert!(rec.has_mutating_bytes());
        // body = [0xCA, 0xFE, 0x01, counter, 'F', ...] -> index 3 is mutating counter!
        assert_eq!(rec.mutating_offsets(), vec![3]);
        assert_eq!(rec.byte_roles[0], ByteRole::Static);
        assert_eq!(rec.byte_roles[3], ByteRole::Mutating);
    }

    #[test]
    fn physical_ap_10_nibble_grouping_separates_bands() {
        let b1 = MacAddr([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01]);
        let b2 = MacAddr([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x02]);
        let b3_24g = MacAddr([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x03]);
        assert_eq!(b1.physical_ap_key(), b2.physical_ap_key());

        let mut catalog = BTreeMap::new();
        catalog.insert(b1, BssidMetadata::from_bssid(b1, Band::Band5Ghz, 36));
        catalog.insert(b2, BssidMetadata::from_bssid(b2, Band::Band5Ghz, 36));
        catalog.insert(
            b3_24g,
            BssidMetadata::from_bssid(b3_24g, Band::Band24Ghz, 6),
        );

        let mut slice = TimeSliceSummary {
            window_us: 1_000_000,
            ..Default::default()
        };
        slice.by_bssid.insert(
            b1,
            AirtimeCounters {
                total_airtime_us: 1000,
                ..Default::default()
            },
        );
        slice.by_bssid.insert(
            b2,
            AirtimeCounters {
                total_airtime_us: 1000,
                ..Default::default()
            },
        );
        slice.by_bssid.insert(
            b3_24g,
            AirtimeCounters {
                total_airtime_us: 1000,
                ..Default::default()
            },
        );

        let tree = NodeTree::build(&slice, &catalog, &FilterQuery::default(), &BTreeMap::new());
        let ch36 = tree.channels.iter().find(|c| c.channel == 36).unwrap();
        assert_eq!(ch36.physical_aps.len(), 1);
        assert_eq!(ch36.physical_aps[0].bssids.len(), 2);

        let ch6 = tree.channels.iter().find(|c| c.channel == 6).unwrap();
        assert_eq!(ch6.physical_aps.len(), 1);
        assert_eq!(ch6.physical_aps[0].bssids.len(), 1);
    }

    #[test]
    fn analyzes_full_synthetic_pcapng_and_triggers_expected_observations() {
        let bytes = generate_sample_pcapng_bytes();
        let mut analyzer = CaptureAnalyzer::new(FcsFilterMode::AcceptValidOnly);
        analyzer
            .wpa_decryptor
            .set_passphrase("Corp-Voice", "radair2026");
        let ingested = analyzer.ingest_capture_bytes(&bytes).expect("ingest");
        assert_eq!(ingested, crate::synth_pcap::SAMPLE_PACKET_COUNT);
        assert_eq!(analyzer.parse_errors, 0);
        assert!(analyzer.store.filtered_bad_fcs_packets > 0);
        assert_eq!(analyzer.store.bucket_count(), 10);
        assert_eq!(analyzer.wpa_decryptor.handshakes_captured, 1);
        assert_eq!(analyzer.wpa_decryptor.active_key_count(), 1);
        assert_eq!(
            analyzer.store.all_alert_buckets().get(&7),
            Some(&ObservationSeverity::Critical)
        );
        let clusters = analyzer.station_tracker.fingerprint_clusters();
        assert!(!clusters.is_empty(), "expected randomized-MAC IE cluster");
        assert!(clusters[0].macs.len() >= 2);
        assert!(
            clusters[0]
                .shared_probed_ssids
                .contains(&"Eduroam-Campus".to_owned())
        );

        // Full 10s snapshot
        let full = analyzer.snapshot(None, None, &FilterQuery::default());
        let kinds: Vec<ObservationKind> = full.observations.iter().map(|o| o.kind).collect();

        assert!(
            kinds.contains(&ObservationKind::BusyBssid),
            "expected BusyBssid in {kinds:?}"
        );
        assert!(
            kinds.contains(&ObservationKind::TopTalker),
            "expected TopTalker in {kinds:?}"
        );
        assert!(
            kinds.contains(&ObservationKind::HighRetryRate),
            "expected HighRetryRate in {kinds:?}"
        );
        assert!(
            kinds.contains(&ObservationKind::NonStandard24Ghz),
            "expected NonStandard24Ghz in {kinds:?}"
        );
        assert!(
            kinds.contains(&ObservationKind::Wide24GhzChannel),
            "expected Wide24GhzChannel in {kinds:?}"
        );
        assert!(
            kinds.contains(&ObservationKind::WeakSecurity),
            "expected WeakSecurity in {kinds:?}"
        );
        assert!(
            kinds.contains(&ObservationKind::SecurityMismatch),
            "expected SecurityMismatch in {kinds:?}"
        );
        assert!(
            kinds.contains(&ObservationKind::HpPrinterDirectRisk),
            "expected HpPrinterDirectRisk in {kinds:?}"
        );
        assert!(
            kinds.contains(&ObservationKind::DeauthFlood),
            "expected DeauthFlood in {kinds:?}"
        );
        assert!(
            kinds.contains(&ObservationKind::EvilTwinSuspect),
            "expected EvilTwinSuspect in {kinds:?}"
        );

        // Verify Multi-BSSID grouping on Ch 36 (`AA:BB:CC:DD:EE:01..03`)
        let ch36 = full.tree.channels.iter().find(|c| c.channel == 36).unwrap();
        assert_eq!(ch36.physical_aps.len(), 1);
        assert_eq!(ch36.physical_aps[0].bssids.len(), 3);
        let bssid_01 = &ch36.physical_aps[0].bssids[0];
        assert_eq!(bssid_01.meta.ap_hostname.as_deref(), Some("AP-FLOOR3-EAST"));
        assert!(bssid_01.meta.amendments.dot11k);
        assert!(bssid_01.meta.amendments.dot11r);
        assert!(bssid_01.meta.amendments.dot11v);

        // Verify Unknown 0xDD byte mutation across the 10-second capture
        let mut_rec = analyzer
            .vendor_tracker
            .get(&VendorIeKey {
                bssid: MacAddr([0xDE, 0xAD, 0xBE, 0x00, 0x00, 0x01]),
                oui: [0xDE, 0xAD, 0xBE],
                vendor_type: Some(0x01),
            })
            .expect("DE:AD:BE tracked");
        assert_eq!(mut_rec.seen_count, 10);
        assert_eq!(mut_rec.mutating_offsets(), vec![3]);
        assert!(mut_rec.ascii_strings.contains(&"FW_2.4.1".to_owned()));

        // Verify sub-range time slicing (buckets 2..=4 -> 3 seconds = 3/10 of airtime)
        let sliced = analyzer.snapshot(Some(2_000_000), Some(4_999_999), &FilterQuery::default());
        assert_eq!(sliced.slice.window_us, 3_000_000);
        assert!(sliced.tree.total_packets < full.tree.total_packets);

        // Verify Filter DSL (`ssid:laserjet` & `band:5`)
        let printer_only = analyzer.snapshot(None, None, &FilterQuery::parse("ssid:laserjet"));
        assert_eq!(printer_only.tree.all_bssids().len(), 1);
        assert_eq!(
            printer_only.tree.all_bssids()[0].meta.ssid,
            "DIRECT-HP-LaserJet"
        );

        let band5_only = analyzer.snapshot(None, None, &FilterQuery::parse("band:5 warn:any"));
        assert!(
            band5_only
                .tree
                .all_bssids()
                .iter()
                .all(|b| b.meta.band == Band::Band5Ghz)
        );
    }

    #[test]
    fn squarified_treemap_tiles_bounds_without_overlap_and_conserves_area() {
        let bounds = TreemapRect {
            x: 0.0,
            y: 0.0,
            w: 1000.0,
            h: 600.0,
        };
        let items = vec![
            TreemapItem {
                id: 1,
                label: "A".into(),
                weight: 600.0,
            },
            TreemapItem {
                id: 2,
                label: "B".into(),
                weight: 400.0,
            },
            TreemapItem {
                id: 3,
                label: "C".into(),
                weight: 300.0,
            },
            TreemapItem {
                id: 4,
                label: "D".into(),
                weight: 200.0,
            },
            TreemapItem {
                id: 5,
                label: "E".into(),
                weight: 100.0,
            },
        ];
        let cells = layout_squarified(bounds, &items);
        assert_eq!(cells.len(), 5);

        let sum_area: f32 = cells.iter().map(|c| c.rect.area()).sum();
        assert!(
            (sum_area - bounds.area()).abs() < 1.0,
            "area mismatch: {sum_area}"
        );

        for (i, a) in cells.iter().enumerate() {
            assert!(a.rect.w > 0.0 && a.rect.h > 0.0);
            for b in &cells[i + 1..] {
                let x_overlap =
                    (a.rect.x + a.rect.w).min(b.rect.x + b.rect.w) - a.rect.x.max(b.rect.x);
                let y_overlap =
                    (a.rect.y + a.rect.h).min(b.rect.y + b.rect.h) - a.rect.y.max(b.rect.y);
                assert!(
                    x_overlap <= 0.01 || y_overlap <= 0.01,
                    "overlap between {} and {}",
                    a.id,
                    b.id
                );
            }
        }
    }

    #[test]
    fn fuzz_malformed_and_truncated_frames_never_panic() {
        let mut rng_state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next_u8 = || -> u8 {
            rng_state ^= rng_state << 13;
            rng_state ^= rng_state >> 7;
            rng_state ^= rng_state << 17;
            (rng_state >> 24) as u8
        };

        let mut analyzer = CaptureAnalyzer::new(FcsFilterMode::AcceptEverything);

        // 1. Edge-case lengths and adversarial Radiotap prefixes
        for len in 0..=40usize {
            let zeroes = vec![0u8; len];
            let _ = parse_radiotap(&zeroes);
            let _ = parse_80211_frame(&zeroes, 1_000, None);
            let _ = analyzer.ingest_radiotap_packet(&zeroes, 1_000);

            let ones = vec![0xFFu8; len];
            let _ = parse_radiotap(&ones);
            let _ = parse_80211_frame(&ones, 2_000, None);
            let _ = analyzer.ingest_radiotap_packet(&ones, 2_000);
        }

        // 2. 2,500 deterministic pseudo-random Radiotap + 802.11 mutated frames
        for idx in 0..2_500u64 {
            let len = ((next_u8() as usize) % 280).max(1);
            let mut pkt = Vec::with_capacity(len);
            for _ in 0..len {
                pkt.push(next_u8());
            }
            // Half the packets get a plausible Radiotap v0 prefix to drive deeper MAC/IE slicing
            if idx.is_multiple_of(2) && pkt.len() >= 12 {
                pkt[0] = 0; // version 0
                pkt[1] = 0;
                let rt_len = ((next_u8() % 32).max(8)) as u16;
                let [lo, hi] = rt_len.to_le_bytes();
                pkt[2] = lo;
                pkt[3] = hi;
            }
            let _ = parse_radiotap(&pkt);
            let _ = parse_80211_frame(&pkt, idx * 1_000, Some(idx as u32));
            let _ = ie::parse_ies(&pkt, idx.is_multiple_of(2));
            let _ = analyzer.ingest_radiotap_packet(&pkt, idx * 1_000);
        }

        // 3. Truncated / oversized capture container fuzzing
        for len in 0..128usize {
            let mut buf = vec![0x0A, 0x0D, 0x0D, 0x0A];
            for _ in 0..len {
                buf.push(next_u8());
            }
            let _ = analyzer.ingest_capture_bytes(&buf);
        }
    }

    #[test]
    fn decodes_wifi6e_and_wifi7_mlo_ies_and_airtime() {
        // Construct a 6 GHz / Wi-Fi 7 Beacon frame containing HE Cap/Op, RNR, EHT Cap/Op, Multi-Link
        let mut ies = Vec::new();
        // SSID: "WiFi7-6G-Lab"
        let ssid = b"WiFi7-6G-Lab";
        ies.push(0x00);
        ies.push(ssid.len() as u8);
        ies.extend_from_slice(ssid);
        // RSN (WPA3-SAE AKM = 00-0F-AC-08)
        ies.extend_from_slice(&[
            0x30, 20, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x01,
            0x00, 0x00, 0x0F, 0xAC, 0x08, 0xC0, 0x00,
        ]);
        // Reduced Neighbor Report (0xC9)
        ies.extend_from_slice(&[0xC9, 6, 0x00, 0x01, 0x83, 0x05, 0x11, 0x22]);
        // Ext 35: HE Capabilities (len = 22)
        ies.push(0xFF);
        ies.push(22);
        ies.push(35);
        ies.extend_from_slice(&[0u8; 21]);
        // Ext 36: HE Operation (BSS Color = 42 -> 0x2A in byte 3 after ext_id)
        ies.push(0xFF);
        ies.push(7);
        ies.push(36);
        ies.extend_from_slice(&[0x00, 0x00, 0x00, 0x2A, 0x00, 0x00]);
        // Ext 108: EHT Capabilities
        ies.push(0xFF);
        ies.push(10);
        ies.push(108);
        ies.extend_from_slice(&[0x01; 9]);
        // Ext 106: EHT Operation (width=320MHz encoded in operational info)
        ies.push(0xFF);
        ies.push(8);
        ies.push(106);
        ies.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        // Ext 107: Multi-Link (MLO)
        ies.push(0xFF);
        ies.push(8);
        ies.push(107);
        ies.extend_from_slice(&[0x00, 0x01, 0x11, 0x22, 0x33, 0x44, 0x55]);

        let parsed = ie::parse_ies(&ies, true);
        assert_eq!(parsed.ssid.as_deref(), Some("WiFi7-6G-Lab"));
        assert_eq!(parsed.bss_color, Some(42));
        assert_eq!(parsed.max_phy, Some(PhyMode::Eht11be));
        assert_eq!(
            parsed.security.resolved_level(),
            SecurityLevel::Wpa3PersonalSae
        );
        assert!(parsed.ies.iter().any(|d| d.ext_id == Some(107)));

        // Verify 320 MHz EHT (Wi-Fi 7) MCS 13 2SS airtime calculation
        let rt_eht = RadiotapInfo {
            header_len: 16,
            freq_mhz: Some(6255), // 6 GHz CH 61
            he: Some(radiotap_ext::HeInfo {
                mcs_index: 13,
                nss: 2,
                bw_mhz: 320,
                gi_ns: 800,
                ..Default::default()
            }),
            ..Default::default()
        };
        let (band, ch) = rt_eht.band_and_channel();
        assert_eq!(band, Band::Band6Ghz);
        assert_eq!(ch, 61);
        let airtime = calculate_frame_airtime(&rt_eht, 1500, FrameKind::Data, false);
        assert_eq!(airtime.phy, PhyMode::Eht11be);
        assert_eq!(airtime.bw_mhz, 320);
        assert!(!airtime.estimated);
        assert!(airtime.total_us > 52 && airtime.total_us < 120);
    }

    #[test]
    fn enforces_bounded_time_buckets_bssids_and_vendor_ie_caps() {
        // 1. TimeSeriesStore rolling window bound
        let mut store = TimeSeriesStore::new(BUCKET_DURATION_US, FcsFilterMode::AcceptValidOnly);
        let rt = RadiotapInfo {
            header_len: 8,
            freq_mhz: Some(5180),
            ..Default::default()
        };
        let base_frame = ParsedFrame {
            capture_ts_us: 0,
            band: Band::Band5Ghz,
            channel: 36,
            rssi_dbm: Some(-55),
            bad_fcs: false,
            has_fcs_at_end: false,
            ampdu_ref: None,
            kind: FrameKind::Data,
            subtype: FrameSubtype::Data,
            retry: false,
            to_ds: false,
            from_ds: false,
            protected: false,
            sequence_number: Some(1),
            fragment_number: None,
            qos_tid: None,
            receiver: None,
            transmitter: None,
            bssid: None,
            station_mac: None,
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
        };
        for sec in 0..(MAX_TIME_BUCKETS as u64 + 50) {
            let mut f = base_frame.clone();
            f.capture_ts_us = sec * BUCKET_DURATION_US;
            store.record(&f);
        }
        assert_eq!(store.bucket_count(), MAX_TIME_BUCKETS);
        assert!(
            store
                .buckets()
                .contains_key(&(MAX_TIME_BUCKETS as u64 + 49))
        );

        // 2. VendorIeMutationTracker stream and body-length bounds
        let mut tracker = VendorIeMutationTracker::new();
        let oversized_body = vec![0xABu8; MAX_VENDOR_IE_BODY_BYTES + 200];
        let vie = DecodedVendorIe {
            oui: [0xDE, 0xAD, 0xBE],
            oui_hex: "DE:AD:BE".into(),
            vendor_name: "Test".into(),
            vendor_type: Some(1),
            signature_name: None,
            category: "Unknown".into(),
            summary: String::new(),
            raw_after_oui: vec![1],
            body: oversized_body,
            fields: vec![],
            ascii_strings: vec![],
            entropy_bits: 0.0,
            tlv_candidates: vec![],
        };
        for i in 0..(MAX_VENDOR_IE_KEYS + 40) {
            let bssid = MacAddr([0x02, 0x00, 0x00, 0x00, (i >> 8) as u8, i as u8]);
            tracker.observe(bssid, &vie);
        }
        assert_eq!(tracker.records().count(), MAX_VENDOR_IE_KEYS);
        let first_rec = tracker.records().next().unwrap();
        assert_eq!(first_rec.latest_body.len(), MAX_VENDOR_IE_BODY_BYTES);
    }

    #[test]
    fn verifies_mcs32_eht_rates_22bit_tail_tlv_radiotap_and_control_frame_catalog_isolation() {
        // 1. HT MCS 32 (40 MHz Dup BPSK) and EHT MCS 12/13/14/15 rates
        assert_eq!(mcs_table::ht_kbps(40, 32, false), 6_000);
        assert_eq!(mcs_table::ht_kbps(40, 32, true), 6_700);
        assert_eq!(mcs_table::eht_kbps(20, 12, 1, 800), (143_400 * 27) / 25);
        assert_eq!(mcs_table::eht_kbps(20, 13, 1, 800), (143_400 * 6) / 5);
        assert_eq!(mcs_table::eht_kbps(80, 14, 1, 800), 9_000);
        assert_eq!(mcs_table::eht_kbps(80, 15, 1, 800), 18_000);

        // 2. SERVICE+tail (22 bits), 3SS HT-LTF count (4), and is_cck_channel OFDM rate guard
        let rt_3ss_ht = RadiotapInfo {
            header_len: 12,
            freq_mhz: Some(2412),
            ht_mcs: Some(radiotap_ext::HtMcsInfo {
                mcs_index: 16,
                bw_mhz: 20,
                short_gi: false,
            }),
            ..Default::default()
        };
        let ht_3ss_airtime = calculate_frame_airtime(&rt_3ss_ht, 64, FrameKind::Data, false);
        assert_eq!(ht_3ss_airtime.phy, PhyMode::Ht11n);
        assert!(!ht_3ss_airtime.estimated);
        let rt_ofdm_24g = RadiotapInfo {
            header_len: 10,
            freq_mhz: Some(2412),
            rate_500kbps: Some(108), // 54 Mbps ERP-OFDM on 2.4 GHz
            ..Default::default()
        };
        let erp = calculate_frame_airtime(&rt_ofdm_24g, 100, FrameKind::Data, false);
        assert_eq!(erp.phy, PhyMode::Ofdm11g);
        assert_eq!(erp.preamble_us, 20); // 20us OFDM preamble, not 192us CCK!

        // 3. Radiotap Bit 28 TLV (U-SIG 320 MHz + EHT MCS 13 2SS) & VHT/HE flags
        let mut rt_tlv = vec![
            0, 0, // version, pad
            0, 0, // header len (patched below)
            0x00, 0x00, 0x00, 0x10, // present bit 28 (TLV)
        ];
        // TLV #1: type 33 (U-SIG), len 12 -> BW_KNOWN (0x0002) | bw=4 (320 MHz at bits 15..=17)
        rt_tlv.extend_from_slice(&33u16.to_le_bytes());
        rt_tlv.extend_from_slice(&12u16.to_le_bytes());
        rt_tlv.extend_from_slice(&(0x0000_0002u32 | (4u32 << 15)).to_le_bytes()); // common
        rt_tlv.extend_from_slice(&0u32.to_le_bytes()); // value
        rt_tlv.extend_from_slice(&0u32.to_le_bytes()); // mask
        // TLV #2: type 34 (EHT), len 44 -> known(4) + data[0..9](36) + user_info[0](4)
        rt_tlv.extend_from_slice(&34u16.to_le_bytes());
        rt_tlv.extend_from_slice(&44u16.to_le_bytes());
        rt_tlv.extend_from_slice(&0x0000_0004u32.to_le_bytes()); // known: KNOWN_GI
        rt_tlv.extend_from_slice(&0u32.to_le_bytes()); // data[0] (gi_code=0 -> 800ns)
        rt_tlv.extend_from_slice(&[0u8; 32]); // data[1..9]
        // user_info[0] at offset 40: MCS_KNOWN | NSS_KNOWN_O | mcs=13@bit20 | nss-1=1@bit24
        let eht_user = 0x0000_0002u32 | 0x0000_0010u32 | (13u32 << 20) | (1u32 << 24);
        rt_tlv.extend_from_slice(&eht_user.to_le_bytes());
        let rt_len = (rt_tlv.len() as u16).to_le_bytes();
        rt_tlv[2] = rt_len[0];
        rt_tlv[3] = rt_len[1];
        let parsed_eht = parse_radiotap(&rt_tlv).expect("parse Bit 28 TLV radiotap");
        let eht_info = parsed_eht.eht.expect("decoded EHT info");
        assert_eq!(eht_info.bw_mhz, 320);
        assert_eq!(eht_info.mcs_index, 13);
        assert_eq!(eht_info.nss, 2);
        assert_eq!(eht_info.gi_ns, 800);

        // 4. FilterQuery tracks invalid tokens and VendorIeKey distinguishes None vs Some(0)
        let fq = FilterQuery::parse("band:5 ch:bad foo:bar aa:bb warn:any");
        assert_eq!(fq.invalid_tokens, vec!["ch:bad", "foo:bar"]);
        let k_none = VendorIeKey {
            bssid: MacAddr([0x02, 0, 0, 0, 0, 1]),
            oui: [0x11, 0x22, 0x33],
            vendor_type: None,
        };
        let k_zero = VendorIeKey {
            bssid: MacAddr([0x02, 0, 0, 0, 0, 1]),
            oui: [0x11, 0x22, 0x33],
            vendor_type: Some(0),
        };
        assert_ne!(k_none, k_zero);

        // 5. RTS / BlockAck frames from unknown radios must NOT pollute AP catalog, and BadFCS cannot taint prev_ampdu_ref
        let mut analyzer = CaptureAnalyzer::new(FcsFilterMode::AcceptValidOnly);
        let mut rts = vec![0u8, 0, 8, 0, 0, 0, 0, 0]; // minimal 8-byte radiotap
        rts.extend_from_slice(&[0xB4, 0x00, 0x00, 0x00]); // RTS FC+Dur
        rts.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]); // RA
        rts.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]); // TA
        let f_rts = analyzer
            .ingest_radiotap_packet(&rts, 1_000_000)
            .expect("rts parsed");
        assert!(f_rts.bssid.is_none());
        assert_eq!(analyzer.catalog.len(), 0);
    }

    #[test]
    fn reads_simple_packet_and_rejects_unknown_pcapng_interface() {
        use pcap_file::pcapng::blocks::enhanced_packet::EnhancedPacketBlock;
        use pcap_file::pcapng::blocks::interface_description::InterfaceDescriptionBlock;
        use pcap_file::pcapng::blocks::simple_packet::SimplePacketBlock;
        use pcap_file::pcapng::{PcapNgBlock, PcapNgWriter};
        use std::borrow::Cow;
        use std::time::Duration;

        let mut rt_ack = vec![0u8, 0, 8, 0, 0, 0, 0, 0];
        rt_ack.extend_from_slice(&[0xD4, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);

        // Case A: SimplePacketBlock
        let mut buf_spb = Vec::new();
        {
            let mut w = PcapNgWriter::new(&mut buf_spb).unwrap();
            let idb = InterfaceDescriptionBlock {
                linktype: DataLink::IEEE802_11_RADIOTAP,
                snaplen: 65535,
                options: vec![],
            };
            w.write_block(&idb.into_block()).unwrap();
            let spb = SimplePacketBlock {
                original_len: rt_ack.len() as u32,
                data: Cow::Borrowed(&rt_ack),
            };
            w.write_block(&spb.into_block()).unwrap();
        }
        let mut analyzer = CaptureAnalyzer::new(FcsFilterMode::AcceptEverything);
        assert_eq!(analyzer.ingest_capture_bytes(&buf_spb).unwrap(), 1);

        // Case B: Out-of-range interface_id in EnhancedPacketBlock must return an error
        let mut buf_bad = Vec::new();
        let epb_offset;
        {
            let mut w = PcapNgWriter::new(&mut buf_bad).unwrap();
            let idb = InterfaceDescriptionBlock {
                linktype: DataLink::IEEE802_11_RADIOTAP,
                snaplen: 65535,
                options: vec![],
            };
            w.write_block(&idb.into_block()).unwrap();
            epb_offset = w.get_ref().len();
            let epb = EnhancedPacketBlock {
                interface_id: 0,
                timestamp: Duration::from_micros(100),
                original_len: rt_ack.len() as u32,
                data: Cow::Borrowed(&rt_ack),
                options: vec![],
            };
            w.write_block(&epb.into_block()).unwrap();
        }
        buf_bad[epb_offset + 8..epb_offset + 12].copy_from_slice(&99u32.to_le_bytes());
        let err = CaptureAnalyzer::new(FcsFilterMode::AcceptEverything)
            .ingest_capture_bytes(&buf_bad)
            .unwrap_err();
        assert!(matches!(err, CoreError::CaptureFormat(_)));
    }

    #[test]
    fn pcapng_if_tsresol_default_us_and_ns_produce_identical_duration_and_util() {
        use pcap_file::pcapng::blocks::enhanced_packet::EnhancedPacketBlock;
        use pcap_file::pcapng::{PcapNgBlock, PcapNgWriter};
        use std::borrow::Cow;
        use std::time::Duration;

        let bssid = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let mut mpdu = vec![0x80, 0x00, 0x00, 0x00];
        mpdu.extend_from_slice(&[0xFF; 6]);
        mpdu.extend_from_slice(&bssid);
        mpdu.extend_from_slice(&bssid);
        mpdu.extend_from_slice(&0x0010u16.to_le_bytes());
        mpdu.extend_from_slice(&1_000u64.to_le_bytes());
        mpdu.extend_from_slice(&100u16.to_le_bytes());
        mpdu.extend_from_slice(&0x0411u16.to_le_bytes());
        mpdu.extend_from_slice(&[0x00, 4, b'T', b'E', b'S', b'T']);
        let frame_raw = synth_pcap::build_radiotap_frame(
            synth_pcap::SynthRadio {
                tsft_us: 1_000,
                freq_mhz: 5180,
                rssi_dbm: -48,
                bad_fcs: false,
                ampdu_ref: None,
                phy: synth_pcap::SynthPhy::Legacy { rate_500kbps: 12 },
            },
            &mpdu,
        );

        let ts_list = [1_700_000_000_000_000u64, 1_700_000_005_000_000u64];

        // Case A: Wireshark default resolution (no if_tsresol option => ticks are microseconds).
        let mut buf_ws = Vec::new();
        {
            let mut w = PcapNgWriter::new(&mut buf_ws).unwrap();
            let idb = InterfaceDescriptionBlock {
                linktype: DataLink::IEEE802_11_RADIOTAP,
                snaplen: 65535,
                options: vec![],
            };
            w.write_block(&idb.into_block()).unwrap();
            for &ts_us in &ts_list {
                let epb = EnhancedPacketBlock {
                    interface_id: 0,
                    timestamp: Duration::from_nanos(ts_us),
                    original_len: frame_raw.len() as u32,
                    data: Cow::Borrowed(&frame_raw),
                    options: vec![],
                };
                w.write_block(&epb.into_block()).unwrap();
            }
        }

        // Case B: Explicit IfTsResol(9) nanosecond resolution (pcap-file Duration::from_micros).
        let mut buf_ns = Vec::new();
        {
            let mut w = PcapNgWriter::new(&mut buf_ns).unwrap();
            let idb = InterfaceDescriptionBlock {
                linktype: DataLink::IEEE802_11_RADIOTAP,
                snaplen: 65535,
                options: vec![InterfaceDescriptionOption::IfTsResol(9)],
            };
            w.write_block(&idb.into_block()).unwrap();
            for &ts_us in &ts_list {
                let epb = EnhancedPacketBlock {
                    interface_id: 0,
                    timestamp: Duration::from_micros(ts_us),
                    original_len: frame_raw.len() as u32,
                    data: Cow::Borrowed(&frame_raw),
                    options: vec![],
                };
                w.write_block(&epb.into_block()).unwrap();
            }
        }

        let mut az_ws = CaptureAnalyzer::default();
        assert_eq!(az_ws.ingest_capture_bytes(&buf_ws).unwrap(), 2);
        let snap_ws = az_ws.snapshot(None, None, &FilterQuery::default());

        let mut az_ns = CaptureAnalyzer::default();
        assert_eq!(az_ns.ingest_capture_bytes(&buf_ns).unwrap(), 2);
        let snap_ns = az_ns.snapshot(None, None, &FilterQuery::default());

        assert_eq!(snap_ws.quality.trace_duration_us, 6_000_000);
        assert_eq!(
            snap_ws.quality.trace_duration_us,
            snap_ns.quality.trace_duration_us
        );
        assert!(
            (snap_ws.tree.channels[0].utilization_pct - snap_ns.tree.channels[0].utilization_pct)
                .abs()
                < 1e-6
        );
    }

    #[test]
    fn parses_radiotap_he_mu_extended_present_vendor_ns_and_eht_tlv() {
        // 1. Bits 24..=27 (HE-MU, HE-MU-other-user, 0-length-PSDU, L-SIG) + Bit 28 U-SIG (type 33) + multi-user EHT (type 34)
        let present: u32 = (1 << 1)
            | (1 << 3)
            | (1 << 5)
            | (1 << 24)
            | (1 << 25)
            | (1 << 26)
            | (1 << 27)
            | (1 << 28);
        let mut pkt = vec![0u8, 0, 0, 0];
        pkt.extend_from_slice(&present.to_le_bytes());
        pkt.push(0x00); // Bit 1: FLAGS (no FCS)
        pkt.push(0x00); // 1B pad for align-2 CHANNEL
        pkt.extend_from_slice(&5955u16.to_le_bytes()); // Bit 3: CHANNEL 6 GHz CH 1
        pkt.extend_from_slice(&0x0140u16.to_le_bytes());
        pkt.push((-42i8) as u8); // Bit 5: DBM_ANTSIGNAL
        pkt.push(0x00); // 1B pad for align-2 HE-MU
        pkt.extend_from_slice(&[0x11u8; 12]); // Bit 24: HE-MU (12B, align 2)
        pkt.extend_from_slice(&[0x22u8; 6]); // Bit 25: HE-MU-other-user (6B, align 2)
        pkt.push(0x01); // Bit 26: 0-length-PSDU (1B, align 1)
        pkt.push(0x00); // 1B pad for align-2 L-SIG
        pkt.extend_from_slice(&[0x33u8; 4]); // Bit 27: L-SIG (4B, align 2)
        // cursor == 40 (already 4-byte aligned for Bit 28 TLVs)
        // TLV #1: U-SIG (type 33, len 12) -> BW_KNOWN | 320MHZ_2 (bw code 5)
        pkt.extend_from_slice(&33u16.to_le_bytes());
        pkt.extend_from_slice(&12u16.to_le_bytes());
        pkt.extend_from_slice(&(0x0000_0002u32 | (5u32 << 15)).to_le_bytes());
        pkt.extend_from_slice(&0u32.to_le_bytes());
        pkt.extend_from_slice(&0u32.to_le_bytes());
        // TLV #2: EHT (type 34, len 48 = 40B fixed + 2x 4B user_info)
        pkt.extend_from_slice(&34u16.to_le_bytes());
        pkt.extend_from_slice(&48u16.to_le_bytes());
        pkt.extend_from_slice(&0x0000_0004u32.to_le_bytes()); // known: KNOWN_GI
        pkt.extend_from_slice(&(1u32 << 7).to_le_bytes()); // data[0]: GI = 1600ns
        pkt.extend_from_slice(&[0xAAu8; 32]); // poison data[1..9]
        // user_info[0]: DATA_FOR_USER=0, MCS=5, NSS=4
        let user0 = 0x0000_0002u32 | 0x0000_0010u32 | (5u32 << 20) | (3u32 << 24);
        // user_info[1]: DATA_FOR_USER=1 (0x80), MCS=13, NSS=2
        let user1 = 0x0000_0080u32 | 0x0000_0002u32 | 0x0000_0010u32 | (13u32 << 20) | (1u32 << 24);
        pkt.extend_from_slice(&user0.to_le_bytes());
        pkt.extend_from_slice(&user1.to_le_bytes());
        let rt_len = pkt.len() as u16;
        assert_eq!(rt_len, 108);
        let [lo, hi] = rt_len.to_le_bytes();
        pkt[2] = lo;
        pkt[3] = hi;

        // Append a minimal Beacon MPDU with SSID "WiFi7-RT"
        pkt.extend_from_slice(&[
            0x80, 0x00, 0x00, 0x00, // Beacon FC + Dur
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // DA
            0xAA, 0xBB, 0xCC, 0x00, 0x00, 0x01, // SA
            0xAA, 0xBB, 0xCC, 0x00, 0x00, 0x01, // BSSID
            0x00, 0x00, // Seq
        ]);
        pkt.extend_from_slice(&[0u8; 8]); // Timestamp
        pkt.extend_from_slice(&100u16.to_le_bytes()); // Beacon interval
        pkt.extend_from_slice(&0x0401u16.to_le_bytes()); // CapInfo
        let ssid = b"WiFi7-RT";
        pkt.push(0x00);
        pkt.push(ssid.len() as u8);
        pkt.extend_from_slice(ssid);

        let rt = parse_radiotap(&pkt).expect("parse HE-MU + Bit 28 radiotap");
        assert_eq!(rt.header_len, 108);
        assert_eq!(rt.freq_mhz, Some(5955));
        assert_eq!(rt.rssi_dbm, Some(-42));
        assert_eq!(
            rt.eht,
            Some(radiotap_ext::HeInfo {
                mcs_index: 13,
                nss: 2,
                bw_mhz: 320,
                gi_ns: 1600,
                ..Default::default()
            })
        );

        let frame = parse_80211_frame(&pkt, 1_000, None).expect("parse 802.11 frame");
        assert_eq!(frame.band, Band::Band6Ghz);
        assert_eq!(frame.channel, 1);
        assert_eq!(frame.airtime.phy, PhyMode::Eht11be);
        assert_eq!(frame.airtime.bw_mhz, 320);
        assert_eq!(
            frame.ies.as_ref().and_then(|ies| ies.ssid.as_deref()),
            Some("WiFi7-RT")
        );

        // 2. Extended present_words + Vendor Namespace (Bit 30, odd skip_length=5) + Radiotap Namespace reset (Bit 29)
        let mut rt_vendor = vec![0u8, 0, 0, 0];
        let w0: u32 = (1 << 1) | (1 << 30) | (1 << 31);
        let w1: u32 = (1 << 29) | (1 << 31);
        let w2: u32 = 1 << 28;
        rt_vendor.extend_from_slice(&w0.to_le_bytes());
        rt_vendor.extend_from_slice(&w1.to_le_bytes());
        rt_vendor.extend_from_slice(&w2.to_le_bytes());
        rt_vendor.push(0x00); // FLAGS
        rt_vendor.push(0x00); // 1B pad for align-2 Vendor Namespace
        rt_vendor.extend_from_slice(&[0x00, 0x11, 0x22, 0x01]); // OUI + sub_ns
        rt_vendor.extend_from_slice(&5u16.to_le_bytes()); // skip_length = 5 (odd)
        rt_vendor.extend_from_slice(&[0xABu8; 5]); // vendor body
        rt_vendor.extend_from_slice(&[0x00; 3]); // 3B pad to 4-byte align at offset 32
        // U-SIG TLV (type 33, len 12 -> 320 MHz)
        rt_vendor.extend_from_slice(&33u16.to_le_bytes());
        rt_vendor.extend_from_slice(&12u16.to_le_bytes());
        rt_vendor.extend_from_slice(&(0x0000_0002u32 | (4u32 << 15)).to_le_bytes());
        rt_vendor.extend_from_slice(&0u32.to_le_bytes());
        rt_vendor.extend_from_slice(&0u32.to_le_bytes());
        // EHT TLV (type 34, len 44, fallback to user_info[0] without DATA_FOR_USER: MCS=11, NSS=1)
        rt_vendor.extend_from_slice(&34u16.to_le_bytes());
        rt_vendor.extend_from_slice(&44u16.to_le_bytes());
        rt_vendor.extend_from_slice(&0x0000_0004u32.to_le_bytes()); // KNOWN_GI
        rt_vendor.extend_from_slice(&[0u8; 36]); // data[0..9]
        let fallback_user = 0x0000_0002u32 | 0x0000_0010u32 | (11u32 << 20);
        rt_vendor.extend_from_slice(&fallback_user.to_le_bytes());
        let [v_lo, v_hi] = (rt_vendor.len() as u16).to_le_bytes();
        rt_vendor[2] = v_lo;
        rt_vendor[3] = v_hi;
        let parsed_vendor = parse_radiotap(&rt_vendor).expect("parse vendor NS + Bit 28 TLV");
        assert_eq!(parsed_vendor.header_len, 96);
        assert_eq!(
            parsed_vendor.eht,
            Some(radiotap_ext::HeInfo {
                mcs_index: 11,
                nss: 1,
                bw_mhz: 320,
                gi_ns: 800,
                ..Default::default()
            })
        );

        // 3. EHT TLV invalid-length & truncated field edge cases
        // 3a. Legacy 12-byte EHT TLV must be ignored
        let mut rt_short_eht = vec![0, 0, 24, 0, 0x00, 0x00, 0x00, 0x10];
        rt_short_eht.extend_from_slice(&34u16.to_le_bytes());
        rt_short_eht.extend_from_slice(&12u16.to_le_bytes());
        rt_short_eht.extend_from_slice(&0x0000_0004u32.to_le_bytes());
        rt_short_eht.extend_from_slice(&0u32.to_le_bytes());
        rt_short_eht.extend_from_slice(&user1.to_le_bytes());
        assert!(parse_radiotap(&rt_short_eht).unwrap().eht.is_none());

        // 3b. 40-byte EHT TLV (0 user_info entries) must NOT decode user_info from data[8]
        let mut rt_no_user = vec![0, 0, 52, 0, 0x00, 0x00, 0x00, 0x10];
        rt_no_user.extend_from_slice(&34u16.to_le_bytes());
        rt_no_user.extend_from_slice(&40u16.to_le_bytes());
        rt_no_user.extend_from_slice(&0x0000_0004u32.to_le_bytes());
        rt_no_user.extend_from_slice(&[0u8; 32]); // data[0..8]
        rt_no_user.extend_from_slice(&user1.to_le_bytes()); // data[8] poison
        let eht_40 = parse_radiotap(&rt_no_user).unwrap().eht.unwrap();
        assert_eq!(eht_40.mcs_index, 0);
        assert_eq!(eht_40.nss, 1);

        // 3c. Misaligned 42-byte EHT TLV ((42 - 40) % 4 != 0) must be skipped
        let mut rt_misaligned = vec![0, 0, 54, 0, 0x00, 0x00, 0x00, 0x10];
        rt_misaligned.extend_from_slice(&34u16.to_le_bytes());
        rt_misaligned.extend_from_slice(&42u16.to_le_bytes());
        rt_misaligned.extend_from_slice(&[0xFFu8; 42]);
        assert!(parse_radiotap(&rt_misaligned).unwrap().eht.is_none());

        // 3d. Truncated HE-MU before Bit 28 TLV must return TruncatedFrame (never fall through to TLV)
        let mut rt_trunc_hemu = vec![0, 0, 14, 0];
        rt_trunc_hemu.extend_from_slice(&((1u32 << 24) | (1u32 << 28)).to_le_bytes());
        rt_trunc_hemu.extend_from_slice(&[0x22u8; 6]); // only 6B for 12B HE-MU
        assert!(matches!(
            parse_radiotap(&rt_trunc_hemu),
            Err(CoreError::TruncatedFrame(_))
        ));

        // 3e. Truncated Vendor Namespace skip_length must return TruncatedFrame
        let mut rt_trunc_vendor = vec![0, 0, 24, 0];
        rt_trunc_vendor.extend_from_slice(&((1u32 << 30) | (1u32 << 31)).to_le_bytes());
        rt_trunc_vendor.extend_from_slice(&((1u32 << 29) | (1u32 << 31)).to_le_bytes());
        rt_trunc_vendor.extend_from_slice(&(1u32 << 28).to_le_bytes());
        rt_trunc_vendor.extend_from_slice(&[0x00, 0x11, 0x22, 0x00]);
        rt_trunc_vendor.extend_from_slice(&200u16.to_le_bytes());
        rt_trunc_vendor.extend_from_slice(&[0u8; 2]);
        assert!(matches!(
            parse_radiotap(&rt_trunc_vendor),
            Err(CoreError::TruncatedFrame(_))
        ));

        // 3f. Conflicting Bit 29 & Bit 30 must return TruncatedFrame
        let mut rt_conflict = vec![0, 0, 8, 0];
        rt_conflict.extend_from_slice(&((1u32 << 29) | (1u32 << 30)).to_le_bytes());
        assert!(matches!(
            parse_radiotap(&rt_conflict),
            Err(CoreError::TruncatedFrame(_))
        ));

        // 3g. Present bitmap exceeding 64-word cap must return TruncatedFrame
        let mut rt_overcap = vec![0, 0, 0, 0];
        for _ in 0..64 {
            rt_overcap.extend_from_slice(&0x8000_0000u32.to_le_bytes());
        }
        rt_overcap.extend_from_slice(&0u32.to_le_bytes());
        let [oc_lo, oc_hi] = (rt_overcap.len() as u16).to_le_bytes();
        rt_overcap[2] = oc_lo;
        rt_overcap[3] = oc_hi;
        assert!(matches!(
            parse_radiotap(&rt_overcap),
            Err(CoreError::TruncatedFrame(_))
        ));

        // 3h. Standard Radiotap bit >= 32 without TLV stops cleanly with Ok(info)
        let mut rt_highbit = vec![0, 0, 12, 0];
        rt_highbit.extend_from_slice(&0x8000_0000u32.to_le_bytes());
        rt_highbit.extend_from_slice(&0x0000_0001u32.to_le_bytes());
        let parsed_highbit = parse_radiotap(&rt_highbit).expect("clean stop on high bit");
        assert!(parsed_highbit.eht.is_none());
    }

    #[test]
    fn parses_eht_operation_320mhz_width_from_ext_body_byte5() {
        // 1. Valid 320 MHz (ext_body.len() == 8) with non-zero ext_body[1..5]
        let ie_valid_320 = [0xFF, 9, 106, 0x01, 0x22, 0x22, 0x22, 0x22, 0x04, 31, 0x00];
        let parsed = ie::parse_ies(&ie_valid_320, false);
        assert_eq!(parsed.max_phy, Some(PhyMode::Eht11be));
        assert_eq!(parsed.channel_width_mhz, 320);
        assert_eq!(parsed.ies[0].summary, "EHT Operation width=320 MHz");

        // 2. Minimal valid boundary (ext_body.len() == 6)
        let ie_min_320 = [0xFF, 7, 106, 0x01, 0x11, 0x11, 0x11, 0x11, 0x04];
        let parsed_min = ie::parse_ies(&ie_min_320, false);
        assert_eq!(parsed_min.channel_width_mhz, 320);

        // 3. ext_body[1] ignored (ext_body[1]=4 vs ext_body[5]=2 -> 80 MHz)
        let ie_80 = [0xFF, 9, 106, 0x01, 0x04, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00];
        let parsed_80 = ie::parse_ies(&ie_80, false);
        assert_eq!(parsed_80.channel_width_mhz, 80);

        // 4. Truncated ext_body.len() == 5 must not read ext_body[1]
        let ie_short = [0xFF, 6, 106, 0x01, 0x04, 0x00, 0x00, 0x00];
        let parsed_short = ie::parse_ies(&ie_short, false);
        assert_eq!(parsed_short.max_phy, Some(PhyMode::Eht11be));
        assert_eq!(parsed_short.channel_width_mhz, 20);

        // 5. Present bit 0 unset (ext_body[0] == 0x00) ignores ext_body[5]
        let ie_absent = [0xFF, 9, 106, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00];
        let parsed_absent = ie::parse_ies(&ie_absent, false);
        assert_eq!(parsed_absent.channel_width_mhz, 20);
    }

    #[test]
    fn parses_htc_order_bit_management_frames_and_capability_offset() {
        let build_htc_mgmt = |fc: u16, include_rsn: bool, ssid_bytes: &[u8]| -> Vec<u8> {
            let mut pkt = vec![0u8, 0, 8, 0, 0, 0, 0, 0]; // minimal 8B radiotap (no FCS)
            pkt.extend_from_slice(&fc.to_le_bytes()); // FC with Order bit 0x8000
            pkt.extend_from_slice(&[0x00, 0x00]); // Dur
            pkt.extend_from_slice(&[0xFF; 6]); // DA
            pkt.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0x00, 0x00, 0x01]); // SA
            pkt.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0x00, 0x00, 0x01]); // BSSID
            pkt.extend_from_slice(&[0x10, 0x00]); // Seq
            pkt.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]); // 4B +HTC at mpdu[24..28]
            pkt.extend_from_slice(&[0u8; 8]); // Timestamp at mpdu[28..36] (zeros at old cap_off 34..36)
            pkt.extend_from_slice(&100u16.to_le_bytes()); // Beacon interval at mpdu[36..38]
            pkt.extend_from_slice(&0x0411u16.to_le_bytes()); // CapInfo (Privacy=0x0010) at mpdu[38..40]
            // IEs at mpdu[40..]
            pkt.push(0x00);
            pkt.push(ssid_bytes.len() as u8);
            pkt.extend_from_slice(ssid_bytes);
            if include_rsn {
                pkt.extend_from_slice(&[
                    0x30, 20, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x01, 0x00, 0x00, 0x0F, 0xAC,
                    0x04, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x08, 0xC0, 0x00,
                ]);
            }
            // EHT Operation 320 MHz
            pkt.extend_from_slice(&[0xFF, 9, 106, 0x01, 0x00, 0x00, 0x00, 0x00, 0x04, 31, 0x00]);
            pkt
        };

        // 1. Beacon (0x8080) and ProbeResponse (0x8050) with +HTC, RSN, and EHT Operation
        for fc in [0x8080u16, 0x8050u16] {
            let pkt = build_htc_mgmt(fc, true, b"HTC-WiFi");
            let parsed = parse_80211_frame(&pkt, 10_000, None).expect("parse +HTC mgmt");
            let ies = parsed.ies.expect("decoded IEs");
            assert!(!ies.ie_truncated);
            assert!(ies.security.privacy_bit);
            assert_eq!(ies.ssid.as_deref(), Some("HTC-WiFi"));
            assert_eq!(
                ies.security.resolved_level(),
                SecurityLevel::Wpa3PersonalSae
            );
            assert_eq!(ies.max_phy, Some(PhyMode::Eht11be));
            assert_eq!(ies.channel_width_mhz, 320);
        }

        // 2. WEP Privacy-bit offset proof (+HTC Beacon without RSN/WPA1)
        let pkt_wep = build_htc_mgmt(0x8080, false, b"HTC-WEP");
        let parsed_wep = parse_80211_frame(&pkt_wep, 20_000, None).expect("parse +HTC WEP beacon");
        let ies_wep = parsed_wep.ies.expect("decoded WEP IEs");
        assert!(ies_wep.security.privacy_bit);
        assert_eq!(ies_wep.security.resolved_level(), SecurityLevel::Wep);

        // 3. Truncated +HTC Management frame boundary safety (mpdu len 10..=40)
        let full_pkt = build_htc_mgmt(0x8080, false, b"HTC-Trunc");
        for mpdu_len in 10..=40usize {
            let truncated = &full_pkt[..8 + mpdu_len];
            let parsed = parse_80211_frame(truncated, 30_000, None).expect("no panic on trunc");
            if mpdu_len < 40 {
                assert!(
                    parsed.ies.is_none(),
                    "expected None IEs for +HTC Beacon len={mpdu_len}"
                );
            } else {
                let ies = parsed.ies.expect("expected Some IEs at exact len=40");
                assert!(ies.ies.is_empty());
                assert!(ies.security.privacy_bit);
            }
        }
    }

    #[test]
    fn parses_assoc_reassoc_response_6b_he_6ghz_optional_offsets_and_he_ofdma_ru() {
        // 1. AssocResponse (FC 0x0010) and ReassocResponse (FC 0x0030) use 6-byte fixed fields (Cap 2 + Status 2 + AID 2), plus +HTC (0x8000)
        for (fc, has_htc) in [
            (0x0010u16, false),
            (0x0030u16, false),
            (0x8010u16, true),
            (0x8030u16, true),
        ] {
            let mut pkt = vec![0u8, 0, 8, 0, 0, 0, 0, 0];
            pkt.extend_from_slice(&fc.to_le_bytes());
            pkt.extend_from_slice(&[0x00, 0x00]); // Dur
            pkt.extend_from_slice(&[0x11; 6]); // DA
            pkt.extend_from_slice(&[0x22; 6]); // SA
            pkt.extend_from_slice(&[0x22; 6]); // BSSID
            pkt.extend_from_slice(&[0x10, 0x00]); // Seq
            if has_htc {
                pkt.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]); // 4B +HTC
            }
            pkt.extend_from_slice(&0x0411u16.to_le_bytes()); // CapInfo
            pkt.extend_from_slice(&0x0000u16.to_le_bytes()); // Status = Success
            pkt.extend_from_slice(&0xC001u16.to_le_bytes()); // AID = 1
            let ssid = b"Resp-6B";
            pkt.push(0x00);
            pkt.push(ssid.len() as u8);
            pkt.extend_from_slice(ssid);
            let frame = parse_80211_frame(&pkt, 5_000, None).expect("parse Assoc/ReassocResponse");
            assert_eq!(
                frame.ies.as_ref().and_then(|i| i.ssid.as_deref()),
                Some("Resp-6B")
            );
        }

        // 2. HE Operation (Ext ID 36) with BOTH VHT Op Info (+3B, bit 14 = byte1 0x40) and Co-Hosted BSS (+1B, bit 15 = byte1 0x80) before 6 GHz Op Info (bit 17 = byte2 0x02)
        // Layout of ext_body:
        // [0..3] Params = [0x00, 0xC0, 0x02]
        // [3] BSS Color = 19
        // [4..6] Basic HE-MCS = [0xFC, 0xFF]
        // [6..9] VHT Op Info (+3B poison)
        // [9] Max Co-Hosted BSSID Indicator (+1B)
        // [10..15] 6 GHz Op Info: primary=37, control=0x03 (160 MHz), seg0=47, seg1=0, min_rate=6
        let he_op_ie = [
            0xFF, 16, 36, 0x00, 0xC0, 0x02, 19, 0xFC, 0xFF, 0x00, 0x00, 0x00, 0x02, 37, 0x03, 47,
            0x00, 0x06,
        ];
        let parsed_he = ie::parse_ies(&he_op_ie, false);
        assert_eq!(parsed_he.bss_color, Some(19));
        assert_eq!(parsed_he.channel_width_mhz, 160);

        // 3. Radiotap Bit 23 HE OFDMA RU 2x996-tone (bw_code=10 -> 160 MHz) + DATA_MCS/BW/GI_KNOWN
        //    plus bare U-SIG TLV (type 33) without EHT TLV (type 34) must NOT fabricate EHT MCS=11!
        let mut rt_he_ofdma = vec![0u8, 0, 36, 0];
        let present = (1u32 << 23) | (1u32 << 28);
        rt_he_ofdma.extend_from_slice(&present.to_le_bytes());
        let he_data1: u16 = 0x0020 | 0x4000; // DATA_MCS_KNOWN | BW_RU_ALLOC_KNOWN
        let he_data2: u16 = 0x0002; // GI_KNOWN
        let he_data3: u16 = 9u16 << 8; // MCS 9
        let he_data5: u16 = 10u16 | (1u16 << 4); // bw_code 10 (2x996 -> 160 MHz), gi=1600ns
        let he_data6: u16 = 2u16; // 2 SS
        rt_he_ofdma.extend_from_slice(&he_data1.to_le_bytes());
        rt_he_ofdma.extend_from_slice(&he_data2.to_le_bytes());
        rt_he_ofdma.extend_from_slice(&he_data3.to_le_bytes());
        rt_he_ofdma.extend_from_slice(&0u16.to_le_bytes()); // data4
        rt_he_ofdma.extend_from_slice(&he_data5.to_le_bytes());
        rt_he_ofdma.extend_from_slice(&he_data6.to_le_bytes());
        // Bare U-SIG TLV (type 33, len 12, 80 MHz) with NO type 34 EHT TLV
        rt_he_ofdma.extend_from_slice(&33u16.to_le_bytes());
        rt_he_ofdma.extend_from_slice(&12u16.to_le_bytes());
        rt_he_ofdma.extend_from_slice(&(0x0000_0002u32 | (2u32 << 15)).to_le_bytes());
        rt_he_ofdma.extend_from_slice(&0u32.to_le_bytes());
        rt_he_ofdma.extend_from_slice(&0u32.to_le_bytes());

        let parsed_rt = parse_radiotap(&rt_he_ofdma).expect("parse HE OFDMA + bare U-SIG");
        assert!(parsed_rt.eht.is_none(), "bare U-SIG must not fabricate EHT");
        assert_eq!(
            parsed_rt.he,
            Some(radiotap_ext::HeInfo {
                mcs_index: 9,
                nss: 2,
                bw_mhz: 160,
                gi_ns: 1600,
                ..Default::default()
            })
        );

        // 4. Negative check: UL_DL_KNOWN (0x0010) & DOPPLER_KNOWN (0x8000) without DATA_MCS_KNOWN / GI_KNOWN
        let mut rt_he_unknown = vec![0u8, 0, 20, 0];
        rt_he_unknown.extend_from_slice(&(1u32 << 23).to_le_bytes());
        rt_he_unknown.extend_from_slice(&(0x0010u16 | 0x4000 | 0x8000).to_le_bytes()); // UL_DL | BW | DOPPLER
        rt_he_unknown.extend_from_slice(&0u16.to_le_bytes()); // data2 (GI_KNOWN=0)
        rt_he_unknown.extend_from_slice(&he_data3.to_le_bytes()); // MCS=9 (unknown)
        rt_he_unknown.extend_from_slice(&0u16.to_le_bytes());
        rt_he_unknown.extend_from_slice(&he_data5.to_le_bytes()); // gi=1600 (unknown), bw=160 (known)
        rt_he_unknown.extend_from_slice(&he_data6.to_le_bytes());
        let parsed_unknown = parse_radiotap(&rt_he_unknown).expect("parse HE partial known");
        let he_u = parsed_unknown.he.expect("BW known produces HeInfo");
        assert_eq!(he_u.mcs_index, 0);
        assert_eq!(he_u.gi_ns, 800);
        assert_eq!(he_u.bw_mhz, 160);

        // 5. Wi-Fi 7 AKM 24 (00:0F:AC:18 SAE-EXT-KEY) classifies as WPA3-SAE
        let rsn_akm24 = [
            0x30, 20, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x01,
            0x00, 0x00, 0x0F, 0xAC, 24, 0xC0, 0x00,
        ];
        let parsed_rsn24 = ie::parse_ies(&rsn_akm24, true);
        assert_eq!(
            parsed_rsn24.security.resolved_level(),
            SecurityLevel::Wpa3PersonalSae
        );
    }

    #[test]
    fn infers_band_from_channel_number_and_backfills_from_catalog() {
        assert_eq!(Band::from_channel(1), Band::Band24Ghz);
        assert_eq!(Band::from_channel(36), Band::Band5Ghz);
        assert_eq!(Band::from_channel(0), Band::Unknown);

        assert_eq!(
            radiotap_ext::RadiotapInfo {
                freq_mhz: Some(11),
                ..Default::default()
            }
            .band_and_channel(),
            (Band::Band24Ghz, 11)
        );
        assert_eq!(
            radiotap_ext::RadiotapInfo {
                freq_mhz: Some(36),
                ..Default::default()
            }
            .band_and_channel(),
            (Band::Band5Ghz, 36)
        );

        let rt_zero_freq: [u8; 14] = [
            0x00, 0x00, 0x0E, 0x00, 0x0A, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let bssid = [0xAA, 0xBB, 0xCC, 0x11, 0x22, 0x33];

        let mut beacon = Vec::from(rt_zero_freq);
        beacon.extend_from_slice(&[0x80, 0x00, 0x00, 0x00]); // FC Beacon + Duration
        beacon.extend_from_slice(&[0xFF; 6]); // RA
        beacon.extend_from_slice(&bssid); // TA
        beacon.extend_from_slice(&bssid); // BSSID
        beacon.extend_from_slice(&[0x10, 0x00]); // Seq
        beacon.extend_from_slice(&[0u8; 12]); // Timestamp(8) + Interval(2) + Cap(2)
        beacon.extend_from_slice(&[0x00, 0x07, b'W', b'i', b'n', b'T', b'e', b's', b't']); // SSID
        beacon.extend_from_slice(&[0x03, 0x01, 11]); // DS Parameter Set ch=11

        let mut null_data = Vec::from(rt_zero_freq);
        null_data.extend_from_slice(&[0x48, 0x02, 0x00, 0x00]); // FC NullData FromDS=1
        null_data.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]); // RA = STA
        null_data.extend_from_slice(&bssid); // TA = BSSID
        null_data.extend_from_slice(&bssid); // SA
        null_data.extend_from_slice(&[0x20, 0x00]); // Seq

        let mut analyzer = CaptureAnalyzer::new(FcsFilterMode::AcceptValidOnly);
        let f_beacon = analyzer
            .ingest_radiotap_packet(&beacon, 1_000)
            .expect("beacon parsed");
        assert_eq!((f_beacon.band, f_beacon.channel), (Band::Band24Ghz, 11));

        let f_data = analyzer
            .ingest_radiotap_packet(&null_data, 2_000)
            .expect("null data parsed");
        assert_eq!((f_data.band, f_data.channel), (Band::Band24Ghz, 11));
    }

    #[test]
    fn wids_detects_deauth_beacon_auth_floods_and_evil_twin_without_false_positives() {
        let mut clean = CaptureAnalyzer::new(FcsFilterMode::AcceptValidOnly);
        let ap_a = [0x00, 0x11, 0x22, 0x33, 0x44, 0x01];
        let ap_b = [0x00, 0x11, 0x22, 0x33, 0x44, 0x02];
        let sta_a = [0x00, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
        let radio = SynthRadio {
            tsft_us: 1_000_000,
            freq_mhz: 2412,
            rssi_dbm: -50,
            bad_fcs: false,
            ampdu_ref: None,
            phy: SynthPhy::Legacy { rate_500kbps: 12 },
        };

        // Build clean beacon on Ch 1 -> zero WIDS alerts
        let mut clean_beacon = vec![0x80, 0x00, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
        clean_beacon.extend_from_slice(&ap_a);
        clean_beacon.extend_from_slice(&ap_a);
        clean_beacon.extend_from_slice(&[0x10, 0x00]);
        clean_beacon.extend_from_slice(&[0u8; 8]);
        clean_beacon.extend_from_slice(&100u16.to_le_bytes());
        clean_beacon.extend_from_slice(&0x0411u16.to_le_bytes());
        clean_beacon.extend_from_slice(&[0x00, 0x05, b'C', b'l', b'e', b'a', b'n']);
        clean_beacon.extend_from_slice(&[0x03, 0x01, 1]);
        clean_beacon.extend_from_slice(&[
            0x30, 20, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x01,
            0x00, 0x00, 0x0F, 0xAC, 0x02, 0x00, 0x00,
        ]);
        clean.ingest_radiotap_packet(&build_radiotap_frame(radio, &clean_beacon), 1_000_000);
        let clean_snap = clean.snapshot(None, None, &FilterQuery::default());
        assert!(!clean_snap.observations.iter().any(|o| o.kind.is_wids()));
        assert!(clean.store.all_alert_buckets().is_empty());

        // Now build attack analyzer with DeauthFlood, BeaconFlood, AuthFlood, and EvilTwin
        let mut wids = CaptureAnalyzer::new(FcsFilterMode::AcceptValidOnly);
        wids.ingest_radiotap_packet(&build_radiotap_frame(radio, &clean_beacon), 0);

        // Evil Twin: distinct OUI [0x66, 0x77, 0x88], same SSID "Clean", Open security
        let evil_bssid = [0x66, 0x77, 0x88, 0x33, 0x44, 0x02];
        let mut evil_beacon = vec![0x80, 0x00, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
        evil_beacon.extend_from_slice(&evil_bssid);
        evil_beacon.extend_from_slice(&evil_bssid);
        evil_beacon.extend_from_slice(&[0x20, 0x00]);
        evil_beacon.extend_from_slice(&[0u8; 8]);
        evil_beacon.extend_from_slice(&100u16.to_le_bytes());
        evil_beacon.extend_from_slice(&0x0401u16.to_le_bytes());
        evil_beacon.extend_from_slice(&[0x00, 0x05, b'C', b'l', b'e', b'a', b'n']);
        evil_beacon.extend_from_slice(&[0x03, 0x01, 1]);
        wids.ingest_radiotap_packet(&build_radiotap_frame(radio, &evil_beacon), 10_000);

        // Deauth Flood: 12 frames in second 2
        for i in 0..12u64 {
            let mut deauth = vec![0xC0, 0x00, 0, 0];
            deauth.extend_from_slice(&sta_a);
            deauth.extend_from_slice(&ap_a);
            deauth.extend_from_slice(&ap_a);
            deauth.extend_from_slice(&[
                ((i as u16) << 4).to_le_bytes()[0],
                ((i as u16) << 4).to_le_bytes()[1],
            ]);
            deauth.extend_from_slice(&[0x07, 0x00]);
            wids.ingest_radiotap_packet(
                &build_radiotap_frame(radio, &deauth),
                2_000_000 + i * 5_000,
            );
        }

        // Auth Flood: 26 Auth frames in second 3
        for i in 0..26u64 {
            let mut auth = vec![0xB0, 0x00, 0, 0];
            auth.extend_from_slice(&ap_b);
            auth.extend_from_slice(&sta_a);
            auth.extend_from_slice(&ap_b);
            auth.extend_from_slice(&[
                ((i as u16) << 4).to_le_bytes()[0],
                ((i as u16) << 4).to_le_bytes()[1],
            ]);
            auth.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x00, 0x00]);
            wids.ingest_radiotap_packet(&build_radiotap_frame(radio, &auth), 3_000_000 + i * 2_000);
        }

        // Beacon Flood: 26 unique BSSIDs in second 4 on Ch 6 (2437 MHz)
        let mut flood_radio = radio;
        flood_radio.freq_mhz = 2437;
        for i in 0..26u8 {
            let fake_bss = [0x02, 0xDE, 0xAD, 0x00, 0x00, i + 1];
            let mut fb = vec![0x80, 0x00, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
            fb.extend_from_slice(&fake_bss);
            fb.extend_from_slice(&fake_bss);
            fb.extend_from_slice(&[0x10, 0x00]);
            fb.extend_from_slice(&[0u8; 12]);
            fb.extend_from_slice(&[0x00, 0x04, b'F', b'A', b'K', b'E']);
            fb.extend_from_slice(&[0x03, 0x01, 6]);
            wids.ingest_radiotap_packet(
                &build_radiotap_frame(flood_radio, &fb),
                4_000_000 + u64::from(i) * 2_000,
            );
        }

        let alerts = wids.store.all_alert_buckets();
        assert_eq!(alerts.get(&2), Some(&ObservationSeverity::Critical));
        assert_eq!(alerts.get(&3), Some(&ObservationSeverity::Warning));
        assert_eq!(alerts.get(&4), Some(&ObservationSeverity::Critical));

        let snap = wids.snapshot(None, None, &FilterQuery::default());
        let kinds: Vec<ObservationKind> = snap.observations.iter().map(|o| o.kind).collect();
        assert!(kinds.contains(&ObservationKind::DeauthFlood));
        assert!(kinds.contains(&ObservationKind::BeaconFlood));
        assert!(kinds.contains(&ObservationKind::AuthFlood));
        assert!(kinds.contains(&ObservationKind::EvilTwinSuspect));
    }

    #[test]
    fn station_forensics_tracks_probed_ssids_clusters_randomized_macs_and_bounds_memory() {
        let mut tracker = StationForensicsTracker::new();
        let radio = SynthRadio {
            tsft_us: 1_000_000,
            freq_mhz: 2437,
            rssi_dbm: -60,
            bad_fcs: false,
            ampdu_ref: None,
            phy: SynthPhy::Legacy { rate_500kbps: 2 },
        };

        let build_probe = |mac: [u8; 6], ssid: &str, vtype_payload: u8| {
            let mut mpdu = vec![0x40, 0x00, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
            mpdu.extend_from_slice(&mac);
            mpdu.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
            mpdu.extend_from_slice(&[0x10, 0x00]);
            mpdu.push(0x00);
            mpdu.push(ssid.len() as u8);
            mpdu.extend_from_slice(ssid.as_bytes());
            mpdu.extend_from_slice(&[0x01, 0x04, 0x82, 0x84, 0x8B, 0x96]);
            mpdu.extend_from_slice(&[0x2D, 0x04, 0x2C, 0x01, 0x17, 0xFF]);
            mpdu.extend_from_slice(&[0xDD, 0x05, 0x00, 0x50, 0xF2, 0x04, vtype_payload]);
            let rt = build_radiotap_frame(radio, &mpdu);
            parse_80211_frame(&rt, 1_000_000, None).unwrap()
        };

        let mac1 = MacAddr([0x02, 0x11, 0x22, 0x33, 0x44, 0x01]);
        let mac2 = MacAddr([0x02, 0x11, 0x22, 0x33, 0x44, 0x02]);
        let f1 = build_probe(mac1.0, "HomeWiFi", 0x10);
        let f2 = build_probe(mac2.0, "Campus-5G", 0x99); // Different SSID & 0xDD trailing payload, same structural IE!
        tracker.observe_frame(&f1, 1);
        tracker.observe_frame(&f2, 2);

        let p1 = tracker.get(&mac1).expect("mac1 tracked");
        let p2 = tracker.get(&mac2).expect("mac2 tracked");
        assert!(p1.is_randomized_mac);
        assert!(p1.probed_ssids.contains("HomeWiFi"));
        assert_eq!(p1.ie_fingerprint, p2.ie_fingerprint);
        assert_eq!(tracker.peers_sharing_fingerprint(mac1), vec![mac2]);

        let clusters = tracker.fingerprint_clusters();
        assert_eq!(clusters.len(), 1);
        assert_eq!(clusters[0].randomized_count, 2);
        assert_eq!(clusters[0].shared_probed_ssids.len(), 2);

        // Enforce per-station probed SSID cap and global MAX_TRACKED_STATIONS LRU cap
        for i in 0..40 {
            let extra = build_probe(mac1.0, &format!("SSID-{i:02}"), 0x10);
            tracker.observe_frame(&extra, 10 + i as u64);
        }
        assert!(tracker.get(&mac1).unwrap().probed_ssids.len() <= 32);

        for i in 0..(MAX_TRACKED_STATIONS + 25) {
            let b = (i as u32).to_be_bytes();
            let dyn_mac = [0x02, b[0], b[1], b[2], b[3], 0x7F];
            let frame = build_probe(dyn_mac, "CapTest", 0x01);
            tracker.observe_frame(&frame, 100 + i as u64);
        }
        assert!(tracker.len() <= MAX_TRACKED_STATIONS);
    }

    #[test]
    fn what_if_simulator_reduces_11b_retry_and_beacon_airtime_without_underflow() {
        let bytes = generate_sample_pcapng_bytes();
        let mut analyzer = CaptureAnalyzer::new(FcsFilterMode::AcceptValidOnly);
        analyzer.ingest_capture_bytes(&bytes).expect("ingest");
        let snap = analyzer.snapshot(None, None, &FilterQuery::default());

        let identity = simulate_what_if(&snap.tree, &WhatIfConfig::default());
        assert_eq!(identity.total_saved_us, 0);
        assert_eq!(identity.total_simulated_us, identity.total_baseline_us);

        let sim = simulate_what_if(
            &snap.tree,
            &WhatIfConfig {
                disable_11b_rates: true,
                retry_cap_pct: Some(10.0),
                beacon_interval_multiplier: 3,
            },
        );
        assert!(sim.total_saved_us > 0);
        assert!(sim.total_simulated_us < sim.total_baseline_us);
        assert!(sim.overall_reduction_pct > 0.0 && sim.overall_reduction_pct <= 100.0);
        assert!(sim.simulated_tree.overall_retry_pct <= snap.tree.overall_retry_pct);
        for ch in &sim.channels {
            assert!(ch.simulated_airtime_us <= ch.baseline_airtime_us);
            assert!(ch.simulated_util_pct <= ch.baseline_util_pct + 0.001);
        }
        // Hierarchy & mgmt_pct invariants across every channel/AP/BSSID
        for ch in &sim.simulated_tree.channels {
            assert!(ch.mgmt_pct_of_channel <= 100.01);
            let ap_sum: u64 = ch.physical_aps.iter().map(|a| a.total_airtime_us).sum();
            assert!(ap_sum <= ch.counters.total_airtime_us);
            for ap in &ch.physical_aps {
                let b_sum: u64 = ap.bssids.iter().map(|b| b.counters.total_airtime_us).sum();
                assert_eq!(ap.total_airtime_us, b_sum);
                for b in &ap.bssids {
                    let cl_sum: u64 = b.clients.iter().map(|c| c.counters.total_airtime_us).sum();
                    assert!(cl_sum <= b.counters.total_airtime_us);
                }
            }
        }
    }

    #[test]
    fn what_if_prevents_retry_double_counting_and_filtered_savings_inflation() {
        let mut analyzer = CaptureAnalyzer::new(FcsFilterMode::AcceptValidOnly);
        let bss_2g = [0x00, 0x11, 0x22, 0x33, 0x44, 0x01];
        let sta_11b = [0x02, 0x11, 0x22, 0x33, 0x44, 0x02];
        let sta_11n = [0x02, 0x11, 0x22, 0x33, 0x44, 0x03];
        let bss_5g = [0x00, 0x11, 0x22, 0x33, 0x44, 0x09];

        let mut qos_11b = vec![0x88, 0x09, 0x00, 0x00]; // ToDS + Retry=1
        qos_11b.extend_from_slice(&bss_2g);
        qos_11b.extend_from_slice(&sta_11b);
        qos_11b.extend_from_slice(&bss_2g);
        qos_11b.extend_from_slice(&[0x10, 0x00, 0x00, 0x00]);
        qos_11b.extend_from_slice(&[0xAAu8; 1000]);

        let mut qos_11n = vec![0x88, 0x01, 0x00, 0x00]; // ToDS, Retry=0
        qos_11n.extend_from_slice(&bss_2g);
        qos_11n.extend_from_slice(&sta_11n);
        qos_11n.extend_from_slice(&bss_2g);
        qos_11n.extend_from_slice(&[0x20, 0x00, 0x00, 0x00]);
        qos_11n.extend_from_slice(&[0xBBu8; 1000]);

        let mut qos_5g = vec![0x88, 0x01, 0x00, 0x00];
        qos_5g.extend_from_slice(&bss_5g);
        qos_5g.extend_from_slice(&sta_11n);
        qos_5g.extend_from_slice(&bss_5g);
        qos_5g.extend_from_slice(&[0x30, 0x00, 0x00, 0x00]);
        qos_5g.extend_from_slice(&[0xCCu8; 1000]);

        let r_11b = SynthRadio {
            tsft_us: 1_000,
            freq_mhz: 2412,
            rssi_dbm: -50,
            bad_fcs: false,
            ampdu_ref: None,
            phy: SynthPhy::Legacy { rate_500kbps: 2 },
        };
        let r_11n = SynthRadio {
            tsft_us: 1_000,
            freq_mhz: 2412,
            rssi_dbm: -45,
            bad_fcs: false,
            ampdu_ref: None,
            phy: SynthPhy::Ht11n {
                mcs: 7,
                bw_40mhz: false,
                short_gi: true,
            },
        };
        let r_5g = SynthRadio {
            tsft_us: 1_000,
            freq_mhz: 5180,
            rssi_dbm: -45,
            bad_fcs: false,
            ampdu_ref: None,
            phy: SynthPhy::Legacy { rate_500kbps: 12 },
        };

        for i in 0..20u64 {
            analyzer.ingest_radiotap_packet(&build_radiotap_frame(r_11b, &qos_11b), i * 10_000);
            analyzer
                .ingest_radiotap_packet(&build_radiotap_frame(r_11n, &qos_11n), i * 10_000 + 1_000);
            analyzer
                .ingest_radiotap_packet(&build_radiotap_frame(r_5g, &qos_5g), i * 10_000 + 2_000);
        }

        // 1. Clean 11n traffic on Ch 1 must NEVER be wiped to 0 when 11b + retry_cap=0% run together
        let ch1_snap = analyzer.snapshot(None, None, &FilterQuery::parse("ch:1"));
        let ch1_11n_us = ch1_snap.tree.channels[0].physical_aps[0].bssids[0]
            .clients
            .iter()
            .find(|c| c.mac == MacAddr(sta_11n))
            .unwrap()
            .counters
            .total_airtime_us;
        assert!(ch1_11n_us > 0);
        let sim = simulate_what_if(
            &ch1_snap.tree,
            &WhatIfConfig {
                disable_11b_rates: true,
                retry_cap_pct: Some(0.0),
                beacon_interval_multiplier: 1,
            },
        );
        assert!(sim.total_simulated_us >= ch1_11n_us);

        // 2. Filtered tree with no active What-If config must report 0 saved_us (not excluded channels)
        let id_filtered = simulate_what_if(&ch1_snap.tree, &WhatIfConfig::default());
        assert_eq!(id_filtered.total_saved_us, 0);
        assert_eq!(
            id_filtered.total_baseline_us,
            ch1_snap.tree.channels[0].counters.total_airtime_us
        );
    }

    #[test]
    fn wids_handles_distributed_floods_long_windows_and_cloned_bssid_evil_twin() {
        let radio = SynthRadio {
            tsft_us: 0,
            freq_mhz: 2412,
            rssi_dbm: -50,
            bad_fcs: false,
            ampdu_ref: None,
            phy: SynthPhy::Legacy { rate_500kbps: 12 },
        };

        // 1. Distributed Deauth + Auth flood across 12 distinct BSSIDs in 1 second -> aggregate WIDS fires
        let mut dist = CaptureAnalyzer::new(FcsFilterMode::AcceptValidOnly);
        let sta = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
        for i in 0..12u8 {
            let bss = [0x00, 0x22, 0x33, 0x44, 0x55, i + 1];
            let mut deauth = vec![0xC0, 0x00, 0, 0];
            deauth.extend_from_slice(&sta);
            deauth.extend_from_slice(&bss);
            deauth.extend_from_slice(&bss);
            deauth.extend_from_slice(&[0x10, 0x00, 0x07, 0x00]);
            dist.ingest_radiotap_packet(
                &build_radiotap_frame(radio, &deauth),
                u64::from(i) * 1_000,
            );
        }
        for i in 0..26u8 {
            let bss = [0x00, 0x22, 0x33, 0x44, 0x66, i + 1];
            let mut auth = vec![0xB0, 0x00, 0, 0];
            auth.extend_from_slice(&bss);
            auth.extend_from_slice(&sta);
            auth.extend_from_slice(&bss);
            auth.extend_from_slice(&[0x10, 0x00, 0, 0, 1, 0, 0, 0]);
            dist.ingest_radiotap_packet(
                &build_radiotap_frame(radio, &auth),
                1_000_000 + u64::from(i) * 1_000,
            );
        }
        let dist_snap = dist.snapshot(None, None, &FilterQuery::default());
        assert!(
            dist_snap
                .observations
                .iter()
                .any(|o| o.kind == ObservationKind::DeauthFlood)
        );
        assert!(
            dist_snap
                .observations
                .iter()
                .any(|o| o.kind == ObservationKind::AuthFlood)
        );

        // 2. Cloned exact BSSID switching from WPA2-PSK to Open -> EvilTwinSuspect fires
        let mut cloned = CaptureAnalyzer::new(FcsFilterMode::AcceptValidOnly);
        let bss = [0x00, 0x99, 0x88, 0x77, 0x66, 0x55];
        let mut b_sec = vec![0x80, 0x00, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
        b_sec.extend_from_slice(&bss);
        b_sec.extend_from_slice(&bss);
        b_sec.extend_from_slice(&[0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 100, 0, 0x11, 0x04]);
        b_sec.extend_from_slice(&[0x00, 0x04, b'C', b'o', b'r', b'p']);
        b_sec.extend_from_slice(&[
            0x30, 20, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x01,
            0x00, 0x00, 0x0F, 0xAC, 0x02, 0x00, 0x00,
        ]);
        cloned.ingest_radiotap_packet(&build_radiotap_frame(radio, &b_sec), 0);

        let mut b_open = vec![0x80, 0x00, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
        b_open.extend_from_slice(&bss);
        b_open.extend_from_slice(&bss);
        b_open.extend_from_slice(&[0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 100, 0, 0x01, 0x04]);
        b_open.extend_from_slice(&[0x00, 0x04, b'C', b'o', b'r', b'p']);
        cloned.ingest_radiotap_packet(&build_radiotap_frame(radio, &b_open), 10_000);
        let cloned_snap = cloned.snapshot(None, None, &FilterQuery::default());
        assert!(
            cloned_snap
                .observations
                .iter()
                .any(|o| o.kind == ObservationKind::EvilTwinSuspect)
        );
    }

    #[test]
    fn wids_handles_sliced_flaps_channel_oscillation_laa_evil_twin_and_filtered_distributed() {
        let radio_24_ch1 = SynthRadio {
            tsft_us: 0,
            freq_mhz: 2412,
            rssi_dbm: -50,
            bad_fcs: false,
            ampdu_ref: None,
            phy: SynthPhy::Legacy { rate_500kbps: 12 },
        };
        let radio_24_ch6 = SynthRadio {
            freq_mhz: 2437,
            ..radio_24_ch1
        };

        let make_beacon = |radio: SynthRadio, bss: [u8; 6], ssid: &str, ch: u8, rsn: bool| {
            let mut mpdu = vec![0x80, 0x00, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
            mpdu.extend_from_slice(&bss);
            mpdu.extend_from_slice(&bss);
            mpdu.extend_from_slice(&[0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 100, 0]);
            mpdu.extend_from_slice(&(if rsn { 0x11u16 } else { 0x01u16 }).to_le_bytes());
            mpdu.push(0x00);
            mpdu.push(ssid.len() as u8);
            mpdu.extend_from_slice(ssid.as_bytes());
            mpdu.extend_from_slice(&[0x03, 0x01, ch]);
            if rsn {
                mpdu.extend_from_slice(&[
                    0x30, 20, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x01, 0x00, 0x00, 0x0F, 0xAC,
                    0x04, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x02, 0x00, 0x00,
                ]);
            }
            build_radiotap_frame(radio, &mpdu)
        };

        // 1. Time-sliced security flap isolation: clean at t=0..2s, flap at t=8..9s
        let mut sliced = CaptureAnalyzer::new(FcsFilterMode::AcceptValidOnly);
        let bss_flap = [0x00, 0x77, 0x66, 0x55, 0x44, 0x01];
        sliced.ingest_radiotap_packet(
            &make_beacon(radio_24_ch1, bss_flap, "Corp", 1, true),
            500_000,
        );
        sliced.ingest_radiotap_packet(
            &make_beacon(radio_24_ch1, bss_flap, "Corp", 1, true),
            1_500_000,
        );
        sliced.ingest_radiotap_packet(
            &make_beacon(radio_24_ch1, bss_flap, "Corp", 1, false),
            8_500_000,
        );

        let clean_slice = sliced.snapshot(Some(0), Some(2_000_000), &FilterQuery::default());
        assert!(
            !clean_slice
                .observations
                .iter()
                .any(|o| o.kind == ObservationKind::EvilTwinSuspect)
        );
        let full_flap = sliced.snapshot(None, None, &FilterQuery::default());
        assert!(
            full_flap
                .observations
                .iter()
                .any(|o| o.kind == ObservationKind::EvilTwinSuspect)
        );

        // 2. Cloned BSSID channel oscillation A -> B -> A triggers, whereas one-way A -> B does not
        let mut one_way = CaptureAnalyzer::new(FcsFilterMode::AcceptValidOnly);
        let bss_ch = [0x00, 0x77, 0x66, 0x55, 0x44, 0x02];
        one_way.ingest_radiotap_packet(&make_beacon(radio_24_ch1, bss_ch, "Move", 1, true), 0);
        one_way.ingest_radiotap_packet(
            &make_beacon(radio_24_ch6, bss_ch, "Move", 6, true),
            1_500_000,
        );
        let one_way_snap = one_way.snapshot(None, None, &FilterQuery::default());
        assert!(
            !one_way_snap
                .observations
                .iter()
                .any(|o| o.kind == ObservationKind::EvilTwinSuspect)
        );

        one_way.ingest_radiotap_packet(
            &make_beacon(radio_24_ch1, bss_ch, "Move", 1, true),
            2_500_000,
        );
        let osc_snap = one_way.snapshot(None, None, &FilterQuery::default());
        assert!(
            osc_snap
                .observations
                .iter()
                .any(|o| o.kind == ObservationKind::EvilTwinSuspect)
        );

        // 3. Same-security LAA rogue AP alongside burned-in AP on same ESSID + spoofed-OUI weak downgrade
        let mut essid_cases = CaptureAnalyzer::new(FcsFilterMode::AcceptValidOnly);
        essid_cases.ingest_radiotap_packet(
            &make_beacon(
                radio_24_ch1,
                [0x00, 0x11, 0x22, 0x33, 0x44, 0x10],
                "Campus",
                1,
                true,
            ),
            0,
        );
        essid_cases.ingest_radiotap_packet(
            &make_beacon(
                radio_24_ch6,
                [0x02, 0x99, 0x88, 0x77, 0x66, 0x10],
                "Campus",
                6,
                true,
            ),
            10_000,
        );
        essid_cases.ingest_radiotap_packet(
            &make_beacon(
                radio_24_ch1,
                [0x00, 0x11, 0x22, 0x33, 0x44, 0x20],
                "LabSec",
                1,
                true,
            ),
            20_000,
        );
        essid_cases.ingest_radiotap_packet(
            &make_beacon(
                radio_24_ch6,
                [0x00, 0x11, 0x22, 0x33, 0x44, 0x21],
                "LabSec",
                6,
                false,
            ),
            30_000,
        );
        let essid_snap = essid_cases.snapshot(None, None, &FilterQuery::default());
        assert!(
            essid_snap
                .observations
                .iter()
                .any(|o| o.kind == ObservationKind::EvilTwinSuspect
                    && o.ssid.as_deref() == Some("Campus"))
        );
        assert!(
            essid_snap
                .observations
                .iter()
                .any(|o| o.kind == ObservationKind::EvilTwinSuspect
                    && o.ssid.as_deref() == Some("LabSec"))
        );

        // 4. Filtered snapshot keeps distributed WIDS alerts (band:5 still shows distributed flood)
        let mut dist = CaptureAnalyzer::new(FcsFilterMode::AcceptValidOnly);
        let ch36 = SynthRadio {
            freq_mhz: 5180,
            ..radio_24_ch1
        };
        dist.ingest_radiotap_packet(
            &make_beacon(
                ch36,
                [0xAA, 0xBB, 0xCC, 0x00, 0x00, 0x01],
                "FiveG",
                36,
                true,
            ),
            0,
        );
        let sta = [0x02, 0x10, 0x20, 0x30, 0x40, 0x50];
        for i in 0..12u8 {
            let bss = [0x00, 0x22, 0x33, 0x44, 0x55, i + 1];
            let mut deauth = vec![0xC0, 0x00, 0, 0];
            deauth.extend_from_slice(&sta);
            deauth.extend_from_slice(&bss);
            deauth.extend_from_slice(&bss);
            deauth.extend_from_slice(&[0x10, 0x00, 0x07, 0x00]);
            dist.ingest_radiotap_packet(
                &build_radiotap_frame(radio_24_ch1, &deauth),
                1_000_000 + u64::from(i) * 1_000,
            );
        }
        let filtered_dist = dist.snapshot(None, None, &FilterQuery::parse("band:5"));
        assert!(
            filtered_dist
                .observations
                .iter()
                .any(|o| o.kind == ObservationKind::DeauthFlood && o.bssid.is_none())
        );
    }

    #[test]
    fn hopper_adjacent_channel_beacon_bleed_uses_ds_channel_without_false_evil_twin() {
        let mut az = CaptureAnalyzer::new(FcsFilterMode::AcceptValidOnly);
        let bssid = [0x00, 0x22, 0x33, 0x44, 0x55, 0x99];
        let make_bleed_beacon = |rx_freq: u16| {
            let mut mpdu = vec![0x80, 0x00, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
            mpdu.extend_from_slice(&bssid);
            mpdu.extend_from_slice(&bssid);
            mpdu.extend_from_slice(&[0x10, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 100, 0, 0x11, 0x00]);
            mpdu.extend_from_slice(&[0x00, 5, b'A', b'C', b'I', b'A', b'P']);
            mpdu.extend_from_slice(&[0x03, 0x01, 9]); // Authoritative DS channel = 9
            // Tag 11 (0x0B) QBSS Load: sta=2, util=128 (~50.2%), cap=31250
            mpdu.extend_from_slice(&[0x0B, 0x05, 0x02, 0x00, 128, 0x12, 0x7A]);
            build_radiotap_frame(
                SynthRadio {
                    tsft_us: 0,
                    freq_mhz: rx_freq,
                    rssi_dbm: -62,
                    bad_fcs: false,
                    ampdu_ref: None,
                    phy: SynthPhy::Legacy { rate_500kbps: 12 },
                },
                &mpdu,
            )
        };

        // Hopper sweeps CH 7 (2442) -> CH 9 (2452) -> CH 11 (2462) -> CH 7 (2442)
        for (i, freq) in [2442u16, 2452, 2462, 2442].into_iter().enumerate() {
            let pkt = make_bleed_beacon(freq);
            az.ingest_radiotap_packet(&pkt, 100_000 + (i as u64) * 300_000);
        }

        let snap = az.snapshot(None, None, &FilterQuery::default());
        assert!(
            !snap
                .observations
                .iter()
                .any(|o| o.kind == ObservationKind::EvilTwinSuspect),
            "adjacent-channel beacon bleed with constant DS=9 must not trigger Cloned-BSSID Evil Twin"
        );
        let bss_key = MacAddr(bssid);
        assert_eq!(az.catalog.get(&bss_key).map(|m| m.channel), Some(9));
        assert!(!az.qbss_store.samples.is_empty());
        assert!(az.qbss_store.samples.iter().all(|s| s.channel == 9));
    }

    #[test]
    fn station_forensics_clusters_dual_band_probes_and_attributes_assoc_response() {
        let mut tracker = StationForensicsTracker::new();
        let mut analyzer = CaptureAnalyzer::new(FcsFilterMode::AcceptValidOnly);
        let r24 = SynthRadio {
            tsft_us: 100_000,
            freq_mhz: 2412,
            rssi_dbm: -55,
            bad_fcs: false,
            ampdu_ref: None,
            phy: SynthPhy::Legacy { rate_500kbps: 12 },
        };
        let r5 = SynthRadio {
            tsft_us: 200_000,
            freq_mhz: 5180,
            ..r24
        };
        let make_probe = |radio: SynthRadio, sta: [u8; 6], extra_5g: bool| {
            let mut mpdu = vec![0x40, 0x00, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
            mpdu.extend_from_slice(&sta);
            mpdu.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
            mpdu.extend_from_slice(&[0x10, 0x00]);
            mpdu.extend_from_slice(&[0x00, 0x04, b'T', b'e', b's', b't']);
            mpdu.extend_from_slice(&[0x01, 0x04, 0x82, 0x84, 0x8B, 0x96]);
            if extra_5g {
                mpdu.extend_from_slice(&[0x2D, 0x04, 0x6E, 0x01, 0x17, 0xFF]);
            }
            let rt = build_radiotap_frame(radio, &mpdu);
            parse_80211_frame(&rt, radio.tsft_us, None).unwrap()
        };

        let m1 = MacAddr([0x02, 0x44, 0x55, 0x66, 0x77, 0x01]);
        let m2 = MacAddr([0x02, 0x44, 0x55, 0x66, 0x77, 0x02]);
        tracker.observe_frame(&make_probe(r24, m1.0, false), 1);
        tracker.observe_frame(&make_probe(r24, m2.0, false), 2);
        // Switching m2 to 5 GHz with different 5 GHz IEs must still cluster with m1 on 2.4 GHz
        tracker.observe_frame(&make_probe(r5, m2.0, true), 3);

        assert_eq!(tracker.peers_sharing_fingerprint(m1), vec![m2]);
        assert_eq!(tracker.peers_sharing_fingerprint(m2), vec![m1]);
        assert_eq!(tracker.fingerprint_clusters().len(), 1);

        // AssocResponse (AP -> STA receiver) attributes associated_bssids without needing transmitter != bssid
        let bssid = MacAddr([0xAA, 0xBB, 0xCC, 0xDD, 0x01, 0x02]);
        let client = MacAddr([0x02, 0x88, 0x99, 0xAA, 0xBB, 0x03]);
        let mut assoc_resp = vec![0x10, 0x00, 0, 0];
        assoc_resp.extend_from_slice(&client.0); // Addr1 RA = Client
        assoc_resp.extend_from_slice(&bssid.0); // Addr2 TA = AP
        assoc_resp.extend_from_slice(&bssid.0); // Addr3 BSSID = AP
        assoc_resp.extend_from_slice(&[0x20, 0x00, 0x11, 0x04, 0x00, 0x00, 0x01, 0xC0]);
        analyzer.ingest_radiotap_packet(&build_radiotap_frame(r24, &assoc_resp), 300_000);
        assert!(
            analyzer
                .station_tracker
                .get(&client)
                .is_some_and(|p| p.associated_bssids.contains(&bssid))
        );
    }

    #[test]
    fn what_if_separates_11b_mgmt_retry_from_11n_mgmt_retry_and_syncs_inactive_filtered_total() {
        let mut store = TimeSeriesStore::new(BUCKET_DURATION_US, FcsFilterMode::AcceptValidOnly);
        let mut catalog = BTreeMap::new();
        let bssid = MacAddr([0xAA, 0x11, 0x22, 0x33, 0x44, 0x55]);
        catalog.insert(bssid, BssidMetadata::from_bssid(bssid, Band::Band24Ghz, 1));

        let beacon_11b = build_radiotap_frame(
            SynthRadio {
                tsft_us: 0,
                freq_mhz: 2412,
                rssi_dbm: -50,
                bad_fcs: false,
                ampdu_ref: None,
                phy: SynthPhy::Legacy { rate_500kbps: 2 },
            },
            &{
                let mut m = vec![0x80, 0x00, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
                m.extend_from_slice(&bssid.0);
                m.extend_from_slice(&bssid.0);
                m.extend_from_slice(&[0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 100, 0, 0x01, 0x04]);
                m.extend_from_slice(&[0x00, 0x04, b'M', b'i', b'x', b'1']);
                m
            },
        );
        let mut data_11b_retry = vec![0x88, 0x0A, 0, 0]; // Retry=1
        data_11b_retry.extend_from_slice(&bssid.0);
        data_11b_retry.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        data_11b_retry.extend_from_slice(&bssid.0);
        data_11b_retry.extend_from_slice(&[0x20, 0, 0, 0]);
        data_11b_retry.extend(std::iter::repeat_n(0xAA, 100));
        let rt_11b_retry = build_radiotap_frame(
            SynthRadio {
                tsft_us: 1000,
                freq_mhz: 2412,
                rssi_dbm: -50,
                bad_fcs: false,
                ampdu_ref: None,
                phy: SynthPhy::Legacy { rate_500kbps: 2 },
            },
            &data_11b_retry,
        );

        let mut mgmt_11n_retry = vec![0xD0, 0x08, 0, 0]; // Action + Retry=1
        mgmt_11n_retry.extend_from_slice(&bssid.0);
        mgmt_11n_retry.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        mgmt_11n_retry.extend_from_slice(&bssid.0);
        mgmt_11n_retry.extend_from_slice(&[0x30, 0]);
        mgmt_11n_retry.extend(std::iter::repeat_n(0xBB, 80));
        let rt_11n_mgmt_retry = build_radiotap_frame(
            SynthRadio {
                tsft_us: 2000,
                freq_mhz: 2412,
                rssi_dbm: -50,
                bad_fcs: false,
                ampdu_ref: None,
                phy: SynthPhy::Ht11n {
                    mcs: 7,
                    bw_40mhz: false,
                    short_gi: false,
                },
            },
            &mgmt_11n_retry,
        );

        for _ in 0..5 {
            store.record(&parse_80211_frame(&beacon_11b, 0, None).unwrap());
            store.record(&parse_80211_frame(&rt_11b_retry, 1000, None).unwrap());
            store.record(&parse_80211_frame(&rt_11n_mgmt_retry, 2000, None).unwrap());
        }
        let slice = store.slice(None, None);
        let ch6_empty = NodeTree::build(
            &slice,
            &catalog,
            &FilterQuery::parse("ch:6"),
            &BTreeMap::new(),
        );
        let inactive_sim = simulate_what_if(&ch6_empty, &WhatIfConfig::default());
        assert_eq!(inactive_sim.simulated_tree.total_airtime_us, 0);
        assert_eq!(
            inactive_sim.simulated_tree.total_airtime_us,
            inactive_sim.total_simulated_us
        );

        let tree = NodeTree::build(&slice, &catalog, &FilterQuery::default(), &BTreeMap::new());
        let sim = simulate_what_if(
            &tree,
            &WhatIfConfig {
                disable_11b_rates: true,
                retry_cap_pct: Some(0.0),
                beacon_interval_multiplier: 1,
            },
        );
        let ch = &sim.simulated_tree.channels[0];
        assert!(ch.counters.mgmt_airtime_us <= ch.counters.total_airtime_us);
        assert!(ch.mgmt_pct_of_channel <= 100.0);
    }

    #[test]
    fn phase3_parses_reason_action_mbssid_decloak_roaming_tsf_skew_and_sticky_client() {
        use synth_pcap::{SynthPhy, SynthRadio, build_radiotap_frame};

        let mut analyzer = CaptureAnalyzer::new(FcsFilterMode::AcceptEverything);
        let ap1 = MacAddr([0x00, 0x40, 0x96, 0x10, 0x20, 0x00]);
        let ap2 = MacAddr([0x00, 0x40, 0x96, 0x10, 0x20, 0x10]);
        let sta = MacAddr([0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01]);

        let make_beacon = |bssid: MacAddr, freq: u16, rssi: i8, tsf: u64, bi: u16, ies: &[u8]| {
            let mut m = vec![0x80, 0x00, 0, 0];
            m.extend_from_slice(&[0xFF; 6]);
            m.extend_from_slice(&bssid.0);
            m.extend_from_slice(&bssid.0);
            m.extend_from_slice(&[0x10, 0x00]);
            m.extend_from_slice(&tsf.to_le_bytes());
            m.extend_from_slice(&bi.to_le_bytes());
            m.extend_from_slice(&0x0411u16.to_le_bytes());
            m.extend_from_slice(ies);
            build_radiotap_frame(
                SynthRadio {
                    tsft_us: tsf,
                    freq_mhz: freq,
                    rssi_dbm: rssi,
                    bad_fcs: false,
                    ampdu_ref: None,
                    phy: SynthPhy::Legacy { rate_500kbps: 12 },
                },
                &m,
            )
        };

        // 1. 6 GHz Multi-BSSID (Tag 0x47) carrying non-transmitted profile index 1
        let mut mbssid_ie = vec![0x00, 0x06];
        mbssid_ie.extend_from_slice(b"Corp6G");
        // Tag 0x47: max_bssid_ind=2 (4 BSSIDs), subelement 0 -> cap(0x53), ssid("Guest6G"), mbssid-index(0x55 -> 1)
        let mut sub_profile = vec![0x53, 0x02, 0x11, 0x04, 0x00, 0x07];
        sub_profile.extend_from_slice(b"Guest6G");
        sub_profile.extend_from_slice(&[0x55, 0x01, 0x01]);
        mbssid_ie.push(0x47);
        mbssid_ie.push((1 + 2 + sub_profile.len()) as u8);
        mbssid_ie.push(2); // MaxBSSID Indicator = 2
        mbssid_ie.push(0); // Subelement 0 (Nontransmitted BSSID Profile)
        mbssid_ie.push(sub_profile.len() as u8);
        mbssid_ie.extend_from_slice(&sub_profile);

        let b_mbssid = make_beacon(ap1, 5975, -52, 10_000_000, 100, &mbssid_ie);
        analyzer.ingest_radiotap_packet(&b_mbssid, 1_000_000);
        let virt = derive_nontransmitted_bssid(ap1, 2, 1);
        assert_eq!(virt, MacAddr([0x00, 0x40, 0x96, 0x10, 0x20, 0x01]));
        let virt_meta = analyzer
            .catalog
            .get(&virt)
            .expect("virtual MBSSID registered");
        assert_eq!(virt_meta.ssid, "Guest6G");
        assert!(virt_meta.is_nontransmitted_mbssid);
        assert_eq!(
            analyzer.catalog.get(&ap1).unwrap().beacon_interval_tu,
            Some(100)
        );

        // 2. Hidden SSID beacon followed by AssocRequest de-cloaking
        let hidden_ap = MacAddr([0x00, 0x0B, 0x86, 0x55, 0x44, 0x33]);
        let b_hidden = make_beacon(hidden_ap, 5180, -60, 5_000_000, 100, &[0x00, 0x00]);
        analyzer.ingest_radiotap_packet(&b_hidden, 1_100_000);
        assert!(analyzer.catalog.get(&hidden_ap).unwrap().is_hidden_ssid);

        let mut assoc_req = vec![0x00, 0x00, 0, 0];
        assoc_req.extend_from_slice(&hidden_ap.0);
        assoc_req.extend_from_slice(&sta.0);
        assoc_req.extend_from_slice(&hidden_ap.0);
        assoc_req.extend_from_slice(&[0x20, 0x00, 0x11, 0x04, 0x0A, 0x00]);
        assoc_req.extend_from_slice(&[0x00, 0x09]);
        assoc_req.extend_from_slice(b"SecretLab");
        let rt_assoc = build_radiotap_frame(
            SynthRadio {
                tsft_us: 1_200_000,
                freq_mhz: 5180,
                rssi_dbm: -62,
                bad_fcs: false,
                ampdu_ref: None,
                phy: SynthPhy::Legacy { rate_500kbps: 12 },
            },
            &assoc_req,
        );
        analyzer.ingest_radiotap_packet(&rt_assoc, 1_200_000);
        let decloaked = analyzer.catalog.get(&hidden_ap).unwrap();
        assert_eq!(decloaked.ssid, "SecretLab");
        assert!(decloaked.decloaked_from_hidden);

        // 3. TSF Clock Skew Evil Twin on ap1 (2 rollbacks > 500ms)
        let b_skew1 = make_beacon(ap1, 5975, -52, 2_000_000, 100, &mbssid_ie);
        let b_skew2 = make_beacon(ap1, 5975, -52, 11_000_000, 100, &mbssid_ie);
        let b_skew3 = make_beacon(ap1, 5975, -52, 1_000_000, 100, &mbssid_ie);
        analyzer.ingest_radiotap_packet(&b_skew1, 1_300_000);
        analyzer.ingest_radiotap_packet(&b_skew2, 1_400_000);
        analyzer.ingest_radiotap_packet(&b_skew3, 1_500_000);
        assert!(analyzer.catalog.get(&ap1).unwrap().tsf_skew_detected);

        // 4. Roaming via 802.11v BTM Action + Auth (11r FT) + ReassocResponse + Deauth Reason 15
        let mut act = vec![0xD0, 0x00, 0, 0];
        act.extend_from_slice(&sta.0);
        act.extend_from_slice(&hidden_ap.0);
        act.extend_from_slice(&hidden_ap.0);
        act.extend_from_slice(&[0x30, 0x00, 10, 7]); // Cat 10, Code 7 = 802.11v BTM Request
        let rt_act = build_radiotap_frame(
            SynthRadio {
                tsft_us: 1_550_000,
                freq_mhz: 5180,
                rssi_dbm: -60,
                bad_fcs: false,
                ampdu_ref: None,
                phy: SynthPhy::Legacy { rate_500kbps: 12 },
            },
            &act,
        );
        let parsed_act = analyzer.ingest_radiotap_packet(&rt_act, 1_550_000).unwrap();
        assert_eq!(parsed_act.action_category, Some(10));
        assert_eq!(parsed_act.action_code, Some(7));
        assert!(ieee80211_action_label(10, 7).contains("802.11v BTM"));

        let mut assoc_resp1 = vec![0x10, 0x00, 0, 0];
        assoc_resp1.extend_from_slice(&sta.0);
        assoc_resp1.extend_from_slice(&ap1.0);
        assoc_resp1.extend_from_slice(&ap1.0);
        assoc_resp1.extend_from_slice(&[0x40, 0x00, 0x11, 0x04, 0x00, 0x00, 0x01, 0xC0]);
        let rt_ar1 = build_radiotap_frame(
            SynthRadio {
                tsft_us: 1_600_000,
                freq_mhz: 5180,
                rssi_dbm: -60,
                bad_fcs: false,
                ampdu_ref: None,
                phy: SynthPhy::Legacy { rate_500kbps: 12 },
            },
            &assoc_resp1,
        );
        analyzer.ingest_radiotap_packet(&rt_ar1, 1_600_000);

        let mut auth_ft = vec![0xB0, 0x00, 0, 0];
        auth_ft.extend_from_slice(&ap2.0);
        auth_ft.extend_from_slice(&sta.0);
        auth_ft.extend_from_slice(&ap2.0);
        auth_ft.extend_from_slice(&[0x50, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00]); // Algo 2 = FT
        let rt_auth = build_radiotap_frame(
            SynthRadio {
                tsft_us: 1_700_000,
                freq_mhz: 5180,
                rssi_dbm: -55,
                bad_fcs: false,
                ampdu_ref: None,
                phy: SynthPhy::Legacy { rate_500kbps: 12 },
            },
            &auth_ft,
        );
        analyzer.ingest_radiotap_packet(&rt_auth, 1_700_000);

        let mut reassoc_resp2 = vec![0x30, 0x00, 0, 0];
        reassoc_resp2.extend_from_slice(&sta.0);
        reassoc_resp2.extend_from_slice(&ap2.0);
        reassoc_resp2.extend_from_slice(&ap2.0);
        reassoc_resp2.extend_from_slice(&[0x60, 0x00, 0x11, 0x04, 0x00, 0x00, 0x02, 0xC0]);
        let rt_rr2 = build_radiotap_frame(
            SynthRadio {
                tsft_us: 1_715_000,
                freq_mhz: 5180,
                rssi_dbm: -55,
                bad_fcs: false,
                ampdu_ref: None,
                phy: SynthPhy::Legacy { rate_500kbps: 12 },
            },
            &reassoc_resp2,
        );
        analyzer.ingest_radiotap_packet(&rt_rr2, 1_715_000);

        let mut deauth = vec![0xC0, 0x00, 0, 0];
        deauth.extend_from_slice(&sta.0);
        deauth.extend_from_slice(&ap2.0);
        deauth.extend_from_slice(&ap2.0);
        deauth.extend_from_slice(&[0x70, 0x00, 15, 0]); // Reason 15 = 4-Way Handshake timeout
        let rt_deauth = build_radiotap_frame(
            SynthRadio {
                tsft_us: 1_800_000,
                freq_mhz: 5180,
                rssi_dbm: -55,
                bad_fcs: false,
                ampdu_ref: None,
                phy: SynthPhy::Legacy { rate_500kbps: 12 },
            },
            &deauth,
        );
        let parsed_deauth = analyzer
            .ingest_radiotap_packet(&rt_deauth, 1_800_000)
            .unwrap();
        assert_eq!(parsed_deauth.reason_code, Some(15));

        let sta_events = analyzer.roaming_tracker.events_for_station(sta);
        assert!(sta_events.iter().any(|e| {
            e.mechanism == RoamMechanism::FastTransition11r
                && e.from_bssid == Some(ap1)
                && e.to_bssid == Some(ap2)
                && e.latency_ms.is_some_and(|ms| (ms - 15.0).abs() < 0.5)
        }));
        assert!(sta_events.iter().any(|e| {
            e.mechanism == RoamMechanism::Deauthenticated && e.reason_code == Some(15)
        }));

        // 5. Sticky Client detection (weak STA on ap2 while stronger ap1 exists on same ESSID)
        let mut same_ssid_ie = vec![0x00, 0x06];
        same_ssid_ie.extend_from_slice(b"Corp6G");
        let b_ap2 = make_beacon(ap2, 5975, -80, 9_000_000, 100, &same_ssid_ie);
        analyzer.ingest_radiotap_packet(&b_ap2, 1_900_000);
        for i in 0..35u64 {
            let mut d = vec![0x88, if i % 3 == 0 { 0x09 } else { 0x01 }, 0, 0];
            d.extend_from_slice(&ap2.0);
            d.extend_from_slice(&sta.0);
            d.extend_from_slice(&ap2.0);
            d.extend_from_slice(&[((i << 4) as u8), ((i >> 4) as u8), 0, 0]);
            d.extend_from_slice(&[0xCC; 64]);
            let pkt = build_radiotap_frame(
                SynthRadio {
                    tsft_us: 2_000_000 + i * 1_000,
                    freq_mhz: 5975,
                    rssi_dbm: -82,
                    bad_fcs: false,
                    ampdu_ref: None,
                    phy: SynthPhy::Legacy { rate_500kbps: 12 },
                },
                &d,
            );
            analyzer.ingest_radiotap_packet(&pkt, 2_000_000 + i * 1_000);
        }

        let snap = analyzer.snapshot(None, None, &FilterQuery::default());
        assert!(
            snap.observations
                .iter()
                .any(|o| o.kind == ObservationKind::TsfEvilTwin),
            "expected TsfEvilTwin observation"
        );
        assert!(
            snap.observations
                .iter()
                .any(|o| o.kind == ObservationKind::StickyClient),
            "expected StickyClient observation"
        );
    }
}
