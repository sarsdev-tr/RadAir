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
pub mod output;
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

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read};

/// Maximum PCAPNG `InterfaceDescriptionBlock` entries accepted in a single section.
pub const MAX_PCAPNG_INTERFACES: usize = 256;

use pcap_file::DataLink;
use pcap_file::pcap::PcapReader;
pub use pcap_file::pcapng::blocks::interface_description::InterfaceDescriptionBlock;
use pcap_file::pcapng::blocks::interface_description::InterfaceDescriptionOption;
pub use pcap_file::pcapng::blocks::section_header::SectionHeaderBlock;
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
    bootstrap_what_if_interval_for_tree, simulate_what_if, validate_what_if_before_after,
};
pub use wifi_oui;

/// Updates a bounded `(seq_index, map)` LRU index, returning any evicted key.
pub(crate) fn touch_lru_map<K: Ord + Copy, V>(
    map: &mut BTreeMap<K, V>,
    seq_index: &mut BTreeSet<(u64, K)>,
    max_entries: usize,
    key: K,
    old_seq: Option<u64>,
    new_seq: u64,
) -> Option<K> {
    let mut evicted = None;
    if let Some(prev) = old_seq {
        seq_index.remove(&(prev, key));
    } else if map.len() >= max_entries
        && let Some((_, lru_key)) = seq_index.pop_first()
    {
        map.remove(&lru_key);
        evicted = Some(lru_key);
    }
    seq_index.insert((new_seq, key));
    evicted
}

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
    pub oui_db: wifi_oui::OuiDatabase,
    pub parse_errors: u64,
    prev_ampdu_ref: Option<u32>,
    prev_ampdu_ref_by_ch: BTreeMap<(Band, u8), u32>,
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
            oui_db: wifi_oui::OuiDatabase::embedded().clone(),
            parse_errors: 0,
            prev_ampdu_ref: None,
            prev_ampdu_ref_by_ch: BTreeMap::new(),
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
        self.prev_ampdu_ref_by_ch.clear();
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

    fn push_dwell_segment(&mut self, seg: ChannelDwellSegment) {
        if self.dwell_segments.len() >= loss::MAX_DWELL_SEGMENTS {
            let drop_n = (self.dwell_segments.len() + 1 - loss::MAX_DWELL_SEGMENTS)
                .max(1_024)
                .min(self.dwell_segments.len());
            self.dwell_segments.drain(..drop_n);
        }
        self.dwell_segments.push(seg);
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
            self.push_dwell_segment(prev);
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
            self.push_dwell_segment(prev);
        }
    }

    fn touch_catalog_lru(&mut self, bssid: MacAddr) {
        let old_seq = self.catalog_last_seen_seq.insert(bssid, self.ingest_seq);
        if let Some(evicted) = touch_lru_map(
            &mut self.catalog,
            &mut self.catalog_seq_index,
            MAX_TRACKED_BSSIDS,
            bssid,
            old_seq,
            self.ingest_seq,
        ) {
            self.catalog_last_seen_seq.remove(&evicted);
        }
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
        MeasurementQualitySummary::build_for_slice(
            &self.loss_tracker,
            slice,
            &all_dwells,
            non_empty_buckets,
            clip_dwell_to_slice,
        )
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

    /// Replaces the OUI registry (e.g. after loading a user TSV override) and refreshes cached AP vendors.
    pub fn set_oui_database(&mut self, oui_db: wifi_oui::OuiDatabase) {
        self.oui_db = oui_db;
        for (bssid, meta) in &mut self.catalog {
            if let Some(entry) = self.oui_db.lookup_mac(bssid.0) {
                meta.vendor_short.clear();
                meta.vendor_short.push_str(entry.short_name);
            }
        }
    }

    /// Inspects a parsed Data frame for unencrypted or PTK-protected EAPOL-Key handshake messages.
    pub fn observe_eapol_from_raw_frame(&mut self, raw: &[u8], frame: &ParsedFrame) {
        if frame.kind != FrameKind::Data || frame.bad_fcs {
            return;
        }
        let mpdu_with_fcs = raw.get(frame.radiotap.header_len..).unwrap_or(&[]);
        let mpdu_raw = if frame.has_fcs_at_end && mpdu_with_fcs.len() >= 14 {
            &mpdu_with_fcs[..mpdu_with_fcs.len() - 4]
        } else {
            mpdu_with_fcs
        };
        let mpdu = crate::ieee80211::strip_mpdu_datapad(mpdu_raw, frame.radiotap.has_datapad);
        if !frame.protected {
            self.wpa_decryptor
                .observe_mpdu(&mpdu, frame.bssid, frame.station_mac);
        } else if self.wpa_decryptor.active_key_count() > 0
            && mpdu.len() <= 1024
            && !frame.receiver.is_some_and(|r| r.is_multicast())
            && let (Some(bss), Some(sta)) = (frame.bssid, frame.station_mac)
            && let Some(pt) = self.wpa_decryptor.try_decrypt_mpdu_exact(&mpdu, bss, sta)
            && pt.len() >= 8 + 99
            && pt[..8] == [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8E]
        {
            self.wpa_decryptor
                .observe_eapol_bytes(&pt[8..], frame.bssid, frame.station_mac);
        }
    }

    /// Ingests one raw packet bearing a Radiotap header.
    pub fn ingest_radiotap_packet(&mut self, raw: &[u8], ts_us: u64) -> Option<ParsedFrame> {
        let Ok(rt) = parse_radiotap(raw) else {
            self.parse_errors += 1;
            self.loss_tracker.parse_errors += 1;
            return None;
        };
        let ch = rt.band_and_channel();
        let prev_ampdu = if ch.1 > 0 {
            self.prev_ampdu_ref_by_ch.get(&ch).copied()
        } else {
            self.prev_ampdu_ref
        };
        let Ok(mut frame) =
            crate::ieee80211::parse_80211_frame_with_radiotap(raw, rt, ts_us, prev_ampdu)
        else {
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
            self.observe_eapol_from_raw_frame(raw, &frame);
            self.prev_ampdu_ref = frame.ampdu_ref;
            if frame.channel > 0 {
                if let Some(aref) = frame.ampdu_ref {
                    self.prev_ampdu_ref_by_ch
                        .insert((frame.band, frame.channel), aref);
                } else {
                    self.prev_ampdu_ref_by_ch
                        .remove(&(frame.band, frame.channel));
                }
            }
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
                    if let Some(entry) = self.oui_db.lookup_mac(bssid.0) {
                        meta.vendor_short.clear();
                        meta.vendor_short.push_str(entry.short_name);
                    }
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
                            let mut m = BssidMetadata::from_bssid(virt_bssid, frame.band, adv_ch);
                            if let Some(o) = self.oui_db.lookup_mac(virt_bssid.0) {
                                m.vendor_short.clear();
                                m.vendor_short.push_str(o.short_name);
                            }
                            m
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
        let slice = self
            .store
            .slice_with_policy(start_rel_us, end_rel_us, &self.policy);
        // Evaluate global unfiltered observations for accurate warning badges & channel context
        let mut full_tree = NodeTree::build_with_wids_and_oui(
            &slice,
            &self.catalog,
            &FilterQuery::default(),
            &BTreeMap::new(),
            &BTreeSet::new(),
            &self.oui_db,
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
            let filtered_tree = NodeTree::build_with_wids_and_oui(
                &slice,
                &self.catalog,
                filter,
                &warn_map,
                &wids_bssids,
                &self.oui_db,
            );
            let filtered_obs = ObservationEngine::filter_for_tree(all_observations, &filtered_tree);
            (filtered_tree, filtered_obs)
        };
        let quality = self
            .measurement_quality_for_slice(&slice, start_rel_us.is_some() || end_rel_us.is_some());
        AnalysisSnapshot {
            slice,
            tree,
            observations,
            warning_bssids: warn_map.into_keys().collect(),
            wids_bssids,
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

// Normalization may replace the link header, but cannot recover missing packet bytes.
fn normalized_original_len(frame: &[u8], captured: usize, original: u32) -> u32 {
    let missing = (original as usize).saturating_sub(captured);
    frame.len().saturating_add(missing).min(u32::MAX as usize) as u32
}

/// Visitor callbacks and early-stop controls for [`visit_capture_reader_controlled`].
pub trait CaptureVisitor {
    fn on_shb(&mut self, _shb: &SectionHeaderBlock<'_>) {}
    fn on_idb(&mut self, _idb: &InterfaceDescriptionBlock<'_>) {}
    fn on_frame(&mut self, ts_us: u64, data: &[u8]) -> std::ops::ControlFlow<()>;
    fn on_frame_with_len(
        &mut self,
        ts_us: u64,
        data: &[u8],
        _original_len: u32,
    ) -> std::ops::ControlFlow<()> {
        self.on_frame(ts_us, data)
    }
    fn should_stop(&self) -> bool {
        false
    }
}

/// Returns `true` if `link` is natively supported (`IEEE802_11_RADIOTAP`) or normalizable
/// to Radiotap (`IEEE802_11` raw 802.11, `PPI` Per-Packet Information wrapping 802.11).
pub fn is_supported_80211_datalink(link: DataLink) -> bool {
    matches!(
        link,
        DataLink::IEEE802_11_RADIOTAP | DataLink::IEEE802_11 | DataLink::PPI
    )
}

/// Normalizes a captured frame from `link` into an IEEE 802.11 Radiotap byte slice.
///
/// - `DataLink::IEEE802_11_RADIOTAP` is returned zero-copy (`Cow::Borrowed`).
/// - `DataLink::IEEE802_11` (DLT 105) is prefixed with a minimal 8-byte Radiotap header.
/// - `DataLink::PPI` (DLT 192, inner `pph_dlt == 105`) translates any `802.11-Common` (`0x0002`)
///   channel frequency, flags, data rate, and dBm signal into a Radiotap header.
pub fn normalize_frame_to_radiotap<'a>(link: DataLink, data: &'a [u8]) -> Option<Cow<'a, [u8]>> {
    match link {
        DataLink::IEEE802_11_RADIOTAP => Some(Cow::Borrowed(data)),
        DataLink::IEEE802_11 => {
            if data.len() < 10 {
                return None;
            }
            let mut out = Vec::with_capacity(8 + data.len());
            out.extend_from_slice(&[0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00]);
            out.extend_from_slice(data);
            Some(Cow::Owned(out))
        }
        DataLink::PPI => {
            if data.len() < 8 {
                return None;
            }
            let pph_len = usize::from(u16::from_le_bytes([data[2], data[3]]));
            let pph_dlt = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
            if pph_len < 8 || pph_len > data.len() || pph_dlt != 105 {
                return None;
            }
            let payload = &data[pph_len..];
            if payload.len() < 10 {
                return None;
            }

            let mut ppi_flags: u16 = 0;
            let mut rate_500kbps: u16 = 0;
            let mut chan_freq: u16 = 0;
            let mut chan_flags: u16 = 0;
            let mut ant_sig: Option<i8> = None;

            let mut pos = 8usize;
            while pos + 4 <= pph_len {
                let pfh_type = u16::from_le_bytes([data[pos], data[pos + 1]]);
                let pfh_len = usize::from(u16::from_le_bytes([data[pos + 2], data[pos + 3]]));
                let body_start = pos + 4;
                let Some(body_end) = body_start.checked_add(pfh_len) else {
                    break;
                };
                if body_end > pph_len {
                    break;
                }
                if pfh_type == 2 && pfh_len >= 20 {
                    let body = &data[body_start..body_end];
                    ppi_flags = u16::from_le_bytes([body[8], body[9]]);
                    rate_500kbps = u16::from_le_bytes([body[10], body[11]]);
                    chan_freq = u16::from_le_bytes([body[12], body[13]]);
                    chan_flags = u16::from_le_bytes([body[14], body[15]]);
                    let sig = body[18] as i8;
                    if sig != -128 {
                        ant_sig = Some(sig);
                    }
                    break;
                }
                pos = body_end;
            }

            let mut out = Vec::with_capacity(16 + payload.len());
            out.extend_from_slice(&[0u8; 8]);
            let mut present: u32 = 0;

            let mut rt_flags = 0u8;
            if (ppi_flags & 0x0001) != 0 {
                rt_flags |= 0x10; // FCS at end
            }
            if (ppi_flags & 0x0004) != 0 {
                rt_flags |= 0x40; // Bad FCS
            }
            if rt_flags != 0 {
                present |= 1 << 1;
                out.push(rt_flags);
            }
            if (1..=255).contains(&rate_500kbps) {
                present |= 1 << 2;
                out.push(rate_500kbps as u8);
            }
            if chan_freq > 0 {
                present |= 1 << 3;
                if !out.len().is_multiple_of(2) {
                    out.push(0);
                }
                out.extend_from_slice(&chan_freq.to_le_bytes());
                out.extend_from_slice(&chan_flags.to_le_bytes());
            }
            if let Some(sig) = ant_sig {
                present |= 1 << 5;
                out.push(sig as u8);
            }

            let it_len = u16::try_from(out.len()).ok()?;
            out[2..4].copy_from_slice(&it_len.to_le_bytes());
            out[4..8].copy_from_slice(&present.to_le_bytes());
            out.extend_from_slice(payload);
            Some(Cow::Owned(out))
        }
        _ => None,
    }
}

const MAX_PCAPNG_SHB_BYTES: u32 = 65_536;
const MAX_PCAPNG_IDB_BYTES: u32 = 65_536;
const MAX_PCAPNG_SECTION_IDB_BYTES: u64 = 512 * 1024;
const MAX_PCAPNG_BLOCK_BYTES: u32 = 8_000_000;

/// Streaming PCAPNG block-header validator enforcing per-block and per-section IDB limits before
/// `pcap-file` allocates and retains cloned interface descriptions.
struct PcapNgBlockGuard<R> {
    inner: R,
    le: bool,
    hdr: [u8; 12],
    hdr_fill: usize,
    hdr_need: usize,
    hdr_emit: usize,
    body_rem: usize,
    section_idb_bytes: u64,
}

impl<R> PcapNgBlockGuard<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            le: true,
            hdr: [0u8; 12],
            hdr_fill: 0,
            hdr_need: 8,
            hdr_emit: 0,
            body_rem: 0,
            section_idb_bytes: 0,
        }
    }
}

impl<R: Read> Read for PcapNgBlockGuard<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.hdr_emit < self.hdr_fill {
            let avail = self.hdr_fill - self.hdr_emit;
            let take = avail.min(buf.len());
            buf[..take].copy_from_slice(&self.hdr[self.hdr_emit..self.hdr_emit + take]);
            self.hdr_emit += take;
            if self.hdr_emit == self.hdr_fill {
                self.hdr_fill = 0;
                self.hdr_emit = 0;
                self.hdr_need = 8;
            }
            return Ok(take);
        }
        if self.body_rem > 0 {
            let cap = buf.len().min(self.body_rem);
            let n = self.inner.read(&mut buf[..cap])?;
            self.body_rem -= n;
            return Ok(n);
        }

        while self.hdr_fill < self.hdr_need {
            let n = self
                .inner
                .read(&mut self.hdr[self.hdr_fill..self.hdr_need])?;
            if n == 0 {
                if self.hdr_fill == 0 {
                    return Ok(0);
                }
                let take = self.hdr_fill.min(buf.len());
                buf[..take].copy_from_slice(&self.hdr[..take]);
                self.hdr_emit = take;
                if self.hdr_emit == self.hdr_fill {
                    self.hdr_fill = 0;
                    self.hdr_emit = 0;
                    self.hdr_need = 8;
                }
                return Ok(take);
            }
            self.hdr_fill += n;
            if self.hdr_fill == 8 && self.hdr[0..4] == [0x0A, 0x0D, 0x0D, 0x0A] {
                self.hdr_need = 12;
            }
        }

        let is_shb = self.hdr[0..4] == [0x0A, 0x0D, 0x0D, 0x0A];
        if is_shb {
            match self.hdr[8..12] {
                [0x4D, 0x3C, 0x2B, 0x1A] => self.le = true,
                [0x1A, 0x2B, 0x3C, 0x4D] => self.le = false,
                _ => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "Invalid PCAPNG section byte-order magic.",
                    ));
                }
            }
        }
        let u32_from = if self.le {
            u32::from_le_bytes
        } else {
            u32::from_be_bytes
        };
        let block_type = u32_from([self.hdr[0], self.hdr[1], self.hdr[2], self.hdr[3]]);
        let block_len = u32_from([self.hdr[4], self.hdr[5], self.hdr[6], self.hdr[7]]);
        if block_len < 12 || !block_len.is_multiple_of(4) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Invalid PCAPNG block length.",
            ));
        }
        if is_shb {
            if !(28..=MAX_PCAPNG_SHB_BYTES).contains(&block_len) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("PCAPNG SHB block length out of bounds ({block_len} bytes)."),
                ));
            }
            self.section_idb_bytes = 0;
        } else if block_type == 0x0000_0001 {
            if block_len > MAX_PCAPNG_IDB_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "PCAPNG IDB block exceeds max size ({block_len} > {MAX_PCAPNG_IDB_BYTES} bytes)."
                    ),
                ));
            }
            let next = self.section_idb_bytes.saturating_add(u64::from(block_len));
            if next > MAX_PCAPNG_SECTION_IDB_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "PCAPNG cumulative IDB bytes exceed limit ({next} > {MAX_PCAPNG_SECTION_IDB_BYTES})."
                    ),
                ));
            }
            self.section_idb_bytes = next;
        } else if block_len > MAX_PCAPNG_BLOCK_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "PCAPNG block exceeds maximum size ({block_len} > {MAX_PCAPNG_BLOCK_BYTES} bytes)."
                ),
            ));
        }

        self.body_rem = (block_len as usize) - self.hdr_fill;
        let take = self.hdr_fill.min(buf.len());
        buf[..take].copy_from_slice(&self.hdr[..take]);
        self.hdr_emit = take;
        if self.hdr_emit == self.hdr_fill {
            self.hdr_fill = 0;
            self.hdr_emit = 0;
            self.hdr_need = 8;
        }
        Ok(take)
    }
}

fn format_pcap_err(err: pcap_file::PcapError) -> String {
    match err {
        pcap_file::PcapError::IoError(io) => io.to_string(),
        other => other.to_string(),
    }
}

/// Streams 802.11 frames from a `.pcap` or `.pcapng` reader (Radiotap, raw 802.11, or PPI,
/// normalized to Radiotap) with stop control and optional SHB/IDB metadata callbacks.
pub fn visit_capture_reader_controlled<R: Read>(
    mut raw_reader: R,
    visitor: &mut impl CaptureVisitor,
) -> Result<(usize, bool), CoreError> {
    let mut peek = [0u8; 4];
    if let Err(e) = raw_reader.read_exact(&mut peek) {
        if visitor.should_stop() {
            return Ok((0, true));
        }
        return Err(if e.kind() == std::io::ErrorKind::UnexpectedEof {
            CoreError::CaptureFormat("Capture stream is too short (< 4 bytes).".into())
        } else {
            CoreError::Io(e)
        });
    }
    let chained = Cursor::new(peek).chain(raw_reader);

    // Detect PCAPNG Section Header Block magic (0x0A0D0D0A) vs classic PCAP.
    if peek == [0x0A, 0x0D, 0x0D, 0x0A] {
        let mut reader = match PcapNgReader::new(PcapNgBlockGuard::new(chained)) {
            Ok(r) => r,
            Err(_) if visitor.should_stop() => return Ok((0, true)),
            Err(e) => return Err(CoreError::CaptureFormat(format_pcap_err(e))),
        };
        visitor.on_shb(reader.section());
        let mut interfaces: Vec<PcapNgIfaceMeta> = Vec::new();
        let mut first_snaplen = 0;
        let mut count = 0usize;
        let mut saw_supported_iface = false;
        let mut first_unsupported_link: Option<DataLink> = None;
        while !visitor.should_stop() {
            let Some(block_res) = reader.next_block() else {
                if count == 0
                    && !saw_supported_iface
                    && let Some(bad) = first_unsupported_link
                {
                    return Err(CoreError::UnsupportedDatalink(bad));
                }
                return Ok((count, false));
            };
            let block = match block_res {
                Ok(b) => b,
                Err(_) if visitor.should_stop() => return Ok((count, true)),
                Err(e) => return Err(CoreError::CaptureFormat(format_pcap_err(e))),
            };
            match block {
                Block::SectionHeader(shb) => {
                    visitor.on_shb(&shb);
                    interfaces.clear();
                    first_snaplen = 0;
                }
                Block::InterfaceDescription(idb) => {
                    if interfaces.len() >= MAX_PCAPNG_INTERFACES {
                        return Err(CoreError::CaptureFormat(format!(
                            "PCAPNG exceeds maximum supported interfaces ({MAX_PCAPNG_INTERFACES})."
                        )));
                    }
                    if interfaces.is_empty() {
                        first_snaplen = idb.snaplen;
                    }
                    visitor.on_idb(&idb);
                    if is_supported_80211_datalink(idb.linktype) {
                        saw_supported_iface = true;
                    } else {
                        first_unsupported_link.get_or_insert(idb.linktype);
                    }
                    interfaces.push(PcapNgIfaceMeta::from_idb(&idb));
                }
                Block::EnhancedPacket(epb) => {
                    let iface = if interfaces.is_empty() {
                        saw_supported_iface = true;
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
                    if !is_supported_80211_datalink(iface.linktype) {
                        first_unsupported_link.get_or_insert(iface.linktype);
                        continue;
                    }
                    let Some(frame) = normalize_frame_to_radiotap(iface.linktype, &epb.data) else {
                        continue;
                    };
                    let raw_ticks = epb.timestamp.as_nanos().min(u128::from(u64::MAX)) as u64;
                    let ts_us = iface.epb_ts_us(raw_ticks);
                    count += 1;
                    if visitor
                        .on_frame_with_len(
                            ts_us,
                            &frame,
                            normalized_original_len(&frame, epb.data.len(), epb.original_len),
                        )
                        .is_break()
                    {
                        return Ok((count, true));
                    }
                }
                Block::SimplePacket(spb) => {
                    let link = interfaces
                        .first()
                        .map(|m| m.linktype)
                        .unwrap_or(DataLink::IEEE802_11_RADIOTAP);
                    if !is_supported_80211_datalink(link) {
                        first_unsupported_link.get_or_insert(link);
                        continue;
                    }
                    let captured = if first_snaplen == 0 {
                        spb.original_len
                    } else {
                        spb.original_len.min(first_snaplen)
                    };
                    let data = &spb.data[..spb.data.len().min(captured as usize)];
                    let Some(frame) = normalize_frame_to_radiotap(link, data) else {
                        continue;
                    };
                    count += 1;
                    if visitor
                        .on_frame_with_len(
                            0,
                            &frame,
                            normalized_original_len(&frame, data.len(), spb.original_len),
                        )
                        .is_break()
                    {
                        return Ok((count, true));
                    }
                }
                _ => {}
            }
        }
        Ok((count, true))
    } else {
        let mut reader = match PcapReader::new(chained) {
            Ok(r) => r,
            Err(_) if visitor.should_stop() => return Ok((0, true)),
            Err(e) => return Err(CoreError::CaptureFormat(e.to_string())),
        };
        let link = reader.header().datalink;
        if !is_supported_80211_datalink(link) {
            return Err(CoreError::UnsupportedDatalink(link));
        }
        let mut count = 0usize;
        while !visitor.should_stop() {
            let Some(pkt_res) = reader.next_packet() else {
                return Ok((count, false));
            };
            let pkt = match pkt_res {
                Ok(p) => p,
                Err(_) if visitor.should_stop() => return Ok((count, true)),
                Err(e) => return Err(CoreError::CaptureFormat(e.to_string())),
            };
            let Some(frame) = normalize_frame_to_radiotap(link, &pkt.data) else {
                continue;
            };
            let ts_us = pkt.timestamp.as_micros().min((u64::MAX / 2) as u128) as u64;
            count += 1;
            if visitor
                .on_frame_with_len(
                    ts_us,
                    &frame,
                    normalized_original_len(&frame, pkt.data.len(), pkt.orig_len),
                )
                .is_break()
            {
                return Ok((count, true));
            }
        }
        Ok((count, true))
    }
}

/// Streams every 802.11 frame (Radiotap DLT 127, raw 802.11 DLT 105, or PPI DLT 192, normalized
/// to Radiotap) from a `.pcap` or `.pcapng` reader, enforcing [`MAX_PCAPNG_INTERFACES`].
pub fn visit_capture_reader<R: Read>(
    raw_reader: R,
    mut on_frame: impl FnMut(u64, &[u8]),
) -> Result<usize, CoreError> {
    visit_capture_reader_with_len(raw_reader, |ts, data, _| on_frame(ts, data))
}

fn visit_capture_reader_with_len<R: Read>(
    raw_reader: R,
    mut on_frame: impl FnMut(u64, &[u8], u32),
) -> Result<usize, CoreError> {
    try_visit_capture_reader_with_len(raw_reader, |ts, data, len| {
        on_frame(ts, data, len);
        Ok(())
    })
}

fn try_visit_capture_reader_with_len<R: Read>(
    raw_reader: R,
    mut on_frame: impl FnMut(u64, &[u8], u32) -> Result<(), CoreError>,
) -> Result<usize, CoreError> {
    struct FnVisitor<F>(F, Option<CoreError>);
    impl<F: FnMut(u64, &[u8], u32) -> Result<(), CoreError>> CaptureVisitor for FnVisitor<F> {
        fn on_frame(&mut self, ts_us: u64, data: &[u8]) -> std::ops::ControlFlow<()> {
            self.on_frame_with_len(ts_us, data, data.len() as u32)
        }
        fn on_frame_with_len(
            &mut self,
            ts_us: u64,
            data: &[u8],
            original_len: u32,
        ) -> std::ops::ControlFlow<()> {
            match (self.0)(ts_us, data, original_len) {
                Ok(()) => std::ops::ControlFlow::Continue(()),
                Err(error) => {
                    self.1 = Some(error);
                    std::ops::ControlFlow::Break(())
                }
            }
        }
    }
    let mut visitor = FnVisitor(&mut on_frame, None);
    let (count, _) = visit_capture_reader_controlled(raw_reader, &mut visitor)?;
    visitor.1.map_or(Ok(count), Err)
}

fn visit_capture_frames(
    bytes: &[u8],
    on_frame: impl FnMut(u64, &[u8]),
) -> Result<usize, CoreError> {
    visit_capture_reader(Cursor::new(bytes), on_frame)
}

/// Immutable UI-ready analysis snapshot derived from a time slice and filter.
#[derive(Debug, Clone)]
pub struct AnalysisSnapshot {
    pub slice: TimeSliceSummary,
    pub tree: NodeTree,
    pub observations: Vec<Observation>,
    pub warning_bssids: BTreeSet<MacAddr>,
    pub wids_bssids: BTreeSet<MacAddr>,
    pub quality: MeasurementQualitySummary,
}

#[cfg(test)]
mod fuzz_smoke_tests;
#[cfg(test)]
mod tests;

#[cfg(test)]
mod guard_tests {
    use super::*;

    fn push_le_block(buf: &mut Vec<u8>, btype: u32, body: &[u8]) {
        let pad = (4 - (body.len() % 4)) % 4;
        let total = (12 + body.len() + pad) as u32;
        buf.extend_from_slice(&btype.to_le_bytes());
        buf.extend_from_slice(&total.to_le_bytes());
        buf.extend_from_slice(body);
        buf.resize(buf.len() + pad, 0);
        buf.extend_from_slice(&total.to_le_bytes());
    }

    fn shb_bytes() -> Vec<u8> {
        let mut out = Vec::new();
        let mut body = Vec::new();
        body.extend_from_slice(&0x1A2B_3C4Du32.to_le_bytes());
        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&(-1i64).to_le_bytes());
        push_le_block(&mut out, 0x0A0D_0D0A, &body);
        out
    }

    #[test]
    fn rejects_oversized_and_cumulative_idb_blocks_before_cloning() {
        // 1. Single oversized IDB (> 65_536 bytes) rejected immediately without allocating 8 MB.
        let mut single = shb_bytes();
        let mut big_idb_body = vec![0u8; 8];
        big_idb_body[0..2].copy_from_slice(&127u16.to_le_bytes());
        big_idb_body.resize(70_000, 0xAA);
        push_le_block(&mut single, 0x0000_0001, &big_idb_body);
        let err = visit_capture_frames(&single, |_, _| {}).expect_err("oversized IDB must fail");
        assert!(err.to_string().contains("IDB"));

        // 2. Multiple valid 32 KiB IDBs exceeding 512 KiB per section rejected before 256-IDB limit.
        let mut multi = shb_bytes();
        let mut med_idb_body = vec![0u8; 8];
        med_idb_body[0..2].copy_from_slice(&127u16.to_le_bytes());
        // Valid PCAPNG option TLV (opt_code=1 if_name, opt_len=31984) + endofopt (0,0)
        med_idb_body.extend_from_slice(&1u16.to_le_bytes());
        med_idb_body.extend_from_slice(&31_984u16.to_le_bytes());
        med_idb_body.resize(8 + 4 + 31_984, b'x');
        med_idb_body.extend_from_slice(&[0u8; 4]);
        for _ in 0..18 {
            push_le_block(&mut multi, 0x0000_0001, &med_idb_body);
        }
        let err =
            visit_capture_frames(&multi, |_, _| {}).expect_err("cumulative IDB limit must fail");
        assert!(err.to_string().contains("cumulative IDB"), "got: {err}");
    }
}
