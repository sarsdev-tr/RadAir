// SPDX-License-Identifier: GPL-3.0-or-later
//! Filter matching for packets, 0xDD Vendor-IE streams, anomalies, and station IE clusters.

use std::collections::BTreeSet;

use wifi_core::{
    Band, FcsFilterMode, FilterQuery, MacAddr, VendorIeTimelineRecord, filter::FilterPredicate,
    parse_80211_frame,
};

use super::{PacketFilterMeta, RadAirState};

impl RadAirState {
    /// Returns `0xDD` Vendor-IE records matching the active Filter DSL query.
    pub fn matching_vendor_ie_records(&self) -> Vec<&VendorIeTimelineRecord> {
        let query = FilterQuery::parse(&self.filter_text);
        let time_sliced = self.time_range_start_us.is_some() || self.time_range_end_us.is_some();
        if query.is_empty() && !time_sliced {
            return self.analyzer.vendor_tracker.records().collect();
        }
        let allowed_bssids: BTreeSet<MacAddr> = self
            .snapshot
            .tree
            .all_bssids()
            .into_iter()
            .map(|b| b.meta.bssid)
            .collect();

        self.analyzer
            .vendor_tracker
            .records()
            .filter(|rec| {
                if time_sliced && !self.snapshot.slice.by_bssid.contains_key(&rec.key.bssid) {
                    return false;
                }
                if query.is_empty() {
                    return true;
                }
                let oui_colon = format!(
                    "{:02x}:{:02x}:{:02x}",
                    rec.key.oui[0], rec.key.oui[1], rec.key.oui[2]
                );
                let oui_compact = format!(
                    "{:02x}{:02x}{:02x}",
                    rec.key.oui[0], rec.key.oui[1], rec.key.oui[2]
                );
                let bssid_str = rec.key.bssid.to_string().to_ascii_lowercase();
                let vendor_lower = rec.vendor_name.to_ascii_lowercase();
                let sig_lower = rec
                    .signature_name
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let ap_vendor_lower = self
                    .analyzer
                    .catalog
                    .get(&rec.key.bssid)
                    .map(|m| m.vendor_short.to_ascii_lowercase())
                    .unwrap_or_default();

                query.eval_with(|pred| match pred {
                    FilterPredicate::HasVendorOui(oui) => rec.key.oui == *oui,
                    FilterPredicate::VendorContains(q) => {
                        vendor_lower.contains(q) || ap_vendor_lower.contains(q)
                    }
                    FilterPredicate::BssidContains(q) => bssid_str.contains(q),
                    FilterPredicate::FreeText(q) => {
                        vendor_lower.contains(q)
                            || oui_colon.contains(q)
                            || oui_compact.contains(q)
                            || bssid_str.contains(q)
                            || sig_lower.contains(q)
                            || allowed_bssids.contains(&rec.key.bssid)
                    }
                    _ => allowed_bssids.contains(&rec.key.bssid),
                })
            })
            .collect()
    }

    /// Returns lightweight cached per-packet metadata (`airtime`, `ampdu_subframe`, etc.).
    pub fn packet_meta_at(&self, idx: usize) -> Option<PacketFilterMeta> {
        self.raw_packet_meta.get(idx).copied().flatten()
    }

    /// Returns indices into `raw_packets` matching active time range, FCS mode, and FilterQuery.
    pub fn matching_packet_indices(&self) -> Vec<usize> {
        let first_ts = self
            .analyzer
            .store
            .first_ts_us
            .or_else(|| self.raw_packets.front().map(|(t, _)| *t))
            .unwrap_or(0);
        let query = FilterQuery::parse(&self.filter_text);
        let has_filter = !query.is_empty();
        let has_pkt_preds = query.has_packet_level_predicates();
        let has_bssid_level_preds = query.predicates.iter().any(|p| {
            !matches!(
                p,
                FilterPredicate::Channel(_)
                    | FilterPredicate::Band(_)
                    | FilterPredicate::FrameKindMatch(_)
                    | FilterPredicate::SubtypeContains(_)
                    | FilterPredicate::StationContains(_)
                    | FilterPredicate::DecryptedOnly
                    | FilterPredicate::MinRssiDbm(_)
                    | FilterPredicate::MaxRssiDbm(_)
            )
        });
        let (allowed_bssids, allowed_channels) = if has_filter {
            let bssids: BTreeSet<MacAddr> = self
                .snapshot
                .tree
                .all_bssids()
                .into_iter()
                .map(|b| b.meta.bssid)
                .collect();
            let channels: BTreeSet<(Band, u8)> = self
                .snapshot
                .tree
                .channels
                .iter()
                .map(|c| (c.band, c.channel))
                .collect();
            (bssids, channels)
        } else {
            (BTreeSet::new(), BTreeSet::new())
        };

        self.raw_packets
            .iter()
            .enumerate()
            .filter_map(|(idx, (ts_us, data))| {
                let rel_us = ts_us.saturating_sub(first_ts);
                if let Some(start) = self.time_range_start_us
                    && rel_us < start
                {
                    return None;
                }
                if let Some(end) = self.time_range_end_us
                    && rel_us > end
                {
                    return None;
                }
                let meta = if idx < self.raw_packet_meta.len() {
                    self.raw_packet_meta[idx]?
                } else {
                    parse_80211_frame(data, *ts_us, None)
                        .ok()
                        .map(|f| PacketFilterMeta::from_frame(&f))?
                };
                match self.fcs_mode {
                    FcsFilterMode::AcceptValidOnly if meta.bad_fcs => return None,
                    FcsFilterMode::AcceptCorruptOnly if !meta.bad_fcs => return None,
                    _ => {}
                }
                if has_filter {
                    let bssid_allowed = if let Some(bssid) = meta.bssid {
                        allowed_bssids.contains(&bssid)
                    } else {
                        !has_bssid_level_preds
                            && allowed_channels.contains(&(meta.band, meta.channel))
                    };
                    if has_pkt_preds {
                        let subtype_lower = meta.subtype.label().to_ascii_lowercase();
                        let sta_lower = meta
                            .station_mac
                            .map(|m| m.to_string().to_ascii_lowercase())
                            .unwrap_or_default();
                        let pkt_ok = query.eval_with(|pred| match pred {
                            FilterPredicate::Channel(ch) => meta.channel == *ch,
                            FilterPredicate::Band(b) => meta.band == *b,
                            FilterPredicate::FrameKindMatch(k) => meta.kind == *k,
                            FilterPredicate::SubtypeContains(q) => subtype_lower.contains(q),
                            FilterPredicate::StationContains(q) => sta_lower.contains(q),
                            FilterPredicate::MinRssiDbm(min_dbm) => {
                                meta.rssi_dbm.is_some_and(|r| r >= *min_dbm)
                            }
                            FilterPredicate::MaxRssiDbm(max_dbm) => {
                                meta.rssi_dbm.is_some_and(|r| r <= *max_dbm)
                            }
                            FilterPredicate::DecryptedOnly => {
                                meta.protected
                                    && self
                                        .analyzer
                                        .wpa_decryptor
                                        .try_decrypt_frame(data)
                                        .is_some()
                            }
                            _ => bssid_allowed,
                        });
                        if !pkt_ok {
                            return None;
                        }
                    } else if !bssid_allowed {
                        return None;
                    }
                }
                Some(idx)
            })
            .collect()
    }

    pub(crate) fn vendor_ie_anomaly_rows_with_pseudo(
        &self,
        pseudo: Option<&wifi_core::MacPseudonymizer>,
    ) -> Vec<(String, String, String)> {
        let mut anomalies: Vec<&VendorIeTimelineRecord> = self
            .matching_vendor_ie_records()
            .into_iter()
            .filter(|rec| is_vendor_ie_anomaly(rec))
            .collect();
        anomalies.sort_by(|a, b| {
            b.has_mutating_bytes()
                .cmp(&a.has_mutating_bytes())
                .then_with(|| a.key.cmp(&b.key))
        });
        anomalies
            .into_iter()
            .map(|rec| {
                let bssid = wifi_core::format_mac_opt(rec.key.bssid, pseudo);
                let vendor_label = format!(
                    "{:02X}:{:02X}:{:02X} · {} (Type {})",
                    rec.key.oui[0],
                    rec.key.oui[1],
                    rec.key.oui[2],
                    rec.vendor_name,
                    rec.key.vendor_type_label()
                );

                let mut flags = Vec::new();
                if rec.has_mutating_bytes() {
                    flags.push("MUTATING");
                }
                if rec.signature_name.is_none() {
                    flags.push("UNKNOWN");
                }
                if rec.entropy_bits > 6.5 {
                    flags.push("HIGH_ENTROPY");
                }
                if rec.min_len != rec.max_len {
                    flags.push("LEN_VAR");
                }

                let mut details = Vec::new();
                if let Some(ref sig) = rec.signature_name {
                    details.push(format!("Signature: {sig}"));
                }
                if rec.has_mutating_bytes() {
                    details.push(format!("Mutating offsets: {:?}", rec.mutating_offsets()));
                }
                let len_label = if rec.min_len == rec.max_len {
                    format!("{} B", rec.max_len)
                } else {
                    format!("{}..={} B", rec.min_len, rec.max_len)
                };
                details.push(format!(
                    "Len {len_label} · {}x · Entropy {:.2} b/B",
                    rec.seen_count, rec.entropy_bits
                ));
                if !rec.ascii_strings.is_empty() {
                    details.push(format!("ASCII: {}", rec.ascii_strings.join(", ")));
                }

                let summary = format!("[{}] {}", flags.join(", "), details.join(" · "));
                (bssid, vendor_label, summary)
            })
            .collect()
    }

    pub(crate) fn matching_fingerprint_clusters(&self) -> Vec<wifi_core::FingerprintCluster> {
        let query = FilterQuery::parse(&self.filter_text);
        let time_sliced = self.time_range_start_us.is_some() || self.time_range_end_us.is_some();
        let clusters = self.analyzer.station_tracker.fingerprint_clusters();
        if query.is_empty() && !time_sliced {
            return clusters;
        }
        let visible_macs: BTreeSet<MacAddr> = crate::ui::networks_view::matching_stations(self)
            .into_iter()
            .map(|s| s.mac)
            .collect();
        clusters
            .into_iter()
            .filter(|cl| cl.macs.iter().any(|mac| visible_macs.contains(mac)))
            .collect()
    }
}

fn is_vendor_ie_anomaly(rec: &VendorIeTimelineRecord) -> bool {
    rec.has_mutating_bytes()
        || rec.signature_name.is_none()
        || rec.entropy_bits > 6.5
        || rec.min_len != rec.max_len
}
