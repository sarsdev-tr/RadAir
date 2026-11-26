// SPDX-License-Identifier: GPL-3.0-or-later
//! Filter matching for packets, 0xDD Vendor-IE streams, anomalies, and station IE clusters.

use std::collections::BTreeSet;

use wifi_core::{
    FilterQuery, MacAddr, VendorIeTimelineRecord, filter::FilterPredicate, parse_80211_frame,
};

use super::{PacketFilterMeta, RadAirState};

impl RadAirState {
    pub(crate) fn active_warning_and_wids_bssids(&self) -> (BTreeSet<MacAddr>, BTreeSet<MacAddr>) {
        let mut warn = BTreeSet::new();
        let mut wids = BTreeSet::new();
        for obs in &self.snapshot.observations {
            if let Some(b) = obs.bssid {
                warn.insert(b);
                if obs.kind.is_wids() {
                    wids.insert(b);
                }
            }
        }
        (warn, wids)
    }

    pub(crate) fn eval_bssid_predicate(
        &self,
        bssid: MacAddr,
        pred: &FilterPredicate,
        warn_bssids: &BTreeSet<MacAddr>,
        wids_bssids: &BTreeSet<MacAddr>,
    ) -> Option<bool> {
        let Some(meta) = self.analyzer.catalog.get(&bssid) else {
            return match pred {
                FilterPredicate::StationContains(_)
                | FilterPredicate::FrameKindMatch(_)
                | FilterPredicate::SubtypeContains(_)
                | FilterPredicate::DecryptedOnly => None,
                FilterPredicate::BssidContains(q) => {
                    Some(bssid.to_string().to_ascii_lowercase().contains(q))
                }
                _ => Some(false),
            };
        };
        let counters = self.snapshot.slice.by_bssid.get(&bssid);
        let ch_key = (meta.band, meta.channel);
        let bucket_us = if self.snapshot.slice.bucket_duration_us > 0 {
            self.snapshot.slice.bucket_duration_us
        } else {
            wifi_core::BUCKET_DURATION_US
        };
        let active_buckets = self
            .snapshot
            .slice
            .channel_active_buckets
            .get(&ch_key)
            .copied()
            .unwrap_or(1)
            .max(1);
        let active_window_us =
            (active_buckets * bucket_us).min(self.snapshot.slice.window_us.max(bucket_us));
        let airtime_pct = counters.map_or(0.0, |c| {
            ((c.total_airtime_us as f64 / active_window_us.max(1) as f64) * 100.0).min(100.0) as f32
        });
        let retry_pct = counters.map_or(0.0, |c| c.retry_pct());
        let avg_rssi_dbm = counters.and_then(|c| c.avg_rssi_dbm());
        let bssid_lower = bssid.to_string().to_ascii_lowercase();
        let ssid_lower = meta.ssid.to_ascii_lowercase();
        let vendor_lower = meta.vendor_short.to_ascii_lowercase();
        let phy_lower = meta.max_phy.short_label().to_ascii_lowercase();
        let sec_lower = meta.security.label().to_ascii_lowercase();

        match pred {
            FilterPredicate::FreeText(q) => {
                Some(ssid_lower.contains(q) || bssid_lower.contains(q) || vendor_lower.contains(q))
            }
            FilterPredicate::SsidContains(q) => Some(ssid_lower.contains(q)),
            FilterPredicate::BssidContains(q) => Some(bssid_lower.contains(q)),
            FilterPredicate::VendorContains(q) => Some(vendor_lower.contains(q)),
            FilterPredicate::Channel(ch) => Some(meta.channel == *ch),
            FilterPredicate::Band(b) => Some(meta.band == *b),
            FilterPredicate::ChannelWidthMhz(bw) => Some(meta.channel_width_mhz == *bw),
            FilterPredicate::PhyContains(q) => Some(phy_lower.contains(q)),
            FilterPredicate::SecurityContains(q) => Some(if q == "weak" {
                meta.security.is_weak()
            } else {
                sec_lower.contains(q)
            }),
            FilterPredicate::MinRssiDbm(min_dbm) => {
                Some(avg_rssi_dbm.is_some_and(|r| r >= *min_dbm))
            }
            FilterPredicate::MaxRssiDbm(max_dbm) => {
                Some(avg_rssi_dbm.is_some_and(|r| r <= *max_dbm))
            }
            FilterPredicate::MinRetryPct(pct) => Some(retry_pct > *pct),
            FilterPredicate::MinAirtimePct(pct) => Some(airtime_pct > *pct),
            FilterPredicate::HasIeTag(tag) => Some(meta.ie_tags.contains(tag)),
            FilterPredicate::HasVendorOui(oui) => Some(meta.vendor_ouis.contains(oui)),
            FilterPredicate::HasWarning => Some(warn_bssids.contains(&bssid)),
            FilterPredicate::HasWids => Some(wids_bssids.contains(&bssid)),
            FilterPredicate::StationContains(_)
            | FilterPredicate::FrameKindMatch(_)
            | FilterPredicate::SubtypeContains(_)
            | FilterPredicate::DecryptedOnly => None,
        }
    }

    /// Returns `0xDD` Vendor-IE records matching the active Filter DSL query.
    pub fn matching_vendor_ie_records(&self) -> Vec<&VendorIeTimelineRecord> {
        let query = FilterQuery::parse(&self.filter_text);
        let time_sliced = self.time_range_start_us.is_some() || self.time_range_end_us.is_some();
        if query.is_empty() && !time_sliced {
            return self.analyzer.vendor_tracker.records().collect();
        }
        let (warn_bssids, wids_bssids) = self.active_warning_and_wids_bssids();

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

                query
                    .eval_kleene(|pred| match pred {
                        FilterPredicate::HasVendorOui(oui) => Some(rec.key.oui == *oui),
                        FilterPredicate::VendorContains(q) => {
                            Some(vendor_lower.contains(q) || ap_vendor_lower.contains(q))
                        }
                        FilterPredicate::BssidContains(q) => Some(bssid_str.contains(q)),
                        FilterPredicate::FreeText(q) => Some(
                            vendor_lower.contains(q)
                                || oui_colon.contains(q)
                                || oui_compact.contains(q)
                                || bssid_str.contains(q)
                                || sig_lower.contains(q)
                                || self
                                    .eval_bssid_predicate(
                                        rec.key.bssid,
                                        pred,
                                        &warn_bssids,
                                        &wids_bssids,
                                    )
                                    .unwrap_or(false),
                        ),
                        other => self.eval_bssid_predicate(
                            rec.key.bssid,
                            other,
                            &warn_bssids,
                            &wids_bssids,
                        ),
                    })
                    .unwrap_or(true)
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
        let (warn_bssids, wids_bssids) = if has_filter {
            self.active_warning_and_wids_bssids()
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
                    wifi_core::FcsFilterMode::AcceptValidOnly if meta.bad_fcs => return None,
                    wifi_core::FcsFilterMode::AcceptCorruptOnly if !meta.bad_fcs => return None,
                    _ => {}
                }
                if has_filter {
                    let subtype_lower = meta.subtype.label().to_ascii_lowercase();
                    let sta_lower = meta
                        .station_mac
                        .map(|m| m.to_string().to_ascii_lowercase())
                        .unwrap_or_default();
                    let pkt_ok = query
                        .eval_kleene(|pred| match pred {
                            FilterPredicate::Channel(ch) => Some(meta.channel == *ch),
                            FilterPredicate::Band(b) => Some(meta.band == *b),
                            FilterPredicate::FrameKindMatch(k) => Some(meta.kind == *k),
                            FilterPredicate::SubtypeContains(q) => Some(subtype_lower.contains(q)),
                            FilterPredicate::StationContains(q) => Some(sta_lower.contains(q)),
                            FilterPredicate::MinRssiDbm(min_dbm) => {
                                Some(meta.rssi_dbm.is_some_and(|r| r >= *min_dbm))
                            }
                            FilterPredicate::MaxRssiDbm(max_dbm) => {
                                Some(meta.rssi_dbm.is_some_and(|r| r <= *max_dbm))
                            }
                            FilterPredicate::DecryptedOnly => Some(
                                meta.protected
                                    && self
                                        .analyzer
                                        .wpa_decryptor
                                        .try_decrypt_frame(data)
                                        .is_some(),
                            ),
                            FilterPredicate::FreeText(q) => {
                                let bss_hit = meta.bssid.is_some_and(|b| {
                                    self.eval_bssid_predicate(b, pred, &warn_bssids, &wids_bssids)
                                        .unwrap_or(false)
                                });
                                Some(sta_lower.contains(q) || bss_hit)
                            }
                            other => meta.bssid.map_or(Some(false), |b| {
                                self.eval_bssid_predicate(b, other, &warn_bssids, &wids_bssids)
                            }),
                        })
                        .unwrap_or(true);
                    if !pkt_ok {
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
