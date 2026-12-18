// SPDX-License-Identifier: GPL-3.0-or-later
//! Filter matching for packets, 0xDD Vendor-IE streams, anomalies, and station IE clusters.

use std::cell::OnceCell;
use std::collections::{BTreeSet, HashMap};

use wifi_core::{
    Band, BssidMetadata, BssidNode, FilterQuery, MacAddr, NodeTree, PhysicalApKey, StationProfile,
    VendorIeTimelineRecord, filter::FilterPredicate, parse_80211_frame,
};

use super::{NetworkSortColumn, PacketFilterMeta, RadAirState};

struct BssidEvalCtx<'a> {
    bssid: MacAddr,
    meta: Option<&'a BssidMetadata>,
    airtime_pct: f32,
    retry_pct: f32,
    avg_rssi_dbm: Option<i8>,
    bssid_lower: OnceCell<String>,
    ssid_lower: OnceCell<String>,
    vendor_lower: OnceCell<String>,
    phy_lower: OnceCell<String>,
    sec_lower: OnceCell<String>,
}

impl<'a> BssidEvalCtx<'a> {
    fn new(state: &'a RadAirState, bssid: MacAddr) -> Self {
        let meta = state.analyzer.catalog.get(&bssid);
        let (airtime_pct, retry_pct, avg_rssi_dbm) = if let Some(m) = meta {
            let counters = state.snapshot.slice.by_bssid.get(&bssid);
            let ch_key = (m.band, m.channel);
            let bucket_us = if state.snapshot.slice.bucket_duration_us > 0 {
                state.snapshot.slice.bucket_duration_us
            } else {
                wifi_core::BUCKET_DURATION_US
            };
            let active_buckets = state
                .snapshot
                .slice
                .channel_active_buckets
                .get(&ch_key)
                .copied()
                .unwrap_or(1)
                .max(1);
            let active_window_us =
                (active_buckets * bucket_us).min(state.snapshot.slice.window_us.max(bucket_us));
            let airtime_pct = counters.map_or(0.0, |c| {
                ((c.total_airtime_us as f64 / active_window_us.max(1) as f64) * 100.0).min(100.0)
                    as f32
            });
            let retry_pct = counters.map_or(0.0, |c| c.retry_pct());
            let avg_rssi_dbm = counters.and_then(|c| c.avg_rssi_dbm());
            (airtime_pct, retry_pct, avg_rssi_dbm)
        } else {
            (0.0, 0.0, None)
        };
        Self {
            bssid,
            meta,
            airtime_pct,
            retry_pct,
            avg_rssi_dbm,
            bssid_lower: OnceCell::new(),
            ssid_lower: OnceCell::new(),
            vendor_lower: OnceCell::new(),
            phy_lower: OnceCell::new(),
            sec_lower: OnceCell::new(),
        }
    }

    fn bssid_lower(&self) -> &str {
        self.bssid_lower
            .get_or_init(|| self.bssid.to_string().to_ascii_lowercase())
    }

    fn ssid_lower(&self) -> &str {
        self.ssid_lower.get_or_init(|| {
            self.meta
                .map_or(String::new(), |m| m.ssid.to_ascii_lowercase())
        })
    }

    fn vendor_lower(&self) -> &str {
        self.vendor_lower.get_or_init(|| {
            self.meta
                .map_or(String::new(), |m| m.vendor_short.to_ascii_lowercase())
        })
    }

    fn phy_lower(&self) -> &str {
        self.phy_lower.get_or_init(|| {
            self.meta.map_or(String::new(), |m| {
                m.max_phy.short_label().to_ascii_lowercase()
            })
        })
    }

    fn sec_lower(&self) -> &str {
        self.sec_lower.get_or_init(|| {
            self.meta
                .map_or(String::new(), |m| m.security.label().to_ascii_lowercase())
        })
    }

    fn eval(
        &self,
        pred: &FilterPredicate,
        warn_bssids: &BTreeSet<MacAddr>,
        wids_bssids: &BTreeSet<MacAddr>,
    ) -> Option<bool> {
        let Some(meta) = self.meta else {
            return match pred {
                FilterPredicate::StationContains(_)
                | FilterPredicate::FrameKindMatch(_)
                | FilterPredicate::SubtypeContains(_)
                | FilterPredicate::DecryptedOnly => None,
                FilterPredicate::BssidContains(q) => Some(self.bssid_lower().contains(q)),
                _ => Some(false),
            };
        };

        match pred {
            FilterPredicate::FreeText(q) => Some(
                self.ssid_lower().contains(q)
                    || self.bssid_lower().contains(q)
                    || self.vendor_lower().contains(q),
            ),
            FilterPredicate::SsidContains(q) => Some(self.ssid_lower().contains(q)),
            FilterPredicate::BssidContains(q) => Some(self.bssid_lower().contains(q)),
            FilterPredicate::VendorContains(q) => Some(self.vendor_lower().contains(q)),
            FilterPredicate::Channel(ch) => Some(meta.channel == *ch),
            FilterPredicate::Band(b) => Some(meta.band == *b),
            FilterPredicate::ChannelWidthMhz(bw) => Some(meta.channel_width_mhz == *bw),
            FilterPredicate::PhyContains(q) => Some(self.phy_lower().contains(q)),
            FilterPredicate::SecurityContains(q) => Some(if q == "weak" {
                meta.security.is_weak()
            } else {
                self.sec_lower().contains(q)
            }),
            FilterPredicate::MinRssiDbm { dbm, inclusive } => Some(self.avg_rssi_dbm.is_some_and(
                |r| {
                    if *inclusive { r >= *dbm } else { r > *dbm }
                },
            )),
            FilterPredicate::MaxRssiDbm { dbm, inclusive } => Some(self.avg_rssi_dbm.is_some_and(
                |r| {
                    if *inclusive { r <= *dbm } else { r < *dbm }
                },
            )),
            FilterPredicate::MinRetryPct(pct) => Some(self.retry_pct > *pct),
            FilterPredicate::MinAirtimePct(pct) => Some(self.airtime_pct > *pct),
            FilterPredicate::HasIeTag(tag) => Some(meta.ie_tags.contains(tag)),
            FilterPredicate::HasVendorOui(oui) => Some(meta.vendor_ouis.contains(oui)),
            FilterPredicate::HasWarning => Some(warn_bssids.contains(&self.bssid)),
            FilterPredicate::HasWids => Some(wids_bssids.contains(&self.bssid)),
            FilterPredicate::StationContains(_)
            | FilterPredicate::FrameKindMatch(_)
            | FilterPredicate::SubtypeContains(_)
            | FilterPredicate::DecryptedOnly => None,
        }
    }
}

impl RadAirState {
    pub(crate) fn eval_bssid_predicate(
        &self,
        bssid: MacAddr,
        pred: &FilterPredicate,
        warn_bssids: &BTreeSet<MacAddr>,
        wids_bssids: &BTreeSet<MacAddr>,
    ) -> Option<bool> {
        BssidEvalCtx::new(self, bssid).eval(pred, warn_bssids, wids_bssids)
    }

    /// Returns `0xDD` Vendor-IE records matching the active Filter DSL query.
    pub fn matching_vendor_ie_records(&self) -> Vec<&VendorIeTimelineRecord> {
        let query = FilterQuery::parse(&self.filter_text);
        let time_sliced = self.time_range_start_us.is_some() || self.time_range_end_us.is_some();
        if query.is_empty() && !time_sliced {
            return self.analyzer.vendor_tracker.records().collect();
        }
        let (warn_bssids, wids_bssids) =
            (&self.snapshot.warning_bssids, &self.snapshot.wids_bssids);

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
                                        warn_bssids,
                                        wids_bssids,
                                    )
                                    .unwrap_or(false),
                        ),
                        other => self.eval_bssid_predicate(
                            rec.key.bssid,
                            other,
                            warn_bssids,
                            wids_bssids,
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
            .or_else(|| self.raw_packets.front().map(|(t, _, _)| *t))
            .unwrap_or(0);
        let query = FilterQuery::parse(&self.filter_text);
        let has_filter = !query.is_empty();
        let (warn_bssids, wids_bssids) =
            (&self.snapshot.warning_bssids, &self.snapshot.wids_bssids);
        let needs_subtype = query
            .predicates
            .iter()
            .any(|p| matches!(p, FilterPredicate::SubtypeContains(_)));
        let needs_sta = query.predicates.iter().any(|p| {
            matches!(
                p,
                FilterPredicate::StationContains(_) | FilterPredicate::FreeText(_)
            )
        });
        let mut bssid_cache: HashMap<MacAddr, BssidEvalCtx<'_>> = HashMap::new();

        self.raw_packets
            .iter()
            .enumerate()
            .filter_map(|(idx, (ts_us, data, _))| {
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
                    let subtype_lower = if needs_subtype {
                        meta.subtype.label().to_ascii_lowercase()
                    } else {
                        String::new()
                    };
                    let sta_lower = if needs_sta {
                        meta.station_mac
                            .map(|m| m.to_string().to_ascii_lowercase())
                            .unwrap_or_default()
                    } else {
                        String::new()
                    };
                    let bss_ctx = meta.bssid.map(|b| {
                        bssid_cache
                            .entry(b)
                            .or_insert_with(|| BssidEvalCtx::new(self, b))
                    });
                    let pkt_ok = query
                        .eval_kleene(|pred| match pred {
                            FilterPredicate::Channel(ch) => Some(meta.channel == *ch),
                            FilterPredicate::Band(b) => Some(meta.band == *b),
                            FilterPredicate::FrameKindMatch(k) => Some(meta.kind == *k),
                            FilterPredicate::SubtypeContains(q) => Some(subtype_lower.contains(q)),
                            FilterPredicate::StationContains(q) => Some(sta_lower.contains(q)),
                            FilterPredicate::MinRssiDbm { dbm, inclusive } => Some(
                                meta.rssi_dbm
                                    .is_some_and(|r| if *inclusive { r >= *dbm } else { r > *dbm }),
                            ),
                            FilterPredicate::MaxRssiDbm { dbm, inclusive } => Some(
                                meta.rssi_dbm
                                    .is_some_and(|r| if *inclusive { r <= *dbm } else { r < *dbm }),
                            ),
                            FilterPredicate::DecryptedOnly => Some(
                                meta.protected
                                    && self
                                        .analyzer
                                        .wpa_decryptor
                                        .try_decrypt_frame(data)
                                        .is_some(),
                            ),
                            FilterPredicate::FreeText(q) => {
                                let bss_hit = bss_ctx
                                    .as_deref()
                                    .and_then(|ctx| ctx.eval(pred, warn_bssids, wids_bssids))
                                    .unwrap_or(false);
                                Some(sta_lower.contains(q) || bss_hit)
                            }
                            other => bss_ctx.as_deref().map_or(Some(false), |ctx| {
                                ctx.eval(other, warn_bssids, wids_bssids)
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
        let visible_macs: BTreeSet<MacAddr> = self
            .matching_stations()
            .into_iter()
            .map(|s| s.mac)
            .collect();
        clusters
            .into_iter()
            .filter(|cl| cl.macs.iter().any(|mac| visible_macs.contains(mac)))
            .collect()
    }

    pub(crate) fn matching_stations(&self) -> Vec<StationProfile> {
        let query = FilterQuery::parse(&self.filter_text);
        let time_sliced = self.time_range_start_us.is_some() || self.time_range_end_us.is_some();
        let active_stations: BTreeSet<MacAddr> = self
            .snapshot
            .slice
            .by_station
            .keys()
            .map(|&(_, sta)| sta)
            .chain(self.snapshot.slice.active_probe_stations.iter().copied())
            .collect();
        let (warn_bssids, wids_bssids) =
            (&self.snapshot.warning_bssids, &self.snapshot.wids_bssids);
        let mut stations: Vec<StationProfile> = self
            .analyzer
            .station_tracker
            .profiles()
            .filter(|p| {
                station_matches_filter(
                    self,
                    p,
                    &query,
                    time_sliced,
                    &active_stations,
                    warn_bssids,
                    wids_bssids,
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
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum NetworkRow {
    ApHeader {
        count: usize,
        key: PhysicalApKey,
        ch: u8,
        band: Band,
        airtime_pct: f32,
    },
    Bssid {
        ch_idx: usize,
        ap_idx: usize,
        bssid_idx: usize,
    },
}

pub(crate) fn resolve_bssid_row(
    tree: &NodeTree,
    ch_idx: usize,
    ap_idx: usize,
    bssid_idx: usize,
) -> Option<&BssidNode> {
    tree.channels
        .get(ch_idx)
        .and_then(|ch| ch.physical_aps.get(ap_idx))
        .and_then(|ap| ap.bssids.get(bssid_idx))
}

#[cfg(test)]
pub(crate) fn build_network_rows(
    tree: &NodeTree,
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
    tree: &NodeTree,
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
            .bytes()
            .map(|c| c.to_ascii_lowercase())
            .cmp(b.meta.ssid.bytes().map(|c| c.to_ascii_lowercase())),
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
            FilterPredicate::MinRssiDbm { dbm, inclusive } => Some(sta.last_rssi_dbm.is_some_and(
                |r| {
                    if *inclusive { r >= *dbm } else { r > *dbm }
                },
            )),
            FilterPredicate::MaxRssiDbm { dbm, inclusive } => Some(sta.last_rssi_dbm.is_some_and(
                |r| {
                    if *inclusive { r <= *dbm } else { r < *dbm }
                },
            )),
            _ => Some(any_assoc_bssid(pred)),
        })
        .unwrap_or(true)
}

fn is_vendor_ie_anomaly(rec: &VendorIeTimelineRecord) -> bool {
    rec.has_mutating_bytes()
        || rec.signature_name.is_none()
        || rec.entropy_bits > 6.5
        || rec.min_len != rec.max_len
}
