// SPDX-License-Identifier: GPL-3.0-or-later
//! Station forensics: Probe Request SSID history and MAC-randomization IE fingerprinting.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use wifi_oui::OuiDatabase;

use crate::ie::ParsedIeList;
use crate::ieee80211::ParsedFrame;
use crate::model::{Band, FrameKind, FrameSubtype, MacAddr};

/// Hard cap on unique client station profiles tracked in memory.
pub const MAX_TRACKED_STATIONS: usize = 4_096;

/// Hard cap on probed SSID strings retained per station profile.
pub const MAX_PROBED_SSIDS_PER_STA: usize = 32;

/// Hard cap on shared probed SSID strings aggregated per cluster.
pub const MAX_SHARED_SSIDS_PER_CLUSTER: usize = 32;

/// Hard cap on associated BSSID entries retained per station profile.
pub const MAX_ASSOCIATED_BSSIDS_PER_STA: usize = 16;

/// Maximum UTF-8 characters stored per probed SSID string (IEEE 802.11 max is 32 bytes; 64 chars bounds lossy UTF-8 expansion).
const MAX_SSID_CHARS: usize = 64;

/// Forensic profile aggregated for a single client station MAC address.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StationProfile {
    pub mac: MacAddr,
    pub is_randomized_mac: bool,
    pub vendor_short: String,
    pub associated_bssids: BTreeSet<MacAddr>,
    pub probed_ssids: BTreeSet<String>,
    pub broadcast_probe_count: u64,
    pub probe_req_count: u64,
    pub total_frames: u64,
    pub ie_fingerprint: Option<String>,
    pub ie_signature_summary: Option<String>,
    pub probe_fingerprint_locked: bool,
    pub probe_fingerprints_by_band: BTreeMap<Band, String>,
    pub last_rssi_dbm: Option<i8>,
    pub last_channel: u8,
    pub last_band: Band,
    pub last_seen_seq: u64,
}

impl StationProfile {
    fn new(mac: MacAddr, band: Band, channel: u8, ingest_seq: u64) -> Self {
        let is_randomized_mac = mac.is_locally_administered();
        let vendor_short = if is_randomized_mac {
            String::from("Randomized (LAA)")
        } else {
            OuiDatabase::embedded()
                .lookup_mac(mac.0)
                .map(|e| e.short_name.to_owned())
                .unwrap_or_else(|| String::from("Unknown"))
        };
        Self {
            mac,
            is_randomized_mac,
            vendor_short,
            associated_bssids: BTreeSet::new(),
            probed_ssids: BTreeSet::new(),
            broadcast_probe_count: 0,
            probe_req_count: 0,
            total_frames: 0,
            ie_fingerprint: None,
            ie_signature_summary: None,
            probe_fingerprint_locked: false,
            probe_fingerprints_by_band: BTreeMap::new(),
            last_rssi_dbm: None,
            last_channel: channel,
            last_band: band,
            last_seen_seq: ingest_seq,
        }
    }
}

/// Group of station MAC addresses sharing an identical structural Probe/Assoc IE fingerprint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FingerprintCluster {
    pub fingerprint: String,
    pub signature_summary: String,
    pub macs: Vec<MacAddr>,
    pub randomized_count: usize,
    pub shared_probed_ssids: Vec<String>,
}

#[inline]
fn fnv1a_update(hash: &mut u64, bytes: &[u8]) {
    const FNV_PRIME: u64 = 0x0000_0100_0000_01B3;
    for &b in bytes {
        *hash ^= u64::from(b);
        *hash = hash.wrapping_mul(FNV_PRIME);
    }
}

fn bounded_ssid(raw: &str) -> String {
    raw.chars().take(MAX_SSID_CHARS).collect()
}

/// Computes a deterministic 64-bit structural IE fingerprint `(hash_hex, summary)` from
/// management-frame Information Elements while ignoring per-probe volatile SSID/DS-channel tags
/// and hashing full rate/capability payloads to avoid cross-device collisions.
pub fn compute_station_ie_fingerprint(ies: &ParsedIeList) -> Option<(String, String)> {
    const FNV_OFFSET_BASIS: u64 = 0xCBF2_9CE4_8422_2325;

    let mut hash = FNV_OFFSET_BASIS;
    let mut parts: Vec<String> = Vec::new();
    let mut structural_count = 0usize;

    for ie in &ies.ies {
        // Tag 0x00 (SSID) and Tag 0x03 (DS Parameter Set) vary across probes/channels.
        if ie.tag_id == 0x00 || ie.tag_id == 0x03 {
            continue;
        }
        structural_count += 1;
        fnv1a_update(&mut hash, &[ie.tag_id]);
        if let Some(ext) = ie.ext_id {
            fnv1a_update(&mut hash, &[1, ext]);
        } else {
            fnv1a_update(&mut hash, &[0]);
        }

        match ie.tag_id {
            0x01 | 0x32 | 0x2D | 0xBF | 0x7F | 0x30 => {
                // Hash rate sets, HT/VHT/Extended capabilities, and RSN payload bytes (capped at 32B)
                let slice_len = ie.raw_payload.len().min(32);
                fnv1a_update(&mut hash, &[slice_len as u8]);
                fnv1a_update(&mut hash, &ie.raw_payload[..slice_len]);
                parts.push(format!("{:02X}", ie.tag_id));
            }
            0xFF => {
                if let Some(ext) = ie.ext_id {
                    if ie.raw_payload.len() > 1 {
                        let body = &ie.raw_payload[1..];
                        let slice_len = body.len().min(28);
                        fnv1a_update(&mut hash, &[slice_len as u8]);
                        fnv1a_update(&mut hash, &body[..slice_len]);
                    }
                    parts.push(format!("FF:{ext:02X}"));
                } else {
                    parts.push(String::from("FF"));
                }
            }
            0xDD => {
                // Vendor Specific: preserve OUI + vendor_type while ignoring rotating payloads.
                if ie.raw_payload.len() >= 3 {
                    let oui = &ie.raw_payload[..3];
                    let vtype = ie.raw_payload.get(3).copied();
                    fnv1a_update(&mut hash, oui);
                    if let Some(vt) = vtype {
                        fnv1a_update(&mut hash, &[1, vt]);
                        parts.push(format!(
                            "DD({:02X}:{:02X}:{:02X}:{vt:02X})",
                            oui[0], oui[1], oui[2]
                        ));
                    } else {
                        fnv1a_update(&mut hash, &[0]);
                        parts.push(format!("DD({:02X}:{:02X}:{:02X})", oui[0], oui[1], oui[2]));
                    }
                } else {
                    parts.push(String::from("DD"));
                }
            }
            other => {
                let slice_len = ie.raw_payload.len().min(16);
                fnv1a_update(&mut hash, &[slice_len as u8]);
                fnv1a_update(&mut hash, &ie.raw_payload[..slice_len]);
                parts.push(format!("{other:02X}"));
            }
        }
    }

    if structural_count == 0 {
        return None;
    }

    let hash_hex = format!("{hash:016X}");
    let summary = format!("Tags[{}]", parts.join(","));
    Some((hash_hex, summary))
}

/// Bounded per-station tracker with O(log N) LRU eviction correlating Probe Requests,
/// associations, and structural IE fingerprints.
#[derive(Debug, Default, Clone)]
pub struct StationForensicsTracker {
    profiles: BTreeMap<MacAddr, StationProfile>,
    seq_index: BTreeSet<(u64, MacAddr)>,
}

impl StationForensicsTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn clear(&mut self) {
        self.profiles.clear();
        self.seq_index.clear();
    }

    pub fn len(&self) -> usize {
        self.profiles.len()
    }

    pub fn is_empty(&self) -> bool {
        self.profiles.is_empty()
    }

    pub fn get(&self, mac: &MacAddr) -> Option<&StationProfile> {
        self.profiles.get(mac)
    }

    pub fn profiles(&self) -> impl Iterator<Item = &StationProfile> {
        self.profiles.values()
    }

    fn is_valid_station_mac(mac: MacAddr) -> bool {
        !mac.is_broadcast() && !mac.is_multicast() && mac != MacAddr::ZERO
    }

    fn upsert_profile(
        &mut self,
        mac: MacAddr,
        frame: &ParsedFrame,
        ingest_seq: u64,
    ) -> &mut StationProfile {
        if let Some(existing) = self.profiles.get(&mac) {
            let old_seq = existing.last_seen_seq;
            self.seq_index.remove(&(old_seq, mac));
        } else if self.profiles.len() >= MAX_TRACKED_STATIONS
            && let Some((_, lru_mac)) = self.seq_index.pop_first()
        {
            self.profiles.remove(&lru_mac);
        }

        self.seq_index.insert((ingest_seq, mac));
        let profile = self
            .profiles
            .entry(mac)
            .or_insert_with(|| StationProfile::new(mac, frame.band, frame.channel, ingest_seq));
        profile.last_seen_seq = ingest_seq;
        if frame.channel > 0 {
            profile.last_channel = frame.channel;
        }
        if frame.band != Band::Unknown {
            profile.last_band = frame.band;
        }
        if let Some(rssi) = frame.rssi_dbm {
            profile.last_rssi_dbm = Some(rssi);
        }
        profile
    }

    /// Updates station forensics from an accepted [`ParsedFrame`].
    pub fn observe_frame(&mut self, frame: &ParsedFrame, ingest_seq: u64) {
        match frame.subtype {
            FrameSubtype::ProbeRequest => {
                let Some(sta) = frame.transmitter.filter(|m| Self::is_valid_station_mac(*m)) else {
                    return;
                };
                let profile = self.upsert_profile(sta, frame, ingest_seq);
                profile.probe_req_count += 1;
                profile.total_frames += 1;
                if let Some(ref ies) = frame.ies {
                    if let Some(ref ssid) = ies.ssid
                        && !ssid.is_empty()
                        && !ies.is_hidden_ssid
                    {
                        let bounded = bounded_ssid(ssid);
                        if profile.probed_ssids.contains(&bounded)
                            || profile.probed_ssids.len() < MAX_PROBED_SSIDS_PER_STA
                        {
                            profile.probed_ssids.insert(bounded);
                        }
                    } else {
                        profile.broadcast_probe_count += 1;
                    }
                    if !ies.ie_truncated
                        && let Some((fp, summary)) = compute_station_ie_fingerprint(ies)
                    {
                        profile
                            .probe_fingerprints_by_band
                            .insert(frame.band, fp.clone());
                        if !profile.probe_fingerprint_locked {
                            profile.ie_fingerprint = Some(fp);
                            profile.ie_signature_summary = Some(summary);
                            profile.probe_fingerprint_locked = true;
                        }
                    }
                }
            }
            FrameSubtype::AssocRequest | FrameSubtype::ReassocRequest => {
                let Some(sta) = frame
                    .station_mac
                    .or(frame.transmitter)
                    .filter(|m| Self::is_valid_station_mac(*m) && Some(*m) != frame.bssid)
                else {
                    return;
                };
                let profile = self.upsert_profile(sta, frame, ingest_seq);
                profile.total_frames += 1;
                if let Some(bss) = frame.bssid
                    && (profile.associated_bssids.contains(&bss)
                        || profile.associated_bssids.len() < MAX_ASSOCIATED_BSSIDS_PER_STA)
                {
                    profile.associated_bssids.insert(bss);
                }
            }
            FrameSubtype::AssocResponse | FrameSubtype::ReassocResponse => {
                let Some(sta) = frame
                    .receiver
                    .filter(|m| Self::is_valid_station_mac(*m) && Some(*m) != frame.bssid)
                else {
                    return;
                };
                let profile = self.upsert_profile(sta, frame, ingest_seq);
                profile.total_frames += 1;
                if let Some(bss) = frame.bssid
                    && (profile.associated_bssids.contains(&bss)
                        || profile.associated_bssids.len() < MAX_ASSOCIATED_BSSIDS_PER_STA)
                {
                    profile.associated_bssids.insert(bss);
                }
            }
            _ => {
                let Some(sta) = frame
                    .station_mac
                    .filter(|m| Self::is_valid_station_mac(*m) && Some(*m) != frame.bssid)
                else {
                    return;
                };
                let profile = self.upsert_profile(sta, frame, ingest_seq);
                profile.total_frames += 1;
                // Only record AP association on actual Data traffic (ignore Deauth/Disassoc/Auth noise).
                if frame.kind == FrameKind::Data
                    && let Some(bss) = frame.bssid
                    && (profile.associated_bssids.contains(&bss)
                        || profile.associated_bssids.len() < MAX_ASSOCIATED_BSSIDS_PER_STA)
                {
                    profile.associated_bssids.insert(bss);
                }
            }
        }
    }

    fn station_fingerprints(profile: &StationProfile) -> BTreeSet<&str> {
        let mut fps: BTreeSet<&str> = profile
            .probe_fingerprints_by_band
            .values()
            .map(String::as_str)
            .collect();
        if fps.is_empty()
            && let Some(ref fp) = profile.ie_fingerprint
        {
            fps.insert(fp.as_str());
        }
        fps
    }

    /// Returns peer MAC addresses sharing at least one Probe IE fingerprint with `mac`.
    pub fn peers_sharing_fingerprint(&self, mac: MacAddr) -> Vec<MacAddr> {
        let Some(target) = self.profiles.get(&mac) else {
            return Vec::new();
        };
        let target_fps = Self::station_fingerprints(target);
        if target_fps.is_empty() {
            return Vec::new();
        }
        self.profiles
            .values()
            .filter(|p| {
                p.mac != mac
                    && Self::station_fingerprints(p)
                        .iter()
                        .any(|fp| target_fps.contains(fp))
            })
            .map(|p| p.mac)
            .collect()
    }

    /// Groups stations sharing identical per-band Probe IE fingerprints into clusters of size `>= 2`.
    pub fn fingerprint_clusters(&self) -> Vec<FingerprintCluster> {
        let mut grouped: BTreeMap<&str, BTreeMap<MacAddr, &StationProfile>> = BTreeMap::new();
        for profile in self.profiles.values() {
            for fp in Self::station_fingerprints(profile) {
                grouped.entry(fp).or_default().insert(profile.mac, profile);
            }
        }

        let mut seen_mac_sets: BTreeSet<Vec<MacAddr>> = BTreeSet::new();
        let mut clusters: Vec<FingerprintCluster> = grouped
            .into_iter()
            .filter(|(_, members)| members.len() >= 2)
            .filter_map(|(fp, members)| {
                let macs: Vec<MacAddr> = members.keys().copied().collect();
                if !seen_mac_sets.insert(macs.clone()) {
                    return None;
                }
                let signature_summary = members
                    .values()
                    .find_map(|m| m.ie_signature_summary.clone())
                    .unwrap_or_default();
                let randomized_count = members.values().filter(|m| m.is_randomized_mac).count();
                let mut ssids = BTreeSet::new();
                'outer: for m in members.values() {
                    for s in &m.probed_ssids {
                        if ssids.len() >= MAX_SHARED_SSIDS_PER_CLUSTER {
                            break 'outer;
                        }
                        ssids.insert(s.clone());
                    }
                }
                Some(FingerprintCluster {
                    fingerprint: fp.to_owned(),
                    signature_summary,
                    macs,
                    randomized_count,
                    shared_probed_ssids: ssids.into_iter().collect(),
                })
            })
            .collect();

        clusters.sort_by(|a, b| {
            b.randomized_count
                .cmp(&a.randomized_count)
                .then_with(|| b.macs.len().cmp(&a.macs.len()))
                .then_with(|| a.fingerprint.cmp(&b.fingerprint))
        });
        clusters
    }
}
