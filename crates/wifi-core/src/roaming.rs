// SPDX-License-Identifier: GPL-3.0-or-later
//! Client roaming timeline & 802.11k/v/r transition analytics.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::ieee80211::{ParsedFrame, ieee80211_reason_label, ieee80211_status_label};
use crate::model::{FrameKind, FrameSubtype, MacAddr};

/// Hard cap on roaming/disconnect events retained in chronological history.
pub const MAX_ROAM_EVENTS: usize = 2_048;
/// Hard cap on per-station roaming state entries tracked concurrently.
pub const MAX_ROAM_TRACKED_STATIONS: usize = 4_096;

/// Mechanism observed during a station's BSS transition or disconnect event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoamMechanism {
    StandardAssoc,
    FastTransition11r,
    BtmAssisted11v,
    RrmAssisted11k,
    Deauthenticated,
    Disassociated,
    AuthFailed,
    AssocFailed,
}

impl RoamMechanism {
    pub fn label(self) -> &'static str {
        match self {
            Self::StandardAssoc => "Assoc/Reassoc",
            Self::FastTransition11r => "802.11r FT",
            Self::BtmAssisted11v => "802.11v BTM",
            Self::RrmAssisted11k => "802.11k RRM",
            Self::Deauthenticated => "Deauth",
            Self::Disassociated => "Disassoc",
            Self::AuthFailed => "Auth Failed",
            Self::AssocFailed => "Assoc Failed",
        }
    }
}

/// Single recorded station roam, BTM steering, or disconnect/failure event.
#[derive(Debug, Clone)]
pub struct RoamEvent {
    pub ts_us: u64,
    pub station_mac: MacAddr,
    pub from_bssid: Option<MacAddr>,
    pub to_bssid: Option<MacAddr>,
    pub channel: u8,
    pub latency_ms: Option<f32>,
    pub mechanism: RoamMechanism,
    pub reason_code: Option<u16>,
    pub status_code: Option<u16>,
    pub detail: String,
}

#[derive(Debug, Clone)]
struct StationRoamState {
    current_bssid: Option<MacAddr>,
    pending_target_bssid: Option<MacAddr>,
    pending_start_ts_us: Option<u64>,
    saw_ft_11r: bool,
    saw_btm_11v_ts_us: Option<u64>,
    saw_rrm_11k_ts_us: Option<u64>,
    last_seen_seq: u64,
}

/// Tracks chronological station roaming transitions, latencies, and disconnect reason codes.
#[derive(Debug, Default, Clone)]
pub struct RoamingTracker {
    stations: BTreeMap<MacAddr, StationRoamState>,
    seq_index: BTreeSet<(u64, MacAddr)>,
    events: VecDeque<RoamEvent>,
}

impl RoamingTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn clear(&mut self) {
        self.stations.clear();
        self.seq_index.clear();
        self.events.clear();
    }

    pub fn events(&self) -> impl Iterator<Item = &RoamEvent> {
        self.events.iter()
    }

    pub fn events_for_station(&self, mac: MacAddr) -> Vec<&RoamEvent> {
        self.events
            .iter()
            .filter(|e| e.station_mac == mac)
            .collect()
    }

    pub fn event_count(&self) -> usize {
        self.events.len()
    }

    fn push_event(&mut self, ev: RoamEvent) {
        if self.events.len() >= MAX_ROAM_EVENTS {
            self.events.pop_front();
        }
        self.events.push_back(ev);
    }

    fn touch_station(&mut self, sta: MacAddr, seq: u64) -> &mut StationRoamState {
        let old_seq = self
            .stations
            .get(&sta)
            .map(|existing| existing.last_seen_seq);
        crate::touch_lru_map(
            &mut self.stations,
            &mut self.seq_index,
            MAX_ROAM_TRACKED_STATIONS,
            sta,
            old_seq,
            seq,
        );
        let st = self.stations.entry(sta).or_insert(StationRoamState {
            current_bssid: None,
            pending_target_bssid: None,
            pending_start_ts_us: None,
            saw_ft_11r: false,
            saw_btm_11v_ts_us: None,
            saw_rrm_11k_ts_us: None,
            last_seen_seq: seq,
        });
        st.last_seen_seq = seq;
        st
    }

    /// Processes an accepted `ParsedFrame` to detect roaming handoffs and disconnect reasons.
    pub fn observe_frame(&mut self, frame: &ParsedFrame, seq: u64) {
        let sta_opt = match frame.subtype {
            FrameSubtype::AssocResponse | FrameSubtype::ReassocResponse => frame
                .receiver
                .filter(|m| !m.is_broadcast() && !m.is_multicast() && Some(*m) != frame.bssid),
            FrameSubtype::Deauth | FrameSubtype::Disassoc => frame
                .station_mac
                .or_else(|| frame.receiver.filter(|m| Some(*m) != frame.bssid))
                .filter(|m| !m.is_broadcast() && !m.is_multicast()),
            FrameSubtype::Auth => frame
                .station_mac
                .or_else(|| frame.receiver.filter(|m| Some(*m) != frame.bssid))
                .filter(|m| !m.is_broadcast() && !m.is_multicast() && Some(*m) != frame.bssid),
            FrameSubtype::Action => frame
                .station_mac
                .or_else(|| frame.receiver.filter(|m| Some(*m) != frame.bssid))
                .or_else(|| frame.transmitter.filter(|m| Some(*m) != frame.bssid))
                .filter(|m| !m.is_broadcast() && !m.is_multicast()),
            _ => frame
                .station_mac
                .filter(|m| !m.is_broadcast() && !m.is_multicast() && Some(*m) != frame.bssid),
        };
        let Some(sta) = sta_opt else {
            return;
        };

        match frame.subtype {
            FrameSubtype::Action => {
                let st = self.touch_station(sta, seq);
                if frame.action_category == Some(10) && matches!(frame.action_code, Some(6..=8)) {
                    st.saw_btm_11v_ts_us = Some(frame.capture_ts_us);
                } else if frame.action_category == Some(5) {
                    st.saw_rrm_11k_ts_us = Some(frame.capture_ts_us);
                } else if frame.action_category == Some(6) {
                    st.saw_ft_11r = true;
                }
            }
            FrameSubtype::Auth => {
                let bss = frame.bssid;
                let status = frame.status_code;
                let algo = frame.auth_algorithm;
                let st = self.touch_station(sta, seq);
                if let Some(code) = status
                    && code != 0
                    && code != 76
                    && code != 126
                {
                    let from_bss = st.current_bssid;
                    self.push_event(RoamEvent {
                        ts_us: frame.capture_ts_us,
                        station_mac: sta,
                        from_bssid: from_bss,
                        to_bssid: bss,
                        channel: frame.channel,
                        latency_ms: None,
                        mechanism: RoamMechanism::AuthFailed,
                        reason_code: None,
                        status_code: Some(code),
                        detail: format!(
                            "Auth rejected: {} (code {code})",
                            ieee80211_status_label(code)
                        ),
                    });
                } else if bss.is_some() {
                    if st.pending_target_bssid != bss {
                        st.pending_target_bssid = bss;
                        st.pending_start_ts_us = Some(frame.capture_ts_us);
                        st.saw_ft_11r = algo == Some(2);
                    } else if algo == Some(2) {
                        st.saw_ft_11r = true;
                    }
                }
            }
            FrameSubtype::AssocRequest | FrameSubtype::ReassocRequest => {
                let bss = frame.bssid;
                let is_reassoc = frame.subtype == FrameSubtype::ReassocRequest;
                let st = self.touch_station(sta, seq);
                if st.pending_target_bssid != bss || st.pending_start_ts_us.is_none() {
                    st.pending_target_bssid = bss;
                    st.pending_start_ts_us = Some(frame.capture_ts_us);
                }
                if is_reassoc && frame.ies.as_ref().is_some_and(|ies| ies.amendments.dot11r) {
                    st.saw_ft_11r = true;
                }
            }
            FrameSubtype::AssocResponse | FrameSubtype::ReassocResponse => {
                let Some(to_bss) = frame.bssid else {
                    return;
                };
                let status = frame.status_code.unwrap_or(0);
                let (from_bss, latency_ms, mechanism) = {
                    let st = self.touch_station(sta, seq);
                    let from = st.current_bssid;
                    let lat = st
                        .pending_start_ts_us
                        .filter(|&start| {
                            frame.capture_ts_us >= start && st.pending_target_bssid == Some(to_bss)
                        })
                        .map(|start| (frame.capture_ts_us - start) as f32 / 1_000.0);
                    let mech = if status != 0 {
                        RoamMechanism::AssocFailed
                    } else if st.saw_ft_11r {
                        RoamMechanism::FastTransition11r
                    } else if st
                        .saw_btm_11v_ts_us
                        .is_some_and(|t| frame.capture_ts_us.saturating_sub(t) <= 5_000_000)
                    {
                        RoamMechanism::BtmAssisted11v
                    } else if st
                        .saw_rrm_11k_ts_us
                        .is_some_and(|t| frame.capture_ts_us.saturating_sub(t) <= 5_000_000)
                    {
                        RoamMechanism::RrmAssisted11k
                    } else {
                        RoamMechanism::StandardAssoc
                    };
                    if status == 0 {
                        st.current_bssid = Some(to_bss);
                    }
                    st.pending_target_bssid = None;
                    st.pending_start_ts_us = None;
                    st.saw_ft_11r = false;
                    (from, lat, mech)
                };

                if status != 0 {
                    self.push_event(RoamEvent {
                        ts_us: frame.capture_ts_us,
                        station_mac: sta,
                        from_bssid: from_bss,
                        to_bssid: Some(to_bss),
                        channel: frame.channel,
                        latency_ms,
                        mechanism: RoamMechanism::AssocFailed,
                        reason_code: None,
                        status_code: Some(status),
                        detail: format!(
                            "Association failed: {} (status {status})",
                            ieee80211_status_label(status)
                        ),
                    });
                } else if let Some(prev) = from_bss
                    && prev != to_bss
                {
                    let lat_txt = latency_ms
                        .map(|ms| format!(" in {ms:.1} ms"))
                        .unwrap_or_default();
                    self.push_event(RoamEvent {
                        ts_us: frame.capture_ts_us,
                        station_mac: sta,
                        from_bssid: Some(prev),
                        to_bssid: Some(to_bss),
                        channel: frame.channel,
                        latency_ms,
                        mechanism,
                        reason_code: None,
                        status_code: Some(0),
                        detail: format!(
                            "Roamed {prev} -> {to_bss} via {}{lat_txt}",
                            mechanism.label()
                        ),
                    });
                }
            }
            FrameSubtype::Deauth | FrameSubtype::Disassoc => {
                let bss = frame.bssid;
                let reason = frame.reason_code;
                let mech = if frame.subtype == FrameSubtype::Deauth {
                    RoamMechanism::Deauthenticated
                } else {
                    RoamMechanism::Disassociated
                };
                let st = self.touch_station(sta, seq);
                let from_bss = bss.or(st.current_bssid);
                let detail = match reason {
                    Some(code) => format!(
                        "{}: {} (reason {code})",
                        mech.label(),
                        ieee80211_reason_label(code)
                    ),
                    None => mech.label().to_owned(),
                };
                self.push_event(RoamEvent {
                    ts_us: frame.capture_ts_us,
                    station_mac: sta,
                    from_bssid: from_bss,
                    to_bssid: None,
                    channel: frame.channel,
                    latency_ms: None,
                    mechanism: mech,
                    reason_code: reason,
                    status_code: None,
                    detail,
                });
            }
            _ if frame.kind == FrameKind::Data => {
                if let Some(bss) = frame.bssid
                    && !self.stations.get(&sta).is_some_and(|s| {
                        s.current_bssid.is_some() && seq.saturating_sub(s.last_seen_seq) < 256
                    })
                {
                    let st = self.touch_station(sta, seq);
                    if st.current_bssid.is_none() {
                        st.current_bssid = Some(bss);
                    }
                }
            }
            _ => {}
        }
    }
}
