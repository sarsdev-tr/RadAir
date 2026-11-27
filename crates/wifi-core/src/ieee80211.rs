// SPDX-License-Identifier: GPL-3.0-or-later
//! Safe, zero-panic IEEE 802.11 MAC frame slicer and normalized packet event emitter.

use std::borrow::Cow;

use crate::CoreError;
use crate::airtime::{AirtimeResult, calculate_frame_airtime};
use crate::ie::{ParsedIeList, parse_ies};
use crate::model::{Band, FrameKind, FrameSubtype, MacAddr};
use crate::radiotap_ext::{RadiotapInfo, parse_radiotap};

/// Normalized parsed 802.11 frame ready for time-bucket indexing and observation analysis.
#[derive(Debug, Clone)]
pub struct ParsedFrame {
    pub capture_ts_us: u64,
    pub band: Band,
    pub channel: u8,
    pub rssi_dbm: Option<i8>,
    pub bad_fcs: bool,
    pub has_fcs_at_end: bool,
    pub ampdu_ref: Option<u32>,
    pub kind: FrameKind,
    pub subtype: FrameSubtype,
    pub retry: bool,
    pub to_ds: bool,
    pub from_ds: bool,
    pub protected: bool,
    pub sequence_number: Option<u16>,
    pub fragment_number: Option<u8>,
    /// IEEE 802.11e QoS TID (`0..=15`) when `subtype` is QoS Data / QoS Null.
    pub qos_tid: Option<u8>,
    pub receiver: Option<MacAddr>,
    pub transmitter: Option<MacAddr>,
    pub bssid: Option<MacAddr>,
    /// Client STA MAC (non-AP station participating in the frame, when applicable).
    pub station_mac: Option<MacAddr>,
    /// Beacon / ProbeResponse 64-bit TSF hardware timestamp (microseconds).
    pub beacon_tsf_us: Option<u64>,
    /// Beacon / ProbeResponse interval in Time Units (1 TU = 1,024 us).
    pub beacon_interval_tu: Option<u16>,
    /// IEEE 802.11 Reason Code on Deauthentication / Disassociation frames.
    pub reason_code: Option<u16>,
    /// IEEE 802.11 Status Code on Auth / AssocResponse / ReassocResponse frames.
    pub status_code: Option<u16>,
    /// Auth algorithm number (`0` = Open, `2` = 802.11r FT, `3` = SAE).
    pub auth_algorithm: Option<u16>,
    /// Auth transaction sequence number (`1..=4`).
    pub auth_seq: Option<u16>,
    /// Association ID (`AID`) on AssocResponse / ReassocResponse frames.
    pub assoc_id: Option<u16>,
    /// Action frame category (`3` Block Ack, `5` 11k RRM, `6` 11r FT, `8` 11w SA Query, `10` 11v WNM).
    pub action_category: Option<u8>,
    /// Action frame sub-code within `action_category`.
    pub action_code: Option<u8>,
    pub on_air_bytes: usize,
    pub airtime: AirtimeResult,
    pub ies: Option<ParsedIeList>,
    pub radiotap: RadiotapInfo,
}

impl ParsedFrame {
    /// Returns the AP's authoritative operating channel advertised inside Beacon/ProbeResp IEs
    /// (`DS Parameter Set` Tag 3, `HT Operation` primary channel, or 6 GHz `HE Operation` primary channel)
    /// when consistent with `self.band`, falling back to the Radiotap reception channel (`self.channel`).
    pub fn beacon_advertised_channel(&self) -> u8 {
        if let Some(ref ies) = self.ies
            && let Some(ie_ch) = ies
                .ds_channel
                .or(ies.ht_primary_channel)
                .or(ies.he_6ghz_primary_channel)
            && ie_ch > 0
        {
            let valid_for_band = match self.band {
                Band::Band24Ghz => (1..=14).contains(&ie_ch),
                Band::Band5Ghz => (32..=177).contains(&ie_ch),
                Band::Band6Ghz => (1..=233).contains(&ie_ch),
                Band::Unknown => true,
            };
            if valid_for_band {
                return ie_ch;
            }
        }
        self.channel
    }
}

/// Human-readable IEEE 802.11 Table 9-49 Reason Code description.
pub fn ieee80211_reason_label(code: u16) -> &'static str {
    match code {
        1 => "Unspecified reason",
        2 => "Previous authentication no longer valid",
        3 => "Deauthenticated because sending STA is leaving",
        4 => "Disassociated due to inactivity",
        5 => "Disassociated because AP is unable to handle all STAs",
        6 => "Class 2 frame received from nonauthenticated STA",
        7 => "Class 3 frame received from nonassociated STA",
        8 => "Disassociated because sending STA is leaving BSS",
        9 => "STA requesting (re)association is not authenticated",
        13 => "Invalid element",
        14 => "MIC failure",
        15 => "4-Way Handshake timeout",
        16 => "Group Key Handshake timeout",
        17 => "Element in 4-Way Handshake different from Beacon/Probe",
        18 => "Invalid group cipher",
        19 => "Invalid pairwise cipher",
        20 => "Invalid AKMP",
        21 => "Unsupported RSNE version",
        22 => "Invalid RSNE capabilities",
        23 => "IEEE 802.1X authentication failed",
        24 => "Cipher suite rejected due to security policy",
        34 => "Disassociated for excessive missing ACKs",
        36 => "Leaving BSS / Reset",
        _ => "IEEE 802.11 reason code",
    }
}

/// Human-readable IEEE 802.11 Table 9-50 Status Code description.
pub fn ieee80211_status_label(code: u16) -> &'static str {
    match code {
        0 => "Success",
        1 => "Unspecified failure",
        10 => "Cannot support all requested capabilities",
        12 => "Association denied outside IEEE 802.11 scope",
        13 => "Authentication algorithm not supported",
        14 => "Authentication sequence number out of order",
        15 => "Authentication rejected (challenge failure)",
        16 => "Authentication rejected (timeout)",
        17 => "AP unable to handle additional associated STAs",
        18 => "Basic rates not supported",
        30 => "Association request rejected temporarily (try again later)",
        31 => "Robust Management frame policy violation (MFP)",
        40 => "Invalid Information Element",
        43 => "Invalid AKMP",
        53 => "Invalid PMKID",
        54 => "Invalid MDIE (802.11r)",
        76 => "Anti-clogging token required (SAE)",
        77 => "Unsupported finite cyclic group (SAE)",
        _ => "IEEE 802.11 status code",
    }
}

/// Human-readable IEEE 802.11 Action frame category/code description.
pub fn ieee80211_action_label(category: u8, code: u8) -> &'static str {
    match (category, code) {
        (0, _) => "Spectrum Management (802.11h)",
        (1, _) => "QoS Action",
        (3, 0) => "Block Ack: ADDBA Request",
        (3, 1) => "Block Ack: ADDBA Response",
        (3, 2) => "Block Ack: DELBA",
        (3, _) => "Block Ack Action",
        (4, 10) => "Public Action: GAS Initial Request",
        (4, 11) => "Public Action: GAS Initial Response",
        (4, _) => "Public Action",
        (5, 0) => "802.11k Radio Measurement Request",
        (5, 1) => "802.11k Radio Measurement Report",
        (5, 4) => "802.11k Neighbor Report Request",
        (5, 5) => "802.11k Neighbor Report Response",
        (5, _) => "802.11k Radio Measurement",
        (6, _) => "802.11r Fast BSS Transition Action",
        (7, _) => "HT Action",
        (8, 0) => "802.11w SA Query Request",
        (8, 1) => "802.11w SA Query Response",
        (8, _) => "802.11w SA Query",
        (10, 6) => "802.11v BTM Query",
        (10, 7) => "802.11v BTM Request (Roam Steer)",
        (10, 8) => "802.11v BTM Response",
        (10, _) => "802.11v WNM Action",
        (21, _) => "VHT Action",
        (30, _) => "HE Action (802.11ax)",
        (36, _) => "EHT Action (802.11be)",
        (127, _) => "Vendor-Specific Action",
        _ => "802.11 Action Frame",
    }
}

#[inline]
fn read_mac(slice: &[u8], offset: usize) -> Option<MacAddr> {
    let bytes: [u8; 6] = slice.get(offset..offset + 6)?.try_into().ok()?;
    Some(MacAddr(bytes))
}

#[inline]
fn read_u16_le(slice: &[u8], offset: usize) -> Option<u16> {
    let bytes: [u8; 2] = slice.get(offset..offset + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

#[inline]
fn read_u64_le(slice: &[u8], offset: usize) -> Option<u64> {
    let bytes: [u8; 8] = slice.get(offset..offset + 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

/// Computes the 802.11 MAC header length (bytes) for Management and payload-bearing Data frames.
pub fn mac_header_len(mpdu: &[u8]) -> Option<usize> {
    if mpdu.len() < 24 {
        return None;
    }
    let fc = u16::from_le_bytes([mpdu[0], mpdu[1]]);
    let frame_type = (fc >> 2) & 0x03;
    let subtype = (fc >> 4) & 0x0F;
    let to_ds = (fc & 0x0100) != 0;
    let from_ds = (fc & 0x0200) != 0;
    let order = (fc & 0x8000) != 0;
    match frame_type {
        0 => Some(24 + if order { 4 } else { 0 }),
        2 => {
            if matches!(subtype, 4 | 12) {
                return None; // Data Null / QoS Null carry no payload or datapad
            }
            let mut hdr_len = 24usize;
            if to_ds && from_ds {
                hdr_len += 6;
            }
            let is_qos = (subtype & 0x08) != 0;
            if is_qos {
                hdr_len += 2;
                if order {
                    hdr_len += 4;
                }
            }
            Some(hdr_len)
        }
        _ => None,
    }
}

/// Strips 32-bit Radiotap `F_DATAPAD` (`0x20`) alignment bytes between the 802.11 MAC header and payload.
pub fn strip_mpdu_datapad(mpdu: &[u8], has_datapad: bool) -> Cow<'_, [u8]> {
    if !has_datapad {
        return Cow::Borrowed(mpdu);
    }
    let Some(hdr_len) = mac_header_len(mpdu) else {
        return Cow::Borrowed(mpdu);
    };
    let pad = (4 - (hdr_len % 4)) % 4;
    if pad == 0 || mpdu.len() < hdr_len + pad {
        return Cow::Borrowed(mpdu);
    }
    let mut out = Vec::with_capacity(mpdu.len() - pad);
    out.extend_from_slice(&mpdu[..hdr_len]);
    out.extend_from_slice(&mpdu[hdr_len + pad..]);
    Cow::Owned(out)
}

/// Parses a raw packet with Radiotap header (`DLT_IEEE802_11_RADIO`) into a [`ParsedFrame`].
///
/// `prev_ampdu_ref` tracks the previous frame's Radiotap A-MPDU reference number so
/// aggregated subframes do not double-count PHY preamble overhead.
pub fn parse_80211_frame(
    raw_packet: &[u8],
    capture_ts_us: u64,
    prev_ampdu_ref: Option<u32>,
) -> Result<ParsedFrame, CoreError> {
    let rt = parse_radiotap(raw_packet)?;
    parse_80211_frame_with_radiotap(raw_packet, rt, capture_ts_us, prev_ampdu_ref)
}

pub(crate) fn parse_80211_frame_with_radiotap(
    raw_packet: &[u8],
    rt: RadiotapInfo,
    capture_ts_us: u64,
    prev_ampdu_ref: Option<u32>,
) -> Result<ParsedFrame, CoreError> {
    let mpdu_with_fcs = raw_packet.get(rt.header_len..).unwrap_or(&[]);
    if mpdu_with_fcs.len() < 10 {
        return Err(CoreError::TruncatedFrame("802.11 MAC header < 10 bytes"));
    }

    let mpdu_raw = if rt.has_fcs_at_end && mpdu_with_fcs.len() >= 14 {
        &mpdu_with_fcs[..mpdu_with_fcs.len() - 4]
    } else {
        mpdu_with_fcs
    };
    let mpdu_cow = strip_mpdu_datapad(mpdu_raw, rt.has_datapad);
    let mpdu = mpdu_cow.as_ref();
    let datapad_bytes = mpdu_raw.len().saturating_sub(mpdu.len());
    let on_air_bytes = if rt.has_fcs_at_end {
        mpdu_with_fcs.len()
    } else {
        mpdu_with_fcs.len() + 4
    }
    .saturating_sub(datapad_bytes);

    let fc = u16::from_le_bytes([mpdu[0], mpdu[1]]);
    let frame_type = ((fc >> 2) & 0x03) as u8;
    let subtype_raw = ((fc >> 4) & 0x0F) as u8;
    let to_ds = (fc & 0x0100) != 0;
    let from_ds = (fc & 0x0200) != 0;
    let retry = (fc & 0x0800) != 0;
    let protected = (fc & 0x4000) != 0;
    let order = (fc & 0x8000) != 0;

    let (kind, subtype) = FrameSubtype::from_type_subtype(frame_type, subtype_raw);

    let receiver = read_mac(mpdu, 4);
    let transmitter = if mpdu.len() >= 16 {
        read_mac(mpdu, 10)
    } else {
        None
    };
    let addr3 = if mpdu.len() >= 22 {
        read_mac(mpdu, 16)
    } else {
        None
    };

    let (sequence_number, fragment_number) = if kind != FrameKind::Control && mpdu.len() >= 24 {
        let seq_ctrl = u16::from_le_bytes([mpdu[22], mpdu[23]]);
        (Some(seq_ctrl >> 4), Some((seq_ctrl & 0x000F) as u8))
    } else {
        (None, None)
    };
    let qos_tid = if kind == FrameKind::Data
        && matches!(subtype, FrameSubtype::QosData | FrameSubtype::QosNull)
    {
        let qos_off = if to_ds && from_ds { 30usize } else { 24usize };
        if mpdu.len() >= qos_off + 2 {
            mpdu.get(qos_off).map(|b| b & 0x0F)
        } else {
            None
        }
    } else {
        None
    };

    let (bssid, station_mac) = match kind {
        FrameKind::Management => {
            let bss = addr3.filter(|m| !m.is_broadcast() && !m.is_multicast());
            let sta = if subtype == FrameSubtype::Beacon || subtype == FrameSubtype::ProbeResponse {
                None
            } else {
                transmitter.filter(|t| Some(*t) != bss).or_else(|| {
                    receiver.filter(|r| !r.is_broadcast() && !r.is_multicast() && Some(*r) != bss)
                })
            };
            (bss, sta)
        }
        FrameKind::Data => match (to_ds, from_ds) {
            (true, false) => (receiver, transmitter), // STA -> AP
            (false, true) => (
                transmitter,
                receiver.filter(|r| !r.is_broadcast() && !r.is_multicast()),
            ), // AP -> STA
            (false, false) => (addr3, transmitter.filter(|t| Some(*t) != addr3)), // IBSS
            (true, true) => (transmitter, receiver),  // WDS 4-address
        },
        FrameKind::Control => match subtype {
            FrameSubtype::PsPoll => (receiver, transmitter),
            _ => (None, None),
        },
    };

    let is_ampdu_subframe = matches!(
        (rt.ampdu_ref, prev_ampdu_ref),
        (Some(cur), Some(prev)) if cur != 0 && cur == prev
    );

    let airtime = calculate_frame_airtime(&rt, on_air_bytes, kind, is_ampdu_subframe);

    let mut beacon_tsf_us = None;
    let mut beacon_interval_tu = None;
    let mut reason_code = None;
    let mut status_code = None;
    let mut auth_algorithm = None;
    let mut auth_seq = None;
    let mut assoc_id = None;
    let mut action_category = None;
    let mut action_code = None;

    let htc_len = if order { 4usize } else { 0usize };
    let body_off = 24 + htc_len;
    if kind == FrameKind::Management && !protected && mpdu.len() >= body_off {
        match subtype {
            FrameSubtype::Beacon | FrameSubtype::ProbeResponse => {
                beacon_tsf_us = read_u64_le(mpdu, body_off);
                beacon_interval_tu = read_u16_le(mpdu, body_off + 8);
            }
            FrameSubtype::Deauth | FrameSubtype::Disassoc => {
                reason_code = read_u16_le(mpdu, body_off);
            }
            FrameSubtype::Auth => {
                auth_algorithm = read_u16_le(mpdu, body_off);
                auth_seq = read_u16_le(mpdu, body_off + 2);
                status_code = read_u16_le(mpdu, body_off + 4);
            }
            FrameSubtype::AssocResponse | FrameSubtype::ReassocResponse => {
                status_code = read_u16_le(mpdu, body_off + 2);
                assoc_id = read_u16_le(mpdu, body_off + 4).map(|raw| raw & 0x3FFF);
            }
            FrameSubtype::Action => {
                action_category = mpdu.get(body_off).copied();
                action_code = mpdu.get(body_off + 1).copied();
            }
            _ => {}
        }
    }

    let mut ies = None;
    if kind == FrameKind::Management && subtype.has_ies() && !protected && mpdu.len() >= 24 {
        let (fixed_len, privacy_bit) = match subtype {
            FrameSubtype::Beacon | FrameSubtype::ProbeResponse => {
                let cap = read_u16_le(mpdu, body_off + 10).unwrap_or(0);
                (12usize, (cap & 0x0010) != 0)
            }
            FrameSubtype::AssocRequest => (4usize, false),
            FrameSubtype::AssocResponse | FrameSubtype::ReassocResponse => (6usize, false),
            FrameSubtype::ReassocRequest => (10usize, false),
            _ => (0usize, false),
        };
        let ie_start = body_off + fixed_len;
        if ie_start <= mpdu.len() {
            ies = Some(parse_ies(&mpdu[ie_start..], privacy_bit));
        }
    }

    let (mut band, mut channel) = rt.band_and_channel();
    if let Some(ref parsed_ies) = ies {
        if channel == 0 {
            channel = parsed_ies
                .ds_channel
                .or(parsed_ies.ht_primary_channel)
                .or(parsed_ies.he_6ghz_primary_channel)
                .unwrap_or(0);
        }
        if band == Band::Unknown && channel > 0 {
            let has_6ghz_caps = parsed_ies.he_6ghz_primary_channel.is_some()
                || parsed_ies
                    .ies
                    .iter()
                    .any(|ie| ie.tag_id == 0xFF && ie.ext_id == Some(59));
            band = if has_6ghz_caps {
                Band::Band6Ghz
            } else {
                Band::from_channel(channel)
            };
        }
    }
    if band == Band::Unknown && channel > 0 {
        band = Band::from_channel(channel);
    }

    Ok(ParsedFrame {
        capture_ts_us,
        band,
        channel,
        rssi_dbm: rt.rssi_dbm,
        bad_fcs: rt.bad_fcs,
        has_fcs_at_end: rt.has_fcs_at_end,
        ampdu_ref: rt.ampdu_ref,
        kind,
        subtype,
        retry,
        to_ds,
        from_ds,
        protected,
        sequence_number,
        fragment_number,
        qos_tid,
        receiver,
        transmitter,
        bssid,
        station_mac,
        beacon_tsf_us,
        beacon_interval_tu,
        reason_code,
        status_code,
        auth_algorithm,
        auth_seq,
        assoc_id,
        action_category,
        action_code,
        on_air_bytes,
        airtime,
        ies,
        radiotap: rt,
    })
}
