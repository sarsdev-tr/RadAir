// SPDX-License-Identifier: GPL-3.0-or-later
//! Core 802.11 domain types shared across parsing, aggregation, observations and UI.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// 6-byte IEEE 802.11 MAC address.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MacAddr(pub [u8; 6]);

/// First 10 hex nibbles (`MAC[0..5]`, 40 bits) used for Multi-BSSID physical AP radio grouping
/// (`ApGroupingStrategyFirst10NibbleSame`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PhysicalApKey(pub [u8; 5]);

impl MacAddr {
    pub const ZERO: MacAddr = MacAddr([0x00; 6]);

    pub fn oui(self) -> [u8; 3] {
        [self.0[0], self.0[1], self.0[2]]
    }

    pub fn physical_ap_key(self) -> PhysicalApKey {
        PhysicalApKey([self.0[0], self.0[1], self.0[2], self.0[3], self.0[4]])
    }

    pub fn is_broadcast(self) -> bool {
        self.0 == [0xFF; 6]
    }

    pub fn is_multicast(self) -> bool {
        (self.0[0] & 0x01) != 0
    }

    pub fn is_locally_administered(self) -> bool {
        (self.0[0] & 0x02) != 0
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

impl fmt::Debug for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for MacAddr {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.chars()
            .any(|c| !c.is_ascii_hexdigit() && !matches!(c, ':' | '-' | '.' | ' ' | '\t'))
        {
            return Err("invalid character in MAC address");
        }
        let hex: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        if hex.len() != 12 {
            return Err("MAC address must contain 12 hex digits");
        }
        let mut bytes = [0u8; 6];
        for (i, slot) in bytes.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
                .map_err(|_| "invalid hex byte in MAC address")?;
        }
        Ok(MacAddr(bytes))
    }
}

impl fmt::Display for PhysicalApKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:*",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4]
        )
    }
}

impl fmt::Debug for PhysicalApKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// RF frequency band.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Band {
    Band24Ghz,
    Band5Ghz,
    Band6Ghz,
    Unknown,
}

impl Band {
    /// Converts a center frequency in MHz to `(Band, channel_number)`.
    pub fn from_freq_mhz(freq: u16) -> (Band, u8) {
        match freq {
            2412..=2472 => {
                let ch = ((freq - 2407) / 5) as u8;
                (Band::Band24Ghz, ch)
            }
            2484 => (Band::Band24Ghz, 14),
            5160..=5885 => {
                let ch = ((freq - 5000) / 5) as u8;
                (Band::Band5Ghz, ch)
            }
            5955..=7115 => {
                let ch = ((freq - 5950) / 5) as u8;
                (Band::Band6Ghz, ch)
            }
            5935 => (Band::Band6Ghz, 2), // 6 GHz PSC Ch 2 special case
            _ => (Band::Unknown, 0),
        }
    }

    /// Infers the RF band from an IEEE 802.11 channel number when frequency is unavailable.
    pub fn from_channel(channel: u8) -> Band {
        match channel {
            1..=14 => Band::Band24Ghz,
            32..=177 => Band::Band5Ghz,
            _ => Band::Unknown,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Band::Band24Ghz => "2.4 GHz",
            Band::Band5Ghz => "5 GHz",
            Band::Band6Ghz => "6 GHz",
            Band::Unknown => "Unknown",
        }
    }
}

/// 802.11 PHY generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PhyMode {
    Dsss11b,
    Ofdm11g,
    Ofdm11a,
    Ht11n,
    Vht11ac,
    He11ax,
    Eht11be,
}

impl PhyMode {
    pub fn short_label(self) -> &'static str {
        match self {
            PhyMode::Dsss11b => "11b",
            PhyMode::Ofdm11g => "11g",
            PhyMode::Ofdm11a => "11a",
            PhyMode::Ht11n => "11n (HT)",
            PhyMode::Vht11ac => "11ac (VHT)",
            PhyMode::He11ax => "11ax (HE)",
            PhyMode::Eht11be => "11be (EHT)",
        }
    }
}

/// High-level 802.11 MAC frame type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FrameKind {
    Management,
    Control,
    Data,
}

impl FrameKind {
    pub fn label(self) -> &'static str {
        match self {
            FrameKind::Management => "Mgmt",
            FrameKind::Control => "Ctrl",
            FrameKind::Data => "Data",
        }
    }
}

/// Specific 802.11 MAC frame subtype.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FrameSubtype {
    AssocRequest,
    AssocResponse,
    ReassocRequest,
    ReassocResponse,
    ProbeRequest,
    ProbeResponse,
    Beacon,
    Atim,
    Disassoc,
    Auth,
    Deauth,
    Action,
    BlockAckReq,
    BlockAck,
    PsPoll,
    Rts,
    Cts,
    Ack,
    CfEnd,
    Data,
    NullData,
    QosData,
    QosNull,
    Other(u8, u8),
}

impl FrameSubtype {
    pub fn from_type_subtype(frame_type: u8, subtype: u8) -> (FrameKind, Self) {
        match frame_type {
            0 => (
                FrameKind::Management,
                match subtype {
                    0 => Self::AssocRequest,
                    1 => Self::AssocResponse,
                    2 => Self::ReassocRequest,
                    3 => Self::ReassocResponse,
                    4 => Self::ProbeRequest,
                    5 => Self::ProbeResponse,
                    8 => Self::Beacon,
                    9 => Self::Atim,
                    10 => Self::Disassoc,
                    11 => Self::Auth,
                    12 => Self::Deauth,
                    13 => Self::Action,
                    other => Self::Other(0, other),
                },
            ),
            1 => (
                FrameKind::Control,
                match subtype {
                    8 => Self::BlockAckReq,
                    9 => Self::BlockAck,
                    10 => Self::PsPoll,
                    11 => Self::Rts,
                    12 => Self::Cts,
                    13 => Self::Ack,
                    14 => Self::CfEnd,
                    other => Self::Other(1, other),
                },
            ),
            2 => (
                FrameKind::Data,
                match subtype {
                    0 => Self::Data,
                    4 => Self::NullData,
                    8 => Self::QosData,
                    12 => Self::QosNull,
                    other => Self::Other(2, other),
                },
            ),
            other_t => (FrameKind::Management, Self::Other(other_t, subtype)),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::AssocRequest => "Assoc Req",
            Self::AssocResponse => "Assoc Resp",
            Self::ReassocRequest => "Reassoc Req",
            Self::ReassocResponse => "Reassoc Resp",
            Self::ProbeRequest => "Probe Req",
            Self::ProbeResponse => "Probe Resp",
            Self::Beacon => "Beacon",
            Self::Atim => "ATIM",
            Self::Disassoc => "Disassoc",
            Self::Auth => "Auth",
            Self::Deauth => "Deauth",
            Self::Action => "Action",
            Self::BlockAckReq => "BlockAckReq",
            Self::BlockAck => "BlockAck",
            Self::PsPoll => "PS-Poll",
            Self::Rts => "RTS",
            Self::Cts => "CTS",
            Self::Ack => "ACK",
            Self::CfEnd => "CF-End",
            Self::Data => "Data",
            Self::NullData => "Null Data",
            Self::QosData => "QoS Data",
            Self::QosNull => "QoS Null",
            Self::Other(_, _) => "802.11 Frame",
        }
    }

    pub fn has_ies(self) -> bool {
        matches!(
            self,
            Self::Beacon
                | Self::ProbeResponse
                | Self::ProbeRequest
                | Self::AssocRequest
                | Self::AssocResponse
                | Self::ReassocRequest
                | Self::ReassocResponse
        )
    }
}

/// Filtering strategy for frames carrying Radiotap Bad FCS (`0x40`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum FcsFilterMode {
    #[default]
    AcceptValidOnly,
    AcceptEverything,
    AcceptCorruptOnly,
}

/// Overall BSS security posture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SecurityLevel {
    Unknown,
    Open,
    Owe,
    Wep,
    Wpa1Tkip,
    Wpa2Personal,
    Wpa2Enterprise,
    Wpa3PersonalSae,
    Wpa3Enterprise,
}

impl SecurityLevel {
    pub fn label(self) -> &'static str {
        match self {
            SecurityLevel::Unknown => "Unknown",
            SecurityLevel::Open => "Open",
            SecurityLevel::Owe => "OWE",
            SecurityLevel::Wep => "WEP",
            SecurityLevel::Wpa1Tkip => "WPA1-TKIP",
            SecurityLevel::Wpa2Personal => "WPA2-PSK",
            SecurityLevel::Wpa2Enterprise => "WPA2-ENT",
            SecurityLevel::Wpa3PersonalSae => "WPA3-SAE",
            SecurityLevel::Wpa3Enterprise => "WPA3-ENT",
        }
    }

    pub fn is_weak(self) -> bool {
        matches!(
            self,
            SecurityLevel::Open | SecurityLevel::Wep | SecurityLevel::Wpa1Tkip
        )
    }
}

/// Cipher suite inside RSN (`0x30`) or WPA1 (`00:50:F2:01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CipherSuite {
    UseGroup,
    Wep40,
    Tkip,
    Ccmp128,
    Wep104,
    BipCmac128,
    Gcmp128,
    Gcmp256,
    Ccmp256,
    VendorSpecific([u8; 4]),
}

/// Authentication and Key Management (AKM) suite (`Encryption/KeyManagement` from Acrylic REA).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AkmSuite {
    Dot1X,
    Psk,
    FtDot1X,
    FtPsk,
    Dot1XSha256,
    PskSha256,
    Tdls,
    Sae,
    FtSae,
    SuiteB192,
    FtDot1XSha384,
    FilsSha256,
    FilsSha384,
    FtFilsSha256,
    FtFilsSha384,
    Owe,
    SaeExtKey,
    FtSaeExtKey,
    VendorSpecific([u8; 4]),
}

/// 802.11 protocol amendments supported by an AP (`AmendmentType` from WiFi Explorer Pro REA).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmendmentFlags {
    pub dot11d: bool, // Country
    pub dot11e: bool, // WMM / QBSS / QoS
    pub dot11h: bool, // Spectrum / TPC / Power Constraint
    pub dot11i: bool, // RSN / WPA2+
    pub dot11k: bool, // Radio Resource Measurement
    pub dot11r: bool, // Fast BSS Transition (MDIE / FT)
    pub dot11u: bool, // Interworking / Hotspot 2.0
    pub dot11v: bool, // BSS Transition Management (ExtCaps bit 19)
    pub dot11w: bool, // Protected Management Frames (MFP)
}

impl AmendmentFlags {
    pub fn to_tags(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.dot11d {
            out.push("11d");
        }
        if self.dot11e {
            out.push("11e");
        }
        if self.dot11h {
            out.push("11h");
        }
        if self.dot11i {
            out.push("11i");
        }
        if self.dot11k {
            out.push("11k");
        }
        if self.dot11r {
            out.push("11r");
        }
        if self.dot11u {
            out.push("11u");
        }
        if self.dot11v {
            out.push("11v");
        }
        if self.dot11w {
            out.push("11w");
        }
        out
    }
}
