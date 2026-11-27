// SPDX-License-Identifier: GPL-3.0-or-later
//! IEEE 802.11 Information Element (`0x00..=0xFF` & `0xFF` Extension) parser.

use crate::model::{AkmSuite, AmendmentFlags, CipherSuite, MacAddr, PhyMode, SecurityLevel};
use crate::vendor_ie::{DecodedVendorIe, decode_vendor_ie};

/// Virtual non-transmitted BSSID carried inside an IEEE 802.11 Multiple BSSID (`0x47`) element
/// (mandatory for multi-SSID Wi-Fi 6E / 6 GHz and Wi-Fi 7 beacons).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonTransmittedBssidProfile {
    pub max_bssid_indicator: u8,
    pub bssid_index: u8,
    pub ssid: String,
    pub is_hidden_ssid: bool,
    pub security: SecurityLevel,
    pub mfp_required: bool,
}

/// Computes a non-transmitted BSSID MAC per IEEE 802.11-2020 §9.4.2.46.
pub fn derive_nontransmitted_bssid(
    ref_bssid: MacAddr,
    max_bssid_indicator: u8,
    bssid_index: u8,
) -> MacAddr {
    let n = max_bssid_indicator.clamp(1, 8);
    let modulus = 1u16 << n;
    let mask = (modulus - 1) as u8;
    let base_low = ref_bssid.0[5] & !mask;
    let low = ((u16::from(ref_bssid.0[5] & mask) + u16::from(bssid_index)) % modulus) as u8;
    let mut out = ref_bssid.0;
    out[5] = base_low | (low & mask);
    MacAddr(out)
}

/// Named IEEE 802.11 Information Element identifiers (`MetaGeek` + `WiFi Explorer Pro` + `Acrylic` REA).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IeId {
    Ssid,
    SupportedRates,
    DsssParameterSet,
    Tim,
    Country,
    QbssLoad,
    EdcaParameterSet,
    PowerConstraint,
    TpcReport,
    ChannelSwitchAnnouncement,
    Quiet,
    ErpInfo,
    HtCapabilities,
    Rsn,
    ExtendedSupportedRates,
    ApChannelReport,
    NeighborReport,
    MobilityDomainMdie,
    FastBssTransitionFtie,
    HtOperation,
    SecondaryChannelOffset,
    RrmEnabledCapabilities,
    MultipleBssid,
    OverlappingBssScanParams,
    Mmie,
    BssMaxIdlePeriod,
    Interworking,
    AdvertisementProtocol,
    QosMapSet,
    RoamingConsortium,
    MeshConfiguration,
    MeshId,
    ExtendedCapabilities,
    AgereProprietary(u8),
    CiscoCcx1CkipDeviceName,
    CiscoProprietary(u8),
    SymbolProprietary(u8),
    VhtCapabilities,
    VhtOperation,
    ExtendedBssLoad,
    WideBandwidthChannelSwitch,
    TxPowerEnvelope,
    ChannelSwitchWrapper,
    ReducedNeighborReport,
    Twt,
    PhilipsProprietary,
    VendorSpecific,
    FilsIndication,
    RsnExtension,
    Extension,
    Unknown(u8),
}

impl IeId {
    pub fn from_u8(id: u8) -> Self {
        match id {
            0x00 => Self::Ssid,
            0x01 => Self::SupportedRates,
            0x03 => Self::DsssParameterSet,
            0x05 => Self::Tim,
            0x07 => Self::Country,
            0x0B => Self::QbssLoad,
            0x0C => Self::EdcaParameterSet,
            0x20 => Self::PowerConstraint,
            0x23 => Self::TpcReport,
            0x25 => Self::ChannelSwitchAnnouncement,
            0x28 => Self::Quiet,
            0x2A => Self::ErpInfo,
            0x2D => Self::HtCapabilities,
            0x30 => Self::Rsn,
            0x32 => Self::ExtendedSupportedRates,
            0x33 => Self::ApChannelReport,
            0x34 => Self::NeighborReport,
            0x36 => Self::MobilityDomainMdie,
            0x37 => Self::FastBssTransitionFtie,
            0x3D => Self::HtOperation,
            0x3E => Self::SecondaryChannelOffset,
            0x46 => Self::RrmEnabledCapabilities,
            0x47 => Self::MultipleBssid,
            0x4A => Self::OverlappingBssScanParams,
            0x4C => Self::Mmie,
            0x5A => Self::BssMaxIdlePeriod,
            0x6B => Self::Interworking,
            0x6C => Self::AdvertisementProtocol,
            0x6E => Self::QosMapSet,
            0x6F => Self::RoamingConsortium,
            0x71 => Self::MeshConfiguration,
            0x72 => Self::MeshId,
            0x7F => Self::ExtendedCapabilities,
            0x80 | 0x81 => Self::AgereProprietary(id),
            0x85 => Self::CiscoCcx1CkipDeviceName,
            0x86 | 0x87 | 0x88 | 0x95 | 0x96 => Self::CiscoProprietary(id),
            0xAD | 0xB0 | 0xB2 | 0xB3 => Self::SymbolProprietary(id),
            0xBF => Self::VhtCapabilities,
            0xC0 => Self::VhtOperation,
            0xC1 => Self::ExtendedBssLoad,
            0xC2 => Self::WideBandwidthChannelSwitch,
            0xC3 => Self::TxPowerEnvelope,
            0xC4 => Self::ChannelSwitchWrapper,
            0xC9 => Self::ReducedNeighborReport,
            0xD8 => Self::Twt,
            0xDB => Self::PhilipsProprietary,
            0xDD => Self::VendorSpecific,
            0xF0 => Self::FilsIndication,
            0xF4 => Self::RsnExtension,
            0xFF => Self::Extension,
            other => Self::Unknown(other),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Ssid => "SSID",
            Self::SupportedRates => "Supported Rates",
            Self::DsssParameterSet => "DSSS Parameter Set",
            Self::Tim => "TIM",
            Self::Country => "Country (802.11d)",
            Self::QbssLoad => "QBSS Load",
            Self::EdcaParameterSet => "EDCA Parameter Set",
            Self::PowerConstraint => "Power Constraint",
            Self::TpcReport => "TPC Report",
            Self::ChannelSwitchAnnouncement => "Channel Switch Announcement",
            Self::Quiet => "Quiet",
            Self::ErpInfo => "ERP Information",
            Self::HtCapabilities => "HT Capabilities (802.11n)",
            Self::Rsn => "RSN (WPA2/WPA3 Security)",
            Self::ExtendedSupportedRates => "Extended Supported Rates",
            Self::ApChannelReport => "AP Channel Report",
            Self::NeighborReport => "Neighbor Report (802.11k)",
            Self::MobilityDomainMdie => "Mobility Domain (802.11r)",
            Self::FastBssTransitionFtie => "Fast BSS Transition (802.11r)",
            Self::HtOperation => "HT Operation (802.11n)",
            Self::SecondaryChannelOffset => "Secondary Channel Offset",
            Self::RrmEnabledCapabilities => "RRM Enabled Capabilities (802.11k)",
            Self::MultipleBssid => "Multiple BSSID",
            Self::OverlappingBssScanParams => "OBSS Scan Parameters",
            Self::Mmie => "Management MIC (802.11w)",
            Self::BssMaxIdlePeriod => "BSS Max Idle Period",
            Self::Interworking => "Interworking (802.11u)",
            Self::AdvertisementProtocol => "Advertisement Protocol",
            Self::QosMapSet => "QoS Map Set",
            Self::RoamingConsortium => "Roaming Consortium",
            Self::MeshConfiguration => "Mesh Configuration",
            Self::MeshId => "Mesh ID",
            Self::ExtendedCapabilities => "Extended Capabilities",
            Self::AgereProprietary(_) => "Agere Proprietary",
            Self::CiscoCcx1CkipDeviceName => "Cisco CCX1 AP Device Name",
            Self::CiscoProprietary(_) => "Cisco CCX/Proprietary",
            Self::SymbolProprietary(_) => "Symbol Proprietary",
            Self::VhtCapabilities => "VHT Capabilities (802.11ac)",
            Self::VhtOperation => "VHT Operation (802.11ac)",
            Self::ExtendedBssLoad => "Extended BSS Load",
            Self::WideBandwidthChannelSwitch => "Wide BW Channel Switch",
            Self::TxPowerEnvelope => "VHT Transmit Power Envelope",
            Self::ChannelSwitchWrapper => "Channel Switch Wrapper",
            Self::ReducedNeighborReport => "Reduced Neighbor Report (6 GHz Discovery)",
            Self::Twt => "Target Wake Time (TWT)",
            Self::PhilipsProprietary => "Philips Proprietary",
            Self::VendorSpecific => "Vendor Specific (0xDD)",
            Self::FilsIndication => "FILS Indication",
            Self::RsnExtension => "RSN Extension (RSNXE / H2E)",
            Self::Extension => "Extension IE (0xFF)",
            Self::Unknown(_) => "Unknown / Reserved IE",
        }
    }
}

/// Extension sub-IE identifiers (`tag_id == 0xFF`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IeExtId {
    HeCapabilities,
    HeOperation,
    UoraParameterSet,
    MuEdcaParameterSet,
    SpatialReuseParameterSet,
    HeBssLoad,
    BssColorChangeAnnouncement,
    He6GhzBandCapabilities,
    EhtOperation,
    MultiLink,
    EhtCapabilities,
    MultiLinkTrafficIndication,
    Unknown(u8),
}

impl IeExtId {
    pub fn from_u8(ext_id: u8) -> Self {
        match ext_id {
            35 => Self::HeCapabilities,
            36 => Self::HeOperation,
            37 => Self::UoraParameterSet,
            38 => Self::MuEdcaParameterSet,
            39 => Self::SpatialReuseParameterSet,
            42 => Self::HeBssLoad,
            43 => Self::BssColorChangeAnnouncement,
            59 => Self::He6GhzBandCapabilities,
            106 => Self::EhtOperation,
            107 => Self::MultiLink,
            108 => Self::EhtCapabilities,
            110 => Self::MultiLinkTrafficIndication,
            other => Self::Unknown(other),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::HeCapabilities => "HE Capabilities (802.11ax)",
            Self::HeOperation => "HE Operation (802.11ax)",
            Self::UoraParameterSet => "UORA Parameter Set",
            Self::MuEdcaParameterSet => "MU EDCA Parameter Set",
            Self::SpatialReuseParameterSet => "Spatial Reuse Parameter Set",
            Self::HeBssLoad => "HE BSS Load",
            Self::BssColorChangeAnnouncement => "BSS Color Change Announcement",
            Self::He6GhzBandCapabilities => "HE 6 GHz Band Capabilities",
            Self::EhtOperation => "EHT Operation (802.11be)",
            Self::MultiLink => "Multi-Link Operation (Wi-Fi 7 MLO)",
            Self::EhtCapabilities => "EHT Capabilities (802.11be)",
            Self::MultiLinkTrafficIndication => "Multi-Link Traffic Indication",
            Self::Unknown(_) => "Unknown Extension IE",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct QbssLoad {
    pub station_count: u16,
    pub utilization_raw: u8,
    pub utilization_pct: f32,
    pub avail_admission_cap: u16,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SecurityInfo {
    pub privacy_bit: bool,
    pub has_wpa1: bool,
    pub has_rsn: bool,
    pub mfp_capable: bool,
    pub mfp_required: bool,
    pub group_cipher: Option<CipherSuite>,
    pub group_mgmt_cipher: Option<CipherSuite>,
    pub pairwise_ciphers: Vec<CipherSuite>,
    pub akm_suites: Vec<AkmSuite>,
    pub level: Option<SecurityLevel>,
}

impl SecurityInfo {
    pub fn resolved_level(&self) -> SecurityLevel {
        if let Some(level) = self.level {
            return level;
        }
        if !self.has_rsn && !self.has_wpa1 {
            return if self.privacy_bit {
                SecurityLevel::Wep
            } else {
                SecurityLevel::Open
            };
        }
        if self.has_rsn {
            if self.akm_suites.contains(&AkmSuite::Owe) {
                return SecurityLevel::Owe;
            }
            let has_sae = self.akm_suites.iter().any(|a| {
                matches!(
                    a,
                    AkmSuite::Sae | AkmSuite::FtSae | AkmSuite::SaeExtKey | AkmSuite::FtSaeExtKey
                )
            });
            let has_psk = self
                .akm_suites
                .iter()
                .any(|a| matches!(a, AkmSuite::Psk | AkmSuite::FtPsk | AkmSuite::PskSha256));
            if has_sae && has_psk {
                return SecurityLevel::Wpa2Wpa3Transition;
            }
            if has_sae {
                return SecurityLevel::Wpa3PersonalSae;
            }
            if self.akm_suites.contains(&AkmSuite::SuiteB192)
                || self.akm_suites.contains(&AkmSuite::FtDot1XSha384)
                || (self.akm_suites.contains(&AkmSuite::Dot1XSha256) && self.mfp_required)
            {
                return SecurityLevel::Wpa3Enterprise;
            }
            if self.akm_suites.contains(&AkmSuite::Dot1X)
                || self.akm_suites.contains(&AkmSuite::FtDot1X)
                || self.akm_suites.contains(&AkmSuite::Dot1XSha256)
            {
                return SecurityLevel::Wpa2Enterprise;
            }
            return SecurityLevel::Wpa2Personal;
        }
        SecurityLevel::Wpa1Tkip
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedIe {
    pub tag_id: u8,
    pub ext_id: Option<u8>,
    pub name: String,
    pub raw_payload: Vec<u8>,
    pub summary: String,
}

#[derive(Debug, Clone, Default)]
pub struct ParsedIeList {
    pub ssid: Option<String>,
    pub is_hidden_ssid: bool,
    pub ds_channel: Option<u8>,
    pub ht_primary_channel: Option<u8>,
    pub he_6ghz_primary_channel: Option<u8>,
    pub channel_width_mhz: u16,
    pub ht_secondary_offset: u8,
    pub max_phy: Option<PhyMode>,
    pub country_code: Option<String>,
    pub qbss_load: Option<QbssLoad>,
    pub security: SecurityInfo,
    pub amendments: AmendmentFlags,
    pub ap_hostname: Option<String>,
    pub bss_color: Option<u8>,
    pub mld_mac: Option<MacAddr>,
    pub mld_link_id: Option<u8>,
    pub mld_emlsr_capable: bool,
    pub eht_disabled_subchannel_bitmap: Option<u16>,
    pub non_transmitted_bssids: Vec<NonTransmittedBssidProfile>,
    pub ies: Vec<DecodedIe>,
    pub vendor_ies: Vec<DecodedVendorIe>,
    pub ie_truncated: bool,
}

fn parse_cipher(suite: [u8; 4]) -> CipherSuite {
    if suite[0..3] == [0x00, 0x0F, 0xAC] || suite[0..3] == [0x00, 0x50, 0xF2] {
        match suite[3] {
            0 => CipherSuite::UseGroup,
            1 => CipherSuite::Wep40,
            2 => CipherSuite::Tkip,
            4 => CipherSuite::Ccmp128,
            5 => CipherSuite::Wep104,
            6 => CipherSuite::BipCmac128,
            8 => CipherSuite::Gcmp128,
            9 => CipherSuite::Gcmp256,
            10 => CipherSuite::Ccmp256,
            11 => CipherSuite::BipGmac128,
            12 => CipherSuite::BipGmac256,
            13 => CipherSuite::BipCmac256,
            _ => CipherSuite::VendorSpecific(suite),
        }
    } else {
        CipherSuite::VendorSpecific(suite)
    }
}

fn parse_akm(suite: [u8; 4]) -> AkmSuite {
    if suite[0..3] == [0x00, 0x0F, 0xAC] || suite[0..3] == [0x00, 0x50, 0xF2] {
        match suite[3] {
            1 => AkmSuite::Dot1X,
            2 => AkmSuite::Psk,
            3 => AkmSuite::FtDot1X,
            4 => AkmSuite::FtPsk,
            5 => AkmSuite::Dot1XSha256,
            6 => AkmSuite::PskSha256,
            7 => AkmSuite::Tdls,
            8 => AkmSuite::Sae,
            9 => AkmSuite::FtSae,
            12 => AkmSuite::SuiteB192,
            13 => AkmSuite::FtDot1XSha384,
            14 => AkmSuite::FilsSha256,
            15 => AkmSuite::FilsSha384,
            16 => AkmSuite::FtFilsSha256,
            17 => AkmSuite::FtFilsSha384,
            18 => AkmSuite::Owe,
            24 => AkmSuite::SaeExtKey,
            25 => AkmSuite::FtSaeExtKey,
            _ => AkmSuite::VendorSpecific(suite),
        }
    } else {
        AkmSuite::VendorSpecific(suite)
    }
}

fn parse_group_pairwise_akm(payload: &[u8], sec: &mut SecurityInfo) -> Option<usize> {
    if payload.len() < 2 {
        return None;
    }
    let mut off = 2usize; // skip 2B version
    if off + 4 <= payload.len() {
        let g = [
            payload[off],
            payload[off + 1],
            payload[off + 2],
            payload[off + 3],
        ];
        sec.group_cipher = Some(parse_cipher(g));
        off += 4;
    }
    if off + 2 <= payload.len() {
        let pw_cnt = usize::from(u16::from_le_bytes([payload[off], payload[off + 1]]));
        off += 2;
        for _ in 0..pw_cnt {
            if off + 4 > payload.len() {
                break;
            }
            let c = [
                payload[off],
                payload[off + 1],
                payload[off + 2],
                payload[off + 3],
            ];
            sec.pairwise_ciphers.push(parse_cipher(c));
            off += 4;
        }
    }
    if off + 2 <= payload.len() {
        let akm_cnt = usize::from(u16::from_le_bytes([payload[off], payload[off + 1]]));
        off += 2;
        for _ in 0..akm_cnt {
            if off + 4 > payload.len() {
                break;
            }
            let a = [
                payload[off],
                payload[off + 1],
                payload[off + 2],
                payload[off + 3],
            ];
            sec.akm_suites.push(parse_akm(a));
            off += 4;
        }
    }
    Some(off)
}

fn parse_rsn_body(payload: &[u8], sec: &mut SecurityInfo) -> String {
    let Some(mut off) = parse_group_pairwise_akm(payload, sec) else {
        return "Malformed RSN".into();
    };
    sec.has_rsn = true;
    if off + 2 <= payload.len() {
        let caps = u16::from_le_bytes([payload[off], payload[off + 1]]);
        sec.mfp_required = (caps & 0x0040) != 0;
        sec.mfp_capable = (caps & 0x0080) != 0;
        off += 2;
        if off + 2 <= payload.len() {
            let pmkid_cnt = usize::from(u16::from_le_bytes([payload[off], payload[off + 1]]));
            off = off
                .saturating_add(2)
                .saturating_add(pmkid_cnt.saturating_mul(16));
            if off + 4 <= payload.len() {
                let gmc = [
                    payload[off],
                    payload[off + 1],
                    payload[off + 2],
                    payload[off + 3],
                ];
                sec.group_mgmt_cipher = Some(parse_cipher(gmc));
            }
        }
    }
    format!(
        "{:?} (MFP={})",
        sec.resolved_level(),
        if sec.mfp_required {
            "Required"
        } else if sec.mfp_capable {
            "Capable"
        } else {
            "None"
        }
    )
}

/// Parses a slice of TLV-encoded Information Elements from a management frame body.
pub fn parse_ies(ie_bytes: &[u8], privacy_bit: bool) -> ParsedIeList {
    let mut out = ParsedIeList {
        channel_width_mhz: 20,
        security: SecurityInfo {
            privacy_bit,
            ..Default::default()
        },
        ..Default::default()
    };

    let mut mbssid_inherit: Vec<(usize, bool)> = Vec::new();
    let mut pos = 0usize;
    while pos + 2 <= ie_bytes.len() && out.ies.len() < 128 {
        let tag_id = ie_bytes[pos];
        let len = usize::from(ie_bytes[pos + 1]);
        pos += 2;
        if pos + len > ie_bytes.len() {
            out.ie_truncated = true;
            break;
        }
        let payload = &ie_bytes[pos..pos + len];
        pos += len;

        let ie_kind = IeId::from_u8(tag_id);
        let mut ext_id_opt = None;
        let mut name = ie_kind.name().to_owned();
        let summary: String;

        match ie_kind {
            IeId::Ssid => {
                let all_null = payload.is_empty() || payload.iter().all(|&b| b == 0);
                if all_null {
                    out.is_hidden_ssid = true;
                    out.ssid = Some("<Hidden SSID>".into());
                    summary = "<Hidden SSID>".into();
                } else {
                    let s: String = String::from_utf8_lossy(payload).chars().take(64).collect();
                    out.ssid = Some(s.clone());
                    summary = s;
                }
            }
            IeId::DsssParameterSet => {
                if let Some(&ch) = payload.first() {
                    out.ds_channel = Some(ch);
                    summary = format!("Channel {ch}");
                } else {
                    summary = "Empty".into();
                }
            }
            IeId::Country => {
                out.amendments.dot11d = true;
                let cc = if payload.len() >= 2 {
                    String::from_utf8_lossy(&payload[0..2]).trim().to_owned()
                } else {
                    String::new()
                };
                if !cc.is_empty() {
                    out.country_code = Some(cc.clone());
                }
                summary = format!("Country={cc}");
            }
            IeId::QbssLoad => {
                out.amendments.dot11e = true;
                if payload.len() >= 5 {
                    let sta = u16::from_le_bytes([payload[0], payload[1]]);
                    let util_raw = payload[2];
                    let util_pct = (f32::from(util_raw) / 255.0) * 100.0;
                    let avail = u16::from_le_bytes([payload[3], payload[4]]);
                    out.qbss_load = Some(QbssLoad {
                        station_count: sta,
                        utilization_raw: util_raw,
                        utilization_pct: util_pct,
                        avail_admission_cap: avail,
                    });
                    summary = format!("{sta} stations, {util_pct:.1}% channel load");
                } else {
                    summary = "Short QBSS".into();
                }
            }
            IeId::PowerConstraint | IeId::TpcReport | IeId::Quiet => {
                out.amendments.dot11h = true;
                summary = format!("{} bytes", payload.len());
            }
            IeId::HtCapabilities => {
                out.max_phy = Some(
                    out.max_phy
                        .map_or(PhyMode::Ht11n, |p| p.max(PhyMode::Ht11n)),
                );
                if payload.len() >= 2 {
                    let cap = u16::from_le_bytes([payload[0], payload[1]]);
                    if (cap & 0x0002) != 0 && out.channel_width_mhz < 40 {
                        out.channel_width_mhz = 40;
                    }
                    summary = format!("40MHz={}", (cap & 0x0002) != 0);
                } else {
                    summary = "Truncated HT Caps".into();
                }
            }
            IeId::HtOperation => {
                out.max_phy = Some(
                    out.max_phy
                        .map_or(PhyMode::Ht11n, |p| p.max(PhyMode::Ht11n)),
                );
                if payload.len() >= 2 {
                    let prim = payload[0];
                    let sec_off = payload[1] & 0x03;
                    out.ht_primary_channel = Some(prim);
                    out.ht_secondary_offset = sec_off;
                    if sec_off != 0 && out.channel_width_mhz < 40 {
                        out.channel_width_mhz = 40;
                    } else if sec_off == 0 && out.channel_width_mhz == 40 {
                        out.channel_width_mhz = 20;
                    }
                    summary = format!("Primary CH {prim}, SecondaryOffset={sec_off}");
                } else {
                    summary = "Short HT Op".into();
                }
            }
            IeId::Rsn => {
                out.amendments.dot11i = true;
                summary = parse_rsn_body(payload, &mut out.security);
            }
            IeId::MobilityDomainMdie | IeId::FastBssTransitionFtie => {
                out.amendments.dot11r = true;
                summary = format!("Fast BSS Transition ({} bytes)", payload.len());
            }
            IeId::NeighborReport | IeId::RrmEnabledCapabilities => {
                out.amendments.dot11k = true;
                summary = "RRM / Neighbor Measurement".into();
            }
            IeId::MultipleBssid => {
                if let Some(&max_ind) = payload.first()
                    && (1..=8).contains(&max_ind)
                {
                    let mut sub_off = 1usize;
                    let mut decoded_cnt = 0usize;
                    while sub_off + 2 <= payload.len() {
                        let sub_id = payload[sub_off];
                        let sub_len = usize::from(payload[sub_off + 1]);
                        sub_off += 2;
                        if sub_off + sub_len > payload.len() {
                            break;
                        }
                        let sub_body = &payload[sub_off..sub_off + sub_len];
                        sub_off += sub_len;
                        // Subelement ID 0 = Nontransmitted BSSID Profile
                        if sub_id == 0 {
                            let mut inner_off = 0usize;
                            let mut privacy = false;
                            let mut ssid_opt: Option<String> = None;
                            let mut hidden = false;
                            let mut bssid_idx: Option<u8> = None;
                            let mut sec = SecurityInfo::default();
                            let mut saw_sec_ie = false;
                            let mut rsn_excluded = false;
                            while inner_off + 2 <= sub_body.len() {
                                let t_id = sub_body[inner_off];
                                let t_len = usize::from(sub_body[inner_off + 1]);
                                inner_off += 2;
                                if inner_off + t_len > sub_body.len() {
                                    break;
                                }
                                let t_body = &sub_body[inner_off..inner_off + t_len];
                                inner_off += t_len;
                                match t_id {
                                    0x53 if t_body.len() >= 2 => {
                                        let cap = u16::from_le_bytes([t_body[0], t_body[1]]);
                                        privacy = (cap & 0x0010) != 0;
                                    }
                                    0x00 => {
                                        if t_body.is_empty() || t_body.iter().all(|&b| b == 0) {
                                            hidden = true;
                                            ssid_opt = Some(String::from("<Hidden SSID>"));
                                        } else {
                                            ssid_opt =
                                                Some(String::from_utf8_lossy(t_body).into_owned());
                                        }
                                    }
                                    0x55 if !t_body.is_empty() => {
                                        bssid_idx = Some(t_body[0]);
                                    }
                                    0x30 => {
                                        saw_sec_ie = true;
                                        let _ = parse_rsn_body(t_body, &mut sec);
                                    }
                                    0xDD if t_body.len() >= 4
                                        && t_body[0..3] == [0x00, 0x50, 0xF2]
                                        && t_body[3] == 0x01 =>
                                    {
                                        saw_sec_ie = true;
                                        sec.has_wpa1 = true;
                                    }
                                    0xFF if t_body.first() == Some(&56) => {
                                        // Non-Inheritance (802.11ax/be): [ext_id=56, elem_len, elem_ids..., ext_len, ext_ids...]
                                        if let Some(&elem_len) = t_body.get(1)
                                            && t_body
                                                .get(2..2 + usize::from(elem_len))
                                                .is_some_and(|list| list.contains(&0x30))
                                        {
                                            rsn_excluded = true;
                                        }
                                    }
                                    _ => {}
                                }
                            }
                            sec.privacy_bit = privacy;
                            if let Some(idx) = bssid_idx
                                && idx > 0
                                && u16::from(idx) < (1u16 << max_ind)
                            {
                                decoded_cnt += 1;
                                let profile_pos = out.non_transmitted_bssids.len();
                                mbssid_inherit
                                    .push((profile_pos, privacy && !saw_sec_ie && !rsn_excluded));
                                out.non_transmitted_bssids.push(NonTransmittedBssidProfile {
                                    max_bssid_indicator: max_ind,
                                    bssid_index: idx,
                                    ssid: ssid_opt.unwrap_or_else(|| format!("<MBSSID #{idx}>")),
                                    is_hidden_ssid: hidden,
                                    security: sec.resolved_level(),
                                    mfp_required: sec.mfp_required,
                                });
                            }
                        }
                    }
                    summary = format!("MaxBSSID=2^{max_ind} ({decoded_cnt} virtual profile(s))");
                } else {
                    summary = format!("Multiple BSSID ({} bytes)", payload.len());
                }
            }
            IeId::Mmie => {
                out.amendments.dot11w = true;
                summary = "Management Frame Protection MIC".into();
            }
            IeId::Interworking => {
                out.amendments.dot11u = true;
                summary = "Interworking / Hotspot 2.0".into();
            }
            IeId::ExtendedCapabilities => {
                // Bit 19 (byte 2 bit 3) = BSS Transition Management (802.11v)
                if payload.len() >= 3 && (payload[2] & 0x08) != 0 {
                    out.amendments.dot11v = true;
                }
                summary = format!(
                    "ExtCaps ({}B, 11v={})",
                    payload.len(),
                    out.amendments.dot11v
                );
            }
            IeId::CiscoCcx1CkipDeviceName => {
                // AP hostname sits cleanly after prefix metadata or directly in ASCII payload
                let runs = crate::vendor_ie::extract_ascii_runs(payload, 3);
                if let Some(first) = runs.into_iter().next() {
                    out.ap_hostname = Some(first.clone());
                    summary = format!("AP Hostname: {first}");
                } else {
                    summary = format!("Cisco CCX1 ({} bytes)", payload.len());
                }
            }
            IeId::VhtCapabilities => {
                out.max_phy = Some(
                    out.max_phy
                        .map_or(PhyMode::Vht11ac, |p| p.max(PhyMode::Vht11ac)),
                );
                summary = format!("802.11ac VHT ({} bytes)", payload.len());
            }
            IeId::VhtOperation => {
                out.max_phy = Some(
                    out.max_phy
                        .map_or(PhyMode::Vht11ac, |p| p.max(PhyMode::Vht11ac)),
                );
                if !payload.is_empty() {
                    let ccfs0 = payload.get(1).copied().unwrap_or(0);
                    let ccfs1 = payload.get(2).copied().unwrap_or(0);
                    let w = match payload[0] {
                        1 => {
                            if ccfs1 != 0 && ccfs0.abs_diff(ccfs1) == 8 {
                                160
                            } else {
                                80
                            }
                        }
                        2 | 3 => 160,
                        _ => out.channel_width_mhz,
                    };
                    if w > out.channel_width_mhz {
                        out.channel_width_mhz = w;
                    }
                    summary = format!("VHT Op width={w} MHz");
                } else {
                    summary = "Empty VHT Op".into();
                }
            }
            IeId::VendorSpecific => {
                let decoded = decode_vendor_ie(payload);
                if decoded.oui == [0x00, 0x50, 0xF2] && decoded.vendor_type == Some(0x01) {
                    out.security.has_wpa1 = true;
                    if !out.security.has_rsn && payload.len() >= 6 {
                        let _ = parse_group_pairwise_akm(&payload[4..], &mut out.security);
                    }
                }
                if decoded.oui == [0x00, 0x50, 0xF2] && decoded.vendor_type == Some(0x02) {
                    out.amendments.dot11e = true;
                }
                summary = format!(
                    "{}: {}",
                    decoded
                        .signature_name
                        .as_deref()
                        .unwrap_or(&decoded.vendor_name),
                    decoded.summary
                );
                out.vendor_ies.push(decoded);
            }
            IeId::Extension => {
                if let Some((&ext_id, ext_body)) = payload.split_first() {
                    ext_id_opt = Some(ext_id);
                    let ext_kind = IeExtId::from_u8(ext_id);
                    name = ext_kind.name().to_owned();
                    match ext_kind {
                        IeExtId::HeCapabilities | IeExtId::He6GhzBandCapabilities => {
                            out.max_phy = Some(
                                out.max_phy
                                    .map_or(PhyMode::He11ax, |p| p.max(PhyMode::He11ax)),
                            );
                            summary = format!("HE Ext 0x{ext_id:02X} ({}B)", ext_body.len());
                        }
                        IeExtId::HeOperation => {
                            out.max_phy = Some(
                                out.max_phy
                                    .map_or(PhyMode::He11ax, |p| p.max(PhyMode::He11ax)),
                            );
                            if ext_body.len() >= 4 {
                                let bss_color_disabled = (ext_body[3] & 0x80) != 0;
                                let bss_color = ext_body[3] & 0x3F;
                                if !bss_color_disabled {
                                    out.bss_color = Some(bss_color);
                                }
                                // Check 6 GHz Operation Info present bit (bit 17 of HE Op Params = byte 2 bit 1),
                                // stepping past optional VHT Operation Info (+3B) and Max Co-Hosted BSSID (+1B).
                                let mut off_6g = 6usize;
                                if (ext_body[1] & 0x40) != 0 {
                                    off_6g += 3;
                                }
                                if (ext_body[1] & 0x80) != 0 {
                                    off_6g += 1;
                                }
                                if (ext_body[2] & 0x02) != 0 && ext_body.len() >= off_6g + 5 {
                                    let prim6 = ext_body[off_6g];
                                    if prim6 > 0 {
                                        out.he_6ghz_primary_channel = Some(prim6);
                                    }
                                    let control = ext_body[off_6g + 1];
                                    let w6 = match control & 0x03 {
                                        0 => 20,
                                        1 => 40,
                                        2 => 80,
                                        _ => 160,
                                    };
                                    out.channel_width_mhz = out.channel_width_mhz.max(w6);
                                }
                                summary = if bss_color_disabled {
                                    "BSS Color disabled".into()
                                } else {
                                    format!("BSS Color {bss_color}")
                                };
                            } else {
                                summary = "HE Operation".into();
                            }
                        }
                        IeExtId::EhtCapabilities => {
                            out.max_phy = Some(PhyMode::Eht11be);
                            summary = format!("Wi-Fi 7 EHT Caps ({}B)", ext_body.len());
                        }
                        IeExtId::MultiLink => {
                            out.max_phy = Some(PhyMode::Eht11be);
                            // IEEE 802.11be §9.4.2.322 Basic Multi-Link Element:
                            // ML Control(2B) + Common Info Len(1B) + MLD MAC(6B) + optional fields.
                            if ext_body.len() >= 9 {
                                let ml_ctrl = u16::from_le_bytes([ext_body[0], ext_body[1]]);
                                let ml_type = ml_ctrl & 0x0007;
                                if ml_type == 0 {
                                    let common_len = usize::from(ext_body[2]);
                                    let common_end = (2usize).saturating_add(common_len);
                                    if common_len >= 7 && common_end <= ext_body.len() {
                                        out.mld_mac = ext_body[3..9].try_into().ok().map(MacAddr);
                                        let presence = (ml_ctrl >> 4) & 0x0FFF;
                                        let mut off = 9usize;
                                        if (presence & 0x0001) != 0 && off < common_end {
                                            out.mld_link_id = Some(ext_body[off] & 0x0F);
                                            off += 1;
                                        }
                                        if (presence & 0x0002) != 0 {
                                            off = off.saturating_add(1);
                                        }
                                        if (presence & 0x0004) != 0 {
                                            off = off.saturating_add(2);
                                        }
                                        if (presence & 0x0008) != 0 && off + 2 <= common_end {
                                            let eml = u16::from_le_bytes([
                                                ext_body[off],
                                                ext_body[off + 1],
                                            ]);
                                            out.mld_emlsr_capable = (eml & 0x0001) != 0;
                                        }
                                    }
                                }
                            }
                            summary = match (out.mld_mac, out.mld_link_id) {
                                (Some(mld), Some(link)) => {
                                    format!("MLO Basic MLD={mld} link={link}")
                                }
                                (Some(mld), None) => format!("MLO Basic MLD={mld}"),
                                _ => format!("Wi-Fi 7 MLO ({}B)", ext_body.len()),
                            };
                        }
                        IeExtId::EhtOperation => {
                            out.max_phy = Some(PhyMode::Eht11be);
                            // EHT Op Params = ext_body[0] (bit 0: EHT Op Info Present, bit 1: Disabled Subchannel Bitmap Present),
                            // Basic EHT-MCS & Nss Set = ext_body[1..5],
                            // EHT Op Info Control = ext_body[5], CCFS0/1 = ext_body[6..8],
                            // Disabled Subchannel Bitmap = ext_body[8..10].
                            if ext_body.len() >= 6 && (ext_body[0] & 0x01) != 0 {
                                let w_eht = match ext_body[5] & 0x07 {
                                    0 => 20,
                                    1 => 40,
                                    2 => 80,
                                    3 => 160,
                                    4 => 320,
                                    _ => out.channel_width_mhz,
                                };
                                out.channel_width_mhz = out.channel_width_mhz.max(w_eht);
                                if (ext_body[0] & 0x02) != 0 && ext_body.len() >= 10 {
                                    let bm = u16::from_le_bytes([ext_body[8], ext_body[9]]);
                                    out.eht_disabled_subchannel_bitmap = Some(bm);
                                    if bm != 0 {
                                        summary = format!(
                                            "EHT Operation width={w_eht} MHz, punctured=0x{bm:04X}"
                                        );
                                    } else {
                                        summary = format!("EHT Operation width={w_eht} MHz");
                                    }
                                } else {
                                    summary = format!("EHT Operation width={w_eht} MHz");
                                }
                            } else {
                                summary = format!("EHT Operation ({}B)", ext_body.len());
                            }
                        }
                        _ => {
                            summary = format!("Ext ID 0x{ext_id:02X} ({}B)", ext_body.len());
                        }
                    }
                } else {
                    summary = "Empty Extension IE".into();
                }
            }
            _ => {
                summary = format!("{} bytes", payload.len());
            }
        }

        out.ies.push(DecodedIe {
            tag_id,
            ext_id: ext_id_opt,
            name,
            raw_payload: payload.to_vec(),
            summary,
        });
    }

    if out.security.mfp_required {
        out.amendments.dot11w = true;
    }
    let tx_level = out.security.resolved_level();
    out.security.level = Some(tx_level);
    if out.security.has_rsn || out.security.has_wpa1 {
        for (idx, should_inherit) in mbssid_inherit {
            if should_inherit && let Some(prof) = out.non_transmitted_bssids.get_mut(idx) {
                prof.security = tx_level;
                prof.mfp_required = out.security.mfp_required;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_truncated_and_empty_ies_gracefully() {
        assert_eq!(
            parse_ies(&[], false).security.level,
            Some(SecurityLevel::Open)
        );
        assert_eq!(
            parse_ies(&[], true).security.level,
            Some(SecurityLevel::Wep)
        );

        // Truncated SSID IE claiming 10 bytes when only 2 bytes exist must not panic
        let truncated = [0x00u8, 10, b'A', b'B'];
        let parsed = parse_ies(&truncated, false);
        assert!(parsed.ies.is_empty());
        assert_eq!(parsed.security.level, Some(SecurityLevel::Open));
    }

    #[test]
    fn mbssid_inherits_tx_rsn_unless_excluded_by_non_inheritance() {
        // Build TX RSN IE (WPA2-PSK CCMP) + Multiple BSSID (0x47) with two profiles:
        // Profile 1 has no Non-Inheritance -> inherits WPA2Personal
        // Profile 2 has Non-Inheritance (0xFF ext 56) listing element 0x30 (RSN) -> stays Open
        let rsn_body = [
            0x01, 0x00, // RSN version 1
            0x00, 0x0F, 0xAC, 0x04, // Group CCMP
            0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, // Pairwise CCMP
            0x01, 0x00, 0x00, 0x0F, 0xAC, 0x02, // AKM PSK
            0x00, 0x00, // RSN Caps
        ];

        // Sub-element 0 (Nontransmitted BSSID Profile) for index 1:
        // 0x53 Non-transmitted BSSID Capability (Privacy=1) + SSID "Guest" + MBSSID-Idx (0x55: len=1, idx=1)
        let sub1 = [
            0x53, 0x02, 0x11, 0x00, // Non-transmitted BSSID Cap (ESS + Privacy)
            0x00, 0x05, b'G', b'u', b'e', b's', b't', // SSID
            0x55, 0x01, 0x01, // Multiple BSSID-Index = 1
        ];
        // Sub-element 0 for index 2 with Non-Inheritance (0xFF ext 56, 1 elem = 0x30, 0 exts)
        let sub2 = [
            0x53, 0x02, 0x01, 0x00, // Non-transmitted BSSID Cap (ESS, Open)
            0x00, 0x04, b'O', b'p', b'e', b'n', // SSID
            0x55, 0x01, 0x02, // Multiple BSSID-Index = 2
            0xFF, 0x04, 56, 0x01, 0x30, 0x00, // Non-Inheritance excluding RSN (0x30)
        ];

        let mut mbssid_body = vec![2u8]; // MaxBSSID indicator = 2
        mbssid_body.push(0x00);
        mbssid_body.push(sub1.len() as u8);
        mbssid_body.extend_from_slice(&sub1);
        mbssid_body.push(0x00);
        mbssid_body.push(sub2.len() as u8);
        mbssid_body.extend_from_slice(&sub2);

        let mut ies = Vec::new();
        ies.push(0x30);
        ies.push(rsn_body.len() as u8);
        ies.extend_from_slice(&rsn_body);
        ies.push(0x47);
        ies.push(mbssid_body.len() as u8);
        ies.extend_from_slice(&mbssid_body);

        let parsed = parse_ies(&ies, true);
        assert_eq!(parsed.security.level, Some(SecurityLevel::Wpa2Personal));
        assert_eq!(parsed.non_transmitted_bssids.len(), 2);
        assert_eq!(parsed.non_transmitted_bssids[0].ssid, "Guest");
        assert_eq!(
            parsed.non_transmitted_bssids[0].security,
            SecurityLevel::Wpa2Personal
        );
        assert_eq!(parsed.non_transmitted_bssids[1].ssid, "Open");
        assert_eq!(
            parsed.non_transmitted_bssids[1].security,
            SecurityLevel::Open
        );
    }

    #[test]
    fn derives_nontransmitted_bssid_and_parses_wpa1_ie() {
        let ref_mac = MacAddr([0x02, 0x11, 0x22, 0x33, 0x44, 0x50]);
        assert_eq!(
            derive_nontransmitted_bssid(ref_mac, 2, 3),
            MacAddr([0x02, 0x11, 0x22, 0x33, 0x44, 0x53])
        );

        let wpa1_payload = [
            0x00, 0x50, 0xF2, 0x01, // MS WPA OUI + type 1
            0x01, 0x00, // version 1
            0x00, 0x50, 0xF2, 0x02, // Group TKIP
            0x01, 0x00, 0x00, 0x50, 0xF2, 0x02, // Unicast TKIP
            0x01, 0x00, 0x00, 0x50, 0xF2, 0x02, // AKM PSK
        ];
        let mut raw = vec![0xDD, wpa1_payload.len() as u8];
        raw.extend_from_slice(&wpa1_payload);
        let parsed = parse_ies(&raw, true);
        assert!(parsed.security.has_wpa1);
        assert_eq!(parsed.security.level, Some(SecurityLevel::Wpa1Tkip));
    }

    #[test]
    fn parses_wifi7_mlo_eht_puncturing_and_disabled_bss_color() {
        let mut ies = Vec::new();
        // HE Operation (ext 36) with BSS Color Disabled (bit 7 = 0x80)
        ies.extend_from_slice(&[0xFF, 0x07, 36, 0x00, 0x00, 0x00, 0x80 | 17, 0x00, 0x00]);
        // Basic Multi-Link Element (ext 107):
        // ML Control: Basic (0) | Link ID present (bit 4=0x0010) | EML Caps present (bit 7=0x0080) => 0x0090
        // Common Info len = 1 + 6(MLD MAC) + 1(Link ID) + 2(EML Caps) = 10
        let ml_body = [
            0x90, 0x00, // ML Control
            10,   // Common Info Length
            0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x00, // MLD MAC
            0x02, // Link ID = 2
            0x01, 0x00, // EML Capabilities: EMLSR Support = 1
        ];
        ies.push(0xFF);
        ies.push((1 + ml_body.len()) as u8);
        ies.push(107);
        ies.extend_from_slice(&ml_body);

        // EHT Operation (ext 106) with Info Present (0x01) + Disabled Subchannel Bitmap Present (0x02) = 0x03
        let eht_op = [
            0x03, // EHT Op Params
            0, 0, 0, 0,    // Basic EHT-MCS & NSS set
            0x04, // Control: 320 MHz
            31, 63, // CCFS0, CCFS1
            0x0C, 0x00, // Disabled Subchannel Bitmap = 0x000C
        ];
        ies.push(0xFF);
        ies.push((1 + eht_op.len()) as u8);
        ies.push(106);
        ies.extend_from_slice(&eht_op);

        let parsed = parse_ies(&ies, true);
        assert_eq!(parsed.max_phy, Some(PhyMode::Eht11be));
        assert_eq!(parsed.bss_color, None);
        assert_eq!(
            parsed.mld_mac,
            Some(MacAddr([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x00]))
        );
        assert_eq!(parsed.mld_link_id, Some(2));
        assert!(parsed.mld_emlsr_capable);
        assert_eq!(parsed.channel_width_mhz, 320);
        assert_eq!(parsed.eht_disabled_subchannel_bitmap, Some(0x000C));
    }

    #[test]
    fn parses_wpa2_wpa3_transition_wpa3_ent_group_mgmt_cipher_and_wpa1_suites() {
        // 1. WPA2/WPA3 Transition Mode (AKM PSK + SAE) + 1 PMKID + Group Mgmt BIP-GMAC-256
        let mut rsn_trans = vec![
            0x01, 0x00, // version 1
            0x00, 0x0F, 0xAC, 0x04, // group CCMP-128
            0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, // pairwise CCMP-128
            0x02, 0x00, // 2 AKMs: PSK (2) + SAE (8)
            0x00, 0x0F, 0xAC, 0x02, 0x00, 0x0F, 0xAC, 0x08, 0x80,
            0x00, // RSN Caps: MFP-Capable
            0x01, 0x00, // 1 PMKID
        ];
        rsn_trans.extend_from_slice(&[0xAA; 16]);
        rsn_trans.extend_from_slice(&[0x00, 0x0F, 0xAC, 12]); // BIP-GMAC-256
        let ies_trans = [&[0x30u8, rsn_trans.len() as u8][..], &rsn_trans].concat();
        let parsed_trans = parse_ies(&ies_trans, true);
        assert_eq!(
            parsed_trans.security.level,
            Some(SecurityLevel::Wpa2Wpa3Transition)
        );
        assert_eq!(
            parsed_trans.security.group_mgmt_cipher,
            Some(CipherSuite::BipGmac256)
        );

        // 2. Standard WPA3-Enterprise: Dot1X-SHA256 + MFP-Required
        let rsn_ent = [
            0x01, 0x00, // version
            0x00, 0x0F, 0xAC, 0x04, // group CCMP-128
            0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, // pairwise CCMP-128
            0x01, 0x00, 0x00, 0x0F, 0xAC, 0x05, // AKM Dot1X-SHA256
            0xC0, 0x00, // RSN Caps: MFP-Required + MFP-Capable
        ];
        let ies_ent = [&[0x30u8, rsn_ent.len() as u8][..], &rsn_ent].concat();
        let parsed_ent = parse_ies(&ies_ent, true);
        assert_eq!(
            parsed_ent.security.level,
            Some(SecurityLevel::Wpa3Enterprise)
        );

        // 3. WPA1 IE parses group, pairwise, and AKM suites
        let wpa1_ent = [
            0x00, 0x50, 0xF2, 0x01, // MS WPA OUI + type 1
            0x01, 0x00, // version 1
            0x00, 0x50, 0xF2, 0x02, // Group TKIP
            0x01, 0x00, 0x00, 0x50, 0xF2, 0x04, // Unicast CCMP-128
            0x01, 0x00, 0x00, 0x50, 0xF2, 0x01, // AKM 802.1X
        ];
        let ies_wpa1 = [&[0xDDu8, wpa1_ent.len() as u8][..], &wpa1_ent].concat();
        let parsed_wpa1 = parse_ies(&ies_wpa1, true);
        assert!(parsed_wpa1.security.has_wpa1);
        assert_eq!(parsed_wpa1.security.group_cipher, Some(CipherSuite::Tkip));
        assert_eq!(
            parsed_wpa1.security.pairwise_ciphers,
            vec![CipherSuite::Ccmp128]
        );
        assert_eq!(parsed_wpa1.security.akm_suites, vec![AkmSuite::Dot1X]);
    }
}
