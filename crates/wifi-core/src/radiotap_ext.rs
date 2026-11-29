// SPDX-License-Identifier: GPL-3.0-or-later
//! Safe, bounds-checked Little-Endian Radiotap (`DLT_IEEE802_11_RADIO = 127`) parser.

use crate::CoreError;
use crate::model::Band;

const RADIOTAP_CHAN_FLAG_2GHZ: u16 = 0x0080;
const RADIOTAP_CHAN_FLAG_5GHZ: u16 = 0x0100;

/// Parsed HT (802.11n) MCS metadata from Radiotap Bit 19.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HtMcsInfo {
    pub mcs_index: u8,
    pub bw_mhz: u16,
    pub short_gi: bool,
}

/// Parsed VHT (802.11ac) metadata from Radiotap Bit 21.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VhtInfo {
    pub mcs_index: u8,
    pub nss: u8,
    pub bw_mhz: u16,
    pub short_gi: bool,
}

/// IEEE 802.11ax HE PPDU format decoded from Radiotap HE `data1` (`0x0003` mask).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HePpduFormat {
    #[default]
    Su,
    ExtSu,
    Mu,
    Trig,
}

/// Parsed HE (802.11ax) metadata from Radiotap Bit 23.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HeInfo {
    pub mcs_index: u8,
    pub nss: u8,
    pub bw_mhz: u16,
    pub gi_ns: u16,
    pub ppdu_format: HePpduFormat,
    pub ldpc: bool,
    /// Single HE-LTF symbol duration in nanoseconds when explicitly known (`3200`=1x, `6400`=2x, `12800`=4x; `0` = derive from GI).
    pub ltf_sym_ns: u16,
    /// Number of HE-LTF symbols when known (`1|2|4|6|8`; `0` = derive from `nss` per IEEE Table 27-19).
    pub num_ltf_symbols: u8,
    /// Nominal Packet Extension duration in microseconds (`0|4|8|12|16`).
    pub pe_us: u8,
}

/// Decoded Radiotap fields relevant to 802.11 RF and Airtime calculations.
#[derive(Debug, Clone, Default)]
pub struct RadiotapInfo {
    pub header_len: usize,
    pub tsft_us: Option<u64>,
    pub short_preamble: bool,
    pub has_fcs_at_end: bool,
    pub has_datapad: bool,
    pub bad_fcs: bool,
    pub rate_500kbps: Option<u8>,
    pub freq_mhz: Option<u16>,
    pub chan_flags: u16,
    pub rssi_dbm: Option<i8>,
    pub noise_dbm: Option<i8>,
    pub antenna: Option<u8>,
    pub ht_mcs: Option<HtMcsInfo>,
    pub ampdu_ref: Option<u32>,
    pub vht: Option<VhtInfo>,
    pub he: Option<HeInfo>,
    pub eht: Option<HeInfo>,
}

impl RadiotapInfo {
    /// Returns `(Band, channel_number)` derived from `freq_mhz` (with channel-number fallback).
    pub fn band_and_channel(&self) -> (Band, u8) {
        match self.freq_mhz {
            Some(freq) => {
                let (band, ch) = Band::from_freq_mhz(freq);
                if band == Band::Unknown && (1..=177).contains(&freq) {
                    let ch_num = freq as u8;
                    let inferred = if (self.chan_flags & RADIOTAP_CHAN_FLAG_5GHZ) != 0 {
                        Band::Band5Ghz
                    } else if (self.chan_flags & RADIOTAP_CHAN_FLAG_2GHZ) != 0 {
                        Band::Band24Ghz
                    } else {
                        Band::from_channel(ch_num)
                    };
                    (inferred, ch_num)
                } else {
                    (band, ch)
                }
            }
            None => (Band::Unknown, 0),
        }
    }

    pub fn is_cck_channel(&self) -> bool {
        (self.chan_flags & 0x0020) != 0
    }
}

#[inline]
fn align_up(offset: usize, align: usize) -> usize {
    if align <= 1 {
        return offset;
    }
    (offset + align - 1) & !(align - 1)
}

#[inline]
fn take_field(buf: &[u8], cursor: &mut usize, align: usize, size: usize) -> Option<usize> {
    let aligned = align_up(*cursor, align);
    let end = aligned.checked_add(size)?;
    if end > buf.len() {
        return None;
    }
    *cursor = end;
    Some(aligned)
}

/// Parses a Radiotap header without ever panicking on truncated vendor extensions.
pub fn parse_radiotap(raw: &[u8]) -> Result<RadiotapInfo, CoreError> {
    if raw.len() < 8 {
        return Err(CoreError::TruncatedFrame("radiotap header < 8 bytes"));
    }
    if raw[0] != 0 {
        return Err(CoreError::InvalidRadiotapVersion(raw[0]));
    }
    let header_len = u16::from_le_bytes([raw[2], raw[3]]) as usize;
    if header_len < 8 || header_len > raw.len() {
        return Err(CoreError::TruncatedFrame("radiotap it_len exceeds packet"));
    }

    let rt_slice = &raw[..header_len];
    let mut cursor = 4usize;
    loop {
        if cursor + 4 > rt_slice.len() {
            return Err(CoreError::TruncatedFrame(
                "radiotap present bitmap truncated",
            ));
        }
        let word = u32::from_le_bytes([
            rt_slice[cursor],
            rt_slice[cursor + 1],
            rt_slice[cursor + 2],
            rt_slice[cursor + 3],
        ]);
        cursor += 4;
        if (word & 0x8000_0000) == 0 {
            break;
        }
        if (cursor - 4) / 4 >= 64 {
            return Err(CoreError::TruncatedFrame(
                "radiotap present bitmap exceeds limit",
            ));
        }
    }

    let mut info = RadiotapInfo {
        header_len,
        ..Default::default()
    };

    // Traverse present words tracking active namespace (Radiotap vs Vendor) and bit base.
    let mut in_radiotap_ns = true;
    let mut bit_base: u32 = 0;
    let mut has_tlv = false;

    for &bytes in rt_slice[4..cursor].as_chunks::<4>().0 {
        let word = u32::from_le_bytes(bytes);
        if in_radiotap_ns {
            if bit_base == 0 {
                // Standard IEEE Radiotap fields live in bit indices 0..=27 of word 0.
                for bit in 0u32..=27 {
                    if (word & (1 << bit)) == 0 {
                        continue;
                    }
                    match bit {
                        0 => {
                            // TSFT (align 8, 8B)
                            let Some(pos) = take_field(rt_slice, &mut cursor, 8, 8) else {
                                return Err(CoreError::TruncatedFrame("radiotap TSFT truncated"));
                            };
                            info.tsft_us = Some(u64::from_le_bytes([
                                rt_slice[pos],
                                rt_slice[pos + 1],
                                rt_slice[pos + 2],
                                rt_slice[pos + 3],
                                rt_slice[pos + 4],
                                rt_slice[pos + 5],
                                rt_slice[pos + 6],
                                rt_slice[pos + 7],
                            ]));
                        }
                        1 => {
                            // FLAGS (align 1, 1B)
                            let Some(pos) = take_field(rt_slice, &mut cursor, 1, 1) else {
                                return Err(CoreError::TruncatedFrame("radiotap FLAGS truncated"));
                            };
                            let flags = rt_slice[pos];
                            info.short_preamble = (flags & 0x02) != 0;
                            info.has_fcs_at_end = (flags & 0x10) != 0;
                            info.has_datapad = (flags & 0x20) != 0;
                            info.bad_fcs = (flags & 0x40) != 0;
                        }
                        2 => {
                            // RATE (align 1, 1B, 500 kbps units)
                            let Some(pos) = take_field(rt_slice, &mut cursor, 1, 1) else {
                                return Err(CoreError::TruncatedFrame("radiotap RATE truncated"));
                            };
                            if rt_slice[pos] > 0 {
                                info.rate_500kbps = Some(rt_slice[pos]);
                            }
                        }
                        3 => {
                            // CHANNEL (align 2, 4B: freq + flags)
                            let Some(pos) = take_field(rt_slice, &mut cursor, 2, 4) else {
                                return Err(CoreError::TruncatedFrame(
                                    "radiotap CHANNEL truncated",
                                ));
                            };
                            info.freq_mhz =
                                Some(u16::from_le_bytes([rt_slice[pos], rt_slice[pos + 1]]));
                            info.chan_flags =
                                u16::from_le_bytes([rt_slice[pos + 2], rt_slice[pos + 3]]);
                        }
                        4 => {
                            // FHSS (align 1, 2B: hop set + hop pattern)
                            if take_field(rt_slice, &mut cursor, 1, 2).is_none() {
                                return Err(CoreError::TruncatedFrame("radiotap FHSS truncated"));
                            }
                        }
                        7 | 8 | 9 | 14 | 15 => {
                            // 2-byte aligned 2-byte fields (LOCK_QUALITY, TX_ATTEN, DB_TX_ATTEN, RX_FLAGS, TX_FLAGS)
                            if take_field(rt_slice, &mut cursor, 2, 2).is_none() {
                                return Err(CoreError::TruncatedFrame(
                                    "radiotap 2-byte field truncated",
                                ));
                            }
                        }
                        5 => {
                            // DBM_ANTSIGNAL (align 1, 1B signed) — preserve first/combined word value
                            let Some(pos) = take_field(rt_slice, &mut cursor, 1, 1) else {
                                return Err(CoreError::TruncatedFrame(
                                    "radiotap DBM_ANTSIGNAL truncated",
                                ));
                            };
                            if info.rssi_dbm.is_none() {
                                info.rssi_dbm = Some(rt_slice[pos] as i8);
                            }
                        }
                        6 => {
                            // DBM_ANTNOISE (align 1, 1B signed) — preserve first/combined word value
                            let Some(pos) = take_field(rt_slice, &mut cursor, 1, 1) else {
                                return Err(CoreError::TruncatedFrame(
                                    "radiotap DBM_ANTNOISE truncated",
                                ));
                            };
                            if info.noise_dbm.is_none() {
                                info.noise_dbm = Some(rt_slice[pos] as i8);
                            }
                        }
                        10 | 12 | 13 | 16 | 17 => {
                            // 1-byte fields (DBM_TX_POWER, DB_ANTSIGNAL, DB_ANTNOISE, RTS_RETRIES, DATA_RETRIES)
                            if take_field(rt_slice, &mut cursor, 1, 1).is_none() {
                                return Err(CoreError::TruncatedFrame(
                                    "radiotap 1-byte field truncated",
                                ));
                            }
                        }
                        11 => {
                            // ANTENNA (align 1, 1B) — preserve first/combined word value
                            let Some(pos) = take_field(rt_slice, &mut cursor, 1, 1) else {
                                return Err(CoreError::TruncatedFrame(
                                    "radiotap ANTENNA truncated",
                                ));
                            };
                            if info.antenna.is_none() {
                                info.antenna = Some(rt_slice[pos]);
                            }
                        }
                        18 => {
                            // XChannel (align 4, 8B: flags u32, freq u16, chan u8, maxpower u8)
                            let Some(pos) = take_field(rt_slice, &mut cursor, 4, 8) else {
                                return Err(CoreError::TruncatedFrame(
                                    "radiotap XChannel truncated",
                                ));
                            };
                            if info.freq_mhz.is_none() {
                                info.freq_mhz = Some(u16::from_le_bytes([
                                    rt_slice[pos + 4],
                                    rt_slice[pos + 5],
                                ]));
                            }
                        }
                        19 => {
                            // MCS (align 1, 3B: known, flags, mcs)
                            let Some(pos) = take_field(rt_slice, &mut cursor, 1, 3) else {
                                return Err(CoreError::TruncatedFrame("radiotap MCS truncated"));
                            };
                            let known = rt_slice[pos];
                            let flags = rt_slice[pos + 1];
                            let mcs = rt_slice[pos + 2];
                            if (known & 0x02) != 0 {
                                let bw_mhz = match flags & 0x03 {
                                    1 => 40,
                                    _ => 20,
                                };
                                let short_gi = (flags & 0x04) != 0;
                                info.ht_mcs = Some(HtMcsInfo {
                                    mcs_index: mcs,
                                    bw_mhz,
                                    short_gi,
                                });
                            }
                        }
                        20 => {
                            // A-MPDU Status (align 4, 8B)
                            let Some(pos) = take_field(rt_slice, &mut cursor, 4, 8) else {
                                return Err(CoreError::TruncatedFrame("radiotap A-MPDU truncated"));
                            };
                            info.ampdu_ref = Some(u32::from_le_bytes([
                                rt_slice[pos],
                                rt_slice[pos + 1],
                                rt_slice[pos + 2],
                                rt_slice[pos + 3],
                            ]));
                        }
                        21 => {
                            // VHT (align 2, 12B)
                            let Some(pos) = take_field(rt_slice, &mut cursor, 2, 12) else {
                                return Err(CoreError::TruncatedFrame("radiotap VHT truncated"));
                            };
                            let known = u16::from_le_bytes([rt_slice[pos], rt_slice[pos + 1]]);
                            let flags = rt_slice[pos + 2];
                            let bw_code = rt_slice[pos + 3];
                            if let Some(mcs_nss) = rt_slice[pos + 4..pos + 8]
                                .iter()
                                .copied()
                                .find(|&b| (b & 0x0F) > 0)
                            {
                                let nss = mcs_nss & 0x0F;
                                let mcs = (mcs_nss >> 4) & 0x0F;
                                let bw_mhz = if (known & 0x0040) != 0 {
                                    match bw_code {
                                        0 | 2 | 3 | 7..=10 | 18..=25 => 20,
                                        1 | 5 | 6 | 14..=17 => 40,
                                        4 | 12 | 13 => 80,
                                        11 => 160,
                                        _ => 80,
                                    }
                                } else {
                                    20
                                };
                                let short_gi = (known & 0x0004) != 0 && (flags & 0x04) != 0;
                                info.vht = Some(VhtInfo {
                                    mcs_index: mcs,
                                    nss,
                                    bw_mhz,
                                    short_gi,
                                });
                            }
                        }
                        22 => {
                            // Hardware Timestamp (align 8, 12B)
                            if take_field(rt_slice, &mut cursor, 8, 12).is_none() {
                                return Err(CoreError::TruncatedFrame(
                                    "radiotap TIMESTAMP truncated",
                                ));
                            }
                        }
                        23 => {
                            // HE (align 2, 12B: data1..data6 u16)
                            let Some(pos) = take_field(rt_slice, &mut cursor, 2, 12) else {
                                return Err(CoreError::TruncatedFrame("radiotap HE truncated"));
                            };
                            let data1 = u16::from_le_bytes([rt_slice[pos], rt_slice[pos + 1]]);
                            let data2 = u16::from_le_bytes([rt_slice[pos + 2], rt_slice[pos + 3]]);
                            let data3 = u16::from_le_bytes([rt_slice[pos + 4], rt_slice[pos + 5]]);
                            let data5 = u16::from_le_bytes([rt_slice[pos + 8], rt_slice[pos + 9]]);
                            let data6 =
                                u16::from_le_bytes([rt_slice[pos + 10], rt_slice[pos + 11]]);
                            let legacy_zero_mask =
                                data1 == 0 && (data3 != 0 || data5 != 0 || data6 != 0);
                            let mcs_known = legacy_zero_mask || (data1 & 0x0020) != 0;
                            let bw_known = legacy_zero_mask || (data1 & 0x4000) != 0;
                            let gi_known = legacy_zero_mask || (data2 & 0x0002) != 0;
                            let mcs_index = if mcs_known {
                                ((data3 >> 8) & 0x0F) as u8
                            } else {
                                0
                            };
                            // HE Data5 low nibble: 0=20, 1=40, 2=80, 3=160; 4..=10=OFDMA RUs (7=242, 8=484, 9=996, 10=2x996)
                            let bw_code = data5 & 0x000F;
                            let bw_mhz = if bw_known {
                                match bw_code {
                                    1 | 8 => 40,
                                    2 | 9 => 80,
                                    3 | 10 => 160,
                                    _ => 20,
                                }
                            } else {
                                20
                            };
                            let gi_ns = if gi_known {
                                match (data5 >> 4) & 0x0003 {
                                    0 => 800,
                                    1 => 1600,
                                    _ => 3200,
                                }
                            } else {
                                800
                            };
                            let nss = ((data6 & 0x000F) as u8).clamp(1, 8);
                            let ppdu_format = match data1 & 0x0003 {
                                1 => HePpduFormat::ExtSu,
                                2 => HePpduFormat::Mu,
                                3 => HePpduFormat::Trig,
                                _ => HePpduFormat::Su,
                            };
                            let ldpc = (data1 & 0x0080) != 0 && (data3 & 0x2000) != 0;
                            let ltf_sym_ns = match (data5 >> 6) & 0x0003 {
                                1 => 3200,
                                2 => 6400,
                                3 => 12_800,
                                _ => 0,
                            };
                            let num_ltf_symbols = if (data2 & 0x0004) != 0 {
                                match (data5 >> 8) & 0x0007 {
                                    0 => 1,
                                    1 => 2,
                                    2 => 4,
                                    3 => 6,
                                    4 => 8,
                                    _ => 0,
                                }
                            } else {
                                0
                            };
                            if mcs_known || bw_known {
                                info.he = Some(HeInfo {
                                    mcs_index,
                                    nss,
                                    bw_mhz,
                                    gi_ns,
                                    ppdu_format,
                                    ldpc,
                                    ltf_sym_ns,
                                    num_ltf_symbols,
                                    // PRE_FEC_PAD describes padding, not the packet extension duration.
                                    pe_us: 0,
                                });
                            }
                        }
                        24 => {
                            // HE-MU (align 2, 12B)
                            if take_field(rt_slice, &mut cursor, 2, 12).is_none() {
                                return Err(CoreError::TruncatedFrame("radiotap HE-MU truncated"));
                            }
                        }
                        25 => {
                            // HE-MU-other-user (align 2, 6B)
                            if take_field(rt_slice, &mut cursor, 2, 6).is_none() {
                                return Err(CoreError::TruncatedFrame(
                                    "radiotap HE-MU-other-user truncated",
                                ));
                            }
                        }
                        26 => {
                            // 0-length-PSDU (align 1, 1B)
                            if take_field(rt_slice, &mut cursor, 1, 1).is_none() {
                                return Err(CoreError::TruncatedFrame(
                                    "radiotap 0-length-PSDU truncated",
                                ));
                            }
                        }
                        27 => {
                            // L-SIG (align 2, 4B)
                            if take_field(rt_slice, &mut cursor, 2, 4).is_none() {
                                return Err(CoreError::TruncatedFrame("radiotap L-SIG truncated"));
                            }
                        }
                        _ => {}
                    }
                }

                // Bit 28 (IEEE80211_RADIOTAP_TLVS) consumes the remainder of the Radiotap header as TLVs.
                if (word & (1 << 28)) != 0 {
                    has_tlv = true;
                    break;
                }
            } else if (word & 0x1FFF_FFFF) != 0 {
                // Unknown legacy fields at bit indices >= 32 without TLV: stop cleanly without mis-parsing.
                return Ok(info);
            }
        }

        // Namespace control bits 29 (Radiotap Namespace) and 30 (Vendor Namespace).
        let has_rt_ns = (word & (1 << 29)) != 0;
        let has_vendor_ns = (word & (1 << 30)) != 0;
        if has_rt_ns && has_vendor_ns {
            return Err(CoreError::TruncatedFrame(
                "conflicting radiotap namespace bits",
            ));
        }
        if has_rt_ns {
            in_radiotap_ns = true;
            bit_base = 0;
            continue;
        }
        if has_vendor_ns {
            let Some(pos) = take_field(rt_slice, &mut cursor, 2, 6) else {
                return Err(CoreError::TruncatedFrame(
                    "radiotap vendor namespace header truncated",
                ));
            };
            let skip_len = usize::from(u16::from_le_bytes([rt_slice[pos + 4], rt_slice[pos + 5]]));
            if take_field(rt_slice, &mut cursor, 1, skip_len).is_none() {
                return Err(CoreError::TruncatedFrame(
                    "radiotap vendor namespace body truncated",
                ));
            }
            in_radiotap_ns = false;
            bit_base = 0;
            continue;
        }

        bit_base = bit_base.saturating_add(32);
    }

    if has_tlv {
        parse_radiotap_tlvs(rt_slice, cursor, &mut info);
    }

    Ok(info)
}

fn parse_radiotap_tlvs(rt_slice: &[u8], cursor: usize, info: &mut RadiotapInfo) {
    let mut tlv_cur = align_up(cursor, 4);
    let mut usig_bw_mhz: Option<u16> = None;
    let mut eht_seen = false;
    let mut eht_mcs: u8 = info.he.map_or(0, |h| h.mcs_index);
    let mut eht_nss: u8 = 1;
    let mut eht_gi_ns: u16 = 800;
    let mut eht_ldpc = false;

    for _ in 0..64 {
        let Some(hdr_end) = tlv_cur.checked_add(4) else {
            break;
        };
        if hdr_end > rt_slice.len() {
            break;
        }
        let tlv_type = u16::from_le_bytes([rt_slice[tlv_cur], rt_slice[tlv_cur + 1]]);
        let tlv_len = usize::from(u16::from_le_bytes([
            rt_slice[tlv_cur + 2],
            rt_slice[tlv_cur + 3],
        ]));
        tlv_cur = hdr_end;
        let Some(next) = tlv_cur.checked_add(tlv_len) else {
            break;
        };
        if next > rt_slice.len() {
            break;
        }
        let body = &rt_slice[tlv_cur..next];
        match tlv_type {
            33 if body.len() >= 12 => {
                // IEEE80211_RADIOTAP_EHT_USIG: common(u32) + value(u32) + mask(u32)
                let common = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
                if (common & 0x0000_0002) != 0 {
                    let bw = ((common >> 15) & 0x07) as u8;
                    usig_bw_mhz = Some(match bw {
                        0 => 20,
                        1 => 40,
                        2 => 80,
                        3 => 160,
                        4 | 5 => 320,
                        _ => 20,
                    });
                }
            }
            34 if body.len() >= 40 && (body.len() - 40).is_multiple_of(4) => {
                // IEEE80211_RADIOTAP_EHT: known(4B) + data[0..9](36B) + user_info[](4B each)
                eht_seen = true;
                let known = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
                if (known & 0x0000_0004) != 0 {
                    let d0 = u32::from_le_bytes([body[4], body[5], body[6], body[7]]);
                    eht_gi_ns = match (d0 >> 7) & 0x03 {
                        0 => 800,
                        1 => 1600,
                        _ => 3200,
                    };
                }
                if body.len() >= 44 {
                    let users = &body[40..];
                    let selected = users
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .map(|c| u32::from_le_bytes(*c))
                        .find(|&u| (u & 0x0000_0080) != 0) // DATA_FOR_USER
                        .unwrap_or_else(|| {
                            u32::from_le_bytes([users[0], users[1], users[2], users[3]])
                        });
                    if (selected & 0x0000_0002) != 0 {
                        // IEEE80211_RADIOTAP_EHT_USER_INFO_MCS (0x00f0_0000)
                        eht_mcs = ((selected >> 20) & 0x0F) as u8;
                    }
                    if (selected & 0x0000_0004) != 0 {
                        // IEEE80211_RADIOTAP_EHT_USER_INFO_CODING_KNOWN (0x0000_0004), CODING (0x0008_0000, 1=LDPC)
                        eht_ldpc = (selected & 0x0008_0000) != 0;
                    }
                    if (selected & 0x0000_0010) != 0 {
                        // IEEE80211_RADIOTAP_EHT_USER_INFO_NSS_O (0x0f00_0000, 0..15 -> 1..16 SS)
                        eht_nss = (((selected >> 24) & 0x0F) as u8)
                            .saturating_add(1)
                            .clamp(1, 16);
                    }
                }
            }
            _ => {}
        }
        tlv_cur = align_up(next, 4);
    }

    if eht_seen {
        info.eht = Some(HeInfo {
            mcs_index: eht_mcs,
            nss: eht_nss,
            bw_mhz: usig_bw_mhz
                .or_else(|| info.he.map(|h| h.bw_mhz))
                .unwrap_or(20),
            gi_ns: eht_gi_ns,
            ldpc: eht_ldpc,
            ..Default::default()
        });
    } else if let (Some(bw), Some(he)) = (usig_bw_mhz, info.he.as_mut()) {
        he.bw_mhz = he.bw_mhz.max(bw);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn he_pre_fec_pad_does_not_fabricate_packet_extension_duration() {
        // Radiotap v0 header (8B) with bit 23 (HE, align 2, 12B) -> total 20B
        let mut rt = Vec::with_capacity(20);
        rt.extend_from_slice(&[0u8, 0u8]); // version, pad
        rt.extend_from_slice(&20u16.to_le_bytes()); // it_len
        rt.extend_from_slice(&(1u32 << 23).to_le_bytes()); // present: HE (bit 23)
        // data1: SU (0), MCS known (0x0020), BW known (0x4000)
        rt.extend_from_slice(&(0x4020u16).to_le_bytes());
        // data2: num_ltf known (0x0004), PRE_FEC_PAD known (0x0008), PE_DISAMBIG known (0x0020)
        rt.extend_from_slice(&(0x002Cu16).to_le_bytes());
        // data3: MCS=7 (bits 8..11)
        rt.extend_from_slice(&(7u16 << 8).to_le_bytes());
        // data4
        rt.extend_from_slice(&0u16.to_le_bytes());
        // data5: BW=20MHz (0), PRE_FEC_PAD=3 (bits 12..13), PE_DISAMBIG=1 (bit 15)
        rt.extend_from_slice(&((3u16 << 12) | 0x8000).to_le_bytes());
        // data6: NSS=2
        rt.extend_from_slice(&2u16.to_le_bytes());

        let parsed = parse_radiotap(&rt).expect("valid HE radiotap");
        let he = parsed.he.expect("HE info decoded");
        assert_eq!(he.mcs_index, 7);
        assert_eq!(he.nss, 2);
        assert_eq!(he.pe_us, 0);
    }
}
