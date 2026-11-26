// SPDX-License-Identifier: GPL-3.0-or-later
//! Deterministic synthetic `.pcapng` generator for RadAir testing and sample mode.
//!
//! Emits genuine IEEE 802.11 + Radiotap (`DLT_IEEE802_11_RADIO = 127`) frames across
//! multiple channels and bands so every analyzer feature (Multi-BSSID 10-nibble grouping,
//! PHY airtime, threshold observations, Bad FCS handling, and `0xDD` mutation detection)
//! can be tested offline without live hardware.

use std::borrow::Cow;
use std::io::Write;
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

use pcap_file::DataLink;
use pcap_file::pcapng::blocks::enhanced_packet::EnhancedPacketBlock;
use pcap_file::pcapng::blocks::interface_description::{
    InterfaceDescriptionBlock, InterfaceDescriptionOption,
};
use pcap_file::pcapng::{PcapNgBlock, PcapNgWriter};

use crate::crypto_wpa::{derive_ptk, encrypt_ccmp_mpdu, hmac_sha1, pbkdf2_hmac_sha1};
use crate::model::MacAddr;

/// Exact number of frames emitted by [`generate_sample_pcapng_bytes`].
pub const SAMPLE_PACKET_COUNT: usize = 3_156;

/// Radiotap modulation / PHY configuration for synthetic packet generation.
#[derive(Debug, Clone, Copy)]
pub enum SynthPhy {
    Legacy {
        rate_500kbps: u8,
    },
    Ht11n {
        mcs: u8,
        bw_40mhz: bool,
        short_gi: bool,
    },
    Vht11ac {
        mcs: u8,
        nss: u8,
        bw_code: u8,
        short_gi: bool,
    },
    He11ax {
        mcs: u8,
        nss: u8,
        bw_code: u8,
        gi_code: u8,
        ltf_size: u8,
        ppdu_format: u8,
        ldpc: bool,
    },
}

/// Parameters controlling a synthetic Radiotap header.
#[derive(Debug, Clone, Copy)]
pub struct SynthRadio {
    pub tsft_us: u64,
    pub freq_mhz: u16,
    pub rssi_dbm: i8,
    pub bad_fcs: bool,
    pub ampdu_ref: Option<u32>,
    pub phy: SynthPhy,
}

/// Builds a Little-Endian Radiotap header + MPDU + 4-byte placeholder FCS.
pub fn build_radiotap_frame(radio: SynthRadio, mpdu_without_fcs: &[u8]) -> Vec<u8> {
    // Present bits (all ordered ascending with natural Radiotap alignment):
    // Bit 0: TSFT (8B @ off 8)
    // Bit 1: FLAGS (1B @ off 16) -> 0x10 = FCS included, 0x40 = BAD_FCS
    // Bit 2: RATE (1B @ off 17)
    // Bit 3: CHANNEL (4B @ off 18)
    // Bit 5: DBM_ANTSIGNAL (1B @ off 22)
    // Bit 11: ANTENNA (1B @ off 23) -> puts us cleanly on 4-byte boundary (offset 24)!
    // Optional: Bit 19 MCS (3B @ off 24), Bit 20 A-MPDU (8B @ off 24, align 4), Bit 21 VHT (12B @ off 24, align 2)
    let mut present: u32 = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 5) | (1 << 11);

    let legacy_rate_byte = match radio.phy {
        SynthPhy::Legacy { rate_500kbps } => rate_500kbps,
        SynthPhy::Ht11n { .. } => {
            present |= 1 << 19;
            0
        }
        SynthPhy::Vht11ac { .. } => {
            present |= 1 << 21;
            0
        }
        SynthPhy::He11ax { .. } => {
            present |= 1 << 23;
            0
        }
    };
    if radio.ampdu_ref.is_some() {
        present |= 1 << 20;
    }

    let mut rt = Vec::with_capacity(48);
    // Header placeholder (8 bytes)
    rt.push(0u8); // it_version
    rt.push(0u8); // it_pad
    rt.extend_from_slice(&0u16.to_le_bytes()); // it_len placeholder
    rt.extend_from_slice(&present.to_le_bytes());

    // Bit 0: TSFT (8 bytes)
    rt.extend_from_slice(&radio.tsft_us.to_le_bytes());

    // Bit 1: FLAGS (1 byte)
    let mut flags: u8 = 0x10; // FCS at end
    if radio.bad_fcs {
        flags |= 0x40;
    }
    rt.push(flags);

    // Bit 2: RATE (1 byte)
    rt.push(legacy_rate_byte);

    // Bit 3: CHANNEL (freq: u16, flags: u16)
    let chan_flags: u16 = if radio.freq_mhz < 3000 {
        match radio.phy {
            SynthPhy::Legacy {
                rate_500kbps: 2 | 4 | 11 | 22,
            } => 0x00A0, // CCK + 2 GHz
            _ => 0x00C0, // OFDM + 2 GHz
        }
    } else {
        0x0140 // OFDM + 5 GHz
    };
    rt.extend_from_slice(&radio.freq_mhz.to_le_bytes());
    rt.extend_from_slice(&chan_flags.to_le_bytes());

    // Bit 5: DBM_ANTSIGNAL (1 byte)
    rt.push(radio.rssi_dbm as u8);

    // Bit 11: ANTENNA (1 byte) -> offset is now 24 (4-byte aligned)
    rt.push(0u8);

    // Bit 19: MCS (3 bytes)
    if let SynthPhy::Ht11n {
        mcs,
        bw_40mhz,
        short_gi,
    } = radio.phy
    {
        let known: u8 = 0x07; // BW + MCS index + GI known
        let mut mcs_flags: u8 = if bw_40mhz { 0x01 } else { 0x00 };
        if short_gi {
            mcs_flags |= 0x04;
        }
        rt.push(known);
        rt.push(mcs_flags);
        rt.push(mcs);
    }

    // Pad to 4-byte boundary if A-MPDU (Bit 20, align 4) follows MCS
    if radio.ampdu_ref.is_some() {
        while !rt.len().is_multiple_of(4) {
            rt.push(0);
        }
        if let Some(ref_num) = radio.ampdu_ref {
            rt.extend_from_slice(&ref_num.to_le_bytes());
            rt.extend_from_slice(&0u16.to_le_bytes()); // flags
            rt.push(0u8); // delimiter crc
            rt.push(0u8); // reserved
        }
    }

    // Pad to 2-byte boundary for VHT (Bit 21, align 2)
    if let SynthPhy::Vht11ac {
        mcs,
        nss,
        bw_code,
        short_gi,
    } = radio.phy
    {
        while !rt.len().is_multiple_of(2) {
            rt.push(0);
        }
        let known: u16 = 0x0045; // STBC/GI + BW known
        let vht_flags: u8 = if short_gi { 0x04 } else { 0x00 };
        let mcs_nss0: u8 = ((mcs & 0x0F) << 4) | (nss & 0x0F);
        rt.extend_from_slice(&known.to_le_bytes());
        rt.push(vht_flags);
        rt.push(bw_code); // 0=20, 1=40, 4=80, 11=160
        rt.extend_from_slice(&[mcs_nss0, 0, 0, 0]);
        rt.push(0u8); // coding
        rt.push(0u8); // group_id
        rt.extend_from_slice(&0u16.to_le_bytes()); // partial_aid
    }

    // Pad to 2-byte boundary for HE (Bit 23, align 2, 12B data1..data6)
    if let SynthPhy::He11ax {
        mcs,
        nss,
        bw_code,
        gi_code,
        ltf_size,
        ppdu_format,
        ldpc,
    } = radio.phy
    {
        while !rt.len().is_multiple_of(2) {
            rt.push(0);
        }
        let data1: u16 = u16::from(ppdu_format & 0x03) | 0x0020 | 0x0080 | 0x4000;
        let data2: u16 = 0x0002; // GI_KNOWN
        let data3: u16 = (u16::from(mcs & 0x0F) << 8) | if ldpc { 0x2000 } else { 0 };
        let data4: u16 = 0;
        let data5: u16 = u16::from(bw_code & 0x0F)
            | (u16::from(gi_code & 0x03) << 4)
            | (u16::from(ltf_size & 0x03) << 6);
        let data6: u16 = u16::from(nss.clamp(1, 8));
        for word in [data1, data2, data3, data4, data5, data6] {
            rt.extend_from_slice(&word.to_le_bytes());
        }
    }

    let rt_len = rt.len() as u16;
    rt[2..4].copy_from_slice(&rt_len.to_le_bytes());

    let mut out = Vec::with_capacity(rt.len() + mpdu_without_fcs.len() + 4);
    out.extend_from_slice(&rt);
    out.extend_from_slice(mpdu_without_fcs);
    // Append deterministic 4-byte FCS (CRC placeholder; Radiotap FLAGS_FCS_AT_END indicates presence)
    let fcs: [u8; 4] = if radio.bad_fcs {
        [0xDE, 0xAD, 0x00, 0x00]
    } else {
        crc32_ieee_placeholder(mpdu_without_fcs)
    };
    out.extend_from_slice(&fcs);
    out
}

fn crc32_ieee_placeholder(data: &[u8]) -> [u8; 4] {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    (!crc).to_le_bytes()
}

fn push_ie(buf: &mut Vec<u8>, tag_id: u8, payload: &[u8]) {
    buf.push(tag_id);
    buf.push(payload.len().min(255) as u8);
    buf.extend_from_slice(&payload[..payload.len().min(255)]);
}

fn push_vendor_ie(buf: &mut Vec<u8>, oui: [u8; 3], vendor_type: u8, payload: &[u8]) {
    let mut full = Vec::with_capacity(4 + payload.len());
    full.extend_from_slice(&oui);
    full.push(vendor_type);
    full.extend_from_slice(payload);
    push_ie(buf, 0xDD, &full);
}

#[derive(Debug, Clone, Copy)]
struct BeaconConfig<'a> {
    bssid: [u8; 6],
    ssid: &'a str,
    channel: u8,
    seq: u16,
    cap_info: u16,
    bw_40mhz_24g: bool,
    vht_80mhz: bool,
    he_wifi6: bool,
    security: BeaconSec,
    qbss_stations: Option<(u16, u8)>,
    ap_name: Option<&'a str>,
    wps_model: Option<(&'a str, &'a str)>,
    aruba_health_flags: Option<u8>,
    multi_ap_flags: Option<u8>,
    unknown_0xdd_counter: Option<u8>,
}

#[derive(Debug, Clone, Copy)]
enum BeaconSec {
    Open,
    Wpa2Psk,
    Wpa3Sae,
}

fn build_beacon_mpdu(cfg: BeaconConfig<'_>) -> Vec<u8> {
    let mut frame = Vec::with_capacity(256);
    // Frame Control: Beacon (Type=0, Subtype=8 -> 0x0080)
    frame.extend_from_slice(&0x0080u16.to_le_bytes());
    frame.extend_from_slice(&0x0000u16.to_le_bytes()); // Duration
    frame.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]); // Addr1: Broadcast
    frame.extend_from_slice(&cfg.bssid); // Addr2: TA
    frame.extend_from_slice(&cfg.bssid); // Addr3: BSSID
    let seq_ctrl = (cfg.seq & 0x0FFF) << 4;
    frame.extend_from_slice(&seq_ctrl.to_le_bytes());

    // Fixed parameters (12 bytes): Timestamp (8), Beacon Interval 100 TU (2), CapInfo (2)
    frame.extend_from_slice(&(u64::from(cfg.seq) * 102_400).to_le_bytes());
    frame.extend_from_slice(&100u16.to_le_bytes());
    frame.extend_from_slice(&cfg.cap_info.to_le_bytes());

    // 0x00: SSID
    push_ie(&mut frame, 0x00, cfg.ssid.as_bytes());
    // 0x01: Supported Rates + band-appropriate 0x03 (DS Param) / 0x07 (Country)
    if cfg.channel <= 14 {
        push_ie(
            &mut frame,
            0x01,
            &[0x82, 0x84, 0x8B, 0x96, 0x24, 0x30, 0x48, 0x6C],
        );
        // 0x03: DS Parameter Set (2.4 GHz only)
        push_ie(&mut frame, 0x03, &[cfg.channel]);
        // 0x07: Country IE ("TR ", Ch 1..13, 20 dBm)
        push_ie(&mut frame, 0x07, &[b'T', b'R', b' ', 1, 13, 20]);
    } else {
        push_ie(
            &mut frame,
            0x01,
            &[0x8C, 0x12, 0x98, 0x24, 0xB0, 0x48, 0x60, 0x6C],
        );
        // 0x07: Country IE ("TR ", Ch 36..48, 20 dBm)
        push_ie(&mut frame, 0x07, &[b'T', b'R', b' ', 36, 4, 20]);
    }

    // 0x0B: QBSS Load
    if let Some((sta_cnt, chan_util)) = cfg.qbss_stations {
        let mut qbss = Vec::with_capacity(5);
        qbss.extend_from_slice(&sta_cnt.to_le_bytes());
        qbss.push(chan_util);
        qbss.extend_from_slice(&20_000u16.to_le_bytes());
        push_ie(&mut frame, 0x0B, &qbss);
    }

    // 0x2D: HT Capabilities (26 bytes)
    let mut ht_caps = [0u8; 26];
    let ht_cap_info: u16 = if cfg.bw_40mhz_24g || cfg.vht_80mhz {
        0x016E // 40 MHz + SGI20 + SGI40
    } else {
        0x012C // 20 MHz + SGI20
    };
    ht_caps[0..2].copy_from_slice(&ht_cap_info.to_le_bytes());
    ht_caps[3] = 0xFF; // MCS 0..7
    ht_caps[4] = 0xFF; // MCS 8..15
    push_ie(&mut frame, 0x2D, &ht_caps);

    // 0x3D: HT Operation (22 bytes)
    let mut ht_op = [0u8; 22];
    ht_op[0] = cfg.channel;
    ht_op[1] = if cfg.bw_40mhz_24g || cfg.vht_80mhz {
        0x05 // Secondary channel above + any channel width
    } else {
        0x00 // 20 MHz only
    };
    push_ie(&mut frame, 0x3D, &ht_op);

    // 0x30: RSN IE
    match cfg.security {
        BeaconSec::Open => {}
        BeaconSec::Wpa2Psk => {
            // Version 1, Group CCMP, 1 Pairwise CCMP, 1 AKM PSK
            let rsn = [
                0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x01, 0x00,
                0x00, 0x0F, 0xAC, 0x02, 0x80, 0x00, // MFP capable
            ];
            push_ie(&mut frame, 0x30, &rsn);
        }
        BeaconSec::Wpa3Sae => {
            // Version 1, Group CCMP, Pairwise CCMP, AKM SAE (8) + RSN Caps MFP Required (0x00C0)
            let rsn = [
                0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x01, 0x00,
                0x00, 0x0F, 0xAC, 0x08, 0xC0, 0x00,
            ];
            push_ie(&mut frame, 0x30, &rsn);
        }
    }

    // 11k / 11r / 11v enterprise amendment IEs
    if cfg.vht_80mhz {
        push_ie(&mut frame, 0x36, &[0x12, 0x34, 0x01]); // Mobility Domain (11r)
        push_ie(&mut frame, 0x46, &[0x73, 0x00, 0x00, 0x00, 0x00]); // RRM (11k)
        push_ie(
            &mut frame,
            0x7F,
            &[0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x40],
        ); // Ext Caps (11v BTM bit 19)
        push_ie(
            &mut frame,
            0xBF,
            &[0x92, 0x51, 0x80, 0x33, 0xFA, 0xFF, 0, 0, 0xFA, 0xFF, 0, 0],
        );
        let seg0 = cfg.channel.saturating_add(6); // e.g., Ch 36 -> Center 42
        push_ie(&mut frame, 0xC0, &[0x01, seg0, 0x00, 0xFC, 0xFF]);
    }

    // Wi-Fi 6 HE Extension IEs (0xFF)
    if cfg.he_wifi6 {
        push_ie(&mut frame, 0xFF, &[35, 0x01, 0x08, 0x1A, 0x00, 0x00, 0x00]); // HeCapabilities (35)
        push_ie(&mut frame, 0xFF, &[36, 0xF4, 0x3F, 0x00, 0x2A, 0xFA, 0xFF]); // HeOperation (36) + BSS Color 42
    }

    // 0x85: Cisco CCX1 CKIP Device Name IE
    if let Some(name) = cfg.ap_name {
        let mut dev_name = vec![0x00; 10];
        dev_name.extend_from_slice(name.as_bytes());
        push_ie(&mut frame, 0x85, &dev_name);
    }

    // 0xDD: Microsoft WMM (00:50:F2, type 0x02)
    push_vendor_ie(
        &mut frame,
        [0x00, 0x50, 0xF2],
        0x02,
        &[0x01, 0x01, 0x80, 0x00, 0x03, 0xA4, 0x00, 0x00],
    );

    // 0xDD: Microsoft WPS TLV (00:50:F2, type 0x04)
    if let Some((mfg, model)) = cfg.wps_model {
        let mut wps = Vec::new();
        // 0x104A Version = 0x10
        wps.extend_from_slice(&[0x10, 0x4A, 0x00, 0x01, 0x10]);
        // 0x1044 WPS State = 0x02 (Configured)
        wps.extend_from_slice(&[0x10, 0x44, 0x00, 0x01, 0x02]);
        // 0x1021 Manufacturer
        wps.extend_from_slice(&0x1021u16.to_be_bytes());
        wps.extend_from_slice(&(mfg.len() as u16).to_be_bytes());
        wps.extend_from_slice(mfg.as_bytes());
        // 0x1023 Model Name
        wps.extend_from_slice(&0x1023u16.to_be_bytes());
        wps.extend_from_slice(&(model.len() as u16).to_be_bytes());
        wps.extend_from_slice(model.as_bytes());
        push_vendor_ie(&mut frame, [0x00, 0x50, 0xF2], 0x04, &wps);
    }

    // 0xDD: Aruba AP Health (00:0B:86, type 0x01)
    if let Some(flags) = cfg.aruba_health_flags {
        push_vendor_ie(
            &mut frame,
            [0x00, 0x0B, 0x86],
            0x01,
            &[0x02, flags, 0x00, 0x41],
        );
    }

    // 0xDD: WFA Multi-AP EasyMesh (50:6F:9A, type 0x1C)
    if let Some(map_flags) = cfg.multi_ap_flags {
        push_vendor_ie(
            &mut frame,
            [0x50, 0x6F, 0x9A],
            0x1C,
            &[0x06, 0x01, map_flags],
        );
    }

    // 0xDD: Unknown Custom Vendor IE for mutation detection (DE:AD:BE, type 0x01)
    if let Some(counter) = cfg.unknown_0xdd_counter {
        let mut payload = vec![0xCA, 0xFE, 0x01, counter];
        payload.extend_from_slice(b"FW_2.4.1");
        payload.extend_from_slice(&[0x00, 0x00]);
        push_vendor_ie(&mut frame, [0xDE, 0xAD, 0xBE], 0x01, &payload);
    }

    frame
}

fn build_qos_data_mpdu(
    bssid: [u8; 6],
    client: [u8; 6],
    to_ds: bool,
    retry: bool,
    seq: u16,
    payload_len: usize,
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(26 + payload_len);
    // Frame Control: QoS Data (Type=2, Subtype=8 -> 0x0088)
    let mut fc: u16 = 0x0088;
    if to_ds {
        fc |= 0x0100; // To DS
    } else {
        fc |= 0x0200; // From DS
    }
    if retry {
        fc |= 0x0800; // Retry flag
    }
    fc |= 0x4000; // Protected frame bit

    frame.extend_from_slice(&fc.to_le_bytes());
    frame.extend_from_slice(&44u16.to_le_bytes()); // Duration

    if to_ds {
        frame.extend_from_slice(&bssid); // Addr1: BSSID/RA
        frame.extend_from_slice(&client); // Addr2: SA/TA
        frame.extend_from_slice(&bssid); // Addr3: DA
    } else {
        frame.extend_from_slice(&client); // Addr1: DA/RA
        frame.extend_from_slice(&bssid); // Addr2: BSSID/TA
        frame.extend_from_slice(&bssid); // Addr3: SA
    }
    let seq_ctrl = (seq & 0x0FFF) << 4;
    frame.extend_from_slice(&seq_ctrl.to_le_bytes());
    frame.extend_from_slice(&[0x00, 0x00]); // QoS Control

    // Encrypted CCMP-like payload
    let mut body = vec![0xAAu8; payload_len];
    if body.len() >= 8 {
        body[0..2].copy_from_slice(&(seq).to_le_bytes());
    }
    frame.extend_from_slice(&body);
    frame
}

fn build_probe_req_mpdu(sta: [u8; 6], ssid: &str, seq: u16) -> Vec<u8> {
    let mut frame = Vec::with_capacity(96);
    // Frame Control: Probe Request (Type=0, Subtype=4 -> 0x0040)
    frame.extend_from_slice(&0x0040u16.to_le_bytes());
    frame.extend_from_slice(&0x0000u16.to_le_bytes()); // Duration
    frame.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]); // Addr1: Broadcast
    frame.extend_from_slice(&sta); // Addr2: SA/TA
    frame.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]); // Addr3: Wildcard BSSID
    let seq_ctrl = (seq & 0x0FFF) << 4;
    frame.extend_from_slice(&seq_ctrl.to_le_bytes());

    push_ie(&mut frame, 0x00, ssid.as_bytes());
    push_ie(
        &mut frame,
        0x01,
        &[0x82, 0x84, 0x8B, 0x96, 0x0C, 0x12, 0x18, 0x24],
    );
    push_ie(&mut frame, 0x32, &[0x30, 0x48, 0x60, 0x6C]);

    let mut ht_caps = [0u8; 26];
    ht_caps[0..2].copy_from_slice(&0x012Cu16.to_le_bytes());
    ht_caps[2] = 0x17;
    ht_caps[3] = 0xFF;
    push_ie(&mut frame, 0x2D, &ht_caps);

    push_ie(
        &mut frame,
        0x7F,
        &[0x00, 0x00, 0x08, 0x04, 0x00, 0x00, 0x00, 0x40],
    );
    push_vendor_ie(
        &mut frame,
        [0x00, 0x50, 0xF2],
        0x04,
        &[0x10, 0x4A, 0x00, 0x01, 0x10],
    );
    frame
}

fn build_deauth_mpdu(bssid: [u8; 6], target_sta: [u8; 6], seq: u16) -> Vec<u8> {
    let mut frame = Vec::with_capacity(28);
    // Frame Control: Deauth (Type=0, Subtype=12 -> 0x00C0)
    frame.extend_from_slice(&0x00C0u16.to_le_bytes());
    frame.extend_from_slice(&0x013Au16.to_le_bytes()); // Duration
    frame.extend_from_slice(&target_sta); // Addr1: DA/RA
    frame.extend_from_slice(&bssid); // Addr2: SA/TA
    frame.extend_from_slice(&bssid); // Addr3: BSSID
    let seq_ctrl = (seq & 0x0FFF) << 4;
    frame.extend_from_slice(&seq_ctrl.to_le_bytes());
    frame.extend_from_slice(&0x0007u16.to_le_bytes()); // Reason 7: Class 3 frame
    frame
}

fn demo_corp_voice_pmk() -> &'static [u8; 32] {
    static PMK: OnceLock<[u8; 32]> = OnceLock::new();
    PMK.get_or_init(|| pbkdf2_hmac_sha1("radair2026", "Corp-Voice", 4_096))
}

/// Generates a complete 10-second synthetic `.pcapng` buffer containing all
/// Phase 1 reference RF, airtime, observation, and `0xDD` test scenarios.
pub fn generate_sample_pcapng_bytes() -> Vec<u8> {
    let mut out = Vec::with_capacity(256 * 1024);
    {
        let mut writer = PcapNgWriter::new(&mut out).expect("in-memory PcapNgWriter init");
        let if_desc = InterfaceDescriptionBlock {
            linktype: DataLink::IEEE802_11_RADIOTAP,
            snaplen: 65535,
            options: vec![InterfaceDescriptionOption::IfTsResol(9)],
        };
        writer
            .write_block(&if_desc.into_block())
            .expect("write IDB block");

        let mut push_pkt = |ts_us: u64, data: Vec<u8>| {
            let block = EnhancedPacketBlock {
                interface_id: 0,
                timestamp: Duration::from_micros(ts_us),
                original_len: data.len() as u32,
                data: Cow::Owned(data),
                options: vec![],
            };
            writer
                .write_block(&block.into_block())
                .expect("write EPB block");
        };

        // --- Scenario 1: Ch 36 (5180 MHz, VHT80) Multi-BSSID Enterprise AP + Busy AP (>50% airtime) ---
        let ch36_radio = SynthRadio {
            tsft_us: 1_000_000,
            freq_mhz: 5180,
            rssi_dbm: -48,
            bad_fcs: false,
            ampdu_ref: None,
            phy: SynthPhy::Vht11ac {
                mcs: 9,
                nss: 2,
                bw_code: 4, // 80 MHz
                short_gi: true,
            },
        };
        let bssid_corp_1 = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01];
        let bssid_corp_2 = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x02];
        let bssid_corp_3 = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x03];
        let corp_client = [0xBC, 0xD0, 0x74, 0x10, 0x20, 0x30]; // Apple client

        for sec in 0u64..10 {
            let base_ts = sec * 1_000_000;
            for (idx, (bssid, ssid, sec_mode)) in [
                (bssid_corp_1, "Corp-Enterprise", BeaconSec::Wpa3Sae),
                (bssid_corp_2, "Corp-Voice", BeaconSec::Wpa2Psk),
                (bssid_corp_3, "Corp-Guest", BeaconSec::Open),
            ]
            .into_iter()
            .enumerate()
            {
                let beacon = build_beacon_mpdu(BeaconConfig {
                    bssid,
                    ssid,
                    channel: 36,
                    seq: sec as u16 * 10 + idx as u16,
                    cap_info: 0x1431,
                    bw_40mhz_24g: false,
                    vht_80mhz: true,
                    he_wifi6: idx == 0,
                    security: sec_mode,
                    qbss_stations: Some((18, 160)),
                    ap_name: Some("AP-FLOOR3-EAST"),
                    wps_model: None,
                    aruba_health_flags: Some(0x6B), // Uplink + NetworkLayer + Activate + Central
                    multi_ap_flags: Some(0x20),     // Fronthaul BSS
                    unknown_0xdd_counter: None,
                });
                let mut r = ch36_radio;
                r.tsft_us = base_ts + idx as u64 * 12_000;
                r.phy = SynthPhy::Legacy { rate_500kbps: 12 }; // 6 Mbps beacon
                push_pkt(r.tsft_us, build_radiotap_frame(r, &beacon));
            }

            // Heavy data burst on Corp-Enterprise (6 Mbps OFDM frames: 1,960 us/frame * 280 = 548,800 us/sec = 54.9% airtime > 50%)
            for burst in 0u64..280 {
                let ts = base_ts + 20_000 + burst * 3_400;
                let qos = build_qos_data_mpdu(
                    bssid_corp_1,
                    corp_client,
                    false,
                    burst % 25 == 0,
                    (sec * 300 + burst) as u16,
                    1420,
                );
                let mut r = ch36_radio;
                r.tsft_us = ts;
                // Slow edge rate (6 Mbps) creates severe airtime hogging on Ch 36
                r.phy = SynthPhy::Legacy { rate_500kbps: 12 };
                r.ampdu_ref = None;
                push_pkt(ts, build_radiotap_frame(r, &qos));
            }
        }

        // --- Scenario 2: Ch 1 (2412 MHz, 40 MHz Wide + HP Wi-Fi Direct Printer + Weak Security) ---
        let bssid_printer = [0x90, 0xDE, 0x80, 0x11, 0x22, 0x33];
        for sec in 0u64..10 {
            let ts = sec * 1_000_000 + 20_000;
            let beacon = build_beacon_mpdu(BeaconConfig {
                bssid: bssid_printer,
                ssid: "DIRECT-HP-LaserJet",
                channel: 1,
                seq: 300 + sec as u16,
                cap_info: 0x0401, // Open / Legacy
                bw_40mhz_24g: true,
                vht_80mhz: false,
                he_wifi6: false,
                security: BeaconSec::Open,
                qbss_stations: Some((1, 20)),
                ap_name: None,
                wps_model: Some(("HP", "LaserJet Pro M404")),
                aruba_health_flags: None,
                multi_ap_flags: None,
                unknown_0xdd_counter: None,
            });
            let r = SynthRadio {
                tsft_us: ts,
                freq_mhz: 2412,
                rssi_dbm: -61,
                bad_fcs: false,
                ampdu_ref: None,
                phy: SynthPhy::Legacy { rate_500kbps: 2 }, // 1 Mbps
            };
            push_pkt(ts, build_radiotap_frame(r, &beacon));
        }

        // --- Scenario 3: Ch 3 (Non-Standard 2.4 GHz) + Ch 6 (Security Mismatch + Top Talker + >40% Retry + Bad FCS) ---
        let bssid_ch3 = [0x00, 0x18, 0x0A, 0x44, 0x55, 0x66];
        let bssid_ch6_sec = [0xF8, 0xE7, 0x1E, 0xAA, 0xBB, 0x01];
        let bssid_ch6_open = [0xF8, 0xE7, 0x1E, 0xAA, 0xBB, 0x02];
        let client_toptalker = [0x00, 0x17, 0xF2, 0x99, 0x88, 0x77];
        let client_retry = [0x00, 0xE0, 0x4C, 0x55, 0x66, 0x77];

        for sec in 0u64..10 {
            let base = sec * 1_000_000;
            // Ch 3 AP ("CoffeeShop-24G")
            let b3 = build_beacon_mpdu(BeaconConfig {
                bssid: bssid_ch3,
                ssid: "CoffeeShop-24G",
                channel: 3,
                seq: 500 + sec as u16,
                cap_info: 0x0411,
                bw_40mhz_24g: false,
                vht_80mhz: false,
                he_wifi6: false,
                security: BeaconSec::Wpa2Psk,
                qbss_stations: Some((4, 30)),
                ap_name: None,
                wps_model: None,
                aruba_health_flags: None,
                multi_ap_flags: None,
                unknown_0xdd_counter: None,
            });
            push_pkt(
                base + 25_000,
                build_radiotap_frame(
                    SynthRadio {
                        tsft_us: base + 25_000,
                        freq_mhz: 2422,
                        rssi_dbm: -74,
                        bad_fcs: false,
                        ampdu_ref: None,
                        phy: SynthPhy::Legacy { rate_500kbps: 2 },
                    },
                    &b3,
                ),
            );

            // Ch 6 Security Mismatch pair ("Office-WiFi" WPA2 vs Open)
            let b6a = build_beacon_mpdu(BeaconConfig {
                bssid: bssid_ch6_sec,
                ssid: "Office-WiFi",
                channel: 6,
                seq: 600 + sec as u16,
                cap_info: 0x0431,
                bw_40mhz_24g: false,
                vht_80mhz: false,
                he_wifi6: false,
                security: BeaconSec::Wpa2Psk,
                qbss_stations: Some((7, 90)),
                ap_name: None,
                wps_model: None,
                aruba_health_flags: None,
                multi_ap_flags: None,
                unknown_0xdd_counter: None,
            });
            push_pkt(
                base + 30_000,
                build_radiotap_frame(
                    SynthRadio {
                        tsft_us: base + 30_000,
                        freq_mhz: 2437,
                        rssi_dbm: -55,
                        bad_fcs: false,
                        ampdu_ref: None,
                        phy: SynthPhy::Legacy { rate_500kbps: 2 },
                    },
                    &b6a,
                ),
            );

            let b6b = build_beacon_mpdu(BeaconConfig {
                bssid: bssid_ch6_open,
                ssid: "Office-WiFi",
                channel: 6,
                seq: 700 + sec as u16,
                cap_info: 0x0401,
                bw_40mhz_24g: false,
                vht_80mhz: false,
                he_wifi6: false,
                security: BeaconSec::Open,
                qbss_stations: Some((1, 20)),
                ap_name: None,
                wps_model: None,
                aruba_health_flags: None,
                multi_ap_flags: None,
                unknown_0xdd_counter: None,
            });
            push_pkt(
                base + 32_000,
                build_radiotap_frame(
                    SynthRadio {
                        tsft_us: base + 32_000,
                        freq_mhz: 2437,
                        rssi_dbm: -68,
                        bad_fcs: false,
                        ampdu_ref: None,
                        phy: SynthPhy::Legacy { rate_500kbps: 2 },
                    },
                    &b6b,
                ),
            );

            // Ch 6 Top Talker client (> 12% of Ch 6 airtime)
            for k in 0u64..15 {
                let ts = base + 100_000 + k * 25_000;
                let qos = build_qos_data_mpdu(
                    bssid_ch6_sec,
                    client_toptalker,
                    true,
                    false,
                    (sec * 20 + k) as u16,
                    1200,
                );
                push_pkt(
                    ts,
                    build_radiotap_frame(
                        SynthRadio {
                            tsft_us: ts,
                            freq_mhz: 2437,
                            rssi_dbm: -58,
                            bad_fcs: false,
                            ampdu_ref: None,
                            phy: SynthPhy::Legacy { rate_500kbps: 2 }, // 1 Mbps slow rate -> ~9800 us each -> ~14.7% sec airtime
                        },
                        &qos,
                    ),
                );
            }

            // Ch 6 High Retry client (8 frames/sec = 80 frames total, 50% retries -> > 40% HighRetryRate!)
            for k in 0u64..8 {
                let ts = base + 600_000 + k * 10_000;
                let retry = k % 2 == 1;
                let bad_fcs = sec % 3 == 0 && k == 7;
                let qos = build_qos_data_mpdu(
                    bssid_ch6_sec,
                    client_retry,
                    true,
                    retry,
                    (sec * 10 + k) as u16,
                    320,
                );
                push_pkt(
                    ts,
                    build_radiotap_frame(
                        SynthRadio {
                            tsft_us: ts,
                            freq_mhz: 2437,
                            rssi_dbm: -84,
                            bad_fcs,
                            ampdu_ref: None,
                            phy: SynthPhy::Ht11n {
                                mcs: 2,
                                bw_40mhz: false,
                                short_gi: false,
                            },
                        },
                        &qos,
                    ),
                );
            }

            // --- Scenario 4: Unknown 0xDD Mutation (OUI = DE:AD:BE, byte index 4 increments 1..=10) ---
            let b_unk = build_beacon_mpdu(BeaconConfig {
                bssid: [0xDE, 0xAD, 0xBE, 0x00, 0x00, 0x01],
                ssid: "VendorLab-TestAP",
                channel: 11,
                seq: 900 + sec as u16,
                cap_info: 0x0431,
                bw_40mhz_24g: false,
                vht_80mhz: false,
                he_wifi6: false,
                security: BeaconSec::Wpa2Psk,
                qbss_stations: None,
                ap_name: None,
                wps_model: None,
                aruba_health_flags: None,
                multi_ap_flags: None,
                unknown_0xdd_counter: Some((sec as u8) + 1),
            });
            push_pkt(
                base + 40_000,
                build_radiotap_frame(
                    SynthRadio {
                        tsft_us: base + 40_000,
                        freq_mhz: 2462,
                        rssi_dbm: -52,
                        bad_fcs: false,
                        ampdu_ref: None,
                        phy: SynthPhy::Legacy { rate_500kbps: 2 },
                    },
                    &b_unk,
                ),
            );

            // Evil Twin AP on Ch 6 (distinct OUI 66:55:44 vs F8:E7:1E, Open security under 'Office-WiFi')
            let b_evil = build_beacon_mpdu(BeaconConfig {
                bssid: [0x66, 0x55, 0x44, 0x33, 0x22, 0x11],
                ssid: "Office-WiFi",
                channel: 6,
                seq: 950 + sec as u16,
                cap_info: 0x0401,
                bw_40mhz_24g: false,
                vht_80mhz: false,
                he_wifi6: false,
                security: BeaconSec::Open,
                qbss_stations: None,
                ap_name: None,
                wps_model: None,
                aruba_health_flags: None,
                multi_ap_flags: None,
                unknown_0xdd_counter: None,
            });
            push_pkt(
                base + 34_000,
                build_radiotap_frame(
                    SynthRadio {
                        tsft_us: base + 34_000,
                        freq_mhz: 2437,
                        rssi_dbm: -46,
                        bad_fcs: false,
                        ampdu_ref: None,
                        phy: SynthPhy::Legacy { rate_500kbps: 2 },
                    },
                    &b_evil,
                ),
            );
        }

        // --- Scenario 5: Decryptable WPA2-PSK Demo on 'Corp-Voice' (Ch 36, passphrase: "radair2026") ---
        let psk_sta = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
        let anonce = [0x3Au8; 32];
        let snonce = [0x7Bu8; 32];
        let pmk = demo_corp_voice_pmk();
        let ptk = derive_ptk(
            pmk,
            MacAddr(bssid_corp_2),
            MacAddr(psk_sta),
            &anonce,
            &snonce,
        );

        let mut m1 = vec![0x88, 0x02, 0x00, 0x00]; // QoS Data, FromDS
        m1.extend_from_slice(&psk_sta);
        m1.extend_from_slice(&bssid_corp_2);
        m1.extend_from_slice(&bssid_corp_2);
        m1.extend_from_slice(&[0x10, 0x00, 0x00, 0x00]);
        m1.extend_from_slice(&[0xAA, 0xAA, 0x03, 0, 0, 0, 0x88, 0x8E]);
        let mut eapol1 = vec![0u8; 99];
        eapol1[0] = 2;
        eapol1[1] = 3;
        eapol1[2..4].copy_from_slice(&95u16.to_be_bytes());
        eapol1[4] = 2;
        eapol1[5..7].copy_from_slice(&0x008Au16.to_be_bytes());
        eapol1[7..9].copy_from_slice(&16u16.to_be_bytes()); // CCMP Key Length = 16
        eapol1[17..49].copy_from_slice(&anonce);
        m1.extend_from_slice(&eapol1);
        push_pkt(
            1_500_000,
            build_radiotap_frame(
                SynthRadio {
                    tsft_us: 1_500_000,
                    freq_mhz: 5180,
                    rssi_dbm: -49,
                    bad_fcs: false,
                    ampdu_ref: None,
                    phy: SynthPhy::Legacy { rate_500kbps: 12 },
                },
                &m1,
            ),
        );

        let mut m2 = vec![0x88, 0x01, 0x00, 0x00]; // QoS Data, ToDS
        m2.extend_from_slice(&bssid_corp_2);
        m2.extend_from_slice(&psk_sta);
        m2.extend_from_slice(&bssid_corp_2);
        m2.extend_from_slice(&[0x20, 0x00, 0x00, 0x00]);
        m2.extend_from_slice(&[0xAA, 0xAA, 0x03, 0, 0, 0, 0x88, 0x8E]);
        let rsn_ie_m2: [u8; 22] = [
            0x30, 20, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x01,
            0x00, 0x00, 0x0F, 0xAC, 0x02, 0x00, 0x00,
        ];
        let mut eapol2 = vec![0u8; 99 + rsn_ie_m2.len()];
        eapol2[0] = 2;
        eapol2[1] = 3;
        eapol2[2..4].copy_from_slice(&((95 + rsn_ie_m2.len()) as u16).to_be_bytes());
        eapol2[4] = 2;
        eapol2[5..7].copy_from_slice(&0x010Au16.to_be_bytes());
        eapol2[7..9].copy_from_slice(&16u16.to_be_bytes());
        eapol2[17..49].copy_from_slice(&snonce);
        eapol2[97..99].copy_from_slice(&(rsn_ie_m2.len() as u16).to_be_bytes());
        eapol2[99..].copy_from_slice(&rsn_ie_m2);
        let mic = hmac_sha1(&ptk[..16], &eapol2);
        eapol2[81..97].copy_from_slice(&mic[..16]);
        m2.extend_from_slice(&eapol2);
        push_pkt(
            1_505_000,
            build_radiotap_frame(
                SynthRadio {
                    tsft_us: 1_505_000,
                    freq_mhz: 5180,
                    rssi_dbm: -51,
                    bad_fcs: false,
                    ampdu_ref: None,
                    phy: SynthPhy::Legacy { rate_500kbps: 12 },
                },
                &m2,
            ),
        );

        let mut tk = [0u8; 16];
        tk.copy_from_slice(&ptk[32..48]);

        fn finish_ipv4_checksum(pkt: &mut [u8]) {
            let mut sum = 0u32;
            for &chunk in pkt[..20].as_chunks::<2>().0 {
                sum += u32::from(u16::from_be_bytes(chunk));
            }
            while (sum >> 16) != 0 {
                sum = (sum & 0xFFFF) + (sum >> 16);
            }
            let csum = !(sum as u16);
            pkt[10..12].copy_from_slice(&csum.to_be_bytes());
        }

        // Encrypted CCMP IPv4/ICMP Echo Request frame (192.168.10.50 -> 8.8.8.8)
        let mut mac_icmp = vec![0x88, 0x41, 0x00, 0x00];
        mac_icmp.extend_from_slice(&bssid_corp_2);
        mac_icmp.extend_from_slice(&psk_sta);
        mac_icmp.extend_from_slice(&bssid_corp_2);
        mac_icmp.extend_from_slice(&[0x30, 0x00, 0x00, 0x00]);
        let mut llc_icmp = vec![0xAA, 0xAA, 0x03, 0, 0, 0, 0x08, 0x00];
        let mut ipv4_icmp = vec![0u8; 28];
        ipv4_icmp[0] = 0x45;
        ipv4_icmp[2..4].copy_from_slice(&28u16.to_be_bytes());
        ipv4_icmp[8] = 64; // TTL
        ipv4_icmp[9] = 1; // ICMP
        ipv4_icmp[12..16].copy_from_slice(&[192, 168, 10, 50]);
        ipv4_icmp[16..20].copy_from_slice(&[8, 8, 8, 8]);
        finish_ipv4_checksum(&mut ipv4_icmp);
        ipv4_icmp[20] = 8; // ICMP Echo Request
        ipv4_icmp[22..24].copy_from_slice(&0xF7FFu16.to_be_bytes());
        llc_icmp.extend_from_slice(&ipv4_icmp);
        let enc_icmp = encrypt_ccmp_mpdu(&mac_icmp, [1, 0, 0, 0x20, 0, 0, 0, 0], &llc_icmp, &tk)
            .expect("encrypt sample ICMP");
        push_pkt(
            1_510_000,
            build_radiotap_frame(
                SynthRadio {
                    tsft_us: 1_510_000,
                    freq_mhz: 5180,
                    rssi_dbm: -50,
                    bad_fcs: false,
                    ampdu_ref: None,
                    phy: SynthPhy::Legacy { rate_500kbps: 24 },
                },
                &enc_icmp,
            ),
        );

        // Encrypted CCMP IPv4/UDP DNS query frame (STA -> AP, ToDS=1, 192.168.10.50:53535 -> 1.1.1.1:53)
        let mut mac_udp = vec![0x88, 0x41, 0x00, 0x00];
        mac_udp.extend_from_slice(&bssid_corp_2);
        mac_udp.extend_from_slice(&psk_sta);
        mac_udp.extend_from_slice(&bssid_corp_2);
        mac_udp.extend_from_slice(&[0x40, 0x00, 0x00, 0x00]);
        let mut llc_udp = vec![0xAA, 0xAA, 0x03, 0, 0, 0, 0x08, 0x00];
        let mut ipv4_udp = vec![0u8; 32];
        ipv4_udp[0] = 0x45;
        ipv4_udp[2..4].copy_from_slice(&32u16.to_be_bytes());
        ipv4_udp[8] = 64; // TTL
        ipv4_udp[9] = 17; // UDP
        ipv4_udp[12..16].copy_from_slice(&[192, 168, 10, 50]);
        ipv4_udp[16..20].copy_from_slice(&[1, 1, 1, 1]);
        finish_ipv4_checksum(&mut ipv4_udp);
        ipv4_udp[20..22].copy_from_slice(&53535u16.to_be_bytes());
        ipv4_udp[22..24].copy_from_slice(&53u16.to_be_bytes());
        ipv4_udp[24..26].copy_from_slice(&12u16.to_be_bytes());
        llc_udp.extend_from_slice(&ipv4_udp);
        let enc_udp = encrypt_ccmp_mpdu(&mac_udp, [2, 0, 0, 0x20, 0, 0, 0, 0], &llc_udp, &tk)
            .expect("encrypt sample UDP");
        push_pkt(
            1_515_000,
            build_radiotap_frame(
                SynthRadio {
                    tsft_us: 1_515_000,
                    freq_mhz: 5180,
                    rssi_dbm: -49,
                    bad_fcs: false,
                    ampdu_ref: None,
                    phy: SynthPhy::Legacy { rate_500kbps: 24 },
                },
                &enc_udp,
            ),
        );

        // --- Scenario 6: Probe Requests (2 Randomized MACs clustering via IE fingerprint) & Deauth Flood ---
        let rand_sta_1 = [0x02, 0xA1, 0xB2, 0xC3, 0xD4, 0x01];
        let rand_sta_2 = [0x02, 0xA1, 0xB2, 0xC3, 0xD4, 0x02];
        for (step, sec) in (2u64..=5).enumerate() {
            for (sub, (sta, ssid)) in [
                (rand_sta_1, "Eduroam-Campus"),
                (rand_sta_1, "Lab-5G"),
                (rand_sta_2, "Eduroam-Campus"),
                (rand_sta_2, "Lab-5G"),
            ]
            .into_iter()
            .enumerate()
            {
                let ts = sec * 1_000_000 + 45_000 + (sub as u64) * 5_000;
                let probe = build_probe_req_mpdu(sta, ssid, (step * 8 + sub) as u16);
                push_pkt(
                    ts,
                    build_radiotap_frame(
                        SynthRadio {
                            tsft_us: ts,
                            freq_mhz: 2437,
                            rssi_dbm: -62,
                            bad_fcs: false,
                            ampdu_ref: None,
                            phy: SynthPhy::Legacy { rate_500kbps: 2 },
                        },
                        &probe,
                    ),
                );
            }
        }

        // Deauth flood burst at t=7s (16 frames -> WIDS DeauthFlood + Critical alert marker at 7s)
        for i in 0u64..16 {
            let ts = 7_100_000 + i * 8_000;
            let deauth = build_deauth_mpdu(bssid_ch6_sec, client_toptalker, 1200 + i as u16);
            push_pkt(
                ts,
                build_radiotap_frame(
                    SynthRadio {
                        tsft_us: ts,
                        freq_mhz: 2437,
                        rssi_dbm: -45,
                        bad_fcs: false,
                        ampdu_ref: None,
                        phy: SynthPhy::Legacy { rate_500kbps: 2 },
                    },
                    &deauth,
                ),
            );
        }
    }
    out
}

/// Writes [`generate_sample_pcapng_bytes`] atomically to `path` and returns byte length.
pub fn write_sample_pcapng(path: &Path) -> std::io::Result<usize> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let bytes = generate_sample_pcapng_bytes();
    let mut file = std::fs::File::create(path)?;
    file.write_all(&bytes)?;
    file.flush()?;
    Ok(bytes.len())
}

fn write_packets_to_pcapng(path: &Path, packets: &[(u64, Vec<u8>)]) -> std::io::Result<usize> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let file = std::fs::File::create(path)?;
    let mut writer = PcapNgWriter::new(std::io::BufWriter::new(file))
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    let idb = InterfaceDescriptionBlock {
        linktype: DataLink::IEEE802_11_RADIOTAP,
        snaplen: 65535,
        options: vec![InterfaceDescriptionOption::IfTsResol(9)],
    };
    writer
        .write_block(&idb.into_block())
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    for (ts_us, raw) in packets {
        let epb = EnhancedPacketBlock {
            interface_id: 0,
            timestamp: Duration::from_micros(*ts_us),
            original_len: raw.len() as u32,
            data: Cow::Borrowed(raw),
            options: vec![],
        };
        writer
            .write_block(&epb.into_block())
            .map_err(|e| std::io::Error::other(e.to_string()))?;
    }
    writer
        .get_mut()
        .flush()
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    Ok(packets.len())
}

/// Emits a deterministic multi-PHY calibration `.pcapng` trace covering Legacy CCK/OFDM,
/// HT (11n), VHT (11ac), and HE (11ax) including A-MPDUs for Wireshark comparison and accuracy checks.
pub fn write_multi_phy_accuracy_pcapng(path: &Path) -> std::io::Result<usize> {
    let b24 = [0x02, 0x11, 0x22, 0x00, 0x00, 0x01];
    let c24 = [0x02, 0x11, 0x22, 0x00, 0x00, 0x11];
    let b5 = [0x02, 0x11, 0x22, 0x00, 0x00, 0x02];
    let c5 = [0x02, 0x11, 0x22, 0x00, 0x00, 0x22];
    let mut pkts: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut seq = 1u16;

    // 1. 802.11b 1 Mbps & 11 Mbps CCK (2.4 GHz CH 1)
    for i in 0..8u64 {
        let ts = 10_000 + i * 20_000;
        let rate = if i % 2 == 0 { 2 } else { 22 };
        let mpdu = build_qos_data_mpdu(b24, c24, true, false, seq, 400);
        seq += 1;
        pkts.push((
            ts,
            build_radiotap_frame(
                SynthRadio {
                    tsft_us: ts,
                    freq_mhz: 2412,
                    rssi_dbm: -50,
                    bad_fcs: false,
                    ampdu_ref: None,
                    phy: SynthPhy::Legacy { rate_500kbps: rate },
                },
                &mpdu,
            ),
        ));
    }
    // 2. 802.11g (2412 MHz) and 802.11a (5180 MHz) OFDM at 6 & 54 Mbps
    for (idx, (freq, rate)) in [(2412u16, 12u8), (2412, 108), (5180, 12), (5180, 108)]
        .into_iter()
        .enumerate()
    {
        for j in 0..4u64 {
            let ts = 200_000 + (idx as u64 * 4 + j) * 10_000;
            let mpdu = build_qos_data_mpdu(b5, c5, false, false, seq, 600);
            seq += 1;
            pkts.push((
                ts,
                build_radiotap_frame(
                    SynthRadio {
                        tsft_us: ts,
                        freq_mhz: freq,
                        rssi_dbm: -48,
                        bad_fcs: false,
                        ampdu_ref: None,
                        phy: SynthPhy::Legacy { rate_500kbps: rate },
                    },
                    &mpdu,
                ),
            ));
        }
    }
    // 3. 802.11n HT (20/40 MHz, LGI/SGI) + A-MPDU pair
    for (idx, (mcs, bw40, sgi, ampdu)) in [
        (7u8, false, false, None),
        (15, true, true, None),
        (7, false, true, Some(101u32)),
        (7, false, true, Some(101u32)),
    ]
    .into_iter()
    .enumerate()
    {
        for j in 0..4u64 {
            let ts = 400_000 + (idx as u64 * 4 + j) * 5_000;
            let mpdu = build_qos_data_mpdu(b5, c5, false, false, seq, 1200);
            seq += 1;
            pkts.push((
                ts,
                build_radiotap_frame(
                    SynthRadio {
                        tsft_us: ts,
                        freq_mhz: 5180,
                        rssi_dbm: -44,
                        bad_fcs: false,
                        ampdu_ref: ampdu,
                        phy: SynthPhy::Ht11n {
                            mcs,
                            bw_40mhz: bw40,
                            short_gi: sgi,
                        },
                    },
                    &mpdu,
                ),
            ));
        }
    }
    // 4. 802.11ac VHT (40/80 MHz, 1SS/2SS, LGI/SGI) + A-MPDU pair
    for (idx, (mcs, nss, bw_code, sgi, ampdu)) in [
        (8u8, 1u8, 1u8, false, None),
        (9, 2, 4, true, None),
        (9, 2, 4, true, Some(202u32)),
        (9, 2, 4, true, Some(202u32)),
    ]
    .into_iter()
    .enumerate()
    {
        for j in 0..4u64 {
            let ts = 600_000 + (idx as u64 * 4 + j) * 5_000;
            let mpdu = build_qos_data_mpdu(b5, c5, false, false, seq, 1400);
            seq += 1;
            pkts.push((
                ts,
                build_radiotap_frame(
                    SynthRadio {
                        tsft_us: ts,
                        freq_mhz: 5180,
                        rssi_dbm: -42,
                        bad_fcs: false,
                        ampdu_ref: ampdu,
                        phy: SynthPhy::Vht11ac {
                            mcs,
                            nss,
                            bw_code,
                            short_gi: sgi,
                        },
                    },
                    &mpdu,
                ),
            ));
        }
    }
    // 5. 802.11ax HE (SU 20/80/160 MHz, ER-SU, MU, 1x/2x/4x LTF, LDPC)
    for (idx, (mcs, nss, bw_code, gi_code, ltf_size, fmt, ldpc)) in [
        (0u8, 1u8, 0u8, 2u8, 3u8, 0u8, true),
        (11, 2, 2, 0, 2, 0, true),
        (9, 2, 3, 1, 2, 2, false),
        (2, 1, 0, 1, 1, 1, true),
    ]
    .into_iter()
    .enumerate()
    {
        for j in 0..4u64 {
            let ts = 800_000 + (idx as u64 * 4 + j) * 5_000;
            let mpdu = build_qos_data_mpdu(b5, c5, false, false, seq, 1400);
            seq += 1;
            pkts.push((
                ts,
                build_radiotap_frame(
                    SynthRadio {
                        tsft_us: ts,
                        freq_mhz: 5180,
                        rssi_dbm: -40,
                        bad_fcs: false,
                        ampdu_ref: None,
                        phy: SynthPhy::He11ax {
                            mcs,
                            nss,
                            bw_code,
                            gi_code,
                            ltf_size,
                            ppdu_format: fmt,
                            ldpc,
                        },
                    },
                    &mpdu,
                ),
            ));
        }
    }
    write_packets_to_pcapng(path, &pkts)
}

/// Generates paired static-config and controlled-mutation `.pcapng` traces for measuring
/// Vendor-IE (`0xDD`) false-positive vs. true-positive detection rates.
pub fn write_vendor_ie_fp_pair(
    static_path: &Path,
    mutating_path: &Path,
) -> std::io::Result<(usize, usize)> {
    let b_static1 = [0x00, 0x40, 0x96, 0xAA, 0x00, 0x01];
    let b_static2 = [0x00, 0x18, 0x0A, 0xAA, 0x00, 0x02];
    let b_mut = [0xDE, 0xAD, 0xBE, 0xAA, 0x00, 0x03];

    let mut static_pkts = Vec::new();
    let mut mutating_pkts = Vec::new();
    for i in 0..60u64 {
        let ts = 100_000 + i * 100_000;
        let b1 = build_beacon_mpdu(BeaconConfig {
            bssid: b_static1,
            ssid: "Static-Corp",
            channel: 36,
            seq: i as u16 + 1,
            cap_info: 0x0411,
            bw_40mhz_24g: false,
            vht_80mhz: true,
            he_wifi6: false,
            security: BeaconSec::Wpa2Psk,
            qbss_stations: Some((4, 30)),
            ap_name: Some("AP-Static-01"),
            wps_model: None,
            aruba_health_flags: None,
            multi_ap_flags: Some(0x20),
            unknown_0xdd_counter: None,
        });
        let b2 = build_beacon_mpdu(BeaconConfig {
            bssid: b_static2,
            ssid: "Static-Guest",
            channel: 6,
            seq: i as u16 + 100,
            cap_info: 0x0411,
            bw_40mhz_24g: false,
            vht_80mhz: false,
            he_wifi6: false,
            security: BeaconSec::Wpa2Psk,
            qbss_stations: Some((2, 20)),
            ap_name: None,
            wps_model: Some(("TestVendor", "Model-A")),
            aruba_health_flags: None,
            multi_ap_flags: None,
            unknown_0xdd_counter: Some(42), // Held constant across all frames -> 0 false mutations
        });
        static_pkts.push((
            ts,
            build_radiotap_frame(
                SynthRadio {
                    tsft_us: ts,
                    freq_mhz: 5180,
                    rssi_dbm: -45,
                    bad_fcs: false,
                    ampdu_ref: None,
                    phy: SynthPhy::Legacy { rate_500kbps: 12 },
                },
                &b1,
            ),
        ));
        static_pkts.push((
            ts + 1_000,
            build_radiotap_frame(
                SynthRadio {
                    tsft_us: ts + 1_000,
                    freq_mhz: 2437,
                    rssi_dbm: -50,
                    bad_fcs: false,
                    ampdu_ref: None,
                    phy: SynthPhy::Legacy { rate_500kbps: 12 },
                },
                &b2,
            ),
        ));

        let bm = build_beacon_mpdu(BeaconConfig {
            bssid: b_mut,
            ssid: "Lab-Mutate",
            channel: 6,
            seq: i as u16 + 300,
            cap_info: 0x0401,
            bw_40mhz_24g: false,
            vht_80mhz: false,
            he_wifi6: false,
            security: BeaconSec::Open,
            qbss_stations: Some((3, 40)),
            ap_name: None,
            wps_model: None,
            aruba_health_flags: Some((i % 4) as u8),
            multi_ap_flags: None,
            unknown_0xdd_counter: Some((i & 0xFF) as u8),
        });
        mutating_pkts.push((
            ts,
            build_radiotap_frame(
                SynthRadio {
                    tsft_us: ts,
                    freq_mhz: 2437,
                    rssi_dbm: -46,
                    bad_fcs: false,
                    ampdu_ref: None,
                    phy: SynthPhy::Legacy { rate_500kbps: 12 },
                },
                &bm,
            ),
        ));
    }

    let n_static = write_packets_to_pcapng(static_path, &static_pkts)?;
    let n_mut = write_packets_to_pcapng(mutating_path, &mutating_pkts)?;
    Ok((n_static, n_mut))
}

/// Generates paired synthetic Before/After traces where legacy 2 Mbps CCK frames are migrated
/// to 12 Mbps OFDM so `radair validate` accuracy can be measured deterministically.
pub fn write_what_if_validation_pair(
    before_path: &Path,
    after_path: &Path,
) -> std::io::Result<(usize, usize)> {
    let bssid = [0x02, 0x55, 0x66, 0x00, 0x00, 0x06];
    let sta_legacy = [0x02, 0x55, 0x66, 0x00, 0x00, 0x10];
    let sta_fast = [0x02, 0x55, 0x66, 0x00, 0x00, 0x20];

    let mut before_pkts = Vec::new();
    let mut after_pkts = Vec::new();

    for sec in 0..10u64 {
        let base = sec * 1_000_000 + 10_000;
        let beacon = build_beacon_mpdu(BeaconConfig {
            bssid,
            ssid: "Validate-CH6",
            channel: 6,
            seq: (sec + 1) as u16,
            cap_info: 0x0411,
            bw_40mhz_24g: false,
            vht_80mhz: false,
            he_wifi6: false,
            security: BeaconSec::Wpa2Psk,
            qbss_stations: Some((2, 60)),
            ap_name: None,
            wps_model: None,
            aruba_health_flags: None,
            multi_ap_flags: None,
            unknown_0xdd_counter: None,
        });
        let raw_b_before = build_radiotap_frame(
            SynthRadio {
                tsft_us: base,
                freq_mhz: 2437,
                rssi_dbm: -45,
                bad_fcs: false,
                ampdu_ref: None,
                phy: SynthPhy::Legacy { rate_500kbps: 4 }, // 2 Mbps CCK (~6x slower than 12M OFDM)
            },
            &beacon,
        );
        let raw_b_after = build_radiotap_frame(
            SynthRadio {
                tsft_us: base,
                freq_mhz: 2437,
                rssi_dbm: -45,
                bad_fcs: false,
                ampdu_ref: None,
                phy: SynthPhy::Legacy { rate_500kbps: 24 }, // 12 Mbps OFDM
            },
            &beacon,
        );
        before_pkts.push((base, raw_b_before));
        after_pkts.push((base, raw_b_after));

        // Legacy client burst (~1500B payloads @ 2 Mbps CCK vs migrated @ 12 Mbps OFDM)
        for j in 0..35u64 {
            let ts = base + 20_000 + j * 15_000;
            let seq = (sec * 40 + j + 1) as u16;
            let d = build_qos_data_mpdu(bssid, sta_legacy, false, false, seq, 1400);
            before_pkts.push((
                ts,
                build_radiotap_frame(
                    SynthRadio {
                        tsft_us: ts,
                        freq_mhz: 2437,
                        rssi_dbm: -50,
                        bad_fcs: false,
                        ampdu_ref: None,
                        phy: SynthPhy::Legacy { rate_500kbps: 4 },
                    },
                    &d,
                ),
            ));
            after_pkts.push((
                ts,
                build_radiotap_frame(
                    SynthRadio {
                        tsft_us: ts,
                        freq_mhz: 2437,
                        rssi_dbm: -50,
                        bad_fcs: false,
                        ampdu_ref: None,
                        phy: SynthPhy::Legacy { rate_500kbps: 24 },
                    },
                    &d,
                ),
            ));
        }

        // Fast background OFDM client unchanged in Before & After
        for j in 0..40u64 {
            let ts = base + 560_000 + j * 8_000;
            let seq = (sec * 40 + j + 500) as u16;
            let d = build_qos_data_mpdu(bssid, sta_fast, true, false, seq, 1200);
            let raw = build_radiotap_frame(
                SynthRadio {
                    tsft_us: ts,
                    freq_mhz: 2437,
                    rssi_dbm: -44,
                    bad_fcs: false,
                    ampdu_ref: None,
                    phy: SynthPhy::Legacy { rate_500kbps: 96 }, // 48 Mbps
                },
                &d,
            );
            before_pkts.push((ts, raw.clone()));
            after_pkts.push((ts, raw));
        }
    }

    let n_before = write_packets_to_pcapng(before_path, &before_pkts)?;
    let n_after = write_packets_to_pcapng(after_path, &after_pkts)?;
    Ok((n_before, n_after))
}

/// Streams `frame_count` synthetic mixed-PHY 802.11 frames directly to `.pcapng` in O(1) memory
/// for performance benchmarking (e.g. 1,000,000 frames).
pub fn write_benchmark_pcapng(path: &Path, frame_count: usize) -> std::io::Result<u64> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let file = std::fs::File::create(path)?;
    let mut writer = PcapNgWriter::new(std::io::BufWriter::with_capacity(256 * 1024, file))
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    let idb = InterfaceDescriptionBlock {
        linktype: DataLink::IEEE802_11_RADIOTAP,
        snaplen: 65535,
        options: vec![InterfaceDescriptionOption::IfTsResol(9)],
    };
    writer
        .write_block(&idb.into_block())
        .map_err(|e| std::io::Error::other(e.to_string()))?;

    let b24 = [0x02, 0x90, 0x00, 0x00, 0x00, 0x01];
    let c24 = [0x02, 0x90, 0x00, 0x00, 0x00, 0x11];
    let b5 = [0x02, 0x90, 0x00, 0x00, 0x00, 0x02];
    let c5 = [0x02, 0x90, 0x00, 0x00, 0x00, 0x22];

    let tpl_beacon = build_radiotap_frame(
        SynthRadio {
            tsft_us: 1_000,
            freq_mhz: 5180,
            rssi_dbm: -45,
            bad_fcs: false,
            ampdu_ref: None,
            phy: SynthPhy::Legacy { rate_500kbps: 12 },
        },
        &build_beacon_mpdu(BeaconConfig {
            bssid: b5,
            ssid: "Bench-5G",
            channel: 36,
            seq: 1,
            cap_info: 0x0411,
            bw_40mhz_24g: false,
            vht_80mhz: true,
            he_wifi6: false,
            security: BeaconSec::Wpa2Psk,
            qbss_stations: Some((12, 70)),
            ap_name: Some("Bench-AP"),
            wps_model: None,
            aruba_health_flags: None,
            multi_ap_flags: None,
            unknown_0xdd_counter: None,
        }),
    );
    let tpl_vht = build_radiotap_frame(
        SynthRadio {
            tsft_us: 2_000,
            freq_mhz: 5180,
            rssi_dbm: -48,
            bad_fcs: false,
            ampdu_ref: Some(1),
            phy: SynthPhy::Vht11ac {
                mcs: 9,
                nss: 2,
                bw_code: 4,
                short_gi: true,
            },
        },
        &build_qos_data_mpdu(b5, c5, false, false, 1, 1400),
    );
    let tpl_24g = build_radiotap_frame(
        SynthRadio {
            tsft_us: 3_000,
            freq_mhz: 2437,
            rssi_dbm: -56,
            bad_fcs: false,
            ampdu_ref: None,
            phy: SynthPhy::Legacy { rate_500kbps: 4 },
        },
        &build_qos_data_mpdu(b24, c24, true, true, 1, 900),
    );
    let tpl_he = build_radiotap_frame(
        SynthRadio {
            tsft_us: 4_000,
            freq_mhz: 5180,
            rssi_dbm: -42,
            bad_fcs: false,
            ampdu_ref: None,
            phy: SynthPhy::He11ax {
                mcs: 11,
                nss: 2,
                bw_code: 2,
                gi_code: 0,
                ltf_size: 2,
                ppdu_format: 0,
                ldpc: true,
            },
        },
        &build_qos_data_mpdu(b5, c5, false, false, 1, 1400),
    );

    let templates = [tpl_beacon, tpl_vht, tpl_24g, tpl_he];
    for i in 0..frame_count {
        let ts_us = (i as u64) * 50;
        let tpl = &templates[i % templates.len()];
        let epb = EnhancedPacketBlock {
            interface_id: 0,
            timestamp: Duration::from_micros(ts_us),
            original_len: tpl.len() as u32,
            data: Cow::Borrowed(tpl),
            options: vec![],
        };
        writer
            .write_block(&epb.into_block())
            .map_err(|e| std::io::Error::other(e.to_string()))?;
    }
    writer
        .get_mut()
        .flush()
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    Ok(std::fs::metadata(path)?.len())
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use pcap_file::pcapng::Block;
    use pcap_file::pcapng::PcapNgReader;

    use super::*;

    #[test]
    fn generates_valid_pcapng_and_roundtrips_via_pcap_file() {
        let bytes = generate_sample_pcapng_bytes();
        assert!(
            bytes.len() > 100_000,
            "unexpected small sample size: {}",
            bytes.len()
        );

        let mut reader = PcapNgReader::new(Cursor::new(&bytes)).expect("valid pcapng stream");
        let mut if_count = 0usize;
        let mut pkt_count = 0usize;

        while let Some(block) = reader.next_block() {
            match block.expect("block decode") {
                Block::InterfaceDescription(idb) => {
                    assert_eq!(idb.linktype, DataLink::IEEE802_11_RADIOTAP);
                    if_count += 1;
                }
                Block::EnhancedPacket(epb) => {
                    assert!(epb.data.len() > 30);
                    pkt_count += 1;
                }
                _ => {}
            }
        }

        assert_eq!(if_count, 1);
        // 3110 baseline + 10 Evil Twin beacons + 4 PSK/CCMP + 16 ProbeReq + 16 Deauth = 3156
        assert_eq!(pkt_count, SAMPLE_PACKET_COUNT);
    }

    #[test]
    fn generates_sample_pcapng_to_temp_file_without_mutating_workspace() {
        let sample_path =
            std::env::temp_dir().join(format!("radair_sample_test_{}.pcapng", std::process::id()));
        let written = write_sample_pcapng(&sample_path).expect("write temp sample_capture.pcapng");
        assert!(sample_path.exists());
        assert_eq!(
            std::fs::metadata(&sample_path).unwrap().len() as usize,
            written
        );
        let _ = std::fs::remove_file(&sample_path);
    }

    #[test]
    fn generates_multi_phy_accuracy_vendor_fp_whatif_and_benchmark_traces() {
        let dir = std::env::temp_dir().join(format!("radair_synth_ext_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let multi = dir.join("multi.pcapng");
        let st = dir.join("static.pcapng");
        let mt = dir.join("mutating.pcapng");
        let bef = dir.join("before.pcapng");
        let aft = dir.join("after.pcapng");
        let bench = dir.join("bench.pcapng");

        let n_multi = write_multi_phy_accuracy_pcapng(&multi).expect("multi phy");
        assert!(n_multi >= 40);
        let bytes = std::fs::read(&multi).expect("read multi");
        let mut az = crate::CaptureAnalyzer::default();
        let parsed = az.ingest_capture_bytes(&bytes).expect("ingest multi");
        assert_eq!(parsed, n_multi);
        assert!(az.loss_tracker.overall.rate_estimated_frames == 0);

        let (ns, nm) = write_vendor_ie_fp_pair(&st, &mt).expect("vendor pair");
        assert_eq!(ns, 120);
        assert_eq!(nm, 60);

        let (nb, na) = write_what_if_validation_pair(&bef, &aft).expect("whatif pair");
        assert_eq!(nb, na);

        let bench_bytes = write_benchmark_pcapng(&bench, 200).expect("bench");
        assert!(bench_bytes > 10_000);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
