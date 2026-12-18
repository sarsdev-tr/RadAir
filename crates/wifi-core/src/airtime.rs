// SPDX-License-Identifier: GPL-3.0-or-later
//! Deterministic IEEE 802.11 PHY Airtime calculation engine (microseconds).

use crate::mcs_table;
use crate::model::{Band, FrameKind, PhyMode};
use crate::radiotap_ext::{HeInfo, HePpduFormat, RadiotapInfo};

/// Result of calculating physical air occupation time for one 802.11 frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AirtimeResult {
    pub total_us: u64,
    pub preamble_us: u64,
    pub payload_us: u64,
    pub phy: PhyMode,
    pub rate_kbps: u32,
    pub bw_mhz: u16,
    pub mcs_index: Option<u8>,
    pub nss: u8,
    pub gi_ns: u16,
    pub is_ampdu_subframe: bool,
    pub estimated: bool,
}

#[inline]
fn ceil_to_symbol_us(on_air_bytes: usize, rate_kbps: u32, sym_ns: u64) -> u64 {
    ceil_to_symbol_us_coded(on_air_bytes, rate_kbps, sym_ns, false)
}

#[inline]
fn ceil_to_symbol_us_coded(on_air_bytes: usize, rate_kbps: u32, sym_ns: u64, ldpc: bool) -> u64 {
    if rate_kbps == 0 {
        return 0;
    }
    // BCC includes 16-bit SERVICE + 6-bit tail (22b); LDPC omits the 6-bit BCC tail per IEEE 802.11ax §27.4.3.
    let framing_bits = if ldpc { 16 } else { 22 };
    let total_bits = (on_air_bytes as u64)
        .saturating_mul(8)
        .saturating_add(framing_bits);
    let raw_ns = total_bits
        .saturating_mul(1_000_000)
        .div_ceil(u64::from(rate_kbps));
    let symbols = raw_ns.div_ceil(sym_ns);
    symbols.saturating_mul(sym_ns).div_ceil(1_000)
}

#[inline]
fn ampdu_subframe_payload_us(on_air_bytes: usize, rate_kbps: u32) -> u64 {
    ((on_air_bytes as u64)
        .saturating_add(4)
        .saturating_mul(8_000))
    .div_ceil(u64::from(rate_kbps.max(1)))
}

/// Computes IEEE 802.11ax-2021 §27.3.11 / EHT preamble duration in microseconds.
fn he_eht_preamble_us(he: &HeInfo, is_eht: bool) -> u64 {
    // IEEE 802.11ax Table 27-19: N_HE-LTF mapping from N_STS when not signaled in Radiotap.
    let n_ltf = if he.num_ltf_symbols > 0 {
        u64::from(he.num_ltf_symbols)
    } else {
        match he.nss {
            0 | 1 => 1,
            2 => 2,
            3 | 4 => 4,
            5 | 6 => 6,
            7 | 8 => 8,
            _ => {
                if is_eht {
                    16
                } else {
                    8
                }
            }
        }
    };
    let ltf_sym_ns = if he.ltf_sym_ns > 0 {
        u64::from(he.ltf_sym_ns)
    } else if he.gi_ns >= 3200 {
        12_800
    } else {
        6_400
    };
    // Pre-LTF fixed portion in us:
    // HE SU: L-STF(8)+L-LTF(8)+L-SIG(4)+RL-SIG(4)+HE-SIG-A(8)+HE-STF(4) = 36 us
    // HE ER-SU: +8 us extended HE-SIG-A = 44 us; HE MU: +4 us HE-SIG-B min = 40 us; HE TB: +4 us HE-STF = 40 us
    // EHT: L-STF(8)+L-LTF(8)+L-SIG(4)+RL-SIG(4)+U-SIG(8)+EHT-SIG(4)+EHT-STF(4) = 40 us
    let pre_ltf_us: u64 = if is_eht {
        40
    } else {
        match he.ppdu_format {
            HePpduFormat::Su => 36,
            HePpduFormat::ExtSu => 44,
            HePpduFormat::Mu | HePpduFormat::Trig => 40,
        }
    };
    let ltf_total_ns = n_ltf.saturating_mul(ltf_sym_ns.saturating_add(u64::from(he.gi_ns)));
    pre_ltf_us.saturating_add(ltf_total_ns.div_ceil(1_000))
}

#[inline]
fn ofdm_n_dbps(rate_kbps: u32) -> u64 {
    match rate_kbps {
        6_000 => 24,
        9_000 => 36,
        12_000 => 48,
        18_000 => 72,
        24_000 => 96,
        36_000 => 144,
        48_000 => 192,
        54_000 => 216,
        other => ((u64::from(other) * 4) / 1_000).max(24),
    }
}

/// Computes exact IEEE 802.11 airtime (`T_preamble + T_data`) in microseconds.
///
/// `is_ampdu_subframe` should be `true` when this frame shares the same Radiotap
/// `ampdu_ref` as the preceding frame on the same channel so preamble overhead is
/// charged once per A-MPDU aggregate.
pub fn calculate_frame_airtime(
    rt: &RadiotapInfo,
    on_air_bytes: usize,
    kind: FrameKind,
    is_ampdu_subframe: bool,
) -> AirtimeResult {
    let (band, _) = rt.band_and_channel();

    // 1. EHT (802.11be) / HE (802.11ax)
    if let Some(he) = rt.eht.or(rt.he) {
        let is_eht = rt.eht.is_some() || he.bw_mhz >= 320 || he.mcs_index >= 12;
        let (phy, rate_kbps) = if is_eht {
            (
                PhyMode::Eht11be,
                mcs_table::eht_kbps(he.bw_mhz, he.mcs_index, he.nss, he.gi_ns),
            )
        } else {
            (
                PhyMode::He11ax,
                mcs_table::he_kbps(he.bw_mhz, he.mcs_index, he.nss, he.gi_ns),
            )
        };
        let preamble_us = if is_ampdu_subframe {
            0
        } else {
            he_eht_preamble_us(&he, is_eht)
        };
        let sym_ns = 12_800 + u64::from(he.gi_ns);
        let payload_us = if is_ampdu_subframe {
            ampdu_subframe_payload_us(on_air_bytes, rate_kbps)
        } else {
            let signal_ext_us = if band == Band::Band24Ghz { 6 } else { 0 };
            ceil_to_symbol_us_coded(on_air_bytes, rate_kbps, sym_ns, he.ldpc)
                .saturating_add(u64::from(he.pe_us))
                .saturating_add(signal_ext_us)
        };
        return AirtimeResult {
            total_us: preamble_us.saturating_add(payload_us),
            preamble_us,
            payload_us,
            phy,
            rate_kbps,
            bw_mhz: he.bw_mhz,
            mcs_index: Some(he.mcs_index),
            nss: he.nss,
            gi_ns: he.gi_ns,
            is_ampdu_subframe,
            estimated: false,
        };
    }

    // 2. VHT (802.11ac)
    if let Some(vht) = rt.vht {
        let rate_kbps = mcs_table::vht_kbps(vht.bw_mhz, vht.mcs_index, vht.nss, vht.short_gi);
        let preamble_us = if is_ampdu_subframe {
            0
        } else {
            // IEEE 802.11ac Table 21-13: N_VHT-LTF for N_STS 1..=8 is [1, 2, 4, 4, 6, 6, 8, 8].
            let vht_ltfs = match vht.nss.max(1) {
                1 => 1u64,
                2 => 2,
                3 | 4 => 4,
                5 | 6 => 6,
                _ => 8,
            };
            36 + 4 * vht_ltfs
        };
        let gi_ns = if vht.short_gi { 400 } else { 800 };
        let sym_ns = 3_200 + u64::from(gi_ns);
        let payload_us = if is_ampdu_subframe {
            ampdu_subframe_payload_us(on_air_bytes, rate_kbps)
        } else {
            ceil_to_symbol_us(on_air_bytes, rate_kbps, sym_ns)
        };
        return AirtimeResult {
            total_us: preamble_us.saturating_add(payload_us),
            preamble_us,
            payload_us,
            phy: PhyMode::Vht11ac,
            rate_kbps,
            bw_mhz: vht.bw_mhz,
            mcs_index: Some(vht.mcs_index),
            nss: vht.nss,
            gi_ns,
            is_ampdu_subframe,
            estimated: false,
        };
    }

    // 3. HT (802.11n)
    if let Some(ht) = rt.ht_mcs {
        let nss = if ht.mcs_index == 32 {
            1
        } else {
            (ht.mcs_index.min(31) / 8) + 1
        };
        let rate_kbps = mcs_table::ht_kbps(ht.bw_mhz, ht.mcs_index, ht.short_gi);
        let preamble_us = if is_ampdu_subframe {
            0
        } else {
            // 3SS requires 4 HT-LTF symbols per IEEE 802.11n Table 19-13.
            let ht_ltfs = if nss == 3 { 4 } else { u64::from(nss) };
            32 + 4 * ht_ltfs
        };
        let gi_ns = if ht.short_gi { 400 } else { 800 };
        let sym_ns = 3_200 + u64::from(gi_ns);
        let payload_us = if is_ampdu_subframe {
            ampdu_subframe_payload_us(on_air_bytes, rate_kbps)
        } else {
            let signal_ext_us = if band == Band::Band24Ghz { 6 } else { 0 };
            ceil_to_symbol_us(on_air_bytes, rate_kbps, sym_ns).saturating_add(signal_ext_us)
        };
        return AirtimeResult {
            total_us: preamble_us.saturating_add(payload_us),
            preamble_us,
            payload_us,
            phy: PhyMode::Ht11n,
            rate_kbps,
            bw_mhz: ht.bw_mhz,
            mcs_index: Some(ht.mcs_index),
            nss,
            gi_ns,
            is_ampdu_subframe,
            estimated: false,
        };
    }

    // 4. Legacy Rate (802.11b CCK or 802.11a/g OFDM) or Safe Fallback Estimate
    let (rate_kbps, estimated) = match rt.rate_500kbps {
        Some(r) if r > 0 => (u32::from(r) * 500, false),
        _ => {
            let fallback = match (band, kind) {
                (Band::Band5Ghz | Band::Band6Ghz, FrameKind::Management | FrameKind::Control) => {
                    6_000
                }
                (_, FrameKind::Management | FrameKind::Control) => 1_000,
                _ => 24_000,
            };
            (fallback, true)
        }
    };

    let known_ofdm_rate = matches!(
        rate_kbps,
        6_000 | 9_000 | 12_000 | 18_000 | 24_000 | 36_000 | 48_000 | 54_000
    );
    let is_cck = matches!(rate_kbps, 1_000 | 2_000 | 5_500 | 11_000)
        || (!known_ofdm_rate && rt.is_cck_channel());
    if is_cck {
        let preamble_us: u64 = if rt.short_preamble && rate_kbps > 1_000 {
            96
        } else {
            192
        };
        let payload_us = (on_air_bytes as u64)
            .saturating_mul(8_000)
            .div_ceil(u64::from(rate_kbps));
        return AirtimeResult {
            total_us: preamble_us.saturating_add(payload_us),
            preamble_us,
            payload_us,
            phy: PhyMode::Dsss11b,
            rate_kbps,
            bw_mhz: 20,
            mcs_index: None,
            nss: 1,
            gi_ns: 0,
            is_ampdu_subframe: false,
            estimated,
        };
    }

    // Legacy OFDM (11a / 11g)
    let is_24g = band == Band::Band24Ghz;
    let phy = if is_24g {
        PhyMode::Ofdm11g
    } else {
        PhyMode::Ofdm11a
    };
    let n_dbps = ofdm_n_dbps(rate_kbps);
    let symbols = (on_air_bytes as u64)
        .saturating_mul(8)
        .saturating_add(22)
        .div_ceil(n_dbps);
    let signal_ext_us = if is_24g { 6 } else { 0 };
    let preamble_us = 20u64;
    let payload_us = symbols.saturating_mul(4).saturating_add(signal_ext_us);

    AirtimeResult {
        total_us: preamble_us.saturating_add(payload_us),
        preamble_us,
        payload_us,
        phy,
        rate_kbps,
        bw_mhz: 20,
        mcs_index: None,
        nss: 1,
        gi_ns: 800,
        is_ampdu_subframe: false,
        estimated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ieee_80211ax_preamble_and_payload_vectors_match_spec() {
        // Vector 1: HE SU, 80 MHz, MCS 11, 2SS, 0.8us GI, 2x LTF (default when 0), BCC
        // Pre-LTF = 36 us; LTF = ceil(2 * (6400 + 800) / 1000) = ceil(14.4) = 15 us => 51 us preamble.
        // Rate = 1_201_000 kbps; 1500B => 12022 bits / 1201 Mbps = 10.01 us => 1 sym * 13.6 us => 14 us.
        let rt_su = RadiotapInfo {
            freq_mhz: Some(5180),
            he: Some(HeInfo {
                mcs_index: 11,
                nss: 2,
                bw_mhz: 80,
                gi_ns: 800,
                ppdu_format: HePpduFormat::Su,
                ldpc: false,
                ltf_sym_ns: 6400,
                num_ltf_symbols: 2,
                pe_us: 0,
            }),
            ..Default::default()
        };
        let res_su = calculate_frame_airtime(&rt_su, 1500, FrameKind::Data, false);
        assert_eq!(res_su.phy, PhyMode::He11ax);
        assert_eq!(res_su.rate_kbps, 1_201_000);
        assert_eq!(res_su.preamble_us, 51);
        assert_eq!(res_su.payload_us, 14);
        assert_eq!(res_su.total_us, 65);

        // Vector 2: HE SU, 20 MHz, MCS 0, 1SS, 3.2us GI, 4x LTF, PE=8us, LDPC
        // Pre-LTF = 36 us; 1 * (12.8 + 3.2) = 16 us => 52 us preamble.
        // Rate = (8600 * 136) / 160 = 7310 kbps; 100B => 816 bits => 111.628 us => 7 symbols * 16us = 112 us + PE 8us = 120 us.
        let rt_long = RadiotapInfo {
            freq_mhz: Some(5975),
            he: Some(HeInfo {
                mcs_index: 0,
                nss: 1,
                bw_mhz: 20,
                gi_ns: 3200,
                ppdu_format: HePpduFormat::Su,
                ldpc: true,
                ltf_sym_ns: 12_800,
                num_ltf_symbols: 1,
                pe_us: 8,
            }),
            ..Default::default()
        };
        let res_long = calculate_frame_airtime(&rt_long, 100, FrameKind::Management, false);
        assert_eq!(res_long.preamble_us, 52);
        assert_eq!(res_long.payload_us, 120);
        assert_eq!(res_long.total_us, 172);

        // Vector 3: HE ER-SU vs HE MU with 3SS Table 27-19 (4 HE-LTF symbols)
        let rt_ersu = RadiotapInfo {
            freq_mhz: Some(5975),
            he: Some(HeInfo {
                mcs_index: 2,
                nss: 3,
                bw_mhz: 20,
                gi_ns: 1600,
                ppdu_format: HePpduFormat::ExtSu,
                ldpc: true,
                ltf_sym_ns: 0,
                num_ltf_symbols: 0,
                pe_us: 0,
            }),
            ..Default::default()
        };
        let res_ersu = calculate_frame_airtime(&rt_ersu, 500, FrameKind::Data, false);
        // 3SS => 4 LTF; 2x LTF(6.4+1.6)=8 us * 4 = 32 us; ER-SU pre-LTF 44 => 76 us preamble.
        assert_eq!(res_ersu.preamble_us, 76);

        // Vector 4: A-MPDU subframe drops preamble and PE extension, using continuous subframe air time
        let res_sub = calculate_frame_airtime(&rt_long, 100, FrameKind::Data, true);
        assert_eq!(res_sub.preamble_us, 0);
        assert_eq!(res_sub.payload_us, 114);
    }

    #[test]
    fn vht_ht_and_eht_edge_cases_account_for_bandwidth_and_ampdu() {
        use crate::radiotap_ext::{HtMcsInfo, VhtInfo};

        // EHT 320 MHz MCS 13 (detected via bw=320 & mcs=13 even when stored in rt.he)
        let rt_eht = RadiotapInfo {
            freq_mhz: Some(6115),
            eht: Some(HeInfo {
                mcs_index: 13,
                nss: 2,
                bw_mhz: 320,
                gi_ns: 800,
                ppdu_format: HePpduFormat::Su,
                ldpc: true,
                ltf_sym_ns: 6400,
                num_ltf_symbols: 2,
                pe_us: 0,
            }),
            ..Default::default()
        };
        let eht_res = calculate_frame_airtime(&rt_eht, 1500, FrameKind::Data, false);
        assert_eq!(eht_res.phy, PhyMode::Eht11be);
        assert_eq!(eht_res.bw_mhz, 320);
        assert!(eht_res.total_us > 0);
        assert!(!eht_res.estimated);

        // VHT 3SS requires 4 VHT-LTF symbols (36 + 4*4 = 52 us preamble)
        let rt_vht = RadiotapInfo {
            freq_mhz: Some(5180),
            vht: Some(VhtInfo {
                mcs_index: 9,
                nss: 3,
                bw_mhz: 160,
                short_gi: true,
            }),
            ..Default::default()
        };
        let vht_res = calculate_frame_airtime(&rt_vht, 1500, FrameKind::Data, false);
        assert_eq!(vht_res.phy, PhyMode::Vht11ac);
        assert_eq!(vht_res.preamble_us, 52);
        let vht_sub = calculate_frame_airtime(&rt_vht, 1500, FrameKind::Data, true);
        assert_eq!(vht_sub.preamble_us, 0);

        // HT MCS 32 (40 MHz duplicate 6 Mbps) & 3SS (4 HT-LTF => 48 us)
        let rt_ht32 = RadiotapInfo {
            freq_mhz: Some(5180),
            ht_mcs: Some(HtMcsInfo {
                mcs_index: 32,
                bw_mhz: 40,
                short_gi: false,
            }),
            ..Default::default()
        };
        let ht32 = calculate_frame_airtime(&rt_ht32, 200, FrameKind::Data, false);
        assert_eq!(ht32.phy, PhyMode::Ht11n);
        assert_eq!(ht32.nss, 1);
        assert_eq!(ht32.preamble_us, 36);

        // Missing rate falls back to conservative estimate
        let rt_unknown = RadiotapInfo {
            freq_mhz: Some(2437),
            ..Default::default()
        };
        let mgmt_est = calculate_frame_airtime(&rt_unknown, 128, FrameKind::Management, false);
        assert!(mgmt_est.estimated);
        assert_eq!(mgmt_est.rate_kbps, 1_000);
    }

    #[test]
    fn vht_ht_ampdu_subframes_and_24g_signal_extension_match_spec() {
        use crate::radiotap_ext::{HtMcsInfo, VhtInfo};

        let rt_vht = RadiotapInfo {
            freq_mhz: Some(5180),
            vht: Some(VhtInfo {
                mcs_index: 9,
                nss: 2,
                bw_mhz: 80,
                short_gi: true,
            }),
            ..Default::default()
        };
        let vht_sub = calculate_frame_airtime(&rt_vht, 1500, FrameKind::Data, true);
        assert_eq!(vht_sub.preamble_us, 0);
        assert_eq!(vht_sub.payload_us, 14);
        assert_eq!(vht_sub.total_us, 14);

        let rt_ht_5g = RadiotapInfo {
            freq_mhz: Some(5180),
            ht_mcs: Some(HtMcsInfo {
                mcs_index: 7,
                bw_mhz: 20,
                short_gi: false,
            }),
            ..Default::default()
        };
        let rt_ht_24g = RadiotapInfo {
            freq_mhz: Some(2437),
            ..rt_ht_5g.clone()
        };
        assert_eq!(
            calculate_frame_airtime(&rt_ht_5g, 100, FrameKind::Data, false).payload_us,
            16
        );
        assert_eq!(
            calculate_frame_airtime(&rt_ht_24g, 100, FrameKind::Data, false).payload_us,
            22
        );
        let ht_sub = calculate_frame_airtime(&rt_ht_24g, 100, FrameKind::Data, true);
        assert_eq!(ht_sub.preamble_us, 0);
        assert_eq!(ht_sub.payload_us, 13);

        let rt_he_5g = RadiotapInfo {
            freq_mhz: Some(5180),
            he: Some(HeInfo {
                mcs_index: 7,
                nss: 1,
                bw_mhz: 20,
                gi_ns: 800,
                ..Default::default()
            }),
            ..Default::default()
        };
        let rt_he_24g = RadiotapInfo {
            freq_mhz: Some(2437),
            ..rt_he_5g.clone()
        };
        assert_eq!(
            calculate_frame_airtime(&rt_he_24g, 500, FrameKind::Data, false).payload_us,
            calculate_frame_airtime(&rt_he_5g, 500, FrameKind::Data, false).payload_us + 6
        );
        assert_eq!(
            calculate_frame_airtime(&rt_he_24g, 500, FrameKind::Data, true).payload_us,
            calculate_frame_airtime(&rt_he_5g, 500, FrameKind::Data, true).payload_us
        );

        let rt_eht_16ss = RadiotapInfo {
            freq_mhz: Some(6115),
            eht: Some(HeInfo {
                mcs_index: 13,
                nss: 16,
                bw_mhz: 320,
                gi_ns: 800,
                ldpc: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        let eht16 = calculate_frame_airtime(&rt_eht_16ss, 1500, FrameKind::Data, false);
        assert_eq!(eht16.nss, 16);
        assert_eq!(eht16.preamble_us, 40 + (16 * 7_200u64).div_ceil(1_000));

        // Legacy OFDM path must saturate instead of panicking on extreme on_air_bytes.
        let rt_ofdm = RadiotapInfo {
            freq_mhz: Some(5180),
            rate_500kbps: Some(12),
            ..Default::default()
        };
        let huge = calculate_frame_airtime(&rt_ofdm, usize::MAX, FrameKind::Data, false);
        assert!(huge.total_us > 0);
    }
}
