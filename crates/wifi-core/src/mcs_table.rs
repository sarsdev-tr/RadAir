// SPDX-License-Identifier: GPL-3.0-or-later
//! IEEE 802.11n (HT), 802.11ac (VHT), 802.11ax (HE) and 802.11be (EHT) MCS rate tables (kbps).

/// Single-stream HT (802.11n) 20 MHz 800ns GI rates in kbps (MCS 0..=7).
const HT_20_LGI_1SS: [u32; 8] = [
    6_500, 13_000, 19_500, 26_000, 39_000, 52_000, 58_500, 65_000,
];
const HT_20_SGI_1SS: [u32; 8] = [
    7_200, 14_400, 21_700, 28_900, 43_300, 57_800, 65_000, 72_200,
];
const HT_40_LGI_1SS: [u32; 8] = [
    13_500, 27_000, 40_500, 54_000, 81_000, 108_000, 121_500, 135_000,
];
const HT_40_SGI_1SS: [u32; 8] = [
    15_000, 30_000, 45_000, 60_000, 90_000, 120_000, 135_000, 150_000,
];

/// Single-stream VHT (802.11ac) rates in kbps (MCS 0..=9, rounded standard IEEE values).
const VHT_80_LGI_1SS: [u32; 10] = [
    29_300, 58_500, 87_800, 117_000, 175_500, 234_000, 263_300, 292_500, 351_000, 390_000,
];
const VHT_80_SGI_1SS: [u32; 10] = [
    32_500, 65_000, 97_500, 130_000, 195_000, 260_000, 292_500, 325_000, 390_000, 433_300,
];
const VHT_160_LGI_1SS: [u32; 10] = [
    58_500, 117_000, 175_500, 234_000, 351_000, 468_000, 526_500, 585_000, 702_000, 780_000,
];
const VHT_160_SGI_1SS: [u32; 10] = [
    65_000, 130_000, 195_000, 260_000, 390_000, 520_000, 585_000, 650_000, 780_000, 866_700,
];

/// Single-stream HE (802.11ax) 0.8us GI rates in kbps (MCS 0..=11).
const HE_20_GI800_1SS: [u32; 12] = [
    8_600, 17_200, 25_800, 34_400, 51_600, 68_800, 77_400, 86_000, 103_200, 114_700, 129_000,
    143_400,
];
const HE_40_GI800_1SS: [u32; 12] = [
    17_200, 34_400, 51_600, 68_800, 103_200, 137_600, 154_900, 172_100, 206_500, 229_400, 258_100,
    286_800,
];
const HE_80_GI800_1SS: [u32; 12] = [
    36_000, 72_100, 108_100, 144_100, 216_200, 288_200, 324_300, 360_300, 432_400, 480_400,
    540_400, 600_500,
];
const HE_160_GI800_1SS: [u32; 12] = [
    72_100, 144_100, 216_200, 288_200, 432_400, 576_500, 648_500, 720_600, 864_700, 960_800,
    1_080_900, 1_201_000,
];

/// Returns HT (802.11n) physical data rate in kbps (`0..=31` or MCS 32 HT-DUP).
pub fn ht_kbps(bw_mhz: u16, mcs: u8, short_gi: bool) -> u32 {
    if mcs == 32 {
        return if short_gi { 6_700 } else { 6_000 };
    }
    let clamped = mcs.min(31);
    let nss = u32::from((clamped / 8) + 1);
    let idx = usize::from(clamped % 8);
    let base_1ss = match (bw_mhz, short_gi) {
        (40, false) => HT_40_LGI_1SS[idx],
        (40, true) => HT_40_SGI_1SS[idx],
        (_, false) => HT_20_LGI_1SS[idx],
        (_, true) => HT_20_SGI_1SS[idx],
    };
    base_1ss * nss
}

/// Returns VHT (802.11ac) physical data rate in kbps.
pub fn vht_kbps(bw_mhz: u16, mcs: u8, nss: u8, short_gi: bool) -> u32 {
    let idx = usize::from(mcs.min(9));
    let streams = u32::from(nss.clamp(1, 8));
    if bw_mhz == 80 && short_gi && idx == 9 {
        return ((13_000 * streams + 1) / 3) * 100;
    }
    let base_1ss = match (bw_mhz, short_gi) {
        (20, false) => match idx {
            8 => 78_000,
            9 => 86_700, // 20 MHz VHT MCS9 only valid at NSS multiples of 3, fallback
            _ => HT_20_LGI_1SS[idx],
        },
        (20, true) => match idx {
            8 => 86_700,
            9 => 96_300,
            _ => HT_20_SGI_1SS[idx],
        },
        (40, false) => match idx {
            8 => 162_000,
            9 => 180_000,
            _ => HT_40_LGI_1SS[idx],
        },
        (40, true) => match idx {
            8 => 180_000,
            9 => 200_000,
            _ => HT_40_SGI_1SS[idx],
        },
        (80, false) => VHT_80_LGI_1SS[idx],
        (80, true) => VHT_80_SGI_1SS[idx],
        (160, false) => VHT_160_LGI_1SS[idx],
        (160, true) => VHT_160_SGI_1SS[idx],
        (_, false) => match idx {
            8 => 78_000,
            9 => 86_700,
            _ => HT_20_LGI_1SS[idx],
        },
        (_, true) => match idx {
            8 => 86_700,
            9 => 96_300,
            _ => HT_20_SGI_1SS[idx],
        },
    };
    base_1ss * streams
}

/// Returns HE (802.11ax) physical data rate in kbps (`gi_ns` ∈ `{800, 1600, 3200}`).
pub fn he_kbps(bw_mhz: u16, mcs: u8, nss: u8, gi_ns: u16) -> u32 {
    let idx = usize::from(mcs.min(11));
    let streams = u32::from(nss.clamp(1, 8));
    let base_gi800 = match bw_mhz {
        20 => HE_20_GI800_1SS[idx],
        40 => HE_40_GI800_1SS[idx],
        80 => HE_80_GI800_1SS[idx],
        160 => HE_160_GI800_1SS[idx],
        _ => HE_20_GI800_1SS[idx],
    };
    // Symbol durations: 13.6 us (0.8us GI), 14.4 us (1.6us GI), 16.0 us (3.2us GI)
    let scaled = match gi_ns {
        0..=1000 => base_gi800,
        1001..=2000 => (base_gi800 * 136) / 144,
        _ => (base_gi800 * 136) / 160,
    };
    scaled * streams
}

/// Returns EHT (802.11be) physical data rate in kbps (extends HE with 320 MHz & MCS 12–15).
pub fn eht_kbps(bw_mhz: u16, mcs: u8, nss: u8, gi_ns: u16) -> u32 {
    let bw_scale = if bw_mhz >= 320 { 2 } else { 1 };
    let effective_bw = if bw_mhz >= 320 { 160 } else { bw_mhz };
    match mcs {
        // 4096-QAM rate 3/4 (9 b/sym vs 8.333 b/sym at 1024-QAM 5/6 = 27/25 = 1.08x)
        12 => (he_kbps(effective_bw, 11, nss, gi_ns) * bw_scale * 27) / 25,
        // 4096-QAM rate 5/6 (10 b/sym vs 8.333 b/sym = 6/5 = 1.20x)
        13 => (he_kbps(effective_bw, 11, nss, gi_ns) * bw_scale * 6) / 5,
        // EHT-DUP (MCS 14: 20 MHz BPSK-DCM 1/2 duplicated across 2 subchannels -> 1/4 of 1SS MCS 0)
        14 => (he_kbps(effective_bw, 0, 1, gi_ns) * bw_scale / 4).max(1_000),
        // BPSK-DCM (MCS 15: BPSK 1/2 DCM -> 1/2 of 1SS MCS 0)
        15 => (he_kbps(effective_bw, 0, 1, gi_ns) * bw_scale / 2).max(1_000),
        m => he_kbps(effective_bw, m.min(11), nss, gi_ns) * bw_scale,
    }
}
