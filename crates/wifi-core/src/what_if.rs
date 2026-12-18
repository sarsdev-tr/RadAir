// SPDX-License-Identifier: GPL-3.0-or-later
//! "What-If" Airtime Simulator estimating channel, BSSID & client airtime savings prior to RF remediation,
//! with deterministic bootstrap confidence intervals, JSON scenario export, and before/after validation.

use std::collections::BTreeMap;
use std::fmt::Write;

use crate::AnalysisSnapshot;
use crate::buckets::{AirtimeCounters, BUCKET_DURATION_US, PacketTimeBucket, TimeSeriesStore};
use crate::json_min::{JsonVal, escape_json_string, finite_f32, parse_json};
use crate::loss::{CoverageSource, MeasurementQualitySummary};
use crate::model::{Band, MacAddr};
use crate::node_tree::{BssidNode, ClientNode, NodeTree, PhysicalApGroupNode};
use crate::provenance::{
    MacPseudonymizer, ProvenanceMetadata, escape_csv_cell, format_mac_opt, format_mac_str_opt,
};
use crate::quality::{ConfidenceLevel, confidence_for_channel, confidence_for_trace};

/// Counterfactual RF tuning parameters applied to an analyzed [`NodeTree`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WhatIfConfig {
    /// Simulate disabling legacy 802.11b CCK rates (1-11 Mbps) in favor of 12 Mbps OFDM minimum.
    pub disable_11b_rates: bool,
    /// Simulate capping station/BSSID retry rates at the given percentage (e.g. `Some(10.0)`).
    pub retry_cap_pct: Option<f32>,
    /// Simulate lengthening beacon intervals (`1` = unchanged, `2` = 200 TU, `3` = 300 TU).
    pub beacon_interval_multiplier: u8,
}

impl Default for WhatIfConfig {
    fn default() -> Self {
        Self {
            disable_11b_rates: false,
            retry_cap_pct: None,
            beacon_interval_multiplier: 1,
        }
    }
}

impl WhatIfConfig {
    pub fn is_active(&self) -> bool {
        self.disable_11b_rates
            || self.retry_cap_pct.is_some()
            || self.beacon_interval_multiplier > 1
    }
}

/// Per-channel baseline vs. simulated utilization comparison.
#[derive(Debug, Clone, PartialEq)]
pub struct WhatIfChannelDelta {
    pub band: Band,
    pub channel: u8,
    pub baseline_airtime_us: u64,
    pub simulated_airtime_us: u64,
    pub baseline_util_pct: f32,
    pub simulated_util_pct: f32,
    pub saved_airtime_us: u64,
    pub saved_util_pct: f32,
}

/// Per-BSSID baseline vs. simulated utilization comparison.
#[derive(Debug, Clone, PartialEq)]
pub struct WhatIfBssidDelta {
    pub band: Band,
    pub channel: u8,
    pub bssid: String,
    pub ssid: String,
    pub baseline_airtime_us: u64,
    pub simulated_airtime_us: u64,
    pub baseline_util_pct: f32,
    pub simulated_util_pct: f32,
    pub saved_airtime_us: u64,
    pub saved_util_pct: f32,
}

/// Per-client station baseline vs. simulated utilization comparison.
#[derive(Debug, Clone, PartialEq)]
pub struct WhatIfClientDelta {
    pub band: Band,
    pub channel: u8,
    pub bssid: String,
    pub client_mac: String,
    pub baseline_airtime_us: u64,
    pub simulated_airtime_us: u64,
    pub baseline_util_pct: f32,
    pub simulated_util_pct: f32,
    pub saved_airtime_us: u64,
    pub saved_util_pct: f32,
}

/// Aggregate simulation output alongside a recomputed [`NodeTree`] ready for Treemap & KPI display.
#[derive(Debug, Clone)]
pub struct WhatIfResult {
    pub total_baseline_us: u64,
    pub total_simulated_us: u64,
    pub total_saved_us: u64,
    pub overall_reduction_pct: f32,
    pub ci_low_pct: f32,
    pub ci_high_pct: f32,
    pub channels: Vec<WhatIfChannelDelta>,
    pub bssids: Vec<WhatIfBssidDelta>,
    pub clients: Vec<WhatIfClientDelta>,
    pub simulated_tree: NodeTree,
}

/// Applies non-overlapping savings to one [`AirtimeCounters`] leaf/remainder record without
/// double-counting beacon, 802.11b, or retry reductions and without integer underflow.
fn apply_counter_savings(c: &mut AirtimeCounters, cfg: &WhatIfConfig) -> u64 {
    let original_total = c.total_airtime_us;

    // 1. Beacon interval multiplier savings (separated cleanly between OFDM/HT and 11b beacons)
    let mult = u64::from(cfg.beacon_interval_multiplier.max(1));
    if mult > 1 && c.beacon_airtime_us > 0 {
        let beacon_saved = c
            .beacon_airtime_us
            .saturating_mul(mult - 1)
            .checked_div(mult)
            .unwrap_or(0)
            .min(c.total_airtime_us)
            .min(c.mgmt_airtime_us);
        let b11_saved = c
            .legacy_11b_beacon_airtime_us
            .saturating_mul(mult - 1)
            .checked_div(mult)
            .unwrap_or(0)
            .min(beacon_saved)
            .min(c.legacy_11b_airtime_us);
        let b11_pkt_saved = c
            .legacy_11b_beacon_packets
            .saturating_mul(mult - 1)
            .checked_div(mult)
            .unwrap_or(0)
            .min(c.legacy_11b_packets);

        c.beacon_airtime_us = c.beacon_airtime_us.saturating_sub(beacon_saved);
        c.mgmt_airtime_us = c.mgmt_airtime_us.saturating_sub(beacon_saved);
        c.total_airtime_us = c.total_airtime_us.saturating_sub(beacon_saved);
        let beacon_pkt_saved = c
            .beacon_count
            .saturating_mul(mult - 1)
            .checked_div(mult)
            .unwrap_or(0)
            .max(b11_pkt_saved)
            .min(c.packet_count);
        c.beacon_count = c.beacon_count.saturating_sub(beacon_pkt_saved);
        c.packet_count = c.packet_count.saturating_sub(beacon_pkt_saved);
        c.legacy_11b_beacon_airtime_us = c.legacy_11b_beacon_airtime_us.saturating_sub(b11_saved);
        c.legacy_11b_beacon_packets = c.legacy_11b_beacon_packets.saturating_sub(b11_pkt_saved);
        c.legacy_11b_mgmt_airtime_us = c.legacy_11b_mgmt_airtime_us.saturating_sub(b11_saved);
        c.legacy_11b_airtime_us = c.legacy_11b_airtime_us.saturating_sub(b11_saved);
        c.legacy_11b_packets = c.legacy_11b_packets.saturating_sub(b11_pkt_saved);
        // Keep retry counters bounded by remaining packet/airtime totals when retried beacons are reduced.
        c.retry_count = c.retry_count.min(c.packet_count);
        c.retry_airtime_us = c.retry_airtime_us.min(c.total_airtime_us);
        c.mgmt_retry_airtime_us = c
            .mgmt_retry_airtime_us
            .min(c.retry_airtime_us)
            .min(c.mgmt_airtime_us);
        c.ctrl_retry_airtime_us = c
            .ctrl_retry_airtime_us
            .min(c.retry_airtime_us)
            .min(c.ctrl_airtime_us);
    }

    // 2. Disabling 802.11b (1-11 Mbps) -> 12 Mbps OFDM minimum, scaling retry & frame-kind pools accurately
    if cfg.disable_11b_rates && c.legacy_11b_airtime_us > 0 {
        let total_11b = c.legacy_11b_airtime_us;
        let sim_11b = (total_11b / 6)
            .max(c.legacy_11b_packets.saturating_mul(60))
            .min(total_11b);
        let saved_11b = total_11b.saturating_sub(sim_11b).min(c.total_airtime_us);
        if saved_11b > 0 {
            let mgmt_11b_share = ((c.legacy_11b_mgmt_airtime_us as u128 * saved_11b as u128)
                / total_11b as u128) as u64;
            let mgmt_cut = mgmt_11b_share.min(c.mgmt_airtime_us).min(saved_11b);
            let data_11b_share = ((c.legacy_11b_data_airtime_us as u128 * saved_11b as u128)
                / total_11b as u128) as u64;
            let data_cut = data_11b_share
                .min(c.data_airtime_us)
                .min(saved_11b.saturating_sub(mgmt_cut));
            let rem_11b = saved_11b.saturating_sub(mgmt_cut + data_cut);
            let extra_data = rem_11b.min(c.data_airtime_us.saturating_sub(data_cut));
            let extra_mgmt = rem_11b
                .saturating_sub(extra_data)
                .min(c.mgmt_airtime_us.saturating_sub(mgmt_cut));
            let extra_ctrl = rem_11b
                .saturating_sub(extra_data + extra_mgmt)
                .min(c.ctrl_airtime_us);

            c.mgmt_airtime_us = c.mgmt_airtime_us.saturating_sub(mgmt_cut + extra_mgmt);
            c.data_airtime_us = c.data_airtime_us.saturating_sub(data_cut + extra_data);
            c.ctrl_airtime_us = c.ctrl_airtime_us.saturating_sub(extra_ctrl);
            c.total_airtime_us = c.total_airtime_us.saturating_sub(saved_11b);

            if c.legacy_11b_beacon_airtime_us > 0 {
                let beacon_11b_saved = ((c.legacy_11b_beacon_airtime_us as u128
                    * saved_11b as u128)
                    / total_11b as u128) as u64;
                let beacon_11b_saved = beacon_11b_saved
                    .min(c.legacy_11b_beacon_airtime_us)
                    .min(c.beacon_airtime_us)
                    .min(mgmt_cut + extra_mgmt);
                c.legacy_11b_beacon_airtime_us = c
                    .legacy_11b_beacon_airtime_us
                    .saturating_sub(beacon_11b_saved);
                c.beacon_airtime_us = c.beacon_airtime_us.saturating_sub(beacon_11b_saved);
            }
            c.beacon_airtime_us = c
                .beacon_airtime_us
                .min(c.mgmt_airtime_us)
                .min(c.total_airtime_us);

            // Scale down 11b retry airtime proportionally so Step 3 never double-counts 11b savings
            if c.legacy_11b_retry_airtime_us > 0 {
                let retry_11b_cut = ((c.legacy_11b_retry_airtime_us as u128 * saved_11b as u128)
                    / total_11b as u128) as u64;
                let retry_11b_cut = retry_11b_cut.min(c.retry_airtime_us).min(saved_11b);
                c.legacy_11b_retry_airtime_us =
                    c.legacy_11b_retry_airtime_us.saturating_sub(retry_11b_cut);
                c.retry_airtime_us = c.retry_airtime_us.saturating_sub(retry_11b_cut);
                if c.legacy_11b_mgmt_retry_airtime_us > 0 {
                    let mgmt_11b_retry_cut = ((c.legacy_11b_mgmt_retry_airtime_us as u128
                        * saved_11b as u128)
                        / total_11b as u128) as u64;
                    let mgmt_11b_retry_cut = mgmt_11b_retry_cut
                        .min(c.legacy_11b_mgmt_retry_airtime_us)
                        .min(c.mgmt_retry_airtime_us)
                        .min(retry_11b_cut);
                    c.legacy_11b_mgmt_retry_airtime_us = c
                        .legacy_11b_mgmt_retry_airtime_us
                        .saturating_sub(mgmt_11b_retry_cut);
                    c.mgmt_retry_airtime_us =
                        c.mgmt_retry_airtime_us.saturating_sub(mgmt_11b_retry_cut);
                }
            }
            c.legacy_11b_airtime_us = sim_11b;
        }
    }

    // 3. Capping excessive retransmission rate across actual retry pools (Data / Mgmt / Ctrl)
    if let Some(raw_cap) = cfg.retry_cap_pct
        && raw_cap.is_finite()
    {
        let cap = raw_cap.clamp(0.0, 100.0);
        let cur_retry = c.retry_pct();
        if cap < 100.0 && cur_retry > cap && cur_retry > 0.0 {
            let non_retries = c.packet_count.saturating_sub(c.retry_count);
            let cap = f64::from(cap);
            let retained = (non_retries as f64 * cap / (100.0 - cap)).floor() as u64;
            let count_cut = c.retry_count.saturating_sub(retained).min(c.packet_count);
            let frac = count_cut as f64 / c.retry_count as f64;
            c.retry_count -= count_cut;
            c.packet_count -= count_cut;
            let eligible_retry = c.retry_airtime_us.min(c.total_airtime_us);
            let saved_retry = ((eligible_retry as f64) * frac).round() as u64;
            let saved_retry = saved_retry.min(c.total_airtime_us).min(c.retry_airtime_us);
            if saved_retry > 0 {
                let total_retry = c.retry_airtime_us.max(1);
                let mgmt_r_cut = (((c.mgmt_retry_airtime_us.min(c.retry_airtime_us)) as u128
                    * saved_retry as u128)
                    / total_retry as u128) as u64;
                let mgmt_r_cut = mgmt_r_cut.min(c.mgmt_airtime_us).min(saved_retry);
                let ctrl_r_cut = (((c.ctrl_retry_airtime_us.min(c.retry_airtime_us)) as u128
                    * saved_retry as u128)
                    / total_retry as u128) as u64;
                let ctrl_r_cut = ctrl_r_cut
                    .min(c.ctrl_airtime_us)
                    .min(saved_retry.saturating_sub(mgmt_r_cut));
                let data_r_cut = saved_retry
                    .saturating_sub(mgmt_r_cut + ctrl_r_cut)
                    .min(c.data_airtime_us);

                let actual_cut = mgmt_r_cut + ctrl_r_cut + data_r_cut;
                c.mgmt_retry_airtime_us = c.mgmt_retry_airtime_us.saturating_sub(mgmt_r_cut);
                c.ctrl_retry_airtime_us = c.ctrl_retry_airtime_us.saturating_sub(ctrl_r_cut);
                c.retry_airtime_us = c.retry_airtime_us.saturating_sub(actual_cut);
                c.mgmt_airtime_us = c.mgmt_airtime_us.saturating_sub(mgmt_r_cut);
                c.ctrl_airtime_us = c.ctrl_airtime_us.saturating_sub(ctrl_r_cut);
                c.data_airtime_us = c.data_airtime_us.saturating_sub(data_r_cut);
                c.total_airtime_us = c.total_airtime_us.saturating_sub(actual_cut);
            }
        }
    }

    c.total_airtime_us = c.total_airtime_us.min(original_total);
    original_total.saturating_sub(c.total_airtime_us)
}

/// Evaluates counterfactual airtime savings bottom-up so parent nodes always equal the exact sum
/// of their simulated children plus simulated unattributed overhead.
pub fn simulate_what_if(tree: &NodeTree, cfg: &WhatIfConfig) -> WhatIfResult {
    let total_baseline_us: u64 = tree
        .channels
        .iter()
        .map(|ch| ch.counters.total_airtime_us)
        .sum();
    if !cfg.is_active() {
        let mut channels = Vec::with_capacity(tree.channels.len());
        let mut bssids = Vec::new();
        let mut clients = Vec::new();
        for ch in &tree.channels {
            channels.push(WhatIfChannelDelta {
                band: ch.band,
                channel: ch.channel,
                baseline_airtime_us: ch.counters.total_airtime_us,
                simulated_airtime_us: ch.counters.total_airtime_us,
                baseline_util_pct: ch.utilization_pct,
                simulated_util_pct: ch.utilization_pct,
                saved_airtime_us: 0,
                saved_util_pct: 0.0,
            });
            for ap in &ch.physical_aps {
                for b in &ap.bssids {
                    let b_str = b.meta.bssid.to_string();
                    bssids.push(WhatIfBssidDelta {
                        band: ch.band,
                        channel: ch.channel,
                        bssid: b_str.clone(),
                        ssid: b.meta.ssid.clone(),
                        baseline_airtime_us: b.counters.total_airtime_us,
                        simulated_airtime_us: b.counters.total_airtime_us,
                        baseline_util_pct: b.airtime_pct_of_channel,
                        simulated_util_pct: b.airtime_pct_of_channel,
                        saved_airtime_us: 0,
                        saved_util_pct: 0.0,
                    });
                    for cl in &b.clients {
                        clients.push(WhatIfClientDelta {
                            band: ch.band,
                            channel: ch.channel,
                            bssid: b_str.clone(),
                            client_mac: cl.mac.to_string(),
                            baseline_airtime_us: cl.counters.total_airtime_us,
                            simulated_airtime_us: cl.counters.total_airtime_us,
                            baseline_util_pct: cl.airtime_pct_of_channel,
                            simulated_util_pct: cl.airtime_pct_of_channel,
                            saved_airtime_us: 0,
                            saved_util_pct: 0.0,
                        });
                    }
                }
            }
        }
        let mut sim_tree = tree.clone();
        sim_tree.total_airtime_us = total_baseline_us;
        return WhatIfResult {
            total_baseline_us,
            total_simulated_us: total_baseline_us,
            total_saved_us: 0,
            overall_reduction_pct: 0.0,
            ci_low_pct: 0.0,
            ci_high_pct: 0.0,
            channels,
            bssids,
            clients,
            simulated_tree: sim_tree,
        };
    }

    let mut base_bssids: BTreeMap<(Band, u8, MacAddr), (String, u64, f32)> = BTreeMap::new();
    let mut base_clients: BTreeMap<(Band, u8, MacAddr, MacAddr), (u64, f32)> = BTreeMap::new();
    for ch in &tree.channels {
        for ap in &ch.physical_aps {
            for b in &ap.bssids {
                base_bssids.insert(
                    (ch.band, ch.channel, b.meta.bssid),
                    (
                        b.meta.ssid.clone(),
                        b.counters.total_airtime_us,
                        b.airtime_pct_of_channel,
                    ),
                );
                for cl in &b.clients {
                    base_clients.insert(
                        (ch.band, ch.channel, b.meta.bssid, cl.mac),
                        (cl.counters.total_airtime_us, cl.airtime_pct_of_channel),
                    );
                }
            }
        }
    }

    let mut sim_tree = tree.clone();
    let mut channel_deltas = Vec::with_capacity(sim_tree.channels.len());
    let mut bssid_deltas = Vec::new();
    let mut client_deltas = Vec::new();
    let mut total_simulated_us = 0u64;
    let mut total_mgmt_us = 0u64;
    let mut total_retries = 0u64;
    let mut total_packets = 0u64;

    for ch in &mut sim_tree.channels {
        let ch_baseline_us = ch.counters.total_airtime_us;
        let ch_baseline_util = ch.utilization_pct;
        let active_window_us = ch.active_window_us.max(1);

        let mut pre_bssids_sum = AirtimeCounters::default();
        for ap in &ch.physical_aps {
            for b in &ap.bssids {
                pre_bssids_sum.merge_from(&b.counters);
            }
        }
        let mut ch_unattributed = ch.counters.saturating_sub_counters(&pre_bssids_sum);
        if !sim_tree.filtered {
            let _ = apply_counter_savings(&mut ch_unattributed, cfg);
        }

        let mut sim_ch_counters = ch_unattributed;
        for ap in &mut ch.physical_aps {
            simulate_physical_ap(ap, active_window_us, cfg);
            for b in &ap.bssids {
                sim_ch_counters.merge_from(&b.counters);
                let b_str = b.meta.bssid.to_string();
                let (ssid, base_us, base_util) = base_bssids
                    .get(&(ch.band, ch.channel, b.meta.bssid))
                    .cloned()
                    .unwrap_or_else(|| {
                        (
                            b.meta.ssid.clone(),
                            b.counters.total_airtime_us,
                            b.airtime_pct_of_channel,
                        )
                    });
                let sim_us = b.counters.total_airtime_us;
                bssid_deltas.push(WhatIfBssidDelta {
                    band: ch.band,
                    channel: ch.channel,
                    bssid: b_str.clone(),
                    ssid,
                    baseline_airtime_us: base_us,
                    simulated_airtime_us: sim_us,
                    baseline_util_pct: base_util,
                    simulated_util_pct: b.airtime_pct_of_channel,
                    saved_airtime_us: base_us.saturating_sub(sim_us),
                    saved_util_pct: (base_util - b.airtime_pct_of_channel).max(0.0),
                });
                for cl in &b.clients {
                    let (cl_base_us, cl_base_util) = base_clients
                        .get(&(ch.band, ch.channel, b.meta.bssid, cl.mac))
                        .copied()
                        .unwrap_or((cl.counters.total_airtime_us, cl.airtime_pct_of_channel));
                    let cl_sim_us = cl.counters.total_airtime_us;
                    client_deltas.push(WhatIfClientDelta {
                        band: ch.band,
                        channel: ch.channel,
                        bssid: b_str.clone(),
                        client_mac: cl.mac.to_string(),
                        baseline_airtime_us: cl_base_us,
                        simulated_airtime_us: cl_sim_us,
                        baseline_util_pct: cl_base_util,
                        simulated_util_pct: cl.airtime_pct_of_channel,
                        saved_airtime_us: cl_base_us.saturating_sub(cl_sim_us),
                        saved_util_pct: (cl_base_util - cl.airtime_pct_of_channel).max(0.0),
                    });
                }
            }
        }
        ch.physical_aps
            .sort_by_key(|ap| std::cmp::Reverse(ap.total_airtime_us));

        ch.counters = sim_ch_counters;
        let ch_sim_us = ch.counters.total_airtime_us;
        ch.utilization_pct =
            ((ch_sim_us as f64 / active_window_us as f64) * 100.0).min(100.0) as f32;
        ch.mgmt_pct_of_channel = if ch_sim_us > 0 {
            ((ch.counters.mgmt_airtime_us as f64 / ch_sim_us as f64) * 100.0) as f32
        } else {
            0.0
        };

        total_simulated_us = total_simulated_us.saturating_add(ch_sim_us);
        total_mgmt_us = total_mgmt_us.saturating_add(ch.counters.mgmt_airtime_us);
        total_retries = total_retries.saturating_add(ch.counters.retry_count);
        total_packets = total_packets.saturating_add(ch.counters.packet_count);

        let saved_us = ch_baseline_us.saturating_sub(ch_sim_us);
        let saved_util = (ch_baseline_util - ch.utilization_pct).max(0.0);
        channel_deltas.push(WhatIfChannelDelta {
            band: ch.band,
            channel: ch.channel,
            baseline_airtime_us: ch_baseline_us,
            simulated_airtime_us: ch_sim_us,
            baseline_util_pct: ch_baseline_util,
            simulated_util_pct: ch.utilization_pct,
            saved_airtime_us: saved_us,
            saved_util_pct: saved_util,
        });
    }

    sim_tree.channels.sort_by(|a, b| {
        b.counters
            .total_airtime_us
            .cmp(&a.counters.total_airtime_us)
    });
    sim_tree.total_airtime_us = total_simulated_us;
    sim_tree.total_packets = total_packets;
    sim_tree.total_retries = total_retries;
    sim_tree.overall_mgmt_pct = if total_simulated_us > 0 {
        ((total_mgmt_us as f64 / total_simulated_us as f64) * 100.0) as f32
    } else {
        0.0
    };
    sim_tree.overall_retry_pct = if total_packets > 0 {
        (total_retries as f32 / total_packets as f32) * 100.0
    } else {
        0.0
    };

    channel_deltas.sort_by(|a, b| {
        b.saved_airtime_us
            .cmp(&a.saved_airtime_us)
            .then_with(|| (a.band, a.channel).cmp(&(b.band, b.channel)))
    });
    bssid_deltas.sort_by(|a, b| {
        b.saved_airtime_us
            .cmp(&a.saved_airtime_us)
            .then_with(|| a.bssid.cmp(&b.bssid))
    });
    client_deltas.sort_by(|a, b| {
        b.saved_airtime_us
            .cmp(&a.saved_airtime_us)
            .then_with(|| a.client_mac.cmp(&b.client_mac))
    });

    let total_saved_us = total_baseline_us.saturating_sub(total_simulated_us);
    let overall_reduction_pct = if total_baseline_us > 0 {
        ((total_saved_us as f64 / total_baseline_us as f64) * 100.0) as f32
    } else {
        0.0
    };

    WhatIfResult {
        total_baseline_us,
        total_simulated_us,
        total_saved_us,
        overall_reduction_pct,
        ci_low_pct: overall_reduction_pct,
        ci_high_pct: overall_reduction_pct,
        channels: channel_deltas,
        bssids: bssid_deltas,
        clients: client_deltas,
        simulated_tree: sim_tree,
    }
}

/// Computes a deterministic SplitMix64 bootstrap interval `[ci_low_pct, ci_high_pct]` over
/// 1-second buckets widened by trace coverage/loss/rate-fallback uncertainty.
pub fn bootstrap_what_if_interval(
    buckets: &[&PacketTimeBucket],
    quality: &MeasurementQualitySummary,
    cfg: &WhatIfConfig,
    point_reduction_pct: f32,
) -> (f32, f32) {
    bootstrap_what_if_interval_for_tree(buckets, quality, cfg, point_reduction_pct, None)
}

/// Computes a deterministic bootstrap interval scoped to `scope_tree` when a filter is active.
pub fn bootstrap_what_if_interval_for_tree(
    buckets: &[&PacketTimeBucket],
    quality: &MeasurementQualitySummary,
    cfg: &WhatIfConfig,
    point_reduction_pct: f32,
    scope_tree: Option<&NodeTree>,
) -> (f32, f32) {
    if !cfg.is_active() {
        return (0.0, 0.0);
    }
    let unc_margin_pp = 0.5
        * (quality.est_loss_pct * 0.15
            + quality.rate_estimated_pct * 0.15
            + (100.0 - quality.coverage_pct) * 0.03);
    let unc_margin_pp = unc_margin_pp.max(0.25);

    let scoped = scope_tree.filter(|t| t.filtered);
    let scoped_channels: Vec<(Band, u8)> = scoped
        .map(|t| t.channels.iter().map(|c| (c.band, c.channel)).collect())
        .unwrap_or_default();
    let scoped_bssids: Vec<(Band, u8, MacAddr)> = scoped
        .map(|t| {
            t.channels
                .iter()
                .flat_map(|c| {
                    c.physical_aps.iter().flat_map(move |ap| {
                        ap.bssids
                            .iter()
                            .map(move |b| (c.band, c.channel, b.meta.bssid))
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    let (boot_lo, boot_hi) = if buckets.len() >= 2 {
        const BOOT_ITERS: usize = 200;
        let mut seed: u64 = 0x5241_4441_4952_2026;
        let n = buckets.len();
        let mut samples = Vec::with_capacity(BOOT_ITERS);
        for _ in 0..BOOT_ITERS {
            let mut sum = AirtimeCounters::default();
            let mut base_total = 0u64;
            for _ in 0..n {
                seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = seed;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                z ^= z >> 31;
                let idx = (z as usize) % n;
                let bucket = buckets[idx];
                if scoped.is_some() {
                    for key in &scoped_bssids {
                        if let Some(c) = bucket.by_channel_bssid.get(key) {
                            sum.merge_from(c);
                        }
                    }
                    let mut ch_base = 0u64;
                    for key in &scoped_channels {
                        if let Some(c) = bucket.by_channel.get(key) {
                            ch_base = ch_base.saturating_add(c.total_airtime_us);
                        }
                    }
                    base_total = base_total.saturating_add(ch_base.max(sum.total_airtime_us));
                } else {
                    sum.merge_from(&bucket.totals);
                }
            }
            let base = if scoped.is_some() {
                base_total.max(sum.total_airtime_us)
            } else {
                sum.total_airtime_us
            };
            let saved = apply_counter_savings(&mut sum, cfg);
            let pct = if base > 0 {
                ((saved as f64 / base as f64) * 100.0) as f32
            } else {
                0.0
            };
            samples.push(pct);
        }
        samples.sort_by(f32::total_cmp);
        let p5 = samples[(BOOT_ITERS * 25) / 1000];
        let p95 = samples[(BOOT_ITERS * 975) / 1000];
        let point = if point_reduction_pct.is_finite() {
            point_reduction_pct.clamp(0.0, 100.0)
        } else {
            0.0
        };
        (p5.min(point), p95.max(point))
    } else {
        let point = if point_reduction_pct.is_finite() {
            point_reduction_pct.clamp(0.0, 100.0)
        } else {
            0.0
        };
        (point, point)
    };

    let point = if point_reduction_pct.is_finite() {
        point_reduction_pct.clamp(0.0, 100.0)
    } else {
        0.0
    };
    let lo = (boot_lo - unc_margin_pp).clamp(0.0, point);
    let hi = (boot_hi + unc_margin_pp).clamp(point, 100.0);
    (lo, hi)
}

/// Serializable What-If prediction snapshot saved by `radair whatif` / GUI `"Export Scenario"`.
#[derive(Debug, Clone)]
pub struct WhatIfScenarioReport {
    pub provenance: ProvenanceMetadata,
    pub config: WhatIfConfig,
    pub overall_reduction_pct: f32,
    pub ci_low_pct: f32,
    pub ci_high_pct: f32,
    pub confidence: ConfidenceLevel,
    pub channels: Vec<WhatIfChannelDelta>,
    pub bssids: Vec<WhatIfBssidDelta>,
    pub clients: Vec<WhatIfClientDelta>,
}

impl WhatIfScenarioReport {
    /// Builds a complete What-If prediction report with deterministic bootstrap CI.
    pub fn build(
        snap: &AnalysisSnapshot,
        store: &TimeSeriesStore,
        start_rel_us: Option<u64>,
        end_rel_us: Option<u64>,
        cfg: WhatIfConfig,
        provenance: ProvenanceMetadata,
        pseudo: Option<&MacPseudonymizer>,
    ) -> Self {
        let mut res = simulate_what_if(&snap.tree, &cfg);
        let buckets = store.buckets_in_range(start_rel_us, end_rel_us);
        let (ci_low, ci_high) = bootstrap_what_if_interval_for_tree(
            &buckets,
            &snap.quality,
            &cfg,
            res.overall_reduction_pct,
            Some(&snap.tree),
        );
        res.ci_low_pct = ci_low;
        res.ci_high_pct = ci_high;

        let bssids = res
            .bssids
            .into_iter()
            .map(|mut b| {
                b.bssid = format_mac_str_opt(&b.bssid, pseudo);
                b
            })
            .collect();
        let clients = res
            .clients
            .into_iter()
            .map(|mut c| {
                c.bssid = format_mac_str_opt(&c.bssid, pseudo);
                c.client_mac = format_mac_str_opt(&c.client_mac, pseudo);
                c
            })
            .collect();
        let conf = confidence_for_trace(&snap.quality).level;
        Self {
            provenance,
            config: cfg,
            overall_reduction_pct: res.overall_reduction_pct,
            ci_low_pct: res.ci_low_pct,
            ci_high_pct: res.ci_high_pct,
            confidence: conf,
            channels: res.channels,
            bssids,
            clients,
        }
    }

    pub fn to_json(&self) -> String {
        let mut out = String::new();
        let retry_json = self
            .config
            .retry_cap_pct
            .filter(|v| v.is_finite())
            .map_or_else(|| "null".to_owned(), |v| format!("{v:.2}"));
        let _ = writeln!(out, "{{");
        let _ = writeln!(
            out,
            "  \"provenance\": {},",
            self.provenance.to_json_object()
        );
        let _ = writeln!(
            out,
            "  \"config\": {{\"disable_11b_rates\": {}, \"retry_cap_pct\": {}, \"beacon_interval_multiplier\": {}}},",
            self.config.disable_11b_rates, retry_json, self.config.beacon_interval_multiplier
        );
        let _ = writeln!(
            out,
            "  \"overall_reduction_pct\": {:.2},\n  \"ci_low_pct\": {:.2},\n  \"ci_high_pct\": {:.2},\n  \"confidence\": \"{}\",",
            finite_f32(self.overall_reduction_pct),
            finite_f32(self.ci_low_pct),
            finite_f32(self.ci_high_pct),
            self.confidence.label()
        );

        let _ = writeln!(out, "  \"channels\": [");
        for (i, c) in self.channels.iter().enumerate() {
            let comma = if i + 1 < self.channels.len() { "," } else { "" };
            let _ = writeln!(
                out,
                "    {{\"band\": \"{}\", \"channel\": {}, \"baseline_airtime_us\": {}, \"simulated_airtime_us\": {}, \"baseline_util_pct\": {:.2}, \"simulated_util_pct\": {:.2}, \"saved_airtime_us\": {}, \"saved_util_pct\": {:.2}}}{comma}",
                escape_json_string(c.band.label()),
                c.channel,
                c.baseline_airtime_us,
                c.simulated_airtime_us,
                finite_f32(c.baseline_util_pct),
                finite_f32(c.simulated_util_pct),
                c.saved_airtime_us,
                finite_f32(c.saved_util_pct)
            );
        }
        let _ = writeln!(out, "  ],");

        let _ = writeln!(out, "  \"bssids\": [");
        for (i, b) in self.bssids.iter().enumerate() {
            let comma = if i + 1 < self.bssids.len() { "," } else { "" };
            let _ = writeln!(
                out,
                "    {{\"band\": \"{}\", \"channel\": {}, \"bssid\": \"{}\", \"ssid\": \"{}\", \"baseline_airtime_us\": {}, \"simulated_airtime_us\": {}, \"baseline_util_pct\": {:.2}, \"simulated_util_pct\": {:.2}, \"saved_airtime_us\": {}, \"saved_util_pct\": {:.2}}}{comma}",
                escape_json_string(b.band.label()),
                b.channel,
                escape_json_string(&b.bssid),
                escape_json_string(&b.ssid),
                b.baseline_airtime_us,
                b.simulated_airtime_us,
                finite_f32(b.baseline_util_pct),
                finite_f32(b.simulated_util_pct),
                b.saved_airtime_us,
                finite_f32(b.saved_util_pct)
            );
        }
        let _ = writeln!(out, "  ],");

        let _ = writeln!(out, "  \"clients\": [");
        for (i, c) in self.clients.iter().enumerate() {
            let comma = if i + 1 < self.clients.len() { "," } else { "" };
            let _ = writeln!(
                out,
                "    {{\"band\": \"{}\", \"channel\": {}, \"bssid\": \"{}\", \"client_mac\": \"{}\", \"baseline_airtime_us\": {}, \"simulated_airtime_us\": {}, \"baseline_util_pct\": {:.2}, \"simulated_util_pct\": {:.2}, \"saved_airtime_us\": {}, \"saved_util_pct\": {:.2}}}{comma}",
                escape_json_string(c.band.label()),
                c.channel,
                escape_json_string(&c.bssid),
                escape_json_string(&c.client_mac),
                c.baseline_airtime_us,
                c.simulated_airtime_us,
                finite_f32(c.baseline_util_pct),
                finite_f32(c.simulated_util_pct),
                c.saved_airtime_us,
                finite_f32(c.saved_util_pct)
            );
        }
        let _ = writeln!(out, "  ]");
        let _ = writeln!(out, "}}");
        out
    }

    pub fn from_json(raw: &str) -> Result<Self, String> {
        let root = parse_json(raw)?;
        let parse_band = |s: &str| match s {
            "2.4 GHz" => Band::Band24Ghz,
            "5 GHz" => Band::Band5Ghz,
            "6 GHz" => Band::Band6Ghz,
            _ => Band::Unknown,
        };
        let cfg_v = root
            .get("config")
            .ok_or_else(|| "Missing 'config' object in What-If scenario JSON".to_owned())?;
        let config = WhatIfConfig {
            disable_11b_rates: cfg_v
                .get("disable_11b_rates")
                .and_then(JsonVal::as_bool)
                .unwrap_or(false),
            retry_cap_pct: cfg_v
                .get("retry_cap_pct")
                .and_then(JsonVal::as_f64)
                .map(|n| n as f32),
            beacon_interval_multiplier: u8::try_from(
                cfg_v
                    .get("beacon_interval_multiplier")
                    .and_then(JsonVal::as_u64)
                    .unwrap_or(1),
            )
            .map_err(|_| String::from("Invalid beacon_interval_multiplier out of u8 range."))?,
        };
        let provenance = root
            .get("provenance")
            .and_then(ProvenanceMetadata::from_json_val)
            .unwrap_or_default();
        let overall_reduction_pct = root
            .get("overall_reduction_pct")
            .and_then(JsonVal::as_f64)
            .unwrap_or(0.0) as f32;
        let ci_low_pct = root
            .get("ci_low_pct")
            .and_then(JsonVal::as_f64)
            .unwrap_or(f64::from(overall_reduction_pct)) as f32;
        let ci_high_pct = root
            .get("ci_high_pct")
            .and_then(JsonVal::as_f64)
            .unwrap_or(f64::from(overall_reduction_pct)) as f32;
        let confidence = root
            .get("confidence")
            .and_then(JsonVal::as_str)
            .map(ConfidenceLevel::from_slug)
            .unwrap_or(ConfidenceLevel::Medium);

        let mut channels = Vec::new();
        if let Some(arr) = root.get("channels").and_then(JsonVal::as_arr) {
            for item in arr {
                channels.push(WhatIfChannelDelta {
                    band: parse_band(item.get("band").and_then(JsonVal::as_str).unwrap_or("")),
                    channel: u8::try_from(
                        item.get("channel").and_then(JsonVal::as_u64).unwrap_or(0),
                    )
                    .map_err(|_| String::from("Invalid channel value out of u8 range."))?,
                    baseline_airtime_us: item
                        .get("baseline_airtime_us")
                        .and_then(JsonVal::as_u64)
                        .unwrap_or(0),
                    simulated_airtime_us: item
                        .get("simulated_airtime_us")
                        .and_then(JsonVal::as_u64)
                        .unwrap_or(0),
                    baseline_util_pct: item
                        .get("baseline_util_pct")
                        .and_then(JsonVal::as_f64)
                        .unwrap_or(0.0) as f32,
                    simulated_util_pct: item
                        .get("simulated_util_pct")
                        .and_then(JsonVal::as_f64)
                        .unwrap_or(0.0) as f32,
                    saved_airtime_us: item
                        .get("saved_airtime_us")
                        .and_then(JsonVal::as_u64)
                        .unwrap_or(0),
                    saved_util_pct: item
                        .get("saved_util_pct")
                        .and_then(JsonVal::as_f64)
                        .unwrap_or(0.0) as f32,
                });
            }
        }

        let mut bssids = Vec::new();
        if let Some(arr) = root.get("bssids").and_then(JsonVal::as_arr) {
            for item in arr {
                bssids.push(WhatIfBssidDelta {
                    band: parse_band(item.get("band").and_then(JsonVal::as_str).unwrap_or("")),
                    channel: u8::try_from(
                        item.get("channel").and_then(JsonVal::as_u64).unwrap_or(0),
                    )
                    .map_err(|_| String::from("Invalid channel value out of u8 range."))?,
                    bssid: item
                        .get("bssid")
                        .and_then(JsonVal::as_str)
                        .unwrap_or("")
                        .to_owned(),
                    ssid: item
                        .get("ssid")
                        .and_then(JsonVal::as_str)
                        .unwrap_or("")
                        .to_owned(),
                    baseline_airtime_us: item
                        .get("baseline_airtime_us")
                        .and_then(JsonVal::as_u64)
                        .unwrap_or(0),
                    simulated_airtime_us: item
                        .get("simulated_airtime_us")
                        .and_then(JsonVal::as_u64)
                        .unwrap_or(0),
                    baseline_util_pct: item
                        .get("baseline_util_pct")
                        .and_then(JsonVal::as_f64)
                        .unwrap_or(0.0) as f32,
                    simulated_util_pct: item
                        .get("simulated_util_pct")
                        .and_then(JsonVal::as_f64)
                        .unwrap_or(0.0) as f32,
                    saved_airtime_us: item
                        .get("saved_airtime_us")
                        .and_then(JsonVal::as_u64)
                        .unwrap_or(0),
                    saved_util_pct: item
                        .get("saved_util_pct")
                        .and_then(JsonVal::as_f64)
                        .unwrap_or(0.0) as f32,
                });
            }
        }

        let mut clients = Vec::new();
        if let Some(arr) = root.get("clients").and_then(JsonVal::as_arr) {
            for item in arr {
                clients.push(WhatIfClientDelta {
                    band: parse_band(item.get("band").and_then(JsonVal::as_str).unwrap_or("")),
                    channel: u8::try_from(
                        item.get("channel").and_then(JsonVal::as_u64).unwrap_or(0),
                    )
                    .map_err(|_| String::from("Invalid channel value out of u8 range."))?,
                    bssid: item
                        .get("bssid")
                        .and_then(JsonVal::as_str)
                        .unwrap_or("")
                        .to_owned(),
                    client_mac: item
                        .get("client_mac")
                        .and_then(JsonVal::as_str)
                        .unwrap_or("")
                        .to_owned(),
                    baseline_airtime_us: item
                        .get("baseline_airtime_us")
                        .and_then(JsonVal::as_u64)
                        .unwrap_or(0),
                    simulated_airtime_us: item
                        .get("simulated_airtime_us")
                        .and_then(JsonVal::as_u64)
                        .unwrap_or(0),
                    baseline_util_pct: item
                        .get("baseline_util_pct")
                        .and_then(JsonVal::as_f64)
                        .unwrap_or(0.0) as f32,
                    simulated_util_pct: item
                        .get("simulated_util_pct")
                        .and_then(JsonVal::as_f64)
                        .unwrap_or(0.0) as f32,
                    saved_airtime_us: item
                        .get("saved_airtime_us")
                        .and_then(JsonVal::as_u64)
                        .unwrap_or(0),
                    saved_util_pct: item
                        .get("saved_util_pct")
                        .and_then(JsonVal::as_f64)
                        .unwrap_or(0.0) as f32,
                });
            }
        }

        Ok(Self {
            provenance,
            config,
            overall_reduction_pct,
            ci_low_pct,
            ci_high_pct,
            confidence,
            channels,
            bssids,
            clients,
        })
    }
}

/// One row comparing predicted vs. measured utilization change (`channel`, `BSSID`, or `client`).
#[derive(Debug, Clone)]
pub struct WhatIfValidationRow {
    pub entity_kind: &'static str,
    pub entity_id: String,
    pub label: String,
    pub before_util_pct: f32,
    pub predicted_after_util_pct: f32,
    pub after_measured_util_pct: f32,
    pub predicted_saving_pp: f32,
    pub measured_saving_pp: f32,
    pub error_pp: f32,
    pub abs_error_pp: f32,
    pub confidence: ConfidenceLevel,
}

/// Complete Predicted-vs-Measured comparison produced by `radair validate`.
#[derive(Debug, Clone)]
pub struct WhatIfValidationReport {
    pub provenance: ProvenanceMetadata,
    pub config: WhatIfConfig,
    pub ci_low_pct: f32,
    pub ci_high_pct: f32,
    pub mean_channel_abs_error_pp: f32,
    pub rows: Vec<WhatIfValidationRow>,
}

fn channel_denom_us(
    snap: &AnalysisSnapshot,
    band: Band,
    channel: u8,
    active_window_us: u64,
) -> u64 {
    if snap.quality.coverage_source == CoverageSource::DwellLog
        && let Some(q) = snap.quality.channel_quality(band, channel)
        && q.listened_us > 0
    {
        return q.listened_us;
    }
    active_window_us.max(BUCKET_DURATION_US).max(1)
}

struct SnapshotUtilMaps {
    denoms: BTreeMap<(Band, u8), u64>,
    ch: BTreeMap<(Band, u8), f32>,
    bssid: BTreeMap<(Band, u8, String), (String, f32)>,
    client: BTreeMap<(Band, u8, String, String), f32>,
}

fn extract_util_maps(
    snap: &AnalysisSnapshot,
    pseudo: Option<&MacPseudonymizer>,
) -> SnapshotUtilMaps {
    let mut denoms = BTreeMap::new();
    let mut ch_map = BTreeMap::new();
    let mut bssid_map = BTreeMap::new();
    let mut client_map = BTreeMap::new();
    for ch in &snap.tree.channels {
        let denom = channel_denom_us(snap, ch.band, ch.channel, ch.active_window_us);
        denoms.insert((ch.band, ch.channel), denom);
        let ch_util =
            ((ch.counters.total_airtime_us as f64 / denom as f64) * 100.0).min(100.0) as f32;
        ch_map.insert((ch.band, ch.channel), ch_util);
        for ap in &ch.physical_aps {
            for b in &ap.bssids {
                let b_str = format_mac_opt(b.meta.bssid, pseudo);
                let b_util =
                    ((b.counters.total_airtime_us as f64 / denom as f64) * 100.0).min(100.0) as f32;
                bssid_map.insert(
                    (ch.band, ch.channel, b_str.clone()),
                    (b.meta.ssid.clone(), b_util),
                );
                for cl in &b.clients {
                    let cl_str = format_mac_opt(cl.mac, pseudo);
                    let cl_util = ((cl.counters.total_airtime_us as f64 / denom as f64) * 100.0)
                        .min(100.0) as f32;
                    client_map.insert((ch.band, ch.channel, b_str.clone(), cl_str), cl_util);
                }
            }
        }
    }
    SnapshotUtilMaps {
        denoms,
        ch: ch_map,
        bssid: bssid_map,
        client: client_map,
    }
}

fn normalized_pred_util(
    before_u: f32,
    pred_after_us: u64,
    pred_after_pct: f32,
    pred_saved_pct: f32,
    denom_us: Option<u64>,
) -> (f32, f32) {
    if let Some(d) = denom_us
        && d > 0
    {
        let after_u = ((pred_after_us as f64 / d as f64) * 100.0).min(100.0) as f32;
        let saved_u = (before_u - after_u).max(0.0);
        (after_u, saved_u)
    } else {
        (pred_after_pct, pred_saved_pct)
    }
}

/// Validates a exported [`WhatIfScenarioReport`] against measured Before & After [`AnalysisSnapshot`]s,
/// normalizing airtime by each channel's dwell coverage so traces of unequal duration compare cleanly.
pub fn validate_what_if_before_after(
    scenario: &WhatIfScenarioReport,
    before: &AnalysisSnapshot,
    after: &AnalysisSnapshot,
    provenance: ProvenanceMetadata,
    pseudo: Option<&MacPseudonymizer>,
) -> Result<WhatIfValidationReport, String> {
    let before_maps = extract_util_maps(before, pseudo);
    let pred_pseudo = if scenario.provenance.anonymized_macs {
        if pseudo.is_none_or(|p| p.keep_oui != scenario.provenance.keep_oui) {
            return Err("Use the scenario's --anonymize-macs key and --keep-oui setting.".into());
        }
        if scenario.bssids.iter().any(|b| {
            !before_maps
                .bssid
                .contains_key(&(b.band, b.channel, b.bssid.clone()))
        }) || scenario.clients.iter().any(|c| {
            !before_maps.client.contains_key(&(
                c.band,
                c.channel,
                c.bssid.clone(),
                c.client_mac.clone(),
            ))
        }) {
            return Err("Scenario addresses do not match the before capture. Check the capture and the --anonymize-macs key.".into());
        }
        None
    } else {
        pseudo
    };
    let (b_denoms, b_ch, b_bssid, b_cl) = (
        before_maps.denoms,
        before_maps.ch,
        before_maps.bssid,
        before_maps.client,
    );
    let after_maps = extract_util_maps(after, pseudo);
    let (a_ch, a_bssid, a_cl) = (after_maps.ch, after_maps.bssid, after_maps.client);
    let mut rows = Vec::new();
    let mut ch_err_sum = 0.0f32;
    let mut ch_err_cnt = 0usize;

    for pred in &scenario.channels {
        let before_u = b_ch
            .get(&(pred.band, pred.channel))
            .copied()
            .unwrap_or(pred.baseline_util_pct);
        let after_u = a_ch.get(&(pred.band, pred.channel)).copied().unwrap_or(0.0);
        let (pred_after_u, pred_sav_u) = normalized_pred_util(
            before_u,
            pred.simulated_airtime_us,
            pred.simulated_util_pct,
            pred.saved_util_pct,
            b_denoms.get(&(pred.band, pred.channel)).copied(),
        );
        let measured_sav = before_u - after_u;
        let err = measured_sav - pred_sav_u;
        let abs_err = err.abs();
        let conf_b = confidence_for_channel(&before.quality, pred.band, pred.channel).level;
        let conf_a = confidence_for_channel(&after.quality, pred.band, pred.channel).level;
        let conf = conf_b.min(conf_a);
        ch_err_sum += abs_err;
        ch_err_cnt += 1;
        rows.push(WhatIfValidationRow {
            entity_kind: "channel",
            entity_id: format!("{} CH {}", pred.band.label(), pred.channel),
            label: format!("CH {}", pred.channel),
            before_util_pct: before_u,
            predicted_after_util_pct: pred_after_u,
            after_measured_util_pct: after_u,
            predicted_saving_pp: pred_sav_u,
            measured_saving_pp: measured_sav,
            error_pp: err,
            abs_error_pp: abs_err,
            confidence: conf,
        });
    }

    for pred in &scenario.bssids {
        let pred_mac = format_mac_str_opt(&pred.bssid, pred_pseudo);
        let (ssid, before_u) = b_bssid
            .get(&(pred.band, pred.channel, pred_mac.clone()))
            .cloned()
            .unwrap_or_else(|| (pred.ssid.clone(), pred.baseline_util_pct));
        let after_u = a_bssid
            .get(&(pred.band, pred.channel, pred_mac.clone()))
            .map_or(0.0, |(_, u)| *u);
        let (pred_after_u, pred_sav_u) = normalized_pred_util(
            before_u,
            pred.simulated_airtime_us,
            pred.simulated_util_pct,
            pred.saved_util_pct,
            b_denoms.get(&(pred.band, pred.channel)).copied(),
        );
        let measured_sav = before_u - after_u;
        let err = measured_sav - pred_sav_u;
        let conf_b = confidence_for_channel(&before.quality, pred.band, pred.channel).level;
        let conf_a = confidence_for_channel(&after.quality, pred.band, pred.channel).level;
        rows.push(WhatIfValidationRow {
            entity_kind: "bssid",
            entity_id: format!("{} (CH {})", pred_mac, pred.channel),
            label: ssid,
            before_util_pct: before_u,
            predicted_after_util_pct: pred_after_u,
            after_measured_util_pct: after_u,
            predicted_saving_pp: pred_sav_u,
            measured_saving_pp: measured_sav,
            error_pp: err,
            abs_error_pp: err.abs(),
            confidence: conf_b.min(conf_a),
        });
    }

    for pred in &scenario.clients {
        let b_mac = format_mac_str_opt(&pred.bssid, pred_pseudo);
        let c_mac = format_mac_str_opt(&pred.client_mac, pred_pseudo);
        let before_u = b_cl
            .get(&(pred.band, pred.channel, b_mac.clone(), c_mac.clone()))
            .copied()
            .unwrap_or(pred.baseline_util_pct);
        let after_u = a_cl
            .get(&(pred.band, pred.channel, b_mac.clone(), c_mac.clone()))
            .copied()
            .unwrap_or(0.0);
        let (pred_after_u, pred_sav_u) = normalized_pred_util(
            before_u,
            pred.simulated_airtime_us,
            pred.simulated_util_pct,
            pred.saved_util_pct,
            b_denoms.get(&(pred.band, pred.channel)).copied(),
        );
        let measured_sav = before_u - after_u;
        let err = measured_sav - pred_sav_u;
        let conf_b = confidence_for_channel(&before.quality, pred.band, pred.channel).level;
        let conf_a = confidence_for_channel(&after.quality, pred.band, pred.channel).level;
        rows.push(WhatIfValidationRow {
            entity_kind: "client",
            entity_id: format!("{b_mac} -> {c_mac}"),
            label: format!("CH {}", pred.channel),
            before_util_pct: before_u,
            predicted_after_util_pct: pred_after_u,
            after_measured_util_pct: after_u,
            predicted_saving_pp: pred_sav_u,
            measured_saving_pp: measured_sav,
            error_pp: err,
            abs_error_pp: err.abs(),
            confidence: conf_b.min(conf_a),
        });
    }

    let mean_channel_abs_error_pp = if ch_err_cnt > 0 {
        ch_err_sum / ch_err_cnt as f32
    } else {
        0.0
    };

    Ok(WhatIfValidationReport {
        provenance,
        config: scenario.config,
        ci_low_pct: scenario.ci_low_pct,
        ci_high_pct: scenario.ci_high_pct,
        mean_channel_abs_error_pp,
        rows,
    })
}

impl WhatIfValidationReport {
    pub fn to_markdown(&self) -> String {
        let mut md = String::new();
        let _ = writeln!(md, "# RadAir What-If Before / After Validation\n");
        let _ = write!(md, "{}", self.provenance.to_markdown_block());
        let _ = writeln!(
            md,
            "- **Scenario Parameters:** `disable_11b={}`, `retry_cap={:?}`, `beacon_mult={}` (CI range: `{:.1}%..{:.1}%`)",
            self.config.disable_11b_rates,
            self.config.retry_cap_pct,
            self.config.beacon_interval_multiplier,
            self.ci_low_pct,
            self.ci_high_pct
        );
        let _ = writeln!(
            md,
            "- **Mean Channel Abs Error:** `{:.2} pp`\n",
            self.mean_channel_abs_error_pp
        );
        let _ = writeln!(
            md,
            "| Scope | Entity | Label | Before (%) | Pred After (%) | Measured After (%) | Predicted Gain (pp) | Measured Gain (pp) | Error (pp) | Confidence |"
        );
        let _ = writeln!(
            md,
            "| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |"
        );
        for r in &self.rows {
            let _ = writeln!(
                md,
                "| {} | {} | {} | {:.2} | {:.2} | {:.2} | {:+.2} | {:+.2} | {:+.2} | {} |",
                r.entity_kind,
                crate::provenance::md_code_span(&r.entity_id),
                crate::provenance::sanitize_md_inline(&r.label),
                r.before_util_pct,
                r.predicted_after_util_pct,
                r.after_measured_util_pct,
                r.predicted_saving_pp,
                r.measured_saving_pp,
                r.error_pp,
                r.confidence.label()
            );
        }
        md
    }

    pub fn to_csv(&self) -> String {
        self.to_csv_with_comments(true)
    }

    pub fn to_csv_with_comments(&self, include_comments: bool) -> String {
        let mut csv = if include_comments {
            self.provenance.to_csv_comment_header()
        } else {
            String::new()
        };
        csv.push_str("entity_kind,entity_id,label,before_util_pct,predicted_after_util_pct,after_measured_util_pct,predicted_saving_pp,measured_saving_pp,error_pp,abs_error_pp,confidence\n");
        for r in &self.rows {
            let _ = writeln!(
                csv,
                "{},{},{},{:.2},{:.2},{:.2},{:.2},{:.2},{:.2},{:.2},{}",
                escape_csv_cell(r.entity_kind),
                escape_csv_cell(&r.entity_id),
                escape_csv_cell(&r.label),
                r.before_util_pct,
                r.predicted_after_util_pct,
                r.after_measured_util_pct,
                r.predicted_saving_pp,
                r.measured_saving_pp,
                r.error_pp,
                r.abs_error_pp,
                r.confidence.label()
            );
        }
        csv
    }

    pub fn to_json(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "{{");
        let _ = writeln!(
            out,
            "  \"provenance\": {},",
            self.provenance.to_json_object()
        );
        let _ = writeln!(
            out,
            "  \"mean_channel_abs_error_pp\": {:.2},\n  \"ci_low_pct\": {:.2},\n  \"ci_high_pct\": {:.2},",
            finite_f32(self.mean_channel_abs_error_pp),
            finite_f32(self.ci_low_pct),
            finite_f32(self.ci_high_pct)
        );
        let _ = writeln!(out, "  \"rows\": [");
        for (i, r) in self.rows.iter().enumerate() {
            let comma = if i + 1 < self.rows.len() { "," } else { "" };
            let _ = writeln!(
                out,
                "    {{\"entity_kind\": \"{}\", \"entity_id\": \"{}\", \"label\": \"{}\", \"before_util_pct\": {:.2}, \"predicted_after_util_pct\": {:.2}, \"after_measured_util_pct\": {:.2}, \"predicted_saving_pp\": {:.2}, \"measured_saving_pp\": {:.2}, \"error_pp\": {:.2}, \"abs_error_pp\": {:.2}, \"confidence\": \"{}\"}}{comma}",
                escape_json_string(r.entity_kind),
                escape_json_string(&r.entity_id),
                escape_json_string(&r.label),
                finite_f32(r.before_util_pct),
                finite_f32(r.predicted_after_util_pct),
                finite_f32(r.after_measured_util_pct),
                finite_f32(r.predicted_saving_pp),
                finite_f32(r.measured_saving_pp),
                finite_f32(r.error_pp),
                finite_f32(r.abs_error_pp),
                r.confidence.label()
            );
        }
        let _ = writeln!(out, "  ]");
        let _ = writeln!(out, "}}");
        out
    }
}

fn simulate_physical_ap(ap: &mut PhysicalApGroupNode, active_window_us: u64, cfg: &WhatIfConfig) {
    let mut ap_total_us = 0u64;
    for b in &mut ap.bssids {
        simulate_bssid(b, active_window_us, cfg);
        ap_total_us = ap_total_us.saturating_add(b.counters.total_airtime_us);
    }
    ap.bssids.sort_by(|a, b| {
        b.counters
            .total_airtime_us
            .cmp(&a.counters.total_airtime_us)
    });
    ap.total_airtime_us = ap_total_us;
    ap.airtime_pct_of_channel =
        ((ap_total_us as f64 / active_window_us as f64) * 100.0).min(100.0) as f32;
}

fn simulate_bssid(b: &mut BssidNode, active_window_us: u64, cfg: &WhatIfConfig) {
    let mut pre_clients_sum = AirtimeCounters::default();
    for cl in &b.clients {
        pre_clients_sum.merge_from(&cl.counters);
    }
    let mut ap_overhead = b.counters.saturating_sub_counters(&pre_clients_sum);
    let _ = apply_counter_savings(&mut ap_overhead, cfg);

    let mut sim_bssid = ap_overhead;
    for cl in &mut b.clients {
        simulate_client(cl, active_window_us, cfg);
        sim_bssid.merge_from(&cl.counters);
    }
    b.clients.sort_by(|a, b| {
        b.counters
            .total_airtime_us
            .cmp(&a.counters.total_airtime_us)
    });
    b.counters = sim_bssid;
    b.airtime_pct_of_channel =
        ((b.counters.total_airtime_us as f64 / active_window_us as f64) * 100.0).min(100.0) as f32;
}

fn simulate_client(cl: &mut ClientNode, active_window_us: u64, cfg: &WhatIfConfig) {
    let _ = apply_counter_savings(&mut cl.counters, cfg);
    cl.airtime_pct_of_channel =
        ((cl.counters.total_airtime_us as f64 / active_window_us as f64) * 100.0).min(100.0) as f32;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FcsFilterMode, MacAddr};
    use crate::synth_pcap::{SynthPhy, SynthRadio, build_radiotap_frame};
    use crate::{CaptureAnalyzer, FilterQuery};

    #[test]
    fn retry_cap_uses_remaining_packet_count() {
        let mut counters = AirtimeCounters {
            packet_count: 100,
            retry_count: 50,
            ..Default::default()
        };
        apply_counter_savings(
            &mut counters,
            &WhatIfConfig {
                retry_cap_pct: Some(10.0),
                ..Default::default()
            },
        );
        assert_eq!((counters.retry_count, counters.packet_count), (5, 55));
    }

    fn build_11b_trace(duration_s: u64, beacons_per_sec: u64, use_ofdm: bool) -> CaptureAnalyzer {
        let mut az = CaptureAnalyzer::new(FcsFilterMode::AcceptValidOnly);
        let bssid = MacAddr([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        let mut mpdu = vec![
            0x80, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x11, 0x22, 0x33,
            0x44, 0x55, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x00, 0x00,
        ];
        mpdu.extend_from_slice(&[0u8; 8]);
        mpdu.extend_from_slice(&100u16.to_le_bytes());
        mpdu.extend_from_slice(&0x0401u16.to_le_bytes());
        mpdu.extend_from_slice(&[0x00, 0x07]);
        mpdu.extend_from_slice(b"ValTest");
        mpdu.extend_from_slice(&[0x03, 0x01, 6]);
        // Pad to 300B beacon so 1Mbps CCK airtime is noticeable (~2.6ms/frame)
        mpdu.extend_from_slice(&[0xDD, 250, 0x00, 0x50, 0xF2, 0x01]);
        mpdu.extend(std::iter::repeat_n(0xAAu8, 246));

        let mut seq = 0u16;
        for sec in 0..duration_s {
            for b in 0..beacons_per_sec {
                seq = (seq + 1) & 0x0FFF;
                let seq_le = (seq << 4).to_le_bytes();
                mpdu[22] = seq_le[0];
                mpdu[23] = seq_le[1];
                let ts_us = sec * 1_000_000 + b * (1_000_000 / beacons_per_sec);
                let phy = if use_ofdm {
                    SynthPhy::Legacy { rate_500kbps: 24 } // 12 Mbps OFDM
                } else {
                    SynthPhy::Legacy { rate_500kbps: 4 } // 2 Mbps CCK (legacy basic rate)
                };
                let raw = build_radiotap_frame(
                    SynthRadio {
                        tsft_us: ts_us,
                        freq_mhz: 2437,
                        rssi_dbm: -45,
                        bad_fcs: false,
                        ampdu_ref: None,
                        phy,
                    },
                    &mpdu,
                );
                let _ = az.ingest_radiotap_packet(&raw, ts_us);
                let _ = bssid;
            }
        }
        az
    }

    #[test]
    fn validates_what_if_scenario_across_unequal_duration_captures() {
        let before_az = build_11b_trace(4, 100, false);
        let after_az = build_11b_trace(8, 100, true);
        let before_snap = before_az.snapshot(None, None, &FilterQuery::default());
        let after_snap = after_az.snapshot(None, None, &FilterQuery::default());

        let cfg = WhatIfConfig {
            disable_11b_rates: true,
            retry_cap_pct: None,
            beacon_interval_multiplier: 1,
        };
        let scenario = WhatIfScenarioReport::build(
            &before_snap,
            &before_az.store,
            None,
            None,
            cfg,
            ProvenanceMetadata::new("before.pcapng", "default", true),
            None,
        );
        let json = scenario.to_json();
        let reparsed = WhatIfScenarioReport::from_json(&json).expect("roundtrip scenario json");
        assert_eq!(reparsed.config, cfg);
        assert!(!reparsed.channels.is_empty());
        assert!(!reparsed.bssids.is_empty());

        let report = validate_what_if_before_after(
            &reparsed,
            &before_snap,
            &after_snap,
            ProvenanceMetadata::new("validate", "default", true),
            None,
        )
        .unwrap();
        assert!(
            report.mean_channel_abs_error_pp < 2.0,
            "expected <2.0 pp error across unequal trace lengths, got {:.2} pp",
            report.mean_channel_abs_error_pp
        );
    }

    #[test]
    fn validate_with_anonymize_matches_un_anonymized_scenario_without_leaking_macs() {
        let dir =
            std::env::temp_dir().join(format!("radair_whatif_anon_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let bef_path = dir.join("before.pcapng");
        let aft_path = dir.join("after.pcapng");
        crate::synth_pcap::write_what_if_validation_pair(&bef_path, &aft_path).expect("write pair");

        let mut before_az = CaptureAnalyzer::new(FcsFilterMode::AcceptValidOnly);
        before_az
            .ingest_capture_bytes(&std::fs::read(&bef_path).unwrap())
            .unwrap();
        let mut after_az = CaptureAnalyzer::new(FcsFilterMode::AcceptValidOnly);
        after_az
            .ingest_capture_bytes(&std::fs::read(&aft_path).unwrap())
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        let before_snap = before_az.snapshot(None, None, &FilterQuery::default());
        let after_snap = after_az.snapshot(None, None, &FilterQuery::default());
        let cfg = WhatIfConfig {
            disable_11b_rates: true,
            retry_cap_pct: None,
            beacon_interval_multiplier: 1,
        };
        let scenario = WhatIfScenarioReport::build(
            &before_snap,
            &before_az.store,
            None,
            None,
            cfg,
            ProvenanceMetadata::new("before.pcapng", "default", true),
            None,
        );
        let pseudo = MacPseudonymizer::new("val-key-2026", false);
        let report = validate_what_if_before_after(
            &scenario,
            &before_snap,
            &after_snap,
            ProvenanceMetadata::new("validate", "default", true),
            Some(&pseudo),
        )
        .unwrap();
        assert!(report.mean_channel_abs_error_pp < 0.25);
        assert!(
            report
                .rows
                .iter()
                .any(|r| r.entity_kind == "client" && r.after_measured_util_pct > 0.5),
            "unchanged background client must still match after-trace utilization under pseudonymization"
        );
        for row in &report.rows {
            assert!(row.abs_error_pp < 0.25, "row {:?} error too large", row);
        }
        let md = report.to_markdown();
        let json = report.to_json();
        let csv = report.to_csv();
        for text in [&md, &json, &csv] {
            for raw_mac in [
                "02:55:66:00:00:06",
                "02:55:66:00:00:10",
                "02:55:66:00:00:20",
            ] {
                assert!(
                    !text.contains(raw_mac),
                    "raw MAC {raw_mac} leaked into anonymized validate report"
                );
            }
        }
    }

    #[test]
    fn retried_beacon_reduction_clamps_retries_and_skips_100pct_cap_nan() {
        let mut c = AirtimeCounters {
            packet_count: 10,
            beacon_count: 10,
            retry_count: 10,
            total_airtime_us: 10_000,
            mgmt_airtime_us: 10_000,
            beacon_airtime_us: 10_000,
            retry_airtime_us: 10_000,
            mgmt_retry_airtime_us: 10_000,
            ..Default::default()
        };
        let cfg = WhatIfConfig {
            disable_11b_rates: false,
            retry_cap_pct: Some(100.0),
            beacon_interval_multiplier: 2,
        };
        let saved = apply_counter_savings(&mut c, &cfg);
        assert_eq!(saved, 5_000);
        assert_eq!(c.packet_count, 5);
        assert_eq!(c.retry_count, 5);
        assert_eq!(c.total_airtime_us, 5_000);
        assert_eq!(c.retry_airtime_us, 5_000);
        assert!((c.retry_pct() - 100.0).abs() < 0.01);
    }

    #[test]
    fn saturated_channel_validate_uses_clamped_before_after_delta() {
        let (after_u, saved_u) = normalized_pred_util(100.0, 900_000, 90.0, 30.0, Some(1_000_000));
        assert!((after_u - 90.0).abs() < 0.01);
        assert!((saved_u - 10.0).abs() < 0.01);
    }

    #[test]
    fn from_json_rejects_u8_overflow_values() {
        let bad_mult = r#"{"config":{"disable_11b_rates":false,"beacon_interval_multiplier":256},"channels":[],"bssids":[],"clients":[]}"#;
        assert!(WhatIfScenarioReport::from_json(bad_mult).is_err());

        let bad_ch = r#"{"config":{"disable_11b_rates":false,"beacon_interval_multiplier":1},"channels":[{"band":"5 GHz","channel":292,"baseline_airtime_us":1,"simulated_airtime_us":1,"baseline_util_pct":0.0,"simulated_util_pct":0.0,"saved_airtime_us":0,"saved_util_pct":0.0}],"bssids":[],"clients":[]}"#;
        assert!(WhatIfScenarioReport::from_json(bad_ch).is_err());
    }
}
