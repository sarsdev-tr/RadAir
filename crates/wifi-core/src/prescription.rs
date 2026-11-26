// SPDX-License-Identifier: GPL-3.0-or-later
//! Ranked RF remediation prescriptions simulated per independent action with confidence ranges.

use std::fmt::Write;

use crate::AnalysisSnapshot;
use crate::buckets::TimeSeriesStore;
use crate::json_min::{escape_json_string, finite_f32};
use crate::model::Band;
use crate::provenance::{MacPseudonymizer, ProvenanceMetadata, format_mac_opt};
use crate::quality::{ConfidenceLevel, confidence_for_channel, confidence_for_trace};
use crate::what_if::{WhatIfConfig, bootstrap_what_if_interval, simulate_what_if};

/// Single ranked, plain-English RF remediation recommendation backed by standalone simulation.
#[derive(Debug, Clone)]
pub struct PrescriptionItem {
    pub rank: usize,
    pub action_id: &'static str,
    pub title: &'static str,
    pub summary: String,
    pub target_band: Option<Band>,
    pub target_channel: Option<u8>,
    pub estimated_saving_pct: f32,
    pub channel_saving_pp: f32,
    pub ci_low_pct: f32,
    pub ci_high_pct: f32,
    pub confidence: ConfidenceLevel,
    pub affected_bssids: Vec<String>,
    pub implementation_note: &'static str,
}

/// Collection of ranked remediation actions sorted by descending expected airtime gain.
#[derive(Debug, Clone)]
pub struct PrescriptionReport {
    pub provenance: ProvenanceMetadata,
    pub items: Vec<PrescriptionItem>,
}

/// Evaluates individual RF remediation actions independently and ranks them by estimated saving.
pub fn build_prescription_report(
    snap: &AnalysisSnapshot,
    store: &TimeSeriesStore,
    start_rel_us: Option<u64>,
    end_rel_us: Option<u64>,
    provenance: ProvenanceMetadata,
    pseudo: Option<&MacPseudonymizer>,
) -> PrescriptionReport {
    let buckets = store.buckets_in_range(start_rel_us, end_rel_us);

    let candidates: Vec<(&'static str, &'static str, WhatIfConfig, &'static str)> = vec![
        (
            "disable_11b",
            "Disable Legacy 802.11b CCK Rates (1-11 Mbps)",
            WhatIfConfig {
                disable_11b_rates: true,
                retry_cap_pct: None,
                beacon_interval_multiplier: 1,
            },
            "Remove 1, 2, 5.5, and 11 Mbps from AP basic/supported rate sets and set 12 Mbps OFDM minimum (ensure no 802.11b-only legacy clients require compatibility).",
        ),
        (
            "retry_cap_10",
            "Reduce Excessive Retransmissions (Cap <= 10%)",
            WhatIfConfig {
                disable_11b_rates: false,
                retry_cap_pct: Some(10.0),
                beacon_interval_multiplier: 1,
            },
            "Inspect high-retry BSS/clients for weak SNR, co-channel contention, or asymmetric TX power; rebalance channels and adjust minimum RSSI thresholds.",
        ),
    ];

    let mut raw_items: Vec<PrescriptionItem> = Vec::new();
    for (action_id, title, cfg, note) in candidates {
        if let Some(item) = eval_candidate(action_id, title, cfg, note, snap, &buckets, pseudo) {
            raw_items.push(item);
        }
    }

    // Beacon multipliers 2x and 3x are mutually exclusive; select the stronger single recommendation
    // (preferring 200 TU when 300 TU adds < 1.0 percentage point to minimize roaming discovery impact).
    let b2_cfg = WhatIfConfig {
        disable_11b_rates: false,
        retry_cap_pct: None,
        beacon_interval_multiplier: 2,
    };
    let b3_cfg = WhatIfConfig {
        disable_11b_rates: false,
        retry_cap_pct: None,
        beacon_interval_multiplier: 3,
    };
    let b2 = eval_candidate(
        "beacon_200tu",
        "Increase Beacon Interval to 200 TU (2x)",
        b2_cfg,
        "Raise Beacon Interval from 100 TU to 200 TU (or trim redundant SSID VAPs) to cut management overhead while preserving smooth client roaming discovery.",
        snap,
        &buckets,
        pseudo,
    );
    let b3 = eval_candidate(
        "beacon_300tu",
        "Increase Beacon Interval to 300 TU (3x)",
        b3_cfg,
        "Raise Beacon Interval from 100 TU to 300 TU or consolidate multi-SSID VAPs where high beacon airtime exceeds 15% of channel time.",
        snap,
        &buckets,
        pseudo,
    );
    match (b2, b3) {
        (Some(i2), Some(i3)) => {
            if i3.estimated_saving_pct > i2.estimated_saving_pct + 1.0 {
                raw_items.push(i3);
            } else {
                raw_items.push(i2);
            }
        }
        (Some(i2), None) => raw_items.push(i2),
        (None, Some(i3)) => raw_items.push(i3),
        (None, None) => {}
    }

    raw_items.sort_by(|a, b| {
        b.estimated_saving_pct
            .total_cmp(&a.estimated_saving_pct)
            .then_with(|| a.action_id.cmp(b.action_id))
    });
    for (idx, item) in raw_items.iter_mut().enumerate() {
        item.rank = idx + 1;
    }

    PrescriptionReport {
        provenance,
        items: raw_items,
    }
}

fn eval_candidate(
    action_id: &'static str,
    title: &'static str,
    cfg: WhatIfConfig,
    implementation_note: &'static str,
    snap: &AnalysisSnapshot,
    buckets: &[&crate::buckets::PacketTimeBucket],
    pseudo: Option<&MacPseudonymizer>,
) -> Option<PrescriptionItem> {
    let sim = simulate_what_if(&snap.tree, &cfg);
    if sim.overall_reduction_pct < 0.1 || sim.total_saved_us == 0 {
        return None;
    }
    let (ci_low, ci_high) =
        bootstrap_what_if_interval(buckets, &snap.quality, &cfg, sim.overall_reduction_pct);
    let top_ch = sim.channels.first().filter(|c| c.saved_airtime_us > 0);
    let (target_band, target_channel, ch_saving_pp) = top_ch.map_or((None, None, 0.0), |c| {
        (Some(c.band), Some(c.channel), c.saved_util_pct)
    });
    let conf = if let (Some(b), Some(ch)) = (target_band, target_channel) {
        confidence_for_channel(&snap.quality, b, ch).level
    } else {
        confidence_for_trace(&snap.quality).level
    };
    let mut affected_bssids: Vec<String> = sim
        .bssids
        .iter()
        .filter(|b| b.saved_airtime_us > 0)
        .take(5)
        .map(|b| {
            let mac = format_mac_str_for_rx(&b.bssid, pseudo);
            format!("{} ({mac})", b.ssid)
        })
        .collect();
    if affected_bssids.is_empty() {
        affected_bssids.push("Channel-wide unattributed traffic".to_owned());
    }
    let scope_desc = match (target_band, target_channel) {
        (Some(b), Some(ch)) => format!("on CH {ch} ({})", b.label()),
        _ => "across analyzed channels".to_owned(),
    };
    let summary = format!(
        "{title} {scope_desc}: estimated airtime gain {:.1}% (range {:.1}% to {:.1}%, top channel -{:.1} pp, confidence: {}).",
        sim.overall_reduction_pct,
        ci_low,
        ci_high,
        ch_saving_pp,
        conf.label()
    );

    Some(PrescriptionItem {
        rank: 0,
        action_id,
        title,
        summary,
        target_band,
        target_channel,
        estimated_saving_pct: sim.overall_reduction_pct,
        channel_saving_pp: ch_saving_pp,
        ci_low_pct: ci_low,
        ci_high_pct: ci_high,
        confidence: conf,
        affected_bssids,
        implementation_note,
    })
}

fn format_mac_str_for_rx(raw: &str, pseudo: Option<&MacPseudonymizer>) -> String {
    let Some(p) = pseudo else {
        return raw.to_owned();
    };
    let hex: String = raw.chars().filter(char::is_ascii_hexdigit).collect();
    if hex.len() != 12 {
        return raw.to_owned();
    }
    let mut bytes = [0u8; 6];
    for (i, slot) in bytes.iter_mut().enumerate() {
        let Ok(v) = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16) else {
            return raw.to_owned();
        };
        *slot = v;
    }
    format_mac_opt(crate::model::MacAddr(bytes), Some(p))
}

impl PrescriptionReport {
    pub fn to_markdown(&self) -> String {
        let mut md = String::new();
        let _ = writeln!(md, "# RadAir Ranked RF Prescriptions\n");
        let _ = write!(md, "{}", self.provenance.to_markdown_block());
        let _ = writeln!(md);
        if self.items.is_empty() {
            let _ = writeln!(
                md,
                "No individual remediation lever yielded >= 0.1% estimated airtime savings on this trace.\n"
            );
            return md;
        }
        for item in &self.items {
            let affected: Vec<String> = item
                .affected_bssids
                .iter()
                .map(|s| crate::provenance::sanitize_md_inline(s))
                .collect();
            let _ = writeln!(
                md,
                "{}. **{}**",
                item.rank,
                crate::provenance::sanitize_md_inline(item.title)
            );
            let _ = writeln!(
                md,
                "   - {}",
                crate::provenance::sanitize_md_inline(&item.summary)
            );
            let _ = writeln!(md, "   - **Affected BSSIDs:** {}", affected.join(", "));
            let _ = writeln!(
                md,
                "   - **How to apply:** {}",
                crate::provenance::sanitize_md_inline(item.implementation_note)
            );
        }
        md
    }

    pub fn to_html(&self) -> String {
        fn esc(s: &str) -> String {
            s.replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
                .replace('"', "&quot;")
        }
        let mut body = String::new();
        if self.items.is_empty() {
            body.push_str(
                "<p>No remediation lever yielded &gt;= 0.1% estimated savings on this trace.</p>",
            );
        } else {
            body.push_str("<ol>");
            for item in &self.items {
                let _ = write!(
                    body,
                    "<li><strong>{}</strong><br/>{}<br/><em>Affected:</em> {}<br/><em>Action:</em> {}</li>",
                    esc(item.title),
                    esc(&item.summary),
                    esc(&item.affected_bssids.join(", ")),
                    esc(item.implementation_note)
                );
            }
            body.push_str("</ol>");
        }
        format!(
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\">\
             <title>RadAir Ranked RF Prescriptions</title>\
             <style>body{{font-family:system-ui,sans-serif;max-width:960px;margin:28px auto;padding:0 20px;color:#0f172a}}li{{margin:12px 0;line-height:1.45}}</style>\
             </head><body><h1>RadAir Ranked RF Prescriptions</h1>\
             <p><strong>Source:</strong> {} | <strong>Version:</strong> {} ({})</p>{body}</body></html>",
            esc(&self.provenance.input_source),
            esc(&self.provenance.radair_version),
            esc(&self.provenance.git_commit)
        )
    }

    pub fn to_json_array(&self) -> String {
        let mut out = String::from("[");
        for (i, item) in self.items.iter().enumerate() {
            let comma = if i + 1 < self.items.len() { "," } else { "" };
            let ch = item
                .target_channel
                .map_or_else(|| "null".to_owned(), |c| c.to_string());
            let band = item.target_band.map_or_else(
                || "null".to_owned(),
                |b| format!("\"{}\"", escape_json_string(b.label())),
            );
            let _ = write!(
                out,
                "{{\"rank\":{},\"action_id\":\"{}\",\"title\":\"{}\",\"summary\":\"{}\",\"target_band\":{},\"target_channel\":{},\"estimated_saving_pct\":{:.2},\"channel_saving_pp\":{:.2},\"ci_low_pct\":{:.2},\"ci_high_pct\":{:.2},\"confidence\":\"{}\",\"implementation_note\":\"{}\"}}{comma}",
                item.rank,
                escape_json_string(item.action_id),
                escape_json_string(item.title),
                escape_json_string(&item.summary),
                band,
                ch,
                finite_f32(item.estimated_saving_pct),
                finite_f32(item.channel_saving_pp),
                finite_f32(item.ci_low_pct),
                finite_f32(item.ci_high_pct),
                item.confidence.label(),
                escape_json_string(item.implementation_note)
            );
        }
        out.push(']');
        out
    }

    pub fn to_json(&self) -> String {
        format!(
            "{{\n  \"provenance\": {},\n  \"prescriptions\": {}\n}}\n",
            self.provenance.to_json_object(),
            self.to_json_array()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::FcsFilterMode;
    use crate::synth_pcap::generate_sample_pcapng_bytes;
    use crate::{CaptureAnalyzer, FilterQuery};

    #[test]
    fn generates_ranked_prescriptions_with_valid_ci_bounds() {
        let bytes = generate_sample_pcapng_bytes();
        let mut az = CaptureAnalyzer::new(FcsFilterMode::AcceptValidOnly);
        let _ = az.ingest_capture_bytes(&bytes).expect("sample");
        let snap = az.snapshot(None, None, &FilterQuery::default());
        let report = build_prescription_report(
            &snap,
            &az.store,
            None,
            None,
            ProvenanceMetadata::new("--sample", "default", true),
            None,
        );
        assert!(!report.items.is_empty());
        for w in report.items.windows(2) {
            assert!(w[0].estimated_saving_pct >= w[1].estimated_saving_pct);
        }
        for item in &report.items {
            assert!(item.ci_low_pct <= item.estimated_saving_pct);
            assert!(item.estimated_saving_pct <= item.ci_high_pct);
        }
    }
}
