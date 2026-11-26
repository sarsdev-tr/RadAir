// SPDX-License-Identifier: GPL-3.0-or-later
//! Before/After RF trace comparison engine (`diff_snapshots`) for remediation verification.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::AnalysisSnapshot;
use crate::json_min::finite_f32;
use crate::model::{Band, MacAddr};
use crate::provenance::{
    MacPseudonymizer, ProvenanceMetadata, anonymize_macs_in_text, format_mac_opt,
};

/// Per-channel delta between a baseline (`before`) and post-remediation (`after`) trace.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelDiff {
    pub band: Band,
    pub channel: u8,
    pub before_util_pct: f32,
    pub after_util_pct: f32,
    pub delta_util_pct: f32,
    pub before_retry_pct: f32,
    pub after_retry_pct: f32,
    pub delta_retry_pct: f32,
    pub before_packets: u64,
    pub after_packets: u64,
}

/// Aggregate comparison across channels, BSSIDs, and RF/WIDS observations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceDiffReport {
    pub before_packets: u64,
    pub after_packets: u64,
    pub before_retry_pct: f32,
    pub after_retry_pct: f32,
    pub delta_retry_pct: f32,
    pub before_mgmt_pct: f32,
    pub after_mgmt_pct: f32,
    pub delta_mgmt_pct: f32,
    pub added_bssids: Vec<(MacAddr, String)>,
    pub removed_bssids: Vec<(MacAddr, String)>,
    pub resolved_observations: Vec<String>,
    pub new_observations: Vec<String>,
    pub channels: Vec<ChannelDiff>,
}

/// Computes an RF engineering diff between two analyzed capture snapshots.
pub fn diff_snapshots(before: &AnalysisSnapshot, after: &AnalysisSnapshot) -> TraceDiffReport {
    let mut before_ch: BTreeMap<(Band, u8), (f32, f32, u64)> = BTreeMap::new();
    for c in &before.tree.channels {
        before_ch.insert(
            (c.band, c.channel),
            (
                c.utilization_pct,
                c.counters.retry_pct(),
                c.counters.packet_count,
            ),
        );
    }
    let mut after_ch: BTreeMap<(Band, u8), (f32, f32, u64)> = BTreeMap::new();
    for c in &after.tree.channels {
        after_ch.insert(
            (c.band, c.channel),
            (
                c.utilization_pct,
                c.counters.retry_pct(),
                c.counters.packet_count,
            ),
        );
    }

    let all_ch_keys: BTreeSet<(Band, u8)> =
        before_ch.keys().chain(after_ch.keys()).copied().collect();
    let mut channels = Vec::with_capacity(all_ch_keys.len());
    for (band, channel) in all_ch_keys {
        let (bu, br, bp) = before_ch
            .get(&(band, channel))
            .copied()
            .unwrap_or((0.0, 0.0, 0));
        let (au, ar, ap) = after_ch
            .get(&(band, channel))
            .copied()
            .unwrap_or((0.0, 0.0, 0));
        channels.push(ChannelDiff {
            band,
            channel,
            before_util_pct: bu,
            after_util_pct: au,
            delta_util_pct: au - bu,
            before_retry_pct: br,
            after_retry_pct: ar,
            delta_retry_pct: ar - br,
            before_packets: bp,
            after_packets: ap,
        });
    }

    let before_bssids: BTreeMap<MacAddr, String> = before
        .tree
        .all_bssids()
        .into_iter()
        .map(|b| (b.meta.bssid, b.meta.ssid.clone()))
        .collect();
    let after_bssids: BTreeMap<MacAddr, String> = after
        .tree
        .all_bssids()
        .into_iter()
        .map(|b| (b.meta.bssid, b.meta.ssid.clone()))
        .collect();

    let added_bssids: Vec<(MacAddr, String)> = after_bssids
        .iter()
        .filter(|(m, _)| !before_bssids.contains_key(m))
        .map(|(&m, s)| (m, s.clone()))
        .collect();
    let removed_bssids: Vec<(MacAddr, String)> = before_bssids
        .iter()
        .filter(|(m, _)| !after_bssids.contains_key(m))
        .map(|(&m, s)| (m, s.clone()))
        .collect();

    fn obs_key(
        o: &crate::Observation,
    ) -> (
        crate::ObservationKind,
        Band,
        u8,
        Option<MacAddr>,
        Option<MacAddr>,
        Option<&str>,
    ) {
        (
            o.kind,
            o.band,
            o.channel,
            o.bssid,
            o.station_mac,
            o.ssid.as_deref(),
        )
    }
    let before_obs_keys: BTreeSet<_> = before.observations.iter().map(obs_key).collect();
    let after_obs_keys: BTreeSet<_> = after.observations.iter().map(obs_key).collect();

    let resolved_observations: Vec<String> = before
        .observations
        .iter()
        .filter(|o| !after_obs_keys.contains(&obs_key(o)))
        .map(|o| format!("[{}] {}", o.kind.code(), o.title))
        .collect();
    let new_observations: Vec<String> = after
        .observations
        .iter()
        .filter(|o| !before_obs_keys.contains(&obs_key(o)))
        .map(|o| format!("[{}] {}", o.kind.code(), o.title))
        .collect();

    let sum_tree_stats = |snap: &AnalysisSnapshot| -> (u64, f32, f32) {
        let mut pkts = 0u64;
        let mut retries = 0u64;
        let mut airtime = 0u64;
        let mut mgmt = 0u64;
        for c in &snap.tree.channels {
            pkts = pkts.saturating_add(c.counters.packet_count);
            retries = retries.saturating_add(c.counters.retry_count);
            airtime = airtime.saturating_add(c.counters.total_airtime_us);
            mgmt = mgmt.saturating_add(c.counters.mgmt_airtime_us);
        }
        let retry_pct = if pkts > 0 {
            (retries as f32 / pkts as f32) * 100.0
        } else {
            0.0
        };
        let mgmt_pct = if airtime > 0 {
            ((mgmt as f64 / airtime as f64) * 100.0) as f32
        } else {
            0.0
        };
        (pkts, retry_pct, mgmt_pct)
    };
    let (before_packets, before_retry_pct, before_mgmt_pct) = sum_tree_stats(before);
    let (after_packets, after_retry_pct, after_mgmt_pct) = sum_tree_stats(after);

    TraceDiffReport {
        before_packets,
        after_packets,
        before_retry_pct,
        after_retry_pct,
        delta_retry_pct: after_retry_pct - before_retry_pct,
        before_mgmt_pct,
        after_mgmt_pct,
        delta_mgmt_pct: after_mgmt_pct - before_mgmt_pct,
        added_bssids,
        removed_bssids,
        resolved_observations,
        new_observations,
        channels,
    }
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn sanitize_md_inline(s: &str) -> String {
    let normalized = s.replace("\r\n", " ");
    let mut out = String::with_capacity(normalized.len());
    for ch in normalized.chars() {
        match ch {
            '\r' | '\n' => out.push(' '),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '|' | '`' | '\\' => {
                out.push('\\');
                out.push(ch);
            }
            other => out.push(other),
        }
    }
    out
}

impl TraceDiffReport {
    pub fn to_markdown(&self, before_label: &str, after_label: &str) -> String {
        self.to_markdown_with_opts(before_label, after_label, None, None)
    }

    pub fn to_markdown_with_opts(
        &self,
        before_label: &str,
        after_label: &str,
        provenance: Option<&ProvenanceMetadata>,
        pseudo: Option<&MacPseudonymizer>,
    ) -> String {
        use std::fmt::Write;
        let mut md = String::new();
        let before_clean = sanitize_md_inline(before_label);
        let after_clean = sanitize_md_inline(after_label);
        let _ = writeln!(md, "# RadAir RF Trace Diff Report\n");
        if let Some(prov) = provenance {
            let _ = write!(md, "{}", prov.to_markdown_block());
        }
        let _ = writeln!(
            md,
            "- **Before:** `{before_clean}` ({} frames)",
            self.before_packets
        );
        let _ = writeln!(
            md,
            "- **After:** `{after_clean}` ({} frames)",
            self.after_packets
        );
        let _ = writeln!(
            md,
            "- **Overall Retry %:** {:.1}% -> {:.1}% ({:+.1}%)",
            self.before_retry_pct, self.after_retry_pct, self.delta_retry_pct
        );
        let _ = writeln!(
            md,
            "- **Overall Mgmt Overhead %:** {:.1}% -> {:.1}% ({:+.1}%)\n",
            self.before_mgmt_pct, self.after_mgmt_pct, self.delta_mgmt_pct
        );

        let _ = writeln!(
            md,
            "## Channel Deltas\n\n| Channel | Util Before | Util After | Delta | Retry Before | Retry After |\n| --- | ---: | ---: | ---: | ---: | ---: |"
        );
        for c in &self.channels {
            let _ = writeln!(
                md,
                "| CH {} ({}) | {:.1}% | {:.1}% | {:+.1}% | {:.1}% | {:.1}% |",
                c.channel,
                c.band.label(),
                c.before_util_pct,
                c.after_util_pct,
                c.delta_util_pct,
                c.before_retry_pct,
                c.after_retry_pct,
            );
        }

        let _ = writeln!(md, "\n## BSSID Inventory Changes\n");
        let _ = writeln!(md, "- **Added BSSIDs:** {}", self.added_bssids.len());
        for (mac, ssid) in &self.added_bssids {
            let mac_s = format_mac_opt(*mac, pseudo);
            let _ = writeln!(md, "  - `+` `{mac_s}` ({})", sanitize_md_inline(ssid));
        }
        let _ = writeln!(md, "- **Removed BSSIDs:** {}", self.removed_bssids.len());
        for (mac, ssid) in &self.removed_bssids {
            let mac_s = format_mac_opt(*mac, pseudo);
            let _ = writeln!(md, "  - `-` `{mac_s}` ({})", sanitize_md_inline(ssid));
        }

        let _ = writeln!(md, "\n## Observation Changes\n");
        let _ = writeln!(
            md,
            "- **Resolved Alerts ({}):**",
            self.resolved_observations.len()
        );
        for item in &self.resolved_observations {
            let anonymized = anonymize_macs_in_text(item, pseudo);
            let _ = writeln!(md, "  - RESOLVED: {}", sanitize_md_inline(&anonymized));
        }
        let _ = writeln!(md, "- **New Alerts ({}):**", self.new_observations.len());
        for item in &self.new_observations {
            let anonymized = anonymize_macs_in_text(item, pseudo);
            let _ = writeln!(md, "  - NEW: {}", sanitize_md_inline(&anonymized));
        }
        md
    }

    pub fn to_json(&self, before_label: &str, after_label: &str) -> String {
        self.to_json_with_opts(before_label, after_label, None, None)
    }

    pub fn to_json_with_opts(
        &self,
        before_label: &str,
        after_label: &str,
        provenance: Option<&ProvenanceMetadata>,
        pseudo: Option<&MacPseudonymizer>,
    ) -> String {
        use std::fmt::Write;
        let prov_json =
            provenance.map_or_else(|| "null".to_owned(), ProvenanceMetadata::to_json_object);
        let mut out = String::new();
        let _ = writeln!(out, "{{");
        let _ = writeln!(out, "  \"provenance\": {prov_json},");
        let _ = writeln!(
            out,
            "  \"before\": \"{}\",\n  \"after\": \"{}\",\n  \"before_packets\": {},\n  \"after_packets\": {},\n  \"delta_retry_pct\": {:.2},\n  \"delta_mgmt_pct\": {:.2},",
            escape_json(before_label),
            escape_json(after_label),
            self.before_packets,
            self.after_packets,
            finite_f32(self.delta_retry_pct),
            finite_f32(self.delta_mgmt_pct),
        );
        let _ = writeln!(out, "  \"channels\": [");
        for (i, c) in self.channels.iter().enumerate() {
            let comma = if i + 1 < self.channels.len() { "," } else { "" };
            let _ = writeln!(
                out,
                "    {{\"channel\": {}, \"band\": \"{}\", \"before_util_pct\": {:.2}, \"after_util_pct\": {:.2}, \"delta_util_pct\": {:.2}, \"delta_retry_pct\": {:.2}}}{comma}",
                c.channel,
                escape_json(c.band.label()),
                finite_f32(c.before_util_pct),
                finite_f32(c.after_util_pct),
                finite_f32(c.delta_util_pct),
                finite_f32(c.delta_retry_pct),
            );
        }
        let _ = writeln!(out, "  ],");
        let added_json: Vec<String> = self
            .added_bssids
            .iter()
            .map(|(m, ssid)| {
                format!(
                    "{{\"bssid\":\"{}\",\"ssid\":\"{}\"}}",
                    escape_json(&format_mac_opt(*m, pseudo)),
                    escape_json(ssid)
                )
            })
            .collect();
        let removed_json: Vec<String> = self
            .removed_bssids
            .iter()
            .map(|(m, ssid)| {
                format!(
                    "{{\"bssid\":\"{}\",\"ssid\":\"{}\"}}",
                    escape_json(&format_mac_opt(*m, pseudo)),
                    escape_json(ssid)
                )
            })
            .collect();
        let _ = writeln!(
            out,
            "  \"added_bssids\": {},\n  \"removed_bssids\": {},\n  \"added_bssid_list\": [{}],\n  \"removed_bssid_list\": [{}],\n  \"resolved_observations\": {},\n  \"new_observations\": {}",
            self.added_bssids.len(),
            self.removed_bssids.len(),
            added_json.join(","),
            removed_json.join(","),
            self.resolved_observations.len(),
            self.new_observations.len(),
        );
        let _ = writeln!(out, "}}");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CaptureAnalyzer, FcsFilterMode, FilterQuery};

    #[test]
    fn diff_snapshots_reports_channel_bssid_and_observation_deltas() {
        let bytes = crate::synth_pcap::generate_sample_pcapng_bytes();
        let mut full = CaptureAnalyzer::new(FcsFilterMode::AcceptValidOnly);
        full.ingest_capture_bytes(&bytes).unwrap();

        let snap_all = full.snapshot(None, None, &FilterQuery::default());
        let snap_5g = full.snapshot(None, None, &FilterQuery::parse("band:5"));

        let diff = diff_snapshots(&snap_all, &snap_5g);
        assert!(diff.before_packets > diff.after_packets);
        assert!(!diff.removed_bssids.is_empty());
        assert!(!diff.resolved_observations.is_empty());
        assert!(
            diff.to_markdown("before.pcapng", "after.pcapng")
                .contains("# RadAir RF Trace Diff Report")
        );
        assert!(
            diff.to_json("before.pcapng", "after.pcapng")
                .contains("\"channels\": [")
        );
    }

    #[test]
    fn diff_identical_and_empty_snapshots_yield_zero_deltas() {
        let empty = CaptureAnalyzer::new(FcsFilterMode::AcceptValidOnly).snapshot(
            None,
            None,
            &FilterQuery::default(),
        );
        let d_empty = diff_snapshots(&empty, &empty);
        assert_eq!(d_empty.before_packets, 0);
        assert_eq!(d_empty.after_packets, 0);
        assert!(d_empty.channels.is_empty());
        assert!(d_empty.new_observations.is_empty());
        assert!(d_empty.resolved_observations.is_empty());

        let bytes = crate::synth_pcap::generate_sample_pcapng_bytes();
        let mut a = CaptureAnalyzer::new(FcsFilterMode::AcceptValidOnly);
        a.ingest_capture_bytes(&bytes).unwrap();
        let snap = a.snapshot(None, None, &FilterQuery::default());
        let d_same = diff_snapshots(&snap, &snap);
        assert_eq!(d_same.before_packets, d_same.after_packets);
        assert!(d_same.added_bssids.is_empty());
        assert!(d_same.removed_bssids.is_empty());
        assert!(d_same.new_observations.is_empty());
        assert!(d_same.resolved_observations.is_empty());
    }
}
