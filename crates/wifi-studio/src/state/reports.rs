// SPDX-License-Identifier: GPL-3.0-or-later
//! Audit report generation (HTML, Markdown, JSON, CSV), What-If scenarios,
//! Vendor-IE dumps, prescriptions, and filtered PCAPNG export.

use std::fmt::Write as _;

use wifi_capture::{ActionableCaptureError, offline};
use wifi_core::{
    MacPseudonymizer, ProvenanceMetadata, VendorIeTimelineRecord, WhatIfScenarioReport,
    anonymize_macs_in_text, build_prescription_report, compute_unexplained_occupancy,
    confidence_for_channel, confidence_for_trace, format_mac_opt,
};

use super::{ProductState, RadAirState, SourceKind};

/// Reproducibility, anonymization, and metadata options for CLI/GUI report exports.
#[derive(Debug, Clone, Default)]
pub struct ReportExportOptions {
    pub cli_args: String,
    pub anonymize_key: Option<String>,
    pub keep_oui: bool,
    pub deterministic: bool,
    pub include_csv_comments: bool,
}

/// Builds an optional HMAC-SHA256 MAC pseudonymizer from export options.
pub fn build_pseudonymizer(opts: &ReportExportOptions) -> Option<MacPseudonymizer> {
    opts.anonymize_key
        .as_deref()
        .map(|k| MacPseudonymizer::new(k, opts.keep_oui))
}

fn esc_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

impl RadAirState {
    /// Collects reproducibility provenance metadata for the current loaded or live trace.
    pub fn build_provenance(&self, opts: &ReportExportOptions) -> ProvenanceMetadata {
        let mut prov = ProvenanceMetadata::new(
            &self.source_label,
            &self.config.policy_profile,
            opts.deterministic,
        );
        prov.cli_args = opts.cli_args.clone();
        if !self.filter_text.is_empty() {
            prov.filter_dsl = Some(self.filter_text.clone());
        }
        prov.anonymized_macs = opts.anonymize_key.is_some();
        prov.keep_oui = opts.keep_oui;
        if let Some(ref meta) = self.last_file_metadata {
            prov.input_bytes = Some(meta.file_bytes);
            prov.input_sha256 = Some(meta.file_sha256.clone());
            prov.pcapng_shb_hardware = meta.shb_hardware.clone();
            prov.pcapng_shb_os = meta.shb_os.clone();
            prov.pcapng_if_name = meta.if_name.clone();
        }
        if matches!(self.source_kind, SourceKind::Live(_, _))
            && let Some(ad) = self.adapters.get(self.selected_adapter_idx)
            && prov.adapter_model.is_none()
        {
            prov.adapter_model = Some(ad.description.clone());
        }
        prov
    }

    /// Exports packets matching the active time-range, FCS filter, and `FilterQuery` to `path`.
    pub fn export_filtered_pcapng_to_path(
        &self,
        path: &std::path::Path,
    ) -> Result<usize, ActionableCaptureError> {
        let indices = self.matching_packet_indices();
        offline::export_packet_slices_to_pcapng(
            path,
            indices
                .into_iter()
                .filter_map(|idx| self.raw_packets.get(idx).map(|(ts, d)| (*ts, d.as_slice()))),
        )
    }

    pub fn export_filtered_pcapng(&mut self) {
        if self.raw_packets.is_empty() {
            self.status_notice = Some("No captured frames to export.".into());
            return;
        }
        if let Some(path) = rfd::FileDialog::new()
            .set_file_name("radair_export.pcapng")
            .add_filter("PCAPNG Capture", &["pcapng"])
            .save_file()
        {
            match self.export_filtered_pcapng_to_path(&path) {
                Ok(n) => {
                    self.status_notice = Some(format!("{n} frames exported -> {}", path.display()));
                }
                Err(err) => {
                    self.product_state = ProductState::Error(err);
                }
            }
        }
    }

    /// Builds a JSON What-If scenario prediction snapshot for Before/After field validation.
    pub fn build_what_if_scenario_json(&self, opts: &ReportExportOptions) -> String {
        let pseudo = build_pseudonymizer(opts);
        let prov = self.build_provenance(opts);
        WhatIfScenarioReport::build(
            &self.snapshot,
            &self.analyzer.store,
            self.time_range_start_us,
            self.time_range_end_us,
            self.what_if_config,
            prov,
            pseudo.as_ref(),
        )
        .to_json()
    }

    /// Writes the active What-If scenario prediction JSON to `path`.
    pub fn export_what_if_scenario_to_path(
        &self,
        path: &std::path::Path,
        opts: &ReportExportOptions,
    ) -> Result<(), String> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create directory: {e}"))?;
        }
        let json = self.build_what_if_scenario_json(opts);
        std::fs::write(path, json)
            .map_err(|e| format!("Failed to write scenario JSON '{}': {e}", path.display()))
    }

    /// Opens a file dialog to save the active What-If scenario JSON.
    pub fn export_what_if_scenario(&mut self) {
        if self.snapshot.tree.total_packets == 0 {
            self.status_notice =
                Some("Load or capture a trace before exporting a What-If scenario.".into());
            return;
        }
        if let Some(path) = rfd::FileDialog::new()
            .set_file_name("radair_whatif_scenario.json")
            .add_filter("What-If Scenario JSON", &["json"])
            .save_file()
        {
            match self.export_what_if_scenario_to_path(&path, &ReportExportOptions::default()) {
                Ok(()) => {
                    self.status_notice =
                        Some(format!("What-If scenario exported -> {}", path.display()));
                }
                Err(e) => {
                    self.status_notice = Some(e);
                }
            }
        }
    }

    /// Writes matching Vendor-IE (`0xDD`) forensics rows as deterministic CSV.
    pub fn write_vendor_ie_csv<W: std::io::Write>(
        &self,
        w: &mut W,
        opts: &ReportExportOptions,
    ) -> std::io::Result<()> {
        let pseudo = build_pseudonymizer(opts);
        if opts.include_csv_comments {
            let prov = self.build_provenance(opts);
            w.write_all(prov.to_csv_comment_header().as_bytes())?;
        }
        writeln!(
            w,
            "bssid,oui,vendor_name,vendor_type,signature_name,category,seen_count,min_len,max_len,has_mutation,mutating_offsets,entropy_bits,ascii_strings"
        )?;
        let mut records: Vec<&VendorIeTimelineRecord> = self.matching_vendor_ie_records();
        records.sort_by(|a, b| a.key.cmp(&b.key));
        for rec in records {
            let bssid_s = format_mac_opt(rec.key.bssid, pseudo.as_ref());
            let oui_s = format!(
                "{:02X}:{:02X}:{:02X}",
                rec.key.oui[0], rec.key.oui[1], rec.key.oui[2]
            );
            let offsets: Vec<String> = rec
                .mutating_offsets()
                .into_iter()
                .map(|o| o.to_string())
                .collect();
            writeln!(
                w,
                "{},{},{},{},{},{},{},{},{},{},{},{:.3},{}",
                escape_csv_cell(&bssid_s),
                escape_csv_cell(&oui_s),
                escape_csv_cell(&rec.vendor_name),
                escape_csv_cell(&rec.key.vendor_type_label()),
                escape_csv_cell(rec.signature_name.as_deref().unwrap_or("")),
                escape_csv_cell(&rec.category),
                rec.seen_count,
                rec.min_len,
                rec.max_len,
                rec.has_mutating_bytes(),
                escape_csv_cell(&offsets.join(";")),
                rec.entropy_bits,
                escape_csv_cell(&rec.ascii_strings.join("; ")),
            )?;
        }
        w.flush()
    }

    /// Writes matching Vendor-IE (`0xDD`) forensics rows as deterministic JSON Lines.
    pub fn write_vendor_ie_jsonl<W: std::io::Write>(
        &self,
        w: &mut W,
        opts: &ReportExportOptions,
    ) -> std::io::Result<()> {
        let pseudo = build_pseudonymizer(opts);
        let mut records: Vec<&VendorIeTimelineRecord> = self.matching_vendor_ie_records();
        records.sort_by(|a, b| a.key.cmp(&b.key));
        for rec in records {
            let bssid_s = format_mac_opt(rec.key.bssid, pseudo.as_ref());
            let oui_s = format!(
                "{:02X}:{:02X}:{:02X}",
                rec.key.oui[0], rec.key.oui[1], rec.key.oui[2]
            );
            let sig_json = match rec.signature_name.as_deref() {
                Some(s) => format!("\"{}\"", escape_json_str(s)),
                None => "null".to_owned(),
            };
            let offsets: Vec<String> = rec
                .mutating_offsets()
                .into_iter()
                .map(|o| o.to_string())
                .collect();
            let ascii_json: Vec<String> = rec
                .ascii_strings
                .iter()
                .map(|s| format!("\"{}\"", escape_json_str(s)))
                .collect();
            writeln!(
                w,
                "{{\"bssid\":\"{}\",\"oui\":\"{}\",\"vendor_name\":\"{}\",\"vendor_type\":\"{}\",\"signature_name\":{},\"category\":\"{}\",\"seen_count\":{},\"min_len\":{},\"max_len\":{},\"has_mutation\":{},\"mutating_offsets\":[{}],\"entropy_bits\":{:.3},\"ascii_strings\":[{}]}}",
                escape_json_str(&bssid_s),
                escape_json_str(&oui_s),
                escape_json_str(&rec.vendor_name),
                escape_json_str(&rec.key.vendor_type_label()),
                sig_json,
                escape_json_str(&rec.category),
                rec.seen_count,
                rec.min_len,
                rec.max_len,
                rec.has_mutating_bytes(),
                offsets.join(","),
                rec.entropy_bits,
                ascii_json.join(","),
            )?;
        }
        w.flush()
    }

    /// Opens a file dialog to save the Vendor-IE (`0xDD`) matrix as CSV or JSONL.
    pub fn export_vendor_ie_dialog(&mut self, jsonl: bool) {
        if self.matching_vendor_ie_records().is_empty() {
            self.status_notice = Some("No Vendor IE (0xDD) records to export.".into());
            return;
        }
        let (default_name, filter_label, ext) = if jsonl {
            ("radair_vendor_ie.jsonl", "Vendor-IE JSON Lines", "jsonl")
        } else {
            ("radair_vendor_ie.csv", "Vendor-IE CSV", "csv")
        };
        if let Some(path) = rfd::FileDialog::new()
            .set_file_name(default_name)
            .add_filter(filter_label, &[ext])
            .save_file()
        {
            let opts = ReportExportOptions::default();
            let res = std::fs::File::create(&path).and_then(|file| {
                let mut writer = std::io::BufWriter::new(file);
                if jsonl {
                    self.write_vendor_ie_jsonl(&mut writer, &opts)
                } else {
                    self.write_vendor_ie_csv(&mut writer, &opts)
                }
            });
            match res {
                Ok(()) => {
                    self.status_notice = Some(format!("Vendor-IE exported -> {}", path.display()));
                }
                Err(e) => {
                    self.status_notice = Some(format!("Failed to export Vendor-IE table: {e}"));
                }
            }
        }
    }

    pub fn build_prescription_report_markdown(&self, opts: &ReportExportOptions) -> String {
        let pseudo = build_pseudonymizer(opts);
        let prov = self.build_provenance(opts);
        build_prescription_report(
            &self.snapshot,
            &self.analyzer.store,
            self.time_range_start_us,
            self.time_range_end_us,
            prov,
            pseudo.as_ref(),
        )
        .to_markdown()
    }

    pub fn build_prescription_report_html(&self, opts: &ReportExportOptions) -> String {
        let pseudo = build_pseudonymizer(opts);
        let prov = self.build_provenance(opts);
        build_prescription_report(
            &self.snapshot,
            &self.analyzer.store,
            self.time_range_start_us,
            self.time_range_end_us,
            prov,
            pseudo.as_ref(),
        )
        .to_html()
    }

    pub fn build_prescription_report_json(&self, opts: &ReportExportOptions) -> String {
        let pseudo = build_pseudonymizer(opts);
        let prov = self.build_provenance(opts);
        build_prescription_report(
            &self.snapshot,
            &self.analyzer.store,
            self.time_range_start_us,
            self.time_range_end_us,
            prov,
            pseudo.as_ref(),
        )
        .to_json()
    }

    /// Generates an HTML RF Health & Vendor-IE Audit Report for the current snapshot.
    pub fn build_audit_report_html(&self) -> String {
        self.build_audit_report_html_with_opts(&ReportExportOptions::default())
    }

    pub fn build_audit_report_html_with_opts(&self, opts: &ReportExportOptions) -> String {
        let pseudo = build_pseudonymizer(opts);
        let prov = self.build_provenance(opts);
        let tree = &self.snapshot.tree;
        let bssids = tree.all_bssids();
        let vendor_anomalies = self.vendor_ie_anomaly_rows_with_pseudo(pseudo.as_ref());
        let clusters = self.matching_fingerprint_clusters();
        let trace_conf = confidence_for_trace(&self.snapshot.quality);
        let unexplained = compute_unexplained_occupancy(
            &self.snapshot,
            &self.analyzer.store,
            self.time_range_start_us,
            self.time_range_end_us,
            &self.analyzer.dwell_segments,
        );
        let prescriptions = build_prescription_report(
            &self.snapshot,
            &self.analyzer.store,
            self.time_range_start_us,
            self.time_range_end_us,
            prov.clone(),
            pseudo.as_ref(),
        );

        let mut channels_html = String::new();
        for ch in &tree.channels {
            let ch_conf = confidence_for_channel(&self.snapshot.quality, ch.band, ch.channel);
            channels_html.push_str(&format!(
                "<tr><td>CH {} ({})</td><td>{:.1}%</td><td>{}</td><td>{}</td><td>{:.1}%</td><td>{}</td></tr>\n",
                ch.channel,
                esc_html(ch.band.label()),
                ch.utilization_pct,
                ch.physical_aps.len(),
                ch.counters.packet_count,
                ch.counters.retry_pct(),
                esc_html(ch_conf.label),
            ));
        }

        let mut bssids_html = String::new();
        for b in &bssids {
            let bssid_s = format_mac_opt(b.meta.bssid, pseudo.as_ref());
            bssids_html.push_str(&format!(
                "<tr><td><code>{}</code></td><td>{}</td><td>CH {} ({} MHz)</td><td>{}</td><td>{:.1}%</td><td>{:.1}%</td><td>{}</td></tr>\n",
                esc_html(&bssid_s),
                esc_html(&b.meta.ssid),
                b.meta.channel,
                b.meta.channel_width_mhz,
                esc_html(b.meta.security.label()),
                b.airtime_pct_of_channel,
                b.counters.retry_pct(),
                b.warning_count
            ));
        }

        let mut obs_html = String::new();
        for obs in &self.snapshot.observations {
            let title = anonymize_macs_in_text(&obs.title, pseudo.as_ref());
            let reason = anonymize_macs_in_text(&obs.reason, pseudo.as_ref());
            obs_html.push_str(&format!(
                "<li><strong>[{}] {}</strong> &mdash; {} <em>Next: {}</em></li>\n",
                esc_html(obs.severity.label()),
                esc_html(&title),
                esc_html(&reason),
                esc_html(&obs.recommendation)
            ));
        }
        if obs_html.is_empty() {
            obs_html.push_str("<li>No RF health alerts triggered for this slice.</li>");
        }

        let mut rx_html = String::new();
        if prescriptions.items.is_empty() {
            rx_html.push_str(
                "<p>No standalone remediation lever yielded &gt;= 0.1% estimated savings on this slice.</p>",
            );
        } else {
            rx_html.push_str("<ol>");
            for item in &prescriptions.items {
                rx_html.push_str(&format!(
                    "<li><strong>{}</strong><br/>{}<br/><em>Affected:</em> {}<br/><em>Action:</em> {}</li>\n",
                    esc_html(item.title),
                    esc_html(&item.summary),
                    esc_html(&item.affected_bssids.join(", ")),
                    esc_html(item.implementation_note)
                ));
            }
            rx_html.push_str("</ol>");
        }

        let unexplained_html = if unexplained.channels.is_empty() {
            String::from("<p>No AP QBSS Load (IE 11) baselines observed for this slice.</p>")
        } else {
            let mut rows = String::new();
            for c in &unexplained.channels {
                rows.push_str(&format!(
                    "<tr><td>CH {} ({})</td><td>{:.1}%</td><td>{:.1}%</td><td>{:.1} pp</td><td>{:.1}%</td><td>{}</td><td>{}</td></tr>\n",
                    c.channel,
                    esc_html(c.band.label()),
                    c.qbss_median_util_pct,
                    c.computed_util_pct,
                    c.unexplained_pct,
                    c.est_loss_pct,
                    esc_html(c.confidence.label()),
                    esc_html(c.diagnostic_note),
                ));
            }
            format!(
                "<table><thead><tr><th>Channel</th><th>QBSS Median</th><th>Computed PHY</th><th>Unexplained</th><th>Est. Loss</th><th>Confidence</th><th>Diagnostic Note</th></tr></thead><tbody>{rows}</tbody></table>"
            )
        };

        let vendor_ie_html = if vendor_anomalies.is_empty() {
            String::from("<p>No Vendor IE (0xDD) anomalies detected for this slice.</p>")
        } else {
            let mut rows_html = String::new();
            for (bssid, vendor_label, summary) in &vendor_anomalies {
                rows_html.push_str(&format!(
                    "<tr><td><code>{}</code></td><td>{}</td><td>{}</td></tr>\n",
                    esc_html(bssid),
                    esc_html(vendor_label),
                    esc_html(summary),
                ));
            }
            format!(
                "<table><thead><tr><th>BSSID</th><th>OUI / Vendor</th><th>Summary</th></tr></thead><tbody>{rows_html}</tbody></table>"
            )
        };

        let cluster_html = if clusters.is_empty() {
            String::from(
                "<p>No Randomized-MAC IE fingerprint clusters detected for this slice.</p>",
            )
        } else {
            let mut rows_html = String::new();
            for cl in &clusters {
                let macs: Vec<String> = cl
                    .macs
                    .iter()
                    .map(|m| format_mac_opt(*m, pseudo.as_ref()))
                    .collect();
                rows_html.push_str(&format!(
                    "<tr><td><code>{}</code></td><td>{} ({} LAA)</td><td>{}</td><td>{}</td></tr>\n",
                    esc_html(&cl.fingerprint),
                    cl.macs.len(),
                    cl.randomized_count,
                    esc_html(&macs.join(", ")),
                    esc_html(&cl.shared_probed_ssids.join(", ")),
                ));
            }
            format!(
                "<table><thead><tr><th>IE Fingerprint</th><th>MAC Count</th><th>Clustered MACs</th><th>Probed SSIDs</th></tr></thead><tbody>{rows_html}</tbody></table>"
            )
        };

        let q = &self.snapshot.quality;
        format!(
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\">\
             <title>RadAir RF Audit Report &mdash; {}</title>\
             <style>body{{font-family:system-ui,sans-serif;max-width:1040px;margin:28px auto;padding:0 20px;color:#0f172a}}\
             table{{width:100%;border-collapse:collapse;margin:12px 0 24px;font-size:13px}}\
             th,td{{border:1px solid #cbd5e1;padding:7px 10px;text-align:left}}\
             th{{background:#f1f5f9}}</style></head><body>\
             <h1>RadAir RF Audit Report</h1>\
             <p><strong>Source:</strong> {} &middot; <strong>Frames:</strong> {} &middot; <strong>Filter:</strong> <code>{}</code> &middot; <strong>0xDD Anomalies:</strong> {} &middot; <strong>IE Clusters:</strong> {}</p>\
             <p><strong>Provenance:</strong> RadAir {} ({}) &middot; <strong>Policy:</strong> {} &middot; <strong>SHA-256:</strong> <code>{}</code> &middot; <strong>Anonymized MACs:</strong> {}</p>\
             <h2>Measurement Quality &amp; Confidence ({})</h2>\
             <p><strong>Coverage:</strong> {:.1}% ({}) &middot; <strong>Est. Seq Loss:</strong> {:.1}% ({} / {}) &middot; <strong>Rate-Missing:</strong> {:.1}%</p>\
             <h2>Ranked Remediation Prescriptions ({})</h2>{}\
             <h2>RF Health &amp; WIDS Observations ({})</h2><ul>{}</ul>\
             <h2>Channel Summary ({})</h2><table><thead><tr><th>Channel</th><th>Utilization</th><th>Physical APs</th><th>Frames</th><th>Retry %</th><th>Confidence</th></tr></thead><tbody>{}</tbody></table>\
             <h2>Unexplained Occupancy (AP QBSS Load vs. Computed Airtime)</h2>{}\
             <h2>Detected BSSIDs ({})</h2><table><thead><tr><th>BSSID</th><th>SSID</th><th>Channel</th><th>Security</th><th>Airtime</th><th>Retry %</th><th>Alerts</th></tr></thead><tbody>{}</tbody></table>\
             <h2>Vendor IE (0xDD) Anomalies ({})</h2>{}\
             <h2>Station Forensics &amp; Randomized-MAC Clusters ({})</h2>{}\
             </body></html>",
            esc_html(&self.source_label),
            esc_html(&self.source_label),
            tree.total_packets,
            esc_html(if self.filter_text.is_empty() {
                "None"
            } else {
                &self.filter_text
            }),
            vendor_anomalies.len(),
            clusters.len(),
            esc_html(&prov.radair_version),
            esc_html(&prov.git_commit),
            esc_html(&prov.policy_profile),
            esc_html(prov.input_sha256.as_deref().unwrap_or("none")),
            prov.anonymized_macs,
            esc_html(trace_conf.label),
            q.coverage_pct,
            esc_html(q.coverage_source.label()),
            q.est_loss_pct,
            q.est_missed_frames,
            q.expected_seq_frames,
            q.rate_estimated_pct,
            prescriptions.items.len(),
            rx_html,
            self.snapshot.observations.len(),
            obs_html,
            tree.channels.len(),
            channels_html,
            unexplained_html,
            bssids.len(),
            bssids_html,
            vendor_anomalies.len(),
            vendor_ie_html,
            clusters.len(),
            cluster_html,
        )
    }

    /// Generates a Markdown RF Health & Vendor-IE Audit Report for the current snapshot.
    pub fn build_audit_report_markdown(&self) -> String {
        self.build_audit_report_markdown_with_opts(&ReportExportOptions::default())
    }

    pub fn build_audit_report_markdown_with_opts(&self, opts: &ReportExportOptions) -> String {
        let pseudo = build_pseudonymizer(opts);
        let prov = self.build_provenance(opts);
        let tree = &self.snapshot.tree;
        let bssids = tree.all_bssids();
        let vendor_anomalies = self.vendor_ie_anomaly_rows_with_pseudo(pseudo.as_ref());
        let clusters = self.matching_fingerprint_clusters();
        let trace_conf = confidence_for_trace(&self.snapshot.quality);
        let unexplained = compute_unexplained_occupancy(
            &self.snapshot,
            &self.analyzer.store,
            self.time_range_start_us,
            self.time_range_end_us,
            &self.analyzer.dwell_segments,
        );
        let prescriptions = build_prescription_report(
            &self.snapshot,
            &self.analyzer.store,
            self.time_range_start_us,
            self.time_range_end_us,
            prov.clone(),
            pseudo.as_ref(),
        );

        let mut md = String::new();
        let _ = writeln!(md, "# RadAir RF Audit Report\n");
        let _ = writeln!(
            md,
            "- **Source:** {}\n- **Frames:** {}\n- **Filter:** {}\n- **Channels:** {} | **BSSIDs:** {} | **Alerts:** {} | **0xDD Anomalies:** {}",
            sanitize_md_inline(&self.source_label),
            tree.total_packets,
            md_code_span(if self.filter_text.is_empty() {
                "None"
            } else {
                &self.filter_text
            }),
            tree.channels.len(),
            bssids.len(),
            self.snapshot.observations.len(),
            vendor_anomalies.len(),
        );
        let _ = write!(md, "{}", prov.to_markdown_block());
        let q = &self.snapshot.quality;
        let _ = writeln!(
            md,
            "\n## Measurement Quality & Confidence\n\n- **Confidence:** {} | **Coverage:** {:.1}% ({}) | **Est. Seq Loss:** {:.1}% ({}/{}) | **Rate-Missing:** {:.1}%\n",
            trace_conf.label,
            q.coverage_pct,
            q.coverage_source.label(),
            q.est_loss_pct,
            q.est_missed_frames,
            q.expected_seq_frames,
            q.rate_estimated_pct,
        );

        let _ = writeln!(md, "## Ranked Remediation Prescriptions\n");
        if prescriptions.items.is_empty() {
            let _ = writeln!(
                md,
                "- No remediation lever yielded >= 0.1% estimated savings on this slice.\n"
            );
        } else {
            for item in &prescriptions.items {
                let affected: Vec<String> = item
                    .affected_bssids
                    .iter()
                    .map(|s| sanitize_md_inline(s))
                    .collect();
                let _ = writeln!(
                    md,
                    "{}. **{}** — {} *Affected:* {} *Action:* {}",
                    item.rank,
                    sanitize_md_inline(item.title),
                    sanitize_md_inline(&item.summary),
                    affected.join(", "),
                    sanitize_md_inline(item.implementation_note),
                );
            }
            let _ = writeln!(md);
        }

        let _ = writeln!(md, "## RF Health Observations\n");
        if self.snapshot.observations.is_empty() {
            let _ = writeln!(md, "- No RF health alerts triggered for this slice.\n");
        } else {
            for obs in &self.snapshot.observations {
                let title = anonymize_macs_in_text(&obs.title, pseudo.as_ref());
                let reason = anonymize_macs_in_text(&obs.reason, pseudo.as_ref());
                let _ = writeln!(
                    md,
                    "- **[{}] {}** — {} *Action:* {}",
                    sanitize_md_inline(obs.severity.label()),
                    sanitize_md_inline(&title),
                    sanitize_md_inline(&reason),
                    sanitize_md_inline(&obs.recommendation),
                );
            }
            let _ = writeln!(md);
        }

        let _ = writeln!(md, "## Channel Summary\n");
        if tree.channels.is_empty() {
            let _ = writeln!(md, "- No channel telemetry for this slice.\n");
        } else {
            let _ = writeln!(
                md,
                "| Channel | Utilization | Physical APs | Frames | Retry % |\n| --- | ---: | ---: | ---: | ---: |"
            );
            for ch in &tree.channels {
                let ch_label = format!("CH {} ({})", ch.channel, ch.band.label());
                let _ = writeln!(
                    md,
                    "| {} | {:.1}% | {} | {} | {:.1}% |",
                    escape_md_cell(&ch_label),
                    ch.utilization_pct,
                    ch.physical_aps.len(),
                    ch.counters.packet_count,
                    ch.counters.retry_pct(),
                );
            }
            let _ = writeln!(md);
        }

        if !unexplained.channels.is_empty() {
            let _ = writeln!(md, "## Unexplained Occupancy\n");
            let _ = writeln!(
                md,
                "| Channel | QBSS Median % | Computed PHY % | Unexplained pp | Est. Loss % | Confidence | Note |\n| --- | ---: | ---: | ---: | ---: | --- | --- |"
            );
            for c in &unexplained.channels {
                let ch_label = format!("CH {} ({})", c.channel, c.band.label());
                let _ = writeln!(
                    md,
                    "| {} | {:.1}% | {:.1}% | {:.1} | {:.1}% | {} | {} |",
                    escape_md_cell(&ch_label),
                    c.qbss_median_util_pct,
                    c.computed_util_pct,
                    c.unexplained_pct,
                    c.est_loss_pct,
                    escape_md_cell(c.confidence.label()),
                    escape_md_cell(c.diagnostic_note),
                );
            }
            let _ = writeln!(md);
        }

        let _ = writeln!(
            md,
            "## BSSIDs & Channels\n\n| BSSID | SSID | Channel | Security | Airtime | Retry % | Alerts |\n| --- | --- | --- | --- | ---: | ---: | ---: |"
        );
        for b in &bssids {
            let bssid_s = format_mac_opt(b.meta.bssid, pseudo.as_ref());
            let ch_label = format!("CH {} ({} MHz)", b.meta.channel, b.meta.channel_width_mhz);
            let _ = writeln!(
                md,
                "| `{}` | {} | {} | {} | {:.1}% | {:.1}% | {} |",
                escape_md_cell(&bssid_s),
                escape_md_cell(&b.meta.ssid),
                escape_md_cell(&ch_label),
                escape_md_cell(b.meta.security.label()),
                b.airtime_pct_of_channel,
                b.counters.retry_pct(),
                b.warning_count,
            );
        }

        let _ = writeln!(md, "\n## Vendor IE (0xDD) Anomalies\n");
        if vendor_anomalies.is_empty() {
            let _ = writeln!(
                md,
                "- No Vendor IE (0xDD) anomalies detected for this slice."
            );
        } else {
            let _ = writeln!(
                md,
                "| BSSID | OUI / Vendor | Summary |\n| --- | --- | --- |"
            );
            for (bssid, vendor_label, summary) in &vendor_anomalies {
                let _ = writeln!(
                    md,
                    "| `{}` | {} | {} |",
                    escape_md_cell(bssid),
                    escape_md_cell(vendor_label),
                    escape_md_cell(summary),
                );
            }
        }

        let _ = writeln!(md, "\n## Station Forensics & Randomized-MAC Clusters\n");
        if clusters.is_empty() {
            let _ = writeln!(
                md,
                "- No Randomized-MAC IE fingerprint clusters detected for this slice."
            );
        } else {
            let _ = writeln!(
                md,
                "| IE Fingerprint | MAC Count | Clustered MACs | Probed SSIDs |\n| --- | ---: | --- | --- |"
            );
            for cl in &clusters {
                let macs: Vec<String> = cl
                    .macs
                    .iter()
                    .map(|m| format_mac_opt(*m, pseudo.as_ref()))
                    .collect();
                let _ = writeln!(
                    md,
                    "| `{}` | {} ({} LAA) | {} | {} |",
                    escape_md_cell(&cl.fingerprint),
                    cl.macs.len(),
                    cl.randomized_count,
                    escape_md_cell(&macs.join(", ")),
                    escape_md_cell(&cl.shared_probed_ssids.join(", ")),
                );
            }
        }
        md
    }

    /// Generates a JSON RF Health & Vendor-IE Audit Report for the current snapshot.
    pub fn build_audit_report_json(&self) -> String {
        self.build_audit_report_json_with_opts(&ReportExportOptions::default())
    }

    pub fn build_audit_report_json_with_opts(&self, opts: &ReportExportOptions) -> String {
        let pseudo = build_pseudonymizer(opts);
        let prov = self.build_provenance(opts);
        let tree = &self.snapshot.tree;
        let bssids = tree.all_bssids();
        let vendor_anomalies = self.vendor_ie_anomaly_rows_with_pseudo(pseudo.as_ref());
        let clusters = self.matching_fingerprint_clusters();
        let trace_conf = confidence_for_trace(&self.snapshot.quality);
        let unexplained = compute_unexplained_occupancy(
            &self.snapshot,
            &self.analyzer.store,
            self.time_range_start_us,
            self.time_range_end_us,
            &self.analyzer.dwell_segments,
        );
        let prescriptions = build_prescription_report(
            &self.snapshot,
            &self.analyzer.store,
            self.time_range_start_us,
            self.time_range_end_us,
            prov.clone(),
            pseudo.as_ref(),
        );
        let filter_val = if self.filter_text.is_empty() {
            "None"
        } else {
            &self.filter_text
        };

        let mut out = String::new();
        let _ = writeln!(out, "{{");
        let _ = writeln!(
            out,
            "  \"provenance\": {},\n  \"source\": \"{}\",\n  \"total_packets\": {},\n  \"filter\": \"{}\",\n  \"spilled_raw_packets\": {},\n  \"eapol_handshakes\": {},\n  \"confidence\": \"{}\",\n  \"measurement_quality\": {},",
            prov.to_json_object(),
            escape_json_str(&self.source_label),
            tree.total_packets,
            escape_json_str(filter_val),
            self.spilled_raw_packets,
            self.analyzer.wpa_decryptor.handshakes_captured,
            escape_json_str(trace_conf.label),
            self.snapshot.quality.to_json_object(pseudo.as_ref()),
        );

        let _ = writeln!(out, "  \"observations\": [");
        for (i, obs) in self.snapshot.observations.iter().enumerate() {
            let comma = if i + 1 < self.snapshot.observations.len() {
                ","
            } else {
                ""
            };
            let title = anonymize_macs_in_text(&obs.title, pseudo.as_ref());
            let reason = anonymize_macs_in_text(&obs.reason, pseudo.as_ref());
            let _ = writeln!(
                out,
                "    {{\"severity\": \"{}\", \"title\": \"{}\", \"reason\": \"{}\", \"recommendation\": \"{}\"}}{comma}",
                escape_json_str(obs.severity.label()),
                escape_json_str(&title),
                escape_json_str(&reason),
                escape_json_str(&obs.recommendation),
            );
        }
        let _ = writeln!(out, "  ],");

        let _ = writeln!(out, "  \"channels\": [");
        for (i, ch) in tree.channels.iter().enumerate() {
            let comma = if i + 1 < tree.channels.len() { "," } else { "" };
            let ch_conf = confidence_for_channel(&self.snapshot.quality, ch.band, ch.channel);
            let _ = writeln!(
                out,
                "    {{\"channel\": {}, \"band\": \"{}\", \"utilization_pct\": {:.2}, \"physical_aps\": {}, \"frames\": {}, \"retry_pct\": {:.2}, \"confidence\": \"{}\"}}{comma}",
                ch.channel,
                escape_json_str(ch.band.label()),
                ch.utilization_pct,
                ch.physical_aps.len(),
                ch.counters.packet_count,
                ch.counters.retry_pct(),
                escape_json_str(ch_conf.label),
            );
        }
        let _ = writeln!(out, "  ],");

        let _ = writeln!(
            out,
            "  \"unexplained_occupancy\": {},\n  \"prescriptions\": {},",
            unexplained.to_json_array(),
            prescriptions.to_json_array(),
        );

        let _ = writeln!(out, "  \"bssids\": [");
        for (i, b) in bssids.iter().enumerate() {
            let comma = if i + 1 < bssids.len() { "," } else { "" };
            let bssid_s = format_mac_opt(b.meta.bssid, pseudo.as_ref());
            let _ = writeln!(
                out,
                "    {{\"bssid\": \"{}\", \"ssid\": \"{}\", \"channel\": {}, \"width_mhz\": {}, \"security\": \"{}\", \"phy\": \"{}\", \"airtime_pct\": {:.2}, \"retry_pct\": {:.2}, \"warnings\": {}}}{comma}",
                escape_json_str(&bssid_s),
                escape_json_str(&b.meta.ssid),
                b.meta.channel,
                b.meta.channel_width_mhz,
                escape_json_str(b.meta.security.label()),
                escape_json_str(b.meta.max_phy.short_label()),
                b.airtime_pct_of_channel,
                b.counters.retry_pct(),
                b.warning_count,
            );
        }
        let _ = writeln!(out, "  ],");

        let _ = writeln!(out, "  \"vendor_ie_anomalies\": [");
        for (i, (bssid, vendor_label, summary)) in vendor_anomalies.iter().enumerate() {
            let comma = if i + 1 < vendor_anomalies.len() {
                ","
            } else {
                ""
            };
            let _ = writeln!(
                out,
                "    {{\"bssid\": \"{}\", \"vendor\": \"{}\", \"summary\": \"{}\"}}{comma}",
                escape_json_str(bssid),
                escape_json_str(vendor_label),
                escape_json_str(summary),
            );
        }
        let _ = writeln!(out, "  ],");

        let _ = writeln!(out, "  \"station_ie_clusters\": [");
        for (i, cl) in clusters.iter().enumerate() {
            let comma = if i + 1 < clusters.len() { "," } else { "" };
            let macs: Vec<String> = cl
                .macs
                .iter()
                .map(|m| format_mac_opt(*m, pseudo.as_ref()))
                .collect();
            let _ = writeln!(
                out,
                "    {{\"fingerprint\": \"{}\", \"mac_count\": {}, \"randomized_count\": {}, \"macs\": \"{}\", \"probed_ssids\": \"{}\"}}{comma}",
                escape_json_str(&cl.fingerprint),
                cl.macs.len(),
                cl.randomized_count,
                escape_json_str(&macs.join(", ")),
                escape_json_str(&cl.shared_probed_ssids.join(", ")),
            );
        }
        let _ = write!(out, "  ]\n}}\n");
        out
    }

    /// Generates an RFC 4180 CSV table summarizing Channels, BSSIDs, Observations, 0xDD Anomalies, and Quality.
    pub fn build_audit_report_csv(&self) -> String {
        self.build_audit_report_csv_with_opts(&ReportExportOptions::default())
    }

    pub fn build_audit_report_csv_with_opts(&self, opts: &ReportExportOptions) -> String {
        let pseudo = build_pseudonymizer(opts);
        let tree = &self.snapshot.tree;
        let clusters = self.matching_fingerprint_clusters();
        let trace_conf = confidence_for_trace(&self.snapshot.quality);
        let q = &self.snapshot.quality;
        let unexplained = compute_unexplained_occupancy(
            &self.snapshot,
            &self.analyzer.store,
            self.time_range_start_us,
            self.time_range_end_us,
            &self.analyzer.dwell_segments,
        );

        let mut csv = if opts.include_csv_comments {
            self.build_provenance(opts).to_csv_comment_header()
        } else {
            String::new()
        };
        csv.push_str(
            "record_type,id_or_bssid,name_or_ssid,channel,band_or_width,security_or_severity,utilization_or_airtime_pct,retry_pct,notes\n",
        );

        let _ = writeln!(
            csv,
            "QUALITY,TRACE,MeasurementQuality,,{},{},{:.2},{:.2},{}",
            escape_csv_cell(q.coverage_source.label()),
            escape_csv_cell(trace_conf.label),
            q.coverage_pct,
            q.est_loss_pct,
            escape_csv_cell(&format!("rate_estimated_pct={:.2}", q.rate_estimated_pct)),
        );

        for ch in &tree.channels {
            let _ = writeln!(
                csv,
                "CHANNEL,{},{},{},{},APs:{},{:.2},{:.2},frames:{}",
                escape_csv_cell(&format!("CH{}", ch.channel)),
                escape_csv_cell(&format!("CH {} ({})", ch.channel, ch.band.label())),
                ch.channel,
                escape_csv_cell(ch.band.label()),
                ch.physical_aps.len(),
                ch.utilization_pct,
                ch.counters.retry_pct(),
                ch.counters.packet_count,
            );
        }
        for c in &unexplained.channels {
            let _ = writeln!(
                csv,
                "UNEXPLAINED,{},{},{},{},{},{:.2},{:.2},{}",
                escape_csv_cell(&format!("CH{}", c.channel)),
                escape_csv_cell(&format!("QBSS_median={:.1}%", c.qbss_median_util_pct)),
                c.channel,
                escape_csv_cell(c.band.label()),
                escape_csv_cell(c.confidence.label()),
                c.unexplained_pct,
                c.est_loss_pct,
                escape_csv_cell(c.diagnostic_note),
            );
        }
        for b in tree.all_bssids() {
            let bssid_s = format_mac_opt(b.meta.bssid, pseudo.as_ref());
            let _ = writeln!(
                csv,
                "BSSID,{},{},{},{}MHz,{},{:.2},{:.2},warnings:{}",
                escape_csv_cell(&bssid_s),
                escape_csv_cell(&b.meta.ssid),
                b.meta.channel,
                b.meta.channel_width_mhz,
                escape_csv_cell(b.meta.security.label()),
                b.airtime_pct_of_channel,
                b.counters.retry_pct(),
                b.warning_count,
            );
        }
        for obs in &self.snapshot.observations {
            let title = anonymize_macs_in_text(&obs.title, pseudo.as_ref());
            let reason = anonymize_macs_in_text(&obs.reason, pseudo.as_ref());
            let _ = writeln!(
                csv,
                "OBSERVATION,,{},,,{},,,{}",
                escape_csv_cell(&title),
                escape_csv_cell(obs.severity.label()),
                escape_csv_cell(&format!("{reason} Next: {}", obs.recommendation)),
            );
        }
        for (bssid, vendor_label, summary) in
            self.vendor_ie_anomaly_rows_with_pseudo(pseudo.as_ref())
        {
            let _ = writeln!(
                csv,
                "VENDOR_IE_0XDD,{},{},,,,,,{}",
                escape_csv_cell(&bssid),
                escape_csv_cell(&vendor_label),
                escape_csv_cell(&summary),
            );
        }
        for cl in &clusters {
            let macs: Vec<String> = cl
                .macs
                .iter()
                .map(|m| format_mac_opt(*m, pseudo.as_ref()))
                .collect();
            let _ = writeln!(
                csv,
                "STATION_IE_CLUSTER,{},{},,,,,{},{}",
                escape_csv_cell(&cl.fingerprint),
                escape_csv_cell(&cl.shared_probed_ssids.join("; ")),
                cl.macs.len(),
                escape_csv_cell(&macs.join("; ")),
            );
        }
        csv
    }

    pub fn export_audit_report(&mut self) {
        if self.snapshot.tree.total_packets == 0 {
            self.status_notice =
                Some("Load or capture a trace before exporting an audit report.".into());
            return;
        }
        if let Some(path) = rfd::FileDialog::new()
            .set_file_name("radair_rf_audit.html")
            .add_filter("HTML Audit Report", &["html"])
            .add_filter("Markdown Audit Report", &["md"])
            .add_filter("JSON Telemetry Report", &["json"])
            .add_filter("CSV Audit Table", &["csv"])
            .save_file()
        {
            let ext = path
                .extension()
                .map(|e| e.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            let content = match ext.as_str() {
                "md" => self.build_audit_report_markdown(),
                "json" => self.build_audit_report_json(),
                "csv" => self.build_audit_report_csv(),
                _ => self.build_audit_report_html(),
            };
            match std::fs::write(&path, content) {
                Ok(()) => {
                    self.status_notice =
                        Some(format!("Audit report exported -> {}", path.display()));
                }
                Err(e) => {
                    self.status_notice = Some(format!("Failed to write audit report: {e}"));
                }
            }
        }
    }

    pub fn export_diff_markdown(&mut self) {
        let Some(ref report) = self.diff_report else {
            self.status_notice =
                Some("Run a Before/After comparison before exporting a diff.".into());
            return;
        };
        if let Some(path) = rfd::FileDialog::new()
            .set_file_name("radair_rf_diff.md")
            .add_filter("Markdown Diff Report", &["md"])
            .save_file()
        {
            let after_label = self.diff_target_label.as_deref().unwrap_or("After Trace");
            let content = report.to_markdown(&self.source_label, after_label);
            match std::fs::write(&path, content) {
                Ok(()) => {
                    self.status_notice =
                        Some(format!("Diff report exported -> {}", path.display()));
                }
                Err(e) => {
                    self.status_notice = Some(format!("Failed to write diff report: {e}"));
                }
            }
        }
    }
}

pub(crate) fn escape_json_str(s: &str) -> String {
    wifi_core::escape_json_string(s)
}

pub(crate) fn escape_csv_cell(s: &str) -> String {
    wifi_core::escape_csv_cell(s)
}

pub(crate) fn escape_md_cell(s: &str) -> String {
    sanitize_md_inline(s).replace('|', "\\|")
}

fn md_code_span(s: &str) -> String {
    let cleaned = s.replace("\r\n", " ").replace(['\r', '\n'], " ");
    let mut max_run = 0usize;
    let mut cur_run = 0usize;
    for ch in cleaned.chars() {
        if ch == '`' {
            cur_run += 1;
            max_run = max_run.max(cur_run);
        } else {
            cur_run = 0;
        }
    }
    let fence = "`".repeat(max_run + 1);
    if cleaned.starts_with('`') || cleaned.ends_with('`') {
        format!("{fence} {cleaned} {fence}")
    } else {
        format!("{fence}{cleaned}{fence}")
    }
}

fn sanitize_md_inline(s: &str) -> String {
    let normalized = s.replace("\r\n", " ");
    let mut out = String::with_capacity(normalized.len());
    for ch in normalized.chars() {
        match ch {
            '\r' | '\n' => out.push(' '),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\\' | '[' | ']' | '`' => {
                out.push('\\');
                out.push(ch);
            }
            other => out.push(other),
        }
    }
    out
}
