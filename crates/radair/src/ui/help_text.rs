// SPDX-License-Identifier: GPL-3.0-or-later
//! Centralized English explanatory copy and view guidance ("Explain" mode, localization-ready).

/// Semantic metric and view identifiers for inline "Explain" tooltips and banners.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MetricHelpKey {
    ChannelUtilization,
    MgmtOverhead,
    RetryRate,
    MeasurementConfidence,
    SequenceLoss,
    DwellCoverage,
    UnexplainedOccupancy,
    WhatIfSavings,
    VendorIeMutation,
    VendorIeEntropy,
    ViewTreemap,
    ViewNetworks,
    ViewSpectrum,
    ViewVendorIe,
    ViewPackets,
    InspectorDrawer,
}

/// Returns concise engineering explanation text for a telemetry metric or alert concept.
pub fn help_text(key: MetricHelpKey) -> &'static str {
    match key {
        MetricHelpKey::ChannelUtilization => {
            "Estimated share of listened channel time consumed by captured 802.11 frames (PHY preamble + payload airtime). Compare with AP QBSS Load to check missed frames or non-802.11 energy."
        }
        MetricHelpKey::MgmtOverhead => {
            "Share of total airtime consumed by 802.11 Management frames (Beacons, Probes, Auth/Assoc, Action). High SSID counts or low basic rates inflate this baseline overhead."
        }
        MetricHelpKey::RetryRate => {
            "Percentage of frames with the 802.11 MAC Retry flag set. Values above 15-25% often indicate weak SNR, hidden-node collisions, co-channel contention, or receiver deafness."
        }
        MetricHelpKey::MeasurementConfidence => {
            "Trust classification (High/Medium/Low) combining dwell/bucket coverage %, sequence-gap estimated packet loss %, missing-rate fallback %, and frame count."
        }
        MetricHelpKey::SequenceLoss => {
            "Missing 802.11 sequence numbers estimated within contiguous channel dwell intervals (modulo 4096, excluding MAC retries and gaps above 64)."
        }
        MetricHelpKey::DwellCoverage => {
            "Fraction of capture wall time actively spent listening on the channel, sourced from the .dwell.csv hopper log when available or 1s bucket inference otherwise."
        }
        MetricHelpKey::UnexplainedOccupancy => {
            "Positive gap between AP-reported QBSS Channel Utilization (IE 11 median) and computed 802.11 PHY airtime. May stem from non-802.11 RF energy, missed capture frames, or hidden co-channel nodes; verify with a spectrum analyzer before calling it interference."
        }
        MetricHelpKey::WhatIfSavings => {
            "Modeled airtime reduction from disabling 1-11 Mbps 802.11b rates, capping retries, or extending beacon intervals. Bracket shows p5-p95 bootstrap interval accounting for coverage and loss uncertainty."
        }
        MetricHelpKey::VendorIeMutation => {
            "Tracks payload bytes inside 0xDD Vendor Information Elements that change across beacons from the same (BSSID, OUI, Type) stream (e.g. roaming load counters or vendor telemetry)."
        }
        MetricHelpKey::VendorIeEntropy => {
            "Shannon entropy (0.0-8.0 bits/byte) of 0xDD Vendor IE bytes. Elevated entropy (>6.5 b/B) can indicate encrypted payloads, compressed blobs, or random nonces."
        }
        MetricHelpKey::ViewTreemap => {
            "Explain Mode - Airtime Treemap: Each tile area is proportional to microseconds occupied on the RF medium (not packet count), exposing slow legacy rates and chatty radios."
        }
        MetricHelpKey::ViewNetworks => {
            "Explain Mode - Networks: BSSIDs sharing their first 10 hex nibbles on a band are grouped under one physical AP radio; Station Forensics groups LAA probes via IE capability fingerprints."
        }
        MetricHelpKey::ViewSpectrum => {
            "Explain Mode - Spectrum & Unexplained: Plots nominal 802.11 spectral spans (2.4 GHz overlaps adjacent channels) alongside QBSS vs. computed airtime gaps."
        }
        MetricHelpKey::ViewVendorIe => {
            "Explain Mode - Vendor IE Detective: Decodes proprietary 0xDD elements, highlights byte-level mutations across beacons, and reports payload Shannon entropy."
        }
        MetricHelpKey::ViewPackets => {
            "Explain Mode - Packets: Inspects raw Radiotap PHY metadata, MAC headers, IE hex dumps, and computed per-frame airtime breakdown."
        }
        MetricHelpKey::InspectorDrawer => {
            "Explain Mode - Inspector: Context metrics for the selected entity including measurement confidence, dwell coverage, sequence-gap loss, and remediation hints."
        }
    }
}

/// Returns concise inline view guidance text for Explain Mode banners.
pub fn view_banner(key: MetricHelpKey) -> &'static str {
    help_text(key)
}
