// SPDX-License-Identifier: GPL-3.0-or-later
//! Single-source-of-truth measurement confidence indicators based on dwell coverage,
//! estimated sequence-gap packet loss, and fallback-rate fraction.

use serde::{Deserialize, Serialize};

use crate::loss::MeasurementQualitySummary;
use crate::model::Band;

/// Minimum dwell/bucket coverage (%) for High confidence metrics.
pub const HIGH_CONF_MIN_COVERAGE_PCT: f32 = 80.0;
/// Maximum estimated sequence-gap packet loss (%) for High confidence metrics.
pub const HIGH_CONF_MAX_LOSS_PCT: f32 = 5.0;
/// Maximum missing-rate (fallback estimate) percentage for High confidence metrics.
pub const HIGH_CONF_MAX_RATE_EST_PCT: f32 = 5.0;
/// Minimum observed frames for High confidence metrics.
pub const HIGH_CONF_MIN_FRAMES: u64 = 50;

/// Minimum dwell/bucket coverage (%) for Medium confidence metrics.
pub const MED_CONF_MIN_COVERAGE_PCT: f32 = 35.0;
/// Maximum estimated sequence-gap packet loss (%) for Medium confidence metrics.
pub const MED_CONF_MAX_LOSS_PCT: f32 = 20.0;
/// Maximum missing-rate (fallback estimate) percentage for Medium confidence metrics.
pub const MED_CONF_MAX_RATE_EST_PCT: f32 = 20.0;
/// Minimum observed frames for Medium confidence metrics.
pub const MED_CONF_MIN_FRAMES: u64 = 10;

/// Standardized measurement trust classification displayed across GUI badges and CLI exports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ConfidenceLevel {
    Low,
    Medium,
    High,
}

impl ConfidenceLevel {
    pub fn label(self) -> &'static str {
        match self {
            Self::High => "High",
            Self::Medium => "Medium",
            Self::Low => "Low",
        }
    }

    pub fn tag(self) -> &'static str {
        match self {
            Self::High => "[CONF: HIGH]",
            Self::Medium => "[CONF: MED]",
            Self::Low => "[CONF: LOW]",
        }
    }

    pub fn from_slug(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "high" => Self::High,
            "medium" | "med" => Self::Medium,
            _ => Self::Low,
        }
    }
}

/// Evaluated confidence badge alongside underlying quality metrics and tooltip text.
#[derive(Debug, Clone, PartialEq)]
pub struct ConfidenceBadgeInfo {
    pub level: ConfidenceLevel,
    pub label: &'static str,
    pub coverage_pct: f32,
    pub est_loss_pct: f32,
    pub rate_estimated_pct: f32,
    pub observed_frames: u64,
    pub detail_tooltip: String,
}

/// Evaluates [`ConfidenceLevel`] and tooltip summary from coverage, loss, and rate-fallback inputs.
pub fn evaluate_confidence(
    coverage_pct: f32,
    est_loss_pct: f32,
    rate_estimated_pct: f32,
    observed_frames: u64,
) -> ConfidenceBadgeInfo {
    let level = if observed_frames >= HIGH_CONF_MIN_FRAMES
        && coverage_pct >= HIGH_CONF_MIN_COVERAGE_PCT
        && est_loss_pct <= HIGH_CONF_MAX_LOSS_PCT
        && rate_estimated_pct <= HIGH_CONF_MAX_RATE_EST_PCT
    {
        ConfidenceLevel::High
    } else if observed_frames >= MED_CONF_MIN_FRAMES
        && coverage_pct >= MED_CONF_MIN_COVERAGE_PCT
        && est_loss_pct <= MED_CONF_MAX_LOSS_PCT
        && rate_estimated_pct <= MED_CONF_MAX_RATE_EST_PCT
    {
        ConfidenceLevel::Medium
    } else {
        ConfidenceLevel::Low
    };
    let label = level.label();
    let detail_tooltip = format!(
        "Measurement Confidence: {label} (Coverage: {coverage_pct:.1}%, Est. Seq Loss: {est_loss_pct:.1}%, Rate-Missing: {rate_estimated_pct:.1}%, Frames: {observed_frames})"
    );
    ConfidenceBadgeInfo {
        level,
        label,
        coverage_pct,
        est_loss_pct,
        rate_estimated_pct,
        observed_frames,
        detail_tooltip,
    }
}

/// Trace-wide confidence badge summary.
pub fn confidence_for_trace(quality: &MeasurementQualitySummary) -> ConfidenceBadgeInfo {
    evaluate_confidence(
        quality.coverage_pct,
        quality.est_loss_pct,
        quality.rate_estimated_pct,
        quality.total_valid_frames,
    )
}

/// Per-channel confidence badge summary.
pub fn confidence_for_channel(
    quality: &MeasurementQualitySummary,
    band: Band,
    channel: u8,
) -> ConfidenceBadgeInfo {
    if let Some(ch) = quality.channel_quality(band, channel) {
        evaluate_confidence(
            ch.coverage_pct,
            ch.est_loss_pct,
            ch.rate_estimated_pct,
            ch.total_frames,
        )
    } else {
        evaluate_confidence(
            quality.coverage_pct,
            quality.est_loss_pct,
            quality.rate_estimated_pct,
            0,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_confidence_thresholds_consistently() {
        assert_eq!(
            evaluate_confidence(95.0, 1.0, 0.5, 200).level,
            ConfidenceLevel::High
        );
        assert_eq!(
            evaluate_confidence(50.0, 2.0, 0.0, 200).level,
            ConfidenceLevel::Medium
        );
        assert_eq!(
            evaluate_confidence(15.0, 1.0, 0.0, 200).level,
            ConfidenceLevel::Low
        );
        assert_eq!(
            evaluate_confidence(95.0, 25.0, 0.0, 200).level,
            ConfidenceLevel::Low
        );
    }

    #[test]
    fn verifies_exact_boundary_thresholds_and_slug_parsing() {
        // Exact High boundary (80% cov, 5% loss, 5% rate-est, 50 frames)
        assert_eq!(
            evaluate_confidence(80.0, 5.0, 5.0, 50).level,
            ConfidenceLevel::High
        );
        // Dropping any one metric just past High boundary drops to Medium
        assert_eq!(
            evaluate_confidence(79.9, 5.0, 5.0, 50).level,
            ConfidenceLevel::Medium
        );
        assert_eq!(
            evaluate_confidence(80.0, 5.1, 5.0, 50).level,
            ConfidenceLevel::Medium
        );
        assert_eq!(
            evaluate_confidence(80.0, 5.0, 5.1, 50).level,
            ConfidenceLevel::Medium
        );
        assert_eq!(
            evaluate_confidence(80.0, 5.0, 5.0, 49).level,
            ConfidenceLevel::Medium
        );

        // Exact Medium boundary (35% cov, 20% loss, 20% rate-est, 10 frames)
        assert_eq!(
            evaluate_confidence(35.0, 20.0, 20.0, 10).level,
            ConfidenceLevel::Medium
        );
        assert_eq!(
            evaluate_confidence(34.9, 20.0, 20.0, 10).level,
            ConfidenceLevel::Low
        );
        assert_eq!(
            evaluate_confidence(35.0, 20.0, 20.0, 9).level,
            ConfidenceLevel::Low
        );

        assert_eq!(ConfidenceLevel::from_slug("HIGH"), ConfidenceLevel::High);
        assert_eq!(ConfidenceLevel::from_slug("med"), ConfidenceLevel::Medium);
        assert_eq!(ConfidenceLevel::from_slug("unknown"), ConfidenceLevel::Low);
        assert_eq!(ConfidenceLevel::High.tag(), "[CONF: HIGH]");
    }
}
