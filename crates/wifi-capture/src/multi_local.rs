// SPDX-License-Identifier: GPL-3.0-or-later
//! Coordinated multi-adapter concurrent capture + TSF-aligned deduplicating `.pcapng` merger.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use wifi_core::merge::{MergeReport, MergeSourceSpec, merge_pcapng_files};

use crate::{ActionableCaptureError, LiveChannelPlan, offline};

/// Single wireless adapter capture assignment for multi-adapter simultaneous capture.
#[derive(Debug, Clone)]
pub struct MultiAdapterSpec {
    pub iface: String,
    pub plan: LiveChannelPlan,
}

impl MultiAdapterSpec {
    /// Parses `"IFACE:PLAN"` (e.g. `"wlan1:ch6"`, `"wlan2:5g"`, `"wlan3:36/80"`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        let Some((iface, plan_raw)) = raw.split_once(':') else {
            return Err(format!(
                "Invalid --spec '{raw}'. Expected IFACE:PLAN (e.g. wlan1:ch6 or wlan2:5g)."
            ));
        };
        let iface = iface.trim();
        let plan_raw = plan_raw.trim();
        if iface.is_empty() || plan_raw.is_empty() {
            return Err(format!("Empty interface or plan in --spec '{raw}'."));
        }
        Ok(Self {
            iface: iface.to_owned(),
            plan: LiveChannelPlan::parse_user_arg(plan_raw)?,
        })
    }
}

/// Captures from multiple wireless interfaces concurrently for `duration`, then merges their
/// traces into a single multi-IDB `.pcapng` at `out_path` using TSF alignment and deduplication.
pub fn run_multi_local_capture(
    specs: &[MultiAdapterSpec],
    duration: Duration,
    out_path: &Path,
    dedup_window_us: u64,
) -> Result<MergeReport, ActionableCaptureError> {
    if specs.is_empty() {
        return Err(ActionableCaptureError {
            what_happened: "No adapter specs provided for multi-adapter capture.".into(),
            why_it_happened: "At least one --spec IFACE:PLAN is required.".into(),
            what_to_do_next: "Pass e.g. --spec wlan1:ch6 --spec wlan2:ch36.".into(),
            can_fallback_to_offline: false,
            requires_elevation: false,
        });
    }

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_dir =
        std::env::temp_dir().join(format!("radair_multi_{}_{}", std::process::id(), nonce));
    let _ = std::fs::create_dir_all(&tmp_dir);

    let mut handles = Vec::with_capacity(specs.len());
    let mut temp_paths: Vec<(PathBuf, String)> = Vec::with_capacity(specs.len());
    for (idx, spec) in specs.iter().enumerate() {
        let tmp_pcap = tmp_dir.join(format!("adapter_{idx}.pcapng"));
        temp_paths.push((tmp_pcap.clone(), spec.iface.clone()));
        let iface = spec.iface.clone();
        let plan = spec.plan;
        handles.push(std::thread::spawn(move || {
            offline::run_headless_capture_to_file(&iface, plan, duration, &tmp_pcap)
        }));
    }

    let mut first_err: Option<ActionableCaptureError> = None;
    for h in handles {
        match h.join() {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
            Err(_) => {
                if first_err.is_none() {
                    first_err = Some(ActionableCaptureError {
                        what_happened: "Multi-adapter worker thread terminated unexpectedly."
                            .into(),
                        why_it_happened: "Internal capture worker failure.".into(),
                        what_to_do_next: "Verify interface monitor-mode status and retry.".into(),
                        can_fallback_to_offline: false,
                        requires_elevation: true,
                    });
                }
            }
        }
    }

    if let Some(err) = first_err {
        let _ = std::fs::remove_dir_all(&tmp_dir);
        return Err(err);
    }

    let merge_sources: Vec<MergeSourceSpec> = temp_paths
        .iter()
        .map(|(path, name)| MergeSourceSpec {
            path: path.clone(),
            adapter_name: name.clone(),
        })
        .collect();

    let merge_res = merge_pcapng_files(&merge_sources, out_path, dedup_window_us).map_err(|e| {
        ActionableCaptureError {
            what_happened: "Failed merging multi-adapter capture traces.".into(),
            why_it_happened: e,
            what_to_do_next: "Verify temporary disk space and output permissions.".into(),
            can_fallback_to_offline: true,
            requires_elevation: false,
        }
    });

    // Combine any generated dwell logs cleanly before removing temporary files.
    if merge_res.is_ok() {
        let mut combined_dwells = Vec::new();
        for (p, _) in &temp_paths {
            let sidecar = offline::dwell_sidecar_path(p);
            if let Ok(segs) = offline::read_dwell_csv(&sidecar) {
                combined_dwells.extend(segs);
            }
        }
        if !combined_dwells.is_empty() {
            combined_dwells.sort_by_key(|s| (s.start_ts_us, s.channel));
            let _ =
                offline::write_dwell_csv(&offline::dwell_sidecar_path(out_path), &combined_dwells);
        }
    }

    let _ = std::fs::remove_dir_all(&tmp_dir);
    merge_res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multi_adapter_specs_and_rejects_malformed() {
        let s = MultiAdapterSpec::parse("wlan1:5g").expect("valid");
        assert_eq!(s.iface, "wlan1");
        assert_eq!(s.plan, LiveChannelPlan::Hopper5Ghz);
        assert!(MultiAdapterSpec::parse("wlan1").is_err());
        assert!(MultiAdapterSpec::parse(":ch6").is_err());
    }
}
