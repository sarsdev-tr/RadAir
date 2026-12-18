// SPDX-License-Identifier: GPL-3.0-or-later
//! Coordinated multi-adapter concurrent capture + TSF-aligned deduplicating `.pcapng` merger.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use wifi_core::merge::{MergeReport, MergeSourceSpec, merge_pcapng_files};

use crate::{ActionableCaptureError, LiveChannelPlan, offline};

struct CancelOnPanic<'a> {
    flag: &'a AtomicBool,
    disarmed: bool,
}

impl Drop for CancelOnPanic<'_> {
    fn drop(&mut self) {
        if !self.disarmed {
            self.flag.store(true, Ordering::Relaxed);
        }
    }
}

fn create_exclusive_temp_dir() -> Result<PathBuf, ActionableCaptureError> {
    let base = std::env::temp_dir();
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    for attempt in 0u64..16 {
        let candidate = base.join(format!(
            "radair_multi_{}_{}_{}",
            std::process::id(),
            nonce,
            attempt
        ));
        #[cfg(unix)]
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(not(unix))]
        let builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(ActionableCaptureError {
                    what_happened: "Failed creating temporary multi-adapter capture directory."
                        .into(),
                    why_it_happened: e.to_string(),
                    what_to_do_next: "Verify temporary directory permissions and free disk space."
                        .into(),
                    can_fallback_to_offline: false,
                    requires_elevation: false,
                });
            }
        }
    }
    Err(ActionableCaptureError {
        what_happened: "Could not allocate unique temporary directory for multi-adapter capture."
            .into(),
        why_it_happened: "All candidate directory names already exist.".into(),
        what_to_do_next: "Clean up stale 'radair_multi_*' directories in temp storage.".into(),
        can_fallback_to_offline: false,
        requires_elevation: false,
    })
}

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

    let mut interfaces = std::collections::BTreeSet::new();
    for spec in specs {
        let name = if cfg!(windows) {
            spec.iface.to_ascii_lowercase()
        } else {
            spec.iface.clone()
        };
        if !interfaces.insert(name) {
            return Err(ActionableCaptureError {
                what_happened: format!("Repeated capture interface: {}", spec.iface),
                why_it_happened: "Each adapter can run only one channel plan.".into(),
                what_to_do_next: "Pass each interface once.".into(),
                can_fallback_to_offline: false,
                requires_elevation: false,
            });
        }
    }
    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    crate::live::reset_signal_stop();
    let tmp_guard = TempDirGuard(create_exclusive_temp_dir()?);
    let tmp_dir = &tmp_guard.0;
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let mut coord_bomb = CancelOnPanic {
        flag: &cancel_flag,
        disarmed: false,
    };
    let sig_guard = crate::live::install_signal_stop_watcher(&cancel_flag);

    let mut handles = Vec::with_capacity(specs.len());
    let mut temp_paths: Vec<(PathBuf, String)> = Vec::with_capacity(specs.len());
    for (idx, spec) in specs.iter().enumerate() {
        let tmp_pcap = tmp_dir.join(format!("adapter_{idx}.pcapng"));
        temp_paths.push((tmp_pcap.clone(), spec.iface.clone()));
        let iface = spec.iface.clone();
        let plan = spec.plan;
        let thread_cancel = Arc::clone(&cancel_flag);
        let h = std::thread::Builder::new()
            .name(format!("radair-cap-{idx}"))
            .spawn(move || {
                let mut bomb = CancelOnPanic {
                    flag: &thread_cancel,
                    disarmed: false,
                };
                let res = offline::run_headless_capture_to_file_internal(
                    &iface,
                    plan,
                    duration,
                    &tmp_pcap,
                    true,
                    &thread_cancel,
                );
                if res.is_err() {
                    thread_cancel.store(true, Ordering::Relaxed);
                }
                bomb.disarmed = true;
                res
            })
            .map_err(|e| ActionableCaptureError {
                what_happened: "Failed spawning multi-adapter capture worker.".into(),
                why_it_happened: e.to_string(),
                what_to_do_next: "Reduce adapter count or check OS thread limits.".into(),
                can_fallback_to_offline: false,
                requires_elevation: false,
            })?;
        handles.push(h);
    }

    let mut first_err: Option<ActionableCaptureError> = None;
    for h in handles {
        match h.join() {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                cancel_flag.store(true, Ordering::Relaxed);
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
            Err(_) => {
                cancel_flag.store(true, Ordering::Relaxed);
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
    cancel_flag.store(true, Ordering::Relaxed);
    coord_bomb.disarmed = true;
    if let Some(sig) = sig_guard {
        let _ = sig.join();
    }

    if let Some(err) = first_err {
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
    merge_res.and_then(|report| {
        let mut combined_dwells = Vec::new();
        for (p, _) in &temp_paths {
            let sidecar = offline::dwell_sidecar_path(p);
            if let Ok(segs) = offline::read_dwell_csv(&sidecar) {
                combined_dwells.extend(segs);
            }
        }
        if !combined_dwells.is_empty() {
            combined_dwells.sort_by_key(|s| (s.start_ts_us, s.channel));
            let mut inputs: Vec<_> = merge_sources.iter().map(|s| s.path.as_path()).collect();
            inputs.push(out_path);
            offline::write_dwell_csv_with_inputs(
                &offline::dwell_sidecar_path(out_path),
                &combined_dwells,
                &inputs,
            )?;
        }
        Ok(report)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multi_adapter_specs_and_rejects_malformed() {
        let s = MultiAdapterSpec::parse("wlan1:5g").expect("valid");
        let duplicate = MultiAdapterSpec::parse("wlan1:ch6").unwrap();
        let err = run_multi_local_capture(
            &[duplicate, s.clone()],
            Duration::ZERO,
            Path::new("unused"),
            0,
        )
        .unwrap_err();
        assert!(err.what_happened.contains("Repeated capture interface"));
        assert_eq!(s.iface, "wlan1");
        assert_eq!(s.plan, LiveChannelPlan::Hopper5Ghz);
        assert!(MultiAdapterSpec::parse("wlan1").is_err());
        assert!(MultiAdapterSpec::parse(":ch6").is_err());
    }
}
