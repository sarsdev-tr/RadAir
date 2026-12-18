// SPDX-License-Identifier: GPL-3.0-or-later
//! GUI-free unattended 802.11 sensor daemon, trend aggregator, live capture, multi-adapter merge,
//! and synthetic trace generator. Must NEVER depend on `eframe`, `egui`, or `rfd`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use wifi_capture::multi_local::{MultiAdapterSpec, run_multi_local_capture};
use wifi_capture::{LiveChannelPlan, offline};
use wifi_core::merge::{DEFAULT_MERGE_DEDUP_WINDOW_US, MergeSourceSpec, merge_pcapng_files};
use wifi_core::provenance::{ProvenanceMetadata, escape_csv_cell};
use wifi_core::synth_pcap::{
    generate_sample_pcapng_bytes, write_benchmark_pcapng, write_multi_phy_accuracy_pcapng,
    write_sample_pcapng, write_vendor_ie_fp_pair, write_what_if_validation_pair,
};
use wifi_core::{
    CaptureAnalyzer, FcsFilterMode, FilterQuery, MacAddr, ObservationPolicy, ObservationSeverity,
    RfPolicyProfile, confidence_for_channel, confidence_for_trace, escape_json_string,
    json_min::{JsonVal, finite_f32, finite_f64, parse_json},
};

/// Formats all capture/sensor/merge CLI usage lines for `--help` across `radair` and `radair-sensor`.
pub fn usage_lines(bin: &str) -> String {
    format!(
        "  {bin} capture --iface IFACE [--channel N[/WIDTH] | --hop all|2.4g|5g|6g] [--duration SECS] --out PATH\n\
         \x20 {bin} capture-multi --spec IFACE:PLAN [--spec IFACE2:PLAN2 ...] [--duration SECS] --out PATH [--dedup-window-us US] [--format md|json]\n\
         \x20 {bin} merge <IN1> <IN2> [...] --out PATH [--dedup-window-us US] [--format md|json]\n\
         \x20 {bin} bench-gen [--frames N --out PATH] [--sample-out PATH] [--multi-phy-out PATH] [--vendor-ie-pair STATIC MUTATING] [--whatif-pair BEFORE AFTER]\n\
         \x20 {bin} sensor --iface IFACE [--channel N[/WIDTH] | --hop all|2.4g|5g|6g] [--policy default|enterprise|campus|wids_strict] [--interval SECS] [--max-intervals N] [--max-days DAYS] --out DIR [--deterministic]\n\
         \x20 {bin} sensor --replay <TRACE|--sample> [--policy default|enterprise|campus|wids_strict] [--interval SECS] [--max-intervals N] [--max-days DAYS] --out DIR [--deterministic]\n\
         \x20 {bin} trend <DIR> [--period daily|weekly] [--format md|csv|json] [--out PATH] [--deterministic]\n"
    )
}

/// Returns per-subcommand `--help` text when `cmd` is handled by the sensor module.
pub fn subcommand_help(bin: &str, cmd: &str) -> Option<String> {
    let usage = match cmd {
        "capture" => format!(
            "USAGE:\n  {bin} capture --iface IFACE [--channel N[/WIDTH] | --hop all|2.4g|5g|6g] [--duration SECS] --out PATH\n"
        ),
        "capture-multi" => format!(
            "USAGE:\n  {bin} capture-multi --spec IFACE:PLAN [--spec IFACE2:PLAN2 ...] [--duration SECS] --out PATH [--dedup-window-us US] [--format md|json]\n"
        ),
        "merge" => format!(
            "USAGE:\n  {bin} merge <IN1> <IN2> [...] --out PATH [--dedup-window-us US] [--format md|json]\n"
        ),
        "bench-gen" => format!(
            "USAGE:\n  {bin} bench-gen [--frames N --out PATH] [--sample-out PATH] [--multi-phy-out PATH] [--vendor-ie-pair STATIC MUTATING] [--whatif-pair BEFORE AFTER]\n"
        ),
        "sensor" => format!(
            "USAGE:\n  {bin} sensor --iface IFACE [--channel N[/WIDTH] | --hop all|2.4g|5g|6g] [--policy default|enterprise|campus|wids_strict] [--interval SECS] [--max-intervals N] [--max-days DAYS] --out DIR [--deterministic]\n  {bin} sensor --replay <TRACE|--sample> [--policy default|enterprise|campus|wids_strict] [--interval SECS] [--max-intervals N] [--max-days DAYS] --out DIR [--deterministic]\n"
        ),
        "trend" => format!(
            "USAGE:\n  {bin} trend <DIR> [--period daily|weekly] [--format md|csv|json] [--out PATH] [--deterministic]\n"
        ),
        _ => return None,
    };
    Some(format!(
        "{usage}\nOPTIONS:\n  -h, --help      Print help information\n"
    ))
}

fn next_arg<'a>(args: &'a [String], i: &mut usize, err: &str) -> Result<&'a str, String> {
    *i += 1;
    args.get(*i)
        .map(String::as_str)
        .ok_or_else(|| err.to_owned())
}

fn parse_md_or_json(val: &str, cmd: &str) -> Result<bool, String> {
    match val.trim().to_ascii_lowercase().as_str() {
        "md" | "markdown" => Ok(false),
        "json" => Ok(true),
        other => Err(format!(
            "Unsupported --format '{other}' for '{cmd}'. Expected md or json."
        )),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SensorCliArgs {
    pub iface: String,
    pub plan: LiveChannelPlan,
    pub policy: RfPolicyProfile,
    pub interval_s: u64,
    pub max_intervals: Option<u64>,
    pub max_days: u64,
    pub out_dir: PathBuf,
    pub replay_trace: Option<String>,
    pub deterministic: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrendPeriod {
    Daily,
    Weekly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrendFormat {
    Markdown,
    Csv,
    Json,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrendCliArgs {
    pub dir: PathBuf,
    pub period: TrendPeriod,
    pub format: TrendFormat,
    pub out_path: Option<PathBuf>,
    pub deterministic: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureCliArgs {
    pub iface: String,
    pub plan: LiveChannelPlan,
    pub duration_s: u64,
    pub out_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureMultiCliArgs {
    pub specs: Vec<String>,
    pub duration_s: u64,
    pub out_path: PathBuf,
    pub dedup_window_us: u64,
    pub format_json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeCliArgs {
    pub inputs: Vec<String>,
    pub out_path: PathBuf,
    pub dedup_window_us: u64,
    pub format_json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BenchGenCliArgs {
    pub frames: usize,
    pub out_path: Option<PathBuf>,
    pub sample_out: Option<PathBuf>,
    pub multi_phy_out: Option<PathBuf>,
    pub vendor_ie_pair: Option<(PathBuf, PathBuf)>,
    pub whatif_pair: Option<(PathBuf, PathBuf)>,
}

/// Parses arguments following `radair sensor ...` or `radair-sensor sensor ...`.
pub fn parse_sensor_args(args: &[String]) -> Result<SensorCliArgs, String> {
    let mut iface: Option<String> = None;
    let mut plan = LiveChannelPlan::Hopper;
    let mut policy = RfPolicyProfile::Default;
    let mut interval_s = 60u64;
    let mut max_intervals: Option<u64> = None;
    let mut max_days = 30u64;
    let mut out_dir: Option<PathBuf> = None;
    let mut replay_trace: Option<String> = None;
    let mut deterministic = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--iface" | "-i" => {
                iface = Some(
                    next_arg(args, &mut i, "--iface requires a network interface")?.to_owned(),
                );
            }
            "--channel" | "-c" | "--hop" => {
                let val = next_arg(args, &mut i, "channel/hop option requires a value")?;
                plan = LiveChannelPlan::parse_user_arg(val)?;
            }
            "--policy" => {
                let val = next_arg(
                    args,
                    &mut i,
                    "--policy requires default, enterprise, campus, or wids_strict",
                )?;
                policy = RfPolicyProfile::try_from_slug(val)?;
            }
            "--interval" => {
                let val = next_arg(args, &mut i, "--interval requires seconds")?;
                interval_s = val
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid --interval '{val}'"))?
                    .max(1);
            }
            "--max-intervals" => {
                let val = next_arg(args, &mut i, "--max-intervals requires integer >= 1")?;
                let n = val
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid --max-intervals '{val}'"))?;
                if n == 0 {
                    return Err("--max-intervals must be >= 1".into());
                }
                max_intervals = Some(n);
            }
            "--max-days" => {
                let val = next_arg(
                    args,
                    &mut i,
                    "--max-days requires integer >= 0 (0 disables pruning)",
                )?;
                max_days = val
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid --max-days '{val}'"))?;
            }
            "--out" | "-o" => {
                out_dir = Some(PathBuf::from(next_arg(
                    args,
                    &mut i,
                    "--out requires output directory path",
                )?));
            }
            "--replay" => {
                replay_trace = Some(
                    next_arg(args, &mut i, "--replay requires a trace path or '--sample'")?
                        .to_owned(),
                );
            }
            "--deterministic" => deterministic = true,
            other => return Err(format!("Unknown option for 'sensor': {other}")),
        }
        i += 1;
    }

    let iface = if let Some(iface) = iface {
        iface
    } else if replay_trace.is_some() {
        "replay".to_owned()
    } else {
        return Err("Missing --iface (or --replay) for 'sensor'.".into());
    };
    let out_dir = out_dir.ok_or("Missing --out DIR for 'sensor'.")?;
    Ok(SensorCliArgs {
        iface,
        plan,
        policy,
        interval_s,
        max_intervals,
        max_days,
        out_dir,
        replay_trace,
        deterministic,
    })
}

fn days_since_unix_epoch(year: i64, month: u32, day: u32) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if month > 2 { month - 3 } else { month + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

fn parse_sensor_jsonl_ymd(file_name: &str) -> Option<(i64, u32, u32)> {
    let rest = file_name
        .strip_prefix("radair_sensor_")?
        .strip_suffix(".jsonl")?;
    let mut parts = rest.split('-');
    let y: i64 = parts.next()?.parse().ok()?;
    let m: u32 = parts.next()?.parse().ok()?;
    let d: u32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    Some((y, m, d))
}

pub(crate) fn prune_old_sensor_logs(
    out_dir: &Path,
    ref_unix_s: u64,
    max_days: u64,
    inputs: &[&Path],
) {
    if max_days == 0 {
        return;
    }
    let ref_days = (ref_unix_s / 86_400) as i64;
    let cutoff_days = ref_days.saturating_sub(max_days.min(i64::MAX as u64) as i64);
    let Ok(entries) = std::fs::read_dir(out_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if let Some((y, m, d)) = parse_sensor_jsonl_ymd(name)
            && days_since_unix_epoch(y, m, d) < cutoff_days
            && wifi_core::output::check_output_inputs(&path, inputs).is_ok()
        {
            let _ = std::fs::remove_file(&path);
        }
    }
}

/// Converts UNIX epoch seconds to UTC `(year, month, day)` using Howard Hinnant's civil algorithm.
pub fn unix_to_utc_ymd(unix_s: u64) -> (i64, u32, u32) {
    let z = (unix_s / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

fn day_of_week_mon0(unix_s: u64) -> u32 {
    // 1970-01-01 was Thursday (index 3 when Mon=0..Sun=6).
    ((unix_s / 86_400 + 3) % 7) as u32
}

/// Computes ISO week label `"YYYY-Www"` for a UNIX epoch second timestamp.
pub fn unix_to_iso_week(unix_s: u64) -> String {
    let day = unix_s / 86_400;
    let dow = day_of_week_mon0(unix_s);
    // Thursday of current ISO week determines ISO week year cleanly.
    let thursday_day = day.saturating_add(3).saturating_sub(u64::from(dow));
    let (iso_year, _, _) = unix_to_utc_ymd(thursday_day.saturating_mul(86_400));
    // Jan 4 is always in ISO week 1.
    let mut dec_day = thursday_day;
    let mut week = 1u32;
    while dec_day > 0 {
        let prev = dec_day.saturating_sub(7);
        let (prev_year, _, _) = unix_to_utc_ymd(prev.saturating_mul(86_400));
        if prev_year != iso_year {
            break;
        }
        week += 1;
        dec_day = prev;
    }
    format!("{iso_year:04}-W{week:02}")
}

fn current_unix_s(deterministic: bool) -> u64 {
    if let Ok(raw) = std::env::var("SOURCE_DATE_EPOCH")
        && let Ok(v) = raw.trim().parse::<u64>()
    {
        return v;
    }
    if deterministic {
        return 0;
    }
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn append_sensor_summary_jsonl(
    out_dir: &Path,
    win_start_s: u64,
    interval_s: u64,
    analyzer: &CaptureAnalyzer,
    slice_range: Option<(u64, u64)>,
    inputs: &[&Path],
) -> Result<PathBuf, String> {
    std::fs::create_dir_all(out_dir).map_err(|e| {
        format!(
            "Failed creating sensor output dir '{}': {e}",
            out_dir.display()
        )
    })?;
    let (y, m, d) = unix_to_utc_ymd(win_start_s);
    let log_path = out_dir.join(format!("radair_sensor_{y:04}-{m:02}-{d:02}.jsonl"));
    wifi_core::output::check_output_inputs(&log_path, inputs)?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .map_err(|e| format!("Failed opening sensor log '{}': {e}", log_path.display()))?;

    let (start_us, end_us) = match slice_range {
        Some((s, e)) => (Some(s), Some(e)),
        None => (None, None),
    };
    let snap = analyzer.snapshot(start_us, end_us, &FilterQuery::default());
    let trace_conf = confidence_for_trace(&snap.quality);
    let busiest = snap
        .tree
        .channels
        .iter()
        .max_by(|a, b| a.utilization_pct.total_cmp(&b.utilization_pct));
    let (b_ch, b_band, b_util) = busiest.map_or((0, "Unknown", 0.0f32), |c| {
        (c.channel, c.band.label(), c.utilization_pct)
    });

    let mut ch_arr = String::from("[");
    for (i, ch) in snap.tree.channels.iter().enumerate() {
        let comma = if i + 1 < snap.tree.channels.len() {
            ","
        } else {
            ""
        };
        let ch_conf = confidence_for_channel(&snap.quality, ch.band, ch.channel);
        let _ = write!(
            ch_arr,
            "{{\"band\":\"{}\",\"channel\":{},\"utilization_pct\":{:.2},\"frames\":{},\"retry_pct\":{:.2},\"confidence\":\"{}\"}}{comma}",
            escape_json_string(ch.band.label()),
            ch.channel,
            finite_f32(ch.utilization_pct),
            ch.counters.packet_count,
            finite_f32(ch.counters.retry_pct()),
            ch_conf.label
        );
    }
    ch_arr.push(']');

    let mut bssids: BTreeSet<MacAddr> = BTreeSet::new();
    let mut stations: BTreeSet<MacAddr> = BTreeSet::new();
    for ch in &snap.tree.channels {
        for ap in &ch.physical_aps {
            for b in &ap.bssids {
                bssids.insert(b.meta.bssid);
                for c in &b.clients {
                    stations.insert(c.mac);
                }
            }
        }
    }
    let mut wids_alert_count = 0usize;
    let mut critical_alert_count = 0usize;
    let mut warning_alert_count = 0usize;
    let mut wids_kinds: BTreeSet<&'static str> = BTreeSet::new();
    for obs in &snap.observations {
        match obs.severity {
            ObservationSeverity::Critical => critical_alert_count += 1,
            ObservationSeverity::Warning => warning_alert_count += 1,
            ObservationSeverity::Info => {}
        }
        if obs.kind.is_wids() {
            wids_alert_count += 1;
            wids_kinds.insert(obs.kind.code());
        }
    }
    let vendor_ie_anomaly_count = analyzer
        .vendor_tracker
        .records()
        .filter(|r| r.has_mutating_bytes() && bssids.contains(&r.key.bssid))
        .count();
    let wids_kinds_json = format!(
        "[{}]",
        wids_kinds
            .into_iter()
            .map(|k| format!("\"{}\"", escape_json_string(k)))
            .collect::<Vec<_>>()
            .join(",")
    );

    writeln!(
        file,
        "{{\"window_start_unix_s\":{},\"interval_s\":{},\"total_packets\":{},\"busiest_channel\":{},\"busiest_band\":\"{}\",\"busiest_util_pct\":{:.2},\"overall_retry_pct\":{:.2},\"overall_mgmt_pct\":{:.2},\"coverage_pct\":{:.2},\"est_loss_pct\":{:.2},\"confidence\":\"{}\",\"channels\":{},\"policy\":\"{}\",\"bssid_count\":{},\"station_count\":{},\"wids_alert_count\":{},\"critical_alert_count\":{},\"warning_alert_count\":{},\"vendor_ie_anomaly_count\":{},\"wids_kinds\":{}}}",
        win_start_s,
        interval_s,
        snap.tree.total_packets,
        b_ch,
        escape_json_string(b_band),
        finite_f32(b_util),
        finite_f32(snap.tree.overall_retry_pct),
        finite_f32(snap.tree.overall_mgmt_pct),
        finite_f32(snap.quality.coverage_pct),
        finite_f32(snap.quality.est_loss_pct),
        trace_conf.label,
        ch_arr,
        escape_json_string(analyzer.policy.profile.slug()),
        bssids.len(),
        stations.len(),
        wids_alert_count,
        critical_alert_count,
        warning_alert_count,
        vendor_ie_anomaly_count,
        wids_kinds_json,
    )
    .map_err(|e| format!("Failed writing sensor JSONL '{}': {e}", log_path.display()))?;
    file.flush()
        .map_err(|e| format!("Failed flushing sensor JSONL: {e}"))?;
    Ok(log_path)
}

fn maybe_prune_sensor_logs(
    out_dir: &Path,
    win_start_s: u64,
    max_days: u64,
    last_pruned_day: &mut Option<(i64, u32, u32)>,
    inputs: &[&Path],
) {
    let ymd = unix_to_utc_ymd(win_start_s);
    if *last_pruned_day != Some(ymd) {
        prune_old_sensor_logs(out_dir, win_start_s, max_days, inputs);
        *last_pruned_day = Some(ymd);
    }
}

/// Runs headless rolling RF sensor telemetry capture or deterministic offline trace replay.
pub fn execute_sensor(args: &SensorCliArgs) -> Result<String, String> {
    let mut windows_written = 0u64;
    let base_ts = current_unix_s(args.deterministic);
    let limit = args.max_intervals.unwrap_or(1);

    if let Some(ref src) = args.replay_trace {
        if limit == 0 {
            return Ok(format!(
                "Sensor replay completed: wrote 0 interval summary record(s) into {}.\n",
                args.out_dir.display()
            ));
        }
        let replay = Path::new(src);
        let sidecar = offline::dwell_sidecar_path(replay);
        let all_dwells = if src == "--sample" {
            Vec::new()
        } else {
            offline::read_dwell_csv(&sidecar).unwrap_or_default()
        };
        let inputs: &[&Path] = if src == "--sample" {
            &[]
        } else {
            &[replay, &sidecar]
        };

        let make_analyzer = |win_start_ts: Option<u64>, interval_us: u64| -> CaptureAnalyzer {
            let mut az = CaptureAnalyzer::new(FcsFilterMode::AcceptValidOnly);
            az.policy = ObservationPolicy::from_profile(args.policy);
            if !all_dwells.is_empty() {
                if let Some(ws) = win_start_ts {
                    let we = ws.saturating_add(interval_us);
                    let scoped: Vec<_> = all_dwells
                        .iter()
                        .filter(|s| s.end_ts_us > ws && s.start_ts_us < we)
                        .cloned()
                        .collect();
                    az.set_dwell_segments(scoped);
                } else {
                    az.set_dwell_segments(all_dwells.clone());
                }
            }
            az
        };

        let interval_us = args.interval_s.saturating_mul(1_000_000).max(1);
        let mut origin_us: Option<u64> = None;
        let mut cur_idx = 0u64;
        let mut analyzer = make_analyzer(None, interval_us);
        let mut last_pruned_day: Option<(i64, u32, u32)> = None;
        let mut flush_err: Option<String> = None;

        let flush_window = |idx: u64,
                            az: &CaptureAnalyzer,
                            last_pruned_day: &mut Option<(i64, u32, u32)>,
                            windows_written: &mut u64|
         -> Result<(), String> {
            let win_s = base_ts.saturating_add(idx.saturating_mul(args.interval_s));
            let _ = append_sensor_summary_jsonl(
                &args.out_dir,
                win_s,
                args.interval_s,
                az,
                None,
                inputs,
            )?;
            maybe_prune_sensor_logs(&args.out_dir, win_s, args.max_days, last_pruned_day, inputs);
            *windows_written += 1;
            Ok(())
        };

        let mut process_packet = |ts_us: u64, data: &[u8]| -> bool {
            if cur_idx >= limit || flush_err.is_some() {
                return false;
            }
            let origin = *origin_us.get_or_insert(ts_us);
            let idx = ts_us.saturating_sub(origin) / interval_us;
            while cur_idx < idx && cur_idx < limit {
                if let Err(e) = flush_window(
                    cur_idx,
                    &analyzer,
                    &mut last_pruned_day,
                    &mut windows_written,
                ) {
                    flush_err = Some(e);
                    return false;
                }
                cur_idx += 1;
                if cur_idx < limit {
                    let ws = origin.saturating_add(cur_idx.saturating_mul(interval_us));
                    analyzer = make_analyzer(Some(ws), interval_us);
                }
            }
            if cur_idx >= limit {
                return false;
            }
            analyzer.ingest_radiotap_packet(data, ts_us);
            true
        };

        if src == "--sample" {
            wifi_core::visit_capture_reader(
                std::io::Cursor::new(generate_sample_pcapng_bytes()),
                |ts_us, data| {
                    let _ = process_packet(ts_us, data);
                },
            )
            .map_err(|e| format!("Failed loading sample capture: {e}"))?;
        } else {
            offline::read_file_packets(replay, |ts_us, data| process_packet(ts_us, &data), |_| {})
                .map_err(|e| format!("{}: {}", e.what_happened, e.why_it_happened))?;
        }

        if let Some(err) = flush_err {
            return Err(err);
        }
        while cur_idx < limit {
            flush_window(
                cur_idx,
                &analyzer,
                &mut last_pruned_day,
                &mut windows_written,
            )?;
            cur_idx += 1;
            if cur_idx < limit {
                let ws = origin_us.map(|o| o.saturating_add(cur_idx.saturating_mul(interval_us)));
                analyzer = make_analyzer(ws, interval_us);
            }
        }
        return Ok(format!(
            "Sensor replay completed: wrote {windows_written} interval summary record(s) into {}.\n",
            args.out_dir.display()
        ));
    }

    let live_base_ts = current_unix_s(args.deterministic);
    let mut last_pruned_day: Option<(i64, u32, u32)> = None;
    offline::run_headless_sensor_stream(
        &args.iface,
        args.plan,
        Duration::from_secs(args.interval_s),
        args.max_intervals,
        FcsFilterMode::AcceptValidOnly,
        |idx, analyzer, elapsed_s| {
            analyzer.policy = ObservationPolicy::from_profile(args.policy);
            let recorded_s = if wifi_capture::live::signal_stop_requested() {
                elapsed_s.min(args.interval_s.max(1))
            } else {
                args.interval_s.max(1)
            };
            let win_start = if args.deterministic {
                live_base_ts.saturating_add(idx.saturating_mul(args.interval_s))
            } else {
                current_unix_s(false).saturating_sub(recorded_s)
            };
            let _ = append_sensor_summary_jsonl(
                &args.out_dir,
                win_start,
                recorded_s,
                analyzer,
                None,
                &[],
            )?;
            maybe_prune_sensor_logs(
                &args.out_dir,
                win_start,
                args.max_days,
                &mut last_pruned_day,
                &[],
            );
            windows_written += 1;
            Ok(true)
        },
    )
    .map_err(|e| format!("{}: {}", e.what_happened, e.why_it_happened))?;
    Ok(format!(
        "Sensor completed {windows_written} interval(s) in {}.\n",
        args.out_dir.display()
    ))
}

/// Parses arguments following `radair trend ...` or `radair-sensor trend ...`.
pub fn parse_trend_args(args: &[String]) -> Result<TrendCliArgs, String> {
    let mut dir: Option<PathBuf> = None;
    let mut period = TrendPeriod::Daily;
    let mut format = TrendFormat::Markdown;
    let mut out_path = None;
    let mut deterministic = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--period" => {
                let v = next_arg(args, &mut i, "--period requires daily or weekly")?;
                period = match v.trim().to_ascii_lowercase().as_str() {
                    "daily" => TrendPeriod::Daily,
                    "weekly" => TrendPeriod::Weekly,
                    _ => {
                        return Err(format!(
                            "Unsupported --period '{v}'. Expected daily or weekly."
                        ));
                    }
                };
            }
            "--format" | "-f" => {
                let v = next_arg(args, &mut i, "--format requires md, csv, or json")?;
                format = match v.trim().to_ascii_lowercase().as_str() {
                    "md" | "markdown" => TrendFormat::Markdown,
                    "csv" => TrendFormat::Csv,
                    "json" => TrendFormat::Json,
                    _ => {
                        return Err(format!(
                            "Unsupported --format '{v}'. Expected md, csv, or json."
                        ));
                    }
                };
            }
            "--out" | "-o" => {
                out_path = Some(PathBuf::from(next_arg(
                    args,
                    &mut i,
                    "--out requires path",
                )?));
            }
            "--deterministic" => deterministic = true,
            other if other.starts_with('-') => {
                return Err(format!("Unknown option for 'trend': {other}"));
            }
            pos => {
                if dir.is_none() {
                    dir = Some(PathBuf::from(pos));
                } else {
                    return Err(format!("Unexpected extra argument: {pos}"));
                }
            }
        }
        i += 1;
    }
    let dir = dir.ok_or("Missing sensor log directory: radair trend <DIR>")?;
    Ok(TrendCliArgs {
        dir,
        period,
        format,
        out_path,
        deterministic,
    })
}

#[derive(Default)]
struct TrendBucket {
    windows: u64,
    total_packets: u64,
    sum_busy: f64,
    min_busy: f64,
    max_busy: f64,
    sum_retry: f64,
    sum_cov: f64,
    sum_loss: f64,
    total_wids_alerts: u64,
}

fn json_num(obj: &BTreeMap<String, JsonVal>, key: &str) -> Option<f64> {
    match obj.get(key)? {
        JsonVal::Num(n) => Some(*n),
        _ => None,
    }
}

/// Aggregates sensor JSONL logs inside `args.dir` by UTC day or ISO week.
pub fn execute_trend(args: &TrendCliArgs) -> Result<String, String> {
    let entries = std::fs::read_dir(&args.dir).map_err(|e| {
        format!(
            "Failed reading trend directory '{}': {e}",
            args.dir.display()
        )
    })?;
    let mut files: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("jsonl"))
        .collect();
    files.sort();

    let mut buckets: BTreeMap<String, TrendBucket> = BTreeMap::new();
    let mut skipped_lines = 0u64;
    for file_path in &files {
        let f = File::open(file_path)
            .map_err(|e| format!("Failed opening '{}': {e}", file_path.display()))?;
        let reader = BufReader::new(f);
        for line_res in reader.lines() {
            let line = line_res.map_err(|e| format!("Error reading JSONL line: {e}"))?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(val) = parse_json(trimmed) else {
                skipped_lines += 1;
                continue;
            };
            let Some(obj) = val.as_obj() else {
                skipped_lines += 1;
                continue;
            };
            let (Some(ts), Some(pkts)) = (
                json_num(obj, "window_start_unix_s"),
                json_num(obj, "total_packets"),
            ) else {
                skipped_lines += 1;
                continue;
            };
            if !(0.0..=253_402_300_799.0).contains(&ts) {
                skipped_lines += 1;
                continue;
            }
            let ts = ts as u64;
            let pkts = pkts.max(0.0) as u64;
            let busy = json_num(obj, "busiest_util_pct").unwrap_or(0.0);
            let retry = json_num(obj, "overall_retry_pct").unwrap_or(0.0);
            let cov = json_num(obj, "coverage_pct").unwrap_or(0.0);
            let loss = json_num(obj, "est_loss_pct").unwrap_or(0.0);
            let wids_alerts = json_num(obj, "wids_alert_count").unwrap_or(0.0).max(0.0) as u64;

            let key = match args.period {
                TrendPeriod::Daily => {
                    let (y, m, d) = unix_to_utc_ymd(ts);
                    format!("{y:04}-{m:02}-{d:02}")
                }
                TrendPeriod::Weekly => unix_to_iso_week(ts),
            };
            let b = buckets.entry(key).or_default();
            if b.windows == 0 {
                b.min_busy = busy;
                b.max_busy = busy;
            } else {
                b.min_busy = b.min_busy.min(busy);
                b.max_busy = b.max_busy.max(busy);
            }
            b.windows += 1;
            b.total_packets = b.total_packets.saturating_add(pkts);
            b.sum_busy += busy;
            b.sum_retry += retry;
            b.sum_cov += cov;
            b.sum_loss += loss;
            b.total_wids_alerts = b.total_wids_alerts.saturating_add(wids_alerts);
        }
    }

    let prov = ProvenanceMetadata::new(
        args.dir.to_string_lossy(),
        "sensor-trend",
        args.deterministic,
    );
    let out_text = match args.format {
        TrendFormat::Csv => {
            let mut csv = prov.to_csv_comment_header();
            csv.push_str(
                "period,windows,total_packets,mean_busiest_util_pct,min_busiest_util_pct,max_busiest_util_pct,mean_retry_pct,mean_coverage_pct,mean_est_loss_pct,total_wids_alerts\n",
            );
            for (period_key, b) in &buckets {
                let n = b.windows.max(1) as f64;
                let _ = writeln!(
                    csv,
                    "{},{},{},{:.2},{:.2},{:.2},{:.2},{:.2},{:.2},{}",
                    escape_csv_cell(period_key),
                    b.windows,
                    b.total_packets,
                    b.sum_busy / n,
                    b.min_busy,
                    b.max_busy,
                    b.sum_retry / n,
                    b.sum_cov / n,
                    b.sum_loss / n,
                    b.total_wids_alerts,
                );
            }
            csv
        }
        TrendFormat::Json => {
            let mut rows = Vec::with_capacity(buckets.len());
            for (period_key, b) in &buckets {
                let n = b.windows.max(1) as f64;
                rows.push(format!(
                    "{{\"period\":\"{}\",\"windows\":{},\"total_packets\":{},\"mean_busiest_util_pct\":{:.2},\"min_busiest_util_pct\":{:.2},\"max_busiest_util_pct\":{:.2},\"mean_retry_pct\":{:.2},\"mean_coverage_pct\":{:.2},\"mean_est_loss_pct\":{:.2},\"total_wids_alerts\":{}}}",
                    escape_json_string(period_key),
                    b.windows,
                    b.total_packets,
                    finite_f64(b.sum_busy / n),
                    finite_f64(b.min_busy),
                    finite_f64(b.max_busy),
                    finite_f64(b.sum_retry / n),
                    finite_f64(b.sum_cov / n),
                    finite_f64(b.sum_loss / n),
                    b.total_wids_alerts,
                ));
            }
            format!(
                "{{\n  \"provenance\": {},\n  \"skipped_lines\": {},\n  \"buckets\": [{}]\n}}\n",
                prov.to_json_object(),
                skipped_lines,
                rows.join(",")
            )
        }
        TrendFormat::Markdown => {
            let mut md = String::new();
            let _ = writeln!(md, "# RadAir Long-Term RF Trend Report\n");
            let _ = write!(md, "{}", prov.to_markdown_block());
            if buckets.is_empty() {
                let _ = writeln!(md, "\nNo sensor JSONL intervals found in directory.\n");
            } else {
                let _ = writeln!(
                    md,
                    "\n| Period | Windows | Frames | Mean Busy % | Min..Max Busy % | Mean Retry % | Mean Cov % | Mean Loss % | WIDS Alerts |\n| --- | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: |"
                );
                for (period_key, b) in &buckets {
                    let n = b.windows.max(1) as f64;
                    let _ = writeln!(
                        md,
                        "| {} | {} | {} | {:.1}% | {:.1}..{:.1}% | {:.1}% | {:.1}% | {:.1}% | {} |",
                        period_key,
                        b.windows,
                        b.total_packets,
                        b.sum_busy / n,
                        b.min_busy,
                        b.max_busy,
                        b.sum_retry / n,
                        b.sum_cov / n,
                        b.sum_loss / n,
                        b.total_wids_alerts,
                    );
                }
            }
            if skipped_lines > 0 {
                let _ = writeln!(md, "\n> Skipped {skipped_lines} malformed JSONL line(s).\n");
            }
            md
        }
    };

    if let Some(ref p) = args.out_path {
        let inputs: Vec<_> = files.iter().map(PathBuf::as_path).collect();
        wifi_core::output::write_output_file(p, &out_text, &inputs)?;
    }
    Ok(out_text)
}

/// Parses arguments for headless `capture --iface ... [--channel N[/W] | --hop ...] --duration SECS --out PATH`.
pub fn parse_capture_args(args: &[String]) -> Result<CaptureCliArgs, String> {
    let mut iface = None;
    let mut plan = LiveChannelPlan::Hopper;
    let mut duration_s = 10u64;
    let mut out_path = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--iface" | "-i" => {
                iface = Some(next_arg(args, &mut i, "--iface requires value")?.to_owned());
            }
            "--channel" | "-c" | "--hop" => {
                plan = LiveChannelPlan::parse_user_arg(next_arg(
                    args,
                    &mut i,
                    "channel/hop requires value",
                )?)?;
            }
            "--duration" | "-d" => {
                let v = next_arg(args, &mut i, "--duration requires seconds")?;
                duration_s = v
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid --duration '{v}'"))?;
            }
            "--out" | "-o" => {
                out_path = Some(PathBuf::from(next_arg(
                    args,
                    &mut i,
                    "--out requires path",
                )?));
            }
            other => return Err(format!("Unknown option for 'capture': {other}")),
        }
        i += 1;
    }
    Ok(CaptureCliArgs {
        iface: iface.ok_or("Missing --iface for 'capture'.")?,
        plan,
        duration_s: duration_s.max(1),
        out_path: out_path.ok_or("Missing --out PATH for 'capture'.")?,
    })
}

pub fn execute_capture(args: &CaptureCliArgs) -> Result<String, String> {
    let (frames, dwells) = offline::run_headless_capture_to_file(
        &args.iface,
        args.plan,
        Duration::from_secs(args.duration_s),
        &args.out_path,
    )
    .map_err(|e| format!("{}: {}", e.what_happened, e.why_it_happened))?;
    Ok(format!(
        "Captured {frames} frames ({dwells} dwell segment(s)) -> {}\n",
        args.out_path.display()
    ))
}

/// Parses arguments for headless `capture-multi --spec IFACE:PLAN ... --duration SECS --out PATH`.
pub fn parse_capture_multi_args(args: &[String]) -> Result<CaptureMultiCliArgs, String> {
    let mut specs = Vec::new();
    let mut duration_s = 10u64;
    let mut out_path = None;
    let mut dedup_window_us = DEFAULT_MERGE_DEDUP_WINDOW_US;
    let mut format_json = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--spec" | "-s" => {
                specs.push(next_arg(args, &mut i, "--spec requires IFACE:PLAN")?.to_owned());
            }
            "--duration" | "-d" => {
                let v = next_arg(args, &mut i, "--duration requires seconds")?;
                duration_s = v
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid --duration '{v}'"))?;
            }
            "--dedup-window-us" => {
                let v = next_arg(args, &mut i, "--dedup-window-us requires microseconds")?;
                dedup_window_us = v
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid window '{v}'"))?;
            }
            "--format" | "-f" => {
                let v = next_arg(args, &mut i, "--format requires md or json")?;
                format_json = parse_md_or_json(v, "capture-multi")?;
            }
            "--out" | "-o" => {
                out_path = Some(PathBuf::from(next_arg(
                    args,
                    &mut i,
                    "--out requires path",
                )?));
            }
            other => return Err(format!("Unknown option for 'capture-multi': {other}")),
        }
        i += 1;
    }
    if specs.is_empty() {
        return Err("Missing at least one --spec IFACE:PLAN for 'capture-multi'.".into());
    }
    Ok(CaptureMultiCliArgs {
        specs,
        duration_s: duration_s.max(1),
        out_path: out_path.ok_or("Missing --out PATH for 'capture-multi'.")?,
        dedup_window_us,
        format_json,
    })
}

pub fn execute_capture_multi(args: &CaptureMultiCliArgs) -> Result<String, String> {
    let parsed_specs: Result<Vec<MultiAdapterSpec>, String> = args
        .specs
        .iter()
        .map(|s| MultiAdapterSpec::parse(s))
        .collect();
    let parsed_specs = parsed_specs?;
    let report = run_multi_local_capture(
        &parsed_specs,
        Duration::from_secs(args.duration_s),
        &args.out_path,
        args.dedup_window_us,
    )
    .map_err(|e| format!("{}: {}", e.what_happened, e.why_it_happened))?;
    Ok(if args.format_json {
        report.to_json(None)
    } else {
        report.to_markdown()
    })
}

/// Parses arguments for `merge <IN1> <IN2> [...] --out PATH [--dedup-window-us US] [--format md|json]`.
pub fn parse_merge_args(args: &[String]) -> Result<MergeCliArgs, String> {
    let mut inputs = Vec::new();
    let mut out_path = None;
    let mut dedup_window_us = DEFAULT_MERGE_DEDUP_WINDOW_US;
    let mut format_json = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--out" | "-o" => {
                out_path = Some(PathBuf::from(next_arg(
                    args,
                    &mut i,
                    "--out requires path",
                )?));
            }
            "--dedup-window-us" => {
                let v = next_arg(args, &mut i, "--dedup-window-us requires microseconds")?;
                dedup_window_us = v
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid window '{v}'"))?;
            }
            "--format" | "-f" => {
                let v = next_arg(args, &mut i, "--format requires md or json")?;
                format_json = parse_md_or_json(v, "merge")?;
            }
            other if other.starts_with('-') => {
                return Err(format!("Unknown option for 'merge': {other}"));
            }
            pos => inputs.push(pos.to_owned()),
        }
        i += 1;
    }
    if inputs.is_empty() {
        return Err("Missing input capture paths for 'merge'.".into());
    }
    Ok(MergeCliArgs {
        inputs,
        out_path: out_path.ok_or("Missing --out PATH for 'merge'.")?,
        dedup_window_us,
        format_json,
    })
}

pub fn execute_merge(args: &MergeCliArgs) -> Result<String, String> {
    let specs: Vec<MergeSourceSpec> = args
        .inputs
        .iter()
        .enumerate()
        .map(|(idx, p)| {
            let pb = PathBuf::from(p);
            let adapter_name = pb
                .file_stem()
                .and_then(|s| s.to_str())
                .map_or_else(|| format!("adapter_{idx}"), str::to_owned);
            MergeSourceSpec {
                path: pb,
                adapter_name,
            }
        })
        .collect();
    let report = merge_pcapng_files(&specs, &args.out_path, args.dedup_window_us)?;
    Ok(if args.format_json {
        report.to_json(None)
    } else {
        report.to_markdown()
    })
}

/// Parses arguments for synthetic trace generator `bench-gen`.
pub fn parse_bench_gen_args(args: &[String]) -> Result<BenchGenCliArgs, String> {
    let mut frames = 1_000_000usize;
    let mut out_path = None;
    let mut sample_out = None;
    let mut multi_phy_out = None;
    let mut vendor_ie_pair = None;
    let mut whatif_pair = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--frames" | "-n" => {
                let v = next_arg(args, &mut i, "--frames requires integer count")?;
                frames = v
                    .parse::<usize>()
                    .map_err(|_| format!("Invalid --frames '{v}'"))?;
            }
            "--out" | "-o" => {
                out_path = Some(PathBuf::from(next_arg(
                    args,
                    &mut i,
                    "--out requires path",
                )?));
            }
            "--sample-out" => {
                sample_out = Some(PathBuf::from(next_arg(
                    args,
                    &mut i,
                    "--sample-out requires path",
                )?));
            }
            "--multi-phy-out" => {
                multi_phy_out = Some(PathBuf::from(next_arg(
                    args,
                    &mut i,
                    "--multi-phy-out requires path",
                )?));
            }
            "--vendor-ie-pair" => {
                let s = PathBuf::from(next_arg(
                    args,
                    &mut i,
                    "--vendor-ie-pair requires STATIC MUTATING",
                )?);
                let m = PathBuf::from(next_arg(
                    args,
                    &mut i,
                    "--vendor-ie-pair requires MUTATING path",
                )?);
                vendor_ie_pair = Some((s, m));
            }
            "--whatif-pair" => {
                let b = PathBuf::from(next_arg(
                    args,
                    &mut i,
                    "--whatif-pair requires BEFORE AFTER",
                )?);
                let a = PathBuf::from(next_arg(args, &mut i, "--whatif-pair requires AFTER path")?);
                whatif_pair = Some((b, a));
            }
            other => return Err(format!("Unknown option for 'bench-gen': {other}")),
        }
        i += 1;
    }

    if out_path.is_none()
        && sample_out.is_none()
        && multi_phy_out.is_none()
        && vendor_ie_pair.is_none()
        && whatif_pair.is_none()
    {
        return Err(
            "Provide --out PATH (and --frames N), --sample-out PATH, --multi-phy-out PATH, --vendor-ie-pair STATIC MUTATING, or --whatif-pair BEFORE AFTER."
                .into(),
        );
    }

    Ok(BenchGenCliArgs {
        frames,
        out_path,
        sample_out,
        multi_phy_out,
        vendor_ie_pair,
        whatif_pair,
    })
}

pub fn execute_bench_gen(args: &BenchGenCliArgs) -> Result<String, String> {
    let mut summary = String::new();
    if let Some(ref out) = args.out_path {
        let bytes = write_benchmark_pcapng(out, args.frames)
            .map_err(|e| format!("Failed writing benchmark trace '{}': {e}", out.display()))?;
        let _ = writeln!(
            summary,
            "Generated {} benchmark frames ({bytes} bytes) -> {}",
            args.frames,
            out.display()
        );
    }
    if let Some(ref p) = args.sample_out {
        let bytes = write_sample_pcapng(p)
            .map_err(|e| format!("Failed writing sample trace '{}': {e}", p.display()))?;
        let _ = writeln!(
            summary,
            "Generated sample capture ({bytes} bytes) -> {}",
            p.display()
        );
    }
    if let Some(ref p) = args.multi_phy_out {
        let n = write_multi_phy_accuracy_pcapng(p)
            .map_err(|e| format!("Failed writing multi-PHY trace '{}': {e}", p.display()))?;
        let _ = writeln!(
            summary,
            "Generated {n} multi-PHY accuracy frames -> {}",
            p.display()
        );
    }
    if let Some((ref st, ref mt)) = args.vendor_ie_pair {
        let (ns, nm) = write_vendor_ie_fp_pair(st, mt)
            .map_err(|e| format!("Failed writing Vendor-IE pair: {e}"))?;
        let _ = writeln!(
            summary,
            "Generated Vendor-IE pair: static={ns} frames -> {}, mutating={nm} frames -> {}",
            st.display(),
            mt.display()
        );
    }
    if let Some((ref b, ref a)) = args.whatif_pair {
        let (nb, na) = write_what_if_validation_pair(b, a)
            .map_err(|e| format!("Failed writing What-If pair: {e}"))?;
        let _ = writeln!(
            summary,
            "Generated What-If validation pair: before={nb} frames -> {}, after={na} frames -> {}",
            b.display(),
            a.display()
        );
    }
    Ok(summary)
}

/// Writes CLI output to stdout, ignoring `BrokenPipe` when piped into `head` or similar tools.
pub(crate) fn write_stdout_graceful(bin_name: &str, text: &str) {
    use std::io::Write;
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    if let Err(e) = lock.write_all(text.as_bytes()).and_then(|()| lock.flush())
        && e.kind() != std::io::ErrorKind::BrokenPipe
    {
        eprintln!("{bin_name} stdout write error: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_reports_vendor_changes_only_in_their_window() {
        let dir = tempfile::tempdir().unwrap();
        let trace = dir.path().join("mutating.pcapng");
        write_vendor_ie_fp_pair(&dir.path().join("static.pcapng"), &trace).unwrap();
        let packets =
            wifi_core::extract_raw_packets_from_bytes(&std::fs::read(&trace).unwrap()).unwrap();
        let input = dir.path().join("windows.pcapng");
        offline::export_packet_slices_to_pcapng(
            &input,
            [
                (0, packets[0].1.as_slice()),
                (1_000_000, packets[0].1.as_slice()),
                (1_200_000, packets[1].1.as_slice()),
            ],
        )
        .unwrap();
        let args = parse_sensor_args(&[
            "--replay".into(),
            input.to_str().unwrap().into(),
            "--interval".into(),
            "1".into(),
            "--max-intervals".into(),
            "2".into(),
            "--deterministic".into(),
            "--out".into(),
            dir.path().to_str().unwrap().into(),
        ])
        .unwrap();
        execute_sensor(&args).unwrap();
        let log =
            std::fs::read_to_string(dir.path().join("radair_sensor_1970-01-01.jsonl")).unwrap();
        let counts: Vec<_> = log
            .lines()
            .map(|line| {
                json_num(
                    parse_json(line).unwrap().as_obj().unwrap(),
                    "vendor_ie_anomaly_count",
                )
                .unwrap() as u64
            })
            .collect();
        assert_eq!(counts.len(), 2);
        assert_eq!(counts[0], 0);
        assert!(counts[1] > 0);
    }

    #[test]
    fn replay_preserves_capture_linked_to_daily_log() {
        let dir = tempfile::tempdir().unwrap();
        let capture = dir.path().join("source.pcapng");
        let bytes = generate_sample_pcapng_bytes();
        std::fs::write(&capture, &bytes).unwrap();
        let (y, m, d) = unix_to_utc_ymd(current_unix_s(true));
        let log = dir
            .path()
            .join(format!("radair_sensor_{y:04}-{m:02}-{d:02}.jsonl"));
        std::fs::hard_link(&capture, log).unwrap();
        let args = parse_sensor_args(&[
            "--replay".into(),
            capture.to_string_lossy().into_owned(),
            "--out".into(),
            dir.path().to_string_lossy().into_owned(),
            "--deterministic".into(),
        ])
        .unwrap();
        assert!(execute_sensor(&args).unwrap_err().contains("same file"));
        assert_eq!(std::fs::read(capture).unwrap(), bytes);
    }

    #[test]
    fn sensor_replay_and_trend_aggregation_produce_deterministic_reports() {
        let dir = std::env::temp_dir().join(format!("radair_sensor_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");

        let sensor_args = parse_sensor_args(&[
            "--replay".into(),
            "--sample".into(),
            "--interval".into(),
            "10".into(),
            "--max-intervals".into(),
            "2".into(),
            "--out".into(),
            dir.to_string_lossy().into_owned(),
            "--deterministic".into(),
        ])
        .expect("parse sensor");
        let s_out = execute_sensor(&sensor_args).expect("execute sensor");
        assert!(s_out.contains("2 interval summary"));

        let trend_daily = parse_trend_args(&[
            dir.to_string_lossy().into_owned(),
            "--period".into(),
            "daily".into(),
            "--format".into(),
            "csv".into(),
            "--deterministic".into(),
        ])
        .expect("parse daily trend");
        let csv = execute_trend(&trend_daily).expect("trend csv");
        assert!(csv.contains("1970-01-01,2,"));

        let trend_weekly = parse_trend_args(&[
            dir.to_string_lossy().into_owned(),
            "--period".into(),
            "weekly".into(),
            "--format".into(),
            "md".into(),
            "--deterministic".into(),
        ])
        .expect("parse weekly trend");
        let md = execute_trend(&trend_weekly).expect("trend md");
        assert!(md.contains("1970-W01"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sensor_max_days_pruning_and_strict_format_validation() {
        let def_args = parse_sensor_args(&[
            "--replay".into(),
            "--sample".into(),
            "--out".into(),
            "/tmp".into(),
        ])
        .expect("default max_days");
        assert_eq!(def_args.max_days, 30);

        let zero_args = parse_sensor_args(&[
            "--replay".into(),
            "--sample".into(),
            "--max-days".into(),
            "0".into(),
            "--out".into(),
            "/tmp".into(),
        ])
        .expect("max_days=0");
        assert_eq!(zero_args.max_days, 0);

        let seven_args = parse_sensor_args(&[
            "--replay".into(),
            "--sample".into(),
            "--max-days".into(),
            "7".into(),
            "--out".into(),
            "/tmp".into(),
        ])
        .expect("max_days=7");
        assert_eq!(seven_args.max_days, 7);

        let dir = std::env::temp_dir().join(format!("radair_prune_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let old_file = dir.join("radair_sensor_2026-10-01.jsonl");
        let recent_file = dir.join("radair_sensor_2026-11-26.jsonl");
        let keep_other = dir.join("notes.txt");
        std::fs::write(&old_file, "{}\n").unwrap();
        std::fs::write(&recent_file, "{}\n").unwrap();
        std::fs::write(&keep_other, "keep\n").unwrap();

        // Reference date: 2026-11-27 12:00:00 UTC -> cutoff 30 days back = 2026-10-28.
        prune_old_sensor_logs(&dir, 1_795_780_800, 30, &[]);
        assert!(!old_file.exists(), "expired sensor JSONL must be removed");
        assert!(recent_file.exists(), "recent sensor JSONL must remain");
        assert!(keep_other.exists(), "unrelated files must never be pruned");

        assert!(
            parse_capture_multi_args(&[
                "--spec".into(),
                "wlan0:6".into(),
                "--out".into(),
                "out.pcapng".into(),
                "--format".into(),
                "csv".into(),
            ])
            .is_err()
        );
        assert!(
            parse_merge_args(&[
                "a.pcapng".into(),
                "--out".into(),
                "out.pcapng".into(),
                "--format".into(),
                "csv".into(),
            ])
            .is_err()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sensor_replay_slices_windows_and_prunes_old_logs() {
        let dir = std::env::temp_dir().join(format!("radair_replay_slice_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let slice_args = parse_sensor_args(&[
            "--replay".into(),
            "--sample".into(),
            "--interval".into(),
            "5".into(),
            "--max-intervals".into(),
            "2".into(),
            "--out".into(),
            dir.to_string_lossy().into_owned(),
            "--deterministic".into(),
        ])
        .expect("parse replay slice");
        let _ = execute_sensor(&slice_args).expect("execute sliced replay");
        let jsonl = std::fs::read_to_string(dir.join("radair_sensor_1970-01-01.jsonl"))
            .expect("read deterministic replay jsonl");
        let lines: Vec<&str> = jsonl.lines().collect();
        assert_eq!(lines.len(), 2, "must write two distinct interval records");

        let extract_packets = |line: &str| -> u64 {
            let marker = "\"total_packets\":";
            let start = line.find(marker).expect("total_packets field") + marker.len();
            let rest = &line[start..];
            let end = rest.find(',').unwrap_or(rest.len());
            rest[..end].parse::<u64>().expect("parse total_packets")
        };
        let p0 = extract_packets(lines[0]);
        let p1 = extract_packets(lines[1]);
        assert!(
            p0 > 0 && p1 > 0,
            "both 5s sample intervals should contain packets: p0={p0}, p1={p1}"
        );

        // Replay must not duplicate the full capture into every window.
        let mut unsliced = CaptureAnalyzer::new(FcsFilterMode::AcceptValidOnly);
        let bytes = generate_sample_pcapng_bytes();
        let _ = unsliced
            .ingest_capture_bytes(&bytes)
            .expect("ingest sample");
        let total = unsliced
            .snapshot(None, None, &FilterQuery::default())
            .tree
            .total_packets;
        assert!(
            p0 < total && p1 < total,
            "each 5s window must be strictly smaller than unsliced total {total}"
        );
        assert!(
            p0 + p1 <= total,
            "sliced windows should sum cleanly without duplicating buckets"
        );

        let prune_dir = dir.join("prune_check");
        std::fs::create_dir_all(&prune_dir).unwrap();
        let expired = prune_dir.join("radair_sensor_2000-01-01.jsonl");
        std::fs::write(&expired, "{}\n").unwrap();
        let prune_args = parse_sensor_args(&[
            "--replay".into(),
            "--sample".into(),
            "--interval".into(),
            "5".into(),
            "--max-intervals".into(),
            "1".into(),
            "--max-days".into(),
            "7".into(),
            "--out".into(),
            prune_dir.to_string_lossy().into_owned(),
        ])
        .expect("parse replay prune");
        let _ = execute_sensor(&prune_args).expect("execute replay with pruning");
        assert!(
            !expired.exists(),
            "expired sensor log must be pruned during --replay"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sensor_policy_flag_wids_jsonl_and_trend_skipped_lines() {
        assert!(
            parse_sensor_args(&[
                "--replay".into(),
                "--sample".into(),
                "--policy".into(),
                "nonexistent".into(),
                "--out".into(),
                "/tmp".into(),
            ])
            .is_err()
        );

        let dir =
            std::env::temp_dir().join(format!("radair_sensor_wids_policy_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let args = parse_sensor_args(&[
            "--replay".into(),
            "--sample".into(),
            "--policy".into(),
            "wids_strict".into(),
            "--interval".into(),
            "30".into(),
            "--max-intervals".into(),
            "1".into(),
            "--out".into(),
            dir.to_string_lossy().into_owned(),
            "--deterministic".into(),
        ])
        .expect("parse wids_strict policy");
        assert_eq!(args.policy, RfPolicyProfile::WidsStrict);
        let _ = execute_sensor(&args).expect("execute sensor replay with policy");

        let log_path = dir.join("radair_sensor_1970-01-01.jsonl");
        let content = std::fs::read_to_string(&log_path).expect("read jsonl");
        assert!(content.contains("\"policy\":\"wids_strict\""));
        assert!(content.contains("\"bssid_count\":"));
        assert!(content.contains("\"station_count\":"));
        assert!(content.contains("\"wids_alert_count\":"));
        assert!(content.contains("\"wids_kinds\":["));

        let mut with_corrupt = content;
        with_corrupt.push_str("{broken json line\n{}\n{\"total_packets\":150}\n");
        std::fs::write(&log_path, with_corrupt).unwrap();

        let trend_json = execute_trend(
            &parse_trend_args(&[
                dir.to_string_lossy().into_owned(),
                "--period".into(),
                "daily".into(),
                "--format".into(),
                "json".into(),
                "--deterministic".into(),
            ])
            .unwrap(),
        )
        .expect("trend json");
        assert!(trend_json.contains("\"skipped_lines\": 3"));
        assert!(trend_json.contains("\"total_wids_alerts\":"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sensor_replay_preserves_early_intervals_past_one_hour_and_trend_skips_extreme_ts() {
        let dir =
            std::env::temp_dir().join(format!("radair_sensor_long_replay_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let trace_path = dir.join("long.pcapng");
        let out_dir = dir.join("logs");

        let mut rt = vec![0u8, 0, 8, 0, 0, 0, 0, 0];
        rt.extend_from_slice(&[0xD4, 0x00, 0x00, 0x00, 0x02, 0, 0, 0, 0, 1]);
        let pkts = [
            (5_000_000u64, rt.as_slice()),
            (65_000_000u64, rt.as_slice()),
            (4_000_000_000u64, rt.as_slice()),
        ];
        wifi_capture::offline::export_packet_slices_to_pcapng(&trace_path, pkts).unwrap();

        let args = parse_sensor_args(&[
            "--replay".into(),
            trace_path.to_string_lossy().into_owned(),
            "--interval".into(),
            "60".into(),
            "--max-intervals".into(),
            "2".into(),
            "--out".into(),
            out_dir.to_string_lossy().into_owned(),
            "--deterministic".into(),
        ])
        .unwrap();
        execute_sensor(&args).unwrap();

        let log_path = out_dir.join("radair_sensor_1970-01-01.jsonl");
        let mut content = std::fs::read_to_string(&log_path).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("\"total_packets\":1"));
        assert!(lines[1].contains("\"total_packets\":1"));

        // Corrupt 1e20 timestamp must be skipped cleanly instead of overflowing into 1970-W01.
        content.push_str("{\"window_start_unix_s\":1e20,\"total_packets\":99}\n");
        std::fs::write(&log_path, content).unwrap();
        let trend_weekly = execute_trend(
            &parse_trend_args(&[
                out_dir.to_string_lossy().into_owned(),
                "--period".into(),
                "weekly".into(),
                "--format".into(),
                "json".into(),
                "--deterministic".into(),
            ])
            .unwrap(),
        )
        .unwrap();
        assert!(trend_weekly.contains("\"skipped_lines\": 1"));
        assert!(trend_weekly.contains("\"total_packets\":2"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
