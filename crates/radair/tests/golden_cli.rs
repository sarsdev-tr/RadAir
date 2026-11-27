// SPDX-License-Identifier: GPL-3.0-or-later
//! Golden output determinism tests comparing CLI outputs byte-for-byte across repeated runs
//! and against checked-in baseline files (`UPDATE_GOLDEN=1 cargo test` refreshes baselines).

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static GOLDEN_ENV_SEQ: AtomicUsize = AtomicUsize::new(0);

fn radair_bin() -> &'static str {
    env!("CARGO_BIN_EXE_radair")
}

fn radair_sensor_bin() -> &'static str {
    env!("CARGO_BIN_EXE_radair-sensor")
}

fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("golden")
}

fn run_bin(bin: &str, args: &[&str]) -> String {
    let seq = GOLDEN_ENV_SEQ.fetch_add(1, Ordering::Relaxed);
    let iso =
        std::env::temp_dir().join(format!("radair_golden_env_{}_{}", std::process::id(), seq));
    let _ = std::fs::remove_dir_all(&iso);
    let _ = std::fs::create_dir_all(&iso);
    let out = Command::new(bin)
        .args(args)
        .env("HOME", &iso)
        .env("XDG_CONFIG_HOME", &iso)
        .env("APPDATA", &iso)
        .output()
        .expect("spawn cli binary");
    let _ = std::fs::remove_dir_all(&iso);
    assert!(
        out.status.success(),
        "{bin} {:?} failed (status {:?}): {}",
        args,
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("valid utf8 stdout")
}

fn run_radair(args: &[&str]) -> String {
    run_bin(radair_bin(), args)
}

fn run_radair_sensor(args: &[&str]) -> String {
    run_bin(radair_sensor_bin(), args)
}

fn assert_or_update_golden(name: &str, actual: &str) {
    let path = golden_dir().join(name);
    let actual_norm = actual.replace("\r\n", "\n");
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::create_dir_all(golden_dir()).expect("create tests/golden");
        std::fs::write(&path, &actual_norm).expect("write golden baseline");
        return;
    }
    let expected = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "Missing golden baseline '{}' ({e}); run UPDATE_GOLDEN=1 cargo test -p radair --test golden_cli",
            path.display()
        )
    });
    let expected_norm = expected.replace("\r\n", "\n");
    assert_eq!(actual_norm, expected_norm, "golden mismatch for {name}");
}

#[test]
fn golden_deterministic_analyze_frames_qbss_and_validate() {
    // 1. analyze --sample --format json --deterministic
    let a1 = run_radair(&["analyze", "--sample", "--format", "json", "--deterministic"]);
    let a2 = run_radair(&["analyze", "--sample", "--format", "json", "--deterministic"]);
    assert_eq!(a1, a2, "analyze JSON must be byte-identical across runs");
    assert_or_update_golden("sample_analyze.json", &a1);

    // 2. frames --sample --format csv --deterministic
    let f1 = run_radair(&["frames", "--sample", "--format", "csv", "--deterministic"]);
    let f2 = run_radair(&["frames", "--sample", "--format", "csv", "--deterministic"]);
    assert_eq!(f1, f2, "frames CSV must be byte-identical across runs");
    let frame_data_lines = f1.lines().filter(|l| !l.starts_with('#')).count();
    assert_eq!(
        frame_data_lines,
        1 + wifi_core::synth_pcap::SAMPLE_PACKET_COUNT
    );
    let head = f1.lines().take(28).collect::<Vec<_>>().join("\n") + "\n";
    assert_or_update_golden("sample_frames_head.csv", &head);

    // 3. qbss --sample --format csv --deterministic
    let q1 = run_radair(&["qbss", "--sample", "--format", "csv", "--deterministic"]);
    let q2 = run_radair(&["qbss", "--sample", "--format", "csv", "--deterministic"]);
    assert_eq!(q1, q2, "qbss CSV must be byte-identical across runs");
    assert_or_update_golden("sample_qbss.csv", &q1);

    // 4. whatif + validate --sample --deterministic
    let scen_path = std::env::temp_dir().join("radair_golden_whatif_scenario.json");
    let scen_str = scen_path.to_string_lossy().into_owned();
    let w1 = run_radair(&[
        "whatif",
        "--sample",
        "--disable-11b",
        "--deterministic",
        "--out",
        &scen_str,
    ]);
    assert!(w1.is_empty());
    let v1 = run_radair(&[
        "validate",
        "--scenario",
        &scen_str,
        "--before",
        "--sample",
        "--after",
        "--sample",
        "--format",
        "json",
        "--deterministic",
    ]);
    let v2 = run_radair(&[
        "validate",
        "--scenario",
        &scen_str,
        "--before",
        "--sample",
        "--after",
        "--sample",
        "--format",
        "json",
        "--deterministic",
    ]);
    let _ = std::fs::remove_file(&scen_path);
    assert_eq!(v1, v2, "validate JSON must be byte-identical across runs");
    let scen_json = scen_str.replace('\\', "\\\\").replace('"', "\\\"");
    let v1_norm = v1.replace(&scen_json, "/tmp/radair_golden_whatif_scenario.json");
    assert_or_update_golden("sample_validate.json", &v1_norm);
}

#[test]
fn radair_sensor_cli_replay_trend_and_bench_gen() {
    let top_help = run_radair_sensor(&["--help"]);
    assert!(top_help.contains("radair-sensor sensor --replay"));
    let sub_help = run_radair_sensor(&["sensor", "--help"]);
    assert!(sub_help.contains("radair-sensor sensor --iface"));

    let work_dir =
        std::env::temp_dir().join(format!("radair_sensor_cli_golden_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work_dir);
    std::fs::create_dir_all(&work_dir).expect("create temp work dir");

    let trace_path = work_dir.join("bench.pcapng");
    let trace_str = trace_path.to_string_lossy().into_owned();
    let bg_out = run_radair_sensor(&["bench-gen", "--frames", "240", "--out", &trace_str]);
    assert!(bg_out.contains("Generated 240 benchmark frames"));
    assert!(trace_path.exists());

    let log_dir_a = work_dir.join("logs_a");
    let log_dir_b = work_dir.join("logs_b");
    let log_a_str = log_dir_a.to_string_lossy().into_owned();
    let log_b_str = log_dir_b.to_string_lossy().into_owned();

    let rep_a = run_radair_sensor(&[
        "sensor",
        "--replay",
        &trace_str,
        "--interval",
        "2",
        "--max-intervals",
        "2",
        "--out",
        &log_a_str,
        "--deterministic",
    ]);
    let rep_b = run_radair_sensor(&[
        "sensor",
        "--replay",
        "--sample",
        "--interval",
        "5",
        "--max-intervals",
        "2",
        "--out",
        &log_b_str,
        "--deterministic",
    ]);
    assert!(rep_a.contains("2 interval summary"));
    assert!(rep_b.contains("2 interval summary"));

    let trend_a1 = run_radair_sensor(&[
        "trend",
        &log_a_str,
        "--period",
        "daily",
        "--format",
        "json",
        "--deterministic",
    ]);
    let trend_a2 = run_radair_sensor(&[
        "trend",
        &log_a_str,
        "--period",
        "daily",
        "--format",
        "json",
        "--deterministic",
    ]);
    assert_eq!(
        trend_a1, trend_a2,
        "radair-sensor trend JSON must be deterministic across repeated runs"
    );
    assert!(trend_a1.contains("\"period\":\"1970-01-01\",\"windows\":2"));

    let trend_b_csv = run_radair_sensor(&[
        "trend",
        &log_b_str,
        "--period",
        "daily",
        "--format",
        "csv",
        "--deterministic",
    ]);
    assert!(trend_b_csv.contains("1970-01-01,2,"));

    let _ = std::fs::remove_dir_all(&work_dir);
}
