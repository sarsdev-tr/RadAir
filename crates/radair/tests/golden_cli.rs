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

fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("golden")
}

fn run_radair(args: &[&str]) -> String {
    let seq = GOLDEN_ENV_SEQ.fetch_add(1, Ordering::Relaxed);
    let iso =
        std::env::temp_dir().join(format!("radair_golden_env_{}_{}", std::process::id(), seq));
    let _ = std::fs::remove_dir_all(&iso);
    let _ = std::fs::create_dir_all(&iso);
    let out = Command::new(radair_bin())
        .args(args)
        .env("HOME", &iso)
        .env("XDG_CONFIG_HOME", &iso)
        .env("APPDATA", &iso)
        .output()
        .expect("spawn radair binary");
    let _ = std::fs::remove_dir_all(&iso);
    assert!(
        out.status.success(),
        "radair {:?} failed (status {:?}): {}",
        args,
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("valid utf8 stdout")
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
