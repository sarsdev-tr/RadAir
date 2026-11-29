// SPDX-License-Identifier: GPL-3.0-or-later
use std::{fs, process::Command};

#[test]
fn report_commands_preserve_capture_aliases() {
    let dir = tempfile::tempdir().unwrap();
    let capture = dir.path().join("input.pcapng");
    let output = dir.path().join("export");
    let bytes = wifi_core::synth_pcap::generate_sample_pcapng_bytes();
    fs::write(&capture, &bytes).unwrap();
    fs::hard_link(&capture, &output).unwrap();
    for cmd in [
        "analyze",
        "frames",
        "qbss",
        "timeline",
        "unexplained",
        "whatif",
        "vendor-ie",
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_radair"))
            .arg(cmd)
            .arg(&capture)
            .arg("--out")
            .arg(&output)
            .env("XDG_CONFIG_HOME", dir.path())
            .env("APPDATA", dir.path())
            .output()
            .unwrap();
        let error = String::from_utf8_lossy(&result.stderr);
        assert!(
            !result.status.success() && error.contains("same file"),
            "{cmd}: {error}"
        );
        assert_eq!(fs::read(&output).unwrap(), bytes);
        assert_eq!(fs::read(&capture).unwrap(), bytes);
    }
}
