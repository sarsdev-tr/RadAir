// SPDX-License-Identifier: GPL-3.0-or-later
#![no_main]

use libfuzzer_sys::fuzz_target;
use wifi_core::{CaptureAnalyzer, FcsFilterMode, extract_raw_packets_from_bytes};

fuzz_target!(|data: &[u8]| {
    let _ = extract_raw_packets_from_bytes(data);

    let mut analyzer = CaptureAnalyzer::new(FcsFilterMode::AcceptEverything);
    let _ = analyzer.ingest_capture_bytes(data);
});
