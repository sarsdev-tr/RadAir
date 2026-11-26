// SPDX-License-Identifier: GPL-3.0-or-later
#![no_main]

use libfuzzer_sys::fuzz_target;
use wifi_core::{
    filter::FilterQuery,
    json_min::{escape_json_string, parse_json},
};

fuzz_target!(|data: &[u8]| {
    let lossy = String::from_utf8_lossy(data);
    let q = FilterQuery::parse(&lossy);
    let _ = q.is_empty();
    let _ = q.has_packet_level_predicates();

    let escaped = escape_json_string(&lossy);
    let wrapped = format!("\"{escaped}\"");
    let _ = parse_json(&wrapped);

    if let Ok(s) = std::str::from_utf8(data) {
        let _ = parse_json(s);
    }
});
