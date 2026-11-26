// SPDX-License-Identifier: GPL-3.0-or-later
#![no_main]

use libfuzzer_sys::fuzz_target;
use wifi_core::{ie::parse_ies, ieee80211::parse_80211_frame, radiotap_ext::parse_radiotap};

fuzz_target!(|data: &[u8]| {
    let _ = parse_radiotap(data);
    let _ = parse_80211_frame(data, 1_000_000, None);
    let _ = parse_80211_frame(data, 1_000_000, Some(42));
    let _ = parse_ies(data, false);
    let _ = parse_ies(data, true);
});
