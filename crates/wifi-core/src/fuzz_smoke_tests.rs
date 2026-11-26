// SPDX-License-Identifier: GPL-3.0-or-later
//! Deterministic seeded PRNG adversarial smoke tests exercising RadAir's parsers,
//! PCAP/PCAPNG ingest, Filter DSL / JSON parser, and WPA2/WPA3 decryption paths.

use crate::{
    CaptureAnalyzer, FcsFilterMode,
    crypto_wpa::{Wpa2Decryptor, aes_key_unwrap, decrypt_ccmp_mpdu, decrypt_gcmp_mpdu},
    extract_raw_packets_from_bytes,
    filter::FilterQuery,
    ie::parse_ies,
    ieee80211::parse_80211_frame,
    json_min::{escape_json_string, parse_json},
    model::MacAddr,
    radiotap_ext::parse_radiotap,
    synth_pcap::generate_sample_pcapng_bytes,
};

struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn fill_bytes(&mut self, buf: &mut Vec<u8>, max_len: usize) {
        buf.clear();
        let len = (self.next_u64() as usize) % (max_len + 1);
        buf.reserve(len);
        for _ in 0..len {
            buf.push((self.next_u64() & 0xFF) as u8);
        }
    }
}

#[test]
fn adversarial_radiotap_80211_and_ie_never_panic() {
    let mut rng = XorShift64(0x9E37_79B9_7F4A_7C15);
    let mut buf = Vec::new();
    for iter in 0..2_500usize {
        rng.fill_bytes(&mut buf, 384);
        if iter % 4 == 0 && buf.len() >= 4 {
            // Bias some inputs toward valid Radiotap v0 header + plausible lengths
            buf[0] = 0;
            buf[1] = 0;
        }
        let _ = parse_radiotap(&buf);
        let _ = parse_80211_frame(&buf, 1_000_000 + iter as u64, Some(iter as u32));
        let _ = parse_ies(&buf, iter % 2 == 0);
    }
}

#[test]
fn adversarial_pcap_ingest_and_mutated_sample_never_panic() {
    let mut rng = XorShift64(0xD1B5_4A32_D192_ED03);
    let mut buf = Vec::new();
    for _ in 0..1_200 {
        rng.fill_bytes(&mut buf, 512);
        let _ = extract_raw_packets_from_bytes(&buf);
        let mut analyzer = CaptureAnalyzer::new(FcsFilterMode::AcceptEverything);
        let _ = analyzer.ingest_capture_bytes(&buf);
    }

    // Mutate slices of the real synthetic sample PCAPNG to exercise truncated/corrupt blocks
    let sample = generate_sample_pcapng_bytes();
    for cut in [0usize, 1, 8, 28, 64, 128, 512, 4096] {
        let slice = &sample[..cut.min(sample.len())];
        let _ = extract_raw_packets_from_bytes(slice);
        let mut analyzer = CaptureAnalyzer::new(FcsFilterMode::AcceptValidOnly);
        let _ = analyzer.ingest_capture_bytes(slice);
    }
    for flip in 0..150usize {
        let mut mutated = sample[..sample.len().min(8192)].to_vec();
        let idx = (rng.next_u64() as usize) % mutated.len();
        mutated[idx] ^= (1u8).wrapping_shl((flip % 8) as u32);
        let _ = extract_raw_packets_from_bytes(&mutated);
        let mut analyzer = CaptureAnalyzer::new(FcsFilterMode::AcceptEverything);
        let _ = analyzer.ingest_capture_bytes(&mutated);
    }
}

#[test]
fn adversarial_filter_dsl_and_json_parser_never_panic() {
    let mut rng = XorShift64(0x94D0_49BB_1331_11EB);
    let alphabet = b"abcdefghijklmnopqrstuvwxyz0123456789:\"!|-()<>= {}[]\\,./\n\t\x00";
    let mut s = String::new();
    for _ in 0..2_000 {
        s.clear();
        let len = (rng.next_u64() as usize) % 160;
        for _ in 0..len {
            let ch = alphabet[(rng.next_u64() as usize) % alphabet.len()];
            s.push(ch as char);
        }
        let q = FilterQuery::parse(&s);
        let _ = q.is_empty();
        let _ = q.has_packet_level_predicates();

        let _ = parse_json(&s);
        let escaped = escape_json_string(&s);
        let roundtrip = format!("\"{escaped}\"");
        let parsed = parse_json(&roundtrip).expect("escaped string must always parse as JSON");
        assert_eq!(parsed.as_str(), Some(s.as_str()));
    }
}

#[test]
fn adversarial_wpa_decrypt_and_key_unwrap_never_panic() {
    let mut rng = XorShift64(0xBF58_476D_1CE4_E5B9);
    let mut buf = Vec::new();
    let tk16 = [0x11u8; 16];
    let tk32 = [0x22u8; 32];
    let bssid = MacAddr([0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01]);
    let sta = MacAddr([0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x02]);

    let mut dec = Wpa2Decryptor::default();
    dec.set_passphrase("FuzzLab", "radair2026");
    dec.register_tk(bssid, sta, tk16);

    for i in 0..1_500 {
        rng.fill_bytes(&mut buf, 256);
        if i % 3 == 0 && buf.len() >= 26 {
            // Bias toward Protected Data frame FC
            buf[0] = 0x08;
            buf[1] = 0x41;
        }
        let _ = decrypt_ccmp_mpdu(&buf, &tk16);
        let _ = decrypt_gcmp_mpdu(&buf, &tk16);
        let _ = decrypt_gcmp_mpdu(&buf, &tk32);
        let _ = aes_key_unwrap(&tk16, &buf);
        dec.observe_mpdu(&buf, Some(bssid), Some(sta));
        let _ = dec.try_decrypt_frame(&buf);
    }
}
