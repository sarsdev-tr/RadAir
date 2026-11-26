# RadAir Fuzzing Targets

Isolated [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) harness for RadAir's untrusted packet, filter, JSON, and WPA/WPA3 decryption decoders (`wifi-core`).

This directory defines its own standalone `[workspace]` so root workspace builds, `Cargo.lock`, and offline license audits (`scripts/license_audit.py`) stay isolated and reproducible.

## Targets

| Target | Surface Exercised |
| :--- | :--- |
| `fuzz_radiotap_ieee80211` | `radiotap_ext::parse_radiotap`, `ieee80211::parse_80211_frame`, `ie::parse_ies` |
| `fuzz_pcap_ingest` | `extract_raw_packets_from_bytes`, `CaptureAnalyzer::ingest_capture_bytes` |
| `fuzz_filter_json` | `filter::FilterQuery::parse`, `json_min::parse_json`, `json_min::escape_json_string` |
| `fuzz_wpa_decrypt` | `crypto_wpa::{decrypt_ccmp_mpdu, decrypt_gcmp_mpdu, aes_key_unwrap, Wpa2Decryptor}` |

## Running

```bash
cargo install cargo-fuzz
rustup toolchain install nightly

# Run any target (ctrl-c to stop; crashes are saved under fuzz/artifacts/)
cargo +nightly fuzz run fuzz_radiotap_ieee80211
cargo +nightly fuzz run fuzz_pcap_ingest
cargo +nightly fuzz run fuzz_filter_json
cargo +nightly fuzz run fuzz_wpa_decrypt
```

Deterministic seeded PRNG adversarial smoke tests covering the same four surfaces also run automatically in CI under `cargo test --workspace` (`crates/wifi-core/src/fuzz_smoke_tests.rs`).
