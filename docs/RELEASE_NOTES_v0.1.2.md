# RadAir `v0.1.2` Release Notes

**Release Date:** `2026-11-26`  
**License:** `GPL-3.0-or-later` (`383` third-party packages & `4` workspace crates audited via [`scripts/license_audit.py`](../scripts/license_audit.py))  
**Scope:** Fuzzing & adversarial test coverage, volatile key-zeroization hardening, modular crate organization, HiDPI application icons, Cargo MSRV/metadata hygiene, and community/security documentation.

---

## What's New in `v0.1.2`

### Fuzzing & Expanded Adversarial / Unit Coverage
- **Standalone `cargo-fuzz` Harness (`fuzz/`):** Added four isolated fuzz targets under [`fuzz/fuzz_targets/`](../fuzz/README.md) with their own `[workspace]` manifest so root `Cargo.lock` and offline license audits stay unaffected:
  - `fuzz_radiotap_ieee80211` (`parse_radiotap`, `parse_80211_frame`, `parse_ies`)
  - `fuzz_pcap_ingest` (`extract_raw_packets_from_bytes`, `CaptureAnalyzer::ingest_capture_bytes`)
  - `fuzz_filter_json` (`FilterQuery::parse`, `json_min::parse_json`, `escape_json_string`)
  - `fuzz_wpa_decrypt` (`decrypt_ccmp_mpdu`, `decrypt_gcmp_mpdu`, `aes_key_unwrap`, `Wpa2Decryptor`)
- **CI Adversarial Smoke Tests (`crates/wifi-core/src/fuzz_smoke_tests.rs`):** Added deterministic seeded PRNG (`XorShift64`) smoke tests exercising thousands of random, truncated, and bit-flipped packets/queries/ciphertexts on every `cargo test --workspace` run.
- **Expanded Unit Tests (`wifi-core`):** Added targeted boundary and edge-case tests in `airtime.rs` (EHT 320 MHz, VHT 3SS LTFs, HT MCS 32, missing-rate fallback), `ie.rs` (truncated IEs, MBSSID `0x47` inheritance + Non-Inheritance `0xFF` ext `56`, WPA1), `json_min.rs` (control-char roundtrips and malformed JSON rejections), `quality.rs` (exact `High`/`Medium`/`Low` thresholds), `diff.rs` (empty & identical snapshots), and `merge.rs` (empty-source rejection & single-source passthrough).

### Crypto Hardening & Code Modularization
- **Volatile Key Zeroization & Drop Cleanup (`wifi-core::crypto_wpa`):**
  - Replaced `slice::fill` + `black_box` in `zeroize_slice` with `core::ptr::write_volatile` inside a documented `// SAFETY:` block plus a `SeqCst` compiler fence.
  - Implemented `Drop` on `Wpa2Decryptor` to wipe key material automatically on drop, and documented the security model explicitly (table-driven AES S-boxes are designed strictly for offline/passive packet capture decryption).
- **Large File Modularization:**
  - Extracted `crates/wifi-core/src/lib.rs` tests (`2,300+` lines) into `crates/wifi-core/src/tests.rs`.
  - Split `crates/wifi-core/src/crypto_wpa.rs` into `crates/wifi-core/src/crypto_wpa/{mod.rs, primitives.rs, decryptor.rs, tests.rs}` while keeping public exports identical.
  - Extracted `crates/wifi-capture/src/live.rs` tests into `crates/wifi-capture/src/live_tests.rs`.

### Icons, Cargo Hygiene & Documentation
- **HiDPI Application Icons:** Upgraded `assets/radair_icon.png` from `64x64` to an anti-aliased `512x512` RGBA PNG and `assets/radair.ico` to a multi-resolution ICO (`16`, `32`, `48`, `64`, `128`, `256`).
- **Cargo Workspace Hygiene:** Set `rust-version = "1.94"`, corrected `workspace.package.repository` to `https://github.com/sarsdev-tr/RadAir`, and inherited both fields across all four crates (eliminating Cargo's `unused field repository` warning).
- **Security & Community Templates:** Added [`SECURITY.md`](../SECURITY.md), `.github/ISSUE_TEMPLATE/` (`bug_report.yml`, `hardware_report.yml`, `config.yml`), and `.github/PULL_REQUEST_TEMPLATE.md`.
- **Synchronized Docs:** Updated [`README.md`](../README.md) (CI/Release/License/Rust badges, Download Latest Release section, and doc links), [`CHANGELOG.md`](../CHANGELOG.md) (`0.1.2` + `0.1.1` entries, removing stale test-kit script reference), [`docs/TEST_REPORT.md`](TEST_REPORT.md), and `crates/radair/tests/golden/` baselines for `0.1.2`.

---

## Verification Summary (`v0.1.2`)

- `cargo +1.100.0 fmt --all -- --check`: **PASS**
- `cargo +1.100.0 clippy --locked --workspace --all-targets -- -D warnings`: **PASS** (`0` warnings)
- `cargo +1.100.0 clippy --locked --workspace --all-targets --target x86_64-pc-windows-gnu -- -D warnings`: **PASS** (`0` warnings)
- `cargo +1.100.0 check --locked -p radair --no-default-features --bin radair-sensor`: **PASS**
- `cargo +1.100.0 check --locked -p radair --no-default-features --bin radair-sensor --target x86_64-pc-windows-gnu`: **PASS**
- `RUSTDOCFLAGS="-D warnings" cargo +1.100.0 doc --locked --workspace --no-deps`: **PASS** (`0` warnings)
- `python3 scripts/license_audit.py`: **PASS** (`4/4` workspace crates `GPL-3.0-or-later`, `383` third-party packages audited)
- `cargo +1.100.0 test --locked --workspace`: **145 / 145 PASS** (`wifi-core`: `66`, `radair`: `43`, `wifi-capture`: `30`, `wifi-oui`: `4`, `radair-sensor`: `1`, `golden_cli`: `1`)
