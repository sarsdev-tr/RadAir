# Changelog

All notable changes to RadAir are documented in this file.

## [0.2.2] - 2026-11-28

### Highlights
- Made the desktop UI faster and smoother by debouncing filter edits, caching station/cluster and decryption work across frames, and backing the OUI vendor database with `Arc` slices for constant-time clones.
- Added one-click clipboard copy buttons and context menu actions for BSSIDs, SSIDs, OUIs, and raw/decrypted frame hex dumps across the inspector, frame dissector, networks table, and Vendor-IE matrix.
- Fixed enterprise multi-BSSID locally administered APs triggering false Evil Twin alerts, kept time-sliced measurement quality separate from full-trace packet loss, and aligned the WPA3 dissector cipher badge, `F_DATAPAD` hex bounds, What-If inspector, Spectrum panel, and diff `.dwell.csv` loading.
- Fixed `radair-sensor --replay` so `--max-intervals` slices traces into `--interval` time windows and runs log retention pruning.

### Added
- One-click clipboard copy helpers (`copy_text_with_notice`, `compact_copy_button`, `kv_row_copyable`) with status footer feedback across `ui/{widgets.rs,inspector.rs,packets_view.rs,networks_view.rs,vendor_ie_view.rs}`.
- Per-subcommand `--help` / `-h` usage output across `radair` and `radair-sensor` (`headless::subcommand_help`, `sensor::subcommand_help`).
- Headless `egui::Context` UI smoke tests covering all five views, product states, inspector tabs, modals, and keyboard shortcuts (`crates/radair/src/ui/smoke_tests.rs`).
- `radair-sensor` integration tests for `bench-gen`, `sensor --replay`, `trend`, and `--help` in `crates/radair/tests/golden_cli.rs`, plus regression tests for LAA multi-BSSID Evil Twin filtering, sliced quality summaries, filter debouncing, and replay window slicing.

### Changed
- Bumped workspace crates (`wifi-oui`, `wifi-core`, `wifi-capture`, `radair`) to `0.2.2` and refreshed golden CLI version strings (`crates/radair/tests/golden/`).
- Backed `OuiDatabase` with `Arc<[([u8; 3], u16)]>` and `Arc<[(String, String)]>` (`crates/wifi-oui/src/oui_db.rs`), removed unused `serde` dependencies from `wifi-core` and `wifi-capture`, and consolidated duplicate Pcap/PcapNG, crypto, CLI parser, modal, and report-builder code paths.
- Consolidated `/proc` process-tree sampling from `bench_kismet.py` into `scripts/bench_competitors.py --mode live`, removed `bench_kismet.py` and `bench_1m.sh`, consolidated per-release notes into `CHANGELOG.md`, trimmed duplicated tables in `docs/TEST_REPORT.md`, and removed duplicate macOS DMG sample capture and per-platform `SHA256SUMS.txt` steps from `.github/workflows/release.yml`.

### Fixed
- Prevented `has_laa_rogue_coexistence` (`crates/wifi-core/src/observations.rs`) from flagging legitimate enterprise multi-BSSID LAA APs with matching security and MFP capabilities as `EvilTwinSuspect`.
- Added `MeasurementQualitySummary::build_for_slice` (`crates/wifi-core/src/loss.rs`) so time-sliced snapshots do not mix full-capture loss totals with sliced packet counts.
- Updated `crates/radair/src/ui/packets_view.rs` to display the actual cipher label (`GCMP-128` / `GCMP-256` / `CCMP`) instead of a hardcoded WPA2 badge and to account for Radiotap `F_DATAPAD` padding in `compute_mac_header_len`.
- Updated `ui/inspector.rs` to read `what_if_cache` when What-If simulation is active, `ui/spectrum_view.rs` to honor `SelectedEntity::Channel` and time-range slicing in `show_rssi_sparkline`, `state/mod.rs::compare_against_file` to load `.dwell.csv` sidecars, and `sensor.rs::execute_sensor` to slice `--replay` intervals and call `prune_old_sensor_logs`.

## [0.2.1] - 2026-11-27

### Highlights
- Fixed Linux live capture failing before opening the `pkexec` password prompt on systems where `/etc/sudoers.d` grants `NOPASSWD` to an unrelated utility, and deferred capture duration timers until the first packet or channel switch arrives.
- Fixed `radair-sensor` exiting with status `0` when a live adapter disconnects after capture has started, allowing `systemd` (`Restart=on-failure`) to restart the daemon.
- Fixed desktop UI post-capture WPA passphrase entry for captures with Radiotap `F_DATAPAD` padding and PTK-protected Group Key rotations, isolated A-MPDU airtime references per channel, and switched headless CLI file loading to a single PcapNG pass.

### Changed
- Bumped workspace crates (`wifi-oui`, `wifi-core`, `wifi-capture`, `radair`) to `0.2.1` and refreshed golden CLI version strings (`crates/radair/tests/golden/`).
- Decoded Radiotap headers once per frame via `parse_80211_frame_with_radiotap` and stopped falling back to `self.prev_ampdu_ref` across channels when `ch.1 > 0` (`crates/wifi-core/src/ieee80211.rs`, `crates/wifi-core/src/lib.rs`).
- Unified Pcap and PcapNG stream parsing in `wifi_core::visit_capture_reader` with `read_exact` and `MAX_PCAPNG_INTERFACES = 256` across `visit_capture_frames` and `merge::read_source_packets` (`crates/wifi-core/src/lib.rs`, `crates/wifi-core/src/merge.rs`, `crates/wifi-capture/src/offline.rs`).
- Switched `load_state_sync` to single-pass `read_file_packets_with_meta`, switched capped `dwell_segments` eviction to bulk `drain(..drop_n)`, and factored shared `CommonCliFlags` and `push_raw_packet_in_memory` helpers (`crates/wifi-core/src/lib.rs`, `crates/radair/src/headless.rs`, `crates/radair/src/state/worker.rs`).
- Updated documentation (`README.md`, `SECURITY.md`, `docs/TEST_REPORT.md`, `docs/RELEASE_NOTES_v0.2.1.md`).

### Fixed
- Fixed Linux `sudo -n` preflight (`sudo_list_grants_nopass_for_exe` and `can_run_sudo_nopass`) so systems with unrelated `NOPASSWD` rules fall back to `pkexec` instead of failing immediately (`crates/wifi-capture/src/live.rs`).
- Deferred capture duration countdowns until the first packet or channel switch in headless capture and sensor interval `0`, and called `reset_signal_stop()` before capture watcher setup (`crates/wifi-capture/src/offline.rs`, `crates/wifi-capture/src/multi_local.rs`).
- Preserved live capture errors on later sensor intervals or after receiving packets so `radair-sensor` exits non-zero instead of treating fatal disconnects as clean EOF (`crates/wifi-capture/src/offline.rs`).
- Reused `CaptureAnalyzer::observe_eapol_from_raw_frame` in `RadAirState::apply_wpa_psk` so retroactive passphrase entry handles `F_DATAPAD` padding and PTK-protected EAPOL Group Key rotation (`crates/wifi-core/src/lib.rs`, `crates/radair/src/state/worker.rs`).
- Added regression tests covering mixed `sudoers` `NOPASSWD` rules, late sensor disconnect errors, `F_DATAPAD` + protected GTK replay in `apply_wpa_psk`, and cross-channel `ampdu_ref` isolation plus PcapNG IDB limits.

## [0.2.0] - 2026-11-27

### Added
- Pure-Rust Windows resource script `crates/radair/build.rs` embedding `assets/radair.ico` on `windows` + `msvc` builds.
- Continuous headless sensor capture via `offline::run_headless_sensor_stream` and `--max-days` log retention pruning (default `30` days) in `radair` and `radair-sensor`.
- Inline `CaptureEvent::FileMetadata` delivery across offline readers, stdio capture framing (tag `6`), and GUI capture workers.
- Regression tests across `wifi-core`, `wifi-capture`, and `radair` covering `F_DATAPAD` decryption, data-only unknown security, isolated channel What-If deltas, quoted filter tokens, `PcapTimeval` / signal / metadata framing, Linux capabilities / USB recovery chains, strict headless CLI validation, ring sequence recovery, and OUI overrides.

### Changed
- Bumped workspace crates (`wifi-oui`, `wifi-core`, `wifi-capture`, `radair`) to `0.2.0` and updated deterministic CLI golden outputs (`crates/radair/tests/golden/`).
- Separated Radiotap A-MPDU preamble tracking (`prev_ampdu_ref_by_ch`) by `(Band, channel)` and included `Band` in multi-adapter `MergeDedupKey`.
- Switched GUI capture transitions to non-blocking `shutdown_worker_async()` and updated `radair-sensor.service` to run with `DynamicUser=yes`.
- Updated `SECURITY.md`, `docs/RELEASE_SIGNING.md` (`--ignore-missing` / `Test-Path` checks and optional GPG clarification), `docs/TEST_REPORT.md`, `start_radair.sh`, `start_radair.cmd`, and `.github/workflows/release.yml` (`generate_release_notes: false`).

### Fixed
- Stripped Radiotap `F_DATAPAD` padding before 802.11 parsing and Protected EAPOL inspection while preserving airtime accounting.
- Kept data-only BSSIDs at `SecurityLevel::Unknown`, clamped What-If reduction percentages to `0.0..=100.0`, preserved literal quoted free-text tokens like `"Corp:5G"` in the Filter DSL, and kept inverted time slices empty.
- Fixed Unix `poll` + `pcap_breakloop` shutdown races, Windows channel `> 255` and `ERROR_NOT_SUPPORTED` (`50`) hopper failures, macOS `/dev/bpf*` `EBUSY` skipping and deprecated `airport` rejection, STA COM initialization on Windows elevation, and Linux `CapEff`/`CapAmb` + sibling-safe USB recovery + monitor teardown rollback.
- Fixed stacked 64 KiB buffer overflow risk in PcapNG scanning, capped `MAX_PCAPNG_INTERFACES` at `256`, handled `ENOSPC` staged spill rollback, recovered existing ring file sequence numbers, bounded SSH/worker stderr buffers, removed a panic path in `parse_multi_sensor_specs`, and adjusted `selected_packet_idx` during GUI packet ring eviction.
- Enforced exit code `2` on unknown CLI flags, strict `--policy` and `--format` parsing across CLI and sensor subcommands, `--no-header-comments` CSV suppression, and Windows `AttachConsole` gating for GUI launches.

### Security
- Replaced `String` + `unsafe { as_bytes_mut() }` key storage in `MacPseudonymizer` (`crates/wifi-core/src/provenance.rs`) with `Vec<u8>` zeroized safely via `zeroize_slice`.
- Required explicit `uid == 0` checks and port-scoped `usb-recover:vid:pid:port` identifiers for Linux USB adapter recovery, restricted multi-local capture files/dirs to `0o600` / `0o700`, and enforced forged zero-MIC rejection in EAPOL M3 tests.

## [0.1.2] - 2026-11-26

### Added
- **Isolated `cargo-fuzz` Harness (`fuzz/`):** Added four standalone fuzz targets (`fuzz_radiotap_ieee80211`, `fuzz_pcap_ingest`, `fuzz_filter_json`, `fuzz_wpa_decrypt`) with an isolated `[workspace]` manifest and [`fuzz/README.md`](fuzz/README.md).
- **Seeded Adversarial Smoke & Unit Tests (`wifi-core`):** Added `crates/wifi-core/src/fuzz_smoke_tests.rs` (deterministic xorshift64 fuzz smoke tests running on every `cargo test --workspace`) plus targeted edge-case unit tests in `airtime.rs`, `ie.rs`, `json_min.rs`, `quality.rs`, `diff.rs`, and `merge.rs` (`145 / 145` workspace tests passing).
- **Community & Security Governance:** Added [`SECURITY.md`](SECURITY.md) (disclosure policy + offline passive decryption / privilege boundary notes), `.github/ISSUE_TEMPLATE/` (`bug_report.yml`, `hardware_report.yml`, `config.yml`), and `.github/PULL_REQUEST_TEMPLATE.md`.
- **Release Docs & Badges:** Added CI/Release/License/Rust badges and a **Download Latest Release** section in `README.md`, `docs/RELEASE_NOTES_v0.1.2.md`, and updated `docs/TEST_REPORT.md` to `v0.1.2`.

### Changed
- **Cargo Workspace Metadata Hygiene:** Fixed `workspace.package.repository` URL casing (`https://github.com/sarsdev-tr/RadAir`), added `rust-version = "1.94"`, and inherited `repository.workspace = true` / `rust-version.workspace = true` across all four workspace crates (eliminating Cargo's `unused field repository` warning).
- **Module Organization:** Split `crates/wifi-core/src/lib.rs` inline tests into `crates/wifi-core/src/tests.rs`, `crates/wifi-core/src/crypto_wpa.rs` into `crates/wifi-core/src/crypto_wpa/{mod.rs,primitives.rs,decryptor.rs,tests.rs}`, and `crates/wifi-capture/src/live.rs` tests into `crates/wifi-capture/src/live_tests.rs`.
- **HiDPI Application Icons:** Upgraded `assets/radair_icon.png` from `64x64` to an anti-aliased `512x512` RGBA PNG and `assets/radair.ico` to a multi-resolution ICO (`16`, `32`, `48`, `64`, `128`, `256`).

### Security
- **Volatile Key Zeroization & Drop Cleanup (`wifi-core::crypto_wpa`):** Hardened `zeroize_slice` with `core::ptr::write_volatile` + `SeqCst` compiler fence, implemented `Drop` on `Wpa2Decryptor` to wipe key material automatically, and documented the offline/passive AES S-box security model.

## [0.1.1] - 2026-11-26

### Fixed
- **802.11 PHY, Parsing & Analytics (`wifi-core`):** Fixed PcapNG `if_tsresol` scaling and time-slice boundaries, removed non-test `.unwrap()`/`.expect()`/`panic!()` paths, rewrote `json_min` string escaping in linear time, corrected VHT/HE/EHT rate and preamble math, fixed Radiotap FHSS alignment and MBSSID (`0x47`) / Non-Inheritance (`0xFF` ext `56`) parsing, calibrated WIDS / roaming exclusions, and fixed 95% bootstrap CI percentile indices.
- **WPA2/WPA3 Decryption (`wifi-core::crypto_wpa`):** Stack-allocated SHA-1/HMAC-SHA1 buffers, precomputed AES round keys, WPA3-SAE AKM 8 (`key_version == 0`) CMAC/HMAC verification, strict CCMP/GCMP AAD/nonce checks, KeyID-indexed GTK lookup, and key redaction in `Debug`.
- **Studio UI, CLI & Capture Hardening:** Fixed Kleene 3-valued filter negation, 2.4 GHz 40 MHz bonded center offsets, virtualized hex dissector scrolling, headless `RadAirState::new_headless` isolation, Windows CLI `AttachConsole`, strict Linux/SSH/config (`0o700`/`0o600`) privilege & FFI boundaries, and recursive-descent SPDX boolean evaluation in `scripts/license_audit.py`.
- **Windows Clippy Hygiene:** Resolved Windows-only Clippy warnings in `crates/wifi-capture/src/radio_win.rs` and `crates/radair/src/config.rs`.

## [0.1.0-beta.1] - 2026-11-25

### Added
- **IEEE 802.11 PHY Airtime & Measurement Advisor (`wifi-core`):**
  - Microsecond PHY duration calculation across `11a/b/g/n/ac/ax/be` (including shared A-MPDU preamble accounting and IEEE 802.11ax HE SU/ER-SU verification vectors).
  - Squarified Airtime Treemap with drill-down (`All Channels -> Channel -> Physical AP -> BSSID -> Station`), measurement confidence badges (`High`/`Medium`/`Low`), and Explain Mode metric explanations.
  - Dwell-normalized **What-If Airtime Simulator** with deterministic bootstrap confidence intervals, scenario JSON export, and Before/After validation (`radair whatif`, `radair validate`).
  - **Unexplained Occupancy** analyzer (`QBSS Load` median minus computed 802.11 PHY airtime), 2.4/5/6 GHz channel-overlap spectral graph, and CCI/ACI interference matrix.
  - **`0xDD` Vendor-IE Mutation Lab:** Tracks byte-level changes (`[MUTATING]`, `[STATIC]`, `ZeroPadding`), Shannon entropy (`0.0-8.0` bits/byte), ASCII extraction, and TLV decoding.
  - Secondary inspection: 16 RF/WIDS rules with Policy Profiles and rogue allowlists, pure-Rust CCMP-128 / GCMP-128 / GCMP-256 decryption (`PSK`/`PMK`/`TK`), Filter DSL v2, and Station Forensics (`11k/11v/11r`, LAA IE fingerprinting).
- **Headless CLI & Unattended Sensor (`radair`, `radair-sensor`):**
  - Headless subcommands: `analyze`, `diff`, `frames`, `qbss`, `timeline`, `unexplained`, `whatif`, `validate`, `vendor-ie`, `capture`, `capture-multi`, `merge`, `bench-gen`, `sensor`, `trend`.
  - O(1)-memory streaming per-frame CSV/JSONL export with `1:1` `frame_no` alignment to Wireshark `frame.number` and optional HMAC-SHA256 MAC pseudonymization.
  - GUI-free `radair-sensor` binary (`--no-default-features`) and `packaging/radair-sensor.service` for Linux / ARM64 (`aarch64`) unattended deployment.
- **Validation, Consolidated Reports, Reference Scripts & Release Signing:**
  - `scripts/compare_wireshark.py`, `scripts/ap_survey_logger.sh`, `scripts/compare_reference.py`, `scripts/vendor_ie_fp_rate.py`, `scripts/bench_1m.sh`, `scripts/bench_competitors.py`, and `scripts/bench_kismet.py`.
  - `docs/ACCURACY.md`, `docs/PERFORMANCE.md`, `docs/HARDWARE_MATRIX.md`, `docs/TEST_REPORT.md` (consolidated cross-platform & residential field test report), `docs/RELEASE_NOTES_v0.1.0-beta.1.md`, and `docs/RELEASE_SIGNING.md`.
  - GitHub Actions release workflow (`.github/workflows/release.yml`) building Windows `.exe`/`.zip`, Linux `.deb`/`.tar.gz` (with `radair-sensor`), and macOS Universal `.dmg`, with automatic SLSA/Sigstore build provenance attestation (`actions/attest-build-provenance@v2`), secret-gated Windows Authenticode (`signtool.exe`), macOS Developer ID + `notarytool` notarization, and optional detached GPG checksum signing (`SHA256SUMS.txt.asc`).
- **Licensing & Governance:**
  - Licensed under `GPL-3.0-or-later` with SPDX headers, `THIRD_PARTY_NOTICES.md`, `CONTRIBUTING.md`, and automated `scripts/license_audit.py` (`383` packages verified).

### Changed
- Added `[profile.release]` (`opt-level = 3`, `lto = "thin"`, `strip = "symbols"`) to reduce release binary sizes (`radair` `14.81 MiB` [`15,524,864 B`], `radair-sensor` `3.09 MiB` [`3,240,064 B`], `radair.exe` `9.49 MiB` [`9,951,744 B`], macOS Universal `8.68 MiB` [`9,100,912 B`]) without compromising runtime throughput or panic unwind RAII monitor-mode restoration.
- Standardized package, launcher scripts, and CI workflow references to `radair`.

### Fixed
- **`--anonymize-macs` Observation & Diff Text Leakage:** Added `anonymize_macs_in_text` in `wifi-core/src/provenance.rs` and applied it across HTML/Markdown/JSON/CSV audit observation builders (`reports.rs`) and `diff.rs` reports so `--anonymize-macs --keep-oui` leaks zero raw individual MACs anywhere in output text.
- **`radair validate --anonymize-macs` Entity Matching:** Updated `validate_what_if_before_after` in `what_if.rs` to pseudonymize scenario predictions consistently with anonymized before/after traces without leaking raw MACs.
- **Adjacent-Channel Hopper Beacon Bleed (`12 -> 0` False Evil-Twin Alerts):** Added `ParsedFrame::beacon_advertised_channel()` using authoritative Beacon IE `DS Parameter Set` / `HT Operation` primary channels across `BssidMetadata`, `buckets.rs`, and `QbssSeriesStore`, eliminating all `12 -> 0` hopper Evil-Twin false positives on `real_survey_all` and preventing cross-channel QBSS bleed.
- **Graceful `BrokenPipe` (`rc=0`) Handling:** Handled `ErrorKind::BrokenPipe` cleanly in `main.rs`, `sensor_bin.rs`, and streaming `headless.rs` exports so piping CLI commands (e.g., `| head`) exits cleanly with code `0`.
- **Headless Capture Disk-Full Cleanup Safety:** Ordered `rx` channel drop before `worker.join()` on `writer.append_packet` errors in `run_headless_capture_to_file` (`offline.rs`) to guarantee clean monitor-mode restoration without deadlock.
- **Windows `ERROR_NOT_SUPPORTED (50)` Passive Fallback & PS 5.1 Reporting:** Suppressed redundant retry/bogus switch events on Windows Error `50`, exited channel hopper cleanly with a non-fatal warning to continue passive current-channel Npcap capture (`4,420` live frames / `894.6 KB` verified on MT7612U), and ensured Windows PowerShell 5.1 GUI/functional test runners capture exact exit codes (`9/9 PASS`).
- **Provenance Markdown SHB Hardware & Interface:** Rendered `pcapng_shb_hardware` adapter fallback and `pcapng_if_name` in `ProvenanceMetadata::to_markdown_block`.

### Verified vs. Pending Hardware Scope
- **Verified:** `127 / 127` workspace & golden tests (`0` Clippy warnings on Linux and `x86_64-pc-windows-gnu`), `383`-package `LICENSE AUDIT PASSED`, Linux `MT7612U` (`mt76x2u`) live monitor (`2.4 GHz` / `5 GHz` +DFS), `Kismet 2026.10.R1` process-tree benchmark, `86,591`-frame anonymized residential field traces (`5 GHz CH 64` idle/load + all-band hopper) with `tshark 4.2.2` calibration, macOS Apple M2 `11/11 PASS` + `1M` offline/GUI benchmarks, and Windows 11 `9/9 PASS` + `1M` offline (`6.46 s` analyze, `154,727` fps) / GUI (`0%` idle CPU) + live `Error 50` passive fallback (`4,420` frames, `Experimental`).
- **Pending Physical Hardware Verification:** `6 GHz` / `802.11ax` live capture (`MT7921AU`), multi-NIC concurrent arrays (`capture-multi`), physical OpenWrt `iw survey` correlation, and Raspberry Pi field deployment (software, unit tests, and automation scripts implemented; physical hardware not available).
