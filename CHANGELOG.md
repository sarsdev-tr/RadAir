# Changelog

All notable changes to RadAir are documented in this file.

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
- Fixed stale `wifi-studio` binary references to `radair` in `start_radair.sh`, `start_radair.cmd`, `WINDOWS_TEST_PLAN.md`, and `.github/workflows/release.yml`.

### Fixed
- **`--anonymize-macs` Observation & Diff Text Leakage:** Added `anonymize_macs_in_text` in `wifi-core/src/provenance.rs` and applied it across HTML/Markdown/JSON/CSV audit observation builders (`reports.rs`) and `diff.rs` reports so `--anonymize-macs --keep-oui` leaks zero raw individual MACs anywhere in output text.
- **`radair validate --anonymize-macs` Entity Matching:** Updated `validate_what_if_before_after` in `what_if.rs` to pseudonymize scenario predictions consistently with anonymized before/after traces without leaking raw MACs.
- **Adjacent-Channel Hopper Beacon Bleed (`12 -> 0` False Evil-Twin Alerts):** Added `ParsedFrame::beacon_advertised_channel()` using authoritative Beacon IE `DS Parameter Set` / `HT Operation` primary channels across `BssidMetadata`, `buckets.rs`, and `QbssSeriesStore`, eliminating all `12 -> 0` hopper Evil-Twin false positives on `real_survey_all` and preventing cross-channel QBSS bleed.
- **Graceful `BrokenPipe` (`rc=0`) Handling:** Handled `ErrorKind::BrokenPipe` cleanly in `main.rs`, `sensor_bin.rs`, and streaming `headless.rs` exports so piping CLI commands (e.g., `| head`) exits cleanly with code `0`.
- **Headless Capture Disk-Full Cleanup Safety:** Ordered `rx` channel drop before `worker.join()` on `writer.append_packet` errors in `run_headless_capture_to_file` (`offline.rs`) to guarantee clean monitor-mode restoration without deadlock.
- **Windows `ERROR_NOT_SUPPORTED (50)` Passive Fallback & PS 5.1 Reporting:** Suppressed redundant retry/bogus switch events on Windows Error `50`, exited channel hopper cleanly with a non-fatal warning to continue passive current-channel Npcap capture (`4,420` live frames / `894.6 KB` verified on MT7612U), and added `$null = $proc.Handle` in `scripts/build_test_kit.py` (`Measure-GuiApp` and functional checks) so Windows PowerShell 5.1 captures exact exit codes (`9/9 PASS`).
- **Provenance Markdown SHB Hardware & Interface:** Rendered `pcapng_shb_hardware` adapter fallback and `pcapng_if_name` in `ProvenanceMetadata::to_markdown_block`.

### Verified vs. Pending Hardware Scope
- **Verified:** `127 / 127` workspace & golden tests (`0` Clippy warnings on Linux and `x86_64-pc-windows-gnu`), `383`-package `LICENSE AUDIT PASSED`, Linux `MT7612U` (`mt76x2u`) live monitor (`2.4 GHz` / `5 GHz` +DFS), `Kismet 2026.10.R1` process-tree benchmark, `86,591`-frame anonymized residential field traces (`5 GHz CH 64` idle/load + all-band hopper) with `tshark 4.2.2` calibration, macOS Apple M2 `11/11 PASS` + `1M` offline/GUI benchmarks, and Windows 11 `9/9 PASS` + `1M` offline (`6.46 s` analyze, `154,727` fps) / GUI (`0%` idle CPU) + live `Error 50` passive fallback (`4,420` frames, `Experimental`).
- **Pending Physical Hardware Verification:** `6 GHz` / `802.11ax` live capture (`MT7921AU`), multi-NIC concurrent arrays (`capture-multi`), physical OpenWrt `iw survey` correlation, and Raspberry Pi field deployment (software, unit tests, and automation scripts implemented; physical hardware not available).
