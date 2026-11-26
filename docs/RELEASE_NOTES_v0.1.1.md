# RadAir `v0.1.1` Release Notes

**Release Date:** `2026-11-26`  
**License:** `GPL-3.0-or-later` (`383` third-party packages & `4` workspace crates audited via [`scripts/license_audit.py`](../scripts/license_audit.py))  
**Scope:** Maintenance & audit hardening release across 802.11 PHY/IE analytics, WPA2/WPA3 decryption, capture privilege/FFI safety, Studio UI/CLI filtering, and release CI gates.

---

## Bug Fixes

### 802.11 PHY, Parsing & Analytics (`wifi-core`)
- **PcapNG Timestamp Resolution (`if_tsresol`):** Scaled `if_tsresol` correctly (including default `10^-6` and `10^-9` ns interfaces) and fixed time-slice boundary accounting so duration and utilization match across timestamp precisions.
- **Zero Production Panics:** Removed non-test `.unwrap()` / `.expect()` / `panic!()` / `unreachable!()` paths across core parsers, `merge`, `loss`, `quality`, `unexplained`, `buckets`, `treemap`, `what_if`, `diff`, and `prescription`.
- **O(N^2) JSON Escaping:** Rewrote `json_min` string escaping in linear time.
- **VHT / HE / EHT Rates & Airtime:** Fixed `vht_kbps` / `he_kbps` 20 MHz wildcard fallback and explicit 160 MHz entries, corrected `eht_kbps` MCS 14/15 divisors, and fixed VHT Table 21-13 LTF preamble count (`36 + 4 * vht_ltfs`).
- **Radiotap & 6 GHz IE Inheritance:** Fixed Radiotap Bit 4 (FHSS) 1-byte alignment, preserved primary RSSI/noise/antenna fields, resolved `he_6ghz_primary_channel`, implemented MBSSID (`0x47`) RSN/WPA1 inheritance with Non-Inheritance (`0xFF` ext `56`) exclusion of `0x30`, and prevented truncated IEs from overwriting confirmed security levels.
- **WIDS, Roaming & What-If Calibration:** Required `>= 2.0%` channel utilization before flagging `HighMgmtOverhead` (eliminating false 100% warnings on near-idle channels), disambiguated `SecurityMismatch` titles per `(BSSID, security)`, exempted allowlisted APs in `EvilTwinSuspect`, excluded roaming status codes `76`/`126`, updated beacon/packet counts accurately in `what_if`, and fixed 95% bootstrap CI percentile indices (`2.5%` / `97.5%`).

### WPA2 / WPA3 Decryption (`wifi-core::crypto_wpa`)
- Replaced heap allocations in `sha1` / `hmac_sha1` with stack buffers and precomputed AES round keys (`aes128_*_with_rk` / `aes256_encrypt_with_rk`).
- Verified EAPOL M2 candidates with both CMAC and HMAC-SHA256 for `key_version == 0` (WPA3-SAE AKM 8).
- Enforced frame-type/Protected-bit/length checks in CCMP/GCMP AAD & nonce construction, added Group Key M1 verification and `(MacAddr, u8)` KeyID-indexed GTK lookup, zeroized key material (`zeroize_slice`), and redacted sensitive fields in `Debug`.

### Studio UI, Filtering & Headless CLI (`radair`)
- **Consistent 3-Valued Kleene Filtering:** Fixed `-ssid:"..."` / `!"..."` quote tokenization and replaced double-negated filter evaluation with `FilterQuery::eval_kleene` across BSSID, Station (`networks_view`), Vendor-IE, Packet, and headless `frames` views.
- **Spectrum & Dissector UI:** Added `+/-10 MHz` center-frequency offset for 2.4 GHz 40 MHz bonded channels, removed forced empty-band switching, read cached `state.unexplained` with `effective_dwell_segments()`, replaced hardcoded `100` confidence with `confidence_for_channel`, and virtualized the hex dissector via `ScrollArea::show_rows`.
- **Headless CLI Isolation & Validation:** Isolated headless commands via `RadAirState::new_headless`, rejected non-finite `--retry-cap` and empty/invalid `--psk` inputs, scoped `timeline` / `unexplained` outputs to filtered channels, attached parent console output on Windows CLI invocations (`AttachConsole`), and added `--sample-out PATH` to `bench-gen`.
- **Report Safety & CSV Alignment:** Centralized CommonMark `md_code_span` / `sanitize_md_inline` escaping and aligned `STATION_IE_CLUSTER` CSV columns.

---

## Security & Capture Hardening (`wifi-capture`, `radair`)

- **Capture Privileges & Rollback:** Added `has_capture_privileges()`, strict `"."` / `width_iw_token` interface allowlists, and `managed` + `nmcli` rollback if Linux monitor bring-up fails.
- **Windows & UNIX FFI Safety:** Resolved Windows `System32` explicitly (`GetSystemDirectoryW` + `LOAD_LIBRARY_SEARCH_SYSTEM32` for `wlanapi.dll`, `shell32.dll`, `wpcap.dll`), added `libpcap.so.1` / `musl` / `netbsd` `PcapTimeval` compatibility, bounded `caplen`/`ts` in `pump_live_packets`, ordered `PcapHandleGuard` drop before monitor restore, and added UNIX signal stop handling (`SIGINT`/`SIGTERM`) across live/sensor captures.
- **Remote SSH & Config Permissions:** Tightened `is_safe_ssh_target` (rejecting `ssh://@host`, passing `--` before `user_host`, bringing down temp monitor links cleanly), enforced `0o700` / `0o600` UNIX config permissions on `save_to_path`, and hardened `radair-sensor.service` (`PrivateTmp=yes`, `ProtectHome=yes`, `UMask=0077`).

---

## CI, Licensing & Assets

- Replaced flat token matching in [`scripts/license_audit.py`](../scripts/license_audit.py) with a recursive-descent boolean SPDX expression evaluator (`OR`, `/`, `AND`, parentheses, `WITH`) and `--offline --locked` metadata resolution.
- Hardened [`.github/workflows/release.yml`](../.github/workflows/release.yml) `validate` (`radair-sensor --no-default-features`, `RUSTDOCFLAGS="-D warnings" cargo doc`, `license_audit.py`) and `bundle` (`RADAIR_GIT_COMMIT` + `LICENSE` and `THIRD_PARTY_NOTICES.md` included in Windows/Linux/macOS archives).
- Regenerated `assets/sample_capture.pcapng` and refreshed `crates/radair/tests/golden/` deterministic baselines.

---

## Verification Summary (`v0.1.1`)

- `cargo fmt --all -- --check`: **PASS**
- `cargo clippy --offline --locked --workspace --all-targets -- -D warnings`: **PASS** (`0` warnings)
- `cargo check --offline --locked -p radair --no-default-features --bin radair-sensor`: **PASS**
- `RUSTDOCFLAGS="-D warnings" cargo doc --offline --locked --workspace --no-deps`: **PASS** (`0` warnings)
- `python3 scripts/license_audit.py`: **PASS** (`4/4` workspace crates `GPL-3.0-or-later`, `383` third-party packages audited)
- `cargo test --offline --locked --workspace`: **132 / 132 PASS** (`wifi-core`: `53`, `radair`: `43`, `wifi-capture`: `30`, `wifi-oui`: `4`, `radair-sensor`: `1`, `golden_cli`: `1`)
