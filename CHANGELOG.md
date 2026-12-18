# Changelog

All notable changes to RadAir are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.0] - 2026-12-18

### Highlights

- Long sensor replays write finished intervals straight to the daily log instead of holding every window in memory.
- PCAPNG readers check block sizes and interface table limits before allocating memory for incoming packets.
- Privileged Linux and macOS capture helpers run fixed system binaries, and 32-bit Linux captures probe the `libpcap` header layout once on load.
- In-memory WPA keys and masked desktop passphrases wipe on clear and drop, and `--anonymize-macs` rejects blank keys.
- Desktop UI embeds IBM Plex fonts with a Golden Ratio OKLCH dark palette, borderless zebra tables, hover-only copy buttons, smooth Spectrum RF envelopes, and live-verified layouts at `1440x860` and `1024x640`.

### Changed

- `radair sensor --replay` streams completed interval summaries straight to disk and stops once it reaches `--max-intervals`.
- Config and OUI loaders require regular files, cap sizes at `1 MiB` for `config.toml` and `16 MiB` for OUI tables, deduplicate recent trace paths, and save configs atomically via `tempfile` and `sync_all`.
- Desktop UI embeds IBM Plex Sans Regular, SemiBold, and Mono (`OFL-1.1`) before the first frame renders and replaces boxy grid lines with flat tonal panels, underline Inspector tabs, segmented view controls, and zebra rows.
- Painter-drawn vector icons replace missing chevron glyphs, copy icons appear only on hover, and chart tooltips wait briefly and anchor near the cursor tip.
- The treemap KPI strip and alert bar use single tonal bands with an interactive `+N more` filter popover, dominant treemap tiles (`>= 85%`) show borderless inline child shares, and the 1s timeline scales to bucket capacity with a 50% midline hairline.
- Inspector key-value rows align to a fixed `116 px` key column, and the Vendor-IE matrix sorts mutating streams first with formatted byte offset lists.
- Spectrum View draws 16-segment raised-cosine RF curves with a live crosshair, stacked unexplained-occupancy bars, and spaced `Min / Avg / Max` RSSI sparklines.
- The filter bar adds operator autocomplete and recent history, the dissector prints active frame flags only, and the 18-image gallery in `docs/screenshots/` reflects the `v0.5.0` release UI.
- Desktop views cache protocol trees, decoded frames, and overlap rows while capping overlapping Spectrum labels at 40; `radair frames --filter` skips extra string cloning; and CLI flag parsing reads `OsString` values directly.

### Fixed

- Checked PCAPNG block bounds and capped cumulative interface descriptions at `512 KiB` per section before copying packets.
- Fixed dwell overlap clamping, saturating channel totals, What-If retry clamping, and filtered-slice `unattributed` exclusion.
- Corrected `11v`/`11k` roaming order, truncated-IE width locks, exclusive `rssi>`/`rssi<` bounds, Legacy OFDM overflow guards, and JSON channel range checks.
- Probed the 32-bit Linux `libpcap` `time_t` layout at startup, switched root checks to `geteuid()`, isolated `capture-multi` stop flags, and returned tail read errors during hashing.
- Passed the interface to macOS `airport -z`, added `dev` to Linux link resets, and required FIFOs for remote pipes.
- Skipped out-of-range timestamps in `radair trend`, locked `--capture-worker` to the first argument, flushed filters before diffs and exports, reported dropped packet counts in JSON reports, and surfaced final ring-writer flush errors.
- Separated Info findings from Warn counts, auto-cleared copy notices after 4 seconds, dismissed modals on backdrop click, and disabled label-text click interception on `Networks` BSSID rows so row clicks always open the Inspector.
- Humanized inferred coverage labels, fixed KPI right-to-left alert ordering, and removed non-test `.unwrap()` and `.expect()` calls from UI and state code.

### Security

- Wiped intermediate hash, PBKDF2, key-derivation, AES key-wrap, and CCMP buffers along with `SessionPtKeys`, `SessionTk`, and the masked GUI passphrase field (`Drop`).
- Checked authentication tags and unwrapped keys in constant time and skipped sibling-key brute-forcing when a station MAC is known.
- Rejected empty or whitespace `--anonymize-macs` keys and masked hyphen-delimited and adjacent-hex 6-octet MAC addresses while keeping 8-octet EUI-64 strings intact.
- Added `O_NOFOLLOW`, open-handle file verification, `& 0o777` Unix permission masking, `sync_all()`, and Windows read-only target rejection in the shared output writer.

## [0.4.7] - 2026-11-30

### Highlights

- Merging recordings keeps packets with different contents, even when their headers match.
- Export, merge, and sensor replay protect source files and their channel dwell logs.
- Large merges use temporary disk space to reduce peak memory.
- Filtered PCAPNG exports preserve the original length of truncated packets.

### Changed

- `merge` accepts up to 256 captures and 2,000,000 frames. Inputs larger than 64 MiB use disk-backed packet storage.
- Merge reports include `tsf_matches` in JSON and a TSF Matches column in Markdown. Sources with no unique match receive no clock correction.

### Fixed

- `wifi-core` compares 802.11 frame contents before dropping a duplicate and skips repeated clock markers when calculating offsets.
- The shared output writer preserves existing permissions and rejects symbolic links whose targets are missing.
- Capture events carry the original frame length through desktop export, live recording, and the capture worker.
- The WIDS screenshot shows the 16 deauthentication frames in the sample trace.

### Security

- Updated the transitive `url` dependency to 2.5.9 for RUSTSEC-2026-0592.
- Tied compatibility package verification to signatures from the issuing workflow.

## [0.4.6] - 2026-11-30

### Highlights

- Report exports keep your original capture, scenario, or sensor log when the output points to the same file.
- The replay sensor counts changes to vendor information elements in the interval where they occur. Later traffic can no longer change an earlier count.
- A merged capture keeps the original packet length when a radio recorded only part of a frame.
- Linux desktop packages run on systems with glibc 2.35 or newer. The download guide also links to the compatible build of version 0.4.4.

### Fixed

- The report writers check file identity for all inputs and replace regular output files after a successful write. A regression test checks hard links to both inputs of `diff`.
- `sensor --replay` tracks vendor payloads per reporting interval. The regression trace puts an unchanged frame in the first interval and a mutation in the second.
- `merge` preserves the missing byte count from PCAP and PCAPNG when converting link headers to Radiotap.

### Security

- GitHub Actions records build provenance for manual Linux builds on the main branch. Maintainers can also verify compatibility downloads against the original workflow artifact and attest the matching files.

## [0.4.4] - 2026-11-29

### Highlights

- A frames export leaves your capture intact if you select it as the output. A failed export also keeps the previous output file.
- Clicking Reset on the timeline returns to the full trace without closing the desktop app.
- When you validate an anonymized What-If scenario, RadAir checks that the network and station addresses match the before capture. A mismatched key now produces an error.
- On Windows and macOS, dwell logs mark the channel width as unknown when the driver only sets the channel.

### Changed

- The dwell CSV column `width_mhz` uses `0` for an unknown width. Readers can still use the channel and dwell duration.

### Fixed

- `frames --out` checks file identity, including hard links, and replaces the destination after the CSV or JSONL export finishes.
- The timeline rebuilds its alert cache after Reset changes the time range. A desktop smoke test clicks the button on the sample trace.
- `validate` checks the scenario's anonymization settings and matches its addresses against the before capture before calculating per-network or per-station savings.

## [0.4.3] - 2026-11-29

### Highlights

- Live Linux capture checks the exact worker `sudoers` rule before skipping `pkexec`, waits for a previous live adapter to finish closing before restarting capture, and reports the actual 40 MHz sideband and channel width.
- Stopping an active SSH capture gives the remote host time to restore the wireless adapter, isolates hopper output from the PCAP stream, and surfaces partial errors when one remote sensor drops while other sensors keep running.
- Excluding networks with warnings or intrusion alerts (`!warn:any`, `!wids:any`) now stays consistent across Networks, Packets, Vendor-IE, Stations, and filtered exports, while live packet selections remain locked to the clicked frame as the ring buffer rotates.
- Headless CLI summary commands reject packet-only filters instead of silently ignoring them, `radair validate` blocks mismatched anonymized MAC filters, and fixed-channel sensors count quiet time from each interval boundary.
- Large desktop captures render fewer timeline bars and RSSI segments, skip packet scans when the Packets tab is closed, and avoid unnecessary key retries during WPA decryption.

### Changed

- Bumped workspace crates (`wifi-oui`, `wifi-core`, `wifi-capture`, `radair`) to `0.4.3` and refreshed golden CLI baselines (`crates/radair/tests/golden/`).
- Rejected packet-level filters (`type:`, `subtype:`, `sta:`, `decrypted:`) in headless summary commands (`load_state_sync` in `crates/radair/src/headless.rs`) and removed the dead `keep_raw` branch; use `radair frames --filter` for per-packet filtering.
- Rejected anonymized scenarios carrying MAC filters in `execute_validate` (`crates/radair/src/headless.rs`) so `radair validate` cannot pass on zero matched packets, covered by `summary_commands_reject_frame_filters_and_validate_rejects_anonymized_mac_filters`.
- Shared What-If projection calculation across inspectors (`crates/radair/src/state/mod.rs`, `inspector.rs`, `treemap_view.rs`), reused occupancy results while skipping unused prescriptions in `crates/radair/src/state/reports.rs`, and discarded unused integrity keys after EAPOL parsing in `crates/wifi-core/src/crypto_wpa/decryptor.rs`.
- Updated `docs/ACCURACY.md`, `docs/TEST_REPORT.md`, `docs/PERFORMANCE.md`, `README.md`, `SECURITY.md`, and `.github/ISSUE_TEMPLATE/bug_report.yml` for `v0.4.3`, including the Linux `tshark 4.2.2` HT `6.00 us` sample comparison measurement.

### Fixed

- Restricted `sudo_list_grants_nopass_for_exe` and removed the `sudo -n true` shortcut in `crates/wifi-capture/src/live.rs` so unrelated `NOPASSWD` rules or `(rootless)` entries fall back to `pkexec`.
- Selected valid HT40 extension sidebands and reported Linux width fallbacks accurately in `crates/wifi-capture/src/radio_linux.rs`, `live.rs`, and `remote.rs`.
- Drained buffered libpcap packets before polling in `crates/wifi-capture/src/live.rs` to reduce per-packet `poll()` overhead on macOS BPF and Linux.
- Preserved the `1200ms` SSH teardown wait during active traffic, isolated remote `iw` hopper output, replaced the EOF watchdog with a shell reader, and surfaced per-sensor errors in `run_multi_remote_sensor_capture` (`crates/wifi-capture/src/remote.rs`, covered by `multi_remote_sensor_reports_partial_failure_while_keeping_live_stream`).
- Rejected duplicate local interfaces in `crates/wifi-capture/src/multi_local.rs` (`capture-multi`) and seeded fixed-channel sensor dwell from each interval boundary in `run_sensor_stream_from_receiver` (`crates/wifi-capture/src/offline.rs`, covered by `sensor_stream_seeds_quiet_dwell_from_interval_start`).
- Skipped unrelated JSONL records missing timestamps in `radair trend` (`crates/radair/src/sensor.rs`).
- Retained packet and airtime counters for channel-less captures in `crates/wifi-core/src/node_tree.rs` and matched enterprise virtual AP radio prefixes against each burned-in physical radio in `crates/wifi-core/src/observations.rs`.
- Computed `--retry-cap` targets against remaining frames in `crates/wifi-core/src/what_if.rs` (`retry_cap_uses_remaining_packet_count`), ignored invalid dwell segments, and compared QBSS against channel-wide airtime in `compute_unexplained_occupancy` (`crates/wifi-core/src/unexplained.rs`, covered by `filtered_bssid_compares_qbss_against_channel_wide_airtime`).
- Accepted `Secure=1` EAPOL M2 key renewals on established sessions and tried each multicast GTK at most once in `crates/wifi-core/src/crypto_wpa/decryptor.rs`.
- Stopped treating Radiotap `PRE_FEC_PAD` as HE packet extension duration (`pe_us: 0`), decoded Radiotap present bitmaps as fixed-size words without per-packet `Vec` allocations in `crates/wifi-core/src/radiotap_ext.rs` (`he_pre_fec_pad_does_not_fabricate_packet_extension_duration`), and batched roaming recency updates in `crates/wifi-core/src/roaming.rs`.
- Evicted oldest sequence baselines at `MAX_SEQ_TRACKERS` in `SequenceLossTracker` (`crates/wifi-core/src/loss.rs`, covered by `evicts_oldest_sequence_baseline_at_capacity_so_new_flows_track`), excluded bad-FCS beacons from TSF alignment while clamping output timestamps to `u64::MAX / 1_000` in `merge_pcapng_files` (`crates/wifi-core/src/merge.rs`, covered by `merge_ignores_bad_fcs_beacons_for_alignment_and_clamps_extreme_timestamps`), preserved capture host fields in CSV headers (`crates/wifi-core/src/provenance.rs`), and accepted full-length CIDR prefixes in `crates/wifi-oui/src/oui_db.rs`.
- Waited for previous live adapter cleanup before restarting capture (`crates/radair/src/state/worker.rs`), rebuilt packet indices on demand (`crates/radair/src/state/mod.rs`), applied full alerting BSSID sets to `!warn:any` and `!wids:any` (`crates/radair/src/state/filtering.rs`, covered by `excluding_wids_uses_all_alerts_for_packet_and_vendor_rows`), fitted packet details in short viewports and scoped dissector state per trace and frame (`crates/radair/src/ui/packets_view.rs`), cleared deferred treemap clicks on view changes (`crates/radair/src/ui/treemap_view.rs`), bounded the station IE cluster panel (`crates/radair/src/ui/networks_view.rs`), and bounded timeline and RSSI rendering by viewport width (`crates/radair/src/ui/timeline.rs`, `spectrum_view.rs`).
- Isolated primary-channel busy time in `scripts/ap_survey_logger.sh`, drained verbose subprocess output in `scripts/bench_competitors.py`, and read only required `tshark` fields in `scripts/compare_wireshark.py`.

### Security

- Pinned all GitHub Actions in `.github/workflows/release.yml` to full commit SHAs.

### Hardware scope

- Verified across `208` workspace and golden CLI tests (`0` failed, `0` ignored), `11/11` Linux functional CLI checks, local `.deb` packaging, and `383` audited dependency packages (`LICENSE AUDIT PASSED`).
- Physical `6 GHz` live capture (`MT7921AU`), multi-NIC concurrent arrays, physical OpenWrt AP `iw survey` correlation, and on-device Raspberry Pi ARM64 field testing remain pending physical hardware availability.

## [0.4.2] - 2026-11-29

### Highlights
- Fixed remote SSH capture sessions closing immediately after launch so `ssh://` sensors keep streaming until stopped and tear down `tcpdump` cleanly once stdin closes.
- Fixed WPA2 filter decryption skipping unnecessary pairwise key scans on multicast traffic, aligned `scripts/compare_reference.py` QBSS comparisons by relative time and band, and smoothed first-click and short-viewport layouts in the packet dissector.
- Restricted `sudoers` `NOPASSWD: ALL` negation handling, excluded non-LAA `Unknown`-security APs from mixed Evil-Twin alerts, cached critical BSSIDs per snapshot, and updated Debian and changelog release packaging.
- Refreshed the fullscreen `1920x1080` `About RadAir` screenshot (`docs/screenshots/17_modal_about_license.png`) for `v0.4.2`.

### Changed
- Bumped workspace crates (`wifi-oui`, `wifi-core`, `wifi-capture`, `radair`) to `0.4.2` and refreshed golden CLI baselines (`crates/radair/tests/golden/`).
- Stored `critical_bssids` inside `NetworkRowsCache` (`crates/radair/src/state/mod.rs`) and borrowed cached sets in `crates/radair/src/ui/networks_view.rs` instead of reallocating per frame.
- Pinned `cargo-bundle` to `0.12.0`, updated `.deb` `DEBIAN/control` `Installed-Size`, and switched `CHANGELOG.md` matching to literal prefix lookup in `.github/workflows/release.yml`.
- Updated `docs/screenshots/17_modal_about_license.png` (`1920x1080`), `SECURITY.md`, `docs/TEST_REPORT.md`, and `.github/ISSUE_TEMPLATE/bug_report.yml` for `v0.4.2`.

### Fixed
- Duplicated SSH stdin to descriptor `3` (`exec 3<&0`), closed `3<&-` in `tcpdump` and channel-hopper children, read descriptor `3` in the EOF watchdog (`cat <&3`), cleared traps inside `cleanup()`, added `ssh -T`, and extended EOF shutdown wait to `1200ms` in `crates/wifi-capture/src/remote.rs` (`build_ssh_remote_cmd`, `run_single_remote_session`).
- Changed `sudo_list_grants_nopass_for_exe` in `crates/wifi-capture/src/live.rs` to evaluate `sudoers` rules in last-match-wins order so trailing `!` negations and `PASSWD:` overrides revoke earlier `NOPASSWD: ALL` grants.
- Guarded pairwise TK lookups and fallback scans in `Wpa2Decryptor::try_decrypt_frame_with_cipher` (`crates/wifi-core/src/crypto_wpa/decryptor.rs`) with `!is_group_frame`, skipped already-tried `(bssid, sta)` pairs, and skipped non-LAA `SecurityLevel::Unknown` sibling BSSIDs during `EvilTwinSuspect` conflict emission in `crates/wifi-core/src/observations.rs`.
- Fixed first-click one-frame dissector overflow via `has_selection` + `request_repaint()` and lowered `show_hex_dissector` minimum height floor from `120.0` to `40.0` in `crates/radair/src/ui/packets_view.rs`.
- Aligned `scripts/compare_reference.py` `--qbss` lookups on `rel_ts_us` (with `ts_us - min_qbss_ts` fallback) and `(sec, band, ch)` keys so `2.4 GHz` and `6 GHz` channel numbers do not collide.

### Hardware scope
- Verified across `199` workspace and golden CLI tests (`0` failed, `0` ignored) and `383` audited dependency packages (`LICENSE AUDIT PASSED`).
- Physical `6 GHz` live capture (`MT7921AU`) and on-device Raspberry Pi ARM64 field testing remain pending physical hardware availability.

## [0.4.1] - 2026-11-29

### Highlights
- Fixed frame decryption caching, remote SSH and TCP sensor teardown, filter debounce behavior, and `Esc` focus handling in the desktop interface so closing dialogs or editing search queries preserves active selections and tracks live traffic smoothly.
- Fixed `frames` CLI `sec:weak` filtering, strict invalid-token error reporting, FIFO pipe streaming provenance, and `radair sensor` live interval start timestamps for unattended CLI automation.
- Resolved `1024x640` panel height collisions in the three-pane packet dissector and spectrum view, separated alert chips by frequency band, binned sparkline airtime bars across long captures, and cached UI network and Vendor-IE rows between snapshot updates.
- Fixed `radair-sensor.service` execution path and `/etc/default/radair-sensor` environment variable overrides, and moved the Debian package desktop icon to the matching `512x512` hicolor directory.

### Changed
- Bumped workspace crates (`wifi-oui`, `wifi-core`, `wifi-capture`, `radair`) to `0.4.1` and refreshed golden CLI baselines (`crates/radair/tests/golden/`).
- Removed verified unreferenced helpers (`MeasurementQualitySummary::build`, `PacketTimeBucket::alert_severity`, `Wpa2Decryptor::active_igtk_count`, `SessionPtKeys::key_version`, `stream_live_pcap_reader`, `radio_linux::set_channel`, `CaptureMode::label`) and shared stdout pipe writing (`sensor::write_stdout_graceful`) plus industrial button styling (`widgets::styled_industrial_button`).
- Added `NetworkRowsCache`, `VendorIeKeysCache`, and lazy `BssidEvalCtx` lookup caching (`crates/radair/src/state/mod.rs`, `state/filtering.rs`) alongside indexed dwell occupancy lookup (`crates/wifi-core/src/unexplained.rs`) to cut per-frame UI and analysis overhead.
- Added independent NIST SP 800-38D AES-GCM, IEEE 802.11i PRF-384, OpenSSL AES-CCM, QoS/`+HTC` header span, remote query sanitization, and focus-aware `Esc` regression tests.
- Updated `README.md`, `SECURITY.md`, and `docs/TEST_REPORT.md` to reflect current supported releases and `197` passing tests.

### Fixed
- Added `40 MHz` VHT rate entries and removed the `8`-stream cap on `16`-stream EHT airtime lookups in `crates/wifi-core/src/mcs_table.rs`, ignored `SecurityLevel::Unknown` in WIDS security mismatch detection, kept channel `0` APs in `NodeTree`, and preserved confirmed security status on truncated IEs.
- Fixed `anonymize_macs_in_text` octet boundaries so 8-octet EUI-64 strings remain intact, anonymized `filter_dsl` provenance and report exports under `--anonymize-macs`, and stripped query parameters from single-stream remote capture labels.
- Restricted passive EAPOL decryption checks in `wifi-core::crypto_wpa` to unicast data MPDUs (`<= 1024` bytes) and avoided redundant multicast key brute-force retries.
- Added a stdin-EOF watchdog and down-before-managed teardown to SSH remote sessions (`remote.rs`), initialized `Notice` timers on capture startup, checked `phy80211 || wireless` in `radio_linux.rs`, updated `sudoers` `NOPASSWD`/`PASSWD` negation rules, preserved ring pruning state across restarts, and validated `fixed:` channel arguments.
- Fixed `radair frames` `sec:weak` filter evaluation, enforced strict filter validation in `load_state_sync` and `execute_frames_to_writer`, guarded metadata pre-reads on regular files, and subtracted `recorded_s` for live sensor window start timestamps.
- Fixed `show_remote_modal` reopening after submit, added `pending_refresh` flushing without bypassing filter debounces in `worker.rs`, switched `PacketDecryptCache` to `abs_pkt_idx`, tracked prior-frame text focus before `Esc` clearing, separated alert pills by band, binned RSSI sparklines across pixels, and fixed `1024x640` panel heights and QoS/`+HTC` header span offsets in `packets_view.rs` and `spectrum_view.rs`.
- Updated `packaging/radair-sensor.service` (`ExecStart=/usr/bin/radair-sensor` with `${RADAIR_SENSOR_*}` defaults) and `.github/workflows/release.yml` (`hicolor/512x512/apps`).

### Hardware scope
- Verified across `197` workspace and golden CLI tests (`0` failed, `0` ignored) and `383` audited dependency packages (`LICENSE AUDIT PASSED`).
- Physical `6 GHz` live capture (`MT7921AU`) and on-device Raspberry Pi ARM64 field testing remain pending physical hardware availability.

## [0.4.0] - 2026-11-28

### Highlights
- Organized the desktop top command bar into categorized `File`, `Capture`, `Analyze`, and `Help` menus with an inline `Live`/`Stop` toggle, RadAir brand logo, and live red or green filter validation border, freeing horizontal space on `1024x640` screens and above.
- Added a Wireshark-style three-pane frame workflow in the Raw Frames view, pairing the packet table with an interactive protocol tree, synchronized hex/ASCII byte highlighting, draggable splitter, and right-click filter and copy actions.
- Fixed vertical clipping in the Time Buckets strip, grouped repeated RF and WIDS observation alerts with a compact overflow popover, and converted fixed-width tables to proportional column layouts across narrow viewports.
- Added Linux Wayland application ID (`"radair"`) and desktop WM-class matching so window titlebars and docks display the RadAir radar emblem alongside native desktop applications.

### Added
- Three-pane packet dissector (`ui/packets_view.rs`) with `compute_frame_spans`, collapsible layer nodes, bidirectional byte-range selection across Radiotap, 802.11 MAC, fixed management fields, tagged IEs, decrypted or raw payload, and CRC-32 FCS, plus row right-click filter/exclude/copy actions.
- Shared UI chrome helpers (`menu_trigger_button`, `status_dot_label`, `weighted_row`, `compact_button`) in `crates/radair/src/ui/widgets.rs`.
- RadAir radar mark in the top command bar, live filter syntax validation border styling, and OS window `app_id` plus `StartupWMClass=radair` desktop integration (`crates/radair/src/main.rs`, `ui/top_bar.rs`, `packaging/radair.desktop`).
- Narrow `1024x640` headless `egui` smoke coverage (`headless_egui_renders_cleanly_at_narrow_1024x640_viewport`) and unit tests (`viewport_builder_sets_wayland_app_id_and_icon`, `compute_frame_spans_handles_unparsed_and_empty_frames`).

### Changed
- Bumped workspace crates (`wifi-oui`, `wifi-core`, `wifi-capture`, `radair`) to `0.4.0` and refreshed golden CLI baselines (`crates/radair/tests/golden/`).
- Reorganized `crates/radair/src/ui/top_bar.rs` into four categorized dropdown menus (`File`, `Capture`, `Analyze`, `Help`) alongside a compact `Live`/`Stop` capture button, slimmed `ui/status_footer.rs`, and unified inspector tabs, spectrum layout, modal close buttons, and empty-state typography.
- Replaced hardcoded pixel table column widths in `ui/networks_view.rs`, `ui/vendor_ie_view.rs`, and `ui/packets_view.rs` with proportional `weighted_row` layouts that adapt without horizontal overflow.

### Fixed
- Increased top timeline panel height in `crates/radair/src/ui/timeline.rs` and `crates/radair/src/main.rs` so the `Time buckets (1s)` summary row and `Full (10s)` status indicator render completely without bottom clipping.
- Grouped repeated alert categories and capped visible chips in `ui/treemap_view.rs` with a `+N more` dropdown menu so high-alert traces stay within viewport bounds.
- Cleared stale out-of-bounds `selected_packet_idx` values before layout, bounded narrow dissector split widths in `ui/packets_view.rs`, and switched the footer confidence readout in `ui/status_footer.rs` to `confidence_badge`.

### Hardware scope
- Verified across `186` workspace and golden CLI tests (`0` failed, `0` ignored) and `383` audited dependency packages (`LICENSE AUDIT PASSED`).
- Physical `6 GHz` live capture (`MT7921AU`) and on-device Raspberry Pi ARM64 field testing remain pending physical hardware availability.

## [0.3.0] - 2026-11-28

### Highlights
- Added Wi-Fi 7 MLO and EHT punctured-subchannel inspection, WPA2/WPA3 transition mode classification, CCMP-256 and 802.11w MFP management frame decryption, and IGTK/BIGTK key extraction.
- Added support for raw 802.11 (`DLT 105`), PPI (`DLT 192`), and mixed-interface PcapNG captures so Wireshark traces containing both Ethernet and Wi-Fi adapters open without manual conversion.
- Added 28-bit MA-M and 36-bit MA-S IEEE vendor prefix matching plus an offline CSV compiler script (`scripts/update_oui.py`).
- Added exponential-backoff auto-reconnect (`1s` to `8s`), remote channel width selection, remote channel hopping, and custom SSH identity keys for `ssh://` and `tcp://` sensor streams, alongside GUI status notices for Windows and macOS 14.4+ capture fallbacks.
- Added `--policy` and WIDS alert telemetry to `radair-sensor` JSONL logs, complete `.deb` packaging with systemd and desktop files, and cross-compiled `radair-sensor` Linux ARM64 (`aarch64`) release tarballs.

### Added
- Wi-Fi 7 MLO (`BssidMetadata.mld_mac`), EHT punctured subchannel bitmask decoding, 9 to 16 spatial stream EHT LTF accounting, and copyable MLD/puncturing rows in `wifi-core` (`ie.rs`, `node_tree.rs`, `airtime.rs`, `radiotap_ext.rs`) and `radair` (`ui/inspector.rs`).
- WPA2/WPA3 transition classification (`SecurityLevel::Wpa2Wpa3Transition`), RSN BIP cipher decoding (`BipGmac128`, `BipGmac256`, `BipCmac256`), `SecurityInfo.group_mgmt_cipher`, and WPA1 suite parsing in `wifi-core/src/ie.rs` and `observations.rs`.
- `decrypt_ccmp256_mpdu`, `verify_bip_cmac128_mmie`, 802.11w Protected Management frame decryption, and Key Data GTK + IGTK/BIGTK KDE extraction in `wifi-core/src/crypto_wpa/`.
- `is_supported_80211_datalink` and `normalize_frame_to_radiotap` in `wifi-core/src/lib.rs` handling `DataLink::IEEE802_11` (`105`), `DataLink::PPI` (`192` with `802.11-Common` TLV translation), and mixed-interface PcapNG streams.
- `OuiPrefix` (`Mal`, `Mam`, `Mas`), `parse_oui_prefix_hex`, `ROUI` v2 binary parsing, longest-prefix `OuiDatabase::lookup_mac` in `wifi-oui`, and stdlib-only `scripts/update_oui.py`.
- `CaptureEvent::Notice(String)` across `wifi-capture` (`lib.rs`, `live.rs` stdio tag `7`, `remote.rs`) and `radair` (`state/worker.rs`), plus `airport_cli_available` detection in `radio_macos.rs`.
- Remote sensor `RemoteHopBand` (`@hop:2.4g`, `@hop:5g`, `@hop:all`), `@ch/width` (`20`, `40`, `80`, `160`, `320`), `?key=/path`, `?reconnect=1`, and mid-stream auto-reconnect in `wifi-capture/src/remote.rs`.
- `--policy` flag, additive WIDS/BSSID/station/Vendor-IE JSONL telemetry, and `total_wids_alerts` + `skipped_lines` tracking in `radair/src/sensor.rs`, `EnvironmentFile` in `packaging/radair-sensor.service`, `packaging/radair.desktop`, `.deb` repacking, and `aarch64-unknown-linux-gnu` `radair-sensor` CI artifacts in `.github/workflows/release.yml`.

### Changed
- Bumped workspace crates (`wifi-oui`, `wifi-core`, `wifi-capture`, `radair`) to `0.3.0` and refreshed golden CLI baselines (`crates/radair/tests/golden/`).
- Updated `offline::record_idb_options` (`wifi-capture/src/offline.rs`) to join up to 4 distinct interface names/descriptions across multi-IDB PcapNG captures and changed `run_headless_sensor_stream` interval callbacks to `&mut CaptureAnalyzer`.

### Fixed
- Fixed Radiotap EHT User Info Coding bitmasks (`CODING_KNOWN = 0x0000_0004`, `CODING = 0x0008_0000`) and HE `legacy_zero_mask` in `wifi-core/src/radiotap_ext.rs`.

### Hardware scope
- Verified across `182` workspace and golden CLI tests (`0` failed, `0` skipped) and `383` audited dependency packages (`LICENSE AUDIT PASSED`).
- Physical `6 GHz` live capture (`MT7921AU`) and on-device Raspberry Pi ARM64 field testing remain pending physical hardware availability.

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

### Highlights
- Added continuous headless sensor telemetry (`radair sensor`) with automatic daily JSONL rotation and `--max-days` log pruning, plus Windows embedded application icons and inline PCAPNG file metadata delivery.
- Separated A-MPDU preamble tracking per band/channel and made GUI capture worker shutdown non-blocking so switching adapters or closing captures stays responsive.
- Fixed Windows, macOS, and Linux live capture edge cases, PcapNG interface bounds, and CLI exit code validation.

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

### Highlights
- Added a standalone `cargo-fuzz` harness and seeded adversarial smoke tests running on every workspace test pass.
- Upgraded application icons to `512x512` PNG and multi-resolution ICO, and added `SECURITY.md` plus GitHub issue/PR templates.
- Improved volatile cryptographic key zeroization and automatic `Drop` cleanup in `Wpa2Decryptor`.

### Added
- Four standalone fuzz targets (`fuzz_radiotap_ieee80211`, `fuzz_pcap_ingest`, `fuzz_filter_json`, `fuzz_wpa_decrypt`) with an isolated workspace manifest in `fuzz/` and `fuzz/README.md`.
- Deterministic xorshift64 adversarial smoke tests (`crates/wifi-core/src/fuzz_smoke_tests.rs`) and targeted unit tests across `airtime.rs`, `ie.rs`, `json_min.rs`, `quality.rs`, `diff.rs`, and `merge.rs` (`145 / 145` workspace tests passing).
- Security disclosure policy (`SECURITY.md`), `.github/ISSUE_TEMPLATE/` (`bug_report.yml`, `hardware_report.yml`, `config.yml`), and `.github/PULL_REQUEST_TEMPLATE.md`.
- CI/Release/License/Rust badges and download instructions in `README.md`, `docs/RELEASE_NOTES_v0.1.2.md`, and updated `docs/TEST_REPORT.md` to `v0.1.2`.

### Changed
- Fixed `workspace.package.repository` URL casing (`https://github.com/sarsdev-tr/RadAir`), added `rust-version = "1.94"`, and inherited workspace fields across all four workspace crates.
- Split inline test modules into `crates/wifi-core/src/tests.rs`, `crates/wifi-core/src/crypto_wpa/{mod.rs,primitives.rs,decryptor.rs,tests.rs}`, and `crates/wifi-capture/src/live_tests.rs`.
- Upgraded `assets/radair_icon.png` to `512x512` RGBA PNG and `assets/radair.ico` to multi-resolution ICO (`16`, `32`, `48`, `64`, `128`, `256`).

### Security
- Switched `zeroize_slice` to `core::ptr::write_volatile` and a `SeqCst` compiler fence, implemented `Drop` on `Wpa2Decryptor`, and documented the offline/passive AES S-box model.

## [0.1.1] - 2026-11-26

### Highlights
- Fixed PcapNG timestamp scaling (`if_tsresol`), non-test `.unwrap()`/`.expect()`/`panic!()` paths, and VHT/HE/EHT airtime math across `wifi-core`.
- Optimized WPA2/WPA3 decryption with stack-allocated SHA-1/HMAC-SHA1 buffers, precomputed AES round keys, and KeyID-indexed GTK lookup.
- Fixed GUI filter negation, privilege boundaries, and SPDX boolean expression auditing.

### Fixed
- Fixed PcapNG `if_tsresol` scaling and time-slice boundaries, removed non-test `.unwrap()`/`.expect()`/`panic!()` paths, rewrote `json_min` string escaping in linear time, corrected VHT/HE/EHT rate and preamble math, fixed Radiotap FHSS alignment and MBSSID (`0x47`) / Non-Inheritance (`0xFF` ext `56`) parsing, calibrated WIDS / roaming exclusions, and fixed 95% bootstrap CI percentile indices in `wifi-core`.
- Switched SHA-1/HMAC-SHA1 buffers to stack allocation, precomputed AES round keys, fixed WPA3-SAE AKM 8 (`key_version == 0`) CMAC/HMAC verification, enforced strict CCMP/GCMP AAD/nonce checks, indexed GTK keys by KeyID, and redacted keys in `Debug` (`wifi-core::crypto_wpa`).
- Fixed Kleene 3-valued filter negation, 2.4 GHz 40 MHz bonded center offsets, virtualized hex dissector scrolling, headless `RadAirState::new_headless` isolation, Windows CLI `AttachConsole`, strict Linux/SSH/config (`0o700`/`0o600`) privilege and FFI boundaries, and recursive-descent SPDX boolean evaluation in `scripts/license_audit.py`.
- Resolved Windows-only Clippy warnings in `crates/wifi-capture/src/radio_win.rs` and `crates/radair/src/config.rs`.

## [0.1.0-beta.1] - 2026-11-25

### Highlights
- Initial public release of RadAir with desktop GUI (`radair`) and headless CLI/sensor (`radair`, `radair-sensor`) for IEEE 802.11 PHY airtime analysis, unexplained occupancy detection, and `0xDD` Vendor-IE mutation tracking.
- Implemented dwell-normalized What-If simulation with bootstrap confidence intervals, 16 RF/WIDS rules, and pure-Rust WPA2/WPA3 CCMP-128 / GCMP-128 / GCMP-256 decryption.
- Calibrated airtime math against `tshark 4.2.2` / `4.6.10` (`0.00 us` MAE on `sample_capture.pcapng`) and verified live `MT7612U` (`mt76x2u`) capture on Linux (`2.4 GHz` / `5 GHz` +DFS) plus Windows/macOS cross-platform builds.

### Added
- `wifi-core` analysis engine: microsecond PHY duration across `11a/b/g/n/ac/ax/be`, squarified Airtime Treemap, confidence badges, What-If simulator (`radair whatif`, `radair validate`), Unexplained Occupancy (`QBSS Load` vs PHY airtime), 2.4/5/6 GHz spectral overlap, `0xDD` Vendor-IE mutation/entropy/TLV decoding, 16 RF/WIDS rules, pure-Rust CCMP-128 / GCMP-128 / GCMP-256 decryption, Filter DSL v2, and Station Forensics (`11k/11v/11r`).
- Headless CLI subcommands (`analyze`, `diff`, `frames`, `qbss`, `timeline`, `unexplained`, `whatif`, `validate`, `vendor-ie`, `capture`, `capture-multi`, `merge`, `bench-gen`, `sensor`, `trend`), streaming per-frame CSV/JSONL export, optional HMAC-SHA256 MAC pseudonymization, and `radair-sensor.service`.
- Reference validation scripts (`scripts/compare_wireshark.py`, `scripts/ap_survey_logger.sh`, `scripts/compare_reference.py`, `scripts/vendor_ie_fp_rate.py`, `scripts/bench_competitors.py`), documentation (`docs/ACCURACY.md`, `docs/PERFORMANCE.md`, `docs/HARDWARE_MATRIX.md`, `docs/TEST_REPORT.md`, `docs/RELEASE_SIGNING.md`), and `.github/workflows/release.yml` with SLSA/Sigstore provenance attestation and optional Windows/macOS/GPG signing.
- `GPL-3.0-or-later` licensing with SPDX headers, `THIRD_PARTY_NOTICES.md`, `CONTRIBUTING.md`, and `scripts/license_audit.py`.

### Changed
- Added `[profile.release]` (`opt-level = 3`, `lto = "thin"`, `strip = "symbols"`) to reduce release binary footprints (`radair` `14.81 MiB`, `radair-sensor` `3.09 MiB`, `radair.exe` `9.49 MiB`, macOS Universal `8.68 MiB`) while retaining panic-unwind RAII monitor-mode restoration.
- Standardized package, launcher script, and CI workflow references to `radair`.

### Fixed
- Fixed `--anonymize-macs` leakage across HTML/Markdown/JSON/CSV observation reports and `diff.rs` text via `anonymize_macs_in_text`, and aligned `validate_what_if_before_after` entity matching when `--anonymize-macs` is active.
- Eliminated `12 -> 0` adjacent-channel hopper Evil-Twin false positives and cross-channel QBSS bleed using `ParsedFrame::beacon_advertised_channel()`.
- Handled `ErrorKind::BrokenPipe` cleanly with exit code `0` across streaming CLI exports, and ordered `rx` channel drop before `worker.join()` on disk-full capture write errors to prevent monitor-mode teardown deadlocks.
- Handled Windows `ERROR_NOT_SUPPORTED (50)` channel-switch failures cleanly by continuing passive current-channel Npcap capture (`4,420` live frames on `MT7612U`), updated PowerShell 5.1 runners to propagate exact exit codes (`9/9 PASS`), and rendered `pcapng_shb_hardware` and `pcapng_if_name` in `ProvenanceMetadata::to_markdown_block`.

### Hardware scope
- Verified `127 / 127` workspace and golden tests, `383`-package `LICENSE AUDIT PASSED`, Linux `MT7612U` live monitor (`2.4 GHz` / `5 GHz` +DFS), `Kismet 2026.10.R1` process-tree benchmark, `86,591`-frame anonymized residential field traces with `tshark 4.2.2` calibration, macOS Apple M2 `11/11 PASS`, and Windows 11 `9/9 PASS` + passive fallback (`4,420` frames).
- Physical `6 GHz` / `802.11ax` live capture (`MT7921AU`), multi-NIC concurrent arrays (`capture-multi`), physical OpenWrt `iw survey` correlation, and Raspberry Pi field deployment remain pending physical hardware availability.

[0.5.0]: https://github.com/sarsdev-tr/RadAir/compare/v0.4.7...v0.5.0
[0.4.7]: https://github.com/sarsdev-tr/RadAir/compare/v0.4.6...v0.4.7
[0.4.6]: https://github.com/sarsdev-tr/RadAir/compare/v0.4.4...v0.4.6
[0.4.4]: https://github.com/sarsdev-tr/RadAir/compare/v0.4.3...v0.4.4
[0.4.3]: https://github.com/sarsdev-tr/RadAir/compare/v0.4.2...v0.4.3
[0.4.2]: https://github.com/sarsdev-tr/RadAir/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/sarsdev-tr/RadAir/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/sarsdev-tr/RadAir/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/sarsdev-tr/RadAir/compare/v0.2.2...v0.3.0
[0.2.2]: https://github.com/sarsdev-tr/RadAir/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/sarsdev-tr/RadAir/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/sarsdev-tr/RadAir/compare/v0.1.2...v0.2.0
[0.1.2]: https://github.com/sarsdev-tr/RadAir/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/sarsdev-tr/RadAir/compare/v0.1.0-beta.1...v0.1.1
[0.1.0-beta.1]: https://github.com/sarsdev-tr/RadAir/releases/tag/v0.1.0-beta.1
