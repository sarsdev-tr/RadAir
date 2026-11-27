# RadAir v0.2.1 release notes

This patch release fixes a Linux live-capture password prompt failure discovered during MediaTek MT7612U hardware testing, fixes sensor daemon exit codes on adapter disconnect, improves post-capture WPA key decryption and multi-channel airtime accuracy, and reduces duplicate file I/O across workspace crates (`0.2.1`).

No new third-party dependencies were added. Release assets are attached by GitHub Actions for the `v0.2.1` tag.

## What changed for users

- Starting a live capture on Linux desktops such as Pop!_OS and Ubuntu now opens the `pkexec` password dialog even when `/etc/sudoers.d` contains a `NOPASSWD` rule for an unrelated system utility. Previously, RadAir saw a zero exit status from `sudo -n -l`, attempted passwordless `sudo -n`, and exited with `sudo: a password is required` before trying `pkexec`.
- Interactive `pkexec` password entry time no longer counts against `--duration` or the first sensor interval; capture timers start when the first packet or channel switch arrives.
- If a live Wi-Fi adapter disconnects or returns a capture error after `radair-sensor` has started running, the daemon now exits with a non-zero status code so `systemd` (`Restart=on-failure`) restarts it instead of treating the drop as a normal shutdown.
- Entering a WPA2 or WPA3 passphrase in the desktop UI after loading an encrypted capture now decrypts frames from drivers that insert Radiotap `F_DATAPAD` padding and tracks PTK-protected Group Key (GTK) rotations.
- Multi-channel hopping captures no longer carry A-MPDU preamble reference IDs across channels when computing airtime, and headless CLI commands read input PcapNG files in a single pass instead of scanning twice for SHA-256 and interface metadata.

## Technical details for contributors

### Live capture and sensor daemon (`crates/wifi-capture`)

- `sudo_list_grants_nopass_for_exe` and `can_run_sudo_nopass` replace the bare `sudo -n -l <exe>` exit-code check in `crates/wifi-capture/src/live.rs`, requiring either passwordless `sudo -n true` or an explicit matching `NOPASSWD:` line scoped to `(ALL` or `(root` for the RadAir executable before choosing `sudo -n` over `pkexec`.
- Initial duration deadlines in `run_headless_capture_to_file_internal`, `run_headless_capture_to_analyzer`, and interval `0` of `run_sensor_stream_from_receiver` wait until the first `CaptureEvent::Packet` or `CaptureEvent::ChannelSwitch` event (`crates/wifi-capture/src/offline.rs`).
- `run_headless_capture_to_file`, `run_headless_capture_to_analyzer`, and `multi_local::run_multi_local_capture` call `crate::live::reset_signal_stop()` before starting child watchers (`crates/wifi-capture/src/offline.rs`, `crates/wifi-capture/src/multi_local.rs`).
- `run_sensor_stream_from_receiver` checks `interval_packets == 0 && interval_idx == 0` before calling `capture_err.take()`, preserving live capture errors after interval `0` or after packets have arrived and skipping empty error intervals (`crates/wifi-capture/src/offline.rs`).

### Parsing, decryption, and CLI internals (`crates/wifi-core`, `crates/radair`)

- `parse_80211_frame_with_radiotap` reuses a single `parse_radiotap` decode inside `CaptureAnalyzer::ingest_radiotap_packet` instead of decoding Radiotap headers twice per frame (`crates/wifi-core/src/ieee80211.rs`, `crates/wifi-core/src/lib.rs`).
- Per-channel A-MPDU reference lookup (`prev_ampdu_ref_by_ch`) in `CaptureAnalyzer::ingest_radiotap_packet` drops the `.or(self.prev_ampdu_ref)` fallback when `ch.1 > 0` (`crates/wifi-core/src/lib.rs`).
- `CaptureAnalyzer::observe_eapol_from_raw_frame` extracts shared `strip_mpdu_datapad`, clear M1..M4, and PTK-protected EAPOL Group Key rotation handling, and `RadAirState::apply_wpa_psk` calls it when re-evaluating loaded frames (`crates/wifi-core/src/lib.rs`, `crates/radair/src/state/worker.rs`).
- `wifi_core::visit_capture_reader` shares Pcap and PcapNG streaming with `read_exact` and `MAX_PCAPNG_INTERFACES = 256` across `visit_capture_frames` and `merge::read_source_packets`, removing 87 duplicate lines (`crates/wifi-core/src/lib.rs`, `crates/wifi-core/src/merge.rs`, `crates/wifi-capture/src/offline.rs`).
- `read_file_packets_with_meta` returns packets alongside inline `CaptureFileMetadata` so headless `load_state_sync` computes SHA-256 and SHB/IDB fields in one file pass (`crates/wifi-capture/src/offline.rs`, `crates/radair/src/headless.rs`).
- `record_channel_switch` and `finish_pending_dwell` evict capped `dwell_segments` entries in batches of at least `1024` via `drain(..drop_n)` instead of `remove(0)` (`crates/wifi-core/src/lib.rs`).
- `CommonCliFlags`, `take_opt_val`, `parse_csv_or_jsonl_format`, and `push_single_positional` deduplicate argument parsing across nine CLI subcommands (`crates/radair/src/headless.rs`), and `push_raw_packet_in_memory` shares in-memory ring insertion between GUI and headless loading (`crates/radair/src/state/worker.rs`, `crates/radair/src/headless.rs`).

## Live hardware and workspace verification

Over-the-air tests on Linux (`wlx90de80b6a540`, MediaTek MT7612U `0e8d:7612`, `mt76x2u`) verified `pkexec` privilege prompting, multi-band channel hopping, sensor interval rotation, and managed-mode cleanup:

- `radair capture --iface wlx90de80b6a540 --hop all --duration 8`: captured `131` frames across `8` dwell segments (`2.4 GHz` channels `1/6/11` and `5 GHz` channels `36/40/44/48/52`), reported `27` BSSIDs, and restored `/sys/class/net/wlx90de80b6a540/type` to `1`.
- `radair-sensor sensor --iface wlx90de80b6a540 --hop 5g --interval 4 --max-intervals 2`: recorded `89` packets (`100.00%` coverage) in interval 1 and `314` packets (`99.79%` coverage, `CH 56` busiest at `183` frames) in interval 2, generated a `2`-window `trend` report (`403` frames), and restored `wlx90de80b6a540` to managed mode.

Workspace checks ran on Linux (`x86_64`) with cross-target checks for Windows (`x86_64-pc-windows-gnu`):

- `cargo test --locked --workspace`: 160 passed, 0 failed, 0 ignored (`47` `radair`, `2` `radair-sensor`, `1` `golden_cli`, `36` `wifi-capture`, `70` `wifi-core`, `4` `wifi-oui`), including regression tests for mixed `sudoers` `NOPASSWD` rules, late sensor disconnect errors, `F_DATAPAD` and protected GTK replay in `apply_wpa_psk`, and cross-channel `ampdu_ref` isolation plus PcapNG IDB caps.
- `cargo clippy --locked --workspace --all-targets -- -D warnings`: 0 warnings.
- `cargo clippy --locked --workspace --target x86_64-pc-windows-gnu -- -D warnings`: 0 warnings.
- `cargo check --locked -p radair --no-default-features --bin radair-sensor` (Linux and `x86_64-pc-windows-gnu`): passed.
- `RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps`: 0 warnings.
- `python3 scripts/license_audit.py`: 4/4 workspace crates verified (`GPL-3.0-or-later`), 383 third-party packages audited.
- `cargo fmt --all -- --check`, `bash -n`, and `python3 -m py_compile` on launch and helper scripts: passed.

## Assets and integrity checks

Tagging `v0.2.1` triggers `.github/workflows/release.yml` to build Windows (`RadAir.exe`, `radair-windows-x86_64.zip`), Linux (`.deb`, `radair-linux-x86_64.tar.gz`), and macOS (`RadAir-macos-universal.dmg`), along with `TEST_REPORT.md` and `SHA256SUMS.txt`. Follow [docs/RELEASE_SIGNING.md](RELEASE_SIGNING.md) to verify `SHA256SUMS.txt` with `--ignore-missing` (or `gh attestation verify` for GitHub Artifact Attestations).
