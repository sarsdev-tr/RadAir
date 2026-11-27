# RadAir v0.2.1 release notes

This patch release fixes live Linux sudo and pkexec probing found during hardware testing, closes sensor disconnect and capture deadline bugs, removes duplicate PcapNG and Radiotap parsing, and simplifies headless CLI parsing while bumping workspace crates to `0.2.1`.

No new third-party dependencies were added. Release assets are built and attached by GitHub Actions when the `v0.2.1` tag runs.

## Live capture and sensor fixes

- `sudo_list_grants_nopass_for_exe` and `can_run_sudo_nopass` replace the bare `sudo -n -l <exe>` exit-code check in `crates/wifi-capture/src/live.rs`. Systems whose `/etc/sudoers.d` files allow another `NOPASSWD` command alongside a passworded `(ALL : ALL) ALL` rule previously caused `sudo -n` to fail before `pkexec` could run; the parser now requires either passwordless `sudo -n true` or an explicit matching `NOPASSWD:` rule scoped to `(ALL` or `(root` for the RadAir executable, falling back to `pkexec`.
- Initial duration deadlines in `run_headless_capture_to_file_internal`, `run_headless_capture_to_analyzer`, and interval `0` of `run_sensor_stream_from_receiver` wait until the first `CaptureEvent::Packet` or `CaptureEvent::ChannelSwitch` arrives (`crates/wifi-capture/src/offline.rs`), so desktop `pkexec` authentication does not count against the capture duration.
- `run_headless_capture_to_file`, `run_headless_capture_to_analyzer`, and `multi_local::run_multi_local_capture` call `crate::live::reset_signal_stop()` before starting child watchers (`crates/wifi-capture/src/offline.rs`, `crates/wifi-capture/src/multi_local.rs`).
- `run_sensor_stream_from_receiver` checks `interval_packets == 0 && interval_idx == 0` before calling `capture_err.take()`, preserving live capture errors after interval `0` or after packets have arrived so `radair-sensor` exits non-zero under `systemd` `Restart=on-failure` and skips empty error intervals (`crates/wifi-capture/src/offline.rs`).

## Parsing, decryption, and CLI improvements

- `parse_80211_frame_with_radiotap` shares a single `parse_radiotap` decode inside `CaptureAnalyzer::ingest_radiotap_packet` instead of decoding Radiotap headers twice per frame (`crates/wifi-core/src/ieee80211.rs`, `crates/wifi-core/src/lib.rs`).
- Multi-channel A-MPDU reference lookup (`prev_ampdu_ref_by_ch`) in `CaptureAnalyzer::ingest_radiotap_packet` drops the `.or(self.prev_ampdu_ref)` fallback when `ch.1 > 0`, preventing `CH 36` state from leaking into a channel with no active entry (`crates/wifi-core/src/lib.rs`).
- `CaptureAnalyzer::observe_eapol_from_raw_frame` extracts shared `strip_mpdu_datapad`, clear M1..M4, and PTK-protected EAPOL Group Key rotation handling, fixing `RadAirState::apply_wpa_psk` when a user supplies a passphrase after loading an encrypted capture (`crates/wifi-core/src/lib.rs`, `crates/radair/src/state/worker.rs`).
- `wifi_core::visit_capture_reader` shares Pcap and PcapNG streaming with `read_exact` and `MAX_PCAPNG_INTERFACES = 256` across `visit_capture_frames` and `merge::read_source_packets`, removing 87 duplicate lines (`crates/wifi-core/src/lib.rs`, `crates/wifi-core/src/merge.rs`, `crates/wifi-capture/src/offline.rs`).
- `read_file_packets_with_meta` returns packets alongside inline `CaptureFileMetadata` so headless `load_state_sync` computes SHA-256 and SHB/IDB fields in one file pass (`crates/wifi-capture/src/offline.rs`, `crates/radair/src/headless.rs`).
- `record_channel_switch` and `finish_pending_dwell` evict capped `dwell_segments` entries in batches of at least `1024` via `drain(..drop_n)` instead of `remove(0)` (`crates/wifi-core/src/lib.rs`).
- `CommonCliFlags`, `take_opt_val`, `parse_csv_or_jsonl_format`, and `push_single_positional` replace repeated flag parsing across nine CLI subcommands (`crates/radair/src/headless.rs`), and `push_raw_packet_in_memory` shares in-memory ring insertion between GUI and headless loading (`crates/radair/src/state/worker.rs`, `crates/radair/src/headless.rs`).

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
