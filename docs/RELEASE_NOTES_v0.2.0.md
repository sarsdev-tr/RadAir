# RadAir v0.2.0 release notes

This release fixes correctness, cross-platform live capture, CLI validation, and GUI state issues found during full-codebase debugging and review, while bumping all workspace crates to `0.2.0`.

No new third-party dependencies were added. Release assets are attached automatically by GitHub Actions when the `v0.2.0` tag builds.

## Packet parsing, decryption, and analysis

- Radiotap `F_DATAPAD` padding between the 802.11 MAC header and payload is now stripped before Protected EAPOL key extraction and airtime byte accounting (`crates/wifi-core/src/lib.rs`, `crates/wifi-core/src/ieee80211.rs`).
- A-MPDU reference tracking (`prev_ampdu_ref_by_ch`) is isolated per `(Band, channel)` so multi-channel captures do not merge preamble accounting across channels.
- BSSIDs seen only in Data frames remain at `SecurityLevel::Unknown` instead of triggering false weak Open security warnings.
- Quoted filter tokens that contain colons, such as `"Corp:5G"`, parse as `FreeText` via explicit `fully_quoted` token tracking rather than field queries, while `ssid:"Guest (5G)"` keeps targeting SSID matching (`crates/wifi-core/src/filter.rs`).
- Multi-adapter packet deduplication includes `Band` in `MergeDedupKey`, and What-If percentage clamping constrains `point_reduction_pct` to `0.0..=100.0` with finite fallbacks (`crates/wifi-core/src/merge.rs`, `crates/wifi-core/src/what_if.rs`).
- `MacPseudonymizer` stores its key in `Vec<u8>` and wipes it through `zeroize_slice` on drop, removing the `unsafe` byte-slice cast from `crates/wifi-core/src/provenance.rs`.
- `CaptureAnalyzer` exposes `set_oui_database` so custom OUI overrides propagate to reported vendor names across all frames and views.

## Cross-platform live and offline capture

- Live `libpcap` / Npcap decoding in `crates/wifi-capture/src/live.rs` defines explicit target-specific `PcapTimeval` layouts (Windows, macOS, NetBSD, OpenBSD, non-x86 FreeBSD, Linux x32/musl, and 32-bit glibc `t64` alignment handling).
- Unix live capture polls `pcap_get_selectable_fd` alongside `BreakableHandle` / `pcap_breakloop` cancellation, signal watchers use `Once` initialization with non-clearing atomic state plus `reset_signal_stop()` (and `SetConsoleCtrlHandler` on Windows), and channel hoppers clean up through RAII `HopperGuard`.
- Windows live channel hopping filters channels `<= 255`, skips per-channel `ERROR_NOT_SUPPORTED` (`50`), and falls back to passive capture for other `WlanSetInterface` failures instead of failing immediately.
- Privilege-helper probing checks `sudo -n -l <exe>`, caps child stderr capture at 64 KiB, halts workers if stdout framing fails, and waits up to 5 seconds during teardown before forcing termination.
- Linux adapter tooling validates both `CapEff` and `CapAmb` masks, requires UID `0` and port-scoped `usb-recover:vid:pid:port` IDs with sibling-safe `/sys/bus/usb/devices` iteration and per-chip `usb_unload_chain_for_driver`, rolls back monitor interfaces when `iw`/`ip` setup fails, and checks `parse_iw_phy_supports_monitor` (`crates/wifi-capture/src/radio_linux.rs`).
- macOS BPF enumeration scans `/dev/bpf0..=255` skipping `EBUSY`, rejects channels outside `1..=255` and deprecated `airport` output, and Windows UAC relaunch in `relaunch_as_administrator` initializes STA COM via `ole32.dll` (`crates/wifi-capture/src/radio_macos.rs`, `crates/wifi-capture/src/radio_win.rs`).
- Multi-adapter local capture uses `0o700` temp directories, `0o600` `O_EXCL` capture files, `CancelOnPanic` cleanup, and shared cancellation flags (`crates/wifi-capture/src/multi_local.rs`).
- Offline and remote PcapNG streaming enforces `MAX_PCAPNG_INTERFACES = 256`, reads file headers with `read_exact`, allocates the 64 KiB scratch buffer on the heap, streams `CaptureEvent::FileMetadata` inline (including over stdio tag `6`), recovers ring sequence numbers via `scan_max_ring_seq` with pre-create pruning, rolls back staged spill files on `ENOSPC`, removes an unreachable `.unwrap_err()` panic path in `parse_multi_sensor_specs`, tries all resolved TCP endpoints, drains SSH stderr cleanly, installs SSH `trap` cleanup handlers, and reports clear errors for `fifo://` on non-Unix hosts (`crates/wifi-capture/src/offline.rs`, `crates/wifi-capture/src/remote.rs`).

## Desktop UI, CLI, sensor daemon, and packaging

- Unrecognized CLI flags return exit code `2` while ignoring macOS LaunchServices `-psn_*` arguments, and Windows GUI launches avoid attaching a parent console unless running a CLI subcommand (`crates/radair/src/main.rs`).
- Headless CLI commands validate `--policy` strictly via `RfPolicyProfile::try_from_slug` and per-command `--format` parsers (`analyze`, `diff`, `capture-multi`, `merge`), removing invalid format combinations and honoring `--no-header-comments` in CSV reports (`crates/radair/src/headless.rs`, `crates/radair/src/sensor.rs`).
- `radair-sensor` adds `--max-days` (default `30`) daily JSONL pruning (`prune_old_sensor_logs`), streams captures continuously through `offline::run_headless_sensor_stream` with accurate stop timing, and suppresses stdout JSON in `trend` when writing `--out` (`crates/radair/src/sensor.rs`, `crates/radair/src/sensor_bin.rs`).
- GUI capture loading receives file metadata asynchronously via `CaptureEvent::FileMetadata`, uses `shutdown_worker_async()` before switching captures, keeps `selected_packet_idx` aligned across packet ring eviction, caps raw packet spill at 512 MiB, drops failed ring writers on flush errors, preserves UI traces across Tab/Esc/Backspace navigation keys, and loads `config.oui_override_path` across FCS filter mode changes (`crates/radair/src/state/mod.rs`, `crates/radair/src/state/worker.rs`).
- Added a pure-Rust Win32 `.res` icon embedder in `crates/radair/build.rs` for `assets/radair.ico` (`windows` + `msvc`), added `iproute2` to `deb_depends`, enabled `DynamicUser=yes` in `packaging/radair-sensor.service`, preserved caller working directories and Windows exit codes in `start_radair.sh` and `start_radair.cmd`, and updated SHA-256 verification examples in `docs/RELEASE_SIGNING.md`.

## Verification

All checks ran against the `v0.2.0` tree on Linux with cross-target checks for Windows (`x86_64-pc-windows-gnu`):

- `cargo test --locked --workspace`: 156 passed, 0 failed, 0 ignored (`46` `radair`, `2` `radair-sensor`, `1` `golden_cli`, `34` `wifi-capture`, `69` `wifi-core`, `4` `wifi-oui`).
- `cargo clippy --locked --workspace --all-targets -- -D warnings`: 0 warnings.
- `cargo clippy --locked --workspace --target x86_64-pc-windows-gnu -- -D warnings`: 0 warnings.
- `cargo check --locked -p radair --no-default-features --bin radair-sensor` (Linux and `x86_64-pc-windows-gnu`): passed.
- `RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps`: 0 warnings.
- `python3 scripts/license_audit.py`: 4/4 workspace crates verified (`GPL-3.0-or-later`), 383 third-party packages audited across 26 license expressions.
- `cargo fmt --all -- --check`, `bash -n`, and `python3 -m py_compile` on launch/helper scripts: passed.

## Assets and integrity checks

Tagging `v0.2.0` triggers `.github/workflows/release.yml` to build Windows (`RadAir.exe`, `radair-windows-x86_64.zip`), Linux (`.deb`, `radair-linux-x86_64.tar.gz`), and macOS (`RadAir-macos-universal.dmg`), along with `TEST_REPORT.md` and `SHA256SUMS.txt`. Download `SHA256SUMS.txt` alongside your platform package and follow [docs/RELEASE_SIGNING.md](RELEASE_SIGNING.md) to verify hashes with `--ignore-missing` (and GitHub Artifact Attestations via `gh attestation verify` when verifying SLSA provenance).
