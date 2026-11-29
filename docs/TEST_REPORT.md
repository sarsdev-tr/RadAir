# RadAir `v0.4.7` test report

All 225 workspace tests passed on Linux. The merge tests cover protected dwell files, interface limits, clock alignment, and packet content checks in both memory and temporary files. The desktop export test opens a capture with a truncated frame and checks the original packet length after export.

The release workflow tests Linux, Windows, and macOS before packaging. Earlier hardware measurements and benchmark results retain their original versions.

> **Privacy & Reproducibility Guarantee:** All live residential captures (`86,591` frames on Linux `MT7612U`) were analyzed with `--anonymize-macs radair-field-2026 --keep-oui --deterministic`. No real household/neighbor SSIDs or un-anonymized individual MAC addresses appear anywhere in this document or repository.

---

## 1. Release verification summary

| Verification Domain | Status | Primary Evidence |
| :--- | :---: | :--- |
| **Workspace Tests & Lints** | **PASS** | **`225 / 225`** unit, UI smoke (`1440x860`, `1024x640`, `1024x260`), seeded adversarial smoke, & golden CLI tests across workspace binaries (`0` failed, `0` ignored); `0` Clippy warnings (Linux + `x86_64-pc-windows-gnu`); `0` rustdoc warnings |
| **License & Distribution Hygiene** | **PASS** | `GPL-3.0-or-later`, **`383`** workspace/third-party packages audited (`LICENSE AUDIT PASSED`), strict ASCII docs/scripts, `0` privacy leaks |
| **Airtime Calibration (`tshark 4.2.2` & `4.6.10`)** | **PASS** | `sample_capture.pcapng` (`3,156` frames): Linux TShark 4.2.2 MAE of `0.00 us` for `11a` and `11b`, and `6.00 us` for `11n`; What-If **`0.01 pp`** error; Vendor-IE **`0.00%` static FPR** |
| **Linux Live Monitor (`MT7612U`)** | **VERIFIED** | `v0.2.1` `wlx90de80b6a540` `pkexec` `--hop all` (`131` frames, `8` CHs) + `radair-sensor` `--hop 5g` (`2x4 s`, `403` frames); `CH 6`/`CH 36` `9.9-13.9 MiB` RSS, `<0.2 s` CPU; automatic `managed` restoration |
| **macOS Apple M2 Offline & GUI** | **VERIFIED** | `8.68 MiB` binary, **`11 / 11` PASS**, `1M` analyze `6.39-6.41 s` / `34.2-34.8 MiB` RSS, `1M` frames `~1.8x` faster & `5-6x` lighter than `tshark 4.6.10` |
| **Windows 11 Offline & GUI** | **VERIFIED** | `9.49 MiB` standalone `.exe` (zero extra DLLs), **`9 / 9` PASS**, `1M` analyze **`6.46 s`** (`154,727` fps) / `42.1 MiB` PeakWS, GUI idle `0%` CPU |
| **Windows 11 & macOS M2 Live Wi-Fi** | **EXPERIMENTAL** | Windows `MT7612U` `Error 50` passive fallback captured **`4,420` live frames (`894.6 KB`, `10.7 MiB` PeakWS, `0.38 s` CPU)** *(driver blocks channel switching)*; macOS `en0` Sequoia yields `0` raw frames |
| **Live Competitor Race (`Kismet 2026.10.R1`)** | **VERIFIED** | `CH 6`, `CH 36`, `All-Band Hopper` (`20 s` process tree): `radair-sensor` **`9.9-11.9 MiB` RSS** (`1.0-1.1 MiB` Private) / `0.04-0.09 s` CPU vs Kismet `62.9-63.4 MiB` RSS (`26.9-27.5 MiB` Private) / `0.71-0.76 s` CPU (`31-32` procs, `43.60 MiB` installed) |
| **Real Residential Field Traces (`86,591` Frames)** | **VERIFIED** | Fixed `5 GHz CH 64` (Idle + Active Load) & `16`-CH hopper (`0` parse errors): `11a` MAE **`1.76-3.36 us` (`1.44-3.47%`)**, `48` unique QBSS BSSIDs (`CH 11` **`36.27 pp`** unexplained -> `CH 56` `0.86 pp`), hopper Evil-Twin FPs **`12 -> 0`**, `0.00%` high-entropy Vendor-IE alerts |

---

## 2. Test environments and binary sizes

| Platform | CPU / RAM | OS / Kernel | Release Binary Size | Reference Tools Installed |
| :--- | :--- | :--- | ---: | :--- |
| **Linux (`pop-os`)** | AMD Ryzen 5 6600H (12 threads) / `14.81 GiB` | Pop!_OS 24.04 (`Linux 7.0.11`, `x86_64`) | `radair`: **`14.81 MiB`** (`15,524,864 B`) / `radair-sensor`: **`3.09 MiB`** (`3,240,064 B`) | `Kismet 2026.10.R1` (`43.60 MiB`), `tshark 4.2.2`, `Wireshark 4.2.2`, `tcpdump 4.99.4`, `airodump-ng` |
| **Windows 11 (`DESKTOP-DKLQGFT`)** | AMD Ryzen 5 6600H (12 threads) / `15.19 GiB` | Windows 11 IoT Enterprise LTSC (`10.0.26100`, `AMD64`) | `radair.exe`: **`9.49 MiB`** (`9,951,744 B`, standalone PE32+) | Npcap (`wpcap.dll` + `Packet.dll`); no Wireshark/TShark |
| **macOS (`arm64`)** | Apple M2 (8 cores) / `8.0 GiB` | macOS Sequoia (`Darwin 24.0.0`, `arm64`) | **`8.68 MiB`** (`9,100,912 B`, native Mach-O) | `tshark 4.6.10`, `Wireshark 4.6.10`, `tcpdump 4.99.1` |

### Release profile optimization (Linux, `opt-level = 3`, `lto = "thin"`, `strip = "symbols"`)

| Binary | Before LTO/Strip | After LTO/Strip | Delta | `1M analyze` Throughput |
| :--- | ---: | ---: | ---: | :--- |
| `radair` | `18.61 MiB` (`19,515,120 B`) | **`14.81 MiB`** (`15,524,864 B`) | **-20.4%** | `5.89 s` -> **`5.75 s`** |
| `radair-sensor` | `3.62 MiB` (`3,797,920 B`) | **`3.09 MiB`** (`3,240,064 B`) | **-14.7%** | -- |

---

## 3. Automated functionality and accuracy checks

### A. Cross-platform CLI checks
Linux and macOS passed **`11 / 11` checks** (`tshark 4.2.2` / `4.6.10`). Windows 11 passed **`9 / 9` native checks** (TShark/Python cross-checks are omitted on the Windows test host where TShark is absent):

| Test Case | Linux Wall | Windows 11 Wall | macOS M2 Wall | Verified Output |
| :--- | ---: | ---: | ---: | :--- |
| `radair --version` | `0.001 s` | `0.085 s` | `0.003 s` | `RadAir 0.4.1`, `rc=0` |
| `analyze --sample --psk Corp-Voice:radair2026 --fail-on-wids` | `0.066 s` | `0.152 s` | `0.080-0.088 s` | `rc=2`, `eapol_handshakes=1` |
| `diff --sample --sample` | `0.099 s` | `0.177 s` | `0.123-0.124 s` | `0` delta, `rc=0` |
| `frames --sample CSV` | `0.079 s` | `0.154 s` | `0.106 s` | `3,156` frames + headers, `rc=0` |
| `qbss --sample CSV` | `0.056-0.058 s` | `0.137 s` | `0.069-0.071 s` | Deterministic output, `rc=0` |
| `timeline --sample CSV` | `0.056-0.058 s` | `0.131 s` | `0.069-0.071 s` | Deterministic output, `rc=0` |
| `unexplained --sample JSON` | `0.056-0.058 s` | `0.137 s` | `0.069-0.071 s` | Deterministic output, `rc=0` |
| `vendor-ie --sample CSV` | `0.056-0.058 s` | `0.138 s` | `0.069-0.071 s` | Deterministic output, `rc=0` |
| `What-If predict+validate` (`bench-gen --whatif-pair`) | `0.047 s` | `0.268 s` | `0.050 s` | `4` entities, `max_error_pp = 0.01` (`< 2.0`) |
| `Vendor-IE FP/TP baseline` | `0.020 s` | -- | `0.023 s` | `static_fp = 0`, `mutating_tp = 2` |
| `tshark sample PHY MAE cross-check` | `0.257 s` | -- | `0.163-0.166 s` | Linux rerun with TShark 4.2.2 measured `0.00 us` MAE for 11a/11b and `6.00 us` for 11n |

### B. Synthetic multi-PHY, What-If and vendor IE accuracy ([ACCURACY.md](ACCURACY.md))

- On Linux, the 3,156-frame sample yielded `0.00 us` MAE for 11a/11b and `6.00 us` for 11n against TShark 4.2.2. The separate six-PHY trace (`72` frames) aligns on `11a`/`11b` (`0.00 us`), `11g` (`+6.00 us` Clause 19 signal extension), `11n` (`0.00 us` payload and non-A-MPDU MAE), `11ac` (`2.00 us` payload MAE), and `11ax` (`16` HE frames vs. blank durations in `tshark 4.2.2`).
- What-If Before/After validation (`760`-frame pair) achieves `0.01 pp` mean channel error across `4/4` entities (`+17.32 pp` predicted vs. `+17.33 pp` measured), and the Vendor-IE `0xDD` baseline records `0/5` static false positives and `2/2` mutating detections.
- Full per-PHY calibration tables and methodology live in [ACCURACY.md](ACCURACY.md).

---

## 4. Cross-platform offline CLI and GUI performance ([PERFORMANCE.md](PERFORMANCE.md))

Full `100k`, `300k`, and `1M` mixed-PHY `.pcapng` CLI benchmarks and desktop GUI (`Idle`, `100k`, `300k`) measurements across Linux, Windows 11, and macOS Apple M2 live in [PERFORMANCE.md](PERFORMANCE.md):

- On `1,000,000` frames (`1,020.4 MiB`), `radair analyze` finishes in `5.75 s` / `42.7 MiB` RSS on Linux, `6.46 s` (`154,727` fps) / `42.1 MiB` PeakWS on Windows 11, and `6.39-6.41 s` / `34.2-34.8 MiB` RSS on Apple M2.
- On `1,000,000`-frame CSV export (`radair frames`), RadAir is `5.2x` faster with `8.1x` less peak RSS than `tshark 4.2.2` on Linux (`7.58 s` / `42.4 MiB`), and `~1.8x` faster with `5.0-6.1x` less peak memory than `tshark 4.6.10` on Apple M2 (`7.41-7.69 s` / `40.1-48.0 MiB`).
- Desktop GUI idle overhead stays at `0.0%` CPU on all three operating systems (`152.2 MiB` RSS / `48.4 MiB` Private on Linux, `102.1 MiB` WS on Windows 11, `94.0-95.1 MiB` RSS on Apple M2).

---

## 5. Live monitor capture and Kismet benchmarks ([PERFORMANCE.md](PERFORMANCE.md))

Full per-channel (`CH 6`, `CH 36`, `All-Band Hopper`) process-tree measurements for `radair capture`, `radair-sensor`, `Kismet 2026.10.R1`, `tshark`, `tcpdump`, and `airodump-ng` on Linux `MT7612U` (`wlx90de80b6a540`) live in [PERFORMANCE.md](PERFORMANCE.md):

- Across `20 s` full process-tree runs, `radair-sensor` uses `9.9-11.9 MiB` Peak RSS (`1.0-1.1 MiB` Private Dirty, `0.04-0.09 s` CPU, `2` procs, `3.09 MiB` installed) compared to `Kismet 2026.10.R1` at `62.9-63.4 MiB` Peak RSS (`26.9-27.5 MiB` Private Dirty, `0.71-0.76 s` CPU, `31-32` procs, `43.60 MiB` installed).
- Platform live-capture status for Windows 11 + `MT7612U` (`Error 50` passive capture of `4,420` frames in `15.18 s` at `10.7 MiB` WS, `Experimental`) and macOS Apple M2 `en0` (`0` raw frames in Sequoia `rfmon`, `Experimental`) is tracked alongside [HARDWARE_MATRIX.md](HARDWARE_MATRIX.md).

---

## 6. Residential field captures and QBSS validation ([ACCURACY.md](ACCURACY.md))

Anonymized over-the-air residential captures on Linux `MT7612U` (`86,591` frames total across `45 s` `5 GHz CH 64/80` idle/load and a `60 s` 16-channel `2.4/5 GHz` survey; `0` parse errors, `0.0%` rate-estimated frames) are tabulated in [ACCURACY.md](ACCURACY.md):

- Repeated deterministic `--anonymize-macs` runs on the `79,926`-frame load trace produce byte-identical SHA-256 JSON reports (`f47fd31adafb2f97d0d7bcb0924f75828f7837e9a8a1c5efa25ca9416ad07e56`).
- Over-the-air `tshark 4.2.2` calibration yields `1.76-3.36 us` (`1.44-3.47%`) `11a` MAE after restoring the `4 B` hardware FCS stripped by `mt76x2u`, and `48` QBSS BSSIDs confirm expected occupancy gaps (`36.27 pp` on `2.4 GHz CH 11` down to `0.86 pp` on `5 GHz CH 56`).
- Real-air `diff` (`CH 64` Idle vs. Load) captures `+10.7 pp` utilization and `-54.7 pp` beacon overhead (`[HIGH_MGMT_>25%]` resolved), `216` Vendor-IE streams produce `0.00%` high-entropy alerts, and DS/HT channel attribution cuts hopper Evil-Twin false positives from `12` to `0`.

---

## 7. Release fixes and unverified hardware scope

### Fixes verified for `v0.4.4`

All 210 workspace tests passed on Linux. The frames export regression checks an input path, a hard link, an invalid capture with an existing output file, and a successful replacement. The timeline test clicks Reset with an active selection. Scenario validation covers matching, missing and incorrect keys and a different `--keep-oui` setting. The dwell CSV test reads back both a known width and an unknown width.

### Fixes verified for `v0.4.3` (`208 / 208` workspace tests)
1. Live, remote, and sensor capture (`wifi-capture`, `radair-sensor`): Evaluated exact worker `sudoers` rules in `live.rs`, added HT40 sideband selection and Linux width fallback reporting, drained buffered libpcap packets before `poll()`, preserved the `1200ms` SSH teardown wait and isolated remote `iw` hopper output, surfaced partial remote sensor failures in `run_multi_remote_sensor_capture`, rejected duplicate `capture-multi` interfaces, seeded fixed-channel sensor dwell from each interval boundary in `run_sensor_stream_from_receiver`, and skipped timestamp-less JSONL objects in `radair trend`.
2. Core PHY, decryption, and analytics (`wifi-core`, `wifi-oui`): Retained counters for channel-less captures, matched virtual AP prefixes against each burned-in physical radio, computed `--retry-cap` against remaining frames, ignored invalid dwell intervals and compared QBSS against channel-wide airtime in `compute_unexplained_occupancy`, accepted `Secure=1` EAPOL M2 key renewals and deduplicated multicast GTK attempts, stopped mapping `PRE_FEC_PAD` to HE packet extension duration while reading Radiotap bitmaps as fixed-size words without per-packet `Vec` allocations, evicted oldest baselines at `MAX_SEQ_TRACKERS`, excluded bad-FCS beacons from merge alignment while clamping output timestamps to `u64::MAX / 1_000`, preserved capture host CSV headers, and accepted full-length CIDR OUI overrides.
3. Desktop UI, headless CLI, scripts, and CI (`radair`, `scripts/`, `.github/`): Waited for live adapter teardown before restart, rebuilt packet indices on demand, aligned `!warn:any` and `!wids:any` across views and exports, bounded packet detail, station cluster, timeline, and RSSI widgets, cleared deferred treemap clicks, rejected frame-level filters on summary commands and anonymized MAC filters in `radair validate`, isolated primary-channel busy time in `scripts/ap_survey_logger.sh`, drained verbose benchmark output in `scripts/bench_competitors.py`, and pinned GitHub Actions by commit SHA in `.github/workflows/release.yml`.

### Fixes verified for `v0.4.2` (`199 / 199` workspace tests)
1. Remote SSH watchdog and `sudoers` precedence (`wifi-capture`): Duplicated SSH stdin onto descriptor `3` (`exec 3<&0`), closed descriptor `3` in `tcpdump` and hopper subshells (`3<&-`), switched watchdog reads to `cat <&3`, cleared traps inside `cleanup()`, passed `ssh -T`, increased teardown timeout to `1200ms`, added a live Unix shell watchdog regression test, and fixed `sudo_list_grants_nopass_for_exe` to apply `sudoers` last-match-wins semantics.
2. Core decryption and WIDS accuracy (`wifi-core`): Guarded `Wpa2Decryptor::try_decrypt_frame_with_cipher` pairwise TK fallback with `!is_group_frame`, skipped already-tried `(bssid, sta)` pairs, and excluded non-LAA `SecurityLevel::Unknown` sibling BSSIDs from mixed `EvilTwinSuspect` conflict emission.
3. UI layout, reference script, and release packaging (`radair`, `scripts/`, `.github/`): Fixed first-click one-frame dissector overflow and `40.0` short-viewport height floor in `packets_view.rs`, cached `critical_bssids` inside `NetworkRowsCache`, keyed `scripts/compare_reference.py` `--qbss` lookups on `(sec, band, ch)` with `rel_ts_us`, pinned `cargo-bundle` `0.12.0`, refreshed `.deb` `Installed-Size`, switched `CHANGELOG.md` extraction to literal prefix matching, and recaptured the fullscreen `1920x1080` `17_modal_about_license.png` screenshot.

### Fixes verified for `v0.4.1` (`197 / 197` workspace tests)
1. Core PHY, WIDS, and decryption (`wifi-core`): Added `40 MHz` VHT and `16`-stream EHT airtime lookups, excluded `SecurityLevel::Unknown` from security mismatch alerts, retained channel `0` BSSIDs, preserved confirmed security flags across truncated IEs, restricted raw EAPOL decryption checks to unicast MPDUs (`<= 1024` bytes), bounded `anonymize_macs_in_text` octet boundaries, indexed dwell occupancy lookup, and added NIST SP 800-38D AES-GCM, IEEE 802.11i PRF-384, and OpenSSL AES-CCM test vectors.
2. Live, remote, and headless capture (`wifi-capture`, `radair` CLI): Added SSH stdin-EOF watchdog teardown and `ip link set ... down` before managed restoration, tightened `sudoers` `NOPASSWD`/`PASSWD` negation rules, initialized `Notice` timers, checked `phy80211 || wireless`, fixed `radair frames` `sec:weak` and strict filter token errors, guarded regular-file metadata pre-reads for FIFO streaming, and subtracted `recorded_s` for live sensor interval start timestamps.
3. Desktop UI and packaging (`radair`, `packaging/`): Fixed `show_remote_modal` close handling, preserved pending filter debounces during live polling, tracked `abs_pkt_idx` in `PacketDecryptCache`, tracked prior-frame focus for `Esc`, separated alert chips by band, pixel-binned sparkline airtime bars, fixed `1024x640` panel heights and QoS/`+HTC` dissector spans, cached network and Vendor-IE rows, and fixed `radair-sensor.service` (`/usr/bin/radair-sensor` + `${RADAIR_SENSOR_*}` defaults) and `.deb` `512x512` icon installation.

### Hardware checks awaiting equipment

- The 6 GHz PSC hopper and 802.11ax airtime calculation have software coverage. Field verification requires a 6 GHz adapter.
- Multi-adapter capture and merge tests use multi-interface traces. The field setup had one MT7612U adapter.
- The OpenWrt survey and configuration-change checks ran on fixtures. A controlled access point is still needed for a field comparison.
- The ARM64 sensor has cross-build and emulated replay coverage. Sustained capture on a physical Raspberry Pi remains untested.
