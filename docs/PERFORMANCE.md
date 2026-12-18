# RadAir performance benchmark and competitor comparison

Measured across Linux (`x86_64`), Windows 11 (`AMD64`), and macOS (`arm64` Apple Silicon) using [`scripts/bench_competitors.py`](../scripts/bench_competitors.py) and native platform benchmark runs.

## Test environments and binary footprint (Linux and Windows 11 measured 2026-12-18 for `v0.5.0`; macOS measured 2026-11-24)

| Platform | CPU / RAM | OS / Kernel | `radair` Binary Size | Local Competitors / Reference Tools |
| :--- | :--- | :--- | ---: | :--- |
| **Linux (`x86_64`)** | AMD Ryzen 5 6600H (12 cores) / `14.81 GiB` | Pop!_OS 24.04 (`Linux 7.2.15-76070215-generic`) | **`16.32 MiB`** (`17,117,640 B`, stripped, incl. embedded IBM Plex fonts) / `radair-sensor`: **`3.59 MiB`** (`3,759,160 B`) | `Kismet 2026.10.R1` (`43.60 MiB` / `44,651 KB` installed pkgs), `TShark 4.2.2`, `Wireshark 4.2.2`, `tcpdump 4.99.4`, `airodump-ng` |
| **Windows 11 (`AMD64`)** | AMD Ryzen 5 6600H (12 cores) / `15.19 GiB` | Windows 11 IoT Enterprise LTSC (`10.0.26100`) | **`10.38 MiB`** (`10,880,000 B`, standalone PE32+ incl. embedded IBM Plex fonts) / `radair-sensor`: **`3.32 MiB`** (`3,476,480 B`) | Built-in OS DLLs only; Npcap DLLs verified |
| **macOS (`arm64`)** | Apple M2 (8 cores) / `8.0 GiB` | macOS Sequoia (`Darwin 24.0.0`) | **`8.68 MiB`** (`9,100,912 B`, native Mach-O) | `TShark 4.6.10`, `Wireshark 4.6.10`, `tcpdump 4.99.1` |

*(Historical Linux LTO check `[profile.release]` (`opt-level = 3`, `lto = "thin"`, `strip = "symbols"`): reduced `radair` from `18.61 MiB` to `14.81 MiB` (-20.4%) and `radair-sensor` from `3.62 MiB` to `3.05-3.09 MiB`. In `v0.5.0`, embedding IBM Plex Sans Regular, SemiBold, and Mono adds font assets to the standalone `radair` GUI binary on Linux (`16.32 MiB`) and Windows (`10.38 MiB`).)*

## 1. Cross-platform offline CLI benchmark (mixed-PHY `.pcapng`)

Input traces generated deterministically via `radair bench-gen` (`11a` beacons, `11ac` VHT 80 MHz A-MPDU, `11b` 2 Mbps CCK retries, `11ax` HE 80 MHz 2SS).

| Workload | Tool / Role | Linux Wall / RSS | Windows 11 Wall / PeakWS | macOS M2 Wall / RSS |
| :--- | :--- | ---: | ---: | ---: |
| `100,000` frames (`102.0 MiB`) | `radair analyze` (full RF/WIDS/Quality JSON) | **1.91 s** / **17.1 MiB** | **0.92 s** / **17.2 MiB** | **0.65-0.66 s** / **22.2-22.3 MiB** |
| `100,000` frames (`102.0 MiB`) | `radair frames` (802.11 CSV stream) | **2.09 s** / **16.8 MiB** | **1.16 s** / **17.3 MiB** | **0.73 s** / **21.6-21.9 MiB** |
| `100,000` frames (`102.0 MiB`) | `tshark -T fields` (802.11 CSV export) | 5.48 s / 163.4 MiB (`4.2.2`) | -- | 1.47-1.52 s / 114.3-114.5 MiB (`4.6.10`) |
| `100,000` frames (`102.0 MiB`) | `tcpdump -n -r` (raw dump only, zero RF analytics) | 0.52 s / 5.9 MiB | -- | 0.24 s / 2.0-2.3 MiB |
| `300,000` frames (`306.1 MiB`) | `radair analyze` (full RF/WIDS/Quality JSON) | **2.40 s** / **19.7 MiB** | **2.57 s** / **22.2 MiB** | **1.93-1.94 s** / **26.5-26.7 MiB** |
| `300,000` frames (`306.1 MiB`) | `radair frames` (802.11 CSV stream) | **3.12 s** / **23.9 MiB** | **3.30 s** / **22.2 MiB** | **2.21-2.22 s** / **25.7-26.4 MiB** |
| `300,000` frames (`306.1 MiB`) | `tshark -T fields` (802.11 CSV export) | 15.90 s / 203.8 MiB (`4.2.2`) | -- | 3.99-4.09 s / 153.8-154.3 MiB (`4.6.10`) |
| `300,000` frames (`306.1 MiB`) | `tcpdump -n -r` (raw dump only, zero RF analytics) | 1.55 s / 5.9 MiB | -- | 0.66-0.67 s / 1.9 MiB |
| `1,000,000` frames (`1020.4 MiB`) | `radair analyze` (full RF/WIDS/Quality JSON) | **7.97 s** / **34.4 MiB** | **8.05 s** / **33.2 MiB** | **6.39-6.41 s** / **34.2-34.8 MiB** |
| `1,000,000` frames (`1020.4 MiB`) | `radair frames` (802.11 CSV stream) | **10.42 s** / **35.3 MiB** | **10.95 s** / **32.8 MiB** | **7.41-7.69 s** / **40.1-48.0 MiB** |
| `1,000,000` frames (`1020.4 MiB`) | `tshark -T fields` (802.11 CSV export) | 53.17 s / 342.5 MiB (`4.2.2`) | -- | 13.44-13.52 s / 239.9-293.0 MiB (`4.6.10`) |
| `1,000,000` frames (`1020.4 MiB`) | `tcpdump -n -r` (raw dump only, zero RF analytics) | 5.17 s / 5.8 MiB | -- | 2.22-2.23 s / 2.1-2.2 MiB |

- On Linux (`1,000,000` frames, `v0.5.0`), `radair frames` is 5.1x faster (`10.42 s` vs `53.17 s`) with 9.7x less RAM (`35.3 MiB` vs `342.5 MiB`) than `tshark 4.2.2`.
- On Apple Silicon (`M2`) against `tshark 4.6.10`, `radair frames` is 1.75-1.82x faster (`7.41-7.69 s` vs `13.44-13.52 s`) with 5.0-6.1x less peak memory (`40.1-48.0 MiB` vs `239.9-293.0 MiB`).

### Merge memory and runtime on Linux (2026-11-30)

The table shows medians from three runs on Linux x86_64 with Rust 1.100.0 release builds. Each merge run rewrote one `bench-gen` capture to PCAPNG. The before and after RadAir outputs matched byte for byte.

| Workload | RadAir before (`01450c6`) | RadAir after | Mergecap 4.2.2 |
| --- | ---: | ---: | ---: |
| 100,000 frames, 102.0 MiB | 0.36 s / 133.8 MiB | 0.27 s / 38.4 MiB | |
| 1,000,000 frames, 1020.4 MiB | 3.42 s / 1259.9 MiB | 3.08 s / 257.9 MiB | 1.54 s / 7.2 MiB |

Each cell gives wall time and peak RSS from `/usr/bin/time`. To repeat the test, generate an input with `radair bench-gen --frames 1000000 --out input.pcapng`, then time `radair merge input.pcapng --out output.pcapng` and `mergecap -F pcapng -w mergecap.pcapng input.pcapng`.

Mergecap was faster in this file rewrite. RadAir also parses each frame to produce adapter statistics. For multiple inputs, RadAir supports beacon-based clock alignment and cross-adapter deduplication. The rewrite timings cover one input.

A separate three-run comparison merged two copies of a 500,000-frame trace. Before the frame-content check (`ea8c089`), the median was 2.93 s with 209.7 MiB peak RSS. With the check, it was 3.01 s with 163.1 MiB peak RSS. Both builds kept 500,000 frames and produced byte-identical captures for these inputs.

On the 100,000-frame trace, `radair frames --format csv --deterministic` took 0.76 s and 23.9 MiB peak RSS. The eight-field TShark export configured in the benchmark script took 4.07 s and 153.9 MiB. The CSV schemas differ.

## 2. Live desktop GUI benchmark (Linux Wayland, Windows 11, macOS M2)

| Scenario | App | Linux RSS (Priv) / CPU / Idle | Windows 11 WS (Priv) / CPU / Idle | macOS M2 RSS / CPU / Idle |
| :--- | :--- | ---: | ---: | ---: |
| **Idle (empty window)** | **RadAir GUI** | **103.5 MiB** (`33.2` Priv) / **0.09 s** / **0.0%** | **98.2 MiB** (`119.7` Priv) / **0.20 s** / **0.0%** | **94.0-95.1 MiB** / **0.25-0.28 s** / **0.0%** |
| **Idle (empty window)** | Wireshark GUI | 302.1 MiB (`98.7` Priv) / 3.24 s / 14.6% | -- | 228.3-228.6 MiB / 0.63 s / 0.7% |
| `100,000` frames (`102.0 MiB`) | **RadAir GUI** | **216.4 MiB** (`145.4` Priv) / **2.25 s** / **0.0%** | **233.4 MiB** (`238.0` Priv) / **2.41 s** / 2.1% | **210.8-217.0 MiB** / **1.58-1.60 s** / 0.0% |
| `100,000` frames (`102.0 MiB`) | Wireshark GUI | 378.6 MiB (`167.9` Priv) / 6.65 s / 0.0% | -- | 300.6-301.0 MiB / 1.79-1.85 s / 0.3% |
| `300,000` frames (`306.1 MiB`) | **RadAir GUI** | **388.1 MiB** (`316.8` Priv) / **6.53 s** / **0.0%** | **413.9 MiB** (`415.7` Priv) / **6.75 s** / 0.0% | **391.5-416.4 MiB** / **4.74-4.75 s** / 0.0% |
| `300,000` frames (`306.1 MiB`) | Wireshark GUI | 517.2 MiB (`311.1` Priv) / 10.98 s / 0.0% | -- | 421.3-421.9 MiB / 4.22-4.23 s / 0.0-0.3% |

## 3. Live monitor-mode capture benchmark and field observations

### A. Linux MT7612U (`wlx90de80b6a540`, `15 s` sequential per tool)

Measured via `scripts/bench_competitors.py --mode live --iface wlx90de80b6a540 --duration 15`. Tools ran sequentially over live over-the-air RF traffic; `wlx90de80b6a540` restored cleanly to `managed` mode afterwards.

| Channel | Tool | Wall (s) | Max RSS (MiB) | CPU Total (s) | Frames | Output Size (KB) | Notes |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| **2.4 GHz CH 6** | `radair capture` | 16.04 | **12.0** | **0.08** | 816 | 280.4 | Monitor capture + `.pcapng` + `.dwell.csv` |
| **2.4 GHz CH 6** | `radair-sensor` | 16.10 | **11.8** | **0.11** | 1,037 | 0.4 | Live capture + full RF/WIDS analysis + JSONL (`371 B`) |
| **2.4 GHz CH 6** | `tshark` (monitor iface) | 15.62 | 143.7 | 0.24 | 1,015 | 343.3 | Packet capture only (`dumpcap` child); ~12x more RSS |
| **2.4 GHz CH 6** | `tcpdump` (monitor iface) | 15.03 | 9.1 | 0.00 | 949 | 321.5 | Raw dump baseline (no RF/WIDS analytics) |
| **2.4 GHz CH 6** | `airodump-ng` | 16.26 | 8.2 | 15.16 | 288 | 74.7 | Busy terminal redraw loop (~190x more CPU than `radair`) |
| **5 GHz CH 36** | `radair capture` | 16.04 | **11.9** | **0.15** | 2,676 | 558.8 | Monitor capture + `.pcapng` + `.dwell.csv` |
| **5 GHz CH 36** | `radair-sensor` | 16.05 | **11.6** | **0.18** | 3,337 | 0.4 | Live capture + full RF/WIDS analysis + JSONL (`367 B`) |
| **5 GHz CH 36** | `tshark` (monitor iface) | 15.64 | 143.5 | 0.24 | 3,194 | 529.6 | Packet capture only; ~12x more RSS |
| **5 GHz CH 36** | `tcpdump` (monitor iface) | 15.02 | 9.1 | 0.00 | 3,458 | 507.2 | Raw dump baseline (no RF/WIDS analytics) |
| **5 GHz CH 36** | `airodump-ng` | 16.17 | 8.2 | 15.28 | 2,272 | 117.1 | Busy terminal redraw loop (~102x more CPU than `radair`) |

### 3B. Live process-tree benchmark: RadAir vs Kismet `2026.10.R1` (`wlx90de80b6a540`, `20 s` per tool)

Measured by sampling the full descendant process tree (`/proc` every `0.25 s`: `Private_Dirty`, `Pss`, `VmRSS`, process count, cumulative CPU seconds) and reading packet/device counts from Kismet's SQLite `.kismet` database. Installed disk footprint: `radair-sensor` **`3.09 MiB`** vs `kismet*` packages **`43.60 MiB`** (`44,651 KB`).

| Scenario | Tool | Wall (s) | Tree Peak RSS (MiB) | Tree Peak PSS (MiB) | Tree Peak Priv (MiB) | Tree CPU (s) | Procs | Frames / Pkts | Output Size |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **CH 6 (2.4 GHz)** | `radair capture` | 20.65 | **12.1** | **8.8** | **1.3** | **0.05** | 2 | 1,392 | `340.0 KB` `.pcapng` |
| **CH 6 (2.4 GHz)** | `radair-sensor` | 20.63 | **9.9** | **6.7** | **1.1** | **0.06** | 2 | 1,447 | `0.4 KB` JSONL |
| **CH 6 (2.4 GHz)** | `kismet` (`2026.10.R1`) | 20.24 | 63.0 | 38.8 | 26.9 | 0.71 | 32 | 257 | `680.0 KB` SQLite (`40` dev) |
| **CH 6 (2.4 GHz)** | `tshark` (monitor tree) | 20.84 | 151.4 | 137.3 | 55.4 | 0.14 | 2 | 1,658 | `395.3 KB` `.pcapng` |
| **CH 6 (2.4 GHz)** | `tcpdump` (monitor raw) | 20.33 | 9.3 | 4.5 | 1.3 | 0.00 | 1 | 1,668 | `343.9 KB` `.pcap` |
| **CH 36 (5 GHz)** | `radair capture` | 20.63 | **11.8** | **8.5** | **1.3** | **0.10** | 2 | 2,557 | `602.6 KB` `.pcapng` |
| **CH 36 (5 GHz)** | `radair-sensor` | 20.63 | **9.9** | **6.6** | **1.0** | **0.09** | 2 | 2,330 | `0.4 KB` JSONL |
| **CH 36 (5 GHz)** | `kismet` (`2026.10.R1`) | 20.33 | 62.9 | 38.7 | 27.4 | 0.72 | 32 | 135 | `760.0 KB` SQLite (`46` dev) |
| **CH 36 (5 GHz)** | `tshark` (monitor tree) | 20.84 | 151.7 | 137.3 | 55.5 | 0.13 | 2 | 2,090 | `573.3 KB` `.pcapng` |
| **CH 36 (5 GHz)** | `tcpdump` (monitor raw) | 20.33 | 9.2 | 4.4 | 1.3 | 0.00 | 1 | 2,678 | `616.3 KB` `.pcap` |
| **All-Band Hopper** | `radair capture` | 21.41 | **13.9** | **9.2** | **1.4** | **0.03** | 2 | 240 | `75.8 KB` `.pcapng` |
| **All-Band Hopper** | `radair-sensor` | 21.41 | **11.9** | **7.2** | **1.1** | **0.04** | 2 | 368 | `1.7 KB` JSONL |
| **All-Band Hopper** | `kismet` (`2026.10.R1`) | 20.68 | 63.4 | 39.0 | 27.5 | 0.76 | 31 | 234 | `844.0 KB` SQLite (`51` dev) |

*(Under full-tree monitoring, `radair-sensor` consumes 5.3-6.4x less Peak RSS [`9.9-11.9 MiB` vs `62.9-63.4 MiB`], 24-27x less Private Dirty RAM [`1.0-1.1 MiB` vs `26.9-27.5 MiB`], 8-19x less CPU [`0.04-0.09 s` vs `0.71-0.76 s`], and 14.1x less installed disk space [`3.09 MiB` vs `43.60 MiB`] than `Kismet 2026.10.R1`, which also loads ADS-B ICAO and multi-PHY decoders at startup.)*

### 3C. Windows 11 and macOS hardware live-capture and release findings (updated 2026-12-18 for `v0.5.0`)

- Windows 11 (`DESKTOP-DKLQGFT`, `AMD64`, `v0.5.0` release `radair.exe` `10,880,000 B` / `10.38 MiB` + `radair-sensor.exe` `3,476,480 B` / `3.32 MiB`): Re-verified 2026-12-18 via `scripts/bench_competitors.py --full-suite` and Win32 `GetProcessMemoryInfo` sampling: offline functional/accuracy suite scored `10/10 PASS` (including `--psk --fail-on-wids` `rc=2` with `eapol_handshakes=1`, What-If `max_error_pp=0.01`, and Vendor-IE `static_fp=0`, `mutating_tp=2`), `1M analyze` completed in `8.05 s` (`124,177` frames/s, `33.2 MiB` PeakWS), and `1M frames` finished in `10.95 s` (`32.8 MiB` PeakWS). In live-adapter testing on Windows 11 (`2026-11-25`, MediaTek MT7612U `Wi-Fi 2`, Admin + Npcap), `WlanSetInterface` fixed-channel tuning returned `ERROR_NOT_SUPPORTED (50)`, so `live.rs` emitted a non-fatal warning and passively captured `4,420` live 802.11 frames (`894.6 KB` `.pcapng`) in `15.18 s` at `10.7 MiB` PeakWS and `0.38 s` CPU (status remains `Experimental` because the Windows NDIS driver rejects channel switching).
- macOS Sequoia (`Apple M2`, built-in `en0`, `15 s`, measured `2026-11-24`): `radair capture` ran cleanly for `15.08-15.13 s` at `6.0-6.4 MiB` RSS and `0.0 s` CPU with zero crashes, producing a valid `.pcapng` header (`0.1 KB`, `0` raw frames) because Apple Silicon `en0` in Sequoia drops raw `rfmon` frame streaming while associated/controlled by macOS networking.

## 4. Why memory remains bounded

1. Headless `radair analyze` (~34-43 MiB on 1.02 GiB) streams single-pass statistics into bounded maps (`MAX_TIME_BUCKETS = 3,600`, `MAX_QBSS_SAMPLES = 250,000`, `MAX_SEQ_TRACKERS = 32,768`, `MAX_TRACKED_BSSIDS = 4,096`) without retaining raw packet buffers (summary commands reject packet-level filters such as `decrypted:true`, which belong on `radair frames`).
2. Streaming `radair frames` (~40-48 MiB on 1M rows): Streams parsed `FrameExportRow` CSV/JSONL rows directly through a `128 KiB` `BufWriter` in O(1) memory.
3. Interactive GUI Buffer (`256 MiB` Cap + Disk Spill): Keeps up to `MAX_RAW_PACKETS = 250,000` (`MAX_RAW_BUFFER_BYTES = 256 MiB`) in memory for instant interactive Filter DSL queries and WPA2/WPA3 decryption before spilling evicted packets to disk via `PcapNgSpillWriter`.
4. Live Capture Footprint (~6-12 MiB RSS): Headless `radair capture` and `radair-sensor` stream live Radiotap frames directly out of `libpcap` into bounded spill/interval writers without loading GUI/OpenGL stacks or Wireshark dissector tables.
5. Sensor Replays and PCAPNG Guards: `radair sensor --replay` streams finished interval summaries straight to disk instead of buffering whole runs, while `PcapNgBlockGuard` caps section and interface blocks (`64 KiB` SHB/IDB, `512 KiB` per section for IDBs, `8 MB` other blocks) before allocating packet buffers.
