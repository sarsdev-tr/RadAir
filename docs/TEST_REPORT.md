# RadAir `v0.2.1` consolidated cross-platform and field test report

This standalone, GitHub-ready verification report consolidates **all offline, desktop GUI, live monitor-mode, competitor benchmark, and residential over-the-air field tests** executed across **Linux (`x86_64`)**, **Windows 11 (`AMD64`)**, and **macOS Sequoia (`arm64`, Apple M2)**. (Platform GUI/field hardware runs below retain their verified `v0.1.0-beta.1` measurements alongside updated `v0.2.1` workspace, CI gates, and Linux `MT7612U` live runs.)

> **Privacy & Reproducibility Guarantee:** All live residential captures (`86,591` frames on Linux `MT7612U`) were analyzed with `--anonymize-macs radair-field-2026 --keep-oui --deterministic`. No real household/neighbor SSIDs or un-anonymized individual MAC addresses appear anywhere in this document or repository.

---

## 1. Executive Release Verification Scorecard

| Verification Domain | Status | Primary Evidence |
| :--- | :---: | :--- |
| **Workspace Tests & Lints** | **PASS** | **`160 / 160`** unit, seeded adversarial smoke, & golden CLI tests across workspace binaries (`0` failed, `0` ignored); `0` Clippy warnings on Linux and Windows (`x86_64-pc-windows-gnu`); `0` rustdoc warnings |
| **License & Distribution Hygiene** | **PASS** | `GPL-3.0-or-later`, **`383`** workspace/third-party packages audited (`LICENSE AUDIT PASSED`), strict ASCII docs/scripts, `0` privacy leaks |
| **Airtime Calibration (`tshark 4.2.2` & `4.6.10`)** | **PASS** | `sample_capture.pcapng` (`3,156` frames): **`0.00 us` MAE** (`0.00%`) across `11a`, `11b`, `11n`; What-If **`0.01 pp`** error; Vendor-IE **`0.00%` static FPR** |
| **Linux Live Monitor (`MT7612U`)** | **VERIFIED** | `v0.2.1` `wlx90de80b6a540` `pkexec` `--hop all` (`131` frames, `8` CHs) + `radair-sensor` `--hop 5g` (`2x4 s`, `403` frames); `CH 6`/`CH 36` `9.9-13.9 MiB` RSS, `<0.2 s` CPU; automatic `managed` restoration |
| **macOS Apple M2 Offline & GUI** | **VERIFIED** | `8.68 MiB` binary, **`11 / 11` PASS**, `1M` analyze `6.39-6.41 s` / `34.2-34.8 MiB` RSS, `1M` frames `~1.8x` faster & `5-6x` lighter than `tshark 4.6.10` |
| **Windows 11 Offline & GUI** | **VERIFIED** | `9.49 MiB` standalone `.exe` (zero extra DLLs), **`9 / 9` PASS**, `1M` analyze **`6.46 s`** (`154,727` fps) / `42.1 MiB` PeakWS, GUI idle `0%` CPU |
| **Windows 11 & macOS M2 Live Wi-Fi** | **EXPERIMENTAL** | Windows `MT7612U` `Error 50` passive fallback captured **`4,420` live frames (`894.6 KB`, `10.7 MiB` PeakWS, `0.38 s` CPU)** *(driver blocks channel switching)*; macOS `en0` Sequoia yields `0` raw frames |
| **Live Competitor Race (`Kismet 2026.10.R1`)** | **VERIFIED** | `CH 6`, `CH 36`, `All-Band Hopper` (`20 s` process tree): `radair-sensor` **`9.9-11.9 MiB` RSS** (`1.0-1.1 MiB` Private) / `0.04-0.09 s` CPU vs Kismet `62.9-63.4 MiB` RSS (`26.9-27.5 MiB` Private) / `0.71-0.76 s` CPU (`31-32` procs, `43.60 MiB` installed) |
| **Real Residential Field Traces (`86,591` Frames)** | **VERIFIED** | Fixed `5 GHz CH 64` (Idle + Active Load) & `16`-CH hopper (`0` parse errors): `11a` MAE **`1.76-3.36 us` (`1.44-3.47%`)**, `48` unique QBSS BSSIDs (`CH 11` **`36.27 pp`** unexplained -> `CH 56` `0.86 pp`), hopper Evil-Twin FPs **`12 -> 0`**, `0.00%` high-entropy Vendor-IE alerts |

---

## 2. Test Environments & Release Binary Footprint

| Platform | CPU / RAM | OS / Kernel | Release Binary Size | Reference Tools Installed |
| :--- | :--- | :--- | ---: | :--- |
| **Linux (`pop-os`)** | AMD Ryzen 5 6600H (12 threads) / `14.81 GiB` | Pop!_OS 24.04 (`Linux 7.0.11`, `x86_64`) | `radair`: **`14.81 MiB`** (`15,524,864 B`) / `radair-sensor`: **`3.09 MiB`** (`3,240,064 B`) | `Kismet 2026.10.R1` (`43.60 MiB`), `tshark 4.2.2`, `Wireshark 4.2.2`, `tcpdump 4.99.4`, `airodump-ng` |
| **Windows 11 (`DESKTOP-DKLQGFT`)** | AMD Ryzen 5 6600H (12 threads) / `15.19 GiB` | Windows 11 IoT Enterprise LTSC (`10.0.26100`, `AMD64`) | `radair.exe`: **`9.49 MiB`** (`9,951,744 B`, standalone PE32+) | Npcap (`wpcap.dll` + `Packet.dll`); no Wireshark/TShark |
| **macOS (`arm64`)** | Apple M2 (8 cores) / `8.0 GiB` | macOS Sequoia (`Darwin 24.0.0`, `arm64`) | **`8.68 MiB`** (`9,100,912 B`, native Mach-O) | `tshark 4.6.10`, `Wireshark 4.6.10`, `tcpdump 4.99.1` |

### Release Profile Optimization Impact (Linux, `opt-level = 3`, `lto = "thin"`, `strip = "symbols"`)

| Binary | Before LTO/Strip | After LTO/Strip | Delta | `1M analyze` Throughput |
| :--- | ---: | ---: | ---: | :--- |
| `radair` | `18.61 MiB` (`19,515,120 B`) | **`14.81 MiB`** (`15,524,864 B`) | **-20.4%** | `5.89 s` -> **`5.75 s`** |
| `radair-sensor` | `3.62 MiB` (`3,797,920 B`) | **`3.09 MiB`** (`3,240,064 B`) | **-14.7%** | -- |

---

## 3. Automated Functional & Accuracy Verification

### A. Cross-Platform CLI Functional Checks
Linux and macOS passed **`11 / 11` checks** (`tshark 4.2.2` / `4.6.10`). Windows 11 passed **`9 / 9` native checks** (TShark/Python cross-checks are omitted on the Windows test host where TShark is absent):

| Test Case | Linux Wall | Windows 11 Wall | macOS M2 Wall | Verified Output |
| :--- | ---: | ---: | ---: | :--- |
| `radair --version` | `0.001 s` | `0.085 s` | `0.003 s` | `RadAir 0.1.0`, `rc=0` |
| `analyze --sample --psk Corp-Voice:radair2026 --fail-on-wids` | `0.066 s` | `0.152 s` | `0.080-0.088 s` | `rc=2`, `eapol_handshakes=1` |
| `diff --sample --sample` | `0.099 s` | `0.177 s` | `0.123-0.124 s` | `0` delta, `rc=0` |
| `frames --sample CSV` | `0.079 s` | `0.154 s` | `0.106 s` | `3,156` frames + headers, `rc=0` |
| `qbss --sample CSV` | `0.056-0.058 s` | `0.137 s` | `0.069-0.071 s` | Deterministic output, `rc=0` |
| `timeline --sample CSV` | `0.056-0.058 s` | `0.131 s` | `0.069-0.071 s` | Deterministic output, `rc=0` |
| `unexplained --sample JSON` | `0.056-0.058 s` | `0.137 s` | `0.069-0.071 s` | Deterministic output, `rc=0` |
| `vendor-ie --sample CSV` | `0.056-0.058 s` | `0.138 s` | `0.069-0.071 s` | Deterministic output, `rc=0` |
| `What-If predict+validate` (`bench-gen --whatif-pair`) | `0.047 s` | `0.268 s` | `0.050 s` | `4` entities, `max_error_pp = 0.01` (`< 2.0`) |
| `Vendor-IE FP/TP baseline` | `0.020 s` | -- | `0.023 s` | `static_fp = 0`, `mutating_tp = 2` |
| `tshark sample PHY MAE cross-check` | `0.257 s` | -- | `0.163-0.166 s` | **`0.00 us` MAE** (`11a`, `11b`, `11n`) |

### B. Synthetic Multi-PHY, What-If & Vendor-IE Accuracy Summary ([ACCURACY.md](ACCURACY.md))
- **`sample_capture.pcapng` (`3,156` frames):** `11a` (`2,834`), `11b` (`242`), and `11n` (`80`) achieved **`0.00 us` MAE** (`0.00%` error) on both payload and total duration vs. `tshark 4.2.2` and `4.6.10`.
- **`6`-PHY synthetic calibration (`72` frames):** `11a` (`0.00 us`), `11b` (`0.00 us`), `11g` (`+6.00 us` documented IEEE 802.11 Clause 19 Signal Extension), `11n HT` (`0.00 us` payload and non-A-MPDU MAE; RadAir charges preamble once per A-MPDU), `11ac VHT` (`2.00 us` payload MAE), and `11ax HE` (verified via unit tests against IEEE 802.11ax Sections 27.3.11 / 27.4.3 hand-calculated vectors while `tshark 4.2.2` left `16/16` HE durations blank).
- **What-If Before/After validation (`760`-frame pair):** Predicted `+17.32 pp` vs. measured `+17.33 pp` -> **`0.01 pp` mean channel error** across `4/4` entities (`<= 0.01 pp` max error).
- **Vendor-IE (`0xDD`) FP/TP baseline:** **`0.00%` FPR (`0/5`)** on static beacons (`mean 2.74 b/B`, `max 4.26 b/B`) and **`2/2` true positives** caught on mutating elements while leaving background WMM `00:50:F2:02` unflagged.

---

## 4. Cross-Platform Offline CLI Performance (`100k`, `300k`, `1M` Frames)

Mixed-PHY `.pcapng` workloads generated via `radair bench-gen` (`1M` file = **`1,020.4 MiB`**):

| Workload | Tool / Role | Linux (`Ryzen 5`) | Windows 11 (`Ryzen 5`) | macOS (`Apple M2`) |
| :--- | :--- | ---: | ---: | ---: |
| `100k` (`102.0 MiB`) | `radair analyze` (JSON RF/WIDS/Quality) | **0.59 s** / `22.7 MiB` | **0.77 s** / `24.8 MiB` | **0.65-0.66 s** / `22.2-22.3 MiB` |
| `100k` (`102.0 MiB`) | `radair frames` (streaming CSV) | **0.77 s** / `22.6 MiB` | **0.96 s** / `24.3 MiB` | **0.73 s** / `21.6-21.9 MiB` |
| `100k` (`102.0 MiB`) | `tshark -T fields` (CSV) | 4.09 s / `163.7 MiB` | -- | 1.47-1.52 s / `114.3-114.5 MiB` |
| `100k` (`102.0 MiB`) | `tcpdump -n -r` *(raw read only)* | 0.36 s / `5.6 MiB` | -- | 0.24 s / `2.0-2.3 MiB` |
| `300k` (`306.1 MiB`) | `radair analyze` (JSON RF/WIDS/Quality) | **1.75 s** / `26.5 MiB` | **2.00 s** / `31.7 MiB` | **1.93-1.94 s** / `26.5-26.7 MiB` |
| `300k` (`306.1 MiB`) | `radair frames` (streaming CSV) | **2.30 s** / `29.6 MiB` | **2.70 s** / `31.0 MiB` | **2.21-2.22 s** / `25.7-26.4 MiB` |
| `300k` (`306.1 MiB`) | `tshark -T fields` (CSV) | 11.93 s / `203.6 MiB` | -- | 3.99-4.09 s / `153.8-154.3 MiB` |
| `300k` (`306.1 MiB`) | `tcpdump -n -r` *(raw read only)* | 1.07 s / `5.7 MiB` | -- | 0.66-0.67 s / `1.9 MiB` |
| **`1M` (`1,020.4 MiB`)** | **`radair analyze`** (JSON RF/WIDS/Quality) | **5.75 s** / **`42.7 MiB`** | **6.46 s** (`154,727 fps`) / **`42.1 MiB`** | **6.39-6.41 s** / **`34.2-34.8 MiB`** |
| **`1M` (`1,020.4 MiB`)** | **`radair frames`** (streaming CSV) | **7.58 s** / **`42.4 MiB`** | **8.86 s** (`112,892 fps`) / **`41.4 MiB`** | **7.41-7.69 s** / **`40.1-48.0 MiB`** |
| `1M` (`1,020.4 MiB`) | `tshark -T fields` (CSV) | 39.79 s / `342.0 MiB` | -- | 13.44-13.52 s / `239.9-293.0 MiB` |
| `1M` (`1,020.4 MiB`) | `tcpdump -n -r` *(raw read only)* | 3.53 s / `5.9 MiB` | -- | 2.22-2.23 s / `2.1-2.2 MiB` |

- **vs. `tshark 4.2.2` on Linux (`1M` CSV):** **`5.2x` faster**, **`8.1x` less peak RSS**.
- **vs. `tshark 4.6.10` on Apple M2 (`1M` CSV):** **`~1.8x` faster**, **`5.0-6.1x` less peak RSS**.

---

## 5. Cross-Platform Desktop GUI Benchmark (`Idle`, `100k`, `300k`)

| Scenario | App | Linux RSS (`Priv`) / CPU / Idle | Windows 11 WS (`Priv`) / CPU / Idle | macOS M2 RSS / CPU / Idle |
| :--- | :--- | ---: | ---: | ---: |
| **Idle (empty window)** | **RadAir GUI** | `152.2 MiB` (`48.4`) / **0.09 s** / **0.0%** | `102.1 MiB` (`121.8`) / **0.27 s** / **0%** | **`94.0-95.1 MiB`** / **0.25-0.28 s** / **0.0%** |
| **Idle (empty window)** | Wireshark GUI | `341.9 MiB` (`115.0`) / `0.87 s` / `1.3%` | -- | `228.3-228.6 MiB` / `0.63 s` / `0.7%` |
| **`100k` (`102.0 MiB`)** | **RadAir GUI** | `281.4 MiB` (`176.9`) / **0.95 s** / `0.0%` | `220.5 MiB` (`238.9`) / **1.47 s** / `0%` | `210.8-217.0 MiB` / **1.58-1.60 s** / `0.0%` |
| **`100k` (`102.0 MiB`)** | Wireshark GUI | `419.1 MiB` (`195.8`) / `2.15 s` / `0.0%` | -- | `300.6-301.0 MiB` / `1.79-1.85 s` / `0.3%` |
| **`300k` (`306.1 MiB`)** | **RadAir GUI** | `458.6 MiB` (`354.1`) / **2.60 s** / `0.0%` | `397.6 MiB` (`418.5`) / **4.67 s** / `0%` | `391.5-416.4 MiB` / `4.74-4.75 s` / `0.0%` |
| **`300k` (`306.1 MiB`)** | Wireshark GUI | `559.1 MiB` (`324.7`) / `4.78 s` / `0.0%` | -- | `421.3-421.9 MiB` / `4.22-4.23 s` / `0.0-0.3%` |

---

## 6. Live Monitor Capture & Competitor Benchmarks

### A. Linux MT7612U `15 s` Sequential Benchmark (`wlx90de80b6a540`)

| Channel | Tool | Max RSS (MiB) | CPU Total (s) | Frames | Output | Notes |
| :--- | :--- | ---: | ---: | ---: | :--- | :--- |
| `2.4 GHz CH 6` | **`radair capture`** | **12.0** | **0.08** | 816 | `280.4 KB` `.pcapng` | Monitor entry + `.dwell.csv` + auto `managed` restore |
| `2.4 GHz CH 6` | **`radair-sensor`** | **11.8** | **0.11** | 1,037 | `371 B` JSONL | Live capture + full RF/WIDS analysis |
| `2.4 GHz CH 6` | `tshark` (monitor) | 143.7 | 0.24 | 1,015 | `343.3 KB` `.pcapng` | `~12x` more RAM (`dumpcap` child) |
| `2.4 GHz CH 6` | `tcpdump` (raw) | 9.1 | 0.00 | 949 | `321.5 KB` `.pcap` | Zero analytics (raw packet dump) |
| `2.4 GHz CH 6` | `airodump-ng` | 8.2 | 15.16 | 288 | `74.7 KB` `.cap` | Terminal UI loop (`~190x` more CPU) |
| `5 GHz CH 36` | **`radair capture`** | **11.9** | **0.15** | 2,676 | `558.8 KB` `.pcapng` | Monitor entry + `.dwell.csv` |
| `5 GHz CH 36` | **`radair-sensor`** | **11.6** | **0.18** | 3,337 | `367 B` JSONL | Live capture + full RF/WIDS analysis |
| `5 GHz CH 36` | `tshark` (monitor) | 143.5 | 0.24 | 3,194 | `529.6 KB` `.pcapng` | `~12x` more RAM |
| `5 GHz CH 36` | `tcpdump` (raw) | 9.1 | 0.00 | 3,458 | `507.2 KB` `.pcap` | Zero analytics |
| `5 GHz CH 36` | `airodump-ng` | 8.2 | 15.28 | 2,272 | `117.1 KB` `.cap` | `~102x` more CPU |

### B. Linux Full Process-Tree Race: RadAir vs. `Kismet 2026.10.R1` (`20 s`, `wlx90de80b6a540`)
Installed package disk size: `radair-sensor` **`3.09 MiB`** vs. `kismet*` **`43.60 MiB`** (`44,651 KB`).

| Scenario | Tool | Tree Peak RSS | Tree Peak PSS | Tree Peak Priv | Tree CPU | Procs | Frames / Pkts | Output |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| `CH 6` (`2.4G`) | **`radair capture`** | **12.1 MiB** | **8.8 MiB** | **1.3 MiB** | **0.05 s** | 2 | 1,392 | `340.0 KB` `.pcapng` |
| `CH 6` (`2.4G`) | **`radair-sensor`** | **9.9 MiB** | **6.7 MiB** | **1.1 MiB** | **0.06 s** | 2 | 1,447 | `0.4 KB` JSONL |
| `CH 6` (`2.4G`) | `kismet` (`2026.10.R1`) | 63.0 MiB | 38.8 MiB | 26.9 MiB | 0.71 s | 32 | 257 | `680.0 KB` SQLite (`40` dev) |
| `CH 6` (`2.4G`) | `tshark` (tree) | 151.4 MiB | 137.3 MiB | 55.4 MiB | 0.14 s | 2 | 1,658 | `395.3 KB` `.pcapng` |
| `CH 6` (`2.4G`) | `tcpdump` (raw) | 9.3 MiB | 4.5 MiB | 1.3 MiB | 0.00 s | 1 | 1,668 | `343.9 KB` `.pcap` |
| `CH 36` (`5G`) | **`radair capture`** | **11.8 MiB** | **8.5 MiB** | **1.3 MiB** | **0.10 s** | 2 | 2,557 | `602.6 KB` `.pcapng` |
| `CH 36` (`5G`) | **`radair-sensor`** | **9.9 MiB** | **6.6 MiB** | **1.0 MiB** | **0.09 s** | 2 | 2,330 | `0.4 KB` JSONL |
| `CH 36` (`5G`) | `kismet` (`2026.10.R1`) | 62.9 MiB | 38.7 MiB | 27.4 MiB | 0.72 s | 32 | 135 | `760.0 KB` SQLite (`46` dev) |
| `CH 36` (`5G`) | `tshark` (tree) | 151.7 MiB | 137.3 MiB | 55.5 MiB | 0.13 s | 2 | 2,090 | `573.3 KB` `.pcapng` |
| `CH 36` (`5G`) | `tcpdump` (raw) | 9.2 MiB | 4.4 MiB | 1.3 MiB | 0.00 s | 1 | 2,678 | `616.3 KB` `.pcap` |
| `All-Band Hopper` | **`radair capture`** | **13.9 MiB** | **9.2 MiB** | **1.4 MiB** | **0.03 s** | 2 | 240 | `75.8 KB` `.pcapng` |
| `All-Band Hopper` | **`radair-sensor`** | **11.9 MiB** | **7.2 MiB** | **1.1 MiB** | **0.04 s** | 2 | 368 | `1.7 KB` JSONL |
| `All-Band Hopper` | `kismet` (`2026.10.R1`) | 63.4 MiB | 39.0 MiB | 27.5 MiB | 0.76 s | 31 | 234 | `844.0 KB` SQLite (`51` dev) |

- **`radair-sensor` vs. `Kismet 2026.10.R1`:** **`~5.3-6.4x` lower Peak RSS**, **`~24-27x` lower Private Dirty RAM**, **`~8-19x` lower CPU**, and **`14.1x` smaller installed footprint**.

### C. Windows 11 (`DESKTOP-DKLQGFT`) & macOS M2 (`en0`) Hardware Findings

| Host & Adapter | Channel / Wall | Peak RAM | CPU | Frames / Output | Outcome & Status |
| :--- | :--- | ---: | ---: | ---: | :--- |
| **Windows 11 + MT7612U** (`{0F6E0925-...}`) | Req CH `5` (`15.18 s`) | `10.7 MiB` | `0.38 s` | **`4,420` frames** (`894.6 KB`) | Driver rejected channel tuning (`ERROR_NOT_SUPPORTED / 50`); `live.rs` passive current-channel fallback emitted non-fatal warning and captured `4,420` live frames (`Experimental`) |
| **macOS M2 + `en0`** (`Darwin 24.0.0`) | CH `6` (`15 s`, `2` runs) | `6.0-6.4 MiB` | `0.0 s` | `0` frames (`0.1 KB`) | Ran without crashes; Apple Silicon Sequoia suppresses raw `rfmon` frames on managed `en0` (`Experimental`) |

---

## 7. Real Residential Field Captures (Linux MT7612U, `86,591` Frames, Anonymized)

### A. Trace Summary, Confidence Dynamics & Determinism

| Trace Scenario | Capture Mode | Frames (`Parse Err`) | Dwell Coverage | Est. Seq Loss | Confidence | Key Findings |
| :--- | :--- | ---: | ---: | ---: | :---: | :--- |
| `real_ch64_idle` | Fixed `5 GHz CH 64/80` (`45 s` idle) | `5,914` (`0`) | `99.81%` (`43.91 s`) | `4.75%` (`49/1,031`) | **High** | `1.69%` utilization; `63.3%` mgmt overhead (`[HIGH_MGMT_>25%]`) |
| `real_ch64_load` | Fixed `5 GHz CH 64/80` (`45 s` load) | `79,926` (`0`) | `99.77%` (`43.90 s`) | `10.56%` (`134/1,269`) | **Medium** | Auto `High -> Medium` downgrade; `12.43%` utilization |
| `real_survey_all` | `--hop all` `2.4+5 GHz` (`60 s`, `56` dwells) | `751` (`0`) | `99.48%` total (`3.81-8.60%`/CH) | `7.44%` (`39/524`) | **Low** (CH) / **Medium** (trace) | `67` BSSIDs, `20` reported channels (`16` scanned + DS bleed separation) |

- **Determinism:** Two consecutive `radair analyze --format json --deterministic --anonymize-macs radair-field-2026 --keep-oui` runs on `real_ch64_load` (`79,926` frames) produced identical SHA-256 hashes (`f47fd31adafb2f97d0d7bcb0924f75828f7837e9a8a1c5efa25ca9416ad07e56`) with zero raw MAC leakage. `0.0%` frames required rate estimation across all `86,591` real frames.

### B. Over-the-Air `tshark 4.2.2` Calibration (`86,591` Frames)

| Scenario | PHY | Frames | `tshark` No-Dur | Total MAE (us) | Total MAE (%) | Median (us) | Max Err (us) | Payload MAE (us) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `real_ch64_idle` | `11a` | `5,898` | `0` | **1.76** | **1.44%** | `0.00` | `8.0` | `1.76` |
| `real_ch64_idle` | `11ac (VHT)` | `16` (`16` A-MPDU) | `0` | **6.00** | 14.29% | `6.00` | `6.0` | **2.00** |
| `real_ch64_load` | `11a` | `79,925` | `0` | **2.39** | **3.47%** | `4.00` | `8.0` | `2.39` |
| `real_ch64_load` | `11ac (VHT)` | `1` (`1` A-MPDU) | `0` | **6.00** | 14.29% | `6.00` | `6.0` | **2.00** |
| `real_survey_all` | `11a` | `364` | `0` | **3.36** | **2.15%** | `4.00` | `8.0` | `3.36` |
| `real_survey_all` | `11b` | `360` | `0` | **31.27** | **3.33%** | `32.00` | `32.0` | `31.27` |
| `real_survey_all` | `11g` | `27` | `0` | **8.37** | 17.38% | `10.00` | `14.0` | `8.37` |

- **Verified Root Cause (`RADIOTAP_F_FCS = 0`):** Linux `mt76x2u` strips the hardware `4 B` FCS before userspace delivery and clears the Radiotap FCS flag; RadAir restores `+4 B` into physical `on_air_bytes` (`11b` `1 Mbps` ACK: `304 us` vs `272 us` = exact `32 us` FCS time).

### C. Live QBSS Load IE `0x0B` & Unexplained Occupancy Demonstration (`48` Unique QBSS BSSIDs, `346` Samples, `92.16%` Peak)

| Channel | Coverage | QBSS Samples | Computed PHY | AP QBSS Median (Max) | **Unexplained Gap** | Est. Loss | Confidence / Diagnostic |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| Survey `2.4 GHz CH 11` | `8.56%` | `8` | `2.94%` | **39.22%** (`50.59%`) | **36.27 pp** | `15.09%` | `Low` -- High unexplained (`>15 pp`) |
| Survey `2.4 GHz CH 2` | `5.80%` | `2` | `1.52%` | **23.33%** (`25.88%`) | **21.82 pp** | `0.00%` | `Low` -- High unexplained (`>15 pp`) |
| Survey `2.4 GHz CH 3` | `5.81%` | `8` | `3.07%` | **18.82%** (`19.22%`) | **15.76 pp** | `10.81%` | `Low` -- High unexplained (`>15 pp`) |
| Survey `2.4 GHz CH 6` | `7.69%` | `32` | `3.29%` | **17.84%** (`59.22%`) | **14.55 pp** | `8.62%` | `Low` -- Moderate (`5-15 pp`) |
| Survey `2.4 GHz CH 7` | `5.76%` | `6` | `4.26%` | **11.76%** (`32.94%`) | **7.51 pp** | `12.00%` | `Low` -- Moderate (`5-15 pp`) |
| Survey `5 GHz CH 36` | `8.60%` | `82` | `0.86%` | **3.92%** (`22.75%`) | **3.06 pp** | `0.00%` | `Low` -- Aligned (`<5 pp` gap) |
| Survey `5 GHz CH 56` | `3.81%` | `14` | `0.70%` | **1.57%** (`1.96%`) | **0.86 pp** | `0.00%` | `Low` -- Aligned (`<5 pp` gap) |
| Fixed `5 GHz CH 64` Load | `99.77%` | `849` | `12.46%` | `0.00%` (`0.00%`*) | `0.00 pp`* | `10.56%` | `Medium` -- CPE reports `station_count=7`, `util=0` |

*\*DS/HT primary-channel resolution cleanly separates adjacent-channel beacons from untuned channels (`CH 4`: `23.73%`, `CH 8`: `0.00%`, `CH 10`: `59.22%` in survey; neighboring `160 MHz` AP `11.76%` on `CH 56` during `CH 64` load).*

### D. Real-Air `diff`, What-If CI & Vendor-IE / WIDS Summary
- **`radair diff` (`CH 64` Idle -> Load):** Channel utilization `+10.7 pp` (`1.7% -> 12.4%`); mgmt/beacon share `-54.7 pp` (`63.3% -> 8.6%`), resolving `[HIGH_MGMT_>25%]` (`1 -> 0`).
- **Real-Air Bootstrap CI What-If:** `real_ch64_idle` (`--beacon-mult 3`) -> **`39.89%`** (`CI: 34.49%..46.35%`, `-0.68 pp`, `High`); `real_ch64_load` (`--beacon-mult 3`) -> **`5.38%`** (`CI: 4.01%..6.99%`, `-0.67 pp`, `Medium`); `real_survey_all` (`--disable-11b`) -> **`69.12%`** (`CI: 68.56%..78.10%`, `CH 9` `-4.23 pp`) and **`86.59%`** (`CI: 85.64%..90.71%`, `CH 9` `-4.79 pp`) combined with `300 TU` beacons.
- **Vendor-IE (`0xDD`) & WIDS on `real_survey_all` (`216` streams):** **`0 / 216` (`0.00%`)** high-entropy alerts (`mean 2.45`, `max 4.32 b/B`), `12 / 216` (`5.56%`) expected WPS/MediaTek/Qualcomm TLV mutations; DS/HT channel attribution reduced hopper Evil-Twin false positives **`12 -> 0`**.

---

## 8. Pre-Release Bug Fixes & Unverified Hardware Scope

### Seven Concrete Pre-Release Fixes Verified Before Release Freeze
1. **`--anonymize-macs` Observation & Diff Text Leakage:** Fixed via `anonymize_macs_in_text` (`provenance.rs`, `reports.rs`, `diff.rs`).
2. **`radair validate --anonymize-macs` Entity Matching:** Fixed scenario pseudonymization alignment in `what_if.rs`.
3. **Hopper Adjacent-Channel Beacon Bleed:** Fixed via `beacon_advertised_channel()` (`ieee80211.rs`, `node_tree.rs`, `buckets.rs`, `qbss.rs`), eliminating `12 -> 0` false Evil-Twin alerts.
4. **Graceful `BrokenPipe` (`rc=0`) on Piped Commands:** Fixed in `main.rs`, `sensor_bin.rs`, and `headless.rs`.
5. **Disk-Full Monitor Cleanup Safety:** Fixed channel drop before `worker.join()` in `offline.rs`.
6. **Windows `Error 50` & PowerShell 5.1 `.Handle`:** Clean passive capture continuation & exit-code recording in `live.rs` and the Windows test harness.
7. **Provenance Markdown SHB Hardware & Interface:** Rendered `pcapng_shb_hardware` and `pcapng_if_name` in `provenance.rs`.

### Unverified Hardware Items Remaining Out of Scope (Physical Hardware Unavailable)
- **`6 GHz` / `802.11ax` (`MT7921AU`):** Implemented (`airtime.rs` unit-tested, `nl80211` 6 GHz PSC hopper); no physical `6 GHz` NIC owned.
- **Multi-Adapter Arrays (`capture-multi` / `merge`):** Unit-tested with multi-IDB traces; only 1 physical Wi-Fi adapter (`MT7612U`) owned.
- **Physical `OpenWrt` AP `iw survey` & Config Toggle Correlation:** `scripts/ap_survey_logger.sh`, `compare_reference.py`, and `scripts/scenarios/` verified on fixtures; no lab AP owned.
- **Raspberry Pi `aarch64` Field Soak:** `radair-sensor`, `radair-sensor.service`, and `aarch64` cross-compilation instructions ready; no physical Raspberry Pi board owned.
