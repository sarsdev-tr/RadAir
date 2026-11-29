# RadAir Measurement Accuracy & Reference Validation

> Every metric reported below comes from executable benchmarks run on this workspace with `tshark 4.2.2` and `radair` release binaries across both deterministic synthetic captures and **live over-the-air residential Linux captures (`86,591` frames, MediaTek MT7612U on 2.4 GHz & 5 GHz)**. Controlled lab-hardware steps (OpenWrt AP `iw survey` correlation, controlled AP config-toggle What-If validation, multi-hour enterprise Vendor-IE soak tests, and physical 802.11ax/6 GHz captures) remain explicitly marked as **pending lab hardware** alongside the reproducible scripts under `scripts/`.

---

## 1. Per-Frame PHY Airtime vs. Wireshark (`tshark 4.2.2`)

[`scripts/compare_wireshark.py`](../scripts/compare_wireshark.py) matches frame numbers from `radair frames --format csv` with duration and preamble fields from `tshark`. It groups aggregate frames using the A-MPDU reference from RadAir.

### A. Built-in Sample Capture (`assets/sample_capture.pcapng`, 3,156 frames)

| PHY | Frames | `tshark` No-Duration | Compared | Total MAE (us) | Total MAE (%) | Median (us) | p95 (us) | Max Err (us) | Payload MAE (us) | Non-AMPDU MAE (us) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `11a` | 2,834 | 0 | 2,834 | 0.00 | 0.00% | 0.00 | 0.00 | 0.0 (@1) | 0.00 | 0.00 |
| `11b` | 242 | 0 | 242 | 0.00 | 0.00% | 0.00 | 0.00 | 0.0 (@2831) | 0.00 | 0.00 |
| `11n (HT)` | 80 | 0 | 80 | 6.00 | 3.26% | 6.00 | 6.00 | 6.0 (@2859) | 6.00 | 6.00 |

The Linux run with TShark 4.2.2 produced the same values at `v0.4.2` and after the capture and analysis fixes. All 80 HT frames differed by 6 us.

### B. Multi-PHY Synthetic Calibration Trace (`radair bench-gen --multi-phy-out`, 72 frames)

| PHY | Frames | `tshark` No-Duration | Compared | Total MAE (us) | Total MAE (%) | Median (us) | p95 (us) | Max Err (us @frame) | Payload MAE (us) | Non-AMPDU MAE (us) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `11a` | 8 | 0 | 8 | 0.00 | 0.00% | 0.00 | 0.00 | 0.0 (@17) | 0.00 | 0.00 |
| `11b` | 8 | 0 | 8 | 0.00 | 0.00% | 0.00 | 0.00 | 0.0 (@1) | 0.00 | 0.00 |
| `11g` | 8 | 0 | 8 | 6.00 | 2.93% | 6.00 | 6.00 | 6.0 (@9) | 6.00 | 6.00 |
| `11n (HT)` | 16 | 0 | 16 | 15.75 | 9.10% | 0.00 | 36.00 | 36.0 (@34) | 0.00 | 0.00 |
| `11ac (VHT)` | 16 | 0 | 16 | 20.00 | 36.32% | 6.00 | 38.00 | 38.0 (@50) | 2.00 | 6.00 |
| `11ax (HE)` | 16 | 16 | 0 | n/a | n/a | n/a | n/a | n/a | n/a | n/a |

#### Explained Convention Differences Observed vs. `tshark 4.2.2`
1. **802.11g ERP Signal Extension (`+6.00 us` constant):** RadAir adds the IEEE 802.11-2020 Clause 19 `6 us` Signal Extension to 2.4 GHz OFDM frames (`payload_us` and `total_us`); `tshark 4.2.2` omits it (`116 us` vs `122 us` at 54 Mbps).
2. **A-MPDU Preamble Sharing (`11n` / `11ac` aggregate diff = `256.00 us` across 2 aggregates):** When consecutive subframes carry the same `radiotap.ampdu.reference`, `tshark 4.2.2` repeats the full PLCP preamble (`36 us` HT / `40 us` VHT) on every subframe (`173 + 173 us`), inflating aggregate medium time. RadAir charges the preamble once on the leading MPDU (`173 + 137 us` HT; `59 + 15 us` VHT), giving **`0.00 us` payload MAE** and **`0.00 us` non-A-MPDU MAE** on HT.
3. **VHT Preamble & Symbol Ceiling (`11ac` non-A-MPDU MAE = `6.00 us`):** On 1SS/2SS VHT frames, `tshark 4.2.2` reports `36 us`/`40 us` preambles vs. RadAir's IEEE 802.11ac Clause 21 `36 + 4 * N_LTF` (`40 us`/`44 us` including `VHT-SIG-B`), plus RadAir rounds data bits (`+ 22b` SERVICE+tail) up to whole OFDM symbols (`ceil`).
4. **802.11ax (`11ax` HE) Gap in Wireshark:** `tshark 4.2.2` decodes `wlan_radio.phy = 11` and `wlan_radio.data_rate`, but leaves `wlan_radio.duration` empty on `16/16` HE frames (`tshark No-Dur = 16`).

### C. Live Over-the-Air Residential Captures (Linux MT7612U, `86,591` Frames vs. `tshark 4.2.2`)

Captured on Pop!_OS `Linux 7.0.11` with MediaTek MT7612U (`mt76x2u`, MAC/SSID-anonymized in archived analysis JSON/Markdown) across fixed `5 GHz CH 64/80` idle, active Wi-Fi download load, and a `60 s` 16-channel `2.4/5 GHz` all-band survey (`0` parse errors, `0.0%` rate-estimated frames across all `86,591` frames):

| Trace Scenario | Duration / Dwell | PHY | Frames | Compared | Total MAE (us) | Total MAE (%) | Median (us) | p95 (us) | Max Err (us @frame) | Payload MAE (us) | Non-AMPDU MAE (us) |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Residential `5 GHz CH 64` Idle | `45 s` fixed (`99.81%` cov) | `11a` | 5,898 | 5,898 | **1.76** | **1.44%** | 0.00 | 4.00 | 8.0 (@11) | 1.76 | 1.76 |
| Residential `5 GHz CH 64` Idle | `45 s` fixed (`99.81%` cov) | `11ac (VHT)` | 16 | 16 | **6.00** | 14.29% | 6.00 | 6.00 | 6.0 (@638) | **2.00** | n/a |
| Residential `5 GHz CH 64` Active Load | `45 s` fixed (`99.77%` cov) | `11a` | 79,925 | 79,925 | **2.39** | **3.47%** | 4.00 | 4.00 | 8.0 (@94) | 2.39 | 2.39 |
| Residential `5 GHz CH 64` Active Load | `45 s` fixed (`99.77%` cov) | `11ac (VHT)` | 1 | 1 | **6.00** | 14.29% | 6.00 | 6.00 | 6.0 (@26572) | **2.00** | n/a |
| All-Band Survey (`16` CH, `67` BSSIDs) | `60 s` `--hop all` (`56` dwells) | `11a` | 364 | 364 | **3.36** | **2.15%** | 4.00 | 4.00 | 8.0 (@56) | 3.36 | 3.36 |
| All-Band Survey (`16` CH, `67` BSSIDs) | `60 s` `--hop all` (`56` dwells) | `11b` | 360 | 360 | **31.27** | **3.33%** | 32.00 | 32.00 | 32.0 (@1) | 31.27 | 31.27 |
| All-Band Survey (`16` CH, `67` BSSIDs) | `60 s` `--hop all` (`56` dwells) | `11g` | 27 | 27 | **8.37** | 17.38% | 10.00 | 10.00 | 14.0 (@607) | 8.37 | 8.37 |

#### Explained Root Cause of Real-Air Deltas vs. `tshark 4.2.2`
1. **Stripped 4-Byte FCS (`radiotap.flags.fcs = False` on `mt76x2u`):** The Linux `mt76x2u` driver strips the trailing 4-byte hardware FCS before delivering frames to userspace and clears the Radiotap `FCS present` flag. IEEE 802.11 transmitters always put those `4 B` on the medium, so RadAir restores `+4 B` into physical `on_air_bytes`, whereas `tshark 4.2.2` computes `wlan_radio.duration` from the stripped captured length:
   - **`11b` `1 Mbps` ACK (`+32.00 us` exact):** A `10 B` captured ACK (`14 B` on air) yields `304 us` in RadAir vs. `272 us` in `tshark` (`32 bits / 1 Mbps = 32 us` exact missing FCS time).
   - **`11a` OFDM (`1.76-3.36 us` MAE, `0..8 us` max):** Adding `4 B` (`32 bits`) shifts `ceil` boundaries by `0..2` OFDM symbols (`4 us` each; e.g., `6 Mbps` `568 us` vs `564 us`, `24 Mbps` `28 us` vs `28 us` when padding absorbs the 4 bytes).
2. **`11g` Combined Offset (`8.37 us` MAE):** Combines the stripped 4-byte FCS (`0..4 us`) with IEEE 802.11 Clause 19 `6 us` ERP Signal Extension (`+10 us` median on short `54 Mbps` frames).
3. **`11ac` VHT (`6.00 us` MAE / `2.00 us` Payload MAE):** Across `16` A-MPDU groups in idle (`1` in load), matches Section 1B Clause 21 VHT preamble + symbol rounding convention.

---

## 2. Hand-Calculated IEEE 802.11ax-2021 Sections 27.3.11 / 27.4.3 Vectors (`airtime::tests`)

Because `tshark 4.2.2` omits `wlan_radio.duration` for HE/EHT frames, `crates/wifi-core/src/airtime.rs` verifies exact IEEE 802.11ax arithmetic directly in unit tests:

| Vector | Format / Parameters | Rate (kbps) | Preamble (us) | Payload + PE (us) | Total (us) |
| :--- | :--- | ---: | ---: | ---: | ---: |
| HE SU 80 MHz | MCS 11, 2SS, 0.8us GI, 2x LTF (2 syms), BCC, 1,500 B | 1,201,000 | 51 (`36 + ceil(2*7.2)`) | 14 (`ceil(12022/1201 in 13.6us sym)`) | **65** |
| HE SU 20 MHz | MCS 0, 1SS, 3.2us GI, 4x LTF (1 sym), LDPC, PE=8us, 100 B | 7,310 | 52 (`36 + 1*(12.8+3.2)`) | 120 (`7*16 + 8 PE`) | **172** |
| HE ER-SU 20 MHz | MCS 2, 3SS (Table 27-19 -> 4 LTFs), 1.6us GI, 2x LTF, LDPC, 500 B | -- | 76 (`44 + 4*8.0`) | -- | checked in test |
| HE A-MPDU Subframe | Same as Vector 2 with `is_ampdu_subframe=true` | 7,310 | 0 | 112 (no PE) | **112** |

---

## 3. What-If Scenario Validation (`radair whatif` + `radair validate`)

Measured on deterministic synthetic Before/After 10 s traces (`write_what_if_validation_pair`, 760 frames each: migrating legacy 2 Mbps CCK client + beacons to 12 Mbps OFDM while keeping 48 Mbps background traffic unchanged):

| Scope | Entity | Before (%) | Predicted After (%) | Measured After (%) | Predicted Gain (pp) | Measured Gain (pp) | Error (pp) | Confidence |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| Channel | `2.4 GHz CH 6` | 21.72% | 4.40% | 4.39% | +17.32 | +17.33 | **+0.01** | Medium |
| BSSID | `02:55:66:00:00:06` | 21.72% | 4.40% | 4.39% | +17.32 | +17.33 | **+0.01** | Medium |
| Client (migrated) | `...00:10` | 20.69% | 3.45% | 3.44% | +17.24 | +17.25 | **+0.01** | Medium |
| Client (unchanged) | `...00:20` | 0.94% | 0.94% | 0.94% | +0.00 | +0.00 | **+0.00** | Medium |

- **Mean channel absolute error:** `0.01 pp` (`confidence CI range: 79.3%..80.2%` on overall modeled reduction).
- **Live field requirement:** Controlled real-AP validation (`slow_client.sh` / OpenWrt AP configuration toggle + `.dwell.csv` capture) requires a dedicated lab AP and client station (`scripts/scenarios/slow_client.sh`).

### Live Residential Before/After Diff & What-If Field Demonstration (No AP Control)
Using `radair diff` (`--anonymize-macs ... --keep-oui --deterministic`) between fixed `5 GHz CH 64/80` idle (`5,914` frames, `43.91 s` dwell) and active Wi-Fi download load (`79,926` frames, `43.90 s` dwell):
- **Measured `radair diff` deltas:** `CH 64` channel utilization shifted `1.69% -> 12.43%` (`+10.7 pp` observed across `79,926` frames), management/beacon overhead dropped `63.3% -> 8.6%` (`-54.7 pp`), and the `[HIGH_MGMT_>25%]` observation automatically resolved (`1` -> `0` alerts).
- **Confidence scaling under load:** Sequential missing-frame rate rose from `4.75%` (`49/1,031`, `99.81%` dwell coverage -> **`High` confidence**) at idle to `10.56%` (`134/1,269`, `99.77%` coverage -> **`Medium` confidence**) under sustained burst download load, automatically downgrading overall trace confidence in `analyze` and `whatif` outputs.
- **What-If bootstrap CI on real traces (`beacon-mult 3` / `disable_11b`):** Increasing Beacon Interval 3x predicts **`39.89%`** total airtime reduction (`CI: 34.49%..46.35%`, `-0.68 pp` channel utilization, `High` confidence) in idle vs **`5.38%`** (`CI: 4.01%..6.99%`, `-0.67 pp` channel, `Medium` confidence) under download load, reflecting consistent `~295-297 ms` absolute beacon savings across both `44 s` windows. On `real_survey_all`, disabling 11b CCK rates predicts **`69.12%`** reduction (`CI: 68.56%..78.10%`, top `2.4 GHz` channel `CH 9` `-4.23 pp`, per-channel `Low` confidence), rising to **`86.59%`** (`CI: 85.64%..90.71%`, `CH 9` `-4.79 pp`) when combined with 300 TU beacons.

---

## 4. AP Survey & QBSS Reference Comparison (`scripts/ap_survey_logger.sh`, `compare_reference.py`)

- `scripts/ap_survey_logger.sh --parse-dump` and `scripts/compare_reference.py` are end-to-end verified on sample `iw dev wlan0 survey dump` fixtures and `radair timeline --sample` + `radair qbss --sample`.
- On physical OpenWrt hardware, run `scripts/ap_survey_logger.sh <ap_iface> 1 ap_survey.csv` on the AP simultaneously with a fixed-channel RadAir capture (`radair capture --iface <mon> --channel 6 --duration 60 --out trace.pcapng`) and compare via `python3 scripts/compare_reference.py --timeline tl.csv --ap-csv ap_survey.csv --qbss qbss.csv --offset-s <CLOCK_DELTA>`.

### Live Residential QBSS & Unexplained Occupancy Field Demonstration
Measured over-the-air on residential neighborhood captures (`real_survey_all`: `20` reported channels across `2.4 GHz` + `5 GHz`, `67` anonymized BSSIDs, **`48` unique BSSIDs advertising QBSS Load IE `0x0B`** deduplicated across adjacent-channel bleed via authoritative Beacon IE DS/HT primary channel resolution, `346` QBSS rows with `178` non-zero channel-utilization entries up to `92.16%` peak):

| Capture / Channel | Dwell Coverage | QBSS Samples | Computed PHY Airtime | AP QBSS Median (Max) | Unexplained Gap | Est. Seq Loss | Confidence / Diagnostic |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| Survey `2.4 GHz CH 11` | 8.56% | 8 | 2.94% | **39.22%** (`50.59%`) | **36.27 pp** | 15.09% | `Low` -- High unexplained (>15 pp) |
| Survey `2.4 GHz CH 2` | 5.80% | 2 | 1.52% | **23.33%** (`25.88%`) | **21.82 pp** | 0.00% | `Low` -- High unexplained (>15 pp) |
| Survey `2.4 GHz CH 3` | 5.81% | 8 | 3.07% | **18.82%** (`19.22%`) | **15.76 pp** | 10.81% | `Low` -- High unexplained (>15 pp) |
| Survey `2.4 GHz CH 6` | 7.69% | 32 | 3.29% | **17.84%** (`59.22%`) | **14.55 pp** | 8.62% | `Low` -- Moderate unexplained (5-15 pp) |
| Survey `2.4 GHz CH 7` | 5.76% | 6 | 4.26% | **11.76%** (`32.94%`) | **7.51 pp** | 12.00% | `Low` -- Moderate unexplained (5-15 pp) |
| Survey `5 GHz CH 36` | 8.60% | 82 | 0.86% | **3.92%** (`22.75%`) | **3.06 pp** | 0.00% | `Low` -- Aligned (<5 pp gap) |
| Survey `5 GHz CH 56` | 3.81% | 14 | 0.70% | **1.57%** (`1.96%`) | **0.86 pp** | 0.00% | `Low` -- Aligned (<5 pp gap) |
| Fixed `5 GHz CH 64` Load | 99.77% | 849 | 12.46% | 0.00% (`0.00%`*) | 0.00 pp* | 10.56% | `Medium` -- See CPE firmware note below |

*\*Residential CPE firmware & adjacent-bleed separation note:* With DS/HT primary-channel resolution, the local ISP Wi-Fi 6 HGW on `CH 64` accurately incremented `station_count = 7` across `849` load beacons (`858` idle beacons) while keeping `channel_util_raw = 0` (`0.00%` even at `12.46%` active PHY load, `signed_gap = -12.46 pp`), whereas the neighboring `160 MHz` AP (`2` beacons, `11.76%` QBSS utilization) is cleanly attributed to its advertised primary `CH 56` (`0.00%` computed RX airtime because the capture NIC was locked to `CH 64`, `Low` confidence). Similarly in `real_survey_all`, adjacent-bleed beacons from untuned `2.4 GHz` primary channels (`CH 4`: `23.73%`, `CH 8`: `0.00%`, `CH 10`: `59.22%`) are cleanly separated from tuned channels rather than inflating tuned-channel QBSS, and low per-channel coverage (`3.8-8.6%`) during `--hop all` triggers `Confidence: Low` warnings.

---

## 5. Vendor-IE (`0xDD`) False-Positive vs. True-Positive Baseline

Tooling: [`scripts/vendor_ie_fp_rate.py`](../scripts/vendor_ie_fp_rate.py) fed by `radair vendor-ie --format csv` on `radair bench-gen --vendor-ie-pair` (60 beacons/AP static vs. mutating):

| Split | Unique `(BSSID, OUI, Type)` Streams | Flagged `has_mutation=true` | Rate | High Entropy (>6.5 b/B) | Mean Entropy (b/B) | Max Entropy (b/B) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Static baseline (FP) | 5 | 0 | **0.00% FPR** | 0 | 2.74 | 4.26 |
| Controlled mutating trace | 3 | 2 | 2/2 injected mutating (1 static background WMM `00:50:F2:02` unflagged) | 0 | 2.56 | 3.52 |

> Multi-hour soak tests against real enterprise APs remain a hardware-field validation step to measure long-term real-world FPR across roaming/DFS events.

### Live Residential Vendor-IE (`0xDD`), Reproducibility & Hopper WIDS Observations
- **Real-Air Vendor-IE (`0xDD`) Summary:** Across the `67` BSSIDs captured in `real_survey_all` (`216` unique `(BSSID, OUI, Type)` streams: `148` known signatures + `68` unknown proprietary), **`0 / 216` (`0.00%`)** exceeded the high-entropy threshold (`>6.5 b/B`; mean `2.45 b/B`, max `4.32 b/B`). `12 / 216` (`5.56%`) flagged `has_mutation=true`, all attributable to normal beacon/probe-response protocol variance (`4` WPS `00:50:F2:04` variable-length TLVs, `6` MediaTek `00:0C:E7:00` 27-29 B firmware elements, and `2` Qualcomm `8C:FD:F0:01` 4-15 B elements). On fixed `CH 64`, idle had `5` streams (`1` WPS mutating, `0` high-entropy) and load had `14` streams (`3` mutating, `0` high-entropy).
- **Reproducibility & Cross-Trace Pseudonymization Verified:** Two consecutive `radair analyze --format json --deterministic` invocations on the `79,926`-frame load trace yielded identical byte-for-byte SHA-256 digests (`f47fd31adafb2f97d0d7bcb0924f75828f7837e9a8a1c5efa25ca9416ad07e56`), and `radair analyze` / `radair diff` with `--anonymize-macs ... --keep-oui` preserved stable pseudonymous BSSID mappings with zero raw MAC leakage verified across JSON, Markdown, HTML, CSV, and diff outputs.
- **Secondary WIDS Hopper Bleed Fix (`12 -> 0` False Positives):** During `real_survey_all` (`--hop all` cycling `2.4 GHz CH 1, 2, 3, 6, 7, 9, 11`), adjacent-channel `20/40 MHz` beacon leakage initially caused the secondary WIDS `Cloned-BSSID Evil Twin` channel-oscillation heuristic to flag `12` legitimate neighboring APs. Keying Beacon channel tracking in `BssidMetadata`, `buckets`, and `QbssSeriesStore` on the authoritative Beacon IE `DS Parameter Set` / `HT Operation` primary channel (`beacon_advertised_channel()`) eliminated all **`12 -> 0`** false-positive Evil-Twin alerts on `real_survey_all` while keeping WIDS secondary to Kismet.

---

## 6. Confidence Thresholds & Unexplained Occupancy Semantics

Defined centrally in `crates/wifi-core/src/quality.rs`:
- **High Confidence:** `observed_frames >= 50` AND `coverage_pct >= 80.0%` AND `est_loss_pct <= 5.0%` AND `rate_estimated_pct <= 5.0%`.
- **Medium Confidence:** `observed_frames >= 10` AND `coverage_pct >= 35.0%` AND `est_loss_pct <= 20.0%` AND `rate_estimated_pct <= 20.0%`.
- **Low Confidence:** Any trace or channel failing Medium criteria.

**Unexplained Occupancy (`QBSS Load median - computed 802.11 PHY airtime`):** Computed over actively listened dwell/bucket intervals. A positive gap indicates medium busyness reported by the AP that is **not accounted for by captured 802.11 frames** (missed capture frames, hidden co-channel transmitters, or non-Wi-Fi RF energy). It must **not** be reported as confirmed RF interference without corroborating spectrum-analyzer evidence.
