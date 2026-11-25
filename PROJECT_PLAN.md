# RadAir — Architecture & Master Engineering Plan (`PROJECT_PLAN.md`)

**License:** GNU General Public License v3.0 or later (`GPL-3.0-or-later`), Copyright (C) 2026 Mustafa Semih Arslan ([LICENSE](LICENSE))  
**Target Platforms:** Linux (`x86_64` — verified live Monitor Mode on `mt76x2u` across 2.4/5 GHz +DFS; 6 GHz PSC software-ready pending physical 6 GHz hardware), Windows 10/11 (`x86_64` — experimental Npcap + `wlanapi.dll`), macOS (`aarch64` / `x86_64` — offline `.pcap`/`.pcapng` analysis, experimental `rfmon`)  
**Hardware Reference:** MediaTek MT7612U (`USB\VID_0E8D&PID_7612` — Linux in-kernel `mt76x2u` native monitor mode with `disable_usb_sg=1` xHCI stability)  
**UI/UX Specification:** [DESIGN.md](DESIGN.md)

---

## 0. Engineering Guardrails & Scope Freeze

1. **Clean-Room & GPLv3 Compliance:** Zero proprietary binaries or code copied; all Rust protocol parsers, OUI/Vendor-IE dictionaries, and UI widgets are authored from scratch under `GPL-3.0-or-later`. Windows Npcap is never bundled.
2. **Core vs Secondary Scope:** Core focus is PHY airtime measurement precision, dwell-normalized What-If + Before/After validation, Unexplained Occupancy (`QBSS Load` vs computed airtime), measurement confidence/loss metrics, and `0xDD` Vendor-IE mutation/entropy detection. WIDS, WPA2/WPA3 decryption, and Station Forensics remain secondary. Non-goals: no new WIDS rules, BLE/Zigbee/SDR, extended WPA3 dissectors, cellular analysis, or RF floorplan heatmaps.
3. **Progressive Disclosure:** Keep Level 0 focused on the Command Bar, Time-Bucket Scrubber, active View, and Status Footer. Deep telemetry (`Airtime PHY Math`, co-located VAPs, `0xDD Hex/Mutation`) opens on demand inside the `360px` Right Inspector Drawer.
4. **Visual Token Discipline:** No inline `Color32::from_rgb(...)` inside UI widgets; all colors, `0px`/`2px` radii, and `1px` borders flow through `ThemeTokens`.
5. **5 Product States + 8 Control States:** Empty, Loading, Partial, 3-part Actionable Error, and Success states across every screen and widget.

---

## 1. Cargo Workspace Layout (`radair`)

```text
RadAir/
├── Cargo.toml                          # Workspace definition (resolver = "2", edition = "2024")
├── DESIGN.md                           # UI/UX token & component specification
├── PROJECT_PLAN.md                     # Architecture & engineering plan
├── README.md                           # English project documentation & quickstart
├── start_radair.cmd                  # Windows launcher script
├── start_radair.sh                   # Linux/macOS launcher script
├── .github/workflows/release.yml       # Multi-OS CI validation & release packaging
├── assets/
│   ├── oui_core.tsv                    # Embedded IEEE OUI vendor table
│   ├── vendor_ies.toml                 # Open-source 0xDD signature definitions
│   └── sample_capture.pcapng           # Built-in 3,156-frame RF test trace
└── crates/
    ├── wifi-oui/                       # [Crate 1] Offline OUI + Vendor-IE dictionary
    ├── wifi-core/                      # [Crate 2] Pure-Rust, zero-GUI RF analysis core
    ├── wifi-capture/                   # [Crate 3] Offline PCAP/PCAPNG streaming & live radio capture
    └── wifi-studio/                    # [Crate 4] Pure-Rust egui + glow desktop studio
```

---

## 2. Protocol & Data Models (`wifi-core`)

### 2.1. `CaptureMode` & `FcsFilterMode` (`wifi-capture/src/lib.rs`, `wifi-core/src/model.rs`)
* `CaptureMode`: `Normal` (Managed/Station) vs. `Monitor` (Raw 802.11 RF + Radiotap).
* `FcsFilterMode`: `AcceptValidOnly`, `AcceptEverything` (flags `BadFCS` frames as `PARTIAL`), `AcceptCorruptOnly`.
* Radiotap `Flags` bit extraction:
  * `0x10` (`FLAGS_FCS_AT_END`): strips trailing 4-byte FCS before parsing Information Elements to avoid false truncated-IE errors.
  * `0x40` (`FLAGS_BAD_FCS`): marks hardware CRC-32 failures.

### 2.2. `PhysicalApKey` — 10-Nibble Multi-BSSID Grouping (`model.rs`)
* `PhysicalApKey([u8; 5])` extracts the first 10 hex nibbles (`40 bits`) of a `MacAddr`.
* BSSIDs sharing the same `(PhysicalApKey, Band)` are grouped under one `PhysicalApGroupNode`; radios sharing a prefix across different RF bands remain distinct physical radios.

### 2.3. Information Elements (`0x00..=0xFF`) & Extension IEs (`0xFF`) (`ie.rs`)
* Standard & proprietary direct IE tags: `Ssid`, `SupportedRates`, `DsssParameterSet`, `Tim`, `Country` (`0x07`), `BssLoad` (`0x0B`), `HtCapabilities`/`HtOperation`, `Rsn` (WPA2/WPA3 AKM/Cipher + MFP), `MobilityDomainMdie` (`11r`), `FastBssTransitionFtie` (`11r`), `RrmEnabledCapabilities` (`11k`), `ExtendedCapabilities` (`11v` BTM bit 19), `CiscoCcx1CkipDeviceName` (`0x85` AP Hostname), `AgereProprietary`, `SymbolProprietary`, `VhtCapabilities`/`VhtOperation`, `ReducedNeighborReport` (`0xC9` 6 GHz discovery), `Twt`, `VendorSpecific` (`0xDD`), `RsnExtension` (`0xF4`), and `Extension` (`0xFF`).
* Extension IE sub-IDs (`0xFF`): `HeCapabilities` (`35`), `HeOperation` (`36`), `MuEdcaParameterSet` (`38`), `SpatialReuseParameterSet` (`39`), `HeBssLoad` (`42`), `BssColorChangeAnnouncement` (`43`), `He6GhzBandCapabilities` (`59`), `EhtOperation` (`106`), `MultiLink` (`107`), `EhtCapabilities` (`108`), `MultiLinkTrafficIndication` (`110`).

### 2.4. `0xDD` Vendor-IE Detective Engine (`vendor_ie.rs`)
1. **Structured Decoders:** Microsoft (`00:50:F2`: WPA1, WMM/WME QoS, WPS TLVs), Wi-Fi Alliance (`50:6F:9A`: P2P, MBO, OWE Transition, QoS Mgmt, Multi-AP/EasyMesh), Cisco (`00:40:96`), Aruba/HPE (`00:0B:86`, `24:DE:C6` `ArubaApHealth`), Apple (`00:17:F2`, `00:03:93`), Ubiquiti (`F8:E7:1E`, `78:8A:20`), and chipset signatures (MediaTek, Realtek, Broadcom, Qualcomm).
2. **Unknown `0xDD` Forensic Heuristics:** Tracks `(BSSID, OUI, vendor_type)` payloads across time (`ByteRole::Mutating | Static | ZeroPadding`), extracts printable ASCII slices (`len >= 4`), computes Shannon entropy (`0.0–8.0` bits/byte), and attempts automatic TLV chain matching.

---

## 3. Deterministic IEEE 802.11 Airtime Engine (`airtime.rs`, `mcs_table.rs`)

Computes exact on-air occupancy (`frame_airtime_us = T_preamble + T_payload`) per captured MPDU (adjusting `on_air_bytes = frame_len + (has_fcs ? 0 : 4)`):
* **802.11b (`Dsss11b`):** `preamble_us` (`96` short / `192` long) + `ceil(on_air_bytes * 8 * 10 / rate_mbps_x10)`.
* **802.11a / 802.11g (`Ofdm11a` / `Ofdm11g`):** `20 + 4 * ceil((16 + 8 * on_air_bytes + 6) / N_DBPS) + signal_ext_us` (`6 us` for `11g`).
* **802.11n (`Ht11n`):** `T_preamble` (`0` for A-MPDU subframes, else `32 + 4 * nss`) + symbol-aligned payload duration (`3.6 us` SGI / `4.0 us` LGI).
* **802.11ac (`Vht11ac`):** `T_preamble` (`0` for A-MPDU subframes, else `36 + 4 * nss`) + symbol-aligned payload duration.
* **802.11ax (`He11ax`) & 802.11be (`Eht11be`):** `T_preamble` (`0` for A-MPDU subframes, else `44 + 4 * nss`) + `ceil_to_symbol(bits / rate_kbps, 12.8 us + GI)`.
* **Channel Hopper Adjustment:** Uses active channel dwell buckets (`channel_active_buckets * bucket_duration_us`) so hopped channels are not under-reported.

---

## 4. RF Health Observation Rules (`observations.rs`)

| Rule ID | Condition | Threshold | Severity |
| :--- | :--- | :--- | :--- |
| `BusyBssid` | Single AP consumes excessive airtime | `> 50.0%` of channel | `Critical` |
| `TopTalker` | Single station consumes excessive airtime | `> 10.0%` of channel | `Warning` |
| `HighRetryRate` | Excessive retransmissions | `> 40.0%` (`frames >= 50`) | `Critical` |
| `HighMgmtOverhead` | Excessive Beacon/Probe management load | `> 25.0%` of channel | `Warning` |
| `NonStandard24Ghz` | Overlapping 2.4 GHz channel | Outside `{1,6,11}` (or `{1,5,6,9,11,13}` in EU) | `Warning` |
| `Wide24GhzChannel` | Wide 2.4 GHz channel width | `bw_mhz >= 40` on 2.4 GHz | `Warning` |
| `WeakSecurity` | Legacy / open security mode | `Open`, `WEP`, or `WPA1/TKIP` | `Critical` / `Warning` |
| `SecurityMismatch` | Inconsistent security on same ESSID | `distinct SecurityLevel > 1` | `Critical` |
| `HpPrinterDirectRisk` | Wi-Fi Direct printer overlap | `DIRECT-` / `HP-Print-` on active WLAN channel | `Warning` |

---

## 5. Bounded Capture State & Safety Limits (`wifi-core`)
* `MAX_TRACKED_BSSIDS = 4_096` in `CaptureAnalyzer::catalog`.
* `MAX_TIME_BUCKETS = 3_600` (rolling 1-hour window with oldest-bucket eviction) in `TimeSeriesStore`.
* `MAX_VENDOR_IE_KEYS = 4_096` and `MAX_VENDOR_IE_BODY_BYTES = 512` in `VendorIeMutationTracker`.
* `MAX_RAW_PACKETS = 250_000` in `wifi-studio` (`RadAirState`).
* Strict interface/recovery identifier sanitization in `wifi-capture` (`radio_linux.rs`, `live.rs`) before spawning privileged commands.

---

## 6. Verification & Release Checklist
* `cargo fmt --all -- --check`
* `cargo clippy --workspace --all-targets -- -D warnings`
* `cargo test --workspace` (including deterministic fuzz/malformed-frame tests, Wi-Fi 6E/7 EHT/MLO tests, and memory-eviction tests)
* `cargo build --release -p wifi-studio`
* `.github/workflows/release.yml` validates Linux, Windows, and macOS builds and packages binaries alongside `sample_capture.pcapng`, `README.md`, launcher scripts, and `SHA256SUMS.txt`.
