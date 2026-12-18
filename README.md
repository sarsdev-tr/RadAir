<div align="center">
  <img src="assets/radair_icon.png" alt="RadAir logo" width="128" height="128">
  <h1>RadAir</h1>
  <p>
    <a href="https://github.com/sarsdev-tr/RadAir/actions/workflows/release.yml"><img src="https://github.com/sarsdev-tr/RadAir/actions/workflows/release.yml/badge.svg" alt="Release & Validation"></a>
    <a href="https://github.com/sarsdev-tr/RadAir/releases/latest"><img src="https://img.shields.io/github/v/release/sarsdev-tr/RadAir?display_name=tag" alt="Latest Release"></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPLv3%2B-blue.svg" alt="License: GPL v3+"></a>
    <a href="Cargo.toml"><img src="https://img.shields.io/badge/rust-1.94%2B-orange.svg" alt="Rust 1.94+"></a>
  </p>
</div>

RadAir is an offline IEEE 802.11 PHY airtime analyzer, RF spectrum viewer, and `0xDD` Vendor-IE inspection tool written in Rust. It measures channel occupancy, flags unexplained airtime against AP QBSS Load reports, runs deterministic What-If simulations, and ships with a desktop GUI (`radair`) and a headless CLI (`radair` / `radair-sensor`).

Live Monitor Mode capture is verified on Linux for 2.4 GHz and 5 GHz (+DFS) using a MediaTek MT7612U (`mt76x2u`). 6 GHz PSC channel hopping is gated on adapter capabilities and awaits physical 6 GHz hardware testing. Offline `.pcap` / `.pcapng` analysis, headless CLI automation, and remote sensor streaming (`ssh://`, `tcp://`, `fifo://`) run on Linux, Windows, and macOS. Live capture on Windows (`wpcap.dll` + `wlanapi.dll`) and macOS (`networksetup` + `pcap_set_rfmon`) is experimental.

## Screenshots

| Airtime Treemap | What-If Simulator | BSSIDs & Channels + IE Inspector |
| :---: | :---: | :---: |
| ![Airtime Treemap](docs/screenshots/02_treemap_overview.png) | ![What-If Simulator](docs/screenshots/04_treemap_whatif_simulator.png) | ![BSSIDs & Channels](docs/screenshots/06_networks_grouped_ap_ie_inspector.png) |
| **0xDD Vendor-IE Mutations** | **Raw Frames + WPA2 Decryption** | **RF Spectrum & Unexplained Occupancy** |
| ![Vendor-IE Detective](docs/screenshots/08_vendor_ie_detective_mutations.png) | ![WPA2 Decrypted Dissector](docs/screenshots/09_raw_frames_wpa2_decrypted_dissector.png) | ![RF Spectrum](docs/screenshots/11_spectrum_24ghz_overlap_unexplained.png) |

<details>
<summary>More screenshots (12 additional views, 3-pane dissector, inspector tabs, and modals)</summary>

| Start Screen & Adapters | Channel Drill-Down & Inspector | Explain Mode & PHY Inspector |
| :---: | :---: | :---: |
| ![Start Screen](docs/screenshots/01_empty_start_screen.png) | ![Treemap Drill-Down](docs/screenshots/03_treemap_drilldown_bssid_inspector.png) | ![Explain Mode](docs/screenshots/05_treemap_explain_mode_phy_inspector.png) |
| **Stations & IE Clusters** | **WIDS Deauth Time-Slice** | **5 GHz 80 MHz Bonded Spectrum** |
| ![Stations & IE Clusters](docs/screenshots/07_networks_stations_ie_clusters.png) | ![WIDS Deauth](docs/screenshots/10_raw_frames_wids_deauth_timeslice.png) | ![5 GHz Spectrum](docs/screenshots/12_spectrum_5ghz_bonded_80mhz.png) |
| **Filter DSL v2 Reference** | **WPA2/WPA3 Keyring** | **Before / After Trace Diff** |
| ![Filter DSL v2](docs/screenshots/13_modal_filter_dsl_v2.png) | ![WPA Keyring](docs/screenshots/14_modal_wpa_keyring.png) | ![Before/After Diff](docs/screenshots/15_modal_before_after_diff.png) |
| **Remote Sensor (SSH / TCP / Pipe)** | **About & License** | **3-Pane Protocol Tree & Hex Sync** |
| ![Remote Sensor](docs/screenshots/16_modal_remote_sensor.png) | ![About RadAir](docs/screenshots/17_modal_about_license.png) | ![3-Pane Protocol Dissector](docs/screenshots/18_raw_frames_protocol_tree_and_hex_sync.png) |

</details>

## Quickstart

### Download the latest release

Pre-built binaries with `SHA256SUMS.txt` and GitHub SLSA build provenance attestations are published on the [**Releases**](https://github.com/sarsdev-tr/RadAir/releases/latest) page (see [CHANGELOG.md](CHANGELOG.md) for per-version release notes):

- Windows x86_64 users can download `RadAir.exe` or `radair-windows-x86_64.zip`.
- Linux x86_64 users can install the [Debian package](https://github.com/sarsdev-tr/RadAir/releases/download/v0.5.0/radair_0.5.0_amd64.deb) or unpack the [portable archive](https://github.com/sarsdev-tr/RadAir/releases/latest/download/radair-linux-x86_64.tar.gz). Both include the GUI-free sensor.
- The macOS disk image, `RadAir-macos-universal.dmg`, runs on Intel and Apple Silicon.

Linux packages target glibc 2.35 or newer. The release workflow runs the packaged CLI on Ubuntu 22.04, 24.04, and 26.04 and checks the ARM64 sensor under emulation. If you need version 0.4.4 on Ubuntu or Pop!_OS 24.04, use its [glibc 2.35 compatibility package](https://github.com/sarsdev-tr/RadAir/releases/download/v0.4.4/radair_0.4.4_amd64-glibc2.35.deb).

### Build from source

You can test the desktop UI and CLI without a wireless adapter using the built-in 3,156-frame capture:

```bash
cargo test --workspace
cargo build --release -p radair

# Launch the GUI with the built-in sample capture
./start_radair.sh --sample        # Linux / macOS
# start_radair.cmd --sample       # Windows

# Or run headless CLI analysis and before/after trace comparison
./target/release/radair analyze --sample --format json --psk Corp-Voice:radair2026 --fail-on-wids
./target/release/radair diff before.pcapng after.pcapng --format md
```

You can also open `RadAir.exe`, `RadAir.app`, or `radair` directly and drop any Radiotap (`DLT 127`), raw 802.11 (`DLT 105`), or PPI (`DLT 192`) `.pcap` or `.pcapng` file onto the window, press `Ctrl+O`, or open `assets/sample_capture.pcapng`.

Tagged releases include `SHA256SUMS.txt` and GitHub SLSA build provenance attestations (`gh attestation verify`). See [Release Signing & Verification](docs/RELEASE_SIGNING.md) for verification commands. When Authenticode or Apple Developer ID secrets are not set in GitHub Actions, Windows triggers a SmartScreen prompt on first launch (choose More info, then Run anyway), and macOS builds use ad-hoc signing (`xattr -cr /Applications/RadAir.app` clears Gatekeeper quarantine).

## Platform support

| Platform | Offline, CLI, Export | Live Monitor Mode | Notes |
| :--- | :---: | :---: | :--- |
| Linux (`x86_64`) | Full | Verified (2.4 / 5 GHz) | Tested on MediaTek MT7612U (`mt76x2u`, including DFS). Uses scoped PolKit (`pkexec`) `--capture-worker`, capability-filtered hopping, 20-160 MHz monitor width (`iw set freq`), dwell logging, and remote streaming. |
| Windows (`x86_64`) | Full | Experimental + Remote | Loads Npcap Runtime (`Support raw 802.11 traffic`) dynamically with a UAC helper, or merges live Radiotap streams from remote sensors (`ssh://`, `tcp://`). |
| macOS (`aarch64` / `x86_64`) | Full | Experimental + Remote | Discovers the Wi-Fi interface with `networksetup` and enables `pcap_set_rfmon` (requires `ChmodBPF` or `sudo`), or streams from remote Linux sensors (`ssh://`, `tcp://`, `fifo://`). |

On Linux, clicking Live Capture elevates only the `--capture-worker` subprocess through `sudo -n` or `pkexec`, then restores the interface to `managed` mode when capture stops. If an MT7612U (`0e8d:7612`) fails firmware upload on USB 3.0 xHCI controllers (`firmware upload failed: -110`), RadAir detects the unbound adapter and offers automatic recovery by reloading `mt76_usb` with `disable_usb_sg=1`.

Linux build dependencies (`apt`):

```bash
sudo apt install pkg-config libpcap-dev libgtk-3-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libxkbcommon-dev iw
```

## Workspace layout

RadAir is split into four Rust crates with no external cryptography crates:

| Crate | Responsibility |
| :--- | :--- |
| [`crates/wifi-oui`](crates/wifi-oui) | Embedded IEEE MA-L, MA-M, and MA-S OUI database (`assets/oui_compact.bin`, 32,500+ OUIs with TSV runtime overrides) and `0xDD` Vendor-IE signature definitions (`assets/vendor_ies.toml`). |
| [`crates/wifi-core`](crates/wifi-core) | Radiotap and 802.11 frame parser (`11k/11v/11r/11w` actions, TSF, 6 GHz Multiple BSSID `0x47`, hidden SSID de-cloaking, Wi-Fi 7 MLO/EHT), microsecond PHY airtime math (`11b/a/g/n/ac/ax/be` up to `40 MHz` VHT and `16` EHT streams), pure-Rust CCMP-128/CCMP-256/GCMP-128/GCMP-256 (with 802.11w MFP) and SHA-1/SHA-256 KDF decryption, 1-second time buckets, 10-nibble Physical AP grouping, station forensics, What-If simulator, 16 RF/WIDS rules, Filter DSL v2, trace diffing, and synthetic `.pcapng` generation. |
| [`crates/wifi-capture`](crates/wifi-capture) | Streaming `.pcap`/`.pcapng` reader and exporter, `>250k` packet disk spill (`PcapNgSpillWriter`), rotating ring-buffer writer (`PcapNgRingWriter`), Linux `iw`/`libpcap`/`pkexec` capture manager, Windows `wlanapi.dll`/`wpcap.dll` bridge, macOS `networksetup`/BPF backend, and remote sensor streaming (`ssh://`, `tcp://`, `fifo://`). |
| [`crates/radair`](crates/radair) | `eframe`/`egui` desktop UI (embedded IBM Plex typography, OKLCH dark palette, five views, timeline scrubber, inspector drawer, `config.toml` persistence, WPA keyring modal, remote sensor modal, report exports) and the headless CLI commands (`analyze`, `diff`, `frames`, `qbss`, `timeline`, `unexplained`, `whatif`, `validate`, `vendor-ie`, `capture`, `capture-multi`, `merge`, `bench-gen`, `sensor`, `trend`). |

## Views and features

1. `[1] Airtime Treemap`: Microsecond-weighted squarified treemap with nested SSID sub-blocks, drill-down (`All Channels -> Channel -> Physical AP -> BSSID -> Station`), health/band/frame-type color modes, a single tonal KPI strip, a dwell-normalized What-If simulator with bootstrap 95% confidence intervals, and channel confidence indicators.
2. `[2] BSSIDs & Channels`: Sortable borderless table with hover copy actions grouped by 10-nibble Physical AP MAC prefix, tracking per-channel airtime share, retry rates, probe SSID histories, `11k/11v/11r` roaming logs, and band-scoped LAA IE fingerprinting.
3. `[3] 0xDD Vendor-IE`: Mutating-first matrix of `0xDD` and proprietary tags (`0x80..0xFF`) showing per-byte mutation masks (`MUTATING`, `STATIC`, zero padding), Shannon entropy (`0.0-8.0` bits/byte), ASCII extraction, and TLV decoding.
4. `[4] Raw Frames`: Three-pane workflow pairing a virtualized frame table with an interactive protocol tree, active frame flags, synchronized Radiotap, 802.11 MAC header, payload, and lavender `4B FCS` hex dissector, plus inline decrypted WPA2/WPA3 previews.
5. `[5] RF Spectrum`: 2.4, 5, and 6 GHz raised-cosine channel-overlap graph (20-320 MHz) with live frequency/RSSI crosshair, Co-Channel (CCI) and Adjacent-Channel (ACI) interference matrix, Unexplained Occupancy (`QBSS Load` minus computed PHY airtime) with stacked gap bars, and `Min / Avg / Max` RSSI sparklines.

RadAir also runs 16 deterministic WIDS and RF health checks (deauth, management advertisement, and auth floods, evil twins, TSF clock skew, sticky clients, missing PMF, and `config.toml` SSID allowlists) and supports pure-Rust CCMP-128, CCMP-256, GCMP-128, and GCMP-256 decryption (data frames and 802.11w protected management frames) using `PSK`, `PMK`, or direct `TK` keys.

## Non-goals

To keep measurement behavior predictable, RadAir stays out of:

- General WIDS rule suites (Kismet covers this).
- Bluetooth, Zigbee, or SDR multi-protocol decoding (Kismet's domain).
- Upper-layer L2-L7 protocol dissection (Wireshark's domain).
- Cellular (LTE / 5G NR) analysis.
- Predictive RF floorplan heatmaps (Ekahau / Hamina's category).

## Keyboard shortcuts and Filter DSL v2

Shortcuts: `Ctrl+O` opens a file, `Ctrl+F` focuses the filter box and opens operator autocomplete, `1` through `5` switch views, `Up` / `Down` step through items, `Backspace` moves up in the treemap, `Space` starts or stops live capture, and `Esc` closes modals, popups, or the inspector drawer.

Filter DSL v2 (`space` = AND, `OR`/`||` = OR, `!`/`-` = NOT, quotes for spaces) accepts:

- `ssid:"Guest WiFi"`, `bssid:<hex>`, `sta:<mac>`, `vendor:<name>`
- `ch:<num>`, `band:2.4|5|6`, `bw:20|40|80|160|320`, `phy:11b|n|ac|ax|be`
- `sec:open|wep|wpa2|wpa3|weak`, `rssi>-65`, `rssi<-80`, `retry>40`, `airtime>10`
- `ie:0xdd`, `oui:0050f2`, `warn:any`, `wids:any`, `type:mgmt|data|ctrl`, `subtype:deauth`, `decrypted:true`

For packet-level filters such as `type:mgmt`, `subtype:deauth`, `sta:<mac>`, or `decrypted:true`, use the Packets view or `radair frames --filter`. Summary commands reject these filters. `--anonymize-macs` rejects empty or whitespace-only keys. To validate a What-If scenario that filters by MAC address, save the scenario with the original addresses and anonymize the validation output when sharing it. For a scenario saved with anonymized addresses, pass the same `--anonymize-macs` key and `--keep-oui` setting to `validate`. Use the original before capture.

## Headless CLI and unattended sensor

Every measurement workflow runs from the terminal without opening a window (`radair <COMMAND>`):

```bash
# Full RF, quality, Unexplained Occupancy, and ranked prescriptions JSON
radair analyze capture.pcapng --format json --deterministic --out audit.json

# Ranked remediation actions (Markdown / HTML / JSON)
radair analyze capture.pcapng --format prescription-md --out rx.md

# Streaming per-frame export with HMAC-SHA256 MAC pseudonymization
radair frames capture.pcapng --format csv --anonymize-macs lab-key --keep-oui --out frames.csv

# QBSS series, 1s timeline, Unexplained Occupancy, and Vendor-IE dumps
radair qbss capture.pcapng --format csv --out qbss.csv
radair timeline capture.pcapng --per-second --format csv --out timeline.csv
radair unexplained capture.pcapng --format md
radair vendor-ie capture.pcapng --format csv --out vendor_ie.csv

# What-If prediction record and Before/After validation
radair whatif before.pcapng --disable-11b --deterministic --out scenario.json
radair validate --scenario scenario.json --before before.pcapng --after after.pcapng --format md

# Live capture (single adapter or multi-adapter TSF-aligned deduplicating merge)
radair capture --iface wlan1 --channel 36/80 --duration 60 --out ch36.pcapng
radair capture-multi --spec wlan1:ch6 --spec wlan2:ch36 --duration 60 --out merged.pcapng
radair merge wlan1.pcapng wlan2.pcapng --out merged.pcapng --format md

# GUI-free sensor binary and daily/weekly trend reports
cargo build --release -p radair --no-default-features --bin radair-sensor
radair-sensor sensor --iface wlan1 --hop 5g --interval 60 --out /var/lib/radair-sensor
radair-sensor trend /var/lib/radair-sensor --period daily --format md
```

Merge accepts up to 256 input captures and 2,000,000 input frames per run. It protects the source captures and their `.dwell.csv` files, including hard links and symbolic links to them. Above 64 MiB of input, it uses temporary disk space for packet bytes while keeping the sort index in memory. Split larger frame counts into time ranges before merging.

The merge report includes the number of unique shared beacon timestamps for each source. The first capture is the reference. Other captures with zero matches keep their original timestamps and receive no clock correction. The deduplication step compares complete 802.11 frames across adapters and keeps packets with different contents. The `--dedup-window-us` limit is inclusive, so `0` removes identical frames that share the same aligned timestamp.

Filtered PCAPNG exports preserve the original packet length for truncated frames. Exports preserve regular file permissions (clearing Unix special mode bits), reject read-only targets on Windows, and return an error if the chosen destination is a symbolic link with a missing target.

## Confidence thresholds and validation docs

Confidence badges (`High`, `Medium`, `Low`) use fixed thresholds in `crates/wifi-core/src/quality.rs`. A channel or trace gets `High` when it has at least 50 frames, 80.0% dwell coverage, at most 5.0% sequence-gap loss, and at most 5.0% rate-estimated frames. `Medium` requires at least 10 frames, 35.0% coverage, at most 20.0% sequence-gap loss, and at most 20.0% rate-estimated frames. Anything below that is marked `Low`.

Validation, security, and release documentation:

- [Changelog](CHANGELOG.md) and [GitHub Releases](https://github.com/sarsdev-tr/RadAir/releases)
- [Consolidated Cross-Platform Test Report](docs/TEST_REPORT.md)
- [Release Signing & Verification](docs/RELEASE_SIGNING.md)
- [Security Policy](SECURITY.md) & [Fuzzing Harness](fuzz/README.md)
- [Accuracy & Wireshark/What-If Validation](docs/ACCURACY.md)
- [Supported Hardware & RPi Sensor Matrix](docs/HARDWARE_MATRIX.md)
- [1M-Frame Performance Benchmark](docs/PERFORMANCE.md)
- Reference tooling in [scripts/](scripts/) (`compare_wireshark.py`, `ap_survey_logger.sh`, `compare_reference.py`, `vendor_ie_fp_rate.py`, `bench_competitors.py`, `scripts/scenarios/`).

## Build and checks

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release -p radair
```

## License

Copyright (C) 2026 Mustafa Semih Arslan.

RadAir is free software licensed under the GNU General Public License v3.0 or later (`GPL-3.0-or-later`). It is distributed without warranty. See [LICENSE](LICENSE) for the full license text and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for dependency notices and the Windows Npcap non-redistribution notice.
