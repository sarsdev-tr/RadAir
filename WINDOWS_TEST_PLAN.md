# RadAir -- Windows Verification & Hardware Test Plan

This checklist covers all Windows-side build, runtime, Npcap/UAC privilege, live RF monitor mode, multi-sensor remote streaming, and headless CLI checks to run on physical Windows hardware.

---

## 1. Windows Prerequisites

1. **Rust Toolchain:** `rustup` + Visual Studio C++ Build Tools (`x86_64-pc-windows-msvc`, or `x86_64-pc-windows-gnu`).
2. **Npcap Runtime:** Install Npcap with:
   - `[x] Support raw 802.11 traffic (and monitor mode) for wireless adapters`
   - Verify `wpcap.dll` and `Packet.dll` exist under `C:\Windows\System32\Npcap`.
3. **Hardware:**
   - Physical USB Wi-Fi adapter (`0e8d:7612` MediaTek MT7612U) and/or internal Windows Wi-Fi NIC.
   - *(Optional for Remote Sensor test)* One or more Linux hosts/VMs on the LAN with `tcpdump` / `ssh` access.

---

## 2. Native Build & Workspace Unit Tests

Run in PowerShell or `cmd` from the repository root:

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --no-fail-fast
cargo build --release -p wifi-studio --bin radair
```

- [ ] `cargo test --workspace` passes with `0` failures and `0` skipped tests.
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` completes with `0` warnings.
- [ ] `target\release\radair.exe` builds cleanly.

---

## 3. Offline GUI, Headless CLI & Export Smoke Tests

1. **CLI & Headless Automation:**
   - [ ] `.\target\release\radair.exe --help` and `--version` exit cleanly.
   - [ ] `.\target\release\radair.exe analyze --sample --format json --psk Corp-Voice:radair2026 --fail-on-wids` prints JSON report with `eapol_handshakes: 1` and exits with code `2`.
   - [ ] `.\target\release\radair.exe diff --sample --sample --format md` prints Markdown diff report and exits `0`.
   - [ ] `.\target\release\radair.exe nonexistent.pcapng` opens GUI with a missing-file error banner (no silent sample fallback).
2. **All 5 Studio Views & Features (`.\start_radair.cmd --sample`):**
   - [ ] `[1] Airtime Treemap`: cached What-If Simulator toggles smoothly at 60 FPS; RF Policy Profile selector (`Default` / `Enterprise HD` / `Campus` / `WIDS Strict`) updates observations and saves to `%APPDATA%\RadAir\config.toml`.
   - [ ] `[2] BSSIDs & Channels`: grouped AP, flat BSSID, and Stations & IE Clusters views render cleanly; 32k+ IEEE OUI vendor lookup works.
   - [ ] `[3] 0xDD Vendor-IE`: displays mutation badges, Shannon entropy, and hex breakdown.
   - [ ] `[4] Raw Frames`: Filter DSL v2 (`ssid:"Guest"`, `band:5 OR band:6`, `!subtype:beacon`, `rssi>-70`), Reason/Status/Action/TSF readout, and multi-key `PSK` (`Corp-Voice:radair2026` / `PMK:<hex>`) decryption work cleanly.
   - [ ] `[5] Spectrum`: 2.4 / 5 / 6 GHz channel overlap curves, CCI/ACI overlap matrix, and RSSI sparkline render cleanly.
   - [ ] **Exports:** Export `Report` (`.html`, `.md`, `.json`, `.csv`) and `Export PcapNG`, then reload `.pcapng`.
   - [ ] **SmartScreen note:** Confirm behavior matches `README.md` (`More info -> Run anyway`).

---

## 4. Windows Live Capture, UAC Elevation & Npcap Runtime

1. **Adapter Discovery (`wlanapi.dll`):**
   - [ ] Adapter dropdown lists attached Wi-Fi adapters with readable names/GUIDs.
2. **UAC Elevation (`ShellExecuteExW` / `runas`) & DLL Loading (`LOAD_LIBRARY_SEARCH_SYSTEM32`):**
   - [ ] Launch `radair.exe` as a **standard (non-admin) user**, select an adapter, and click **Live Capture**.
   - [ ] Confirm Windows UAC prompt appears and `--capture-worker` spawns without `wpcap.dll` / `Packet.dll` errors.
   - [ ] *(Negative test)* Cancel UAC and confirm clean recovery with actionable error message.
3. **Monitor Mode, Band Hoppers & Live Streaming (`0e8d:7612` MT7612U / Npcap):**
   - [ ] Test **Hopper: All / 2.4 GHz / 5 GHz** capture: packets arrive live across views.
   - [ ] Test **Fixed Channel** mode (e.g., CH 1, CH 6, CH 36): adapter tunes or surfaces an actionable error if unsupported by driver.
   - [ ] Click **Stop**: `Stopping...` lock prevents double-clicks and restores normal station (`Managed`) Wi-Fi connectivity.

---

## 5. Multi-Sensor Remote 802.11 Streaming from Windows

1. Open **Remote** (`Remote 802.11 Sensor (SSH / TCP / Pipe)`).
2. **Single & Multi-Sensor TCP (`tcp://HOST1:5555; tcp://HOST2:5555`):**
   - [ ] Verify concurrent multi-sensor merging streams cleanly and terminates on **Stop**.
3. **SSH Sensor (`ssh://USER@HOST/IFACE@CH`):**
   - [ ] Verify Windows OpenSSH (`ssh.exe`) streams Radiotap frames from a Linux sensor cleanly.

---

## 6. Post-Verification Actions

- [ ] Fix any Windows-specific runtime/driver quirks uncovered in Steps 2-5.
- [ ] Run `python scripts/bench_competitors.py --mode offline` to record Windows CLI baseline alongside competitors.
- [ ] Re-run `cargo test --workspace` and tag `v0.1.0-beta.1` (or `v1.0.0` once field tests complete) for GitHub Actions CI across `ubuntu-latest`, `windows-latest`, and `macos-latest`.
