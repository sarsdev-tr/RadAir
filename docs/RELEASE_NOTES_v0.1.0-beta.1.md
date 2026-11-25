# RadAir `v0.1.0-beta.1` Release Notes

**Release Date:** `2026-11-25`  
**License:** `GPL-3.0-or-later` (`383` workspace & third-party packages audited via [`scripts/license_audit.py`](../scripts/license_audit.py))  
**Scope:** Cross-platform 802.11 PHY airtime analyzer, Unexplained Occupancy diagnostic, What-If decision-support simulator, and `0xDD` Vendor-IE byte-mutation studio (`radair` GUI/CLI + `radair-sensor` headless probe).

---

## Highlights & Key Capabilities

- **IEEE 802.11 PHY Airtime Treemap & Advisor (`wifi-core`):** Computes microsecond PHY duration across `11b/a/g/n/ac/ax/be` (including shared A-MPDU preamble accounting), rolls usage up by Channel -> Physical AP -> BSSID -> Station, pairs every metric with `High`/`Medium`/`Low` measurement confidence badges, and includes Explain Mode metric descriptions.
- **Unexplained Occupancy (`QBSS IE 0x0B` vs. Computed PHY Airtime):** Flags non-802.11 RF energy, hidden co-channel transmitters, or receiver blind spots with dwell-coverage and sequence-gap loss context.
- **What-If Simulator, Ranked Prescriptions & Before/After Validation:** Simulates `11b` retirement, Beacon Interval scaling (`300 TU`), and retry reduction with deterministic bootstrap 95% confidence intervals, plain-language prescriptions (`--format prescription-md/html/json`), `radair diff`, and `radair validate` (`0.01 pp` mean error vs. synthetic ground truth).
- **`0xDD` Vendor-IE Mutation Laboratory:** Tracks byte-level element mutations, Shannon entropy (`0.0-8.0` bits/byte), ASCII strings, and vendor TLV breakdowns (`0.00%` false-positive high-entropy alerts across `216` live residential streams).
- **Reproducibility & Privacy Built In:** Every audit export includes provenance metadata (RadAir version, command flags, PCAPNG SHB hardware/OS/interface, SHA-256 input digest) plus optional `--deterministic` output and cross-trace `--anonymize-macs <KEY> --keep-oui` HMAC pseudonymization with zero raw MAC leakage.

---

## Verification Summary (`v0.1.0-beta.1`)

Full tables and raw hardware measurements are consolidated in [**docs/TEST_REPORT.md**](TEST_REPORT.md).

- **Code Quality & Regression Gate:** **`127 / 127`** workspace & golden CLI tests passing, `0` warnings under Linux & Windows (`x86_64-pc-windows-gnu`) Clippy, `0` rustdoc warnings, `0` non-ASCII bytes in docs/scripts, `0` residential SSID/MAC leaks.
- **Accuracy (`tshark 4.2.2` & `4.6.10`):**
  - `sample_capture.pcapng` (`3,156` frames across `11a/11b/11n`): **`0.00 us` MAE** (`0.00%`).
  - Residential real-air captures (`86,591` anonymized frames on Linux `MT7612U`): **`1.76-3.36 us` (`1.44-3.47%`) `11a` MAE**; `11ac` Payload MAE **`2.00 us`**; deterministic SHA-256 reproducibility verified across runs.
- **Cross-Platform Performance (`1,000,000` mixed-PHY frames / `1,020.4 MiB`):**
  - **Linux (`x86_64`, Ryzen 5 6600H):** `5.75 s` / `42.7 MiB` RSS (`analyze`), `7.58 s` / `42.4 MiB` (`frames` CSV -- **`5.2x` faster and `8.1x` lighter than `tshark 4.2.2`**).
  - **Windows 11 (`AMD64`, Ryzen 5 6600H):** **`9 / 9 PASS`**, `6.46 s` (`154,727` frames/s) / `42.1 MiB` PeakWS (`analyze`), `8.86 s` / `41.4 MiB` (`frames`), GUI Idle `102.1 MiB` (`0%` idle CPU).
  - **macOS (`arm64`, Apple M2):** **`11 / 11 PASS`**, `6.39-6.41 s` / `34.2-34.8 MiB` (`analyze`), `7.41-7.69 s` / `40.1-48.0 MiB` (`frames` -- **`~1.8x` faster and `5-6x` lighter than `tshark 4.6.10`**).
- **Live Sensor Race (`radair-sensor` vs. `Kismet 2026.10.R1`, 20 s Linux `MT7612U`):** `radair-sensor` (`3.09 MiB` installed vs `43.60 MiB`) used **`9.9-11.9 MiB` Peak RSS** (`1.0-1.1 MiB` Private Dirty RAM) and `0.04-0.09 s` CPU vs. Kismet's `62.9-63.4 MiB` RSS (`26.9-27.5 MiB` Private RAM) and `0.71-0.76 s` CPU.

---

## Pre-Release Bug Fixes Included in `v0.1.0-beta.1`

1. Fixed `--anonymize-macs` leakage in Observation (`reports.rs`) and `diff.rs` human-readable text using token-boundary pseudonymization (`anonymize_macs_in_text`, zero raw MACs leaked).
2. Fixed `radair validate --anonymize-macs` entity matching against un-anonymized scenario predictions.
3. Fixed adjacent-channel `20/40 MHz` beacon bleed during multi-band hopping (`beacon_advertised_channel()`), dropping real-air hopper Evil-Twin false positives from **`12 -> 0`** and preventing cross-channel QBSS inflation.
4. Added graceful `ErrorKind::BrokenPipe` (`rc=0`) handling across piped CLI exports (`radair`, `radair-sensor`, `frames`).
5. Fixed `run_headless_capture_to_file` channel-drop ordering on disk-full write errors so monitor mode is always cleanly restored.
6. Added Windows `ERROR_NOT_SUPPORTED (50)` non-fatal passive current-channel fallback & clean hopper exit (`4,420` live frames / `894.6 KB` captured on Windows 11 `MT7612U`) plus PowerShell 5.1 `.Handle` exit-code tracking.
7. Rendered PCAPNG SHB hardware (`pcapng_shb_hardware`) and interface name (`pcapng_if_name`) inside Markdown provenance headers.

---

## Release Assets & Verification

Each tagged GitHub Release attaches:
- **Windows (`x86_64`):** `RadAir.exe`, `radair-windows-x86_64.zip`
- **Linux (`x86_64`):** `.deb` package, `radair-linux-x86_64.tar.gz` (includes `radair`, GUI-free `radair-sensor`, `radair-sensor.service`, `start_radair.sh`, `assets/sample_capture.pcapng`)
- **macOS (`Universal` `arm64` + `x86_64`):** `RadAir-macos-universal.dmg`
- **Integrity, Reports & Provenance:** `TEST_REPORT.md`, `SHA256SUMS.txt`, optional detached maintainer PGP signature `SHA256SUMS.txt.asc`, and automatic GitHub SLSA Build Provenance attestations (`actions/attest-build-provenance@v2`).

Verify downloads before running (see [**docs/RELEASE_SIGNING.md**](RELEASE_SIGNING.md) for OS trust & code-signing details):

```bash
sha256sum -c SHA256SUMS.txt
gh attestation verify RadAir.exe -R sarsdev-tr/radair
```

---

## Known Limits & Experimental Platforms

- **Live Monitor Capture Platform Status:**
  - **Linux (`nl80211` / `libpcap`):** **Verified** (`2.4 GHz` & `5 GHz` +DFS on MediaTek `MT7612U`).
  - **Windows 11 (`wpcap.dll` + `wlanapi.dll`):** **Experimental** (Npcap never bundled; install Npcap separately with *Support raw 802.11 traffic*. On tested `MT7612U`, Monitor Mode enters and captures passively on current channel after `Error 50` fallback, while channel tuning is blocked by vendor NDIS driver).
  - **macOS (`networksetup` + `rfmon`):** **Experimental** (Apple Silicon Sequoia built-in `en0` suppresses raw frames while controlled by macOS networking; remote Linux sensor streaming via `ssh://`/`tcp://` is recommended).
- **Hardware Not Available in Beta Test Lab:** Physical `6 GHz` `MT7921AU` (`11ax`), 2-3 adapter `capture-multi`, OpenWrt `iw survey` live correlation, and Raspberry Pi `aarch64` hardware remain pending physical hardware verification (software & automation scripts included).
- **OS First-Launch Warnings:** Unless commercial/OSS CA code-signing secrets (`WINDOWS_CERT_PFX_B64` / `MACOS_CERT_P12_B64`) are configured in repository secrets, beta Windows `.exe` builds trigger SmartScreen and macOS Universal `.dmg` builds use ad-hoc signatures (`xattr -cr /Applications/RadAir.app` if quarantined).
