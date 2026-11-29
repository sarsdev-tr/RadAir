# RadAir Supported Hardware & Cross-Compilation Matrix

> Hardware verification strictly covers adapters physically tested with live monitor mode. Features implemented in software for untested radios or OS capture stacks remain marked `Experimental` or `Pending Verification` until measured on hardware.

## Wireless Adapter Verification Status

| Adapter / Chipset | Linux Driver | Kernel Tested | Bands | Standards | Status | Notes / Verification Date |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **MediaTek MT7612U** (e.g. Alfa AWUS036ACM) | `mt76x2u` (`nl80211`) | `7.0.11-76070011-generic` | 2.4 GHz, 5 GHz (+DFS) | `802.11a/b/g/n/ac` (20/40/80 MHz) | **Verified (2.4/5 GHz)** | Does **not** support 6 GHz (`iw phy` hardware-capability gated automatically in `radio_linux.rs`). USB 3.0 `-110` timeout recovery handled via `disable_usb_sg=1`. Verified 2026-11-24 (`CH 6/36` + Kismet) and 2026-11-25 (`86,591` residential frames across `5 GHz CH 64/80` idle+load and 16-channel `2.4/5 GHz` all-band hopper, `0` parse errors, `99.8%` fixed-channel dwell coverage). |
| **MediaTek MT7921AU** (e.g. AWUS036AXML) | `mt7921u` (`nl80211`) | -- | 2.4 / 5 / 6 GHz (PSC) | `802.11ax` (HE) | **Pending Hardware Verification** | Software Radiotap HE/6 GHz PSC hopper + IEEE 802.11ax airtime formula implemented and unit-tested; requires physical MT7921AU monitor-mode soak test before claiming 6 GHz hardware support. |
| **Multi-Adapter Arrays** (2-3 Linux NICs) | `nl80211` / `libpcap` | -- | Mixed 2.4 / 5 / 6 GHz | `802.11a/b/g/n/ac/ax` | **Pending Multi-NIC Field Test** | Concurrent workers (`capture-multi`) and TSF-aligned deduplicating `.pcapng` merger (`radair merge`) verified via unit tests and synthetic multi-IDB traces. |
| **Windows Npcap Adapter** | `wpcap.dll` + `wlanapi.dll` | Windows 11 `26100` (MT7612U tested) | Adapter-dependent | `802.11a/b/g/n/ac` | **Experimental** | Dynamic `libloading` integration (`Npcap` never bundled). Verified 2026-11-25 on Windows 11 + MT7612U: Native Monitor Mode enters cleanly, while `WlanSetInterface` fixed-channel tuning returns `ERROR_NOT_SUPPORTED (50)`; passive current-channel fallback continues with a warning and captured `4,420` live 802.11 frames (`894.6 KB` `.pcapng`) in `15.18 s` at `10.7 MiB` PeakWS and `0.38 s` CPU (remains `Experimental` because driver blocks channel switching). |
| **macOS Wi-Fi Port** | `networksetup` + `pcap_set_rfmon` | Darwin `24.0.0` (`Apple M2 en0` tested) | Adapter-dependent | `802.11a/b/g/n/ac/ax` | **Experimental** | Tested 2026-11-24 on M2 `en0`: runs cleanly (`~6.0-6.4 MiB` RSS) but Sequoia `en0` yields `0` raw frames (`0.1 KB`) without disassociation; external MT7612U lacks native Apple Silicon driver. Remote Linux sensor streaming (`ssh://`/`tcp://`) works cross-platform. |

---

## Linux Headless Sensor (`radair-sensor`) & `aarch64` Raspberry Pi Build

For unattended remote nodes (Raspberry Pi 4/5 or Linux access probes), compile only the GUI-free binary without `eframe`, `egui`, or `rfd`:

```bash
# Native host build (no GUI dependencies)
cargo build --release -p radair --no-default-features --bin radair-sensor

# Cross-compile for 64-bit Raspberry Pi / ARM64 Linux
rustup target add aarch64-unknown-linux-gnu
# Ensure an aarch64 C linker + target libpcap headers are available, e.g.:
# sudo apt install gcc-aarch64-linux-gnu
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
  cargo build --release -p radair --no-default-features --bin radair-sensor \
  --target aarch64-unknown-linux-gnu
```

### Systemd Unattended Service

Install `packaging/radair-sensor.service` (`systemd` creates and owns `/var/lib/radair-sensor` automatically via `StateDirectory=radair-sensor` under `DynamicUser=yes`):

```bash
sudo install -m 0755 target/release/radair-sensor /usr/bin/radair-sensor
sudo install -m 0644 packaging/radair-sensor.service /etc/systemd/system/radair-sensor.service
sudo systemctl daemon-reload
sudo systemctl enable --now radair-sensor.service
```

Override defaults (`RADAIR_SENSOR_IFACE=wlan1`, `RADAIR_SENSOR_HOP=5g`, `RADAIR_SENSOR_INTERVAL=60`, `RADAIR_SENSOR_OUT=/var/lib/radair-sensor`, `RADAIR_SENSOR_EXTRA_ARGS=`) in `/etc/default/radair-sensor`.

Aggregate daily or weekly long-term trends from accumulated JSONL logs:

```bash
radair-sensor trend /var/lib/radair-sensor --period daily --format md
radair-sensor trend /var/lib/radair-sensor --period weekly --format csv --out weekly_rf.csv
```

Dwell CSV files use `width_mhz=0` when the backend cannot confirm the channel width. Windows and macOS can record a successful channel switch without confirming the width.
