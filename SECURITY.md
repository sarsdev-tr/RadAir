# Security Policy

## Supported Versions

Security updates are applied to the latest `0.1.x` release line:

| Version | Supported |
| :--- | :--- |
| `0.1.2` | Yes |
| `< 0.1.2` | Upgrade to latest |

## Reporting a Vulnerability

Please **do not** open public GitHub issues for suspected security vulnerabilities (especially parser panics/OOMs, privilege escalation in `--capture-worker`, FFI loader bugs, or MAC pseudonymization leaks).

Report vulnerabilities privately via one of:
- **GitHub Security Advisories:** [https://github.com/sarsdev-tr/RadAir/security/advisories/new](https://github.com/sarsdev-tr/RadAir/security/advisories/new)
- **Email:** `contact@sarsdev.com`

Include RadAir version, OS/architecture, minimal reproduction steps or malformed `.pcap` / `.pcapng` sample, and impact summary. We aim to acknowledge reports within 72 hours.

## Security Model & Scope Notes

- **Untrusted Frame & File Ingestion:** `wifi-core` (`parse_radiotap`, `parse_80211_frame`, `parse_ies`, `FilterQuery`, `json_min`) and `wifi-capture` (`offline`, `remote`) are written in safe Rust (`0` `unsafe` across all parsers, analytics, and `wifi-oui`; the sole `unsafe` block in `wifi-core` is `core::ptr::write_volatile` inside `crypto_wpa::primitives::zeroize_slice`) with strict bounds checks and zero production `.unwrap()` calls. Seeded adversarial smoke tests run in CI (`fuzz_smoke_tests.rs`), and standalone `cargo-fuzz` targets live in [`fuzz/`](fuzz/README.md).
- **Privileged Live Capture:** On Linux, only `--capture-worker` runs elevated via `pkexec` / `sudo -n` with interface-name allowlists and automatic monitor-mode restoration on drop/signal. On Windows, dynamic DLL resolution anchors to `GetSystemDirectoryW` + `LOAD_LIBRARY_SEARCH_SYSTEM32`.
- **Offline WPA2/WPA3 Decryption (`wifi-core::crypto_wpa`):** Pure-Rust AES-128/256 primitives use table lookup S-boxes and are intended **strictly for offline / passive packet capture decryption**, not constant-time online protocol endpoints. In-memory key material is wiped with volatile writes (`zeroize_slice`) on clear and drop.
- **Privacy & MAC Pseudonymization:** `--anonymize-macs <KEY>` uses HMAC-SHA256 truncation (`--keep-oui` preserves the 24-bit vendor prefix) across frame exports, diff reports, and audit observations.
