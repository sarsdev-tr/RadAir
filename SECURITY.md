# Security policy

## Supported versions

Security updates apply to the `0.5.x` release line:

| Version | Supported |
| :--- | :--- |
| `0.5.0` | Yes |
| `< 0.5.0` | Upgrade to latest |

## Reporting a vulnerability

Do not open public GitHub issues for suspected security bugs, especially parser panics or out-of-memory paths, privilege escalation in `--capture-worker`, FFI loader bugs, or MAC pseudonymization leaks.

Send reports privately through either channel:
- GitHub Security Advisories at [https://github.com/sarsdev-tr/RadAir/security/advisories/new](https://github.com/sarsdev-tr/RadAir/security/advisories/new)
- Email at `contact@sarsdev.com`

Include the RadAir version, OS and CPU architecture, minimal reproduction steps or a malformed `.pcap` or `.pcapng` sample, and an impact summary. Expect an initial reply within 72 hours.

## Security model and scope notes

- Frame and file parsers (`wifi-core`: `parse_radiotap`, `parse_80211_frame`, `parse_ies`, `FilterQuery`, `json_min`; `wifi-capture`: `offline`, `remote`) are written in safe Rust with bounds checks and zero production `.unwrap()` calls. `wifi-core` checks PCAPNG block bounds and a `512 KiB` per-section interface budget (`PcapNgBlockGuard`) before copying packet data. Both `crates/wifi-core/src/provenance.rs` and `wifi-oui` contain zero `unsafe` blocks; the only `unsafe` blocks in `wifi-core` are volatile zeroization helpers in `crypto_wpa::primitives` (`core::ptr::write_volatile` and `zeroize_string`). Shared output writes use `O_NOFOLLOW`, open-handle identity checks, `& 0o777` Unix mode masks, `sync_all()`, and Windows read-only target checks, while config (`1 MiB`) and OUI override (`16 MiB`) loaders enforce regular files and byte caps with atomic `tempfile` saves. Seeded adversarial smoke tests run in CI (`fuzz_smoke_tests.rs`), and standalone `cargo-fuzz` targets live in [`fuzz/`](fuzz/README.md).
- On Linux, only `--capture-worker` runs with root privileges via `pkexec` or `sudo -n` with interface-name allowlists and automatic monitor-mode cleanup on drop or signal. Privileged Linux and macOS capture helpers run fixed system binary paths (`is_file()`, no `$PATH` fallback) with `geteuid()`, and 32-bit Linux captures probe the `libpcap` `time_t` ABI once on load. On Windows, dynamic DLL loading uses `GetSystemDirectoryW` with `LOAD_LIBRARY_SEARCH_SYSTEM32`.
- Pure-Rust AES-128 and AES-256 primitives in `wifi-core::crypto_wpa` use lookup-table S-boxes and are built only for offline passive capture decryption rather than constant-time online protocol endpoints. Intermediate digest, PBKDF2, key-derivation, key-wrap, and CCMP buffers, `SessionPtKeys`/`SessionTk`, and the masked desktop PSK input are wiped on clear and drop, and MIC/tag/unwrap checks use constant-time comparison (`ct_eq`).
- `--anonymize-macs <KEY>` rejects empty or whitespace-only keys, applies truncated HMAC-SHA256 pseudonymization across frame exports, diff reports, and audit observations, and masks colon- and hyphen-delimited 6-octet MAC addresses while keeping 8-octet EUI-64 strings intact; `--keep-oui` retains the 24-bit vendor prefix.
