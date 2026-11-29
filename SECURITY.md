# Security Policy

## Supported Versions

Security updates apply to the `0.4.x` release line:

| Version | Supported |
| :--- | :--- |
| `0.4.4` | Yes |
| `< 0.4.4` | Upgrade to latest |

## Reporting a vulnerability

Do not open public GitHub issues for suspected security bugs, especially parser panics or out-of-memory paths, privilege escalation in `--capture-worker`, FFI loader bugs, or MAC pseudonymization leaks.

Send reports privately through either channel:
- GitHub Security Advisories at [https://github.com/sarsdev-tr/RadAir/security/advisories/new](https://github.com/sarsdev-tr/RadAir/security/advisories/new)
- Email at `contact@sarsdev.com`

Include the RadAir version, OS and CPU architecture, minimal reproduction steps or a malformed `.pcap` or `.pcapng` sample, and an impact summary. Expect an initial reply within 72 hours.

## Security model and scope notes

- Frame and file parsers (`wifi-core`: `parse_radiotap`, `parse_80211_frame`, `parse_ies`, `FilterQuery`, `json_min`; `wifi-capture`: `offline`, `remote`) are written in safe Rust with bounds checks and zero production `.unwrap()` calls. Both `crates/wifi-core/src/provenance.rs` and `wifi-oui` contain zero `unsafe` blocks; the only `unsafe` block in `wifi-core` is `core::ptr::write_volatile` inside `crypto_wpa::primitives::zeroize_slice`. Seeded adversarial smoke tests run in CI (`fuzz_smoke_tests.rs`), and standalone `cargo-fuzz` targets live in [`fuzz/`](fuzz/README.md).
- On Linux, only `--capture-worker` runs with root privileges via `pkexec` or `sudo -n` with interface-name allowlists and automatic monitor-mode cleanup on drop or signal. On Windows, dynamic DLL loading uses `GetSystemDirectoryW` with `LOAD_LIBRARY_SEARCH_SYSTEM32`.
- Pure-Rust AES-128 and AES-256 primitives in `wifi-core::crypto_wpa` use lookup-table S-boxes and are built only for offline passive capture decryption rather than constant-time online protocol endpoints. In-memory key buffers are wiped via `zeroize_slice` on clear and drop.
- `--anonymize-macs <KEY>` applies truncated HMAC-SHA256 pseudonymization across frame exports, diff reports, and audit observations, while `--keep-oui` retains the 24-bit vendor prefix.
