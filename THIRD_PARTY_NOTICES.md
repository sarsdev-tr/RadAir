# Third-party notices and attribution

RadAir is free software licensed under the GNU General Public License v3.0 or later (`GPL-3.0-or-later`), Copyright (C) 2026 Mustafa Semih Arslan. See [LICENSE](LICENSE) for full terms.

## 1. Rust crate dependencies (383 packages audited)

The table below reflects the output of `python3 scripts/license_audit.py --markdown` against `Cargo.lock` (permissive and GPLv3-compatible licenses only):

| License Expression | Crate Count |
| :--- | :---: |
| `(MIT OR Apache-2.0) AND OFL-1.1 AND Ubuntu-font-1.0` | 1 |
| `(MIT OR Apache-2.0) AND Unicode-3.0` | 1 |
| `0BSD OR MIT OR Apache-2.0` | 1 |
| `Apache-2.0` | 13 |
| `Apache-2.0 AND MIT` | 1 |
| `Apache-2.0 OR MIT` | 33 |
| `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | 6 |
| `Apache-2.0/MIT` | 2 |
| `BSD-2-Clause OR Apache-2.0 OR MIT` | 2 |
| `BSD-3-Clause OR Apache-2.0` | 2 |
| `BSD-3-Clause OR MIT OR Apache-2.0` | 2 |
| `BSL-1.0` | 2 |
| `CC0-1.0` | 1 |
| `ISC` | 1 |
| `MIT` | 90 |
| `MIT / Apache-2.0` | 1 |
| `MIT OR Apache-2.0` | 164 |
| `MIT OR Apache-2.0 OR LGPL-2.1-or-later` | 2 |
| `MIT OR Apache-2.0 OR Zlib` | 6 |
| `MIT OR Zlib OR Apache-2.0` | 2 |
| `MIT/Apache-2.0` | 15 |
| `Unicode-3.0` | 18 |
| `Unlicense OR MIT` | 5 |
| `Unlicense/MIT` | 2 |
| `Zlib` | 3 |
| `Zlib OR Apache-2.0 OR MIT` | 7 |

## 2. Specific third-party component and font notices

### `epaint_default_fonts` 0.31.1 (`(MIT OR Apache-2.0) AND OFL-1.1 AND Ubuntu-font-1.0`)
- Used by `egui`/`eframe` when compiled with the `gui` feature (`radair` binary only; omitted from GUI-free `radair-sensor` builds via `--no-default-features`).
- Embeds unmodified fallback font files licensed under the SIL Open Font License 1.1 (`OFL-1.1`) and the Ubuntu Font Licence 1.0.

### `IBM Plex` Sans & Mono (`assets/fonts/*.ttf`, `OFL-1.1`)
- Embedded directly into the `radair` GUI binary (`IBMPlexSans-Regular.ttf`, `IBMPlexSans-SemiBold.ttf`, `IBMPlexMono-Regular.ttf`) under the SIL Open Font License 1.1 (`OFL-1.1`, Copyright IBM Corp.).
- Used across menus, controls, tables, and monospace RF telemetry readouts; omitted from GUI-free `radair-sensor` builds.

### IEEE MA-L, MA-M, and MA-S OUI registry (`assets/oui_core.tsv`, `assets/oui_compact.bin`)
- Derived from public IEEE Registration Authority MA-L, MA-M, and MA-S assignment records (`standards-oui.ieee.org`) with curated Wi-Fi vendor short names in `crates/wifi-oui`.

### Vendor-IE signature dictionary (`assets/vendor_ies.toml`)
- Authored independently from public IEEE 802.11 specifications, Wi-Fi Alliance public specifications, and publicly documented `0xDD` OUI element formats.

### `libpcap` (Linux / macOS runtime packet capture)
- Dynamically linked/loaded at runtime; `libpcap` is distributed under the 3-Clause BSD License.

## 3. Npcap redistribution notice (Windows only)

- Npcap is NOT bundled, embedded, or redistributed with RadAir.
- Npcap is proprietary software distributed by Nmap Software LLC under its own license (`https://npcap.com/#license`).
- On Windows, offline trace analysis and headless CLI operation require zero third-party capture drivers. Users who wish to run experimental local live capture on Windows must install Npcap separately from `https://npcap.com/` with the `Support raw 802.11 traffic (and monitor mode)` option enabled.
