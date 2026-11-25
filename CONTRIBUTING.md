# Contributing to RadAir

Thank you for your interest in contributing to **RadAir**!

## 1. License & Copyright Policy (Single-Holder Ownership + DCO)

RadAir is distributed under the **GNU General Public License v3.0 or later (`GPL-3.0-or-later`)**, with primary copyright held by **Mustafa Semih Arslan**.

To preserve clear provenance and allow the project owner to offer commercial or alternative dual-licensing options in the future without fragmentation:

1. Every commit/patch must include a **Developer Certificate of Origin (DCO)** sign-off line (`Signed-off-by: Name <email>`) confirming you have the legal right to submit the contribution.
2. External contributors agree to grant **Mustafa Semih Arslan** a perpetual, worldwide, non-exclusive, royalty-free copyright license (CLA) to use, relicense, and distribute submitted contributions under GPL-3.0-or-later or alternative commercial licenses, unless an explicit written exemption is agreed beforehand.
3. Every new `.rs` source file must start with:
   ```rust
   // SPDX-License-Identifier: GPL-3.0-or-later
   ```

## 2. Project Scope & Engineering Discipline (Non-Goals)

To prevent feature sprawl and maintain measurement rigor, RadAir enforces a strict scope freeze on non-core expansion:

- **Core Focus:** Accurate IEEE 802.11 PHY airtime measurement, dwell-normalized "What-If" simulation with before/after field validation, "Unexplained Occupancy" (`QBSS Load` vs computed airtime), measurement confidence/loss metrics, and the `0xDD` Vendor-IE mutation/entropy laboratory.
- **Secondary Support (maintenance only):** Existing WIDS alert rules, existing WPA2/WPA3 PSK/PMK/TK decryption, and Station Forensics / LAA IE clustering remain functional as supporting inspection views, not headline differentiators.
- **Explicit Non-Goals (do not submit PRs for):**
  - New WIDS attack detection rules (Kismet leads this space).
  - Non-802.11 radios: Bluetooth/BLE, Zigbee, or SDR capture (Kismet's domain).
  - Broad WPA3/L3-L7 protocol dissection (Wireshark's domain).
  - Cellular (LTE/5G NR) analysis.
  - Predictive RF floorplan/heatmap tools (Ekahau/Hamina's category).
  - Marketing phrases such as "Unique" or "only tool" (use "not built into the reviewed tools").

## 3. Coding Standards & Mandatory Verification Gate

- **Zero external crate bloat:** Prefer pure-Rust standard-library implementations unless a new dependency is explicitly approved. Never introduce GPL-incompatible crates (verify via `python3 scripts/license_audit.py`).
- **ASCII-only in-repo sources & docs:** Keep source files, scripts, comments, and documentation in pure ASCII English (`0x00..0x7F`).
- **Safety & determinism:**
  - Zero `.unwrap()`, `.expect()`, `panic!()`, or `unreachable!()` in production code (permitted inside `#[cfg(test)]` tests only).
  - Do not rely on `HashMap` iteration order in any CLI, CSV, JSON, or report output (`BTreeMap` / sorted `Vec` only).
- Run the full gate before submitting changes:
  ```bash
  cargo fmt --all -- --check
  cargo clippy --workspace --all-targets -- -D warnings
  cargo test --workspace
  RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
  python3 scripts/license_audit.py
  ```
