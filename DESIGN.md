---
version: 1.0
name: RadAir Industrial Telemetry
description: Utilitarian 802.11 RF, Airtime Treemap, and Vendor-IE (0xDD) analysis workspace engineered for pure Rust egui + glow. Combines Tactical Telemetry Precision with Synsation's 19 "Build for Good UX" rules and strict Progressive Disclosure.
colors:
  bg_canvas: "#0B0D10"
  bg_panel: "#111419"
  bg_elevated: "#171B22"
  bg_input: "#0E1116"
  border_hairline: "#222730"
  border_strong: "#323A46"
  border_focus: "#38BDF8"
  text_primary: "#E6EAF0"
  text_secondary: "#949EAE"
  text_muted: "#5E6775"
  accent_primary: "#0EA5E9"
  accent_primary_ink: "#08121A"
  status_healthy: "#10B981"
  status_warning: "#F59E0B"
  status_critical: "#EF4444"
  band_24ghz: "#0284C7"
  band_5ghz: "#0D9488"
  band_6ghz: "#D97706"
  treemap_data: "#1D4ED8"
  treemap_mgmt: "#0F766E"
  treemap_ctrl: "#475569"
  treemap_retry: "#D97706"
typography:
  ui-title:
    fontFamily: Inter
    fontSize: 15px
    fontWeight: 600
    lineHeight: 1.2
    letterSpacing: -0.01em
  ui-header:
    fontFamily: Inter
    fontSize: 11px
    fontWeight: 600
    lineHeight: 1.2
    letterSpacing: 0.06em
  ui-body:
    fontFamily: Inter
    fontSize: 13px
    fontWeight: 400
    lineHeight: 1.4
    letterSpacing: 0em
  telemetry-kpi:
    fontFamily: JetBrains Mono
    fontSize: 18px
    fontWeight: 600
    lineHeight: 1.1
    fontFeature: tnum
  telemetry-mono:
    fontFamily: JetBrains Mono
    fontSize: 12.5px
    fontWeight: 400
    lineHeight: 1.35
    fontFeature: tnum
  telemetry-micro:
    fontFamily: JetBrains Mono
    fontSize: 11px
    fontWeight: 500
    lineHeight: 1.2
    fontFeature: tnum
rounded:
  none: 0px
  xs: 2px
spacing:
  xxs: 2px
  xs: 4px
  sm: 8px
  md: 12px
  lg: 16px
  xl: 24px
components:
  command-bar:
    backgroundColor: "{colors.bg_panel}"
    height: 36px
    padding: 4px
    rounded: "{rounded.none}"
  toolbar-button:
    backgroundColor: "{colors.bg_elevated}"
    textColor: "{colors.text_primary}"
    typography: "{typography.ui-body}"
    height: 30px
    padding: 8px
    rounded: "{rounded.xs}"
  primary-cta:
    backgroundColor: "{colors.accent_primary}"
    textColor: "{colors.accent_primary_ink}"
    typography: "{typography.ui-body}"
    height: 36px
    padding: 12px
    rounded: "{rounded.xs}"
  filter-input:
    backgroundColor: "{colors.bg_input}"
    textColor: "{colors.text_primary}"
    typography: "{typography.telemetry-mono}"
    height: 30px
    padding: 6px
    rounded: "{rounded.xs}"
  table-row:
    backgroundColor: "{colors.bg_panel}"
    textColor: "{colors.text_primary}"
    typography: "{typography.telemetry-mono}"
    height: 28px
    padding: 6px
    rounded: "{rounded.none}"
  inspector-drawer:
    backgroundColor: "{colors.bg_panel}"
    width: 360px
    padding: 12px
    rounded: "{rounded.none}"
---

# RadAir — Industrial UI/UX & Design Specification (`DESIGN.md`)

## Overview
* **Target Audience:** Network engineers, Wi-Fi RF field analysts, embedded systems developers, and wireless security researchers.
* **Core Principle (Progressive Disclosure):** *"Show users everything they need to act on right now, and reveal deep telemetry only on selection."*
* **Aesthetic Direction:** **Industrial Tactical Telemetry** (test-instrument precision inspired by spectrum analyzers, Wireshark, and Saleae Logic). Zero decorative gradients, zero drop-shadows, zero glassmorphism, zero pill chips, and zero hidden status labels.
* **Standards:** `design-spec`, `style-brutalist`, `hallmark`, and `synsation-good-ux` (all 19 sections).

---

## Colors
All colors come exclusively from `ThemeTokens` in `crates/wifi-studio/src/theme.rs` (inline hardcoded `Color32::from_rgb(...)` inside UI widgets is forbidden):

* **Surface Hierarchy (Never pure `#000000` or `#FFFFFF`):**
  * `bg_canvas` (`#0B0D10`): Root canvas and `1px` structural gaps between panels.
  * `bg_panel` (`#111419`): Tables, treemap surface, Inspector drawer, command bars.
  * `bg_elevated` (`#171B22`): Table headers, active tabs, selected/hovered rows, button surfaces.
  * `bg_input` (`#0E1116`): Filter input box and dropdown selectors (`ComboBox`).
* **Borders & Focus:**
  * `border_hairline` (`#222730`): `1px` crisp structural divider lines.
  * `border_strong` (`#323A46`): Default border on interactive buttons and inputs so affordance is immediately visible.
  * `border_focus` (`#38BDF8`): Instant keyboard focus and active selection border (zero transition delay).
* **Text Contrast (≥ 4.5:1):**
  * `text_primary` (`#E6EAF0`): Primary headings, active metrics, table cells.
  * `text_secondary` (`#949EAE`): Column headers, units (`us`, `dBm`, `%`), helper labels.
  * `text_muted` (`#5E6775`): Disabled controls, hex dump offset prefixes (`00:`).
* **Single Brand Accent & Semantic RF Status Colors:**
  * `accent_primary` (`#0EA5E9`): Active tab, active time window selection, primary CTA button, selected entity border.
  * `status_healthy` (`#10B981`): Normal channel utilization (`< 35%`), low retry (`< 15%`), strong RSSI (`> -65 dBm`).
  * `status_warning` (`#F59E0B`): **Top Talker (`> 10%` airtime)**, moderate retry (`15–40%`), `40 MHz` on 2.4 GHz, non-standard 2.4 GHz channel.
  * `status_critical` (`#EF4444`): **Busy AP (`> 50%` airtime)**, **High Retry (`> 40%`)**, `Bad FCS` frames, `WEP`/`WPA1`/security mismatch.
  * **No Color-Only Encoding:** Every semantic state pairs color with explicit text/symbols (e.g., `[CRIT]`, `[WARN]`, `[OK]`, `[MUTATING]`).

---

## Typography
* **Two-Family Discipline:**
  1. **`ui_sans` (System UI / Inter):** Button labels, tabs, table headers, and observation explanations (`11px–15px`).
  2. **`telemetry_mono` (JetBrains Mono / System Mono):** Mandatory fixed-width + tabular numerals (`tnum`) for MACs, OUI vendors, RSSI (`-58 dBm`), MCS (`MCS9 VHT80`), Airtime (`14,280 us / 38.4%`), channels, and `0xDD` hex dumps so live telemetry never jitters.
* **No Italic Headings:** Emphasis uses font weight and `accent_primary` only.

---

## Layout & Progressive Disclosure (4 Fixed Zones + 1 Contextual Drawer)

### Level 0 — Always-Visible Workspace (4 Zones)
1. **Top Command Bar (`36px` height, single row):**
   * Left group: `Open (Ctrl+O)` | `Sample` | Adapter selector | Channel Plan (`Hopper` / `CH 1..149`) | `Live Capture / Stop (Space)` | FCS validation filter (`Valid` / `All` / `Bad`).
   * Middle/Right group: Filter DSL input (`Ctrl+F`) with inline `[?]` DSL reference + 4 primary workspace tabs (`[1] Airtime Treemap`, `[2] BSSIDs & Channels`, `[3] 0xDD Vendor-IE`, `[4] Raw Frames`).
2. **Timeline & `PacketTimeBucket` Scrubber (`56px` height, shown when trace data is loaded):**
   * Displays stacked `1-second` traffic buckets (`Data`, `Mgmt`, `Ctrl`, `Retry`).
   * Dragging/clicking a range `[t_start, t_end]` updates Treemap, Tables, and Observations in `< 1 ms` without re-parsing packets.
3. **Center Workspace:**
   * Top **5-Metric KPI Strip (`34px`)** on Treemap view: `Busiest Channel`, `Mgmt / Beacon Overhead`, `Retry Rate`, `Physical Radios / BSSID`, `RF Health Alerts`.
   * Single active view below (`Treemap` / `BSSIDs & Channels` / `0xDD Vendor-IE` / `Raw Frames`).
4. **Bottom Status Footer (`26px` height):**
   * Source label | Frame count | Filtered Bad FCS count | Active filter summary | Export `.pcapng`.

### Level 1 — Contextual Right Inspector Drawer (`360px` width)
* **Hidden by default (`0px`)** when nothing is selected; opens on click (`Esc` or `×` closes it).
* **3 Sub-Tabs:**
  1. **`Overview & Health`:** Triggered RF `Observation` cards (**What / Why / Action**), co-located 10-nibble Physical AP sibling VAPs, security/AKM suite, and amendment flags (`11k/11r/11v/11w`).
  2. **`Airtime & PHY`:** Microsecond breakdown (`Data`, `Mgmt`, `Ctrl`, `Retry`), packet/retry counts, average RSSI.
  3. **`IE & 0xDD Hex`:** Full parsed IE list (`0x00..=0xFF` + `0xFF Ext`) and synchronized `0xDD` hex dump highlighting `[MUTATING]` vs `[STATIC]` vs `ZeroPadding` byte offsets.

---

## Elevation, Shapes & State Matrix

* **Zero Drop-Shadows / Blur:** Depth is expressed solely via background luminance steps (`#0B0D10 -> #111419 -> #171B22`) and `1px` borders.
* **Sharp Geometry:** Panels, tables, and treemap cells use `0px` corners; buttons, inputs, and badges use `2px` max radius (`rounded.xs`) with fixed `1px` borders (zero layout shift across states).
* **5 Product States:**
  1. **Empty State:** Shows detected wireless interfaces, monitor readiness, and direct actions (`Load Sample Trace`, `Open .pcap/.pcapng`, `Start Live Monitor Capture` disabled with reason if unsupported).
  2. **Loading State:** Determinate byte/packet progress bar (`MB read / total MB`, `%`, frame count).
  3. **Partial State:** Bad FCS or truncated IEs are flagged inline (`PARTIAL / BAD FCS`) without discarding valid telemetry.
  4. **Error State (3-Part Actionable Banner):** What happened + Why it happened + What to do next + direct recovery CTAs (`Open .pcap/.pcapng`, `Load Sample`, `Dismiss`) without wiping prior loaded data.
  5. **Success State:** Immediate silent UI reflection; unobtrusive footer notice for file exports.
* **8 Interactive Control States (`ui/widgets.rs`):** Default, Hover, Focus, Active, Disabled (with explicit tooltip reason), Loading, Error, Success.

---

## Do's and Don'ts
* **DO:** Use tabular monospace (`tnum`) for all telemetry numbers, MACs, OUI vendors, dBm, and microsecond durations.
* **DO:** Bind keyboard shortcuts (`Ctrl+O`, `Ctrl+F`, `Space`, `Esc`, `1/2/3/4`, `Up/Down`, `Backspace`).
* **DO:** Expose at most 8 core columns by default and defer raw hex/math details to the Inspector Drawer.
* **DON'T:** Clutter the viewport with multiple simultaneous charts, raw hex dumps, and 30 columns at once.
* **DON'T:** Leave disabled controls unexplained or render pure `#000000`/`#FFFFFF`, drop shadows, or decorative emojis.

---

## Core vs Secondary Scope & Non-Goals
* **Core Focus:** Accurate IEEE 802.11 PHY airtime measurement, dwell-normalized "What-If" simulation with confidence intervals and Before/After validation, Unexplained Occupancy (`QBSS Load` minus computed airtime), measurement confidence indicators, and `0xDD` Vendor-IE mutation/entropy forensics.
* **Secondary Views:** WIDS observations, WPA2/WPA3 decryption (`Raw Frames`), and Station Forensics remain supporting tools rather than primary differentiators.
* **Non-Goals (Scope Freeze):** No new WIDS rules, no BLE/Zigbee/SDR decoders, no expanded WPA3/upper-layer protocol dissectors, no cellular analysis, and no RF floorplan heatmaps.
