// SPDX-License-Identifier: GPL-3.0-or-later
use std::sync::OnceLock;

const EMBEDDED_OUI_TSV: &str = include_str!("../../../assets/oui_core.tsv");
const EMBEDDED_OUI_BIN: &[u8] = include_bytes!("../../../assets/oui_compact.bin");

/// Single IEEE Organizationally Unique Identifier (3-byte OUI) record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OuiEntry {
    pub oui: [u8; 3],
    pub short_name: String,
    pub full_name: String,
}

/// Sorted, zero-network offline IEEE OUI lookup table (32,500+ MA-L entries + curated overrides).
#[derive(Debug, Clone)]
pub struct OuiDatabase {
    entries: Vec<OuiEntry>,
}

impl OuiDatabase {
    /// Returns a singleton reference to the compile-time embedded IEEE OUI registry.
    pub fn embedded() -> &'static OuiDatabase {
        static DB: OnceLock<OuiDatabase> = OnceLock::new();
        DB.get_or_init(|| {
            let mut db = Self::from_compact_bin(EMBEDDED_OUI_BIN)
                .unwrap_or_else(|| Self::from_tsv(EMBEDDED_OUI_TSV));
            db.merge_tsv(EMBEDDED_OUI_TSV);
            db
        })
    }

    /// Parses the compact `ROUI` v1 binary OUI index built from the IEEE MA-L registry.
    pub fn from_compact_bin(raw: &[u8]) -> Option<Self> {
        if raw.len() < 16 || &raw[0..4] != b"ROUI" {
            return None;
        }
        let version = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        if version != 1 {
            return None;
        }
        let entry_count = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
        let vendor_count = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]) as usize;

        let entries_start = 16usize;
        let entries_bytes = entry_count.checked_mul(5)?;
        let offsets_start = entries_start.checked_add(entries_bytes)?;
        let offsets_bytes = vendor_count.checked_mul(4)?;
        let blob_start = offsets_start.checked_add(offsets_bytes)?;
        if blob_start > raw.len() {
            return None;
        }

        let blob = &raw[blob_start..];
        let mut vendors: Vec<(String, String)> = Vec::with_capacity(vendor_count);
        for i in 0..vendor_count {
            let off_pos = offsets_start + i * 4;
            let off = u32::from_le_bytes([
                raw[off_pos],
                raw[off_pos + 1],
                raw[off_pos + 2],
                raw[off_pos + 3],
            ]) as usize;
            let short_len = *blob.get(off)? as usize;
            let s_start = off + 1;
            let s_end = s_start.checked_add(short_len)?;
            let short = std::str::from_utf8(blob.get(s_start..s_end)?).ok()?;

            let full_len = *blob.get(s_end)? as usize;
            let f_start = s_end + 1;
            let f_end = f_start.checked_add(full_len)?;
            let full = std::str::from_utf8(blob.get(f_start..f_end)?).ok()?;
            vendors.push((short.to_owned(), full.to_owned()));
        }

        let mut entries = Vec::with_capacity(entry_count);
        for i in 0..entry_count {
            let pos = entries_start + i * 5;
            let oui = [raw[pos], raw[pos + 1], raw[pos + 2]];
            let vid = u16::from_le_bytes([raw[pos + 3], raw[pos + 4]]) as usize;
            let (short, full) = vendors.get(vid)?;
            entries.push(OuiEntry {
                oui,
                short_name: short.clone(),
                full_name: full.clone(),
            });
        }

        entries.sort_by_key(|e| e.oui);
        entries.dedup_by_key(|e| e.oui);
        Some(Self { entries })
    }

    /// Parses a tab-separated (`OUI\tSHORT\tFULL`) registry string and sorts entries
    /// by `[u8; 3]` for deterministic binary search.
    pub fn from_tsv(raw: &str) -> Self {
        let mut db = Self {
            entries: Vec::new(),
        };
        db.merge_tsv(raw);
        db
    }

    /// Merges override entries from a tab-separated (`OUI\tSHORT[\tFULL]`) string,
    /// replacing any existing entries sharing the same 3-byte OUI prefix.
    pub fn merge_tsv(&mut self, raw: &str) {
        let mut overrides = Vec::new();
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let mut parts = trimmed.split('\t');
            let Some(hex) = parts.next() else { continue };
            let Some(short_name) = parts.next() else {
                continue;
            };
            let full_name = parts.next().unwrap_or(short_name);
            if let Some(oui) = parse_oui_hex(hex) {
                overrides.push(OuiEntry {
                    oui,
                    short_name: short_name.trim().to_owned(),
                    full_name: full_name.trim().to_owned(),
                });
            }
        }
        if overrides.is_empty() {
            return;
        }
        for entry in overrides {
            match self.entries.binary_search_by_key(&entry.oui, |e| e.oui) {
                Ok(idx) => self.entries[idx] = entry,
                Err(idx) => self.entries.insert(idx, entry),
            }
        }
    }

    /// Returns the total number of indexed OUIs.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns true if the OUI table is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Looks up a 3-byte OUI prefix in O(log N) time.
    pub fn lookup(&self, oui: [u8; 3]) -> Option<&OuiEntry> {
        let idx = self.entries.binary_search_by_key(&oui, |e| e.oui).ok()?;
        self.entries.get(idx)
    }

    /// Looks up the OUI for a full 6-byte IEEE 802 MAC address.
    ///
    /// Clearing the locally-administered bit is intentionally avoided so randomized
    /// client MACs remain distinguishable from vendor OUIs.
    pub fn lookup_mac(&self, mac: [u8; 6]) -> Option<&OuiEntry> {
        self.lookup([mac[0], mac[1], mac[2]])
    }

    /// Formats a 6-byte MAC address using the vendor short name when known
    /// (e.g. `MediaTek_b6:a5:40`), or uppercase colon hex (`90:DE:80:B6:A5:40`).
    pub fn format_mac_vendor(&self, mac: [u8; 6]) -> String {
        if let Some(entry) = self.lookup_mac(mac) {
            format!(
                "{}_{:02x}:{:02x}:{:02x}",
                entry.short_name, mac[3], mac[4], mac[5]
            )
        } else if (mac[0] & 0x02) != 0 {
            format!(
                "LAA_{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
                mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
            )
        } else {
            format!(
                "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
                mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
            )
        }
    }
}

/// Parses an OUI string such as `"00:50:F2"`, `"00-50-f2"`, or `"0050f2"`.
pub fn parse_oui_hex(s: &str) -> Option<[u8; 3]> {
    if s.chars()
        .any(|c| !c.is_ascii_hexdigit() && !matches!(c, ':' | '-' | '.' | ' ' | '\t'))
    {
        return None;
    }
    let cleaned: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if cleaned.len() != 6 {
        return None;
    }
    let b0 = u8::from_str_radix(&cleaned[0..2], 16).ok()?;
    let b1 = u8::from_str_radix(&cleaned[2..4], 16).ok()?;
    let b2 = u8::from_str_radix(&cleaned[4..6], 16).ok()?;
    Some([b0, b1, b2])
}
