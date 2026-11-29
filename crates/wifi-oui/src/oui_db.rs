// SPDX-License-Identifier: GPL-3.0-or-later
use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

const EMBEDDED_OUI_TSV: &str = include_str!("../../../assets/oui_core.tsv");
const EMBEDDED_OUI_BIN: &[u8] = include_bytes!("../../../assets/oui_compact.bin");

/// Single IEEE Organizationally Unique Identifier (3-byte OUI) record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OuiEntry<'a> {
    pub oui: [u8; 3],
    pub short_name: &'a str,
    pub full_name: &'a str,
}

/// Parsed IEEE OUI/MA-L (24-bit), MA-M (28-bit), or MA-S (36-bit) prefix.
///
/// Unused lower bits in `Mam([u8; 4])` and `Mas([u8; 5])` are normalized to `0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OuiPrefix {
    Mal([u8; 3]),
    Mam([u8; 4]),
    Mas([u8; 5]),
}

/// Sorted, zero-network offline IEEE OUI lookup table (MA-L, MA-M, MA-S + curated overrides).
///
/// Backed by shared `Arc` slices so cloning into analyzers and snapshots is O(1).
#[derive(Debug, Clone)]
pub struct OuiDatabase {
    entries: Arc<[([u8; 3], u16)]>,
    mam_entries: Arc<[([u8; 4], u16)]>,
    mas_entries: Arc<[([u8; 5], u16)]>,
    vendors: Arc<[(String, String)]>,
}

fn parse_vendor_table(
    raw: &[u8],
    offsets_start: usize,
    vendor_count: usize,
    blob_start: usize,
) -> Option<Vec<(String, String)>> {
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
    Some(vendors)
}

fn parse_prefix_table<const N: usize>(
    raw: &[u8],
    start: usize,
    count: usize,
    vendor_len: usize,
    mask_last_low_nibble: bool,
) -> Option<Vec<([u8; N], u16)>> {
    let record_bytes = N + 2;
    let total_bytes = count.checked_mul(record_bytes)?;
    let end = start.checked_add(total_bytes)?;
    if end > raw.len() {
        return None;
    }
    let mut table: Vec<([u8; N], u16)> = Vec::with_capacity(count);
    for i in 0..count {
        let pos = start + i * record_bytes;
        let mut prefix = [0u8; N];
        prefix.copy_from_slice(&raw[pos..pos + N]);
        if mask_last_low_nibble && N > 0 {
            prefix[N - 1] &= 0xF0;
        }
        let vid = u16::from_le_bytes([raw[pos + N], raw[pos + N + 1]]);
        if usize::from(vid) >= vendor_len {
            return None;
        }
        table.push((prefix, vid));
    }
    table.sort_by_key(|&(k, _)| k);
    table.dedup_by_key(|e| e.0);
    Some(table)
}

fn resolve_override_ids<K: Ord>(
    overrides: BTreeMap<K, (String, String)>,
    next_vendors: &mut Vec<(String, String)>,
    vendor_ids: &mut BTreeMap<(String, String), u16>,
) -> Vec<(K, u16)> {
    let mut resolved = Vec::with_capacity(overrides.len());
    for (prefix, pair) in overrides {
        let vid = if let Some(&existing) = vendor_ids.get(&pair) {
            existing
        } else {
            let Ok(new_id) = u16::try_from(next_vendors.len()) else {
                continue;
            };
            vendor_ids.insert(pair.clone(), new_id);
            next_vendors.push(pair);
            new_id
        };
        resolved.push((prefix, vid));
    }
    resolved
}

fn merge_sorted_entries<const N: usize>(
    existing: &Arc<[([u8; N], u16)]>,
    overrides: &[([u8; N], u16)],
) -> Arc<[([u8; N], u16)]> {
    if overrides.is_empty() {
        return Arc::clone(existing);
    }
    let mut merged = Vec::with_capacity(existing.len() + overrides.len());
    let (mut i, mut j) = (0usize, 0usize);
    while i < existing.len() && j < overrides.len() {
        match existing[i].0.cmp(&overrides[j].0) {
            std::cmp::Ordering::Less => {
                merged.push(existing[i]);
                i += 1;
            }
            std::cmp::Ordering::Equal => {
                merged.push(overrides[j]);
                i += 1;
                j += 1;
            }
            std::cmp::Ordering::Greater => {
                merged.push(overrides[j]);
                j += 1;
            }
        }
    }
    merged.extend_from_slice(&existing[i..]);
    merged.extend_from_slice(&overrides[j..]);
    Arc::from(merged)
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

    /// Parses the compact `ROUI` v1 (MA-L) or v2 (MA-L + MA-M + MA-S) binary OUI index.
    pub fn from_compact_bin(raw: &[u8]) -> Option<Self> {
        if raw.len() < 16 || &raw[0..4] != b"ROUI" {
            return None;
        }
        let version = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        match version {
            1 => {
                let entry_count = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
                let vendor_count =
                    u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]) as usize;
                let entries_start = 16usize;
                let offsets_start = entries_start.checked_add(entry_count.checked_mul(5)?)?;
                let blob_start = offsets_start.checked_add(vendor_count.checked_mul(4)?)?;
                let vendors = parse_vendor_table(raw, offsets_start, vendor_count, blob_start)?;
                let entries =
                    parse_prefix_table::<3>(raw, entries_start, entry_count, vendors.len(), false)?;
                Some(Self {
                    entries: Arc::from(entries),
                    mam_entries: Arc::from([]),
                    mas_entries: Arc::from([]),
                    vendors: Arc::from(vendors),
                })
            }
            2 => {
                if raw.len() < 24 {
                    return None;
                }
                let mal_count = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
                let mam_count = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]) as usize;
                let mas_count = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]) as usize;
                let vendor_count =
                    u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]) as usize;

                let mal_start = 24usize;
                let mam_start = mal_start.checked_add(mal_count.checked_mul(5)?)?;
                let mas_start = mam_start.checked_add(mam_count.checked_mul(6)?)?;
                let offsets_start = mas_start.checked_add(mas_count.checked_mul(7)?)?;
                let blob_start = offsets_start.checked_add(vendor_count.checked_mul(4)?)?;

                let vendors = parse_vendor_table(raw, offsets_start, vendor_count, blob_start)?;
                let entries =
                    parse_prefix_table::<3>(raw, mal_start, mal_count, vendors.len(), false)?;
                let mam_entries =
                    parse_prefix_table::<4>(raw, mam_start, mam_count, vendors.len(), true)?;
                let mas_entries =
                    parse_prefix_table::<5>(raw, mas_start, mas_count, vendors.len(), true)?;
                Some(Self {
                    entries: Arc::from(entries),
                    mam_entries: Arc::from(mam_entries),
                    mas_entries: Arc::from(mas_entries),
                    vendors: Arc::from(vendors),
                })
            }
            _ => None,
        }
    }

    /// Parses a tab-separated (`PREFIX\tSHORT\tFULL`) registry string and sorts entries
    /// for deterministic longest-prefix binary search across MA-L, MA-M, and MA-S tables.
    pub fn from_tsv(raw: &str) -> Self {
        let mut db = Self {
            entries: Arc::from([]),
            mam_entries: Arc::from([]),
            mas_entries: Arc::from([]),
            vendors: Arc::from([]),
        };
        db.merge_tsv(raw);
        db
    }

    /// Merges override entries from a tab-separated (`PREFIX\tSHORT[\tFULL]`) string,
    /// replacing any existing entries sharing the same 24-, 28-, or 36-bit IEEE prefix.
    pub fn merge_tsv(&mut self, raw: &str) {
        let mut mal_overrides: BTreeMap<[u8; 3], (String, String)> = BTreeMap::new();
        let mut mam_overrides: BTreeMap<[u8; 4], (String, String)> = BTreeMap::new();
        let mut mas_overrides: BTreeMap<[u8; 5], (String, String)> = BTreeMap::new();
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
            let pair = (short_name.trim().to_owned(), full_name.trim().to_owned());
            match parse_oui_prefix_hex(hex) {
                Some(OuiPrefix::Mal(p)) => {
                    mal_overrides.insert(p, pair);
                }
                Some(OuiPrefix::Mam(p)) => {
                    mam_overrides.insert(p, pair);
                }
                Some(OuiPrefix::Mas(p)) => {
                    mas_overrides.insert(p, pair);
                }
                None => {}
            }
        }
        if mal_overrides.is_empty() && mam_overrides.is_empty() && mas_overrides.is_empty() {
            return;
        }

        let mut next_vendors: Vec<(String, String)> = self.vendors.to_vec();
        let mut vendor_ids: BTreeMap<(String, String), u16> = next_vendors
            .iter()
            .enumerate()
            .filter_map(|(idx, pair)| u16::try_from(idx).ok().map(|id| (pair.clone(), id)))
            .collect();

        let resolved_mal = resolve_override_ids(mal_overrides, &mut next_vendors, &mut vendor_ids);
        let resolved_mam = resolve_override_ids(mam_overrides, &mut next_vendors, &mut vendor_ids);
        let resolved_mas = resolve_override_ids(mas_overrides, &mut next_vendors, &mut vendor_ids);

        self.entries = merge_sorted_entries(&self.entries, &resolved_mal);
        self.mam_entries = merge_sorted_entries(&self.mam_entries, &resolved_mam);
        self.mas_entries = merge_sorted_entries(&self.mas_entries, &resolved_mas);
        self.vendors = Arc::from(next_vendors);
    }

    /// Returns the total number of indexed OUI prefixes (MA-L + MA-M + MA-S).
    pub fn len(&self) -> usize {
        self.entries.len() + self.mam_entries.len() + self.mas_entries.len()
    }

    /// Returns true if all OUI prefix tables are empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.mam_entries.is_empty() && self.mas_entries.is_empty()
    }

    fn lookup_prefix<const N: usize>(
        &self,
        table: &[([u8; N], u16)],
        key: [u8; N],
        oui: [u8; 3],
    ) -> Option<OuiEntry<'_>> {
        let idx = table.binary_search_by_key(&key, |&(k, _)| k).ok()?;
        let (_, vid) = table[idx];
        let (short_name, full_name) = self.vendors.get(usize::from(vid))?;
        Some(OuiEntry {
            oui,
            short_name: short_name.as_str(),
            full_name: full_name.as_str(),
        })
    }

    /// Looks up a 3-byte OUI (MA-L) prefix in O(log N) time.
    pub fn lookup(&self, oui: [u8; 3]) -> Option<OuiEntry<'_>> {
        self.lookup_prefix(&self.entries, oui, oui)
    }

    /// Looks up the vendor for a full 6-byte IEEE 802 MAC address using longest-prefix match
    /// (36-bit MA-S -> 28-bit MA-M -> 24-bit MA-L).
    ///
    /// Clearing the locally-administered bit is intentionally avoided so randomized
    /// client MACs remain distinguishable from vendor OUIs.
    pub fn lookup_mac(&self, mac: [u8; 6]) -> Option<OuiEntry<'_>> {
        let oui = [mac[0], mac[1], mac[2]];
        if !self.mas_entries.is_empty()
            && let Some(entry) = self.lookup_prefix(
                &self.mas_entries,
                [mac[0], mac[1], mac[2], mac[3], mac[4] & 0xF0],
                oui,
            )
        {
            return Some(entry);
        }
        if !self.mam_entries.is_empty()
            && let Some(entry) = self.lookup_prefix(
                &self.mam_entries,
                [mac[0], mac[1], mac[2], mac[3] & 0xF0],
                oui,
            )
        {
            return Some(entry);
        }
        self.lookup(oui)
    }

    /// Formats a 6-byte MAC address using the vendor short name when known
    /// (e.g. `MediaTek_b6:a5:40`), or uppercase colon hex (`90:DE:80:B6:A5:40`).
    #[cfg(test)]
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

/// Parses a 24-bit MA-L (`"00:50:F2"`, `"0050F2/24"`), 28-bit MA-M (`"00:50:C2:1"`, `"00:50:C2:10/28"`),
/// or 36-bit MA-S (`"70:B3:D5:12:A"`, `"70:B3:D5:12:A0/36"`) IEEE assignment prefix.
pub fn parse_oui_prefix_hex(s: &str) -> Option<OuiPrefix> {
    let trimmed = s.trim();
    let (hex_part, bits_opt) = match trimmed.split_once('/') {
        Some((h, bits)) => (h, Some(bits.trim())),
        None => (trimmed, None),
    };
    if hex_part
        .chars()
        .any(|c| !c.is_ascii_hexdigit() && !matches!(c, ':' | '-' | '.' | ' ' | '\t'))
    {
        return None;
    }
    let cleaned: String = hex_part.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    let parse_byte = |pos: usize| u8::from_str_radix(&cleaned[pos..pos + 2], 16).ok();
    let parse_hi_nibble = |pos: usize| {
        u8::from_str_radix(&cleaned[pos..pos + 1], 16)
            .ok()
            .map(|n| n << 4)
    };

    match (cleaned.len(), bits_opt) {
        (6, None | Some("24")) | (12, Some("24")) => Some(OuiPrefix::Mal([
            parse_byte(0)?,
            parse_byte(2)?,
            parse_byte(4)?,
        ])),
        (7, None | Some("28")) => Some(OuiPrefix::Mam([
            parse_byte(0)?,
            parse_byte(2)?,
            parse_byte(4)?,
            parse_hi_nibble(6)?,
        ])),
        (8 | 12, Some("28")) => Some(OuiPrefix::Mam([
            parse_byte(0)?,
            parse_byte(2)?,
            parse_byte(4)?,
            parse_byte(6)? & 0xF0,
        ])),
        (9, None | Some("36")) => Some(OuiPrefix::Mas([
            parse_byte(0)?,
            parse_byte(2)?,
            parse_byte(4)?,
            parse_byte(6)?,
            parse_hi_nibble(8)?,
        ])),
        (10 | 12, Some("36")) => Some(OuiPrefix::Mas([
            parse_byte(0)?,
            parse_byte(2)?,
            parse_byte(4)?,
            parse_byte(6)?,
            parse_byte(8)? & 0xF0,
        ])),
        _ => None,
    }
}

/// Parses an OUI string such as `"00:50:F2"`, `"00-50-f2"`, or `"0050f2"`.
pub fn parse_oui_hex(s: &str) -> Option<[u8; 3]> {
    if s.contains('/') {
        return None;
    }
    match parse_oui_prefix_hex(s) {
        Some(OuiPrefix::Mal(oui)) => Some(oui),
        _ => None,
    }
}
