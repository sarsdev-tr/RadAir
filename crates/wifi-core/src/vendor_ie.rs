// SPDX-License-Identifier: GPL-3.0-or-later
//! Vendor-Specific (`0xDD`) Information Element decoder and unknown-byte forensic detective.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use wifi_oui::{OuiDatabase, VendorIeDictionary};

use crate::model::MacAddr;

/// Role inferred for each byte offset across multiple observations of a `0xDD` payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ByteRole {
    Static,
    Mutating,
    ZeroPadding,
}

/// Decoded structured attribute extracted from a known or heuristic `0xDD` element.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedVendorField {
    pub name: String,
    pub value: String,
    pub description: String,
}

/// Complete analysis of a single `0xDD` Information Element occurrence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecodedVendorIe {
    pub oui: [u8; 3],
    pub oui_hex: String,
    pub vendor_name: String,
    pub vendor_type: Option<u8>,
    pub signature_name: Option<String>,
    pub category: String,
    pub summary: String,
    /// Raw bytes AFTER the 3-byte OUI (so `raw_after_oui[0]` == `vendor_type`).
    pub raw_after_oui: Vec<u8>,
    /// Payload bytes AFTER `(OUI, vendor_type)`.
    pub body: Vec<u8>,
    pub fields: Vec<DecodedVendorField>,
    pub ascii_strings: Vec<String>,
    pub entropy_bits: f32,
    pub tlv_candidates: Vec<String>,
}

/// Key uniquely identifying a `(BSSID, OUI, vendor_type)` stream for mutation tracking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct VendorIeKey {
    pub bssid: MacAddr,
    pub oui: [u8; 3],
    pub vendor_type: Option<u8>,
}

impl VendorIeKey {
    pub fn vendor_type_label(self) -> String {
        match self.vendor_type {
            Some(vt) => format!("0x{vt:02X}"),
            None => "—".to_owned(),
        }
    }
}

/// Aggregated forensic record for a `(BSSID, OUI, vendor_type)` element over capture time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VendorIeTimelineRecord {
    pub key: VendorIeKey,
    pub vendor_name: String,
    pub signature_name: Option<String>,
    pub category: String,
    pub seen_count: u64,
    pub last_seen_seq: u64,
    pub min_len: usize,
    pub max_len: usize,
    pub baseline_body: Vec<u8>,
    pub latest_body: Vec<u8>,
    pub byte_roles: Vec<ByteRole>,
    pub fields: Vec<DecodedVendorField>,
    pub ascii_strings: Vec<String>,
    pub entropy_bits: f32,
    pub tlv_candidates: Vec<String>,
}

impl VendorIeTimelineRecord {
    pub fn has_mutating_bytes(&self) -> bool {
        self.byte_roles.contains(&ByteRole::Mutating)
    }

    pub fn mutating_offsets(&self) -> Vec<usize> {
        self.byte_roles
            .iter()
            .enumerate()
            .filter_map(|(i, role)| (*role == ByteRole::Mutating).then_some(i))
            .collect()
    }
}

/// Maximum unique `(BSSID, OUI, vendor_type)` streams tracked to bound memory in dense RF captures.
pub const MAX_VENDOR_IE_KEYS: usize = 4_096;

/// Maximum per-IE payload bytes retained per tracked `0xDD` stream.
pub const MAX_VENDOR_IE_BODY_BYTES: usize = 512;

/// Tracks every observed `(BSSID, OUI, vendor_type)` payload and computes byte mutation masks.
#[derive(Debug, Default, Clone)]
pub struct VendorIeMutationTracker {
    records: BTreeMap<VendorIeKey, VendorIeTimelineRecord>,
    seq_index: BTreeSet<(u64, VendorIeKey)>,
    seq: u64,
}

impl VendorIeMutationTracker {
    pub fn new() -> Self {
        Self {
            records: BTreeMap::new(),
            seq_index: BTreeSet::new(),
            seq: 0,
        }
    }

    pub fn clear(&mut self) {
        self.records.clear();
        self.seq_index.clear();
        self.seq = 0;
    }

    pub fn observe(&mut self, bssid: MacAddr, ie: &DecodedVendorIe) {
        self.seq = self.seq.saturating_add(1);
        let key = VendorIeKey {
            bssid,
            oui: ie.oui,
            vendor_type: ie.vendor_type,
        };
        let bounded_body = &ie.body[..ie.body.len().min(MAX_VENDOR_IE_BODY_BYTES)];
        match self.records.get_mut(&key) {
            Some(rec) => {
                self.seq_index.remove(&(rec.last_seen_seq, key));
                self.seq_index.insert((self.seq, key));
                rec.seen_count += 1;
                rec.last_seen_seq = self.seq;
                rec.min_len = rec.min_len.min(bounded_body.len());
                rec.max_len = rec.max_len.max(bounded_body.len());
                if bounded_body.len() > rec.byte_roles.len() {
                    rec.byte_roles
                        .resize(bounded_body.len(), ByteRole::Mutating);
                } else if bounded_body.len() < rec.byte_roles.len() {
                    for role in &mut rec.byte_roles[bounded_body.len()..] {
                        *role = ByteRole::Mutating;
                    }
                }
                for (i, &b) in bounded_body.iter().enumerate() {
                    let baseline = rec.baseline_body.get(i).copied();
                    match baseline {
                        Some(base) if base != b => {
                            rec.byte_roles[i] = ByteRole::Mutating;
                        }
                        Some(0) => {
                            // Remains zero so far
                        }
                        Some(_) => {
                            if rec.byte_roles[i] == ByteRole::ZeroPadding {
                                rec.byte_roles[i] = ByteRole::Static;
                            }
                        }
                        None => {
                            rec.byte_roles[i] = ByteRole::Mutating;
                        }
                    }
                }
                rec.latest_body.clear();
                rec.latest_body.extend_from_slice(bounded_body);
                if !ie.fields.is_empty() {
                    rec.fields.clone_from(&ie.fields);
                }
                rec.ascii_strings.clone_from(&ie.ascii_strings);
                rec.entropy_bits = ie.entropy_bits;
                rec.tlv_candidates.clone_from(&ie.tlv_candidates);
            }
            None => {
                if self.records.len() >= MAX_VENDOR_IE_KEYS
                    && let Some((_, lru_key)) = self.seq_index.pop_first()
                {
                    self.records.remove(&lru_key);
                }
                self.seq_index.insert((self.seq, key));
                let byte_roles = bounded_body
                    .iter()
                    .map(|&b| {
                        if b == 0 {
                            ByteRole::ZeroPadding
                        } else {
                            ByteRole::Static
                        }
                    })
                    .collect();
                self.records.insert(
                    key,
                    VendorIeTimelineRecord {
                        key,
                        vendor_name: ie.vendor_name.clone(),
                        signature_name: ie.signature_name.clone(),
                        category: ie.category.clone(),
                        seen_count: 1,
                        last_seen_seq: self.seq,
                        min_len: bounded_body.len(),
                        max_len: bounded_body.len(),
                        baseline_body: bounded_body.to_vec(),
                        latest_body: bounded_body.to_vec(),
                        byte_roles,
                        fields: ie.fields.clone(),
                        ascii_strings: ie.ascii_strings.clone(),
                        entropy_bits: ie.entropy_bits,
                        tlv_candidates: ie.tlv_candidates.clone(),
                    },
                );
            }
        }
    }

    pub fn records(&self) -> impl Iterator<Item = &VendorIeTimelineRecord> {
        self.records.values()
    }

    pub fn get(&self, key: &VendorIeKey) -> Option<&VendorIeTimelineRecord> {
        self.records.get(key)
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}

/// Decodes a `0xDD` IE payload (the bytes after tag_id `0xDD` and length byte).
pub fn decode_vendor_ie(ie_payload: &[u8]) -> DecodedVendorIe {
    if ie_payload.len() < 3 {
        return DecodedVendorIe {
            oui: [0, 0, 0],
            oui_hex: String::from("00:00:00"),
            vendor_name: String::from("Truncated Vendor IE"),
            vendor_type: None,
            signature_name: None,
            category: String::from("Malformed"),
            summary: format!("Truncated 0xDD payload ({} bytes < 3)", ie_payload.len()),
            raw_after_oui: Vec::new(),
            body: Vec::new(),
            fields: Vec::new(),
            ascii_strings: Vec::new(),
            entropy_bits: 0.0,
            tlv_candidates: Vec::new(),
        };
    }

    let oui = [ie_payload[0], ie_payload[1], ie_payload[2]];
    let oui_hex = format!("{:02X}:{:02X}:{:02X}", oui[0], oui[1], oui[2]);
    let raw_after_oui = ie_payload[3..].to_vec();
    let vendor_type = raw_after_oui.first().copied();
    let body = if raw_after_oui.len() > 1 {
        raw_after_oui[1..].to_vec()
    } else {
        Vec::new()
    };

    let oui_db = OuiDatabase::embedded();
    let dict = VendorIeDictionary::embedded();

    let sig = dict.lookup_opt(oui, vendor_type);
    let vendor_name = sig
        .map(|s| s.vendor.clone())
        .or_else(|| oui_db.lookup(oui).map(|e| e.short_name.to_owned()))
        .unwrap_or_else(|| format!("Unknown ({oui_hex})"));

    let mut fields = Vec::new();
    if let Some(s) = sig {
        for spec in &s.fields {
            let val_opt: Option<String> = match spec.kind.as_str() {
                "bool_bit" => spec
                    .bitmask
                    .and_then(|mask| raw_after_oui.get(spec.offset).map(|&b| (b & mask) != 0))
                    .map(|set| if set { "Yes".into() } else { "No".into() }),
                "u8" => raw_after_oui
                    .get(spec.offset)
                    .map(|&v| format!("0x{v:02X} ({v})")),
                "u16le" => raw_after_oui
                    .get(spec.offset..spec.offset + 2)
                    .map(|sl| u16::from_le_bytes([sl[0], sl[1]]))
                    .map(|v| format!("{v} (0x{v:04X})")),
                "bytes4" => raw_after_oui
                    .get(spec.offset..spec.offset + 4)
                    .map(|sl| format!("{:02X}:{:02X}:{:02X}:{:02X}", sl[0], sl[1], sl[2], sl[3])),
                "bitmask" => raw_after_oui
                    .get(spec.offset)
                    .map(|&b| format!("0x{b:02X} (0b{b:08b})")),
                "mac6" => raw_after_oui.get(spec.offset..spec.offset + 6).map(|sl| {
                    format!(
                        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
                        sl[0], sl[1], sl[2], sl[3], sl[4], sl[5]
                    )
                }),
                "tlv8_le16" => raw_after_oui.get(spec.offset..).map(|sl| {
                    let tags = detect_tlv8_le16_chains(sl);
                    if tags.is_empty() {
                        format!("{}B TLV payload", sl.len())
                    } else {
                        tags.join(", ")
                    }
                }),
                _ => None,
            };
            if let Some(value) = val_opt {
                fields.push(DecodedVendorField {
                    name: spec.name.clone(),
                    value,
                    description: spec.description.clone(),
                });
            }
        }
    }

    // Protocol-specific rich decoders
    if oui == [0x00, 0x50, 0xF2] {
        match vendor_type {
            Some(0x02) => decode_ms_wmm(&raw_after_oui, &mut fields),
            Some(0x04) => decode_wps_tlvs(&body, &mut fields),
            _ => {}
        }
    }

    let ascii_strings = extract_ascii_runs(&body, 4);
    let entropy_bits = shannon_entropy(&body);
    let tlv_candidates = detect_tlv_chains(&body);

    let summary = if !fields.is_empty() {
        fields
            .iter()
            .take(3)
            .map(|f| format!("{}={}", f.name, f.value))
            .collect::<Vec<_>>()
            .join(", ")
    } else if !ascii_strings.is_empty() {
        format!("ASCII: {}", ascii_strings.join(", "))
    } else if let Some(s) = sig {
        s.summary.clone()
    } else {
        format!(
            "{} bytes payload, entropy {:.2} b/B",
            body.len(),
            entropy_bits
        )
    };

    DecodedVendorIe {
        oui,
        oui_hex,
        vendor_name,
        vendor_type,
        signature_name: sig.map(|s| s.name.clone()),
        category: sig
            .map(|s| s.category.clone())
            .unwrap_or_else(|| String::from("Proprietary / Unknown")),
        summary,
        raw_after_oui,
        body,
        fields,
        ascii_strings,
        entropy_bits,
        tlv_candidates,
    }
}

fn decode_ms_wmm(after_oui: &[u8], fields: &mut Vec<DecodedVendorField>) {
    if after_oui.len() >= 2 {
        let sub = match after_oui[1] {
            0x00 => "WMM Information",
            0x01 => "WMM Parameter",
            other => {
                fields.push(DecodedVendorField {
                    name: "WMM Subtype".into(),
                    value: format!("0x{other:02X}"),
                    description: "Microsoft WMM sub-type".into(),
                });
                return;
            }
        };
        fields.push(DecodedVendorField {
            name: "WMM Subtype".into(),
            value: sub.into(),
            description: "Information vs Parameter advertisement".into(),
        });
    }
}

fn decode_wps_tlvs(body: &[u8], fields: &mut Vec<DecodedVendorField>) {
    let mut i = 0usize;
    while i + 4 <= body.len() {
        let attr_type = u16::from_be_bytes([body[i], body[i + 1]]);
        let attr_len = u16::from_be_bytes([body[i + 2], body[i + 3]]) as usize;
        i += 4;
        if i + attr_len > body.len() {
            break;
        }
        let val = &body[i..i + attr_len];
        i += attr_len;

        let (label, formatted) = match attr_type {
            0x104A => (
                "WPS Version",
                val.first()
                    .map(|v| format!("0x{v:02X}"))
                    .unwrap_or_default(),
            ),
            0x1044 => (
                "WPS State",
                match val.first().copied() {
                    Some(1) => "Not Configured".into(),
                    Some(2) => "Configured".into(),
                    Some(x) => format!("0x{x:02X}"),
                    None => String::new(),
                },
            ),
            0x1021 => ("Manufacturer", String::from_utf8_lossy(val).into_owned()),
            0x1023 => ("Model Name", String::from_utf8_lossy(val).into_owned()),
            0x1024 => ("Model Number", String::from_utf8_lossy(val).into_owned()),
            0x1011 => ("Device Name", String::from_utf8_lossy(val).into_owned()),
            0x1042 => ("Serial Number", String::from_utf8_lossy(val).into_owned()),
            _ => continue,
        };
        fields.push(DecodedVendorField {
            name: label.into(),
            value: formatted,
            description: format!("WPS TLV 0x{attr_type:04X}"),
        });
    }
}

/// Extracts printable ASCII sequences of at least `min_len` bytes from arbitrary binary data.
pub fn extract_ascii_runs(data: &[u8], min_len: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = Vec::new();
    for &b in data {
        if b.is_ascii_graphic() || b == b' ' {
            cur.push(b);
        } else {
            if cur.len() >= min_len {
                let s = String::from_utf8_lossy(&cur).trim().to_owned();
                if s.len() >= min_len {
                    out.push(s);
                }
            }
            cur.clear();
        }
    }
    if cur.len() >= min_len {
        let s = String::from_utf8_lossy(&cur).trim().to_owned();
        if s.len() >= min_len {
            out.push(s);
        }
    }
    out
}

/// Computes Shannon entropy in bits per byte (`0.0` ..= `8.0`).
pub fn shannon_entropy(data: &[u8]) -> f32 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in data {
        counts[usize::from(b)] += 1;
    }
    let len = data.len() as f32;
    let mut entropy = 0.0f32;
    for &c in &counts {
        if c > 0 {
            let p = (c as f32) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Heuristically tests if `data` fits an exact `(tag: u8, len: u8, value...)` TLV chain.
pub fn detect_tlv_chains(data: &[u8]) -> Vec<String> {
    let mut results = Vec::new();
    let mut i = 0usize;
    let mut tags = Vec::new();
    while i + 2 <= data.len() {
        let tag = data[i];
        let len = usize::from(data[i + 1]);
        i += 2;
        if len == 0 || i + len > data.len() {
            tags.clear();
            break;
        }
        tags.push(format!("T=0x{tag:02X}(L={len})"));
        i += len;
    }
    if i == data.len() && tags.len() >= 2 {
        results.push(format!("8-bit TLV chain: {}", tags.join(" -> ")));
    }
    results
}

/// Parses IEEE/WFA P2P-style `(tag: u8, len: u16le, value...)` subelement chains.
pub fn detect_tlv8_le16_chains(data: &[u8]) -> Vec<String> {
    let mut results = Vec::new();
    let mut i = 0usize;
    let mut tags = Vec::new();
    while i + 3 <= data.len() {
        let tag = data[i];
        let len = usize::from(u16::from_le_bytes([data[i + 1], data[i + 2]]));
        i += 3;
        if i + len > data.len() {
            tags.clear();
            break;
        }
        tags.push(format!("Attr=0x{tag:02X}(L={len})"));
        i += len;
    }
    if i == data.len() && !tags.is_empty() {
        results.push(tags.join(", "));
    }
    results
}
