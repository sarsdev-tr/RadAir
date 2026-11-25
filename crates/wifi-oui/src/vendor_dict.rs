// SPDX-License-Identifier: GPL-3.0-or-later
use std::sync::OnceLock;

use serde::Deserialize;

use crate::oui_db::parse_oui_hex;

const EMBEDDED_VENDOR_IES_TOML: &str = include_str!("../../../assets/vendor_ies.toml");

/// Single bitmask, scalar, or TLV field specification inside a `0xDD` payload.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct VendorFieldSpec {
    pub name: String,
    pub offset: usize,
    pub bitmask: Option<u8>,
    pub kind: String,
    pub description: String,
}

/// Known signature for a Vendor-Specific (`0xDD`) Information Element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VendorIeSignature {
    pub oui: String,
    pub oui_bytes: [u8; 3],
    pub vendor_type: Option<u8>,
    pub vendor: String,
    pub name: String,
    pub category: String,
    pub summary: String,
    pub fields: Vec<VendorFieldSpec>,
}

#[derive(Debug, Deserialize)]
struct RawVendorIeFile {
    signatures: Vec<RawVendorIeSignature>,
}

#[derive(Debug, Deserialize)]
struct RawVendorIeSignature {
    oui: String,
    vendor_type: Option<u8>,
    vendor: String,
    name: String,
    category: String,
    summary: String,
    #[serde(default)]
    fields: Vec<VendorFieldSpec>,
}

/// Offline dictionary of known `0xDD` Vendor-Specific IE signatures.
#[derive(Debug, Clone)]
pub struct VendorIeDictionary {
    signatures: Vec<VendorIeSignature>,
}

impl VendorIeDictionary {
    /// Returns a singleton reference to the compile-time embedded dictionary.
    pub fn embedded() -> &'static VendorIeDictionary {
        static DICT: OnceLock<VendorIeDictionary> = OnceLock::new();
        DICT.get_or_init(|| {
            Self::from_toml(EMBEDDED_VENDOR_IES_TOML)
                .expect("embedded assets/vendor_ies.toml must parse cleanly")
        })
    }

    /// Parses a TOML dictionary string into indexed signatures.
    pub fn from_toml(raw: &str) -> Result<Self, toml::de::Error> {
        let parsed: RawVendorIeFile = toml::from_str(raw)?;
        let signatures = parsed
            .signatures
            .into_iter()
            .filter_map(|raw_sig| {
                let oui_bytes = parse_oui_hex(&raw_sig.oui)?;
                Some(VendorIeSignature {
                    oui: raw_sig.oui,
                    oui_bytes,
                    vendor_type: raw_sig.vendor_type,
                    vendor: raw_sig.vendor,
                    name: raw_sig.name,
                    category: raw_sig.category,
                    summary: raw_sig.summary,
                    fields: raw_sig.fields,
                })
            })
            .collect();
        Ok(Self { signatures })
    }

    /// Returns all known signatures loaded into the dictionary.
    pub fn signatures(&self) -> &[VendorIeSignature] {
        &self.signatures
    }

    /// Finds the best signature matching `(oui, vendor_type)`.
    ///
    /// Exact `(oui, Some(vendor_type))` matches take precedence over generic
    /// wildcard `(oui, None)` entries.
    pub fn lookup(&self, oui: [u8; 3], vendor_type: u8) -> Option<&VendorIeSignature> {
        self.lookup_opt(oui, Some(vendor_type))
    }

    /// Finds the best signature matching `(oui, vendor_type)`, supporting OUI-only elements (`None`).
    pub fn lookup_opt(&self, oui: [u8; 3], vendor_type: Option<u8>) -> Option<&VendorIeSignature> {
        if let Some(vt) = vendor_type
            && let Some(exact) = self
                .signatures
                .iter()
                .find(|sig| sig.oui_bytes == oui && sig.vendor_type == Some(vt))
        {
            return Some(exact);
        }
        self.signatures
            .iter()
            .find(|sig| sig.oui_bytes == oui && sig.vendor_type.is_none())
    }
}
