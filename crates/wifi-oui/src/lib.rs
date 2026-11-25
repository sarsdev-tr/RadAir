// SPDX-License-Identifier: GPL-3.0-or-later
//! Offline IEEE OUI registry and Vendor-Specific (`0xDD`) IE signature dictionary.

pub mod oui_db;
pub mod vendor_dict;

pub use oui_db::{OuiDatabase, OuiEntry, parse_oui_hex};
pub use toml;
pub use vendor_dict::{VendorFieldSpec, VendorIeDictionary, VendorIeSignature};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_oui_registry_loads_and_resolves_key_vendors() {
        let db = OuiDatabase::embedded();
        assert!(db.len() >= 100, "expected >= 100 OUIs, got {}", db.len());

        let ms = db.lookup([0x00, 0x50, 0xF2]).expect("Microsoft OUI");
        assert_eq!(ms.short_name, "Microsoft");

        let wfa = db.lookup([0x50, 0x6F, 0x9A]).expect("WFA OUI");
        assert_eq!(wfa.short_name, "Wi-Fi Alliance");

        let aruba = db.lookup([0x00, 0x0B, 0x86]).expect("Aruba OUI");
        assert_eq!(aruba.short_name, "Aruba");

        // User's MediaTek MT7612U USB Wi-Fi adapter MAC prefix
        let mtk = db.lookup([0x90, 0xDE, 0x80]).expect("MediaTek OUI");
        assert_eq!(mtk.short_name, "MediaTek");

        // Full IEEE MA-L compact binary registry scale & lookups
        assert!(
            db.len() >= 30_000,
            "expected >= 30,000 IEEE MA-L OUIs, got {}",
            db.len()
        );
        let dell = db.lookup([0x98, 0xE7, 0x43]).expect("Dell IEEE OUI");
        assert_eq!(dell.short_name, "Dell");
        let rockwell = db.lookup([0x08, 0x61, 0x95]).expect("Rockwell IEEE OUI");
        assert!(rockwell.full_name.contains("Rockwell"));

        // Runtime user TSV override takes precedence
        let mut custom = db.clone();
        custom.merge_tsv("98:E7:43\tCustomLab\tCustom Lab Override\n");
        assert_eq!(
            custom.lookup([0x98, 0xE7, 0x43]).unwrap().short_name,
            "CustomLab"
        );
    }

    #[test]
    fn formats_mac_with_vendor_and_laa_fallback() {
        let db = OuiDatabase::embedded();
        assert_eq!(
            db.format_mac_vendor([0x90, 0xDE, 0x80, 0xB6, 0xA5, 0x40]),
            "MediaTek_b6:a5:40"
        );
        // Locally administered random MAC (bit 1 of first byte set)
        assert_eq!(
            db.format_mac_vendor([0xDA, 0xA1, 0x19, 0x01, 0x02, 0x03]),
            "LAA_DA:A1:19:01:02:03"
        );
        // Unknown global MAC
        assert_eq!(
            db.format_mac_vendor([0x12 & !0x02, 0x34, 0x56, 0x78, 0x9A, 0xBC]),
            "10:34:56:78:9A:BC"
        );
    }

    #[test]
    fn embedded_vendor_ie_dictionary_resolves_exact_and_wildcard_signatures() {
        let dict = VendorIeDictionary::embedded();
        assert!(
            dict.signatures().len() >= 45,
            "expected >= 45 signatures, got {}",
            dict.signatures().len()
        );
        let unique_vendors: std::collections::BTreeSet<&str> = dict
            .signatures()
            .iter()
            .map(|s| s.vendor.as_str())
            .collect();
        assert!(
            unique_vendors.len() >= 18,
            "expected >= 18 unique vendors, got {}",
            unique_vendors.len()
        );

        let wmm = dict
            .lookup([0x00, 0x50, 0xF2], 2)
            .expect("WMM signature missing");
        assert_eq!(wmm.vendor, "Microsoft");
        assert!(wmm.name.contains("WMM"));

        let multi_ap = dict
            .lookup([0x50, 0x6F, 0x9A], 0x1C)
            .expect("Multi-AP EasyMesh signature missing");
        assert_eq!(multi_ap.vendor, "Wi-Fi Alliance");
        assert!(multi_ap.fields.iter().any(|f| f.name == "Backhaul BSS"));

        let aruba = dict
            .lookup([0x00, 0x0B, 0x86], 1)
            .expect("Aruba AP Health signature missing");
        assert_eq!(aruba.fields.len(), 10);

        let mist = dict
            .lookup([0x5C, 0x5B, 0x35], 0x01)
            .expect("Juniper Mist wildcard signature missing");
        assert_eq!(mist.vendor, "Mist");

        let epigram = dict
            .lookup([0x00, 0x90, 0x4C], 4)
            .expect("Epigram/Broadcom VHT interop signature missing");
        assert!(epigram.name.contains("VHT Interop"));

        // Wildcard lookup on Apple OUI regardless of vendor_type byte
        let apple = dict
            .lookup([0x00, 0x17, 0xF2], 0x0A)
            .expect("Apple wildcard signature missing");
        assert_eq!(apple.vendor, "Apple");
    }

    #[test]
    fn parse_oui_hex_accepts_multiple_delimiters() {
        assert_eq!(parse_oui_hex("00:50:f2"), Some([0x00, 0x50, 0xF2]));
        assert_eq!(parse_oui_hex("90-DE-80"), Some([0x90, 0xDE, 0x80]));
        assert_eq!(parse_oui_hex("506f9a"), Some([0x50, 0x6F, 0x9A]));
        assert_eq!(parse_oui_hex("invalid"), None);
    }
}
