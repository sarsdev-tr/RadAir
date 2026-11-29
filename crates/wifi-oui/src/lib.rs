// SPDX-License-Identifier: GPL-3.0-or-later
//! Offline IEEE OUI registry and Vendor-Specific (`0xDD`) IE signature dictionary.

pub mod oui_db;
pub mod vendor_dict;

pub use oui_db::{OuiDatabase, OuiEntry, OuiPrefix, parse_oui_hex, parse_oui_prefix_hex};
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
        assert_eq!(parse_oui_hex("00:50:F2/24"), None);
        assert_eq!(parse_oui_hex("invalid"), None);
    }

    #[test]
    fn ma_m_and_ma_s_prefixes_parse_and_resolve_with_longest_prefix_precedence() {
        assert_eq!(
            parse_oui_prefix_hex("00:50:F2/24"),
            Some(OuiPrefix::Mal([0x00, 0x50, 0xF2]))
        );
        assert_eq!(
            parse_oui_prefix_hex("70:B3:D5:1"),
            Some(OuiPrefix::Mam([0x70, 0xB3, 0xD5, 0x10]))
        );
        assert_eq!(
            parse_oui_prefix_hex("70:B3:D5:1F/28"),
            Some(OuiPrefix::Mam([0x70, 0xB3, 0xD5, 0x10]))
        );
        assert_eq!(
            parse_oui_prefix_hex("8C:1F:64:2A:B"),
            Some(OuiPrefix::Mas([0x8C, 0x1F, 0x64, 0x2A, 0xB0]))
        );
        assert_eq!(
            parse_oui_prefix_hex("8C:1F:64:2A:BF/36"),
            Some(OuiPrefix::Mas([0x8C, 0x1F, 0x64, 0x2A, 0xB0]))
        );
        assert_eq!(
            parse_oui_prefix_hex("70:B3:D5:10:00:00/28"),
            parse_oui_prefix_hex("70:B3:D5:1")
        );
        assert_eq!(
            parse_oui_prefix_hex("8C:1F:64:2A:B0:00/36"),
            parse_oui_prefix_hex("8C:1F:64:2A:B")
        );
        assert_eq!(parse_oui_prefix_hex("70:B3:D5:12"), None);
        assert_eq!(parse_oui_prefix_hex("70:B3:D5:1/36"), None);

        let db = OuiDatabase::from_tsv(concat!(
            "70:B3:D5\tIEEE_Reg\tIEEE Registration Authority\n",
            "70:B3:D5:10/28\tAcmeMed\tAcme Medium 28\n",
            "70:B3:D5:1A:C0/36\tMicroSmall\tMicro Small 36\n",
        ));
        assert_eq!(db.len(), 3);
        // MA-S (36-bit) overrides both MA-M and MA-L
        assert_eq!(
            db.lookup_mac([0x70, 0xB3, 0xD5, 0x1A, 0xC7, 0x99])
                .expect("MA-S match")
                .short_name,
            "MicroSmall"
        );
        // MA-M (28-bit) overrides MA-L when lower nibble isn't MA-S
        assert_eq!(
            db.lookup_mac([0x70, 0xB3, 0xD5, 0x12, 0x00, 0x01])
                .expect("MA-M match")
                .short_name,
            "AcmeMed"
        );
        // Non-matching MA-M nibble falls back cleanly to 24-bit MA-L
        assert_eq!(
            db.lookup_mac([0x70, 0xB3, 0xD5, 0x92, 0x00, 0x01])
                .expect("MA-L fallback")
                .short_name,
            "IEEE_Reg"
        );
    }

    #[test]
    fn compact_bin_v2_parses_mal_mam_and_mas_entries() {
        let mut blob = Vec::new();
        let mut offsets = Vec::new();
        for (short, full) in [
            ("MalV", "MAL Vendor LLC"),
            ("MamV", "MAM Vendor Corp"),
            ("MasV", "MAS Vendor Inc"),
        ] {
            offsets.extend_from_slice(&(blob.len() as u32).to_le_bytes());
            blob.push(short.len() as u8);
            blob.extend_from_slice(short.as_bytes());
            blob.push(full.len() as u8);
            blob.extend_from_slice(full.as_bytes());
        }

        let mut bin = Vec::new();
        bin.extend_from_slice(b"ROUI");
        bin.extend_from_slice(&2u32.to_le_bytes());
        bin.extend_from_slice(&1u32.to_le_bytes()); // mal_count
        bin.extend_from_slice(&1u32.to_le_bytes()); // mam_count
        bin.extend_from_slice(&1u32.to_le_bytes()); // mas_count
        bin.extend_from_slice(&3u32.to_le_bytes()); // vendor_count
        bin.extend_from_slice(&[0x10, 0x20, 0x30]);
        bin.extend_from_slice(&0u16.to_le_bytes());
        // Intentional dirty low nibble gets masked during v2 parse
        bin.extend_from_slice(&[0x10, 0x20, 0x30, 0x4F]);
        bin.extend_from_slice(&1u16.to_le_bytes());
        bin.extend_from_slice(&[0x10, 0x20, 0x30, 0x45, 0x6D]);
        bin.extend_from_slice(&2u16.to_le_bytes());
        bin.extend_from_slice(&offsets);
        bin.extend_from_slice(&blob);

        let db = OuiDatabase::from_compact_bin(&bin).expect("ROUI v2 valid");
        assert_eq!(db.len(), 3);
        assert_eq!(
            db.lookup_mac([0x10, 0x20, 0x30, 0x45, 0x62, 0xAA])
                .unwrap()
                .short_name,
            "MasV"
        );
        assert_eq!(
            db.lookup_mac([0x10, 0x20, 0x30, 0x41, 0x00, 0xAA])
                .unwrap()
                .short_name,
            "MamV"
        );
        assert_eq!(
            db.lookup_mac([0x10, 0x20, 0x30, 0x99, 0x00, 0xAA])
                .unwrap()
                .short_name,
            "MalV"
        );
    }
}
