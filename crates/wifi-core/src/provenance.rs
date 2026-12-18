// SPDX-License-Identifier: GPL-3.0-or-later
//! Reproducibility provenance, CSV/JSON serialization helpers, and keyed MAC pseudonymization.

use std::fmt::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::crypto_wpa::{Sha256Hasher, hmac_sha256};
use crate::json_min::{JsonVal, escape_json_string};
use crate::model::MacAddr;

/// Formats a byte slice as lowercase hexadecimal.
pub fn to_lower_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Computes lowercase hex SHA-256 of an in-memory buffer.
pub fn sha256_hex_bytes(data: &[u8]) -> String {
    let mut h = Sha256Hasher::new();
    h.update(data);
    to_lower_hex(&h.finalize())
}

/// RFC 4180 CSV cell quoting with CWE-1236 formula-injection neutralization.
pub fn escape_csv_cell(s: &str) -> String {
    let trimmed = s.trim_start_matches([' ', '\t', '\r', '\n']);
    let neutralized = if s.starts_with(['\t', '\r']) || trimmed.starts_with(['=', '+', '-', '@']) {
        std::borrow::Cow::Owned(format!("'{s}"))
    } else {
        std::borrow::Cow::Borrowed(s)
    };
    if neutralized.contains([',', '"', '\r', '\n']) {
        format!("\"{}\"", neutralized.replace('"', "\"\""))
    } else {
        neutralized.into_owned()
    }
}

/// Keyed HMAC-SHA256 MAC pseudonymizer producing consistent aliases across capture files.
#[derive(Clone)]
pub struct MacPseudonymizer {
    key: Vec<u8>,
    pub keep_oui: bool,
}

impl std::fmt::Debug for MacPseudonymizer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MacPseudonymizer")
            .field("key", &"<redacted>")
            .field("keep_oui", &self.keep_oui)
            .finish()
    }
}

impl Drop for MacPseudonymizer {
    fn drop(&mut self) {
        crate::crypto_wpa::zeroize_slice(&mut self.key);
    }
}

impl MacPseudonymizer {
    pub fn try_new(key: impl Into<String>, keep_oui: bool) -> Result<Self, &'static str> {
        let key = key.into();
        if key.trim().is_empty() {
            return Err("MAC anonymization key must not be empty or whitespace.");
        }
        Ok(Self {
            key: key.into_bytes(),
            keep_oui,
        })
    }

    pub fn new(key: impl Into<String>, keep_oui: bool) -> Self {
        Self {
            key: key.into().into_bytes(),
            keep_oui,
        }
    }

    /// Maps a MAC address deterministically while keeping broadcast/all-zero addresses intact
    /// and preserving multicast (`bit 0`) and locally-administered (`bit 1`) bits when `!keep_oui`.
    pub fn alias_mac(&self, mac: MacAddr) -> MacAddr {
        if mac.0 == [0xFF; 6] || mac.0 == [0x00; 6] {
            return mac;
        }
        let d = hmac_sha256(&self.key, &mac.0);
        if self.keep_oui {
            MacAddr([mac.0[0], mac.0[1], mac.0[2], d[0], d[1], d[2]])
        } else {
            let b0 = (d[0] & 0xFC) | (mac.0[0] & 0x03);
            MacAddr([b0, d[1], d[2], d[3], d[4], d[5]])
        }
    }

    pub fn format_mac(&self, mac: MacAddr) -> String {
        self.alias_mac(mac).to_string()
    }
}

/// Formats `mac` using `pseudo` if MAC pseudonymization is active.
pub fn format_mac_opt(mac: MacAddr, pseudo: Option<&MacPseudonymizer>) -> String {
    match pseudo {
        Some(p) => p.format_mac(mac),
        None => mac.to_string(),
    }
}

/// Parses a string MAC address and formats it with `pseudo` when valid and pseudonymization is active.
pub fn format_mac_str_opt(raw_mac: &str, pseudo: Option<&MacPseudonymizer>) -> String {
    match (raw_mac.parse::<MacAddr>(), pseudo) {
        (Ok(m), Some(p)) => p.format_mac(m),
        _ => raw_mac.to_owned(),
    }
}

fn is_hex_pair(bytes: &[u8], pos: usize) -> bool {
    pos + 1 < bytes.len() && bytes[pos].is_ascii_hexdigit() && bytes[pos + 1].is_ascii_hexdigit()
}

fn count_sep_hex_octets(bytes: &[u8], start: usize) -> Option<(u8, usize, usize)> {
    if !is_hex_pair(bytes, start) || start + 2 >= bytes.len() {
        return None;
    }
    let sep = bytes[start + 2];
    if sep != b':' && sep != b'-' {
        return None;
    }
    let mut count = 1usize;
    let mut pos = start + 2;
    while pos + 2 < bytes.len()
        && bytes[pos] == sep
        && is_hex_pair(bytes, pos + 1)
        && (pos + 3 == bytes.len() || !bytes[pos + 3].is_ascii_alphanumeric())
    {
        count += 1;
        pos += 3;
    }
    Some((sep, count, pos))
}

fn preceding_word_is_label(bytes: &[u8], start: usize) -> bool {
    if start == 0 {
        return false;
    }
    let ws =
        bytes[start - 1].is_ascii_whitespace() || matches!(bytes[start - 1], b'=' | b'(' | b'[');
    if !ws {
        return false;
    }
    let prefix = bytes[..start - 1]
        .iter()
        .rev()
        .take_while(|b| b.is_ascii_alphabetic())
        .count();
    if prefix == 0 {
        return false;
    }
    let word = &bytes[start - 1 - prefix..start - 1];
    word.eq_ignore_ascii_case(b"ch")
        || word.eq_ignore_ascii_case(b"ap")
        || word.eq_ignore_ascii_case(b"id")
        || word.eq_ignore_ascii_case(b"channel")
}

/// Replaces any standalone 6-octet colon- or hyphen-separated MAC addresses inside
/// report text using `pseudo`, while keeping 3-octet OUI prefixes (`00:50:F2`),
/// 8-octet EUI-64 sequences, and broadcast intact.
pub fn anonymize_macs_in_text(text: &str, pseudo: Option<&MacPseudonymizer>) -> String {
    let Some(p) = pseudo else {
        return text.to_owned();
    };
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
            && let Some((_, octets, run_end)) = count_sep_hex_octets(bytes, i)
            && octets >= 6
        {
            if octets >= 8 {
                out.push_str(&text[i..run_end]);
                i = run_end;
                continue;
            }
            if octets == 7 {
                let first = &bytes[i..i + 2];
                let first_is_tag = first.eq_ignore_ascii_case(b"da")
                    || first.eq_ignore_ascii_case(b"sa")
                    || first.eq_ignore_ascii_case(b"ta")
                    || first.eq_ignore_ascii_case(b"ra")
                    || first.eq_ignore_ascii_case(b"ba")
                    || first.eq_ignore_ascii_case(b"ap")
                    || first.eq_ignore_ascii_case(b"ch")
                    || preceding_word_is_label(bytes, i)
                    || (first.iter().all(|b| !b.is_ascii_uppercase())
                        && bytes[i + 3..run_end].iter().any(u8::is_ascii_uppercase));
                if first_is_tag {
                    out.push_str(&text[i..i + 3]);
                    i += 3;
                    continue;
                }
            }
            if let Ok(mac) = text[i..i + 17].parse::<MacAddr>() {
                out.push_str(&p.format_mac(mac));
                i += 17;
                continue;
            }
        }
        if let Some(ch) = text[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

/// Standardized provenance stamp attached to RadAir CLI exports and audit reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvenanceMetadata {
    pub radair_version: String,
    pub git_commit: String,
    pub cli_args: String,
    pub filter_dsl: Option<String>,
    pub policy_profile: String,
    pub input_source: String,
    pub input_bytes: Option<u64>,
    pub input_sha256: Option<String>,
    pub adapter_model: Option<String>,
    pub driver_name: Option<String>,
    pub kernel_release: Option<String>,
    pub pcapng_shb_hardware: Option<String>,
    pub pcapng_shb_os: Option<String>,
    pub pcapng_if_name: Option<String>,
    pub anonymized_macs: bool,
    pub keep_oui: bool,
    pub deterministic: bool,
    pub generated_unix_s: Option<u64>,
}

impl Default for ProvenanceMetadata {
    fn default() -> Self {
        Self::new("unknown", "default", false)
    }
}

/// Sanitizes inline Markdown text: strips newlines and escapes `` ` ``, `|`, `<`, `>`, `[`, `]`, `\`.
pub fn sanitize_md_inline(s: &str) -> String {
    let normalized = s.replace("\r\n", " ");
    let mut out = String::with_capacity(normalized.len());
    for ch in normalized.chars() {
        match ch {
            '\r' | '\n' => out.push(' '),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\\' | '[' | ']' | '`' | '|' => {
                out.push('\\');
                out.push(ch);
            }
            other => out.push(other),
        }
    }
    out
}

/// Wraps a string in a Markdown code span using a dynamically lengthened backtick fence so
/// embedded backticks or newlines cannot break out of inline code.
pub fn md_code_span(s: &str) -> String {
    let cleaned = s.replace("\r\n", " ").replace(['\r', '\n'], " ");
    let mut max_run = 0usize;
    let mut cur_run = 0usize;
    for ch in cleaned.chars() {
        if ch == '`' {
            cur_run += 1;
            max_run = max_run.max(cur_run);
        } else {
            cur_run = 0;
        }
    }
    let fence = "`".repeat(max_run + 1);
    if cleaned.starts_with('`') || cleaned.ends_with('`') {
        format!("{fence} {cleaned} {fence}")
    } else {
        format!("{fence}{cleaned}{fence}")
    }
}

impl ProvenanceMetadata {
    pub fn new(
        input_source: impl Into<String>,
        policy_profile: impl Into<String>,
        deterministic: bool,
    ) -> Self {
        let sde = std::env::var("SOURCE_DATE_EPOCH")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok());
        let generated_unix_s = if let Some(epoch) = sde {
            Some(epoch)
        } else if deterministic {
            None
        } else {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .map(|d| d.as_secs())
        };
        Self {
            radair_version: env!("CARGO_PKG_VERSION").to_owned(),
            git_commit: option_env!("RADAIR_GIT_COMMIT")
                .unwrap_or("untracked")
                .to_owned(),
            cli_args: String::new(),
            filter_dsl: None,
            policy_profile: policy_profile.into(),
            input_source: input_source.into(),
            input_bytes: None,
            input_sha256: None,
            adapter_model: None,
            driver_name: None,
            kernel_release: None,
            pcapng_shb_hardware: None,
            pcapng_shb_os: None,
            pcapng_if_name: None,
            anonymized_macs: false,
            keep_oui: false,
            deterministic,
            generated_unix_s,
        }
    }

    fn json_opt_str(v: &Option<String>) -> String {
        match v {
            Some(s) => format!("\"{}\"", escape_json_string(s)),
            None => "null".to_owned(),
        }
    }

    /// Serializes provenance as a compact single-object JSON string.
    pub fn to_json_object(&self) -> String {
        let generated_str = match self.generated_unix_s {
            Some(ts) => ts.to_string(),
            None => "null".to_owned(),
        };
        let bytes = match self.input_bytes {
            Some(b) => b.to_string(),
            None => "null".to_owned(),
        };
        format!(
            "{{\"radair_version\":\"{}\",\"git_commit\":\"{}\",\"cli_args\":\"{}\",\
             \"filter_dsl\":{},\"policy_profile\":\"{}\",\"input_source\":\"{}\",\
             \"input_bytes\":{},\"input_sha256\":{},\"adapter_model\":{},\
             \"driver_name\":{},\"kernel_release\":{},\"pcapng_shb_hardware\":{},\
             \"pcapng_shb_os\":{},\"pcapng_if_name\":{},\"anonymized_macs\":{},\
             \"keep_oui\":{},\"deterministic\":{},\"generated_unix_s\":{}}}",
            escape_json_string(&self.radair_version),
            escape_json_string(&self.git_commit),
            escape_json_string(&self.cli_args),
            Self::json_opt_str(&self.filter_dsl),
            escape_json_string(&self.policy_profile),
            escape_json_string(&self.input_source),
            bytes,
            Self::json_opt_str(&self.input_sha256),
            Self::json_opt_str(&self.adapter_model),
            Self::json_opt_str(&self.driver_name),
            Self::json_opt_str(&self.kernel_release),
            Self::json_opt_str(&self.pcapng_shb_hardware),
            Self::json_opt_str(&self.pcapng_shb_os),
            Self::json_opt_str(&self.pcapng_if_name),
            self.anonymized_macs,
            self.keep_oui,
            self.deterministic,
            generated_str
        )
    }

    /// Formats `#` comment header lines suitable for CSV/TSV reproducibility.
    pub fn to_csv_comment_header(&self) -> String {
        let mut out = String::new();
        let clean = |s: &str| s.replace(['\r', '\n'], " ");
        let _ = writeln!(
            out,
            "# radair_provenance: version={} git_commit={} policy={} deterministic={} anonymized_macs={} keep_oui={}",
            clean(&self.radair_version),
            clean(&self.git_commit),
            clean(&self.policy_profile),
            self.deterministic,
            self.anonymized_macs,
            self.keep_oui
        );
        let _ = writeln!(
            out,
            "# radair_input: source={} bytes={} sha256={}",
            clean(&self.input_source),
            self.input_bytes
                .map_or_else(|| "unknown".into(), |b| b.to_string()),
            clean(self.input_sha256.as_deref().unwrap_or("none"))
        );
        if !self.cli_args.is_empty() || self.filter_dsl.is_some() {
            let _ = writeln!(
                out,
                "# radair_params: filter={} args={}",
                clean(self.filter_dsl.as_deref().unwrap_or("None")),
                clean(&self.cli_args)
            );
        }
        if self.adapter_model.is_some()
            || self.driver_name.is_some()
            || self.kernel_release.is_some()
            || self.pcapng_shb_os.is_some()
            || self.pcapng_shb_hardware.is_some()
            || self.pcapng_if_name.is_some()
        {
            let _ = writeln!(
                out,
                "# radair_host: adapter={} driver={} kernel={} shb_hw={} shb_os={} if_name={}",
                clean(self.adapter_model.as_deref().unwrap_or("unknown")),
                clean(self.driver_name.as_deref().unwrap_or("unknown")),
                clean(self.kernel_release.as_deref().unwrap_or("unknown")),
                clean(self.pcapng_shb_hardware.as_deref().unwrap_or("unknown")),
                clean(self.pcapng_shb_os.as_deref().unwrap_or("unknown")),
                clean(self.pcapng_if_name.as_deref().unwrap_or("unknown"))
            );
        }
        if let Some(ts) = self.generated_unix_s {
            let _ = writeln!(out, "# radair_generated_unix_s: {ts}");
        }
        out
    }

    /// Formats provenance metadata as a concise Markdown block.
    pub fn to_markdown_block(&self) -> String {
        let mut md = String::new();
        let _ = writeln!(
            md,
            "- **Provenance:** RadAir {} ({}) | **Policy:** {} | **Deterministic:** `{}` | **Anonymized MACs:** `{}`",
            md_code_span(&self.radair_version),
            md_code_span(&self.git_commit),
            md_code_span(&self.policy_profile),
            self.deterministic,
            self.anonymized_macs
        );
        let _ = writeln!(
            md,
            "- **Input Digest:** source {} | bytes `{}` | sha256 {}",
            md_code_span(&self.input_source),
            self.input_bytes
                .map_or_else(|| "unknown".into(), |b| b.to_string()),
            md_code_span(self.input_sha256.as_deref().unwrap_or("none"))
        );
        if self.adapter_model.is_some()
            || self.driver_name.is_some()
            || self.kernel_release.is_some()
            || self.pcapng_shb_hardware.is_some()
            || self.pcapng_shb_os.is_some()
            || self.pcapng_if_name.is_some()
        {
            let adapter_display = self
                .adapter_model
                .as_deref()
                .or(self.pcapng_shb_hardware.as_deref())
                .unwrap_or("n/a");
            let iface_part = self
                .pcapng_if_name
                .as_deref()
                .map_or_else(String::new, |iface| {
                    format!(" | iface {}", md_code_span(iface))
                });
            let _ = writeln!(
                md,
                "- **Capture Host/Environment:** adapter {}{} | driver {} | kernel {} | shb_os {}",
                md_code_span(adapter_display),
                iface_part,
                md_code_span(self.driver_name.as_deref().unwrap_or("n/a")),
                md_code_span(self.kernel_release.as_deref().unwrap_or("n/a")),
                md_code_span(self.pcapng_shb_os.as_deref().unwrap_or("n/a"))
            );
        }
        md
    }

    pub fn from_json_val(val: &JsonVal) -> Option<Self> {
        let obj = val.as_obj()?;
        Some(Self {
            radair_version: obj.get("radair_version")?.as_str()?.to_owned(),
            git_commit: obj
                .get("git_commit")
                .and_then(JsonVal::as_str)
                .unwrap_or("untracked")
                .to_owned(),
            cli_args: obj
                .get("cli_args")
                .and_then(JsonVal::as_str)
                .unwrap_or("")
                .to_owned(),
            filter_dsl: obj
                .get("filter_dsl")
                .and_then(JsonVal::as_str)
                .map(str::to_owned),
            policy_profile: obj
                .get("policy_profile")
                .and_then(JsonVal::as_str)
                .unwrap_or("default")
                .to_owned(),
            input_source: obj
                .get("input_source")
                .and_then(JsonVal::as_str)
                .unwrap_or("unknown")
                .to_owned(),
            input_bytes: obj.get("input_bytes").and_then(JsonVal::as_u64),
            input_sha256: obj
                .get("input_sha256")
                .and_then(JsonVal::as_str)
                .map(str::to_owned),
            adapter_model: obj
                .get("adapter_model")
                .and_then(JsonVal::as_str)
                .map(str::to_owned),
            driver_name: obj
                .get("driver_name")
                .and_then(JsonVal::as_str)
                .map(str::to_owned),
            kernel_release: obj
                .get("kernel_release")
                .and_then(JsonVal::as_str)
                .map(str::to_owned),
            pcapng_shb_hardware: obj
                .get("pcapng_shb_hardware")
                .and_then(JsonVal::as_str)
                .map(str::to_owned),
            pcapng_shb_os: obj
                .get("pcapng_shb_os")
                .and_then(JsonVal::as_str)
                .map(str::to_owned),
            pcapng_if_name: obj
                .get("pcapng_if_name")
                .and_then(JsonVal::as_str)
                .map(str::to_owned),
            anonymized_macs: obj
                .get("anonymized_macs")
                .and_then(JsonVal::as_bool)
                .unwrap_or(false),
            keep_oui: obj
                .get("keep_oui")
                .and_then(JsonVal::as_bool)
                .unwrap_or(false),
            deterministic: obj
                .get("deterministic")
                .and_then(JsonVal::as_bool)
                .unwrap_or(false),
            generated_unix_s: obj.get("generated_unix_s").and_then(JsonVal::as_u64),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pseudonymizer_preserves_special_macs_bits_and_is_consistent() {
        let p = MacPseudonymizer::new("lab-key-2026", false);
        assert_eq!(p.alias_mac(MacAddr([0xFF; 6])), MacAddr([0xFF; 6]));
        assert_eq!(p.alias_mac(MacAddr([0x00; 6])), MacAddr([0x00; 6]));

        let global_unicast = MacAddr([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        let alias1 = p.alias_mac(global_unicast);
        let alias2 = p.alias_mac(global_unicast);
        assert_eq!(alias1, alias2);
        assert_ne!(alias1, global_unicast);
        assert_eq!(alias1.0[0] & 0x03, 0x00);

        let laa = MacAddr([0xDA, 0xA1, 0x19, 0x01, 0x02, 0x03]);
        assert_eq!(p.alias_mac(laa).0[0] & 0x03, 0x02);

        let keep = MacPseudonymizer::new("lab-key-2026", true);
        let k_alias = keep.alias_mac(global_unicast);
        assert_eq!(k_alias.oui(), [0x00, 0x11, 0x22]);
    }

    #[test]
    fn anonymizes_macs_in_text_while_keeping_ouis_and_renders_shb_hw() {
        let p = MacPseudonymizer::new("lab-key-2026", false);
        let text = "Sticky STA 00:11:22:33:44:55 moved from AA:BB:CC:DD:EE:01 (OUI 00:50:F2, bcast FF:FF:FF:FF:FF:FF)";
        let anon = anonymize_macs_in_text(text, Some(&p));
        assert!(!anon.contains("00:11:22:33:44:55"));
        assert!(!anon.contains("AA:BB:CC:DD:EE:01"));
        assert!(anon.contains("00:50:F2"));
        assert!(anon.contains("FF:FF:FF:FF:FF:FF"));
        assert_eq!(anonymize_macs_in_text(text, None), text);

        let mut prov = ProvenanceMetadata::new("live.pcapng", "default", true);
        prov.pcapng_shb_hardware = Some("MediaTek MT7612U".to_owned());
        prov.pcapng_if_name = Some("wlx0".to_owned());
        assert!(prov.to_csv_comment_header().contains("if_name=wlx0"));
        let md = prov.to_markdown_block();
        assert!(md.contains("adapter `MediaTek MT7612U`"));
        assert!(md.contains("iface `wlx0`"));
    }

    #[test]
    fn anonymizes_prefixed_macs_and_preserves_8_octet_sequences() {
        let p = MacPseudonymizer::new("lab-key-2026", false);
        let input = "bssid:AA:BB:CC:11:22:33 sta:02:11:22:33:44:55 mac:AA:BB:CC:11:22:33 \
                     mld:AA:BB:CC:44:55:66 AA:BB:CC:11:22:33:deauth eui64=00:11:22:33:44:55:66:77";
        let out = anonymize_macs_in_text(input, Some(&p));
        assert!(!out.contains("AA:BB:CC:11:22:33"));
        assert!(!out.contains("02:11:22:33:44:55"));
        assert!(!out.contains("AA:BB:CC:44:55:66"));
        assert!(out.contains("bssid:"));
        assert!(out.contains("sta:"));
        assert!(out.contains("mac:"));
        assert!(out.contains("mld:"));
        assert!(out.contains(":deauth"));
        assert!(out.contains("00:11:22:33:44:55:66:77"));
    }

    #[test]
    fn pseudonymizer_rejects_empty_key_and_anonymizes_adjacent_hex_tokens_and_hyphens() {
        assert!(MacPseudonymizer::try_new("", false).is_err());
        assert!(MacPseudonymizer::try_new("   ", true).is_err());
        let p = MacPseudonymizer::try_new("lab-key-2026", false).expect("non-empty key");

        let input = "da:AA:BB:CC:11:22:33 ch 36:02:11:22:33:44:55 \
                     AA:BB:CC:44:55:66:36 bssid:12-34-56-78-9A-BC eui=00:11:22:33:44:55:66:77";
        let out = anonymize_macs_in_text(input, Some(&p));
        assert!(!out.contains("AA:BB:CC:11:22:33"));
        assert!(!out.contains("02:11:22:33:44:55"));
        assert!(!out.contains("AA:BB:CC:44:55:66"));
        assert!(!out.contains("12-34-56-78-9A-BC"));
        assert!(out.contains("da:"));
        assert!(out.contains("ch 36:"));
        assert!(out.contains(":36"));
        assert!(out.contains("00:11:22:33:44:55:66:77"));
    }
}
