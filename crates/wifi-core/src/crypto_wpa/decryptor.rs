// SPDX-License-Identifier: GPL-3.0-or-later
//! Stateful multi-PSK/PMK WPA2 & WPA3 handshake tracker and frame decryptor.

use std::collections::{BTreeMap, VecDeque};

use super::primitives::{
    aes_key_unwrap, aes128_cmac, ct_eq, decrypt_ccmp_mpdu, decrypt_ccmp256_mpdu, decrypt_gcmp_mpdu,
    derive_ptk, derive_ptk_sha256, derive_ptk_sha256_512, hmac_sha1, hmac_sha256, mpdu_hdr_probe,
    parse_hex_bytes, pbkdf2_hmac_sha1, summarize_llc_payload, zeroize_slice,
};
use super::{MAX_ACTIVE_EAPOL_TKS, MAX_PENDING_EAPOL_HANDSHAKES};
use crate::model::MacAddr;

#[derive(Clone)]
struct ConfiguredPsk {
    ssid: String,
    pmk: [u8; 32],
}

impl Drop for ConfiguredPsk {
    fn drop(&mut self) {
        zeroize_slice(&mut self.pmk);
    }
}

impl std::fmt::Debug for ConfiguredPsk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfiguredPsk")
            .field("ssid", &self.ssid)
            .field("pmk", &"<redacted>")
            .finish()
    }
}

#[derive(Clone)]
struct SessionPtKeys {
    kck: [u8; 16],
    kek: [u8; 16],
}

impl Drop for SessionPtKeys {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl SessionPtKeys {
    fn zeroize(&mut self) {
        zeroize_slice(&mut self.kck);
        zeroize_slice(&mut self.kek);
    }
}

impl std::fmt::Debug for SessionPtKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionPtKeys")
            .field("kck", &"<redacted>")
            .field("kek", &"<redacted>")
            .finish()
    }
}

/// Active temporal key supporting CCMP-128 / GCMP-128 (`16B`) or GCMP-256 / CCMP-256 (`32B`).
#[derive(Clone, PartialEq, Eq)]
pub enum SessionTk {
    Key128([u8; 16]),
    Key256([u8; 32]),
}

impl Drop for SessionTk {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl std::fmt::Debug for SessionTk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Key128(_) => f.write_str("SessionTk::Key128(<redacted>)"),
            Self::Key256(_) => f.write_str("SessionTk::Key256(<redacted>)"),
        }
    }
}

impl SessionTk {
    fn try_decrypt_mpdu(&self, mpdu: &[u8]) -> Option<Vec<u8>> {
        self.try_decrypt_mpdu_with_cipher(mpdu).map(|(pt, _)| pt)
    }

    fn try_decrypt_mpdu_with_cipher(&self, mpdu: &[u8]) -> Option<(Vec<u8>, &'static str)> {
        match self {
            Self::Key128(k) => decrypt_ccmp_mpdu(mpdu, k)
                .map(|pt| (pt, "CCMP-128"))
                .or_else(|| decrypt_gcmp_mpdu(mpdu, k).map(|pt| (pt, "GCMP-128"))),
            Self::Key256(k) => decrypt_gcmp_mpdu(mpdu, k)
                .map(|pt| (pt, "GCMP-256"))
                .or_else(|| decrypt_ccmp256_mpdu(mpdu, k).map(|pt| (pt, "CCMP-256"))),
        }
    }

    fn zeroize(&mut self) {
        match self {
            Self::Key128(k) => zeroize_slice(k),
            Self::Key256(k) => zeroize_slice(k),
        }
    }
}

#[derive(Default)]
pub(super) struct KeyDataKdes {
    pub(super) gtk: Option<(u8, SessionTk)>,
    pub(super) igtk: Option<(u16, SessionTk)>,
}

pub(super) fn parse_kdes_from_key_data(unwrapped: &[u8], allow_256: bool) -> KeyDataKdes {
    let mut out = KeyDataKdes::default();
    let mut pos = 0usize;
    while pos + 2 <= unwrapped.len() {
        let tag = unwrapped[pos];
        let len = usize::from(unwrapped[pos + 1]);
        // IEEE 802.11 Key Data padding begins with 0xDD followed by zero bytes
        if tag == 0xDD && len == 0 {
            break;
        }
        let body_start = pos + 2;
        let Some(body_end) = body_start.checked_add(len) else {
            break;
        };
        if body_end > unwrapped.len() {
            break;
        }
        let body = &unwrapped[body_start..body_end];
        if tag == 0xDD && body.len() >= 4 && body[0..3] == [0x00, 0x0F, 0xAC] {
            match body[3] {
                // GTK KDE: [KeyID/Tx, Reserved, GTK(16 or 32B)]
                0x01 if out.gtk.is_none() && body.len() >= 22 => {
                    let key_id = body[4] & 0x03;
                    let gtk_bytes = &body[6..];
                    if gtk_bytes.len() >= 32 {
                        if allow_256 && let Ok(tk) = gtk_bytes[..32].try_into() {
                            out.gtk = Some((key_id, SessionTk::Key256(tk)));
                        }
                    } else if gtk_bytes.len() >= 16
                        && let Ok(tk) = gtk_bytes[..16].try_into()
                    {
                        out.gtk = Some((key_id, SessionTk::Key128(tk)));
                    }
                }
                // IGTK (0x09) or BIGTK (0x0E): [KeyID(2B LE), IPN(6B), Key(16 or 32B)]
                0x09 | 0x0E if out.igtk.is_none() && body.len() >= 28 => {
                    let key_id = u16::from_le_bytes([body[4], body[5]]);
                    let key_bytes = &body[12..];
                    if key_bytes.len() >= 32 {
                        if allow_256 && let Ok(tk) = key_bytes[..32].try_into() {
                            out.igtk = Some((key_id, SessionTk::Key256(tk)));
                        }
                    } else if key_bytes.len() >= 16
                        && let Ok(tk) = key_bytes[..16].try_into()
                    {
                        out.igtk = Some((key_id, SessionTk::Key128(tk)));
                    }
                }
                _ => {}
            }
        }
        pos = body_end;
    }
    out
}

#[cfg(test)]
pub(super) fn parse_gtk_from_key_data(unwrapped: &[u8], allow_256: bool) -> Option<SessionTk> {
    parse_kdes_from_key_data(unwrapped, allow_256)
        .gtk
        .map(|(_, gtk)| gtk)
}

struct EapolM2Context<'a> {
    ap_mac: MacAddr,
    sta_mac: MacAddr,
    anonce: &'a [u8; 32],
    snonce: &'a [u8; 32],
    zeroed_eapol: &'a [u8],
    rx_mic: &'a [u8],
    key_version: u16,
    m2_key_len: u16,
    m1_key_len: u16,
}

fn verify_eapol_mic(kck: &[u8; 16], key_version: u16, zeroed_eapol: &[u8], rx_mic: &[u8]) -> bool {
    let mut cmac = aes128_cmac(kck, zeroed_eapol);
    let mut sha256_mic = hmac_sha256(kck, zeroed_eapol);
    let mut sha1_mic = hmac_sha1(kck, zeroed_eapol);
    let ok = match key_version {
        3 => ct_eq(&cmac, rx_mic),
        0 => ct_eq(&cmac, rx_mic) || ct_eq(&sha256_mic[..16], rx_mic),
        1 => ct_eq(&sha1_mic[..16], rx_mic),
        _ => ct_eq(&sha256_mic[..16], rx_mic) || ct_eq(&sha1_mic[..16], rx_mic),
    };
    zeroize_slice(&mut cmac);
    zeroize_slice(&mut sha256_mic);
    zeroize_slice(&mut sha1_mic);
    ok
}

fn verify_eapol_m2_candidate(
    pmk: &[u8; 32],
    ctx: &EapolM2Context<'_>,
) -> Option<(SessionPtKeys, SessionTk)> {
    let split_tk128 = |ptk: &mut [u8; 48]| -> (SessionPtKeys, SessionTk) {
        let mut kck = [0u8; 16];
        kck.copy_from_slice(&ptk[..16]);
        let mut kek = [0u8; 16];
        kek.copy_from_slice(&ptk[16..32]);
        let mut tk = [0u8; 16];
        tk.copy_from_slice(&ptk[32..48]);
        zeroize_slice(ptk);
        (SessionPtKeys { kck, kek }, SessionTk::Key128(tk))
    };
    let split_tk256 = |ptk: &mut [u8; 64]| -> (SessionPtKeys, SessionTk) {
        let mut kck = [0u8; 16];
        kck.copy_from_slice(&ptk[..16]);
        let mut kek = [0u8; 16];
        kek.copy_from_slice(&ptk[16..32]);
        let mut tk = [0u8; 32];
        tk.copy_from_slice(&ptk[32..64]);
        zeroize_slice(ptk);
        (SessionPtKeys { kck, kek }, SessionTk::Key256(tk))
    };

    let use_512 = ctx.m2_key_len == 32 || ctx.m1_key_len == 32;
    let unknown_key_len = ctx.m2_key_len == 0 && ctx.m1_key_len == 0;

    match ctx.key_version {
        // Key Descriptor Version 3: IEEE 802.11-2020 Table 12-7 AES-128-CMAC (AKM 6 / Suite-B)
        3 => {
            if use_512 {
                let mut ptk512 =
                    derive_ptk_sha256_512(pmk, ctx.ap_mac, ctx.sta_mac, ctx.anonce, ctx.snonce);
                let mut kck = [0u8; 16];
                kck.copy_from_slice(&ptk512[..16]);
                let mut tag = aes128_cmac(&kck, ctx.zeroed_eapol);
                let ok = ct_eq(&tag, ctx.rx_mic);
                zeroize_slice(&mut kck);
                zeroize_slice(&mut tag);
                if ok {
                    return Some(split_tk256(&mut ptk512));
                }
                zeroize_slice(&mut ptk512);
            } else {
                let mut ptk =
                    derive_ptk_sha256(pmk, ctx.ap_mac, ctx.sta_mac, ctx.anonce, ctx.snonce);
                let mut kck = [0u8; 16];
                kck.copy_from_slice(&ptk[..16]);
                let mut tag = aes128_cmac(&kck, ctx.zeroed_eapol);
                let ok = ct_eq(&tag, ctx.rx_mic);
                zeroize_slice(&mut kck);
                zeroize_slice(&mut tag);
                if ok {
                    return Some(split_tk128(&mut ptk));
                }
                zeroize_slice(&mut ptk);
                if unknown_key_len {
                    let mut ptk512 =
                        derive_ptk_sha256_512(pmk, ctx.ap_mac, ctx.sta_mac, ctx.anonce, ctx.snonce);
                    let mut kck512 = [0u8; 16];
                    kck512.copy_from_slice(&ptk512[..16]);
                    let mut tag512 = aes128_cmac(&kck512, ctx.zeroed_eapol);
                    let ok512 = ct_eq(&tag512, ctx.rx_mic);
                    zeroize_slice(&mut kck512);
                    zeroize_slice(&mut tag512);
                    if ok512 {
                        return Some(split_tk256(&mut ptk512));
                    }
                    zeroize_slice(&mut ptk512);
                }
            }
            None
        }
        // Key Descriptor Version 0: AKM-defined (WPA3-SAE AKM 8 uses AES-128-CMAC; OWE uses HMAC-SHA256-128)
        0 => {
            let check_kck_v0 = |kck_slice: &[u8]| -> bool {
                let Ok(mut kck): Result<[u8; 16], _> = kck_slice[..16].try_into() else {
                    return false;
                };
                let mut cmac = aes128_cmac(&kck, ctx.zeroed_eapol);
                let mut h256 = hmac_sha256(&kck, ctx.zeroed_eapol);
                let ok = ct_eq(&cmac, ctx.rx_mic) || ct_eq(&h256[..16], ctx.rx_mic);
                zeroize_slice(&mut kck);
                zeroize_slice(&mut cmac);
                zeroize_slice(&mut h256);
                ok
            };
            if use_512 {
                let mut ptk512 =
                    derive_ptk_sha256_512(pmk, ctx.ap_mac, ctx.sta_mac, ctx.anonce, ctx.snonce);
                if check_kck_v0(&ptk512) {
                    return Some(split_tk256(&mut ptk512));
                }
                zeroize_slice(&mut ptk512);
            } else {
                let mut ptk =
                    derive_ptk_sha256(pmk, ctx.ap_mac, ctx.sta_mac, ctx.anonce, ctx.snonce);
                if check_kck_v0(&ptk) {
                    return Some(split_tk128(&mut ptk));
                }
                zeroize_slice(&mut ptk);
                if unknown_key_len {
                    let mut ptk512 =
                        derive_ptk_sha256_512(pmk, ctx.ap_mac, ctx.sta_mac, ctx.anonce, ctx.snonce);
                    if check_kck_v0(&ptk512) {
                        return Some(split_tk256(&mut ptk512));
                    }
                    zeroize_slice(&mut ptk512);
                }
            }
            None
        }
        _ => {
            if use_512 {
                let mut ptk512 =
                    derive_ptk_sha256_512(pmk, ctx.ap_mac, ctx.sta_mac, ctx.anonce, ctx.snonce);
                let mut tag = hmac_sha256(&ptk512[..16], ctx.zeroed_eapol);
                let ok = ct_eq(&tag[..16], ctx.rx_mic);
                zeroize_slice(&mut tag);
                if ok {
                    return Some(split_tk256(&mut ptk512));
                }
                zeroize_slice(&mut ptk512);
                return None;
            }
            let mut ptk = derive_ptk(pmk, ctx.ap_mac, ctx.sta_mac, ctx.anonce, ctx.snonce);
            let mut tag1 = hmac_sha1(&ptk[..16], ctx.zeroed_eapol);
            let ok1 = ct_eq(&tag1[..16], ctx.rx_mic);
            zeroize_slice(&mut tag1);
            if ok1 {
                return Some(split_tk128(&mut ptk));
            }
            zeroize_slice(&mut ptk);
            let mut ptk256 =
                derive_ptk_sha256(pmk, ctx.ap_mac, ctx.sta_mac, ctx.anonce, ctx.snonce);
            let mut tag2 = hmac_sha256(&ptk256[..16], ctx.zeroed_eapol);
            let ok2 = ct_eq(&tag2[..16], ctx.rx_mic);
            zeroize_slice(&mut tag2);
            if ok2 {
                return Some(split_tk128(&mut ptk256));
            }
            zeroize_slice(&mut ptk256);
            None
        }
    }
}

/// Stateful WPA2/WPA3 multi-PSK & PMK key collector + CCMP-128 / GCMP-128 / GCMP-256 + GTK frame decryptor.
#[derive(Clone, Default)]
pub struct Wpa2Decryptor {
    psks: Vec<ConfiguredPsk>,
    #[cfg(test)]
    pub(super) pending_anonces: BTreeMap<(MacAddr, MacAddr), ([u8; 32], u16)>,
    #[cfg(not(test))]
    pending_anonces: BTreeMap<(MacAddr, MacAddr), ([u8; 32], u16)>,
    pending_order: VecDeque<(MacAddr, MacAddr)>,
    active_tks: BTreeMap<(MacAddr, MacAddr), SessionTk>,
    tk_order: VecDeque<(MacAddr, MacAddr)>,
    manual_tks: BTreeMap<(MacAddr, MacAddr), SessionTk>,
    manual_tk_order: VecDeque<(MacAddr, MacAddr)>,
    active_ptk_keys: BTreeMap<(MacAddr, MacAddr), SessionPtKeys>,
    ptk_key_order: VecDeque<(MacAddr, MacAddr)>,
    active_gtks: BTreeMap<(MacAddr, u8), SessionTk>,
    gtk_order: VecDeque<(MacAddr, u8)>,
    pub handshakes_captured: u64,
}

impl std::fmt::Debug for Wpa2Decryptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Wpa2Decryptor")
            .field("psk_count", &self.psks.len())
            .field("pending_handshakes", &self.pending_anonces.len())
            .field("active_tks", &self.active_tks.len())
            .field("active_gtks", &self.active_gtks.len())
            .field("handshakes_captured", &self.handshakes_captured)
            .finish()
    }
}

fn insert_bounded_fifo<K: Ord + Copy, V>(
    map: &mut BTreeMap<K, V>,
    order: &mut VecDeque<K>,
    max_len: usize,
    key: K,
    value: V,
    mut wipe: impl FnMut(&mut V),
) {
    if !map.contains_key(&key) {
        while map.len() >= max_len {
            let Some(oldest) = order.pop_front() else {
                break;
            };
            if let Some(mut old_val) = map.remove(&oldest) {
                wipe(&mut old_val);
            }
        }
        order.push_back(key);
    }
    if let Some(mut prev_val) = map.insert(key, value) {
        wipe(&mut prev_val);
    }
}

fn clear_bounded_map<K, V>(
    map: &mut BTreeMap<K, V>,
    order: &mut VecDeque<K>,
    mut wipe: impl FnMut(&mut V),
) {
    for v in map.values_mut() {
        wipe(v);
    }
    map.clear();
    order.clear();
}

impl Wpa2Decryptor {
    fn clear_session_keys(&mut self) {
        clear_bounded_map(
            &mut self.pending_anonces,
            &mut self.pending_order,
            |(a, _)| {
                zeroize_slice(a);
            },
        );
        clear_bounded_map(&mut self.active_tks, &mut self.tk_order, |tk| tk.zeroize());
        clear_bounded_map(&mut self.active_ptk_keys, &mut self.ptk_key_order, |k| {
            k.zeroize();
        });
        clear_bounded_map(&mut self.active_gtks, &mut self.gtk_order, |gtk| {
            gtk.zeroize();
        });
        self.handshakes_captured = 0;
    }

    pub fn pending_anonces_reset_preserve_psk(&mut self) {
        self.clear_session_keys();
        let preserved: Vec<((MacAddr, MacAddr), SessionTk)> = self
            .manual_tk_order
            .iter()
            .filter_map(|k| self.manual_tks.get(k).cloned().map(|tk| (*k, tk)))
            .collect();
        for (key, tk) in preserved {
            self.insert_active_tk(key, tk);
        }
    }

    pub fn clear_keys(&mut self) {
        for p in &mut self.psks {
            zeroize_slice(&mut p.pmk);
        }
        self.psks.clear();
        clear_bounded_map(&mut self.manual_tks, &mut self.manual_tk_order, |tk| {
            tk.zeroize();
        });
        self.clear_session_keys();
    }

    fn insert_pending_anonce(&mut self, key: (MacAddr, MacAddr), anonce: [u8; 32], key_len: u16) {
        insert_bounded_fifo(
            &mut self.pending_anonces,
            &mut self.pending_order,
            MAX_PENDING_EAPOL_HANDSHAKES,
            key,
            (anonce, key_len),
            |(a, _)| zeroize_slice(a),
        );
    }

    fn insert_active_tk(&mut self, key: (MacAddr, MacAddr), tk: SessionTk) {
        insert_bounded_fifo(
            &mut self.active_tks,
            &mut self.tk_order,
            MAX_ACTIVE_EAPOL_TKS,
            key,
            tk,
            |old| old.zeroize(),
        );
    }

    fn insert_active_ptk_keys(&mut self, key: (MacAddr, MacAddr), pt_keys: SessionPtKeys) {
        insert_bounded_fifo(
            &mut self.active_ptk_keys,
            &mut self.ptk_key_order,
            MAX_ACTIVE_EAPOL_TKS,
            key,
            pt_keys,
            |old| old.zeroize(),
        );
    }

    fn insert_active_gtk(&mut self, bssid: MacAddr, key_id: u8, gtk: SessionTk) {
        insert_bounded_fifo(
            &mut self.active_gtks,
            &mut self.gtk_order,
            MAX_ACTIVE_EAPOL_TKS,
            (bssid, key_id & 0x03),
            gtk,
            |old| old.zeroize(),
        );
    }

    /// Replaces the keyring with a single WPA2-PSK `SSID:passphrase` entry.
    pub fn set_passphrase(&mut self, ssid: &str, passphrase: &str) {
        self.clear_keys();
        self.add_passphrase(ssid, passphrase);
    }

    /// Adds or updates a WPA2-PSK `SSID:passphrase` entry in the multi-key keyring.
    pub fn add_passphrase(&mut self, ssid: &str, passphrase: &str) -> bool {
        if passphrase.len() < 8 {
            return false;
        }
        let pmk = pbkdf2_hmac_sha1(passphrase, ssid, 4_096);
        for p in &mut self.psks {
            if p.ssid == ssid {
                zeroize_slice(&mut p.pmk);
            }
        }
        self.psks.retain(|p| p.ssid != ssid);
        self.psks.push(ConfiguredPsk {
            ssid: ssid.to_owned(),
            pmk,
        });
        true
    }

    /// Adds a pre-derived 32-byte (64-hex-char) PMK directly (supports WPA3-SAE / 802.1X sessions).
    pub fn add_pmk_hex(&mut self, label: &str, hex_pmk: &str) -> bool {
        let Some(mut bytes) = parse_hex_bytes(hex_pmk) else {
            return false;
        };
        if bytes.len() != 32 {
            zeroize_slice(&mut bytes);
            return false;
        }
        let mut pmk = [0u8; 32];
        pmk.copy_from_slice(&bytes);
        zeroize_slice(&mut bytes);
        self.psks.push(ConfiguredPsk {
            ssid: label.to_owned(),
            pmk,
        });
        true
    }

    pub fn has_configured_psk(&self) -> bool {
        !self.psks.is_empty() || !self.active_tks.is_empty() || !self.active_gtks.is_empty()
    }

    pub fn psk_count(&self) -> usize {
        self.psks.len()
    }

    pub fn active_key_count(&self) -> usize {
        self.active_tks.len()
    }

    pub fn active_gtk_count(&self) -> usize {
        self.active_gtks.len()
    }

    pub fn configured_summary(&self) -> Option<String> {
        if self.psks.is_empty() && self.active_tks.is_empty() && self.active_gtks.is_empty() {
            return None;
        }
        let label = if self.psks.is_empty() {
            String::from("Direct TK")
        } else if self.psks.len() == 1 {
            let p = &self.psks[0];
            format!("SSID '{}'", if p.ssid.is_empty() { "*" } else { &p.ssid })
        } else {
            format!("{} keyring entries", self.psks.len())
        };
        Some(format!(
            "{label} ({} TK, {} GTK, {} handshake{})",
            self.active_tks.len(),
            self.active_gtks.len(),
            self.handshakes_captured,
            if self.handshakes_captured == 1 {
                ""
            } else {
                "s"
            }
        ))
    }

    fn insert_manual_and_active_tk(&mut self, key: (MacAddr, MacAddr), tk: SessionTk) {
        insert_bounded_fifo(
            &mut self.manual_tks,
            &mut self.manual_tk_order,
            MAX_ACTIVE_EAPOL_TKS,
            key,
            tk.clone(),
            |old| old.zeroize(),
        );
        self.insert_active_tk(key, tk);
    }

    /// Registers a known 128-bit temporal key (CCMP-128 or GCMP-128) directly.
    pub fn register_tk(&mut self, bssid: MacAddr, sta: MacAddr, tk: [u8; 16]) {
        self.insert_manual_and_active_tk((bssid, sta), SessionTk::Key128(tk));
    }

    /// Registers a known 256-bit temporal key (GCMP-256) directly.
    pub fn register_tk_256(&mut self, bssid: MacAddr, sta: MacAddr, tk: [u8; 32]) {
        self.insert_manual_and_active_tk((bssid, sta), SessionTk::Key256(tk));
    }

    /// Observes an unencrypted Data/QoS-Data MPDU (without FCS or `F_DATAPAD`) for EAPOL-Key handshakes.
    pub fn observe_mpdu(&mut self, mpdu: &[u8], bssid: Option<MacAddr>, sta: Option<MacAddr>) {
        if mpdu.len() < 32 {
            return;
        }
        let Some(hdr_range) = mpdu_hdr_probe(mpdu) else {
            return;
        };
        let hdr_len = hdr_range.start;
        let payload = &mpdu[hdr_len..];
        // LLC/SNAP EAPOL header (AA AA 03 00 00 00 88 8E) + min EAPOL-Key body (99 bytes)
        if payload.len() < 8 + 99
            || payload[..8] != [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8E]
        {
            return;
        }
        self.observe_eapol_bytes(&payload[8..], bssid, sta);
    }

    /// Processes an EAPOL-Key payload (post LLC/SNAP header) for M1, M2, M3, or Group Key M1.
    pub fn observe_eapol_bytes(
        &mut self,
        eapol: &[u8],
        bssid: Option<MacAddr>,
        sta: Option<MacAddr>,
    ) {
        if eapol.len() < 99 || eapol[1] != 3 {
            return; // Not EAPOL-Key (type 3)
        }
        let eapol_body_len = usize::from(u16::from_be_bytes([eapol[2], eapol[3]]));
        let eapol_total = 4 + eapol_body_len;
        if eapol_total > eapol.len() || eapol_total < 99 {
            return;
        }
        let key_info = u16::from_be_bytes([eapol[5], eapol[6]]);
        let key_len = u16::from_be_bytes([eapol[7], eapol[8]]);
        let key_version = key_info & 0x0007;
        let key_pairwise = (key_info & 0x0008) != 0;
        let key_install = (key_info & 0x0040) != 0;
        let key_ack = (key_info & 0x0080) != 0;
        let key_mic = (key_info & 0x0100) != 0;
        let key_secure = (key_info & 0x0200) != 0;
        let encr_key_data = (key_info & 0x1000) != 0;

        let Ok(nonce): Result<[u8; 32], _> = eapol[17..49].try_into() else {
            return;
        };
        let (Some(ap_mac), Some(sta_mac)) = (bssid, sta) else {
            return;
        };

        if key_pairwise && key_ack && !key_mic && !key_install && !self.psks.is_empty() {
            // EAPOL Message 1 (AP -> STA): captures ANonce and advertised Key Length (e.g. 32 for GCMP-256)
            self.insert_pending_anonce((ap_mac, sta_mac), nonce, key_len);
        } else if key_pairwise
            && !key_ack
            && key_mic
            && (!key_secure || self.active_tks.contains_key(&(ap_mac, sta_mac)))
            && nonce != [0u8; 32]
            && !self.psks.is_empty()
            && let Some((anonce, m1_key_len)) =
                self.pending_anonces.get(&(ap_mac, sta_mac)).copied()
        {
            // EAPOL Message 2 (STA -> AP): verifies KCK MIC against candidate PMKs
            // Supports WPA2-PSK (HMAC-SHA1), AKM 6/FT (AES-128-CMAC), and SAE/OWE/GCMP-256 (CMAC / HMAC-SHA256 / KDF-512).
            let rx_mic = &eapol[81..97];
            let mut zeroed_eapol = eapol[..eapol_total].to_vec();
            zeroed_eapol[81..97].fill(0);

            let m2_ctx = EapolM2Context {
                ap_mac,
                sta_mac,
                anonce: &anonce,
                snonce: &nonce,
                zeroed_eapol: &zeroed_eapol,
                rx_mic,
                key_version,
                m2_key_len: key_len,
                m1_key_len,
            };

            let mut matched = None;
            for entry in &self.psks {
                if let Some((pt_keys, tk)) = verify_eapol_m2_candidate(&entry.pmk, &m2_ctx) {
                    matched = Some((pt_keys, tk));
                    break;
                }
            }
            if let Some((pt_keys, tk)) = matched {
                if let Some((mut old_a, _)) = self.pending_anonces.remove(&(ap_mac, sta_mac)) {
                    zeroize_slice(&mut old_a);
                }
                self.pending_order.retain(|k| k != &(ap_mac, sta_mac));
                self.insert_active_ptk_keys((ap_mac, sta_mac), pt_keys);
                self.insert_active_tk((ap_mac, sta_mac), tk);
                self.handshakes_captured = self.handshakes_captured.saturating_add(1);
            }
        } else if key_ack
            && key_mic
            && encr_key_data
            && ((key_pairwise && key_install) || (!key_pairwise && !key_install))
            && let Some(pt_keys) = self.active_ptk_keys.get(&(ap_mac, sta_mac)).cloned()
        {
            // EAPOL Message 3 or Group Key M1 (AP -> STA): verify MIC with KCK, then unwrap GTK KDE.
            let rx_mic = &eapol[81..97];
            let mut zeroed_eapol = eapol[..eapol_total].to_vec();
            zeroed_eapol[81..97].fill(0);
            if verify_eapol_mic(&pt_keys.kck, key_version, &zeroed_eapol, rx_mic) {
                let allow_256_gtk = matches!(
                    self.active_tks.get(&(ap_mac, sta_mac)),
                    Some(SessionTk::Key256(_))
                );
                let key_data_len = usize::from(u16::from_be_bytes([eapol[97], eapol[98]]));
                if 99 + key_data_len <= eapol_total
                    && let Some(mut unwrapped) =
                        aes_key_unwrap(&pt_keys.kek, &eapol[99..99 + key_data_len])
                {
                    let kdes = parse_kdes_from_key_data(&unwrapped, allow_256_gtk);
                    if let Some((key_id, gtk)) = kdes.gtk {
                        self.insert_active_gtk(ap_mac, key_id, gtk);
                    }
                    if let Some((_, mut igtk)) = kdes.igtk {
                        igtk.zeroize();
                    }
                    zeroize_slice(&mut unwrapped);
                }
            }
        }
    }

    /// Attempts to decrypt a protected Data MPDU using only the exact `(bssid, sta)` TK pair.
    pub fn try_decrypt_mpdu_exact(
        &self,
        mpdu: &[u8],
        bssid: MacAddr,
        sta: MacAddr,
    ) -> Option<Vec<u8>> {
        if self.active_tks.is_empty() || mpdu.len() < 32 {
            return None;
        }
        self.active_tks
            .get(&(bssid, sta))
            .and_then(|tk| tk.try_decrypt_mpdu(mpdu))
    }

    /// Attempts to decrypt a protected Data MPDU (without FCS or `F_DATAPAD`) using an active PTK.
    pub fn try_decrypt_mpdu(
        &self,
        mpdu: &[u8],
        bssid: Option<MacAddr>,
        sta: Option<MacAddr>,
    ) -> Option<Vec<u8>> {
        if self.active_tks.is_empty() || mpdu.len() < 32 {
            return None;
        }
        if sta.is_none() && (mpdu[4] & 0x01) != 0 {
            return None;
        }
        if let (Some(bss), Some(s)) = (bssid, sta) {
            return self
                .active_tks
                .get(&(bss, s))
                .and_then(|tk| tk.try_decrypt_mpdu(mpdu));
        }
        for (&(bss, _), tk) in &self.active_tks {
            if bssid.is_some_and(|fb| fb != bss) {
                continue;
            }
            if let Some(pt) = tk.try_decrypt_mpdu(mpdu) {
                return Some(pt);
            }
        }
        None
    }

    /// Attempts to decrypt a protected raw Radiotap frame using active PTK (CCMP/GCMP-128/GCMP-256) or BSSID GTK.
    pub fn try_decrypt_frame(&self, raw_radiotap_frame: &[u8]) -> Option<(Vec<u8>, String)> {
        self.try_decrypt_frame_with_cipher(raw_radiotap_frame)
            .map(|(pt, summary, _)| (pt, summary))
    }

    /// Attempts to decrypt a protected raw Radiotap frame, also returning the cipher suite label
    /// (`CCMP-128`, `GCMP-128`, or `GCMP-256`).
    pub fn try_decrypt_frame_with_cipher(
        &self,
        raw_radiotap_frame: &[u8],
    ) -> Option<(Vec<u8>, String, &'static str)> {
        if self.active_tks.is_empty() && self.active_gtks.is_empty() {
            return None;
        }
        let rt = crate::radiotap_ext::parse_radiotap(raw_radiotap_frame).ok()?;
        let mpdu_with_fcs = raw_radiotap_frame.get(rt.header_len..)?;
        if mpdu_with_fcs.len() < 32 {
            return None;
        }
        let mpdu_raw = if rt.has_fcs_at_end && mpdu_with_fcs.len() >= 14 {
            &mpdu_with_fcs[..mpdu_with_fcs.len() - 4]
        } else {
            mpdu_with_fcs
        };
        let mpdu_owned = crate::ieee80211::strip_mpdu_datapad(mpdu_raw, rt.has_datapad);
        let mpdu: &[u8] = &mpdu_owned;
        let frame =
            crate::ieee80211::parse_80211_frame_with_radiotap(raw_radiotap_frame, rt, 0, None)
                .ok()?;
        if !frame.protected
            || !matches!(
                frame.kind,
                crate::model::FrameKind::Data | crate::model::FrameKind::Management
            )
        {
            return None;
        }
        let format_summary = |pt: &[u8]| -> String {
            if frame.kind == crate::model::FrameKind::Management {
                format!("Protected {} ({}B)", frame.subtype.label(), pt.len())
            } else {
                summarize_llc_payload(pt)
            }
        };

        let is_group_frame = frame
            .receiver
            .is_some_and(|r| r.is_broadcast() || r.is_multicast());
        let mpdu_key_id = mpdu_hdr_probe(mpdu)
            .and_then(|r| mpdu.get(r.start + 3))
            .map(|b| (b >> 6) & 0x03);
        if is_group_frame
            && frame.kind == crate::model::FrameKind::Data
            && let Some(bss) = frame.bssid
        {
            if let Some(kid) = mpdu_key_id
                && let Some(gtk) = self.active_gtks.get(&(bss, kid))
                && let Some((pt, cipher)) = gtk.try_decrypt_mpdu_with_cipher(mpdu)
            {
                let summary = format_summary(&pt);
                return Some((pt, summary, cipher));
            }
            for ((b, kid), gtk) in &self.active_gtks {
                if *b == bss
                    && Some(*kid) != mpdu_key_id
                    && let Some((pt, cipher)) = gtk.try_decrypt_mpdu_with_cipher(mpdu)
                {
                    let summary = format_summary(&pt);
                    return Some((pt, summary, cipher));
                }
            }
        }

        if !is_group_frame {
            if let (Some(bss), Some(sta)) = (frame.bssid, frame.station_mac) {
                if let Some(tk) = self.active_tks.get(&(bss, sta))
                    && let Some((pt, cipher)) = tk.try_decrypt_mpdu_with_cipher(mpdu)
                {
                    let summary = format_summary(&pt);
                    return Some((pt, summary, cipher));
                }
            } else {
                for ((bss, _), tk) in &self.active_tks {
                    if frame.bssid.is_none_or(|fb| fb == *bss)
                        && let Some((pt, cipher)) = tk.try_decrypt_mpdu_with_cipher(mpdu)
                    {
                        let summary = format_summary(&pt);
                        return Some((pt, summary, cipher));
                    }
                }
            }
        }
        if is_group_frame && frame.kind == crate::model::FrameKind::Data && frame.bssid.is_none() {
            for gtk in self.active_gtks.values() {
                if let Some((pt, cipher)) = gtk.try_decrypt_mpdu_with_cipher(mpdu) {
                    let summary = format_summary(&pt);
                    return Some((pt, summary, cipher));
                }
            }
        }
        None
    }
}

impl Drop for Wpa2Decryptor {
    fn drop(&mut self) {
        self.clear_keys();
    }
}
