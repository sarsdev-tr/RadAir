// SPDX-License-Identifier: GPL-3.0-or-later

use super::decryptor::parse_gtk_from_key_data;
use super::primitives::zeroize_slice;
use super::*;
use crate::model::MacAddr;

#[test]
fn verifies_fips180_sha1_rfc6070_pbkdf2_and_fips197_aes128() {
    // FIPS 180-4 SHA-1("abc")
    assert_eq!(
        sha1(b"abc"),
        [
            0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50,
            0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d
        ]
    );

    // RFC 6070 PBKDF2-HMAC-SHA1("password", "salt", 4096, dkLen=20)
    let pmk = pbkdf2_hmac_sha1("password", "salt", 4096);
    assert_eq!(
        pmk[..20],
        [
            0x4b, 0x00, 0x79, 0x01, 0xb7, 0x65, 0x48, 0x9a, 0xbe, 0xad, 0x49, 0xd9, 0x26, 0xf7,
            0x21, 0xd0, 0x65, 0xa4, 0x29, 0xc1
        ]
    );

    // FIPS 197 Appendix B AES-128 test vector
    let key = [
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f,
        0x3c,
    ];
    let pt = [
        0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37, 0x07,
        0x34,
    ];
    let expected_ct = [
        0x39, 0x25, 0x84, 0x1d, 0x02, 0xdc, 0x09, 0xfb, 0xdc, 0x11, 0x85, 0x97, 0x19, 0x6a, 0x0b,
        0x32,
    ];
    assert_eq!(aes128_encrypt_block(&key, &pt), expected_ct);
}

#[test]
fn eapol_4way_handshake_derives_tk_and_decrypts_ccmp_payload() {
    let ap = MacAddr([0xAA, 0xBB, 0xCC, 0x00, 0x00, 0x01]);
    let sta = MacAddr([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
    let ssid = "Lab-WPA2";
    let pass = "secretpass123";
    let anonce = [0x11u8; 32];
    let snonce = [0x22u8; 32];

    let mut decryptor = Wpa2Decryptor::default();
    decryptor.set_passphrase(ssid, pass);

    // Build M1 (AP -> STA, FromDS=1, QoS Data)
    let mut m1 = vec![
        0x88, 0x02, 0x00, 0x00, // QoS Data, FromDS
    ];
    m1.extend_from_slice(&sta.0); // Addr1 (DA=STA)
    m1.extend_from_slice(&ap.0); // Addr2 (BSSID=AP)
    m1.extend_from_slice(&ap.0); // Addr3
    m1.extend_from_slice(&[0x10, 0x00]); // Seq 1
    m1.extend_from_slice(&[0x00, 0x00]); // QoS
    m1.extend_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8E]);
    let mut eapol1 = vec![0u8; 99];
    eapol1[0] = 2; // 802.1X-2004
    eapol1[1] = 3; // EAPOL-Key
    eapol1[2..4].copy_from_slice(&95u16.to_be_bytes());
    eapol1[4] = 2; // RSN Key Descriptor
    eapol1[5..7].copy_from_slice(&0x008Au16.to_be_bytes()); // ACK=1, MIC=0
    eapol1[17..49].copy_from_slice(&anonce);
    m1.extend_from_slice(&eapol1);
    decryptor.observe_mpdu(&m1, Some(ap), Some(sta));

    // Build M2 (STA -> AP, ToDS=1, QoS Data) with real KCK HMAC-SHA1 MIC
    let pmk = pbkdf2_hmac_sha1(pass, ssid, 4_096);
    let ptk = derive_ptk(&pmk, ap, sta, &anonce, &snonce);
    let mut m2 = vec![0x88, 0x01, 0x00, 0x00]; // QoS Data, ToDS
    m2.extend_from_slice(&ap.0); // Addr1 (BSSID=AP)
    m2.extend_from_slice(&sta.0); // Addr2 (SA=STA)
    m2.extend_from_slice(&ap.0); // Addr3
    m2.extend_from_slice(&[0x20, 0x00]);
    m2.extend_from_slice(&[0x00, 0x00]);
    m2.extend_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8E]);
    let mut eapol2 = vec![0u8; 99];
    eapol2[0] = 2;
    eapol2[1] = 3;
    eapol2[2..4].copy_from_slice(&95u16.to_be_bytes());
    eapol2[4] = 2;
    eapol2[5..7].copy_from_slice(&0x010Au16.to_be_bytes()); // ACK=0, MIC=1
    eapol2[17..49].copy_from_slice(&snonce);
    let mic = hmac_sha1(&ptk[..16], &eapol2);
    eapol2[81..97].copy_from_slice(&mic[..16]);
    m2.extend_from_slice(&eapol2);
    decryptor.observe_mpdu(&m2, Some(ap), Some(sta));

    assert_eq!(decryptor.handshakes_captured, 1);
    assert_eq!(decryptor.active_key_count(), 1);

    // Encrypt a CCMP QoS-Data IPv4 ICMP packet and decrypt via Radiotap wrapper
    let mut mac_hdr = vec![0x88, 0x41, 0x00, 0x00]; // Protected=1, ToDS=1, QoS Data
    mac_hdr.extend_from_slice(&ap.0);
    mac_hdr.extend_from_slice(&sta.0);
    mac_hdr.extend_from_slice(&ap.0);
    mac_hdr.extend_from_slice(&[0x30, 0x00]); // Seq 3
    mac_hdr.extend_from_slice(&[0x00, 0x00]); // QoS TID 0

    let mut llc_ipv4 = vec![0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00];
    let mut ipv4 = vec![0u8; 28];
    ipv4[0] = 0x45;
    ipv4[9] = 1; // ICMP
    ipv4[12..16].copy_from_slice(&[192, 168, 1, 50]);
    ipv4[16..20].copy_from_slice(&[8, 8, 8, 8]);
    llc_ipv4.extend_from_slice(&ipv4);

    let mut tk = [0u8; 16];
    tk.copy_from_slice(&ptk[32..48]);
    let enc_mpdu = encrypt_ccmp_mpdu(
        &mac_hdr,
        [0x05, 0x00, 0x00, 0x20, 0, 0, 0, 0],
        &llc_ipv4,
        &tk,
    )
    .expect("encrypt CCMP");

    let mut raw_rt = vec![0u8, 0, 8, 0, 0, 0, 0, 0];
    raw_rt.extend_from_slice(&enc_mpdu);

    let (pt_out, summary) = decryptor
        .try_decrypt_frame(&raw_rt)
        .expect("decrypt CCMP frame with derived TK");
    assert_eq!(pt_out, llc_ipv4);
    assert!(summary.contains("IPv4/ICMP 192.168.1.50 -> 8.8.8.8"));

    // Corrupt ciphertext byte -> MIC check rejects
    let mut bad_rt = raw_rt.clone();
    bad_rt[8 + 26 + 8 + 2] ^= 0xFF;
    assert!(decryptor.try_decrypt_frame(&bad_rt).is_none());

    // An established session can mark M2 secure during key renewal.
    decryptor.observe_mpdu(&m1, Some(ap), Some(sta));
    let next_nonce = [0x33; 32];
    eapol2[17..49].copy_from_slice(&next_nonce);
    eapol2[5..7].copy_from_slice(&0x030Au16.to_be_bytes());
    eapol2[81..97].fill(0);
    let next_ptk = derive_ptk(&pmk, ap, sta, &anonce, &next_nonce);
    let next_mic = hmac_sha1(&next_ptk[..16], &eapol2);
    eapol2[81..97].copy_from_slice(&next_mic[..16]);
    m2.truncate(m2.len() - eapol2.len());
    m2.extend_from_slice(&eapol2);
    decryptor.observe_mpdu(&m2, Some(ap), Some(sta));
    assert_eq!(decryptor.handshakes_captured, 2);
}

#[test]
fn bounds_pending_anonces_and_active_tks_under_floods() {
    let mut dec = Wpa2Decryptor::default();
    dec.set_passphrase("TestNet", "secret1234");
    let bssid = MacAddr([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);

    for i in 0..(MAX_PENDING_EAPOL_HANDSHAKES + 128) {
        let b = (i as u32).to_be_bytes();
        let sta = MacAddr([0x02, b[0], b[1], b[2], b[3], 0xAA]);
        let mut m1 = vec![0x88, 0x02, 0, 0];
        m1.extend_from_slice(&sta.0);
        m1.extend_from_slice(&bssid.0);
        m1.extend_from_slice(&bssid.0);
        m1.extend_from_slice(&[0x10, 0x00, 0x00, 0x00]);
        m1.extend_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8E]);
        let mut eapol1 = vec![0u8; 99];
        eapol1[0] = 2;
        eapol1[1] = 3;
        eapol1[2..4].copy_from_slice(&95u16.to_be_bytes());
        eapol1[4] = 2;
        eapol1[5..7].copy_from_slice(&0x008Au16.to_be_bytes());
        eapol1[17..49].fill((i & 0xFF) as u8);
        m1.extend_from_slice(&eapol1);
        dec.observe_mpdu(&m1, Some(bssid), Some(sta));
        dec.register_tk(bssid, sta, [0xAB; 16]);
    }

    assert_eq!(dec.pending_anonces.len(), MAX_PENDING_EAPOL_HANDSHAKES);
    assert_eq!(dec.active_key_count(), MAX_ACTIVE_EAPOL_TKS);
}

#[test]
fn verifies_fips180_sha256_fips197_aes256_and_gcmp128_gcmp256_roundtrip() {
    // FIPS 180-4 SHA-256("abc")
    assert_eq!(
        sha256(b"abc"),
        [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad
        ]
    );

    // FIPS 197 Appendix C.3 AES-256 vector
    let key256: [u8; 32] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ];
    let pt: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];
    let expected_ct: [u8; 16] = [
        0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60,
        0x89,
    ];
    assert_eq!(aes256_encrypt_block(&key256, &pt), expected_ct);

    // IEEE 802.11 GCMP-128 & GCMP-256 MPDU encrypt/decrypt + tamper rejection + multi-key keyring
    let ap = MacAddr([0xAA, 0xBB, 0xCC, 0x10, 0x20, 0x30]);
    let sta = MacAddr([0x02, 0x44, 0x55, 0x66, 0x77, 0x88]);
    let mut mac_hdr = vec![0x88, 0x41, 0x00, 0x00];
    mac_hdr.extend_from_slice(&ap.0);
    mac_hdr.extend_from_slice(&sta.0);
    mac_hdr.extend_from_slice(&ap.0);
    mac_hdr.extend_from_slice(&[0x40, 0x00, 0x00, 0x00]);
    let llc_ipv6 = vec![0xAA, 0xAA, 0x03, 0, 0, 0, 0x86, 0xDD, 0x60, 0, 0, 0];

    let tk128 = [0x42u8; 16];
    let gcmp128 = encrypt_gcmp_mpdu(&mac_hdr, [7, 0, 0, 0x20, 0, 0, 0, 0], &llc_ipv6, &tk128)
        .expect("encrypt GCMP-128");
    assert_eq!(
        decrypt_gcmp_mpdu(&gcmp128, &tk128).as_deref(),
        Some(llc_ipv6.as_slice())
    );

    let gcmp256 = encrypt_gcmp_mpdu(&mac_hdr, [8, 0, 0, 0x20, 0, 0, 0, 0], &llc_ipv6, &key256)
        .expect("encrypt GCMP-256");
    assert_eq!(
        decrypt_gcmp_mpdu(&gcmp256, &key256).as_deref(),
        Some(llc_ipv6.as_slice())
    );
    let mut tampered = gcmp256.clone();
    tampered[mac_hdr.len() + 8] ^= 0x01;
    assert!(decrypt_gcmp_mpdu(&tampered, &key256).is_none());

    let mut rt_gcmp256 = vec![0u8, 0, 8, 0, 0, 0, 0, 0];
    rt_gcmp256.extend_from_slice(&gcmp256);

    let mut dec = Wpa2Decryptor::default();
    assert!(dec.add_passphrase("NetA", "password1111"));
    assert!(dec.add_passphrase("NetB", "password2222"));
    assert!(dec.add_pmk_hex("WPA3-PMK", &"ab".repeat(32)));
    assert_eq!(dec.psk_count(), 3);
    dec.register_tk_256(ap, sta, key256);
    let (out_pt, summary) = dec
        .try_decrypt_frame(&rt_gcmp256)
        .expect("decrypt GCMP-256");
    assert_eq!(out_pt, llc_ipv6);
    assert!(summary.contains("IPv6"));
}

#[test]
fn verifies_aes128_decrypt_rfc3394_unwrap_eapol_gcmp256_tk_and_m3_gtk_broadcast() {
    // FIPS 197 AES-128 decrypt inverse test + RFC 3394 Section 4.1 128-bit KEK/Key Wrap vector
    let kek: [u8; 16] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f,
    ];
    let pt: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];
    let enc = aes128_encrypt_block(&kek, &pt);
    assert_eq!(aes128_decrypt_block(&kek, &enc), pt);

    let wrapped = aes_key_wrap(&kek, &pt).expect("RFC 3394 wrap");
    assert_eq!(
        wrapped,
        [
            0x1f, 0xa6, 0x8b, 0x0a, 0x81, 0x12, 0xb4, 0x47, 0xae, 0xf3, 0x4b, 0xd8, 0xfb, 0x5a,
            0x7b, 0x82, 0x9d, 0x3e, 0x86, 0x23, 0x71, 0xd2, 0xcf, 0xe5
        ]
    );
    assert_eq!(
        aes_key_unwrap(&kek, &wrapped).as_deref(),
        Some(pt.as_slice())
    );
    let mut bad_wrap = wrapped;
    bad_wrap[0] ^= 0xFF;
    assert!(aes_key_unwrap(&kek, &bad_wrap).is_none());

    // RFC 4493 §4 AES-128-CMAC vectors
    let cmac_key = [
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f,
        0x3c,
    ];
    assert_eq!(
        aes128_cmac(&cmac_key, &[]),
        [
            0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28, 0x7f, 0xa3, 0x7d, 0x12, 0x9b, 0x75,
            0x67, 0x46,
        ]
    );
    let msg16 = [
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17,
        0x2a,
    ];
    assert_eq!(
        aes128_cmac(&cmac_key, &msg16),
        [
            0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44, 0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a,
            0x28, 0x7c,
        ]
    );
    let msg40 = [
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17,
        0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf,
        0x8e, 0x51, 0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11,
    ];
    assert_eq!(
        aes128_cmac(&cmac_key, &msg40),
        [
            0xdf, 0xa6, 0x67, 0x47, 0xde, 0x9a, 0xe6, 0x30, 0x30, 0xca, 0x32, 0x61, 0x14, 0x97,
            0xc8, 0x27,
        ]
    );

    // EAPOL M1 (key_len=32) -> M2 (key_len=0 per IEEE 802.11, key_version=0 SAE/HMAC-SHA256) GCMP-256 TK derivation
    let ap = MacAddr([0xAA, 0xBB, 0xCC, 0x30, 0x40, 0x50]);
    let sta = MacAddr([0x02, 0x66, 0x77, 0x88, 0x99, 0xAA]);
    let anonce = [0x31u8; 32];
    let snonce = [0x42u8; 32];
    let pmk = [0x5Au8; 32];
    let ptk256 = derive_ptk_sha256_512(&pmk, ap, sta, &anonce, &snonce);

    let mut dec = Wpa2Decryptor::default();
    assert!(dec.add_pmk_hex("WPA3-256", &"5a".repeat(32)));

    let mut m1 = vec![0x88, 0x02, 0, 0];
    m1.extend_from_slice(&sta.0);
    m1.extend_from_slice(&ap.0);
    m1.extend_from_slice(&ap.0);
    m1.extend_from_slice(&[0x10, 0x00, 0, 0]);
    m1.extend_from_slice(&[0xAA, 0xAA, 0x03, 0, 0, 0, 0x88, 0x8E]);
    let mut eapol1 = vec![0u8; 99];
    eapol1[0] = 2;
    eapol1[1] = 3;
    eapol1[2..4].copy_from_slice(&95u16.to_be_bytes());
    eapol1[4] = 2;
    eapol1[5..7].copy_from_slice(&0x0088u16.to_be_bytes()); // key_version=0, ACK=1
    eapol1[7..9].copy_from_slice(&32u16.to_be_bytes());
    eapol1[17..49].copy_from_slice(&anonce);
    m1.extend_from_slice(&eapol1);
    dec.observe_mpdu(&m1, Some(ap), Some(sta));

    let mut m2 = vec![0x88, 0x01, 0, 0];
    m2.extend_from_slice(&ap.0);
    m2.extend_from_slice(&sta.0);
    m2.extend_from_slice(&ap.0);
    m2.extend_from_slice(&[0x20, 0x00, 0, 0]);
    m2.extend_from_slice(&[0xAA, 0xAA, 0x03, 0, 0, 0, 0x88, 0x8E]);
    let mut eapol2 = vec![0u8; 99];
    eapol2[0] = 2;
    eapol2[1] = 3;
    eapol2[2..4].copy_from_slice(&95u16.to_be_bytes());
    eapol2[4] = 2;
    eapol2[5..7].copy_from_slice(&0x0108u16.to_be_bytes()); // key_version=0, MIC=1
    eapol2[7..9].copy_from_slice(&0u16.to_be_bytes()); // real supplicants set M2 key_len = 0
    eapol2[17..49].copy_from_slice(&snonce);
    let mic2 = hmac_sha256(&ptk256[..16], &eapol2);
    eapol2[81..97].copy_from_slice(&mic2[..16]);
    m2.extend_from_slice(&eapol2);
    dec.observe_mpdu(&m2, Some(ap), Some(sta));
    assert_eq!(dec.active_key_count(), 1);

    // Key Descriptor Version 3 (AES-128-CMAC) with M2 key_len=0 & TKIP 32B GTK rejection under 16B CCMP PTK
    let ap3 = MacAddr([0xAA, 0xBB, 0xCC, 0x40, 0x50, 0x60]);
    let ptk_cmac = derive_ptk_sha256(&pmk, ap3, sta, &anonce, &snonce);
    let mut cmac_dec = Wpa2Decryptor::default();
    assert!(cmac_dec.add_pmk_hex("AKM6", &"5a".repeat(32)));
    let mut m1_v3 = m1.clone();
    m1_v3[10..16].copy_from_slice(&ap3.0);
    m1_v3[16..22].copy_from_slice(&ap3.0);
    let e1_off = 26 + 8;
    m1_v3[e1_off + 5..e1_off + 7].copy_from_slice(&0x008Bu16.to_be_bytes()); // key_version=3, ACK=1
    m1_v3[e1_off + 7..e1_off + 9].copy_from_slice(&16u16.to_be_bytes());
    cmac_dec.observe_mpdu(&m1_v3, Some(ap3), Some(sta));

    let mut e2_v3 = vec![0u8; 99];
    e2_v3[0] = 2;
    e2_v3[1] = 3;
    e2_v3[2..4].copy_from_slice(&95u16.to_be_bytes());
    e2_v3[4] = 2;
    e2_v3[5..7].copy_from_slice(&0x010Bu16.to_be_bytes()); // key_version=3, MIC=1
    e2_v3[17..49].copy_from_slice(&snonce);
    let cmac_mic = aes128_cmac(ptk_cmac[..16].try_into().unwrap(), &e2_v3);
    e2_v3[81..97].copy_from_slice(&cmac_mic);
    let mut m2_v3 = m2[..26 + 8].to_vec();
    m2_v3[4..10].copy_from_slice(&ap3.0);
    m2_v3[16..22].copy_from_slice(&ap3.0);
    m2_v3.extend_from_slice(&e2_v3);
    cmac_dec.observe_mpdu(&m2_v3, Some(ap3), Some(sta));
    assert_eq!(cmac_dec.active_key_count(), 1);
    let mut tkip_gtk_kde = vec![0xDD, 38, 0x00, 0x0F, 0xAC, 0x01, 0x01, 0x00];
    tkip_gtk_kde.extend_from_slice(&[0x11u8; 32]);
    assert!(parse_gtk_from_key_data(&tkip_gtk_kde, false).is_none());
    assert!(parse_gtk_from_key_data(&tkip_gtk_kde, true).is_some());
    assert!(parse_hex_bytes("bad0011zz").is_none());

    // Encrypt GCMP-256 MPDU using auto-derived 32-byte TK[32..64]
    let mut hdr = vec![0x88, 0x41, 0, 0];
    hdr.extend_from_slice(&ap.0);
    hdr.extend_from_slice(&sta.0);
    hdr.extend_from_slice(&ap.0);
    hdr.extend_from_slice(&[0x30, 0x00, 0, 0]);
    let payload = vec![0xAA, 0xAA, 0x03, 0, 0, 0, 0x08, 0x06, 0, 1];
    let enc_mpdu =
        encrypt_gcmp_mpdu(&hdr, [9, 0, 0, 0x20, 0, 0, 0, 0], &payload, &ptk256[32..64]).unwrap();
    let mut rt = vec![0u8, 0, 8, 0, 0, 0, 0, 0];
    rt.extend_from_slice(&enc_mpdu);
    let (pt_out, summary) = dec.try_decrypt_frame(&rt).expect("auto GCMP-256 decrypt");
    assert_eq!(pt_out, payload);
    assert!(summary.contains("ARP"));

    // EAPOL M3 with RFC 3394 encrypted GTK KDE (16-byte CCMP GTK) + broadcast frame decryption
    let gtk128: [u8; 16] = [0x99u8; 16];
    let mut key_data = vec![0xDD, 22, 0x00, 0x0F, 0xAC, 0x01, 0x01, 0x00];
    key_data.extend_from_slice(&gtk128);
    let wrapped_kd = aes_key_wrap(ptk256[16..32].try_into().unwrap(), &key_data).unwrap();

    let mut m3 = vec![0x88, 0x02, 0, 0];
    m3.extend_from_slice(&sta.0);
    m3.extend_from_slice(&ap.0);
    m3.extend_from_slice(&ap.0);
    m3.extend_from_slice(&[0x40, 0x00, 0, 0]);
    m3.extend_from_slice(&[0xAA, 0xAA, 0x03, 0, 0, 0, 0x88, 0x8E]);
    let mut eapol3 = vec![0u8; 99 + wrapped_kd.len()];
    eapol3[0] = 2;
    eapol3[1] = 3;
    eapol3[2..4].copy_from_slice(&((95 + wrapped_kd.len()) as u16).to_be_bytes());
    eapol3[4] = 2;
    eapol3[5..7].copy_from_slice(&0x13CBu16.to_be_bytes()); // ACK|MIC|Install|Secure|EncrKeyData
    eapol3[17..49].copy_from_slice(&anonce);
    eapol3[97..99].copy_from_slice(&(wrapped_kd.len() as u16).to_be_bytes());
    eapol3[99..].copy_from_slice(&wrapped_kd);
    // Forged / unauthenticated M3 with all-zero MIC must be rejected.
    let mut forged_m3 = m3.clone();
    forged_m3.extend_from_slice(&eapol3);
    dec.observe_mpdu(&forged_m3, Some(ap), Some(sta));
    assert_eq!(dec.active_gtk_count(), 0);

    let m3_mic = aes128_cmac(ptk256[..16].try_into().unwrap(), &eapol3);
    eapol3[81..97].copy_from_slice(&m3_mic);
    m3.extend_from_slice(&eapol3);
    dec.observe_mpdu(&m3, Some(ap), Some(sta));
    assert_eq!(dec.active_gtk_count(), 1);

    let mut bcast_hdr = vec![0x88, 0x42, 0, 0]; // FromDS=1, Protected=1
    bcast_hdr.extend_from_slice(&[0xFF; 6]); // Addr1 broadcast
    bcast_hdr.extend_from_slice(&ap.0); // Addr2 BSSID
    bcast_hdr.extend_from_slice(&ap.0); // Addr3 SA
    bcast_hdr.extend_from_slice(&[0x50, 0x00, 0, 0]);
    let enc_bcast =
        encrypt_ccmp_mpdu(&bcast_hdr, [1, 0, 0, 0x20, 0, 0, 0, 0], &payload, &gtk128).unwrap();
    let mut rt_bcast = vec![0u8, 0, 8, 0, 0, 0, 0, 0];
    rt_bcast.extend_from_slice(&enc_bcast);
    let (bcast_pt, bcast_sum) = dec
        .try_decrypt_frame(&rt_bcast)
        .expect("decrypt broadcast CCMP frame via unwrapped GTK");
    assert_eq!(bcast_pt, payload);
    assert!(bcast_sum.contains("ARP"));
}

#[test]
fn verifies_rfc4231_hmac_sha256_and_streaming_sha256_hasher() {
    let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
    let expected: [u8; 32] = [
        0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75,
        0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec,
        0x38, 0x43,
    ];
    assert_eq!(mac, expected);

    let payload =
        b"RadAir streaming SHA-256 test across multiple 64-byte boundaries and odd tails!";
    let mut h = Sha256Hasher::new();
    for chunk in payload.chunks(7) {
        h.update(chunk);
    }
    assert_eq!(h.finalize(), sha256(payload));
}

#[test]
fn verifies_wpa3_sae_akm8_cmac_keyver0_group_key_m1_rotation_and_redacted_debug() {
    let ap = MacAddr([0xAA, 0xBB, 0xCC, 0x77, 0x88, 0x99]);
    let sta = MacAddr([0x02, 0x77, 0x66, 0x55, 0x44, 0x33]);
    let anonce = [0x61u8; 32];
    let snonce = [0x72u8; 32];
    let pmk = [0x9Cu8; 32];
    let ptk = derive_ptk_sha256(&pmk, ap, sta, &anonce, &snonce);

    let mut dec = Wpa2Decryptor::default();
    assert!(dec.add_pmk_hex("SAE-AKM8", &"9c".repeat(32)));

    // Debug output must never leak secret PMK/TK bytes
    let dbg = format!("{dec:?}");
    assert!(!dbg.contains(&"9c".repeat(8)));

    // EAPOL M1 (pairwise=1, ack=1, key_version=0, key_len=16)
    let mut m1 = vec![0x88, 0x02, 0, 0];
    m1.extend_from_slice(&sta.0);
    m1.extend_from_slice(&ap.0);
    m1.extend_from_slice(&ap.0);
    m1.extend_from_slice(&[0x10, 0x00, 0, 0]);
    m1.extend_from_slice(&[0xAA, 0xAA, 0x03, 0, 0, 0, 0x88, 0x8E]);
    let mut eapol1 = vec![0u8; 99];
    eapol1[0] = 2;
    eapol1[1] = 3;
    eapol1[2..4].copy_from_slice(&95u16.to_be_bytes());
    eapol1[4] = 2;
    eapol1[5..7].copy_from_slice(&0x0088u16.to_be_bytes());
    eapol1[7..9].copy_from_slice(&16u16.to_be_bytes());
    eapol1[17..49].copy_from_slice(&anonce);
    m1.extend_from_slice(&eapol1);
    dec.observe_mpdu(&m1, Some(ap), Some(sta));

    // EAPOL M2 (pairwise=1, mic=1, key_version=0) using AES-128-CMAC (WPA3-SAE AKM 8)
    let mut m2 = vec![0x88, 0x01, 0, 0];
    m2.extend_from_slice(&ap.0);
    m2.extend_from_slice(&sta.0);
    m2.extend_from_slice(&ap.0);
    m2.extend_from_slice(&[0x20, 0x00, 0, 0]);
    m2.extend_from_slice(&[0xAA, 0xAA, 0x03, 0, 0, 0, 0x88, 0x8E]);
    let mut eapol2 = vec![0u8; 99];
    eapol2[0] = 2;
    eapol2[1] = 3;
    eapol2[2..4].copy_from_slice(&95u16.to_be_bytes());
    eapol2[4] = 2;
    eapol2[5..7].copy_from_slice(&0x0108u16.to_be_bytes());
    eapol2[17..49].copy_from_slice(&snonce);
    let cmac_mic = aes128_cmac(ptk[..16].try_into().unwrap(), &eapol2);
    eapol2[81..97].copy_from_slice(&cmac_mic);
    m2.extend_from_slice(&eapol2);
    dec.observe_mpdu(&m2, Some(ap), Some(sta));
    assert_eq!(dec.active_key_count(), 1);
    assert_eq!(dec.handshakes_captured, 1);

    // Group Key Handshake M1 (pairwise=0, install=0, ack=1, mic=1, secure=1, enc_key_data=1)
    // rotating two concurrent GTKs with KeyID=1 and KeyID=2.
    let kek: [u8; 16] = ptk[16..32].try_into().unwrap();
    let kck: [u8; 16] = ptk[..16].try_into().unwrap();
    let gtk1 = [0xA1u8; 16];
    let gtk2 = [0xB2u8; 16];
    for (kid, gtk_bytes) in [(1u8, gtk1), (2u8, gtk2)] {
        let mut kd = vec![0xDD, 22, 0x00, 0x0F, 0xAC, 0x01, kid, 0x00];
        kd.extend_from_slice(&gtk_bytes);
        let wrapped = aes_key_wrap(&kek, &kd).unwrap();

        let mut gk = vec![0x88, 0x02, 0, 0];
        gk.extend_from_slice(&sta.0);
        gk.extend_from_slice(&ap.0);
        gk.extend_from_slice(&ap.0);
        gk.extend_from_slice(&[0x30, 0x00, 0, 0]);
        gk.extend_from_slice(&[0xAA, 0xAA, 0x03, 0, 0, 0, 0x88, 0x8E]);
        let mut eapol_gk = vec![0u8; 99 + wrapped.len()];
        eapol_gk[0] = 2;
        eapol_gk[1] = 3;
        eapol_gk[2..4].copy_from_slice(&((95 + wrapped.len()) as u16).to_be_bytes());
        eapol_gk[4] = 2;
        eapol_gk[5..7].copy_from_slice(&0x1380u16.to_be_bytes()); // pairwise=0, install=0, ack=1, mic=1, secure=1, encr=1
        eapol_gk[97..99].copy_from_slice(&(wrapped.len() as u16).to_be_bytes());
        eapol_gk[99..].copy_from_slice(&wrapped);
        let gk_mic = aes128_cmac(&kck, &eapol_gk);
        eapol_gk[81..97].copy_from_slice(&gk_mic);
        gk.extend_from_slice(&eapol_gk);
        dec.observe_mpdu(&gk, Some(ap), Some(sta));
    }
    assert_eq!(dec.active_gtk_count(), 2);

    // Decrypt broadcast frames encrypted under KeyID 1 and KeyID 2 using matching ext_iv KeyID bits
    let payload = vec![0xAA, 0xAA, 0x03, 0, 0, 0, 0x08, 0x06, 0, 1];
    for (kid, gtk_bytes) in [(1u8, gtk1), (2u8, gtk2)] {
        let mut bcast_hdr = vec![0x08, 0x42, 0, 0]; // Non-QoS Data, FromDS=1, Protected=1
        bcast_hdr.extend_from_slice(&[0xFF; 6]);
        bcast_hdr.extend_from_slice(&ap.0);
        bcast_hdr.extend_from_slice(&ap.0);
        bcast_hdr.extend_from_slice(&[0x50, 0x00]);
        let enc = encrypt_ccmp_mpdu(
            &bcast_hdr,
            [1, 0, 0, 0x20 | (kid << 6), 0, 0, 0, 0],
            &payload,
            &gtk_bytes,
        )
        .unwrap();
        let mut rt = vec![0u8, 0, 8, 0, 0, 0, 0, 0];
        rt.extend_from_slice(&enc);
        let (pt_out, _) = dec.try_decrypt_frame(&rt).expect("decrypt GTK KeyID");
        assert_eq!(pt_out, payload);
    }

    // Non-QoS Data frame with Order bit (0x8000) preserves Order in CCMP AAD and roundtrips
    let mut order_hdr = vec![0x08, 0xC2, 0, 0];
    order_hdr.extend_from_slice(&sta.0);
    order_hdr.extend_from_slice(&ap.0);
    order_hdr.extend_from_slice(&ap.0);
    order_hdr.extend_from_slice(&[0x60, 0x00]);
    let tk16: [u8; 16] = ptk[32..48].try_into().unwrap();
    let enc_order =
        encrypt_ccmp_mpdu(&order_hdr, [2, 0, 0, 0x20, 0, 0, 0, 0], &payload, &tk16).unwrap();
    assert_eq!(
        decrypt_ccmp_mpdu(&enc_order, &tk16).as_deref(),
        Some(payload.as_slice())
    );

    dec.clear_keys();
    assert!(!dec.has_configured_psk());
}

#[test]
fn zeroize_slice_wipes_key_material_buffer() {
    let mut secret = [0xA5u8; 32];
    zeroize_slice(&mut secret);
    assert_eq!(secret, [0u8; 32]);
}

#[test]
fn ccmp256_80211w_mfp_deauth_bip_mmie_and_igtk_extraction_work() {
    let ap = MacAddr([0xAA, 0xBB, 0xCC, 0x11, 0x22, 0x33]);
    let sta = MacAddr([0x10, 0x20, 0x30, 0x40, 0x50, 0x60]);

    // 1. CCMP-256 Data roundtrip + tamper rejection
    let tk256 = [0x42u8; 32];
    let mut data_hdr = vec![0x08, 0x02, 0, 0];
    data_hdr.extend_from_slice(&sta.0);
    data_hdr.extend_from_slice(&ap.0);
    data_hdr.extend_from_slice(&ap.0);
    data_hdr.extend_from_slice(&[0x10, 0x00]);
    let llc = vec![0xAA, 0xAA, 0x03, 0, 0, 0, 0x08, 0x06, 0, 1];
    let mut enc256 = encrypt_ccmp256_mpdu(&data_hdr, [1, 0, 0, 0x20, 0, 0, 0, 0], &llc, &tk256)
        .expect("encrypt ccmp256");
    assert_eq!(decrypt_ccmp256_mpdu(&enc256, &tk256), Some(llc.clone()));
    enc256[36] ^= 0x01;
    assert_eq!(decrypt_ccmp256_mpdu(&enc256, &tk256), None);

    // 2. Protected 802.11w Unicast Deauth decryption through Wpa2Decryptor
    let mut dec = Wpa2Decryptor::default();
    dec.register_tk_256(ap, sta, tk256);
    let mut deauth_hdr = vec![0xC0, 0x00, 0, 0]; // Management Deauth (subtype 12)
    deauth_hdr.extend_from_slice(&sta.0);
    deauth_hdr.extend_from_slice(&ap.0);
    deauth_hdr.extend_from_slice(&ap.0);
    deauth_hdr.extend_from_slice(&[0x20, 0x00]);
    let reason = [0x07, 0x00];
    let enc_deauth =
        encrypt_ccmp256_mpdu(&deauth_hdr, [2, 0, 0, 0x20, 0, 0, 0, 0], &reason, &tk256)
            .expect("encrypt protected deauth");
    let mut rt_deauth = vec![0u8, 0, 8, 0, 0, 0, 0, 0];
    rt_deauth.extend_from_slice(&enc_deauth);
    let (pt_mgmt, summary, cipher) = dec
        .try_decrypt_frame_with_cipher(&rt_deauth)
        .expect("decrypt protected 802.11w deauth");
    assert_eq!(pt_mgmt, reason);
    assert_eq!(cipher, "CCMP-256");
    assert!(summary.contains("Protected Deauth"));

    // 3. BIP-CMAC-128 MMIE verification on broadcast Deauth
    let igtk = [0x99u8; 16];
    let mut bip_deauth = vec![0xC0, 0x00, 0, 0];
    bip_deauth.extend_from_slice(&[0xFF; 6]);
    bip_deauth.extend_from_slice(&ap.0);
    bip_deauth.extend_from_slice(&ap.0);
    bip_deauth.extend_from_slice(&[0x30, 0x00]);
    bip_deauth.extend_from_slice(&[0x03, 0x00]); // reason code
    bip_deauth.extend_from_slice(&[0x4C, 16, 0x04, 0x00, 1, 0, 0, 0, 0, 0]);
    bip_deauth.extend_from_slice(&[0u8; 8]);
    let mut bip_msg = vec![bip_deauth[0], bip_deauth[1] & 0xC7];
    bip_msg.extend_from_slice(&bip_deauth[4..22]);
    bip_msg.extend_from_slice(&bip_deauth[24..bip_deauth.len() - 8]);
    bip_msg.extend_from_slice(&[0u8; 8]);
    let mic = aes128_cmac(&igtk, &bip_msg);
    let len = bip_deauth.len();
    bip_deauth[len - 8..].copy_from_slice(&mic[..8]);
    assert!(verify_bip_cmac128_mmie(&bip_deauth, &igtk));
    bip_deauth[len - 1] ^= 0xFF;
    assert!(!verify_bip_cmac128_mmie(&bip_deauth, &igtk));

    // 4. Key Data IGTK KDE parsing alongside GTK
    let mut kd = vec![0xDD, 22, 0x00, 0x0F, 0xAC, 0x01, 0x01, 0x00];
    kd.extend_from_slice(&[0x11u8; 16]);
    kd.extend_from_slice(&[
        0xDD, 28, 0x00, 0x0F, 0xAC, 0x09, 0x04, 0x00, 1, 0, 0, 0, 0, 0,
    ]);
    kd.extend_from_slice(&igtk);
    let parsed_kdes = parse_kdes_from_key_data(&kd, false);
    assert!(parsed_kdes.gtk.is_some());
    assert_eq!(parsed_kdes.igtk.map(|(id, _)| id), Some(4));
}

#[test]
fn verifies_independent_nist_gcm_ieee_prf384_and_openssl_ccmp_gcmp_vectors() {
    use super::primitives::{AesExpandedKey, gcm_gctr_with_key, ghash};

    // 1. NIST SP 800-38D Test Case 4 (AES-128-GCM with AAD + 60B plaintext)
    let key = parse_hex_bytes("feffe9928665731c6d6a8f9467308308").unwrap();
    let iv = parse_hex_bytes("cafebabefacedbaddecaf888").unwrap();
    let aad = parse_hex_bytes("feedfacedeadbeeffeedfacedeadbeefabaddad2").unwrap();
    let pt = parse_hex_bytes(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
         1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
    )
    .unwrap();
    let expected_ct = parse_hex_bytes(
        "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e\
         21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
    )
    .unwrap();
    let expected_tag = parse_hex_bytes("5bc94fbc3221a5db94fae95ae7121a47").unwrap();

    let exp = AesExpandedKey::from_key(&key).unwrap();
    let h = exp.encrypt_block(&[0u8; 16]);
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(&iv);
    j0[15] = 1;
    let mut ct = pt.clone();
    gcm_gctr_with_key(&exp, j0, &mut ct);
    assert_eq!(ct, expected_ct);
    let s = ghash(h, &aad, &ct);
    let e_j0 = exp.encrypt_block(&j0);
    let mut tag = [0u8; 16];
    for i in 0..16 {
        tag[i] = s[i] ^ e_j0[i];
    }
    assert_eq!(&tag[..], expected_tag.as_slice());

    // 2. IEEE 802.11i PRF-384 vector cross-checked against Python hmac/sha1
    let pmk: [u8; 32] =
        parse_hex_bytes("0dc0d6eb90555ed6419756b9a15ec3e3209b63df707dd508d14581f8982721af")
            .unwrap()
            .try_into()
            .unwrap();
    let aa = [0xA0, 0xF3, 0xC1, 0x12, 0x23, 0x34];
    let spa = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    let expected_ptk = parse_hex_bytes(
        "7366a72022006e6e28062f46ff65421c79ca4ca7120011cf228f9e459bae6e8d43dea2bca4091dc1d15ebee63da1db0e",
    )
    .unwrap();
    assert_eq!(
        &derive_ptk(&pmk, MacAddr(aa), MacAddr(spa), &[0xAA; 32], &[0xBB; 32])[..],
        expected_ptk.as_slice()
    );

    // 3. Independently encrypted (OpenSSL AESCCM / AESGCM) 802.11 MPDUs decrypted by RadAir
    let tk: [u8; 16] = parse_hex_bytes("c0c1c2c3c4c5c6c7c8c9cacbcccdcecf")
        .unwrap()
        .try_into()
        .unwrap();
    let expected_mpdu_pt =
        parse_hex_bytes("aaaa0300000008004500001c0001000040117cce7f0000017f000001").unwrap();
    let ccmp_mpdu = parse_hex_bytes(
        "08410000a0f3c1122334001122334455a0f3c112233410000100002000000000\
         52f9de3e5bcf52901fda86edd579286329e67914ffa58760ac9766ee0c1c8230d9d8b721",
    )
    .unwrap();
    let gcmp_mpdu = parse_hex_bytes(
        "08410000a0f3c1122334001122334455a0f3c112233410000100002000000000\
         ba39b7b7ec9eb5994f6d57088dfc11ebe894507a575eeab8cf2c72da894a3f7e2523c6dcc7d8362db603c073",
    )
    .unwrap();
    assert_eq!(
        decrypt_ccmp_mpdu(&ccmp_mpdu, &tk),
        Some(expected_mpdu_pt.clone())
    );
    assert_eq!(
        decrypt_gcmp_mpdu(&gcmp_mpdu, &tk),
        Some(expected_mpdu_pt.clone())
    );

    // Confirm broadcast try_decrypt_mpdu & try_decrypt_frame_with_cipher skip pairwise TKs
    let mut dec = Wpa2Decryptor::default();
    dec.register_tk(MacAddr(aa), MacAddr(spa), tk);
    let mut bcast_mpdu = ccmp_mpdu.clone();
    bcast_mpdu[4..10].copy_from_slice(&[0xFF; 6]);
    assert!(
        dec.try_decrypt_mpdu(&bcast_mpdu, Some(MacAddr(aa)), None)
            .is_none()
    );

    // Even if a multicast data MPDU were valid under a pairwise TK, frame decryption must never
    // fall back to pairwise TKs when no matching GTK exists.
    let mut mcast_hdr = vec![0x08, 0x42, 0x00, 0x00]; // ToDS=0, FromDS=1 (Addr1=RA/DA, Addr2=BSSID, Addr3=SA)
    mcast_hdr.extend_from_slice(&[0x01, 0x00, 0x5E, 0x00, 0x00, 0x01]);
    mcast_hdr.extend_from_slice(&aa);
    mcast_hdr.extend_from_slice(&aa);
    mcast_hdr.extend_from_slice(&[0x20, 0x00]);
    let enc_mcast = encrypt_ccmp_mpdu(
        &mcast_hdr,
        [1, 0, 0, 0x20, 0, 0, 0, 0],
        &expected_mpdu_pt,
        &tk,
    )
    .unwrap();
    let mut rt_mcast = vec![0u8, 0, 8, 0, 0, 0, 0, 0];
    rt_mcast.extend_from_slice(&enc_mcast);
    assert!(
        dec.try_decrypt_frame_with_cipher(&rt_mcast).is_none(),
        "multicast frame without GTK must not fall back to pairwise TKs"
    );
}

#[test]
fn constant_time_eq_zeroize_string_and_unicast_no_fallback() {
    assert!(ct_eq(b"radair-tag", b"radair-tag"));
    assert!(!ct_eq(b"radair-tag", b"radair-tah"));
    assert!(!ct_eq(b"short", b"longer"));

    let mut secret = String::with_capacity(64);
    secret.push_str("super-secret-passphrase");
    zeroize_string(&mut secret);
    assert!(secret.is_empty());

    // A known-station unicast frame that fails its exact (BSSID, STA) TK must not brute-force sibling TKs.
    let ap = MacAddr([0x02, 0x10, 0x00, 0x00, 0x00, 0x01]);
    let sta_a = MacAddr([0x02, 0x20, 0x00, 0x00, 0x00, 0x01]);
    let sta_b = MacAddr([0x02, 0x20, 0x00, 0x00, 0x00, 0x02]);
    let tk_b = [0x42u8; 16];
    let mut hdr = vec![0x08, 0x41, 0, 0];
    hdr.extend_from_slice(&ap.0);
    hdr.extend_from_slice(&sta_a.0);
    hdr.extend_from_slice(&ap.0);
    hdr.extend_from_slice(&[0x10, 0x00]);
    let enc = encrypt_ccmp_mpdu(&hdr, [1, 0, 0, 0x20, 0, 0, 0, 0], b"hello", &tk_b).unwrap();
    let mut rt = vec![0u8, 0, 8, 0, 0, 0, 0, 0];
    rt.extend_from_slice(&enc);

    let mut dec = Wpa2Decryptor::default();
    dec.register_tk(ap, sta_b, tk_b);
    assert!(dec.try_decrypt_mpdu(&enc, Some(ap), Some(sta_a)).is_none());
    assert!(dec.try_decrypt_frame_with_cipher(&rt).is_none());
}
