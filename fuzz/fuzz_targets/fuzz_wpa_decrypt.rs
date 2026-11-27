// SPDX-License-Identifier: GPL-3.0-or-later
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use wifi_core::{
    crypto_wpa::{Wpa2Decryptor, aes_key_unwrap, decrypt_ccmp_mpdu, decrypt_gcmp_mpdu},
    model::MacAddr,
};

// Precompute PMK once so fuzzing never spends CPU on 4,096-round PBKDF2-HMAC-SHA1 per input.
static BASE_DECRYPTOR: LazyLock<Wpa2Decryptor> = LazyLock::new(|| {
    let mut d = Wpa2Decryptor::default();
    // Deterministic precomputed 256-bit PMK for fuzzing EAPOL M1/M2/M3/GK-M1 transitions
    let _ = d.add_pmk_hex(
        "FuzzLab",
        "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
    );
    d
});

fuzz_target!(|data: &[u8]| {
    let tk16 = [0x42u8; 16];
    let tk32 = [0x24u8; 32];
    let _ = decrypt_ccmp_mpdu(data, &tk16);
    let _ = decrypt_gcmp_mpdu(data, &tk16);
    let _ = decrypt_gcmp_mpdu(data, &tk32);
    let _ = aes_key_unwrap(&tk16, data);

    let mut dec = BASE_DECRYPTOR.clone();
    let bssid = MacAddr([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
    let sta = MacAddr([0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE]);
    dec.register_tk(bssid, sta, tk16);

    // Feed slices as sequential MPDUs/EAPOL frames so M1 -> M2 -> M3 -> GK-M1 transitions are reachable
    for chunk in data.split(|&b| b == 0xFF).take(4) {
        if !chunk.is_empty() {
            dec.observe_mpdu(chunk, Some(bssid), Some(sta));
            dec.observe_eapol_bytes(chunk, Some(bssid), Some(sta));
            let _ = dec.try_decrypt_mpdu(chunk, Some(bssid), Some(sta));
        }
    }
    let _ = dec.try_decrypt_frame(data);
});
