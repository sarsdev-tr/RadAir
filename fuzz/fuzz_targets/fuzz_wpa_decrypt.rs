// SPDX-License-Identifier: GPL-3.0-or-later
#![no_main]

use libfuzzer_sys::fuzz_target;
use wifi_core::{
    crypto_wpa::{Wpa2Decryptor, aes_key_unwrap, decrypt_ccmp_mpdu, decrypt_gcmp_mpdu},
    model::MacAddr,
};

fuzz_target!(|data: &[u8]| {
    let tk16 = [0x42u8; 16];
    let tk32 = [0x24u8; 32];
    let _ = decrypt_ccmp_mpdu(data, &tk16);
    let _ = decrypt_gcmp_mpdu(data, &tk16);
    let _ = decrypt_gcmp_mpdu(data, &tk32);
    let _ = aes_key_unwrap(&tk16, data);

    let mut dec = Wpa2Decryptor::default();
    let bssid = MacAddr([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
    let sta = MacAddr([0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE]);
    dec.set_passphrase("TestSSID", "radair2026");
    dec.register_tk(bssid, sta, tk16);
    dec.observe_mpdu(data, Some(bssid), Some(sta));
    let _ = dec.try_decrypt_frame(data);
});
