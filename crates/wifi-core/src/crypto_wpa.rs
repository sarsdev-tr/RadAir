// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure-Rust IEEE 802.11i/802.11be WPA2/WPA3 key derivation (PBKDF2-HMAC-SHA1 + PRF-384 + KDF-SHA256-384/512 + RFC 3394 AES-KW)
//! and CCMP-128 / GCMP-128 / GCMP-256 decryption.
//!
//! Zero external crypto crates are used so workspace dependency locking stays self-contained.

use std::collections::{BTreeMap, VecDeque};

use crate::model::MacAddr;

/// Maximum pending (ANonce-bearing) EAPOL-Key M1 state entries retained to bound memory under floods.
pub const MAX_PENDING_EAPOL_HANDSHAKES: usize = 2_048;

/// Maximum derived temporal keys retained concurrently in [`Wpa2Decryptor`].
pub const MAX_ACTIVE_EAPOL_TKS: usize = 2_048;

fn sha1_compress_padded(padded: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    for block in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (idx, word) in h.iter().enumerate() {
        out[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Computes SHA-1 digest per FIPS 180-4 (uses stack scratch for short blocks such as PBKDF2-HMAC-SHA1).
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let bit_len = (data.len() as u64).wrapping_mul(8);
    if data.len() <= 247 {
        let mut stack = [0u8; 256];
        stack[..data.len()].copy_from_slice(data);
        stack[data.len()] = 0x80;
        let mut plen = data.len() + 1;
        while (plen % 64) != 56 {
            plen += 1;
        }
        stack[plen..plen + 8].copy_from_slice(&bit_len.to_be_bytes());
        return sha1_compress_padded(&stack[..plen + 8]);
    }

    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    sha1_compress_padded(&padded)
}

/// Computes HMAC-SHA1 per RFC 2104 (zero-allocation stack path for inputs <= 128 bytes).
pub fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let digest = sha1(key);
        k_block[..20].copy_from_slice(&digest);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let inner_hash = if data.len() <= 128 {
        let mut inner = [0u8; 64 + 128];
        for (dst, &b) in inner[..64].iter_mut().zip(k_block.iter()) {
            *dst = b ^ 0x36;
        }
        inner[64..64 + data.len()].copy_from_slice(data);
        sha1(&inner[..64 + data.len()])
    } else {
        let mut inner = Vec::with_capacity(64 + data.len());
        for &b in &k_block {
            inner.push(b ^ 0x36);
        }
        inner.extend_from_slice(data);
        sha1(&inner)
    };

    let mut outer = [0u8; 64 + 20];
    for (dst, &b) in outer[..64].iter_mut().zip(k_block.iter()) {
        *dst = b ^ 0x5C;
    }
    outer[64..84].copy_from_slice(&inner_hash);
    k_block.fill(0);
    std::hint::black_box(&k_block);
    sha1(&outer)
}

/// Derives a 32-byte WPA2-PSK PMK using PBKDF2-HMAC-SHA1 (standard 4,096 iterations).
pub fn pbkdf2_hmac_sha1(passphrase: &str, ssid: &str, iterations: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    let pass_bytes = passphrase.as_bytes();
    let ssid_bytes = ssid.as_bytes();
    let rounds = iterations.max(1);

    let (b1, b2) = out.split_at_mut(20);
    for (block_idx, dest) in [(1u32, b1), (2u32, b2)] {
        let mut init = Vec::with_capacity(ssid_bytes.len() + 4);
        init.extend_from_slice(ssid_bytes);
        init.extend_from_slice(&block_idx.to_be_bytes());
        let mut u = hmac_sha1(pass_bytes, &init);
        let mut t = u;
        for _ in 1..rounds {
            u = hmac_sha1(pass_bytes, &u);
            for (dst, src) in t.iter_mut().zip(u.iter()) {
                *dst ^= *src;
            }
        }
        let copy_len = dest.len();
        dest.copy_from_slice(&t[..copy_len]);
    }
    out
}

/// Derives 48-byte PTK (`KCK[0..16] || KEK[16..32] || TK[32..48]`) via IEEE 802.11i PRF-384.
pub fn derive_ptk(
    pmk: &[u8; 32],
    aa: MacAddr,
    spa: MacAddr,
    anonce: &[u8; 32],
    snonce: &[u8; 32],
) -> [u8; 48] {
    let (mac1, mac2) = if aa.0 <= spa.0 {
        (aa.0, spa.0)
    } else {
        (spa.0, aa.0)
    };
    let (n1, n2) = if anonce <= snonce {
        (anonce, snonce)
    } else {
        (snonce, anonce)
    };

    const LABEL: &[u8] = b"Pairwise key expansion";
    let mut buf = Vec::with_capacity(LABEL.len() + 1 + 12 + 64 + 1);
    buf.extend_from_slice(LABEL);
    buf.push(0x00);
    buf.extend_from_slice(&mac1);
    buf.extend_from_slice(&mac2);
    buf.extend_from_slice(n1);
    buf.extend_from_slice(n2);
    buf.push(0x00);

    let mut prf = [0u8; 60];
    let counter_pos = buf.len() - 1;
    for i in 0u8..3u8 {
        buf[counter_pos] = i;
        let digest = hmac_sha1(pmk, &buf);
        prf[usize::from(i) * 20..usize::from(i) * 20 + 20].copy_from_slice(&digest);
    }

    let mut ptk = [0u8; 48];
    ptk.copy_from_slice(&prf[..48]);
    ptk
}

#[rustfmt::skip]
const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const AES_RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

#[inline]
fn xtime(b: u8) -> u8 {
    (b << 1) ^ (((b >> 7) & 1) * 0x1b)
}

fn aes128_key_schedule(key: &[u8; 16]) -> [[u8; 16]; 11] {
    let mut w = [[0u8; 4]; 44];
    for i in 0..4 {
        w[i] = [key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]];
    }
    for i in 4..44 {
        let mut temp = w[i - 1];
        if i % 4 == 0 {
            temp = [
                AES_SBOX[usize::from(temp[1])] ^ AES_RCON[i / 4 - 1],
                AES_SBOX[usize::from(temp[2])],
                AES_SBOX[usize::from(temp[3])],
                AES_SBOX[usize::from(temp[0])],
            ];
        }
        for j in 0..4 {
            w[i][j] = w[i - 4][j] ^ temp[j];
        }
    }

    let mut round_keys = [[0u8; 16]; 11];
    for r in 0..11 {
        for c in 0..4 {
            round_keys[r][4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);
        }
    }
    round_keys
}

fn aes128_encrypt_with_rk(rk: &[[u8; 16]; 11], input: &[u8; 16]) -> [u8; 16] {
    let mut state = *input;
    for (s, k) in state.iter_mut().zip(rk[0].iter()) {
        *s ^= *k;
    }

    for (round, round_key) in rk.iter().enumerate().skip(1) {
        for b in &mut state {
            *b = AES_SBOX[usize::from(*b)];
        }
        // ShiftRows (column-major layout)
        let s1 = state[1];
        state[1] = state[5];
        state[5] = state[9];
        state[9] = state[13];
        state[13] = s1;

        state.swap(2, 10);
        state.swap(6, 14);

        let s15 = state[15];
        state[15] = state[11];
        state[11] = state[7];
        state[7] = state[3];
        state[3] = s15;

        if round < 10 {
            for col in 0..4 {
                let idx = col * 4;
                let a0 = state[idx];
                let a1 = state[idx + 1];
                let a2 = state[idx + 2];
                let a3 = state[idx + 3];
                let t = a0 ^ a1 ^ a2 ^ a3;
                state[idx] ^= t ^ xtime(a0 ^ a1);
                state[idx + 1] ^= t ^ xtime(a1 ^ a2);
                state[idx + 2] ^= t ^ xtime(a2 ^ a3);
                state[idx + 3] ^= t ^ xtime(a3 ^ a0);
            }
        }

        for (s, k) in state.iter_mut().zip(round_key.iter()) {
            *s ^= *k;
        }
    }

    state
}

/// Encrypts a single 16-byte block with AES-128 per FIPS 197.
pub fn aes128_encrypt_block(key: &[u8; 16], input: &[u8; 16]) -> [u8; 16] {
    let rk = aes128_key_schedule(key);
    aes128_encrypt_with_rk(&rk, input)
}

fn cmac_dbl(block: [u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut carry = 0u8;
    for i in (0..16).rev() {
        out[i] = (block[i] << 1) | carry;
        carry = (block[i] >> 7) & 1;
    }
    if (block[0] & 0x80) != 0 {
        out[15] ^= 0x87;
    }
    out
}

/// Computes 128-bit AES-128-CMAC per RFC 4493 (used by IEEE 802.11 Key Descriptor Version 3).
pub fn aes128_cmac(key: &[u8; 16], msg: &[u8]) -> [u8; 16] {
    let rk = aes128_key_schedule(key);
    let l = aes128_encrypt_with_rk(&rk, &[0u8; 16]);
    let k1 = cmac_dbl(l);
    let k2 = cmac_dbl(k1);

    let n = if msg.is_empty() {
        1
    } else {
        msg.len().div_ceil(16)
    };
    let last_complete = !msg.is_empty() && msg.len().is_multiple_of(16);

    let mut x = [0u8; 16];
    for chunk in msg.as_chunks::<16>().0.iter().take(n - 1) {
        for (xi, &mi) in x.iter_mut().zip(chunk.iter()) {
            *xi ^= mi;
        }
        x = aes128_encrypt_with_rk(&rk, &x);
    }

    let tail = &msg[(n - 1) * 16..];
    let mut m_last = [0u8; 16];
    if last_complete {
        for i in 0..16 {
            m_last[i] = tail[i] ^ k1[i];
        }
    } else {
        m_last[..tail.len()].copy_from_slice(tail);
        m_last[tail.len()] = 0x80;
        for i in 0..16 {
            m_last[i] ^= k2[i];
        }
    }

    for (xi, &mi) in x.iter_mut().zip(m_last.iter()) {
        *xi ^= mi;
    }
    aes128_encrypt_with_rk(&rk, &x)
}

#[rustfmt::skip]
const AES_INV_SBOX: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

#[inline]
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut res = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            res ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    res
}

fn aes128_decrypt_with_rk(rk: &[[u8; 16]; 11], input: &[u8; 16]) -> [u8; 16] {
    let mut state = *input;
    for (s, k) in state.iter_mut().zip(rk[10].iter()) {
        *s ^= *k;
    }

    for round in (0..10).rev() {
        // InvShiftRows
        let s13 = state[13];
        state[13] = state[9];
        state[9] = state[5];
        state[5] = state[1];
        state[1] = s13;

        state.swap(2, 10);
        state.swap(6, 14);

        let s3 = state[3];
        state[3] = state[7];
        state[7] = state[11];
        state[11] = state[15];
        state[15] = s3;

        for b in &mut state {
            *b = AES_INV_SBOX[usize::from(*b)];
        }

        for (s, k) in state.iter_mut().zip(rk[round].iter()) {
            *s ^= *k;
        }

        if round > 0 {
            for col in 0..4 {
                let idx = col * 4;
                let a0 = state[idx];
                let a1 = state[idx + 1];
                let a2 = state[idx + 2];
                let a3 = state[idx + 3];
                state[idx] =
                    gf_mul(0x0e, a0) ^ gf_mul(0x0b, a1) ^ gf_mul(0x0d, a2) ^ gf_mul(0x09, a3);
                state[idx + 1] =
                    gf_mul(0x09, a0) ^ gf_mul(0x0e, a1) ^ gf_mul(0x0b, a2) ^ gf_mul(0x0d, a3);
                state[idx + 2] =
                    gf_mul(0x0d, a0) ^ gf_mul(0x09, a1) ^ gf_mul(0x0e, a2) ^ gf_mul(0x0b, a3);
                state[idx + 3] =
                    gf_mul(0x0b, a0) ^ gf_mul(0x0d, a1) ^ gf_mul(0x09, a2) ^ gf_mul(0x0e, a3);
            }
        }
    }

    state
}

/// Decrypts a single 16-byte block with AES-128 per FIPS 197.
pub fn aes128_decrypt_block(key: &[u8; 16], input: &[u8; 16]) -> [u8; 16] {
    let rk = aes128_key_schedule(key);
    aes128_decrypt_with_rk(&rk, input)
}

/// Wraps an 8-byte-aligned key-data buffer with RFC 3394 AES-128 Key Wrap.
pub fn aes_key_wrap(kek: &[u8; 16], plaintext: &[u8]) -> Option<Vec<u8>> {
    if plaintext.len() < 16 || !plaintext.len().is_multiple_of(8) {
        return None;
    }
    let rk = aes128_key_schedule(kek);
    let n = plaintext.len() / 8;
    let mut a = [0xA6u8; 8];
    let mut r: Vec<[u8; 8]> = plaintext.as_chunks::<8>().0.to_vec();

    for j in 0u64..6 {
        for i in 1..=n {
            let mut block = [0u8; 16];
            block[0..8].copy_from_slice(&a);
            block[8..16].copy_from_slice(&r[i - 1]);
            let b = aes128_encrypt_with_rk(&rk, &block);
            let t = (n as u64) * j + (i as u64);
            let msb = u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]) ^ t;
            a = msb.to_be_bytes();
            r[i - 1].copy_from_slice(&b[8..16]);
        }
    }

    let mut out = Vec::with_capacity(8 + plaintext.len());
    out.extend_from_slice(&a);
    for chunk in r {
        out.extend_from_slice(&chunk);
    }
    Some(out)
}

/// Unwraps and authenticates RFC 3394 AES-128 Key Wrap data (used by EAPOL-Key M3/GTK KDEs).
pub fn aes_key_unwrap(kek: &[u8; 16], wrapped: &[u8]) -> Option<Vec<u8>> {
    if wrapped.len() < 24 || !wrapped.len().is_multiple_of(8) {
        return None;
    }
    let rk = aes128_key_schedule(kek);
    let n = wrapped.len() / 8 - 1;
    let mut a = [
        wrapped[0], wrapped[1], wrapped[2], wrapped[3], wrapped[4], wrapped[5], wrapped[6],
        wrapped[7],
    ];
    let mut r: Vec<[u8; 8]> = wrapped[8..].as_chunks::<8>().0.to_vec();

    for j in (0u64..6).rev() {
        for i in (1..=n).rev() {
            let t = (n as u64) * j + (i as u64);
            let a_xor = u64::from_be_bytes(a) ^ t;
            let mut block = [0u8; 16];
            block[0..8].copy_from_slice(&a_xor.to_be_bytes());
            block[8..16].copy_from_slice(&r[i - 1]);
            let b = aes128_decrypt_with_rk(&rk, &block);
            a.copy_from_slice(&b[0..8]);
            r[i - 1].copy_from_slice(&b[8..16]);
        }
    }

    if a != [0xA6u8; 8] {
        return None;
    }

    let mut out = Vec::with_capacity(n * 8);
    for chunk in r {
        out.extend_from_slice(&chunk);
    }
    Some(out)
}

fn ccmp_aad_and_nonce(mpdu: &[u8], iv: &[u8]) -> Option<(Vec<u8>, [u8; 13], usize)> {
    if mpdu.len() < 24 || iv.len() < 8 {
        return None;
    }
    let fc = u16::from_le_bytes([mpdu[0], mpdu[1]]);
    let frame_type = (fc >> 2) & 0x03;
    if frame_type != 2 {
        return None;
    }
    let to_ds = (fc & 0x0100) != 0;
    let from_ds = (fc & 0x0200) != 0;
    let subtype = (fc >> 4) & 0x0F;
    let is_qos = (subtype & 0x08) != 0;
    let order = (fc & 0x8000) != 0;

    let mut hdr_len = 24usize;
    if to_ds && from_ds {
        hdr_len += 6;
    }
    let qos_off = hdr_len;
    if is_qos {
        hdr_len += 2;
    }
    if is_qos && order {
        hdr_len += 4;
    }
    if mpdu.len() < hdr_len {
        return None;
    }

    // IEEE 802.11i CCMP AAD rules: mask subtype/retry/pwrmgt/moredata (and Order/+HTC on QoS); force Protected=1.
    let fc1_mask = if is_qos { 0x47 } else { 0xC7 };
    let mut aad = Vec::with_capacity(30);
    aad.push(mpdu[0] & 0x8F);
    aad.push((mpdu[1] & fc1_mask) | 0x40);
    aad.extend_from_slice(&mpdu[4..22]); // Addr1..Addr3
    aad.push(mpdu[22] & 0x0F); // FragNum preserved, SeqNum zeroed
    aad.push(0x00);
    if to_ds && from_ds {
        aad.extend_from_slice(&mpdu[24..30]); // Addr4
    }
    let priority = if is_qos {
        let tid = mpdu[qos_off] & 0x0F;
        aad.push(tid);
        aad.push(0x00);
        tid
    } else {
        0u8
    };

    // PN5..PN0 per IEEE 802.11 Table 12-5
    let mut nonce = [0u8; 13];
    nonce[0] = priority;
    nonce[1..7].copy_from_slice(&mpdu[10..16]); // Addr2
    nonce[7] = iv[7];
    nonce[8] = iv[6];
    nonce[9] = iv[5];
    nonce[10] = iv[4];
    nonce[11] = iv[1];
    nonce[12] = iv[0];

    Some((aad, nonce, hdr_len))
}

fn ccmp_cbc_mac_with_rk(rk: &[[u8; 16]; 11], nonce: &[u8; 13], aad: &[u8], pt: &[u8]) -> [u8; 8] {
    let mut b0 = [0u8; 16];
    b0[0] = 0x59; // Adata=1 (0x40) | ((M-2)/2 << 3 = 0x18) | (L-1 = 0x01)
    b0[1..14].copy_from_slice(nonce);
    let pt_len = pt.len() as u16;
    b0[14] = (pt_len >> 8) as u8;
    b0[15] = pt_len as u8;
    let mut x = aes128_encrypt_with_rk(rk, &b0);

    // Encode 2-byte big-endian AAD length + AAD + zero padding to 16B boundary.
    let aad_len = aad.len() as u16;
    let mut auth = Vec::with_capacity(2 + aad.len() + 32 + pt.len());
    auth.push((aad_len >> 8) as u8);
    auth.push(aad_len as u8);
    auth.extend_from_slice(aad);
    while !auth.len().is_multiple_of(16) {
        auth.push(0);
    }
    auth.extend_from_slice(pt);
    while !auth.len().is_multiple_of(16) {
        auth.push(0);
    }

    for blk in auth.as_chunks::<16>().0 {
        let mut inp = [0u8; 16];
        for (idx, (&xi, &bi)) in x.iter().zip(blk.iter()).enumerate() {
            inp[idx] = xi ^ bi;
        }
        x = aes128_encrypt_with_rk(rk, &inp);
    }

    let mut mic = [0u8; 8];
    mic.copy_from_slice(&x[..8]);
    mic
}

fn ccmp_ctr_crypt_with_rk(rk: &[[u8; 16]; 11], nonce: &[u8; 13], buf: &mut [u8]) {
    let mut a = [0u8; 16];
    a[0] = 0x01; // L-1 = 1
    a[1..14].copy_from_slice(nonce);

    for (blk_idx, chunk) in buf.chunks_mut(16).enumerate() {
        let ctr = (blk_idx + 1) as u16;
        a[14] = (ctr >> 8) as u8;
        a[15] = ctr as u8;
        let keystream = aes128_encrypt_with_rk(rk, &a);
        for (b, ks) in chunk.iter_mut().zip(keystream.iter()) {
            *b ^= *ks;
        }
    }
}

/// Decrypts an IEEE 802.11i CCMP-protected Data MPDU (without FCS) and verifies its 8-byte MIC.
pub fn decrypt_ccmp_mpdu(mpdu: &[u8], tk: &[u8; 16]) -> Option<Vec<u8>> {
    if mpdu.len() < 32 {
        return None;
    }
    let fc = u16::from_le_bytes([mpdu[0], mpdu[1]]);
    if (fc & 0x4000) == 0 {
        return None;
    }

    let (aad, nonce, hdr_len) = ccmp_aad_and_nonce(mpdu, mpdu.get(mpdu_hdr_probe(mpdu)?)?)?;
    // Ensure CCMP ExtIV bit (bit 5 of IV[3]) is set and at least 8B IV + 8B MIC exist.
    if mpdu.len() < hdr_len + 16 {
        return None;
    }
    let iv = &mpdu[hdr_len..hdr_len + 8];
    if (iv[3] & 0x20) == 0 {
        return None;
    }

    let enc_and_mic = &mpdu[hdr_len + 8..];
    if enc_and_mic.len() < 8 {
        return None;
    }
    let payload_len = enc_and_mic.len() - 8;
    if payload_len > 65_535 {
        return None;
    }
    let rk = aes128_key_schedule(tk);
    let mut pt = enc_and_mic[..payload_len].to_vec();
    ccmp_ctr_crypt_with_rk(&rk, &nonce, &mut pt);

    let mut a0 = [0u8; 16];
    a0[0] = 0x01;
    a0[1..14].copy_from_slice(&nonce);
    let s0 = aes128_encrypt_with_rk(&rk, &a0);
    let mut rx_mic = [0u8; 8];
    for (i, (&ct_m, &s0_i)) in enc_and_mic[payload_len..].iter().zip(s0.iter()).enumerate() {
        rx_mic[i] = ct_m ^ s0_i;
    }

    let expected_mic = ccmp_cbc_mac_with_rk(&rk, &nonce, &aad, &pt);
    if rx_mic == expected_mic {
        Some(pt)
    } else {
        None
    }
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Streaming incremental FIPS 180-4 SHA-256 hasher (constant O(1) memory).
#[derive(Debug, Clone)]
pub struct Sha256Hasher {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Default for Sha256Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256Hasher {
    pub fn new() -> Self {
        Self {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    fn compress_block(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = self.h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        self.h[0] = self.h[0].wrapping_add(a);
        self.h[1] = self.h[1].wrapping_add(b);
        self.h[2] = self.h[2].wrapping_add(c);
        self.h[3] = self.h[3].wrapping_add(d);
        self.h[4] = self.h[4].wrapping_add(e);
        self.h[5] = self.h[5].wrapping_add(f);
        self.h[6] = self.h[6].wrapping_add(g);
        self.h[7] = self.h[7].wrapping_add(hh);
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.saturating_add(data.len() as u64);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            let take = need.min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress_block(&block);
                self.buf_len = 0;
            }
        }
        let (blocks, tail) = data.as_chunks::<64>();
        for block in blocks {
            self.compress_block(block);
        }
        if !tail.is_empty() {
            self.buf[..tail.len()].copy_from_slice(tail);
            self.buf_len = tail.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            self.compress_block(&block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let final_block = self.buf;
        self.compress_block(&final_block);

        let mut out = [0u8; 32];
        for (i, word) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// Computes SHA-256 digest per FIPS 180-4 (used for AKM 6 / PSK-SHA256 / WPA3-SAE KDF).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256Hasher::new();
    hasher.update(data);
    hasher.finalize()
}

/// Computes HMAC-SHA256 per RFC 2104.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let digest = sha256(key);
        k_block[..32].copy_from_slice(&digest);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    for &b in &k_block {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(data);
    let inner_hash = sha256(&inner);

    let mut outer = Vec::with_capacity(64 + 32);
    for &b in &k_block {
        outer.push(b ^ 0x5C);
    }
    outer.extend_from_slice(&inner_hash);
    sha256(&outer)
}

/// IEEE 802.11i KDF-Hash-Length (SHA-256) deriving 48-byte PTK (AKM 6 / PSK-SHA256 / SAE-128).
pub fn derive_ptk_sha256(
    pmk: &[u8; 32],
    aa: MacAddr,
    spa: MacAddr,
    anonce: &[u8; 32],
    snonce: &[u8; 32],
) -> [u8; 48] {
    let full = derive_ptk_sha256_raw(pmk, aa, spa, anonce, snonce, 384);
    let mut out = [0u8; 48];
    out.copy_from_slice(&full[..48]);
    out
}

/// IEEE 802.11 KDF-Hash-512 (SHA-256) deriving 64-byte PTK (`KCK[0..16] || KEK[16..32] || TK[32..64]`)
/// for 256-bit GCMP-256 cipher suites.
pub fn derive_ptk_sha256_512(
    pmk: &[u8; 32],
    aa: MacAddr,
    spa: MacAddr,
    anonce: &[u8; 32],
    snonce: &[u8; 32],
) -> [u8; 64] {
    derive_ptk_sha256_raw(pmk, aa, spa, anonce, snonce, 512)
}

fn derive_ptk_sha256_raw(
    pmk: &[u8; 32],
    aa: MacAddr,
    spa: MacAddr,
    anonce: &[u8; 32],
    snonce: &[u8; 32],
    bit_len: u16,
) -> [u8; 64] {
    let (min_mac, max_mac) = if aa.0 <= spa.0 {
        (aa.0, spa.0)
    } else {
        (spa.0, aa.0)
    };
    let (min_nonce, max_nonce) = if anonce <= snonce {
        (anonce, snonce)
    } else {
        (snonce, anonce)
    };

    let mut out = [0u8; 64];
    let label = b"Pairwise key expansion";
    for ctr in 1u16..=2u16 {
        let mut msg = Vec::with_capacity(2 + label.len() + 76 + 2);
        msg.extend_from_slice(&ctr.to_le_bytes());
        msg.extend_from_slice(label);
        msg.extend_from_slice(&min_mac);
        msg.extend_from_slice(&max_mac);
        msg.extend_from_slice(min_nonce);
        msg.extend_from_slice(max_nonce);
        msg.extend_from_slice(&bit_len.to_le_bytes());
        let block = hmac_sha256(pmk, &msg);
        if ctr == 1 {
            out[0..32].copy_from_slice(&block);
        } else {
            out[32..64].copy_from_slice(&block);
        }
    }
    out
}

fn aes256_key_schedule(key: &[u8; 32]) -> [[u8; 16]; 15] {
    let mut w = [[0u8; 4]; 60];
    for i in 0..8 {
        w[i] = [key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]];
    }
    for i in 8..60 {
        let mut temp = w[i - 1];
        if i % 8 == 0 {
            temp = [
                AES_SBOX[usize::from(temp[1])] ^ AES_RCON[i / 8 - 1],
                AES_SBOX[usize::from(temp[2])],
                AES_SBOX[usize::from(temp[3])],
                AES_SBOX[usize::from(temp[0])],
            ];
        } else if i % 8 == 4 {
            temp = [
                AES_SBOX[usize::from(temp[0])],
                AES_SBOX[usize::from(temp[1])],
                AES_SBOX[usize::from(temp[2])],
                AES_SBOX[usize::from(temp[3])],
            ];
        }
        for j in 0..4 {
            w[i][j] = w[i - 8][j] ^ temp[j];
        }
    }
    let mut rk = [[0u8; 16]; 15];
    for r in 0..15 {
        for c in 0..4 {
            rk[r][4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);
        }
    }
    rk
}

fn aes256_encrypt_with_rk(rk: &[[u8; 16]; 15], input: &[u8; 16]) -> [u8; 16] {
    let mut state = *input;
    for (s, k) in state.iter_mut().zip(rk[0].iter()) {
        *s ^= *k;
    }
    for (round, round_key) in rk.iter().enumerate().skip(1) {
        for b in &mut state {
            *b = AES_SBOX[usize::from(*b)];
        }
        let s1 = state[1];
        state[1] = state[5];
        state[5] = state[9];
        state[9] = state[13];
        state[13] = s1;
        state.swap(2, 10);
        state.swap(6, 14);
        let s15 = state[15];
        state[15] = state[11];
        state[11] = state[7];
        state[7] = state[3];
        state[3] = s15;

        if round < 14 {
            for col in 0..4 {
                let idx = col * 4;
                let a0 = state[idx];
                let a1 = state[idx + 1];
                let a2 = state[idx + 2];
                let a3 = state[idx + 3];
                let t = a0 ^ a1 ^ a2 ^ a3;
                state[idx] ^= t ^ xtime(a0 ^ a1);
                state[idx + 1] ^= t ^ xtime(a1 ^ a2);
                state[idx + 2] ^= t ^ xtime(a2 ^ a3);
                state[idx + 3] ^= t ^ xtime(a3 ^ a0);
            }
        }
        for (s, k) in state.iter_mut().zip(round_key.iter()) {
            *s ^= *k;
        }
    }
    state
}

/// Encrypts a single 16-byte block with AES-256 per FIPS 197.
pub fn aes256_encrypt_block(key: &[u8; 32], input: &[u8; 16]) -> [u8; 16] {
    let rk = aes256_key_schedule(key);
    aes256_encrypt_with_rk(&rk, input)
}

enum AesExpandedKey {
    Aes128([[u8; 16]; 11]),
    Aes256([[u8; 16]; 15]),
}

impl AesExpandedKey {
    fn from_key(key: &[u8]) -> Option<Self> {
        if key.len() == 16 {
            let k: [u8; 16] = key.try_into().ok()?;
            Some(Self::Aes128(aes128_key_schedule(&k)))
        } else if key.len() == 32 {
            let k: [u8; 32] = key.try_into().ok()?;
            Some(Self::Aes256(aes256_key_schedule(&k)))
        } else {
            None
        }
    }

    fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        match self {
            Self::Aes128(rk) => aes128_encrypt_with_rk(rk, block),
            Self::Aes256(rk) => aes256_encrypt_with_rk(rk, block),
        }
    }
}

/// Multiplication in GF(2^128) for NIST SP 800-38D AES-GCM GHASH.
fn gf128_mul(x: [u8; 16], y: [u8; 16]) -> [u8; 16] {
    let mut z = 0u128;
    let mut v = u128::from_be_bytes(y);
    let x_val = u128::from_be_bytes(x);
    for i in 0..128 {
        if (x_val >> (127 - i)) & 1 != 0 {
            z ^= v;
        }
        let lsb = v & 1;
        v >>= 1;
        if lsb != 0 {
            v ^= 0xE100_0000_0000_0000_0000_0000_0000_0000u128;
        }
    }
    z.to_be_bytes()
}

fn ghash(h: [u8; 16], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut y = [0u8; 16];
    let mut absorb = |data: &[u8]| {
        for chunk in data.chunks(16) {
            let mut block = [0u8; 16];
            block[..chunk.len()].copy_from_slice(chunk);
            for (yi, bi) in y.iter_mut().zip(block.iter()) {
                *yi ^= *bi;
            }
            y = gf128_mul(y, h);
        }
    };
    absorb(aad);
    absorb(ct);
    let mut len_block = [0u8; 16];
    len_block[0..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    len_block[8..16].copy_from_slice(&((ct.len() as u64) * 8).to_be_bytes());
    for (yi, bi) in y.iter_mut().zip(len_block.iter()) {
        *yi ^= *bi;
    }
    gf128_mul(y, h)
}

fn gcmp_aad_and_nonce(mpdu: &[u8], iv: &[u8]) -> Option<(Vec<u8>, [u8; 12], usize)> {
    let (aad, _, hdr_len) = ccmp_aad_and_nonce(mpdu, iv)?;
    // IEEE 802.11-2020 §12.5.5.4.3: 12-byte GCMP Nonce = A2 (6B) || PN5..PN0 (6B)
    let mut nonce = [0u8; 12];
    nonce[0..6].copy_from_slice(&mpdu[10..16]);
    nonce[6] = iv[7];
    nonce[7] = iv[6];
    nonce[8] = iv[5];
    nonce[9] = iv[4];
    nonce[10] = iv[1];
    nonce[11] = iv[0];
    Some((aad, nonce, hdr_len))
}

fn gcm_gctr_with_key(exp: &AesExpandedKey, j0: [u8; 16], data: &mut [u8]) {
    let mut ctr = u32::from_be_bytes([j0[12], j0[13], j0[14], j0[15]]);
    let mut cb = j0;
    for chunk in data.chunks_mut(16) {
        ctr = ctr.wrapping_add(1);
        cb[12..16].copy_from_slice(&ctr.to_be_bytes());
        let ks = exp.encrypt_block(&cb);
        for (d, k) in chunk.iter_mut().zip(ks.iter()) {
            *d ^= *k;
        }
    }
}

/// Encrypts a plaintext payload into an IEEE 802.11 GCMP-128 (16B key) or GCMP-256 (32B key) Data MPDU.
pub fn encrypt_gcmp_mpdu(
    mac_header: &[u8],
    iv: [u8; 8],
    plaintext: &[u8],
    tk: &[u8],
) -> Option<Vec<u8>> {
    let exp = AesExpandedKey::from_key(tk)?;
    let mut synthetic = Vec::with_capacity(mac_header.len() + 8 + plaintext.len() + 16);
    synthetic.extend_from_slice(mac_header);
    if synthetic.len() < 24 {
        return None;
    }
    synthetic[1] |= 0x40;
    let mut gcmp_iv = iv;
    gcmp_iv[3] |= 0x20;
    let (aad, nonce, _) = gcmp_aad_and_nonce(&synthetic, &gcmp_iv)?;

    let h = exp.encrypt_block(&[0u8; 16]);
    let mut j0 = [0u8; 16];
    j0[0..12].copy_from_slice(&nonce);
    j0[15] = 1;

    let mut ct = plaintext.to_vec();
    gcm_gctr_with_key(&exp, j0, &mut ct);
    let s = ghash(h, &aad, &ct);
    let e_j0 = exp.encrypt_block(&j0);
    let mut tag = [0u8; 16];
    for i in 0..16 {
        tag[i] = s[i] ^ e_j0[i];
    }

    synthetic.extend_from_slice(&gcmp_iv);
    synthetic.extend_from_slice(&ct);
    synthetic.extend_from_slice(&tag);
    Some(synthetic)
}

/// Decrypts and authenticates an IEEE 802.11 GCMP-128 (16B key) or GCMP-256 (32B key) Data MPDU.
pub fn decrypt_gcmp_mpdu(mpdu: &[u8], tk: &[u8]) -> Option<Vec<u8>> {
    if mpdu.len() < 24 + 8 + 16 {
        return None;
    }
    let fc = u16::from_le_bytes([mpdu[0], mpdu[1]]);
    if (fc & 0x4000) == 0 {
        return None;
    }
    let exp = AesExpandedKey::from_key(tk)?;
    let iv_range = mpdu_hdr_probe(mpdu)?;
    let iv = mpdu.get(iv_range)?;
    if (iv[3] & 0x20) == 0 {
        return None;
    }
    let (aad, nonce, hdr_len) = gcmp_aad_and_nonce(mpdu, iv)?;
    if mpdu.len() < hdr_len + 8 + 16 {
        return None;
    }
    let enc_and_tag = &mpdu[hdr_len + 8..];
    let ct_len = enc_and_tag.len() - 16;
    let ct = &enc_and_tag[..ct_len];
    let rx_tag = &enc_and_tag[ct_len..];

    let h = exp.encrypt_block(&[0u8; 16]);
    let mut j0 = [0u8; 16];
    j0[0..12].copy_from_slice(&nonce);
    j0[15] = 1;

    let s = ghash(h, &aad, ct);
    let e_j0 = exp.encrypt_block(&j0);
    let mut expected_tag = [0u8; 16];
    for i in 0..16 {
        expected_tag[i] = s[i] ^ e_j0[i];
    }
    if rx_tag != expected_tag {
        return None;
    }

    let mut pt = ct.to_vec();
    gcm_gctr_with_key(&exp, j0, &mut pt);
    Some(pt)
}

/// Parses an even-length hexadecimal string (ignoring colons/spaces/hyphens) into raw bytes.
pub fn parse_hex_bytes(raw: &str) -> Option<Vec<u8>> {
    if raw
        .chars()
        .any(|c| !c.is_ascii_hexdigit() && !matches!(c, ':' | '-' | '.' | ' ' | '\t'))
    {
        return None;
    }
    let cleaned: String = raw.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if cleaned.is_empty() || !cleaned.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    for pair in cleaned.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).ok()?;
        out.push(u8::from_str_radix(s, 16).ok()?);
    }
    Some(out)
}

fn mpdu_hdr_probe(mpdu: &[u8]) -> Option<std::ops::Range<usize>> {
    if mpdu.len() < 24 {
        return None;
    }
    let fc = u16::from_le_bytes([mpdu[0], mpdu[1]]);
    let frame_type = (fc >> 2) & 0x03;
    let to_ds = (fc & 0x0100) != 0;
    let from_ds = (fc & 0x0200) != 0;
    let is_qos = frame_type == 2 && ((fc >> 4) & 0x08) != 0;
    let order = (fc & 0x8000) != 0;
    let mut hdr_len = 24usize;
    if to_ds && from_ds {
        hdr_len += 6;
    }
    if is_qos {
        hdr_len += 2;
        if order {
            hdr_len += 4;
        }
    }
    if mpdu.len() < hdr_len + 8 {
        return None;
    }
    Some(hdr_len..hdr_len + 8)
}

/// Encrypts a plaintext payload into an IEEE 802.11i CCMP Data MPDU (header + 8B CCMP IV + ciphertext + 8B MIC).
pub fn encrypt_ccmp_mpdu(
    mac_header: &[u8],
    iv: [u8; 8],
    plaintext: &[u8],
    tk: &[u8; 16],
) -> Option<Vec<u8>> {
    if plaintext.len() > 65_535 {
        return None;
    }
    let mut synthetic = Vec::with_capacity(mac_header.len() + 8 + plaintext.len() + 8);
    synthetic.extend_from_slice(mac_header);
    if synthetic.len() < 24 {
        return None;
    }
    synthetic[1] |= 0x40; // Set Protected bit
    let mut ccmp_iv = iv;
    ccmp_iv[3] |= 0x20; // Set ExtIV
    let (aad, nonce, _) = ccmp_aad_and_nonce(&synthetic, &ccmp_iv)?;

    let rk = aes128_key_schedule(tk);
    let mic = ccmp_cbc_mac_with_rk(&rk, &nonce, &aad, plaintext);
    let mut ct = plaintext.to_vec();
    ccmp_ctr_crypt_with_rk(&rk, &nonce, &mut ct);

    let mut a0 = [0u8; 16];
    a0[0] = 0x01;
    a0[1..14].copy_from_slice(&nonce);
    let s0 = aes128_encrypt_with_rk(&rk, &a0);

    synthetic.extend_from_slice(&ccmp_iv);
    synthetic.extend_from_slice(&ct);
    for i in 0..8 {
        synthetic.push(mic[i] ^ s0[i]);
    }
    Some(synthetic)
}

/// Summarizes decrypted LLC/SNAP payload protocols (IPv4/TCP/UDP/ICMP, IPv6, ARP, EAPOL).
pub fn summarize_llc_payload(pt: &[u8]) -> String {
    if pt.len() >= 8 && pt[..6] == [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00] {
        let ethertype = u16::from_be_bytes([pt[6], pt[7]]);
        let l3 = &pt[8..];
        match ethertype {
            0x0800 if l3.len() >= 20 => {
                let proto = l3[9];
                let proto_name = match proto {
                    1 => "ICMP",
                    6 => "TCP",
                    17 => "UDP",
                    _ => "IPv4",
                };
                format!(
                    "IPv4/{proto_name} {}.{}.{}.{} -> {}.{}.{}.{} ({}B)",
                    l3[12],
                    l3[13],
                    l3[14],
                    l3[15],
                    l3[16],
                    l3[17],
                    l3[18],
                    l3[19],
                    l3.len()
                )
            }
            0x0806 => format!("ARP ({}B)", l3.len()),
            0x86DD => format!("IPv6 ({}B)", l3.len()),
            0x888E => format!("EAPOL ({}B)", l3.len()),
            other => format!("LLC/SNAP EtherType 0x{other:04X} ({}B)", l3.len()),
        }
    } else {
        format!("Decrypted LLC payload ({}B)", pt.len())
    }
}

fn zeroize_slice(bytes: &mut [u8]) {
    bytes.fill(0);
    std::hint::black_box(bytes.as_ptr());
}

#[derive(Clone)]
struct ConfiguredPsk {
    ssid: String,
    pmk: [u8; 32],
}

impl std::fmt::Debug for ConfiguredPsk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfiguredPsk")
            .field("ssid", &self.ssid)
            .field("pmk", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, Copy)]
struct SessionPtKeys {
    kck: [u8; 16],
    kek: [u8; 16],
    key_version: u16,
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
            .field("key_version", &self.key_version)
            .field("kck", &"<redacted>")
            .field("kek", &"<redacted>")
            .finish()
    }
}

/// Active temporal key supporting CCMP-128 / GCMP-128 (`16B`) or GCMP-256 (`32B`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SessionTk {
    Key128([u8; 16]),
    Key256([u8; 32]),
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
        match self {
            Self::Key128(k) => decrypt_ccmp_mpdu(mpdu, k).or_else(|| decrypt_gcmp_mpdu(mpdu, k)),
            Self::Key256(k) => decrypt_gcmp_mpdu(mpdu, k),
        }
    }

    fn zeroize(&mut self) {
        match self {
            Self::Key128(k) => zeroize_slice(k),
            Self::Key256(k) => zeroize_slice(k),
        }
    }
}

fn parse_gtk_with_id_from_key_data(unwrapped: &[u8], allow_256: bool) -> Option<(u8, SessionTk)> {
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
        // IEEE 802.11-2020 §12.7.2 Table 12-6: GTK KDE = OUI 00:0F:AC, Data Type 0x01, [KeyID/Tx, Reserved, GTK...]
        if tag == 0xDD && body.len() >= 22 && body[0..4] == [0x00, 0x0F, 0xAC, 0x01] {
            let key_id = body[4] & 0x03;
            let gtk_bytes = &body[6..];
            if gtk_bytes.len() >= 32 {
                if !allow_256 {
                    // Reject 32-byte TKIP group keys under 16-byte CCMP/GCMP-128 pairwise sessions.
                    return None;
                }
                let tk: [u8; 32] = gtk_bytes[..32].try_into().ok()?;
                return Some((key_id, SessionTk::Key256(tk)));
            }
            if gtk_bytes.len() >= 16 {
                let tk: [u8; 16] = gtk_bytes[..16].try_into().ok()?;
                return Some((key_id, SessionTk::Key128(tk)));
            }
        }
        pos = body_end;
    }
    None
}

#[cfg(test)]
fn parse_gtk_from_key_data(unwrapped: &[u8], allow_256: bool) -> Option<SessionTk> {
    parse_gtk_with_id_from_key_data(unwrapped, allow_256).map(|(_, gtk)| gtk)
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
    match key_version {
        3 => aes128_cmac(kck, zeroed_eapol) == *rx_mic,
        0 => {
            aes128_cmac(kck, zeroed_eapol) == *rx_mic
                || hmac_sha256(kck, zeroed_eapol)[..16] == *rx_mic
        }
        1 => hmac_sha1(kck, zeroed_eapol)[..16] == *rx_mic,
        _ => {
            hmac_sha256(kck, zeroed_eapol)[..16] == *rx_mic
                || hmac_sha1(kck, zeroed_eapol)[..16] == *rx_mic
        }
    }
}

fn verify_eapol_m2_candidate(
    pmk: &[u8; 32],
    ctx: &EapolM2Context<'_>,
) -> Option<(SessionPtKeys, SessionTk)> {
    let split_tk128 = |ptk: &[u8; 48]| -> (SessionPtKeys, SessionTk) {
        let mut kck = [0u8; 16];
        kck.copy_from_slice(&ptk[..16]);
        let mut kek = [0u8; 16];
        kek.copy_from_slice(&ptk[16..32]);
        let mut tk = [0u8; 16];
        tk.copy_from_slice(&ptk[32..48]);
        (
            SessionPtKeys {
                kck,
                kek,
                key_version: ctx.key_version,
            },
            SessionTk::Key128(tk),
        )
    };
    let split_tk256 = |ptk: &[u8; 64]| -> (SessionPtKeys, SessionTk) {
        let mut kck = [0u8; 16];
        kck.copy_from_slice(&ptk[..16]);
        let mut kek = [0u8; 16];
        kek.copy_from_slice(&ptk[16..32]);
        let mut tk = [0u8; 32];
        tk.copy_from_slice(&ptk[32..64]);
        (
            SessionPtKeys {
                kck,
                kek,
                key_version: ctx.key_version,
            },
            SessionTk::Key256(tk),
        )
    };

    let use_512 = ctx.m2_key_len == 32 || ctx.m1_key_len == 32;
    let unknown_key_len = ctx.m2_key_len == 0 && ctx.m1_key_len == 0;

    match ctx.key_version {
        // Key Descriptor Version 3: IEEE 802.11-2020 Table 12-7 AES-128-CMAC (AKM 6 / Suite-B)
        3 => {
            if use_512 {
                let ptk512 =
                    derive_ptk_sha256_512(pmk, ctx.ap_mac, ctx.sta_mac, ctx.anonce, ctx.snonce);
                let mut kck = [0u8; 16];
                kck.copy_from_slice(&ptk512[..16]);
                if aes128_cmac(&kck, ctx.zeroed_eapol) == *ctx.rx_mic {
                    return Some(split_tk256(&ptk512));
                }
            } else {
                let ptk = derive_ptk_sha256(pmk, ctx.ap_mac, ctx.sta_mac, ctx.anonce, ctx.snonce);
                let mut kck = [0u8; 16];
                kck.copy_from_slice(&ptk[..16]);
                if aes128_cmac(&kck, ctx.zeroed_eapol) == *ctx.rx_mic {
                    return Some(split_tk128(&ptk));
                }
                if unknown_key_len {
                    let ptk512 =
                        derive_ptk_sha256_512(pmk, ctx.ap_mac, ctx.sta_mac, ctx.anonce, ctx.snonce);
                    let mut kck512 = [0u8; 16];
                    kck512.copy_from_slice(&ptk512[..16]);
                    if aes128_cmac(&kck512, ctx.zeroed_eapol) == *ctx.rx_mic {
                        return Some(split_tk256(&ptk512));
                    }
                }
            }
            None
        }
        // Key Descriptor Version 0: AKM-defined (WPA3-SAE AKM 8 uses AES-128-CMAC; OWE uses HMAC-SHA256-128)
        0 => {
            let check_kck_v0 = |kck_slice: &[u8]| -> bool {
                let Ok(kck): Result<[u8; 16], _> = kck_slice[..16].try_into() else {
                    return false;
                };
                aes128_cmac(&kck, ctx.zeroed_eapol) == *ctx.rx_mic
                    || hmac_sha256(&kck, ctx.zeroed_eapol)[..16] == *ctx.rx_mic
            };
            if use_512 {
                let ptk512 =
                    derive_ptk_sha256_512(pmk, ctx.ap_mac, ctx.sta_mac, ctx.anonce, ctx.snonce);
                if check_kck_v0(&ptk512) {
                    return Some(split_tk256(&ptk512));
                }
            } else {
                let ptk = derive_ptk_sha256(pmk, ctx.ap_mac, ctx.sta_mac, ctx.anonce, ctx.snonce);
                if check_kck_v0(&ptk) {
                    return Some(split_tk128(&ptk));
                }
                if unknown_key_len {
                    let ptk512 =
                        derive_ptk_sha256_512(pmk, ctx.ap_mac, ctx.sta_mac, ctx.anonce, ctx.snonce);
                    if check_kck_v0(&ptk512) {
                        return Some(split_tk256(&ptk512));
                    }
                }
            }
            None
        }
        _ => {
            if use_512 {
                let ptk512 =
                    derive_ptk_sha256_512(pmk, ctx.ap_mac, ctx.sta_mac, ctx.anonce, ctx.snonce);
                if hmac_sha256(&ptk512[..16], ctx.zeroed_eapol)[..16] == *ctx.rx_mic {
                    return Some(split_tk256(&ptk512));
                }
                return None;
            }
            let ptk = derive_ptk(pmk, ctx.ap_mac, ctx.sta_mac, ctx.anonce, ctx.snonce);
            if hmac_sha1(&ptk[..16], ctx.zeroed_eapol)[..16] == *ctx.rx_mic {
                return Some(split_tk128(&ptk));
            }
            let ptk256 = derive_ptk_sha256(pmk, ctx.ap_mac, ctx.sta_mac, ctx.anonce, ctx.snonce);
            if hmac_sha256(&ptk256[..16], ctx.zeroed_eapol)[..16] == *ctx.rx_mic {
                return Some(split_tk128(&ptk256));
            }
            None
        }
    }
}

/// Stateful WPA2/WPA3 multi-PSK & PMK key collector + CCMP-128 / GCMP-128 / GCMP-256 + GTK frame decryptor.
#[derive(Clone, Default)]
pub struct Wpa2Decryptor {
    psks: Vec<ConfiguredPsk>,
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

impl Wpa2Decryptor {
    pub fn pending_anonces_reset_preserve_psk(&mut self) {
        for (anonce, _) in self.pending_anonces.values_mut() {
            zeroize_slice(anonce);
        }
        self.pending_anonces.clear();
        self.pending_order.clear();
        for tk in self.active_tks.values_mut() {
            tk.zeroize();
        }
        self.active_tks.clear();
        self.tk_order.clear();
        for k in self.active_ptk_keys.values_mut() {
            k.zeroize();
        }
        self.active_ptk_keys.clear();
        self.ptk_key_order.clear();
        for gtk in self.active_gtks.values_mut() {
            gtk.zeroize();
        }
        self.active_gtks.clear();
        self.gtk_order.clear();
        self.handshakes_captured = 0;
        let preserved: Vec<((MacAddr, MacAddr), SessionTk)> = self
            .manual_tk_order
            .iter()
            .filter_map(|k| self.manual_tks.get(k).copied().map(|tk| (*k, tk)))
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
        for tk in self.manual_tks.values_mut() {
            tk.zeroize();
        }
        self.manual_tks.clear();
        self.manual_tk_order.clear();
        for (anonce, _) in self.pending_anonces.values_mut() {
            zeroize_slice(anonce);
        }
        self.pending_anonces.clear();
        self.pending_order.clear();
        for tk in self.active_tks.values_mut() {
            tk.zeroize();
        }
        self.active_tks.clear();
        self.tk_order.clear();
        for k in self.active_ptk_keys.values_mut() {
            k.zeroize();
        }
        self.active_ptk_keys.clear();
        self.ptk_key_order.clear();
        for gtk in self.active_gtks.values_mut() {
            gtk.zeroize();
        }
        self.active_gtks.clear();
        self.gtk_order.clear();
        self.handshakes_captured = 0;
    }

    fn insert_pending_anonce(&mut self, key: (MacAddr, MacAddr), anonce: [u8; 32], key_len: u16) {
        if !self.pending_anonces.contains_key(&key) {
            while self.pending_anonces.len() >= MAX_PENDING_EAPOL_HANDSHAKES {
                let Some(oldest) = self.pending_order.pop_front() else {
                    break;
                };
                self.pending_anonces.remove(&oldest);
            }
            self.pending_order.push_back(key);
        }
        self.pending_anonces.insert(key, (anonce, key_len));
    }

    fn insert_active_tk(&mut self, key: (MacAddr, MacAddr), tk: SessionTk) {
        if !self.active_tks.contains_key(&key) {
            while self.active_tks.len() >= MAX_ACTIVE_EAPOL_TKS {
                let Some(oldest) = self.tk_order.pop_front() else {
                    break;
                };
                self.active_tks.remove(&oldest);
            }
            self.tk_order.push_back(key);
        }
        self.active_tks.insert(key, tk);
    }

    fn insert_active_ptk_keys(&mut self, key: (MacAddr, MacAddr), pt_keys: SessionPtKeys) {
        if !self.active_ptk_keys.contains_key(&key) {
            while self.active_ptk_keys.len() >= MAX_ACTIVE_EAPOL_TKS {
                let Some(oldest) = self.ptk_key_order.pop_front() else {
                    break;
                };
                self.active_ptk_keys.remove(&oldest);
            }
            self.ptk_key_order.push_back(key);
        }
        self.active_ptk_keys.insert(key, pt_keys);
    }

    fn insert_active_gtk(&mut self, bssid: MacAddr, key_id: u8, gtk: SessionTk) {
        let key = (bssid, key_id & 0x03);
        if !self.active_gtks.contains_key(&key) {
            while self.active_gtks.len() >= MAX_ACTIVE_EAPOL_TKS {
                let Some(oldest) = self.gtk_order.pop_front() else {
                    break;
                };
                self.active_gtks.remove(&oldest);
            }
            self.gtk_order.push_back(key);
        }
        self.active_gtks.insert(key, gtk);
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
        self.psks.retain(|p| p.ssid != ssid);
        self.psks.push(ConfiguredPsk {
            ssid: ssid.to_owned(),
            pmk,
        });
        true
    }

    /// Adds a pre-derived 32-byte (64-hex-char) PMK directly (supports WPA3-SAE / 802.1X sessions).
    pub fn add_pmk_hex(&mut self, label: &str, hex_pmk: &str) -> bool {
        let Some(bytes) = parse_hex_bytes(hex_pmk) else {
            return false;
        };
        let Ok(pmk): Result<[u8; 32], _> = bytes.try_into() else {
            return false;
        };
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
        if !self.manual_tks.contains_key(&key) {
            while self.manual_tks.len() >= MAX_ACTIVE_EAPOL_TKS {
                let Some(oldest) = self.manual_tk_order.pop_front() else {
                    break;
                };
                self.manual_tks.remove(&oldest);
            }
            self.manual_tk_order.push_back(key);
        }
        self.manual_tks.insert(key, tk);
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

    /// Observes an unencrypted Data/QoS-Data MPDU (without FCS) for EAPOL-Key M1, M2, and M3 (GTK).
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
        let eapol = &payload[8..];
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
        let key_ack = (key_info & 0x0080) != 0;
        let key_mic = (key_info & 0x0100) != 0;
        let key_install = (key_info & 0x0040) != 0;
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

            for entry in &self.psks {
                if let Some((pt_keys, tk)) = verify_eapol_m2_candidate(&entry.pmk, &m2_ctx) {
                    self.insert_active_ptk_keys((ap_mac, sta_mac), pt_keys);
                    self.insert_active_tk((ap_mac, sta_mac), tk);
                    self.handshakes_captured = self.handshakes_captured.saturating_add(1);
                    break;
                }
            }
        } else if key_pairwise
            && key_ack
            && key_mic
            && key_install
            && encr_key_data
            && let Some(pt_keys) = self.active_ptk_keys.get(&(ap_mac, sta_mac)).copied()
        {
            // EAPOL Message 3 (AP -> STA): unwrap Encrypted Key Data and extract GTK KDE
            let allow_256_gtk = matches!(
                self.active_tks.get(&(ap_mac, sta_mac)),
                Some(SessionTk::Key256(_))
            );
            let key_data_len = usize::from(u16::from_be_bytes([eapol[97], eapol[98]]));
            if 99 + key_data_len <= eapol_total
                && let Some(unwrapped) = aes_key_unwrap(&pt_keys.kek, &eapol[99..99 + key_data_len])
                && let Some((key_id, gtk)) =
                    parse_gtk_with_id_from_key_data(&unwrapped, allow_256_gtk)
            {
                self.insert_active_gtk(ap_mac, key_id, gtk);
            }
        } else if !key_pairwise
            && key_ack
            && key_mic
            && !key_install
            && encr_key_data
            && let Some(pt_keys) = self.active_ptk_keys.get(&(ap_mac, sta_mac)).copied()
        {
            // Group Key Handshake Message 1 (AP -> STA): verify EAPOL MIC with KCK, then unwrap rotated GTK KDE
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
                    && let Some(unwrapped) =
                        aes_key_unwrap(&pt_keys.kek, &eapol[99..99 + key_data_len])
                    && let Some((key_id, gtk)) =
                        parse_gtk_with_id_from_key_data(&unwrapped, allow_256_gtk)
                {
                    self.insert_active_gtk(ap_mac, key_id, gtk);
                }
            }
        }
    }

    /// Attempts to decrypt a protected raw Radiotap frame using active PTK (CCMP/GCMP-128/GCMP-256) or BSSID GTK.
    pub fn try_decrypt_frame(&self, raw_radiotap_frame: &[u8]) -> Option<(Vec<u8>, String)> {
        if self.active_tks.is_empty() && self.active_gtks.is_empty() {
            return None;
        }
        let rt = crate::radiotap_ext::parse_radiotap(raw_radiotap_frame).ok()?;
        let mpdu_with_fcs = raw_radiotap_frame.get(rt.header_len..)?;
        if mpdu_with_fcs.len() < 32 {
            return None;
        }
        let mpdu = if rt.has_fcs_at_end && mpdu_with_fcs.len() >= 14 {
            &mpdu_with_fcs[..mpdu_with_fcs.len() - 4]
        } else {
            mpdu_with_fcs
        };
        let frame = crate::ieee80211::parse_80211_frame(raw_radiotap_frame, 0, None).ok()?;
        if !frame.protected || frame.kind != crate::model::FrameKind::Data {
            return None;
        }

        let is_group_frame = frame
            .receiver
            .is_some_and(|r| r.is_broadcast() || r.is_multicast());
        let mpdu_key_id = mpdu_hdr_probe(mpdu)
            .and_then(|r| mpdu.get(r.start + 3))
            .map(|b| (b >> 6) & 0x03);
        if is_group_frame && let Some(bss) = frame.bssid {
            if let Some(kid) = mpdu_key_id
                && let Some(gtk) = self.active_gtks.get(&(bss, kid))
                && let Some(pt) = gtk.try_decrypt_mpdu(mpdu)
            {
                let summary = summarize_llc_payload(&pt);
                return Some((pt, summary));
            }
            for ((b, _kid), gtk) in &self.active_gtks {
                if *b == bss
                    && let Some(pt) = gtk.try_decrypt_mpdu(mpdu)
                {
                    let summary = summarize_llc_payload(&pt);
                    return Some((pt, summary));
                }
            }
        }

        if let (Some(bss), Some(sta)) = (frame.bssid, frame.station_mac)
            && let Some(tk) = self.active_tks.get(&(bss, sta))
            && let Some(pt) = tk.try_decrypt_mpdu(mpdu)
        {
            let summary = summarize_llc_payload(&pt);
            return Some((pt, summary));
        }

        for ((bss, _), tk) in &self.active_tks {
            if frame.bssid.is_none_or(|fb| fb == *bss)
                && let Some(pt) = tk.try_decrypt_mpdu(mpdu)
            {
                let summary = summarize_llc_payload(&pt);
                return Some((pt, summary));
            }
        }
        if is_group_frame {
            for ((bss, _kid), gtk) in &self.active_gtks {
                if frame.bssid.is_none_or(|fb| fb == *bss)
                    && let Some(pt) = gtk.try_decrypt_mpdu(mpdu)
                {
                    let summary = summarize_llc_payload(&pt);
                    return Some((pt, summary));
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let pt = [
            0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37,
            0x07, 0x34,
        ];
        let expected_ct = [
            0x39, 0x25, 0x84, 0x1d, 0x02, 0xdc, 0x09, 0xfb, 0xdc, 0x11, 0x85, 0x97, 0x19, 0x6a,
            0x0b, 0x32,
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
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let pt: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let expected_ct: [u8; 16] = [
            0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
            0x60, 0x89,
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
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let pt: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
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
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        assert_eq!(
            aes128_cmac(&cmac_key, &[]),
            [
                0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28, 0x7f, 0xa3, 0x7d, 0x12, 0x9b, 0x75,
                0x67, 0x46,
            ]
        );
        let msg16 = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a,
        ];
        assert_eq!(
            aes128_cmac(&cmac_key, &msg16),
            [
                0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44, 0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a,
                0x28, 0x7c,
            ]
        );
        let msg40 = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac,
            0x45, 0xaf, 0x8e, 0x51, 0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11,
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
            encrypt_gcmp_mpdu(&hdr, [9, 0, 0, 0x20, 0, 0, 0, 0], &payload, &ptk256[32..64])
                .unwrap();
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
            0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95,
            0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9,
            0x64, 0xec, 0x38, 0x43,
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
}
