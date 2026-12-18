// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure-Rust WPA2/WPA3 cryptographic primitives for offline passive packet decryption.

use crate::model::MacAddr;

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
        for word in &mut w {
            // SAFETY: `word` is a valid aligned mutable reference to a stack `u32`.
            unsafe {
                core::ptr::write_volatile(word, 0);
            }
        }
    }

    let mut out = [0u8; 20];
    for (idx, word) in h.iter().enumerate() {
        out[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    for word in &mut h {
        // SAFETY: `word` is a valid aligned mutable reference to a stack `u32`.
        unsafe {
            core::ptr::write_volatile(word, 0);
        }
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
        let out = sha1_compress_padded(&stack[..plen + 8]);
        zeroize_slice(&mut stack[..plen + 8]);
        return out;
    }

    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    let out = sha1_compress_padded(&padded);
    zeroize_slice(&mut padded);
    out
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
        let h = sha1(&inner[..64 + data.len()]);
        zeroize_slice(&mut inner[..64 + data.len()]);
        h
    } else {
        let mut inner = Vec::with_capacity(64 + data.len());
        for &b in &k_block {
            inner.push(b ^ 0x36);
        }
        inner.extend_from_slice(data);
        let h = sha1(&inner);
        zeroize_slice(&mut inner);
        h
    };

    let mut outer = [0u8; 64 + 20];
    for (dst, &b) in outer[..64].iter_mut().zip(k_block.iter()) {
        *dst = b ^ 0x5C;
    }
    outer[64..84].copy_from_slice(&inner_hash);
    zeroize_slice(&mut k_block);
    let out = sha1(&outer);
    zeroize_slice(&mut outer);
    out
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
        zeroize_slice(&mut u);
        zeroize_slice(&mut t);
        zeroize_slice(&mut init);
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
        let mut digest = hmac_sha1(pmk, &buf);
        prf[usize::from(i) * 20..usize::from(i) * 20 + 20].copy_from_slice(&digest);
        zeroize_slice(&mut digest);
    }
    zeroize_slice(&mut buf);

    let mut ptk = [0u8; 48];
    ptk.copy_from_slice(&prf[..48]);
    zeroize_slice(&mut prf);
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
    for row in &mut w {
        zeroize_slice(row);
    }
    round_keys
}

struct ZeroizeRk<const N: usize>([[u8; 16]; N]);

impl<const N: usize> Drop for ZeroizeRk<N> {
    fn drop(&mut self) {
        for row in &mut self.0 {
            zeroize_slice(row);
        }
    }
}

fn aes_encrypt_with_rk(rk: &[[u8; 16]], input: &[u8; 16]) -> [u8; 16] {
    let final_round = rk.len() - 1;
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

        if round < final_round {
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
#[cfg(test)]
pub fn aes128_encrypt_block(key: &[u8; 16], input: &[u8; 16]) -> [u8; 16] {
    let rk = ZeroizeRk(aes128_key_schedule(key));
    aes_encrypt_with_rk(&rk.0, input)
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
    let rk = ZeroizeRk(aes128_key_schedule(key));
    let mut l = aes_encrypt_with_rk(&rk.0, &[0u8; 16]);
    let mut k1 = cmac_dbl(l);
    let mut k2 = cmac_dbl(k1);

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
        x = aes_encrypt_with_rk(&rk.0, &x);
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
    let out = aes_encrypt_with_rk(&rk.0, &x);
    zeroize_slice(&mut l);
    zeroize_slice(&mut k1);
    zeroize_slice(&mut k2);
    zeroize_slice(&mut m_last);
    zeroize_slice(&mut x);
    out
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
#[cfg(test)]
pub fn aes128_decrypt_block(key: &[u8; 16], input: &[u8; 16]) -> [u8; 16] {
    let rk = ZeroizeRk(aes128_key_schedule(key));
    aes128_decrypt_with_rk(&rk.0, input)
}

/// Wraps an 8-byte-aligned key-data buffer with RFC 3394 AES-128 Key Wrap.
pub fn aes_key_wrap(kek: &[u8; 16], plaintext: &[u8]) -> Option<Vec<u8>> {
    if plaintext.len() < 16 || !plaintext.len().is_multiple_of(8) {
        return None;
    }
    let rk = ZeroizeRk(aes128_key_schedule(kek));
    let n = plaintext.len() / 8;
    let mut a = [0xA6u8; 8];
    let mut r: Vec<[u8; 8]> = plaintext.as_chunks::<8>().0.to_vec();

    for j in 0u64..6 {
        for i in 1..=n {
            let mut block = [0u8; 16];
            block[0..8].copy_from_slice(&a);
            block[8..16].copy_from_slice(&r[i - 1]);
            let b = aes_encrypt_with_rk(&rk.0, &block);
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
    let rk = ZeroizeRk(aes128_key_schedule(kek));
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
            let mut b = aes128_decrypt_with_rk(&rk.0, &block);
            a.copy_from_slice(&b[0..8]);
            r[i - 1].copy_from_slice(&b[8..16]);
            zeroize_slice(&mut block);
            zeroize_slice(&mut b);
        }
    }

    let ok = ct_eq(&a, &[0xA6u8; 8]);
    zeroize_slice(&mut a);
    if !ok {
        for chunk in &mut r {
            zeroize_slice(chunk);
        }
        return None;
    }

    let mut out = Vec::with_capacity(n * 8);
    for chunk in &mut r {
        out.extend_from_slice(chunk);
        zeroize_slice(chunk);
    }
    Some(out)
}

fn ccmp_aad_and_nonce(mpdu: &[u8], iv: &[u8]) -> Option<(Vec<u8>, [u8; 13], usize)> {
    if iv.len() < 8 {
        return None;
    }
    let hdr_len = crate::ieee80211::mac_header_len(mpdu)?;
    let fc = u16::from_le_bytes([mpdu[0], mpdu[1]]);
    let frame_type = (fc >> 2) & 0x03;
    if (frame_type != 0 && frame_type != 2) || mpdu.len() < hdr_len {
        return None;
    }
    let to_ds = (fc & 0x0100) != 0;
    let from_ds = (fc & 0x0200) != 0;
    let is_qos = frame_type == 2 && ((fc >> 4) & 0x08) != 0;
    let qos_off = 24 + if to_ds && from_ds { 6 } else { 0 };

    let mut aad = Vec::with_capacity(30);
    if frame_type == 0 {
        // IEEE 802.11w §12.5.3.3.3: Management AAD preserves Subtype in FC0 and masks Retry/PwrMgt/MoreData in FC1.
        aad.push(mpdu[0]);
        aad.push((mpdu[1] & 0xC7) | 0x40);
        aad.extend_from_slice(&mpdu[4..22]); // Addr1..Addr3
        aad.push(mpdu[22] & 0x0F); // FragNum preserved, SeqNum zeroed
        aad.push(0x00);
    } else {
        // IEEE 802.11i CCMP Data AAD rules: mask subtype/retry/pwrmgt/moredata (and Order/+HTC on QoS); force Protected=1.
        let fc1_mask = if is_qos { 0x47 } else { 0xC7 };
        aad.push(mpdu[0] & 0x8F);
        aad.push((mpdu[1] & fc1_mask) | 0x40);
        aad.extend_from_slice(&mpdu[4..22]); // Addr1..Addr3
        aad.push(mpdu[22] & 0x0F); // FragNum preserved, SeqNum zeroed
        aad.push(0x00);
        if to_ds && from_ds {
            aad.extend_from_slice(&mpdu[24..30]); // Addr4
        }
    }
    let nonce_flags = if frame_type == 0 {
        0x10 // Management bit 4 per IEEE 802.11-2020 §12.5.3.3.4
    } else if is_qos {
        let tid = mpdu[qos_off] & 0x0F;
        aad.push(tid);
        aad.push(0x00);
        tid
    } else {
        0u8
    };

    // PN5..PN0 per IEEE 802.11 Table 12-5
    let mut nonce = [0u8; 13];
    nonce[0] = nonce_flags;
    nonce[1..7].copy_from_slice(&mpdu[10..16]); // Addr2
    nonce[7] = iv[7];
    nonce[8] = iv[6];
    nonce[9] = iv[5];
    nonce[10] = iv[4];
    nonce[11] = iv[1];
    nonce[12] = iv[0];

    Some((aad, nonce, hdr_len))
}

fn ccmp_cbc_mac(
    exp: &AesExpandedKey,
    nonce: &[u8; 13],
    aad: &[u8],
    pt: &[u8],
    mic_len: usize,
) -> [u8; 16] {
    let mut b0 = [0u8; 16];
    // Adata=1 (0x40) | ((M-2)/2 << 3) | (L-1 = 1) => 0x59 for 8B MIC, 0x79 for 16B MIC
    b0[0] = if mic_len == 16 { 0x79 } else { 0x59 };
    b0[1..14].copy_from_slice(nonce);
    let pt_len = pt.len() as u16;
    b0[14] = (pt_len >> 8) as u8;
    b0[15] = pt_len as u8;
    let mut x = exp.encrypt_block(&b0);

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

    let mut inp = [0u8; 16];
    for blk in auth.as_chunks::<16>().0 {
        for (idx, (&xi, &bi)) in x.iter().zip(blk.iter()).enumerate() {
            inp[idx] = xi ^ bi;
        }
        x = exp.encrypt_block(&inp);
    }
    zeroize_slice(&mut inp);
    zeroize_slice(&mut b0);
    zeroize_slice(&mut auth);
    x
}

fn ccmp_ctr_crypt(exp: &AesExpandedKey, nonce: &[u8; 13], buf: &mut [u8]) {
    let mut a = [0u8; 16];
    a[0] = 0x01; // L-1 = 1
    a[1..14].copy_from_slice(nonce);

    for (blk_idx, chunk) in buf.chunks_mut(16).enumerate() {
        let ctr = (blk_idx + 1) as u16;
        a[14] = (ctr >> 8) as u8;
        a[15] = ctr as u8;
        let keystream = exp.encrypt_block(&a);
        for (b, ks) in chunk.iter_mut().zip(keystream.iter()) {
            *b ^= *ks;
        }
    }
}

fn decrypt_ccmp_inner(mpdu: &[u8], exp: &AesExpandedKey, mic_len: usize) -> Option<Vec<u8>> {
    if mpdu.len() < 24 + 8 + mic_len {
        return None;
    }
    let fc = u16::from_le_bytes([mpdu[0], mpdu[1]]);
    if (fc & 0x4000) == 0 {
        return None;
    }

    let (aad, nonce, hdr_len) = ccmp_aad_and_nonce(mpdu, mpdu.get(mpdu_hdr_probe(mpdu)?)?)?;
    // Ensure CCMP ExtIV bit (bit 5 of IV[3]) is set and at least 8B IV + mic_len exist.
    if mpdu.len() < hdr_len + 8 + mic_len {
        return None;
    }
    let iv = &mpdu[hdr_len..hdr_len + 8];
    if (iv[3] & 0x20) == 0 {
        return None;
    }

    let enc_and_mic = &mpdu[hdr_len + 8..];
    if enc_and_mic.len() < mic_len {
        return None;
    }
    let payload_len = enc_and_mic.len() - mic_len;
    if payload_len > 65_535 {
        return None;
    }
    let mut pt = enc_and_mic[..payload_len].to_vec();
    ccmp_ctr_crypt(exp, &nonce, &mut pt);

    let mut a0 = [0u8; 16];
    a0[0] = 0x01;
    a0[1..14].copy_from_slice(&nonce);
    let mut s0 = exp.encrypt_block(&a0);
    let mut expected_mic = ccmp_cbc_mac(exp, &nonce, &aad, &pt, mic_len);
    let mut rx_mic = [0u8; 16];
    for (i, (&ct_m, &s0_i)) in enc_and_mic[payload_len..]
        .iter()
        .zip(s0[..mic_len].iter())
        .enumerate()
    {
        rx_mic[i] = ct_m ^ s0_i;
    }
    let ok = ct_eq(&rx_mic[..mic_len], &expected_mic[..mic_len]);
    zeroize_slice(&mut a0);
    zeroize_slice(&mut s0);
    zeroize_slice(&mut expected_mic);
    zeroize_slice(&mut rx_mic);
    if !ok {
        zeroize_slice(&mut pt);
        return None;
    }
    Some(pt)
}

/// Decrypts an IEEE 802.11i CCMP-128 protected Data or 802.11w Management MPDU (without FCS).
pub fn decrypt_ccmp_mpdu(mpdu: &[u8], tk: &[u8; 16]) -> Option<Vec<u8>> {
    let exp = AesExpandedKey::from_key(tk)?;
    decrypt_ccmp_inner(mpdu, &exp, 8)
}

/// Decrypts an IEEE 802.11 CCMP-256 protected Data or 802.11w Management MPDU (without FCS).
pub fn decrypt_ccmp256_mpdu(mpdu: &[u8], tk: &[u8; 32]) -> Option<Vec<u8>> {
    let exp = AesExpandedKey::from_key(tk)?;
    decrypt_ccmp_inner(mpdu, &exp, 16)
}

/// Verifies an IEEE 802.11w BIP-CMAC-128 MMIE integrity tag on a broadcast/multicast Management MPDU (without FCS).
pub fn verify_bip_cmac128_mmie(mpdu: &[u8], igtk: &[u8; 16]) -> bool {
    if mpdu.len() < 24 + 18 {
        return false;
    }
    let fc = u16::from_le_bytes([mpdu[0], mpdu[1]]);
    // BIP covers unprotected Management frames (type 0, Protected=0) carrying a trailing 18B MMIE (0x4C).
    if ((fc >> 2) & 0x03) != 0 || (fc & 0x4000) != 0 {
        return false;
    }
    let Some(hdr_len) = crate::ieee80211::mac_header_len(mpdu) else {
        return false;
    };
    let mmie_start = mpdu.len() - 18;
    if mmie_start < hdr_len || mpdu[mmie_start] != 0x4C || mpdu[mmie_start + 1] != 16 {
        return false;
    }
    let mut bip_msg = Vec::with_capacity(20 + (mpdu.len() - hdr_len));
    bip_msg.push(mpdu[0]);
    bip_msg.push(mpdu[1] & 0xC7);
    bip_msg.extend_from_slice(&mpdu[4..22]); // Addr1..Addr3
    bip_msg.extend_from_slice(&mpdu[hdr_len..mpdu.len() - 8]);
    bip_msg.extend_from_slice(&[0u8; 8]);
    let mut tag = aes128_cmac(igtk, &bip_msg);
    let ok = ct_eq(&tag[..8], &mpdu[mpdu.len() - 8..]);
    zeroize_slice(&mut tag);
    ok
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

impl Drop for Sha256Hasher {
    fn drop(&mut self) {
        zeroize_slice(&mut self.buf);
        for word in &mut self.h {
            // SAFETY: `word` is a valid aligned mutable reference to a `u32`.
            unsafe {
                core::ptr::write_volatile(word, 0);
            }
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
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
        for word in &mut w {
            // SAFETY: `word` is a valid aligned mutable reference to a stack `u32`.
            unsafe {
                core::ptr::write_volatile(word, 0);
            }
        }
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
    zeroize_slice(&mut inner);

    let mut outer = Vec::with_capacity(64 + 32);
    for &b in &k_block {
        outer.push(b ^ 0x5C);
    }
    outer.extend_from_slice(&inner_hash);
    zeroize_slice(&mut k_block);
    let out = sha256(&outer);
    zeroize_slice(&mut outer);
    out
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
        let mut block = hmac_sha256(pmk, &msg);
        if ctr == 1 {
            out[0..32].copy_from_slice(&block);
        } else {
            out[32..64].copy_from_slice(&block);
        }
        zeroize_slice(&mut block);
        zeroize_slice(&mut msg);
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
    for row in &mut w {
        zeroize_slice(row);
    }
    rk
}

/// Encrypts a single 16-byte block with AES-256 per FIPS 197.
#[cfg(test)]
pub fn aes256_encrypt_block(key: &[u8; 32], input: &[u8; 16]) -> [u8; 16] {
    let rk = ZeroizeRk(aes256_key_schedule(key));
    aes_encrypt_with_rk(&rk.0, input)
}

pub(super) enum AesExpandedKey {
    Aes128([[u8; 16]; 11]),
    Aes256([[u8; 16]; 15]),
}

impl Drop for AesExpandedKey {
    fn drop(&mut self) {
        match self {
            Self::Aes128(rk) => {
                for row in rk.iter_mut() {
                    zeroize_slice(row);
                }
            }
            Self::Aes256(rk) => {
                for row in rk.iter_mut() {
                    zeroize_slice(row);
                }
            }
        }
    }
}

impl AesExpandedKey {
    pub(super) fn from_key(key: &[u8]) -> Option<Self> {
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

    pub(super) fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        match self {
            Self::Aes128(rk) => aes_encrypt_with_rk(rk, block),
            Self::Aes256(rk) => aes_encrypt_with_rk(rk, block),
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

pub(super) fn ghash(h: [u8; 16], aad: &[u8], ct: &[u8]) -> [u8; 16] {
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

pub(super) fn gcm_gctr_with_key(exp: &AesExpandedKey, j0: [u8; 16], data: &mut [u8]) {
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
#[cfg(test)]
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
    let ok = ct_eq(rx_tag, &expected_tag);
    zeroize_slice(&mut expected_tag);
    if !ok {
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
    let mut cleaned: String = raw.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if cleaned.is_empty() || !cleaned.len().is_multiple_of(2) {
        zeroize_string(&mut cleaned);
        return None;
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    for pair in cleaned.as_bytes().as_chunks::<2>().0 {
        let Some(s) = std::str::from_utf8(pair).ok() else {
            zeroize_string(&mut cleaned);
            zeroize_slice(&mut out);
            return None;
        };
        let Some(b) = u8::from_str_radix(s, 16).ok() else {
            zeroize_string(&mut cleaned);
            zeroize_slice(&mut out);
            return None;
        };
        out.push(b);
    }
    zeroize_string(&mut cleaned);
    Some(out)
}

pub(super) fn mpdu_hdr_probe(mpdu: &[u8]) -> Option<std::ops::Range<usize>> {
    let hdr_len = crate::ieee80211::mac_header_len(mpdu)?;
    if mpdu.len() < hdr_len + 8 {
        return None;
    }
    Some(hdr_len..hdr_len + 8)
}

fn encrypt_ccmp_inner(
    mac_header: &[u8],
    iv: [u8; 8],
    plaintext: &[u8],
    exp: &AesExpandedKey,
    mic_len: usize,
) -> Option<Vec<u8>> {
    if plaintext.len() > 65_535 {
        return None;
    }
    let mut synthetic = Vec::with_capacity(mac_header.len() + 8 + plaintext.len() + mic_len);
    synthetic.extend_from_slice(mac_header);
    if synthetic.len() < 24 {
        return None;
    }
    synthetic[1] |= 0x40; // Set Protected bit
    let mut ccmp_iv = iv;
    ccmp_iv[3] |= 0x20; // Set ExtIV
    let (aad, nonce, _) = ccmp_aad_and_nonce(&synthetic, &ccmp_iv)?;

    let mic = ccmp_cbc_mac(exp, &nonce, &aad, plaintext, mic_len);
    let mut ct = plaintext.to_vec();
    ccmp_ctr_crypt(exp, &nonce, &mut ct);

    let mut a0 = [0u8; 16];
    a0[0] = 0x01;
    a0[1..14].copy_from_slice(&nonce);
    let s0 = exp.encrypt_block(&a0);

    synthetic.extend_from_slice(&ccmp_iv);
    synthetic.extend_from_slice(&ct);
    for i in 0..mic_len {
        synthetic.push(mic[i] ^ s0[i]);
    }
    Some(synthetic)
}

/// Encrypts a plaintext payload into an IEEE 802.11i CCMP-128 Data or Management MPDU.
pub fn encrypt_ccmp_mpdu(
    mac_header: &[u8],
    iv: [u8; 8],
    plaintext: &[u8],
    tk: &[u8; 16],
) -> Option<Vec<u8>> {
    let exp = AesExpandedKey::from_key(tk)?;
    encrypt_ccmp_inner(mac_header, iv, plaintext, &exp, 8)
}

/// Encrypts a plaintext payload into an IEEE 802.11 CCMP-256 Data or Management MPDU.
#[cfg(test)]
pub fn encrypt_ccmp256_mpdu(
    mac_header: &[u8],
    iv: [u8; 8],
    plaintext: &[u8],
    tk: &[u8; 32],
) -> Option<Vec<u8>> {
    let exp = AesExpandedKey::from_key(tk)?;
    encrypt_ccmp_inner(mac_header, iv, plaintext, &exp, 16)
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

pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= core::hint::black_box(x ^ y);
    }
    core::hint::black_box(diff) == 0
}

pub(crate) fn zeroize_slice(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        // SAFETY: `b` is a valid, aligned, exclusively borrowed mutable reference to a `u8`.
        unsafe {
            core::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Overwrites a `String`'s UTF-8 backing capacity with zeros before clearing its length.
pub fn zeroize_string(s: &mut String) {
    // SAFETY: Writing `0x00` across the entire UTF-8 capacity leaves valid zero bytes, and `s.clear()` immediately sets length to 0.
    unsafe {
        zeroize_slice(s.as_bytes_mut());
    }
    s.clear();
}
