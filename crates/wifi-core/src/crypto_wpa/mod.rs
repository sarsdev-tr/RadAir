// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure-Rust IEEE 802.11i/802.11be WPA2/WPA3 key derivation (PBKDF2-HMAC-SHA1 + PRF-384 + KDF-SHA256-384/512 + RFC 3394 AES-KW)
//! and CCMP-128 / GCMP-128 / GCMP-256 decryption.
//!
//! Zero external crypto crates are used so workspace dependency locking stays self-contained.
//!
//! ## Security Model
//! The pure-Rust AES-128 / AES-256 block primitives use lookup-table S-boxes (`AES_SBOX` /
//! `AES_INV_SBOX`) and are intentionally designed **strictly for offline / passive packet capture
//! decryption**, not for constant-time online protocol endpoints exposed to cache-timing adversaries.
//! In-memory key material (`ConfiguredPsk`, `SessionPtKeys`, `SessionTk`, and pending ANonces)
//! is wiped with volatile writes via `zeroize_slice` on clear and drop.

mod decryptor;
mod primitives;
#[cfg(test)]
mod tests;

pub use decryptor::*;
pub(crate) use primitives::zeroize_slice;
pub use primitives::*;

/// Maximum pending (ANonce-bearing) EAPOL-Key M1 state entries retained to bound memory under floods.
pub const MAX_PENDING_EAPOL_HANDSHAKES: usize = 2_048;

/// Maximum derived temporal keys retained concurrently in [`Wpa2Decryptor`].
pub const MAX_ACTIVE_EAPOL_TKS: usize = 2_048;
