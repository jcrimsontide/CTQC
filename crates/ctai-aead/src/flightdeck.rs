//! Opt-in `FlightDeck + Deck-BO` single-primitive SIMD-parallel software constant-time MRAE
//! `CMT-4` AEAD (`CTAI-FLIGHTDECK-BO-v1`).
//!
//! Inspired by `ePrint 2026/2801` (Deck-BO / FlightDeck) and `Alagic et al. ePrint 2025/731`
//! (Quantum Sponge Indifferentiability), this construction relies solely on RFC 9861 12-round
//! `Keccak-p[1600, 12]` (`TurboSHAKE256` and `KangarooTwelve-256` / `KT256`, $c = 512$ bits,
//! $r = 136$ bytes) with zero AES/GCM/Poly1305/ChaCha20 dependencies:
//!
//! - **Root key & domain-separated encryption subkey:** retains `k_root` directly for SIV/`CMT-4`
//!   commitment hashing (avoiding any intermediate 256-bit authentication-subkey collision
//!   bottleneck) and derives an independent `k_enc` via domain-separated `TurboSHAKE256`.
//! - **Synthetic IV & `CMT-4` commitment tag (`48 B` / `384` bits)** computed via `KT256`
//!   (parallel 8 KiB leaf tree under `std`, exact scalar equivalence under `portable-scalar` and
//!   `#![no_std]`) over the injective length-prefixed frame
//!   `k_root[32] || nonce[24] || u64_be(|aad|) || aad || u64_be(|pt|) || pt` with customization
//!   `b"CTAI-FLIGHTDECK-BO-SIV-v2"`. Feeding `k_root` directly into 384-bit `KT256` ensures
//!   key-commitment collision attempts (including empty-plaintext queries) confront the full
//!   384-bit output width (192-bit classical birthday, `>= 128`-bit generic quantum BHT, and
//!   `>= 153.6`-bit CNS QROM sponge collision resistance) while acting as a nonce-misuse-resistant
//!   Synthetic IV (MRAE) and `CMT-4` commitment.
//! - **Counter-indexed 8 KiB Deck keystream** generated via pre-keyed `TurboSHAKE256`
//!   (`b"CTAI-FLIGHTDECK-BO-STREAM-v1"`, `k_enc`) over `nonce[24] || tag[48] || u32_be(block_idx)`
//!   with zero heap allocations and unconditional zeroization of every temporary buffer.
//! - **Assurance status:** This module is opt-in and outside `ctqc.prod.v1`; construction-specific
//!   formal analysis of `CTAI-FLIGHTDECK-BO-v1` remains pending independent cryptographic review.
//!
//! Strictly `#![no_std]` + `alloc` and `#![forbid(unsafe_code)]`.

use alloc::vec::Vec;

use ctai_primitives::turbo_hash::{
    TURBOSHAKE_DEFAULT_DOMAIN, TurboShake256Hasher, TurboShake256KeyedState, kt256,
};
use ctai_primitives::{CtaiError, DitGuard, ct_eq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// `CTAI-FLIGHTDECK-BO-v1` root key size in bytes (`256` bits).
pub const FLIGHTDECK_KEY_BYTES: usize = 32;

/// `CTAI-FLIGHTDECK-BO-v1` nonce size in bytes (`192` bits, random-nonce collision-safe).
pub const FLIGHTDECK_NONCE_BYTES: usize = 24;

/// `CTAI-FLIGHTDECK-BO-v1` `CMT-4` commitment tag / Synthetic IV size in bytes (`384` bits:
/// `192`-bit classical birthday, `>= 128`-bit generic quantum BHT, `>= 153.6`-bit CNS QROM
/// sponge collision resistance).
pub const FLIGHTDECK_TAG_BYTES: usize = 48;

/// Bounded per-message plaintext/ciphertext size cap (`16 MiB`).
pub const FLIGHTDECK_MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;

/// Bounded per-message associated-data (AAD) size cap (`16 MiB`) preventing unbounded heap allocation.
pub const FLIGHTDECK_MAX_AAD_BYTES: usize = 16 * 1024 * 1024;

/// Counter-indexed Deck keystream block size (`8,192 B`, aligned 1:1 with `KT256` 8 KiB leaves).
const FLIGHTDECK_STREAM_BLOCK_BYTES: usize = 8192;

/// Stack frame threshold for zero-allocation SIV/CMT-4 tag derivation on small packets.
const SIV_STACK_FRAME_CAP: usize = 512;

const DOM_FDECK_ENC_KEY: &[u8] = b"CTAI-FDECK-ENC-KEY-v1";
const DOM_FDECK_SIV: &[u8] = b"CTAI-FLIGHTDECK-BO-SIV-v2";
const DOM_FDECK_STREAM: &[u8] = b"CTAI-FLIGHTDECK-BO-STREAM-v1";

#[inline]
fn xor_in_place(dst: &mut [u8], mask: &[u8]) {
    let (dst_words, dst_tail) = dst.as_chunks_mut::<8>();
    let (mask_words, mask_tail) = mask.as_chunks::<8>();
    for (dw, mw) in dst_words.iter_mut().zip(mask_words.iter()) {
        let xored = u64::from_ne_bytes(*dw) ^ u64::from_ne_bytes(*mw);
        *dw = xored.to_ne_bytes();
    }
    for (db, &mb) in dst_tail.iter_mut().zip(mask_tail.iter()) {
        *db ^= mb;
    }
}

/// Pre-keyed `CTAI-FLIGHTDECK-BO-v1` MRAE `CMT-4` AEAD session (`ZeroizeOnDrop`).
///
/// Retains the 256-bit `k_root` directly for 384-bit `KT256` SIV/`CMT-4` hashing and pre-derives
/// an independent domain-separated `k_enc` subkey via `TurboSHAKE256`. Deliberately omits `Clone`
/// and `Debug` to prevent accidental secret duplication or logging.
#[derive(ZeroizeOnDrop)]
pub struct FlightDeckSession {
    k_root: [u8; FLIGHTDECK_KEY_BYTES],
    k_enc: [u8; FLIGHTDECK_KEY_BYTES],
}

impl FlightDeckSession {
    /// Initializes a pre-keyed `CTAI-FLIGHTDECK-BO-v1` session from a 256-bit root key.
    pub fn new(key: &[u8; FLIGHTDECK_KEY_BYTES]) -> Self {
        let _dit = DitGuard::enter();
        let k_root = *key;
        let mut k_enc = [0u8; FLIGHTDECK_KEY_BYTES];

        let mut h_enc = TurboShake256Hasher::new();
        h_enc.update(DOM_FDECK_ENC_KEY);
        h_enc.update(key);
        // `TURBOSHAKE_DEFAULT_DOMAIN` (`0x1F`) is strictly within RFC 9861 `0x01..=0x7F`.
        let _ = h_enc.finalize_xof(TURBOSHAKE_DEFAULT_DOMAIN, &mut k_enc);

        Self { k_root, k_enc }
    }

    /// Derives the 48-byte Synthetic IV / `CMT-4` commitment tag via `KT256` over the injective
    /// length-prefixed frame `k_root || nonce || u64_be(|aad|) || aad || u64_be(|pt|) || pt`.
    fn derive_siv_tag(
        &self,
        nonce: &[u8; FLIGHTDECK_NONCE_BYTES],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<[u8; FLIGHTDECK_TAG_BYTES], CtaiError> {
        if aad.len() > FLIGHTDECK_MAX_AAD_BYTES || plaintext.len() > FLIGHTDECK_MAX_MESSAGE_BYTES {
            return Err(CtaiError::MalformedHeader);
        }
        let aad_len_u64 = u64::try_from(aad.len()).map_err(|_| CtaiError::MalformedHeader)?;
        let pt_len_u64 = u64::try_from(plaintext.len()).map_err(|_| CtaiError::MalformedHeader)?;
        let aad_len_be = aad_len_u64.to_be_bytes();
        let pt_len_be = pt_len_u64.to_be_bytes();

        let frame_len = FLIGHTDECK_KEY_BYTES
            .checked_add(FLIGHTDECK_NONCE_BYTES)
            .and_then(|n| n.checked_add(8))
            .and_then(|n| n.checked_add(aad.len()))
            .and_then(|n| n.checked_add(8))
            .and_then(|n| n.checked_add(plaintext.len()))
            .ok_or(CtaiError::MalformedHeader)?;

        let mut tag = [0u8; FLIGHTDECK_TAG_BYTES];
        if frame_len <= SIV_STACK_FRAME_CAP {
            let mut stack_frame = Zeroizing::new([0u8; SIV_STACK_FRAME_CAP]);
            let mut cursor = stack_frame
                .get_mut(..frame_len)
                .ok_or(CtaiError::MalformedHeader)?;
            for part in [
                self.k_root.as_slice(),
                nonce.as_slice(),
                aad_len_be.as_slice(),
                aad,
                pt_len_be.as_slice(),
                plaintext,
            ] {
                let (head, rest) = cursor
                    .split_at_mut_checked(part.len())
                    .ok_or(CtaiError::MalformedHeader)?;
                head.copy_from_slice(part);
                cursor = rest;
            }
            let filled = stack_frame
                .get(..frame_len)
                .ok_or(CtaiError::MalformedHeader)?;
            kt256(filled, DOM_FDECK_SIV, &mut tag)?;
        } else {
            let mut heap_frame = Zeroizing::new(Vec::new());
            heap_frame
                .try_reserve_exact(frame_len)
                .map_err(|_| CtaiError::MalformedHeader)?;
            heap_frame.extend_from_slice(&self.k_root);
            heap_frame.extend_from_slice(nonce);
            heap_frame.extend_from_slice(&aad_len_be);
            heap_frame.extend_from_slice(aad);
            heap_frame.extend_from_slice(&pt_len_be);
            heap_frame.extend_from_slice(plaintext);
            kt256(&heap_frame, DOM_FDECK_SIV, &mut tag)?;
        }
        Ok(tag)
    }

    /// XORs the counter-indexed 8 KiB `TurboSHAKE256` Deck keystream directly into `buffer`.
    fn apply_deck_keystream(
        &self,
        nonce: &[u8; FLIGHTDECK_NONCE_BYTES],
        tag: &[u8; FLIGHTDECK_TAG_BYTES],
        buffer: &mut [u8],
    ) -> Result<(), CtaiError> {
        if buffer.is_empty() {
            return Ok(());
        }

        let enc_state = TurboShake256KeyedState::new(&self.k_enc, DOM_FDECK_STREAM)?;
        let mut ks = Zeroizing::new([0u8; FLIGHTDECK_STREAM_BLOCK_BYTES]);
        let mut block_idx = 0u32;

        let (full_blocks, tail) = buffer.as_chunks_mut::<FLIGHTDECK_STREAM_BLOCK_BYTES>();
        for blk in full_blocks {
            let mut h = enc_state.hasher();
            h.update(nonce);
            h.update(tag);
            h.update(&block_idx.to_be_bytes());
            h.finalize_xof(TURBOSHAKE_DEFAULT_DOMAIN, &mut *ks)?;
            xor_in_place(blk, &*ks);
            block_idx = block_idx.checked_add(1).ok_or(CtaiError::MalformedHeader)?;
        }

        if !tail.is_empty() {
            let mut h = enc_state.hasher();
            h.update(nonce);
            h.update(tag);
            h.update(&block_idx.to_be_bytes());
            let ks_tail = ks.get_mut(..tail.len()).ok_or(CtaiError::MalformedHeader)?;
            h.finalize_xof(TURBOSHAKE_DEFAULT_DOMAIN, ks_tail)?;
            xor_in_place(tail, ks_tail);
        }

        Ok(())
    }

    /// Encrypts `buffer` in-place and returns the 48-byte Synthetic IV / `CMT-4` tag.
    ///
    /// Rejects messages exceeding [`FLIGHTDECK_MAX_MESSAGE_BYTES`] or AAD exceeding
    /// [`FLIGHTDECK_MAX_AAD_BYTES`] with [`CtaiError::MalformedHeader`].
    pub fn seal_in_place_detached(
        &self,
        nonce: &[u8; FLIGHTDECK_NONCE_BYTES],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<[u8; FLIGHTDECK_TAG_BYTES], CtaiError> {
        let _dit = DitGuard::enter();
        if buffer.len() > FLIGHTDECK_MAX_MESSAGE_BYTES || aad.len() > FLIGHTDECK_MAX_AAD_BYTES {
            return Err(CtaiError::MalformedHeader);
        }
        let mut tag = self.derive_siv_tag(nonce, aad, buffer)?;
        if let Err(err) = self.apply_deck_keystream(nonce, &tag, buffer) {
            buffer.zeroize();
            tag.zeroize();
            return Err(err);
        }
        Ok(tag)
    }

    /// Decrypts and authenticates `buffer` in-place against the 48-byte `CMT-4` `tag`.
    ///
    /// Verifies the tag in constant time; on any authentication or framing failure,
    /// unconditionally wipes `buffer` to all zeros before returning an error.
    pub fn open_in_place_detached(
        &self,
        nonce: &[u8; FLIGHTDECK_NONCE_BYTES],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; FLIGHTDECK_TAG_BYTES],
    ) -> Result<(), CtaiError> {
        let _dit = DitGuard::enter();
        if buffer.len() > FLIGHTDECK_MAX_MESSAGE_BYTES || aad.len() > FLIGHTDECK_MAX_AAD_BYTES {
            buffer.zeroize();
            return Err(CtaiError::MalformedHeader);
        }
        if let Err(err) = self.apply_deck_keystream(nonce, tag, buffer) {
            buffer.zeroize();
            return Err(err);
        }
        let expected_tag = match self.derive_siv_tag(nonce, aad, buffer) {
            Ok(t) => Zeroizing::new(t),
            Err(err) => {
                buffer.zeroize();
                return Err(err);
            }
        };
        if ct_eq(&*expected_tag, tag) {
            Ok(())
        } else {
            buffer.zeroize();
            Err(CtaiError::AuthenticationFailed)
        }
    }

    /// Encrypts `plaintext` returning `(ciphertext, tag [48 B])`.
    pub fn seal_detached(
        &self,
        nonce: &[u8; FLIGHTDECK_NONCE_BYTES],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, [u8; FLIGHTDECK_TAG_BYTES]), CtaiError> {
        let _dit = DitGuard::enter();
        if plaintext.len() > FLIGHTDECK_MAX_MESSAGE_BYTES || aad.len() > FLIGHTDECK_MAX_AAD_BYTES {
            return Err(CtaiError::MalformedHeader);
        }
        let mut buf = Zeroizing::new(Vec::new());
        buf.try_reserve_exact(plaintext.len())
            .map_err(|_| CtaiError::MalformedHeader)?;
        buf.extend_from_slice(plaintext);
        let tag = self.seal_in_place_detached(nonce, aad, &mut buf)?;
        let ciphertext = core::mem::take(&mut *buf);
        Ok((ciphertext, tag))
    }

    /// Decrypts and authenticates `ciphertext` against `tag`, returning zeroizing plaintext.
    pub fn open_detached(
        &self,
        nonce: &[u8; FLIGHTDECK_NONCE_BYTES],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8; FLIGHTDECK_TAG_BYTES],
    ) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
        let _dit = DitGuard::enter();
        if ciphertext.len() > FLIGHTDECK_MAX_MESSAGE_BYTES || aad.len() > FLIGHTDECK_MAX_AAD_BYTES {
            return Err(CtaiError::MalformedHeader);
        }
        let mut plaintext = Zeroizing::new(Vec::new());
        plaintext
            .try_reserve_exact(ciphertext.len())
            .map_err(|_| CtaiError::MalformedHeader)?;
        plaintext.extend_from_slice(ciphertext);
        self.open_in_place_detached(nonce, aad, &mut plaintext, tag)?;
        Ok(plaintext)
    }
}

/// Stateless one-shot `CTAI-FLIGHTDECK-BO-v1` seal returning `(ciphertext, tag [48 B])`.
pub fn flightdeck_seal_detached(
    key: &[u8; FLIGHTDECK_KEY_BYTES],
    nonce: &[u8; FLIGHTDECK_NONCE_BYTES],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; FLIGHTDECK_TAG_BYTES]), CtaiError> {
    let _dit = DitGuard::enter();
    let session = FlightDeckSession::new(key);
    session.seal_detached(nonce, aad, plaintext)
}

/// Stateless one-shot `CTAI-FLIGHTDECK-BO-v1` open returning zeroizing plaintext or failing closed.
pub fn flightdeck_open_detached(
    key: &[u8; FLIGHTDECK_KEY_BYTES],
    nonce: &[u8; FLIGHTDECK_NONCE_BYTES],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; FLIGHTDECK_TAG_BYTES],
) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
    let _dit = DitGuard::enter();
    let session = FlightDeckSession::new(key);
    session.open_detached(nonce, aad, ciphertext, tag)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    #[test]
    fn flightdeck_session_implements_zeroize_on_drop() {
        assert_zeroize_on_drop::<FlightDeckSession>();
    }

    #[test]
    fn flightdeck_retains_k_root_and_derives_domain_separated_k_enc() {
        let key = [0x42u8; FLIGHTDECK_KEY_BYTES];
        let sess = FlightDeckSession::new(&key);
        assert_eq!(sess.k_root, key);
        assert_ne!(sess.k_enc, key);
        assert_ne!(sess.k_root, sess.k_enc);
    }
}
