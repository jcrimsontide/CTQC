//! 100% pure-software high-frequency MRAE (`XChaCha20-TurboSIV`) backed by RFC 9861
//! `TurboSHAKE256` (`Keccak-p[1600, 12]`, $c = 512$) for `0x0113` (`CTAI-Sovereign-Turbo-SW-MRAE`).
//!
//! Strictly `#![no_std]` + `alloc` and `#![forbid(unsafe_code)]`.

use alloc::vec::Vec;
use chacha20::XChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use ctai_primitives::turbo_hash::{TURBOSHAKE_DEFAULT_DOMAIN, TurboShake256KeyedState};
use ctai_primitives::{CtaiError, SuiteId};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// `XChaCha20-TurboSIV` nonce size in bytes (`192` bits).
pub const TURBO_SIV_NONCE_BYTES: usize = 24;
/// `XChaCha20-TurboSIV` synthetic IV / base tag size in bytes (`192` bits).
pub const TURBO_SIV_TAG_BYTES: usize = 24;

/// Conservative upper bound on a single `XChaCha20` message (`(2^32 - 2) * 64` bytes),
/// staying strictly below the 32-bit IETF ChaCha20 block counter overflow boundary.
const MAX_XCHACHA_MSG_BYTES: u64 = ((u32::MAX as u64) - 1) * 64;

#[inline]
const fn check_xchacha_len_u64(len_bytes: u64) -> Result<(), CtaiError> {
    if len_bytes > MAX_XCHACHA_MSG_BYTES {
        return Err(CtaiError::MalformedHeader);
    }
    Ok(())
}

#[inline]
fn check_xchacha_len(len: usize) -> Result<(), CtaiError> {
    let len_u64 = u64::try_from(len).map_err(|_| CtaiError::MalformedHeader)?;
    check_xchacha_len_u64(len_u64)
}

const DOM_TSIV_MAC: &[u8] = b"CTAI-TSIV-MAC-v1";
const DOM_TSIV_ENC: &[u8] = b"CTAI-TSIV-ENC-v1";
const DOM_TSIV_TAG: &[u8] = b"CTAI-TSIV-TAG-v1";

/// Pre-keyed `XChaCha20-TurboSIV` session state (`ZeroizeOnDrop`).
#[derive(ZeroizeOnDrop)]
pub struct XChaCha20TurboSivSession {
    k_enc: [u8; 32],
    mac_state: TurboShake256KeyedState,
}

impl XChaCha20TurboSivSession {
    /// Initializes a pre-keyed `XChaCha20-TurboSIV` session for `(suite_id, k_root)`.
    pub fn new(suite_id: SuiteId, k_root: &[u8; 32]) -> Result<Self, CtaiError> {
        let sid = suite_id.to_be_bytes();
        let mut k_siv = Zeroizing::new([0u8; 32]);
        let mut k_enc = Zeroizing::new([0u8; 32]);

        let st_mac = TurboShake256KeyedState::new(k_root, DOM_TSIV_MAC)?;
        let mut h_mac = st_mac.hasher();
        h_mac.update(&sid);
        h_mac.finalize_xof(TURBOSHAKE_DEFAULT_DOMAIN, &mut *k_siv)?;

        let st_enc = TurboShake256KeyedState::new(k_root, DOM_TSIV_ENC)?;
        let mut h_enc = st_enc.hasher();
        h_enc.update(&sid);
        h_enc.finalize_xof(TURBOSHAKE_DEFAULT_DOMAIN, &mut *k_enc)?;

        let mac_state = TurboShake256KeyedState::new(&*k_siv, DOM_TSIV_TAG)?;
        Ok(Self {
            k_enc: *k_enc,
            mac_state,
        })
    }

    #[inline]
    fn compute_siv_parts_into(
        &self,
        nonce: &[u8; TURBO_SIV_NONCE_BYTES],
        aad_parts: &[&[u8]],
        plaintext: &[u8],
        out_siv: &mut [u8; TURBO_SIV_TAG_BYTES],
    ) -> Result<(), CtaiError> {
        let aad_len: usize = aad_parts
            .iter()
            .try_fold(0usize, |acc, p| acc.checked_add(p.len()))
            .ok_or(CtaiError::MalformedHeader)?;
        let mut h = self.mac_state.hasher();
        h.update(&(TURBO_SIV_NONCE_BYTES as u16).to_be_bytes());
        h.update(nonce);
        h.update(&(aad_len as u64).to_be_bytes());
        for part in aad_parts {
            h.update(part);
        }
        h.update(&(plaintext.len() as u64).to_be_bytes());
        h.update(plaintext);
        h.finalize_xof(TURBOSHAKE_DEFAULT_DOMAIN, out_siv)
    }

    /// Encrypts `buffer` in-place (zero heap allocations) and returns `24 B` synthetic IV.
    pub(crate) fn seal_in_place_parts(
        &self,
        nonce: &[u8; TURBO_SIV_NONCE_BYTES],
        aad_parts: &[&[u8]],
        buffer: &mut [u8],
    ) -> Result<[u8; TURBO_SIV_TAG_BYTES], CtaiError> {
        check_xchacha_len(buffer.len())?;
        let mut siv = [0u8; TURBO_SIV_TAG_BYTES];
        self.compute_siv_parts_into(nonce, aad_parts, buffer, &mut siv)?;
        let mut cipher = XChaCha20::new((&self.k_enc).into(), (&siv).into());
        if cipher.try_apply_keystream(buffer).is_err() {
            buffer.zeroize();
            siv.zeroize();
            return Err(CtaiError::MalformedHeader);
        }
        Ok(siv)
    }

    /// Appends ciphertext into `out_buf` and returns `24 B` synthetic IV.
    pub(crate) fn seal_into_parts(
        &self,
        nonce: &[u8; TURBO_SIV_NONCE_BYTES],
        aad_parts: &[&[u8]],
        plaintext: &[u8],
        out_buf: &mut Vec<u8>,
    ) -> Result<[u8; TURBO_SIV_TAG_BYTES], CtaiError> {
        check_xchacha_len(plaintext.len())?;
        let mut siv = [0u8; TURBO_SIV_TAG_BYTES];
        self.compute_siv_parts_into(nonce, aad_parts, plaintext, &mut siv)?;
        let start = out_buf.len();
        out_buf.extend_from_slice(plaintext);
        if let Some(ct_slice) = out_buf.get_mut(start..) {
            let mut cipher = XChaCha20::new((&self.k_enc).into(), (&siv).into());
            if cipher.try_apply_keystream(ct_slice).is_err() {
                ct_slice.zeroize();
                out_buf.truncate(start);
                siv.zeroize();
                return Err(CtaiError::MalformedHeader);
            }
        }
        Ok(siv)
    }

    /// Unconditionally decrypts `buffer` in-place and returns constant-time tag validity.
    pub(crate) fn open_in_place_choice_parts(
        &self,
        nonce: &[u8; TURBO_SIV_NONCE_BYTES],
        aad_parts: &[&[u8]],
        buffer: &mut [u8],
        tag: &[u8; TURBO_SIV_TAG_BYTES],
    ) -> Result<Choice, CtaiError> {
        if let Err(e) = check_xchacha_len(buffer.len()) {
            buffer.zeroize();
            return Err(e);
        }
        let mut cipher = XChaCha20::new((&self.k_enc).into(), tag.into());
        if cipher.try_apply_keystream(buffer).is_err() {
            buffer.zeroize();
            return Err(CtaiError::MalformedHeader);
        }

        let mut expected_siv = Zeroizing::new([0u8; TURBO_SIV_TAG_BYTES]);
        if let Err(e) = self.compute_siv_parts_into(nonce, aad_parts, buffer, &mut expected_siv) {
            buffer.zeroize();
            return Err(e);
        }
        Ok(expected_siv.ct_eq(tag))
    }

    /// Unconditionally decrypts `ciphertext` into a `Zeroizing<Vec<u8>>` and returns validity `Choice`.
    pub(crate) fn open_detached_choice_parts(
        &self,
        nonce: &[u8; TURBO_SIV_NONCE_BYTES],
        aad_parts: &[&[u8]],
        ciphertext: &[u8],
        tag: &[u8; TURBO_SIV_TAG_BYTES],
    ) -> Result<(Zeroizing<Vec<u8>>, Choice), CtaiError> {
        check_xchacha_len(ciphertext.len())?;
        let mut plaintext = Zeroizing::new(ciphertext.to_vec());
        let ok = self.open_in_place_choice_parts(nonce, aad_parts, &mut plaintext, tag)?;
        Ok((plaintext, ok))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xchacha_counter_bound_rejects_oversized_messages_without_panicking() {
        assert_eq!(check_xchacha_len_u64(0), Ok(()));
        assert_eq!(check_xchacha_len_u64(MAX_XCHACHA_MSG_BYTES), Ok(()));
        assert_eq!(
            check_xchacha_len_u64(MAX_XCHACHA_MSG_BYTES + 1),
            Err(CtaiError::MalformedHeader)
        );
        assert_eq!(
            check_xchacha_len_u64(u64::MAX),
            Err(CtaiError::MalformedHeader)
        );
    }
}
