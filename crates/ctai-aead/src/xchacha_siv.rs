//! 100% software constant-time MRAE (`XChaCha20-SIV`, `SPEC.md` §2.4).
//!
//! Used as the primary payload AEAD for `0x0102` (`CTAI-Sovereign-Max-Frodo`)
//! and as the `DEK` wrap AEAD for all `ALLOWS_MULTI_RECIPIENT` suites.

use alloc::vec::Vec;

use chacha20::XChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use ctai_primitives::hash::{Kmac256KeyedState, kmac256};
use ctai_primitives::{CtaiError, DitGuard, SuiteId};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// `XChaCha20-SIV` nonce size in bytes (`192` bits).
pub const XCHACHA_SIV_NONCE_BYTES: usize = 24;

/// `XChaCha20-SIV` synthetic IV / base tag size in bytes (`192` bits).
pub const XCHACHA_SIV_TAG_BYTES: usize = 24;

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

const DOM_XSIV_MAC: &[u8] = b"CTAI-XSIV-MAC-v1";
const DOM_XSIV_ENC: &[u8] = b"CTAI-XSIV-ENC-v1";
const DOM_XSIV_TAG: &[u8] = b"CTAI-XSIV-TAG-v1";

type SubkeyPair = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>);

fn derive_subkeys(suite_id: SuiteId, k_root: &[u8; 32]) -> Result<SubkeyPair, CtaiError> {
    let sid = suite_id.to_be_bytes();
    let mut k_siv = Zeroizing::new([0u8; 32]);
    let mut k_enc = Zeroizing::new([0u8; 32]);
    kmac256(k_root, &sid, DOM_XSIV_MAC, &mut *k_siv)?;
    kmac256(k_root, &sid, DOM_XSIV_ENC, &mut *k_enc)?;
    Ok((k_siv, k_enc))
}

/// Pre-keyed `XChaCha20-SIV` session state (`ZeroizeOnDrop`).
///
/// Pre-derives `(k_siv, k_enc)` and pre-absorbs `k_siv` into a [`Kmac256KeyedState`]
/// once per key, eliminating 6 redundant `Keccak-f[1600]` permutations per packet.
/// Deliberately omits `Clone` and `Debug`.
#[derive(ZeroizeOnDrop)]
pub struct XChaCha20SivSession {
    k_enc: [u8; 32],
    mac_state: Kmac256KeyedState,
}

impl XChaCha20SivSession {
    /// Initializes a pre-keyed `XChaCha20-SIV` session for `(suite_id, k_root)`.
    pub fn new(suite_id: SuiteId, k_root: &[u8; 32]) -> Result<Self, CtaiError> {
        let (k_siv, k_enc) = derive_subkeys(suite_id, k_root)?;
        let mac_state = Kmac256KeyedState::new(&*k_siv, DOM_XSIV_TAG)?;
        Ok(Self {
            k_enc: *k_enc,
            mac_state,
        })
    }

    #[inline]
    fn compute_siv_parts_into(
        &self,
        nonce: &[u8; XCHACHA_SIV_NONCE_BYTES],
        aad_parts: &[&[u8]],
        plaintext: &[u8],
        out_siv: &mut [u8; XCHACHA_SIV_TAG_BYTES],
    ) -> Result<(), CtaiError> {
        let aad_len: usize = aad_parts
            .iter()
            .try_fold(0usize, |acc, p| acc.checked_add(p.len()))
            .ok_or(CtaiError::MalformedHeader)?;
        let mut hasher = self.mac_state.hasher();
        hasher.update(&(XCHACHA_SIV_NONCE_BYTES as u16).to_be_bytes());
        hasher.update(nonce);
        hasher.update(&(aad_len as u64).to_be_bytes());
        for part in aad_parts {
            hasher.update(part);
        }
        hasher.update(&(plaintext.len() as u64).to_be_bytes());
        hasher.update(plaintext);
        hasher.finalize(out_siv);
        Ok(())
    }

    /// Encrypts `buffer` in-place (zero heap allocation) and returns `siv_tag`.
    pub(crate) fn seal_in_place_parts(
        &self,
        nonce: &[u8; XCHACHA_SIV_NONCE_BYTES],
        aad_parts: &[&[u8]],
        buffer: &mut [u8],
    ) -> Result<[u8; XCHACHA_SIV_TAG_BYTES], CtaiError> {
        check_xchacha_len(buffer.len())?;
        let mut siv = [0u8; XCHACHA_SIV_TAG_BYTES];
        self.compute_siv_parts_into(nonce, aad_parts, buffer, &mut siv)?;
        let mut cipher = XChaCha20::new((&self.k_enc).into(), (&siv).into());
        if cipher.try_apply_keystream(buffer).is_err() {
            buffer.zeroize();
            siv.zeroize();
            return Err(CtaiError::MalformedHeader);
        }
        Ok(siv)
    }

    /// Unconditionally decrypts `buffer` in-place (zero heap allocation) and returns constant-time tag validity.
    pub(crate) fn open_in_place_choice_parts(
        &self,
        nonce: &[u8; XCHACHA_SIV_NONCE_BYTES],
        aad_parts: &[&[u8]],
        buffer: &mut [u8],
        tag: &[u8; XCHACHA_SIV_TAG_BYTES],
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

        let mut expected_siv = Zeroizing::new([0u8; XCHACHA_SIV_TAG_BYTES]);
        if let Err(e) = self.compute_siv_parts_into(nonce, aad_parts, buffer, &mut expected_siv) {
            buffer.zeroize();
            return Err(e);
        }
        Ok(expected_siv.ct_eq(tag))
    }

    /// Encrypts `plaintext` directly into `out_buf` (appending ciphertext) and returns `siv_tag`.
    pub(crate) fn seal_into_parts(
        &self,
        nonce: &[u8; XCHACHA_SIV_NONCE_BYTES],
        aad_parts: &[&[u8]],
        plaintext: &[u8],
        out_buf: &mut Vec<u8>,
    ) -> Result<[u8; XCHACHA_SIV_TAG_BYTES], CtaiError> {
        check_xchacha_len(plaintext.len())?;
        let mut siv = [0u8; XCHACHA_SIV_TAG_BYTES];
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

    /// Encrypts `plaintext` with multi-part AAD returning `(ciphertext, siv_tag)`.
    pub fn seal_detached_parts(
        &self,
        nonce: &[u8; XCHACHA_SIV_NONCE_BYTES],
        aad_parts: &[&[u8]],
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, [u8; XCHACHA_SIV_TAG_BYTES]), CtaiError> {
        let _dit = DitGuard::enter();
        check_xchacha_len(plaintext.len())?;
        let mut out = Vec::with_capacity(plaintext.len());
        let siv = self.seal_into_parts(nonce, aad_parts, plaintext, &mut out)?;
        Ok((out, siv))
    }

    /// Unconditionally decrypts `ciphertext` and verifies `tag` in constant time over multi-part AAD.
    pub(crate) fn open_detached_choice_parts(
        &self,
        nonce: &[u8; XCHACHA_SIV_NONCE_BYTES],
        aad_parts: &[&[u8]],
        ciphertext: &[u8],
        tag: &[u8; XCHACHA_SIV_TAG_BYTES],
    ) -> Result<(Zeroizing<Vec<u8>>, Choice), CtaiError> {
        check_xchacha_len(ciphertext.len())?;
        let mut plaintext = Zeroizing::new(ciphertext.to_vec());
        let ok = self.open_in_place_choice_parts(nonce, aad_parts, &mut plaintext, tag)?;
        Ok((plaintext, ok))
    }
}

/// Encrypts `plaintext` under `XChaCha20-SIV` returning `(ciphertext, siv_tag [24 B])`.
pub fn xchacha20_siv_seal_detached(
    suite_id: SuiteId,
    k_root: &[u8; 32],
    nonce: &[u8; XCHACHA_SIV_NONCE_BYTES],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; XCHACHA_SIV_TAG_BYTES]), CtaiError> {
    let _dit = DitGuard::enter();
    let session = XChaCha20SivSession::new(suite_id, k_root)?;
    session.seal_detached_parts(nonce, &[aad], plaintext)
}

/// Internal helper performing unconditional `XChaCha20-SIV` decryption and returning
/// the constant-time verification `Choice` for combination with `RtC` `CMT-4` or `unwrap_dek_ct`.
pub(crate) fn xchacha20_siv_open_detached_choice(
    suite_id: SuiteId,
    k_root: &[u8; 32],
    nonce: &[u8; XCHACHA_SIV_NONCE_BYTES],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; XCHACHA_SIV_TAG_BYTES],
) -> Result<(Zeroizing<Vec<u8>>, Choice), CtaiError> {
    let session = XChaCha20SivSession::new(suite_id, k_root)?;
    session.open_detached_choice_parts(nonce, &[aad], ciphertext, tag)
}

/// Decrypts and authenticates `ciphertext` under `XChaCha20-SIV`, wiping plaintext on failure.
pub fn xchacha20_siv_open_detached(
    suite_id: SuiteId,
    k_root: &[u8; 32],
    nonce: &[u8; XCHACHA_SIV_NONCE_BYTES],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; XCHACHA_SIV_TAG_BYTES],
) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
    let _dit = DitGuard::enter();
    let (mut plaintext, ok) =
        xchacha20_siv_open_detached_choice(suite_id, k_root, nonce, aad, ciphertext, tag)?;
    if bool::from(ok) {
        Ok(plaintext)
    } else {
        plaintext.zeroize();
        Err(CtaiError::AuthenticationFailed)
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
