//! 100% software constant-time MRAE (`XChaCha20-SIV`, `SPEC.md` §2.4).
//!
//! Used as the primary payload AEAD for `0x0102` (`CTAI-Sovereign-Max-Frodo`)
//! and as the `DEK` wrap AEAD for all `ALLOWS_MULTI_RECIPIENT` suites.

use alloc::vec::Vec;

use chacha20::XChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use ctai_primitives::hash::{Kmac256Hasher, kmac256};
use ctai_primitives::{CtaiError, DitGuard, SuiteId};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

/// `XChaCha20-SIV` nonce size in bytes (`192` bits).
pub const XCHACHA_SIV_NONCE_BYTES: usize = 24;

/// `XChaCha20-SIV` synthetic IV / base tag size in bytes (`192` bits).
pub const XCHACHA_SIV_TAG_BYTES: usize = 24;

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

fn compute_siv_into(
    k_siv: &[u8; 32],
    nonce: &[u8; XCHACHA_SIV_NONCE_BYTES],
    aad: &[u8],
    plaintext: &[u8],
    out_siv: &mut [u8; XCHACHA_SIV_TAG_BYTES],
) -> Result<(), CtaiError> {
    let mut hasher = Kmac256Hasher::new(k_siv, DOM_XSIV_TAG)?;
    hasher.update(&(XCHACHA_SIV_NONCE_BYTES as u16).to_be_bytes());
    hasher.update(nonce);
    hasher.update(&(aad.len() as u64).to_be_bytes());
    hasher.update(aad);
    hasher.update(&(plaintext.len() as u64).to_be_bytes());
    hasher.update(plaintext);
    hasher.finalize(out_siv);
    Ok(())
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
    let (k_siv, k_enc) = derive_subkeys(suite_id, k_root)?;
    let mut siv = [0u8; XCHACHA_SIV_TAG_BYTES];
    compute_siv_into(&k_siv, nonce, aad, plaintext, &mut siv)?;

    let mut ciphertext = plaintext.to_vec();
    let mut cipher = XChaCha20::new((&*k_enc).into(), (&siv).into());
    cipher.apply_keystream(&mut ciphertext);
    Ok((ciphertext, siv))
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
    let (k_siv, k_enc) = derive_subkeys(suite_id, k_root)?;

    let mut plaintext = Zeroizing::new(ciphertext.to_vec());
    let mut cipher = XChaCha20::new((&*k_enc).into(), tag.into());
    cipher.apply_keystream(&mut plaintext);

    let mut expected_siv = Zeroizing::new([0u8; XCHACHA_SIV_TAG_BYTES]);
    compute_siv_into(&k_siv, nonce, aad, &plaintext, &mut expected_siv)?;
    let ok = expected_siv.ct_eq(tag);
    Ok((plaintext, ok))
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
