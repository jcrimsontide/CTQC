//! Fenced `CNSA-2.0-Strict (0x0301)` raw `SP 800-38D` `AES-256-GCM` & XOR stream nonces.

use alloc::vec::Vec;

use aes_gcm::{
    Aes256Gcm,
    aead::{AeadInOut, KeyInit},
};
use ctai_primitives::{CtaiError, DitGuard};
use zeroize::{Zeroize, Zeroizing};

/// `AES-256-GCM` nonce length in bytes (`96` bits).
pub const AES_GCM_NONCE_BYTES: usize = 12;

/// `AES-256-GCM` authentication tag length in bytes (`128` bits).
pub const AES_GCM_TAG_BYTES: usize = 16;

/// Hard maximum stream chunk sequence bound for `0x0301` (`chunk_seq < 2^32 - 1`, SP 800-38D §8).
pub const CNSA_MAX_STREAM_CHUNKS: u64 = u32::MAX as u64;

/// Encrypts `plaintext` with raw NIST SP 800-38D `AES-256-GCM` (`0x0301`).
pub fn seal_aes256_gcm_detached(
    key: &[u8; 32],
    nonce: &[u8; AES_GCM_NONCE_BYTES],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; AES_GCM_TAG_BYTES]), CtaiError> {
    let _dit = DitGuard::enter();
    let cipher = Aes256Gcm::new(key.into());
    let mut buf = plaintext.to_vec();
    let tag = cipher
        .encrypt_inout_detached(nonce.into(), aad, buf.as_mut_slice().into())
        .map_err(|_| CtaiError::AuthenticationFailed)?;
    let mut tag_bytes = [0u8; AES_GCM_TAG_BYTES];
    tag_bytes.copy_from_slice(tag.as_slice());
    Ok((buf, tag_bytes))
}

/// Decrypts `ciphertext` with raw NIST SP 800-38D `AES-256-GCM` (`0x0301`), wiping plaintext on error.
pub fn open_aes256_gcm_detached(
    key: &[u8; 32],
    nonce: &[u8; AES_GCM_NONCE_BYTES],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; AES_GCM_TAG_BYTES],
) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
    let _dit = DitGuard::enter();
    let cipher = Aes256Gcm::new(key.into());
    let mut buf = Zeroizing::new(ciphertext.to_vec());
    if cipher
        .decrypt_inout_detached(nonce.into(), aad, buf.as_mut_slice().into(), tag.into())
        .is_err()
    {
        buf.zeroize();
        return Err(CtaiError::AuthenticationFailed);
    }
    Ok(buf)
}

/// Derives the deterministic TLS 1.3-style XOR stream chunk nonce for `0x0301` (`SPEC.md` §2.2):
/// `nonce_seq = base_iv XOR (0x0000_0000 || u64be(chunk_seq))` with `chunk_seq < 2^32 - 1`.
pub fn derive_cnsa_stream_nonce(
    base_iv: &[u8; AES_GCM_NONCE_BYTES],
    chunk_seq: u64,
) -> Result<[u8; AES_GCM_NONCE_BYTES], CtaiError> {
    if chunk_seq >= CNSA_MAX_STREAM_CHUNKS {
        return Err(CtaiError::StreamStateViolation);
    }
    let seq_be = chunk_seq.to_be_bytes();
    let mut mask = [0u8; AES_GCM_NONCE_BYTES];
    if let Some(tail) = mask.get_mut(4..12) {
        tail.copy_from_slice(&seq_be);
    }
    let mut out = [0u8; AES_GCM_NONCE_BYTES];
    for (o, (b, m)) in out.iter_mut().zip(base_iv.iter().zip(mask.iter())) {
        *o = *b ^ *m;
    }
    Ok(out)
}
