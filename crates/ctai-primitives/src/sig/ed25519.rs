//! `RFC 8032` `Ed25519` adapter (`AlgId::Ed25519 = 0x0101`) backed by audited `ed25519-dalek`.
//!
//! Enforces strict cofactor-less verification (`verify_strict`) rejecting small-order
//! and non-canonical points, plus mandatory [`verify_after_sign`] before releasing any signature.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::error::CtaiError;
use crate::hw_guard::DitGuard;
use crate::sig::fault_guard::verify_after_sign;

/// `Ed25519` seed length in bytes (`32 B`).
pub const ED25519_SEED_BYTES: usize = 32;
/// `Ed25519` public key length in bytes (`32 B`).
pub const ED25519_VK_BYTES: usize = 32;
/// `Ed25519` signature length in bytes (`64 B`).
pub const ED25519_SIG_BYTES: usize = 64;

/// Sealed adapter for `RFC 8032` Pure `Ed25519`.
pub struct Ed25519Sig;

impl Ed25519Sig {
    /// Derives the `32`-byte Ed25519 verifying key from a `32`-byte seed.
    pub fn verifying_key_from_seed(seed: &[u8; ED25519_SEED_BYTES]) -> [u8; ED25519_VK_BYTES] {
        let _dit = DitGuard::enter();
        let sk = SigningKey::from_bytes(seed);
        sk.verifying_key().to_bytes()
    }

    /// Signs `message` deterministically per RFC 8032 and runs mandatory verify-after-sign.
    pub fn sign(
        seed: &[u8; ED25519_SEED_BYTES],
        message: &[u8],
    ) -> Result<[u8; ED25519_SIG_BYTES], CtaiError> {
        let _dit = DitGuard::enter();
        let sk = SigningKey::from_bytes(seed);
        let vk_bytes = sk.verifying_key().to_bytes();
        let sig = sk.sign(message).to_bytes();

        verify_after_sign(&sig, |s| {
            let arr: [u8; ED25519_SIG_BYTES] =
                s.try_into().map_err(|_| CtaiError::AuthenticationFailed)?;
            Self::verify(&vk_bytes, message, &arr)
        })?;

        Ok(sig)
    }

    /// Verifies `sig` strictly (`verify_strict`, rejecting small-order / non-canonical points).
    pub fn verify(
        vk_bytes: &[u8; ED25519_VK_BYTES],
        message: &[u8],
        sig_bytes: &[u8; ED25519_SIG_BYTES],
    ) -> Result<(), CtaiError> {
        let vk = VerifyingKey::from_bytes(vk_bytes).map_err(|_| CtaiError::AuthenticationFailed)?;
        let sig = Signature::from_bytes(sig_bytes);
        vk.verify_strict(message, &sig)
            .map_err(|_| CtaiError::AuthenticationFailed)
    }
}
