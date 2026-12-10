//! `RFC 8032` `Ed25519` adapter (`AlgId::Ed25519 = 0x0101`) backed by audited `ed25519-dalek`.
//!
//! Enforces strict cofactor-less verification (`verify_strict`) rejecting small-order
//! and non-canonical points, plus mandatory [`verify_after_sign`] before releasing any signature.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::ct_eq;
use crate::error::CtaiError;
use crate::hash::sha3_256;
use crate::hw_guard::DitGuard;
use crate::sig::fault_guard::verify_after_sign;

/// `Ed25519` seed length in bytes (`32 B`).
pub const ED25519_SEED_BYTES: usize = 32;
/// `Ed25519` public key length in bytes (`32 B`).
pub const ED25519_VK_BYTES: usize = 32;
/// `Ed25519` signature length in bytes (`64 B`).
pub const ED25519_SIG_BYTES: usize = 64;

const ED25519_INTEGRITY_DOMAIN: &[u8; 19] = b"CTAI-ED25519-SK-v1\0";

fn compute_ed25519_key_integrity(
    sk_bytes: &[u8; ED25519_SEED_BYTES],
    vk_bytes: &[u8; ED25519_VK_BYTES],
) -> [u8; 32] {
    let mut buf = Zeroizing::new([0u8; 19 + ED25519_SEED_BYTES + ED25519_VK_BYTES]);
    let (dom, rest) = buf.split_at_mut(ED25519_INTEGRITY_DOMAIN.len());
    let (sk_dst, vk_dst) = rest.split_at_mut(ED25519_SEED_BYTES);
    dom.copy_from_slice(ED25519_INTEGRITY_DOMAIN);
    sk_dst.copy_from_slice(sk_bytes);
    vk_dst.copy_from_slice(vk_bytes);
    sha3_256(&*buf)
}

/// Pre-expanded `Ed25519` signing key (`ZeroizeOnDrop`, zero per-sign scalar derivation) with
/// `SHA3-256` DRAM key-integrity verification over the secret seed and cached verifying key.
///
/// Deliberately omits `Clone` and `Debug`.
pub struct Ed25519PreparedKey {
    sk: SigningKey,
    vk_bytes: [u8; ED25519_VK_BYTES],
    integrity_digest: [u8; 32],
}

impl Drop for Ed25519PreparedKey {
    fn drop(&mut self) {
        self.integrity_digest.zeroize();
    }
}

impl ZeroizeOnDrop for Ed25519PreparedKey {}

impl Ed25519PreparedKey {
    /// Expands a `32`-byte RFC 8032 seed once into a reusable `Ed25519` signing key.
    pub fn from_seed(seed: &[u8; ED25519_SEED_BYTES]) -> Self {
        let _dit = DitGuard::enter();
        let sk = SigningKey::from_bytes(seed);
        let vk_bytes = sk.verifying_key().to_bytes();
        let integrity_digest = compute_ed25519_key_integrity(sk.as_bytes(), &vk_bytes);
        Self {
            sk,
            vk_bytes,
            integrity_digest,
        }
    }

    /// Returns the cached `32`-byte `Ed25519` verifying key.
    #[inline]
    pub const fn verifying_key_bytes(&self) -> &[u8; ED25519_VK_BYTES] {
        &self.vk_bytes
    }

    /// Recomputes a fresh `SHA3-256` integrity digest over the live `Ed25519` secret and verifying key.
    pub fn key_integrity_digest(&self) -> [u8; 32] {
        compute_ed25519_key_integrity(self.sk.as_bytes(), &self.vk_bytes)
    }

    /// Verifies in constant time that no bit in the live `Ed25519` signing or verifying key
    /// material has flipped in DRAM since [`Self::from_seed`].
    pub fn verify_key_integrity(&self) -> Result<(), CtaiError> {
        let live = Zeroizing::new(self.key_integrity_digest());
        if ct_eq(&*live, &self.integrity_digest) {
            Ok(())
        } else {
            Err(CtaiError::FaultDetected)
        }
    }

    /// Test-only helper simulating a single-bit DRAM flip in the live `Ed25519` signing key.
    #[cfg(any(test, feature = "deterministic-testing"))]
    #[doc(hidden)]
    pub fn flip_signing_key_bit_for_test(&mut self, byte_idx: usize, bit_mask: u8) {
        let mut raw = Zeroizing::new(self.sk.to_bytes());
        if let Some(slot) = raw.get_mut(byte_idx) {
            *slot ^= bit_mask;
        }
        self.sk = SigningKey::from_bytes(&raw);
    }

    /// Signs `message` deterministically per RFC 8032 with mandatory key-integrity check and verify-after-sign.
    pub fn sign(&self, message: &[u8]) -> Result<[u8; ED25519_SIG_BYTES], CtaiError> {
        let _dit = DitGuard::enter();
        self.verify_key_integrity()?;
        let mut sig = self.sign_unverified(message);
        if let Err(e) = verify_after_sign(&sig, |s| {
            let arr: [u8; ED25519_SIG_BYTES] =
                s.try_into().map_err(|_| CtaiError::AuthenticationFailed)?;
            Ed25519Sig::verify(&self.vk_bytes, message, &arr)
        }) {
            sig.zeroize();
            return Err(e);
        }
        Ok(sig)
    }

    /// Internal combiner hook: signs without component-local verify-after-sign.
    #[doc(hidden)]
    pub fn sign_unverified(&self, message: &[u8]) -> [u8; ED25519_SIG_BYTES] {
        let _dit = DitGuard::enter();
        self.sk.sign(message).to_bytes()
    }
}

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
        let key = Ed25519PreparedKey::from_seed(seed);
        key.sign(message)
    }

    /// Internal combiner hook: signs from `seed` without component-local verify-after-sign.
    #[doc(hidden)]
    pub fn sign_unverified(
        seed: &[u8; ED25519_SEED_BYTES],
        message: &[u8],
    ) -> [u8; ED25519_SIG_BYTES] {
        let _dit = DitGuard::enter();
        let sk = SigningKey::from_bytes(seed);
        sk.sign(message).to_bytes()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_prepared_key_detects_secret_and_verifying_key_dram_bit_flips()
    -> Result<(), CtaiError> {
        let seed = [0x42u8; ED25519_SEED_BYTES];
        let mut key = Ed25519PreparedKey::from_seed(&seed);
        assert_eq!(key.verify_key_integrity(), Ok(()));
        let clean_digest = key.key_integrity_digest();

        // Flip 1 bit in secret key DRAM state -> digest changes & verify_key_integrity fails closed
        key.flip_signing_key_bit_for_test(7, 0x04);
        assert_ne!(key.key_integrity_digest(), clean_digest);
        assert_eq!(key.verify_key_integrity(), Err(CtaiError::FaultDetected));
        assert_eq!(key.sign(b"test-msg"), Err(CtaiError::FaultDetected));

        // Flip 1 bit in cached verifying key -> verify_key_integrity fails closed
        let mut key2 = Ed25519PreparedKey::from_seed(&seed);
        key2.vk_bytes[0] ^= 0x01;
        assert_eq!(key2.verify_key_integrity(), Err(CtaiError::FaultDetected));
        Ok(())
    }
}
