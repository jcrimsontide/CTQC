//! Pre-FIPS-207 (NIST IR 8545) `HQC-256` code-based KEM adapter (`AlgId::Hqc256 = 0x0020`).
//!
//! Backed by RustCrypto `hqc-kem 0.1.0-rc.0` (**Tier-2 unaudited pre-standard crate**; see
//! `SPEC.md` §3). Known upstream pre-v1.0 audit blockers include decapsulation-time
//! regeneration of secret vector `y` (`pke.rs:147-150`) and non-constant-time sampler control
//! flow/indexing (`sampling.rs:78-83,135-154`); `0x0101`/`0x0103` remain non-default pending
//! finalized FIPS 207 (`0x0111`) remediation and external audit.

use alloc::boxed::Box;
use alloc::vec::Vec;
use zeroize::ZeroizeOnDrop;

use crate::error::CtaiError;
use crate::hw_guard::DitGuard;

/// `HQC-256` deterministic keygen seed size in bytes (`32 B`).
pub const HQC256_SEED_BYTES: usize = 32;
/// `HQC-256` encapsulation message randomness size in bytes (`32 B`).
pub const HQC256_MSG_BYTES: usize = 32;
/// `HQC-256` encapsulation salt size in bytes (`16 B`).
pub const HQC256_SALT_BYTES: usize = 16;
/// `HQC-256` public key size in bytes (`7,237 B`, FIPS 207 / HQC v5.0.0).
pub const HQC256_PK_BYTES: usize = 7237;
/// `HQC-256` ciphertext size in bytes (`14,421 B`).
pub const HQC256_CT_BYTES: usize = 14421;
/// `HQC-256` shared secret size in bytes (`32 B`).
pub const HQC256_SS_BYTES: usize = 32;

/// Pre-expanded `HQC-256` decapsulation key (`ZeroizeOnDrop`, zero per-decap KeyGen).
///
/// Deliberately omits `Clone` and `Debug` to prevent accidental secret duplication or logging.
pub struct Hqc256ExpandedKey {
    dk: Box<hqc_kem::hqc256::DecapsulationKey>,
    pk: Vec<u8>,
}

impl ZeroizeOnDrop for Hqc256ExpandedKey {}

impl Hqc256ExpandedKey {
    /// Expands a `32`-byte `HQC-256` seed once into a reusable decapsulation key.
    pub fn from_seed(seed: &[u8; HQC256_SEED_BYTES]) -> Self {
        let _dit = DitGuard::enter();
        let (ek, dk) = hqc_kem::Hqc256::generate_key_deterministic(seed);
        let pk = ek.as_ref().to_vec();
        Self {
            dk: Box::new(dk),
            pk,
        }
    }

    /// Returns the cached `7,237`-byte `HQC-256` public encapsulation key.
    #[inline]
    pub fn public_key_bytes(&self) -> &[u8] {
        &self.pk
    }

    /// Decapsulates `ct_bytes` using the cached `HQC-256` decapsulation key.
    pub fn decapsulate(&self, ct_bytes: &[u8]) -> Result<[u8; HQC256_SS_BYTES], CtaiError> {
        let _dit = DitGuard::enter();
        let ct = hqc_kem::hqc256::Ciphertext::try_from(ct_bytes)
            .map_err(|_| CtaiError::InvalidKeyLength)?;
        let ss = self.dk.decapsulate(&ct);
        let ss_arr: [u8; HQC256_SS_BYTES] = ss
            .as_ref()
            .try_into()
            .map_err(|_| CtaiError::InvalidKeyLength)?;
        Ok(ss_arr)
    }
}

/// Sealed adapter for FIPS 207 `HQC-256`.
pub struct Hqc256Kem;

impl Hqc256Kem {
    /// Deterministically derives the `7,237`-byte `HQC-256` encapsulation key from `seed`.
    pub fn public_key_from_seed(seed: &[u8; HQC256_SEED_BYTES]) -> Vec<u8> {
        let _dit = DitGuard::enter();
        let (ek, _dk) = hqc_kem::Hqc256::generate_key_deterministic(seed);
        ek.as_ref().to_vec()
    }

    /// Encapsulates deterministically under `pk_bytes` using `msg` (`32 B`) and `salt` (`16 B`).
    pub fn encapsulate_deterministic(
        pk_bytes: &[u8],
        msg: &[u8; HQC256_MSG_BYTES],
        salt: &[u8; HQC256_SALT_BYTES],
    ) -> Result<(Vec<u8>, [u8; HQC256_SS_BYTES]), CtaiError> {
        let _dit = DitGuard::enter();
        let ek = hqc_kem::hqc256::EncapsulationKey::try_from(pk_bytes)
            .map_err(|_| CtaiError::InvalidKeyLength)?;
        let (ct, ss) = ek
            .encapsulate_deterministic(msg, salt)
            .map_err(|_| CtaiError::InvalidKeyLength)?;
        let ss_arr: [u8; HQC256_SS_BYTES] = ss
            .as_ref()
            .try_into()
            .map_err(|_| CtaiError::InvalidKeyLength)?;
        Ok((ct.as_ref().to_vec(), ss_arr))
    }

    /// Seed-only `HQC-256` decapsulation with constant-time FO implicit rejection.
    pub fn decapsulate_from_seed(
        seed: &[u8; HQC256_SEED_BYTES],
        ct_bytes: &[u8],
    ) -> Result<[u8; HQC256_SS_BYTES], CtaiError> {
        let _dit = DitGuard::enter();
        let ct = hqc_kem::hqc256::Ciphertext::try_from(ct_bytes)
            .map_err(|_| CtaiError::InvalidKeyLength)?;
        let (_ek, dk) = hqc_kem::Hqc256::generate_key_deterministic(seed);
        let ss = dk.decapsulate(&ct);
        let ss_arr: [u8; HQC256_SS_BYTES] = ss
            .as_ref()
            .try_into()
            .map_err(|_| CtaiError::InvalidKeyLength)?;
        Ok(ss_arr)
    }
}
