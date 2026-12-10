//! NIST FIPS 204 `ML-DSA-65` and `ML-DSA-87` adapters backed by `libcrux-ml-dsa`.
//!
//! Enforces seed-only expansion (zeroizing expanded signing keys immediately after use),
//! native FIPS 204 `context` binding (`<= 255` bytes), mandatory [`verify_after_sign`],
//! fixed-hedged-nonce dual execution (`Meng ePrint 2026/2567`), and `SHA3-256` DRAM
//! key-integrity verification on prepared signing keys (`Islam et al. 2022`).

use alloc::boxed::Box;
use alloc::vec::Vec;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::ct_eq;
use crate::error::CtaiError;
use crate::hash::sha3_256;
use crate::hw_guard::DitGuard;
use crate::sig::fault_guard::verify_after_sign;

/// FIPS 204 ML-DSA keygen seed size (`32 B`).
pub const MLDSA_SEED_BYTES: usize = 32;
/// FIPS 204 ML-DSA signing hedging randomness size (`32 B`).
pub const MLDSA_SIGN_RAND_BYTES: usize = 32;
/// Maximum FIPS 204 context byte length (`255 B`).
pub const MLDSA_MAX_CONTEXT_BYTES: usize = 255;

/// `ML-DSA-65` verifying key length (`1,952 B`, used by `0x0201` `RFC 10073`).
pub const MLDSA65_VK_BYTES: usize = 1952;
/// `ML-DSA-65` signature length (`3,309 B`).
pub const MLDSA65_SIG_BYTES: usize = 3309;

/// `ML-DSA-87` verifying key length (`2,592 B`, used by `0x0101`–`0x0103`, `0x0301`, `0x0F01`).
pub const MLDSA87_VK_BYTES: usize = 2592;
/// `ML-DSA-87` signature length (`4,627 B`).
pub const MLDSA87_SIG_BYTES: usize = 4627;

const MLDSA87_INTEGRITY_DOMAIN: &[u8] = b"CTAI-MLDSA87-PREP-v1";
const MLDSA65_INTEGRITY_DOMAIN: &[u8] = b"CTAI-MLDSA65-PREP-v1";

fn compute_mldsa_key_integrity(domain: &[u8], sk: &[u8], vk: &[u8]) -> [u8; 32] {
    let mut buf = Zeroizing::new(Vec::with_capacity(domain.len() + sk.len() + vk.len()));
    buf.extend_from_slice(domain);
    buf.extend_from_slice(sk);
    buf.extend_from_slice(vk);
    sha3_256(&buf)
}

/// Pre-expanded `ML-DSA-87` signing key (`ZeroizeOnDrop`, zero per-sign KeyGen) with
/// `SHA3-256` DRAM integrity verification over the full expanded signing & verifying keys.
///
/// Deliberately omits `Clone` and `Debug` to prevent accidental secret duplication or logging.
pub struct MlDsa87PreparedKey {
    kp: Box<libcrux_ml_dsa::ml_dsa_87::MLDSA87KeyPair>,
    integrity_digest: [u8; 32],
}

impl Drop for MlDsa87PreparedKey {
    fn drop(&mut self) {
        self.kp.signing_key.as_mut_slice().zeroize();
        self.integrity_digest.zeroize();
    }
}

impl ZeroizeOnDrop for MlDsa87PreparedKey {}

impl MlDsa87PreparedKey {
    /// Expands a `32`-byte FIPS 204 seed once into a reusable `ML-DSA-87` signing key.
    pub fn from_seed(seed: &[u8; MLDSA_SEED_BYTES]) -> Self {
        let _dit = DitGuard::enter();
        #[cfg(feature = "portable-scalar")]
        let kp = Box::new(libcrux_ml_dsa::ml_dsa_87::portable::generate_key_pair(
            *seed,
        ));
        #[cfg(not(feature = "portable-scalar"))]
        let kp = Box::new(libcrux_ml_dsa::ml_dsa_87::generate_key_pair(*seed));

        let integrity_digest = compute_mldsa_key_integrity(
            MLDSA87_INTEGRITY_DOMAIN,
            kp.signing_key.as_slice(),
            kp.verification_key.as_slice(),
        );
        Self {
            kp,
            integrity_digest,
        }
    }

    /// Returns the cached `2,592`-byte `ML-DSA-87` verifying key.
    #[inline]
    pub fn verifying_key_bytes(&self) -> &[u8] {
        self.kp.verification_key.as_slice()
    }

    /// Recomputes a fresh `SHA3-256` digest over the live expanded signing and verifying key bytes.
    #[doc(hidden)]
    pub fn key_integrity_digest(&self) -> [u8; 32] {
        compute_mldsa_key_integrity(
            MLDSA87_INTEGRITY_DOMAIN,
            self.kp.signing_key.as_slice(),
            self.kp.verification_key.as_slice(),
        )
    }

    /// Verifies in constant time that no bit in the expanded `ML-DSA-87` key material has
    /// flipped in DRAM since [`Self::from_seed`].
    pub fn verify_key_integrity(&self) -> Result<(), CtaiError> {
        let live = Zeroizing::new(self.key_integrity_digest());
        if ct_eq(&*live, &self.integrity_digest) {
            Ok(())
        } else {
            Err(CtaiError::FaultDetected)
        }
    }

    /// Test-only helper simulating a single-bit DRAM / Rowhammer flip in the expanded signing key.
    #[cfg(any(test, feature = "deterministic-testing"))]
    #[doc(hidden)]
    pub fn flip_signing_key_bit_for_test(&mut self, byte_idx: usize, bit_mask: u8) {
        if let Some(slot) = self.kp.signing_key.as_mut_slice().get_mut(byte_idx) {
            *slot ^= bit_mask;
        }
    }

    /// Signs `(message, context)` with mandatory key-integrity check and verify-after-sign.
    pub fn sign_deterministic(
        &self,
        message: &[u8],
        context: &[u8],
        randomness: &[u8; MLDSA_SIGN_RAND_BYTES],
    ) -> Result<Vec<u8>, CtaiError> {
        let _dit = DitGuard::enter();
        let mut sig_vec = self.sign_deterministic_unverified(message, context, randomness)?;
        let vk = self.verifying_key_bytes();
        if let Err(e) = verify_after_sign(&sig_vec, |s| MlDsa87Sig::verify(vk, message, context, s))
        {
            sig_vec.zeroize();
            return Err(e);
        }
        Ok(sig_vec)
    }

    /// Fixed-hedged-nonce dual-execution signing (`Meng ePrint 2026/2567`): executes `ML-DSA-87`
    /// signing twice over the exact same `rand`, checks constant-time equality between both
    /// outputs, verifies DRAM key integrity before/after, and runs [`verify_after_sign`].
    pub fn sign_dual_exec_with_rand(
        &self,
        message: &[u8],
        context: &[u8],
        rand: &[u8; MLDSA_SIGN_RAND_BYTES],
    ) -> Result<Vec<u8>, CtaiError> {
        let _dit = DitGuard::enter();
        let mut sig_vec = self.sign_dual_exec_unverified(message, context, rand)?;
        let vk = self.verifying_key_bytes();
        if let Err(e) = verify_after_sign(&sig_vec, |s| MlDsa87Sig::verify(vk, message, context, s))
        {
            sig_vec.zeroize();
            return Err(e);
        }
        Ok(sig_vec)
    }

    /// Internal combiner hook: executes fixed-hedged-nonce dual signing (`Meng ePrint 2026/2567`)
    /// with constant-time output comparison and DRAM key-integrity checks before and after,
    /// deferring signature verification to the composite recomputed-`M'` check.
    #[doc(hidden)]
    pub fn sign_dual_exec_unverified(
        &self,
        message: &[u8],
        context: &[u8],
        rand: &[u8; MLDSA_SIGN_RAND_BYTES],
    ) -> Result<Vec<u8>, CtaiError> {
        let _dit = DitGuard::enter();
        self.verify_key_integrity()?;
        let hedged_rand = Zeroizing::new(*rand);

        let mut sig1 = core::hint::black_box(self.sign_raw_once(
            core::hint::black_box(message),
            core::hint::black_box(context),
            core::hint::black_box(&*hedged_rand),
        )?);
        let mut sig2 = match self.sign_raw_once(
            core::hint::black_box(message),
            core::hint::black_box(context),
            core::hint::black_box(&*hedged_rand),
        ) {
            Ok(s) => core::hint::black_box(s),
            Err(e) => {
                sig1.zeroize();
                return Err(e);
            }
        };

        let same = ct_eq(&sig1, &sig2);
        sig2.zeroize();
        if !same {
            sig1.zeroize();
            return Err(CtaiError::FaultDetected);
        }

        if let Err(e) = self.verify_key_integrity() {
            sig1.zeroize();
            return Err(e);
        }
        Ok(sig1)
    }

    /// Internal combiner hook: signs without component-local verify-after-sign so the composite
    /// combiner runs a single authoritative recomputed-`M'` verify-after-sign across the bundle.
    #[doc(hidden)]
    pub fn sign_deterministic_unverified(
        &self,
        message: &[u8],
        context: &[u8],
        randomness: &[u8; MLDSA_SIGN_RAND_BYTES],
    ) -> Result<Vec<u8>, CtaiError> {
        let _dit = DitGuard::enter();
        self.verify_key_integrity()?;
        let mut sig = self.sign_raw_once(message, context, randomness)?;
        if let Err(e) = self.verify_key_integrity() {
            sig.zeroize();
            return Err(e);
        }
        Ok(sig)
    }

    fn sign_raw_once(
        &self,
        message: &[u8],
        context: &[u8],
        randomness: &[u8; MLDSA_SIGN_RAND_BYTES],
    ) -> Result<Vec<u8>, CtaiError> {
        if context.len() > MLDSA_MAX_CONTEXT_BYTES {
            return Err(CtaiError::InvalidKeyLength);
        }
        #[cfg(feature = "portable-scalar")]
        let sig_res = libcrux_ml_dsa::ml_dsa_87::portable::sign(
            &self.kp.signing_key,
            message,
            context,
            *randomness,
        );
        #[cfg(not(feature = "portable-scalar"))]
        let sig_res =
            libcrux_ml_dsa::ml_dsa_87::sign(&self.kp.signing_key, message, context, *randomness);
        let sig = sig_res.map_err(|_| CtaiError::FaultDetected)?;
        Ok(sig.as_slice().to_vec())
    }
}

/// Pre-expanded `ML-DSA-65` signing key (`ZeroizeOnDrop`, zero per-sign KeyGen) with
/// `SHA3-256` DRAM integrity verification over the full expanded signing & verifying keys.
///
/// Deliberately omits `Clone` and `Debug` to prevent accidental secret duplication or logging.
pub struct MlDsa65PreparedKey {
    kp: Box<libcrux_ml_dsa::ml_dsa_65::MLDSA65KeyPair>,
    integrity_digest: [u8; 32],
}

impl Drop for MlDsa65PreparedKey {
    fn drop(&mut self) {
        self.kp.signing_key.as_mut_slice().zeroize();
        self.integrity_digest.zeroize();
    }
}

impl ZeroizeOnDrop for MlDsa65PreparedKey {}

impl MlDsa65PreparedKey {
    /// Expands a `32`-byte FIPS 204 seed once into a reusable `ML-DSA-65` signing key.
    pub fn from_seed(seed: &[u8; MLDSA_SEED_BYTES]) -> Self {
        let _dit = DitGuard::enter();
        #[cfg(feature = "portable-scalar")]
        let kp = Box::new(libcrux_ml_dsa::ml_dsa_65::portable::generate_key_pair(
            *seed,
        ));
        #[cfg(not(feature = "portable-scalar"))]
        let kp = Box::new(libcrux_ml_dsa::ml_dsa_65::generate_key_pair(*seed));

        let integrity_digest = compute_mldsa_key_integrity(
            MLDSA65_INTEGRITY_DOMAIN,
            kp.signing_key.as_slice(),
            kp.verification_key.as_slice(),
        );
        Self {
            kp,
            integrity_digest,
        }
    }

    /// Returns the cached `1,952`-byte `ML-DSA-65` verifying key.
    #[inline]
    pub fn verifying_key_bytes(&self) -> &[u8] {
        self.kp.verification_key.as_slice()
    }

    /// Recomputes a fresh `SHA3-256` digest over the live expanded signing and verifying key bytes.
    #[doc(hidden)]
    pub fn key_integrity_digest(&self) -> [u8; 32] {
        compute_mldsa_key_integrity(
            MLDSA65_INTEGRITY_DOMAIN,
            self.kp.signing_key.as_slice(),
            self.kp.verification_key.as_slice(),
        )
    }

    /// Verifies in constant time that no bit in the expanded `ML-DSA-65` key material has
    /// flipped in DRAM since [`Self::from_seed`].
    pub fn verify_key_integrity(&self) -> Result<(), CtaiError> {
        let live = Zeroizing::new(self.key_integrity_digest());
        if ct_eq(&*live, &self.integrity_digest) {
            Ok(())
        } else {
            Err(CtaiError::FaultDetected)
        }
    }

    /// Test-only helper simulating a single-bit DRAM / Rowhammer flip in the expanded signing key.
    #[cfg(any(test, feature = "deterministic-testing"))]
    #[doc(hidden)]
    pub fn flip_signing_key_bit_for_test(&mut self, byte_idx: usize, bit_mask: u8) {
        if let Some(slot) = self.kp.signing_key.as_mut_slice().get_mut(byte_idx) {
            *slot ^= bit_mask;
        }
    }

    /// Signs `(message, context)` with mandatory key-integrity check and verify-after-sign.
    pub fn sign_deterministic(
        &self,
        message: &[u8],
        context: &[u8],
        randomness: &[u8; MLDSA_SIGN_RAND_BYTES],
    ) -> Result<Vec<u8>, CtaiError> {
        let _dit = DitGuard::enter();
        let mut sig_vec = self.sign_deterministic_unverified(message, context, randomness)?;
        let vk = self.verifying_key_bytes();
        if let Err(e) = verify_after_sign(&sig_vec, |s| MlDsa65Sig::verify(vk, message, context, s))
        {
            sig_vec.zeroize();
            return Err(e);
        }
        Ok(sig_vec)
    }

    /// Fixed-hedged-nonce dual-execution signing (`Meng ePrint 2026/2567`): executes `ML-DSA-65`
    /// signing twice over the exact same `rand`, checks constant-time equality between both
    /// outputs, verifies DRAM key integrity before/after, and runs [`verify_after_sign`].
    pub fn sign_dual_exec_with_rand(
        &self,
        message: &[u8],
        context: &[u8],
        rand: &[u8; MLDSA_SIGN_RAND_BYTES],
    ) -> Result<Vec<u8>, CtaiError> {
        let _dit = DitGuard::enter();
        let mut sig_vec = self.sign_dual_exec_unverified(message, context, rand)?;
        let vk = self.verifying_key_bytes();
        if let Err(e) = verify_after_sign(&sig_vec, |s| MlDsa65Sig::verify(vk, message, context, s))
        {
            sig_vec.zeroize();
            return Err(e);
        }
        Ok(sig_vec)
    }

    /// Internal combiner hook: executes fixed-hedged-nonce dual signing (`Meng ePrint 2026/2567`)
    /// with constant-time output comparison and DRAM key-integrity checks before and after,
    /// deferring signature verification to the composite recomputed-`M'` check.
    #[doc(hidden)]
    pub fn sign_dual_exec_unverified(
        &self,
        message: &[u8],
        context: &[u8],
        rand: &[u8; MLDSA_SIGN_RAND_BYTES],
    ) -> Result<Vec<u8>, CtaiError> {
        let _dit = DitGuard::enter();
        self.verify_key_integrity()?;
        let hedged_rand = Zeroizing::new(*rand);

        let mut sig1 = core::hint::black_box(self.sign_raw_once(
            core::hint::black_box(message),
            core::hint::black_box(context),
            core::hint::black_box(&*hedged_rand),
        )?);
        let mut sig2 = match self.sign_raw_once(
            core::hint::black_box(message),
            core::hint::black_box(context),
            core::hint::black_box(&*hedged_rand),
        ) {
            Ok(s) => core::hint::black_box(s),
            Err(e) => {
                sig1.zeroize();
                return Err(e);
            }
        };

        let same = ct_eq(&sig1, &sig2);
        sig2.zeroize();
        if !same {
            sig1.zeroize();
            return Err(CtaiError::FaultDetected);
        }

        if let Err(e) = self.verify_key_integrity() {
            sig1.zeroize();
            return Err(e);
        }
        Ok(sig1)
    }

    /// Internal combiner hook: signs without component-local verify-after-sign so the composite
    /// combiner runs a single authoritative recomputed-`M'` verify-after-sign across the bundle.
    #[doc(hidden)]
    pub fn sign_deterministic_unverified(
        &self,
        message: &[u8],
        context: &[u8],
        randomness: &[u8; MLDSA_SIGN_RAND_BYTES],
    ) -> Result<Vec<u8>, CtaiError> {
        let _dit = DitGuard::enter();
        self.verify_key_integrity()?;
        let mut sig = self.sign_raw_once(message, context, randomness)?;
        if let Err(e) = self.verify_key_integrity() {
            sig.zeroize();
            return Err(e);
        }
        Ok(sig)
    }

    fn sign_raw_once(
        &self,
        message: &[u8],
        context: &[u8],
        randomness: &[u8; MLDSA_SIGN_RAND_BYTES],
    ) -> Result<Vec<u8>, CtaiError> {
        if context.len() > MLDSA_MAX_CONTEXT_BYTES {
            return Err(CtaiError::InvalidKeyLength);
        }
        #[cfg(feature = "portable-scalar")]
        let sig_res = libcrux_ml_dsa::ml_dsa_65::portable::sign(
            &self.kp.signing_key,
            message,
            context,
            *randomness,
        );
        #[cfg(not(feature = "portable-scalar"))]
        let sig_res =
            libcrux_ml_dsa::ml_dsa_65::sign(&self.kp.signing_key, message, context, *randomness);
        let sig = sig_res.map_err(|_| CtaiError::FaultDetected)?;
        Ok(sig.as_slice().to_vec())
    }
}

/// Sealed adapter for FIPS 204 `ML-DSA-87` (`libcrux-ml-dsa`).
pub struct MlDsa87Sig;

impl MlDsa87Sig {
    /// Deterministically derives the `2,592`-byte verifying key from a `32`-byte seed.
    pub fn verifying_key_from_seed(seed: &[u8; MLDSA_SEED_BYTES]) -> Vec<u8> {
        let _dit = DitGuard::enter();
        #[cfg(feature = "portable-scalar")]
        let mut kp = Box::new(libcrux_ml_dsa::ml_dsa_87::portable::generate_key_pair(
            *seed,
        ));
        #[cfg(not(feature = "portable-scalar"))]
        let mut kp = Box::new(libcrux_ml_dsa::ml_dsa_87::generate_key_pair(*seed));

        let vk = kp.verification_key.as_slice().to_vec();
        kp.signing_key.as_mut_slice().zeroize();
        vk
    }

    /// Signs `(message, context)` from `seed` + `randomness`, zeroizing expanded key material
    /// and running mandatory verify-after-sign before returning the `4,627`-byte signature.
    pub fn sign_deterministic(
        seed: &[u8; MLDSA_SEED_BYTES],
        message: &[u8],
        context: &[u8],
        randomness: &[u8; MLDSA_SIGN_RAND_BYTES],
    ) -> Result<Vec<u8>, CtaiError> {
        let _dit = DitGuard::enter();
        let key = MlDsa87PreparedKey::from_seed(seed);
        key.sign_deterministic(message, context, randomness)
    }

    /// Fixed-hedged-nonce dual-execution signing (`Meng ePrint 2026/2567`) from `seed` + `rand`
    /// with constant-time dual-output equality and mandatory [`verify_after_sign`].
    pub fn sign_dual_exec_with_rand(
        seed: &[u8; MLDSA_SEED_BYTES],
        message: &[u8],
        context: &[u8],
        rand: &[u8; MLDSA_SIGN_RAND_BYTES],
    ) -> Result<Vec<u8>, CtaiError> {
        let _dit = DitGuard::enter();
        let key = MlDsa87PreparedKey::from_seed(seed);
        key.sign_dual_exec_with_rand(message, context, rand)
    }

    /// Internal combiner hook: signs from `seed` using fixed-hedged-nonce dual execution without
    /// component-local verify-after-sign.
    #[doc(hidden)]
    pub fn sign_dual_exec_unverified(
        seed: &[u8; MLDSA_SEED_BYTES],
        message: &[u8],
        context: &[u8],
        rand: &[u8; MLDSA_SIGN_RAND_BYTES],
    ) -> Result<Vec<u8>, CtaiError> {
        let _dit = DitGuard::enter();
        let key = MlDsa87PreparedKey::from_seed(seed);
        key.sign_dual_exec_unverified(message, context, rand)
    }

    /// Internal combiner hook: signs from `seed` without component-local verify-after-sign.
    #[doc(hidden)]
    pub fn sign_deterministic_unverified(
        seed: &[u8; MLDSA_SEED_BYTES],
        message: &[u8],
        context: &[u8],
        randomness: &[u8; MLDSA_SIGN_RAND_BYTES],
    ) -> Result<Vec<u8>, CtaiError> {
        let _dit = DitGuard::enter();
        let key = MlDsa87PreparedKey::from_seed(seed);
        key.sign_deterministic_unverified(message, context, randomness)
    }

    /// Verifies an `ML-DSA-87` signature with native FIPS 204 `context` binding.
    pub fn verify(
        vk_bytes: &[u8],
        message: &[u8],
        context: &[u8],
        sig_bytes: &[u8],
    ) -> Result<(), CtaiError> {
        if context.len() > MLDSA_MAX_CONTEXT_BYTES {
            return Err(CtaiError::AuthenticationFailed);
        }
        let vk_arr: [u8; MLDSA87_VK_BYTES] = vk_bytes
            .try_into()
            .map_err(|_| CtaiError::AuthenticationFailed)?;
        let sig_arr: [u8; MLDSA87_SIG_BYTES] = sig_bytes
            .try_into()
            .map_err(|_| CtaiError::AuthenticationFailed)?;

        let vk = Box::new(libcrux_ml_dsa::MLDSAVerificationKey::new(vk_arr));
        let sig = Box::new(libcrux_ml_dsa::MLDSASignature::new(sig_arr));

        #[cfg(feature = "portable-scalar")]
        let res = libcrux_ml_dsa::ml_dsa_87::portable::verify(&vk, message, context, &sig);
        #[cfg(not(feature = "portable-scalar"))]
        let res = libcrux_ml_dsa::ml_dsa_87::verify(&vk, message, context, &sig);

        res.map_err(|_| CtaiError::AuthenticationFailed)
    }
}

/// Sealed adapter for FIPS 204 `ML-DSA-65` (`libcrux-ml-dsa`; used by `0x0201` `RFC 10073`).
pub struct MlDsa65Sig;

impl MlDsa65Sig {
    /// Deterministically derives the `1,952`-byte verifying key from a `32`-byte seed.
    pub fn verifying_key_from_seed(seed: &[u8; MLDSA_SEED_BYTES]) -> Vec<u8> {
        let _dit = DitGuard::enter();
        #[cfg(feature = "portable-scalar")]
        let mut kp = Box::new(libcrux_ml_dsa::ml_dsa_65::portable::generate_key_pair(
            *seed,
        ));
        #[cfg(not(feature = "portable-scalar"))]
        let mut kp = Box::new(libcrux_ml_dsa::ml_dsa_65::generate_key_pair(*seed));

        let vk = kp.verification_key.as_slice().to_vec();
        kp.signing_key.as_mut_slice().zeroize();
        vk
    }

    /// Signs `(message, context)` from `seed` + `randomness` with mandatory verify-after-sign.
    pub fn sign_deterministic(
        seed: &[u8; MLDSA_SEED_BYTES],
        message: &[u8],
        context: &[u8],
        randomness: &[u8; MLDSA_SIGN_RAND_BYTES],
    ) -> Result<Vec<u8>, CtaiError> {
        let _dit = DitGuard::enter();
        let key = MlDsa65PreparedKey::from_seed(seed);
        key.sign_deterministic(message, context, randomness)
    }

    /// Fixed-hedged-nonce dual-execution signing (`Meng ePrint 2026/2567`) from `seed` + `rand`
    /// with constant-time dual-output equality and mandatory [`verify_after_sign`].
    pub fn sign_dual_exec_with_rand(
        seed: &[u8; MLDSA_SEED_BYTES],
        message: &[u8],
        context: &[u8],
        rand: &[u8; MLDSA_SIGN_RAND_BYTES],
    ) -> Result<Vec<u8>, CtaiError> {
        let _dit = DitGuard::enter();
        let key = MlDsa65PreparedKey::from_seed(seed);
        key.sign_dual_exec_with_rand(message, context, rand)
    }

    /// Internal combiner hook: signs from `seed` using fixed-hedged-nonce dual execution without
    /// component-local verify-after-sign.
    #[doc(hidden)]
    pub fn sign_dual_exec_unverified(
        seed: &[u8; MLDSA_SEED_BYTES],
        message: &[u8],
        context: &[u8],
        rand: &[u8; MLDSA_SIGN_RAND_BYTES],
    ) -> Result<Vec<u8>, CtaiError> {
        let _dit = DitGuard::enter();
        let key = MlDsa65PreparedKey::from_seed(seed);
        key.sign_dual_exec_unverified(message, context, rand)
    }

    /// Internal combiner hook: signs from `seed` without component-local verify-after-sign.
    #[doc(hidden)]
    pub fn sign_deterministic_unverified(
        seed: &[u8; MLDSA_SEED_BYTES],
        message: &[u8],
        context: &[u8],
        randomness: &[u8; MLDSA_SIGN_RAND_BYTES],
    ) -> Result<Vec<u8>, CtaiError> {
        let _dit = DitGuard::enter();
        let key = MlDsa65PreparedKey::from_seed(seed);
        key.sign_deterministic_unverified(message, context, randomness)
    }

    /// Verifies an `ML-DSA-65` signature with native FIPS 204 `context` binding.
    pub fn verify(
        vk_bytes: &[u8],
        message: &[u8],
        context: &[u8],
        sig_bytes: &[u8],
    ) -> Result<(), CtaiError> {
        if context.len() > MLDSA_MAX_CONTEXT_BYTES {
            return Err(CtaiError::AuthenticationFailed);
        }
        let vk_arr: [u8; MLDSA65_VK_BYTES] = vk_bytes
            .try_into()
            .map_err(|_| CtaiError::AuthenticationFailed)?;
        let sig_arr: [u8; MLDSA65_SIG_BYTES] = sig_bytes
            .try_into()
            .map_err(|_| CtaiError::AuthenticationFailed)?;

        let vk = Box::new(libcrux_ml_dsa::MLDSAVerificationKey::new(vk_arr));
        let sig = Box::new(libcrux_ml_dsa::MLDSASignature::new(sig_arr));

        #[cfg(feature = "portable-scalar")]
        let res = libcrux_ml_dsa::ml_dsa_65::portable::verify(&vk, message, context, &sig);
        #[cfg(not(feature = "portable-scalar"))]
        let res = libcrux_ml_dsa::ml_dsa_65::verify(&vk, message, context, &sig);

        res.map_err(|_| CtaiError::AuthenticationFailed)
    }
}

/// Fixed-hedged-nonce `ML-DSA-65` dual-execution signing (`Meng ePrint 2026/2567`).
///
/// Runs `libcrux-ml-dsa` twice with the exact same `(seed, message, context, rand)`, verifies
/// constant-time byte equality between both runs, and executes mandatory [`verify_after_sign`].
pub fn sign_ml_dsa65_dual_exec_with_rand(
    seed: &[u8; MLDSA_SEED_BYTES],
    message: &[u8],
    context: &[u8],
    rand: &[u8; MLDSA_SIGN_RAND_BYTES],
) -> Result<Vec<u8>, CtaiError> {
    MlDsa65Sig::sign_dual_exec_with_rand(seed, message, context, rand)
}

/// Fixed-hedged-nonce `ML-DSA-87` dual-execution signing (`Meng ePrint 2026/2567`).
///
/// Runs `libcrux-ml-dsa` twice with the exact same `(seed, message, context, rand)`, verifies
/// constant-time byte equality between both runs, and executes mandatory [`verify_after_sign`].
pub fn sign_ml_dsa87_dual_exec_with_rand(
    seed: &[u8; MLDSA_SEED_BYTES],
    message: &[u8],
    context: &[u8],
    rand: &[u8; MLDSA_SIGN_RAND_BYTES],
) -> Result<Vec<u8>, CtaiError> {
    MlDsa87Sig::sign_dual_exec_with_rand(seed, message, context, rand)
}

/// Fixed-hedged-nonce `ML-DSA-65` dual-execution signing over a pre-expanded [`MlDsa65PreparedKey`].
pub fn sign_ml_dsa65_prepared_dual_exec_with_rand(
    key: &MlDsa65PreparedKey,
    message: &[u8],
    context: &[u8],
    rand: &[u8; MLDSA_SIGN_RAND_BYTES],
) -> Result<Vec<u8>, CtaiError> {
    key.sign_dual_exec_with_rand(message, context, rand)
}

/// Fixed-hedged-nonce `ML-DSA-87` dual-execution signing over a pre-expanded [`MlDsa87PreparedKey`].
pub fn sign_ml_dsa87_prepared_dual_exec_with_rand(
    key: &MlDsa87PreparedKey,
    message: &[u8],
    context: &[u8],
    rand: &[u8; MLDSA_SIGN_RAND_BYTES],
) -> Result<Vec<u8>, CtaiError> {
    key.sign_dual_exec_with_rand(message, context, rand)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dual_exec_matches_single_exec_bit_for_bit_for_ml_dsa_65_and_87() -> Result<(), CtaiError> {
        let seed = [0x42u8; MLDSA_SEED_BYTES];
        let rand = [0x77u8; MLDSA_SIGN_RAND_BYTES];
        let msg = b"fixed-hedged-nonce dual execution test";
        let ctx = b"ctqc-dual-ctx";

        let prep65 = MlDsa65PreparedKey::from_seed(&seed);
        let single65 = MlDsa65Sig::sign_deterministic(&seed, msg, ctx, &rand)?;
        let dual65 = sign_ml_dsa65_dual_exec_with_rand(&seed, msg, ctx, &rand)?;
        let prep_dual65 = sign_ml_dsa65_prepared_dual_exec_with_rand(&prep65, msg, ctx, &rand)?;
        assert_eq!(single65, dual65);
        assert_eq!(single65, prep_dual65);
        MlDsa65Sig::verify(prep65.verifying_key_bytes(), msg, ctx, &dual65)?;

        let prep87 = MlDsa87PreparedKey::from_seed(&seed);
        let single87 = MlDsa87Sig::sign_deterministic(&seed, msg, ctx, &rand)?;
        let dual87 = sign_ml_dsa87_dual_exec_with_rand(&seed, msg, ctx, &rand)?;
        let prep_dual87 = sign_ml_dsa87_prepared_dual_exec_with_rand(&prep87, msg, ctx, &rand)?;
        assert_eq!(single87, dual87);
        assert_eq!(single87, prep_dual87);
        MlDsa87Sig::verify(prep87.verifying_key_bytes(), msg, ctx, &dual87)?;
        Ok(())
    }

    #[test]
    fn prepared_key_integrity_guard_catches_single_bit_dram_flip() {
        let seed = [0x99u8; MLDSA_SEED_BYTES];
        let rand = [0x11u8; MLDSA_SIGN_RAND_BYTES];

        let mut prep87 = MlDsa87PreparedKey::from_seed(&seed);
        assert_eq!(prep87.verify_key_integrity(), Ok(()));
        prep87.flip_signing_key_bit_for_test(128, 0x08);
        assert_eq!(prep87.verify_key_integrity(), Err(CtaiError::FaultDetected));
        assert_eq!(
            prep87.sign_deterministic(b"m", b"c", &rand),
            Err(CtaiError::FaultDetected)
        );
        assert_eq!(
            prep87.sign_dual_exec_with_rand(b"m", b"c", &rand),
            Err(CtaiError::FaultDetected)
        );

        let mut prep65 = MlDsa65PreparedKey::from_seed(&seed);
        assert_eq!(prep65.verify_key_integrity(), Ok(()));
        prep65.flip_signing_key_bit_for_test(64, 0x01);
        assert_eq!(prep65.verify_key_integrity(), Err(CtaiError::FaultDetected));
        assert_eq!(
            prep65.sign_deterministic(b"m", b"c", &rand),
            Err(CtaiError::FaultDetected)
        );
        assert_eq!(
            prep65.sign_dual_exec_with_rand(b"m", b"c", &rand),
            Err(CtaiError::FaultDetected)
        );
    }
}
