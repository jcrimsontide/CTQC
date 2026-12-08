//! NIST FIPS 204 `ML-DSA-65` and `ML-DSA-87` adapters backed by `libcrux-ml-dsa`.
//!
//! Enforces seed-only expansion (zeroizing expanded signing keys immediately after use),
//! native FIPS 204 `context` binding (`<= 255` bytes), and mandatory [`verify_after_sign`].

use alloc::boxed::Box;
use alloc::vec::Vec;
use zeroize::Zeroize;

use crate::error::CtaiError;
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
        if context.len() > MLDSA_MAX_CONTEXT_BYTES {
            return Err(CtaiError::InvalidKeyLength);
        }

        #[cfg(feature = "portable-scalar")]
        let mut kp = Box::new(libcrux_ml_dsa::ml_dsa_87::portable::generate_key_pair(
            *seed,
        ));
        #[cfg(not(feature = "portable-scalar"))]
        let mut kp = Box::new(libcrux_ml_dsa::ml_dsa_87::generate_key_pair(*seed));

        #[cfg(feature = "portable-scalar")]
        let sig_res = libcrux_ml_dsa::ml_dsa_87::portable::sign(
            &kp.signing_key,
            message,
            context,
            *randomness,
        );
        #[cfg(not(feature = "portable-scalar"))]
        let sig_res =
            libcrux_ml_dsa::ml_dsa_87::sign(&kp.signing_key, message, context, *randomness);

        kp.signing_key.as_mut_slice().zeroize();
        let sig = sig_res.map_err(|_| CtaiError::FaultDetected)?;
        let sig_vec = sig.as_slice().to_vec();

        verify_after_sign(&sig_vec, |s| {
            Self::verify(kp.verification_key.as_slice(), message, context, s)
        })?;

        Ok(sig_vec)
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
        if context.len() > MLDSA_MAX_CONTEXT_BYTES {
            return Err(CtaiError::InvalidKeyLength);
        }

        #[cfg(feature = "portable-scalar")]
        let mut kp = Box::new(libcrux_ml_dsa::ml_dsa_65::portable::generate_key_pair(
            *seed,
        ));
        #[cfg(not(feature = "portable-scalar"))]
        let mut kp = Box::new(libcrux_ml_dsa::ml_dsa_65::generate_key_pair(*seed));

        #[cfg(feature = "portable-scalar")]
        let sig_res = libcrux_ml_dsa::ml_dsa_65::portable::sign(
            &kp.signing_key,
            message,
            context,
            *randomness,
        );
        #[cfg(not(feature = "portable-scalar"))]
        let sig_res =
            libcrux_ml_dsa::ml_dsa_65::sign(&kp.signing_key, message, context, *randomness);

        kp.signing_key.as_mut_slice().zeroize();
        let sig = sig_res.map_err(|_| CtaiError::FaultDetected)?;
        let sig_vec = sig.as_slice().to_vec();

        verify_after_sign(&sig_vec, |s| {
            Self::verify(kp.verification_key.as_slice(), message, context, s)
        })?;

        Ok(sig_vec)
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
