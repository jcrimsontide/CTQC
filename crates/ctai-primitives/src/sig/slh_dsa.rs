//! NIST FIPS 205 stateless `SLH-DSA-SHAKE-256s` and `SLH-DSA-SHAKE-256f` adapters.
//!
//! Powered by an owned `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` 4-way AVX2 / 2-way NEON
//! batched `libcrux-sha3` engine with NIST SP 800-230 IPD §3 top-tree caching and `std`
//! multi-core parallelism (cross-verified byte-for-byte against `slh-dsa 0.2.0` and official
//! FIPS 205 KATs). Passes native FIPS 205 `ctx` (`<= 255 B`) and enforces mandatory
//! [`verify_after_sign`] to defeat single-fault *Grafting Trees* attacks (Castelnovi, Martinelli,
//! and Prest, `PQCrypto 2018`, `ePrint 2018/102`; SPHINCS+ fault countermeasures in Genêt,
//! `TCHES 2023(2)`, `ePrint 2023/042`; `SPEC.md` §2.3).

use alloc::boxed::Box;
use alloc::vec::Vec;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CtaiError;
use crate::hw_guard::DitGuard;
use crate::sig::fault_guard::verify_after_sign;
use crate::sig::slh_dsa_fast::{FastSlhSigningKey, PARAMS_256F, PARAMS_256S, verify_fast};

/// `SLH-DSA-SHAKE-256{s,f}` seed length (`SK.seed [32] || SK.prf [32] || PK.seed [32] = 96 B`).
pub const SLHDSA256_SEED_BYTES: usize = 96;
/// `SLH-DSA-SHAKE-256{s,f}` verifying key length (`64 B`).
pub const SLHDSA256_VK_BYTES: usize = 64;
/// `SLH-DSA-SHAKE-256s` signature length (`29,792 B`, default `0x0101`).
pub const SLHDSA256S_SIG_BYTES: usize = 29792;
/// `SLH-DSA-SHAKE-256f` signature length (`49,856 B`, `0x0102`).
pub const SLHDSA256F_SIG_BYTES: usize = 49856;
/// Maximum FIPS 205 context length (`255 B`).
pub const SLHDSA_MAX_CONTEXT_BYTES: usize = 255;

/// Pre-expanded `SLH-DSA-SHAKE-256s` signing key (`ZeroizeOnDrop`).
///
/// Caches the full top XMSS tree (layer `7`, `16 KiB`, NIST SP 800-230 IPD §3) and `PK.root`
/// so repeated signings avoid re-computing the top XMSS tree on every call.
/// Deliberately omits `Clone` and `Debug`.
pub struct SlhDsaShake256sPreparedKey {
    inner: Box<FastSlhSigningKey>,
}

impl ZeroizeOnDrop for SlhDsaShake256sPreparedKey {}

impl SlhDsaShake256sPreparedKey {
    /// Expands a `96`-byte `SLH-DSA-SHAKE-256s` seed once into a reusable signing key.
    pub fn from_seed(seed: &[u8; SLHDSA256_SEED_BYTES]) -> Self {
        let _dit = DitGuard::enter();
        Self {
            inner: Box::new(FastSlhSigningKey::from_seed(PARAMS_256S, seed)),
        }
    }

    /// Returns the cached `64`-byte `SLH-DSA-SHAKE-256s` verifying key.
    #[inline]
    pub fn verifying_key_bytes(&self) -> &[u8; SLHDSA256_VK_BYTES] {
        self.inner.vk_bytes()
    }

    /// Signs `(message, ctx)` with mandatory verify-after-sign before returning.
    pub fn sign_deterministic(
        &self,
        message: &[u8],
        ctx: &[u8],
        opt_rand: Option<&[u8; 32]>,
    ) -> Result<Vec<u8>, CtaiError> {
        let _dit = DitGuard::enter();
        let mut sig_vec = self.sign_deterministic_unverified(message, ctx, opt_rand)?;
        let vk = self.verifying_key_bytes();
        if let Err(e) =
            verify_after_sign(&sig_vec, |s| verify_fast(PARAMS_256S, vk, message, ctx, s))
        {
            sig_vec.zeroize();
            return Err(e);
        }
        Ok(sig_vec)
    }

    /// Internal combiner hook: signs without component-local verify-after-sign so the composite
    /// combiner runs a single authoritative recomputed-`M'` verify-after-sign across the bundle.
    #[doc(hidden)]
    pub fn sign_deterministic_unverified(
        &self,
        message: &[u8],
        ctx: &[u8],
        opt_rand: Option<&[u8; 32]>,
    ) -> Result<Vec<u8>, CtaiError> {
        let _dit = DitGuard::enter();
        self.inner
            .sign_with_context_unverified(message, ctx, opt_rand)
    }
}

/// Pre-expanded `SLH-DSA-SHAKE-256f` signing key (`ZeroizeOnDrop`).
///
/// Caches the Top-2 XMSS trees (layers `16` and `15`, `17 KiB`, NIST SP 800-230 IPD §3)
/// and `PK.root` so repeated signings skip both top hypertree layers on every call.
/// Deliberately omits `Clone` and `Debug`.
pub struct SlhDsaShake256fPreparedKey {
    inner: Box<FastSlhSigningKey>,
}

impl ZeroizeOnDrop for SlhDsaShake256fPreparedKey {}

impl SlhDsaShake256fPreparedKey {
    /// Expands a `96`-byte `SLH-DSA-SHAKE-256f` seed once into a reusable signing key.
    pub fn from_seed(seed: &[u8; SLHDSA256_SEED_BYTES]) -> Self {
        let _dit = DitGuard::enter();
        Self {
            inner: Box::new(FastSlhSigningKey::from_seed(PARAMS_256F, seed)),
        }
    }

    /// Returns the cached `64`-byte `SLH-DSA-SHAKE-256f` verifying key.
    #[inline]
    pub fn verifying_key_bytes(&self) -> &[u8; SLHDSA256_VK_BYTES] {
        self.inner.vk_bytes()
    }

    /// Signs `(message, ctx)` with mandatory verify-after-sign before returning.
    pub fn sign_deterministic(
        &self,
        message: &[u8],
        ctx: &[u8],
        opt_rand: Option<&[u8; 32]>,
    ) -> Result<Vec<u8>, CtaiError> {
        let _dit = DitGuard::enter();
        let mut sig_vec = self.sign_deterministic_unverified(message, ctx, opt_rand)?;
        let vk = self.verifying_key_bytes();
        if let Err(e) =
            verify_after_sign(&sig_vec, |s| verify_fast(PARAMS_256F, vk, message, ctx, s))
        {
            sig_vec.zeroize();
            return Err(e);
        }
        Ok(sig_vec)
    }

    /// Internal combiner hook: signs without component-local verify-after-sign so the composite
    /// combiner runs a single authoritative recomputed-`M'` verify-after-sign across the bundle.
    #[doc(hidden)]
    pub fn sign_deterministic_unverified(
        &self,
        message: &[u8],
        ctx: &[u8],
        opt_rand: Option<&[u8; 32]>,
    ) -> Result<Vec<u8>, CtaiError> {
        let _dit = DitGuard::enter();
        self.inner
            .sign_with_context_unverified(message, ctx, opt_rand)
    }
}

/// Sealed adapter for FIPS 205 `SLH-DSA-SHAKE-256s` (`AlgId::SlhDsaShake256s = 0x0120`).
pub struct SlhDsaShake256sSig;

impl SlhDsaShake256sSig {
    /// Derives the `64`-byte `SLH-DSA-SHAKE-256s` verifying key from a `96`-byte seed.
    pub fn verifying_key_from_seed(seed: &[u8; SLHDSA256_SEED_BYTES]) -> [u8; SLHDSA256_VK_BYTES] {
        let _dit = DitGuard::enter();
        *SlhDsaShake256sPreparedKey::from_seed(seed).verifying_key_bytes()
    }

    /// Signs `(message, ctx)` with optional `32`-byte hedging randomness and mandatory verify-after-sign.
    pub fn sign_deterministic(
        seed: &[u8; SLHDSA256_SEED_BYTES],
        message: &[u8],
        ctx: &[u8],
        opt_rand: Option<&[u8; 32]>,
    ) -> Result<Vec<u8>, CtaiError> {
        let _dit = DitGuard::enter();
        let key = SlhDsaShake256sPreparedKey::from_seed(seed);
        key.sign_deterministic(message, ctx, opt_rand)
    }

    /// Internal combiner hook: signs from `seed` without component-local verify-after-sign.
    #[doc(hidden)]
    pub fn sign_deterministic_unverified(
        seed: &[u8; SLHDSA256_SEED_BYTES],
        message: &[u8],
        ctx: &[u8],
        opt_rand: Option<&[u8; 32]>,
    ) -> Result<Vec<u8>, CtaiError> {
        let _dit = DitGuard::enter();
        let key = SlhDsaShake256sPreparedKey::from_seed(seed);
        key.sign_deterministic_unverified(message, ctx, opt_rand)
    }

    /// Verifies an `SLH-DSA-SHAKE-256s` signature under native FIPS 205 `ctx`.
    pub fn verify(
        vk_bytes: &[u8],
        message: &[u8],
        ctx: &[u8],
        sig_bytes: &[u8],
    ) -> Result<(), CtaiError> {
        verify_fast(PARAMS_256S, vk_bytes, message, ctx, sig_bytes)
    }
}

/// Sealed adapter for FIPS 205 `SLH-DSA-SHAKE-256f` (`AlgId::SlhDsaShake256f = 0x0121`).
pub struct SlhDsaShake256fSig;

impl SlhDsaShake256fSig {
    /// Derives the `64`-byte `SLH-DSA-SHAKE-256f` verifying key from a `96`-byte seed.
    pub fn verifying_key_from_seed(seed: &[u8; SLHDSA256_SEED_BYTES]) -> [u8; SLHDSA256_VK_BYTES] {
        let _dit = DitGuard::enter();
        *SlhDsaShake256fPreparedKey::from_seed(seed).verifying_key_bytes()
    }

    /// Signs `(message, ctx)` with optional `32`-byte hedging randomness and mandatory verify-after-sign.
    pub fn sign_deterministic(
        seed: &[u8; SLHDSA256_SEED_BYTES],
        message: &[u8],
        ctx: &[u8],
        opt_rand: Option<&[u8; 32]>,
    ) -> Result<Vec<u8>, CtaiError> {
        let _dit = DitGuard::enter();
        let key = SlhDsaShake256fPreparedKey::from_seed(seed);
        key.sign_deterministic(message, ctx, opt_rand)
    }

    /// Internal combiner hook: signs from `seed` without component-local verify-after-sign.
    #[doc(hidden)]
    pub fn sign_deterministic_unverified(
        seed: &[u8; SLHDSA256_SEED_BYTES],
        message: &[u8],
        ctx: &[u8],
        opt_rand: Option<&[u8; 32]>,
    ) -> Result<Vec<u8>, CtaiError> {
        let _dit = DitGuard::enter();
        let key = SlhDsaShake256fPreparedKey::from_seed(seed);
        key.sign_deterministic_unverified(message, ctx, opt_rand)
    }

    /// Verifies an `SLH-DSA-SHAKE-256f` signature under native FIPS 205 `ctx`.
    pub fn verify(
        vk_bytes: &[u8],
        message: &[u8],
        ctx: &[u8],
        sig_bytes: &[u8],
    ) -> Result<(), CtaiError> {
        verify_fast(PARAMS_256F, vk_bytes, message, ctx, sig_bytes)
    }
}
