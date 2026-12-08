//! NIST FIPS 205 stateless `SLH-DSA-SHAKE-256s` and `SLH-DSA-SHAKE-256f` adapters.
//!
//! Backed by RustCrypto `slh-dsa` (Tier-2 pure-Rust `#![no_std]` + `alloc` crate).
//! Boxes large signature containers on heap (`29,792 B` / `49,856 B`), passes native
//! FIPS 205 `ctx` (`<= 255 B`), and enforces mandatory [`verify_after_sign`] to defeat
//! single-fault *Grafting Trees* attacks (`ePrint 2023/042`, `SPEC.md` §2.3).

use alloc::boxed::Box;
use alloc::vec::Vec;
use slh_dsa::signature::Keypair;
use slh_dsa::{ParameterSet, Shake256f, Shake256s, Signature, SigningKey, VerifyingKey};

use crate::error::CtaiError;
use crate::hw_guard::DitGuard;
use crate::sig::fault_guard::verify_after_sign;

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

/// Sealed adapter for FIPS 205 `SLH-DSA-SHAKE-256s` (`AlgId::SlhDsaShake256s = 0x0120`).
pub struct SlhDsaShake256sSig;

impl SlhDsaShake256sSig {
    /// Derives the `64`-byte `SLH-DSA-SHAKE-256s` verifying key from a `96`-byte seed.
    pub fn verifying_key_from_seed(seed: &[u8; SLHDSA256_SEED_BYTES]) -> [u8; SLHDSA256_VK_BYTES] {
        vk_from_seed::<Shake256s>(seed)
    }

    /// Signs `(message, ctx)` with optional `32`-byte hedging randomness and mandatory verify-after-sign.
    pub fn sign_deterministic(
        seed: &[u8; SLHDSA256_SEED_BYTES],
        message: &[u8],
        ctx: &[u8],
        opt_rand: Option<&[u8; 32]>,
    ) -> Result<Vec<u8>, CtaiError> {
        sign_boxed::<Shake256s>(seed, message, ctx, opt_rand)
    }

    /// Verifies an `SLH-DSA-SHAKE-256s` signature under native FIPS 205 `ctx`.
    pub fn verify(
        vk_bytes: &[u8],
        message: &[u8],
        ctx: &[u8],
        sig_bytes: &[u8],
    ) -> Result<(), CtaiError> {
        verify_boxed::<Shake256s>(vk_bytes, message, ctx, sig_bytes, SLHDSA256S_SIG_BYTES)
    }
}

/// Sealed adapter for FIPS 205 `SLH-DSA-SHAKE-256f` (`AlgId::SlhDsaShake256f = 0x0121`).
pub struct SlhDsaShake256fSig;

impl SlhDsaShake256fSig {
    /// Derives the `64`-byte `SLH-DSA-SHAKE-256f` verifying key from a `96`-byte seed.
    pub fn verifying_key_from_seed(seed: &[u8; SLHDSA256_SEED_BYTES]) -> [u8; SLHDSA256_VK_BYTES] {
        vk_from_seed::<Shake256f>(seed)
    }

    /// Signs `(message, ctx)` with optional `32`-byte hedging randomness and mandatory verify-after-sign.
    pub fn sign_deterministic(
        seed: &[u8; SLHDSA256_SEED_BYTES],
        message: &[u8],
        ctx: &[u8],
        opt_rand: Option<&[u8; 32]>,
    ) -> Result<Vec<u8>, CtaiError> {
        sign_boxed::<Shake256f>(seed, message, ctx, opt_rand)
    }

    /// Verifies an `SLH-DSA-SHAKE-256f` signature under native FIPS 205 `ctx`.
    pub fn verify(
        vk_bytes: &[u8],
        message: &[u8],
        ctx: &[u8],
        sig_bytes: &[u8],
    ) -> Result<(), CtaiError> {
        verify_boxed::<Shake256f>(vk_bytes, message, ctx, sig_bytes, SLHDSA256F_SIG_BYTES)
    }
}

fn vk_from_seed<P: ParameterSet>(seed: &[u8; SLHDSA256_SEED_BYTES]) -> [u8; SLHDSA256_VK_BYTES] {
    let _dit = DitGuard::enter();
    let (sk_seed, rest) = seed.split_at(32);
    let (sk_prf, pk_seed) = rest.split_at(32);
    let sk = Box::new(SigningKey::<P>::slh_keygen_internal(
        sk_seed, sk_prf, pk_seed,
    ));
    let vk_bytes = sk.verifying_key().to_bytes();
    let mut out = [0u8; SLHDSA256_VK_BYTES];
    out.copy_from_slice(vk_bytes.as_slice());
    out
}

fn sign_boxed<P: ParameterSet>(
    seed: &[u8; SLHDSA256_SEED_BYTES],
    message: &[u8],
    ctx: &[u8],
    opt_rand: Option<&[u8; 32]>,
) -> Result<Vec<u8>, CtaiError> {
    let _dit = DitGuard::enter();
    if ctx.len() > SLHDSA_MAX_CONTEXT_BYTES {
        return Err(CtaiError::InvalidKeyLength);
    }
    let (sk_seed, rest) = seed.split_at(32);
    let (sk_prf, pk_seed) = rest.split_at(32);
    let sk = Box::new(SigningKey::<P>::slh_keygen_internal(
        sk_seed, sk_prf, pk_seed,
    ));
    let vk = sk.verifying_key();
    let sig = Box::new(
        sk.try_sign_with_context(message, ctx, opt_rand.map(|r| r.as_slice()))
            .map_err(|_| CtaiError::FaultDetected)?,
    );
    let sig_vec = sig.to_bytes().as_slice().to_vec();

    // Mandatory verify-after-sign defeats single-fault Grafting Trees attacks (ePrint 2023/042)
    verify_after_sign(&sig_vec, |s| {
        let parsed =
            Box::new(Signature::<P>::try_from(s).map_err(|_| CtaiError::AuthenticationFailed)?);
        vk.try_verify_with_context(message, ctx, &parsed)
            .map_err(|_| CtaiError::AuthenticationFailed)
    })?;

    Ok(sig_vec)
}

fn verify_boxed<P: ParameterSet>(
    vk_bytes: &[u8],
    message: &[u8],
    ctx: &[u8],
    sig_bytes: &[u8],
    expected_sig_len: usize,
) -> Result<(), CtaiError> {
    if ctx.len() > SLHDSA_MAX_CONTEXT_BYTES
        || vk_bytes.len() != SLHDSA256_VK_BYTES
        || sig_bytes.len() != expected_sig_len
    {
        return Err(CtaiError::AuthenticationFailed);
    }
    let vk = VerifyingKey::<P>::try_from(vk_bytes).map_err(|_| CtaiError::AuthenticationFailed)?;
    let sig =
        Box::new(Signature::<P>::try_from(sig_bytes).map_err(|_| CtaiError::AuthenticationFailed)?);
    vk.try_verify_with_context(message, ctx, &sig)
        .map_err(|_| CtaiError::AuthenticationFailed)
}
