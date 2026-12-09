//! Stage 1 signature primitive adapters (`Ed25519`, `ML-DSA-65/87`, `SLH-DSA-SHAKE-256s/f`)
//! and fault-detection wrappers (`verify_after_sign`, `FaultHardenedDualExec`).

pub mod ed25519;
pub mod fault_guard;
pub mod ml_dsa;
pub mod slh_dsa;
mod slh_dsa_fast;

use crate::error::CtaiError;
use crate::suite::AlgId;

/// Returns `(vk_bytes, sig_bytes, seed_bytes)` for a supported signature [`AlgId`].
pub const fn sig_sizes(alg: AlgId) -> Result<(usize, usize, usize), CtaiError> {
    match alg {
        AlgId::Ed25519 => Ok((
            ed25519::ED25519_VK_BYTES,
            ed25519::ED25519_SIG_BYTES,
            ed25519::ED25519_SEED_BYTES,
        )),
        AlgId::MlDsa65 => Ok((
            ml_dsa::MLDSA65_VK_BYTES,
            ml_dsa::MLDSA65_SIG_BYTES,
            ml_dsa::MLDSA_SEED_BYTES,
        )),
        AlgId::MlDsa87 => Ok((
            ml_dsa::MLDSA87_VK_BYTES,
            ml_dsa::MLDSA87_SIG_BYTES,
            ml_dsa::MLDSA_SEED_BYTES,
        )),
        AlgId::SlhDsaShake256s => Ok((
            slh_dsa::SLHDSA256_VK_BYTES,
            slh_dsa::SLHDSA256S_SIG_BYTES,
            slh_dsa::SLHDSA256_SEED_BYTES,
        )),
        AlgId::SlhDsaShake256f => Ok((
            slh_dsa::SLHDSA256_VK_BYTES,
            slh_dsa::SLHDSA256F_SIG_BYTES,
            slh_dsa::SLHDSA256_SEED_BYTES,
        )),
        _ => Err(CtaiError::MalformedHeader),
    }
}
