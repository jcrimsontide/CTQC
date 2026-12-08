//! Stage 1 KEM primitive adapters (`ML-KEM-768/1024`, `X25519`/`X448` DH-KEM, `HQC-256`,
//! and ISO/IEC 18033-2 Amd 2 salted `FrodoKEM-1344-SHAKE`).

pub mod dh_kem;
pub mod frodokem;
pub mod hqc256;
pub mod ml_kem;

use crate::error::CtaiError;
use crate::suite::AlgId;

/// Returns `(pk_bytes, ct_bytes, ss_bytes, seed_bytes)` for a supported KEM [`AlgId`].
pub const fn kem_sizes(alg: AlgId) -> Result<(usize, usize, usize, usize), CtaiError> {
    match alg {
        AlgId::X25519 => Ok((32, 32, 32, 32)),
        AlgId::X448 => Ok((56, 56, 56, 56)),
        AlgId::MlKem768 => Ok((
            ml_kem::MLKEM768_PK_BYTES,
            ml_kem::MLKEM768_CT_BYTES,
            ml_kem::MLKEM_SS_BYTES,
            ml_kem::MLKEM_SEED_BYTES,
        )),
        AlgId::MlKem1024 => Ok((
            ml_kem::MLKEM1024_PK_BYTES,
            ml_kem::MLKEM1024_CT_BYTES,
            ml_kem::MLKEM_SS_BYTES,
            ml_kem::MLKEM_SEED_BYTES,
        )),
        AlgId::Hqc256 => Ok((
            hqc256::HQC256_PK_BYTES,
            hqc256::HQC256_CT_BYTES,
            hqc256::HQC256_SS_BYTES,
            hqc256::HQC256_SEED_BYTES,
        )),
        AlgId::FrodoKem1344Shake => Ok((
            frodokem::FRODO1344_PK_BYTES,
            frodokem::FRODO1344_CT_BYTES,
            frodokem::FRODO1344_SS_BYTES,
            frodokem::FRODO1344_SEED_BYTES,
        )),
        _ => Err(CtaiError::MalformedHeader),
    }
}
