//! Signature fault-detection wrappers (`SPEC.md` §2.3, `ADR-004`).
//!
//! # Fault-Resistance Threat Boundary (Honest Scope)
//! - Mandatory [`verify_after_sign`] recomputes or re-verifies the freshly emitted
//!   signature before release. Under a **single computational fault during signing**
//!   (assuming intact verification pass & branch), this catches *Grafting Trees*
//!   `SLH-DSA` tree-forgery faults (Castelnovi, Martinelli, and Prest, `PQCrypto 2018`,
//!   `ePrint 2018/102`; SPHINCS+ fault countermeasures analyzed by Genêt, `TCHES 2023(2)`,
//!   `ePrint 2023/042`) and corrupted `ML-DSA` / `Ed25519` outputs.
//! - [`FaultHardenedDualExec`] executes a deterministic signing routine twice and compares
//!   both outputs in constant time before verifying, catching transient single-event faults.
//! - **Explicit Boundary:** Public signature verification cannot detect valid-but-leaking
//!   `ML-DSA` rejection-bound faults ($r_0, c\mathbf{t}_0$), nor multi-fault branch
//!   skipping or post-check memory corruption; defending against physical laser/EMFI
//!   multi-fault adversaries requires hardware isolation (HSM / dual-core lockstep).

use alloc::vec::Vec;
use zeroize::Zeroize;

use crate::ct_eq;
use crate::error::CtaiError;

/// Runs mandatory post-signing verification, mapping any verification error to [`CtaiError::FaultDetected`].
#[inline]
pub fn verify_after_sign<F>(signature: &[u8], verify_fn: F) -> Result<(), CtaiError>
where
    F: FnOnce(&[u8]) -> Result<(), CtaiError>,
{
    verify_fn(signature).map_err(|_| CtaiError::FaultDetected)
}

/// Opt-in deterministic dual-execution wrapper for high-assurance signing environments.
pub struct FaultHardenedDualExec;

impl FaultHardenedDualExec {
    /// Executes `sign_fn` twice, verifies constant-time byte equality between both runs,
    /// and then runs [`verify_after_sign`] before releasing the signature.
    pub fn execute_and_verify<S, V>(mut sign_fn: S, verify_fn: V) -> Result<Vec<u8>, CtaiError>
    where
        S: FnMut() -> Result<Vec<u8>, CtaiError>,
        V: FnOnce(&[u8]) -> Result<(), CtaiError>,
    {
        let mut run1 = sign_fn()?;
        let mut run2 = sign_fn()?;

        let same = ct_eq(&run1, &run2);
        run2.zeroize();

        if !same {
            run1.zeroize();
            return Err(CtaiError::FaultDetected);
        }

        if verify_after_sign(&run1, verify_fn).is_err() {
            run1.zeroize();
            return Err(CtaiError::FaultDetected);
        }

        Ok(run1)
    }
}
