//! Signature fault-detection wrappers (`SPEC.md` §2.3, `ADR-004`).
//!
//! # Fault-Resistance Threat Boundary (Honest Scope)
//! - Mandatory [`verify_after_sign`] recomputes or re-verifies the freshly emitted
//!   signature before release. Under a **single computational fault during signing**
//!   (assuming intact verification pass & branch), this catches *Grafting Trees*
//!   `SLH-DSA` tree-forgery faults (Castelnovi, Martinelli, and Prest, `PQCrypto 2018`,
//!   `ePrint 2018/102`; SPHINCS+ fault countermeasures analyzed by Genêt, `TCHES 2023(2)`,
//!   `ePrint 2023/042`) and corrupted `ML-DSA` / `Ed25519` outputs.
//! - Fixed-hedged-nonce `ML-DSA` dual execution (`Meng ePrint 2026/2567`) runs signing twice
//!   over the exact same fresh hedged nonce and compares both signatures in constant time,
//!   catching transient faults that skip FIPS 204 rejection bounds ($r_0, c\mathbf{t}_0$)
//!   which public `ML-DSA.Verify` does not directly check.
//! - [`verify_twice_hardened`] (`Bauer & De Santis ePrint 2025/2029`) executes two
//!   independent verification passes guarded by complementary non-trivial verification
//!   tokens through `core::hint::black_box` barriers so a single branch-skip or register-zero
//!   fault cannot force acceptance.
//! - [`FaultCircuitBreaker`] permanently latches open once observed computational faults
//!   reach a threshold, neutralizing *Fault+Probe* safe-error oracles.
//! - **Explicit Boundary:** Software fault countermeasures raise the adversary bar from
//!   single-glitch to synchronized multi-fault attacks; defending against physical laser/EMFI
//!   multi-fault adversaries still requires hardware isolation (HSM / dual-core lockstep).

use alloc::vec::Vec;
use zeroize::Zeroize;

use crate::ct_eq;
use crate::error::CtaiError;

/// Non-trivial pass token for the first independent verification pass
/// (`Bauer & De Santis ePrint 2025/2029`).
pub const HARDENED_VERIFIED_TOKEN_A: u32 = 0xA5C3_5A3C;
/// Non-trivial pass token for the second independent verification pass.
pub const HARDENED_VERIFIED_TOKEN_B: u32 = 0x3C5A_C3A5;
/// Expected XOR invariant `HARDENED_VERIFIED_TOKEN_A ^ HARDENED_VERIFIED_TOKEN_B`.
pub const HARDENED_VERIFIED_TOKEN_XOR: u32 = 0x9999_9999;

const HARDENED_REJECTED_TOKEN_A: u32 = 0x5A3C_A5C3;
const HARDENED_REJECTED_TOKEN_B: u32 = 0x6969_9696;

const _: () =
    assert!((HARDENED_VERIFIED_TOKEN_A ^ HARDENED_VERIFIED_TOKEN_B) == HARDENED_VERIFIED_TOKEN_XOR);
const _: () =
    assert!((HARDENED_REJECTED_TOKEN_A ^ HARDENED_VERIFIED_TOKEN_B) != HARDENED_VERIFIED_TOKEN_XOR);
const _: () =
    assert!((HARDENED_VERIFIED_TOKEN_A ^ HARDENED_REJECTED_TOKEN_B) != HARDENED_VERIFIED_TOKEN_XOR);
const _: () =
    assert!((HARDENED_REJECTED_TOKEN_A ^ HARDENED_REJECTED_TOKEN_B) != HARDENED_VERIFIED_TOKEN_XOR);

/// Runs mandatory post-signing verification, mapping any verification error to [`CtaiError::FaultDetected`].
#[inline]
pub fn verify_after_sign<F>(signature: &[u8], verify_fn: F) -> Result<(), CtaiError>
where
    F: FnOnce(&[u8]) -> Result<(), CtaiError>,
{
    verify_fn(signature).map_err(|_| CtaiError::FaultDetected)
}

/// Executes two independent verification passes and validates complementary non-trivial
/// verification tokens (`(tok_a ^ tok_b) == 0x9999_9999`) via `core::hint::black_box`
/// (`Bauer & De Santis ePrint 2025/2029`).
///
/// - Returns `Ok(())` only when both passes succeed and all redundant token invariants hold.
/// - Returns `Err(CtaiError::FaultDetected)` when the two passes disagree (indicating a
///   transient verification fault).
/// - Returns the rejection error from `check_a` when both passes reject cleanly.
#[inline(never)]
pub fn verify_twice_hardened<F1, F2>(check_a: F1, check_b: F2) -> Result<(), CtaiError>
where
    F1: FnOnce() -> Result<(), CtaiError>,
    F2: FnOnce() -> Result<(), CtaiError>,
{
    let res_a = core::hint::black_box(check_a());
    let tok_a = core::hint::black_box(match res_a {
        Ok(()) => HARDENED_VERIFIED_TOKEN_A,
        Err(_) => HARDENED_REJECTED_TOKEN_A,
    });

    let res_b = core::hint::black_box(check_b());
    let tok_b = core::hint::black_box(match res_b {
        Ok(()) => HARDENED_VERIFIED_TOKEN_B,
        Err(_) => HARDENED_REJECTED_TOKEN_B,
    });

    let combined = core::hint::black_box(tok_a ^ tok_b);
    let ok_combined = core::hint::black_box(combined == HARDENED_VERIFIED_TOKEN_XOR);
    let ok_a = core::hint::black_box(tok_a == HARDENED_VERIFIED_TOKEN_A);
    let ok_b = core::hint::black_box(tok_b == HARDENED_VERIFIED_TOKEN_B);

    if ok_combined && ok_a && ok_b {
        let recheck = core::hint::black_box(tok_a ^ tok_b);
        if core::hint::black_box(recheck == HARDENED_VERIFIED_TOKEN_XOR) {
            return Ok(());
        }
        return Err(CtaiError::FaultDetected);
    }

    match (res_a, res_b) {
        (Ok(()), Err(_)) | (Err(_), Ok(())) => Err(CtaiError::FaultDetected),
        (Err(e), Err(_)) => Err(e),
        (Ok(()), Ok(())) => Err(CtaiError::FaultDetected),
    }
}

/// Latching fault circuit breaker guarding against *Fault+Probe* safe-error oracles.
///
/// Once `observed_faults >= max_faults`, the breaker stays permanently tripped so an
/// attacker cannot iteratively probe a signer or verifier with repeated fault injections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FaultCircuitBreaker {
    max_faults: u32,
    observed_faults: u32,
}

impl FaultCircuitBreaker {
    /// Conservative default fault threshold before latching open.
    pub const DEFAULT_MAX_FAULTS: u32 = 3;

    /// Creates a new circuit breaker that latches open once `observed_faults >= max_faults`.
    ///
    /// Passing `0` fails closed (starts immediately tripped).
    #[inline]
    pub const fn new(max_faults: u32) -> Self {
        Self {
            max_faults,
            observed_faults: 0,
        }
    }

    /// Records a detected computational fault using saturating arithmetic.
    ///
    /// Returns `true` if the circuit breaker is now tripped.
    #[inline]
    pub fn record_fault(&mut self) -> bool {
        self.observed_faults = self.observed_faults.saturating_add(1);
        self.is_tripped()
    }

    /// Returns `true` once `observed_faults >= max_faults`.
    #[inline]
    pub const fn is_tripped(&self) -> bool {
        self.observed_faults >= self.max_faults
    }

    /// Returns `Err(CtaiError::FaultDetected)` immediately when the circuit breaker is tripped.
    #[inline]
    pub const fn check_ready(&self) -> Result<(), CtaiError> {
        if self.is_tripped() {
            Err(CtaiError::FaultDetected)
        } else {
            Ok(())
        }
    }

    /// Returns the number of computational faults observed so far.
    #[inline]
    pub const fn observed_faults(&self) -> u32 {
        self.observed_faults
    }

    /// Returns the configured maximum fault threshold.
    #[inline]
    pub const fn max_faults(&self) -> u32 {
        self.max_faults
    }

    /// Executes `op` only if this circuit breaker is not tripped, automatically recording any
    /// returned [`CtaiError::FaultDetected`].
    pub fn guard<T, F>(&mut self, op: F) -> Result<T, CtaiError>
    where
        F: FnOnce() -> Result<T, CtaiError>,
    {
        self.check_ready()?;
        let res = op();
        if matches!(res, Err(CtaiError::FaultDetected)) {
            let _ = self.record_fault();
        }
        res
    }
}

impl Default for FaultCircuitBreaker {
    fn default() -> Self {
        Self::new(Self::DEFAULT_MAX_FAULTS)
    }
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

#[cfg(test)]
mod tests {
    use core::cell::Cell;

    use super::*;

    #[test]
    fn verify_twice_hardened_runs_both_passes_and_catches_asymmetric_faults() {
        let count = Cell::new(0u32);
        let ok = verify_twice_hardened(
            || {
                count.set(count.get() + 1);
                Ok(())
            },
            || {
                count.set(count.get() + 1);
                Ok(())
            },
        );
        assert_eq!(ok, Ok(()));
        assert_eq!(count.get(), 2);

        // Clean rejection on both passes propagates AuthenticationFailed
        assert_eq!(
            verify_twice_hardened(
                || Err(CtaiError::AuthenticationFailed),
                || Err(CtaiError::AuthenticationFailed),
            ),
            Err(CtaiError::AuthenticationFailed)
        );

        // Single-pass fault bypass (pass A glitched to Ok, pass B rejects) -> FaultDetected
        assert_eq!(
            verify_twice_hardened(|| Ok(()), || Err(CtaiError::AuthenticationFailed)),
            Err(CtaiError::FaultDetected)
        );

        // Single-pass fault bypass (pass A rejects, pass B glitched to Ok) -> FaultDetected
        assert_eq!(
            verify_twice_hardened(|| Err(CtaiError::AuthenticationFailed), || Ok(())),
            Err(CtaiError::FaultDetected)
        );
    }

    #[test]
    fn fault_circuit_breaker_latches_and_guards_operations() {
        let mut cb = FaultCircuitBreaker::new(2);
        assert!(!cb.is_tripped());
        assert_eq!(cb.observed_faults(), 0);
        assert_eq!(cb.max_faults(), 2);
        assert_eq!(cb.check_ready(), Ok(()));

        // Normal AuthenticationFailed does not trip computational fault breaker
        assert_eq!(
            cb.guard(|| -> Result<(), CtaiError> { Err(CtaiError::AuthenticationFailed) }),
            Err(CtaiError::AuthenticationFailed)
        );
        assert_eq!(cb.observed_faults(), 0);
        assert!(!cb.is_tripped());

        // First FaultDetected increments counter without tripping yet
        assert_eq!(
            cb.guard(|| -> Result<(), CtaiError> { Err(CtaiError::FaultDetected) }),
            Err(CtaiError::FaultDetected)
        );
        assert_eq!(cb.observed_faults(), 1);
        assert!(!cb.is_tripped());

        // Second FaultDetected trips breaker permanently
        assert!(cb.record_fault());
        assert!(cb.is_tripped());
        assert_eq!(cb.check_ready(), Err(CtaiError::FaultDetected));

        // Subsequent calls fail closed without executing closure
        let executed = Cell::new(false);
        let res = cb.guard(|| {
            executed.set(true);
            Ok(())
        });
        assert_eq!(res, Err(CtaiError::FaultDetected));
        assert!(!executed.get());

        // Zero-threshold fails closed immediately
        let zero_cb = FaultCircuitBreaker::new(0);
        assert!(zero_cb.is_tripped());
        assert_eq!(zero_cb.check_ready(), Err(CtaiError::FaultDetected));
    }
}
