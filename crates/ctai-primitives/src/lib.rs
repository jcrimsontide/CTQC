//! CTQC Stage 1 `#![no_std]` foundation crate (`ctai-primitives`).
//!
//! Defines frozen algorithm identifiers (`AlgId`), sealed cryptographic suites (`Suite`,
//! `SuiteId`), oracle-resistant error taxonomy (`CtaiError`), symmetric security policies
//! (`MinimumPolicy`), and epoch-bound seed-only key containers (`DecapsulationSeed`,
//! `EncapsulationKey`, `SigningSeed`, `VerifyingKey`).

#![no_std]
#![deny(unsafe_code)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

#[forbid(unsafe_code)]
pub mod cnsa_drbg;
#[forbid(unsafe_code)]
pub mod drbg;
#[forbid(unsafe_code)]
pub mod error;
#[forbid(unsafe_code)]
pub mod hash;
pub mod hw_guard;
#[forbid(unsafe_code)]
pub mod kem;
#[forbid(unsafe_code)]
pub mod keys;
#[forbid(unsafe_code)]
pub mod sig;
#[doc(hidden)]
pub mod simd_accel;
#[forbid(unsafe_code)]
pub mod suite;
#[forbid(unsafe_code)]
pub mod transcript;
#[forbid(unsafe_code)]
pub mod turbo_hash;

pub use cnsa_drbg::{CnsaCtrDrbg, CnsaCtrDrbgRng};
#[cfg(feature = "std")]
pub use drbg::OsEntropy;
pub use drbg::{CtaiDrbg, CtaiFastDrbg, CtaiRng, EntropySource};
pub use error::CtaiError;
pub use hw_guard::{DitGuard, MemoryLockGuard, MemoryLockPolicy, ZeroValidSecret};
#[cfg(feature = "std")]
pub use hw_guard::{GuardedSecretBox, guarded_canary_violation_count, set_process_undumpable};
pub use keys::{DecapsulationSeed, EncapsulationKey, SigningSeed, VerifyingKey};
pub use suite::{
    AlgId, ArchiveReadCapability, AuditedV1Suite, Cnsa2Strict, CtaiInteropXWing,
    CtaiSovereignBalanced, CtaiSovereignMaxFrodo, CtaiSovereignMaxHqc, CtaiSovereignStreamAegis,
    CtaiSovereignTurboMrae, CtaiSovereignTurboSwMrae, DefaultSovereignSuite,
    ExperimentalSuiteAccess, MinimumPolicy, PRODUCTION_PROFILE_V1_ID, RawSeedExportAccess, Suite,
    SuiteAllowlist, SuiteId,
};
pub use transcript::CtaiTranscript;

#[cfg(feature = "legacy-mceliece-hybrid-only")]
pub use suite::CtaiArchiveMcElieceHybrid;

/// Constant-time byte-slice equality over [`subtle::ConstantTimeEq`].
///
/// Returns `true` iff `lhs` and `rhs` have equal length and identical byte contents.
#[inline]
pub fn ct_eq(lhs: &[u8], rhs: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    bool::from(lhs.ct_eq(rhs))
}

/// Sole audited public-boundary declassification symbol for constant-time authentication verdicts.
///
/// Converts a constant-time [`subtle::Choice`] representing a final authentication outcome
/// (`Ok` vs `AuthenticationFailed`) into a public `bool` at a dedicated `#[inline(never)]`
/// boundary. Keeping the control-flow branch localized inside this single symbol lets dynamic
/// taint-tracking verifiers (e.g., Valgrind TIMECOP) scope auth-verdict declassification to this
/// exact function rather than suppressing entire caller functions.
#[inline(never)]
pub fn declassify_auth_verdict(ok: subtle::Choice) -> bool {
    if bool::from(core::hint::black_box(ok)) {
        core::hint::black_box(true)
    } else {
        core::hint::black_box(false)
    }
}

#[cfg(test)]
mod tests {
    use super::{ct_eq, declassify_auth_verdict};

    #[test]
    fn constant_time_eq_handles_matching_differing_and_mismatched_lengths() {
        assert!(ct_eq(b"ctqc-tag", b"ctqc-tag"));
        assert!(!ct_eq(b"ctqc-tag", b"ctqc-tah"));
        assert!(!ct_eq(b"short", b"longer"));
    }

    #[test]
    fn declassify_auth_verdict_preserves_boolean_choice() {
        assert!(declassify_auth_verdict(subtle::Choice::from(1u8)));
        assert!(!declassify_auth_verdict(subtle::Choice::from(0u8)));
    }
}
