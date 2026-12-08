//! Uniform oracle-resistant error taxonomy for CTQC (`SPEC.md` §5).

/// Consistent error type shared across all CTQC crates.
///
/// Security invariant: every post-header cryptographic failure (KEM implicit rejection,
/// DEK unwrap mismatch, AEAD tag failure, `CMT-4` commitment mismatch, or signature
/// verification failure) MUST collapse identically to [`CtaiError::AuthenticationFailed`]
/// in constant time so callers never leak chosen-ciphertext or MAC-stage oracles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CtaiError {
    /// Pre-cryptographic wire header, TLV, length-cap, or trailing-byte framing error.
    MalformedHeader,
    /// Caller-supplied `MinimumPolicy` rejected the requested or received suite/envelope.
    PolicyViolation,
    /// Envelope carries an unsupported protocol version.
    UnsupportedVersion,
    /// Key epoch is strictly older than `MinimumPolicy::min_key_epoch`.
    KeyEpochExpired,
    /// Single indistinguishable failure for all post-header cryptographic checks.
    AuthenticationFailed,
    /// Mandatory verify-after-sign or dual-execution detected a computational fault.
    FaultDetected,
    /// Entropy source or DRBG reseed failed.
    EntropyFailure,
    /// Invalid key or ciphertext byte length at a deserialization boundary.
    InvalidKeyLength,
    /// Streaming envelope violated sequential chunk order, post-final rule, or stream cap.
    StreamStateViolation,
}
