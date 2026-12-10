//! Attached & detached signatures (`0x03 Signed`) and composite context binding.
//!
//! # What This Demonstrates
//! - Creating and verifying `0x03 Signed` envelopes in BOTH **attached** (`detached = false`)
//!   and **detached** (`detached = true`) modes under:
//!   - [`DefaultSovereignSuite`] (`0x0102`: dual-family `ML-DSA-87 + SLH-DSA-SHAKE-256f`) with
//!     [`MinimumPolicy::sovereign_max`].
//!   - [`CtaiInteropXWing`] (`0x0201`: exact IETF `RFC 10073` `ML-DSA-65 + Ed25519`) with
//!     [`MinimumPolicy::interop_xwing`].
//! - Binding an explicit application context (`ctx`) in composite signatures via
//!   [`sign_message`] / [`verify_message`] ([`SigDomain::RawDetached`]) and verifying
//!   rejection on context mismatch, cross-domain confusion, and message tampering.
//!
//! # Why It Matters for Post-Quantum Security
//! Dual-family PQC signatures (`ML-DSA-87 + SLH-DSA-SHAKE-256f`) combine structured lattice
//! hardness with hash-based stateless security, while `RFC 10073` provides standardized hybrid
//! interoperability. Explicit domain tags and application contexts prevent cross-protocol
//! signature replay and guarantee mandatory verify-after-sign fault resistance.
//!
//! # Run
//! ```sh
//! cargo run --release -p ctai-envelope --example 03_detached_signatures
//! ```

use ctai_combiners::{SigDomain, sig_keygen_from_seed, sign_message, verify_message};
use ctai_envelope::{EnvelopeSuite, sign_envelope, verify_signed_envelope};
use ctai_primitives::drbg::{CtaiDrbg, CtaiRng, OsEntropy};
use ctai_primitives::{
    CtaiError, CtaiInteropXWing, DefaultSovereignSuite, MinimumPolicy, SigningSeed, VerifyingKey,
};
use zeroize::Zeroizing;

fn generate_sig_keypair<S: EnvelopeSuite>(
    rng: &mut CtaiDrbg<OsEntropy>,
    epoch: u32,
) -> Result<(SigningSeed<S>, VerifyingKey<S>), CtaiError> {
    let mut seed = Zeroizing::new([0u8; 64]);
    rng.fill_bytes(&mut *seed)?;
    let sk = SigningSeed::<S>::from_seed(*seed, epoch);
    let vk = sig_keygen_from_seed(&sk)?;
    Ok((sk, vk))
}

fn verify_expected_err<T>(
    result: Result<T, CtaiError>,
    expected: CtaiError,
    label: &str,
) -> Result<(), CtaiError> {
    match result {
        Err(actual) if actual == expected => {
            println!("  [OK] {label} -> rejected with {actual:?}");
            Ok(())
        }
        Err(other) => {
            eprintln!("  [FAIL] {label}: expected {expected:?}, got {other:?}");
            Err(other)
        }
        Ok(_) => {
            eprintln!("  [FAIL] {label}: expected {expected:?}, unexpectedly succeeded");
            Err(CtaiError::PolicyViolation)
        }
    }
}

fn exercise_signed_suite<S: EnvelopeSuite>(
    rng: &mut CtaiDrbg<OsEntropy>,
    policy: MinimumPolicy,
    payload: &[u8],
    aad: &[u8],
    ctx: &[u8],
) -> Result<(), CtaiError> {
    println!("\n--- Suite {} (0x{:04X}) ---", S::NAME, S::ID as u16);
    let (sk, vk) = generate_sig_keypair::<S>(rng, 1)?;

    // 1. Attached 0x03 Signed envelope (payload embedded inline inside container)
    let attached = sign_envelope(rng, &sk, payload, aad, false, &policy)?;
    let recovered = verify_signed_envelope(&vk, &attached, None, aad, &policy)?;
    if recovered.as_slice() != payload {
        return Err(CtaiError::AuthenticationFailed);
    }
    println!(
        "[1] Attached 0x03 Signed verified ({} bytes on wire)",
        attached.len()
    );

    // 2. Detached 0x03 Signed envelope (wire payload length == 0; payload supplied externally)
    let detached = sign_envelope(rng, &sk, payload, aad, true, &policy)?;
    let empty = verify_signed_envelope(&vk, &detached, Some(payload), aad, &policy)?;
    if !empty.is_empty() {
        return Err(CtaiError::MalformedHeader);
    }
    println!(
        "[2] Detached 0x03 Signed verified ({} bytes signature container)",
        detached.len()
    );

    // Rejections on 0x03 Signed envelopes:
    verify_expected_err(
        verify_signed_envelope(
            &vk,
            &detached,
            Some(b"tampered-release-bytes"),
            aad,
            &policy,
        ),
        CtaiError::AuthenticationFailed,
        "Detached container with tampered payload",
    )?;
    verify_expected_err(
        verify_signed_envelope(&vk, &attached, None, b"wrong-aad-channel", &policy),
        CtaiError::AuthenticationFailed,
        "Attached container with mismatched AAD context",
    )?;
    verify_expected_err(
        verify_signed_envelope(&vk, &detached, None, aad, &policy),
        CtaiError::MalformedHeader,
        "Detached container verified without detached_payload",
    )?;

    // 3. Direct composite signature with explicit application context (`ctx <= 220 B`)
    let sig_bundle = sign_message(&sk, &vk, SigDomain::RawDetached, ctx, payload, rng)?;
    verify_message(&vk, SigDomain::RawDetached, ctx, payload, &sig_bundle)?;
    println!(
        "[3] Composite SigDomain::RawDetached verified with ctx={:?} ({} bytes)",
        String::from_utf8_lossy(ctx),
        sig_bundle.len()
    );

    // Context-mismatch, cross-domain, and tampered-message rejections:
    verify_expected_err(
        verify_message(
            &vk,
            SigDomain::RawDetached,
            b"release-channel:staging",
            payload,
            &sig_bundle,
        ),
        CtaiError::AuthenticationFailed,
        "Composite signature with mismatched ctx",
    )?;
    verify_expected_err(
        verify_message(&vk, SigDomain::EnvelopeAttached, ctx, payload, &sig_bundle),
        CtaiError::AuthenticationFailed,
        "Composite signature across wrong SigDomain",
    )?;
    verify_expected_err(
        verify_message(
            &vk,
            SigDomain::RawDetached,
            ctx,
            b"tampered-artifact",
            &sig_bundle,
        ),
        CtaiError::AuthenticationFailed,
        "Composite signature over tampered message",
    )?;

    Ok(())
}

fn main() -> Result<(), CtaiError> {
    println!("=== 03: Attached & Detached Signatures (Dual-PQC + RFC 10073) ===");

    let mut rng = CtaiDrbg::new_from_entropy(OsEntropy)?;
    let payload = b"ctai-release-v0.1.1-sha256:4f8d9c0e1a2b3c4d";
    let aad = b"artifact:manifest|channel:production";
    let ctx = b"release-channel:production|v0.1.1";

    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    exercise_signed_suite::<DefaultSovereignSuite>(
        &mut rng,
        MinimumPolicy::sovereign_max(1, &exp),
        payload,
        aad,
        ctx,
    )?;

    exercise_signed_suite::<CtaiInteropXWing>(
        &mut rng,
        MinimumPolicy::interop_xwing(1, &exp),
        payload,
        aad,
        ctx,
    )?;

    Ok(())
}
