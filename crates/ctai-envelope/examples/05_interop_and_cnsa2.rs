//! Explicit policy opt-in for IETF X-Wing (`0x0201`), NSA CNSA 2.0 (`0x0301`), and Balanced (`0x0103`).
//!
//! # What This Demonstrates
//! - Confirming that the default sovereign policy ([`MinimumPolicy::sovereign_max`])
//!   automatically rejects [`CtaiInteropXWing`] (`0x0201`), [`Cnsa2Strict`] (`0x0301`), and
//!   [`CtaiSovereignBalanced`] (`0x0103`) with [`CtaiError::PolicyViolation`] on BOTH seal
//!   and open (preventing silent algorithm-downgrade attacks).
//! - Explicit policy opt-in for:
//!   - **IETF Interop** (`0x0201`) via [`MinimumPolicy::interop_xwing`].
//!   - **NSA CNSA 2.0 Strict** (`0x0301`) via [`MinimumPolicy::cnsa2_strict_opt_in`].
//!   - **Balanced non-MRAE** (`0x0103`) via an explicit custom [`MinimumPolicy`] opting out
//!     of `require_mrae` and dual-PQ signatures (`min_pq_sig_families: 1`).
//! - Confirming that [`Cnsa2Strict`] strictly forbids `0x02 MultiRecip` envelopes even under
//!   `cnsa2_strict_opt_in` (blocking Invisible Salamanders multi-recipient confusion).
//!
//! # Why It Matters for Post-Quantum Security
//! Regulatory or interoperability profiles intentionally relax one or more sovereign safety
//! invariants (e.g., NIST Category 3 vs. 5, single PQ family vs. dual-family hedge, or
//! non-MRAE `AES-256-GCM` / `XChaCha20-Poly1305` vs. MRAE + `CMT-4`). Making opt-in explicit
//! and symmetric ensures no peer or attacker can silently downgrade a sovereign session.
//!
//! # Run
//! ```sh
//! cargo run --release -p ctai-envelope --example 05_interop_and_cnsa2
//! ```

use ctai_combiners::{keygen_from_seed, sig_keygen_from_seed};
use ctai_envelope::{
    EnvelopeSuite, RecipientMode, open_envelope, seal_envelope, seal_multi_recipient,
};
use ctai_primitives::drbg::{CtaiDrbg, CtaiRng, OsEntropy};
use ctai_primitives::{
    Cnsa2Strict, CtaiError, CtaiInteropXWing, CtaiSovereignBalanced, DecapsulationSeed,
    EncapsulationKey, MinimumPolicy, SigningSeed, VerifyingKey,
};
use zeroize::Zeroizing;

fn generate_kem_keypair<S: EnvelopeSuite>(
    rng: &mut CtaiDrbg<OsEntropy>,
    epoch: u32,
) -> Result<(DecapsulationSeed<S>, EncapsulationKey<S>), CtaiError> {
    let mut seed = Zeroizing::new([0u8; 64]);
    rng.fill_bytes(&mut *seed)?;
    let sk = DecapsulationSeed::<S>::from_seed(*seed, epoch);
    let ek = keygen_from_seed(&sk)?;
    Ok((sk, ek))
}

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

fn verify_policy_violation<T>(result: Result<T, CtaiError>, label: &str) -> Result<(), CtaiError> {
    match result {
        Err(CtaiError::PolicyViolation) => {
            println!("  [OK] {label} -> rejected with PolicyViolation");
            Ok(())
        }
        Err(other) => {
            eprintln!("  [FAIL] {label}: expected PolicyViolation, got {other:?}");
            Err(other)
        }
        Ok(_) => {
            eprintln!("  [FAIL] {label}: expected PolicyViolation, unexpectedly succeeded");
            Err(CtaiError::PolicyViolation)
        }
    }
}

fn exercise_opt_in_suite<S: EnvelopeSuite>(
    rng: &mut CtaiDrbg<OsEntropy>,
    default_sovereign: &MinimumPolicy,
    opt_in_policy: &MinimumPolicy,
    msg: &[u8],
    aad: &[u8],
) -> Result<(DecapsulationSeed<S>, EncapsulationKey<S>), CtaiError> {
    println!(
        "\n--- Suite {} (0x{:04X}, Cat={}, MRAE={}, CMT-4={}b) ---",
        S::NAME,
        S::ID as u16,
        S::NIST_SECURITY_CATEGORY,
        S::IS_MRAE,
        S::CMT4_BITS
    );

    let (sk, ek) = generate_kem_keypair::<S>(rng, 1)?;
    let (sig_sk, sig_vk) = generate_sig_keypair::<S>(rng, 1)?;

    // 1. Default SovereignMax policy MUST reject sealing under non-sovereign suite.
    verify_policy_violation(
        seal_envelope(rng, &ek, Some(&sig_sk), msg, aad, default_sovereign),
        "Default sovereign_max(1) rejects seal",
    )?;

    // 2. Explicit opt-in policy permits seal and open cleanly.
    let env = seal_envelope(rng, &ek, Some(&sig_sk), msg, aad, opt_in_policy)?;
    let opened = open_envelope(&sk, Some(&sig_vk), &env, aad, opt_in_policy)?;
    if opened.as_slice() != msg {
        return Err(CtaiError::AuthenticationFailed);
    }
    println!(
        "  [OK] Explicit opt-in policy sealed & verified ({} bytes)",
        env.len()
    );

    // 3. Default SovereignMax policy ALSO rejects opening the received envelope.
    verify_policy_violation(
        open_envelope(&sk, Some(&sig_vk), &env, aad, default_sovereign),
        "Default sovereign_max(1) rejects open",
    )?;

    Ok((sk, ek))
}

fn main() -> Result<(), CtaiError> {
    println!("=== 05: Explicit Opt-In Policies (IETF X-Wing, CNSA 2.0, Balanced) ===");

    let mut rng = CtaiDrbg::new_from_entropy(OsEntropy)?;
    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let sovereign_default = MinimumPolicy::sovereign_max(1, &exp);
    let msg = b"Cross-profile policy enforcement verification payload.";
    let aad = b"policy:explicit-opt-in";

    // 1. IETF Interop (CtaiInteropXWing 0x0201)
    let interop_policy = MinimumPolicy::interop_xwing(1, &exp);
    let _ = exercise_opt_in_suite::<CtaiInteropXWing>(
        &mut rng,
        &sovereign_default,
        &interop_policy,
        msg,
        aad,
    )?;

    // 2. NSA CNSA 2.0 Strict (Cnsa2Strict 0x0301)
    let cnsa_policy = MinimumPolicy::cnsa2_strict_opt_in(1, &exp);
    let (_cnsa_sk, cnsa_ek) =
        exercise_opt_in_suite::<Cnsa2Strict>(&mut rng, &sovereign_default, &cnsa_policy, msg, aad)?;

    // Even under cnsa2_strict_opt_in, Cnsa2Strict strictly forbids 0x02 MultiRecip.
    verify_policy_violation(
        seal_multi_recipient(
            &mut rng,
            &[&cnsa_ek],
            RecipientMode::RoutingHint,
            None,
            msg,
            aad,
            &cnsa_policy,
        ),
        "Cnsa2Strict strictly forbids 0x02 MultiRecip even under cnsa2_strict_opt_in",
    )?;

    // 3. Sovereign Balanced (CtaiSovereignBalanced 0x0103, explicitly non-MRAE + 1 PQ sig family)
    let balanced_opt_in = sovereign_default
        .with_min_pq_sig_families(1)
        .with_require_mrae(false);
    let _ = exercise_opt_in_suite::<CtaiSovereignBalanced>(
        &mut rng,
        &sovereign_default,
        &balanced_opt_in,
        msg,
        aad,
    )?;

    Ok(())
}
