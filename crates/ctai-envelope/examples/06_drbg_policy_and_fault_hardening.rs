//! Fork-safe `CtaiDrbg`, `key_epoch` rotation, non-lattice diversity, and fault-hardened signing.
//!
//! # What This Demonstrates
//! - **Fork-Safe Dual-PRNG (`CTAI-DRBG-v1`):** `Keccak-f[1600]` SpongePRNG (`forget()` after
//!   each request) XOR `ChaCha20-FKE` seeded from [`OsEntropy`], with explicit OS-entropy
//!   reseeding via [`CtaiDrbg::reseed_with_additional`] (both empty and caller-contextualized).
//! - **Epoch Rotation & Anti-Downgrade:** Sealing under `key_epoch = 1` vs. `key_epoch = 2`
//!   and verifying [`MinimumPolicy::sovereign_max`] at epoch 2 rejects retired epoch-1 keys
//!   and envelopes with [`CtaiError::KeyEpochExpired`].
//! - **Non-Lattice Diversity Enforcement:** [`MinimumPolicy::sovereign_max_non_lattice`]
//!   accepting [`CtaiSovereignMaxHqc`] (`0x0101`) while rejecting [`CtaiSovereignMaxFrodo`]
//!   (`0x0102`) with [`CtaiError::PolicyViolation`].
//! - **Fault-Hardened Signing:** [`FaultHardenedDualExec::execute_and_verify`] catching a
//!   transient single-event computational fault and [`verify_after_sign`] catching a single-bit
//!   Grafting Trees fault in a dual-PQC composite signature (`CtaiError::FaultDetected`).
//!
//! # Why It Matters for Post-Quantum Security
//! Post-quantum deployments face VM snapshots/process forks (DRBG state reuse), long-term
//! compromised keys (epoch retirement), potential cryptanalytic breakthroughs in structured
//! lattices (non-lattice PQ diversity), and physical/transient fault injection (*Grafting Trees*
//! against `SLH-DSA`, bit flips in `ML-DSA`). Defense-in-depth guards address every layer.
//!
//! # Run
//! ```sh
//! cargo run --release -p ctai-envelope --example 06_drbg_policy_and_fault_hardening
//! ```

use core::cell::Cell;

use ctai_combiners::{
    SigDomain, keygen_from_seed, sig_keygen_from_seed, sign_message, verify_message,
};
use ctai_envelope::{EnvelopeSuite, open_envelope, seal_envelope};
use ctai_primitives::drbg::{
    CtaiDrbg, CtaiRng, MAX_REQUEST_BYTES, OsEntropy, RESEED_INTERVAL_BYTES,
};
use ctai_primitives::sig::fault_guard::{FaultHardenedDualExec, verify_after_sign};
use ctai_primitives::sig::ml_dsa::{MLDSA_SEED_BYTES, MLDSA_SIGN_RAND_BYTES, MlDsa87Sig};
use ctai_primitives::{
    CtaiError, CtaiSovereignMaxHqc, DecapsulationSeed, DefaultSovereignSuite, EncapsulationKey,
    MinimumPolicy, SigningSeed, Suite, VerifyingKey,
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
            Err(CtaiError::FaultDetected)
        }
    }
}

fn main() -> Result<(), CtaiError> {
    println!("=== 06: DRBG Reseed, Epoch Rotation, Non-Lattice Policy & Fault Hardening ===");

    // (a) CtaiDrbg: fork-safe Keccak-f[1600] XOR ChaCha20-FKE dual-PRNG
    println!("\n[1] Fork-Safe Dual-PRNG (CTAI-DRBG-v1):");
    let mut rng = CtaiDrbg::new_from_entropy(OsEntropy)?;
    let mut block_a = Zeroizing::new([0u8; 32]);
    let mut block_b = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut *block_a)?;
    rng.fill_bytes(&mut *block_b)?;
    if block_a == block_b {
        return Err(CtaiError::EntropyFailure);
    }
    println!(
        "  Initialized from OsEntropy (max_req={} B, auto_reseed={} B, reseed_count={})",
        MAX_REQUEST_BYTES,
        RESEED_INTERVAL_BYTES,
        rng.reseed_count()
    );

    // Explicit OS-entropy reseed (empty additional data, then caller-supplied context)
    rng.reseed_with_additional(&[])?;
    let count_after_os = rng.reseed_count();
    rng.reseed_with_additional(b"epoch-rotation-audit-2026")?;
    let count_after_ctx = rng.reseed_count();
    let mut block_c = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut *block_c)?;
    if block_c == block_b || count_after_os != 1 || count_after_ctx != 2 {
        return Err(CtaiError::EntropyFailure);
    }
    println!(
        "  Explicit OS-entropy reseeds verified (reseed_count: 0 -> {} -> {})",
        count_after_os, count_after_ctx
    );

    // (b) Key epoch rotation (epoch 1 retired, epoch 2 active)
    println!("\n[2] Key Epoch Rotation & Retirement Enforcement:");
    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let policy_e1 = MinimumPolicy::sovereign_max(1, &exp);
    let policy_e2 = MinimumPolicy::sovereign_max(2, &exp);

    let (sk_e1, ek_e1) = generate_kem_keypair::<DefaultSovereignSuite>(&mut rng, 1)?;
    let (sk_e2, ek_e2) = generate_kem_keypair::<DefaultSovereignSuite>(&mut rng, 2)?;
    let payload = b"Epoch-rotated confidential payload.";
    let aad = b"service:kms-rotation";

    let env_e1 = seal_envelope(&mut rng, &ek_e1, None, payload, aad, &policy_e1)?;
    let env_e2 = seal_envelope(&mut rng, &ek_e2, None, payload, aad, &policy_e2)?;
    let opened_e2 = open_envelope(&sk_e2, None, &env_e2, aad, &policy_e2)?;
    if opened_e2.as_slice() != payload.as_slice() {
        return Err(CtaiError::AuthenticationFailed);
    }
    println!("  [OK] Active epoch-2 envelope sealed & opened under sovereign_max(2)");

    verify_expected_err(
        seal_envelope(&mut rng, &ek_e1, None, payload, aad, &policy_e2),
        CtaiError::KeyEpochExpired,
        "Sealing with expired epoch-1 key under sovereign_max(2)",
    )?;
    verify_expected_err(
        open_envelope(&sk_e1, None, &env_e1, aad, &policy_e2),
        CtaiError::KeyEpochExpired,
        "Opening epoch-1 envelope under sovereign_max(2)",
    )?;
    verify_expected_err(
        open_envelope(&sk_e1, None, &env_e2, aad, &policy_e2),
        CtaiError::KeyEpochExpired,
        "Opening epoch-2 envelope using mismatched epoch-1 secret key",
    )?;

    // (c) MinimumPolicy::sovereign_max_non_lattice(1): accepts 0x0101, rejects 0x0102
    println!("\n[3] Non-Lattice Diversity Policy (sovereign_max_non_lattice):");
    let non_lattice = MinimumPolicy::sovereign_max_non_lattice(1, &exp);
    let (hqc_sk, hqc_ek) = generate_kem_keypair::<CtaiSovereignMaxHqc>(&mut rng, 1)?;

    let hqc_env = seal_envelope(&mut rng, &hqc_ek, None, payload, aad, &non_lattice)?;
    let hqc_opened = open_envelope(&hqc_sk, None, &hqc_env, aad, &non_lattice)?;
    if hqc_opened.as_slice() != payload.as_slice() {
        return Err(CtaiError::AuthenticationFailed);
    }
    println!(
        "  [OK] {} (0x{:04X}) accepted by sovereign_max_non_lattice(1)",
        CtaiSovereignMaxHqc::NAME,
        CtaiSovereignMaxHqc::ID as u16
    );
    verify_expected_err(
        seal_envelope(&mut rng, &ek_e2, None, payload, aad, &non_lattice),
        CtaiError::PolicyViolation,
        "CtaiSovereignMaxFrodo (0x0102) rejected on seal by sovereign_max_non_lattice(1)",
    )?;
    verify_expected_err(
        open_envelope(&sk_e2, None, &env_e2, aad, &non_lattice),
        CtaiError::PolicyViolation,
        "CtaiSovereignMaxFrodo (0x0102) rejected on open by sovereign_max_non_lattice(1)",
    )?;

    // (d) Fault-hardened signing: FaultHardenedDualExec & verify_after_sign
    println!("\n[4] Fault-Hardened Signing (FaultHardenedDualExec & verify_after_sign):");
    let mut mldsa_seed = Zeroizing::new([0u8; MLDSA_SEED_BYTES]);
    let mut hedged_rand = Zeroizing::new([0u8; MLDSA_SIGN_RAND_BYTES]);
    rng.fill_bytes(&mut *mldsa_seed)?;
    rng.fill_bytes(&mut *hedged_rand)?;
    let mldsa_vk = MlDsa87Sig::verifying_key_from_seed(&mldsa_seed);
    let sig_msg = b"high-assurance-boot-manifest-v1";
    let sig_ctx = b"boot-signer";

    // Clean dual execution: deterministic hedged signing executed twice, constant-time compared, and verified.
    let dual_sig = FaultHardenedDualExec::execute_and_verify(
        || MlDsa87Sig::sign_deterministic(&mldsa_seed, sig_msg, sig_ctx, &hedged_rand),
        |sig| MlDsa87Sig::verify(&mldsa_vk, sig_msg, sig_ctx, sig),
    )?;
    println!(
        "  [OK] FaultHardenedDualExec clean run succeeded ({} B ML-DSA-87 signature)",
        dual_sig.len()
    );

    // Simulated transient single-event fault on second run inside FaultHardenedDualExec.
    let run_counter = Cell::new(0u8);
    verify_expected_err(
        FaultHardenedDualExec::execute_and_verify(
            || {
                let run = run_counter.get();
                run_counter.set(run.wrapping_add(1));
                let mut sig =
                    MlDsa87Sig::sign_deterministic(&mldsa_seed, sig_msg, sig_ctx, &hedged_rand)?;
                if run == 1
                    && let Some(last) = sig.last_mut()
                {
                    *last ^= 0x01;
                }
                Ok(sig)
            },
            |sig| MlDsa87Sig::verify(&mldsa_vk, sig_msg, sig_ctx, sig),
        ),
        CtaiError::FaultDetected,
        "FaultHardenedDualExec detects transient bit flip on run #2",
    )?;

    // Simulated Grafting Trees single-bit fault in DefaultSovereignSuite SLH-DSA tail caught by verify_after_sign.
    let (comp_sk, comp_vk) = generate_sig_keypair::<DefaultSovereignSuite>(&mut rng, 1)?;
    let comp_sig = sign_message(
        &comp_sk,
        &comp_vk,
        SigDomain::RawDetached,
        sig_ctx,
        sig_msg,
        &mut rng,
    )?;
    let mut faulted_comp_sig = comp_sig;
    if let Some(tail_byte) = faulted_comp_sig.last_mut() {
        *tail_byte ^= 0x80;
    }
    verify_expected_err(
        verify_after_sign(&faulted_comp_sig, |s| {
            verify_message(&comp_vk, SigDomain::RawDetached, sig_ctx, sig_msg, s)
        }),
        CtaiError::FaultDetected,
        "verify_after_sign catches simulated SLH-DSA Grafting Trees fault",
    )?;

    Ok(())
}
