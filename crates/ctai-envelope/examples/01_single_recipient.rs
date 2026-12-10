//! Single-recipient Sign-then-Encrypt (`0x01 SingleRecip`) with wire key parsing and policy hardening.
//!
//! # What This Demonstrates
//! - Sealing and signing (`StE`) a confidential message under [`DefaultSovereignSuite`]
//!   (`0x0102 CTAI-Sovereign-Max-Frodo`: `X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE`,
//!   dual-PQC `ML-DSA-87 + SLH-DSA-SHAKE-256f`, `XChaCha20-SIV + RtC-384 CMT-4`).
//! - Safe cross-wire serialization and strict parsing of recipient encapsulation keys
//!   ([`parse_encapsulation_key`]) and sender verifying keys ([`parse_verifying_key`]).
//! - Rejection of tampered external AAD (`AuthenticationFailed`), wrong sender keys
//!   (`AuthenticationFailed`), and unsigned downgrade envelopes when sender verification is
//!   expected (`PolicyViolation`).
//! - Sealing and opening under [`CtaiSovereignMaxHqc`] (`0x0101`) enforced by
//!   [`MinimumPolicy::sovereign_max_non_lattice`].
//!
//! # Why It Matters for Post-Quantum Security
//! Combining a classical DH-KEM (`X448`), a NIST MLWE lattice KEM (`ML-KEM-1024`), and an
//! unstructured plain-LWE or code-based KEM hedge (`FrodoKEM-1344` / `HQC-256`) inside an MRAE +
//! CMT-4 envelope prevents Harvest-Now-Decrypt-Later attacks and survives failure of any single
//! post-quantum mathematical assumption, while hidden inner `StE` signatures prevent authorship
//! hijacking and plaintext leakage.
//!
//! # Run
//! ```sh
//! cargo run --release -p ctai-envelope --example 01_single_recipient
//! ```

use ctai_combiners::{
    keygen_from_seed, parse_encapsulation_key, parse_verifying_key, sig_keygen_from_seed,
};
use ctai_envelope::{EnvelopeSuite, open_envelope, seal_envelope};
use ctai_primitives::drbg::{CtaiDrbg, CtaiRng, OsEntropy};
use ctai_primitives::{
    CtaiError, CtaiSovereignMaxHqc, DecapsulationSeed, DefaultSovereignSuite, EncapsulationKey,
    ExperimentalSuiteAccess, MinimumPolicy, SigningSeed, Suite, VerifyingKey,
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
            Err(CtaiError::PolicyViolation)
        }
    }
}

fn main() -> Result<(), CtaiError> {
    println!("=== 01: Single-Recipient Sign-then-Encrypt (0x01 SingleRecip) ===");

    // 1. Initialize fork-safe dual-PRNG from real OS entropy.
    let mut rng = CtaiDrbg::new_from_entropy(OsEntropy)?;
    let exp = ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let sovereign_policy = MinimumPolicy::sovereign_max(1, &exp);

    // 2. Generate recipient KEM keypair and sender signing keypair at epoch 1.
    let (bob_sk, bob_ek) = generate_kem_keypair::<DefaultSovereignSuite>(&mut rng, 1)?;
    let (alice_sk, alice_vk) = generate_sig_keypair::<DefaultSovereignSuite>(&mut rng, 1)?;
    let (_eve_sk, eve_vk) = generate_sig_keypair::<DefaultSovereignSuite>(&mut rng, 1)?;

    // 3. Serialize keys to canonical wire bytes and strictly parse them on the peer side.
    let bob_ek_wire = bob_ek.as_wire_bytes();
    let alice_vk_wire = alice_vk.as_wire_bytes();
    let parsed_bob_ek = parse_encapsulation_key::<DefaultSovereignSuite>(bob_ek_wire)?;
    let parsed_alice_vk = parse_verifying_key::<DefaultSovereignSuite>(alice_vk_wire)?;

    if parsed_bob_ek.pk_bundle_digest() != bob_ek.pk_bundle_digest()
        || parsed_alice_vk.sig_pk_digest() != alice_vk.sig_pk_digest()
    {
        return Err(CtaiError::AuthenticationFailed);
    }

    println!(
        "[1] Parsed wire keys for {} (0x{:04X}, epoch {}): EK={} B, VK={} B",
        DefaultSovereignSuite::NAME,
        DefaultSovereignSuite::ID as u16,
        parsed_bob_ek.key_epoch(),
        bob_ek_wire.len(),
        alice_vk_wire.len(),
    );

    // 4. Seal + sign (StE) with external authenticated metadata (AAD).
    let plaintext = b"Q4 treasury disbursement authorization: wire #88412 approved.";
    let aad = b"tenant:kingston|doc:q4";

    let sealed_signed = seal_envelope(
        &mut rng,
        &parsed_bob_ek,
        Some(&alice_sk),
        plaintext,
        aad,
        &sovereign_policy,
    )?;
    println!(
        "[2] Sealed + signed (StE) envelope: {} bytes (plaintext={} bytes)",
        sealed_signed.len(),
        plaintext.len()
    );

    // 5. Recipient opens, authenticates AEAD + CMT-4, and verifies Alice's inner signature.
    let opened = open_envelope(
        &bob_sk,
        Some(&parsed_alice_vk),
        &sealed_signed,
        aad,
        &sovereign_policy,
    )?;
    if opened.as_slice() != plaintext.as_slice() {
        return Err(CtaiError::AuthenticationFailed);
    }
    println!(
        "[3] Opened & verified plaintext: {:?}",
        String::from_utf8_lossy(opened.as_slice())
    );

    // 6. Security rejections:
    println!("[4] Verifying negative-security rejections:");
    // (a) Tampered AAD -> AuthenticationFailed
    verify_expected_err(
        open_envelope(
            &bob_sk,
            Some(&parsed_alice_vk),
            &sealed_signed,
            b"tenant:mallory|doc:q4",
            &sovereign_policy,
        ),
        CtaiError::AuthenticationFailed,
        "Tampered external AAD",
    )?;

    // (b) Wrong expected_sender_pk -> AuthenticationFailed
    verify_expected_err(
        open_envelope(
            &bob_sk,
            Some(&eve_vk),
            &sealed_signed,
            aad,
            &sovereign_policy,
        ),
        CtaiError::AuthenticationFailed,
        "Wrong expected_sender_pk (Eve instead of Alice)",
    )?;

    // (c) Unsigned envelope when caller passes expected_sender_pk = Some(&alice_vk) -> PolicyViolation
    let unsigned_env = seal_envelope(
        &mut rng,
        &parsed_bob_ek,
        None,
        plaintext,
        aad,
        &sovereign_policy,
    )?;
    verify_expected_err(
        open_envelope(
            &bob_sk,
            Some(&parsed_alice_vk),
            &unsigned_env,
            aad,
            &sovereign_policy,
        ),
        CtaiError::PolicyViolation,
        "Unsigned envelope presented to verifier expecting sender signature",
    )?;

    // 7. Non-lattice PQ diversity profile (0x0101 CtaiSovereignMaxHqc + MinimumPolicy::sovereign_max_non_lattice)
    let non_lattice_policy = MinimumPolicy::sovereign_max_non_lattice(1, &exp);
    let (hqc_bob_sk, hqc_bob_ek) = generate_kem_keypair::<CtaiSovereignMaxHqc>(&mut rng, 1)?;
    let (hqc_alice_sk, hqc_alice_vk) = generate_sig_keypair::<CtaiSovereignMaxHqc>(&mut rng, 1)?;

    let hqc_env = seal_envelope(
        &mut rng,
        &hqc_bob_ek,
        Some(&hqc_alice_sk),
        plaintext,
        aad,
        &non_lattice_policy,
    )?;
    let hqc_opened = open_envelope(
        &hqc_bob_sk,
        Some(&hqc_alice_vk),
        &hqc_env,
        aad,
        &non_lattice_policy,
    )?;
    if hqc_opened.as_slice() != plaintext.as_slice() {
        return Err(CtaiError::AuthenticationFailed);
    }
    println!(
        "[5] Non-lattice diversity profile {} (0x{:04X}) sealed & verified ({} bytes)",
        CtaiSovereignMaxHqc::NAME,
        CtaiSovereignMaxHqc::ID as u16,
        hqc_env.len()
    );

    Ok(())
}
