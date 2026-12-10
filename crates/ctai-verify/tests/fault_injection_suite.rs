//! Gate 6: Synthetic Fault-Injection & Zero-MPC Split-Custody Tests (`SPEC.md` §2.3, §4).

use core::cell::Cell;

use ctai_combiners::{
    ComponentSeed, IndependentComponentKeygen, LocalSplitKemCustody, LocalSplitSigCustody,
    PreparedSigningKey, SigDomain, SplitKemCustody, SplitSigCustody, decapsulate_split_custody,
    encapsulate, sig_keygen_from_seed, sign_message, sign_message_fault_hardened,
    sign_message_prepared, sign_message_prepared_fault_hardened, sign_split_custody,
    sign_split_custody_fault_hardened, verify_message, verify_message_fault_hardened,
};
use ctai_primitives::drbg::{CtaiDrbg, CtaiRng, EntropySource};
use ctai_primitives::sig::fault_guard::{
    FaultCircuitBreaker, FaultHardenedDualExec, verify_after_sign, verify_twice_hardened,
};
use ctai_primitives::sig::ml_dsa::{
    MLDSA_SEED_BYTES, MLDSA_SIGN_RAND_BYTES, MlDsa65PreparedKey, MlDsa65Sig, MlDsa87PreparedKey,
    MlDsa87Sig, sign_ml_dsa65_dual_exec_with_rand, sign_ml_dsa65_prepared_dual_exec_with_rand,
    sign_ml_dsa87_dual_exec_with_rand, sign_ml_dsa87_prepared_dual_exec_with_rand,
};
use ctai_primitives::{
    AlgId, Cnsa2Strict, CtaiError, CtaiInteropXWing, CtaiSovereignBalanced, CtaiSovereignMaxFrodo,
    CtaiSovereignMaxHqc, SigningSeed, Suite, VerifyingKey,
};

struct DetEntropy(u8);
impl EntropySource for DetEntropy {
    fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), CtaiError> {
        for (i, b) in dest.iter_mut().enumerate() {
            *b = self.0.wrapping_add(i as u8).wrapping_mul(53);
        }
        self.0 = self.0.wrapping_add(19);
        Ok(())
    }
}

#[test]
fn verify_after_sign_detects_single_bit_fault_in_each_composite_component() -> Result<(), CtaiError>
{
    let mut rng = CtaiDrbg::new_from_entropy(DetEntropy(7))?;

    // 0x0102 Dual-PQC (ML-DSA-87 + SLH-DSA-SHAKE-256f): simulates Grafting Trees SLH-DSA fault & ML-DSA fault
    let sk = SigningSeed::<CtaiSovereignMaxFrodo>::from_seed([0xA1u8; 64], 1);
    let vk = sig_keygen_from_seed(&sk)?;
    let msg = b"high-assurance firmware image";
    let good_sig = sign_message(&sk, &vk, SigDomain::RawDetached, b"ctx", msg, &mut rng)?;

    // Fault in first component (ML-DSA-87 bytes)
    let mut fault_mldsa = good_sig.clone();
    if let Some(b) = fault_mldsa.get_mut(20) {
        *b ^= 0x04;
    }
    assert_eq!(
        verify_after_sign(&fault_mldsa, |s| {
            verify_message(&vk, SigDomain::RawDetached, b"ctx", msg, s)
        }),
        Err(CtaiError::FaultDetected)
    );

    // Fault in second component (SLH-DSA-SHAKE-256f Grafting Trees simulation)
    let mut fault_slh = good_sig.clone();
    if let Some(b) = fault_slh.last_mut() {
        *b ^= 0x80;
    }
    assert_eq!(
        verify_after_sign(&fault_slh, |s| {
            verify_message(&vk, SigDomain::RawDetached, b"ctx", msg, s)
        }),
        Err(CtaiError::FaultDetected)
    );

    // Pre-sign message-hash glitch: signer accidentally signed corrupted M', verify-after-sign recomputes M' from M!
    let wrong_msg_sig = sign_message(
        &sk,
        &vk,
        SigDomain::RawDetached,
        b"ctx",
        b"corrupted-message-glitch",
        &mut rng,
    )?;
    assert_eq!(
        verify_after_sign(&wrong_msg_sig, |s| {
            verify_message(&vk, SigDomain::RawDetached, b"ctx", msg, s)
        }),
        Err(CtaiError::FaultDetected)
    );

    // Intact signature passes
    assert_eq!(
        verify_after_sign(&good_sig, |s| {
            verify_message(&vk, SigDomain::RawDetached, b"ctx", msg, s)
        }),
        Ok(())
    );
    Ok(())
}

#[test]
fn dual_exec_catches_transient_single_event_fault_and_passes_consistent_runs()
-> Result<(), CtaiError> {
    let sk = SigningSeed::<CtaiInteropXWing>::from_seed([0xB2u8; 64], 2);
    let vk = sig_keygen_from_seed(&sk)?;
    let msg = b"dual-exec deterministic test";

    // Matching dual runs succeed
    let clean = FaultHardenedDualExec::execute_and_verify(
        || {
            let mut det = CtaiDrbg::new_from_entropy(DetEntropy(99))?;
            sign_message(&sk, &vk, SigDomain::RawDetached, b"dual", msg, &mut det)
        },
        |sig| verify_message(&vk, SigDomain::RawDetached, b"dual", msg, sig),
    )?;
    verify_message(&vk, SigDomain::RawDetached, b"dual", msg, &clean)?;

    // Transient single-event fault on second execution is caught with FaultDetected
    let run_idx = Cell::new(0u8);
    let faulted = FaultHardenedDualExec::execute_and_verify(
        || {
            let idx = run_idx.get();
            run_idx.set(idx.wrapping_add(1));
            let mut det = CtaiDrbg::new_from_entropy(DetEntropy(99))?;
            let mut sig = sign_message(&sk, &vk, SigDomain::RawDetached, b"dual", msg, &mut det)?;
            if idx == 1
                && let Some(b) = sig.last_mut()
            {
                *b ^= 0x01;
            }
            Ok(sig)
        },
        |sig| verify_message(&vk, SigDomain::RawDetached, b"dual", msg, sig),
    );
    assert_eq!(faulted, Err(CtaiError::FaultDetected));

    // Also test Balanced suite (0x0103) single-event glitch detection
    let sk3 = SigningSeed::<CtaiSovereignBalanced>::from_seed([0xC3u8; 64], 3);
    let vk3 = sig_keygen_from_seed(&sk3)?;
    let run3 = Cell::new(0u8);
    let faulted3 = FaultHardenedDualExec::execute_and_verify(
        || {
            let idx = run3.get();
            run3.set(idx.wrapping_add(1));
            let mut det = CtaiDrbg::new_from_entropy(DetEntropy(42))?;
            let mut sig = sign_message(&sk3, &vk3, SigDomain::RawDetached, b"", msg, &mut det)?;
            if idx == 0
                && let Some(b) = sig.get_mut(12)
            {
                *b ^= 0x20;
            }
            Ok(sig)
        },
        |sig| verify_message(&vk3, SigDomain::RawDetached, b"", msg, sig),
    );
    assert_eq!(faulted3, Err(CtaiError::FaultDetected));
    Ok(())
}

#[test]
fn fixed_hedged_ml_dsa_dual_exec_and_fault_hardened_signing_match_canonical_wire()
-> Result<(), CtaiError> {
    let seed = [0x3Au8; MLDSA_SEED_BYTES];
    let rand = [0x5Cu8; MLDSA_SIGN_RAND_BYTES];
    let msg = b"meng-2026-2567 fixed-hedged-nonce dual-execution test";
    let ctx = b"ctqc-mldsa-dual";

    // Primitive level: ML-DSA-65 and ML-DSA-87 dual-exec == single-exec bit-for-bit
    let prep65 = MlDsa65PreparedKey::from_seed(&seed);
    let single65 = MlDsa65Sig::sign_deterministic(&seed, msg, ctx, &rand)?;
    let dual65 = sign_ml_dsa65_dual_exec_with_rand(&seed, msg, ctx, &rand)?;
    let prep_dual65 = sign_ml_dsa65_prepared_dual_exec_with_rand(&prep65, msg, ctx, &rand)?;
    assert_eq!(single65, dual65);
    assert_eq!(single65, prep_dual65);
    MlDsa65Sig::verify(prep65.verifying_key_bytes(), msg, ctx, &dual65)?;

    let prep87 = MlDsa87PreparedKey::from_seed(&seed);
    let single87 = MlDsa87Sig::sign_deterministic(&seed, msg, ctx, &rand)?;
    let dual87 = sign_ml_dsa87_dual_exec_with_rand(&seed, msg, ctx, &rand)?;
    let prep_dual87 = sign_ml_dsa87_prepared_dual_exec_with_rand(&prep87, msg, ctx, &rand)?;
    assert_eq!(single87, dual87);
    assert_eq!(single87, prep_dual87);
    MlDsa87Sig::verify(prep87.verifying_key_bytes(), msg, ctx, &dual87)?;

    // Suite combiner level: fault_hardened == standard bit-for-bit on identical DRBG streams
    macro_rules! check_suite {
        ($suite:ty, $tag:expr) => {{
            let sk = SigningSeed::<$suite>::from_seed([$tag; 64], 5);
            let vk = sig_keygen_from_seed(&sk)?;
            let prep = PreparedSigningKey::from_seed(&sk)?;
            prep.verify_key_integrity()?;

            let mut r1 = CtaiDrbg::new_from_entropy(DetEntropy($tag))?;
            let mut r2 = CtaiDrbg::new_from_entropy(DetEntropy($tag))?;
            let mut r3 = CtaiDrbg::new_from_entropy(DetEntropy($tag))?;
            let mut r4 = CtaiDrbg::new_from_entropy(DetEntropy($tag))?;

            let s1 = sign_message(&sk, &vk, SigDomain::RawDetached, ctx, msg, &mut r1)?;
            let s2 =
                sign_message_fault_hardened(&sk, &vk, SigDomain::RawDetached, ctx, msg, &mut r2)?;
            let s3 = sign_message_prepared(&prep, SigDomain::RawDetached, ctx, msg, &mut r3)?;
            let s4 = sign_message_prepared_fault_hardened(
                &prep,
                SigDomain::RawDetached,
                ctx,
                msg,
                &mut r4,
            )?;

            assert_eq!(s1, s2);
            assert_eq!(s1, s3);
            assert_eq!(s1, s4);
            verify_message(&vk, SigDomain::RawDetached, ctx, msg, &s1)?;
            verify_message_fault_hardened(&vk, SigDomain::RawDetached, ctx, msg, &s1)?;
            prep.verify_key_integrity()?;
        }};
    }

    check_suite!(CtaiSovereignMaxFrodo, 0x12);
    check_suite!(CtaiSovereignBalanced, 0x13);
    check_suite!(CtaiInteropXWing, 0x21);
    check_suite!(Cnsa2Strict, 0x31);
    Ok(())
}

#[test]
fn hardened_double_verify_and_circuit_breaker_defeat_single_pass_fault_and_probe()
-> Result<(), CtaiError> {
    let mut rng = CtaiDrbg::new_from_entropy(DetEntropy(61))?;
    let sk = SigningSeed::<CtaiInteropXWing>::from_seed([0x7Du8; 64], 2);
    let vk = sig_keygen_from_seed(&sk)?;
    let msg = b"bauer-desantis-2025-2029 double verify payload";
    let sig = sign_message_fault_hardened(&sk, &vk, SigDomain::RawDetached, b"dv", msg, &mut rng)?;

    // Valid signature passes hardened double-verify
    verify_message_fault_hardened(&vk, SigDomain::RawDetached, b"dv", msg, &sig)?;

    // 1-bit tampered signature rejected cleanly with AuthenticationFailed
    let mut bad_sig = sig.clone();
    if let Some(b) = bad_sig.get_mut(24) {
        *b ^= 0x02;
    }
    assert_eq!(
        verify_message_fault_hardened(&vk, SigDomain::RawDetached, b"dv", msg, &bad_sig),
        Err(CtaiError::AuthenticationFailed)
    );

    // Simulated single-pass verification fault bypass (pass 1 glitched Ok, pass 2 rejects)
    let asymmetric_a = verify_twice_hardened(
        || Ok(()),
        || verify_message(&vk, SigDomain::RawDetached, b"dv", msg, &bad_sig),
    );
    assert_eq!(asymmetric_a, Err(CtaiError::FaultDetected));

    // Simulated single-pass verification fault bypass (pass 1 rejects, pass 2 glitched Ok)
    let asymmetric_b = verify_twice_hardened(
        || verify_message(&vk, SigDomain::RawDetached, b"dv", msg, &bad_sig),
        || Ok(()),
    );
    assert_eq!(asymmetric_b, Err(CtaiError::FaultDetected));

    // FaultCircuitBreaker neutralizes repeated Fault+Probe attempts
    let mut breaker = FaultCircuitBreaker::new(2);
    assert!(!breaker.is_tripped());
    assert_eq!(
        breaker.guard(|| verify_twice_hardened(|| Ok(()), || Err(CtaiError::AuthenticationFailed))),
        Err(CtaiError::FaultDetected)
    );
    assert_eq!(breaker.observed_faults(), 1);
    assert!(!breaker.is_tripped());

    assert_eq!(
        breaker.guard(|| verify_twice_hardened(|| Err(CtaiError::AuthenticationFailed), || Ok(()))),
        Err(CtaiError::FaultDetected)
    );
    assert_eq!(breaker.observed_faults(), 2);
    assert!(breaker.is_tripped());

    // Once tripped, even valid operations fail closed immediately without executing
    let ran = Cell::new(false);
    assert_eq!(
        breaker.guard(|| {
            ran.set(true);
            verify_message_fault_hardened(&vk, SigDomain::RawDetached, b"dv", msg, &sig)
        }),
        Err(CtaiError::FaultDetected)
    );
    assert!(!ran.get());
    Ok(())
}

struct SimulatedFaultyHsmSig<S: ctai_combiners::CompositeSigSuite> {
    inner: LocalSplitSigCustody<S>,
    fault_alg: AlgId,
}

impl<S: ctai_combiners::CompositeSigSuite> SplitSigCustody<S> for SimulatedFaultyHsmSig<S> {
    fn key_epoch(&self) -> u32 {
        self.inner.key_epoch()
    }

    fn verifying_key(&self) -> &VerifyingKey<S> {
        self.inner.verifying_key()
    }

    fn sign_component<R: CtaiRng>(
        &self,
        alg: AlgId,
        m_prime: &[u8],
        ctx: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, CtaiError> {
        let mut sig = self.inner.sign_component(alg, m_prime, ctx, rng)?;
        if alg == self.fault_alg
            && let Some(b) = sig.get_mut(8)
        {
            *b ^= 0x40;
        }
        Ok(sig)
    }
}

#[test]
fn zero_mpc_split_custody_kem_and_sig_roundtrip_and_fault_isolation() -> Result<(), CtaiError> {
    let mut rng = CtaiDrbg::new_from_entropy(DetEntropy(83))?;

    macro_rules! check_kem_split {
        ($suite:ty, $base:expr) => {{
            let seeds: Vec<ComponentSeed> = <$suite as Suite>::KEM_ALGS
                .iter()
                .enumerate()
                .map(|(idx, &alg)| {
                    let mut raw = [0u8; 64];
                    for (j, b) in raw.iter_mut().enumerate() {
                        *b = ($base as u8)
                            .wrapping_add((idx as u8).wrapping_mul(41))
                            .wrapping_add(j as u8);
                    }
                    ComponentSeed::new(alg, raw)
                })
                .collect();

            // Independent per-component public key generation matches LocalSplitKemCustody::encapsulation_key
            let mut pks = Vec::with_capacity(seeds.len());
            for s in &seeds {
                let pk = IndependentComponentKeygen::kem_public_key_from_component_seed(
                    <$suite as Suite>::ID,
                    9,
                    s.alg(),
                    s.as_bytes(),
                )?;
                pks.push((s.alg(), pk));
            }
            let assembled_ek =
                IndependentComponentKeygen::assemble_encapsulation_key::<$suite>(9, &pks)?;

            let custody = LocalSplitKemCustody::<$suite>::from_independent_seeds(9, &seeds)?;
            assert_eq!(
                assembled_ek.as_wire_bytes(),
                custody.encapsulation_key().as_wire_bytes()
            );

            let (ct_wire, ss_enc) = encapsulate(custody.encapsulation_key(), &mut rng)?;
            let ss_dec = decapsulate_split_custody(&custody, &ct_wire)?;
            assert_eq!(ss_enc.as_bytes(), ss_dec.as_bytes());

            // 1-bit ciphertext tamper yields distinct pseudorandom secret via implicit rejection
            let mut tampered_ct = ct_wire.clone();
            if let Some(last) = tampered_ct.last_mut() {
                *last ^= 0x01;
            }
            let ss_rej = decapsulate_split_custody(&custody, &tampered_ct)?;
            assert_ne!(ss_enc.as_bytes(), ss_rej.as_bytes());
        }};
    }

    check_kem_split!(CtaiSovereignMaxFrodo, 0x12);
    check_kem_split!(CtaiInteropXWing, 0x21);
    check_kem_split!(CtaiSovereignMaxHqc, 0x11);
    check_kem_split!(Cnsa2Strict, 0x31);

    macro_rules! check_sig_split {
        ($suite:ty, $base:expr) => {{
            let seeds: Vec<ComponentSeed> = <$suite as Suite>::SIG_ALGS
                .iter()
                .enumerate()
                .map(|(idx, &alg)| {
                    let mut raw = [0u8; 64];
                    for (j, b) in raw.iter_mut().enumerate() {
                        *b = ($base as u8)
                            .wrapping_add((idx as u8).wrapping_mul(67))
                            .wrapping_add(j as u8);
                    }
                    ComponentSeed::new(alg, raw)
                })
                .collect();

            let custody = LocalSplitSigCustody::<$suite>::from_independent_seeds(9, &seeds)?;
            let msg = b"zero-mpc split-custody integration check";
            let ctx = b"split-int";

            let sig1 = sign_split_custody(&custody, SigDomain::RawDetached, ctx, msg, &mut rng)?;
            verify_message(
                custody.verifying_key(),
                SigDomain::RawDetached,
                ctx,
                msg,
                &sig1,
            )?;
            verify_message_fault_hardened(
                custody.verifying_key(),
                SigDomain::RawDetached,
                ctx,
                msg,
                &sig1,
            )?;

            let sig2 = sign_split_custody_fault_hardened(
                &custody,
                SigDomain::EnvelopeAttached,
                ctx,
                msg,
                &mut rng,
            )?;
            verify_message_fault_hardened(
                custody.verifying_key(),
                SigDomain::EnvelopeAttached,
                ctx,
                msg,
                &sig2,
            )?;
        }};
    }

    check_sig_split!(CtaiSovereignMaxFrodo, 0x52);
    check_sig_split!(CtaiInteropXWing, 0x61);
    check_sig_split!(CtaiSovereignMaxHqc, 0x51);
    check_sig_split!(Cnsa2Strict, 0x71);

    // Faulty HSM component corruption caught immediately by verify_after_sign -> FaultDetected
    let seeds_0102 = [
        ComponentSeed::new(AlgId::MlDsa87, [0xE1u8; 64]),
        ComponentSeed::new(AlgId::SlhDsaShake256f, [0xE2u8; 64]),
    ];
    let faulty_hsm = SimulatedFaultyHsmSig {
        inner: LocalSplitSigCustody::<CtaiSovereignMaxFrodo>::from_independent_seeds(
            10,
            &seeds_0102,
        )?,
        fault_alg: AlgId::MlDsa87,
    };
    assert_eq!(
        sign_split_custody(
            &faulty_hsm,
            SigDomain::RawDetached,
            b"hsm-fault",
            b"critical-payload",
            &mut rng
        ),
        Err(CtaiError::FaultDetected)
    );

    let faulty_enclave = SimulatedFaultyHsmSig {
        inner: LocalSplitSigCustody::<CtaiSovereignMaxFrodo>::from_independent_seeds(
            10,
            &seeds_0102,
        )?,
        fault_alg: AlgId::SlhDsaShake256f,
    };
    assert_eq!(
        sign_split_custody(
            &faulty_enclave,
            SigDomain::RawDetached,
            b"enclave-fault",
            b"critical-payload",
            &mut rng
        ),
        Err(CtaiError::FaultDetected)
    );
    Ok(())
}
