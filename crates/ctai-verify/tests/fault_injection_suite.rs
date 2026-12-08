//! Gate 6: Synthetic Fault-Injection Tests for verify-after-sign & FaultHardenedDualExec (`SPEC.md` §2.3, §4).

use core::cell::Cell;

use ctai_combiners::{SigDomain, sig_keygen_from_seed, sign_message, verify_message};
use ctai_primitives::drbg::{CtaiDrbg, EntropySource};
use ctai_primitives::sig::fault_guard::{FaultHardenedDualExec, verify_after_sign};
use ctai_primitives::{
    CtaiError, CtaiInteropXWing, CtaiSovereignBalanced, CtaiSovereignMaxFrodo, SigningSeed,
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
