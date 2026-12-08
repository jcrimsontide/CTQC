//! Dedicated v0.1 release verification & benchmark binary (`ctai-verify-harness`).
//!
//! Links and executes every cryptographic code path across `0x0101`–`0x0301` so Gate 3
//! (`ci/check_no_secret_div.py`) inspects the exact compiled machine code for all crates,
//! and supports `--bench` to emit measured `x86_64` latency benchmarks.

use std::env;
use std::hint::black_box;
use std::process::ExitCode;
use std::time::Instant;

use ctai_combiners::{
    SigDomain, decapsulate, encapsulate, keygen_from_seed, sig_keygen_from_seed, sign_message,
    verify_message,
};
use ctai_envelope::{
    EnvelopeSuite, RecipientMode, StreamOpener, StreamSealer, open_envelope, open_multi_recipient,
    seal_envelope, seal_multi_recipient, sign_envelope, verify_signed_envelope,
};
use ctai_primitives::cnsa_drbg::CnsaCtrDrbg;
use ctai_primitives::drbg::{CtaiDrbg, EntropySource};
use ctai_primitives::transcript::CtaiTranscript;
use ctai_primitives::{
    Cnsa2Strict, CtaiError, CtaiInteropXWing, CtaiSovereignBalanced, CtaiSovereignMaxFrodo,
    CtaiSovereignMaxHqc, DecapsulationSeed, MinimumPolicy, SigningSeed,
};

struct DeterministicEntropy(u8);

impl EntropySource for DeterministicEntropy {
    fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), CtaiError> {
        for (idx, b) in dest.iter_mut().enumerate() {
            *b = self.0.wrapping_add(idx as u8).wrapping_mul(41);
        }
        self.0 = self.0.wrapping_add(17);
        Ok(())
    }
}

fn exercise_suite<S: EnvelopeSuite>(
    policy: MinimumPolicy,
    seed: u8,
    bench_iters: usize,
    print_bench: bool,
) -> Result<(), CtaiError> {
    let mut rng = CtaiDrbg::new_from_entropy(DeterministicEntropy(seed))?;
    let sk = DecapsulationSeed::<S>::from_seed([seed; 64], 1);
    let ek = keygen_from_seed(&sk)?;
    let sig_sk = SigningSeed::<S>::from_seed([seed.wrapping_add(1); 64], 1);
    let sig_vk = sig_keygen_from_seed(&sig_sk)?;

    let payload = [0x5Au8; 1024];
    let aad = b"ctai-verify-harness-aad";

    // Warmup & functional self-check across SingleRecip (StE), Signed (0x03), StreamChunk (0x04), and MultiRecip (0x02)
    let env = seal_envelope(&mut rng, &ek, Some(&sig_sk), &payload, aad, &policy)?;
    let pt = open_envelope(&sk, Some(&sig_vk), &env, aad, &policy)?;
    if pt.as_slice() != payload.as_slice() {
        return Err(CtaiError::AuthenticationFailed);
    }

    let signed_att = sign_envelope(&mut rng, &sig_sk, &payload, aad, false, &policy)?;
    let signed_att_pt = verify_signed_envelope(&sig_vk, &signed_att, None, aad, &policy)?;
    if signed_att_pt.as_slice() != payload.as_slice() {
        return Err(CtaiError::AuthenticationFailed);
    }
    let signed_det = sign_envelope(&mut rng, &sig_sk, &payload, aad, true, &policy)?;
    let signed_det_pt = verify_signed_envelope(&sig_vk, &signed_det, Some(&payload), aad, &policy)?;
    if !signed_det_pt.is_empty() {
        return Err(CtaiError::AuthenticationFailed);
    }

    let mut sealer = StreamSealer::new(&mut rng, &ek, aad, &policy)?;
    let c0 = sealer.seal_chunk(&mut rng, &payload, true)?;
    let mut opener = StreamOpener::new(&sk, aad.to_vec(), policy)?;
    let spt = opener.open_chunk(&c0)?;
    opener.finish()?;
    if spt.as_slice() != payload.as_slice() {
        return Err(CtaiError::AuthenticationFailed);
    }

    if S::ALLOWS_MULTI_RECIPIENT {
        let sk2 = DecapsulationSeed::<S>::from_seed([seed.wrapping_add(2); 64], 1);
        let ek2 = keygen_from_seed(&sk2)?;

        let m_anon = seal_multi_recipient(
            &mut rng,
            &[&ek, &ek2],
            RecipientMode::Anonymous,
            None,
            &payload,
            aad,
            &policy,
        )?;
        let m_pt1 = open_multi_recipient(&sk, None, &m_anon, aad, &policy)?;
        let m_pt2 = open_multi_recipient(&sk2, None, &m_anon, aad, &policy)?;
        if m_pt1.as_slice() != payload.as_slice() || m_pt2.as_slice() != payload.as_slice() {
            return Err(CtaiError::AuthenticationFailed);
        }

        let m_anon_ste = seal_multi_recipient(
            &mut rng,
            &[&ek, &ek2],
            RecipientMode::Anonymous,
            Some(&sig_sk),
            &payload,
            aad,
            &policy,
        )?;
        let m_anon_ste_pt = open_multi_recipient(&sk2, Some(&sig_vk), &m_anon_ste, aad, &policy)?;
        if m_anon_ste_pt.as_slice() != payload.as_slice() {
            return Err(CtaiError::AuthenticationFailed);
        }

        let m_hint_ste = seal_multi_recipient(
            &mut rng,
            &[&ek, &ek2],
            RecipientMode::RoutingHint,
            Some(&sig_sk),
            &payload,
            aad,
            &policy,
        )?;
        let m_hint_ste_pt = open_multi_recipient(&sk, Some(&sig_vk), &m_hint_ste, aad, &policy)?;
        if m_hint_ste_pt.as_slice() != payload.as_slice() {
            return Err(CtaiError::AuthenticationFailed);
        }
    }

    if !print_bench {
        return Ok(());
    }

    // Measure KEM KeyGen / Encap / Decap
    let t0 = Instant::now();
    for _ in 0..bench_iters {
        let k = keygen_from_seed(black_box(&sk))?;
        black_box(k);
    }
    let kem_kg_us = t0.elapsed().as_secs_f64() * 1e6 / (bench_iters as f64);

    let (sample_ct, _) = encapsulate(&ek, &mut rng)?;
    let t1 = Instant::now();
    for _ in 0..bench_iters {
        let (ct, ss) = encapsulate(black_box(&ek), &mut rng)?;
        black_box((ct, ss));
    }
    let kem_enc_us = t1.elapsed().as_secs_f64() * 1e6 / (bench_iters as f64);

    let t2 = Instant::now();
    for _ in 0..bench_iters {
        let ss = decapsulate(black_box(&sk), black_box(&ek), black_box(&sample_ct))?;
        black_box(ss);
    }
    let kem_dec_us = t2.elapsed().as_secs_f64() * 1e6 / (bench_iters as f64);

    // Measure Composite Sign / Verify (use fewer iterations for SLH-DSA-256s so benchmark finishes quickly)
    let sig_iters = if S::NAME.contains("HQC") && S::ID as u16 == 0x0101 {
        3
    } else {
        bench_iters.min(10)
    };
    let sample_sig = sign_message(
        &sig_sk,
        &sig_vk,
        SigDomain::RawDetached,
        b"bench",
        &payload,
        &mut rng,
    )?;
    let t3 = Instant::now();
    for _ in 0..sig_iters {
        let sig = sign_message(
            black_box(&sig_sk),
            black_box(&sig_vk),
            SigDomain::RawDetached,
            b"bench",
            black_box(&payload),
            &mut rng,
        )?;
        black_box(sig);
    }
    let sig_sign_ms = t3.elapsed().as_secs_f64() * 1e3 / (sig_iters as f64);

    let t4 = Instant::now();
    for _ in 0..sig_iters {
        verify_message(
            black_box(&sig_vk),
            SigDomain::RawDetached,
            b"bench",
            black_box(&payload),
            black_box(&sample_sig),
        )?;
    }
    let sig_ver_ms = t4.elapsed().as_secs_f64() * 1e3 / (sig_iters as f64);

    // Measure 1 KiB SingleRecip unsigned envelope seal / open
    let sample_env = seal_envelope(&mut rng, &ek, None, &payload, aad, &policy)?;
    let t5 = Instant::now();
    for _ in 0..bench_iters {
        let e = seal_envelope(
            &mut rng,
            black_box(&ek),
            None,
            black_box(&payload),
            aad,
            &policy,
        )?;
        black_box(e);
    }
    let env_seal_us = t5.elapsed().as_secs_f64() * 1e6 / (bench_iters as f64);

    let t6 = Instant::now();
    for _ in 0..bench_iters {
        let p = open_envelope(black_box(&sk), None, black_box(&sample_env), aad, &policy)?;
        black_box(p);
    }
    let env_open_us = t6.elapsed().as_secs_f64() * 1e6 / (bench_iters as f64);

    println!(
        "| `0x{:04X}` | `{}` | {:.1} us | {:.1} us | {:.1} us | {:.2} ms | {:.2} ms | {:.1} us | {:.1} us | {} B | {} B |",
        S::ID as u16,
        S::NAME,
        kem_kg_us,
        kem_enc_us,
        kem_dec_us,
        sig_sign_ms,
        sig_ver_ms,
        env_seal_us,
        env_open_us,
        sample_ct.len(),
        sample_sig.len(),
    );
    Ok(())
}

fn run() -> Result<(), CtaiError> {
    let bench = env::args().any(|a| a == "--bench");

    // Link & exercise CNSA CTR_DRBG + STROBE-256 CtaiTranscript in binary for Gate 3 coverage
    let mut cnsa_drbg = CnsaCtrDrbg::instantiate(&[0x55u8; 32], &[0xAAu8; 16], b"ctai-verify")?;
    let mut drbg_out = [0u8; 64];
    cnsa_drbg.generate(b"", &mut drbg_out)?;
    let mut tr = CtaiTranscript::new(b"ctai-verify-harness-strobe");
    tr.append_message(b"drbg", &drbg_out);
    let mut prf = [0u8; 32];
    tr.challenge_bytes(b"k", &mut prf);
    tr.ratchet();
    black_box(prf);

    if bench {
        println!(
            "| SuiteId | Profile | KEM KeyGen | KEM Encap | KEM Decap | Sig Sign | Sig Verify | Env Seal (1KiB) | Env Open (1KiB) | KEM CT | Composite Sig |"
        );
        println!("|---|---|---|---|---|---|---|---|---|---|---|");
    }

    let sov_non_lat = MinimumPolicy::sovereign_max_non_lattice(1);
    let sov = MinimumPolicy::sovereign_max(1);
    let bal = MinimumPolicy {
        min_pq_sig_families: 1,
        require_mrae: false,
        ..MinimumPolicy::sovereign_max(1)
    };
    let interop = MinimumPolicy::interop_xwing(1);
    let cnsa = MinimumPolicy::cnsa2_strict_opt_in(1);

    let iters = if bench { 20 } else { 1 };
    exercise_suite::<CtaiSovereignMaxHqc>(sov_non_lat, 1, iters, bench)?;
    exercise_suite::<CtaiSovereignMaxFrodo>(sov, 2, iters, bench)?;
    exercise_suite::<CtaiSovereignBalanced>(bal, 3, iters, bench)?;
    exercise_suite::<CtaiInteropXWing>(interop, 4, iters, bench)?;
    exercise_suite::<Cnsa2Strict>(cnsa, 5, iters, bench)?;

    if !bench {
        println!("ctai-verify-harness: all 5 v0.1.1 suites verified OK");
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ctai-verify-harness failed: {e:?}");
            ExitCode::FAILURE
        }
    }
}
