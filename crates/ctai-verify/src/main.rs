//! Dedicated release verification & benchmark binary (`ctai-verify-harness`).
//!
//! Links and executes every cryptographic code path across all 8 suites (`0x0101`–`0x0301`),
//! `0x05 SessionChannel`, `0x07 MerkleBatchSigned`, `KT256`/`HopMAC256`, and cached FrodoKEM
//! Matrix A so Gate 3 (`ci/check_no_secret_div.py`) inspects the exact compiled machine code
//! for all crates, and supports `--bench` to emit measured latency benchmarks.

use std::env;
use std::hint::black_box;
use std::process::ExitCode;
use std::time::Instant;

use ctai_combiners::{
    ExpandedDecapsulationKey, PreparedSigningKey, SigDomain, decapsulate, decapsulate_expanded,
    encapsulate, keygen_from_seed, sig_keygen_from_seed, sign_message, sign_message_prepared,
    verify_message,
};
use ctai_envelope::{
    EnvelopeSuite, RecipientMode, SessionChannel, StreamOpener, StreamSealer, open_envelope,
    open_envelope_expanded, open_multi_recipient, open_multi_recipient_expanded, seal_envelope,
    seal_envelope_prepared, seal_multi_recipient, sign_envelope, sign_envelope_prepared,
    sign_merkle_batch_prepared, verify_merkle_batch_header, verify_merkle_item_proof,
    verify_signed_envelope,
};
use ctai_primitives::cnsa_drbg::CnsaCtrDrbg;
use ctai_primitives::drbg::{CtaiDrbg, CtaiFastDrbg, CtaiRng, EntropySource};
use ctai_primitives::transcript::CtaiTranscript;
use ctai_primitives::turbo_hash::{hopmac256, kt256};
use ctai_primitives::{
    Cnsa2Strict, CtaiError, CtaiInteropXWing, CtaiSovereignBalanced, CtaiSovereignMaxFrodo,
    CtaiSovereignMaxHqc, CtaiSovereignStreamAegis, CtaiSovereignTurboMrae,
    CtaiSovereignTurboSwMrae, DecapsulationSeed, MinimumPolicy, SigningSeed, SuiteId,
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
    let mut fast_rng = CtaiFastDrbg::new_from_entropy(DeterministicEntropy(seed.wrapping_add(7)))?;
    let sk = DecapsulationSeed::<S>::from_seed([seed; 64], 1);
    let dk = ExpandedDecapsulationKey::from_seed(&sk)?;
    let ek = keygen_from_seed(&sk)?;
    let sig_sk = SigningSeed::<S>::from_seed([seed.wrapping_add(1); 64], 1);
    let sig_prep = PreparedSigningKey::from_seed(&sig_sk)?;
    let sig_vk = sig_keygen_from_seed(&sig_sk)?;

    let payload = [0x5Au8; 1024];
    let aad = b"ctai-verify-harness-aad";

    // Warmup & functional self-check across SingleRecip (StE), Signed (0x03), StreamChunk (0x04), and MultiRecip (0x02)
    let env = seal_envelope(&mut rng, &ek, Some(&sig_sk), &payload, aad, &policy)?;
    let pt = open_envelope(&sk, Some(&sig_vk), &env, aad, &policy)?;
    if pt.as_slice() != payload.as_slice() {
        return Err(CtaiError::AuthenticationFailed);
    }
    let env_prep =
        seal_envelope_prepared(&mut fast_rng, &ek, Some(&sig_prep), &payload, aad, &policy)?;
    let pt_exp = open_envelope_expanded(&dk, Some(&sig_vk), &env_prep, aad, &policy)?;
    if pt_exp.as_slice() != payload.as_slice() {
        return Err(CtaiError::AuthenticationFailed);
    }

    let signed_att = sign_envelope(&mut rng, &sig_sk, &payload, aad, false, &policy)?;
    let signed_att_pt = verify_signed_envelope(&sig_vk, &signed_att, None, aad, &policy)?;
    if signed_att_pt.as_slice() != payload.as_slice() {
        return Err(CtaiError::AuthenticationFailed);
    }
    let signed_det =
        sign_envelope_prepared(&mut fast_rng, &sig_prep, &payload, aad, true, &policy)?;
    let signed_det_pt = verify_signed_envelope(&sig_vk, &signed_det, Some(&payload), aad, &policy)?;
    if !signed_det_pt.is_empty() {
        return Err(CtaiError::AuthenticationFailed);
    }

    let mut sealer = StreamSealer::new(&mut fast_rng, &ek, aad, &policy)?;
    let c0 = sealer.seal_chunk(&mut fast_rng, &payload, false)?;
    let c1 = sealer.seal_chunk(&mut fast_rng, &payload, true)?;
    let mut opener = StreamOpener::new_expanded(&dk, aad.to_vec(), policy)?;
    let spt0 = opener.open_chunk(&c0)?;
    let spt1 = opener.open_chunk(&c1)?;
    opener.finish()?;
    if spt0.as_slice() != payload.as_slice() || spt1.as_slice() != payload.as_slice() {
        return Err(CtaiError::AuthenticationFailed);
    }

    if S::ALLOWS_MULTI_RECIPIENT {
        let sk2 = DecapsulationSeed::<S>::from_seed([seed.wrapping_add(2); 64], 1);
        let dk2 = ExpandedDecapsulationKey::from_seed(&sk2)?;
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
        let m_pt2 = open_multi_recipient_expanded(&dk2, None, &m_anon, aad, &policy)?;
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
    let sig_iters = if S::ID == SuiteId::CtaiSovereignMaxHqc {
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
        black_box(p.as_slice());
    }
    let env_open_us = t6.elapsed().as_secs_f64() * 1e6 / (bench_iters as f64);

    // Measure High-Frequency Expanded/Prepared & Steady-State Stream (1 KiB chunks)
    let t7 = Instant::now();
    for _ in 0..bench_iters {
        let ss = decapsulate_expanded(black_box(&dk), black_box(&sample_ct))?;
        black_box(ss);
    }
    let exp_dec_us = t7.elapsed().as_secs_f64() * 1e6 / (bench_iters as f64);

    let t8 = Instant::now();
    for _ in 0..bench_iters {
        let p = open_envelope_expanded(black_box(&dk), None, black_box(&sample_env), aad, &policy)?;
        black_box(p.as_slice());
    }
    let exp_open_us = t8.elapsed().as_secs_f64() * 1e6 / (bench_iters as f64);

    let t9 = Instant::now();
    for _ in 0..sig_iters {
        let sig = sign_message_prepared(
            black_box(&sig_prep),
            SigDomain::RawDetached,
            b"bench",
            black_box(&payload),
            &mut fast_rng,
        )?;
        black_box(sig);
    }
    let prep_sign_ms = t9.elapsed().as_secs_f64() * 1e3 / (sig_iters as f64);

    let stream_chunks = 500usize;
    let mut b_sealer = StreamSealer::new(&mut fast_rng, &ek, aad, &policy)?;
    let mut b_opener = StreamOpener::new_expanded(&dk, aad.to_vec(), policy)?;
    let warm0 = b_sealer.seal_chunk(&mut fast_rng, &payload, false)?;
    let _ = b_opener.open_chunk(&warm0)?;
    let mut wire_chunks = Vec::with_capacity(stream_chunks);
    let t10 = Instant::now();
    for i in 0..stream_chunks {
        let ch = b_sealer.seal_chunk(&mut fast_rng, black_box(&payload), i + 1 == stream_chunks)?;
        wire_chunks.push(ch);
    }
    let stream_seal_us = t10.elapsed().as_secs_f64() * 1e6 / (stream_chunks as f64);
    let t11 = Instant::now();
    for ch in &wire_chunks {
        let pt = b_opener.open_chunk(black_box(ch))?;
        black_box(pt.as_slice());
    }
    b_opener.finish()?;
    let stream_open_us = t11.elapsed().as_secs_f64() * 1e6 / (stream_chunks as f64);

    println!(
        "| `0x{:04X}` | `{}` | {:.1} us | {:.1} us | {:.1} us ({:.1} exp) | {:.2} ms ({:.2} prep) | {:.2} ms | {:.1} us | {:.1} us ({:.1} exp) | {:.2} / {:.2} us ({:.0}k/s) |",
        S::ID as u16,
        S::NAME,
        kem_kg_us,
        kem_enc_us,
        kem_dec_us,
        exp_dec_us,
        sig_sign_ms,
        prep_sign_ms,
        sig_ver_ms,
        env_seal_us,
        env_open_us,
        exp_open_us,
        stream_seal_us,
        stream_open_us,
        1e3 / stream_seal_us,
    );
    Ok(())
}

fn exercise_turbo_hash() -> Result<(), CtaiError> {
    let key = [0x3Du8; 32];

    // Single-node fast path (<= 8,192 B)
    let small_msg = [0x42u8; 64];
    let mut kt_small_a = [0u8; 64];
    let mut kt_small_b = [0u8; 64];
    kt256(&small_msg, b"ctai-verify-kt-small", &mut kt_small_a)?;
    kt256(&small_msg, b"ctai-verify-kt-small", &mut kt_small_b)?;
    if kt_small_a != kt_small_b || kt_small_a == [0u8; 64] {
        return Err(CtaiError::AuthenticationFailed);
    }
    let mut hop_small_a = [0u8; 32];
    let mut hop_small_b = [0u8; 32];
    hopmac256(&key, &small_msg, b"ctai-verify-hop-small", &mut hop_small_a)?;
    hopmac256(&key, &small_msg, b"ctai-verify-hop-other", &mut hop_small_b)?;
    if hop_small_a == hop_small_b || hop_small_a == [0u8; 32] {
        return Err(CtaiError::AuthenticationFailed);
    }
    black_box((kt_small_a, hop_small_a));

    // Multi-chunk tree-hash path (24,576 B > 8,192 B) plus parallel multi-chunk path (49,152 B)
    for len in [24_576usize, 49_152usize] {
        let msg: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(37)).collect();
        let mut kt_a = [0u8; 64];
        let mut kt_b = [0u8; 64];
        kt256(&msg, b"ctai-verify-kt-tree", &mut kt_a)?;
        kt256(&msg, b"ctai-verify-kt-tree", &mut kt_b)?;
        if kt_a != kt_b || kt_a == [0u8; 64] {
            return Err(CtaiError::AuthenticationFailed);
        }
        let mut hop_a = [0u8; 48];
        let mut hop_b = [0u8; 48];
        hopmac256(&key, &msg, b"ctai-verify-hop-tree", &mut hop_a)?;
        hopmac256(&key, &msg, b"ctai-verify-hop-tree", &mut hop_b)?;
        if hop_a != hop_b || hop_a == [0u8; 48] {
            return Err(CtaiError::AuthenticationFailed);
        }
        black_box((kt_a, hop_a));
    }

    Ok(())
}

fn exercise_cached_frodo_open<S: EnvelopeSuite>(
    policy: MinimumPolicy,
    seed: u8,
    bench_iters: usize,
    print_bench: bool,
) -> Result<(), CtaiError> {
    let mut fast_rng = CtaiFastDrbg::new_from_entropy(DeterministicEntropy(seed))?;
    let sk = DecapsulationSeed::<S>::from_seed([seed; 64], 1);
    let dk_cached = ExpandedDecapsulationKey::from_seed(&sk)?.with_cached_frodo_matrix_a();
    let ek = dk_cached.encapsulation_key();
    let payload = [0x5Au8; 1024];
    let aad = b"ctai-verify-harness-aad";

    // Unconditional verification so cached Matrix A path is always exercised & linked for Gate 3
    let env = seal_envelope(&mut fast_rng, ek, None, &payload, aad, &policy)?;
    let pt = open_envelope_expanded(&dk_cached, None, &env, aad, &policy)?;
    if pt.as_slice() != payload.as_slice() {
        return Err(CtaiError::AuthenticationFailed);
    }
    black_box(pt.as_slice());

    if !print_bench {
        return Ok(());
    }

    // Warmup before timing
    for _ in 0..3 {
        let e = seal_envelope(
            &mut fast_rng,
            black_box(ek),
            None,
            black_box(&payload),
            aad,
            &policy,
        )?;
        let p = open_envelope_expanded(black_box(&dk_cached), None, black_box(&e), aad, &policy)?;
        black_box(p.as_slice());
    }

    let t_s = Instant::now();
    for _ in 0..bench_iters {
        let e = seal_envelope(
            &mut fast_rng,
            black_box(ek),
            None,
            black_box(&payload),
            aad,
            &policy,
        )?;
        black_box(e);
    }
    let seal_us = t_s.elapsed().as_secs_f64() * 1e6 / (bench_iters as f64);

    let t_c = Instant::now();
    for _ in 0..bench_iters {
        let p = open_envelope_expanded(black_box(&dk_cached), None, black_box(&env), aad, &policy)?;
        black_box(p.as_slice());
    }
    let cached_open_us = t_c.elapsed().as_secs_f64() * 1e6 / (bench_iters as f64);
    println!(
        "0x{:04X} ({}) 1 KiB Env Seal / Open (Expanded + Cached Matrix A 3.45 MiB): {seal_us:.1} / {cached_open_us:.1} us",
        S::ID as u16,
        S::NAME,
    );
    Ok(())
}

fn run() -> Result<(), CtaiError> {
    let bench = env::args().any(|a| a == "--bench");

    // Link & exercise CNSA CTR_DRBG, STROBE-256 CtaiTranscript, and RFC 9861 KT256/HopMAC256 for Gate 3 coverage
    let mut cnsa_drbg = CnsaCtrDrbg::instantiate(&[0x55u8; 32], &[0xAAu8; 16], b"ctai-verify")?;
    let mut drbg_out = [0u8; 64];
    cnsa_drbg.generate(b"", &mut drbg_out)?;
    let mut tr = CtaiTranscript::new(b"ctai-verify-harness-strobe");
    tr.append_message(b"drbg", &drbg_out);
    let mut prf = [0u8; 32];
    tr.challenge_bytes(b"k", &mut prf);
    tr.ratchet();
    black_box(prf);
    exercise_turbo_hash()?;

    if bench {
        let mut fast_rng = CtaiFastDrbg::new_from_entropy(DeterministicEntropy(99))?;
        let mut nonce = [0u8; 24];
        let drbg_iters = 100_000usize;
        let t_drbg = Instant::now();
        for _ in 0..drbg_iters {
            fast_rng.fill_bytes(black_box(&mut nonce))?;
            black_box(nonce);
        }
        let fast_drbg_ns = t_drbg.elapsed().as_secs_f64() * 1e9 / (drbg_iters as f64);
        println!("CtaiFastDrbg 24B nonce draw: {fast_drbg_ns:.1} ns/op");
        println!(
            "| SuiteId | Profile | KEM KG | KEM Enc | KEM Dec (Exp) | Sig Sign (Prep, 1 KiB) | Sig Ver (1 KiB) | Env Seal (1 KiB) | Env Open (Exp, 1 KiB) | Stream 1 KiB Seal/Open |"
        );
        println!("|---|---|---|---|---|---|---|---|---|---|");
    }

    let sov_non_lat = MinimumPolicy::sovereign_max_non_lattice(1);
    let sov = MinimumPolicy::sovereign_max(1);
    let hft_pol = MinimumPolicy::sovereign_stream_hft(1);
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
    exercise_suite::<CtaiSovereignTurboMrae>(sov, 6, iters, bench)?;
    exercise_suite::<CtaiSovereignTurboSwMrae>(sov, 7, iters, bench)?;
    exercise_suite::<CtaiSovereignStreamAegis>(hft_pol, 8, iters, bench)?;
    exercise_suite::<CtaiInteropXWing>(interop, 4, iters, bench)?;
    exercise_suite::<Cnsa2Strict>(cnsa, 5, iters, bench)?;

    // Unconditionally verify (and optionally benchmark) ISO/IEC 18033-2 §9.4 cached Matrix A across FrodoKEM suites
    exercise_cached_frodo_open::<CtaiSovereignMaxFrodo>(sov, 71, iters, bench)?;
    exercise_cached_frodo_open::<CtaiSovereignTurboMrae>(sov, 72, iters, bench)?;
    exercise_cached_frodo_open::<CtaiSovereignTurboSwMrae>(sov, 73, iters, bench)?;
    exercise_cached_frodo_open::<CtaiSovereignStreamAegis>(hft_pol, 74, iters, bench)?;

    // Exercise & benchmark 0x05 SessionChannel and 0x07 MerkleBatchSigned
    exercise_v03_session::<CtaiSovereignMaxFrodo>(sov, 10, bench)?;
    exercise_v03_session::<CtaiSovereignTurboMrae>(sov, 11, bench)?;
    exercise_v03_session::<CtaiSovereignTurboSwMrae>(sov, 12, bench)?;
    exercise_v03_session::<CtaiSovereignStreamAegis>(hft_pol, 13, bench)?;
    exercise_v03_merkle(sov, bench)?;

    if !bench {
        println!(
            "ctai-verify-harness: all 8 suites, KT256/HopMAC256, cached FrodoKEM Matrix A, 0x05 SessionChannel, and 0x07 MerkleBatchSigned verified OK"
        );
    }
    Ok(())
}

fn exercise_v03_session<S: EnvelopeSuite>(
    policy: MinimumPolicy,
    seed_tag: u8,
    print_bench: bool,
) -> Result<(), CtaiError> {
    let mut rng = CtaiFastDrbg::new_from_entropy(DeterministicEntropy(seed_tag))?;
    let sk = DecapsulationSeed::<S>::from_seed([seed_tag; 64], 1);
    let dk = ExpandedDecapsulationKey::from_seed(&sk)?;
    let ek = dk.encapsulation_key();
    let aad = b"ctqc:v03-session-bench";

    // Hardened 2-flight 1-RTT handshake
    let (pending_client, client_hello) = SessionChannel::<S>::initiate(&mut rng, ek, aad, &policy)?;
    let (mut server, server_finish) =
        SessionChannel::<S>::accept_expanded(&mut rng, &dk, &client_hello, aad, &policy)?;
    let mut client = pending_client.finish(&server_finish)?;

    let mut wire = [0u8; 1536];
    let mut pt_out = [0u8; 1024];
    let payload_1k = [0xA5u8; 1024];
    let payload_256 = [0x3Cu8; 256];
    let payload_64 = [0x69u8; 64];

    // Functional sanity + authenticated async PQ PCS rekey coverage
    let wlen = client.seal_frame_into(&payload_1k, &mut wire)?;
    let wslice = wire.get(..wlen).ok_or(CtaiError::MalformedHeader)?;
    let plen = server.open_frame_into(wslice, &mut pt_out)?;
    if pt_out.get(..plen) != Some(payload_1k.as_slice()) {
        return Err(CtaiError::AuthenticationFailed);
    }
    let (pending, rekey_wire) = client.initiate_pq_rekey(&mut rng, ek, &policy)?;
    server.apply_pq_rekey_expanded(&dk, &rekey_wire, &policy)?;
    client.activate_pq_rekey(pending)?;
    let wlen2 = client.seal_frame_into(&payload_256, &mut wire)?;
    let wslice2 = wire.get(..wlen2).ok_or(CtaiError::MalformedHeader)?;
    let plen2 = server.open_frame_into(wslice2, &mut pt_out)?;
    if pt_out.get(..plen2) != Some(payload_256.as_slice()) {
        return Err(CtaiError::AuthenticationFailed);
    }

    if !print_bench {
        return Ok(());
    }

    // Warm up session hot path before timing
    for _ in 0..64 {
        let wl = client.seal_frame_into(black_box(&payload_1k), &mut wire)?;
        let ws = wire.get(..wl).ok_or(CtaiError::MalformedHeader)?;
        let pl = server.open_frame_into(black_box(ws), &mut pt_out)?;
        black_box(pt_out.get(..pl));
    }

    let n_frames = 5_000usize;
    let mut frames_1k: Vec<[u8; 1200]> = vec![[0u8; 1200]; n_frames];
    let mut lens_1k = vec![0usize; n_frames];
    let t_s1k = Instant::now();
    for (buf, lslot) in frames_1k.iter_mut().zip(lens_1k.iter_mut()) {
        *lslot = client.seal_frame_into(black_box(&payload_1k), buf)?;
    }
    let seal_1k_us = t_s1k.elapsed().as_secs_f64() * 1e6 / (n_frames as f64);

    let t_o1k = Instant::now();
    for (buf, &len) in frames_1k.iter().zip(lens_1k.iter()) {
        let slice = buf.get(..len).ok_or(CtaiError::MalformedHeader)?;
        let n = server.open_frame_into(black_box(slice), &mut pt_out)?;
        black_box(pt_out.get(..n));
    }
    let open_1k_us = t_o1k.elapsed().as_secs_f64() * 1e6 / (n_frames as f64);

    let mut frames_256: Vec<[u8; 400]> = vec![[0u8; 400]; n_frames];
    let mut lens_256 = vec![0usize; n_frames];
    let t_s256 = Instant::now();
    for (buf, lslot) in frames_256.iter_mut().zip(lens_256.iter_mut()) {
        *lslot = client.seal_frame_into(black_box(&payload_256), buf)?;
    }
    let seal_256_us = t_s256.elapsed().as_secs_f64() * 1e6 / (n_frames as f64);

    let t_o256 = Instant::now();
    for (buf, &len) in frames_256.iter().zip(lens_256.iter()) {
        let slice = buf.get(..len).ok_or(CtaiError::MalformedHeader)?;
        let n = server.open_frame_into(black_box(slice), &mut pt_out)?;
        black_box(pt_out.get(..n));
    }
    let open_256_us = t_o256.elapsed().as_secs_f64() * 1e6 / (n_frames as f64);

    let mut frames_64: Vec<[u8; 200]> = vec![[0u8; 200]; n_frames];
    let mut lens_64 = vec![0usize; n_frames];
    let t_s64 = Instant::now();
    for (buf, lslot) in frames_64.iter_mut().zip(lens_64.iter_mut()) {
        *lslot = client.seal_frame_into(black_box(&payload_64), buf)?;
    }
    let seal_64_us = t_s64.elapsed().as_secs_f64() * 1e6 / (n_frames as f64);

    let t_o64 = Instant::now();
    for (buf, &len) in frames_64.iter().zip(lens_64.iter()) {
        let slice = buf.get(..len).ok_or(CtaiError::MalformedHeader)?;
        let n = server.open_frame_into(black_box(slice), &mut pt_out)?;
        black_box(pt_out.get(..n));
    }
    let open_64_us = t_o64.elapsed().as_secs_f64() * 1e6 / (n_frames as f64);

    println!(
        "0x05 SessionChannel `0x{:04X}` ({}): 1 KiB Seal/Open = {:.2} / {:.2} us ({:.0}k / {:.0}k msgs/s, {:.0} MB/s) | 256 B = {:.2} / {:.2} us ({:.0}k msgs/s) | 64 B = {:.2} / {:.2} us ({:.0}k msgs/s)",
        S::ID as u16,
        S::NAME,
        seal_1k_us,
        open_1k_us,
        1e3 / seal_1k_us,
        1e3 / open_1k_us,
        1024.0 / seal_1k_us,
        seal_256_us,
        open_256_us,
        1e3 / seal_256_us,
        seal_64_us,
        open_64_us,
        1e3 / seal_64_us,
    );
    Ok(())
}

fn exercise_v03_merkle(policy: MinimumPolicy, print_bench: bool) -> Result<(), CtaiError> {
    const MERKLE_BENCH_ITERS: usize = 5;

    let mut rng = CtaiFastDrbg::new_from_entropy(DeterministicEntropy(88))?;
    let sk = SigningSeed::<CtaiSovereignMaxFrodo>::from_seed([0x66u8; 64], 1);
    let prep = PreparedSigningKey::from_seed(&sk)?;
    let vk = sig_keygen_from_seed(&sk)?;
    let aad = b"ctqc:merkle-bench";

    let count = if print_bench { 4096usize } else { 16usize };
    let owned: Vec<[u8; 64]> = (0..count).map(|i| [(i & 0xFF) as u8; 64]).collect();
    let refs: Vec<&[u8]> = owned.iter().map(|a| a.as_slice()).collect();

    // Warmup & functional self-check before timing
    let warm_batch = sign_merkle_batch_prepared(&mut rng, &prep, &refs, aad, &policy)?;
    let warm_vroot = verify_merkle_batch_header(&vk, warm_batch.header_wire(), aad, &policy)?;
    for idx in 0..count.min(64) {
        let proof = warm_batch.extract_proof(idx)?;
        if let Some(msg) = refs.get(idx) {
            verify_merkle_item_proof(&warm_vroot, black_box(msg), black_box(&proof))?;
        }
    }

    if !print_bench {
        return Ok(());
    }

    let t_sign = Instant::now();
    let mut last_batch = None;
    for _ in 0..MERKLE_BENCH_ITERS {
        let b =
            sign_merkle_batch_prepared(&mut rng, black_box(&prep), black_box(&refs), aad, &policy)?;
        last_batch = Some(b);
    }
    let batch_ms = t_sign.elapsed().as_secs_f64() * 1e3 / (MERKLE_BENCH_ITERS as f64);
    let batch = last_batch.ok_or(CtaiError::MalformedHeader)?;

    let t_ver_hdr = Instant::now();
    let mut verified_root = None;
    for _ in 0..MERKLE_BENCH_ITERS {
        let vr = verify_merkle_batch_header(
            black_box(&vk),
            black_box(batch.header_wire()),
            aad,
            &policy,
        )?;
        verified_root = Some(black_box(vr));
    }
    let hdr_ver_ms = t_ver_hdr.elapsed().as_secs_f64() * 1e3 / (MERKLE_BENCH_ITERS as f64);
    let vroot = verified_root.ok_or(CtaiError::AuthenticationFailed)?;

    let proofs: Vec<_> = (0..count)
        .map(|i| batch.extract_proof(i))
        .collect::<Result<Vec<_>, _>>()?;

    let t_ver_items = Instant::now();
    for (msg, proof) in refs.iter().zip(proofs.iter()) {
        verify_merkle_item_proof(&vroot, black_box(msg), black_box(proof))?;
    }
    let item_ver_us = t_ver_items.elapsed().as_secs_f64() * 1e6 / (count as f64);

    let eff_sign_ops_s = (count as f64) / (batch_ms * 1e-3);
    let eff_ver_ops_s = 1e6 / item_ver_us;
    println!(
        "0x07 MerkleBatchSigned `0x0102` (Dual-PQC ML-DSA-87 + SLH-DSA-256f, B={count}, 64 B leaves, N={MERKLE_BENCH_ITERS}): Batch Sign = {batch_ms:.2} ms ({:.0}k msgs/s) | Header Ver = {hdr_ver_ms:.2} ms | Item Proof Ver = {item_ver_us:.2} us ({:.0}k verifies/s)",
        eff_sign_ops_s / 1e3,
        eff_ver_ops_s / 1e3,
    );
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
