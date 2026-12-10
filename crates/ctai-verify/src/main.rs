//! Dedicated release verification & benchmark binary (`ctai-verify-harness`).
//!
//! Links and executes every cryptographic code path across all 8 suites (`0x0101`–`0x0301`),
//! `0x05 SessionChannel`, `0x07 MerkleBatchSigned`, `KT256`/`HopMAC256`, and cached FrodoKEM
//! Matrix A so Gate 3 (`ci/check_no_secret_div.py`) inspects the exact compiled machine code
//! for all crates, and supports `--bench` to emit measured latency benchmarks with
//! `mean / p50 / p95 / p99` percentiles and exact wire/cache sizes.

#![forbid(unsafe_code)]

use std::env;
use std::hint::black_box;
use std::mem::size_of;
use std::process::ExitCode;
use std::time::Instant;

use ctai_aead::{FLIGHTDECK_NONCE_BYTES, FlightDeckSession};
use ctai_combiners::{
    ComponentSeed, ExpandedDecapsulationKey, LocalSplitKemCustody, PreparedSigningKey, SigDomain,
    SplitKemCustody, buff_sign_prepared, buff_verify, combine_kem_v2, decapsulate,
    decapsulate_expanded, decapsulate_kem_v2_expanded, decapsulate_split_custody, encapsulate,
    encapsulate_kem_v2, keygen_from_seed, sig_keygen_from_seed, sign_message,
    sign_message_prepared, verify_message,
};
use ctai_envelope::{
    AtomicStreamOpener, BoundedMemorySink, CtqcKeyring, EnvelopeSuite, ExpectedContext,
    LifecyclePolicy, MIN_ARCHIVE_CHUNK_BYTES, RecipientMode, RequiredContextSchema,
    SeekableArchiveReader, SessionChannel, StreamOpener, StreamSealer, compute_replay_id,
    open_authenticated_object_expanded_with_receipt, open_envelope, open_envelope_expanded,
    open_multi_recipient, open_multi_recipient_expanded, open_padded_authenticated_object_expanded,
    padme_pad, padme_unpad, seal_authenticated_object_prepared, seal_envelope,
    seal_envelope_prepared, seal_multi_recipient, seal_padded_authenticated_object_prepared,
    seal_seekable_archive, sign_envelope, sign_envelope_prepared, sign_merkle_batch_prepared,
    verify_chunk_proof_public, verify_merkle_batch_header, verify_merkle_item_proof,
    verify_signed_envelope, verify_ste_receipt,
};
use ctai_primitives::cnsa_drbg::CnsaCtrDrbg;
use ctai_primitives::drbg::{CtaiDrbg, CtaiFastDrbg, CtaiRng, EntropySource};
use ctai_primitives::transcript::CtaiTranscript;
use ctai_primitives::turbo_hash::{hopmac256, kt256};
use ctai_primitives::{
    AlgId, Cnsa2Strict, CtaiError, CtaiInteropXWing, CtaiSovereignBalanced, CtaiSovereignMaxFrodo,
    CtaiSovereignMaxHqc, CtaiSovereignStreamAegis, CtaiSovereignTurboMrae,
    CtaiSovereignTurboSwMrae, DecapsulationSeed, MinimumPolicy, SigningSeed, SuiteId,
};

/// Byte size of the cached public 1344x1344 `u16` Matrix A buffer for `FrodoKEM-1344-SHAKE`
/// (`1344 * 1344 * 2 = 3,612,672 B`, ~3.45 MiB heap allocation).
const FRODO1344_MATRIX_A_CACHE_BYTES: usize = 1344 * 1344 * 2;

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

#[derive(Clone, Copy)]
struct LatencyStats {
    mean: f64,
    p50: f64,
    p95: f64,
    p99: f64,
}

fn percentile_sorted(sorted: &[f64], q: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let max_idx = sorted.len().saturating_sub(1);
    let idx = ((max_idx as f64) * q).ceil() as usize;
    sorted.get(idx.min(max_idx)).copied().unwrap_or(0.0)
}

fn summarize_samples(samples: &mut [f64]) -> LatencyStats {
    if samples.is_empty() {
        return LatencyStats {
            mean: 0.0,
            p50: 0.0,
            p95: 0.0,
            p99: 0.0,
        };
    }
    samples.sort_by(f64::total_cmp);
    let sum: f64 = samples.iter().copied().sum();
    let mean = sum / (samples.len() as f64);
    LatencyStats {
        mean,
        p50: percentile_sorted(samples, 0.50),
        p95: percentile_sorted(samples, 0.95),
        p99: percentile_sorted(samples, 0.99),
    }
}

fn measure_us<T, F>(iters: usize, mut f: F) -> Result<LatencyStats, CtaiError>
where
    F: FnMut() -> Result<T, CtaiError>,
{
    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t = Instant::now();
        let _ = black_box(f()?);
        let elapsed_us = t.elapsed().as_secs_f64() * 1e6;
        samples.push(elapsed_us);
    }
    Ok(summarize_samples(&mut samples))
}

fn fmt_us(s: LatencyStats) -> String {
    format!("{:.1} / {:.1} / {:.1} / {:.1}", s.mean, s.p50, s.p95, s.p99)
}

fn fmt_us_fine(s: LatencyStats) -> String {
    format!("{:.2} / {:.2} / {:.2} / {:.2}", s.mean, s.p50, s.p95, s.p99)
}

fn fmt_ms(s: LatencyStats) -> String {
    format!(
        "{:.3} / {:.3} / {:.3} / {:.3}",
        s.mean * 1e-3,
        s.p50 * 1e-3,
        s.p95 * 1e-3,
        s.p99 * 1e-3
    )
}

struct SuiteBenchRow {
    suite_id: u16,
    name: &'static str,
    has_frodo_cache: bool,
    ek_wire_bytes: usize,
    vk_wire_bytes: usize,
    expanded_dk_stack_bytes: usize,
    prepared_sk_stack_bytes: usize,
    unsigned_wire_bytes: usize,
    signed_wire_bytes: usize,
    kem_kg: LatencyStats,
    kem_enc: LatencyStats,
    kem_dec_raw: LatencyStats,
    kem_dec_exp: LatencyStats,
    sig_sign_raw: LatencyStats,
    sig_sign_prep: LatencyStats,
    sig_ver: LatencyStats,
    unsigned_seal: LatencyStats,
    unsigned_open_raw: LatencyStats,
    unsigned_open_exp: LatencyStats,
    unsigned_open_cached: Option<LatencyStats>,
    signed_seal_prep: LatencyStats,
    signed_open_exp: LatencyStats,
    signed_open_cached: Option<LatencyStats>,
    stream_seal: LatencyStats,
    stream_open: LatencyStats,
}

struct SessionBenchRow {
    suite_id: u16,
    name: &'static str,
    client_hello_bytes: usize,
    server_hello_bytes: usize,
    rekey_wire_bytes: usize,
    hs_initiate: LatencyStats,
    hs_accept_exp: LatencyStats,
    hs_accept_cached: LatencyStats,
    hs_finish: LatencyStats,
    rk_initiate: LatencyStats,
    rk_apply_exp: LatencyStats,
    rk_apply_cached: LatencyStats,
    rk_activate: LatencyStats,
    wire_64_bytes: usize,
    seal_64: LatencyStats,
    open_64: LatencyStats,
    wire_256_bytes: usize,
    seal_256: LatencyStats,
    open_256: LatencyStats,
    wire_1k_bytes: usize,
    seal_1k: LatencyStats,
    open_1k: LatencyStats,
}

fn suite_has_frodo<S: EnvelopeSuite>() -> bool {
    S::KEM_ALGS.contains(&AlgId::FrodoKem1344Shake)
}

fn exercise_suite<S: EnvelopeSuite>(
    policy: MinimumPolicy,
    seed: u8,
    bench_iters: usize,
    print_bench: bool,
) -> Result<Option<SuiteBenchRow>, CtaiError> {
    let mut rng = CtaiDrbg::new_from_entropy(DeterministicEntropy(seed))?;
    let mut fast_rng = CtaiFastDrbg::new_from_entropy(DeterministicEntropy(seed.wrapping_add(7)))?;
    let sk = DecapsulationSeed::<S>::from_seed([seed; 64], 1);
    let dk = ExpandedDecapsulationKey::from_seed(&sk)?;
    let ek = keygen_from_seed(&sk)?;
    let sig_sk = SigningSeed::<S>::from_seed([seed.wrapping_add(1); 64], 1);
    let sig_prep = PreparedSigningKey::from_seed(&sig_sk)?;
    let sig_vk = sig_keygen_from_seed(&sig_sk)?;

    let has_frodo = suite_has_frodo::<S>();
    let dk_cached = if has_frodo {
        Some(ExpandedDecapsulationKey::from_seed(&sk)?.with_cached_frodo_matrix_a())
    } else {
        None
    };

    let payload = [0x5Au8; 1024];
    let aad = b"ctai-verify-harness-aad";

    // Unconditional warmup & functional self-check across SingleRecip (unsigned + StE),
    // cached FrodoKEM Matrix A, Signed (0x03), StreamChunk (0x04), and MultiRecip (0x02)
    let env_unsigned = seal_envelope(&mut rng, &ek, None, &payload, aad, &policy)?;
    let pt_unsigned = open_envelope(&sk, None, &env_unsigned, aad, &policy)?;
    if pt_unsigned.as_slice() != payload.as_slice() {
        return Err(CtaiError::AuthenticationFailed);
    }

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
    if let Some(ref dk_c) = dk_cached {
        let pt_c = open_envelope_expanded(dk_c, None, &env_unsigned, aad, &policy)?;
        if pt_c.as_slice() != payload.as_slice() {
            return Err(CtaiError::AuthenticationFailed);
        }
        let pt_c_ste = open_envelope_expanded(dk_c, Some(&sig_vk), &env_prep, aad, &policy)?;
        if pt_c_ste.as_slice() != payload.as_slice() {
            return Err(CtaiError::AuthenticationFailed);
        }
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
        return Ok(None);
    }

    // Warm up KEM & envelope paths briefly before per-iteration timing
    let (sample_ct, _) = encapsulate(&ek, &mut fast_rng)?;
    let _ = decapsulate_expanded(&dk, &sample_ct)?;

    let kem_kg = measure_us(bench_iters, || keygen_from_seed(black_box(&sk)))?;
    let kem_enc = measure_us(bench_iters, || encapsulate(black_box(&ek), &mut fast_rng))?;
    let kem_dec_raw = measure_us(bench_iters, || {
        decapsulate(black_box(&sk), black_box(&ek), black_box(&sample_ct))
    })?;
    let kem_dec_exp = measure_us(bench_iters, || {
        decapsulate_expanded(black_box(&dk), black_box(&sample_ct))
    })?;

    // Composite Sign / Verify (bounded iterations for SLH-DSA-256s/256f)
    let sig_iters = match S::ID {
        SuiteId::CtaiSovereignMaxHqc => 5,
        SuiteId::CtaiSovereignMaxFrodo
        | SuiteId::CtaiSovereignTurboMrae
        | SuiteId::CtaiSovereignTurboSwMrae
        | SuiteId::CtaiSovereignStreamAegis => 10,
        _ => bench_iters,
    };
    let sample_sig = sign_message(
        &sig_sk,
        &sig_vk,
        SigDomain::RawDetached,
        b"bench",
        &payload,
        &mut fast_rng,
    )?;
    let sig_sign_raw = measure_us(sig_iters, || {
        sign_message(
            black_box(&sig_sk),
            black_box(&sig_vk),
            SigDomain::RawDetached,
            b"bench",
            black_box(&payload),
            &mut fast_rng,
        )
    })?;
    let sig_sign_prep = measure_us(sig_iters, || {
        sign_message_prepared(
            black_box(&sig_prep),
            SigDomain::RawDetached,
            b"bench",
            black_box(&payload),
            &mut fast_rng,
        )
    })?;
    let sig_ver = measure_us(bench_iters, || {
        verify_message(
            black_box(&sig_vk),
            SigDomain::RawDetached,
            b"bench",
            black_box(&payload),
            black_box(&sample_sig),
        )
    })?;

    // Unsigned 0x01 SingleRecip (1 KiB payload)
    let unsigned_wire_bytes = env_unsigned.len();
    let unsigned_seal = measure_us(bench_iters, || {
        seal_envelope(
            &mut fast_rng,
            black_box(&ek),
            None,
            black_box(&payload),
            aad,
            &policy,
        )
    })?;
    let unsigned_open_raw = measure_us(bench_iters, || {
        open_envelope(black_box(&sk), None, black_box(&env_unsigned), aad, &policy)
    })?;
    let unsigned_open_exp = measure_us(bench_iters, || {
        open_envelope_expanded(black_box(&dk), None, black_box(&env_unsigned), aad, &policy)
    })?;
    let unsigned_open_cached = match dk_cached.as_ref() {
        Some(dk_c) => Some(measure_us(bench_iters, || {
            open_envelope_expanded(
                black_box(dk_c),
                None,
                black_box(&env_unsigned),
                aad,
                &policy,
            )
        })?),
        None => None,
    };

    // Signed 0x01 SingleRecip StE (1 KiB payload, PreparedSigningKey / VerifyingKey)
    let signed_wire_bytes = env_prep.len();
    let signed_seal_prep = measure_us(sig_iters, || {
        seal_envelope_prepared(
            &mut fast_rng,
            black_box(&ek),
            Some(black_box(&sig_prep)),
            black_box(&payload),
            aad,
            &policy,
        )
    })?;
    let signed_open_exp = measure_us(bench_iters, || {
        open_envelope_expanded(
            black_box(&dk),
            Some(black_box(&sig_vk)),
            black_box(&env_prep),
            aad,
            &policy,
        )
    })?;
    let signed_open_cached = match dk_cached.as_ref() {
        Some(dk_c) => Some(measure_us(bench_iters, || {
            open_envelope_expanded(
                black_box(dk_c),
                Some(black_box(&sig_vk)),
                black_box(&env_prep),
                aad,
                &policy,
            )
        })?),
        None => None,
    };

    // Steady-State 0x04 StreamChunk (1 KiB chunks)
    let stream_chunks = 500usize;
    let mut b_sealer = StreamSealer::new(&mut fast_rng, &ek, aad, &policy)?;
    let mut b_opener = StreamOpener::new_expanded(&dk, aad.to_vec(), policy)?;
    let warm0 = b_sealer.seal_chunk(&mut fast_rng, &payload, false)?;
    let _ = b_opener.open_chunk(&warm0)?;
    let mut wire_chunks = Vec::with_capacity(stream_chunks);
    let mut stream_seal_samples = Vec::with_capacity(stream_chunks);
    for i in 0..stream_chunks {
        let t = Instant::now();
        let ch = b_sealer.seal_chunk(&mut fast_rng, black_box(&payload), i + 1 == stream_chunks)?;
        let elapsed_us = t.elapsed().as_secs_f64() * 1e6;
        stream_seal_samples.push(elapsed_us);
        wire_chunks.push(ch);
    }
    let stream_seal = summarize_samples(&mut stream_seal_samples);

    let mut stream_open_samples = Vec::with_capacity(stream_chunks);
    for ch in &wire_chunks {
        let t = Instant::now();
        let pt_chunk = b_opener.open_chunk(black_box(ch))?;
        black_box(pt_chunk.as_slice());
        let elapsed_us = t.elapsed().as_secs_f64() * 1e6;
        stream_open_samples.push(elapsed_us);
    }
    b_opener.finish()?;
    let stream_open = summarize_samples(&mut stream_open_samples);

    Ok(Some(SuiteBenchRow {
        suite_id: S::ID as u16,
        name: S::NAME,
        has_frodo_cache: has_frodo,
        ek_wire_bytes: ek.as_wire_bytes().len(),
        vk_wire_bytes: sig_vk.as_wire_bytes().len(),
        expanded_dk_stack_bytes: size_of::<ExpandedDecapsulationKey<S>>(),
        prepared_sk_stack_bytes: size_of::<PreparedSigningKey<S>>(),
        unsigned_wire_bytes,
        signed_wire_bytes,
        kem_kg,
        kem_enc,
        kem_dec_raw,
        kem_dec_exp,
        sig_sign_raw,
        sig_sign_prep,
        sig_ver,
        unsigned_seal,
        unsigned_open_raw,
        unsigned_open_exp,
        unsigned_open_cached,
        signed_seal_prep,
        signed_open_exp,
        signed_open_cached,
        stream_seal,
        stream_open,
    }))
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

fn exercise_v03_session<S: EnvelopeSuite>(
    policy: MinimumPolicy,
    seed_tag: u8,
    bench_iters: usize,
    print_bench: bool,
) -> Result<Option<SessionBenchRow>, CtaiError> {
    let mut rng = CtaiFastDrbg::new_from_entropy(DeterministicEntropy(seed_tag))?;
    let sk = DecapsulationSeed::<S>::from_seed([seed_tag; 64], 1);
    let dk = ExpandedDecapsulationKey::from_seed(&sk)?;
    let dk_cached = ExpandedDecapsulationKey::from_seed(&sk)?.with_cached_frodo_matrix_a();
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
    let rekey_wire_bytes = rekey_wire.len();
    server.apply_pq_rekey_expanded(&dk, &rekey_wire, &policy)?;
    client.activate_pq_rekey(pending)?;
    let wlen2 = client.seal_frame_into(&payload_256, &mut wire)?;
    let wslice2 = wire.get(..wlen2).ok_or(CtaiError::MalformedHeader)?;
    let plen2 = server.open_frame_into(wslice2, &mut pt_out)?;
    if pt_out.get(..plen2) != Some(payload_256.as_slice()) {
        return Err(CtaiError::AuthenticationFailed);
    }

    if !print_bench {
        return Ok(None);
    }

    let client_hello_bytes = client_hello.len();
    let server_hello_bytes = server_finish.len();

    // Measure 1-RTT Handshake steps (initiate, accept_expanded, accept_expanded cached Matrix A, finish)
    let mut hs_init_samples = Vec::with_capacity(bench_iters);
    let mut hs_acc_samples = Vec::with_capacity(bench_iters);
    let mut hs_acc_c_samples = Vec::with_capacity(bench_iters);
    let mut hs_fin_samples = Vec::with_capacity(bench_iters);
    for _ in 0..bench_iters {
        let t_i = Instant::now();
        let (pending_i, ch_wire) =
            SessionChannel::<S>::initiate(&mut rng, black_box(ek), aad, &policy)?;
        hs_init_samples.push(t_i.elapsed().as_secs_f64() * 1e6);

        let t_a = Instant::now();
        let (srv_a, sf_wire) = SessionChannel::<S>::accept_expanded(
            &mut rng,
            black_box(&dk),
            black_box(&ch_wire),
            aad,
            &policy,
        )?;
        hs_acc_samples.push(t_a.elapsed().as_secs_f64() * 1e6);
        black_box(srv_a.session_id());

        let t_ac = Instant::now();
        let (srv_c, _sf_c) = SessionChannel::<S>::accept_expanded(
            &mut rng,
            black_box(&dk_cached),
            black_box(&ch_wire),
            aad,
            &policy,
        )?;
        hs_acc_c_samples.push(t_ac.elapsed().as_secs_f64() * 1e6);
        black_box(srv_c.session_id());

        let t_f = Instant::now();
        let cli_f = pending_i.finish(black_box(&sf_wire))?;
        hs_fin_samples.push(t_f.elapsed().as_secs_f64() * 1e6);
        black_box(cli_f.session_id());
    }
    let hs_initiate = summarize_samples(&mut hs_init_samples);
    let hs_accept_exp = summarize_samples(&mut hs_acc_samples);
    let hs_accept_cached = summarize_samples(&mut hs_acc_c_samples);
    let hs_finish = summarize_samples(&mut hs_fin_samples);

    // Measure Async PQ PCS Rekey steps (initiate_pq_rekey, apply_pq_rekey_expanded, cached Matrix A, activate)
    let mut rk_init_samples = Vec::with_capacity(bench_iters);
    let mut rk_apply_samples = Vec::with_capacity(bench_iters);
    let mut rk_act_samples = Vec::with_capacity(bench_iters);
    for _ in 0..bench_iters {
        let t_ri = Instant::now();
        let (pend_rk, rk_wire) = client.initiate_pq_rekey(&mut rng, black_box(ek), &policy)?;
        rk_init_samples.push(t_ri.elapsed().as_secs_f64() * 1e6);

        let t_ra = Instant::now();
        server.apply_pq_rekey_expanded(black_box(&dk), black_box(&rk_wire), &policy)?;
        rk_apply_samples.push(t_ra.elapsed().as_secs_f64() * 1e6);

        let t_rc = Instant::now();
        client.activate_pq_rekey(pend_rk)?;
        rk_act_samples.push(t_rc.elapsed().as_secs_f64() * 1e6);
    }

    // Separate cached Matrix A session pair for apply_pq_rekey_expanded (cached A)
    let (pend_c0, ch_c0) = SessionChannel::<S>::initiate(&mut rng, ek, aad, &policy)?;
    let (mut server_c, sf_c0) =
        SessionChannel::<S>::accept_expanded(&mut rng, &dk_cached, &ch_c0, aad, &policy)?;
    let mut client_c = pend_c0.finish(&sf_c0)?;
    let mut rk_apply_c_samples = Vec::with_capacity(bench_iters);
    for _ in 0..bench_iters {
        let (pend_rk, rk_wire) = client_c.initiate_pq_rekey(&mut rng, black_box(ek), &policy)?;
        let t_rac = Instant::now();
        server_c.apply_pq_rekey_expanded(black_box(&dk_cached), black_box(&rk_wire), &policy)?;
        rk_apply_c_samples.push(t_rac.elapsed().as_secs_f64() * 1e6);
        client_c.activate_pq_rekey(pend_rk)?;
    }

    let rk_initiate = summarize_samples(&mut rk_init_samples);
    let rk_apply_exp = summarize_samples(&mut rk_apply_samples);
    let rk_apply_cached = summarize_samples(&mut rk_apply_c_samples);
    let rk_activate = summarize_samples(&mut rk_act_samples);

    // Warm up session hot path before timing established frames
    for _ in 0..64 {
        let wl = client.seal_frame_into(black_box(&payload_1k), &mut wire)?;
        let ws = wire.get(..wl).ok_or(CtaiError::MalformedHeader)?;
        let pl = server.open_frame_into(black_box(ws), &mut pt_out)?;
        black_box(pt_out.get(..pl));
    }

    let n_frames = 5_000usize;

    let wire_1k_bytes = SessionChannel::<S>::frame_wire_len(payload_1k.len())?;
    let mut frames_1k: Vec<[u8; 1200]> = vec![[0u8; 1200]; n_frames];
    let mut lens_1k = vec![0usize; n_frames];
    let mut s1k_samples = Vec::with_capacity(n_frames);
    for (buf, lslot) in frames_1k.iter_mut().zip(lens_1k.iter_mut()) {
        let t = Instant::now();
        *lslot = client.seal_frame_into(black_box(&payload_1k), buf)?;
        s1k_samples.push(t.elapsed().as_secs_f64() * 1e6);
    }
    let seal_1k = summarize_samples(&mut s1k_samples);

    let mut o1k_samples = Vec::with_capacity(n_frames);
    for (buf, &len) in frames_1k.iter().zip(lens_1k.iter()) {
        let slice = buf.get(..len).ok_or(CtaiError::MalformedHeader)?;
        let t = Instant::now();
        let n = server.open_frame_into(black_box(slice), &mut pt_out)?;
        black_box(pt_out.get(..n));
        o1k_samples.push(t.elapsed().as_secs_f64() * 1e6);
    }
    let open_1k = summarize_samples(&mut o1k_samples);

    let wire_256_bytes = SessionChannel::<S>::frame_wire_len(payload_256.len())?;
    let mut frames_256: Vec<[u8; 400]> = vec![[0u8; 400]; n_frames];
    let mut lens_256 = vec![0usize; n_frames];
    let mut s256_samples = Vec::with_capacity(n_frames);
    for (buf, lslot) in frames_256.iter_mut().zip(lens_256.iter_mut()) {
        let t = Instant::now();
        *lslot = client.seal_frame_into(black_box(&payload_256), buf)?;
        s256_samples.push(t.elapsed().as_secs_f64() * 1e6);
    }
    let seal_256 = summarize_samples(&mut s256_samples);

    let mut o256_samples = Vec::with_capacity(n_frames);
    for (buf, &len) in frames_256.iter().zip(lens_256.iter()) {
        let slice = buf.get(..len).ok_or(CtaiError::MalformedHeader)?;
        let t = Instant::now();
        let n = server.open_frame_into(black_box(slice), &mut pt_out)?;
        black_box(pt_out.get(..n));
        o256_samples.push(t.elapsed().as_secs_f64() * 1e6);
    }
    let open_256 = summarize_samples(&mut o256_samples);

    let wire_64_bytes = SessionChannel::<S>::frame_wire_len(payload_64.len())?;
    let mut frames_64: Vec<[u8; 200]> = vec![[0u8; 200]; n_frames];
    let mut lens_64 = vec![0usize; n_frames];
    let mut s64_samples = Vec::with_capacity(n_frames);
    for (buf, lslot) in frames_64.iter_mut().zip(lens_64.iter_mut()) {
        let t = Instant::now();
        *lslot = client.seal_frame_into(black_box(&payload_64), buf)?;
        s64_samples.push(t.elapsed().as_secs_f64() * 1e6);
    }
    let seal_64 = summarize_samples(&mut s64_samples);

    let mut o64_samples = Vec::with_capacity(n_frames);
    for (buf, &len) in frames_64.iter().zip(lens_64.iter()) {
        let slice = buf.get(..len).ok_or(CtaiError::MalformedHeader)?;
        let t = Instant::now();
        let n = server.open_frame_into(black_box(slice), &mut pt_out)?;
        black_box(pt_out.get(..n));
        o64_samples.push(t.elapsed().as_secs_f64() * 1e6);
    }
    let open_64 = summarize_samples(&mut o64_samples);

    Ok(Some(SessionBenchRow {
        suite_id: S::ID as u16,
        name: S::NAME,
        client_hello_bytes,
        server_hello_bytes,
        rekey_wire_bytes,
        hs_initiate,
        hs_accept_exp,
        hs_accept_cached,
        hs_finish,
        rk_initiate,
        rk_apply_exp,
        rk_apply_cached,
        rk_activate,
        wire_64_bytes,
        seal_64,
        open_64,
        wire_256_bytes,
        seal_256,
        open_256,
        wire_1k_bytes,
        seal_1k,
        open_1k,
    }))
}

fn exercise_v03_merkle(
    policy: MinimumPolicy,
    slh_workers: usize,
    print_bench: bool,
) -> Result<(), CtaiError> {
    const MERKLE_SIGN_ITERS: usize = 10;
    const MERKLE_HDR_VER_ITERS: usize = 20;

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

    // 1. Batch formation + Dual-PQC root signing
    let mut sign_samples_us = Vec::with_capacity(MERKLE_SIGN_ITERS);
    let mut last_batch = None;
    for _ in 0..MERKLE_SIGN_ITERS {
        let t = Instant::now();
        let b =
            sign_merkle_batch_prepared(&mut rng, black_box(&prep), black_box(&refs), aad, &policy)?;
        sign_samples_us.push(t.elapsed().as_secs_f64() * 1e6);
        last_batch = Some(b);
    }
    let batch_sign_stats = summarize_samples(&mut sign_samples_us);
    let batch = last_batch.ok_or(CtaiError::MalformedHeader)?;
    let header_wire_bytes = batch.header_wire().len();

    // 2. Batch header verification (Dual-PQC ML-DSA-87 + SLH-DSA-256f)
    let mut hdr_ver_samples_us = Vec::with_capacity(MERKLE_HDR_VER_ITERS);
    let mut verified_root = None;
    for _ in 0..MERKLE_HDR_VER_ITERS {
        let t = Instant::now();
        let vr = verify_merkle_batch_header(
            black_box(&vk),
            black_box(batch.header_wire()),
            aad,
            &policy,
        )?;
        hdr_ver_samples_us.push(t.elapsed().as_secs_f64() * 1e6);
        verified_root = Some(black_box(vr));
    }
    let hdr_ver_stats = summarize_samples(&mut hdr_ver_samples_us);
    let vroot = verified_root.ok_or(CtaiError::AuthenticationFailed)?;

    // 3. Proof extraction across all 4096 leaves (total + per-item)
    let mut proofs = Vec::with_capacity(count);
    let mut extract_samples_us = Vec::with_capacity(count);
    let t_ext_total = Instant::now();
    for i in 0..count {
        let t = Instant::now();
        let p = batch.extract_proof(i)?;
        extract_samples_us.push(t.elapsed().as_secs_f64() * 1e6);
        proofs.push(p);
    }
    let extract_total_ms = t_ext_total.elapsed().as_secs_f64() * 1e3;
    let extract_stats = summarize_samples(&mut extract_samples_us);
    let single_proof_wire_bytes = match proofs.first() {
        Some(p) => p.to_bytes()?.len(),
        None => return Err(CtaiError::MalformedHeader),
    };

    // 4. Per-item proof verification across all 4096 leaves (total + per-item)
    let mut item_ver_samples_us = Vec::with_capacity(count);
    let t_ver_total = Instant::now();
    for (msg, proof) in refs.iter().zip(proofs.iter()) {
        let t = Instant::now();
        verify_merkle_item_proof(&vroot, black_box(msg), black_box(proof))?;
        item_ver_samples_us.push(t.elapsed().as_secs_f64() * 1e6);
    }
    let item_ver_total_ms = t_ver_total.elapsed().as_secs_f64() * 1e3;
    let item_ver_stats = summarize_samples(&mut item_ver_samples_us);

    let eff_sign_k_ops_s = ((count as f64) / (batch_sign_stats.mean * 1e-6)) / 1e3;
    let eff_ver_k_ops_s = (1e6 / item_ver_stats.mean) / 1e3;

    println!();
    println!(
        "### 5. `0x07 MerkleBatchSigned` Full Cost Breakdown (`0x0102` Dual-PQC ML-DSA-87 + SLH-DSA-256f)"
    );
    println!();
    println!(
        "- Batch parameters: `B = {count}` leaves, leaf size = `64 B`, SLH-DSA-256f workers = `{slh_workers}` (capped at `1..=8` on multi-core hosts)"
    );
    println!(
        "- Wire sizes: `header_wire_bytes = {header_wire_bytes} B`, `single_proof_wire_bytes = {single_proof_wire_bytes} B`"
    );
    println!();
    println!("| Stage | Iterations | Mean | p50 | p95 | p99 | Notes |");
    println!("|---|---:|---:|---:|---:|---:|---|");
    println!(
        "| Batch formation + Dual-PQC root signing | {MERKLE_SIGN_ITERS} | {:.2} ms | {:.2} ms | {:.2} ms | {:.2} ms | {:.1}k amortized msgs/s ({slh_workers} workers) |",
        batch_sign_stats.mean * 1e-3,
        batch_sign_stats.p50 * 1e-3,
        batch_sign_stats.p95 * 1e-3,
        batch_sign_stats.p99 * 1e-3,
        eff_sign_k_ops_s,
    );
    println!(
        "| Batch header verify (1x per batch) | {MERKLE_HDR_VER_ITERS} | {:.3} ms | {:.3} ms | {:.3} ms | {:.3} ms | Verifies ML-DSA-87 + SLH-DSA-256f root sig |",
        hdr_ver_stats.mean * 1e-3,
        hdr_ver_stats.p50 * 1e-3,
        hdr_ver_stats.p95 * 1e-3,
        hdr_ver_stats.p99 * 1e-3,
    );
    println!(
        "| Proof extraction (per item, B={count}) | {count} | {:.2} us | {:.2} us | {:.2} us | {:.2} us | Total for {count} proofs: {extract_total_ms:.3} ms |",
        extract_stats.mean, extract_stats.p50, extract_stats.p95, extract_stats.p99,
    );
    println!(
        "| Per-item proof verify (B={count}) | {count} | {:.2} us | {:.2} us | {:.2} us | {:.2} us | Total: {item_ver_total_ms:.2} ms ({eff_ver_k_ops_s:.1}k verifies/s) |",
        item_ver_stats.mean, item_ver_stats.p50, item_ver_stats.p95, item_ver_stats.p99,
    );
    Ok(())
}

fn print_suite_tables(rows: &[SuiteBenchRow]) {
    println!();
    println!("### 1. Key, Wire (`1 KiB` payload) & In-Memory Cache Sizes");
    println!();
    println!(
        "| SuiteId | Profile | `ek_wire_bytes` | `vk_wire_bytes` | `unsigned_01_wire_bytes` | `signed_01_wire_bytes` | `size_of::<ExpandedDecapsulationKey<S>>()` | `size_of::<PreparedSigningKey<S>>()` | `Frodo1344MatrixACache` |"
    );
    println!("|---|---|---:|---:|---:|---:|---:|---:|---|");
    for r in rows {
        let cache_note = if r.has_frodo_cache {
            format!("{FRODO1344_MATRIX_A_CACHE_BYTES} B (~3.45 MiB heap)")
        } else {
            String::from("N/A")
        };
        println!(
            "| `0x{:04X}` | `{}` | {} B | {} B | {} B | {} B | {} B (stack) | {} B (stack) | {} |",
            r.suite_id,
            r.name,
            r.ek_wire_bytes,
            r.vk_wire_bytes,
            r.unsigned_wire_bytes,
            r.signed_wire_bytes,
            r.expanded_dk_stack_bytes,
            r.prepared_sk_stack_bytes,
            cache_note,
        );
    }

    println!();
    println!("### 2. Core Primitives & `0x04 StreamChunk` (`1 KiB` payload) — Mean Latency");
    println!();
    println!(
        "| SuiteId | Profile | KEM KG (us) | KEM Enc (us) | KEM Dec raw / exp (us) | Sig Sign raw / prep (ms) | Sig Ver (ms) | Stream 1 KiB Seal / Open mean (us) |"
    );
    println!("|---|---|---:|---:|---:|---:|---:|---:|");
    for r in rows {
        println!(
            "| `0x{:04X}` | `{}` | {:.1} | {:.1} | {:.1} / {:.1} | {:.2} / {:.2} | {:.3} | {:.2} / {:.2} ({:.0}k/s) |",
            r.suite_id,
            r.name,
            r.kem_kg.mean,
            r.kem_enc.mean,
            r.kem_dec_raw.mean,
            r.kem_dec_exp.mean,
            r.sig_sign_raw.mean * 1e-3,
            r.sig_sign_prep.mean * 1e-3,
            r.sig_ver.mean * 1e-3,
            r.stream_seal.mean,
            r.stream_open.mean,
            1e3 / r.stream_seal.mean,
        );
    }

    println!();
    println!(
        "### 3a. `0x01 SingleRecip` Unsigned (`None` signing key, `1 KiB` payload) — `mean / p50 / p95 / p99` (us)"
    );
    println!();
    println!(
        "| SuiteId | Profile | Wire (B) | Seal `mean/p50/p95/p99` (us) | Open Raw `mean/p50/p95/p99` (us) | Open Expanded `mean/p50/p95/p99` (us) | Open Cached Matrix A `mean/p50/p95/p99` (us) |"
    );
    println!("|---|---|---:|---|---|---|---|");
    for r in rows {
        let cached_col = match r.unsigned_open_cached {
            Some(s) => fmt_us(s),
            None => String::from("N/A"),
        };
        println!(
            "| `0x{:04X}` | `{}` | {} | {} | {} | {} | {} |",
            r.suite_id,
            r.name,
            r.unsigned_wire_bytes,
            fmt_us(r.unsigned_seal),
            fmt_us(r.unsigned_open_raw),
            fmt_us(r.unsigned_open_exp),
            cached_col,
        );
    }

    println!();
    println!(
        "### 3b. `0x01 SingleRecip` Signed (`StE`, `PreparedSigningKey` / `VerifyingKey`, `1 KiB` payload) — `mean / p50 / p95 / p99`"
    );
    println!();
    println!(
        "| SuiteId | Profile | Wire (B) | Seal Prep `mean/p50/p95/p99` (ms) | Open Expanded `mean/p50/p95/p99` (us) | Open Cached Matrix A `mean/p50/p95/p99` (us) |"
    );
    println!("|---|---|---:|---|---|---|");
    for r in rows {
        let cached_col = match r.signed_open_cached {
            Some(s) => fmt_us(s),
            None => String::from("N/A"),
        };
        println!(
            "| `0x{:04X}` | `{}` | {} | {} | {} | {} |",
            r.suite_id,
            r.name,
            r.signed_wire_bytes,
            fmt_ms(r.signed_seal_prep),
            fmt_us(r.signed_open_exp),
            cached_col,
        );
    }
}

fn print_session_tables(rows: &[SessionBenchRow]) {
    println!();
    println!(
        "### 4a. `0x05 SessionChannel` Handshake & Async PQ PCS Rekey (`mean / p50 / p95 / p99`, us)"
    );
    println!();
    println!(
        "| SuiteId | Profile | `client_hello_bytes` | `server_hello_bytes` | `rekey_wire_bytes` | `initiate` (us) | `accept_expanded` (us) | `accept_expanded` Cached-A (us) | `finish_initiator` (us) |"
    );
    println!("|---|---|---:|---:|---:|---|---|---|---|");
    for r in rows {
        println!(
            "| `0x{:04X}` | `{}` | {} B | {} B | {} B | {} | {} | {} | {} |",
            r.suite_id,
            r.name,
            r.client_hello_bytes,
            r.server_hello_bytes,
            r.rekey_wire_bytes,
            fmt_us(r.hs_initiate),
            fmt_us(r.hs_accept_exp),
            fmt_us(r.hs_accept_cached),
            fmt_us_fine(r.hs_finish),
        );
    }

    println!();
    println!(
        "| SuiteId | Profile | `rekey_wire_bytes` | `initiate_pq_rekey` (us) | `apply_pq_rekey_expanded` (us) | `apply_pq_rekey_expanded` Cached-A (us) | `activate_pq_rekey` (us) |"
    );
    println!("|---|---|---:|---|---|---|---|");
    for r in rows {
        println!(
            "| `0x{:04X}` | `{}` | {} B | {} | {} | {} | {} |",
            r.suite_id,
            r.name,
            r.rekey_wire_bytes,
            fmt_us(r.rk_initiate),
            fmt_us(r.rk_apply_exp),
            fmt_us(r.rk_apply_cached),
            fmt_us_fine(r.rk_activate),
        );
    }

    println!();
    println!(
        "### 4b. `0x05 SessionChannel` Established Frame Latency (Single Thread, N=5,000 per size) — `mean / p50 / p95 / p99` (us)"
    );
    println!();
    println!(
        "| SuiteId | Profile | Payload | `frame_wire_bytes` | Seal `mean/p50/p95/p99` (us) | Open `mean/p50/p95/p99` (us) | Throughput (Seal / Open) |"
    );
    println!("|---|---|---:|---:|---|---|---|");
    for r in rows {
        println!(
            "| `0x{:04X}` | `{}` | 64 B | {} B | {} | {} | {:.0}k / {:.0}k msgs/s |",
            r.suite_id,
            r.name,
            r.wire_64_bytes,
            fmt_us_fine(r.seal_64),
            fmt_us_fine(r.open_64),
            1e3 / r.seal_64.mean,
            1e3 / r.open_64.mean,
        );
        println!(
            "| `0x{:04X}` | `{}` | 256 B | {} B | {} | {} | {:.0}k / {:.0}k msgs/s |",
            r.suite_id,
            r.name,
            r.wire_256_bytes,
            fmt_us_fine(r.seal_256),
            fmt_us_fine(r.open_256),
            1e3 / r.seal_256.mean,
            1e3 / r.open_256.mean,
        );
        println!(
            "| `0x{:04X}` | `{}` | 1 KiB | {} B | {} | {} | {:.0}k / {:.0}k msgs/s ({:.0} MB/s) |",
            r.suite_id,
            r.name,
            r.wire_1k_bytes,
            fmt_us_fine(r.seal_1k),
            fmt_us_fine(r.open_1k),
            1e3 / r.seal_1k.mean,
            1e3 / r.open_1k.mean,
            1024.0 / r.seal_1k.mean,
        );
    }
}

/// Concretely exercises M2 (`split_custody`, `CtqcKeyring`, `compute_replay_id`,
/// `ExpectedContext`, authenticated objects + `SteNonRepudiationReceipt`, `AtomicStreamOpener` /
/// `BoundedMemorySink`) and M5 (`FlightDeckSession`, Sandwich `BUFF`, `CTAI-KEM-COMB-v2`,
/// `PADMÉ` length hiding, and `0x08 SeekableArchive`) so thin-LTO retains every M2 & M5 crypto
/// symbol in `ctai-verify-harness` for Gate 3 disassembly scanning.
#[inline(never)]
fn exercise_m2_m5_gate3_coverage() -> Result<(), CtaiError> {
    let mut rng = CtaiDrbg::new_from_entropy(DeterministicEntropy(0x71))?;
    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let prod_v1 = MinimumPolicy::production_v1_any(1);
    let interop = MinimumPolicy::interop_xwing(1, &exp);

    let xw_sk = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0xA1u8; 64], 1);
    let xw_dk = ExpandedDecapsulationKey::from_seed(&xw_sk)?;
    let xw_sig_sk = SigningSeed::<CtaiInteropXWing>::from_seed([0xA2u8; 64], 1);
    let xw_sig_prep = PreparedSigningKey::from_seed(&xw_sig_sk)?;
    let xw_vk = sig_keygen_from_seed(&xw_sig_sk)?;

    // --- M2: Split-Custody KEM ---
    let split_seeds = [
        ComponentSeed::new(AlgId::X25519, [0xB1u8; 64]),
        ComponentSeed::new(AlgId::MlKem768, [0xB2u8; 64]),
    ];
    let split_custody =
        LocalSplitKemCustody::<CtaiInteropXWing>::from_independent_seeds(1, &split_seeds)?;
    let (split_ct, split_ss_enc) = encapsulate(split_custody.encapsulation_key(), &mut rng)?;
    let split_ss_dec = decapsulate_split_custody(&split_custody, &split_ct)?;
    if split_ss_dec.as_bytes() != split_ss_enc.as_bytes() {
        return Err(CtaiError::AuthenticationFailed);
    }
    black_box(split_ss_dec.as_bytes());

    // --- M2: ExpectedContext + Authenticated Object + StE Receipt + Replay ID ---
    let schema = RequiredContextSchema::standard_object_v1();
    let expected_ctx = ExpectedContext::builder(&schema)
        .set("tenant", "gate3-tenant")
        .set("application", "ctai-verify-harness")
        .set("purpose", "gate3-m2-m5-coverage")
        .set("record_type", "coverage-object")
        .set("object_id", "obj-gate3-0001")
        .set("policy_version", "v1")
        .build()?;
    let payload = [0x4Du8; 256];
    let auth_obj = seal_authenticated_object_prepared(
        &mut rng,
        xw_dk.encapsulation_key(),
        &xw_sig_prep,
        &payload,
        &expected_ctx,
        &prod_v1,
    )?;
    let replay_id = compute_replay_id(&auth_obj, &expected_ctx)?;
    black_box(replay_id);

    let (opened_obj, receipt) = open_authenticated_object_expanded_with_receipt(
        &xw_dk,
        &xw_vk,
        &auth_obj,
        &expected_ctx,
        &prod_v1,
    )?;
    if opened_obj.as_slice() != payload.as_slice() {
        return Err(CtaiError::AuthenticationFailed);
    }
    verify_ste_receipt(
        &receipt,
        &xw_vk,
        xw_dk.encapsulation_key(),
        &opened_obj,
        &expected_ctx,
        &prod_v1,
    )?;

    // --- M2: CtqcKeyring (four-floor lifecycle routing + primary seal/sign/verify) ---
    let lifecycle_pol = LifecyclePolicy::new(1, 1, 1, 1, None, prod_v1)?;
    let mut keyring = CtqcKeyring::<CtaiInteropXWing>::new(lifecycle_pol)?;
    keyring.add_legacy_key(Some(&xw_sk), Some(&xw_sig_sk))?;
    keyring.promote_primary(1)?;
    let kr_env = keyring.seal_authenticated_to(
        &mut rng,
        xw_dk.encapsulation_key(),
        &payload,
        &expected_ctx,
    )?;
    let kr_pt = keyring.open_authenticated_routed(&xw_vk, &kr_env, &expected_ctx)?;
    if kr_pt.as_slice() != payload.as_slice() {
        return Err(CtaiError::AuthenticationFailed);
    }
    let kr_signed = keyring.sign_primary(&mut rng, &payload, &expected_ctx, false)?;
    let kr_ver = keyring.verify_with_floor(&xw_vk, &kr_signed, None, &expected_ctx)?;
    if kr_ver.as_slice() != payload.as_slice() {
        return Err(CtaiError::AuthenticationFailed);
    }

    // --- M2: AtomicStreamOpener + BoundedMemorySink ---
    let ctx_aad = expected_ctx.to_canonical_aad()?;
    let mut atomic_sealer =
        StreamSealer::new(&mut rng, xw_dk.encapsulation_key(), &ctx_aad, &prod_v1)?;
    let ac0 = atomic_sealer.seal_chunk(&mut rng, b"gate3-atomic-0-", false)?;
    let ac1 = atomic_sealer.seal_chunk(&mut rng, b"gate3-atomic-1", true)?;
    let sink = BoundedMemorySink::new(1024);
    let mut atomic_opener = AtomicStreamOpener::new_expanded(&xw_dk, &expected_ctx, prod_v1, sink)?;
    atomic_opener.push_chunk(&ac0)?;
    atomic_opener.push_chunk(&ac1)?;
    let (committed_pt, stream_audit) = atomic_opener.finish_and_commit()?;
    if committed_pt.as_slice() != b"gate3-atomic-0-gate3-atomic-1" {
        return Err(CtaiError::AuthenticationFailed);
    }
    black_box(stream_audit.total_bytes());

    // --- M5: FlightDeckSession (CTAI-FLIGHTDECK-BO-v1) ---
    let fd_key = [0x55u8; 32];
    let fd_nonce = [0x22u8; FLIGHTDECK_NONCE_BYTES];
    let fd_session = FlightDeckSession::new(&fd_key);
    let (fd_ct, fd_tag) = fd_session.seal_detached(&fd_nonce, b"gate3-flightdeck-aad", &payload)?;
    let fd_pt = fd_session.open_detached(&fd_nonce, b"gate3-flightdeck-aad", &fd_ct, &fd_tag)?;
    if fd_pt.as_slice() != payload.as_slice() {
        return Err(CtaiError::AuthenticationFailed);
    }
    let mut fd_buf = payload;
    let fd_ip_tag =
        fd_session.seal_in_place_detached(&fd_nonce, b"gate3-flightdeck-ip", &mut fd_buf)?;
    fd_session.open_in_place_detached(
        &fd_nonce,
        b"gate3-flightdeck-ip",
        &mut fd_buf,
        &fd_ip_tag,
    )?;
    if fd_buf != payload {
        return Err(CtaiError::AuthenticationFailed);
    }

    // --- M5: Sandwich BUFF Signatures ---
    let buff_sig = buff_sign_prepared(
        &xw_sig_prep,
        SigDomain::RawDetached,
        b"gate3-buff",
        &payload,
        &mut rng,
    )?;
    buff_verify(
        &xw_vk,
        SigDomain::RawDetached,
        b"gate3-buff",
        &payload,
        &buff_sig,
    )?;

    // --- M5: Rate-Aligned CTAI-KEM-COMB-v2 ---
    let (kem_v2_ct, kem_v2_enc) = encapsulate_kem_v2(xw_dk.encapsulation_key(), &mut rng)?;
    let kem_v2_dec = decapsulate_kem_v2_expanded(&xw_dk, &kem_v2_ct)?;
    if kem_v2_dec.as_bytes() != kem_v2_enc.as_bytes() {
        return Err(CtaiError::AuthenticationFailed);
    }
    let direct_v2 = combine_kem_v2(
        SuiteId::CtaiInteropXWing,
        1,
        &[
            (AlgId::X25519, &[0x11u8; 32]),
            (AlgId::MlKem768, &[0x22u8; 32]),
        ],
        &[
            (AlgId::X25519, &[0x33u8; 32]),
            (AlgId::MlKem768, &[0x44u8; 32]),
        ],
        &[
            (AlgId::X25519, [0x55u8; 64]),
            (AlgId::MlKem768, [0x66u8; 64]),
        ],
    )?;
    black_box(direct_v2.as_bytes());

    // --- M5: PADMÉ Length-Hiding Padding ---
    let padded_raw = padme_pad(&payload)?;
    let unpadded_raw = padme_unpad(&padded_raw)?;
    if unpadded_raw.as_slice() != payload.as_slice() {
        return Err(CtaiError::AuthenticationFailed);
    }
    let padded_obj = seal_padded_authenticated_object_prepared(
        &mut rng,
        xw_dk.encapsulation_key(),
        &xw_sig_prep,
        &payload,
        &expected_ctx,
        &prod_v1,
    )?;
    let padded_opened = open_padded_authenticated_object_expanded(
        &xw_dk,
        &xw_vk,
        &padded_obj,
        &expected_ctx,
        &prod_v1,
    )?;
    if padded_opened.as_slice() != payload.as_slice() {
        return Err(CtaiError::AuthenticationFailed);
    }

    // --- M5: 0x08 SeekableArchive (CTAI-RAAE-MERKLE-v1) ---
    let archive_pt = vec![0x7Eu8; MIN_ARCHIVE_CHUNK_BYTES + 512];
    let archive_aad = b"gate3-seekable-archive-aad";
    let sealed_archive = seal_seekable_archive(
        &mut rng,
        xw_dk.encapsulation_key(),
        Some(&xw_sig_sk),
        &archive_pt,
        archive_aad,
        MIN_ARCHIVE_CHUNK_BYTES,
        &interop,
    )?;
    let proof1 = sealed_archive.outboard.extract_proof(1)?;
    let chunk1 = sealed_archive
        .encrypted_chunks
        .get(1)
        .ok_or(CtaiError::MalformedHeader)?;
    verify_chunk_proof_public::<CtaiInteropXWing>(
        &sealed_archive.manifest_wire,
        &xw_vk,
        archive_aad,
        1,
        chunk1,
        &proof1,
        &interop,
    )?;
    let reader = SeekableArchiveReader::<CtaiInteropXWing>::new(
        &sealed_archive.manifest_wire,
        &xw_dk,
        Some(&xw_vk),
        archive_aad,
        &interop,
    )?;
    let range_start = (MIN_ARCHIVE_CHUNK_BYTES - 32) as u64;
    let range_len = 128usize;
    let range_pt = reader.read_range(range_start, range_len, |idx| {
        let i = usize::try_from(idx).map_err(|_| CtaiError::MalformedHeader)?;
        let c = sealed_archive
            .encrypted_chunks
            .get(i)
            .ok_or(CtaiError::MalformedHeader)?
            .clone();
        let p = sealed_archive.outboard.extract_proof(idx)?;
        Ok((c, p))
    })?;
    let expected_slice = archive_pt
        .get((MIN_ARCHIVE_CHUNK_BYTES - 32)..(MIN_ARCHIVE_CHUNK_BYTES - 32 + range_len))
        .ok_or(CtaiError::MalformedHeader)?;
    if range_pt.as_slice() != expected_slice {
        return Err(CtaiError::AuthenticationFailed);
    }

    // Also link Sovereign-Max FrodoKEM v2 combiner path for complete multi-KEM v2 symbol coverage
    let frodo_sk = DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0xD1u8; 64], 1);
    let frodo_dk = ExpandedDecapsulationKey::from_seed(&frodo_sk)?;
    let (fv2_ct, fv2_enc) = encapsulate_kem_v2(frodo_dk.encapsulation_key(), &mut rng)?;
    let fv2_dec = decapsulate_kem_v2_expanded(&frodo_dk, &fv2_ct)?;
    if fv2_dec.as_bytes() != fv2_enc.as_bytes() {
        return Err(CtaiError::AuthenticationFailed);
    }
    black_box(fv2_dec.as_bytes());

    println!("ctai-verify-harness: M2 + M5 Gate 3 coverage paths verified OK");
    Ok(())
}

fn run() -> Result<(), CtaiError> {
    if env::args().any(|a| a == "--exercise-m2-m5-gate3") {
        return exercise_m2_m5_gate3_coverage();
    }
    let bench = env::args().any(|a| a == "--bench");
    let logical_cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let slh_workers = logical_cores.min(8);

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
        let portable_scalar_status = if cfg!(feature = "portable-scalar") {
            "enabled"
        } else {
            "disabled"
        };
        println!("## CTQC Benchmark Report (`ctai-verify-harness --bench`)");
        println!();
        println!("### Host & Execution Environment");
        println!("- Architecture: `{}`", std::env::consts::ARCH);
        println!("- OS: `{}`", std::env::consts::OS);
        println!("- Logical cores: `{logical_cores}`");
        println!("- `portable-scalar` feature: `{portable_scalar_status}`");
        println!(
            "- Threading disclosure: `0x05 SessionChannel` established frames = single thread (1 thread); `0x07 MerkleBatchSigned` SLH-DSA-256f root signing = multi-threaded up to 8 workers on multi-core hosts (active workers on this host: `{slh_workers}`); FrodoKEM-1344 and hybrid KEM combiners use multi-threaded fan-out on multi-core hosts unless `*_serial` APIs are selected."
        );

        let mut fast_rng = CtaiFastDrbg::new_from_entropy(DeterministicEntropy(99))?;
        let mut nonce = [0u8; 24];
        let drbg_iters = 100_000usize;
        let t_drbg = Instant::now();
        for _ in 0..drbg_iters {
            fast_rng.fill_bytes(black_box(&mut nonce))?;
            black_box(nonce);
        }
        let fast_drbg_ns = t_drbg.elapsed().as_secs_f64() * 1e9 / (drbg_iters as f64);
        println!("- `CtaiFastDrbg` 24 B nonce draw: `{fast_drbg_ns:.1} ns/op` (N={drbg_iters})");
    }

    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let sov_non_lat = MinimumPolicy::sovereign_max_non_lattice(1, &exp);
    let sov = MinimumPolicy::sovereign_max(1, &exp);
    let hft_pol = MinimumPolicy::sovereign_stream_hft(1, &exp);
    let bal = MinimumPolicy::sovereign_max(1, &exp)
        .with_min_pq_sig_families(1)
        .with_require_mrae(false);
    let interop = MinimumPolicy::interop_xwing(1, &exp);
    let cnsa = MinimumPolicy::cnsa2_strict_opt_in(1, &exp);

    let iters = if bench { 25 } else { 1 };
    let mut suite_rows = Vec::new();
    if let Some(r) = exercise_suite::<CtaiSovereignMaxHqc>(sov_non_lat, 1, iters, bench)? {
        suite_rows.push(r);
    }
    if let Some(r) = exercise_suite::<CtaiSovereignMaxFrodo>(sov, 2, iters, bench)? {
        suite_rows.push(r);
    }
    if let Some(r) = exercise_suite::<CtaiSovereignBalanced>(bal, 3, iters, bench)? {
        suite_rows.push(r);
    }
    if let Some(r) = exercise_suite::<CtaiSovereignTurboMrae>(sov, 6, iters, bench)? {
        suite_rows.push(r);
    }
    if let Some(r) = exercise_suite::<CtaiSovereignTurboSwMrae>(sov, 7, iters, bench)? {
        suite_rows.push(r);
    }
    if let Some(r) = exercise_suite::<CtaiSovereignStreamAegis>(hft_pol, 8, iters, bench)? {
        suite_rows.push(r);
    }
    if let Some(r) = exercise_suite::<CtaiInteropXWing>(interop, 4, iters, bench)? {
        suite_rows.push(r);
    }
    if let Some(r) = exercise_suite::<Cnsa2Strict>(cnsa, 5, iters, bench)? {
        suite_rows.push(r);
    }

    if bench {
        print_suite_tables(&suite_rows);
    }

    // Exercise & benchmark 0x05 SessionChannel and 0x07 MerkleBatchSigned
    let session_iters = if bench { 20 } else { 1 };
    let mut session_rows = Vec::new();
    if let Some(r) = exercise_v03_session::<CtaiSovereignMaxFrodo>(sov, 10, session_iters, bench)? {
        session_rows.push(r);
    }
    if let Some(r) = exercise_v03_session::<CtaiSovereignTurboMrae>(sov, 11, session_iters, bench)?
    {
        session_rows.push(r);
    }
    if let Some(r) =
        exercise_v03_session::<CtaiSovereignTurboSwMrae>(sov, 12, session_iters, bench)?
    {
        session_rows.push(r);
    }
    if let Some(r) =
        exercise_v03_session::<CtaiSovereignStreamAegis>(hft_pol, 13, session_iters, bench)?
    {
        session_rows.push(r);
    }

    if bench {
        print_session_tables(&session_rows);
    }

    exercise_v03_merkle(sov, slh_workers, bench)?;

    if !bench {
        println!(
            "ctai-verify-harness: all 8 suites, KT256/HopMAC256, cached FrodoKEM Matrix A, 0x05 SessionChannel, and 0x07 MerkleBatchSigned verified OK"
        );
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
