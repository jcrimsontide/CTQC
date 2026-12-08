//! Gate 4: Empirical Constant-Time Verification (`dudect` Welch's two-sample t-test, `|t| < 4.5`).
//!
//! Follows Reparaz–Balasch–Verbauwhede (CHES 2017): interleaved randomized class assignment,
//! warmup, 95th-percentile cropping of OS scheduler outliers, and Welch's t-statistic.
//! Run in release mode per `SPEC.md` §4:
//! `cargo test --release -p ctai-verify --test dudect_suite -- --nocapture`

use std::hint::black_box;
use std::time::Instant;

use ctai_aead::{open_detached, seal_detached, wrap_dek};
use ctai_combiners::{decapsulate, derive_multirecip_kek, encapsulate, keygen_from_seed};
use ctai_envelope::wire::{EnvelopeType, build_a_canon, write_header};
use ctai_envelope::{RecipientMode, open_multi_recipient, seal_multi_recipient};
use ctai_primitives::drbg::{CtaiDrbg, EntropySource};
use ctai_primitives::hash::sha3_512;
use ctai_primitives::kem::dh_kem::{X448DhKem, X25519DhKem};
use ctai_primitives::kem::frodokem::{
    FRODO1344_MU_BYTES, FRODO1344_SALT_BYTES, FRODO1344_SEED_BYTES, FrodoKem1344Shake,
};
use ctai_primitives::{
    CtaiError, CtaiSovereignMaxFrodo, CtaiSovereignMaxHqc, DecapsulationSeed, MinimumPolicy, Suite,
    SuiteId, ct_eq,
};

const T_THRESHOLD: f64 = 4.5;

struct DetEntropy(u8);
impl EntropySource for DetEntropy {
    fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), CtaiError> {
        for (i, b) in dest.iter_mut().enumerate() {
            *b = self.0.wrapping_add(i as u8).wrapping_mul(29);
        }
        self.0 = self.0.wrapping_add(7);
        Ok(())
    }
}

/// Computes cropped Welch's t-statistic across interleaved timing samples of class 0 vs class 1.
fn dudect_welch_t<F0, F1>(name: &str, samples_per_class: usize, mut f0: F0, mut f1: F1) -> f64
where
    F0: FnMut(),
    F1: FnMut(),
{
    // Warmup both classes to prime caches and branch predictors identically
    for _ in 0..32 {
        f0();
        f1();
    }

    let mut s0 = Vec::with_capacity(samples_per_class);
    let mut s1 = Vec::with_capacity(samples_per_class);
    let mut lcg: u64 = 0x9E37_79B9_7F4A_7C15;

    for _ in 0..(samples_per_class * 2) {
        lcg = lcg
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let pick_one = (lcg >> 63) == 1;
        if pick_one && s1.len() < samples_per_class || s0.len() >= samples_per_class {
            let t = Instant::now();
            f1();
            s1.push(t.elapsed().as_nanos() as f64);
        } else {
            let t = Instant::now();
            f0();
            s0.push(t.elapsed().as_nanos() as f64);
        }
    }

    // Crop top 5% OS preemption/interrupt spikes per dudect methodology
    s0.sort_by(f64::total_cmp);
    s1.sort_by(f64::total_cmp);
    let keep = (samples_per_class * 95) / 100;
    let c0 = s0.get(..keep).unwrap_or(&s0);
    let c1 = s1.get(..keep).unwrap_or(&s1);

    let (m0, v0) = mean_and_var(c0);
    let (m1, v1) = mean_and_var(c1);
    let denom = (v0 / (c0.len() as f64) + v1 / (c1.len() as f64)).sqrt();
    let t_stat = if denom > 0.0 { (m0 - m1) / denom } else { 0.0 };
    println!(
        "[dudect] {name}: mean0={m0:.1}ns mean1={m1:.1}ns |t|={:.3}",
        t_stat.abs()
    );
    t_stat.abs()
}

fn mean_and_var(xs: &[f64]) -> (f64, f64) {
    if xs.is_empty() {
        return (0.0, 0.0);
    }
    let n = xs.len() as f64;
    let mean = xs.iter().sum::<f64>() / n;
    let var = xs.iter().map(|&x| (x - mean) * (x - mean)).sum::<f64>() / (n - 1.0).max(1.0);
    (mean, var)
}

#[test]
fn dudect_ct_eq_and_dh_kem_implicit_rejection() {
    let a = [0xAAu8; 64];
    let mut b_diff_first = a;
    b_diff_first[0] ^= 0x01;

    let t_cteq = dudect_welch_t(
        "ct_eq(64B equal vs diff@0)",
        4000,
        || {
            black_box(ct_eq(black_box(&a), black_box(&a)));
        },
        || {
            black_box(ct_eq(black_box(&a), black_box(&b_diff_first)));
        },
    );
    assert!(
        t_cteq < T_THRESHOLD,
        "ct_eq timing leak detected: |t|={t_cteq:.3} >= {T_THRESHOLD}"
    );

    // X25519 DH-KEM valid ciphertext vs all-zero low-order implicit rejection
    let sk25519 = [0x33u8; 32];
    let rej_seed = [0x77u8; 32];
    let pk25519 = X25519DhKem::public_key_from_seed(&sk25519);
    let valid_ct = X25519DhKem::encapsulate_deterministic(&pk25519, &[0x44u8; 32])
        .map(|(ct, _)| ct)
        .unwrap_or([0u8; 32]);
    let low_order_ct = [0u8; 32];

    let t_x25519 = dudect_welch_t(
        "X25519 DH-KEM decap (valid vs low-order implicit reject)",
        1000,
        || {
            black_box(X25519DhKem::decapsulate(
                black_box(&sk25519),
                black_box(&rej_seed),
                black_box(&valid_ct),
            ));
        },
        || {
            black_box(X25519DhKem::decapsulate(
                black_box(&sk25519),
                black_box(&rej_seed),
                black_box(&low_order_ct),
            ));
        },
    );
    assert!(
        t_x25519 < T_THRESHOLD,
        "X25519 DH-KEM timing leak detected: |t|={t_x25519:.3} >= {T_THRESHOLD}"
    );

    // X448 DH-KEM valid ciphertext vs all-zero low-order implicit rejection
    let sk448 = [0x55u8; 56];
    let pk448 = X448DhKem::public_key_from_seed(&sk448);
    let valid_ct448 = X448DhKem::encapsulate_deterministic(&pk448, &[0x66u8; 56])
        .map(|(ct, _)| ct)
        .unwrap_or([0u8; 56]);
    let low_order_ct448 = [0u8; 56];

    let t_x448 = dudect_welch_t(
        "X448 DH-KEM decap (valid vs low-order implicit reject)",
        600,
        || {
            black_box(X448DhKem::decapsulate(
                black_box(&sk448),
                black_box(&rej_seed),
                black_box(&valid_ct448),
            ));
        },
        || {
            black_box(X448DhKem::decapsulate(
                black_box(&sk448),
                black_box(&rej_seed),
                black_box(&low_order_ct448),
            ));
        },
    );
    assert!(
        t_x448 < T_THRESHOLD,
        "X448 DH-KEM timing leak detected: |t|={t_x448:.3} >= {T_THRESHOLD}"
    );
}

#[test]
fn dudect_kem_combiner_0101_and_rtc_cmt4_unconditional_verify() -> Result<(), CtaiError> {
    let mut rng = CtaiDrbg::new_from_entropy(DetEntropy(11))?;
    let sk = DecapsulationSeed::<CtaiSovereignMaxHqc>::from_seed([0x21u8; 64], 1);
    let ek = keygen_from_seed(&sk)?;
    let (valid_ct, _) = encapsulate(&ek, &mut rng)?;
    let mut tampered_ct = valid_ct.clone();
    if let Some(last) = tampered_ct.last_mut() {
        *last ^= 0xFF;
    }

    let t_kem = dudect_welch_t(
        "0x0101 CTAI-KEM-COMB-v1 decap (valid vs implicit-reject)",
        300,
        || {
            let _ = black_box(decapsulate(
                black_box(&sk),
                black_box(&ek),
                black_box(&valid_ct),
            ));
        },
        || {
            let _ = black_box(decapsulate(
                black_box(&sk),
                black_box(&ek),
                black_box(&tampered_ct),
            ));
        },
    );
    assert!(
        t_kem < T_THRESHOLD,
        "0x0101 KEM combiner timing leak: |t|={t_kem:.3} >= {T_THRESHOLD}"
    );

    // 0x0101 AES-256-GCM-SIV + RtC-384: bad P vs bad T_base must take indistinguishable time
    let k = [0x88u8; 32];
    let n12 = [0x11u8; 12];
    let aad = b"dudect-rtc-cmt4";
    let pt = [0x33u8; 256];
    let (ct1, tag1) = seal_detached::<CtaiSovereignMaxHqc>(&k, &n12, aad, &pt)?;
    let mut bad_tbase = tag1.clone();
    if let Some(b) = bad_tbase.first_mut() {
        *b ^= 0x01;
    }
    let mut bad_p = tag1.clone();
    if let Some(b) = bad_p.last_mut() {
        *b ^= 0x01;
    }

    let t_rtc_gcm = dudect_welch_t(
        "0x0101 RtC-384 open (bad T_base vs bad P)",
        2000,
        || {
            let _ = black_box(open_detached::<CtaiSovereignMaxHqc>(
                black_box(&k),
                black_box(&n12),
                aad,
                black_box(&ct1),
                black_box(&bad_tbase),
            ));
        },
        || {
            let _ = black_box(open_detached::<CtaiSovereignMaxHqc>(
                black_box(&k),
                black_box(&n12),
                aad,
                black_box(&ct1),
                black_box(&bad_p),
            ));
        },
    );
    assert!(
        t_rtc_gcm < T_THRESHOLD,
        "0x0101 RtC-384 open timing oracle: |t|={t_rtc_gcm:.3} >= {T_THRESHOLD}"
    );

    // 0x0102 XChaCha20-SIV + RtC-384: bad SIV vs bad P must take indistinguishable time
    let n24 = [0x22u8; 24];
    let (ct2, tag2) = seal_detached::<CtaiSovereignMaxFrodo>(&k, &n24, aad, &pt)?;
    let mut bad_siv = tag2.clone();
    if let Some(b) = bad_siv.first_mut() {
        *b ^= 0x01;
    }
    let mut bad_p2 = tag2.clone();
    if let Some(b) = bad_p2.last_mut() {
        *b ^= 0x01;
    }

    let t_rtc_xsiv = dudect_welch_t(
        "0x0102 XChaCha20-SIV + RtC-384 open (bad SIV vs bad P)",
        2000,
        || {
            let _ = black_box(open_detached::<CtaiSovereignMaxFrodo>(
                black_box(&k),
                black_box(&n24),
                aad,
                black_box(&ct2),
                black_box(&bad_siv),
            ));
        },
        || {
            let _ = black_box(open_detached::<CtaiSovereignMaxFrodo>(
                black_box(&k),
                black_box(&n24),
                aad,
                black_box(&ct2),
                black_box(&bad_p2),
            ));
        },
    );
    assert!(
        t_rtc_xsiv < T_THRESHOLD,
        "0x0102 RtC-384 open timing oracle: |t|={t_rtc_xsiv:.3} >= {T_THRESHOLD}"
    );

    Ok(())
}

#[test]
fn dudect_frodokem1344_decap_valid_vs_implicit_reject() -> Result<(), CtaiError> {
    let seed = [0x42u8; FRODO1344_SEED_BYTES];
    let pk = FrodoKem1344Shake::public_key_from_seed(&seed);
    let mu = [0x19u8; FRODO1344_MU_BYTES];
    let salt = [0x7Au8; FRODO1344_SALT_BYTES];
    let (valid_ct, _) = FrodoKem1344Shake::encapsulate_deterministic(&pk, &mu, &salt)?;
    let mut tampered_ct = valid_ct.clone();
    if let Some(b) = tampered_ct.get_mut(0) {
        *b ^= 0x80;
    }

    let t_frodo = dudect_welch_t(
        "FrodoKEM-1344-SHAKE decap (valid vs implicit-reject)",
        300,
        || {
            let _ = black_box(FrodoKem1344Shake::decapsulate_from_seed(
                black_box(&seed),
                black_box(&valid_ct),
            ));
        },
        || {
            let _ = black_box(FrodoKem1344Shake::decapsulate_from_seed(
                black_box(&seed),
                black_box(&tampered_ct),
            ));
        },
    );
    assert!(
        t_frodo < T_THRESHOLD,
        "FrodoKEM-1344-SHAKE timing leak detected: |t|={t_frodo:.3} >= {T_THRESHOLD}"
    );
    Ok(())
}

#[test]
fn dudect_multirecip_anonymous_enrolled_vs_absent_corrupted_payload() -> Result<(), CtaiError> {
    let mut rng = CtaiDrbg::new_from_entropy(DetEntropy(55))?;
    let policy = MinimumPolicy::sovereign_max(1);

    let enrolled_sk = DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0x11u8; 64], 1);
    let other_sk = DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0x22u8; 64], 1);
    let absent_sk = DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0x99u8; 64], 1);

    let enrolled_ek = keygen_from_seed(&enrolled_sk)?;
    let other_ek = keygen_from_seed(&other_sk)?;

    let payload = [0x5Au8; 1024];
    let aad = b"dudect-multirecip-anon";
    let mut env = seal_multi_recipient(
        &mut rng,
        &[&enrolled_ek, &other_ek],
        RecipientMode::Anonymous,
        None,
        &payload,
        aad,
        &policy,
    )?;

    assert_eq!(
        open_multi_recipient(&enrolled_sk, None, &env, aad, &policy)?.as_slice(),
        payload.as_slice()
    );
    assert_eq!(
        open_multi_recipient(&absent_sk, None, &env, aad, &policy),
        Err(CtaiError::AuthenticationFailed)
    );

    if let Some(last) = env.last_mut() {
        *last ^= 0x01;
    }
    assert_eq!(
        open_multi_recipient(&enrolled_sk, None, &env, aad, &policy),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(
        open_multi_recipient(&absent_sk, None, &env, aad, &policy),
        Err(CtaiError::AuthenticationFailed)
    );

    let t_multi = dudect_welch_t(
        "0x0102 MultiRecip anonymous open (enrolled vs absent, corrupted 1KiB tag)",
        200,
        || {
            let _ = black_box(open_multi_recipient(
                black_box(&enrolled_sk),
                None,
                black_box(&env),
                aad,
                &policy,
            ));
        },
        || {
            let _ = black_box(open_multi_recipient(
                black_box(&absent_sk),
                None,
                black_box(&env),
                aad,
                &policy,
            ));
        },
    );
    assert!(
        t_multi < T_THRESHOLD,
        "0x0102 anonymous MultiRecip membership timing oracle detected: |t|={t_multi:.3} >= {T_THRESHOLD}"
    );
    Ok(())
}

#[test]
fn dudect_multirecip_0101_anonymous_forged_zero_dek_payload() -> Result<(), CtaiError> {
    let mut rng = CtaiDrbg::new_from_entropy(DetEntropy(88))?;
    let policy = MinimumPolicy::sovereign_max_non_lattice(1);

    let enrolled_sk = DecapsulationSeed::<CtaiSovereignMaxHqc>::from_seed([0x13u8; 64], 1);
    let other_sk = DecapsulationSeed::<CtaiSovereignMaxHqc>::from_seed([0x24u8; 64], 1);
    let absent_sk = DecapsulationSeed::<CtaiSovereignMaxHqc>::from_seed([0x97u8; 64], 1);

    let enrolled_ek = keygen_from_seed(&enrolled_sk)?;
    let other_ek = keygen_from_seed(&other_sk)?;

    // Forge a 0x0101 Anonymous MultiRecip envelope whose payload is validly encrypted & RtC-384
    // committed under the public all-zero [0u8; 32] DEK while the enrolled slot wraps a non-zero DEK.
    let mut forged_env = Vec::new();
    write_header(
        &mut forged_env,
        EnvelopeType::MultiRecip,
        SuiteId::CtaiSovereignMaxHqc,
        1,
        0x0000,
        &[],
    )?;
    let header_dig = sha3_512(&forged_env);
    let aead_nonce = [0x3Au8; CtaiSovereignMaxHqc::AEAD_NONCE_BYTES];
    forged_env.extend_from_slice(&aead_nonce);
    forged_env.extend_from_slice(&2u16.to_be_bytes());

    let real_slot_dek = [0x5Cu8; 32];
    for ek in [&enrolled_ek, &other_ek] {
        let (kem_ct, ss) = encapsulate(ek, &mut rng)?;
        let kek = derive_multirecip_kek(&ss, &header_dig, ek, &aead_nonce)?;
        let wrapped = wrap_dek::<CtaiSovereignMaxHqc>(
            &kek,
            &header_dig,
            ek.pk_bundle_digest(),
            &aead_nonce,
            &real_slot_dek,
        )?;
        let kem_ct_len = u32::try_from(kem_ct.len()).map_err(|_| CtaiError::MalformedHeader)?;
        forged_env.extend_from_slice(&[0u8; 16]);
        forged_env.extend_from_slice(&kem_ct_len.to_be_bytes());
        forged_env.extend_from_slice(&kem_ct);
        forged_env.extend_from_slice(&wrapped);
    }

    let payload = [0x5Au8; 1024];
    let aad = b"dudect-multirecip-0101-forged-zero-dek";
    let pt_len_u64 = u64::try_from(payload.len()).map_err(|_| CtaiError::MalformedHeader)?;
    forged_env.extend_from_slice(&pt_len_u64.to_be_bytes());
    let a_canon = build_a_canon(&forged_env, aad);
    let (ct, wire_tag) =
        seal_detached::<CtaiSovereignMaxHqc>(&[0u8; 32], &aead_nonce, &a_canon, &payload)?;
    forged_env.extend_from_slice(&ct);
    forged_env.extend_from_slice(&wire_tag);

    assert_eq!(
        open_multi_recipient(&enrolled_sk, None, &forged_env, aad, &policy),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(
        open_multi_recipient(&absent_sk, None, &forged_env, aad, &policy),
        Err(CtaiError::AuthenticationFailed)
    );

    let t_forged = dudect_welch_t(
        "0x0101 MultiRecip anonymous open (enrolled vs absent, [0u8; 32]-forged payload)",
        200,
        || {
            let _ = black_box(open_multi_recipient(
                black_box(&enrolled_sk),
                None,
                black_box(&forged_env),
                aad,
                &policy,
            ));
        },
        || {
            let _ = black_box(open_multi_recipient(
                black_box(&absent_sk),
                None,
                black_box(&forged_env),
                aad,
                &policy,
            ));
        },
    );
    assert!(
        t_forged < T_THRESHOLD,
        "0x0101 anonymous MultiRecip [0u8; 32]-forged payload timing oracle detected: |t|={t_forged:.3} >= {T_THRESHOLD}"
    );
    Ok(())
}

#[test]
fn dudect_v03_turbo_aead_0112_0113_0114_unconditional_verify() -> Result<(), CtaiError> {
    use ctai_aead::AeadSession;
    use ctai_primitives::{
        CtaiSovereignStreamAegis, CtaiSovereignTurboMrae, CtaiSovereignTurboSwMrae,
    };

    let k = [0x88u8; 32];
    let aad = b"dudect-v03-turbo-aead";
    let pt = [0x33u8; 256];

    // 0x0112 AES-256-GCM-SIV + TurboSHAKE256 RtC-384 (bad T_base vs bad P)
    let s112 = AeadSession::<CtaiSovereignTurboMrae>::new(&k)?;
    let n12 = [0x11u8; 12];
    let (ct112, tag112) = s112.seal_detached(&n12, aad, &pt)?;
    let mut bad_tb = tag112.clone();
    if let Some(b) = bad_tb.first_mut() {
        *b ^= 0x01;
    }
    let mut bad_p = tag112.clone();
    if let Some(b) = bad_p.last_mut() {
        *b ^= 0x01;
    }
    let t112 = dudect_welch_t(
        "0x0112 Turbo-MRAE RtC-384 open (bad T_base vs bad P)",
        2000,
        || {
            let _ = black_box(s112.open_detached(
                black_box(&n12),
                aad,
                black_box(&ct112),
                black_box(&bad_tb),
            ));
        },
        || {
            let _ = black_box(s112.open_detached(
                black_box(&n12),
                aad,
                black_box(&ct112),
                black_box(&bad_p),
            ));
        },
    );
    assert!(
        t112 < T_THRESHOLD,
        "0x0112 Turbo-MRAE timing oracle: |t|={t112:.3} >= {T_THRESHOLD}"
    );

    // 0x0113 XChaCha20-TurboSIV + TurboSHAKE256 RtC-384 (bad SIV vs bad P)
    let s113 = AeadSession::<CtaiSovereignTurboSwMrae>::new(&k)?;
    let n24 = [0x22u8; 24];
    let (ct113, tag113) = s113.seal_detached(&n24, aad, &pt)?;
    let mut bad_siv = tag113.clone();
    if let Some(b) = bad_siv.first_mut() {
        *b ^= 0x01;
    }
    let mut bad_p113 = tag113.clone();
    if let Some(b) = bad_p113.last_mut() {
        *b ^= 0x01;
    }
    let t113 = dudect_welch_t(
        "0x0113 Turbo-SW-MRAE RtC-384 open (bad SIV vs bad P)",
        2000,
        || {
            let _ = black_box(s113.open_detached(
                black_box(&n24),
                aad,
                black_box(&ct113),
                black_box(&bad_siv),
            ));
        },
        || {
            let _ = black_box(s113.open_detached(
                black_box(&n24),
                aad,
                black_box(&ct113),
                black_box(&bad_p113),
            ));
        },
    );
    assert!(
        t113 < T_THRESHOLD,
        "0x0113 Turbo-SW-MRAE timing oracle: |t|={t113:.3} >= {T_THRESHOLD}"
    );

    // 0x0114 AEGIS-256 + TurboSHAKE256 CTX-384 (bad CT vs bad CTX tag)
    let s114 = AeadSession::<CtaiSovereignStreamAegis>::new(&k)?;
    let n32 = [0x44u8; 32];
    let (ct114, tag114) = s114.seal_detached(&n32, aad, &pt)?;
    let mut bad_ct114 = ct114.clone();
    if let Some(b) = bad_ct114.first_mut() {
        *b ^= 0x01;
    }
    let mut bad_tag114 = tag114.clone();
    if let Some(b) = bad_tag114.last_mut() {
        *b ^= 0x01;
    }
    let t114 = dudect_welch_t(
        "0x0114 AEGIS-256 + CTX-384 open (bad CT vs bad CTX tag)",
        2000,
        || {
            let _ = black_box(s114.open_detached(
                black_box(&n32),
                aad,
                black_box(&bad_ct114),
                black_box(&tag114),
            ));
        },
        || {
            let _ = black_box(s114.open_detached(
                black_box(&n32),
                aad,
                black_box(&ct114),
                black_box(&bad_tag114),
            ));
        },
    );
    assert!(
        t114 < T_THRESHOLD,
        "0x0114 AEGIS-256 + CTX-384 timing oracle: |t|={t114:.3} >= {T_THRESHOLD}"
    );

    Ok(())
}
