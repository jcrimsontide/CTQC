//! Comprehensive integration & adversarial test suite for M5 frontier capabilities:
//! - `PADMÉ` length-hiding padding (`Purbs` / PoPETS 2019) inside `CMT-4` authenticated objects
//! - Decoy Anonymous `0x02 = MultiRecip` recipient slot buckets (`4, 8, 16, 32, 64`)
//! - `0x08 = SeekableArchive` (`CTAI-RAAE-MERKLE-v1`): `FLOE`-style per-chunk `CMT-4` AEAD +
//!   RFC 9162 `TurboSHAKE256` Merkle tree random-access range decryption, public CDN proof
//!   verification, and strict `ctqc.prod.v1` policy firewall enforcement.

use ctai_combiners::{
    ExpandedDecapsulationKey, PreparedSigningKey, keygen_from_seed, sig_keygen_from_seed,
};
use ctai_envelope::{
    ArchiveChunkProof, DEFAULT_ARCHIVE_CHUNK_BYTES, DecoyRecipientBucket, EnvelopeSuite,
    EnvelopeType, ExpectedContext, FLAG_ARCHIVE_SIGNED, MAX_ARCHIVE_CHUNK_BYTES,
    MIN_ARCHIVE_CHUNK_BYTES, PADME_MIN_FRAME_BYTES, RecipientMode, RequiredContextSchema,
    SeekableArchiveReader, inspect_header_untrusted, open_multi_recipient,
    open_multi_recipient_expanded, open_padded_authenticated_object,
    open_padded_authenticated_object_expanded, padme_framed_len, padme_pad, padme_padded_len,
    padme_unpad, seal_multi_recipient_prepared_with_decoys, seal_multi_recipient_with_decoys,
    seal_padded_authenticated_object, seal_padded_authenticated_object_prepared,
    seal_seekable_archive, seal_seekable_archive_prepared, verify_chunk_proof_public,
    verify_chunk_proof_with_pinned_root,
};
use ctai_primitives::drbg::{CtaiDrbg, CtaiFastDrbg, EntropySource};
use ctai_primitives::{
    Cnsa2Strict, CtaiError, CtaiInteropXWing, CtaiSovereignMaxFrodo, CtaiSovereignTurboMrae,
    DecapsulationSeed, EncapsulationKey, ExperimentalSuiteAccess, MinimumPolicy, SigningSeed,
};

struct DetEntropy(u8);
impl EntropySource for DetEntropy {
    fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), CtaiError> {
        for (i, b) in dest.iter_mut().enumerate() {
            *b = self.0.wrapping_add(i as u8).wrapping_mul(41);
        }
        self.0 = self.0.wrapping_add(1);
        Ok(())
    }
}

fn sample_object_ctx() -> Result<ExpectedContext, CtaiError> {
    let schema = RequiredContextSchema::standard_object_v1();
    ExpectedContext::builder(&schema)
        .set("tenant", b"acme-vault")
        .set("application", b"ctqc-m5-test")
        .set("purpose", b"padme-metadata-hiding")
        .set("record_type", b"secret-blob")
        .set("object_id", b"obj-0001")
        .set("policy_version", b"2026-q4")
        .build()
}

// ===========================================================================
// 1. PADMÉ Length-Hiding Padding (PoPETS 2019)
// ===========================================================================

#[test]
fn padme_exact_length_table_and_overhead_bound() -> Result<(), CtaiError> {
    // Exact PoPETS 2019 reference values
    assert_eq!(padme_padded_len(0)?, 0);
    for exact in 1..=8usize {
        assert_eq!(padme_padded_len(exact)?, exact);
    }
    assert_eq!(padme_padded_len(9)?, 10);
    assert_eq!(padme_padded_len(10)?, 10);
    assert_eq!(padme_padded_len(15)?, 16);
    assert_eq!(padme_padded_len(16)?, 16);
    assert_eq!(padme_padded_len(17)?, 18);
    assert_eq!(padme_padded_len(32)?, 32);
    assert_eq!(padme_padded_len(33)?, 36);
    assert_eq!(padme_padded_len(128)?, 128);
    assert_eq!(padme_padded_len(129)?, 144);
    assert_eq!(padme_padded_len(1_000)?, 1_024);
    assert_eq!(padme_padded_len(1_000_000)?, 1_015_808);

    // Exhaustive check across 1..=100,000:
    // - monotonic non-decreasing
    // - idempotent: padme(padme(n)) == padme(n)
    // - overhead strictly < 12% everywhere (integer check: 100 * (p - n) < 12 * n)
    let mut prev = 0usize;
    let mut max_overhead_ppm: u64 = 0;
    for len in 1..=100_000usize {
        let padded = padme_padded_len(len)?;
        assert!(padded >= len);
        assert!(padded >= prev);
        assert_eq!(padme_padded_len(padded)?, padded);

        let diff = (padded - len) as u64;
        let n = len as u64;
        assert!(
            diff * 100 < n * 12,
            "PADME overhead exceeded 12% at len={len}: padded={padded}"
        );
        let ppm = (diff * 1_000_000) / n;
        if ppm > max_overhead_ppm {
            max_overhead_ppm = ppm;
        }
        prev = padded;
    }
    // Theoretical peak is 15/129 = 116,279 ppm (~11.63%)
    assert!(max_overhead_ppm < 120_000);
    assert!(max_overhead_ppm >= 116_000);

    // Overflow near usize::MAX fails closed cleanly
    assert_eq!(
        padme_padded_len(usize::MAX),
        Err(CtaiError::MalformedHeader)
    );
    Ok(())
}

#[test]
fn padme_framing_roundtrip_and_constant_time_tamper_rejection() -> Result<(), CtaiError> {
    // Tiny messages 0..=12 B collapse into identical 32-byte bucket
    for len in 0..=12usize {
        let pt: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(7)).collect();
        let framed = padme_pad(&pt)?;
        assert_eq!(framed.len(), PADME_MIN_FRAME_BYTES);
        assert_eq!(padme_unpad(&framed)?.as_slice(), pt.as_slice());
    }

    // Diverse larger sizes
    for &len in &[13usize, 17, 64, 129, 980, 1_000, 16_385] {
        let pt: Vec<u8> = (0..len).map(|i| (i & 0xFF) as u8).collect();
        let framed = padme_pad(&pt)?;
        assert_eq!(framed.len(), padme_framed_len(len)?);
        assert_eq!(padme_unpad(&framed)?.as_slice(), pt.as_slice());

        // Non-zero byte in FIRST, MIDDLE, and LAST trailing padding positions must be rejected
        let pad_start = 20 + len;
        if pad_start < framed.len() {
            let positions = [
                pad_start,
                pad_start + ((framed.len() - pad_start) >> 1),
                framed.len() - 1,
            ];
            for pos in positions {
                let mut tampered = framed.to_vec();
                if let Some(b) = tampered.get_mut(pos) {
                    *b ^= 0x80;
                }
                assert_eq!(padme_unpad(&tampered), Err(CtaiError::AuthenticationFailed));
            }
        }
    }

    // Magic tamper, length tamper, and truncation
    let mut bad_magic = padme_pad(b"hello padme")?.to_vec();
    if let Some(b) = bad_magic.first_mut() {
        *b ^= 0x01;
    }
    assert_eq!(
        padme_unpad(&bad_magic),
        Err(CtaiError::AuthenticationFailed)
    );

    // Increasing length beyond bucket boundary (11 -> 13 requires 36 B != 32 B) is rejected
    let mut bad_len_bucket = padme_pad(b"hello padme")?.to_vec();
    if let Some(b) = bad_len_bucket.get_mut(19) {
        *b = b.wrapping_add(2);
    }
    assert_eq!(
        padme_unpad(&bad_len_bucket),
        Err(CtaiError::AuthenticationFailed)
    );

    // Decreasing length into non-zero plaintext ('e' = 0x65 becomes padding) is rejected
    let mut bad_len_pad = padme_pad(b"hello padme")?.to_vec();
    if let Some(b) = bad_len_pad.get_mut(19) {
        *b = b.wrapping_sub(1);
    }
    assert_eq!(
        padme_unpad(&bad_len_pad),
        Err(CtaiError::AuthenticationFailed)
    );

    let valid = padme_pad(b"truncate-me")?;
    let truncated = valid
        .get(..valid.len().saturating_sub(1))
        .ok_or(CtaiError::MalformedHeader)?;
    assert_eq!(padme_unpad(truncated), Err(CtaiError::AuthenticationFailed));
    Ok(())
}

#[test]
fn padme_authenticated_object_roundtrip_and_length_bucket_hiding() -> Result<(), CtaiError> {
    let mut rng = CtaiDrbg::new_from_entropy(DetEntropy(0x21))?;
    let ctx = sample_object_ctx()?;

    // 1. Works seamlessly under strict ctqc.prod.v1 (wire-identical 0x01!) on 0x0102
    let pol_v1 = MinimumPolicy::production_v1_sovereign(1);
    let bob_sk = DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0x12u8; 64], 1);
    let bob_dk = ExpandedDecapsulationKey::from_seed(&bob_sk)?;
    let bob_ek = keygen_from_seed(&bob_sk)?;

    let alice_sk = SigningSeed::<CtaiSovereignMaxFrodo>::from_seed([0x34u8; 64], 1);
    let alice_prep = PreparedSigningKey::from_seed(&alice_sk)?;
    let alice_vk = sig_keygen_from_seed(&alice_sk)?;

    let env_yes =
        seal_padded_authenticated_object(&mut rng, &bob_ek, &alice_sk, b"YES", &ctx, &pol_v1)?;
    let env_longer = seal_padded_authenticated_object_prepared(
        &mut rng,
        &bob_ek,
        &alice_prep,
        b"DECLINE-0001",
        &ctx,
        &pol_v1,
    )?;
    // Both 3-byte and 12-byte messages pad to 32 B and produce identical wire ciphertext lengths!
    assert_eq!(env_yes.len(), env_longer.len());
    assert_eq!(
        inspect_header_untrusted(&env_yes)?.envelope_type(),
        EnvelopeType::SingleRecip
    );

    assert_eq!(
        open_padded_authenticated_object(&bob_sk, &alice_vk, &env_yes, &ctx, &pol_v1)?.as_slice(),
        b"YES"
    );
    assert_eq!(
        open_padded_authenticated_object_expanded(&bob_dk, &alice_vk, &env_longer, &ctx, &pol_v1)?
            .as_slice(),
        b"DECLINE-0001"
    );

    // 2. Also verify on 0x0201 (X-Wing) across a larger PADMÉ bucket (981..=1004 -> 1024 B)
    let pol_xwing = MinimumPolicy::production_v1_compact(1);
    let x_bob_sk = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x55u8; 64], 1);
    let x_bob_dk = ExpandedDecapsulationKey::from_seed(&x_bob_sk)?;
    let x_bob_ek = keygen_from_seed(&x_bob_sk)?;
    let x_alice_sk = SigningSeed::<CtaiInteropXWing>::from_seed([0x66u8; 64], 1);
    let x_alice_prep = PreparedSigningKey::from_seed(&x_alice_sk)?;
    let x_alice_vk = sig_keygen_from_seed(&x_alice_sk)?;

    let msg_a = vec![0x41u8; 981];
    let msg_b = vec![0x42u8; 1_004];
    let env_a = seal_padded_authenticated_object_prepared(
        &mut rng,
        &x_bob_ek,
        &x_alice_prep,
        &msg_a,
        &ctx,
        &pol_xwing,
    )?;
    let env_b = seal_padded_authenticated_object_prepared(
        &mut rng,
        &x_bob_ek,
        &x_alice_prep,
        &msg_b,
        &ctx,
        &pol_xwing,
    )?;
    assert_eq!(env_a.len(), env_b.len());
    assert_eq!(
        open_padded_authenticated_object_expanded(
            &x_bob_dk,
            &x_alice_vk,
            &env_a,
            &ctx,
            &pol_xwing
        )?
        .as_slice(),
        msg_a.as_slice()
    );
    assert_eq!(
        open_padded_authenticated_object_expanded(
            &x_bob_dk,
            &x_alice_vk,
            &env_b,
            &ctx,
            &pol_xwing
        )?
        .as_slice(),
        msg_b.as_slice()
    );
    Ok(())
}

// ===========================================================================
// 2. Decoy Anonymous 0x02 Recipient Slot Buckets (4, 8, 16, 32, 64)
// ===========================================================================

#[test]
fn decoy_recipient_bucket_selection_boundaries() {
    assert_eq!(
        DecoyRecipientBucket::for_count(0),
        Err(CtaiError::MalformedHeader)
    );
    assert_eq!(
        DecoyRecipientBucket::for_count(1),
        Ok(DecoyRecipientBucket::Slots4)
    );
    assert_eq!(
        DecoyRecipientBucket::for_count(4),
        Ok(DecoyRecipientBucket::Slots4)
    );
    assert_eq!(
        DecoyRecipientBucket::for_count(5),
        Ok(DecoyRecipientBucket::Slots8)
    );
    assert_eq!(
        DecoyRecipientBucket::for_count(8),
        Ok(DecoyRecipientBucket::Slots8)
    );
    assert_eq!(
        DecoyRecipientBucket::for_count(9),
        Ok(DecoyRecipientBucket::Slots16)
    );
    assert_eq!(
        DecoyRecipientBucket::for_count(16),
        Ok(DecoyRecipientBucket::Slots16)
    );
    assert_eq!(
        DecoyRecipientBucket::for_count(17),
        Ok(DecoyRecipientBucket::Slots32)
    );
    assert_eq!(
        DecoyRecipientBucket::for_count(32),
        Ok(DecoyRecipientBucket::Slots32)
    );
    assert_eq!(
        DecoyRecipientBucket::for_count(33),
        Ok(DecoyRecipientBucket::Slots64)
    );
    assert_eq!(
        DecoyRecipientBucket::for_count(64),
        Ok(DecoyRecipientBucket::Slots64)
    );
    assert_eq!(
        DecoyRecipientBucket::for_count(65),
        Err(CtaiError::MalformedHeader)
    );

    assert_eq!(DecoyRecipientBucket::Slots4.slot_count(), 4);
    assert_eq!(DecoyRecipientBucket::Slots8.slot_count(), 8);
    assert_eq!(DecoyRecipientBucket::Slots16.slot_count(), 16);
    assert_eq!(DecoyRecipientBucket::Slots32.slot_count(), 32);
    assert_eq!(DecoyRecipientBucket::Slots64.slot_count(), 64);
}

#[test]
fn decoy_anonymous_multi_recipient_hides_count_and_opens_with_standard_0x02()
-> Result<(), CtaiError> {
    let mut rng = CtaiDrbg::new_from_entropy(DetEntropy(0x42))?;
    let exp = ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let pol_xwing = MinimumPolicy::interop_xwing(2, &exp);
    let aad = b"ctqc:m5:decoy-multi-test";
    let plaintext = b"classified-distribution-list-payload";

    // Generate 3 real recipients + 1 outsider
    let sk0 = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x10u8; 64], 2);
    let sk1 = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x20u8; 64], 3);
    let sk2 = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x30u8; 64], 4);
    let outsider_sk = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x99u8; 64], 2);

    let dk0 = ExpandedDecapsulationKey::from_seed(&sk0)?;
    let dk1 = ExpandedDecapsulationKey::from_seed(&sk1)?;
    let dk2 = ExpandedDecapsulationKey::from_seed(&sk2)?;
    let outsider_dk = ExpandedDecapsulationKey::from_seed(&outsider_sk)?;

    let ek0 = keygen_from_seed(&sk0)?;
    let ek1 = keygen_from_seed(&sk1)?;
    let ek2 = keygen_from_seed(&sk2)?;

    let sender_sk = SigningSeed::<CtaiInteropXWing>::from_seed([0x77u8; 64], 2);
    let sender_prep = PreparedSigningKey::from_seed(&sender_sk)?;
    let sender_vk = sig_keygen_from_seed(&sender_sk)?;

    // 1, 2, and 3 real recipients all padded to Slots8 MUST have IDENTICAL wire length!
    let env_1_of_8 = seal_multi_recipient_with_decoys(
        &mut rng,
        &[&ek0],
        DecoyRecipientBucket::Slots8,
        RecipientMode::Anonymous,
        None,
        plaintext,
        aad,
        &pol_xwing,
    )?;
    let env_2_of_8 = seal_multi_recipient_prepared_with_decoys(
        &mut rng,
        &[&ek0, &ek1],
        DecoyRecipientBucket::Slots8,
        RecipientMode::Anonymous,
        None,
        plaintext,
        aad,
        &pol_xwing,
    )?;
    let env_3_of_8 = seal_multi_recipient_prepared_with_decoys(
        &mut rng,
        &[&ek0, &ek1, &ek2],
        DecoyRecipientBucket::Slots8,
        RecipientMode::Anonymous,
        None,
        plaintext,
        aad,
        &pol_xwing,
    )?;
    assert_eq!(env_1_of_8.len(), env_2_of_8.len());
    assert_eq!(env_2_of_8.len(), env_3_of_8.len());

    // Wire-identical standard 0x02 opener succeeds for real recipients and rejects outsiders
    assert_eq!(
        open_multi_recipient(&sk0, None, &env_1_of_8, aad, &pol_xwing)?.as_slice(),
        plaintext
    );
    assert_eq!(
        open_multi_recipient_expanded(&dk1, None, &env_1_of_8, aad, &pol_xwing),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(
        open_multi_recipient_expanded(&dk0, None, &env_3_of_8, aad, &pol_xwing)?.as_slice(),
        plaintext
    );
    assert_eq!(
        open_multi_recipient_expanded(&dk1, None, &env_3_of_8, aad, &pol_xwing)?.as_slice(),
        plaintext
    );
    assert_eq!(
        open_multi_recipient_expanded(&dk2, None, &env_3_of_8, aad, &pol_xwing)?.as_slice(),
        plaintext
    );
    assert_eq!(
        open_multi_recipient_expanded(&outsider_dk, None, &env_3_of_8, aad, &pol_xwing),
        Err(CtaiError::AuthenticationFailed)
    );

    // Signed StE 0x02 with Slots16 decoys (2 real recipients hidden in 16 slots!)
    let env_signed_16 = seal_multi_recipient_prepared_with_decoys(
        &mut rng,
        &[&ek0, &ek2],
        DecoyRecipientBucket::Slots16,
        RecipientMode::Anonymous,
        Some(&sender_prep),
        plaintext,
        aad,
        &pol_xwing,
    )?;
    assert_eq!(
        open_multi_recipient_expanded(&dk0, Some(&sender_vk), &env_signed_16, aad, &pol_xwing)?
            .as_slice(),
        plaintext
    );
    assert_eq!(
        open_multi_recipient_expanded(&dk2, Some(&sender_vk), &env_signed_16, aad, &pol_xwing)?
            .as_slice(),
        plaintext
    );
    assert_eq!(
        open_multi_recipient_expanded(&dk1, Some(&sender_vk), &env_signed_16, aad, &pol_xwing),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(
        open_multi_recipient_expanded(
            &outsider_dk,
            Some(&sender_vk),
            &env_signed_16,
            aad,
            &pol_xwing
        ),
        Err(CtaiError::AuthenticationFailed)
    );

    // RoutingHint MUST be strictly rejected with PolicyViolation
    assert_eq!(
        seal_multi_recipient_with_decoys(
            &mut rng,
            &[&ek0, &ek1],
            DecoyRecipientBucket::Slots8,
            RecipientMode::RoutingHint,
            None,
            plaintext,
            aad,
            &pol_xwing,
        ),
        Err(CtaiError::PolicyViolation)
    );
    assert_eq!(
        seal_multi_recipient_prepared_with_decoys(
            &mut rng,
            &[&ek0],
            DecoyRecipientBucket::Slots4,
            RecipientMode::RoutingHint,
            Some(&sender_prep),
            plaintext,
            aad,
            &pol_xwing,
        ),
        Err(CtaiError::PolicyViolation)
    );

    // Overflowing bucket capacity (5 recipients in Slots4) MUST be rejected
    let sk3 = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x40u8; 64], 2);
    let sk4 = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x50u8; 64], 2);
    let ek3 = keygen_from_seed(&sk3)?;
    let ek4 = keygen_from_seed(&sk4)?;
    let five: [&EncapsulationKey<CtaiInteropXWing>; 5] = [&ek0, &ek1, &ek2, &ek3, &ek4];
    assert_eq!(
        seal_multi_recipient_with_decoys(
            &mut rng,
            &five,
            DecoyRecipientBucket::Slots4,
            RecipientMode::Anonymous,
            None,
            plaintext,
            aad,
            &pol_xwing,
        ),
        Err(CtaiError::MalformedHeader)
    );

    // CNSA 2.0 (0x0301) MUST still forbid MultiRecip with decoys
    let cnsa_sk = DecapsulationSeed::<Cnsa2Strict>::from_seed([0x88u8; 64], 2);
    let cnsa_ek = keygen_from_seed(&cnsa_sk)?;
    let cnsa_pol = MinimumPolicy::cnsa2_strict_opt_in(1, &exp);
    assert_eq!(
        seal_multi_recipient_with_decoys(
            &mut rng,
            &[&cnsa_ek],
            DecoyRecipientBucket::Slots4,
            RecipientMode::Anonymous,
            None,
            plaintext,
            aad,
            &cnsa_pol,
        ),
        Err(CtaiError::PolicyViolation)
    );

    // Sovereign default 0x0102 with Slots4 decoys under strict production_v1_sovereign
    let sov_pol = MinimumPolicy::production_v1_sovereign(1);
    let sov_sk = DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0xABu8; 64], 1);
    let sov_dk = ExpandedDecapsulationKey::from_seed(&sov_sk)?;
    let sov_ek = keygen_from_seed(&sov_sk)?;
    let sov_env = seal_multi_recipient_with_decoys(
        &mut rng,
        &[&sov_ek],
        DecoyRecipientBucket::Slots4,
        RecipientMode::Anonymous,
        None,
        b"sovereign-decoy-slots4",
        aad,
        &sov_pol,
    )?;
    assert_eq!(
        open_multi_recipient_expanded(&sov_dk, None, &sov_env, aad, &sov_pol)?.as_slice(),
        b"sovereign-decoy-slots4"
    );
    Ok(())
}

// ===========================================================================
// 3. 0x08 SeekableArchive (CTAI-RAAE-MERKLE-v1)
// ===========================================================================

fn run_seekable_archive_suite_roundtrip<S: EnvelopeSuite>(
    policy: MinimumPolicy,
    signed: bool,
) -> Result<(), CtaiError> {
    let mut rng = CtaiFastDrbg::new_from_entropy(DetEntropy(0x63))?;

    let bob_sk = DecapsulationSeed::<S>::from_seed([0x2Au8; 64], 5);
    let bob_dk = ExpandedDecapsulationKey::from_seed(&bob_sk)?;
    let bob_ek = keygen_from_seed(&bob_sk)?;

    let alice_sk = SigningSeed::<S>::from_seed([0x5Bu8; 64], 5);
    let alice_prep = PreparedSigningKey::from_seed(&alice_sk)?;
    let alice_vk = sig_keygen_from_seed(&alice_sk)?;

    let wrong_sender_sk = SigningSeed::<S>::from_seed([0x9Cu8; 64], 5);
    let wrong_sender_vk = sig_keygen_from_seed(&wrong_sender_sk)?;

    let wrong_bob_sk = DecapsulationSeed::<S>::from_seed([0x7Du8; 64], 5);
    let wrong_bob_dk = ExpandedDecapsulationKey::from_seed(&wrong_bob_sk)?;

    // 25 chunks of 4 KiB (24 full chunks + 777-byte final chunk = 99,081 B)
    let chunk_size = MIN_ARCHIVE_CHUNK_BYTES;
    let total_len = 24 * chunk_size + 777;
    let mut plaintext = Vec::with_capacity(total_len);
    for i in 0..total_len {
        plaintext.push(((i.wrapping_mul(31)) ^ (i >> 8)) as u8);
    }
    let aad = b"ctqc:m5:seekable-archive:dataset-v1";

    let sealed = seal_seekable_archive_prepared(
        &mut rng,
        &bob_ek,
        if signed { Some(&alice_prep) } else { None },
        &plaintext,
        aad,
        chunk_size,
        &policy,
    )?;

    assert_eq!(sealed.outboard.chunk_count(), 25);
    assert_eq!(sealed.encrypted_chunks.len(), 25);

    let hint = inspect_header_untrusted(&sealed.manifest_wire)?;
    assert_eq!(hint.envelope_type(), EnvelopeType::SeekableArchive);
    assert_eq!(hint.suite_id(), S::ID);
    assert_eq!((hint.flags() & FLAG_ARCHIVE_SIGNED) != 0, signed);

    let expected_vk = if signed { Some(&alice_vk) } else { None };
    let reader =
        SeekableArchiveReader::<S>::new(&sealed.manifest_wire, &bob_dk, expected_vk, aad, &policy)?;
    assert_eq!(reader.header().total_plaintext_bytes, total_len as u64);
    assert_eq!(reader.header().total_chunks, 25);
    assert_eq!(reader.header().chunk_size as usize, chunk_size);
    assert_eq!(reader.header().merkle_root, *sealed.outboard.merkle_root());

    // 1. Direct random-access seek to chunk #17 WITHOUT reading chunks 0..16!
    let proof_17 = sealed.outboard.extract_proof(17)?;
    let proof_17_wire = proof_17.to_bytes()?;
    let proof_17_parsed = ArchiveChunkProof::from_bytes(&proof_17_wire)?;
    assert_eq!(proof_17_parsed, proof_17);

    let chunk_17_enc = sealed
        .encrypted_chunks
        .get(17)
        .ok_or(CtaiError::MalformedHeader)?;
    let chunk_17_pt = reader.open_chunk(17, chunk_17_enc, &proof_17_parsed)?;
    let expected_17 = plaintext
        .get(17 * chunk_size..18 * chunk_size)
        .ok_or(CtaiError::MalformedHeader)?;
    assert_eq!(chunk_17_pt.as_slice(), expected_17);

    // Also open chunk #0 and partial final chunk #24
    let proof_24 = sealed.outboard.extract_proof(24)?;
    let chunk_24_enc = sealed
        .encrypted_chunks
        .get(24)
        .ok_or(CtaiError::MalformedHeader)?;
    let chunk_24_pt = reader.open_chunk(24, chunk_24_enc, &proof_24)?;
    let expected_24 = plaintext
        .get(24 * chunk_size..)
        .ok_or(CtaiError::MalformedHeader)?;
    assert_eq!(chunk_24_pt.len(), 777);
    assert_eq!(chunk_24_pt.as_slice(), expected_24);

    // 2. Arbitrary cross-boundary read_range — verify ONLY exact overlapping chunks are fetched!
    let mut fetched: Vec<u64> = Vec::new();
    let range_start = (16 * chunk_size + 3_500) as u64;
    let range_len = 2 * chunk_size + 900; // overlaps chunks 16, 17, 18, 19 (4 chunks only!)
    let range_pt = reader.read_range(range_start, range_len, |idx| {
        fetched.push(idx);
        let idx_usize = usize::try_from(idx).map_err(|_| CtaiError::MalformedHeader)?;
        let enc = sealed
            .encrypted_chunks
            .get(idx_usize)
            .ok_or(CtaiError::MalformedHeader)?
            .clone();
        let proof = sealed.outboard.extract_proof(idx)?;
        Ok((enc, proof))
    })?;
    assert_eq!(fetched, vec![16, 17, 18, 19]);
    let expected_range = plaintext
        .get(range_start as usize..(range_start as usize) + range_len)
        .ok_or(CtaiError::MalformedHeader)?;
    assert_eq!(range_pt.as_slice(), expected_range);

    // Zero-length range read fetches ZERO chunks
    let mut zero_fetches = 0usize;
    let empty_slice = reader.read_range(total_len as u64, 0, |_| {
        zero_fetches += 1;
        Err(CtaiError::StreamStateViolation)
    })?;
    assert!(empty_slice.is_empty());
    assert_eq!(zero_fetches, 0);

    // Out-of-bounds range read fails closed
    assert_eq!(
        reader.read_range(total_len as u64, 1, |_| Err(
            CtaiError::StreamStateViolation
        )),
        Err(CtaiError::MalformedHeader)
    );

    // 3. Public CDN / auditor verification WITHOUT recipient private key!
    if signed {
        verify_chunk_proof_public::<S>(
            &sealed.manifest_wire,
            &alice_vk,
            aad,
            17,
            chunk_17_enc,
            &proof_17,
            &policy,
        )?;
        SeekableArchiveReader::<S>::verify_chunk_proof_public(
            &sealed.manifest_wire,
            &alice_vk,
            aad,
            24,
            chunk_24_enc,
            &proof_24,
            &policy,
        )?;
    } else {
        // Unsigned manifests MUST be rejected by verify_chunk_proof_public, and verified via pinned root.
        assert_eq!(
            verify_chunk_proof_public::<S>(
                &sealed.manifest_wire,
                &alice_vk,
                aad,
                17,
                chunk_17_enc,
                &proof_17,
                &policy,
            ),
            Err(CtaiError::PolicyViolation)
        );
        verify_chunk_proof_with_pinned_root::<S>(
            &sealed.manifest_wire,
            sealed.outboard.merkle_root(),
            aad,
            17,
            chunk_17_enc,
            &proof_17,
            &policy,
        )?;
        verify_chunk_proof_with_pinned_root::<S>(
            &sealed.manifest_wire,
            sealed.outboard.merkle_root(),
            aad,
            24,
            chunk_24_enc,
            &proof_24,
            &policy,
        )?;
    }

    // 4. Adversarial attacks MUST ALL FAIL CLOSED:
    // (a) Chunk swap (chunk #5 bytes supplied for chunk #17)
    let chunk_5_enc = sealed
        .encrypted_chunks
        .get(5)
        .ok_or(CtaiError::MalformedHeader)?;
    assert_eq!(
        reader.open_chunk(17, chunk_5_enc, &proof_17),
        Err(CtaiError::AuthenticationFailed)
    );
    if signed {
        assert_eq!(
            verify_chunk_proof_public::<S>(
                &sealed.manifest_wire,
                &alice_vk,
                aad,
                17,
                chunk_5_enc,
                &proof_17,
                &policy,
            ),
            Err(CtaiError::AuthenticationFailed)
        );
    } else {
        assert_eq!(
            verify_chunk_proof_with_pinned_root::<S>(
                &sealed.manifest_wire,
                sealed.outboard.merkle_root(),
                aad,
                17,
                chunk_5_enc,
                &proof_17,
                &policy,
            ),
            Err(CtaiError::AuthenticationFailed)
        );
    }

    // (b) Chunk truncation (dropping 1 byte)
    let trunc_17 = chunk_17_enc
        .get(..chunk_17_enc.len().saturating_sub(1))
        .ok_or(CtaiError::MalformedHeader)?;
    assert_eq!(
        reader.open_chunk(17, trunc_17, &proof_17),
        Err(CtaiError::AuthenticationFailed)
    );

    // (c) Tampered Merkle proof sibling
    let mut bad_proof = proof_17.clone();
    if let Some(first_sib) = bad_proof.siblings.first_mut() {
        first_sib[0] ^= 0x40;
    }
    assert_eq!(
        reader.open_chunk(17, chunk_17_enc, &bad_proof),
        Err(CtaiError::AuthenticationFailed)
    );
    if signed {
        assert_eq!(
            verify_chunk_proof_public::<S>(
                &sealed.manifest_wire,
                &alice_vk,
                aad,
                17,
                chunk_17_enc,
                &bad_proof,
                &policy,
            ),
            Err(CtaiError::AuthenticationFailed)
        );
    } else {
        assert_eq!(
            verify_chunk_proof_with_pinned_root::<S>(
                &sealed.manifest_wire,
                sealed.outboard.merkle_root(),
                aad,
                17,
                chunk_17_enc,
                &bad_proof,
                &policy,
            ),
            Err(CtaiError::AuthenticationFailed)
        );
    }

    // (d) Wrong AAD rejected on BOTH reader and public CDN verifier
    assert_eq!(
        SeekableArchiveReader::<S>::new(
            &sealed.manifest_wire,
            &bob_dk,
            expected_vk,
            b"wrong-aad",
            &policy,
        )
        .err(),
        Some(CtaiError::AuthenticationFailed)
    );
    if signed {
        assert_eq!(
            verify_chunk_proof_public::<S>(
                &sealed.manifest_wire,
                &alice_vk,
                b"wrong-aad",
                17,
                chunk_17_enc,
                &proof_17,
                &policy,
            ),
            Err(CtaiError::AuthenticationFailed)
        );
    } else {
        assert_eq!(
            verify_chunk_proof_with_pinned_root::<S>(
                &sealed.manifest_wire,
                sealed.outboard.merkle_root(),
                b"wrong-aad",
                17,
                chunk_17_enc,
                &proof_17,
                &policy,
            ),
            Err(CtaiError::AuthenticationFailed)
        );
    }

    // (e) Wrong recipient key fails immediately at manifest MAC verification
    assert_eq!(
        SeekableArchiveReader::<S>::new(
            &sealed.manifest_wire,
            &wrong_bob_dk,
            expected_vk,
            aad,
            &policy,
        )
        .err(),
        Some(CtaiError::AuthenticationFailed)
    );

    // (f) Archive truncation: mutating total_plaintext_bytes / total_chunks fails closed immediately on BOTH signed and unsigned archives!
    let mut truncated_manifest = sealed.manifest_wire.clone();
    // Layout after 16 B common header: chunk_size[4] (16..20), total_plaintext_bytes[8] (20..28), total_chunks[8] (28..36)
    if let Some(slot) = truncated_manifest.get_mut(20..28) {
        slot.copy_from_slice(&((10 * chunk_size) as u64).to_be_bytes());
    }
    if let Some(slot) = truncated_manifest.get_mut(28..36) {
        slot.copy_from_slice(&10u64.to_be_bytes());
    }
    assert_eq!(
        SeekableArchiveReader::<S>::new(&truncated_manifest, &bob_dk, expected_vk, aad, &policy,)
            .err(),
        Some(CtaiError::AuthenticationFailed)
    );

    // (g) Wrong sender VK / mismatched signature expectation
    if signed {
        assert_eq!(
            SeekableArchiveReader::<S>::new(
                &sealed.manifest_wire,
                &bob_dk,
                Some(&wrong_sender_vk),
                aad,
                &policy,
            )
            .err(),
            Some(CtaiError::AuthenticationFailed)
        );
        assert_eq!(
            SeekableArchiveReader::<S>::new(&sealed.manifest_wire, &bob_dk, None, aad, &policy,)
                .err(),
            Some(CtaiError::PolicyViolation)
        );
    } else {
        assert_eq!(
            SeekableArchiveReader::<S>::new(
                &sealed.manifest_wire,
                &bob_dk,
                Some(&alice_vk),
                aad,
                &policy,
            )
            .err(),
            Some(CtaiError::PolicyViolation)
        );
    }

    Ok(())
}

#[test]
fn seekable_archive_0x08_across_sovereign_interop_and_turbo_suites() -> Result<(), CtaiError> {
    let exp = ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    // 0x0102 Sovereign-Max-Frodo (signed)
    run_seekable_archive_suite_roundtrip::<CtaiSovereignMaxFrodo>(
        MinimumPolicy::sovereign_max(1, &exp),
        true,
    )?;
    // 0x0201 Interop-XWing (signed and unsigned)
    run_seekable_archive_suite_roundtrip::<CtaiInteropXWing>(
        MinimumPolicy::interop_xwing(1, &exp),
        true,
    )?;
    run_seekable_archive_suite_roundtrip::<CtaiInteropXWing>(
        MinimumPolicy::interop_xwing(1, &exp),
        false,
    )?;
    // 0x0112 Sovereign-Turbo-MRAE (signed)
    run_seekable_archive_suite_roundtrip::<CtaiSovereignTurboMrae>(
        MinimumPolicy::sovereign_max(1, &exp),
        true,
    )?;
    Ok(())
}

#[test]
fn seekable_archive_0x08_empty_archive_and_chunk_size_and_outboard_overhead()
-> Result<(), CtaiError> {
    let mut rng = CtaiFastDrbg::new_from_entropy(DetEntropy(0x79))?;
    let exp = ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let pol = MinimumPolicy::interop_xwing(1, &exp);

    let bob_sk = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x31u8; 64], 1);
    let bob_ek = keygen_from_seed(&bob_sk)?;

    // 1. Empty 0-byte archive commits to 1 terminal chunk and opens cleanly
    let empty_sealed = seal_seekable_archive(
        &mut rng,
        &bob_ek,
        None,
        b"",
        b"empty-archive",
        DEFAULT_ARCHIVE_CHUNK_BYTES,
        &pol,
    )?;
    assert_eq!(empty_sealed.outboard.chunk_count(), 1);
    let empty_reader = SeekableArchiveReader::<CtaiInteropXWing>::from_seed(
        &empty_sealed.manifest_wire,
        &bob_sk,
        None,
        b"empty-archive",
        &pol,
    )?;
    let p0 = empty_sealed.outboard.extract_proof(0)?;
    assert!(p0.siblings.is_empty());
    let c0 = empty_sealed
        .encrypted_chunks
        .first()
        .ok_or(CtaiError::MalformedHeader)?;
    assert!(empty_reader.open_chunk(0, c0, &p0)?.is_empty());

    // 2. Invalid chunk sizes (non-power-of-two, too small, too large) rejected
    for &bad_sz in &[
        0usize,
        1024,
        4095,
        4097,
        65_535,
        MAX_ARCHIVE_CHUNK_BYTES * 2,
    ] {
        assert_eq!(
            seal_seekable_archive(&mut rng, &bob_ek, None, b"abc", b"aad", bad_sz, &pol),
            Err(CtaiError::MalformedHeader)
        );
    }

    // 3. Outboard Merkle tree overhead at 64 KiB chunks is ~0.195% (< 0.25% for 32 chunks = 2 MiB)
    let two_mib = vec![0x5Au8; 32 * DEFAULT_ARCHIVE_CHUNK_BYTES];
    let big_sealed = seal_seekable_archive(
        &mut rng,
        &bob_ek,
        None,
        &two_mib,
        b"2mib-archive",
        DEFAULT_ARCHIVE_CHUNK_BYTES,
        &pol,
    )?;
    let outboard_bytes = big_sealed.outboard.outboard_bytes_len();
    // 32 + 16 + 8 + 4 + 2 + 1 = 63 hashes * 64 B = 4,032 B over 2,097,152 B = 0.1923%!
    assert_eq!(outboard_bytes, 63 * 64);
    assert!(outboard_bytes * 10_000 < two_mib.len() * 25);
    Ok(())
}

#[test]
fn seekable_archive_0x08_strictly_blocked_by_production_v1_firewall() -> Result<(), CtaiError> {
    let mut rng = CtaiFastDrbg::new_from_entropy(DetEntropy(0x88))?;
    let exp = ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let opt_in_pol = MinimumPolicy::interop_xwing(1, &exp);

    let bob_sk = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x41u8; 64], 1);
    let bob_dk = ExpandedDecapsulationKey::from_seed(&bob_sk)?;
    let bob_ek = keygen_from_seed(&bob_sk)?;
    let alice_sk = SigningSeed::<CtaiInteropXWing>::from_seed([0x42u8; 64], 1);
    let alice_prep = PreparedSigningKey::from_seed(&alice_sk)?;
    let alice_vk = sig_keygen_from_seed(&alice_sk)?;

    // Build a valid 0x08 archive under opt-in interop policy first
    let sealed = seal_seekable_archive_prepared(
        &mut rng,
        &bob_ek,
        Some(&alice_prep),
        b"firewall-test-payload",
        b"aad",
        MIN_ARCHIVE_CHUNK_BYTES,
        &opt_in_pol,
    )?;
    let proof_0 = sealed.outboard.extract_proof(0)?;
    let chunk_0 = sealed
        .encrypted_chunks
        .first()
        .ok_or(CtaiError::MalformedHeader)?;

    // ALL three ctqc.prod.v1 policies MUST reject 0x08 on EVERY entrypoint with PolicyViolation!
    let prod_policies = [
        MinimumPolicy::production_v1_sovereign(1),
        MinimumPolicy::production_v1_compact(1),
        MinimumPolicy::production_v1_any(1),
    ];
    for prod_pol in prod_policies {
        assert_eq!(
            seal_seekable_archive(
                &mut rng,
                &bob_ek,
                Some(&alice_sk),
                b"blocked",
                b"aad",
                MIN_ARCHIVE_CHUNK_BYTES,
                &prod_pol,
            ),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            seal_seekable_archive_prepared(
                &mut rng,
                &bob_ek,
                Some(&alice_prep),
                b"blocked",
                b"aad",
                MIN_ARCHIVE_CHUNK_BYTES,
                &prod_pol,
            ),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            SeekableArchiveReader::<CtaiInteropXWing>::new(
                &sealed.manifest_wire,
                &bob_dk,
                Some(&alice_vk),
                b"aad",
                &prod_pol,
            )
            .err(),
            Some(CtaiError::PolicyViolation)
        );
        assert_eq!(
            SeekableArchiveReader::<CtaiInteropXWing>::from_seed(
                &sealed.manifest_wire,
                &bob_sk,
                Some(&alice_vk),
                b"aad",
                &prod_pol,
            )
            .err(),
            Some(CtaiError::PolicyViolation)
        );
        assert_eq!(
            verify_chunk_proof_public::<CtaiInteropXWing>(
                &sealed.manifest_wire,
                &alice_vk,
                b"aad",
                0,
                chunk_0,
                &proof_0,
                &prod_pol,
            ),
            Err(CtaiError::PolicyViolation)
        );
    }

    // Also test 0x0102 against production_v1_sovereign explicitly
    let sov_sk = DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0x51u8; 64], 1);
    let sov_ek = keygen_from_seed(&sov_sk)?;
    let prod_sov = MinimumPolicy::production_v1_sovereign(1);
    assert_eq!(
        seal_seekable_archive(
            &mut rng,
            &sov_ek,
            None,
            b"blocked-sovereign",
            b"aad",
            MIN_ARCHIVE_CHUNK_BYTES,
            &prod_sov,
        ),
        Err(CtaiError::PolicyViolation)
    );
    Ok(())
}
