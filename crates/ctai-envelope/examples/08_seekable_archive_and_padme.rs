//! Example 08: Flagship `0x08 SeekableArchive` (`CTAI-RAAE-MERKLE-v1`, random-access committing PQ
//! archive), `PADMÉ` length-hiding padding inside `CMT-4` AEAD, and Decoy Anonymous `0x02`
//! recipient slot buckets (`4, 8, 16, 32, 64`).
//!
//! Run with:
//! `cargo run --release -p ctai-envelope --example 08_seekable_archive_and_padme`

use ctai_combiners::{
    ExpandedDecapsulationKey, PreparedSigningKey, keygen_from_seed, sig_keygen_from_seed,
};
use ctai_envelope::{
    DecoyRecipientBucket, ExpectedContext, MIN_ARCHIVE_CHUNK_BYTES, RecipientMode,
    RequiredContextSchema, SeekableArchiveReader, open_multi_recipient_expanded,
    open_padded_authenticated_object_expanded, padme_padded_len,
    seal_multi_recipient_prepared_with_decoys, seal_padded_authenticated_object_prepared,
    seal_seekable_archive_prepared, verify_chunk_proof_public,
};
use ctai_primitives::drbg::{CtaiFastDrbg, CtaiRng, OsEntropy};
use ctai_primitives::{
    CtaiError, CtaiInteropXWing, CtaiSovereignTurboMrae, DecapsulationSeed,
    ExperimentalSuiteAccess, MinimumPolicy, SigningSeed,
};

fn main() -> Result<(), CtaiError> {
    let mut rng = CtaiFastDrbg::new_from_entropy(OsEntropy)?;

    // -----------------------------------------------------------------------
    // 1. 0x08 SeekableArchive (CTAI-RAAE-MERKLE-v1) on 0x0112 (Turbo MRAE)
    // -----------------------------------------------------------------------
    let mut bob_seed = [0u8; 64];
    let mut alice_seed = [0u8; 64];
    rng.fill_bytes(&mut bob_seed)?;
    rng.fill_bytes(&mut alice_seed)?;

    let bob_sk = DecapsulationSeed::<CtaiSovereignTurboMrae>::from_seed(bob_seed, 1);
    let bob_dk = ExpandedDecapsulationKey::from_seed(&bob_sk)?;
    let bob_ek = keygen_from_seed(&bob_sk)?;

    let alice_sk = SigningSeed::<CtaiSovereignTurboMrae>::from_seed(alice_seed, 1);
    let alice_prep = PreparedSigningKey::from_seed(&alice_sk)?;
    let alice_vk = sig_keygen_from_seed(&alice_sk)?;

    let exp = ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let policy_mrae = MinimumPolicy::sovereign_max(1, &exp);
    let chunk_size = MIN_ARCHIVE_CHUNK_BYTES; // 4 KiB for concise example demo
    let total_bytes = 20 * chunk_size + 512;
    let payload: Vec<u8> = (0..total_bytes)
        .map(|i| ((i.wrapping_mul(17)) ^ (i >> 6)) as u8)
        .collect();
    let archive_aad = b"ctqc:example08:satellite-telemetry-archive";

    let sealed = seal_seekable_archive_prepared(
        &mut rng,
        &bob_ek,
        Some(&alice_prep),
        &payload,
        archive_aad,
        chunk_size,
        &policy_mrae,
    )?;

    // Public CDN / auditor verifies chunk #17 WITHOUT recipient private key
    let proof_17 = sealed.outboard.extract_proof(17)?;
    let enc_17 = sealed
        .encrypted_chunks
        .get(17)
        .ok_or(CtaiError::MalformedHeader)?;
    verify_chunk_proof_public::<CtaiSovereignTurboMrae>(
        &sealed.manifest_wire,
        &alice_vk,
        archive_aad,
        17,
        enc_17,
        &proof_17,
        &policy_mrae,
    )?;

    // Recipient constructs reader ONCE, then performs O(log2 N) random-access range read
    let reader = SeekableArchiveReader::<CtaiSovereignTurboMrae>::new(
        &sealed.manifest_wire,
        &bob_dk,
        Some(&alice_vk),
        archive_aad,
        &policy_mrae,
    )?;
    let range_start = (16 * chunk_size + 3_900) as u64;
    let range_len = 600usize; // spans only chunks 16 & 17!
    let mut fetched_chunks = Vec::new();
    let recovered = reader.read_range(range_start, range_len, |idx| {
        fetched_chunks.push(idx);
        let idx_usize = usize::try_from(idx).map_err(|_| CtaiError::MalformedHeader)?;
        let enc = sealed
            .encrypted_chunks
            .get(idx_usize)
            .ok_or(CtaiError::MalformedHeader)?
            .clone();
        let proof = sealed.outboard.extract_proof(idx)?;
        Ok((enc, proof))
    })?;
    let expected = payload
        .get(range_start as usize..(range_start as usize) + range_len)
        .ok_or(CtaiError::MalformedHeader)?;
    assert_eq!(recovered.as_slice(), expected);
    println!(
        "[0x08 SeekableArchive 0x0112] {} chunks ({} B), outboard={} B, proof_17={} B; range read fetched ONLY chunks {:?} OK",
        sealed.outboard.chunk_count(),
        total_bytes,
        sealed.outboard.outboard_bytes_len(),
        proof_17.to_bytes()?.len(),
        fetched_chunks,
    );

    // -----------------------------------------------------------------------
    // 2. PADMÉ Length-Hiding Padding inside 0x01 CMT-4 Authenticated Object
    // -----------------------------------------------------------------------
    let schema = RequiredContextSchema::standard_object_v1();
    let ctx = ExpectedContext::builder(&schema)
        .set("tenant", b"orbital-ops")
        .set("application", b"example08")
        .set("purpose", b"padme-demo")
        .set("record_type", b"directive")
        .set("object_id", b"dir-08")
        .set("policy_version", b"2026-v1")
        .build()?;

    let env_short = seal_padded_authenticated_object_prepared(
        &mut rng,
        &bob_ek,
        &alice_prep,
        b"OK",
        &ctx,
        &policy_mrae,
    )?;
    let env_medium = seal_padded_authenticated_object_prepared(
        &mut rng,
        &bob_ek,
        &alice_prep,
        b"ABORT-LAUNCH",
        &ctx,
        &policy_mrae,
    )?;
    assert_eq!(env_short.len(), env_medium.len());
    assert_eq!(
        open_padded_authenticated_object_expanded(
            &bob_dk,
            &alice_vk,
            &env_medium,
            &ctx,
            &policy_mrae
        )?
        .as_slice(),
        b"ABORT-LAUNCH"
    );
    println!(
        "[PADME PoPETS 2019] padme(1,000,000)={} (+1.58%); 2 B and 12 B objects both sealed to identical {} B 0x01 envelope OK",
        padme_padded_len(1_000_000)?,
        env_short.len(),
    );

    // -----------------------------------------------------------------------
    // 3. Decoy Anonymous 0x02 MultiRecip Slot Buckets (Slots8)
    // -----------------------------------------------------------------------
    let mut r1_seed = [0u8; 64];
    let mut r2_seed = [0u8; 64];
    rng.fill_bytes(&mut r1_seed)?;
    rng.fill_bytes(&mut r2_seed)?;

    let r1_sk = DecapsulationSeed::<CtaiInteropXWing>::from_seed(r1_seed, 1);
    let r2_sk = DecapsulationSeed::<CtaiInteropXWing>::from_seed(r2_seed, 1);
    let r1_dk = ExpandedDecapsulationKey::from_seed(&r1_sk)?;
    let r2_dk = ExpandedDecapsulationKey::from_seed(&r2_sk)?;
    let r1_ek = keygen_from_seed(&r1_sk)?;
    let r2_ek = keygen_from_seed(&r2_sk)?;

    let policy_xwing = MinimumPolicy::interop_xwing(1, &exp);
    let decoy_env = seal_multi_recipient_prepared_with_decoys(
        &mut rng,
        &[&r1_ek, &r2_ek],
        DecoyRecipientBucket::Slots8,
        RecipientMode::Anonymous,
        None,
        b"two-real-recipients-hidden-in-8-anonymous-slots",
        b"ctqc:example08:decoy-bucket",
        &policy_xwing,
    )?;
    let pt_r1 = open_multi_recipient_expanded(
        &r1_dk,
        None,
        &decoy_env,
        b"ctqc:example08:decoy-bucket",
        &policy_xwing,
    )?;
    let pt_r2 = open_multi_recipient_expanded(
        &r2_dk,
        None,
        &decoy_env,
        b"ctqc:example08:decoy-bucket",
        &policy_xwing,
    )?;
    assert_eq!(pt_r1.as_slice(), pt_r2.as_slice());
    println!(
        "[Decoy Anonymous 0x02] 2 real recipients padded to {} wire-identical anonymous slots ({} B) opened by standard 0x02 OK",
        DecoyRecipientBucket::Slots8.slot_count(),
        decoy_env.len(),
    );

    Ok(())
}
