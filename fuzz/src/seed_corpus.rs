//! Deterministic generator producing valid CTQC wire seeds for every `cargo-fuzz` target.
//!
//! All key seeds and AAD strings match the `OnceLock` fixtures inside `fuzz_targets/*.rs` so
//! libFuzzer immediately passes outer header parsing, KEM decapsulation, AEAD authentication,
//! and composite signature verification on iteration 0.

use std::fs;
use std::path::Path;

use ctai_combiners::{ExpandedDecapsulationKey, PreparedSigningKey, sig_keygen_from_seed};
use ctai_envelope::wire::{TlvEntry, encode_tlvs};
use ctai_envelope::{
    ExpectedContext, RecipientMode, SessionChannel, SteNonRepudiationReceipt, StreamSealer,
    open_authenticated_object_expanded_with_receipt, seal_authenticated_object_prepared,
    seal_envelope, seal_envelope_prepared, seal_multi_recipient, seal_multi_recipient_prepared,
    sign_envelope_prepared, sign_merkle_batch_prepared, verify_ste_receipt,
};
use ctai_primitives::{
    Cnsa2Strict, CtaiInteropXWing, CtaiSovereignMaxFrodo, CtaiSovereignStreamAegis,
    DecapsulationSeed, ExperimentalSuiteAccess, MinimumPolicy, SigningSeed,
};

use crate::{
    ENVELOPE_AAD, MERKLE_AAD, SESSION_AAD, det_rng, standard_object_context, standard_rpc_context,
};

/// Expected exact wire size of a `0x0102` (`CTAI-Sovereign-Max-Frodo`) `0x01` signed `StE`
/// envelope carrying a `1,024 B` plaintext (`> 65,536 B`, requiring `-max_len=262144`).
pub const EXPECTED_FRODO_STE_1K_BYTES: usize = 79_001;

/// Expected exact wire size of a `0x0201` (`CTAI-Interop-XWing`) `0x01` signed `StE`
/// envelope carrying a `1,024 B` plaintext.
pub const EXPECTED_XWING_STE_1K_BYTES: usize = 5_665;

/// Summary counts and key wire sizes emitted by [`generate_all_seed_corpora`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedCorpusSummary {
    /// Total seed files written across all fuzz target directories.
    pub total_files: usize,
    /// Seed files written under `fuzz_envelope_parse/`.
    pub envelope_parse_files: usize,
    /// Seed files written under `fuzz_keys_and_tlv/`.
    pub keys_and_tlv_files: usize,
    /// Seed files written under `fuzz_session_channel/`.
    pub session_channel_files: usize,
    /// Seed files written under `fuzz_merkle_proof/`.
    pub merkle_proof_files: usize,
    /// Seed files written under `fuzz_plan_and_mutate/`.
    pub plan_and_mutate_files: usize,
    /// Byte size of the `0x0102` `1 KiB` signed `StE` envelope seed (`79,001 B`).
    pub frodo_ste_1k_bytes: usize,
    /// Byte size of the `0x0201` `1 KiB` signed `StE` envelope seed (`5,665 B`).
    pub xwing_ste_1k_bytes: usize,
    /// Byte size of the `0x0102` `CTAI-RCPT-v1` Malone-Lee receipt seed.
    pub frodo_receipt_bytes: usize,
    /// Byte size of the `0x0201` `CTAI-RCPT-v1` Malone-Lee receipt seed.
    pub xwing_receipt_bytes: usize,
}

fn write_seed(dir: &Path, name: &str, bytes: &[u8], counter: &mut usize) -> Result<(), String> {
    fs::create_dir_all(dir)
        .map_err(|e| format!("failed to create directory {}: {e}", dir.display()))?;
    let path = dir.join(name);
    fs::write(&path, bytes).map_err(|e| format!("failed to write seed {}: {e}", path.display()))?;
    *counter += 1;
    Ok(())
}

/// Deterministically generates valid wire seeds for all CTQC fuzz targets under `corpus_root`.
pub fn generate_all_seed_corpora(corpus_root: &Path) -> Result<SeedCorpusSummary, String> {
    let mut rng = det_rng(0x19).map_err(|e| format!("DRBG init failed: {e:?}"))?;

    let exp = ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let mut interop = MinimumPolicy::interop_xwing(1, &exp);
    interop.max_envelope_bytes = 1024 * 1024;
    let mut cnsa = MinimumPolicy::cnsa2_strict_opt_in(1, &exp);
    cnsa.max_envelope_bytes = 1024 * 1024;
    let mut sov = MinimumPolicy::sovereign_max(1, &exp);
    sov.max_envelope_bytes = 1024 * 1024;
    let mut hft = MinimumPolicy::sovereign_stream_hft(1, &exp);
    hft.max_envelope_bytes = 1024 * 1024;
    let prod_v1 = MinimumPolicy::production_v1_any(1);

    // Keys matching `fuzz_envelope_parse.rs` (`OnceLock` seeds 0x11..0x42, epoch 1).
    let xw_dk = ExpandedDecapsulationKey::from_seed(
        &DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x11u8; 64], 1),
    )
    .map_err(|e| format!("xw_dk expand: {e:?}"))?;
    let xw_dk2 = ExpandedDecapsulationKey::from_seed(
        &DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x19u8; 64], 1),
    )
    .map_err(|e| format!("xw_dk2 expand: {e:?}"))?;
    let xw_sig_seed = SigningSeed::<CtaiInteropXWing>::from_seed([0x12u8; 64], 1);
    let xw_sig_prep =
        PreparedSigningKey::from_seed(&xw_sig_seed).map_err(|e| format!("xw_sig: {e:?}"))?;
    let xw_vk = sig_keygen_from_seed(&xw_sig_seed).map_err(|e| format!("xw_vk: {e:?}"))?;

    let cnsa_dk = ExpandedDecapsulationKey::from_seed(
        &DecapsulationSeed::<Cnsa2Strict>::from_seed([0x21u8; 64], 1),
    )
    .map_err(|e| format!("cnsa_dk expand: {e:?}"))?;
    let cnsa_sig_seed = SigningSeed::<Cnsa2Strict>::from_seed([0x22u8; 64], 1);
    let cnsa_sig_prep =
        PreparedSigningKey::from_seed(&cnsa_sig_seed).map_err(|e| format!("cnsa_sig: {e:?}"))?;
    let cnsa_vk = sig_keygen_from_seed(&cnsa_sig_seed).map_err(|e| format!("cnsa_vk: {e:?}"))?;

    let frodo_dk = ExpandedDecapsulationKey::from_seed(
        &DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0x31u8; 64], 1),
    )
    .map_err(|e| format!("frodo_dk expand: {e:?}"))?
    .with_cached_frodo_matrix_a();
    let frodo_dk2 = ExpandedDecapsulationKey::from_seed(
        &DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0x39u8; 64], 1),
    )
    .map_err(|e| format!("frodo_dk2 expand: {e:?}"))?
    .with_cached_frodo_matrix_a();
    let frodo_sig_seed = SigningSeed::<CtaiSovereignMaxFrodo>::from_seed([0x32u8; 64], 1);
    let frodo_sig_prep =
        PreparedSigningKey::from_seed(&frodo_sig_seed).map_err(|e| format!("frodo_sig: {e:?}"))?;
    let frodo_vk = sig_keygen_from_seed(&frodo_sig_seed).map_err(|e| format!("frodo_vk: {e:?}"))?;

    let aegis_dk = ExpandedDecapsulationKey::from_seed(&DecapsulationSeed::<
        CtaiSovereignStreamAegis,
    >::from_seed([0x41u8; 64], 1))
    .map_err(|e| format!("aegis_dk expand: {e:?}"))?
    .with_cached_frodo_matrix_a();
    let aegis_sig_seed = SigningSeed::<CtaiSovereignStreamAegis>::from_seed([0x42u8; 64], 1);
    let aegis_sig_prep =
        PreparedSigningKey::from_seed(&aegis_sig_seed).map_err(|e| format!("aegis_sig: {e:?}"))?;

    let pt_1k = [0x5Au8; 1024];

    // -------------------------------------------------------------------------
    // 1. fuzz_envelope_parse/ (0x01, 0x02, 0x03, 0x04)
    // -------------------------------------------------------------------------
    let env_dir = corpus_root.join("fuzz_envelope_parse");
    let mut envelope_parse_files = 0usize;

    let frodo_unsigned_1k = seal_envelope(
        &mut rng,
        frodo_dk.encapsulation_key(),
        None,
        &pt_1k,
        ENVELOPE_AAD,
        &sov,
    )
    .map_err(|e| format!("seal frodo unsigned: {e:?}"))?;
    let frodo_ste_1k = seal_envelope_prepared(
        &mut rng,
        frodo_dk.encapsulation_key(),
        Some(&frodo_sig_prep),
        &pt_1k,
        ENVELOPE_AAD,
        &sov,
    )
    .map_err(|e| format!("seal frodo ste: {e:?}"))?;
    if frodo_ste_1k.len() != EXPECTED_FRODO_STE_1K_BYTES {
        return Err(format!(
            "unexpected 0x0102 1 KiB StE wire size: got {} expected {}",
            frodo_ste_1k.len(),
            EXPECTED_FRODO_STE_1K_BYTES
        ));
    }

    let xwing_unsigned_1k = seal_envelope(
        &mut rng,
        xw_dk.encapsulation_key(),
        None,
        &pt_1k,
        ENVELOPE_AAD,
        &interop,
    )
    .map_err(|e| format!("seal xwing unsigned: {e:?}"))?;
    let xwing_ste_1k = seal_envelope_prepared(
        &mut rng,
        xw_dk.encapsulation_key(),
        Some(&xw_sig_prep),
        &pt_1k,
        ENVELOPE_AAD,
        &interop,
    )
    .map_err(|e| format!("seal xwing ste: {e:?}"))?;
    if xwing_ste_1k.len() != EXPECTED_XWING_STE_1K_BYTES {
        return Err(format!(
            "unexpected 0x0201 1 KiB StE wire size: got {} expected {}",
            xwing_ste_1k.len(),
            EXPECTED_XWING_STE_1K_BYTES
        ));
    }

    let cnsa_unsigned = seal_envelope(
        &mut rng,
        cnsa_dk.encapsulation_key(),
        None,
        b"ctqc-cnsa-unsigned-seed",
        ENVELOPE_AAD,
        &cnsa,
    )
    .map_err(|e| format!("seal cnsa unsigned: {e:?}"))?;
    let cnsa_ste = seal_envelope_prepared(
        &mut rng,
        cnsa_dk.encapsulation_key(),
        Some(&cnsa_sig_prep),
        b"ctqc-cnsa-ste-seed",
        ENVELOPE_AAD,
        &cnsa,
    )
    .map_err(|e| format!("seal cnsa ste: {e:?}"))?;

    let aegis_unsigned = seal_envelope(
        &mut rng,
        aegis_dk.encapsulation_key(),
        None,
        b"ctqc-aegis-unsigned-seed",
        ENVELOPE_AAD,
        &hft,
    )
    .map_err(|e| format!("seal aegis unsigned: {e:?}"))?;
    let aegis_ste = seal_envelope_prepared(
        &mut rng,
        aegis_dk.encapsulation_key(),
        Some(&aegis_sig_prep),
        b"ctqc-aegis-ste-seed",
        ENVELOPE_AAD,
        &hft,
    )
    .map_err(|e| format!("seal aegis ste: {e:?}"))?;

    write_seed(
        &env_dir,
        "01_single_0102_unsigned_1k.bin",
        &frodo_unsigned_1k,
        &mut envelope_parse_files,
    )?;
    write_seed(
        &env_dir,
        "01_single_0102_ste_79001b.bin",
        &frodo_ste_1k,
        &mut envelope_parse_files,
    )?;
    write_seed(
        &env_dir,
        "01_single_0201_unsigned_1k.bin",
        &xwing_unsigned_1k,
        &mut envelope_parse_files,
    )?;
    write_seed(
        &env_dir,
        "01_single_0201_ste_5665b.bin",
        &xwing_ste_1k,
        &mut envelope_parse_files,
    )?;
    write_seed(
        &env_dir,
        "01_single_0301_unsigned.bin",
        &cnsa_unsigned,
        &mut envelope_parse_files,
    )?;
    write_seed(
        &env_dir,
        "01_single_0301_ste.bin",
        &cnsa_ste,
        &mut envelope_parse_files,
    )?;
    write_seed(
        &env_dir,
        "01_single_0114_unsigned.bin",
        &aegis_unsigned,
        &mut envelope_parse_files,
    )?;
    write_seed(
        &env_dir,
        "01_single_0114_ste.bin",
        &aegis_ste,
        &mut envelope_parse_files,
    )?;

    // 0x02 MultiRecip (RoutingHint & Anonymous across 0x0201 and 0x0102)
    let multi_xw_hint_ste = seal_multi_recipient_prepared(
        &mut rng,
        &[xw_dk.encapsulation_key(), xw_dk2.encapsulation_key()],
        RecipientMode::RoutingHint,
        Some(&xw_sig_prep),
        b"ctqc-multi-hint-ste-seed",
        ENVELOPE_AAD,
        &interop,
    )
    .map_err(|e| format!("seal multi xw hint ste: {e:?}"))?;
    let multi_xw_anon = seal_multi_recipient(
        &mut rng,
        &[xw_dk.encapsulation_key(), xw_dk2.encapsulation_key()],
        RecipientMode::Anonymous,
        None,
        b"ctqc-multi-anon-seed",
        ENVELOPE_AAD,
        &interop,
    )
    .map_err(|e| format!("seal multi xw anon: {e:?}"))?;
    let multi_frodo_hint = seal_multi_recipient_prepared(
        &mut rng,
        &[frodo_dk.encapsulation_key(), frodo_dk2.encapsulation_key()],
        RecipientMode::RoutingHint,
        Some(&frodo_sig_prep),
        b"ctqc-multi-frodo-hint-ste",
        ENVELOPE_AAD,
        &sov,
    )
    .map_err(|e| format!("seal multi frodo hint: {e:?}"))?;
    let multi_frodo_anon = seal_multi_recipient(
        &mut rng,
        &[frodo_dk.encapsulation_key(), frodo_dk2.encapsulation_key()],
        RecipientMode::Anonymous,
        None,
        b"ctqc-multi-frodo-anon",
        ENVELOPE_AAD,
        &sov,
    )
    .map_err(|e| format!("seal multi frodo anon: {e:?}"))?;

    write_seed(
        &env_dir,
        "02_multi_0201_routing_hint_ste.bin",
        &multi_xw_hint_ste,
        &mut envelope_parse_files,
    )?;
    write_seed(
        &env_dir,
        "02_multi_0201_anonymous.bin",
        &multi_xw_anon,
        &mut envelope_parse_files,
    )?;
    write_seed(
        &env_dir,
        "02_multi_0102_routing_hint_ste.bin",
        &multi_frodo_hint,
        &mut envelope_parse_files,
    )?;
    write_seed(
        &env_dir,
        "02_multi_0102_anonymous.bin",
        &multi_frodo_anon,
        &mut envelope_parse_files,
    )?;

    // 0x03 Signed (attached & detached across 0x0201, 0x0102, 0x0301)
    let sig_xw_att = sign_envelope_prepared(
        &mut rng,
        &xw_sig_prep,
        b"ctqc-signed-attached-seed",
        ENVELOPE_AAD,
        false,
        &interop,
    )
    .map_err(|e| format!("sign xw att: {e:?}"))?;
    let sig_xw_det = sign_envelope_prepared(
        &mut rng,
        &xw_sig_prep,
        b"detached",
        ENVELOPE_AAD,
        true,
        &interop,
    )
    .map_err(|e| format!("sign xw det: {e:?}"))?;
    let sig_frodo_att = sign_envelope_prepared(
        &mut rng,
        &frodo_sig_prep,
        b"ctqc-signed-frodo-attached",
        ENVELOPE_AAD,
        false,
        &sov,
    )
    .map_err(|e| format!("sign frodo att: {e:?}"))?;
    let sig_frodo_det = sign_envelope_prepared(
        &mut rng,
        &frodo_sig_prep,
        b"detached",
        ENVELOPE_AAD,
        true,
        &sov,
    )
    .map_err(|e| format!("sign frodo det: {e:?}"))?;
    let sig_cnsa_att = sign_envelope_prepared(
        &mut rng,
        &cnsa_sig_prep,
        b"ctqc-signed-cnsa-attached",
        ENVELOPE_AAD,
        false,
        &cnsa,
    )
    .map_err(|e| format!("sign cnsa att: {e:?}"))?;

    write_seed(
        &env_dir,
        "03_signed_0201_attached.bin",
        &sig_xw_att,
        &mut envelope_parse_files,
    )?;
    write_seed(
        &env_dir,
        "03_signed_0201_detached.bin",
        &sig_xw_det,
        &mut envelope_parse_files,
    )?;
    write_seed(
        &env_dir,
        "03_signed_0102_attached.bin",
        &sig_frodo_att,
        &mut envelope_parse_files,
    )?;
    write_seed(
        &env_dir,
        "03_signed_0102_detached.bin",
        &sig_frodo_det,
        &mut envelope_parse_files,
    )?;
    write_seed(
        &env_dir,
        "03_signed_0301_attached.bin",
        &sig_cnsa_att,
        &mut envelope_parse_files,
    )?;

    // 0x04 StreamChunk (multi-chunk non-final + final across 0x0201, 0x0102, 0x0301)
    let mut xw_sealer =
        StreamSealer::new(&mut rng, xw_dk.encapsulation_key(), ENVELOPE_AAD, &interop)
            .map_err(|e| format!("xw stream new: {e:?}"))?;
    let xw_chunk0 = xw_sealer
        .seal_chunk(&mut rng, b"stream-chunk-0-nonfinal", false)
        .map_err(|e| format!("xw chunk0: {e:?}"))?;
    let xw_chunk1 = xw_sealer
        .seal_chunk(&mut rng, b"stream-chunk-1-final", true)
        .map_err(|e| format!("xw chunk1: {e:?}"))?;

    let mut frodo_sealer =
        StreamSealer::new(&mut rng, frodo_dk.encapsulation_key(), ENVELOPE_AAD, &sov)
            .map_err(|e| format!("frodo stream new: {e:?}"))?;
    let frodo_chunk0 = frodo_sealer
        .seal_chunk(&mut rng, b"frodo-stream-chunk-0-nonfinal", false)
        .map_err(|e| format!("frodo chunk0: {e:?}"))?;
    let frodo_chunk1 = frodo_sealer
        .seal_chunk(&mut rng, b"frodo-stream-chunk-1-final", true)
        .map_err(|e| format!("frodo chunk1: {e:?}"))?;

    let mut cnsa_sealer =
        StreamSealer::new(&mut rng, cnsa_dk.encapsulation_key(), ENVELOPE_AAD, &cnsa)
            .map_err(|e| format!("cnsa stream new: {e:?}"))?;
    let cnsa_chunk0 = cnsa_sealer
        .seal_chunk(&mut rng, b"cnsa-stream-chunk-0-final", true)
        .map_err(|e| format!("cnsa chunk0: {e:?}"))?;

    write_seed(
        &env_dir,
        "04_stream_0201_chunk0_nonfinal.bin",
        &xw_chunk0,
        &mut envelope_parse_files,
    )?;
    write_seed(
        &env_dir,
        "04_stream_0201_chunk1_final.bin",
        &xw_chunk1,
        &mut envelope_parse_files,
    )?;
    write_seed(
        &env_dir,
        "04_stream_0102_chunk0_nonfinal.bin",
        &frodo_chunk0,
        &mut envelope_parse_files,
    )?;
    write_seed(
        &env_dir,
        "04_stream_0102_chunk1_final.bin",
        &frodo_chunk1,
        &mut envelope_parse_files,
    )?;
    write_seed(
        &env_dir,
        "04_stream_0301_chunk0_final.bin",
        &cnsa_chunk0,
        &mut envelope_parse_files,
    )?;

    // -------------------------------------------------------------------------
    // 2. fuzz_keys_and_tlv/ (keys, TLVs, CTAI-CTX-v1, CTAI-RCPT-v1)
    // -------------------------------------------------------------------------
    let keys_dir = corpus_root.join("fuzz_keys_and_tlv");
    let mut keys_and_tlv_files = 0usize;

    let canonical_tlv = encode_tlvs(&[
        TlvEntry {
            tag: 0x0001,
            value: vec![0xAA, 0xBB],
        },
        TlvEntry {
            tag: 0x0042,
            value: vec![0x11; 16],
        },
    ])
    .map_err(|e| format!("encode_tlvs: {e:?}"))?;

    let ctx_obj = standard_object_context("tenant-alpha")
        .map_err(|e| format!("standard_object_context: {e:?}"))?;
    let ctx_obj_aad = ctx_obj
        .to_canonical_aad()
        .map_err(|e| format!("ctx_obj to_canonical_aad: {e:?}"))?;
    let parsed_ctx_obj = ExpectedContext::from_canonical_aad(&ctx_obj_aad)
        .map_err(|e| format!("ctx_obj roundtrip: {e:?}"))?;
    if parsed_ctx_obj != ctx_obj {
        return Err(String::from(
            "CTAI-CTX-v1 object context roundtrip mismatch",
        ));
    }

    let ctx_rpc = standard_rpc_context("tenant-alpha", 1_750_000_000, 1_750_003_600)
        .map_err(|e| format!("standard_rpc_context: {e:?}"))?;
    let ctx_rpc_aad = ctx_rpc
        .to_canonical_aad()
        .map_err(|e| format!("ctx_rpc to_canonical_aad: {e:?}"))?;
    let parsed_ctx_rpc = ExpectedContext::from_canonical_aad(&ctx_rpc_aad)
        .map_err(|e| format!("ctx_rpc roundtrip: {e:?}"))?;
    if parsed_ctx_rpc != ctx_rpc {
        return Err(String::from("CTAI-CTX-v1 RPC context roundtrip mismatch"));
    }

    // Generate authentic CTAI-RCPT-v1 Malone-Lee non-repudiation receipts (0x0102 & 0x0201)
    let auth_obj_frodo = seal_authenticated_object_prepared(
        &mut rng,
        frodo_dk.encapsulation_key(),
        &frodo_sig_prep,
        &pt_1k,
        &ctx_obj,
        &prod_v1,
    )
    .map_err(|e| format!("seal_authenticated_object frodo: {e:?}"))?;
    let (opened_frodo_pt, frodo_rcpt) = open_authenticated_object_expanded_with_receipt(
        &frodo_dk,
        &frodo_vk,
        &auth_obj_frodo,
        &ctx_obj,
        &prod_v1,
    )
    .map_err(|e| format!("open_authenticated_object frodo receipt: {e:?}"))?;
    let frodo_rcpt_bytes = frodo_rcpt
        .to_bytes()
        .map_err(|e| format!("frodo receipt to_bytes: {e:?}"))?;
    let frodo_rcpt_parsed =
        SteNonRepudiationReceipt::<CtaiSovereignMaxFrodo>::from_bytes(&frodo_rcpt_bytes)
            .map_err(|e| format!("frodo receipt from_bytes: {e:?}"))?;
    verify_ste_receipt(
        &frodo_rcpt_parsed,
        &frodo_vk,
        frodo_dk.encapsulation_key(),
        &opened_frodo_pt,
        &ctx_obj,
        &prod_v1,
    )
    .map_err(|e| format!("verify frodo receipt: {e:?}"))?;

    let auth_obj_xw = seal_authenticated_object_prepared(
        &mut rng,
        xw_dk.encapsulation_key(),
        &xw_sig_prep,
        &pt_1k,
        &ctx_obj,
        &prod_v1,
    )
    .map_err(|e| format!("seal_authenticated_object xw: {e:?}"))?;
    let (opened_xw_pt, xw_rcpt) = open_authenticated_object_expanded_with_receipt(
        &xw_dk,
        &xw_vk,
        &auth_obj_xw,
        &ctx_obj,
        &prod_v1,
    )
    .map_err(|e| format!("open_authenticated_object xw receipt: {e:?}"))?;
    let xwing_rcpt_bytes = xw_rcpt
        .to_bytes()
        .map_err(|e| format!("xw receipt to_bytes: {e:?}"))?;
    let xw_rcpt_parsed =
        SteNonRepudiationReceipt::<CtaiInteropXWing>::from_bytes(&xwing_rcpt_bytes)
            .map_err(|e| format!("xw receipt from_bytes: {e:?}"))?;
    verify_ste_receipt(
        &xw_rcpt_parsed,
        &xw_vk,
        xw_dk.encapsulation_key(),
        &opened_xw_pt,
        &ctx_obj,
        &prod_v1,
    )
    .map_err(|e| format!("verify xw receipt: {e:?}"))?;

    write_seed(
        &keys_dir,
        "tlv_canonical.bin",
        &canonical_tlv,
        &mut keys_and_tlv_files,
    )?;
    write_seed(
        &keys_dir,
        "ctx_v1_object.bin",
        &ctx_obj_aad,
        &mut keys_and_tlv_files,
    )?;
    write_seed(
        &keys_dir,
        "ctx_v1_rpc_bounded.bin",
        &ctx_rpc_aad,
        &mut keys_and_tlv_files,
    )?;
    write_seed(
        &keys_dir,
        "rcpt_v1_0102.bin",
        &frodo_rcpt_bytes,
        &mut keys_and_tlv_files,
    )?;
    write_seed(
        &keys_dir,
        "rcpt_v1_0201.bin",
        &xwing_rcpt_bytes,
        &mut keys_and_tlv_files,
    )?;
    write_seed(
        &keys_dir,
        "ek_0102.bin",
        frodo_dk.encapsulation_key().as_wire_bytes(),
        &mut keys_and_tlv_files,
    )?;
    write_seed(
        &keys_dir,
        "vk_0102.bin",
        frodo_vk.as_wire_bytes(),
        &mut keys_and_tlv_files,
    )?;
    write_seed(
        &keys_dir,
        "ek_0201.bin",
        xw_dk.encapsulation_key().as_wire_bytes(),
        &mut keys_and_tlv_files,
    )?;
    write_seed(
        &keys_dir,
        "vk_0201.bin",
        xw_vk.as_wire_bytes(),
        &mut keys_and_tlv_files,
    )?;
    write_seed(
        &keys_dir,
        "ek_0301.bin",
        cnsa_dk.encapsulation_key().as_wire_bytes(),
        &mut keys_and_tlv_files,
    )?;
    write_seed(
        &keys_dir,
        "vk_0301.bin",
        cnsa_vk.as_wire_bytes(),
        &mut keys_and_tlv_files,
    )?;
    if let Some(hdr16) = frodo_ste_1k.get(..16) {
        write_seed(
            &keys_dir,
            "header_0102_ste.bin",
            hdr16,
            &mut keys_and_tlv_files,
        )?;
    }

    // -------------------------------------------------------------------------
    // 3. fuzz_session_channel/ (0x05 handshake init/ack, data frames, PQ PCS rekey, ops)
    // -------------------------------------------------------------------------
    let sess_dir = corpus_root.join("fuzz_session_channel");
    let mut session_channel_files = 0usize;

    let sess_xw_dk = ExpandedDecapsulationKey::from_seed(
        &DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x51u8; 64], 1),
    )
    .map_err(|e| format!("sess_xw_dk: {e:?}"))?;
    let sess_aegis_dk = ExpandedDecapsulationKey::from_seed(&DecapsulationSeed::<
        CtaiSovereignStreamAegis,
    >::from_seed([0x52u8; 64], 1))
    .map_err(|e| format!("sess_aegis_dk: {e:?}"))?
    .with_cached_frodo_matrix_a();

    let (pend_xw, ch_xw) = SessionChannel::<CtaiInteropXWing>::initiate(
        &mut rng,
        sess_xw_dk.encapsulation_key(),
        SESSION_AAD,
        &interop,
    )
    .map_err(|e| format!("sess xw initiate: {e:?}"))?;
    let (mut srv_xw, sf_xw) = SessionChannel::<CtaiInteropXWing>::accept_expanded(
        &mut rng,
        &sess_xw_dk,
        &ch_xw,
        SESSION_AAD,
        &interop,
    )
    .map_err(|e| format!("sess xw accept: {e:?}"))?;
    let mut cli_xw = pend_xw
        .finish(&sf_xw)
        .map_err(|e| format!("sess xw finish: {e:?}"))?;
    let xw_data_frame = cli_xw
        .seal_frame(b"ctqc-session-0201-data-frame-seed")
        .map_err(|e| format!("sess xw seal_frame: {e:?}"))?;
    let _ = srv_xw
        .open_frame(&xw_data_frame)
        .map_err(|e| format!("sess xw open_frame: {e:?}"))?;
    let (_pend_rk_xw, rk_wire_xw) = cli_xw
        .initiate_pq_rekey(&mut rng, sess_xw_dk.encapsulation_key(), &interop)
        .map_err(|e| format!("sess xw rekey: {e:?}"))?;

    let (pend_ag, ch_ag) = SessionChannel::<CtaiSovereignStreamAegis>::initiate(
        &mut rng,
        sess_aegis_dk.encapsulation_key(),
        SESSION_AAD,
        &hft,
    )
    .map_err(|e| format!("sess aegis initiate: {e:?}"))?;
    let (mut srv_ag, sf_ag) = SessionChannel::<CtaiSovereignStreamAegis>::accept_expanded(
        &mut rng,
        &sess_aegis_dk,
        &ch_ag,
        SESSION_AAD,
        &hft,
    )
    .map_err(|e| format!("sess aegis accept: {e:?}"))?;
    let mut cli_ag = pend_ag
        .finish(&sf_ag)
        .map_err(|e| format!("sess aegis finish: {e:?}"))?;
    let ag_data_frame = cli_ag
        .seal_frame(b"ctqc-session-0114-data-frame-seed")
        .map_err(|e| format!("sess aegis seal_frame: {e:?}"))?;
    let _ = srv_ag
        .open_frame(&ag_data_frame)
        .map_err(|e| format!("sess aegis open_frame: {e:?}"))?;
    let (_pend_rk_ag, rk_wire_ag) = cli_ag
        .initiate_pq_rekey(&mut rng, sess_aegis_dk.encapsulation_key(), &hft)
        .map_err(|e| format!("sess aegis rekey: {e:?}"))?;

    let mut ch_xw_seed = Vec::with_capacity(1 + ch_xw.len());
    ch_xw_seed.push(0x00);
    ch_xw_seed.extend_from_slice(&ch_xw);

    let mut ch_ag_seed = Vec::with_capacity(1 + ch_ag.len());
    ch_ag_seed.push(0x00);
    ch_ag_seed.extend_from_slice(&ch_ag);

    let mut sf_xw_seed = Vec::with_capacity(1 + sf_xw.len());
    sf_xw_seed.push(0x01);
    sf_xw_seed.extend_from_slice(&sf_xw);

    let mut sf_ag_seed = Vec::with_capacity(1 + sf_ag.len());
    sf_ag_seed.push(0x01);
    sf_ag_seed.extend_from_slice(&sf_ag);

    let mut ops_xw_seed = Vec::with_capacity(129);
    ops_xw_seed.push(0x02);
    for i in 0u8..128 {
        ops_xw_seed.push(i.wrapping_mul(29).wrapping_add(7));
    }

    let mut ops_ag_seed = Vec::with_capacity(129);
    ops_ag_seed.push(0x03);
    for i in 0u8..128 {
        ops_ag_seed.push(i.wrapping_mul(37).wrapping_add(11));
    }

    write_seed(
        &sess_dir,
        "05_session_0201_client_hello.bin",
        &ch_xw_seed,
        &mut session_channel_files,
    )?;
    write_seed(
        &sess_dir,
        "05_session_0114_client_hello.bin",
        &ch_ag_seed,
        &mut session_channel_files,
    )?;
    write_seed(
        &sess_dir,
        "05_session_0201_server_finish.bin",
        &sf_xw_seed,
        &mut session_channel_files,
    )?;
    write_seed(
        &sess_dir,
        "05_session_0114_server_finish.bin",
        &sf_ag_seed,
        &mut session_channel_files,
    )?;
    write_seed(
        &sess_dir,
        "05_session_0201_data_frame_raw.bin",
        &xw_data_frame,
        &mut session_channel_files,
    )?;
    write_seed(
        &sess_dir,
        "05_session_0114_data_frame_raw.bin",
        &ag_data_frame,
        &mut session_channel_files,
    )?;
    write_seed(
        &sess_dir,
        "05_session_0201_rekey_ctrl_raw.bin",
        &rk_wire_xw,
        &mut session_channel_files,
    )?;
    write_seed(
        &sess_dir,
        "05_session_0114_rekey_ctrl_raw.bin",
        &rk_wire_ag,
        &mut session_channel_files,
    )?;
    write_seed(
        &sess_dir,
        "05_session_0201_ops_deep.bin",
        &ops_xw_seed,
        &mut session_channel_files,
    )?;
    write_seed(
        &sess_dir,
        "05_session_0114_ops_deep.bin",
        &ops_ag_seed,
        &mut session_channel_files,
    )?;

    // -------------------------------------------------------------------------
    // 4. fuzz_merkle_proof/ (0x07 header + inclusion proofs)
    // -------------------------------------------------------------------------
    let merkle_dir = corpus_root.join("fuzz_merkle_proof");
    let mut merkle_proof_files = 0usize;

    let mk_xw_prep =
        PreparedSigningKey::from_seed(&SigningSeed::<CtaiInteropXWing>::from_seed([0x71u8; 64], 1))
            .map_err(|e| format!("mk_xw_prep: {e:?}"))?;
    let mk_frodo_prep = PreparedSigningKey::from_seed(
        &SigningSeed::<CtaiSovereignMaxFrodo>::from_seed([0x72u8; 64], 1),
    )
    .map_err(|e| format!("mk_frodo_prep: {e:?}"))?;

    let mk_msgs: [&[u8]; 5] = [b"leaf0", b"leaf1", b"leaf2", b"leaf3", b"leaf4"];
    let mk_batch_xw =
        sign_merkle_batch_prepared(&mut rng, &mk_xw_prep, &mk_msgs, MERKLE_AAD, &interop)
            .map_err(|e| format!("sign_merkle_batch xw: {e:?}"))?;
    let mk_batch_frodo =
        sign_merkle_batch_prepared(&mut rng, &mk_frodo_prep, &mk_msgs, MERKLE_AAD, &sov)
            .map_err(|e| format!("sign_merkle_batch frodo: {e:?}"))?;

    let mk_xw_proof0 = mk_batch_xw
        .extract_proof(0)
        .and_then(|p| p.to_bytes())
        .map_err(|e| format!("mk xw proof0: {e:?}"))?;
    let mk_xw_proof4 = mk_batch_xw
        .extract_proof(4)
        .and_then(|p| p.to_bytes())
        .map_err(|e| format!("mk xw proof4: {e:?}"))?;
    let mk_frodo_proof0 = mk_batch_frodo
        .extract_proof(0)
        .and_then(|p| p.to_bytes())
        .map_err(|e| format!("mk frodo proof0: {e:?}"))?;

    write_seed(
        &merkle_dir,
        "07_merkle_0201_header.bin",
        mk_batch_xw.header_wire(),
        &mut merkle_proof_files,
    )?;
    write_seed(
        &merkle_dir,
        "07_merkle_0102_header.bin",
        mk_batch_frodo.header_wire(),
        &mut merkle_proof_files,
    )?;
    write_seed(
        &merkle_dir,
        "07_merkle_0201_proof_leaf0.bin",
        &mk_xw_proof0,
        &mut merkle_proof_files,
    )?;
    write_seed(
        &merkle_dir,
        "07_merkle_0201_proof_leaf4.bin",
        &mk_xw_proof4,
        &mut merkle_proof_files,
    )?;
    write_seed(
        &merkle_dir,
        "07_merkle_0102_proof_leaf0.bin",
        &mk_frodo_proof0,
        &mut merkle_proof_files,
    )?;

    // -------------------------------------------------------------------------
    // 5. fuzz_plan_and_mutate/ (structured Arbitrary plan seeds for all 11 families)
    // -------------------------------------------------------------------------
    let plan_dir = corpus_root.join("fuzz_plan_and_mutate");
    let mut plan_and_mutate_files = 0usize;

    for family_idx in 0u8..11 {
        for sovereign_flag in 0u8..2 {
            let mut plan_bytes = Vec::with_capacity(48);
            // Leading bytes steer arbitrary::Unstructured into distinct families, suites, and ops.
            plan_bytes.push(family_idx);
            plan_bytes.push(sovereign_flag);
            plan_bytes.push(family_idx & 1);
            for step in 0u8..45 {
                plan_bytes.push(
                    step.wrapping_mul(19)
                        .wrapping_add(family_idx.wrapping_mul(7))
                        .wrapping_add(sovereign_flag),
                );
            }
            let name = format!("plan_family{family_idx}_suite{sovereign_flag}.bin");
            write_seed(&plan_dir, &name, &plan_bytes, &mut plan_and_mutate_files)?;
        }
    }

    let total_files = envelope_parse_files
        + keys_and_tlv_files
        + session_channel_files
        + merkle_proof_files
        + plan_and_mutate_files;

    Ok(SeedCorpusSummary {
        total_files,
        envelope_parse_files,
        keys_and_tlv_files,
        session_channel_files,
        merkle_proof_files,
        plan_and_mutate_files,
        frodo_ste_1k_bytes: frodo_ste_1k.len(),
        xwing_ste_1k_bytes: xwing_ste_1k.len(),
        frodo_receipt_bytes: frodo_rcpt_bytes.len(),
        xwing_receipt_bytes: xwing_rcpt_bytes.len(),
    })
}
