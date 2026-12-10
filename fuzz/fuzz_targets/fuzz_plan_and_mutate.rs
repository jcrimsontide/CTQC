#![no_main]
#![forbid(unsafe_code)]

use std::sync::OnceLock;

use arbitrary::{Arbitrary, Unstructured};
use ctai_aead::{FLIGHTDECK_NONCE_BYTES, FLIGHTDECK_TAG_BYTES, FlightDeckSession};
use ctai_combiners::{
    ExpandedDecapsulationKey, PreparedSigningKey, SigDomain, buff_sign_prepared, buff_verify,
    sig_keygen_from_seed,
};
use ctai_envelope::{
    AtomicStreamOpener, BoundedMemorySink, ExpectedContext, MIN_ARCHIVE_CHUNK_BYTES, RecipientMode,
    SealedArchive, SeekableArchiveReader, SessionChannel, StagedSink, SteNonRepudiationReceipt,
    StreamSealer, inspect_header_untrusted, open_anonymous_object_expanded,
    open_authenticated_object_expanded, open_authenticated_object_expanded_with_receipt,
    open_multi_recipient_expanded, open_padded_authenticated_object_expanded, padme_pad,
    padme_unpad, seal_authenticated_object_prepared, seal_multi_recipient,
    seal_multi_recipient_prepared, seal_padded_authenticated_object_prepared,
    seal_seekable_archive_prepared, sign_envelope_prepared, verify_chunk_proof_public,
    verify_chunk_proof_with_pinned_root, verify_signed_envelope, verify_ste_receipt,
};
use ctai_fuzz::{
    ENVELOPE_AAD, SESSION_AAD, det_rng, standard_object_context, standard_rpc_context,
};
use ctai_primitives::{
    CtaiError, CtaiInteropXWing, CtaiSovereignMaxFrodo, DecapsulationSeed, ExperimentalSuiteAccess,
    MinimumPolicy, SigningSeed, SuiteId, VerifyingKey,
};
use libfuzzer_sys::fuzz_target;

#[derive(Debug, Clone, Copy, Arbitrary)]
enum ObjectFamily {
    SingleRecipStE,
    MultiRecip,
    Signed,
    AtomicStream,
    SteReceipt,
    CanonicalContext,
    SessionChannel,
    SeekableArchive,
    Padme,
    FlightDeck,
    BuffSignature,
}

#[derive(Debug, Clone, Copy, Arbitrary)]
enum MutationOp {
    BitFlip {
        offset_ratio: u16,
        bit: u8,
    },
    ByteSplice {
        offset_ratio: u16,
        bytes: [u8; 8],
        len: u8,
    },
    Truncate {
        keep_ratio: u16,
    },
    AppendTrailing {
        bytes: [u8; 8],
        len: u8,
    },
    EpochBump {
        delta: i16,
    },
    FlagToggle {
        mask: u16,
    },
    ContextTenantSwap,
    ChunkReorder,
    EarlyFinish,
    WrongSuite,
}

#[derive(Debug, Arbitrary)]
struct FuzzPlan {
    family: ObjectFamily,
    use_sovereign_frodo: bool,
    use_alt_variant: bool,
    stream_chunk_selector: u8,
    ops: Vec<MutationOp>,
}

struct PlanFixtures {
    xw_dk: ExpandedDecapsulationKey<CtaiInteropXWing>,
    xw_vk: VerifyingKey<CtaiInteropXWing>,
    frodo_dk: ExpandedDecapsulationKey<CtaiSovereignMaxFrodo>,
    frodo_vk: VerifyingKey<CtaiSovereignMaxFrodo>,

    ctx_valid: ExpectedContext,
    ctx_wrong_tenant: ExpectedContext,
    ctx_valid_bytes: Vec<u8>,
    ctx_rpc_bytes: Vec<u8>,

    pt_1k: Vec<u8>,
    ste_xw: Vec<u8>,
    ste_frodo: Vec<u8>,
    rcpt_xw_bytes: Vec<u8>,
    rcpt_frodo_bytes: Vec<u8>,

    multi_xw_hint_ste: Vec<u8>,
    multi_xw_anon: Vec<u8>,
    multi_frodo_hint_ste: Vec<u8>,
    multi_frodo_anon: Vec<u8>,

    signed_xw_att: Vec<u8>,
    signed_xw_det: Vec<u8>,
    signed_frodo_att: Vec<u8>,
    signed_frodo_det: Vec<u8>,

    stream_xw_chunks: [Vec<u8>; 3],
    stream_frodo_chunks: [Vec<u8>; 3],
    stream_expected_pt: Vec<u8>,

    // M5 fixtures: 0x08 SeekableArchive, PADMÉ, FlightDeck, and Sandwich BUFF
    archive_pt: Vec<u8>,
    archive_xw_signed: SealedArchive,
    archive_xw_unsigned: SealedArchive,
    padme_raw: Vec<u8>,
    padme_obj_xw: Vec<u8>,
    padme_obj_frodo: Vec<u8>,
    flightdeck_key: [u8; 32],
    flightdeck_nonce: [u8; FLIGHTDECK_NONCE_BYTES],
    flightdeck_ct: Vec<u8>,
    flightdeck_tag: [u8; FLIGHTDECK_TAG_BYTES],
    buff_sig_xw: Vec<u8>,
    buff_sig_frodo: Vec<u8>,
}

fn fixtures() -> Option<&'static PlanFixtures> {
    static FIX: OnceLock<Option<PlanFixtures>> = OnceLock::new();
    FIX.get_or_init(|| {
        let mut rng = det_rng(0x5A).ok()?;
        let exp = ExperimentalSuiteAccess::acknowledge_non_v1_profile();
        let prod_v1 = MinimumPolicy::production_v1_any(1);
        let interop = MinimumPolicy::interop_xwing(1, &exp);
        let sov = MinimumPolicy::sovereign_max(1, &exp);

        let xw_dk = ExpandedDecapsulationKey::from_seed(
            &DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x11u8; 64], 1),
        )
        .ok()?;
        let xw_dk2 = ExpandedDecapsulationKey::from_seed(
            &DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x19u8; 64], 1),
        )
        .ok()?;
        let xw_sig_seed = SigningSeed::<CtaiInteropXWing>::from_seed([0x12u8; 64], 1);
        let xw_sig_prep = PreparedSigningKey::from_seed(&xw_sig_seed).ok()?;
        let xw_vk = sig_keygen_from_seed(&xw_sig_seed).ok()?;

        let frodo_dk = ExpandedDecapsulationKey::from_seed(&DecapsulationSeed::<
            CtaiSovereignMaxFrodo,
        >::from_seed([0x31u8; 64], 1))
        .ok()?
        .with_cached_frodo_matrix_a();
        let frodo_dk2 = ExpandedDecapsulationKey::from_seed(&DecapsulationSeed::<
            CtaiSovereignMaxFrodo,
        >::from_seed([0x39u8; 64], 1))
        .ok()?
        .with_cached_frodo_matrix_a();
        let frodo_sig_seed = SigningSeed::<CtaiSovereignMaxFrodo>::from_seed([0x32u8; 64], 1);
        let frodo_sig_prep = PreparedSigningKey::from_seed(&frodo_sig_seed).ok()?;
        let frodo_vk = sig_keygen_from_seed(&frodo_sig_seed).ok()?;

        let ctx_valid = standard_object_context("tenant-alpha").ok()?;
        let ctx_wrong_tenant = standard_object_context("tenant-evil").ok()?;
        let ctx_valid_bytes = ctx_valid.to_canonical_aad().ok()?;
        let ctx_rpc_bytes = standard_rpc_context("tenant-alpha", 1_750_000_000, 1_750_003_600)
            .ok()?
            .to_canonical_aad()
            .ok()?;

        let pt_1k = vec![0x5Au8; 1024];

        let ste_xw = seal_authenticated_object_prepared(
            &mut rng,
            xw_dk.encapsulation_key(),
            &xw_sig_prep,
            &pt_1k,
            &ctx_valid,
            &prod_v1,
        )
        .ok()?;
        let (_, rcpt_xw) = open_authenticated_object_expanded_with_receipt(
            &xw_dk, &xw_vk, &ste_xw, &ctx_valid, &prod_v1,
        )
        .ok()?;
        let rcpt_xw_bytes = rcpt_xw.to_bytes().ok()?;

        let ste_frodo = seal_authenticated_object_prepared(
            &mut rng,
            frodo_dk.encapsulation_key(),
            &frodo_sig_prep,
            &pt_1k,
            &ctx_valid,
            &prod_v1,
        )
        .ok()?;
        let (_, rcpt_frodo) = open_authenticated_object_expanded_with_receipt(
            &frodo_dk, &frodo_vk, &ste_frodo, &ctx_valid, &prod_v1,
        )
        .ok()?;
        let rcpt_frodo_bytes = rcpt_frodo.to_bytes().ok()?;

        let multi_xw_hint_ste = seal_multi_recipient_prepared(
            &mut rng,
            &[xw_dk.encapsulation_key(), xw_dk2.encapsulation_key()],
            RecipientMode::RoutingHint,
            Some(&xw_sig_prep),
            b"plan-multi-hint-ste",
            ENVELOPE_AAD,
            &interop,
        )
        .ok()?;
        let multi_xw_anon = seal_multi_recipient(
            &mut rng,
            &[xw_dk.encapsulation_key(), xw_dk2.encapsulation_key()],
            RecipientMode::Anonymous,
            None,
            b"plan-multi-anon",
            ENVELOPE_AAD,
            &interop,
        )
        .ok()?;
        let multi_frodo_hint_ste = seal_multi_recipient_prepared(
            &mut rng,
            &[frodo_dk.encapsulation_key(), frodo_dk2.encapsulation_key()],
            RecipientMode::RoutingHint,
            Some(&frodo_sig_prep),
            b"plan-multi-frodo-hint",
            ENVELOPE_AAD,
            &sov,
        )
        .ok()?;
        let multi_frodo_anon = seal_multi_recipient(
            &mut rng,
            &[frodo_dk.encapsulation_key(), frodo_dk2.encapsulation_key()],
            RecipientMode::Anonymous,
            None,
            b"plan-multi-frodo-anon",
            ENVELOPE_AAD,
            &sov,
        )
        .ok()?;

        let signed_xw_att = sign_envelope_prepared(
            &mut rng,
            &xw_sig_prep,
            b"plan-signed-payload",
            ENVELOPE_AAD,
            false,
            &interop,
        )
        .ok()?;
        let signed_xw_det = sign_envelope_prepared(
            &mut rng,
            &xw_sig_prep,
            b"plan-signed-payload",
            ENVELOPE_AAD,
            true,
            &interop,
        )
        .ok()?;
        let signed_frodo_att = sign_envelope_prepared(
            &mut rng,
            &frodo_sig_prep,
            b"plan-signed-payload",
            ENVELOPE_AAD,
            false,
            &sov,
        )
        .ok()?;
        let signed_frodo_det = sign_envelope_prepared(
            &mut rng,
            &frodo_sig_prep,
            b"plan-signed-payload",
            ENVELOPE_AAD,
            true,
            &sov,
        )
        .ok()?;

        let c0 = b"atomic-chunk-zero-alpha-";
        let c1 = b"atomic-chunk-one-beta-";
        let c2 = b"atomic-chunk-two-final";
        let mut stream_expected_pt = Vec::new();
        stream_expected_pt.extend_from_slice(c0);
        stream_expected_pt.extend_from_slice(c1);
        stream_expected_pt.extend_from_slice(c2);

        let mut xw_sealer = StreamSealer::new(
            &mut rng,
            xw_dk.encapsulation_key(),
            &ctx_valid_bytes,
            &prod_v1,
        )
        .ok()?;
        let xw_c0 = xw_sealer.seal_chunk(&mut rng, c0, false).ok()?;
        let xw_c1 = xw_sealer.seal_chunk(&mut rng, c1, false).ok()?;
        let xw_c2 = xw_sealer.seal_chunk(&mut rng, c2, true).ok()?;

        let mut frodo_sealer = StreamSealer::new(
            &mut rng,
            frodo_dk.encapsulation_key(),
            &ctx_valid_bytes,
            &prod_v1,
        )
        .ok()?;
        let fr_c0 = frodo_sealer.seal_chunk(&mut rng, c0, false).ok()?;
        let fr_c1 = frodo_sealer.seal_chunk(&mut rng, c1, false).ok()?;
        let fr_c2 = frodo_sealer.seal_chunk(&mut rng, c2, true).ok()?;

        // M5: 0x08 SeekableArchive (2 chunks = 4608 B), PADMÉ, FlightDeck, and Sandwich BUFF
        let archive_pt: Vec<u8> = (0..(MIN_ARCHIVE_CHUNK_BYTES + 512))
            .map(|i| (i as u8).wrapping_mul(37))
            .collect();
        let archive_xw_signed = seal_seekable_archive_prepared(
            &mut rng,
            xw_dk.encapsulation_key(),
            Some(&xw_sig_prep),
            &archive_pt,
            ENVELOPE_AAD,
            MIN_ARCHIVE_CHUNK_BYTES,
            &interop,
        )
        .ok()?;
        let archive_xw_unsigned = seal_seekable_archive_prepared(
            &mut rng,
            xw_dk.encapsulation_key(),
            None,
            &archive_pt,
            ENVELOPE_AAD,
            MIN_ARCHIVE_CHUNK_BYTES,
            &interop,
        )
        .ok()?;

        let padme_raw = padme_pad(&pt_1k).ok()?.to_vec();
        let padme_obj_xw = seal_padded_authenticated_object_prepared(
            &mut rng,
            xw_dk.encapsulation_key(),
            &xw_sig_prep,
            &pt_1k,
            &ctx_valid,
            &prod_v1,
        )
        .ok()?;
        let padme_obj_frodo = seal_padded_authenticated_object_prepared(
            &mut rng,
            frodo_dk.encapsulation_key(),
            &frodo_sig_prep,
            &pt_1k,
            &ctx_valid,
            &prod_v1,
        )
        .ok()?;

        let flightdeck_key = [0x6Bu8; 32];
        let flightdeck_nonce = [0x2Du8; FLIGHTDECK_NONCE_BYTES];
        let fd_sess = FlightDeckSession::new(&flightdeck_key);
        let (flightdeck_ct, flightdeck_tag) = fd_sess
            .seal_detached(&flightdeck_nonce, ENVELOPE_AAD, &pt_1k)
            .ok()?;

        let buff_sig_xw = buff_sign_prepared(
            &xw_sig_prep,
            SigDomain::RawDetached,
            ENVELOPE_AAD,
            &pt_1k,
            &mut rng,
        )
        .ok()?;
        let buff_sig_frodo = buff_sign_prepared(
            &frodo_sig_prep,
            SigDomain::RawDetached,
            ENVELOPE_AAD,
            &pt_1k,
            &mut rng,
        )
        .ok()?;

        Some(PlanFixtures {
            xw_dk,
            xw_vk,
            frodo_dk,
            frodo_vk,
            ctx_valid,
            ctx_wrong_tenant,
            ctx_valid_bytes,
            ctx_rpc_bytes,
            pt_1k,
            ste_xw,
            ste_frodo,
            rcpt_xw_bytes,
            rcpt_frodo_bytes,
            multi_xw_hint_ste,
            multi_xw_anon,
            multi_frodo_hint_ste,
            multi_frodo_anon,
            signed_xw_att,
            signed_xw_det,
            signed_frodo_att,
            signed_frodo_det,
            stream_xw_chunks: [xw_c0, xw_c1, xw_c2],
            stream_frodo_chunks: [fr_c0, fr_c1, fr_c2],
            stream_expected_pt,
            archive_pt,
            archive_xw_signed,
            archive_xw_unsigned,
            padme_raw,
            padme_obj_xw,
            padme_obj_frodo,
            flightdeck_key,
            flightdeck_nonce,
            flightdeck_ct,
            flightdeck_tag,
            buff_sig_xw,
            buff_sig_frodo,
        })
    })
    .as_ref()
}

#[derive(Default)]
struct MutationFlags {
    ctx_swapped: bool,
    chunk_reordered: bool,
    early_finish: bool,
    wrong_suite: bool,
}

fn scaled_index(ratio: u16, len: usize) -> usize {
    if len == 0 {
        return 0;
    }
    ((u64::from(ratio) * (len as u64)) / 65_536) as usize
}

fn apply_byte_mutations(
    buf: &mut Vec<u8>,
    ops: &[MutationOp],
    epoch_offset: usize,
    flags_offset: Option<usize>,
) -> MutationFlags {
    let mut state = MutationFlags::default();

    for &op in ops.iter().take(8) {
        match op {
            MutationOp::BitFlip { offset_ratio, bit } => {
                let idx = scaled_index(offset_ratio, buf.len());
                if let Some(slot) = buf.get_mut(idx) {
                    *slot ^= 1u8 << (bit & 7);
                }
            }
            MutationOp::ByteSplice {
                offset_ratio,
                bytes,
                len,
            } => {
                let splice_len = usize::from(len % 8).max(1);
                if !buf.is_empty() {
                    let idx = scaled_index(offset_ratio, buf.len());
                    let take = splice_len.min(buf.len().saturating_sub(idx));
                    if let (Some(dst), Some(src)) =
                        (buf.get_mut(idx..idx + take), bytes.get(..take))
                    {
                        dst.copy_from_slice(src);
                    }
                }
            }
            MutationOp::Truncate { keep_ratio } => {
                if !buf.is_empty() {
                    let keep = scaled_index(keep_ratio, buf.len());
                    buf.truncate(keep);
                }
            }
            MutationOp::AppendTrailing { bytes, len } => {
                let extra = usize::from(len % 8).max(1);
                if let Some(src) = bytes.get(..extra) {
                    buf.extend_from_slice(src);
                }
            }
            MutationOp::EpochBump { delta } => {
                if let Some(slot) = buf.get_mut(epoch_offset..epoch_offset + 4)
                    && let Ok(arr) = <[u8; 4]>::try_from(&*slot)
                {
                    let orig = u32::from_be_bytes(arr);
                    let step = if delta == 0 { 1i32 } else { i32::from(delta) };
                    let next = orig.wrapping_add_signed(step);
                    slot.copy_from_slice(&next.to_be_bytes());
                }
            }
            MutationOp::FlagToggle { mask } => {
                if let Some(off) = flags_offset
                    && let Some(slot) = buf.get_mut(off..off + 2)
                    && let Ok(arr) = <[u8; 2]>::try_from(&*slot)
                {
                    let m = if mask == 0 { 0x0004 } else { mask };
                    let next = u16::from_be_bytes(arr) ^ m;
                    slot.copy_from_slice(&next.to_be_bytes());
                }
            }
            MutationOp::ContextTenantSwap => {
                state.ctx_swapped = true;
            }
            MutationOp::ChunkReorder => {
                state.chunk_reordered = true;
            }
            MutationOp::EarlyFinish => {
                state.early_finish = true;
            }
            MutationOp::WrongSuite => {
                state.wrong_suite = true;
            }
        }
    }

    state
}

fuzz_target!(|data: &[u8]| {
    let Some(f) = fixtures() else {
        return;
    };
    let mut u = Unstructured::new(data);
    let Ok(plan) = FuzzPlan::arbitrary(&mut u) else {
        return;
    };

    let exp = ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let prod_v1 = MinimumPolicy::production_v1_any(1);
    let interop = MinimumPolicy::interop_xwing(1, &exp);
    let sov = MinimumPolicy::sovereign_max(1, &exp);

    match plan.family {
        ObjectFamily::SingleRecipStE => {
            let orig = if plan.use_sovereign_frodo {
                &f.ste_frodo
            } else {
                &f.ste_xw
            };
            let mut mutated = orig.clone();
            let mf = apply_byte_mutations(&mut mutated, &plan.ops, 8, Some(12));
            let _ = inspect_header_untrusted(&mutated);

            let ctx = if mf.ctx_swapped {
                &f.ctx_wrong_tenant
            } else {
                &f.ctx_valid
            };
            let changed = mutated != *orig || mf.ctx_swapped || mf.wrong_suite;

            if mf.wrong_suite {
                if plan.use_sovereign_frodo {
                    assert!(
                        open_authenticated_object_expanded(
                            &f.xw_dk, &f.xw_vk, &mutated, ctx, &prod_v1
                        )
                        .is_err()
                    );
                } else {
                    assert!(
                        open_authenticated_object_expanded(
                            &f.frodo_dk,
                            &f.frodo_vk,
                            &mutated,
                            ctx,
                            &prod_v1
                        )
                        .is_err()
                    );
                }
            } else if plan.use_alt_variant {
                // Anonymous opener MUST reject signed StE envelopes (and all mutations).
                if plan.use_sovereign_frodo {
                    assert!(
                        open_anonymous_object_expanded(&f.frodo_dk, &mutated, ctx, &prod_v1)
                            .is_err()
                    );
                } else {
                    assert!(
                        open_anonymous_object_expanded(&f.xw_dk, &mutated, ctx, &prod_v1).is_err()
                    );
                }
            } else if plan.use_sovereign_frodo {
                let res = open_authenticated_object_expanded(
                    &f.frodo_dk,
                    &f.frodo_vk,
                    &mutated,
                    ctx,
                    &prod_v1,
                );
                if changed {
                    assert!(res.is_err());
                } else {
                    assert!(res.is_ok());
                    if let Ok(pt) = res {
                        assert_eq!(pt.as_slice(), f.pt_1k.as_slice());
                    }
                }
            } else {
                let res =
                    open_authenticated_object_expanded(&f.xw_dk, &f.xw_vk, &mutated, ctx, &prod_v1);
                if changed {
                    assert!(res.is_err());
                } else {
                    assert!(res.is_ok());
                    if let Ok(pt) = res {
                        assert_eq!(pt.as_slice(), f.pt_1k.as_slice());
                    }
                }
            }
        }
        ObjectFamily::MultiRecip => {
            let (orig, is_ste) = match (plan.use_sovereign_frodo, plan.use_alt_variant) {
                (true, false) => (&f.multi_frodo_hint_ste, true),
                (true, true) => (&f.multi_frodo_anon, false),
                (false, false) => (&f.multi_xw_hint_ste, true),
                (false, true) => (&f.multi_xw_anon, false),
            };
            let mut mutated = orig.clone();
            let mf = apply_byte_mutations(&mut mutated, &plan.ops, 8, Some(12));
            let _ = inspect_header_untrusted(&mutated);

            let aad: &[u8] = if mf.ctx_swapped {
                b"wrong-aad"
            } else {
                ENVELOPE_AAD
            };
            let changed = mutated != *orig || mf.ctx_swapped || mf.wrong_suite;

            if mf.wrong_suite {
                if plan.use_sovereign_frodo {
                    let vk = is_ste.then_some(&f.xw_vk);
                    assert!(
                        open_multi_recipient_expanded(&f.xw_dk, vk, &mutated, aad, &interop)
                            .is_err()
                    );
                } else {
                    let vk = is_ste.then_some(&f.frodo_vk);
                    assert!(
                        open_multi_recipient_expanded(&f.frodo_dk, vk, &mutated, aad, &sov)
                            .is_err()
                    );
                }
            } else if plan.use_sovereign_frodo {
                let vk = is_ste.then_some(&f.frodo_vk);
                let res = open_multi_recipient_expanded(&f.frodo_dk, vk, &mutated, aad, &sov);
                if changed {
                    assert!(res.is_err());
                } else {
                    assert!(res.is_ok());
                }
            } else {
                let vk = is_ste.then_some(&f.xw_vk);
                let res = open_multi_recipient_expanded(&f.xw_dk, vk, &mutated, aad, &interop);
                if changed {
                    assert!(res.is_err());
                } else {
                    assert!(res.is_ok());
                }
            }
        }
        ObjectFamily::Signed => {
            let (orig, detached) = match (plan.use_sovereign_frodo, plan.use_alt_variant) {
                (true, false) => (&f.signed_frodo_att, false),
                (true, true) => (&f.signed_frodo_det, true),
                (false, false) => (&f.signed_xw_att, false),
                (false, true) => (&f.signed_xw_det, true),
            };
            let mut mutated = orig.clone();
            let mf = apply_byte_mutations(&mut mutated, &plan.ops, 8, Some(12));
            let _ = inspect_header_untrusted(&mutated);

            let detached_arg = detached.then_some(b"plan-signed-payload".as_slice());
            let aad: &[u8] = if mf.ctx_swapped {
                b"wrong-aad"
            } else {
                ENVELOPE_AAD
            };
            let changed = mutated != *orig || mf.ctx_swapped || mf.wrong_suite;

            if mf.wrong_suite {
                if plan.use_sovereign_frodo {
                    assert!(
                        verify_signed_envelope(&f.xw_vk, &mutated, detached_arg, aad, &interop)
                            .is_err()
                    );
                } else {
                    assert!(
                        verify_signed_envelope(&f.frodo_vk, &mutated, detached_arg, aad, &sov)
                            .is_err()
                    );
                }
            } else if plan.use_sovereign_frodo {
                let res = verify_signed_envelope(&f.frodo_vk, &mutated, detached_arg, aad, &sov);
                if changed {
                    assert!(res.is_err());
                } else {
                    assert!(res.is_ok());
                }
            } else {
                let res = verify_signed_envelope(&f.xw_vk, &mutated, detached_arg, aad, &interop);
                if changed {
                    assert!(res.is_err());
                } else {
                    assert!(res.is_ok());
                }
            }
        }
        ObjectFamily::AtomicStream => {
            let orig_chunks = if plan.use_sovereign_frodo {
                &f.stream_frodo_chunks
            } else {
                &f.stream_xw_chunks
            };
            let [c0, c1, c2] = orig_chunks;
            let mut chunks = [c0.clone(), c1.clone(), c2.clone()];
            // Cover ALL three chunks (0, 1, and final chunk 2) across streaming mutation plans.
            let target_idx = usize::from(plan.stream_chunk_selector % 3);
            let mf = if let Some(slot) = chunks.get_mut(target_idx) {
                apply_byte_mutations(slot, &plan.ops, 8, Some(12))
            } else {
                MutationFlags::default()
            };
            if mf.chunk_reordered {
                chunks.swap(1, 2);
            }

            let ctx = if mf.ctx_swapped {
                &f.ctx_wrong_tenant
            } else {
                &f.ctx_valid
            };
            let cap = if mf.wrong_suite {
                f.stream_expected_pt.len().saturating_sub(1)
            } else {
                f.stream_expected_pt.len()
            };
            let sink = BoundedMemorySink::new(cap);
            let changed = chunks.as_slice() != orig_chunks.as_slice()
                || mf.ctx_swapped
                || mf.chunk_reordered
                || mf.early_finish
                || mf.wrong_suite;

            let feed_count = if mf.early_finish { 2 } else { 3 };

            if plan.use_sovereign_frodo {
                if let Ok(mut opener) =
                    AtomicStreamOpener::new_expanded(&f.frodo_dk, ctx, prod_v1, sink)
                {
                    let mut failed = false;
                    for chunk in chunks.iter().take(feed_count) {
                        if opener.push_chunk(chunk).is_err() {
                            failed = true;
                            assert_eq!(
                                opener.push_chunk(chunk),
                                Err(CtaiError::StreamStateViolation)
                            );
                            break;
                        }
                    }
                    let committed = opener.finish_and_commit();
                    if changed || failed {
                        assert!(committed.is_err());
                    } else {
                        assert!(committed.is_ok());
                        if let Ok((pt, audit)) = committed {
                            assert_eq!(pt.as_slice(), f.stream_expected_pt.as_slice());
                            assert_eq!(audit.total_bytes(), f.stream_expected_pt.len() as u64);
                            let check_sink = BoundedMemorySink::new(64);
                            assert_eq!(
                                check_sink.commit(audit),
                                Err(CtaiError::StreamStateViolation)
                            );
                        }
                    }
                }
            } else if let Ok(mut opener) =
                AtomicStreamOpener::new_expanded(&f.xw_dk, ctx, prod_v1, sink)
            {
                let mut failed = false;
                for chunk in chunks.iter().take(feed_count) {
                    if opener.push_chunk(chunk).is_err() {
                        failed = true;
                        assert_eq!(
                            opener.push_chunk(chunk),
                            Err(CtaiError::StreamStateViolation)
                        );
                        break;
                    }
                }
                let committed = opener.finish_and_commit();
                if changed || failed {
                    assert!(committed.is_err());
                } else {
                    assert!(committed.is_ok());
                    if let Ok((pt, audit)) = committed {
                        assert_eq!(pt.as_slice(), f.stream_expected_pt.as_slice());
                        assert_eq!(audit.total_bytes(), f.stream_expected_pt.len() as u64);
                        let check_sink = BoundedMemorySink::new(64);
                        assert_eq!(
                            check_sink.commit(audit),
                            Err(CtaiError::StreamStateViolation)
                        );
                    }
                }
            }
        }
        ObjectFamily::SteReceipt => {
            let orig = if plan.use_sovereign_frodo {
                &f.rcpt_frodo_bytes
            } else {
                &f.rcpt_xw_bytes
            };
            let mut mutated = orig.clone();
            // Receipt epoch sits at bytes [14..18]; no envelope flags field.
            let mf = apply_byte_mutations(&mut mutated, &plan.ops, 14, None);
            let ctx = if mf.ctx_swapped {
                &f.ctx_wrong_tenant
            } else {
                &f.ctx_valid
            };
            let changed = mutated != *orig || mf.ctx_swapped || mf.wrong_suite;

            if mf.wrong_suite {
                if plan.use_sovereign_frodo {
                    assert!(
                        SteNonRepudiationReceipt::<CtaiInteropXWing>::from_bytes(&mutated).is_err()
                    );
                } else {
                    assert!(
                        SteNonRepudiationReceipt::<CtaiSovereignMaxFrodo>::from_bytes(&mutated)
                            .is_err()
                    );
                }
            } else if plan.use_sovereign_frodo {
                match SteNonRepudiationReceipt::<CtaiSovereignMaxFrodo>::from_bytes(&mutated) {
                    Ok(rcpt) => {
                        assert_eq!(rcpt.suite_id(), SuiteId::CtaiSovereignMaxFrodo);
                        if let Ok(reencoded) = rcpt.to_bytes() {
                            assert_eq!(reencoded.as_slice(), mutated.as_slice());
                        }
                        let vres = verify_ste_receipt(
                            &rcpt,
                            &f.frodo_vk,
                            f.frodo_dk.encapsulation_key(),
                            &f.pt_1k,
                            ctx,
                            &prod_v1,
                        );
                        if changed {
                            assert!(vres.is_err());
                        } else {
                            assert!(vres.is_ok());
                        }
                    }
                    Err(_) => {
                        assert!(changed);
                    }
                }
            } else {
                match SteNonRepudiationReceipt::<CtaiInteropXWing>::from_bytes(&mutated) {
                    Ok(rcpt) => {
                        assert_eq!(rcpt.suite_id(), SuiteId::CtaiInteropXWing);
                        if let Ok(reencoded) = rcpt.to_bytes() {
                            assert_eq!(reencoded.as_slice(), mutated.as_slice());
                        }
                        let vres = verify_ste_receipt(
                            &rcpt,
                            &f.xw_vk,
                            f.xw_dk.encapsulation_key(),
                            &f.pt_1k,
                            ctx,
                            &prod_v1,
                        );
                        if changed {
                            assert!(vres.is_err());
                        } else {
                            assert!(vres.is_ok());
                        }
                    }
                    Err(_) => {
                        assert!(changed);
                    }
                }
            }
        }
        ObjectFamily::CanonicalContext => {
            let orig = if plan.use_alt_variant {
                &f.ctx_rpc_bytes
            } else {
                &f.ctx_valid_bytes
            };
            let mut mutated = orig.clone();
            let _ = apply_byte_mutations(&mut mutated, &plan.ops, 12, None);

            let parsed_res = ExpectedContext::from_canonical_aad(&mutated);
            if mutated == *orig {
                assert!(parsed_res.is_ok());
            }
            if let Ok(parsed) = parsed_res {
                if let (Some(nb), Some(exp)) =
                    (parsed.not_before_unix_s(), parsed.expires_at_unix_s())
                {
                    assert!(nb <= exp);
                    assert!(parsed.check_time_bounds(nb, 0).is_ok());
                    assert!(parsed.check_time_bounds(exp, 0).is_ok());
                }
                let reencoded = parsed.to_canonical_aad();
                assert!(reencoded.is_ok());
                if let Ok(bytes) = reencoded {
                    assert_eq!(bytes.as_slice(), mutated.as_slice());
                }
            }
        }
        ObjectFamily::SessionChannel => {
            let Ok(mut rng) = det_rng(0x73) else {
                return;
            };
            let Ok((pending, ch)) = SessionChannel::<CtaiInteropXWing>::initiate(
                &mut rng,
                f.xw_dk.encapsulation_key(),
                SESSION_AAD,
                &interop,
            ) else {
                return;
            };
            let Ok((mut server, sf)) = SessionChannel::<CtaiInteropXWing>::accept_expanded(
                &mut rng,
                &f.xw_dk,
                &ch,
                SESSION_AAD,
                &interop,
            ) else {
                return;
            };
            let Ok(mut client) = pending.finish(&sf) else {
                return;
            };

            let Ok(f0) = client.seal_frame(b"session-frame-0") else {
                return;
            };
            let Ok(f1) = client.seal_frame(b"session-frame-1") else {
                return;
            };

            let mut mutated = f0.clone();
            let mf = apply_byte_mutations(&mut mutated, &plan.ops, 8, Some(12));
            let _ = inspect_header_untrusted(&mutated);

            if mf.chunk_reordered {
                // Out-of-order valid f1 before f0 MUST succeed cleanly.
                if let Ok(pt1) = server.open_frame(&f1) {
                    assert_eq!(pt1.as_slice(), b"session-frame-1");
                    assert_eq!(server.open_frame(&f1), Err(CtaiError::StreamStateViolation));
                }
            }
            if mutated != f0 {
                assert!(server.open_frame(&mutated).is_err());
            } else {
                let opened0 = server.open_frame(&mutated);
                assert!(opened0.is_ok());
                if let Ok(pt0) = opened0 {
                    assert_eq!(pt0.as_slice(), b"session-frame-0");
                    assert_eq!(
                        server.open_frame(&mutated),
                        Err(CtaiError::StreamStateViolation)
                    );
                }
            }

            // Verify live channel remains healthy for PQ PCS rekey & post-mutation traffic.
            if let Ok((pend_rk, mut rk_wire)) =
                client.initiate_pq_rekey(&mut rng, f.xw_dk.encapsulation_key(), &interop)
            {
                let orig_rk = rk_wire.clone();
                let _ = apply_byte_mutations(&mut rk_wire, &plan.ops, 8, Some(12));
                if rk_wire != orig_rk {
                    assert!(
                        server
                            .apply_pq_rekey_expanded(&f.xw_dk, &rk_wire, &interop)
                            .is_err()
                    );
                }
                if server
                    .apply_pq_rekey_expanded(&f.xw_dk, &orig_rk, &interop)
                    .is_ok()
                    && client.activate_pq_rekey(pend_rk).is_ok()
                    && let Ok(post) = client.seal_frame(b"post-rekey-ok")
                    && let Ok(dec) = server.open_frame(&post)
                {
                    assert_eq!(dec.as_slice(), b"post-rekey-ok");
                }
            }
        }
        ObjectFamily::SeekableArchive => {
            let signed = !plan.use_alt_variant;
            let orig_arch = if signed {
                &f.archive_xw_signed
            } else {
                &f.archive_xw_unsigned
            };
            let mut manifest = orig_arch.manifest_wire.clone();
            let mut c0 = orig_arch
                .encrypted_chunks
                .first()
                .cloned()
                .unwrap_or_default();
            let mut c1 = orig_arch
                .encrypted_chunks
                .get(1)
                .cloned()
                .unwrap_or_default();

            let mf = match plan.stream_chunk_selector % 3 {
                0 => apply_byte_mutations(&mut manifest, &plan.ops, 8, Some(12)),
                1 => apply_byte_mutations(&mut c0, &plan.ops, 0, None),
                _ => apply_byte_mutations(&mut c1, &plan.ops, 0, None),
            };
            let _ = inspect_header_untrusted(&manifest);

            let aad: &[u8] = if mf.ctx_swapped {
                b"wrong-archive-aad"
            } else {
                ENVELOPE_AAD
            };
            let manifest_changed = manifest != orig_arch.manifest_wire || mf.ctx_swapped;
            let c0_changed =
                Some(c0.as_slice()) != orig_arch.encrypted_chunks.first().map(Vec::as_slice);
            let c1_changed =
                Some(c1.as_slice()) != orig_arch.encrypted_chunks.get(1).map(Vec::as_slice);
            let any_changed = manifest_changed
                || c0_changed
                || c1_changed
                || mf.chunk_reordered
                || mf.wrong_suite;

            if mf.wrong_suite {
                // Production v1 policy MUST reject 0x08 SeekableArchive, and wrong suite MUST reject.
                assert!(
                    SeekableArchiveReader::<CtaiInteropXWing>::new(
                        &manifest,
                        &f.xw_dk,
                        signed.then_some(&f.xw_vk),
                        aad,
                        &prod_v1,
                    )
                    .is_err()
                );
                assert!(
                    SeekableArchiveReader::<CtaiSovereignMaxFrodo>::new(
                        &manifest,
                        &f.frodo_dk,
                        signed.then_some(&f.frodo_vk),
                        aad,
                        &sov,
                    )
                    .is_err()
                );
            } else {
                if let Ok(proof1) = orig_arch.outboard.extract_proof(1) {
                    let check_chunk = if mf.chunk_reordered { &c0 } else { &c1 };
                    let pub_res = if signed {
                        verify_chunk_proof_public::<CtaiInteropXWing>(
                            &manifest,
                            &f.xw_vk,
                            aad,
                            1,
                            check_chunk,
                            &proof1,
                            &interop,
                        )
                    } else {
                        verify_chunk_proof_with_pinned_root::<CtaiInteropXWing>(
                            &manifest,
                            orig_arch.outboard.merkle_root(),
                            aad,
                            1,
                            check_chunk,
                            &proof1,
                            &interop,
                        )
                    };
                    let unsigned_public_manifest_changed =
                        if manifest.len() != orig_arch.manifest_wire.len() {
                            true
                        } else {
                            let mac_start = orig_arch.manifest_wire.len().saturating_sub(48);
                            manifest
                                .iter()
                                .zip(orig_arch.manifest_wire.iter())
                                .enumerate()
                                .any(|(i, (a, b))| a != b && !(8..12).contains(&i) && i < mac_start)
                        };
                    if (signed && manifest_changed)
                        || (!signed && (unsigned_public_manifest_changed || mf.ctx_swapped))
                        || c1_changed
                        || mf.chunk_reordered
                    {
                        assert!(pub_res.is_err());
                    } else if !manifest_changed && !c1_changed && !mf.chunk_reordered {
                        assert!(pub_res.is_ok());
                    }
                }

                let reader_res = SeekableArchiveReader::<CtaiInteropXWing>::new(
                    &manifest,
                    &f.xw_dk,
                    signed.then_some(&f.xw_vk),
                    aad,
                    &interop,
                );
                if manifest_changed {
                    assert!(reader_res.is_err());
                } else {
                    assert!(reader_res.is_ok());
                    if let Ok(reader) = reader_res {
                        let start = (MIN_ARCHIVE_CHUNK_BYTES - 32) as u64;
                        let len = 128usize;
                        let range_res = reader.read_range(start, len, |idx| {
                            let eff_idx = if mf.chunk_reordered { idx ^ 1 } else { idx };
                            let chunk = if eff_idx == 0 { c0.clone() } else { c1.clone() };
                            let proof = orig_arch.outboard.extract_proof(idx)?;
                            Ok((chunk, proof))
                        });
                        if any_changed {
                            assert!(range_res.is_err());
                        } else {
                            assert!(range_res.is_ok());
                            if let Ok(pt) = range_res {
                                let expected = f
                                    .archive_pt
                                    .get(
                                        (MIN_ARCHIVE_CHUNK_BYTES - 32)
                                            ..(MIN_ARCHIVE_CHUNK_BYTES - 32 + len),
                                    )
                                    .unwrap_or(&[]);
                                assert_eq!(pt.as_slice(), expected);
                            }
                        }
                    }
                }
            }
        }
        ObjectFamily::Padme => {
            if plan.use_alt_variant {
                // Direct PADMÉ frame fuzzing: any accepted frame MUST satisfy canonical roundtrip.
                let mut mutated = f.padme_raw.clone();
                let _ = apply_byte_mutations(&mut mutated, &plan.ops, 12, None);
                let res = padme_unpad(&mutated);
                if mutated == f.padme_raw {
                    assert!(res.is_ok());
                    if let Ok(pt) = res {
                        assert_eq!(pt.as_slice(), f.pt_1k.as_slice());
                    }
                } else if let Ok(unpadded) = res {
                    let repadded = padme_pad(&unpadded);
                    assert!(repadded.is_ok());
                    if let Ok(re_frame) = repadded {
                        assert_eq!(re_frame.as_slice(), mutated.as_slice());
                    }
                }
            } else {
                // Authenticated PADMÉ envelope fuzzing: any mutation MUST fail closed.
                let orig = if plan.use_sovereign_frodo {
                    &f.padme_obj_frodo
                } else {
                    &f.padme_obj_xw
                };
                let mut mutated = orig.clone();
                let mf = apply_byte_mutations(&mut mutated, &plan.ops, 8, Some(12));
                let ctx = if mf.ctx_swapped {
                    &f.ctx_wrong_tenant
                } else {
                    &f.ctx_valid
                };
                let changed = mutated != *orig || mf.ctx_swapped || mf.wrong_suite;
                if mf.wrong_suite {
                    if plan.use_sovereign_frodo {
                        assert!(
                            open_padded_authenticated_object_expanded(
                                &f.xw_dk, &f.xw_vk, &mutated, ctx, &prod_v1
                            )
                            .is_err()
                        );
                    } else {
                        assert!(
                            open_padded_authenticated_object_expanded(
                                &f.frodo_dk,
                                &f.frodo_vk,
                                &mutated,
                                ctx,
                                &prod_v1
                            )
                            .is_err()
                        );
                    }
                } else if plan.use_sovereign_frodo {
                    let res = open_padded_authenticated_object_expanded(
                        &f.frodo_dk,
                        &f.frodo_vk,
                        &mutated,
                        ctx,
                        &prod_v1,
                    );
                    if changed {
                        assert!(res.is_err());
                    } else {
                        assert!(res.is_ok());
                        if let Ok(pt) = res {
                            assert_eq!(pt.as_slice(), f.pt_1k.as_slice());
                        }
                    }
                } else {
                    let res = open_padded_authenticated_object_expanded(
                        &f.xw_dk, &f.xw_vk, &mutated, ctx, &prod_v1,
                    );
                    if changed {
                        assert!(res.is_err());
                    } else {
                        assert!(res.is_ok());
                        if let Ok(pt) = res {
                            assert_eq!(pt.as_slice(), f.pt_1k.as_slice());
                        }
                    }
                }
            }
        }
        ObjectFamily::FlightDeck => {
            let mut ct = f.flightdeck_ct.clone();
            let mut tag_vec = f.flightdeck_tag.to_vec();
            let mut nonce_vec = f.flightdeck_nonce.to_vec();
            let mf = match plan.stream_chunk_selector % 3 {
                0 => apply_byte_mutations(&mut ct, &plan.ops, 0, None),
                1 => apply_byte_mutations(&mut tag_vec, &plan.ops, 0, None),
                _ => apply_byte_mutations(&mut nonce_vec, &plan.ops, 0, None),
            };
            let aad: &[u8] = if mf.ctx_swapped {
                b"wrong-flightdeck-aad"
            } else {
                ENVELOPE_AAD
            };
            let key = if mf.wrong_suite {
                [0xEEu8; 32]
            } else {
                f.flightdeck_key
            };
            let sess = FlightDeckSession::new(&key);
            let changed = ct != f.flightdeck_ct
                || tag_vec.as_slice() != f.flightdeck_tag.as_slice()
                || nonce_vec.as_slice() != f.flightdeck_nonce.as_slice()
                || mf.ctx_swapped
                || mf.wrong_suite;

            if let (Ok(tag_arr), Ok(nonce_arr)) = (
                <[u8; FLIGHTDECK_TAG_BYTES]>::try_from(tag_vec.as_slice()),
                <[u8; FLIGHTDECK_NONCE_BYTES]>::try_from(nonce_vec.as_slice()),
            ) {
                let res = sess.open_detached(&nonce_arr, aad, &ct, &tag_arr);
                let mut ip_buf = ct.clone();
                let ip_res = sess.open_in_place_detached(&nonce_arr, aad, &mut ip_buf, &tag_arr);
                if changed {
                    assert!(res.is_err());
                    assert!(ip_res.is_err());
                    assert!(ip_buf.iter().all(|&b| b == 0));
                } else {
                    assert!(res.is_ok());
                    assert!(ip_res.is_ok());
                    if let Ok(pt) = res {
                        assert_eq!(pt.as_slice(), f.pt_1k.as_slice());
                    }
                    assert_eq!(ip_buf.as_slice(), f.pt_1k.as_slice());
                }
            }
        }
        ObjectFamily::BuffSignature => {
            let orig = if plan.use_sovereign_frodo {
                &f.buff_sig_frodo
            } else {
                &f.buff_sig_xw
            };
            let mut mutated = orig.clone();
            // BUFF wire epoch sits at bytes [13..17] (after 11B magic + 2B suite_id).
            let mf = apply_byte_mutations(&mut mutated, &plan.ops, 13, None);
            let ctx: &[u8] = if mf.ctx_swapped {
                b"wrong-buff-ctx"
            } else {
                ENVELOPE_AAD
            };
            let msg: &[u8] = if mf.early_finish {
                b"wrong-buff-msg"
            } else {
                &f.pt_1k
            };
            let domain = if mf.chunk_reordered {
                SigDomain::SignedContainer
            } else {
                SigDomain::RawDetached
            };
            let changed = mutated != *orig
                || mf.ctx_swapped
                || mf.early_finish
                || mf.chunk_reordered
                || mf.wrong_suite;

            if mf.wrong_suite {
                if plan.use_sovereign_frodo {
                    assert!(buff_verify(&f.xw_vk, domain, ctx, msg, &mutated).is_err());
                } else {
                    assert!(buff_verify(&f.frodo_vk, domain, ctx, msg, &mutated).is_err());
                }
            } else if plan.use_sovereign_frodo {
                let res = buff_verify(&f.frodo_vk, domain, ctx, msg, &mutated);
                if changed {
                    assert!(res.is_err());
                } else {
                    assert!(res.is_ok());
                }
            } else {
                let res = buff_verify(&f.xw_vk, domain, ctx, msg, &mutated);
                if changed {
                    assert!(res.is_err());
                } else {
                    assert!(res.is_ok());
                }
            }
        }
    }
});
