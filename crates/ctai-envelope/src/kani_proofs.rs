//! Bounded model-checking proof harnesses for `ctai-envelope` (`cargo kani -p ctai-envelope`).
//!
//! Strictly `#![no_std]` + `alloc` and `#![forbid(unsafe_code)]`, proving panic-freedom,
//! canonical wire roundtrips, policy fail-closed invariants, and memory-cap bounds over
//! symbolic inputs without modifying production code paths.

use alloc::vec::Vec;

use ctai_primitives::drbg::CtaiRng;
use ctai_primitives::hash::sha3_512;
use ctai_primitives::{
    AlgId, Cnsa2Strict, CtaiError, CtaiInteropXWing, CtaiSovereignBalanced, CtaiSovereignMaxFrodo,
    CtaiSovereignMaxHqc, CtaiSovereignStreamAegis, CtaiSovereignTurboMrae,
    CtaiSovereignTurboSwMrae, DecapsulationSeed, ExperimentalSuiteAccess, MinimumPolicy,
    SigningSeed, Suite, SuiteId, VerifyingKey,
};

use crate::atomic_stream::{BoundedMemorySink, StagedSink};
use crate::context::{CTAI_CTX_V1_MAGIC, ExpectedContext};
use crate::merkle_batch::sign_merkle_batch;
use crate::object_api::SteNonRepudiationReceipt;
use crate::seekable_archive::SeekableArchiveReader;
use crate::session::SessionChannel;
use crate::signed::sign_envelope;
use crate::wire::{
    COMMON_HEADER_BASE_BYTES, CRITICAL_TLV_THRESHOLD, EnvelopeType, FLAG_ATTACHED_SIG, MAGIC,
    VERSION_V1, encode_tlvs, parse_header, parse_tlvs, validate_attached_sig_policy, write_header,
};

/// Mirrors `object_api::MAX_RECEIPT_SIG_BUNDLE_BYTES` (`256 KiB`).
const MAX_RECEIPT_SIG_BUNDLE_BYTES: usize = 256 * 1024;

/// Fixed prefix size before `sig_bundle` in `CTAI-RCPT-v1`:
/// `magic[12] || suite_id[2] || sender_epoch[4] || sender_vk_dig[64] || recip_pk_dig[64] || aad_dig[64] || sig_len[4]`.
const RECEIPT_FIXED_PREFIX_BYTES: usize = 12 + 2 + 4 + (64 * 3) + 4;

struct NoopRng;

impl CtaiRng for NoopRng {
    fn fill_bytes(&mut self, _dest: &mut [u8]) -> Result<(), CtaiError> {
        Err(CtaiError::EntropyFailure)
    }
}

/// Constructs a concrete, structurally valid `VerifyingKey<CtaiInteropXWing>` for policy proofs
/// without introducing symbolic bytes into SHA3-512.
fn concrete_xwing_verifying_key(epoch: u32) -> Result<VerifyingKey<CtaiInteropXWing>, CtaiError> {
    const MLDSA65_PK_LEN: usize = 1952;
    const ED25519_PK_LEN: usize = 32;

    let mut wire = Vec::with_capacity(6 + 6 + MLDSA65_PK_LEN + 6 + ED25519_PK_LEN);
    wire.extend_from_slice(&CtaiInteropXWing::ID.to_be_bytes());
    wire.extend_from_slice(&epoch.to_be_bytes());
    wire.extend_from_slice(&AlgId::MlDsa65.to_be_bytes());
    wire.extend_from_slice(&(MLDSA65_PK_LEN as u32).to_be_bytes());
    wire.extend_from_slice(&[0x33u8; MLDSA65_PK_LEN]);
    wire.extend_from_slice(&AlgId::Ed25519.to_be_bytes());
    wire.extend_from_slice(&(ED25519_PK_LEN as u32).to_be_bytes());
    wire.extend_from_slice(&[0x44u8; ED25519_PK_LEN]);

    let mut dig_in = Vec::with_capacity(13 + wire.len());
    dig_in.extend_from_slice(b"CTAI-SIGPK-v1");
    dig_in.extend_from_slice(&wire);
    let sig_pk_digest = sha3_512(&dig_in);

    VerifyingKey::<CtaiInteropXWing>::from_validated_parts(wire, epoch, sig_pk_digest)
}

/// Proof 1: `parse_header::<CtaiSovereignMaxFrodo>` never panics over arbitrary bounded bytes;
/// every accepted header enforces `MAGIC`, `VERSION_V1`, valid `EnvelopeType`, allowed
/// `(envelope_type, flags)`, `COMMON_HEADER_BASE_BYTES <= header_len <= input.len()`, and
/// bijective roundtrip serialization through `encode_tlvs` + `write_header`.
#[kani::proof]
#[kani::unwind(32)]
fn proof_parse_header_never_panics_and_roundtrips() {
    let buf: [u8; 24] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());

    let Some(input) = buf.get(..len) else {
        return;
    };
    let mut cursor = input;
    if let Ok(hdr) = parse_header::<CtaiSovereignMaxFrodo>(&mut cursor) {
        assert_eq!(input.get(..4), Some(MAGIC.as_slice()));
        assert_eq!(input.get(4), Some(&VERSION_V1));
        assert_eq!(hdr.suite_id, SuiteId::CtaiSovereignMaxFrodo);
        assert_eq!(
            EnvelopeType::from_u8(hdr.envelope_type as u8),
            Ok(hdr.envelope_type)
        );
        assert_eq!(hdr.flags & !hdr.envelope_type.allowed_flags_mask(), 0);
        assert!(hdr.header_len >= COMMON_HEADER_BASE_BYTES);
        assert!(hdr.header_len <= input.len());
        assert_eq!(hdr.header_len + cursor.len(), input.len());

        let ext_bytes_res = encode_tlvs(&hdr.extensions);
        assert!(ext_bytes_res.is_ok());
        if let Ok(ext_bytes) = ext_bytes_res {
            let mut reencoded = Vec::with_capacity(hdr.header_len);
            let write_res = write_header(
                &mut reencoded,
                hdr.envelope_type,
                hdr.suite_id,
                hdr.key_epoch,
                hdr.flags,
                &ext_bytes,
            );
            assert!(write_res.is_ok());
            assert_eq!(Some(reencoded.as_slice()), input.get(..hdr.header_len));
        }
    }
}

/// Proof 2: `parse_tlvs` never panics over arbitrary bounded bytes; every accepted entry list
/// has strictly ascending unique non-critical tags (`tag & 0x8000 == 0`), rejects critical
/// unknown tags, and roundtrips identically through `encode_tlvs`.
#[kani::proof]
#[kani::unwind(24)]
fn proof_parse_tlvs_strict_canonical_order() {
    let buf: [u8; 20] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());

    let Some(input) = buf.get(..len) else {
        return;
    };
    let res = parse_tlvs(input);

    // Explicit leading critical-tag check: bit 0x8000 set MUST always fail closed.
    if let (Some(&b0), Some(&b1)) = (input.first(), input.get(1)) {
        let first_tag = u16::from_be_bytes([b0, b1]);
        if (first_tag & CRITICAL_TLV_THRESHOLD) != 0 {
            assert!(res.is_err());
        }
    }

    if let Ok(entries) = res {
        let mut prev_tag: Option<u16> = None;
        for entry in &entries {
            assert_eq!(entry.tag & CRITICAL_TLV_THRESHOLD, 0);
            if let Some(prev) = prev_tag {
                assert!(prev < entry.tag);
            }
            prev_tag = Some(entry.tag);
        }

        let reencoded = encode_tlvs(&entries);
        assert!(reencoded.is_ok());
        if let Ok(bytes) = reencoded {
            assert_eq!(bytes.as_slice(), input);
        }
    }
}

/// Proof 3: `validate_attached_sig_policy` never silently downgrades sender authentication:
/// rejects unsigned envelopes when `require_sender_signature == true` or when
/// `expected_sender_pk.is_some()`, rejects signed envelopes when `expected_sender_pk.is_none()`,
/// and enforces `sender.key_epoch() >= policy.min_key_epoch`.
#[kani::proof]
#[kani::unwind(80)]
fn proof_validate_attached_sig_policy_no_silent_downgrade() {
    const SENDER_EPOCH: u32 = 5;

    let flags: u16 = kani::any();
    let has_expected_sender: bool = kani::any();
    let require_sender_sig: bool = kani::any();
    let min_key_epoch: u32 = kani::any();

    let exp = ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let policy = MinimumPolicy::interop_xwing(min_key_epoch, &exp)
        .with_require_sender_signature(require_sender_sig);

    let sender_vk = if has_expected_sender {
        let vk_res = concrete_xwing_verifying_key(SENDER_EPOCH);
        assert!(vk_res.is_ok());
        vk_res.ok()
    } else {
        None
    };

    let has_sig = (flags & FLAG_ATTACHED_SIG) != 0;
    let res = validate_attached_sig_policy::<CtaiInteropXWing>(flags, sender_vk.as_ref(), &policy);

    if require_sender_sig && !has_sig {
        assert_eq!(res, Err(CtaiError::PolicyViolation));
    }
    if has_expected_sender && !has_sig {
        assert_eq!(res, Err(CtaiError::PolicyViolation));
    }
    if has_sig && !has_expected_sender {
        assert_eq!(res, Err(CtaiError::PolicyViolation));
    }
    if has_sig && has_expected_sender && SENDER_EPOCH < min_key_epoch {
        assert_eq!(res, Err(CtaiError::KeyEpochExpired));
    }

    if let Ok(accepted_has_sig) = res {
        assert_eq!(accepted_has_sig, has_sig);
        assert_eq!(accepted_has_sig, has_expected_sender);
        if require_sender_sig {
            assert!(accepted_has_sig);
        }
        if has_expected_sender {
            assert!(SENDER_EPOCH >= min_key_epoch);
        }
    }
}

/// Proof 4: `ExpectedContext::from_canonical_aad` never panics on arbitrary bounded inputs,
/// any accepted context roundtrips byte-identically through `to_canonical_aad()`, and inverted
/// time bounds (`not_before > expires_at`) are always rejected with `PolicyViolation`.
#[kani::proof]
#[kani::unwind(80)]
fn proof_expected_context_from_canonical_aad_strict_canonical() {
    // Phase A: fully symbolic arbitrary byte slice (0..=32 bytes covering magic, counts, UTF-8, ordering).
    let buf: [u8; 32] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());

    if let Some(input) = buf.get(..len)
        && let Ok(ctx) = ExpectedContext::from_canonical_aad(input)
    {
        assert!(ctx.schema_version() > 0);
        assert!(!ctx.is_empty());
        if let (Some(nb), Some(exp)) = (ctx.not_before_unix_s(), ctx.expires_at_unix_s()) {
            assert!(nb <= exp);
        }
        let reencoded = ctx.to_canonical_aad();
        assert!(reencoded.is_ok());
        if let Ok(bytes) = reencoded {
            assert_eq!(bytes.as_slice(), input);
        }
    }

    // Phase B: symbolic (not_before, expires_at) in canonical CTAI-CTX-v1 framing.
    let nb: i64 = kani::any();
    let exp: i64 = kani::any();
    let mut framed = Vec::with_capacity(74);
    framed.extend_from_slice(CTAI_CTX_V1_MAGIC);
    framed.extend_from_slice(&1u16.to_be_bytes());
    framed.extend_from_slice(&2u16.to_be_bytes());
    // Keys MUST be strictly ascending: "expires_at_unix" < "not_before_unix"
    let exp_key = b"expires_at_unix";
    framed.extend_from_slice(&(exp_key.len() as u16).to_be_bytes());
    framed.extend_from_slice(exp_key);
    framed.extend_from_slice(&8u32.to_be_bytes());
    framed.extend_from_slice(&exp.to_be_bytes());

    let nb_key = b"not_before_unix";
    framed.extend_from_slice(&(nb_key.len() as u16).to_be_bytes());
    framed.extend_from_slice(nb_key);
    framed.extend_from_slice(&8u32.to_be_bytes());
    framed.extend_from_slice(&nb.to_be_bytes());

    let parsed = ExpectedContext::from_canonical_aad(&framed);
    if nb > exp {
        assert_eq!(parsed, Err(CtaiError::PolicyViolation));
    } else {
        assert!(parsed.is_ok());
        if let Ok(ctx) = parsed {
            assert_eq!(ctx.not_before_unix_s(), Some(nb));
            assert_eq!(ctx.expires_at_unix_s(), Some(exp));
            let reencoded = ctx.to_canonical_aad();
            assert!(reencoded.is_ok());
            if let Ok(bytes) = reencoded {
                assert_eq!(bytes.as_slice(), framed.as_slice());
            }
        }
    }

    // Phase C: malformed (non-8-byte) timestamp entry MUST always fail closed with PolicyViolation.
    let bad_ts_val: [u8; 4] = kani::any();
    let mut bad_framed = Vec::with_capacity(44);
    bad_framed.extend_from_slice(CTAI_CTX_V1_MAGIC);
    bad_framed.extend_from_slice(&1u16.to_be_bytes());
    bad_framed.extend_from_slice(&1u16.to_be_bytes());
    bad_framed.extend_from_slice(&(exp_key.len() as u16).to_be_bytes());
    bad_framed.extend_from_slice(exp_key);
    bad_framed.extend_from_slice(&(bad_ts_val.len() as u32).to_be_bytes());
    bad_framed.extend_from_slice(&bad_ts_val);
    assert_eq!(
        ExpectedContext::from_canonical_aad(&bad_framed),
        Err(CtaiError::PolicyViolation)
    );
}

/// Proof 5: `SteNonRepudiationReceipt::<CtaiSovereignMaxFrodo>::from_bytes` never panics over
/// arbitrary bounded bytes and enforces `suite_id == S::ID`,
/// `1 <= sig_bundle.len() <= MAX_RECEIPT_SIG_BUNDLE_BYTES`, zero trailing bytes, and exact
/// `to_bytes()` roundtrip equality.
#[kani::proof]
#[kani::unwind(72)]
fn proof_ste_receipt_from_bytes_never_panics_and_bounds_sig() {
    let buf: [u8; RECEIPT_FIXED_PREFIX_BYTES + 10] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());

    let Some(input) = buf.get(..len) else {
        return;
    };
    if let Ok(rcpt) = SteNonRepudiationReceipt::<CtaiSovereignMaxFrodo>::from_bytes(input) {
        assert_eq!(rcpt.suite_id(), SuiteId::CtaiSovereignMaxFrodo);
        assert!(!rcpt.sig_bundle().is_empty());
        assert!(rcpt.sig_bundle().len() <= MAX_RECEIPT_SIG_BUNDLE_BYTES);
        assert_eq!(
            RECEIPT_FIXED_PREFIX_BYTES + rcpt.sig_bundle().len(),
            input.len()
        );

        let reencoded = rcpt.to_bytes();
        assert!(reencoded.is_ok());
        if let Ok(bytes) = reencoded {
            assert_eq!(bytes.len(), input.len());
            let idx: usize = kani::any();
            if idx < input.len() {
                assert_eq!(bytes.get(idx), input.get(idx));
            }
        }
    }
}

/// Proof 6: `MinimumPolicy::production_v1_any(min_epoch)` accepts ONLY `{0x0102, 0x0201}` (when
/// `epoch >= min_epoch`), strictly rejects `0x0101`, `0x0103`, `0x0112`, `0x0113`, `0x0114`,
/// `0x0301`, `0x0F01`, and unknown suite IDs, and strictly rejects `0x05 SessionChannel` and
/// `0x07 MerkleBatchSigned` before any key expansion.
#[kani::proof]
#[kani::unwind(72)]
fn proof_production_v1_policy_exact_allowlist() {
    let raw_suite: u16 = kani::any();
    let min_epoch: u32 = kani::any();
    let epoch: u32 = kani::any();
    let is_multirecip: bool = kani::any();

    let policy = MinimumPolicy::production_v1_any(min_epoch);
    assert!(policy.is_production_v1_only());

    match SuiteId::from_u16(raw_suite) {
        Ok(SuiteId::CtaiSovereignMaxFrodo) => {
            let res = policy.check_suite::<CtaiSovereignMaxFrodo>(epoch, is_multirecip);
            if epoch < min_epoch {
                assert_eq!(res, Err(CtaiError::KeyEpochExpired));
            } else {
                assert_eq!(res, Ok(()));
            }
        }
        Ok(SuiteId::CtaiInteropXWing) => {
            let res = policy.check_suite::<CtaiInteropXWing>(epoch, is_multirecip);
            if epoch < min_epoch {
                assert_eq!(res, Err(CtaiError::KeyEpochExpired));
            } else {
                assert_eq!(res, Ok(()));
            }
        }
        Ok(SuiteId::CtaiSovereignMaxHqc) => {
            assert!(
                policy
                    .check_suite::<CtaiSovereignMaxHqc>(epoch, is_multirecip)
                    .is_err()
            );
        }
        Ok(SuiteId::CtaiSovereignBalanced) => {
            assert!(
                policy
                    .check_suite::<CtaiSovereignBalanced>(epoch, is_multirecip)
                    .is_err()
            );
        }
        Ok(SuiteId::CtaiSovereignTurboMrae) => {
            assert!(
                policy
                    .check_suite::<CtaiSovereignTurboMrae>(epoch, is_multirecip)
                    .is_err()
            );
        }
        Ok(SuiteId::CtaiSovereignTurboSwMrae) => {
            assert!(
                policy
                    .check_suite::<CtaiSovereignTurboSwMrae>(epoch, is_multirecip)
                    .is_err()
            );
        }
        Ok(SuiteId::CtaiSovereignStreamAegis) => {
            assert!(
                policy
                    .check_suite::<CtaiSovereignStreamAegis>(epoch, is_multirecip)
                    .is_err()
            );
        }
        Ok(SuiteId::Cnsa2Strict) => {
            assert!(
                policy
                    .check_suite::<Cnsa2Strict>(epoch, is_multirecip)
                    .is_err()
            );
        }
        #[cfg(feature = "legacy-mceliece-hybrid-only")]
        Ok(SuiteId::CtaiArchiveMcElieceHybrid) => {
            assert!(
                policy
                    .check_suite::<ctai_primitives::CtaiArchiveMcElieceHybrid>(epoch, is_multirecip)
                    .is_err()
            );
        }
        Err(err) => {
            assert_eq!(err, CtaiError::MalformedHeader);
        }
    }

    // Explicitly verify 0x0F01 rejection regardless of feature configuration.
    #[cfg(not(feature = "legacy-mceliece-hybrid-only"))]
    {
        assert_eq!(SuiteId::from_u16(0x0F01), Err(CtaiError::MalformedHeader));
    }

    // Explicitly verify 0x05 SessionChannel and 0x07 MerkleBatchSigned are rejected with
    // PolicyViolation even for v1.0-approved suites and valid epochs.
    let mut rng = NoopRng;
    let frodo_dk_seed = DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0u8; 64], epoch);
    let xw_dk_seed = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0u8; 64], epoch);
    assert_eq!(
        SessionChannel::<CtaiSovereignMaxFrodo>::accept(
            &mut rng,
            &frodo_dk_seed,
            &[],
            &[],
            &policy
        )
        .err(),
        Some(CtaiError::PolicyViolation)
    );
    assert_eq!(
        SessionChannel::<CtaiInteropXWing>::accept(&mut rng, &xw_dk_seed, &[], &[], &policy).err(),
        Some(CtaiError::PolicyViolation)
    );

    let frodo_sig_seed = SigningSeed::<CtaiSovereignMaxFrodo>::from_seed([0u8; 64], epoch);
    let xw_sig_seed = SigningSeed::<CtaiInteropXWing>::from_seed([0u8; 64], epoch);
    let sample_msgs = [b"msg".as_slice()];
    assert_eq!(
        sign_merkle_batch(&mut rng, &frodo_sig_seed, &sample_msgs, &[], &policy).err(),
        Some(CtaiError::PolicyViolation)
    );
    assert_eq!(
        sign_merkle_batch(&mut rng, &xw_sig_seed, &sample_msgs, &[], &policy).err(),
        Some(CtaiError::PolicyViolation)
    );

    // Explicitly verify 0x08 SeekableArchive and non-prediction-resistant RNG rejection under production_v1_any.
    assert_eq!(
        SeekableArchiveReader::<CtaiSovereignMaxFrodo>::from_seed(
            &[],
            &frodo_dk_seed,
            None,
            &[],
            &policy
        )
        .err(),
        Some(CtaiError::PolicyViolation)
    );
    assert_eq!(
        SeekableArchiveReader::<CtaiInteropXWing>::from_seed(&[], &xw_dk_seed, None, &[], &policy)
            .err(),
        Some(CtaiError::PolicyViolation)
    );
    assert_eq!(
        sign_envelope(&mut rng, &xw_sig_seed, b"msg", b"aad", false, &policy),
        Err(CtaiError::PolicyViolation)
    );
}

/// Proof 7: `BoundedMemorySink::write_authenticated_chunk` never overflows, never accepts
/// cumulative writes exceeding `max_bytes`, and permanently poisons on cap overflow so no
/// subsequent smaller writes can ever succeed.
#[kani::proof]
#[kani::unwind(80)]
fn proof_bounded_memory_sink_never_exceeds_cap() {
    let max_bytes: usize = kani::any();
    let scratch = [0x5Au8; 24];

    let l1: usize = kani::any();
    let l2: usize = kani::any();
    let l3: usize = kani::any();
    kani::assume(l1 <= scratch.len());
    kani::assume(l2 <= scratch.len());
    kani::assume(l3 <= scratch.len());

    let mut sink = BoundedMemorySink::new(max_bytes);
    let mut expected_total: usize = 0;
    let mut poisoned = false;

    for chunk_len in [l1, l2, l3] {
        let Some(chunk) = scratch.get(..chunk_len) else {
            return;
        };
        let would_fit = !poisoned
            && expected_total
                .checked_add(chunk_len)
                .is_some_and(|next| next <= max_bytes);

        let res = sink.write_authenticated_chunk(chunk);
        if would_fit {
            assert_eq!(res, Ok(()));
            expected_total += chunk_len;
            assert_eq!(sink.written_bytes(), expected_total as u64);
            assert!(sink.written_bytes() <= sink.max_bytes() as u64);
        } else {
            assert_eq!(res, Err(CtaiError::StreamStateViolation));
            poisoned = true;
            expected_total = 0;
            assert_eq!(sink.written_bytes(), 0);
            assert!(sink.written_bytes() <= sink.max_bytes() as u64);
        }
    }

    sink.abort();
}
