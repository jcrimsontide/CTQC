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

/// Kani-only cryptographic hash abstraction for policy proofs that never inspect hash output
/// content (SHA3-512 itself is verified separately via Tier-1 F* `libcrux-sha3` + KATs).
#[cfg(kani)]
#[allow(dead_code)]
fn kani_stub_sha3_512(_data: &[u8]) -> [u8; 64] {
    [0xA5u8; 64]
}

/// Kani-only Keccak-f[1600] permutation abstraction for `BoundedMemorySink` capacity/poisoning
/// proofs that never inspect sponge digests (`keccak_f1600` is verified separately via KATs and
/// 21-digest differential backend tests).
#[cfg(kani)]
#[allow(dead_code)]
fn kani_stub_keccak_f1600(_lanes: &mut [u64; 25]) {}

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
#[kani::unwind(8)]
fn proof_parse_header_never_panics_and_roundtrips() {
    // Phase A: arbitrary truncated headers (< 16 bytes) MUST always fail closed without allocating.
    let trunc_buf: [u8; COMMON_HEADER_BASE_BYTES - 1] = kani::any();
    let trunc_len: usize = kani::any();
    kani::assume(trunc_len <= trunc_buf.len());
    if let Some(short) = trunc_buf.get(..trunc_len) {
        let mut c = short;
        assert!(parse_header::<CtaiSovereignMaxFrodo>(&mut c).is_err());
    }

    // Phase B: arbitrary 20-byte header (16 B base + 4 B extension/trailing) with concrete
    // slice length (eliminating symbolic Vec::realloc explosion while quantifying over all 2^160
    // byte combinations).
    let buf: [u8; COMMON_HEADER_BASE_BYTES + 4] = kani::any();
    let input = buf.as_slice();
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
            assert_eq!(reencoded.len(), hdr.header_len);
            let idx: usize = kani::any();
            if idx < hdr.header_len {
                assert_eq!(reencoded.get(idx), input.get(idx));
            }
        }
    }
}

/// Proof 2: `parse_tlvs` never panics over arbitrary bounded bytes; every accepted entry list
/// has strictly ascending unique non-critical tags (`tag & 0x8000 == 0`), rejects critical
/// unknown tags, and roundtrips identically through `encode_tlvs`.
#[kani::proof]
#[kani::unwind(6)]
fn proof_parse_tlvs_strict_canonical_order() {
    // Phase A: truncated 1..=3 byte inputs MUST always fail closed.
    let short_buf: [u8; 3] = kani::any();
    let short_len: usize = kani::any();
    kani::assume(short_len >= 1 && short_len <= short_buf.len());
    if let Some(short) = short_buf.get(..short_len) {
        assert!(parse_tlvs(short).is_err());
    }

    // Phase B: arbitrary 8-byte buffer with fixed 0-byte TLV value lengths (covering 1 or 2
    // TLVs: ascending unique tags, duplicate tags, descending tags, critical >= 0x8000 tags,
    // and malformed non-zero lengths) plus a 6-byte single TLV with 2-byte symbolic value.
    let tag0: u16 = kani::any();
    let len0: u16 = kani::any();
    let tag1: u16 = kani::any();
    let len1: u16 = kani::any();
    kani::assume(len0 == 0 || len0 > 4);
    kani::assume(len1 == 0 || len1 > 0);
    let [t0_hi, t0_lo] = tag0.to_be_bytes();
    let [l0_hi, l0_lo] = len0.to_be_bytes();
    let [t1_hi, t1_lo] = tag1.to_be_bytes();
    let [l1_hi, l1_lo] = len1.to_be_bytes();
    let pair_buf = [t0_hi, t0_lo, l0_hi, l0_lo, t1_hi, t1_lo, l1_hi, l1_lo];

    let res = parse_tlvs(&pair_buf);
    if (tag0 & CRITICAL_TLV_THRESHOLD) != 0 {
        assert!(res.is_err());
    }
    if len0 == 0 && len1 == 0 && (tag1 <= tag0 || (tag1 & CRITICAL_TLV_THRESHOLD) != 0) {
        assert!(res.is_err());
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
            assert_eq!(bytes.len(), pair_buf.len());
            let idx: usize = kani::any();
            if idx < pair_buf.len() {
                assert_eq!(bytes.get(idx), pair_buf.get(idx));
            }
        }
    }

    // Phase C: single 6-byte TLV with 2-byte symbolic payload value.
    let val_tag: u16 = kani::any();
    let val_bytes: [u8; 2] = kani::any();
    let [vt_hi, vt_lo] = val_tag.to_be_bytes();
    let [vb0, vb1] = val_bytes;
    let one_buf = [vt_hi, vt_lo, 0u8, 2u8, vb0, vb1];
    let one_res = parse_tlvs(&one_buf);
    if (val_tag & CRITICAL_TLV_THRESHOLD) != 0 {
        assert!(one_res.is_err());
    } else if let Ok(entries) = one_res {
        assert_eq!(entries.len(), 1);
        let reencoded = encode_tlvs(&entries);
        assert!(reencoded.is_ok());
        if let Ok(bytes) = reencoded {
            assert_eq!(bytes.len(), one_buf.len());
            let idx: usize = kani::any();
            if idx < one_buf.len() {
                assert_eq!(bytes.get(idx), one_buf.get(idx));
            }
        }
    }
}

/// Proof 3: `validate_attached_sig_policy` never silently downgrades sender authentication:
/// rejects unsigned envelopes when `require_sender_signature == true` or when
/// `expected_sender_pk.is_some()`, rejects signed envelopes when `expected_sender_pk.is_none()`,
/// and enforces `sender.key_epoch() >= policy.min_key_epoch`.
#[kani::proof]
#[kani::stub(ctai_primitives::hash::sha3_512, kani_stub_sha3_512)]
#[kani::unwind(72)]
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
#[kani::unwind(20)]
fn proof_expected_context_from_canonical_aad_strict_canonical() {
    // Phase A1: arbitrary 0..=16 byte headers (magic, version == 0, entry_count == 0, truncation)
    // MUST always fail closed without panicking.
    let hdr_buf: [u8; 16] = kani::any();
    let hdr_len: usize = kani::any();
    kani::assume(hdr_len <= hdr_buf.len());
    if let Some(short) = hdr_buf.get(..hdr_len) {
        assert!(ExpectedContext::from_canonical_aad(short).is_err());
    }

    // Phase A2: concrete-length 2-entry canonical frame with arbitrary symbolic 1-byte keys and
    // 1-byte values: proves UTF-8 key check, strict ascending order (k1 <= k0 rejected), and
    // byte-identical canonical roundtrip without symbolic-size BTreeMap allocation blowup.
    let ver: u16 = kani::any();
    let k0: u8 = kani::any();
    let v0: u8 = kani::any();
    let k1: u8 = kani::any();
    let v1: u8 = kani::any();
    let [ver_hi, ver_lo] = ver.to_be_bytes();
    let mut two_entry = Vec::with_capacity(32);
    two_entry.extend_from_slice(CTAI_CTX_V1_MAGIC);
    two_entry.extend_from_slice(&[
        ver_hi, ver_lo, 0, 2, 0, 1, k0, 0, 0, 0, 1, v0, 0, 1, k1, 0, 0, 0, 1, v1,
    ]);

    let res2 = ExpectedContext::from_canonical_aad(&two_entry);
    if ver == 0 {
        assert_eq!(res2, Err(CtaiError::PolicyViolation));
    } else if k0 >= 0x80 || k1 >= 0x80 || k1 <= k0 {
        assert_eq!(res2, Err(CtaiError::MalformedHeader));
    } else {
        assert!(res2.is_ok());
        if let Ok(ctx) = res2 {
            assert_eq!(ctx.schema_version(), ver);
            let reencoded = ctx.to_canonical_aad();
            assert!(reencoded.is_ok());
            if let Ok(bytes) = reencoded {
                assert_eq!(bytes.len(), two_entry.len());
                let idx: usize = kani::any();
                if idx < two_entry.len() {
                    assert_eq!(bytes.get(idx), two_entry.get(idx));
                }
            }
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
                assert_eq!(bytes.len(), framed.len());
                let idx: usize = kani::any();
                if idx < framed.len() {
                    assert_eq!(bytes.get(idx), framed.get(idx));
                }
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
#[kani::unwind(16)]
fn proof_ste_receipt_from_bytes_never_panics_and_bounds_sig() {
    // Phase A: any truncated buffer <= fixed prefix MUST fail closed without allocating.
    let trunc_buf: [u8; RECEIPT_FIXED_PREFIX_BYTES] = kani::any();
    let trunc_len: usize = kani::any();
    kani::assume(trunc_len <= trunc_buf.len());
    if let Some(short) = trunc_buf.get(..trunc_len) {
        assert!(SteNonRepudiationReceipt::<CtaiSovereignMaxFrodo>::from_bytes(short).is_err());
    }

    // Phase B: arbitrary concrete-length receipt (fixed prefix + 4 B signature slot): quantifies
    // over all symbolic magic, suite_id, sender_epoch, 3x64B digests, u32 sig_len, and payload
    // bytes while keeping the accepted allocation concrete (4 B).
    let buf: [u8; RECEIPT_FIXED_PREFIX_BYTES + 4] = kani::any();
    let input = buf.as_slice();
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
#[kani::stub(ctai_primitives::simd_accel::keccak_f1600, kani_stub_keccak_f1600)]
#[kani::unwind(28)]
fn proof_bounded_memory_sink_never_exceeds_cap() {
    let max_bytes: usize = kani::any();
    let chunks: [&[u8]; 4] = [&[], &[0x5Au8; 5], &[0x3Cu8; 7], &[0xA5u8; 4]];

    let mut sink = BoundedMemorySink::new(max_bytes);
    let mut expected_total: usize = 0;
    let mut poisoned = false;

    for chunk in chunks {
        let chunk_len = chunk.len();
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
