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
    TlvEntry, VERSION_V1, encode_tlvs, parse_header, parse_tlvs, validate_attached_sig_policy,
    write_header,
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

#[cfg(kani)]
#[allow(dead_code)]
fn kani_stub_keccak_f1600(_lanes: &mut [u64; 25]) {}

#[cfg(kani)]
#[allow(dead_code)]
fn kani_stub_prepared_from_seed<S: ctai_combiners::CompositeSigSuite>(
    _seed: &SigningSeed<S>,
) -> Result<ctai_combiners::PreparedSigningKey<S>, CtaiError> {
    unreachable!("policy check must reject before key expansion")
}

/// Kani-only stream plaintext hasher abstraction for `BoundedMemorySink` capacity/poisoning
/// proofs that never inspect sponge digests (`Shake256Hasher` is verified separately via KATs
/// and 21-digest differential backend tests).
#[cfg(kani)]
#[allow(dead_code)]
fn kani_stub_absorb_stream_pt_chunk(
    _hasher: &mut ctai_primitives::hash::Shake256Hasher,
    _chunk_seq: u64,
    _pt: &[u8],
) {
}

#[cfg(kani)]
#[allow(dead_code)]
fn kani_stub_new_stream_pt_hasher() -> ctai_primitives::hash::Shake256Hasher {
    ctai_primitives::hash::Shake256Hasher::new()
}

#[cfg(kani)]
#[allow(dead_code)]
fn kani_stub_zeroize_shake256(_hasher: &mut ctai_primitives::hash::Shake256Hasher) {}

#[cfg(kani)]
#[allow(dead_code)]
fn kani_stub_zeroize_vec_u8(v: &mut Vec<u8>) {
    v.clear();
}

#[cfg(kani)]
#[allow(dead_code)]
fn kani_stub_push_secret_slab(
    _chunks: &mut Vec<crate::atomic_stream::SecretSlab>,
    _plaintext_chunk: &[u8],
) -> Result<(), CtaiError> {
    Ok(())
}

#[cfg(kani)]
#[allow(dead_code)]
fn kani_stub_populate_validated_entries_unreachable(
    _aad: &[u8],
    _schema_version: u16,
    _entry_count: usize,
    _expires_at_unix_s: Option<i64>,
    _not_before_unix_s: Option<i64>,
) -> Result<ExpectedContext, CtaiError> {
    unreachable!("wire validation must fail closed before BTreeMap allocation")
}

#[cfg(kani)]
#[allow(dead_code)]
fn kani_stub_validate_timestamp_utf8_key(bytes: &[u8]) -> Result<&str, CtaiError> {
    if ExpectedContext::eq_15_bytes(bytes, b"expires_at_unix") {
        Ok("expires_at_unix")
    } else if ExpectedContext::eq_15_bytes(bytes, b"not_before_unix") {
        Ok("not_before_unix")
    } else {
        Err(CtaiError::MalformedHeader)
    }
}

#[cfg(kani)]
#[allow(dead_code)]
fn kani_stub_populate_validated_entries_meta(
    _aad: &[u8],
    schema_version: u16,
    _entry_count: usize,
    expires_at_unix_s: Option<i64>,
    not_before_unix_s: Option<i64>,
) -> Result<ExpectedContext, CtaiError> {
    ExpectedContext::from_validated_meta_for_kani(
        schema_version,
        expires_at_unix_s,
        not_before_unix_s,
    )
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
#[kani::unwind(2)]
fn proof_parse_header_never_panics_and_roundtrips() {
    // Phase A: arbitrary truncated headers (< 16 bytes) MUST always fail closed without allocating.
    let trunc_buf: [u8; COMMON_HEADER_BASE_BYTES - 1] = kani::any();
    let trunc_len: usize = kani::any();
    kani::assume(trunc_len <= trunc_buf.len());
    if let Some(short) = trunc_buf.get(..trunc_len) {
        let mut c = short;
        assert!(parse_header::<CtaiSovereignMaxFrodo>(&mut c).is_err());
    }

    // Phase B: arbitrary 16-byte base header (all 2^128 combinations, including arbitrary ext_len):
    // rejects non-zero ext_len on a 16-byte buffer, and proves bijective write_header roundtrip
    // for every accepted header.
    let base_buf: [u8; COMMON_HEADER_BASE_BYTES] = kani::any();
    let mut base_cursor = base_buf.as_slice();
    if let Ok(hdr) = parse_header::<CtaiSovereignMaxFrodo>(&mut base_cursor) {
        assert_eq!(base_buf[0], MAGIC[0]);
        assert_eq!(base_buf[1], MAGIC[1]);
        assert_eq!(base_buf[2], MAGIC[2]);
        assert_eq!(base_buf[3], MAGIC[3]);
        assert_eq!(base_buf[4], VERSION_V1);
        assert_eq!(hdr.suite_id, SuiteId::CtaiSovereignMaxFrodo);
        assert_eq!(
            EnvelopeType::from_u8(hdr.envelope_type as u8),
            Ok(hdr.envelope_type)
        );
        assert_eq!(hdr.flags & !hdr.envelope_type.allowed_flags_mask(), 0);
        assert_eq!(hdr.header_len, COMMON_HEADER_BASE_BYTES);
        assert!(base_cursor.is_empty());
        assert!(hdr.extensions.is_empty());

        let mut reencoded = Vec::with_capacity(COMMON_HEADER_BASE_BYTES);
        let write_res = write_header(
            &mut reencoded,
            hdr.envelope_type,
            hdr.suite_id,
            hdr.key_epoch,
            hdr.flags,
            &[],
        );
        assert!(write_res.is_ok());
        assert_eq!(reencoded.len(), COMMON_HEADER_BASE_BYTES);
        assert_eq!(reencoded[0], base_buf[0]);
        assert_eq!(reencoded[1], base_buf[1]);
        assert_eq!(reencoded[2], base_buf[2]);
        assert_eq!(reencoded[3], base_buf[3]);
        assert_eq!(reencoded[4], base_buf[4]);
        assert_eq!(reencoded[5], base_buf[5]);
        assert_eq!(reencoded[6], base_buf[6]);
        assert_eq!(reencoded[7], base_buf[7]);
        assert_eq!(reencoded[8], base_buf[8]);
        assert_eq!(reencoded[9], base_buf[9]);
        assert_eq!(reencoded[10], base_buf[10]);
        assert_eq!(reencoded[11], base_buf[11]);
        assert_eq!(reencoded[12], base_buf[12]);
        assert_eq!(reencoded[13], base_buf[13]);
        assert_eq!(reencoded[14], base_buf[14]);
        assert_eq!(reencoded[15], base_buf[15]);
    }
}

/// Proof 1b: 20-byte header with concrete 4-byte extension slot (`ext_len == 4`, arbitrary
/// symbolic TLV tag/len) proves extension delegation to `parse_tlvs` and bijective roundtrip
/// through `encode_tlvs` + `write_header`.
#[kani::proof]
#[kani::unwind(2)]
fn proof_parse_header_with_tlv_extension_roundtrips() {
    let env_type_byte: u8 = kani::any();
    let epoch: u32 = kani::any();
    let flags: u16 = kani::any();
    let tlv_tag: u16 = kani::any();
    let tlv_len: u16 = kani::any();
    let [s_hi, s_lo] = SuiteId::CtaiSovereignMaxFrodo.to_be_bytes();
    let [e0, e1, e2, e3] = epoch.to_be_bytes();
    let [f_hi, f_lo] = flags.to_be_bytes();
    let [t_hi, t_lo] = tlv_tag.to_be_bytes();
    let [l_hi, l_lo] = tlv_len.to_be_bytes();
    let ext_hdr_buf = [
        MAGIC[0],
        MAGIC[1],
        MAGIC[2],
        MAGIC[3],
        VERSION_V1,
        env_type_byte,
        s_hi,
        s_lo,
        e0,
        e1,
        e2,
        e3,
        f_hi,
        f_lo,
        0u8,
        4u8,
        t_hi,
        t_lo,
        l_hi,
        l_lo,
    ];
    let mut ext_cursor = ext_hdr_buf.as_slice();
    if let Ok(hdr) = parse_header::<CtaiSovereignMaxFrodo>(&mut ext_cursor) {
        assert_eq!(hdr.header_len, ext_hdr_buf.len());
        assert!(ext_cursor.is_empty());
        assert_eq!(hdr.extensions.len(), 1);
        assert_eq!(hdr.extensions[0].tag, tlv_tag);
        assert!(hdr.extensions[0].value.is_empty());
        assert_eq!(tlv_len, 0);
        assert_eq!(tlv_tag & CRITICAL_TLV_THRESHOLD, 0);
        let single_tlv = [TlvEntry {
            tag: hdr.extensions[0].tag,
            value: Vec::new(),
        }];
        let ext_bytes_res = encode_tlvs(&single_tlv);
        assert!(ext_bytes_res.is_ok());
        if let Ok(ext_bytes) = ext_bytes_res {
            assert_eq!(ext_bytes.len(), 4);
            let ext_arr = [ext_bytes[0], ext_bytes[1], ext_bytes[2], ext_bytes[3]];
            let mut reencoded = Vec::with_capacity(ext_hdr_buf.len());
            assert!(
                write_header(
                    &mut reencoded,
                    hdr.envelope_type,
                    hdr.suite_id,
                    hdr.key_epoch,
                    hdr.flags,
                    &ext_arr,
                )
                .is_ok()
            );
            assert_eq!(reencoded.len(), ext_hdr_buf.len());
            assert_eq!(reencoded[5], ext_hdr_buf[5]);
            assert_eq!(reencoded[8], ext_hdr_buf[8]);
            assert_eq!(reencoded[11], ext_hdr_buf[11]);
            assert_eq!(reencoded[12], ext_hdr_buf[12]);
            assert_eq!(reencoded[13], ext_hdr_buf[13]);
            assert_eq!(reencoded[15], 4);
            assert_eq!(reencoded[16], ext_hdr_buf[16]);
            assert_eq!(reencoded[17], ext_hdr_buf[17]);
            assert_eq!(reencoded[18], 0);
            assert_eq!(reencoded[19], 0);
        }
    }
}

/// Proof 2: `parse_tlvs` never panics over arbitrary bounded bytes; every accepted entry list
/// has strictly ascending unique non-critical tags (`tag & 0x8000 == 0`), rejects critical
/// unknown tags, and roundtrips identically through `encode_tlvs`.
#[kani::proof]
#[kani::unwind(3)]
fn proof_parse_tlvs_strict_canonical_order() {
    // Phase A: truncated 1..=3 byte inputs MUST always fail closed.
    let short_buf: [u8; 3] = kani::any();
    let short_len: usize = kani::any();
    kani::assume(short_len >= 1 && short_len <= short_buf.len());
    if let Some(short) = short_buf.get(..short_len) {
        assert!(parse_tlvs(short).is_err());
    }

    // Phase B: 8-byte buffer with 2 zero-length TLVs (or invalid non-zero length):
    // proves ascending unique tag enforcement, critical >= 0x8000 rejection, and exact
    // bijective roundtrip via concrete-length `encode_tlvs` substitution.
    let tag0: u16 = kani::any();
    let len0: u16 = kani::any();
    let tag1: u16 = kani::any();
    let len1: u16 = kani::any();
    kani::assume(len0 == 0 || len0 > 4);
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
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].tag, tag0);
        assert_eq!(entries[1].tag, tag1);
        assert_eq!(entries[0].tag & CRITICAL_TLV_THRESHOLD, 0);
        assert_eq!(entries[1].tag & CRITICAL_TLV_THRESHOLD, 0);
        assert!(entries[0].tag < entries[1].tag);
        assert!(entries[0].value.is_empty());
        assert!(entries[1].value.is_empty());

        let canonical_pair = [
            TlvEntry {
                tag: entries[0].tag,
                value: Vec::new(),
            },
            TlvEntry {
                tag: entries[1].tag,
                value: Vec::new(),
            },
        ];
        let reencoded = encode_tlvs(&canonical_pair);
        assert!(reencoded.is_ok());
        if let Ok(bytes) = reencoded {
            assert_eq!(bytes.len(), pair_buf.len());
            assert_eq!(bytes[0], pair_buf[0]);
            assert_eq!(bytes[1], pair_buf[1]);
            assert_eq!(bytes[2], pair_buf[2]);
            assert_eq!(bytes[3], pair_buf[3]);
            assert_eq!(bytes[4], pair_buf[4]);
            assert_eq!(bytes[5], pair_buf[5]);
            assert_eq!(bytes[6], pair_buf[6]);
            assert_eq!(bytes[7], pair_buf[7]);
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

/// Proof 4a: Arbitrary 0..=16 byte `CTAI-CTX-v1` headers (bad magic, `schema_version == 0`,
/// `entry_count == 0`, or truncated header with zero entry bytes) MUST always fail closed without
/// panicking and before allocating any `BTreeMap` entries.
#[kani::proof]
#[kani::stub(
    ExpectedContext::populate_validated_entries,
    kani_stub_populate_validated_entries_unreachable
)]
#[kani::unwind(2)]
fn proof_expected_context_truncated_headers_fail_closed() {
    let hdr_buf: [u8; 16] = kani::any();
    let hdr_len: usize = kani::any();
    kani::assume(hdr_len <= hdr_buf.len());
    if let Some(short) = hdr_buf.get(..hdr_len) {
        assert!(ExpectedContext::from_canonical_aad(short).is_err());
    }
}

/// Proof 4: `ExpectedContext::from_canonical_aad` strictly rejects inverted time bounds
/// (`not_before > expires_at`) with `PolicyViolation` before allocating any `BTreeMap` entries,
/// and accepts exact parsed `(not_before, expires_at)` bounds whenever `not_before <= expires_at`.
#[kani::proof]
#[kani::stub(
    ExpectedContext::populate_validated_entries,
    kani_stub_populate_validated_entries_meta
)]
#[kani::stub(
    ExpectedContext::validate_utf8_key,
    kani_stub_validate_timestamp_utf8_key
)]
#[kani::unwind(3)]
fn proof_expected_context_from_canonical_aad_strict_canonical() {
    let nb: i64 = kani::any();
    let exp: i64 = kani::any();
    let [e0, e1, e2, e3, e4, e5, e6, e7] = exp.to_be_bytes();
    let [n0, n1, n2, n3, n4, n5, n6, n7] = nb.to_be_bytes();
    let framed: [u8; 74] = [
        b'C', b'T', b'A', b'I', b'-', b'C', b'T', b'X', b'-', b'v', b'1', 0, 0,
        1, // schema_version = 1
        0, 2, // entry_count = 2
        0, 15, // len("expires_at_unix") = 15
        b'e', b'x', b'p', b'i', b'r', b'e', b's', b'_', b'a', b't', b'_', b'u', b'n', b'i', b'x',
        0, 0, 0, 8, // len(exp) = 8
        e0, e1, e2, e3, e4, e5, e6, e7, 0, 15, // len("not_before_unix") = 15
        b'n', b'o', b't', b'_', b'b', b'e', b'f', b'o', b'r', b'e', b'_', b'u', b'n', b'i', b'x',
        0, 0, 0, 8, // len(nb) = 8
        n0, n1, n2, n3, n4, n5, n6, n7,
    ];

    let parsed = ExpectedContext::from_canonical_aad(&framed);
    if nb > exp {
        assert_eq!(parsed, Err(CtaiError::PolicyViolation));
    } else {
        assert!(parsed.is_ok());
        if let Ok(ctx) = parsed {
            assert_eq!(ctx.schema_version(), 1);
            assert_eq!(ctx.not_before_unix_s(), Some(nb));
            assert_eq!(ctx.expires_at_unix_s(), Some(exp));
        }
    }
}

/// Proof 4b: 2-entry canonical `CTAI-CTX-v1` frame with arbitrary symbolic 1-byte keys/values
/// proves `schema_version == 0` -> `PolicyViolation`, non-UTF8 or non-ascending keys ->
/// `MalformedHeader`, and exact canonical acceptance for all valid ordered pairs.
#[kani::proof]
#[kani::stub(
    ExpectedContext::populate_validated_entries,
    kani_stub_populate_validated_entries_meta
)]
#[kani::unwind(4)]
fn proof_expected_context_two_entry_order_and_bad_timestamp() {
    let ver: u16 = kani::any();
    let k0: u8 = kani::any();
    let v0: u8 = kani::any();
    let k1: u8 = kani::any();
    let v1: u8 = kani::any();
    let [ver_hi, ver_lo] = ver.to_be_bytes();
    let mut two_entry = [0u8; 32];
    two_entry[0..12].copy_from_slice(CTAI_CTX_V1_MAGIC);
    two_entry[12..32].copy_from_slice(&[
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
        }
    }
}

/// Proof 4c: Malformed (non-8-byte) `expires_at_unix` timestamp entry MUST always fail closed
/// with `PolicyViolation` before allocating any `BTreeMap` entries.
#[kani::proof]
#[kani::stub(
    ExpectedContext::populate_validated_entries,
    kani_stub_populate_validated_entries_unreachable
)]
#[kani::unwind(17)]
fn proof_expected_context_malformed_timestamp_rejected() {
    let bad_ts_val: [u8; 4] = kani::any();
    let mut bad_framed = [0u8; 41];
    bad_framed[0..12].copy_from_slice(CTAI_CTX_V1_MAGIC);
    bad_framed[12..14].copy_from_slice(&1u16.to_be_bytes());
    bad_framed[14..16].copy_from_slice(&1u16.to_be_bytes());
    bad_framed[16..18].copy_from_slice(&15u16.to_be_bytes());
    bad_framed[18..33].copy_from_slice(b"expires_at_unix");
    bad_framed[33..37].copy_from_slice(&4u32.to_be_bytes());
    bad_framed[37..41].copy_from_slice(&bad_ts_val);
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
#[kani::unwind(14)]
fn proof_ste_receipt_from_bytes_never_panics_and_bounds_sig() {
    // Phase A: any truncated buffer <= fixed prefix MUST fail closed without allocating.
    let trunc_fill: u8 = kani::any();
    let trunc_buf = [trunc_fill; RECEIPT_FIXED_PREFIX_BYTES];
    let trunc_len: usize = kani::any();
    kani::assume(trunc_len <= trunc_buf.len());
    if let Some(short) = trunc_buf.get(..trunc_len) {
        assert!(SteNonRepudiationReceipt::<CtaiSovereignMaxFrodo>::from_bytes(short).is_err());
    }

    // Phase B: concrete-length receipt (fixed prefix + 4 B signature slot) with fully symbolic
    // magic, suite_id, sender_epoch, sig_len, sig_bundle, and symbolic per-digest fill bytes
    // (the three 64-byte digests are opaque copy-only payload fields with no control-flow checks).
    let magic: [u8; 12] = kani::any();
    let suite_id: [u8; 2] = kani::any();
    let sender_epoch: [u8; 4] = kani::any();
    let d0: u8 = kani::any();
    let d1: u8 = kani::any();
    let d2: u8 = kani::any();
    let sig_len: [u8; 4] = kani::any();
    let sig_tail: [u8; 4] = kani::any();

    let mut buf = [0u8; RECEIPT_FIXED_PREFIX_BYTES + 4];
    buf[0..12].copy_from_slice(&magic);
    buf[12..14].copy_from_slice(&suite_id);
    buf[14..18].copy_from_slice(&sender_epoch);
    buf[18..82].fill(d0);
    buf[82..146].fill(d1);
    buf[146..210].fill(d2);
    buf[210..214].copy_from_slice(&sig_len);
    buf[214..218].copy_from_slice(&sig_tail);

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
#[kani::stub(ctai_primitives::hash::sha3_512, kani_stub_sha3_512)]
#[kani::stub(ctai_primitives::simd_accel::keccak_f1600, kani_stub_keccak_f1600)]
#[kani::stub(
    ctai_combiners::PreparedSigningKey::from_seed,
    kani_stub_prepared_from_seed
)]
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
#[kani::stub(
    crate::stream::absorb_stream_pt_chunk,
    kani_stub_absorb_stream_pt_chunk
)]
#[kani::stub(crate::stream::new_stream_pt_hasher, kani_stub_new_stream_pt_hasher)]
#[kani::stub(<ctai_primitives::hash::Shake256Hasher as zeroize::Zeroize>::zeroize, kani_stub_zeroize_shake256)]
#[kani::stub(crate::atomic_stream::zeroize_secret_slab, kani_stub_zeroize_vec_u8)]
#[kani::stub(crate::atomic_stream::push_secret_slab, kani_stub_push_secret_slab)]
#[kani::unwind(4)]
fn proof_bounded_memory_sink_never_exceeds_cap() {
    let max_bytes: usize = kani::any();

    let mut sink = BoundedMemorySink::new(max_bytes);
    // Empty chunk must always succeed for any max_bytes (including 0) and allocate zero slabs.
    assert_eq!(sink.write_authenticated_chunk(&[]), Ok(()));
    assert_eq!(sink.written_bytes(), 0);
    assert_eq!(sink.staged_chunk_count(), 0);

    // Two strictly shrinking non-empty chunks prove fit, cumulative overflow poisoning, wipe,
    // and permanent rejection of a smaller subsequent write (`2 B`) that would otherwise fit
    // when `max_bytes == 2`.
    let chunks: [&[u8]; 2] = [&[0x5Au8; 3], &[0x3Cu8; 2]];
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
