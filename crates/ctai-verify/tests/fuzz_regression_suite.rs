//! Deterministic parser and protocol state-machine fuzz regression suite.
//!
//! Drives 3,000+ deterministic Xoshiro256++-generated mutated, truncated, bit-flipped,
//! oversized-length-field, trailing-byte, cross-suite, and random inputs across every wire
//! parser, key parser, envelope opener, stream opener, `0x05 SessionChannel` state machine,
//! and `0x07 MerkleBatchSigned` verifier. Asserts zero panics, zero hangs, strict fail-closed
//! rejection of all mutated authenticated wire messages, and live-session preservation under
//! adversarial frame/rekey injection.

#![forbid(unsafe_code)]

use ctai_combiners::{
    ExpandedDecapsulationKey, PreparedSigningKey, keygen_from_seed, parse_encapsulation_key,
    parse_verifying_key, sig_keygen_from_seed,
};
use ctai_envelope::wire::{TlvEntry, encode_tlvs, parse_header, parse_tlvs};
use ctai_envelope::{
    AtomicStreamOpener, BoundedMemorySink, EnvelopeSuite, ExpectedContext, MerkleInclusionProof,
    RecipientMode, RequiredContextSchema, SessionChannel, StagedSink, SteNonRepudiationReceipt,
    StreamOpener, StreamSealer, inspect_header_untrusted, open_anonymous_object_expanded,
    open_authenticated_object_expanded, open_authenticated_object_expanded_with_receipt,
    open_envelope, open_envelope_expanded, open_multi_recipient, open_multi_recipient_expanded,
    seal_authenticated_object_prepared, seal_envelope, seal_envelope_prepared,
    seal_multi_recipient, sign_envelope_prepared, sign_merkle_batch_prepared,
    verify_merkle_batch_header, verify_merkle_item_proof, verify_signed_envelope,
    verify_ste_receipt,
};
use ctai_primitives::drbg::{CtaiDrbg, CtaiFastDrbg, EntropySource};
use ctai_primitives::{
    Cnsa2Strict, CtaiError, CtaiInteropXWing, CtaiSovereignMaxFrodo, CtaiSovereignStreamAegis,
    DecapsulationSeed, MinimumPolicy, SigningSeed, SuiteId,
};

struct DetEntropy(u8);

impl EntropySource for DetEntropy {
    fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), CtaiError> {
        for (i, b) in dest.iter_mut().enumerate() {
            *b = self.0.wrapping_add(i as u8).wrapping_mul(37);
        }
        self.0 = self.0.wrapping_add(13);
        Ok(())
    }
}

/// Deterministic Xoshiro256++ PRNG for reproducible stress fuzzing.
struct Xoshiro256Pp {
    s: [u64; 4],
}

impl Xoshiro256Pp {
    fn from_seed(seed: u64) -> Self {
        let mut x = seed;
        let mut next_sm = || {
            x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = x;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };
        Self {
            s: [next_sm(), next_sm(), next_sm(), next_sm()],
        }
    }

    fn next_u64(&mut self) -> u64 {
        let res = self.s[0]
            .wrapping_add(self.s[3])
            .rotate_left(23)
            .wrapping_add(self.s[0]);
        let t = self.s[1] << 17;
        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];
        self.s[2] ^= t;
        self.s[3] = self.s[3].rotate_left(45);
        res
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }

    fn fill_bytes(&mut self, dst: &mut [u8]) {
        for chunk in dst.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            for (d, &s) in chunk.iter_mut().zip(v.iter()) {
                *d = s;
            }
        }
    }

    fn random_vec(&mut self, max_len: usize) -> Vec<u8> {
        let len = self.next_usize(max_len.saturating_add(1));
        let mut out = vec![0u8; len];
        self.fill_bytes(&mut out);
        out
    }

    /// Produces a mutated copy of `src` guaranteed to differ from `src`:
    /// single-bit flip, truncation, trailing bytes, oversized length-field splice, or multi-byte edit.
    fn mutate_strict(&mut self, src: &[u8]) -> Vec<u8> {
        if src.is_empty() {
            return vec![(self.next_u64() as u8) | 1];
        }
        let mode = self.next_usize(6);
        let mut out = src.to_vec();
        match mode {
            0 => {
                // Single-bit flip anywhere in the wire payload
                let pos = self.next_usize(out.len());
                let bit = 1u8 << (self.next_u64() & 7);
                if let Some(b) = out.get_mut(pos) {
                    *b ^= bit;
                }
            }
            1 => {
                // Strict prefix truncation
                let cut = self.next_usize(out.len());
                out.truncate(cut);
            }
            2 => {
                // Trailing byte(s) appended
                let extra = 1 + self.next_usize(16);
                for _ in 0..extra {
                    out.push(self.next_u64() as u8);
                }
            }
            3 => {
                // Oversized big-endian length-field injection (0xFF_FF or 0xFF_FF_FF_FF)
                if out.len() >= 4 {
                    let pos = self.next_usize(out.len() - 3);
                    let huge = if (self.next_u64() & 1) == 0 {
                        [0xFFu8, 0xFF, 0xFF, 0xFF]
                    } else {
                        [0x7F, 0xFF, 0xFF, 0xFF]
                    };
                    if let Some(slot) = out.get_mut(pos..pos + 4) {
                        slot.copy_from_slice(&huge);
                    }
                } else if let Some(b) = out.first_mut() {
                    *b ^= 0xFF;
                }
            }
            4 => {
                // Header-zone corruption (first 40 bytes)
                let hi = out.len().min(40);
                let pos = self.next_usize(hi);
                let bit = 1u8 << (self.next_u64() & 7);
                if let Some(b) = out.get_mut(pos) {
                    *b ^= bit;
                }
            }
            _ => {
                // Tail/tag-zone corruption (last 80 bytes)
                let start = out.len().saturating_sub(80);
                let span = out.len().saturating_sub(start).max(1);
                let pos = start + self.next_usize(span);
                let bit = 1u8 << (self.next_u64() & 7);
                if let Some(b) = out.get_mut(pos) {
                    *b ^= bit;
                }
            }
        }
        if out == src {
            if let Some(b) = out.last_mut() {
                *b ^= 0x80;
            } else {
                out.push(0x01);
            }
        }
        out
    }
}

#[test]
fn fuzz_regression_header_tlv_and_key_parsers() -> Result<(), CtaiError> {
    let mut prng = Xoshiro256Pp::from_seed(0xC7AC_0001_5EED_F001);
    let mut rng = CtaiFastDrbg::new_from_entropy(DetEntropy(1))?;

    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let sov = MinimumPolicy::sovereign_max(1, &exp);
    let interop = MinimumPolicy::interop_xwing(1, &exp);
    let cnsa = MinimumPolicy::cnsa2_strict_opt_in(1, &exp);

    let xw_sk = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x11u8; 64], 2);
    let xw_ek = keygen_from_seed(&xw_sk)?;
    let xw_sig_sk = SigningSeed::<CtaiInteropXWing>::from_seed([0x12u8; 64], 2);
    let xw_vk = sig_keygen_from_seed(&xw_sig_sk)?;

    let cnsa_sk = DecapsulationSeed::<Cnsa2Strict>::from_seed([0x13u8; 64], 2);
    let cnsa_ek = keygen_from_seed(&cnsa_sk)?;
    let cnsa_sig_sk = SigningSeed::<Cnsa2Strict>::from_seed([0x14u8; 64], 2);
    let cnsa_vk = sig_keygen_from_seed(&cnsa_sig_sk)?;

    let frodo_sk = DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0x15u8; 64], 2);
    let frodo_ek = keygen_from_seed(&frodo_sk)?;
    let frodo_sig_sk = SigningSeed::<CtaiSovereignMaxFrodo>::from_seed([0x16u8; 64], 2);
    let frodo_vk = sig_keygen_from_seed(&frodo_sig_sk)?;

    let valid_xw_env = seal_envelope(&mut rng, &xw_ek, None, b"hdr-fuzz", b"aad", &interop)?;
    let valid_cnsa_env = seal_envelope(&mut rng, &cnsa_ek, None, b"hdr-fuzz", b"aad", &cnsa)?;
    let valid_frodo_env = seal_envelope(&mut rng, &frodo_ek, None, b"hdr-fuzz", b"aad", &sov)?;

    // Valid canonical TLV block
    let valid_tlv = encode_tlvs(&[
        TlvEntry {
            tag: 0x0001,
            value: vec![0xAA, 0xBB],
        },
        TlvEntry {
            tag: 0x0042,
            value: vec![0x11; 16],
        },
    ])?;
    assert_eq!(parse_tlvs(&valid_tlv)?.len(), 2);

    // 450 fuzzed inputs across parse_header and parse_tlvs (random, truncated, critical TLV, oversized)
    for i in 0..450usize {
        let mut raw = match i % 5 {
            0 => prng.random_vec(96),
            1 => prng.mutate_strict(&valid_tlv),
            2 => prng.mutate_strict(
                valid_xw_env
                    .get(..valid_xw_env.len().min(64))
                    .unwrap_or(&valid_xw_env),
            ),
            3 => {
                // Critical tag >= 0x8000 or duplicate/unsorted tags
                let mut v = Vec::new();
                let t1: u16 = if (i & 1) == 0 { 0x8000 } else { 0x0020 };
                let t2: u16 = if (i & 1) == 0 { 0x8001 } else { 0x0010 };
                v.extend_from_slice(&t1.to_be_bytes());
                v.extend_from_slice(&2u16.to_be_bytes());
                v.extend_from_slice(&[1, 2]);
                v.extend_from_slice(&t2.to_be_bytes());
                v.extend_from_slice(&2u16.to_be_bytes());
                v.extend_from_slice(&[3, 4]);
                v
            }
            _ => {
                // Oversized header_ext > 4096 B
                let mut v = vec![0x00u8; 4120];
                prng.fill_bytes(&mut v);
                v
            }
        };

        let _ = parse_tlvs(&raw);
        let mut c1 = raw.as_slice();
        let _ = parse_header::<CtaiInteropXWing>(&mut c1);
        let mut c2 = raw.as_slice();
        let _ = parse_header::<CtaiSovereignMaxFrodo>(&mut c2);
        let mut c3 = raw.as_slice();
        let _ = parse_header::<CtaiSovereignStreamAegis>(&mut c3);
        let mut c4 = raw.as_slice();
        let _ = parse_header::<Cnsa2Strict>(&mut c4);

        // Critical tags and oversized TLV buffers MUST always fail
        if i % 5 == 3 || i % 5 == 4 {
            assert!(parse_tlvs(&raw).is_err());
        }
        // Zero-length or short magic prefix MUST fail parse_header
        raw.truncate(i % 16);
        let mut short_c = raw.as_slice();
        assert!(parse_header::<CtaiInteropXWing>(&mut short_c).is_err());
    }

    // Cross-suite header confusion MUST fail closed with PolicyViolation
    let mut cross_c1 = valid_xw_env.as_slice();
    assert_eq!(
        parse_header::<CtaiSovereignMaxFrodo>(&mut cross_c1),
        Err(CtaiError::PolicyViolation)
    );
    let mut cross_c2 = valid_cnsa_env.as_slice();
    assert_eq!(
        parse_header::<CtaiInteropXWing>(&mut cross_c2),
        Err(CtaiError::PolicyViolation)
    );
    let mut cross_c3 = valid_frodo_env.as_slice();
    assert_eq!(
        parse_header::<Cnsa2Strict>(&mut cross_c3),
        Err(CtaiError::PolicyViolation)
    );

    // 400 fuzzed inputs across parse_encapsulation_key & parse_verifying_key (including cross-suite)
    assert!(parse_encapsulation_key::<CtaiInteropXWing>(xw_ek.as_wire_bytes())? == xw_ek);
    assert!(parse_verifying_key::<CtaiInteropXWing>(xw_vk.as_wire_bytes())? == xw_vk);
    assert!(parse_encapsulation_key::<Cnsa2Strict>(cnsa_ek.as_wire_bytes())? == cnsa_ek);
    assert!(parse_verifying_key::<Cnsa2Strict>(cnsa_vk.as_wire_bytes())? == cnsa_vk);
    assert!(
        parse_encapsulation_key::<CtaiSovereignMaxFrodo>(frodo_ek.as_wire_bytes())? == frodo_ek
    );
    assert!(parse_verifying_key::<CtaiSovereignMaxFrodo>(frodo_vk.as_wire_bytes())? == frodo_vk);

    // Cross-suite key parsing MUST reject
    assert_eq!(
        parse_encapsulation_key::<Cnsa2Strict>(xw_ek.as_wire_bytes()).err(),
        Some(CtaiError::PolicyViolation)
    );
    assert_eq!(
        parse_encapsulation_key::<CtaiInteropXWing>(frodo_ek.as_wire_bytes()).err(),
        Some(CtaiError::PolicyViolation)
    );
    assert_eq!(
        parse_verifying_key::<Cnsa2Strict>(xw_vk.as_wire_bytes()).err(),
        Some(CtaiError::PolicyViolation)
    );
    assert_eq!(
        parse_verifying_key::<CtaiInteropXWing>(frodo_vk.as_wire_bytes()).err(),
        Some(CtaiError::PolicyViolation)
    );

    for i in 0..400usize {
        match i % 4 {
            0 => {
                // Truncated or trailing-byte EK MUST fail
                let mut m = xw_ek.as_wire_bytes().to_vec();
                if (i & 1) == 0 {
                    let cut = prng.next_usize(m.len());
                    m.truncate(cut);
                } else {
                    m.push(0x42);
                }
                assert!(parse_encapsulation_key::<CtaiInteropXWing>(&m).is_err());
            }
            1 => {
                // Truncated or trailing-byte VK MUST fail
                let mut m = xw_vk.as_wire_bytes().to_vec();
                if (i & 1) == 0 {
                    let cut = prng.next_usize(m.len());
                    m.truncate(cut);
                } else {
                    m.push(0x24);
                }
                assert!(parse_verifying_key::<CtaiInteropXWing>(&m).is_err());
            }
            2 => {
                // Mutated header/length bytes in CNSA/Frodo EK & VK
                let mut m_ek = cnsa_ek.as_wire_bytes().to_vec();
                let pos = prng.next_usize(12.min(m_ek.len()));
                if let Some(b) = m_ek.get_mut(pos) {
                    *b ^= 0xFF;
                }
                let _ = parse_encapsulation_key::<Cnsa2Strict>(&m_ek);

                let mut m_vk = frodo_vk.as_wire_bytes().to_vec();
                let pos2 = prng.next_usize(12.min(m_vk.len()));
                if let Some(b) = m_vk.get_mut(pos2) {
                    *b ^= 0xFF;
                }
                let _ = parse_verifying_key::<CtaiSovereignMaxFrodo>(&m_vk);
            }
            _ => {
                // Completely random garbage
                let r = prng.random_vec(256);
                let _ = parse_encapsulation_key::<CtaiInteropXWing>(&r);
                let _ = parse_verifying_key::<CtaiInteropXWing>(&r);
                let _ = parse_encapsulation_key::<Cnsa2Strict>(&r);
                let _ = parse_verifying_key::<Cnsa2Strict>(&r);
            }
        }
    }

    Ok(())
}

fn fuzz_single_suite<S: EnvelopeSuite>(
    prng: &mut Xoshiro256Pp,
    rng: &mut CtaiFastDrbg<DetEntropy>,
    policy: MinimumPolicy,
    seed: u8,
    expanded_iters: usize,
    seed_only_iters: usize,
    use_cached_frodo: bool,
) -> Result<(), CtaiError> {
    let sk = DecapsulationSeed::<S>::from_seed([seed; 64], 2);
    let dk = if use_cached_frodo {
        ExpandedDecapsulationKey::from_seed(&sk)?.with_cached_frodo_matrix_a()
    } else {
        ExpandedDecapsulationKey::from_seed(&sk)?
    };
    let ek = dk.encapsulation_key();
    let sig_sk = SigningSeed::<S>::from_seed([seed.wrapping_add(1); 64], 2);
    let sig_prep = PreparedSigningKey::from_seed(&sig_sk)?;
    let sig_vk = sig_keygen_from_seed(&sig_sk)?;

    let aad = b"ctqc-fuzz-single-aad";
    let pt = b"ctqc-fuzz-regression-single-recipient-plaintext-payload";

    let valid_unsigned = seal_envelope(rng, ek, None, pt, aad, &policy)?;
    let valid_signed = seal_envelope_prepared(rng, ek, Some(&sig_prep), pt, aad, &policy)?;

    assert_eq!(
        open_envelope_expanded(&dk, None, &valid_unsigned, aad, &policy)?.as_slice(),
        pt.as_slice()
    );
    assert_eq!(
        open_envelope_expanded(&dk, Some(&sig_vk), &valid_signed, aad, &policy)?.as_slice(),
        pt.as_slice()
    );

    // Every strict mutation of valid unsigned or signed 0x01 envelope MUST fail closed
    for i in 0..expanded_iters {
        let m_u = prng.mutate_strict(&valid_unsigned);
        assert!(
            open_envelope_expanded(&dk, None, &m_u, aad, &policy).is_err(),
            "mutated unsigned 0x01 ({}) unexpectedly opened at iter {i}",
            S::NAME
        );
        if i % 3 == 0 {
            let m_s = prng.mutate_strict(&valid_signed);
            assert!(
                open_envelope_expanded(&dk, Some(&sig_vk), &m_s, aad, &policy).is_err(),
                "mutated signed 0x01 ({}) unexpectedly opened at iter {i}",
                S::NAME
            );
        }
    }

    // Exercise seed-only open_envelope directly on mutated & random inputs
    for _ in 0..seed_only_iters {
        let m_u = prng.mutate_strict(&valid_unsigned);
        assert!(open_envelope(&sk, None, &m_u, aad, &policy).is_err());
        let garbage = prng.random_vec(128);
        assert!(open_envelope(&sk, None, &garbage, aad, &policy).is_err());
    }

    Ok(())
}

#[test]
fn fuzz_regression_single_multi_signed_and_stream_envelopes() -> Result<(), CtaiError> {
    let mut prng = Xoshiro256Pp::from_seed(0xC7AC_0002_5EED_F002);
    let mut rng = CtaiFastDrbg::new_from_entropy(DetEntropy(21))?;

    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let sov = MinimumPolicy::sovereign_max(1, &exp);
    let hft = MinimumPolicy::sovereign_stream_hft(1, &exp);
    let interop = MinimumPolicy::interop_xwing(1, &exp);
    let cnsa = MinimumPolicy::cnsa2_strict_opt_in(1, &exp);

    // 1. 0x01 SingleRecip across 0x0102, 0x0201, 0x0114, and 0x0301 (~550+ mutated + random inputs)
    fuzz_single_suite::<CtaiSovereignMaxFrodo>(&mut prng, &mut rng, sov, 31, 80, 10, true)?;
    fuzz_single_suite::<CtaiInteropXWing>(&mut prng, &mut rng, interop, 32, 180, 40, false)?;
    fuzz_single_suite::<CtaiSovereignStreamAegis>(&mut prng, &mut rng, hft, 33, 80, 10, true)?;
    fuzz_single_suite::<Cnsa2Strict>(&mut prng, &mut rng, cnsa, 34, 180, 40, false)?;

    // 2. 0x02 MultiRecip (Anonymous & RoutingHint) across 0x0201 and 0x0102 (~260 inputs)
    let xw_sk1 = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x41u8; 64], 2);
    let xw_sk2 = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x42u8; 64], 2);
    let xw_dk1 = ExpandedDecapsulationKey::from_seed(&xw_sk1)?;
    let xw_dk2 = ExpandedDecapsulationKey::from_seed(&xw_sk2)?;
    let xw_sig_sk = SigningSeed::<CtaiInteropXWing>::from_seed([0x43u8; 64], 2);
    let xw_sig_prep = PreparedSigningKey::from_seed(&xw_sig_sk)?;
    let xw_sig_vk = sig_keygen_from_seed(&xw_sig_sk)?;

    let m_anon = seal_multi_recipient(
        &mut rng,
        &[xw_dk1.encapsulation_key(), xw_dk2.encapsulation_key()],
        RecipientMode::Anonymous,
        None,
        b"multi-anon-payload",
        b"multi-aad",
        &interop,
    )?;
    let m_hint_ste = seal_multi_recipient(
        &mut rng,
        &[xw_dk1.encapsulation_key(), xw_dk2.encapsulation_key()],
        RecipientMode::RoutingHint,
        Some(&xw_sig_sk),
        b"multi-hint-payload",
        b"multi-aad",
        &interop,
    )?;
    for i in 0..200usize {
        let bad_a = prng.mutate_strict(&m_anon);
        assert!(
            open_multi_recipient_expanded(&xw_dk1, None, &bad_a, b"multi-aad", &interop).is_err()
        );
        if i % 4 == 0 {
            assert!(open_multi_recipient(&xw_sk2, None, &bad_a, b"multi-aad", &interop).is_err());
        }
        let bad_h = prng.mutate_strict(&m_hint_ste);
        assert!(
            open_multi_recipient_expanded(
                &xw_dk2,
                Some(&xw_sig_vk),
                &bad_h,
                b"multi-aad",
                &interop
            )
            .is_err()
        );
    }
    for _ in 0..60 {
        let g = prng.random_vec(256);
        assert!(open_multi_recipient_expanded(&xw_dk1, None, &g, b"multi-aad", &interop).is_err());
    }

    // 3. 0x03 Signed (attached & detached) across 0x0201, 0x0301, and 0x0102 (~260 inputs)
    let att_xw = sign_envelope_prepared(
        &mut rng,
        &xw_sig_prep,
        b"signed-attached-payload",
        b"sig-aad",
        false,
        &interop,
    )?;
    let det_xw = sign_envelope_prepared(
        &mut rng,
        &xw_sig_prep,
        b"signed-detached-payload",
        b"sig-aad",
        true,
        &interop,
    )?;
    let frodo_sig_sk = SigningSeed::<CtaiSovereignMaxFrodo>::from_seed([0x44u8; 64], 2);
    let frodo_sig_prep = PreparedSigningKey::from_seed(&frodo_sig_sk)?;
    let frodo_sig_vk = sig_keygen_from_seed(&frodo_sig_sk)?;
    let att_frodo = sign_envelope_prepared(
        &mut rng,
        &frodo_sig_prep,
        b"frodo-signed",
        b"sig-aad",
        false,
        &sov,
    )?;

    for i in 0..200usize {
        let bad_att = prng.mutate_strict(&att_xw);
        assert!(verify_signed_envelope(&xw_sig_vk, &bad_att, None, b"sig-aad", &interop).is_err());
        let bad_det = prng.mutate_strict(&det_xw);
        assert!(
            verify_signed_envelope(
                &xw_sig_vk,
                &bad_det,
                Some(b"signed-detached-payload"),
                b"sig-aad",
                &interop
            )
            .is_err()
        );
        if i < 40 {
            let bad_f = prng.mutate_strict(&att_frodo);
            assert!(verify_signed_envelope(&frodo_sig_vk, &bad_f, None, b"sig-aad", &sov).is_err());
        }
    }
    for _ in 0..60 {
        let g = prng.random_vec(256);
        assert!(verify_signed_envelope(&xw_sig_vk, &g, None, b"sig-aad", &interop).is_err());
    }

    // 4. 0x04 StreamChunk (chunk 0, chunk 1, final chunk, premature finish, random inputs) (~320 inputs)
    let cnsa_sk = DecapsulationSeed::<Cnsa2Strict>::from_seed([0x45u8; 64], 2);
    let cnsa_dk = ExpandedDecapsulationKey::from_seed(&cnsa_sk)?;
    let mut sealer = StreamSealer::new(&mut rng, xw_dk1.encapsulation_key(), b"st-aad", &interop)?;
    let sc0 = sealer.seal_chunk(&mut rng, b"chunk-zero-payload", false)?;
    let sc1 = sealer.seal_chunk(&mut rng, b"chunk-one-payload", true)?;

    let mut cnsa_sealer =
        StreamSealer::new(&mut rng, cnsa_dk.encapsulation_key(), b"st-aad", &cnsa)?;
    let cc0 = cnsa_sealer.seal_chunk(&mut rng, b"cnsa-chunk-zero", true)?;

    for i in 0..200usize {
        // Mutated chunk 0 MUST fail and opener.finish() MUST fail
        let mut op0 = StreamOpener::new_expanded(&xw_dk1, b"st-aad".to_vec(), interop)?;
        let bad_c0 = prng.mutate_strict(&sc0);
        assert!(op0.open_chunk(&bad_c0).is_err());
        assert_eq!(op0.finish(), Err(CtaiError::StreamStateViolation));

        // Valid chunk 0 followed by mutated chunk 1 MUST fail, and valid chunk 1 still recovers cleanly
        let mut op1 = StreamOpener::new_expanded(&xw_dk1, b"st-aad".to_vec(), interop)?;
        assert_eq!(
            op1.open_chunk(&sc0)?.as_slice(),
            b"chunk-zero-payload".as_slice()
        );
        let bad_c1 = prng.mutate_strict(&sc1);
        assert!(op1.open_chunk(&bad_c1).is_err());
        if i % 2 == 0 {
            // Unfinalized stream MUST reject finish()
            assert_eq!(op1.finish(), Err(CtaiError::StreamStateViolation));
        } else {
            // Original valid chunk 1 still succeeds and finishes cleanly
            assert_eq!(
                op1.open_chunk(&sc1)?.as_slice(),
                b"chunk-one-payload".as_slice()
            );
            op1.finish()?;
        }
    }
    for _ in 0..120 {
        let mut op_cnsa = StreamOpener::new_expanded(&cnsa_dk, b"st-aad".to_vec(), cnsa)?;
        let bad = if (prng.next_u64() & 1) == 0 {
            prng.mutate_strict(&cc0)
        } else {
            prng.random_vec(192)
        };
        assert!(op_cnsa.open_chunk(&bad).is_err());
        assert_eq!(op_cnsa.finish(), Err(CtaiError::StreamStateViolation));
    }

    Ok(())
}

#[test]
fn fuzz_regression_session_channel_parsers_and_state_machine() -> Result<(), CtaiError> {
    let mut prng = Xoshiro256Pp::from_seed(0xC7AC_0003_5EED_F003);
    let mut rng = CtaiFastDrbg::new_from_entropy(DetEntropy(51))?;

    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let interop = MinimumPolicy::interop_xwing(1, &exp);
    let hft = MinimumPolicy::sovereign_stream_hft(1, &exp);

    let xw_sk = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x61u8; 64], 2);
    let xw_dk = ExpandedDecapsulationKey::from_seed(&xw_sk)?;
    let xw_ek = xw_dk.encapsulation_key();

    let aegis_sk = DecapsulationSeed::<CtaiSovereignStreamAegis>::from_seed([0x62u8; 64], 2);
    let aegis_dk = ExpandedDecapsulationKey::from_seed(&aegis_sk)?.with_cached_frodo_matrix_a();
    let aegis_ek = aegis_dk.encapsulation_key();

    // 1. Handshake fuzzing: mutated ClientHello & mutated ServerFinish (~250 inputs)
    let (_p0, valid_ch_xw) =
        SessionChannel::<CtaiInteropXWing>::initiate(&mut rng, xw_ek, b"s-aad", &interop)?;
    let (_s0, valid_sf_xw) = SessionChannel::<CtaiInteropXWing>::accept_expanded(
        &mut rng,
        &xw_dk,
        &valid_ch_xw,
        b"s-aad",
        &interop,
    )?;

    for _ in 0..150 {
        let (pending_i, ch_wire) =
            SessionChannel::<CtaiInteropXWing>::initiate(&mut rng, xw_ek, b"s-aad", &interop)?;
        let bad_ch = prng.mutate_strict(&ch_wire);
        // Because KEM uses FO implicit rejection, a bit flip in kem_ct/client_nonce may produce a
        // mismatched ServerFinish which pending_i.finish() MUST reject with Err!
        if let Ok((_srv, sf_wire)) = SessionChannel::<CtaiInteropXWing>::accept_expanded(
            &mut rng, &xw_dk, &bad_ch, b"s-aad", &interop,
        ) {
            assert!(pending_i.finish(&sf_wire).is_err());
        }

        // Mutated ServerFinish MUST ALWAYS fail finish()
        let (pending_j, ch_wire_j) =
            SessionChannel::<CtaiInteropXWing>::initiate(&mut rng, xw_ek, b"s-aad", &interop)?;
        let (_srv_j, sf_wire_j) = SessionChannel::<CtaiInteropXWing>::accept_expanded(
            &mut rng, &xw_dk, &ch_wire_j, b"s-aad", &interop,
        )?;
        let bad_sf = prng.mutate_strict(&sf_wire_j);
        assert!(pending_j.finish(&bad_sf).is_err());
    }

    // Random garbage into accept_expanded & finish (0x0201 + 0x0114)
    for _ in 0..100 {
        let g = prng.random_vec(192);
        assert!(
            SessionChannel::<CtaiInteropXWing>::accept_expanded(
                &mut rng, &xw_dk, &g, b"s-aad", &interop
            )
            .is_err()
        );
        assert!(
            SessionChannel::<CtaiSovereignStreamAegis>::accept_expanded(
                &mut rng, &aegis_dk, &g, b"s-aad", &hft
            )
            .is_err()
        );
        let (pending_g, _) =
            SessionChannel::<CtaiInteropXWing>::initiate(&mut rng, xw_ek, b"s-aad", &interop)?;
        assert!(pending_g.finish(&g).is_err());
        // Cross-suite ServerFinish MUST fail
        let (pending_a, _) = SessionChannel::<CtaiSovereignStreamAegis>::initiate(
            &mut rng, aegis_ek, b"s-aad", &hft,
        )?;
        assert!(pending_a.finish(&valid_sf_xw).is_err());
    }

    // 2. Randomized live SessionChannel state-machine fuzzer (400+ steps across 0x0114 AEGIS-256)
    let (p_live, ch_live) = SessionChannel::<CtaiSovereignStreamAegis>::initiate(
        &mut rng,
        aegis_ek,
        b"live-aad",
        &hft,
    )?;
    let (srv_raw, sf_live) = SessionChannel::<CtaiSovereignStreamAegis>::accept_expanded(
        &mut rng,
        &aegis_dk,
        &ch_live,
        b"live-aad",
        &hft,
    )?;
    let mut client = p_live.finish(&sf_live)?.with_key_phase_limit(64)?;
    let mut server = srv_raw.with_key_phase_limit(64)?;

    struct InFlightFrame {
        epoch: u32,
        phase_gen: u64,
        seq: u64,
        wire: Vec<u8>,
        pt: Vec<u8>,
    }

    let mut in_flight: Vec<InFlightFrame> = Vec::new();
    let mut opened_history: Vec<Vec<u8>> = Vec::new();
    let mut next_seq_est: u64 = 0;

    for step in 0..420usize {
        let action = prng.next_usize(10);
        match action {
            0..=3 => {
                // Seal a valid c2s frame and either deliver now or queue for out-of-order delivery
                let plen = prng.next_usize(128);
                let mut pt = vec![0u8; plen];
                prng.fill_bytes(&mut pt);
                let frame = client.seal_frame(&pt)?;
                let epoch = client.pq_rekey_epoch();
                let phase_gen = client.tx_phase_generation();
                let seq = next_seq_est;
                next_seq_est = next_seq_est.saturating_add(1);

                if (prng.next_u64() & 1) == 0 && in_flight.len() < 12 {
                    in_flight.push(InFlightFrame {
                        epoch,
                        phase_gen,
                        seq,
                        wire: frame,
                        pt,
                    });
                } else {
                    let dec = server.open_frame(&frame)?;
                    assert_eq!(dec.as_slice(), pt.as_slice());
                    if opened_history.len() < 32 {
                        opened_history.push(frame);
                    }
                }
            }
            4 => {
                // Deliver a queued out-of-order frame (checking replay window & PCS eviction cleanly)
                if !in_flight.is_empty() {
                    let idx = prng.next_usize(in_flight.len());
                    let item = in_flight.remove(idx);
                    let res = server.open_frame(&item.wire);
                    let same_active_phase = item.epoch == server.pq_rekey_epoch()
                        && item.phase_gen == server.rx_phase_generation()
                        && next_seq_est.saturating_sub(item.seq) < 60;
                    if same_active_phase {
                        let dec = res?;
                        assert_eq!(dec.as_slice(), item.pt.as_slice());
                        assert_eq!(
                            server.open_frame(&item.wire),
                            Err(CtaiError::StreamStateViolation)
                        );
                    } else if let Ok(dec) = res {
                        assert_eq!(dec.as_slice(), item.pt.as_slice());
                        assert_eq!(
                            server.open_frame(&item.wire),
                            Err(CtaiError::StreamStateViolation)
                        );
                    }
                }
            }
            5 => {
                // Inject mutated / phase-flipped / truncated / random frame into server & client
                let bad_frame = if let Some(item) = in_flight.first() {
                    prng.mutate_strict(&item.wire)
                } else if let Some(f) = opened_history.first() {
                    prng.mutate_strict(f)
                } else {
                    prng.random_vec(160)
                };
                assert!(server.open_frame(&bad_frame).is_err());
                assert!(client.open_frame(&bad_frame).is_err());
            }
            6 => {
                // Replay an already-opened frame -> MUST fail with StreamStateViolation
                if !opened_history.is_empty() {
                    let idx = prng.next_usize(opened_history.len());
                    if let Some(old_frame) = opened_history.get(idx) {
                        assert_eq!(
                            server.open_frame(old_frame),
                            Err(CtaiError::StreamStateViolation)
                        );
                    }
                }
            }
            7 => {
                // Inject mutated / forged PQ rekey wire -> MUST fail without harming session
                let bad_rk = prng.random_vec(200);
                assert!(
                    server
                        .apply_pq_rekey_expanded(&aegis_dk, &bad_rk, &hft)
                        .is_err()
                );
                // Responder calling initiate_pq_rekey MUST fail with StreamStateViolation
                assert_eq!(
                    server.initiate_pq_rekey(&mut rng, aegis_ek, &hft).err(),
                    Some(CtaiError::StreamStateViolation)
                );
            }
            8 => {
                // Authentic PQ PCS rekey with occasional mutated copy & cancellation path
                let (pending_rk, rk_wire) = client.initiate_pq_rekey(&mut rng, aegis_ek, &hft)?;
                let bad_rk = prng.mutate_strict(&rk_wire);
                assert!(
                    server
                        .apply_pq_rekey_expanded(&aegis_dk, &bad_rk, &hft)
                        .is_err()
                );

                if step % 3 == 0 {
                    // Cancel before activating; live traffic MUST remain intact
                    client.cancel_pending_pq_rekey();
                    drop(pending_rk);
                } else {
                    // Complete authenticated rekey cleanly
                    server.apply_pq_rekey_expanded(&aegis_dk, &rk_wire, &hft)?;
                    client.activate_pq_rekey(pending_rk)?;
                    // Replaying same rekey_wire MUST fail
                    assert!(
                        server
                            .apply_pq_rekey_expanded(&aegis_dk, &rk_wire, &hft)
                            .is_err()
                    );
                }
            }
            _ => {
                // Server -> Client frame roundtrip + mutated rejection
                let msg = format!("s2c-step-{step}");
                let s_frame = server.seal_frame(msg.as_bytes())?;
                let bad_s = prng.mutate_strict(&s_frame);
                assert!(client.open_frame(&bad_s).is_err());
                assert_eq!(client.open_frame(&s_frame)?.as_slice(), msg.as_bytes());
            }
        }
    }

    // Final end-to-end health check proving adversarial fuzzing never poisoned the live session
    let final_c2s = client.seal_frame(b"post-fuzz-session-healthy-c2s")?;
    assert_eq!(
        server.open_frame(&final_c2s)?.as_slice(),
        b"post-fuzz-session-healthy-c2s".as_slice()
    );
    let final_s2c = server.seal_frame(b"post-fuzz-session-healthy-s2c")?;
    assert_eq!(
        client.open_frame(&final_s2c)?.as_slice(),
        b"post-fuzz-session-healthy-s2c".as_slice()
    );

    Ok(())
}

#[test]
fn fuzz_regression_merkle_batch_header_and_proof_parsers() -> Result<(), CtaiError> {
    let mut prng = Xoshiro256Pp::from_seed(0xC7AC_0004_5EED_F004);
    let mut rng = CtaiFastDrbg::new_from_entropy(DetEntropy(81))?;

    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let interop = MinimumPolicy::interop_xwing(1, &exp);
    let sov = MinimumPolicy::sovereign_max(1, &exp);

    let xw_sk = SigningSeed::<CtaiInteropXWing>::from_seed([0x71u8; 64], 2);
    let xw_prep = PreparedSigningKey::from_seed(&xw_sk)?;
    let xw_vk = sig_keygen_from_seed(&xw_sk)?;

    let frodo_sk = SigningSeed::<CtaiSovereignMaxFrodo>::from_seed([0x72u8; 64], 2);
    let frodo_prep = PreparedSigningKey::from_seed(&frodo_sk)?;
    let frodo_vk = sig_keygen_from_seed(&frodo_sk)?;

    let owned: Vec<[u8; 32]> = (0..19u8).map(|i| [i.wrapping_mul(17); 32]).collect();
    let refs: Vec<&[u8]> = owned.iter().map(|a| a.as_slice()).collect();

    let batch_xw = sign_merkle_batch_prepared(&mut rng, &xw_prep, &refs, b"m-aad", &interop)?;
    let vroot_xw = verify_merkle_batch_header(&xw_vk, batch_xw.header_wire(), b"m-aad", &interop)?;

    let batch_frodo = sign_merkle_batch_prepared(&mut rng, &frodo_prep, &refs, b"m-aad", &sov)?;
    let vroot_frodo =
        verify_merkle_batch_header(&frodo_vk, batch_frodo.header_wire(), b"m-aad", &sov)?;

    // 1. Mutated & random 0x07 headers MUST always fail verify_merkle_batch_header (~220 inputs)
    for i in 0..180usize {
        let bad_hdr = prng.mutate_strict(batch_xw.header_wire());
        assert!(verify_merkle_batch_header(&xw_vk, &bad_hdr, b"m-aad", &interop).is_err());
        if i < 40 {
            let bad_f = prng.mutate_strict(batch_frodo.header_wire());
            assert!(verify_merkle_batch_header(&frodo_vk, &bad_f, b"m-aad", &sov).is_err());
        }
    }
    for _ in 0..40 {
        let g = prng.random_vec(256);
        assert!(verify_merkle_batch_header(&xw_vk, &g, b"m-aad", &interop).is_err());
    }

    // 2. Mutated & random inclusion proof wire bytes (~350 inputs)
    for i in 0..250usize {
        let leaf_idx = i % refs.len();
        let proof = batch_xw.extract_proof(leaf_idx)?;
        let proof_wire = proof.to_bytes()?;
        let msg = refs.get(leaf_idx).copied().unwrap_or(b"");

        // Unmutated roundtrip succeeds
        let parsed_ok = MerkleInclusionProof::from_bytes(&proof_wire)?;
        verify_merkle_item_proof(&vroot_xw, msg, &parsed_ok)?;

        // Any mutation of proof_wire MUST either fail from_bytes OR fail verify_merkle_item_proof
        let bad_wire = prng.mutate_strict(&proof_wire);
        if let Ok(parsed_bad) = MerkleInclusionProof::from_bytes(&bad_wire) {
            assert_eq!(
                verify_merkle_item_proof(&vroot_xw, msg, &parsed_bad),
                Err(CtaiError::AuthenticationFailed)
            );
        }

        // Cross-batch proof MUST fail against Frodo root
        assert_eq!(
            verify_merkle_item_proof(&vroot_frodo, msg, &parsed_ok),
            Err(CtaiError::AuthenticationFailed)
        );
    }

    for _ in 0..100 {
        let g = prng.random_vec(512);
        if let Ok(parsed_g) = MerkleInclusionProof::from_bytes(&g) {
            assert_eq!(
                verify_merkle_item_proof(&vroot_xw, b"arbitrary", &parsed_g),
                Err(CtaiError::AuthenticationFailed)
            );
        }
    }

    Ok(())
}

fn build_object_ctx(tenant: &str) -> Result<ExpectedContext, CtaiError> {
    let schema = RequiredContextSchema::standard_object_v1();
    ExpectedContext::builder(&schema)
        .set("tenant", tenant)
        .set("application", "ctqc-ci-fuzz")
        .set("purpose", "object-storage")
        .set("record_type", "audit-record")
        .set("object_id", "obj-9001")
        .set("policy_version", "v1.0")
        .build()
}

fn build_rpc_ctx(
    tenant: &str,
    not_before_unix_s: i64,
    expires_at_unix_s: i64,
) -> Result<ExpectedContext, CtaiError> {
    let schema = RequiredContextSchema::standard_rpc_v1();
    ExpectedContext::builder(&schema)
        .set("tenant", tenant)
        .set("application", "ctqc-ci-rpc")
        .set("purpose", "rpc-call")
        .set("record_type", "command")
        .set("object_id", "rpc-9001")
        .set("policy_version", "v1.0")
        .set("message_id", "msg-42")
        .not_before_unix_s(not_before_unix_s)
        .expires_at_unix_s(expires_at_unix_s)
        .build()
}

/// Applies targeted Plan-and-Mutate wire edits hitting header, epoch, flags, tail (>64 KiB),
/// truncation, trailing bytes, or length-field zones. Guaranteed to differ from `src`.
fn plan_mutate_wire(
    prng: &mut Xoshiro256Pp,
    src: &[u8],
    round: usize,
    epoch_offset: usize,
    flags_offset: Option<usize>,
) -> Vec<u8> {
    if src.is_empty() {
        return vec![0x01];
    }
    let mut out = src.to_vec();
    match round % 8 {
        0 => {
            // Common header / magic prefix flip
            let pos = prng.next_usize(src.len().min(16));
            if let Some(b) = out.get_mut(pos) {
                *b ^= 1u8 << (prng.next_u64() & 7);
            }
        }
        1 => {
            // Targeted epoch bump at wire epoch_offset
            if let Some(slot) = out.get_mut(epoch_offset..epoch_offset + 4)
                && let Ok(arr) = <[u8; 4]>::try_from(&*slot)
            {
                let next = u32::from_be_bytes(arr).wrapping_add(1);
                slot.copy_from_slice(&next.to_be_bytes());
            } else if let Some(b) = out.first_mut() {
                *b ^= 0x01;
            }
        }
        2 => {
            // Targeted flags toggle (or digest flip when no flags field exists)
            let off = flags_offset.unwrap_or(12);
            if let Some(slot) = out.get_mut(off..off + 2)
                && let Ok(arr) = <[u8; 2]>::try_from(&*slot)
            {
                let mask = if flags_offset.is_some() {
                    0x0004u16
                } else {
                    0x00FFu16
                };
                let next = u16::from_be_bytes(arr) ^ mask;
                slot.copy_from_slice(&next.to_be_bytes());
            } else if let Some(b) = out.last_mut() {
                *b ^= 0x80;
            }
        }
        3 => {
            // Deep tail mutation: explicitly target bytes >= 65,536 on >64 KiB objects!
            let start = if src.len() > 65_536 {
                65_536
            } else {
                src.len().saturating_sub(256)
            };
            let span = src.len().saturating_sub(start).max(1);
            let pos = start + prng.next_usize(span);
            if let Some(b) = out.get_mut(pos) {
                *b ^= 1u8 << (prng.next_u64() & 7);
            }
        }
        4 => {
            // Truncation (including exact 65,536 B boundary cut on >64 KiB objects)
            let cut = if src.len() > 65_536 && (round & 8) == 0 {
                65_536
            } else {
                prng.next_usize(src.len())
            };
            out.truncate(cut);
        }
        5 => {
            // Trailing byte(s) appended
            let extra = 1 + prng.next_usize(12);
            for _ in 0..extra {
                out.push(prng.next_u64() as u8);
            }
        }
        6 => {
            // Oversized length-field splice
            if out.len() >= 4 {
                let pos = prng.next_usize(out.len() - 3);
                if let Some(slot) = out.get_mut(pos..pos + 4) {
                    slot.copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
                }
            }
        }
        _ => {
            return prng.mutate_strict(src);
        }
    }
    if out == src {
        if let Some(b) = out.last_mut() {
            *b ^= 0x40;
        } else {
            out.push(0x40);
        }
    }
    out
}

fn fuzz_deep_session_channel<S: EnvelopeSuite>(
    prng: &mut Xoshiro256Pp,
    rng: &mut CtaiDrbg<DetEntropy>,
    dk: &ExpandedDecapsulationKey<S>,
    policy: &MinimumPolicy,
) -> Result<(), CtaiError> {
    let ek = dk.encapsulation_key();
    let aad = b"ctqc-deep-session-aad";

    let (pending, ch) = SessionChannel::<S>::initiate(rng, ek, aad, policy)?;
    let (srv_raw, sf) = SessionChannel::<S>::accept_expanded(rng, dk, &ch, aad, policy)?;
    let mut client = pending.finish(&sf)?.with_key_phase_limit(64)?;
    let mut server = srv_raw.with_key_phase_limit(64)?;

    struct QueuedFrame {
        wire: Vec<u8>,
        pt: Vec<u8>,
        seq: u64,
        epoch: u32,
        phase_gen: u64,
    }

    let mut c2s_delayed: Vec<QueuedFrame> = Vec::new();
    let mut s2c_delayed: Vec<QueuedFrame> = Vec::new();
    let mut c2s_opened: Vec<Vec<u8>> = Vec::new();
    let mut s2c_opened: Vec<Vec<u8>> = Vec::new();
    let mut c2s_seq = 0u64;
    let mut s2c_seq = 0u64;

    let mut total_c2s_phases = 0u64;
    let mut total_s2c_phases = 0u64;

    // 4 PCS epochs x (multi-phase rotation bursts + 16 KiB payloads + out-of-order replay + PQ PCS rekeys)
    for round in 0..4usize {
        // 1. Large 16 KiB bidirectional payloads at start of each epoch
        let large_len = 8192 + round * 2730;
        let capped_len = large_len.min(16 * 1024);
        let mut big_c2s = vec![0u8; capped_len];
        prng.fill_bytes(&mut big_c2s);
        let f_big_c2s = client.seal_frame(&big_c2s)?;
        c2s_seq = c2s_seq.saturating_add(1);
        assert_eq!(
            server.open_frame(&f_big_c2s)?.as_slice(),
            big_c2s.as_slice()
        );
        assert_eq!(
            server.open_frame(&f_big_c2s),
            Err(CtaiError::StreamStateViolation)
        );
        c2s_opened.push(f_big_c2s);

        let mut big_s2c = vec![0u8; capped_len];
        prng.fill_bytes(&mut big_s2c);
        let f_big_s2c = server.seal_frame(&big_s2c)?;
        s2c_seq = s2c_seq.saturating_add(1);
        assert_eq!(
            client.open_frame(&f_big_s2c)?.as_slice(),
            big_s2c.as_slice()
        );
        assert_eq!(
            client.open_frame(&f_big_s2c),
            Err(CtaiError::StreamStateViolation)
        );
        s2c_opened.push(f_big_s2c);

        // 2. Drive multi-phase frame bursts per direction:
        //    - round 0 runs 196 frames (> 3x64) to exercise 3 consecutive symmetric Key Phase
        //      rotations within a single PCS epoch (gen 0 -> 1 -> 2 -> 3);
        //    - subsequent epochs run 66 frames each to cross a Key Phase boundary per PCS epoch.
        let burst_len = if round == 0 { 196usize } else { 66usize };
        for i in 0..burst_len {
            let pt_c = [round as u8, i as u8, 0xC2, 0x51];
            let epoch_c = client.pq_rekey_epoch();
            let phase_c = client.tx_phase_generation();
            let f_c = client.seal_frame(&pt_c)?;
            let seq_c = c2s_seq;
            c2s_seq = c2s_seq.saturating_add(1);

            if i == 1 || i == burst_len.saturating_sub(5) || i == burst_len.saturating_sub(3) {
                c2s_delayed.push(QueuedFrame {
                    wire: f_c,
                    pt: pt_c.to_vec(),
                    seq: seq_c,
                    epoch: epoch_c,
                    phase_gen: phase_c,
                });
            } else {
                assert_eq!(server.open_frame(&f_c)?.as_slice(), pt_c.as_slice());
                if i + 1 == burst_len {
                    c2s_opened.push(f_c);
                }
            }

            let pt_s = [round as u8, i as u8, 0x52, 0xC1];
            let epoch_s = server.pq_rekey_epoch();
            let phase_s = server.tx_phase_generation();
            let f_s = server.seal_frame(&pt_s)?;
            let seq_s = s2c_seq;
            s2c_seq = s2c_seq.saturating_add(1);

            if i == burst_len.saturating_sub(4) {
                s2c_delayed.push(QueuedFrame {
                    wire: f_s,
                    pt: pt_s.to_vec(),
                    seq: seq_s,
                    epoch: epoch_s,
                    phase_gen: phase_s,
                });
            } else {
                assert_eq!(client.open_frame(&f_s)?.as_slice(), pt_s.as_slice());
                if i + 1 == burst_len {
                    s2c_opened.push(f_s);
                }
            }
        }

        // Verify symmetric Key Phase rotations occurred within this PCS epoch BEFORE PQ rekey.
        if round == 0 {
            assert!(client.tx_phase_generation() >= 3);
            assert!(server.tx_phase_generation() >= 3);
        } else {
            assert!(client.tx_phase_generation() >= 1);
            assert!(server.tx_phase_generation() >= 1);
        }
        total_c2s_phases = total_c2s_phases.saturating_add(client.tx_phase_generation());
        total_s2c_phases = total_s2c_phases.saturating_add(server.tx_phase_generation());

        // 3. Drain out-of-order queues: verify cross-phase delivery within the 64-frame window
        // and strict eviction beyond 64 frames, plus strict replay rejection.
        while let Some(item) = c2s_delayed.pop() {
            let res = server.open_frame(&item.wire);
            let lag = c2s_seq.saturating_sub(item.seq);
            if lag <= 60 && item.epoch == server.pq_rekey_epoch() {
                let dec = res?;
                assert_eq!(dec.as_slice(), item.pt.as_slice());
                assert_eq!(
                    server.open_frame(&item.wire),
                    Err(CtaiError::StreamStateViolation)
                );
            } else if lag > 64 {
                assert_eq!(res, Err(CtaiError::StreamStateViolation));
            } else if let Ok(dec) = res {
                assert_eq!(dec.as_slice(), item.pt.as_slice());
                assert_eq!(
                    server.open_frame(&item.wire),
                    Err(CtaiError::StreamStateViolation)
                );
            }
            let _ = item.phase_gen;
        }
        while let Some(item) = s2c_delayed.pop() {
            let dec = client.open_frame(&item.wire)?;
            assert_eq!(dec.as_slice(), item.pt.as_slice());
            assert_eq!(
                client.open_frame(&item.wire),
                Err(CtaiError::StreamStateViolation)
            );
            let _ = (item.seq, item.epoch, item.phase_gen);
        }

        // 4. Inject adversarial mutated frames & replayed frames on both peers
        if let Some(sample_c) = c2s_opened.last() {
            assert_eq!(
                server.open_frame(sample_c),
                Err(CtaiError::StreamStateViolation)
            );
            for m_iter in 0..4usize {
                let bad = plan_mutate_wire(prng, sample_c, round + m_iter, 8, Some(12));
                assert!(server.open_frame(&bad).is_err());
            }
        }
        if let Some(sample_s) = s2c_opened.last() {
            assert_eq!(
                client.open_frame(sample_s),
                Err(CtaiError::StreamStateViolation)
            );
            let bad = prng.mutate_strict(sample_s);
            assert!(client.open_frame(&bad).is_err());
        }

        // 5. Cancelled PQ PCS rekey followed by completed authenticated PQ PCS rekey
        if round % 2 == 0 {
            let (cancel_rk, cancel_wire) = client.initiate_pq_rekey(rng, ek, policy)?;
            let bad_rk = plan_mutate_wire(prng, &cancel_wire, round, 8, Some(12));
            assert!(server.apply_pq_rekey_expanded(dk, &bad_rk, policy).is_err());
            client.cancel_pending_pq_rekey();
            drop(cancel_rk);
        }

        let (pend_rk, rk_wire) = client.initiate_pq_rekey(rng, ek, policy)?;
        let bad_rk = prng.mutate_strict(&rk_wire);
        assert!(server.apply_pq_rekey_expanded(dk, &bad_rk, policy).is_err());
        server.apply_pq_rekey_expanded(dk, &rk_wire, policy)?;
        client.activate_pq_rekey(pend_rk)?;
        // Atomic PQ PCS epoch promotion resets per-epoch symmetric phase generation to 0.
        assert_eq!(client.tx_phase_generation(), 0);
        // Replaying the same rekey wire MUST fail closed.
        assert!(
            server
                .apply_pq_rekey_expanded(dk, &rk_wire, policy)
                .is_err()
        );
    }

    assert!(total_c2s_phases >= 6);
    assert!(total_s2c_phases >= 6);
    assert_eq!(client.pq_rekey_epoch(), 4);
    assert_eq!(server.pq_rekey_epoch(), 4);

    // Final 16 KiB bidirectional health check proving zero state poisoning.
    let final_payload = vec![0x3Cu8; 16 * 1024];
    let fin_c2s = client.seal_frame(&final_payload)?;
    assert_eq!(
        server.open_frame(&fin_c2s)?.as_slice(),
        final_payload.as_slice()
    );
    let fin_s2c = server.seal_frame(&final_payload)?;
    assert_eq!(
        client.open_frame(&fin_s2c)?.as_slice(),
        final_payload.as_slice()
    );

    Ok(())
}

#[test]
fn seeded_plan_and_mutate_deep_reachability_suite() -> Result<(), CtaiError> {
    let mut prng = Xoshiro256Pp::from_seed(0xC7AC_0005_5EED_F005);
    let mut rng = ctai_primitives::drbg::CtaiDrbg::new_from_entropy(DetEntropy(97))?;

    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let prod_v1 = MinimumPolicy::production_v1_any(2);
    let interop = MinimumPolicy::interop_xwing(2, &exp);
    let hft = MinimumPolicy::sovereign_stream_hft(2, &exp);

    let frodo_dk = ExpandedDecapsulationKey::from_seed(
        &DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0x81u8; 64], 2),
    )?
    .with_cached_frodo_matrix_a();
    let frodo_sig_seed = SigningSeed::<CtaiSovereignMaxFrodo>::from_seed([0x82u8; 64], 2);
    let frodo_sig_prep = PreparedSigningKey::from_seed(&frodo_sig_seed)?;
    let frodo_vk = sig_keygen_from_seed(&frodo_sig_seed)?;

    let xw_dk = ExpandedDecapsulationKey::from_seed(
        &DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x83u8; 64], 2),
    )?;
    let xw_sig_seed = SigningSeed::<CtaiInteropXWing>::from_seed([0x84u8; 64], 2);
    let xw_sig_prep = PreparedSigningKey::from_seed(&xw_sig_seed)?;
    let xw_vk = sig_keygen_from_seed(&xw_sig_seed)?;
    let xw_wrong_vk =
        sig_keygen_from_seed(&SigningSeed::<CtaiInteropXWing>::from_seed([0x85u8; 64], 2))?;

    let aegis_dk = ExpandedDecapsulationKey::from_seed(&DecapsulationSeed::<
        CtaiSovereignStreamAegis,
    >::from_seed([0x86u8; 64], 2))?
    .with_cached_frodo_matrix_a();

    let ctx_alpha = build_object_ctx("tenant-alpha")?;
    let ctx_evil = build_object_ctx("tenant-evil")?;
    let ctx_rpc = build_rpc_ctx("tenant-alpha", 1_750_000_000, 1_750_003_600)?;

    // =========================================================================
    // 1. REAL 79,001 B 0x0102 StE + 5,665 B 0x0201 StE Plan-and-Mutate
    // =========================================================================
    let pt_1k = [0x5Au8; 1024];
    let env_frodo = seal_authenticated_object_prepared(
        &mut rng,
        frodo_dk.encapsulation_key(),
        &frodo_sig_prep,
        &pt_1k,
        &ctx_alpha,
        &prod_v1,
    )?;
    assert_eq!(env_frodo.len(), 79_001);
    assert!(env_frodo.len() > 65_536);

    let env_xw = seal_authenticated_object_prepared(
        &mut rng,
        xw_dk.encapsulation_key(),
        &xw_sig_prep,
        &pt_1k,
        &ctx_alpha,
        &prod_v1,
    )?;
    assert_eq!(env_xw.len(), 5_665);

    let (opened_frodo, frodo_rcpt) = open_authenticated_object_expanded_with_receipt(
        &frodo_dk, &frodo_vk, &env_frodo, &ctx_alpha, &prod_v1,
    )?;
    assert_eq!(opened_frodo.as_slice(), pt_1k.as_slice());

    let (opened_xw, xw_rcpt) = open_authenticated_object_expanded_with_receipt(
        &xw_dk, &xw_vk, &env_xw, &ctx_alpha, &prod_v1,
    )?;
    assert_eq!(opened_xw.as_slice(), pt_1k.as_slice());

    // Policy / API / context / cross-suite boundaries on unmutated wires
    assert_eq!(
        open_authenticated_object_expanded(&frodo_dk, &frodo_vk, &env_frodo, &ctx_evil, &prod_v1),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(
        open_anonymous_object_expanded(&frodo_dk, &env_frodo, &ctx_alpha, &prod_v1),
        Err(CtaiError::PolicyViolation)
    );
    assert_eq!(
        open_authenticated_object_expanded(&xw_dk, &xw_vk, &env_frodo, &ctx_alpha, &prod_v1),
        Err(CtaiError::PolicyViolation)
    );
    assert_eq!(
        open_authenticated_object_expanded(
            &frodo_dk,
            &frodo_vk,
            &env_frodo,
            &ctx_alpha,
            &MinimumPolicy::production_v1_any(3),
        ),
        Err(CtaiError::KeyEpochExpired)
    );

    // 60 rounds over real 79,001 B 0x0102 StE (explicitly hitting >65,536 B tail offsets)
    for round in 0..60usize {
        let bad = plan_mutate_wire(&mut prng, &env_frodo, round, 8, Some(12));
        assert!(
            open_authenticated_object_expanded(&frodo_dk, &frodo_vk, &bad, &ctx_alpha, &prod_v1)
                .is_err(),
            "mutated 79,001 B 0x0102 StE unexpectedly opened at round {round}"
        );
    }

    // 120 rounds over 5,665 B 0x0201 StE
    for round in 0..120usize {
        let bad = plan_mutate_wire(&mut prng, &env_xw, round, 8, Some(12));
        assert!(
            open_authenticated_object_expanded(&xw_dk, &xw_vk, &bad, &ctx_alpha, &prod_v1).is_err(),
            "mutated 5,665 B 0x0201 StE unexpectedly opened at round {round}"
        );
    }

    // =========================================================================
    // 2. CTAI-CTX-v1 Canonical Context & UntrustedHeaderHint Plan-and-Mutate
    // =========================================================================
    let ctx_alpha_bytes = ctx_alpha.to_canonical_aad()?;
    let ctx_rpc_bytes = ctx_rpc.to_canonical_aad()?;
    assert_eq!(
        ExpectedContext::from_canonical_aad(&ctx_alpha_bytes)?,
        ctx_alpha
    );
    assert_eq!(
        ExpectedContext::from_canonical_aad(&ctx_rpc_bytes)?,
        ctx_rpc
    );
    ctx_rpc.check_time_bounds(1_750_000_000, 0)?;
    ctx_rpc.check_time_bounds(1_750_003_600, 0)?;
    assert_eq!(
        ctx_rpc.check_time_bounds(1_749_999_999, 0),
        Err(CtaiError::PolicyViolation)
    );
    assert_eq!(
        ctx_rpc.check_time_bounds(1_750_003_601, 0),
        Err(CtaiError::PolicyViolation)
    );
    assert_eq!(
        ctx_rpc.check_time_bounds(1_750_001_000, -1),
        Err(CtaiError::PolicyViolation)
    );

    // Explicit malformed CTAI-CTX-v1 structural rejections
    let mut inverted_bounds = Vec::new();
    inverted_bounds.extend_from_slice(ctai_envelope::CTAI_CTX_V1_MAGIC);
    inverted_bounds.extend_from_slice(&1u16.to_be_bytes());
    inverted_bounds.extend_from_slice(&2u16.to_be_bytes());
    inverted_bounds.extend_from_slice(&15u16.to_be_bytes());
    inverted_bounds.extend_from_slice(b"expires_at_unix");
    inverted_bounds.extend_from_slice(&8u32.to_be_bytes());
    inverted_bounds.extend_from_slice(&100i64.to_be_bytes());
    inverted_bounds.extend_from_slice(&15u16.to_be_bytes());
    inverted_bounds.extend_from_slice(b"not_before_unix");
    inverted_bounds.extend_from_slice(&8u32.to_be_bytes());
    inverted_bounds.extend_from_slice(&200i64.to_be_bytes());
    assert_eq!(
        ExpectedContext::from_canonical_aad(&inverted_bounds),
        Err(CtaiError::PolicyViolation)
    );

    let mut bad_utf8_key = Vec::new();
    bad_utf8_key.extend_from_slice(ctai_envelope::CTAI_CTX_V1_MAGIC);
    bad_utf8_key.extend_from_slice(&1u16.to_be_bytes());
    bad_utf8_key.extend_from_slice(&1u16.to_be_bytes());
    bad_utf8_key.extend_from_slice(&2u16.to_be_bytes());
    bad_utf8_key.extend_from_slice(&[0xFF, 0xFE]);
    bad_utf8_key.extend_from_slice(&1u32.to_be_bytes());
    bad_utf8_key.push(0x41);
    assert_eq!(
        ExpectedContext::from_canonical_aad(&bad_utf8_key),
        Err(CtaiError::MalformedHeader)
    );

    for round in 0..200usize {
        let base = if (round & 1) == 0 {
            &ctx_alpha_bytes
        } else {
            &ctx_rpc_bytes
        };
        let mutated = if round % 5 == 0 {
            prng.random_vec(128)
        } else {
            plan_mutate_wire(&mut prng, base, round, 12, None)
        };
        if let Ok(parsed) = ExpectedContext::from_canonical_aad(&mutated) {
            if let (Some(nb), Some(exp)) = (parsed.not_before_unix_s(), parsed.expires_at_unix_s())
            {
                assert!(nb <= exp);
            }
            assert_eq!(parsed.to_canonical_aad()?.as_slice(), mutated.as_slice());
        }
    }

    // UntrustedHeaderHint inspection on real wires + 200 mutated/hostile headers
    let hint_frodo = inspect_header_untrusted(&env_frodo)?;
    assert_eq!(hint_frodo.suite_id(), SuiteId::CtaiSovereignMaxFrodo);
    assert_eq!(hint_frodo.key_epoch(), 2);
    assert!(hint_frodo.has_attached_signature_flag());
    assert_eq!(hint_frodo.header_len(), 16);

    let hint_xw = inspect_header_untrusted(&env_xw)?;
    assert_eq!(hint_xw.suite_id(), SuiteId::CtaiInteropXWing);
    assert_eq!(hint_xw.key_epoch(), 2);
    assert!(hint_xw.has_attached_signature_flag());

    let hdr_prefix = env_frodo.get(..16).unwrap_or(&env_frodo);
    for round in 0..200usize {
        let bad_hdr = match round % 4 {
            0 => plan_mutate_wire(&mut prng, hdr_prefix, round, 8, Some(12)),
            1 => {
                // Illegal flag bit on SingleRecip (0x0001 belongs only to Signed)
                let mut h = hdr_prefix.to_vec();
                if let Some(slot) = h.get_mut(12..14) {
                    slot.copy_from_slice(&0x0001u16.to_be_bytes());
                }
                assert_eq!(
                    inspect_header_untrusted(&h),
                    Err(CtaiError::MalformedHeader)
                );
                h
            }
            2 => {
                // Unsupported version byte 0x02
                let mut h = hdr_prefix.to_vec();
                if let Some(v) = h.get_mut(4) {
                    *v = 0x02;
                }
                assert_eq!(
                    inspect_header_untrusted(&h),
                    Err(CtaiError::UnsupportedVersion)
                );
                h
            }
            _ => prng.random_vec(64),
        };
        let _ = inspect_header_untrusted(&bad_hdr);
    }

    // =========================================================================
    // 3. CTAI-RCPT-v1 SteNonRepudiationReceipt Plan-and-Mutate
    // =========================================================================
    let frodo_rcpt_wire = frodo_rcpt.to_bytes()?;
    let xw_rcpt_wire = xw_rcpt.to_bytes()?;
    assert!(frodo_rcpt_wire.len() > 54_000);

    let frodo_rcpt_rt =
        SteNonRepudiationReceipt::<CtaiSovereignMaxFrodo>::from_bytes(&frodo_rcpt_wire)?;
    assert_eq!(
        frodo_rcpt_rt.to_bytes()?.as_slice(),
        frodo_rcpt_wire.as_slice()
    );
    verify_ste_receipt(
        &frodo_rcpt_rt,
        &frodo_vk,
        frodo_dk.encapsulation_key(),
        &pt_1k,
        &ctx_alpha,
        &prod_v1,
    )?;

    let xw_rcpt_rt = SteNonRepudiationReceipt::<CtaiInteropXWing>::from_bytes(&xw_rcpt_wire)?;
    assert_eq!(xw_rcpt_rt.to_bytes()?.as_slice(), xw_rcpt_wire.as_slice());
    verify_ste_receipt(
        &xw_rcpt_rt,
        &xw_vk,
        xw_dk.encapsulation_key(),
        &pt_1k,
        &ctx_alpha,
        &prod_v1,
    )?;

    // Negative semantic checks on valid receipts
    assert_eq!(
        verify_ste_receipt(
            &xw_rcpt_rt,
            &xw_vk,
            xw_dk.encapsulation_key(),
            b"tampered-pt",
            &ctx_alpha,
            &prod_v1
        ),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(
        verify_ste_receipt(
            &xw_rcpt_rt,
            &xw_vk,
            xw_dk.encapsulation_key(),
            &pt_1k,
            &ctx_evil,
            &prod_v1
        ),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(
        verify_ste_receipt(
            &xw_rcpt_rt,
            &xw_wrong_vk,
            xw_dk.encapsulation_key(),
            &pt_1k,
            &ctx_alpha,
            &prod_v1
        ),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(
        verify_ste_receipt(
            &xw_rcpt_rt,
            &xw_vk,
            xw_dk.encapsulation_key(),
            &pt_1k,
            &ctx_alpha,
            &MinimumPolicy::production_v1_any(3),
        ),
        Err(CtaiError::KeyEpochExpired)
    );
    assert_eq!(
        SteNonRepudiationReceipt::<CtaiInteropXWing>::from_bytes(&frodo_rcpt_wire).err(),
        Some(CtaiError::PolicyViolation)
    );
    assert_eq!(
        SteNonRepudiationReceipt::<CtaiSovereignMaxFrodo>::from_bytes(&xw_rcpt_wire).err(),
        Some(CtaiError::PolicyViolation)
    );

    // Zero-length and oversized (>256 KiB) receipt sig_len rejections
    let mut zero_sig_rcpt = xw_rcpt_wire.get(..214).unwrap_or(&xw_rcpt_wire).to_vec();
    if let Some(slot) = zero_sig_rcpt.get_mut(210..214) {
        slot.copy_from_slice(&0u32.to_be_bytes());
    }
    assert_eq!(
        SteNonRepudiationReceipt::<CtaiInteropXWing>::from_bytes(&zero_sig_rcpt).err(),
        Some(CtaiError::MalformedHeader)
    );
    if let Some(slot) = zero_sig_rcpt.get_mut(210..214) {
        slot.copy_from_slice(&((256u32 * 1024) + 1).to_be_bytes());
    }
    assert_eq!(
        SteNonRepudiationReceipt::<CtaiInteropXWing>::from_bytes(&zero_sig_rcpt).err(),
        Some(CtaiError::MalformedHeader)
    );

    for round in 0..40usize {
        let bad = plan_mutate_wire(&mut prng, &frodo_rcpt_wire, round, 14, None);
        if let Ok(parsed) = SteNonRepudiationReceipt::<CtaiSovereignMaxFrodo>::from_bytes(&bad) {
            assert_eq!(parsed.to_bytes()?.as_slice(), bad.as_slice());
            assert!(
                verify_ste_receipt(
                    &parsed,
                    &frodo_vk,
                    frodo_dk.encapsulation_key(),
                    &pt_1k,
                    &ctx_alpha,
                    &prod_v1
                )
                .is_err()
            );
        }
    }
    for round in 0..120usize {
        let bad = if round % 6 == 0 {
            prng.random_vec(300)
        } else {
            plan_mutate_wire(&mut prng, &xw_rcpt_wire, round, 14, None)
        };
        if let Ok(parsed) = SteNonRepudiationReceipt::<CtaiInteropXWing>::from_bytes(&bad) {
            assert_eq!(parsed.to_bytes()?.as_slice(), bad.as_slice());
            assert!(
                verify_ste_receipt(
                    &parsed,
                    &xw_vk,
                    xw_dk.encapsulation_key(),
                    &pt_1k,
                    &ctx_alpha,
                    &prod_v1
                )
                .is_err()
            );
        }
    }

    // =========================================================================
    // 4. AtomicStreamOpener + BoundedMemorySink Plan-and-Mutate
    // =========================================================================
    let p0: &[u8] = b"atomic-part-0-alpha-";
    let p1: &[u8] = b"atomic-part-1-beta-";
    let p2: &[u8] = b"atomic-part-2-gamma-";
    let p3: &[u8] = b"atomic-part-3-final";
    let mut stream_expected = Vec::new();
    for part in [p0, p1, p2, p3] {
        stream_expected.extend_from_slice(part);
    }

    let mut xw_sealer = StreamSealer::new(
        &mut rng,
        xw_dk.encapsulation_key(),
        &ctx_alpha_bytes,
        &prod_v1,
    )?;
    let xw_chunks = [
        xw_sealer.seal_chunk(&mut rng, p0, false)?,
        xw_sealer.seal_chunk(&mut rng, p1, false)?,
        xw_sealer.seal_chunk(&mut rng, p2, false)?,
        xw_sealer.seal_chunk(&mut rng, p3, true)?,
    ];

    let mut frodo_sealer = StreamSealer::new(
        &mut rng,
        frodo_dk.encapsulation_key(),
        &ctx_alpha_bytes,
        &prod_v1,
    )?;
    let frodo_chunks = [
        frodo_sealer.seal_chunk(&mut rng, p0, false)?,
        frodo_sealer.seal_chunk(&mut rng, p1, false)?,
        frodo_sealer.seal_chunk(&mut rng, p2, false)?,
        frodo_sealer.seal_chunk(&mut rng, p3, true)?,
    ];

    // Happy-path atomic commit for both 0x0201 and 0x0102
    let mut ok_xw = AtomicStreamOpener::new_expanded(
        &xw_dk,
        &ctx_alpha,
        prod_v1,
        BoundedMemorySink::new(stream_expected.len()),
    )?;
    for c in &xw_chunks {
        ok_xw.push_chunk(c)?;
    }
    let (xw_out, xw_audit) = ok_xw.finish_and_commit()?;
    assert_eq!(xw_out.as_slice(), stream_expected.as_slice());
    assert_eq!(xw_audit.total_bytes(), stream_expected.len() as u64);
    assert_eq!(
        BoundedMemorySink::new(stream_expected.len()).commit(xw_audit),
        Err(CtaiError::StreamStateViolation)
    );

    let mut ok_frodo = AtomicStreamOpener::new_expanded(
        &frodo_dk,
        &ctx_alpha,
        prod_v1,
        BoundedMemorySink::new(stream_expected.len()),
    )?;
    for c in &frodo_chunks {
        ok_frodo.push_chunk(c)?;
    }
    let (frodo_out, _) = ok_frodo.finish_and_commit()?;
    assert_eq!(frodo_out.as_slice(), stream_expected.as_slice());

    // Direct BoundedMemorySink cap boundary checks
    let mut cap_sink = BoundedMemorySink::new(10);
    cap_sink.write_authenticated_chunk(b"123456")?;
    cap_sink.write_authenticated_chunk(b"7890")?;
    assert_eq!(cap_sink.written_bytes(), 10);
    assert_eq!(
        cap_sink.write_authenticated_chunk(b"X"),
        Err(CtaiError::StreamStateViolation)
    );
    assert!(cap_sink.written_bytes() <= cap_sink.max_bytes() as u64);
    cap_sink.abort();

    // 100 deterministic AtomicStreamOpener failure, rollback, and poison checks
    for round in 0..100usize {
        match round % 6 {
            0 => {
                // Early commit before final chunk (0, 1, 2, or 3 chunks fed)
                let count = round % 4;
                let mut op = AtomicStreamOpener::new_expanded(
                    &xw_dk,
                    &ctx_alpha,
                    prod_v1,
                    BoundedMemorySink::new(stream_expected.len()),
                )?;
                for c in xw_chunks.iter().take(count) {
                    op.push_chunk(c)?;
                }
                assert_eq!(
                    op.finish_and_commit().err(),
                    Some(CtaiError::StreamStateViolation)
                );
            }
            1 => {
                // Reordered chunks: push chunk 0 then chunk 2 -> must poison opener
                let mut op = AtomicStreamOpener::new_expanded(
                    &xw_dk,
                    &ctx_alpha,
                    prod_v1,
                    BoundedMemorySink::new(stream_expected.len()),
                )?;
                if let (Some(c0), Some(c2), Some(c1)) =
                    (xw_chunks.first(), xw_chunks.get(2), xw_chunks.get(1))
                {
                    op.push_chunk(c0)?;
                    assert!(op.push_chunk(c2).is_err());
                    // Poisoned opener MUST reject even valid subsequent chunk and commit!
                    assert_eq!(op.push_chunk(c1), Err(CtaiError::StreamStateViolation));
                    assert_eq!(
                        op.finish_and_commit().err(),
                        Some(CtaiError::StreamStateViolation)
                    );
                }
            }
            2 => {
                // Oversize cap (1 byte short of total stream length)
                let mut op = AtomicStreamOpener::new_expanded(
                    &xw_dk,
                    &ctx_alpha,
                    prod_v1,
                    BoundedMemorySink::new(stream_expected.len().saturating_sub(1)),
                )?;
                let mut saw_err = false;
                for c in &xw_chunks {
                    if op.push_chunk(c).is_err() {
                        saw_err = true;
                        break;
                    }
                }
                assert!(saw_err);
                assert_eq!(
                    op.finish_and_commit().err(),
                    Some(CtaiError::StreamStateViolation)
                );
            }
            3 => {
                // Mutated chunk at index 0..4
                let target = round % 4;
                let mut op = AtomicStreamOpener::new_expanded(
                    &xw_dk,
                    &ctx_alpha,
                    prod_v1,
                    BoundedMemorySink::new(stream_expected.len()),
                )?;
                for (idx, c) in xw_chunks.iter().enumerate() {
                    if idx == target {
                        let bad = plan_mutate_wire(&mut prng, c, round, 8, Some(12));
                        assert!(op.push_chunk(&bad).is_err());
                        break;
                    }
                    op.push_chunk(c)?;
                }
                assert_eq!(
                    op.finish_and_commit().err(),
                    Some(CtaiError::StreamStateViolation)
                );
            }
            4 => {
                // Tenant-swapped ExpectedContext on chunk 0
                let mut op = AtomicStreamOpener::new_expanded(
                    &xw_dk,
                    &ctx_evil,
                    prod_v1,
                    BoundedMemorySink::new(stream_expected.len()),
                )?;
                if let Some(c0) = xw_chunks.first() {
                    assert!(op.push_chunk(c0).is_err());
                }
                assert_eq!(
                    op.finish_and_commit().err(),
                    Some(CtaiError::StreamStateViolation)
                );
            }
            _ => {
                // Extra trailing chunk after final chunk -> must poison opener
                let mut op = AtomicStreamOpener::new_expanded(
                    &xw_dk,
                    &ctx_alpha,
                    prod_v1,
                    BoundedMemorySink::new(stream_expected.len().saturating_mul(2)),
                )?;
                for c in &xw_chunks {
                    op.push_chunk(c)?;
                }
                if let Some(c3) = xw_chunks.last() {
                    assert_eq!(op.push_chunk(c3), Err(CtaiError::StreamStateViolation));
                }
                assert_eq!(
                    op.finish_and_commit().err(),
                    Some(CtaiError::StreamStateViolation)
                );
            }
        }
    }

    // =========================================================================
    // 5. Expanded 0x05 SessionChannel Multi-Phase, Multi-Rekey, OOO, 16 KiB Fuzz
    // =========================================================================
    fuzz_deep_session_channel(&mut prng, &mut rng, &xw_dk, &interop)?;
    fuzz_deep_session_channel(&mut prng, &mut rng, &aegis_dk, &hft)?;

    Ok(())
}
