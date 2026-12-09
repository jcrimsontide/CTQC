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
    EnvelopeSuite, MerkleInclusionProof, RecipientMode, SessionChannel, StreamOpener, StreamSealer,
    open_envelope, open_envelope_expanded, open_multi_recipient, open_multi_recipient_expanded,
    seal_envelope, seal_envelope_prepared, seal_multi_recipient, sign_envelope_prepared,
    sign_merkle_batch_prepared, verify_merkle_batch_header, verify_merkle_item_proof,
    verify_signed_envelope,
};
use ctai_primitives::drbg::{CtaiFastDrbg, EntropySource};
use ctai_primitives::{
    Cnsa2Strict, CtaiError, CtaiInteropXWing, CtaiSovereignMaxFrodo, CtaiSovereignStreamAegis,
    DecapsulationSeed, MinimumPolicy, SigningSeed,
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

    let sov = MinimumPolicy::sovereign_max(1);
    let interop = MinimumPolicy::interop_xwing(1);
    let cnsa = MinimumPolicy::cnsa2_strict_opt_in(1);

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

    let sov = MinimumPolicy::sovereign_max(1);
    let hft = MinimumPolicy::sovereign_stream_hft(1);
    let interop = MinimumPolicy::interop_xwing(1);
    let cnsa = MinimumPolicy::cnsa2_strict_opt_in(1);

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

    let interop = MinimumPolicy::interop_xwing(1);
    let hft = MinimumPolicy::sovereign_stream_hft(1);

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

    let interop = MinimumPolicy::interop_xwing(1);
    let sov = MinimumPolicy::sovereign_max(1);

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
