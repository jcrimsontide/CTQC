//! Known-Answer Tests, formal 2-query MRAE privacy, `CMT-4` key-commitment / tamper wipe,
//! length-cap enforcement, and locked `SHA3-512` cross-backend determinism tests for
//! `CTAI-FLIGHTDECK-BO-v1` (`crates/ctai-aead/src/flightdeck.rs`).

use ctai_aead::{
    FLIGHTDECK_KEY_BYTES, FLIGHTDECK_MAX_AAD_BYTES, FLIGHTDECK_MAX_MESSAGE_BYTES,
    FLIGHTDECK_NONCE_BYTES, FLIGHTDECK_TAG_BYTES, FlightDeckSession, flightdeck_open_detached,
    flightdeck_seal_detached,
};
use ctai_primitives::CtaiError;
use ctai_primitives::hash::sha3_512;
use ctai_primitives::turbo_hash::kt256;

fn deterministic_bytes(len: usize, seed: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        let v = (i as u8)
            .wrapping_mul(37)
            .wrapping_add(seed.wrapping_mul(13))
            ^ ((i >> 8) as u8).wrapping_mul(29);
        out.push(v);
    }
    out
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() << 1);
    for &b in bytes {
        if let Some(&hi) = HEX.get(usize::from(b >> 4)) {
            out.push(char::from(hi));
        }
        if let Some(&lo) = HEX.get(usize::from(b & 0x0F)) {
            out.push(char::from(lo));
        }
    }
    out
}

#[test]
fn flightdeck_roundtrip_across_rate_stack_and_kt256_leaf_boundaries() -> Result<(), CtaiError> {
    let key = [0x5Au8; FLIGHTDECK_KEY_BYTES];
    let nonce = [0xA5u8; FLIGHTDECK_NONCE_BYTES];
    let session = FlightDeckSession::new(&key);

    let sizes: &[usize] = &[
        0,
        1,
        135,
        136,
        137,
        440,
        441,
        512,
        1024,
        8191,
        8192,
        8193,
        32 * 1024,
        100 * 1024,
    ];
    let aads: &[&[u8]] = &[&[], b"ctai-flightdeck-bo-v1-aad-boundary-test"];

    for (aad_idx, &aad) in aads.iter().enumerate() {
        for (sz_idx, &len) in sizes.iter().enumerate() {
            let seed = ((aad_idx << 4) | sz_idx) as u8;
            let pt = deterministic_bytes(len, seed);

            // Session allocating API
            let (ct, tag) = session.seal_detached(&nonce, aad, &pt)?;
            assert_eq!(ct.len(), len);
            assert_eq!(tag.len(), FLIGHTDECK_TAG_BYTES);
            if len >= 16 {
                assert_ne!(ct, pt);
            }

            // Stateless API must match session bit-for-bit
            let (ct_stateless, tag_stateless) = flightdeck_seal_detached(&key, &nonce, aad, &pt)?;
            assert_eq!(ct_stateless, ct);
            assert_eq!(tag_stateless, tag);

            // In-place seal must match bit-for-bit
            let mut in_place = pt.clone();
            let tag_in_place = session.seal_in_place_detached(&nonce, aad, &mut in_place)?;
            assert_eq!(in_place, ct);
            assert_eq!(tag_in_place, tag);

            // In-place open recovers exact plaintext
            session.open_in_place_detached(&nonce, aad, &mut in_place, &tag)?;
            assert_eq!(in_place, pt);

            // Session allocating open & stateless open recover exact plaintext
            let opened = session.open_detached(&nonce, aad, &ct, &tag)?;
            assert_eq!(opened.as_slice(), pt.as_slice());

            let opened_stateless = flightdeck_open_detached(&key, &nonce, aad, &ct, &tag)?;
            assert_eq!(opened_stateless.as_slice(), pt.as_slice());
        }
    }
    Ok(())
}

#[test]
fn flightdeck_formal_two_query_mrae_privacy() -> Result<(), CtaiError> {
    let key = [0x3Cu8; FLIGHTDECK_KEY_BYTES];
    let nonce = [0xC3u8; FLIGHTDECK_NONCE_BYTES];
    let aad = b"ctai-flightdeck-mrae-2query-aad";
    let session = FlightDeckSession::new(&key);

    // Multi-block payload spanning > 2 full 8 KiB Deck blocks
    let m1 = deterministic_bytes(16 * 1024 + 77, 0x11);
    let mut m2 = m1.clone();
    if let Some(last) = m2.last_mut() {
        *last ^= 0x01;
    }
    assert_ne!(m1, m2);

    // Query 1 twice: identical (K, N, A, M1) MUST yield identical (C, T)
    let (c1_a, t1_a) = session.seal_detached(&nonce, aad, &m1)?;
    let (c1_b, t1_b) = session.seal_detached(&nonce, aad, &m1)?;
    assert_eq!(c1_a, c1_b);
    assert_eq!(t1_a, t1_b);

    // Query 2 with 1-bit flip at final byte under identical (K, N, A):
    // Synthetic IV tag and EVERY prefix block of ciphertext MUST differ completely.
    let (c2, t2) = session.seal_detached(&nonce, aad, &m2)?;
    assert_ne!(t1_a, t2, "SIV tag must differ for M1 != M2");
    assert_ne!(c1_a, c2, "ciphertext must differ for M1 != M2");
    assert_ne!(
        c1_a.get(..32),
        c2.get(..32),
        "MRAE prefix bytes must not leak shared plaintext prefix under nonce reuse"
    );
    assert_ne!(
        c1_a.get(..8192),
        c2.get(..8192),
        "first 8 KiB block must differ under nonce reuse"
    );
    assert_ne!(
        c1_a.get(8192..16384),
        c2.get(8192..16384),
        "second 8 KiB block must differ under nonce reuse"
    );

    // Differing AAD under identical (K, N, M1) MUST also change tag and ciphertext prefix
    let (c_aad2, t_aad2) =
        session.seal_detached(&nonce, b"ctai-flightdeck-mrae-2query-aaD", &m1)?;
    assert_ne!(t1_a, t_aad2);
    assert_ne!(c1_a.get(..32), c_aad2.get(..32));

    Ok(())
}

#[test]
fn flightdeck_cmt4_key_commitment_tamper_rejection_and_buffer_wipe() -> Result<(), CtaiError> {
    let key = [0x71u8; FLIGHTDECK_KEY_BYTES];
    let nonce = [0x29u8; FLIGHTDECK_NONCE_BYTES];
    let aad = b"ctai-flightdeck-cmt4-context";
    let session = FlightDeckSession::new(&key);

    // Check both stack-frame SIV path (97 B) and heap multi-leaf KT256 path (20,000 B)
    for len in [97usize, 20_000usize] {
        let pt = deterministic_bytes(len, 0x44);
        let (ct, tag) = session.seal_detached(&nonce, aad, &pt)?;

        // 1. Wrong key (1-bit flip) -> AuthenticationFailed + buffer wiped
        let mut wrong_key = key;
        wrong_key[0] ^= 0x01;
        let wrong_session = FlightDeckSession::new(&wrong_key);
        let mut buf = ct.clone();
        assert_eq!(
            wrong_session.open_in_place_detached(&nonce, aad, &mut buf, &tag),
            Err(CtaiError::AuthenticationFailed)
        );
        assert!(buf.iter().all(|&b| b == 0));
        assert_eq!(
            flightdeck_open_detached(&wrong_key, &nonce, aad, &ct, &tag),
            Err(CtaiError::AuthenticationFailed)
        );

        // 2. Wrong nonce (1-bit flip) -> AuthenticationFailed + buffer wiped
        let mut wrong_nonce = nonce;
        wrong_nonce[FLIGHTDECK_NONCE_BYTES - 1] ^= 0x80;
        let mut buf = ct.clone();
        assert_eq!(
            session.open_in_place_detached(&wrong_nonce, aad, &mut buf, &tag),
            Err(CtaiError::AuthenticationFailed)
        );
        assert!(buf.iter().all(|&b| b == 0));

        // 3. Wrong AAD (1-bit flip) -> AuthenticationFailed + buffer wiped
        let mut wrong_aad = aad.to_vec();
        if let Some(first) = wrong_aad.first_mut() {
            *first ^= 0x01;
        }
        let mut buf = ct.clone();
        assert_eq!(
            session.open_in_place_detached(&nonce, &wrong_aad, &mut buf, &tag),
            Err(CtaiError::AuthenticationFailed)
        );
        assert!(buf.iter().all(|&b| b == 0));

        // 4. 1-bit ciphertext flip (first, middle, last byte) -> AuthenticationFailed + wipe
        for pos in [0usize, len >> 1, len - 1] {
            let mut bad_ct = ct.clone();
            if let Some(slot) = bad_ct.get_mut(pos) {
                *slot ^= 0x01;
            }
            assert_eq!(
                session.open_in_place_detached(&nonce, aad, &mut bad_ct, &tag),
                Err(CtaiError::AuthenticationFailed)
            );
            assert!(bad_ct.iter().all(|&b| b == 0));
        }

        // 5. 1-bit tag flip (first, middle, last byte of 48 B tag) -> AuthenticationFailed + wipe
        for pos in [0usize, FLIGHTDECK_TAG_BYTES >> 1, FLIGHTDECK_TAG_BYTES - 1] {
            let mut bad_tag = tag;
            if let Some(slot) = bad_tag.get_mut(pos) {
                *slot ^= 0x01;
            }
            let mut buf = ct.clone();
            assert_eq!(
                session.open_in_place_detached(&nonce, aad, &mut buf, &bad_tag),
                Err(CtaiError::AuthenticationFailed)
            );
            assert!(buf.iter().all(|&b| b == 0));
        }
    }

    // 6. AAD / plaintext boundary split shift: (b"ab", b"c") vs (b"a", b"bc") vs (b"", b"abc")
    let (ct_ab_c, tag_ab_c) = session.seal_detached(&nonce, b"ab", b"c")?;
    let (ct_a_bc, tag_a_bc) = session.seal_detached(&nonce, b"a", b"bc")?;
    let (_ct_empty_abc, tag_empty_abc) = session.seal_detached(&nonce, b"", b"abc")?;
    assert_ne!(tag_ab_c, tag_a_bc);
    assert_ne!(tag_ab_c, tag_empty_abc);
    assert_ne!(tag_a_bc, tag_empty_abc);

    // Cross-boundary opening MUST fail closed and wipe buffer
    let mut split_buf = ct_ab_c;
    assert_eq!(
        session.open_in_place_detached(&nonce, b"a", &mut split_buf, &tag_ab_c),
        Err(CtaiError::AuthenticationFailed)
    );
    assert!(split_buf.iter().all(|&b| b == 0));

    let mut split_buf2 = ct_a_bc;
    assert_eq!(
        session.open_in_place_detached(&nonce, b"ab", &mut split_buf2, &tag_a_bc),
        Err(CtaiError::AuthenticationFailed)
    );
    assert!(split_buf2.iter().all(|&b| b == 0));

    Ok(())
}

#[test]
fn flightdeck_enforces_max_message_cap_and_wipes_on_open_error() {
    let key = [0x19u8; FLIGHTDECK_KEY_BYTES];
    let nonce = [0x84u8; FLIGHTDECK_NONCE_BYTES];
    let tag = [0xEEu8; FLIGHTDECK_TAG_BYTES];
    let session = FlightDeckSession::new(&key);

    let mut oversized = vec![0xABu8; FLIGHTDECK_MAX_MESSAGE_BYTES + 1];
    assert_eq!(
        session.seal_in_place_detached(&nonce, b"aad", &mut oversized),
        Err(CtaiError::MalformedHeader)
    );
    assert_eq!(
        session.seal_detached(&nonce, b"aad", &oversized),
        Err(CtaiError::MalformedHeader)
    );
    assert_eq!(
        session.open_detached(&nonce, b"aad", &oversized, &tag),
        Err(CtaiError::MalformedHeader)
    );
    assert_eq!(
        session.open_in_place_detached(&nonce, b"aad", &mut oversized, &tag),
        Err(CtaiError::MalformedHeader)
    );
    assert!(oversized.iter().all(|&b| b == 0));
}

#[test]
fn flightdeck_enforces_max_aad_cap_and_feeds_k_root_directly_into_siv_v2() -> Result<(), CtaiError>
{
    let key = [0x27u8; FLIGHTDECK_KEY_BYTES];
    let nonce = [0x93u8; FLIGHTDECK_NONCE_BYTES];
    let aad = b"direct-k-root-aad";
    let pt = b"direct-k-root-plaintext";
    let session = FlightDeckSession::new(&key);

    // Tag MUST match KT256(k_root || nonce || u64_be(|aad|) || aad || u64_be(|pt|) || pt,
    //                      "CTAI-FLIGHTDECK-BO-SIV-v2") directly with no 256-bit k_auth bottleneck.
    let (_ct, tag) = session.seal_detached(&nonce, aad, pt)?;
    let mut frame = Vec::new();
    frame.extend_from_slice(&key);
    frame.extend_from_slice(&nonce);
    frame.extend_from_slice(&(aad.len() as u64).to_be_bytes());
    frame.extend_from_slice(aad);
    frame.extend_from_slice(&(pt.len() as u64).to_be_bytes());
    frame.extend_from_slice(pt);
    let mut expected_tag = [0u8; FLIGHTDECK_TAG_BYTES];
    kt256(&frame, b"CTAI-FLIGHTDECK-BO-SIV-v2", &mut expected_tag)?;
    assert_eq!(tag, expected_tag);

    // Oversized AAD (> FLIGHTDECK_MAX_AAD_BYTES) must fail closed and wipe in-place open buffer
    let oversized_aad = vec![0x41u8; FLIGHTDECK_MAX_AAD_BYTES + 1];
    let mut small_buf = [0xCDu8; 32];
    assert_eq!(
        session.seal_in_place_detached(&nonce, &oversized_aad, &mut small_buf),
        Err(CtaiError::MalformedHeader)
    );
    assert_eq!(
        session.seal_detached(&nonce, &oversized_aad, b"msg"),
        Err(CtaiError::MalformedHeader)
    );
    assert_eq!(
        session.open_detached(&nonce, &oversized_aad, b"msg", &tag),
        Err(CtaiError::MalformedHeader)
    );
    assert_eq!(
        session.open_in_place_detached(&nonce, &oversized_aad, &mut small_buf, &tag),
        Err(CtaiError::MalformedHeader)
    );
    assert!(small_buf.iter().all(|&b| b == 0));
    Ok(())
}

#[test]
fn flightdeck_locked_golden_sha3_512_determinism_vector() -> Result<(), CtaiError> {
    let corpus_sizes: &[usize] = &[0, 1, 135, 136, 137, 512, 8192, 32 * 1024, 100 * 1024];
    let mut transcript = Vec::new();
    transcript.extend_from_slice(b"CTAI-FLIGHTDECK-BO-v1-GOLDEN-CORPUS-v1");

    for (idx, &len) in corpus_sizes.iter().enumerate() {
        let mut key = [0u8; FLIGHTDECK_KEY_BYTES];
        for (i, b) in key.iter_mut().enumerate() {
            *b = ((idx as u8).wrapping_mul(17)).wrapping_add((i as u8).wrapping_mul(31));
        }
        let mut nonce = [0u8; FLIGHTDECK_NONCE_BYTES];
        for (i, b) in nonce.iter_mut().enumerate() {
            *b = ((idx as u8).wrapping_mul(41)).wrapping_add((i as u8).wrapping_mul(19));
        }
        let aad = deterministic_bytes((idx << 3) + 5, (idx as u8).wrapping_add(7));
        let pt = deterministic_bytes(len, (idx as u8).wrapping_add(0x50));

        let session = FlightDeckSession::new(&key);
        let (ct, tag) = session.seal_detached(&nonce, &aad, &pt)?;

        let mut verify_buf = ct.clone();
        session.open_in_place_detached(&nonce, &aad, &mut verify_buf, &tag)?;
        assert_eq!(verify_buf, pt);

        transcript.extend_from_slice(&(len as u64).to_be_bytes());
        transcript.extend_from_slice(&ct);
        transcript.extend_from_slice(&tag);
    }

    const EXPECTED_GOLDEN_SHA3_512: &str = "127a6836a46da8963552d27e9e9dee8ee24ec15bcc4ced12d23a830ab38042af30851372832ba7b0165dbdc6edd03dae4e4602ade67d622b1ecad95852f09142";

    let digest = sha3_512(&transcript);
    let hex_digest = bytes_to_hex(&digest);
    println!("FLIGHTDECK_GOLDEN_SHA3_512={hex_digest}");
    assert_eq!(
        hex_digest, EXPECTED_GOLDEN_SHA3_512,
        "FlightDeck-BO output must remain bit-for-bit deterministic across SIMD and portable-scalar builds"
    );
    Ok(())
}
