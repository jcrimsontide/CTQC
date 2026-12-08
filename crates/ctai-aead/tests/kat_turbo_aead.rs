//! Official IRTF RFC 10032 Appendix A.3 Known-Answer Tests for `AEGIS-256`
//! plus full roundtrip, in-place, and CMT-4 tamper verification for v0.3 Turbo suites
//! (`0x0112`, `0x0113`, `0x0114`).

use ctai_aead::{
    AeadSession, Aegis256State, open_detached, raw_aegis256_decrypt_in_place_256,
    raw_aegis256_encrypt_in_place, seal_detached,
};
use ctai_primitives::{
    CtaiError, CtaiSovereignStreamAegis, CtaiSovereignTurboMrae, CtaiSovereignTurboSwMrae, Suite,
};

fn hex_to_bytes(s: &str) -> Vec<u8> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    let mut out = Vec::with_capacity(clean.len() / 2);
    let (pairs, _) = clean.as_bytes().as_chunks::<2>();
    for &[h, l] in pairs {
        let hi = char::from(h).to_digit(16).unwrap_or(0);
        let lo = char::from(l).to_digit(16).unwrap_or(0);
        out.push(((hi << 4) | lo) as u8);
    }
    out
}

fn hex16(s: &str) -> [u8; 16] {
    let b = hex_to_bytes(s);
    let mut out = [0u8; 16];
    out.copy_from_slice(&b);
    out
}

fn hex32(s: &str) -> [u8; 32] {
    let b = hex_to_bytes(s);
    let mut out = [0u8; 32];
    out.copy_from_slice(&b);
    out
}

#[test]
fn official_rfc10032_aegis256_update_and_test_vectors() -> Result<(), CtaiError> {
    // Appendix A.3.1 Update Test Vector
    let mut st = Aegis256State::from_blocks([
        hex16("1fa1207ed76c86f2c4bb40e8b395b43e"),
        hex16("b44c375e6c1e1978db64bcd12e9e332f"),
        hex16("0dab84bfa9f0226432ff630f233d4e5b"),
        hex16("d7ef65c9b93e8ee60c75161407b066e7"),
        hex16("a760bb3da073fbd92bdc24734b1f56fb"),
        hex16("a828a18d6a964497ac6e7e53c5f55c73"),
    ]);
    st.update(&hex16("b165617ed04ab738afb2612c6d18a1ec"));
    assert_eq!(
        st.as_blocks(),
        &[
            hex16("e6bc643bae82dfa3d991b1b323839dcd"),
            hex16("648578232ba0f2f0a3677f617dc052c3"),
            hex16("ea788e0e572044a46059212dd007a789"),
            hex16("2f1498ae19b80da13fba698f088a8590"),
            hex16("a54c2ee95e8c2a2c3dae2ec743ae6b86"),
            hex16("a3240fceb68e32d5d114df1b5363ab67"),
        ]
    );

    let key = hex32("10010000000000000000000000000000 00000000000000000000000000000000");
    let nonce = hex32("10000200000000000000000000000000 00000000000000000000000000000000");

    // Appendix A.3.2 Test Vector 1 (empty AD, 16-byte zero msg)
    let mut tv1 = [0u8; 16];
    let (t128, t256) = raw_aegis256_encrypt_in_place(&key, &nonce, &[], &mut tv1)?;
    assert_eq!(tv1, hex16("754fc3d8c973246dcc6d741412a4b236"));
    assert_eq!(t128, hex16("3fe91994768b332ed7f570a19ec5896e"));
    assert_eq!(
        t256,
        hex32("1181a1d18091082bf0266f66297d167d 2e68b845f61a3b0527d31fc7b7b89f13")
    );
    raw_aegis256_decrypt_in_place_256(&key, &nonce, &[], &mut tv1, &t256)?;
    assert_eq!(tv1, [0u8; 16]);

    // Appendix A.3.3 Test Vector 2 (empty AD, empty msg)
    let mut tv2: [u8; 0] = [];
    let (t128, t256) = raw_aegis256_encrypt_in_place(&key, &nonce, &[], &mut tv2)?;
    assert_eq!(t128, hex16("e3def978a0f054afd1e761d7553afba3"));
    assert_eq!(
        t256,
        hex32("6a348c930adbd654896e1666aad67de9 89ea75ebaa2b82fb588977b1ffec864a")
    );

    // Appendix A.3.4 Test Vector 3 (8 B AD, 32 B msg)
    let ad3 = hex_to_bytes("0001020304050607");
    let msg3 = hex_to_bytes("000102030405060708090a0b0c0d0e0f 101112131415161718191a1b1c1d1e1f");
    let mut tv3 = msg3.clone();
    let (t128, t256) = raw_aegis256_encrypt_in_place(&key, &nonce, &ad3, &mut tv3)?;
    assert_eq!(
        tv3,
        hex_to_bytes("f373079ed84b2709faee373584585d60 accd191db310ef5d8b11833df9dec711")
    );
    assert_eq!(t128, hex16("8d86f91ee606e9ff26a01b64ccbdd91d"));
    assert_eq!(
        t256,
        hex32("b7d28d0c3c0ebd409fd22b4416050307 3a547412da0854bfb9723020dab8da1a")
    );
    raw_aegis256_decrypt_in_place_256(&key, &nonce, &ad3, &mut tv3, &t256)?;
    assert_eq!(tv3, msg3);

    // Appendix A.3.5 Test Vector 4 (8 B AD, 14 B partial block msg)
    let msg4 = hex_to_bytes("000102030405060708090a0b0c0d");
    let mut tv4 = msg4.clone();
    let (t128, t256) = raw_aegis256_encrypt_in_place(&key, &nonce, &ad3, &mut tv4)?;
    assert_eq!(tv4, hex_to_bytes("f373079ed84b2709faee37358458"));
    assert_eq!(t128, hex16("c60b9c2d33ceb058f96e6dd03c215652"));
    assert_eq!(
        t256,
        hex32("8c1cc703c81281bee3f6d9966e14948b 4a175b2efbdc31e61a98b4465235c2d9")
    );
    let ct4 = tv4.clone();
    raw_aegis256_decrypt_in_place_256(&key, &nonce, &ad3, &mut tv4, &t256)?;
    assert_eq!(tv4, msg4);

    // Appendix A.3.6 Test Vector 5 (42 B multi-block AD, 40 B multi-block msg)
    let ad5 = hex_to_bytes(
        "000102030405060708090a0b0c0d0e0f 101112131415161718191a1b1c1d1e1f 20212223242526272829",
    );
    let msg5 = hex_to_bytes(
        "101112131415161718191a1b1c1d1e1f 202122232425262728292a2b2c2d2e2f 3031323334353637",
    );
    let mut tv5 = msg5.clone();
    let (t128, t256) = raw_aegis256_encrypt_in_place(&key, &nonce, &ad5, &mut tv5)?;
    assert_eq!(
        tv5,
        hex_to_bytes(
            "57754a7d09963e7c787583a2e7b859bb 24fa1e04d49fd550b2511a358e3bca25 2a9b1b8b30cc4a67"
        )
    );
    assert_eq!(t128, hex16("ab8a7d53fd0e98d727accca94925e128"));
    assert_eq!(
        t256,
        hex32("a3aca270c006094d71c20e6910b5161c 0826df233d08919a566ec2c05990f734")
    );
    raw_aegis256_decrypt_in_place_256(&key, &nonce, &ad5, &mut tv5, &t256)?;
    assert_eq!(tv5, msg5);

    // Appendix A.3.7..A.3.10 Negative Test Vectors 6-9 (swapped key/nonce, tampered CT/AD/tag)
    let mut bad_buf = ct4.clone();
    assert_eq!(
        raw_aegis256_decrypt_in_place_256(&nonce, &key, &ad3, &mut bad_buf, &t256),
        Err(CtaiError::AuthenticationFailed)
    );
    assert!(bad_buf.iter().all(|&b| b == 0));

    let mut bad_ct = ct4.clone();
    if let Some(last) = bad_ct.last_mut() {
        *last ^= 0x01;
    }
    assert_eq!(
        raw_aegis256_decrypt_in_place_256(&key, &nonce, &ad3, &mut bad_ct, &t256),
        Err(CtaiError::AuthenticationFailed)
    );

    let mut bad_ad = ad3.clone();
    if let Some(last) = bad_ad.last_mut() {
        *last ^= 0x01;
    }
    let mut bad_buf2 = ct4.clone();
    assert_eq!(
        raw_aegis256_decrypt_in_place_256(&key, &nonce, &bad_ad, &mut bad_buf2, &t256),
        Err(CtaiError::AuthenticationFailed)
    );

    let mut bad_tag = t256;
    bad_tag[31] ^= 0x01;
    let mut bad_buf3 = ct4;
    assert_eq!(
        raw_aegis256_decrypt_in_place_256(&key, &nonce, &ad3, &mut bad_buf3, &bad_tag),
        Err(CtaiError::AuthenticationFailed)
    );
    Ok(())
}

fn check_turbo_suite<S: Suite>() -> Result<(), CtaiError> {
    let key = [0x37u8; 32];
    let nonce = vec![0x91u8; S::AEAD_NONCE_BYTES];
    let pt = vec![0x5Au8; 1024];
    let aad = b"ctqc-v03-turbo-suite-aad";

    let session = AeadSession::<S>::new(&key)?;
    let (ct, tag) = seal_detached::<S>(&key, &nonce, aad, &pt)?;
    assert_eq!(tag.len(), S::WIRE_TAG_BYTES);

    // In-place zero-alloc matches stateless bit-for-bit
    let mut buf = pt.clone();
    let mut tag_buf = [0u8; 80];
    let tlen = session.seal_in_place_detached(&nonce, aad, &mut buf, &mut tag_buf)?;
    assert_eq!(tlen, S::WIRE_TAG_BYTES);
    assert_eq!(buf, ct);
    assert_eq!(tag_buf.get(..tlen), Some(tag.as_slice()));

    session.open_in_place_detached(&nonce, aad, &mut buf, tag.as_slice())?;
    assert_eq!(buf, pt);

    let opened = open_detached::<S>(&key, &nonce, aad, &ct, &tag)?;
    assert_eq!(opened.as_slice(), pt.as_slice());

    // Tampered tag wipes buffer and fails closed
    let mut bad_tag = tag.clone();
    if let Some(last) = bad_tag.last_mut() {
        *last ^= 0x01;
    }
    let mut fail_buf = ct.clone();
    assert_eq!(
        session.open_in_place_detached(&nonce, aad, &mut fail_buf, &bad_tag),
        Err(CtaiError::AuthenticationFailed)
    );
    assert!(fail_buf.iter().all(|&b| b == 0));

    // Wrong key fails closed (CMT-4 key commitment)
    let mut wrong_key = key;
    wrong_key[0] ^= 0x01;
    assert_eq!(
        open_detached::<S>(&wrong_key, &nonce, aad, &ct, &tag),
        Err(CtaiError::AuthenticationFailed)
    );
    Ok(())
}

#[test]
fn turbo_suites_0112_0113_0114_roundtrip_inplace_and_cmt4_rejection() -> Result<(), CtaiError> {
    check_turbo_suite::<CtaiSovereignTurboMrae>()?;
    check_turbo_suite::<CtaiSovereignTurboSwMrae>()?;
    check_turbo_suite::<CtaiSovereignStreamAegis>()?;
    Ok(())
}

#[test]
fn aegis256_enforces_rfc10032_length_bounds() -> Result<(), CtaiError> {
    let key = [0x11u8; 32];
    let nonce = [0x22u8; 32];
    let limit = 1u64 << 61;

    let mut st_ad = Aegis256State::init(&key, &nonce);
    assert_eq!(
        st_ad.finalize_tags(limit, 0),
        Err(CtaiError::MalformedHeader)
    );
    assert_eq!(
        st_ad.finalize_tags(u64::MAX, 0),
        Err(CtaiError::MalformedHeader)
    );

    let mut st_msg = Aegis256State::init(&key, &nonce);
    assert_eq!(
        st_msg.finalize_tags(0, limit),
        Err(CtaiError::MalformedHeader)
    );
    assert_eq!(
        st_msg.finalize_tags(0, u64::MAX),
        Err(CtaiError::MalformedHeader)
    );

    let mut st_ok = Aegis256State::init(&key, &nonce);
    let _ = st_ok.finalize_tags(limit - 1, limit - 1)?;
    Ok(())
}

#[test]
fn aead_session_multipart_aad_equivalence_and_zeroize_on_error() -> Result<(), CtaiError> {
    fn check_multipart<S: Suite>() -> Result<(), CtaiError> {
        let key = [0x63u8; 32];
        let nonce = vec![0x4Au8; S::AEAD_NONCE_BYTES];
        let session = AeadSession::<S>::new(&key)?;
        let pt = vec![0xD5u8; 192];

        // Multi-part AAD spanning both stack (<= 256 B) and heap (> 256 B) paths
        let p1 = b"prefix-header-";
        let p2 = vec![0x7Eu8; 300];
        let p3 = b"-suffix-tail";
        let parts: [&[u8]; 3] = [p1, &p2, p3];

        let mut flat = Vec::with_capacity(p1.len() + p2.len() + p3.len());
        flat.extend_from_slice(p1);
        flat.extend_from_slice(&p2);
        flat.extend_from_slice(p3);

        let mut buf_multi = pt.clone();
        let mut tag_multi = [0u8; 80];
        let tlen = session.seal_in_place_parts(&nonce, &parts, &mut buf_multi, &mut tag_multi)?;
        let tag_slice = tag_multi.get(..tlen).ok_or(CtaiError::InvalidKeyLength)?;

        let mut buf_flat = pt.clone();
        let mut tag_flat = [0u8; 80];
        let tlen_flat =
            session.seal_in_place_parts(&nonce, &[&flat], &mut buf_flat, &mut tag_flat)?;
        assert_eq!(tlen, tlen_flat);
        assert_eq!(buf_multi, buf_flat);
        assert_eq!(tag_slice, tag_flat.get(..tlen_flat).unwrap_or(&[]));

        // Open with multi-part AAD succeeds
        let mut open_buf = buf_multi.clone();
        session.open_in_place_parts(&nonce, &parts, &mut open_buf, tag_slice)?;
        assert_eq!(open_buf, pt);

        // Open with bad nonce length wipes buffer
        let mut bad_nonce_buf = buf_multi.clone();
        assert_eq!(
            session.open_in_place_parts(&[0u8; 4], &parts, &mut bad_nonce_buf, tag_slice),
            Err(CtaiError::InvalidKeyLength)
        );
        assert!(bad_nonce_buf.iter().all(|&b| b == 0));

        // Open with empty AAD parts list mismatches and wipes buffer
        let mut empty_aad_buf = buf_multi;
        assert_eq!(
            session.open_in_place_parts(&nonce, &[], &mut empty_aad_buf, tag_slice),
            Err(CtaiError::AuthenticationFailed)
        );
        assert!(empty_aad_buf.iter().all(|&b| b == 0));
        Ok(())
    }

    check_multipart::<CtaiSovereignTurboMrae>()?;
    check_multipart::<CtaiSovereignTurboSwMrae>()?;
    check_multipart::<CtaiSovereignStreamAegis>()?;
    Ok(())
}
