//! KATs, formal 2-query MRAE privacy, chosen-key CMT-4 commitment, DEK wrap,
//! and CNSA-2.0-Strict stream nonce tests for `ctai-aead`.

use ctai_aead::{
    AeadSession, CNSA_MAX_STREAM_CHUNKS, aes_gcm_siv_open_detached, aes_gcm_siv_seal_detached,
    derive_cnsa_stream_nonce, derive_wrap_nonce, open_aes256_gcm_detached, open_detached,
    seal_aes256_gcm_detached, seal_detached, unwrap_dek, unwrap_dek_ct, wrap_dek,
    xchacha20poly1305_open_detached, xchacha20poly1305_seal_detached,
};
#[cfg(feature = "legacy-mceliece-hybrid-only")]
use ctai_primitives::CtaiArchiveMcElieceHybrid;
use ctai_primitives::{
    Cnsa2Strict, CtaiError, CtaiInteropXWing, CtaiSovereignBalanced, CtaiSovereignMaxFrodo,
    CtaiSovereignMaxHqc, Suite,
};

fn hex_to_vec(s: &str) -> Result<Vec<u8>, CtaiError> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if !clean.len().is_multiple_of(2) {
        return Err(CtaiError::MalformedHeader);
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    let (chunks, _) = clean.as_bytes().as_chunks::<2>();
    for &[h_byte, l_byte] in chunks {
        let hi = char::from(h_byte)
            .to_digit(16)
            .ok_or(CtaiError::MalformedHeader)?;
        let lo = char::from(l_byte)
            .to_digit(16)
            .ok_or(CtaiError::MalformedHeader)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

#[test]
fn official_rfc8452_aes256_gcm_siv_kats() -> Result<(), CtaiError> {
    // RFC 8452 Appendix C.2: 8-byte PT, 1-byte AAD (lines 1809-1826)
    let mut key = [0u8; 32];
    key[0] = 0x01;
    let mut nonce = [0u8; 12];
    nonce[0] = 0x03;
    let aad = [0x01u8];
    let pt = hex_to_vec("0200000000000000")?;

    let (ct, tag) = aes_gcm_siv_seal_detached(&key, &nonce, &aad, &pt)?;
    assert_eq!(ct, hex_to_vec("1de22967237a8132")?);
    assert_eq!(
        tag.as_slice(),
        hex_to_vec("91213f267e3b452f02d01ae33e4ec854")?.as_slice()
    );

    let dec = aes_gcm_siv_open_detached(&key, &nonce, &aad, &ct, &tag)?;
    assert_eq!(dec.as_slice(), pt.as_slice());

    // RFC 8452 Appendix C.2: 32-byte PT, empty AAD (lines 1718-1746)
    let pt32 = hex_to_vec(
        "01000000000000000000000000000000\
         02000000000000000000000000000000",
    )?;
    let (ct32, tag32) = aes_gcm_siv_seal_detached(&key, &nonce, &[], &pt32)?;
    assert_eq!(
        ct32,
        hex_to_vec(
            "4a6a9db4c8c6549201b9edb53006cba8\
             21ec9cf850948a7c86c68ac7539d027f"
        )?
    );
    assert_eq!(
        tag32.as_slice(),
        hex_to_vec("e819e63abcd020b006a976397632eb5d")?.as_slice()
    );
    Ok(())
}

#[test]
fn official_sp800_38d_aes256_gcm_kats() -> Result<(), CtaiError> {
    // NIST SP 800-38D / McGrew-Viega Test Case 13 (all-zero key/IV, empty AAD/PT)
    let key = [0u8; 32];
    let nonce = [0u8; 12];
    let (ct13, tag13) = seal_aes256_gcm_detached(&key, &nonce, &[], &[])?;
    assert!(ct13.is_empty());
    assert_eq!(
        tag13.as_slice(),
        hex_to_vec("530f8afbc74536b9a963b4f1c4cb738b")?.as_slice()
    );
    let pt13 = open_aes256_gcm_detached(&key, &nonce, &[], &ct13, &tag13)?;
    assert!(pt13.is_empty());

    // NIST SP 800-38D Test Case 14 (16-byte zero PT, empty AAD)
    let pt14 = [0u8; 16];
    let (ct14, tag14) = seal_aes256_gcm_detached(&key, &nonce, &[], &pt14)?;
    assert_eq!(ct14, hex_to_vec("cea7403d4d606b6e074ec5d3baf39d18")?);
    assert_eq!(
        tag14.as_slice(),
        hex_to_vec("d0d1c8a799996bf0265b98b5d48ab919")?.as_slice()
    );
    let dec14 = open_aes256_gcm_detached(&key, &nonce, &[], &ct14, &tag14)?;
    assert_eq!(dec14.as_slice(), pt14.as_slice());
    Ok(())
}

#[test]
fn official_draft_irtf_cfrg_xchacha20_poly1305_kat() -> Result<(), CtaiError> {
    // draft-irtf-cfrg-xchacha Appendix A.1 test vector
    let key_vec = hex_to_vec(
        "808182838485868788898a8b8c8d8e8f\
         909192939495969798999a9b9c9d9e9f",
    )?;
    let nonce_vec = hex_to_vec("404142434445464748494a4b4c4d4e4f5051525354555657")?;
    let aad = hex_to_vec("50515253c0c1c2c3c4c5c6c7")?;
    let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

    let mut key = [0u8; 32];
    key.copy_from_slice(&key_vec);
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&nonce_vec);

    let (ct, tag) = xchacha20poly1305_seal_detached(&key, &nonce, &aad, pt)?;
    let expected_ct = hex_to_vec(
        "bd6d179d3e83d43b9576579493c0e939\
         572a1700252bfaccbed2902c21396cbb\
         731c7f1b0b4aa6440bf3a82f4eda7e39\
         ae64c6708c54c216cb96b72e1213b452\
         2f8c9ba40db5d945b11b69b982c1bb9e\
         3f3fac2bc369488f76b2383565d3fff9\
         21f9664c97637da9768812f615c68b13\
         b52e",
    )?;
    let expected_tag = hex_to_vec("c0875924c1c7987947deafd8780acf49")?;
    assert_eq!(ct, expected_ct);
    assert_eq!(tag.as_slice(), expected_tag.as_slice());

    let dec = xchacha20poly1305_open_detached(&key, &nonce, &aad, &ct, &tag)?;
    assert_eq!(dec.as_slice(), pt.as_slice());
    Ok(())
}

#[test]
fn two_query_mrae_privacy_and_cmt4_properties_for_hqc_and_frodo() -> Result<(), CtaiError> {
    let k_root = [0x42u8; 32];
    let aad = b"CTAI-AAD-v1-test-canonical";
    let m0 = b"message-zero-confidential-payload";
    let m1 = b"message-one!-confidential-payload";

    // 0x0101: AES-256-GCM-SIV + RtC-384 (12 B nonce, 16 B T_base + 48 B P = 64 B)
    let n12 = [0x11u8; 12];
    let (ct0, tag0) = seal_detached::<CtaiSovereignMaxHqc>(&k_root, &n12, aad, m0)?;
    let (ct1, tag1) = seal_detached::<CtaiSovereignMaxHqc>(&k_root, &n12, aad, m1)?;
    assert_eq!(tag0.len(), CtaiSovereignMaxHqc::WIRE_TAG_BYTES);
    assert_eq!(tag0.len(), 64);
    assert_ne!(ct0, ct1);
    assert_ne!(tag0.get(..16), tag1.get(..16), "T_base must differ");
    assert_ne!(
        tag0.get(16..),
        tag1.get(16..),
        "RtC commitment P MUST differ for M0 != M1 under identical (K, N, A)"
    );

    // 0x0102: XChaCha20-SIV + RtC-384 (24 B nonce, 24 B SIV + 48 B P = 72 B)
    let n24 = [0x22u8; 24];
    let (fct0, ftag0) = seal_detached::<CtaiSovereignMaxFrodo>(&k_root, &n24, aad, m0)?;
    let (fct1, ftag1) = seal_detached::<CtaiSovereignMaxFrodo>(&k_root, &n24, aad, m1)?;
    assert_eq!(ftag0.len(), CtaiSovereignMaxFrodo::WIRE_TAG_BYTES);
    assert_eq!(ftag0.len(), 72);
    assert_ne!(fct0, fct1);
    assert_ne!(ftag0.get(..24), ftag1.get(..24), "SIV T_base must differ");
    assert_ne!(
        ftag0.get(24..),
        ftag1.get(24..),
        "RtC commitment P MUST differ for M0 != M1 on XChaCha20-SIV"
    );
    Ok(())
}

#[test]
fn all_v01_suites_aead_roundtrip_and_cmt4_rejection() -> Result<(), CtaiError> {
    fn check_suite<S: Suite>(k_root: &[u8; 32]) -> Result<(), CtaiError> {
        let nonce = vec![0x5Au8; S::AEAD_NONCE_BYTES];
        let aad = b"CTAI-AAD-v1-suite-test";
        let pt = b"post-quantum authenticated payload across all v0.1 suites";

        let (ct, tag) = seal_detached::<S>(k_root, &nonce, aad, pt)?;
        assert_eq!(ct.len(), pt.len());
        assert_eq!(tag.len(), S::WIRE_TAG_BYTES);

        let dec = open_detached::<S>(k_root, &nonce, aad, &ct, &tag)?;
        assert_eq!(dec.as_slice(), pt.as_slice());

        // Wrong key rejected
        let mut wrong_k = *k_root;
        wrong_k[0] ^= 0xFF;
        assert_eq!(
            open_detached::<S>(&wrong_k, &nonce, aad, &ct, &tag),
            Err(CtaiError::AuthenticationFailed)
        );

        // Wrong AAD rejected
        assert_eq!(
            open_detached::<S>(k_root, &nonce, b"wrong-aad", &ct, &tag),
            Err(CtaiError::AuthenticationFailed)
        );

        // Tampered ciphertext rejected
        let mut bad_ct = ct.clone();
        if let Some(b) = bad_ct.first_mut() {
            *b ^= 0x01;
        }
        assert_eq!(
            open_detached::<S>(k_root, &nonce, aad, &bad_ct, &tag),
            Err(CtaiError::AuthenticationFailed)
        );

        // Tampered T_base (first byte) rejected
        let mut bad_tbase = tag.clone();
        if let Some(b) = bad_tbase.first_mut() {
            *b ^= 0x80;
        }
        assert_eq!(
            open_detached::<S>(k_root, &nonce, aad, &ct, &bad_tbase),
            Err(CtaiError::AuthenticationFailed)
        );

        // Tampered P commitment (last byte) rejected
        let mut bad_p = tag.clone();
        if let Some(b) = bad_p.last_mut() {
            *b ^= 0x01;
        }
        assert_eq!(
            open_detached::<S>(k_root, &nonce, aad, &ct, &bad_p),
            Err(CtaiError::AuthenticationFailed)
        );

        // Wrong nonce length rejected
        assert_eq!(
            seal_detached::<S>(k_root, &[0u8; 8], aad, pt),
            Err(CtaiError::InvalidKeyLength)
        );
        Ok(())
    }

    let key = [0xA5u8; 32];
    check_suite::<CtaiSovereignMaxHqc>(&key)?;
    check_suite::<CtaiSovereignMaxFrodo>(&key)?;
    check_suite::<CtaiSovereignBalanced>(&key)?;
    check_suite::<CtaiInteropXWing>(&key)?;
    check_suite::<Cnsa2Strict>(&key)?;

    // Cross-suite CMT-4 domain separation: 0x0101 tag MUST NOT verify under 0x0201
    let nonce = [0x33u8; 12];
    let (ct, tag) = seal_detached::<CtaiSovereignMaxHqc>(&key, &nonce, b"aad", b"hello")?;
    assert_eq!(
        open_detached::<CtaiInteropXWing>(&key, &nonce, b"aad", &ct, &tag),
        Err(CtaiError::AuthenticationFailed)
    );
    Ok(())
}

#[test]
fn dek_wrap_unwrap_and_cnsa_forbids_multirecip() -> Result<(), CtaiError> {
    fn check_wrap_suite<S: Suite>(
        kek: &[u8; 32],
        dek: &[u8; 32],
        header_dig: &[u8; 64],
        pk_dig: &[u8; 64],
        nonce_fill: u8,
    ) -> Result<Vec<u8>, CtaiError> {
        let aead_nonce = vec![nonce_fill; S::AEAD_NONCE_BYTES];
        let wn = derive_wrap_nonce::<S>(kek, header_dig, pk_dig, &aead_nonce)?;
        assert_eq!(wn.len(), 24, "wrap nonce must be 24 B XChaCha20-SIV nonce");

        assert_eq!(S::WRAPPED_DEK_BYTES, 56);
        let wrapped = wrap_dek::<S>(kek, header_dig, pk_dig, &aead_nonce, dek)?;
        assert_eq!(wrapped.len(), S::WRAPPED_DEK_BYTES);
        assert_eq!(wrapped.len(), 56);

        // Valid unwrap_dek_ct returns (dek, Choice(1))
        let (unwrapped_ct, ok) =
            unwrap_dek_ct::<S>(kek, header_dig, pk_dig, &aead_nonce, &wrapped)?;
        assert_eq!(ok.unwrap_u8(), 1);
        assert_eq!(*unwrapped_ct, *dek);

        // Valid unwrap_dek returns dek
        let unwrapped = unwrap_dek::<S>(kek, header_dig, pk_dig, &aead_nonce, &wrapped)?;
        assert_eq!(*unwrapped, *dek);

        // Tampered tag -> ([0u8; 32], Choice(0)) WITHOUT returning Err
        let mut bad_tag = wrapped.clone();
        if let Some(last) = bad_tag.last_mut() {
            *last ^= 0x01;
        }
        let (zero_dek, ok_tag) =
            unwrap_dek_ct::<S>(kek, header_dig, pk_dig, &aead_nonce, &bad_tag)?;
        assert_eq!(ok_tag.unwrap_u8(), 0);
        assert_eq!(*zero_dek, [0u8; 32]);
        assert_eq!(
            unwrap_dek::<S>(kek, header_dig, pk_dig, &aead_nonce, &bad_tag),
            Err(CtaiError::AuthenticationFailed)
        );

        // Tampered ciphertext -> ([0u8; 32], Choice(0)) WITHOUT returning Err
        let mut bad_ct = wrapped.clone();
        if let Some(first) = bad_ct.first_mut() {
            *first ^= 0x80;
        }
        let (zero_dek_ct, ok_ct) =
            unwrap_dek_ct::<S>(kek, header_dig, pk_dig, &aead_nonce, &bad_ct)?;
        assert_eq!(ok_ct.unwrap_u8(), 0);
        assert_eq!(*zero_dek_ct, [0u8; 32]);
        assert_eq!(
            unwrap_dek::<S>(kek, header_dig, pk_dig, &aead_nonce, &bad_ct),
            Err(CtaiError::AuthenticationFailed)
        );

        // Wrong KEK -> ([0u8; 32], Choice(0)) WITHOUT returning Err
        let mut wrong_kek = *kek;
        wrong_kek[0] ^= 0xFF;
        let (zero_dek_kek, ok_kek) =
            unwrap_dek_ct::<S>(&wrong_kek, header_dig, pk_dig, &aead_nonce, &wrapped)?;
        assert_eq!(ok_kek.unwrap_u8(), 0);
        assert_eq!(*zero_dek_kek, [0u8; 32]);
        assert_eq!(
            unwrap_dek::<S>(&wrong_kek, header_dig, pk_dig, &aead_nonce, &wrapped),
            Err(CtaiError::AuthenticationFailed)
        );

        // Tampered header_dig -> ([0u8; 32], Choice(0)) WITHOUT returning Err
        let mut bad_hd = *header_dig;
        bad_hd[0] ^= 0x01;
        let (zero_dek_hd, ok_hd) = unwrap_dek_ct::<S>(kek, &bad_hd, pk_dig, &aead_nonce, &wrapped)?;
        assert_eq!(ok_hd.unwrap_u8(), 0);
        assert_eq!(*zero_dek_hd, [0u8; 32]);
        assert_eq!(
            unwrap_dek::<S>(kek, &bad_hd, pk_dig, &aead_nonce, &wrapped),
            Err(CtaiError::AuthenticationFailed)
        );

        // Tampered pk_dig -> ([0u8; 32], Choice(0)) WITHOUT returning Err
        let mut bad_pk = *pk_dig;
        bad_pk[0] ^= 0x04;
        let (zero_dek_pk, ok_pk) =
            unwrap_dek_ct::<S>(kek, header_dig, &bad_pk, &aead_nonce, &wrapped)?;
        assert_eq!(ok_pk.unwrap_u8(), 0);
        assert_eq!(*zero_dek_pk, [0u8; 32]);

        // Malformed public framing lengths return Err (pre-crypto boundary)
        assert_eq!(
            unwrap_dek_ct::<S>(kek, header_dig, pk_dig, &[0u8; 8], &wrapped).err(),
            Some(CtaiError::InvalidKeyLength)
        );
        assert_eq!(
            unwrap_dek_ct::<S>(kek, header_dig, pk_dig, &aead_nonce, &[0u8; 48]).err(),
            Some(CtaiError::AuthenticationFailed)
        );

        Ok(wrapped)
    }

    let kek = [0x77u8; 32];
    let dek = [0x99u8; 32];
    let header_dig = [0x12u8; 64];
    let pk_dig = [0x34u8; 64];

    let wrapped_hqc =
        check_wrap_suite::<CtaiSovereignMaxHqc>(&kek, &dek, &header_dig, &pk_dig, 0xAB)?;
    let wrapped_frodo =
        check_wrap_suite::<CtaiSovereignMaxFrodo>(&kek, &dek, &header_dig, &pk_dig, 0xCD)?;
    let _wrapped_bal =
        check_wrap_suite::<CtaiSovereignBalanced>(&kek, &dek, &header_dig, &pk_dig, 0xEF)?;
    let _wrapped_xwing =
        check_wrap_suite::<CtaiInteropXWing>(&kek, &dek, &header_dig, &pk_dig, 0xAB)?;

    #[cfg(feature = "legacy-mceliece-hybrid-only")]
    let _wrapped_archive =
        check_wrap_suite::<CtaiArchiveMcElieceHybrid>(&kek, &dek, &header_dig, &pk_dig, 0xAB)?;

    // Cross-suite domain separation: 0x0101 wrapped DEK must NOT unwrap under 0x0201
    let aead_nonce_12 = [0xABu8; 12];
    let (cross_dek, cross_ok) = unwrap_dek_ct::<CtaiInteropXWing>(
        &kek,
        &header_dig,
        &pk_dig,
        &aead_nonce_12,
        &wrapped_hqc,
    )?;
    assert_eq!(cross_ok.unwrap_u8(), 0);
    assert_eq!(*cross_dek, [0u8; 32]);

    // And 0x0102 wrapped DEK must NOT unwrap under 0x0103
    let aead_nonce_24 = [0xCDu8; 24];
    let (cross_dek2, cross_ok2) = unwrap_dek_ct::<CtaiSovereignBalanced>(
        &kek,
        &header_dig,
        &pk_dig,
        &aead_nonce_24,
        &wrapped_frodo,
    )?;
    assert_eq!(cross_ok2.unwrap_u8(), 0);
    assert_eq!(*cross_dek2, [0u8; 32]);

    // 0x0301 CNSA-2.0-Strict strictly forbids MultiRecip DEK wrapping
    assert_eq!(Cnsa2Strict::WRAPPED_DEK_BYTES, 0);
    assert_eq!(
        derive_wrap_nonce::<Cnsa2Strict>(&kek, &header_dig, &pk_dig, &aead_nonce_12),
        Err(CtaiError::PolicyViolation)
    );
    assert_eq!(
        wrap_dek::<Cnsa2Strict>(&kek, &header_dig, &pk_dig, &aead_nonce_12, &dek),
        Err(CtaiError::PolicyViolation)
    );
    assert_eq!(
        unwrap_dek::<Cnsa2Strict>(&kek, &header_dig, &pk_dig, &aead_nonce_12, &wrapped_hqc),
        Err(CtaiError::PolicyViolation)
    );
    assert_eq!(
        unwrap_dek_ct::<Cnsa2Strict>(&kek, &header_dig, &pk_dig, &aead_nonce_12, &wrapped_hqc)
            .err(),
        Some(CtaiError::PolicyViolation)
    );
    Ok(())
}

#[test]
fn cnsa_stream_xor_nonce_uniqueness_and_cap() -> Result<(), CtaiError> {
    let base_iv = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C,
    ];
    let n0 = derive_cnsa_stream_nonce(&base_iv, 0)?;
    assert_eq!(n0, base_iv);

    let n1 = derive_cnsa_stream_nonce(&base_iv, 1)?;
    let mut expected_n1 = base_iv;
    expected_n1[11] ^= 0x01;
    assert_eq!(n1, expected_n1);
    assert_ne!(n0, n1);

    let last_valid = derive_cnsa_stream_nonce(&base_iv, CNSA_MAX_STREAM_CHUNKS - 1)?;
    assert_ne!(last_valid, n0);

    // Hard cap: chunk_seq >= 2^32 - 1 MUST fail closed
    assert_eq!(
        derive_cnsa_stream_nonce(&base_iv, CNSA_MAX_STREAM_CHUNKS),
        Err(CtaiError::StreamStateViolation)
    );
    assert_eq!(
        derive_cnsa_stream_nonce(&base_iv, u64::MAX),
        Err(CtaiError::StreamStateViolation)
    );
    Ok(())
}

fn check_aead_session_equivalence<S: Suite>() -> Result<(), CtaiError> {
    let key = [0x42u8; 32];
    let nonce = vec![0x17u8; S::AEAD_NONCE_BYTES];
    let session = AeadSession::<S>::new(&key)?;

    for wp_len in [64usize, 512] {
        let wire_prefix = vec![0xA5u8; wp_len];
        let ext_aad = b"ctqc-aead-session-equiv-aad";
        let pt = vec![0x5Cu8; 1024];

        let mut a_canon = Vec::new();
        a_canon.extend_from_slice(b"CTAI-AAD-v1");
        a_canon.extend_from_slice(&(wire_prefix.len() as u64).to_be_bytes());
        a_canon.extend_from_slice(&wire_prefix);
        a_canon.extend_from_slice(&(ext_aad.len() as u64).to_be_bytes());
        a_canon.extend_from_slice(ext_aad);

        let (ref_ct, ref_tag) = seal_detached::<S>(&key, &nonce, &a_canon, &pt)?;
        let (sess_ct, sess_tag) = session.seal_detached(&nonce, &a_canon, &pt)?;
        assert_eq!(sess_ct, ref_ct);
        assert_eq!(sess_tag, ref_tag);

        let mut combined = Vec::new();
        session.seal_detached_canonical(&nonce, &wire_prefix, ext_aad, &pt, &mut combined)?;
        let mut ref_combined = ref_ct.clone();
        ref_combined.extend_from_slice(&ref_tag);
        assert_eq!(combined, ref_combined);

        let dec1 = session.open_detached(&nonce, &a_canon, &ref_ct, &ref_tag)?;
        assert_eq!(dec1.as_slice(), pt.as_slice());

        let dec2 =
            session.open_detached_canonical(&nonce, &wire_prefix, ext_aad, &ref_ct, &ref_tag)?;
        assert_eq!(dec2.as_slice(), pt.as_slice());

        // Cross-check stateless open_detached accepts session output
        let dec3 = open_detached::<S>(&key, &nonce, &a_canon, &sess_ct, &sess_tag)?;
        assert_eq!(dec3.as_slice(), pt.as_slice());

        // Tampered tag fails closed
        let mut bad_tag = ref_tag.clone();
        if let Some(last) = bad_tag.last_mut() {
            *last ^= 0x01;
        }
        assert_eq!(
            session.open_detached_canonical(&nonce, &wire_prefix, ext_aad, &ref_ct, &bad_tag),
            Err(CtaiError::AuthenticationFailed)
        );

        // Zero-alloc in-place seal/open must match bit-for-bit and wipe buffer on failure
        let mut in_place_buf = pt.clone();
        let mut tag_buf = [0u8; 80];
        let tag_len =
            session.seal_in_place_detached(&nonce, &a_canon, &mut in_place_buf, &mut tag_buf)?;
        assert_eq!(tag_len, S::WIRE_TAG_BYTES);
        assert_eq!(in_place_buf, ref_ct);
        let tag_slice = tag_buf.get(..tag_len).ok_or(CtaiError::InvalidKeyLength)?;
        assert_eq!(tag_slice, ref_tag.as_slice());

        session.open_in_place_detached(&nonce, &a_canon, &mut in_place_buf, tag_slice)?;
        assert_eq!(in_place_buf, pt);

        let mut fail_buf = ref_ct.clone();
        assert_eq!(
            session.open_in_place_detached(&nonce, &a_canon, &mut fail_buf, &bad_tag),
            Err(CtaiError::AuthenticationFailed)
        );
        assert!(fail_buf.iter().all(|&b| b == 0));
    }
    Ok(())
}

#[test]
fn aead_session_matches_stateless_seal_open_across_all_suites() -> Result<(), CtaiError> {
    check_aead_session_equivalence::<CtaiSovereignMaxHqc>()?;
    check_aead_session_equivalence::<CtaiSovereignMaxFrodo>()?;
    check_aead_session_equivalence::<CtaiSovereignBalanced>()?;
    check_aead_session_equivalence::<CtaiInteropXWing>()?;
    check_aead_session_equivalence::<Cnsa2Strict>()?;
    Ok(())
}
