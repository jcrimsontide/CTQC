//! Official `draft-connolly-cfrg-xwing-kem-11` KATs and `CTAI-KEM-COMB-v1` two-stage
//! multi-family KEM combiner roundtrip, tamper-rejection, epoch-binding & subkey tests.

use ctai_combiners::kem_combiner::{
    ExpandedDecapsulationKey, HybridKemSuite, decapsulate, decapsulate_expanded,
    decapsulate_expanded_serial, derive_cnsa2_keys, derive_cnsa2_keys_raw,
    derive_envelope_root_key, derive_multirecip_kek, encapsulate, keygen_from_seed,
    parse_encapsulation_key,
};
use ctai_combiners::xwing::{XWING_LABEL, XWingKem};
use ctai_primitives::drbg::{CtaiDrbg, EntropySource};
use ctai_primitives::hash::{hkdf_sha512, sha3_256, sha512, shake256};
use ctai_primitives::kem::dh_kem::X25519DhKem;
use ctai_primitives::kem::ml_kem::{MLKEM768_CT_BYTES, MLKEM768_PK_BYTES, MlKem768Kem};
use ctai_primitives::{
    Cnsa2Strict, CtaiError, CtaiInteropXWing, CtaiSovereignBalanced, CtaiSovereignMaxFrodo,
    CtaiSovereignMaxHqc, CtaiSovereignStreamAegis, CtaiSovereignTurboMrae,
    CtaiSovereignTurboSwMrae, DecapsulationSeed, SuiteId,
};

struct TestEntropy(u8);
impl EntropySource for TestEntropy {
    fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), CtaiError> {
        for b in dest.iter_mut() {
            *b = self.0;
            self.0 = self.0.wrapping_add(1);
        }
        Ok(())
    }
}

fn from_hex(hex: &str) -> Vec<u8> {
    let clean: Vec<u8> = hex.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert_eq!(clean.len() % 2, 0);
    let mut out = Vec::with_capacity(clean.len() / 2);
    for &[a, b] in clean.as_chunks::<2>().0 {
        out.push((hex_nibble(a) << 4) | hex_nibble(b));
    }
    out
}

fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}

#[test]
fn xwing_draft11_appendix_c_vector1_kat() {
    let seed: [u8; 32] =
        from_hex("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26")
            .try_into()
            .unwrap_or([0u8; 32]);
    let eseed: [u8; 64] = from_hex(
        "3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e2\
         35b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2",
    )
    .try_into()
    .unwrap_or([0u8; 64]);
    let expected_ss = from_hex("d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384");
    let expected_pk_head = from_hex("e2236b35a8c24b39b10aa1323a96a919");
    let expected_pk_tail = from_hex("40ef6534");
    let expected_ct_head = from_hex("b83aa828d4d62b9a83ceffe1d3d3bb1e");
    let expected_ct_tail = from_hex("e6fb2e15");

    let pk = XWingKem::public_key_from_seed(&seed);
    assert_eq!(pk.len(), 1216);
    assert_eq!(pk.get(..16), Some(expected_pk_head.as_slice()));
    assert_eq!(pk.get(1212..), Some(expected_pk_tail.as_slice()));

    let (ct, ss_enc) = match XWingKem::encapsulate_deterministic(&pk, &eseed) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    assert_eq!(ct.len(), 1120);
    assert_eq!(ct.get(..16), Some(expected_ct_head.as_slice()));
    assert_eq!(ct.get(1116..), Some(expected_ct_tail.as_slice()));
    assert_eq!(ss_enc.as_slice(), expected_ss.as_slice());

    let ss_dec = match XWingKem::decapsulate(&seed, &ct) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    assert_eq!(ss_dec.as_slice(), expected_ss.as_slice());
}

#[test]
fn xwing_draft11_raw_x25519_low_order_matches_spec_without_seed_d_reuse() {
    let seed = [0x42u8; 32];
    let pk = XWingKem::public_key_from_seed(&seed);
    let (pk_m, pk_x_bytes) = pk.split_at(MLKEM768_PK_BYTES);
    let pk_x: [u8; 32] = pk_x_bytes.try_into().unwrap_or([0u8; 32]);

    // 1. draft-11 §5.4: encapsulation with low-order pk_X = 0x00^32 MUST succeed with ss_X = 0x00^32
    let mut low_order_pk = pk;
    if let Some(slot) = low_order_pk.get_mut(MLKEM768_PK_BYTES..) {
        slot.fill(0u8);
    }
    let eseed = [0x17u8; 64];
    let (eseed_m_slice, ek_x_slice) = eseed.split_at(32);
    let eseed_m: [u8; 32] = eseed_m_slice.try_into().unwrap_or([0u8; 32]);
    let ek_x: [u8; 32] = ek_x_slice.try_into().unwrap_or([0u8; 32]);

    let (ct_low_pk, ss_enc_low_pk) =
        match XWingKem::encapsulate_deterministic(&low_order_pk, &eseed) {
            Ok(v) => v,
            Err(e) => {
                assert_eq!(Err::<(), CtaiError>(e), Ok(()));
                return;
            }
        };
    let (expected_ct_m, expected_ss_m) =
        match MlKem768Kem::encapsulate_deterministic(pk_m, &eseed_m) {
            Ok(v) => v,
            Err(e) => {
                assert_eq!(Err::<(), CtaiError>(e), Ok(()));
                return;
            }
        };
    let expected_ct_x = X25519DhKem::public_key_from_seed(&ek_x);

    let mut enc_comb_in = Vec::with_capacity(32 + 32 + 32 + 32 + 6);
    enc_comb_in.extend_from_slice(&expected_ss_m);
    enc_comb_in.extend_from_slice(&[0u8; 32]);
    enc_comb_in.extend_from_slice(&expected_ct_x);
    enc_comb_in.extend_from_slice(&[0u8; 32]);
    enc_comb_in.extend_from_slice(&XWING_LABEL);
    let expected_ss_low_pk = sha3_256(&enc_comb_in);

    assert_eq!(
        ct_low_pk.get(..MLKEM768_CT_BYTES),
        Some(expected_ct_m.as_slice())
    );
    assert_eq!(
        ct_low_pk.get(MLKEM768_CT_BYTES..),
        Some(expected_ct_x.as_slice())
    );
    assert_eq!(ss_enc_low_pk, expected_ss_low_pk);

    // 2. draft-11 §5.5: decapsulation with low-order ct_X = 0x00^32 MUST compute
    //    SHA3-256(ss_M || 0x00^32 || ct_X || pk_X || XWingLabel) without seed-d reuse.
    let (mut valid_ct, _) = match XWingKem::encapsulate_deterministic(&pk, &eseed) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    if let Some(slot) = valid_ct.get_mut(MLKEM768_CT_BYTES..) {
        slot.fill(0u8);
    }

    let mut expanded = [0u8; 96];
    shake256(&seed, &mut expanded);
    let mlkem_seed: [u8; 64] = expanded
        .get(..64)
        .and_then(|s| s.try_into().ok())
        .unwrap_or([0u8; 64]);
    let ss_m = match MlKem768Kem::decapsulate_from_seed(&mlkem_seed, &expected_ct_m) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };

    let mut dec_comb_in = Vec::with_capacity(32 + 32 + 32 + 32 + 6);
    dec_comb_in.extend_from_slice(&ss_m);
    dec_comb_in.extend_from_slice(&[0u8; 32]);
    dec_comb_in.extend_from_slice(&[0u8; 32]);
    dec_comb_in.extend_from_slice(&pk_x);
    dec_comb_in.extend_from_slice(&XWING_LABEL);
    let expected_ss_low_ct = sha3_256(&dec_comb_in);

    let ss_dec_low_ct = match XWingKem::decapsulate(&seed, &valid_ct) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    assert_eq!(ss_dec_low_ct, expected_ss_low_ct);

    // Also verify non-zero Curve25519 small-order point in ct_X
    let small_order_ct_x: [u8; 32] =
        from_hex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")
            .try_into()
            .unwrap_or([0u8; 32]);
    let mut ct_small_order = valid_ct;
    if let Some(slot) = ct_small_order.get_mut(MLKEM768_CT_BYTES..) {
        slot.copy_from_slice(&small_order_ct_x);
    }
    let mut small_comb_in = Vec::with_capacity(32 + 32 + 32 + 32 + 6);
    small_comb_in.extend_from_slice(&ss_m);
    small_comb_in.extend_from_slice(&[0u8; 32]);
    small_comb_in.extend_from_slice(&small_order_ct_x);
    small_comb_in.extend_from_slice(&pk_x);
    small_comb_in.extend_from_slice(&XWING_LABEL);
    let expected_ss_small = sha3_256(&small_comb_in);

    let ss_dec_small = match XWingKem::decapsulate(&seed, &ct_small_order) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    assert_eq!(ss_dec_small, expected_ss_small);

    // 3. Malformed ML-KEM-768 public key component MUST fail FIPS 203 §7.2 check without proceeding
    let mut bad_pk_m = pk;
    if let Some(slot) = bad_pk_m.get_mut(..MLKEM768_PK_BYTES) {
        slot.fill(0xFF);
    }
    assert_eq!(
        XWingKem::encapsulate_deterministic(&bad_pk_m, &eseed),
        Err(CtaiError::InvalidKeyLength)
    );
}

fn check_suite_roundtrip<S: HybridKemSuite>() {
    let mut rng = CtaiDrbg::from_deterministic_seeds([0xA1u8; 64], [0xB2u8; 32], TestEntropy(1));
    let seed = DecapsulationSeed::<S>::from_seed([0x5Cu8; 64], 7);
    let ek = match keygen_from_seed(&seed) {
        Ok(k) => k,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    assert_eq!(ek.key_epoch(), 7);

    // Wire roundtrip & zero trailing bytes enforcement
    let parsed_ek = match parse_encapsulation_key::<S>(ek.as_wire_bytes()) {
        Ok(k) => k,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    assert_eq!(parsed_ek.pk_bundle_digest(), ek.pk_bundle_digest());

    let mut trailing = ek.as_wire_bytes().to_vec();
    trailing.push(0x00);
    assert!(matches!(
        parse_encapsulation_key::<S>(&trailing),
        Err(CtaiError::MalformedHeader)
    ));

    // Encapsulate & decapsulate
    let (mut ct, ss_enc) = match encapsulate(&parsed_ek, &mut rng) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    let ss_dec = match decapsulate(&seed, &parsed_ek, &ct) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    assert_eq!(ss_enc.as_bytes(), ss_dec.as_bytes());

    let expanded_dk = match ExpandedDecapsulationKey::<S>::from_seed(&seed) {
        Ok(k) => k,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    let ss_exp = match decapsulate_expanded(&expanded_dk, &ct) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    let ss_exp_serial = match decapsulate_expanded_serial(&expanded_dk, &ct) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    assert_eq!(ss_exp.as_bytes(), ss_enc.as_bytes());
    assert_eq!(ss_exp_serial.as_bytes(), ss_enc.as_bytes());

    // Tampering ciphertext changes combined secret via implicit rejection (no error oracle)
    if let Some(last) = ct.last_mut() {
        *last ^= 0x01;
    }
    let ss_tampered = match decapsulate(&seed, &parsed_ek, &ct) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    assert_ne!(ss_tampered.as_bytes(), ss_enc.as_bytes());
    let ss_tampered_serial = match decapsulate_expanded_serial(&expanded_dk, &ct) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    assert_eq!(ss_tampered_serial.as_bytes(), ss_tampered.as_bytes());

    // Epoch mismatch between DecapsulationSeed and EncapsulationKey MUST fail closed
    let wrong_epoch_seed = DecapsulationSeed::<S>::from_seed([0x5Cu8; 64], 8);
    assert!(matches!(
        decapsulate(&wrong_epoch_seed, &parsed_ek, &ct),
        Err(CtaiError::KeyEpochExpired)
    ));
}

#[test]
fn all_v01_suites_kem_combiner_roundtrip_and_security_properties() {
    check_suite_roundtrip::<CtaiSovereignMaxHqc>();
    check_suite_roundtrip::<CtaiSovereignMaxFrodo>();
    check_suite_roundtrip::<CtaiSovereignBalanced>();
    check_suite_roundtrip::<CtaiInteropXWing>();
    check_suite_roundtrip::<Cnsa2Strict>();
    check_suite_roundtrip::<CtaiSovereignTurboMrae>();
    check_suite_roundtrip::<CtaiSovereignTurboSwMrae>();
    check_suite_roundtrip::<CtaiSovereignStreamAegis>();
}

#[test]
fn subkey_derivation_domain_separation_and_cnsa_hkdf() {
    let seed = DecapsulationSeed::<CtaiSovereignMaxHqc>::from_seed([0x11u8; 64], 3);
    let ek = match keygen_from_seed(&seed) {
        Ok(k) => k,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    let mut rng = CtaiDrbg::from_deterministic_seeds([0x22u8; 64], [0x33u8; 32], TestEntropy(5));
    let (_ct, ss) = match encapsulate(&ek, &mut rng) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };

    let k_single = derive_envelope_root_key::<CtaiSovereignMaxHqc>(&ss, 0x01, &ek);
    let k_stream = derive_envelope_root_key::<CtaiSovereignMaxHqc>(&ss, 0x04, &ek);
    assert!(k_single.is_ok());
    assert!(k_stream.is_ok());
    assert_ne!(k_single, k_stream);

    let kek = derive_multirecip_kek::<CtaiSovereignMaxHqc>(&ss, &[0x44u8; 64], &ek, &[0x55u8; 12]);
    assert!(kek.is_ok());
    assert_ne!(kek, k_single);

    // CNSA-2.0-Strict ciphertext-salted HKDF-SHA-512 subkey derivation
    let cnsa_seed = DecapsulationSeed::<Cnsa2Strict>::from_seed([0x77u8; 64], 1);
    let cnsa_ek = match keygen_from_seed(&cnsa_seed) {
        Ok(k) => k,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    let (ct2, cnsa_ss) = match encapsulate(&cnsa_ek, &mut rng) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    let pair1 = derive_cnsa2_keys(&cnsa_ss, 0x01, &cnsa_ek, &ct2);
    let pair2 = derive_cnsa2_keys(&cnsa_ss, 0x04, &cnsa_ek, &ct2);
    assert!(pair1.is_ok());
    assert!(pair2.is_ok());
    assert_ne!(pair1, pair2);

    let pair1_raw = derive_cnsa2_keys_raw(
        &cnsa_ss,
        0x01,
        cnsa_ek.key_epoch(),
        cnsa_ek.as_wire_bytes(),
        &ct2,
    );
    assert_eq!(pair1, pair1_raw);

    // Flipping 1 bit in kem_ct_bytes MUST change derived (k_enc, base_iv)
    let mut ct2_flipped = ct2.clone();
    if let Some(last) = ct2_flipped.last_mut() {
        *last ^= 0x01;
    }
    let pair1_flipped_ct = derive_cnsa2_keys(&cnsa_ss, 0x01, &cnsa_ek, &ct2_flipped);
    assert!(pair1_flipped_ct.is_ok());
    assert_ne!(pair1, pair1_flipped_ct);

    // Verify exact HKDF-SHA-512 salt = SHA-512(kem_ct_bytes)
    let salt = sha512(&ct2);
    let ek_hash = sha512(cnsa_ek.as_wire_bytes());
    let mut info = Vec::with_capacity(13 + 2 + 1 + 4 + 64);
    info.extend_from_slice(b"CTAI-CNSA2-v1");
    info.extend_from_slice(&SuiteId::Cnsa2Strict.to_be_bytes());
    info.push(0x01);
    info.extend_from_slice(&cnsa_ek.key_epoch().to_be_bytes());
    info.extend_from_slice(&ek_hash);
    let mut expected_okm = [0u8; 44];
    let hk_res = hkdf_sha512(Some(&salt), cnsa_ss.as_bytes(), &info, &mut expected_okm);
    assert_eq!(hk_res, Ok(()));
    if let Ok((k_enc, base_iv)) = pair1 {
        assert_eq!(expected_okm.get(..32), Some(k_enc.as_slice()));
        assert_eq!(expected_okm.get(32..), Some(base_iv.as_slice()));
    }
}
