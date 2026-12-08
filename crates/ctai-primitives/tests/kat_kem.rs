//! Official RFC 7748, FIPS 203 ML-KEM, FIPS 207 HQC-256, and ISO/IEC 18033-2 Amd 2
//! FrodoKEM-1344-SHAKE KATs, roundtrips, and constant-time implicit rejection tests.

use ctai_primitives::CtaiError;
use ctai_primitives::hash::sha3_512;
use ctai_primitives::kem::dh_kem::{X448DhKem, X25519DhKem};
use ctai_primitives::kem::frodokem::FrodoKem1344Shake;
use ctai_primitives::kem::hqc256::Hqc256Kem;
use ctai_primitives::kem::ml_kem::{MlKem768Kem, MlKem1024Kem};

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
fn rfc7748_x25519_dh_kem_kat_and_low_order_implicit_rejection() {
    let alice_sk: [u8; 32] =
        from_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
            .try_into()
            .unwrap_or([0u8; 32]);
    let alice_pk_expected =
        from_hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    let bob_sk: [u8; 32] =
        from_hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
            .try_into()
            .unwrap_or([0u8; 32]);
    let bob_pk_expected =
        from_hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    let expected_ss = from_hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

    let alice_pk = X25519DhKem::public_key_from_seed(&alice_sk);
    assert_eq!(alice_pk.as_slice(), alice_pk_expected.as_slice());

    let (ct, ss_enc) = match X25519DhKem::encapsulate_deterministic(&alice_pk, &bob_sk) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    assert_eq!(ct.as_slice(), bob_pk_expected.as_slice());
    assert_eq!(ss_enc.as_slice(), expected_ss.as_slice());

    let reject_seed = [0x99u8; 32];
    let ss_dec = X25519DhKem::decapsulate(&alice_sk, &reject_seed, &ct);
    assert_eq!(ss_dec, ss_enc);

    // Low-order all-zero ciphertext MUST NOT return all-zero SS; must return deterministic KMAC implicit rejection
    let zero_ct = [0u8; 32];
    let ss_rej1 = X25519DhKem::decapsulate(&alice_sk, &reject_seed, &zero_ct);
    let ss_rej2 = X25519DhKem::decapsulate(&alice_sk, &reject_seed, &zero_ct);
    assert_ne!(ss_rej1, [0u8; 32]);
    assert_eq!(ss_rej1, ss_rej2);

    // Encapsulating to a low-order public key fails closed
    assert_eq!(
        X25519DhKem::encapsulate_deterministic(&[0u8; 32], &bob_sk),
        Err(CtaiError::InvalidKeyLength)
    );
}

#[test]
fn rfc7748_x448_dh_kem_kat_and_low_order_implicit_rejection() {
    let alice_sk: [u8; 56] = from_hex(
        "9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28d\
         d9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b",
    )
    .try_into()
    .unwrap_or([0u8; 56]);
    let alice_pk_expected = from_hex(
        "9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c\
         22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0",
    );
    let bob_sk: [u8; 56] = from_hex(
        "1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d\
         6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d",
    )
    .try_into()
    .unwrap_or([0u8; 56]);
    let bob_pk_expected = from_hex(
        "3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b430\
         27d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609",
    );
    let expected_ss = from_hex(
        "07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282b\
         b60c0b56fd2464c335543936521c24403085d59a449a5037514a879d",
    );

    let alice_pk = X448DhKem::public_key_from_seed(&alice_sk);
    assert_eq!(alice_pk.as_slice(), alice_pk_expected.as_slice());

    let (ct, ss_enc) = match X448DhKem::encapsulate_deterministic(&alice_pk, &bob_sk) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    assert_eq!(ct.as_slice(), bob_pk_expected.as_slice());
    assert_eq!(ss_enc.as_slice(), expected_ss.as_slice());

    let reject_seed = [0x77u8; 32];
    let ss_dec = X448DhKem::decapsulate(&alice_sk, &reject_seed, &ct);
    assert_eq!(ss_dec, ss_enc);

    // Low-order all-zero ciphertext MUST return non-zero deterministic implicit rejection
    let ss_rej = X448DhKem::decapsulate(&alice_sk, &reject_seed, &[0u8; 56]);
    assert_ne!(ss_rej, [0u8; 56]);
    assert_eq!(
        ss_rej,
        X448DhKem::decapsulate(&alice_sk, &reject_seed, &[0u8; 56])
    );

    assert_eq!(
        X448DhKem::encapsulate_deterministic(&[0u8; 56], &bob_sk),
        Err(CtaiError::InvalidKeyLength)
    );
}

#[test]
fn fips203_mlkem_768_and_1024_roundtrip_validation_and_implicit_rejection() {
    let seed = [0x33u8; 64];
    let enc_rand = [0x44u8; 32];

    let pk1024 = MlKem1024Kem::public_key_from_seed(&seed);
    assert_eq!(pk1024.len(), 1568);
    let (mut ct1024, ss1024) = match MlKem1024Kem::encapsulate_deterministic(&pk1024, &enc_rand) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    assert_eq!(ct1024.len(), 1568);
    let ss1024_dec = match MlKem1024Kem::decapsulate_from_seed(&seed, &ct1024) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    assert_eq!(ss1024_dec, ss1024);

    // Tampered ciphertext triggers FO implicit rejection (different secret, no error oracle)
    if let Some(b) = ct1024.first_mut() {
        *b ^= 0x01;
    }
    let ss1024_bad = match MlKem1024Kem::decapsulate_from_seed(&seed, &ct1024) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    assert_ne!(ss1024_bad, ss1024);

    // Out-of-range FIPS 203 modulus coefficients (>= 3329) in public key fail closed
    let invalid_pk = vec![0xFFu8; 1568];
    assert_eq!(
        MlKem1024Kem::encapsulate_deterministic(&invalid_pk, &enc_rand),
        Err(CtaiError::InvalidKeyLength)
    );

    // ML-KEM-768 for X-Wing (0x0201)
    let pk768 = MlKem768Kem::public_key_from_seed(&seed);
    assert_eq!(pk768.len(), 1184);
    let (ct768, ss768) = match MlKem768Kem::encapsulate_deterministic(&pk768, &enc_rand) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    assert_eq!(ct768.len(), 1088);
    assert_eq!(MlKem768Kem::decapsulate_from_seed(&seed, &ct768), Ok(ss768));
}

#[test]
fn fips207_hqc256_roundtrip_and_implicit_rejection() {
    let seed = [0x55u8; 32];
    let msg = [0x66u8; 32];
    let salt = [0x77u8; 16];

    let pk = Hqc256Kem::public_key_from_seed(&seed);
    assert_eq!(pk.len(), 7237);

    let (mut ct, ss_enc) = match Hqc256Kem::encapsulate_deterministic(&pk, &msg, &salt) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    assert_eq!(ct.len(), 14421);
    assert_eq!(Hqc256Kem::decapsulate_from_seed(&seed, &ct), Ok(ss_enc));

    // Flip salt byte (outside error-correcting code) -> FO implicit rejection
    if let Some(last) = ct.last_mut() {
        *last ^= 0x80;
    }
    let ss_bad = match Hqc256Kem::decapsulate_from_seed(&seed, &ct) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    assert_ne!(ss_bad, ss_enc);
}

#[test]
fn iso18033_frodokem1344_shake_roundtrip_and_implicit_rejection() {
    let seed = [0x2Au8; 112];
    let mu = [0x3Bu8; 32];
    let salt = [0x4Cu8; 64];

    let pk = FrodoKem1344Shake::public_key_from_seed(&seed);
    assert_eq!(pk.len(), 21520);

    let (mut ct, ss_enc) = match FrodoKem1344Shake::encapsulate_deterministic(&pk, &mu, &salt) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    assert_eq!(ct.len(), 21696);
    assert_eq!(
        FrodoKem1344Shake::decapsulate_from_seed(&seed, &ct),
        Ok(ss_enc)
    );

    // Flip salt byte -> FO implicit rejection (different secret, constant time)
    if let Some(last) = ct.last_mut() {
        *last ^= 0x01;
    }
    let ss_bad = match FrodoKem1344Shake::decapsulate_from_seed(&seed, &ct) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    assert_ne!(ss_bad, ss_enc);

    // Cached Matrix A (3.45 MiB) expanded key must match uncached decap bit-for-bit
    // on both valid ciphertexts and FO implicit-rejection ciphertexts.
    let exp_uncached = ctai_primitives::kem::frodokem::Frodo1344ExpandedKey::from_seed(&seed);
    let exp_cached = ctai_primitives::kem::frodokem::Frodo1344ExpandedKey::from_seed(&seed)
        .with_cached_matrix_a();
    assert!(!exp_uncached.has_cached_matrix_a());
    assert!(exp_cached.has_cached_matrix_a());
    assert_eq!(exp_cached.public_key_bytes(), pk.as_slice());

    // Restore valid ciphertext and compare
    if let Some(last) = ct.last_mut() {
        *last ^= 0x01;
    }
    assert_eq!(exp_uncached.decapsulate(&ct), Ok(ss_enc));
    assert_eq!(exp_uncached.decapsulate_serial(&ct), Ok(ss_enc));
    assert_eq!(exp_cached.decapsulate(&ct), Ok(ss_enc));
    assert_eq!(exp_cached.decapsulate_serial(&ct), Ok(ss_enc));

    // Flip salt byte again and verify identical implicit-rejection secret
    if let Some(last) = ct.last_mut() {
        *last ^= 0x01;
    }
    assert_eq!(exp_uncached.decapsulate_serial(&ct), Ok(ss_bad));
    assert_eq!(exp_cached.decapsulate(&ct), Ok(ss_bad));
    assert_eq!(exp_cached.decapsulate_serial(&ct), Ok(ss_bad));
}

fn nist_aes256_ctr_update(provided: Option<&[u8; 48]>, key: &mut [u8; 32], v: &mut [u8; 16]) {
    use aes::Aes256;
    use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};

    let cipher = Aes256::new(&Array::from(*key));
    let mut temp = [0u8; 48];
    for chunk in temp.chunks_mut(16) {
        let next_v = u128::from_be_bytes(*v).wrapping_add(1);
        *v = next_v.to_be_bytes();
        let mut blk = Array::from(*v);
        cipher.encrypt_block(&mut blk);
        chunk.copy_from_slice(&blk);
    }
    if let Some(p) = provided {
        for (t, &b) in temp.iter_mut().zip(p.iter()) {
            *t ^= b;
        }
    }
    let (new_key, new_v) = temp.split_at(32);
    key.copy_from_slice(new_key);
    v.copy_from_slice(new_v);
}

fn nist_randombytes(key: &mut [u8; 32], v: &mut [u8; 16], out: &mut [u8]) {
    use aes::Aes256;
    use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};

    let cipher = Aes256::new(&Array::from(*key));
    for chunk in out.chunks_mut(16) {
        let next_v = u128::from_be_bytes(*v).wrapping_add(1);
        *v = next_v.to_be_bytes();
        let mut blk = Array::from(*v);
        cipher.encrypt_block(&mut blk);
        for (dst, &src) in chunk.iter_mut().zip(blk.iter()) {
            *dst = src;
        }
    }
    nist_aes256_ctr_update(None, key, v);
}

#[test]
fn iso18033_frodokem1344_shake_official_kat() {
    // Official ISO/IEC 18033-2 Amd 2 salted FrodoKEM-1344-SHAKE COUNT=0 vector from:
    // https://raw.githubusercontent.com/microsoft/PQCrypto-LWEKE/master/FrodoKEM/KAT/PQCkemKAT_43088_shake.rsp
    let nist_seed: [u8; 48] = from_hex(
        "061550234D158C5EC95595FE04EF7A25767F2E24CC2BC479D09D86DC9ABCFDE7056A8C266F9EF97ED08541DBD2E1FFA1",
    )
    .try_into()
    .unwrap_or([0u8; 48]);

    let expected_pk_sha3_512 = from_hex(
        "b90cff6ab8fcd006e71f6e51aa73efc0175a47c92d2562acc7c3c9d8c59fc430\
         bfcbb6b607cba815a8c1a5e65f405b242f54f3cd11943057df898753abe6f7a2",
    );
    let expected_ct_sha3_512 = from_hex(
        "eed2b78e6136ee8e9810ac799f814aefa1b6869ea412baa0c749dbdf596b027b\
         bf7ee249fb3fcdc86121e59c5fc14bc906d42256959ecb66e7afbfbd4fe71f23",
    );
    let expected_ss = from_hex("8d20f971464df19e0561bdd385afd0e2ef0ce212efd45a632f5d2c64f3d66aac");
    let expected_sk_s =
        from_hex("7c9935a0b07694aa0c6d10e4db6b1add2fd81a25ccb148032dcd739936737f2d");
    let expected_ct_salt = from_hex(
        "cb3a04e0d54c75deb9705bfdfbdf935a7528802ee6e5b0c6a73b2b761d9bd084\
         8a6e4cf3fc4ca84f14e0331af35bfef41e42b13a6dae6df937f738c1857ba1ca",
    );

    let mut drbg_k = [0u8; 32];
    let mut drbg_v = [0u8; 16];
    nist_aes256_ctr_update(Some(&nist_seed), &mut drbg_k, &mut drbg_v);

    let mut kg_seed = [0u8; 112];
    nist_randombytes(&mut drbg_k, &mut drbg_v, &mut kg_seed);
    assert_eq!(kg_seed.get(..32), Some(expected_sk_s.as_slice()));

    let mut enc_rand = [0u8; 96];
    nist_randombytes(&mut drbg_k, &mut drbg_v, &mut enc_rand);
    let (mu_slice, salt_slice) = enc_rand.split_at(32);
    let mu: [u8; 32] = mu_slice.try_into().unwrap_or([0u8; 32]);
    let salt: [u8; 64] = salt_slice.try_into().unwrap_or([0u8; 64]);
    assert_eq!(salt.as_slice(), expected_ct_salt.as_slice());

    let pk = FrodoKem1344Shake::public_key_from_seed(&kg_seed);
    assert_eq!(pk.len(), 21520);
    assert_eq!(sha3_512(&pk).as_slice(), expected_pk_sha3_512.as_slice());

    let (ct, ss_enc) = match FrodoKem1344Shake::encapsulate_deterministic(&pk, &mu, &salt) {
        Ok(v) => v,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    assert_eq!(ct.len(), 21696);
    assert_eq!(sha3_512(&ct).as_slice(), expected_ct_sha3_512.as_slice());
    assert_eq!(ss_enc.as_slice(), expected_ss.as_slice());

    assert_eq!(
        FrodoKem1344Shake::decapsulate_from_seed(&kg_seed, &ct),
        Ok(ss_enc)
    );
}

#[test]
fn x25519_raw_dh_and_encap_match_rfc7748_and_allow_low_order_zero() {
    let alice_sk: [u8; 32] =
        from_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
            .try_into()
            .unwrap_or([0u8; 32]);
    let alice_pk: [u8; 32] =
        from_hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
            .try_into()
            .unwrap_or([0u8; 32]);
    let bob_sk: [u8; 32] =
        from_hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
            .try_into()
            .unwrap_or([0u8; 32]);
    let bob_pk: [u8; 32] =
        from_hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
            .try_into()
            .unwrap_or([0u8; 32]);
    let expected_ss: [u8; 32] =
        from_hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
            .try_into()
            .unwrap_or([0u8; 32]);

    assert_eq!(X25519DhKem::raw_dh(&alice_sk, &bob_pk), expected_ss);
    assert_eq!(
        X25519DhKem::raw_encapsulate_deterministic(&alice_pk, &bob_sk),
        (bob_pk, expected_ss)
    );

    // X-Wing draft-11 §§5.4-5.5 requires raw X25519 without all-zero error or KMAC override
    let zero_point = [0u8; 32];
    assert_eq!(X25519DhKem::raw_dh(&alice_sk, &zero_point), [0u8; 32]);
    assert_eq!(
        X25519DhKem::raw_encapsulate_deterministic(&zero_point, &bob_sk),
        (bob_pk, [0u8; 32])
    );

    let small_order_point: [u8; 32] =
        from_hex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")
            .try_into()
            .unwrap_or([0u8; 32]);
    assert_eq!(
        X25519DhKem::raw_dh(&alice_sk, &small_order_point),
        [0u8; 32]
    );
}
