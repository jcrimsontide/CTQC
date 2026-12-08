//! Official NIST FIPS 202, NIST SP 800-185, FIPS 180-4, RFC 5869, and STROBE-256
//! Known-Answer Tests (KATs) and domain-separation tests for `ctai-primitives`.

use ctai_primitives::CtaiError;
use ctai_primitives::hash::{
    Kmac256Hasher, Kmac256KeyedState, Shake256Hasher, hkdf_sha512, kmac256, sha3_512, sha384,
    sha512, shake256,
};
use ctai_primitives::transcript::CtaiTranscript;

fn from_hex(hex: &str) -> Vec<u8> {
    let clean: Vec<u8> = hex.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert_eq!(clean.len() % 2, 0);
    let mut out = Vec::with_capacity(clean.len() / 2);
    for &[a, b] in clean.as_chunks::<2>().0 {
        let hi = hex_nibble(a);
        let lo = hex_nibble(b);
        out.push((hi << 4) | lo);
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
fn fips202_sha3_512_kats() {
    let empty_expected = from_hex(
        "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6\
         15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26",
    );
    assert_eq!(sha3_512(b"").as_slice(), empty_expected.as_slice());

    let abc_expected = from_hex(
        "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e\
         10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
    );
    assert_eq!(sha3_512(b"abc").as_slice(), abc_expected.as_slice());
}

#[test]
fn fips202_shake256_one_shot_and_streaming_kats() {
    let empty_expected = from_hex(
        "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f\
         d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be",
    );
    let mut out = [0u8; 64];
    shake256(b"", &mut out);
    assert_eq!(out.as_slice(), empty_expected.as_slice());

    let abc_expected = from_hex(
        "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739\
         d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4",
    );
    let mut xof = Shake256Hasher::new();
    xof.update(b"a");
    xof.update(b"bc");
    let mut streamed = [0u8; 64];
    xof.finalize_xof(&mut streamed);
    let mut oneshot = [0u8; 64];
    shake256(b"abc", &mut oneshot);
    assert_eq!(oneshot.as_slice(), abc_expected.as_slice());
    assert_eq!(streamed, oneshot);
}

#[test]
fn sp800_185_kmac256_sample4_kat_and_streaming_equivalence() {
    let key = from_hex("404142434445464748494A4B4C4D4E4F505152535455565758595A5B5C5D5E5F");
    let msg = from_hex("00010203");
    let expected = from_hex(
        "20C570C31346F703C9AC36C61C03CB64C3970D0CFC787E9B79599D273A68D2F7\
         F69D4CC3DE9D104A351689F27CF6F5951F0103F33F4F24871024D9C27773A8DD",
    );

    let mut out = [0u8; 64];
    assert_eq!(
        kmac256(&key, &msg, b"My Tagged Application", &mut out),
        Ok(())
    );
    assert_eq!(out.as_slice(), expected.as_slice());

    // Multi-part streaming must match one-shot bit-for-bit across arbitrary chunk boundaries
    let mut h = match Kmac256Hasher::new(&key, b"My Tagged Application") {
        Ok(h) => h,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    h.update(&[0x00]);
    h.update(&[0x01, 0x02]);
    h.update(&[0x03]);
    let mut streamed = [0u8; 64];
    h.finalize(&mut streamed);
    assert_eq!(streamed, out);

    // Reject keys shorter than 32 bytes (256-bit security floor)
    let mut short_out = [0u8; 32];
    assert_eq!(
        kmac256(&[0u8; 31], b"msg", b"ctx", &mut short_out),
        Err(CtaiError::InvalidKeyLength)
    );
    assert!(matches!(
        Kmac256Hasher::new(&[0u8; 16], b"ctx"),
        Err(CtaiError::InvalidKeyLength)
    ));
}

#[test]
fn fips180_4_sha512_sha384_and_rfc5869_hkdf_sha512_kats() {
    let sha512_abc = from_hex(
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
         2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    );
    assert_eq!(sha512(b"abc").as_slice(), sha512_abc.as_slice());

    let sha384_abc = from_hex(
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
         8086072ba1e7cc2358baeca134c825a7",
    );
    assert_eq!(sha384(b"abc").as_slice(), sha384_abc.as_slice());

    let ikm = [0x0bu8; 22];
    let salt: [u8; 13] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    let info: [u8; 10] = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
    let okm_expected = from_hex(
        "832390086cda71fb47625bb5ceb168e4c8e26a1a16ed34d9fc7fe92c14815793\
         38da362cb8d9f925d7cb",
    );
    let mut okm = [0u8; 42];
    assert_eq!(hkdf_sha512(Some(&salt), &ikm, &info, &mut okm), Ok(()));
    assert_eq!(okm.as_slice(), okm_expected.as_slice());

    // RFC 5869 cap: L > 255 * HashLen (255 * 64 = 16320) must fail closed
    let mut too_big = vec![0u8; 16321];
    assert_eq!(
        hkdf_sha512(None, &ikm, &info, &mut too_big),
        Err(CtaiError::InvalidKeyLength)
    );
}

#[test]
fn ctai_transcript_strobe256_domain_separation_framing_and_ratchet() {
    let mut t1 = CtaiTranscript::new(b"CTAI-TEST-PROTO-v1");
    let mut t2 = CtaiTranscript::new(b"CTAI-TEST-PROTO-v1");
    let mut t_other_domain = CtaiTranscript::new(b"CTAI-TEST-PROTO-v2");

    t1.append_message(b"pk", &[0x42u8; 300]); // crosses R=134 byte duplex boundary
    t2.append_message(b"pk", &[0x42u8; 300]);
    t_other_domain.append_message(b"pk", &[0x42u8; 300]);

    let mut c1 = [0u8; 64];
    let mut c2 = [0u8; 64];
    let mut c_other = [0u8; 64];
    t1.challenge_bytes(b"chal", &mut c1);
    t2.challenge_bytes(b"chal", &mut c2);
    t_other_domain.challenge_bytes(b"chal", &mut c_other);
    assert_eq!(c1, c2);
    assert_ne!(c1, c_other);

    // Unambiguous length-prefixed message boundary framing
    let mut a = CtaiTranscript::new(b"FRAMING");
    a.append_message(b"m", b"ab");
    a.append_message(b"m", b"c");
    let mut b = CtaiTranscript::new(b"FRAMING");
    b.append_message(b"m", b"a");
    b.append_message(b"m", b"bc");
    let mut out_a = [0u8; 32];
    let mut out_b = [0u8; 32];
    a.challenge_bytes(b"c", &mut out_a);
    b.challenge_bytes(b"c", &mut out_b);
    assert_ne!(out_a, out_b);

    // Ratchet advances forward-secret state irreversibly
    let mut r1 = CtaiTranscript::new(b"RATCHET");
    let mut r2 = CtaiTranscript::new(b"RATCHET");
    r1.ratchet();
    let mut ch1 = [0u8; 32];
    let mut ch2 = [0u8; 32];
    r1.challenge_bytes(b"k", &mut ch1);
    r2.challenge_bytes(b"k", &mut ch2);
    assert_ne!(ch1, ch2);
}

#[test]
fn kmac256_keyed_state_matches_sp800_185_across_all_block_boundaries() -> Result<(), CtaiError> {
    let key_lens = [32usize, 64, 130, 131, 132, 133, 134, 135, 136, 200];
    let cust_lens = [0usize, 16, 124, 125, 126, 127, 128, 136, 200];
    let msg_lens = [0usize, 1, 7, 8, 134, 135, 136, 137, 272, 1024];
    let out_lens = [24usize, 32, 48, 64, 136, 200];

    for &kl in &key_lens {
        let key: Vec<u8> = (0..kl).map(|i| (i as u8).wrapping_mul(37)).collect();
        for &cl in &cust_lens {
            let cust: Vec<u8> = (0..cl).map(|i| (i as u8).wrapping_add(0x41)).collect();
            let state = Kmac256KeyedState::new(&key, &cust)?;
            for &ml in &msg_lens {
                let msg: Vec<u8> = (0..ml).map(|i| (i as u8).wrapping_mul(13)).collect();
                for &ol in &out_lens {
                    let mut expected = vec![0u8; ol];
                    kmac256(&key, &msg, &cust, &mut expected)?;

                    let mut actual = vec![0u8; ol];
                    // Split into 3 uneven parts to exercise partial + full + tail absorption
                    let p1 = ml / 3;
                    let p2 = (ml * 2) / 3;
                    let s1 = msg.get(..p1).unwrap_or(&[]);
                    let s2 = msg.get(p1..p2).unwrap_or(&[]);
                    let s3 = msg.get(p2..).unwrap_or(&[]);
                    state.mac_parts(&[s1, s2, s3], &mut actual);
                    assert_eq!(actual, expected, "mismatch for k={kl} c={cl} m={ml} o={ol}");
                }
            }
        }
    }

    assert!(matches!(
        Kmac256KeyedState::new(&[0u8; 31], b"ctx"),
        Err(CtaiError::InvalidKeyLength)
    ));
    Ok(())
}
