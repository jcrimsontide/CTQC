//! Official RFC 8032 Ed25519, FIPS 204 ML-DSA-65/87, FIPS 205 SLH-DSA-SHAKE-256s/f
//! KATs, native context-binding tests, and fault-injection guard tests.

use ctai_primitives::CtaiError;
use ctai_primitives::sig::ed25519::Ed25519Sig;
use ctai_primitives::sig::fault_guard::{FaultHardenedDualExec, verify_after_sign};
use ctai_primitives::sig::ml_dsa::{MlDsa65Sig, MlDsa87Sig};
use ctai_primitives::sig::slh_dsa::{SlhDsaShake256fSig, SlhDsaShake256sSig};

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
fn rfc8032_ed25519_test1_kat_and_tamper_rejection() {
    let sk: [u8; 32] = from_hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        .try_into()
        .unwrap_or([0u8; 32]);
    let pk_expected = from_hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    let sig_expected = from_hex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
         5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    );

    let pk = Ed25519Sig::verifying_key_from_seed(&sk);
    assert_eq!(pk.as_slice(), pk_expected.as_slice());

    let mut sig = match Ed25519Sig::sign(&sk, b"") {
        Ok(s) => s,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    assert_eq!(sig.as_slice(), sig_expected.as_slice());
    assert_eq!(Ed25519Sig::verify(&pk, b"", &sig), Ok(()));
    assert_eq!(
        Ed25519Sig::verify(&pk, b"tampered", &sig),
        Err(CtaiError::AuthenticationFailed)
    );

    if let Some(b) = sig.first_mut() {
        *b ^= 0x01;
    }
    assert_eq!(
        Ed25519Sig::verify(&pk, b"", &sig),
        Err(CtaiError::AuthenticationFailed)
    );
}

#[test]
fn fips204_mldsa65_and_mldsa87_native_ctx_binding_and_rejection() {
    let seed = [0x12u8; 32];
    let rand = [0x34u8; 32];
    let ctx = b"CTAI-SIG-v1\x01\x01";

    let vk87 = MlDsa87Sig::verifying_key_from_seed(&seed);
    assert_eq!(vk87.len(), 2592);
    let sig87 = match MlDsa87Sig::sign_deterministic(&seed, b"sovereign-msg", ctx, &rand) {
        Ok(s) => s,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    assert_eq!(sig87.len(), 4627);
    assert_eq!(
        MlDsa87Sig::verify(&vk87, b"sovereign-msg", ctx, &sig87),
        Ok(())
    );
    assert_eq!(
        MlDsa87Sig::verify(&vk87, b"sovereign-msg", b"wrong-ctx", &sig87),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(
        MlDsa87Sig::verify(&vk87, b"other-msg", ctx, &sig87),
        Err(CtaiError::AuthenticationFailed)
    );

    // Oversized FIPS 204 context (> 255 B) fails closed
    assert!(matches!(
        MlDsa87Sig::sign_deterministic(&seed, b"msg", &[0u8; 256], &rand),
        Err(CtaiError::InvalidKeyLength)
    ));

    // ML-DSA-65 for RFC 10073 interop (0x0201)
    let vk65 = MlDsa65Sig::verifying_key_from_seed(&seed);
    assert_eq!(vk65.len(), 1952);
    let sig65 = match MlDsa65Sig::sign_deterministic(&seed, b"interop-msg", b"", &rand) {
        Ok(s) => s,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    assert_eq!(sig65.len(), 3309);
    assert_eq!(
        MlDsa65Sig::verify(&vk65, b"interop-msg", b"", &sig65),
        Ok(())
    );
}

#[test]
fn fips205_slhdsa_shake256f_and_256s_native_ctx_binding() {
    let seed = [0x7Au8; 96];
    let opt_rand = [0x8Bu8; 32];
    let ctx = b"CTAI-SIG-v1\x01\x02";

    // SLH-DSA-SHAKE-256f (fast signing, 49,856 B sig)
    let vkf = SlhDsaShake256fSig::verifying_key_from_seed(&seed);
    assert_eq!(vkf.len(), 64);
    let sigf =
        match SlhDsaShake256fSig::sign_deterministic(&seed, b"msg-256f", ctx, Some(&opt_rand)) {
            Ok(s) => s,
            Err(e) => {
                assert_eq!(Err::<(), CtaiError>(e), Ok(()));
                return;
            }
        };
    assert_eq!(sigf.len(), 49856);
    assert_eq!(
        SlhDsaShake256fSig::verify(&vkf, b"msg-256f", ctx, &sigf),
        Ok(())
    );
    assert_eq!(
        SlhDsaShake256fSig::verify(&vkf, b"msg-256f", b"bad-ctx", &sigf),
        Err(CtaiError::AuthenticationFailed)
    );

    // SLH-DSA-SHAKE-256s (compact 29,792 B sig, default 0x0101)
    let vks = SlhDsaShake256sSig::verifying_key_from_seed(&seed);
    assert_eq!(vks.len(), 64);
    let sigs =
        match SlhDsaShake256sSig::sign_deterministic(&seed, b"msg-256s", ctx, Some(&opt_rand)) {
            Ok(s) => s,
            Err(e) => {
                assert_eq!(Err::<(), CtaiError>(e), Ok(()));
                return;
            }
        };
    assert_eq!(sigs.len(), 29792);
    assert_eq!(
        SlhDsaShake256sSig::verify(&vks, b"msg-256s", ctx, &sigs),
        Ok(())
    );
    assert_eq!(
        SlhDsaShake256sSig::verify(&vks, b"tampered", ctx, &sigs),
        Err(CtaiError::AuthenticationFailed)
    );
}

#[test]
fn slhdsa_fast_engine_matches_upstream_slh_dsa_byte_for_byte() -> Result<(), CtaiError> {
    use ctai_primitives::sig::slh_dsa::{SlhDsaShake256fPreparedKey, SlhDsaShake256sPreparedKey};
    use slh_dsa::signature::Keypair;
    use slh_dsa::{Shake256f, Shake256s, SigningKey};

    let seed = [0x5Au8; 96];
    let (sk_seed, rest) = seed.split_at(32);
    let (sk_prf, pk_seed) = rest.split_at(32);
    let opt_rand = [0xC3u8; 32];
    let msg = b"ctqc-fips205-byte-for-byte-oracle-check";
    let ctx = b"CTAI-SIG-v1\x01\x02";

    // 1. SLH-DSA-SHAKE-256f: compare VK and both deterministic & hedged signatures byte-for-byte
    let ref_sk_f = Box::new(SigningKey::<Shake256f>::slh_keygen_internal(
        sk_seed, sk_prf, pk_seed,
    ));
    let fast_sk_f = SlhDsaShake256fPreparedKey::from_seed(&seed);
    assert_eq!(
        fast_sk_f.verifying_key_bytes().as_slice(),
        ref_sk_f.verifying_key().to_bytes().as_slice()
    );

    let ref_sig_f_hedged = Box::new(
        ref_sk_f
            .try_sign_with_context(msg, ctx, Some(opt_rand.as_slice()))
            .map_err(|_| CtaiError::FaultDetected)?,
    );
    let fast_sig_f_hedged = fast_sk_f.sign_deterministic(msg, ctx, Some(&opt_rand))?;
    assert_eq!(
        fast_sig_f_hedged.as_slice(),
        ref_sig_f_hedged.to_bytes().as_slice()
    );

    let ref_sig_f_det = Box::new(
        ref_sk_f
            .try_sign_with_context(msg, b"", None)
            .map_err(|_| CtaiError::FaultDetected)?,
    );
    let fast_sig_f_det = fast_sk_f.sign_deterministic(msg, b"", None)?;
    assert_eq!(
        fast_sig_f_det.as_slice(),
        ref_sig_f_det.to_bytes().as_slice()
    );

    // 2. SLH-DSA-SHAKE-256s: compare VK and hedged signature byte-for-byte
    let ref_sk_s = Box::new(SigningKey::<Shake256s>::slh_keygen_internal(
        sk_seed, sk_prf, pk_seed,
    ));
    let fast_sk_s = SlhDsaShake256sPreparedKey::from_seed(&seed);
    assert_eq!(
        fast_sk_s.verifying_key_bytes().as_slice(),
        ref_sk_s.verifying_key().to_bytes().as_slice()
    );

    let ref_sig_s = Box::new(
        ref_sk_s
            .try_sign_with_context(msg, ctx, Some(opt_rand.as_slice()))
            .map_err(|_| CtaiError::FaultDetected)?,
    );
    let fast_sig_s = fast_sk_s.sign_deterministic(msg, ctx, Some(&opt_rand))?;
    assert_eq!(fast_sig_s.as_slice(), ref_sig_s.to_bytes().as_slice());

    Ok(())
}

#[test]
fn fault_guards_catch_corrupted_signature_and_dual_exec_transient_glitch() {
    let sk = [0x42u8; 32];
    let pk = Ed25519Sig::verifying_key_from_seed(&sk);

    // Verify-after-sign rejects a glitched signature with FaultDetected
    let mut bad_sig = match Ed25519Sig::sign(&sk, b"critical") {
        Ok(s) => s.to_vec(),
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    if let Some(b) = bad_sig.first_mut() {
        *b ^= 0xFF;
    }
    assert_eq!(
        verify_after_sign(&bad_sig, |s| {
            let arr: [u8; 64] = s.try_into().map_err(|_| CtaiError::AuthenticationFailed)?;
            Ed25519Sig::verify(&pk, b"critical", &arr)
        }),
        Err(CtaiError::FaultDetected)
    );

    // Dual-exec succeeds when both executions agree and verify
    let clean = FaultHardenedDualExec::execute_and_verify(
        || Ed25519Sig::sign(&sk, b"dual-ok").map(|s| s.to_vec()),
        |s| {
            let arr: [u8; 64] = s.try_into().map_err(|_| CtaiError::AuthenticationFailed)?;
            Ed25519Sig::verify(&pk, b"dual-ok", &arr)
        },
    );
    assert!(clean.is_ok());

    // Dual-exec catches a transient 1-bit glitch on the second execution
    let mut run_idx = 0u8;
    let glitched = FaultHardenedDualExec::execute_and_verify(
        || {
            run_idx = run_idx.saturating_add(1);
            let mut sig = Ed25519Sig::sign(&sk, b"dual-glitch")?.to_vec();
            if run_idx == 2
                && let Some(last) = sig.last_mut()
            {
                *last ^= 0x01;
            }
            Ok(sig)
        },
        |s| {
            let arr: [u8; 64] = s.try_into().map_err(|_| CtaiError::AuthenticationFailed)?;
            Ed25519Sig::verify(&pk, b"dual-glitch", &arr)
        },
    );
    assert_eq!(glitched, Err(CtaiError::FaultDetected));
}
