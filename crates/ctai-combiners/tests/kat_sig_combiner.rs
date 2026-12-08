//! Official IETF `RFC 10073` (`id-MLDSA65-Ed25519-SHA512`) KATs and `CTAI-SIG-COMB-v1`
//! Dual-PQC composite signature roundtrip, cross-domain, single-component tamper & epoch tests.

use ctai_combiners::rfc10073::Rfc10073MlDsa65Ed25519;
use ctai_combiners::sig_combiner::{
    CompositeSigSuite, MAX_SIG_CONTEXT_BYTES, SigDomain, parse_verifying_key, sig_keygen_from_seed,
    sign_message, verify_message,
};
use ctai_primitives::drbg::{CtaiDrbg, EntropySource};
use ctai_primitives::sig::ed25519::{ED25519_SIG_BYTES, ED25519_VK_BYTES};
use ctai_primitives::sig::ml_dsa::{MLDSA65_SIG_BYTES, MLDSA65_VK_BYTES};
use ctai_primitives::{
    Cnsa2Strict, CtaiError, CtaiInteropXWing, CtaiSovereignBalanced, CtaiSovereignMaxFrodo,
    CtaiSovereignMaxHqc, SigningSeed,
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

#[test]
fn official_ietf_rfc10073_mldsa65_ed25519_kat_empty_and_with_context() {
    let pk = include_bytes!("fixtures/rfc10073_mldsa65_ed25519.bin_pk");
    let sig_no_ctx = include_bytes!("fixtures/rfc10073_mldsa65_ed25519.bin_sig");
    let sig_with_ctx = include_bytes!("fixtures/rfc10073_mldsa65_ed25519.bin_sig_ctx");

    let msg = b"The quick brown fox jumps over the lazy dog.";
    let ctx = b"The lethargic, colorless dog sat beneath the energetic, stationary fox.";

    assert_eq!(
        Rfc10073MlDsa65Ed25519::verify(pk, msg, b"", sig_no_ctx),
        Ok(())
    );
    assert_eq!(
        Rfc10073MlDsa65Ed25519::verify(pk, msg, ctx, sig_with_ctx),
        Ok(())
    );

    // Cross-context rejection
    assert_eq!(
        Rfc10073MlDsa65Ed25519::verify(pk, msg, ctx, sig_no_ctx),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(
        Rfc10073MlDsa65Ed25519::verify(pk, msg, b"", sig_with_ctx),
        Err(CtaiError::AuthenticationFailed)
    );

    // Tamper ML-DSA-65 component only -> reject
    let mut bad_mldsa = sig_no_ctx.to_vec();
    if let Some(b) = bad_mldsa.first_mut() {
        *b ^= 0x01;
    }
    assert_eq!(
        Rfc10073MlDsa65Ed25519::verify(pk, msg, b"", &bad_mldsa),
        Err(CtaiError::AuthenticationFailed)
    );

    // Tamper Ed25519 component only -> reject
    let mut bad_ed = sig_no_ctx.to_vec();
    if let Some(b) = bad_ed.last_mut() {
        *b ^= 0x01;
    }
    assert_eq!(
        Rfc10073MlDsa65Ed25519::verify(pk, msg, b"", &bad_ed),
        Err(CtaiError::AuthenticationFailed)
    );
}

fn check_sig_suite<S: CompositeSigSuite>() {
    let mut rng = CtaiDrbg::from_deterministic_seeds([0x31u8; 64], [0x42u8; 32], TestEntropy(9));
    let seed = SigningSeed::<S>::from_seed([0x6Du8; 64], 5);
    let vk = match sig_keygen_from_seed(&seed) {
        Ok(k) => k,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    assert_eq!(vk.key_epoch(), 5);

    let parsed_vk = match parse_verifying_key::<S>(vk.as_wire_bytes()) {
        Ok(k) => k,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    assert_eq!(parsed_vk.sig_pk_digest(), vk.sig_pk_digest());

    // Trailing byte rejected
    let mut trailing = vk.as_wire_bytes().to_vec();
    trailing.push(0xFF);
    assert!(matches!(
        parse_verifying_key::<S>(&trailing),
        Err(CtaiError::MalformedHeader)
    ));

    let msg = b"CTQC authenticated payload";
    let ctx = b"app-ctx-v1";
    let sig = match sign_message(
        &seed,
        &parsed_vk,
        SigDomain::RawDetached,
        ctx,
        msg,
        &mut rng,
    ) {
        Ok(s) => s,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };

    assert_eq!(
        verify_message(&parsed_vk, SigDomain::RawDetached, ctx, msg, &sig),
        Ok(())
    );
    // Cross-domain rejection
    assert_eq!(
        verify_message(&parsed_vk, SigDomain::EnvelopeAttached, ctx, msg, &sig),
        Err(CtaiError::AuthenticationFailed)
    );
    // Wrong context rejection
    assert_eq!(
        verify_message(&parsed_vk, SigDomain::RawDetached, b"other-ctx", msg, &sig),
        Err(CtaiError::AuthenticationFailed)
    );
    // Tampered last byte (component 2 on composite suites, or ML-DSA on 0x0301) -> reject
    let mut bad_sig = sig.clone();
    if let Some(b) = bad_sig.last_mut() {
        *b ^= 0x80;
    }
    assert_eq!(
        verify_message(&parsed_vk, SigDomain::RawDetached, ctx, msg, &bad_sig),
        Err(CtaiError::AuthenticationFailed)
    );
    // Epoch mismatch on signing seed fails closed
    let bad_epoch_seed = SigningSeed::<S>::from_seed([0x6Du8; 64], 6);
    assert_eq!(
        sign_message(
            &bad_epoch_seed,
            &parsed_vk,
            SigDomain::RawDetached,
            ctx,
            msg,
            &mut rng
        ),
        Err(CtaiError::KeyEpochExpired)
    );
}

#[test]
fn all_v01_suites_composite_signatures_roundtrip_and_domain_separation() {
    check_sig_suite::<CtaiSovereignMaxHqc>();
    check_sig_suite::<CtaiSovereignMaxFrodo>();
    check_sig_suite::<CtaiSovereignBalanced>();
    check_sig_suite::<CtaiInteropXWing>();
    check_sig_suite::<Cnsa2Strict>();
}

#[test]
fn interop_xwing_rfc10073_ctx_prefix_and_220_byte_limit() {
    assert_eq!(MAX_SIG_CONTEXT_BYTES, 220);

    let mut rng = CtaiDrbg::from_deterministic_seeds([0x51u8; 64], [0x62u8; 32], TestEntropy(3));
    let epoch = 5u32;
    let seed = SigningSeed::<CtaiInteropXWing>::from_seed([0x7Eu8; 64], epoch);
    let vk = match sig_keygen_from_seed(&seed) {
        Ok(k) => k,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };

    let msg = b"CTAI-R10073-v1 domain-separation test";
    let max_ctx = [0xABu8; 220];
    let sig_max = match sign_message(&seed, &vk, SigDomain::RawDetached, &max_ctx, msg, &mut rng) {
        Ok(s) => s,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };
    assert_eq!(
        verify_message(&vk, SigDomain::RawDetached, &max_ctx, msg, &sig_max),
        Ok(())
    );

    // Over MAX_SIG_CONTEXT_BYTES (221 B) MUST be rejected
    let too_long_ctx = [0xABu8; 221];
    assert_eq!(
        sign_message(
            &seed,
            &vk,
            SigDomain::RawDetached,
            &too_long_ctx,
            msg,
            &mut rng
        ),
        Err(CtaiError::InvalidKeyLength)
    );
    assert_eq!(
        verify_message(&vk, SigDomain::RawDetached, &too_long_ctx, msg, &sig_max),
        Err(CtaiError::AuthenticationFailed)
    );

    // Verify wire-extracted RFC 10073 component uses "CTAI-R10073-v1" || domain_tag || epoch || ctx
    let short_ctx = b"proto-sep";
    let sig_short = match sign_message(&seed, &vk, SigDomain::RawDetached, short_ctx, msg, &mut rng)
    {
        Ok(s) => s,
        Err(e) => {
            assert_eq!(Err::<(), CtaiError>(e), Ok(()));
            return;
        }
    };

    let vk_wire = vk.as_wire_bytes();
    let vk_m = vk_wire.get(12..12 + MLDSA65_VK_BYTES).unwrap_or(&[]);
    let vk_e_start = 12 + MLDSA65_VK_BYTES + 6;
    let vk_e = vk_wire
        .get(vk_e_start..vk_e_start + ED25519_VK_BYTES)
        .unwrap_or(&[]);
    let mut raw_pk = Vec::with_capacity(vk_m.len() + vk_e.len());
    raw_pk.extend_from_slice(vk_m);
    raw_pk.extend_from_slice(vk_e);

    let sig_m = sig_short.get(12..12 + MLDSA65_SIG_BYTES).unwrap_or(&[]);
    let sig_e_start = 12 + MLDSA65_SIG_BYTES + 6;
    let sig_e = sig_short
        .get(sig_e_start..sig_e_start + ED25519_SIG_BYTES)
        .unwrap_or(&[]);
    let mut raw_sig = Vec::with_capacity(sig_m.len() + sig_e.len());
    raw_sig.extend_from_slice(sig_m);
    raw_sig.extend_from_slice(sig_e);

    let mut unprefixed_ctx = Vec::new();
    unprefixed_ctx.push(0x05u8);
    unprefixed_ctx.extend_from_slice(&epoch.to_be_bytes());
    unprefixed_ctx.extend_from_slice(short_ctx);
    assert_eq!(
        Rfc10073MlDsa65Ed25519::verify(&raw_pk, msg, &unprefixed_ctx, &raw_sig),
        Err(CtaiError::AuthenticationFailed)
    );

    let mut prefixed_ctx = Vec::from(b"CTAI-R10073-v1".as_slice());
    prefixed_ctx.extend_from_slice(&unprefixed_ctx);
    assert_eq!(
        Rfc10073MlDsa65Ed25519::verify(&raw_pk, msg, &prefixed_ctx, &raw_sig),
        Ok(())
    );
}
