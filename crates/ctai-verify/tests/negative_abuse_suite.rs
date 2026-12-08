//! Negative abuse and boundary regression tests across the entire CTQC stack.

use ctai_combiners::{keygen_from_seed, sig_keygen_from_seed};
use ctai_envelope::{
    RecipientMode, StreamOpener, StreamSealer, open_envelope, open_multi_recipient, seal_envelope,
    seal_multi_recipient, sign_envelope, verify_signed_envelope,
};
use ctai_primitives::drbg::{CtaiDrbg, EntropySource};
use ctai_primitives::{
    Cnsa2Strict, CtaiError, CtaiInteropXWing, CtaiSovereignBalanced, CtaiSovereignMaxFrodo,
    CtaiSovereignMaxHqc, DecapsulationSeed, MinimumPolicy, SigningSeed,
};

struct DetEntropy(u8);
impl EntropySource for DetEntropy {
    fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), CtaiError> {
        for (i, b) in dest.iter_mut().enumerate() {
            *b = self.0.wrapping_add(i as u8).wrapping_mul(31);
        }
        self.0 = self.0.wrapping_add(11);
        Ok(())
    }
}

#[test]
fn negative_abuse_wire_truncation_cross_stream_splice_and_dos_caps() -> Result<(), CtaiError> {
    let mut rng = CtaiDrbg::new_from_entropy(DetEntropy(3))?;
    let sov = MinimumPolicy::sovereign_max(1);
    let sk = DecapsulationSeed::<CtaiSovereignMaxHqc>::from_seed([0x12u8; 64], 2);
    let ek = keygen_from_seed(&sk)?;

    // Empty and 1-byte plaintext roundtrip cleanly
    for pt in [b"".as_slice(), b"x".as_slice()] {
        let env = seal_envelope(&mut rng, &ek, None, pt, b"edge", &sov)?;
        let opened = open_envelope(&sk, None, &env, b"edge", &sov)?;
        assert_eq!(opened.as_slice(), pt);

        // Every strict prefix truncation MUST fail closed without panicking
        for cut in [
            0usize,
            3,
            4,
            15,
            16,
            env.len() / 2,
            env.len().saturating_sub(1),
        ] {
            if let Some(trunc) = env.get(..cut) {
                assert!(
                    open_envelope(&sk, None, trunc, b"edge", &sov).is_err(),
                    "truncated envelope ({cut} B) unexpectedly succeeded"
                );
            }
        }
    }

    // Cross-stream splicing: chunk 1 from Stream B fed into Opener for Stream A MUST fail!
    let mut s_a = StreamSealer::new(&mut rng, &ek, b"aad", &sov)?;
    let mut s_b = StreamSealer::new(&mut rng, &ek, b"aad", &sov)?;
    let a0 = s_a.seal_chunk(&mut rng, b"stream-A-0", false)?;
    let _b0 = s_b.seal_chunk(&mut rng, b"stream-B-0", false)?;
    let b1 = s_b.seal_chunk(&mut rng, b"stream-B-1", true)?;

    let mut opener = StreamOpener::new(&sk, b"aad".to_vec(), sov)?;
    let _ = opener.open_chunk(&a0)?;
    assert_eq!(opener.open_chunk(&b1), Err(CtaiError::StreamStateViolation));

    // DoS cap: max_envelope_bytes enforced on both seal & open
    let env = seal_envelope(&mut rng, &ek, None, b"payload", b"", &sov)?;
    let tiny = MinimumPolicy {
        max_envelope_bytes: 64,
        ..sov
    };
    assert_eq!(
        seal_envelope(&mut rng, &ek, None, b"payload", b"", &tiny),
        Err(CtaiError::MalformedHeader)
    );
    assert_eq!(
        open_envelope(&sk, None, &env, b"", &tiny),
        Err(CtaiError::MalformedHeader)
    );

    // MultiRecip empty recipient slice rejected
    let empty_recips: [&ctai_primitives::EncapsulationKey<CtaiSovereignMaxHqc>; 0] = [];
    assert_eq!(
        seal_multi_recipient(
            &mut rng,
            &empty_recips,
            RecipientMode::RoutingHint,
            None,
            b"hi",
            b"",
            &sov
        ),
        Err(CtaiError::MalformedHeader)
    );

    // Cross-envelope-type confusion: opening a 0x03 Signed envelope via open_envelope (0x01) fails
    let interop = MinimumPolicy::interop_xwing(1);
    let sig_sk = SigningSeed::<CtaiInteropXWing>::from_seed([0x91u8; 64], 2);
    let sig_vk = sig_keygen_from_seed(&sig_sk)?;
    let xw_sk = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x92u8; 64], 2);
    let signed_env = sign_envelope(&mut rng, &sig_sk, b"doc", b"aad", false, &interop)?;
    assert_eq!(
        open_envelope(&xw_sk, Some(&sig_vk), &signed_env, b"aad", &interop),
        Err(CtaiError::MalformedHeader)
    );
    assert_eq!(
        open_multi_recipient(&xw_sk, Some(&sig_vk), &signed_env, b"aad", &interop),
        Err(CtaiError::MalformedHeader)
    );
    // And opening a 0x01 envelope via verify_signed_envelope fails
    let xw_ek = keygen_from_seed(&xw_sk)?;
    let enc_env = seal_envelope(&mut rng, &xw_ek, None, b"sec", b"aad", &interop)?;
    assert_eq!(
        verify_signed_envelope(&sig_vk, &enc_env, None, b"aad", &interop),
        Err(CtaiError::MalformedHeader)
    );

    // Balanced (non-MRAE) and CNSA-2.0-Strict both rejected by default SovereignMax policy
    let bal_sk = DecapsulationSeed::<CtaiSovereignBalanced>::from_seed([0x33u8; 64], 2);
    let bal_ek = keygen_from_seed(&bal_sk)?;
    assert_eq!(
        seal_envelope(&mut rng, &bal_ek, None, b"hi", b"", &sov),
        Err(CtaiError::PolicyViolation)
    );
    let cnsa_sk = DecapsulationSeed::<Cnsa2Strict>::from_seed([0x44u8; 64], 2);
    let cnsa_ek = keygen_from_seed(&cnsa_sk)?;
    assert_eq!(
        seal_envelope(&mut rng, &cnsa_ek, None, b"hi", b"", &sov),
        Err(CtaiError::PolicyViolation)
    );

    Ok(())
}

#[test]
fn negative_abuse_v011_policy_boundaries_and_ste_tamper() -> Result<(), CtaiError> {
    let mut rng = CtaiDrbg::new_from_entropy(DetEntropy(19))?;
    let sov = MinimumPolicy::sovereign_max(1);
    let non_lat = MinimumPolicy::sovereign_max_non_lattice(1);
    let bal_pol = MinimumPolicy {
        min_pq_sig_families: 1,
        require_mrae: false,
        ..MinimumPolicy::sovereign_max(1)
    };
    let interop = MinimumPolicy::interop_xwing(1);
    let cnsa = MinimumPolicy::cnsa2_strict_opt_in(1);

    // 1. MinimumPolicy::sovereign_max(1) rejects 0x0201, 0x0103, 0x0301 on BOTH seal and open
    let xw_sk = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x21u8; 64], 2);
    let xw_ek = keygen_from_seed(&xw_sk)?;
    assert_eq!(
        seal_envelope(&mut rng, &xw_ek, None, b"hi", b"", &sov),
        Err(CtaiError::PolicyViolation)
    );
    let xw_env = seal_envelope(&mut rng, &xw_ek, None, b"hi", b"", &interop)?;
    assert_eq!(
        open_envelope(&xw_sk, None, &xw_env, b"", &sov),
        Err(CtaiError::PolicyViolation)
    );

    let bal_sk = DecapsulationSeed::<CtaiSovereignBalanced>::from_seed([0x22u8; 64], 2);
    let bal_ek = keygen_from_seed(&bal_sk)?;
    assert_eq!(
        seal_envelope(&mut rng, &bal_ek, None, b"hi", b"", &sov),
        Err(CtaiError::PolicyViolation)
    );
    let bal_env = seal_envelope(&mut rng, &bal_ek, None, b"hi", b"", &bal_pol)?;
    assert_eq!(
        open_envelope(&bal_sk, None, &bal_env, b"", &sov),
        Err(CtaiError::PolicyViolation)
    );

    let cnsa_sk = DecapsulationSeed::<Cnsa2Strict>::from_seed([0x23u8; 64], 2);
    let cnsa_ek = keygen_from_seed(&cnsa_sk)?;
    assert_eq!(
        seal_envelope(&mut rng, &cnsa_ek, None, b"hi", b"", &sov),
        Err(CtaiError::PolicyViolation)
    );
    let cnsa_env = seal_envelope(&mut rng, &cnsa_ek, None, b"hi", b"", &cnsa)?;
    assert_eq!(
        open_envelope(&cnsa_sk, None, &cnsa_env, b"", &sov),
        Err(CtaiError::PolicyViolation)
    );

    // 2. MinimumPolicy::sovereign_max_non_lattice(1) accepts 0x0101 and rejects 0x0102
    let hqc_sk = DecapsulationSeed::<CtaiSovereignMaxHqc>::from_seed([0x24u8; 64], 2);
    let hqc_ek = keygen_from_seed(&hqc_sk)?;
    let hqc_env = seal_envelope(&mut rng, &hqc_ek, None, b"hqc-ok", b"aad", &non_lat)?;
    assert_eq!(
        open_envelope(&hqc_sk, None, &hqc_env, b"aad", &non_lat)?.as_slice(),
        b"hqc-ok".as_slice()
    );

    let frodo_sk1 = DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0x25u8; 64], 2);
    let frodo_sk2 = DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0x26u8; 64], 2);
    let frodo_ek1 = keygen_from_seed(&frodo_sk1)?;
    let frodo_ek2 = keygen_from_seed(&frodo_sk2)?;
    assert_eq!(
        seal_envelope(&mut rng, &frodo_ek1, None, b"frodo-deny", b"", &non_lat),
        Err(CtaiError::PolicyViolation)
    );
    let frodo_env = seal_envelope(&mut rng, &frodo_ek1, None, b"frodo-ok", b"aad", &sov)?;
    assert_eq!(
        open_envelope(&frodo_sk1, None, &frodo_env, b"aad", &sov)?.as_slice(),
        b"frodo-ok".as_slice()
    );
    assert_eq!(
        open_envelope(&frodo_sk1, None, &frodo_env, b"aad", &non_lat),
        Err(CtaiError::PolicyViolation)
    );
    assert_eq!(
        seal_multi_recipient(
            &mut rng,
            &[&frodo_ek1, &frodo_ek2],
            RecipientMode::Anonymous,
            None,
            b"frodo-multi",
            b"",
            &non_lat,
        ),
        Err(CtaiError::PolicyViolation)
    );

    // 3. Signed 0x01 and 0x02 StE envelopes reject tampered AAD, wrong sender keys, and unsigned-vs-signed confusion
    let sender_sk = SigningSeed::<CtaiSovereignMaxFrodo>::from_seed([0x31u8; 64], 2);
    let sender_vk = sig_keygen_from_seed(&sender_sk)?;
    let wrong_sk = SigningSeed::<CtaiSovereignMaxFrodo>::from_seed([0x32u8; 64], 2);
    let wrong_vk = sig_keygen_from_seed(&wrong_sk)?;

    let ste_01 = seal_envelope(
        &mut rng,
        &frodo_ek1,
        Some(&sender_sk),
        b"ste-01-secret",
        b"ste-01-aad",
        &sov,
    )?;
    assert_eq!(
        open_envelope(&frodo_sk1, Some(&sender_vk), &ste_01, b"ste-01-aad", &sov)?.as_slice(),
        b"ste-01-secret".as_slice()
    );
    assert_eq!(
        open_envelope(&frodo_sk1, Some(&sender_vk), &ste_01, b"tampered-aad", &sov),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(
        open_envelope(&frodo_sk1, Some(&wrong_vk), &ste_01, b"ste-01-aad", &sov),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(
        open_envelope(&frodo_sk1, None, &ste_01, b"ste-01-aad", &sov),
        Err(CtaiError::PolicyViolation)
    );
    assert_eq!(
        open_envelope(&frodo_sk1, Some(&sender_vk), &frodo_env, b"aad", &sov),
        Err(CtaiError::PolicyViolation)
    );

    for mode in [RecipientMode::Anonymous, RecipientMode::RoutingHint] {
        let ste_02 = seal_multi_recipient(
            &mut rng,
            &[&frodo_ek1, &frodo_ek2],
            mode,
            Some(&sender_sk),
            b"ste-02-secret",
            b"ste-02-aad",
            &sov,
        )?;
        assert_eq!(
            open_multi_recipient(&frodo_sk2, Some(&sender_vk), &ste_02, b"ste-02-aad", &sov)?
                .as_slice(),
            b"ste-02-secret".as_slice()
        );
        assert_eq!(
            open_multi_recipient(&frodo_sk2, Some(&sender_vk), &ste_02, b"tampered-aad", &sov),
            Err(CtaiError::AuthenticationFailed)
        );
        assert_eq!(
            open_multi_recipient(&frodo_sk2, Some(&wrong_vk), &ste_02, b"ste-02-aad", &sov),
            Err(CtaiError::AuthenticationFailed)
        );
        assert_eq!(
            open_multi_recipient(&frodo_sk2, None, &ste_02, b"ste-02-aad", &sov),
            Err(CtaiError::PolicyViolation)
        );

        let unsigned_02 = seal_multi_recipient(
            &mut rng,
            &[&frodo_ek1, &frodo_ek2],
            mode,
            None,
            b"unsigned-02",
            b"ste-02-aad",
            &sov,
        )?;
        assert_eq!(
            open_multi_recipient(
                &frodo_sk1,
                Some(&sender_vk),
                &unsigned_02,
                b"ste-02-aad",
                &sov,
            ),
            Err(CtaiError::PolicyViolation)
        );
    }

    Ok(())
}
