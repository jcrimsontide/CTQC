//! Negative abuse and boundary regression tests across the entire CTQC stack.

use ctai_combiners::{
    ExpandedDecapsulationKey, PreparedSigningKey, encapsulate, keygen_from_seed,
    sig_keygen_from_seed,
};
use ctai_envelope::wire::{EnvelopeType, FLAG_SESSION_REKEY, write_header};
use ctai_envelope::{
    RecipientMode, SessionChannel, StreamOpener, StreamSealer, open_envelope, open_multi_recipient,
    seal_envelope, seal_multi_recipient, sign_envelope, sign_merkle_batch,
    sign_merkle_batch_prepared, verify_merkle_batch_header, verify_signed_envelope,
};
use ctai_primitives::drbg::{CtaiDrbg, EntropySource};
use ctai_primitives::{
    Cnsa2Strict, CtaiError, CtaiInteropXWing, CtaiSovereignBalanced, CtaiSovereignMaxFrodo,
    CtaiSovereignMaxHqc, CtaiSovereignStreamAegis, CtaiSovereignTurboMrae,
    CtaiSovereignTurboSwMrae, DecapsulationSeed, MinimumPolicy, SigningSeed, Suite,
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
    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let sov = MinimumPolicy::sovereign_max(1, &exp);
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
    let tiny = sov.with_max_envelope_bytes(64);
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
    let interop = MinimumPolicy::interop_xwing(1, &exp);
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
    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let sov = MinimumPolicy::sovereign_max(1, &exp);
    let non_lat = MinimumPolicy::sovereign_max_non_lattice(1, &exp);
    let bal_pol = MinimumPolicy::sovereign_max(1, &exp)
        .with_min_pq_sig_families(1)
        .with_require_mrae(false);
    let interop = MinimumPolicy::interop_xwing(1, &exp);
    let cnsa = MinimumPolicy::cnsa2_strict_opt_in(1, &exp);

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

#[test]
fn negative_abuse_v03_suite_policies_and_session_channel_defenses() -> Result<(), CtaiError> {
    let mut rng = CtaiDrbg::new_from_entropy(DetEntropy(41))?;
    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let sov = MinimumPolicy::sovereign_max(1, &exp);
    let hft = MinimumPolicy::sovereign_stream_hft(1, &exp);

    // 1. 0x0112 and 0x0113 are MRAE Cat-5 Dual-PQC suites accepted under sovereign_max
    let t112_sk = DecapsulationSeed::<CtaiSovereignTurboMrae>::from_seed([0x51u8; 64], 2);
    let t112_ek = keygen_from_seed(&t112_sk)?;
    let env_112 = seal_envelope(&mut rng, &t112_ek, None, b"turbo-mrae-ok", b"aad-112", &sov)?;
    assert_eq!(
        open_envelope(&t112_sk, None, &env_112, b"aad-112", &sov)?.as_slice(),
        b"turbo-mrae-ok".as_slice()
    );

    let t113_sk = DecapsulationSeed::<CtaiSovereignTurboSwMrae>::from_seed([0x52u8; 64], 2);
    let t113_ek = keygen_from_seed(&t113_sk)?;
    let env_113 = seal_envelope(
        &mut rng,
        &t113_ek,
        None,
        b"turbo-sw-mrae-ok",
        b"aad-113",
        &sov,
    )?;
    assert_eq!(
        open_envelope(&t113_sk, None, &env_113, b"aad-113", &sov)?.as_slice(),
        b"turbo-sw-mrae-ok".as_slice()
    );

    // 2. 0x0114 (non-MRAE AEGIS-256 + CTX-384) MUST be rejected under sovereign_max,
    //    sovereign_max_non_lattice, interop_xwing, AND cnsa2_strict_opt_in (seal, open, and 0x05 handshake),
    //    and accepted ONLY under explicit sovereign_stream_hft opt-in.
    let non_lat = MinimumPolicy::sovereign_max_non_lattice(1, &exp);
    let interop = MinimumPolicy::interop_xwing(1, &exp);
    let cnsa = MinimumPolicy::cnsa2_strict_opt_in(1, &exp);

    let aegis_sk = DecapsulationSeed::<CtaiSovereignStreamAegis>::from_seed([0x53u8; 64], 2);
    let aegis_dk = ExpandedDecapsulationKey::from_seed(&aegis_sk)?;
    let aegis_ek = aegis_dk.encapsulation_key();
    let env_114 = seal_envelope(&mut rng, aegis_ek, None, b"aegis-hft-ok", b"aad-114", &hft)?;
    assert_eq!(
        open_envelope(&aegis_sk, None, &env_114, b"aad-114", &hft)?.as_slice(),
        b"aegis-hft-ok".as_slice()
    );
    let (pending_aegis, aegis_hello) = SessionChannel::<CtaiSovereignStreamAegis>::initiate(
        &mut rng,
        aegis_ek,
        b"sess-aad",
        &hft,
    )?;

    for disallowed_pol in [&sov, &non_lat, &interop, &cnsa] {
        assert_eq!(
            seal_envelope(
                &mut rng,
                aegis_ek,
                None,
                b"aegis-deny",
                b"aad-114",
                disallowed_pol,
            ),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            open_envelope(&aegis_sk, None, &env_114, b"aad-114", disallowed_pol),
            Err(CtaiError::PolicyViolation)
        );
        assert!(matches!(
            SessionChannel::<CtaiSovereignStreamAegis>::initiate(
                &mut rng,
                aegis_ek,
                b"sess-aad",
                disallowed_pol,
            ),
            Err(CtaiError::PolicyViolation)
        ));
        assert!(matches!(
            SessionChannel::<CtaiSovereignStreamAegis>::accept_expanded(
                &mut rng,
                &aegis_dk,
                &aegis_hello,
                b"sess-aad",
                disallowed_pol,
            ),
            Err(CtaiError::PolicyViolation)
        ));
    }

    let (mut aegis_server, aegis_finish) =
        SessionChannel::<CtaiSovereignStreamAegis>::accept_expanded(
            &mut rng,
            &aegis_dk,
            &aegis_hello,
            b"sess-aad",
            &hft,
        )?;
    let mut aegis_client = pending_aegis.finish(&aegis_finish)?;

    // 3. 0x05 SessionChannel rejects forged unauthenticated FLAG_SESSION_REKEY without damaging live session state
    let f0 = aegis_client.seal_frame(b"pre-forged-rekey-c2s")?;
    assert_eq!(
        aegis_server.open_frame(&f0)?.as_slice(),
        b"pre-forged-rekey-c2s".as_slice()
    );
    let s0 = aegis_server.seal_frame(b"pre-forged-rekey-s2c")?;
    assert_eq!(
        aegis_client.open_frame(&s0)?.as_slice(),
        b"pre-forged-rekey-s2c".as_slice()
    );

    // 3a. Off-path forged FLAG_SESSION_REKEY built from scratch with a valid fresh KEM CT and bogus MAC
    let (forged_kem_ct, _forged_ss) = encapsulate(aegis_ek, &mut rng)?;
    let mut forged_rekey = Vec::new();
    write_header(
        &mut forged_rekey,
        EnvelopeType::SessionChannel,
        CtaiSovereignStreamAegis::ID,
        aegis_ek.key_epoch(),
        FLAG_SESSION_REKEY,
        &[],
    )?;
    forged_rekey.extend_from_slice(aegis_server.session_id());
    forged_rekey.extend_from_slice(&1u32.to_be_bytes());
    let forged_kem_len =
        u32::try_from(forged_kem_ct.len()).map_err(|_| CtaiError::MalformedHeader)?;
    forged_rekey.extend_from_slice(&forged_kem_len.to_be_bytes());
    forged_rekey.extend_from_slice(&forged_kem_ct);
    forged_rekey.extend_from_slice(&[0xDEu8; 32]);

    assert_eq!(
        aegis_server.apply_pq_rekey_expanded(&aegis_dk, &forged_rekey, &hft),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(aegis_server.pq_rekey_epoch(), 0);

    // 3b. Real FLAG_SESSION_REKEY with 1 bit flipped in MAC and 1 bit flipped in KEM ciphertext
    let (_unused_pending, real_rekey) = aegis_client.initiate_pq_rekey(&mut rng, aegis_ek, &hft)?;
    let mut bad_mac_rekey = real_rekey.clone();
    if let Some(b) = bad_mac_rekey.last_mut() {
        *b ^= 0x01;
    }
    assert_eq!(
        aegis_server.apply_pq_rekey_expanded(&aegis_dk, &bad_mac_rekey, &hft),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(aegis_server.pq_rekey_epoch(), 0);

    let mut bad_ct_rekey = real_rekey.clone();
    if let Some(b) = bad_ct_rekey.get_mut(40) {
        *b ^= 0x80;
    }
    assert_eq!(
        aegis_server.apply_pq_rekey_expanded(&aegis_dk, &bad_ct_rekey, &hft),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(aegis_server.pq_rekey_epoch(), 0);

    // Live session traffic MUST remain completely undamaged in both directions after rejected rekeys
    let f1 = aegis_client.seal_frame(b"post-forged-rekey-c2s")?;
    assert_eq!(
        aegis_server.open_frame(&f1)?.as_slice(),
        b"post-forged-rekey-c2s".as_slice()
    );
    let s1 = aegis_server.seal_frame(b"post-forged-rekey-s2c")?;
    assert_eq!(
        aegis_client.open_frame(&s1)?.as_slice(),
        b"post-forged-rekey-s2c".as_slice()
    );

    // Concurrent rekey while one is already in flight MUST be rejected until explicitly cancelled
    assert_eq!(
        aegis_client
            .initiate_pq_rekey(&mut rng, aegis_ek, &hft)
            .err(),
        Some(CtaiError::StreamStateViolation)
    );
    aegis_client.cancel_pending_pq_rekey();

    // And a legitimate authenticated PQ PCS rekey STILL succeeds cleanly afterward
    let (good_pending, good_rekey) = aegis_client.initiate_pq_rekey(&mut rng, aegis_ek, &hft)?;
    aegis_server.apply_pq_rekey_expanded(&aegis_dk, &good_rekey, &hft)?;
    aegis_client.activate_pq_rekey(good_pending)?;
    assert_eq!(aegis_server.pq_rekey_epoch(), 1);
    assert_eq!(aegis_client.pq_rekey_epoch(), 1);

    let f2 = aegis_client.seal_frame(b"post-legit-rekey-c2s")?;
    assert_eq!(
        aegis_server.open_frame(&f2)?.as_slice(),
        b"post-legit-rekey-c2s".as_slice()
    );

    // 4. 0x05 SessionChannel rejects replayed frames and does not poison replay window on tampered frames
    // Exact duplicate replay of already-opened frames
    assert_eq!(
        aegis_server.open_frame(&f0),
        Err(CtaiError::StreamStateViolation)
    );
    assert_eq!(
        aegis_server.open_frame(&f1),
        Err(CtaiError::StreamStateViolation)
    );
    assert_eq!(
        aegis_server.open_frame(&f2),
        Err(CtaiError::StreamStateViolation)
    );
    assert_eq!(
        aegis_client.open_frame(&s1),
        Err(CtaiError::StreamStateViolation)
    );

    // Tampered frame MUST fail with AuthenticationFailed without marking seq as seen
    let f3 = aegis_client.seal_frame(b"untampered-seq3")?;
    let mut f3_tampered = f3.clone();
    if let Some(b) = f3_tampered.last_mut() {
        *b ^= 0x01;
    }
    assert_eq!(
        aegis_server.open_frame(&f3_tampered),
        Err(CtaiError::AuthenticationFailed)
    );
    // Original untampered frame with the same seq MUST still succeed
    assert_eq!(
        aegis_server.open_frame(&f3)?.as_slice(),
        b"untampered-seq3".as_slice()
    );
    // Replaying f3 after genuine acceptance MUST fail with StreamStateViolation
    assert_eq!(
        aegis_server.open_frame(&f3),
        Err(CtaiError::StreamStateViolation)
    );

    // Stale frame older than the 64-frame RFC 6479 sliding replay window MUST be rejected
    let stale_unopened = aegis_client.seal_frame(b"dropped-in-transit")?;
    for i in 0u8..66u8 {
        let frame = aegis_client.seal_frame(&[i; 16])?;
        let opened = aegis_server.open_frame(&frame)?;
        assert_eq!(opened.as_slice(), &[i; 16]);
    }
    assert_eq!(
        aegis_server.open_frame(&stale_unopened),
        Err(CtaiError::StreamStateViolation)
    );

    Ok(())
}

#[test]
fn negative_abuse_production_v1_profile_boundaries_and_envelope_allowlist() -> Result<(), CtaiError>
{
    let mut rng = CtaiDrbg::new_from_entropy(DetEntropy(73))?;
    let v1_sov = MinimumPolicy::production_v1_sovereign(1);
    let v1_compact = MinimumPolicy::production_v1_compact(1);
    let v1_any = MinimumPolicy::production_v1_any(1);

    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let sov = MinimumPolicy::sovereign_max(1, &exp);
    let interop = MinimumPolicy::interop_xwing(1, &exp);
    let hft = MinimumPolicy::sovereign_stream_hft(1, &exp);
    let cnsa = MinimumPolicy::cnsa2_strict_opt_in(1, &exp);
    let bal_pol = sov.with_min_pq_sig_families(1).with_require_mrae(false);

    // 1. Core envelopes 0x01, 0x02, 0x03, 0x04 MUST succeed for 0x0102 under v1_sov & v1_any,
    //    and for 0x0201 under v1_compact & v1_any, while cross-profile pairings are rejected.
    let frodo_sk = DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed([0x61u8; 64], 2);
    let frodo_dk = ExpandedDecapsulationKey::from_seed(&frodo_sk)?;
    let frodo_ek = frodo_dk.encapsulation_key();
    let frodo_sig_sk = SigningSeed::<CtaiSovereignMaxFrodo>::from_seed([0x62u8; 64], 2);
    let frodo_sig_prep = PreparedSigningKey::from_seed(&frodo_sig_sk)?;
    let frodo_sig_vk = frodo_sig_prep.verifying_key();

    // 0x01 SingleRecip (0x0102)
    let frodo_01 = seal_envelope(&mut rng, frodo_ek, None, b"v1-frodo-01", b"aad", &v1_sov)?;
    assert_eq!(
        open_envelope(&frodo_sk, None, &frodo_01, b"aad", &v1_sov)?.as_slice(),
        b"v1-frodo-01".as_slice()
    );
    assert_eq!(
        open_envelope(&frodo_sk, None, &frodo_01, b"aad", &v1_any)?.as_slice(),
        b"v1-frodo-01".as_slice()
    );
    assert_eq!(
        seal_envelope(&mut rng, frodo_ek, None, b"v1-deny", b"aad", &v1_compact),
        Err(CtaiError::PolicyViolation)
    );
    assert_eq!(
        open_envelope(&frodo_sk, None, &frodo_01, b"aad", &v1_compact),
        Err(CtaiError::PolicyViolation)
    );

    // 0x02 MultiRecip (0x0102)
    let frodo_02 = seal_multi_recipient(
        &mut rng,
        &[frodo_ek],
        RecipientMode::Anonymous,
        None,
        b"v1-frodo-02",
        b"aad",
        &v1_sov,
    )?;
    assert_eq!(
        open_multi_recipient(&frodo_sk, None, &frodo_02, b"aad", &v1_any)?.as_slice(),
        b"v1-frodo-02".as_slice()
    );

    // 0x03 Signed (0x0102)
    let frodo_03 = sign_envelope(
        &mut rng,
        &frodo_sig_sk,
        b"v1-frodo-03",
        b"aad",
        false,
        &v1_sov,
    )?;
    let frodo_03_msg = verify_signed_envelope(frodo_sig_vk, &frodo_03, None, b"aad", &v1_any)?;
    assert_eq!(frodo_03_msg.as_slice(), b"v1-frodo-03".as_slice());

    // 0x04 Stream (0x0102)
    let mut frodo_sealer = StreamSealer::new(&mut rng, frodo_ek, b"aad", &v1_sov)?;
    let frodo_c0 = frodo_sealer.seal_chunk(&mut rng, b"v1-frodo-04", true)?;
    let mut frodo_opener = StreamOpener::new_expanded(&frodo_dk, b"aad".to_vec(), v1_any)?;
    assert_eq!(
        frodo_opener.open_chunk(&frodo_c0)?.as_slice(),
        b"v1-frodo-04".as_slice()
    );

    // 0x01..0x04 for 0x0201 (CTAI-Interop-XWing)
    let xw_sk = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x63u8; 64], 2);
    let xw_dk = ExpandedDecapsulationKey::from_seed(&xw_sk)?;
    let xw_ek = xw_dk.encapsulation_key();
    let xw_sig_sk = SigningSeed::<CtaiInteropXWing>::from_seed([0x64u8; 64], 2);
    let xw_sig_prep = PreparedSigningKey::from_seed(&xw_sig_sk)?;
    let xw_sig_vk = xw_sig_prep.verifying_key();

    let xw_01 = seal_envelope(&mut rng, xw_ek, None, b"v1-xw-01", b"aad", &v1_compact)?;
    assert_eq!(
        open_envelope(&xw_sk, None, &xw_01, b"aad", &v1_compact)?.as_slice(),
        b"v1-xw-01".as_slice()
    );
    assert_eq!(
        open_envelope(&xw_sk, None, &xw_01, b"aad", &v1_any)?.as_slice(),
        b"v1-xw-01".as_slice()
    );
    assert_eq!(
        seal_envelope(&mut rng, xw_ek, None, b"v1-deny", b"aad", &v1_sov),
        Err(CtaiError::PolicyViolation)
    );
    assert_eq!(
        open_envelope(&xw_sk, None, &xw_01, b"aad", &v1_sov),
        Err(CtaiError::PolicyViolation)
    );

    let xw_02 = seal_multi_recipient(
        &mut rng,
        &[xw_ek],
        RecipientMode::RoutingHint,
        None,
        b"v1-xw-02",
        b"aad",
        &v1_compact,
    )?;
    assert_eq!(
        open_multi_recipient(&xw_sk, None, &xw_02, b"aad", &v1_any)?.as_slice(),
        b"v1-xw-02".as_slice()
    );

    let xw_03 = sign_envelope(
        &mut rng,
        &xw_sig_sk,
        b"v1-xw-03",
        b"aad",
        false,
        &v1_compact,
    )?;
    let xw_03_msg = verify_signed_envelope(xw_sig_vk, &xw_03, None, b"aad", &v1_any)?;
    assert_eq!(xw_03_msg.as_slice(), b"v1-xw-03".as_slice());

    let mut xw_sealer = StreamSealer::new(&mut rng, xw_ek, b"aad", &v1_compact)?;
    let xw_c0 = xw_sealer.seal_chunk(&mut rng, b"v1-xw-04", true)?;
    let mut xw_opener = StreamOpener::new_expanded(&xw_dk, b"aad".to_vec(), v1_any)?;
    assert_eq!(
        xw_opener.open_chunk(&xw_c0)?.as_slice(),
        b"v1-xw-04".as_slice()
    );

    // 2. Non-v1 suites (0x0112, 0x0113, 0x0114, 0x0101, 0x0103, 0x0301) MUST ALL be rejected
    //    on BOTH seal and open under every production_v1_* policy, even when they pass sovereign_max.
    let v1_policies = [&v1_sov, &v1_compact, &v1_any];

    let t112_sk = DecapsulationSeed::<CtaiSovereignTurboMrae>::from_seed([0x65u8; 64], 2);
    let t112_ek = keygen_from_seed(&t112_sk)?;
    let t112_env = seal_envelope(&mut rng, &t112_ek, None, b"112", b"aad", &sov)?;

    let t113_sk = DecapsulationSeed::<CtaiSovereignTurboSwMrae>::from_seed([0x66u8; 64], 2);
    let t113_ek = keygen_from_seed(&t113_sk)?;
    let t113_env = seal_envelope(&mut rng, &t113_ek, None, b"113", b"aad", &sov)?;

    let s114_sk = DecapsulationSeed::<CtaiSovereignStreamAegis>::from_seed([0x67u8; 64], 2);
    let s114_ek = keygen_from_seed(&s114_sk)?;
    let s114_env = seal_envelope(&mut rng, &s114_ek, None, b"114", b"aad", &hft)?;

    let hqc_sk = DecapsulationSeed::<CtaiSovereignMaxHqc>::from_seed([0x68u8; 64], 2);
    let hqc_ek = keygen_from_seed(&hqc_sk)?;
    let hqc_env = seal_envelope(&mut rng, &hqc_ek, None, b"101", b"aad", &sov)?;

    let bal_sk = DecapsulationSeed::<CtaiSovereignBalanced>::from_seed([0x69u8; 64], 2);
    let bal_ek = keygen_from_seed(&bal_sk)?;
    let bal_env = seal_envelope(&mut rng, &bal_ek, None, b"103", b"aad", &bal_pol)?;

    let cnsa_sk = DecapsulationSeed::<Cnsa2Strict>::from_seed([0x6Au8; 64], 2);
    let cnsa_ek = keygen_from_seed(&cnsa_sk)?;
    let cnsa_env = seal_envelope(&mut rng, &cnsa_ek, None, b"301", b"aad", &cnsa)?;

    for pol in v1_policies {
        assert_eq!(
            seal_envelope(&mut rng, &t112_ek, None, b"x", b"aad", pol),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            open_envelope(&t112_sk, None, &t112_env, b"aad", pol),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            seal_envelope(&mut rng, &t113_ek, None, b"x", b"aad", pol),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            open_envelope(&t113_sk, None, &t113_env, b"aad", pol),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            seal_envelope(&mut rng, &s114_ek, None, b"x", b"aad", pol),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            open_envelope(&s114_sk, None, &s114_env, b"aad", pol),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            seal_envelope(&mut rng, &hqc_ek, None, b"x", b"aad", pol),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            open_envelope(&hqc_sk, None, &hqc_env, b"aad", pol),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            seal_envelope(&mut rng, &bal_ek, None, b"x", b"aad", pol),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            open_envelope(&bal_sk, None, &bal_env, b"aad", pol),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            seal_envelope(&mut rng, &cnsa_ek, None, b"x", b"aad", pol),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            open_envelope(&cnsa_sk, None, &cnsa_env, b"aad", pol),
            Err(CtaiError::PolicyViolation)
        );
    }

    // 3. 0x05 SessionChannel MUST be rejected under production_v1_sovereign / compact / any
    //    even for approved v1 suites (0x0102 & 0x0201), across handshake AND PQ rekey APIs.
    let (_pending_frodo, frodo_hello) =
        SessionChannel::<CtaiSovereignMaxFrodo>::initiate(&mut rng, frodo_ek, b"aad", &sov)?;
    let (pending_xw, xw_hello) =
        SessionChannel::<CtaiInteropXWing>::initiate(&mut rng, xw_ek, b"aad", &interop)?;
    let (mut xw_server, xw_finish) = SessionChannel::<CtaiInteropXWing>::accept_expanded(
        &mut rng, &xw_dk, &xw_hello, b"aad", &interop,
    )?;
    let mut xw_client = pending_xw.finish(&xw_finish)?;
    let (_pending_rekey, xw_rekey_wire) = xw_client.initiate_pq_rekey(&mut rng, xw_ek, &interop)?;
    xw_client.cancel_pending_pq_rekey();

    for pol in v1_policies {
        assert_eq!(
            SessionChannel::<CtaiSovereignMaxFrodo>::initiate(&mut rng, frodo_ek, b"aad", pol)
                .err(),
            Some(CtaiError::PolicyViolation)
        );
        assert_eq!(
            SessionChannel::<CtaiSovereignMaxFrodo>::accept_expanded(
                &mut rng,
                &frodo_dk,
                &frodo_hello,
                b"aad",
                pol,
            )
            .err(),
            Some(CtaiError::PolicyViolation)
        );
        assert_eq!(
            SessionChannel::<CtaiSovereignMaxFrodo>::accept(
                &mut rng,
                &frodo_sk,
                &frodo_hello,
                b"aad",
                pol,
            )
            .err(),
            Some(CtaiError::PolicyViolation)
        );
        assert_eq!(
            SessionChannel::<CtaiInteropXWing>::initiate(&mut rng, xw_ek, b"aad", pol).err(),
            Some(CtaiError::PolicyViolation)
        );
        assert_eq!(
            SessionChannel::<CtaiInteropXWing>::accept_expanded(
                &mut rng, &xw_dk, &xw_hello, b"aad", pol,
            )
            .err(),
            Some(CtaiError::PolicyViolation)
        );
        assert_eq!(
            xw_client.initiate_pq_rekey(&mut rng, xw_ek, pol).err(),
            Some(CtaiError::PolicyViolation)
        );
        assert_eq!(
            xw_server.apply_pq_rekey_expanded(&xw_dk, &xw_rekey_wire, pol),
            Err(CtaiError::PolicyViolation)
        );
    }

    // 4. 0x07 MerkleBatchSigned MUST be rejected under production_v1_sovereign / compact / any
    //    even for approved v1 suites (0x0102 & 0x0201), on sign AND verify entrypoints.
    let batch_msgs: [&[u8]; 2] = [b"item-0", b"item-1"];
    let frodo_batch =
        sign_merkle_batch_prepared(&mut rng, &frodo_sig_prep, &batch_msgs, b"aad", &sov)?;
    let xw_batch =
        sign_merkle_batch_prepared(&mut rng, &xw_sig_prep, &batch_msgs, b"aad", &interop)?;

    for pol in v1_policies {
        assert_eq!(
            sign_merkle_batch_prepared(&mut rng, &frodo_sig_prep, &batch_msgs, b"aad", pol).err(),
            Some(CtaiError::PolicyViolation)
        );
        assert_eq!(
            sign_merkle_batch(&mut rng, &frodo_sig_sk, &batch_msgs, b"aad", pol).err(),
            Some(CtaiError::PolicyViolation)
        );
        assert_eq!(
            verify_merkle_batch_header(frodo_sig_vk, frodo_batch.header_wire(), b"aad", pol),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            sign_merkle_batch_prepared(&mut rng, &xw_sig_prep, &batch_msgs, b"aad", pol).err(),
            Some(CtaiError::PolicyViolation)
        );
        assert_eq!(
            sign_merkle_batch(&mut rng, &xw_sig_sk, &batch_msgs, b"aad", pol).err(),
            Some(CtaiError::PolicyViolation)
        );
        assert_eq!(
            verify_merkle_batch_header(xw_sig_vk, xw_batch.header_wire(), b"aad", pol),
            Err(CtaiError::PolicyViolation)
        );
    }

    Ok(())
}
