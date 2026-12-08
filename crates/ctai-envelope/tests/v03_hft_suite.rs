//! Comprehensive integration & security tests for CTQC v0.3 High-Frequency Protocols & Turbo Suites:
//! - `0x05 = SessionChannel` (1-RTT KEM, bidirectional traffic, RFC 6479 out-of-order & replay rejection,
//!   1-bit QUIC Key Phase rotation + delayed cross-phase frames, async Triple-Hedge PQ PCS rekey)
//! - `0x07 = MerkleBatchSigned` (blinded RFC 9162 Merkle batches of sizes 1, 2, 3, 7, 17, 64, 1000,
//!   canonical proof serialization, tamper/swap/blind/cross-domain rejection)
//! - Turbo suites `0x0112`, `0x0113`, `0x0114` across `0x01..=0x07` and policy boundaries.

use ctai_combiners::{
    ExpandedDecapsulationKey, PreparedSigningKey, keygen_from_seed, sig_keygen_from_seed,
};
use ctai_envelope::{
    EnvelopeSuite, MerkleInclusionProof, RecipientMode, SessionChannel, StreamOpener, StreamSealer,
    open_envelope_expanded, open_multi_recipient_expanded, seal_envelope_prepared,
    seal_multi_recipient_prepared, sign_merkle_batch_prepared, verify_merkle_batch_header,
    verify_merkle_item_proof,
};
use ctai_primitives::drbg::{CtaiFastDrbg, EntropySource};
use ctai_primitives::{
    CtaiError, CtaiInteropXWing, CtaiSovereignMaxFrodo, CtaiSovereignStreamAegis,
    CtaiSovereignTurboMrae, CtaiSovereignTurboSwMrae, DecapsulationSeed, MinimumPolicy,
    SigningSeed,
};

struct DetEntropy(u8);
impl EntropySource for DetEntropy {
    fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), CtaiError> {
        for (i, b) in dest.iter_mut().enumerate() {
            *b = self.0.wrapping_add(i as u8).wrapping_mul(37);
        }
        self.0 = self.0.wrapping_add(1);
        Ok(())
    }
}

fn test_session_channel_suite<S: EnvelopeSuite>(policy: MinimumPolicy) -> Result<(), CtaiError> {
    let mut rng = CtaiFastDrbg::new_from_entropy(DetEntropy(0x11))?;
    let resp_sk = DecapsulationSeed::<S>::from_seed([0x22u8; 64], 3);
    let resp_dk = ExpandedDecapsulationKey::from_seed(&resp_sk)?;
    let resp_ek = keygen_from_seed(&resp_sk)?;

    let init_sk = DecapsulationSeed::<S>::from_seed([0x33u8; 64], 3);
    let init_dk = ExpandedDecapsulationKey::from_seed(&init_sk)?;
    let init_ek = keygen_from_seed(&init_sk)?;

    let aad = b"ctqc:v03:session-channel-test";
    let (client, hs) = SessionChannel::<S>::initiate(&mut rng, &resp_ek, aad, &policy)?;
    let mut client = client.with_key_phase_limit(4)?;
    let mut server = SessionChannel::<S>::accept_expanded(&resp_dk, &hs, aad, &policy)?
        .with_key_phase_limit(4)?;

    assert_eq!(client.session_id(), server.session_id());

    // Wrong AAD on handshake fails when first frame arrives (independent ratchet_secret!)
    let mut bad_aad_server =
        SessionChannel::<S>::accept_expanded(&resp_dk, &hs, b"wrong-aad", &policy)?;

    // 1. Bidirectional zero-alloc frame exchange + out-of-order RFC 6479 delivery
    let f0 = client.seal_frame(b"c2s-frame-0")?;
    let f1 = client.seal_frame(b"c2s-frame-1")?;
    let f2 = client.seal_frame(b"c2s-frame-2")?;
    let f3 = client.seal_frame(b"c2s-frame-3")?;
    // Frame 4 crosses key_phase_limit = 4 -> automatic QUIC Key Phase bit flip (gen 0 -> gen 1)!
    let f4 = client.seal_frame(b"c2s-frame-4-phase1")?;
    assert_eq!(client.tx_phase_generation(), 1);

    // Wrong-AAD peer rejects f0 cleanly
    assert_eq!(
        bad_aad_server.open_frame(&f0),
        Err(CtaiError::AuthenticationFailed)
    );

    // Deliver out of order: f0, f2, f4 (triggers phase 0->1!), then delayed f1 (phase 0 via rx_prev!), then f3!
    assert_eq!(server.open_frame(&f0)?.as_slice(), b"c2s-frame-0");
    assert_eq!(server.open_frame(&f2)?.as_slice(), b"c2s-frame-2");
    assert_eq!(server.rx_phase_generation(), 0);

    assert_eq!(server.open_frame(&f4)?.as_slice(), b"c2s-frame-4-phase1");
    assert_eq!(server.rx_phase_generation(), 1);

    // Delayed out-of-order frames from phase 0 MUST still succeed via rx_prev!
    assert_eq!(server.open_frame(&f1)?.as_slice(), b"c2s-frame-1");
    assert_eq!(server.open_frame(&f3)?.as_slice(), b"c2s-frame-3");

    // Replaying ANY seen sequence number MUST be rejected by RFC 6479 window
    assert_eq!(server.open_frame(&f0), Err(CtaiError::StreamStateViolation));
    assert_eq!(server.open_frame(&f1), Err(CtaiError::StreamStateViolation));
    assert_eq!(server.open_frame(&f4), Err(CtaiError::StreamStateViolation));

    // Zero-alloc `seal_frame_into` / `open_frame_into` across another phase flip + reverse direction (S -> C)
    let mut wire_buf = [0u8; 256];
    let mut pt_buf = [0u8; 128];
    for idx in 0..9u8 {
        let msg = [idx; 32];
        let wlen = server.seal_frame_into(&msg, &mut wire_buf)?;
        let frame_slice = wire_buf.get(..wlen).ok_or(CtaiError::MalformedHeader)?;
        let plen = client.open_frame_into(frame_slice, &mut pt_buf)?;
        assert_eq!(pt_buf.get(..plen), Some(msg.as_slice()));
    }
    assert!(server.tx_phase_generation() >= 2);
    assert!(client.rx_phase_generation() >= 2);

    // Tampered ciphertext wipes output buffer and fails closed without advancing replay window
    let mut tampered = client.seal_frame(b"tamper-me")?;
    if let Some(last) = tampered.last_mut() {
        *last ^= 0x01;
    }
    let mut wipe_out = [0xAAu8; 64];
    assert_eq!(
        server.open_frame_into(&tampered, &mut wipe_out),
        Err(CtaiError::AuthenticationFailed)
    );
    assert!(wipe_out.get(..9).is_some_and(|s| s.iter().all(|&b| b == 0)));

    // 2. Non-blocking async Triple-Hedge PQ PCS Rekey (client -> server AND server -> client!)
    let (pending, rekey_wire) = client.initiate_pq_rekey(&mut rng, &resp_ek)?;
    assert_eq!(pending.rekey_epoch(), 1);
    // Client can still seal traffic BEFORE activating rekey (0 us hot-path stall!)
    let pre_rekey_f = client.seal_frame(b"inflight-before-pcs-activation")?;
    assert_eq!(
        server.open_frame(&pre_rekey_f)?.as_slice(),
        b"inflight-before-pcs-activation"
    );

    // Server applies rekey & client activates pending rekey
    server.apply_pq_rekey_expanded(&resp_dk, &rekey_wire)?;
    client.activate_pq_rekey(pending)?;
    assert_eq!(client.pq_rekey_epoch(), 1);
    assert_eq!(server.pq_rekey_epoch(), 1);

    // Replaying the same rekey wire message is strictly rejected
    assert_eq!(
        server.apply_pq_rekey_expanded(&resp_dk, &rekey_wire),
        Err(CtaiError::StreamStateViolation)
    );

    // Post-PCS frames succeed in BOTH directions
    let post_c2s = client.seal_frame(b"post-pq-pcs-c2s")?;
    assert_eq!(server.open_frame(&post_c2s)?.as_slice(), b"post-pq-pcs-c2s");
    let post_s2c = server.seal_frame(b"post-pq-pcs-s2c")?;
    assert_eq!(client.open_frame(&post_s2c)?.as_slice(), b"post-pq-pcs-s2c");

    // Second rekey initiated in reverse direction (server -> client)
    let (pending2, rekey_wire2) = server.initiate_pq_rekey(&mut rng, &init_ek)?;
    client.apply_pq_rekey_expanded(&init_dk, &rekey_wire2)?;
    server.activate_pq_rekey(pending2)?;
    assert_eq!(client.pq_rekey_epoch(), 2);
    assert_eq!(server.pq_rekey_epoch(), 2);
    let post_2 = server.seal_frame(b"post-rekey-2")?;
    assert_eq!(client.open_frame(&post_2)?.as_slice(), b"post-rekey-2");

    // 3. Stale sequence (> 64 behind highest) rejected by RFC 6479 window
    let old_f = client.seal_frame(b"very-old-frame")?;
    for _ in 0..70 {
        let f = client.seal_frame(b"advance")?;
        let _ = server.open_frame(&f)?;
    }
    assert_eq!(
        server.open_frame(&old_f),
        Err(CtaiError::StreamStateViolation)
    );

    Ok(())
}

#[test]
fn session_channel_0x05_all_turbo_and_default_suites() -> Result<(), CtaiError> {
    let sov_max = MinimumPolicy::sovereign_max(1);
    let hft_pol = MinimumPolicy::sovereign_stream_hft(1);

    // 0x0114 MUST be rejected by default sovereign_max (since IS_MRAE == false)
    let mut rng = CtaiFastDrbg::new_from_entropy(DetEntropy(0x55))?;
    let aegis_sk = DecapsulationSeed::<CtaiSovereignStreamAegis>::from_seed([0x77u8; 64], 1);
    let aegis_ek = keygen_from_seed(&aegis_sk)?;
    assert_eq!(
        SessionChannel::<CtaiSovereignStreamAegis>::initiate(&mut rng, &aegis_ek, b"", &sov_max)
            .err(),
        Some(CtaiError::PolicyViolation)
    );

    // 0x0102, 0x0112, and 0x0113 all satisfy strict default sovereign_max!
    test_session_channel_suite::<CtaiSovereignMaxFrodo>(sov_max)?;
    test_session_channel_suite::<CtaiSovereignTurboMrae>(sov_max)?;
    test_session_channel_suite::<CtaiSovereignTurboSwMrae>(sov_max)?;
    // 0x0114 passes under explicit sovereign_stream_hft policy!
    test_session_channel_suite::<CtaiSovereignStreamAegis>(hft_pol)?;
    Ok(())
}

#[test]
fn merkle_batch_0x07_odd_even_large_proofs_and_tamper_rejection() -> Result<(), CtaiError> {
    let mut rng = CtaiFastDrbg::new_from_entropy(DetEntropy(0x99))?;
    let pol_xwing = MinimumPolicy::interop_xwing(1);
    let pol_sov = MinimumPolicy::sovereign_max(1);

    // Fast suite (0x0201) across tricky odd/even/power-of-2 batch sizes
    let x_sk = SigningSeed::<CtaiInteropXWing>::from_seed([0x41u8; 64], 2);
    let x_prep = PreparedSigningKey::from_seed(&x_sk)?;
    let x_vk = sig_keygen_from_seed(&x_sk)?;
    let aad = b"ctqc:merkle-batch-aad";

    for count in [1usize, 2, 3, 5, 7, 17, 64, 257] {
        let owned_msgs: Vec<Vec<u8>> = (0..count)
            .map(|i| format!("attestation-record-{i}-len-{}", i * 7).into_bytes())
            .collect();
        let refs: Vec<&[u8]> = owned_msgs.iter().map(|v| v.as_slice()).collect();

        let batch = sign_merkle_batch_prepared(&mut rng, &x_prep, &refs, aad, &pol_xwing)?;
        assert_eq!(batch.leaf_count() as usize, count);

        let verified_root =
            verify_merkle_batch_header(&x_vk, batch.header_wire(), aad, &pol_xwing)?;
        assert_eq!(verified_root.root(), batch.root());
        assert_eq!(verified_root.leaf_count() as usize, count);

        // Wrong AAD fails header verification
        assert_eq!(
            verify_merkle_batch_header(&x_vk, batch.header_wire(), b"wrong-aad", &pol_xwing),
            Err(CtaiError::AuthenticationFailed)
        );

        // Verify EVERY leaf proof + canonical wire serialization roundtrip
        for (i, msg) in refs.iter().enumerate() {
            let proof = batch.extract_proof(i)?;
            let wire = proof.to_bytes()?;
            let parsed = MerkleInclusionProof::from_bytes(&wire)?;
            assert_eq!(parsed, proof);
            verify_merkle_item_proof(&verified_root, msg, &parsed)?;

            // Tampered message fails
            let mut bad_msg = msg.to_vec();
            bad_msg.push(0xFF);
            assert_eq!(
                verify_merkle_item_proof(&verified_root, &bad_msg, &parsed),
                Err(CtaiError::AuthenticationFailed)
            );

            // Tampered blind fails
            let mut bad_blind = parsed.clone();
            bad_blind.blind[0] ^= 0x01;
            assert_eq!(
                verify_merkle_item_proof(&verified_root, msg, &bad_blind),
                Err(CtaiError::AuthenticationFailed)
            );

            // Extra trailing sibling fails
            let mut extra_sib = parsed.clone();
            extra_sib.siblings.push([0xAAu8; 64]);
            assert_eq!(
                verify_merkle_item_proof(&verified_root, msg, &extra_sib),
                Err(CtaiError::AuthenticationFailed)
            );
        }

        // Swapping proof between leaf 0 and leaf 1 fails
        if let Some(&msg1) = refs.get(1) {
            let p0 = batch.extract_proof(0)?;
            assert_eq!(
                verify_merkle_item_proof(&verified_root, msg1, &p0),
                Err(CtaiError::AuthenticationFailed)
            );
        }
    }

    // Dual-PQC Cat 5 Merkle batch (0x0102: ML-DSA-87 + SLH-DSA-256f) over 1,000 items
    let s_sk = SigningSeed::<CtaiSovereignMaxFrodo>::from_seed([0x88u8; 64], 5);
    let s_prep = PreparedSigningKey::from_seed(&s_sk)?;
    let s_vk = sig_keygen_from_seed(&s_sk)?;
    let msgs_1k: Vec<Vec<u8>> = (0..1000usize)
        .map(|i| format!("ctqc-audit-record-{i}").into_bytes())
        .collect();
    let refs_1k: Vec<&[u8]> = msgs_1k.iter().map(|v| v.as_slice()).collect();

    let batch_1k = sign_merkle_batch_prepared(&mut rng, &s_prep, &refs_1k, aad, &pol_sov)?;
    let verified_1k = verify_merkle_batch_header(&s_vk, batch_1k.header_wire(), aad, &pol_sov)?;
    for idx in [0usize, 1, 511, 512, 999] {
        let proof = batch_1k.extract_proof(idx)?;
        let msg = refs_1k
            .get(idx)
            .copied()
            .ok_or(CtaiError::MalformedHeader)?;
        verify_merkle_item_proof(&verified_1k, msg, &proof)?;
    }

    // Empty batch rejected
    assert_eq!(
        sign_merkle_batch_prepared(&mut rng, &x_prep, &[], aad, &pol_xwing).err(),
        Some(CtaiError::MalformedHeader)
    );
    Ok(())
}

#[test]
fn turbo_suites_0112_0113_0114_full_envelope_roundtrips() -> Result<(), CtaiError> {
    fn check_suite<S: EnvelopeSuite>(policy: MinimumPolicy) -> Result<(), CtaiError> {
        let mut rng = CtaiFastDrbg::new_from_entropy(DetEntropy(0xC3))?;
        let bob_sk = DecapsulationSeed::<S>::from_seed([0x12u8; 64], 2);
        let bob_dk = ExpandedDecapsulationKey::from_seed(&bob_sk)?;
        let bob_ek = keygen_from_seed(&bob_sk)?;
        let alice_sk = SigningSeed::<S>::from_seed([0x34u8; 64], 2);
        let alice_prep = PreparedSigningKey::from_seed(&alice_sk)?;
        let alice_vk = sig_keygen_from_seed(&alice_sk)?;

        let mut pol_ste = policy;
        pol_ste.require_sender_signature = true;

        // 0x01 SingleRecip StE
        let env = seal_envelope_prepared(
            &mut rng,
            &bob_ek,
            Some(&alice_prep),
            b"turbo-single-ste",
            b"aad",
            &pol_ste,
        )?;
        let pt = open_envelope_expanded(&bob_dk, Some(&alice_vk), &env, b"aad", &pol_ste)?;
        assert_eq!(pt.as_slice(), b"turbo-single-ste");

        // 0x02 MultiRecip Anonymous StE
        let menv = seal_multi_recipient_prepared(
            &mut rng,
            &[&bob_ek],
            RecipientMode::Anonymous,
            Some(&alice_prep),
            b"turbo-multi-anon",
            b"aad",
            &pol_ste,
        )?;
        let mpt = open_multi_recipient_expanded(&bob_dk, Some(&alice_vk), &menv, b"aad", &pol_ste)?;
        assert_eq!(mpt.as_slice(), b"turbo-multi-anon");

        // 0x04 StreamChunk
        let mut sealer = StreamSealer::<S>::new(&mut rng, &bob_ek, b"stream-aad", &policy)?;
        let mut opener = StreamOpener::<S>::new_expanded(&bob_dk, b"stream-aad".to_vec(), policy)?;
        let c0 = sealer.seal_chunk(&mut rng, b"chunk-0-", false)?;
        let c1 = sealer.seal_chunk(&mut rng, b"chunk-1!", true)?;
        assert_eq!(opener.open_chunk(&c0)?.as_slice(), b"chunk-0-");
        assert_eq!(opener.open_chunk(&c1)?.as_slice(), b"chunk-1!");
        opener.finish()?;
        Ok(())
    }

    check_suite::<CtaiSovereignTurboMrae>(MinimumPolicy::sovereign_max(1))?;
    check_suite::<CtaiSovereignTurboSwMrae>(MinimumPolicy::sovereign_max(1))?;
    check_suite::<CtaiSovereignStreamAegis>(MinimumPolicy::sovereign_stream_hft(1))?;
    Ok(())
}
