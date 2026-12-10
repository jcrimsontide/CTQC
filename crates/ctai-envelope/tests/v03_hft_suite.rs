//! Comprehensive integration & security tests for CTQC v0.3 High-Frequency Protocols & Turbo Suites:
//! - `0x05 = SessionChannel` (2-flight 1-RTT KEM handshake with key confirmation, replay-safe
//!   responder entropy, bidirectional traffic, RFC 6479 out-of-order & replay rejection, 1-bit
//!   QUIC Key Phase one-way chain ratchet + delayed cross-phase frames, authenticated async
//!   Triple-Hedge PQ PCS rekey, idle-direction multi-rekey resilience, pre-allocation DoS bounds)
//! - `0x07 = MerkleBatchSigned` (blinded RFC 9162 Merkle batches of sizes 1, 2, 3, 5, 7, 17, 64,
//!   257, 1000, canonical proof serialization & sibling-count enforcement, tamper/swap/blind rejection)
//! - Turbo suites `0x0112`, `0x0113`, `0x0114` across `0x01..=0x07`, serial open, and policy boundaries.

use ctai_combiners::{
    ExpandedDecapsulationKey, PreparedSigningKey, keygen_from_seed, sig_keygen_from_seed,
};
use ctai_envelope::{
    EnvelopeSuite, EnvelopeType, FLAG_SESSION_KEY_PHASE, FLAG_SESSION_REKEY,
    MAX_SESSION_KEY_PHASE_FRAMES, MAX_STREAM_CHUNK_BYTES, MerkleInclusionProof, RecipientMode,
    SESSION_DATA_HEADER_BYTES, SessionChannel, StreamOpener, StreamSealer, open_envelope_expanded,
    open_envelope_expanded_serial, open_multi_recipient_expanded, seal_envelope_prepared,
    seal_multi_recipient_prepared, sign_merkle_batch_prepared, verify_merkle_batch_header,
    verify_merkle_item_proof, wire,
};
use ctai_primitives::drbg::{CtaiFastDrbg, EntropySource};
use ctai_primitives::{
    CtaiError, CtaiInteropXWing, CtaiSovereignMaxFrodo, CtaiSovereignStreamAegis,
    CtaiSovereignTurboMrae, CtaiSovereignTurboSwMrae, DecapsulationSeed, ExperimentalSuiteAccess,
    MinimumPolicy, SigningSeed,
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
    let (pending_client, client_hello) =
        SessionChannel::<S>::initiate(&mut rng, &resp_ek, aad, &policy)?;
    let (server, server_finish) =
        SessionChannel::<S>::accept_expanded(&mut rng, &resp_dk, &client_hello, aad, &policy)?;
    let client = pending_client.finish(&server_finish)?;

    assert_eq!(client.session_id(), server.session_id());

    // Wrong AAD on responder produces an unconfirmable server_finish rejected by finish()
    let (pending_bad, bad_hello) = SessionChannel::<S>::initiate(&mut rng, &resp_ek, aad, &policy)?;
    let (_bad_server, bad_finish) = SessionChannel::<S>::accept_expanded(
        &mut rng,
        &resp_dk,
        &bad_hello,
        b"wrong-aad",
        &policy,
    )?;
    assert_eq!(
        pending_bad.finish(&bad_finish).err(),
        Some(CtaiError::AuthenticationFailed)
    );

    let mut client = client.with_key_phase_limit(64)?;
    let mut server = server.with_key_phase_limit(64)?;

    // 1. Bidirectional frame exchange + out-of-order RFC 6479 delivery across a 64-frame Key Phase flip
    let mut c2s_frames = Vec::with_capacity(66);
    for seq in 0..66u32 {
        let payload = format!("c2s-frame-{seq}");
        c2s_frames.push(client.seal_frame(payload.as_bytes())?);
    }
    assert_eq!(client.tx_phase_generation(), 1);

    // Deliver frames 0..60 in order, hold back 61 and 63, deliver 62, then deliver 64 (phase 0 -> 1!)
    for (seq, frame) in c2s_frames.iter().enumerate().take(61) {
        let expected = format!("c2s-frame-{seq}");
        assert_eq!(server.open_frame(frame)?.as_slice(), expected.as_bytes());
    }
    let f61 = c2s_frames.get(61).ok_or(CtaiError::MalformedHeader)?;
    let f62 = c2s_frames.get(62).ok_or(CtaiError::MalformedHeader)?;
    let f63 = c2s_frames.get(63).ok_or(CtaiError::MalformedHeader)?;
    let f64 = c2s_frames.get(64).ok_or(CtaiError::MalformedHeader)?;
    let f65 = c2s_frames.get(65).ok_or(CtaiError::MalformedHeader)?;

    assert_eq!(server.open_frame(f62)?.as_slice(), b"c2s-frame-62");
    assert_eq!(server.rx_phase_generation(), 0);

    // Frame 64 triggers symmetric phase transition 0 -> 1
    assert_eq!(server.open_frame(f64)?.as_slice(), b"c2s-frame-64");
    assert_eq!(server.rx_phase_generation(), 1);

    // Delayed out-of-order frames from phase 0 MUST still succeed via rx_prev
    assert_eq!(server.open_frame(f61)?.as_slice(), b"c2s-frame-61");
    assert_eq!(server.open_frame(f63)?.as_slice(), b"c2s-frame-63");
    assert_eq!(server.open_frame(f65)?.as_slice(), b"c2s-frame-65");

    // Replaying ANY seen sequence number MUST be rejected by RFC 6479 window
    assert_eq!(
        server.open_frame(c2s_frames.first().ok_or(CtaiError::MalformedHeader)?),
        Err(CtaiError::StreamStateViolation)
    );
    assert_eq!(server.open_frame(f61), Err(CtaiError::StreamStateViolation));
    assert_eq!(server.open_frame(f64), Err(CtaiError::StreamStateViolation));

    // Zero-alloc `seal_frame_into` / `open_frame_into` across 2 phase flips in reverse direction (S -> C)
    let mut wire_buf = [0u8; 256];
    let mut pt_buf = [0u8; 128];
    for idx in 0..130u16 {
        let msg = [(idx & 0xFF) as u8; 32];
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

    // 2. Non-blocking async authenticated Triple-Hedge PQ PCS Rekey (client -> server AND server -> client)
    let (pending, rekey_wire) = client.initiate_pq_rekey(&mut rng, &resp_ek, &policy)?;
    assert_eq!(pending.rekey_epoch(), 1);
    // Client can still seal traffic BEFORE activating rekey (0 us hot-path stall)
    let pre_rekey_f = client.seal_frame(b"inflight-before-pcs-activation")?;
    assert_eq!(
        server.open_frame(&pre_rekey_f)?.as_slice(),
        b"inflight-before-pcs-activation"
    );

    // Server applies rekey & client activates pending rekey
    server.apply_pq_rekey_expanded(&resp_dk, &rekey_wire, &policy)?;
    client.activate_pq_rekey(pending)?;
    assert_eq!(client.pq_rekey_epoch(), 1);
    assert_eq!(server.pq_rekey_epoch(), 1);

    // Replaying the same rekey wire message is strictly rejected
    assert_eq!(
        server.apply_pq_rekey_expanded(&resp_dk, &rekey_wire, &policy),
        Err(CtaiError::StreamStateViolation)
    );

    // Post-PCS frames succeed in BOTH directions
    let post_c2s = client.seal_frame(b"post-pq-pcs-c2s")?;
    assert_eq!(server.open_frame(&post_c2s)?.as_slice(), b"post-pq-pcs-c2s");
    let post_s2c = server.seal_frame(b"post-pq-pcs-s2c")?;
    assert_eq!(client.open_frame(&post_s2c)?.as_slice(), b"post-pq-pcs-s2c");

    // Responder MUST NOT initiate PCS rekeys, and initiator MUST NOT apply incoming PCS rekeys
    assert_eq!(
        server.initiate_pq_rekey(&mut rng, &init_ek, &policy).err(),
        Some(CtaiError::StreamStateViolation)
    );
    assert_eq!(
        client.apply_pq_rekey_expanded(&init_dk, &rekey_wire, &policy),
        Err(CtaiError::StreamStateViolation)
    );

    // Second rekey initiated by the session initiator (epoch 1 -> 2)
    let (pending2, rekey_wire2) = client.initiate_pq_rekey(&mut rng, &resp_ek, &policy)?;
    server.apply_pq_rekey_expanded(&resp_dk, &rekey_wire2, &policy)?;
    client.activate_pq_rekey(pending2)?;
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
    let exp = ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let sov_max = MinimumPolicy::sovereign_max(1, &exp);
    let hft_pol = MinimumPolicy::sovereign_stream_hft(1, &exp);

    // 0x0114 MUST be rejected by default sovereign_max (since IS_MRAE == false)
    let mut rng = CtaiFastDrbg::new_from_entropy(DetEntropy(0x55))?;
    let aegis_sk = DecapsulationSeed::<CtaiSovereignStreamAegis>::from_seed([0x77u8; 64], 1);
    let aegis_ek = keygen_from_seed(&aegis_sk)?;
    assert_eq!(
        SessionChannel::<CtaiSovereignStreamAegis>::initiate(&mut rng, &aegis_ek, b"", &sov_max)
            .err(),
        Some(CtaiError::PolicyViolation)
    );

    // 0x0102, 0x0112, and 0x0113 all satisfy strict default sovereign_max
    test_session_channel_suite::<CtaiSovereignMaxFrodo>(sov_max)?;
    test_session_channel_suite::<CtaiSovereignTurboMrae>(sov_max)?;
    test_session_channel_suite::<CtaiSovereignTurboSwMrae>(sov_max)?;
    // 0x0114 passes under explicit sovereign_stream_hft policy
    test_session_channel_suite::<CtaiSovereignStreamAegis>(hft_pol)?;
    Ok(())
}

#[test]
fn session_channel_replayed_client_hello_prevents_s2c_nonce_reuse_on_aegis() -> Result<(), CtaiError>
{
    let mut rng = CtaiFastDrbg::new_from_entropy(DetEntropy(0x44))?;
    let exp = ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let policy = MinimumPolicy::sovereign_stream_hft(1, &exp);
    let resp_sk = DecapsulationSeed::<CtaiSovereignStreamAegis>::from_seed([0x66u8; 64], 2);
    let resp_dk = ExpandedDecapsulationKey::from_seed(&resp_sk)?;
    let resp_ek = keygen_from_seed(&resp_sk)?;
    let aad = b"ctqc:replay-resistance";

    let (pending_client, client_hello) =
        SessionChannel::<CtaiSovereignStreamAegis>::initiate(&mut rng, &resp_ek, aad, &policy)?;

    // Responder accepts the SAME client_hello twice (e.g., network replay of Flight 1)
    let (mut server_a, finish_a) = SessionChannel::<CtaiSovereignStreamAegis>::accept_expanded(
        &mut rng,
        &resp_dk,
        &client_hello,
        aad,
        &policy,
    )?;
    let (mut server_b, finish_b) = SessionChannel::<CtaiSovereignStreamAegis>::accept_expanded(
        &mut rng,
        &resp_dk,
        &client_hello,
        aad,
        &policy,
    )?;

    assert_ne!(
        finish_a, finish_b,
        "replayed client_hello MUST yield distinct server_finish flights with fresh responder entropy"
    );

    // Both responders seal the exact same seq=0 DIR_S2C plaintext on AEGIS-256 (0x0114)
    let msg = b"identical-s2c-plaintext-seq-0";
    let ct_a = server_a.seal_frame(msg)?;
    let ct_b = server_b.seal_frame(msg)?;
    assert_ne!(
        ct_a, ct_b,
        "replayed client_hello MUST NOT reuse DIR_S2C keys/nonces on 0x0114"
    );

    // Legitimate client completing with finish_a rejects ct_b with AuthenticationFailed
    // (proving distinct session keys without poisoning replay window), then opens ct_a cleanly.
    let mut client = pending_client.finish(&finish_a)?;
    assert_eq!(
        client.open_frame(&ct_b),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(client.open_frame(&ct_a)?.as_slice(), msg);
    Ok(())
}

#[test]
fn session_channel_forged_rekey_rejected_without_corrupting_live_session() -> Result<(), CtaiError>
{
    let mut rng = CtaiFastDrbg::new_from_entropy(DetEntropy(0x71))?;
    let exp = ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let policy = MinimumPolicy::sovereign_max(1, &exp);
    let resp_sk = DecapsulationSeed::<CtaiSovereignTurboMrae>::from_seed([0x81u8; 64], 2);
    let resp_dk = ExpandedDecapsulationKey::from_seed(&resp_sk)?;
    let resp_ek = keygen_from_seed(&resp_sk)?;
    let aad = b"ctqc:authenticated-rekey";

    let (pending, hello) =
        SessionChannel::<CtaiSovereignTurboMrae>::initiate(&mut rng, &resp_ek, aad, &policy)?;
    let (mut server, finish) = SessionChannel::<CtaiSovereignTurboMrae>::accept_expanded(
        &mut rng, &resp_dk, &hello, aad, &policy,
    )?;
    let mut client = pending.finish(&finish)?;

    // Build an off-path forged FLAG_SESSION_REKEY targeting responder with valid KEM ciphertext
    // but an invalid rekey_mac (attacker does not hold `pcs_secret`)
    let (forged_kem_ct, _) = ctai_combiners::encapsulate(&resp_ek, &mut rng)?;
    let mut forged_rekey = Vec::new();
    wire::write_header(
        &mut forged_rekey,
        EnvelopeType::SessionChannel,
        <CtaiSovereignTurboMrae as ctai_primitives::Suite>::ID,
        resp_ek.key_epoch(),
        FLAG_SESSION_REKEY,
        &[],
    )?;
    forged_rekey.extend_from_slice(client.session_id());
    forged_rekey.extend_from_slice(&1u32.to_be_bytes());
    let klen = u32::try_from(forged_kem_ct.len()).map_err(|_| CtaiError::MalformedHeader)?;
    forged_rekey.extend_from_slice(&klen.to_be_bytes());
    forged_rekey.extend_from_slice(&forged_kem_ct);
    forged_rekey.extend_from_slice(&[0xDEu8; 32]);

    assert_eq!(
        server.apply_pq_rekey_expanded(&resp_dk, &forged_rekey, &policy),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(server.pq_rekey_epoch(), 0);

    // Also test tampering a single bit in a genuine rekey frame's MAC
    let (_pending_real, mut real_rekey) = client.initiate_pq_rekey(&mut rng, &resp_ek, &policy)?;
    if let Some(last) = real_rekey.last_mut() {
        *last ^= 0x01;
    }
    assert_eq!(
        server.apply_pq_rekey_expanded(&resp_dk, &real_rekey, &policy),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(server.pq_rekey_epoch(), 0);

    // Live session MUST remain completely intact and usable in BOTH directions
    let f_c2s = client.seal_frame(b"still-alive-c2s")?;
    assert_eq!(server.open_frame(&f_c2s)?.as_slice(), b"still-alive-c2s");
    let f_s2c = server.seal_frame(b"still-alive-s2c")?;
    assert_eq!(client.open_frame(&f_s2c)?.as_slice(), b"still-alive-s2c");
    Ok(())
}

#[test]
fn session_channel_two_consecutive_pcs_rekeys_on_idle_reverse_direction() -> Result<(), CtaiError> {
    let mut rng = CtaiFastDrbg::new_from_entropy(DetEntropy(0x92))?;
    let exp = ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let policy = MinimumPolicy::sovereign_stream_hft(1, &exp);
    let resp_sk = DecapsulationSeed::<CtaiSovereignStreamAegis>::from_seed([0x93u8; 64], 4);
    let resp_dk = ExpandedDecapsulationKey::from_seed(&resp_sk)?;
    let resp_ek = keygen_from_seed(&resp_sk)?;
    let aad = b"ctqc:idle-reverse-pcs";

    let (pending, hello) =
        SessionChannel::<CtaiSovereignStreamAegis>::initiate(&mut rng, &resp_ek, aad, &policy)?;
    let (mut server, finish) = SessionChannel::<CtaiSovereignStreamAegis>::accept_expanded(
        &mut rng, &resp_dk, &hello, aad, &policy,
    )?;
    let mut client = pending.finish(&finish)?;

    // Only C -> S sends traffic; S -> C remains completely idle across TWO consecutive PCS rekeys!
    let pre = client.seal_frame(b"epoch-0-c2s")?;
    assert_eq!(server.open_frame(&pre)?.as_slice(), b"epoch-0-c2s");

    // PCS Rekey #1 (epoch 0 -> 1), S -> C sends nothing
    let (p1, rw1) = client.initiate_pq_rekey(&mut rng, &resp_ek, &policy)?;
    server.apply_pq_rekey_expanded(&resp_dk, &rw1, &policy)?;
    client.activate_pq_rekey(p1)?;
    assert_eq!(client.pq_rekey_epoch(), 1);
    assert_eq!(server.pq_rekey_epoch(), 1);

    let mid = client.seal_frame(b"epoch-1-c2s")?;
    assert_eq!(server.open_frame(&mid)?.as_slice(), b"epoch-1-c2s");

    // PCS Rekey #2 (epoch 1 -> 2), S -> C STILL has sent nothing!
    let (p2, rw2) = client.initiate_pq_rekey(&mut rng, &resp_ek, &policy)?;
    server.apply_pq_rekey_expanded(&resp_dk, &rw2, &policy)?;
    client.activate_pq_rekey(p2)?;
    assert_eq!(client.pq_rekey_epoch(), 2);
    assert_eq!(server.pq_rekey_epoch(), 2);

    // Now the previously idle S -> C direction speaks at epoch 2 — MUST NOT desynchronize!
    let first_s2c = server.seal_frame(b"first-s2c-at-epoch-2")?;
    assert_eq!(
        client.open_frame(&first_s2c)?.as_slice(),
        b"first-s2c-at-epoch-2"
    );
    let post_c2s = client.seal_frame(b"epoch-2-c2s")?;
    assert_eq!(server.open_frame(&post_c2s)?.as_slice(), b"epoch-2-c2s");
    Ok(())
}

#[test]
fn session_channel_rejects_forged_large_pt_len_and_invalid_key_phase_limit() -> Result<(), CtaiError>
{
    let mut rng = CtaiFastDrbg::new_from_entropy(DetEntropy(0xA4))?;
    let exp = ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let policy = MinimumPolicy::sovereign_max(1, &exp);
    let resp_sk = DecapsulationSeed::<CtaiSovereignTurboMrae>::from_seed([0xA5u8; 64], 2);
    let resp_dk = ExpandedDecapsulationKey::from_seed(&resp_sk)?;
    let resp_ek = keygen_from_seed(&resp_sk)?;

    let (pending, hello) =
        SessionChannel::<CtaiSovereignTurboMrae>::initiate(&mut rng, &resp_ek, b"aad", &policy)?;
    let (mut server, finish) = SessionChannel::<CtaiSovereignTurboMrae>::accept_expanded(
        &mut rng, &resp_dk, &hello, b"aad", &policy,
    )?;
    let client = pending.finish(&finish)?;

    // Key phase limit below 64 or above MAX_SESSION_KEY_PHASE_FRAMES MUST fail closed
    assert_eq!(
        client.with_key_phase_limit(32).err(),
        Some(CtaiError::MalformedHeader)
    );

    let (pending2, hello2) =
        SessionChannel::<CtaiSovereignTurboMrae>::initiate(&mut rng, &resp_ek, b"aad", &policy)?;
    let (_s2, finish2) = SessionChannel::<CtaiSovereignTurboMrae>::accept_expanded(
        &mut rng, &resp_dk, &hello2, b"aad", &policy,
    )?;
    let client2 = pending2.finish(&finish2)?;
    assert_eq!(
        client2
            .with_key_phase_limit(MAX_SESSION_KEY_PHASE_FRAMES + 1)
            .err(),
        Some(CtaiError::MalformedHeader)
    );

    // Forged 40-byte header claiming pt_len = 16 MiB MUST be rejected immediately as MalformedHeader
    let mut forged_40 = Vec::with_capacity(SESSION_DATA_HEADER_BYTES);
    wire::write_header(
        &mut forged_40,
        EnvelopeType::SessionChannel,
        <CtaiSovereignTurboMrae as ctai_primitives::Suite>::ID,
        resp_ek.key_epoch(),
        0x0000,
        &[],
    )?;
    forged_40.extend_from_slice(server.session_id());
    forged_40.extend_from_slice(&0u32.to_be_bytes()); // rekey_epoch
    forged_40.extend_from_slice(&0u64.to_be_bytes()); // seq
    forged_40.extend_from_slice(&(MAX_STREAM_CHUNK_BYTES as u32).to_be_bytes()); // 16 MiB
    assert_eq!(forged_40.len(), SESSION_DATA_HEADER_BYTES);
    assert_eq!(
        server.open_frame(&forged_40),
        Err(CtaiError::MalformedHeader)
    );

    // Truncated 36-byte frame MUST also be rejected as MalformedHeader
    let truncated_36 = forged_40.get(..36).ok_or(CtaiError::MalformedHeader)?;
    assert_eq!(
        server.open_frame(truncated_36),
        Err(CtaiError::MalformedHeader)
    );
    Ok(())
}

#[test]
fn session_channel_bounded_forward_phase_catchup_survives_lost_phases() -> Result<(), CtaiError> {
    let mut rng = CtaiFastDrbg::new_from_entropy(DetEntropy(0xB1))?;
    let exp = ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let policy = MinimumPolicy::sovereign_stream_hft(1, &exp);
    let resp_sk = DecapsulationSeed::<CtaiSovereignStreamAegis>::from_seed([0xB2u8; 64], 2);
    let resp_dk = ExpandedDecapsulationKey::from_seed(&resp_sk)?;
    let resp_ek = keygen_from_seed(&resp_sk)?;
    let aad = b"ctqc:forward-phase-catchup";

    let (pending, hello) =
        SessionChannel::<CtaiSovereignStreamAegis>::initiate(&mut rng, &resp_ek, aad, &policy)?;
    let (server, finish) = SessionChannel::<CtaiSovereignStreamAegis>::accept_expanded(
        &mut rng, &resp_dk, &hello, aad, &policy,
    )?;
    let mut client = pending.finish(&finish)?.with_key_phase_limit(64)?;
    let mut server = server.with_key_phase_limit(64)?;

    // Deliver phase 0 (seq 0..64)
    for seq in 0..64u32 {
        let msg = format!("p0-{seq}");
        let f = client.seal_frame(msg.as_bytes())?;
        assert_eq!(server.open_frame(&f)?.as_slice(), msg.as_bytes());
    }
    assert_eq!(server.rx_phase_generation(), 0);

    // Drop ALL 64 frames of phase 1 (seq 64..128), holding the last frame (seq 127) to test delayed arrival
    let mut p1_last = Vec::new();
    for seq in 64..128u32 {
        let f = client.seal_frame(format!("p1-{seq}").as_bytes())?;
        if seq == 127 {
            p1_last = f;
        }
    }
    assert_eq!(client.tx_phase_generation(), 1);

    // Deliver first frame of phase 2 (seq 128, same wire_phase_bit == false as phase 0!)
    let f128 = client.seal_frame(b"p2-first-128")?;
    assert_eq!(client.tx_phase_generation(), 2);
    assert_eq!(server.open_frame(&f128)?.as_slice(), b"p2-first-128");
    assert_eq!(server.rx_phase_generation(), 2);

    // Delayed authentic frame from skipped phase 1 (seq 127, within 64-frame window) MUST also open cleanly
    assert_eq!(server.open_frame(&p1_last)?.as_slice(), b"p1-127");

    // Now drop 3 COMPLETE consecutive phases (phases 3, 4, 5: 192 frames) after finishing phase 2
    for _ in 129..192u32 {
        let _ = client.seal_frame(b"drop-p2-tail")?;
    }
    for _ in 0..(64 * 3) {
        let _ = client.seal_frame(b"drop-p3-p4-p5")?;
    }
    assert_eq!(client.tx_phase_generation(), 5);

    // First frame of phase 6 MUST catch up cleanly
    let f_p6 = client.seal_frame(b"p6-recovered")?;
    assert_eq!(client.tx_phase_generation(), 6);

    // Forged packets with future sequence numbers MUST fail with AuthenticationFailed and NEVER mutate state
    for bit_flip in [0u8, 1u8] {
        let mut forged = f_p6.clone();
        if bit_flip == 1
            && let Some(flags_lo) = forged.get_mut(13)
        {
            *flags_lo ^= (FLAG_SESSION_KEY_PHASE & 0xFF) as u8;
        }
        if let Some(last) = forged.last_mut() {
            *last ^= 0xFF;
        }
        assert_eq!(
            server.open_frame(&forged),
            Err(CtaiError::AuthenticationFailed)
        );
        assert_eq!(server.rx_phase_generation(), 2);
    }

    // Authentic phase 6 frame opens cleanly and advances rx_phase_generation to 6
    assert_eq!(server.open_frame(&f_p6)?.as_slice(), b"p6-recovered");
    assert_eq!(server.rx_phase_generation(), 6);

    // Bounded catch-up MUST also work on a pending PCS rekey epoch (drop epoch-1 phase 0 & 1, open phase 2)
    let (p_rekey, rw) = client.initiate_pq_rekey(&mut rng, &resp_ek, &policy)?;
    server.apply_pq_rekey_expanded(&resp_dk, &rw, &policy)?;
    client.activate_pq_rekey(p_rekey)?;
    for _ in 0..128 {
        let _ = client.seal_frame(b"drop-e1-p0-p1")?;
    }
    let e1_p2 = client.seal_frame(b"e1-p2-recovered")?;
    assert_eq!(client.tx_phase_generation(), 2);
    assert_eq!(server.open_frame(&e1_p2)?.as_slice(), b"e1-p2-recovered");
    assert_eq!(server.rx_phase_generation(), 2);

    // Exceeding MAX_SESSION_PHASE_CATCHUP (dropping 10 complete phases) fails closed without mutating state
    for _ in 0..(64 * 10) {
        let _ = client.seal_frame(b"drop-too-many-phases")?;
    }
    let too_far = client.seal_frame(b"beyond-catchup-bound")?;
    assert_eq!(
        server.open_frame(&too_far),
        Err(CtaiError::AuthenticationFailed)
    );
    assert_eq!(server.rx_phase_generation(), 2);
    Ok(())
}

#[test]
fn session_channel_retained_rx_window_survives_phase_rotation_and_pcs_promotion()
-> Result<(), CtaiError> {
    let mut rng = CtaiFastDrbg::new_from_entropy(DetEntropy(0xC1))?;
    let exp = ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let policy = MinimumPolicy::sovereign_stream_hft(1, &exp);
    let resp_sk = DecapsulationSeed::<CtaiSovereignStreamAegis>::from_seed([0xC2u8; 64], 2);
    let resp_dk = ExpandedDecapsulationKey::from_seed(&resp_sk)?;
    let resp_ek = keygen_from_seed(&resp_sk)?;
    let aad = b"ctqc:retained-rx-window";

    let (pending, hello) =
        SessionChannel::<CtaiSovereignStreamAegis>::initiate(&mut rng, &resp_ek, aad, &policy)?;
    let (server, finish) = SessionChannel::<CtaiSovereignStreamAegis>::accept_expanded(
        &mut rng, &resp_dk, &hello, aad, &policy,
    )?;
    let mut client = pending.finish(&finish)?.with_key_phase_limit(64)?;
    let mut server = server.with_key_phase_limit(64)?;

    // Seal epoch-0 phase-0 frames (seq 0..64), deliver seq 0..62, hold back seq 62 & 63
    let mut f62 = Vec::new();
    let mut f63 = Vec::new();
    for seq in 0..64u32 {
        let msg = format!("e0-p0-{seq}");
        let frame = client.seal_frame(msg.as_bytes())?;
        if seq == 62 {
            f62 = frame;
        } else if seq == 63 {
            f63 = frame;
        } else {
            assert_eq!(server.open_frame(&frame)?.as_slice(), msg.as_bytes());
        }
    }

    // Seal and deliver epoch-0 phase-1 frame (seq 64): rotates rx_curr to (epoch 0, gen 1)
    let f64 = client.seal_frame(b"e0-p1-64")?;
    assert_eq!(server.open_frame(&f64)?.as_slice(), b"e0-p1-64");
    assert_eq!(server.rx_phase_generation(), 1);

    // Perform PCS rekey to epoch 1
    let (p_rekey, rw) = client.initiate_pq_rekey(&mut rng, &resp_ek, &policy)?;
    server.apply_pq_rekey_expanded(&resp_dk, &rw, &policy)?;
    client.activate_pq_rekey(p_rekey)?;

    // Seal and deliver epoch-1 phase-0 frame (seq 65): promotes rx_curr to (epoch 1, gen 0)
    let f65 = client.seal_frame(b"e1-p0-65")?;
    assert_eq!(server.open_frame(&f65)?.as_slice(), b"e1-p0-65");
    assert_eq!(server.rx_phase_generation(), 0);

    // Delayed authentic frame from epoch-0 phase-0 (seq 62) MUST STILL decrypt cleanly!
    assert_eq!(server.open_frame(&f62)?.as_slice(), b"e0-p0-62");

    // Advance replay window past retire_after_seq (seq 66..=128 -> highest == 128 >= 64 + 64)
    for seq in 66..=128u32 {
        let msg = format!("e1-advance-{seq}");
        let f = client.seal_frame(msg.as_bytes())?;
        assert_eq!(server.open_frame(&f)?.as_slice(), msg.as_bytes());
    }

    // Now delayed epoch-0 phase-0 frame (seq 63) is retired & outside the 64-frame replay window
    assert_eq!(
        server.open_frame(&f63),
        Err(CtaiError::StreamStateViolation)
    );
    Ok(())
}

#[test]
fn session_channel_initiator_owned_single_flight_pcs_rekey() -> Result<(), CtaiError> {
    let mut rng = CtaiFastDrbg::new_from_entropy(DetEntropy(0xD1))?;
    let exp = ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let policy = MinimumPolicy::sovereign_max(1, &exp);
    let resp_sk = DecapsulationSeed::<CtaiSovereignTurboMrae>::from_seed([0xD2u8; 64], 2);
    let resp_dk = ExpandedDecapsulationKey::from_seed(&resp_sk)?;
    let resp_ek = keygen_from_seed(&resp_sk)?;
    let init_sk = DecapsulationSeed::<CtaiSovereignTurboMrae>::from_seed([0xD3u8; 64], 2);
    let init_dk = ExpandedDecapsulationKey::from_seed(&init_sk)?;
    let init_ek = keygen_from_seed(&init_sk)?;
    let aad = b"ctqc:single-flight-rekey";

    let (pending, hello) =
        SessionChannel::<CtaiSovereignTurboMrae>::initiate(&mut rng, &resp_ek, aad, &policy)?;
    let (mut server, finish) = SessionChannel::<CtaiSovereignTurboMrae>::accept_expanded(
        &mut rng, &resp_dk, &hello, aad, &policy,
    )?;
    let mut client = pending.finish(&finish)?;

    // 1. Responder attempting initiate_pq_rekey MUST fail with StreamStateViolation
    assert_eq!(
        server.initiate_pq_rekey(&mut rng, &init_ek, &policy).err(),
        Some(CtaiError::StreamStateViolation)
    );

    // 2. Initiator prepares rekey #1; calling initiate_pq_rekey concurrently a second time MUST fail
    let (abandoned_pending, abandoned_wire) =
        client.initiate_pq_rekey(&mut rng, &resp_ek, &policy)?;
    assert_eq!(
        client.initiate_pq_rekey(&mut rng, &resp_ek, &policy).err(),
        Some(CtaiError::StreamStateViolation)
    );
    // Initiator attempting apply_pq_rekey_expanded MUST also fail with StreamStateViolation
    assert_eq!(
        client.apply_pq_rekey_expanded(&init_dk, &abandoned_wire, &policy),
        Err(CtaiError::StreamStateViolation)
    );

    // 3. Cancelling pending rekey rejects stale PendingPqRekey and allows a fresh rekey to succeed
    client.cancel_pending_pq_rekey();
    assert_eq!(
        client.activate_pq_rekey(abandoned_pending),
        Err(CtaiError::StreamStateViolation)
    );
    assert_eq!(client.pq_rekey_epoch(), 0);

    let (fresh_pending, fresh_wire) = client.initiate_pq_rekey(&mut rng, &resp_ek, &policy)?;
    server.apply_pq_rekey_expanded(&resp_dk, &fresh_wire, &policy)?;
    client.activate_pq_rekey(fresh_pending)?;
    assert_eq!(client.pq_rekey_epoch(), 1);
    assert_eq!(server.pq_rekey_epoch(), 1);

    // 4. After activation clears single-flight state, initiating the next epoch succeeds cleanly
    let (second_pending, second_wire) = client.initiate_pq_rekey(&mut rng, &resp_ek, &policy)?;
    server.apply_pq_rekey_expanded(&resp_dk, &second_wire, &policy)?;
    client.activate_pq_rekey(second_pending)?;
    assert_eq!(client.pq_rekey_epoch(), 2);
    assert_eq!(server.pq_rekey_epoch(), 2);

    let msg = client.seal_frame(b"single-flight-epoch-2")?;
    assert_eq!(
        server.open_frame(&msg)?.as_slice(),
        b"single-flight-epoch-2"
    );
    Ok(())
}

#[test]
fn session_channel_stale_cancelled_rekey_handle_rejected_for_same_target_epoch()
-> Result<(), CtaiError> {
    let mut rng = CtaiFastDrbg::new_from_entropy(DetEntropy(0xE1))?;
    let exp = ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let policy = MinimumPolicy::sovereign_max(1, &exp);
    let resp_sk = DecapsulationSeed::<CtaiSovereignTurboMrae>::from_seed([0xE2u8; 64], 2);
    let resp_dk = ExpandedDecapsulationKey::from_seed(&resp_sk)?;
    let resp_ek = keygen_from_seed(&resp_sk)?;
    let aad = b"ctqc:rekey-attempt-generation";

    let (pending_hs, hello) =
        SessionChannel::<CtaiSovereignTurboMrae>::initiate(&mut rng, &resp_ek, aad, &policy)?;
    let (mut server, finish) = SessionChannel::<CtaiSovereignTurboMrae>::accept_expanded(
        &mut rng, &resp_dk, &hello, aad, &policy,
    )?;
    let mut client = pending_hs.finish(&finish)?;

    // Attempt A for target epoch 1, then cancel, then initiate Attempt B for the SAME target epoch 1.
    let (pending_a, _wire_a) = client.initiate_pq_rekey(&mut rng, &resp_ek, &policy)?;
    assert_eq!(pending_a.rekey_epoch(), 1);
    client.cancel_pending_pq_rekey();

    let (pending_b, wire_b) = client.initiate_pq_rekey(&mut rng, &resp_ek, &policy)?;
    assert_eq!(pending_b.rekey_epoch(), 1);
    server.apply_pq_rekey_expanded(&resp_dk, &wire_b, &policy)?;

    // Stale PendingPqRekey from cancelled Attempt A MUST fail closed without mutating channel state.
    assert_eq!(
        client.activate_pq_rekey(pending_a),
        Err(CtaiError::StreamStateViolation)
    );
    assert_eq!(client.pq_rekey_epoch(), 0);

    // Genuine PendingPqRekey from Attempt B MUST still succeed cleanly and keep peers synchronized.
    client.activate_pq_rekey(pending_b)?;
    assert_eq!(client.pq_rekey_epoch(), 1);
    assert_eq!(server.pq_rekey_epoch(), 1);

    let c2s = client.seal_frame(b"epoch-1-attempt-b-c2s")?;
    assert_eq!(
        server.open_frame(&c2s)?.as_slice(),
        b"epoch-1-attempt-b-c2s"
    );
    let s2c = server.seal_frame(b"epoch-1-attempt-b-s2c")?;
    assert_eq!(
        client.open_frame(&s2c)?.as_slice(),
        b"epoch-1-attempt-b-s2c"
    );
    Ok(())
}

#[test]
fn merkle_batch_0x07_odd_even_large_proofs_and_tamper_rejection() -> Result<(), CtaiError> {
    let mut rng = CtaiFastDrbg::new_from_entropy(DetEntropy(0x99))?;
    let exp = ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let pol_xwing = MinimumPolicy::interop_xwing(1, &exp);
    let pol_sov = MinimumPolicy::sovereign_max(1, &exp);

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
            let wire_bytes = proof.to_bytes()?;
            let parsed = MerkleInclusionProof::from_bytes(&wire_bytes)?;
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

            // Extra trailing sibling fails BOTH verify and canonical serialization
            let mut extra_sib = parsed.clone();
            extra_sib.siblings.push([0xAAu8; 64]);
            assert_eq!(
                verify_merkle_item_proof(&verified_root, msg, &extra_sib),
                Err(CtaiError::AuthenticationFailed)
            );
            assert_eq!(extra_sib.to_bytes(), Err(CtaiError::MalformedHeader));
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

    // Non-canonical sibling counts rejected in BOTH to_bytes() and from_bytes()
    // For leaf_count = 3, leaf_index = 2 (odd-promoted leaf), exact canonical sibling count is 1.
    let bad_short = MerkleInclusionProof {
        leaf_index: 2,
        leaf_count: 3,
        blind: [0x11u8; 32],
        siblings: Vec::new(),
    };
    assert_eq!(bad_short.to_bytes(), Err(CtaiError::MalformedHeader));

    let bad_long = MerkleInclusionProof {
        leaf_index: 2,
        leaf_count: 3,
        blind: [0x11u8; 32],
        siblings: vec![[0x22u8; 64], [0x33u8; 64]],
    };
    assert_eq!(bad_long.to_bytes(), Err(CtaiError::MalformedHeader));

    // Craft wire bytes for leaf_index = 2, leaf_count = 3 claiming 2 siblings instead of 1
    let mut forged_proof_wire = Vec::new();
    forged_proof_wire.extend_from_slice(&2u32.to_be_bytes());
    forged_proof_wire.extend_from_slice(&3u32.to_be_bytes());
    forged_proof_wire.extend_from_slice(&[0x11u8; 32]);
    forged_proof_wire.extend_from_slice(&2u16.to_be_bytes());
    forged_proof_wire.extend_from_slice(&[0x22u8; 64]);
    forged_proof_wire.extend_from_slice(&[0x33u8; 64]);
    assert_eq!(
        MerkleInclusionProof::from_bytes(&forged_proof_wire),
        Err(CtaiError::MalformedHeader)
    );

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

        // 0x01 SingleRecip StE (both parallel and serial expanded open paths)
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
        let pt_serial =
            open_envelope_expanded_serial(&bob_dk, Some(&alice_vk), &env, b"aad", &pol_ste)?;
        assert_eq!(pt_serial.as_slice(), b"turbo-single-ste");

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

        // 0x04 StreamChunk + next_chunk_wire_len max_stream_bytes enforcement
        let capped_pol = policy.with_max_stream_bytes(16);
        let mut sealer = StreamSealer::<S>::new(&mut rng, &bob_ek, b"stream-aad", &capped_pol)?;
        let mut opener =
            StreamOpener::<S>::new_expanded(&bob_dk, b"stream-aad".to_vec(), capped_pol)?;
        assert_eq!(
            sealer.next_chunk_wire_len(17),
            Err(CtaiError::StreamStateViolation)
        );
        let c0 = sealer.seal_chunk(&mut rng, b"chunk-0-", false)?;
        assert_eq!(
            sealer.next_chunk_wire_len(9),
            Err(CtaiError::StreamStateViolation)
        );
        let c1 = sealer.seal_chunk(&mut rng, b"chunk-1!", true)?;
        assert_eq!(opener.open_chunk(&c0)?.as_slice(), b"chunk-0-");
        assert_eq!(opener.open_chunk(&c1)?.as_slice(), b"chunk-1!");
        opener.finish()?;
        Ok(())
    }

    let exp = ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    check_suite::<CtaiSovereignTurboMrae>(MinimumPolicy::sovereign_max(1, &exp))?;
    check_suite::<CtaiSovereignTurboSwMrae>(MinimumPolicy::sovereign_max(1, &exp))?;
    check_suite::<CtaiSovereignStreamAegis>(MinimumPolicy::sovereign_stream_hft(1, &exp))?;
    Ok(())
}
