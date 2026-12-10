//! Example 07: High-Frequency `0x05 SessionChannel` (1-RTT Triple-Hedge PQ + QUIC Key Phase +
//! async PQ PCS rekey) and `0x07 MerkleBatchSigned` (blinded RFC 9162 Dual-PQC batch signing).
//!
//! Run with:
//! `cargo run --release -p ctai-envelope --example 07_high_frequency_session_and_merkle`

use ctai_combiners::{
    ExpandedDecapsulationKey, PreparedSigningKey, keygen_from_seed, sig_keygen_from_seed,
};
use ctai_envelope::{
    SessionChannel, sign_merkle_batch_prepared, verify_merkle_batch_header,
    verify_merkle_item_proof,
};
use ctai_primitives::drbg::{CtaiFastDrbg, CtaiRng, OsEntropy};
use ctai_primitives::{
    CtaiError, CtaiSovereignMaxFrodo, CtaiSovereignStreamAegis, CtaiSovereignTurboMrae,
    DecapsulationSeed, MinimumPolicy, SigningSeed,
};

fn main() -> Result<(), CtaiError> {
    let mut rng = CtaiFastDrbg::new_from_entropy(OsEntropy)?;

    // -----------------------------------------------------------------------
    // 1. 0x05 SessionChannel with 0x0112 (Turbo MRAE + 384-bit CMT-4)
    // -----------------------------------------------------------------------
    let mut bob_seed = [0u8; 64];
    rng.fill_bytes(&mut bob_seed)?;
    let bob_sk = DecapsulationSeed::<CtaiSovereignTurboMrae>::from_seed(bob_seed, 1);
    let bob_dk = ExpandedDecapsulationKey::from_seed(&bob_sk)?.with_cached_frodo_matrix_a();
    let bob_ek = keygen_from_seed(&bob_sk)?;

    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let policy_mrae = MinimumPolicy::sovereign_max(1, &exp);
    let aad = b"ctqc:example07:hft-session";

    let (pending_client, client_hello) =
        SessionChannel::<CtaiSovereignTurboMrae>::initiate(&mut rng, &bob_ek, aad, &policy_mrae)?;
    let (mut server, server_finish) = SessionChannel::<CtaiSovereignTurboMrae>::accept_expanded(
        &mut rng,
        &bob_dk,
        &client_hello,
        aad,
        &policy_mrae,
    )?;
    let mut client = pending_client.finish(&server_finish)?;

    let mut wire_buf = [0u8; 512];
    let mut pt_buf = [0u8; 256];
    for seq in 0..4u32 {
        let msg = format!("order-tick-{seq}");
        let wlen = client.seal_frame_into(msg.as_bytes(), &mut wire_buf)?;
        let wslice = wire_buf.get(..wlen).ok_or(CtaiError::MalformedHeader)?;
        let plen = server.open_frame_into(wslice, &mut pt_buf)?;
        assert_eq!(pt_buf.get(..plen), Some(msg.as_bytes()));
    }

    // Async Triple-Hedge PQ PCS rekey with zero hot-path stall
    let (pending, rekey_wire) = client.initiate_pq_rekey(&mut rng, &bob_ek, &policy_mrae)?;
    server.apply_pq_rekey_expanded(&bob_dk, &rekey_wire, &policy_mrae)?;
    client.activate_pq_rekey(pending)?;
    let reply = server.seal_frame(b"post-pcs-ack")?;
    assert_eq!(client.open_frame(&reply)?.as_slice(), b"post-pcs-ack");
    println!(
        "[0x05 SessionChannel 0x0112] 1-RTT 2-flight handshake ({} B / {} B), zero-alloc frames + authenticated PQ PCS rekey epoch={} OK",
        client_hello.len(),
        server_finish.len(),
        server.pq_rekey_epoch()
    );

    // -----------------------------------------------------------------------
    // 2. 0x05 SessionChannel with 0x0114 (AEGIS-256 + TurboSHAKE256 CTX-384)
    // -----------------------------------------------------------------------
    let mut aegis_seed = [0u8; 64];
    rng.fill_bytes(&mut aegis_seed)?;
    let aegis_sk = DecapsulationSeed::<CtaiSovereignStreamAegis>::from_seed(aegis_seed, 1);
    let aegis_dk = ExpandedDecapsulationKey::from_seed(&aegis_sk)?;
    let aegis_ek = keygen_from_seed(&aegis_sk)?;
    let policy_hft = MinimumPolicy::sovereign_stream_hft(1, &exp);

    let (hft_pending, hft_hello) = SessionChannel::<CtaiSovereignStreamAegis>::initiate(
        &mut rng,
        &aegis_ek,
        aad,
        &policy_hft,
    )?;
    let (mut hft_s, hft_finish) = SessionChannel::<CtaiSovereignStreamAegis>::accept_expanded(
        &mut rng,
        &aegis_dk,
        &hft_hello,
        aad,
        &policy_hft,
    )?;
    let mut hft_c = hft_pending.finish(&hft_finish)?;
    let hft_frame = hft_c.seal_frame(b"ultra-low-latency-aegis256-ctx384")?;
    assert_eq!(
        hft_s.open_frame(&hft_frame)?.as_slice(),
        b"ultra-low-latency-aegis256-ctx384"
    );
    println!("[0x05 SessionChannel 0x0114] AEGIS-256 + CTX-384 frame verified OK");

    // -----------------------------------------------------------------------
    // 3. 0x07 MerkleBatchSigned (1 Dual-PQC signature over 1,024 messages)
    // -----------------------------------------------------------------------
    let mut sig_seed = [0u8; 64];
    rng.fill_bytes(&mut sig_seed)?;
    let alice_sk = SigningSeed::<CtaiSovereignMaxFrodo>::from_seed(sig_seed, 1);
    let alice_prep = PreparedSigningKey::from_seed(&alice_sk)?;
    let alice_vk = sig_keygen_from_seed(&alice_sk)?;

    let items: Vec<Vec<u8>> = (0..1024usize)
        .map(|i| format!("ledger-entry-{i:04}").into_bytes())
        .collect();
    let item_refs: Vec<&[u8]> = items.iter().map(|v| v.as_slice()).collect();

    let batch = sign_merkle_batch_prepared(
        &mut rng,
        &alice_prep,
        &item_refs,
        b"batch:2026",
        &policy_mrae,
    )?;
    let verified_root =
        verify_merkle_batch_header(&alice_vk, batch.header_wire(), b"batch:2026", &policy_mrae)?;
    let proof_512 = batch.extract_proof(512)?;
    if let Some(msg_512) = item_refs.get(512) {
        verify_merkle_item_proof(&verified_root, msg_512, &proof_512)?;
    }
    println!(
        "[0x07 MerkleBatchSigned 0x0102] Signed {} items with 1 Dual-PQC sig ({} B); item #512 proof ({} siblings) verified OK",
        batch.leaf_count(),
        batch.header_wire().len(),
        proof_512.siblings.len()
    );

    Ok(())
}
