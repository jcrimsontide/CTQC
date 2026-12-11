"""Runnable quickstart demonstrating the CTQC Python SDK.

Usage (from repository root):
    PYTHONPATH=bindings/python python bindings/python/examples/quickstart.py
"""

from __future__ import annotations

import sys
from pathlib import Path

# Allow running directly out of the repository without installing the package.
_PYTHON_BINDINGS_DIR = str(Path(__file__).resolve().parents[1])
if _PYTHON_BINDINGS_DIR not in sys.path:
    sys.path.insert(0, _PYTHON_BINDINGS_DIR)

import ctqc as ctai  # noqa: E402
from ctqc import (  # noqa: E402
    EnvelopeType,
    ExpandedKemKey,
    FLAG_ATTACHED_SIG,
    FLAG_DETACHED_SIG,
    MerkleBatch,
    Policy,
    PreparedSigKey,
    RecipientMode,
    SessionChannel,
    StreamOpener,
    StreamSealer,
    Suite,
    VerifiedMerkleRoot,
)


def main() -> None:
    print(f"Initialized CTQC Python SDK (native ctai-ffi v{ctai.version()})")

    # Enforce the production ctqc.prod.v1 sovereign allowlist policy (0x0102 over 0x01-0x04).
    sovereign_policy = Policy.production_v1_sovereign(min_key_epoch=1, require_sender_signature=True)
    stream_policy = Policy.production_v1_sovereign(min_key_epoch=1)
    # 0x05 SessionChannel and 0x07 MerkleBatchSigned are outside ctqc.prod.v1 and use sovereign_max.
    experimental_policy = Policy.sovereign_max(min_key_epoch=1)

    # 1. Provision post-quantum hybrid keypairs under the interim default Sovereign suite
    #    (0x0102: X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE | ML-DSA-87 + SLH-DSA-256f).
    #    Context managers automatically zeroize the 64-byte mutable private seeds on exit.
    with (
        ctai.kem_keygen(suite=Suite.DEFAULT, key_epoch=1) as bob,
        ctai.kem_keygen(suite=Suite.DEFAULT, key_epoch=1) as charlie,
        ctai.sig_keygen(suite=Suite.DEFAULT, key_epoch=1) as alice,
    ):
        bob_seed_ref = bob.sk_seed
        # 2. 0x01 SingleRecip: Sign-then-Encrypt with Associated Authenticated Data (AAD).
        aad = b"tenant:kingston|channel:treasury"
        plaintext = b"Disbursement #88412 authorized under post-quantum hybrid MRAE + CMT-4."

        envelope = ctai.seal(
            recipient_ek=bob.ek,
            plaintext=plaintext,
            aad=aad,
            suite=Suite.DEFAULT,
            policy=sovereign_policy,
            sender_sk_seed=alice.sk_seed,
            sender_epoch=alice.key_epoch,
        )

        # Inspect cleartext wire header before opening (routing metadata only).
        header = ctai.inspect_header(envelope)
        assert header.suite_id == Suite.SOVEREIGN_MAX_FRODO
        assert header.envelope_type == EnvelopeType.SINGLE_RECIP
        assert header.flags == FLAG_ATTACHED_SIG
        assert header.key_epoch == 1

        opened = ctai.open_envelope(
            recipient_sk_seed=bob.sk_seed,
            envelope=envelope,
            aad=aad,
            recipient_epoch=bob.key_epoch,
            suite=Suite.DEFAULT,
            policy=sovereign_policy,
            expected_sender_vk=alice.vk,
        )
        assert opened == plaintext
        print(
            f"[0x01 SingleRecip] Sealed ({len(envelope)} B) and verified: "
            f"{opened.decode('utf-8')!r}"
        )

        # 3. 0x02 MultiRecip: Anonymous multi-recipient broadcast.
        broadcast_aad = b"broadcast:council"
        broadcast_msg = b"Council epoch-2 key rotation directive."
        broadcast_env = ctai.multi_seal(
            recipient_eks=[bob.ek, charlie.ek],
            plaintext=broadcast_msg,
            aad=broadcast_aad,
            recipient_mode=RecipientMode.ANONYMOUS,
            suite=Suite.DEFAULT,
            policy=sovereign_policy,
            sender_sk_seed=alice.sk_seed,
            sender_epoch=alice.key_epoch,
        )

        charlie_opened = ctai.multi_open(
            recipient_sk_seed=charlie.sk_seed,
            envelope=broadcast_env,
            aad=broadcast_aad,
            recipient_epoch=charlie.key_epoch,
            suite=Suite.DEFAULT,
            policy=sovereign_policy,
            expected_sender_vk=alice.vk,
        )
        assert charlie_opened == broadcast_msg
        print(
            f"[0x02 MultiRecip] Charlie opened anonymous broadcast ({len(broadcast_env)} B): "
            f"{charlie_opened.decode('utf-8')!r}"
        )

        # 4. 0x03 Signed: Detached dual-PQC signature over a release manifest.
        release_artifact = b"release-v0.2.0-sha256:deadbeef"
        manifest_aad = b"release-manifest"
        detached_sig = ctai.sign(
            sender_sk_seed=alice.sk_seed,
            message=release_artifact,
            aad=manifest_aad,
            detached=True,
            sender_epoch=alice.key_epoch,
            suite=Suite.DEFAULT,
            policy=stream_policy,
        )
        sig_hdr = ctai.inspect_header(detached_sig)
        assert sig_hdr.envelope_type == EnvelopeType.SIGNED
        assert sig_hdr.flags == FLAG_DETACHED_SIG

        ctai.verify(
            sender_vk=alice.vk,
            envelope=detached_sig,
            detached_msg=release_artifact,
            aad=manifest_aad,
            suite=Suite.DEFAULT,
            policy=stream_policy,
        )
        print(f"[0x03 Signed] Verified detached dual-PQC signature ({len(detached_sig)} B)")

        # 5. 0x04 StreamChunk: Stateful streaming AEAD with deterministic cleanup & finish().
        stream_aad = b"stream:telemetry"
        with StreamSealer(
            recipient_ek=bob.ek,
            aad=stream_aad,
            suite=Suite.DEFAULT,
            policy=stream_policy,
        ) as sealer:
            chunks = [
                sealer.seal_chunk(b"frame-0|", is_final=False),
                sealer.seal_chunk(b"frame-1|", is_final=False),
                sealer.seal_chunk(b"eof", is_final=True),
            ]

        with StreamOpener(
            recipient_sk_seed=bob.sk_seed,
            aad=stream_aad,
            recipient_epoch=bob.key_epoch,
            suite=Suite.DEFAULT,
            policy=stream_policy,
        ) as opener:
            parts = [opener.open_chunk(chunk) for chunk in chunks]
            opener.finish()

        reassembled = b"".join(parts)
        assert reassembled == b"frame-0|frame-1|eof"
        print(
            "[0x04 StreamChunk] Verified 3 sequential chunks + finish(): "
            f"{reassembled.decode('utf-8')!r}"
        )

        # 6. 0x05 SessionChannel: 1-RTT bidirectional PQ session + async PQ PCS rekey.
        session_aad = b"session:control-plane"
        with ExpandedKemKey.from_keypair(bob, cache_matrix_a=True) as bob_dk:
            pending, client_hello = SessionChannel.initiate(
                bob.ek,
                suite_id=Suite.DEFAULT,
                policy=experimental_policy,
                aad=session_aad,
            )
            with pending:
                responder_ch, server_hello = SessionChannel.accept_expanded(
                    bob_dk,
                    client_hello,
                    policy=experimental_policy,
                    aad=session_aad,
                )
                initiator_ch = pending.finish(server_hello)

            with initiator_ch, responder_ch:
                req_frame = initiator_ch.seal_frame(b"ping-from-initiator")
                assert responder_ch.open_frame(req_frame) == b"ping-from-initiator"

                # Zero-allocation caller-buffer frame seal/open via ExclusiveOutBuffer.
                reply_pt = b"pong-from-responder"
                wire_buf = bytearray(responder_ch.frame_wire_len(len(reply_pt)))
                wire_n = responder_ch.seal_frame_into(reply_pt, wire_buf)
                pt_buf = bytearray(len(reply_pt))
                pt_n = initiator_ch.open_frame_into(memoryview(wire_buf)[:wire_n], pt_buf)
                assert bytes(pt_buf[:pt_n]) == reply_pt

                # Initiator-owned async Triple-Hedge PQ PCS rekey.
                pending_rk, rekey_wire = initiator_ch.initiate_pq_rekey(
                    bob.ek,
                    policy=experimental_policy,
                )
                with pending_rk:
                    responder_ch.apply_pq_rekey_expanded(
                        bob_dk,
                        rekey_wire,
                        policy=experimental_policy,
                    )
                    initiator_ch.activate_pq_rekey(pending_rk)

                assert initiator_ch.pq_rekey_epoch == 1
                assert responder_ch.pq_rekey_epoch == 1
                post_rekey_frame = initiator_ch.seal_frame(b"post-pcs-rekey-frame")
                assert responder_ch.open_frame(post_rekey_frame) == b"post-pcs-rekey-frame"
                print(
                    "[0x05 SessionChannel] 1-RTT handshake, bidirectional frames & PQ PCS rekey "
                    f"verified (epoch={initiator_ch.pq_rekey_epoch}, wire={wire_n} B)"
                )

        # 7. 0x07 MerkleBatchSigned: Blinded RFC 9162 Merkle-batched dual-PQC signatures.
        merkle_aad = b"merkle:audit-log-v1"
        batch_messages = [f"audit-event-{i:02d}".encode("utf-8") for i in range(8)]
        with PreparedSigKey.from_keypair(alice) as alice_prep:
            with MerkleBatch.sign_prepared(
                alice_prep,
                batch_messages,
                policy=experimental_policy,
                aad=merkle_aad,
            ) as batch:
                assert len(batch) == len(batch_messages)
                header_wire = batch.header_wire()
                with VerifiedMerkleRoot.verify_header(
                    alice.vk,
                    header_wire,
                    suite_id=Suite.DEFAULT,
                    policy=experimental_policy,
                    aad=merkle_aad,
                ) as verified_root:
                    for idx, msg in enumerate(batch_messages):
                        proof = batch.extract_proof(idx)
                        verified_root.verify_item_proof(msg, proof)
                print(
                    f"[0x07 MerkleBatchSigned] Signed & verified {len(batch)} leaves "
                    f"(header={len(header_wire)} B)"
                )

    assert bob.zeroized and charlie.zeroized and alice.zeroized
    assert bob_seed_ref == bytearray(ctai.SEED_BYTES)
    try:
        _ = bob.sk_seed
    except RuntimeError:
        pass
    else:
        raise AssertionError("Expected RuntimeError when accessing zeroized bob.sk_seed")
    print("[Zeroize] Private 64-byte KEM & signing seeds zeroized on context exit.")


if __name__ == "__main__":
    main()
