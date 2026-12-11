/**
 * @file Runnable Node.js quickstart demonstrating CTQC WASM SDK (v0.2.0-alpha.1).
 *
 * Usage:
 *   node bindings/js/examples/quickstart.mjs
 */

import assert from 'node:assert/strict';
import {
  EnvelopeFlags,
  EnvelopeType,
  Policy,
  RecipientMode,
  Suite,
  initCtai,
  zeroize,
} from '../src/index.mjs';

const decoder = new TextDecoder();

async function main() {
  // 1. Load the ctai_wasm.wasm module.
  //    - Git checkout: auto-resolves target/wasm32-unknown-unknown/release/ctai_wasm.wasm.
  //    - Standalone npm: pass initCtai(wasmUrlOrBytes) or set CTAI_WASM_PATH.
  const ctai = await initCtai();
  console.log(`Initialized CTQC WASM SDK v${ctai.version}`);

  // 2. Provision keys under the interim default Sovereign suite (0x0102:
  //    X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE | ML-DSA-87 + SLH-DSA-256f | XChaCha20-SIV + RtC-384).
  const bob = ctai.kemKeygen({ suite: Suite.DEFAULT, epoch: 1 });
  const alice = ctai.sigKeygen({ suite: Suite.DEFAULT, epoch: 1 });
  const charlie = ctai.kemKeygen({ suite: Suite.DEFAULT, epoch: 1 });

  try {
    // 3. Single-recipient Sign-then-Encrypt (0x01 SingleRecip) with AAD.
    const aad = 'tenant:kingston|channel:treasury';
    const plaintext = 'Disbursement #88412 authorized under post-quantum hybrid MRAE + CMT-4.';

    const envelope = ctai.seal({
      suite: Suite.DEFAULT,
      policy: Policy.PRODUCTION_V1_SOVEREIGN,
      minEpoch: 1,
      requireSenderSignature: true,
      recipientEk: bob.ek,
      senderSeed: alice.seed,
      senderEpoch: alice.epoch,
      plaintext,
      aad,
    });

    const header = ctai.inspectHeader(envelope);
    assert.equal(header.suite, Suite.SOVEREIGN_MAX_FRODO);
    assert.equal(header.envelopeType, EnvelopeType.SINGLE_RECIP);
    assert.equal(header.flags, EnvelopeFlags.ATTACHED_SIG);
    assert.equal(header.keyEpoch, 1);

    const opened = ctai.open({
      suite: Suite.DEFAULT,
      policy: Policy.PRODUCTION_V1_SOVEREIGN,
      minEpoch: 1,
      requireSenderSignature: true,
      recipientSeed: bob.seed,
      recipientEpoch: bob.epoch,
      expectedSenderVk: alice.vk,
      envelope,
      aad,
    });
    const openedText = decoder.decode(opened);
    zeroize(opened);
    assert.equal(openedText, plaintext);
    console.log(`[0x01 SingleRecip] Sealed (${envelope.byteLength} B) and verified: "${openedText}"`);

    // 4. Anonymous multi-recipient broadcast (0x02 MultiRecip).
    const broadcast = ctai.multiSeal({
      suite: Suite.DEFAULT,
      policy: Policy.PRODUCTION_V1_SOVEREIGN,
      minEpoch: 1,
      requireSenderSignature: true,
      recipientEks: [bob.ek, charlie.ek],
      mode: RecipientMode.ANONYMOUS,
      senderSeed: alice.seed,
      senderEpoch: alice.epoch,
      plaintext: 'Council epoch-2 key rotation directive.',
      aad: 'broadcast:council',
    });

    const charlieOpened = ctai.multiOpen({
      suite: Suite.DEFAULT,
      policy: Policy.PRODUCTION_V1_SOVEREIGN,
      minEpoch: 1,
      requireSenderSignature: true,
      recipientSeed: charlie.seed,
      recipientEpoch: charlie.epoch,
      expectedSenderVk: alice.vk,
      envelope: broadcast,
      aad: 'broadcast:council',
    });
    const charlieText = decoder.decode(charlieOpened);
    zeroize(charlieOpened);
    console.log(`[0x02 MultiRecip] Charlie opened anonymous broadcast: "${charlieText}"`);

    // 5. Detached dual-PQC signature (0x03 Signed).
    const releaseArtifact = new TextEncoder().encode('release-v0.2.0-alpha.1-sha256:deadbeef');
    const detachedSig = ctai.sign({
      suite: Suite.DEFAULT,
      policy: Policy.PRODUCTION_V1_SOVEREIGN,
      minEpoch: 1,
      senderSeed: alice.seed,
      senderEpoch: alice.epoch,
      message: releaseArtifact,
      aad: 'release-manifest',
      detached: true,
    });
    ctai.verify({
      suite: Suite.DEFAULT,
      policy: Policy.PRODUCTION_V1_SOVEREIGN,
      minEpoch: 1,
      senderVk: alice.vk,
      envelope: detachedSig,
      detachedMessage: releaseArtifact,
      aad: 'release-manifest',
    });
    console.log(`[0x03 Signed] Verified detached dual-PQC signature (${detachedSig.byteLength} B)`);

    // 6. Stateful streaming AEAD (0x04 StreamChunk) with mandatory finish().
    const sealer = ctai.createStreamSealer({
      suite: Suite.DEFAULT,
      policy: Policy.PRODUCTION_V1_SOVEREIGN,
      minEpoch: 1,
      recipientEk: bob.ek,
      aad: 'stream:telemetry',
    });
    let chunks;
    try {
      chunks = [
        sealer.sealChunk('frame-0|', false),
        sealer.sealChunk('frame-1|', false),
        sealer.sealChunk('eof', true),
      ];
    } finally {
      sealer.close();
    }

    const opener = ctai.createStreamOpener({
      suite: Suite.DEFAULT,
      policy: Policy.PRODUCTION_V1_SOVEREIGN,
      minEpoch: 1,
      recipientSeed: bob.seed,
      recipientEpoch: bob.epoch,
      aad: 'stream:telemetry',
    });
    try {
      const parts = chunks.map((chunk) => {
        const ptChunk = opener.openChunk(chunk);
        try {
          return decoder.decode(ptChunk);
        } finally {
          zeroize(ptChunk);
        }
      });
      opener.finish();
      const reassembled = parts.join('');
      assert.equal(reassembled, 'frame-0|frame-1|eof');
      console.log(`[0x04 StreamChunk] Verified 3 sequential chunks + finish(): "${reassembled}"`);
    } finally {
      opener.close();
    }

    // 7. Bidirectional high-frequency PQ session channel (0x05 SessionChannel) with async PQ PCS rekey.
    //    (0x05/0x07 are outside the ctqc.prod.v1 allowlist and use Policy.SOVEREIGN_MAX.)
    const bobExpanded = ctai.expandKemKey({
      suite: Suite.DEFAULT,
      epoch: bob.epoch,
      seed: bob.seed,
      cacheMatrixA: true,
    });
    try {
      const { pending, clientHello } = ctai.sessionInitiate({
        suiteId: Suite.DEFAULT,
        policy: Policy.SOVEREIGN_MAX,
        minEpoch: 1,
        responderEk: bob.ek,
        aad: 'session:order-router',
      });
      let initiator;
      let responder;
      try {
        const accepted = ctai.sessionAcceptExpanded({
          suiteId: Suite.DEFAULT,
          policy: Policy.SOVEREIGN_MAX,
          minEpoch: 1,
          responderKey: bobExpanded,
          clientHello,
          aad: 'session:order-router',
        });
        responder = accepted.channel;
        initiator = pending.finish(accepted.serverHello);
      } finally {
        pending.close();
      }

      try {
        const pingFrame = initiator.sealFrame('ping:seq=0');
        const pingPt = responder.openFrame(pingFrame);
        assert.equal(decoder.decode(pingPt), 'ping:seq=0');
        zeroize(pingPt);

        // Async Triple-Hedge PQ PCS rekey (epoch 0 -> 1)
        const { pendingRekey, rekeyWire } = initiator.initiatePqRekey({
          policy: Policy.SOVEREIGN_MAX,
          minEpoch: 1,
          peerEk: bob.ek,
        });
        try {
          responder.applyPqRekeyExpanded({
            policy: Policy.SOVEREIGN_MAX,
            minEpoch: 1,
            ownKey: bobExpanded,
            rekeyWire,
          });
          initiator.activatePqRekey(pendingRekey);
        } finally {
          pendingRekey.close();
        }

        const postRekeyFrame = responder.sealFrame('pong:epoch=1');
        const postRekeyPt = initiator.openFrame(postRekeyFrame);
        assert.equal(decoder.decode(postRekeyPt), 'pong:epoch=1');
        zeroize(postRekeyPt);
        const info = initiator.info();
        assert.equal(info.pqRekeyEpoch, 1);
        console.log(
          `[0x05 SessionChannel] 1-RTT handshake + bidirectional frames + PQ PCS rekey (epoch=${info.pqRekeyEpoch})`,
        );
      } finally {
        initiator?.close();
        responder?.close();
      }
    } finally {
      bobExpanded.close();
    }

    // 8. Blinded RFC 9162 Merkle-batched Dual-PQC signatures (0x07 MerkleBatchSigned).
    const alicePrepared = ctai.prepareSigKey({
      suite: Suite.DEFAULT,
      epoch: alice.epoch,
      seed: alice.seed,
    });
    try {
      const orders = ['order-0:BUY:100', 'order-1:SELL:250', 'order-2:BUY:50', 'order-3:SELL:75'];
      const batch = ctai.merkleSignBatchPrepared({
        suiteId: Suite.DEFAULT,
        policy: Policy.SOVEREIGN_MAX,
        minEpoch: 1,
        signerKey: alicePrepared,
        messages: orders,
        aad: 'batch:matching-engine',
      });
      try {
        const headerWire = batch.headerWire();
        const root = ctai.merkleVerifyHeader({
          suiteId: Suite.DEFAULT,
          policy: Policy.SOVEREIGN_MAX,
          minEpoch: 1,
          senderVk: alice.vk,
          headerWire,
          aad: 'batch:matching-engine',
        });
        try {
          for (let i = 0; i < orders.length; i += 1) {
            const proof = batch.extractProof(i);
            root.verifyItemProof(orders[i], proof);
          }
          console.log(
            `[0x07 MerkleBatchSigned] Signed & verified ${batch.leafCount()}-leaf batch (header ${headerWire.byteLength} B)`,
          );
        } finally {
          root.close();
        }
      } finally {
        batch.close();
      }
    } finally {
      alicePrepared.close();
    }
  } finally {
    bob.zeroize();
    alice.zeroize();
    charlie.zeroize();
  }
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
