import ai.crimsontide.ctai.CtaiException;
import ai.crimsontide.ctai.Ctqc;
import ai.crimsontide.ctai.EnvelopeType;
import ai.crimsontide.ctai.ExpandedKemKey;
import ai.crimsontide.ctai.HeaderInfo;
import ai.crimsontide.ctai.KemKeypair;
import ai.crimsontide.ctai.MerkleBatch;
import ai.crimsontide.ctai.Policy;
import ai.crimsontide.ctai.PreparedSigKey;
import ai.crimsontide.ctai.RecipientMode;
import ai.crimsontide.ctai.SessionAcceptResult;
import ai.crimsontide.ctai.SessionChannel;
import ai.crimsontide.ctai.SessionInfo;
import ai.crimsontide.ctai.SessionInitiateResult;
import ai.crimsontide.ctai.SessionPending;
import ai.crimsontide.ctai.SessionPendingRekey;
import ai.crimsontide.ctai.SessionRekeyResult;
import ai.crimsontide.ctai.SigKeypair;
import ai.crimsontide.ctai.StreamOpener;
import ai.crimsontide.ctai.StreamSealer;
import ai.crimsontide.ctai.Suite;
import ai.crimsontide.ctai.VerifiedMerkleRoot;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

/**
 * Runnable Java 22–25 FFM quickstart demonstrating CTQC ({@code CTAI-PQ-ENV v1}).
 *
 * <p>Compile and run from repository root:
 * <pre>{@code
 * javac --release 22 -Xlint:all -Werror -d target/java-classes bindings/java/src/ai/crimsontide/ctai/*.java bindings/java/examples/Quickstart.java
 * java --enable-native-access=ALL-UNNAMED -cp target/java-classes Quickstart
 * }</pre>
 */
public final class Quickstart {

    private Quickstart() {
    }

    public static void main(String[] args) {
        Ctqc ctai = Ctqc.load();
        System.out.println("Loaded ctai-ffi v" + ctai.version());

        // Provision KEM & signature keypairs inside try-with-resources so private seeds
        // are automatically zeroized on exit.
        try (KemKeypair bob = ctai.kemKeygen(Suite.DEFAULT, 1);
             KemKeypair charlie = ctai.kemKeygen(Suite.DEFAULT, 1);
             SigKeypair alice = ctai.sigKeygen(Suite.DEFAULT, 1)) {

            Policy stePolicy = Policy.productionV1Sovereign(1, true);
            byte[] aad = "tenant:kingston|channel:treasury".getBytes(StandardCharsets.UTF_8);
            byte[] plaintext = "Disbursement #88412 authorized under post-quantum hybrid MRAE + CMT-4."
                    .getBytes(StandardCharsets.UTF_8);

            // 1. 0x01 SingleRecip Sign-then-Encrypt (using direct SigKeypair/KemKeypair overloads)
            byte[] envelope = ctai.seal(
                    Suite.DEFAULT,
                    stePolicy,
                    bob.ek(),
                    alice,
                    plaintext,
                    aad);

            HeaderInfo header = ctai.inspectHeader(envelope);
            if (header.suite() != Suite.SOVEREIGN_MAX_FRODO
                    || header.envelopeType() != EnvelopeType.SINGLE_RECIP
                    || !header.hasAttachedSignature()
                    || header.keyEpochUnsigned() != 1L) {
                throw new AssertionError("Unexpected SingleRecip header: " + header);
            }

            byte[] opened = ctai.open(
                    Suite.DEFAULT,
                    stePolicy,
                    bob,
                    alice.vk(),
                    envelope,
                    aad);
            if (!Arrays.equals(plaintext, opened)) {
                throw new AssertionError("SingleRecip plaintext mismatch");
            }
            System.out.println("[0x01 SingleRecip] Sealed (" + envelope.length + " B) and verified: \""
                    + new String(opened, StandardCharsets.UTF_8) + "\"");

            // 2. 0x02 MultiRecip Anonymous broadcast
            byte[] broadcastAad = "broadcast:council".getBytes(StandardCharsets.UTF_8);
            byte[] broadcastMsg = "Council epoch-2 key rotation directive.".getBytes(StandardCharsets.UTF_8);
            byte[] broadcastEnv = ctai.multiSeal(
                    Suite.DEFAULT,
                    stePolicy,
                    List.of(bob.ek(), charlie.ek()),
                    RecipientMode.ANONYMOUS,
                    alice,
                    broadcastMsg,
                    broadcastAad);

            byte[] charlieOpened = ctai.multiOpen(
                    Suite.DEFAULT,
                    stePolicy,
                    charlie,
                    alice.vk(),
                    broadcastEnv,
                    broadcastAad);
            if (!Arrays.equals(broadcastMsg, charlieOpened)) {
                throw new AssertionError("MultiRecip plaintext mismatch");
            }
            System.out.println("[0x02 MultiRecip] Charlie opened anonymous broadcast: \""
                    + new String(charlieOpened, StandardCharsets.UTF_8) + "\"");

            // 3. 0x03 Signed detached dual-PQC signature
            Policy sigPolicy = Policy.PRODUCTION_V1_SOVEREIGN;
            byte[] artifact = "release-v0.2.0-sha256:deadbeef".getBytes(StandardCharsets.UTF_8);
            byte[] sigAad = "release-manifest".getBytes(StandardCharsets.UTF_8);
            byte[] detachedSig = ctai.sign(
                    Suite.DEFAULT,
                    sigPolicy,
                    alice,
                    artifact,
                    sigAad,
                    true);
            byte[] verifyOut = ctai.verify(
                    Suite.DEFAULT,
                    sigPolicy,
                    alice.vk(),
                    detachedSig,
                    artifact,
                    sigAad);
            if (verifyOut.length != 0) {
                throw new AssertionError("Expected empty output for detached verify");
            }
            System.out.println("[0x03 Signed] Verified detached dual-PQC signature (" + detachedSig.length + " B)");

            // 4. 0x04 StreamChunk stateful streaming AEAD
            byte[] streamAad = "stream:telemetry".getBytes(StandardCharsets.UTF_8);
            byte[] c0;
            byte[] c1;
            byte[] c2;
            try (StreamSealer sealer = ctai.createStreamSealer(Suite.DEFAULT, sigPolicy, bob.ek(), streamAad)) {
                c0 = sealer.sealChunk("frame-0|".getBytes(StandardCharsets.UTF_8), false);
                c1 = sealer.sealChunk("frame-1|".getBytes(StandardCharsets.UTF_8), false);
                c2 = sealer.sealChunk("eof".getBytes(StandardCharsets.UTF_8), true);
            }

            try (StreamOpener opener = ctai.createStreamOpener(
                    Suite.DEFAULT, sigPolicy, bob, streamAad)) {
                String reassembled = new String(opener.openChunk(c0), StandardCharsets.UTF_8)
                        + new String(opener.openChunk(c1), StandardCharsets.UTF_8)
                        + new String(opener.openChunk(c2), StandardCharsets.UTF_8);
                opener.finish();
                if (!"frame-0|frame-1|eof".equals(reassembled)) {
                    throw new AssertionError("Stream reassembly mismatch: " + reassembled);
                }
                System.out.println("[0x04 StreamChunk] Verified 3 sequential chunks + finish(): \""
                        + reassembled + "\"");
            }

            // 5. 0x05 SessionChannel (1-RTT PQ KEM, caller-buffer Into hot path, async PQ PCS rekey)
            //    0x05/0x07 are outside the ctqc.prod.v1 allowlist and require explicit non-v1 policy opt-in.
            Policy experimentalPolicy = Policy.sovereignMax(1, false);
            byte[] sessionAad = "session:orderbook".getBytes(StandardCharsets.UTF_8);
            try (ExpandedKemKey bobDk = ctai.expandKemKeyCachedMatrixA(Suite.DEFAULT, bob)) {
                SessionInitiateResult init = ctai.sessionInitiate(Suite.DEFAULT, experimentalPolicy, bob.ek(), sessionAad);
                try (SessionPending pending = init.pending()) {
                    SessionAcceptResult acc = ctai.sessionAcceptExpanded(
                            Suite.DEFAULT, experimentalPolicy, bobDk, init.clientHello(), sessionAad);
                    try (SessionChannel server = acc.channel();
                         SessionChannel client = pending.finish(acc.serverHello())) {
                        byte[] orderMsg = "BUY 500 CTAI @ 142.50".getBytes(StandardCharsets.UTF_8);
                        byte[] wireBuf = new byte[client.frameWireLen(orderMsg.length)];
                        byte[] ptBuf = new byte[orderMsg.length];
                        int wireLen = client.sealFrameInto(orderMsg, wireBuf, 0, wireBuf.length);
                        int ptLen = server.openFrameInto(wireBuf, ptBuf, 0, ptBuf.length);
                        if (ptLen != orderMsg.length || !Arrays.equals(orderMsg, ptBuf)) {
                            throw new AssertionError("SessionChannel frame mismatch");
                        }

                        // Async initiator-owned Triple-Hedge PQ PCS rekey
                        SessionRekeyResult rekey = client.initiatePqRekey(experimentalPolicy, bob.ek());
                        try (SessionPendingRekey pendingRekey = rekey.pendingRekey()) {
                            server.applyPqRekeyExpanded(experimentalPolicy, bobDk, rekey.rekeyWire());
                            client.activatePqRekey(pendingRekey);
                        }
                        SessionInfo info = client.info();
                        System.out.println("[0x05 SessionChannel] 1-RTT frame (" + wireLen
                                + " B) + PQ PCS rekey (epoch=" + info.pqRekeyEpoch() + "): \""
                                + new String(ptBuf, 0, ptLen, StandardCharsets.UTF_8) + "\"");
                    }
                }
            }

            // 6. 0x07 MerkleBatchSigned (one dual-PQC signature over many independent items)
            byte[] merkleAad = "audit:settlement-batch".getBytes(StandardCharsets.UTF_8);
            List<byte[]> records = List.of(
                    "tx-001:debit:100".getBytes(StandardCharsets.UTF_8),
                    "tx-002:credit:250".getBytes(StandardCharsets.UTF_8),
                    "tx-003:settle:350".getBytes(StandardCharsets.UTF_8),
                    "tx-004:audit-close".getBytes(StandardCharsets.UTF_8));
            try (PreparedSigKey alicePrep = ctai.prepareSigKey(Suite.DEFAULT, alice);
                 MerkleBatch batch = ctai.merkleSignBatchPrepared(
                         Suite.DEFAULT, experimentalPolicy, alicePrep, records, merkleAad);
                 VerifiedMerkleRoot root = ctai.merkleVerifyHeader(
                         Suite.DEFAULT, experimentalPolicy, alice.vk(), batch.headerWire(), merkleAad)) {
                for (int i = 0; i < batch.leafCount(); i++) {
                    byte[] proof = batch.extractProof(i);
                    root.verifyItemProof(records.get(i), proof);
                }
                System.out.println("[0x07 MerkleBatchSigned] Signed & verified " + batch.leafCount()
                        + " leaves with 1 dual-PQC header (" + batch.headerWire().length + " B)");
            }
        }

        // 7. Explicit opt-in policy enforcement for CNSA 2.0 (0x0301)
        try (KemKeypair cnsaBob = ctai.kemKeygen(Suite.CNSA2_STRICT, 1)) {
            byte[] payload = "CNSA 2.0 payload".getBytes(StandardCharsets.UTF_8);
            try {
                ctai.seal(Suite.CNSA2_STRICT, Policy.PRODUCTION_V1_SOVEREIGN, cnsaBob.ek(), payload, null);
                throw new AssertionError("Expected PRODUCTION_V1_SOVEREIGN policy to reject 0x0301");
            } catch (CtaiException ex) {
                if (ex.statusCode() != CtaiException.ERR_POLICY_VIOLATION) {
                    throw ex;
                }
            }
            byte[] cnsaEnv = ctai.seal(
                    Suite.CNSA2_STRICT,
                    Policy.cnsa2StrictOptIn(1, false),
                    cnsaBob.ek(),
                    payload,
                    null);
            byte[] cnsaPlain = ctai.open(
                    Suite.CNSA2_STRICT,
                    Policy.cnsa2StrictOptIn(1, false),
                    cnsaBob,
                    cnsaEnv,
                    null);
            if (!Arrays.equals(payload, cnsaPlain)) {
                throw new AssertionError("CNSA 2.0 roundtrip mismatch");
            }
            System.out.println("[0x0301 CNSA2_STRICT] Blocked by default policy; succeeded with CNSA2_STRICT_OPT_IN ("
                    + cnsaEnv.length + " B)");
        }
    }
}
