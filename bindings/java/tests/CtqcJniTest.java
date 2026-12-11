import ai.crimsontide.ctai.AtomicStreamOpener;
import ai.crimsontide.ctai.CtaiException;
import ai.crimsontide.ctai.Ctqc;
import ai.crimsontide.ctai.CtqcJniBridge;
import ai.crimsontide.ctai.CtqcRuntimeInfo;
import ai.crimsontide.ctai.EnvelopeType;
import ai.crimsontide.ctai.ExpandedKemKey;
import ai.crimsontide.ctai.ExpectedContext;
import ai.crimsontide.ctai.HeaderInfo;
import ai.crimsontide.ctai.KemKeypair;
import ai.crimsontide.ctai.OpenedAuthenticatedObject;
import ai.crimsontide.ctai.Policy;
import ai.crimsontide.ctai.PreparedSigKey;
import ai.crimsontide.ctai.RecipientMode;
import ai.crimsontide.ctai.SigKeypair;
import ai.crimsontide.ctai.StreamOpener;
import ai.crimsontide.ctai.StreamSealer;
import ai.crimsontide.ctai.Suite;

import java.lang.ref.WeakReference;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/**
 * Live Java 17 JNI verification suite exercising BOTH {@link CtqcJniBridge} AND the Java 17 base
 * {@link Ctqc} SDK against the compiled {@code ctai_jni} shared library under
 * {@code java -Xcheck:jni}.
 */
public final class CtqcJniTest {

    private static int passed = 0;

    private CtqcJniTest() {
    }

    public static void main(String[] args) throws Exception {
        CtqcJniBridge bridge = CtqcJniBridge.load();
        System.out.println("Testing CTQC Java 17 JNI bridge & base Ctqc SDK (ctai-ffi v" + bridge.version() + ")");

        run("metadata version and statusMessage via JNI", () -> testMetadata(bridge));
        run("Keypair.seed() returns independent clone isolated from close()/SeedWiper", () -> testKeypairSeedCloneIsolation(bridge));
        run("CTAI-CTX-v1 canonical context encoding and JNI exception paths", () -> testCanonicalContext(bridge));
        run("Authenticated Objects and 12-arg StE receipt (positive + wrong-recipient negative)", () -> testAuthObjectsAndReceipts(bridge));
        run("StreamSealerHandle + AtomicStreamOpenerHandle (positive, truncated, >256 MiB cap)", () -> testStreamingAndAtomicOpener(bridge));
        run("0x03 sign and verifyFaultHardened (attached & detached)", () -> testSignAndVerifyFaultHardened(bridge));
        run("Java 17 base Ctqc API live via JNI (auth objects, receipts, streams, signed, FFM stubs)", CtqcJniTest::testJava17BaseCtqcApi);
        run("GC/Cleaner reachability and stress loop under -Xcheck:jni", () -> testGcCleanerStress(bridge));

        System.out.println("ALL " + passed + " JAVA 17 JNI TEST SUITES PASSED.");
    }

    private static void run(String name, Runnable body) {
        body.run();
        passed++;
        System.out.println("  [PASS] " + name);
    }

    private static Map<String, byte[]> standardObjectEntries(String tenant, String objectId) {
        Map<String, byte[]> entries = new LinkedHashMap<>();
        entries.put("tenant", tenant.getBytes(StandardCharsets.UTF_8));
        entries.put("application", "jni-smoke".getBytes(StandardCharsets.UTF_8));
        entries.put("purpose", "object-encryption".getBytes(StandardCharsets.UTF_8));
        entries.put("record_type", "ledger-entry".getBytes(StandardCharsets.UTF_8));
        entries.put("object_id", objectId.getBytes(StandardCharsets.UTF_8));
        entries.put("policy_version", "1".getBytes(StandardCharsets.UTF_8));
        return entries;
    }

    private static void testMetadata(CtqcJniBridge bridge) {
        String ver = bridge.version();
        assertTrue(ver != null && !ver.isEmpty(), "version must be non-empty");
        for (int code = 0; code >= -12; code--) {
            String msg = bridge.statusMessage(code);
            assertTrue(msg != null && !msg.isBlank(), "statusMessage(" + code + ") must be non-blank");
        }
    }

    private static void testKeypairSeedCloneIsolation(CtqcJniBridge bridge) {
        CtqcJniBridge.Keypair kp = bridge.kemKeygen(CtqcJniBridge.SUITE_INTEROP_XWING, 2);
        byte[] seedB;
        byte[] snapshot;
        try {
            byte[] seedA = kp.seed();
            assertEquals(CtqcJniBridge.SEED_BYTES, seedA.length, "KEM seed length");
            assertTrue(!isAllZero(seedA), "KEM seed initially non-zero");

            snapshot = seedA.clone();
            // Mutating the returned array MUST NOT mutate internal keypair seed
            Arrays.fill(seedA, (byte) 0x5A);
            seedB = kp.seed();
            assertArrayEquals(snapshot, seedB, "Mutating Keypair.seed() return value must not affect internal seed");
        } finally {
            // Closing the keypair wipes internal seed via SeedWiper
            kp.close();
        }
        assertTrue(kp.isClosed(), "Keypair reports closed");
        assertArrayEquals(snapshot, seedB, "Keypair.close() must not race or zeroize previously cloned seed");
        kp.close(); // idempotent
        assertThrows(IllegalStateException.class, "closed Keypair.seed() throws", kp::seed);

        CtqcJniBridge.Keypair sig = bridge.sigKeygen(CtqcJniBridge.SUITE_INTEROP_XWING, 2);
        byte[] sigSeed;
        byte[] sigSnapshot;
        try {
            sigSeed = sig.seed();
            sigSnapshot = sigSeed.clone();
        } finally {
            sig.close();
        }
        assertArrayEquals(sigSnapshot, sigSeed, "Sig Keypair.close() must not zeroize cloned seed");
    }

    private static void testCanonicalContext(CtqcJniBridge bridge) {
        Map<String, byte[]> orderA = standardObjectEntries("tenant-alpha", "obj-100");
        Map<String, byte[]> orderB = new LinkedHashMap<>();
        orderB.put("policy_version", "1".getBytes(StandardCharsets.UTF_8));
        orderB.put("object_id", "obj-100".getBytes(StandardCharsets.UTF_8));
        orderB.put("record_type", "ledger-entry".getBytes(StandardCharsets.UTF_8));
        orderB.put("purpose", "object-encryption".getBytes(StandardCharsets.UTF_8));
        orderB.put("application", "jni-smoke".getBytes(StandardCharsets.UTF_8));
        orderB.put("tenant", "tenant-alpha".getBytes(StandardCharsets.UTF_8));

        byte[] aadA = bridge.encodeCanonicalContext(CtqcJniBridge.CTX_SCHEMA_STANDARD_OBJECT_V1, 1, orderA);
        byte[] aadB = bridge.encodeCanonicalContext(CtqcJniBridge.CTX_SCHEMA_STANDARD_OBJECT_V1, 1, orderB);
        assertArrayEquals(aadA, aadB, "Order-independent canonical context via JNI");

        // Negative cases exercise JNI throw_status error paths under -Xcheck:jni
        assertJniStatus(
                CtqcJniBridge.StatusException.ERR_POLICY_VIOLATION,
                "empty entries rejected",
                () -> bridge.encodeCanonicalContext(CtqcJniBridge.CTX_SCHEMA_CUSTOM, 1, Map.of()));
        assertJniStatus(
                CtqcJniBridge.StatusException.ERR_INVALID_ARGUMENT,
                "unknown schema kind rejected",
                () -> bridge.encodeCanonicalContext(99, 1, orderA));
    }

    private static void testAuthObjectsAndReceipts(CtqcJniBridge bridge) {
        int[][] suitePolicyPairs = new int[][]{
                {CtqcJniBridge.SUITE_SOVEREIGN_MAX_FRODO, CtqcJniBridge.POLICY_PRODUCTION_V1_SOVEREIGN},
                {CtqcJniBridge.SUITE_INTEROP_XWING, CtqcJniBridge.POLICY_PRODUCTION_V1_COMPACT},
        };

        byte[] aadAlpha = bridge.encodeCanonicalContext(
                CtqcJniBridge.CTX_SCHEMA_STANDARD_OBJECT_V1, 1, standardObjectEntries("tenant-alpha", "doc-1"));
        byte[] aadBeta = bridge.encodeCanonicalContext(
                CtqcJniBridge.CTX_SCHEMA_STANDARD_OBJECT_V1, 1, standardObjectEntries("tenant-beta", "doc-1"));
        byte[] rawAad = "not-canonical-aad".getBytes(StandardCharsets.UTF_8);

        for (int[] sp : suitePolicyPairs) {
            int suite = sp[0];
            int policy = sp[1];
            byte[] pt = ("jni-auth-object-" + suite).getBytes(StandardCharsets.UTF_8);

            try (CtqcJniBridge.Keypair recipA = bridge.kemKeygen(suite, 2);
                 CtqcJniBridge.Keypair recipB = bridge.kemKeygen(suite, 2);
                 CtqcJniBridge.Keypair sender = bridge.sigKeygen(suite, 2);
                 CtqcJniBridge.Keypair impostor = bridge.sigKeygen(suite, 2);
                 CtqcJniBridge.ExpandedKemKeyHandle recipADk = bridge.expandKemKey(recipA);
                 CtqcJniBridge.PreparedSigKeyHandle senderPrep = bridge.prepareSigKey(sender)) {

                byte[] env = bridge.sealAuthenticatedObjectPrepared(
                        suite, policy, 2, false, recipA.publicKey(), senderPrep, pt, aadAlpha);

                byte[] openedPlain = bridge.openAuthenticatedObjectExpanded(
                        suite, policy, 2, false, recipADk, sender.publicKey(), env, aadAlpha);
                assertArrayEquals(pt, openedPlain, "openAuthenticatedObjectExpanded roundtrip");

                CtqcJniBridge.OpenedObject openedWithReceipt = bridge.openAuthenticatedObjectExpandedWithReceipt(
                        suite, policy, 2, false, recipADk, sender.publicKey(), env, aadAlpha);
                assertArrayEquals(pt, openedWithReceipt.plaintext(), "withReceipt plaintext");
                assertTrue(openedWithReceipt.receipt().length > 32, "withReceipt receipt non-empty");

                // Positive third-party verification bound to sender VK + recipient A EK
                bridge.verifySteReceipt(
                        suite,
                        policy,
                        2,
                        false,
                        sender.publicKey(),
                        recipA.publicKey(),
                        pt,
                        aadAlpha,
                        openedWithReceipt.receipt());

                // Negative: surreptitious forwarding (wrong recipient EK) MUST fail with AUTHENTICATION_FAILED
                assertJniStatus(
                        CtqcJniBridge.StatusException.ERR_AUTHENTICATION_FAILED,
                        "verifySteReceipt rejects wrong recipient EK",
                        () -> bridge.verifySteReceipt(
                                suite,
                                policy,
                                2,
                                false,
                                sender.publicKey(),
                                recipB.publicKey(),
                                pt,
                                aadAlpha,
                                openedWithReceipt.receipt()));

                // Negative: wrong sender VK, tenant swap, tampered receipt, raw non-canonical AAD
                assertJniStatus(
                        CtqcJniBridge.StatusException.ERR_AUTHENTICATION_FAILED,
                        "verifySteReceipt rejects wrong sender VK",
                        () -> bridge.verifySteReceipt(
                                suite, policy, 2, false, impostor.publicKey(), recipA.publicKey(),
                                pt, aadAlpha, openedWithReceipt.receipt()));
                assertJniStatus(
                        CtqcJniBridge.StatusException.ERR_AUTHENTICATION_FAILED,
                        "verifySteReceipt rejects tenant swap",
                        () -> bridge.verifySteReceipt(
                                suite, policy, 2, false, sender.publicKey(), recipA.publicKey(),
                                pt, aadBeta, openedWithReceipt.receipt()));
                byte[] tamperedReceipt = openedWithReceipt.receipt().clone();
                tamperedReceipt[tamperedReceipt.length - 1] ^= 0x01;
                assertJniStatus(
                        CtqcJniBridge.StatusException.ERR_AUTHENTICATION_FAILED,
                        "verifySteReceipt rejects tampered receipt",
                        () -> bridge.verifySteReceipt(
                                suite, policy, 2, false, sender.publicKey(), recipA.publicKey(),
                                pt, aadAlpha, tamperedReceipt));
                assertJniStatus(
                        CtqcJniBridge.StatusException.ERR_MALFORMED_HEADER,
                        "verifySteReceipt rejects raw non-canonical AAD",
                        () -> bridge.verifySteReceipt(
                                suite, policy, 2, false, sender.publicKey(), recipA.publicKey(),
                                pt, rawAad, openedWithReceipt.receipt()));
            }
        }
    }

    private static void testStreamingAndAtomicOpener(CtqcJniBridge bridge) {
        int suite = CtqcJniBridge.SUITE_INTEROP_XWING;
        int policy = CtqcJniBridge.POLICY_PRODUCTION_V1_COMPACT;
        byte[] aad = bridge.encodeCanonicalContext(
                CtqcJniBridge.CTX_SCHEMA_STANDARD_OBJECT_V1, 1, standardObjectEntries("tenant-stream", "blob-1"));

        byte[] p0 = "jni-chunk-0|".getBytes(StandardCharsets.UTF_8);
        byte[] p1 = "jni-chunk-1|".getBytes(StandardCharsets.UTF_8);
        byte[] p2 = "jni-chunk-2-eof".getBytes(StandardCharsets.UTF_8);
        byte[] expected = "jni-chunk-0|jni-chunk-1|jni-chunk-2-eof".getBytes(StandardCharsets.UTF_8);

        try (CtqcJniBridge.Keypair recip = bridge.kemKeygen(suite, 2)) {
            byte[] c0;
            byte[] c1;
            byte[] c2;
            try (CtqcJniBridge.StreamSealerHandle sealer =
                         bridge.streamSealerNew(suite, policy, 2, false, recip.publicKey(), aad)) {
                c0 = sealer.sealChunk(p0, false);
                c1 = sealer.sealChunk(p1, false);
                c2 = sealer.sealChunk(p2, true);
            }

            // Positive atomic commit (closing ExpandedKemKeyHandle before chunk 0 tests Arc retention)
            CtqcJniBridge.AtomicStreamOpenerHandle opener;
            try (CtqcJniBridge.ExpandedKemKeyHandle dk = bridge.expandKemKey(recip)) {
                opener = bridge.atomicStreamOpenerNewExpanded(suite, policy, 2, false, dk, aad, 0L);
            }
            try (CtqcJniBridge.AtomicStreamOpenerHandle managed = opener) {
                assertTrue(!managed.pushChunk(c0), "c0 not final");
                assertTrue(!managed.pushChunk(c1), "c1 not final");
                assertTrue(managed.pushChunk(c2), "c2 is final");
                assertArrayEquals(expected, managed.finishAndCommit(), "atomic stream commit plaintext");
            }

            // Negative: truncated stream rejected with ERR_STREAM_STATE_VIOLATION
            try (CtqcJniBridge.ExpandedKemKeyHandle dk = bridge.expandKemKey(recip);
                 CtqcJniBridge.AtomicStreamOpenerHandle trunc =
                         bridge.atomicStreamOpenerNewExpanded(suite, policy, 2, false, dk, aad, 0L)) {
                assertTrue(!trunc.pushChunk(c0), "trunc c0 not final");
                assertJniStatus(
                        CtqcJniBridge.StatusException.ERR_STREAM_STATE_VIOLATION,
                        "truncated atomic stream fails finishAndCommit",
                        trunc::finishAndCommit);
            }

            // Negative: maxOutputBytes > 256 MiB rejected with ERR_INVALID_ARGUMENT
            try (CtqcJniBridge.ExpandedKemKeyHandle dk = bridge.expandKemKey(recip)) {
                assertJniStatus(
                        CtqcJniBridge.StatusException.ERR_INVALID_ARGUMENT,
                        "maxOutputBytes > 256 MiB rejected",
                        () -> bridge.atomicStreamOpenerNewExpanded(
                                suite, policy, 2, false, dk, aad, (256L * 1024L * 1024L) + 1L));
            }
        }
    }

    private static void testSignAndVerifyFaultHardened(CtqcJniBridge bridge) {
        int suite = CtqcJniBridge.SUITE_INTEROP_XWING;
        int policy = CtqcJniBridge.POLICY_PRODUCTION_V1_COMPACT;
        byte[] msg = "jni-fault-hardened-payload".getBytes(StandardCharsets.UTF_8);
        byte[] aad = "jni:sig:aad".getBytes(StandardCharsets.UTF_8);

        try (CtqcJniBridge.Keypair signer = bridge.sigKeygen(suite, 2)) {
            byte[] seed = signer.seed();
            try {
                byte[] attached = bridge.sign(suite, policy, 2, false, seed, 2, msg, aad, false);
                byte[] verified = bridge.verifyFaultHardened(
                        suite, policy, 2, false, signer.publicKey(), attached, null, aad);
                assertArrayEquals(msg, verified, "attached fault-hardened verify");

                byte[] detached = bridge.sign(suite, policy, 2, false, seed, 2, msg, aad, true);
                byte[] detOut = bridge.verifyFaultHardened(
                        suite, policy, 2, false, signer.publicKey(), detached, msg, aad);
                assertEquals(0, detOut.length, "detached fault-hardened verify returns empty array");

                byte[] badMsg = msg.clone();
                badMsg[0] ^= 0x01;
                assertJniStatus(
                        CtqcJniBridge.StatusException.ERR_AUTHENTICATION_FAILED,
                        "tampered detached message rejected",
                        () -> bridge.verifyFaultHardened(
                                suite, policy, 2, false, signer.publicKey(), detached, badMsg, aad));
            } finally {
                Arrays.fill(seed, (byte) 0);
            }
        }
    }

    private static void testJava17BaseCtqcApi() {
        assertTrue("jni-lts17".equals(CtqcRuntimeInfo.backend()), "Java 17 backend name");
        assertEquals(17, CtqcRuntimeInfo.javaReleaseTarget(), "Java 17 release target");
        assertTrue(!CtqcRuntimeInfo.supportsPanamaFfm(), "Java 17 supportsPanamaFfm is false");
        assertTrue(!CtqcRuntimeInfo.supportsCriticalDowncalls(), "Java 17 supportsCriticalDowncalls is false");
        assertTrue(CtqcRuntimeInfo.supportsProductionV1(), "Java 17 supportsProductionV1 is true");
        assertTrue(CtqcRuntimeInfo.supportsSingleAndMultiEnvelope(), "Java 17 supportsSingleAndMultiEnvelope is true");
        assertTrue(CtqcRuntimeInfo.supportsStreaming(), "Java 17 supportsStreaming is true");
        assertTrue(!CtqcRuntimeInfo.supportsSessionChannel(), "Java 17 supportsSessionChannel is false");
        assertTrue(!CtqcRuntimeInfo.supportsMerkleBatch(), "Java 17 supportsMerkleBatch is false");
        assertTrue(!CtqcRuntimeInfo.supportsParallelBatch(), "Java 17 supportsParallelBatch is false");
        assertTrue(CtqcRuntimeInfo.summary().contains("ctqc.prod.v1"), "Java 17 summary includes ctqc.prod.v1 scope");
        assertTrue(Policy.PRODUCTION_V1_DEFAULT.equals(Policy.PRODUCTION_V1_SOVEREIGN),
                "Policy.PRODUCTION_V1_DEFAULT aliases PRODUCTION_V1_SOVEREIGN");
        assertTrue(EnvelopeType.fromCode(0x08) == EnvelopeType.SEEKABLE_ARCHIVE, "EnvelopeType.SEEKABLE_ARCHIVE present in base17");

        Ctqc ctqc = Ctqc.load();
        assertTrue(ctqc.version() != null && !ctqc.version().isEmpty(), "base Ctqc.version()");
        assertTrue(ctqc.statusMessage(CtaiException.OK) != null, "base Ctqc.statusMessage()");

        Suite suite = Suite.INTEROP_XWING;
        Policy policy = Policy.productionV1Compact(2, false);
        ExpectedContext ctx = ExpectedContext.standardObjectV1Strings(Map.of(
                "tenant", "tenant-j17",
                "application", "base-ctqc-test",
                "purpose", "jni-live",
                "record_type", "record",
                "object_id", "obj-17",
                "policy_version", "1"));
        byte[] canonicalAad = ctx.toCanonicalAad(ctqc);
        byte[] pt = "java17-base-ctqc-live-payload".getBytes(StandardCharsets.UTF_8);

        try (KemKeypair recipA = ctqc.kemKeygen(suite, 2);
             KemKeypair recipB = ctqc.kemKeygen(suite, 2);
             SigKeypair sender = ctqc.sigKeygen(suite, 2);
             ExpandedKemKey recipADk = ctqc.expandKemKey(suite, recipA);
             PreparedSigKey senderPrep = ctqc.prepareSigKey(suite, sender)) {

            assertTrue(!recipADk.hasCachedMatrixA(), "Java 17 ExpandedKemKey.hasCachedMatrixA() is false");

            // Authenticated object + 12-arg receipt verification (positive + wrong-recipient negative)
            byte[] env = ctqc.sealAuthenticatedObjectPrepared(suite, policy, recipA.ek(), senderPrep, pt, ctx);
            byte[] openedPlain = ctqc.openAuthenticatedObjectExpanded(suite, policy, recipADk, sender.vk(), env, ctx);
            assertArrayEquals(pt, openedPlain, "base Ctqc openAuthenticatedObjectExpanded");

            OpenedAuthenticatedObject withRcpt = ctqc.openAuthenticatedObjectExpandedWithReceipt(
                    suite, policy, recipADk, sender.vk(), env, ctx);
            assertArrayEquals(pt, withRcpt.plaintext(), "base Ctqc withReceipt plaintext");
            ctqc.verifySteReceipt(suite, policy, sender.vk(), recipA.ek(), pt, ctx, withRcpt.receipt());
            ctqc.verifySteReceipt(suite, policy, sender.vk(), recipA.ek(), pt, canonicalAad, withRcpt.receipt());

            assertCtaiStatus(
                    CtaiException.ERR_AUTHENTICATION_FAILED,
                    "base Ctqc verifySteReceipt rejects wrong recipient EK",
                    () -> ctqc.verifySteReceipt(suite, policy, sender.vk(), recipB.ek(), pt, ctx, withRcpt.receipt()));

            // StreamSealer + AtomicStreamOpener (positive + truncated negative + FFM-only stub)
            byte[] c0;
            byte[] c1;
            try (StreamSealer sealer = ctqc.createStreamSealer(suite, policy, recipA.ek(), canonicalAad)) {
                c0 = sealer.sealChunk("base17-part0|".getBytes(StandardCharsets.UTF_8), false);
                c1 = sealer.sealChunk("base17-part1".getBytes(StandardCharsets.UTF_8), true);
                assertThrows(UnsupportedOperationException.class, "Java 17 sealChunkInto throws UnsupportedOperationException",
                        () -> sealer.sealChunkInto(new byte[4], true, new byte[64]));
            }
            try (AtomicStreamOpener opener = AtomicStreamOpener.openExpanded(suite, policy, recipADk, ctx)) {
                assertTrue(!opener.pushChunk(c0), "base17 stream c0 not final");
                assertTrue(opener.pushChunk(c1), "base17 stream c1 is final");
                assertArrayEquals("base17-part0|base17-part1".getBytes(StandardCharsets.UTF_8),
                        opener.finishAndCommit(), "base17 atomic stream commit");
            }
            try (AtomicStreamOpener trunc = ctqc.atomicStreamOpenerNewExpanded(suite, policy, recipADk, ctx)) {
                assertTrue(!trunc.pushChunk(c0), "base17 trunc c0");
                assertCtaiStatus(
                        CtaiException.ERR_STREAM_STATE_VIOLATION,
                        "base17 truncated atomic stream rejected",
                        trunc::finishAndCommit);
            }

            // 0x01 SingleRecip: seal, inspectHeader, open, openExpanded, sealPrepared + negative checks
            Policy stePolicy = Policy.productionV1Compact(2, true);
            byte[] aad = "jni:single-multi:aad".getBytes(StandardCharsets.UTF_8);
            byte[] singleEnv = ctqc.seal(suite, stePolicy, recipA.ek(), sender, pt, aad);
            HeaderInfo singleHdr = ctqc.inspectHeader(singleEnv);
            assertTrue(singleHdr.suite() == suite, "base Ctqc inspectHeader suite");
            assertTrue(singleHdr.envelopeType() == EnvelopeType.SINGLE_RECIP, "base Ctqc inspectHeader type");
            assertTrue(singleHdr.hasAttachedSignature(), "base Ctqc inspectHeader attached sig");
            assertTrue(singleHdr.keyEpochUnsigned() == 2L, "base Ctqc inspectHeader keyEpoch");
            assertArrayEquals(pt, ctqc.open(suite, stePolicy, recipA, sender.vk(), singleEnv, aad),
                    "base Ctqc open(KemKeypair)");
            assertArrayEquals(pt, ctqc.openExpanded(recipADk, stePolicy, sender.vk(), singleEnv, aad),
                    "base Ctqc openExpanded(ExpandedKemKey)");

            byte[] unsignedEnv = ctqc.seal(suite, policy, recipA.ek(), pt, null);
            assertArrayEquals(pt, ctqc.open(suite, policy, recipA, unsignedEnv, null),
                    "base Ctqc unsigned open");
            assertArrayEquals(pt, ctqc.openExpanded(recipADk, policy, unsignedEnv, null),
                    "base Ctqc unsigned openExpanded");
            assertCtaiStatus(
                    CtaiException.ERR_POLICY_VIOLATION,
                    "base Ctqc open rejects unsigned downgrade under StE policy",
                    () -> ctqc.open(suite, stePolicy, recipA, sender.vk(), unsignedEnv, null));

            byte[] prepEnv = ctqc.sealPrepared(senderPrep, stePolicy, recipA.ek(), pt, aad);
            assertArrayEquals(pt, ctqc.openExpanded(recipADk, stePolicy, sender.vk(), prepEnv, aad),
                    "base Ctqc sealPrepared + openExpanded");

            // 0x02 MultiRecip: multiSeal, multiOpen, multiOpenExpanded, multiSealPrepared + outsider & empty check
            try (KemKeypair outsider = ctqc.kemKeygen(suite, 2);
                 ExpandedKemKey recipBDk = ctqc.expandKemKey(suite, recipB)) {
                byte[] multiEnv = ctqc.multiSeal(
                        suite, stePolicy, List.of(recipA.ek(), recipB.ek()), RecipientMode.ANONYMOUS, sender, pt, aad);
                HeaderInfo multiHdr = ctqc.inspectHeader(multiEnv);
                assertTrue(multiHdr.envelopeType() == EnvelopeType.MULTI_RECIP, "base Ctqc multiSeal header type");
                assertArrayEquals(pt, ctqc.multiOpen(suite, stePolicy, recipA, sender.vk(), multiEnv, aad),
                        "base Ctqc multiOpen recipient A");
                assertArrayEquals(pt, ctqc.multiOpenExpanded(recipBDk, stePolicy, sender.vk(), multiEnv, aad),
                        "base Ctqc multiOpenExpanded recipient B");
                assertCtaiStatus(
                        CtaiException.ERR_AUTHENTICATION_FAILED,
                        "base Ctqc multiOpen rejects outsider",
                        () -> ctqc.multiOpen(suite, stePolicy, outsider, sender.vk(), multiEnv, aad));
                assertCtaiStatus(
                        CtaiException.ERR_MALFORMED_HEADER,
                        "base Ctqc multiSeal rejects empty recipients",
                        () -> ctqc.multiSeal(suite, policy, List.of(), RecipientMode.ROUTING_HINT, pt, aad));

                byte[] multiPrepEnv = ctqc.multiSealPrepared(
                        senderPrep, stePolicy, List.of(recipA.ek(), recipB.ek()), RecipientMode.ROUTING_HINT, pt, aad);
                assertArrayEquals(pt, ctqc.multiOpenExpanded(recipADk, stePolicy, sender.vk(), multiPrepEnv, aad),
                        "base Ctqc multiSealPrepared + multiOpenExpanded");
            }

            // 0x03 sign + verify (attached & detached) + signPrepared + verifySignedFaultHardened
            byte[] signed = ctqc.sign(suite, policy, sender, pt, canonicalAad, false);
            byte[] verified = ctqc.verify(suite, policy, sender.vk(), signed, canonicalAad);
            assertArrayEquals(pt, verified, "base Ctqc sign + verify (attached)");
            byte[] verifiedFh = ctqc.verifySignedFaultHardened(suite, policy, sender.vk(), signed, canonicalAad);
            assertArrayEquals(pt, verifiedFh, "base Ctqc sign + verifySignedFaultHardened");

            byte[] detached = ctqc.signPrepared(senderPrep, policy, pt, aad, true);
            byte[] detOut = ctqc.verify(suite, policy, sender.vk(), detached, pt, aad);
            assertEquals(0, detOut.length, "base Ctqc signPrepared + verify (detached)");
            byte[] emptyDet = ctqc.sign(suite, policy, sender, new byte[0], null, true);
            assertEquals(0, ctqc.verify(suite, policy, sender.vk(), emptyDet, new byte[0], null).length,
                    "base Ctqc verify 0-byte detached message");

            // 0x04 stateful StreamOpener (KemKeypair + ExpandedKemKey) + truncation check + FFM-only openChunkInto
            try (StreamOpener opener = ctqc.createStreamOpener(suite, policy, recipA, canonicalAad)) {
                String reassembled = new String(opener.openChunk(c0), StandardCharsets.UTF_8)
                        + new String(opener.openChunk(c1), StandardCharsets.UTF_8);
                opener.finish();
                assertTrue("base17-part0|base17-part1".equals(reassembled), "base Ctqc StreamOpener reassembly");
                assertThrows(UnsupportedOperationException.class, "Java 17 openChunkInto throws UnsupportedOperationException",
                        () -> opener.openChunkInto(c0, new byte[64]));
            }
            try (StreamOpener expOpener = ctqc.streamOpenerNewExpanded(recipADk, policy, canonicalAad)) {
                String reassembled = new String(expOpener.openChunk(c0), StandardCharsets.UTF_8)
                        + new String(expOpener.openChunk(c1), StandardCharsets.UTF_8);
                expOpener.finish();
                assertTrue("base17-part0|base17-part1".equals(reassembled), "base Ctqc streamOpenerNewExpanded reassembly");
            }
            try (StreamOpener truncOpener = ctqc.createStreamOpener(suite, policy, recipA, canonicalAad)) {
                truncOpener.openChunk(c0);
                assertCtaiStatus(
                        CtaiException.ERR_STREAM_STATE_VIOLATION,
                        "base Ctqc StreamOpener premature finish rejected",
                        truncOpener::finish);
            }

            // Sovereign 0x0102 + Policy.PRODUCTION_V1_SOVEREIGN quick smoke on Java 17 JNI
            Policy sovPolicy = Policy.productionV1Sovereign(1, true);
            try (KemKeypair sovBob = ctqc.kemKeygen(Suite.SOVEREIGN_MAX_FRODO, 1);
                 SigKeypair sovAlice = ctqc.sigKeygen(Suite.SOVEREIGN_MAX_FRODO, 1)) {
                byte[] sovEnv = ctqc.seal(Suite.SOVEREIGN_MAX_FRODO, sovPolicy, sovBob.ek(), sovAlice, pt, aad);
                byte[] sovPt = ctqc.open(Suite.SOVEREIGN_MAX_FRODO, sovPolicy, sovBob, sovAlice.vk(), sovEnv, aad);
                assertArrayEquals(pt, sovPt, "base Ctqc 0x0102 PRODUCTION_V1_SOVEREIGN roundtrip");
            }

            // Java 22+ FFM-only APIs throw UnsupportedOperationException cleanly
            assertThrows(UnsupportedOperationException.class, "base Ctqc sessionInitiate requires Java 22+",
                    () -> ctqc.sessionInitiate(suite, policy, recipA.ek(), canonicalAad));
            assertThrows(UnsupportedOperationException.class, "base Ctqc merkleSignBatchPrepared requires Java 22+",
                    () -> ctqc.merkleSignBatchPrepared(suite, policy, senderPrep, List.of(pt), canonicalAad));
            assertThrows(UnsupportedOperationException.class, "base Ctqc openBatchExpanded requires Java 22+",
                    () -> ctqc.openBatchExpanded(recipADk, policy, List.of(env), null));
            assertThrows(UnsupportedOperationException.class, "base Ctqc verifyBatch requires Java 22+",
                    () -> ctqc.verifyBatch(suite, policy, sender.vk(), List.of(signed), null));
        }
    }

    private static void testGcCleanerStress(CtqcJniBridge bridge) {
        int suite = CtqcJniBridge.SUITE_INTEROP_XWING;
        int policy = CtqcJniBridge.POLICY_PRODUCTION_V1_COMPACT;
        byte[] aad = bridge.encodeCanonicalContext(
                CtqcJniBridge.CTX_SCHEMA_STANDARD_OBJECT_V1, 1, standardObjectEntries("tenant-gc", "gc-1"));
        byte[] pt = "gc-reachability-stress-payload".getBytes(StandardCharsets.UTF_8);

        List<WeakReference<Object>> refs = new ArrayList<>();
        for (int i = 0; i < 16; i++) {
            CtqcJniBridge.Keypair kp = bridge.kemKeygen(suite, 2);
            CtqcJniBridge.Keypair sp = bridge.sigKeygen(suite, 2);
            CtqcJniBridge.ExpandedKemKeyHandle dk = bridge.expandKemKey(kp);
            CtqcJniBridge.PreparedSigKeyHandle prep = bridge.prepareSigKey(sp);
            CtqcJniBridge.StreamSealerHandle sealer =
                    bridge.streamSealerNew(suite, policy, 2, false, kp.publicKey(), aad);
            CtqcJniBridge.AtomicStreamOpenerHandle opener =
                    bridge.atomicStreamOpenerNewExpanded(suite, policy, 2, false, dk, aad, 0L);

            byte[] env = bridge.sealAuthenticatedObjectPrepared(
                    suite, policy, 2, false, kp.publicKey(), prep, pt, aad);
            byte[] opened = bridge.openAuthenticatedObjectExpanded(
                    suite, policy, 2, false, dk, sp.publicKey(), env, aad);
            assertArrayEquals(pt, opened, "GC stress auth object roundtrip #" + i);

            byte[] chunk = sealer.sealChunk(pt, true);
            assertTrue(opener.pushChunk(chunk), "GC stress final chunk #" + i);
            assertArrayEquals(pt, opener.finishAndCommit(), "GC stress stream commit #" + i);

            // Intentionally leave handles unclosed so Cleaner runs native free asynchronously on GC
            refs.add(new WeakReference<>(kp));
            refs.add(new WeakReference<>(sp));
            refs.add(new WeakReference<>(dk));
            refs.add(new WeakReference<>(prep));
            refs.add(new WeakReference<>(sealer));
            refs.add(new WeakReference<>(opener));

            if ((i & 3) == 3) {
                System.gc();
            }
        }

        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (System.nanoTime() < deadline) {
            System.gc();
            boolean anyAlive = false;
            for (WeakReference<Object> ref : refs) {
                if (ref.get() != null) {
                    anyAlive = true;
                    break;
                }
            }
            if (!anyAlive) {
                break;
            }
            try {
                Thread.sleep(20);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        int remaining = 0;
        for (WeakReference<Object> ref : refs) {
            if (ref.get() != null) {
                remaining++;
            }
        }
        assertEquals(0, remaining, "All unclosed JNI handles must be GC-collectible without leaks or Cleaner crashes");
    }

    private static boolean isAllZero(byte[] bytes) {
        for (byte b : bytes) {
            if (b != 0) {
                return false;
            }
        }
        return true;
    }

    private static void assertCtaiStatus(int expectedStatus, String label, Runnable action) {
        try {
            action.run();
        } catch (CtaiException ex) {
            if (ex.statusCode() != expectedStatus) {
                throw new AssertionError(
                        label + ": expected status " + expectedStatus + ", got " + ex.statusCode()
                                + " (" + ex.getMessage() + ")", ex);
            }
            return;
        }
        throw new AssertionError(label + ": expected CtaiException(" + expectedStatus + "), but succeeded");
    }

    private static void assertJniStatus(int expectedStatus, String label, Runnable action) {
        try {
            action.run();
        } catch (CtqcJniBridge.StatusException ex) {
            if (ex.statusCode() != expectedStatus) {
                throw new AssertionError(
                        label + ": expected status " + expectedStatus + ", got " + ex.statusCode()
                                + " (" + ex.getMessage() + ")", ex);
            }
            return;
        }
        throw new AssertionError(label + ": expected StatusException(" + expectedStatus + "), but succeeded");
    }

    private static void assertThrows(Class<? extends Throwable> expectedType, String label, Runnable action) {
        try {
            action.run();
        } catch (Throwable t) {
            if (!expectedType.isInstance(t)) {
                throw new AssertionError(label + ": expected " + expectedType.getName() + ", got " + t, t);
            }
            return;
        }
        throw new AssertionError(label + ": expected " + expectedType.getName() + ", but succeeded");
    }

    private static void assertTrue(boolean cond, String message) {
        if (!cond) {
            throw new AssertionError(message);
        }
    }

    private static void assertEquals(int expected, int actual, String message) {
        if (expected != actual) {
            throw new AssertionError(message + ": expected <" + expected + ">, got <" + actual + ">");
        }
    }

    private static void assertArrayEquals(byte[] expected, byte[] actual, String message) {
        if (!Arrays.equals(expected, actual)) {
            throw new AssertionError(message + ": byte arrays differ (expected len="
                    + expected.length + ", actual len=" + actual.length + ")");
        }
    }
}
