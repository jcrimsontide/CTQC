import ai.crimsontide.ctai.AtomicStreamOpener;
import ai.crimsontide.ctai.BatchOpenResult;
import ai.crimsontide.ctai.CtaiException;
import ai.crimsontide.ctai.Ctqc;
import ai.crimsontide.ctai.CtqcRuntimeInfo;
import ai.crimsontide.ctai.EnvelopeType;
import ai.crimsontide.ctai.ExpandedKemKey;
import ai.crimsontide.ctai.ExpectedContext;
import ai.crimsontide.ctai.HeaderInfo;
import ai.crimsontide.ctai.KemKeypair;
import ai.crimsontide.ctai.MerkleBatch;
import ai.crimsontide.ctai.OpenedAuthenticatedObject;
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
import ai.crimsontide.ctai.Status;
import ai.crimsontide.ctai.StreamOpener;
import ai.crimsontide.ctai.StreamSealer;
import ai.crimsontide.ctai.Suite;
import ai.crimsontide.ctai.VerifiedMerkleRoot;

import java.io.IOException;
import java.lang.ref.WeakReference;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.AbstractList;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Stream;

/**
 * Comprehensive verification suite for the Java 22–25 FFM bindings of {@code ctai_ffi}.
 *
 * <p>Run with:
 * <pre>{@code
 * java --enable-native-access=ALL-UNNAMED -cp target/java-classes CtaiTest
 * }</pre>
 */
public final class CtaiTest {

    private static int passed = 0;

    private CtaiTest() {
    }

    public static void main(String[] args) throws Exception {
        Ctqc ctai = Ctqc.load();
        System.out.println("Testing CTQC Java 22-25 FFM bindings (ctai-ffi v" + ctai.version() + ")");

        run("version, status messages, and explicit Path loading", () -> testVersionStatusAndLoading(ctai));
        run("thread-safe Ctqc.load() and classpath META-INF/native extraction", () -> testConcurrentLoadAndClasspathExtraction(ctai));
        run("all 8 suites 0x01 SingleRecip StE, tampered AAD, unsigned downgrade, empty slices", () -> testAllSuitesSingleRecip(ctai));
        run("direct KemKeypair/SigKeypair overloads, closed rejection, and concurrent seed/close", () -> testKeypairDirectOverloadsAndCloseRace(ctai));
        run("policy anti-downgrade, negative epochs, unsigned epochs, and multiSeal bounds", () -> testPolicyAndExpiredEpoch(ctai));
        run("0x02 MultiRecip RoutingHint & Anonymous + outsider rejection + 0x0301 forbidden", () -> testMultiRecipient(ctai));
        run("0x03 Signed attached & detached (including 0-byte detached message)", () -> testSignedEnvelopes(ctai));
        run("0x04 StreamChunk sequential, premature finish, reorder/replay, tamper, post-final", () -> testStreaming(ctai));
        run("inspectHeader malformed input and boundary validation", () -> testHeaderAndInputValidation(ctai));
        run("AutoCloseable seed zeroization, Cleaner fallback, and stream handle lifecycle", () -> testAutoCloseableZeroizationAndCleaners(ctai));
        run("inspectHeader off-heap scratch path across small, large, and malformed envelopes", () -> testInspectHeaderScratchPath(ctai));
        run("ExpandedKemKey (standard + cached Matrix A 0x0102) & PreparedSigKey single/multi/sign", () -> testExpandedAndPreparedKeys(ctai));
        run("ExpandedKemKey & PreparedSigKey lifecycle, Cleaners, and concurrent reader/close race", () -> testCachedKeyLifecycleAndConcurrency(ctai));
        run("streamOpenerNewExpanded (closing ExpandedKemKey before chunk 0) & policy guards", () -> testStreamOpenerExpanded(ctai));
        run("sealChunkInto & openChunkInto (scratch fast-path, >64 KiB spill, aliasing, requiredLength)", () -> testStreamChunkInto(ctai));
        run("openBatchExpanded & verifyBatch (mixed valid/tampered, attached/detached, edge cases)", () -> testBatchOperations(ctai));
        run("openBatchExpanded & verifyBatch defensive snapshot against concurrent List shrinking", () -> testBatchDefensiveSnapshot(ctai));
        run("0x0112/0x0113/0x0114 suites, SOVEREIGN_STREAM_HFT policy, and FrodoKEM cached Matrix A", () -> testTurboAndAegisSuitesAndMatrixACache(ctai));
        run("virtual-thread streaming, scratch isolation, and BUFFER_TOO_SMALL retry", () -> testVirtualThreadStreaming(ctai));
        run("0x05 SessionChannel across 0x0102/0x0112/0x0113/0x0114(MatrixA)/0x0201, Into buffers, Key Phase", () -> testSessionChannelSuitesIntoAndKeyPhase(ctai));
        run("0x05 SessionChannel initiator-owned PQ PCS rekey, cancel, responder rejection & lifecycle", () -> testSessionChannelPqRekeyAndLifecycle(ctai));
        run("0x05 SessionChannel virtual-thread concurrency and StampedLock close race", () -> testSessionChannelVirtualThreadConcurrency(ctai));
        run("0x07 MerkleBatchSigned (0x0102 & 0x0201, 32 leaves, proof verify, tamper & range checks)", () -> testMerkleBatchSigned(ctai));
        run("0x07 MerkleBatchSigned defensive List snapshot, concurrent close race & Cleaners", () -> testMerkleDefensiveSnapshotAndLifecycle(ctai));
        run("ctqc.prod.v1 allowlist presets (PRODUCTION_V1_SOVEREIGN/COMPACT/ANY) across 0x01-0x04, 0x05, 0x07", () -> testProductionV1AllowlistPresets(ctai));
        run("CTAI-CTX-v1 canonical context encoding, schemas, order-independence & validation", () -> testCanonicalContextEncoding(ctai));
        run("Authenticated Objects & StE non-repudiation receipts across 0x0102/0x0201 prod v1 policies", () -> testAuthenticatedObjectsAndReceipts(ctai));
        run("AtomicStreamOpener complete-stream staging, truncation, poison, cap, lifecycle & Cleaners", () -> testAtomicStreamOpener(ctai));
        run("verifySignedFaultHardened attached/detached, tamper & policy checks across 0x0102/0x0201", () -> testVerifySignedFaultHardened(ctai));
        run("CtqcRuntimeInfo & surgical critical(false) downcalls under virtual-thread + GC stress", () -> testRuntimeInfoAndCriticalDowncallGcStress(ctai));

        System.out.println("ALL " + passed + " TEST SUITES PASSED.");
    }

    private static void run(String name, Runnable body) {
        body.run();
        passed++;
        System.out.println("  [PASS] " + name);
    }

    private static void testVersionStatusAndLoading(Ctqc ctai) {
        String ver = ctai.version();
        assertTrue(ver != null && !ver.isEmpty(), "version must be non-empty");

        for (Status s : Status.values()) {
            String msg = ctai.statusMessage(s.code());
            assertTrue(msg != null && !msg.isBlank(), "statusMessage(" + s.code() + ") must be non-blank");
        }
        String unknown = ctai.statusMessage(-999);
        assertTrue(unknown != null && !unknown.isBlank(), "unknown status message must be non-blank");

        Path explicitLib = findExistingReleaseLib();
        assertTrue(explicitLib != null, "Expected compiled ctai_ffi library in target/release");
        Ctqc explicit = Ctqc.load(explicitLib);
        assertEquals(ver, explicit.version(), "explicit Path load version matches default load");
    }

    private static void testConcurrentLoadAndClasspathExtraction(Ctqc expectedInstance) {
        // 1. Concurrent Ctqc.load() calls return the exact same singleton
        int threads = 8;
        CountDownLatch start = new CountDownLatch(1);
        List<Callable<Ctqc>> tasks = new ArrayList<>();
        for (int i = 0; i < threads; i++) {
            tasks.add(() -> {
                start.await();
                return Ctqc.load();
            });
        }
        try (ExecutorService pool = Executors.newFixedThreadPool(threads)) {
            List<Future<Ctqc>> futures = new ArrayList<>();
            for (Callable<Ctqc> task : tasks) {
                futures.add(pool.submit(task));
            }
            start.countDown();
            for (Future<Ctqc> future : futures) {
                Ctqc got = future.get(10, TimeUnit.SECONDS);
                assertTrue(got == expectedInstance, "concurrent load() returned different instance");
            }
        } catch (Exception e) {
            throw new AssertionError("Concurrent load() test failed", e);
        }

        // 2. Classpath META-INF/native/<os>-<arch>/<libname> extraction in an isolated ClassLoader
        String prop = System.getProperty(Ctqc.LIBRARY_PATH_PROPERTY);
        String env = System.getenv(Ctqc.LIBRARY_PATH_ENV);
        if ((prop == null || prop.isBlank()) && (env == null || env.isBlank())) {
            Path releaseLib = findExistingReleaseLib();
            assertTrue(releaseLib != null, "Expected compiled ctai_ffi library in target/release");
            String libName = releaseLib.getFileName().toString();
            String resourceSubpath = "META-INF/native/" + normalizedOs() + "-" + normalizedArch() + "/" + libName;

            Path tempDir = null;
            try {
                tempDir = Files.createTempDirectory("ctai-classpath-test-");
                Path bundledTarget = tempDir.resolve(resourceSubpath);
                Files.createDirectories(bundledTarget.getParent());
                Files.copy(releaseLib, bundledTarget);

                URL classesUrl = Ctqc.class.getProtectionDomain().getCodeSource().getLocation();
                URL[] urls = new URL[]{tempDir.toUri().toURL(), classesUrl};
                try (URLClassLoader isolated = new URLClassLoader(urls, ClassLoader.getPlatformClassLoader())) {
                    Class<?> cls = Class.forName("ai.crimsontide.ctai.Ctqc", true, isolated);
                    Method loadMethod = cls.getMethod("load");
                    Method versionMethod = cls.getMethod("version");
                    Object instance = loadMethod.invoke(null);
                    String loadedVer = (String) versionMethod.invoke(instance);
                    assertEquals(expectedInstance.version(), loadedVer, "classpath extracted library version");
                }
            } catch (Exception e) {
                throw new AssertionError("Classpath native-lib extraction test failed", e);
            } finally {
                if (tempDir != null) {
                    deleteRecursivelyQuietly(tempDir);
                }
            }
        }
    }

    private static void testKeypairDirectOverloadsAndCloseRace(Ctqc ctai) {
        Policy pol = Policy.interopXwing(1, true);
        Policy unsignedPol = Policy.interopXwing(1, false);
        byte[] pt = "direct-overload-payload".getBytes(StandardCharsets.UTF_8);
        byte[] aad = "direct:aad".getBytes(StandardCharsets.UTF_8);

        try (KemKeypair bob = ctai.kemKeygen(Suite.INTEROP_XWING, 1);
             KemKeypair carlie = ctai.kemKeygen(Suite.INTEROP_XWING, 1);
             SigKeypair alice = ctai.sigKeygen(Suite.INTEROP_XWING, 1)) {
            assertEquals(1L, bob.epochUnsigned(), "KemKeypair.epochUnsigned()");
            assertEquals(1L, alice.epochUnsigned(), "SigKeypair.epochUnsigned()");

            byte[] env = ctai.seal(Suite.INTEROP_XWING, pol, bob.ek(), alice, pt, aad);
            byte[] dec = ctai.open(Suite.INTEROP_XWING, pol, bob, alice.vk(), env, aad);
            assertArrayEquals(pt, dec, "direct seal/open with Keypair");

            byte[] unsignedEnv = ctai.seal(Suite.INTEROP_XWING, unsignedPol, bob.ek(), (SigKeypair) null, pt, aad);
            byte[] unsignedDec = ctai.open(Suite.INTEROP_XWING, unsignedPol, bob, unsignedEnv, aad);
            assertArrayEquals(pt, unsignedDec, "direct open without expectedSenderVk");

            byte[] multiEnv = ctai.multiSeal(
                    Suite.INTEROP_XWING, pol, List.of(bob.ek(), carlie.ek()),
                    RecipientMode.ROUTING_HINT, alice, pt, aad);
            byte[] multiDec = ctai.multiOpen(Suite.INTEROP_XWING, pol, carlie, alice.vk(), multiEnv, aad);
            assertArrayEquals(pt, multiDec, "direct multiSeal/multiOpen");

            byte[] multiUnsigned = ctai.multiSeal(
                    Suite.INTEROP_XWING, unsignedPol, List.of(bob.ek()),
                    RecipientMode.ANONYMOUS, (SigKeypair) null, pt, aad);
            byte[] multiUnsignedDec = ctai.multiOpen(
                    Suite.INTEROP_XWING, unsignedPol, bob, multiUnsigned, aad);
            assertArrayEquals(pt, multiUnsignedDec, "direct multiOpen without expectedSenderVk");

            byte[] sigEnv = ctai.sign(Suite.INTEROP_XWING, unsignedPol, alice, pt, aad, false);
            byte[] verified = ctai.verify(Suite.INTEROP_XWING, unsignedPol, alice.vk(), sigEnv, aad);
            assertArrayEquals(pt, verified, "direct sign");

            byte[] c0;
            try (StreamSealer sealer = ctai.createStreamSealer(Suite.INTEROP_XWING, unsignedPol, bob.ek(), aad)) {
                c0 = sealer.sealChunk(pt, true);
            }
            try (StreamOpener opener = ctai.createStreamOpener(Suite.INTEROP_XWING, unsignedPol, bob, aad)) {
                assertArrayEquals(pt, opener.openChunk(c0), "direct createStreamOpener");
                opener.finish();
            }
        }

        // Closed keypairs passed to direct overloads must throw IllegalStateException
        KemKeypair closedKem = ctai.kemKeygen(Suite.INTEROP_XWING, 1);
        byte[] env = ctai.seal(Suite.INTEROP_XWING, unsignedPol, closedKem.ek(), pt, aad);
        closedKem.close();
        assertThrows(IllegalStateException.class, "open with closed KemKeypair",
                () -> ctai.open(Suite.INTEROP_XWING, unsignedPol, closedKem, env, aad));
        assertThrows(IllegalStateException.class, "multiOpen with closed KemKeypair",
                () -> ctai.multiOpen(Suite.INTEROP_XWING, unsignedPol, closedKem, env, aad));
        assertThrows(IllegalStateException.class, "createStreamOpener with closed KemKeypair",
                () -> ctai.createStreamOpener(Suite.INTEROP_XWING, unsignedPol, closedKem, aad));

        SigKeypair closedSig = ctai.sigKeygen(Suite.INTEROP_XWING, 1);
        byte[] bobEk;
        try (KemKeypair tmp = ctai.kemKeygen(Suite.INTEROP_XWING, 1)) {
            bobEk = tmp.ek();
        }
        closedSig.close();
        assertThrows(IllegalStateException.class, "seal with closed SigKeypair",
                () -> ctai.seal(Suite.INTEROP_XWING, pol, bobEk, closedSig, pt, aad));
        assertThrows(IllegalStateException.class, "multiSeal with closed SigKeypair",
                () -> ctai.multiSeal(Suite.INTEROP_XWING, pol, List.of(bobEk), RecipientMode.ANONYMOUS, closedSig, pt, aad));
        assertThrows(IllegalStateException.class, "sign with closed SigKeypair",
                () -> ctai.sign(Suite.INTEROP_XWING, unsignedPol, closedSig, pt, aad, false));

        // Concurrent open() vs close() must never decrypt with half-zeroed seed
        for (int iter = 0; iter < 16; iter++) {
            KemKeypair racing = ctai.kemKeygen(Suite.INTEROP_XWING, 1);
            byte[] iterEnv = ctai.seal(Suite.INTEROP_XWING, unsignedPol, racing.ek(), pt, aad);
            CountDownLatch gate = new CountDownLatch(1);
            try (ExecutorService pool = Executors.newFixedThreadPool(2)) {
                Future<byte[]> openerFuture = pool.submit(() -> {
                    gate.await();
                    return ctai.open(Suite.INTEROP_XWING, unsignedPol, racing, iterEnv, aad);
                });
                Future<Void> closerFuture = pool.submit(() -> {
                    gate.await();
                    racing.close();
                    return null;
                });
                gate.countDown();
                closerFuture.get(5, TimeUnit.SECONDS);
                try {
                    byte[] got = openerFuture.get(5, TimeUnit.SECONDS);
                    assertArrayEquals(pt, got, "concurrent open either succeeds with exact plaintext");
                } catch (Exception ex) {
                    Throwable cause = ex.getCause();
                    assertTrue(cause instanceof IllegalStateException,
                            "concurrent open after close must throw IllegalStateException, got " + cause);
                }
            } catch (Exception e) {
                throw new AssertionError("Concurrent keypair open/close race test failed", e);
            }
        }
    }

    private static void testAllSuitesSingleRecip(Ctqc ctai) {
        record SuiteCase(Suite suite, Policy.Preset preset, String label) {
        }

        List<SuiteCase> cases = List.of(
                new SuiteCase(Suite.SOVEREIGN_MAX_FRODO, Policy.Preset.SOVEREIGN_MAX, "0x0102"),
                new SuiteCase(Suite.SOVEREIGN_MAX_HQC, Policy.Preset.SOVEREIGN_MAX_NON_LATTICE, "0x0101"),
                new SuiteCase(Suite.SOVEREIGN_BALANCED, Policy.Preset.SOVEREIGN_BALANCED_NON_MRAE, "0x0103"),
                new SuiteCase(Suite.SOVEREIGN_TURBO_MRAE, Policy.Preset.SOVEREIGN_MAX, "0x0112"),
                new SuiteCase(Suite.SOVEREIGN_TURBO_SW_MRAE, Policy.Preset.SOVEREIGN_MAX, "0x0113"),
                new SuiteCase(Suite.SOVEREIGN_STREAM_AEGIS, Policy.Preset.SOVEREIGN_STREAM_HFT, "0x0114"),
                new SuiteCase(Suite.INTEROP_XWING, Policy.Preset.INTEROP_XWING, "0x0201"),
                new SuiteCase(Suite.CNSA2_STRICT, Policy.Preset.CNSA2_STRICT_OPT_IN, "0x0301")
        );

        for (SuiteCase sc : cases) {
            Policy stePolicy = Policy.of(sc.preset(), 3, true);
            Policy unsignedPolicy = Policy.of(sc.preset(), 3, false);

            try (KemKeypair bob = ctai.kemKeygen(sc.suite(), 3);
                 SigKeypair alice = ctai.sigKeygen(sc.suite(), 3);
                 SigKeypair eve = ctai.sigKeygen(sc.suite(), 3)) {

                assertEquals(Ctqc.SEED_BYTES, bob.seed().length, sc.label() + " KEM seed length");
                assertEquals(Ctqc.SEED_BYTES, alice.seed().length, sc.label() + " Sig seed length");

                byte[] pt = ("suite-" + sc.label() + "-confidential-payload").getBytes(StandardCharsets.UTF_8);
                byte[] aad = ("aad-" + sc.label()).getBytes(StandardCharsets.UTF_8);

                byte[] env = ctai.seal(sc.suite(), stePolicy, bob.ek(), alice.seed(), alice.epoch(), pt, aad);

                HeaderInfo hdr = ctai.inspectHeader(env);
                assertEquals(sc.suite(), hdr.suite(), sc.label() + " header suite");
                assertEquals(EnvelopeType.SINGLE_RECIP, hdr.envelopeType(), sc.label() + " header type");
                assertEquals(HeaderInfo.FLAG_ATTACHED_SIG, hdr.flags(), sc.label() + " header flags");
                assertTrue(hdr.hasAttachedSignature(), sc.label() + " hasAttachedSignature");
                assertEquals(3, hdr.keyEpoch(), sc.label() + " header epoch");

                byte[] opened = ctai.open(sc.suite(), stePolicy, bob.seed(), bob.epoch(), alice.vk(), env, aad);
                assertArrayEquals(pt, opened, sc.label() + " StE roundtrip");

                // Tampered AAD must fail with AUTHENTICATION_FAILED (-1)
                byte[] badAad = "tampered-aad".getBytes(StandardCharsets.UTF_8);
                assertCtaiStatus(
                        CtaiException.ERR_AUTHENTICATION_FAILED,
                        sc.label() + " tampered AAD",
                        () -> ctai.open(sc.suite(), stePolicy, bob.seed(), bob.epoch(), alice.vk(), env, badAad));

                // Wrong sender verifying key must fail with AUTHENTICATION_FAILED (-1)
                assertCtaiStatus(
                        CtaiException.ERR_AUTHENTICATION_FAILED,
                        sc.label() + " wrong sender VK",
                        () -> ctai.open(sc.suite(), stePolicy, bob.seed(), bob.epoch(), eve.vk(), env, aad));

                // Unsigned envelope downgrade must be rejected when StE or expectedSenderVk is requested
                byte[] unsignedEnv = ctai.seal(sc.suite(), unsignedPolicy, bob.ek(), pt, aad);
                HeaderInfo unsignedHdr = ctai.inspectHeader(unsignedEnv);
                assertEquals(HeaderInfo.FLAG_NONE, unsignedHdr.flags(), sc.label() + " unsigned flags");

                assertCtaiStatus(
                        CtaiException.ERR_POLICY_VIOLATION,
                        sc.label() + " unsigned downgrade with requireSenderSignature=true",
                        () -> ctai.open(sc.suite(), stePolicy, bob.seed(), bob.epoch(), alice.vk(), unsignedEnv, aad));

                assertCtaiStatus(
                        CtaiException.ERR_POLICY_VIOLATION,
                        sc.label() + " unsigned downgrade with expectedSenderVk present",
                        () -> ctai.open(sc.suite(), unsignedPolicy, bob.seed(), bob.epoch(), alice.vk(), unsignedEnv, aad));

                // Empty plaintext + null/empty AAD edge case (NULL, 0)
                byte[] emptyEnv = ctai.seal(sc.suite(), unsignedPolicy, bob.ek(), new byte[0], null);
                byte[] emptyOut = ctai.open(sc.suite(), unsignedPolicy, bob.seed(), bob.epoch(), emptyEnv, new byte[0]);
                assertEquals(0, emptyOut.length, sc.label() + " empty plaintext roundtrip");
            }
        }
    }

    private static void testPolicyAndExpiredEpoch(Ctqc ctai) {
        assertEquals(1, Policy.DEFAULT.minKeyEpoch(), "Policy.DEFAULT minKeyEpoch is 1");
        assertEquals(1, Policy.SOVEREIGN_MAX.minKeyEpoch(), "Policy.SOVEREIGN_MAX minKeyEpoch is 1");
        assertEquals(1, Policy.sovereignMax().minKeyEpoch(), "Policy.sovereignMax() minKeyEpoch is 1");
        assertEquals(1, Policy.of(Policy.Preset.SOVEREIGN_MAX).minKeyEpoch(), "Policy.of(preset) minKeyEpoch is 1");
        assertEquals(1, Policy.INTEROP_XWING.minKeyEpoch(), "Policy.INTEROP_XWING minKeyEpoch is 1");
        assertEquals(1, Policy.CNSA2_STRICT_OPT_IN.minKeyEpoch(), "Policy.CNSA2_STRICT_OPT_IN minKeyEpoch is 1");
        assertEquals(1, Policy.SOVEREIGN_BALANCED_NON_MRAE.minKeyEpoch(), "Policy.SOVEREIGN_BALANCED_NON_MRAE minKeyEpoch is 1");

        byte[] payload = "blocked".getBytes(StandardCharsets.UTF_8);

        try (KemKeypair epoch1 = ctai.kemKeygen(Suite.SOVEREIGN_MAX_FRODO, 1)) {
            assertCtaiStatus(
                    CtaiException.ERR_KEY_EPOCH_EXPIRED,
                    "Policy.sovereignMax(2, false) rejects epoch 1 key",
                    () -> ctai.seal(Suite.SOVEREIGN_MAX_FRODO, Policy.sovereignMax(2, false), epoch1.ek(), payload, null));
        }

        for (Suite downgraded : List.of(Suite.INTEROP_XWING, Suite.CNSA2_STRICT, Suite.SOVEREIGN_BALANCED)) {
            try (KemKeypair bob = ctai.kemKeygen(downgraded, 1)) {
                assertCtaiStatus(
                        CtaiException.ERR_POLICY_VIOLATION,
                        "SOVEREIGN_MAX rejects " + downgraded,
                        () -> ctai.seal(downgraded, Policy.SOVEREIGN_MAX, bob.ek(), payload, null));
            }
        }

        try (KemKeypair frodoBob = ctai.kemKeygen(Suite.SOVEREIGN_MAX_FRODO, 1)) {
            assertCtaiStatus(
                    CtaiException.ERR_POLICY_VIOLATION,
                    "SOVEREIGN_MAX_NON_LATTICE rejects 0x0102",
                    () -> ctai.seal(Suite.SOVEREIGN_MAX_FRODO, Policy.SOVEREIGN_MAX_NON_LATTICE, frodoBob.ek(), payload, null));
        }

        try (KemKeypair retired = ctai.kemKeygen(Suite.INTEROP_XWING, 4)) {
            Policy epoch5Policy = Policy.interopXwing(5, false);
            Policy epoch4Policy = Policy.interopXwing(4, false);

            assertCtaiStatus(
                    CtaiException.ERR_KEY_EPOCH_EXPIRED,
                    "Retired EK rejected on seal",
                    () -> ctai.seal(Suite.INTEROP_XWING, epoch5Policy, retired.ek(), payload, null));

            byte[] envEpoch4 = ctai.seal(Suite.INTEROP_XWING, epoch4Policy, retired.ek(), payload, null);
            assertCtaiStatus(
                    CtaiException.ERR_KEY_EPOCH_EXPIRED,
                    "Retired envelope rejected on open",
                    () -> ctai.open(Suite.INTEROP_XWING, epoch5Policy, retired.seed(), retired.epoch(), envEpoch4, null));
        }

        // Negative Policy.minKeyEpoch and negative epoch validation
        assertThrows(IllegalArgumentException.class, "negative Policy minKeyEpoch throws",
                () -> Policy.interopXwing(-1, false));
        assertThrows(IllegalArgumentException.class, "negative kemKeygen epoch throws",
                () -> ctai.kemKeygen(Suite.INTEROP_XWING, -1));
        assertThrows(IllegalArgumentException.class, "negative sigKeygen epoch throws",
                () -> ctai.sigKeygen(Suite.INTEROP_XWING, -1));

        try (KemKeypair kp = ctai.kemKeygen(Suite.INTEROP_XWING, 1);
             SigKeypair skp = ctai.sigKeygen(Suite.INTEROP_XWING, 1)) {
            byte[] env = ctai.seal(Suite.INTEROP_XWING, Policy.INTEROP_XWING, kp.ek(), payload, null);
            assertThrows(IllegalArgumentException.class, "negative seal senderEpoch throws",
                    () -> ctai.seal(Suite.INTEROP_XWING, Policy.INTEROP_XWING, kp.ek(), skp.seed(), -1, payload, null));
            assertThrows(IllegalArgumentException.class, "negative open recipientEpoch throws",
                    () -> ctai.open(Suite.INTEROP_XWING, Policy.INTEROP_XWING, kp.seed(), -1, env, null));
            assertThrows(IllegalArgumentException.class, "negative multiSeal senderEpoch throws",
                    () -> ctai.multiSeal(Suite.INTEROP_XWING, Policy.INTEROP_XWING, List.of(kp.ek()),
                            RecipientMode.ANONYMOUS, skp.seed(), -1, payload, null));
            assertThrows(IllegalArgumentException.class, "negative multiOpen recipientEpoch throws",
                    () -> ctai.multiOpen(Suite.INTEROP_XWING, Policy.INTEROP_XWING, kp.seed(), -1, env, null));
            assertThrows(IllegalArgumentException.class, "negative sign senderEpoch throws",
                    () -> ctai.sign(Suite.INTEROP_XWING, Policy.INTEROP_XWING, skp.seed(), -1, payload, null, false));
            assertThrows(IllegalArgumentException.class, "negative createStreamOpener recipientEpoch throws",
                    () -> ctai.createStreamOpener(Suite.INTEROP_XWING, Policy.INTEROP_XWING, kp.seed(), -1, null));

            // multiSeal > 64 recipients early-check and empty list check
            List<byte[]> tooMany = new ArrayList<>(65);
            for (int i = 0; i < 65; i++) {
                tooMany.add(kp.ek());
            }
            assertCtaiStatus(
                    CtaiException.ERR_MALFORMED_HEADER,
                    "multiSeal > 64 recipients rejected with ERR_MALFORMED_HEADER",
                    () -> ctai.multiSeal(Suite.INTEROP_XWING, Policy.INTEROP_XWING, tooMany,
                            RecipientMode.ANONYMOUS, payload, null));
            assertCtaiStatus(
                    CtaiException.ERR_MALFORMED_HEADER,
                    "multiSeal empty recipient list rejected with ERR_MALFORMED_HEADER",
                    () -> ctai.multiSeal(Suite.INTEROP_XWING, Policy.INTEROP_XWING, List.of(),
                            RecipientMode.ANONYMOUS, payload, null));

            // Empty 0-byte required key slices reject with ERR_MALFORMED_HEADER (not ERR_NULL_POINTER)
            assertCtaiStatus(
                    CtaiException.ERR_MALFORMED_HEADER,
                    "seal with new byte[0] EK rejects with ERR_MALFORMED_HEADER",
                    () -> ctai.seal(Suite.INTEROP_XWING, Policy.INTEROP_XWING, new byte[0], payload, null));
            assertCtaiStatus(
                    CtaiException.ERR_MALFORMED_HEADER,
                    "verify with new byte[0] VK rejects with ERR_MALFORMED_HEADER",
                    () -> ctai.verify(Suite.INTEROP_XWING, Policy.INTEROP_XWING, new byte[0], env, null));
        }

        // Unsigned 32-bit HeaderInfo.keyEpochUnsigned()
        HeaderInfo highEpoch = new HeaderInfo(Suite.INTEROP_XWING, EnvelopeType.SINGLE_RECIP, 0, -1);
        assertTrue(highEpoch.keyEpochUnsigned() == 0xFFFFFFFFL, "keyEpochUnsigned handles high uint32 bit");
    }

    private static void testMultiRecipient(Ctqc ctai) {
        Suite suite = Suite.SOVEREIGN_MAX_FRODO;
        Policy stePolicy = Policy.sovereignMax(2, true);
        byte[] payload = "multi-recipient-secret-directive".getBytes(StandardCharsets.UTF_8);
        byte[] aad = "multi:aad:v1".getBytes(StandardCharsets.UTF_8);
        byte[] badAad = "multi:aad:tampered".getBytes(StandardCharsets.UTF_8);

        try (KemKeypair alice = ctai.kemKeygen(suite, 2);
             KemKeypair bob = ctai.kemKeygen(suite, 2);
             KemKeypair charlie = ctai.kemKeygen(suite, 2);
             KemKeypair eve = ctai.kemKeygen(suite, 2);
             SigKeypair sender = ctai.sigKeygen(suite, 2)) {

            for (RecipientMode mode : RecipientMode.values()) {
                byte[] env = ctai.multiSeal(
                        suite,
                        stePolicy,
                        List.of(alice.ek(), bob.ek(), charlie.ek()),
                        mode,
                        sender.seed(),
                        sender.epoch(),
                        payload,
                        aad);

                HeaderInfo hdr = ctai.inspectHeader(env);
                assertEquals(suite, hdr.suite(), "multiSeal suite");
                assertEquals(EnvelopeType.MULTI_RECIP, hdr.envelopeType(), "multiSeal type");
                assertEquals(HeaderInfo.FLAG_ATTACHED_SIG, hdr.flags(), "multiSeal flags");
                assertEquals(2, hdr.keyEpoch(), "multiSeal epoch");

                for (KemKeypair recipient : List.of(alice, bob, charlie)) {
                    byte[] opened = ctai.multiOpen(
                            suite,
                            stePolicy,
                            recipient.seed(),
                            recipient.epoch(),
                            sender.vk(),
                            env,
                            aad);
                    assertArrayEquals(payload, opened, "multiOpen mode=" + mode);
                }

                assertCtaiStatus(
                        CtaiException.ERR_AUTHENTICATION_FAILED,
                        "MultiRecip mode=" + mode + " rejects outsider Eve",
                        () -> ctai.multiOpen(suite, stePolicy, eve.seed(), eve.epoch(), sender.vk(), env, aad));

                assertCtaiStatus(
                        CtaiException.ERR_AUTHENTICATION_FAILED,
                        "MultiRecip mode=" + mode + " rejects tampered AAD",
                        () -> ctai.multiOpen(suite, stePolicy, bob.seed(), bob.epoch(), sender.vk(), env, badAad));
            }
        }

        try (KemKeypair cnsaBob = ctai.kemKeygen(Suite.CNSA2_STRICT, 1)) {
            assertCtaiStatus(
                    CtaiException.ERR_POLICY_VIOLATION,
                    "0x0301 CNSA2_STRICT forbids MultiRecip",
                    () -> ctai.multiSeal(
                            Suite.CNSA2_STRICT,
                            Policy.cnsa2StrictOptIn(1, false),
                            List.of(cnsaBob.ek()),
                            RecipientMode.ROUTING_HINT,
                            "forbidden".getBytes(StandardCharsets.UTF_8),
                            null));
        }
    }

    private static void testSignedEnvelopes(Ctqc ctai) {
        Suite suite = Suite.INTEROP_XWING;
        Policy policy = Policy.interopXwing(5, false);
        byte[] message = "signed-software-manifest-v2".getBytes(StandardCharsets.UTF_8);
        byte[] aad = "channel:manifest".getBytes(StandardCharsets.UTF_8);
        byte[] badAad = "wrong-aad".getBytes(StandardCharsets.UTF_8);

        try (SigKeypair signer = ctai.sigKeygen(suite, 5)) {
            // Attached
            byte[] attached = ctai.sign(suite, policy, signer.seed(), signer.epoch(), message, aad, false);
            HeaderInfo attHdr = ctai.inspectHeader(attached);
            assertEquals(EnvelopeType.SIGNED, attHdr.envelopeType(), "attached signed type");
            assertEquals(HeaderInfo.FLAG_NONE, attHdr.flags(), "attached signed flags");
            assertEquals(5, attHdr.keyEpoch(), "attached signed epoch");

            byte[] recovered = ctai.verify(suite, policy, signer.vk(), attached, aad);
            assertArrayEquals(message, recovered, "attached verify recovers message");

            assertCtaiStatus(
                    CtaiException.ERR_AUTHENTICATION_FAILED,
                    "attached tampered AAD",
                    () -> ctai.verify(suite, policy, signer.vk(), attached, badAad));

            assertCtaiStatus(
                    CtaiException.ERR_MALFORMED_HEADER,
                    "attached envelope rejects detachedMessage",
                    () -> ctai.verify(suite, policy, signer.vk(), attached, message, aad));

            // Detached
            byte[] detached = ctai.sign(suite, policy, signer.seed(), signer.epoch(), message, aad, true);
            HeaderInfo detHdr = ctai.inspectHeader(detached);
            assertEquals(EnvelopeType.SIGNED, detHdr.envelopeType(), "detached signed type");
            assertEquals(HeaderInfo.FLAG_DETACHED_SIG, detHdr.flags(), "detached signed flags");
            assertTrue(detHdr.hasDetachedSignature(), "hasDetachedSignature");

            byte[] detOut = ctai.verify(suite, policy, signer.vk(), detached, message, aad);
            assertEquals(0, detOut.length, "detached verify returns empty byte[]");

            assertCtaiStatus(
                    CtaiException.ERR_AUTHENTICATION_FAILED,
                    "detached tampered message",
                    () -> ctai.verify(suite, policy, signer.vk(), detached, "tampered".getBytes(StandardCharsets.UTF_8), aad));

            assertCtaiStatus(
                    CtaiException.ERR_MALFORMED_HEADER,
                    "detached requires detachedMessage",
                    () -> ctai.verify(suite, policy, signer.vk(), detached, null, aad));

            // Empty 0-byte detached message must pass non-NULL pointer with length 0
            byte[] emptyDetached = ctai.sign(suite, policy, signer.seed(), signer.epoch(), new byte[0], aad, true);
            byte[] emptyDetOut = ctai.verify(suite, policy, signer.vk(), emptyDetached, new byte[0], aad);
            assertEquals(0, emptyDetOut.length, "0-byte detached message verifies cleanly");
        }
    }

    private static void testStreaming(Ctqc ctai) {
        record StreamCase(Suite suite, Policy policy) {
        }

        for (StreamCase sc : List.of(
                new StreamCase(Suite.SOVEREIGN_MAX_FRODO, Policy.sovereignMax(1, false)),
                new StreamCase(Suite.CNSA2_STRICT, Policy.cnsa2StrictOptIn(1, false)))) {

            byte[] aad = "stream:video-chunk-feed".getBytes(StandardCharsets.UTF_8);

            try (KemKeypair recip = ctai.kemKeygen(sc.suite(), 1)) {
                byte[] c0;
                byte[] c1;
                byte[] c2;

                try (StreamSealer sealer = ctai.createStreamSealer(sc.suite(), sc.policy(), recip.ek(), aad)) {
                    c0 = sealer.sealChunk("chunk-0|".getBytes(StandardCharsets.UTF_8), false);
                    c1 = sealer.sealChunk("chunk-1|".getBytes(StandardCharsets.UTF_8), false);
                    c2 = sealer.sealChunk("chunk-2-final".getBytes(StandardCharsets.UTF_8), true);

                    HeaderInfo c0Hdr = ctai.inspectHeader(c0);
                    assertEquals(sc.suite(), c0Hdr.suite(), "stream chunk suite");
                    assertEquals(EnvelopeType.STREAM_CHUNK, c0Hdr.envelopeType(), "stream chunk type");
                    assertEquals(HeaderInfo.FLAG_NONE, c0Hdr.flags(), "stream chunk flags");

                    assertCtaiStatus(
                            CtaiException.ERR_STREAM_STATE_VIOLATION,
                            "post-final sealChunk rejected",
                            () -> sealer.sealChunk("after-eof".getBytes(StandardCharsets.UTF_8), true));
                }

                // Sequential open + finish
                try (StreamOpener opener = ctai.createStreamOpener(sc.suite(), sc.policy(), recip.seed(), recip.epoch(), aad)) {
                    String out = new String(opener.openChunk(c0), StandardCharsets.UTF_8)
                            + new String(opener.openChunk(c1), StandardCharsets.UTF_8)
                            + new String(opener.openChunk(c2), StandardCharsets.UTF_8);
                    opener.finish();
                    assertEquals("chunk-0|chunk-1|chunk-2-final", out, "stream reassembly");
                }

                // Premature finish() rejected
                try (StreamOpener truncOpener = ctai.createStreamOpener(sc.suite(), sc.policy(), recip.seed(), recip.epoch(), aad)) {
                    truncOpener.openChunk(c0);
                    assertCtaiStatus(
                            CtaiException.ERR_STREAM_STATE_VIOLATION,
                            "premature finish() rejected",
                            truncOpener::finish);
                }

                // Out-of-order, replay, and tampering rejected
                try (StreamOpener reorderOpener = ctai.createStreamOpener(sc.suite(), sc.policy(), recip.seed(), recip.epoch(), aad)) {
                    assertCtaiStatus(
                            CtaiException.ERR_STREAM_STATE_VIOLATION,
                            "out-of-order chunk 1 before chunk 0 rejected",
                            () -> reorderOpener.openChunk(c1));

                    reorderOpener.openChunk(c0);

                    assertCtaiStatus(
                            CtaiException.ERR_STREAM_STATE_VIOLATION,
                            "replayed chunk 0 rejected",
                            () -> reorderOpener.openChunk(c0));

                    byte[] tamperedC1 = c1.clone();
                    tamperedC1[tamperedC1.length - 1] ^= 0x01;
                    assertCtaiStatus(
                            CtaiException.ERR_AUTHENTICATION_FAILED,
                            "tampered stream chunk rejected",
                            () -> reorderOpener.openChunk(tamperedC1));
                }

                Policy sigPolicy = new Policy(sc.policy().preset(), 1, true);
                assertCtaiStatus(
                        CtaiException.ERR_POLICY_VIOLATION,
                        "stream sealer rejects requireSenderSignature=true",
                        () -> ctai.createStreamSealer(sc.suite(), sigPolicy, recip.ek(), aad));
                assertCtaiStatus(
                        CtaiException.ERR_POLICY_VIOLATION,
                        "stream opener rejects requireSenderSignature=true",
                        () -> ctai.createStreamOpener(sc.suite(), sigPolicy, recip.seed(), recip.epoch(), aad));
            }
        }
    }

    private static void testHeaderAndInputValidation(Ctqc ctai) {
        assertCtaiStatus(
                CtaiException.ERR_MALFORMED_HEADER,
                "empty envelope rejected by inspectHeader",
                () -> ctai.inspectHeader(new byte[0]));

        assertCtaiStatus(
                CtaiException.ERR_MALFORMED_HEADER,
                "short envelope rejected by inspectHeader",
                () -> ctai.inspectHeader(new byte[]{1, 2, 3, 4}));

        assertCtaiStatus(
                CtaiException.ERR_MALFORMED_HEADER,
                "zeroed envelope rejected by inspectHeader",
                () -> ctai.inspectHeader(new byte[32]));

        assertEquals(EnvelopeType.SEEKABLE_ARCHIVE, EnvelopeType.fromCode(0x08),
                "EnvelopeType.fromCode(0x08) resolves SEEKABLE_ARCHIVE");
        assertEquals((byte) 0x08, EnvelopeType.SEEKABLE_ARCHIVE.code(),
                "EnvelopeType.SEEKABLE_ARCHIVE.code() == 0x08");
        assertEquals(0x08, EnvelopeType.SEEKABLE_ARCHIVE.unsignedCode(),
                "EnvelopeType.SEEKABLE_ARCHIVE.unsignedCode() == 0x08");

        try (KemKeypair bob = ctai.kemKeygen(Suite.INTEROP_XWING, 1)) {
            byte[] env = ctai.seal(Suite.INTEROP_XWING, Policy.INTEROP_XWING, bob.ek(), new byte[]{42}, null);

            assertCtaiStatus(
                    CtaiException.ERR_INVALID_KEY_LENGTH,
                    "short seed rejected before FFI call",
                    () -> ctai.open(Suite.INTEROP_XWING, Policy.INTEROP_XWING, new byte[32], 1, env, null));

            assertCtaiStatus(
                    CtaiException.ERR_MALFORMED_HEADER,
                    "truncated EK rejected with MALFORMED_HEADER",
                    () -> ctai.seal(Suite.INTEROP_XWING, Policy.INTEROP_XWING, new byte[8], new byte[]{1}, null));

            byte[] badLenEk = bob.ek();
            badLenEk[11] ^= 0x01; // corrupt first component length field in wire EK
            assertCtaiStatus(
                    CtaiException.ERR_INVALID_KEY_LENGTH,
                    "EK with corrupted component length rejected with INVALID_KEY_LENGTH",
                    () -> ctai.seal(Suite.INTEROP_XWING, Policy.INTEROP_XWING, badLenEk, new byte[]{1}, null));

            assertCtaiStatus(
                    CtaiException.ERR_MALFORMED_HEADER,
                    "empty expectedSenderVk treated as Some(&[]) rather than None and rejected",
                    () -> ctai.open(Suite.INTEROP_XWING, Policy.INTEROP_XWING, bob.seed(), bob.epoch(), new byte[0], env, null));
        }
    }

    private static void testAutoCloseableZeroizationAndCleaners(Ctqc ctai) {
        byte[] kemSeedRef;
        KemKeypair kemKp = ctai.kemKeygen(Suite.INTEROP_XWING, 1);
        try (kemKp) {
            kemSeedRef = kemKp.seed();
            assertTrue(!isAllZero(kemSeedRef), "KEM seed should be non-zero prior to close()");
            assertTrue(!kemKp.isClosed(), "KemKeypair should not be closed inside try block");
        }
        assertTrue(kemKp.isClosed(), "KemKeypair must report closed after close()");
        assertTrue(isAllZero(kemSeedRef), "KemKeypair.close() must wipe seed bytes to zero");
        kemKp.close(); // idempotent
        assertThrows(IllegalStateException.class, "closed KemKeypair.seed() throws", kemKp::seed);

        byte[] sigSeedRef;
        SigKeypair sigKp = ctai.sigKeygen(Suite.INTEROP_XWING, 1);
        try (sigKp) {
            sigSeedRef = sigKp.seed();
            assertTrue(!isAllZero(sigSeedRef), "Sig seed should be non-zero prior to close()");
            assertTrue(!sigKp.isClosed(), "SigKeypair should not be closed inside try block");
        }
        assertTrue(sigKp.isClosed(), "SigKeypair must report closed after close()");
        assertTrue(isAllZero(sigSeedRef), "SigKeypair.close() must wipe seed bytes to zero");
        sigKp.close(); // idempotent
        assertThrows(IllegalStateException.class, "closed SigKeypair.seed() throws", sigKp::seed);

        try (KemKeypair recip = ctai.kemKeygen(Suite.INTEROP_XWING, 1)) {
            StreamSealer sealer = ctai.createStreamSealer(Suite.INTEROP_XWING, Policy.INTEROP_XWING, recip.ek(), null);
            sealer.close();
            sealer.close(); // idempotent double-close must not crash
            assertTrue(sealer.isClosed(), "StreamSealer must report closed");
            assertCtaiStatus(
                    CtaiException.ERR_STREAM_STATE_VIOLATION,
                    "closed StreamSealer rejects sealChunk",
                    () -> sealer.sealChunk(new byte[]{1}, true));

            StreamOpener opener = ctai.createStreamOpener(Suite.INTEROP_XWING, Policy.INTEROP_XWING, recip.seed(), 1, null);
            opener.close();
            opener.close(); // idempotent double-close must not crash
            assertTrue(opener.isClosed(), "StreamOpener must report closed");
            assertCtaiStatus(
                    CtaiException.ERR_STREAM_STATE_VIOLATION,
                    "closed StreamOpener rejects openChunk",
                    () -> opener.openChunk(new byte[]{1}));
            assertCtaiStatus(
                    CtaiException.ERR_STREAM_STATE_VIOLATION,
                    "closed StreamOpener rejects finish",
                    opener::finish);
        }

        // Cleaner fallback test: unclosed keypairs and stream handles must be GC-collectible
        // (Cleaner action must NOT capture `this`) and must wipe unclosed seeds.
        byte[] leakedKemSeed = testUnclosedKemCleaner(ctai);
        byte[] leakedSigSeed = testUnclosedSigCleaner(ctai);
        WeakReference<StreamSealer> sealerRef;
        WeakReference<StreamOpener> openerRef;
        try (KemKeypair recip = ctai.kemKeygen(Suite.INTEROP_XWING, 1)) {
            sealerRef = new WeakReference<>(ctai.createStreamSealer(Suite.INTEROP_XWING, Policy.INTEROP_XWING, recip.ek(), null));
            openerRef = new WeakReference<>(ctai.createStreamOpener(Suite.INTEROP_XWING, Policy.INTEROP_XWING, recip, null));
        }

        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (System.nanoTime() < deadline) {
            System.gc();
            if (isAllZero(leakedKemSeed)
                    && isAllZero(leakedSigSeed)
                    && sealerRef.get() == null
                    && openerRef.get() == null) {
                break;
            }
            try {
                Thread.sleep(20);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        assertTrue(isAllZero(leakedKemSeed), "Cleaner must wipe unclosed KemKeypair seed on GC");
        assertTrue(isAllZero(leakedSigSeed), "Cleaner must wipe unclosed SigKeypair seed on GC");
        assertTrue(sealerRef.get() == null, "Unclosed StreamSealer must be GC-collectible (Cleaner must not capture this)");
        assertTrue(openerRef.get() == null, "Unclosed StreamOpener must be GC-collectible (Cleaner must not capture this)");
    }

    private static byte[] testUnclosedKemCleaner(Ctqc ctai) {
        KemKeypair unclosed = ctai.kemKeygen(Suite.INTEROP_XWING, 1);
        byte[] seedRef = unclosed.seed();
        assertTrue(!isAllZero(seedRef), "unclosed KEM seed initially non-zero");
        return seedRef;
    }

    private static byte[] testUnclosedSigCleaner(Ctqc ctai) {
        SigKeypair unclosed = ctai.sigKeygen(Suite.INTEROP_XWING, 1);
        byte[] seedRef = unclosed.seed();
        assertTrue(!isAllZero(seedRef), "unclosed Sig seed initially non-zero");
        return seedRef;
    }

    private static void testInspectHeaderScratchPath(Ctqc ctai) {
        // Verify BUFFER_TOO_SMALL status enum and constant wiring
        assertEquals(-12, Status.BUFFER_TOO_SMALL.code(), "Status.BUFFER_TOO_SMALL code");
        assertEquals(-12, CtaiException.ERR_BUFFER_TOO_SMALL, "CtaiException.ERR_BUFFER_TOO_SMALL code");
        assertEquals(Status.BUFFER_TOO_SMALL, Status.fromCode(-12).orElseThrow(), "Status.fromCode(-12)");
        String btsMsg = ctai.statusMessage(CtaiException.ERR_BUFFER_TOO_SMALL);
        assertTrue(btsMsg != null && !btsMsg.isBlank(), "statusMessage(-12) non-blank");

        // Large envelope (> 64 KiB) spills cleanly from thread-local scratch to confined overflow arena
        byte[] largePt = new byte[96 * 1024];
        for (int i = 0; i < largePt.length; i++) {
            largePt[i] = (byte) (i * 31 + 7);
        }
        try (KemKeypair bob = ctai.kemKeygen(Suite.SOVEREIGN_MAX_FRODO, 7);
             SigKeypair alice = ctai.sigKeygen(Suite.SOVEREIGN_MAX_FRODO, 7)) {
            byte[] largeEnv = ctai.seal(
                    Suite.SOVEREIGN_MAX_FRODO,
                    Policy.sovereignMax(7, true),
                    bob.ek(),
                    alice,
                    largePt,
                    "large:aad".getBytes(StandardCharsets.UTF_8));
            assertTrue(largeEnv.length > 96 * 1024, "large envelope exceeds 96 KiB");
            for (int i = 0; i < 64; i++) {
                HeaderInfo hdr = ctai.inspectHeader(largeEnv);
                assertEquals(Suite.SOVEREIGN_MAX_FRODO, hdr.suite(), "inspectHeader suite");
                assertEquals(EnvelopeType.SINGLE_RECIP, hdr.envelopeType(), "inspectHeader type");
                assertEquals(HeaderInfo.FLAG_ATTACHED_SIG, hdr.flags(), "inspectHeader flags");
                assertEquals(7, hdr.keyEpoch(), "inspectHeader epoch");
            }
        }

        // Empty and truncated arrays must still fail cleanly with ERR_MALFORMED_HEADER
        assertCtaiStatus(CtaiException.ERR_MALFORMED_HEADER, "inspectHeader empty",
                () -> ctai.inspectHeader(new byte[0]));
        assertCtaiStatus(CtaiException.ERR_MALFORMED_HEADER, "inspectHeader 15 bytes",
                () -> ctai.inspectHeader(new byte[15]));
        assertThrows(NullPointerException.class, "inspectHeader null throws NPE",
                () -> ctai.inspectHeader(null));
    }

    private static void testExpandedAndPreparedKeys(Ctqc ctai) {
        byte[] pt = "cached-key-high-frequency-payload".getBytes(StandardCharsets.UTF_8);
        byte[] aad = "cached:aad:v1".getBytes(StandardCharsets.UTF_8);
        byte[] badAad = "cached:aad:tampered".getBytes(StandardCharsets.UTF_8);

        // 1. 0x0102 SOVEREIGN_MAX_FRODO: standard expand + cached Matrix A expand + PreparedSigKey
        Policy frodoSte = Policy.sovereignMax(3, true);
        Policy frodoUnsigned = Policy.sovereignMax(3, false);
        try (KemKeypair bob = ctai.kemKeygen(Suite.SOVEREIGN_MAX_FRODO, 3);
             KemKeypair charlie = ctai.kemKeygen(Suite.SOVEREIGN_MAX_FRODO, 3);
             KemKeypair eve = ctai.kemKeygen(Suite.SOVEREIGN_MAX_FRODO, 3);
             SigKeypair alice = ctai.sigKeygen(Suite.SOVEREIGN_MAX_FRODO, 3);
             SigKeypair mallory = ctai.sigKeygen(Suite.SOVEREIGN_MAX_FRODO, 3);
             ExpandedKemKey bobStd = ctai.expandKemKey(Suite.SOVEREIGN_MAX_FRODO, bob);
             ExpandedKemKey bobCachedA = ctai.expandKemKeyCachedMatrixA(Suite.SOVEREIGN_MAX_FRODO, bob.seed(), bob.epoch());
             ExpandedKemKey charlieCachedA = ctai.expandKemKeyCachedMatrixA(Suite.SOVEREIGN_MAX_FRODO, charlie);
             ExpandedKemKey eveExp = ctai.expandKemKey(Suite.SOVEREIGN_MAX_FRODO, eve);
             PreparedSigKey alicePrep = ctai.prepareSigKey(Suite.SOVEREIGN_MAX_FRODO, alice);
             PreparedSigKey alicePrepRaw = ctai.prepareSigKey(Suite.SOVEREIGN_MAX_FRODO, alice.seed(), alice.epoch())) {

            assertEquals(Suite.SOVEREIGN_MAX_FRODO, bobStd.suite(), "bobStd.suite()");
            assertEquals(3, bobStd.epoch(), "bobStd.epoch()");
            assertEquals(3L, bobStd.epochUnsigned(), "bobStd.epochUnsigned()");
            assertTrue(!bobStd.hasCachedMatrixA(), "standard expanded key hasCachedMatrixA=false");
            assertTrue(bobCachedA.hasCachedMatrixA(), "0x0102 cached Matrix A key hasCachedMatrixA=true");

            assertEquals(Suite.SOVEREIGN_MAX_FRODO, alicePrep.suite(), "alicePrep.suite()");
            assertEquals(3, alicePrep.epoch(), "alicePrep.epoch()");
            assertEquals(3L, alicePrep.epochUnsigned(), "alicePrep.epochUnsigned()");

            // sealPrepared -> openExpanded (both standard and cached Matrix A)
            byte[] env = ctai.sealPrepared(alicePrep, frodoSte, bob.ek(), pt, aad);
            assertArrayEquals(pt, ctai.openExpanded(bobStd, frodoSte, alice.vk(), env, aad),
                    "0x0102 sealPrepared -> openExpanded (standard)");
            assertArrayEquals(pt, ctai.openExpanded(bobCachedA, frodoSte, alice.vk(), env, aad),
                    "0x0102 sealPrepared -> openExpanded (cached Matrix A)");

            // Cross-compatibility with raw open() and raw seal()
            assertArrayEquals(pt, ctai.open(Suite.SOVEREIGN_MAX_FRODO, frodoSte, bob, alice.vk(), env, aad),
                    "sealPrepared readable by standard open()");
            byte[] unsignedEnv = ctai.seal(Suite.SOVEREIGN_MAX_FRODO, frodoUnsigned, bob.ek(), pt, aad);
            assertArrayEquals(pt, ctai.openExpanded(bobCachedA, frodoUnsigned, unsignedEnv, aad),
                    "openExpanded overload without expectedSenderVk");

            // Negative checks on openExpanded
            assertCtaiStatus(CtaiException.ERR_AUTHENTICATION_FAILED, "openExpanded tampered AAD",
                    () -> ctai.openExpanded(bobCachedA, frodoSte, alice.vk(), env, badAad));
            assertCtaiStatus(CtaiException.ERR_AUTHENTICATION_FAILED, "openExpanded wrong sender VK",
                    () -> ctai.openExpanded(bobCachedA, frodoSte, mallory.vk(), env, aad));
            assertCtaiStatus(CtaiException.ERR_POLICY_VIOLATION, "openExpanded unsigned downgrade",
                    () -> ctai.openExpanded(bobCachedA, frodoSte, alice.vk(), unsignedEnv, aad));

            // Empty plaintext with sealPrepared + openExpanded
            byte[] emptyEnv = ctai.sealPrepared(alicePrepRaw, frodoSte, bob.ek(), new byte[0], null);
            assertEquals(0, ctai.openExpanded(bobCachedA, frodoSte, alice.vk(), emptyEnv, null).length,
                    "sealPrepared/openExpanded empty plaintext");

            // multiSealPrepared -> multiOpenExpanded (ROUTING_HINT & ANONYMOUS)
            for (RecipientMode mode : RecipientMode.values()) {
                byte[] multiEnv = ctai.multiSealPrepared(
                        alicePrep, frodoSte, List.of(bob.ek(), charlie.ek()), mode, pt, aad);
                assertArrayEquals(pt, ctai.multiOpenExpanded(bobCachedA, frodoSte, alice.vk(), multiEnv, aad),
                        "multiOpenExpanded bob mode=" + mode);
                assertArrayEquals(pt, ctai.multiOpenExpanded(charlieCachedA, frodoSte, alice.vk(), multiEnv, aad),
                        "multiOpenExpanded charlie mode=" + mode);
                assertCtaiStatus(CtaiException.ERR_AUTHENTICATION_FAILED, "multiOpenExpanded outsider mode=" + mode,
                        () -> ctai.multiOpenExpanded(eveExp, frodoSte, alice.vk(), multiEnv, aad));
            }
            byte[] multiUnsigned = ctai.multiSeal(
                    Suite.SOVEREIGN_MAX_FRODO, frodoUnsigned, List.of(bob.ek()),
                    RecipientMode.ANONYMOUS, pt, aad);
            assertArrayEquals(pt, ctai.multiOpenExpanded(bobCachedA, frodoUnsigned, multiUnsigned, aad),
                    "multiOpenExpanded overload without expectedSenderVk");

            // signPrepared (attached, detached, 0-byte detached)
            byte[] attached = ctai.signPrepared(alicePrep, frodoUnsigned, pt, aad, false);
            assertArrayEquals(pt, ctai.verify(Suite.SOVEREIGN_MAX_FRODO, frodoUnsigned, alice.vk(), attached, aad),
                    "signPrepared attached");

            byte[] detached = ctai.signPrepared(alicePrep, frodoUnsigned, pt, aad, true);
            assertEquals(0, ctai.verify(Suite.SOVEREIGN_MAX_FRODO, frodoUnsigned, alice.vk(), detached, pt, aad).length,
                    "signPrepared detached");

            byte[] emptyDetached = ctai.signPrepared(alicePrepRaw, frodoUnsigned, new byte[0], aad, true);
            assertEquals(0, ctai.verify(Suite.SOVEREIGN_MAX_FRODO, frodoUnsigned, alice.vk(), emptyDetached, new byte[0], aad).length,
                    "signPrepared 0-byte detached");
        }

        // 2. 0x0201 INTEROP_XWING sanity (plus cachedMatrixA no-op on non-0x0102)
        Policy xwingSte = Policy.interopXwing(2, true);
        try (KemKeypair bob = ctai.kemKeygen(Suite.INTEROP_XWING, 2);
             SigKeypair alice = ctai.sigKeygen(Suite.INTEROP_XWING, 2);
             ExpandedKemKey bobExp = ctai.expandKemKeyCachedMatrixA(Suite.INTEROP_XWING, bob);
             PreparedSigKey alicePrep = ctai.prepareSigKey(Suite.INTEROP_XWING, alice)) {
            assertTrue(!bobExp.hasCachedMatrixA(), "non-0x0102 suite reports hasCachedMatrixA=false");
            byte[] env = ctai.sealPrepared(alicePrep, xwingSte, bob.ek(), pt, aad);
            assertArrayEquals(pt, ctai.openExpanded(bobExp, xwingSte, alice.vk(), env, aad),
                    "0x0201 sealPrepared -> openExpanded");
        }

        // Validation guards
        assertThrows(IllegalArgumentException.class, "expandKemKey negative epoch",
                () -> ctai.expandKemKey(Suite.INTEROP_XWING, new byte[Ctqc.SEED_BYTES], -1));
        assertThrows(IllegalArgumentException.class, "prepareSigKey negative epoch",
                () -> ctai.prepareSigKey(Suite.INTEROP_XWING, new byte[Ctqc.SEED_BYTES], -1));
        assertCtaiStatus(CtaiException.ERR_INVALID_KEY_LENGTH, "expandKemKey short seed",
                () -> ctai.expandKemKey(Suite.INTEROP_XWING, new byte[32], 1));
        assertCtaiStatus(CtaiException.ERR_INVALID_KEY_LENGTH, "prepareSigKey short seed",
                () -> ctai.prepareSigKey(Suite.INTEROP_XWING, new byte[32], 1));

        // Closed keypair passed to expand/prepare throws IllegalStateException
        KemKeypair closedKem = ctai.kemKeygen(Suite.INTEROP_XWING, 1);
        closedKem.close();
        assertThrows(IllegalStateException.class, "expandKemKey with closed KemKeypair",
                () -> ctai.expandKemKey(Suite.INTEROP_XWING, closedKem));
        assertThrows(IllegalStateException.class, "expandKemKeyCachedMatrixA with closed KemKeypair",
                () -> ctai.expandKemKeyCachedMatrixA(Suite.INTEROP_XWING, closedKem));

        SigKeypair closedSig = ctai.sigKeygen(Suite.INTEROP_XWING, 1);
        closedSig.close();
        assertThrows(IllegalStateException.class, "prepareSigKey with closed SigKeypair",
                () -> ctai.prepareSigKey(Suite.INTEROP_XWING, closedSig));

        // multiSealPrepared empty and > 64 recipient bounds
        try (KemKeypair kp = ctai.kemKeygen(Suite.INTEROP_XWING, 1);
             SigKeypair skp = ctai.sigKeygen(Suite.INTEROP_XWING, 1);
             PreparedSigKey prep = ctai.prepareSigKey(Suite.INTEROP_XWING, skp)) {
            assertCtaiStatus(CtaiException.ERR_MALFORMED_HEADER, "multiSealPrepared empty recipient list",
                    () -> ctai.multiSealPrepared(prep, Policy.interopXwing(1, true), List.of(),
                            RecipientMode.ANONYMOUS, pt, aad));
            List<byte[]> tooMany = new ArrayList<>(65);
            for (int i = 0; i < 65; i++) {
                tooMany.add(kp.ek());
            }
            assertCtaiStatus(CtaiException.ERR_MALFORMED_HEADER, "multiSealPrepared > 64 recipients",
                    () -> ctai.multiSealPrepared(prep, Policy.interopXwing(1, true), tooMany,
                            RecipientMode.ANONYMOUS, pt, aad));
        }
    }

    private static void testCachedKeyLifecycleAndConcurrency(Ctqc ctai) {
        Policy pol = Policy.interopXwing(1, true);
        Policy unsignedPol = Policy.interopXwing(1, false);
        byte[] pt = "concurrency-test-payload".getBytes(StandardCharsets.UTF_8);
        byte[] aad = "conc:aad".getBytes(StandardCharsets.UTF_8);

        // 1. Idempotent close() and closed rejection on ExpandedKemKey & PreparedSigKey
        byte[] bobEk;
        byte[] aliceVk;
        byte[] sampleEnv;
        ExpandedKemKey closedExp;
        PreparedSigKey closedPrep;
        try (KemKeypair bob = ctai.kemKeygen(Suite.INTEROP_XWING, 1);
             SigKeypair alice = ctai.sigKeygen(Suite.INTEROP_XWING, 1)) {
            bobEk = bob.ek();
            aliceVk = alice.vk();
            closedExp = ctai.expandKemKey(Suite.INTEROP_XWING, bob);
            closedPrep = ctai.prepareSigKey(Suite.INTEROP_XWING, alice);
            sampleEnv = ctai.sealPrepared(closedPrep, pol, bobEk, pt, aad);
        }
        assertTrue(!closedExp.isClosed(), "ExpandedKemKey open initially");
        closedExp.close();
        closedExp.close(); // idempotent
        assertTrue(closedExp.isClosed(), "ExpandedKemKey closed after close()");
        assertThrows(IllegalStateException.class, "openExpanded on closed key",
                () -> ctai.openExpanded(closedExp, pol, aliceVk, sampleEnv, aad));
        assertThrows(IllegalStateException.class, "multiOpenExpanded on closed key",
                () -> ctai.multiOpenExpanded(closedExp, pol, aliceVk, sampleEnv, aad));
        assertThrows(IllegalStateException.class, "streamOpenerNewExpanded on closed key",
                () -> ctai.streamOpenerNewExpanded(closedExp, unsignedPol, aad));
        assertThrows(IllegalStateException.class, "openBatchExpanded on closed key",
                () -> ctai.openBatchExpanded(closedExp, pol, aliceVk, List.of(sampleEnv), List.of(aad)));

        assertTrue(!closedPrep.isClosed(), "PreparedSigKey open initially");
        closedPrep.close();
        closedPrep.close(); // idempotent
        assertTrue(closedPrep.isClosed(), "PreparedSigKey closed after close()");
        assertThrows(IllegalStateException.class, "sealPrepared on closed key",
                () -> ctai.sealPrepared(closedPrep, pol, bobEk, pt, aad));
        assertThrows(IllegalStateException.class, "multiSealPrepared on closed key",
                () -> ctai.multiSealPrepared(closedPrep, pol, List.of(bobEk), RecipientMode.ANONYMOUS, pt, aad));
        assertThrows(IllegalStateException.class, "signPrepared on closed key",
                () -> ctai.signPrepared(closedPrep, unsignedPol, pt, aad, false));

        // 2. Concurrent readers + close() race on ExpandedKemKey & PreparedSigKey (ReentrantReadWriteLock)
        for (int iter = 0; iter < 8; iter++) {
            try (KemKeypair bob = ctai.kemKeygen(Suite.INTEROP_XWING, 1);
                 SigKeypair alice = ctai.sigKeygen(Suite.INTEROP_XWING, 1)) {
                ExpandedKemKey racingExp = ctai.expandKemKey(Suite.INTEROP_XWING, bob);
                PreparedSigKey racingPrep = ctai.prepareSigKey(Suite.INTEROP_XWING, alice);
                byte[] env = ctai.sealPrepared(racingPrep, pol, bob.ek(), pt, aad);

                CountDownLatch gate = new CountDownLatch(1);
                try (ExecutorService pool = Executors.newFixedThreadPool(5)) {
                    List<Future<byte[]>> readers = new ArrayList<>();
                    for (int r = 0; r < 3; r++) {
                        readers.add(pool.submit(() -> {
                            gate.await();
                            return ctai.openExpanded(racingExp, pol, alice.vk(), env, aad);
                        }));
                    }
                    Future<byte[]> signer = pool.submit(() -> {
                        gate.await();
                        return ctai.sealPrepared(racingPrep, pol, bob.ek(), pt, aad);
                    });
                    Future<Void> closer = pool.submit(() -> {
                        gate.await();
                        racingExp.close();
                        racingPrep.close();
                        return null;
                    });
                    gate.countDown();
                    closer.get(5, TimeUnit.SECONDS);

                    for (Future<byte[]> f : readers) {
                        try {
                            assertArrayEquals(pt, f.get(5, TimeUnit.SECONDS), "concurrent reader returns exact plaintext");
                        } catch (Exception ex) {
                            assertTrue(ex.getCause() instanceof IllegalStateException,
                                    "concurrent openExpanded after close throws IllegalStateException, got " + ex.getCause());
                        }
                    }
                    try {
                        byte[] sealed = signer.get(5, TimeUnit.SECONDS);
                        assertArrayEquals(pt, ctai.open(Suite.INTEROP_XWING, pol, bob, alice.vk(), sealed, aad),
                                "concurrent sealPrepared produces valid envelope");
                    } catch (Exception ex) {
                        assertTrue(ex.getCause() instanceof IllegalStateException,
                                "concurrent sealPrepared after close throws IllegalStateException, got " + ex.getCause());
                    }
                } catch (Exception e) {
                    throw new AssertionError("Concurrent cached key close race failed", e);
                }
            }
        }

        // 3. Cleaner GC-collectibility for unclosed ExpandedKemKey & PreparedSigKey
        WeakReference<ExpandedKemKey> expRef;
        WeakReference<PreparedSigKey> prepRef;
        try (KemKeypair bob = ctai.kemKeygen(Suite.INTEROP_XWING, 1);
             SigKeypair alice = ctai.sigKeygen(Suite.INTEROP_XWING, 1)) {
            expRef = new WeakReference<>(ctai.expandKemKey(Suite.INTEROP_XWING, bob));
            prepRef = new WeakReference<>(ctai.prepareSigKey(Suite.INTEROP_XWING, alice));
        }
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (System.nanoTime() < deadline) {
            System.gc();
            if (expRef.get() == null && prepRef.get() == null) {
                break;
            }
            try {
                Thread.sleep(20);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        assertTrue(expRef.get() == null, "Unclosed ExpandedKemKey must be GC-collectible");
        assertTrue(prepRef.get() == null, "Unclosed PreparedSigKey must be GC-collectible");
    }

    private static void testStreamOpenerExpanded(Ctqc ctai) {
        Policy pol = Policy.sovereignMax(1, false);
        byte[] aad = "stream:expanded:aad".getBytes(StandardCharsets.UTF_8);

        try (KemKeypair recip = ctai.kemKeygen(Suite.SOVEREIGN_MAX_FRODO, 1)) {
            byte[] c0;
            byte[] c1;
            try (StreamSealer sealer = ctai.createStreamSealer(Suite.SOVEREIGN_MAX_FRODO, pol, recip.ek(), aad)) {
                c0 = sealer.sealChunk("expanded-chunk-0|".getBytes(StandardCharsets.UTF_8), false);
                c1 = sealer.sealChunk("expanded-chunk-1-final".getBytes(StandardCharsets.UTF_8), true);
            }

            // Explicitly close ExpandedKemKey BEFORE opening chunk 0!
            // Rust retains an internal Arc clone so StreamOpener remains completely valid.
            ExpandedKemKey expKey = ctai.expandKemKeyCachedMatrixA(Suite.SOVEREIGN_MAX_FRODO, recip);
            try (StreamOpener opener = ctai.streamOpenerNewExpanded(expKey, pol, aad)) {
                expKey.close();
                assertTrue(expKey.isClosed(), "ExpandedKemKey closed before chunk 0");

                String reassembled = new String(opener.openChunk(c0), StandardCharsets.UTF_8)
                        + new String(opener.openChunk(c1), StandardCharsets.UTF_8);
                opener.finish();
                assertEquals("expanded-chunk-0|expanded-chunk-1-final", reassembled,
                        "streamOpenerNewExpanded succeeds even after ExpandedKemKey is closed");
            }

            // Policy with requireSenderSignature=true rejected
            try (ExpandedKemKey expKey2 = ctai.expandKemKey(Suite.SOVEREIGN_MAX_FRODO, recip)) {
                assertCtaiStatus(CtaiException.ERR_POLICY_VIOLATION,
                        "streamOpenerNewExpanded rejects requireSenderSignature=true",
                        () -> ctai.streamOpenerNewExpanded(expKey2, Policy.sovereignMax(1, true), aad));
            }
        }
    }

    private static void testStreamChunkInto(Ctqc ctai) {
        Policy pol = Policy.interopXwing(1, false);
        byte[] aad = "stream:into:aad".getBytes(StandardCharsets.UTF_8);

        byte[] ptSmall0 = "chunk-into-zero|".getBytes(StandardCharsets.UTF_8);
        byte[] ptEmpty = new byte[0];
        byte[] ptLarge = new byte[80 * 1024]; // > 64 KiB exercises off-heap fallback path
        for (int i = 0; i < ptLarge.length; i++) {
            ptLarge[i] = (byte) (i * 17 + 3);
        }
        byte[] ptFinal = "chunk-into-final".getBytes(StandardCharsets.UTF_8);

        try (KemKeypair recip = ctai.kemKeygen(Suite.INTEROP_XWING, 1);
             ExpandedKemKey recipExp = ctai.expandKemKey(Suite.INTEROP_XWING, recip)) {

            byte[] chunk0;
            byte[] chunk1;
            byte[] chunk2;
            byte[] chunk3;

            try (StreamSealer sealer = ctai.createStreamSealer(Suite.INTEROP_XWING, pol, recip.ek(), aad)) {
                // Undersized buffer on chunk 0 -> BUFFER_TOO_SMALL (-12) with exact requiredLength(), state preserved
                long required0;
                try {
                    sealer.sealChunkInto(ptSmall0, false, new byte[8]);
                    throw new AssertionError("Expected BUFFER_TOO_SMALL on chunk 0");
                } catch (CtaiException ex) {
                    assertEquals(CtaiException.ERR_BUFFER_TOO_SMALL, ex.statusCode(), "chunk 0 undersized status");
                    required0 = ex.requiredLength();
                    assertTrue(required0 > ptSmall0.length, "chunk 0 requiredLength() > plaintext length");
                }

                // Retry with exact requiredLength() -> succeeds cleanly via scratch fast-path
                byte[] exactBuf0 = new byte[Math.toIntExact(required0)];
                int n0 = sealer.sealChunkInto(ptSmall0, false, exactBuf0);
                assertEquals(required0, (long) n0, "chunk 0 sealed length matches requiredLength()");
                chunk0 = exactBuf0;

                // Empty 0-byte chunk -> scratch fast-path
                byte[] sealBuf = new byte[4096];
                int n1 = sealer.sealChunkInto(ptEmpty, false, sealBuf);
                assertTrue(n1 > 0, "empty chunk still writes authenticated frame");
                chunk1 = Arrays.copyOf(sealBuf, n1);

                // Large (> 64 KiB) chunk -> undersized check reports exact requiredLength(), then spill path succeeds
                long requiredLarge;
                try {
                    sealer.sealChunkInto(ptLarge, false, new byte[ptLarge.length]);
                    throw new AssertionError("Expected BUFFER_TOO_SMALL on >64 KiB chunk");
                } catch (CtaiException ex) {
                    assertEquals(CtaiException.ERR_BUFFER_TOO_SMALL, ex.statusCode(), ">64 KiB undersized status");
                    requiredLarge = ex.requiredLength();
                    assertTrue(requiredLarge > ptLarge.length, ">64 KiB requiredLength() > plaintext length");
                }
                byte[] largeOut = new byte[Math.toIntExact(requiredLarge)];
                int n2 = sealer.sealChunkInto(ptLarge, false, largeOut);
                assertEquals(requiredLarge, (long) n2, "large chunk sealed length matches requiredLength()");
                chunk2 = largeOut;

                // Aliased in-place buffer (plaintext == outBuf) must be handled safely without UB
                byte[] aliased = new byte[4096];
                System.arraycopy(ptFinal, 0, aliased, 0, ptFinal.length);
                assertCtaiStatus(CtaiException.ERR_BUFFER_TOO_SMALL,
                        "sealChunkInto aliased array undersized fails cleanly without UB",
                        () -> sealer.sealChunkInto(aliased, true, aliased));
                int n3 = sealer.sealChunkInto(ptFinal, true, sealBuf);
                chunk3 = Arrays.copyOf(sealBuf, n3);
            }

            // Open all 4 chunks using openChunkInto
            try (StreamOpener opener = ctai.streamOpenerNewExpanded(recipExp, pol, aad)) {
                // Undersized buffer on chunk 0 -> BUFFER_TOO_SMALL (-12) with exact requiredLength(), state preserved
                long reqPt0;
                try {
                    opener.openChunkInto(chunk0, new byte[4]);
                    throw new AssertionError("Expected BUFFER_TOO_SMALL on openChunkInto chunk 0");
                } catch (CtaiException ex) {
                    assertEquals(CtaiException.ERR_BUFFER_TOO_SMALL, ex.statusCode(), "openChunkInto chunk 0 status");
                    reqPt0 = ex.requiredLength();
                    assertEquals((long) ptSmall0.length, reqPt0, "openChunkInto chunk 0 requiredLength()");
                }

                // Retry chunk 0 with exact requiredLength() -> succeeds cleanly
                byte[] exactPt0 = new byte[Math.toIntExact(reqPt0)];
                int p0Len = opener.openChunkInto(chunk0, exactPt0);
                assertEquals(ptSmall0.length, p0Len, "openChunkInto chunk 0 written length");
                assertArrayEquals(ptSmall0, exactPt0, "openChunkInto chunk 0");

                // Empty chunk -> succeeds even with 0-byte outBuf!
                int p1Len = opener.openChunkInto(chunk1, new byte[0]);
                assertEquals(0, p1Len, "openChunkInto empty chunk with 0-byte outBuf");

                // Large (> 64 KiB) chunk -> undersized check reports exact requiredLength(), then spill path succeeds
                long reqPtLarge;
                try {
                    opener.openChunkInto(chunk2, new byte[ptLarge.length - 1]);
                    throw new AssertionError("Expected BUFFER_TOO_SMALL on openChunkInto >64 KiB chunk");
                } catch (CtaiException ex) {
                    assertEquals(CtaiException.ERR_BUFFER_TOO_SMALL, ex.statusCode(), "openChunkInto >64 KiB status");
                    reqPtLarge = ex.requiredLength();
                    assertEquals((long) ptLarge.length, reqPtLarge, "openChunkInto >64 KiB requiredLength()");
                }
                byte[] largePtOut = new byte[Math.toIntExact(reqPtLarge)];
                int p2Len = opener.openChunkInto(chunk2, largePtOut);
                assertEquals(ptLarge.length, p2Len, "openChunkInto large chunk length");
                assertArrayEquals(ptLarge, largePtOut, "openChunkInto large chunk bytes");

                // In-place aliased openChunkInto (chunk == outBuf): since plaintext <= chunk.length, succeeds cleanly!
                byte[] inPlace = chunk3.clone();
                int p3Len = opener.openChunkInto(inPlace, inPlace);
                assertArrayEquals(ptFinal, Arrays.copyOf(inPlace, p3Len), "openChunkInto aliased in-place buffer");

                opener.finish();
            }

            // Closed handles reject sealChunkInto / openChunkInto with ERR_STREAM_STATE_VIOLATION
            StreamSealer closedSealer = ctai.createStreamSealer(Suite.INTEROP_XWING, pol, recip.ek(), aad);
            closedSealer.close();
            assertCtaiStatus(CtaiException.ERR_STREAM_STATE_VIOLATION, "closed StreamSealer.sealChunkInto",
                    () -> closedSealer.sealChunkInto(ptSmall0, true, new byte[4096]));

            StreamOpener closedOpener = ctai.streamOpenerNewExpanded(recipExp, pol, aad);
            closedOpener.close();
            assertCtaiStatus(CtaiException.ERR_STREAM_STATE_VIOLATION, "closed StreamOpener.openChunkInto",
                    () -> closedOpener.openChunkInto(chunk0, new byte[4096]));
        }

        // 0x0102 FrodoKEM cached Matrix A + 0-byte outBuf BUFFER_TOO_SMALL diagnostic & requiredLength() check
        Policy frodoPol = Policy.sovereignMax(1, false);
        try (KemKeypair frodoRecip = ctai.kemKeygen(Suite.SOVEREIGN_MAX_FRODO, 1);
             ExpandedKemKey frodoExp = ctai.expandKemKeyCachedMatrixA(Suite.SOVEREIGN_MAX_FRODO, frodoRecip)) {
            byte[] frodoChunk0;
            try (StreamSealer sealer = ctai.createStreamSealer(Suite.SOVEREIGN_MAX_FRODO, frodoPol, frodoRecip.ek(), aad)) {
                long requiredLen;
                try {
                    sealer.sealChunkInto(ptSmall0, true, new byte[0]);
                    throw new AssertionError("Expected BUFFER_TOO_SMALL on 0-byte outBuf");
                } catch (CtaiException ex) {
                    assertEquals(CtaiException.ERR_BUFFER_TOO_SMALL, ex.statusCode(), "0-byte outBuf status");
                    assertEquals(Status.BUFFER_TOO_SMALL, ex.status().orElseThrow(), "0-byte outBuf Status enum");
                    assertTrue(ex.getMessage().contains("required="), "BUFFER_TOO_SMALL message includes required length");
                    requiredLen = ex.requiredLength();
                    assertTrue(requiredLen > ptSmall0.length, "0-byte outBuf requiredLength() populated");
                }
                byte[] buf = new byte[Math.toIntExact(requiredLen)];
                int n = sealer.sealChunkInto(ptSmall0, true, buf);
                assertEquals(requiredLen, (long) n, "0x0102 sealChunkInto exact requiredLength() match");
                frodoChunk0 = buf;
            }
            try (StreamOpener opener = ctai.streamOpenerNewExpanded(frodoExp, frodoPol, aad)) {
                byte[] out = new byte[256];
                int n = opener.openChunkInto(frodoChunk0, out);
                assertArrayEquals(ptSmall0, Arrays.copyOf(out, n), "0x0102 openChunkInto roundtrip");
                opener.finish();
            }
        }

        // Non-BUFFER_TOO_SMALL exceptions report requiredLength() == -1L
        assertEquals(-1L, new CtaiException(CtaiException.ERR_POLICY_VIOLATION, "rejected").requiredLength(),
                "2-arg CtaiException default requiredLength");
        assertEquals(-1L, new CtaiException(CtaiException.ERR_MALFORMED_HEADER, "bad", "op").requiredLength(),
                "3-arg CtaiException default requiredLength");
        try {
            ctai.inspectHeader(new byte[0]);
            throw new AssertionError("Expected ERR_MALFORMED_HEADER");
        } catch (CtaiException ex) {
            assertEquals(CtaiException.ERR_MALFORMED_HEADER, ex.statusCode(), "malformed header status");
            assertEquals(-1L, ex.requiredLength(), "non-BUFFER_TOO_SMALL native exception requiredLength == -1L");
        }
    }

    private static void testBatchOperations(Ctqc ctai) {
        Suite suite = Suite.INTEROP_XWING;
        Policy stePol = Policy.interopXwing(1, true);
        Policy unsignedPol = Policy.interopXwing(1, false);

        try (KemKeypair bob = ctai.kemKeygen(suite, 1);
             SigKeypair alice = ctai.sigKeygen(suite, 1);
             ExpandedKemKey bobExp = ctai.expandKemKey(suite, bob);
             PreparedSigKey alicePrep = ctai.prepareSigKey(suite, alice)) {

            // 1. openBatchExpanded with mixed valid, empty plaintext, tampered ciphertext, tampered AAD
            byte[] pt0 = "batch-item-0".getBytes(StandardCharsets.UTF_8);
            byte[] pt1 = new byte[0];
            byte[] pt2 = "batch-item-2-will-tamper".getBytes(StandardCharsets.UTF_8);
            byte[] pt3 = "batch-item-3-wrong-aad".getBytes(StandardCharsets.UTF_8);
            byte[] pt4 = "batch-item-4-valid".getBytes(StandardCharsets.UTF_8);

            byte[] aad0 = "aad-0".getBytes(StandardCharsets.UTF_8);
            byte[] aad1 = new byte[0];
            byte[] aad2 = "aad-2".getBytes(StandardCharsets.UTF_8);
            byte[] aad3 = "aad-3".getBytes(StandardCharsets.UTF_8);
            byte[] aad4 = "aad-4".getBytes(StandardCharsets.UTF_8);

            byte[] env0 = ctai.sealPrepared(alicePrep, stePol, bob.ek(), pt0, aad0);
            byte[] env1 = ctai.sealPrepared(alicePrep, stePol, bob.ek(), pt1, aad1);
            byte[] env2 = ctai.sealPrepared(alicePrep, stePol, bob.ek(), pt2, aad2);
            byte[] env2Tampered = env2.clone();
            env2Tampered[env2Tampered.length - 1] ^= 0x01;
            byte[] env3 = ctai.sealPrepared(alicePrep, stePol, bob.ek(), pt3, aad3);
            byte[] env4 = ctai.sealPrepared(alicePrep, stePol, bob.ek(), pt4, aad4);

            List<byte[]> batchEnvs = List.of(env0, env1, env2Tampered, env3, env4);
            List<byte[]> batchAads = Arrays.asList(aad0, null, aad2, "wrong-aad".getBytes(StandardCharsets.UTF_8), aad4);

            List<BatchOpenResult> results = ctai.openBatchExpanded(bobExp, stePol, alice.vk(), batchEnvs, batchAads);
            assertEquals(5, results.size(), "openBatchExpanded result count");

            assertTrue(results.get(0).isOk(), "batch item 0 ok");
            assertEquals(Status.OK, results.get(0).status().orElseThrow(), "batch item 0 status");
            assertArrayEquals(pt0, results.get(0).plaintext(), "batch item 0 plaintext");

            assertTrue(results.get(1).isOk(), "batch item 1 (empty pt) ok");
            assertTrue(results.get(1).plaintext() != null && results.get(1).plaintext().length == 0,
                    "batch item 1 empty plaintext non-null byte[0]");

            assertTrue(!results.get(2).isOk(), "batch item 2 tampered fails");
            assertEquals(CtaiException.ERR_AUTHENTICATION_FAILED, results.get(2).statusCode(),
                    "batch item 2 AUTHENTICATION_FAILED");
            assertTrue(results.get(2).plaintext() == null, "batch item 2 failed plaintext is null");

            assertTrue(!results.get(3).isOk(), "batch item 3 wrong AAD fails");
            assertEquals(CtaiException.ERR_AUTHENTICATION_FAILED, results.get(3).statusCode(),
                    "batch item 3 AUTHENTICATION_FAILED");
            assertTrue(results.get(3).plaintext() == null, "batch item 3 failed plaintext is null");

            assertTrue(results.get(4).isOk(), "batch item 4 ok");
            assertArrayEquals(pt4, results.get(4).plaintext(), "batch item 4 plaintext");

            // Unsigned batch overload without expectedSenderVk + null aads
            byte[] u0 = ctai.seal(suite, unsignedPol, bob.ek(), pt0, null);
            byte[] u1 = ctai.seal(suite, unsignedPol, bob.ek(), pt4, null);
            List<BatchOpenResult> uResults = ctai.openBatchExpanded(bobExp, unsignedPol, List.of(u0, u1), null);
            assertEquals(2, uResults.size(), "unsigned batch count");
            assertArrayEquals(pt0, uResults.get(0).plaintext(), "unsigned batch item 0");
            assertArrayEquals(pt4, uResults.get(1).plaintext(), "unsigned batch item 1");

            // Empty batch returns empty list
            assertEquals(0, ctai.openBatchExpanded(bobExp, unsignedPol, List.of(), null).size(),
                    "empty openBatchExpanded");

            // Mismatched AAD count throws IllegalArgumentException
            assertThrows(IllegalArgumentException.class, "openBatchExpanded mismatched aads size",
                    () -> ctai.openBatchExpanded(bobExp, unsignedPol, List.of(u0, u1), List.of(aad0)));

            // Global error (invalid expectedSenderVk) throws CtaiException
            assertCtaiStatus(CtaiException.ERR_MALFORMED_HEADER, "openBatchExpanded bad expectedSenderVk",
                    () -> ctai.openBatchExpanded(bobExp, stePol, new byte[4], List.of(env0), List.of(aad0)));

            // 2. verifyBatch: attached batch with mixed valid, tampered, and wrong AAD
            byte[] s0 = ctai.signPrepared(alicePrep, unsignedPol, pt0, aad0, false);
            byte[] s1 = ctai.signPrepared(alicePrep, unsignedPol, pt4, aad4, false);
            byte[] s1Tampered = s1.clone();
            s1Tampered[s1Tampered.length - 1] ^= 0x01;
            byte[] s2 = ctai.signPrepared(alicePrep, unsignedPol, pt0, aad2, false);

            int[] attStatuses = ctai.verifyBatch(
                    suite, unsignedPol, alice.vk(),
                    List.of(s0, s1Tampered, s2),
                    List.of(aad0, aad4, "bad-aad".getBytes(StandardCharsets.UTF_8)));
            assertEquals(3, attStatuses.length, "verifyBatch attached length");
            assertEquals(CtaiException.OK, attStatuses[0], "verifyBatch attached[0] OK");
            assertEquals(CtaiException.ERR_AUTHENTICATION_FAILED, attStatuses[1], "verifyBatch attached[1] tampered");
            assertEquals(CtaiException.ERR_AUTHENTICATION_FAILED, attStatuses[2], "verifyBatch attached[2] wrong AAD");

            // Mixed detached + 0-byte detached + attached (null detached entry) + tampered detached
            byte[] d0 = ctai.signPrepared(alicePrep, unsignedPol, pt0, aad0, true);
            byte[] dEmpty = ctai.signPrepared(alicePrep, unsignedPol, new byte[0], null, true);
            byte[] dBad = ctai.signPrepared(alicePrep, unsignedPol, pt4, aad4, true);

            int[] mixedStatuses = ctai.verifyBatch(
                    suite, unsignedPol, alice.vk(),
                    List.of(d0, dEmpty, s0, dBad),
                    Arrays.asList(pt0, new byte[0], null, "tampered-msg".getBytes(StandardCharsets.UTF_8)),
                    Arrays.asList(aad0, null, aad0, aad4));
            assertEquals(4, mixedStatuses.length, "verifyBatch mixed length");
            assertEquals(CtaiException.OK, mixedStatuses[0], "verifyBatch detached valid");
            assertEquals(CtaiException.OK, mixedStatuses[1], "verifyBatch 0-byte detached valid");
            assertEquals(CtaiException.OK, mixedStatuses[2], "verifyBatch attached with null detached slot");
            assertEquals(CtaiException.ERR_AUTHENTICATION_FAILED, mixedStatuses[3], "verifyBatch tampered detached msg");

            // Empty verifyBatch returns empty int[]
            assertEquals(0, ctai.verifyBatch(suite, unsignedPol, alice.vk(), List.of(), null).length,
                    "empty verifyBatch");

            // Mismatched sizes throw IllegalArgumentException
            assertThrows(IllegalArgumentException.class, "verifyBatch mismatched detachedMessages size",
                    () -> ctai.verifyBatch(suite, unsignedPol, alice.vk(), List.of(d0, dEmpty), List.of(pt0), null));
            assertThrows(IllegalArgumentException.class, "verifyBatch mismatched aads size",
                    () -> ctai.verifyBatch(suite, unsignedPol, alice.vk(), List.of(s0, s2), List.of(aad0)));

            // Global error on invalid senderVk
            assertCtaiStatus(CtaiException.ERR_MALFORMED_HEADER, "verifyBatch invalid senderVk",
                    () -> ctai.verifyBatch(suite, unsignedPol, new byte[4], List.of(s0), List.of(aad0)));
        }
    }

    private static void testBatchDefensiveSnapshot(Ctqc ctai) {
        final class ShrinkingList extends AbstractList<byte[]> {
            private final byte[][] items;
            private final int shrunkSize;
            private int sizeCalls = 0;

            ShrinkingList(byte[][] items, int shrunkSize) {
                this.items = items;
                this.shrunkSize = shrunkSize;
            }

            @Override
            public int size() {
                return sizeCalls++ == 0 ? items.length : shrunkSize;
            }

            @Override
            public byte[] get(int index) {
                int limit = sizeCalls <= 1 ? items.length : shrunkSize;
                if (index < 0 || index >= limit) {
                    throw new IndexOutOfBoundsException("index=" + index + ", size=" + limit);
                }
                return items[index];
            }
        }

        final class SnapshotThenShrinkList extends AbstractList<byte[]> {
            private final byte[][] items;
            private final int shrunkSize;
            private boolean shrunk = false;

            SnapshotThenShrinkList(byte[][] items, int shrunkSize) {
                this.items = items;
                this.shrunkSize = shrunkSize;
            }

            @Override
            public int size() {
                if (!shrunk) {
                    shrunk = true;
                    return items.length;
                }
                return shrunkSize;
            }

            @Override
            public byte[] get(int index) {
                int limit = shrunk ? shrunkSize : items.length;
                if (index < 0 || index >= limit) {
                    throw new IndexOutOfBoundsException("index=" + index + ", size=" + limit);
                }
                return items[index];
            }

            @Override
            public <T> T[] toArray(T[] a) {
                shrunk = true;
                return Arrays.asList(items).toArray(a);
            }
        }

        Suite suite = Suite.INTEROP_XWING;
        Policy pol = Policy.interopXwing(1, false);

        try (KemKeypair bob = ctai.kemKeygen(suite, 1);
             SigKeypair alice = ctai.sigKeygen(suite, 1);
             ExpandedKemKey bobExp = ctai.expandKemKey(suite, bob);
             PreparedSigKey alicePrep = ctai.prepareSigKey(suite, alice)) {

            byte[] pt0 = "snapshot-pt-0".getBytes(StandardCharsets.UTF_8);
            byte[] pt1 = "snapshot-pt-1".getBytes(StandardCharsets.UTF_8);
            byte[] pt2 = "snapshot-pt-2".getBytes(StandardCharsets.UTF_8);
            byte[] aad0 = "snapshot-aad-0".getBytes(StandardCharsets.UTF_8);
            byte[] aad1 = "snapshot-aad-1".getBytes(StandardCharsets.UTF_8);
            byte[] aad2 = "snapshot-aad-2".getBytes(StandardCharsets.UTF_8);

            byte[] env0 = ctai.seal(suite, pol, bob.ek(), pt0, null);
            byte[] env1 = ctai.seal(suite, pol, bob.ek(), pt1, null);
            byte[] env2 = ctai.seal(suite, pol, bob.ek(), pt2, null);

            byte[] envAad0 = ctai.seal(suite, pol, bob.ek(), pt0, aad0);
            byte[] envAad1 = ctai.seal(suite, pol, bob.ek(), pt1, aad1);
            byte[] envAad2 = ctai.seal(suite, pol, bob.ek(), pt2, aad2);

            byte[] sig0 = ctai.signPrepared(alicePrep, pol, pt0, null, false);
            byte[] sig1 = ctai.signPrepared(alicePrep, pol, pt1, null, false);
            byte[] sig2 = ctai.signPrepared(alicePrep, pol, pt2, null, false);

            byte[] det0 = ctai.signPrepared(alicePrep, pol, pt0, aad0, true);
            byte[] det1 = ctai.signPrepared(alicePrep, pol, pt1, aad1, true);
            byte[] det2 = ctai.signPrepared(alicePrep, pol, pt2, aad2, true);

            // 1. AbstractList whose .size() shrinks on subsequent reads (no OOB native read)
            List<BatchOpenResult> shrunkOpen = ctai.openBatchExpanded(
                    bobExp, pol, new ShrinkingList(new byte[][]{env0, env1, env2}, 1), null);
            assertEquals(1, shrunkOpen.size(), "shrinking envelopes snapshot count");
            assertTrue(shrunkOpen.get(0).isOk(), "shrinking envelopes item 0 ok");
            assertArrayEquals(pt0, shrunkOpen.get(0).plaintext(), "shrinking envelopes item 0 plaintext");

            assertThrows(IllegalArgumentException.class, "shrinking aads fails cleanly before FFI",
                    () -> ctai.openBatchExpanded(
                            bobExp,
                            pol,
                            List.of(envAad0, envAad1, envAad2),
                            new ShrinkingList(new byte[][]{aad0, aad1, aad2}, 1)));

            int[] shrunkVerify = ctai.verifyBatch(
                    suite, pol, alice.vk(), new ShrinkingList(new byte[][]{sig0, sig1, sig2}, 1), null);
            assertEquals(1, shrunkVerify.length, "shrinking verify envelopes snapshot count");
            assertEquals(CtaiException.OK, shrunkVerify[0], "shrinking verify item 0 ok");

            assertThrows(IllegalArgumentException.class, "shrinking verify detachedMessages fails cleanly",
                    () -> ctai.verifyBatch(
                            suite,
                            pol,
                            alice.vk(),
                            List.of(det0, det1, det2),
                            new ShrinkingList(new byte[][]{pt0, pt1, pt2}, 1),
                            List.of(aad0, aad1, aad2)));

            assertThrows(IllegalArgumentException.class, "shrinking verify aads fails cleanly",
                    () -> ctai.verifyBatch(
                            suite,
                            pol,
                            alice.vk(),
                            List.of(det0, det1, det2),
                            List.of(pt0, pt1, pt2),
                            new ShrinkingList(new byte[][]{aad0, aad1, aad2}, 1)));

            // 2. Atomic snapshot (CopyOnWriteArrayList semantics): full initial snapshot processed cleanly
            List<BatchOpenResult> fullOpen = ctai.openBatchExpanded(
                    bobExp,
                    pol,
                    new SnapshotThenShrinkList(new byte[][]{envAad0, envAad1, envAad2}, 1),
                    new SnapshotThenShrinkList(new byte[][]{aad0, aad1, aad2}, 1));
            assertEquals(3, fullOpen.size(), "initial snapshot openBatchExpanded count");
            assertArrayEquals(pt0, fullOpen.get(0).plaintext(), "initial snapshot open[0]");
            assertArrayEquals(pt1, fullOpen.get(1).plaintext(), "initial snapshot open[1]");
            assertArrayEquals(pt2, fullOpen.get(2).plaintext(), "initial snapshot open[2]");

            int[] fullVerify = ctai.verifyBatch(
                    suite,
                    pol,
                    alice.vk(),
                    new SnapshotThenShrinkList(new byte[][]{det0, det1, det2}, 1),
                    new SnapshotThenShrinkList(new byte[][]{pt0, pt1, pt2}, 1),
                    new SnapshotThenShrinkList(new byte[][]{aad0, aad1, aad2}, 1));
            assertEquals(3, fullVerify.length, "initial snapshot verifyBatch count");
            assertEquals(CtaiException.OK, fullVerify[0], "initial snapshot verify[0]");
            assertEquals(CtaiException.OK, fullVerify[1], "initial snapshot verify[1]");
            assertEquals(CtaiException.OK, fullVerify[2], "initial snapshot verify[2]");

            // 3. Concurrent CopyOnWriteArrayList mutation stress test
            CopyOnWriteArrayList<byte[]> liveEnvs = new CopyOnWriteArrayList<>(List.of(env0, env1, env2));
            CopyOnWriteArrayList<byte[]> liveSigs = new CopyOnWriteArrayList<>(List.of(sig0, sig1, sig2));
            AtomicBoolean stop = new AtomicBoolean(false);
            Thread mutator = new Thread(() -> {
                while (!stop.get()) {
                    liveEnvs.remove(env2);
                    liveSigs.remove(sig2);
                    liveEnvs.add(env2);
                    liveSigs.add(sig2);
                }
            }, "ctai-cow-mutator");
            mutator.start();
            try {
                for (int i = 0; i < 20; i++) {
                    List<BatchOpenResult> r = ctai.openBatchExpanded(bobExp, pol, liveEnvs, null);
                    assertTrue(r.size() >= 2 && r.size() <= 3, "concurrent openBatchExpanded snapshot size");
                    for (BatchOpenResult item : r) {
                        assertTrue(item.isOk(), "concurrent openBatchExpanded item ok");
                    }
                    int[] v = ctai.verifyBatch(suite, pol, alice.vk(), liveSigs, null);
                    assertTrue(v.length >= 2 && v.length <= 3, "concurrent verifyBatch snapshot size");
                    for (int st : v) {
                        assertEquals(CtaiException.OK, st, "concurrent verifyBatch item ok");
                    }
                }
            } finally {
                stop.set(true);
                try {
                    mutator.join(5000);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }

            // 4. Null element inside envelopes rejected with NullPointerException
            assertThrows(NullPointerException.class, "openBatchExpanded null envelope element",
                    () -> ctai.openBatchExpanded(bobExp, pol, Arrays.asList(env0, null), null));
            assertThrows(NullPointerException.class, "verifyBatch null envelope element",
                    () -> ctai.verifyBatch(suite, pol, alice.vk(), Arrays.asList(sig0, null), null));
        }
    }

    private static void testTurboAndAegisSuitesAndMatrixACache(Ctqc ctai) {
        // 1. Verify Suite.usesFrodoKem() classification across all 8 suites
        assertTrue(Suite.SOVEREIGN_MAX_FRODO.usesFrodoKem(), "0x0102 uses FrodoKEM");
        assertTrue(Suite.SOVEREIGN_TURBO_MRAE.usesFrodoKem(), "0x0112 uses FrodoKEM");
        assertTrue(Suite.SOVEREIGN_TURBO_SW_MRAE.usesFrodoKem(), "0x0113 uses FrodoKEM");
        assertTrue(Suite.SOVEREIGN_STREAM_AEGIS.usesFrodoKem(), "0x0114 uses FrodoKEM");
        assertTrue(!Suite.SOVEREIGN_MAX_HQC.usesFrodoKem(), "0x0101 does not use FrodoKEM");
        assertTrue(!Suite.SOVEREIGN_BALANCED.usesFrodoKem(), "0x0103 does not use FrodoKEM");
        assertTrue(!Suite.INTEROP_XWING.usesFrodoKem(), "0x0201 does not use FrodoKEM");
        assertTrue(!Suite.CNSA2_STRICT.usesFrodoKem(), "0x0301 does not use FrodoKEM");

        byte[] pt = "turbo-and-aegis-payload".getBytes(StandardCharsets.UTF_8);
        byte[] aad = "suite:turbo:aad".getBytes(StandardCharsets.UTF_8);

        // 2. 0x0112 (SOVEREIGN_TURBO_MRAE) & 0x0113 (SOVEREIGN_TURBO_SW_MRAE):
        //    accepted under Policy.SOVEREIGN_MAX and report hasCachedMatrixA() == true when cached
        Policy sovMaxUnsigned = Policy.sovereignMax(1, false);
        Policy sovMaxSte = Policy.sovereignMax(1, true);
        for (Suite suite : List.of(Suite.SOVEREIGN_TURBO_MRAE, Suite.SOVEREIGN_TURBO_SW_MRAE)) {
            try (KemKeypair bob = ctai.kemKeygen(suite, 1);
                 SigKeypair alice = ctai.sigKeygen(suite, 1);
                 ExpandedKemKey bobStd = ctai.expandKemKey(suite, bob);
                 ExpandedKemKey bobCached = ctai.expandKemKeyCachedMatrixA(suite, bob);
                 PreparedSigKey alicePrep = ctai.prepareSigKey(suite, alice)) {

                assertTrue(!bobStd.hasCachedMatrixA(), suite + " standard expanded hasCachedMatrixA=false");
                assertTrue(bobCached.hasCachedMatrixA(), suite + " cached Matrix A hasCachedMatrixA=true");

                byte[] env = ctai.sealPrepared(alicePrep, sovMaxSte, bob.ek(), pt, aad);
                assertArrayEquals(pt, ctai.openExpanded(bobCached, sovMaxSte, alice.vk(), env, aad),
                        suite + " openExpanded cached Matrix A");

                // StreamChunk roundtrip with cached Matrix A opener
                byte[] chunk0;
                byte[] chunk1;
                try (StreamSealer sealer = ctai.createStreamSealer(suite, sovMaxUnsigned, bob.ek(), aad)) {
                    chunk0 = sealer.sealChunk("turbo-0|".getBytes(StandardCharsets.UTF_8), false);
                    chunk1 = sealer.sealChunk("turbo-1".getBytes(StandardCharsets.UTF_8), true);
                }
                try (StreamOpener opener = ctai.streamOpenerNewExpanded(bobCached, sovMaxUnsigned, aad)) {
                    String streamOut = new String(opener.openChunk(chunk0), StandardCharsets.UTF_8)
                            + new String(opener.openChunk(chunk1), StandardCharsets.UTF_8);
                    opener.finish();
                    assertEquals("turbo-0|turbo-1", streamOut, suite + " streaming roundtrip");
                }
            }
        }

        // 3. 0x0114 (SOVEREIGN_STREAM_AEGIS):
        //    rejected under Policy.SOVEREIGN_MAX, accepted under Policy.SOVEREIGN_STREAM_HFT,
        //    and reports hasCachedMatrixA() == true when expanded with Matrix A cache
        assertEquals(1, Policy.SOVEREIGN_STREAM_HFT.minKeyEpoch(), "Policy.SOVEREIGN_STREAM_HFT minKeyEpoch is 1");
        Policy hftUnsigned = Policy.sovereignStreamHft(1, false);
        Policy hftSte = Policy.sovereignStreamHft(1, true);
        try (KemKeypair bob = ctai.kemKeygen(Suite.SOVEREIGN_STREAM_AEGIS, 1);
             SigKeypair alice = ctai.sigKeygen(Suite.SOVEREIGN_STREAM_AEGIS, 1);
             ExpandedKemKey bobStd = ctai.expandKemKey(Suite.SOVEREIGN_STREAM_AEGIS, bob);
             ExpandedKemKey bobCached = ctai.expandKemKeyCachedMatrixA(Suite.SOVEREIGN_STREAM_AEGIS, bob);
             PreparedSigKey alicePrep = ctai.prepareSigKey(Suite.SOVEREIGN_STREAM_AEGIS, alice)) {

            assertTrue(!bobStd.hasCachedMatrixA(), "0x0114 standard expanded hasCachedMatrixA=false");
            assertTrue(bobCached.hasCachedMatrixA(), "0x0114 cached Matrix A hasCachedMatrixA=true");

            // Rejected under default Policy.SOVEREIGN_MAX (non-MRAE stream suite requires explicit opt-in)
            assertCtaiStatus(CtaiException.ERR_POLICY_VIOLATION,
                    "0x0114 seal rejected under Policy.SOVEREIGN_MAX",
                    () -> ctai.seal(Suite.SOVEREIGN_STREAM_AEGIS, Policy.SOVEREIGN_MAX, bob.ek(), pt, aad));
            assertCtaiStatus(CtaiException.ERR_POLICY_VIOLATION,
                    "0x0114 createStreamSealer rejected under Policy.SOVEREIGN_MAX",
                    () -> ctai.createStreamSealer(Suite.SOVEREIGN_STREAM_AEGIS, Policy.SOVEREIGN_MAX, bob.ek(), aad));
            assertCtaiStatus(CtaiException.ERR_POLICY_VIOLATION,
                    "0x0114 streamOpenerNewExpanded rejected under Policy.SOVEREIGN_MAX",
                    () -> ctai.streamOpenerNewExpanded(bobCached, Policy.SOVEREIGN_MAX, aad));

            // Accepted under Policy.SOVEREIGN_STREAM_HFT (SingleRecip StE + streaming chunkInto)
            byte[] env = ctai.sealPrepared(alicePrep, hftSte, bob.ek(), pt, aad);
            assertArrayEquals(pt, ctai.openExpanded(bobCached, hftSte, alice.vk(), env, aad),
                    "0x0114 openExpanded under SOVEREIGN_STREAM_HFT");
            assertCtaiStatus(CtaiException.ERR_POLICY_VIOLATION,
                    "0x0114 openExpanded rejected under Policy.SOVEREIGN_MAX",
                    () -> ctai.openExpanded(bobCached, Policy.SOVEREIGN_MAX, alice.vk(), env, aad));

            byte[] c0;
            byte[] c1;
            try (StreamSealer sealer = ctai.createStreamSealer(Suite.SOVEREIGN_STREAM_AEGIS, hftUnsigned, bob.ek(), aad)) {
                byte[] outBuf = new byte[32 * 1024];
                int n0 = sealer.sealChunkInto("aegis-hft-0|".getBytes(StandardCharsets.UTF_8), false, outBuf);
                c0 = Arrays.copyOf(outBuf, n0);
                int n1 = sealer.sealChunkInto("aegis-hft-1-eof".getBytes(StandardCharsets.UTF_8), true, outBuf);
                c1 = Arrays.copyOf(outBuf, n1);
            }
            try (StreamOpener opener = ctai.streamOpenerNewExpanded(bobCached, hftUnsigned, aad)) {
                byte[] ptBuf = new byte[1024];
                int p0 = opener.openChunkInto(c0, ptBuf);
                String part0 = new String(ptBuf, 0, p0, StandardCharsets.UTF_8);
                int p1 = opener.openChunkInto(c1, ptBuf);
                String part1 = new String(ptBuf, 0, p1, StandardCharsets.UTF_8);
                opener.finish();
                assertEquals("aegis-hft-0|aegis-hft-1-eof", part0 + part1, "0x0114 streaming chunkInto roundtrip");
            }
        }
        // 4. Non-FrodoKEM suites always report hasCachedMatrixA() == false even when requested
        for (Suite nonFrodo : List.of(
                Suite.SOVEREIGN_MAX_HQC,
                Suite.SOVEREIGN_BALANCED,
                Suite.INTEROP_XWING,
                Suite.CNSA2_STRICT)) {
            try (KemKeypair kp = ctai.kemKeygen(nonFrodo, 1);
                 ExpandedKemKey exp = ctai.expandKemKeyCachedMatrixA(nonFrodo, kp)) {
                assertTrue(!exp.hasCachedMatrixA(), nonFrodo + " must report hasCachedMatrixA=false");
            }
        }
    }

    private static void testVirtualThreadStreaming(Ctqc ctai) {
        int workerCount = 12;
        byte[] aad = "virtual:stream:aad".getBytes(StandardCharsets.UTF_8);
        byte[] largePayload = new byte[72 * 1024];
        for (int i = 0; i < largePayload.length; i++) {
            largePayload[i] = (byte) ((i * 29 + 11) & 0xFF);
        }

        try (KemKeypair frodoRecip = ctai.kemKeygen(Suite.SOVEREIGN_MAX_FRODO, 1);
             ExpandedKemKey frodoExp = ctai.expandKemKeyCachedMatrixA(Suite.SOVEREIGN_MAX_FRODO, frodoRecip);
             KemKeypair aegisRecip = ctai.kemKeygen(Suite.SOVEREIGN_STREAM_AEGIS, 1);
             ExpandedKemKey aegisExp = ctai.expandKemKeyCachedMatrixA(Suite.SOVEREIGN_STREAM_AEGIS, aegisRecip);
             SigKeypair signer = ctai.sigKeygen(Suite.INTEROP_XWING, 1);
             PreparedSigKey prepSigner = ctai.prepareSigKey(Suite.INTEROP_XWING, signer)) {

            List<Thread> threads = new ArrayList<>(workerCount);
            Throwable[] errors = new Throwable[workerCount];
            CountDownLatch startGate = new CountDownLatch(1);

            for (int i = 0; i < workerCount; i++) {
                final int id = i;
                final boolean useAegis = (id % 2 == 1);
                Thread vt = Thread.ofVirtual().name("ctai-vt-stream-" + id).unstarted(() -> {
                    try {
                        startGate.await();
                        assertTrue(Thread.currentThread().isVirtual(), "worker must run on a virtual thread");

                        Suite suite = useAegis ? Suite.SOVEREIGN_STREAM_AEGIS : Suite.SOVEREIGN_MAX_FRODO;
                        Policy pol = useAegis ? Policy.SOVEREIGN_STREAM_HFT : Policy.SOVEREIGN_MAX;
                        byte[] ek = useAegis ? aegisRecip.ek() : frodoRecip.ek();
                        ExpandedKemKey expKey = useAegis ? aegisExp : frodoExp;

                        byte[] smallPt = ("vt-chunk-0-" + id).getBytes(StandardCharsets.UTF_8);
                        byte[] finalPt = ("vt-chunk-2-eof-" + id).getBytes(StandardCharsets.UTF_8);

                        byte[] c0;
                        byte[] c1;
                        byte[] c2;
                        try (StreamSealer sealer = ctai.createStreamSealer(suite, pol, ek, aad)) {
                            // Query exact buffer size via requiredLength() on virtual thread
                            long req0;
                            try {
                                sealer.sealChunkInto(smallPt, false, new byte[0]);
                                throw new AssertionError("Expected BUFFER_TOO_SMALL on virtual thread");
                            } catch (CtaiException ex) {
                                assertEquals(CtaiException.ERR_BUFFER_TOO_SMALL, ex.statusCode(), "vt BUFFER_TOO_SMALL");
                                req0 = ex.requiredLength();
                            }
                            c0 = new byte[Math.toIntExact(req0)];
                            int n0 = sealer.sealChunkInto(smallPt, false, c0);
                            assertEquals(req0, (long) n0, "vt chunk 0 exact length");

                            // Exercise >64 KiB overflow path on virtual thread
                            c1 = sealer.sealChunk(largePayload, false);

                            byte[] buf2 = new byte[4096];
                            int n2 = sealer.sealChunkInto(finalPt, true, buf2);
                            c2 = Arrays.copyOf(buf2, n2);
                        }

                        HeaderInfo hdr = ctai.inspectHeader(c0);
                        assertEquals(suite, hdr.suite(), "vt inspectHeader suite");
                        assertEquals(EnvelopeType.STREAM_CHUNK, hdr.envelopeType(), "vt inspectHeader type");

                        try (StreamOpener opener = ctai.streamOpenerNewExpanded(expKey, pol, aad)) {
                            byte[] out0 = new byte[smallPt.length];
                            int p0 = opener.openChunkInto(c0, out0);
                            assertEquals(smallPt.length, p0, "vt openChunkInto chunk 0 len");
                            assertArrayEquals(smallPt, out0, "vt openChunkInto chunk 0 bytes");

                            byte[] out1 = new byte[largePayload.length];
                            int p1 = opener.openChunkInto(c1, out1);
                            assertEquals(largePayload.length, p1, "vt openChunkInto large chunk len");
                            assertArrayEquals(largePayload, out1, "vt openChunkInto large chunk bytes");

                            byte[] out2 = opener.openChunk(c2);
                            assertArrayEquals(finalPt, out2, "vt openChunk final bytes");
                            opener.finish();
                        }

                        // Exercise sign & signPrepared on virtual thread
                        byte[] rawSigEnv = ctai.sign(Suite.INTEROP_XWING, Policy.INTEROP_XWING, signer, smallPt, aad, false);
                        assertArrayEquals(smallPt, ctai.verify(Suite.INTEROP_XWING, Policy.INTEROP_XWING, signer.vk(), rawSigEnv, aad),
                                "vt sign/verify");
                        byte[] sigEnv = ctai.signPrepared(prepSigner, Policy.INTEROP_XWING, smallPt, aad, false);
                        assertArrayEquals(smallPt, ctai.verify(Suite.INTEROP_XWING, Policy.INTEROP_XWING, signer.vk(), sigEnv, aad),
                                "vt signPrepared/verify");
                    } catch (Throwable t) {
                        errors[id] = t;
                    }
                });
                threads.add(vt);
                vt.start();
            }

            startGate.countDown();
            for (Thread vt : threads) {
                try {
                    vt.join(TimeUnit.SECONDS.toMillis(30));
                    assertTrue(!vt.isAlive(), "virtual thread timed out: " + vt.getName());
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new AssertionError("Interrupted while waiting for virtual threads", e);
                }
            }
            for (int i = 0; i < workerCount; i++) {
                if (errors[i] != null) {
                    throw new AssertionError("Virtual thread worker " + i + " failed", errors[i]);
                }
            }
        }
    }

    private static void testSessionChannelSuitesIntoAndKeyPhase(Ctqc ctai) {
        // Verify public constants match ctai.h
        assertEquals(64L, Ctqc.SESSION_KEY_PHASE_MIN, "SESSION_KEY_PHASE_MIN");
        assertEquals(1_048_576L, Ctqc.SESSION_KEY_PHASE_MAX, "SESSION_KEY_PHASE_MAX");
        assertEquals(64L, SessionChannel.KEY_PHASE_MIN, "SessionChannel.KEY_PHASE_MIN");
        assertEquals(1_048_576L, SessionChannel.KEY_PHASE_MAX, "SessionChannel.KEY_PHASE_MAX");

        record SessionCase(Suite suite, Policy policy, boolean cacheMatrixA, String label) {
        }

        List<SessionCase> cases = List.of(
                new SessionCase(Suite.SOVEREIGN_MAX_FRODO, Policy.sovereignMax(1, false), true, "0x0102"),
                new SessionCase(Suite.SOVEREIGN_TURBO_MRAE, Policy.sovereignMax(1, false), true, "0x0112"),
                new SessionCase(Suite.SOVEREIGN_TURBO_SW_MRAE, Policy.sovereignMax(1, false), true, "0x0113"),
                new SessionCase(Suite.SOVEREIGN_STREAM_AEGIS, Policy.sovereignStreamHft(1, false), true, "0x0114"),
                new SessionCase(Suite.INTEROP_XWING, Policy.interopXwing(1, false), false, "0x0201")
        );

        for (SessionCase sc : cases) {
            byte[] aad = ("session:aad:" + sc.label()).getBytes(StandardCharsets.UTF_8);
            try (KemKeypair responder = ctai.kemKeygen(sc.suite(), 1);
                 ExpandedKemKey responderDk = sc.cacheMatrixA()
                         ? ctai.expandKemKeyCachedMatrixA(sc.suite(), responder)
                         : ctai.expandKemKey(sc.suite(), responder)) {

                if (sc.cacheMatrixA()) {
                    assertTrue(responderDk.hasCachedMatrixA(), sc.label() + " cached Matrix A active");
                }

                // 0x0114 must be rejected by default Policy.SOVEREIGN_MAX
                if (sc.suite() == Suite.SOVEREIGN_STREAM_AEGIS) {
                    assertCtaiStatus(CtaiException.ERR_POLICY_VIOLATION, "0x0114 sessionInitiate blocked by SOVEREIGN_MAX",
                            () -> ctai.sessionInitiate(sc.suite(), Policy.SOVEREIGN_MAX, responder.ek(), aad));
                }

                // Policy requiring sender signature must be rejected on 0x05 handshake
                Policy sigPol = sc.policy().withRequireSenderSignature(true);
                assertCtaiStatus(CtaiException.ERR_POLICY_VIOLATION, sc.label() + " sessionInitiate rejects requireSenderSignature",
                        () -> ctai.sessionInitiate(sc.suite(), sigPol, responder.ek(), aad));

                // Handshake AAD mismatch must be caught when initiator authenticates ServerHello
                SessionInitiateResult badAadInit = ctai.sessionInitiate(sc.suite(), sc.policy(), responder.ek(), aad);
                try (SessionPending badAadPending = badAadInit.pending()) {
                    SessionAcceptResult badAadAcc = ctai.sessionAcceptExpanded(
                            sc.suite(), sc.policy(), responderDk, badAadInit.clientHello(),
                            "wrong-aad".getBytes(StandardCharsets.UTF_8));
                    try (SessionChannel badAadServer = badAadAcc.channel()) {
                        assertTrue(!badAadServer.isClosed(), sc.label() + " responder channel open before close");
                        assertCtaiStatus(CtaiException.ERR_AUTHENTICATION_FAILED, sc.label() + " finish rejects wrong-AAD ServerHello",
                                () -> badAadPending.finish(badAadAcc.serverHello()));
                    }
                }

                SessionInitiateResult init = ctai.sessionInitiate(sc.suite(), sc.policy(), responder.ek(), aad);
                try (SessionPending pending = init.pending()) {
                    // Suite mismatch on accept must fail with ERR_INVALID_ARGUMENT
                    Suite wrongSuite = sc.suite() == Suite.INTEROP_XWING
                            ? Suite.SOVEREIGN_MAX_FRODO
                            : Suite.INTEROP_XWING;
                    assertCtaiStatus(CtaiException.ERR_INVALID_ARGUMENT, sc.label() + " accept suite mismatch",
                            () -> ctai.sessionAcceptExpanded(wrongSuite, sc.policy(), responderDk, init.clientHello(), aad));

                    SessionAcceptResult accepted = ctai.sessionAcceptExpanded(
                            sc.suite(), sc.policy(), responderDk, init.clientHello(), aad);
                    try (SessionChannel server = accepted.channel();
                         SessionChannel client = pending.finish(accepted.serverHello())) {

                        // Second finish() on already-consumed SessionPending must return ERR_STREAM_STATE_VIOLATION
                        assertCtaiStatus(CtaiException.ERR_STREAM_STATE_VIOLATION, sc.label() + " double finish rejected",
                                () -> pending.finish(accepted.serverHello()));

                        SessionInfo cInfo = client.info();
                        SessionInfo sInfo = server.info();
                        assertEquals(sc.suite().code(), cInfo.suiteId(), sc.label() + " client suiteId");
                        assertEquals(sc.suite(), cInfo.suite(), sc.label() + " client suite()");
                        assertEquals(0L, cInfo.pqRekeyEpoch(), sc.label() + " client initial pqRekeyEpoch");
                        assertEquals(0L, cInfo.txPhaseGeneration(), sc.label() + " client initial txPhase");
                        assertEquals(0L, cInfo.rxPhaseGeneration(), sc.label() + " client initial rxPhase");
                        assertEquals(cInfo, sInfo, sc.label() + " initial server info matches client info");

                        // Bidirectional sealFrame / openFrame + empty 0-byte payload
                        byte[] msgC2S = ("c2s-" + sc.label()).getBytes(StandardCharsets.UTF_8);
                        byte[] msgS2C = ("s2c-" + sc.label()).getBytes(StandardCharsets.UTF_8);

                        byte[] f0 = client.sealFrame(msgC2S);
                        HeaderInfo fHdr = ctai.inspectHeader(f0);
                        assertEquals(sc.suite(), fHdr.suite(), sc.label() + " frame header suite");
                        assertEquals(EnvelopeType.SESSION_CHANNEL, fHdr.envelopeType(), sc.label() + " frame header type");
                        assertEquals(client.frameWireLen(msgC2S.length), f0.length, sc.label() + " frameWireLen matches");
                        assertArrayEquals(msgC2S, server.openFrame(f0), sc.label() + " c2s roundtrip");

                        // Replay of f0 must be rejected
                        assertCtaiStatus(CtaiException.ERR_STREAM_STATE_VIOLATION, sc.label() + " replay rejected",
                                () -> server.openFrame(f0));

                        byte[] f1 = server.sealFrame(msgS2C);
                        assertArrayEquals(msgS2C, client.openFrame(f1), sc.label() + " s2c roundtrip");

                        byte[] emptyFrame = client.sealFrame(new byte[0]);
                        assertEquals(0, server.openFrame(emptyFrame).length, sc.label() + " empty 0-byte frame");
                    }
                }
            }
        }

        // Detailed sealFrameInto / openFrameInto (offsets, BUFFER_TOO_SMALL, >64 KiB spill, in-place alias, auth wipe)
        // plus Key Phase rotation at threshold 64 on 0x0114 (AEGIS-256) and 0x0201 (X-Wing)
        Policy xwingPol = Policy.interopXwing(1, false);
        byte[] aad = "session:into:keyphase".getBytes(StandardCharsets.UTF_8);
        try (KemKeypair resp = ctai.kemKeygen(Suite.INTEROP_XWING, 1);
             ExpandedKemKey respDk = ctai.expandKemKey(Suite.INTEROP_XWING, resp)) {

            SessionInitiateResult init = ctai.sessionInitiate(Suite.INTEROP_XWING, xwingPol, resp.ek(), aad);
            try (SessionPending pending = init.pending()) {
                SessionAcceptResult acc = ctai.sessionAcceptExpanded(
                        Suite.INTEROP_XWING, xwingPol, respDk, init.clientHello(), aad);
                try (SessionChannel server = acc.channel();
                     SessionChannel client = pending.finish(acc.serverHello())) {

                    // Negative plaintextLen rejected
                    assertThrows(IllegalArgumentException.class, "negative frameWireLen throws",
                            () -> client.frameWireLen(-1));

                    // Out-of-bounds offset/len checks
                    assertThrows(IndexOutOfBoundsException.class, "sealFrameInto negative offset",
                            () -> client.sealFrameInto(new byte[]{1}, new byte[128], -1, 16));
                    assertThrows(IndexOutOfBoundsException.class, "sealFrameInto overflow len",
                            () -> client.sealFrameInto(new byte[]{1}, new byte[128], 100, 32));
                    assertThrows(IndexOutOfBoundsException.class, "openFrameInto overflow len",
                            () -> server.openFrameInto(new byte[]{1}, new byte[16], 8, 16));

                    // 1. sealFrameInto BUFFER_TOO_SMALL probe (0-byte capacity) -> exact requiredLength(), state preserved
                    byte[] smallPt = "session-into-offset-payload".getBytes(StandardCharsets.UTF_8);
                    int expectedWireLen = client.frameWireLen(smallPt.length);
                    long requiredWire;
                    try {
                        client.sealFrameInto(smallPt, new byte[0], 0, 0);
                        throw new AssertionError("Expected BUFFER_TOO_SMALL on sealFrameInto 0-cap probe");
                    } catch (CtaiException ex) {
                        assertEquals(CtaiException.ERR_BUFFER_TOO_SMALL, ex.statusCode(), "sealFrameInto probe status");
                        requiredWire = ex.requiredLength();
                        assertEquals((long) expectedWireLen, requiredWire, "sealFrameInto requiredLength matches frameWireLen");
                    }

                    // Write into middle of a buffer with canary guards on both sides
                    byte[] framedBuf = new byte[16 + expectedWireLen + 16];
                    Arrays.fill(framedBuf, (byte) 0x5A);
                    int sealedN = client.sealFrameInto(smallPt, framedBuf, 16, expectedWireLen);
                    assertEquals(expectedWireLen, sealedN, "sealFrameInto exact offset write count");
                    for (int i = 0; i < 16; i++) {
                        assertEquals((byte) 0x5A, framedBuf[i], "sealFrameInto leading canary intact");
                        assertEquals((byte) 0x5A, framedBuf[16 + expectedWireLen + i], "sealFrameInto trailing canary intact");
                    }
                    byte[] wire0 = Arrays.copyOfRange(framedBuf, 16, 16 + sealedN);

                    // 2. openFrameInto BUFFER_TOO_SMALL probe -> exact pt length, replay window unchanged
                    long requiredPt;
                    try {
                        server.openFrameInto(wire0, new byte[4], 0, 4);
                        throw new AssertionError("Expected BUFFER_TOO_SMALL on openFrameInto undersized");
                    } catch (CtaiException ex) {
                        assertEquals(CtaiException.ERR_BUFFER_TOO_SMALL, ex.statusCode(), "openFrameInto probe status");
                        requiredPt = ex.requiredLength();
                        assertEquals((long) smallPt.length, requiredPt, "openFrameInto requiredLength == plaintext.length");
                    }

                    // Tampered frame authentication failure must not corrupt destination buffer canaries
                    byte[] tamperedWire0 = wire0.clone();
                    tamperedWire0[tamperedWire0.length - 1] ^= 0x01;
                    byte[] ptBuf = new byte[12 + smallPt.length + 12];
                    Arrays.fill(ptBuf, (byte) 0x3C);
                    assertCtaiStatus(CtaiException.ERR_AUTHENTICATION_FAILED, "openFrameInto tampered frame rejected",
                            () -> server.openFrameInto(tamperedWire0, ptBuf, 12, smallPt.length));
                    for (byte b : ptBuf) {
                        assertEquals((byte) 0x3C, b, "openFrameInto auth failure must not dirty caller outBuf");
                    }

                    // Retry valid wire0 into offset sub-slice
                    int openedN = server.openFrameInto(wire0, ptBuf, 12, smallPt.length);
                    assertEquals(smallPt.length, openedN, "openFrameInto exact written count");
                    assertArrayEquals(smallPt, Arrays.copyOfRange(ptBuf, 12, 12 + openedN), "openFrameInto exact bytes");
                    for (int i = 0; i < 12; i++) {
                        assertEquals((byte) 0x3C, ptBuf[i], "openFrameInto leading canary intact");
                        assertEquals((byte) 0x3C, ptBuf[12 + smallPt.length + i], "openFrameInto trailing canary intact");
                    }

                    // 3. Large (> 64 KiB) spill path on both sealFrameInto/openFrameInto AND sealFrame/openFrame
                    byte[] largePt = new byte[80 * 1024];
                    for (int i = 0; i < largePt.length; i++) {
                        largePt[i] = (byte) ((i * 31 + 7) & 0xFF);
                    }
                    int largeWireLen = client.frameWireLen(largePt.length);
                    byte[] largeWire = new byte[largeWireLen];
                    assertEquals(largeWireLen, client.sealFrameInto(largePt, largeWire), "large sealFrameInto");
                    byte[] largeOut = new byte[largePt.length];
                    assertEquals(largePt.length, server.openFrameInto(largeWire, largeOut), "large openFrameInto");
                    assertArrayEquals(largePt, largeOut, "large >64 KiB roundtrip via Into");

                    byte[] largeWireAlloc = server.sealFrame(largePt);
                    assertArrayEquals(largePt, client.openFrame(largeWireAlloc), "large >64 KiB roundtrip via openFrame");

                    // 4. In-place aliased openFrameInto (frame == outBuf) works safely
                    byte[] aliasPt = "in-place-session-open".getBytes(StandardCharsets.UTF_8);
                    byte[] aliasFrame = client.sealFrame(aliasPt);
                    int aliasN = server.openFrameInto(aliasFrame, aliasFrame, 0, aliasFrame.length);
                    assertArrayEquals(aliasPt, Arrays.copyOf(aliasFrame, aliasN), "openFrameInto aliased in-place");

                    // 5. Key Phase rotation bounds and active ratchet at threshold = 64
                    assertCtaiStatus(CtaiException.ERR_INVALID_ARGUMENT, "keyPhaseLimit < 64 rejected",
                            () -> client.setKeyPhaseLimit(63L));
                    assertCtaiStatus(CtaiException.ERR_INVALID_ARGUMENT, "keyPhaseLimit == 0 rejected",
                            () -> client.setKeyPhaseLimit(0L));
                    assertCtaiStatus(CtaiException.ERR_INVALID_ARGUMENT, "keyPhaseLimit negative rejected",
                            () -> client.setKeyPhaseLimit(-1L));
                    assertCtaiStatus(CtaiException.ERR_INVALID_ARGUMENT, "keyPhaseLimit > 1_048_576 rejected",
                            () -> client.setKeyPhaseLimit(SessionChannel.KEY_PHASE_MAX + 1L));

                    client.setKeyPhaseLimit(SessionChannel.KEY_PHASE_MIN);
                    server.setKeyPhaseLimit(SessionChannel.KEY_PHASE_MIN);
                    byte[] reusableWire = new byte[client.frameWireLen(32)];
                    byte[] reusablePt = new byte[32];
                    for (int i = 0; i < 70; i++) {
                        byte[] payload = ("kp-frame-" + i).getBytes(StandardCharsets.UTF_8);
                        int w = client.sealFrameInto(payload, reusableWire, 0, reusableWire.length);
                        byte[] frameSlice = Arrays.copyOf(reusableWire, w);
                        int p = server.openFrameInto(frameSlice, reusablePt, 0, reusablePt.length);
                        assertArrayEquals(payload, Arrays.copyOf(reusablePt, p), "keyPhase frame " + i);
                    }
                    assertTrue(client.info().txPhaseGeneration() >= 1L,
                            "client txPhaseGeneration incremented after >=64 frames: " + client.info());
                    assertTrue(server.info().rxPhaseGeneration() >= 1L,
                            "server rxPhaseGeneration incremented after >=64 frames: " + server.info());
                }
            }
        }
    }

    private static void testSessionChannelPqRekeyAndLifecycle(Ctqc ctai) {
        Suite suite = Suite.SOVEREIGN_STREAM_AEGIS;
        Policy hftPol = Policy.sovereignStreamHft(1, false);
        byte[] aad = "session:rekey:aegis".getBytes(StandardCharsets.UTF_8);

        try (KemKeypair resp = ctai.kemKeygen(suite, 1);
             KemKeypair respEpoch2 = ctai.kemKeygen(suite, 2);
             ExpandedKemKey respDk1 = ctai.expandKemKeyCachedMatrixA(suite, resp);
             ExpandedKemKey respDk2 = ctai.expandKemKeyCachedMatrixA(suite, respEpoch2);
             KemKeypair wrongSuiteKp = ctai.kemKeygen(Suite.INTEROP_XWING, 2);
             ExpandedKemKey wrongSuiteDk = ctai.expandKemKey(Suite.INTEROP_XWING, wrongSuiteKp)) {

            SessionInitiateResult init = ctai.sessionInitiate(suite, hftPol, resp.ek(), aad);
            try (SessionPending pending = init.pending()) {
                SessionAcceptResult acc = ctai.sessionAcceptExpanded(suite, hftPol, respDk1, init.clientHello(), aad);
                try (SessionChannel server = acc.channel();
                     SessionChannel client = pending.finish(acc.serverHello())) {

                    // Pre-rekey traffic
                    byte[] preMsg = "epoch-0-msg".getBytes(StandardCharsets.UTF_8);
                    assertArrayEquals(preMsg, server.openFrame(client.sealFrame(preMsg)), "pre-rekey c2s");
                    assertEquals(0L, client.info().pqRekeyEpoch(), "pre-rekey client epoch 0");
                    assertEquals(0L, server.info().pqRekeyEpoch(), "pre-rekey server epoch 0");

                    // Responder attempting initiatePqRekey must fail with ERR_STREAM_STATE_VIOLATION
                    assertCtaiStatus(CtaiException.ERR_STREAM_STATE_VIOLATION, "responder initiatePqRekey rejected",
                            () -> server.initiatePqRekey(hftPol, respEpoch2.ek()));

                    // Initiator starts PQ rekey #1, double-initiate rejected, then cancels it
                    SessionRekeyResult firstAttempt = client.initiatePqRekey(hftPol, respEpoch2.ek());
                    try (SessionPendingRekey cancelledPending = firstAttempt.pendingRekey()) {
                        assertTrue(!cancelledPending.isClosed(), "cancelledPending open before close");
                        assertCtaiStatus(CtaiException.ERR_STREAM_STATE_VIOLATION,
                                "second in-flight initiatePqRekey rejected",
                                () -> client.initiatePqRekey(hftPol, respEpoch2.ek()));

                        client.cancelPendingPqRekey();
                        assertEquals(0L, client.info().pqRekeyEpoch(), "epoch remains 0 after cancel");
                    }

                    // Fresh PQ rekey succeeds after cancel
                    SessionRekeyResult rekey = client.initiatePqRekey(hftPol, respEpoch2.ek());
                    try (SessionPendingRekey pendingRekey = rekey.pendingRekey()) {
                        // Cross-suite ExpandedKemKey rejected on applyPqRekeyExpanded
                        assertCtaiStatus(CtaiException.ERR_INVALID_ARGUMENT,
                                "applyPqRekeyExpanded rejects suite-mismatched ExpandedKemKey",
                                () -> server.applyPqRekeyExpanded(hftPol, wrongSuiteDk, rekey.rekeyWire()));

                        // Responder applies PQ rekey with cached Matrix A key
                        server.applyPqRekeyExpanded(hftPol, respDk2, rekey.rekeyWire());
                        assertEquals(1L, server.info().pqRekeyEpoch(), "server advanced to pqRekeyEpoch 1");

                        // Initiator activates pending rekey
                        client.activatePqRekey(pendingRekey);
                        assertEquals(1L, client.info().pqRekeyEpoch(), "client advanced to pqRekeyEpoch 1");

                        // Re-activating consumed SessionPendingRekey must fail cleanly; close() remains safe
                        assertCtaiStatus(CtaiException.ERR_STREAM_STATE_VIOLATION,
                                "double activatePqRekey rejected",
                                () -> client.activatePqRekey(pendingRekey));
                    }

                    // Bidirectional frames under PQ PCS rekey epoch 1
                    byte[] postC2S = "epoch-1-c2s".getBytes(StandardCharsets.UTF_8);
                    byte[] postS2C = "epoch-1-s2c".getBytes(StandardCharsets.UTF_8);
                    assertArrayEquals(postC2S, server.openFrame(client.sealFrame(postC2S)), "post-rekey c2s");
                    assertArrayEquals(postS2C, client.openFrame(server.sealFrame(postS2C)), "post-rekey s2c");

                    // Closed ExpandedKemKey rejected on applyPqRekeyExpanded with IllegalStateException
                    ExpandedKemKey closedDk = ctai.expandKemKey(suite, respEpoch2);
                    closedDk.close();
                    assertThrows(IllegalStateException.class, "applyPqRekeyExpanded with closed ExpandedKemKey",
                            () -> server.applyPqRekeyExpanded(hftPol, closedDk, rekey.rekeyWire()));
                }
            }
        }

        // Closed handle lifecycle & Cleaner GC collectibility for SessionPending, SessionChannel, SessionPendingRekey
        Policy xwingPol = Policy.interopXwing(1, false);
        try (KemKeypair resp = ctai.kemKeygen(Suite.INTEROP_XWING, 1);
             ExpandedKemKey respDk = ctai.expandKemKey(Suite.INTEROP_XWING, resp)) {

            SessionInitiateResult initClosed = ctai.sessionInitiate(Suite.INTEROP_XWING, xwingPol, resp.ek(), null);
            SessionPending closedPending = initClosed.pending();
            assertTrue(!closedPending.isClosed(), "SessionPending open initially");
            closedPending.close();
            closedPending.close(); // idempotent
            assertTrue(closedPending.isClosed(), "SessionPending closed after close()");
            assertCtaiStatus(CtaiException.ERR_STREAM_STATE_VIOLATION, "closed SessionPending.finish",
                    () -> closedPending.finish(new byte[32]));

            SessionInitiateResult init2 = ctai.sessionInitiate(Suite.INTEROP_XWING, xwingPol, resp.ek(), null);
            try (SessionPending p2 = init2.pending()) {
                SessionAcceptResult acc2 = ctai.sessionAcceptExpanded(Suite.INTEROP_XWING, xwingPol, respDk, init2.clientHello(), null);
                SessionChannel closedChan = acc2.channel();
                try (SessionChannel liveClient = p2.finish(acc2.serverHello())) {
                    SessionRekeyResult rk = liveClient.initiatePqRekey(xwingPol, resp.ek());
                    SessionPendingRekey closedRk = rk.pendingRekey();
                    closedRk.close();
                    closedRk.close(); // idempotent
                    assertTrue(closedRk.isClosed(), "SessionPendingRekey closed");
                    assertCtaiStatus(CtaiException.ERR_STREAM_STATE_VIOLATION, "activate closed SessionPendingRekey",
                            () -> liveClient.activatePqRekey(closedRk));

                    closedChan.close();
                    closedChan.close(); // idempotent
                    assertTrue(closedChan.isClosed(), "SessionChannel closed");
                    assertCtaiStatus(CtaiException.ERR_STREAM_STATE_VIOLATION, "closed channel sealFrame",
                            () -> closedChan.sealFrame(new byte[]{1}));
                    assertCtaiStatus(CtaiException.ERR_STREAM_STATE_VIOLATION, "closed channel openFrame",
                            () -> closedChan.openFrame(new byte[]{1}));
                    assertCtaiStatus(CtaiException.ERR_STREAM_STATE_VIOLATION, "closed channel info",
                            closedChan::info);
                    assertCtaiStatus(CtaiException.ERR_STREAM_STATE_VIOLATION, "closed channel frameWireLen",
                            () -> closedChan.frameWireLen(16));
                    assertCtaiStatus(CtaiException.ERR_STREAM_STATE_VIOLATION, "closed channel setKeyPhaseLimit",
                            () -> closedChan.setKeyPhaseLimit(64L));
                    assertCtaiStatus(CtaiException.ERR_STREAM_STATE_VIOLATION, "closed channel cancelPendingPqRekey",
                            closedChan::cancelPendingPqRekey);
                }
            }

            // Unclosed handles must be GC-collectible via Cleaner
            WeakReference<?>[] unclosedRefs = createUnclosedSessionHandleRefs(ctai, xwingPol, resp.ek(), respDk);
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (System.nanoTime() < deadline) {
                System.gc();
                if (unclosedRefs[0].get() == null && unclosedRefs[1].get() == null && unclosedRefs[2].get() == null) {
                    break;
                }
                try {
                    Thread.sleep(20);
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
            assertTrue(unclosedRefs[0].get() == null, "Unclosed SessionPending must be GC-collectible");
            assertTrue(unclosedRefs[1].get() == null, "Unclosed SessionChannel must be GC-collectible");
            assertTrue(unclosedRefs[2].get() == null, "Unclosed SessionPendingRekey must be GC-collectible");
        }
    }

    private static WeakReference<?>[] createUnclosedSessionHandleRefs(
            Ctqc ctai,
            Policy xwingPol,
            byte[] respEk,
            ExpandedKemKey respDk) {
        SessionInitiateResult iA = ctai.sessionInitiate(Suite.INTEROP_XWING, xwingPol, respEk, null);
        SessionAcceptResult aA = ctai.sessionAcceptExpanded(Suite.INTEROP_XWING, xwingPol, respDk, iA.clientHello(), null);
        try (SessionChannel cA = iA.pending().finish(aA.serverHello())) {
            SessionRekeyResult rA = cA.initiatePqRekey(xwingPol, respEk);
            return new WeakReference<?>[]{
                    new WeakReference<>(iA.pending()),
                    new WeakReference<>(aA.channel()),
                    new WeakReference<>(rA.pendingRekey())
            };
        }
    }

    private static void testSessionChannelVirtualThreadConcurrency(Ctqc ctai) {
        int workers = 12;
        byte[] aad = "session:vt:conc".getBytes(StandardCharsets.UTF_8);
        byte[] largePayload = new byte[70 * 1024];
        for (int i = 0; i < largePayload.length; i++) {
            largePayload[i] = (byte) ((i * 19 + 5) & 0xFF);
        }

        try (KemKeypair aegisResp = ctai.kemKeygen(Suite.SOVEREIGN_STREAM_AEGIS, 1);
             ExpandedKemKey aegisDk = ctai.expandKemKeyCachedMatrixA(Suite.SOVEREIGN_STREAM_AEGIS, aegisResp);
             KemKeypair xwingResp = ctai.kemKeygen(Suite.INTEROP_XWING, 1);
             ExpandedKemKey xwingDk = ctai.expandKemKey(Suite.INTEROP_XWING, xwingResp)) {

            // 1. Concurrent virtual-thread independent sessions sharing cached ExpandedKemKeys
            List<Thread> threads = new ArrayList<>(workers);
            Throwable[] errors = new Throwable[workers];
            CountDownLatch startGate = new CountDownLatch(1);

            for (int i = 0; i < workers; i++) {
                final int id = i;
                final boolean useAegis = (id % 2 == 0);
                Thread vt = Thread.ofVirtual().name("ctai-vt-session-" + id).unstarted(() -> {
                    try {
                        startGate.await();
                        assertTrue(Thread.currentThread().isVirtual(), "must run on virtual thread");
                        Suite suite = useAegis ? Suite.SOVEREIGN_STREAM_AEGIS : Suite.INTEROP_XWING;
                        Policy pol = useAegis ? Policy.SOVEREIGN_STREAM_HFT : Policy.INTEROP_XWING;
                        byte[] ek = useAegis ? aegisResp.ek() : xwingResp.ek();
                        ExpandedKemKey dk = useAegis ? aegisDk : xwingDk;

                        SessionInitiateResult init = ctai.sessionInitiate(suite, pol, ek, aad);
                        try (SessionPending pending = init.pending()) {
                            SessionAcceptResult acc = ctai.sessionAcceptExpanded(suite, pol, dk, init.clientHello(), aad);
                            try (SessionChannel server = acc.channel();
                                 SessionChannel client = pending.finish(acc.serverHello())) {
                                byte[] smallPt = ("vt-session-msg-" + id).getBytes(StandardCharsets.UTF_8);
                                byte[] wireBuf = new byte[client.frameWireLen(smallPt.length)];
                                byte[] ptBuf = new byte[smallPt.length];
                                int n = client.sealFrameInto(smallPt, wireBuf, 0, wireBuf.length);
                                assertEquals(wireBuf.length, n, "vt sealFrameInto len");
                                int m = server.openFrameInto(wireBuf, ptBuf, 0, ptBuf.length);
                                assertEquals(smallPt.length, m, "vt openFrameInto len");
                                assertArrayEquals(smallPt, ptBuf, "vt small roundtrip");

                                // Exercise >64 KiB spill on virtual thread
                                byte[] largeWire = server.sealFrame(largePayload);
                                assertArrayEquals(largePayload, client.openFrame(largeWire), "vt large roundtrip");

                                // Exercise PQ rekey on virtual thread
                                SessionRekeyResult rk = client.initiatePqRekey(pol, ek);
                                try (SessionPendingRekey pr = rk.pendingRekey()) {
                                    server.applyPqRekeyExpanded(pol, dk, rk.rekeyWire());
                                    client.activatePqRekey(pr);
                                }
                                assertEquals(1L, client.info().pqRekeyEpoch(), "vt rekey epoch 1");
                                byte[] afterRekey = ("vt-post-rekey-" + id).getBytes(StandardCharsets.UTF_8);
                                assertArrayEquals(afterRekey, server.openFrame(client.sealFrame(afterRekey)),
                                        "vt post-rekey frame");
                            }
                        }
                    } catch (Throwable t) {
                        errors[id] = t;
                    }
                });
                threads.add(vt);
                vt.start();
            }

            startGate.countDown();
            for (Thread vt : threads) {
                try {
                    vt.join(TimeUnit.SECONDS.toMillis(30));
                    assertTrue(!vt.isAlive(), "session virtual thread timed out: " + vt.getName());
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new AssertionError("Interrupted waiting for session virtual threads", e);
                }
            }
            for (int i = 0; i < workers; i++) {
                if (errors[i] != null) {
                    throw new AssertionError("Session virtual thread " + i + " failed", errors[i]);
                }
            }

            // 2. Concurrent readers/writers + close() StampedLock race on a shared SessionChannel
            for (int iter = 0; iter < 12; iter++) {
                SessionInitiateResult init = ctai.sessionInitiate(Suite.INTEROP_XWING, Policy.INTEROP_XWING, xwingResp.ek(), aad);
                try (SessionPending pending = init.pending()) {
                    SessionAcceptResult acc = ctai.sessionAcceptExpanded(
                            Suite.INTEROP_XWING, Policy.INTEROP_XWING, xwingDk, init.clientHello(), aad);
                    try (SessionChannel server = acc.channel()) {
                        assertTrue(!server.isClosed(), "server channel open during client close race");
                        SessionChannel racingClient = pending.finish(acc.serverHello());
                        CountDownLatch gate = new CountDownLatch(1);
                        Throwable[] raceErrs = new Throwable[4];
                        List<Thread> racers = List.of(
                                Thread.ofVirtual().unstarted(() -> {
                                    try {
                                        gate.await();
                                        racingClient.info();
                                    } catch (CtaiException ex) {
                                        if (ex.statusCode() != CtaiException.ERR_STREAM_STATE_VIOLATION) {
                                            raceErrs[0] = ex;
                                        }
                                    } catch (Throwable t) {
                                        raceErrs[0] = t;
                                    }
                                }),
                                Thread.ofVirtual().unstarted(() -> {
                                    try {
                                        gate.await();
                                        racingClient.frameWireLen(64);
                                    } catch (CtaiException ex) {
                                        if (ex.statusCode() != CtaiException.ERR_STREAM_STATE_VIOLATION) {
                                            raceErrs[1] = ex;
                                        }
                                    } catch (Throwable t) {
                                        raceErrs[1] = t;
                                    }
                                }),
                                Thread.ofVirtual().unstarted(() -> {
                                    try {
                                        gate.await();
                                        racingClient.sealFrame("race".getBytes(StandardCharsets.UTF_8));
                                    } catch (CtaiException ex) {
                                        if (ex.statusCode() != CtaiException.ERR_STREAM_STATE_VIOLATION) {
                                            raceErrs[2] = ex;
                                        }
                                    } catch (Throwable t) {
                                        raceErrs[2] = t;
                                    }
                                }),
                                Thread.ofVirtual().unstarted(() -> {
                                    try {
                                        gate.await();
                                        racingClient.close();
                                    } catch (Throwable t) {
                                        raceErrs[3] = t;
                                    }
                                })
                        );
                        for (Thread t : racers) {
                            t.start();
                        }
                        gate.countDown();
                        for (Thread t : racers) {
                            try {
                                t.join(TimeUnit.SECONDS.toMillis(10));
                                assertTrue(!t.isAlive(), "race virtual thread timed out");
                            } catch (InterruptedException e) {
                                Thread.currentThread().interrupt();
                                throw new AssertionError("Interrupted waiting for race threads", e);
                            }
                        }
                        for (int k = 0; k < raceErrs.length; k++) {
                            if (raceErrs[k] != null) {
                                throw new AssertionError("SessionChannel StampedLock close race failed at slot " + k,
                                        raceErrs[k]);
                            }
                        }
                        assertTrue(racingClient.isClosed(), "racingClient must be closed");
                    }
                }
            }
        }
    }

    private static void testMerkleBatchSigned(Ctqc ctai) {
        assertEquals(65_536, Ctqc.MAX_MERKLE_BATCH_LEAVES, "MAX_MERKLE_BATCH_LEAVES");
        assertEquals(256 * 1024 * 1024, Ctqc.MAX_MERKLE_AGGREGATE_BYTES, "MAX_MERKLE_AGGREGATE_BYTES");
        assertEquals(65_536, MerkleBatch.MAX_LEAVES, "MerkleBatch.MAX_LEAVES");
        assertEquals(256 * 1024 * 1024, MerkleBatch.MAX_AGGREGATE_BYTES, "MerkleBatch.MAX_AGGREGATE_BYTES");

        record MerkleCase(Suite suite, Policy policy, String label) {
        }

        List<MerkleCase> cases = List.of(
                new MerkleCase(Suite.SOVEREIGN_MAX_FRODO, Policy.sovereignMax(2, false), "0x0102"),
                new MerkleCase(Suite.INTEROP_XWING, Policy.interopXwing(2, false), "0x0201")
        );

        for (MerkleCase mc : cases) {
            byte[] aad = ("merkle:aad:" + mc.label()).getBytes(StandardCharsets.UTF_8);
            int leafCount = 32;
            List<byte[]> messages = new ArrayList<>(leafCount);
            messages.add(new byte[0]); // Leaf 0: empty 0-byte message
            for (int i = 1; i < leafCount; i++) {
                messages.add(("merkle-" + mc.label() + "-leaf-" + i).getBytes(StandardCharsets.UTF_8));
            }

            try (SigKeypair signer = ctai.sigKeygen(mc.suite(), 2);
                 SigKeypair eve = ctai.sigKeygen(mc.suite(), 2);
                 PreparedSigKey prepSigner = ctai.prepareSigKey(mc.suite(), signer)) {

                // Suite mismatch between suite argument and PreparedSigKey rejected
                Suite otherSuite = mc.suite() == Suite.INTEROP_XWING
                        ? Suite.SOVEREIGN_MAX_FRODO
                        : Suite.INTEROP_XWING;
                assertCtaiStatus(CtaiException.ERR_INVALID_ARGUMENT, mc.label() + " suite mismatch",
                        () -> ctai.merkleSignBatchPrepared(otherSuite, mc.policy(), prepSigner, messages, aad));

                // Empty batch and null leaf validation
                assertCtaiStatus(CtaiException.ERR_INVALID_ARGUMENT, mc.label() + " empty messages rejected",
                        () -> ctai.merkleSignBatchPrepared(mc.suite(), mc.policy(), prepSigner, List.of(), aad));
                assertThrows(NullPointerException.class, mc.label() + " null leaf rejected",
                        () -> ctai.merkleSignBatchPrepared(mc.suite(), mc.policy(), prepSigner,
                                Arrays.asList(messages.get(0), null), aad));

                try (MerkleBatch batch = ctai.merkleSignBatchPrepared(mc.suite(), mc.policy(), prepSigner, messages, aad)) {
                    assertEquals(leafCount, batch.leafCount(), mc.label() + " leafCount == 32");
                    byte[] headerWire = batch.headerWire();
                    HeaderInfo hdr = ctai.inspectHeader(headerWire);
                    assertEquals(mc.suite(), hdr.suite(), mc.label() + " Merkle header suite");
                    assertEquals(EnvelopeType.MERKLE_BATCH_SIGNED, hdr.envelopeType(), mc.label() + " Merkle header type");
                    assertEquals(2, hdr.keyEpoch(), mc.label() + " Merkle header epoch");

                    // Out-of-range leaf indices rejected with ERR_INVALID_ARGUMENT
                    assertCtaiStatus(CtaiException.ERR_INVALID_ARGUMENT, mc.label() + " extractProof(-1)",
                            () -> batch.extractProof(-1));
                    assertCtaiStatus(CtaiException.ERR_INVALID_ARGUMENT, mc.label() + " extractProof(leafCount)",
                            () -> batch.extractProof(leafCount));
                    assertCtaiStatus(CtaiException.ERR_INVALID_ARGUMENT, mc.label() + " extractProof(999)",
                            () -> batch.extractProof(999));

                    // Wrong AAD, wrong VK, and tampered header rejected on merkleVerifyHeader
                    assertCtaiStatus(CtaiException.ERR_AUTHENTICATION_FAILED, mc.label() + " wrong AAD",
                            () -> ctai.merkleVerifyHeader(mc.suite(), mc.policy(), signer.vk(), headerWire,
                                    "wrong-aad".getBytes(StandardCharsets.UTF_8)));
                    assertCtaiStatus(CtaiException.ERR_AUTHENTICATION_FAILED, mc.label() + " wrong signer VK",
                            () -> ctai.merkleVerifyHeader(mc.suite(), mc.policy(), eve.vk(), headerWire, aad));

                    byte[] badHeader = headerWire.clone();
                    badHeader[badHeader.length - 1] ^= 0x01;
                    assertCtaiStatus(CtaiException.ERR_AUTHENTICATION_FAILED, mc.label() + " tampered header",
                            () -> ctai.merkleVerifyHeader(mc.suite(), mc.policy(), signer.vk(), badHeader, aad));

                    try (VerifiedMerkleRoot verifiedRoot = ctai.merkleVerifyHeader(
                            mc.suite(), mc.policy(), signer.vk(), headerWire, aad)) {

                        byte[][] proofs = new byte[leafCount][];
                        for (int i = 0; i < leafCount; i++) {
                            proofs[i] = batch.extractProof(i);
                            verifiedRoot.verifyItemProof(messages.get(i), proofs[i]);
                        }

                        // Tampered leaf message rejected
                        byte[] tamperedMsg = "tampered-leaf-message".getBytes(StandardCharsets.UTF_8);
                        assertCtaiStatus(CtaiException.ERR_AUTHENTICATION_FAILED, mc.label() + " tampered message",
                                () -> verifiedRoot.verifyItemProof(tamperedMsg, proofs[5]));

                        // Cross-leaf proof swap rejected
                        assertCtaiStatus(CtaiException.ERR_AUTHENTICATION_FAILED, mc.label() + " wrong leaf proof",
                                () -> verifiedRoot.verifyItemProof(messages.get(1), proofs[2]));

                        // Tampered proof byte rejected
                        byte[] tamperedProof = proofs[10].clone();
                        tamperedProof[tamperedProof.length - 1] ^= 0x01;
                        assertCtaiStatus(CtaiException.ERR_AUTHENTICATION_FAILED, mc.label() + " tampered proof",
                                () -> verifiedRoot.verifyItemProof(messages.get(10), tamperedProof));

                        // Truncated proof wire rejected with ERR_MALFORMED_HEADER
                        assertCtaiStatus(CtaiException.ERR_MALFORMED_HEADER, mc.label() + " truncated proof",
                                () -> verifiedRoot.verifyItemProof(messages.get(0), new byte[]{1, 2, 3}));
                    }
                }
            }
        }
    }

    private static void testMerkleDefensiveSnapshotAndLifecycle(Ctqc ctai) {
        final class ShrinkingList extends AbstractList<byte[]> {
            private final byte[][] items;
            private final int shrunkSize;
            private int sizeCalls = 0;

            ShrinkingList(byte[][] items, int shrunkSize) {
                this.items = items;
                this.shrunkSize = shrunkSize;
            }

            @Override
            public int size() {
                return sizeCalls++ == 0 ? items.length : shrunkSize;
            }

            @Override
            public byte[] get(int index) {
                int limit = sizeCalls <= 1 ? items.length : shrunkSize;
                if (index < 0 || index >= limit) {
                    throw new IndexOutOfBoundsException("index=" + index + ", size=" + limit);
                }
                return items[index];
            }
        }

        final class SnapshotThenShrinkList extends AbstractList<byte[]> {
            private final byte[][] items;
            private final int shrunkSize;
            private boolean shrunk = false;

            SnapshotThenShrinkList(byte[][] items, int shrunkSize) {
                this.items = items;
                this.shrunkSize = shrunkSize;
            }

            @Override
            public int size() {
                if (!shrunk) {
                    shrunk = true;
                    return items.length;
                }
                return shrunkSize;
            }

            @Override
            public byte[] get(int index) {
                int limit = shrunk ? shrunkSize : items.length;
                if (index < 0 || index >= limit) {
                    throw new IndexOutOfBoundsException("index=" + index + ", size=" + limit);
                }
                return items[index];
            }

            @Override
            public <T> T[] toArray(T[] a) {
                shrunk = true;
                return Arrays.asList(items).toArray(a);
            }
        }

        Suite suite = Suite.INTEROP_XWING;
        Policy pol = Policy.interopXwing(1, false);
        byte[] aad = "merkle:snapshot:aad".getBytes(StandardCharsets.UTF_8);

        byte[] m0 = "merkle-snap-0".getBytes(StandardCharsets.UTF_8);
        byte[] m1 = "merkle-snap-1".getBytes(StandardCharsets.UTF_8);
        byte[] m2 = "merkle-snap-2".getBytes(StandardCharsets.UTF_8);
        byte[] m3 = "merkle-snap-3".getBytes(StandardCharsets.UTF_8);

        try (SigKeypair signer = ctai.sigKeygen(suite, 1);
             PreparedSigKey prep = ctai.prepareSigKey(suite, signer)) {

            // 1. AbstractList shrinking on subsequent size()/get() calls
            try (MerkleBatch shrunk = ctai.merkleSignBatchPrepared(
                    suite, pol, prep, new ShrinkingList(new byte[][]{m0, m1, m2}, 1), aad);
                 VerifiedMerkleRoot root = ctai.merkleVerifyHeader(suite, pol, signer.vk(), shrunk.headerWire(), aad)) {
                assertEquals(1, shrunk.leafCount(), "shrinking Merkle list snapshot count == 1");
                root.verifyItemProof(m0, shrunk.extractProof(0));
            }

            // 2. Atomic toArray snapshot (CopyOnWriteArrayList semantics)
            try (MerkleBatch full = ctai.merkleSignBatchPrepared(
                    suite, pol, prep, new SnapshotThenShrinkList(new byte[][]{m0, m1, m2}, 1), aad);
                 VerifiedMerkleRoot root = ctai.merkleVerifyHeader(suite, pol, signer.vk(), full.headerWire(), aad)) {
                assertEquals(3, full.leafCount(), "atomic Merkle snapshot count == 3");
                root.verifyItemProof(m0, full.extractProof(0));
                root.verifyItemProof(m1, full.extractProof(1));
                root.verifyItemProof(m2, full.extractProof(2));
            }

            // 3. Concurrent CopyOnWriteArrayList mutation stress test
            CopyOnWriteArrayList<byte[]> liveMsgs = new CopyOnWriteArrayList<>(List.of(m0, m1, m2, m3));
            AtomicBoolean stop = new AtomicBoolean(false);
            Thread mutator = new Thread(() -> {
                while (!stop.get()) {
                    liveMsgs.remove(m3);
                    liveMsgs.add(m3);
                }
            }, "ctai-merkle-cow-mutator");
            mutator.start();
            try {
                for (int i = 0; i < 16; i++) {
                    try (MerkleBatch b = ctai.merkleSignBatchPrepared(suite, pol, prep, liveMsgs, aad);
                         VerifiedMerkleRoot r = ctai.merkleVerifyHeader(suite, pol, signer.vk(), b.headerWire(), aad)) {
                        int n = b.leafCount();
                        assertTrue(n >= 3 && n <= 4, "concurrent COW merkle leaf count in [3..4]");
                        r.verifyItemProof(m0, b.extractProof(0));
                    }
                }
            } finally {
                stop.set(true);
                try {
                    mutator.join(5000);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }

            // 4. Closed PreparedSigKey, closed MerkleBatch, closed VerifiedMerkleRoot
            PreparedSigKey closedPrep = ctai.prepareSigKey(suite, signer);
            closedPrep.close();
            assertThrows(IllegalStateException.class, "merkleSignBatchPrepared with closed PreparedSigKey",
                    () -> ctai.merkleSignBatchPrepared(suite, pol, closedPrep, List.of(m0), aad));

            MerkleBatch closedBatch = ctai.merkleSignBatchPrepared(suite, pol, prep, List.of(m0, m1), aad);
            byte[] headerWire = closedBatch.headerWire();
            byte[] proof0 = closedBatch.extractProof(0);
            assertTrue(!closedBatch.isClosed(), "MerkleBatch open initially");
            closedBatch.close();
            closedBatch.close(); // idempotent
            assertTrue(closedBatch.isClosed(), "MerkleBatch closed");
            assertThrows(IllegalStateException.class, "closed MerkleBatch.headerWire", closedBatch::headerWire);
            assertThrows(IllegalStateException.class, "closed MerkleBatch.leafCount", closedBatch::leafCount);
            assertThrows(IllegalStateException.class, "closed MerkleBatch.extractProof",
                    () -> closedBatch.extractProof(0));

            VerifiedMerkleRoot closedRoot = ctai.merkleVerifyHeader(suite, pol, signer.vk(), headerWire, aad);
            assertTrue(!closedRoot.isClosed(), "VerifiedMerkleRoot open initially");
            closedRoot.close();
            closedRoot.close(); // idempotent
            assertTrue(closedRoot.isClosed(), "VerifiedMerkleRoot closed");
            assertThrows(IllegalStateException.class, "closed VerifiedMerkleRoot.verifyItemProof",
                    () -> closedRoot.verifyItemProof(m0, proof0));

            // 5. Concurrent virtual-thread proof extraction & verification + StampedLock close race
            for (int iter = 0; iter < 8; iter++) {
                MerkleBatch raceBatch = ctai.merkleSignBatchPrepared(suite, pol, prep, List.of(m0, m1, m2, m3), aad);
                byte[] raceHdr = raceBatch.headerWire();
                byte[] raceProof0 = raceBatch.extractProof(0);
                VerifiedMerkleRoot raceRoot = ctai.merkleVerifyHeader(suite, pol, signer.vk(), raceHdr, aad);
                CountDownLatch gate = new CountDownLatch(1);
                Throwable[] errs = new Throwable[4];
                List<Thread> racers = List.of(
                        Thread.ofVirtual().unstarted(() -> {
                            try {
                                gate.await();
                                raceBatch.extractProof(1);
                            } catch (IllegalStateException ignored) {
                            } catch (Throwable t) {
                                errs[0] = t;
                            }
                        }),
                        Thread.ofVirtual().unstarted(() -> {
                            try {
                                gate.await();
                                raceRoot.verifyItemProof(m0, raceProof0);
                            } catch (IllegalStateException ignored) {
                            } catch (Throwable t) {
                                errs[1] = t;
                            }
                        }),
                        Thread.ofVirtual().unstarted(() -> {
                            try {
                                gate.await();
                                raceBatch.close();
                            } catch (Throwable t) {
                                errs[2] = t;
                            }
                        }),
                        Thread.ofVirtual().unstarted(() -> {
                            try {
                                gate.await();
                                raceRoot.close();
                            } catch (Throwable t) {
                                errs[3] = t;
                            }
                        })
                );
                for (Thread t : racers) {
                    t.start();
                }
                gate.countDown();
                for (Thread t : racers) {
                    try {
                        t.join(TimeUnit.SECONDS.toMillis(10));
                        assertTrue(!t.isAlive(), "merkle race virtual thread timed out");
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        throw new AssertionError("Interrupted waiting for merkle race threads", e);
                    }
                }
                for (int k = 0; k < errs.length; k++) {
                    if (errs[k] != null) {
                        throw new AssertionError("Merkle StampedLock close race failed at slot " + k, errs[k]);
                    }
                }
            }

            // 6. Cleaner GC-collectibility for unclosed MerkleBatch & VerifiedMerkleRoot
            WeakReference<?>[] merkleRefs = createUnclosedMerkleHandleRefs(ctai, suite, pol, prep, signer.vk(), List.of(m0, m1), aad);
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (System.nanoTime() < deadline) {
                System.gc();
                if (merkleRefs[0].get() == null && merkleRefs[1].get() == null) {
                    break;
                }
                try {
                    Thread.sleep(20);
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
            assertTrue(merkleRefs[0].get() == null, "Unclosed MerkleBatch must be GC-collectible");
            assertTrue(merkleRefs[1].get() == null, "Unclosed VerifiedMerkleRoot must be GC-collectible");
        }
    }

    private static WeakReference<?>[] createUnclosedMerkleHandleRefs(
            Ctqc ctai,
            Suite suite,
            Policy pol,
            PreparedSigKey prep,
            byte[] senderVk,
            List<byte[]> messages,
            byte[] aad) {
        MerkleBatch b = ctai.merkleSignBatchPrepared(suite, pol, prep, messages, aad);
        byte[] h = b.headerWire();
        VerifiedMerkleRoot r = ctai.merkleVerifyHeader(suite, pol, senderVk, h, aad);
        return new WeakReference<?>[]{
                new WeakReference<>(b),
                new WeakReference<>(r)
        };
    }

    private static void testProductionV1AllowlistPresets(Ctqc ctai) {
        assertEquals(6, Policy.Preset.PRODUCTION_V1_SOVEREIGN.code(), "PRODUCTION_V1_SOVEREIGN code");
        assertEquals(7, Policy.Preset.PRODUCTION_V1_COMPACT.code(), "PRODUCTION_V1_COMPACT code");
        assertEquals(8, Policy.Preset.PRODUCTION_V1_ANY.code(), "PRODUCTION_V1_ANY code");
        assertEquals(Policy.Preset.PRODUCTION_V1_SOVEREIGN, Policy.Preset.fromCode(6), "fromCode(6)");
        assertEquals(Policy.Preset.PRODUCTION_V1_COMPACT, Policy.Preset.fromCode(7), "fromCode(7)");
        assertEquals(Policy.Preset.PRODUCTION_V1_ANY, Policy.Preset.fromCode(8), "fromCode(8)");

        assertEquals(Policy.PRODUCTION_V1_SOVEREIGN, Policy.productionV1Sovereign(), "productionV1Sovereign()");
        assertEquals(Policy.PRODUCTION_V1_COMPACT, Policy.productionV1Compact(), "productionV1Compact()");
        assertEquals(Policy.PRODUCTION_V1_ANY, Policy.productionV1Any(), "productionV1Any()");

        Policy prodSov = Policy.PRODUCTION_V1_SOVEREIGN;
        Policy prodSovSig = Policy.productionV1Sovereign(1, true);
        Policy prodCompact = Policy.PRODUCTION_V1_COMPACT;
        Policy prodCompactSig = Policy.productionV1Compact(1, true);
        Policy prodAny = Policy.PRODUCTION_V1_ANY;
        Policy prodAnySig = Policy.productionV1Any(1, true);

        byte[] msg = "ctqc.prod.v1 java allowlist payload".getBytes(StandardCharsets.UTF_8);
        byte[] aad = "prod-v1:java".getBytes(StandardCharsets.UTF_8);

        // 1. Positive checks across 0x01-0x04
        assertV1CoreOpsAllowed(ctai, Suite.SOVEREIGN_MAX_FRODO, prodSov, prodSovSig, msg, aad);
        assertV1CoreOpsAllowed(ctai, Suite.INTEROP_XWING, prodCompact, prodCompactSig, msg, aad);
        assertV1CoreOpsAllowed(ctai, Suite.SOVEREIGN_MAX_FRODO, prodAny, prodAnySig, msg, aad);
        assertV1CoreOpsAllowed(ctai, Suite.INTEROP_XWING, prodAny, prodAnySig, msg, aad);

        // 2. Suite rejections across 0x01-0x04
        for (Suite blocked : List.of(
                Suite.SOVEREIGN_TURBO_MRAE,
                Suite.SOVEREIGN_TURBO_SW_MRAE,
                Suite.SOVEREIGN_STREAM_AEGIS,
                Suite.SOVEREIGN_MAX_HQC,
                Suite.SOVEREIGN_BALANCED,
                Suite.INTEROP_XWING,
                Suite.CNSA2_STRICT)) {
            assertSuiteRejectedByPolicy(ctai, blocked, prodSov, msg, aad);
        }

        for (Suite blocked : List.of(
                Suite.SOVEREIGN_MAX_FRODO,
                Suite.SOVEREIGN_TURBO_MRAE,
                Suite.SOVEREIGN_TURBO_SW_MRAE,
                Suite.SOVEREIGN_STREAM_AEGIS,
                Suite.SOVEREIGN_MAX_HQC,
                Suite.SOVEREIGN_BALANCED,
                Suite.CNSA2_STRICT)) {
            assertSuiteRejectedByPolicy(ctai, blocked, prodCompact, msg, aad);
        }

        for (Suite blocked : List.of(
                Suite.SOVEREIGN_TURBO_MRAE,
                Suite.SOVEREIGN_TURBO_SW_MRAE,
                Suite.SOVEREIGN_STREAM_AEGIS,
                Suite.SOVEREIGN_MAX_HQC,
                Suite.SOVEREIGN_BALANCED,
                Suite.CNSA2_STRICT)) {
            assertSuiteRejectedByPolicy(ctai, blocked, prodAny, msg, aad);
        }

        // 3. 0x05 SessionChannel and 0x07 MerkleBatchSigned MUST be rejected by ALL PRODUCTION_V1_*
        //    presets even on approved v1.0 suites (0x0102 and 0x0201).
        record V03Suite(Suite suite, Policy v03Pol) {
        }
        List<Policy> prodPolicies = List.of(prodSov, prodCompact, prodAny);
        for (V03Suite vs : List.of(
                new V03Suite(Suite.SOVEREIGN_MAX_FRODO, Policy.SOVEREIGN_MAX),
                new V03Suite(Suite.INTEROP_XWING, Policy.INTEROP_XWING))) {
            Suite suite = vs.suite();
            Policy v03Pol = vs.v03Pol();
            try (KemKeypair resp = ctai.kemKeygen(suite, 2);
                 ExpandedKemKey respDk = ctai.expandKemKey(suite, resp);
                 SigKeypair signer = ctai.sigKeygen(suite, 2);
                 PreparedSigKey signerPrep = ctai.prepareSigKey(suite, signer)) {
                SessionInitiateResult initRes = ctai.sessionInitiate(suite, v03Pol, resp.ek(), aad);
                byte[] validCh = initRes.clientHello();
                SessionAcceptResult accRes = ctai.sessionAcceptExpanded(suite, v03Pol, respDk, validCh, aad);
                SessionChannel initChan;
                try (SessionPending pending = initRes.pending()) {
                    initChan = pending.finish(accRes.serverHello());
                }
                try (SessionChannel activeInit = initChan;
                     SessionChannel activeResp = accRes.channel()) {
                    SessionRekeyResult rekeyRes = activeInit.initiatePqRekey(v03Pol, resp.ek());
                    byte[] validRekey = rekeyRes.rekeyWire();
                    rekeyRes.pendingRekey().close();
                    activeInit.cancelPendingPqRekey();

                    byte[] validMerkleHdr;
                    try (MerkleBatch batch = ctai.merkleSignBatchPrepared(suite, v03Pol, signerPrep, List.of(msg), aad)) {
                        validMerkleHdr = batch.headerWire();
                    }

                    for (Policy prodPol : prodPolicies) {
                        String tag = suite + "/" + prodPol.preset();
                        assertCtaiStatus(
                                CtaiException.ERR_POLICY_VIOLATION,
                                tag + " rejects 0x05 sessionInitiate",
                                () -> ctai.sessionInitiate(suite, prodPol, resp.ek(), aad));
                        assertCtaiStatus(
                                CtaiException.ERR_POLICY_VIOLATION,
                                tag + " rejects 0x05 sessionAcceptExpanded",
                                () -> ctai.sessionAcceptExpanded(suite, prodPol, respDk, validCh, aad));
                        assertCtaiStatus(
                                CtaiException.ERR_POLICY_VIOLATION,
                                tag + " rejects 0x05 initiatePqRekey",
                                () -> activeInit.initiatePqRekey(prodPol, resp.ek()));
                        assertCtaiStatus(
                                CtaiException.ERR_POLICY_VIOLATION,
                                tag + " rejects 0x05 applyPqRekeyExpanded",
                                () -> activeResp.applyPqRekeyExpanded(prodPol, respDk, validRekey));
                        assertCtaiStatus(
                                CtaiException.ERR_POLICY_VIOLATION,
                                tag + " rejects 0x07 merkleSignBatchPrepared",
                                () -> ctai.merkleSignBatchPrepared(suite, prodPol, signerPrep, List.of(msg), aad));
                        assertCtaiStatus(
                                CtaiException.ERR_POLICY_VIOLATION,
                                tag + " rejects 0x07 merkleVerifyHeader",
                                () -> ctai.merkleVerifyHeader(suite, prodPol, signer.vk(), validMerkleHdr, aad));
                    }
                }
            }
        }
    }

    private static void assertV1CoreOpsAllowed(
            Ctqc ctai,
            Suite suite,
            Policy pol,
            Policy polSig,
            byte[] msg,
            byte[] aad) {
        try (KemKeypair recip = ctai.kemKeygen(suite, 2);
             SigKeypair sender = ctai.sigKeygen(suite, 2)) {
            // 0x01 SingleRecip (StE)
            byte[] env1 = ctai.seal(suite, polSig, recip.ek(), sender, msg, aad);
            byte[] pt1 = ctai.open(suite, polSig, recip, sender.vk(), env1, aad);
            assertArrayEquals(msg, pt1, suite + " " + polSig.preset() + " 0x01 roundtrip");

            // 0x02 MultiRecip
            byte[] env2 = ctai.multiSeal(suite, pol, List.of(recip.ek()), RecipientMode.ROUTING_HINT, msg, aad);
            byte[] pt2 = ctai.multiOpen(suite, pol, recip, env2, aad);
            assertArrayEquals(msg, pt2, suite + " " + pol.preset() + " 0x02 roundtrip");

            // 0x03 Signed
            byte[] env3 = ctai.sign(suite, pol, sender, msg, aad, false);
            byte[] verified3 = ctai.verify(suite, pol, sender.vk(), env3, aad);
            assertArrayEquals(msg, verified3, suite + " " + pol.preset() + " 0x03 roundtrip");

            // 0x04 StreamChunk
            byte[] chunk;
            try (StreamSealer sealer = ctai.createStreamSealer(suite, pol, recip.ek(), aad)) {
                chunk = sealer.sealChunk(msg, true);
            }
            try (StreamOpener opener = ctai.createStreamOpener(suite, pol, recip, aad)) {
                assertArrayEquals(msg, opener.openChunk(chunk), suite + " " + pol.preset() + " 0x04 roundtrip");
                opener.finish();
            }
        }
    }

    private static void assertSuiteRejectedByPolicy(
            Ctqc ctai,
            Suite suite,
            Policy pol,
            byte[] msg,
            byte[] aad) {
        String tag = pol.preset() + " rejects " + suite;
        try (KemKeypair recip = ctai.kemKeygen(suite, 2);
             SigKeypair sender = ctai.sigKeygen(suite, 2)) {
            assertCtaiStatus(
                    CtaiException.ERR_POLICY_VIOLATION,
                    tag + " on 0x01 seal",
                    () -> ctai.seal(suite, pol, recip.ek(), msg, aad));
            assertCtaiStatus(
                    CtaiException.ERR_POLICY_VIOLATION,
                    tag + " on 0x02 multiSeal",
                    () -> ctai.multiSeal(suite, pol, List.of(recip.ek()), RecipientMode.ROUTING_HINT, msg, aad));
            assertCtaiStatus(
                    CtaiException.ERR_POLICY_VIOLATION,
                    tag + " on 0x03 sign",
                    () -> ctai.sign(suite, pol, sender, msg, aad, false));
            assertCtaiStatus(
                    CtaiException.ERR_POLICY_VIOLATION,
                    tag + " on 0x04 createStreamSealer",
                    () -> ctai.createStreamSealer(suite, pol, recip.ek(), aad));
            assertCtaiStatus(
                    CtaiException.ERR_POLICY_VIOLATION,
                    tag + " on 0x04 createStreamOpener",
                    () -> ctai.createStreamOpener(suite, pol, recip, aad));
        }
    }

    private static ExpectedContext standardObjectContext(String tenant, String objectId) {
        Map<String, String> fields = new LinkedHashMap<>();
        fields.put("tenant", tenant);
        fields.put("application", "ctqc-vault");
        fields.put("purpose", "object-at-rest");
        fields.put("record_type", "ledger-entry");
        fields.put("object_id", objectId);
        fields.put("policy_version", "v1");
        return ExpectedContext.standardObjectV1Strings(fields);
    }

    private static void testCanonicalContextEncoding(Ctqc ctai) {
        assertEquals(0, Ctqc.CTX_SCHEMA_CUSTOM, "CTX_SCHEMA_CUSTOM");
        assertEquals(1, Ctqc.CTX_SCHEMA_STANDARD_OBJECT_V1, "CTX_SCHEMA_STANDARD_OBJECT_V1");
        assertEquals(2, Ctqc.CTX_SCHEMA_STANDARD_RPC_V1, "CTX_SCHEMA_STANDARD_RPC_V1");
        assertTrue(Ctqc.DEFAULT_ATOMIC_STREAM_MAX_BYTES == 64L * 1024L * 1024L, "DEFAULT_ATOMIC_STREAM_MAX_BYTES == 64 MiB");
        assertEquals(Ctqc.CTX_SCHEMA_CUSTOM, ExpectedContext.SCHEMA_CUSTOM, "ExpectedContext.SCHEMA_CUSTOM");
        assertEquals(Ctqc.CTX_SCHEMA_STANDARD_OBJECT_V1, ExpectedContext.SCHEMA_STANDARD_OBJECT_V1, "ExpectedContext.SCHEMA_STANDARD_OBJECT_V1");
        assertEquals(Ctqc.CTX_SCHEMA_STANDARD_RPC_V1, ExpectedContext.SCHEMA_STANDARD_RPC_V1, "ExpectedContext.SCHEMA_STANDARD_RPC_V1");

        // 1. Order-independent deterministic canonical encoding for STANDARD_OBJECT_V1
        Map<String, String> orderA = new LinkedHashMap<>();
        orderA.put("tenant", "tenant-kingston");
        orderA.put("application", "payments");
        orderA.put("purpose", "settlement");
        orderA.put("record_type", "wire-transfer");
        orderA.put("object_id", "obj-001");
        orderA.put("policy_version", "1");

        Map<String, String> orderB = new LinkedHashMap<>();
        orderB.put("policy_version", "1");
        orderB.put("object_id", "obj-001");
        orderB.put("record_type", "wire-transfer");
        orderB.put("purpose", "settlement");
        orderB.put("application", "payments");
        orderB.put("tenant", "tenant-kingston");

        ExpectedContext ctxA = ExpectedContext.standardObjectV1Strings(orderA);
        ExpectedContext ctxB = ExpectedContext.standardObjectV1Strings(orderB);
        byte[] aadA = ctxA.toCanonicalAad();
        byte[] aadB = ctxB.toCanonicalAad(ctai);
        assertArrayEquals(aadA, aadB, "STANDARD_OBJECT_V1 canonical encoding is order-independent");
        assertTrue(aadA.length > 16, "canonical AAD contains CTAI-CTX-v1 header and TLVs");
        byte[] directEncoded = ctai.encodeCanonicalContext(
                Ctqc.CTX_SCHEMA_STANDARD_OBJECT_V1,
                1,
                ctxA.entries());
        assertArrayEquals(aadA, directEncoded, "encodeCanonicalContext matches ExpectedContext.toCanonicalAad");

        // Deep immutability: mutating caller map/array or returned entries map must not affect ExpectedContext
        byte[] mutableTenant = "tenant-kingston".getBytes(StandardCharsets.UTF_8);
        Map<String, byte[]> mutableInput = new LinkedHashMap<>(ctxA.entries());
        mutableInput.put("tenant", mutableTenant);
        ExpectedContext immutableCtx = ExpectedContext.standardObjectV1(mutableInput);
        mutableTenant[0] = 'X';
        mutableInput.put("extra", "mutated".getBytes(StandardCharsets.UTF_8));
        assertArrayEquals(aadA, immutableCtx.toCanonicalAad(), "input byte[]/Map mutation must not mutate ExpectedContext");
        byte[] gotTenant = immutableCtx.get("tenant");
        assertTrue(gotTenant != null, "get(tenant) present");
        gotTenant[0] = 'Z';
        assertArrayEquals(aadA, immutableCtx.toCanonicalAad(), "get() returns defensive copy");

        // 2. STANDARD_RPC_V1 with ASCII decimal & 8-byte big-endian timestamps + expiry validation
        Map<String, String> rpcFields = new LinkedHashMap<>(orderA);
        rpcFields.put("message_id", "msg-9981");
        rpcFields.put("not_before_unix", "1700000000");
        rpcFields.put("expires_at_unix", "1700003600");
        ExpectedContext rpcCtx = ExpectedContext.standardRpcV1Strings(rpcFields);
        byte[] rpcAad = rpcCtx.toCanonicalAad();
        assertTrue(rpcAad.length > aadA.length, "RPC canonical AAD includes message_id and timestamps");

        ExpectedContext rpcBinaryTs = ExpectedContext.standardRpcV1Strings(Map.of(
                "tenant", "tenant-kingston",
                "application", "payments",
                "purpose", "settlement",
                "record_type", "wire-transfer",
                "object_id", "obj-001",
                "policy_version", "1",
                "message_id", "msg-9981"))
                .withNotBeforeUnix(1700000000L)
                .withExpiresAtUnix(1700003600L);
        assertTrue(rpcBinaryTs.toCanonicalAad().length > 0, "RPC with 8-byte BE timestamps encodes cleanly");

        // 3. Custom schema (including high uint16 schemaVersion >= 0x8000 for unsigned DarwinPCS ABI check)
        ExpectedContext customCtx = ExpectedContext.customStrings(0x8001, Map.of("domain", "telemetry", "region", "jm"));
        byte[] customAad = customCtx.toCanonicalAad();
        assertTrue(customAad.length > 16, "custom schema with schemaVersion=0x8001 encodes cleanly");
        // Verify schema_version big-endian bytes right after 12-byte magic "CTAI-CTX-v1\0"
        assertEquals((byte) 0x80, customAad[12], "high schema_version MSB");
        assertEquals((byte) 0x01, customAad[13], "high schema_version LSB");

        // 4. Negative validation cases
        // Missing required key in STANDARD_OBJECT_V1
        Map<String, String> missingObjId = new LinkedHashMap<>(orderA);
        missingObjId.remove("object_id");
        assertCtaiStatus(
                CtaiException.ERR_POLICY_VIOLATION,
                "STANDARD_OBJECT_V1 missing required key object_id",
                () -> ExpectedContext.standardObjectV1Strings(missingObjId).toCanonicalAad());

        // Missing required key in STANDARD_RPC_V1
        assertCtaiStatus(
                CtaiException.ERR_POLICY_VIOLATION,
                "STANDARD_RPC_V1 missing message_id/expires_at_unix",
                () -> ExpectedContext.standardRpcV1Strings(orderA).toCanonicalAad());

        // Inverted not_before_unix > expires_at_unix
        ExpectedContext invertedWindow = rpcBinaryTs
                .withNotBeforeUnix(1700009999L)
                .withExpiresAtUnix(1700000000L);
        assertCtaiStatus(
                CtaiException.ERR_POLICY_VIOLATION,
                "STANDARD_RPC_V1 rejects not_before_unix > expires_at_unix",
                invertedWindow::toCanonicalAad);

        // Empty entry map -> ERR_POLICY_VIOLATION
        assertCtaiStatus(
                CtaiException.ERR_POLICY_VIOLATION,
                "empty entries rejected",
                () -> ctai.encodeCanonicalContext(Ctqc.CTX_SCHEMA_CUSTOM, 1, Map.of()));

        // Empty key / empty value -> ERR_POLICY_VIOLATION
        assertCtaiStatus(
                CtaiException.ERR_POLICY_VIOLATION,
                "empty key rejected",
                () -> ctai.encodeCanonicalContext(
                        Ctqc.CTX_SCHEMA_CUSTOM, 1, Map.of("", "val".getBytes(StandardCharsets.UTF_8))));
        assertCtaiStatus(
                CtaiException.ERR_POLICY_VIOLATION,
                "empty value rejected",
                () -> ctai.encodeCanonicalContext(
                        Ctqc.CTX_SCHEMA_CUSTOM, 1, Map.of("key", new byte[0])));

        // Invalid schema_kind and schema_version
        assertCtaiStatus(
                CtaiException.ERR_POLICY_VIOLATION,
                "custom schema_version=0 rejected",
                () -> ExpectedContext.customStrings(0, Map.of("k", "v")).toCanonicalAad());
        assertCtaiStatus(
                CtaiException.ERR_INVALID_ARGUMENT,
                "STANDARD_OBJECT_V1 schema_version=2 rejected",
                () -> ctai.encodeCanonicalContext(Ctqc.CTX_SCHEMA_STANDARD_OBJECT_V1, 2, ctxA.entries()));
        assertCtaiStatus(
                CtaiException.ERR_INVALID_ARGUMENT,
                "unknown schema_kind=99 rejected",
                () -> ctai.encodeCanonicalContext(99, 1, ctxA.entries()));
        assertCtaiStatus(
                CtaiException.ERR_INVALID_ARGUMENT,
                "negative schema_version rejected",
                () -> ctai.encodeCanonicalContext(Ctqc.CTX_SCHEMA_CUSTOM, -1, ctxA.entries()));
    }

    private static void testAuthenticatedObjectsAndReceipts(Ctqc ctai) {
        record AuthCase(Suite suite, Policy prodPolicy, Policy disallowedPolicy, Suite otherSuite) {
        }

        List<AuthCase> cases = List.of(
                new AuthCase(
                        Suite.SOVEREIGN_MAX_FRODO,
                        Policy.PRODUCTION_V1_SOVEREIGN,
                        Policy.PRODUCTION_V1_COMPACT,
                        Suite.INTEROP_XWING),
                new AuthCase(
                        Suite.INTEROP_XWING,
                        Policy.PRODUCTION_V1_COMPACT,
                        Policy.PRODUCTION_V1_SOVEREIGN,
                        Suite.SOVEREIGN_MAX_FRODO)
        );

        ExpectedContext tenantACtx = standardObjectContext("tenant-alpha", "doc-4401");
        ExpectedContext tenantBCtx = standardObjectContext("tenant-beta", "doc-4401");
        byte[] canonicalAadA = tenantACtx.toCanonicalAad();
        byte[] rawNonCanonicalAad = "tenant=tenant-alpha|raw-aad".getBytes(StandardCharsets.UTF_8);

        for (AuthCase ac : cases) {
            Suite suite = ac.suite();
            // Intentionally pass requireSenderSignature = false in policy to verify
            // authenticated-object APIs UNCONDITIONALLY enforce sender authentication.
            Policy prodPol = ac.prodPolicy();
            Policy prodAnyPol = Policy.PRODUCTION_V1_ANY;
            byte[] plaintext = ("authenticated-object-" + suite).getBytes(StandardCharsets.UTF_8);

            try (KemKeypair recipient = ctai.kemKeygen(suite, 2);
                 KemKeypair wrongRecipient = ctai.kemKeygen(suite, 2);
                 ExpandedKemKey recipientDk = ctai.expandKemKey(suite, recipient);
                 SigKeypair sender = ctai.sigKeygen(suite, 2);
                 PreparedSigKey senderPrep = ctai.prepareSigKey(suite, sender);
                 SigKeypair impostor = ctai.sigKeygen(suite, 2);
                 KemKeypair otherRecip = ctai.kemKeygen(ac.otherSuite(), 2);
                 ExpandedKemKey otherDk = ctai.expandKemKey(ac.otherSuite(), otherRecip);
                 SigKeypair otherSig = ctai.sigKeygen(ac.otherSuite(), 2);
                 PreparedSigKey otherPrep = ctai.prepareSigKey(ac.otherSuite(), otherSig)) {

                // 1. Positive roundtrip via ExpectedContext + openAuthenticatedObjectExpanded
                byte[] envelope = ctai.sealAuthenticatedObjectPrepared(
                        suite, prodPol, recipient.ek(), senderPrep, plaintext, tenantACtx);
                HeaderInfo hdr = ctai.inspectHeader(envelope);
                assertEquals(suite, hdr.suite(), suite + " auth object header suite");
                assertEquals(EnvelopeType.SINGLE_RECIP, hdr.envelopeType(), suite + " auth object header type");
                assertTrue(hdr.hasAttachedSignature(), suite + " auth object unconditionally attaches StE signature");

                byte[] opened = ctai.openAuthenticatedObjectExpanded(
                        suite, prodAnyPol, recipientDk, sender.vk(), envelope, tenantACtx);
                assertArrayEquals(plaintext, opened, suite + " openAuthenticatedObjectExpanded roundtrip");

                // 2. Positive roundtrip with third-party StE non-repudiation receipt (CTAI-RCPT-v1)
                OpenedAuthenticatedObject withReceipt = ctai.openAuthenticatedObjectExpandedWithReceipt(
                        suite, prodPol, recipientDk, sender.vk(), envelope, tenantACtx);
                assertArrayEquals(plaintext, withReceipt.plaintext(), suite + " withReceipt plaintext");
                assertTrue(withReceipt.receipt().length > 32, suite + " withReceipt non-empty receipt");

                // Third-party receipt verification requires ONLY public keys (senderVk + expectedRecipientEk; no private key!)
                ctai.verifySteReceipt(
                        suite, prodAnyPol, sender.vk(), recipient.ek(), plaintext, tenantACtx, withReceipt.receipt());
                // Also verify pre-encoded canonical AAD overload
                ctai.verifySteReceipt(
                        suite, prodPol, sender.vk(), recipient.ek(), plaintext, canonicalAadA, withReceipt.receipt());

                // Surreptitious-forwarding defense: another recipient's EK MUST fail with ERR_AUTHENTICATION_FAILED
                assertCtaiStatus(
                        CtaiException.ERR_AUTHENTICATION_FAILED,
                        suite + " verifySteReceipt rejects wrong recipient EK (ExpectedContext)",
                        () -> ctai.verifySteReceipt(
                                suite, prodPol, sender.vk(), wrongRecipient.ek(), plaintext, tenantACtx, withReceipt.receipt()));
                assertCtaiStatus(
                        CtaiException.ERR_AUTHENTICATION_FAILED,
                        suite + " verifySteReceipt rejects wrong recipient EK (canonical AAD)",
                        () -> ctai.verifySteReceipt(
                                suite, prodPol, sender.vk(), wrongRecipient.ek(), plaintext, canonicalAadA, withReceipt.receipt()));

                // 3. Empty plaintext roundtrip
                byte[] emptyEnv = ctai.sealAuthenticatedObjectPrepared(
                        suite, prodPol, recipient.ek(), senderPrep, new byte[0], tenantACtx);
                OpenedAuthenticatedObject emptyOpened = ctai.openAuthenticatedObjectExpandedWithReceipt(
                        suite, prodPol, recipientDk, sender.vk(), emptyEnv, tenantACtx);
                assertEquals(0, emptyOpened.plaintext().length, suite + " empty auth object plaintext");
                ctai.verifySteReceipt(
                        suite, prodPol, sender.vk(), recipient.ek(), new byte[0], tenantACtx, emptyOpened.receipt());

                // 4. Negative: non-canonical raw AAD rejected everywhere with ERR_MALFORMED_HEADER
                assertCtaiStatus(
                        CtaiException.ERR_MALFORMED_HEADER,
                        suite + " sealAuthenticatedObjectPrepared rejects raw non-canonical AAD",
                        () -> ctai.sealAuthenticatedObjectPrepared(
                                suite, prodPol, recipient.ek(), senderPrep, plaintext, rawNonCanonicalAad));
                assertCtaiStatus(
                        CtaiException.ERR_MALFORMED_HEADER,
                        suite + " sealAuthenticatedObjectPrepared rejects empty AAD",
                        () -> ctai.sealAuthenticatedObjectPrepared(
                                suite, prodPol, recipient.ek(), senderPrep, plaintext, new byte[0]));
                assertCtaiStatus(
                        CtaiException.ERR_MALFORMED_HEADER,
                        suite + " openAuthenticatedObjectExpanded rejects raw non-canonical AAD",
                        () -> ctai.openAuthenticatedObjectExpanded(
                                suite, prodPol, recipientDk, sender.vk(), envelope, rawNonCanonicalAad));
                assertCtaiStatus(
                        CtaiException.ERR_MALFORMED_HEADER,
                        suite + " openAuthenticatedObjectExpandedWithReceipt rejects raw non-canonical AAD",
                        () -> ctai.openAuthenticatedObjectExpandedWithReceipt(
                                suite, prodPol, recipientDk, sender.vk(), envelope, rawNonCanonicalAad));
                assertCtaiStatus(
                        CtaiException.ERR_MALFORMED_HEADER,
                        suite + " verifySteReceipt rejects raw non-canonical AAD",
                        () -> ctai.verifySteReceipt(
                                suite, prodPol, sender.vk(), recipient.ek(), plaintext, rawNonCanonicalAad, withReceipt.receipt()));

                // 5. Negative: unsigned 0x01 envelope downgrade rejected even with requireSenderSignature = false
                byte[] unsignedEnv = ctai.seal(suite, prodPol, recipient.ek(), plaintext, canonicalAadA);
                assertCtaiStatus(
                        CtaiException.ERR_POLICY_VIOLATION,
                        suite + " openAuthenticatedObjectExpanded rejects unsigned downgrade",
                        () -> ctai.openAuthenticatedObjectExpanded(
                                suite, prodPol, recipientDk, sender.vk(), unsignedEnv, tenantACtx));
                assertCtaiStatus(
                        CtaiException.ERR_POLICY_VIOLATION,
                        suite + " openAuthenticatedObjectExpandedWithReceipt rejects unsigned downgrade",
                        () -> ctai.openAuthenticatedObjectExpandedWithReceipt(
                                suite, prodPol, recipientDk, sender.vk(), unsignedEnv, tenantACtx));

                // 6. Negative: tenant swap rejected with ERR_AUTHENTICATION_FAILED
                assertCtaiStatus(
                        CtaiException.ERR_AUTHENTICATION_FAILED,
                        suite + " openAuthenticatedObjectExpanded rejects tenant swap",
                        () -> ctai.openAuthenticatedObjectExpanded(
                                suite, prodPol, recipientDk, sender.vk(), envelope, tenantBCtx));
                assertCtaiStatus(
                        CtaiException.ERR_AUTHENTICATION_FAILED,
                        suite + " openAuthenticatedObjectExpandedWithReceipt rejects tenant swap",
                        () -> ctai.openAuthenticatedObjectExpandedWithReceipt(
                                suite, prodPol, recipientDk, sender.vk(), envelope, tenantBCtx));
                assertCtaiStatus(
                        CtaiException.ERR_AUTHENTICATION_FAILED,
                        suite + " verifySteReceipt rejects tenant swap",
                        () -> ctai.verifySteReceipt(
                                suite, prodPol, sender.vk(), recipient.ek(), plaintext, tenantBCtx, withReceipt.receipt()));

                // 7. Negative: wrong expectedSenderVk rejected
                assertCtaiStatus(
                        CtaiException.ERR_AUTHENTICATION_FAILED,
                        suite + " openAuthenticatedObjectExpanded rejects wrong sender VK",
                        () -> ctai.openAuthenticatedObjectExpanded(
                                suite, prodPol, recipientDk, impostor.vk(), envelope, tenantACtx));
                assertCtaiStatus(
                        CtaiException.ERR_AUTHENTICATION_FAILED,
                        suite + " verifySteReceipt rejects wrong sender VK",
                        () -> ctai.verifySteReceipt(
                                suite, prodPol, impostor.vk(), recipient.ek(), plaintext, tenantACtx, withReceipt.receipt()));

                // 8. Negative: tampered receipt & tampered plaintext rejected
                byte[] tamperedReceipt = withReceipt.receipt().clone();
                tamperedReceipt[tamperedReceipt.length - 1] ^= 0x01;
                assertCtaiStatus(
                        CtaiException.ERR_AUTHENTICATION_FAILED,
                        suite + " verifySteReceipt rejects tampered receipt signature byte",
                        () -> ctai.verifySteReceipt(
                                suite, prodPol, sender.vk(), recipient.ek(), plaintext, tenantACtx, tamperedReceipt));

                byte[] tamperedMagicReceipt = withReceipt.receipt().clone();
                tamperedMagicReceipt[0] ^= (byte) 0xFF;
                assertCtaiStatus(
                        CtaiException.ERR_MALFORMED_HEADER,
                        suite + " verifySteReceipt rejects corrupted receipt header magic",
                        () -> ctai.verifySteReceipt(
                                suite, prodPol, sender.vk(), recipient.ek(), plaintext, tenantACtx, tamperedMagicReceipt));

                byte[] tamperedPt = plaintext.clone();
                tamperedPt[0] ^= 0x01;
                assertCtaiStatus(
                        CtaiException.ERR_AUTHENTICATION_FAILED,
                        suite + " verifySteReceipt rejects tampered plaintext",
                        () -> ctai.verifySteReceipt(
                                suite, prodPol, sender.vk(), recipient.ek(), tamperedPt, tenantACtx, withReceipt.receipt()));

                // 9. Negative: policy disallowing suite & mismatched key suite
                assertCtaiStatus(
                        CtaiException.ERR_POLICY_VIOLATION,
                        suite + " disallowed production policy rejected on seal",
                        () -> ctai.sealAuthenticatedObjectPrepared(
                                suite, ac.disallowedPolicy(), recipient.ek(), senderPrep, plaintext, tenantACtx));
                assertCtaiStatus(
                        CtaiException.ERR_POLICY_VIOLATION,
                        suite + " disallowed production policy rejected on verifySteReceipt",
                        () -> ctai.verifySteReceipt(
                                suite, ac.disallowedPolicy(), sender.vk(), recipient.ek(), plaintext, tenantACtx, withReceipt.receipt()));
                assertCtaiStatus(
                        CtaiException.ERR_INVALID_ARGUMENT,
                        suite + " sealAuthenticatedObjectPrepared rejects mismatched PreparedSigKey suite",
                        () -> ctai.sealAuthenticatedObjectPrepared(
                                suite, prodPol, recipient.ek(), otherPrep, plaintext, tenantACtx));
                assertCtaiStatus(
                        CtaiException.ERR_INVALID_ARGUMENT,
                        suite + " openAuthenticatedObjectExpanded rejects mismatched ExpandedKemKey suite",
                        () -> ctai.openAuthenticatedObjectExpanded(
                                suite, prodPol, otherDk, sender.vk(), envelope, tenantACtx));
            }

            // 10. Closed key handle guards
            try (KemKeypair kp = ctai.kemKeygen(suite, 2);
                 SigKeypair sp = ctai.sigKeygen(suite, 2)) {
                ExpandedKemKey closedDk = ctai.expandKemKey(suite, kp);
                PreparedSigKey closedPrep = ctai.prepareSigKey(suite, sp);
                closedDk.close();
                closedPrep.close();
                assertThrows(IllegalStateException.class, suite + " closed PreparedSigKey",
                        () -> ctai.sealAuthenticatedObjectPrepared(suite, prodPol, kp.ek(), closedPrep, plaintext, tenantACtx));
                assertThrows(IllegalStateException.class, suite + " closed ExpandedKemKey",
                        () -> ctai.openAuthenticatedObjectExpanded(suite, prodPol, closedDk, sp.vk(), new byte[16], tenantACtx));
            }
        }
    }

    private static void testAtomicStreamOpener(Ctqc ctai) {
        record StreamCase(Suite suite, Policy prodPolicy) {
        }

        ExpectedContext ctx = standardObjectContext("tenant-stream", "blob-7721");
        ExpectedContext wrongTenantCtx = standardObjectContext("tenant-other", "blob-7721");
        byte[] canonicalAad = ctx.toCanonicalAad();
        byte[] rawAad = "non-canonical-stream-aad".getBytes(StandardCharsets.UTF_8);

        for (StreamCase sc : List.of(
                new StreamCase(Suite.SOVEREIGN_MAX_FRODO, Policy.PRODUCTION_V1_SOVEREIGN),
                new StreamCase(Suite.INTEROP_XWING, Policy.PRODUCTION_V1_COMPACT))) {

            Suite suite = sc.suite();
            Policy prodPol = sc.prodPolicy();

            try (KemKeypair recipient = ctai.kemKeygen(suite, 2)) {
                byte[] part0 = ("[" + suite + "]chunk-0|").getBytes(StandardCharsets.UTF_8);
                byte[] part1 = "chunk-1-middle|".getBytes(StandardCharsets.UTF_8);
                byte[] part2 = "chunk-2-final".getBytes(StandardCharsets.UTF_8);
                byte[] expectedFull = new byte[part0.length + part1.length + part2.length];
                System.arraycopy(part0, 0, expectedFull, 0, part0.length);
                System.arraycopy(part1, 0, expectedFull, part0.length, part1.length);
                System.arraycopy(part2, 0, expectedFull, part0.length + part1.length, part2.length);

                byte[] c0;
                byte[] c1;
                byte[] c2;
                try (StreamSealer sealer = ctai.createStreamSealer(suite, prodPol, recipient.ek(), canonicalAad)) {
                    c0 = sealer.sealChunk(part0, false);
                    c1 = sealer.sealChunk(part1, false);
                    c2 = sealer.sealChunk(part2, true);
                }

                // 1. Positive roundtrip via Ctqc.atomicStreamOpenerNewExpanded & AtomicStreamOpener.openExpanded
                //    Also verify closing ExpandedKemKey before chunk 0 is safe (internal Arc retention).
                AtomicStreamOpener openerViaCtqc;
                try (ExpandedKemKey dk = ctai.expandKemKey(suite, recipient)) {
                    openerViaCtqc = ctai.atomicStreamOpenerNewExpanded(suite, prodPol, dk, ctx);
                }
                try (AtomicStreamOpener opener = openerViaCtqc) {
                    assertTrue(!opener.isClosed(), suite + " AtomicStreamOpener open initially");
                    assertTrue(!opener.pushChunk(c0), suite + " chunk 0 isFinal == false");
                    assertTrue(!opener.pushChunk(c1), suite + " chunk 1 isFinal == false");
                    assertTrue(opener.pushChunk(c2), suite + " chunk 2 isFinal == true");
                    byte[] committed = opener.finishAndCommit();
                    assertArrayEquals(expectedFull, committed, suite + " atomic stream reassembled plaintext");

                    // Double commit MUST fail with ERR_STREAM_STATE_VIOLATION
                    assertCtaiStatus(
                            CtaiException.ERR_STREAM_STATE_VIOLATION,
                            suite + " double finishAndCommit rejected",
                            opener::finishAndCommit);
                }
                assertTrue(openerViaCtqc.isClosed(), suite + " AtomicStreamOpener closed after try-with-resources");
                openerViaCtqc.close(); // idempotent
                assertCtaiStatus(
                        CtaiException.ERR_STREAM_STATE_VIOLATION,
                        suite + " pushChunk after close rejected",
                        () -> openerViaCtqc.pushChunk(c0));
                assertCtaiStatus(
                        CtaiException.ERR_STREAM_STATE_VIOLATION,
                        suite + " finishAndCommit after close rejected",
                        openerViaCtqc::finishAndCommit);

                try (ExpandedKemKey dk = ctai.expandKemKey(suite, recipient)) {
                    // 2. Static AtomicStreamOpener.openExpanded factory with explicit maxOutputBytes
                    try (AtomicStreamOpener opener = AtomicStreamOpener.openExpanded(
                            suite, Policy.PRODUCTION_V1_ANY, dk, ctx, expectedFull.length)) {
                        assertTrue(!opener.pushChunk(c0), suite + " static openExpanded c0");
                        assertTrue(!opener.pushChunk(c1), suite + " static openExpanded c1");
                        assertTrue(opener.pushChunk(c2), suite + " static openExpanded c2");
                        assertArrayEquals(expectedFull, opener.finishAndCommit(), suite + " static openExpanded commit");
                    }

                    // 3. Truncated stream (finishAndCommit before isFinal == true) rejected
                    try (AtomicStreamOpener trunc = AtomicStreamOpener.openExpanded(suite, prodPol, dk, ctx)) {
                        assertTrue(!trunc.pushChunk(c0), suite + " truncated stream c0");
                        assertCtaiStatus(
                                CtaiException.ERR_STREAM_STATE_VIOLATION,
                                suite + " truncated atomic stream rejected on finishAndCommit",
                                trunc::finishAndCommit);
                        // Poisoned after premature commit
                        assertCtaiStatus(
                                CtaiException.ERR_STREAM_STATE_VIOLATION,
                                suite + " pushChunk rejected after failed commit",
                                () -> trunc.pushChunk(c1));
                    }

                    // 4. Mid-stream tamper poisons opener and rejects finishAndCommit
                    try (AtomicStreamOpener poisoned = ctai.atomicStreamOpenerNewExpanded(suite, prodPol, dk, ctx)) {
                        assertTrue(!poisoned.pushChunk(c0), suite + " poison test c0");
                        byte[] badC1 = c1.clone();
                        badC1[badC1.length - 1] ^= 0x01;
                        assertCtaiStatus(
                                CtaiException.ERR_AUTHENTICATION_FAILED,
                                suite + " tampered chunk fails auth and poisons opener",
                                () -> poisoned.pushChunk(badC1));
                        assertCtaiStatus(
                                CtaiException.ERR_STREAM_STATE_VIOLATION,
                                suite + " finishAndCommit fails on poisoned opener",
                                poisoned::finishAndCommit);
                    }

                    // 5. maxOutputBytes cap violation poisons opener with ERR_STREAM_STATE_VIOLATION
                    try (AtomicStreamOpener capped = AtomicStreamOpener.openExpanded(
                            suite, prodPol, dk, ctx, part0.length + 1L)) {
                        assertTrue(!capped.pushChunk(c0), suite + " capped stream fits c0");
                        assertCtaiStatus(
                                CtaiException.ERR_STREAM_STATE_VIOLATION,
                                suite + " exceeding maxOutputBytes rejected",
                                () -> capped.pushChunk(c1));
                        assertCtaiStatus(
                                CtaiException.ERR_STREAM_STATE_VIOLATION,
                                suite + " finishAndCommit fails after cap violation",
                                capped::finishAndCommit);
                    }

                    // 6. Tenant swap rejected on chunk 0
                    try (AtomicStreamOpener wrongCtx = AtomicStreamOpener.openExpanded(suite, prodPol, dk, wrongTenantCtx)) {
                        assertCtaiStatus(
                                CtaiException.ERR_AUTHENTICATION_FAILED,
                                suite + " atomic stream rejects tenant-swapped context",
                                () -> wrongCtx.pushChunk(c0));
                    }

                    // 7. Non-canonical raw AAD, requireSenderSignature=true, negative maxOutputBytes,
                    //    and > 256 MiB maxOutputBytes cap rejected fail-closed
                    assertCtaiStatus(
                            CtaiException.ERR_MALFORMED_HEADER,
                            suite + " atomicStreamOpenerNewExpanded rejects raw non-canonical AAD",
                            () -> ctai.atomicStreamOpenerNewExpanded(suite, prodPol, dk, rawAad, 0L));
                    assertCtaiStatus(
                            CtaiException.ERR_POLICY_VIOLATION,
                            suite + " atomicStreamOpenerNewExpanded rejects requireSenderSignature=true",
                            () -> AtomicStreamOpener.openExpanded(suite, prodPol.withRequireSenderSignature(true), dk, ctx));
                    assertThrows(IllegalArgumentException.class, suite + " negative maxOutputBytes rejected",
                            () -> AtomicStreamOpener.openExpanded(suite, prodPol, dk, ctx, -1L));
                    assertCtaiStatus(
                            CtaiException.ERR_INVALID_ARGUMENT,
                            suite + " atomicStreamOpenerNewExpanded rejects maxOutputBytes > 256 MiB",
                            () -> AtomicStreamOpener.openExpanded(suite, prodPol, dk, ctx, (256L * 1024L * 1024L) + 1L));
                }
            }
        }

        // 8. Cleaner GC-collectibility for unclosed AtomicStreamOpener
        try (KemKeypair recipient = ctai.kemKeygen(Suite.INTEROP_XWING, 2);
             ExpandedKemKey dk = ctai.expandKemKey(Suite.INTEROP_XWING, recipient)) {
            WeakReference<AtomicStreamOpener> ref = createUnclosedAtomicOpenerRef(
                    Suite.INTEROP_XWING, Policy.PRODUCTION_V1_COMPACT, dk, ctx);
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (System.nanoTime() < deadline) {
                System.gc();
                if (ref.get() == null) {
                    break;
                }
                try {
                    Thread.sleep(20);
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
            assertTrue(ref.get() == null, "Unclosed AtomicStreamOpener must be GC-collectible");
        }
    }

    private static WeakReference<AtomicStreamOpener> createUnclosedAtomicOpenerRef(
            Suite suite,
            Policy pol,
            ExpandedKemKey dk,
            ExpectedContext ctx) {
        AtomicStreamOpener opener = AtomicStreamOpener.openExpanded(suite, pol, dk, ctx);
        return new WeakReference<>(opener);
    }

    private static void testVerifySignedFaultHardened(Ctqc ctai) {
        record FaultCase(Suite suite, Policy prodPolicy, Policy disallowedPolicy) {
        }

        byte[] message = "fault-hardened-dual-pqc-manifest".getBytes(StandardCharsets.UTF_8);
        byte[] aad = standardObjectContext("tenant-release", "manifest-2026").toCanonicalAad();
        byte[] badAad = "tampered-aad".getBytes(StandardCharsets.UTF_8);

        for (FaultCase fc : List.of(
                new FaultCase(Suite.SOVEREIGN_MAX_FRODO, Policy.PRODUCTION_V1_SOVEREIGN, Policy.PRODUCTION_V1_COMPACT),
                new FaultCase(Suite.INTEROP_XWING, Policy.PRODUCTION_V1_COMPACT, Policy.PRODUCTION_V1_SOVEREIGN))) {

            Suite suite = fc.suite();
            Policy prodPol = fc.prodPolicy();

            try (SigKeypair signer = ctai.sigKeygen(suite, 2);
                 SigKeypair impostor = ctai.sigKeygen(suite, 2)) {

                // 1. Attached 0x03 Signed
                byte[] attached = ctai.sign(suite, prodPol, signer, message, aad, false);
                byte[] recovered = ctai.verifySignedFaultHardened(suite, prodPol, signer.vk(), attached, aad);
                assertArrayEquals(message, recovered, suite + " fault-hardened attached verify");
                byte[] recoveredAny = ctai.verifySignedFaultHardened(
                        suite, Policy.PRODUCTION_V1_ANY, signer.vk(), attached, null, aad);
                assertArrayEquals(message, recoveredAny, suite + " fault-hardened attached verify (explicit null detached)");

                // Tampered attached envelope rejected
                byte[] tamperedAttached = attached.clone();
                tamperedAttached[tamperedAttached.length - 1] ^= 0x01;
                assertCtaiStatus(
                        CtaiException.ERR_AUTHENTICATION_FAILED,
                        suite + " fault-hardened rejects tampered attached signature",
                        () -> ctai.verifySignedFaultHardened(suite, prodPol, signer.vk(), tamperedAttached, aad));

                // Tampered AAD rejected
                assertCtaiStatus(
                        CtaiException.ERR_AUTHENTICATION_FAILED,
                        suite + " fault-hardened rejects tampered AAD",
                        () -> ctai.verifySignedFaultHardened(suite, prodPol, signer.vk(), attached, badAad));

                // Wrong sender VK rejected
                assertCtaiStatus(
                        CtaiException.ERR_AUTHENTICATION_FAILED,
                        suite + " fault-hardened rejects wrong sender VK",
                        () -> ctai.verifySignedFaultHardened(suite, prodPol, impostor.vk(), attached, aad));

                // Disallowed suite policy rejected
                assertCtaiStatus(
                        CtaiException.ERR_POLICY_VIOLATION,
                        suite + " fault-hardened rejects disallowed policy",
                        () -> ctai.verifySignedFaultHardened(suite, fc.disallowedPolicy(), signer.vk(), attached, aad));

                // 2. Detached 0x03 Signed (including 0-byte detached payload)
                byte[] detached = ctai.sign(suite, prodPol, signer, message, aad, true);
                byte[] detOut = ctai.verifySignedFaultHardened(suite, prodPol, signer.vk(), detached, message, aad);
                assertEquals(0, detOut.length, suite + " fault-hardened detached verify returns empty byte[]");

                byte[] tamperedMsg = message.clone();
                tamperedMsg[0] ^= 0x01;
                assertCtaiStatus(
                        CtaiException.ERR_AUTHENTICATION_FAILED,
                        suite + " fault-hardened rejects tampered detached payload",
                        () -> ctai.verifySignedFaultHardened(suite, prodPol, signer.vk(), detached, tamperedMsg, aad));

                assertCtaiStatus(
                        CtaiException.ERR_MALFORMED_HEADER,
                        suite + " fault-hardened rejects detached envelope with null payload",
                        () -> ctai.verifySignedFaultHardened(suite, prodPol, signer.vk(), detached, null, aad));

                byte[] emptyDetached = ctai.sign(suite, prodPol, signer, new byte[0], null, true);
                byte[] emptyDetOut = ctai.verifySignedFaultHardened(
                        suite, prodPol, signer.vk(), emptyDetached, new byte[0], null);
                assertEquals(0, emptyDetOut.length, suite + " fault-hardened 0-byte detached payload verifies");
            }
        }
    }

    private static void testRuntimeInfoAndCriticalDowncallGcStress(Ctqc ctai) {
        // 1. Verify Java 22+ runtime backend metadata & capability discovery
        assertEquals("panama-ffm-22", CtqcRuntimeInfo.backend(), "CtqcRuntimeInfo.backend()");
        assertEquals(22, CtqcRuntimeInfo.javaReleaseTarget(), "CtqcRuntimeInfo.javaReleaseTarget()");
        assertTrue(CtqcRuntimeInfo.supportsPanamaFfm(), "CtqcRuntimeInfo.supportsPanamaFfm()");
        assertTrue(CtqcRuntimeInfo.supportsCriticalDowncalls(), "CtqcRuntimeInfo.supportsCriticalDowncalls()");
        assertTrue(CtqcRuntimeInfo.supportsProductionV1(), "CtqcRuntimeInfo.supportsProductionV1()");
        assertTrue(CtqcRuntimeInfo.supportsSingleAndMultiEnvelope(), "CtqcRuntimeInfo.supportsSingleAndMultiEnvelope()");
        assertTrue(CtqcRuntimeInfo.supportsStreaming(), "CtqcRuntimeInfo.supportsStreaming()");
        assertTrue(CtqcRuntimeInfo.supportsSessionChannel(), "CtqcRuntimeInfo.supportsSessionChannel()");
        assertTrue(CtqcRuntimeInfo.supportsMerkleBatch(), "CtqcRuntimeInfo.supportsMerkleBatch()");
        assertTrue(CtqcRuntimeInfo.supportsParallelBatch(), "CtqcRuntimeInfo.supportsParallelBatch()");
        assertTrue(CtqcRuntimeInfo.runtimeJavaFeatureVersion() >= 22,
                "CtqcRuntimeInfo.runtimeJavaFeatureVersion() >= 22");
        assertTrue(CtqcRuntimeInfo.summary().contains("panama-ffm-22"),
                "CtqcRuntimeInfo.summary() includes backend");
        assertTrue(CtqcRuntimeInfo.summary().contains("full-ffm"),
                "CtqcRuntimeInfo.summary() includes full-ffm scope");
        assertEquals(Policy.PRODUCTION_V1_SOVEREIGN, Policy.PRODUCTION_V1_DEFAULT,
                "Policy.PRODUCTION_V1_DEFAULT aliases PRODUCTION_V1_SOVEREIGN");
        Policy prodSte = Policy.productionV1Sovereign(1, true);
        assertEquals(Policy.Preset.PRODUCTION_V1_SOVEREIGN, prodSte.preset(), "productionV1Sovereign preset");
        assertEquals(1, prodSte.minKeyEpoch(), "productionV1Sovereign minKeyEpoch");
        assertTrue(prodSte.requireSenderSignature(), "productionV1Sovereign requireSenderSignature");

        // 2. High-iteration virtual-thread + concurrent GC safepoint stress across the O(1)
        //    critical(false) metadata lookups (version, statusMessage) and safepoint-safe
        //    session, header inspection, and Merkle verification downcalls.
        Suite suite = Suite.INTEROP_XWING;
        Policy policy = Policy.interopXwing(1, false);
        byte[] aad = "critical-gc-stress:v1".getBytes(StandardCharsets.UTF_8);

        try (KemKeypair responder = ctai.kemKeygen(suite, 1);
             SigKeypair signer = ctai.sigKeygen(suite, 1);
             ExpandedKemKey responderDk = ctai.expandKemKey(suite, responder);
             PreparedSigKey signerPrep = ctai.prepareSigKey(suite, signer)) {

            byte[] smallEnv = ctai.seal(suite, policy, responder.ek(), "hdr-small".getBytes(StandardCharsets.UTF_8), aad);
            byte[] largePt = new byte[72 * 1024];
            for (int i = 0; i < largePt.length; i++) {
                largePt[i] = (byte) ((i * 31) ^ 0x5A);
            }
            byte[] largeEnv = ctai.seal(suite, policy, responder.ek(), largePt, aad);

            int leafCount = 16;
            List<byte[]> leaves = new ArrayList<>(leafCount);
            leaves.add(new byte[0]);
            for (int i = 1; i < leafCount - 1; i++) {
                leaves.add(("merkle-critical-leaf-" + i + "-payload").getBytes(StandardCharsets.UTF_8));
            }
            leaves.add(largePt); // >64 KiB leaf exercises non-critical fallback

            try (MerkleBatch batch = ctai.merkleSignBatchPrepared(suite, policy, signerPrep, leaves, aad);
                 VerifiedMerkleRoot root = ctai.merkleVerifyHeader(
                         suite, policy, signer.vk(), batch.headerWire(), aad)) {
                assertEquals(leafCount, batch.leafCount(), "MerkleBatch.leafCount()");
                List<byte[]> proofs = new ArrayList<>(leafCount);
                for (int i = 0; i < leafCount; i++) {
                    proofs.add(batch.extractProof(i));
                }

                AtomicBoolean stopGc = new AtomicBoolean(false);
                Thread gcThread = new Thread(() -> {
                    int cycle = 0;
                    while (!stopGc.get()) {
                        byte[] garbage = new byte[128 * 1024];
                        garbage[0] = (byte) cycle++;
                        if ((cycle & 7) == 0) {
                            System.gc();
                        }
                        try {
                            Thread.sleep(5);
                        } catch (InterruptedException ignored) {
                            Thread.currentThread().interrupt();
                            break;
                        }
                    }
                }, "ctqc-gc-stress");
                gcThread.setDaemon(true);
                gcThread.start();

                int workers = 16;
                int framesPerWorker = 320;
                int proofsPerWorker = 256;
                try (ExecutorService vthreads = Executors.newVirtualThreadPerTaskExecutor()) {
                    List<Future<?>> futures = new ArrayList<>(workers);
                    for (int w = 0; w < workers; w++) {
                        final int workerId = w;
                        futures.add(vthreads.submit(() -> {
                            String ver = ctai.version();
                            assertTrue(ver != null && !ver.isEmpty(), "critical version()");
                            String okMsg = ctai.statusMessage(CtaiException.OK);
                            assertTrue(okMsg != null && !okMsg.isBlank(), "critical statusMessage()");

                            HeaderInfo hSmall = ctai.inspectHeader(smallEnv);
                            HeaderInfo hLarge = ctai.inspectHeader(largeEnv);
                            assertEquals(suite, hSmall.suite(), "critical inspectHeader(small)");
                            assertEquals(suite, hLarge.suite(), "critical inspectHeader(large)");
                            assertEquals(leafCount, batch.leafCount(), "critical merkleBatchLeafCount()");

                            SessionInitiateResult init = ctai.sessionInitiate(suite, policy, responder.ek(), aad);
                            try (SessionPending pending = init.pending()) {
                                SessionAcceptResult acc = ctai.sessionAcceptExpanded(
                                        suite, policy, responderDk, init.clientHello(), aad);
                                try (SessionChannel server = acc.channel();
                                     SessionChannel client = pending.finish(acc.serverHello())) {
                                    byte[] msg = new byte[512];
                                    int wireCap = client.frameWireLen(msg.length);
                                    byte[] wireBuf = new byte[wireCap];
                                    byte[] ptBuf = new byte[msg.length];

                                    for (int i = 0; i < framesPerWorker; i++) {
                                        msg[0] = (byte) workerId;
                                        msg[1] = (byte) (i & 0xFF);
                                        msg[2] = (byte) ((i >>> 8) & 0xFF);
                                        int expectedWire = client.frameWireLen(msg.length);
                                        assertEquals(wireCap, expectedWire, "critical frameWireLen");
                                        int wireLen = client.sealFrameInto(msg, wireBuf, 0, wireBuf.length);
                                        assertEquals(wireCap, wireLen, "critical sealFrameInto len");
                                        int ptLen = server.openFrameInto(wireBuf, ptBuf, 0, ptBuf.length);
                                        assertEquals(msg.length, ptLen, "critical openFrameInto len");
                                        assertArrayEquals(msg, ptBuf, "critical session frame roundtrip");
                                        if ((i & 63) == 0) {
                                            SessionInfo info = client.info();
                                            assertEquals(suite.code(), info.suiteId(), "critical sessionInfo");
                                            HeaderInfo hdrCheck = ctai.inspectHeader(smallEnv);
                                            assertEquals(EnvelopeType.SINGLE_RECIP, hdrCheck.envelopeType(),
                                                    "critical inspectHeader under loop");
                                        }
                                    }

                                    // Exercise >64 KiB safepoint-polling fallback on sealFrameInto / openFrameInto
                                    int bigWireCap = client.frameWireLen(largePt.length);
                                    byte[] bigWire = new byte[bigWireCap];
                                    byte[] bigOut = new byte[largePt.length];
                                    int bigW = client.sealFrameInto(largePt, bigWire, 0, bigWire.length);
                                    assertEquals(bigWireCap, bigW, "fallback >64KiB sealFrameInto");
                                    int bigP = server.openFrameInto(bigWire, bigOut, 0, bigOut.length);
                                    assertEquals(largePt.length, bigP, "fallback >64KiB openFrameInto");
                                    assertArrayEquals(largePt, bigOut, "fallback >64KiB frame payload");
                                }
                            }

                            // Concurrent SHAKE256 Merkle proof verifications (critical <=64 KiB + >64 KiB fallback)
                            for (int i = 0; i < proofsPerWorker; i++) {
                                int idx = (workerId + i) % (leafCount - 1);
                                root.verifyItemProof(leaves.get(idx), proofs.get(idx));
                            }
                            root.verifyItemProof(leaves.get(leafCount - 1), proofs.get(leafCount - 1));
                            return null;
                        }));
                    }
                    for (Future<?> f : futures) {
                        f.get(60, TimeUnit.SECONDS);
                    }
                } catch (Exception e) {
                    throw new AssertionError("Critical downcall virtual-thread GC stress test failed", e);
                } finally {
                    stopGc.set(true);
                    try {
                        gcThread.join(5_000);
                    } catch (InterruptedException ignored) {
                        Thread.currentThread().interrupt();
                    }
                }
            }
        }
    }

    private static String normalizedOs() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (os.contains("win")) {
            return "windows";
        }
        if (os.contains("mac") || os.contains("darwin")) {
            return "macos";
        }
        if (os.contains("linux")) {
            return "linux";
        }
        return os.replaceAll("[^a-z0-9_]+", "");
    }

    private static String normalizedArch() {
        String arch = System.getProperty("os.arch", "").toLowerCase(Locale.ROOT);
        if ("amd64".equals(arch) || "x86_64".equals(arch) || "x64".equals(arch)) {
            return "x86_64";
        }
        if ("aarch64".equals(arch) || "arm64".equals(arch)) {
            return "aarch64";
        }
        return arch.replaceAll("[^a-z0-9_]+", "");
    }

    private static void deleteRecursivelyQuietly(Path root) {
        try (Stream<Path> walk = Files.walk(root)) {
            walk.sorted(Comparator.reverseOrder()).forEach(path -> {
                try {
                    Files.deleteIfExists(path);
                } catch (IOException ignored) {
                }
            });
        } catch (IOException ignored) {
        }
    }

    private static Path findExistingReleaseLib() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        String libName = os.contains("win") ? "ctai_ffi.dll"
                : (os.contains("mac") || os.contains("darwin")) ? "libctai_ffi.dylib"
                : "libctai_ffi.so";
        Path dir = Path.of("").toAbsolutePath().normalize();
        while (dir != null) {
            Path candidate = dir.resolve("target").resolve("release").resolve(libName);
            if (Files.isRegularFile(candidate)) {
                return candidate;
            }
            dir = dir.getParent();
        }
        return null;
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
                                + " (" + ex.getMessage() + ")",
                        ex);
            }
            return;
        }
        throw new AssertionError(label + ": expected CtaiException(" + expectedStatus + "), but succeeded");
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

    private static void assertEquals(Object expected, Object actual, String message) {
        if (!java.util.Objects.equals(expected, actual)) {
            throw new AssertionError(message + ": expected <" + expected + ">, got <" + actual + ">");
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
