import ai.crimsontide.ctai.CtaiException;
import ai.crimsontide.ctai.Ctqc;
import ai.crimsontide.ctai.EnvelopeType;
import ai.crimsontide.ctai.HeaderInfo;
import ai.crimsontide.ctai.KemKeypair;
import ai.crimsontide.ctai.Policy;
import ai.crimsontide.ctai.RecipientMode;
import ai.crimsontide.ctai.SigKeypair;
import ai.crimsontide.ctai.Status;
import ai.crimsontide.ctai.StreamOpener;
import ai.crimsontide.ctai.StreamSealer;
import ai.crimsontide.ctai.Suite;

import java.io.IOException;
import java.lang.ref.WeakReference;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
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
        run("all 5 suites 0x01 SingleRecip StE, tampered AAD, unsigned downgrade, empty slices", () -> testAllSuitesSingleRecip(ctai));
        run("direct KemKeypair/SigKeypair overloads, closed rejection, and concurrent seed/close", () -> testKeypairDirectOverloadsAndCloseRace(ctai));
        run("policy anti-downgrade, negative epochs, unsigned epochs, and multiSeal bounds", () -> testPolicyAndExpiredEpoch(ctai));
        run("0x02 MultiRecip RoutingHint & Anonymous + outsider rejection + 0x0301 forbidden", () -> testMultiRecipient(ctai));
        run("0x03 Signed attached & detached (including 0-byte detached message)", () -> testSignedEnvelopes(ctai));
        run("0x04 StreamChunk sequential, premature finish, reorder/replay, tamper, post-final", () -> testStreaming(ctai));
        run("inspectHeader malformed input and boundary validation", () -> testHeaderAndInputValidation(ctai));
        run("AutoCloseable seed zeroization, Cleaner fallback, and stream handle lifecycle", () -> testAutoCloseableZeroizationAndCleaners(ctai));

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
