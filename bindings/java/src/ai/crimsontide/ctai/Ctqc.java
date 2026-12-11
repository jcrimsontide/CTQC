package ai.crimsontide.ctai;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.CodeSource;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Pure Java 22–25 Foreign Function &amp; Memory ({@code java.lang.foreign}) SDK for
 * <strong>CTQC</strong> ({@code CTAI-PQ-ENV v1}).
 *
 * <p>Load the native {@code ctai_ffi} library once via {@link #load()} or {@link #load(Path)}
 * (requires {@code --enable-native-access=ALL-UNNAMED} or equivalent module flag):
 *
 * <pre>{@code
 * Ctqc ctai = Ctqc.load();
 * try (KemKeypair bob = ctai.kemKeygen(Suite.DEFAULT, 1);
 *      SigKeypair alice = ctai.sigKeygen(Suite.DEFAULT, 1)) {
 *     Policy policy = Policy.productionV1Sovereign(1, true);
 *     byte[] env = ctai.seal(Suite.DEFAULT, policy, bob.ek(), alice, plaintext, aad);
 *     byte[] pt = ctai.open(Suite.DEFAULT, policy, bob, alice.vk(), env, aad);
 * }
 * }</pre>
 */
public final class Ctqc {

    /** Fixed private seed length in bytes for both KEM and signature seeds ({@code CTAI_SEED_BYTES}). */
    public static final int SEED_BYTES = 64;

    /** Minimum symmetric {@code Key Phase} frame rotation threshold for {@code 0x05 SessionChannel} ({@code CTAI_SESSION_KEY_PHASE_MIN}). */
    public static final long SESSION_KEY_PHASE_MIN = 64L;

    /** Maximum symmetric {@code Key Phase} frame rotation threshold for {@code 0x05 SessionChannel} ({@code CTAI_SESSION_KEY_PHASE_MAX}). */
    public static final long SESSION_KEY_PHASE_MAX = 1_048_576L;

    /** Maximum number of leaves signed in a single {@code 0x07 MerkleBatchSigned} batch ({@code CTAI_MAX_MERKLE_BATCH_LEAVES}). */
    public static final int MAX_MERKLE_BATCH_LEAVES = 65_536;

    /** Maximum aggregate leaf byte length across a single {@code 0x07 MerkleBatchSigned} batch ({@code CTAI_MAX_MERKLE_AGGREGATE_BYTES}). */
    public static final int MAX_MERKLE_AGGREGATE_BYTES = 256 * 1024 * 1024;

    /** Custom {@code CTAI-CTX-v1} context schema kind ({@code CTAI_CTX_SCHEMA_CUSTOM}, requires {@code schemaVersion >= 1}). */
    public static final int CTX_SCHEMA_CUSTOM = 0;

    /** Standard enterprise object-storage {@code CTAI-CTX-v1} schema ({@code CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1}, {@code schemaVersion == 1}). */
    public static final int CTX_SCHEMA_STANDARD_OBJECT_V1 = 1;

    /** Standard enterprise RPC {@code CTAI-CTX-v1} schema ({@code CTAI_CTX_SCHEMA_STANDARD_RPC_V1}, {@code schemaVersion == 1}). */
    public static final int CTX_SCHEMA_STANDARD_RPC_V1 = 2;

    /** Default memory staging cap for {@link AtomicStreamOpener} ({@code CTAI_DEFAULT_ATOMIC_STREAM_MAX_BYTES}, 64 MiB). */
    public static final long DEFAULT_ATOMIC_STREAM_MAX_BYTES = 64L * 1024L * 1024L;

    /** System property override for the explicit native {@code ctai_ffi} library path. */
    public static final String LIBRARY_PATH_PROPERTY = "ctai.ffi.lib";

    /** Environment variable override for the explicit native {@code ctai_ffi} library path. */
    public static final String LIBRARY_PATH_ENV = "CTAI_FFI_LIB";

    private static final ConcurrentHashMap<Path, Ctqc> PATH_CACHE = new ConcurrentHashMap<>();
    private static final Object DEFAULT_LOAD_LOCK = new Object();
    private static volatile Ctqc defaultInstance;

    private final NativeBindings nativeBindings;

    private Ctqc(NativeBindings nativeBindings) {
        this.nativeBindings = Objects.requireNonNull(nativeBindings, "nativeBindings");
    }

    /**
     * Resolves and loads the native {@code ctai_ffi} shared library using the standard search order:
     * <ol>
     *   <li>{@code -Dctai.ffi.lib=...} JVM system property</li>
     *   <li>{@code CTAI_FFI_LIB} environment variable</li>
     *   <li>Bundled classpath JAR resource {@code META-INF/native/<os>-<arch>/<libname>}</li>
     *   <li>{@code target/release/{ctai_ffi.dll,libctai_ffi.so,libctai_ffi.dylib}} relative to CWD and ancestor directories</li>
     *   <li>System library path via {@code SymbolLookup.libraryLookup(System.mapLibraryName("ctai_ffi"), Arena.global())}</li>
     * </ol>
     */
    public static Ctqc load() {
        String prop = System.getProperty(LIBRARY_PATH_PROPERTY);
        if (prop != null && !prop.isBlank()) {
            return load(Path.of(prop.trim()));
        }

        String env = System.getenv(LIBRARY_PATH_ENV);
        if (env != null && !env.isBlank()) {
            return load(Path.of(env.trim()));
        }

        Ctqc cached = defaultInstance;
        if (cached != null) {
            return cached;
        }

        synchronized (DEFAULT_LOAD_LOCK) {
            cached = defaultInstance;
            if (cached != null) {
                return cached;
            }
            Ctqc loaded = loadDefaultInstance();
            defaultInstance = loaded;
            return loaded;
        }
    }

    private static Ctqc loadDefaultInstance() {
        Path extracted = extractBundledLibrary();
        if (extracted != null) {
            try {
                return new Ctqc(NativeBindings.fromPath(extracted));
            } catch (Throwable t) {
                try {
                    Files.deleteIfExists(extracted);
                } catch (IOException ignored) {
                }
                throw t;
            }
        }

        Path candidate = findReleaseLibrary();
        if (candidate != null) {
            return load(candidate);
        }

        return new Ctqc(
                NativeBindings.fromSystemLibraryName(System.mapLibraryName("ctai_ffi")));
    }

    /**
     * Loads the native {@code ctai_ffi} shared library from an explicit filesystem path.
     *
     * @param libraryPath path to {@code ctai_ffi.dll}, {@code libctai_ffi.so}, or {@code libctai_ffi.dylib}
     */
    public static Ctqc load(Path libraryPath) {
        Objects.requireNonNull(libraryPath, "libraryPath");
        Path normalized = libraryPath.toAbsolutePath().normalize();
        return PATH_CACHE.computeIfAbsent(normalized, path -> new Ctqc(NativeBindings.fromPath(path)));
    }

    /** Returns the native {@code ctai-ffi} version string (from {@code ctai_version}). */
    public String version() {
        return nativeBindings.version();
    }

    /** Returns the human-readable description for a C ABI status code (from {@code ctai_status_message}). */
    public String statusMessage(int statusCode) {
        return nativeBindings.statusMessage(statusCode);
    }

    /**
     * Generates a fresh 64-byte KEM private seed and derives its canonical {@code EncapsulationKey}
     * bound to {@code epoch}.
     */
    public KemKeypair kemKeygen(Suite suite, int epoch) {
        return nativeBindings.kemKeygen(suite, epoch);
    }

    /**
     * Generates a fresh 64-byte signing private seed and derives its canonical {@code VerifyingKey}
     * bound to {@code epoch}.
     */
    public SigKeypair sigKeygen(Suite suite, int epoch) {
        return nativeBindings.sigKeygen(suite, epoch);
    }

    /**
     * Seals a {@code 0x01 SingleRecip} envelope with optional inner Sign-then-Encrypt ({@code StE})
     * sender signature.
     *
     * @param suite       cryptographic suite
     * @param policy      minimum security policy enforced on seal
     * @param recipientEk recipient canonical wire encapsulation key
     * @param senderSeed  optional 64-byte sender signing seed (pass {@code null} for anonymous sender)
     * @param senderEpoch sender key epoch (ignored when {@code senderSeed == null})
     * @param plaintext   plaintext bytes (may be empty)
     * @param aad         optional associated data (pass {@code null} or empty array for empty AAD)
     */
    public byte[] seal(
            Suite suite,
            Policy policy,
            byte[] recipientEk,
            byte[] senderSeed,
            int senderEpoch,
            byte[] plaintext,
            byte[] aad) {
        return nativeBindings.seal(suite, policy, recipientEk, senderSeed, senderEpoch, plaintext, aad);
    }

    /**
     * Seals a {@code 0x01 SingleRecip} envelope using a {@link SigKeypair} (atomically copying the
     * private seed under the keypair lock to prevent close races) or unsigned if {@code sender == null}.
     */
    public byte[] seal(
            Suite suite,
            Policy policy,
            byte[] recipientEk,
            SigKeypair sender,
            byte[] plaintext,
            byte[] aad) {
        if (sender == null) {
            return seal(suite, policy, recipientEk, null, 0, plaintext, aad);
        }
        byte[] seedCopy = sender.copySeedIfOpen();
        try {
            return nativeBindings.seal(suite, policy, recipientEk, seedCopy, sender.epoch(), plaintext, aad);
        } finally {
            Arrays.fill(seedCopy, (byte) 0);
        }
    }

    /**
     * Seals an unsigned {@code 0x01 SingleRecip} envelope without an inner sender signature.
     */
    public byte[] seal(
            Suite suite,
            Policy policy,
            byte[] recipientEk,
            byte[] plaintext,
            byte[] aad) {
        return seal(suite, policy, recipientEk, null, 0, plaintext, aad);
    }

    /**
     * Opens and authenticates a {@code 0x01 SingleRecip} envelope.
     *
     * @param suite            cryptographic suite
     * @param policy           minimum security policy enforced on open
     * @param recipientSeed    recipient 64-byte private decapsulation seed
     * @param recipientEpoch   recipient key epoch
     * @param expectedSenderVk optional expected sender canonical verifying key (pass {@code null} when not verifying a sender)
     * @param envelope         sealed {@code 0x01} wire envelope
     * @param aad              optional associated data (pass {@code null} or empty array for empty AAD)
     */
    public byte[] open(
            Suite suite,
            Policy policy,
            byte[] recipientSeed,
            int recipientEpoch,
            byte[] expectedSenderVk,
            byte[] envelope,
            byte[] aad) {
        return nativeBindings.open(suite, policy, recipientSeed, recipientEpoch, expectedSenderVk, envelope, aad);
    }

    /**
     * Opens and authenticates a {@code 0x01 SingleRecip} envelope using a {@link KemKeypair}
     * (atomically copying the private seed under the keypair lock to prevent close races).
     */
    public byte[] open(
            Suite suite,
            Policy policy,
            KemKeypair recipient,
            byte[] expectedSenderVk,
            byte[] envelope,
            byte[] aad) {
        Objects.requireNonNull(recipient, "recipient");
        byte[] seedCopy = recipient.copySeedIfOpen();
        try {
            return nativeBindings.open(suite, policy, seedCopy, recipient.epoch(), expectedSenderVk, envelope, aad);
        } finally {
            Arrays.fill(seedCopy, (byte) 0);
        }
    }

    /**
     * Opens and authenticates a {@code 0x01 SingleRecip} envelope using a {@link KemKeypair} without
     * specifying an expected sender verifying key.
     */
    public byte[] open(
            Suite suite,
            Policy policy,
            KemKeypair recipient,
            byte[] envelope,
            byte[] aad) {
        return open(suite, policy, recipient, null, envelope, aad);
    }

    /**
     * Opens and authenticates a {@code 0x01 SingleRecip} envelope without specifying an expected sender verifying key.
     */
    public byte[] open(
            Suite suite,
            Policy policy,
            byte[] recipientSeed,
            int recipientEpoch,
            byte[] envelope,
            byte[] aad) {
        return open(suite, policy, recipientSeed, recipientEpoch, null, envelope, aad);
    }

    /**
     * Seals a {@code 0x02 MultiRecip} broadcast envelope ({@link RecipientMode#ROUTING_HINT} or
     * {@link RecipientMode#ANONYMOUS}) with optional inner {@code StE} sender signature.
     */
    public byte[] multiSeal(
            Suite suite,
            Policy policy,
            List<byte[]> recipientEks,
            RecipientMode mode,
            byte[] senderSeed,
            int senderEpoch,
            byte[] plaintext,
            byte[] aad) {
        return nativeBindings.multiSeal(suite, policy, recipientEks, mode, senderSeed, senderEpoch, plaintext, aad);
    }

    /**
     * Seals a {@code 0x02 MultiRecip} broadcast envelope using a {@link SigKeypair} (atomically
     * copying the private seed under the keypair lock) or unsigned if {@code sender == null}.
     */
    public byte[] multiSeal(
            Suite suite,
            Policy policy,
            List<byte[]> recipientEks,
            RecipientMode mode,
            SigKeypair sender,
            byte[] plaintext,
            byte[] aad) {
        if (sender == null) {
            return multiSeal(suite, policy, recipientEks, mode, null, 0, plaintext, aad);
        }
        byte[] seedCopy = sender.copySeedIfOpen();
        try {
            return nativeBindings.multiSeal(
                    suite, policy, recipientEks, mode, seedCopy, sender.epoch(), plaintext, aad);
        } finally {
            Arrays.fill(seedCopy, (byte) 0);
        }
    }

    /**
     * Seals an unsigned {@code 0x02 MultiRecip} broadcast envelope.
     */
    public byte[] multiSeal(
            Suite suite,
            Policy policy,
            List<byte[]> recipientEks,
            RecipientMode mode,
            byte[] plaintext,
            byte[] aad) {
        return multiSeal(suite, policy, recipientEks, mode, null, 0, plaintext, aad);
    }

    /**
     * Opens and authenticates a {@code 0x02 MultiRecip} broadcast envelope.
     */
    public byte[] multiOpen(
            Suite suite,
            Policy policy,
            byte[] recipientSeed,
            int recipientEpoch,
            byte[] expectedSenderVk,
            byte[] envelope,
            byte[] aad) {
        return nativeBindings.multiOpen(suite, policy, recipientSeed, recipientEpoch, expectedSenderVk, envelope, aad);
    }

    /**
     * Opens and authenticates a {@code 0x02 MultiRecip} broadcast envelope using a {@link KemKeypair}
     * (atomically copying the private seed under the keypair lock).
     */
    public byte[] multiOpen(
            Suite suite,
            Policy policy,
            KemKeypair recipient,
            byte[] expectedSenderVk,
            byte[] envelope,
            byte[] aad) {
        Objects.requireNonNull(recipient, "recipient");
        byte[] seedCopy = recipient.copySeedIfOpen();
        try {
            return nativeBindings.multiOpen(
                    suite, policy, seedCopy, recipient.epoch(), expectedSenderVk, envelope, aad);
        } finally {
            Arrays.fill(seedCopy, (byte) 0);
        }
    }

    /**
     * Opens and authenticates a {@code 0x02 MultiRecip} broadcast envelope using a {@link KemKeypair}
     * without specifying an expected sender verifying key.
     */
    public byte[] multiOpen(
            Suite suite,
            Policy policy,
            KemKeypair recipient,
            byte[] envelope,
            byte[] aad) {
        return multiOpen(suite, policy, recipient, null, envelope, aad);
    }

    /**
     * Opens and authenticates a {@code 0x02 MultiRecip} broadcast envelope without specifying an expected sender verifying key.
     */
    public byte[] multiOpen(
            Suite suite,
            Policy policy,
            byte[] recipientSeed,
            int recipientEpoch,
            byte[] envelope,
            byte[] aad) {
        return multiOpen(suite, policy, recipientSeed, recipientEpoch, null, envelope, aad);
    }

    /**
     * Creates a {@code 0x03 Signed} attached ({@code detached == false}) or detached
     * ({@code detached == true}) signed envelope using a {@link SigKeypair} (atomically copying
     * the private seed under the keypair lock).
     */
    public byte[] sign(
            Suite suite,
            Policy policy,
            SigKeypair sender,
            byte[] message,
            byte[] aad,
            boolean detached) {
        Objects.requireNonNull(sender, "sender");
        byte[] seedCopy = sender.copySeedIfOpen();
        try {
            return nativeBindings.sign(suite, policy, seedCopy, sender.epoch(), message, aad, detached);
        } finally {
            Arrays.fill(seedCopy, (byte) 0);
        }
    }

    /**
     * Creates a {@code 0x03 Signed} attached ({@code detached == false}) or detached
     * ({@code detached == true}) signed envelope.
     */
    public byte[] sign(
            Suite suite,
            Policy policy,
            byte[] senderSeed,
            int senderEpoch,
            byte[] message,
            byte[] aad,
            boolean detached) {
        return nativeBindings.sign(suite, policy, senderSeed, senderEpoch, message, aad, detached);
    }

    /**
     * Verifies an attached or detached {@code 0x03 Signed} envelope.
     *
     * @param detachedMessage {@code null} for attached envelopes; non-null byte array (including {@code new byte[0]}) for detached signatures
     * @return the recovered message bytes for attached signatures, or an empty {@code byte[0]} for detached signatures
     */
    public byte[] verify(
            Suite suite,
            Policy policy,
            byte[] senderVk,
            byte[] envelope,
            byte[] detachedMessage,
            byte[] aad) {
        return nativeBindings.verify(suite, policy, senderVk, envelope, detachedMessage, aad);
    }

    /**
     * Verifies an attached {@code 0x03 Signed} envelope and returns the authenticated message bytes.
     */
    public byte[] verify(
            Suite suite,
            Policy policy,
            byte[] senderVk,
            byte[] envelope,
            byte[] aad) {
        return verify(suite, policy, senderVk, envelope, null, aad);
    }

    /**
     * Initializes a stateful {@code 0x04 StreamChunk} sealer handle.
     */
    public StreamSealer createStreamSealer(Suite suite, Policy policy, byte[] recipientEk, byte[] aad) {
        return nativeBindings.createStreamSealer(suite, policy, recipientEk, aad);
    }

    /**
     * Initializes a stateful {@code 0x04 StreamChunk} opener handle using a {@link KemKeypair}
     * (atomically copying the private seed under the keypair lock).
     */
    public StreamOpener createStreamOpener(
            Suite suite,
            Policy policy,
            KemKeypair recipient,
            byte[] aad) {
        Objects.requireNonNull(recipient, "recipient");
        byte[] seedCopy = recipient.copySeedIfOpen();
        try {
            return nativeBindings.createStreamOpener(suite, policy, seedCopy, recipient.epoch(), aad);
        } finally {
            Arrays.fill(seedCopy, (byte) 0);
        }
    }

    /**
     * Initializes a stateful {@code 0x04 StreamChunk} opener handle.
     */
    public StreamOpener createStreamOpener(
            Suite suite,
            Policy policy,
            byte[] recipientSeed,
            int recipientEpoch,
            byte[] aad) {
        return nativeBindings.createStreamOpener(suite, policy, recipientSeed, recipientEpoch, aad);
    }

    /**
     * Parses cleartext {@code CTAI-PQ-ENV v1} header metadata without authenticating payload bytes.
     */
    public HeaderInfo inspectHeader(byte[] envelope) {
        return nativeBindings.inspectHeader(envelope);
    }

    /**
     * Expands a 64-byte KEM private seed once into a reusable, thread-safe {@link ExpandedKemKey}.
     */
    public ExpandedKemKey expandKemKey(Suite suite, byte[] skSeed, int epoch) {
        return nativeBindings.expandKemKey(suite, skSeed, epoch, false);
    }

    /**
     * Expands a {@link KemKeypair} once into a reusable, thread-safe {@link ExpandedKemKey}
     * (atomically copying the private seed under the keypair lock and zeroizing the transient copy).
     */
    public ExpandedKemKey expandKemKey(Suite suite, KemKeypair keypair) {
        Objects.requireNonNull(keypair, "keypair");
        byte[] seedCopy = keypair.copySeedIfOpen();
        try {
            return nativeBindings.expandKemKey(suite, seedCopy, keypair.epoch(), false);
        } finally {
            Arrays.fill(seedCopy, (byte) 0);
        }
    }

    /**
     * Expands a 64-byte KEM private seed into a reusable {@link ExpandedKemKey} with pre-expanded
     * public Matrix A cached in native memory ({@code 3.45 MiB} for FrodoKEM suites where
     * {@link Suite#usesFrodoKem()} is {@code true}).
     */
    public ExpandedKemKey expandKemKeyCachedMatrixA(Suite suite, byte[] skSeed, int epoch) {
        return nativeBindings.expandKemKey(suite, skSeed, epoch, true);
    }

    /**
     * Expands a {@link KemKeypair} into a reusable {@link ExpandedKemKey} with pre-expanded
     * public Matrix A cached in native memory ({@code 3.45 MiB} for FrodoKEM suites where
     * {@link Suite#usesFrodoKem()} is {@code true}).
     */
    public ExpandedKemKey expandKemKeyCachedMatrixA(Suite suite, KemKeypair keypair) {
        Objects.requireNonNull(keypair, "keypair");
        byte[] seedCopy = keypair.copySeedIfOpen();
        try {
            return nativeBindings.expandKemKey(suite, seedCopy, keypair.epoch(), true);
        } finally {
            Arrays.fill(seedCopy, (byte) 0);
        }
    }

    /**
     * Expands a 64-byte signing private seed once into a reusable, thread-safe {@link PreparedSigKey}
     * (precomputing ML-DSA key material and SLH-DSA top-tree caches).
     */
    public PreparedSigKey prepareSigKey(Suite suite, byte[] skSeed, int epoch) {
        return nativeBindings.prepareSigKey(suite, skSeed, epoch);
    }

    /**
     * Expands a {@link SigKeypair} once into a reusable, thread-safe {@link PreparedSigKey}
     * (atomically copying the private seed under the keypair lock and zeroizing the transient copy).
     */
    public PreparedSigKey prepareSigKey(Suite suite, SigKeypair keypair) {
        Objects.requireNonNull(keypair, "keypair");
        byte[] seedCopy = keypair.copySeedIfOpen();
        try {
            return nativeBindings.prepareSigKey(suite, seedCopy, keypair.epoch());
        } finally {
            Arrays.fill(seedCopy, (byte) 0);
        }
    }

    /**
     * Opens and authenticates a {@code 0x01 SingleRecip} envelope using a cached {@link ExpandedKemKey}.
     */
    public byte[] openExpanded(
            ExpandedKemKey recipientKey,
            Policy policy,
            byte[] expectedSenderVk,
            byte[] envelope,
            byte[] aad) {
        return nativeBindings.openExpanded(recipientKey, policy, expectedSenderVk, envelope, aad);
    }

    /**
     * Opens and authenticates a {@code 0x01 SingleRecip} envelope using a cached {@link ExpandedKemKey}
     * without specifying an expected sender verifying key.
     */
    public byte[] openExpanded(
            ExpandedKemKey recipientKey,
            Policy policy,
            byte[] envelope,
            byte[] aad) {
        return openExpanded(recipientKey, policy, null, envelope, aad);
    }

    /**
     * Opens and authenticates a {@code 0x02 MultiRecip} broadcast envelope using a cached {@link ExpandedKemKey}.
     */
    public byte[] multiOpenExpanded(
            ExpandedKemKey recipientKey,
            Policy policy,
            byte[] expectedSenderVk,
            byte[] envelope,
            byte[] aad) {
        return nativeBindings.multiOpenExpanded(recipientKey, policy, expectedSenderVk, envelope, aad);
    }

    /**
     * Opens and authenticates a {@code 0x02 MultiRecip} broadcast envelope using a cached {@link ExpandedKemKey}
     * without specifying an expected sender verifying key.
     */
    public byte[] multiOpenExpanded(
            ExpandedKemKey recipientKey,
            Policy policy,
            byte[] envelope,
            byte[] aad) {
        return multiOpenExpanded(recipientKey, policy, null, envelope, aad);
    }

    /**
     * Initializes a stateful {@code 0x04 StreamChunk} opener backed by a cached {@link ExpandedKemKey}.
     *
     * <p>The native opener retains an internal reference-counted handle, so {@code recipientKey}
     * may safely be closed immediately after this call returns (even before opening chunk 0).
     */
    public StreamOpener streamOpenerNewExpanded(ExpandedKemKey recipientKey, Policy policy, byte[] aad) {
        return nativeBindings.streamOpenerNewExpanded(recipientKey, policy, aad);
    }

    /**
     * Seals a signed ({@code StE}) {@code 0x01 SingleRecip} envelope using a cached {@link PreparedSigKey}.
     */
    public byte[] sealPrepared(
            PreparedSigKey senderKey,
            Policy policy,
            byte[] recipientEk,
            byte[] plaintext,
            byte[] aad) {
        return nativeBindings.sealPrepared(senderKey, policy, recipientEk, plaintext, aad);
    }

    /**
     * Seals a signed ({@code StE}) {@code 0x02 MultiRecip} broadcast envelope using a cached {@link PreparedSigKey}.
     */
    public byte[] multiSealPrepared(
            PreparedSigKey senderKey,
            Policy policy,
            List<byte[]> recipientEks,
            RecipientMode mode,
            byte[] plaintext,
            byte[] aad) {
        return nativeBindings.multiSealPrepared(senderKey, policy, recipientEks, mode, plaintext, aad);
    }

    /**
     * Creates a {@code 0x03 Signed} attached ({@code detached == false}) or detached
     * ({@code detached == true}) signed envelope using a cached {@link PreparedSigKey}.
     */
    public byte[] signPrepared(
            PreparedSigKey senderKey,
            Policy policy,
            byte[] message,
            byte[] aad,
            boolean detached) {
        return nativeBindings.signPrepared(senderKey, policy, message, aad, detached);
    }

    /**
     * Opens up to {@code 65,536} {@code 0x01 SingleRecip} envelopes in a single multi-core FFI
     * crossing using a cached {@link ExpandedKemKey}.
     *
     * <p>Throws {@link CtaiException} on global parameter or key-parsing errors; per-envelope
     * authentication/policy outcomes are returned in each {@link BatchOpenResult}.
     *
     * @param expectedSenderVk optional expected sender verifying key (pass {@code null} when not verifying a sender)
     * @param envelopes        list of {@code 0x01} wire envelopes to open
     * @param aads             optional list of per-envelope AADs (pass {@code null} for empty AAD on all items;
     *                         when non-null, must match {@code envelopes.size()} and elements may be {@code null})
     */
    public List<BatchOpenResult> openBatchExpanded(
            ExpandedKemKey recipientKey,
            Policy policy,
            byte[] expectedSenderVk,
            List<byte[]> envelopes,
            List<byte[]> aads) {
        return nativeBindings.openBatchExpanded(recipientKey, policy, expectedSenderVk, envelopes, aads);
    }

    /**
     * Opens up to {@code 65,536} {@code 0x01 SingleRecip} envelopes using a cached {@link ExpandedKemKey}
     * without specifying an expected sender verifying key.
     */
    public List<BatchOpenResult> openBatchExpanded(
            ExpandedKemKey recipientKey,
            Policy policy,
            List<byte[]> envelopes,
            List<byte[]> aads) {
        return openBatchExpanded(recipientKey, policy, null, envelopes, aads);
    }

    /**
     * Verifies up to {@code 65,536} {@code 0x03 Signed} envelopes in a single multi-core FFI
     * crossing, parsing {@code senderVk} once and returning per-envelope C ABI status codes.
     *
     * <p>Throws {@link CtaiException} on global parameter or verifying-key errors; per-envelope
     * verification outcomes ({@link CtaiException#OK} or negative status codes) are returned in the
     * resulting {@code int[]}.
     *
     * @param detachedMessages optional list of detached messages matching {@code envelopes.size()}
     *                         (pass {@code null} when all envelopes are attached; individual elements
     *                         may be {@code null} for attached items or {@code new byte[0]} for 0-byte detached messages)
     * @param aads             optional list of per-envelope AADs (pass {@code null} for empty AAD on all items)
     */
    public int[] verifyBatch(
            Suite suite,
            Policy policy,
            byte[] senderVk,
            List<byte[]> envelopes,
            List<byte[]> detachedMessages,
            List<byte[]> aads) {
        return nativeBindings.verifyBatch(suite, policy, senderVk, envelopes, detachedMessages, aads);
    }

    /**
     * Verifies up to {@code 65,536} attached {@code 0x03 Signed} envelopes in a single multi-core
     * FFI crossing, returning per-envelope C ABI status codes.
     */
    public int[] verifyBatch(
            Suite suite,
            Policy policy,
            byte[] senderVk,
            List<byte[]> envelopes,
            List<byte[]> aads) {
        return verifyBatch(suite, policy, senderVk, envelopes, null, aads);
    }

    /**
     * Initiates Flight 1 of a 2-flight 1-RTT {@code 0x05 SessionChannel} handshake.
     *
     * <p>Rejects {@code policy.requireSenderSignature() == true} with
     * {@link CtaiException#ERR_POLICY_VIOLATION}. Callers MUST close the returned
     * {@link SessionInitiateResult#pending()} handle regardless of whether
     * {@link SessionPending#finish(byte[])} succeeds or fails.
     *
     * @param suite       cryptographic suite
     * @param policy      minimum security policy enforced on the responder encapsulation key
     * @param responderEk responder canonical wire encapsulation key
     * @param aad         optional handshake associated data (pass {@code null} or empty array for empty AAD)
     * @return Flight 1 pending initiator handle and canonical {@code clientHello} bytes
     */
    public SessionInitiateResult sessionInitiate(
            Suite suite,
            Policy policy,
            byte[] responderEk,
            byte[] aad) {
        return nativeBindings.sessionInitiate(suite, policy, responderEk, aad);
    }

    /**
     * Accepts Flight 1 ({@code clientHello}) of a {@code 0x05 SessionChannel} handshake using a
     * cached {@link ExpandedKemKey} whose suite must match {@code suite}.
     *
     * @param suite       cryptographic suite (must match {@code responderDk.suite()})
     * @param policy      minimum security policy enforced on handshake acceptance
     * @param responderDk responder's cached {@link ExpandedKemKey}
     * @param clientHello canonical {@code 0x05} Flight 1 bytes received from the initiator
     * @param aad         optional handshake associated data matching the initiator's {@code aad}
     * @return active responder {@link SessionChannel} and canonical Flight 2 {@code serverHello} bytes
     */
    public SessionAcceptResult sessionAcceptExpanded(
            Suite suite,
            Policy policy,
            ExpandedKemKey responderDk,
            byte[] clientHello,
            byte[] aad) {
        return nativeBindings.sessionAcceptExpanded(suite, policy, responderDk, clientHello, aad);
    }

    /**
     * Signs {@code 1..=MAX_MERKLE_BATCH_LEAVES} ({@code 65,536}) independent messages (up to
     * {@code MAX_MERKLE_AGGREGATE_BYTES}, 256 MiB summed across leaves) in a single blinded
     * RFC 9162 {@code 0x07 MerkleBatchSigned} batch using a cached {@link PreparedSigKey}.
     *
     * <p>Snapshots {@code messages} atomically via {@code toArray(new byte[0][])} prior to
     * crossing the native boundary so concurrent list mutation cannot cause out-of-bounds reads.
     *
     * @param suite     cryptographic suite (must match {@code signerKey.suite()})
     * @param policy    minimum security policy enforced on the signing key
     * @param signerKey cached {@link PreparedSigKey}
     * @param messages  non-empty list of independent message leaves (individual elements may be empty, not {@code null})
     * @param aad       optional batch associated data (pass {@code null} or empty array for empty AAD)
     * @return signed {@link MerkleBatch} handle from which the header and {@code O(log2 N)} proofs can be extracted
     */
    public MerkleBatch merkleSignBatchPrepared(
            Suite suite,
            Policy policy,
            PreparedSigKey signerKey,
            List<byte[]> messages,
            byte[] aad) {
        return nativeBindings.merkleSignBatchPrepared(suite, policy, signerKey, messages, aad);
    }

    /**
     * Authenticates a {@code 0x07 MerkleBatchSigned} batch header once against {@code senderVk}
     * and {@code policy}, returning an immutable {@link VerifiedMerkleRoot} handle for constant-time
     * {@code O(log2 N)} per-item proof verification.
     *
     * @param suite      cryptographic suite
     * @param policy     minimum security policy enforced on {@code senderVk}
     * @param senderVk   signer canonical wire verifying key
     * @param headerWire canonical {@code 0x07} batch header wire bytes from {@link MerkleBatch#headerWire()}
     * @param aad        optional batch associated data matching the signer's {@code aad}
     * @return authenticated {@link VerifiedMerkleRoot} handle
     */
    public VerifiedMerkleRoot merkleVerifyHeader(
            Suite suite,
            Policy policy,
            byte[] senderVk,
            byte[] headerWire,
            byte[] aad) {
        return nativeBindings.merkleVerifyHeader(suite, policy, senderVk, headerWire, aad);
    }

    /**
     * Validates {@code entries} against {@code schemaKind} / {@code schemaVersion} and encodes a
     * deterministic, order-independent canonical {@code CTAI-CTX-v1} binary TLV associated-data
     * buffer ({@code ctai_context_encode_canonical}).
     *
     * @param schemaKind    {@link #CTX_SCHEMA_CUSTOM}, {@link #CTX_SCHEMA_STANDARD_OBJECT_V1}, or {@link #CTX_SCHEMA_STANDARD_RPC_V1}
     * @param schemaVersion schema version ({@code >= 1} for custom, {@code 1} for standard schemas)
     * @param entries       non-empty map of non-empty UTF-8 keys to non-empty value byte arrays
     * @return canonical {@code CTAI-CTX-v1} binary TLV associated data bytes
     */
    public byte[] encodeCanonicalContext(
            int schemaKind,
            int schemaVersion,
            Map<String, byte[]> entries) {
        return nativeBindings.contextEncodeCanonical(schemaKind, schemaVersion, entries);
    }

    /**
     * Seals a sender-authenticated {@code 0x01 SingleRecip} object bound to a validated canonical
     * {@link ExpectedContext} ({@code CTAI-CTX-v1}) using a cached {@link PreparedSigKey}.
     *
     * <p>Unconditionally enforces sender signing regardless of {@code policy.requireSenderSignature()}.
     */
    public byte[] sealAuthenticatedObjectPrepared(
            Suite suite,
            Policy policy,
            byte[] recipientEk,
            PreparedSigKey senderKey,
            byte[] plaintext,
            ExpectedContext expectedCtx) {
        Objects.requireNonNull(expectedCtx, "expectedCtx");
        byte[] canonicalAad = nativeBindings.contextEncodeCanonical(
                expectedCtx.schemaKind(), expectedCtx.schemaVersion(), expectedCtx.rawEntries());
        return nativeBindings.sealAuthenticatedObjectPrepared(
                suite, policy, recipientEk, senderKey, plaintext, canonicalAad);
    }

    /**
     * Seals a sender-authenticated {@code 0x01 SingleRecip} object bound to pre-encoded canonical
     * {@code CTAI-CTX-v1} AAD bytes using a cached {@link PreparedSigKey}.
     *
     * <p>Non-canonical raw AAD is rejected natively with {@link CtaiException#ERR_MALFORMED_HEADER}.
     */
    public byte[] sealAuthenticatedObjectPrepared(
            Suite suite,
            Policy policy,
            byte[] recipientEk,
            PreparedSigKey senderKey,
            byte[] plaintext,
            byte[] canonicalCtxAad) {
        return nativeBindings.sealAuthenticatedObjectPrepared(
                suite, policy, recipientEk, senderKey, plaintext, canonicalCtxAad);
    }

    /**
     * Opens and authenticates a sender-signed {@code 0x01 SingleRecip} object against a mandatory
     * {@code expectedSenderVk} and validated canonical {@link ExpectedContext} using a cached
     * {@link ExpandedKemKey}.
     *
     * <p>Unconditionally rejects unsigned envelopes with {@link CtaiException#ERR_POLICY_VIOLATION}
     * regardless of {@code policy.requireSenderSignature()}.
     */
    public byte[] openAuthenticatedObjectExpanded(
            Suite suite,
            Policy policy,
            ExpandedKemKey recipientDk,
            byte[] expectedSenderVk,
            byte[] envelope,
            ExpectedContext expectedCtx) {
        Objects.requireNonNull(expectedCtx, "expectedCtx");
        byte[] canonicalAad = nativeBindings.contextEncodeCanonical(
                expectedCtx.schemaKind(), expectedCtx.schemaVersion(), expectedCtx.rawEntries());
        return nativeBindings.openAuthenticatedObjectExpanded(
                suite, policy, recipientDk, expectedSenderVk, envelope, canonicalAad);
    }

    /**
     * Opens and authenticates a sender-signed {@code 0x01 SingleRecip} object against a mandatory
     * {@code expectedSenderVk} and pre-encoded canonical {@code CTAI-CTX-v1} AAD bytes.
     */
    public byte[] openAuthenticatedObjectExpanded(
            Suite suite,
            Policy policy,
            ExpandedKemKey recipientDk,
            byte[] expectedSenderVk,
            byte[] envelope,
            byte[] canonicalCtxAad) {
        return nativeBindings.openAuthenticatedObjectExpanded(
                suite, policy, recipientDk, expectedSenderVk, envelope, canonicalCtxAad);
    }

    /**
     * Opens a sender-signed {@code 0x01 SingleRecip} object using a cached {@link ExpandedKemKey}
     * and returns both verified plaintext and a third-party verifiable {@code CTAI-RCPT-v1}
     * Sign-then-Encrypt non-repudiation receipt.
     */
    public OpenedAuthenticatedObject openAuthenticatedObjectExpandedWithReceipt(
            Suite suite,
            Policy policy,
            ExpandedKemKey recipientDk,
            byte[] expectedSenderVk,
            byte[] envelope,
            ExpectedContext expectedCtx) {
        Objects.requireNonNull(expectedCtx, "expectedCtx");
        byte[] canonicalAad = nativeBindings.contextEncodeCanonical(
                expectedCtx.schemaKind(), expectedCtx.schemaVersion(), expectedCtx.rawEntries());
        return nativeBindings.openAuthenticatedObjectExpandedWithReceipt(
                suite, policy, recipientDk, expectedSenderVk, envelope, canonicalAad);
    }

    /**
     * Opens a sender-signed {@code 0x01 SingleRecip} object using pre-encoded canonical
     * {@code CTAI-CTX-v1} AAD bytes and returns both verified plaintext and its
     * {@code CTAI-RCPT-v1} non-repudiation receipt.
     */
    public OpenedAuthenticatedObject openAuthenticatedObjectExpandedWithReceipt(
            Suite suite,
            Policy policy,
            ExpandedKemKey recipientDk,
            byte[] expectedSenderVk,
            byte[] envelope,
            byte[] canonicalCtxAad) {
        return nativeBindings.openAuthenticatedObjectExpandedWithReceipt(
                suite, policy, recipientDk, expectedSenderVk, envelope, canonicalCtxAad);
    }

    /**
     * Verifies a serialized {@code CTAI-RCPT-v1} Sign-then-Encrypt non-repudiation receipt over
     * {@code (plaintext, expectedCtx)} bound to both the sender's public verifying key and the
     * expected recipient's public encapsulation key (no recipient private key required).
     */
    public void verifySteReceipt(
            Suite suite,
            Policy policy,
            byte[] senderVk,
            byte[] expectedRecipientEk,
            byte[] plaintext,
            ExpectedContext expectedCtx,
            byte[] receipt) {
        Objects.requireNonNull(expectedCtx, "expectedCtx");
        byte[] canonicalAad = nativeBindings.contextEncodeCanonical(
                expectedCtx.schemaKind(), expectedCtx.schemaVersion(), expectedCtx.rawEntries());
        nativeBindings.verifySteReceipt(
                suite, policy, senderVk, expectedRecipientEk, plaintext, canonicalAad, receipt);
    }

    /**
     * Verifies a serialized {@code CTAI-RCPT-v1} Sign-then-Encrypt non-repudiation receipt over
     * {@code (plaintext, canonicalCtxAad)} bound to both the sender's public verifying key and the
     * expected recipient's public encapsulation key (no recipient private key required).
     */
    public void verifySteReceipt(
            Suite suite,
            Policy policy,
            byte[] senderVk,
            byte[] expectedRecipientEk,
            byte[] plaintext,
            byte[] canonicalCtxAad,
            byte[] receipt) {
        nativeBindings.verifySteReceipt(
                suite, policy, senderVk, expectedRecipientEk, plaintext, canonicalCtxAad, receipt);
    }

    /**
     * Initializes an atomic complete-stream {@code 0x04 StreamChunk} opener backed by a cached
     * {@link ExpandedKemKey}, validated canonical {@link ExpectedContext}, and bounded in-memory
     * staging sink.
     *
     * <p>The native opener retains an internal reference-counted handle so {@code recipientDk} may
     * safely be closed before pushing chunk 0.
     *
     * @param maxOutputBytes staging memory cap in bytes ({@code 0} defaults to {@link #DEFAULT_ATOMIC_STREAM_MAX_BYTES})
     */
    public AtomicStreamOpener atomicStreamOpenerNewExpanded(
            Suite suite,
            Policy policy,
            ExpandedKemKey recipientDk,
            ExpectedContext expectedCtx,
            long maxOutputBytes) {
        Objects.requireNonNull(expectedCtx, "expectedCtx");
        byte[] canonicalAad = nativeBindings.contextEncodeCanonical(
                expectedCtx.schemaKind(), expectedCtx.schemaVersion(), expectedCtx.rawEntries());
        return nativeBindings.atomicStreamOpenerNewExpanded(
                suite, policy, recipientDk, canonicalAad, maxOutputBytes);
    }

    /**
     * Initializes an atomic complete-stream {@code 0x04 StreamChunk} opener with the default
     * 64 MiB staging cap ({@code maxOutputBytes = 0}).
     */
    public AtomicStreamOpener atomicStreamOpenerNewExpanded(
            Suite suite,
            Policy policy,
            ExpandedKemKey recipientDk,
            ExpectedContext expectedCtx) {
        return atomicStreamOpenerNewExpanded(suite, policy, recipientDk, expectedCtx, 0L);
    }

    /**
     * Initializes an atomic complete-stream {@code 0x04 StreamChunk} opener using pre-encoded
     * canonical {@code CTAI-CTX-v1} AAD bytes.
     */
    public AtomicStreamOpener atomicStreamOpenerNewExpanded(
            Suite suite,
            Policy policy,
            ExpandedKemKey recipientDk,
            byte[] canonicalCtxAad,
            long maxOutputBytes) {
        return nativeBindings.atomicStreamOpenerNewExpanded(
                suite, policy, recipientDk, canonicalCtxAad, maxOutputBytes);
    }

    /**
     * Initializes an atomic complete-stream {@code 0x04 StreamChunk} opener using pre-encoded
     * canonical {@code CTAI-CTX-v1} AAD bytes and the default 64 MiB staging cap.
     */
    public AtomicStreamOpener atomicStreamOpenerNewExpanded(
            Suite suite,
            Policy policy,
            ExpandedKemKey recipientDk,
            byte[] canonicalCtxAad) {
        return atomicStreamOpenerNewExpanded(suite, policy, recipientDk, canonicalCtxAad, 0L);
    }

    /**
     * Fault-hardened verifier for attached or detached {@code 0x03 Signed} envelopes executing
     * double-checked verification with non-trivial verification tokens against single-skip
     * fault-injection attacks ({@code ctai_verify_fault_hardened}).
     *
     * @param detachedPayload {@code null} for attached envelopes; non-null byte array (including {@code new byte[0]}) for detached signatures
     * @param aad             optional associated data (pass {@code null} or empty array for empty AAD)
     * @return verified message bytes for attached envelopes, or an empty {@code byte[0]} for detached envelopes
     */
    public byte[] verifySignedFaultHardened(
            Suite suite,
            Policy policy,
            byte[] senderVk,
            byte[] envelope,
            byte[] detachedPayload,
            byte[] aad) {
        return nativeBindings.verifyFaultHardened(suite, policy, senderVk, envelope, detachedPayload, aad);
    }

    /**
     * Fault-hardened verifier for an attached {@code 0x03 Signed} envelope returning the verified
     * message bytes.
     */
    public byte[] verifySignedFaultHardened(
            Suite suite,
            Policy policy,
            byte[] senderVk,
            byte[] envelope,
            byte[] aad) {
        return verifySignedFaultHardened(suite, policy, senderVk, envelope, null, aad);
    }

    private static Path extractBundledLibrary() {
        String libName = mapNativeLibraryName();
        String resourcePath = nativeResourcePath(libName);
        try (InputStream in = Ctqc.class.getResourceAsStream("/" + resourcePath)) {
            if (in == null) {
                return null;
            }
            String suffix = librarySuffix(libName);
            Path tempFile = Files.createTempFile("ctai_ffi-", suffix);
            tempFile.toFile().deleteOnExit();
            try {
                Files.copy(in, tempFile, StandardCopyOption.REPLACE_EXISTING);
            } catch (IOException | RuntimeException e) {
                try {
                    Files.deleteIfExists(tempFile);
                } catch (IOException ignored) {
                }
                throw e;
            }
            return tempFile;
        } catch (IOException e) {
            throw new UncheckedIOException(
                    "Failed to extract bundled native library from classpath resource: " + resourcePath, e);
        }
    }

    private static String nativeResourcePath(String libName) {
        return "META-INF/native/" + normalizedOs() + "-" + normalizedArch() + "/" + libName;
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

    private static String librarySuffix(String libName) {
        int dot = libName.lastIndexOf('.');
        return dot >= 0 ? libName.substring(dot) : ".lib";
    }

    private static Path findReleaseLibrary() {
        String libName = mapNativeLibraryName();
        Path fromCwd = searchAncestorsForReleaseLib(Path.of("").toAbsolutePath().normalize(), libName);
        if (fromCwd != null) {
            return fromCwd;
        }
        try {
            CodeSource source = Ctqc.class.getProtectionDomain().getCodeSource();
            if (source != null && source.getLocation() != null) {
                Path codePath = Path.of(source.getLocation().toURI()).toAbsolutePath().normalize();
                return searchAncestorsForReleaseLib(codePath, libName);
            }
        } catch (URISyntaxException | IllegalArgumentException ignored) {
            // Fall through to system lookup
        }
        return null;
    }

    private static Path searchAncestorsForReleaseLib(Path startDir, String libName) {
        Path dir = Files.isDirectory(startDir) ? startDir : startDir.getParent();
        while (dir != null) {
            Path candidate = dir.resolve("target").resolve("release").resolve(libName);
            if (Files.isRegularFile(candidate)) {
                return candidate;
            }
            dir = dir.getParent();
        }
        return null;
    }

    private static String mapNativeLibraryName() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (os.contains("win")) {
            return "ctai_ffi.dll";
        }
        if (os.contains("mac") || os.contains("darwin")) {
            return "libctai_ffi.dylib";
        }
        if (os.contains("linux")) {
            return "libctai_ffi.so";
        }
        return System.mapLibraryName("ctai_ffi");
    }
}
