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
 *     Policy policy = Policy.sovereignMax(1, true);
 *     byte[] env = ctai.seal(Suite.DEFAULT, policy, bob.ek(), alice, plaintext, aad);
 *     byte[] pt = ctai.open(Suite.DEFAULT, policy, bob, alice.vk(), env, aad);
 * }
 * }</pre>
 */
public final class Ctqc {

    /** Fixed private seed length in bytes for both KEM and signature seeds ({@code CTAI_SEED_BYTES}). */
    public static final int SEED_BYTES = 64;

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
