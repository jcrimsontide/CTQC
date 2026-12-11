package ai.crimsontide.ctai;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.lang.ref.Cleaner;
import java.lang.ref.Reference;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.CodeSource;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.StampedLock;

/**
 * Zero-dependency Java 17 / Java 21 LTS JNI bridge to {@code ctai-ffi} via the thin C99 wrapper
 * {@code bindings/java/jni/ctai_jni.c}.
 *
 * <p>On Java 22–25+ JVMs, prefer the primary Panama Foreign Function &amp; Memory
 * ({@code java.lang.foreign}) SDK ({@code Ctqc}), which requires no JNI C compilation. On Java 17
 * and Java 21 LTS services, this bridge provides a maintained, zero-cryptography-duplication native
 * interface covering {@code ctqc.prod.v1} key generation, canonical {@code CTAI-CTX-v1} context
 * encoding, authenticated objects, Malone-Lee {@code StE} non-repudiation receipts, atomic
 * complete-stream decryption, and fault-hardened signature verification.
 *
 * <p><strong>Native library discovery order ({@link #load()}):</strong>
 * <ol>
 *   <li>JVM system property {@code -Dctai.jni.lib=/path/to/libctai_jni.*}</li>
 *   <li>Environment variable {@code CTAI_JNI_LIB=/path/to/libctai_jni.*}</li>
 *   <li>Bundled classpath JAR resource {@code META-INF/native/<os>-<arch>/<libname>}</li>
 *   <li>Repository build directories ({@code target/java-jni/}, {@code target/release/})</li>
 *   <li>System library path via {@link System#loadLibrary(String) System.loadLibrary("ctai_jni")}</li>
 * </ol>
 */
public final class CtqcJniBridge {

    /** Fixed private seed length in bytes ({@code CTAI_SEED_BYTES}). */
    public static final int SEED_BYTES = 64;

    /** Default staging cap for {@link AtomicStreamOpenerHandle} ({@code 64 MiB}). */
    public static final long DEFAULT_ATOMIC_STREAM_MAX_BYTES = 64L * 1024L * 1024L;

    /** {@code 0x0101}: Non-lattice PQ hedge ({@code CTAI_SUITE_SOVEREIGN_MAX_HQC}). */
    public static final int SUITE_SOVEREIGN_MAX_HQC = 0x0101;
    /** {@code 0x0102}: Interim default sovereign suite ({@code CTAI_SUITE_SOVEREIGN_MAX_FRODO}). */
    public static final int SUITE_SOVEREIGN_MAX_FRODO = 0x0102;
    /** {@code 0x0103}: Balanced non-MRAE suite ({@code CTAI_SUITE_SOVEREIGN_BALANCED}). */
    public static final int SUITE_SOVEREIGN_BALANCED = 0x0103;
    /** {@code 0x0112}: Turbo MRAE suite ({@code CTAI_SUITE_SOVEREIGN_TURBO_MRAE}). */
    public static final int SUITE_SOVEREIGN_TURBO_MRAE = 0x0112;
    /** {@code 0x0113}: Software Turbo MRAE suite ({@code CTAI_SUITE_SOVEREIGN_TURBO_SW_MRAE}). */
    public static final int SUITE_SOVEREIGN_TURBO_SW_MRAE = 0x0113;
    /** {@code 0x0114}: HFT AEGIS-256 stream suite ({@code CTAI_SUITE_SOVEREIGN_STREAM_AEGIS}). */
    public static final int SUITE_SOVEREIGN_STREAM_AEGIS = 0x0114;
    /** {@code 0x0201}: IETF X-Wing + RFC 10073 compact suite ({@code CTAI_SUITE_INTEROP_XWING}). */
    public static final int SUITE_INTEROP_XWING = 0x0201;
    /** {@code 0x0301}: NSA CNSA 2.0 opt-in suite ({@code CTAI_SUITE_CNSA2_STRICT}). */
    public static final int SUITE_CNSA2_STRICT = 0x0301;
    /** Default sovereign suite ({@code 0x0102}). */
    public static final int SUITE_DEFAULT = SUITE_SOVEREIGN_MAX_FRODO;

    /** Policy preset {@code 0}: {@code CTAI_POLICY_SOVEREIGN_MAX}. */
    public static final int POLICY_SOVEREIGN_MAX = 0;
    /** Policy preset {@code 1}: {@code CTAI_POLICY_SOVEREIGN_MAX_NON_LATTICE}. */
    public static final int POLICY_SOVEREIGN_MAX_NON_LATTICE = 1;
    /** Policy preset {@code 2}: {@code CTAI_POLICY_INTEROP_XWING}. */
    public static final int POLICY_INTEROP_XWING = 2;
    /** Policy preset {@code 3}: {@code CTAI_POLICY_CNSA2_STRICT_OPT_IN}. */
    public static final int POLICY_CNSA2_STRICT_OPT_IN = 3;
    /** Policy preset {@code 4}: {@code CTAI_POLICY_SOVEREIGN_BALANCED_NON_MRAE}. */
    public static final int POLICY_SOVEREIGN_BALANCED_NON_MRAE = 4;
    /** Policy preset {@code 5}: {@code CTAI_POLICY_SOVEREIGN_STREAM_HFT}. */
    public static final int POLICY_SOVEREIGN_STREAM_HFT = 5;
    /** Policy preset {@code 6}: {@code CTAI_POLICY_PRODUCTION_V1_SOVEREIGN} ({@code 0x0102} only). */
    public static final int POLICY_PRODUCTION_V1_SOVEREIGN = 6;
    /** Policy preset {@code 7}: {@code CTAI_POLICY_PRODUCTION_V1_COMPACT} ({@code 0x0201} only). */
    public static final int POLICY_PRODUCTION_V1_COMPACT = 7;
    /** Policy preset {@code 8}: {@code CTAI_POLICY_PRODUCTION_V1_ANY} ({@code 0x0102}/{@code 0x0201}). */
    public static final int POLICY_PRODUCTION_V1_ANY = 8;

    /** Custom {@code CTAI-CTX-v1} schema kind ({@code CTAI_CTX_SCHEMA_CUSTOM}). */
    public static final int CTX_SCHEMA_CUSTOM = 0;
    /** Standard enterprise object-storage schema ({@code CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1}). */
    public static final int CTX_SCHEMA_STANDARD_OBJECT_V1 = 1;
    /** Standard enterprise RPC schema ({@code CTAI_CTX_SCHEMA_STANDARD_RPC_V1}). */
    public static final int CTX_SCHEMA_STANDARD_RPC_V1 = 2;

    /** System property override for the explicit native {@code ctai_jni} shared library path. */
    public static final String LIBRARY_PATH_PROPERTY = "ctai.jni.lib";
    /** Environment variable override for the explicit native {@code ctai_jni} shared library path. */
    public static final String LIBRARY_PATH_ENV = "CTAI_JNI_LIB";
    /** Optional system property override for preloading the underlying {@code ctai_ffi} library. */
    public static final String FFI_LIBRARY_PATH_PROPERTY = "ctai.ffi.lib";
    /** Optional environment variable override for preloading the underlying {@code ctai_ffi} library. */
    public static final String FFI_LIBRARY_PATH_ENV = "CTAI_FFI_LIB";

    private static final Cleaner CLEANER = Cleaner.create();
    private static final Object LOAD_LOCK = new Object();
    private static volatile CtqcJniBridge instance;

    private CtqcJniBridge() {
    }

    /**
     * Loads the native {@code ctai_jni} bridge library using the standard discovery order and
     * returns the singleton {@link CtqcJniBridge} instance.
     */
    public static CtqcJniBridge load() {
        CtqcJniBridge cached = instance;
        if (cached != null) {
            return cached;
        }
        synchronized (LOAD_LOCK) {
            cached = instance;
            if (cached != null) {
                return cached;
            }
            preloadUnderlyingFfiIfAvailable(null);

            String prop = System.getProperty(LIBRARY_PATH_PROPERTY);
            if (prop != null && !prop.isBlank()) {
                return loadLocked(Path.of(prop.trim()));
            }

            String env = System.getenv(LIBRARY_PATH_ENV);
            if (env != null && !env.isBlank()) {
                return loadLocked(Path.of(env.trim()));
            }

            Path extracted = extractBundledLibrary(mapLibraryFilename("ctai_jni"), "ctai_jni-");
            if (extracted != null) {
                return loadLocked(extracted);
            }

            Path repoCandidate = findRepositoryLibrary(mapLibraryFilename("ctai_jni"));
            if (repoCandidate != null) {
                return loadLocked(repoCandidate);
            }

            System.loadLibrary("ctai_jni");
            CtqcJniBridge created = new CtqcJniBridge();
            instance = created;
            return created;
        }
    }

    /**
     * Loads the native {@code ctai_jni} bridge library from an explicit filesystem path.
     *
     * @param libraryPath absolute or relative path to {@code ctai_jni.dll}, {@code libctai_jni.so},
     *                    or {@code libctai_jni.dylib}
     */
    public static CtqcJniBridge load(Path libraryPath) {
        Objects.requireNonNull(libraryPath, "libraryPath");
        synchronized (LOAD_LOCK) {
            CtqcJniBridge cached = instance;
            if (cached != null) {
                return cached;
            }
            Path normalized = libraryPath.toAbsolutePath().normalize();
            preloadUnderlyingFfiIfAvailable(normalized.getParent());
            return loadLocked(normalized);
        }
    }

    private static CtqcJniBridge loadLocked(Path libraryPath) {
        Path normalized = libraryPath.toAbsolutePath().normalize();
        System.load(normalized.toString());
        CtqcJniBridge created = new CtqcJniBridge();
        instance = created;
        return created;
    }

    /** Returns the native {@code ctai-ffi} version string ({@code ctai_version}). */
    public String version() {
        return nativeVersion();
    }

    /** Returns the human-readable C ABI status description ({@code ctai_status_message}). */
    public String statusMessage(int statusCode) {
        return nativeStatusMessage(statusCode);
    }

    /** Generates a 64-byte KEM private seed and canonical encapsulation key ({@code ctai_kem_keygen}). */
    public Keypair kemKeygen(int suiteId, int keyEpoch) {
        requireNonNegative(keyEpoch, "keyEpoch");
        byte[][] pair = nativeKemKeygen(suiteId, keyEpoch);
        return new Keypair(suiteId, keyEpoch, pair[0], pair[1]);
    }

    /** Generates a 64-byte signing private seed and canonical verifying key ({@code ctai_sig_keygen}). */
    public Keypair sigKeygen(int suiteId, int keyEpoch) {
        requireNonNegative(keyEpoch, "keyEpoch");
        byte[][] pair = nativeSigKeygen(suiteId, keyEpoch);
        return new Keypair(suiteId, keyEpoch, pair[0], pair[1]);
    }

    /** Expands a 64-byte KEM private seed into a reusable thread-safe native handle ({@code ctai_kem_key_expand}). */
    public ExpandedKemKeyHandle expandKemKey(int suiteId, byte[] skSeed, int keyEpoch) {
        Objects.requireNonNull(skSeed, "skSeed");
        requireNonNegative(keyEpoch, "keyEpoch");
        long ptr = nativeKemKeyExpand(suiteId, skSeed, keyEpoch);
        try {
            return new ExpandedKemKeyHandle(suiteId, keyEpoch, ptr);
        } catch (Throwable t) {
            if (ptr != 0L) {
                try {
                    nativeKemKeyFree(ptr);
                } catch (Throwable freeErr) {
                    t.addSuppressed(freeErr);
                }
            }
            throw t;
        }
    }

    /** Expands a {@link Keypair} into a reusable native handle, atomically copying and wiping its seed. */
    public ExpandedKemKeyHandle expandKemKey(Keypair keypair) {
        Objects.requireNonNull(keypair, "keypair");
        byte[] seedCopy = keypair.copySeedIfOpen();
        try {
            return expandKemKey(keypair.suiteId(), seedCopy, keypair.epoch());
        } finally {
            Arrays.fill(seedCopy, (byte) 0);
        }
    }

    /** Prepares a 64-byte signing seed into a reusable thread-safe native handle ({@code ctai_sig_key_prepare}). */
    public PreparedSigKeyHandle prepareSigKey(int suiteId, byte[] skSeed, int keyEpoch) {
        Objects.requireNonNull(skSeed, "skSeed");
        requireNonNegative(keyEpoch, "keyEpoch");
        long ptr = nativeSigKeyPrepare(suiteId, skSeed, keyEpoch);
        try {
            return new PreparedSigKeyHandle(suiteId, keyEpoch, ptr);
        } catch (Throwable t) {
            if (ptr != 0L) {
                try {
                    nativeSigKeyFree(ptr);
                } catch (Throwable freeErr) {
                    t.addSuppressed(freeErr);
                }
            }
            throw t;
        }
    }

    /** Prepares a {@link Keypair} into a reusable native handle, atomically copying and wiping its seed. */
    public PreparedSigKeyHandle prepareSigKey(Keypair keypair) {
        Objects.requireNonNull(keypair, "keypair");
        byte[] seedCopy = keypair.copySeedIfOpen();
        try {
            return prepareSigKey(keypair.suiteId(), seedCopy, keypair.epoch());
        } finally {
            Arrays.fill(seedCopy, (byte) 0);
        }
    }

    /**
     * Validates and encodes deterministic, order-independent canonical {@code CTAI-CTX-v1} binary
     * TLV associated data ({@code ctai_context_encode_canonical}).
     */
    public byte[] encodeCanonicalContext(int schemaKind, int schemaVersion, Map<String, byte[]> entries) {
        Objects.requireNonNull(entries, "entries");
        List<byte[]> keys = new ArrayList<>(entries.size());
        List<byte[]> vals = new ArrayList<>(entries.size());
        for (Map.Entry<String, byte[]> entry : entries.entrySet()) {
            Objects.requireNonNull(entry, "entries element");
            String k = Objects.requireNonNull(entry.getKey(), "entries key");
            byte[] v = Objects.requireNonNull(entry.getValue(), "entries[" + k + "]");
            keys.add(k.getBytes(StandardCharsets.UTF_8));
            vals.add(v);
        }
        return nativeEncodeCanonicalContext(
                schemaKind,
                schemaVersion,
                keys.toArray(new byte[0][]),
                vals.toArray(new byte[0][]));
    }

    /**
     * Seals a sender-authenticated {@code 0x01 SingleRecip} object bound to canonical
     * {@code CTAI-CTX-v1} AAD using a cached {@link PreparedSigKeyHandle}
     * ({@code ctai_seal_authenticated_object_prepared}).
     */
    public byte[] sealAuthenticatedObjectPrepared(
            int suiteId,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            byte[] recipientEk,
            PreparedSigKeyHandle senderKey,
            byte[] plaintext,
            byte[] canonicalCtxAad) {
        requireNonNegative(minKeyEpoch, "minKeyEpoch");
        Objects.requireNonNull(recipientEk, "recipientEk");
        Objects.requireNonNull(senderKey, "senderKey");
        Objects.requireNonNull(plaintext, "plaintext");
        Objects.requireNonNull(canonicalCtxAad, "canonicalCtxAad");
        return senderKey.withHandle(handle -> nativeSealAuthenticatedObjectPrepared(
                suiteId,
                policyPreset,
                minKeyEpoch,
                requireSenderSignature,
                recipientEk,
                handle,
                plaintext,
                canonicalCtxAad));
    }

    /**
     * Opens a sender-authenticated {@code 0x01 SingleRecip} object against a mandatory
     * {@code expectedSenderVk} and canonical {@code CTAI-CTX-v1} AAD
     * ({@code ctai_open_authenticated_object_expanded}).
     */
    public byte[] openAuthenticatedObjectExpanded(
            int suiteId,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            ExpandedKemKeyHandle recipientDk,
            byte[] expectedSenderVk,
            byte[] envelope,
            byte[] canonicalCtxAad) {
        requireNonNegative(minKeyEpoch, "minKeyEpoch");
        Objects.requireNonNull(recipientDk, "recipientDk");
        Objects.requireNonNull(expectedSenderVk, "expectedSenderVk");
        Objects.requireNonNull(envelope, "envelope");
        Objects.requireNonNull(canonicalCtxAad, "canonicalCtxAad");
        return recipientDk.withHandle(handle -> nativeOpenAuthenticatedObjectExpanded(
                suiteId,
                policyPreset,
                minKeyEpoch,
                requireSenderSignature,
                handle,
                expectedSenderVk,
                envelope,
                canonicalCtxAad));
    }

    /**
     * Opens a sender-authenticated {@code 0x01 SingleRecip} object and returns both verified
     * plaintext and a third-party verifiable {@code CTAI-RCPT-v1} non-repudiation receipt
     * ({@code ctai_open_authenticated_object_expanded_with_receipt}).
     */
    public OpenedObject openAuthenticatedObjectExpandedWithReceipt(
            int suiteId,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            ExpandedKemKeyHandle recipientDk,
            byte[] expectedSenderVk,
            byte[] envelope,
            byte[] canonicalCtxAad) {
        requireNonNegative(minKeyEpoch, "minKeyEpoch");
        Objects.requireNonNull(recipientDk, "recipientDk");
        Objects.requireNonNull(expectedSenderVk, "expectedSenderVk");
        Objects.requireNonNull(envelope, "envelope");
        Objects.requireNonNull(canonicalCtxAad, "canonicalCtxAad");
        byte[][] pair = recipientDk.withHandle(handle -> nativeOpenAuthenticatedObjectExpandedWithReceipt(
                suiteId,
                policyPreset,
                minKeyEpoch,
                requireSenderSignature,
                handle,
                expectedSenderVk,
                envelope,
                canonicalCtxAad));
        return new OpenedObject(pair[0], pair[1]);
    }

    /**
     * Verifies a serialized {@code CTAI-RCPT-v1} Sign-then-Encrypt non-repudiation receipt bound to
     * both the sender's public verifying key and the expected recipient's public encapsulation key
     * ({@code ctai_verify_ste_receipt}).
     */
    public void verifySteReceipt(
            int suiteId,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            byte[] senderVk,
            byte[] expectedRecipientEk,
            byte[] plaintext,
            byte[] canonicalCtxAad,
            byte[] receiptWire) {
        requireNonNegative(minKeyEpoch, "minKeyEpoch");
        Objects.requireNonNull(senderVk, "senderVk");
        Objects.requireNonNull(expectedRecipientEk, "expectedRecipientEk");
        Objects.requireNonNull(plaintext, "plaintext");
        Objects.requireNonNull(canonicalCtxAad, "canonicalCtxAad");
        Objects.requireNonNull(receiptWire, "receiptWire");
        nativeVerifySteReceipt(
                suiteId,
                policyPreset,
                minKeyEpoch,
                requireSenderSignature,
                senderVk,
                expectedRecipientEk,
                plaintext,
                canonicalCtxAad,
                receiptWire);
    }

    /** Initializes a stateful {@code 0x04 StreamChunk} sealer handle ({@code ctai_stream_sealer_new}). */
    public StreamSealerHandle streamSealerNew(
            int suiteId,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            byte[] recipientEk,
            byte[] aad) {
        requireNonNegative(minKeyEpoch, "minKeyEpoch");
        Objects.requireNonNull(recipientEk, "recipientEk");
        long ptr = nativeStreamSealerNew(
                suiteId, policyPreset, minKeyEpoch, requireSenderSignature, recipientEk, aad);
        try {
            return new StreamSealerHandle(ptr);
        } catch (Throwable t) {
            if (ptr != 0L) {
                try {
                    nativeStreamSealerFree(ptr);
                } catch (Throwable freeErr) {
                    t.addSuppressed(freeErr);
                }
            }
            throw t;
        }
    }

    /**
     * Initializes an atomic complete-stream {@code 0x04 StreamChunk} opener backed by a cached
     * {@link ExpandedKemKeyHandle} and canonical {@code CTAI-CTX-v1} AAD
     * ({@code ctai_atomic_stream_opener_new_expanded}).
     */
    public AtomicStreamOpenerHandle atomicStreamOpenerNewExpanded(
            int suiteId,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            ExpandedKemKeyHandle recipientDk,
            byte[] canonicalCtxAad,
            long maxOutputBytes) {
        requireNonNegative(minKeyEpoch, "minKeyEpoch");
        Objects.requireNonNull(recipientDk, "recipientDk");
        Objects.requireNonNull(canonicalCtxAad, "canonicalCtxAad");
        if (maxOutputBytes < 0L) {
            throw new IllegalArgumentException("maxOutputBytes must be non-negative: " + maxOutputBytes);
        }
        long ptr = recipientDk.withHandle(handle -> nativeAtomicStreamOpenerNewExpanded(
                suiteId,
                policyPreset,
                minKeyEpoch,
                requireSenderSignature,
                handle,
                canonicalCtxAad,
                maxOutputBytes));
        try {
            return new AtomicStreamOpenerHandle(ptr);
        } catch (Throwable t) {
            if (ptr != 0L) {
                try {
                    nativeAtomicStreamOpenerFree(ptr);
                } catch (Throwable freeErr) {
                    t.addSuppressed(freeErr);
                }
            }
            throw t;
        }
    }

    /** Creates an attached or detached {@code 0x03 Signed} envelope ({@code ctai_sign}). */
    public byte[] sign(
            int suiteId,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            byte[] senderSeed,
            int senderEpoch,
            byte[] message,
            byte[] aad,
            boolean detached) {
        requireNonNegative(minKeyEpoch, "minKeyEpoch");
        requireNonNegative(senderEpoch, "senderEpoch");
        Objects.requireNonNull(senderSeed, "senderSeed");
        Objects.requireNonNull(message, "message");
        return nativeSign(
                suiteId,
                policyPreset,
                minKeyEpoch,
                requireSenderSignature,
                senderSeed,
                senderEpoch,
                message,
                aad,
                detached);
    }

    /**
     * Fault-hardened verifier for attached or detached {@code 0x03 Signed} envelopes
     * ({@code ctai_verify_fault_hardened}).
     */
    public byte[] verifyFaultHardened(
            int suiteId,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            byte[] senderVk,
            byte[] envelope,
            byte[] detachedPayload,
            byte[] aad) {
        requireNonNegative(minKeyEpoch, "minKeyEpoch");
        Objects.requireNonNull(senderVk, "senderVk");
        Objects.requireNonNull(envelope, "envelope");
        return nativeVerifyFaultHardened(
                suiteId,
                policyPreset,
                minKeyEpoch,
                requireSenderSignature,
                senderVk,
                envelope,
                detachedPayload,
                aad);
    }

    /** Parses cleartext {@code CTAI-PQ-ENV v1} header metadata ({@code ctai_inspect_header}). */
    public HeaderFields inspectHeader(byte[] envelope) {
        Objects.requireNonNull(envelope, "envelope");
        int[] fields = nativeInspectHeader(envelope);
        return new HeaderFields(fields[0], fields[1], fields[2], fields[3]);
    }

    /** Seals a {@code 0x01 SingleRecip} envelope with optional inner {@code StE} signature ({@code ctai_seal}). */
    public byte[] seal(
            int suiteId,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            byte[] recipientEk,
            byte[] senderSeed,
            int senderEpoch,
            byte[] plaintext,
            byte[] aad) {
        requireNonNegative(minKeyEpoch, "minKeyEpoch");
        requireNonNegative(senderEpoch, "senderEpoch");
        Objects.requireNonNull(recipientEk, "recipientEk");
        Objects.requireNonNull(plaintext, "plaintext");
        return nativeSeal(
                suiteId,
                policyPreset,
                minKeyEpoch,
                requireSenderSignature,
                recipientEk,
                senderSeed,
                senderEpoch,
                plaintext,
                aad);
    }

    /** Opens and authenticates a {@code 0x01 SingleRecip} envelope ({@code ctai_open}). */
    public byte[] open(
            int suiteId,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            byte[] recipientSeed,
            int recipientEpoch,
            byte[] expectedSenderVk,
            byte[] envelope,
            byte[] aad) {
        requireNonNegative(minKeyEpoch, "minKeyEpoch");
        requireNonNegative(recipientEpoch, "recipientEpoch");
        Objects.requireNonNull(recipientSeed, "recipientSeed");
        Objects.requireNonNull(envelope, "envelope");
        return nativeOpen(
                suiteId,
                policyPreset,
                minKeyEpoch,
                requireSenderSignature,
                recipientSeed,
                recipientEpoch,
                expectedSenderVk,
                envelope,
                aad);
    }

    /** Opens a {@code 0x01 SingleRecip} envelope using a cached {@link ExpandedKemKeyHandle} ({@code ctai_open_expanded}). */
    public byte[] openExpanded(
            ExpandedKemKeyHandle recipientDk,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            byte[] expectedSenderVk,
            byte[] envelope,
            byte[] aad) {
        requireNonNegative(minKeyEpoch, "minKeyEpoch");
        Objects.requireNonNull(recipientDk, "recipientDk");
        Objects.requireNonNull(envelope, "envelope");
        return recipientDk.withHandle(handle -> nativeOpenExpanded(
                handle,
                policyPreset,
                minKeyEpoch,
                requireSenderSignature,
                expectedSenderVk,
                envelope,
                aad));
    }

    /** Seals a {@code 0x02 MultiRecip} broadcast envelope ({@code ctai_multi_seal}). */
    public byte[] multiSeal(
            int suiteId,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            List<byte[]> recipientEks,
            int recipientMode,
            byte[] senderSeed,
            int senderEpoch,
            byte[] plaintext,
            byte[] aad) {
        requireNonNegative(minKeyEpoch, "minKeyEpoch");
        requireNonNegative(recipientMode, "recipientMode");
        requireNonNegative(senderEpoch, "senderEpoch");
        Objects.requireNonNull(recipientEks, "recipientEks");
        Objects.requireNonNull(plaintext, "plaintext");
        byte[][] ekSnapshot = snapshotRecipientEks(recipientEks);
        return nativeMultiSeal(
                suiteId,
                policyPreset,
                minKeyEpoch,
                requireSenderSignature,
                ekSnapshot,
                recipientMode,
                senderSeed,
                senderEpoch,
                plaintext,
                aad);
    }

    /** Opens and authenticates a {@code 0x02 MultiRecip} broadcast envelope ({@code ctai_multi_open}). */
    public byte[] multiOpen(
            int suiteId,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            byte[] recipientSeed,
            int recipientEpoch,
            byte[] expectedSenderVk,
            byte[] envelope,
            byte[] aad) {
        requireNonNegative(minKeyEpoch, "minKeyEpoch");
        requireNonNegative(recipientEpoch, "recipientEpoch");
        Objects.requireNonNull(recipientSeed, "recipientSeed");
        Objects.requireNonNull(envelope, "envelope");
        return nativeMultiOpen(
                suiteId,
                policyPreset,
                minKeyEpoch,
                requireSenderSignature,
                recipientSeed,
                recipientEpoch,
                expectedSenderVk,
                envelope,
                aad);
    }

    /** Opens a {@code 0x02 MultiRecip} envelope using a cached {@link ExpandedKemKeyHandle} ({@code ctai_multi_open_expanded}). */
    public byte[] multiOpenExpanded(
            ExpandedKemKeyHandle recipientDk,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            byte[] expectedSenderVk,
            byte[] envelope,
            byte[] aad) {
        requireNonNegative(minKeyEpoch, "minKeyEpoch");
        Objects.requireNonNull(recipientDk, "recipientDk");
        Objects.requireNonNull(envelope, "envelope");
        return recipientDk.withHandle(handle -> nativeMultiOpenExpanded(
                handle,
                policyPreset,
                minKeyEpoch,
                requireSenderSignature,
                expectedSenderVk,
                envelope,
                aad));
    }

    /** Seals a signed ({@code StE}) {@code 0x01 SingleRecip} envelope using a cached {@link PreparedSigKeyHandle} ({@code ctai_seal_prepared}). */
    public byte[] sealPrepared(
            PreparedSigKeyHandle senderKey,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            byte[] recipientEk,
            byte[] plaintext,
            byte[] aad) {
        requireNonNegative(minKeyEpoch, "minKeyEpoch");
        Objects.requireNonNull(senderKey, "senderKey");
        Objects.requireNonNull(recipientEk, "recipientEk");
        Objects.requireNonNull(plaintext, "plaintext");
        return senderKey.withHandle(handle -> nativeSealPrepared(
                handle,
                policyPreset,
                minKeyEpoch,
                requireSenderSignature,
                recipientEk,
                plaintext,
                aad));
    }

    /** Seals a signed ({@code StE}) {@code 0x02 MultiRecip} envelope using a cached {@link PreparedSigKeyHandle} ({@code ctai_multi_seal_prepared}). */
    public byte[] multiSealPrepared(
            PreparedSigKeyHandle senderKey,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            List<byte[]> recipientEks,
            int recipientMode,
            byte[] plaintext,
            byte[] aad) {
        requireNonNegative(minKeyEpoch, "minKeyEpoch");
        requireNonNegative(recipientMode, "recipientMode");
        Objects.requireNonNull(senderKey, "senderKey");
        Objects.requireNonNull(recipientEks, "recipientEks");
        Objects.requireNonNull(plaintext, "plaintext");
        byte[][] ekSnapshot = snapshotRecipientEks(recipientEks);
        return senderKey.withHandle(handle -> nativeMultiSealPrepared(
                handle,
                policyPreset,
                minKeyEpoch,
                requireSenderSignature,
                ekSnapshot,
                recipientMode,
                plaintext,
                aad));
    }

    /** Creates a {@code 0x03 Signed} envelope using a cached {@link PreparedSigKeyHandle} ({@code ctai_sign_prepared}). */
    public byte[] signPrepared(
            PreparedSigKeyHandle senderKey,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            byte[] message,
            byte[] aad,
            boolean detached) {
        requireNonNegative(minKeyEpoch, "minKeyEpoch");
        Objects.requireNonNull(senderKey, "senderKey");
        Objects.requireNonNull(message, "message");
        return senderKey.withHandle(handle -> nativeSignPrepared(
                handle,
                policyPreset,
                minKeyEpoch,
                requireSenderSignature,
                message,
                aad,
                detached));
    }

    /** Verifies an attached or detached {@code 0x03 Signed} envelope ({@code ctai_verify}). */
    public byte[] verify(
            int suiteId,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            byte[] senderVk,
            byte[] envelope,
            byte[] detachedMessage,
            byte[] aad) {
        requireNonNegative(minKeyEpoch, "minKeyEpoch");
        Objects.requireNonNull(senderVk, "senderVk");
        Objects.requireNonNull(envelope, "envelope");
        return nativeVerify(
                suiteId,
                policyPreset,
                minKeyEpoch,
                requireSenderSignature,
                senderVk,
                envelope,
                detachedMessage,
                aad);
    }

    /** Initializes a stateful {@code 0x04 StreamChunk} opener handle ({@code ctai_stream_opener_new}). */
    public StreamOpenerHandle streamOpenerNew(
            int suiteId,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            byte[] recipientSeed,
            int recipientEpoch,
            byte[] aad) {
        requireNonNegative(minKeyEpoch, "minKeyEpoch");
        requireNonNegative(recipientEpoch, "recipientEpoch");
        Objects.requireNonNull(recipientSeed, "recipientSeed");
        long ptr = nativeStreamOpenerNew(
                suiteId,
                policyPreset,
                minKeyEpoch,
                requireSenderSignature,
                recipientSeed,
                recipientEpoch,
                aad);
        try {
            return new StreamOpenerHandle(ptr);
        } catch (Throwable t) {
            if (ptr != 0L) {
                try {
                    nativeStreamOpenerFree(ptr);
                } catch (Throwable freeErr) {
                    t.addSuppressed(freeErr);
                }
            }
            throw t;
        }
    }

    /** Initializes a stateful {@code 0x04 StreamChunk} opener backed by a cached {@link ExpandedKemKeyHandle} ({@code ctai_stream_opener_new_expanded}). */
    public StreamOpenerHandle streamOpenerNewExpanded(
            ExpandedKemKeyHandle recipientDk,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            byte[] aad) {
        requireNonNegative(minKeyEpoch, "minKeyEpoch");
        Objects.requireNonNull(recipientDk, "recipientDk");
        long ptr = recipientDk.withHandle(handle -> nativeStreamOpenerNewExpanded(
                handle,
                policyPreset,
                minKeyEpoch,
                requireSenderSignature,
                aad));
        try {
            return new StreamOpenerHandle(ptr);
        } catch (Throwable t) {
            if (ptr != 0L) {
                try {
                    nativeStreamOpenerFree(ptr);
                } catch (Throwable freeErr) {
                    t.addSuppressed(freeErr);
                }
            }
            throw t;
        }
    }

    private static byte[][] snapshotRecipientEks(List<byte[]> recipientEks) {
        byte[][] snapshot = recipientEks.toArray(new byte[0][]);
        for (int i = 0; i < snapshot.length; i++) {
            Objects.requireNonNull(snapshot[i], "recipientEks[" + i + "]");
        }
        return snapshot;
    }

    private static void requireNonNegative(int value, String name) {
        if (value < 0) {
            throw new IllegalArgumentException(name + " must be non-negative: " + value);
        }
    }

    private static void preloadUnderlyingFfiIfAvailable(Path siblingDir) {
        try {
            String prop = System.getProperty(FFI_LIBRARY_PATH_PROPERTY);
            if (prop != null && !prop.isBlank()) {
                Path p = Path.of(prop.trim()).toAbsolutePath().normalize();
                if (Files.isRegularFile(p)) {
                    System.load(p.toString());
                    return;
                }
            }
            String env = System.getenv(FFI_LIBRARY_PATH_ENV);
            if (env != null && !env.isBlank()) {
                Path p = Path.of(env.trim()).toAbsolutePath().normalize();
                if (Files.isRegularFile(p)) {
                    System.load(p.toString());
                    return;
                }
            }
            String ffiName = mapLibraryFilename("ctai_ffi");
            if (siblingDir != null) {
                Path sibling = siblingDir.resolve(ffiName);
                if (Files.isRegularFile(sibling)) {
                    System.load(sibling.toAbsolutePath().normalize().toString());
                    return;
                }
            }
            Path extractedFfi = extractBundledLibrary(ffiName, "ctai_ffi-");
            if (extractedFfi != null) {
                System.load(extractedFfi.toAbsolutePath().normalize().toString());
                return;
            }
            Path repoFfi = findRepositoryLibrary(ffiName);
            if (repoFfi != null) {
                System.load(repoFfi.toAbsolutePath().normalize().toString());
            }
        } catch (UnsatisfiedLinkError | RuntimeException ignored) {
            // Defer to OS dynamic linker when loading ctai_jni
        }
    }

    private static Path extractBundledLibrary(String libName, String tempPrefix) {
        String resourcePath = "META-INF/native/" + normalizedOs() + "-" + normalizedArch() + "/" + libName;
        try (InputStream in = CtqcJniBridge.class.getResourceAsStream("/" + resourcePath)) {
            if (in == null) {
                return null;
            }
            int dot = libName.lastIndexOf('.');
            String suffix = dot >= 0 ? libName.substring(dot) : ".lib";
            Path tempFile = Files.createTempFile(tempPrefix, suffix);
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

    private static Path findRepositoryLibrary(String libName) {
        Path fromCwd = searchAncestorsForLib(Path.of("").toAbsolutePath().normalize(), libName);
        if (fromCwd != null) {
            return fromCwd;
        }
        try {
            CodeSource source = CtqcJniBridge.class.getProtectionDomain().getCodeSource();
            if (source != null && source.getLocation() != null) {
                Path codePath = Path.of(source.getLocation().toURI()).toAbsolutePath().normalize();
                return searchAncestorsForLib(codePath, libName);
            }
        } catch (URISyntaxException | IllegalArgumentException ignored) {
            // Fall through
        }
        return null;
    }

    private static Path searchAncestorsForLib(Path startDir, String libName) {
        Path dir = Files.isDirectory(startDir) ? startDir : startDir.getParent();
        while (dir != null) {
            Path jniCandidate = dir.resolve("target").resolve("java-jni").resolve(libName);
            if (Files.isRegularFile(jniCandidate)) {
                return jniCandidate;
            }
            Path releaseCandidate = dir.resolve("target").resolve("release").resolve(libName);
            if (Files.isRegularFile(releaseCandidate)) {
                return releaseCandidate;
            }
            dir = dir.getParent();
        }
        return null;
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

    private static String mapLibraryFilename(String baseName) {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (os.contains("win")) {
            return baseName + ".dll";
        }
        if (os.contains("mac") || os.contains("darwin")) {
            return "lib" + baseName + ".dylib";
        }
        if (os.contains("linux")) {
            return "lib" + baseName + ".so";
        }
        return System.mapLibraryName(baseName);
    }

    // ---- Native JNI entry points implemented in bindings/java/jni/ctai_jni.c ----

    private static native String nativeVersion();

    private static native String nativeStatusMessage(int status);

    private static native byte[][] nativeKemKeygen(int suiteId, int keyEpoch);

    private static native byte[][] nativeSigKeygen(int suiteId, int keyEpoch);

    private static native long nativeKemKeyExpand(int suiteId, byte[] skSeed, int keyEpoch);

    private static native void nativeKemKeyFree(long handle);

    private static native long nativeSigKeyPrepare(int suiteId, byte[] skSeed, int keyEpoch);

    private static native void nativeSigKeyFree(long handle);

    private static native byte[] nativeEncodeCanonicalContext(
            int schemaKind, int schemaVersion, byte[][] keys, byte[][] values);

    private static native byte[] nativeSealAuthenticatedObjectPrepared(
            int suiteId,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            byte[] recipientEk,
            long preparedSigKeyHandle,
            byte[] plaintext,
            byte[] canonicalCtxAad);

    private static native byte[] nativeOpenAuthenticatedObjectExpanded(
            int suiteId,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            long expandedKemKeyHandle,
            byte[] expectedSenderVk,
            byte[] envelope,
            byte[] canonicalCtxAad);

    private static native byte[][] nativeOpenAuthenticatedObjectExpandedWithReceipt(
            int suiteId,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            long expandedKemKeyHandle,
            byte[] expectedSenderVk,
            byte[] envelope,
            byte[] canonicalCtxAad);

    private static native void nativeVerifySteReceipt(
            int suiteId,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            byte[] senderVk,
            byte[] expectedRecipientEk,
            byte[] plaintext,
            byte[] canonicalCtxAad,
            byte[] receiptWire);

    private static native long nativeStreamSealerNew(
            int suiteId,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            byte[] recipientEk,
            byte[] aad);

    private static native byte[] nativeStreamSealerSealChunk(long handle, byte[] plaintext, boolean isFinal);

    private static native void nativeStreamSealerFree(long handle);

    private static native long nativeAtomicStreamOpenerNewExpanded(
            int suiteId,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            long expandedKemKeyHandle,
            byte[] canonicalCtxAad,
            long maxOutputBytes);

    private static native boolean nativeAtomicStreamPushChunk(long handle, byte[] chunk);

    private static native byte[] nativeAtomicStreamFinishAndCommit(long handle);

    private static native void nativeAtomicStreamOpenerFree(long handle);

    private static native byte[] nativeSign(
            int suiteId,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            byte[] senderSeed,
            int senderEpoch,
            byte[] message,
            byte[] aad,
            boolean detached);

    private static native byte[] nativeVerifyFaultHardened(
            int suiteId,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            byte[] senderVk,
            byte[] envelope,
            byte[] detachedPayload,
            byte[] aad);

    private static native int[] nativeInspectHeader(byte[] envelope);

    private static native byte[] nativeSeal(
            int suiteId,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            byte[] recipientEk,
            byte[] senderSeed,
            int senderEpoch,
            byte[] plaintext,
            byte[] aad);

    private static native byte[] nativeOpen(
            int suiteId,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            byte[] recipientSeed,
            int recipientEpoch,
            byte[] expectedSenderVk,
            byte[] envelope,
            byte[] aad);

    private static native byte[] nativeOpenExpanded(
            long recipientDkHandle,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            byte[] expectedSenderVk,
            byte[] envelope,
            byte[] aad);

    private static native byte[] nativeMultiSeal(
            int suiteId,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            byte[][] recipientEks,
            int recipientMode,
            byte[] senderSeed,
            int senderEpoch,
            byte[] plaintext,
            byte[] aad);

    private static native byte[] nativeMultiOpen(
            int suiteId,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            byte[] recipientSeed,
            int recipientEpoch,
            byte[] expectedSenderVk,
            byte[] envelope,
            byte[] aad);

    private static native byte[] nativeMultiOpenExpanded(
            long recipientDkHandle,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            byte[] expectedSenderVk,
            byte[] envelope,
            byte[] aad);

    private static native byte[] nativeSealPrepared(
            long senderKeyHandle,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            byte[] recipientEk,
            byte[] plaintext,
            byte[] aad);

    private static native byte[] nativeMultiSealPrepared(
            long senderKeyHandle,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            byte[][] recipientEks,
            int recipientMode,
            byte[] plaintext,
            byte[] aad);

    private static native byte[] nativeSignPrepared(
            long senderKeyHandle,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            byte[] message,
            byte[] aad,
            boolean detached);

    private static native byte[] nativeVerify(
            int suiteId,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            byte[] senderVk,
            byte[] envelope,
            byte[] detachedMessage,
            byte[] aad);

    private static native long nativeStreamOpenerNew(
            int suiteId,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            byte[] recipientSeed,
            int recipientEpoch,
            byte[] aad);

    private static native long nativeStreamOpenerNewExpanded(
            long recipientDkHandle,
            int policyPreset,
            int minKeyEpoch,
            boolean requireSenderSignature,
            byte[] aad);

    private static native byte[] nativeStreamOpenerOpenChunk(long handle, byte[] chunk);

    private static native void nativeStreamOpenerFinish(long handle);

    private static native void nativeStreamOpenerFree(long handle);

    // ---- Public Java 17 value & AutoCloseable handle types ----

    /**
     * Unchecked exception thrown by {@code ctai_jni} carrying the exact {@code ctai.h} C ABI
     * status code and native message.
     */
    public static final class StatusException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        public static final int OK = 0;
        public static final int ERR_AUTHENTICATION_FAILED = -1;
        public static final int ERR_POLICY_VIOLATION = -2;
        public static final int ERR_KEY_EPOCH_EXPIRED = -3;
        public static final int ERR_MALFORMED_HEADER = -4;
        public static final int ERR_INVALID_KEY_LENGTH = -5;
        public static final int ERR_STREAM_STATE_VIOLATION = -6;
        public static final int ERR_ENTROPY_FAILURE = -7;
        public static final int ERR_FAULT_DETECTED = -8;
        public static final int ERR_NULL_POINTER = -9;
        public static final int ERR_INVALID_ARGUMENT = -10;
        public static final int ERR_INTERNAL_PANIC = -11;
        public static final int ERR_BUFFER_TOO_SMALL = -12;

        private final int statusCode;
        private final String statusMessage;

        public StatusException(int statusCode, String statusMessage, String operation) {
            super(formatMessage(operation, statusCode, statusMessage));
            this.statusCode = statusCode;
            this.statusMessage = statusMessage != null ? statusMessage : "";
        }

        private static String formatMessage(String operation, int statusCode, String statusMessage) {
            String msg = (statusMessage == null || statusMessage.isEmpty())
                    ? "unknown status code"
                    : statusMessage;
            if (operation == null || operation.isEmpty()) {
                return msg + " (status " + statusCode + ")";
            }
            return operation + " failed: " + msg + " (status " + statusCode + ")";
        }

        /** Returns the exact C ABI {@code int32_t} status code from {@code ctai.h}. */
        public int statusCode() {
            return statusCode;
        }

        /** Returns the native status description from {@code ctai_status_message}. */
        public String statusMessage() {
            return statusMessage;
        }
    }

    /** Parsed cleartext {@code CTAI-PQ-ENV v1} header fields returned by {@link #inspectHeader(byte[])}. */
    public record HeaderFields(int suiteId, int envelopeType, int flags, int keyEpoch) {
    }

    /** Verified plaintext and third-party verifiable {@code CTAI-RCPT-v1} receipt. */
    public record OpenedObject(byte[] plaintext, byte[] receipt) {
        public OpenedObject {
            Objects.requireNonNull(plaintext, "plaintext");
            Objects.requireNonNull(receipt, "receipt");
        }
    }

    /**
     * Auto-zeroizing 64-byte private seed + canonical public key pair returned by
     * {@link #kemKeygen(int, int)} and {@link #sigKeygen(int, int)}.
     */
    public static final class Keypair implements AutoCloseable {
        private final int suiteId;
        private final int epoch;
        private final byte[] seed;
        private final byte[] publicKey;
        private final Object lock = new Object();
        private final Cleaner.Cleanable cleanable;
        private boolean closed;

        Keypair(int suiteId, int epoch, byte[] seed, byte[] publicKey) {
            this.suiteId = suiteId;
            this.epoch = epoch;
            if (seed == null || seed.length != SEED_BYTES) {
                throw new IllegalArgumentException("Seed must be " + SEED_BYTES + " bytes");
            }
            this.seed = seed;
            this.publicKey = Objects.requireNonNull(publicKey, "publicKey");
            this.cleanable = CLEANER.register(this, new SeedWiper(this.seed));
        }

        public int suiteId() {
            return suiteId;
        }

        public int epoch() {
            return epoch;
        }

        /** Returns a defensive copy of the 64-byte private seed; callers should wipe it after use. */
        public byte[] seed() {
            synchronized (lock) {
                try {
                    if (closed) {
                        throw new IllegalStateException("Keypair is closed and its private seed has been zeroized");
                    }
                    return seed.clone();
                } finally {
                    Reference.reachabilityFence(this);
                }
            }
        }

        byte[] copySeedIfOpen() {
            synchronized (lock) {
                try {
                    if (closed) {
                        throw new IllegalStateException("Keypair is closed and its private seed has been zeroized");
                    }
                    return seed.clone();
                } finally {
                    Reference.reachabilityFence(this);
                }
            }
        }

        public byte[] publicKey() {
            return publicKey.clone();
        }

        public boolean isClosed() {
            synchronized (lock) {
                try {
                    return closed;
                } finally {
                    Reference.reachabilityFence(this);
                }
            }
        }

        @Override
        public void close() {
            synchronized (lock) {
                try {
                    if (!closed) {
                        closed = true;
                        cleanable.clean();
                    }
                } finally {
                    Reference.reachabilityFence(this);
                }
            }
        }

        private static final class SeedWiper implements Runnable {
            private final byte[] seed;

            private SeedWiper(byte[] seed) {
                this.seed = seed;
            }

            @Override
            public void run() {
                Arrays.fill(seed, (byte) 0);
            }
        }
    }

    @FunctionalInterface
    private interface HandleFunction<R> {
        R apply(long handle);
    }

    /** Thread-safe, zeroizing native handle for {@code CtaiExpandedKemKey}. */
    public static final class ExpandedKemKeyHandle implements AutoCloseable {
        private final int suiteId;
        private final int epoch;
        private final StampedLock lock = new StampedLock();
        private final NativeFreeState state;
        private final Cleaner.Cleanable cleanable;

        ExpandedKemKeyHandle(int suiteId, int epoch, long handle) {
            if (handle == 0L) {
                throw new IllegalStateException("Native ctai_kem_key_expand returned NULL handle");
            }
            this.suiteId = suiteId;
            this.epoch = epoch;
            this.state = new NativeFreeState(handle, CtqcJniBridge::nativeKemKeyFree);
            this.cleanable = CLEANER.register(this, this.state);
        }

        public int suiteId() {
            return suiteId;
        }

        public int epoch() {
            return epoch;
        }

        public boolean isClosed() {
            long stamp = lock.readLock();
            try {
                return state.get() == 0L;
            } finally {
                Reference.reachabilityFence(this);
                lock.unlockRead(stamp);
            }
        }

        <R> R withHandle(HandleFunction<R> fn) {
            long stamp = lock.readLock();
            try {
                long h = state.get();
                if (h == 0L) {
                    throw new IllegalStateException("ExpandedKemKeyHandle has been closed");
                }
                return fn.apply(h);
            } finally {
                Reference.reachabilityFence(this);
                lock.unlockRead(stamp);
            }
        }

        @Override
        public void close() {
            long stamp = lock.writeLock();
            try {
                if (state.get() != 0L) {
                    cleanable.clean();
                }
            } finally {
                Reference.reachabilityFence(this);
                lock.unlockWrite(stamp);
            }
        }
    }

    /** Thread-safe, zeroizing native handle for {@code CtaiPreparedSigKey}. */
    public static final class PreparedSigKeyHandle implements AutoCloseable {
        private final int suiteId;
        private final int epoch;
        private final StampedLock lock = new StampedLock();
        private final NativeFreeState state;
        private final Cleaner.Cleanable cleanable;

        PreparedSigKeyHandle(int suiteId, int epoch, long handle) {
            if (handle == 0L) {
                throw new IllegalStateException("Native ctai_sig_key_prepare returned NULL handle");
            }
            this.suiteId = suiteId;
            this.epoch = epoch;
            this.state = new NativeFreeState(handle, CtqcJniBridge::nativeSigKeyFree);
            this.cleanable = CLEANER.register(this, this.state);
        }

        public int suiteId() {
            return suiteId;
        }

        public int epoch() {
            return epoch;
        }

        public boolean isClosed() {
            long stamp = lock.readLock();
            try {
                return state.get() == 0L;
            } finally {
                Reference.reachabilityFence(this);
                lock.unlockRead(stamp);
            }
        }

        <R> R withHandle(HandleFunction<R> fn) {
            long stamp = lock.readLock();
            try {
                long h = state.get();
                if (h == 0L) {
                    throw new IllegalStateException("PreparedSigKeyHandle has been closed");
                }
                return fn.apply(h);
            } finally {
                Reference.reachabilityFence(this);
                lock.unlockRead(stamp);
            }
        }

        @Override
        public void close() {
            long stamp = lock.writeLock();
            try {
                if (state.get() != 0L) {
                    cleanable.clean();
                }
            } finally {
                Reference.reachabilityFence(this);
                lock.unlockWrite(stamp);
            }
        }
    }

    /** Stateful {@code 0x04 StreamChunk} sealer handle ({@code CtaiStreamSealer}). */
    public static final class StreamSealerHandle implements AutoCloseable {
        private final Object lock = new Object();
        private final NativeFreeState state;
        private final Cleaner.Cleanable cleanable;

        StreamSealerHandle(long handle) {
            if (handle == 0L) {
                throw new IllegalStateException("Native ctai_stream_sealer_new returned NULL handle");
            }
            this.state = new NativeFreeState(handle, CtqcJniBridge::nativeStreamSealerFree);
            this.cleanable = CLEANER.register(this, this.state);
        }

        public byte[] sealChunk(byte[] plaintext, boolean isFinal) {
            Objects.requireNonNull(plaintext, "plaintext");
            synchronized (lock) {
                try {
                    long h = state.get();
                    if (h == 0L) {
                        throw new StatusException(
                                StatusException.ERR_STREAM_STATE_VIOLATION,
                                "StreamSealerHandle has been closed",
                                "ctai_stream_sealer_seal_chunk");
                    }
                    return nativeStreamSealerSealChunk(h, plaintext, isFinal);
                } finally {
                    Reference.reachabilityFence(this);
                }
            }
        }

        public boolean isClosed() {
            synchronized (lock) {
                try {
                    return state.get() == 0L;
                } finally {
                    Reference.reachabilityFence(this);
                }
            }
        }

        @Override
        public void close() {
            synchronized (lock) {
                try {
                    if (state.get() != 0L) {
                        cleanable.clean();
                    }
                } finally {
                    Reference.reachabilityFence(this);
                }
            }
        }
    }

    /** Stateful {@code 0x04 StreamChunk} opener handle ({@code CtaiStreamOpener}). */
    public static final class StreamOpenerHandle implements AutoCloseable {
        private final Object lock = new Object();
        private final NativeFreeState state;
        private final Cleaner.Cleanable cleanable;

        StreamOpenerHandle(long handle) {
            if (handle == 0L) {
                throw new IllegalStateException("Native ctai_stream_opener_new returned NULL handle");
            }
            this.state = new NativeFreeState(handle, CtqcJniBridge::nativeStreamOpenerFree);
            this.cleanable = CLEANER.register(this, this.state);
        }

        public byte[] openChunk(byte[] chunk) {
            Objects.requireNonNull(chunk, "chunk");
            synchronized (lock) {
                try {
                    long h = state.get();
                    if (h == 0L) {
                        throw new StatusException(
                                StatusException.ERR_STREAM_STATE_VIOLATION,
                                "StreamOpenerHandle has been closed",
                                "ctai_stream_opener_open_chunk");
                    }
                    return nativeStreamOpenerOpenChunk(h, chunk);
                } finally {
                    Reference.reachabilityFence(this);
                }
            }
        }

        public void finish() {
            synchronized (lock) {
                try {
                    long h = state.get();
                    if (h == 0L) {
                        throw new StatusException(
                                StatusException.ERR_STREAM_STATE_VIOLATION,
                                "StreamOpenerHandle has been closed",
                                "ctai_stream_opener_finish");
                    }
                    nativeStreamOpenerFinish(h);
                } finally {
                    Reference.reachabilityFence(this);
                }
            }
        }

        public boolean isClosed() {
            synchronized (lock) {
                try {
                    return state.get() == 0L;
                } finally {
                    Reference.reachabilityFence(this);
                }
            }
        }

        @Override
        public void close() {
            synchronized (lock) {
                try {
                    if (state.get() != 0L) {
                        cleanable.clean();
                    }
                } finally {
                    Reference.reachabilityFence(this);
                }
            }
        }
    }

    /** Stateful atomic complete-stream opener handle ({@code CtaiAtomicStreamOpener}). */
    public static final class AtomicStreamOpenerHandle implements AutoCloseable {
        private final Object lock = new Object();
        private final NativeFreeState state;
        private final Cleaner.Cleanable cleanable;

        AtomicStreamOpenerHandle(long handle) {
            if (handle == 0L) {
                throw new IllegalStateException(
                        "Native ctai_atomic_stream_opener_new_expanded returned NULL handle");
            }
            this.state = new NativeFreeState(handle, CtqcJniBridge::nativeAtomicStreamOpenerFree);
            this.cleanable = CLEANER.register(this, this.state);
        }

        public boolean pushChunk(byte[] chunk) {
            Objects.requireNonNull(chunk, "chunk");
            synchronized (lock) {
                try {
                    long h = state.get();
                    if (h == 0L) {
                        throw new StatusException(
                                StatusException.ERR_STREAM_STATE_VIOLATION,
                                "AtomicStreamOpenerHandle has been closed",
                                "ctai_atomic_stream_push_chunk");
                    }
                    return nativeAtomicStreamPushChunk(h, chunk);
                } finally {
                    Reference.reachabilityFence(this);
                }
            }
        }

        public byte[] finishAndCommit() {
            synchronized (lock) {
                try {
                    long h = state.get();
                    if (h == 0L) {
                        throw new StatusException(
                                StatusException.ERR_STREAM_STATE_VIOLATION,
                                "AtomicStreamOpenerHandle has been closed",
                                "ctai_atomic_stream_finish_and_commit");
                    }
                    return nativeAtomicStreamFinishAndCommit(h);
                } finally {
                    Reference.reachabilityFence(this);
                }
            }
        }

        public boolean isClosed() {
            synchronized (lock) {
                try {
                    return state.get() == 0L;
                } finally {
                    Reference.reachabilityFence(this);
                }
            }
        }

        @Override
        public void close() {
            synchronized (lock) {
                try {
                    if (state.get() != 0L) {
                        cleanable.clean();
                    }
                } finally {
                    Reference.reachabilityFence(this);
                }
            }
        }
    }

    @FunctionalInterface
    private interface NativeFreeAction {
        void free(long handle);
    }

    private static final class NativeFreeState implements Runnable {
        private final AtomicLong handle;
        private final NativeFreeAction freeAction;

        private NativeFreeState(long handle, NativeFreeAction freeAction) {
            this.handle = new AtomicLong(handle);
            this.freeAction = freeAction;
        }

        long get() {
            return handle.get();
        }

        @Override
        public void run() {
            long h = handle.getAndSet(0L);
            if (h != 0L) {
                freeAction.free(h);
            }
        }
    }
}
