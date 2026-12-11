package ai.crimsontide.ctai;

import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Java 17 / Java 21 LTS base SDK for <strong>CTQC</strong> ({@code CTAI-PQ-ENV v1}), backed live
 * by the thin C99 JNI bridge ({@link CtqcJniBridge}) with full {@code ctqc.prod.v1}
 * ({@code 0x01}–{@code 0x04}) functional parity: key generation, single-recipient and
 * multi-recipient seal/open (raw and cached expanded/prepared keys), attached/detached signing
 * and verification, stateful and atomic {@code 0x04} streaming, header inspection, canonical
 * {@code CTAI-CTX-v1} context encoding, authenticated objects, Malone-Lee {@code StE}
 * non-repudiation receipts, and fault-hardened verification.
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
 *
 * <p>On Java 22–25+ JVMs, the JEP 238 Multi-Release JAR automatically selects the overlaid Panama
 * Foreign Function &amp; Memory ({@code java.lang.foreign}) implementation under
 * {@code META-INF/versions/22/}, which additionally supports {@code 0x05 SessionChannel},
 * {@code 0x07 MerkleBatchSigned}, zero-copy {@code *Into} buffers, and multi-core batch FFM.
 * Methods requiring Panama FFM throw {@link UnsupportedOperationException} on Java 17–21 runtimes
 * (discoverable at runtime via {@link CtqcRuntimeInfo}).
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

    private static final String FFM_REQUIRED = "Requires Java 22+ Panama FFM runtime";

    private final CtqcJniBridge bridge;

    private Ctqc(CtqcJniBridge bridge) {
        this.bridge = Objects.requireNonNull(bridge, "bridge");
    }

    /** Loads the Java 17 JNI bridge ({@link CtqcJniBridge#load()}) and returns a {@link Ctqc} instance. */
    public static Ctqc load() {
        return new Ctqc(CtqcJniBridge.load());
    }

    /** Loads the Java 17 JNI bridge from an explicit {@code ctai_jni} library path. */
    public static Ctqc load(Path libraryPath) {
        return new Ctqc(CtqcJniBridge.load(libraryPath));
    }

    /** Returns the native {@code ctai-ffi} version string (from {@code ctai_version}). */
    public String version() {
        return bridge.version();
    }

    /** Returns the human-readable description for a C ABI status code (from {@code ctai_status_message}). */
    public String statusMessage(int statusCode) {
        return bridge.statusMessage(statusCode);
    }

    /** Generates a fresh 64-byte KEM private seed and canonical wire {@code EncapsulationKey}. */
    public KemKeypair kemKeygen(Suite suite, int epoch) {
        Objects.requireNonNull(suite, "suite");
        try (CtqcJniBridge.Keypair kp = bridge.kemKeygen(suite.code(), epoch)) {
            return new KemKeypair(suite, epoch, kp.seed(), kp.publicKey());
        } catch (CtqcJniBridge.StatusException ex) {
            throw toCtaiException(ex, "ctai_kem_keygen");
        }
    }

    /** Generates a fresh 64-byte signing private seed and canonical wire {@code VerifyingKey}. */
    public SigKeypair sigKeygen(Suite suite, int epoch) {
        Objects.requireNonNull(suite, "suite");
        try (CtqcJniBridge.Keypair kp = bridge.sigKeygen(suite.code(), epoch)) {
            return new SigKeypair(suite, epoch, kp.seed(), kp.publicKey());
        } catch (CtqcJniBridge.StatusException ex) {
            throw toCtaiException(ex, "ctai_sig_keygen");
        }
    }

    /** Seals a {@code 0x01 SingleRecip} envelope with optional inner {@code StE} signature via the JNI bridge. */
    public byte[] seal(
            Suite suite,
            Policy policy,
            byte[] recipientEk,
            byte[] senderSeed,
            int senderEpoch,
            byte[] plaintext,
            byte[] aad) {
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(policy, "policy");
        try {
            return bridge.seal(
                    suite.code(),
                    policy.preset().code(),
                    policy.minKeyEpoch(),
                    policy.requireSenderSignature(),
                    recipientEk,
                    senderSeed,
                    senderEpoch,
                    plaintext,
                    aad);
        } catch (CtqcJniBridge.StatusException ex) {
            throw toCtaiException(ex, "ctai_seal");
        }
    }

    /** Seals a {@code 0x01 SingleRecip} envelope using a {@link SigKeypair} (or unsigned when {@code sender == null}). */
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
            return seal(suite, policy, recipientEk, seedCopy, sender.epoch(), plaintext, aad);
        } finally {
            Arrays.fill(seedCopy, (byte) 0);
        }
    }

    /** Seals an unsigned {@code 0x01 SingleRecip} envelope without an inner sender signature. */
    public byte[] seal(
            Suite suite,
            Policy policy,
            byte[] recipientEk,
            byte[] plaintext,
            byte[] aad) {
        return seal(suite, policy, recipientEk, null, 0, plaintext, aad);
    }

    /** Opens and authenticates a {@code 0x01 SingleRecip} envelope via the JNI bridge. */
    public byte[] open(
            Suite suite,
            Policy policy,
            byte[] recipientSeed,
            int recipientEpoch,
            byte[] expectedSenderVk,
            byte[] envelope,
            byte[] aad) {
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(policy, "policy");
        try {
            return bridge.open(
                    suite.code(),
                    policy.preset().code(),
                    policy.minKeyEpoch(),
                    policy.requireSenderSignature(),
                    recipientSeed,
                    recipientEpoch,
                    expectedSenderVk,
                    envelope,
                    aad);
        } catch (CtqcJniBridge.StatusException ex) {
            throw toCtaiException(ex, "ctai_open");
        }
    }

    /** Opens and authenticates a {@code 0x01 SingleRecip} envelope using a {@link KemKeypair}. */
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
            return open(suite, policy, seedCopy, recipient.epoch(), expectedSenderVk, envelope, aad);
        } finally {
            Arrays.fill(seedCopy, (byte) 0);
        }
    }

    /** Opens and authenticates a {@code 0x01 SingleRecip} envelope using a {@link KemKeypair} without an expected sender VK. */
    public byte[] open(
            Suite suite,
            Policy policy,
            KemKeypair recipient,
            byte[] envelope,
            byte[] aad) {
        return open(suite, policy, recipient, null, envelope, aad);
    }

    /** Opens and authenticates a {@code 0x01 SingleRecip} envelope without an expected sender VK. */
    public byte[] open(
            Suite suite,
            Policy policy,
            byte[] recipientSeed,
            int recipientEpoch,
            byte[] envelope,
            byte[] aad) {
        return open(suite, policy, recipientSeed, recipientEpoch, null, envelope, aad);
    }

    /** Seals a {@code 0x02 MultiRecip} broadcast envelope via the JNI bridge. */
    public byte[] multiSeal(
            Suite suite,
            Policy policy,
            List<byte[]> recipientEks,
            RecipientMode mode,
            byte[] senderSeed,
            int senderEpoch,
            byte[] plaintext,
            byte[] aad) {
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(policy, "policy");
        Objects.requireNonNull(mode, "mode");
        try {
            return bridge.multiSeal(
                    suite.code(),
                    policy.preset().code(),
                    policy.minKeyEpoch(),
                    policy.requireSenderSignature(),
                    recipientEks,
                    mode.code(),
                    senderSeed,
                    senderEpoch,
                    plaintext,
                    aad);
        } catch (CtqcJniBridge.StatusException ex) {
            throw toCtaiException(ex, "ctai_multi_seal");
        }
    }

    /** Seals a {@code 0x02 MultiRecip} broadcast envelope using a {@link SigKeypair} (or unsigned when {@code sender == null}). */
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
            return multiSeal(suite, policy, recipientEks, mode, seedCopy, sender.epoch(), plaintext, aad);
        } finally {
            Arrays.fill(seedCopy, (byte) 0);
        }
    }

    /** Seals an unsigned {@code 0x02 MultiRecip} broadcast envelope. */
    public byte[] multiSeal(
            Suite suite,
            Policy policy,
            List<byte[]> recipientEks,
            RecipientMode mode,
            byte[] plaintext,
            byte[] aad) {
        return multiSeal(suite, policy, recipientEks, mode, null, 0, plaintext, aad);
    }

    /** Opens and authenticates a {@code 0x02 MultiRecip} broadcast envelope via the JNI bridge. */
    public byte[] multiOpen(
            Suite suite,
            Policy policy,
            byte[] recipientSeed,
            int recipientEpoch,
            byte[] expectedSenderVk,
            byte[] envelope,
            byte[] aad) {
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(policy, "policy");
        try {
            return bridge.multiOpen(
                    suite.code(),
                    policy.preset().code(),
                    policy.minKeyEpoch(),
                    policy.requireSenderSignature(),
                    recipientSeed,
                    recipientEpoch,
                    expectedSenderVk,
                    envelope,
                    aad);
        } catch (CtqcJniBridge.StatusException ex) {
            throw toCtaiException(ex, "ctai_multi_open");
        }
    }

    /** Opens and authenticates a {@code 0x02 MultiRecip} broadcast envelope using a {@link KemKeypair}. */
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
            return multiOpen(suite, policy, seedCopy, recipient.epoch(), expectedSenderVk, envelope, aad);
        } finally {
            Arrays.fill(seedCopy, (byte) 0);
        }
    }

    /** Opens and authenticates a {@code 0x02 MultiRecip} broadcast envelope using a {@link KemKeypair} without an expected sender VK. */
    public byte[] multiOpen(
            Suite suite,
            Policy policy,
            KemKeypair recipient,
            byte[] envelope,
            byte[] aad) {
        return multiOpen(suite, policy, recipient, null, envelope, aad);
    }

    /** Opens and authenticates a {@code 0x02 MultiRecip} broadcast envelope without an expected sender VK. */
    public byte[] multiOpen(
            Suite suite,
            Policy policy,
            byte[] recipientSeed,
            int recipientEpoch,
            byte[] envelope,
            byte[] aad) {
        return multiOpen(suite, policy, recipientSeed, recipientEpoch, null, envelope, aad);
    }

    /** Creates an attached or detached {@code 0x03 Signed} envelope via the JNI bridge. */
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
            return sign(suite, policy, seedCopy, sender.epoch(), message, aad, detached);
        } finally {
            Arrays.fill(seedCopy, (byte) 0);
        }
    }

    /** Creates an attached or detached {@code 0x03 Signed} envelope via the JNI bridge. */
    public byte[] sign(
            Suite suite,
            Policy policy,
            byte[] senderSeed,
            int senderEpoch,
            byte[] message,
            byte[] aad,
            boolean detached) {
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(policy, "policy");
        try {
            return bridge.sign(
                    suite.code(),
                    policy.preset().code(),
                    policy.minKeyEpoch(),
                    policy.requireSenderSignature(),
                    senderSeed,
                    senderEpoch,
                    message,
                    aad,
                    detached);
        } catch (CtqcJniBridge.StatusException ex) {
            throw toCtaiException(ex, "ctai_sign");
        }
    }

    /** Verifies an attached or detached {@code 0x03 Signed} envelope via the JNI bridge. */
    public byte[] verify(
            Suite suite,
            Policy policy,
            byte[] senderVk,
            byte[] envelope,
            byte[] detachedMessage,
            byte[] aad) {
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(policy, "policy");
        try {
            return bridge.verify(
                    suite.code(),
                    policy.preset().code(),
                    policy.minKeyEpoch(),
                    policy.requireSenderSignature(),
                    senderVk,
                    envelope,
                    detachedMessage,
                    aad);
        } catch (CtqcJniBridge.StatusException ex) {
            throw toCtaiException(ex, "ctai_verify");
        }
    }

    /** Verifies an attached {@code 0x03 Signed} envelope and returns the authenticated message bytes. */
    public byte[] verify(
            Suite suite,
            Policy policy,
            byte[] senderVk,
            byte[] envelope,
            byte[] aad) {
        return verify(suite, policy, senderVk, envelope, null, aad);
    }

    /** Initializes a stateful {@code 0x04 StreamChunk} sealer handle via the JNI bridge. */
    public StreamSealer createStreamSealer(Suite suite, Policy policy, byte[] recipientEk, byte[] aad) {
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(policy, "policy");
        try {
            CtqcJniBridge.StreamSealerHandle handle = bridge.streamSealerNew(
                    suite.code(),
                    policy.preset().code(),
                    policy.minKeyEpoch(),
                    policy.requireSenderSignature(),
                    recipientEk,
                    aad);
            return new StreamSealer(handle);
        } catch (CtqcJniBridge.StatusException ex) {
            throw toCtaiException(ex, "ctai_stream_sealer_new");
        }
    }

    /** Initializes a stateful {@code 0x04 StreamChunk} opener handle using a {@link KemKeypair}. */
    public StreamOpener createStreamOpener(
            Suite suite,
            Policy policy,
            KemKeypair recipient,
            byte[] aad) {
        Objects.requireNonNull(recipient, "recipient");
        byte[] seedCopy = recipient.copySeedIfOpen();
        try {
            return createStreamOpener(suite, policy, seedCopy, recipient.epoch(), aad);
        } finally {
            Arrays.fill(seedCopy, (byte) 0);
        }
    }

    /** Initializes a stateful {@code 0x04 StreamChunk} opener handle via the JNI bridge. */
    public StreamOpener createStreamOpener(
            Suite suite,
            Policy policy,
            byte[] recipientSeed,
            int recipientEpoch,
            byte[] aad) {
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(policy, "policy");
        try {
            CtqcJniBridge.StreamOpenerHandle handle = bridge.streamOpenerNew(
                    suite.code(),
                    policy.preset().code(),
                    policy.minKeyEpoch(),
                    policy.requireSenderSignature(),
                    recipientSeed,
                    recipientEpoch,
                    aad);
            return new StreamOpener(handle);
        } catch (CtqcJniBridge.StatusException ex) {
            throw toCtaiException(ex, "ctai_stream_opener_new");
        }
    }

    /** Parses cleartext {@code CTAI-PQ-ENV v1} header metadata without authenticating payload bytes. */
    public HeaderInfo inspectHeader(byte[] envelope) {
        try {
            CtqcJniBridge.HeaderFields h = bridge.inspectHeader(envelope);
            return new HeaderInfo(
                    Suite.fromId(h.suiteId()),
                    EnvelopeType.fromCode(h.envelopeType()),
                    h.flags(),
                    h.keyEpoch());
        } catch (CtqcJniBridge.StatusException ex) {
            throw toCtaiException(ex, "ctai_inspect_header");
        }
    }

    /** Expands a 64-byte KEM private seed once into a reusable, thread-safe {@link ExpandedKemKey}. */
    public ExpandedKemKey expandKemKey(Suite suite, byte[] skSeed, int epoch) {
        Objects.requireNonNull(suite, "suite");
        try {
            CtqcJniBridge.ExpandedKemKeyHandle handle = bridge.expandKemKey(suite.code(), skSeed, epoch);
            return new ExpandedKemKey(bridge, suite, epoch, handle);
        } catch (CtqcJniBridge.StatusException ex) {
            throw toCtaiException(ex, "ctai_kem_key_expand");
        }
    }

    /** Expands a {@link KemKeypair} once into a reusable, thread-safe {@link ExpandedKemKey}. */
    public ExpandedKemKey expandKemKey(Suite suite, KemKeypair keypair) {
        Objects.requireNonNull(keypair, "keypair");
        byte[] seedCopy = keypair.copySeedIfOpen();
        try {
            return expandKemKey(suite, seedCopy, keypair.epoch());
        } finally {
            Arrays.fill(seedCopy, (byte) 0);
        }
    }

    public ExpandedKemKey expandKemKeyCachedMatrixA(Suite suite, byte[] skSeed, int epoch) {
        throw new UnsupportedOperationException(FFM_REQUIRED);
    }

    public ExpandedKemKey expandKemKeyCachedMatrixA(Suite suite, KemKeypair keypair) {
        throw new UnsupportedOperationException(FFM_REQUIRED);
    }

    /** Expands a 64-byte signing private seed once into a reusable, thread-safe {@link PreparedSigKey}. */
    public PreparedSigKey prepareSigKey(Suite suite, byte[] skSeed, int epoch) {
        Objects.requireNonNull(suite, "suite");
        try {
            CtqcJniBridge.PreparedSigKeyHandle handle = bridge.prepareSigKey(suite.code(), skSeed, epoch);
            return new PreparedSigKey(suite, epoch, handle);
        } catch (CtqcJniBridge.StatusException ex) {
            throw toCtaiException(ex, "ctai_sig_key_prepare");
        }
    }

    /** Expands a {@link SigKeypair} once into a reusable, thread-safe {@link PreparedSigKey}. */
    public PreparedSigKey prepareSigKey(Suite suite, SigKeypair keypair) {
        Objects.requireNonNull(keypair, "keypair");
        byte[] seedCopy = keypair.copySeedIfOpen();
        try {
            return prepareSigKey(suite, seedCopy, keypair.epoch());
        } finally {
            Arrays.fill(seedCopy, (byte) 0);
        }
    }

    /** Opens and authenticates a {@code 0x01 SingleRecip} envelope using a cached {@link ExpandedKemKey}. */
    public byte[] openExpanded(
            ExpandedKemKey recipientKey,
            Policy policy,
            byte[] expectedSenderVk,
            byte[] envelope,
            byte[] aad) {
        Objects.requireNonNull(recipientKey, "recipientKey");
        Objects.requireNonNull(policy, "policy");
        try {
            return bridge.openExpanded(
                    recipientKey.jniHandle(),
                    policy.preset().code(),
                    policy.minKeyEpoch(),
                    policy.requireSenderSignature(),
                    expectedSenderVk,
                    envelope,
                    aad);
        } catch (CtqcJniBridge.StatusException ex) {
            throw toCtaiException(ex, "ctai_open_expanded");
        }
    }

    /** Opens and authenticates a {@code 0x01 SingleRecip} envelope using a cached {@link ExpandedKemKey} without an expected sender VK. */
    public byte[] openExpanded(
            ExpandedKemKey recipientKey,
            Policy policy,
            byte[] envelope,
            byte[] aad) {
        return openExpanded(recipientKey, policy, null, envelope, aad);
    }

    /** Opens and authenticates a {@code 0x02 MultiRecip} broadcast envelope using a cached {@link ExpandedKemKey}. */
    public byte[] multiOpenExpanded(
            ExpandedKemKey recipientKey,
            Policy policy,
            byte[] expectedSenderVk,
            byte[] envelope,
            byte[] aad) {
        Objects.requireNonNull(recipientKey, "recipientKey");
        Objects.requireNonNull(policy, "policy");
        try {
            return bridge.multiOpenExpanded(
                    recipientKey.jniHandle(),
                    policy.preset().code(),
                    policy.minKeyEpoch(),
                    policy.requireSenderSignature(),
                    expectedSenderVk,
                    envelope,
                    aad);
        } catch (CtqcJniBridge.StatusException ex) {
            throw toCtaiException(ex, "ctai_multi_open_expanded");
        }
    }

    /** Opens and authenticates a {@code 0x02 MultiRecip} broadcast envelope using a cached {@link ExpandedKemKey} without an expected sender VK. */
    public byte[] multiOpenExpanded(
            ExpandedKemKey recipientKey,
            Policy policy,
            byte[] envelope,
            byte[] aad) {
        return multiOpenExpanded(recipientKey, policy, null, envelope, aad);
    }

    /** Initializes a stateful {@code 0x04 StreamChunk} opener backed by a cached {@link ExpandedKemKey}. */
    public StreamOpener streamOpenerNewExpanded(ExpandedKemKey recipientKey, Policy policy, byte[] aad) {
        Objects.requireNonNull(recipientKey, "recipientKey");
        Objects.requireNonNull(policy, "policy");
        try {
            CtqcJniBridge.StreamOpenerHandle handle = bridge.streamOpenerNewExpanded(
                    recipientKey.jniHandle(),
                    policy.preset().code(),
                    policy.minKeyEpoch(),
                    policy.requireSenderSignature(),
                    aad);
            return new StreamOpener(handle);
        } catch (CtqcJniBridge.StatusException ex) {
            throw toCtaiException(ex, "ctai_stream_opener_new_expanded");
        }
    }

    /** Seals a signed ({@code StE}) {@code 0x01 SingleRecip} envelope using a cached {@link PreparedSigKey}. */
    public byte[] sealPrepared(
            PreparedSigKey senderKey,
            Policy policy,
            byte[] recipientEk,
            byte[] plaintext,
            byte[] aad) {
        Objects.requireNonNull(senderKey, "senderKey");
        Objects.requireNonNull(policy, "policy");
        try {
            return bridge.sealPrepared(
                    senderKey.jniHandle(),
                    policy.preset().code(),
                    policy.minKeyEpoch(),
                    policy.requireSenderSignature(),
                    recipientEk,
                    plaintext,
                    aad);
        } catch (CtqcJniBridge.StatusException ex) {
            throw toCtaiException(ex, "ctai_seal_prepared");
        }
    }

    /** Seals a signed ({@code StE}) {@code 0x02 MultiRecip} broadcast envelope using a cached {@link PreparedSigKey}. */
    public byte[] multiSealPrepared(
            PreparedSigKey senderKey,
            Policy policy,
            List<byte[]> recipientEks,
            RecipientMode mode,
            byte[] plaintext,
            byte[] aad) {
        Objects.requireNonNull(senderKey, "senderKey");
        Objects.requireNonNull(policy, "policy");
        Objects.requireNonNull(mode, "mode");
        try {
            return bridge.multiSealPrepared(
                    senderKey.jniHandle(),
                    policy.preset().code(),
                    policy.minKeyEpoch(),
                    policy.requireSenderSignature(),
                    recipientEks,
                    mode.code(),
                    plaintext,
                    aad);
        } catch (CtqcJniBridge.StatusException ex) {
            throw toCtaiException(ex, "ctai_multi_seal_prepared");
        }
    }

    /** Creates a {@code 0x03 Signed} envelope using a cached {@link PreparedSigKey}. */
    public byte[] signPrepared(
            PreparedSigKey senderKey,
            Policy policy,
            byte[] message,
            byte[] aad,
            boolean detached) {
        Objects.requireNonNull(senderKey, "senderKey");
        Objects.requireNonNull(policy, "policy");
        try {
            return bridge.signPrepared(
                    senderKey.jniHandle(),
                    policy.preset().code(),
                    policy.minKeyEpoch(),
                    policy.requireSenderSignature(),
                    message,
                    aad,
                    detached);
        } catch (CtqcJniBridge.StatusException ex) {
            throw toCtaiException(ex, "ctai_sign_prepared");
        }
    }

    public List<BatchOpenResult> openBatchExpanded(
            ExpandedKemKey recipientKey,
            Policy policy,
            byte[] expectedSenderVk,
            List<byte[]> envelopes,
            List<byte[]> aads) {
        throw new UnsupportedOperationException(FFM_REQUIRED);
    }

    public List<BatchOpenResult> openBatchExpanded(
            ExpandedKemKey recipientKey,
            Policy policy,
            List<byte[]> envelopes,
            List<byte[]> aads) {
        throw new UnsupportedOperationException(FFM_REQUIRED);
    }

    public int[] verifyBatch(
            Suite suite,
            Policy policy,
            byte[] senderVk,
            List<byte[]> envelopes,
            List<byte[]> detachedMessages,
            List<byte[]> aads) {
        throw new UnsupportedOperationException(FFM_REQUIRED);
    }

    public int[] verifyBatch(
            Suite suite,
            Policy policy,
            byte[] senderVk,
            List<byte[]> envelopes,
            List<byte[]> aads) {
        throw new UnsupportedOperationException(FFM_REQUIRED);
    }

    public SessionInitiateResult sessionInitiate(
            Suite suite,
            Policy policy,
            byte[] responderEk,
            byte[] aad) {
        throw new UnsupportedOperationException(FFM_REQUIRED);
    }

    public SessionAcceptResult sessionAcceptExpanded(
            Suite suite,
            Policy policy,
            ExpandedKemKey responderDk,
            byte[] clientHello,
            byte[] aad) {
        throw new UnsupportedOperationException(FFM_REQUIRED);
    }

    public MerkleBatch merkleSignBatchPrepared(
            Suite suite,
            Policy policy,
            PreparedSigKey signerKey,
            List<byte[]> messages,
            byte[] aad) {
        throw new UnsupportedOperationException(FFM_REQUIRED);
    }

    public VerifiedMerkleRoot merkleVerifyHeader(
            Suite suite,
            Policy policy,
            byte[] senderVk,
            byte[] headerWire,
            byte[] aad) {
        throw new UnsupportedOperationException(FFM_REQUIRED);
    }

    /** Validates and encodes canonical {@code CTAI-CTX-v1} binary TLV associated data via the JNI bridge. */
    public byte[] encodeCanonicalContext(
            int schemaKind,
            int schemaVersion,
            Map<String, byte[]> entries) {
        try {
            return bridge.encodeCanonicalContext(schemaKind, schemaVersion, entries);
        } catch (CtqcJniBridge.StatusException ex) {
            throw toCtaiException(ex, "ctai_context_encode_canonical");
        }
    }

    /** Seals a sender-authenticated {@code 0x01 SingleRecip} object bound to {@link ExpectedContext}. */
    public byte[] sealAuthenticatedObjectPrepared(
            Suite suite,
            Policy policy,
            byte[] recipientEk,
            PreparedSigKey senderKey,
            byte[] plaintext,
            ExpectedContext expectedCtx) {
        Objects.requireNonNull(expectedCtx, "expectedCtx");
        byte[] canonicalAad = encodeCanonicalContext(
                expectedCtx.schemaKind(), expectedCtx.schemaVersion(), expectedCtx.rawEntries());
        return sealAuthenticatedObjectPrepared(suite, policy, recipientEk, senderKey, plaintext, canonicalAad);
    }

    /** Seals a sender-authenticated {@code 0x01 SingleRecip} object bound to pre-encoded canonical AAD. */
    public byte[] sealAuthenticatedObjectPrepared(
            Suite suite,
            Policy policy,
            byte[] recipientEk,
            PreparedSigKey senderKey,
            byte[] plaintext,
            byte[] canonicalCtxAad) {
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(policy, "policy");
        Objects.requireNonNull(senderKey, "senderKey");
        try {
            return bridge.sealAuthenticatedObjectPrepared(
                    suite.code(),
                    policy.preset().code(),
                    policy.minKeyEpoch(),
                    policy.requireSenderSignature(),
                    recipientEk,
                    senderKey.jniHandle(),
                    plaintext,
                    canonicalCtxAad);
        } catch (CtqcJniBridge.StatusException ex) {
            throw toCtaiException(ex, "ctai_seal_authenticated_object_prepared");
        }
    }

    /** Opens and authenticates a sender-signed {@code 0x01 SingleRecip} object bound to {@link ExpectedContext}. */
    public byte[] openAuthenticatedObjectExpanded(
            Suite suite,
            Policy policy,
            ExpandedKemKey recipientDk,
            byte[] expectedSenderVk,
            byte[] envelope,
            ExpectedContext expectedCtx) {
        Objects.requireNonNull(expectedCtx, "expectedCtx");
        byte[] canonicalAad = encodeCanonicalContext(
                expectedCtx.schemaKind(), expectedCtx.schemaVersion(), expectedCtx.rawEntries());
        return openAuthenticatedObjectExpanded(suite, policy, recipientDk, expectedSenderVk, envelope, canonicalAad);
    }

    /** Opens and authenticates a sender-signed {@code 0x01 SingleRecip} object bound to pre-encoded canonical AAD. */
    public byte[] openAuthenticatedObjectExpanded(
            Suite suite,
            Policy policy,
            ExpandedKemKey recipientDk,
            byte[] expectedSenderVk,
            byte[] envelope,
            byte[] canonicalCtxAad) {
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(policy, "policy");
        Objects.requireNonNull(recipientDk, "recipientDk");
        try {
            return bridge.openAuthenticatedObjectExpanded(
                    suite.code(),
                    policy.preset().code(),
                    policy.minKeyEpoch(),
                    policy.requireSenderSignature(),
                    recipientDk.jniHandle(),
                    expectedSenderVk,
                    envelope,
                    canonicalCtxAad);
        } catch (CtqcJniBridge.StatusException ex) {
            throw toCtaiException(ex, "ctai_open_authenticated_object_expanded");
        }
    }

    /** Opens a sender-signed {@code 0x01} object and returns both plaintext and its {@code CTAI-RCPT-v1} receipt. */
    public OpenedAuthenticatedObject openAuthenticatedObjectExpandedWithReceipt(
            Suite suite,
            Policy policy,
            ExpandedKemKey recipientDk,
            byte[] expectedSenderVk,
            byte[] envelope,
            ExpectedContext expectedCtx) {
        Objects.requireNonNull(expectedCtx, "expectedCtx");
        byte[] canonicalAad = encodeCanonicalContext(
                expectedCtx.schemaKind(), expectedCtx.schemaVersion(), expectedCtx.rawEntries());
        return openAuthenticatedObjectExpandedWithReceipt(
                suite, policy, recipientDk, expectedSenderVk, envelope, canonicalAad);
    }

    /** Opens a sender-signed {@code 0x01} object using pre-encoded canonical AAD and returns plaintext + receipt. */
    public OpenedAuthenticatedObject openAuthenticatedObjectExpandedWithReceipt(
            Suite suite,
            Policy policy,
            ExpandedKemKey recipientDk,
            byte[] expectedSenderVk,
            byte[] envelope,
            byte[] canonicalCtxAad) {
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(policy, "policy");
        Objects.requireNonNull(recipientDk, "recipientDk");
        try {
            CtqcJniBridge.OpenedObject opened = bridge.openAuthenticatedObjectExpandedWithReceipt(
                    suite.code(),
                    policy.preset().code(),
                    policy.minKeyEpoch(),
                    policy.requireSenderSignature(),
                    recipientDk.jniHandle(),
                    expectedSenderVk,
                    envelope,
                    canonicalCtxAad);
            return new OpenedAuthenticatedObject(opened.plaintext(), opened.receipt());
        } catch (CtqcJniBridge.StatusException ex) {
            throw toCtaiException(ex, "ctai_open_authenticated_object_expanded_with_receipt");
        }
    }

    /** Verifies a serialized {@code CTAI-RCPT-v1} non-repudiation receipt bound to {@code senderVk} and {@code expectedRecipientEk}. */
    public void verifySteReceipt(
            Suite suite,
            Policy policy,
            byte[] senderVk,
            byte[] expectedRecipientEk,
            byte[] plaintext,
            ExpectedContext expectedCtx,
            byte[] receipt) {
        Objects.requireNonNull(expectedCtx, "expectedCtx");
        byte[] canonicalAad = encodeCanonicalContext(
                expectedCtx.schemaKind(), expectedCtx.schemaVersion(), expectedCtx.rawEntries());
        verifySteReceipt(suite, policy, senderVk, expectedRecipientEk, plaintext, canonicalAad, receipt);
    }

    /** Verifies a serialized {@code CTAI-RCPT-v1} non-repudiation receipt using pre-encoded canonical AAD. */
    public void verifySteReceipt(
            Suite suite,
            Policy policy,
            byte[] senderVk,
            byte[] expectedRecipientEk,
            byte[] plaintext,
            byte[] canonicalCtxAad,
            byte[] receipt) {
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(policy, "policy");
        try {
            bridge.verifySteReceipt(
                    suite.code(),
                    policy.preset().code(),
                    policy.minKeyEpoch(),
                    policy.requireSenderSignature(),
                    senderVk,
                    expectedRecipientEk,
                    plaintext,
                    canonicalCtxAad,
                    receipt);
        } catch (CtqcJniBridge.StatusException ex) {
            throw toCtaiException(ex, "ctai_verify_ste_receipt");
        }
    }

    /** Initializes an atomic complete-stream {@code 0x04} opener backed by {@link ExpandedKemKey} and {@link ExpectedContext}. */
    public AtomicStreamOpener atomicStreamOpenerNewExpanded(
            Suite suite,
            Policy policy,
            ExpandedKemKey recipientDk,
            ExpectedContext expectedCtx,
            long maxOutputBytes) {
        Objects.requireNonNull(expectedCtx, "expectedCtx");
        byte[] canonicalAad = encodeCanonicalContext(
                expectedCtx.schemaKind(), expectedCtx.schemaVersion(), expectedCtx.rawEntries());
        return atomicStreamOpenerNewExpanded(suite, policy, recipientDk, canonicalAad, maxOutputBytes);
    }

    /** Initializes an atomic complete-stream {@code 0x04} opener with the default 64 MiB staging cap. */
    public AtomicStreamOpener atomicStreamOpenerNewExpanded(
            Suite suite,
            Policy policy,
            ExpandedKemKey recipientDk,
            ExpectedContext expectedCtx) {
        return atomicStreamOpenerNewExpanded(suite, policy, recipientDk, expectedCtx, 0L);
    }

    /** Initializes an atomic complete-stream {@code 0x04} opener using pre-encoded canonical AAD bytes. */
    public AtomicStreamOpener atomicStreamOpenerNewExpanded(
            Suite suite,
            Policy policy,
            ExpandedKemKey recipientDk,
            byte[] canonicalCtxAad,
            long maxOutputBytes) {
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(policy, "policy");
        Objects.requireNonNull(recipientDk, "recipientDk");
        try {
            CtqcJniBridge.AtomicStreamOpenerHandle handle = bridge.atomicStreamOpenerNewExpanded(
                    suite.code(),
                    policy.preset().code(),
                    policy.minKeyEpoch(),
                    policy.requireSenderSignature(),
                    recipientDk.jniHandle(),
                    canonicalCtxAad,
                    maxOutputBytes);
            return new AtomicStreamOpener(handle);
        } catch (CtqcJniBridge.StatusException ex) {
            throw toCtaiException(ex, "ctai_atomic_stream_opener_new_expanded");
        }
    }

    /** Initializes an atomic complete-stream {@code 0x04} opener using pre-encoded canonical AAD and default cap. */
    public AtomicStreamOpener atomicStreamOpenerNewExpanded(
            Suite suite,
            Policy policy,
            ExpandedKemKey recipientDk,
            byte[] canonicalCtxAad) {
        return atomicStreamOpenerNewExpanded(suite, policy, recipientDk, canonicalCtxAad, 0L);
    }

    /** Fault-hardened verifier for attached or detached {@code 0x03 Signed} envelopes via the JNI bridge. */
    public byte[] verifySignedFaultHardened(
            Suite suite,
            Policy policy,
            byte[] senderVk,
            byte[] envelope,
            byte[] detachedPayload,
            byte[] aad) {
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(policy, "policy");
        try {
            return bridge.verifyFaultHardened(
                    suite.code(),
                    policy.preset().code(),
                    policy.minKeyEpoch(),
                    policy.requireSenderSignature(),
                    senderVk,
                    envelope,
                    detachedPayload,
                    aad);
        } catch (CtqcJniBridge.StatusException ex) {
            throw toCtaiException(ex, "ctai_verify_fault_hardened");
        }
    }

    /** Fault-hardened verifier for an attached {@code 0x03 Signed} envelope via the JNI bridge. */
    public byte[] verifySignedFaultHardened(
            Suite suite,
            Policy policy,
            byte[] senderVk,
            byte[] envelope,
            byte[] aad) {
        return verifySignedFaultHardened(suite, policy, senderVk, envelope, null, aad);
    }

    static CtaiException toCtaiException(CtqcJniBridge.StatusException ex, String operation) {
        return new CtaiException(ex.statusCode(), ex.statusMessage(), operation);
    }
}
