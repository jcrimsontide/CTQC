package ai.crimsontide.ctai;

import java.util.Objects;

/**
 * Java 17 / Java 21 LTS base implementation of {@code AtomicStreamOpener}, backed live by
 * {@link CtqcJniBridge.AtomicStreamOpenerHandle}.
 */
public final class AtomicStreamOpener implements AutoCloseable {

    /** Default memory staging cap ({@code CTAI_DEFAULT_ATOMIC_STREAM_MAX_BYTES}, 64 MiB). */
    public static final long DEFAULT_MAX_OUTPUT_BYTES = Ctqc.DEFAULT_ATOMIC_STREAM_MAX_BYTES;

    private final CtqcJniBridge.AtomicStreamOpenerHandle handle;

    AtomicStreamOpener(CtqcJniBridge.AtomicStreamOpenerHandle handle) {
        this.handle = Objects.requireNonNull(handle, "handle");
    }

    /** Opens a new {@code AtomicStreamOpener} backed by a cached {@link ExpandedKemKey} and {@link ExpectedContext}. */
    public static AtomicStreamOpener openExpanded(
            Suite suite,
            Policy policy,
            ExpandedKemKey recipientDk,
            ExpectedContext expectedCtx,
            long maxOutputBytes) {
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(policy, "policy");
        Objects.requireNonNull(recipientDk, "recipientDk");
        Objects.requireNonNull(expectedCtx, "expectedCtx");
        CtqcJniBridge bridge = recipientDk.bridge();
        try {
            byte[] canonicalAad = bridge.encodeCanonicalContext(
                    expectedCtx.schemaKind(), expectedCtx.schemaVersion(), expectedCtx.rawEntries());
            return openExpanded(suite, policy, recipientDk, canonicalAad, maxOutputBytes);
        } catch (CtqcJniBridge.StatusException ex) {
            throw Ctqc.toCtaiException(ex, "ctai_context_encode_canonical");
        }
    }

    /** Opens a new {@code AtomicStreamOpener} using the default 64 MiB staging cap ({@code maxOutputBytes = 0}). */
    public static AtomicStreamOpener openExpanded(
            Suite suite,
            Policy policy,
            ExpandedKemKey recipientDk,
            ExpectedContext expectedCtx) {
        return openExpanded(suite, policy, recipientDk, expectedCtx, 0L);
    }

    /** Opens a new {@code AtomicStreamOpener} using pre-encoded canonical {@code CTAI-CTX-v1} AAD bytes. */
    public static AtomicStreamOpener openExpanded(
            Suite suite,
            Policy policy,
            ExpandedKemKey recipientDk,
            byte[] canonicalCtxAad,
            long maxOutputBytes) {
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(policy, "policy");
        Objects.requireNonNull(recipientDk, "recipientDk");
        Objects.requireNonNull(canonicalCtxAad, "canonicalCtxAad");
        try {
            CtqcJniBridge.AtomicStreamOpenerHandle h = recipientDk.bridge().atomicStreamOpenerNewExpanded(
                    suite.code(),
                    policy.preset().code(),
                    policy.minKeyEpoch(),
                    policy.requireSenderSignature(),
                    recipientDk.jniHandle(),
                    canonicalCtxAad,
                    maxOutputBytes);
            return new AtomicStreamOpener(h);
        } catch (CtqcJniBridge.StatusException ex) {
            throw Ctqc.toCtaiException(ex, "ctai_atomic_stream_opener_new_expanded");
        }
    }

    /** Opens a new {@code AtomicStreamOpener} using pre-encoded canonical AAD and the default 64 MiB staging cap. */
    public static AtomicStreamOpener openExpanded(
            Suite suite,
            Policy policy,
            ExpandedKemKey recipientDk,
            byte[] canonicalCtxAad) {
        return openExpanded(suite, policy, recipientDk, canonicalCtxAad, 0L);
    }

    /** Authenticates and stages the next sequential {@code 0x04 StreamChunk} frame. */
    public boolean pushChunk(byte[] chunk) {
        Objects.requireNonNull(chunk, "chunk");
        try {
            return handle.pushChunk(chunk);
        } catch (CtqcJniBridge.StatusException ex) {
            throw Ctqc.toCtaiException(ex, "ctai_atomic_stream_push_chunk");
        }
    }

    /** Verifies that the terminal {@code isFinal == true} chunk was authenticated and returns all staged plaintext. */
    public byte[] finishAndCommit() {
        try {
            return handle.finishAndCommit();
        } catch (CtqcJniBridge.StatusException ex) {
            throw Ctqc.toCtaiException(ex, "ctai_atomic_stream_finish_and_commit");
        }
    }

    /** Returns {@code true} if {@link #close()} has already released this handle. */
    public boolean isClosed() {
        return handle.isClosed();
    }

    /** Aborts and zeroizes any uncommitted staged plaintext and frees the native handle. Idempotent. */
    @Override
    public void close() {
        handle.close();
    }
}
