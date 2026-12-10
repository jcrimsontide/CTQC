package ai.crimsontide.ctai;

import java.lang.foreign.MemorySegment;
import java.lang.ref.Cleaner;
import java.lang.ref.Reference;
import java.util.Objects;
import java.util.concurrent.locks.StampedLock;

/**
 * Atomic complete-stream {@code 0x04 StreamChunk} opener handle ({@code CtaiAtomicStreamOpener *}).
 *
 * <p>Unlike {@link StreamOpener}, which yields plaintext chunk by chunk, {@code AtomicStreamOpener}
 * authenticates and stages every sequential chunk internally in native memory without revealing any
 * plaintext bytes until the terminal {@code isFinal == true} chunk is authenticated and the caller
 * invokes {@link #finishAndCommit()}. Any authentication error, truncation, staging-cap violation,
 * or {@link #close()} before commit immediately poisons the handle and cryptographically zeroizes
 * all staged bytes.
 *
 * <p>Thread-safe across platform and virtual threads via {@link StampedLock}. Implements
 * {@link AutoCloseable} with a {@link Cleaner} fallback so uncommitted staged plaintext and native
 * handles cannot be leaked.
 */
public final class AtomicStreamOpener implements AutoCloseable {

    /** Default memory staging cap ({@code CTAI_DEFAULT_ATOMIC_STREAM_MAX_BYTES}, 64 MiB). */
    public static final long DEFAULT_MAX_OUTPUT_BYTES = Ctqc.DEFAULT_ATOMIC_STREAM_MAX_BYTES;

    private final NativeBindings nativeBindings;
    private final MemorySegment handle;
    private final StampedLock lock = new StampedLock();
    private final Cleaner.Cleanable cleanable;
    private boolean closed;

    AtomicStreamOpener(NativeBindings nativeBindings, MemorySegment handle) {
        this.nativeBindings = Objects.requireNonNull(nativeBindings, "nativeBindings");
        if (handle == null || handle.address() == 0L) {
            throw new IllegalArgumentException("Native CtaiAtomicStreamOpener handle must not be null");
        }
        this.handle = handle;
        this.cleanable = CtaiCleaners.CLEANER.register(this, new AtomicOpenerCleaner(nativeBindings, handle));
    }

    /**
     * Opens a new {@code AtomicStreamOpener} backed by a cached {@link ExpandedKemKey} whose suite
     * matches {@code suite}, validated canonical {@link ExpectedContext}, and bounded in-memory
     * staging sink.
     *
     * <p>The native opener retains an internal reference-counted handle to {@code recipientDk}, so
     * {@code recipientDk} may safely be closed before pushing chunk 0.
     *
     * @param suite          cryptographic suite (must match {@code recipientDk.suite()})
     * @param policy         minimum security policy enforced on stream open ({@code requireSenderSignature} must be {@code false})
     * @param recipientDk    recipient's cached {@link ExpandedKemKey}
     * @param expectedCtx    required application context encoded canonically as {@code CTAI-CTX-v1}
     * @param maxOutputBytes staging memory cap in bytes ({@code 0} defaults to 64 MiB; values above 256 MiB are rejected with {@link CtaiException#ERR_INVALID_ARGUMENT})
     * @return new {@link AtomicStreamOpener} handle
     */
    public static AtomicStreamOpener openExpanded(
            Suite suite,
            Policy policy,
            ExpandedKemKey recipientDk,
            ExpectedContext expectedCtx,
            long maxOutputBytes) {
        Objects.requireNonNull(recipientDk, "recipientDk");
        Objects.requireNonNull(expectedCtx, "expectedCtx");
        NativeBindings bindings = recipientDk.nativeBindings();
        byte[] canonicalAad = bindings.contextEncodeCanonical(
                expectedCtx.schemaKind(), expectedCtx.schemaVersion(), expectedCtx.rawEntries());
        return bindings.atomicStreamOpenerNewExpanded(suite, policy, recipientDk, canonicalAad, maxOutputBytes);
    }

    /**
     * Opens a new {@code AtomicStreamOpener} using the default 64 MiB staging cap ({@code maxOutputBytes = 0}).
     */
    public static AtomicStreamOpener openExpanded(
            Suite suite,
            Policy policy,
            ExpandedKemKey recipientDk,
            ExpectedContext expectedCtx) {
        return openExpanded(suite, policy, recipientDk, expectedCtx, 0L);
    }

    /**
     * Opens a new {@code AtomicStreamOpener} using pre-encoded canonical {@code CTAI-CTX-v1} AAD
     * bytes (non-canonical raw AAD is rejected natively with {@link CtaiException#ERR_MALFORMED_HEADER}).
     */
    public static AtomicStreamOpener openExpanded(
            Suite suite,
            Policy policy,
            ExpandedKemKey recipientDk,
            byte[] canonicalCtxAad,
            long maxOutputBytes) {
        Objects.requireNonNull(recipientDk, "recipientDk");
        return recipientDk.nativeBindings().atomicStreamOpenerNewExpanded(
                suite, policy, recipientDk, canonicalCtxAad, maxOutputBytes);
    }

    /**
     * Opens a new {@code AtomicStreamOpener} using pre-encoded canonical {@code CTAI-CTX-v1} AAD
     * bytes and the default 64 MiB staging cap ({@code maxOutputBytes = 0}).
     */
    public static AtomicStreamOpener openExpanded(
            Suite suite,
            Policy policy,
            ExpandedKemKey recipientDk,
            byte[] canonicalCtxAad) {
        return openExpanded(suite, policy, recipientDk, canonicalCtxAad, 0L);
    }

    /**
     * Authenticates and stages the next sequential {@code 0x04 StreamChunk} frame, revealing zero
     * plaintext until {@link #finishAndCommit()}.
     *
     * <p>Any authentication, sequence, or cap failure immediately poisons this opener and wipes all
     * previously staged plaintext.
     *
     * @param chunk sealed wire chunk
     * @return {@code true} if the authenticated terminal ({@code isFinal}) chunk was processed,
     *         {@code false} otherwise
     */
    public boolean pushChunk(byte[] chunk) {
        Objects.requireNonNull(chunk, "chunk");
        long stamp = lock.writeLock();
        try {
            ensureOpen("AtomicStreamOpener.pushChunk");
            return nativeBindings.atomicStreamPushChunk(handle, chunk);
        } finally {
            Reference.reachabilityFence(this);
            lock.unlockWrite(stamp);
        }
    }

    /**
     * Verifies that the terminal {@code isFinal == true} chunk was authenticated and atomically
     * returns all staged plaintext bytes.
     *
     * <p>Calling before {@code isFinal == true}, after any error, or more than once throws
     * {@link CtaiException} with {@link CtaiException#ERR_STREAM_STATE_VIOLATION} and wipes all
     * staged bytes. Callers must still invoke {@link #close()} (e.g. via {@code try}-with-resources).
     *
     * @return complete verified plaintext bytes
     */
    public byte[] finishAndCommit() {
        long stamp = lock.writeLock();
        try {
            ensureOpen("AtomicStreamOpener.finishAndCommit");
            return nativeBindings.atomicStreamFinishAndCommit(handle);
        } finally {
            Reference.reachabilityFence(this);
            lock.unlockWrite(stamp);
        }
    }

    /** Returns {@code true} if {@link #close()} has already released this handle. */
    public boolean isClosed() {
        long stamp = lock.readLock();
        try {
            return closed;
        } finally {
            lock.unlockRead(stamp);
        }
    }

    /**
     * Aborts and cryptographically zeroizes any uncommitted staged plaintext and frees the native
     * handle. Idempotent.
     */
    @Override
    public void close() {
        long stamp = lock.writeLock();
        try {
            if (!closed) {
                closed = true;
                cleanable.clean();
            }
        } finally {
            lock.unlockWrite(stamp);
        }
    }

    private void ensureOpen(String operation) {
        if (closed) {
            int code = CtaiException.ERR_STREAM_STATE_VIOLATION;
            throw new CtaiException(code, nativeBindings.statusMessage(code), operation);
        }
    }

    private static final class AtomicOpenerCleaner implements Runnable {
        private final NativeBindings nativeBindings;
        private final MemorySegment handle;

        private AtomicOpenerCleaner(NativeBindings nativeBindings, MemorySegment handle) {
            this.nativeBindings = nativeBindings;
            this.handle = handle;
        }

        @Override
        public void run() {
            nativeBindings.atomicStreamOpenerFree(handle);
        }
    }
}
