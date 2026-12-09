package ai.crimsontide.ctai;

import java.lang.foreign.MemorySegment;
import java.lang.ref.Cleaner;
import java.lang.ref.Reference;
import java.util.Objects;
import java.util.concurrent.locks.StampedLock;

/**
 * Signed {@code 0x07 MerkleBatchSigned} batch handle ({@code CtaiMerkleBatch *}).
 *
 * <p>Thread-safe for concurrent {@link #headerWire()}, {@link #leafCount()}, and
 * {@link #extractProof(int)} calls under a shared {@link StampedLock} read lock. Calling
 * {@link #close()} acquires the write lock, waits for any in-flight native calls to finish,
 * cryptographically zeroizes the native leaf blinds, and frees the handle exactly once. A
 * {@link Cleaner} fallback also frees the handle if it becomes phantom-reachable without
 * {@link #close()}.
 */
public final class MerkleBatch implements AutoCloseable {

    /** Maximum number of leaves signed in a single {@code 0x07} batch ({@code CTAI_MAX_MERKLE_BATCH_LEAVES}). */
    public static final int MAX_LEAVES = Ctqc.MAX_MERKLE_BATCH_LEAVES;

    /** Maximum aggregate leaf byte length across a single {@code 0x07} batch ({@code CTAI_MAX_MERKLE_AGGREGATE_BYTES}). */
    public static final int MAX_AGGREGATE_BYTES = Ctqc.MAX_MERKLE_AGGREGATE_BYTES;

    private final NativeBindings nativeBindings;
    private final MemorySegment handle;
    private final StampedLock lock = new StampedLock();
    private final Cleaner.Cleanable cleanable;
    private boolean closed;

    MerkleBatch(NativeBindings nativeBindings, MemorySegment handle) {
        this.nativeBindings = Objects.requireNonNull(nativeBindings, "nativeBindings");
        if (handle == null || handle.address() == 0L) {
            throw new IllegalArgumentException("Native CtaiMerkleBatch handle must not be null");
        }
        this.handle = handle;
        this.cleanable = CtaiCleaners.CLEANER.register(this, new BatchCleaner(nativeBindings, handle));
    }

    /**
     * Copies the signed canonical {@code 0x07} wire header authenticating the Merkle root.
     *
     * @return canonical {@code 0x07} batch header wire bytes
     * @throws IllegalStateException if this batch has already been closed
     */
    public byte[] headerWire() {
        long stamp = lock.readLock();
        try {
            ensureOpen();
            return nativeBindings.merkleBatchHeader(handle);
        } finally {
            Reference.reachabilityFence(this);
            lock.unlockRead(stamp);
        }
    }

    /**
     * Returns the number of independent message leaves signed in this batch.
     *
     * @throws IllegalStateException if this batch has already been closed
     */
    public int leafCount() {
        long stamp = lock.readLock();
        try {
            ensureOpen();
            return nativeBindings.merkleBatchLeafCount(handle);
        } finally {
            Reference.reachabilityFence(this);
            lock.unlockRead(stamp);
        }
    }

    /**
     * Extracts the canonical {@code O(log2 N)} wire inclusion proof for {@code leafIndex}
     * ({@code 0 <= leafIndex < leafCount()}).
     *
     * @param leafIndex zero-based leaf index
     * @return canonical wire inclusion proof bytes
     * @throws CtaiException         with {@link CtaiException#ERR_INVALID_ARGUMENT} if {@code leafIndex} is out of range
     * @throws IllegalStateException if this batch has already been closed
     */
    public byte[] extractProof(int leafIndex) {
        long stamp = lock.readLock();
        try {
            ensureOpen();
            return nativeBindings.merkleBatchExtractProof(handle, leafIndex);
        } finally {
            Reference.reachabilityFence(this);
            lock.unlockRead(stamp);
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

    /** Zeroizes native leaf blinds and frees the native handle. Idempotent. */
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

    private void ensureOpen() {
        if (closed) {
            throw new IllegalStateException("MerkleBatch is closed and its native leaf blinds have been zeroized");
        }
    }

    private static final class BatchCleaner implements Runnable {
        private final NativeBindings nativeBindings;
        private final MemorySegment handle;

        private BatchCleaner(NativeBindings nativeBindings, MemorySegment handle) {
            this.nativeBindings = nativeBindings;
            this.handle = handle;
        }

        @Override
        public void run() {
            nativeBindings.merkleBatchFree(handle);
        }
    }
}
