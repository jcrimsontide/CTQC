package ai.crimsontide.ctai;

import java.lang.foreign.MemorySegment;
import java.lang.ref.Cleaner;
import java.lang.ref.Reference;
import java.util.Objects;
import java.util.concurrent.locks.StampedLock;

/**
 * Authenticated {@code 0x07 MerkleBatchSigned} root handle ({@code CtaiMerkleVerifiedRoot *})
 * produced by {@link Ctqc#merkleVerifyHeader(Suite, Policy, byte[], byte[], byte[])}.
 *
 * <p>Thread-safe for concurrent {@link #verifyItemProof(byte[], byte[])} calls under a shared
 * {@link StampedLock} read lock. Calling {@link #close()} acquires the write lock, waits for any
 * active verifications to finish, and releases the native handle exactly once. A {@link Cleaner}
 * fallback also frees the handle if it becomes phantom-reachable without {@link #close()}.
 */
public final class VerifiedMerkleRoot implements AutoCloseable {

    private final NativeBindings nativeBindings;
    private final MemorySegment handle;
    private final StampedLock lock = new StampedLock();
    private final Cleaner.Cleanable cleanable;
    private boolean closed;

    VerifiedMerkleRoot(NativeBindings nativeBindings, MemorySegment handle) {
        this.nativeBindings = Objects.requireNonNull(nativeBindings, "nativeBindings");
        if (handle == null || handle.address() == 0L) {
            throw new IllegalArgumentException("Native CtaiMerkleVerifiedRoot handle must not be null");
        }
        this.handle = handle;
        this.cleanable = CtaiCleaners.CLEANER.register(this, new VerifiedRootCleaner(nativeBindings, handle));
    }

    /**
     * Parses a canonical wire inclusion proof and verifies {@code message} against this
     * authenticated Merkle root in constant time ({@code O(log2 N)}).
     *
     * @param message   leaf message bytes (may be empty)
     * @param proofWire canonical wire inclusion proof returned by {@link MerkleBatch#extractProof(int)}
     * @throws CtaiException         with {@link CtaiException#ERR_AUTHENTICATION_FAILED} or
     *                               {@link CtaiException#ERR_MALFORMED_HEADER} on proof mismatch or corruption
     * @throws IllegalStateException if this verified root has already been closed
     */
    public void verifyItemProof(byte[] message, byte[] proofWire) {
        Objects.requireNonNull(message, "message");
        Objects.requireNonNull(proofWire, "proofWire");
        long stamp = lock.readLock();
        try {
            ensureOpen();
            nativeBindings.merkleVerifyItemProof(handle, message, proofWire);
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

    /** Releases the native {@code CtaiMerkleVerifiedRoot} handle. Idempotent. */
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
            throw new IllegalStateException("VerifiedMerkleRoot is closed");
        }
    }

    private static final class VerifiedRootCleaner implements Runnable {
        private final NativeBindings nativeBindings;
        private final MemorySegment handle;

        private VerifiedRootCleaner(NativeBindings nativeBindings, MemorySegment handle) {
            this.nativeBindings = nativeBindings;
            this.handle = handle;
        }

        @Override
        public void run() {
            nativeBindings.merkleVerifiedRootFree(handle);
        }
    }
}
