package ai.crimsontide.ctai;

import java.lang.foreign.MemorySegment;
import java.lang.ref.Cleaner;
import java.lang.ref.Reference;
import java.util.Objects;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.function.Function;

/**
 * Reusable, thread-safe pre-expanded KEM decapsulation key handle ({@code CtaiExpandedKemKey *}).
 *
 * <p>Multiple threads may concurrently invoke {@link Ctqc#openExpanded}, {@link Ctqc#multiOpenExpanded},
 * {@link Ctqc#streamOpenerNewExpanded}, and {@link Ctqc#openBatchExpanded} with the same instance
 * under a shared read lock. Calling {@link #close()} acquires the write lock, waits for any
 * in-flight native calls to finish, cryptographically zeroizes the Rust key material, and frees the
 * native handle exactly once. A {@link Cleaner} fallback also frees the native handle if the
 * instance becomes phantom-reachable without {@link #close()}.
 */
public final class ExpandedKemKey implements AutoCloseable {

    private final NativeBindings nativeBindings;
    private final Suite suite;
    private final int epoch;
    private final boolean cachedMatrixA;
    private final MemorySegment handle;
    private final ReentrantReadWriteLock rwLock = new ReentrantReadWriteLock();
    private final Cleaner.Cleanable cleanable;
    private boolean closed;

    ExpandedKemKey(
            NativeBindings nativeBindings,
            Suite suite,
            int epoch,
            boolean cachedMatrixA,
            MemorySegment handle) {
        this.nativeBindings = Objects.requireNonNull(nativeBindings, "nativeBindings");
        this.suite = Objects.requireNonNull(suite, "suite");
        if (epoch < 0) {
            throw new IllegalArgumentException("epoch must be non-negative: " + epoch);
        }
        if (handle == null || handle.address() == 0L) {
            throw new IllegalArgumentException("Native CtaiExpandedKemKey handle must not be null");
        }
        this.epoch = epoch;
        this.cachedMatrixA = cachedMatrixA && suite.usesFrodoKem();
        this.handle = handle;
        this.cleanable = CtaiCleaners.CLEANER.register(this, new ExpandedKemCleaner(nativeBindings, handle));
    }

    /** Returns the cryptographic suite bound to this expanded key. */
    public Suite suite() {
        return suite;
    }

    /** Returns the 32-bit key rotation epoch ({@code uint32_t}). */
    public int epoch() {
        return epoch;
    }

    /** Returns the 32-bit key rotation epoch as an unsigned {@code long} ({@code 0..4294967295}). */
    public long epochUnsigned() {
        return Integer.toUnsignedLong(epoch);
    }

    /**
     * Returns {@code true} if this key pre-cached the FrodoKEM-1344 public Matrix A
     * (applies to FrodoKEM suites where {@link Suite#usesFrodoKem()} is {@code true}
     * when expanded via {@link Ctqc#expandKemKeyCachedMatrixA}).
     */
    public boolean hasCachedMatrixA() {
        return cachedMatrixA;
    }

    /** Returns {@code true} if {@link #close()} has already released this handle. */
    public boolean isClosed() {
        ReentrantReadWriteLock.ReadLock readLock = rwLock.readLock();
        readLock.lock();
        try {
            return closed;
        } finally {
            readLock.unlock();
        }
    }

    NativeBindings nativeBindings() {
        return nativeBindings;
    }

    /**
     * Executes {@code action} with the live native handle held under the shared read lock.
     *
     * @throws IllegalStateException if this key has already been closed
     */
    <T> T withHandle(Function<MemorySegment, T> action) {
        ReentrantReadWriteLock.ReadLock readLock = rwLock.readLock();
        readLock.lock();
        try {
            if (closed) {
                throw new IllegalStateException(
                        "ExpandedKemKey is closed and its native key material has been zeroized");
            }
            return action.apply(handle);
        } finally {
            Reference.reachabilityFence(this);
            readLock.unlock();
        }
    }

    /**
     * Waits for any active concurrent operations to finish, zeroizes the expanded key material in
     * Rust, and releases the native handle. Idempotent.
     */
    @Override
    public void close() {
        ReentrantReadWriteLock.WriteLock writeLock = rwLock.writeLock();
        writeLock.lock();
        try {
            if (!closed) {
                closed = true;
                cleanable.clean();
            }
        } finally {
            writeLock.unlock();
        }
    }

    private static final class ExpandedKemCleaner implements Runnable {
        private final NativeBindings nativeBindings;
        private final MemorySegment handle;

        private ExpandedKemCleaner(NativeBindings nativeBindings, MemorySegment handle) {
            this.nativeBindings = nativeBindings;
            this.handle = handle;
        }

        @Override
        public void run() {
            nativeBindings.kemKeyFree(handle);
        }
    }
}
