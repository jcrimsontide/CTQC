package ai.crimsontide.ctai;

import java.lang.foreign.MemorySegment;
import java.lang.ref.Cleaner;
import java.lang.ref.Reference;
import java.util.Objects;
import java.util.concurrent.locks.StampedLock;
import java.util.function.Consumer;

/**
 * Pending async Triple-Hedge PQ PCS rekey handle ({@code CtaiSessionPendingRekey *}) returned by
 * {@link SessionChannel#initiatePqRekey(Policy, byte[])}.
 *
 * <p>Implements {@link AutoCloseable} with a {@link Cleaner} fallback. Callers MUST ALWAYS invoke
 * {@link #close()} regardless of whether {@link SessionChannel#activatePqRekey(SessionPendingRekey)}
 * succeeds, fails, or is cancelled so the native shell is freed and any unconsumed rekey secret
 * material is cryptographically zeroized.
 */
public final class SessionPendingRekey implements AutoCloseable {

    private final NativeBindings nativeBindings;
    private final MemorySegment handle;
    private final StampedLock lock = new StampedLock();
    private final Cleaner.Cleanable cleanable;
    private boolean closed;

    SessionPendingRekey(NativeBindings nativeBindings, MemorySegment handle) {
        this.nativeBindings = Objects.requireNonNull(nativeBindings, "nativeBindings");
        if (handle == null || handle.address() == 0L) {
            throw new IllegalArgumentException("Native CtaiSessionPendingRekey handle must not be null");
        }
        this.handle = handle;
        this.cleanable = CtaiCleaners.CLEANER.register(this, new PendingRekeyCleaner(nativeBindings, handle));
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

    void withExclusiveHandle(String operation, Consumer<MemorySegment> action) {
        long stamp = lock.writeLock();
        try {
            if (closed) {
                int code = CtaiException.ERR_STREAM_STATE_VIOLATION;
                throw new CtaiException(code, nativeBindings.statusMessage(code), operation);
            }
            action.accept(handle);
        } finally {
            Reference.reachabilityFence(this);
            lock.unlockWrite(stamp);
        }
    }

    /** Zeroizes any unconsumed PQ rekey secrets and frees the native handle. Idempotent. */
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

    private static final class PendingRekeyCleaner implements Runnable {
        private final NativeBindings nativeBindings;
        private final MemorySegment handle;

        private PendingRekeyCleaner(NativeBindings nativeBindings, MemorySegment handle) {
            this.nativeBindings = nativeBindings;
            this.handle = handle;
        }

        @Override
        public void run() {
            nativeBindings.sessionPendingRekeyFree(handle);
        }
    }
}
