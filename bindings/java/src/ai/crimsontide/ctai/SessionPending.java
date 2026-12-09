package ai.crimsontide.ctai;

import java.lang.foreign.MemorySegment;
import java.lang.ref.Cleaner;
import java.lang.ref.Reference;
import java.util.Objects;
import java.util.concurrent.locks.StampedLock;

/**
 * Half-open {@code 0x05 SessionChannel} initiator handshake handle ({@code CtaiSessionPending *}).
 *
 * <p>Implements {@link AutoCloseable} with a {@link Cleaner} fallback. Callers MUST ALWAYS invoke
 * {@link #close()} regardless of whether {@link #finish(byte[])} succeeds or fails so the native
 * wrapper shell is released and any unconsumed handshake state is cryptographically zeroized.
 */
public final class SessionPending implements AutoCloseable {

    private final NativeBindings nativeBindings;
    private final MemorySegment handle;
    private final StampedLock lock = new StampedLock();
    private final Cleaner.Cleanable cleanable;
    private boolean closed;

    SessionPending(NativeBindings nativeBindings, MemorySegment handle) {
        this.nativeBindings = Objects.requireNonNull(nativeBindings, "nativeBindings");
        if (handle == null || handle.address() == 0L) {
            throw new IllegalArgumentException("Native CtaiSessionPending handle must not be null");
        }
        this.handle = handle;
        this.cleanable = CtaiCleaners.CLEANER.register(this, new PendingCleaner(nativeBindings, handle));
    }

    /**
     * Completes Flight 2 of the 1-RTT initiator handshake by authenticating {@code serverHello}
     * and returning the active bidirectional {@link SessionChannel}.
     *
     * <p>Consumes the internal pending handshake state; subsequent calls fail with
     * {@link CtaiException#ERR_STREAM_STATE_VIOLATION}. Callers must still invoke {@link #close()}
     * on this {@code SessionPending} instance.
     *
     * @param serverHello canonical {@code 0x05} Flight 2 confirmation bytes from the responder
     * @return active bidirectional initiator {@link SessionChannel}
     */
    public SessionChannel finish(byte[] serverHello) {
        Objects.requireNonNull(serverHello, "serverHello");
        long stamp = lock.writeLock();
        try {
            ensureOpen("SessionPending.finish");
            return nativeBindings.sessionFinishInitiator(handle, serverHello);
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

    /** Zeroizes any remaining native handshake state and frees the native handle. Idempotent. */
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

    private static final class PendingCleaner implements Runnable {
        private final NativeBindings nativeBindings;
        private final MemorySegment handle;

        private PendingCleaner(NativeBindings nativeBindings, MemorySegment handle) {
            this.nativeBindings = nativeBindings;
            this.handle = handle;
        }

        @Override
        public void run() {
            nativeBindings.sessionPendingFree(handle);
        }
    }
}
