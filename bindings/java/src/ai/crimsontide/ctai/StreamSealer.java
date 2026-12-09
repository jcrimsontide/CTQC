package ai.crimsontide.ctai;

import java.lang.foreign.MemorySegment;
import java.lang.ref.Cleaner;
import java.lang.ref.Reference;
import java.util.Objects;

/**
 * Stateful {@code 0x04 StreamChunk} sealer handle ({@code CtaiStreamSealer *}).
 *
 * <p>Implements {@link AutoCloseable}: calling {@link #close()} zeroizes internal stream key and
 * DRBG state in Rust and releases the native handle exactly once. A {@link Cleaner} fallback also
 * frees the native handle if the instance becomes phantom-reachable without {@link #close()}.
 */
public final class StreamSealer implements AutoCloseable {

    private final NativeBindings nativeBindings;
    private final MemorySegment handle;
    private final Object lock = new Object();
    private final Cleaner.Cleanable cleanable;
    private boolean closed;

    StreamSealer(NativeBindings nativeBindings, MemorySegment handle) {
        this.nativeBindings = Objects.requireNonNull(nativeBindings, "nativeBindings");
        if (handle == null || handle.address() == 0L) {
            throw new IllegalArgumentException("Native CtaiStreamSealer handle must not be null");
        }
        this.handle = handle;
        this.cleanable = CtaiCleaners.CLEANER.register(this, new SealerCleaner(nativeBindings, handle));
    }

    /**
     * Seals the next sequential chunk ({@code <= 16 MiB}).
     *
     * @param plaintext chunk payload bytes (may be empty)
     * @param isFinal   {@code true} on the terminal chunk; subsequent calls fail with {@link CtaiException#ERR_STREAM_STATE_VIOLATION}
     * @return authenticated wire {@code 0x04 StreamChunk} frame
     */
    public byte[] sealChunk(byte[] plaintext, boolean isFinal) {
        Objects.requireNonNull(plaintext, "plaintext");
        synchronized (lock) {
            ensureOpen("StreamSealer.sealChunk");
            try {
                return nativeBindings.streamSealerSealChunk(handle, plaintext, isFinal);
            } finally {
                Reference.reachabilityFence(this);
            }
        }
    }

    /**
     * Zero-allocation caller-buffer streaming chunk seal ({@code <= 16 MiB}).
     *
     * <p>Writes the authenticated {@code 0x04 StreamChunk} frame directly into {@code outBuf} and
     * returns the number of bytes written. If {@code outBuf.length} is too small, throws
     * {@link CtaiException} with {@link CtaiException#ERR_BUFFER_TOO_SMALL} while leaving stream
     * state unchanged so the caller can retry with a larger buffer.
     *
     * @param plaintext chunk payload bytes (may be empty)
     * @param isFinal   {@code true} on the terminal chunk; subsequent calls fail with {@link CtaiException#ERR_STREAM_STATE_VIOLATION}
     * @param outBuf    caller-owned destination buffer
     * @return number of sealed wire bytes written into {@code outBuf}
     */
    public int sealChunkInto(byte[] plaintext, boolean isFinal, byte[] outBuf) {
        Objects.requireNonNull(plaintext, "plaintext");
        Objects.requireNonNull(outBuf, "outBuf");
        synchronized (lock) {
            ensureOpen("StreamSealer.sealChunkInto");
            try {
                return nativeBindings.streamSealerSealChunkInto(handle, plaintext, isFinal, outBuf);
            } finally {
                Reference.reachabilityFence(this);
            }
        }
    }

    /** Returns {@code true} if {@link #close()} has already released this handle. */
    public boolean isClosed() {
        synchronized (lock) {
            return closed;
        }
    }

    /** Zeroizes internal Rust stream state and frees the native handle. Idempotent. */
    @Override
    public void close() {
        synchronized (lock) {
            if (!closed) {
                closed = true;
                cleanable.clean();
            }
        }
    }

    private void ensureOpen(String operation) {
        if (closed) {
            int code = CtaiException.ERR_STREAM_STATE_VIOLATION;
            throw new CtaiException(code, nativeBindings.statusMessage(code), operation);
        }
    }

    private static final class SealerCleaner implements Runnable {
        private final NativeBindings nativeBindings;
        private final MemorySegment handle;

        private SealerCleaner(NativeBindings nativeBindings, MemorySegment handle) {
            this.nativeBindings = nativeBindings;
            this.handle = handle;
        }

        @Override
        public void run() {
            nativeBindings.streamSealerFree(handle);
        }
    }
}
