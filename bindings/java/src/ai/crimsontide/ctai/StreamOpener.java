package ai.crimsontide.ctai;

import java.lang.foreign.MemorySegment;
import java.lang.ref.Cleaner;
import java.lang.ref.Reference;
import java.util.Objects;

/**
 * Stateful {@code 0x04 StreamChunk} opener handle ({@code CtaiStreamOpener *}).
 *
 * <p>Callers should invoke {@link #finish()} after opening the terminal {@code isFinal} chunk to
 * confirm the stream was not silently truncated, and always invoke {@link #close()} to zeroize and
 * release native key material. A {@link Cleaner} fallback also frees the native handle if the
 * instance becomes phantom-reachable without {@link #close()}.
 */
public final class StreamOpener implements AutoCloseable {

    private final NativeBindings nativeBindings;
    private final MemorySegment handle;
    private final Object lock = new Object();
    private final Cleaner.Cleanable cleanable;
    private boolean closed;

    StreamOpener(NativeBindings nativeBindings, MemorySegment handle) {
        this.nativeBindings = Objects.requireNonNull(nativeBindings, "nativeBindings");
        if (handle == null || handle.address() == 0L) {
            throw new IllegalArgumentException("Native CtaiStreamOpener handle must not be null");
        }
        this.handle = handle;
        this.cleanable = CtaiCleaners.CLEANER.register(this, new OpenerCleaner(nativeBindings, handle));
    }

    /**
     * Authenticates and decrypts the next sequential {@code 0x04 StreamChunk} frame.
     *
     * @param chunk sealed wire chunk
     * @return decrypted plaintext bytes for this chunk
     */
    public byte[] openChunk(byte[] chunk) {
        Objects.requireNonNull(chunk, "chunk");
        synchronized (lock) {
            ensureOpen("StreamOpener.openChunk");
            try {
                return nativeBindings.streamOpenerOpenChunk(handle, chunk);
            } finally {
                Reference.reachabilityFence(this);
            }
        }
    }

    /**
     * Zero-allocation caller-buffer streaming chunk open.
     *
     * <p>Authenticates and decrypts the next sequential {@code 0x04 StreamChunk} frame directly
     * into {@code outBuf} and returns the number of plaintext bytes written. If {@code outBuf.length}
     * is too small, throws {@link CtaiException} with {@link CtaiException#ERR_BUFFER_TOO_SMALL}
     * while leaving stream state unchanged so the caller can retry with a larger buffer.
     *
     * @param chunk  sealed wire chunk
     * @param outBuf caller-owned destination buffer
     * @return number of decrypted plaintext bytes written into {@code outBuf}
     */
    public int openChunkInto(byte[] chunk, byte[] outBuf) {
        Objects.requireNonNull(chunk, "chunk");
        Objects.requireNonNull(outBuf, "outBuf");
        synchronized (lock) {
            ensureOpen("StreamOpener.openChunkInto");
            try {
                return nativeBindings.streamOpenerOpenChunkInto(handle, chunk, outBuf);
            } finally {
                Reference.reachabilityFence(this);
            }
        }
    }

    /**
     * Confirms that a terminal {@code isFinal} chunk was authenticated on this stream.
     *
     * @throws CtaiException with {@link CtaiException#ERR_STREAM_STATE_VIOLATION} if truncated
     */
    public void finish() {
        synchronized (lock) {
            ensureOpen("StreamOpener.finish");
            try {
                nativeBindings.streamOpenerFinish(handle);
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

    /** Zeroizes internal Rust stream key/seed state and frees the native handle. Idempotent. */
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

    private static final class OpenerCleaner implements Runnable {
        private final NativeBindings nativeBindings;
        private final MemorySegment handle;

        private OpenerCleaner(NativeBindings nativeBindings, MemorySegment handle) {
            this.nativeBindings = nativeBindings;
            this.handle = handle;
        }

        @Override
        public void run() {
            nativeBindings.streamOpenerFree(handle);
        }
    }
}
