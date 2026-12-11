package ai.crimsontide.ctai;

import java.util.Objects;

/**
 * Java 17 / Java 21 LTS base implementation of {@code StreamOpener}, backed live by
 * {@link CtqcJniBridge.StreamOpenerHandle}.
 */
public final class StreamOpener implements AutoCloseable {

    private static final String FFM_REQUIRED = "Requires Java 22+ Panama FFM runtime";

    private final CtqcJniBridge.StreamOpenerHandle handle;

    StreamOpener(CtqcJniBridge.StreamOpenerHandle handle) {
        this.handle = Objects.requireNonNull(handle, "handle");
    }

    /** Authenticates and decrypts the next sequential {@code 0x04 StreamChunk} frame via the JNI bridge. */
    public byte[] openChunk(byte[] chunk) {
        Objects.requireNonNull(chunk, "chunk");
        try {
            return handle.openChunk(chunk);
        } catch (CtqcJniBridge.StatusException ex) {
            throw Ctqc.toCtaiException(ex, "ctai_stream_opener_open_chunk");
        }
    }

    /** Zero-allocation caller-buffer chunk open requires the Java 22+ Panama FFM runtime. */
    public int openChunkInto(byte[] chunk, byte[] outBuf) {
        throw new UnsupportedOperationException(FFM_REQUIRED);
    }

    /** Confirms that a terminal {@code isFinal} chunk was authenticated on this stream. */
    public void finish() {
        try {
            handle.finish();
        } catch (CtqcJniBridge.StatusException ex) {
            throw Ctqc.toCtaiException(ex, "ctai_stream_opener_finish");
        }
    }

    /** Returns {@code true} if {@link #close()} has already released this handle. */
    public boolean isClosed() {
        return handle.isClosed();
    }

    /** Zeroizes internal Rust stream state and frees the native handle. Idempotent. */
    @Override
    public void close() {
        handle.close();
    }
}
