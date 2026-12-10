package ai.crimsontide.ctai;

import java.util.Objects;

/**
 * Java 17 / Java 21 LTS base implementation of {@code StreamSealer}, backed live by
 * {@link CtqcJniBridge.StreamSealerHandle}.
 */
public final class StreamSealer implements AutoCloseable {

    private static final String FFM_REQUIRED = "Requires Java 22+ Panama FFM runtime";

    private final CtqcJniBridge.StreamSealerHandle handle;

    StreamSealer(CtqcJniBridge.StreamSealerHandle handle) {
        this.handle = Objects.requireNonNull(handle, "handle");
    }

    /** Seals the next sequential {@code 0x04 StreamChunk} frame via the JNI bridge. */
    public byte[] sealChunk(byte[] plaintext, boolean isFinal) {
        Objects.requireNonNull(plaintext, "plaintext");
        try {
            return handle.sealChunk(plaintext, isFinal);
        } catch (CtqcJniBridge.StatusException ex) {
            throw Ctqc.toCtaiException(ex, "ctai_stream_sealer_seal_chunk");
        }
    }

    /** Zero-allocation caller-buffer chunk seal requires the Java 22+ Panama FFM runtime. */
    public int sealChunkInto(byte[] plaintext, boolean isFinal, byte[] outBuf) {
        throw new UnsupportedOperationException(FFM_REQUIRED);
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
