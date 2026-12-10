package ai.crimsontide.ctai;

/**
 * Java 17 / Java 21 LTS base API stub for {@code StreamOpener}.
 *
 * <p>Chunk-by-chunk {@code StreamOpener} requires Java 22+ Panama FFM. On Java 17–21 LTS, use
 * {@link AtomicStreamOpener} via the JNI bridge.
 */
public final class StreamOpener implements AutoCloseable {

    private static final String FFM_REQUIRED = "Requires Java 22+ Panama FFM runtime";

    StreamOpener() {
    }

    public byte[] openChunk(byte[] chunk) {
        throw new UnsupportedOperationException(FFM_REQUIRED);
    }

    public int openChunkInto(byte[] chunk, byte[] outBuf) {
        throw new UnsupportedOperationException(FFM_REQUIRED);
    }

    public void finish() {
        throw new UnsupportedOperationException(FFM_REQUIRED);
    }

    public boolean isClosed() {
        throw new UnsupportedOperationException(FFM_REQUIRED);
    }

    @Override
    public void close() {
        throw new UnsupportedOperationException(FFM_REQUIRED);
    }
}
