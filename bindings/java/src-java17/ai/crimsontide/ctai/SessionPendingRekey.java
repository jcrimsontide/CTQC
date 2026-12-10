package ai.crimsontide.ctai;

/**
 * Java 17 / Java 21 LTS base API stub for {@code SessionPendingRekey} (requires Java 22+ Panama FFM).
 */
public final class SessionPendingRekey implements AutoCloseable {

    private static final String FFM_REQUIRED = "Requires Java 22+ Panama FFM runtime";

    SessionPendingRekey() {
    }

    public boolean isClosed() {
        throw new UnsupportedOperationException(FFM_REQUIRED);
    }

    @Override
    public void close() {
        throw new UnsupportedOperationException(FFM_REQUIRED);
    }
}
