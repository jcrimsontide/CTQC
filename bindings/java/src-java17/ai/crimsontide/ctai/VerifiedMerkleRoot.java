package ai.crimsontide.ctai;

/**
 * Java 17 / Java 21 LTS base API stub for {@code VerifiedMerkleRoot} (requires Java 22+ Panama FFM).
 */
public final class VerifiedMerkleRoot implements AutoCloseable {

    private static final String FFM_REQUIRED = "Requires Java 22+ Panama FFM runtime";

    VerifiedMerkleRoot() {
    }

    public void verifyItemProof(byte[] message, byte[] proofWire) {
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
