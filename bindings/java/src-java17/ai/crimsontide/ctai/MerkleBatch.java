package ai.crimsontide.ctai;

/**
 * Java 17 / Java 21 LTS base API stub for {@code MerkleBatch} (requires Java 22+ Panama FFM).
 */
public final class MerkleBatch implements AutoCloseable {

    /** Maximum number of leaves signed in a single {@code 0x07} batch ({@code CTAI_MAX_MERKLE_BATCH_LEAVES}). */
    public static final int MAX_LEAVES = Ctqc.MAX_MERKLE_BATCH_LEAVES;

    /** Maximum aggregate leaf byte length across a single {@code 0x07} batch ({@code CTAI_MAX_MERKLE_AGGREGATE_BYTES}). */
    public static final int MAX_AGGREGATE_BYTES = Ctqc.MAX_MERKLE_AGGREGATE_BYTES;

    private static final String FFM_REQUIRED = "Requires Java 22+ Panama FFM runtime";

    MerkleBatch() {
    }

    public byte[] headerWire() {
        throw new UnsupportedOperationException(FFM_REQUIRED);
    }

    public int leafCount() {
        throw new UnsupportedOperationException(FFM_REQUIRED);
    }

    public byte[] extractProof(int leafIndex) {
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
