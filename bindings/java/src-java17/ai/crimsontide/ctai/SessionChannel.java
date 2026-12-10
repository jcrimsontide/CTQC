package ai.crimsontide.ctai;

/**
 * Java 17 / Java 21 LTS base API stub for {@code SessionChannel} (requires Java 22+ Panama FFM).
 */
public final class SessionChannel implements AutoCloseable {

    /** Minimum symmetric {@code Key Phase} frame rotation threshold ({@code CTAI_SESSION_KEY_PHASE_MIN}). */
    public static final long KEY_PHASE_MIN = Ctqc.SESSION_KEY_PHASE_MIN;

    /** Maximum symmetric {@code Key Phase} frame rotation threshold ({@code CTAI_SESSION_KEY_PHASE_MAX}). */
    public static final long KEY_PHASE_MAX = Ctqc.SESSION_KEY_PHASE_MAX;

    private static final String FFM_REQUIRED = "Requires Java 22+ Panama FFM runtime";

    SessionChannel() {
    }

    public void setKeyPhaseLimit(long limit) {
        throw new UnsupportedOperationException(FFM_REQUIRED);
    }

    public int frameWireLen(int plaintextLen) {
        throw new UnsupportedOperationException(FFM_REQUIRED);
    }

    public byte[] sealFrame(byte[] plaintext) {
        throw new UnsupportedOperationException(FFM_REQUIRED);
    }

    public int sealFrameInto(byte[] plaintext, byte[] outBuf, int outOffset, int outLen) {
        throw new UnsupportedOperationException(FFM_REQUIRED);
    }

    public int sealFrameInto(byte[] plaintext, byte[] outBuf) {
        throw new UnsupportedOperationException(FFM_REQUIRED);
    }

    public byte[] openFrame(byte[] frame) {
        throw new UnsupportedOperationException(FFM_REQUIRED);
    }

    public int openFrameInto(byte[] frame, byte[] outBuf, int outOffset, int outLen) {
        throw new UnsupportedOperationException(FFM_REQUIRED);
    }

    public int openFrameInto(byte[] frame, byte[] outBuf) {
        throw new UnsupportedOperationException(FFM_REQUIRED);
    }

    public SessionRekeyResult initiatePqRekey(Policy policy, byte[] peerEk) {
        throw new UnsupportedOperationException(FFM_REQUIRED);
    }

    public void applyPqRekeyExpanded(Policy policy, ExpandedKemKey ownDk, byte[] rekeyWire) {
        throw new UnsupportedOperationException(FFM_REQUIRED);
    }

    public void activatePqRekey(SessionPendingRekey pendingRekey) {
        throw new UnsupportedOperationException(FFM_REQUIRED);
    }

    public void cancelPendingPqRekey() {
        throw new UnsupportedOperationException(FFM_REQUIRED);
    }

    public SessionInfo info() {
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
