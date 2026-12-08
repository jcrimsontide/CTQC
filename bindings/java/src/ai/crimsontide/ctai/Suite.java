package ai.crimsontide.ctai;

/**
 * Frozen {@code CTAI-PQ-ENV v1} cryptographic suite identifiers ({@code 0x0101..0x0301}).
 */
public enum Suite {
    /** {@code 0x0101}: X448 + ML-KEM-1024 + HQC-256 | ML-DSA-87 + SLH-DSA-256s | AES-256-GCM-SIV + RtC-384. */
    SOVEREIGN_MAX_HQC((short) 0x0101),

    /** {@code 0x0102} (Interim Default): X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE | ML-DSA-87 + SLH-DSA-256f | XChaCha20-SIV + RtC-384. */
    SOVEREIGN_MAX_FRODO((short) 0x0102),

    /** {@code 0x0103}: X25519 + ML-KEM-1024 + HQC-256 | ML-DSA-87 + Ed25519 | XChaCha20-Poly1305 + RtC-384 (Explicitly Non-MRAE). */
    SOVEREIGN_BALANCED((short) 0x0103),

    /** {@code 0x0112}: X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE | ML-DSA-87 + SLH-DSA-256f | AES-256-GCM-SIV + TurboSHAKE256 RtC-384. */
    SOVEREIGN_TURBO_MRAE((short) 0x0112),

    /** {@code 0x0113}: X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE | ML-DSA-87 + SLH-DSA-256f | XChaCha20-TurboSIV + TurboSHAKE256 RtC-384. */
    SOVEREIGN_TURBO_SW_MRAE((short) 0x0113),

    /** {@code 0x0114} (Opt-In Non-MRAE Stream): X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE | ML-DSA-87 + SLH-DSA-256f | AEGIS-256 + TurboSHAKE256 CTX-384. */
    SOVEREIGN_STREAM_AEGIS((short) 0x0114),

    /** {@code 0x0201}: IETF X-Wing (draft-11) | RFC 10073 ML-DSA-65 + Ed25519 | AES-256-GCM-SIV + RtC-384. */
    INTEROP_XWING((short) 0x0201),

    /** {@code 0x0301} (Opt-In): NSA CNSA 2.0 Strict — ML-KEM-1024 | ML-DSA-87 | AES-256-GCM (MultiRecip forbidden). */
    CNSA2_STRICT((short) 0x0301);

    /** Default sovereign suite identifier ({@code 0x0102}). */
    public static final Suite DEFAULT = SOVEREIGN_MAX_FRODO;

    private final short id;

    Suite(short id) {
        this.id = id;
    }

    /** Returns the 16-bit C ABI suite identifier ({@code uint16_t}). */
    public short id() {
        return id;
    }

    /** Returns the unsigned 16-bit suite codepoint as an {@code int}. */
    public int code() {
        return Short.toUnsignedInt(id);
    }

    /**
     * Returns {@code true} if this suite includes FrodoKEM-1344-SHAKE (and therefore supports
     * pre-caching the public Matrix A via {@link Ctqc#expandKemKeyCachedMatrixA}).
     */
    public boolean usesFrodoKem() {
        return switch (this) {
            case SOVEREIGN_MAX_FRODO, SOVEREIGN_TURBO_MRAE, SOVEREIGN_TURBO_SW_MRAE, SOVEREIGN_STREAM_AEGIS -> true;
            case SOVEREIGN_MAX_HQC, SOVEREIGN_BALANCED, INTEROP_XWING, CNSA2_STRICT -> false;
        };
    }

    /** Resolves a {@link Suite} from its 16-bit numeric identifier. */
    public static Suite fromId(int id) {
        for (Suite suite : values()) {
            if (suite.code() == id) {
                return suite;
            }
        }
        throw new IllegalArgumentException(String.format("Unknown CTAI suite identifier: 0x%04x", id));
    }
}
