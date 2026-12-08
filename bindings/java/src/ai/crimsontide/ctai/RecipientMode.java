package ai.crimsontide.ctai;

/**
 * Multi-recipient slot identification mode for {@code 0x02 MultiRecip} envelopes.
 */
public enum RecipientMode {
    /** {@code 0}: Emits unlinkable KMAC256 routing hints per recipient slot. */
    ROUTING_HINT(0),

    /** {@code 1}: Emits all-zero anonymous recipient tags ({@code 0x00^16}). */
    ANONYMOUS(1);

    private final int code;

    RecipientMode(int code) {
        this.code = code;
    }

    /** Returns the C ABI {@code uint32_t} mode code. */
    public int code() {
        return code;
    }

    /** Resolves a {@link RecipientMode} from its C ABI {@code uint32_t} code. */
    public static RecipientMode fromCode(int code) {
        for (RecipientMode mode : values()) {
            if (mode.code == code) {
                return mode;
            }
        }
        throw new IllegalArgumentException("Unknown CTAI recipient mode: " + code);
    }
}
