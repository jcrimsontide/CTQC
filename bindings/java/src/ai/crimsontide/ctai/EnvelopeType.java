package ai.crimsontide.ctai;

/**
 * Wire envelope type identifiers matching {@code CTAI_ENV_*} in {@code ctai.h}.
 */
public enum EnvelopeType {
    /** {@code 0x01}: Single-recipient sealed envelope (with optional inner StE signature). */
    SINGLE_RECIP((byte) 0x01),

    /** {@code 0x02}: Multi-recipient broadcast envelope. */
    MULTI_RECIP((byte) 0x02),

    /** {@code 0x03}: Standalone signed envelope (attached or detached). */
    SIGNED((byte) 0x03),

    /** {@code 0x04}: Stateful streaming AEAD chunk. */
    STREAM_CHUNK((byte) 0x04);

    private final byte code;

    EnvelopeType(byte code) {
        this.code = code;
    }

    /** Returns the 8-bit C ABI envelope type value ({@code uint8_t}). */
    public byte code() {
        return code;
    }

    /** Returns the unsigned 8-bit envelope type code as an {@code int}. */
    public int unsignedCode() {
        return Byte.toUnsignedInt(code);
    }

    /** Resolves an {@link EnvelopeType} from its 8-bit wire codepoint. */
    public static EnvelopeType fromCode(int code) {
        for (EnvelopeType type : values()) {
            if (type.unsignedCode() == code) {
                return type;
            }
        }
        throw new IllegalArgumentException(String.format("Unknown CTAI envelope type: 0x%02x", code));
    }
}
