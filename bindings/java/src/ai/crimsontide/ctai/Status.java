package ai.crimsontide.ctai;

import java.util.Optional;

/**
 * Status codes matching {@code bindings/c/ctai.h} ({@code CTAI_OK} through {@code CTAI_ERR_BUFFER_TOO_SMALL}).
 */
public enum Status {
    /** {@code 0}: Operation succeeded. */
    OK(0),
    /** {@code -1}: Cryptographic authentication or verification failed. */
    AUTHENTICATION_FAILED(-1),
    /** {@code -2}: Caller policy rejected the suite, recipient mode, or signature requirement. */
    POLICY_VIOLATION(-2),
    /** {@code -3}: Key epoch is older than {@code minKeyEpoch} or mismatches envelope epoch. */
    KEY_EPOCH_EXPIRED(-3),
    /** {@code -4}: Malformed wire header, unsupported version, invalid TLV, or trailing bytes. */
    MALFORMED_HEADER(-4),
    /** {@code -5}: Invalid key or seed byte length. */
    INVALID_KEY_LENGTH(-5),
    /** {@code -6}: Streaming sequence, post-final, truncation, or byte-limit violation. */
    STREAM_STATE_VIOLATION(-6),
    /** {@code -7}: OS entropy or DRBG failure. */
    ENTROPY_FAILURE(-7),
    /** {@code -8}: Computational fault detected during verify-after-sign or dual execution. */
    FAULT_DETECTED(-8),
    /** {@code -9}: Required pointer argument was {@code NULL}. */
    NULL_POINTER(-9),
    /** {@code -10}: Invalid scalar or enum argument. */
    INVALID_ARGUMENT(-10),
    /** {@code -11}: Unexpected Rust panic caught at the FFI boundary. */
    INTERNAL_PANIC(-11),
    /** {@code -12}: Caller-supplied output buffer is too small. */
    BUFFER_TOO_SMALL(-12);

    private final int code;

    Status(int code) {
        this.code = code;
    }

    /** Returns the numeric C ABI status code ({@code int32_t}). */
    public int code() {
        return code;
    }

    /** Resolves a {@link Status} from its numeric C ABI code, if known. */
    public static Optional<Status> fromCode(int code) {
        for (Status status : values()) {
            if (status.code == code) {
                return Optional.of(status);
            }
        }
        return Optional.empty();
    }
}
