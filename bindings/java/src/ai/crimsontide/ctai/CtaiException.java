package ai.crimsontide.ctai;

import java.util.Optional;

/**
 * Unchecked exception thrown when a {@code ctai-ffi} native call returns a non-zero status code.
 */
public final class CtaiException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    /** {@code 0}: Operation succeeded. */
    public static final int OK = 0;
    /** {@code -1}: Cryptographic authentication or verification failed. */
    public static final int ERR_AUTHENTICATION_FAILED = -1;
    /** {@code -2}: Caller policy rejected the suite, recipient mode, or signature requirement. */
    public static final int ERR_POLICY_VIOLATION = -2;
    /** {@code -3}: Key epoch is older than {@code minKeyEpoch} or mismatches envelope epoch. */
    public static final int ERR_KEY_EPOCH_EXPIRED = -3;
    /** {@code -4}: Malformed wire header, unsupported version, invalid TLV, or trailing bytes. */
    public static final int ERR_MALFORMED_HEADER = -4;
    /** {@code -5}: Invalid key or seed byte length. */
    public static final int ERR_INVALID_KEY_LENGTH = -5;
    /** {@code -6}: Streaming sequence, post-final, truncation, or byte-limit violation. */
    public static final int ERR_STREAM_STATE_VIOLATION = -6;
    /** {@code -7}: OS entropy or DRBG failure. */
    public static final int ERR_ENTROPY_FAILURE = -7;
    /** {@code -8}: Computational fault detected during verify-after-sign or dual execution. */
    public static final int ERR_FAULT_DETECTED = -8;
    /** {@code -9}: Required pointer argument was {@code NULL}. */
    public static final int ERR_NULL_POINTER = -9;
    /** {@code -10}: Invalid scalar or enum argument. */
    public static final int ERR_INVALID_ARGUMENT = -10;
    /** {@code -11}: Unexpected Rust panic caught at the FFI boundary. */
    public static final int ERR_INTERNAL_PANIC = -11;
    /** {@code -12}: Caller-supplied output buffer is too small. */
    public static final int ERR_BUFFER_TOO_SMALL = -12;

    private final int statusCode;
    private final String statusMessage;
    private final long requiredLength;

    /** Creates a {@link CtaiException} with the C ABI status code and native message. */
    public CtaiException(int statusCode, String statusMessage) {
        this(statusCode, statusMessage, null, -1L);
    }

    /** Creates a {@link CtaiException} with an operation context label, C ABI status code, and native message. */
    public CtaiException(int statusCode, String statusMessage, String operation) {
        this(statusCode, statusMessage, operation, -1L);
    }

    /**
     * Creates a {@link CtaiException} with an operation context label, C ABI status code, native
     * message, and optional required output buffer length ({@code -1L} when not applicable).
     */
    public CtaiException(int statusCode, String statusMessage, String operation, long requiredLength) {
        super(formatMessage(operation, statusCode, statusMessage));
        this.statusCode = statusCode;
        this.statusMessage = statusMessage != null ? statusMessage : "";
        this.requiredLength = requiredLength;
    }

    private static String formatMessage(String operation, int statusCode, String statusMessage) {
        String msg = (statusMessage == null || statusMessage.isEmpty()) ? "unknown status code" : statusMessage;
        if (operation == null || operation.isEmpty()) {
            return msg + " (status " + statusCode + ")";
        }
        return operation + " failed: " + msg + " (status " + statusCode + ")";
    }

    /** Returns the raw C ABI status code ({@code int32_t}). */
    public int statusCode() {
        return statusCode;
    }

    /** Returns the human-readable native description returned by {@code ctai_status_message}. */
    public String statusMessage() {
        return statusMessage;
    }

    /**
     * Returns the exact required output buffer length in bytes when {@link #statusCode()} is
     * {@link #ERR_BUFFER_TOO_SMALL}, or {@code -1L} when not applicable.
     */
    public long requiredLength() {
        return requiredLength;
    }

    /** Returns the corresponding {@link Status} enum value if known. */
    public Optional<Status> status() {
        return Status.fromCode(statusCode);
    }
}
