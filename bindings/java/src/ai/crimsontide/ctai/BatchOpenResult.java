package ai.crimsontide.ctai;

import java.util.Optional;

/**
 * Per-item outcome returned by {@link Ctqc#openBatchExpanded}.
 *
 * @param statusCode raw C ABI status code ({@link CtaiException#OK} on success, negative error code on failure)
 * @param plaintext  decrypted plaintext bytes when {@code statusCode == 0} (may be a zero-length {@code byte[]}),
 *                   or {@code null} when authentication or policy verification failed
 */
public record BatchOpenResult(int statusCode, byte[] plaintext) {

    /** Returns {@code true} if this envelope opened and authenticated cleanly ({@code statusCode == 0}). */
    public boolean isOk() {
        return statusCode == CtaiException.OK;
    }

    /** Returns the corresponding {@link Status} enum value if known. */
    public Optional<Status> status() {
        return Status.fromCode(statusCode);
    }
}
