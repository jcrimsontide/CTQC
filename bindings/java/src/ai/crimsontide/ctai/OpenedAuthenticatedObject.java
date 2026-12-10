package ai.crimsontide.ctai;

import java.util.Objects;

/**
 * Verified plaintext and third-party verifiable {@code CTAI-RCPT-v1} Sign-then-Encrypt
 * non-repudiation receipt returned by
 * {@link Ctqc#openAuthenticatedObjectExpandedWithReceipt}.
 *
 * @param plaintext verified decrypted plaintext bytes
 * @param receipt   serialized {@code CTAI-RCPT-v1} Malone-Lee {@code StE} receipt verifiable by any
 *                  third party holding only the sender's public verifying key via
 *                  {@link Ctqc#verifySteReceipt}
 */
public record OpenedAuthenticatedObject(byte[] plaintext, byte[] receipt) {

    /** Validates non-null {@code plaintext} and {@code receipt}. */
    public OpenedAuthenticatedObject {
        Objects.requireNonNull(plaintext, "plaintext");
        Objects.requireNonNull(receipt, "receipt");
    }
}
