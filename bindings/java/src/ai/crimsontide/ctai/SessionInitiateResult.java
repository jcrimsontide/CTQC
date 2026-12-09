package ai.crimsontide.ctai;

import java.util.Objects;

/**
 * Flight 1 output returned by {@link Ctqc#sessionInitiate(Suite, Policy, byte[], byte[])}.
 *
 * <p>Callers MUST close {@link #pending()} (for example in a {@code try}-with-resources block)
 * regardless of whether {@link SessionPending#finish(byte[])} succeeds or fails.
 *
 * @param pending     half-open initiator handshake handle awaiting the responder's {@code serverHello}
 * @param clientHello canonical {@code 0x05} Flight 1 wire bytes to send to the responder
 */
public record SessionInitiateResult(SessionPending pending, byte[] clientHello) {

    /** Validates non-null {@code pending} and {@code clientHello}. */
    public SessionInitiateResult {
        Objects.requireNonNull(pending, "pending");
        Objects.requireNonNull(clientHello, "clientHello");
    }
}
