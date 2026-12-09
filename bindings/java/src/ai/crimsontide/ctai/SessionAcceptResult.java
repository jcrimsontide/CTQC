package ai.crimsontide.ctai;

import java.util.Objects;

/**
 * Flight 2 output returned by {@link Ctqc#sessionAcceptExpanded(Suite, Policy, ExpandedKemKey, byte[], byte[])}.
 *
 * <p>Callers MUST close {@link #channel()} when the session finishes to zeroize and release
 * native session keys.
 *
 * @param channel     active responder {@code 0x05 SessionChannel} handle
 * @param serverHello canonical {@code 0x05} Flight 2 confirmation bytes to return to the initiator
 */
public record SessionAcceptResult(SessionChannel channel, byte[] serverHello) {

    /** Validates non-null {@code channel} and {@code serverHello}. */
    public SessionAcceptResult {
        Objects.requireNonNull(channel, "channel");
        Objects.requireNonNull(serverHello, "serverHello");
    }
}
