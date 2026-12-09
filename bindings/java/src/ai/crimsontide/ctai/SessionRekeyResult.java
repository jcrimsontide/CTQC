package ai.crimsontide.ctai;

import java.util.Objects;

/**
 * Output of {@link SessionChannel#initiatePqRekey(Policy, byte[])} for initiator-owned async
 * Triple-Hedge PQ post-compromise security (PCS) rekeying.
 *
 * <p>Callers MUST close {@link #pendingRekey()} regardless of whether
 * {@link SessionChannel#activatePqRekey(SessionPendingRekey)} succeeds, fails, or is cancelled.
 *
 * @param pendingRekey pending local rekey handle to pass to {@link SessionChannel#activatePqRekey(SessionPendingRekey)}
 * @param rekeyWire    canonical {@code 0x05} PQ rekey control message to deliver to the responder
 */
public record SessionRekeyResult(SessionPendingRekey pendingRekey, byte[] rekeyWire) {

    /** Validates non-null {@code pendingRekey} and {@code rekeyWire}. */
    public SessionRekeyResult {
        Objects.requireNonNull(pendingRekey, "pendingRekey");
        Objects.requireNonNull(rekeyWire, "rekeyWire");
    }
}
