package ai.crimsontide.ctai;

/**
 * Live session metadata snapshot returned by {@link SessionChannel#info()}.
 *
 * @param suiteId           unsigned 16-bit wire cryptographic suite identifier
 * @param pqRekeyEpoch      unsigned 32-bit post-quantum PCS rekey epoch ({@code 0} prior to first rekey)
 * @param txPhaseGeneration outbound symmetric {@code Key Phase} generation counter
 * @param rxPhaseGeneration inbound symmetric {@code Key Phase} generation counter
 */
public record SessionInfo(int suiteId, long pqRekeyEpoch, long txPhaseGeneration, long rxPhaseGeneration) {

    /** Resolves the corresponding {@link Suite} enum constant for {@link #suiteId()}. */
    public Suite suite() {
        return Suite.fromId(suiteId);
    }
}
