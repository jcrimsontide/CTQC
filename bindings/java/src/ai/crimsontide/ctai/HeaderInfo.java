package ai.crimsontide.ctai;

import java.util.Objects;

/**
 * Parsed cleartext header metadata returned by {@link Ctqc#inspectHeader(byte[])}.
 *
 * <p>Note: header metadata is unauthenticated cleartext until the envelope is opened or verified.
 *
 * @param suite        wire cryptographic suite
 * @param envelopeType wire envelope type ({@code 0x01..0x04})
 * @param flags        unsigned 16-bit wire header flags
 * @param keyEpoch     wire-declared key rotation epoch ({@code uint32_t})
 */
public record HeaderInfo(Suite suite, EnvelopeType envelopeType, int flags, int keyEpoch) {

    /** Wire flag {@code 0x0000}: no signature flags set. */
    public static final int FLAG_NONE = 0x0000;

    /** Wire flag {@code 0x0001} ({@code CTAI_FLAG_DETACHED_SIG}): detached signature ({@code 0x03 Signed} only). */
    public static final int FLAG_DETACHED_SIG = 0x0001;

    /** Wire flag {@code 0x0004} ({@code CTAI_FLAG_ATTACHED_SIG}): Sign-then-Encrypt inner sender signature. */
    public static final int FLAG_ATTACHED_SIG = 0x0004;

    /** Validates non-null {@code suite} and {@code envelopeType}. */
    public HeaderInfo {
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(envelopeType, "envelopeType");
    }

    /** Returns {@code true} if {@link #FLAG_ATTACHED_SIG} is set in {@link #flags()}. */
    public boolean hasAttachedSignature() {
        return (flags & FLAG_ATTACHED_SIG) != 0;
    }

    /** Returns {@code true} if {@link #FLAG_DETACHED_SIG} is set in {@link #flags()}. */
    public boolean hasDetachedSignature() {
        return (flags & FLAG_DETACHED_SIG) != 0;
    }

    /** Returns the wire-declared 32-bit key rotation epoch as an unsigned {@code long} ({@code 0..4294967295}). */
    public long keyEpochUnsigned() {
        return Integer.toUnsignedLong(keyEpoch);
    }
}
