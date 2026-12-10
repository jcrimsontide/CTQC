package ai.crimsontide.ctai;

import java.util.Objects;

/**
 * Java 17 / Java 21 LTS base implementation of {@code PreparedSigKey}, backed live by
 * {@link CtqcJniBridge.PreparedSigKeyHandle}.
 */
public final class PreparedSigKey implements AutoCloseable {

    private final Suite suite;
    private final int epoch;
    private final CtqcJniBridge.PreparedSigKeyHandle handle;

    PreparedSigKey(
            Suite suite,
            int epoch,
            CtqcJniBridge.PreparedSigKeyHandle handle) {
        this.suite = Objects.requireNonNull(suite, "suite");
        if (epoch < 0) {
            throw new IllegalArgumentException("epoch must be non-negative: " + epoch);
        }
        this.epoch = epoch;
        this.handle = Objects.requireNonNull(handle, "handle");
    }

    /** Returns the cryptographic suite bound to this prepared signing key. */
    public Suite suite() {
        return suite;
    }

    /** Returns the 32-bit key rotation epoch ({@code uint32_t}). */
    public int epoch() {
        return epoch;
    }

    /** Returns the 32-bit key rotation epoch as an unsigned {@code long} ({@code 0..4294967295}). */
    public long epochUnsigned() {
        return Integer.toUnsignedLong(epoch);
    }

    /** Returns {@code true} if {@link #close()} has already released this handle. */
    public boolean isClosed() {
        return handle.isClosed();
    }

    CtqcJniBridge.PreparedSigKeyHandle jniHandle() {
        return handle;
    }

    /** Waits for in-flight calls to finish, zeroizes key material, and frees the native handle. */
    @Override
    public void close() {
        handle.close();
    }
}
