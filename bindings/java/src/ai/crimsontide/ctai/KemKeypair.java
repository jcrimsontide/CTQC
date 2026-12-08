package ai.crimsontide.ctai;

import java.lang.ref.Cleaner;
import java.util.Arrays;
import java.util.Objects;

/**
 * Generated KEM keypair consisting of a 64-byte private seed and canonical wire encapsulation key.
 *
 * <p>Implements {@link AutoCloseable}: calling {@link #close()} overwrites the private {@code seed}
 * array with zeros via {@link Arrays#fill(byte[], byte)}. A {@link Cleaner} fallback also wipes the
 * seed array if the instance becomes phantom-reachable without {@link #close()}.
 */
public final class KemKeypair implements AutoCloseable {

    private final Suite suite;
    private final int epoch;
    private final byte[] seed;
    private final byte[] ek;
    private final Object lock = new Object();
    private final Cleaner.Cleanable cleanable;
    private boolean closed;

    KemKeypair(Suite suite, int epoch, byte[] seed, byte[] ek) {
        this.suite = Objects.requireNonNull(suite, "suite");
        if (epoch < 0) {
            throw new IllegalArgumentException("epoch must be non-negative: " + epoch);
        }
        this.epoch = epoch;
        if (seed == null || seed.length != Ctqc.SEED_BYTES) {
            throw new IllegalArgumentException("KEM seed must be " + Ctqc.SEED_BYTES + " bytes");
        }
        this.seed = seed;
        this.ek = Objects.requireNonNull(ek, "ek");
        this.cleanable = CtaiCleaners.CLEANER.register(this, new SeedWiper(this.seed));
    }

    /** Returns the cryptographic suite bound to this keypair. */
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

    /**
     * Returns the backing 64-byte private decapsulation seed.
     *
     * <p>The returned array is zeroized in-place when {@link #close()} is called.
     *
     * @throws IllegalStateException if this keypair has already been closed
     */
    public byte[] seed() {
        synchronized (lock) {
            if (closed) {
                throw new IllegalStateException("KemKeypair is closed and its private seed has been zeroized");
            }
            return seed;
        }
    }

    byte[] copySeedIfOpen() {
        synchronized (lock) {
            if (closed) {
                throw new IllegalStateException("KemKeypair is closed and its private seed has been zeroized");
            }
            return seed.clone();
        }
    }

    /** Returns a copy of the canonical wire encapsulation key ({@code EncapsulationKey}). */
    public byte[] ek() {
        return ek.clone();
    }

    /** Returns {@code true} if {@link #close()} has been invoked and the private seed is zeroized. */
    public boolean isClosed() {
        synchronized (lock) {
            return closed;
        }
    }

    /** Zeroizes the 64-byte private seed in place. Safe to call multiple times. */
    @Override
    public void close() {
        synchronized (lock) {
            if (!closed) {
                closed = true;
                cleanable.clean();
            }
        }
    }

    private static final class SeedWiper implements Runnable {
        private final byte[] seed;

        private SeedWiper(byte[] seed) {
            this.seed = seed;
        }

        @Override
        public void run() {
            Arrays.fill(seed, (byte) 0);
        }
    }
}
