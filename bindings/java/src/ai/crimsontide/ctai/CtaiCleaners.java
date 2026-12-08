package ai.crimsontide.ctai;

import java.lang.ref.Cleaner;

/**
 * Shared {@link Cleaner} instance for fallback zeroization of unclosed keypair seeds
 * and release of unclosed native streaming handles.
 */
final class CtaiCleaners {

    static final Cleaner CLEANER = Cleaner.create();

    private CtaiCleaners() {
    }
}
