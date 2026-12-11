package ai.crimsontide.ctai;

import java.util.Objects;

/**
 * Symmetric minimum security policy enforced on both seal and open ({@code CtaiPolicy}).
 *
 * @param preset                 policy preset ({@code CTAI_POLICY_*})
 * @param minKeyEpoch            minimum accepted key rotation epoch ({@code uint32_t})
 * @param requireSenderSignature {@code true} to require an attached {@code StE} sender signature verified against a trusted key
 */
public record Policy(Preset preset, int minKeyEpoch, boolean requireSenderSignature) {

    /**
     * Policy preset identifiers matching {@code CTAI_POLICY_*} in {@code ctai.h}.
     */
    public enum Preset {
        /** {@code 0}: Interim default sovereign policy; accepts {@code 0x0102} and {@code 0x0101}. */
        SOVEREIGN_MAX(0),
        /** {@code 1}: Strict non-lattice PQ policy; accepts {@code 0x0101} only. */
        SOVEREIGN_MAX_NON_LATTICE(1),
        /** {@code 2}: Explicit IETF interop policy; accepts {@code 0x0201} (and stronger MRAE suites). */
        INTEROP_XWING(2),
        /** {@code 3}: Explicit NSA CNSA 2.0 opt-in policy; permits {@code 0x0301}. */
        CNSA2_STRICT_OPT_IN(3),
        /** {@code 4}: Explicit non-MRAE opt-in policy; permits {@code 0x0103}. */
        SOVEREIGN_BALANCED_NON_MRAE(4),
        /** {@code 5}: Explicit non-MRAE HFT streaming policy; permits {@code 0x0114} plus sovereign MRAE suites. */
        SOVEREIGN_STREAM_HFT(5),
        /** {@code 6}: Strict {@code ctqc.prod.v1} sovereign allowlist; accepts ONLY {@code 0x0102} over {@code 0x01}–{@code 0x04}. */
        PRODUCTION_V1_SOVEREIGN(6),
        /** {@code 7}: Strict {@code ctqc.prod.v1} compact allowlist; accepts ONLY {@code 0x0201} over {@code 0x01}–{@code 0x04}. */
        PRODUCTION_V1_COMPACT(7),
        /** {@code 8}: Strict {@code ctqc.prod.v1} allowlist; accepts ONLY {@code {0x0102, 0x0201}} over {@code 0x01}–{@code 0x04}. */
        PRODUCTION_V1_ANY(8);

        private final int code;

        Preset(int code) {
            this.code = code;
        }

        /** Returns the C ABI {@code uint32_t} preset value. */
        public int code() {
            return code;
        }

        /** Resolves a {@link Preset} from its C ABI {@code uint32_t} value. */
        public static Preset fromCode(int code) {
            for (Preset preset : values()) {
                if (preset.code == code) {
                    return preset;
                }
            }
            throw new IllegalArgumentException("Unknown CTAI policy preset: " + code);
        }
    }

    /** Default sovereign policy with epoch {@code 1} and {@code requireSenderSignature = false}. */
    public static final Policy SOVEREIGN_MAX = new Policy(Preset.SOVEREIGN_MAX, 1, false);

    /** Strict non-lattice policy with epoch {@code 1} and {@code requireSenderSignature = false}. */
    public static final Policy SOVEREIGN_MAX_NON_LATTICE = new Policy(Preset.SOVEREIGN_MAX_NON_LATTICE, 1, false);

    /** IETF X-Wing interop policy with epoch {@code 1} and {@code requireSenderSignature = false}. */
    public static final Policy INTEROP_XWING = new Policy(Preset.INTEROP_XWING, 1, false);

    /** NSA CNSA 2.0 opt-in policy with epoch {@code 1} and {@code requireSenderSignature = false}. */
    public static final Policy CNSA2_STRICT_OPT_IN = new Policy(Preset.CNSA2_STRICT_OPT_IN, 1, false);

    /** Sovereign balanced non-MRAE opt-in policy with epoch {@code 1} and {@code requireSenderSignature = false}. */
    public static final Policy SOVEREIGN_BALANCED_NON_MRAE = new Policy(Preset.SOVEREIGN_BALANCED_NON_MRAE, 1, false);

    /** Sovereign HFT streaming opt-in policy with epoch {@code 1} and {@code requireSenderSignature = false}. */
    public static final Policy SOVEREIGN_STREAM_HFT = new Policy(Preset.SOVEREIGN_STREAM_HFT, 1, false);

    /** Strict {@code ctqc.prod.v1} sovereign allowlist ({@code 0x0102} only, {@code 0x01}–{@code 0x04}) with epoch {@code 1} and {@code requireSenderSignature = false}. */
    public static final Policy PRODUCTION_V1_SOVEREIGN = new Policy(Preset.PRODUCTION_V1_SOVEREIGN, 1, false);

    /** Strict {@code ctqc.prod.v1} compact allowlist ({@code 0x0201} only, {@code 0x01}–{@code 0x04}) with epoch {@code 1} and {@code requireSenderSignature = false}. */
    public static final Policy PRODUCTION_V1_COMPACT = new Policy(Preset.PRODUCTION_V1_COMPACT, 1, false);

    /** Strict {@code ctqc.prod.v1} allowlist ({@code {0x0102, 0x0201}} only, {@code 0x01}–{@code 0x04}) with epoch {@code 1} and {@code requireSenderSignature = false}. */
    public static final Policy PRODUCTION_V1_ANY = new Policy(Preset.PRODUCTION_V1_ANY, 1, false);

    /** Recommended default {@code ctqc.prod.v1} production policy ({@link #PRODUCTION_V1_SOVEREIGN}: {@code 0x0102} only, {@code 0x01}–{@code 0x04}). */
    public static final Policy PRODUCTION_V1_DEFAULT = PRODUCTION_V1_SOVEREIGN;

    /**
     * Alias for {@link #SOVEREIGN_MAX} retained for legacy and experimental ({@code 0x05}/{@code 0x07}) compatibility.
     *
     * <p>New production deployments targeting the {@code ctqc.prod.v1} profile should prefer
     * {@link #PRODUCTION_V1_DEFAULT} ({@link #PRODUCTION_V1_SOVEREIGN}) or
     * {@link #productionV1Sovereign(int, boolean)}.
     */
    public static final Policy DEFAULT = SOVEREIGN_MAX;

    /** Validates non-null {@code preset} and non-negative {@code minKeyEpoch}. */
    public Policy {
        Objects.requireNonNull(preset, "preset");
        if (minKeyEpoch < 0) {
            throw new IllegalArgumentException("minKeyEpoch must be non-negative: " + minKeyEpoch);
        }
    }

    /** Creates a {@link Policy} for {@code preset} with {@code minKeyEpoch = 1} and {@code requireSenderSignature = false}. */
    public static Policy of(Preset preset) {
        return new Policy(preset, 1, false);
    }

    /** Creates a {@link Policy} with all fields specified. */
    public static Policy of(Preset preset, int minKeyEpoch, boolean requireSenderSignature) {
        return new Policy(preset, minKeyEpoch, requireSenderSignature);
    }

    /** Returns {@link #SOVEREIGN_MAX}. */
    public static Policy sovereignMax() {
        return SOVEREIGN_MAX;
    }

    /** Creates a {@link Preset#SOVEREIGN_MAX} policy with explicit epoch and signature enforcement. */
    public static Policy sovereignMax(int minKeyEpoch, boolean requireSenderSignature) {
        return new Policy(Preset.SOVEREIGN_MAX, minKeyEpoch, requireSenderSignature);
    }

    /** Returns {@link #SOVEREIGN_MAX_NON_LATTICE}. */
    public static Policy sovereignMaxNonLattice() {
        return SOVEREIGN_MAX_NON_LATTICE;
    }

    /** Creates a {@link Preset#SOVEREIGN_MAX_NON_LATTICE} policy with explicit epoch and signature enforcement. */
    public static Policy sovereignMaxNonLattice(int minKeyEpoch, boolean requireSenderSignature) {
        return new Policy(Preset.SOVEREIGN_MAX_NON_LATTICE, minKeyEpoch, requireSenderSignature);
    }

    /** Returns {@link #INTEROP_XWING}. */
    public static Policy interopXwing() {
        return INTEROP_XWING;
    }

    /** Creates a {@link Preset#INTEROP_XWING} policy with explicit epoch and signature enforcement. */
    public static Policy interopXwing(int minKeyEpoch, boolean requireSenderSignature) {
        return new Policy(Preset.INTEROP_XWING, minKeyEpoch, requireSenderSignature);
    }

    /** Returns {@link #CNSA2_STRICT_OPT_IN}. */
    public static Policy cnsa2StrictOptIn() {
        return CNSA2_STRICT_OPT_IN;
    }

    /** Creates a {@link Preset#CNSA2_STRICT_OPT_IN} policy with explicit epoch and signature enforcement. */
    public static Policy cnsa2StrictOptIn(int minKeyEpoch, boolean requireSenderSignature) {
        return new Policy(Preset.CNSA2_STRICT_OPT_IN, minKeyEpoch, requireSenderSignature);
    }

    /** Returns {@link #SOVEREIGN_BALANCED_NON_MRAE}. */
    public static Policy sovereignBalancedNonMrae() {
        return SOVEREIGN_BALANCED_NON_MRAE;
    }

    /** Creates a {@link Preset#SOVEREIGN_BALANCED_NON_MRAE} policy with explicit epoch and signature enforcement. */
    public static Policy sovereignBalancedNonMrae(int minKeyEpoch, boolean requireSenderSignature) {
        return new Policy(Preset.SOVEREIGN_BALANCED_NON_MRAE, minKeyEpoch, requireSenderSignature);
    }

    /** Returns {@link #SOVEREIGN_STREAM_HFT}. */
    public static Policy sovereignStreamHft() {
        return SOVEREIGN_STREAM_HFT;
    }

    /** Creates a {@link Preset#SOVEREIGN_STREAM_HFT} policy with explicit epoch and signature enforcement. */
    public static Policy sovereignStreamHft(int minKeyEpoch, boolean requireSenderSignature) {
        return new Policy(Preset.SOVEREIGN_STREAM_HFT, minKeyEpoch, requireSenderSignature);
    }

    /** Returns {@link #PRODUCTION_V1_SOVEREIGN}. */
    public static Policy productionV1Sovereign() {
        return PRODUCTION_V1_SOVEREIGN;
    }

    /** Creates a {@link Preset#PRODUCTION_V1_SOVEREIGN} policy with explicit epoch and signature enforcement. */
    public static Policy productionV1Sovereign(int minKeyEpoch, boolean requireSenderSignature) {
        return new Policy(Preset.PRODUCTION_V1_SOVEREIGN, minKeyEpoch, requireSenderSignature);
    }

    /** Returns {@link #PRODUCTION_V1_COMPACT}. */
    public static Policy productionV1Compact() {
        return PRODUCTION_V1_COMPACT;
    }

    /** Creates a {@link Preset#PRODUCTION_V1_COMPACT} policy with explicit epoch and signature enforcement. */
    public static Policy productionV1Compact(int minKeyEpoch, boolean requireSenderSignature) {
        return new Policy(Preset.PRODUCTION_V1_COMPACT, minKeyEpoch, requireSenderSignature);
    }

    /** Returns {@link #PRODUCTION_V1_ANY}. */
    public static Policy productionV1Any() {
        return PRODUCTION_V1_ANY;
    }

    /** Creates a {@link Preset#PRODUCTION_V1_ANY} policy with explicit epoch and signature enforcement. */
    public static Policy productionV1Any(int minKeyEpoch, boolean requireSenderSignature) {
        return new Policy(Preset.PRODUCTION_V1_ANY, minKeyEpoch, requireSenderSignature);
    }

    /** Returns a copy of this policy with an updated {@code minKeyEpoch}. */
    public Policy withMinKeyEpoch(int minKeyEpoch) {
        return new Policy(preset, minKeyEpoch, requireSenderSignature);
    }

    /** Returns a copy of this policy with an updated {@code requireSenderSignature} flag. */
    public Policy withRequireSenderSignature(boolean requireSenderSignature) {
        return new Policy(preset, minKeyEpoch, requireSenderSignature);
    }
}
