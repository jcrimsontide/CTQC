package ai.crimsontide.ctai;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;

/**
 * Immutable canonical application context ({@code CTAI-CTX-v1}) bound into envelope associated
 * data ({@code ext_aad}).
 *
 * <p>Application context is deterministically serialized into canonical binary TLV bytes via
 * {@code ctai_context_encode_canonical} and is never emitted in cleartext wire headers. Receivers
 * reconstruct {@code ExpectedContext} from trusted local application state (such as tenant ID,
 * application name, object ID, or RPC metadata) before opening envelopes, defeating cross-tenant
 * and cross-purpose ciphertext confusion.
 */
public final class ExpectedContext {

    /** Custom {@code CTAI-CTX-v1} schema kind ({@code CTAI_CTX_SCHEMA_CUSTOM}, requires {@code schemaVersion >= 1}). */
    public static final int SCHEMA_CUSTOM = Ctqc.CTX_SCHEMA_CUSTOM;

    /** Standard enterprise object-storage schema ({@code CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1}, {@code schemaVersion == 1}). */
    public static final int SCHEMA_STANDARD_OBJECT_V1 = Ctqc.CTX_SCHEMA_STANDARD_OBJECT_V1;

    /** Standard enterprise RPC schema ({@code CTAI_CTX_SCHEMA_STANDARD_RPC_V1}, {@code schemaVersion == 1}, mandatory expiry bound). */
    public static final int SCHEMA_STANDARD_RPC_V1 = Ctqc.CTX_SCHEMA_STANDARD_RPC_V1;

    private final int schemaKind;
    private final int schemaVersion;
    private final Map<String, byte[]> entries;

    private ExpectedContext(int schemaKind, int schemaVersion, Map<String, byte[]> defensiveEntries) {
        this.schemaKind = schemaKind;
        this.schemaVersion = schemaVersion;
        this.entries = Collections.unmodifiableMap(defensiveEntries);
    }

    /**
     * Creates an {@code ExpectedContext} targeting {@link #SCHEMA_STANDARD_OBJECT_V1}
     * ({@code schemaVersion = 1}).
     *
     * <p>Requires non-empty entries {@code tenant}, {@code application}, {@code purpose},
     * {@code record_type}, {@code object_id}, and {@code policy_version} upon canonical encoding.
     */
    public static ExpectedContext standardObjectV1(Map<String, byte[]> entries) {
        return new ExpectedContext(SCHEMA_STANDARD_OBJECT_V1, 1, copyByteEntries(entries));
    }

    /**
     * Creates an {@code ExpectedContext} targeting {@link #SCHEMA_STANDARD_OBJECT_V1}
     * ({@code schemaVersion = 1}) with UTF-8 string values.
     */
    public static ExpectedContext standardObjectV1Strings(Map<String, String> entries) {
        return new ExpectedContext(SCHEMA_STANDARD_OBJECT_V1, 1, copyStringEntries(entries));
    }

    /**
     * Creates an {@code ExpectedContext} targeting {@link #SCHEMA_STANDARD_RPC_V1}
     * ({@code schemaVersion = 1}).
     *
     * <p>Requires all standard object keys plus {@code message_id} and {@code expires_at_unix}
     * (8-byte big-endian {@code int64_t} or ASCII decimal {@code int64_t}) upon canonical encoding.
     */
    public static ExpectedContext standardRpcV1(Map<String, byte[]> entries) {
        return new ExpectedContext(SCHEMA_STANDARD_RPC_V1, 1, copyByteEntries(entries));
    }

    /**
     * Creates an {@code ExpectedContext} targeting {@link #SCHEMA_STANDARD_RPC_V1}
     * ({@code schemaVersion = 1}) with UTF-8 string values.
     */
    public static ExpectedContext standardRpcV1Strings(Map<String, String> entries) {
        return new ExpectedContext(SCHEMA_STANDARD_RPC_V1, 1, copyStringEntries(entries));
    }

    /**
     * Creates an {@code ExpectedContext} targeting {@link #SCHEMA_CUSTOM} with an explicit
     * caller-defined {@code schemaVersion} ({@code 1..=65535}).
     */
    public static ExpectedContext custom(int schemaVersion, Map<String, byte[]> entries) {
        return new ExpectedContext(SCHEMA_CUSTOM, schemaVersion, copyByteEntries(entries));
    }

    /**
     * Creates an {@code ExpectedContext} targeting {@link #SCHEMA_CUSTOM} with UTF-8 string values.
     */
    public static ExpectedContext customStrings(int schemaVersion, Map<String, String> entries) {
        return new ExpectedContext(SCHEMA_CUSTOM, schemaVersion, copyStringEntries(entries));
    }

    /**
     * Returns a new {@code ExpectedContext} with {@code key -> value} added or replaced.
     */
    public ExpectedContext with(String key, byte[] value) {
        Objects.requireNonNull(key, "key");
        Objects.requireNonNull(value, "value");
        TreeMap<String, byte[]> next = cloneInternalEntries(entries);
        next.put(key, value.clone());
        return new ExpectedContext(schemaKind, schemaVersion, next);
    }

    /**
     * Returns a new {@code ExpectedContext} with {@code key -> UTF-8(value)} added or replaced.
     */
    public ExpectedContext with(String key, String value) {
        Objects.requireNonNull(key, "key");
        Objects.requireNonNull(value, "value");
        return with(key, value.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Returns a new {@code ExpectedContext} with {@code expires_at_unix} encoded as an 8-byte
     * big-endian {@code int64_t}.
     */
    public ExpectedContext withExpiresAtUnix(long epochSeconds) {
        return with("expires_at_unix", encodeInt64Be(epochSeconds));
    }

    /**
     * Returns a new {@code ExpectedContext} with {@code not_before_unix} encoded as an 8-byte
     * big-endian {@code int64_t}.
     */
    public ExpectedContext withNotBeforeUnix(long epochSeconds) {
        return with("not_before_unix", encodeInt64Be(epochSeconds));
    }

    /** Returns the {@code CTAI_CTX_SCHEMA_*} schema kind identifier. */
    public int schemaKind() {
        return schemaKind;
    }

    /** Returns the schema version serialized into {@code CTAI-CTX-v1}. */
    public int schemaVersion() {
        return schemaVersion;
    }

    /** Returns a defensive copy of the value bound to {@code key}, or {@code null} if absent. */
    public byte[] get(String key) {
        Objects.requireNonNull(key, "key");
        byte[] val = entries.get(key);
        return val == null ? null : val.clone();
    }

    /** Returns an unmodifiable deep copy of all context entries. */
    public Map<String, byte[]> entries() {
        return Collections.unmodifiableMap(cloneInternalEntries(entries));
    }

    /** Returns the number of key/value entries in this context. */
    public int size() {
        return entries.size();
    }

    /** Returns {@code true} if this context has no entries. */
    public boolean isEmpty() {
        return entries.isEmpty();
    }

    /**
     * Validates this context against its schema via {@code ctai_context_encode_canonical} using
     * the default {@link Ctqc#load()} instance and returns the deterministic canonical
     * {@code CTAI-CTX-v1} binary TLV associated data.
     */
    public byte[] toCanonicalAad() {
        return toCanonicalAad(Ctqc.load());
    }

    /**
     * Validates this context against its schema via {@code ctai_context_encode_canonical} using
     * {@code ctqc} and returns the deterministic canonical {@code CTAI-CTX-v1} binary TLV
     * associated data.
     */
    public byte[] toCanonicalAad(Ctqc ctqc) {
        Objects.requireNonNull(ctqc, "ctqc");
        return ctqc.encodeCanonicalContext(schemaKind, schemaVersion, entries);
    }

    Map<String, byte[]> rawEntries() {
        return entries;
    }

    @Override
    public boolean equals(Object obj) {
        if (this == obj) {
            return true;
        }
        if (!(obj instanceof ExpectedContext other)) {
            return false;
        }
        if (schemaKind != other.schemaKind
                || schemaVersion != other.schemaVersion
                || entries.size() != other.entries.size()) {
            return false;
        }
        for (Map.Entry<String, byte[]> e : entries.entrySet()) {
            byte[] otherVal = other.entries.get(e.getKey());
            if (otherVal == null || !Arrays.equals(e.getValue(), otherVal)) {
                return false;
            }
        }
        return true;
    }

    @Override
    public int hashCode() {
        int h = 31 * schemaKind + schemaVersion;
        for (Map.Entry<String, byte[]> e : entries.entrySet()) {
            h = 31 * h + e.getKey().hashCode();
            h = 31 * h + Arrays.hashCode(e.getValue());
        }
        return h;
    }

    @Override
    public String toString() {
        return "ExpectedContext[schemaKind=" + schemaKind
                + ", schemaVersion=" + schemaVersion
                + ", keys=" + entries.keySet() + "]";
    }

    private static TreeMap<String, byte[]> copyByteEntries(Map<String, byte[]> source) {
        Objects.requireNonNull(source, "entries");
        TreeMap<String, byte[]> copy = new TreeMap<>();
        for (Map.Entry<String, byte[]> e : source.entrySet()) {
            Objects.requireNonNull(e, "entries element");
            String k = Objects.requireNonNull(e.getKey(), "entries key");
            byte[] v = Objects.requireNonNull(e.getValue(), "entries[" + k + "]");
            copy.put(k, v.clone());
        }
        return copy;
    }

    private static TreeMap<String, byte[]> copyStringEntries(Map<String, String> source) {
        Objects.requireNonNull(source, "entries");
        TreeMap<String, byte[]> copy = new TreeMap<>();
        for (Map.Entry<String, String> e : source.entrySet()) {
            Objects.requireNonNull(e, "entries element");
            String k = Objects.requireNonNull(e.getKey(), "entries key");
            String v = Objects.requireNonNull(e.getValue(), "entries[" + k + "]");
            copy.put(k, v.getBytes(StandardCharsets.UTF_8));
        }
        return copy;
    }

    private static TreeMap<String, byte[]> cloneInternalEntries(Map<String, byte[]> source) {
        TreeMap<String, byte[]> copy = new TreeMap<>();
        for (Map.Entry<String, byte[]> e : source.entrySet()) {
            copy.put(e.getKey(), e.getValue().clone());
        }
        return copy;
    }

    private static byte[] encodeInt64Be(long value) {
        return ByteBuffer.allocate(Long.BYTES).putLong(value).array();
    }
}
