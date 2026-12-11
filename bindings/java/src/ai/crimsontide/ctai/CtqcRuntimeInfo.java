package ai.crimsontide.ctai;

/**
 * Runtime backend metadata for the CTQC JEP 238 Multi-Release JAR.
 *
 * <p>This Java 22+ version (packaged under {@code META-INF/versions/22/}) is selected
 * automatically on Java 22–25+ JVMs and reports the Panama Foreign Function &amp; Memory
 * ({@code java.lang.foreign}) backend, using {@code Linker.Option.critical(false)} strictly for
 * {@code O(1)} zero-allocation static-table metadata lookups ({@code ctai_version},
 * {@code ctai_status_message}) and safepoint-safe downcalls for all cryptographic and parsing
 * operations. On Java 17 and Java 21 LTS runtimes, the JAR resolves the base release-17 class
 * reporting the thin JNI bridge backend ({@code "jni-lts17"}).
 */
public final class CtqcRuntimeInfo {

    private CtqcRuntimeInfo() {
    }

    /** Returns the active native backend identifier ({@code "panama-ffm-22"} on Java 22+). */
    public static String backend() {
        return "panama-ffm-22";
    }

    /** Returns the compiled bytecode release target selected by the JVM ({@code 22} on Java 22+). */
    public static int javaReleaseTarget() {
        return 22;
    }

    /** Returns {@code true} on Java 22+ where {@code java.lang.foreign} Panama FFM is active. */
    public static boolean supportsPanamaFfm() {
        return true;
    }

    /**
     * Returns {@code true} on Java 22+ where {@code Linker.Option.critical(false)} downcalls are
     * enabled strictly for {@code O(1)} zero-allocation static-table metadata lookups
     * ({@code ctai_version} and {@code ctai_status_message}). All cryptographic, session, parsing,
     * and Merkle verification operations use ordinary safepoint-safe downcalls.
     */
    public static boolean supportsCriticalDowncalls() {
        return true;
    }

    /** Returns {@code true}: the Java 22+ Panama FFM backend supports the complete {@code ctqc.prod.v1} ({@code 0x01}–{@code 0x04}) surface. */
    public static boolean supportsProductionV1() {
        return true;
    }

    /** Returns {@code true}: single-recipient ({@code 0x01}) and multi-recipient ({@code 0x02}) envelopes are supported. */
    public static boolean supportsSingleAndMultiEnvelope() {
        return true;
    }

    /** Returns {@code true}: stateful ({@code StreamSealer}/{@code StreamOpener}) and atomic ({@code AtomicStreamOpener}) {@code 0x04} streaming are supported. */
    public static boolean supportsStreaming() {
        return true;
    }

    /** Returns {@code true}: {@code 0x05 SessionChannel} is supported on the Java 22+ Panama FFM runtime. */
    public static boolean supportsSessionChannel() {
        return true;
    }

    /** Returns {@code true}: {@code 0x07 MerkleBatchSigned} is supported on the Java 22+ Panama FFM runtime. */
    public static boolean supportsMerkleBatch() {
        return true;
    }

    /** Returns {@code true}: multi-core batch FFM ({@code openBatchExpanded}, {@code verifyBatch}) is supported on the Java 22+ Panama FFM runtime. */
    public static boolean supportsParallelBatch() {
        return true;
    }

    /** Returns the active JVM feature version ({@link Runtime.Version#feature()}). */
    public static int runtimeJavaFeatureVersion() {
        return Runtime.version().feature();
    }

    /** Returns a concise diagnostic summary of the active CTQC Java runtime backend and capabilities. */
    public static String summary() {
        return "backend=" + backend()
                + ", scope=full-ffm(0x01-0x07)"
                + ", javaReleaseTarget=" + javaReleaseTarget()
                + ", runtimeJava=" + runtimeJavaFeatureVersion()
                + ", supportsPanamaFfm=" + supportsPanamaFfm()
                + ", supportsCriticalDowncalls=" + supportsCriticalDowncalls()
                + ", supportsProductionV1=" + supportsProductionV1()
                + ", supportsSingleAndMultiEnvelope=" + supportsSingleAndMultiEnvelope()
                + ", supportsStreaming=" + supportsStreaming()
                + ", supportsSessionChannel=" + supportsSessionChannel()
                + ", supportsMerkleBatch=" + supportsMerkleBatch()
                + ", supportsParallelBatch=" + supportsParallelBatch();
    }
}
