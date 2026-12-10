package ai.crimsontide.ctai;

/**
 * Runtime backend metadata for the CTQC JEP 238 Multi-Release JAR.
 *
 * <p>This Java 22+ version (packaged under {@code META-INF/versions/22/}) is selected
 * automatically on Java 22–25+ JVMs and reports the Panama Foreign Function &amp; Memory
 * ({@code java.lang.foreign}) fast-path backend with surgical {@code Linker.Option.critical(false)}
 * downcall support. On Java 17 and Java 21 LTS runtimes, the JAR resolves the base release-17
 * class reporting the thin JNI bridge backend ({@code "jni-lts17"}).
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
     * Returns {@code true} on Java 22+ where surgical {@code Linker.Option.critical(false)}
     * downcalls are enabled for guaranteed sub-50 us off-heap-only functions.
     */
    public static boolean supportsCriticalDowncalls() {
        return true;
    }

    /** Returns the active JVM feature version ({@link Runtime.Version#feature()}). */
    public static int runtimeJavaFeatureVersion() {
        return Runtime.version().feature();
    }

    /** Returns a concise diagnostic summary of the active CTQC Java runtime backend. */
    public static String summary() {
        return "backend=" + backend()
                + ", javaReleaseTarget=" + javaReleaseTarget()
                + ", runtimeJava=" + runtimeJavaFeatureVersion()
                + ", supportsPanamaFfm=" + supportsPanamaFfm()
                + ", supportsCriticalDowncalls=" + supportsCriticalDowncalls();
    }
}
