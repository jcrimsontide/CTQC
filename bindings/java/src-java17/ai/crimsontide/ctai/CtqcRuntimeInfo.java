package ai.crimsontide.ctai;

/**
 * Runtime backend metadata for the CTQC JEP 238 Multi-Release JAR.
 *
 * <p>This Java 17 base class is selected automatically on Java 17 and Java 21 LTS runtimes,
 * where {@code java.lang.foreign} Panama FFM is unavailable and applications use
 * {@link CtqcJniBridge} backed by the thin C99 JNI wrapper ({@code bindings/java/jni/ctai_jni.c}).
 * On Java 22–25+ JVMs, the Multi-Release JAR automatically resolves the overlaid
 * {@code META-INF/versions/22/} implementation reporting {@code "panama-ffm-22"}.
 */
public final class CtqcRuntimeInfo {

    private CtqcRuntimeInfo() {
    }

    /** Returns the active native backend identifier ({@code "jni-lts17"} on Java 17–21 LTS). */
    public static String backend() {
        return "jni-lts17";
    }

    /** Returns the compiled bytecode release target selected by the JVM ({@code 17} on Java 17–21 LTS). */
    public static int javaReleaseTarget() {
        return 17;
    }

    /** Returns {@code false} on Java 17–21 LTS where {@code java.lang.foreign} Panama FFM is not active. */
    public static boolean supportsPanamaFfm() {
        return false;
    }

    /** Returns {@code false} on Java 17–21 LTS where Panama FFM critical downcalls are unavailable. */
    public static boolean supportsCriticalDowncalls() {
        return false;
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
