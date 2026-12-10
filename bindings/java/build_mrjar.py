#!/usr/bin/env python3
"""Zero-dependency JEP 238 Multi-Release JAR builder and verifier for CTQC Java bindings.

Compiles:
  1. Java 17 base layer (the 17 shared Java 17-compatible classes in `bindings/java/src/`
     plus all Java 17 JNI base classes in `bindings/java/src-java17/`) with
     `javac --release 17 -Xlint:all -Werror` (bytecode major version 61)
  2. Java 22+ Panama FFM overlay (ONLY `NativeBindings.java` + the 12 version-overridden
     public classes in `bindings/java/src/`) with
     `javac --release 22 -Xlint:all -Werror -cp <base17_dir>` (bytecode major version 66)

Packages a JEP 238 Multi-Release JAR at `target/ctqc-mrjar.jar` with:
  - `META-INF/MANIFEST.MF` declaring `Multi-Release: true` and `Enable-Native-Access: ALL-UNNAMED`
  - All shared and Java 17 base classes (major 61) at JAR root
  - ONLY the 13 Java 22 Panama FFM overlay classes (major 66) under `META-INF/versions/22/`

Hard validation gates:
  - Runs `jar --validate --file <output_jar>` and fails immediately on any non-zero exit
    code or validation error output.
  - Verifies zero duplicate shared base classes under `META-INF/versions/22/`.
  - Runs a live JVM smoke test confirming JEP 238 lookup and live Panama FFM crypto roundtrip.
"""

from __future__ import annotations

import argparse
import os
import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile

JAVA17_MAJOR_VERSION = 61
JAVA22_MAJOR_VERSION = 66
DEFAULT_VERSION = "0.2.0-alpha.1"
REPRODUCIBLE_ZIP_TIME = (2026, 1, 1, 0, 0, 0)

# Strictly the 13 Java 22+ Panama FFM overlay sources in bindings/java/src/ai/crimsontide/ctai/.
# Every remaining pure-Java 17-compatible source in src/ is compiled once into the base JAR root.
JAVA22_OVERLAY_SOURCES = frozenset({
    "NativeBindings.java",
    "CtqcRuntimeInfo.java",
    "Ctqc.java",
    "ExpandedKemKey.java",
    "PreparedSigKey.java",
    "StreamSealer.java",
    "AtomicStreamOpener.java",
    "StreamOpener.java",
    "MerkleBatch.java",
    "VerifiedMerkleRoot.java",
    "SessionChannel.java",
    "SessionPending.java",
    "SessionPendingRekey.java",
})

SMOKE_TEST_SOURCE = r"""
import ai.crimsontide.ctai.Ctqc;
import ai.crimsontide.ctai.CtqcRuntimeInfo;
import ai.crimsontide.ctai.EnvelopeType;
import ai.crimsontide.ctai.HeaderInfo;
import ai.crimsontide.ctai.KemKeypair;
import ai.crimsontide.ctai.Policy;
import ai.crimsontide.ctai.Suite;

import java.io.InputStream;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.zip.ZipFile;

public final class MrJarSmokeTest {
    private static int readClassMajor(JarFile jf, JarEntry entry) throws Exception {
        try (InputStream in = jf.getInputStream(entry)) {
            byte[] hdr = in.readNBytes(8);
            if (hdr.length < 8
                    || (hdr[0] & 0xFF) != 0xCA
                    || (hdr[1] & 0xFF) != 0xFE
                    || (hdr[2] & 0xFF) != 0xBA
                    || (hdr[3] & 0xFF) != 0xBE) {
                throw new AssertionError("Invalid classfile header for " + entry.getRealName());
            }
            return ((hdr[6] & 0xFF) << 8) | (hdr[7] & 0xFF);
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            throw new IllegalArgumentException("Usage: MrJarSmokeTest <mrjarPath> <base17Dir>");
        }
        Path jarPath = Path.of(args[0]);
        Path base17Dir = Path.of(args[1]);

        // 1. Live JVM resolution on Java 22-25+ MUST pick META-INF/versions/22/
        String backend = CtqcRuntimeInfo.backend();
        int target = CtqcRuntimeInfo.javaReleaseTarget();
        boolean ffm = CtqcRuntimeInfo.supportsPanamaFfm();
        boolean critical = CtqcRuntimeInfo.supportsCriticalDowncalls();

        if (!"panama-ffm-22".equals(backend) || target != 22 || !ffm || !critical) {
            throw new AssertionError("Unexpected MR-JAR runtime info: " + CtqcRuntimeInfo.summary());
        }
        if (EnvelopeType.fromCode(0x08) != EnvelopeType.SEEKABLE_ARCHIVE) {
            throw new AssertionError("Missing EnvelopeType.SEEKABLE_ARCHIVE (0x08) in MR-JAR");
        }
        System.out.println("[MR-JAR] Live JVM resolution: " + CtqcRuntimeInfo.summary());

        // 2. Verify JarFile JEP 238 versioned resolution for Java 17 vs Java 22
        String infoEntryName = "ai/crimsontide/ctai/CtqcRuntimeInfo.class";
        String sharedEntryName = "ai/crimsontide/ctai/EnvelopeType.class";
        try (JarFile jf17 = new JarFile(jarPath.toFile(), false, ZipFile.OPEN_READ, Runtime.Version.parse("17"))) {
            if (!jf17.isMultiRelease()) {
                throw new AssertionError("JarFile.isMultiRelease() returned false");
            }
            JarEntry e17 = jf17.getJarEntry(infoEntryName);
            if (e17 == null || !infoEntryName.equals(e17.getRealName())) {
                throw new AssertionError("Expected Java 17 base entry, got: " + (e17 == null ? "null" : e17.getRealName()));
            }
            int major17 = readClassMajor(jf17, e17);
            if (major17 != 61) {
                throw new AssertionError("Expected major version 61 for base class, got " + major17);
            }
            JarEntry shared17 = jf17.getJarEntry(sharedEntryName);
            if (shared17 == null || !sharedEntryName.equals(shared17.getRealName())
                    || readClassMajor(jf17, shared17) != 61) {
                throw new AssertionError("Shared EnvelopeType must live only at base root (major 61)");
            }
        }
        try (JarFile jf22 = new JarFile(jarPath.toFile(), false, ZipFile.OPEN_READ, Runtime.Version.parse("22"))) {
            JarEntry e22 = jf22.getJarEntry(infoEntryName);
            String expected22 = "META-INF/versions/22/" + infoEntryName;
            if (e22 == null || !expected22.equals(e22.getRealName())) {
                throw new AssertionError("Expected Java 22 overlay entry, got: " + (e22 == null ? "null" : e22.getRealName()));
            }
            int major22 = readClassMajor(jf22, e22);
            if (major22 != 66) {
                throw new AssertionError("Expected major version 66 for overlay class, got " + major22);
            }
            JarEntry shared22 = jf22.getJarEntry(sharedEntryName);
            if (shared22 == null || !sharedEntryName.equals(shared22.getRealName())) {
                throw new AssertionError("Shared EnvelopeType must NOT be duplicated under META-INF/versions/22/");
            }
        }
        System.out.println("[MR-JAR] Verified JarFile JEP 238 lookup: Java 17 -> root (major 61), Java 22 -> META-INF/versions/22/ (major 66)");

        // 3. Verify Java 17 base class behavior via isolated URLClassLoader
        try (URLClassLoader baseLoader = new URLClassLoader(
                new URL[]{base17Dir.toUri().toURL()},
                ClassLoader.getPlatformClassLoader())) {
            Class<?> info17 = Class.forName("ai.crimsontide.ctai.CtqcRuntimeInfo", true, baseLoader);
            Method mBackend = info17.getMethod("backend");
            Method mTarget = info17.getMethod("javaReleaseTarget");
            Method mFfm = info17.getMethod("supportsPanamaFfm");
            Method mCrit = info17.getMethod("supportsCriticalDowncalls");
            if (!"jni-lts17".equals(mBackend.invoke(null))
                    || ((Integer) mTarget.invoke(null)) != 17
                    || Boolean.TRUE.equals(mFfm.invoke(null))
                    || Boolean.TRUE.equals(mCrit.invoke(null))) {
                throw new AssertionError("Unexpected Java 17 base CtqcRuntimeInfo values");
            }
            Class<?> jniBridge = Class.forName("ai.crimsontide.ctai.CtqcJniBridge", false, baseLoader);
            Class<?> baseCtqc = Class.forName("ai.crimsontide.ctai.Ctqc", false, baseLoader);
            if (jniBridge == null || baseCtqc == null) {
                throw new AssertionError("Missing CtqcJniBridge or base Ctqc in Java 17 base layer");
            }
        }
        System.out.println("[MR-JAR] Verified Java 17 base layer: backend=jni-lts17, javaReleaseTarget=17, Ctqc + CtqcJniBridge loadable");

        // 4. Verify live Panama FFM crypto roundtrip straight from the MR-JAR
        Ctqc ctqc = Ctqc.load();
        String ver = ctqc.version();
        try (KemKeypair bob = ctqc.kemKeygen(Suite.INTEROP_XWING, 1)) {
            byte[] pt = "mrjar-jep238-panama-ffm-smoke".getBytes(StandardCharsets.UTF_8);
            byte[] aad = "mrjar:smoke:v1".getBytes(StandardCharsets.UTF_8);
            byte[] env = ctqc.seal(Suite.INTEROP_XWING, Policy.INTEROP_XWING, bob.ek(), pt, aad);
            HeaderInfo hdr = ctqc.inspectHeader(env);
            if (hdr.suite() != Suite.INTEROP_XWING) {
                throw new AssertionError("Unexpected header suite: " + hdr.suite());
            }
            byte[] opened = ctqc.open(Suite.INTEROP_XWING, Policy.INTEROP_XWING, bob, env, aad);
            if (!Arrays.equals(pt, opened)) {
                throw new AssertionError("MR-JAR seal/open plaintext mismatch");
            }
        }
        System.out.println("[MR-JAR] Live Panama FFM roundtrip succeeded against ctai-ffi v" + ver);
    }
}
"""


def run_checked(cmd: list[str], cwd: pathlib.Path) -> subprocess.CompletedProcess[str]:
    print(f"[build_mrjar] $ {' '.join(cmd)}")
    proc = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True)
    if proc.stdout:
        print(proc.stdout.rstrip())
    if proc.stderr:
        print(proc.stderr.rstrip(), file=sys.stderr)
    if proc.returncode != 0:
        raise RuntimeError(f"Command failed with exit code {proc.returncode}: {' '.join(cmd)}")
    return proc


def read_class_major_version(data: bytes, label: str) -> int:
    if len(data) < 8:
        raise RuntimeError(f"Truncated classfile {label} ({len(data)} bytes)")
    magic, _minor, major = struct.unpack(">IHH", data[:8])
    if magic != 0xCAFEBABE:
        raise RuntimeError(f"Invalid classfile magic for {label}: 0x{magic:08x}")
    return major


def verify_directory_bytecode(root: pathlib.Path, expected_major: int) -> list[pathlib.Path]:
    classes = sorted(root.rglob("*.class"))
    if not classes:
        raise RuntimeError(f"No .class files produced under {root}")
    for cls in classes:
        major = read_class_major_version(cls.read_bytes(), str(cls.relative_to(root)))
        if major != expected_major:
            raise RuntimeError(
                f"Expected bytecode major version {expected_major} for {cls}, found {major}"
            )
    return classes


def add_zip_bytes(zf: zipfile.ZipFile, arcname: str, data: bytes) -> None:
    info = zipfile.ZipInfo(filename=arcname, date_time=REPRODUCIBLE_ZIP_TIME)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o644 << 16
    zf.writestr(info, data)


def build_mrjar(
    repo_root: pathlib.Path,
    output_jar: pathlib.Path,
    version: str,
    skip_smoke: bool,
) -> None:
    java_dir = repo_root / "bindings" / "java"
    src17_dir = java_dir / "src-java17" / "ai" / "crimsontide" / "ctai"
    src22_dir = java_dir / "src" / "ai" / "crimsontide" / "ctai"

    src17_overlay_files = sorted(src17_dir.glob("*.java"))
    all_src_files = sorted(src22_dir.glob("*.java"))

    if not src17_overlay_files:
        raise RuntimeError("No Java 17 base sources found under bindings/java/src-java17/")
    if not all_src_files:
        raise RuntimeError("No Java 22 Panama FFM sources found under bindings/java/src/")

    all_src_names = {p.name for p in all_src_files}
    missing_overlay = sorted(JAVA22_OVERLAY_SOURCES - all_src_names)
    if missing_overlay:
        raise RuntimeError(f"Missing expected Java 22 overlay sources in src/: {missing_overlay}")

    src17_names = {p.name for p in src17_overlay_files}
    expected_base_overrides = JAVA22_OVERLAY_SOURCES - {"NativeBindings.java"}
    missing_base = sorted(expected_base_overrides - src17_names)
    if missing_base:
        raise RuntimeError(
            f"Missing matching Java 17 base classes in src-java17/ for JEP 238 parity: {missing_base}"
        )

    shared17_files = [p for p in all_src_files if p.name not in JAVA22_OVERLAY_SOURCES]
    mr22_files = [p for p in all_src_files if p.name in JAVA22_OVERLAY_SOURCES]
    base17_sources = sorted(shared17_files + src17_overlay_files, key=lambda p: p.name)

    output_jar.parent.mkdir(parents=True, exist_ok=True)
    staging_root = pathlib.Path(tempfile.mkdtemp(prefix="ctqc-mrjar-", dir=str(output_jar.parent)))

    try:
        base17_dir = staging_root / "base17"
        mr22_dir = staging_root / "mr22"
        base17_dir.mkdir(parents=True, exist_ok=True)
        mr22_dir.mkdir(parents=True, exist_ok=True)

        # 1. Compile Java 17 base layer (17 shared classes from src/ + all src-java17/ classes)
        run_checked(
            [
                "javac",
                "--release",
                "17",
                "-Xlint:all",
                "-Werror",
                "-d",
                str(base17_dir),
                *[str(p) for p in base17_sources],
            ],
            cwd=repo_root,
        )
        base17_classes = verify_directory_bytecode(base17_dir, JAVA17_MAJOR_VERSION)
        print(
            f"[build_mrjar] Compiled {len(base17_classes)} Java 17 base class(es) "
            f"(major {JAVA17_MAJOR_VERSION}, zero warnings)."
        )

        # 2. Compile ONLY the 13 Java 22 Panama FFM overlay sources against the Java 17 base layer
        run_checked(
            [
                "javac",
                "--release",
                "22",
                "-Xlint:all",
                "-Werror",
                "-cp",
                str(base17_dir),
                "-d",
                str(mr22_dir),
                *[str(p) for p in mr22_files],
            ],
            cwd=repo_root,
        )
        mr22_classes = verify_directory_bytecode(mr22_dir, JAVA22_MAJOR_VERSION)
        print(
            f"[build_mrjar] Compiled {len(mr22_classes)} Java 22 Panama FFM overlay class(es) "
            f"(major {JAVA22_MAJOR_VERSION}, zero warnings)."
        )

        # 3. Package JEP 238 Multi-Release JAR
        manifest_bytes = (
            "Manifest-Version: 1.0\r\n"
            "Multi-Release: true\r\n"
            "Enable-Native-Access: ALL-UNNAMED\r\n"
            "Implementation-Title: CTQC Java Multi-Release SDK\r\n"
            f"Implementation-Version: {version}\r\n"
            "Created-By: CTQC build_mrjar.py (JEP 238)\r\n"
            "\r\n"
        ).encode("utf-8")

        with zipfile.ZipFile(output_jar, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            add_zip_bytes(zf, "META-INF/MANIFEST.MF", manifest_bytes)
            for cls in base17_classes:
                rel = cls.relative_to(base17_dir).as_posix()
                add_zip_bytes(zf, rel, cls.read_bytes())
            for cls in mr22_classes:
                rel = "META-INF/versions/22/" + cls.relative_to(mr22_dir).as_posix()
                add_zip_bytes(zf, rel, cls.read_bytes())

        # 4. HARD GATE: Run `jar --validate --file <output_jar>` and fail on any error
        validate_proc = run_checked(
            ["jar", "--validate", "--file", str(output_jar)],
            cwd=repo_root,
        )
        if validate_proc.stdout.strip() or validate_proc.stderr.strip():
            raise RuntimeError(
                "jar --validate reported unexpected output:\n"
                f"stdout: {validate_proc.stdout}\nstderr: {validate_proc.stderr}"
            )
        print(f"[build_mrjar] jar --validate passed with 0 errors: {output_jar}")

        # 5. Inspect built Multi-Release JAR layout and bytecode versions
        with zipfile.ZipFile(output_jar, "r") as zf:
            names = set(zf.namelist())
            mf = zf.read("META-INF/MANIFEST.MF").decode("utf-8")
            if "Multi-Release: true" not in mf:
                raise RuntimeError("META-INF/MANIFEST.MF missing 'Multi-Release: true'")
            if "Enable-Native-Access: ALL-UNNAMED" not in mf:
                raise RuntimeError("META-INF/MANIFEST.MF missing 'Enable-Native-Access: ALL-UNNAMED'")

            required_base = [
                "ai/crimsontide/ctai/CtqcRuntimeInfo.class",
                "ai/crimsontide/ctai/CtqcJniBridge.class",
                "ai/crimsontide/ctai/Ctqc.class",
                "ai/crimsontide/ctai/EnvelopeType.class",
                "ai/crimsontide/ctai/Suite.class",
                "ai/crimsontide/ctai/Policy.class",
            ]
            required_v22 = [
                "META-INF/versions/22/ai/crimsontide/ctai/CtqcRuntimeInfo.class",
                "META-INF/versions/22/ai/crimsontide/ctai/Ctqc.class",
                "META-INF/versions/22/ai/crimsontide/ctai/NativeBindings.class",
            ]
            for entry in required_base:
                if entry not in names:
                    raise RuntimeError(f"Missing required base entry in MR-JAR: {entry}")
                major = read_class_major_version(zf.read(entry), entry)
                if major != JAVA17_MAJOR_VERSION:
                    raise RuntimeError(f"{entry} has major {major}, expected {JAVA17_MAJOR_VERSION}")
            for entry in required_v22:
                if entry not in names:
                    raise RuntimeError(f"Missing required Java 22 entry in MR-JAR: {entry}")
                major = read_class_major_version(zf.read(entry), entry)
                if major != JAVA22_MAJOR_VERSION:
                    raise RuntimeError(f"{entry} has major {major}, expected {JAVA22_MAJOR_VERSION}")
            for shared_src in shared17_files:
                dup_entry = f"META-INF/versions/22/ai/crimsontide/ctai/{shared_src.stem}.class"
                if dup_entry in names:
                    raise RuntimeError(f"Shared Java 17 class unexpectedly duplicated in v22 overlay: {dup_entry}")

        print(
            f"[build_mrjar] Packaged & verified JEP 238 Multi-Release JAR: {output_jar} "
            f"({output_jar.stat().st_size} bytes)"
        )

        # 6. Live JVM smoke test against the built MR-JAR
        if not skip_smoke:
            smoke_dir = staging_root / "smoke"
            smoke_dir.mkdir(parents=True, exist_ok=True)
            smoke_java = smoke_dir / "MrJarSmokeTest.java"
            smoke_java.write_text(SMOKE_TEST_SOURCE, encoding="utf-8")
            run_checked(
                [
                    "javac",
                    "--release",
                    "22",
                    "-Xlint:all",
                    "-Werror",
                    "-cp",
                    str(output_jar),
                    "-d",
                    str(smoke_dir),
                    str(smoke_java),
                ],
                cwd=repo_root,
            )
            classpath = f"{output_jar}{os.pathsep}{smoke_dir}"
            run_checked(
                [
                    "java",
                    "--enable-native-access=ALL-UNNAMED",
                    "-cp",
                    classpath,
                    "MrJarSmokeTest",
                    str(output_jar),
                    str(base17_dir),
                ],
                cwd=repo_root,
            )
    finally:
        shutil.rmtree(staging_root, ignore_errors=True)


def main() -> int:
    script_path = pathlib.Path(__file__).resolve()
    repo_root = script_path.parents[2]
    default_out = repo_root / "target" / "ctqc-mrjar.jar"

    parser = argparse.ArgumentParser(
        description="Build and verify the CTQC JEP 238 Multi-Release JAR (Java 17 base + Java 22 Panama FFM)."
    )
    parser.add_argument(
        "--output",
        type=pathlib.Path,
        default=default_out,
        help=f"Output MR-JAR path (default: {default_out})",
    )
    parser.add_argument(
        "--version",
        type=str,
        default=DEFAULT_VERSION,
        help=f"Implementation-Version written to META-INF/MANIFEST.MF (default: {DEFAULT_VERSION})",
    )
    parser.add_argument(
        "--skip-smoke",
        action="store_true",
        help="Build, jar --validate, and inspect JAR layout without running the live JVM smoke test.",
    )
    args = parser.parse_args()

    build_mrjar(repo_root, args.output.resolve(), args.version, args.skip_smoke)
    print("[build_mrjar] SUCCESS: JEP 238 Multi-Release JAR verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
