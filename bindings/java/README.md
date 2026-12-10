# CTQC Java Multi-Release SDK (`ai.crimsontide.ctai`, `0.2.0-alpha.1`)

Zero-dependency **JEP 238 Multi-Release JAR** bindings for **CTQC** (`CTAI-PQ-ENV v1`):

- **Java 22–25+ (Primary Fast Path):** Pure Foreign Function & Memory (`java.lang.foreign`, JEP 454) SDK with **zero JNI C compilation**, **zero third-party runtime dependencies**, and surgical `Linker.Option.critical(false)` downcall optimization on 9 guaranteed sub-50 µs off-heap-only hot paths.
- **Java 17 LTS / Java 21 LTS (Compatibility Layer):** JEP 238 Multi-Release JAR base layer (`src-java17/`) exposing `CtqcRuntimeInfo` and `CtqcJniBridge`, backed by a thin, zero-cryptography-duplication C99 JNI wrapper (`bindings/java/jni/ctai_jni.c`) over `bindings/c/ctai.h`.

- Maven descriptor: [`pom.xml`](./pom.xml) (`ai.crimsontide:ctqc:0.2.0-alpha.1`, `Multi-Release: true`)
- Multi-Release JAR builder & verifier: [`build_mrjar.py`](./build_mrjar.py)
- Java 22–25 Panama FFM SDK: [`src/ai/crimsontide/ctai/`](./src/ai/crimsontide/ctai/Ctqc.java)
- Java 17/21 LTS base & JNI bridge: [`src-java17/ai/crimsontide/ctai/`](./src-java17/ai/crimsontide/ctai/CtqcJniBridge.java)
- Thin C99 JNI wrapper: [`jni/ctai_jni.c`](./jni/ctai_jni.c)
- Quickstart example: [`examples/Quickstart.java`](./examples/Quickstart.java)
- Test suite: [`tests/CtaiTest.java`](./tests/CtaiTest.java)
- C ABI contract: [`bindings/c/ctai.h`](../c/ctai.h)
- Repository: [https://github.com/jcrimsontide/CTQC](https://github.com/jcrimsontide/CTQC)

---

## 1. Supported-JDK Policy

Inspect the active runtime backend at any time via `CtqcRuntimeInfo.backend()` (available on both Java 17/21 LTS and Java 22–25+ from the same JEP 238 Multi-Release JAR):

| JDK Version | Support Tier | MR-JAR Entry | `CtqcRuntimeInfo.backend()` | Native Transport | Capabilities & Notes |
| --- | --- | --- | --- | --- | --- |
| **Java 25 LTS** | **Primary (Recommended)** | `META-INF/versions/22/` | `"panama-ffm-22"` | Panama FFM (`java.lang.foreign`) | Full SDK (`0x01`–`0x05`, `0x07`, M2 objects/receipts/atomic streams/fault-hardened verify), surgical `Linker.Option.critical(false)` fast path, zero JNI C compilation |
| **Java 22–24** | **Primary** | `META-INF/versions/22/` | `"panama-ffm-22"` | Panama FFM (`java.lang.foreign`) | Identical `--release 22` Panama FFM bytecode & surgical critical downcall fast path; pass `--enable-native-access=ALL-UNNAMED` |
| **Java 21 LTS** | **LTS Compatibility** | JAR root (`--release 17`) | `"jni-lts17"` | Thin C99 JNI (`jni/ctai_jni.c`) | Maintained `CtqcJniBridge` covering `ctqc.prod.v1` keygen, `CTAI-CTX-v1`, authenticated objects, `StE` receipts, atomic streams, and fault-hardened verify |
| **Java 17 LTS** | **LTS Compatibility** | JAR root (`--release 17`) | `"jni-lts17"` | Thin C99 JNI (`jni/ctai_jni.c`) | Maintained `CtqcJniBridge` + `CtqcRuntimeInfo` targeting `--release 17`; zero third-party dependencies |
| **Java < 17** | **Unsupported** | — | — | — | Not supported (EOL runtimes lack `record` value types and modern `Cleaner` guarantees) |

---

## 2. Prerequisites & Native Library Build

- **JDK 22–25+** to compile the Multi-Release JAR and run the Panama FFM primary fast path (tested with `--release 22` and `--release 17` on **OpenJDK 25.0.5.1 LTS**).
- Compiled `ctai-ffi` shared library (`target/release/`):

```sh
cargo build --release -p ctai-ffi
```

| Platform | `ctai-ffi` Shared Library | Optional Java 17/21 `ctai_jni` Library |
| --- | --- | --- |
| Windows | `target/release/ctai_ffi.dll` | `target/java-jni/ctai_jni.dll` |
| Linux | `target/release/libctai_ffi.so` | `target/java-jni/libctai_jni.so` |
| macOS | `target/release/libctai_ffi.dylib` | `target/java-jni/libctai_jni.dylib` |

---

## 3. Compile, Package & Run

### Direct `javac` + `java` (Java 22–25 Panama FFM, CI-Exact)

Compile all Panama FFM classes targeting Java 22 bytecode into `target/java-classes` (keeping `bindings/java/` free of `.class` artifacts):

#### Windows (PowerShell 5.1)

```powershell
javac --release 22 -Xlint:all -Werror -d target/java-classes `
  bindings/java/src/ai/crimsontide/ctai/*.java `
  bindings/java/examples/Quickstart.java `
  bindings/java/tests/CtaiTest.java

java --enable-native-access=ALL-UNNAMED -cp target/java-classes CtaiTest
java --enable-native-access=ALL-UNNAMED -cp target/java-classes Quickstart
```

#### Linux / macOS

```sh
javac --release 22 -Xlint:all -Werror -d target/java-classes \
  bindings/java/src/ai/crimsontide/ctai/*.java \
  bindings/java/examples/Quickstart.java \
  bindings/java/tests/CtaiTest.java

java --enable-native-access=ALL-UNNAMED -cp target/java-classes CtaiTest
java --enable-native-access=ALL-UNNAMED -cp target/java-classes Quickstart
```

### JEP 238 Multi-Release JAR Build & Verification (`build_mrjar.py` or Maven)

Zero-dependency Python build and live JVM verification script (compiles both `--release 17 -Xlint:all -Werror` base and `--release 22 -Xlint:all -Werror` overlay, packages `target/ctqc-mrjar.jar`, inspects bytecode versions `61`/`66` and `META-INF/MANIFEST.MF`, and executes a live smoke test):

```sh
python bindings/java/build_mrjar.py
```

Or package via Maven (`bindings/java/pom.xml`, configuring both `default-compile` at `--release 17` and `compile-java22-mr` at `--release 22` with `multiReleaseOutput=true` and `Multi-Release: true`):

```sh
mvn -f bindings/java/pom.xml package
```

### Building the Optional Thin C99 JNI Bridge (Java 17/21 LTS)

`bindings/java/jni/ctai_jni.c` is a thin, zero-crypto-duplication C99 wrapper over `bindings/c/ctai.h`. Compile it against your JDK's `include/` directory and `target/release/` `ctai-ffi`:

#### Linux (`gcc` / `clang`)

```sh
mkdir -p target/java-jni
gcc -std=c99 -O2 -fPIC -shared -Wall -Wextra -Werror \
  -I"$JAVA_HOME/include" -I"$JAVA_HOME/include/linux" -Ibindings/c \
  bindings/java/jni/ctai_jni.c \
  -Ltarget/release -lctai_ffi -Wl,-rpath,'$ORIGIN/../release' \
  -o target/java-jni/libctai_jni.so
```

#### macOS (`clang`)

```sh
mkdir -p target/java-jni
clang -std=c99 -O2 -fPIC -shared -Wall -Wextra -Werror \
  -I"$JAVA_HOME/include" -I"$JAVA_HOME/include/darwin" -Ibindings/c \
  bindings/java/jni/ctai_jni.c \
  -Ltarget/release -lctai_ffi -Wl,-rpath,@loader_path/../release \
  -o target/java-jni/libctai_jni.dylib
```

#### Windows (MSVC `cl.exe` in Developer Command Prompt)

```powershell
New-Item -ItemType Directory -Force target/java-jni | Out-Null
cl /nologo /O2 /LD /W4 /WX `
  /I"$env:JAVA_HOME\include" /I"$env:JAVA_HOME\include\win32" /Ibindings\c `
  bindings\java\jni\ctai_jni.c `
  target\release\ctai_ffi.dll.lib `
  /Fe:target\java-jni\ctai_jni.dll
```

---

## 4. Native Library Discovery Order & JAR Bundling

### Panama FFM (`Ctqc.load()`, Java 22–25+)

`Ctqc.load()` is thread-safe (double-checked locking) and resolves the native `ctai_ffi` binary in the following order:

1. JVM system property: `-Dctai.ffi.lib=/path/to/ctai_ffi.dll` (or `.so` / `.dylib`)
2. Environment variable: `CTAI_FFI_LIB=/path/to/libctai_ffi.so`
3. **Bundled JAR / classpath resource:** `META-INF/native/<os>-<arch>/<libname>`, automatically extracted to a unique temporary file (`deleteOnExit()`) and loaded via `SymbolLookup.libraryLookup(...)`:
   - `META-INF/native/windows-x86_64/ctai_ffi.dll`
   - `META-INF/native/linux-x86_64/libctai_ffi.so`
   - `META-INF/native/linux-aarch64/libctai_ffi.so`
   - `META-INF/native/macos-aarch64/libctai_ffi.dylib`
   - `META-INF/native/macos-x86_64/libctai_ffi.dylib`
4. Repository release directory: `target/release/{ctai_ffi.dll,libctai_ffi.so,libctai_ffi.dylib}` relative to the current working directory (or ancestor directories)
5. System library search path via `SymbolLookup.libraryLookup(System.mapLibraryName("ctai_ffi"), Arena.global())`

You can also pass an explicit `java.nio.file.Path` via `Ctqc.load(Path.of(...))`.

### JNI Bridge (`CtqcJniBridge.load()`, Java 17/21 LTS)

`CtqcJniBridge.load()` preloads `ctai_ffi` when available (`-Dctai.ffi.lib`, `CTAI_FFI_LIB`, bundled resource, or `target/release/`) and then resolves `ctai_jni` via:

1. JVM system property: `-Dctai.jni.lib=/path/to/libctai_jni.*`
2. Environment variable: `CTAI_JNI_LIB=/path/to/libctai_jni.*`
3. Bundled classpath resource: `META-INF/native/<os>-<arch>/{ctai_jni.dll,libctai_jni.so,libctai_jni.dylib}`
4. Repository build directories: `target/java-jni/` then `target/release/`
5. System library path via `System.loadLibrary("ctai_jni")`

---

## 5. Surgical `Linker.Option.critical(false)` Fast-Path Policy (Java 22–25+)

In JEP 454, `Linker.Option.critical(false)` elides the JVM thread-state transition on downcalls (~3–12 ns overhead) **without** allowing heap-array pinning (`allowHeapAccess = false`). `NativeBindings` enforces a strict safepoint-safety contract:

- **Strictly limited to 9 guaranteed sub-50 µs, non-blocking, off-heap-only functions:**
  1. `ctai_version` (O(1) static string pointer)
  2. `ctai_status_message` (O(1) static string pointer)
  3. `ctai_inspect_header` (O(1) cleartext header prefix parse)
  4. `ctai_session_frame_wire_len` (O(1) arithmetic)
  5. `ctai_session_info` (O(1) struct read)
  6. `ctai_session_seal_frame_into` (0.7–4 µs symmetric frame seal over off-heap `ScratchArena`, capped at `<= 64 KiB`; larger frames automatically dispatch to the standard safepoint-polling downcall)
  7. `ctai_session_open_frame_into` (0.9–6 µs symmetric frame open over off-heap `ScratchArena`, capped at `<= 64 KiB`; larger frames automatically dispatch to the standard safepoint-polling downcall)
  8. `ctai_merkle_batch_leaf_count` (O(1) field read)
  9. `ctai_merkle_verify_item_proof` (3–6 µs SHAKE256 proof verification over off-heap `ScratchArena`, capped at `<= 64 KiB`; larger leaves automatically dispatch to the standard safepoint-polling downcall)
- **Explicitly forbidden from `Linker.Option.critical(...)`:** Heavy or allocating PQC functions (`keygen`, ML-DSA, SLH-DSA, FrodoKEM, `seal`/`open`, `multi_*`, `sign`/`verify`, `session_initiate`/`accept`/`rekey`, `merkle_sign_batch`, `merkle_verify_header`, `batch_*`, and all `*_free` destructors) ALWAYS use standard safepoint-polling downcalls so JVM GC safepoints are never delayed.
- **Off-heap-only pointer invariant:** All 9 critical downcalls receive exclusively off-heap native `MemorySegment`s (`ScratchArena`, native opaque pointers, or `MemorySegment.NULL`) — never `MemorySegment.ofArray(...)`.

---

## 6. Usage Examples

### Single-Recipient Sign-then-Encrypt (`0x01 SingleRecip`, Java 22–25 FFM)

```java
import ai.crimsontide.ctai.*;
import java.nio.charset.StandardCharsets;

Ctqc ctai = Ctqc.load();
System.out.println("Backend: " + CtqcRuntimeInfo.backend()); // panama-ffm-22

try (KemKeypair bob = ctai.kemKeygen(Suite.DEFAULT, 1);
     SigKeypair alice = ctai.sigKeygen(Suite.DEFAULT, 1)) {

    Policy policy = Policy.sovereignMax(1, true);
    byte[] aad = "tenant:kingston|v1".getBytes(StandardCharsets.UTF_8);
    byte[] plaintext = "Confidential payload".getBytes(StandardCharsets.UTF_8);

    // Direct KemKeypair/SigKeypair overloads atomically copy the seed under lock
    byte[] envelope = ctai.seal(Suite.DEFAULT, policy, bob.ek(), alice, plaintext, aad);

    HeaderInfo header = ctai.inspectHeader(envelope);
    System.out.println("Suite=" + header.suite() + " epoch=" + header.keyEpochUnsigned());

    byte[] decrypted = ctai.open(Suite.DEFAULT, policy, bob, alice.vk(), envelope, aad);
}
```

### Java 17 / Java 21 LTS Authenticated Object + StE Receipt (`CtqcJniBridge`)

```java
import ai.crimsontide.ctai.CtqcJniBridge;
import ai.crimsontide.ctai.CtqcRuntimeInfo;
import java.nio.charset.StandardCharsets;
import java.util.Map;

// On Java 17/21 LTS: CtqcRuntimeInfo.backend() -> "jni-lts17"
CtqcJniBridge jni = CtqcJniBridge.load();

try (CtqcJniBridge.Keypair bob = jni.kemKeygen(CtqcJniBridge.SUITE_SOVEREIGN_MAX_FRODO, 1);
     CtqcJniBridge.Keypair alice = jni.sigKeygen(CtqcJniBridge.SUITE_SOVEREIGN_MAX_FRODO, 1);
     CtqcJniBridge.ExpandedKemKeyHandle bobDk = jni.expandKemKey(bob);
     CtqcJniBridge.PreparedSigKeyHandle alicePrep = jni.prepareSigKey(alice)) {

    byte[] canonicalAad = jni.encodeCanonicalContext(
            CtqcJniBridge.CTX_SCHEMA_STANDARD_OBJECT_V1,
            1,
            Map.of(
                    "tenant", "tenant-kingston".getBytes(StandardCharsets.UTF_8),
                    "application", "ledger".getBytes(StandardCharsets.UTF_8),
                    "purpose", "archive".getBytes(StandardCharsets.UTF_8),
                    "record_type", "statement".getBytes(StandardCharsets.UTF_8),
                    "object_id", "stmt-001".getBytes(StandardCharsets.UTF_8),
                    "policy_version", "v1".getBytes(StandardCharsets.UTF_8)));

    byte[] pt = "Confidential authenticated object".getBytes(StandardCharsets.UTF_8);
    byte[] env = jni.sealAuthenticatedObjectPrepared(
            CtqcJniBridge.SUITE_SOVEREIGN_MAX_FRODO,
            CtqcJniBridge.POLICY_PRODUCTION_V1_SOVEREIGN,
            1,
            true,
            bob.publicKey(),
            alicePrep,
            pt,
            canonicalAad);

    CtqcJniBridge.OpenedObject opened = jni.openAuthenticatedObjectExpandedWithReceipt(
            CtqcJniBridge.SUITE_SOVEREIGN_MAX_FRODO,
            CtqcJniBridge.POLICY_PRODUCTION_V1_SOVEREIGN,
            1,
            true,
            bobDk,
            alice.publicKey(),
            env,
            canonicalAad);

    jni.verifySteReceipt(
            CtqcJniBridge.SUITE_SOVEREIGN_MAX_FRODO,
            CtqcJniBridge.POLICY_PRODUCTION_V1_SOVEREIGN,
            1,
            true,
            alice.publicKey(),
            opened.plaintext(),
            canonicalAad,
            opened.receipt());
}
```

### Multi-Recipient Broadcast (`0x02 MultiRecip`)

```java
byte[] broadcast = ctai.multiSeal(
        Suite.DEFAULT,
        Policy.sovereignMax(1, true),
        List.of(bob.ek(), charlie.ek()),
        RecipientMode.ANONYMOUS, // or RecipientMode.ROUTING_HINT
        alice,
        "Council directive".getBytes(StandardCharsets.UTF_8),
        "broadcast:council".getBytes(StandardCharsets.UTF_8));

byte[] opened = ctai.multiOpen(
        Suite.DEFAULT,
        Policy.sovereignMax(1, true),
        charlie,
        alice.vk(),
        broadcast,
        "broadcast:council".getBytes(StandardCharsets.UTF_8));
```

### Attached & Detached Signatures (`0x03 Signed`)

```java
Policy sigPolicy = Policy.sovereignMax(1, false);
byte[] msg = "release-0.2.0-alpha.1-manifest".getBytes(StandardCharsets.UTF_8);
byte[] aad = "channel:release".getBytes(StandardCharsets.UTF_8);

// Detached signature (detached = true)
byte[] detachedSig = ctai.sign(Suite.DEFAULT, sigPolicy, alice, msg, aad, true);
ctai.verify(Suite.DEFAULT, sigPolicy, alice.vk(), detachedSig, msg, aad);

// Attached signature (detached = false)
byte[] attachedSig = ctai.sign(Suite.DEFAULT, sigPolicy, alice, msg, aad, false);
byte[] recoveredMsg = ctai.verify(Suite.DEFAULT, sigPolicy, alice.vk(), attachedSig, aad);
```

### Stateful Streaming AEAD (`0x04 StreamChunk`)

```java
Policy streamPolicy = Policy.sovereignMax(1, false);
byte[] streamAad = "stream:telemetry".getBytes(StandardCharsets.UTF_8);

byte[] c0, c1;
try (StreamSealer sealer = ctai.createStreamSealer(Suite.DEFAULT, streamPolicy, bob.ek(), streamAad)) {
    c0 = sealer.sealChunk("chunk-0|".getBytes(StandardCharsets.UTF_8), false);
    c1 = sealer.sealChunk("chunk-1-final".getBytes(StandardCharsets.UTF_8), true);
}

try (StreamOpener opener = ctai.createStreamOpener(Suite.DEFAULT, streamPolicy, bob, streamAad)) {
    byte[] p0 = opener.openChunk(c0);
    byte[] p1 = opener.openChunk(c1);
    opener.finish(); // Verifies terminal isFinal chunk was authenticated (rejects truncation)
}
```

Raw `(byte[] seed, int epoch)` overloads remain available for callers managing external `byte[]` seed storage directly. Use `KemKeypair.epochUnsigned()` / `SigKeypair.epochUnsigned()` and `HeaderInfo.keyEpochUnsigned()` when formatting `uint32_t` epochs `>= 2^31`.

---

## 7. Maven & Gradle Integration Notes

Because Java 22–25 restricts native FFM access (`SymbolLookup.libraryLookup`, `Linker.downcallHandle`, `MemorySegment.reinterpret`) by default, configure `--enable-native-access=ALL-UNNAMED` (or your named module) at runtime. The packaged JAR manifest automatically includes both `Multi-Release: true` and `Enable-Native-Access: ALL-UNNAMED`.

### Maven (`bindings/java/pom.xml`)

```xml
<dependency>
  <groupId>ai.crimsontide</groupId>
  <artifactId>ctqc</artifactId>
  <version>0.2.0-alpha.1</version>
</dependency>
```

Surefire / compiler configuration (cross-platform, no hardcoded shared library filename):

```xml
<properties>
  <maven.compiler.release>22</maven.compiler.release>
</properties>

<build>
  <plugins>
    <plugin>
      <groupId>org.apache.maven.plugins</groupId>
      <artifactId>maven-surefire-plugin</artifactId>
      <version>3.5.2</version>
      <configuration>
        <argLine>--enable-native-access=ALL-UNNAMED</argLine>
      </configuration>
    </plugin>
  </plugins>
</build>
```

Override the native binary location on any OS with `-Dctai.ffi.lib=/path/to/lib` or `CTAI_FFI_LIB` (and `-Dctai.jni.lib` / `CTAI_JNI_LIB` for Java 17/21), or bundle platform binaries under `src/main/resources/META-INF/native/<os>-<arch>/<libname>`.

### Gradle (`build.gradle.kts`)

```kotlin
java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(22))
    }
}

tasks.withType<Test>().configureEach {
    jvmArgs("--enable-native-access=ALL-UNNAMED")
}

tasks.withType<JavaExec>().configureEach {
    jvmArgs("--enable-native-access=ALL-UNNAMED")
}
```

---

## 8. Memory Ownership & Zeroization Guarantees per Java Backend

| Surface | Java 22–25 Panama FFM (`panama-ffm-22`) | Java 17/21 LTS Thin JNI (`jni-lts17`) |
| --- | --- | --- |
| **Rust Heap Outputs (`CtaiBuffer`)** | Copied into a Java `byte[]` and immediately released inside `finally` via `ctai_buffer_free`, which zeroizes `[0..cap]` before deallocating. | Copied via `SetByteArrayRegion` and unconditionally released inside `buffer_to_jbytes_free` via `ctai_buffer_free`, zeroizing `[0..cap]` before deallocating (including on OOM/exception paths). |
| **Transient Native Inputs (Seeds, Plaintext, AAD)** | Allocated in a thread-local 64 KiB off-heap `ScratchArena` (or confined overflow `Arena` for >64 KiB / virtual threads). Every used byte is unconditionally zeroized on `ScratchArena.close()`. | Copied via `GetByteArrayRegion` (never `GetPrimitiveArrayCritical`, preventing GC pinning) into transient C buffers and unconditionally wiped via `SecureZeroMemory` (Windows), `memset_s` (macOS/Annex K), or `explicit_bzero` (Linux/BSD) before `free()`. |
| **Private Seeds (`KemKeypair`, `SigKeypair`, `CtqcJniBridge.Keypair`)** | `AutoCloseable` with private lock synchronization and a shared `Cleaner` fallback. `.close()` wipes the 64-byte `seed` array in place via `Arrays.fill(seed, (byte) 0)`; direct `Ctqc` overloads copy under lock and wipe the copy in `finally`. | `AutoCloseable` `CtqcJniBridge.Keypair` with private lock synchronization and `Cleaner` fallback; `.close()` wipes the 64-byte `seed` in place and key-expansion helpers wipe transient copies in `finally`. |
| **Opaque Native Handles** | `ExpandedKemKey`, `PreparedSigKey`, `SessionChannel`, `MerkleBatch`, `VerifiedMerkleRoot`, `StreamSealer`, `StreamOpener`, `AtomicStreamOpener` use `StampedLock` or synchronized close guards + `Cleaner` fallback preventing leaks and use-after-free. | `ExpandedKemKeyHandle`, `PreparedSigKeyHandle` (`StampedLock`), `StreamSealerHandle`, and `AtomicStreamOpenerHandle` (synchronized) use idempotent close guards + `Cleaner` fallback calling native `*_free`. |
| **Empty & Optional Slices** | Empty `byte[]` data slices pass `(MemorySegment.NULL, 0L)`; required key slices pass non-null pointers; `null` vs `new byte[0]` preserves `None` vs `Some(&[])`. | Matches `bindings/c/ctai.h` exactly using a static non-null sentinel for 0-length required/optional slices (`Some(&[])`) vs `NULL` (`None`). |

---

## 9. Suite, Policy & Status Code Reference

| `Suite` Enum | Codepoint | Matching `Policy` Preset | Notes |
| --- | --- | --- | --- |
| `Suite.SOVEREIGN_MAX_HQC` | `0x0101` | `Policy.Preset.SOVEREIGN_MAX_NON_LATTICE` | Non-lattice PQ hedge (`ML-KEM-1024 + HQC-256 + X448`) |
| `Suite.SOVEREIGN_MAX_FRODO` / `Suite.DEFAULT` | `0x0102` | `Policy.Preset.SOVEREIGN_MAX` / `PRODUCTION_V1_SOVEREIGN` | Interim default (`ML-KEM-1024 + FrodoKEM-1344 + X448`) |
| `Suite.SOVEREIGN_BALANCED` | `0x0103` | `Policy.Preset.SOVEREIGN_BALANCED_NON_MRAE` | Opt-in non-MRAE high-throughput suite |
| `Suite.INTEROP_XWING` | `0x0201` | `Policy.Preset.INTEROP_XWING` / `PRODUCTION_V1_COMPACT` | IETF X-Wing + RFC 10073 `ML-DSA-65 + Ed25519` |
| `Suite.CNSA2_STRICT` | `0x0301` | `Policy.Preset.CNSA2_STRICT_OPT_IN` | Opt-in NSA CNSA 2.0 (`MultiRecip` forbidden) |

| `Status` / `CtaiException` / `CtqcJniBridge.StatusException` Constant | Code | Meaning |
| --- | --- | --- |
| `OK` | `0` | Operation succeeded |
| `ERR_AUTHENTICATION_FAILED` | `-1` | Cryptographic authentication or verification failed |
| `ERR_POLICY_VIOLATION` | `-2` | Policy rejected suite, recipient mode, or signature requirement |
| `ERR_KEY_EPOCH_EXPIRED` | `-3` | Key epoch older than `minKeyEpoch` or mismatches envelope |
| `ERR_MALFORMED_HEADER` | `-4` | Malformed wire header, unsupported version, or trailing bytes |
| `ERR_INVALID_KEY_LENGTH` | `-5` | Invalid key or seed byte length |
| `ERR_STREAM_STATE_VIOLATION` | `-6` | Stream chunk sequence, post-final, truncation, or closed handle error |
| `ERR_ENTROPY_FAILURE` | `-7` | OS entropy or DRBG failure |
| `ERR_FAULT_DETECTED` | `-8` | Computational fault detected during verify-after-sign or dual execution |
| `ERR_NULL_POINTER` | `-9` | Required pointer argument was `NULL` |
| `ERR_INVALID_ARGUMENT` | `-10` | Invalid scalar or enum argument |
| `ERR_INTERNAL_PANIC` | `-11` | Unexpected Rust panic caught at the FFI boundary |
| `ERR_BUFFER_TOO_SMALL` | `-12` | Caller-supplied output buffer is too small |
