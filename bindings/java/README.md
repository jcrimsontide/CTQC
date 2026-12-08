# CTQC Java 22–25 FFM Bindings (`ai.crimsontide.ctai`, `0.2.0-alpha.1`)

Zero-dependency **Java 22–25** Foreign Function & Memory (`java.lang.foreign`) bindings for **CTQC / CTQC** (`CTAI-PQ-ENV v1`) — **zero JNI C compilation** and **zero third-party runtime dependencies**.

- Maven descriptor: [`pom.xml`](./pom.xml) (`ai.crimsontide:ctqc:0.2.0-alpha.1`)
- Public API package: [`src/ai/crimsontide/ctai/`](./src/ai/crimsontide/ctai/Ctqc.java)
- Quickstart example: [`examples/Quickstart.java`](./examples/Quickstart.java)
- Test suite: [`tests/CtaiTest.java`](./tests/CtaiTest.java)
- C ABI contract: [`bindings/c/ctai.h`](../c/ctai.h)
- Repository: [https://github.com/jcrimsontide/CTQC](https://github.com/jcrimsontide/CTQC)

---

## 1. Prerequisites & Native Library Build

- **JDK 22–25+** (`java.lang.foreign` standardized in Java 22; tested with `--release 22` on **OpenJDK 25.0.5.1 LTS**)
- Compiled `ctai-ffi` shared library (`target/release/`):

```sh
cargo build --release -p ctai-ffi
```

| Platform | Shared Library |
| --- | --- |
| Windows | `target/release/ctai_ffi.dll` |
| Linux | `target/release/libctai_ffi.so` |
| macOS | `target/release/libctai_ffi.dylib` |

---

## 2. Compile & Run (`javac` / Maven + `java`)

Compile all classes targeting Java 22 bytecode into `target/java-classes` (keeping `bindings/java/` free of `.class` artifacts):

### Windows (PowerShell 5.1)

```powershell
javac --release 22 -Xlint:all -Werror -d target/java-classes `
  bindings/java/src/ai/crimsontide/ctai/*.java `
  bindings/java/examples/Quickstart.java `
  bindings/java/tests/CtaiTest.java

java --enable-native-access=ALL-UNNAMED -cp target/java-classes CtaiTest
java --enable-native-access=ALL-UNNAMED -cp target/java-classes Quickstart
```

### Linux / macOS

```sh
javac --release 22 -Xlint:all -Werror -d target/java-classes \
  bindings/java/src/ai/crimsontide/ctai/*.java \
  bindings/java/examples/Quickstart.java \
  bindings/java/tests/CtaiTest.java

java --enable-native-access=ALL-UNNAMED -cp target/java-classes CtaiTest
java --enable-native-access=ALL-UNNAMED -cp target/java-classes Quickstart
```

---

## 3. Native Library Discovery Order & JAR Bundling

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

---

## 4. Usage Examples

### Single-Recipient Sign-then-Encrypt (`0x01 SingleRecip`)

```java
import ai.crimsontide.ctai.*;
import java.nio.charset.StandardCharsets;

Ctqc ctai = Ctqc.load();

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

## 5. Maven & Gradle Integration Notes

Because Java 22–25 restricts native FFM access (`SymbolLookup.libraryLookup`, `Linker.downcallHandle`, `MemorySegment.reinterpret`) by default, configure `--enable-native-access=ALL-UNNAMED` (or your named module) at runtime.

### Maven (`bindings/java/pom.xml`)

A cross-platform Maven POM (`ai.crimsontide:ctqc:0.2.0-alpha.1`) is included in [`pom.xml`](./pom.xml):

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

Override the native binary location on any OS with `-Dctai.ffi.lib=/path/to/lib` or `CTAI_FFI_LIB`, or bundle platform binaries under `src/main/resources/META-INF/native/<os>-<arch>/<libname>`. Executable JARs automatically include `Enable-Native-Access: ALL-UNNAMED` in `MANIFEST.MF`.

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

## 6. Memory Safety & Zeroization Guarantees

- **Rust Heap Outputs (`CtaiBuffer`)**: Every native allocation returned from `ctai-ffi` is copied into a Java `byte[]` and immediately released inside a `finally` block via `ctai_buffer_free`, which cryptographically zeroizes the full `[0..cap]` capacity before freeing.
- **Private Seeds (`KemKeypair`, `SigKeypair`)**: Both implement `AutoCloseable` with private lock synchronization and a shared `java.lang.ref.Cleaner` fallback. Calling `.close()` wipes the 64-byte private `seed` array in place with `Arrays.fill(seed, (byte) 0)`, and the direct `Ctqc` overloads copy the seed atomically under lock and wipe the transient copy in `finally`.
- **Streaming Handles (`StreamSealer`, `StreamOpener`)**: Both implement `AutoCloseable` with synchronized idempotent `.close()` guards and a `java.lang.ref.Cleaner` fallback so native handles cannot be leaked or double-freed.
- **Empty & Optional Slices**: Empty `byte[]` data slices (`len == 0`) pass `(MemorySegment.NULL, 0L)`, required key slices (`recipientEk`, `senderVk`, `recipientEks`) pass non-null pointers, and optional `expectedSenderVk == null` / `detachedMessage == null` pass `NULL` (whereas non-null zero-length `detachedMessage = new byte[0]` passes a non-null 0-length pointer so Rust distinguishes `Some(&[])` from `None`).

---

## 7. Suite, Policy & Status Code Reference

| `Suite` Enum | Codepoint | Matching `Policy` Preset | Notes |
| --- | --- | --- | --- |
| `Suite.SOVEREIGN_MAX_HQC` | `0x0101` | `Policy.Preset.SOVEREIGN_MAX_NON_LATTICE` | Non-lattice PQ hedge (`ML-KEM-1024 + HQC-256 + X448`) |
| `Suite.SOVEREIGN_MAX_FRODO` / `Suite.DEFAULT` | `0x0102` | `Policy.Preset.SOVEREIGN_MAX` | Interim default (`ML-KEM-1024 + FrodoKEM-1344 + X448`) |
| `Suite.SOVEREIGN_BALANCED` | `0x0103` | `Policy.Preset.SOVEREIGN_BALANCED_NON_MRAE` | Opt-in non-MRAE high-throughput suite |
| `Suite.INTEROP_XWING` | `0x0201` | `Policy.Preset.INTEROP_XWING` | IETF X-Wing + RFC 10073 `ML-DSA-65 + Ed25519` |
| `Suite.CNSA2_STRICT` | `0x0301` | `Policy.Preset.CNSA2_STRICT_OPT_IN` | Opt-in NSA CNSA 2.0 (`MultiRecip` forbidden) |

| `Status` / `CtaiException` Constant | Code | Meaning |
| --- | --- | --- |
| `Status.OK` / `CtaiException.OK` | `0` | Operation succeeded |
| `Status.AUTHENTICATION_FAILED` | `-1` | Cryptographic authentication or verification failed |
| `Status.POLICY_VIOLATION` | `-2` | Policy rejected suite, recipient mode, or signature requirement |
| `Status.KEY_EPOCH_EXPIRED` | `-3` | Key epoch older than `minKeyEpoch` or mismatches envelope |
| `Status.MALFORMED_HEADER` | `-4` | Malformed wire header, unsupported version, or trailing bytes |
| `Status.INVALID_KEY_LENGTH` | `-5` | Invalid key or seed byte length |
| `Status.STREAM_STATE_VIOLATION` | `-6` | Stream chunk sequence, post-final, truncation, or closed handle error |
| `Status.ENTROPY_FAILURE` | `-7` | OS entropy or DRBG failure |
| `Status.FAULT_DETECTED` | `-8` | Computational fault detected during verify-after-sign or dual execution |
| `Status.NULL_POINTER` | `-9` | Required pointer argument was `NULL` |
| `Status.INVALID_ARGUMENT` | `-10` | Invalid scalar or enum argument |
| `Status.INTERNAL_PANIC` | `-11` | Unexpected Rust panic caught at the FFI boundary |
