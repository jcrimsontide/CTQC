# CTQC C / C++ Bindings (`ctai-ffi` 0.2.0-alpha.1)

Standard C99/C++17 library interface for **CTQC** (`0.2.0-alpha.1`, `CTAI-PQ-ENV v1`). Link against `ctai_ffi` from C, C++, Go, C#, Swift, or Zig — no Rust runtime required after compiling the shared or static library once.

For new integrations, use the strict **`CTAI_POLICY_PRODUCTION_V1_SOVEREIGN`** (`0x0102`) or **`CTAI_POLICY_PRODUCTION_V1_COMPACT`** (`0x0201`) policy presets so experimental protocols (`0x05`, `0x07`, `0x08`) and non-v1 suites are automatically blocked.

- Header: [`ctai.h`](./ctai.h)
- Example: [`examples/quickstart.c`](./examples/quickstart.c)
- Rust ABI crate: [`crates/ctai-ffi`](../../crates/ctai-ffi/Cargo.toml)

---

## Minimal Production Quickstart (`CTAI_POLICY_PRODUCTION_V1_SOVEREIGN`)

```c
#include "ctai.h"

uint8_t bob_seed[CTAI_SEED_BYTES], alice_seed[CTAI_SEED_BYTES];
CtaiBuffer bob_ek = {0}, alice_vk = {0}, env = {0}, pt = {0};
CtaiPolicy policy = { CTAI_POLICY_PRODUCTION_V1_SOVEREIGN, 1u, 1u, {0, 0, 0} };

ctai_kem_keygen(CTAI_SUITE_DEFAULT, 1u, bob_seed, &bob_ek);
ctai_sig_keygen(CTAI_SUITE_DEFAULT, 1u, alice_seed, &alice_vk);
ctai_seal(CTAI_SUITE_DEFAULT, &policy, bob_ek.ptr, bob_ek.len,
          alice_seed, 1u, (const uint8_t *)"Hello from C99!", 15u,
          (const uint8_t *)"tenant:kingston", 15u, &env);
ctai_open(CTAI_SUITE_DEFAULT, &policy, bob_seed, 1u,
          alice_vk.ptr, alice_vk.len, env.ptr, env.len,
          (const uint8_t *)"tenant:kingston", 15u, &pt);

/* Cryptographically wipes [0..cap] before freeing; also wipe bob_seed/alice_seed. */
ctai_buffer_free(&pt);
ctai_buffer_free(&env);
ctai_buffer_free(&alice_vk);
ctai_buffer_free(&bob_ek);
```

---

## 1. Build the Native Library

From the repository root:

```sh
cargo build --release -p ctai-ffi
```

This builds both shared and static libraries in `target/release/`:

| Platform | Shared Library | Import / Static Libraries |
|---|---|---|
| Linux | `target/release/libctai_ffi.so` | `target/release/libctai_ffi.a` |
| macOS | `target/release/libctai_ffi.dylib` | `target/release/libctai_ffi.a` |
| Windows | `target/release/ctai_ffi.dll` | `target/release/ctai_ffi.dll.lib`, `target/release/ctai_ffi.lib` |

---

## 2. Compile & Run `quickstart.c`

### Linux (GCC / Clang)

Dynamic linking:

```sh
cc -std=c99 -Wall -Wextra -Werror -Ibindings/c \
  bindings/c/examples/quickstart.c \
  -Ltarget/release -lctai_ffi -Wl,-rpath,'$ORIGIN' \
  -o target/release/ctai_c_quickstart
./target/release/ctai_c_quickstart
```

Static linking (`libctai_ffi.a`):

```sh
cc -std=c99 -Wall -Wextra -Werror -Ibindings/c \
  bindings/c/examples/quickstart.c \
  target/release/libctai_ffi.a -lpthread -ldl -lm \
  -o target/release/ctai_c_quickstart
./target/release/ctai_c_quickstart
```

### macOS (Clang)

Dynamic linking:

```sh
clang -std=c99 -Wall -Wextra -Werror -Ibindings/c \
  bindings/c/examples/quickstart.c \
  -Ltarget/release -lctai_ffi -Wl,-rpath,@executable_path \
  -o target/release/ctai_c_quickstart
./target/release/ctai_c_quickstart
```

Static linking (`libctai_ffi.a`):

```sh
clang -std=c99 -Wall -Wextra -Werror -Ibindings/c \
  bindings/c/examples/quickstart.c \
  target/release/libctai_ffi.a -framework Security -lpthread -ldl -lm \
  -o target/release/ctai_c_quickstart
./target/release/ctai_c_quickstart
```

### Windows (MSVC)

Open an **x64 Native Tools Command Prompt for VS 2022** (or initialize `vcvars64.bat`) and run:

```bat
cl /std:c11 /W4 /WX /Ibindings\c ^
  bindings\c\examples\quickstart.c ^
  target\release\ctai_ffi.dll.lib ^
  /Fo:target\release\quickstart.obj ^
  /Fe:target\release\ctai_c_quickstart.exe
set PATH=%CD%\target\release;%PATH%
target\release\ctai_c_quickstart.exe
```

For static linking on Windows against `target\release\ctai_ffi.lib`, link Windows system libraries required by Rust `std` and `getrandom` (`ws2_32.lib bcrypt.lib userenv.lib ntdll.lib advapi32.lib`).

### C++17 Usage

`ctai.h` wraps all declarations in `#ifdef __cplusplus extern "C" { ... } #endif`:

```cpp
#include "ctai.h"

// Example with clang++ / g++:
// c++ -std=c++17 -Wall -Wextra -Werror -Ibindings/c app.cpp -Ltarget/release -lctai_ffi -Wl,-rpath,'$ORIGIN'
```

---

## 3. CMake Integration Snippet

```cmake
add_library(ctai_ffi SHARED IMPORTED GLOBAL)

set_target_properties(ctai_ffi PROPERTIES
    INTERFACE_INCLUDE_DIRECTORIES "${CMAKE_CURRENT_SOURCE_DIR}/bindings/c"
)

if(WIN32)
    set_target_properties(ctai_ffi PROPERTIES
        IMPORTED_LOCATION "${CMAKE_CURRENT_SOURCE_DIR}/target/release/ctai_ffi.dll"
        IMPORTED_IMPLIB   "${CMAKE_CURRENT_SOURCE_DIR}/target/release/ctai_ffi.dll.lib"
    )
elseif(APPLE)
    set_target_properties(ctai_ffi PROPERTIES
        IMPORTED_LOCATION "${CMAKE_CURRENT_SOURCE_DIR}/target/release/libctai_ffi.dylib"
    )
else()
    set_target_properties(ctai_ffi PROPERTIES
        IMPORTED_LOCATION "${CMAKE_CURRENT_SOURCE_DIR}/target/release/libctai_ffi.so"
    )
endif()

add_executable(my_app main.c)
target_link_libraries(my_app PRIVATE ctai_ffi)
```

---

## 4. Memory & Zeroization Contract

1. **Heap outputs (`CtaiBuffer`):**
   - Every function returning heap-allocated bytes (`out_ek`, `out_vk`, `out_envelope`, `out_plaintext`, `out_chunk`, `out_message_opt`) fills a `CtaiBuffer { ptr, len, cap }`.
   - Callers **MUST** initialize output buffers (or pass an uninitialized `CtaiBuffer` to receive output) and release them via `ctai_buffer_free(&buf)`.
   - `ctai_buffer_free(&buf)` cryptographically zeroizes the entire backing capacity `[0..buf->cap]` (not only `[0..buf->len]`) before freeing `buf->ptr`, and resets `buf` to `{ NULL, 0, 0 }`. Calling `ctai_buffer_free` on `NULL` or an already-freed buffer is a safe no-op.
   - All output parameters (`CtaiBuffer`, `CtaiHeaderInfo`, `uint8_t out_sk_seed[64]`, `CtaiStreamSealer **`, `CtaiStreamOpener **`) are initialized to empty/zero/`NULL` before returning any error.

2. **Byte slice inputs:**
   - Required key pointers (`recipient_ek`, `sender_vk`, `recipient_eks` and each `CtaiByteSlice.ptr` inside `recipient_eks`, as well as 64-byte `*_sk_seed` pointers) **MUST** be non-`NULL`; passing `(NULL, 0)` returns `CTAI_ERR_NULL_POINTER` (`-9`).
   - Passing `(NULL, 0)` for data/payload slice arguments (`plaintext`, `aad`, `message`, `envelope`, `chunk`) is valid and treated as `&[]`.
   - Passing `(NULL, >0)` for any slice returns `CTAI_ERR_NULL_POINTER` (`-9`).
   - For `*_opt` slice parameters (`expected_sender_vk_opt`, `detached_msg_opt`): `(NULL, 0)` represents `None` (absent); `(non_null_ptr, 0)` represents `Some(&[])` (e.g., detached signature over a 0-byte message).

3. **Private seed hygiene:**
   - `ctai_kem_keygen` and `ctai_sig_keygen` write 64-byte private seeds into caller-provided `uint8_t out_sk_seed[64]`. Callers are responsible for wiping `out_sk_seed` from their own memory when done.
   - Internally, `ctai-ffi` copies caller-supplied 64-byte seeds into `Zeroizing<[u8; 64]>` / `ZeroizeOnDrop` containers so Rust-side copies are zeroized on every success, error, and panic path.

4. **Streaming & Atomic Stream handles (`CtaiStreamSealer` / `CtaiStreamOpener` / `CtaiAtomicStreamOpener`):**
   - `ctai_stream_sealer_new` allocates an opaque `CtaiStreamSealer *`; release it with `ctai_stream_sealer_free(sealer)` (which zeroizes internal root keys and DRBG state).
   - `ctai_stream_opener_new` allocates an opaque `CtaiStreamOpener *`. Call `ctai_stream_opener_finish(opener)` after the `is_final != 0` chunk to verify the stream was not truncated, and **always** call `ctai_stream_opener_free(opener)` afterwards to release the handle and zeroize internal key state.
   - `ctai_atomic_stream_opener_new_expanded(..., size_t max_output_bytes, CtaiAtomicStreamOpener **out_opener)` stages chunks in a chunked `BoundedMemorySink` without releasing plaintext until `ctai_atomic_stream_finish_and_commit`. Passing `max_output_bytes == 0` defaults to `64 MiB` (`CTAI_DEFAULT_ATOMIC_STREAM_MAX_BYTES`); passing **`max_output_bytes > 256 MiB` (`268,435,456` bytes) fails closed with `CTAI_ERR_INVALID_ARGUMENT` (`-10`)**.

5. **Misuse-Resistant Context & Recipient-Bound Receipts (`CTAI-CTX-v1`, `CTAI-RCPT-v1`):**
   - `ctai_context_encode_canonical` encodes sorted canonical `CTAI-CTX-v1` TLV bytes and normalizes ASCII-decimal `expires_at_unix` / `not_before_unix` entries to strict canonical **8-byte big-endian `i64`** values.
   - `ctai_verify_ste_receipt` takes **12 arguments** including mandatory `const uint8_t *expected_recipient_ek, size_t expected_recipient_ek_len` right after `sender_vk`/`sender_vk_len`, binding third-party non-repudiation verification to both the sender's `VerifyingKey` and the expected recipient's `EncapsulationKey` without requiring the recipient private key:
     ```c
     int32_t ctai_verify_ste_receipt(
         uint16_t suite_id, const CtaiPolicy *policy,
         const uint8_t *sender_vk, size_t sender_vk_len,
         const uint8_t *expected_recipient_ek, size_t expected_recipient_ek_len,
         const uint8_t *plaintext, size_t plaintext_len,
         const uint8_t *canonical_ctx_aad, size_t canonical_ctx_aad_len,
         const uint8_t *receipt_wire, size_t receipt_wire_len);
     ```

6. **Panic & ABI safety:**
   - Every `extern "C"` entry point catches Rust unwinds with `std::panic::catch_unwind`; a panic never unwinds across the C ABI (`CTAI_ERR_INTERNAL_PANIC = -11`).

---

## 5. Suites, Envelope Types & Policy Presets

- **Code-enforced `ctqc.prod.v1` presets (recommended for production — permit ONLY `0x01`–`0x04` and reject `0x05`/`0x07`/`0x08` and non-v1 suites with `CTAI_ERR_POLICY_VIOLATION`):**
  - `CTAI_POLICY_PRODUCTION_V1_SOVEREIGN` (`6`): `0x0102` only
  - `CTAI_POLICY_PRODUCTION_V1_COMPACT` (`7`): `0x0201` only
  - `CTAI_POLICY_PRODUCTION_V1_ANY` (`8`): `{0x0102, 0x0201}` only
- **Default sovereign suite (`CTAI_SUITE_DEFAULT = 0x0102`):** `CTAI-Sovereign-Max-Frodo` (`X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE | ML-DSA-87 + SLH-DSA-256f | XChaCha20-SIV + RtC-384`), permitted under `CTAI_POLICY_PRODUCTION_V1_SOVEREIGN` (`6`) and `CTAI_POLICY_SOVEREIGN_MAX` (`0`).
- **IETF Interop (`0x0201`):** `CTAI-Interop-XWing` (`X-Wing + RFC 10073 ML-DSA-65 + Ed25519`), permitted under `CTAI_POLICY_PRODUCTION_V1_COMPACT` (`7`) and `CTAI_POLICY_INTEROP_XWING` (`2`).
- **v0.3 high-frequency suites (`0x0112`, `0x0113`, `0x0114`):** `CTAI_SUITE_SOVEREIGN_TURBO_MRAE` / `TURBO_SW_MRAE` (`CTAI_POLICY_SOVEREIGN_MAX` `0`) and opt-in non-MRAE `CTAI_SUITE_SOVEREIGN_STREAM_AEGIS` (`CTAI_POLICY_SOVEREIGN_STREAM_HFT` `5`).
- **Pre-FIPS-207 / Opt-In Suites:** `0x0101` (`CTAI_POLICY_SOVEREIGN_MAX_NON_LATTICE` `1`), `0x0103` (`CTAI_POLICY_SOVEREIGN_BALANCED_NON_MRAE` `4`), and `0x0301` (`CTAI_POLICY_CNSA2_STRICT_OPT_IN` `3`; `MultiRecip` `0x02` always forbidden).
- **Envelope Types (`ctai_inspect_header`):** `CTAI_ENV_SINGLE_RECIP` (`0x01`), `CTAI_ENV_MULTI_RECIP` (`0x02`), `CTAI_ENV_SIGNED` (`0x03`), `CTAI_ENV_STREAM_CHUNK` (`0x04`), `CTAI_ENV_SESSION_CHANNEL` (`0x05`), `CTAI_ENV_MERKLE_BATCH_SIGNED` (`0x07`), and `CTAI_ENV_SEEKABLE_ARCHIVE` (`0x08`, opt-in M5 frontier header type).
