# CTQC Python SDK (`bindings/python`)

Zero-dependency Python (`>=3.9`) `ctypes` bindings for **CTQC** (`CTAI-PQ-ENV v1`), backed by the native Rust `ctai-ffi` shared library (`bindings/c/ctai.h`).

Dual-licensed under **Apache-2.0 OR MIT** by **CrimsontideAI Limited**.

## Highlights

- **Zero runtime dependencies**: uses Python's standard-library `ctypes` exclusively.
- **Full `CTAI-PQ-ENV v1` parity** across all 5 suites (`0x0101..0x0301`):
  - Key generation (`kem_keygen`, `sig_keygen`) returning zeroizable `bytearray`-backed keypairs.
  - `0x01 SingleRecip` Sign-then-Encrypt (`seal`, `open_envelope`).
  - `0x02 MultiRecip` Broadcast (`multi_seal`, `multi_open` in `RoutingHint` and `Anonymous` modes).
  - `0x03 Signed` Attached & Detached Signatures (`sign`, `verify`).
  - `0x04 StreamChunk` Stateful Streaming AEAD (`StreamSealer`, `StreamOpener` with context managers & `.finish()`).
  - Cleartext header inspection (`inspect_header`).
- **Strict Memory Safety & Zeroization**:
  - Every `CtaiBuffer` allocated by Rust is freed via `ctai_buffer_free` inside `try ... finally` blocks (which cryptographically zeroizes `[0..cap]` before deallocating).
  - Private 64-byte seeds live in mutable `bytearray` buffers inside `KemKeypair` and `SigKeypair`, supporting `.zeroize()`, `.close()`, `with ... as kp:` context management, and a `__del__` zeroization fallback. Accessing `kp.sk_seed` after zeroization raises `RuntimeError`.
  - Mutable `bytearray` / `memoryview` arguments are copied into dedicated per-call `ctypes` arrays for the duration of the native call (eliminating GIL-release data races and `memoryview.tobytes()` leaks) and wiped with `ctypes.memset` in `finally`.
  - Typed `CtaiError` exception hierarchy matching all C ABI status codes (`0` to `-11`).

---

## 1. Build the Native `ctai-ffi` Library

From the repository root:

```sh
cargo build --release -p ctai-ffi
```

This emits:

- **Windows:** `target/release/ctai_ffi.dll`
- **Linux:** `target/release/libctai_ffi.so`
- **macOS:** `target/release/libctai_ffi.dylib`

### Library Auto-Discovery Order

`ctqc` discovers the native shared library automatically in this order:

1. `CTAI_FFI_LIB` environment variable (explicit file path or directory)
2. Bundled library inside `ctqc/`
3. `<repo_root>/target/release/{ctai_ffi.dll,libctai_ffi.so,libctai_ffi.dylib}`
4. `<repo_root>/target/debug/{ctai_ffi.dll,libctai_ffi.so,libctai_ffi.dylib}`
5. Standard system library search (`ctypes.util.find_library("ctai_ffi")`)

---

## 2. Installation & Running Tests / Examples

Install in editable mode (optional):

```sh
pip install -e bindings/python
```

### Non-Editable `pip install` / Wheel Distribution

When installed non-editably into `site-packages` (e.g., `pip install bindings/python` or a built wheel), `<repo_root>/target/release` is no longer adjacent to the installed package. Provide the native `ctai_ffi` library using either:

1. **`CTAI_FFI_LIB` (runtime override):** set `CTAI_FFI_LIB=/path/to/ctai_ffi.dll` (or `libctai_ffi.so` / `libctai_ffi.dylib`), or install the library on the OS dynamic linker search path.
2. **Bundled shared library inside `ctqc/`:** copy the compiled shared library into `bindings/python/ctqc/` before running `pip install bindings/python` or `python -m build` (`pyproject.toml` automatically packages `*.dll`, `*.so`, and `*.dylib` under `ctqc/`).

Or run directly from the repository root with `PYTHONPATH`:

**Windows PowerShell:**

```powershell
$env:PYTHONPATH = "$PWD\bindings\python"
python -m unittest discover -s bindings/python/tests -v
python bindings/python/examples/quickstart.py
```

**Linux / macOS:**

```sh
PYTHONPATH=bindings/python python3 -m unittest discover -s bindings/python/tests -v
PYTHONPATH=bindings/python python3 bindings/python/examples/quickstart.py
```

---

## 3. Quickstart

```python
import ctqc as ctai
from ctqc import Policy, Suite

policy = Policy.sovereign_max(min_key_epoch=1, require_sender_signature=True)

with ctai.kem_keygen(Suite.DEFAULT, key_epoch=1) as bob, \
     ctai.sig_keygen(Suite.DEFAULT, key_epoch=1) as alice:
    envelope = ctai.seal(
        recipient_ek=bob.ek,
        plaintext=b"Confidential post-quantum payload",
        aad=b"context:v1",
        suite=Suite.DEFAULT,
        policy=policy,
        sender_sk_seed=alice.sk_seed,
        sender_epoch=alice.key_epoch,
    )

    header = ctai.inspect_header(envelope)
    print(header)

    plaintext = ctai.open_envelope(
        recipient_sk_seed=bob.sk_seed,
        envelope=envelope,
        aad=b"context:v1",
        recipient_epoch=bob.key_epoch,
        suite=Suite.DEFAULT,
        policy=policy,
        expected_sender_vk=alice.vk,
    )
    print(plaintext.decode("utf-8"))
```

---

## 4. Workflow Examples

### Multi-Recipient Broadcast (`0x02 MultiRecip`)

```python
from ctqc import Policy, RecipientMode, Suite, kem_keygen, multi_open, multi_seal, sig_keygen

policy = Policy.sovereign_max(min_key_epoch=1, require_sender_signature=True)
with kem_keygen() as bob, kem_keygen() as charlie, sig_keygen() as sender:
    broadcast = multi_seal(
        recipient_eks=[bob.ek, charlie.ek],
        plaintext=b"Rotation directive",
        aad=b"channel:broadcast",
        recipient_mode=RecipientMode.ANONYMOUS,  # or RecipientMode.ROUTING_HINT
        suite=Suite.DEFAULT,
        policy=policy,
        sender_sk_seed=sender.sk_seed,
        sender_epoch=sender.key_epoch,
    )

    plaintext = multi_open(
        recipient_sk_seed=charlie.sk_seed,
        envelope=broadcast,
        aad=b"channel:broadcast",
        recipient_epoch=charlie.key_epoch,
        suite=Suite.DEFAULT,
        policy=policy,
        expected_sender_vk=sender.vk,
    )
```

> Note: `Suite.CNSA2_STRICT` (`0x0301`) strictly forbids `0x02 MultiRecip` and raises `PolicyViolationError`.

### Attached & Detached Signatures (`0x03 Signed`)

```python
from ctqc import Policy, Suite, sig_keygen, sign, verify

policy = Policy.interop_xwing(min_key_epoch=1)
with sig_keygen(Suite.INTEROP_XWING, key_epoch=1) as signer:
    # Attached signature
    attached = sign(
        sender_sk_seed=signer.sk_seed,
        message=b"signed payload",
        aad=b"doc:v1",
        detached=False,
        sender_epoch=signer.key_epoch,
        suite=Suite.INTEROP_XWING,
        policy=policy,
    )
    recovered = verify(
        sender_vk=signer.vk,
        envelope=attached,
        aad=b"doc:v1",
        suite=Suite.INTEROP_XWING,
        policy=policy,
    )

    # Detached signature (including empty payloads b"")
    artifact = b"release-tarball-bytes"
    detached = sign(
        sender_sk_seed=signer.sk_seed,
        message=artifact,
        aad=b"release:v0.2",
        detached=True,
        sender_epoch=signer.key_epoch,
        suite=Suite.INTEROP_XWING,
        policy=policy,
    )
    verify(
        sender_vk=signer.vk,
        envelope=detached,
        detached_msg=artifact,
        aad=b"release:v0.2",
        suite=Suite.INTEROP_XWING,
        policy=policy,
    )
```

### Stateful Streaming AEAD (`0x04 StreamChunk`)

```python
from ctqc import Policy, StreamOpener, StreamSealer, Suite, kem_keygen

policy = Policy.sovereign_max()
with kem_keygen() as bob:
    with StreamSealer(bob.ek, aad=b"stream:1", suite=Suite.DEFAULT, policy=policy) as sealer:
        chunks = [
            sealer.seal_chunk(b"part-1|", is_final=False),
            sealer.seal_chunk(b"part-2", is_final=True),
        ]

    with StreamOpener(
        bob.sk_seed,
        aad=b"stream:1",
        recipient_epoch=bob.key_epoch,
        suite=Suite.DEFAULT,
        policy=policy,
    ) as opener:
        out = b"".join(opener.open_chunk(c) for c in chunks)
        opener.finish()  # Mandatory: detects truncated streams
```

---

## 5. API Overview

### Suites & Policies

| Suite Constant | Codepoint | Policy Factory | Notes |
| --- | --- | --- | --- |
| `Suite.SOVEREIGN_MAX_HQC` | `0x0101` | `Policy.sovereign_max_non_lattice()` | Non-lattice PQ hedge (`X448 + ML-KEM-1024 + HQC-256`) |
| `Suite.SOVEREIGN_MAX_FRODO` / `Suite.DEFAULT` | `0x0102` | `Policy.sovereign_max()` | Interim default (`X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE`) |
| `Suite.SOVEREIGN_BALANCED` | `0x0103` | `Policy.sovereign_balanced_non_mrae()` | Explicit opt-in non-MRAE high-throughput suite |
| `Suite.INTEROP_XWING` | `0x0201` | `Policy.interop_xwing()` | IETF X-Wing + RFC 10073 `ML-DSA-65 + Ed25519` |
| `Suite.CNSA2_STRICT` | `0x0301` | `Policy.cnsa2_strict_opt_in()` | Opt-in CNSA 2.0 (`MultiRecip` forbidden) |

### Typed Exceptions (`CtaiError`)

All FFI error codes map 1-to-1 to subclasses of `CtaiError` (exposing `.status_code` and `.message`):

| Status Code | Exception Class | Meaning |
| --- | --- | --- |
| `-1` | `AuthenticationFailedError` | Authentication, decryption, or signature check failed |
| `-2` | `PolicyViolationError` | Policy rejected suite, recipient mode, or missing signature |
| `-3` | `KeyEpochExpiredError` | Key epoch older than `min_key_epoch` or mismatched |
| `-4` | `MalformedHeaderError` | Malformed wire header, unsupported version, or trailing bytes |
| `-5` | `InvalidKeyLengthError` | Invalid public key or 64-byte private seed length |
| `-6` | `StreamStateViolationError` | Stream ordering, replay, truncation, post-final, or closed handle |
| `-7` | `EntropyFailureError` | OS entropy / DRBG failure |
| `-8` | `FaultDetectedError` | Verify-after-sign or dual-execution fault detected |
| `-9` | `NullPointerError` | Unexpected `NULL` pointer at C ABI boundary |
| `-10` | `InvalidArgumentError` | Invalid scalar/enum argument |
| `-11` | `InternalPanicError` | Rust panic caught safely at C ABI boundary |
