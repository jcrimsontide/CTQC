# CTQC Python SDK (`bindings/python`)

Zero-dependency Python (`>=3.9`) bindings for **CTQC** (`CTAI-PQ-ENV v1`), backed by the native Rust `ctai-ffi` shared library (`bindings/c/ctai.h`). Start with `Policy.production_v1_sovereign(...)` / `Policy.production_v1_compact(...)` or the production-first **`ProductionV1Client`** helper so your app stays locked to the audited-scope `ctqc.prod.v1` profile (`0x0102`/`0x0201` over `0x01`–`0x04`).

Dual-licensed under **Apache-2.0 OR MIT** by **CrimsontideAI Limited**.

## Highlights

- **Zero runtime dependencies**: uses Python's standard-library `ctypes` exclusively.
- **Production-first ergonomics**: strict `Policy.production_v1_{sovereign,compact,any}` presets and `ProductionV1Client` enforce `ctqc.prod.v1` by default, blocking non-v1 suites and experimental protocols (`0x05`, `0x07`, `0x08`) with `PolicyViolationError`.
- **Full `CTAI-PQ-ENV v1` & M2/v0.3 parity** across all 8 suites (`0x0101..0x0301`):
  - Key generation (`kem_keygen`, `sig_keygen`) returning zeroizable `bytearray`-backed keypairs, plus cached native handles (`expand_kem_key`, `prepare_sig_key`).
  - `0x01 SingleRecip` Sign-then-Encrypt (`seal`, `open_envelope`, plus mandatory-sender `seal_authenticated_object_prepared`, `open_authenticated_object_expanded`, `open_authenticated_object_expanded_with_receipt`, and recipient-bound `verify_ste_receipt`).
  - `0x02 MultiRecip` Broadcast (`multi_seal`, `multi_open` in `RoutingHint` and `Anonymous` modes).
  - `0x03 Signed` Attached & Detached Signatures (`sign`, `verify`, `verify_signed_fault_hardened`).
  - `0x04 StreamChunk` Stateful Streaming AEAD (`StreamSealer`, `StreamOpener` with context managers & `.finish()`, plus `AtomicStreamOpener` staging chunks atomically with `max_output_bytes <= 256 MiB`).
  - `0x05 SessionChannel` & `0x07 MerkleBatchSigned` (opt-in `v0.3` high-frequency track).
  - Canonical `CTAI-CTX-v1` context (`ExpectedContext`, `encode_canonical_context` normalizing ASCII-decimal timestamps to canonical 8-byte BE `i64`) and cleartext header inspection (`inspect_header`, including `EnvelopeType.SEEKABLE_ARCHIVE = 0x08`).
- **Strict Memory Safety & Zeroization**:
  - Every `CtaiBuffer` allocated by Rust is freed via `ctai_buffer_free` inside `try ... finally` blocks (which cryptographically zeroizes `[0..cap]` before deallocating).
  - Private 64-byte seeds live in mutable `bytearray` buffers inside `KemKeypair` and `SigKeypair`, supporting `.zeroize()`, `.close()`, `with ... as kp:` context management, and a `__del__` zeroization fallback. Accessing `kp.sk_seed` after zeroization raises `RuntimeError`.
  - Mutable `bytearray` / `memoryview` arguments are copied into dedicated per-call `ctypes` arrays for the duration of the native call (eliminating GIL-release data races and `memoryview.tobytes()` leaks) and wiped with `ctypes.memset` in `finally`.
  - Typed `CtaiError` exception hierarchy matching all C ABI status codes (`0` to `-12`).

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

## 3. Quickstart (`PRODUCTION_V1_SOVEREIGN`)

```python
import ctqc as ctai
from ctqc import Policy, Suite

# Strict ctqc.prod.v1 allowlist (0x0102 only, 0x01-0x04 only).
# For high-level production workflows with these defaults pre-bound, see `ctqc.ProductionV1Client`.
policy = Policy.production_v1_sovereign(min_key_epoch=1, require_sender_signature=True)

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

policy = Policy.production_v1_sovereign(min_key_epoch=1, require_sender_signature=True)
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

policy = Policy.production_v1_compact(min_key_epoch=1)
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

policy = Policy.production_v1_sovereign(min_key_epoch=1)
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

### Misuse-Resistant Authenticated Objects, Recipient-Bound Receipts & Atomic Streams (`ctqc.prod.v1`)

```python
from ctqc import (
    AtomicStreamOpener, ExpectedContext, Policy, Suite,
    expand_kem_key, kem_keygen, open_authenticated_object_expanded_with_receipt,
    prepare_sig_key, seal_authenticated_object_prepared, sig_keygen, verify_ste_receipt,
)

policy = Policy.production_v1_sovereign(min_key_epoch=1)
ctx = ExpectedContext.standard_object_v1(
    tenant="acme", application="ledger", purpose="invoice",
    record_type="entry", object_id="inv-1", policy_version="2026.1",
)
with kem_keygen(Suite.SOVEREIGN_MAX_FRODO, key_epoch=1) as bob, \
     sig_keygen(Suite.SOVEREIGN_MAX_FRODO, key_epoch=1) as alice, \
     expand_kem_key(bob.sk_seed, Suite.SOVEREIGN_MAX_FRODO, key_epoch=1) as bob_dk, \
     prepare_sig_key(alice.sk_seed, Suite.SOVEREIGN_MAX_FRODO, key_epoch=1) as alice_prep:
    env = seal_authenticated_object_prepared(
        Suite.SOVEREIGN_MAX_FRODO, bob.ek, alice_prep, b"signed payload", ctx, policy
    )
    pt, receipt = open_authenticated_object_expanded_with_receipt(
        Suite.SOVEREIGN_MAX_FRODO, bob_dk, alice.vk, env, ctx, policy
    )
    # Third-party receipt verification binds BOTH sender_vk AND expected_recipient_ek (no recipient SK):
    verify_ste_receipt(Suite.SOVEREIGN_MAX_FRODO, alice.vk, bob.ek, pt, ctx, receipt, policy)
```

> **Atomic stream cap:** `AtomicStreamOpener.open_expanded(..., max_output_bytes=0)` defaults to `64 MiB`; passing `max_output_bytes > 256 MiB` (`268_435_456`) fails closed with `InvalidArgumentError` (`-10`). `EnvelopeType.SEEKABLE_ARCHIVE` (`0x08`) is recognized by `inspect_header` and rejected under `Policy.production_v1_*`.

---

## 5. API Overview

### Suites & Policies

| Suite Constant | Codepoint | Recommended Policy Factory | Notes |
| --- | --- | --- | --- |
| `Suite.SOVEREIGN_MAX_FRODO` / `Suite.DEFAULT` | `0x0102` | `Policy.production_v1_sovereign()` | **v1.0 Production Profile** — maximum long-term protection (`X448 + ML-KEM-1024 + FrodoKEM-1344`) |
| `Suite.INTEROP_XWING` | `0x0201` | `Policy.production_v1_compact()` | **v1.0 Production Profile** — fast, compact (`X-Wing` + `RFC 10073` `ML-DSA-65 + Ed25519`) |
| `Suite.SOVEREIGN_TURBO_MRAE` | `0x0112` | `Policy.sovereign_max()` | Opt-in `v0.3` Turbo MRAE (`AES-256-GCM-SIV + TurboSHAKE256 RtC-384`) |
| `Suite.SOVEREIGN_TURBO_SW_MRAE` | `0x0113` | `Policy.sovereign_max()` | Opt-in `v0.3` SW-CT Turbo MRAE (`XChaCha20-TurboSIV + TurboSHAKE256 RtC-384`) |
| `Suite.SOVEREIGN_STREAM_AEGIS` | `0x0114` | `Policy.sovereign_stream_hft()` | Opt-in `v0.3` non-MRAE HFT stream (`AEGIS-256 + CTX-384`) |
| `Suite.SOVEREIGN_MAX_HQC` | `0x0101` | `Policy.sovereign_max_non_lattice()` | Pre-FIPS-207 non-lattice PQ hedge (blocked from v1.0) |
| `Suite.SOVEREIGN_BALANCED` | `0x0103` | `Policy.sovereign_balanced_non_mrae()` | Pre-FIPS-207 opt-in non-MRAE suite (blocked from v1.0) |
| `Suite.CNSA2_STRICT` | `0x0301` | `Policy.cnsa2_strict_opt_in()` | Opt-in CNSA 2.0 alignment (`MultiRecip` forbidden) |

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
