# CTQC JavaScript & TypeScript SDK (`bindings/js`, v0.2.0-alpha.1)

Zero-dependency WebAssembly (`wasm32-unknown-unknown`) ESM + TypeScript bindings for **CTQC** (`Node.js 19+/24` and modern browsers). Start with `Policy.PRODUCTION_V1_SOVEREIGN` / `Policy.PRODUCTION_V1_COMPACT` or the production-first **`createProductionV1Client`** helper to stay locked to the audited-scope `ctqc.prod.v1` profile (`0x0102` and `0x0201` over `0x01`–`0x04`).

## Highlights

- **Zero npm runtime dependencies** & zero external WASM build tools (`wasm-bindgen`/`wasm-pack` not required — compiles straight to `wasm32-unknown-unknown`).
- **Production-first defaults**: `Policy.PRODUCTION_V1_{SOVEREIGN,COMPACT,ANY}` and `createProductionV1Client` keep applications locked to `ctqc.prod.v1`, rejecting non-v1 suites and experimental protocols (`0x05`, `0x07`, `0x08`) with `Status.POLICY_VIOLATION`.
- **Full `CTAI-PQ-ENV v1` parity**:
  - Keygen (`kemKeygen`, `sigKeygen`) and cached handles (`expandKemKey`, `prepareSigKey`) across all 8 suites (`0x0101..0x0301`).
  - `0x01 SingleRecip` Sign-then-Encrypt (`seal`, `sealPrepared`, `open`, `openExpanded`).
  - `0x02 MultiRecip` Broadcast (`multiSeal`, `multiSealPrepared`, `multiOpen`, `multiOpenExpanded` in `RoutingHint` & `Anonymous` modes).
  - `0x03 Signed` Attached & Detached Containers (`sign`, `signPrepared`, `verify`, `verifySignedFaultHardened`).
  - `0x04 StreamChunk` Stateful Streaming AEAD (`createStreamSealer`, `createStreamOpener`, `streamOpenerNewExpanded`) and atomic complete-stream staging (`openAtomicStreamExpanded`, where `maxOutputBytes = 0` defaults to `64 MiB`, values `> 256 MiB` fail closed with `Status.INVALID_ARGUMENT`, and `requireSenderSignature: true` is rejected with `Status.POLICY_VIOLATION` because `0x04` streams guarantee complete-stream integrity rather than asymmetric sender identity).
  - Misuse-resistant application layer: deterministic `CTAI-CTX-v1` canonical context (`ExpectedContext`, `encodeCanonicalContext` normalizing ASCII-decimal timestamps to canonical 8-byte BE `i64`), mandatory-signature authenticated objects & recipient-bound third-party verifiable Sign-then-Encrypt non-repudiation receipts (`sealAuthenticatedObjectPrepared`, `openAuthenticatedObjectExpanded`, `openAuthenticatedObjectExpandedWithReceipt`, `verifySteReceipt` requiring both `senderVk` and `expectedRecipientEk`).
  - Cleartext header metadata inspection (`inspectHeader`, including `EnvelopeType.SEEKABLE_ARCHIVE = 0x08`).
- **CSPRNG & Zeroization**: Host CSPRNG bridge (`env.ctai_get_random`) uses `globalThis.crypto.getRandomValues` chunked at `<= 64 KiB`; every WASM heap allocation containing seeds, plaintexts, or envelopes (as well as temporary UTF-8 string buffers encoded for `plaintext`/`message`) is cryptographically zeroized before deallocation in `finally {}` blocks. Use `kp.zeroize()` or `zeroize(bytes)` to wipe JS-side private seeds and plaintext buffers when finished.

## Building & Loading the WebAssembly Module

### Git Checkout (Workspace Development)

From the repository root:

```sh
rustup target add wasm32-unknown-unknown
RUSTFLAGS="-C target-feature=+simd128" cargo build --release -p ctai-wasm --target wasm32-unknown-unknown
```

This emits `target/wasm32-unknown-unknown/release/ctai_wasm.wasm`. In a git checkout, calling `initCtai()` with no arguments in Node.js automatically resolves `CTAI_WASM_PATH` if set, or falls back to the workspace release binary at `target/wasm32-unknown-unknown/release/ctai_wasm.wasm`.

### Pre-Sizing WASM Linear Memory for Secret Hygiene

When WebAssembly grows linear memory via `memory.grow()`, the host engine allocates a new backing `ArrayBuffer` and detaches old `TypedArray` / `DataView` views; any previously allocated engine buffer is no longer addressable by WASM zeroization routines until reclaimed by the JS runtime.

For production workloads holding cached keys (`expandKemKey` with `cacheMatrixA: true`), sealing authenticated objects, or staging large streams via `openAtomicStreamExpanded`, pre-size initial linear memory at link time so `memory.grow()` does not trigger during active secret operations:

```sh
# Pre-size initial linear memory to 16 MiB (or larger when staging multi-MiB atomic streams)
RUSTFLAGS="-C target-feature=+simd128 -C link-arg=--initial-memory=16777216" \
  cargo build --release -p ctai-wasm --target wasm32-unknown-unknown
```

For custom hosts using imported memory (`-C link-arg=--import-memory`), allocate a `WebAssembly.Memory` with sufficient `initial` pages (each page is `64 KiB`, e.g., `initial: 256` for `16 MiB`) up front so the backing `ArrayBuffer` never detaches mid-operation.

### Standalone npm Install (`ctqc`)

The npm package (`0.2.0-alpha.1`) is pure ESM + TypeScript declarations and does **not** bundle a prebuilt `.wasm` binary inside `bindings/js/`:

- **Pass a source explicitly** via `initCtai(wasmUrlOrBytes)` (`URL`, filesystem path, `file://` / `https://` / `data:` URL string, `ArrayBuffer`, or `Uint8Array`), **or**
- **In Node.js**, set `CTAI_WASM_PATH=/path/to/ctai_wasm.wasm` before calling `initCtai()`.

## Node.js Usage (`PRODUCTION_V1_SOVEREIGN`)

```js
import { initCtai, Policy, Suite, zeroize } from 'ctqc';

// Git checkout: auto-loads target/wasm32-unknown-unknown/release/ctai_wasm.wasm.
// Standalone npm: pass initCtai(wasmUrlOrBytes) or set CTAI_WASM_PATH.
// For a production-first client locked to ctqc.prod.v1, see also `createProductionV1Client`.
const ctai = await initCtai();

const bob = ctai.kemKeygen({ suite: Suite.DEFAULT, epoch: 1 });
const alice = ctai.sigKeygen({ suite: Suite.DEFAULT, epoch: 1 });

try {
  const envelope = ctai.seal({
    suite: Suite.DEFAULT,
    policy: Policy.PRODUCTION_V1_SOVEREIGN,
    minEpoch: 1,
    requireSenderSignature: true,
    recipientEk: bob.ek,
    senderSeed: alice.seed,
    senderEpoch: 1,
    plaintext: 'Confidential post-quantum payload',
    aad: 'context:v1',
  });

  const plaintext = ctai.open({
    suite: Suite.DEFAULT,
    policy: Policy.PRODUCTION_V1_SOVEREIGN,
    minEpoch: 1,
    requireSenderSignature: true,
    recipientSeed: bob.seed,
    recipientEpoch: 1,
    expectedSenderVk: alice.vk,
    envelope,
    aad: 'context:v1',
  });

  console.log(new TextDecoder().decode(plaintext));
  zeroize(plaintext);
} finally {
  bob.zeroize();
  alice.zeroize();
}
```

Run the included Node.js quickstart and test suite:

```sh
node bindings/js/examples/quickstart.mjs
node --test bindings/js/tests/test_ctai.mjs
```

## Misuse-Resistant Application Layer (`ExpectedContext`, Receipts & Atomic Streams)

Use `ExpectedContext` to bind mandatory application metadata into canonical `CTAI-CTX-v1` associated data (never emitted in cleartext headers), enforce mandatory sender authentication with third-party verifiable Sign-then-Encrypt receipts, verify signatures with double-checked fault hardening, and stage streamed plaintexts atomically until the terminal chunk authenticates:

```js
import {
  ExpectedContext,
  Policy,
  Suite,
  initCtai,
  zeroize,
} from 'ctqc';

const ctai = await initCtai();
const bob = ctai.kemKeygen({ suite: Suite.SOVEREIGN_MAX_FRODO, epoch: 1 });
const alice = ctai.sigKeygen({ suite: Suite.SOVEREIGN_MAX_FRODO, epoch: 1 });
const bobExpanded = ctai.expandKemKey({ seed: bob.seed, suite: Suite.SOVEREIGN_MAX_FRODO, epoch: 1 });
const alicePrepared = ctai.prepareSigKey({ seed: alice.seed, suite: Suite.SOVEREIGN_MAX_FRODO, epoch: 1 });

try {
  const ctx = ExpectedContext.standardObjectV1({
    tenant: 'acme-corp',
    application: 'billing-service',
    purpose: 'invoice-storage',
    record_type: 'ledger-entry',
    object_id: 'inv-2026-0001',
    policy_version: '2026.1',
  });

  const envelope = ctai.sealAuthenticatedObjectPrepared(
    Suite.SOVEREIGN_MAX_FRODO,
    bob.ek,
    alicePrepared,
    'Confidential signed invoice',
    ctx,
    Policy.PRODUCTION_V1_SOVEREIGN,
  );

  const { plaintext, receipt } = ctai.openAuthenticatedObjectExpandedWithReceipt(
    Suite.SOVEREIGN_MAX_FRODO,
    bobExpanded,
    alice.vk,
    envelope,
    ctx,
    Policy.PRODUCTION_V1_SOVEREIGN,
  );

  // Any third-party verifier checks the receipt bound to BOTH senderVk AND expectedRecipientEk
  // with ZERO recipient private key material:
  ctai.verifySteReceipt(
    Suite.SOVEREIGN_MAX_FRODO,
    alice.vk,
    bob.ek,
    plaintext,
    ctx,
    receipt,
    Policy.PRODUCTION_V1_SOVEREIGN,
  );

  zeroize(plaintext);
} finally {
  bobExpanded.close();
  alicePrepared.close();
  bob.zeroize();
  alice.zeroize();
}
```

> **Atomic Stream Security Boundary (`openAtomicStreamExpanded`):** `0x04 StreamChunk` guarantees confidentiality, chunk ordering, and complete-stream integrity (rejecting truncation if the final chunk is missing), **not** asymmetric sender identity. Passing `requireSenderSignature: true` to `openAtomicStreamExpanded` fails closed with `CtaiError` (`Status.POLICY_VIOLATION`) so callers cannot mistakenly assume a stream proves who sent it. When you need asymmetric sender authentication, use `sealAuthenticatedObjectPrepared` / `openAuthenticatedObjectExpanded` (or authenticate a stream manifest with `0x03 Signed`).

## Browser Usage

Serve `ctai_wasm.wasm` with `Content-Type: application/wasm` (automatic fallback to `arrayBuffer()` if needed) and pass its `URL` or `ArrayBuffer`/`Uint8Array` to `initCtai`:

```js
import { initCtai, Policy, Suite } from './bindings/js/src/index.mjs';

const ctai = await initCtai(new URL('/assets/ctai_wasm.wasm', import.meta.url));
const kp = ctai.kemKeygen({ suite: Suite.INTEROP_XWING, epoch: 1 });
```

## TypeScript Support

Full type definitions are bundled at [`src/index.d.ts`](./src/index.d.ts) and exported via `package.json` `"types"`.

```ts
import { initCtai, Suite, Policy, CtaiError, Status } from 'ctqc';

const ctai = await initCtai();
try {
  const header = ctai.inspectHeader(someBytes);
  console.log(header.suite, header.envelopeType, header.keyEpoch);
} catch (err) {
  if (err instanceof CtaiError && err.code === Status.MALFORMED_HEADER) {
    console.error('Rejected malformed envelope');
  }
}
```

## Suite & Policy Reference

| Suite Constant | Codepoint | Recommended Policy Preset | Notes |
| --- | --- | --- | --- |
| `Suite.SOVEREIGN_MAX_FRODO` / `Suite.DEFAULT` | `0x0102` | `Policy.PRODUCTION_V1_SOVEREIGN` | **v1.0 Production Profile** — maximum long-term protection (`X448 + ML-KEM-1024 + FrodoKEM-1344`, `XChaCha20-SIV + RtC-384`) |
| `Suite.INTEROP_XWING` | `0x0201` | `Policy.PRODUCTION_V1_COMPACT` | **v1.0 Production Profile** — fast, compact (`X-Wing` + `RFC 10073` `ML-DSA-65 + Ed25519`) |
| `Suite.SOVEREIGN_TURBO_MRAE` | `0x0112` | `Policy.SOVEREIGN_MAX` | Opt-in `v0.3` Turbo MRAE (`AES-256-GCM-SIV + TurboSHAKE256 RtC-384`, Matrix $A$ cacheable) |
| `Suite.SOVEREIGN_TURBO_SW_MRAE` | `0x0113` | `Policy.SOVEREIGN_MAX` | Opt-in `v0.3` SW-CT Turbo MRAE (`XChaCha20-TurboSIV + TurboSHAKE256 RtC-384`, Matrix $A$ cacheable) |
| `Suite.SOVEREIGN_STREAM_AEGIS` | `0x0114` | `Policy.SOVEREIGN_STREAM_HFT` | Opt-in `v0.3` non-MRAE HFT stream (`AEGIS-256 + TurboSHAKE256 CTX-384`, Matrix $A$ cacheable) |
| `Suite.SOVEREIGN_MAX_HQC` | `0x0101` | `Policy.SOVEREIGN_MAX_NON_LATTICE` | Pre-FIPS-207 non-lattice PQ hedge (blocked from v1.0) |
| `Suite.SOVEREIGN_BALANCED` | `0x0103` | `Policy.SOVEREIGN_BALANCED_NON_MRAE` | Pre-FIPS-207 opt-in non-MRAE suite (blocked from v1.0) |
| `Suite.CNSA2_STRICT` | `0x0301` | `Policy.CNSA2_STRICT_OPT_IN` | Opt-in DoD/NSS CNSA 2.0 alignment (`MultiRecip` forbidden) |
