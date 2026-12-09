# CTQC JavaScript & TypeScript SDK (`bindings/js`, v0.2.0-alpha.1)

Zero-dependency WebAssembly (`wasm32-unknown-unknown`) ESM + TypeScript bindings for **CTQC** (`Node.js 19+/24` and modern browsers).

## Highlights

- **Zero npm runtime dependencies** & zero external WASM build tools (`wasm-bindgen`/`wasm-pack` not required — compiles straight to `wasm32-unknown-unknown`).
- **Full `CTAI-PQ-ENV v1` parity**:
  - Keygen (`kemKeygen`, `sigKeygen`) and cached handles (`expandKemKey`, `prepareSigKey`) across all 8 suites (`0x0101..0x0301`).
  - `0x01 SingleRecip` Sign-then-Encrypt (`seal`, `sealPrepared`, `open`, `openExpanded`).
  - `0x02 MultiRecip` Broadcast (`multiSeal`, `multiSealPrepared`, `multiOpen`, `multiOpenExpanded` in `RoutingHint` & `Anonymous` modes).
  - `0x03 Signed` Attached & Detached Containers (`sign`, `signPrepared`, `verify`).
  - `0x04 StreamChunk` Stateful Streaming AEAD (`createStreamSealer`, `createStreamOpener`, `streamOpenerNewExpanded`).
  - Cleartext header metadata inspection (`inspectHeader`).
- **CSPRNG & Zeroization**: Host CSPRNG bridge (`env.ctai_get_random`) uses `globalThis.crypto.getRandomValues` chunked at `<= 64 KiB`; every WASM heap allocation containing seeds, plaintexts, or envelopes (as well as temporary UTF-8 string buffers encoded for `plaintext`/`message`) is cryptographically zeroized before deallocation in `finally {}` blocks. Use `kp.zeroize()` or `zeroize(bytes)` to wipe JS-side private seeds and plaintext buffers when finished.

## Building & Loading the WebAssembly Module

### Git Checkout (Workspace Development)

From the repository root:

```sh
rustup target add wasm32-unknown-unknown
RUSTFLAGS="-C target-feature=+simd128" cargo build --release -p ctai-wasm --target wasm32-unknown-unknown
```

This emits `target/wasm32-unknown-unknown/release/ctai_wasm.wasm`. In a git checkout, calling `initCtai()` with no arguments in Node.js automatically resolves `CTAI_WASM_PATH` if set, or falls back to the workspace release binary at `target/wasm32-unknown-unknown/release/ctai_wasm.wasm`.

### Standalone npm Install (`ctqc`)

The npm package (`0.2.0-alpha.1`) is pure ESM + TypeScript declarations and does **not** bundle a prebuilt `.wasm` binary inside `bindings/js/`:

- **Pass a source explicitly** via `initCtai(wasmUrlOrBytes)` (`URL`, filesystem path, `file://` / `https://` / `data:` URL string, `ArrayBuffer`, or `Uint8Array`), **or**
- **In Node.js**, set `CTAI_WASM_PATH=/path/to/ctai_wasm.wasm` before calling `initCtai()`.

## Node.js Usage

```js
import { initCtai, Policy, Suite, zeroize } from 'ctqc';

// Git checkout: auto-loads target/wasm32-unknown-unknown/release/ctai_wasm.wasm.
// Standalone npm: pass initCtai(wasmUrlOrBytes) or set CTAI_WASM_PATH.
const ctai = await initCtai();

const bob = ctai.kemKeygen({ suite: Suite.DEFAULT, epoch: 1 });
const alice = ctai.sigKeygen({ suite: Suite.DEFAULT, epoch: 1 });

try {
  const envelope = ctai.seal({
    suite: Suite.DEFAULT,
    policy: Policy.SOVEREIGN_MAX,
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
    policy: Policy.SOVEREIGN_MAX,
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

| Suite Constant | Codepoint | Policy Preset Constant | Notes |
| --- | --- | --- | --- |
| `Suite.SOVEREIGN_MAX_HQC` | `0x0101` | `Policy.SOVEREIGN_MAX_NON_LATTICE` | Non-lattice PQ hedge (`ML-KEM-1024 + HQC-256 + X448`, `AES-256-GCM-SIV + RtC-384`) |
| `Suite.SOVEREIGN_MAX_FRODO` / `Suite.DEFAULT` | `0x0102` | `Policy.SOVEREIGN_MAX` | Interim default (`ML-KEM-1024 + FrodoKEM-1344 + X448`, `XChaCha20-SIV + RtC-384`) |
| `Suite.SOVEREIGN_BALANCED` | `0x0103` | `Policy.SOVEREIGN_BALANCED_NON_MRAE` | Opt-in non-MRAE high-throughput suite |
| `Suite.SOVEREIGN_TURBO_MRAE` | `0x0112` | `Policy.SOVEREIGN_MAX` | High-frequency Turbo MRAE (`AES-256-GCM-SIV + TurboSHAKE256 RtC-384`, Matrix A cacheable) |
| `Suite.SOVEREIGN_TURBO_SW_MRAE` | `0x0113` | `Policy.SOVEREIGN_MAX` | Pure-software Turbo MRAE (`XChaCha20-TurboSIV + TurboSHAKE256 RtC-384`, Matrix A cacheable) |
| `Suite.SOVEREIGN_STREAM_AEGIS` | `0x0114` | `Policy.SOVEREIGN_STREAM_HFT` | Opt-in non-MRAE HFT streaming suite (`AEGIS-256 + TurboSHAKE256 CTX-384`, Matrix A cacheable) |
| `Suite.INTEROP_XWING` | `0x0201` | `Policy.INTEROP_XWING` | IETF X-Wing + RFC 10073 `ML-DSA-65 + Ed25519` |
| `Suite.CNSA2_STRICT` | `0x0301` | `Policy.CNSA2_STRICT_OPT_IN` | Opt-in DoD/NSS CNSA 2.0 (`MultiRecip` forbidden) |
