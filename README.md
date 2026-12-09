<div align="center">

# CTQC
### Crimsontide Quantum Cryptographic

**Anti-monoculture post-quantum encryption and signatures in pure Rust — usable from Rust, C/C++, Python, JavaScript/TypeScript, and Java 22–25.**

*Built in Kingston, Jamaica 🇯🇲 by [CrimsontideAI Limited](https://crimsontide.ai)*

<p>
  <a href="https://github.com/jcrimsontide/CTQC/actions/workflows/ci.yml"><img src="https://github.com/jcrimsontide/CTQC/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="#license"><img src="https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-blue.svg" alt="License"></a>
  <a href="rust-toolchain.toml"><img src="https://img.shields.io/badge/rust-1.100.1%20%7C%202024-orange.svg" alt="Rust"></a>
  <a href="#verification--benchmarks"><img src="https://img.shields.io/badge/embedded-no__std%20ready-brightgreen.svg" alt="Embedded Ready"></a>
  <a href="formal/README.md"><img src="https://img.shields.io/badge/ProVerif%202.05-16%2F16%20Verified-success.svg" alt="ProVerif"></a>
  <a href="docs/benchmarks-v0.3.md"><img src="https://img.shields.io/badge/dudect-17%2F17%20Pass-success.svg" alt="dudect"></a>
</p>

<p>
  <a href="#why-ctqc">Why CTQC</a> &nbsp;·&nbsp;
  <a href="#how-it-works">How It Works</a> &nbsp;·&nbsp;
  <a href="#choose-a-suite">Suites</a> &nbsp;·&nbsp;
  <a href="#quick-start">Quick Start</a> &nbsp;·&nbsp;
  <a href="#use-from-any-language">Languages</a> &nbsp;·&nbsp;
  <a href="#verification--benchmarks">Benchmarks</a> &nbsp;·&nbsp;
  <a href="#ctqc-vs-nsa-cnsa-20">vs. CNSA 2.0</a>
</p>

</div>

> [!IMPORTANT]
> **Release Status: `0.2.0-alpha.1` (Pre-v1.0 Alpha — v0.3 High-Frequency Track)**
>
> All 8 cryptographic suites (`0x0101`–`0x0301`), canonical wire envelopes (`0x01`–`0x04`, `0x05 SessionChannel`, `0x07 MerkleBatchSigned`), C/Python/JS-WASM/Java 22–25 SDKs, Gate 3 zero-division disassembly checks (default & `portable-scalar`), fault/abuse suites, and `cargo-deny` pass in CI today; `17/17` pooled-threshold `dudect` classes and `16/16` ProVerif 2.05 proofs (covering `0x01`–`0x04` v0.1 profiles) pass in release verification runs. Independent third-party audit of all Tier-2 crates and bespoke v0.3 modules (`FrodoKEM-1344-SHAKE`, `slh_dsa_fast.rs`, `X448`, `XChaCha20-SIV`, `XChaCha20-TurboSIV`, `turbo_hash.rs`, `aegis256.rs`, `simd_accel.rs`, `0x05 SessionChannel`, `0x07 MerkleBatchSigned`, `CtaiFastDrbg`, pre-FIPS-207 `hqc-kem`) is required before `v1.0` and tracked in [`docs/tier2-audit-checklist.md`](docs/tier2-audit-checklist.md). See [`SECURITY.md`](SECURITY.md) for disclosure.

---

## Why CTQC

Today's internet relies on RSA and Elliptic Curve Cryptography — both broken by a future quantum computer. Attackers do not need to wait: under **Harvest Now, Decrypt Later**, encrypted traffic and backups captured today can be decrypted years from now.

Baseline standards like **NSA CNSA 2.0** (`ML-KEM-1024`, `ML-DSA-87`, `AES-256-GCM`) are a good first step, but leave three major real-world gaps:

| Gap in Traditional PQC | What Goes Wrong | How CTQC Solves It |
|---|---|---|
| **Single-family math** | CNSA 2.0 uses structured lattices for both key exchange and signatures. One mathematical break compromises both. | Combines **multiple unrelated math families** (classical ECC + two distinct PQ KEMs; lattice + hash-based signatures). |
| **Fragile symmetric ciphers** | `AES-256-GCM` collapses on nonce reuse (VM snapshots, forks) and is not key-committing. | Uses **nonce-reuse-resistant AEAD** (`XChaCha20-SIV` / `AES-256-GCM-SIV`) with a **`KMAC256` key commitment**. |
| **Insecure protocol glue** | Raw algorithms leave wire framing, downgrade checks, stream truncation, and memory safety to each app. | Provides one canonical, zero-`panic!()`, `#![no_std]` Rust **wire envelope** (`CTAI-PQ-ENV v1`) — plus opt-in CNSA 2.0 (`0x0301`). |

---

## How It Works

Every `seal` and `open` operation passes through five strict layers in order:

```mermaid
flowchart LR
    A["1. Policy Gate"] --> B["2. Hybrid KEM"] --> C["3. Inner Signature"] --> D["4. Hardened AEAD"] --> E["5. Wire Envelope"]
```

1. **Policy & Epoch Gate (`MinimumPolicy`)** — Blocks weak suites, expired `key_epoch`s, and unsigned downgrades before touching secret keys.
2. **Three Independent Locks (`CTAI-KEM-COMB-v1`)** — Combines classical `X448` with two distinct post-quantum KEMs (`ML-KEM-1024` + `FrodoKEM-1344-SHAKE` or `HQC-256`). Your session key stays safe even if 2 of 3 fail.
3. **Signed Inside the Box (`CTAI-STE-v2`)** — Signs the payload, AAD, and full recipient list with two PQ signature families (`ML-DSA-87` + hash-based `SLH-DSA`), re-verifies immediately to catch CPU bit-flips, and encrypts the signature *inside* the AEAD ciphertext.
4. **Mistake-Proof AEAD (`RtC CMT-4`)** — Encrypts with `XChaCha20-SIV` (100% constant-time in software) or `AES-256-GCM-SIV`, binding every ciphertext to one unique key, nonce, header, and message.
5. **Canonical Wire Envelope (`CTAI-PQ-ENV v1`)** — Strict binary format supporting single-recipient (`0x01`), named or anonymous group broadcast (`0x02`), attached/detached signatures (`0x03`), and truncation-proof streams (`0x04`).

---

## Choose a Suite

Every operation requires an explicit `MinimumPolicy`, so weaker or retired suites can never slip in silently.

| Suite | Best For | Algorithms | One-Shot Open *(1 KiB, Exp)* | Streaming / `0x05` *(1 KiB Seal / Open)* |
|---|---|---|---:|---:|
| **`0x0102`** *(Default)*<br>`DefaultSovereignSuite` | Maximum long-term secrecy; 100% software constant-time | **KEM:** `X448` + `ML-KEM-1024` + `FrodoKEM-1344`<br>**Sig:** `ML-DSA-87` + `SLH-DSA-256f`<br>**AEAD:** `XChaCha20-SIV` + `RtC-384` | `2.42 ms` *(1.16 ms cached $A$)* | `3.99 / 4.50 µs` *(`0x05`, 251k / 222k/s)* |
| **`0x0112`** *(v0.3 Turbo MRAE)*<br>`CtaiSovereignTurboMrae` | **High-frequency sovereign MRAE + CMT-4** (accepted by default policy) | **KEM:** `X448` + `ML-KEM-1024` + `FrodoKEM-1344`<br>**Sig:** `ML-DSA-87` + `SLH-DSA-256f`<br>**AEAD:** `AES-256-GCM-SIV` + `TurboSHAKE256 RtC-384` | `1.97 ms` *(1.09 ms cached $A$)* | **`0.95 / 1.23 µs`** *(`0x05`, 1.05M / 811k/s)* |
| **`0x0113`** *(v0.3 Turbo SW-MRAE)*<br>`CtaiSovereignTurboSwMrae` | High-frequency 100% software constant-time MRAE + CMT-4 (zero AES) | **KEM:** `X448` + `ML-KEM-1024` + `FrodoKEM-1344`<br>**Sig:** `ML-DSA-87` + `SLH-DSA-256f`<br>**AEAD:** `XChaCha20-TurboSIV` + `TurboSHAKE256 RtC-384` | `1.92 ms` *(1.17 ms cached $A$)* | **`2.64 / 2.82 µs`** *(`0x05`, 379k / 354k/s)* |
| **`0x0114`** *(Opt-In HFT Stream)*<br>`CtaiSovereignStreamAegis` | **Ultra-low-latency streaming sessions** (explicit non-MRAE opt-in) | **KEM:** `X448` + `ML-KEM-1024` + `FrodoKEM-1344`<br>**Sig:** `ML-DSA-87` + `SLH-DSA-256f`<br>**AEAD:** `AEGIS-256` + `TurboSHAKE256 CTX-384` | `2.31 ms` *(1.30 ms cached $A$)* | **`0.73 / 1.13 µs`** *(`0x05`, **1.38M** / 886k/s)* |
| **`0x0101`**<br>`CtaiSovereignMaxHqc` | Non-lattice PQ hedge (code-based + lattice; `0x0111`/`0x0115` reserved for final FIPS 207) | **KEM:** `X448` + `ML-KEM-1024` + `HQC-256`<br>**Sig:** `ML-DSA-87` + `SLH-DSA-256s`<br>**AEAD:** `AES-256-GCM-SIV` + `RtC-384` | `4.25 ms` | `1.93 / 2.04 µs` *(`0x04`, 518k / 490k/s)* |
| **`0x0201`**<br>`CtaiInteropXWing` | Fast, compact APIs, tokens, mobile & IETF interop (`X-Wing` + `RFC 10073`) | **KEM:** `ML-KEM-768` + `X25519` (`X-Wing`)<br>**Sig:** `ML-DSA-65` + `Ed25519` (`RFC 10073`)<br>**AEAD:** `AES-256-GCM-SIV` + `RtC-384` | `82.1 µs` | `2.00 / 2.56 µs` *(`0x04`, 501k / 391k/s)* |
| **`0x0103`**<br>`CtaiSovereignBalanced` | Balanced non-MRAE envelope profile (explicit opt-in) | **KEM:** `X25519` + `ML-KEM-1024` + `HQC-256`<br>**Sig:** `ML-DSA-87` + `Ed25519`<br>**AEAD:** `XChaCha20-Poly1305` + `RtC-384` | `4.28 ms` | `3.22 / 3.62 µs` *(`0x04`, 310k / 276k/s)* |
| **`0x0301`** *(Opt-In)*<br>`Cnsa2Strict` | Government / DoD compliance only (`MultiRecip` forbidden) | **KEM:** `ML-KEM-1024`<br>**Sig:** `ML-DSA-87`<br>**AEAD:** `AES-256-GCM` | `27.9 µs` | `0.68 / 0.83 µs` *(`0x04`, 1.47M / 1.21M/s)* |

*Legacy archive hybrid suite `0x0F01` (Classic McEliece hybrid) is disabled by default behind the `legacy-mceliece-hybrid-only` Cargo feature.*

---

## Quick Start

> [!NOTE]
> **New to Rust?** **Cargo** is Rust's build tool and package manager (like `npm`, `pip`, or `Maven`). You only need Rust `1.100.1` (auto-selected via [`rust-toolchain.toml`](rust-toolchain.toml)) to build the library once — Python, JavaScript/TypeScript, Java 22–25, and C/C++ apps run with **zero Rust required at runtime**.

### Clone & Verify Locally

```bash
git clone https://github.com/jcrimsontide/CTQC.git
cd CTQC

# Run unit, KAT, envelope, fault-injection & negative-abuse tests
cargo test --workspace --locked -- --skip dudect_

# Run the release self-check across all 8 suites, KT256/HopMAC256, 0x05 & 0x07
cargo run --release -p ctai-verify --bin ctai-verify-harness --locked

# Run all 17 pooled-threshold statistical constant-time (dudect) gates
cargo test --release -p ctai-verify --test dudect_suite --locked -- --nocapture

# Verify bare-metal ARM Cortex-M4F (no OS / no_std) compilation
rustup target add thumbv7em-none-eabihf
cargo check -p ctai-primitives -p ctai-combiners -p ctai-aead -p ctai-envelope \
  --target thumbv7em-none-eabihf --no-default-features --locked

# Build & verify a 100% pure-scalar software binary (disables CTQC's own SIMD/ASM paths via
# `--features portable-scalar` AND forces pure-Rust scalar backends across all RustCrypto deps;
# enforced in CI by Gate 3 `--forbid-hw-simd` with zero AES-NI / VAES / PCLMULQDQ / AVX2 / NEON crypto ops)
RUSTFLAGS='--cfg aes_backend="soft" --cfg chacha20_backend="soft" --cfg polyval_backend="soft" --cfg keccak_backend="soft"' \
  cargo build --release -p ctai-verify --features portable-scalar --bin ctai-verify-harness --locked
python3 ci/check_no_secret_div.py --binary target/release/ctai-verify-harness --audit-all-crypto-deps --forbid-hw-simd
```

### Minimal Rust Example

Add to `Cargo.toml`:

```toml
[dependencies]
ctai-primitives = { git = "https://github.com/jcrimsontide/CTQC" }
ctai-combiners  = { git = "https://github.com/jcrimsontide/CTQC" }
ctai-aead       = { git = "https://github.com/jcrimsontide/CTQC" }
ctai-envelope   = { git = "https://github.com/jcrimsontide/CTQC" }
zeroize         = "1.8"
```

```rust
use ctai_combiners::{
    keygen_from_seed, parse_encapsulation_key, parse_verifying_key, sig_keygen_from_seed,
};
use ctai_envelope::{open_envelope, seal_envelope};
use ctai_primitives::drbg::{CtaiDrbg, CtaiRng, OsEntropy};
use ctai_primitives::{
    CtaiError, DecapsulationSeed, DefaultSovereignSuite, MinimumPolicy, SigningSeed,
};
use zeroize::Zeroizing;

fn roundtrip() -> Result<(), CtaiError> {
    let mut rng = CtaiDrbg::new_from_entropy(OsEntropy)?;
    let policy = MinimumPolicy::sovereign_max(1);

    let mut bob_seed = Zeroizing::new([0u8; 64]);
    let mut alice_seed = Zeroizing::new([0u8; 64]);
    rng.fill_bytes(&mut *bob_seed)?;
    rng.fill_bytes(&mut *alice_seed)?;

    let bob_sk = DecapsulationSeed::<DefaultSovereignSuite>::from_seed(*bob_seed, 1);
    let bob_ek = parse_encapsulation_key::<DefaultSovereignSuite>(
        keygen_from_seed(&bob_sk)?.as_wire_bytes(),
    )?;
    let alice_sk = SigningSeed::<DefaultSovereignSuite>::from_seed(*alice_seed, 1);
    let alice_vk = parse_verifying_key::<DefaultSovereignSuite>(
        sig_keygen_from_seed(&alice_sk)?.as_wire_bytes(),
    )?;

    let aad = b"tenant:kingston|doc:q4-report";
    let env = seal_envelope(&mut rng, &bob_ek, Some(&alice_sk), b"Secret payload", aad, &policy)?;

    // Passing `Some(&alice_vk)` verifies the inner signature and blocks unsigned downgrades.
    let pt = open_envelope(&bob_sk, Some(&alice_vk), &env, aad, &policy)?;
    assert_eq!(pt.as_slice(), b"Secret payload");
    Ok(())
}
```

### 7 Runnable Rust Examples

Every workflow ships with a standalone, Clippy-clean example in [`crates/ctai-envelope/examples/`](crates/ctai-envelope/examples/). Run any of them with:

```bash
cargo run --release -p ctai-envelope --example <name> --locked
```

| Example (`<name>`) | Envelope | What It Demonstrates |
|---|---|---|
| [`01_single_recipient`](crates/ctai-envelope/examples/01_single_recipient.rs) | `0x01` SingleRecip | Sealed & signed message, AAD binding, tampered-header & unsigned-downgrade rejection |
| [`02_multi_recipient_anonymous`](crates/ctai-envelope/examples/02_multi_recipient_anonymous.rs) | `0x02` MultiRecip | Group broadcast in `RoutingHint` and constant-time `Anonymous` mode (`0x00^16`) |
| [`03_detached_signatures`](crates/ctai-envelope/examples/03_detached_signatures.rs) | `0x03` Signed | Attached & detached signatures under dual-PQC (`0x0102`) and IETF `RFC 10073` (`0x0201`) |
| [`04_streaming_encryption`](crates/ctai-envelope/examples/04_streaming_encryption.rs) | `0x04` StreamChunk | Multi-chunk file/network encryption with `StreamOpener::finish()` truncation defense |
| [`05_interop_and_cnsa2`](crates/ctai-envelope/examples/05_interop_and_cnsa2.rs) | Policy Opt-In | Default policy blocking weak suites vs. explicit `X-Wing` (`0x0201`) & `CNSA 2.0` (`0x0301`) |
| [`06_drbg_policy_and_fault_hardening`](crates/ctai-envelope/examples/06_drbg_policy_and_fault_hardening.rs) | Hardening | Fork-safe `CtaiDrbg`, `key_epoch` rotation, non-lattice policy & simulated fault detection |
| [`07_high_frequency_session_and_merkle`](crates/ctai-envelope/examples/07_high_frequency_session_and_merkle.rs) | `0x05` & `0x07` | Persistent `SessionChannel` (`0x0112`/`0x0114`, async PQ PCS rekey) & `MerkleBatchSigned` (1,024 items, 1 Dual-PQC sig) |

<details>
<summary><strong>Preview snippets: Multi-Recipient Anonymous, Detached Signatures &amp; Streaming</strong></summary>

#### Multi-Recipient Anonymous Broadcast (`0x02`)

```rust
use ctai_envelope::{RecipientMode, open_multi_recipient, seal_multi_recipient};

let env = seal_multi_recipient(
    &mut rng,
    &[&alice_ek, &bob_ek, &charlie_ek],
    RecipientMode::Anonymous,
    Some(&sender_sk),
    b"Board dispatch: encrypted once, hidden recipients",
    b"broadcast:kingston-hq",
    &policy,
)?;

// Enrolled recipient opens & verifies sender + membership
let pt = open_multi_recipient(&bob_sk, Some(&sender_vk), &env, b"broadcast:kingston-hq", &policy)?;

// Outsider executes identical constant-time work and fails uniformly
assert_eq!(
    open_multi_recipient(&eve_sk, Some(&sender_vk), &env, b"broadcast:kingston-hq", &policy),
    Err(CtaiError::AuthenticationFailed)
);
```

#### Detached Signature (`0x03`)

```rust
use ctai_envelope::{sign_envelope, verify_signed_envelope};

let sig_env = sign_envelope(&mut rng, &sender_sk, b"release-0.2.0.tar.gz", b"aad:release", true, &policy)?;
verify_signed_envelope(&sender_vk, &sig_env, Some(b"release-0.2.0.tar.gz"), b"aad:release", &policy)?;
```

#### Stateful Streaming with Truncation Defense (`0x04`)

```rust
use ctai_envelope::{StreamOpener, StreamSealer};

let mut sealer = StreamSealer::new(&mut rng, &bob_ek, b"stream:upload-42", &policy)?;
let c0 = sealer.seal_chunk(&mut rng, b"[chunk-0] header; ", false)?;
let c1 = sealer.seal_chunk(&mut rng, b"[chunk-1] data; ", false)?;
let c2 = sealer.seal_chunk(&mut rng, b"[chunk-2] eof.", true)?;

let mut opener = StreamOpener::new(&bob_sk, b"stream:upload-42".to_vec(), policy)?;
let _p0 = opener.open_chunk(&c0)?;
let _p1 = opener.open_chunk(&c1)?;
let _p2 = opener.open_chunk(&c2)?;
opener.finish()?; // Fails if the final chunk never arrived!
```

</details>

---

## Use From Any Language

Every SDK calls the **same Rust cryptographic core** with **100% byte-for-byte wire compatibility** — an envelope sealed in Python opens cleanly in Node.js WebAssembly, Java 22–25, C, and Rust (verified continuously in CI across `0x0102`, `0x0112`, `0x0113`, and `0x0114`).

| Language | Binding Layer | Runtime Dependencies | Guide |
|---|---|---|---|
| **C / C++** *(+ Go, C#, Swift, Zig)* | Standard C99/C++17 header [`ctai.h`](bindings/c/ctai.h) + `ctai_ffi` | `ctai_ffi.{dll,so,dylib}` | [`bindings/c/`](bindings/c/README.md) |
| **Python 3.9+** | Typed `ctqc` package (`ctypes`, `with` zeroization) | `ctai_ffi.{dll,so,dylib}` only | [`bindings/python/`](bindings/python/README.md) |
| **JavaScript / TypeScript** | ESM + `.d.ts` SDK (`wasm32` + Web Crypto entropy) | `ctai_wasm.wasm` (Node 19+ / Browser) | [`bindings/js/`](bindings/js/README.md) |
| **Java 22–25** | Pure FFM (`java.lang.foreign`, zero JNI) + Maven [`pom.xml`](bindings/java/pom.xml) | `ctai_ffi` (or bundled JAR resource) | [`bindings/java/`](bindings/java/README.md) |

Build the shared library and WebAssembly module once:

```bash
cargo build --release -p ctai-ffi --locked

rustup target add wasm32-unknown-unknown
RUSTFLAGS="-C target-feature=+simd128" cargo build --release -p ctai-wasm --target wasm32-unknown-unknown --locked
```

<details open>
<summary><strong>Python Quickstart</strong> — <code>bindings/python/examples/quickstart.py</code></summary>

```python
import ctqc as ctai

policy = ctai.Policy.sovereign_max(min_key_epoch=1)
with ctai.kem_keygen(ctai.Suite.DEFAULT, key_epoch=1) as bob, \
     ctai.sig_keygen(ctai.Suite.DEFAULT, key_epoch=1) as alice:
    envelope = ctai.seal(
        bob.ek,
        b"Confidential post-quantum payload",
        aad=b"tenant:kingston",
        sender_sk_seed=alice.sk_seed,
        sender_epoch=1,
        policy=policy,
    )
    plaintext = ctai.open_envelope(
        bob.sk_seed,
        envelope,
        expected_sender_vk=alice.vk,
        aad=b"tenant:kingston",
        policy=policy,
    )
```

</details>

<details>
<summary><strong>JavaScript / TypeScript Quickstart (Node.js &amp; Browsers)</strong> — <code>bindings/js/examples/quickstart.mjs</code></summary>

```javascript
import { initCtai, Suite, Policy } from "./bindings/js/src/index.mjs";

const ctai = await initCtai(); // Auto-loads ctai_wasm.wasm in Node.js; pass URL or Uint8Array in browsers
const bob = ctai.kemKeygen({ suite: Suite.DEFAULT, epoch: 1 });
const alice = ctai.sigKeygen({ suite: Suite.DEFAULT, epoch: 1 });

const envelope = ctai.seal({
  suite: Suite.DEFAULT,
  policy: Policy.SOVEREIGN_MAX,
  minEpoch: 1,
  recipientEk: bob.ek,
  senderSeed: alice.seed,
  senderEpoch: 1,
  plaintext: "Post-quantum encrypted right inside Node.js or the browser!",
  aad: "tenant:kingston",
});

const plaintext = ctai.open({
  suite: Suite.DEFAULT,
  policy: Policy.SOVEREIGN_MAX,
  minEpoch: 1,
  recipientSeed: bob.seed,
  recipientEpoch: 1,
  expectedSenderVk: alice.vk,
  envelope,
  aad: "tenant:kingston",
});
```

</details>

<details>
<summary><strong>Java 22–25 Quickstart (Zero JNI / Maven <code>ai.crimsontide:ctqc</code>)</strong> — <code>bindings/java/examples/Quickstart.java</code></summary>

```java
import ai.crimsontide.ctai.*;
import java.nio.charset.StandardCharsets;

Ctqc ctai = Ctqc.load();
try (KemKeypair bob = ctai.kemKeygen(Suite.DEFAULT, 1);
     SigKeypair alice = ctai.sigKeygen(Suite.DEFAULT, 1)) {
    byte[] aad = "tenant:kingston".getBytes(StandardCharsets.UTF_8);
    byte[] envelope = ctai.seal(
        Suite.DEFAULT, Policy.SOVEREIGN_MAX, bob.ek(),
        alice, "Hello from Java FFM!".getBytes(StandardCharsets.UTF_8), aad
    );
    byte[] opened = ctai.open(
        Suite.DEFAULT, Policy.SOVEREIGN_MAX, bob, alice.vk(), envelope, aad
    );
}
```

</details>

<details>
<summary><strong>C99 / C++17 Quickstart</strong> — <code>bindings/c/examples/quickstart.c</code></summary>

```c
#include "ctai.h"

uint8_t bob_seed[CTAI_SEED_BYTES], alice_seed[CTAI_SEED_BYTES];
CtaiBuffer bob_ek = {0}, alice_vk = {0}, env = {0}, pt = {0};
CtaiPolicy policy = { CTAI_POLICY_SOVEREIGN_MAX, 1, 0, {0, 0, 0} };

ctai_kem_keygen(CTAI_SUITE_DEFAULT, 1, bob_seed, &bob_ek);
ctai_sig_keygen(CTAI_SUITE_DEFAULT, 1, alice_seed, &alice_vk);
ctai_seal(CTAI_SUITE_DEFAULT, &policy, bob_ek.ptr, bob_ek.len,
          alice_seed, 1, (const uint8_t *)"Hello from C99!", 15, NULL, 0, &env);
ctai_open(CTAI_SUITE_DEFAULT, &policy, bob_seed, 1,
          alice_vk.ptr, alice_vk.len, env.ptr, env.len, NULL, 0, &pt);

/* Cryptographically wipes [0..cap] before freeing */
ctai_buffer_free(&pt); ctai_buffer_free(&env);
ctai_buffer_free(&alice_vk); ctai_buffer_free(&bob_ek);
```

</details>

---

## Verification & Benchmarks

### Assurance Gates (`0.2.0-alpha.1`)

| Assurance Gate | What Is Verified | Status |
|---|---|---|
| **KATs, Tests & Cross-Platform CI** | FIPS 203/204/205, ISO `FrodoKEM-1344`, `X-Wing`, `RFC 10073`, `RFC 9861`, `RFC 10032` KATs; Linux/macOS/Windows CI; bare-metal ARM Cortex-M4F; C, Python, WASM & Java cross-interop (`0x0102`, `0x0112`–`0x0114`) | **PASS** (`7/7` CI jobs) |
| **Formal Protocol Proof (`ProVerif 2.05`)** | 882-line symbolic model ([`formal/ctai_envelope_v1.pv`](formal/ctai_envelope_v1.pv)) covering `0x01`–`0x04` v0.1 profiles (`k-1` KEM secrecy, downgrades, co-recipient tampering & streams); *v0.3 `0x05`/`0x07`/`0x0112`–`0x0114` not yet modeled* | **PASS** (`16/16` true + `7/7` sanity on `0x01`–`0x04`, release run) |
| **Secret Division & Pure-Scalar Scan (`Gate 3`)** | Release disassembly across default & `portable-scalar` harness and `ctai_ffi` symbols (Windows PE & Linux ELF) ensuring 0 secret-path CPU `div`, plus `--forbid-hw-simd` on `portable-scalar` with RustCrypto `soft` `RUSTFLAGS` proving 0 AES-NI/VAES/PCLMULQDQ/ARMv8-Crypto ops | **PASS** (`0` owned / `0` unaudited / `0` hw-simd) |
| **Constant-Time Timing (`dudect`)** | Pooled 95th-percentile Welch's *t*-test across `17` secret paths (v0.1 + v0.3 detached & in-place AEADs, `Frodo1344ExpandedKey` cached/uncached, anonymous `MultiRecip`) | **PASS** (`17/17`, `max \|t\| = 3.105 < 4.5`, release run) |
| **Fault, Abuse & Supply Chain** | Synthetic signing bit-flips, policy/AAD/`0x05` rekey abuse tests, and `cargo-deny` v2 (advisories, licenses, bans, sources) | **PASS** |
| **External Audit & Linux Taint Runs** | Valgrind `TIMECOP` / `BINSEC/Rel` harnesses built ([`ci/`](ci/)); independent Tier-2 external audit required before `v1.0` | **Tracked** ([checklist](docs/tier2-audit-checklist.md)) |

### Envelope & High-Frequency Latency (`--release`, `x86_64`, Direct Measurements)

Full v0.3 before/after benchmarks, `0x05 SessionChannel`, `0x07 MerkleBatchSigned`, and `17`-class `dudect` tables are documented in [`docs/benchmarks-v0.3.md`](docs/benchmarks-v0.3.md).

| Suite / Protocol | Profile | One-Shot Seal *(1 KiB)* | One-Shot Open *(1 KiB, Exp)* | High-Frequency Throughput *(1 Core, Seal / Open)* |
|---|---|---:|---:|---:|
| **`0x05` · `0x0114`** | `SessionChannel` (`AEGIS-256 + CTX-384`) | — | — | **`1.38M / 886k/s`** *(1 KiB, 1.41 GB/s)* · **`1.67M/s`** *(64 B seal)* |
| **`0x05` · `0x0112`** | `SessionChannel` (`AES-GCM-SIV + Turbo RtC-384`, MRAE) | — | — | **`1.05M / 811k/s`** *(1 KiB, 1.08 GB/s)* · **`1.62M / 1.12M/s`** *(64 B)* |
| **`0x07` · `0x0102`** | `MerkleBatchSigned` (`ML-DSA-87 + SLH-DSA-256f`, $B=4096$, `64 B` leaves) | — | — | **`307k/s`** sign (`13.33 ms`/batch) · **`270k/s`** proof verify (`3.71 µs`) |
| **`0x0102`** | `CTAI-Sovereign-Max-Frodo` *(Default)* | `1.81 ms` | `2.42 ms` *(1.16 ms cached $A$)* | `251k / 222k/s` (`0x05` 1 KiB) · `505k/s` *(256 B seal)* |
| **`0x0112`** | `CTAI-Sovereign-Turbo-MRAE` | `2.06 ms` | `1.97 ms` *(1.09 ms cached $A$)* | `640k / 556k/s` (`0x04` Stream 1 KiB) |
| **`0x0113`** | `CTAI-Sovereign-Turbo-SW-MRAE` | `1.83 ms` | `1.92 ms` *(1.17 ms cached $A$)* | `379k / 354k/s` (`0x05` 1 KiB) · `935k/s` *(64 B seal)* |
| **`0x0114`** | `CTAI-Sovereign-Stream-AEGIS` *(Opt-In)* | `1.87 ms` | `2.31 ms` *(1.30 ms cached $A$)* | `946k / 826k/s` (`0x04` Stream 1 KiB) |
| **`0x0101`** | `CTAI-Sovereign-Max-HQC` *(Non-Lattice)* | `2.69 ms` | `4.25 ms` | `518k / 490k/s` (`0x04` Stream 1 KiB) |
| **`0x0103`** | `CTAI-Sovereign-Balanced` *(Non-MRAE)* | `2.71 ms` | `4.28 ms` | `310k / 276k/s` (`0x04` Stream 1 KiB) |
| **`0x0201`** | `CTAI-Interop-XWing` *(IETF)* | `82.6 µs` | `82.1 µs` | `501k / 391k/s` (`0x04` Stream 1 KiB) |
| **`0x0301`** | `CNSA-2.0-Strict` *(Opt-In)* | `35.5 µs` | `27.9 µs` | `1.47M / 1.21M/s` (`0x04` Stream 1 KiB) |

<details>
<summary><strong>Detailed primitive timings (KEM Encap/Decap &amp; Sign/Verify — v0.3 SIMD + Multi-Core)</strong></summary>

Full methodology, before/after speedup ratios (up to `20×` on one-shot FrodoKEM/SLH-DSA and `>10,000×` via `0x05`/`0x07`), and `17`-class `dudect` stats are in [`docs/benchmarks-v0.3.md`](docs/benchmarks-v0.3.md) (baseline preserved in [`docs/benchmarks-v0.1.md`](docs/benchmarks-v0.1.md)).

| Suite | KEM Encap | KEM Decap *(Expanded)* | Sign *(Prepared, 1 KiB, w/ verify-after-sign)* | Verify *(1 KiB)* |
|---|---:|---:|---:|---:|
| **`0x0102`** | `1.68 ms` | `2.14 ms` *(1.16 ms cached $A$)* | **`9.55 ms`** *(down from 144.6 ms)* | `1.44 ms` |
| **`0x0112`** | `2.07 ms` | `1.89 ms` *(1.09 ms cached $A$)* | `10.53 ms` | `2.05 ms` |
| **`0x0113`** | `1.79 ms` | `1.85 ms` *(1.17 ms cached $A$)* | `10.39 ms` | `1.52 ms` |
| **`0x0114`** | `1.68 ms` | `2.43 ms` *(1.30 ms cached $A$)* | `11.00 ms` | `1.84 ms` |
| **`0x0101`** | `2.52 ms` | `3.95 ms` | **`65.89 ms`** *(down from 1,232.5 ms)* | `0.86 ms` |
| **`0x0103`** | `2.79 ms` | `4.84 ms` | `0.39 ms` | `0.14 ms` |
| **`0x0201`** | `79.8 µs` | `59.5 µs` | `0.27 ms` | `0.09 ms` |
| **`0x0301`** | `22.9 µs` | `20.9 µs` | `0.25 ms` | `0.11 ms` |

</details>

---

## CTQC vs. NSA CNSA 2.0

CTQC includes opt-in CNSA 2.0 (`0x0301`) for regulatory compliance while going further in its Sovereign profiles (`0x0102` / `0x0101`):

| Threat / Requirement | NSA CNSA 2.0 (`0x0301`) | CTQC Sovereign (`0x0102` / `0x0101`) |
|---|---|---|
| **Structured-lattice breakthrough** | Single family (`ML-KEM` + `ML-DSA`) | **Multi-family hedge** (`X448` + `ML-KEM` + `FrodoKEM`/`HQC`; `ML-DSA` + `SLH-DSA`) |
| **Nonce reuse (VM snapshot / fork)** | `AES-256-GCM` fails catastrophically | **Nonce-reuse-resistant** (`XChaCha20-SIV` / `AES-256-GCM-SIV`) |
| **Multi-key forgery (`CMT-4`)** | Not key-committing | **`KMAC256` commitment** binds key, nonce, AAD & message |
| **Hidden group recipients** | Not specified (forbidden in `0x0301`) | **Anonymous `MultiRecip`** with shuffled slots & CT dummy open |
| **Co-recipient header tampering** | Left to application code | **Encrypted inner `StE`** binds AAD & full recipient list |
| **Silent stream truncation** | Left to application code | **Stateful `StreamOpener::finish()`** enforces final chunk |
| **Signing CPU fault injection** | Not mandated | **Mandatory verify-after-sign** + opt-in dual execution + ARM `DIT` |
| **Weak-suite / old-key downgrade** | Left to application code | **Symmetric `MinimumPolicy` + `key_epoch`** on seal & open |
| **Memory-safety bugs** | Common risk in C/C++ stacks | **Pure `#![no_std]` Rust** — zero `panic!()`/`unwrap()`, RAII wipe |

> [!TIP]
> **Honest Tradeoff:** CNSA 2.0 (`0x0301`) and IETF X-Wing (`0x0201`) have smaller keys/ciphertexts (~1–5 KB) and ~30–85 µs one-shot latency compared to Sovereign one-shot envelopes (~1.1–4.3 ms, ~16–55 KB) — while persistent `0x05 SessionChannel` (`0x0112`/`0x0114`) brings Sovereign streaming to **0.73–1.23 µs/frame (`1.08–1.41 GB/s`)**. `libcrux-ml-kem`/`libcrux-ml-dsa` are already F*-verified whereas Tier-2 defense-in-depth and v0.3 modules await independent pre-v1.0 audit ([checklist](docs/tier2-audit-checklist.md)). CTQC lets you choose consciously per workload.

---

## Repository Layout

```text
CTQC/
├── crates/
│   ├── ctai-primitives/   # Core no_std algorithms, validated keys, epoch seeds, fork-safe dual-PRNG
│   ├── ctai-combiners/    # Hybrid KEM combiners (CTAI-KEM-COMB-v1, X-Wing) & dual signatures (RFC 10073)
│   ├── ctai-aead/         # Nonce-reuse-resistant + key-committing AEAD (XChaCha20-SIV, AES-GCM-SIV)
│   ├── ctai-envelope/     # Wire envelope (0x01-0x04, 0x05 SessionChannel, 0x07 MerkleBatch) + 7 examples
│   ├── ctai-ffi/          # Panic-safe C99 ABI library powering C, Python, and Java
│   ├── ctai-wasm/         # WebAssembly engine (wasm32-unknown-unknown +simd128) for Node.js & Browsers
│   └── ctai-verify/       # Benchmarks, 17-class dudect CT tests, fault & negative-abuse suites
├── bindings/
│   ├── c/                 # C99/C++17 header (ctai.h) & quickstart
│   ├── python/            # Zero-dep Python 3.9+ package (ctqc)
│   ├── js/                # Zero-dep ESM + TypeScript SDK for Node.js & Browsers
│   └── java/              # Pure Java 22–25 FFM SDK + Maven pom.xml (ai.crimsontide:ctqc)
├── formal/                # ProVerif 2.05 protocol model (16/16 verified)
├── ci/                    # Gate 3 div scanner & Gate 5 TIMECOP/BINSEC harnesses
└── docs/                  # ADRs, benchmarks & Tier-2 external audit checklist
```

---

## Documentation & License

| Document | Purpose |
|---|---|
| [`SPEC.md`](SPEC.md) | Complete wire-format, combiner, AEAD, DRBG, and API specification |
| [`CAPABILITY-MAP.md`](CAPABILITY-MAP.md) | Crate-by-crate architecture and capability boundaries |
| [`docs/decisions/`](docs/decisions/) | Architecture Decision Records (`ADR-001` through `ADR-005`) |
| [`docs/benchmarks-v0.3.md`](docs/benchmarks-v0.3.md) | v0.3 high-frequency benchmarks (`0x05`/`0x07`, SIMD/multi-core speedups), 12-class `dudect` & 6-gate log ([v0.1 baseline](docs/benchmarks-v0.1.md)) |
| [`docs/tier2-audit-checklist.md`](docs/tier2-audit-checklist.md) | Pre-v1.0 Tier-1 vs. Tier-2 external audit & FIPS 207 tracker |
| [`formal/README.md`](formal/README.md) | ProVerif 2.05 symbolic verification model & modeling boundaries |
| [`SECURITY.md`](SECURITY.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`CHANGELOG.md`](CHANGELOG.md) | Vulnerability disclosure, contributor guide, and release history |

### License

Dual-licensed under either of:

- **Apache License, Version 2.0** ([`LICENSE-APACHE`](LICENSE-APACHE) or <http://www.apache.org/licenses/LICENSE-2.0>) — see [`NOTICE`](NOTICE)
- **MIT License** ([`LICENSE-MIT`](LICENSE-MIT) or <http://opensource.org/licenses/MIT>)

at your option.

---

<p align="center">
  <strong>Crafted with love in Kingston, Jamaica 🇯🇲</strong><br>
  <em>CrimsontideAI Limited — Open-Source Post-Quantum Security for Everyone</em>
</p>
