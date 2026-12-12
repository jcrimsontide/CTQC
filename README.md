<div align="center">

# CTQC
### Crimsontide Quantum Cryptographic

**Post-quantum encryption and digital signatures in pure Rust — usable from Rust, C/C++, Python, JavaScript/TypeScript, and Java 17–25.**

*Built in Kingston, Jamaica 🇯🇲 by [CrimsontideAI Limited](https://crimsontide.ai)*

<p>
  <a href="https://github.com/jcrimsontide/CTQC/actions/workflows/ci.yml"><img src="https://github.com/jcrimsontide/CTQC/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="#license"><img src="https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-blue.svg" alt="License"></a>
  <a href="rust-toolchain.toml"><img src="https://img.shields.io/badge/rust-1.100.1%20%7C%202024-orange.svg" alt="Rust"></a>
  <a href="docs/v1-production-profile.md"><img src="https://img.shields.io/badge/core-no__std%20%2B%20alloc-brightgreen.svg" alt="no_std + alloc core"></a>
  <a href="formal/README.md"><img src="https://img.shields.io/badge/ProVerif%202.05-16%2F16%20%2B%2020%2F20-success.svg" alt="ProVerif"></a>
  <a href="docs/side-channel-evidence-v1.md"><img src="https://img.shields.io/badge/CT%20Gate%204-21%2F21%20SILENT%2BWelch-success.svg" alt="CT Gate 4"></a>
</p>

<p>
  <a href="#why-ctqc">Why CTQC</a> &nbsp;·&nbsp;
  <a href="#how-it-works">How It Works</a> &nbsp;·&nbsp;
  <a href="#what-you-get-and-what-you-still-need">Security Contract</a> &nbsp;·&nbsp;
  <a href="#which-option-should-i-pick">Suites</a> &nbsp;·&nbsp;
  <a href="#quick-start">Quick Start</a> &nbsp;·&nbsp;
  <a href="#use-from-any-language">Languages</a> &nbsp;·&nbsp;
  <a href="#verification--benchmarks">Benchmarks</a> &nbsp;·&nbsp;
  <a href="#ctqc-vs-nsa-cnsa-20">vs. CNSA 2.0</a>
</p>

</div>

> [!IMPORTANT]
> **Status at a Glance (`0.2.0-alpha.1`)**
>
> **What CTQC is:** CTQC is an open-source library for post-quantum encryption and digital signatures across Rust, C/C++, Python, JavaScript/TypeScript, and Java. It wraps modern cryptography in a single, strict binary format so ordinary applications cannot easily downgrade algorithms, drop signatures, reuse nonces catastrophically, or truncate encrypted streams.
>
> **Where it stands today:** CTQC is ready for development, integration testing, and independent third-party security review. It remains labeled **alpha** (and is **not** FIPS 140-3 validated) while independent cryptographic and implementation audits, remaining upstream `libcrux-sha3` zeroization fixes, and sustained multi-hour fuzzing complete.
>
> **Start here for evaluation:** [`docs/v1-production-profile.md`](docs/v1-production-profile.md) (narrow `ctqc.prod.v1` scope) · [`docs/external-audit-handoff-v1.md`](docs/external-audit-handoff-v1.md) (auditor pack) · [`docs/release-inventory-v1.md`](docs/release-inventory-v1.md) (machine-verified inventory) · [`SECURITY.md`](SECURITY.md) (vulnerability disclosure).

---

## Why CTQC?

Most internet encryption today relies on RSA and Elliptic Curve Cryptography — both breakable by a future large-scale quantum computer. Attackers do not have to wait for that computer to exist: under **Harvest Now, Decrypt Later**, encrypted backups, records, and messages captured today can be stored and decrypted years from now.

Baseline post-quantum standards like **NSA CNSA 2.0** (`ML-KEM-1024`, `ML-DSA-87`, `AES-256-GCM`) are a good start, but they leave three real-world gaps that break systems in practice:

| Real-World Problem | What Goes Wrong | How CTQC Solves It |
|---|---|---|
| **Betting on one math family** | Baseline PQC relies on structured module lattices for both encryption and signatures. A breakthrough in that one math structure breaks everything at once. | Default Sovereign (`0x0102`) combines classical ECC (`X448`), a structured lattice (`ML-KEM-1024`), and an unstructured lattice (`FrodoKEM-1344`), plus dual lattice + hash signatures (`ML-DSA-87` + `SLH-DSA-256f`). |
| **Fragile symmetric ciphers** | `AES-256-GCM` collapses completely if a nonce ever repeats (for example after a VM snapshot, rollback, or fork) and does not bind ciphertexts to a single key. | Uses nonce-reuse-resistant encryption (`XChaCha20-SIV` or `AES-256-GCM-SIV`) paired with a 384-bit key commitment (`KMAC256` `RtC-384` `CMT-4`). |
| **DIY protocol glue** | Raw crypto libraries leave framing, downgrade blocking, stream truncation checks, and secret cleanup to every app team — where most real bugs happen. | Ships one strict, zero-`panic!()`, `#![no_std]` + `alloc` Rust envelope format (`CTAI-PQ-ENV v1`) shared across all 5 languages, with opt-in CNSA 2.0 alignment (`0x0301`). |

*(For cross-family post-quantum key exchange, opt-in suite `0x0101` adds code-based `HQC-256`, which is held outside the v1.0 profile until upstream sampler timing fixes and final NIST FIPS 207 land.)*

---

## How It Works

Every `seal` and `open` call passes through five layers in strict order:

```mermaid
flowchart LR
    A["1. Policy Gate"] --> B["2. Hybrid Key Exchange"] --> C["3. Inner Signature"] --> D["4. Hardened Encryption"] --> E["5. Wire Envelope"]
```

1. **Policy & Key-Age Gate (`MinimumPolicy`)** — Blocks weak algorithms, retired key epochs (`key_epoch`), and missing signatures before touching private keys. Production policies (`PRODUCTION_V1_*`) lock apps to audited-scope v1.0 suites and reject experimental protocols.
2. **Hybrid Key Exchange (`CTAI-KEM-COMB-v1` / `X-Wing`)** — Combines classical and post-quantum key encapsulation so secrecy is designed to hold whenever at least one component algorithm stays unbroken (subject to combiner, authentic key distribution, RNG, and implementation assumptions).
3. **Optional Encrypted Inner Signature (`CTAI-STE-v2`)** — Sender signatures are opt-in for anonymous encrypted boxes and mandatory when enforced by policy or when `expected_sender_vk` is passed. When enabled, CTQC signs the payload, context (`ext_aad`), and recipient list, immediately re-verifies the signature to catch transient CPU glitches, and encrypts the signature *inside* the message.
4. **Hardened Encryption (`MRAE` + `RtC CMT-4`)** — Uses nonce-reuse-resistant AEAD (`XChaCha20-SIV` or `AES-256-GCM-SIV`) with a 384-bit key commitment so every ciphertext is cryptographically tied to one exact key, nonce, header, and message.
5. **Strict Binary Wire Format (`CTAI-PQ-ENV v1`)** — Rejects unknown critical extensions, invalid flags, and trailing bytes across single-recipient (`0x01`), group broadcast (`0x02`), standalone signature (`0x03`), and streaming (`0x04`) envelopes — plus experimental sessions (`0x05`), Merkle batches (`0x07`), and seekable archives (`0x08`).

### Built-In Application Safety Controls

Layered directly above `CTAI-PQ-ENV v1` without changing the wire format of `0x01`–`0x04`:

- **Canonical Context & Authenticated Objects (`CTAI-CTX-v1`):** `ExpectedContext` encodes required application fields (tenant, purpose, object ID, canonical 8-byte big-endian `i64` timestamps) deterministically into associated data across all 5 SDKs. Authenticated object helpers force sender signatures on and can extract third-party verifiable **non-repudiation receipts (`CTAI-RCPT-v1`)** bound to both sender and recipient public keys (no recipient private key needed).
- **Atomic Complete-Stream Decryption (`AtomicStreamOpener`):** Stages decrypted `0x04` chunks in bounded memory (`<= 256 MiB`, or crash-safe `AtomicFileSink` in Rust `std`) and releases nothing until the authenticated final chunk arrives — preventing apps from acting on truncated streams.
- **Zero-MPC Split Custody (`SplitKemCustody` / `SplitSigCustody`):** Lets Rust deployments split each component key across separate trust boundaries (e.g., HSM + enclave) with no shared root seed and no interactive network rounds, producing wire-identical envelopes.
- **Fault Defense & Hardened Memory:** Combines mandatory verify-after-sign, fixed-hedged `ML-DSA` dual execution, `PreparedSigningKey` memory-integrity checks, double-checked verification (`verifySignedFaultHardened` in all 5 SDKs), a latching `FaultCircuitBreaker`, and opt-in `std` `GuardedSecretBox<T>` (guard pages, canary, fork-wipe detection, constructor-temporary zeroization, `try_new_with`/`try_from_mut`, and checked-only `try_as_ref()`/`try_as_mut()` with unchecked `Deref`/`DerefMut` removed).
- **Key Lifecycle & Crash-Safe Replay Protection (Rust):** Four-floor `CtqcKeyring` separates sealing, opening, signing, verifying, and archive-only keys; `DurableFileReplayStore` uses **WAL v3 (`CTAI-RPL-W3`)** with a dual-slot A/B 128-byte checksummed commit superblock (`bytes 0..256`), hash-chained `TX03..CMT3` frames with authenticated headers (`frame_hdr_hash`), fail-closed `CorruptWal` detection without modifying damaged files, and Unix parent-directory `sync_all()` (Windows/non-Unix directory durability relies on OS/filesystem guarantees).

---

## What You Get (and What You Still Need)

Every envelope type has an explicit security contract (full details in [`docs/v1-production-profile.md`](docs/v1-production-profile.md)):

### v1.0 Production Profile (`ctqc.prod.v1` — Suites `0x0102` & `0x0201`)

| Operation | Proves Who Sent It? | Built-In Replay Protection? | Must Finalize? | Formal Model & Audit |
|---|---|---|---|---|
| **Encrypted Message** (`0x01`, unsigned) | No (anonymous sender; tamper-evident) | No (stateless) | Single call | ProVerif `16/16 + 7/7`; audit pending |
| **Signed & Encrypted Message** (`0x01`, `StE`) | **Yes** (inner signature encrypted inside message) | No (stateless) | Single call | ProVerif `16/16 + 7/7`; audit pending |
| **Group Broadcast** (`0x02`, named or anonymous) | Optional (**recommended** to stop a co-recipient altering AAD/list) | No (stateless) | Single call | ProVerif `16/16 + 7/7`; audit pending |
| **Standalone Signature** (`0x03`, attached/detached) | **Yes** (integrity & authorship only; not encrypted) | No (stateless) | Single call | KAT/fuzz/abuse tested; audit pending |
| **Streaming File / Data** (`0x04`) | No (encryption & integrity only; signatures forbidden) | **Intra-stream** chunk order; whole-stream replay needs app check | **Yes** (`finish()` or `AtomicStreamOpener`) | ProVerif `16/16 + 7/7`; audit pending |

<details>
<summary><strong>Experimental / Opt-In Protocols (Firewalled Outside <code>ctqc.prod.v1</code>)</strong></summary>

| Operation | Proves Who Sent It? | Built-In Replay Protection? | Key Boundary | Formal Model & Audit |
|---|---|---|---|---|
| **Persistent Session** (`0x05`, `v0.3` track) | Responder key only (auth client at app layer) | **Yes** (`RFC 6479` 64-bit sliding window + epochs) | Forward secrecy across erased phases; passive PCS rekey | ProVerif `20/20 + 9/9` (`0x0102`); outside v1.0 audit |
| **Merkle Batch Signature** (`0x07`, `v0.3` track) | **Yes** (1 dual-PQC sig over `1..=65,536` items) | No (bind batch ID/expiry in `ext_aad`) | `32 B` per-leaf blind hides sibling items | Outside ProVerif & v1.0 audit |
| **Seekable Archive** (`0x08`, M5 Rust-only) | Mandatory `48 B` symmetric MAC + optional dual-PQC sig | No (bind archive ID/expiry in `ext_aad`) | Random-access $O(\log_2 N)$ chunk proofs | Outside ProVerif & v1.0 audit |

</details>

### Four Things Your Application Still Needs to Handle

1. **Trusting public keys:** CTQC validates key formats and cryptographic signatures, but it is not a certificate authority. Distribute and pin recipient encryption keys (`ek`) and sender verifying keys (`vk`) through your own PKI, mTLS, or trusted config.
2. **Blocking replay across requests:** Stateless envelopes (`0x01`–`0x03`) can be re-sent by a network attacker unless you bind unique IDs/timestamps in `ext_aad` (e.g., via `ExpectedContext`) and deduplicate them in your database or via CTQC's WAL v3 `DurableFileReplayStore` *(note: the bundled WAL commits replay records only — not external database business mutations)*.
3. **Finishing encrypted streams:** Always call `opener.finish()` at EOF — or use `AtomicStreamOpener` — so an attacker cannot silently cut off the tail of a stream. Remember that `0x04` streams prove ciphertext integrity and completeness, not asymmetric sender identity.
4. **Auth vs. permissions:** A valid signature proves *which key signed* a message, not *what that user or service is allowed to do*. Always enforce authorization rules in your application after opening.

---

## Which Option Should I Pick?

Start with one of the two **v1.0 Production Profile (`ctqc.prod.v1`)** suites enforced by `PRODUCTION_V1_*` policies. Timings below are measured on Windows x86-64 (`rustc 1.100.1 --release`, `1 KiB` payload):

| v1.0 Production Suite | Best For | Algorithms | `0x01` Wire Size *(Unsigned / Signed)* | Typical `0x01` Time *(Unsigned / Signed)* |
|---|---|---|---|---|
| **Sovereign (`0x0102`)** · `PRODUCTION_V1_SOVEREIGN` | Maximum long-term protection against future cryptanalysis; pure software constant-time AEAD | `X448` + `ML-KEM-1024` + `FrodoKEM-1344`; `ML-DSA-87` + `SLH-DSA-256f`; `XChaCha20-SIV` + `RtC-384` | `24.5 KB` / `79.0 KB` | `~2.2 ms` / `~17.7 ms` seal (`~1.25–4.9 ms` open) |
| **Compact (`0x0201`)** · `PRODUCTION_V1_COMPACT` | Fast, small messages for APIs, tokens, mobile, and browsers (`X-Wing` + `RFC 10073`) | `ML-KEM-768` + `X25519`; `ML-DSA-65` + `Ed25519`; `AES-256-GCM-SIV` + `RtC-384` | `2.3 KB` / `5.7 KB` | `~0.14 ms` / `~0.33 ms` seal (`~0.07–0.19 ms` open) |

*Rule of thumb:* Pick **Sovereign (`0x0102`)** for long-lived archives, records, backups, and high-value secrets where `~25–79 KB` overhead is fine. Pick **Compact (`0x0201`)** for latency- or bandwidth-sensitive APIs, mobile apps, and browsers.

<details>
<summary><strong>Experimental &amp; Opt-In Suites (6 Suites Firewalled Outside <code>ctqc.prod.v1</code>)</strong></summary>

These suites require explicit non-v1 policies (`ExperimentalSuiteAccess` in Rust) and are excluded from the initial v1.0 audit:

| Suite | Track / Status | Best For | Algorithms | Unsigned `0x01` Open *(1 KiB)* | Streaming / `0x05` *(1 KiB, 1T)* |
|---|---|---|---|---:|---:|
| **`0x0112`** `CtaiSovereignTurboMrae` | `v0.3` Turbo MRAE | High-throughput sovereign MRAE + `CMT-4` | `0x0102` KEM/Sig + `AES-256-GCM-SIV` + `TurboSHAKE256 RtC-384` | `2.14 ms` *(1.07 ms cached $A$)* | `0.96 / 1.34 µs` *(`0x05`, 1.04M/s)* |
| **`0x0113`** `CtaiSovereignTurboSwMrae` | `v0.3` SW-CT MRAE | High-throughput pure-software MRAE (zero AES) | `0x0102` KEM/Sig + `XChaCha20-TurboSIV` + `TurboSHAKE256 RtC-384` | `2.03 ms` *(1.21 ms cached $A$)* | `2.59 / 3.01 µs` *(`0x05`, 386k/s)* |
| **`0x0114`** `CtaiSovereignStreamAegis` | Opt-in non-MRAE HFT | Ultra-low-latency streaming sessions (`sovereign_stream_hft`) | `0x0102` KEM/Sig + `AEGIS-256` (`RFC 10032`) + `CTX-384` | `1.97 ms` *(1.04 ms cached $A$)* | `0.72 / 0.93 µs` *(`0x05`, 1.40M/s)* |
| **`0x0101`** `CtaiSovereignMaxHqc` | Pre-FIPS-207 (blocked) | Cross-family PQ hedge (lattice + code-based `HQC-256`) | `X448` + `ML-KEM-1024` + `HQC-256`; `ML-DSA-87` + `SLH-DSA-256s`; `AES-GCM-SIV` | `4.09 ms` | `1.98 / 1.97 µs` *(`0x04`, 505k/s)* |
| **`0x0103`** `CtaiSovereignBalanced` | Pre-FIPS-207 (non-MRAE) | Balanced non-MRAE profile (shares pre-FIPS-207 `HQC-256`) | `X25519` + `ML-KEM-1024` + `HQC-256`; `ML-DSA-87` + `Ed25519`; `XChaCha20-Poly1305` | `4.92 ms` | `3.87 / 3.78 µs` *(`0x04`, 258k/s)* |
| **`0x0301`** `Cnsa2Strict` | Opt-in alignment | NSA CNSA 2.0 algorithm alignment *(not FIPS 140-3; no `0x02`)* | `ML-KEM-1024`; `ML-DSA-87`; `AES-256-GCM` | `27.7 µs` | `0.96 / 0.79 µs` *(`0x04`, 1.05M/s)* |

*Legacy archive hybrid `0x0F01` (Classic McEliece hybrid stub) is disabled behind the `legacy-mceliece-hybrid-only` Cargo feature. Core crates compile cleanly for bare-metal ARM Cortex-M4F (`#![no_std]` + `alloc`), though RAM needs depend on suite choice and the optional `~3.45 MiB` FrodoKEM Matrix $A$ cache.*

</details>

---

## Quick Start

> [!NOTE]
> **New to Rust?** **Cargo** is Rust's build tool and package manager (like `npm`, `pip`, or `Maven`). You only need Rust `1.100.1` (auto-selected via [`rust-toolchain.toml`](rust-toolchain.toml)) to compile the library once — Python, JavaScript/TypeScript, Java 17–25, and C/C++ apps run with **zero Rust required at runtime**.

### Clone & Verify Locally

```bash
git clone https://github.com/jcrimsontide/CTQC.git
cd CTQC

# Run unit, KAT, envelope, differential scalar-vs-SIMD, deterministic fuzz, fault & abuse tests
cargo test --workspace --locked -- --skip dudect_

# Run the release self-check across all 8 suites, KT256/HopMAC256, 0x05 & 0x07
cargo run --release -p ctai-verify --bin ctai-verify-harness --locked

# Run all 21 statistical constant-time (10-quantile SILENT/RTLF + Welch) gates locally
cargo test --release -p ctai-verify --test dudect_suite --locked -- --nocapture

# Verify bare-metal ARM Cortex-M4F (no_std + alloc) compilation
rustup target add thumbv7em-none-eabihf
cargo check -p ctai-primitives -p ctai-combiners -p ctai-aead -p ctai-envelope \
  --target thumbv7em-none-eabihf --no-default-features --locked

# Build & verify a 100% pure-scalar software binary (zero AES-NI / VAES / PCLMULQDQ / AVX2 / NEON crypto ops)
RUSTFLAGS='--cfg aes_backend="soft" --cfg chacha20_backend="soft" --cfg polyval_backend="soft" --cfg keccak_backend="soft"' \
  cargo build --release -p ctai-verify --features portable-scalar --bin ctai-verify-harness --locked
python3 ci/check_no_secret_div.py --binary target/release/ctai-verify-harness --audit-all-crypto-deps --forbid-hw-simd

# Run Gate 5 Valgrind TIMECOP in Linux Docker across both default & portable-scalar builds
bash ci/run_timecop_docker.sh
```

### Minimal Rust Example (`PRODUCTION_V1_SOVEREIGN`)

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
    let policy = MinimumPolicy::production_v1_sovereign(1);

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

### 8 Runnable Rust Examples

Every workflow ships with a standalone example in [`crates/ctai-envelope/examples/`](crates/ctai-envelope/examples/). Run any of them with `cargo run --release -p ctai-envelope --example <name> --locked`:

| Example (`<name>`) | Envelope | What It Demonstrates |
|---|---|---|
| [`01_single_recipient`](crates/ctai-envelope/examples/01_single_recipient.rs) | `0x01` SingleRecip | Sealed & signed message, AAD binding, tamper & unsigned-downgrade rejection |
| [`02_multi_recipient_anonymous`](crates/ctai-envelope/examples/02_multi_recipient_anonymous.rs) | `0x02` MultiRecip | Group broadcast in `RoutingHint` and constant-time `Anonymous` mode |
| [`03_detached_signatures`](crates/ctai-envelope/examples/03_detached_signatures.rs) | `0x03` Signed | Attached & detached signatures under `0x0102` and IETF `RFC 10073` (`0x0201`) |
| [`04_streaming_encryption`](crates/ctai-envelope/examples/04_streaming_encryption.rs) | `0x04` StreamChunk | Multi-chunk file/network encryption with `StreamOpener::finish()` truncation check |
| [`05_interop_and_cnsa2`](crates/ctai-envelope/examples/05_interop_and_cnsa2.rs) | Policy Opt-In | Strict policy blocking weak suites vs. explicit `X-Wing` (`0x0201`) & `CNSA 2.0` (`0x0301`) |
| [`06_drbg_policy_and_fault_hardening`](crates/ctai-envelope/examples/06_drbg_policy_and_fault_hardening.rs) | Hardening | Fork-safe `CtaiDrbg`, `key_epoch` rotation, non-lattice policy & fault checks |
| [`07_high_frequency_session_and_merkle`](crates/ctai-envelope/examples/07_high_frequency_session_and_merkle.rs) | `0x05` & `0x07` | Persistent `SessionChannel` (`0x0112`/`0x0114`, PQ PCS rekey) & `MerkleBatchSigned` |
| [`08_seekable_archive_and_padme`](crates/ctai-envelope/examples/08_seekable_archive_and_padme.rs) | `0x08` & `PADMÉ` | `0x08 SeekableArchive` random-access reads, `PADMÉ` padding, and Decoy `0x02` |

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

Every SDK calls the **same Rust cryptographic core** with **100% byte-for-byte wire compatibility**. An envelope created in Python or JavaScript opens identically in Rust, C, or Java (verified continuously in CI).

| Language | Binding Layer | Runtime Dependencies | Guide |
|---|---|---|---|
| **C / C++** *(+ Go, C#, Swift, Zig)* | Standard C99/C++17 header [`ctai.h`](bindings/c/ctai.h) + `ctai_ffi` | `ctai_ffi.{dll,so,dylib}` | [`bindings/c/`](bindings/c/README.md) |
| **Python 3.9+** | Zero-dep `ctqc` package (`ctypes`, `with` zeroization, `ProductionV1Client`) | `ctai_ffi.{dll,so,dylib}` | [`bindings/python/`](bindings/python/README.md) |
| **JavaScript / TypeScript** | Zero-dep ESM + `.d.ts` SDK (`wasm32`, `createProductionV1Client`) | `ctai_wasm.wasm` (Node 19+ / Browser) | [`bindings/js/`](bindings/js/README.md) |
| **Java 17/21 LTS (JNI)** | JEP 238 Multi-Release JAR base layer (`ctai_jni.c`, `-Xcheck:jni` tested) | `ctai_ffi` + `ctai_jni` | [`bindings/java/`](bindings/java/README.md) |
| **Java 22–25 (Panama FFM)** | JEP 238 MR-JAR `META-INF/versions/22/` overlay (`java.lang.foreign`) | `ctai_ffi` only | [`bindings/java/`](bindings/java/README.md) |

### Feature-by-Language Support Matrix

| Capability | Rust Core | C99 / C++17 | Python 3.9+ | JS / TS (WASM) | Java 17/21 LTS (JNI) | Java 22–25 (FFM) |
|---|---|---|---|---|---|---|
| **`ctqc.prod.v1` Allowlist Presets** (`0x0102`/`0x0201`, `0x01`–`0x04`) | `production_v1_*` | `CTAI_POLICY_PRODUCTION_V1_*` | `Policy.production_v1_*` + `ProductionV1Client` | `Policy.PRODUCTION_V1_*` + `createProductionV1Client` | `Policy.PRODUCTION_V1_*` + `PRODUCTION_V1_DEFAULT` | `Policy.PRODUCTION_V1_*` + `PRODUCTION_V1_DEFAULT` |
| **Runtime Capability Discovery** | Compile-time traits | Header macros | Module API | Module API | `CtqcRuntimeInfo.supports*()` | `CtqcRuntimeInfo.supports*()` |
| **`0x01 SingleRecip`** *(Unsigned & Signed `StE`)* | Yes | Yes | Yes | Yes | Yes | Yes |
| **`0x02 MultiRecip`** *(`RoutingHint` & `Anonymous`)* | Yes *(+ Decoy)* | Yes | Yes | Yes | Yes | Yes |
| **`0x03 Signed`** *(Attached, Detached, Fault-Hardened)* | Yes | Yes | Yes | Yes | Yes | Yes |
| **`0x04 StreamChunk`** *(Streaming & `AtomicStreamOpener`)* | Yes *(+ `AtomicFileSink`)* | Yes *(`<= 256 MiB`)* | Yes *(`<= 256 MiB`)* | Yes *(`<= 256 MiB`)* | Yes *(`<= 256 MiB`)* | Yes *(`<= 256 MiB`)* |
| **Canonical Context, Auth Objects & `StE` Receipts** | Yes *(+ Keyring, WAL v3, Split Custody)* | Yes | Yes | Yes | Yes | Yes |
| **Cached Key Handles** (`ExpandedKemKey`, `PreparedSigKey`) | Yes | Yes | Yes | Yes | Yes *(uncached Matrix $A$)* | Yes *(+ cached Matrix $A$)* |
| **Cleartext Header Inspection** (`0x01`–`0x05`, `0x07`, `0x08`) | Yes | Yes | Yes | Yes | Yes | Yes |
| **Multi-Core Batch APIs** (`openBatchExpanded`, `verifyBatch`) | Yes | Yes | Yes | No *(1T WASM)* | No *(requires Java 22+ FFM)* | Yes |
| **`0x05 SessionChannel`** *(v0.3 track)* | Yes | Yes | Yes | Yes | No *(requires Java 22+ FFM)* | Yes |
| **`0x07 MerkleBatchSigned`** *(v0.3 track)* | Yes | Yes | Yes | Yes | No *(requires Java 22+ FFM)* | Yes |
| **Opt-In M5 Frontier** (`0x08`, `PADMÉ`, `FlightDeck`, `BUFF`) | Yes *(outside v1.0)* | `0x08` inspect | `0x08` inspect | `0x08` inspect | `0x08` inspect | `0x08` inspect |
| **Bare-Metal `#![no_std]` + `alloc`** | Yes | N/A | N/A | N/A | N/A | N/A |

*Runtime notes:* On Java, call `CtqcRuntimeInfo.supportsProductionV1()`, `supportsSessionChannel()`, `supportsMerkleBatch()`, and `supportsParallelBatch()` to check backend capabilities at runtime. On JS/WASM, `openAtomicStreamExpanded` explicitly rejects `requireSenderSignature: true` with `PolicyViolation` (`0x04` streams verify ciphertext integrity and completeness, not asymmetric sender identity). See [`docs/v1-production-profile.md`](docs/v1-production-profile.md) §3.5 for per-SDK memory-ownership and zeroization rules.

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

# Strict v1.0 production allowlist (0x0102 only, 0x01-0x04 only);
# for high-level production workflows, see also `ctai.ProductionV1Client`.
policy = ctai.Policy.production_v1_sovereign(min_key_epoch=1, require_sender_signature=True)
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

// Auto-loads ctai_wasm.wasm in Node.js (pass URL or Uint8Array in browsers).
// For production-first v1.0 defaults, see also `createProductionV1Client`.
const ctai = await initCtai();
const bob = ctai.kemKeygen({ suite: Suite.DEFAULT, epoch: 1 });
const alice = ctai.sigKeygen({ suite: Suite.DEFAULT, epoch: 1 });

const envelope = ctai.seal({
  suite: Suite.DEFAULT,
  policy: Policy.PRODUCTION_V1_SOVEREIGN,
  minEpoch: 1,
  requireSenderSignature: true,
  recipientEk: bob.ek,
  senderSeed: alice.seed,
  senderEpoch: 1,
  plaintext: "Post-quantum encrypted right inside Node.js or the browser!",
  aad: "tenant:kingston",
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
  aad: "tenant:kingston",
});
```

</details>

<details>
<summary><strong>Java Quickstart (Java 17/21 LTS JNI &amp; Java 22–25 Panama FFM)</strong> — <code>bindings/java/examples/Quickstart.java</code></summary>

```java
import ai.crimsontide.ctai.*;
import java.nio.charset.StandardCharsets;

Ctqc ctai = Ctqc.load();
Policy policy = Policy.productionV1Sovereign(1, true); // or Policy.PRODUCTION_V1_DEFAULT
try (KemKeypair bob = ctai.kemKeygen(Suite.DEFAULT, 1);
     SigKeypair alice = ctai.sigKeygen(Suite.DEFAULT, 1)) {
    byte[] aad = "tenant:kingston".getBytes(StandardCharsets.UTF_8);
    byte[] envelope = ctai.seal(
        Suite.DEFAULT, policy, bob.ek(),
        alice, "Hello from Java!".getBytes(StandardCharsets.UTF_8), aad
    );
    byte[] opened = ctai.open(
        Suite.DEFAULT, policy, bob, alice.vk(), envelope, aad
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
CtaiPolicy policy = { CTAI_POLICY_PRODUCTION_V1_SOVEREIGN, 1, 1, {0, 0, 0} };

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

### What Runs Automatically vs. Manually vs. Pending Before `v1.0.0`

| Check | Cadence | What It Covers | Current Result |
|---|---|---|---|
| **Core Tests, KATs & 5-Language CI** | Every PR (CI) | Linux/macOS/Windows tests, FIPS 203/204/205 & ISO KATs, ARM `no_std`, 5-language interop & M2 conformance, MR-JAR `jar --validate`, Java 17 JNI `-Xcheck:jni` | **PASS** (`7/7` CI jobs) |
| **Gate 3: Static Disassembly Scan** | Every PR (CI) | Release binary scan (`1,164` symbols + `ctai_ffi` + `portable-scalar` `--forbid-hw-simd`) for secret-path integer division and hardware crypto SIMD | **PASS** (`0` owned / `0` unaudited divs; `0` hw-simd) |
| **Gate 2: Differential, Fuzz, `Kani` & `Miri`** | Per-PR & Nightly CI | Per-PR: `21` golden `SHA3-512` digests (SIMD vs. pure-scalar), deterministic fuzz suite (`5/5`), `fuzz/` compile check. Nightly/Docker: **`Kani 0.68.0` (`11/11` proofs, `0/50,256` failed)**, **`Miri` (`51/51` tests, `0` UB)**, `libFuzzer` (`5/5` targets, `1.65M` smoke execs) | **PASS** *(sustained multi-hour fuzzing tracked in `OPEN-4`)* |
| **Gate 6: Fault, Abuse & Supply Chain** | Every PR (CI) | Synthetic fault injection, policy/AAD abuse tests, release inventory + CycloneDX 1.7 CBOM/OSCAL `--verify`, `cargo-deny` v2 | **PASS** |
| **Formal Protocol Proofs (`ProVerif 2.05`)** | Manual / Docker | Symbolic proofs for `0x01`–`0x04` (`16/16` + `7/7` non-vacuity) and `0x05` (`20/20` + `9/9` non-vacuity); `0` warnings | **PASS** *(`0x07`/`0x08`/`0x0112`–`0x0114` outside scope)* |
| **4-Lineage Independent Oracles** | Nightly CI & Docker | Live bidirectional interop across CTQC ↔ OpenSSL `3.5.10` ↔ Botan `3.12.0` (incl. `FrodoKEM-1344`) ↔ `slh-dsa 0.2.0` | **PASS** (`11/11` live + `10/10` offline) |
| **Gate 4: Statistical Timing (`SILENT`/`RTLF` + Welch)** | Manual / Local | `21` secret paths tested with paired/batched 10-quantile `SILENT`/`RTLF` + cropped Welch + `5/5` fail-closed self-tests | **PASS** (`21/21` on tested host; [`evidence`](docs/side-channel-evidence-v1.md)) |
| **Gate 5: Dynamic Taint & Symbolic CT (`TIMECOP` + `BINSEC/Rel`)** | Nightly CI & Docker | Valgrind TIMECOP (default & `portable-scalar`, narrowed `declassify_auth_verdict`) + **`BINSEC/Rel` `cargo-checkct` (`11/11` `SECURE`, `16.68M` unrolled x86-64 insns, `0` SMT timeouts)** | **PASS** *(speculative `BINSEC/Haunted` absent in mainline `binsec`)* |
| **Independent External Audit & Pre-v1.0 Blockers** | Pre-v1.0 Gate | Independent third-party audit ([handoff pack](docs/external-audit-handoff-v1.md)), remaining upstream `libcrux-sha3` zeroization (`OPEN-2`, narrowed), sustained multi-hour fuzzing (`OPEN-4`) | **Pending** ([`tier2-audit-checklist.md`](docs/tier2-audit-checklist.md)) |

### Wire Sizes & Signed vs. Unsigned Latency (`1 KiB` Payload, `--release`)

Measured on `x86_64-pc-windows-msvc` (`rustc 1.100.1 --release`, `16` logical cores, `portable-scalar` disabled). Full `mean / p50 / p95 / p99` tables and 5-language SDK benchmarks are in [`docs/benchmarks-v0.3.md`](docs/benchmarks-v0.3.md) and [`docs/benchmarks-v0.4-sdk-equivalence.md`](docs/benchmarks-v0.4-sdk-equivalence.md). *Threading:* FrodoKEM-1344 and hybrid KEM combiners use multi-threaded fan-out unless `*_serial` APIs are selected; `0x05` frames run on **1 thread**; `0x07` SLH-DSA-256f root signing uses up to **8 workers**.

| Suite | `ek` / `vk` | `0x01` Wire (`1 KiB`) *(Unsigned / Signed `StE`)* | Unsigned `0x01` *(Seal / Open Exp, mean)* | Signed `0x01 StE` *(Seal Prep / Open Exp, mean)* |
|---|---:|---:|---:|---:|
| **`0x0102`** *(Default · v1.0)* | `23,168 / 2,674 B` | `24,488 B` / `79,001 B` | `2.28 ms` / `2.18 ms` *(1.25 ms cached $A$)* | `17.67 ms` / `4.90 ms` *(3.96 ms cached $A$)* |
| **`0x0201`** *(Compact · v1.0)* | `1,234 / 2,002 B` | `2,262 B` / `5,665 B` | `142.1 µs` / `71.3 µs` | `0.329 ms` / `188.3 µs` |
| **`0x0112`** *(v0.3 Turbo MRAE)* | `23,168 / 2,674 B` | `24,468 B` / `78,981 B` | `2.14 ms` / `2.14 ms` *(1.07 ms cached $A$)* | `13.19 ms` / `3.98 ms` *(2.96 ms cached $A$)* |
| **`0x0113`** *(v0.3 Turbo SW-MRAE)* | `23,168 / 2,674 B` | `24,488 B` / `79,001 B` | `2.02 ms` / `2.03 ms` *(1.21 ms cached $A$)* | `13.41 ms` / `4.01 ms` *(3.26 ms cached $A$)* |
| **`0x0114`** *(Opt-In HFT Stream)* | `23,168 / 2,674 B` | `24,472 B` / `78,985 B` | `2.01 ms` / `1.97 ms` *(1.04 ms cached $A$)* | `12.09 ms` / `4.91 ms` *(4.21 ms cached $A$)* |
| **`0x0101`** *(Pre-FIPS-207 HQC)* | `8,885 / 2,674 B` | `17,193 B` / `51,642 B` | `3.18 ms` / `4.09 ms` | `75.38 ms` / `6.79 ms` |
| **`0x0103`** *(Pre-FIPS-207 Bal.)* | `8,861 / 2,642 B` | `17,181 B` / `21,902 B` | `3.47 ms` / `4.92 ms` | `4.03 ms` / `4.97 ms` |
| **`0x0301`** *(Opt-In CNSA 2.0)* | `1,580 / 2,604 B` | `2,656 B` / `7,307 B` | `31.3 µs` / `27.7 µs` | `0.272 ms` / `119.2 µs` |

*Cached handle stack sizes: `ExpandedDecapsulationKey = 376 B`, `PreparedSigningKey = 176–184 B` (metadata + integrity digest + fault breaker; + heap backing); optional `Frodo1344MatrixACache = 3,612,672 B` (`~3.45 MiB` heap).*

### High-Frequency Protocols (`0x05 SessionChannel` & `0x07 MerkleBatchSigned`, v0.3 Track)

| Protocol & Suite | Wire Overhead | Setup / Amortized Cost | Established / Per-Item Throughput |
|---|---|---|---|
| **`0x05` · `0x0114`** *(`AEGIS-256 + CTX-384`, 1T)* | `hello 23,400 / 88 B` · `1 KiB` frame `1,112 B` | Handshake `2.06 / 2.12 ms` (`1.37 ms` cached $A$) · Rekey `2.11 ms` | **`0.72 / 0.93 µs`** (`1 KiB`, **`1.40M / 1.08M/s`**, `1,432 MB/s`) |
| **`0x05` · `0x0112`** *(`AES-GCM-SIV + Turbo RtC-384`, MRAE, 1T)* | `hello 23,400 / 88 B` · `1 KiB` frame `1,128 B` | Handshake `2.21 / 2.19 ms` (`1.53 ms` cached $A$) · Rekey `2.12 ms` | **`0.96 / 1.34 µs`** (`1 KiB`, **`1.04M / 745k/s`**, `1,062 MB/s`) |
| **`0x05` · `0x0113`** *(`XChaCha20-TurboSIV`, SW-CT MRAE, 1T)* | `1 KiB` frame `1,136 B` · `64 B` frame `176 B` | Handshake `2.14 / 2.26 ms` (`1.46 ms` cached $A$) · Rekey `2.09 ms` | `2.59 / 3.01 µs` (`1 KiB`, `386k / 333k/s`, `395 MB/s`) |
| **`0x05` · `0x0102`** *(`XChaCha20-SIV + RtC-384`, Default, 1T)* | `1 KiB` frame `1,136 B` · `64 B` frame `176 B` | Handshake `2.02 / 2.16 ms` (`1.39 ms` cached $A$) · Rekey `2.62 ms` | `4.01 / 6.43 µs` (`1 KiB`, `249k / 156k/s`, `255 MB/s`) |
| **`0x07` · `0x0102`** *($B=4,096$ × `64 B` leaves)* | `header 54,589 B` · `proof 810 B` | Batch + root sign: **`14.13 ms`** (8 workers, **`289.8k` msgs/s**) · Verify `1.716 ms` | Proof extract `0.37 µs` · Verify **`5.92 µs`** (**`169.0k/s`**, 1T) |

<details>
<summary><strong>Detailed primitive &amp; 0x04 StreamChunk timings (mean, all 8 suites)</strong></summary>

Full `mean / p50 / p95 / p99` distributions are in [`docs/benchmarks-v0.3.md`](docs/benchmarks-v0.3.md) (historical baseline in [`docs/benchmarks-v0.1.md`](docs/benchmarks-v0.1.md)).

| Suite | KEM KG | KEM Encap | KEM Decap *(Raw / Exp)* | Sig Sign *(Raw / Prep, w/ verify-after-sign)* | Sig Verify | `0x04` Stream `1 KiB` *(Seal / Open)* |
|---|---:|---:|---:|---:|---:|---:|
| **`0x0102`** | `3016.0 µs` | `2010.6 µs` | `4914.9 / 2243.5 µs` | `19.86 / 10.84 ms` | `1.568 ms` | `6.65 / 6.37 µs` (`150k/s`) |
| **`0x0112`** | `3615.5 µs` | `2146.5 µs` | `5221.8 / 2216.5 µs` | `19.77 / 11.04 ms` | `1.555 ms` | `1.43 / 2.12 µs` (`700k/s`) |
| **`0x0113`** | `2982.6 µs` | `1884.2 µs` | `5015.8 / 2023.2 µs` | `19.71 / 10.82 ms` | `1.507 ms` | `2.91 / 3.25 µs` (`343k/s`) |
| **`0x0114`** | `2905.1 µs` | `1826.9 µs` | `4715.0 / 1948.0 µs` | `21.29 / 12.11 ms` | `1.507 ms` | `1.17 / 1.17 µs` (`854k/s`) |
| **`0x0101`** | `1893.1 µs` | `3236.2 µs` | `5974.5 / 5007.0 µs` | `78.31 / 73.48 ms` | `0.990 ms` | `1.98 / 1.97 µs` (`505k/s`) |
| **`0x0103`** | `2129.7 µs` | `4214.3 µs` | `6436.1 / 4540.6 µs` | `0.46 / 0.51 ms` | `0.188 ms` | `3.87 / 3.78 µs` (`258k/s`) |
| **`0x0201`** | `45.6 µs` | `73.8 µs` | `117.9 / 81.1 µs` | `0.41 / 0.45 ms` | `0.128 ms` | `1.90 / 1.90 µs` (`528k/s`) |
| **`0x0301`** | `33.2 µs` | `21.0 µs` | `38.8 / 21.0 µs` | `0.47 / 0.27 ms` | `0.088 ms` | `0.96 / 0.79 µs` (`1045k/s`) |

</details>

---

## CTQC vs. NSA CNSA 2.0

CTQC offers opt-in CNSA 2.0 algorithm alignment (`0x0301`, distinct from FIPS 140-3 module validation) while closing its gaps in Sovereign profiles (`0x0102` / `0x0101`):

| Threat / Requirement | NSA CNSA 2.0 (`0x0301`) | CTQC Sovereign (`0x0102` / `0x0101`) |
|---|---|---|
| **Structured-lattice breakthrough** | Single family (`ML-KEM` + `ML-DSA`) | Multi-layer hedge (`X448` + `ML-KEM-1024` + unstructured `FrodoKEM-1344`; `0x0101` adds `HQC-256`; dual `ML-DSA-87` + `SLH-DSA`) |
| **Nonce reuse (VM snapshot / fork)** | `AES-256-GCM` fails catastrophically | Nonce-reuse-resistant (`XChaCha20-SIV` / `AES-256-GCM-SIV`) |
| **Multi-key forgery (`CMT-4`)** | Not key-committing | 384-bit `KMAC256` / `TurboSHAKE256` key commitment |
| **Hidden group recipients** | Not specified (`0x02` forbidden) | Anonymous `MultiRecip` with shuffled slots & CT dummy open |
| **Co-recipient header tampering** | Left to application code | Encrypted inner `StE` binds AAD & full recipient list |
| **Silent stream truncation** | Left to application code | Mandatory `StreamOpener::finish()` & `AtomicStreamOpener` |
| **Signing CPU fault injection** | Not mandated | Mandatory verify-after-sign + dual-exec + ARM `DIT` |
| **Weak-suite / old-key downgrade** | Left to application code | Symmetric `MinimumPolicy` + `key_epoch` on seal & open |
| **Memory-safety bugs** | Common risk in C/C++ stacks | Pure `#![no_std]` + `alloc` Rust, zero `panic!()`/`unwrap()`, RAII wipe |

> [!TIP]
> **Honest Tradeoff:** Compact `0x0201` (`2.3–5.7 KB`, `71–329 µs`) and CNSA 2.0 `0x0301` (`2.7–7.3 KB`, `28–272 µs`) are much smaller and faster per message than Sovereign `0x0102` (`24.5 KB` unsigned / `79.0 KB` signed, `1.25–17.7 ms`). For high-frequency sovereign streams, `v0.3` `0x05 SessionChannel` (`0x0112`/`0x0114`) reaches `0.72–1.34 µs/frame` (`1,062–1,432 MB/s` single-threaded). `libcrux-ml-kem` and `libcrux-sha3` carry Tier-1 F* proofs, `libcrux-ml-dsa` carries Tier-1.5 runtime-safety proofs, and Tier-2 modules await independent pre-v1.0 audit ([`docs/tier2-audit-checklist.md`](docs/tier2-audit-checklist.md)).

---

## Repository Layout

```text
CTQC/
├── crates/
│   ├── ctai-primitives/   # no_std + alloc algorithms, validated keys, epoch seeds, fork-safe dual-PRNG, hw_guard
│   ├── ctai-combiners/    # Hybrid KEM combiners (CTAI-KEM-COMB-v1, X-Wing, v2) & dual signatures (RFC 10073, BUFF)
│   ├── ctai-aead/         # Nonce-reuse-resistant + key-committing AEAD (XChaCha20-SIV, AES-GCM-SIV, AEGIS-256, FlightDeck)
│   ├── ctai-envelope/     # Wire envelopes (0x01–0x05, 0x07, 0x08), M2 objects/receipts, WAL v3 replay, keyring + 8 examples
│   ├── ctai-ffi/          # Panic-safe C99 ABI library powering C, Python, and Java
│   ├── ctai-wasm/         # WebAssembly engine (wasm32-unknown-unknown +simd128) for Node.js & Browsers
│   └── ctai-verify/       # Benchmarks, 21-class SILENT/RTLF + dudect CT, independent vectors, differential, fuzz & fault suites
├── bindings/
│   ├── c/                 # C99/C++17 header (ctai.h) & quickstart
│   ├── python/            # Zero-dep Python 3.9+ package (ctqc + ProductionV1Client)
│   ├── js/                # Zero-dep ESM + TypeScript SDK (Node.js & Browsers + createProductionV1Client)
│   └── java/              # JEP 238 MR-JAR: Java 17/21 LTS JNI (full ctqc.prod.v1) + Java 22–25 Panama FFM
├── assurance/             # Machine-verifiable GSN v3 claim-to-evidence graph (claims-v1.yaml)
├── formal/                # ProVerif 2.05 protocol models (0x01–0x04 16/16 + 7/7; 0x05 20/20 + 9/9)
├── fuzz/                  # Standalone cargo-fuzz workspace (5 targets incl. Plan-and-Mutate + seed generator)
├── ci/                    # Gate 3 scanner, Markdown table linter, release inventory, CBOM/OSCAL, benchmarks & Docker oracles
└── docs/                  # Production Profile, auditor handoff, release inventory, side-channel evidence, benchmarks & ADRs
```

---

## Documentation & License

| Document | Purpose |
|---|---|
| [`docs/v1-production-profile.md`](docs/v1-production-profile.md) | Narrow v1.0 Production Profile (`ctqc.prod.v1`), shared-failure analysis, memory ownership & audit exit criteria |
| [`docs/external-audit-handoff-v1.md`](docs/external-audit-handoff-v1.md) | Independent third-party auditor handoff pack, `unsafe` inventory & copy-paste verification commands |
| [`docs/release-inventory-v1.md`](docs/release-inventory-v1.md) | Machine-generated v1.0 component, RNG, formal proof SHA-256, 5-language entrypoint & dependency inventory ([JSON](docs/release-inventory-v1.json)) |
| [`docs/assurance/claim-to-evidence-matrix-v1.md`](docs/assurance/claim-to-evidence-matrix-v1.md) | CI-verified GSN v3 matrix, CycloneDX 1.7 SBOM+CBOM+CDXA ([JSON](docs/assurance/ctqc-v1-sbom-cbom-cdxa.cdx.json)), and NIST OSCAL 1.1.3 ([JSON](docs/assurance/ctqc-v1-oscal-assessment.json)) |
| [`docs/benchmarks-v0.4-sdk-equivalence.md`](docs/benchmarks-v0.4-sdk-equivalence.md) | Live 5-language SDK equivalent-work & marshalling benchmarks (`ci/bench_sdk_marshalling.py`) |
| [`docs/benchmarks-v0.3.md`](docs/benchmarks-v0.3.md) | Full Rust core v0.3 benchmarks (`p50/p95/p99`, wire sizes, `0x05`, `0x07`) & v0.1 baseline ([v0.1](docs/benchmarks-v0.1.md)) |
| [`docs/side-channel-evidence-v1.md`](docs/side-channel-evidence-v1.md) | Reproducible side-channel evidence: Gate 3 disassembly, Gate 4 `SILENT`/`RTLF` + Welch, Gate 5 TIMECOP & BINSEC |
| [`docs/tier2-audit-checklist.md`](docs/tier2-audit-checklist.md) | Pre-v1.0 Tier-1 vs. Tier-2 external audit & FIPS 207 tracker |
| [`docs/hax-extraction-roadmap.md`](docs/hax-extraction-roadmap.md) | Post-v1.0 `hax -> F* / ProVerif` formal extraction roadmap for pure `#![no_std]` core modules |
| [`SPEC.md`](SPEC.md) · [`CAPABILITY-MAP.md`](CAPABILITY-MAP.md) · [`docs/decisions/`](docs/decisions/) | Complete cryptographic/wire specification, crate map, and Architecture Decision Records (`ADR-001`–`ADR-005`) |
| [`formal/README.md`](formal/README.md) · [`fuzz/README.md`](fuzz/README.md) | ProVerif 2.05 symbolic models, standalone `cargo-fuzz` targets, and `cargo kani` harnesses |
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
