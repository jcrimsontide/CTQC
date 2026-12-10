<div align="center">

# CTQC
### Crimsontide Quantum Cryptographic

**Anti-monoculture post-quantum encryption and signatures in pure Rust — usable from Rust, C/C++, Python, JavaScript/TypeScript, and Java 17/21 LTS (JNI) + Java 22–25 (Panama FFM).**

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
  <a href="#operation-level-security-contract">Security Contract</a> &nbsp;·&nbsp;
  <a href="#choose-a-suite">Suites</a> &nbsp;·&nbsp;
  <a href="#quick-start">Quick Start</a> &nbsp;·&nbsp;
  <a href="#use-from-any-language">Languages</a> &nbsp;·&nbsp;
  <a href="#verification--benchmarks">Benchmarks</a> &nbsp;·&nbsp;
  <a href="#ctqc-vs-nsa-cnsa-20">vs. CNSA 2.0</a>
</p>

</div>

> [!IMPORTANT]
> **Release Status: `0.2.0-alpha.1` (Pre-v1.0 Alpha — Narrow v1.0 Production Profile Defined)**
>
> **Per-PR CI gates** verify all 8 cryptographic suites (`0x0101`–`0x0301`), canonical wire envelopes (`0x01`–`0x04`, `0x05 SessionChannel`, `0x07 MerkleBatchSigned`, and opt-in M5 frontier surfaces including `0x08 SeekableArchive`), C/Python/JS-WASM/Java JEP 238 Multi-Release JAR (Java 17/21 LTS JNI under Linux `-Xcheck:jni` + Java 22–25 Panama FFM passing `jar --validate`), Gate 3 zero-division & `--forbid-hw-simd` disassembly checks (`1,164` in-scope symbols linking M2 + M5), 21-digest scalar-vs-SIMD differential equivalence tests, deterministic CI fuzz regression tests + `5`-target `fuzz/` compile check, `independent_vectors_suite`, fault/abuse suites, release inventory & CycloneDX 1.7 CBOM/OSCAL `--verify`, and `cargo-deny`. **Manually invoked local/Docker assurance harnesses** additionally cover **`16/16` + `7/7` non-vacuity ProVerif 2.05** proofs on `0x01`–`0x04`, **`20/20` + `9/9` non-vacuity ProVerif 2.05** proofs on `0x05 SessionChannel` (`0x0102`), **4-lineage Docker independent oracles** (`OpenSSL 3.5.10` + `Botan 3.12.0` + `slh-dsa`), **`21/21` local Gate 4 CT classes** (paired/batched 10-quantile `SILENT`/`RTLF` + Welch), and **Linux Docker Valgrind TIMECOP** across both default and `portable-scalar` builds (`0` CTQC secret-dependent branches; auth-verdict declassification narrowed to `ctai_primitives::declassify_auth_verdict`).
>
> For production evaluation, start with the narrow, audit-first **[`docs/v1-production-profile.md`](docs/v1-production-profile.md)** (`ctqc.prod.v1`: `0x01`–`0x04` over `0x0102` and `0x0201` with full 5-language parity, code-enforced `PRODUCTION_V1_*` allowlist presets, compile-time `ExperimentalSuiteAccess`/`RawSeedExportAccess`, `CtaiRng::IS_PER_DRAW_PREDICTION_RESISTANT` enforcing `CtaiDrbg`, Shared-Failure analysis, and Per-SDK Memory Ownership contract) and the machine-generated **[`docs/release-inventory-v1.md`](docs/release-inventory-v1.md)** ([JSON](docs/release-inventory-v1.json)); `0x05`, `0x07`, `0x0112`–`0x0114`, pre-FIPS-207 `0x0101`/`0x0103`, and opt-in M5 frontier surfaces (`0x08 SeekableArchive` with mandatory 48 B symmetric manifest MAC, branchless full-bucket `PADMÉ`, Decoy Anonymous `0x02`, `FlightDeck` direct-`k_root` `CTAI-FLIGHTDECK-BO-SIV-v2`, Sandwich `BUFF` with `SigDomain::BuffSandwich` & 48 B tag, and rate-aligned `CTAI-KEM-COMB-v2`) are explicitly firewalled outside `ctqc.prod.v1`. Independent third-party audit of all Tier-2 crates and modules is required before `v1.0` and scoped in the **[`docs/external-audit-handoff-v1.md`](docs/external-audit-handoff-v1.md)** handoff pack and [`docs/tier2-audit-checklist.md`](docs/tier2-audit-checklist.md). See [`SECURITY.md`](SECURITY.md) for disclosure.

---

## Why CTQC

Today's internet relies on RSA and Elliptic Curve Cryptography — both broken by a future quantum computer. Attackers do not need to wait: under **Harvest Now, Decrypt Later**, encrypted traffic and backups captured today can be decrypted years from now.

Baseline standards like **NSA CNSA 2.0** (`ML-KEM-1024`, `ML-DSA-87`, `AES-256-GCM`) are a good first step, but leave three major real-world gaps:

| Gap in Traditional PQC | What Goes Wrong | How CTQC Solves It |
|---|---|---|
| **Single-family math** | CNSA 2.0 uses structured module lattices for both key exchange and signatures. One structural break compromises both. | Default **`0x0102`** pairs classical ECC (`X448`) + structured lattice (`ML-KEM-1024`) + unstructured generic lattice (`FrodoKEM-1344`, eliminating ring/module structure while counted as `1` PQ math family in `MinimumPolicy`), plus dual-family PQ signatures (`ML-DSA-87` + hash-based `SLH-DSA`). **`0x0101`** adds genuine cross-family PQ KEM diversity (lattice + code-based `HQC-256`, tracked for final **FIPS 207** and sampler remediation). |
| **Fragile symmetric ciphers** | `AES-256-GCM` collapses on nonce reuse (VM snapshots, forks) and is not key-committing. | Uses **nonce-reuse-resistant AEAD** (`XChaCha20-SIV` / `AES-256-GCM-SIV`) with a **`KMAC256` / `TurboSHAKE256` key commitment (`CMT-4`)**. |
| **Insecure protocol glue** | Raw algorithms leave wire framing, downgrade checks, stream truncation, and memory safety to each app. | Provides one canonical, zero-`panic!()`, `#![no_std]` + `alloc` Rust **wire envelope** (`CTAI-PQ-ENV v1`) — plus opt-in CNSA 2.0 algorithm-suite alignment (`0x0301`, distinct from FIPS 140-3 module validation). |

---

## How It Works

Every `seal` and `open` operation passes through five strict layers in order:

```mermaid
flowchart LR
    A["1. Policy Gate"] --> B["2. Hybrid KEM"] --> C["3. Inner Signature"] --> D["4. Hardened AEAD"] --> E["5. Wire Envelope"]
```

1. **Policy & Epoch Gate (`MinimumPolicy`)** — Blocks weak suites, expired `key_epoch`s, and unsigned downgrades before touching secret keys.
2. **Hybrid KEM Combiner (`CTAI-KEM-COMB-v1` / `X-Wing`)** — Combines classical ECC (`X448`) with two post-quantum KEMs (`ML-KEM-1024` + unstructured `FrodoKEM-1344-SHAKE` in `0x0102`, or code-based `HQC-256` in `0x0101`). Confidentiality is **designed to survive cryptanalytic failure of component algorithms whenever at least one component remains secure**, subject to combiner, authentic key-management, CSPRNG/entropy, and implementation assumptions.
3. **Optional Inner Signature (`CTAI-STE-v2`)** — Sender signatures on `0x01`/`0x02` are **opt-in by default** (`require_sender_signature: false`) and become **mandatory** when enforced by `MinimumPolicy` or when `expected_sender_vk` is supplied (`expected_sender_vk.is_some() == has_sig`). When enabled, CTQC signs the payload, AAD, and full recipient list with dual PQ families (`ML-DSA-87` + hash-based `SLH-DSA`), re-verifies immediately to catch single transient CPU faults, and encrypts the signature *inside* the AEAD ciphertext. Standalone attached/detached signatures use `0x03 Signed`; `0x04 StreamChunk` and `0x05 SessionChannel` forbid attached signatures and rely on symmetric AEAD authentication.
4. **Hardened AEAD (`RtC CMT-4`)** — Encrypts with `XChaCha20-SIV` (designed for constant-time software execution — empirically tested via 21-class paired/batched 10-quantile `SILENT`/`RTLF` + `dudect`, Gate 3 zero-div, and Docker Valgrind TIMECOP) or `AES-256-GCM-SIV`, binding every ciphertext to one unique key, nonce, header, and message.
5. **Canonical Wire Envelope (`CTAI-PQ-ENV v1`)** — Strict binary format supporting single-recipient (`0x01`), named or anonymous group broadcast (`0x02`), attached/detached signatures (`0x03`), truncation-proof streams (`0x04`), persistent sessions (`0x05`, v0.3 track), blinded Merkle batch signatures (`0x07`, v0.3 track) — all with full 5-language SDK parity — plus opt-in experimental M5 frontier `0x08 SeekableArchive` (Rust core, rejected under `ctqc.prod.v1`).

### Misuse-Resistant Application Layer, Split Custody & Fault Defense

Layered strictly **above** the frozen `CTAI-PQ-ENV v1` wire format (zero wire changes to `0x01`–`0x04` and unchanged protocol semantics in [`formal/ctai_envelope_v1.pv`](formal/ctai_envelope_v1.pv)):

- **Zero-MPC Split Custody (`SplitKemCustody` / `SplitSigCustody`):** Places independent `ComponentSeed` keys across distinct trust boundaries (e.g., HSM/KMS + enclave) with zero shared root seed, zero interactive rounds, and wire-identical `CTAI-PQ-ENV v1` output.
- **Signature Fault Defense:** Combines mandatory recomputed-$M'$ verify-after-sign with fixed-hedged-nonce `ML-DSA` dual execution, `PreparedSigningKey` `SHA3-256` DRAM integrity digests, complementary-token `verify_twice_hardened` double verification (exposed across all 5 SDKs), and a latching `FaultCircuitBreaker`.
- **Canonical Required Context (`CTAI-CTX-v1`) & Mandatory-Sender Objects:** `ExpectedContext` (`STANDARD_OBJECT_V1`, `STANDARD_RPC_V1`, `CUSTOM`) deterministically encodes required application metadata into `ext_aad` (never emitted in cleartext wire headers) using strict canonical **8-byte big-endian `i64`** timestamps for `expires_at_unix` / `not_before_unix` (with FFI/WASM ASCII-decimal normalization), paired with distinct Authenticated vs. Anonymous object APIs and third-party verifiable Malone-Lee `SteNonRepudiationReceipt` (`CTAI-RCPT-v1`) proofs whose `verify_ste_receipt` mandatorily binds **both** `sender_vk` and `expected_recipient_pk`/`expected_recipient_ek` across all 5 SDKs (requiring no recipient private key).
- **Lifecycle, Replay & Atomic Streams:** Four-floor `CtqcKeyring` (`min_seal`, `min_open`, `min_sign`, `min_verify`, capability-gated `archive_open_floor`, quarantine/destruction tombstones, zero-leakage telemetry), crash-safe checksummed **WAL v2 (`CTAI-RPL-W2\0`) + sibling `.lock`** `DurableFileReplayStore` (`TransactionalReplayStore` with authenticate-before-claim and atomic watermark compaction), and linear `VerifiedStreamReceipt` adapters (`AtomicStreamOpener` backed by chunked `BoundedMemorySink` across all 5 SDKs + crash-safe `AtomicFileSink` in Rust `std`).
- **Opt-In M5 Experimental Frontier Surfaces (Firewalled Outside `ctqc.prod.v1`):** `0x08 SeekableArchive` (`CTAI-RAAE-MERKLE-v1`, mandatory `48 B` `KMAC256` symmetric manifest MAC + optional Dual-PQC signature + RFC 9162 outboard chunk proofs; rejected under `production_v1_*`), branchless full-bucket `PADMÉ` length-hiding padding, Decoy Anonymous `0x02` bucket padding, `FlightDeck` direct-`k_root` `CTAI-FLIGHTDECK-BO-SIV-v2` AEAD, Sandwich `BUFF` (`SigDomain::BuffSandwich` & `48 B` tag), and rate-aligned `CTAI-KEM-COMB-v2`.
- **5-Language Positive & Negative Conformance Matrix:** Continuously verified across Rust, C99, Python, Node.js WASM, and Java JEP 238 Multi-Release JAR (Java 17/21 LTS JNI under Linux `-Xcheck:jni` + Java 22–25 Panama FFM passing `jar --validate`) in per-PR CI (`ci/test_cross_lang_m2_conformance.py`) for both `0x0102` (`production_v1_sovereign`) and `0x0201` (`production_v1_compact`).

---

## Operation-Level Security Contract

Every envelope type has an explicit trust, replay, finalization, and audit contract (see [`docs/v1-production-profile.md`](docs/v1-production-profile.md) for deployment checklists and [`formal/README.md`](formal/README.md) for symbolic model boundaries):

| Operation | Sender Identity Auth | Trusted Keys Required | Replay Protection | Finalization | Forward Secrecy / PCS Scope | Formal Model & Audit Status |
|---|---|---|---|---|---|---|
| **`0x01 SingleRecip`** *(Unsigned)* | None (anonymous sender; ciphertext integrity only) | Recipient `EncapsulationKey` (sender) & `DecapsulationSeed` (receiver) | **None built-in** (stateless; deduplicate via `ext_aad` / app cache) | Single call (`open_envelope`) | Per-message ephemeral KEM; **no** protection if static recipient KEM key is later compromised (rotate `key_epoch`) | **ProVerif `16/16` + `7/7`** (`0x0101`/`0x0102`); **v1.0 Profile** (`0x0102`/`0x0201`); external audit pending |
| **`0x01 SingleRecip`** *(Signed `StE`)* | **Yes** — inner `CTAI-STE-v2` signature verified when `expected_sender_vk` is supplied or `require_sender_signature = true` | Recipient `ek`/`dk` + pinned sender `VerifyingKey` (receiver) & `SigningSeed` (sender) | **None built-in** (stateless; deduplicate via `ext_aad` / app cache) | Single call (`open_envelope`) | Same as unsigned `0x01`; signature remains encrypted inside AEAD | **ProVerif `16/16` + `7/7`** (incl. authorship-hijack immunity); **v1.0 Profile** (`0x0102`/`0x0201`); external audit pending |
| **`0x02 MultiRecip`** *(`RoutingHint` / `Anonymous`)* | **Optional** (`StE` strongly recommended; required to stop an authorized co-recipient altering `ext_aad` or recipient list) | All recipients' `ek`s; pinned sender `vk` if `StE` enabled | **None built-in** (stateless; deduplicate via `ext_aad` / app cache) | Single call (`open_multi_recipient`) | Per-broadcast ephemeral KEM per slot; `Anonymous` hides recipient tags with CT dummy-DEK open | **ProVerif `16/16` + `7/7`** (incl. compromised co-recipient); **v1.0 Profile** (`0x0102`/`0x0201`); external audit pending |
| **`0x03 Signed`** *(Attached / Detached)* | **Yes** — always authenticated against pinned `VerifyingKey` | Pinned sender `VerifyingKey` (verifier) & `SigningSeed` (signer) | **None built-in** (stateless; bind nonces/expiries in `ext_aad`) | Single call (`verify_signed_envelope`) | Not applicable (authentication/integrity only, no confidentiality) | Wire/domain separation tested; **v1.0 Profile** (`0x0102`/`0x0201`); external audit pending |
| **`0x04 StreamChunk`** | **None** (`FLAG_ATTACHED_SIG` forbidden; `require_sender_signature` must be `false`) | Recipient `ek` (sealer) & `dk` (opener) | **Intra-stream** sequential `chunk_seq` + `stream_id`; whole-stream replay requires app deduplication | **Mandatory `opener.finish()`** (rejects silent truncation if no `is_final = 1` chunk seen) | Single ephemeral KEM at chunk 0; no intra-stream ratcheting | **ProVerif `16/16` + `7/7`** (ordering, anti-splicing, truncation); **v1.0 Profile** (`0x0102`/`0x0201`); external audit pending |
| **`0x05 SessionChannel`** *(v0.3 track · 5-language SDK)* | **Responder KEM only** (no built-in client identity auth; authenticate client at app layer for S2C secrecy vs. active MitM) | Pinned responder `ek` (initiator) & `dk` (responder) | **Built-in** `RFC 6479` 64-bit sliding anti-replay window per direction + monotonic `rekey_epoch` | Explicit lifecycle / drop zeroization (session framed per message) | **Erased-phase FS** via one-way key-phase ratchets (`64..=2^20`) + **passive prior-state PCS** via `FLAG_SESSION_REKEY` (active MitM holding prior state requires signed peer rekey; static responder KEM compromise breaks handshake FS) | **ProVerif `20/20` + `9/9`** (`0x0102` in [`ctai_session_v1.pv`](formal/ctai_session_v1.pv)); **v0.3 track** (outside initial v1.0 audit) |
| **`0x07 MerkleBatchSigned`** *(v0.3 track · 5-language SDK)* | **Yes** — single Dual-PQC signature over blinded RFC 9162 Merkle root (`1..=65,536` items) | Pinned signer `VerifyingKey` + `SigningSeed` | **None built-in** (stateless batch/proof verification; bind batch ID/expiry in `ext_aad`) | Verify batch header once (`verify_merkle_batch_header`), then each item proof (`verify_merkle_item_proof`) | Not applicable (authentication/integrity only; per-leaf `32 B` blind hides sibling leaf contents) | **Outside ProVerif scope**; covered by differential & fuzz suites; **v0.3 track** (outside initial v1.0 audit) |
| **`0x08 SeekableArchive`** *(Opt-in M5 frontier · Rust core)* | **Mandatory `48 B` symmetric manifest MAC** (`KMAC256`) + **optional** Dual-PQC manifest signature | Recipient `ek`/`dk` (+ pinned sender `vk` if manifest signed; public CDN chunk verification needs only signed manifest or pinned root) | **None built-in** (stateless random-access chunk verification; bind archive ID/expiry in `ext_aad`) | Per-chunk $O(\log_2 N)$ RFC 9162 Merkle proof + `FLOE` per-chunk AEAD open (`SeekableArchiveReader`) | Per-archive ephemeral KEM + `root_salt`; independent per-chunk keys/nonces | **Outside ProVerif scope & firewalled outside `ctqc.prod.v1`** (`production_v1_*` rejects with `PolicyViolation`); covered by M5 & Gate 3 suites |

---

## Choose a Suite

Every operation requires an explicit `MinimumPolicy`, so weaker or retired suites can never slip in silently. Timings below are measured on `x86_64-pc-windows-msvc` (`rustc 1.100.1 --release`, `1 KiB` payload; unsigned one-shot open vs. single-thread streaming/`0x05` — see [`#verification--benchmarks`](#verification--benchmarks) for signed `StE` and wire-size comparisons).

| Suite | Best For | Algorithms | Unsigned `0x01` Open *(1 KiB, Exp)* | Streaming / `0x05` *(1 KiB Seal / Open, 1 Thread)* |
|---|---|---|---:|---:|
| **`0x0102`** *(Default · v1.0 Profile)*<br>`DefaultSovereignSuite` | Maximum long-term secrecy; software constant-time design (`1` PQ family: structured + unstructured LWE) | **KEM:** `X448` + `ML-KEM-1024` + `FrodoKEM-1344`<br>**Sig:** `ML-DSA-87` + `SLH-DSA-256f`<br>**AEAD:** `XChaCha20-SIV` + `RtC-384` | `2.18 ms` *(1.25 ms cached $A$)* | `4.01 / 6.43 µs` *(`0x05`, 249k / 156k/s)* |
| **`0x0201`** *(v1.0 Profile)*<br>`CtaiInteropXWing` | Fast, compact APIs, tokens, mobile & IETF interop (`X-Wing` draft + published `RFC 10073`) | **KEM:** `ML-KEM-768` + `X25519` (`draft-connolly-cfrg-xwing-kem`)<br>**Sig:** `ML-DSA-65` + `Ed25519` (`RFC 10073`)<br>**AEAD:** `AES-256-GCM-SIV` + `RtC-384` | `71.3 µs` | `1.90 / 1.90 µs` *(`0x04`, 528k/s)* |
| **`0x0112`** *(v0.3 Turbo MRAE)*<br>`CtaiSovereignTurboMrae` | **High-frequency sovereign MRAE + CMT-4** (accepted by default policy; v0.3 track) | **KEM:** `X448` + `ML-KEM-1024` + `FrodoKEM-1344`<br>**Sig:** `ML-DSA-87` + `SLH-DSA-256f`<br>**AEAD:** `AES-256-GCM-SIV` + `TurboSHAKE256 RtC-384` | `2.14 ms` *(1.07 ms cached $A$)* | **`0.96 / 1.34 µs`** *(`0x05`, 1,037k / 745k/s)* |
| **`0x0113`** *(v0.3 Turbo SW-MRAE)*<br>`CtaiSovereignTurboSwMrae` | High-frequency software constant-time MRAE + CMT-4 (zero AES; v0.3 track) | **KEM:** `X448` + `ML-KEM-1024` + `FrodoKEM-1344`<br>**Sig:** `ML-DSA-87` + `SLH-DSA-256f`<br>**AEAD:** `XChaCha20-TurboSIV` + `TurboSHAKE256 RtC-384` | `2.03 ms` *(1.21 ms cached $A$)* | **`2.59 / 3.01 µs`** *(`0x05`, 386k / 333k/s)* |
| **`0x0114`** *(Opt-In HFT Stream)*<br>`CtaiSovereignStreamAegis` | **Ultra-low-latency streaming sessions** (explicit non-MRAE opt-in; v0.3 track) | **KEM:** `X448` + `ML-KEM-1024` + `FrodoKEM-1344`<br>**Sig:** `ML-DSA-87` + `SLH-DSA-256f`<br>**AEAD:** `AEGIS-256` (`RFC 10032`) + `TurboSHAKE256 CTX-384` | `1.97 ms` *(1.04 ms cached $A$)* | **`0.72 / 0.93 µs`** *(`0x05`, **1,398k** / 1,081k/s)* |
| **`0x0101`** *(Pre-FIPS-207)*<br>`CtaiSovereignMaxHqc` | Cross-family PQ hedge (`2` PQ families: lattice + code-based; blocked from v1.0 until final FIPS 207 `0x0111`/`0x0115` & sampler remediation) | **KEM:** `X448` + `ML-KEM-1024` + `HQC-256`<br>**Sig:** `ML-DSA-87` + `SLH-DSA-256s`<br>**AEAD:** `AES-256-GCM-SIV` + `RtC-384` | `4.09 ms` | `1.98 / 1.97 µs` *(`0x04`, 505k/s)* |
| **`0x0103`** *(Pre-FIPS-207)*<br>`CtaiSovereignBalanced` | Balanced non-MRAE envelope profile (explicit opt-in; shares pre-FIPS-207 `HQC-256`) | **KEM:** `X25519` + `ML-KEM-1024` + `HQC-256`<br>**Sig:** `ML-DSA-87` + `Ed25519`<br>**AEAD:** `XChaCha20-Poly1305` + `RtC-384` | `4.92 ms` | `3.87 / 3.78 µs` *(`0x04`, 258k/s)* |
| **`0x0301`** *(Opt-In)*<br>`Cnsa2Strict` | CNSA 2.0 algorithm-suite alignment only *(distinct from FIPS 140-3 module validation; `MultiRecip` forbidden)* | **KEM:** `ML-KEM-1024`<br>**Sig:** `ML-DSA-87`<br>**AEAD:** `AES-256-GCM` | `27.7 µs` | `0.96 / 0.79 µs` *(`0x04`, 1,045k/s)* |

*Legacy archive hybrid suite `0x0F01` (Classic McEliece hybrid) is disabled by default behind the `legacy-mceliece-hybrid-only` Cargo feature. Core crates compile cleanly for `#![no_std]` + `alloc` (`thumbv7em-none-eabihf --no-default-features`); embedded RAM budgets depend strongly on suite choice and whether the optional `~3.45 MiB` FrodoKEM Matrix $A$ cache is enabled.*

---

## Quick Start

> [!NOTE]
> **New to Rust?** **Cargo** is Rust's build tool and package manager (like `npm`, `pip`, or `Maven`). You only need Rust `1.100.1` (auto-selected via [`rust-toolchain.toml`](rust-toolchain.toml)) to build the library once — Python, JavaScript/TypeScript, Java 17/21/22–25, and C/C++ apps run with **zero Rust required at runtime**.

### Clone & Verify Locally

```bash
git clone https://github.com/jcrimsontide/CTQC.git
cd CTQC

# Run unit, KAT, envelope, differential scalar-vs-SIMD, deterministic fuzz, fault & abuse tests
cargo test --workspace --locked -- --skip dudect_

# Run the release self-check across all 8 suites, KT256/HopMAC256, 0x05 & 0x07
cargo run --release -p ctai-verify --bin ctai-verify-harness --locked

# Run all 21 statistical constant-time (paired/batched 10-quantile SILENT/RTLF + Welch) gates locally
cargo test --release -p ctai-verify --test dudect_suite --locked -- --nocapture

# Verify bare-metal ARM Cortex-M4F (no_std + alloc) compilation
rustup target add thumbv7em-none-eabihf
cargo check -p ctai-primitives -p ctai-combiners -p ctai-aead -p ctai-envelope \
  --target thumbv7em-none-eabihf --no-default-features --locked

# Build & verify a 100% pure-scalar software binary (disables CTQC's own SIMD/ASM paths via
# `--features portable-scalar` AND forces pure-Rust scalar backends across all RustCrypto deps;
# enforced in CI by Gate 3 `--forbid-hw-simd` with zero AES-NI / VAES / PCLMULQDQ / AVX2 / NEON crypto ops)
RUSTFLAGS='--cfg aes_backend="soft" --cfg chacha20_backend="soft" --cfg polyval_backend="soft" --cfg keccak_backend="soft"' \
  cargo build --release -p ctai-verify --features portable-scalar --bin ctai-verify-harness --locked
python3 ci/check_no_secret_div.py --binary target/release/ctai-verify-harness --audit-all-crypto-deps --forbid-hw-simd

# Run Gate 5 Valgrind TIMECOP in Linux Docker across both default & portable-scalar builds
bash ci/run_timecop_docker.sh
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
| [`08_seekable_archive_and_padme`](crates/ctai-envelope/examples/08_seekable_archive_and_padme.rs) | `0x08` & `PADMÉ` | `0x08 SeekableArchive` ($O(\log_2 N)$ random-access range reads + public CDN verification), `PADMÉ` padding, and Decoy Anonymous `0x02` buckets |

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

Every SDK calls the **same Rust cryptographic core** with **100% byte-for-byte wire compatibility** — envelopes (`0x01`), live `0x05 SessionChannel` handshakes & PQ PCS rekeys, and `0x07 MerkleBatchSigned` batches & proofs interoperate cleanly across Rust, C, Python, Node.js WebAssembly, and Java (JEP 238 Multi-Release JAR: Java 17/21 LTS JNI + Java 22–25 Panama FFM, verified continuously in CI across `0x01`, `0x05`, and `0x07`).

| Language | Binding Layer | Runtime Dependencies | Guide |
|---|---|---|---|
| **C / C++** *(+ Go, C#, Swift, Zig)* | Standard C99/C++17 header [`ctai.h`](bindings/c/ctai.h) + `ctai_ffi` | `ctai_ffi.{dll,so,dylib}` | [`bindings/c/`](bindings/c/README.md) |
| **Python 3.9+** | Typed `ctqc` package (`ctypes`, `with` zeroization) | `ctai_ffi.{dll,so,dylib}` only | [`bindings/python/`](bindings/python/README.md) |
| **JavaScript / TypeScript** | ESM + `.d.ts` SDK (`wasm32` + Web Crypto entropy) | `ctai_wasm.wasm` (Node 19+ / Browser) | [`bindings/js/`](bindings/js/README.md) |
| **Java 17/21 LTS & 22–25** | JEP 238 Multi-Release JAR (`jar --validate` clean): Java 22–25 Panama FFM (`critical(false)` restricted strictly to `ctai_version`/`ctai_status_message`) + Java 17/21 LTS JNI (`ctai_jni.c`, Linux `-Xcheck:jni` CI gated) + Maven [`pom.xml`](bindings/java/pom.xml) | `ctai_ffi` (+ `ctai_jni` on Java 17/21) | [`bindings/java/`](bindings/java/README.md) |

### Feature-by-Language Support Matrix

| Capability | Rust Core | C99 / C++17 (`ctai-ffi`) | Python 3.9+ (`ctqc`) | JS / TS (`ctai-wasm`) | Java MR-JAR (17/21 JNI + 22–25 FFM) |
|---|---|---|---|---|---|
| **All 8 Suites (`0x0101`–`0x0301`) & Policy Presets** | **8 Rust presets** (`3` `production_v1_*` + `5` `ExperimentalSuiteAccess`-gated) | **9 FFI presets** (+ `SOVEREIGN_BALANCED_NON_MRAE`) | **9 presets** | **9 presets** | **9 presets** |
| **Code-Enforced `ctqc.prod.v1` Allowlist** *(`0x0102`/`0x0201` & `0x01`–`0x04` only; rejects `0x05`/`0x07`/`0x08`)* | `MinimumPolicy::production_v1_{sovereign,compact,any}` + `AuditedV1Suite` + private `suite_allowlist` | `CTAI_POLICY_PRODUCTION_V1_{SOVEREIGN,COMPACT,ANY}` | `Policy.production_v1_{sovereign,compact,any}` | `Policy.PRODUCTION_V1_{SOVEREIGN,COMPACT,ANY}` | `Policy.PRODUCTION_V1_{SOVEREIGN,COMPACT,ANY}` |
| **`0x01 SingleRecip`** *(Unsigned & Signed `StE`)* | Yes | Yes | Yes | Yes | Yes |
| **`0x02 MultiRecip`** *(`RoutingHint` & `Anonymous`)* | Yes *(+ opt-in Decoy buckets)* | Yes | Yes | Yes | Yes |
| **`0x03 Signed`** *(Attached & Detached)* | Yes *(+ `verify_signed_envelope_fault_hardened`)* | Yes *(+ `ctai_verify_fault_hardened`)* | Yes *(+ `verify_signed_fault_hardened`)* | Yes *(+ `verifySignedFaultHardened`)* | Yes *(+ `verifySignedFaultHardened`)* |
| **`0x04 StreamChunk`** *(`StreamSealer` / `StreamOpener` + `AtomicStreamOpener`)* | Yes *(incl. `*_into`, `VerifiedStreamReceipt`, chunked `BoundedMemorySink`, `AtomicFileSink`)* | Yes *(incl. `*_into`, `CtaiAtomicStreamOpener` `<= 256 MiB`)* | Yes *(incl. `*_into`, `AtomicStreamOpener` `<= 256 MiB`)* | Yes *(64 KiB scratch + `AtomicStreamOpener` `<= 256 MiB`)* | Yes *(incl. `*Into`, `AtomicStreamOpener` `<= 256 MiB`)* |
| **Canonical Context & Authenticated Objects** *(`CTAI-CTX-v1` BE `i64` timestamps, mandatory `StE`, recipient-bound `CTAI-RCPT-v1`)* | Yes *(+ `CtqcKeyring`, WAL v2 `CTAI-RPL-W2\0` + `.lock`, Zero-MPC Split Custody)* | Yes *(10 M2 C ABI symbols incl. 12-arg `ctai_verify_ste_receipt`)* | Yes *(`ExpectedContext`, recipient-bound `verify_ste_receipt`, `AtomicStreamOpener`)* | Yes *(`ExpectedContext`, recipient-bound `verifySteReceipt`, `AtomicStreamOpener`)* | Yes *(`ExpectedContext`, recipient-bound `verifySteReceipt`, `AtomicStreamOpener`)* |
| **Cached Key Handles** *(`ExpandedKemKey` w/ Matrix $A$ cache, `PreparedSigKey`)* | Yes | Yes | Yes | Yes | Yes |
| **Multi-Core Batch APIs** *(`open_batch_expanded`, `verify_batch`)* | Yes | Yes | Yes | No *(single-thread WASM)* | Yes *(defensive Arena snapshot, FFM)* |
| **Cleartext Header Inspection** *(`inspect_header`, incl. `0x05`/`0x07`/`0x08`)* | Yes | Yes | Yes | Yes | Yes |
| **`0x05 SessionChannel`** *(1-RTT handshake, ratchets, PQ PCS rekey)* | **Yes** *(incl. `*_into`)* | **Yes** *(incl. `*_into`)* | **Yes** *(incl. `ExclusiveOutBuffer` `*_into`)* | **Yes** *(reusable 64 KiB scratch `*Into`)* | **Yes** *(scratch-backed `*Into`)* |
| **`0x07 MerkleBatchSigned`** *(blinded RFC 9162 batches & proofs)* | **Yes** | **Yes** | **Yes** | **Yes** | **Yes** |
| **Opt-In M5 Frontier Surfaces** *(`0x08 SeekableArchive`, `PADMÉ`, Decoy `0x02`, `FlightDeck`, `BUFF`, `KEM-COMB-v2`)* | **Yes** *(outside `ctqc.prod.v1`)* | Header type `0x08` | Header type `0x08` | Header type `0x08` | Header type `0x08` |
| **Bare-Metal `#![no_std]` + `alloc` Core** | **Yes** | N/A | N/A | N/A | N/A |

*See [`docs/v1-production-profile.md`](docs/v1-production-profile.md) (§1.3 Code-Enforced Allowlists, §2.3 Shared-Failure Analysis, and §3.5 Per-SDK Memory Ownership & Secret Lifecycle Contract) and [`docs/release-inventory-v1.md`](docs/release-inventory-v1.md) for exact CTQC-owned vs. caller/GC-managed buffers, `GuardedSecretBox<T>`, WASM `memory.grow()` guidance, and `CtaiDrbg` vs. `CtaiFastDrbg` routing across all 5 languages.*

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
<summary><strong>Java Quickstart (JEP 238 MR-JAR: Java 22–25 FFM + Java 17/21 LTS JNI / Maven <code>ai.crimsontide:ctqc</code>)</strong> — <code>bindings/java/examples/Quickstart.java</code></summary>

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
| **KATs, Tests & Cross-Platform Per-PR CI** | FIPS 203/204/205, ISO `FrodoKEM-1344`, `X-Wing`, `RFC 10073`, `RFC 9861`, `RFC 10032` KATs & `independent_vectors_suite`; Linux/macOS/Windows CI; bare-metal ARM Cortex-M4F (`no_std + alloc`); 5-language SDK test suites, JEP 238 Multi-Release JAR (`jar --validate`) + Linux Java 17 JNI (`java -Xcheck:jni`), 3-way wire interop (`0x01`, `0x05`, `0x07`), and **5-language M2 positive & negative conformance matrix** (`ci/test_cross_lang_m2_conformance.py`) | **PASS** (`7/7` per-PR CI jobs) |
| **Formal Protocol Proofs (`ProVerif 2.05`, Manual / Docker)** | Official INRIA ProVerif 2.05 in Docker (`0` warnings/errors): [`ctai_envelope_v1.pv`](formal/ctai_envelope_v1.pv) (`16/16` true) + [`ctai_envelope_v1_sanity.pv`](formal/ctai_envelope_v1_sanity.pv) (`7/7` non-vacuity, `84s`) for `0x01`–`0x04`; [`ctai_session_v1.pv`](formal/ctai_session_v1.pv) (`20/20` true in `17s` + `9/9` non-vacuity in `5s`) for `0x05 SessionChannel` (`0x0102`). *`0x07`, `0x08`, and `0x0112`–`0x0114` remain outside ProVerif scope.* | **PASS (Manual / Docker)** (`16/16 + 7/7` envelope; `20/20 + 9/9` session) |
| **Secret Division & Pure-Scalar Scan (`Gate 3`, Per-PR CI)** | Release disassembly across `ctai-verify-harness` (linking M2 + M5 across `1,164` in-scope crypto symbols), `libctai_ffi.so`/`ctai_ffi.dll`, and `portable-scalar` + RustCrypto `soft` `ctai-verify-harness --forbid-hw-simd` proving `0` secret-path CPU `div` and `0` AES-NI/VAES/PCLMULQDQ/AVX2/NEON crypto ops in pure-scalar builds | **PASS (Per-PR CI)** (`0` owned / `0` unaudited / `0` hw-simd) |
| **Constant-Time Timing (`Gate 4`, Manual / Local)** | Randomized paired/batched cropped Welch's *t*-test + hardened **10-quantile** (incl. `q = 0.95`) `SILENT`/`RTLF` with exact Bonferroni Student-$t$, capped $\Delta$, explicit `equivalence_established` vs. `silent_pass` reporting, and fail-closed zero-variance/`NaN`/tail-spike self-tests across **`21` secret paths** (skipped in per-PR CI via `--skip dudect_`; empirical regression evidence on tested host/builds, not a universal proof across all microarchitectures) | **PASS (Manual / Local)** (`21/21` CT classes; [`docs/side-channel-evidence-v1.md`](docs/side-channel-evidence-v1.md)) |
| **Taint-Based CT Analysis (`Gate 5 — Valgrind TIMECOP`, Manual / Docker)** | Live Linux Docker (`valgrind-3.22.0`, Ubuntu 24.04 Noble, `rustc 1.100.1`, [`ci/run_timecop_docker.sh`](ci/run_timecop_docker.sh)) across **both** default & `portable-scalar` builds (`0x0102`, `0x0201`, `0x0112`–`0x0114`, cached Matrix $A$, `open_expanded`, `multi_open_expanded`, `0x04`). Stage 1 (`--mode=strict-seal`): `0 errors from 0 contexts`; Stage 2 + `--mode=taint-all` (`807/807` default, `762/762` scalar — 100% classified; auth-verdict declassification narrowed to `ctai_primitives::declassify_auth_verdict`): **zero real CTQC secret-dependent branches or secret-indexed memory accesses**. *`BINSEC/Rel`, `BINSEC/Haunted` & `cargo-checkct` runner ready, live campaign tracked.* | **PASS (TIMECOP, Docker)** (`BINSEC` tracked) |
| **Differential Backend Equivalence & Fuzzing (`Gate 2`)** | `21` locked `SHA3-512` golden digests ([`differential_backend_suite.rs`](crates/ctai-verify/tests/differential_backend_suite.rs)) bit-for-bit identical between default SIMD/multi-core and `portable-scalar` + `soft`; `fuzz_regression_suite.rs` (`5/5` in per-PR CI) + standalone [`fuzz/`](fuzz/README.md) (`cargo-fuzz` / `libFuzzer`, **`5` targets** incl. `fuzz_plan_and_mutate`, `63` seeds, `256 KiB` max_len, compile-checked in per-PR CI) + `7` `#[kani::proof]` harnesses (`Miri`/`Kani` live Linux CI pending) | **PASS (Per-PR Diff/Fuzz)** (`Kani`/`Miri`/nightly fuzz tracked) |
| **Fault, Abuse & Supply Chain (`Gate 6`, Per-PR CI)** | Synthetic signing bit-flips, policy/AAD/`0x05` rekey abuse tests, release inventory & CycloneDX 1.7 CBOM/OSCAL `--verify`, `ctqc_verify_release.py --self-test`, and `cargo-deny` v2 (advisories, licenses, bans, sources) | **PASS (Per-PR CI)** |
| **External Third-Party Audit & Pre-v1.0 Gate** | Bounded v1.0 audit scope in [`docs/v1-production-profile.md`](docs/v1-production-profile.md); `Miri`/`Kani`, `BINSEC/Rel`/`BINSEC/Haunted`, upstream `libcrux-sha3` zeroization, and independent external audit tracked in [`docs/tier2-audit-checklist.md`](docs/tier2-audit-checklist.md) | **Tracked** |

### Wire Sizes & Signed vs. Unsigned Latency (`1 KiB` Payload, `--release`)

Measured on `x86_64-pc-windows-msvc` (`rustc 1.100.1 --release`, `16` logical cores, `portable-scalar` disabled). Full `mean / p50 / p95 / p99` tables, `0x05` handshake/PQ PCS rekey timings, and `CtaiFastDrbg` (`100.0 ns/op`) are published in [`docs/benchmarks-v0.3.md`](docs/benchmarks-v0.3.md) (current `21`-class paired/batched 10-quantile `SILENT`/`RTLF` + Welch CT evidence in [`docs/side-channel-evidence-v1.md`](docs/side-channel-evidence-v1.md)). *Threading:* FrodoKEM-1344 and hybrid KEM combiners use multi-threaded fan-out unless `*_serial` APIs are selected; `0x05` established frames run on **1 thread**; `0x07` SLH-DSA-256f root signing uses up to **8 workers** (`8` active on this host).

| Suite | `ek` / `vk` | `0x01` Wire (`1 KiB`) *(Unsigned / Signed `StE`)* | Unsigned `0x01` *(Seal / Open Exp, mean)* | Signed `0x01 StE` *(Seal Prep / Open Exp, mean)* |
|---|---:|---:|---:|---:|
| **`0x0102`** *(Default · v1.0)* | `23,168 / 2,674 B` | `24,488 B` / `79,001 B` | `2.28 ms` / `2.18 ms` *(1.25 ms cached $A$)* | `17.67 ms` / `4.90 ms` *(3.96 ms cached $A$)* |
| **`0x0201`** *(IETF · v1.0)* | `1,234 / 2,002 B` | `2,262 B` / `5,665 B` | `142.1 µs` / `71.3 µs` | `0.329 ms` / `188.3 µs` |
| **`0x0112`** *(v0.3 Turbo MRAE)* | `23,168 / 2,674 B` | `24,468 B` / `78,981 B` | `2.14 ms` / `2.14 ms` *(1.07 ms cached $A$)* | `13.19 ms` / `3.98 ms` *(2.96 ms cached $A$)* |
| **`0x0113`** *(v0.3 Turbo SW-MRAE)* | `23,168 / 2,674 B` | `24,488 B` / `79,001 B` | `2.02 ms` / `2.03 ms` *(1.21 ms cached $A$)* | `13.41 ms` / `4.01 ms` *(3.26 ms cached $A$)* |
| **`0x0114`** *(Opt-In HFT Stream)* | `23,168 / 2,674 B` | `24,472 B` / `78,985 B` | `2.01 ms` / `1.97 ms` *(1.04 ms cached $A$)* | `12.09 ms` / `4.91 ms` *(4.21 ms cached $A$)* |
| **`0x0101`** *(Pre-FIPS-207 HQC)* | `8,885 / 2,674 B` | `17,193 B` / `51,642 B` | `3.18 ms` / `4.09 ms` | `75.38 ms` / `6.79 ms` |
| **`0x0103`** *(Pre-FIPS-207 Bal.)* | `8,861 / 2,642 B` | `17,181 B` / `21,902 B` | `3.47 ms` / `4.92 ms` | `4.03 ms` / `4.97 ms` |
| **`0x0301`** *(Opt-In CNSA 2.0)* | `1,580 / 2,604 B` | `2,656 B` / `7,307 B` | `31.3 µs` / `27.7 µs` | `0.272 ms` / `119.2 µs` |

*Cached handle stack sizes: `ExpandedDecapsulationKey = 376 B`, `PreparedSigningKey = 176–184 B` (metadata + integrity digest + fault breaker; + heap backing); optional `Frodo1344MatrixACache = 3,612,672 B` (`~3.45 MiB` heap).*

### High-Frequency Protocols (`0x05 SessionChannel` & `0x07 MerkleBatchSigned`, v0.3 Track — 5-Language Parity)

| Protocol & Suite | Wire Overhead | Setup / Amortized Cost | Established / Per-Item Latency & Throughput |
|---|---|---|---|
| **`0x05` · `0x0114`** *(`AEGIS-256 + CTX-384`, 1 thread)* | `client_hello 23,400 B` · `server_hello 88 B` · `rekey 23,404 B` · `1 KiB` frame `1,112 B` | Handshake `initiate 2.06 ms` / `accept 2.12 ms` (`1.37 ms` cached $A$) · Rekey `apply 2.11 ms` (`1.51 ms` cached $A$) | **`0.72 / 0.93 µs`** (`1 KiB`, **`1,398k / 1,081k/s`**, `1,432 MB/s`) · `0.62 / 0.82 µs` (`64 B`, `1,619k / 1,215k/s`) |
| **`0x05` · `0x0112`** *(`AES-GCM-SIV + Turbo RtC-384`, MRAE, 1 thread)* | `client_hello 23,400 B` · `server_hello 88 B` · `rekey 23,404 B` · `1 KiB` frame `1,128 B` | Handshake `initiate 2.21 ms` / `accept 2.19 ms` (`1.53 ms` cached $A$) · Rekey `apply 2.12 ms` (`1.50 ms` cached $A$) | **`0.96 / 1.34 µs`** (`1 KiB`, **`1,037k / 745k/s`**, `1,062 MB/s`) · `0.64 / 0.93 µs` (`64 B`, `1,563k / 1,071k/s`) |
| **`0x05` · `0x0113`** *(`XChaCha20-TurboSIV + RtC-384`, SW-CT MRAE, 1 thread)* | `1 KiB` frame `1,136 B` · `64 B` frame `176 B` | Handshake `initiate 2.14 ms` / `accept 2.26 ms` (`1.46 ms` cached $A$) · Rekey `apply 2.09 ms` (`1.35 ms` cached $A$) | `2.59 / 3.01 µs` (`1 KiB`, `386k / 333k/s`, `395 MB/s`) · `1.85 / 2.17 µs` (`64 B`, `540k / 460k/s`) |
| **`0x05` · `0x0102`** *(`XChaCha20-SIV + KMAC256 RtC-384`, Default, 1 thread)* | `1 KiB` frame `1,136 B` · `64 B` frame `176 B` | Handshake `initiate 2.02 ms` / `accept 2.16 ms` (`1.39 ms` cached $A$) · Rekey `apply 2.62 ms` (`1.49 ms` cached $A$) | `4.01 / 6.43 µs` (`1 KiB`, `249k / 156k/s`, `255 MB/s`) · `1.69 / 2.07 µs` (`64 B`, `592k / 484k/s`) |
| **`0x07` · `0x0102`** *(`MerkleBatchSigned`, $B=4,096$ × `64 B` leaves)* | `header 54,589 B` · `proof 810 B` | Batch formation + Dual-PQC root sign: **`14.13 ms`** (`p50 13.97 ms`, **8 SLH-DSA workers**, **`289.8k` amortized msgs/s**) · Header verify: `1.716 ms` | Proof extract: `0.37 µs` · Proof verify (1 thread): **`5.92 µs`** (`p50 6.10 µs`, `p99 8.50 µs`, **`169.0k` verifies/s**) |

<details>
<summary><strong>Detailed primitive &amp; 0x04 StreamChunk timings (mean, all 8 suites)</strong></summary>

Full `mean / p50 / p95 / p99` distributions are in [`docs/benchmarks-v0.3.md`](docs/benchmarks-v0.3.md) (historical baseline in [`docs/benchmarks-v0.1.md`](docs/benchmarks-v0.1.md); current `21`-class paired/batched 10-quantile `SILENT`/`RTLF` + Welch CT evidence in [`docs/side-channel-evidence-v1.md`](docs/side-channel-evidence-v1.md)).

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

CTQC includes opt-in CNSA 2.0 algorithm-suite alignment (`0x0301`, distinct from FIPS 140-3 module validation) while going further in its Sovereign profiles (`0x0102` / `0x0101`):

| Threat / Requirement | NSA CNSA 2.0 (`0x0301`) | CTQC Sovereign (`0x0102` / `0x0101`) |
|---|---|---|
| **Structured-lattice breakthrough** | Single family (`ML-KEM` + `ML-DSA`) | **Multi-layer hedge** (`0x0102`: `X448` + `ML-KEM-1024` + unstructured `FrodoKEM-1344`; `0x0101`: + code-based `HQC-256`; dual `ML-DSA-87` + hash-based `SLH-DSA`) |
| **Nonce reuse (VM snapshot / fork)** | `AES-256-GCM` fails catastrophically | **Nonce-reuse-resistant** (`XChaCha20-SIV` / `AES-256-GCM-SIV`) |
| **Multi-key forgery (`CMT-4`)** | Not key-committing | **`KMAC256` / `TurboSHAKE256` commitment** binds key, nonce, AAD & message |
| **Hidden group recipients** | Not specified (forbidden in `0x0301`) | **Anonymous `MultiRecip`** with shuffled slots & CT dummy open |
| **Co-recipient header tampering** | Left to application code | **Encrypted inner `StE`** binds AAD & full recipient list (opt-in or policy-enforced) |
| **Silent stream truncation** | Left to application code | **Stateful `StreamOpener::finish()`** enforces final chunk |
| **Signing CPU fault injection** | Not mandated | **Mandatory verify-after-sign** + opt-in dual execution + ARM `DIT` |
| **Weak-suite / old-key downgrade** | Left to application code | **Symmetric `MinimumPolicy` + `key_epoch`** on seal & open |
| **Memory-safety bugs** | Common risk in C/C++ stacks | **Pure `#![no_std]` + `alloc` Rust** — zero `panic!()`/`unwrap()`, RAII wipe |

> [!TIP]
> **Honest Tradeoff:** CNSA 2.0 (`0x0301`, `2.7–7.3 KB`) and IETF X-Wing (`0x0201`, `2.3–5.7 KB`) have compact wire footprints and `28–142 µs` unsigned (`0.27–0.33 ms` signed `StE`) one-shot latency compared to Sovereign `0x0102` envelopes (`24.5 KB` unsigned / `79.0 KB` signed `StE`, `1.25–2.28 ms` unsigned / `17.67 ms` signed `StE`) — while persistent `0x05 SessionChannel` (`0x0112`/`0x0114`) brings Sovereign streaming to **`0.72–1.34 µs/frame` (`1,062–1,432 MB/s`, single thread)**. `libcrux-ml-kem` and `libcrux-sha3` carry Tier-1 F* proofs, `libcrux-ml-dsa` carries Tier-1.5 `hax` / F* runtime-safety verification (distinct from full functional-correctness proof), and Tier-2 defense-in-depth / v0.3 / M5 modules await independent pre-v1.0 audit ([`docs/v1-production-profile.md`](docs/v1-production-profile.md), [`docs/tier2-audit-checklist.md`](docs/tier2-audit-checklist.md)). CTQC lets you choose consciously per workload.

---

## Repository Layout

```text
CTQC/
├── crates/
│   ├── ctai-primitives/   # Core no_std + alloc algorithms, validated keys, epoch seeds, fork-safe dual-PRNG
│   ├── ctai-combiners/    # Hybrid KEM combiners (CTAI-KEM-COMB-v1, X-Wing, v2 rate-aligned) & dual signatures (RFC 10073, Sandwich BUFF)
│   ├── ctai-aead/         # Nonce-reuse-resistant + key-committing AEAD (XChaCha20-SIV, AES-GCM-SIV, AEGIS-256, FlightDeck Deck-BO)
│   ├── ctai-envelope/     # Wire envelope (0x01–0x04, 0x05 SessionChannel, 0x07 MerkleBatch, 0x08 SeekableArchive, PADMÉ, Decoy 0x02) + 8 examples
│   ├── ctai-ffi/          # Panic-safe C99 ABI library powering C, Python, and Java
│   ├── ctai-wasm/         # WebAssembly engine (wasm32-unknown-unknown +simd128) for Node.js & Browsers
│   └── ctai-verify/       # Benchmarks, 21-class SILENT/RTLF + dudect CT, independent vectors, differential, fuzz & fault suites
├── bindings/
│   ├── c/                 # C99/C++17 header (ctai.h) & quickstart
│   ├── python/            # Zero-dep Python 3.9+ package (ctqc)
│   ├── js/                # Zero-dep ESM + TypeScript SDK for Node.js & Browsers
│   └── java/              # JEP 238 Multi-Release JAR (jar --validate): Java 22–25 Panama FFM + Java 17/21 LTS JNI bridge (Linux -Xcheck:jni)
├── assurance/             # Machine-verifiable GSN v3 claim-to-evidence graph (claims-v1.yaml)
├── formal/                # ProVerif 2.05 protocol models (ctai_envelope_v1.pv 16/16 + sanity 7/7; ctai_session_v1.pv 20/20 + 9/9)
├── fuzz/                  # Standalone cargo-fuzz workspace (5 targets incl. Plan-and-Mutate + 63-seed corpus generator, 256 KiB max_len)
├── ci/                    # Gate 3 scanner, release inventory, CycloneDX 1.7 CBOM/CDXA + OSCAL, release verifier, SDK benchmarks & Docker oracles
└── docs/                  # Production Profile, release inventory, CycloneDX/OSCAL assurance, side-channel evidence, benchmarks & ADRs
```

---

## Documentation & License

| Document | Purpose |
|---|---|
| [`docs/v1-production-profile.md`](docs/v1-production-profile.md) | Narrow, audit-first v1.0 Production Profile (`ctqc.prod.v1`: code-enforced `PRODUCTION_V1_*` allowlists, Shared-Failure analysis, Per-SDK Memory Ownership contract & audit exit criteria) |
| [`docs/release-inventory-v1.md`](docs/release-inventory-v1.md) | Machine-generated v1.0 release component, RNG, formal proof SHA-256, 5-language entrypoint & pinned `Cargo.lock` dependency inventory ([JSON](docs/release-inventory-v1.json); CI-verified) |
| [`docs/assurance/claim-to-evidence-matrix-v1.md`](docs/assurance/claim-to-evidence-matrix-v1.md) | CI-verified GSN v3 Claim-to-Evidence matrix ([`assurance/claims-v1.yaml`](assurance/claims-v1.yaml)), **CycloneDX 1.7** SBOM+CBOM+CDXA ([JSON](docs/assurance/ctqc-v1-sbom-cbom-cdxa.cdx.json)), and **NIST OSCAL 1.1.3** assessment ([JSON](docs/assurance/ctqc-v1-oscal-assessment.json)) |
| [`docs/benchmarks-v0.4-sdk-equivalence.md`](docs/benchmarks-v0.4-sdk-equivalence.md) | Live equivalent-work authenticated object (`0x0102` & `0x0201`) & high-frequency 5-language SDK marshalling benchmarks (`ci/bench_sdk_marshalling.py`) |
| [`docs/hax-extraction-roadmap.md`](docs/hax-extraction-roadmap.md) | Thin `hax -> F* / ProVerif` extraction roadmap for `#![no_std]` zero-`unsafe` wire, policy & combiner core |
| [`SPEC.md`](SPEC.md) | Complete wire-format, combiner, AEAD, DRBG, security-contract, and API specification |
| [`CAPABILITY-MAP.md`](CAPABILITY-MAP.md) | Crate-by-crate architecture and capability boundaries |
| [`docs/decisions/`](docs/decisions/) | Architecture Decision Records (`ADR-001` through `ADR-005`) |
| [`docs/benchmarks-v0.3.md`](docs/benchmarks-v0.3.md) | Full v0.3 benchmarks (unsigned & signed `StE`, `0x05` handshake/rekey/frames, `0x07`, `p50/p95/p99`, wire sizes) & historical 6-gate log ([v0.1 baseline](docs/benchmarks-v0.1.md)) |
| [`docs/side-channel-evidence-v1.md`](docs/side-channel-evidence-v1.md) | Reproducible side-channel verification specification: Gate 3 disassembly, Gate 4 `SILENT`/`RTLF` + Welch JSON reporting, Gate 5 `TIMECOP` & BINSEC `cargo-checkct`, and permitted-exceptions scope |
| [`docs/tier2-audit-checklist.md`](docs/tier2-audit-checklist.md) | Pre-v1.0 Tier-1 vs. Tier-2 external audit & FIPS 207 tracker |
| [`formal/README.md`](formal/README.md) | ProVerif 2.05 symbolic verification models (`0x01`–`0x05`), non-vacuity witnesses & modeling boundaries |
| [`fuzz/README.md`](fuzz/README.md) | Standalone `cargo-fuzz` / `libFuzzer` targets (`-max_len=262144`, `gen_seed_corpus`, `fuzz_plan_and_mutate`), `cargo kani` harnesses, and deterministic CI fuzz regression companion |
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
