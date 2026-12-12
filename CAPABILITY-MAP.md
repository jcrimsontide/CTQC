# Capability Map: CTQC

> **Status:** `ACCEPTED` (Approved 2026-12-07)
> **Date:** 2026-12-07

CTQC is organized into eight independently testable modules arranged as a strict one-way dependency graph (zero circular dependencies). Every specification, test suite, and Rust crate maps directly to one `Module id` below.

## Module Overview

| Module id | Crate / Path | Core Responsibility | Target Release | Depends on |
|---|---|---|---|---|
| `ctai-primitives` | `crates/ctai-primitives` | `#![no_std]` + `alloc` PQ/classical primitives, hashing (`SHA-3`/`KMAC256`/`TurboSHAKE256`), dual-PRNG (`CtaiDrbg`), `MinimumPolicy` allowlists, validated epoch-bound keys, fault guards, and `hw_guard`. | **v0.1.1 / 0.2.0-alpha.1** | — |
| `ctai-combiners` | `crates/ctai-combiners` | Hybrid KEM combiners (`CTAI-KEM-COMB-v1`, `X-Wing`, opt-in `v2`), composite signatures (`RFC 10073`, Dual-PQC, opt-in Sandwich `BUFF`), cached key handles, and Zero-MPC split custody. | **v0.1.1 / 0.2.0-alpha.1** | `ctai-primitives` |
| `ctai-aead` | `crates/ctai-aead` | Pre-keyed `AeadSession<S>` and key-committing AEAD (`RtC-384`/`512` `CMT-4` over `XChaCha20-SIV`, `AES-256-GCM-SIV`, `v0.3` Turbo/`AEGIS-256`, `0x0301` `AES-GCM`, branchless DEK wrap, opt-in `FlightDeck`). | **v0.1.1 / 0.2.0-alpha.1** | `ctai-primitives` |
| `ctai-envelope` | `crates/ctai-envelope` | Canonical `CTAI-PQ-ENV v1` wire framing (`0x01`–`0x04`), `v0.3` `0x05`/`0x07`, M2 app layer (`CTAI-CTX-v1`, auth objects, `CTAI-RCPT-v1`, `AtomicStreamOpener`, `CtqcKeyring`, WAL v3 replay), opt-in M5 (`0x08`, `PADMÉ`), Kani & ProVerif models. | **v0.1.1 / 0.2.0-alpha.1** | `ctai-combiners`, `ctai-aead` |
| `ctai-verify` | `crates/ctai-verify` + `ci/` | 6-gate assurance harness: KATs, 4-lineage Docker oracles, 21-digest differential checks, fuzz regression + `fuzz/`, Gate 3 disassembly, Gate 4 `SILENT`/`RTLF` CT, Gate 5 TIMECOP/BINSEC, fault/abuse suites, inventory & CBOM/OSCAL. | **0.2.0-alpha.1** | `ctai-primitives`, `ctai-combiners`, `ctai-aead`, `ctai-envelope` |
| `ctai-ffi` | `crates/ctai-ffi` + `bindings/{c,python,java}` | Panic-safe C99/C++17 ABI (`ctai.h`) powering C/C++, Python (`ctqc` + `ProductionV1Client`), and Java MR-JAR (Java 17/21 LTS JNI full `ctqc.prod.v1` + Java 22–25 FFM + `CtqcRuntimeInfo`). | **0.2.0-alpha.1** | `ctai-primitives`, `ctai-combiners`, `ctai-envelope` |
| `ctai-wasm` | `crates/ctai-wasm` + `bindings/js` | Zero-tool-dep `wasm32` (`+simd128`) engine backed by Web Crypto, ABA-proof handle slabs, and ESM + TypeScript SDK (`createProductionV1Client`) for Node.js and Browsers. | **0.2.0-alpha.1** | `ctai-primitives`, `ctai-combiners`, `ctai-envelope` |
| `ctai-threshold` | `crates/ctai-threshold` *(planned)* | Dual-track post-quantum threshold signing (`Mithril`-style `ML-DSA-87` + `TRaccoon`/`Hermine`-style scalable threshold signing). | **Post-v1.0** | `ctai-primitives`, `ctai-combiners` |
| `ctai-protocols` | `crates/ctai-protocols` *(planned)* | Session-layer continuous PQ FS/PCS (`SPQR`, `KEMTLS`/`PQ-Noise`, `PQ-TreeKEM`, `PQ-PAKE`). | **Post-v1.0** | `ctai-combiners`, `ctai-aead`, `ctai-envelope` |

## Detailed Capability Breakdown

- **`ctai-primitives`:** Houses `ML-KEM-1024`/`768` (`libcrux-ml-kem` with explicit secret-key wipe), owned ISO-KAT-verified `FrodoKEM-1344-SHAKE`, DH-KEM `X25519`/`X448`, opt-in pre-FIPS-207 `HQC-256`, Tier-1.5 `libcrux-ml-dsa`, owned `SLH-DSA-SHAKE-256s/f`, `Ed25519`, `SHA3-512`/owned `ZeroizeOnDrop` `SHAKE256`/`KMAC256`/`TurboSHAKE256`/`KT256`/`HopMAC256`, `STROBE-256` transcripts, `CtaiDrbg`/`CtaiFastDrbg`/`CnsaCtrDrbg` (with `CtaiRng::IS_PER_DRAW_PREDICTION_RESISTANT`), code-enforced `V1ProfileSuite` & `MinimumPolicy` (private `suite_allowlist`, `ExperimentalSuiteAccess`/`RawSeedExportAccess`/`ArchiveReadCapability`), `declassify_auth_verdict`, `verify_after_sign`/`verify_twice_hardened`/`FaultCircuitBreaker`, and `hw_guard` (`DitGuard` + opt-in `std` `GuardedSecretBox<T: ZeroValidSecret>` with constructor-temporary wipe, `try_new_with`/`try_from_mut`, and checked-only `try_as_ref()`/`try_as_mut()`).
- **`ctai-combiners`:** Implements 2-stage GHP18 Split-Key `KMAC256` XOR + outer QROM `SHAKE256` binding (`CTAI-KEM-COMB-v1`), exact `X-Wing` (`draft-connolly-cfrg-xwing-kem-11`), exact `RFC 10073` (`ML-DSA-65 + Ed25519`), `CTAI-SIG-COMB-v1` Dual-PQC signatures (`ML-DSA-87 + SLH-DSA-256s/f`), `ExpandedDecapsulationKey`/`PreparedSigningKey` (with `SHA3-256` DRAM integrity digest), Zero-MPC `SplitKemCustody`/`SplitSigCustody`, and opt-in M5 frontier Sandwich `BUFF` (`SigDomain::BuffSandwich`, `48 B` tag) + `CTAI-KEM-COMB-v2`.
- **`ctai-aead`:** Implements pre-keyed `AeadSession<S>` and Bellare–Hoang §7 `RtC` `CMT-4` (`384-bit` default / `512-bit` archive) over `XChaCha20-SIV`, `AES-256-GCM-SIV` (with `blind_tag_on_p_mismatch`), `v0.3` `TurboSHAKE256` / `XChaCha20-TurboSIV` / `AEGIS-256 + CTX-384`, fenced `0x0301` `AES-256-GCM`, unified branchless `XChaCha20-SIV` DEK wrap (`unwrap_dek_ct`), and opt-in M5 `FlightDeck` (`CTAI-FLIGHTDECK-BO-SIV-v2`).
- **`ctai-envelope`:** Implements `0x01 SingleRecip`, `0x02 MultiRecip`, `0x03 Signed`, `0x04 StreamChunk`, `v0.3` `0x05 SessionChannel` & `0x07 MerkleBatchSigned`, M2 `CTAI-CTX-v1` (8-byte BE `i64` timestamps), mandatory-sender Authenticated Objects, recipient-bound `CTAI-RCPT-v1`, linear `VerifiedStreamReceipt` + `AtomicStreamOpener` (`BoundedMemorySink`/`AtomicFileSink`), 4-floor `CtqcKeyring`, **WAL v3 (`CTAI-RPL-W3`)** `DurableFileReplayStore` (dual-slot A/B 128 B superblock + hash-chained `TX03..CMT3` + `frame_hdr_hash` + `CorruptWal` fail-closed + Unix parent-dir `sync_all()`), opt-in M5 (`0x08 SeekableArchive` with `48 B` symmetric manifest MAC, branchless `PADMÉ`, Decoy `0x02`), 7 Kani harnesses, and ProVerif `2.05` models (`formal/`).
- **`ctai-ffi` & `ctai-wasm`:** Expose `[0..cap]` zeroizing buffers, `256 MiB` aggregate/atomic caps, ASCII-decimal `CTAI-CTX-v1` timestamp normalization, 12-arg recipient-bound `verify_ste_receipt`, `0x08` header inspection, JS atomic-stream `requireSenderSignature` rejection, JNI `keygen_common` `jseed` scrub on alloc failure, Java 17/21 LTS JNI full `ctqc.prod.v1` parity, Java 22–25 Panama FFM (`critical(false)` restricted strictly to `ctai_version`/`ctai_status_message`), and `CtqcRuntimeInfo` runtime capability queries.

## Strict Build & Release Order

```text
v0.1 (Rust-Only Core, Envelopes & Formal Model):
  Stage 1: ctai-primitives             (docs/specs/SPEC-ctai-primitives.md)
  Stage 2: ctai-combiners, ctai-aead   (parallel — disjoint modules)
  Stage 3: ctai-envelope + formal/     (ProVerif/Tamarin model of CTAI-KEM-COMB-v1 & CTAI-PQ-ENV v1)
  Gate   : ctai-verify (v0.1 scope)    (all 6 verification gates pass on v0.1 crates)

0.2.0-alpha.1 (Multi-Language Bindings & QA Hardening — Shipped):
  Edge Crates: crates/ctai-ffi (`bindings/{c,python,java}`), crates/ctai-wasm (`bindings/js`)
  Gate       : Multi-language CI (C99, Python 3.11, Node 24 WASM, Java JEP 238 MR-JAR 17 JNI -Xcheck:jni + 22–25 FFM, Cross-Interop & M2 Conformance)

Post-v1.0 (Deferred):
  ctai-threshold, ctai-protocols
```
