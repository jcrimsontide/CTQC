# Changelog

All notable changes to **CTQC (Crimsontide Quantum Cryptographic)** (by CrimsontideAI Limited) are documented in this file.

## [Unreleased] - High-Frequency Optimization (v0.3 Track)

### Added
- **Additive v0.3 High-Frequency Cryptographic Suites & Protocols (`100%` backward-compatible with `CTAI-PQ-ENV v1`):**
  - **RFC 9861 `TurboSHAKE256`, `KT256` & `HopMAC256` (`crates/ctai-primitives/src/turbo_hash.rs`):** `#![no_std]`, `#![forbid(unsafe_code)]`, 12-round `Keccak-p[1600, 12]` ($c = 512$ bits) KAT-verified against official RFC 9861 §5 vectors.
  - **RFC 10032 `AEGIS-256` + `TurboSHAKE256 CTX-384` (`crates/ctai-aead/src/aegis256.rs`) & `XChaCha20-TurboSIV` (`turbo_siv.rs`):** KAT-verified against RFC 10032 Appendix A.3 Update + TV 1–9, with runtime-checked register-resident AES-NI acceleration in `simd_accel.rs` and portable `aes::hazmat::cipher_round_par` fallback. Never exposes raw `AEGIS-256` tags on the wire; always binds a 48-byte `CTX-384` commitment.
  - **3 New Sovereign Turbo Suites:** `0x0112` (`CtaiSovereignTurboMrae`: `AES-256-GCM-SIV + TurboSHAKE256 RtC-384`), `0x0113` (`CtaiSovereignTurboSwMrae`: `XChaCha20-TurboSIV + TurboSHAKE256 RtC-384`), and opt-in `0x0114` (`CtaiSovereignStreamAegis`: `AEGIS-256 + TurboSHAKE256 CTX-384`, requiring explicit `MinimumPolicy::sovereign_stream_hft`).
  - **`0x05 SessionChannel` (`crates/ctai-envelope/src/session.rs`):** Genuine 2-flight 1-RTT Triple-Hedge PQ KEM handshake (fresh responder nonce + key-confirmation MAC), 40-byte fixed data headers with explicit `rekey_epoch`, zero-allocation `seal_frame_into`/`open_frame_into`, one-way forward-secrecy directional chain ratchets (`64..=2^20` frames), RFC 6479 64-bit sliding anti-replay window, and authenticated `FLAG_SESSION_REKEY` PQ PCS rekey — sustaining **`1.38M msgs/s`** (`1.41 GB/s`, 1 KiB) / **`1.67M msgs/s`** (64 B) on `0x0114` and **`1.05M msgs/s`** (`1.08 GB/s`, 1 KiB full MRAE + CMT-4) / **`1.62M msgs/s`** (64 B) on `0x0112` on a single core.
  - **`0x07 MerkleBatchSigned` (`crates/ctai-envelope/src/merkle_batch.rs`):** Blinded RFC 9162 Merkle-batched Dual-PQC signatures (`1..=65,536` items per single `ML-DSA-87 + SLH-DSA-256f` root signature; **`307k msgs/s`** batch sign, **`3.71 µs`** per-item proof verification on `64 B` leaves).
  - **Runnable Example 07:** `crates/ctai-envelope/examples/07_high_frequency_session_and_merkle.rs`.
- **High-Frequency Cached Key Handles, Zero-Copy Streaming & Multi-Core Batch FFI across all 5 Languages:**
  - `ExpandedDecapsulationKey<S>` (with opt-in `3.45 MiB` cached FrodoKEM Matrix $A$), `PreparedSigningKey<S>` (Top-tree XMSS cache), pre-keyed `AeadSession<S>` & `Kmac256KeyedState`, stack-allocated `SharedSecretMaster`, and fork-safe `CtaiFastDrbg` (`135.7 ns/op` with per-4 KiB OS entropy mixing and zero-allocation refill).
  - 15 new C ABI symbols in `ctai-ffi` / `bindings/c/ctai.h` (`CTAI_ERR_BUFFER_TOO_SMALL (-12)`, cached key handles, zero-copy `*_into` streaming with pointer-disjointness guards, serial-worker multi-core `ctai_open_batch_expanded` & `ctai_verify_batch`), fully exposed in Python (`ctqc`), Java 22–25 FFM (zeroized virtual-thread-safe 64 KiB `ScratchArena` + `CtaiException.requiredLength()`), and WebAssembly (`+simd128`, ABA-proof 14b/18b FIFO `SlabTable`, `multiSealPrepared`, reusable 64 KiB scratch buffer with zero per-chunk WASM allocations).

### Changed
- **SIMD & Multi-Core Acceleration (Zero Wire Changes on `0x0101`–`0x0301`):**
  - Added isolated runtime-checked AVX2/NEON/AES-NI dispatch module (`crates/ctai-primitives/src/simd_accel.rs`) preserving `#![forbid(unsafe_code)]` across all core crypto modules, pure-Rust scalar Keccak under `portable-scalar`, panic-free `Builder::spawn_scoped` fallbacks, and `0` hardware divisions across default & `portable-scalar` builds (Gate 3).
  - Owned `#![no_std]` FIPS 205 `SLH-DSA-SHAKE-256{s,f}` engine (`slh_dsa_fast.rs`) with 4-way SIMD WOTS+/XMSS/FORS, zeroized Top-1/Top-2 XMSS cache, and LPT multi-core scheduling (**15×–19×** signing speedup).
  - 4-way SIMD + 4-row cache-tiled AVX2 `FrodoKEM-1344-SHAKE` + opt-in cached Matrix $A$ (**7×–20×** KEM/envelope speedup).
  - Expanded Gate 4 `dudect` constant-time suite to 17 pooled-threshold classes across 7 tests (all `|t| < 4.5`), updated `docs/tier2-audit-checklist.md` with all Tier-2 modules, and documented full results in `docs/benchmarks-v0.3.md`.

## [0.2.0-alpha.1] - 2026-12-08

### Added
- **Pure `#![no_std]` + `alloc` Rust Cryptographic Core (`crates/ctai-{primitives,combiners,aead,envelope}`):**
  - 5 policy-enforced cryptographic suites: `0x0102` (`DefaultSovereignSuite` / `CtaiSovereignMaxFrodo`), `0x0101` (`CtaiSovereignMaxHqc`), `0x0201` (`CtaiInteropXWing` — `X-Wing draft-11` + `RFC 10073`), `0x0103` (`CtaiSovereignBalanced`), and opt-in `0x0301` (`Cnsa2Strict`), plus feature-gated legacy `0x0F01`.
  - Two-stage `CTAI-KEM-COMB-v1` (GHP18 Split-Key XOR-of-KMAC256 + outer `SHAKE256` transcript binding) and `CTAI-SIG-COMB-v1` dual-PQC composite signatures with mandatory recomputed-$M'$ verify-after-sign and opt-in `FaultHardenedDualExec`.
  - Bellare–Hoang §7 `RtC` message-dependent `KMAC256` `CMT-4` committing AEAD over `XChaCha20-SIV` (`0x0102`) and `AES-256-GCM-SIV` (`0x0101`/`0x0201`), plus unified branchless `XChaCha20-SIV` DEK wrapping (`56 B`).
  - Fork-safe dual-PRNG `CtaiDrbg` (`Keccak-f[1600]` SpongePRNG with `forget()` XOR `SHA-512`-reseeded `ChaCha20-FKE`) and SP 800-90A `CTR_DRBG(AES-256)` for `0x0301`.
  - Frozen `CTAI-PQ-ENV v1` canonical binary wire format supporting `0x01 SingleRecip`, `0x02 MultiRecip` (`RoutingHint` and constant-time `Anonymous` mode using secret per-recipient dummy DEK derivation), `0x03 Signed` (attached & detached), and stateful `0x04 StreamChunk` (`StreamSealer`/`StreamOpener` requiring `finish()`).
  - Symmetric `MinimumPolicy` and `key_epoch` enforcement on seal and open, hardened `Sign-then-Encrypt` (`CTAI-STE-v2` + `CTAI-RECIPSET-v1`), and ARMv8.4 `DitGuard` (`PSTATE.DIT`).
- **Multi-Language Bindings (Zero Duplicated Cryptography, Bit-for-Bit Wire Interop):**
  - **C / C++ (`crates/ctai-ffi`, `bindings/c/`):** Stable C99/C++17 header (`ctai.h`) and shared/static library (`libctai_ffi` / `ctai_ffi.dll`) with 19 panic-safe `extern "C"` entry points and `[0..cap]` zeroizing `ctai_buffer_free`.
  - **JavaScript / TypeScript WebAssembly (`crates/ctai-wasm`, `bindings/js/`):** Zero-tool-dependency `wasm32-unknown-unknown` engine backed by Web Crypto `crypto.getRandomValues` and zero-dependency ESM + `.d.ts` SDK (`ctqc`) for Node.js and Browsers.
  - **Python 3.9+ (`bindings/python/`):** Zero-dependency typed `ctqc` package over `ctai-ffi` with thread-safe streaming handles, GIL-safe buffer wiping, and context-managed keypair zeroization.
  - **Java 22–25 FFM (`bindings/java/`):** Pure `java.lang.foreign` SDK (`Ctqc`, zero JNI), `AutoCloseable` keypairs & stream handles, `Cleaner` fallback, Maven `pom.xml` (`ai.crimsontide:ctqc`), and classpath `META-INF/native/` library extraction.
- **Examples, Verification & Governance:**
  - 6 runnable Rust examples in `crates/ctai-envelope/examples/`.
  - 882-line INRIA ProVerif 2.05 symbolic protocol model (`formal/ctai_envelope_v1.pv`, `16/16` proofs + `7/7` non-vacuity checks).
  - 9-class empirical `dudect` constant-time test suite, Gate 3 hardware-division disassembly scanner (`ci/check_no_secret_div.py`), Gate 5 `TIMECOP`/`BINSEC` harnesses (`ci/timecop_harness.c`, `ci/binsec_ct.ini`), synthetic fault injection & negative-abuse suites, `deny.toml` v2, and multi-OS GitHub Actions CI.
  - Dual `Apache-2.0 OR MIT` licensing (`LICENSE-APACHE`, `LICENSE-MIT`, `NOTICE`), `SECURITY.md`, and `CONTRIBUTING.md`.
