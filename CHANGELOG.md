# Changelog

All notable changes to **CTQC (Crimsontide Quantum Cryptographic)** (by CrimsontideAI Limited) are documented in this file.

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
