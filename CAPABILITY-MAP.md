# Capability Map: CTQC

> **Status:** `ACCEPTED` (Approved 2026-12-07)
> **OpenJM Memory Branch:** `ctai-post-quantum` (`project=openjm`)
> **Date:** 2026-12-07

CTQC bundles eight independently testable cryptographic and assurance capabilities arranged as a strict one-way DAG (zero dependency cycles). Every downstream module spec, plan, task, and Rust workspace crate traces directly to a stable kebab-case `Module id` below.

| Module id | Crate / Path | Responsibility | Target Release | Depends on |
|---|---|---|---|---|
| `ctai-primitives` | `crates/ctai-primitives` | `#![no_std]` + `alloc` primitive adapters (`ML-KEM-1024`/`768` via `libcrux-ml-kem` w/ explicit sk zeroization, opt-in `HQC-256` via `hqc-kem 0.1.0-rc.0` pending CT sampler remediation & FIPS 207, owned pure-Rust `FrodoKEM-1344-SHAKE` ISO/IEC 18033-2 Amd 2 salted CT implementation, DH-KEM `X25519`/`X448` w/ `KMAC256` implicit rejection & raw `X25519`, `ML-DSA-87`/`65`, `SLH-DSA-SHAKE-256s/f`, `Ed25519`, `SHA3-512`/`SHAKE256`/`KMAC256` via `libcrux-sha3`+`libcrux-kmac`, `SHA-512`/`SHA-384`/`HKDF-SHA-512`, `CtaiTranscript` over `STROBE-256` $c=512$, `CTAI-DRBG-v1` Dual-PRNG + SP 800-90A `CTR_DRBG(AES-256)` for CNSA 2.0), granular `MinimumPolicy` & uniform `CtaiError`, epoch-bound branded seed-only & validated key types, `zeroize`/`mlock`/`VirtualLock`/guarded `FEAT_DIT` guards, and mandatory `verify_after_sign` + opt-in `FaultHardenedDualExec` fault wrappers | **v0.1.1** | — |
| `ctai-combiners` | `crates/ctai-combiners` | GHP18 Split-Key XOR-of-`KMAC256` + outer QROM `SHAKE256` binding KEM combiners (`CTAI-KEM-COMB-v1` + `X-Wing` `draft-connolly-cfrg-xwing-kem-11` interop); exact `RFC 10073` `ML-DSA-65 + Ed25519` (`0x0201`) and `CTAI-SIG-COMB-v1` Stateless Dual-PQC (`ML-DSA-87 + SLH-DSA-SHAKE-256s/f`, `0x0101`/`0x0102`) & `ML-DSA-87 + Ed25519` (`0x0103`) composite signatures (WNS + EUF-CMA with native FIPS 204 & 205 `ctx`) | **v0.1.1** | `ctai-primitives` |
| `ctai-aead` | `crates/ctai-aead` | Bellare–Hoang §7 **`RtC`** MRAE-preserving **`CMT-4`** key/context-committing AEAD (`CTAI-AEAD-CMT4-v1`, 384-bit default / 512-bit Archive tag `P` hashing `K_root || suite_id || N || A_canon || T_base`) wrapping true MRAE (`AES-256-GCM-SIV`, `XChaCha20-SIV`) and non-MRAE interactive (`XChaCha20-Poly1305`), plus fenced `CNSA-2.0-Strict` `AES-256-GCM` with TLS 1.3-style XOR stream nonce construction (`derive_cnsa_stream_nonce`) and unified branchless `XChaCha20-SIV` DEK wrapping (`wrap_dek`/`unwrap_dek_ct`) | **v0.1.1** | `ctai-primitives` |
| `ctai-envelope` | `crates/ctai-envelope` | Canonical frozen binary wire format (`CTAI-PQ-ENV v1`: `0x01=SingleRecip`, `0x02=MultiRecip`, `0x03=Signed`, `0x04=StreamChunk`), stateful `StreamSealer`/`StreamOpener`, hardened Sign-then-Encrypt (`StE`, `CTAI-STE-v2`), Dual Policy Profiles (`CTAI-Sovereign-Max-Frodo` `0x0102` Tier-2 unaudited interim default & `CNSA-2.0-Strict` `0x0301` opt-in), granular `MinimumPolicy`, epoch-bound key retirement, unified branchless `XChaCha20-SIV` (`56 B`) multi-recipient DEK wrap, full-prefix + external `aad` authentication, strict DoS caps, and ProVerif 2.05 formal model (`formal/`) | **v0.1.1** | `ctai-combiners`, `ctai-aead` |
| `ctai-verify` | `crates/ctai-verify` + `ci/` | Staged 6-gate cryptographic assurance suite: ACVP/KAT & `RFC 8452/10024/10073`/`X-Wing`/`ISO 18033-2 Amd 2 FrodoKEM` vectors, real `no_std` cross-target build check, release binary `div`/`idiv`/`udiv`/`sdiv` scanner (`ci/check_no_secret_div.py`), `dudect`, TIMECOP + `BINSEC/Rel` taint harnesses (`ci/timecop_harness.c`, `ci/binsec_ct.ini`), synthetic fault suite, and negative abuse tests | **0.2.0-alpha.1** | `ctai-primitives`, `ctai-combiners`, `ctai-aead`, `ctai-envelope` |
| `ctai-ffi` | `crates/ctai-ffi` + `bindings/{c,python,java}` | Stable panic-safe C99/C++17 ABI (`ctai.h` + `libctai_ffi` / `ctai_ffi.dll`) with `[0..cap]` zeroizing `ctai_buffer_free`, powering zero-dependency **C/C++**, **Python 3.9+** (`ctypes`), and **Java 22–25** (`java.lang.foreign` FFM + Maven `pom.xml`) SDKs | **0.2.0-alpha.1** | `ctai-primitives`, `ctai-combiners`, `ctai-envelope` |
| `ctai-wasm` | `crates/ctai-wasm` + `bindings/js` | Zero-tool-dependency `wasm32-unknown-unknown` engine (`ctai_wasm.wasm`) backed by Web Crypto `crypto.getRandomValues` and zero-dependency ESM + TypeScript SDK for **Node.js & Browsers** | **0.2.0-alpha.1** | `ctai-primitives`, `ctai-combiners`, `ctai-envelope` |
| `ctai-threshold` | `crates/ctai-threshold` *(planned post-v1.0)* | Dual-track post-quantum threshold signing (`Mithril`-style RSS threshold `ML-DSA-87` + `TRaccoon`/`Hermine`-style scalable threshold signing) | **Post-v1.0** | `ctai-primitives`, `ctai-combiners` |
| `ctai-protocols` | `crates/ctai-protocols` *(planned post-v1.0)* | Session-layer continuous PQ FS/PCS (`SPQR`, `KEMTLS`/`PQ-Noise`, `PQ-TreeKEM`, `PQ-PAKE`) | **Post-v1.0** | `ctai-combiners`, `ctai-aead`, `ctai-envelope` |

## Strict Build & Release Order

```text
v0.1 (Rust-Only Core, Envelopes & Formal Model):
  Stage 1: ctai-primitives             (docs/specs/SPEC-ctai-primitives.md)
  Stage 2: ctai-combiners, ctai-aead   (parallel — disjoint modules)
  Stage 3: ctai-envelope + formal/     (ProVerif/Tamarin model of CTAI-KEM-COMB-v1 & CTAI-PQ-ENV v1)
  Gate   : ctai-verify (v0.1 scope)    (all 6 verification gates pass on v0.1 crates)

0.2.0-alpha.1 (Multi-Language Bindings & QA Hardening — Shipped):
  Edge Crates: crates/ctai-ffi (`bindings/{c,python,java}`), crates/ctai-wasm (`bindings/js`)
  Gate       : Multi-language CI (C99, Python 3.11, Node 24 WASM, Java 22–25 FFM, Cross-Interop)

Post-v1.0 (Deferred):
  ctai-threshold, ctai-protocols
```
