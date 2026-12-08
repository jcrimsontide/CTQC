# CTQC v0.3 High-Frequency Optimization Benchmark & Assurance Report (`x86_64-pc-windows-msvc`)

> **Toolchain:** `rustc 1.100.1` (Edition 2024), `--release` (`opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `debug = 1`)
> **Command:** `cargo run --release -p ctai-verify --bin ctai-verify-harness --locked -- --bench`
> **Date:** 2026-12-08
> **Wire Compatibility:** 100% bit-for-bit compatible with `CTAI-PQ-ENV v1` (`0x01`–`0x04`) and all existing `0x0101`–`0x0301` suites; additive v0.3 Turbo suites (`0x0112`–`0x0114`) and high-frequency envelopes (`0x05 SessionChannel`, `0x07 MerkleBatchSigned`).

---

## 1. High-Frequency Throughput: `0x05 SessionChannel` & `0x07 MerkleBatchSigned` (Single Core)

Amortizes the full Triple-Hedge PQ KEM handshake (`X448` + `ML-KEM-1024` + `FrodoKEM-1344-SHAKE`) and Dual-PQC signatures (`ML-DSA-87` + `SLH-DSA-SHAKE-256f`) over persistent zero-allocation bidirectional sessions (with automatic 1-bit QUIC Key Phase rotation, 64-bit sliding anti-replay window, and async Triple-Hedge PQ PCS rekey) and blinded RFC 9162 Merkle batches:

| Protocol & Suite | Crypto Guarantee | 1 KiB Latency (Seal / Open) | 1 KiB Throughput | 256 B Latency (Seal / Open) | 256 B Throughput |
|---|---|---:|---:|---:|---:|
| **`0x05 SessionChannel` · `0x0114`**<br>`CTAI-Sovereign-Stream-AEGIS` *(Opt-In Non-MRAE)* | `AEGIS-256` (RFC 10032) + `TurboSHAKE256 CTX-384` (384-bit CMT-4) + Triple-Hedge PQ Handshake & PCS Rekey | **`1.06 / 1.03 µs`** | **`948k / 966k msgs/s`** (`970 MB/s`) | **`0.56 / 0.85 µs`** | **`1,771,000 msgs/s`** |
| **`0x05 SessionChannel` · `0x0112`**<br>`CTAI-Sovereign-Turbo-MRAE` *(Default Policy)* | `AES-256-GCM-SIV` + `TurboSHAKE256 RtC-384` (**Full MRAE + 384-bit CMT-4**) + Triple-Hedge PQ Handshake & PCS Rekey | **`0.96 / 1.34 µs`** | **`1,039k / 745k msgs/s`** (`1,063 MB/s`) | **`0.79 / 0.93 µs`** | **`1,273,000 msgs/s`** |
| **`0x05 SessionChannel` · `0x0113`**<br>`CTAI-Sovereign-Turbo-SW-MRAE` *(100% SW CT)* | `XChaCha20-TurboSIV` + `TurboSHAKE256 RtC-384` (**Full MRAE + 384-bit CMT-4**, zero AES dependency) | **`2.50 / 2.98 µs`** | **`399k / 335k msgs/s`** (`409 MB/s`) | **`1.26 / 1.66 µs`** | **`791,000 msgs/s`** |
| **`0x05 SessionChannel` · `0x0102`**<br>`CTAI-Sovereign-Max-Frodo` *(Interim Default)* | `XChaCha20-SIV` + `KMAC256 RtC-384` (**Full MRAE + 384-bit CMT-4**, 100% SW CT) | **`4.21 / 4.81 µs`** | **`238k / 208k msgs/s`** (`243 MB/s`) | **`2.27 / 2.40 µs`** | **`441,000 msgs/s`** |

| Merkle Batch Protocol (`0x07 MerkleBatchSigned`) | Batch Size ($B$) | Batch Sign (1 Dual-PQC Sig) | Amortized Sign Throughput | Header Verify (Once) | Per-Item Proof Verify |
|---|---:|---:|---:|---:|---:|
| **`0x0102` Dual-PQC** (`ML-DSA-87 + SLH-DSA-256f`, RFC 9162 Blinded `TurboSHAKE256`) | `4,096` items | **`12.61 ms`** (`3.08 µs`/item) | **`325,000 msgs/s`** | **`1.87 ms`** | **`3.90 µs`** (`256k/s`) |

- **`CtaiFastDrbg` 24-byte nonce draw:** **`85.1 ns/op`** (fork-safe `ChaCha20-FKE` hot path with Keccak-f[1600] dual-PRNG reseed cadence).

---

## 2. Zero-Wire-Break Before → After Speedups on Frozen v0.1 Suites (`0x0101`–`0x0301`)

All timings measured on the same `x86_64-pc-windows-msvc` host (`rustc 1.100.1 --release`) before and after Phases 0–2 (4-way AVX2 Keccak via `libcrux-sha3`, 4-row cache-tiled AVX2 FrodoKEM, owned SIMD + Top-tree cached `SLH-DSA-SHAKE-256{s,f}`, expanded KEM / prepared signing keys, pre-keyed `Kmac256KeyedState`, and zero-copy `AeadSession`):

| SuiteId | Operation | v0.1.1 Baseline | v0.3 Optimized (Expanded / Prepared) | Speedup |
|---|---|---:|---:|---:|
| **`0x0101`** | `SLH-DSA-256s + ML-DSA-87` Sign *(w/ verify-after-sign)* | `1,232.47 ms` | **`63.59 ms`** *(prep)* / `68.54 ms` *(seed)* | **19.4×** *(up to 23.0×)* |
| **`0x0101`** | `SLH-DSA-256s + ML-DSA-87` Verify | `1.67 ms` | **`0.80 ms`** | **2.1×** |
| **`0x0101`** | `0x04 StreamChunk` 1 KiB Seal / Open | — | **`1.87 / 2.01 µs`** (`535k msgs/s`) | — |
| **`0x0102`** | `FrodoKEM-1344 + ML-KEM-1024 + X448` KEM KeyGen | `9,734.1 µs` | **`3,174.0 µs`** *(2,656 µs quiet)* | **3.1× – 3.7×** |
| **`0x0102`** | KEM Encap / Envelope Seal (`1 KiB`) | `12,884.8 µs` | **`2,138.5 µs`** *(1,881 µs quiet)* | **6.0× – 6.8×** |
| **`0x0102`** | Envelope Open (`1 KiB`, Expanded Key) | `23,209.8 µs` | **`2,020.7 µs`** | **11.5×** |
| **`0x0102`** | Envelope Open (`1 KiB`, Expanded + `3.45 MiB` Cached Matrix $A$) | `23,209.8 µs` | **`1,267.0 µs`** *(1,001 µs quiet)* | **18.3× – 23.2×** |
| **`0x0102`** | `SLH-DSA-256f + ML-DSA-87` Sign *(w/ verify-after-sign)* | `144.60 ms` | **`9.65 ms`** *(prep)* *(8.86 ms quiet)* | **15.0× – 16.3×** |
| **`0x0102`** | `SLH-DSA-256f + ML-DSA-87` Verify | `3.83 ms` | **`1.77 ms`** *(1.46 ms quiet)* | **2.2× – 2.6×** |
| **`0x0102`** | `0x04 StreamChunk` 1 KiB Seal / Open | — | **`4.50 / 5.14 µs`** (`222k msgs/s`) | — |
| **`0x0103`** | `ML-DSA-87 + Ed25519` Sign *(prep)* / Env Open *(exp)* | `0.60 ms` / `7.27 ms` | **`0.34 ms`** / **`4.06 ms`** | **1.8×** |
| **`0x0201`** | `X-Wing` Env Open (`1 KiB`, Expanded) | `186.8 µs` | **`66.1 µs`** | **2.8×** |
| **`0x0201`** | `0x04 StreamChunk` 1 KiB Seal / Open | — | **`1.82 / 2.18 µs`** (`551k msgs/s`) | — |
| **`0x0301`** | `CNSA-2.0-Strict` Env Open (`1 KiB`, Expanded) | `99.5 µs` | **`28.0 µs`** | **3.6×** |
| **`0x0301`** | `0x04 StreamChunk` 1 KiB Seal / Open | — | **`1.16 / 0.92 µs`** (`864k msgs/s`) | — |

---

## 3. Empirical Constant-Time Verification (`Gate 4` — `dudect_suite --release`, 12 Classes across 6 Suites)

Every v0.1 and v0.3 Turbo AEAD, KEM combiner, DH-KEM, FrodoKEM, and anonymous multi-recipient path passes Welch's *t*-test (`|t| < 4.5`):

| Operation Under Test | Mean Class 0 | Mean Class 1 | Welch `|t|` | Gate (`< 4.5`) |
|---|---:|---:|---:|---|
| `ct_eq(64B equal vs diff@0)` | `324.8 ns` | `327.2 ns` | `2.407` | **PASS** |
| **`0x0112` `Turbo-MRAE RtC-384` open** (`bad T_base` vs `bad P`) | `1,295.2 ns` | `1,291.7 ns` | `0.861` | **PASS** |
| **`0x0113` `Turbo-SW-MRAE RtC-384` open** (`bad SIV` vs `bad P`) | `2,181.5 ns` | `2,177.2 ns` | `0.671` | **PASS** |
| **`0x0114` `AEGIS-256 + CTX-384` open** (`bad CT` vs `bad CTX tag`) | `924.2 ns` | `928.7 ns` | `1.605` | **PASS** |
| `X25519` DH-KEM decap (valid vs low-order implicit reject) | `70,987.3 ns` | `71,756.4 ns` | `1.041` | **PASS** |
| `X448` DH-KEM decap (valid vs low-order implicit reject) | `665,304.0 ns` | `649,743.0 ns` | `1.715` | **PASS** |
| `FrodoKEM-1344-SHAKE` decap (valid vs implicit-reject) | `4,854,279.3 ns` | `4,759,102.1 ns` | `1.683` | **PASS** |
| `0x0101` `CTAI-KEM-COMB-v1` decap (valid vs implicit-reject) | `8,876,908.8 ns` | `8,966,444.2 ns` | `0.722` | **PASS** |
| `0x0101` `RtC-384` open (`bad T_base` vs `bad P`) | `2,441.4 ns` | `2,425.4 ns` | `0.828` | **PASS** |
| `0x0102` `XChaCha20-SIV + RtC-384` open (`bad SIV` vs `bad P`) | `6,690.6 ns` | `6,704.8 ns` | `0.223` | **PASS** |
| `0x0102` `MultiRecip` anonymous open (enrolled vs absent, corrupted 1 KiB tag) | `8,873,536.8 ns` | `8,862,317.4 ns` | `0.090` | **PASS** |
| `0x0101` `MultiRecip` anonymous open (enrolled vs absent, `[0u8; 32]`-forged payload) | `14,193,601.6 ns` | `14,869,412.6 ns` | `2.232` | **PASS** |

---

## 4. Gate-by-Gate v0.3 Execution Summary

| Gate | Scope | Verified Result |
|---|---|---|
| **Gate 1** | `cargo fmt --all -- --check`, strict `clippy` across default / `portable-scalar` / `legacy-mceliece-hybrid-only` / `wasm32-unknown-unknown`, `#![no_std]` `thumbv7em-none-eabihf --no-default-features`, RFC 9861 `TurboSHAKE256`/`KT256` KATs, RFC 10032 `AEGIS-256` Update + TV 1–9 KATs, all 7 Rust release examples | **PASS** |
| **Gate 2** | Full workspace tests under `default`, `portable-scalar`, and `legacy-mceliece-hybrid-only` | **PASS** |
| **Gate 3** | `ci/check_no_secret_div.py --audit-all-crypto-deps` on `target/release/ctai-verify-harness.exe` (`750` symbols) & `target/release/ctai_ffi.dll` (`827` symbols) | **PASS** (`0` owned divs / `0` unaudited dep divs) |
| **Gate 4** | `cargo test --release -p ctai-verify --test dudect_suite -- --nocapture` | **PASS** (`6/6` suites, 12 classes, `max |t| = 2.407 < 4.5`) |
| **Gate 6** | `fault_injection_suite --release`, `negative_abuse_suite --release`, C99 `MSVC /W4 /WX`, Python `20/20`, Node.js 24 WASM `+simd128` `16/16` (0-alloc scratch verified), Java 22–25 FFM `16/16`, cross-language interop (`0x0102`, `0x0112`, `0x0114`) | **PASS** |
| **Formal** | `formal/ctai_envelope_v1.pv` (`SHA-256: 79463cdce082c7f98bebddb33c730ef92854f510cf20612cd85a1cc342cb541c`) unchanged | **PASS** (`16/16` queries + `7/7` sanity) |
