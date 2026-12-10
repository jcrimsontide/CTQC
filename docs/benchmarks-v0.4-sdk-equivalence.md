# CTQC v0.4 Equivalent-Work & Multi-Language SDK Marshalling Benchmark Report

> **Crate / ABI Version:** `0.2.0-alpha.1` (pre-v1.0 alpha — narrow production profile in [`docs/v1-production-profile.md`](v1-production-profile.md); external audit tracker in [`docs/tier2-audit-checklist.md`](tier2-audit-checklist.md))  
> **Run Timestamp (UTC):** `2026-12-10T20:57:08Z` · **Git Commit:** `ee62fb1`  
> **Reproducible Command:** `python ci/bench_sdk_marshalling.py --w3-batch-size 64 --json-out bench-v0.4-sdk.json`  
> **Companion Rust Core Baseline:** [`docs/benchmarks-v0.3.md`](benchmarks-v0.3.md)

This report publishes live, reproducible **equivalent-work** measurements across **four live CTQC SDK runtimes** — **C99 Native FFI**, **Java 25 (Panama FFM)**, **Python 3.11 (`ctypes`)**, and **Node.js 24 WebAssembly (`+simd128`)** — alongside the **Rust native core** reference from [`docs/benchmarks-v0.3.md`](benchmarks-v0.3.md). Every runtime processes the exact same `1 KiB` payload, the exact same 6-key `CTAI-CTX-v1` `STANDARD_OBJECT_V1` canonical context, and bit-for-bit identical keys, envelopes, and recipient-bound `CTAI-RCPT-v1` receipts with zero IPC inside any timed window.

---

## 1. Host Environment, Toolchains & Methodology Disclosure

### 1.1 Exact Host & Build Environment

| Component | Measured Environment (`2026-12-10T20:57:08Z`) |
|---|---|
| **CPU** | AMD Ryzen 7 5700G with Radeon Graphics (`8` physical cores / `16` logical threads, `AMD64`) |
| **OS** | Microsoft Windows 10 Pro (`10.0.26300`, `AMD64`) |
| **Rust Compiler** | `rustc 1.100.1 (20ddd0171 2026-11-25)` (Edition 2024; release `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `portable-scalar` disabled) |
| **Native FFI Artifact** | `target/release/ctai_ffi.dll` (`4,548,608 B`, `ctai_version() = "0.2.0-alpha.1"`) |
| **C99 Compiler** | Microsoft C/C++ Optimizing Compiler `19.44.35219` (`x64`, `/O2 /W3`) |
| **Java Runtime / Compiler** | OpenJDK `25.0.5.1+2-LTS` (Eclipse Temurin 64-Bit Server VM, mixed mode, sharing; `javac 25.0.5.1 --release 22`; `--enable-native-access=ALL-UNNAMED`; Panama `Linker.Option.critical(false)` restricted strictly to `ctai_version`/`ctai_status_message` — all crypto downcalls use standard safepointed FFM downcalls) |
| **Python Runtime** | CPython `3.11.4` (`MSC v.1934 64 bit (AMD64)`, zero-dependency `ctypes`) |
| **Node.js / WebAssembly** | Node.js `v24.15.0` loading `target/wasm32-unknown-unknown/release/ctai_wasm.wasm` (`15,941,998 B`, verified `+simd128` in WASM `target_features` custom section) |

### 1.2 Sampling, Warmup, Batching, Timing & Threading Disclosure

- **Shared Fixture & Cross-Runtime Parity:** `ci/bench_sdk_marshalling.py` generates one deterministic `1,024 B` payload, one 6-key `STANDARD_OBJECT_V1` context (`tenant`, `application`, `purpose`, `record_type`, `object_id`, `policy_version`), and one key/envelope/receipt set per suite, serializing it into a shared binary fixture loaded directly in-process by C99, Java FFM, Python, and Node.js WASM. Every runtime asserts plaintext roundtrip equality and bit-for-bit wire-size parity (`79,001 B` / `54,715 B` for `0x0102`; `5,665 B` / `3,605 B` for `0x0201`; `198 B` for `CTAI-CTX-v1`; `1,112 B` / `1,128 B` for `0x05` `1 KiB` frames).
- **Timers, Batching & Percentiles:** C99 (`QueryPerformanceCounter` on Windows / `clock_gettime(CLOCK_MONOTONIC)` on POSIX), Java (`System.nanoTime()`), Python (`time.perf_counter_ns()`), and Node.js (`process.hrtime.bigint()`) all draw from the host monotonic `10 MHz` (`100 ns` tick) clock on Windows. Percentiles use the exact nearest-rank ceiling rule `idx = ceil((N - 1) * q)` matching `ctai-verify-harness` in [`docs/benchmarks-v0.3.md`](benchmarks-v0.3.md). Workload 3 times **`w3_batch_size = 64`** consecutive calls per observation and divides elapsed nanoseconds by `64`, eliminating the `~100 ns` QPC quantization step on sub-microsecond C99/Java FFM frames.
- **Sample Counts & Warmup:**
  - `0x0102` heavy ops (`Workload 1` key setup & cold open, `Workload 2`): **`N = 40`**, `warmup = 16`. Cold raw-seed `0x0102` `StE` seal (`Workload 1` baseline): **`N = 12`**, `warmup = 8`.
  - `0x0201` compact ops (`Workload 1` & `Workload 2`): **`N = 100`**, `warmup = 250` (ensuring HotSpot C2 and V8 TurboFan reach steady-state JIT before timing).
  - High-frequency single-thread ops (`Workload 3`): **`N = 2,000`** batched observations (`64` ops/observation = `128,000` timed calls per metric), `warmup = 5,000`.
- **Symmetric Buffer-Lifecycle Fairness:** In C99, calls returning a Rust-allocated `CtaiBuffer` (`ctai_context_encode_canonical`, `ctai_seal*`, `ctai_open*`) perform an owned caller-buffer copy (`copy_ctai_buffer_to_caller`) plus volatile zeroization alongside `ctai_buffer_free(&buf)` inside the timed region, matching the managed-heap copy and zeroization lifecycle paid by Java FFM, Python `ctypes`, and Node.js WASM. For Workload 1 key-handle creation (`expand_kem_key`, `prepare_sig_key`), handle destruction (`*_free` / `close()`) occurs immediately after stopping the timer to measure pure setup cost.
- **Canonical Context & Recipient-Bound Receipt Parity:** Workload 2 passes the pre-encoded `198 B` canonical `CTAI-CTX-v1` bytes into every runtime so each SDK executes identical cryptographic and boundary work; all four runtimes pass the mandatory `expected_recipient_ek` into `verify_ste_receipt` (12-argument C ABI). Workload 3 separately benchmarks fresh 6-key `STANDARD_OBJECT_V1` encoding (`1.10 µs` C99 to `30.71 µs` Python `ctypes`) for callers creating a fresh `object_id` context on every object.
- **Guarded Amortization Reporting:** `compute_amortization_summary` computes both mean and `p50` break-even call counts (`setup / (cold - prepared)`), clamps small-sample/cold-JIT ratios below `1.0` to `1.0` (`status: "clamped_min_1_call"`), and explicitly flags negative measured deltas as `no_measured_saving`.
- **Threading & Hardware ISA Disclosure (Critical for Native vs. WASM Comparisons):**
  - **Native `ctai_ffi` (C99, Java 25 FFM, Python `ctypes`):** `SLH-DSA-SHAKE-256f` signing uses multi-core `std::thread::scope` work-stealing (**up to `8` worker threads** on this 16-thread host) plus 4-way AVX2 batched `SHAKE256`; `FrodoKEM-1344` and hybrid KEM combiners use multi-threaded fan-out; `0x0201`, `0x0112`, and `0x0114` use x86-64 AES-NI / PCLMULQDQ hardware acceleration. **All of Workload 3** (`CTAI-CTX-v1` encode and `0x05 SessionChannel` `1 KiB` frames) and `CTAI-RCPT-v1` verification execute strictly on **1 thread**.
  - **Node.js 24 WebAssembly (`ctai_wasm.wasm`, `+simd128`):** Executes strictly on **1 thread** (standard `wasm32-unknown-unknown` has no OS worker threads) and has **no access to x86-64 AVX2, AES-NI, VAES, or PCLMULQDQ instructions** (AES-256-GCM-SIV and AEGIS-256 run in constant-time software / bitsliced WASM code with LLVM `+simd128` lowering).

---

## 2. Workload 1: Cold vs. Prepared Key-Handle Setup & Amortization

Long-lived services should expand private seeds once into opaque native handles (`ExpandedKemKey` / `PreparedSigKey`) and immediately zeroize raw 64-byte seeds (see [`docs/v1-production-profile.md`](v1-production-profile.md) §3.5). On `0x0102`, `PreparedSigKey` caches the FIPS 205 `SLH-DSA-256f` Top-2 XMSS trees (`~17 KiB`) and expanded `ML-DSA-87` key material, while opt-in `cache_matrix_a = true` caches the public `FrodoKEM-1344` Matrix $A$ (`3,612,672 B` / `~3.45 MiB`).

### 2.1 One-Time Handle Setup & Cold Raw-Seed Baselines (`mean / p50 / p95 / p99`)

| Operation (`1 KiB` Payload Where Applicable) | `N` | C99 Native (`ctai-ffi`) | Java 25 (Panama FFM) | Python 3.11 (`ctypes`) | Node.js 24 (`WASM +simd128`, 1T) |
|---|---:|---:|---:|---:|---:|
| **`0x0102` `expand_kem_key` (uncached)** | `40` | `2.98 / 2.89 / 3.82 / 4.03 ms` | `4.31 / 4.15 / 7.49 / 7.75 ms` | `2.95 / 2.90 / 3.56 / 3.74 ms` | `23.68 / 23.48 / 25.29 / 25.93 ms` |
| **`0x0102` `expand_kem_key` (Cached Matrix $A$, `~3.45 MiB`)** | `40` | `4.21 / 4.16 / 5.11 / 5.32 ms` | `5.84 / 5.56 / 7.97 / 10.25 ms` | `4.50 / 4.30 / 5.89 / 8.48 ms` | `42.89 / 42.25 / 51.28 / 53.60 ms` |
| **`0x0102` `prepare_sig_key` (SLH Top-2 + ML-DSA-87)** | `40` | `7.86 / 7.86 / 9.36 / 9.38 ms` | `10.17 / 9.76 / 13.77 / 19.86 ms` | `8.50 / 8.42 / 9.99 / 10.16 ms` | `264.78 / 257.90 / 341.18 / 376.21 ms` |
| **`0x0102` Cold raw-seed `0x01 StE` open** | `40` | `7.15 / 7.05 / 8.38 / 8.73 ms` | `7.47 / 7.38 / 8.29 / 8.41 ms` | `8.36 / 8.38 / 9.24 / 9.82 ms` | `62.43 / 58.18 / 83.13 / 97.84 ms` |
| **`0x0102` Cold raw-seed `0x01 StE` seal** | `12` | `20.80 / 20.71 / 22.71 / 22.71 ms` | `19.71 / 19.40 / 21.61 / 21.61 ms` | `23.61 / 23.93 / 25.21 / 25.21 ms` | `607.83 / 579.92 / 730.96 / 730.96 ms` |
| **`0x0201` `expand_kem_key` (`X-Wing`)** | `100` | `48.5 / 47.9 / 53.9 / 59.9 µs` | `59.7 / 52.6 / 92.4 / 169.6 µs` | `62.0 / 57.0 / 84.3 / 169.3 µs` | `116.2 / 120.5 / 170.0 / 583.4 µs` |
| **`0x0201` `prepare_sig_key` (`RFC 10073`)** | `100` | `124.0 / 115.1 / 151.3 / 250.0 µs` | `131.2 / 121.5 / 156.2 / 421.8 µs` | `133.7 / 129.4 / 168.1 / 204.2 µs` | `232.3 / 208.6 / 325.2 / 618.4 µs` |
| **`0x0201` Cold raw-seed `0x01 StE` open** | `100` | `241.7 / 229.5 / 298.8 / 548.2 µs` | `316.3 / 273.1 / 422.6 / 508.4 µs` | `264.8 / 252.1 / 336.5 / 389.6 µs` | `582.6 / 526.9 / 800.7 / 970.7 µs` |
| **`0x0201` Cold raw-seed `0x01 StE` seal** | `100` | `607.3 / 569.7 / 864.7 / 1490.9 µs` | `619.1 / 582.8 / 860.9 / 936.9 µs` | `624.0 / 586.6 / 860.2 / 1096.2 µs` | `1.32 / 1.30 / 1.92 / 2.51 ms` |

### 2.2 Measured Amortization Payoff (Cold Raw-Seed vs. Cached Handle, Guarded)

Break-even calls use `compute_amortization_summary` directly from Workload 1 paired cold vs. prepared baselines (values with raw ratio `< 1.0` due to small-sample variance are clamped to `>= 1.0` and marked `clamped`):

| Workflow | Runtime | One-Time Setup | Cold Raw-Seed | Prepared / Cached | Per-Call Saving | Speedup | Break-Even (`mean` / `p50`) |
|---|---|---:|---:|---:|---:|---:|---:|
| **`0x0102` Open (Cached Matrix $A$)** | C99 Native | `4.21 ms` | `7.15 ms` | `2.90 ms` | `-4.24 ms` (`-59.4%`) | **`2.46×`** | **`1.00` / `1.00`** *(clamped)* |
| | Java 25 FFM | `5.84 ms` | `7.47 ms` | `3.47 ms` | `-4.00 ms` (`-53.5%`) | **`2.15×`** | **`1.46` / `1.40` calls** |
| | Python `ctypes` | `4.50 ms` | `8.36 ms` | `2.96 ms` | `-5.40 ms` (`-64.6%`) | **`2.83×`** | **`1.00` / `1.00`** *(clamped)* |
| | Node.js WASM (1T) | `42.89 ms` | `62.43 ms` | `19.35 ms` | `-43.08 ms` (`-69.0%`) | **`3.23×`** | **`1.00` / `1.08` calls** |
| **`0x0102` Seal (`PreparedSigKey`)** | C99 Native | `7.86 ms` | `20.80 ms` | `13.49 ms` | `-7.30 ms` (`-35.1%`) | **`1.54×`** | **`1.08` / `1.08` calls** |
| | Java 25 FFM | `10.17 ms` | `19.71 ms` | `13.85 ms` | `-5.87 ms` (`-29.8%`) | **`1.42×`** | **`1.73` / `1.75` calls** |
| | Python `ctypes` | `8.50 ms` | `23.61 ms` | `16.52 ms` | `-7.08 ms` (`-30.0%`) | **`1.43×`** | **`1.20` / `1.00` calls** |
| | Node.js WASM (1T) | `264.78 ms` | `607.83 ms` | `343.65 ms` | `-264.18 ms` (`-43.5%`) | **`1.77×`** | **`1.00` / `1.09` calls** |
| **`0x0201` Open (`ExpandedKemKey`)** | C99 Native | `48.5 µs` | `241.7 µs` | `211.3 µs` | `-30.4 µs` (`-12.6%`) | `1.14×` | **`1.59` / `1.37` calls** |
| | Java 25 FFM | `59.7 µs` | `316.3 µs` | `244.1 µs` | `-72.3 µs` (`-22.8%`) | `1.30×` | **`1.00` / `1.68`** *(clamped)* |
| | Python `ctypes` | `62.0 µs` | `264.8 µs` | `270.6 µs` | `+5.9 µs` (`+2.2%`) | `0.98×` | `no_measured_saving` *(p50 `1.73`)* |
| | Node.js WASM (1T) | `116.2 µs` | `582.6 µs` | `591.9 µs` | `+9.2 µs` (`+1.6%`) | `0.98×` | `no_measured_saving` |
| **`0x0201` Seal (`PreparedSigKey`)** | C99 Native | `124.0 µs` | `607.3 µs` | `487.7 µs` | `-119.6 µs` (`-19.7%`) | `1.25×` | **`1.04` / `1.06` calls** |
| | Java 25 FFM | `131.2 µs` | `619.1 µs` | `508.9 µs` | `-110.2 µs` (`-17.8%`) | `1.22×` | **`1.19` / `1.00` calls** |
| | Python `ctypes` | `133.7 µs` | `624.0 µs` | `654.9 µs` | `+30.9 µs` (`+5.0%`) | `0.95×` | `no_measured_saving` |
| | Node.js WASM (1T) | `232.3 µs` | `1.32 ms` | `1.48 ms` | `+157.3 µs` (`+11.9%`) | `0.89×` | `no_measured_saving` |

> **Honest Variance Note (`0x0201` in Python `ctypes` & Node.js WASM):** On `0x0201` (`X-Wing` + `ML-DSA-65 + Ed25519`), `PreparedSigKey` avoids `~124–232 µs` of key expansion, but `ML-DSA-65` signing uses randomized rejection sampling whose natural retry spread (`p99` up to `2.00–3.02 ms`) plus interpreter/V8 GC jitter can exceed the `~60–232 µs` setup delta at `N = 100` (flagged transparently as `no_measured_saving` in Python and Node WASM Workload 1, while Workload 2 steady-state `0x0201` WASM seal measured `1.17 ms` mean / `1.06 ms` p50 and open measured `455.3 µs`). Even on `0x0201`, opaque handles eliminate raw 64-byte seed exposure in JS/JVM/Python memory and yield `1.14×–1.30×` speedups in C99 and Java FFM; on `0x0102`, handle caching pays off by the **2nd call** across all four runtimes (`2.15×–3.23×` faster open, `1.42×–1.77×` faster seal).

---

## 3. Workload 2: Complete Equivalent Authenticated Object (`0x01 StE` + `CTAI-CTX-v1` + `CTAI-RCPT-v1`)

Every row below executes the full misuse-resistant `ctqc.prod.v1` application workflow on a `1,024 B` payload bound to the `198 B` `CTAI-CTX-v1` `STANDARD_OBJECT_V1` context:
- **Seal:** Mandatory attached `StE` sender signature (with mandatory recomputed-$M'$ verify-after-sign), `CtaiDrbg` dual-PRNG entropy, `CTAI-KEM-COMB-v1` / `X-Wing`, and `MRAE` + `RtC-384` `CMT-4` key commitment.
- **Open:** Mandatory `expected_sender_vk` verification (structurally rejecting unsigned downgrades with `POLICY_VIOLATION`), full KEM decapsulation, `RtC-384` `CMT-4` verification, AEAD open, and inner `CTAI-STE-v2` signature verification.
- **Open + Receipt:** Extracts the serialized Malone-Lee third-party verifiable `CTAI-RCPT-v1` non-repudiation receipt alongside the plaintext.
- **Verify Receipt:** Third-party non-repudiation verification over `(plaintext, CTAI-CTX-v1, CTAI-RCPT-v1)` bound to **both** the sender's public `VerifyingKey` and the expected recipient's public `EncapsulationKey` (`expected_recipient_ek`, zero recipient private key required).

### 3.1 `0x0102` (`production_v1_sovereign`, `N = 40`, Wire `79,001 B` + Receipt `54,715 B`)

Suite composition: `X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE` | `ML-DSA-87 + SLH-DSA-SHAKE-256f` | `XChaCha20-SIV + KMAC256 RtC-384`. All values report `mean / p50 / p95 / p99` in **milliseconds (`ms`)**:

| Operation (`0x0102`, `1 KiB` + `198 B` `CTAI-CTX-v1`) | Wire / Artifact | C99 Native (`ctai-ffi`) | Java 25 (Panama FFM) | Python 3.11 (`ctypes`) | Node.js 24 (`WASM +simd128`, 1T) |
|---|---:|---:|---:|---:|---:|
| **`seal_authenticated_object_prepared`** *(8 SLH workers native / 1T WASM)* | `79,001 B` | `13.77 / 13.62 / 15.01 / 15.55 ms` | `14.31 / 14.12 / 16.73 / 17.84 ms` | `13.96 / 13.72 / 16.02 / 16.59 ms` | `365.51 / 363.53 / 428.61 / 433.80 ms` |
| **`open_authenticated_object_expanded`** *(uncached `ExpandedKemKey`)* | `1,024 B` pt | `4.71 / 4.82 / 5.41 / 5.59 ms` | `5.23 / 5.15 / 8.73 / 9.17 ms` | `4.14 / 4.10 / 4.95 / 5.03 ms` | `37.37 / 36.79 / 44.15 / 60.98 ms` |
| **`open_authenticated_object_expanded`** *(Cached Matrix $A$, `~3.45 MiB`)* | `1,024 B` pt | **`3.00 / 2.91 / 3.82 / 3.86 ms`** | **`3.96 / 3.76 / 5.51 / 5.94 ms`** | **`3.10 / 3.01 / 3.74 / 4.38 ms`** | **`19.53 / 18.34 / 28.12 / 28.34 ms`** |
| **`open_authenticated_object_expanded_with_receipt`** *(uncached)* | `+54,715 B` rcpt | `4.58 / 4.08 / 8.55 / 18.78 ms` | `4.50 / 4.41 / 5.44 / 6.80 ms` | `4.63 / 4.65 / 5.31 / 5.32 ms` | `34.46 / 33.46 / 40.51 / 40.65 ms` |
| **`verify_ste_receipt`** *(3rd-party public verify, 1 thread)* | `54,715 B` rcpt | `3.10 / 3.03 / 3.77 / 3.83 ms` | `1.91 / 1.77 / 2.90 / 3.16 ms` | `2.24 / 2.30 / 2.57 / 2.72 ms` | `14.65 / 14.24 / 19.05 / 19.28 ms` |

*Key observations (`0x0102`):*
- **Near-zero SDK marshalling penalty on heavy PQ operations:** Across C99, Java 25 Panama FFM, and Python `ctypes`, end-to-end latency is completely dominated by the Rust cryptography (`13.77–14.31 ms` seal, `3.00–3.96 ms` Cached-$A$ open, `1.91–3.10 ms` recipient-bound receipt verify).
- **Negligible receipt extraction overhead:** Extracting the `54,715 B` `CTAI-RCPT-v1` receipt during `open_authenticated_object_expanded_with_receipt` adds essentially zero cryptographic work over `open_authenticated_object_expanded`.
- **Why Node.js WASM is `26.5×` slower on `0x0102` seal vs. `6.5×` on Cached-$A$ open:** `SLH-DSA-SHAKE-256f` signing executes on 8 native worker threads with 4-way AVX2 batched `SHAKE256` in `ctai_ffi.dll`, whereas `ctai_wasm.wasm` runs strictly single-threaded without AVX2. With Cached Matrix $A$, WASM open runs in `19.53 ms` (`51.2 ops/s`), and third-party recipient-bound `CTAI-RCPT-v1` verification runs in `14.65 ms` (`68.3 ops/s`) purely inside the JS/WASM sandbox.

### 3.2 `0x0201` (`production_v1_compact`, `N = 100`, Wire `5,665 B` + Receipt `3,605 B`)

Suite composition: `X-Wing` (`X25519 + ML-KEM-768`) | `RFC 10073` (`ML-DSA-65 + Ed25519`) | `AES-256-GCM-SIV + KMAC256 RtC-384`. Values report `mean / p50 / p95 / p99` in **microseconds (`µs`)** (milliseconds shown for `> 1,000 µs` WASM seal):

| Operation (`0x0201`, `1 KiB` + `198 B` `CTAI-CTX-v1`) | Wire / Artifact | C99 Native (`ctai-ffi`) | Java 25 (Panama FFM) | Python 3.11 (`ctypes`) | Node.js 24 (`WASM +simd128`, 1T) |
|---|---:|---:|---:|---:|---:|
| **`seal_authenticated_object_prepared`** | `5,665 B` | `491.7 / 450.8 / 805.6 / 1253.4 µs` | `500.9 / 470.1 / 730.7 / 1335.6 µs` | `629.7 / 628.6 / 925.3 / 1352.7 µs` | `1.17 / 1.06 / 1.85 / 3.82 ms` |
| **`open_authenticated_object_expanded`** | `1,024 B` pt | `197.5 / 182.7 / 282.6 / 451.9 µs` | `202.7 / 189.9 / 262.1 / 337.1 µs` | `242.6 / 204.3 / 362.5 / 434.3 µs` | `455.3 / 434.0 / 565.5 / 706.2 µs` |
| **`open_authenticated_object_expanded_with_receipt`** | `+3,605 B` rcpt | `202.9 / 187.5 / 287.8 / 338.7 µs` | `211.4 / 192.5 / 300.8 / 316.5 µs` | `228.1 / 206.4 / 324.4 / 408.3 µs` | `482.2 / 455.3 / 677.8 / 820.7 µs` |
| **`verify_ste_receipt`** *(3rd-party public verify, 1 thread)* | `3,605 B` rcpt | `136.9 / 124.8 / 176.2 / 249.1 µs` | `141.7 / 131.3 / 200.3 / 228.0 µs` | `153.7 / 138.3 / 218.4 / 660.8 µs` | `266.7 / 245.6 / 370.9 / 442.2 µs` |

*Key observations (`0x0201`):*
- **Sub-millisecond authenticated hybrid PQ objects across all native SDKs:** `~0.49–0.63 ms` to seal (`1,588–2,034 ops/s`), `~0.20–0.24 ms` to open (`4,123–5,062 ops/s`), and `~0.14–0.15 ms` for third-party recipient-bound receipt verification (`6,506–7,304 ops/s`) in C99, Java 25 FFM, and Python `ctypes`.
- **Browser / Node.js WASM viability:** Even single-threaded in WebAssembly without AES-NI/AVX2, `0x0201` seals at `1.17 ms` (`857 ops/s`), opens at `455.3 µs` (`2,196 ops/s`), and verifies third-party receipts in `266.7 µs` (`3,749 ops/s`) with compact `5.53 KiB` envelopes and `3.52 KiB` receipts.

---

## 4. Workload 3: High-Frequency Marshalling Delta (Single Thread, `N = 2,000 × 64` Batched)

To isolate exact FFI / Panama FFM / Python `ctypes` / Node.js WASM boundary crossing overhead without Windows `100 ns` QPC quantization artifacts, Workload 3 times **`64` consecutive invocations per observation** (`2,000` observations = `128,000` calls per metric) on **1 thread** after `5,000` warmup calls:
1. **`CTAI-CTX-v1` canonical encoding** of the 6-key `STANDARD_OBJECT_V1` context across the language boundary (struct-array/map marshalling + Rust TLV validation & canonical sorting + symmetric caller copy + buffer zeroize/free).
2. **`0x05 SessionChannel` established `1 KiB` frames** (`seal_frame_into` and `open_frame_into` into pre-allocated reusable caller buffers) on **`0x0114`** (`AEGIS-256 + TurboSHAKE256 CTX-384`, `1,112 B` wire) and **`0x0112`** (`AES-256-GCM-SIV + TurboSHAKE256 RtC-384`, `1,128 B` wire).

### 4.1 Raw Latency Percentiles & Throughput (`mean / p50 / p95 / p99 µs`, 1 Thread, `batch = 64`)

| Operation (1 Thread, `N = 2,000 × 64`, `warmup = 5,000`) | Rust Core Ref ([`v0.3`](benchmarks-v0.3.md)) | C99 Native (`ctai-ffi`) | Java 25 (Panama FFM) | Python 3.11 (`ctypes`) | Node.js 24 (`WASM +simd128`) |
|---|---:|---:|---:|---:|---:|
| **`CTAI-CTX-v1` 6-key encode** (`198 B` out) | — | `1.10 / 0.87 / 1.84 / 2.28 µs`<br>*(`911k/s`)* | `2.39 / 1.79 / 5.83 / 7.74 µs`<br>*(`419k/s`)* | `30.71 / 27.39 / 46.89 / 57.75 µs`<br>*(`33k/s`)* | `6.36 / 6.06 / 10.40 / 12.97 µs`<br>*(`157k/s`)* |
| **`0x0114` `0x05` `seal_into` (`1 KiB` -> `1,112 B`)** | `0.72 / 0.60 / 1.10 / 1.30 µs`<br>*(`1.40M/s`)* | **`0.74 / 0.63 / 1.11 / 1.55 µs`**<br>*(`1.35M/s`, `1,381 MB/s`)* | **`1.14 / 0.86 / 2.33 / 3.04 µs`**<br>*(`878k/s`, `899 MB/s`)* | `7.89 / 6.82 / 12.45 / 15.61 µs`<br>*(`127k/s`, `130 MB/s`)* | `22.67 / 20.18 / 31.16 / 40.15 µs`<br>*(`44k/s`, `45 MB/s`)* |
| **`0x0114` `0x05` `open_into` (`1,112 B` -> `1 KiB`)** | `0.93 / 0.90 / 1.00 / 1.40 µs`<br>*(`1.08M/s`)* | **`1.13 / 0.95 / 1.53 / 2.27 µs`**<br>*(`883k/s`, `904 MB/s`)* | **`1.43 / 1.16 / 2.27 / 3.24 µs`**<br>*(`701k/s`, `718 MB/s`)* | `9.65 / 8.38 / 15.00 / 18.33 µs`<br>*(`104k/s`, `106 MB/s`)* | `23.53 / 21.08 / 31.82 / 43.25 µs`<br>*(`43k/s`, `44 MB/s`)* |
| **`0x0112` `0x05` `seal_into` (`1 KiB` -> `1,128 B`)** | `0.96 / 0.90 / 1.10 / 1.40 µs`<br>*(`1.04M/s`)* | **`1.04 / 0.92 / 1.45 / 1.80 µs`**<br>*(`965k/s`, `989 MB/s`)* | **`1.25 / 1.10 / 1.90 / 2.13 µs`**<br>*(`799k/s`, `818 MB/s`)* | `10.35 / 8.23 / 18.41 / 29.67 µs`<br>*(`97k/s`, `99 MB/s`)* | `18.59 / 16.52 / 25.42 / 35.25 µs`<br>*(`54k/s`, `55 MB/s`)* |
| **`0x0112` `0x05` `open_into` (`1,128 B` -> `1 KiB`)** | `1.34 / 1.20 / 1.90 / 2.30 µs`<br>*(`745k/s`)* | **`1.35 / 1.20 / 1.91 / 2.40 µs`**<br>*(`740k/s`, `757 MB/s`)* | **`1.55 / 1.36 / 2.34 / 2.68 µs`**<br>*(`647k/s`, `663 MB/s`)* | `12.59 / 10.06 / 21.74 / 36.64 µs`<br>*(`79k/s`, `81 MB/s`)* | `18.86 / 16.60 / 25.80 / 39.58 µs`<br>*(`53k/s`, `54 MB/s`)* |

### 4.2 Isolated Boundary Marshalling Delta vs. C99 Native FFI Baseline

Each delta cell reports `+Δmean µs` / `+Δp50 µs` (`runtime - c99_ffi`) and the exact ratio (`runtime_mean / c99_mean`):

| Operation (1 Thread, `batch = 64`) | C99 Baseline (`mean / p50`) | Java 25 Panama FFM (`+Δmean / +Δp50`, Ratio) | Python 3.11 `ctypes` (`+Δmean / +Δp50`, Ratio) | Node.js 24 WASM (`+Δmean / +Δp50`, Ratio) |
|---|---:|---:|---:|---:|
| **`CTAI-CTX-v1` 6-key encode** | `1.10 / 0.87 µs` | **`+1.29 / +0.92 µs`** (`2.18×`) | **`+29.61 / +26.53 µs`** (`27.98×`) | **`+5.26 / +5.20 µs`** (`5.80×`) |
| **`0x0114` `0x05` `seal_into` (`1 KiB`)** | `0.74 / 0.63 µs` | **`+0.40 / +0.23 µs`** (`1.54×`) | **`+7.14 / +6.20 µs`** (`10.64×`) | **`+21.93 / +19.55 µs`** (`30.58×`) *\*incl. SW AEGIS* |
| **`0x0114` `0x05` `open_into` (`1 KiB`)** | `1.13 / 0.95 µs` | **`+0.29 / +0.22 µs`** (`1.26×`) | **`+8.51 / +7.44 µs`** (`8.52×`) | **`+22.39 / +20.14 µs`** (`20.77×`) *\*incl. SW AEGIS* |
| **`0x0112` `0x05` `seal_into` (`1 KiB`)** | `1.04 / 0.92 µs` | **`+0.22 / +0.18 µs`** (`1.21×`) | **`+9.32 / +7.31 µs`** (`10.00×`) | **`+17.55 / +15.60 µs`** (`17.94×`) *\*incl. SW AES* |
| **`0x0112` `0x05` `open_into` (`1 KiB`)** | `1.35 / 1.20 µs` | **`+0.19 / +0.16 µs`** (`1.14×`) | **`+11.24 / +8.85 µs`** (`9.31×`) | **`+17.51 / +15.40 µs`** (`13.95×`) *\*incl. SW AES* |

### 4.3 Engineering Diagnosis of the Measured Deltas

1. **C99 Native FFI matches Rust core within noise (`0.74 µs` vs. `0.72 µs`):** Calling `ctai_session_seal_frame_into` across the C ABI adds negligible overhead relative to native Rust `SessionChannel::seal_frame_into`, sustaining **`1.35M` frames/s (`1,381 MB/s`)** on `0x0114` and **`965k` frames/s (`989 MB/s`)** on full-MRAE `0x0112` on a single core.
2. **Java 25 Panama FFM adds only `+0.19–0.40 µs` mean (`+0.16–0.23 µs` p50) on `1 KiB` frames even with safepointed downcalls:** After restricting `Linker.Option.critical(false)` strictly to `ctai_version` / `ctai_status_message` and keeping all cryptographic downcalls on standard JVM safepointed Panama FFM calls (eliminating GC safepoint stalls), Java 25 still sustains **`647k–878k` frames/s (`663–899 MB/s`)** single-threaded (`1.14×–1.54×` of C99), paying only `~200–400 ns` for `StampedLock` concurrency protection, `byte[]` copy through thread-local `64 KiB` off-heap `ScratchArena`, the Panama downcall, and unconditional off-heap scratch zeroization in `finally`. On 6-key `CTAI-CTX-v1` encoding, Java FFM runs in `2.39 µs` (`419k/s`, `2.18×` C99).
3. **Python 3.11 `ctypes` adds `+7.1–11.2 µs` on `1 KiB` frames (`+29.6 µs` on 6-key `CTAI-CTX-v1`):** `SessionChannel.*_into` uses `ExclusiveOutBuffer` (copying decrypted bytes into caller `bytearray` only after AEAD authentication passes, wiping scratch in `finally`) and sustains **`79k–127k` frames/s**. On `CTAI-CTX-v1` encoding, CPython allocates a 6-element `CtaiContextEntry` ctypes array and pins 12 Python buffer views via `CArgScope`; services sealing repeated objects under an identical context should instantiate `ExpectedContext` once (caching `_canonical_aad` in Python) rather than re-encoding the map per object.
4. **Node.js 24 WASM (`+simd128`) separates pure boundary cost from missing hardware AES-NI:**
   - Pure boundary + TLV marshalling cost is measured cleanly by `CTAI-CTX-v1` 6-key encode: **`6.36 µs` mean / `6.06 µs` p50 (`+5.26 µs` over C99)** — `4.8×` faster than Python `ctypes` (`30.71 µs`) because JS writes UTF-8 slices directly into WASM linear memory without per-entry FFI descriptor overhead.
   - On `0x05` `1 KiB` frames, however, `wasm32-unknown-unknown` lacks x86-64 AES-NI/VAES instructions, so the `+17.5–22.4 µs` delta reflects **software AES / software AEGIS execution inside WASM** rather than JS-WASM call latency. Notably, **`0x0112` (MRAE `AES-256-GCM-SIV` + `TurboSHAKE256`) outperforms `0x0114` (`AEGIS-256` software fallback) inside WebAssembly** (`18.59–18.86 µs` vs. `22.67–23.53 µs`, `53k–54k` vs. `43k–44k` frames/s) while providing strictly stronger nonce-misuse resistance — making `0x0112` the better `0x05` choice in browser/Node.js WASM deployments.

---

## 5. Equivalent-Function Architecture Comparison

> **Comparison Discipline:** Performance claims across cryptographic libraries are misleading whenever an authenticated, key-committed, post-quantum hybrid workflow is compared against an unsigned, classical-only, or non-committing AEAD benchmark. External libraries were **not** benchmarked on this host; accordingly, no external latency figures are extrapolated or estimated below. Instead, this section compares **what an engineering team must assemble and audit to achieve an equivalent security contract** against CTQC's measured `ctqc.prod.v1` capabilities.

### 5.1 What CTQC `ctqc.prod.v1` Measures as a Single Atomic Workflow

Every Workload 2 measurement in Section 3 delivers **all six** of the following security guarantees inside one verified call:
1. **Post-quantum hybrid KEM confidentiality:** `0x0102` (`X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE`, `79,001 B` wire, `3.00 ms` C99 Cached-$A$ open) or `0x0201` (`X-Wing`, `5,665 B` wire, `197.5 µs` C99 open).
2. **Mandatory sender authentication (`StE`) + fault-checked signing:** `ML-DSA-87 + SLH-DSA-256f` (`0x0102`) or `RFC 10073` `ML-DSA-65 + Ed25519` (`0x0201`), structurally refusing unsigned downgrades (`POLICY_VIOLATION`) and verifying recomputed-$M'$ before releasing any signature.
3. **Key-committed, nonce-misuse-resistant AEAD (`MRAE` + `CMT-4`):** `XChaCha20-SIV + RtC-384` (`0x0102`) or `AES-256-GCM-SIV + RtC-384` (`0x0201`).
4. **Canonical application context binding (`CTAI-CTX-v1`):** Order-independent binary TLV schema enforcement (`STANDARD_OBJECT_V1`, `STANDARD_RPC_V1`), rejecting raw/unstructured AAD at the authenticated-object boundary.
5. **Third-party non-repudiation receipts (`CTAI-RCPT-v1`):** Verifiable against both `sender_vk` and `expected_recipient_ek` without the recipient's private key (`54,715 B` / `1.91–3.10 ms` on `0x0102`; `3,605 B` / `136.9–153.7 µs` on `0x0201`).
6. **Cross-language wire parity & operational misuse defenses:** Identical wire format and rejection status codes across Rust, C99/C++17, Java JEP 238 MR-JAR (Java 17 JNI + Java 22–25 FFM), Python, and JS/TS WASM, plus `AtomicStreamOpener` (zero plaintext release before `is_final`), 4-floor `CtqcKeyring`, and Zero-MPC `SplitKemCustody`/`SplitSigCustody` (Rust core).

### 5.2 Equivalent-Function Comparison Against Competently Configured Alternatives

| Ecosystem / Stack | Typical Equivalent-Function Composition Required | Key Architectural & Security-Contract Differences vs. CTQC `ctqc.prod.v1` | Where the Alternative Currently Wins |
|---|---|---|---|
| **Google Tink (+ Application Auth & Receipt Layer)** | Tink `HybridEncrypt` (HPKE) + separate Tink `PublicKeySign` + custom Sign-then-Encrypt / Encrypt-then-Sign composition + custom canonical AAD serializer + custom receipt format. | Tink pioneered misuse-resistant keyset APIs and clean multi-language ergonomics, and supports streaming AEAD (`StreamingAead`) and HPKE. However, standard Tink separates `HybridEncrypt` and `PublicKeySign` (leaving composite `StE` binding, recipient-key digest binding, canonical context schemas, and third-party non-repudiation receipts to application glue), does not ship `FrodoKEM-1344` + `SLH-DSA-256f` anti-monoculture triples or `RtC-384` `CMT-4` key-committed MRAE envelopes out of the box. | **Mature production track record**, deep KMS/Cloud-HSM integration (GCP/AWS/Azure KMS), broad external security audits, and compact classical/HPKE wire sizes. |
| **Botan (C++ 3.x)** | Compose Botan `ML-KEM` + classical ECDH + `FrodoKEM` + `ML-DSA` + `SLH-DSA` + custom combiner + `AES-256-GCM-SIV`/AEAD + custom canonical framing/policy/SDK bindings. | Botan 3.x is one of the strongest C++ cryptographic toolkits with early, high-quality support for `ML-KEM`, `ML-DSA`, `SLH-DSA`, and `FrodoKEM`. However, Botan is a **primitives & TLS library**, not a frozen opinionated 5-language envelope format: callers must specify and audit their own hybrid KEM/sig combiners, `CMT-4` key-committing AEAD layer, mandatory `StE` policy enforcement, `CTAI-CTX-v1` context schemas, atomic stream commit wrapper, and FFI/WASM/Panama bindings. | **Mature C++ library**, long audit history, BSI-aligned engineering pedigree, native TLS 1.3 / X.509 / PKCS#11 support, and zero Rust toolchain requirement in C++ shops. |
| **`age` (`rage` / `age` Spec + ML-KEM-768 + X25519)** | `age` hybrid recipient encryption (`X25519` / `mlkem768x25519`) **plus** an external signature/identity layer (e.g., `minisign`/`sigstore`/PQC signature) + custom canonical metadata/receipt layer. | `age` intentionally omits sender authentication (no built-in `StE`), does not provide non-repudiation receipts, does not provide `CMT-4` key commitment on top of `MRAE`, and does not offer an unstructured-lattice/hash-based Category 5 hedge (`0x0102`) or 5-language native FFI/FFM/WASM SDKs. Comparing an **unsigned** `age` file encryption directly against a **signed** CTQC `0x0102` object compares fundamentally different threat models; equivalent work requires pairing `age` with an authenticated PQC signature & context-binding envelope. | **Radically simpler file-encryption UX**, tiny audited codebase, widespread CLI/tooling adoption, and compact file headers when sender authentication and receipts are not required. |
| **`rustls` / `s2n-tls` (+ Object Persistence Layer)** | Use `rustls` or `s2n-tls` (`X25519MLKEM768`) for transport confidentiality, **plus** a separate at-rest object encryption, signing, and receipt subsystem (`JWE`/`COSE`/Tink/CTQC). | `rustls` and `s2n-tls` solve **online interactive TLS 1.3 transport** (with X.509 PKI, ALPN, browser/server ecosystem compatibility) — a different layer from CTQC's `ctqc.prod.v1` offline/asynchronous authenticated objects (`0x01`–`0x04`). CTQC's `0x05 SessionChannel` (currently outside v1.0 audit scope) offers a compact 1-RTT non-TLS PQ session channel (`0.74–1.35 µs` per `1 KiB` C99 frame), but intentionally does **not** replace standards-compliant TLS 1.3 + X.509 PKI for public internet transport. | **Universal internet interoperability (RFC 8446)**, battle-tested deployments at hyperscale, mature FIPS 140-3 (`AWS-LC` / `s2n-tls`) pathways, and independent audits. |
| **OpenSSL 3.5+ (Native PQC Providers)** | Compose OpenSSL EVP `ML-KEM` / `X25519MLKEM768` + `ML-DSA` / `SLH-DSA` + `CMS`/`PKCS#7` or custom framing + custom MRAE/`CMT-4` + custom misuse-resistant wrappers. | OpenSSL 3.5 brings native FIPS 203/204/205 algorithms into the ubiquitous C/FIPS ecosystem, including CMS/TLS integration. However, OpenSSL's low-level EVP/CMS surface is historically prone to configuration/downgrade footguns (optional signatures, raw non-canonical AAD, non-MRAE/non-committing `AES-GCM` defaults, manual C memory management without Rust memory safety or built-in `AtomicStreamOpener` / `CTAI-RCPT-v1` / Zero-MPC split custody). Achieving CTQC's misuse-resistant contract requires substantial wrapper engineering and review. | **Ubiquitous OS distribution**, FIPS 140-3 validated provider ecosystem, standards-compliant X.509/TLS/CMS interoperability, and hardware engine/PKCS#11 support across enterprise infrastructure. |

### 5.3 Honest Trade-Offs & Current Pre-v1.0 Audit Status

Choosing CTQC involves concrete, measurable trade-offs that engineering teams must evaluate candidly:

1. **Wire Size & Signing Latency on `0x0102` (`production_v1_sovereign`):** Defending against both structured-lattice cryptanalysis (via `FrodoKEM-1344-SHAKE`) and lattice-signature breaks (via `SLH-DSA-SHAKE-256f`) carries real physical cost: **`79,001 B` (`77.15 KiB`)** per signed `1 KiB` object, **`54,715 B`** per `CTAI-RCPT-v1` receipt, **`13.77–14.31 ms`** native multi-core seal (`365.51 ms` single-threaded WASM), and **`~3.45 MiB`** RAM per opt-in `Frodo1344MatrixACache`. Deployments that cannot absorb `~77 KiB` envelopes or `~14 ms` sealing should select **`0x0201` (`production_v1_compact`)** (`5,665 B` wire, `~0.49–0.63 ms` native seal, `~0.20–0.24 ms` native open), accepting its single-PQ-algorithm trade-off documented in [`docs/v1-production-profile.md`](v1-production-profile.md) §2.3.
2. **Pre-v1.0 Alpha Status & Pending Independent Audit:** CTQC (`0.2.0-alpha.1`) has **not yet completed an independent third-party cryptographic and implementation audit** and is **not FIPS 140-3 validated**. See [`docs/external-audit-handoff-v1.md`](external-audit-handoff-v1.md), [`docs/v1-production-profile.md`](v1-production-profile.md) §5.2, and [`docs/tier2-audit-checklist.md`](tier2-audit-checklist.md) for the complete pre-v1.0 verification posture and open external-audit exit criteria.
3. **Ecosystem & Standards Scope:** `CTAI-PQ-ENV v1` is an opinionated sovereign binary envelope format rather than an IETF CMS/JWE/TLS wire standard (though `0x0201` adopts `X-Wing` and `RFC 10073` primitives). Deployments requiring X.509 certificate chains, browser-native TLS 1.3, or regulated FIPS 140-3 module certificates today should use audited standards-compliant stacks (`rustls`/`s2n-tls`/OpenSSL FIPS/Tink) for those boundaries and evaluate CTQC strictly where its anti-monoculture MRAE + `CMT-4` + `CTAI-CTX-v1` + `CTAI-RCPT-v1` contract is required once external audit exit criteria close.

---

## 6. Reproducing These Measurements

Ensure release artifacts are built:

```bash
cargo build --release -p ctai-ffi --locked
RUSTFLAGS="-C target-feature=+simd128" cargo build --release -p ctai-wasm --target wasm32-unknown-unknown --locked
```

Then run the cross-OS benchmark driver (automatically discovers `ctai_ffi.{dll,so,dylib}`, `ctai_wasm.wasm`, compiles Java SDK classes into `target/java-classes` if stale, and compiles/runs the temporary C99 baseline if `cl.exe`/`cc`/`gcc`/`clang` is available):

```bash
python ci/bench_sdk_marshalling.py --w3-batch-size 64 --json-out bench-v0.4-sdk.json
python ci/bench_sdk_marshalling.py --self-test
```
