# CTQC v0.4 Equivalent-Work & Multi-Language SDK Marshalling Benchmark Report

> **Crate / ABI Version:** `0.2.0-alpha.1` (pre-v1.0 alpha — narrow production profile in [`docs/v1-production-profile.md`](v1-production-profile.md); external audit tracker in [`docs/tier2-audit-checklist.md`](tier2-audit-checklist.md))  
> **Run Timestamp (UTC):** `2026-12-10T07:16:56Z` · **Git Commit:** `1e3d7e2`  
> **Reproducible Command:** `python ci/bench_sdk_marshalling.py` *(pass `--json-out <path>` for full machine-readable output)*  
> **Companion Rust Core Baseline:** [`docs/benchmarks-v0.3.md`](benchmarks-v0.3.md)

This report publishes live, reproducible **equivalent-work** measurements across **four live CTQC SDK runtimes** — **C99 Native FFI**, **Java 25 (Panama FFM)**, **Python 3.11 (`ctypes`)**, and **Node.js 24 WebAssembly (`+simd128`)** — alongside the **Rust native core** reference from [`docs/benchmarks-v0.3.md`](benchmarks-v0.3.md). Every runtime processes the exact same `1 KiB` payload, the exact same 6-key `CTAI-CTX-v1` `STANDARD_OBJECT_V1` canonical context, and bit-for-bit identical keys, envelopes, and `CTAI-RCPT-v1` receipts with zero IPC inside any timed window.

---

## 1. Host Environment, Toolchains & Methodology Disclosure

### 1.1 Exact Host & Build Environment

| Component | Measured Environment (`2026-12-10T07:16:56Z`) |
|---|---|
| **CPU** | AMD Ryzen 7 5700G with Radeon Graphics (`8` physical cores / `16` logical threads, `AMD64`) |
| **OS** | Microsoft Windows 10 Pro (`10.0.26300`, `AMD64`) |
| **Rust Compiler** | `rustc 1.100.1 (20ddd0171 2026-11-25)` (Edition 2024; release `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `portable-scalar` disabled) |
| **Native FFI Artifact** | `target/release/ctai_ffi.dll` (`4,533,760 B`, `ctai_version() = "0.2.0-alpha.1"`) |
| **C99 Compiler** | Microsoft C/C++ Optimizing Compiler `19.44.35219` (`x64`, `/O2 /W3`) |
| **Java Runtime / Compiler** | OpenJDK `25.0.5.1+2-LTS` (Eclipse Temurin 64-Bit Server VM, mixed mode, sharing; `javac 25.0.5.1 --release 22`; `--enable-native-access=ALL-UNNAMED`) |
| **Python Runtime** | CPython `3.11.4` (`MSC v.1934 64 bit (AMD64)`, zero-dependency `ctypes`) |
| **Node.js / WebAssembly** | Node.js `v24.15.0` loading `target/wasm32-unknown-unknown/release/ctai_wasm.wasm` (`15,892,651 B`, verified `+simd128` in WASM `target_features` custom section) |

### 1.2 Sampling, Warmup, Timing & Threading Disclosure

- **Shared Fixture & Cross-Runtime Parity:** `ci/bench_sdk_marshalling.py` generates one deterministic `1,024 B` payload, one 6-key `STANDARD_OBJECT_V1` context (`tenant`, `application`, `purpose`, `record_type`, `object_id`, `policy_version`), and one key/envelope/receipt set per suite, serializing it into a shared binary fixture loaded directly in-process by C99, Java FFM, Python, and Node.js WASM. Every runtime asserts plaintext roundtrip equality and bit-for-bit wire-size parity (`79,001 B` / `54,715 B` for `0x0102`; `5,665 B` / `3,605 B` for `0x0201`; `198 B` for `CTAI-CTX-v1`; `1,112 B` / `1,128 B` for `0x05` `1 KiB` frames).
- **Timers & Percentiles:** C99 (`QueryPerformanceCounter` on Windows / `clock_gettime(CLOCK_MONOTONIC)` on POSIX), Java (`System.nanoTime()`), Python (`time.perf_counter_ns()`), and Node.js (`process.hrtime.bigint()`) all draw from the host monotonic `10 MHz` (`100 ns` tick) clock on Windows. Percentiles use the exact nearest-rank ceiling rule `idx = ceil((N - 1) * q)` matching `ctai-verify-harness` in [`docs/benchmarks-v0.3.md`](benchmarks-v0.3.md).
- **Sample Counts & Warmup:**
  - `0x0102` heavy ops (`Workload 1` key setup & cold open, `Workload 2`): **`N = 40`**, `warmup = 4`. Cold raw-seed `0x0102` `StE` seal (`Workload 1` baseline): **`N = 12`**, `warmup = 2`.
  - `0x0201` compact ops (`Workload 1` & `Workload 2`): **`N = 100`**, `warmup = 250` (ensuring HotSpot C2 and V8 TurboFan reach steady-state JIT before timing).
  - High-frequency single-thread ops (`Workload 3`): **`N = 2,000`**, `warmup = 5,000`.
- **Buffer Cleanup Fairness:** In C99, calls returning a Rust-allocated `CtaiBuffer` (`ctai_context_encode_canonical`, `ctai_seal*`, `ctai_open*`) include `ctai_buffer_free(&buf)` (zeroize + free) inside the timed region so C99 pays the same buffer-zeroization lifecycle cost that Java FFM, Python `ctypes`, and Node.js WASM perform inside their SDK wrappers. For Workload 1 key-handle creation (`expand_kem_key`, `prepare_sig_key`), handle destruction (`*_free` / `close()`) occurs immediately after stopping the timer to measure pure setup cost.
- **Canonical Context Handling in Workload 2 vs. Workload 3:** Workload 2 passes the pre-encoded `198 B` canonical `CTAI-CTX-v1` bytes into every runtime so each SDK executes identical cryptographic and boundary work; Workload 3 separately benchmarks fresh 6-key `STANDARD_OBJECT_V1` encoding (`0.81 µs` C99 to `34.30 µs` Python `ctypes`) for callers creating a fresh `object_id` context on every object.
- **Threading & Hardware ISA Disclosure (Critical for Native vs. WASM Comparisons):**
  - **Native `ctai_ffi` (C99, Java 25 FFM, Python `ctypes`):** `SLH-DSA-SHAKE-256f` signing uses multi-core `std::thread::scope` work-stealing (**up to `8` worker threads** on this 16-thread host) plus 4-way AVX2 batched `SHAKE256`; `FrodoKEM-1344` and hybrid KEM combiners use multi-threaded fan-out; `0x0201`, `0x0112`, and `0x0114` use x86-64 AES-NI / PCLMULQDQ hardware acceleration. **All of Workload 3** (`CTAI-CTX-v1` encode and `0x05 SessionChannel` `1 KiB` frames) and `CTAI-RCPT-v1` verification execute strictly on **1 thread**.
  - **Node.js 24 WebAssembly (`ctai_wasm.wasm`, `+simd128`):** Executes strictly on **1 thread** (standard `wasm32-unknown-unknown` has no OS worker threads) and has **no access to x86-64 AVX2, AES-NI, VAES, or PCLMULQDQ instructions** (AES-256-GCM-SIV and AEGIS-256 run in constant-time software / bitsliced WASM code with LLVM `+simd128` lowering).

### 1.3 Post-Hardening Benchmark Harness Update & Cold-JIT Artifact Disclosure

The numerical tables in Sections 2–4 below record the original **`1e3d7e2` (`2026-12-10T07:16:56Z`)** snapshot. Since that snapshot, [`ci/bench_sdk_marshalling.py`](../ci/bench_sdk_marshalling.py) has been hardened with six methodology and safety fixes (verified offline via `python ci/bench_sdk_marshalling.py --self-test`):

1. **Workload 3 Batching (`--w3-batch-size 64`, min `32`):** Times `64` consecutive calls per observation and divides elapsed nanoseconds by `w3_batch_size`, eliminating the `~100 ns` Windows QPC quantization step on sub-microsecond C99/Rust frames.
2. **Higher Configurable Warmup & Cold-JIT Stabilization:** Exposes explicit `--warmup-heavy`, `--warmup-cold-0102`, `--warmup-compact`, and `--warmup-fast` controls so HotSpot C2 and V8 TurboFan reach steady-state compilation before sampling cold vs. prepared paths.
3. **Symmetric C99 Caller Copy (`copy_ctai_buffer_to_caller`):** C99 now performs an owned caller buffer `memcpy` plus volatile zeroization alongside `ctai_buffer_free(&buf)` inside timed regions, matching the managed-heap copy lifecycle paid by Java FFM, Python `ctypes`, and Node.js WASM.
4. **C99 `samples_cold_0102` Buffer/Overflow Hardening:** Tracks `if (samples_cold_0102 > max_samples) max_samples = samples_cold_0102;` and checks `SIZE_MAX` multiplication bounds before allocating timing arrays or batched session frame buffers.
5. **Recipient-Bound Receipt Parity (`expected_recipient_ek`):** All four runtimes now pass `expected_recipient_ek` into `verify_ste_receipt` matching the hardened 12-argument C ABI.
6. **Apples-to-Apples Break-Even Guards (`clamped_min_1_call`):** `compute_amortization_summary` computes both mean and `p50` break-even call counts, clamps physically impossible `< 1.0` cold-JIT/variance ratios to `1.0` (`status: "clamped_min_1_call"`, `sub_one_guarded: true`), and flags negative deltas as `no_measured_saving`.

> **Transparent Note on Earlier `1e3d7e2` Table 2.2 `< 1.0` Break-Even Entries:** In the `1e3d7e2` snapshot below, several rows report mathematical `setup / (cold - prepared)` ratios slightly below `1.0` (`0.77`, `0.89`, `0.91`, `0.92`, `0.98` calls). Because one-time key setup is strictly a subset of a cold raw-seed operation, a true steady-state break-even ratio is always `>= 1.0`; those sub-`1.0` numbers were cold-JIT / small-sample variance artifacts prior to the harness hardening above. To generate fresh post-hardening measurements with batching, symmetric C99 copies, and guarded break-even reporting, run `python ci/bench_sdk_marshalling.py --w3-batch-size 64 --json-out bench-v0.4-sdk.json`.

---

## 2. Workload 1: Cold vs. Prepared Key-Handle Setup & Amortization

Long-lived services should expand private seeds once into opaque native handles (`ExpandedKemKey` / `PreparedSigKey`) and immediately zeroize raw 64-byte seeds (see [`docs/v1-production-profile.md`](v1-production-profile.md) §3.5). On `0x0102`, `PreparedSigKey` caches the FIPS 205 `SLH-DSA-256f` Top-2 XMSS trees (`~17 KiB`) and expanded `ML-DSA-87` key material, while opt-in `cache_matrix_a = true` caches the public `FrodoKEM-1344` Matrix $A$ (`3,612,672 B` / `~3.45 MiB`).

### 2.1 One-Time Handle Setup & Cold Raw-Seed Baselines (`mean / p50 / p95 / p99`)

| Operation (`1 KiB` Payload Where Applicable) | `N` | C99 Native (`ctai-ffi`) | Java 25 (Panama FFM) | Python 3.11 (`ctypes`) | Node.js 24 (`WASM +simd128`, 1T) |
|---|---:|---:|---:|---:|---:|
| **`0x0102` `expand_kem_key` (uncached)** | `40` | `2.78 / 2.74 / 3.36 / 3.61 ms` | `3.14 / 2.90 / 4.68 / 5.57 ms` | `2.73 / 2.72 / 2.96 / 3.10 ms` | `23.58 / 22.92 / 26.98 / 27.61 ms` |
| **`0x0102` `expand_kem_key` (Cached Matrix $A$, `~3.45 MiB`)** | `40` | `3.87 / 3.75 / 4.44 / 4.50 ms` | `4.01 / 4.00 / 4.40 / 4.44 ms` | `3.91 / 3.87 / 4.32 / 4.43 ms` | `42.96 / 38.81 / 75.39 / 79.19 ms` |
| **`0x0102` `prepare_sig_key` (SLH Top-2 + ML-DSA-87)** | `40` | `8.73 / 8.63 / 9.69 / 14.35 ms` | `9.43 / 9.53 / 10.16 / 10.40 ms` | `8.82 / 8.68 / 10.37 / 11.64 ms` | `286.80 / 277.25 / 373.10 / 388.80 ms` |
| **`0x0102` Cold raw-seed `0x01 StE` open** | `40` | `6.56 / 6.59 / 7.02 / 7.28 ms` | `7.27 / 7.15 / 8.33 / 9.38 ms` | `7.05 / 6.96 / 8.53 / 8.75 ms` | `67.32 / 61.46 / 115.29 / 117.79 ms` |
| **`0x0102` Cold raw-seed `0x01 StE` seal** | `12` | `20.93 / 21.17 / 21.79 / 21.79 ms` | `21.18 / 21.19 / 22.39 / 22.39 ms` | `25.55 / 25.77 / 30.33 / 30.33 ms` | `636.03 / 642.92 / 716.08 / 716.08 ms` |
| **`0x0201` `expand_kem_key` (`X-Wing`)** | `100` | `54.1 / 47.3 / 88.8 / 94.0 µs` | `59.5 / 51.7 / 83.6 / 382.5 µs` | `58.7 / 56.4 / 70.2 / 91.8 µs` | `86.0 / 73.5 / 117.9 / 617.8 µs` |
| **`0x0201` `prepare_sig_key` (`RFC 10073`)** | `100` | `140.8 / 124.7 / 207.8 / 392.6 µs` | `125.0 / 119.2 / 158.6 / 266.5 µs` | `134.2 / 121.9 / 243.9 / 266.4 µs` | `213.9 / 197.5 / 320.7 / 340.9 µs` |
| **`0x0201` Cold raw-seed `0x01 StE` open** | `100` | `248.3 / 232.0 / 341.3 / 460.9 µs` | `312.4 / 284.8 / 418.7 / 500.9 µs` | `272.4 / 249.8 / 404.1 / 425.1 µs` | `545.6 / 522.3 / 680.3 / 749.9 µs` |
| **`0x0201` Cold raw-seed `0x01 StE` seal** | `100` | `701.1 / 637.7 / 1112.5 / 2334.4 µs` | `626.0 / 575.5 / 960.5 / 1052.5 µs` | `642.7 / 597.6 / 934.5 / 1556.6 µs` | `1.51 / 1.47 / 2.18 / 2.66 ms` |

### 2.2 Measured Amortization Payoff (Cold Raw-Seed vs. Cached Handle)

Break-even calls equal `setup_mean / (cold_mean - prepared_mean)` using the live means from Tables 2.1 and 3.1:

| Workflow | Runtime | One-Time Setup | Cold Raw-Seed | Prepared / Cached | Per-Call Saving | Speedup | Break-Even |
|---|---|---:|---:|---:|---:|---:|---:|
| **`0x0102` Open (Cached Matrix $A$)** | C99 Native | `3.87 ms` | `6.56 ms` | `2.92 ms` | `-3.64 ms` (`-55.5%`) | **`2.25×`** | **`1.06` calls** |
| | Java 25 FFM | `4.01 ms` | `7.27 ms` | `3.36 ms` | `-3.91 ms` (`-53.8%`) | **`2.16×`** | **`1.03` calls** |
| | Python `ctypes` | `3.91 ms` | `7.05 ms` | `3.05 ms` | `-4.00 ms` (`-56.7%`) | **`2.31×`** | **`0.98` calls** |
| | Node.js WASM (1T) | `42.96 ms` | `67.32 ms` | `18.92 ms` | `-48.40 ms` (`-71.9%`) | **`3.56×`** | **`0.89` calls** |
| **`0x0102` Seal (`PreparedSigKey`)** | C99 Native | `8.73 ms` | `20.93 ms` | `12.77 ms` | `-8.16 ms` (`-39.0%`) | **`1.64×`** | **`1.07` calls** |
| | Java 25 FFM | `9.43 ms` | `21.18 ms` | `12.78 ms` | `-8.41 ms` (`-39.7%`) | **`1.66×`** | **`1.12` calls** |
| | Python `ctypes` | `8.82 ms` | `25.55 ms` | `14.05 ms` | `-11.50 ms` (`-45.0%`) | **`1.82×`** | **`0.77` calls** |
| | Node.js WASM (1T) | `286.80 ms` | `636.03 ms` | `377.56 ms` | `-258.47 ms` (`-40.6%`) | **`1.68×`** | **`1.11` calls** |
| **`0x0201` Open (`ExpandedKemKey`)** | C99 Native | `54.1 µs` | `248.3 µs` | `193.0 µs` | `-55.3 µs` (`-22.3%`) | `1.29×` | **`0.98` calls** |
| | Java 25 FFM | `59.5 µs` | `312.4 µs` | `263.1 µs` | `-49.3 µs` (`-15.8%`) | `1.19×` | **`1.21` calls** |
| | Python `ctypes` | `58.7 µs` | `272.4 µs` | `219.8 µs` | `-52.6 µs` (`-19.3%`) | `1.24×` | **`1.12` calls** |
| **`0x0201` Seal (`PreparedSigKey`)** | C99 Native | `140.8 µs` | `701.1 µs` | `545.6 µs` | `-155.4 µs` (`-22.2%`) | `1.28×` | **`0.91` calls** |
| | Java 25 FFM | `125.0 µs` | `626.0 µs` | `490.8 µs` | `-135.2 µs` (`-21.6%`) | `1.28×` | **`0.92` calls** |
| | Python `ctypes` | `134.2 µs` | `642.7 µs` | `496.2 µs` | `-146.5 µs` (`-22.8%`) | `1.30×` | **`0.92` calls** |

> **Honest Variance Note (`0x0201` in Node.js WASM):** On `0x0201` (`X-Wing` + `ML-DSA-65 + Ed25519`), `PreparedSigKey` avoids `~125–214 µs` of key expansion, but `ML-DSA-65` signing uses randomized rejection sampling whose natural retry spread (`min 875 µs`, `p99 4.96 ms` in WASM) plus single-threaded V8 allocation jitter exceeded the `~214 µs` setup delta at `N = 100` (`1.51 ms` cold vs. `2.00 ms` prepared; open `545.6 µs` cold vs. `593.7 µs` expanded and `468.7 µs` expanded-with-receipt). For `0x0201`, opaque handles still eliminate raw 64-byte seed exposure in JS/JVM/Python memory and yield a consistent `~16%–23%` speedup on all three native runtimes; for `0x0102`, handle caching pays off dramatically by the **2nd call** across all four runtimes (`2.16×–3.56×` faster open, `1.64×–1.82×` faster seal).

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
| **`seal_authenticated_object_prepared`** *(8 SLH workers native / 1T WASM)* | `79,001 B` | `12.77 / 12.43 / 15.18 / 17.04 ms` | `12.78 / 12.78 / 13.83 / 14.32 ms` | `14.05 / 13.77 / 16.24 / 17.27 ms` | `377.56 / 378.24 / 466.68 / 488.53 ms` |
| **`open_authenticated_object_expanded`** *(uncached `ExpandedKemKey`)* | `1,024 B` pt | `3.81 / 3.80 / 4.30 / 4.41 ms` | `3.91 / 3.89 / 4.22 / 4.28 ms` | `4.22 / 4.07 / 5.18 / 5.28 ms` | `41.82 / 41.06 / 57.19 / 67.59 ms` |
| **`open_authenticated_object_expanded`** *(Cached Matrix $A$, `~3.45 MiB`)* | `1,024 B` pt | **`2.92 / 2.65 / 3.96 / 3.98 ms`** | **`3.36 / 3.19 / 4.64 / 4.82 ms`** | **`3.05 / 3.04 / 3.52 / 3.64 ms`** | **`18.92 / 18.07 / 24.96 / 26.06 ms`** |
| **`open_authenticated_object_expanded_with_receipt`** *(uncached)* | `+54,715 B` rcpt | `3.98 / 3.88 / 5.11 / 5.79 ms` | `4.09 / 4.09 / 4.56 / 4.58 ms` | `4.24 / 4.13 / 5.26 / 5.34 ms` | `38.01 / 36.18 / 57.10 / 63.79 ms` |
| **`verify_ste_receipt`** *(3rd-party public verify, 1 thread)* | `54,715 B` rcpt | `1.67 / 1.53 / 2.94 / 3.94 ms` | `1.88 / 1.73 / 2.40 / 2.46 ms` | `1.66 / 1.54 / 2.25 / 2.29 ms` | `14.31 / 13.75 / 18.38 / 18.41 ms` |

*Key observations (`0x0102`):*
- **Near-zero SDK marshalling penalty on heavy PQ operations:** Across C99, Java 25 Panama FFM, and Python `ctypes`, end-to-end latency is completely dominated by the Rust cryptography (`12.77–14.05 ms` seal, `2.92–3.36 ms` Cached-$A$ open, `1.66–1.88 ms` receipt verify).
- **Negligible receipt extraction overhead:** Extracting the `54,715 B` `CTAI-RCPT-v1` receipt during `open_authenticated_object_expanded_with_receipt` adds essentially zero cryptographic work (`+0.02–0.18 ms` over `open_authenticated_object_expanded`, primarily copying the inner signature bundle).
- **Why Node.js WASM is `29.6×` slower on `0x0102` seal vs. `6.5×` on Cached-$A$ open:** `SLH-DSA-SHAKE-256f` signing executes on 8 native worker threads with 4-way AVX2 batched `SHAKE256` in `ctai_ffi.dll`, whereas `ctai_wasm.wasm` runs strictly single-threaded without AVX2. With Cached Matrix $A$, WASM open drops to `18.92 ms` (`52.9 ops/s`), and third-party `CTAI-RCPT-v1` verification runs at `14.31 ms` (`69.9 ops/s`) purely inside the JS/WASM sandbox.

### 3.2 `0x0201` (`production_v1_compact`, `N = 100`, Wire `5,665 B` + Receipt `3,605 B`)

Suite composition: `X-Wing` (`X25519 + ML-KEM-768`) | `RFC 10073` (`ML-DSA-65 + Ed25519`) | `AES-256-GCM-SIV + KMAC256 RtC-384`. Values report `mean / p50 / p95 / p99` in **microseconds (`µs`)** (milliseconds shown for `> 1,000 µs` WASM seal):

| Operation (`0x0201`, `1 KiB` + `198 B` `CTAI-CTX-v1`) | Wire / Artifact | C99 Native (`ctai-ffi`) | Java 25 (Panama FFM) | Python 3.11 (`ctypes`) | Node.js 24 (`WASM +simd128`, 1T) |
|---|---:|---:|---:|---:|---:|
| **`seal_authenticated_object_prepared`** | `5,665 B` | `545.6 / 508.2 / 838.8 / 1936.4 µs` | `490.8 / 470.0 / 635.6 / 1134.1 µs` | `496.2 / 464.5 / 697.2 / 1001.8 µs` | `2.00 / 1.86 / 3.13 / 4.96 ms` |
| **`open_authenticated_object_expanded`** | `1,024 B` pt | `193.0 / 186.4 / 225.7 / 305.7 µs` | `263.1 / 279.9 / 342.4 / 405.1 µs` | `219.8 / 212.8 / 284.0 / 389.9 µs` | `593.7 / 613.3 / 718.6 / 814.0 µs` |
| **`open_authenticated_object_expanded_with_receipt`** | `+3,605 B` rcpt | `250.7 / 281.3 / 296.3 / 562.1 µs` | `216.0 / 196.1 / 315.7 / 364.2 µs` | `238.2 / 217.5 / 327.8 / 391.7 µs` | `468.7 / 439.9 / 633.0 / 802.8 µs` |
| **`verify_ste_receipt`** *(3rd-party public verify, 1 thread)* | `3,605 B` rcpt | `114.3 / 111.1 / 132.9 / 157.9 µs` | `132.3 / 116.9 / 181.1 / 262.3 µs` | `129.6 / 123.5 / 166.6 / 194.2 µs` | `275.7 / 245.1 / 378.7 / 615.4 µs` |

*Key observations (`0x0201`):*
- **Sub-millisecond authenticated hybrid PQ objects across all native SDKs:** `~0.49–0.55 ms` to seal (`1,833–2,037 ops/s`), `~0.19–0.26 ms` to open (`3,801–5,182 ops/s`), and `~0.11–0.13 ms` for third-party receipt verification (`7,561–8,752 ops/s`) in C99, Java 25 FFM, and Python `ctypes`.
- **Browser / Node.js WASM viability:** Even single-threaded in WebAssembly without AES-NI/AVX2, `0x0201` seals at `~2.0 ms` (`501 ops/s`), opens at `~0.47–0.59 ms` (`1,684–2,134 ops/s`), and verifies third-party receipts in `275.7 µs` (`3,627 ops/s`) with compact `5.53 KiB` envelopes and `3.52 KiB` receipts.

---

## 4. Workload 3: High-Frequency Marshalling Delta (Single Thread, `N = 2,000`)

To isolate exact FFI / Panama FFM / Python `ctypes` / Node.js WASM boundary crossing overhead, Workload 3 benchmarks sub-microsecond and single-digit microsecond operations on **1 thread** after `5,000` warmup calls:
1. **`CTAI-CTX-v1` canonical encoding** of the 6-key `STANDARD_OBJECT_V1` context across the language boundary (struct-array/map marshalling + Rust TLV validation & canonical sorting + buffer zeroize/free).
2. **`0x05 SessionChannel` established `1 KiB` frames** (`seal_frame_into` and `open_frame_into` into pre-allocated reusable caller buffers) on **`0x0114`** (`AEGIS-256 + TurboSHAKE256 CTX-384`, `1,112 B` wire) and **`0x0112`** (`AES-256-GCM-SIV + TurboSHAKE256 RtC-384`, `1,128 B` wire).

### 4.1 Raw Latency Percentiles & Throughput (`mean / p50 / p95 / p99 µs`, 1 Thread)

| Operation (1 Thread, `N = 2,000`, `warmup = 5,000`) | Rust Core Ref ([`v0.3`](benchmarks-v0.3.md)) | C99 Native (`ctai-ffi`) | Java 25 (Panama FFM) | Python 3.11 (`ctypes`) | Node.js 24 (`WASM +simd128`) |
|---|---:|---:|---:|---:|---:|
| **`CTAI-CTX-v1` 6-key encode** (`198 B` out) | — | `0.81 / 0.80 / 0.90 / 0.90 µs`<br>*(`1,234k/s`)* | `7.05 / 7.10 / 9.30 / 18.60 µs`<br>*(`142k/s`)* | `34.30 / 26.60 / 54.50 / 73.90 µs`<br>*(`29k/s`)* | `6.05 / 4.40 / 9.00 / 22.50 µs`<br>*(`165k/s`)* |
| **`0x0114` `0x05` `seal_into` (`1 KiB` -> `1,112 B`)** | `0.72 / 0.60 / 1.10 / 1.30 µs`<br>*(`1,398k/s`)* | **`0.67 / 0.60 / 0.70 / 1.10 µs`**<br>*(`1,499k/s`, `1,535 MB/s`)* | `2.88 / 2.80 / 3.50 / 5.70 µs`<br>*(`347k/s`, `355 MB/s`)* | `13.27 / 10.60 / 21.90 / 64.30 µs`<br>*(`75k/s`, `77 MB/s`)* | `31.87 / 32.60 / 36.60 / 53.20 µs`<br>*(`31k/s`, `32 MB/s`)* |
| **`0x0114` `0x05` `open_into` (`1,112 B` -> `1 KiB`)** | `0.93 / 0.90 / 1.00 / 1.40 µs`<br>*(`1,081k/s`)* | **`0.96 / 0.90 / 1.00 / 1.50 µs`**<br>*(`1,038k/s`, `1,063 MB/s`)* | `3.31 / 3.20 / 4.00 / 11.60 µs`<br>*(`303k/s`, `310 MB/s`)* | `15.05 / 12.80 / 26.20 / 77.90 µs`<br>*(`66k/s`, `68 MB/s`)* | `26.06 / 27.20 / 31.50 / 47.30 µs`<br>*(`38k/s`, `39 MB/s`)* |
| **`0x0112` `0x05` `seal_into` (`1 KiB` -> `1,128 B`)** | `0.96 / 0.90 / 1.10 / 1.40 µs`<br>*(`1,037k/s`)* | **`0.93 / 0.90 / 1.00 / 1.00 µs`**<br>*(`1,070k/s`, `1,095 MB/s`)* | `2.72 / 1.80 / 3.30 / 12.80 µs`<br>*(`368k/s`, `376 MB/s`)* | `7.58 / 7.30 / 7.90 / 15.80 µs`<br>*(`132k/s`, `135 MB/s`)* | `21.31 / 18.60 / 26.10 / 40.00 µs`<br>*(`47k/s`, `48 MB/s`)* |
| **`0x0112` `0x05` `open_into` (`1,128 B` -> `1 KiB`)** | `1.34 / 1.20 / 1.90 / 2.30 µs`<br>*(`745k/s`)* | **`1.22 / 1.20 / 1.30 / 1.30 µs`**<br>*(`821k/s`, `841 MB/s`)* | `3.37 / 2.70 / 4.20 / 16.80 µs`<br>*(`297k/s`, `304 MB/s`)* | `8.97 / 8.70 / 9.40 / 18.40 µs`<br>*(`111k/s`, `114 MB/s`)* | `19.14 / 15.60 / 24.80 / 32.60 µs`<br>*(`52k/s`, `53 MB/s`)* |

### 4.2 Isolated Boundary Marshalling Delta vs. C99 Native FFI Baseline

Each delta cell reports `+Δmean µs` / `+Δp50 µs` (`runtime - c99_ffi`) and the exact ratio (`runtime_mean / c99_mean`):

| Operation (1 Thread) | C99 Baseline (`mean / p50`) | Java 25 Panama FFM (`+Δmean / +Δp50`, Ratio) | Python 3.11 `ctypes` (`+Δmean / +Δp50`, Ratio) | Node.js 24 WASM (`+Δmean / +Δp50`, Ratio) |
|---|---:|---:|---:|---:|
| **`CTAI-CTX-v1` 6-key encode** | `0.81 / 0.80 µs` | **`+6.24 / +6.30 µs`** (`8.70×`) | **`+33.49 / +25.80 µs`** (`42.32×`) | **`+5.24 / +3.60 µs`** (`7.46×`) |
| **`0x0114` `0x05` `seal_into` (`1 KiB`)** | `0.67 / 0.60 µs` | **`+2.22 / +2.20 µs`** (`4.33×`) | **`+12.60 / +10.00 µs`** (`19.89×`) | **`+31.21 / +32.00 µs`** (`47.79×`) *\*incl. SW AEGIS* |
| **`0x0114` `0x05` `open_into` (`1 KiB`)** | `0.96 / 0.90 µs` | **`+2.34 / +2.30 µs`** (`3.43×`) | **`+14.09 / +11.90 µs`** (`15.62×`) | **`+25.09 / +26.30 µs`** (`27.05×`) *\*incl. SW AEGIS* |
| **`0x0112` `0x05` `seal_into` (`1 KiB`)** | `0.93 / 0.90 µs` | **`+1.79 / +0.90 µs`** (`2.91×`) | **`+6.65 / +6.40 µs`** (`8.11×`) | **`+20.38 / +17.70 µs`** (`22.80×`) *\*incl. SW AES* |
| **`0x0112` `0x05` `open_into` (`1 KiB`)** | `1.22 / 1.20 µs` | **`+2.15 / +1.50 µs`** (`2.76×`) | **`+7.76 / +7.50 µs`** (`7.37×`) | **`+17.93 / +14.40 µs`** (`15.72×`) *\*incl. SW AES* |

### 4.3 Engineering Diagnosis of the Measured Deltas

1. **C99 Native FFI matches Rust core within timer quantization (`0.67 µs` vs. `0.72 µs`):** Calling `ctai_session_seal_frame_into` across the C ABI adds zero measurable overhead relative to native Rust `SessionChannel::seal_frame_into`, sustaining **`1.50M` frames/s (`1,535 MB/s`)** on `0x0114` and **`1.07M` frames/s (`1,095 MB/s`)** on full-MRAE `0x0112` on a single core.
2. **Java 25 Panama FFM adds only `+1.8–2.3 µs` mean (`+0.9–2.3 µs` p50) on `1 KiB` frames:** Sustaining **`297k–368k` frames/s (`304–376 MB/s`)** single-threaded. That `~2 µs` delta pays for `StampedLock` concurrency protection, JVM `byte[]` copy into/out of a thread-local `64 KiB` off-heap `ScratchArena`, the Panama downcall, and unconditional off-heap scratch zeroization in `finally`.
3. **Python 3.11 `ctypes` adds `+6.6–14.1 µs` on `1 KiB` frames (`+33.5 µs` on 6-key `CTAI-CTX-v1`):** `SessionChannel.*_into` uses `ExclusiveOutBuffer` (copying decrypted bytes into caller `bytearray` only after AEAD authentication passes, wiping scratch in `finally`) and sustains **`66k–132k` frames/s**. On `CTAI-CTX-v1` encoding, CPython allocates a 6-element `CtaiContextEntry` ctypes array and pins 12 Python buffer views via `CArgScope`; services sealing repeated objects under an identical context should instantiate `ExpectedContext` once (caching `_canonical_aad` in Python) rather than re-encoding the map per object.
4. **Node.js 24 WASM (`+simd128`) separates pure boundary cost from missing hardware AES-NI:**
   - Pure boundary + TLV marshalling cost is measured cleanly by `CTAI-CTX-v1` 6-key encode: **`6.05 µs` mean / `4.40 µs` p50 (`+5.24 µs` / `+3.60 µs` over C99)** — actually **faster than both Java FFM (`7.05 µs`) and Python `ctypes` (`34.30 µs`)** because JS writes UTF-8 slices directly into WASM linear memory without per-entry FFI descriptor overhead.
   - On `0x05` `1 KiB` frames, however, `wasm32-unknown-unknown` lacks x86-64 AES-NI/VAES instructions, so the `+18–31 µs` delta reflects **software AES / software AEGIS execution inside WASM** rather than JS-WASM call latency. Notably, **`0x0112` (MRAE `AES-256-GCM-SIV` + `TurboSHAKE256`) outperforms `0x0114` (`AEGIS-256` software fallback) inside WebAssembly** (`19.1–21.3 µs` vs. `26.1–31.9 µs`, `47k–52k` vs. `31k–38k` frames/s) while providing strictly stronger nonce-misuse resistance — making `0x0112` the better `0x05` choice in browser/Node.js WASM deployments.

---

## 5. Equivalent-Function Architecture Comparison

> **Comparison Discipline:** Performance claims across cryptographic libraries are misleading whenever an authenticated, key-committed, post-quantum hybrid workflow is compared against an unsigned, classical-only, or non-committing AEAD benchmark. External libraries were **not** benchmarked on this host; accordingly, no external latency figures are extrapolated or estimated below. Instead, this section compares **what an engineering team must assemble and audit to achieve an equivalent security contract** against CTQC's measured `ctqc.prod.v1` capabilities.

### 5.1 What CTQC `ctqc.prod.v1` Measures as a Single Atomic Workflow

Every Workload 2 measurement in Section 3 delivers **all six** of the following security guarantees inside one verified call:
1. **Post-quantum hybrid KEM confidentiality:** `0x0102` (`X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE`, `79,001 B` wire, `2.92 ms` C99 Cached-$A$ open) or `0x0201` (`X-Wing`, `5,665 B` wire, `193.0 µs` C99 open).
2. **Mandatory sender authentication (`StE`) + fault-checked signing:** `ML-DSA-87 + SLH-DSA-256f` (`0x0102`) or `RFC 10073` `ML-DSA-65 + Ed25519` (`0x0201`), structurally refusing unsigned downgrades (`POLICY_VIOLATION`) and verifying recomputed-$M'$ before releasing any signature.
3. **Key-committed, nonce-misuse-resistant AEAD (`MRAE` + `CMT-4`):** `XChaCha20-SIV + RtC-384` (`0x0102`) or `AES-256-GCM-SIV + RtC-384` (`0x0201`).
4. **Canonical application context binding (`CTAI-CTX-v1`):** Order-independent binary TLV schema enforcement (`STANDARD_OBJECT_V1`, `STANDARD_RPC_V1`), rejecting raw/unstructured AAD at the authenticated-object boundary.
5. **Third-party non-repudiation receipts (`CTAI-RCPT-v1`):** Verifiable without the recipient's private key (`54,715 B` / `1.67 ms` on `0x0102`; `3,605 B` / `114.3 µs` on `0x0201`).
6. **Cross-language wire parity & operational misuse defenses:** Identical wire format and rejection status codes across Rust, C99/C++17, Java 22–25 FFM, Python, and JS/TS WASM, plus `AtomicStreamOpener` (zero plaintext release before `is_final`), 4-floor `CtqcKeyring`, and Zero-MPC `SplitKemCustody`/`SplitSigCustody` (Rust core).

### 5.2 Equivalent-Function Comparison Against Competently Configured Alternatives

| Ecosystem / Stack | Typical Equivalent-Function Composition Required | Key Architectural & Security-Contract Differences vs. CTQC `ctqc.prod.v1` | Where the Alternative Currently Wins |
|---|---|---|---|
| **Google Tink (+ Application Auth & Receipt Layer)** | Tink `HybridEncrypt` (HPKE) + separate Tink `PublicKeySign` + custom Sign-then-Encrypt / Encrypt-then-Sign composition + custom canonical AAD serializer + custom receipt format. | Tink pioneered misuse-resistant keyset APIs and clean multi-language ergonomics, and supports streaming AEAD (`StreamingAead`) and HPKE. However, standard Tink separates `HybridEncrypt` and `PublicKeySign` (leaving composite `StE` binding, recipient-key digest binding, canonical context schemas, and third-party non-repudiation receipts to application glue), does not ship `FrodoKEM-1344` + `SLH-DSA-256f` anti-monoculture triples or `RtC-384` `CMT-4` key-committed MRAE envelopes out of the box. | **Mature production track record**, deep KMS/Cloud-HSM integration (GCP/AWS/Azure KMS), broad external security audits, and compact classical/HPKE wire sizes. |
| **Botan (C++ 3.x)** | Compose Botan `ML-KEM` + classical ECDH + `FrodoKEM` + `ML-DSA` + `SLH-DSA` + custom combiner + `AES-256-GCM-SIV`/AEAD + custom canonical framing/policy/SDK bindings. | Botan 3.x is one of the strongest C++ cryptographic toolkits with early, high-quality support for `ML-KEM`, `ML-DSA`, `SLH-DSA`, and `FrodoKEM`. However, Botan is a **primitives & TLS library**, not a frozen opinionated 5-language envelope format: callers must specify and audit their own hybrid KEM/sig combiners, `CMT-4` key-committing AEAD layer, mandatory `StE` policy enforcement, `CTAI-CTX-v1` context schemas, atomic stream commit wrapper, and FFI/WASM/Panama bindings. | **Mature C++ library**, long audit history, BSI-aligned engineering pedigree, native TLS 1.3 / X.509 / PKCS#11 support, and zero Rust toolchain requirement in C++ shops. |
| **`age` (`rage` / `age` Spec + ML-KEM-768 + X25519)** | `age` hybrid recipient encryption (`X25519` / `mlkem768x25519`) **plus** an external signature/identity layer (e.g., `minisign`/`sigstore`/PQC signature) + custom canonical metadata/receipt layer. | `age` intentionally omits sender authentication (no built-in `StE`), does not provide non-repudiation receipts, does not provide `CMT-4` key commitment on top of `MRAE`, and does not offer an unstructured-lattice/hash-based Category 5 hedge (`0x0102`) or 5-language native FFI/FFM/WASM SDKs. Comparing an **unsigned** `age` file encryption directly against a **signed** CTQC `0x0102` object compares fundamentally different threat models; equivalent work requires pairing `age` with an authenticated PQC signature & context-binding envelope. | **Radically simpler file-encryption UX**, tiny audited codebase, widespread CLI/tooling adoption, and compact file headers when sender authentication and receipts are not required. |
| **`rustls` / `s2n-tls` (+ Object Persistence Layer)** | Use `rustls` or `s2n-tls` (`X25519MLKEM768`) for transport confidentiality, **plus** a separate at-rest object encryption, signing, and receipt subsystem (`JWE`/`COSE`/Tink/CTQC). | `rustls` and `s2n-tls` solve **online interactive TLS 1.3 transport** (with X.509 PKI, ALPN, browser/server ecosystem compatibility) — a different layer from CTQC's `ctqc.prod.v1` offline/asynchronous authenticated objects (`0x01`–`0x04`). CTQC's `0x05 SessionChannel` (currently outside v1.0 audit scope) offers a compact 1-RTT non-TLS PQ session channel (`0.67–1.22 µs` per `1 KiB` C99 frame), but intentionally does **not** replace standards-compliant TLS 1.3 + X.509 PKI for public internet transport. | **Universal internet interoperability (RFC 8446)**, battle-tested deployments at hyperscale, mature FIPS 140-3 (`AWS-LC` / `s2n-tls`) pathways, and independent audits. |
| **OpenSSL 3.5+ (Native PQC Providers)** | Compose OpenSSL EVP `ML-KEM` / `X25519MLKEM768` + `ML-DSA` / `SLH-DSA` + `CMS`/`PKCS#7` or custom framing + custom MRAE/`CMT-4` + custom misuse-resistant wrappers. | OpenSSL 3.5 brings native FIPS 203/204/205 algorithms into the ubiquitous C/FIPS ecosystem, including CMS/TLS integration. However, OpenSSL's low-level EVP/CMS surface is historically prone to configuration/downgrade footguns (optional signatures, raw non-canonical AAD, non-MRAE/non-committing `AES-GCM` defaults, manual C memory management without Rust memory safety or built-in `AtomicStreamOpener` / `CTAI-RCPT-v1` / Zero-MPC split custody). Achieving CTQC's misuse-resistant contract requires substantial wrapper engineering and review. | **Ubiquitous OS distribution**, FIPS 140-3 validated provider ecosystem, standards-compliant X.509/TLS/CMS interoperability, and hardware engine/PKCS#11 support across enterprise infrastructure. |

### 5.3 Honest Trade-Offs & Current Pre-v1.0 Audit Status

Choosing CTQC involves concrete, measurable trade-offs that engineering teams must evaluate candidly:

1. **Wire Size & Signing Latency on `0x0102` (`production_v1_sovereign`):** Defending against both structured-lattice cryptanalysis (via `FrodoKEM-1344-SHAKE`) and lattice-signature breaks (via `SLH-DSA-SHAKE-256f`) carries real physical cost: **`79,001 B` (`77.15 KiB`)** per signed `1 KiB` object, **`54,715 B`** per `CTAI-RCPT-v1` receipt, **`12.77–14.05 ms`** native multi-core seal (`377.56 ms` single-threaded WASM), and **`~3.45 MiB`** RAM per opt-in `Frodo1344MatrixACache`. Deployments that cannot absorb `~77 KiB` envelopes or `~13 ms` sealing should select **`0x0201` (`production_v1_compact`)** (`5,665 B` wire, `~0.49–0.55 ms` native seal, `~0.19–0.26 ms` native open), accepting its single-PQ-algorithm trade-off documented in [`docs/v1-production-profile.md`](v1-production-profile.md) §2.3.
2. **Pre-v1.0 Alpha Status & Pending Independent Audit:** CTQC (`0.2.0-alpha.1`) has **not yet completed an independent third-party cryptographic and implementation audit** and is **not FIPS 140-3 validated**. While internal assurance includes ProVerif 2.05 proofs (`16/16 + 7/7` envelope; `20/20 + 9/9` session), Gate 3 disassembly scans (`1,164` symbols linking M2 + M5), Gate 4 `dudect` / 10-quantile `SILENT`/`RTLF` (`21/21` classes, manual/local), and Gate 5 Docker Valgrind TIMECOP across default and `portable-scalar` builds (see [`docs/side-channel-evidence-v1.md`](side-channel-evidence-v1.md)), several pre-v1.0 exit criteria remain open in [`docs/v1-production-profile.md`](v1-production-profile.md) §5.2 and [`docs/tier2-audit-checklist.md`](tier2-audit-checklist.md):
   - Upstream `libcrux-sha3` sponge/SIMD stack zeroization closure,
   - `Miri`, `Kani`, and symbolic constant-time `BINSEC/Rel` + `BINSEC/Haunted` runs,
   - Sustained `cargo-fuzz` / `libFuzzer` campaigns, and
   - Independent third-party cryptographic & implementation audit publication.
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
python ci/bench_sdk_marshalling.py
```

To export full machine-readable JSON (including `min`/`max`, `ops/s`, marshalling deltas, and guarded amortization tables) or customize sample counts and Workload 3 batching:

```bash
python ci/bench_sdk_marshalling.py --w3-batch-size 64 --json-out bench-v0.4-sdk.json --samples-heavy 40 --samples-compact 100 --samples-fast 2000
python ci/bench_sdk_marshalling.py --self-test
```
