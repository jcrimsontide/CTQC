# CTQC v0.3 Benchmark & Assurance Report (`x86_64-pc-windows-msvc`)

> **Toolchain & Build:** `rustc 1.100.1` (Edition 2024), `--release` (`opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `debug = 1`), `portable-scalar` disabled
> **Host:** `x86_64-pc-windows-msvc`, `16` logical cores
> **Command:** `cargo run --release -p ctai-verify --bin ctai-verify-harness --locked -- --bench`
> **Date:** 2026-12-09
> **Crate Version:** `0.2.0-alpha.1` (pre-v1.0 alpha — narrow v1.0 scope in [`docs/v1-production-profile.md`](v1-production-profile.md); audit tracker in [`docs/tier2-audit-checklist.md`](tier2-audit-checklist.md))
> **Wire Compatibility:** 100% bit-for-bit compatible with `CTAI-PQ-ENV v1` (`0x01`–`0x04`) and all `0x0101`–`0x0301` suites; additive v0.3 high-frequency suites (`0x0112`–`0x0114`) and protocols (`0x05 SessionChannel`, `0x07 MerkleBatchSigned`).

### Threading & Methodology Disclosure

- **`0x05 SessionChannel` established frames:** **Single thread (`1` thread)**, `N = 5,000` frames per payload size (`64 B`, `256 B`, `1 KiB`).
- **`0x07 MerkleBatchSigned` Dual-PQC root signing:** **Multi-threaded up to `8` SLH-DSA-256f workers** (`8` active on this 16-core host); proof extraction and per-item proof verification execute sequentially on a single thread.
- **FrodoKEM-1344 & hybrid KEM combiners:** Use **multi-threaded fan-out** by default unless `*_serial` APIs (`open_envelope_expanded_serial`, `Frodo1344ExpandedKey::decapsulate_serial`) are selected.
- **`CtaiFastDrbg` 24-byte nonce draw:** **`100.0 ns/op`** (`N = 100,000`, synthetic `DeterministicEntropy`; XORs `Keccak-f[1600]` SpongePRNG and `ChaCha20-FKE` into a zero-allocation `4 KiB` forward-secure buffer, mixing `32 B` of fresh `EntropySource` bytes on every `4 KiB` refill).
- **Digest & commitment security strength:** RFC 9861 `TurboSHAKE256` and `KT256` use 12-round `Keccak-p[1600, 12]` with 512-bit capacity (`256-bit` security level); 512-bit (`64 B`) digests provide `256-bit` classical birthday / `~170.7-bit` generic quantum BHT ($2^{512/3}$) collision resistance and `256-bit` Grover preimage resistance. `384-bit` (`48 B`) commitment tags (`RtC-384` / `CTX-384`) provide `192-bit` classical birthday / `>= 128-bit` generic quantum BHT (`>= 153.6-bit` CNS) collision resistance under QROM sponge assumptions.

---

## 1. Key, Wire (`1 KiB` Payload) & Memory Footprint (All 8 Suites)

- **Cached handle stack footprint:** `size_of::<ExpandedDecapsulationKey<S>>() = 376 B` (stack), `size_of::<PreparedSigningKey<S>>() = 120 B` (stack), plus heap backing for expanded component keys.
- **Optional FrodoKEM Matrix $A$ cache:** `Frodo1344MatrixACache = 3,612,672 B` (`~3.45 MiB` heap), opt-in via `with_cached_frodo_matrix_a()` on suites `0x0102`, `0x0112`, `0x0113`, and `0x0114`.

| SuiteId | Profile | `ek` (B) | `vk` (B) | Unsigned `0x01` Wire (`1 KiB`) | Signed `0x01 StE` Wire (`1 KiB`) | Optional `Frodo1344MatrixACache` |
|---|---|---:|---:|---:|---:|---:|
| `0x0101` | `CTAI-Sovereign-Max-HQC` | `8,885 B` | `2,674 B` | `17,193 B` | `51,642 B` | — |
| `0x0102` | `CTAI-Sovereign-Max-Frodo` *(Default)* | `23,168 B` | `2,674 B` | `24,488 B` (`23.91 KiB`) | `79,001 B` (`77.15 KiB`) | `3,612,672 B` (`~3.45 MiB`) |
| `0x0103` | `CTAI-Sovereign-Balanced` | `8,861 B` | `2,642 B` | `17,181 B` | `21,902 B` | — |
| `0x0112` | `CTAI-Sovereign-Turbo-MRAE` | `23,168 B` | `2,674 B` | `24,468 B` | `78,981 B` | `~3.45 MiB` |
| `0x0113` | `CTAI-Sovereign-Turbo-SW-MRAE` | `23,168 B` | `2,674 B` | `24,488 B` | `79,001 B` | `~3.45 MiB` |
| `0x0114` | `CTAI-Sovereign-Stream-AEGIS` *(Opt-In)* | `23,168 B` | `2,674 B` | `24,472 B` | `78,985 B` | `~3.45 MiB` |
| `0x0201` | `CTAI-Interop-XWing` *(IETF)* | `1,234 B` | `2,002 B` | `2,262 B` | `5,665 B` | — |
| `0x0301` | `CNSA-2.0-Strict` *(Opt-In)* | `1,580 B` | `2,604 B` | `2,656 B` | `7,307 B` | — |

---

## 2. High-Frequency Protocols: `0x05 SessionChannel` & `0x07 MerkleBatchSigned`

### 2.1 `0x05 SessionChannel` Handshake & Async PQ PCS Rekey

Wire sizes across all four FrodoKEM-1344 sovereign suites (`0x0102`, `0x0112`, `0x0113`, `0x0114`): `client_hello = 23,400 B`, `server_hello = 88 B`, `rekey_wire = 23,404 B`. Values below report `mean / p50 / p95` in microseconds (`µs`; `p99` also shown where distinct/recorded):

| Suite | Handshake `initiate` (`µs`) | Handshake `accept_exp` (`µs`) | Handshake `accept` Cached-$A$ (`µs`) | Handshake `finish` (`µs`) | Rekey `initiate` (`µs`) | Rekey `apply_exp` (`µs`) | Rekey `apply` Cached-$A$ (`µs`) | Rekey `activate` (`µs`) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **`0x0102`** | `2016.2 / 2000.2 / 2409.0` *(p99 `2409.0`)* | `2156.1 / 2112.0 / 3014.6` | `1385.7 / 1399.1 / 1734.0` | `15.66 / 15.40 / 18.80` | `2692.9 / 2622.3 / 4018.0` | `2621.4 / 2478.8 / 3463.6` | `1493.9 / 1485.1 / 1805.5` | `23.67 / 22.80 / 78.40` |
| **`0x0112`** | `2206.8 / 2198.8 / 2813.6` | `2185.5 / 2184.2 / 2598.6` | `1533.7 / 1547.8 / 1846.9` | `8.33 / 7.30 / 12.20` | `2112.6 / 2102.3 / 2378.4` | `2119.5 / 2146.1 / 2304.3` | `1497.3 / 1496.4 / 2198.1` | `7.46 / 7.00 / 10.30` |
| **`0x0113`** | `2141.4 / 2144.9 / 2575.6` | `2259.4 / 2196.7 / 2710.2` | `1456.1 / 1492.7 / 1839.7` | `11.23 / 9.70 / 16.70` | `2072.2 / 2063.3 / 2496.1` | `2088.8 / 2115.7 / 2375.3` | `1353.9 / 1405.8 / 1545.9` | `9.69 / 9.70 / 10.40` |
| **`0x0114`** | `2058.5 / 2045.2 / 2410.5` | `2122.6 / 2131.3 / 2888.8` | `1367.1 / 1368.7 / 2058.8` | `7.62 / 6.40 / 21.00` | `2034.1 / 2063.5 / 2329.5` | `2108.0 / 2130.4 / 2683.0` | `1509.9 / 1531.9 / 1957.3` | `7.37 / 6.90 / 9.90` |

### 2.2 `0x05 SessionChannel` Established Frame Latency (Single Thread, `N = 5,000` per Size)

Each cell reports `mean / p50 / p95 / p99` in microseconds (`µs`) on a **single thread**:

| Suite & AEAD Guarantee | Payload *(Wire)* | Seal (`mean / p50 / p95 / p99 µs`) | Open (`mean / p50 / p95 / p99 µs`) | Throughput *(Seal / Open)* |
|---|---:|---:|---:|---:|
| **`0x0114`** `AEGIS-256` + `CTX-384` *(Opt-In Non-MRAE)* | `64 B` (`152 B`) | `0.62 / 0.60 / 0.90 / 1.40` | `0.82 / 0.80 / 0.80 / 1.20` | `1,619k / 1,215k/s` |
| | `256 B` (`344 B`) | `0.82 / 0.80 / 1.20 / 1.50` | `0.83 / 0.80 / 0.90 / 1.30` | — |
| | `1 KiB` (`1,112 B`) | `0.72 / 0.60 / 1.10 / 1.30` | `0.93 / 0.90 / 1.00 / 1.40` | **`1,398k / 1,081k/s`** (`1,432 MB/s`) |
| **`0x0112`** `AES-256-GCM-SIV` + `Turbo RtC-384` *(MRAE)* | `64 B` (`168 B`) | `0.64 / 0.60 / 0.70 / 0.70` | `0.93 / 0.90 / 1.20 / 1.50` | `1,563k / 1,071k/s` |
| | `256 B` (`360 B`) | `0.71 / 0.70 / 0.70 / 1.10` | `1.02 / 1.00 / 1.30 / 1.60` | — |
| | `1 KiB` (`1,128 B`) | `0.96 / 0.90 / 1.10 / 1.40` | `1.34 / 1.20 / 1.90 / 2.30` | **`1,037k / 745k/s`** (`1,062 MB/s`) |
| **`0x0113`** `XChaCha20-TurboSIV` + `Turbo RtC-384` *(SW-CT MRAE)* | `64 B` (`176 B`) | `1.85 / 1.90 / 2.00 / 2.60` | `2.17 / 2.20 / 2.40 / 2.50` | `540k / 460k/s` |
| | `256 B` (`368 B`) | `1.32 / 1.20 / 2.10 / 2.30` | `2.57 / 2.70 / 2.90 / 3.30` | — |
| | `1 KiB` (`1,136 B`) | `2.59 / 2.40 / 4.10 / 4.20` | `3.01 / 2.70 / 4.20 / 5.70` | `386k / 333k/s` (`395 MB/s`) |
| **`0x0102`** `XChaCha20-SIV` + `KMAC256 RtC-384` *(Default, SW-CT MRAE)* | `64 B` (`176 B`) | `1.69 / 1.70 / 1.70 / 2.60` | `2.07 / 2.00 / 2.40 / 3.20` | `592k / 484k/s` |
| | `256 B` (`368 B`) | `2.18 / 2.00 / 2.90 / 3.60` | `2.43 / 2.30 / 2.90 / 3.90` | — |
| | `1 KiB` (`1,136 B`) | `4.01 / 3.90 / 4.80 / 6.70` | `6.43 / 6.00 / 10.10 / 17.40` | `249k / 156k/s` (`255 MB/s`) |

### 2.3 `0x07 MerkleBatchSigned` (`0x0102` Dual-PQC, `B = 4,096` × `64 B` Leaves)

- **Wire sizes:** `header_wire_bytes = 54,589 B` (amortized across all `4,096` leaves), `single_proof_wire_bytes = 810 B`.
- **Threading:** Batch root signing (`ML-DSA-87 + SLH-DSA-256f`) uses up to `8` SLH-DSA worker threads (`8` active on this 16-core host); header verify, proof extraction, and per-item proof verification run on `1` thread.

| Stage (`0x0102`, `B = 4,096` × `64 B`) | Sample Size | Mean | `p50` | `p95` | `p99` | Total / Throughput |
|---|---:|---:|---:|---:|---:|---:|
| **Batch formation + Dual-PQC root sign** *(multi-core, 8 workers)* | `N = 10` | `14.13 ms` | `13.97 ms` | `15.95 ms` | — | **`289.8k` amortized msgs/s** |
| **Batch header verify** *(1× per batch)* | `N = 20` | `1.716 ms` | `1.486 ms` | `3.603 ms` | — | `1` verify per `4,096` leaves |
| **Proof extraction** *(per leaf)* | `B = 4,096` | `0.37 µs` | `0.20 µs` | `0.50 µs` | `0.90 µs` | `1.652 ms` total |
| **Per-item proof verify** *(against verified root)* | `B = 4,096` | `5.92 µs` | `6.10 µs` | `6.80 µs` | `8.50 µs` | `24.40 ms` total (**`169.0k` verifies/s**) |

---

## 3. One-Shot `0x01 SingleRecip` Envelopes: Unsigned vs. Signed `StE` (`1 KiB`)

### 3.1 Unsigned `0x01 SingleRecip` (`None` Signing Key, `1 KiB`, `mean / p50 / p95 / p99` in `µs`)

| SuiteId | Seal (`µs`) | Open Raw (`µs`) | Open Expanded (`µs`) | Open Cached-$A$ (`µs`) |
|---|---:|---:|---:|---:|
| `0x0101` | `3180.8 / 2786.8 / 5399.7 / 5796.2` | `6090.6 / 5819.0 / 7150.3 / 11097.0` | `4093.9 / 3929.9 / 4761.8 / 4994.5` | — |
| `0x0102` | `2278.9 / 2221.2 / 2860.7 / 3158.9` | `5477.7 / 5260.5 / 6559.4 / 6648.6` | `2180.2 / 2182.5 / 2387.4 / 2707.1` | `1245.7 / 1150.8 / 1623.9 / 1670.7` |
| `0x0103` | `3467.8 / 3241.4 / 5298.9 / 5414.6` | `6319.1 / 5809.3 / 9397.9 / 11666.1` | `4918.5 / 4632.2 / 6959.2 / 6994.3` | — |
| `0x0112` | `2135.0 / 2100.7 / 2555.3 / 2650.7` | `5337.8 / 5270.2 / 5947.7 / 6404.7` | `2139.1 / 2138.2 / 2454.7 / 2508.6` | `1068.2 / 999.4 / 1430.8 / 1612.1` |
| `0x0113` | `2023.6 / 2026.1 / 2355.6 / 2537.9` | `5338.6 / 5273.1 / 5776.3 / 5834.3` | `2034.1 / 2024.5 / 2263.3 / 2758.7` | `1209.2 / 1103.5 / 1541.8 / 1900.1` |
| `0x0114` | `2011.8 / 1939.9 / 2532.4 / 2592.8` | `5362.5 / 5320.2 / 5839.5 / 6600.5` | `1972.3 / 1970.1 / 2163.0 / 2225.0` | `1044.8 / 942.1 / 1311.5 / 1337.8` |
| `0x0201` | `142.1 / 135.3 / 173.7 / 233.9` | `134.8 / 134.4 / 167.5 / 199.8` | `71.3 / 65.8 / 87.0 / 97.3` | — |
| `0x0301` | `31.3 / 27.6 / 43.2 / 71.5` | `62.7 / 60.8 / 75.4 / 77.7` | `27.7 / 27.7 / 27.8 / 28.4` | — |

### 3.2 Signed `0x01 SingleRecip StE` (`PreparedSigningKey` / `VerifyingKey`, `1 KiB`, `mean / p50 / p95 / p99`)

Includes mandatory recomputed-$M'$ verify-after-sign during sealing and full inner `CTAI-STE-v2` signature verification during opening:

| SuiteId | Wire Size | Seal Prepared (`ms`) | Open Expanded (`µs`) | Open Cached-$A$ (`µs`) |
|---|---:|---:|---:|---:|
| `0x0101` | `51,642 B` | `75.379 / 74.960 / 78.665 / 78.665` | `6787.6 / 6277.6 / 10660.9 / 11490.7` | — |
| `0x0102` | `79,001 B` | `17.673 / 14.424 / 39.710 / 39.710` | `4897.4 / 4742.4 / 5764.9 / 6021.7` | `3956.9 / 3751.3 / 5168.1 / 6149.3` |
| `0x0103` | `21,902 B` | `4.031 / 3.662 / 5.925 / 6.350` | `4972.2 / 4576.8 / 7038.4 / 7232.2` | — |
| `0x0112` | `78,981 B` | `13.188 / 12.774 / 17.745 / 17.745` | `3982.3 / 3679.2 / 5100.6 / 5457.9` | `2961.3 / 2837.0 / 3553.1 / 4145.9` |
| `0x0113` | `79,001 B` | `13.413 / 13.368 / 15.640 / 15.640` | `4010.5 / 3787.5 / 5255.3 / 7003.9` | `3255.4 / 3166.2 / 3875.9 / 4311.4` |
| `0x0114` | `78,985 B` | `12.092 / 12.054 / 13.953 / 13.953` | `4913.6 / 4850.3 / 5329.8 / 6757.4` | `4207.6 / 4062.5 / 5357.1 / 6070.8` |
| `0x0201` | `5,665 B` | `0.329 / 0.299 / 0.520 / 0.588` | `188.3 / 171.3 / 258.7 / 345.3` | — |
| `0x0301` | `7,307 B` | `0.272 / 0.260 / 0.402 / 0.421` | `119.2 / 116.5 / 134.2 / 141.2` | — |

---

## 4. Core Primitives & `0x04 StreamChunk` (`1 KiB`, Mean)

| SuiteId | Profile | KEM KG | KEM Enc | KEM Dec *(Raw / Exp)* | Sig Sign *(Raw / Prep)* | Sig Ver | `0x04` Stream `1 KiB` *(Seal / Open)* |
|---|---|---:|---:|---:|---:|---:|---:|
| `0x0101` | `CTAI-Sovereign-Max-HQC` | `1893.1 µs` | `3236.2 µs` | `5974.5 / 5007.0 µs` | `78.31 / 73.48 ms` | `0.990 ms` | `1.98 / 1.97 µs` (`505k/s`) |
| `0x0102` | `CTAI-Sovereign-Max-Frodo` *(Default)* | `3016.0 µs` | `2010.6 µs` | `4914.9 / 2243.5 µs` | `19.86 / 10.84 ms` | `1.568 ms` | `6.65 / 6.37 µs` (`150k/s`) |
| `0x0103` | `CTAI-Sovereign-Balanced` | `2129.7 µs` | `4214.3 µs` | `6436.1 / 4540.6 µs` | `0.46 / 0.51 ms` | `0.188 ms` | `3.87 / 3.78 µs` (`258k/s`) |
| `0x0112` | `CTAI-Sovereign-Turbo-MRAE` | `3615.5 µs` | `2146.5 µs` | `5221.8 / 2216.5 µs` | `19.77 / 11.04 ms` | `1.555 ms` | `1.43 / 2.12 µs` (`700k/s`) |
| `0x0113` | `CTAI-Sovereign-Turbo-SW-MRAE` | `2982.6 µs` | `1884.2 µs` | `5015.8 / 2023.2 µs` | `19.71 / 10.82 ms` | `1.507 ms` | `2.91 / 3.25 µs` (`343k/s`) |
| `0x0114` | `CTAI-Sovereign-Stream-AEGIS` | `2905.1 µs` | `1826.9 µs` | `4715.0 / 1948.0 µs` | `21.29 / 12.11 ms` | `1.507 ms` | `1.17 / 1.17 µs` (`854k/s`) |
| `0x0201` | `CTAI-Interop-XWing` | `45.6 µs` | `73.8 µs` | `117.9 / 81.1 µs` | `0.41 / 0.45 ms` | `0.128 ms` | `1.90 / 1.90 µs` (`528k/s`) |
| `0x0301` | `CNSA-2.0-Strict` *(Opt-In)* | `33.2 µs` | `21.0 µs` | `38.8 / 21.0 µs` | `0.47 / 0.27 ms` | `0.088 ms` | `0.96 / 0.79 µs` (`1045k/s`) |

*Baseline v0.1.1 pre-optimization measurements are preserved in [`docs/benchmarks-v0.1.md`](benchmarks-v0.1.md).*

---

## 5. Empirical Constant-Time Verification (`Gate 4` — `dudect_suite --release`, `17/17` Classes)

**Latest Verified Run (`942a4f8`, local release build):** **`17/17` classes PASS across `7/7` tests (`max |t| = 2.240 < 4.5`)**.

Every class verifies exact cryptographic rejection (`Err(CtaiError::AuthenticationFailed)` or distinct valid vs. FO implicit-reject KEM shared secrets) prior to timing and evaluates Welch's *t*-test under **pooled 95th-percentile cropping** across both classes (Reparaz et al., CHES 2017; pass criterion `|t| < 4.5`). *Scope note:* `dudect` is an empirical timing regression test on the tested host and builds, not a universal constant-time proof across all CPU microarchitectures; it is paired with Gate 3 disassembly scans and Gate 5 Valgrind TIMECOP taint tracking below.

| # | Operation Under Test (Class 0 vs. Class 1) | Samples / Class | Gate (`\|t\| < 4.5`) |
|---:|---|---:|---|
| 1 | `ct_eq(64B equal vs diff@0)` | `4,000` | **PASS** |
| 2 | `X25519` DH-KEM decap (valid vs. low-order implicit reject) | `1,000` | **PASS** |
| 3 | `X448` DH-KEM decap (valid vs. low-order implicit reject) | `600` | **PASS** |
| 4 | `0x0101` `CTAI-KEM-COMB-v1` decap (valid vs. implicit reject) | `300` | **PASS** |
| 5 | `0x0101` `RtC-384` detached open (`bad T_base` vs. `bad P`) | `2,000` | **PASS** |
| 6 | `0x0102` `XChaCha20-SIV + RtC-384` detached open (`bad SIV` vs. `bad P`) | `2,000` | **PASS** |
| 7 | `FrodoKEM-1344-SHAKE` decap (seed-only, valid vs. FO implicit reject) | `300` | **PASS** |
| 8 | `Frodo1344ExpandedKey` decap (uncached, valid vs. FO implicit reject) | `300` | **PASS** |
| 9 | `Frodo1344ExpandedKey` decap (cached Matrix $A$, valid vs. FO implicit reject) | `300` | **PASS** |
| 10 | `0x0102` `MultiRecip` anonymous open (enrolled vs. absent, corrupted `1 KiB` tag) | `200` | **PASS** |
| 11 | `0x0101` `MultiRecip` anonymous open (enrolled vs. absent, `[0u8; 32]`-forged payload) | `200` | **PASS** |
| 12 | `0x0112` `Turbo-MRAE RtC-384` detached open (`bad T_base` vs. `bad P`) | `2,000` | **PASS** |
| 13 | `0x0113` `Turbo-SW-MRAE RtC-384` detached open (`bad SIV` vs. `bad P`) | `2,000` | **PASS** |
| 14 | `0x0114` `AEGIS-256 + CTX-384` detached open (`bad CT` vs. `bad CTX tag`) | `2,000` | **PASS** |
| 15 | `0x0112` `AeadSession::open_in_place_detached` (`bad T_base` vs. `bad P`) | `2,000` | **PASS** |
| 16 | `0x0113` `AeadSession::open_in_place_detached` (`bad SIV` vs. `bad P`) | `2,000` | **PASS** |
| 17 | `0x0114` `AeadSession::open_in_place_detached` (`bad CT` vs. `bad CTX-384 tag`) | `2,000` | **PASS** |

---

## 6. Gate-by-Gate Assurance, Differential, Fuzzing & Formal Summary

| Gate / Evidence | Scope | Verified Result |
|---|---|---|
| **Gate 1** | `cargo fmt --all -- --check`, strict `clippy` across `--workspace` (default & `portable-scalar` + `soft`), `legacy-mceliece-hybrid-only`, `wasm32-unknown-unknown` (default & `+simd128`), `#![no_std]` `thumbv7em-none-eabihf --no-default-features`, KATs (`FIPS 203/204/205`, ISO `FrodoKEM-1344`, `X-Wing`, `RFC 10073`, `RFC 9861`, `RFC 10032`), all 7 Rust release examples | **PASS** |
| **Gate 2** | Full workspace tests under `default`, `portable-scalar` (disabling CTQC SIMD/ASM + RustCrypto `soft` `RUSTFLAGS`), and `legacy-mceliece-hybrid-only`; **`differential_backend_suite`** (`21` locked `SHA3-512` golden digests bit-for-bit identical between default SIMD/multi-core and `portable-scalar` + `soft` across all 8 suites, `0x01`–`0x05`, `0x07`, `KT256`/`TurboSHAKE256`, `AEGIS-256`, `FrodoKEM-1344`, and `SLH-DSA-fast`); **`fuzz_regression_suite`** (`3,000+` deterministic mutated/random parser & state-machine inputs, `4/4` in CI) + standalone `fuzz/` (`cargo-fuzz` / `libFuzzer`, 4 targets: `fuzz_envelope_parse`, `fuzz_keys_and_tlv`, `fuzz_session_channel`, `fuzz_merkle_proof`). *`Miri`/`Kani` remain tracked in [`docs/tier2-audit-checklist.md`](tier2-audit-checklist.md).* | **PASS** (`Miri`/`Kani` tracked) |
| **Gate 3** | `ci/check_no_secret_div.py --audit-all-crypto-deps` across `ctai-verify-harness` (`1,012` symbols), `ctai_ffi.dll` (`871` symbols), and `portable-scalar` + RustCrypto `soft` `ctai-verify-harness --forbid-hw-simd` (`846` symbols) | **PASS** (`0` owned divs / `0` unaudited dep divs / `0` hw-simd in `portable-scalar`) |
| **Gate 4** | `cargo test --release -p ctai-verify --test dudect_suite -- --nocapture` (local release build, commit `942a4f8`; skipped on noisy shared CI runners) | **PASS** (`7/7` tests, `17/17` classes, `max \|t\| = 2.240 < 4.5`) |
| **Gate 5 (`Valgrind TIMECOP`)** | Live Linux Docker (`valgrind-3.22.0`, Ubuntu 24.04 Noble, `rustc 1.100.1`, `ci/run_timecop_docker.sh`) across **both** default (AVX2/AES-NI) and `portable-scalar` (RustCrypto `soft`) builds covering `0x0102`, `0x0201`, `0x0112`, `0x0113`, `0x0114`, cached Matrix $A$, `open_expanded`, `multi_open_expanded` (enrolled & absent), and `0x04` streaming. Stage 1 (`--mode=strict-seal`): `0 errors from 0 contexts` on both profiles. Stage 2 (`--mode=taint-open`) + exhaustive `--mode=taint-all` audit (`807/807` default, `762/762` scalar — 100% classified, `0` unclassified): **zero real CTQC secret-dependent branches or secret-indexed memory accesses**; all remaining contexts are strictly accounted public-output / NIST FIPS 203/204/205 / final AEAD verdict declassification boundaries. *`BINSEC/Rel` & `BINSEC/Haunted` remain tracked in [`docs/tier2-audit-checklist.md`](tier2-audit-checklist.md).* | **PASS (TIMECOP)** (`BINSEC` tracked) |
| **Gate 6** | `fault_injection_suite --release`, `negative_abuse_suite --release`, C99, Python, Node.js 24 WASM `+simd128`, Java 22–25 FFM, cross-language interop (`0x0102`, `0x0112`–`0x0114`), `cargo-deny` v2 | **PASS** |
| **Formal (`ProVerif 2.05`)** | Official INRIA `proverif2.05.tar.gz` in Docker (`0` warnings, `0` errors):<br>• [`formal/ctai_envelope_v1.pv`](../formal/ctai_envelope_v1.pv) (`882` lines, SHA-256 `79463cdce082c7f98bebddb33c730ef92854f510cf20612cd85a1cc342cb541c`): **`16/16` security queries true** (`0x01`–`0x04` v0.1).<br>• [`formal/ctai_envelope_v1_sanity.pv`](../formal/ctai_envelope_v1_sanity.pv) (`829` lines, SHA-256 `0c3eb8b66bf9279d8eee513e32ed41d9100528d8f65312576158ca72f3f7dc84`): **`7/7` non-vacuity reachability queries verified** (`84s`).<br>• [`formal/ctai_session_v1.pv`](../formal/ctai_session_v1.pv) (`1,038` lines, SHA-256 `8fa09b523da336c871798d72c41238a881e671f736a675804d3c88977514af4b`): **`20/20` security queries true** (`17s`) + **`9/9` non-vacuity reachability checks verified** (`5s`) for `0x05 SessionChannel` (`0x0102`, with explicit boundaries documented in [`formal/README.md`](../formal/README.md)).<br>*`0x07 MerkleBatchSigned` and `0x0112`–`0x0114` remain outside ProVerif scope.* | **PASS** (`16/16 + 7/7` envelope; `20/20 + 9/9` session) |

> **Pure-Scalar Build Note:** `--features portable-scalar` disables CTQC's own SIMD/ASM dispatch (`simd_accel.rs`, `aegis256.rs` hardware path). For a 100% pure-scalar software build across all RustCrypto dependencies (zero AES-NI / VAES / PCLMULQDQ / AVX2 / NEON crypto instructions), combine `--features portable-scalar` with `RUSTFLAGS='--cfg aes_backend="soft" --cfg chacha20_backend="soft" --cfg polyval_backend="soft" --cfg keccak_backend="soft"'` — enforced automatically in CI by Gate 3 `ci/check_no_secret_div.py --audit-all-crypto-deps --forbid-hw-simd` and cross-checked bit-for-bit by `differential_backend_suite`.
