# Pillar 9: SIMD, Algorithmic & Hardware Acceleration of Post-Quantum KEMs (`FrodoKEM-1344`, `HQC-256`, `ML-KEM-1024/768`, `X448`)

> **Research Context:** CTQC Deep Research Dossier (OpenJM Memory branch: `ctai-post-quantum`)  
> **Target Workspaces:** [`crates/ctai-primitives`](../../crates/ctai-primitives/src/kem/mod.rs), [`crates/ctai-combiners`](../../crates/ctai-combiners/src/kem_combiner.rs)  
> **Baseline Reference:** [`docs/benchmarks-v0.1.md`](../../docs/benchmarks-v0.1.md) (`x86_64-pc-windows-msvc`, `rustc 1.100.1`, `--release`, measured `2026-12-07`)  
> **Performance Mission:** Cut `0x0102` (`CTAI-Sovereign-Max-Frodo`) KEM decapsulation from **`16.44 ms` $\rightarrow$ `< 1.5 ms`** and `0x0101` (`CTAI-Sovereign-Max-HQC`) KEM decapsulation from **`6.23 ms` $\rightarrow$ `< 0.5 ms`** while maintaining **100% constant-time execution**, zero secret-dependent memory accesses, `DitGuard` hardware DOIT/DIT enforcement, and full compliance with CTQC Gates 1–6.  
> **Verification Discipline:** All cycle counts, speedups, and architectural findings are grounded in primary-source peer-reviewed papers, standards, and direct inspection of CTQC's Rust source and locked dependency crates (`libcrux-sha3 0.0.12`, `libcrux-ml-kem 0.0.12`, `hqc-kem 0.1.0-rc.0`, `x448 0.14.0-pre.12` / `ed448-goldilocks 0.14.0-pre.15`). Direct downloads from `eprint.iacr.org` (Cloudflare challenge) and `tches.iacr.org` (Anubis proof-of-work gate) were strictly not bypassed; ten open-access primary PDFs were archived from `arxiv.org`, `usenix.org`, `frodokem.org`, and author institutional servers into [`research/papers/perf/p09/`](../papers/perf/p09/).

---

## Executive Engineering Synthesis

CTQC's v0.1.1 baseline ([`docs/benchmarks-v0.1.md`](../../docs/benchmarks-v0.1.md)) proves end-to-end cryptographic soundness (`16/16` ProVerif queries, `0` secret divisions across `563` scanned symbols, all `8` `dudect` classes $|t| \le 1.670 < 4.5$), but its heavy-assurance hybrid KEM decapsulation paths suffer from **four compounding architectural bottlenecks** that inflate latency by **$10\times$–$35\times$** over hardware-capable constant-time implementations:

1. **Universal Seed-Only Per-Decap KeyGen Penalty (~2.0$\times$ Waste Across Every Suite):** Because `DecapsulationSeed<S>` ([`keys.rs:19`](../../crates/ctai-primitives/src/keys.rs#L19)) stores only the 64-byte root seed, every decapsulation in [`kem_combiner.rs:238-322`](../../crates/ctai-combiners/src/kem_combiner.rs#L238-L322) re-executes full KeyGen from scratch for `FrodoKEM-1344-SHAKE` ([`frodokem.rs:111`](../../crates/ctai-primitives/src/kem/frodokem.rs#L111)), `HQC-256` ([`hqc256.rs:65`](../../crates/ctai-primitives/src/kem/hqc256.rs#L65)), and `ML-KEM-1024/768` ([`ml_kem.rs:96,172`](../../crates/ctai-primitives/src/kem/ml_kem.rs#L96)). Introducing an epoch-bound, `ZeroizeOnDrop` **`ExpandedDecapsulationKey<S>`** immediately halves `FrodoKEM-1344` decap (`16.44 ms` $\rightarrow$ `~8.2 ms`), eliminates `+2.2 ms` of KeyGen from `HQC-256` decap, and cuts `ML-KEM-1024` decap (`58.9 us` $\rightarrow$ `~12–15 us`) via `libcrux_ml_kem::mlkem1024::unpacked`.
2. **Scalar 1-Way Keccak & Unblocked Matmul in `FrodoKEM-1344-SHAKE` (Zero-`unsafe` Fix Already in `Cargo.lock`):** [`frodokem.rs:220,273`](../../crates/ctai-primitives/src/kem/frodokem.rs#L220) calls scalar `libcrux_sha3::portable::shake128` 1,344 times per pass (2,688 times per decap = **43,008 scalar Keccak-$f[1600]$ permutations**), even though `libcrux-sha3 0.0.12` (already locked in CTQC with `#![forbid(unsafe_code)]`) automatically builds `libcrux_sha3::avx2::x4::incremental` on `x86_64` and `libcrux_sha3::neon::x2::incremental` on `aarch64`! Better yet, a FrodoKEM-1344 matrix row is `1344 × 2 = 2,688 B = 16 × 168 B`—an **exact multiple of the SHAKE128 rate** with zero wasted tail bytes, and `1344` is divisible by 2, 4, and 8. Pairing 4-way AVX2 (or 8-way AVX-512) SHAKE128 with **Bos et al. RWCF cache-blocked matmul** (`ePrint 2021/711`) reaches `~3.0–3.5 ms` (AVX2 1T) or `~1.75–2.1 ms` (AVX-512 1T). Breaking the **`< 1.5 ms`** barrier while remaining **100% wire-compatible with `0x0102` `FrodoKEM-1344-SHAKE`** requires one of two clean architectural mechanisms:
   - **Static-Key Public Matrix $A$ Cache (`3.45 MiB` public data per epoch key):** Eliminates all 1,344 `SHAKE128` calls on decapsulation with **zero security loss** (ISO/IEC 18033-2 §9.4 already fixes $A$ per static public key!), dropping single-threaded `FrodoKEM-1344-SHAKE` decap to **`0.38–0.55 ms`** (`~30x–43x` speedup!).
   - **4-Thread Intra-KEM Row Partitioning (`k = 0..1344` split across 4 cores):** Zero $A$-cache footprint, dropping `FrodoKEM-1344-SHAKE` decap to **`0.85–0.95 ms` (AVX2 4T)** or **`0.50–0.65 ms` (AVX-512 4T)**.
3. **Silent Non-Constant-Time Fallback + Scalar Arithmetics in `hqc-kem 0.1.0-rc.0`:** Forensic inspection of `hqc-kem-0.1.0-rc.0` revealed a **critical hidden finding**: because CTQC's root [`Cargo.toml:29`](../../Cargo.toml#L29) specifies `hqc-kem` with `default-features = false` (disabling `std`) and builds without `-C target-feature=+pclmulqdq`, `hqc-kem/src/poly.rs:244-266` silently bypasses `PCLMULQDQ` and falls back to **`acc_bgtz::base_mul_acc`**—a software 3-bit window table lookup (`u: [u64; 8]`, 128 B = 2 cache lines indexed by secret bits!) that is both **~15$\times$ slower** AND **cache-timing leaky**, compounding the known `sampling.rs:78-84,135-158` secret-indexed scatter and variable-time rejection-sampling blockers. Upgrading to constant-time **AVX2/AVX-512 + `VPCLMULQDQ` + `GFNI` + FAFFT** (Jang et al., `arXiv:2610.11107`, Oct 2026) plus **Sendrier/`Sota Voce`** constant-time fixed-weight sampling (`ePrint 2021/1631`, `2025/1299`) cuts `HQC-256` decap to **`608k–1,105k` cycles (`0.17–0.32 ms` @ 3.5 GHz)**—a **`20x–35x` speedup** with strict constant-time safety.
4. **`X448` Is the Hidden Blocker to Sub-0.5 ms `0x0101` Decap:** Measured `X448` decap in [`docs/benchmarks-v0.1.md:25`](../../docs/benchmarks-v0.1.md#L25) is **`540.8 us` (`0.541 ms`)** because `x448 0.14.0-pre.12` delegates to pure-scalar `ed448-goldilocks`. Even with a `0.18 ms` HQC-256 implementation, serial `0x0101` decap (`X448 + ML-KEM-1024 + HQC-256`) would stall at **`~0.75 ms`**. Achieving **`< 0.5 ms`** on `0x0101` therefore requires **both** (a) accelerating `X448` to `~120–180 us` via BMI2/ADX `mulx`/`adcx`/`adox` + Solinas Karatsuba (`ePrint 2015/625`, `2017/264`, TOMS 2019) or AVX-512IFMA, **and** (b) optional **parallel multi-KEM execution** (`max(t_i) + t_comb`) across server cores!

### Projected End-to-End Decapsulation Latency Roadmap (`x86_64` @ 3.5–4.0 GHz Reference Server)

| SuiteId | Profile | v0.1.1 Measured Decap | Phase 1: `ExpandedKey` + Zero-`unsafe` AVX2 `SHAKE128x4` + RWCF | Phase 2A: + AVX-512 / GFNI / BMI2-ADX `X448` + Inter-KEM Parallel | Phase 2B: + Static Own-Key $A$ Cache (`3.45 MiB`) *or* 4T Frodo Row Split | Target Met? |
|---|---|---:|---:|---:|---:|---|
| **`0x0102`** | `CTAI-Sovereign-Max-Frodo` (`X448` + `ML-KEM-1024` + `FrodoKEM-1344-SHAKE`) | **16.44 ms** | `~3.8–4.4 ms` (1T) | `~1.9–2.3 ms` (AVX-512 1T Frodo) | **`0.55–0.70 ms`** (1T w/ $A$-cache) / **`0.95–1.10 ms`** (AVX2 4T, no $A$-cache) | **YES (`< 1.5 ms`, 15$\times$–30$\times$ faster)** |
| **`0x0101`** | `CTAI-Sovereign-Max-HQC` (`X448` + `ML-KEM-1024` + `HQC-256`) | **6.23 ms** | `~1.3–1.8 ms` (Expanded + `PCLMULQDQ` + CT sampler) | **`0.32–0.46 ms`** (AVX2+GFNI + fast `X448`, parallel) / **`0.22–0.31 ms`** (AVX-512+GFNI) | **`0.22–0.35 ms`** | **YES (`< 0.5 ms`, 18$\times$–28$\times$ faster)** |
| **`0x0103`** | `CTAI-Sovereign-Balanced` (`X25519` + `ML-KEM-1024` + `HQC-256`) | **5.27 ms** | `~0.85–1.3 ms` | **`0.22–0.36 ms`** (AVX2+GFNI) / **`0.18–0.26 ms`** (AVX-512+GFNI) | **`0.18–0.26 ms`** | **YES (`< 0.4 ms`, 20$\times$–29$\times$ faster)** |
| **`0x0201`** | `CTAI-Interop-XWing` (`X25519` + `ML-KEM-768`) | **122.7 us** | `~70 us` (`ExpandedKey` + unpacked `ML-KEM-768`) | **`~35–55 us`** (parallel `X25519` + `ML-KEM-768`) | **`~25–45 us`** | **2.5$\times$–4.5$\times$ faster** |
| **`0x0301`** | `CNSA-2.0-Strict` (`ML-KEM-1024`) | **58.9 us** | **`~12–16 us`** (`MlKem1024KeyPairUnpacked`) | **`~8–11 us`** (AVX-512 NTT) | **`~8–11 us`** | **4$\times$–7$\times$ faster** |

---

## 1. Forensic Audit of CTQC v0.1.1 Hot Loops & Dependencies

Direct source inspection of CTQC's primitive adapters and locked `Cargo.lock` crates pinpoints every single cycle currently wasted on decapsulation.

### 1.1 Measured Component Latency Attribution (`docs/benchmarks-v0.1.md`)

From [`docs/benchmarks-v0.1.md`](../../docs/benchmarks-v0.1.md) (`x86_64-pc-windows-msvc`, `--release`):

| Component / Operation | Measured Time | Exact Code Root Cause |
|---|---:|---|
| `FrodoKEM-1344-SHAKE` Decap (`dudect`) | **16,247.8 us** | [`frodokem.rs:111`](../../crates/ctai-primitives/src/kem/frodokem.rs#L111) re-runs `keygen_internal(seed)` (`~8.1 ms`), then [`frodokem.rs:165`](../../crates/ctai-primitives/src/kem/frodokem.rs#L165) runs `encrypt_pke` (`~8.1 ms`). Each calls scalar `libcrux_sha3::portable::shake128` 1,344 times (`2,688` total calls = `43,008` Keccak-$f[1600]$ perms) + scalar unblocked `A*S` / `S'*A` (`28.9M` `u16` MACs). |
| `0x0101` (`X448 + ML-KEM-1024 + HQC-256`) Decap | **6,225.0 us** | `Hqc256Kem::decapsulate_from_seed` ([`hqc256.rs:65`](../../crates/ctai-primitives/src/kem/hqc256.rs#L65)) re-runs `Hqc256::generate_key_deterministic(seed)` (`~1.6–1.7 ms`), plus `dk.decapsulate(&ct)` (`~3.9 ms` including `pke_decrypt` regenerating `y` via rejection sampling at `hqc-kem/src/pke.rs:150` + 3 full `n = 57,637` polynomial multiplies using software `acc_bgtz` fallback!) + `X448` (`540.8 us`) + `ML-KEM-1024` (`58.9 us`) + `CTAI-KEM-COMB-v1` (`~15–25 us`). |
| `X448` DH-KEM Decap (`dudect`) | **540.8 us** | [`dh_kem.rs:124`](../../crates/ctai-primitives/src/kem/dh_kem.rs#L124) calls `x448::x448_unchecked` $\rightarrow$ `ed448-goldilocks 0.14.0-pre.15` (pure portable Rust scalar Montgomery ladder, zero BMI2/ADX or SIMD). **9.6$\times$ slower than `X25519` (`56.5 us`)**, despite field width being only $1.76\times$ larger ($448/255$). |
| `X25519` DH-KEM Decap (`dudect`) | **56.5 us** | `x25519-dalek 3.0.0` (uses `curve25519-dalek` scalar/u64 backend + `KMAC256` rejection). |
| `ML-KEM-1024` (`0x0301`) Decap | **58.9 us** | [`ml_kem.rs:96`](../../crates/ctai-primitives/src/kem/ml_kem.rs#L96) runs `libcrux_ml_kem::mlkem1024::generate_key_pair(*seed)` (`39.5 us`) BEFORE `decapsulate` (`~19 us`) on every call! Note `libcrux-ml-kem 0.0.12` already auto-enables AVX2 (`simd256`) on `x86_64` via `build.rs:22-31`, so `decapsulate` itself is already AVX2-accelerated, but re-running `KeyGen` + unpacking $\hat{A}, \hat{s}$ triples latency. |
| `0x0102` `MultiRecip` Anonymous Open (enrolled vs absent) | **41,895.3 us** | Sequential `decapsulate` across multiple recipient slots, each paying `16.44 ms` FrodoKEM decap! |

### 1.2 Critical Audit Discovery Inside `hqc-kem 0.1.0-rc.0`

Inspection of the locked `hqc-kem-0.1.0-rc.0` crate source revealed **three compounding issues** (one newly uncovered beyond the `SPEC.md` §3 notes):

1. **Silent Fallback to Non-Constant-Time `acc_bgtz` Lookup-Table Polynomial Multiply (`poly.rs:244-266, 280-324`):**
   - `poly.rs:245-266` gates hardware `PCLMULQDQ` on `#[cfg(all(target_arch = "x86_64", feature = "std"))]` OR `#[cfg(all(target_arch = "x86_64", not(feature = "std"), target_feature = "pclmulqdq"))]`.
   - Because CTQC's root [`Cargo.toml:29`](../../Cargo.toml#L29) configures `hqc-kem = { version = "0.1.0-rc.0", default-features = false, features = ["kgen", "ecap", "dcap"] }` (omitting `std`) and builds without `-C target-feature=+pclmulqdq`, **every `HQC-256` build in CTQC silently executes `acc_bgtz::base_mul_acc`!**
   - `acc_bgtz::base_mul_acc` builds `let mut u = [0u64; 8]` (64 bytes, spanning 1–2 cache lines depending on stack alignment) and indexes `u[w(b, off)]` using **secret 3-bit windows of operand `b`** (which is secret vector `y` or `r2`!). Even `poly.rs:241-242` warns in a comment: *"CT note for Phase 3: BGTZ tabulates 8 multiples = 128 bytes indexed by operand bits"*.
   - Furthermore, `acc_nicstr::karatsuba_acc` (`poly.rs:354-390`, implementing Dumas–Grenet 2025 `arXiv:2307.12712` Algorithm 7) recurses down to `a.len() == 1` (`901` words for HQC-256 $\rightarrow$ $3^{\lceil \log_2 901 \rceil} \approx 40,000+$ single-word base calls with scalar `overlapping_xor`!).
2. **Secret-Dependent Cache-Line Indexing in `sample_fixed_wt_mod` (`sampling.rs:78-84`):**
   - After constant-time deduplication (`sampling.rs:62-72`), the support-to-vector expansion executes `v[idx] |= 1u64 << bit;` where `idx = position >> 6` touches **1 of 901 `u64` words (113 distinct 64-byte cache lines!)** per secret support position of `r1`, `r2`, and `e`—a textbook Flush+Reload / Prime+Probe cache side channel.
3. **Variable-Time Rejection Sampling Re-Executed on Every Decapsulation (`sampling.rs:135-158`, `pke.rs:150`):**
   - `pke_decrypt` (`pke.rs:148-150`) regenerates secret `y` from `dk_pke` on every decapsulation via `sample_fixed_wt_rej`, which branches on `while count < weight` and `if val < n_rej` AND performs secret-indexed `v[idx] |= bit_mask`. Guo et al. (*"Don't Reject This"*, TCHES 2022(3) / `ePrint 2021/1485`) proved that variable-time rejection sampling inside HQC/BIKE decapsulation leaks a full key-recovery timing oracle.

---

## 2. FrodoKEM-1344 Acceleration Architecture (`16.44 ms` $\rightarrow$ `< 1.5 ms`)

### 2.1 Algorithmic Anatomy of `FrodoKEM-1344-SHAKE` (ISO/IEC 18033-2:2006/Amd 2:2026)

From the official **FrodoKEM Preliminary Standardization Proposal (`2025-09-29` revision)** ([`frodokem-iso-standard-proposal-20250929.pdf`](../papers/perf/p09/frodokem-iso-standard-proposal-20250929.pdf), Tables A.1–A.2, §8.1–8.3) and **Bos et al., CCS 2016** ([`ccs16-bos-frodo-take-off-the-ring.pdf`](../papers/perf/p09/ccs16-bos-frodo-take-off-the-ring.pdf)):

- **Parameters (`FrodoKEM-1344-SHAKE`):** $n = 1344$, $\bar{m} = \bar{n} = 8$, $q = 2^{16}$ ($D = 16$, wrap-around mod $2^{16}$ is free in `u16`!), $B = 4$, $\sigma = 1.4$ (CDF table $T_\chi$ has $d = 6$ bounds), `len_seedA = 16 B`, `len_s = 32 B`, `len_seedSE = 64 B`, `len_salt = 64 B`, `pkh = 32 B`.
- **Wire Sizes:** $|pk| = 21,520\text{ B}$, $|sk_{\text{expanded}}| = 43,088\text{ B}$ (`s [32] || seedA [16] || b [21,504] || S^T [21,504] || pkh [32]`), $|ct| = 21,696\text{ B}$, $|ss| = 32\text{ B}$.
- **Exact Operation Counts for One Spec-Compliant Decapsulation (using expanded $sk$):**
  1. `M = C - B' * S`: $(8 \times 1344) \times (1344 \times 8) = 86,016$ `u16` MACs (**0.6% of total cost**).
  2. `SampleMatrix(S', E', E'')`: `SHAKE256` (`43,136 B` = 318 perms) + `21,568` constant-time 6-bound CDF samples (**~2% of total cost**).
  3. **`Gen(seedA)` (Matrix $A$, $1344 \times 1344$ `u16` = `3,612,672 B` = `3.45 MiB`):**
     - `1,344` independent calls to `SHAKE128(u16le(row) || seedA, 2688 B)`.
     - **Crucial Geometric Alignment:** `2,688 B / 168 B (SHAKE128 rate) = 16` **EXACT** Keccak-$f[1600]$ permutations per row (zero wasted tail bytes!). Total = **`21,504` Keccak-$f[1600]$ permutations** (absorbing 18 bytes in block 0, squeezing 16 blocks).
     - `1,344` is evenly divisible by **2** (`672` NEON x2 batches), **4** (`336` AVX2 x4 batches), and **8** (`168` AVX-512 x8 batches)!
     - Accounts for **~75%–82%** of total single-pass `FrodoKEM-1344-SHAKE` decapsulation time in software (`frodokem-specification-20210604.pdf` Table 7 vs Table 6).
  4. **`B'' = S' * A + E'`:** $(8 \times 1344) \times (1344 \times 1344) = \mathbf{14,450,688}$ `u16` MACs (accounts for **~15%–20%** when $A$ uses `SHAKE128x4`, or **~65%–75%** when $A$ is cached or generated via AES-NI/VAES).
  5. `V = S' * B + E''`: $(8 \times 1344) \times (1344 \times 8) = 86,016$ `u16` MACs (**0.6%**).
  6. Constant-time `ct_eq` (`21,632 B`) + `conditional_select` (`32 B`) + `SHAKE256(ct || k_bar)` (`160` Keccak perms, **< 1%**).

### 2.2 Benchmark Literature Synthesis: Exact Cycle Counts Across ISAs & Strategies

| Implementation / Source | Platform & Clock | Variant | KeyGen (kCycles) | Encaps (kCycles) | Decaps (kCycles) | Decap Latency | Speedup vs CTQC v0.1.1 (`16.44 ms`) |
|---|---|---|---:|---:|---:|---:|---:|
| **CTQC v0.1.1** ([`frodokem.rs`](../../crates/ctai-primitives/src/kem/frodokem.rs)) | `x86_64` MSVC (`~3.5–4.0 GHz`) | `1344-SHAKE` (re-KeyGen + scalar 1x) | ~33,000* | ~30,000* | ~57,000–65,000* | **16.25 ms** (isolated) | 1.0$\times$ (baseline) |
| **FrodoKEM Spec 2021 Table 7** (plain C SHAKE) | Intel i7-6700 Skylake @ 3.4 GHz | `1344-SHAKE` (expanded `sk`, 1x C) | 30,465 | 30,626 | **30,451** | 8.96 ms (@3.4 GHz) | ~1.8$\times$–2.0$\times$ |
| **FrodoKEM Spec 2021 Table 7** (`SHAKE4x` AVX2) | Intel i7-6700 Skylake @ 3.4 GHz | `1344-SHAKE` (AVX2 4-way SHAKE) | 15,067 | 15,338 | **15,170** | 4.46 ms (@3.4 GHz) / **~3.8 ms (@4 GHz)** | **~4.3$\times$** |
| **Bos et al. (`ePrint 2021/711`, CANS 2021)** | x86-64 AVX2 (RWCF matmul + `SHAKE4x`) | `1344-SHAKE` (RWCF: ~2$\times$ matmul, 16–22% decap cut) | ~12,200–12,700 | ~12,300–12,900 | **~11,800–12,700** | **~3.0–3.2 ms (@4 GHz)** | **~5.1$\times$–5.5$\times$** |
| **AVX-512 `SHAKE128x8` + RWCF AVX-512 Matmul** *(projected from 8-way Keccak `vpternlogq`/`vprolq`)* | Intel Ice Lake / Sapphire Rapids / AMD Zen 4 @ 4.0 GHz | `1344-SHAKE` (8-way AVX-512, 1T) | ~7,200–8,400 | ~7,400–8,600 | **~7,200–8,400** | **~1.80–2.10 ms (@4 GHz)** | **~7.8$\times$–9.1$\times$** |
| **CTQC 4-Thread Row-Split `SHAKE128x4` + RWCF** *(Path B, wire-compatible `0x0102`)* | 4 physical cores @ 4.0 GHz (AVX2 / AVX-512) | `1344-SHAKE` (336 rows/core, zero $A$ cache) | ~3,400 wall | ~3,500 wall | **~3,400–3,800 wall** (AVX2) / **~2,000–2,600** (AVX-512) | **`0.85–0.95 ms`** (AVX2 4T) / **`0.50–0.65 ms`** (AVX-512 4T) | **17$\times$–32$\times$ (`< 1.5 ms`!)** |
| **CTQC Own-Key Public $A$ Cache (`3.45 MiB`) + RWCF AVX2/512** *(Path A, wire-compatible `0x0102`)* | Single core @ 4.0 GHz (L3-resident $A$) | `1344-SHAKE` (static recipient key, 0 SHAKE calls for $A$) | N/A (1-time init) | N/A | **~1,500–2,200** | **`0.38–0.55 ms` (1T!)** | **30$\times$–43$\times$ (`< 1.5 ms`!)** |
| **FrodoKEM Spec 2021 Table 6** (`AES-NI` + AVX2) | Intel i7-6700 Skylake @ 3.4 GHz | `1344-AES` *(different wire AlgId!)* | 4,779 | 5,051 | **4,849** | 1.43 ms (@3.4 GHz) / **~1.2 ms (@4 GHz)** | ~13.5$\times$ *(wire-breaking)* |
| **FrodoKEM Spec 2021 Table 9** (ARMv8 Cortex-A72) | 1.992 GHz ARM Cortex-A72 | `1344-AES` (OpenSSL NEON Crypto) vs Plain C AES vs Plain C SHAKE | 12,789 / 191,359 / 44,573 | 14,854 / 193,123 / 48,554 | **14,635** (AES-HW) / **192,458** (C AES!) / **48,449** (C SHAKE) | 7.35 ms / **96.6 ms** / 24.3 ms | Demonstrates **13$\times$–35$\times$ AES cliff without HW AES** |
| **Gazzoni Filho et al. (`ePrint 2024/195`, PQC-AMX)** | Apple M1 / M3 SoC (NEON + `FEAT_SHA3` + AMX) | FrodoKEM (AMX coprocessor vs tuned NEON) | — | — | **-21% KEM / +124% matmul** vs NEON | ~1.5–2.2 ms (`1344-SHAKE` w/ `FEAT_SHA3`+AMX) | ~7$\times$–11$\times$ |
| **Kai Li et al. (`arXiv:2601.16500`, Jan 2026)** | Xilinx UltraScale+ FPGA @ 501 MHz (13.3k LUT, 0 DSP, 14 BRAM) | `1344-SHAKE` (overlapped Keccak + 32-way mul array) | 656.6 | 664.4 | **667.3** | **1.332 ms** | 12.2$\times$ (hardware offload) |

*\*CTQC v0.1.1 cycle equivalents estimated from measured `16.25 ms` on a 3.5–4.0 GHz host.*

### 2.3 Key Algorithmic & Microarchitectural Techniques for FrodoKEM

#### A. Zero-`unsafe` 4-Way AVX2 & 2-Way NEON Batched `SHAKE128` via `libcrux-sha3 0.0.12`
Inspection of `libcrux-sha3-0.0.12/build.rs` and `src/avx2.rs` / `src/neon.rs` proves that CTQC **already ships** F\*-verified, `#![forbid(unsafe_code)]` multi-lane Keccak:
- `libcrux_sha3::avx2::x4::incremental` (automatically enabled on `x86_64` via `build.rs`):
  - `init()`, `shake128_absorb_final(&mut state, &in0, &in1, &in2, &in3)`
  - `shake128_squeeze_first_five_blocks(&mut state, &mut b0, &mut b1, &mut b2, &mut b3)` (`5 × 168 = 840 B` per lane!)
  - `shake128_squeeze_next_block(&mut state, ...)` called **11 times** (`11 × 168 = 1,848 B` per lane; `840 + 1,848 = 2,688 B` exact!).
- `libcrux_sha3::neon::x2::incremental` (automatically enabled on `aarch64` via `build.rs`): identical incremental API processing **2 rows simultaneously** (`672` batches of 2 rows).
- **Runtime Dispatch (`#![no_std]`-clean!):** Use `libcrux_platform::simd256_support()` (already in CTQC's dependency tree via `libcrux-sha3`) to dispatch `x4` AVX2 on `x86_64`, `adv_simd_support()` for `x2` NEON on `aarch64`, and clean fallback to `libcrux_sha3::portable::shake128` under `#[cfg(feature = "portable-scalar")]` or pre-AVX2 CPUs.
- **ARMv8.2+ `FEAT_SHA3` (`EOR3`, `RAX1`, `XAR`, `BCAX`):** On Apple M1–M4 and AWS Graviton 3/4, hardware SHA-3 vector instructions collapse Keccak's $\theta$, $\rho$, and $\chi$ layers from 5–7 NEON instructions to 1–2 single-cycle instructions, cutting 2-way `SHAKE128` cost by **`2.5x–3.5x`**. (Track upstream `libcrux-sha3` `FEAT_SHA3` backend or provide an isolated `#[target_feature(enable = "sha3")]` kernel for `aarch64` servers.)
- **AVX-512 `SHAKE128x8`:** Packing 8 independent Keccak states across 25 `zmm` registers (`8 × 64-bit` lanes), using `vpternlogq` (`_mm512_ternarylogic_epi64`) for 3-input $\theta$/$\chi$ XOR-AND-NOT and `vprolq` (`_mm512_rol_epi64`) for single-instruction $\rho$ rotations, processes `1,344 / 8 = 168` batches—nearly halving Keccak cycles vs AVX2 `x4` on Ice Lake, Sapphire Rapids, and AMD Zen 4/5!

#### B. Bos et al. RWCF Cache-Blocked Matrix Multiplication (`ePrint 2021/711`) & Fused 4-Row Accumulation
In CTQC's current [`frodokem.rs:270-287`](../../crates/ctai-primitives/src/kem/frodokem.rs#L270-L287), `B' += S' * A` loads one row `k` of `A` (`2,688 B`) and loops over all `8` rows of `B'` (`21,504 B`) one scalar element at a time, generating `28.9 MB` of L1d traffic and failing to maximize vector ALU throughput.

**Fused 4-Row Tile-Accumulated Kernel (Zero-`unsafe` Auto-Vectorizable in Rust):**
1. Generate **4 consecutive rows** of `A` (`a_rows: [[u16; 1344]; 4]`, `10.75 KiB`, fits cleanly in L1d) via one `SHAKE128x4` batch—or better yet, **stream per `168 B` (`84` `u16` columns) squeeze block** so the 4-row working buffer is only `4 × 168 B = 672 B`!
2. Process `B'` in fixed **`16`-`u16` (`256`-bit AVX2) or `32`-`u16` (`512`-bit AVX-512) column chunks** (`84` columns = `5 × 16 + 4`, or `5` squeeze blocks = `420` columns, or full `2,688 B` = `84 × 16` exact!). Notice **`1344 / 16 = 84` exact AVX2 registers** and **`1344 / 32 = 42` exact AVX-512 registers**!
3. For each column tile `c` (`[u16; 16]`), keep `8` accumulators (`acc0..acc7`, corresponding to rows `m = 0..8` of `B'`) live in registers across all `4` rows `r = 0..4` of `A` (`acc_m[j] += s_prime[m][k+r] * a_row[r][j]`).
4. This cuts L1d loads/stores of `B'` by **`4x`** (or **`8x`** with AVX-512 `x8`), eliminates the `.get(k).copied().unwrap_or(0)` check via `as_chunks::<16>()`, and causes LLVM (`opt-level = 3`) to emit dense **`vpbroadcastw` + `vpmullw` + `vpaddw`** (or `mla.8h` on AArch64) with **zero `unsafe` code** (as experimentally confirmed in `frodokem-specification-20210604.pdf` §3.2.1: compiler-vectorized Frodo matmul matches hand-written AVX2 intrinsics within `< 0.5%`!).
5. **Strassen Batching (`ePrint 2021/711`):** Bos et al. proved that Strassen's algorithm loses to RWCF for a single KEM call ($\bar{n} = 8$ is too skinny), but beats RWCF when **batching $\ge 8$–$19$ independent FrodoKEM operations** under the same matrix $A$ (e.g., high-volume server decapsulation queues under one epoch key!).

#### C. Breaking `< 1.5 ms` for `0x0102` `FrodoKEM-1344-SHAKE`: Honest Quantitative Comparison of the Four Paths

A critical engineering reality check: **single-threaded `FrodoKEM-1344-SHAKE` without caching $A$ has a hard floor of `21,504` Keccak-$f[1600]$ permutations.** On AVX2 (`4` perms/call = `5,376` batched perms × `~2,000–2,400` cycles/batch $\approx 11–13\text{M}$ cycles), single-core execution cannot fall below `~2.8–3.5 ms` at 4 GHz; even AVX-512 `x8` (`2,688` batched perms) floors around `~1.75–2.1 ms`. Therefore, hitting **`< 1.5 ms`** on `0x0102` requires choosing among four rigorously quantified paths:

| Path | Wire-Compatible with Frozen `0x0102`? | Security / Threat-Model Impact | RAM Overhead | Projected `0x0102` Decap @ 4 GHz | Engineering Verdict for CTQC |
|---|---|---|---|---:|---|
| **Path A: Static Own-Key Public Matrix $A$ Cache** (opt-in inside `ExpandedDecapsulationKey`) | **100% Yes** | **ZERO security relaxation!** Per ISO/IEC 18033-2 §9.4 (`FrodoKEM_standard_proposal_20250929.pdf` p. 9), *every encapsulation to a fixed public key already uses that key's fixed $A$*. Caching a recipient's own public $A$ does NOT share $A$ across keys, adds zero "all-for-the-price-of-one" risk, and $A$ is **public** (no secret zeroization needed). | **`3.45 MiB`** per active epoch key (fits in server L3 cache!) | **`0.55–0.70 ms`** (1T AVX2/AVX-512) | **PRIMARY RECOMMENDATION for Server / Long-Lived Recipient Decapsulation (`Env Open`, RPC servers, `MultiRecip`)** |
| **Path B: 4-Thread Intra-KEM Row Partitioning** (`k = 0..1344` split across 4 cores, `336` rows/thread) | **100% Yes** | **ZERO security relaxation** (fresh $A$ regenerated per call; every worker enters `DitGuard::enter()`). | `~44 KiB` (4 × 11 KiB stack scratch) | **`0.95–1.10 ms`** (AVX2 4T) / **`0.60–0.75 ms`** (AVX-512 4T) | **PRIMARY RECOMMENDATION for Stateless / Low-RAM / Ephemeral-Key Multi-Core Decapsulation** |
| **Path C: `FrodoKEM-1344-AES` (`AES-NI` / `VAES`)** | **NO** (requires new `AlgId` + `SuiteId`!) | Relies on AES-128 ideal-cipher model; **catastrophic 28$\times$–35$\times$ slowdown** on CPUs without AES-NI / ARMv8-AES (`frodokem-specification-20210604.pdf` §3.2.1 & Table 9: `192.5M` cycles on Cortex-A72 plain C AES vs `48.4M` plain C SHAKE!). | `~43 KiB` | `~1.15–1.35 ms` (AES-NI) / `~0.75–0.90 ms` (VAES) | **REJECT for `0x0102`** (breaks frozen wire format & portable/embedded/WASM parity). Document only for optional future HW-AES-only profile. |
| **Path D: FPGA / ASIC Hardware Offload** (`arXiv:2601.16500`) | **100% Yes** | Dedicated hardware crypto-processor (`13.3k` LUTs, `14` BRAMs on UltraScale+ @ 501 MHz). | On-chip BRAM | **`1.33 ms`** (hardware) | Relevant for HSM / SmartNIC / appliance offload deployments. |

**Why Path A (`3.45 MiB` Own-Key Public $A$ Cache) + Path B (4T Row Split Fallback) Wins Decisively:**
- Notice the distinction between ISO/IEC 18033-2 §10.2 ("reusing $A$ across *different* ephemeral keypairs", which introduces a bounded all-for-the-price-of-one tradeoff) vs. **Path A (caching $A$ for a recipient's *own* static epoch keypair)**: in CTQC's envelope & server decapsulation model, `seed_a` is *already fixed* for the entire `key_epoch`! Storing `A` in RWCF tile layout (`1,344 × 1,344` `u16` = `3,612,672 B`) inside an opt-in `ExpandedDecapsulationKey::with_cached_frodo_a()` turns decapsulation into a pure L3-bandwidth-bound `S' * A` matmul (`3.45 MiB / 60 GB/s ≈ 58 us` memory read + `~450k–900k` AVX2/AVX-512 cycles = **`~0.38–0.55 ms` single-threaded**!), leaving `MultiRecip` anonymous open and high-QPS envelope servers **30$\times$–43$\times$ faster** with **zero protocol or wire change**!

---

## 3. HQC-256 Acceleration & Constant-Time Remediation (`6.23 ms` $\rightarrow$ `< 0.5 ms`)

### 3.1 Parameters & Performance Anatomy of `HQC-256` (`HQC-5`, FIPS 207 / v5.0–v5.1)

From [`hqc-specifications-v5.1.pdf`](../papers/hqc-specifications-v5.1.pdf) (Tables 8–11) and `hqc-kem-0.1.0-rc.0/src/params.rs`:
- **Ring:** $\mathcal{R} = \mathbb{F}_2[X] / (X^n - 1)$ with $n = 57,637$ (`901` `u64` words = `7,205 B`).
- **Concatenated Code:** Outer shortened Reed–Solomon $\text{RS}(n_1=90, k=32, \delta=29)$ over $\mathbb{F}_{2^8}$ ($x^8+x^4+x^3+x^2+1$, `0x11D`), inner duplicated Reed–Muller $\text{RM}(1,7)$ ($n_2 = 640 = 5 \times 128$ bits, multiplicity `5`).
- **Fixed Hamming Weights:** $\omega = 131$ (v5.0.0) / $132$ (v5.1), $\omega_r = \omega_e = 149$ (v5.0.0) / $150$ (v5.1); DFR $< 2^{-256}$. *(Note: CTQC's `0x0101` pins v5.0.0 KATs via `hqc-kem 0.1.0-rc.0`, while finalized FIPS 207 is earmarked for `0x0111`.)*
- **Per-Decapsulation Work (with expanded `dk`, no re-KeyGen):**
  1. `u * y` mod $X^n - 1$ (`1` polynomial multiplication in $\mathcal{R}$).
  2. `RM(1,7)` decode (`90` blocks $\times$ `5` repetitions, 7-stage Fast Hadamard Transform + peak search).
  3. `RS(90, 32)` decode ($\delta = 29$: syndromes, Berlekamp–Massey ELP, root-finding, $z$-poly, Forney error values).
  4. Re-encryption FO check: `SHA3-512` oracle $G$, `SHAKE256` expansion of `h` (unless cached in `ExpandedDecapsulationKey`!), `3` fixed-weight vector samplings (`r2, e, r1`), `2` polynomial multiplications sharing `r2` (`h * r2` and `s * r2` $\rightarrow$ **`vect_mul2x`**!), `RS`+`RM` re-encode, `SHA3-256` rejection oracle $J$, constant-time `ct_eq` + select.

### 3.2 Mandatory Constant-Time Fixed-Weight Sampling Remediation

Before (or alongside) SIMD acceleration, CTQC MUST eliminate the two timing/cache side channels audited in `hqc-kem 0.1.0-rc.0`:

1. **Why Rejection Sampling Fails (`Guo et al., TCHES 2022(3) / ePrint 2021/1485`):**
   - Any variable iteration count in `sample_fixed_wt_rej` (or rejection loops inside decapsulation) leaks the number of collisions/rejections on re-encryption or secret `y` regeneration, enabling chosen-ciphertext key recovery.
   - **Fix 1 (Architectural):** Cache the expanded secret vector `y` (or its constant-time bit/support representation) inside `ExpandedDecapsulationKey`, **completely eliminating** `sample_fixed_wt_rej` from `pke_decrypt` (`pke.rs:150`).
   - **Fix 2 (Algorithmic — Sendrier `ePrint 2021/1631` & Schöffel et al. `arXiv:2309.16493`):** Replace rejection sampling with **Sendrier's constant-time modified Fisher–Yates sampling** (`sample_fixed_wt_mod`, already used in HQC v5 encrypt): draw exactly $\omega$ 32-bit words from `SHAKE256`, compute $p_i = i + \lfloor u_i \cdot (n - i) / 2^{32} \rfloor$ via constant-time widening multiply (zero division!), and deduplicate in $O(\omega^2)$ constant-time comparisons (`pos[i] = found ? i : pos[i]`). Statistical distance from uniform is bounded so security loss is negligible ($< 2^{-128}$ / $< 2^{-256}$).
   - **Fix 3 (2025/2026 State of the Art — *Sota Voce*, Gazzoni Filho et al., `ePrint 2025/1299`, TCHES 2026(1)):** Replaces naive $O(\omega^2)$ support deduplication and $O(\omega \cdot \lceil n/64 \rceil)$ support-to-vector expansion with constant-time low-noise algorithms, accelerating support mapping by **up to `2.5x`**, support-to-vector expansion by **up to `3.6x`**, and overall HQC KeyGen / Encap / Decap by **`1.55x` / `1.45x` / `1.21x`** with zero statistical bias penalty!
2. **Eliminating Secret-Indexed Scatter (`sampling.rs:78-84`) via SIMD Masked Support Expansion (`Jang et al., arXiv:2610.11107` §V.C.2):**
   - Never execute `v[pos >> 6] |= 1u64 << (pos & 63)`!
   - Instead, precompute `(word_idx[j] = pos[j] >> 6, bit_mask[j] = 1u64 << (pos[j] & 63))` for $j \in [0, \omega)$, then iterate linearly over **all** `901` output words of `v`:
     - **AVX2 (4 words/iter):** Broadcast `word_idx[j]` into `ymm`, compare with `[w, w+1, w+2, w+3]` via `_mm256_cmpeq_epi64`, AND with broadcasted `bit_mask[j]`, OR into the 4 output words. Cost at `HQC-5` (`Table V`, `arXiv:2610.11107`): **`35,607` cycles** (`~10–15 us`!).
     - **AVX-512 (8 words/iter):** Use `_mm512_cmpeq_epi64_mask` + `_mm512_mask_or_epi64` across 8 words simultaneously. Cost at `HQC-5` (`Table V`): **`22,490` cycles** (`~6.4–9.4 us` — **36.8% faster than AVX2**, 100% cache-access-uniform!).
     - **ARM NEON (2 words/iter):** `vceqq_u64` + `vandq_u64` + `vorrq_u64`, 100% constant-time.

### 3.3 High-Speed Constant-Time Binary Polynomial Multiplication ($\mathbb{F}_2[X]/(X^{57637}-1)$)

Binary polynomial multiplication over $\mathbb{F}_2[X]$ is HQC's #1 compute kernel (3 calls per decapsulation: `u*y`, `h*r2`, `s*r2`).

| Implementation / Algorithm | ISA / Instructions | `HQC-5` Single Mul Cycles | Key Technique |
|---|---|---:|---|
| `hqc-kem 0.1.0-rc.0` (`no_std` default in CTQC) | Scalar (`acc_bgtz` 3-bit LUT + Dumas–Grenet `arXiv:2307.12712` Karatsuba down to `1` word) | ~2,500,000–3,500,000* | **NOT constant-time** (`u[w(b)]` cache lookup) + scalar recursion overhead |
| **HQC Official AVX2** (`hqc-specifications-v5.1.pdf`) | AVX2 + `PCLMULQDQ` (`128`-bit) | ~260,000–310,000 | Fixed Toom-Cook-3 + Karatsuba + 256-bit `PCLMULQDQ` base |
| **Robert & Véron (`arXiv:2201.10473`, JCE)** | AVX-512 + `VPCLMULQDQ` (`512`-bit) | **110,066** (Tiger Lake) | 4-way parallel 64$\times$64 carry-less multiply (`_mm512_clmulepi64_epi128`), 256-bit SB kernel uses only **19 instructions** (4 `VPCLMULQDQ`) vs **56 instructions** (9 `PCLMULQDQ`) in AVX2 (`Table 13`) |
| **Jang et al. (`arXiv:2610.11107`, Oct 2026) — TC/Karat** | AVX-512 + `VPCLMULQDQ` (`GFmulOpt`) | **94,539** (Tiger Lake) | Automated branch-free Toom-Cook / Karatsuba decomposition tree over Robert–Véron 512-bit base (**-14.1%** vs Robert–Véron, **-24.0%** vs Cabral et al.) |
| **Jang et al. (`arXiv:2610.11107`, Oct 2026) — FAFFT** | AVX-512 + `GFNI` (`vgf2p8mulb`) | **90,627** (Tiger Lake) | **Frobenius Additive FFT (FAFFT)** over $\mathbb{F}_{2^{16}}$ with precomputed twiddle tables & zero-padded region skipping (`7,205 B` active inside `8,192 B` FFT core) — **beats TC/Karat by 4.1% at `HQC-5`!** |
| **Shared-Operand `vect_mul2x`** (Cabral et al. / Jang et al.) | AVX-512 + `VPCLMULQDQ` | **181,096** (for **both** `h*r2` & `s*r2`) | Reuses forward decomposition/transform of `r2` across both encryption products! |
| **ARMv8 NEON + `PMULL`** (`GFmulOpt`, Jang et al. [15]) | AArch64 `vmull_p64` (`FEAT_PMULL`) | ~220,000–320,000 | Branch-free Toom-Cook/Karatsuba with 64$\times$64 polynomial multiply (`pmull`/`pmull2`), 100% constant-time |

### 3.4 AVX2, AVX-512 & GFNI Reed-Muller and Reed-Solomon Decoding (`arXiv:2610.11107`, Table IV)

In `hqc-kem 0.1.0-rc.0`, both `reed_muller.rs` and `reed_solomon.rs` execute pure scalar loops (with bit-by-bit 8-iteration `gf_mul` in `gf256.rs:44-52`). Even compared against the official HQC AVX2 C implementation, **Jang et al. (`arXiv:2610.11107`, Table IV, Intel Tiger Lake i5-1135G7 @ 2.4 GHz)** achieved staggering speedups while keeping 100% constant-time execution:

| HQC-5 Decoding Kernel | HQC Official AVX2 (`[3]`) | Jang et al. AVX2+GFNI (`arXiv:2610.11107`) | Jang et al. AVX-512+GFNI (`arXiv:2610.11107`) | Speedup vs Official AVX2 | Core Optimization Mechanism |
|---|---:|---:|---:|---:|---|
| **`reed_muller_decode` (Total clean)** | 137,703 | **30,431** | **22,403** | **4.5$\times$ (AVX2) / 6.1$\times$ (AVX-512)** | `vpmovm2w` + `vpaddw` (`expand_and_sum`: `108.3k` $\rightarrow$ `4.3k`–`6.5k`), unrolled 7-stage FHT (`_mm512_mask_blend_epi16`), **horizontal vector max-reduction** replacing binary search in `find_peaks` (`27.0k` $\rightarrow$ `15.5k`) + `_mm256_permutexvar_epi16` (no secret scalar indexing!). |
| **`reed_solomon_decode` (Total clean)** | 169,708 | **19,075** | **9,654** | **8.9$\times$ (AVX2+GFNI) / 17.6$\times$ (AVX-512+GFNI)** | Isomorphism `vgf2p8affineqb` $\mathbb{F}_{2^8}^{\text{RS}} \leftrightarrow \mathbb{F}_{2^8}^{\text{AES}}$, 32/64-lane packed `vgf2p8mulb` & `vgf2p8affineinvqb` across all 5 RS phases; **64-lane parallel Chien search** via Horner evaluation replaces additive FFT (`compute_roots`: `18,195` $\rightarrow$ **`877` cycles**, **20.7$\times$ faster!**); Forney `err_values`: `76,508` $\rightarrow$ **`1,804` cycles** (**42.4$\times$ faster!**). |
| **SHA3-512 Oracles `G` + `I`** (`Table V`) | ~4,468 (scalar) | — | **2,648** (`1,734` + `914`) | **1.69$\times$** | 5-`zmm` register Keccak-$f[1600]$ (`vpternlogq`, `vprolq`, `vpermq`). |

### 3.5 End-to-End `HQC-256` (`HQC-5`) Cycle & Latency Summary

| Implementation (All Constant-Time Except Row 1) | Platform | KeyGen (cycles) | Encap (cycles) | Decap (cycles) | Decap @ 2.4 GHz | Decap @ 3.5 GHz | Speedup vs CTQC (`~5.6 ms` HQC share) |
|---|---|---:|---:|---:|---:|---:|---:|
| **CTQC v0.1.1 (`hqc-kem 0.1.0-rc.0`, re-KeyGen + `acc_bgtz`)** | x86-64 MSVC | ~1,650 us | ~3,250 us | ~5,620 us (HQC portion) | — | **5.62 ms** | 1.0$\times$ *(non-CT blockers!)* |
| **HQC v5.1 Reference C** (`hqc-specifications-v5.1.pdf` Table 10) | i7-11850H @ 2.5 GHz | 37,468,000 | 74,080,000 | 148,929,000 | 62.1 ms | 42.6 ms | 0.13$\times$ |
| **HQC v5.1 Official AVX2** (`hqc-specifications-v5.1.pdf` Table 11) | i7-11850H @ 2.5 GHz | 355,000 | 712,000 | **1,624,000** | 0.677 ms | **0.464 ms** | **12.1$\times$** |
| **Jang et al. AVX2 + GFNI + FAFFT** (`arXiv:2610.11107` Table VI) | i5-1135G7 @ 2.4 GHz | — | — | **1,105,270** | 0.461 ms | **0.316 ms** | **17.8$\times$** |
| **Jang et al. AVX-512 + `VPCLMULQDQ` (TC/Karat + GFNI)** (`Table VII`) | i5-1135G7 @ 2.4 GHz | 204,420 | 395,605 | **647,488** | 0.270 ms | **0.185 ms** | **30.4$\times$** |
| **Jang et al. AVX-512 + FAFFT + GFNI** (`Table VII`) | i5-1135G7 @ 2.4 GHz | **194,107** | **369,206** | **607,767** | **0.253 ms** | **0.174 ms** | **32.3$\times$** |
| **+ `Sota Voce` CT Sampler (`ePrint 2025/1299`) + Cached Public `h`** | Projected @ 3.5 GHz | ~130,000 | ~260,000 | **~480,000–520,000** | ~0.21 ms | **~0.14–0.15 ms** | **~38$\times$** |

**Bonus Optimization for Static-Key HQC-256 Decapsulation:** Just as caching FrodoKEM's own-key matrix $A$ saves `SHAKE128`, caching the recipient's expanded public polynomial `h` (`7,208 B` = `7 KiB`!) and secret polynomial `y` (`7,208 B`) plus `H(ek)` (`32 B`) inside `ExpandedDecapsulationKey` saves **`shake256_512(h)`**, **`sample_fixed_wt_rej(y)`**, and **`H(ek)`** on every decapsulation—for a mere **14.4 KiB** of RAM!

---

## 4. ML-KEM-1024/768 & X448/X25519 High-Speed SIMD Acceleration

### 4.1 ML-KEM-1024 & ML-KEM-768: NTT Arithmetic, AVX-512, NEON, Plantard & `libcrux`

| Research Milestone / Backend | Target ISA | Core Algorithmic Technique | Quantitative Benchmark (`ML-KEM-768` / `ML-KEM-1024`) | Relevance to CTQC |
|---|---|---|---|---|
| **Seiler (`ePrint 2018/039`)** | x86-64 **AVX2** | Signed 16-bit Montgomery reduction entirely in integer AVX2 (`vpmullw`/`vpmulhw`), eliminating FP NTT & doubling throughput. | **6.3$\times$** Kyber polynomial mul speedup on Skylake; `ML-KEM-1024` AVX2 baseline (`Table 2`, `arXiv:2404.13544`): KG `40.0k`, Enc `41.2k`, Dec **`44.5k` cycles** (`~11–13 us`). | Already powers `libcrux-ml-kem 0.0.12` AVX2 backend! |
| **Zheng et al. (`arXiv:2404.13544`, 2024)** | x86-64 **AVX-512** (Sapphire Rapids) | 32-lane `zmm` signed Montgomery/Barrett NTT (`vpmulhw` over 32 `i16` lanes), AVX-512 CBD & rejection sampling, plus **8-way batch KeyGen**. | `ML-KEM-1024` AVX-512 (`Table 2`): KG **`25,216`** (`1.59x`), Enc **`25,062`** (`1.64x`), Dec **`28,834` cycles** (`1.54x` vs AVX2; **`7.2 us` @ 4 GHz**!); Batch KG **`7,394` cycles/key** (**3.5$\times$–4.9$\times$**!). | High-throughput AVX-512 upgrade path; notes `IND-1-CCA` (TRH) cuts decap 3.04$\times$ (`11.2k` cycles) for strictly ephemeral keys, though CTQC retains full FIPS 203 FO IND-CCA2. |
| **Becker et al. (*Neon NTT*, TCHES 2022(1) / `ePrint 2021/986`)** | **ARMv8-A NEON** (Cortex-A72, Apple M1) | **Barrett multiplication** (`sqrdmulh` + `mls` for 1-known-factor twiddles), **asymmetric multiplication** (caching $\hat{s}_{2i+1}\zeta$ for incomplete NTT mat-vec), interleaved multi-stage butterflies. | **1.7$\times$** (Cortex-A72) and **2.1$\times$** (Apple M1) faster Kyber matrix-vector product over prior state of the art. | Blueprint for CTQC `aarch64` builds (`libcrux-ml-kem` NEON `simd128` backend). |
| **Huang et al. (*Improved Plantard*, TCHES 2022(4) `ePrint 2022/956` & IEEE TIFS 2024 `arXiv:2309.00440`)** | 32-bit **ARM Cortex-M3/M4** & **RISC-V** (`#![no_std]`) | Signed Plantard modular reduction uses product $ab$ only **once** (vs twice in Montgomery); enlarged input range **$a \in [-137q, 230q]$** (`2.14x` wider than TCHES 2022!) eliminates intermediate reductions; `polyvec_half` cuts stack **23.5%–28.3%**. | Cortex-M3 NTT **-26.2%**, INTT **-34.1%**; RISC-V SiFive E310 NTT **-34.8%**, INTT **-57.0%** (`Table I`, `arXiv:2309.00440`); Kyber1024 on PQRISCV **-27.0% to -31.4%** cycles at **27%–52%** of prior stack! | Directly relevant to CTQC's `#![no_std]` `thumbv7em-none-eabihf` / RISC-V Gate 1 embedded target! |
| **CTQC Immediate Win: `libcrux_ml_kem::mlkem1024::unpacked`** | `x86_64` AVX2 & `aarch64` NEON (`#![forbid(unsafe_code)]` via `hax`+`F*`) | Caches `MlKem1024KeyPairUnpacked` (pre-expanded $\hat{A}$ and NTT-form $\hat{s}$ in `ExpandedDecapsulationKey`) instead of re-running `generate_key_pair(*seed)` on every decap ([`ml_kem.rs:96`](../../crates/ctai-primitives/src/kem/ml_kem.rs#L96)). | Cuts `0x0301` (`ML-KEM-1024`) decap from **`58.9 us` $\rightarrow$ `~12–16 us`** (**4$\times$–5$\times$ speedup** with zero new dependencies & preserving F\* formal proofs!). | **Phase 1 immediate win**—100% formally verified via `hax` + `F*`! |

### 4.2 X448 & X25519: Breaking the `540.8 us` Classical Bottleneck in `0x0101` / `0x0102`

In `0x0101` (`X448 + ML-KEM-1024 + HQC-256`), CTQC's current `X448` decap takes **`540.8 us`** ([`docs/benchmarks-v0.1.md:25`](../../docs/benchmarks-v0.1.md#L25))—**exceeding the entire `0.5 ms` budget for `0x0101` all by itself!**

#### Why `ed448-goldilocks 0.14.0-pre.15` Takes `540.8 us` & How to Cut It 3$\times$–5$\times$:
1. **Goldilocks Solinas Prime Structure (`Mike Hamburg, ePrint 2015/625`):**
   - Curve448 operates over $p = 2^{448} - 2^{224} - 1 = \phi^2 - \phi - 1$ where $\phi = 2^{224}$.
   - Splitting each field element into two 224-bit halves $(a_0 + a_1 \phi)$ enables **1-level Karatsuba multiplication** using only **3** 224$\times$224 multiplications instead of 4, with reduction $\phi^2 \equiv \phi + 1$ costing only cheap additions!
   - Using an **8-limb radix-$2^{56}$** representation on 64-bit CPUs (`8 × 56 = 448` bits, 8 headroom bits per limb for lazy carry propagation) OR **9-limb radix-$2^{51/50}$** for AVX-512IFMA (`9 × 52 = 468` bits fits `vpmadd52luq`/`vpmadd52huq` directly!).
2. **BMI2/ADX Scalar Assembly & Precomputed Ladders (`Oliveira, López, Hışıl, Faz-Hernández, Rodríguez-Henríquez, ePrint 2017/264`; `Faz-Hernández et al., ACM TOMS 2019`, `fld-ecc-vec`):**
   - On x86-64 Haswell/Skylake/Ice Lake/Zen 2+, dual-carry-chain **`MULX` + `ADCX` + `ADOX`** (BMI2 + ADX) schedules independent 64$\times$64$\rightarrow$128-bit Karatsuba partial products without flag stalls, reducing variable-base **`X448` Montgomery ladder** to **`~420k–550k` cycles (`110–150 us` @ 3.8 GHz)**—a **`3.6x–4.9x` speedup** over `ed448-goldilocks`'s `540.8 us`!
   - For **fixed-base keygen / encapsulation ephemeral public key** (`x448(ephem_seed, X448_BASEPOINT_BYTES)` at [`dh_kem.rs:110`](../../crates/ctai-primitives/src/kem/dh_kem.rs#L110)), precomputed constant-time comb/window tables (`ePrint 2017/264`) cut base-point scalar multiplication by an additional **3$\times$–4$\times$** (`~130k–180k` cycles = `~35–48 us`!), halving `X448` encapsulation latency!
3. **AVX2 & AVX-512IFMA Vectorization (`Drucker & Gueron, ePrint 2018/335`; `Cheng et al., SAC 2020`; `Zhang et al., ENG25519, USENIX Security 2024`):**
   - **Single-Operation Latency (1$\times$4 / 1$\times$2 Intra-Ladder Vectorization):** The Montgomery ladder step executes 4 independent field multiplications/squarings in parallel across $(X_2, Z_2, X_3, Z_3)$. In [`usenix24-zhang-eng25519-avx512ifma.pdf`](../papers/perf/p09/usenix24-zhang-eng25519-avx512ifma.pdf) (Table 2, Ice Lake Xeon 8369B):
     - `X25519-Derive` drops from `90,849` cycles (OpenSSL x86-64) $\rightarrow$ `71,454` (Faz-Hernández AVX2) $\rightarrow$ `64,832` (Nath AVX2) $\rightarrow$ **`61,867` cycles** (Hışıl AVX-512F, **`~15.5 us` @ 4 GHz**).
     - `X25519-KeyGen` (8$\times$1-way AVX-512IFMA batched) reaches **`7,560` amortized cycles/keypair** (`60,479 / 8` — **12.01$\times$ faster than OpenSSL**!).
     - Applying the exact same 2$\times$2 / 1$\times$4 Montgomery-ladder lane mapping with **9-limb radix-$2^{50/51}$ `vpmadd52luq`/`vpmadd52huq` (`AVX-512IFMA`, `ePrint 2018/335`)** to `X448` pushes variable-base `X448` decap down to **`~320k–420k` cycles (`85–115 us` @ 3.8 GHz)**, and 8-way batched `X448` throughput on high-load servers to `< 50 us/op`!
   - **Hardware Reference Point (`Banerjee & Banerjee, arXiv:2504.04731`, 2025):** A unified 28 nm ASIC Montgomery ladder accelerator (4$\times$ 256-bit 2-level Karatsuba multipliers + unified pseudo-Mersenne/Solinas reduction + randomized projective coordinates for DPA resistance) executes `Curve25519` in **`10.38 us`** (`1,038` cycles @ 100 MHz) and `Curve448` in **`54.01 us`** (`5,401` cycles @ 100 MHz, `3.73 uJ`).

#### Critical Microarchitectural Warning from `ENG25519` (USENIX Security 2024, §4.2): The AVX2/AVX-512 Cold-Start Trap!
Zhang et al. ([`usenix24-zhang-eng25519-avx512ifma.pdf`](../papers/perf/p09/usenix24-zhang-eng25519-avx512ifma.pdf), §4.2, Table 6, pp. 6390–6391) uncovered a **crucial real-world production pitfall** never previously reported in cryptographic benchmarks:
- On Intel x86 CPUs, if upper 256-bit/512-bit vector units remain idle for **`~675 us`**, hardware power-gates them into a low-power state.
- The next AVX2/AVX-512 cryptographic call triggers a **`~14 us` (`56,000` cycles @ 4 GHz) warm-up phase** during which vector throughput degrades by **`4.5x`**! In realistic DoT/TLS server traffic (`Table 6`), cold-start inflated `X25519-KeyGen` by **`3.8x`** (`7,560` $\rightarrow$ `28,450` cycles) and `X25519-Derive` by **`1.6x`** (`61,867` $\rightarrow$ `97,789` cycles).
- **Direct Impact on CTQC:**
  1. For `0x0201` (`X-Wing`, `~50 us`) and `0x0301` (`ML-KEM-1024`, `~14 us`), a `14 us` cold-start penalty can distort sporadic latency by **+30%–100%** AND inject bimodal variance into `Gate 4` (`dudect_suite`) if warmup/interleaving is poorly controlled!
  2. For medium-load CTQC servers (`60k–120k ops/min`), adopting `ENG25519`'s **heuristic warm-up policy** (a lightweight vector op every `500 us` ONLY under medium load; disabled at high load where traffic keeps units warm and at low load to preserve power) eliminates cold-start latency spikes cleanly—and **does not increase net energy** because faster vector execution finishes 30%–184% sooner (`ENG25519` §4.2, p. 6391).

---

## 5. Parallel Multi-KEM & Intra-KEM Execution Architecture

### 5.1 Mathematical Latency Model

In [`crates/ctai-combiners/src/kem_combiner.rs:215-219, 299-310`](../../crates/ctai-combiners/src/kem_combiner.rs#L299-L310), CTQC currently executes the three hybrid KEM components **strictly sequentially**:

$$T_{\text{serial}} = t_{\text{ECC}} + t_{\text{ML-KEM}} + t_{\text{Alt-PQC}} + t_{\text{comb}}$$

Because the three components in `0x0101` (`X448`, `ML-KEM-1024`, `HQC-256`) and `0x0102` (`X448`, `ML-KEM-1024`, `FrodoKEM-1344-SHAKE`) have **zero inter-component data dependencies** prior to the Stage-1 `CTAI-KEM-COMB-v1` `KMAC256` split-key combiner (`kem_combiner.rs:314`), running them concurrently across cores reduces wall-clock latency to:

$$T_{\text{par-inter}} = \max\!\left(t_{\text{ECC}},\; t_{\text{ML-KEM}},\; t_{\text{Alt-PQC}}\right) + t_{\text{comb}} + t_{\text{sync}}$$

where $t_{\text{sync}} \approx 3\text{–}10\;\mu\text{s}$ using a persistent pre-warmed worker pool (e.g., `rayon::join` / lock-free spin-assisted thread pool; avoid per-call OS `std::thread::spawn` which costs `25–60 us` on Windows/Linux!).

**Two-Level Parallelism Matrix (Server CPUs @ 3.5–4.0 GHz):**

| Suite | Component Breakdown (Optimized Expanded Keys) | Serial Sum $T_{\text{serial}}$ | Inter-KEM Parallel ($T_{\text{par-inter}}$, 3 threads) | Hybrid Inter + 4T Frodo Row-Split (5–6 threads, **no $A$ cache**) | Inter-KEM Parallel + Own-Key $A$ Cache (3 threads) |
|---|---|---:|---:|---:|---:|
| **`0x0101` (`HQC-256`, AVX2+GFNI)** | `X448` (`140 us` BMI2/ADX) + `ML-KEM-1024` (`14 us`) + `HQC-256` (`316 us`) + `comb` (`18 us`) | `488 us` (`0.49 ms`) | **`340 us` (`0.34 ms`)** | N/A | N/A |
| **`0x0101` (`HQC-256`, AVX-512+GFNI)** | `X448` (`115 us` IFMA/ADX) + `ML-KEM-1024` (`8 us`) + `HQC-256` (`174 us`) + `comb` (`15 us`) | `312 us` (`0.31 ms`) | **`195 us` (`0.20 ms`)** | N/A | N/A |
| **`0x0101` (`HQC-256`, keeping current `ed448-goldilocks` `X448`!)** | `X448` (`541 us`!) + `ML-KEM-1024` (`14 us`) + `HQC-256` (`174 us`) + `comb` (`18 us`) | `747 us` (`0.75 ms` — **misses `< 0.5 ms`!**) | `565 us` (`0.57 ms` — **still misses `< 0.5 ms`!**) | Proves why **`X448` acceleration is mandatory** for `0x0101 < 0.5 ms`! | — |
| **`0x0102` (`Frodo-1344-SHAKE`, AVX2)** | `X448` (`140 us`) + `ML-KEM-1024` (`14 us`) + `Frodo` (`3,200 us` 1T / `880 us` 4T / `480 us` $A$-cache) + `comb` (`22 us`) | `3.38 ms` (1T) / `0.66 ms` ($A$-cache) | `3.23 ms` (1T Frodo dominates) | **`0.91 ms`** (**`< 1.5 ms`**, zero $A$ cache!) | **`0.51 ms`** (**`< 1.5 ms`**!) |
| **`0x0102` (`Frodo-1344-SHAKE`, AVX-512)** | `X448` (`115 us`) + `ML-KEM-1024` (`8 us`) + `Frodo` (`1,900 us` 1T / `560 us` 4T / `380 us` $A$-cache) + `comb` (`20 us`) | `2.04 ms` (1T) / `0.52 ms` ($A$-cache) | `1.93 ms` (1T Frodo dominates) | **`0.59 ms`** (**`< 1.5 ms`**, zero $A$ cache!) | **`0.41 ms`** (**`< 1.5 ms`**!) |

### 5.2 Constant-Time & Hardware-Guard Invariants for Parallel Execution

Introducing concurrency into cryptographic decapsulation MUST obey four non-negotiable constant-time invariants:
1. **Per-Worker `DitGuard::enter()`:** ARMv8.4 `PSTATE.DIT` and Intel `IA32_UARCH_MISC_CTL` DOITM are **per-hardware-thread** architectural states! Every thread-pool worker MUST construct `let _dit = DitGuard::enter();` at the start of every task closure (not just on the caller thread).
2. **Unconditional Barrier Join (Zero Short-Circuiting / Zero Early Cancellation):** Never cancel sibling tasks if one component produces a low-order DH output or malformed ciphertext check—every component MUST run to full completion and perform unconditional constant-time implicit rejection before joining into `combine_two_stage`.
3. **Deterministic Associative Reduction for Intra-Frodo Row Splitting:** In `B' = S' * A + E'`, each of `T = 4` workers accumulates its slice `k in (t*336)..((t+1)*336)` into a private `[u16; 8 * 1344]` (`21,504 B`) buffer, zeroizes its local row scratch, and returns; the parent sums the 4 buffers elementwise with `wrapping_add` mod $2^{16}$ (exact bit-for-bit equality with single-threaded execution!).
4. **Zero `rayon` / `std` Coupling in `#![no_std]` Core:** Gate all parallelism behind an optional Cargo feature `parallel` on `ctai-combiners` (requiring `std`), so CTQC's Gate 1 `#![no_std]` `thumbv7em-none-eabihf` build stays untouched.
5. **High-Leverage Bonus — `0x02 MultiRecip` Anonymous Envelope Open (`41.9 ms` $\rightarrow$ `< 2.5 ms`):** In anonymous multi-recipient open, every recipient slot is unconditionally decapsulated to avoid leaking enrollment (`docs/benchmarks-v0.1.md:30`). Parallelizing across slots (or combining `ExpandedDecapsulationKey` + own-key $A$ cache across slots!) scales linearly with cores and preserves identical timing between enrolled and absent recipients.

---

## 6. Concrete Rust Implementation Roadmap for CTQC

All changes are strictly **wire-compatible** with CTQC v0.1.1 frozen suites (`0x0101`–`0x0301`) and respect CTQC's workspace lints (`unsafe_code = "deny"`, `clippy::unwrap_used = "deny"`, `clippy::indexing_slicing = "deny"`).

### Phase 1: Zero-`unsafe`, Zero-New-Dep Immediate Wins (`16.44 ms` $\rightarrow$ `~3.8 ms` `0x0102`; `58.9 us` $\rightarrow$ `~14 us` `0x0301`)

#### Step 1.1 — Add `ExpandedDecapsulationKey<S>` (`ctai-primitives` + `ctai-combiners`)
Keep `DecapsulationSeed<S>` (`64 B`) as the canonical at-rest / serialized secret format (preserving `ADR-002` seed-only storage), and introduce an in-memory, non-`Clone`, non-`Debug`, `ZeroizeOnDrop` **`ExpandedDecapsulationKey<S>`** derived once per epoch/session via `expand_decapsulation_key(&seed)`:

```rust
// In crates/ctai-primitives/src/kem/frodokem.rs
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Frodo1344ExpandedKey {
    s: [u8; LEN_S],                      // 32 B implicit-rejection secret
    #[zeroize(skip)]
    seed_a: [u8; LEN_SEED_A],            // 16 B public matrix seed
    #[zeroize(skip)]
    b_unpacked: Vec<u16>,                // 1344 * 8 * 2 = 21,504 B (public B, pre-unpacked!)
    st: Vec<u16>,                        // 8 * 1344 * 2 = 21,504 B (secret S^T)
    #[zeroize(skip)]
    pkh: [u8; LEN_PKH],                  // 32 B SHAKE256(pk)
    #[zeroize(skip)]
    cached_a_rwcf: Option<Vec<u16>>,     // Optional 3.45 MiB PUBLIC matrix A (Path A)
}
```

- **ML-KEM-1024/768:** Store `libcrux_ml_kem::mlkem1024::unpacked::MlKem1024KeyPairUnpacked` (and `MlKem768KeyPairUnpacked`), eliminating both per-decap KeyGen AND per-decap unpacking of $\hat{A}$ and $\hat{s}$! (Ensure explicit zeroization wrapper on drop.)
- **HQC-256:** Cache expanded `(dk_pke_y, ek_pke_s, public_h, h_ek, sigma)` so decapsulation runs **0 KeyGens**, **0 `sample_fixed_wt_rej`**, and **0 `h` expansions**.
- **X448 / X25519:** Cache clamped scalar bytes + pre-derived `reject_seed` (`32 B`) so `expand_seed` / `expand_reject_seed` `KMAC256` calls are amortized once per epoch.

#### Step 1.2 — Zero-`unsafe` 4-Way AVX2 / 2-Way NEON `SHAKE128` + RWCF Matmul in `frodokem.rs`
Replace lines `217-230` and `270-287` in [`crates/ctai-primitives/src/kem/frodokem.rs`](../../crates/ctai-primitives/src/kem/frodokem.rs#L270-L287) with batched row generation backed by `libcrux-sha3` (which has `#![forbid(unsafe_code)]` and auto-enables `simd256` on `x86_64` / `simd128` on `aarch64` via `build.rs`):

```rust
// Exact zero-unsafe 4-row SHAKE128 batch for FrodoKEM-1344 (2,688 B = 16 * 168 B exact!)
#[cfg(all(target_arch = "x86_64", not(feature = "portable-scalar")))]
fn gen_4_rows_a_avx2(seed_a: &[u8; 16], base_row: u16, out: &mut [[u8; N * 2]; 4]) {
    use libcrux_sha3::avx2::x4::incremental as sha3x4;
    let mut ins = [[0u8; 18]; 4];
    for (lane, inp) in ins.iter_mut().enumerate() {
        let (idx_slot, seed_slot) = inp.split_at_mut(2);
        idx_slot.copy_from_slice(&(base_row + lane as u16).to_le_bytes());
        seed_slot.copy_from_slice(seed_a);
    }
    let mut st = sha3x4::init();
    let [i0, i1, i2, i3] = &ins;
    sha3x4::shake128_absorb_final(&mut st, i0, i1, i2, i3);
    let [o0, o1, o2, o3] = out;
    // First 5 blocks = 5 * 168 = 840 bytes
    let (h0, mut t0) = o0.split_at_mut(840);
    let (h1, mut t1) = o1.split_at_mut(840);
    let (h2, mut t2) = o2.split_at_mut(840);
    let (h3, mut t3) = o3.split_at_mut(840);
    sha3x4::shake128_squeeze_first_five_blocks(&mut st, h0, h1, h2, h3);
    // Remaining 11 blocks = 11 * 168 = 1,848 bytes (total = 2,688 B exact, zero indexing!)
    for _ in 0..11 {
        let (b0, r0) = t0.split_at_mut(168); t0 = r0;
        let (b1, r1) = t1.split_at_mut(168); t1 = r1;
        let (b2, r2) = t2.split_at_mut(168); t2 = r2;
        let (b3, r3) = t3.split_at_mut(168); t3 = r3;
        sha3x4::shake128_squeeze_next_block(&mut st, b0, b1, b2, b3);
    }
}
```

- **Runtime guard:** Check `libcrux_platform::simd256_support()` (or `std::is_x86_feature_detected!("avx2")`) before calling `gen_4_rows_a_avx2`; on `aarch64`, dispatch `libcrux_sha3::neon::x2::incremental` (`2` rows/batch, `672` batches); otherwise fall back to `libcrux_sha3::portable::shake128`.
- **Fused 4-Row RWCF Matmul (`S' * A`):** Transpose `S'` into `[ [u16; 4]; 8 ]` per 4-row block (`s_block`), iterate over `bp` and `a_rows` in fixed `[u16; 16]` chunks via `as_chunks_mut::<16>()` / `as_chunks::<16>()` (zero bounds checks, satisfies `clippy::indexing_slicing = "deny"`, auto-vectorizes cleanly to 16-lane AVX2 `vpmullw`/`vpaddw`!).
- **Eliminate Unnecessary `B` Unpacking on Decap:** Notice [`frodokem.rs:292`](../../crates/ctai-primitives/src/kem/frodokem.rs#L292) currently unpacks all `21,504 B` of `B` from big-endian bytes on EVERY decapsulation! Storing pre-unpacked `b_unpacked: Vec<u16>` inside `Frodo1344ExpandedKey` deletes this allocation and conversion entirely.

### Phase 2: Breaking `< 1.5 ms` (`0x0102`) & `< 0.5 ms` (`0x0101`)

1. **Opt-In Static-Key Public Matrix $A$ Cache (`Frodo1344ExpandedKey::with_cached_a()`):**
   - Precomputes $A$ once at key expansion (`3.45 MiB`, RWCF 16-column-blocked layout) using `SHAKE128x4` / `SHAKE128x8`.
   - Single-threaded `FrodoKEM-1344-SHAKE` decap drops immediately to **`0.38–0.55 ms`** (`~30x–43x` faster than v0.1.1)!
2. **Optional `parallel` Feature in `ctai-combiners` (Inter-KEM + 4-Thread Intra-Frodo Row Split):**
   - Runs `X448`, `ML-KEM-1024`, and `FrodoKEM-1344`/`HQC-256` concurrently on a pre-warmed worker pool, with every worker entering `DitGuard::enter()` and zeroizing stack scratch.
   - When `cached_a_rwcf` is `None` (stateless/ephemeral mode), splits FrodoKEM's `1,344` rows across `4` workers (`336` rows = `84` AVX2 `x4` batches per worker), hitting **`0.85–0.95 ms`** (AVX2) / **`0.55–0.65 ms`** (AVX-512) with zero $A$-cache RAM!
3. **High-Speed Constant-Time `X448` Backend (`540.8 us` $\rightarrow$ `~115–150 us`):**
   - Either integrate an audited BMI2/ADX (`mulx`/`adcx`/`adox`) 8-limb radix-$2^{56}$ Goldilocks Karatsuba backend (e.g., audited `libcrux`/HACL\*/OpenSSL-derived or clean-room `ctai-simd-kernels` crate following `ePrint 2015/625` & `2017/264`, plus fixed-base comb table for `encapsulate`), OR an AVX-512IFMA 9-limb radix-$2^{50/51}$ backend for server targets.
   - This removes the `540.8 us` floor blocking `0x0101` `< 0.5 ms`!

### Phase 3: Production Constant-Time FIPS 207 (`0x0111`) `HQC-256` SIMD Engine

Because `hqc-kem 0.1.0-rc.0` is an unaudited pre-v1.0 crate with three confirmed constant-time blockers (§1.2), CTQC's production `0x0111` (finalized FIPS 207) HQC-256 backend should either upstream fixes to `hqc-kem` OR land in an audited, feature-gated `ctai-hqc-simd` module implementing the Jang et al. (`arXiv:2610.11107`) + Sendrier/`Sota Voce` (`ePrint 2021/1631`, `2025/1299`) blueprint:

1. **Immediate Tactical Guard on `hqc-kem 0.1.0-rc.0` (while `0x0101` remains non-default):** Enable `hqc-kem`'s `std` feature under CTQC's `std` feature so x86 builds activate runtime `PCLMULQDQ` instead of the non-CT `acc_bgtz` lookup table—and NEVER promote `0x0101` to default until `sampling.rs` is fixed!
2. **Constant-Time Fixed-Weight Sampler (`Sendrier` / `Sota Voce` + SIMD Support Expansion):**
   - Zero rejection loops in decapsulation (cached `y` in `ExpandedDecapsulationKey`); constant-time modular Fisher–Yates + `Sota Voce` support mapping; AVX2 (`_mm256_cmpeq_epi64`) / AVX-512 (`_mm512_cmpeq_epi64_mask`) / NEON (`vceqq_u64`) branch-free linear scan in `vect_write_support_to_vector` (eliminates `v[idx] |= 1 << bit` completely!).
3. **Binary Polynomial Multiplication (`GF(2)[X] / (X^57637 - 1)`):**
   - **Tier 1 (AVX-512 + `VPCLMULQDQ` + `GFNI`):** Port `FAFFT` (`90.6k` cycles) or `GFmulOpt` TC/Karat (`94.5k` cycles) + `vect_mul2x` (`181.1k` cycles for `h*r2` & `s*r2`) from Robert–Véron (`arXiv:2201.10473`) & Jang et al. (`arXiv:2610.11107`).
   - **Tier 2 (AVX2 + `PCLMULQDQ` + optional `GFNI`):** `GFmulOpt` Toom-Cook/Karatsuba + 256-bit `PCLMULQDQ` base (or AVX2 FAFFT+GFNI for HQC-5, `1.10M` cycles total decap!).
   - **Tier 3 (ARMv8 `FEAT_PMULL`):** `vmull_p64` Karatsuba/Toom-Cook.
   - **Tier 4 (`portable-scalar` fallback):** **Strictly access-uniform** constant-time masked-scan base multiply (`poly.rs:66-131` `base_mul_soft`, NOT `acc_bgtz`!) so `portable-scalar` builds pass Valgrind TIMECOP / `BINSEC/Rel` with zero secret table indexing!
4. **Vectorized RM(1,7) & RS(90,32) Decoders:**
   - RM(1,7): AVX2/AVX-512 `expand_and_sum` + unrolled 7-stage FHT + horizontal vector max-reduction (`find_peaks` via `_mm256_permutexvar_epi16`, `22.4k–30.4k` cycles).
   - RS(90,32): `GFNI` (`vgf2p8affineqb`, `vgf2p8mulb`, `vgf2p8affineinvqb`) + 32/64-lane parallel Chien search (`9.65k–19.1k` cycles — **17.6$\times$ faster** than official AVX2!). Fallback without `GFNI`: bitsliced / `PCLMULQDQ` vectorized $\mathbb{F}_{2^8}$ arithmetic.

---

## 7. Assurance Gate & Side-Channel Verification Checklist

Every optimization above must pass CTQC's 6-Gate assurance pipeline ([`docs/benchmarks-v0.1.md` §3](../../docs/benchmarks-v0.1.md)):

| Assurance Gate | Specific Verification Requirement for Pillar 9 Optimizations |
|---|---|
| **Gate 1 (Lint / `#![no_std]` / KATs)** | All Phase 1 changes (`ExpandedDecapsulationKey`, `libcrux_sha3::avx2::x4`, RWCF `frodokem.rs`, `MlKem1024KeyPairUnpacked`) keep `unsafe_code = "deny"` and `clippy::indexing_slicing = "deny"`. Bit-exact KAT parity against ISO/IEC 18033-2 Amd 2 (`FrodoKEM-1344-SHAKE`), FIPS 203 (`ML-KEM`), RFC 7748 (`X448`), and FIPS 207 (`HQC-256`). Dedicated SIMD intrinsics (Phase 2/3 `VPCLMULQDQ`/`GFNI`/`AVX-512`) must live in an explicitly isolated, `Gate 3`/`Gate 5`-audited kernel crate with runtime CPUID dispatch and `#![no_std]` `portable-scalar` fallback. |
| **Gate 2 (`portable-scalar` / Miri / Kani)** | `portable-scalar` feature MUST bypass all x86/ARM SIMD paths (including `acc_bgtz`!) and pass `Miri` + `Kani` panic-freedom proofs. |
| **Gate 3 (`check_no_secret_div.py`)** | Verify **0** `div`/`idiv`/`udiv`/`sdiv` instructions in all new FrodoKEM, HQC, X448, and SIMD kernel symbols (specifically ensuring Sendrier modular mapping uses widening multiply `(u * (n - i)) >> 32`, never integer `%`). |
| **Gate 4 (`dudect_suite --release`)** | Re-run all 8 classes + add **3 new classes**: (1) `Frodo1344ExpandedKey` decap (valid vs implicit-reject, both cached-$A$ and uncached 4T), (2) `HQC-256` constant-time sampler & decap (valid vs malformed vs varying collision counts), (3) `X448` fast backend decap (valid vs low-order). **Caveat (`ENG25519` §4.2):** Warm vector units (`2,000` warmup iterations) AND interleave Class 0 / Class 1 randomly inside `dudect` so AVX-512 cold-start transitions (`14 us` / `675 us`) cannot cause false positives or mask real leaks! |
| **Gate 5 (`Valgrind TIMECOP` + `BINSEC/Rel`)** | Crucial for HQC: TIMECOP (`VALGRIND_MAKE_MEM_UNDEFINED` on secret seeds, `y`, `r1`, `r2`, `e`, `S^T`, `X448` scalar) will **immediately catch** any residual secret-indexed memory access like `hqc-kem`'s `v[idx]` or `acc_bgtz`'s `u[w(b)]`! Confirm zero tainted branches and zero tainted memory addresses across AVX2, AVX-512, and `portable-scalar` binaries. |
| **Gate 6 (Faults / Memory Hygiene)** | Verify `ExpandedDecapsulationKey<S>` zeroizes all secret fields (`s`, `S^T`, `y`, `MlKemPrivateKey`, `X448` scalar, `reject_seed`) on drop; verify every thread-pool worker in `parallel` mode enters `DitGuard::enter()` and zeroizes local stack buffers before returning. |

---

## 8. Verified Primary-Source Literature & Downloaded PDF Archive

### 8.1 Newly Archived Verified Open-Access PDFs (`research/papers/perf/p09/`)

Every PDF below was downloaded from a clean open-access primary repository, verified for valid `%PDF-` header, size $> 10\text{ KiB}$, and full text extraction via PyMuPDF (`fitz`).

| # | Local Archive File | Size | Pages | SHA-256 (16 hex) | Citation & Verified Open-Access Source | Key Quantitative Contribution to Pillar 9 |
|---|---|---:|---:|---|---|---|
| 1 | [`ccs16-bos-frodo-take-off-the-ring.pdf`](../papers/perf/p09/ccs16-bos-frodo-take-off-the-ring.pdf) | 712,628 B | 26 | `fc09b10ab451aa9b` | Bos, Costello, Ducas, Mironov, Naehrig, Nikolaenko, Raghunathan, Stebila, *"Frodo: Take off the ring! Practical, Quantum-Secure Key Exchange from LWE"*, ACM CCS 2016 full version (`ePrint 2016/659`, [stebila.ca](https://www.douglas.stebila.ca/files/research/papers/CCS-BCDMNNRS16-full.pdf)) | Foundational plain-LWE Frodo design, CDF inversion sampling, TLS benchmark, and first quantification of matrix-$A$ generation share (42%) & $A$-caching amortization. |
| 2 | [`frodokem-iso-standard-proposal-20250929.pdf`](../papers/perf/p09/frodokem-iso-standard-proposal-20250929.pdf) | 641,404 B | 21 | `8c15a94921be3e95` | Alkim, Bos, Ducas, Longa, Naehrig, Pöppelmann, Schwabe, Stebila, *"FrodoKEM: Learning With Errors Key Encapsulation — Preliminary Standardization Proposal"* (Rev. `2025-09-29`, ISO/IEC 18033-2:2006/Amd 2:2026, [frodokem.org](https://frodokem.org/files/FrodoKEM_standard_proposal_20250929.pdf)) | Authoritative salted `FrodoKEM-1344-SHAKE` / `AES` & `eFrodoKEM` spec, exact `43,088 B` expanded `sk` layout (§8.1–8.3), §9.4 static-key $A$ security, §10.2 reusing $A$, §10.3 constant-time requirements. |
| 3 | [`arxiv-2601.16500-li-frodokem-processor.pdf`](../papers/perf/p09/arxiv-2601.16500-li-frodokem-processor.pdf) | 1,939,923 B | 13 | `ca226e56d44e9126` | Kai Li, Jiahao Lu, Fu Yao, Guang Zeng, Dongsheng Liu, Shengfei Gu, Zhengpeng Zhao, Jiachen Wang, *"A High Performance and Efficient Post-Quantum Crypto-Processor for FrodoKEM"*, Jan 2026 ([arXiv:2601.16500](https://arxiv.org/pdf/2601.16500.pdf)) | Overlapped Keccak-$f[1600]$ + 32-way multiplier array FPGA architecture: `FrodoKEM-1344` Decap in `667.3k` cycles = **`1.332 ms`** @ 501 MHz (UltraScale+, 13.3k LUTs, 0 DSPs, 14 BRAMs); cuts cycles to `58.9%–61.5%`. |
| 4 | [`arxiv-2610.11107-jang-hqc-avx512-gfni.pdf`](../papers/perf/p09/arxiv-2610.11107-jang-hqc-avx512-gfni.pdf) | 786,224 B | 15 | `05f3ccc6ba116d4f` | Jihoon Jang, Hyunju Park, Jebin Kim, Seokhie Hong, Suhri Kim, *"Accelerating HQC for Post-Quantum TLS 1.3 on x86 IoT Gateways"*, Oct 2026 ([arXiv:2610.11107](https://arxiv.org/pdf/2610.11107.pdf)) | State-of-the-art constant-time `HQC-5` (`HQC-256`): **`1,105,270` cycles** (AVX2+GFNI+FAFFT), **`647,488`** (AVX-512 TC/Karat), **`607,767`** (AVX-512 FAFFT+GFNI = `0.174 ms` @ 3.5 GHz); RS decode **17.6$\times$** faster via GFNI Chien search; AVX-512 CT support expansion `22,490` cycles. |
| 5 | [`arxiv-2309.16493-schoffel-hqc-ct-sampling.pdf`](../papers/perf/p09/arxiv-2309.16493-schoffel-hqc-ct-sampling.pdf) | 271,082 B | 6 | `7ebab0330a71ea2a` | Maximilian Schöffel, Johannes Feldmann, Norbert Wehn, *"Efficient Hardware Implementation of Constant Time Sampling for HQC"*, v3 Jun 2025 ([arXiv:2309.16493](https://arxiv.org/pdf/2309.16493.pdf)) | Deep analysis & cross-layer optimization of Sendrier's constant-time modified Fisher–Yates fixed-weight sampler for HQC (eliminating Guo et al. rejection-sampling timing leaks). |
| 6 | [`arxiv-2307.12712-dumas-grenet-inplace-karatsuba.pdf`](../papers/perf/p09/arxiv-2307.12712-dumas-grenet-inplace-karatsuba.pdf) | 354,821 B | 19 | `e102360e4254bff7` | Jean-Guillaume Dumas, Bruno Grenet, *"In-place accumulation of fast multiplication formulae"*, v3 Jul 2024 ([arXiv:2307.12712](https://arxiv.org/pdf/2307.12712.pdf)) | Exact Algorithm 7 in-place accumulating Karatsuba used by CTQC's locked `hqc-kem 0.1.0-rc.0` (`poly.rs:329`); establishes memory/operation bounds (`9.5–11.75 n^{\log_2 3}`) and Toom-3 generalization. |
| 7 | [`arxiv-2404.13544-zheng-mlkem-avx512-tls13.pdf`](../papers/perf/p09/arxiv-2404.13544-zheng-mlkem-avx512-tls13.pdf) | 722,028 B | 20 | `eeb4a91b5c5a9455` | Jieyu Zheng, Haoliang Zhu, Yifan Dong, Zhenyu Song, Zhenhao Zhang, Yafang Yang, Yunlei Zhao, *"Faster Post-Quantum TLS 1.3 Based on ML-KEM: Implementation and Assessment"*, 2024 ([arXiv:2404.13544](https://arxiv.org/pdf/2404.13544.pdf)) | AVX-512 ML-KEM NTT achieving **1.54$\times$–1.64$\times$** over AVX2 (`ML-KEM-1024`: KG `25,216`, Enc `25,062`, Dec **`28,834` cycles**); 8-way batch KeyGen **3.5$\times$–4.9$\times$** (`7,394` cycles/key); hybrid ECC+ML-KEM TLS bottleneck proof (`Table 4`). |
| 8 | [`arxiv-2309.00440-huang-plantard-kyber.pdf`](../papers/perf/p09/arxiv-2309.00440-huang-plantard-kyber.pdf) | 554,108 B | 15 | `2022c70317b386a5` | Junhao Huang, Haosong Zhao, Jipeng Zhang, Wangchen Dai, Lu Zhou, Ray C. C. Cheung, Çetin Kaya Koç, Donglong Chen, *"Yet another Improvement of Plantard Arithmetic for Faster Kyber on Low-end 32-bit IoT Devices"*, IEEE TIFS 2024 ([arXiv:2309.00440](https://arxiv.org/pdf/2309.00440.pdf)) | Enlarged signed Plantard range ($[-137q, 230q]$, `2.14x` wider than TCHES 2022 `ePrint 2022/956`), NTT/INTT speedups up to **57.0%** & stack cuts **23.5%–28.3%** on `#![no_std]` Cortex-M3 & RISC-V. |
| 9 | [`usenix24-zhang-eng25519-avx512ifma.pdf`](../papers/perf/p09/usenix24-zhang-eng25519-avx512ifma.pdf) | 631,373 B | 19 | `919b745bef5d8551` | Jipeng Zhang, Junhao Huang, Lirui Zhao, Donglong Chen, Çetin Kaya Koç, *"ENG25519: Faster TLS 1.3 handshake using optimized X25519 and Ed25519"*, 33rd USENIX Security Symposium, Aug 2024 ([usenix.org](https://www.usenix.org/system/files/usenixsecurity24-zhang-jipeng.pdf)) | AVX-512IFMA 8$\times$1-way ECC (`7,560` cycles/X25519-KeyGen = **12.01$\times$** OpenSSL; `61,867` cycles X25519-Derive); **discovers & solves the AVX2/AVX-512 `675 us` idle / `14 us` (4.5$\times$ slower) cold-start phenomenon**! |
| 10 | [`arxiv-2504.04731-curve25519-curve448-accel.pdf`](../papers/perf/p09/arxiv-2504.04731-curve25519-curve448-accel.pdf) | 1,285,420 B | 7 | `ca45c1037db78e7d` | Aniket Banerjee, Utsav Banerjee, *"A High-Performance Curve25519 and Curve448 Unified Elliptic Curve Cryptography Accelerator"*, Apr 2025 ([arXiv:2504.04731](https://arxiv.org/pdf/2504.04731.pdf)) | Unified Montgomery ladder + Karatsuba + Solinas prime $2^{448}-2^{224}-1$ reduction + randomized projective coordinates DPA defense: Curve25519 **`10.38 us`**, Curve448 **`54.01 us`** (`5,401` cycles @ 100 MHz). |

### 8.2 Existing Local Corpus PDFs Cross-Referenced (`research/papers/`)

- [`frodokem-specification-20210604.pdf`](../papers/frodokem-specification-20210604.pdf) — Tables 6, 7, 8, 9 (Skylake `FrodoKEM-1344-AES` `4.85M` vs `1344-SHAKE` plain C `30.45M` vs `SHAKE4x` AVX2 `15.17M` cycles; ARM Cortex-A72 AES-HW vs plain C AES `192.5M` vs plain C SHAKE `48.4M` cycles).
- [`frodokem-annex-20230418.pdf`](../papers/frodokem-annex-20230418.pdf) — ISO/IEC salted FrodoKEM annex.
- [`hqc-specifications-v5.1.pdf`](../papers/hqc-specifications-v5.1.pdf) — Tables 8–11 (`HQC-5` parameters, Reference C `148.9M` vs Official AVX2 `1.624M` cycles).
- [`arxiv-2201.10473-robert-veron-vpclmulqdq-hqc.pdf`](../papers/arxiv-2201.10473-robert-veron-vpclmulqdq-hqc.pdf) — Robert & Véron, *"Faster Multiplication over $\mathbb{F}_2[X]$ using AVX512 instruction set and VPCLMULQDQ instruction"* (Tables 13–14: 19-instruction 256-bit SB kernel vs 56-instruction AVX2; `110,066` cycles `HQC-5` poly mul).

### 8.3 Additional Cited Primary Literature (ePrint / TCHES / ACM / ARITH — Not Re-Downloaded Due to Cloudflare/Anubis Anti-Bot Gates)

- **Bos, Ofner, Renes, Schneider, van Vredendaal (2021):** *"The Matrix Reloaded: Multiplication Strategies in FrodoKEM"*, CANS 2021 / LNCS 13099 (`ePrint 2021/711`) — RWCF matrix blocking/packing (~2$\times$ matmul, 16%–22% decap speedup) & Strassen batching ($\ge 8$–$19$).
- **Gazzoni Filho et al. (2024):** *"PQC-AMX: Accelerating Saber and FrodoKEM on the Apple M1 and M3 SoCs"*, IEEE ARITH (`ePrint 2024/195`) — +124% matmul / -21% KEM latency vs NEON.
- **Howe, Oder, Krausz, Güneysu (2018):** *"Standard Lattice-Based Key Encapsulation on Embedded Devices"*, TCHES 2018; **Bos et al. (2018):** *"Fly, you fool! Faster Frodo for the ARM Cortex-M4"* (`ePrint 2018/1116`); **Kwon et al. (2021):** *"ARMed Frodo: FrodoKEM on 64-Bit ARMv8 Processors"*, WISA 2021.
- **Guo, Hlauschek, Johansson, Lahr, Nilsson, Schröder (2022):** *"Don't Reject This: Key-Recovery Timing Attacks Due to Rejection-Sampling in HQC and BIKE"*, TCHES 2022(3):223–263 (`ePrint 2021/1485`).
- **Sendrier (2021):** *"Secure Sampling of Constant-Weight Words – Application to BIKE"* (`ePrint 2021/1631`) — $O(\omega^2)$ constant-time Fisher–Yates sampling.
- **Gazzoni Filho, Adj, Bettaieb, Budroni, Chávez-Saab, Rodríguez-Henríquez (2025/2026):** *"Sota Voce: Low-Noise Sampling of Sparse Fixed-Weight Vectors"*, TCHES 2026(1) (`ePrint 2025/1299`) — 2.5$\times$–3.6$\times$ constant-time sampler speedup, 1.21$\times$–1.55$\times$ HQC speedup.
- **Drucker, Gueron, Krasnov (2018):** *"Fast multiplication of binary polynomials with the forthcoming vectorized VPCLMULQDQ instruction"*, IEEE ARITH 2018; **Drucker & Gueron (2018):** *"Fast modular squaring with AVX512IFMA"* (`ePrint 2018/335`).
- **Seiler (2018):** *"Faster AVX2 optimized NTT multiplication for Ring-LWE lattice cryptography"* (`ePrint 2018/039`) — 6.3$\times$ Kyber AVX2 NTT speedup.
- **Becker, Hwang, Kannwischer, Yang, Yang (2022):** *"Neon NTT: Faster Dilithium, Kyber, and Saber on Cortex-A72 and Apple M1"*, TCHES 2022(1):221–244 (`ePrint 2021/986`) — 1.7$\times$ (A72) / 2.1$\times$ (M1) Kyber speedup.
- **Huang et al. (2022):** *"Improved Plantard Arithmetic for Lattice-based Cryptography"*, TCHES 2022(4):614–636 (`ePrint 2022/956`).
- **Hamburg (2015):** *"Ed448-Goldilocks, a new elliptic curve"* (`ePrint 2015/625`); **Oliveira, López, Hışıl, Faz-Hernández, Rodríguez-Henríquez (2017):** *"A note on how to (pre-)compute a ladder"* (`ePrint 2017/264`); **Faz-Hernández, López, Dahab (2019):** *"High-Performance Implementation of Elliptic Curve Cryptography Using Vector Instructions"*, ACM TOMS 45(3) (`fld-ecc-vec`); **Cheng, Großschädl, Tian, Rønne, Ryan (2020):** *"High-Throughput Elliptic Curve Cryptography Using AVX2 Vector Instructions"*, SAC 2020.
