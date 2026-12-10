# CTQC Side-Channel Verification Evidence (v1)

> **Status:** Active Pre-v1.0 Assurance Evidence (Gates 3, 4, and 5)
> **Parent Spec:** [`SPEC.md`](../SPEC.md) §3–§4 · **v1.0 Production Scope:** [`docs/v1-production-profile.md`](v1-production-profile.md) · **Audit Tracker:** [`docs/tier2-audit-checklist.md`](tier2-audit-checklist.md) · **ADR:** [`ADR-004`](decisions/ADR-004-verified-rust-core-sidechannel-and-fault-defenses.md)

This document summarizes the side-channel verification architecture, current measured evidence, reproducible execution procedures, hardware timing posture, and narrowly scoped upstream exceptions for **CTQC (Crimsontide Quantum Cryptographic)**.

---

## 1. Scope & Honest Threat Model

CTQC combines three complementary machine-code and empirical verification gates — **Gate 3** (static disassembly scanning), **Gate 4** (empirical statistical timing analysis), and **Gate 5** (dynamic taint-tracking + symbolic binary constant-time analysis) — paired with hardware data-independent timing (`DitGuard`) and guarded memory isolation (`GuardedSecretBox<T>`).

### 1.1 What Gates 3, 4, and 5 Establish

| Gate | Mechanism | What Passing Evidence Establishes |
|---|---|---|
| **Gate 3 (Static Disassembly)** | [`ci/check_no_secret_div.py`](../ci/check_no_secret_div.py) over compiled release binaries (`llvm-objdump` / GNU `objdump` / MSVC `dumpbin`) | For the exact compiled binary, target ISA, compiler version, and feature profile scanned: **zero** variable-time hardware integer division opcodes (`div`/`idiv`/`udiv`/`sdiv`) in owned `ctai_*` symbols, **zero** unaudited divisions in scanned cryptographic dependencies, and (with `--forbid-hw-simd`) **zero** hardware cryptographic SIMD instructions in `portable-scalar` builds. |
| **Gate 4 (Empirical Statistical CT)** | [`crates/ctai-verify/tests/dudect_suite.rs`](../crates/ctai-verify/tests/dudect_suite.rs) pairing **SILENT** (`arXiv:2504.19821`) / **RTLF** (`USENIX Security 2024`) non-parametric 10-quantile testing (randomized paired & batched sampling, exact Bonferroni Student-$t$, capped $\Delta$, explicit `equivalence_established` vs. `silent_pass`) with classic CHES 2017 cropped Welch's `t`-test | Under the tested host CPU, OS timer, compiler, and workload conditions: `silent_pass` confirms no statistically significant secret-dependent execution-time shift exceeding practical margin $\Delta$ across any of the 10 empirical quantiles (`q in {0.1..0.9, 0.95}`) and cropped Welch confirms `|t| < 4.5`; `equivalence_established` separately records whether $|\hat{\delta}_q| + t_{\text{crit}} \cdot \mathrm{SE}_q \le \Delta$ holds affirmatively across all 10 quantiles without noise masking. |
| **Gate 5 (Dynamic + Symbolic Binary CT)** | Dynamic Valgrind **TIMECOP** ([`ci/run_timecop_docker.sh`](../ci/run_timecop_docker.sh), [`ci/timecop_harness.c`](../ci/timecop_harness.c)) + symbolic **BINSEC** (`cargo-checkct`, `BINSEC/Rel`, `BINSEC/Haunted` via [`ci/run_checkct_binsec_docker.sh`](../ci/run_checkct_binsec_docker.sh), [`ci/binsec_ct.ini`](../ci/binsec_ct.ini)) | On the compiled Linux ELF binary: **TIMECOP** verifies zero secret-dependent branches or secret-indexed memory accesses along exercised execution traces (with auth-verdict declassification narrowed to the single `#[inline(never)]` symbol `ctai_primitives::declassify_auth_verdict`); **BINSEC** / `cargo-checkct` performs symbolic taint-tracking directly over compiled machine code (including speculative `Spectre-PHT` and `Spectre-STL` under `BINSEC/Haunted`). |

### 1.2 Explicit Out-of-Scope Boundaries

> **Scientific Honesty Requirement:** Passing statistical timing tests (Welch + SILENT/RTLF) and binary checks on a specific host and toolchain provides **regression evidence under the tested conditions** — it is **NOT** a universal hardware constant-time proof across all CPUs, microarchitectures, or compilers.

The following attack classes remain explicitly outside what Gates 3–5 prove:

1. **Untested Compilers, Optimization Flags & Target ISAs:** Future LLVM/rustc codegen changes can introduce secret-dependent branches (`cmov` lowering, jump threading, value-range optimizations) or variable-time opcodes on architectures not yet scanned. Gates 3–5 must be re-executed on every release artifact and target triple.
2. **Microarchitectural & Transient-Execution Side Channels Beyond Software CT:**
   - Apple M1/M2 Data Memory-Dependent Prefetcher (DMP) and `SLAP` (*IEEE S&P 2025*) are not mitigated by software CT or `PSTATE.DIT`.
   - Frequency/power-throttling side channels (`Hertzbleed`) depend on data-dependent Hamming weight/power draw rather than instruction control flow.
   - Cross-thread SMT/Hyper-Threading L1/execution-port contention requires OS/deployment scheduling isolation.
   - x86-64 Intel `DOITM` (`IA32_UARCH_MISC_CTL`, `MSR 0x1B01`) is Ring-0 privileged and cannot be enabled from user-space libraries; it requires host OS or hypervisor configuration.
3. **Physical Side Channels:** Power analysis (SPA/DPA/CPA), electromagnetic (EM) emanations, acoustic/optical channels, and multi-fault physical laser/voltage glitching beyond verify-after-sign and dual-execution boundaries require dedicated HSM / tamper-resistant hardware.
4. **Managed-Runtime Heap Copies:** CPython immutable `bytes`, JavaScript GC compaction / WebAssembly `memory.grow()`, and JVM compacting GC copies fall outside Rust core zeroization (documented per SDK in [`docs/v1-production-profile.md`](v1-production-profile.md) §3.5).

---

## 2. Gate 3: Static Disassembly Verification

Gate 3 scans release binaries (compiled with `[profile.release] debug = 1` to preserve PDB/DWARF symbol tables) via [`ci/check_no_secret_div.py`](../ci/check_no_secret_div.py):

- **Variable-Time Division Scan:** Rejects any hardware integer division mnemonic matching `\b(?:i?div[bwlq]?|[us]div)\b` (x86_64 AT&T/Intel and AArch64/ARMv7) across all native ELF/PE-linked owned CTQC crates (`ctai_primitives`, `ctai_combiners`, `ctai_aead`, `ctai_envelope`, `ctai_ffi`) and, with `--audit-all-crypto-deps`, across cryptographic dependency namespaces (`libcrux_*`, `hqc_*`, `x25519_dalek`, `curve25519_dalek`, `ed25519_dalek`, `x448`, `slh_dsa`, `aes*`, `chacha20`, `poly1305`, `polyval`, `ghash`, `keccak`, `sha2`, `hkdf`, `subtle`, `hmac`). *(Note: `ctai-wasm` targets `wasm32-unknown-unknown` WebAssembly bytecode rather than native x86/ARM ELF/PE machine code, so it is audited via Rust source discipline, per-PR strict Clippy on `wasm32-unknown-unknown` default & `+simd128`, and `portable-scalar` differential equivalence rather than native ELF/PE disassembly.)*
- **Pure-Scalar Hardware SIMD Enforcement (`--forbid-hw-simd`):** For `portable-scalar` builds paired with RustCrypto `soft` backend `RUSTFLAGS` (`--cfg aes_backend="soft" --cfg chacha20_backend="soft" --cfg polyval_backend="soft" --cfg keccak_backend="soft"`), rejects any x86_64 AES-NI/VAES/PCLMULQDQ/VPCLMULQDQ or AArch64 ARMv8 Crypto mnemonic (`aesenc*`, `aesdec*`, `aesimc`, `aeskeygenassist`, `pclmul*`, `aese`, `aesd`, `aesmc`, `pmull*`).
- **Zero Owned-Crate Exceptions:** `matched_allowlist_bound()` explicitly refuses any allowlist match for `OWN_CRYPTO_PREFIXES`. Owned CTQC crates must always maintain **0** hardware division instructions.

### Verified Gate 3 Commands & Recorded Baseline

```bash
# Default release build (owned crates + all crypto dependencies)
cargo build --release -p ctai-verify --bin ctai-verify-harness
python3 ci/check_no_secret_div.py \
  --binary target/release/ctai-verify-harness \
  --audit-all-crypto-deps

# Pure-scalar release build (forbidding all hardware crypto SIMD)
RUSTFLAGS='--cfg aes_backend="soft" --cfg chacha20_backend="soft" --cfg polyval_backend="soft" --cfg keccak_backend="soft"' \
  cargo build --release -p ctai-verify --bin ctai-verify-harness --features portable-scalar
python3 ci/check_no_secret_div.py \
  --binary target/release/ctai-verify-harness \
  --audit-all-crypto-deps --forbid-hw-simd
```

- **Recorded Baseline (Per-PR CI & Release Verification):** `ctai-verify-harness` now links and exercises both **M2** (context, receipts, atomic streams, keyring, replay, split custody) and **M5** (`0x08 SeekableArchive`, `PADMÉ`, Decoy `0x02`, `FlightDeck`, `BUFF`, `CTAI-KEM-COMB-v2`) modules via `exercise_m2_m5_gate3_coverage`, scanning **`1,164` in-scope crypto symbols** alongside `ctai_ffi.{dll,so}` and `portable-scalar` + `soft` `ctai-verify-harness --forbid-hw-simd` — **0** owned CTAI hardware integer divisions, **0** unaudited dependency divisions, **0** forbidden hardware crypto SIMD instructions.

---

## 3. Gate 4: Empirical Statistical Constant-Time Verification (`SILENT` / `RTLF` + `dudect`)

### 3.1 Why CTQC Pairs `SILENT` / `RTLF` with Classic `dudect` Welch's `t`-Test

Classic `dudect` (Reparaz–Balasch–Verbauwhede, CHES 2017) applies Welch's two-sample `t`-test to 95th-percentile-cropped interleaved timing samples (`|t| < 4.5`). While valuable for backward-compatible continuity, point-null Welch testing has three well-documented statistical limitations in real OS environments (Dunsche et al., **RTLF**, *USENIX Security 2024*; Dunsche et al., **SILENT**, `arXiv:2504.19821`, 2025):

1. **Skewed, Heavy-Tailed OS Timing Distributions:** Real execution timings are right-skewed with interrupt/cache-miss outliers, violating Gaussian mean assumptions. Conversely, a secret-dependent branch taken on only a minority of executions (e.g., 20%) can shift upper quantiles dramatically while barely moving the cropped mean or median.
2. **Serial Autocorrelation (Thermal / DVFS Drift):** Consecutive measurements are not i.i.d.; CPU turbo boost, frequency scaling, and thermal throttling induce serial dependence that causes naive i.i.d. variance estimators to underestimate standard error and trigger false positives.
3. **Point-Null Over-Rejection ($H_0: \Delta = 0$):** With large sample counts, a strict zero-difference null rejects tiny sub-resolution OS timer quantization artifacts (~100 ns Windows QPC ticks) or non-exploitable background noise.

To address all three while retaining full Welch continuity, [`crates/ctai-verify/tests/dudect_suite.rs`](../crates/ctai-verify/tests/dudect_suite.rs) runs **both** estimators on randomized **paired** (and **batched** for fast sub-microsecond operations) chronologically ordered timing streams via `ct_analyze_classes` / `ct_analyze_classes_batched`:

- **Randomized Paired & Batched Sampling:** Each pair measures `(f0, f1)` or `(f1, f0)` back-to-back in randomized coin-flip order so common-mode CPU frequency/thermal drift cancels within each pair. Sub-microsecond operations (`ct_eq`, symmetric AEADs, receipt digest checks) run with `FAST_OP_BATCH_ITERS = 64` consecutive invocations per timed observation (dividing the timer floor by `batch_iters`) so coarse `~100 ns` Windows QPC ticks cannot mask sub-tick leaks.
- **Classic Cropped Welch's `t`-test:** Pooled 95th-percentile cropping across both classes combined; fails if `|t| >= 4.5` and fails closed on degenerate zero-variance separated classes, short inputs (`< 8` samples/class), or `NaN`/non-finite timings.
- **Hardened `SILENT` / `RTLF` Non-Parametric 10-Quantile Analysis:**
  - Evaluates **10 empirical quantiles** $\mathcal{Q} = \{0.1, 0.2, \dots, 0.9, 0.95\}$ (Hyndman–Fan Type-7 order statistics — all 9 deciles plus upper-tail `q = 0.95` to detect rare secret-dependent tail branches, with zero normality assumption).
  - Partitions the paired chronological streams into $K = \mathrm{clamp}(\lfloor n / 20 \rfloor, 4, 25)$ time-aligned contiguous blocks, computing within-block quantile differences $d_k(q) = \hat{Q}(b_{1,k}, q) - \hat{Q}(b_{0,k}, q)$.
  - Estimates the $m$-dependent long-run standard error $\mathrm{SE}_q$ across $\{d_k(q)\}_{k=0}^{K-1}$ using a positive semi-definite **Bartlett / Newey-West kernel** with lag bandwidth `lag_m` $= \mathrm{clamp}(\lfloor K / 4 \rfloor, 1, 4)$ and conservative variance floor $\max(\hat{v}_{\text{LR}}, \hat{\gamma}_0)$ with Bessel scaling $\sqrt{\cdot / (K - 1)}$.
  - Defines a tight, **hard-capped** practical equivalence margin:
    $$\Delta = \max\Bigl(\frac{\text{timer\_floor\_ns}}{\text{batch\_iters}},\; \min\bigl(\text{rel\_delta} \times \hat{Q}_0(0.5),\; 50{,}000\text{ ns}\bigr)\Bigr)$$
    with `timer_floor_ns = 125.0 ns`, `rel_delta = 0.01` (`1%` of class-0 median), and absolute cap `MAX_DELTA_CAP_NS = 50_000.0 ns` (`50 µs`, ensuring multi-millisecond PQ operations never tolerate multi-hundred-microsecond leaks).
  - Uses **exact Bonferroni Student-$t_{K-1}$ critical values** across $M = 10$ quantiles ($\alpha_{\text{FWER}} = 0.01$, two-sided per-quantile $\alpha_q = 0.001$, upper-tail $t_{0.9995, K-1}$ via exact lookup table for $1 \le \text{df} \le 30$ and 3-term Cornish–Fisher expansion for $\text{df} > 30$) and explicitly distinguishes two verdicts:
    - **Relevant-difference gate (`silent_pass`):** `true` iff no quantile satisfies $|\hat{\delta}_q| > \Delta$ and $(|\hat{\delta}_q| - \Delta) / \mathrm{SE}_q > t_{\text{crit}}$ (failing closed on zero-variance separated classes or non-finite values). Passing indicates **no statistically significant leak exceeding $\Delta$ was detected** — it does *not* claim affirmative equivalence under high measurement noise.
    - **Affirmative equivalence (`equivalence_established`):** `true` **ONLY** when $|\hat{\delta}_q| + t_{\text{crit}} \cdot \mathrm{SE}_q \le \Delta$ with finite $\mathrm{SE}_q$ for **all 10 quantiles**, so high-noise underpowered runs never claim affirmative equivalence.

### 3.2 Fail-Closed Statistical Self-Tests & Latest Live Run Evidence

- **Deterministic Fail-Closed Self-Tests (in `dudect_suite.rs`):**
  1. `silent_rtlf_engine_catches_synthetic_timing_leak_and_passes_equal_distributions`: verifies equal skewed/ramped/outlier distributions pass while synthetic constant shifts, 20% bimodal tail leaks, and live wall-clock leaks fail.
  2. `ct_analyzer_zero_variance_separated_fails_closed`: verifies separated zero-variance distributions (`se == 0`) fail closed (`welch_pass == false`, `silent_pass == false`, `equivalence_established == false`).
  3. `ct_analyzer_nan_and_short_inputs_fail_closed`: verifies `NaN`/infinite timings and short inputs (`< 8` samples/class) fail closed.
  4. `ct_analyzer_noisy_underpowered_cannot_claim_equivalence`: verifies high-noise underpowered runs never set `equivalence_established = true`.
  5. `ct_analyzer_catches_upper_tail_p95_spike`: verifies rare 7% upper-tail spikes invisible at the median are caught at `q = 0.95`.
- **Latest Verified Local Run (`x86_64-pc-windows-msvc`, `rustc 1.100.1 --release`, `portable_scalar = false`, `2026-12-10`, schema `ctqc.gate4.ct-report.v2`):**
  - **21 / 21** cryptographic timing classes passed **both** cropped Welch (`|t| < 4.5`) and hardened 10-quantile `SILENT`/`RTLF` (`z_excess <= t_crit`, `alpha_fwer = 0.01`, `all_passed = true`, `equivalence_established = 0` honestly recorded on a non-isolated Windows workstation; manually invoked local harness — skipped in per-PR CI via `--skip dudect_`), plus all **5 / 5** deterministic fail-closed analyzer self-tests (`13/13` test functions in `dudect_suite.rs`).
  - Representative measured highlights from the archived `ctqc.gate4.ct-report.v2` run:
    - `ct_eq(64B equal vs diff@0)` (`N = 1,000 × 64` batched): `|t| = 0.409`, `max|δ_q| = 1.6 ns`, `Δ = 2.9 ns`, `max z_excess = 0.000` (`t_crit = 3.745`)
    - `M2 SteNonRepudiationReceipt digest ct_eq` (`N = 1,000 × 64` batched): `|t| = 0.717`, `max|δ_q| = 1.6 ns`, `Δ = 5.6 ns`, `max z_excess = 0.000` (`t_crit = 3.745`)
    - `M2 verify_ste_receipt tampered digest (diff@0 vs diff@63)` (`N = 500 × 64` batched): `|t| = 0.219`, `max|δ_q| = 72.8 ns`, `Δ = 17.2 ns`, `max z_excess = 1.758` (`t_crit = 3.745`)
    - `0x0102 XChaCha20-SIV + RtC-384 open (bad SIV vs bad P)` (`N = 400 × 64` batched): `|t| = 0.756`, `max|δ_q| = 130.6 ns`, `Δ = 53.0 ns`, `max z_excess = 1.224` (`t_crit = 3.883`)
    - `0x0112 AeadSession::open_in_place_detached (bad T_base vs bad P)` (`N = 500 × 64` batched): `|t| = 0.386`, `max|δ_q| = 11.2 ns`, `Δ = 8.6 ns`, `max z_excess = 0.335` (`t_crit = 3.745`)
    - `0x0114 AEGIS-256 + CTX-384 open (bad CT vs bad CTX tag)` (`N = 500 × 64` batched): `|t| = 0.086`, `max|δ_q| = 8.0 ns`, `Δ = 7.5 ns`, `max z_excess = 0.039` (`t_crit = 3.745`)
    - `X25519 DH-KEM decap (valid vs low-order implicit reject)` (`N = 1,000`): `|t| = 0.471`, `max|δ_q| = 2.21 µs`, `Δ = 407.5 ns`, `max z_excess = 0.956` (`t_crit = 3.745`)
    - `X448 DH-KEM decap (valid vs low-order implicit reject)` (`N = 600`): `|t| = 0.037`, `max|δ_q| = 30.72 µs`, `Δ = 3.99 µs`, `max z_excess = 1.496` (`t_crit = 3.745`)
    - `Frodo1344ExpandedKey decap (cached Matrix A, valid vs FO implicit-reject)` (`N = 300`): `|t| = 0.340`, `max|δ_q| = 34.32 µs`, `Δ = 6.25 µs`, `max z_excess = 1.150` (`t_crit = 4.141`)
    - `M2 0x0201 decapsulate_split_custody (valid vs implicit-reject)` (`N = 600`): `|t| = 0.075`, `max|δ_q| = 1.76 µs`, `Δ = 589.0 ns`, `max z_excess = 0.517` (`t_crit = 3.745`)
    - `M2 0x0102 decapsulate_split_custody (valid vs implicit-reject)` (`N = 250`): `|t| = 1.939`, `max|δ_q| = 91.03 µs`, `Δ = 22.43 µs`, `max z_excess = 1.361` (`t_crit = 4.437`)
    - `0x0102 MultiRecip anonymous open (enrolled vs absent)` (`N = 200`): `|t| = 1.499`, `max|δ_q| = 233.22 µs`, `Δ = 50.0 µs`, `max z_excess = 1.841` (`t_crit = 4.781`)
  - All 21 classes also cover `0x0101` KEM combiner/RtC-384/MultiRecip, `FrodoKEM-1344` seed-only & expanded uncached, and `0x0112`/`0x0113`/`0x0114` `open_detached` and `AeadSession::open_in_place_detached`.

### 3.3 Controlled-Host Execution Checklist & Raw JSON Archival

For audit-grade pre-release runs (as opposed to noisy shared developer laptops or virtualized CI runners), execute on a dedicated bare-metal host following this checklist:

1. **Pin CPU Core & Isolate SMT:** Pin execution to an isolated physical core (`taskset -c <core>` on Linux) and avoid sibling hyperthread load.
2. **Stabilize CPU Frequency & Turbo:** Set the CPU governor to `performance` and disable dynamic turbo boost (`echo 1 > /sys/devices/system/cpu/intel_pstate/no_turbo` on Intel Linux, or `cpupower frequency-set -g performance`).
3. **Eliminate Background Contention:** Close concurrent builds, browsers, and AV scanners; build and run strictly in `--release` mode. (Note: `dudect_suite.rs` also holds an internal process-wide `timing_bench_lock()` so individual benchmarks never contend with sibling tests.)
4. **Archive Deterministic Raw JSON Evidence (`CTQC_CT_REPORT_PATH`):** Export schema `ctqc.gate4.ct-report.v2` recording host OS, architecture, build profile, `portable_scalar` flag, `batch_iters`, `t_critical`, `silent_pass`, `equivalence_established`, full Welch stats, and all 10 SILENT/RTLF quantiles (`q0_ns`, `q1_ns`, `diff_ns`, `se_m_dep_ns`, `z_excess`), $\Delta$, $K$, and `lag_m`:

```bash
# Linux controlled-host archival example
CTQC_CT_REPORT_PATH=target/ct-report-release.json \
  taskset -c 2 cargo test --release -p ctai-verify --test dudect_suite -- --nocapture --test-threads=1

# PowerShell archival example
$env:CTQC_CT_REPORT_PATH = "target\ct-report-release.json"
cargo test --release -p ctai-verify --test dudect_suite -- --nocapture
```

---

## 4. Gate 5: Dynamic & Symbolic Binary Constant-Time Verification + Hardware Posture

### 4.1 Dynamic Taint-Tracking: Linux Docker Valgrind `TIMECOP`

[`ci/run_timecop_docker.sh`](../ci/run_timecop_docker.sh) mounts the repository read-only (`/work:ro`) into an `ubuntu:24.04` container with pinned `rustc 1.100.1`, compiles `libctai_ffi.a` and [`ci/timecop_harness.c`](../ci/timecop_harness.c) for **both** default and `portable-scalar` + RustCrypto `soft` profiles, and runs [`ci/run_timecop_binsec.sh`](../ci/run_timecop_binsec.sh) `--valgrind-only`:

- **Coverage:** 5 suites (`0x0102`, `0x0201`, `0x0112`, `0x0113`, `0x0114`), covering `ctai_kem_keygen`, `ctai_seal`, `ctai_open`, cached Matrix $A$ `ctai_kem_key_expand_cached_matrix_a`, `ctai_open_expanded`, `ctai_multi_open`, `ctai_multi_open_expanded` (enrolled & absent), `0x04` streaming (`seal_chunk_into` / `open_chunk_into` / `finish`), and `--mode=taint-all` signing (`ctai_sign`).
- **Verified Evidence (`valgrind-3.24.0`, Debian Trixie `rust:1.100.1-slim-trixie`, `--xml=yes --leak-check=full`, `2026-12-10` — plus prior dual-profile `valgrind-3.22.0` Ubuntu 24.04 run):**
  - **Stage 1 (`--mode=strict-seal`, zero-suppression):** `ERROR SUMMARY: 0 errors from 0 contexts`, `definitely lost: 0 bytes`, `indirectly lost: 0 bytes`.
  - **Stage 2 (`--mode=taint-open`, structured XML audit verifying `<status>RUNNING->FINISHED</status>`, zero `<fatal_signal>`, zero memory leaks, and EVERY `<error>` node):** `total=209` (`mlkem_public_matrix_A=134`, `mlkem_public_ek_unpack=0`, `ctai_public_ek_digest=30`, `final_auth_verdict=45` routed through narrowed `ctai_primitives::declassify_auth_verdict`), **`unexpected=0`** — **zero CTQC secret-dependent branches or secret-indexed memory accesses** along exercised paths. *(Prior `valgrind-3.22.0` Ubuntu 24.04 run also verified exhaustive `--mode=taint-all` across both default `807/807` and `portable-scalar` `762/762` with `0` unclassified findings.)*

### 4.2 Symbolic Binary CT: Linux Docker `BINSEC` & Ledger Donjon `cargo-checkct`

[`ci/run_checkct_binsec_docker.sh`](../ci/run_checkct_binsec_docker.sh) provides a reproducible Linux Docker workflow (with `--dry-run`, `--syntax-check`, `--suite`, `--portable-scalar`, and `--with-timecop` handoff to `ci/run_timecop_docker.sh`) automating two complementary symbolic engines over compiled ELF binaries:

1. **Ledger Donjon `cargo-checkct` (Rust ELF Symbolic Taint-Tracking):** Builds isolated `#[checkct]` verification drivers using `PrivateRng` (symbolic secret taint) and `PublicRng` (public inputs) directly against `/work/crates/{ctai-primitives,ctai-aead,ctai-combiners}`:
   - `ctai-primitives`: `checkct_ct_eq_64b`, `checkct_x25519_dh_kem_decap`, `checkct_x448_dh_kem_decap`
   - `ctai-aead`: `checkct_xchacha20_siv_rtc384_open` (+ `unwrap_dek_ct`), `checkct_turbo_sw_mrae_open_in_place`, `checkct_aegis256_ctx384_open`
   - `ctai-combiners`: `checkct_xwing_split_custody_decap`, `checkct_derive_multirecip_kek`
2. **Direct `BINSEC/Rel` & `BINSEC/Haunted` (`ci/binsec_ct.ini`):** Runs `binsec -sse -checkct -isa x86-64` and `binsec -sse -checkct -sse-spectre-pht -sse-spectre-stl` against the static-linked `ctai-timecop-harness` entrypoints (`ctai_binsec_target_open`, `ctai_binsec_target_multi_open`) with concrete stack pointer and symbolic secret globals (`ctai_binsec_secret_sk`, `ctai_binsec_secret_pt`).

```bash
# Syntax check & dry-run plan verification (no container required)
bash ci/run_checkct_binsec_docker.sh --syntax-check
bash ci/run_checkct_binsec_docker.sh --dry-run

# Full Linux Docker symbolic BINSEC + dynamic Valgrind TIMECOP handoff
bash ci/run_checkct_binsec_docker.sh --suite all --with-timecop
```

- **Current Status:** [`ci/run_checkct_binsec_docker.sh`](../ci/run_checkct_binsec_docker.sh) is verified via `bash -n` (outer and inner container script), `--syntax-check`, and `--dry-run`. Executing the full live `BINSEC/Rel`, `BINSEC/Haunted`, and `cargo-checkct` campaign in Linux CI remains an open pre-v1.0 release exit criterion (tracked in [`docs/v1-production-profile.md`](v1-production-profile.md) §5.2).

### 4.3 Hardware Data-Independent Timing (`FEAT_DIT` / `DitGuard`) & Guarded Memory Posture

Implemented in [`crates/ctai-primitives/src/hw_guard.rs`](../crates/ctai-primitives/src/hw_guard.rs) (one of only two `#[allow(unsafe_code)]` core modules alongside `simd_accel.rs`):

- **ARMv8.4 `FEAT_DIT` (`DitGuard::enter()`):** RAII guard wired across all KEM, signing, AEAD, split-custody, and DRBG secret entrypoints. Guards `mrs`/`msr` access to `PSTATE.DIT` (`S3_3_C4_C2_5`, bit 24) behind runtime `std::arch::is_aarch64_feature_detected!("dit")` (under `std`) or compile-time `cfg!(target_feature = "dit")` (under `#![no_std]`) so older ARMv8.0–v8.3 CPUs never trap with `SIGILL` (`ADR-004`). Intentionally omits `nomem` on the inline `asm!` barriers so LLVM cannot hoist or sink secret memory loads/stores across the `PSTATE.DIT` boundary. Zero-cost no-op on non-`aarch64`.
- **GoFetch / DMP & Speculative Microarchitectural Disclosure:**
  - On AArch64, `PSTATE.DIT` mitigates Apple M3/M4 DMP (`GoFetch`) and helps curb `FLOP` (*USENIX Security 2025*).
  - `PSTATE.DIT` does **NOT** mitigate Apple M1/M2 DMP or `SLAP` (*IEEE S&P 2025*).
  - On x86-64, Intel Data Operand Independent Timing Mode (`DOITM`, `IA32_UARCH_MISC_CTL`, `MSR 0x1B01`) is Ring-0 privileged and cannot be toggled by user-space libraries; security-critical deployments **MUST** enable `DOITM` via host OS / hypervisor policy.
- **Opt-In Page-Isolated Application Custody (`GuardedSecretBox<T: ZeroValidSecret>`):** Opt-in `feature = "std"` application-layer custody container (distinct from internal `#![no_std]` `ZeroizeOnDrop`/`Zeroizing` buffers in `ExpandedDecapsulationKey`/`PreparedSigningKey`) requiring `ZeroValidSecret: Zeroize + Copy` so fork-wiped pages can never exhibit UB or run drop glue on zeroed handles. Uses dedicated page-aligned `mmap` / `VirtualAlloc` allocations bracketed by `PROT_NONE` / `PAGE_NOACCESS` guard pages, 16-byte random pre-payload canary checked via `ct_eq`, `fork_epoch` tracking (`is_fork_wiped()`, `try_as_ref()`, `try_as_mut()`, `into_verified_drop()`), best-effort `mlock` / `VirtualLock` without POSIX shared-page `munlock` collisions, `MADV_DONTDUMP` + `MADV_WIPEONFORK` (Linux/Android) / `MADV_NOCORE` + `INHERIT_ZERO` (BSD) / `MADV_ZERO_WIRED_PAGES` (Apple), and volatile full-page wipe prior to unmap/free, complemented by `set_process_undumpable()`.

---

## 5. Explicit Permitted-Exceptions & Upstream Scope-Boundary Table

### 5.1 Owned CTQC Crates (`ctai-*`)

| Scope | Gate 3 (Native ELF/PE Divisions / HW-SIMD) | Gate 4 (Welch + SILENT/RTLF) | Gate 5 (TIMECOP / BINSEC Secret Branches or Indexing) |
|---|---|---|---|
| `ctai-primitives`, `ctai-combiners`, `ctai-aead`, `ctai-envelope`, `ctai-ffi` *(native ELF/PE targets; `ctai-wasm` targets `wasm32-unknown-unknown` and is audited via Rust source, per-PR `wasm32` strict Clippy, and `portable-scalar` equivalence)* | **0 permitted exceptions** *(enforced in code — `OWN_CRYPTO_PREFIXES` can never be allowlisted; `1,164` symbols scanned in `ctai-verify-harness` linking M2 + M5)* | **0 permitted exceptions** *(all 21 classes under paired/batched 10-quantile `SILENT`/`RTLF` + Welch + fail-closed self-tests)* | **0 permitted exceptions** *(only the single `#[inline(never)]` public-boundary symbol `ctai_primitives::declassify_auth_verdict` converts the final boolean authentication outcome, §5.2)* |

### 5.2 Narrowly Scoped Upstream Dependency & Public-Boundary Allowances

Every non-zero allowance below is strictly scoped to upstream third-party crates or architectural public-output boundaries, bounded in CI scripts, and tracked for pre-v1.0 review:

| Category | Component / Symbol | Exact Scope & Justification | Tracking & Enforcement |
|---|---|---|---|
| **Gate 3 Upstream Public-Param Divs** | `libcrux_ml_dsa::matrix_flat` (max `8` divs)<br>`hqc_kem::sample_fixed_wt_rej` (max `1` div)<br>`hqc_kem::code_decode` (max `2` divs)<br>`curve25519_dalek::as_radix_2w` (max `1` div) | Source-audited divisions operating **exclusively on compile-time/public algorithm parameters** (matrix dimensions, `p.n`, `p.delta`, radix window `w`) — never on secret data. Enforced with hard per-symbol count ceilings in [`ci/check_no_secret_div.py`](../ci/check_no_secret_div.py); `--strict-no-allowlist` disables even these entries. | Automated in Gate 3 CI; `hqc-kem` itself is excluded from `ctqc.prod.v1`. |
| **Gate 5 TIMECOP Public-Boundary Declassifications** | 1. `libcrux_ml_kem::*sample_matrix_A` (`rej_sample` / `sample_from_xof` / `avx2`)<br>2. `libcrux_ml_kem::*build_unpacked_public_key` (`cond_subtract_3329`)<br>3. `EncapsulationKey::from_validated_parts` (`keys.rs`)<br>4. Narrowed final boolean auth verdict symbol **`ctai_primitives::declassify_auth_verdict`** (`crates/ctai-primitives/src/lib.rs`, `#[inline(never)]`) + upstream `aes_gcm_siv::Cipher::decrypt_inout_detached` | Because `ctai-ffi` is tested as a black-box C ABI over `#![forbid(unsafe_code)]` Rust crates without internal Valgrind client-request annotations, taint from `sk_seed` propagates through public seed `rho` / derived public key `ek` and into the single final boolean `Ok` vs `AuthenticationFailed` return value. All CTQC auth-verdict checks route through the single `#[inline(never)]` symbol `ctai_primitives::declassify_auth_verdict` rather than suppressing entire caller functions (`session.rs`/`aegis256.rs`/`multi.rs`). Every stack frame is strictly matched in [`ci/run_timecop_binsec.sh`](../ci/run_timecop_binsec.sh); any other branch or indexing fails immediately. | Automated in `ci/run_timecop_docker.sh`; 0 unclassified findings across 807 (default) and 762 (scalar) traces. |
| **Upstream `libcrux` Zeroization Boundary** | `libcrux-sha3 0.0.12` (`Shake256Xof`, `CShake256`, AVX2 `x4` / NEON `x2` batched sponge stack buffers) | `libcrux-ml-kem` and `libcrux-sha3` carry Tier-1 F* functional/CT proofs, **but** `libcrux-sha3 0.0.12` keeps internal sponge state private without `ZeroizeOnDrop` and leaves transient SIMD sponge stack buffers unzeroized on return (relevant to secret-bearing inputs such as `SLH-DSA` chains). | Open pre-v1.0 blocker tracked in [`docs/tier2-audit-checklist.md`](tier2-audit-checklist.md) and [`docs/v1-production-profile.md`](v1-production-profile.md) §5.2. |
| **Upstream `aes-gcm-siv 0.12.1` Boundary** | `aes-gcm-siv 0.12.1` (`0x0201`, `0x0101`, `0x0112`, `0x0F01` payload AEAD) | Underlying `aes`/`polyval` crates are audited, but the `aes-gcm-siv` composition crate itself is unaudited upstream (Tier 1.5). Gate 4 `dudect` previously exposed a ~41 ns re-encryption timing difference in `decrypt_inout_detached` on MAC failure; CTQC closed this oracle via `blind_tag_on_p_mismatch` (`crates/ctai-aead/src/rtc_cmt4.rs`, `session.rs`) and removed `aes-gcm-siv` completely from `MultiRecip` DEK wrapping (using 100% SW-CT `XChaCha20-SIV`). | Mitigated and continuously regression-tested in Gate 4 & Gate 5 TIMECOP; external audit of composition & hardware/soft dispatch tracked pre-v1.0. |
| **Blocked Upstream Pre-Standard Crate (`HQC-256`)** | `hqc-kem 0.1.0-rc.0` (`pke.rs:147-150`, `sampling.rs:78-83,135-154`) | **NOT permitted in production.** Contains known secret-dependent loop termination, rejection branches, and secret-indexed bit-scatter during decapsulation. Blocked by code-enforced `ctqc.prod.v1` allowlists (`MinimumPolicy::production_v1_*` / `AuditedV1Suite`) and gated behind `ExperimentalSuiteAccess`. | Excluded from `ctqc.prod.v1`; requires upstream CT remediation + finalized NIST FIPS 207 (`0x0111`/`0x0115`) + Gate 5 verification. |
