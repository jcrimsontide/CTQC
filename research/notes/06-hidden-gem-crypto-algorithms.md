# Pillar 6 Research Dossier: Hidden Gem Cryptographic, Arithmetic, Protocol & Post-Quantum Zero-Knowledge Algorithms

> **Project:** CTQC (Crimsontide Quantum Cryptographic)  
> **Pillar Scope:** Constant-Time Arithmetic & SIMD Micro-Gems (Plantard, Harvey/Shoup NTT, `safegcd`, `djbsort`, `VPCLMULQDQ` $\mathbb{F}_2[x]$, Multi-Lane Keccak), Protocol/Transcript/Key-Management Gems (STROBE/Merlin, SPQR RS Braiding, PQ-TreeKEM/CGKA, LWE Key-Homomorphic PRFs & Updatable Encryption, Puncturable/Bloom-Filter 0-RTT Encryption, PQ-OPRF/PQ-PAKE, Threshold ML-DSA/`Raccoon`), and Hash/Code/VOLE-Based PQ Zero-Knowledge Proof Systems (FRI/DEEP-FRI/STIR/WHIR, Binius/FRI-Binius, Ligero/Brakedown, VOLE-in-the-Head/FAEST)  
> **Verification Standard:** Source-Driven Verification (`source-driven-development`). Every algorithm, author list, venue, year, mathematical formula, performance metric, and open-access PDF URL has been verified against primary sources (arXiv, IACR ePrint, TCHES, NIST CSRC, RFC Editor, and official upstream specs/repositories). Any unverified item or discrepancy is explicitly flagged rather than guessed.

---

## Executive Synthesis: Why These "Hidden Gems" Elevate CTQC Beyond Standard PQC Libraries

Most post-quantum libraries stop at wrapping textbook NIST FIPS 203/204/205 reference algorithms around classical protocols. That leaves **three structural gaps** that differentiate a checkbox PQC migration from a next-generation sovereign cryptographic architecture:

1. **Constant-Time Arithmetic & Vector Performance Ceiling (`ctai-primitives`):** Textbook Montgomery/Barrett reductions, naive rejection samplers (`vect_set_random_fixed_weight`), scalar binary polynomial loops, and single-lane Keccak leave both massive speedups ($1.5\times\text{–}3.9\times$) and catastrophic timing side channels (KyberSlash, Guo–Johansson HQC/BIKE timing recovery) on the table. Integrating **Harvey lazy-reduction NTTs**, **Improved Plantard arithmetic** (for 32-bit `#![no_std]` MCUs), **Bernstein–Yang `safegcd`**, **Sendrier / `djbsort` oblivious constant-weight sampling**, **`VPCLMULQDQ` + Karatsuba/Toom-3** for HQC-256, and **4x/8x SIMD + ARMv8 `EOR3` hybrid Keccak** closes every low-level gap.
2. **Protocol-Layer Framing, Asynchronous Ratcheting, Zero-Decrypt Rotation & Practical Threshold Signing (`ctai-envelope`, `ctai-protocols`, `ctai-threshold`):** Hand-rolled domain separation and ad-hoc Fiat-Shamir hashing caused **36 real-world proof-forgery bugs across 12 systems** (Dao et al., IEEE S&P 2023). Replacing ad-hoc hashing with a **STROBE-256 / Merlin-style stateful transcript**, adopting **Signal SPQR systematic Reed-Solomon braiding** for asynchronous PQ ratcheting, deploying **Multi-Recipient PQ-CGKA**, layering **LWE Updatable Encryption** for zero-decrypt key-epoch rotation, using **Bloom Filter Encryption (BFKEM)** for replay-cache-free 0-RTT PQ forward secrecy, enforcing QROM-safe **`(O)CAKE` / lattice-OPRF** authentication, and combining **FIPS-204-compatible Threshold ML-DSA (`Mithril`, ePrint 2026/013)** with **identifiable-abort `TRaccoon`/`Hermine`** turns CTQC into a complete post-quantum systems stack.
3. **Purely Symmetric / Code-Based PQ Zero-Knowledge Proofs (`ctai-zk` / `ctai-verify` / `ctai-threshold`):** Pairings (Groth16, KZG) and discrete-log arguments (Bulletproofs) collapse under Shor's algorithm. Modern transparent, hash/code/VOLE-based systems—**WHIR** (~360 µs verifier), **FRI-Binius** (zero-overhead bitwise Keccak/AES proving over binary towers), **Brakedown** ($O(N)$ linear-time field-agnostic proving over ML-KEM/ML-DSA moduli), and **VOLE-in-the-Head / FAEST** (advanced to **NIST Round 3 in May 2026**, NIST IR 8610)—give CTQC practical post-quantum verifiable key generation (defeating Schmieg `MAL-BIND` attacks), threshold DKG accountability, and zero-knowledge credential attestation.

---

## Part 1: Arithmetic, NTT & Constant-Time Micro-Gems

### 1.1 Plantard Modular Arithmetic (Plantard 2021; Huang et al. TCHES 2022)

* **Primary Sources:**
  * Thomas Plantard, *"Efficient Word Size Modular Arithmetic"*, *IEEE Transactions on Emerging Topics in Computing* (TETC), Vol. 9, No. 3, pp. 1506–1518, July–Sept. 2021 (DOI: [10.1109/TETC.2021.3073475](https://doi.org/10.1109/TETC.2021.3073475); earlier version presented at IEEE ARITH 2021).
  * Junhao Huang, Jipeng Zhang, Haosong Zhao, Zhe Liu, Ray C. C. Cheung, Çetin Kaya Koç, and Donglong Chen, *"Improved Plantard Arithmetic for Lattice-based Cryptography"*, *IACR TCHES* 2022, Issue 4 ([ePrint 2022/956](https://eprint.iacr.org/2022/956.pdf)).
* **Mathematical Formulation:**
  * Traditional Montgomery reduction computes $abR^{-1} \bmod q$ using two multiplications (plus precomputation) for constant-operand multiplication $a \cdot b$ where $b$ is a fixed NTT twiddle factor. Plantard's original 2021 algorithm eliminated one multiplication when multiplying by a constant, but only supported **unsigned** inputs, making it awkward for signed centered lattice NTTs ($[-q/2, q/2)$).
  * Huang et al. (TCHES 2022 / ePrint 2022/956) extended Plantard arithmetic to **signed inputs and outputs** with word size $l$ (e.g., $l = 16$ on 32-bit architectures for ML-KEM's $q = 3329$, or $l = 32$ on 64-bit architectures for ML-DSA's $q = 8380417$) and an offset parameter $\alpha > 0$ controlling the input-range / reduction-tightness tradeoff. Let $q' = q^{-1} \bmod 2^{2l}$ and precompute $b' = b \cdot q' \bmod^{\pm} 2^{2l}$ for each constant twiddle $b$. Then signed Plantard multiplication computes:
    $$\operatorname{Plantard}(a, b) = \left\lfloor \frac{\left(\left\lfloor \frac{[a \cdot b']_{2l}}{2^l} \right\rfloor + 2^\alpha\right) \cdot q}{2^l} \right\rfloor \equiv a \cdot b \cdot \left(-2^{-2l}\right) \pmod{\pm q}$$
    where $[\cdot]_{2l}$ denotes signed reduction modulo $2^{2l}$ (wrapping in a $2l$-bit register—zero instructions!).
* **Verified Speedup & Comparison vs. Montgomery / Barrett:**
  * **Multiplication Count:** Saves **1 multiplication** per constant-twiddle modular multiplication compared to Montgomery/Barrett, and compresses signed modular reduction on ARM Cortex-M4 from **3 cycles (Montgomery)** down to **2 cycles**.
  * **Wider Input Range & Deeper Lazy Reduction:** Because the scaling denominator is $2^{2l}$ rather than $2^l$, Improved Plantard accepts a much larger input range than signed Montgomery reduction while keeping output growth smaller—allowing more NTT butterfly layers before reduction is required.
  * **Empirical Benchmarks (TCHES 2022, ARM Cortex-M4):** **25.02% faster NTT** and **18.56% faster INTT** for CRYSTALS-Kyber ($q = 3329$) compared to state-of-the-art Montgomery implementations, setting records on Cortex-M4 for Kyber and NTTRU.
* **Architectural Tradeoff & CTQC Integration (`ctai-primitives`):**
  * **Where Plantard wins:** 32-bit scalar / embedded `#![no_std]` targets (ARM Cortex-M4, RISC-V RV32) and FPGA/ASIC DSP slices where $16 \times 32 \to 32$ multiply-high (`SMULWB`/`SMULWT`) is single-cycle.
  * **Where Montgomery/Barrett still wins:** Wide 64-bit SIMD targets (`x86_64` AVX2 `vpmulhw` and `aarch64` NEON `sqrdmulh`—see Becker et al., *"Neon NTT"*, TCHES / [ePrint 2021/986](https://eprint.iacr.org/2021/986.pdf)), where parallel 16-bit/32-bit high-multiply vector lanes execute Montgomery/Barrett reductions in lockstep without needing $2l$-bit intermediate widening.
  * **CTAI Rule:** Use formally verified **`libcrux`** AVX2/NEON Montgomery/Barrett NTTs on `x86_64`/`aarch64`, and select **Improved Plantard arithmetic** behind `#[cfg(target_pointer_width = "32")]` for `ctai-primitives` embedded `#![no_std]` builds (with mandatory KyberSlash zero-`div` CI verification).

---

### 1.2 Harvey Butterfly (Lazy Reduction, 2014) & Shoup Precomputed Modular Multiplication

* **Primary Sources:**
  * David Harvey, *"Faster arithmetic for number-theoretic transforms"*, *Journal of Symbolic Computation*, Vol. 60, pp. 113–119, 2014 ([arXiv:1205.2926](https://arxiv.org/pdf/1205.2926.pdf)).
  * Related SIMD formalization: Hanno Becker, Vincent Hwang, Matthias J. Kannwischer, Bo-Yin Yang, and Shang-Yi Yang, *"Neon NTT: Faster Dilithium, Kyber, and Saber on Cortex-A72 and Apple M1"*, *IACR TCHES* ([ePrint 2021/986](https://eprint.iacr.org/2021/986.pdf)); Hanno Becker auto-formalization of modular arithmetic cores ([ePrint 2026/1223](https://eprint.iacr.org/2026/1223.pdf)).
* **Mathematical Formulation:**
  * **Shoup's Precomputed-Quotient Multiplication (NTL):** Given word base $\beta \in \{2^{16}, 2^{32}, 2^{64}\}$, modulus $p < \beta / 2$, input $T \in [0, \beta)$, and fixed twiddle factor $W \in [0, p)$, precompute:
    $$W' = \left\lfloor \frac{W \beta}{p} \right\rfloor$$
    At runtime, estimate the quotient via one high-half multiply and subtract:
    $$Q = \left\lfloor \frac{W' \cdot T}{\beta} \right\rfloor, \qquad R = (W \cdot T - Q \cdot p) \bmod \beta \in [0, 2p)$$
    Notice **zero divisions** and **zero secret-dependent branches** if the trailing `if (R >= p) R -= p` normalization is eliminated.
  * **Harvey's Redundant Representation Butterfly ($p < \beta / 4$):**
    Harvey proved that maintaining coefficients in the redundant interval $[0, 4p)$ across forward Cooley–Tukey (CT) layers (or $[0, 2p)$ in Gentleman–Sande (GS) inverse layers) eliminates the per-butterfly normalization branch entirely. For a CT butterfly with inputs $X, Y \in [0, 4p)$ and Shoup precomputation $W'$:
    1. Conditional-free (or single constant-time mask) clamp on $X$: $X_1 = X - 2p \cdot \mathbb{1}_{X \ge 2p} \in [0, 2p)$ (implemented branchlessly via arithmetic right-shift mask).
    2. Lazy Shoup product: $V = \operatorname{ShoupMul}(Y, W, W') \in [0, 2p)$ (valid even for $Y \in [0, 4p)$ provided $p < \beta / 4$!).
    3. Outputs:
       $$X' = X_1 + V \in [0, 4p), \qquad Y' = X_1 + 2p - V \in [0, 4p)$$
    Full canonical reduction back to $[0, p)$ is deferred until the very end of the $\log_2 N$-layer transform.
* **Constant-Time & Performance Payoff for CTQC:**
  * **Dual Security + Speed Win:** Eliminating inner-loop `if (R >= p)` branches removes BOTH CPU branch-misprediction stalls AND the exact compiler-reintroduced branch class exploited by `CVE-2024-37880` (Clang 15–18 on ML-KEM).
  * **Exact Applicability:** Both **ML-KEM** ($q = 3329 < 2^{16}/4 = 16384$ in 16-bit unsigned/signed lanes!) and **ML-DSA** ($q = 8380417 < 2^{32}/4 = 1.07 \times 10^9$ in 32-bit lanes!) satisfy Harvey's $p < \beta/4$ invariant with huge headroom.
  * **CTAI Integration:** Audit all NTT kernels in `ctai-primitives` (and any custom ZK/NTT engine in `ctai-zk`) to enforce Harvey $[0, 4p)$ lazy bounds + branchless final canonicalization (via `subtle` masks / SIMD `vmin`/`vpminsw`) verified by `ctai-verify` Gate 3 (`check_no_secret_div.py`) and Gate 5 (`BINSEC/Rel`).

---

### 1.3 Bernstein–Yang Constant-Time GCD (`safegcd` / `divsteps`, TCHES 2019)

* **Primary Sources:**
  * Daniel J. Bernstein and Bo-Yin Yang, *"Fast constant-time gcd computation and modular inversion"*, *IACR TCHES* 2019, Issue 3, pp. 340–398 ([ePrint 2019/266](https://eprint.iacr.org/2019/266.pdf); [TCHES 2019/3](https://tches.iacr.org/index.php/TCHES/article/view/8298); project hub & Sage verification scripts: [gcd.cr.yp.to/papers.html#safegcd](https://gcd.cr.yp.to/papers.html#safegcd)).
* **Core Mathematical Innovation:**
  * Classical Euclidean / binary GCD loops terminate in variable iterations and branch on operand magnitudes—making them disastrously vulnerable to timing/cache side channels. Historically, cryptography fell back to Fermat's Little Theorem ($a^{-1} = a^{p-2} \bmod p$), which only works for prime fields (not general moduli or polynomials over $\mathbb{F}_q[x]$) and is slower for large fields or polynomial rings.
  * Bernstein and Yang introduced **`divstep`**, a uniform, branchless transition function over state $(\delta, f, g)$ (with $f$ odd for integers, or $f(0) \neq 0$ for polynomials) that depends **only on the sign of $\delta$ and the single least-significant bit $g \bmod 2$**:
    $$\operatorname{divstep}(\delta, f, g) = \begin{cases} (1 - \delta,\; g,\; (g - f)/2) & \text{if } \delta > 0 \text{ and } g \equiv 1 \pmod 2 \\ (1 + \delta,\; f,\; (g + f)/2) & \text{if } \delta \le 0 \text{ and } g \equiv 1 \pmod 2 \\ (1 + \delta,\; f,\; g/2) & \text{if } g \equiv 0 \pmod 2 \end{cases}$$
    Every branch reduces to a constant-time arithmetic bitmask (`swap = (delta > 0) & (g & 1)`), with zero secret-dependent control flow or memory indexing!
  * **Jump-Step ($2 \times 2$ Matrix Batching):** Because the next $k$ `divsteps` depend only on the bottom $k$ bits of $f$ and $g$, implementations run $k$ tight word-sized `divsteps` (e.g., $k = 59$ or $62$ on 64-bit CPUs) to accumulate a compact $2 \times 2$ transition matrix $M \in \mathbb{Z}^{2 \times 2}$, then apply $M$ to the multi-precision vectors $(f, g)$ and Bézout cofactors $(v, r)$ in bulk—slashing multi-precision overhead.
  * **Provable Worst-Case Iteration Bound:** Strictly deterministic fixed iteration count $m(d)$: Bernstein and Yang proved $m(d) = \lfloor (49d + 57)/17 \rfloor$ for $d \ge 46$ (and $\lfloor (49d + 80)/17 \rfloor$ for $d < 46$), giving $m(255) = 738$ steps for 255-bit Curve25519 and $m(256) = 741$ steps for 256-bit primes; the polynomial variant requires $2d - 1$ steps for degree-$d$ polynomials.
* **Verified Impact & CTQC Integration (`ctai-primitives`):**
  * **Elliptic Curves (`X25519`/`X448`/`Ed25519`):** Outperforms or beats Fermat exponentiation in constant time (widely deployed in production `libsecp256k1`).
  * **Post-Quantum Polynomial Inversion:** Provides unified constant-time polynomial inversion in $\mathbb{F}_q[x]/(P)$ for **NTRU** (`ntruhrss701`), **NTRU Prime** (`sntrup4591761`), and binary/Goppa field arithmetic in **Classic McEliece** (`CTAI-Archive-McEliece-Hybrid`, Suite `0x0F01`), eliminating the `Leaky McEliece` (`ePrint 2023/1536`) keygen inversion timing/cache surfaces.

---

### 1.4 `djbsort` & Constant-Time Sorting Networks: Solving Fixed-Weight Vector Sampling Side Channels

* **Primary Sources:**
  * Daniel J. Bernstein, **`djbsort`** (2018–2026; official portal & verification docs: [sorting.cr.yp.to](https://sorting.cr.yp.to/)).
  * Qian Guo, Clemens Hlauschek, Thomas Johansson, Norman Lahr, Alexander Nilsson, and Robin Leander Schröder, *"Don't Reject This: Key-Recovery Timing Attacks Due to Rejection-Sampling in HQC and BIKE"*, *IACR TCHES* 2022 ([ePrint 2021/1485](https://eprint.iacr.org/2021/1485.pdf)).
  * Nicolas Sendrier, *"Secure Sampling of Constant-Weight Words – Application to BIKE"* ([ePrint 2021/1631](https://eprint.iacr.org/2021/1631.pdf)).
* **The Vulnerability (`ePrint 2021/1485`):**
  * Code-based KEMs (**HQC-256**: length $n = 57{,}637$, secret weight $\omega = 131$, error weight $\omega_e = 149$; **Classic McEliece**; **BIKE**) and lattice schemes (**NTRU**, **NTRU Prime**) must sample secret vectors of exact Hamming weight $\omega$ uniformly from $\binom{n}{\omega}$.
  * Earlier reference implementations used **rejection sampling** (`vect_set_random_fixed_weight`): draw random indices in $[0, n)$ and retry on collision or out-of-range byte draws. Because Fujisaki–Okamoto (FO) decapsulation re-executes fixed-weight sampling deterministically from the decrypted message seed $m'$, **any variable iteration count or variable SHAKE squeeze count leaks whether $m'$ triggered extra rejections**, enabling full secret-key timing recovery in HQC and BIKE (`ePrint 2021/1485`).
* **The Two Constant-Time Hidden Gems & Exact Complexity Tradeoff:**
  1. **Constant-Time Oblivious Sorting Networks (`djbsort`, 2018–2026):**
     * Uses data-oblivious Batcher/Knuth bitonic and odd-even merge-exchange sorting networks vectorized in **AVX2** and **ARM NEON** (`int32`, `uint32`, `int64`, `uint64`, `float32`, `float64`). Execution control flow and memory addresses depend **strictly on array length $N$**, never on values.
     * **Automated Formal Binary Verification (`sortverif`):** Rather than testing $2^N$ inputs (zero-one principle), `djbsort` uses symbolic execution (`angr`/Valgrind `VEX`) plus 2-way-merge decomposition (Knuth / Chung–Ravikumar / Even–Levi–Litman theory) to formally verify compiled machine code against **linear-size input sets**—proving functional correctness AND data-obliviousness of the exact emitted binary!
     * **Sampling via Oblivious Sort:** Pair $N$ random 30-bit keys with target bit values (`1` for the first $\omega$ entries, `0` for the remaining $N - \omega$) and invoke `djbsort`. Optimal when $\omega = \Theta(N)$ (e.g., **NTRU / NTRU Prime** ternary polynomials, **Classic McEliece** permutation generation).
  2. **Sendrier's Constant-Time Modified Fisher–Yates Sampler (`ePrint 2021/1631`) + Hybrid Oblivious Sort for Sparse HQC-256:**
     * For **HQC-256** ($n = 57{,}637$, $\omega \in \{131, 149\}$), sorting all $n = 57{,}637$ words costs $O(n \log^2 n) \approx 1.4 \times 10^7$ compare-exchanges, whereas **Sendrier's constant-time modified Fisher–Yates** draws exactly $\omega$ indices $r_i \in [i, n)$ (via rejection-free fixed-width Barrett/multiply-high scaling with negligible statistical bias $< 2^{-\lambda}$) and resolves duplicates by scanning the prior $i$ chosen positions obliviously:
       ```rust
       // Constant-time support generation in O(w^2) — ~22,201 oblivious cmovs for HQC-256 (w=149)
       // vs. O(n log^2 n) for full-length sorting; ZERO secret-dependent branches or cache lookups!
       for i in (0..W).rev() {
           let mut pos = i + barrett_range_scale(rand_u32[i], N - i);
           let mut collision = Choice::from(0u8);
           for j in (i + 1)..W {
               collision |= pos.ct_eq(&support[j]);
           }
           // If pos already in support[i+1..W], deterministically substitute i (guaranteed unused!)
           pos = u32::conditional_select(&pos, &(i as u32), collision);
           support[i] = pos;
       }
       ```
     * **Critical Cache-Side-Channel Guard (Support-to-Bitvector Conversion):** Converting `support[0..W]` into the 901-word dense bitvector $v \in \mathbb{F}_2^{57637}$ MUST NOT index `v[support[i] / 64] |= 1 << (support[i] % 64)` directly (that leaks `support[i]` via L1D cache lines!). Instead, `ctai-primitives` either scans all $W$ support indices against each 64-bit word block with constant-time `ct_eq` masks ($901 \times 149 \approx 134{,}249$ SIMD operations—microseconds in AVX2/NEON!) or sorts the tiny $W$-element support via `djbsort` before an oblivious linear sweep.
* **CTAI Integration (`ctai-primitives`, `ctai-verify`):** Mandate Sendrier $O(\omega^2)$ + oblivious SIMD scatter for **`HQC-256`** (`SuiteId 0x0101`/`0x0103`), and `djbsort`-style verified sorting networks for **`Classic McEliece`** (`SuiteId 0x0F01`), validated by `dudect` (Gate 4) and Valgrind TIMECOP / `BINSEC/Rel` (Gate 5).

---

### 1.5 `PCLMULQDQ` / `VPCLMULQDQ` + Karatsuba & Toom-Cook Binary Polynomial Multiplication for HQC-256

* **Primary Sources:**
  * Jean-Marc Robert and Pascal Véron, *"Faster Multiplication over $\mathbb{F}_2[X]$ using AVX512 instruction set and VPCLMULQDQ instruction"* ([arXiv:2201.10473](https://arxiv.org/pdf/2201.10473.pdf)).
  * NIST IR 8545 (*Status Report on the Fourth Round of the NIST PQC Standardization Process*, March 2025, selecting HQC) and HQC Specification v5.1 (`hqc-specifications-v5.1.pdf`, [pqc-hqc.org](https://pqc-hqc.org/)).
* **Why This Is the Performance Bottleneck for `CTAI-Sovereign-Max-HQC`:**
  * HQC-256 operates in the cyclic binary polynomial ring $\mathcal{R} = \mathbb{F}_2[X]/(X^{57637} - 1)$. Every key generation, encapsulation, and decapsulation performs large binary polynomial multiplications of degree $n = 57{,}637$ (901 64-bit limbs), dominating total runtime.
  * Crucially, binary polynomial multiplication over $\mathbb{F}_2[X]$ is **carry-free** (addition is XOR), making it both naturally constant-time and ideally suited to hardware carry-less multiplication instructions:
    * **x86-64 SSE/AVX2 (`PCLMULQDQ`):** 1 pair of $64 \times 64 \to 128$-bit carry-less multiplications per instruction.
    * **x86-64 AVX-512 (`VPCLMULQDQ`):** **4 parallel pairs** of $64 \times 64 \to 128$-bit carry-less multiplications inside a single 512-bit `ZMM` register!
    * **ARMv8-A / Apple Silicon (`PMULL` / `PMULL2`):** 128-bit NEON carry-less $64 \times 64 \to 128$-bit multiply (`vmull_p64` / `vmull_high_p64`).
* **Verified Algorithmic Crossover Thresholds & Speedups (`arXiv:2201.10473`):**
  * **Instruction Reduction:** `VPCLMULQDQ` cuts total instruction count by roughly **$3\times$** versus AVX2 `PCLMULQDQ`, yielding up to **39% faster** core multiplication kernels.
  * **Optimal Recursion Crossover:**
    * On **AVX2**, recursive **Karatsuba** ($O(n^{\log_2 3}) \approx O(n^{1.585})$) beats schoolbook starting at **128-bit** operands.
    * On **AVX-512 (`VPCLMULQDQ`)**, direct schoolbook remains optimal up to **256-bit** operands because 4-wide ZMM carry-less operations saturate execution ports without split/recombine overhead; above 256 bits, recursive **Karatsuba** transitioning at higher limbs to **Toom-Cook-3** ($O(n^{\log_3 5}) \approx O(n^{1.465})$) achieves peak throughput.
  * **End-to-End HQC Gain:** Integrating `VPCLMULQDQ` + Karatsuba/Toom-3 yields up to **12% faster full HQC keypair generation** on AVX-512 CPUs while remaining 100% constant-time (zero secret-dependent branches or memory accesses).
* **CTAI Integration (`ctai-primitives`):** Provide runtime CPU feature dispatch (`is_x86_feature_detected!("vpclmulqdq")` → AVX-512 256-bit basecase + Karatsuba/Toom-3; `pclmulqdq` → AVX2 128-bit basecase + Karatsuba/Toom-3; `aarch64` `pmull` → NEON Karatsuba; portable `#![no_std]` bitsliced fallback) inside the `HQC-256` adapter.

---

### 1.6 4x / 8x Multi-Lane Batched Keccak / SHAKE256 SIMD (AVX2 / AVX-512 / AArch64 NEON + `FEAT_SHA3`)

* **Primary Sources:**
  * Hanno Becker and Matthias J. Kannwischer, *"Hybrid scalar/vector implementations of Keccak and SPHINCS+ on AArch64"*, *INDOCRYPT 2022* ([ePrint 2022/1243](https://eprint.iacr.org/2022/1243.pdf)).
  * NIST FIPS 202 (*SHA-3 Standard*, [nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf)) & NIST SP 800-185 (*SHA-3 Derived Functions: cSHAKE, KMAC, TupleHash, ParallelHash*, [nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-185.pdf](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-185.pdf)).
  * Upstream implementations: eXtended Keccak Code Package (**XKCP**, [github.com/XKCP/XKCP](https://github.com/XKCP/XKCP)), Cryspen formally verified **`libcrux-sha3`** ([github.com/cryspen/libcrux](https://github.com/cryspen/libcrux)).
* **Microarchitectural Vector Mechanics:**
  * A single `Keccak-f[1600]` state consists of $25$ lanes of $64$ bits ($5 \times 5 \times 64 = 1600$ bits). Standard single-stream hashing suffers from serial data dependencies across the 24 rounds ($\theta, \rho, \pi, \chi, \iota$), underutilizing wide SIMD ALUs.
  * **Multi-Lane Interleaving:** Packing $k$ independent `Keccak-f[1600]` states lane-by-lane into vector registers executes $k$ parallel sponges at nearly the cost of one:
    * **x86-64 AVX2 (`4x`):** 4 independent 64-bit lanes per 256-bit `YMM` register (25 YMM logical state vectors).
    * **x86-64 AVX-512 (`8x`):** 8 independent 64-bit lanes per 512-bit `ZMM` register, exploiting native `VPTERNLOGD`/`VPTERNLOGQ` (3-input lookup-table bitwise ops collapsing $\theta$ 5-way XORs and $\chi$ `a ^ (~b & c)` into single instructions!) and `VPROLQ` vector rotations—delivering **1.5×–1.6× end-to-end speedups** over AVX2 in ML-KEM/ML-DSA/SLH-DSA workloads (Intel / `liboqs` benchmarks).
    * **AArch64 Hybrid Scalar+NEON (`ePrint 2022/1243`) & `FEAT_SHA3` Extensions:**
      * On ARMv8 cores *without* `FEAT_SHA3` (Cortex-A55/A510/A78/X1/X2), Becker & Kannwischer combined barrel-shifter rotation elimination on the scalar integer pipeline concurrently with 2-way NEON vector Keccak (creating **3-, 4-, and 5-way hybrid pipelines**), achieving up to **$1.89\times$ faster SPHINCS+ signing**.
      * On ARMv8.2+ / Apple M1–M4 / Neoverse V1+ cores *with* **`FEAT_SHA3`**, dedicated instructions—**`EOR3`** (3-way XOR), **`RAX1`** (rotate-left-1 and XOR for $\theta$), **`XAR`** (XOR and rotate-right for $\theta+\rho$), and **`BCAX`** (bit-clear and XOR for $\chi$)—collapse entire Keccak round sub-steps into single-cycle SIMD instructions.
* **Direct Multiplier Across All CTQC Primitives:**

| CTAI Primitive / Module | Independent Keccak Streams Available | Optimal Batch Width | Bottleneck Share of Runtime |
| :--- | :--- | :--- | :--- |
| **`ML-KEM-1024`** (`ctai-primitives`) | $4 \times 4 = 16$ matrix $\hat{A}$ polynomials (`SHAKE128`) + $4$ noise polys (`SHAKE256`) | `4x` (AVX2/NEON) or `8x` (AVX-512) | ~60–70% of KeyGen/Encaps/Decaps |
| **`ML-DSA-87`** (`ctai-primitives`) | $8 \times 7 = 56$ matrix $\hat{A}$ polynomials + $8/7$ secret/mask polys | `4x` / `8x` | ~55–65% of KeyGen/Sign/Verify |
| **`SLH-DSA-SHAKE-256s/f`** (`ctai-primitives`) | Parallel WOTS+ chains, FORS leaves, XMSS hypertree nodes | `4x` / `8x` (or `5x` hybrid AArch64) | >95% of Sign/Verify |
| **`FrodoKEM-1344-SHAKE`** (`ctai-primitives`) | $1344$ independent rows of matrix $A$ (`SHAKE128`) | `4x` / `8x` | >75% of KeyGen/Encaps/Decaps |
| **`KMAC256` Streaming AEAD / CMT-4** (`ctai-aead`) | Parallel 64 KiB stream chunks via `ParallelHash` / chunked `KMAC256` | `4x` / `8x` | Dominant on software-only CPUs |

---

## Part 2: Protocol, Transcript, Ratcheting & Key-Management Hidden Gems

### 2.1 STROBE & Merlin: Stateful Sponge Transcript Framing (Eliminating Weak Fiat–Shamir & Domain-Separation Bugs)

* **Primary Sources:**
  * Mike Hamburg, *"The STROBE protocol framework"*, [ePrint 2017/003](https://eprint.iacr.org/2017/003.pdf) (2017).
  * Henry de Valence (with Isis Lovecruft and Oleg Andreev), **Merlin** ([merlin.cool](https://merlin.cool/)).
  * Quang Dao, Jim Miller, Opal Wright, and Paul Grubbs, *"Weak Fiat-Shamir Attacks on Modern Proof Systems"*, *IEEE Symposium on Security and Privacy (S&P)* 2023 ([ePrint 2023/691](https://eprint.iacr.org/2023/691.pdf)).
* **The Real-World Failure Mode (`ePrint 2023/691`):**
  * Manually concatenating byte slices into `SHA3-512(...)` across multi-round protocols, combiners, and zero-knowledge proofs breeds three fatal bugs: (1) **ambiguous concatenation** ($a \parallel b = a' \parallel b'$ when lengths vary), (2) **cross-protocol domain collision**, and (3) **Weak Fiat–Shamir** (forgetting to hash public inputs/statement parameters before deriving challenges). Dao et al. (IEEE S&P 2023) audited production ZK codebases and uncovered **36 weak Fiat–Shamir vulnerabilities across 12 proof systems**, constructing practical proof forgeries in Bulletproofs, Plonk, Spartan, and Wesolowski VDFs.
* **How STROBE + Merlin Eliminates the Entire Bug Class:**
  * **STROBE (`ePrint 2017/003`):** Turns `Keccak-f[1600]` in duplex mode into a single stateful transcript engine where every operation carries an explicit 1-byte control flag (`I/A/C/T/M/K` for Direction, Application, Cipher, Transport, Meta, Key) plus automatic unambiguous padding. Because every subsequent squeeze depends cryptographically on the *entire* sequence of prior operations and their exact types, two transcripts with different operation boundaries or labels can never collide.
  * **Merlin API Pattern:** Wraps STROBE in a zero-ambiguity Rust transcript object:
    * `transcript.append_message(label, data)` — absorbs `meta-AD(label || u32le(data.len()))` followed by `AD(data)`.
    * `transcript.challenge_bytes(label, &mut dst)` — absorbs `meta-AD(label || u32le(dst.len()))` and squeezes `PRF(dst.len())`.
    * **`TranscriptRng` (Synthetic Nonce Defense):** Rekeys a forked copy of the live transcript with secret witness bytes + OS CSPRNG entropy (inspired by STROBE's hedged nonce generation), guaranteeing that even a totally broken OS RNG degrades gracefully to deterministic witness-bound signing (FIPS 204 hedged mode!) rather than catastrophic nonce reuse.
* **Critical Post-Quantum Capacity Upgrade for CTQC (`ctai-transcript`):**
  * **⚠️ Warning on Upstream Merlin:** Standard `merlin` hardcodes **`STROBE-128`** (Keccak-f[1600] capacity $c = 256$ bits, rate $r = 1344$ bits / 168 bytes). While $c = 256$ gives 128-bit classical collision security, against a BHT quantum collision adversary ($O(2^{n/3})$) a 256-bit inner capacity falls short of CTAI's **NIST Level 5** target!
  * **CTAI Mandate:** Implement a tiny `#![no_std]` **`CtaiTranscript`** over **`STROBE-256`** (`Keccak-f[1600]` with **capacity $c = 512$ bits**, rate $r = 1088$ bits / 136 bytes—identical security margin to `SHAKE256` / `KMAC256`!) backed by `libcrux-sha3`. Use `CtaiTranscript` uniformly across `ctai-combiners`, `ctai-protocols` (KEMTLS / PQ-Noise / SPQR / OCAKE), `ctai-threshold` (Threshold ML-DSA / TRaccoon Fiat–Shamir), and `ctai-zk` (WHIR / Binius / VOLEitH).

---

### 2.2 Systematic Reed–Solomon Braiding over $\mathbb{F}_{256}$ / $\mathbb{F}_{2^{16}}$ (Signal SPQR / ML-KEM Braid)

* **Primary Sources:**
  * Signal Messenger, *The ML-KEM Braid Protocol Specification* (Oct 2025; [signal.org/docs/specifications/mlkembraid/](https://signal.org/docs/specifications/mlkembraid/)) and *The Double Ratchet Algorithm* ([signal.org/docs/specifications/doubleratchet/](https://signal.org/docs/specifications/doubleratchet/)).
  * Official Rust implementation + `hax`/F\* formal verification modules: [github.com/signalapp/SparsePostQuantumRatchet](https://github.com/signalapp/SparsePostQuantumRatchet) (`src/encoding/polynomial.rs`, `src/chain.rs`).
* **The Asynchronous PQ Ratchet Problem:**
  * Classical Double Ratchet attaches a 32-byte X25519 public key to every message header. Naive PQ Double Ratchet would attach a 1,184–1,568 byte ML-KEM key/ciphertext (or **~16–22 KiB** for CTAI's triple-hedge `ML-KEM-1024 + HQC-256`!), exploding per-message header overhead—and naive fragmentation fails when packets arrive out-of-order or get dropped over asynchronous messaging networks.
* **The Hidden Gem Algorithm (Systematic Reed–Solomon Braiding):**
  * Signal's **SPQR** (Sparse Continuous Key Agreement, braided in parallel with X25519 Double Ratchet into a **"Triple Ratchet"**) encodes each PQ encapsulation key $ek$ or ciphertext $ct$ of $K$ fixed-size data chunks $m_0, \dots, m_{K-1}$ as evaluations of a degree-$(K-1)$ polynomial $P(x)$ over a finite field $\mathbb{F}_q$ ($\mathbb{F}_{256}$ or $\mathbb{F}_{2^{16}}$):
    1. **Systematic Phase (chunks $0 \dots K-1$):** Transmit raw chunks $m_0, \dots, m_{K-1}$ directly (zero decoding work on lossless links!).
    2. **Erasure-Coded Parity Phase (chunks $j \ge K$):** Continue emitting incremental Reed–Solomon evaluations $c_j = P(\alpha_j)$ piggybacked onto subsequent messages until the peer acknowledges receipt.
    3. **Any-$K$ Reconstruction:** As soon as the peer receives **any $K$ distinct chunks** (in any order, surviving arbitrary packet drops), Lagrange / Vandermonde polynomial interpolation recovers $ek$ or $ct$ completely, advancing the PQ ratchet epoch and mixing the freshly derived ML-KEM shared secret into the symmetric root chain!
  * **Bandwidth & Security Properties:** Constant tiny header overhead per message (tunable chunk size, e.g., 42–64 bytes), full resilience to packet loss/reordering, continuous PQ Forward Secrecy (FS) and Post-Compromise Security (PCS) without stalling conversation flow.
* **Concrete CTQC Integration (`ctai-protocols`):**
  * **Crucial Field-Size Engineering Note for `CTAI-Sovereign-Max-HQC`:** Over $\mathbb{F}_{256}$, a Reed–Solomon codeword can have at most $255$ non-zero evaluation points. While $\mathbb{F}_{256}$ suffices for ML-KEM-768 (~1.1 KiB in 42-byte chunks = ~28 source chunks), braiding CTAI's full **Triple-Hedge (`ML-KEM-1024` + `HQC-256`, ~16–22 KiB)** at 64-byte chunks requires $K \approx 250\text{–}350$ source chunks—exceeding $\mathbb{F}_{256}$!
  * **CTAI Design:** Use **$\mathbb{F}_{2^{16}}$** (supported natively in SPQR's polynomial encoding design!) with carry-less `PCLMULQDQ`/`PMULL` Galois field arithmetic for `CTAI-Sovereign-Max-HQC` braiding, and optionally run an **interleaved dual-cadence braid**: fast ML-KEM-1024 epochs every $M$ messages + slower HQC-256 hedge epochs braided in parallel so neither latency nor single-family diversity is compromised.

---

### 2.3 PQ-TreeKEM & Multi-Recipient Continuous Group Key Agreement (CGKA / MLS RFC 9420)

* **Primary Sources:**
  * Joël Alwen, Sandro Coretti, Yevgeniy Dodis, and Yiannis Tselekounis, *"Security Analysis and Improvements for the IETF MLS Standard for Group Messaging"*, *CRYPTO 2020* ([ePrint 2019/1189](https://eprint.iacr.org/2019/1189.pdf)).
  * R. Barnes, B. Beurdouche, R. Robert, J. Millican, E. Omara, and K. Cohn-Gordon, **IETF RFC 9420**: *The Messaging Layer Security (MLS) Protocol* (July 2023; [rfc-editor.org/info/rfc9420](https://www.rfc-editor.org/info/rfc9420)).
  * IETF MLS Working Group: **`draft-ietf-mls-pq-ciphersuites`** (*ML-KEM and Hybrid Cipher Suites for MLS*).
  * Keitaro Hashimoto, Shuichi Katsumata, Eamonn Postlethwaite, Thomas Prest, and Bas Westerbaan, *"A Concrete Treatment of Efficient Continuous Group Key Agreement via Multi-Recipient PKEs"* ([ePrint 2021/1407](https://eprint.iacr.org/2021/1407.pdf)).
* **Complexity & The PQ Bandwidth Bottleneck:**
  * **TreeKEM (Alwen et al. CRYPTO 2020 / RFC 9420):** Arranges $N$ group members at leaves of a left-balanced binary ratchet tree. Updating a member's key encrypts path secrets to only $O(\log N)$ copath subtrees rather than $O(N)$ members, giving $O(\log N)$ update cost in classical ECDH (HPKE) groups—and seamlessly accepts generic IND-CCA post-quantum KEMs (`ML-KEM`, `X-Wing`, or CTAI Triple-Hedge KEMs) without altering the tree invariants.
  * **Alwen et al. Forward-Secrecy Warning:** Standard TreeKEM suffers a forward-secrecy degradation window when intermediate tree nodes remain un-updated across epochs (resolved via key-deletion schedules and puncturable/updatable PKE in Alwen et al. `2019/1189`).
  * **The Hidden Gem — Multi-Recipient PKE / Chained CmPKE (`ePrint 2021/1407`):** Because PQ KEM ciphertexts (ML-KEM-1024: 1,568 B; HQC-256: ~14.4 KiB) are $50\times\text{–}450\times$ larger than 32-byte X25519 keys, naive PQ-TreeKEM's $\Omega(N \log N)$ total broadcast/tree bandwidth hurts mobile and bandwidth-limited fleets. Hashimoto et al. (`ePrint 2021/1407`) showed that **Multi-Recipient PKE (mPKE / mKEM)**—where randomness/polynomial $u = A^T r + e_1$ is *shared* across all $k$ recipients while only the small per-recipient ciphertext components $v_i = t_i^T r + e_{2,i} + \lfloor q/2 \rceil m$ vary—yields **Chained CmPKE**, a PQ-ready CGKA with **$O(N)$ upload and $O(1)$ per-member download**, processing commits in **<100 ms** for large groups!
* **CTQC Integration (`ctai-protocols`, `ctai-envelope`):**
  * Implement **PQ-TreeKEM** over `ctai-combiners` (aligned with RFC 9420 & `draft-ietf-mls-pq-ciphersuites`) for dynamic enterprise/mesh groups ($N$ up to tens of thousands).
  * Expose **Multi-Recipient KEM compression (mKEM)** inside `ctai-envelope`'s `MultiRecip` (`0x02`) envelope type when sending to large static recipient lists, sharing ML-KEM randomness where provably safe (under explicit multi-recipient CCA2 binding!).

---

### 2.4 Key-Homomorphic PRFs & Updatable Encryption from LWE (Zero-Decrypt PQ Key Rotation at Rest)

* **Primary Sources:**
  * Dan Boneh, Kevin Lewi, Hart Montgomery, and Ananth Raghunathan, *"Key Homomorphic PRFs and Their Applications"*, *CRYPTO 2013* ([ePrint 2015/220](https://eprint.iacr.org/2015/220.pdf)).
  * Anja Lehmann and Björn Tackmann, *"Updatable Encryption with Post-Compromise Security"*, *EUROCRYPT 2018* ([ePrint 2018/118](https://eprint.iacr.org/2018/118.pdf)).
  * Colin Boyd, Gareth T. Davies, Kristian Gjøsteen, and Yao Jiang, *"Fast and Secure Updatable Encryption"* (SHINE), *CRYPTO 2020* ([ePrint 2019/1457](https://eprint.iacr.org/2019/1457.pdf)).
  * Yao Jiang, *"The Direction of Updatable Encryption does not Matter Much"* ([ePrint 2020/622](https://eprint.iacr.org/2020/622.pdf)).
  * Ryo Nishimaki, *"The Direction of Updatable Encryption Does Matter"*, *PKC 2022* ([ePrint 2021/221](https://eprint.iacr.org/2021/221.pdf)).
* **Core Mathematical Mechanism:**
  * **LWE Almost-Key-Homomorphic PRF (`Boneh et al., ePrint 2015/220`):** A PRF $F : \mathcal{K} \times \mathcal{X} \to \mathcal{Y}$ is key-homomorphic if $F(k_1, x) + F(k_2, x) = F(k_1 + k_2, x)$ (or within a small bounded rounding error $\pm 1$ in LWE: $F(\mathbf{s}, x) = \lfloor \langle \mathbf{A}_x, \mathbf{s} \rangle \rceil_p$ via GGM/binary-tree LWE gadgets $\mathbf{A}_x = \prod \mathbf{A}_{i, x_i}$).
  * **Zero-Decrypt Ciphertext Key Rotation (Updatable Encryption):** A data owner with key $k_e$ stores encrypted objects $C_e = \operatorname{Enc}(k_e, M)$ on an untrusted cloud/object store. At epoch $e+1$, the owner generates a compact **update token** $\Delta_{e \to e+1} = \operatorname{NextToken}(k_e, k_{e+1})$ and sends *only* $\Delta_{e \to e+1}$ to the untrusted server. The server transforms every stored ciphertext in place:
    $$C_{e+1} \leftarrow \operatorname{Upd}(\Delta_{e \to e+1}, C_e)$$
    such that $C_{e+1}$ decrypts under $k_{e+1}$, is **unlinkable** to $C_e$ (ciphertexts re-randomized / IND-UE-CPA), and the server **never learns $M$, $k_e$, or $k_{e+1}$**!
  * **Bi-Directional vs. Backward-Leak Uni-Directional Security (`Jiang 2020/622` vs. `Nishimaki 2021/221`):**
    * In naive key-homomorphic rotation ($\Delta_{e \to e+1} = k_{e+1} - k_e$), an attacker who compromises both the update token $\Delta_{e \to e+1}$ and $k_{e+1}$ trivially recovers old key $k_e = k_{e+1} - \Delta$ (breaking forward security!).
    * **Nishimaki (`ePrint 2021/221`, PKC 2022)** resolved this under standard **Decisional-LWE** by constructing a **post-quantum backward-leak uni-directional UE scheme** where update tokens allow updating ciphertexts forward without letting compromised future keys + tokens invert backward to compromise historical keys.
* **Concrete CTQC Integration (`ctai-envelope` `key_epoch` rotation):**
  * **Architectural Honesty on Bulk vs. DEK-Wrapping Rotation:** Pure LWE Updatable Encryption carries nontrivial lattice ciphertext expansion ($>10\times$ for naive LWE payloads), making it impractical for petabyte video/blob storage directly.
  * **Two-Tier CTAI Strategy:**
    1. *Small High-Value Records (KMS secrets, database credential columns, `CTAI-PQ-ENV` wrapped DEKs):* Apply **LWE Updatable Encryption (`ePrint 2020/622` / `2021/221`)** directly so an untrusted KMS/storage proxy can rotate keys at rest on every `key_epoch` bump without touching plaintext.
    2. *Large Bulk Payloads:* Clearly document in `ctai-envelope` that rotating only the LWE-UE-wrapped DEK achieves **KEK-level rotation** (protecting against future KEK compromise), whereas defending against past DEK exposure still requires re-encrypting the `CTAI-AEAD` bulk ciphertext stream.

---

### 2.5 Puncturable Encryption, Bloom Filter Encryption & Forward-Secure PKE (0-RTT PQ Forward Secrecy)

* **Primary Sources:**
  * Ran Canetti, Shai Halevi, and Jonathan Katz, *"A Forward-Secure Public-Key Encryption Scheme"*, *EUROCRYPT 2003* ([ePrint 2003/083](https://eprint.iacr.org/2003/083.pdf)).
  * Matthew Green and Ian Miers, *"Forward Secure Asynchronous Messaging from Puncturable Encryption"*, *IEEE Symposium on Security and Privacy (S&P)* 2015 (DOI: [10.1109/SP.2015.26](https://doi.org/10.1109/SP.2015.26)).
  * David Derler, Kai Gellert, Tibor Jager, Daniel Slamanig, and Christoph Striecks, *"Bloom Filter Encryption and Applications to Efficient Forward-Secret 0-RTT Key Exchange"*, *EUROCRYPT 2018* / *Journal of Cryptology* 2021 ([ePrint 2018/199](https://eprint.iacr.org/2018/199.pdf)).
  * Willy Susilo, Dung Hoang Duong, Huy Quoc Le, and Josef Pieprzyk, *"Puncturable Encryption: A Generic Construction from Delegatable Fully Key-Homomorphic Encryption"*, *ESORICS 2020* ([ePrint 2020/882](https://eprint.iacr.org/2020/882.pdf)).
  * Valerio Cini, Sebastian Ramacher, Daniel Slamanig, and Christoph Striecks, *"CCA-Secure (Puncturable) KEMs from Encryption With Non-Negligible Decryption Errors"* ([ePrint 2020/1548](https://eprint.iacr.org/2020/1548.pdf)).
* **The 0-RTT Forward Secrecy Dilemma:**
  * In 0-RTT transport (TLS 1.3 early data, QUIC, asynchronous store-and-forward messaging), the client encrypts its first flight under a static/semi-static server public key before any server interaction. If the server is compromised later, **all past 0-RTT messages encrypted under that static key are retroactively decrypted**—and preventing replay requires unbounded server-side strike registers.
* **Evolution from Epoch FS-PKE → Puncturable Encryption → PQ Bloom Filter KEM (BFKEM):**
  1. **CHK03 (`ePrint 2003/083`):** Binary-tree HIBE deletes secret keys per coarse time epoch $t$; all messages within the same epoch remain exposed if the server is compromised mid-epoch.
  2. **Green–Miers PE (IEEE S&P 2015):** Fine-grained per-message revocation via `sk' ← Punc(sk, tag)` so decrypting a single message immediately destroys the ability to decrypt that ciphertext again—but classical pairing/HIBE constructions grew secret keys linearly with punctures.
  3. **Bloom Filter Encryption (`Derler et al., ePrint 2018/199`):** Accepts a tiny, tunable decryption false-positive error $p_{\text{fp}} \approx 2^{-k}$ (matching a standard $m$-bit Bloom filter with $k$ hash functions $H_1, \dots, H_k : \{0,1\}^* \to [m]$). The secret key starts as $m$ independent IB-KEM / leaf secret keys $\{sk_1, \dots, sk_m\}$; encrypting under ciphertext tag $t$ encapsulates to the $k$ indices $H_1(t), \dots, H_k(t)$ (e.g., via $k$-out-of-$k$ or $1$-out-of-$k$ threshold/secret-sharing); **puncturing simply overwrites (zeroizes!) the $k$ secret slots $sk_{H_1(t)}, \dots, sk_{H_k(t)}$ in $O(k)$ time and strictly shrinking memory!**
  4. **Post-Quantum Lattice & Code Instantiations (`ePrint 2020/882` & `2020/1548`):**
     * **Susilo et al. (`ePrint 2020/882`):** First generic LWE-based PQ Puncturable Encryption from delegatable fully key-homomorphic encryption.
     * **Cini et al. (`ePrint 2020/1548`):** Constructed **CCA-secure Post-Quantum Bloom Filter KEMs (BFKEMs)** generically from **lattices (LWE) and error-correcting codes**, formally handling the non-negligible decryption error rates inherent in lattice/code encryption and Bloom-filter collisions!
* **CTQC Integration (`ctai-protocols`):**
  * Integrate a **PQ-BFKEM** mode into `ctai-protocols`'s `KEMTLS` / `PQ-Noise` **0-RTT early-data** handshake: the server holds a bounded, `ZeroizeOnDrop`-managed array of $m$ epoch leaf secrets (e.g., rotated hourly), punctures $k$ slots in constant-time memory wipes on every 0-RTT packet, and gains **instant per-connection PQ Forward Secrecy AND replay rejection with strictly bounded $O(m)$ RAM**.

---

### 2.6 PQ-OPRF & PQ-PAKE (`CAKE` / `OCAKE`, Lattice OPRF, and PQ-OPAQUE)

* **Primary Sources:**
  * Stanislaw Jarecki, Hugo Krawczyk, and Jiayu Xu, *"OPAQUE: An Asymmetric PAKE Protocol Secure Against Pre-Computation Attacks"*, *EUROCRYPT 2018*; standardized as **IRTF CFRG RFC 9807** (*The OPAQUE Augmented PAKE Protocol*, July 2025; [rfc-editor.org/info/rfc9807](https://www.rfc-editor.org/info/rfc9807)), building on **RFC 9497** (*OPRFs Using Prime-Order Groups*).
  * Hugo Beguinet, Céline Chevalier, David Pointcheval, Thomas Ricosset, and Mélissa Rossi, *"GeT a CAKE: Generic Transformations from Key Encapsulation Mechanisms to Password Authenticated Key Exchanges"* ([ePrint 2023/470](https://eprint.iacr.org/2023/470.pdf)).
  * Nouri Alnahawi, Kathrin Hövelmanns, Andreas Hülsing, Silvia Ritsch, and Alexander Wiesmaier, *"Towards Post-Quantum Secure PAKE — A Tight Security Proof for OCAKE in the BPR Model"* ([ePrint 2023/1368](https://eprint.iacr.org/2023/1368.pdf)).
  * Kathrin Hövelmanns, Andreas Hülsing, Mikhail Kudinov, and Silvia Ritsch, *"CAKE Requires Programming – On the Provable Post-Quantum Security of (O)CAKE"* ([ePrint 2025/458](https://eprint.iacr.org/2025/458.pdf)).
  * Martin R. Albrecht, Alex Davidson, Amit Deo, and Nigel P. Smart, *"Round-optimal Verifiable Oblivious Pseudorandom Functions From Ideal Lattices"*, *PKC 2021* ([ePrint 2019/1271](https://eprint.iacr.org/2019/1271.pdf)).
  * Martin R. Albrecht, Alex Davidson, Amit Deo, and Daniel Gardham, *"Crypto Dark Matter on the Torus: Oblivious PRFs from shallow PRFs and FHE"*, *EUROCRYPT 2024* ([ePrint 2023/232](https://eprint.iacr.org/2023/232.pdf)).
* **⚠️ Explicit Verification Flag (`KemOpaque`):**
  * In external discussions, the name *"KemOpaque"* / *"Hybrid PQ-OPAQUE"* refers to replacing OPAQUE's 3DH AKE with a KEM-based AKE (e.g., Oleksandr Melnychenko's *"Hybrid PQ-OPAQUE: Fixed-Round Post-Quantum Reinforcement of OPAQUE via ML-KEM-768"*). **No canonical IACR ePrint or IETF RFC specification literally titled `KemOpaque` was verified in this pass.** Accordingly, CTQC bases its provable security strictly on the verified peer-reviewed protocols below.
* **Verified PQ-PAKE & PQ-OPRF Architecture:**
  1. **Balanced PQ-PAKE — `CAKE` & `OCAKE` (`ePrint 2023/470`, `2023/1368`, `2025/458`):**
     * Transforms any IND-CCA KEM (like `ML-KEM-1024`) into a 2-message UC-secure PAKE by encrypting the ephemeral KEM public key $ek$ with an ideal cipher / password-keyed permutation: $\tilde{ek} = \operatorname{IC}_{pw}(ek)$. Only a peer knowing $pw$ can decrypt $ek$, encapsulate $(ct, K) \leftarrow \operatorname{Encaps}(ek)$, and bind $(pw, \tilde{ek}, ct, K)$ into the session key via `CtaiTranscript`.
     * **Critical 2025 QROM Warning (`ePrint 2025/458`):** Hövelmanns et al. proved that `(O)CAKE`'s post-quantum QROM security relies on subtle oracle programming and requires **public-key pseudorandomness / indistinguishability from uniform bitstrings** (if an offline attacker can test whether $\operatorname{IC}_{pw'}^{-1}(\tilde{ek})$ is a valid ML-KEM public key—for instance by checking canonical $\bmod\,3329$ 12-bit coefficient bounds!—they get an **offline dictionary attack**!).
     * **CTAI Countermeasure:** Before ideal-cipher masking any `ML-KEM` public key in `OCAKE`, apply **uniformity encoding** (reject/re-encode or Elligator-style rejection-free mapping / FrodoKEM uniform public matrix rows) so $\operatorname{IC}_{pw'}^{-1}(\tilde{ek})$ has zero distinguishing structure for wrong passwords!
  2. **Asymmetric PQ-PAKE (aPAKE) & Lattice OPRFs (`RFC 9807`, `ePrint 2019/1271`, `2023/232`):**
     * Classical OPAQUE (RFC 9807) has two classical DH components: (a) the **AKE** (vulnerable to HNDL session decryption!) and (b) the **OPRF** (vulnerable only to an *online* quantum attacker during login or post-breach server-key recovery).
     * **Immediate Practical Tier (`ctai-protocols` v1):** **Hybrid PQ-OPAQUE** — keep RFC 9807's efficient OPRF (protecting registration envelopes with `Argon2id` + `CTAI-AEAD`) while upgrading the AKE layer to **CTAI Triple-Hedge KEM-AKE**, immediately blocking harvest-now-decrypt-later session theft in 3 messages.
     * **Full Post-Quantum Tier (`ctai-protocols` v2 roadmap):** Replace the classical prime-order OPRF with either **ideal-lattice verifiable OPRF (`Albrecht et al. PKC 2021`, `ePrint 2019/1271`)** or **shallow-PRF + Torus FHE OPRF (`Albrecht et al. EUROCRYPT 2024`, `ePrint 2023/232`)** once communication bandwidth (currently multi-kilobyte to megabyte range) meets latency budgets.

---

### 2.7 Threshold ML-DSA & `Raccoon` / `TRaccoon` / `Mithril` / `Hermine` (2024–2026)

* **Primary Sources:**
  * Rafaël del Pino, Shuichi Katsumata, Thomas Prest, and Mélissa Rossi, *"Raccoon: A Masking-Friendly Signature Proven in the Probing Model"*, *CRYPTO 2024* ([ePrint 2024/1291](https://eprint.iacr.org/2024/1291.pdf)).
  * Rafaël del Pino, Shuichi Katsumata, Mary Maller, Fabrice Mouhartem, Thomas Prest, and Markku-Juhani O. Saarinen, *"Threshold Raccoon: Practical Threshold Signatures from Standard Lattice Assumptions"* (**TRaccoon**), *EUROCRYPT 2024* ([ePrint 2024/184](https://eprint.iacr.org/2024/184.pdf)).
  * Rafaël del Pino, Shuichi Katsumata, Guilhem Niot, Michael Reichle, and Kaoru Takemure, *"Unmasking TRaccoon: A Lattice-Based Threshold Signature with An Efficient Identifiable Abort Protocol"*, *CRYPTO 2025* ([ePrint 2025/849](https://eprint.iacr.org/2025/849.pdf)).
  * Sofía Celi, Rafaël del Pino, Thomas Espitau, Guilhem Niot, and Thomas Prest, **Threshold ML-DSA (*Mithril*)** ([ePrint 2026/013](https://eprint.iacr.org/2026/013.pdf), split from *"Threshold Signatures Reloaded: ML-DSA and Enhanced Raccoon with Identifiable Aborts"*, [ePrint 2025/1166](https://eprint.iacr.org/2025/1166.pdf)) and enhanced Raccoon (**Hermine**, [ePrint 2026/419](https://eprint.iacr.org/2026/419.pdf)).
  * **NIST IR 8214C** (*NIST First Call for Multi-Party Threshold Schemes*, Second Public Draft: [csrc.nist.gov/pubs/ir/8214/c/2pd](https://csrc.nist.gov/pubs/ir/8214/c/2pd); PDF: [tsapps.nist.gov/publication/get_pdf.cfm?pub_id=954203](https://tsapps.nist.gov/publication/get_pdf.cfm?pub_id=954203)).
* **Why Naive Threshold ML-DSA Fails (The $T^2$ Norm & Rejection-Sampling Abort Wall):**
  * In Fiat–Shamir-with-Aborts lattice signatures (ML-DSA / FIPS 204), the signing response is $\mathbf{z} = \mathbf{y} + c \cdot \mathbf{s}_1$, accepted only if $\|\mathbf{z}\|_\infty < \gamma_1 - \beta$ (rejection sampling to hide $\mathbf{s}_1$).
  * Under standard Shamir $(T, N)$ secret sharing over $\mathbb{Z}_q$, multiplying shares by **Lagrange interpolation coefficients** $\lambda_i \in \mathbb{Z}_q$ blows up short secret norms by up to $q$ (or $T^2$ using cleared denominators), causing the aggregate $\mathbf{z}$ norm to explode and triggering a **crippling exponential rejection-sampling abort blowup**—unless parties execute prohibitively slow FHE/MPC rounding and norm checks!
* **The 2024–2026 Algorithmic Breakthroughs:**

| Scheme & Primary Paper | Core Hidden-Gem Technique | Verifier Compatibility | Max Quorum / Latency | Identifiable Abort? |
| :--- | :--- | :--- | :--- | :--- |
| **`Raccoon` (CRYPTO 2024, `2024/1291`)** | One-time additive masks + ISW $t$-probing & Rényi divergence proof; cuts masking overhead from $O(d^2 \log d)$ to **$O(d \log d)$** | Custom Raccoon verifier | Single signer (masked HSM) | N/A |
| **`TRaccoon` (EUROCRYPT 2024, `2024/184`)** | Additive masking + sum of uniform masks eliminating heavy FHE/MPC rejection sampling | Custom (~13 KiB sig) | High $T$-of-$N$ scalability | Added in **CRYPTO 2025 (`2025/849`)** |
| **Threshold ML-DSA / `Mithril` (`2026/013`, from `2025/1166`)** | **Short Secret Sharing / Replicated Secret Sharing (RSS)** (tiny $\{0,1\}$ / small coefficients, eliminating Lagrange blowup!) + **local per-party unbalanced hyperball rejection sampling** + parallel commitment slots | **100% bit-for-bit FIPS 204 ML-DSA compatible!** | Practical for **$N \le 6\text{–}8$** (**<20 ms LAN**, **<1 s WAN**) | Supported via protocol extensions |
| **`Hermine` (`2026/419`)** | Enhanced TRaccoon architecture with short sharing + efficient cheating-signer attribution | Custom Raccoon-family verifier | Scales up to **$N = 64$** parties | **Yes (native)** |

* **CTQC Integration (`ctai-threshold`):**
  * **Dual-Track Quorum Engine aligned with NIST IR 8214C:**
    1. **Track A — Standard Interop Quorums ($N \le 8$, Root CAs / HSM Clusters):** Implement **`Mithril` Threshold ML-DSA (`ePrint 2026/013`)** emitting standard **FIPS 204** signatures verifiable by unmodified browsers, OSes, and `CNSA-2.0-Strict` peers.
    2. **Track B — Large Committee Governance ($8 < N \le 64$, DAO/Federation/Multi-Region Custody):** Implement **`TRaccoon` + CRYPTO 2025 Identifiable Abort (`2024/184`, `2025/849`) / `Hermine` (`2026/419`)**, paired with `SLH-DSA-SHAKE-256` quorum cosigning witnesses for multi-family anti-monoculture resilience.

---

## Part 3: Post-Quantum Zero-Knowledge & Hash-Based Proof Gems

Every proof system below relies **exclusively on collision-resistant symmetric hashes (SHA-3/SHAKE256/BLAKE3), error-correcting codes, or AES-based VOLE**—requiring **zero trusted setup**, **zero elliptic curves/pairings**, and delivering plausible **post-quantum soundness** in the QROM.

### 3.1 FRI, DEEP-FRI, BaseFold, STIR & WHIR (Reed–Solomon Proximity Testing Evolution)

* **Primary Sources:**
  * **FRI:** Eli Ben-Sasson, Iddo Bentov, Yinon Horesh, and Michael Riabzev, *"Fast Reed–Solomon Interactive Oracle Proofs of Proximity (FRI)"*, *ICALP 2018* ([LIPIcs PDF](https://drops.dagstuhl.de/storage/00lipics/lipics-vol107-icalp2018/LIPIcs.ICALP.2018.14.pdf); ECCC TR17-134; ePrint 2018/046).
  * **DEEP-FRI:** Eli Ben-Sasson, Lior Goldberg, Swastik Kopparty, and Shubhangi Saraf, *"DEEP-FRI: Sampling Outside the Box Improves Soundness"* ([arXiv:1903.12243](https://arxiv.org/pdf/1903.12243.pdf); [ePrint 2019/336](https://eprint.iacr.org/2019/336.pdf)).
  * **BaseFold:** Hadas Zeilberger, Binyi Chen, and Ben Fisch, *"BaseFold: Efficient Field-Agnostic Polynomial Commitment Schemes from Foldable Codes"*, *CRYPTO 2024* ([ePrint 2023/1705](https://eprint.iacr.org/2023/1705.pdf)).
  * **STIR:** Gal Arnon, Alessandro Chiesa, Giacomo Fenzi, and Eylon Yogev, *"STIR: Reed–Solomon Proximity Testing with Fewer Queries"*, *CRYPTO 2024* ([ePrint 2024/390](https://eprint.iacr.org/2024/390.pdf)).
  * **WHIR:** Gal Arnon, Alessandro Chiesa, Giacomo Fenzi, and Eylon Yogev, *"WHIR: Reed–Solomon Proximity Testing with Super-Fast Verification"*, *EUROCRYPT 2025* ([ePrint 2024/1586](https://eprint.iacr.org/2024/1586.pdf)).
* **Exact Complexity & Verification Progression (Degree $d$, Security $\lambda$):**

| Protocol (Venue / Year) | Core Algorithmic Mechanism | Query Complexity | Concrete Proof Size & Verifier Time (Verified Paper Benchmarks) |
| :--- | :--- | :--- | :--- |
| **FRI** (ICALP 2018) | Repeated degree-halving ($2$-to-$1$ or $k$-to-$1$) RS folding over multiplicative cosets; $O(N)$ prover, $O(\log N)$ verifier | $O(\lambda \cdot \log d)$ | Baseline (~211 KiB in STIR benchmark comparison; multi-ms verifier) |
| **DEEP-FRI** (`arXiv:1903.12243`) | Samples verifier point $z \notin L$ ("outside the evaluation box") via quotienting $(f(X) - f(z))/(X - z)$, lifting soundness to the Johnson list-decoding bound | Improved constant factor over FRI | Cuts FRI query count significantly at fixed $\lambda$ |
| **STIR** (CRYPTO 2024, `2024/390`) | **Shift To Improve Rate:** Instead of preserving RS code rate $\rho$ across folding rounds, shifts to a smaller domain with *higher* distance (lower rate $\rho_i$ decreasing quadratically!) | **$O(\log d + \lambda \cdot \log \log d)$** | **1.25× to 2.46× smaller** proofs than FRI (e.g., **114 KiB vs. 211 KiB**) |
| **WHIR** (EUROCRYPT 2025, `2024/1586`) | Combines **BaseFold** sumcheck folding + **STIR** rate-shrinking for **constrained Reed–Solomon codes**, natively answering multilinear AND univariate evaluation queries | Sub-FRI / STIR-class minimal queries | **~63 KiB** proof at degree $2^{22}$ (100-bit security); **~360 µs verifier time** (sub-millisecond!) |

* **Why WHIR Is a Game-Changer for CTQC:**
  * Historically, hash-based PQ proofs were rejected for latency-sensitive handshakes/verifiers because FRI proofs were 150–250 KiB and took multiple milliseconds to verify. **WHIR** compresses verification down to **~360 microseconds** (faster than verifying a single `SLH-DSA-256s` signature!) and shrinks proofs to ~63 KiB while relying strictly on Merkle hashing (`SHAKE256` / `BLAKE3`).

---

### 3.2 Binius & FRI-Binius (Diamond–Posen 2023/2024: Towers of Binary Fields)

* **Primary Sources:**
  * Benjamin E. Diamond and Jim Posen (Irreducible), *"Succinct Arguments over Towers of Binary Fields"* ([ePrint 2023/1784](https://eprint.iacr.org/2023/1784.pdf)).
  * Benjamin E. Diamond and Jim Posen, *"Polylogarithmic Proofs for Multilinears over Binary Towers"* (**FRI-Binius**, [ePrint 2024/504](https://eprint.iacr.org/2024/504.pdf)).
* **The Binary Tower Field Construction ($\mathcal{T}_0 \subset \mathcal{T}_1 \subset \dots \subset \mathcal{T}_7$):**
  * Prime-field SNARKs/STARKs waste $32\times\text{–}256\times$ memory and prover work embedding single bits (from Keccak, SHA-256, AES, or ChaCha20) into 64-bit or 256-bit prime field elements.
  * **Binius** constructs an iterative **Wiedemann / Cantor tower of binary extension fields** starting directly at the single bit $\mathcal{T}_0 = \mathbb{F}_2$:
    $$\mathcal{T}_0 = \mathbb{F}_2, \qquad \mathcal{T}_{k+1} = \mathcal{T}_k[X_k] \big/ \bigl(X_k^2 + X_{k-1} X_k + 1\bigr) \quad (\text{with } \mathcal{T}_1 = \mathbb{F}_2[X_0]/(X_0^2 + X_0 + 1))$$
    yielding $\mathcal{T}_3 = \mathbb{F}_{2^8}$ (bytes!), $\mathcal{T}_5 = \mathbb{F}_{2^{32}}$ (`u32`!), $\mathcal{T}_6 = \mathbb{F}_{2^{64}}$ (`u64`!), and $\mathcal{T}_7 = \mathbb{F}_{2^{128}}$ (128-bit challenge field!).
  * **Zero Embedding Overhead & Hardware Synergy:** Witness bits live natively in $\mathbb{F}_2$ (1 bit = 1 bit in RAM!), packed 128-per-element into $\mathcal{T}_7$ without bit-decomposition constraints! Furthermore, binary tower multiplication directly exploits hardware **`PCLMULQDQ` / `VPCLMULQDQ` / `PMULL` / `GFNI`** instructions—sharing the exact hardware acceleration path as CTAI's `HQC-256` engine!
  * **FRI-Binius (`ePrint 2024/504`):** Replaces the $O(\sqrt{N})$ Brakedown-style PCS of `2023/1784` with a **ring-switching sumcheck compiler** over binary additive NTTs (Novel Polynomial Basis) + multilinear FRI/BaseFold folding, shrinking proof sizes by an **order of magnitude** to polylogarithmic verifier time while maintaining world-leading **Keccak-256 / SHA-3** proving throughput!

---

### 3.3 Ligero & Brakedown (Field-Agnostic, Linear-Time Code-Based PCS)

* **Primary Sources:**
  * **Ligero:** Scott Ames, Carmit Hazay, Yuval Ishai, and Muthuramakrishnan Venkitasubramaniam, *"Ligero: Lightweight Sublinear Arguments Without a Trusted Setup"*, *ACM CCS 2017* (DOI: [10.1145/3133956.3134104](https://doi.org/10.1145/3133956.3134104); full version: [ePrint 2022/1608](https://eprint.iacr.org/2022/1608.pdf)).
  * **Brakedown:** Alexander Golovnev, Jonathan Lee, Srinivasan Setty, Justin Thaler, and Riad S. Wahby, *"Brakedown: Linear-time and field-agnostic SNARKs for R1CS"*, *CRYPTO 2023* ([ePrint 2021/1043](https://eprint.iacr.org/2021/1043.pdf)).
* **Exact Complexity & Why Field-Agnosticism Matters for PQC:**
  * **Ligero (`ePrint 2022/1608`):** Arranges witness vectors into an $m \times m$ matrix ($m = \sqrt{N}$), encodes rows via a linear code (Reed–Solomon), commits columns via Merkle trees, and verifies linear/quadratic constraints via random linear row combinations + spot-checking $t$ columns. Achieves **$O(\sqrt{N})$ proof size** and ultra-simple, small-codebase verification with zero trusted setup.
  * **Brakedown (`ePrint 2021/1043`):** Replaces Ligero's $O(N \log N)$ Reed–Solomon FFT row encoding with **linear-time encodable Spielman / expander error-correcting codes**, achieving the **first strictly $O(N)$ linear-time prover** for NP/R1CS with **$O(\sqrt{N})$ proof size** and **complete field agnosticism**.
  * **Hidden-Gem Fit for Lattice Cryptography:** Because Brakedown requires **zero smooth 2-adic roots of unity** (no FFT-friendly field prerequisite!), it can prove arithmetic statements **natively over ML-KEM's $q = 3329$ or ML-DSA's $q = 8380417$** (or any small extension thereof for soundness) with linear $O(N)$ prover complexity!

---

### 3.4 VOLE-in-the-Head (VOLEitH) & FAEST (CRYPTO 2023; NIST Round 3, May 2026)

* **Primary Sources:**
  * Carsten Baum, Lennart Braun, Cyprien Delpech de Saint Guilhem, Michael Klooß, Emmanuela Orsini, Lawrence Roy, and Peter Scholl, *"Publicly Verifiable Zero-Knowledge and Post-Quantum Signatures From VOLE-in-the-Head"*, *CRYPTO 2023*, LNCS Vol. 14085, pp. 581–615 ([ePrint 2023/996](https://eprint.iacr.org/2023/996.pdf)).
  * **NIST IR 8610** (*Status Report on the Second Round of the Additional Digital Signature Schemes for the NIST PQC Standardization Process*, May 2026; PDF: [tsapps.nist.gov/publication/get_pdf.cfm?pub_id=962093](https://tsapps.nist.gov/publication/get_pdf.cfm?pub_id=962093)) — **officially selected FAEST as one of 9 candidates advancing to NIST Round 3**.
  * Official FAEST Specification (v2/v3): [faest.info](https://faest.info/).
* **Core Mathematical Mechanism (VOLEitH):**
  * Designated-verifier ZK protocols built on **Vector Oblivious Linear Evaluation (VOLE)**—where prover holds $(\mathbf{u}, \mathbf{v})$ and verifier holds $(\Delta, \mathbf{q})$ satisfying $\mathbf{q} = \mathbf{v} + \mathbf{u} \cdot \Delta$ over $\mathbb{F}_{2^\lambda}$—achieve blazing prover speed and tiny memory footprints (just streaming XORs/ANDs over AES/SHA circuits), but were previously interactive and designated-verifier only.
  * **Baum et al. (CRYPTO 2023, `ePrint 2023/996`)** lifted VOLE into **publicly verifiable NIZK ("VOLE-in-the-Head")**:
    1. Prover commits to $\tau$ independent **All-But-One Vector Commitments** (GGM PRG binary trees) that deterministically generate small-field VOLE correlations.
    2. Prover executes the QuickSilver-style information-theoretic polynomial check on the committed circuit witness (e.g., proving knowledge of secret AES key $k$ such that $\operatorname{AES}_k(x) = y$ without revealing $k$).
    3. Fiat–Shamir (via `SHAKE256` / `CtaiTranscript`) derives the verifier's global key $\Delta$ (which specifies which single leaf to hide in each GGM tree); prover opens all other leaves via compact $O(\log N)$ sibling co-paths.
* **Verified FAEST v2/v3 NIST Round 3 Signature Metrics:**
  * **Zero Structured Hardness Assumptions:** Relies *solely* on the one-wayness of **AES** and collision/preimage resistance of **SHA-3/SHAKE** (zero lattices, zero codes, zero isogenies, zero multivariate quadratics!).
  * **Compact Verified Sizes (FAEST v2):**
    * `FAEST-128s`: **4,506 bytes** (`FAEST-128f`: **5,924 bytes**)
    * `FAEST-192s`: **11,260 bytes** (`FAEST-192f`: **14,948 bytes**)
    * *(Note: Exact `FAEST-256s/f` v3 byte sizes incorporating batch vector commitments, CRT VOLE mask commitments, and degree-7 AES constraints should be read directly from `NIST.IR.8610.add-sigs-r3-2026.pdf` / `faest.info` before hardcoding Level-5 wire constants — explicitly flagged per source-driven discipline.)*
  * **Comparison vs. SLH-DSA (FIPS 205):** Roughly **$2\times\text{–}3\times$ smaller signatures** and dramatically faster signing than `SLH-DSA` at matched security levels while retaining purely symmetric security assumptions!

---

## Part 4: Concrete Integration Roadmap for CTQC

Mapping every verified hidden gem directly to CTQC's 8-crate architecture (`CAPABILITY-MAP.md` & `SPEC.md`):

| Target Crate / Extension | Hidden Gem(s) to Integrate | Concrete Problem Solved in CTQC | Priority & Risk Gate |
| :--- | :--- | :--- | :--- |
| **`ctai-primitives`** | **Harvey Lazy-Reduction NTT** + **Improved Plantard** (32-bit `#![no_std]`) + **`Neon NTT`** (64-bit) | Zero-branch, zero-`div` ML-KEM/ML-DSA NTTs; 25% Cortex-M4 speedup; immune to KyberSlash & `CVE-2024-37880` | **P0 (Stage 1)** — Gate 3 (`div` scan) + Gate 5 (`BINSEC/Rel`) |
| **`ctai-primitives`** | **`VPCLMULQDQ`/`PCLMULQDQ`/`PMULL` + Karatsuba/Toom-3** & **Sendrier $O(\omega^2)$ + Oblivious Scatter / `djbsort`** | Constant-time, ultra-fast **`HQC-256`** (up to 39% kernel / 12% keygen speedup) closing `ePrint 2021/1485` timing attacks | **P0 (Stage 1)** — Gate 4 (`dudect`) + Gate 5 (`TIMECOP`) |
| **`ctai-primitives`** | **4x/8x Multi-Lane Keccak** (AVX2/AVX-512) + **Hybrid Scalar/NEON + `FEAT_SHA3` (`EOR3`)** | $1.5\times\text{–}1.89\times$ acceleration across ML-KEM, ML-DSA, SLH-DSA, FrodoKEM, and `KMAC256` | **P0 (Stage 1)** — NIST ACVP KAT equivalence |
| **`ctai-primitives`** | **Bernstein–Yang `safegcd` (`divsteps`)** | Constant-time modular & polynomial inversion for `X25519`/`X448` and feature-gated `Classic McEliece` (`0x0F01`) | **P1 (Stage 1)** — Gate 4/5 constant-time verification |
| **`ctai-combiners` & `ctai-protocols`** | **`CtaiTranscript` (`STROBE-256` / Merlin API, $c = 512$ bits)** | Structurally eliminates length-prefixing, domain-separation, and Weak Fiat–Shamir (`ePrint 2023/691`) bugs at NIST Level 5 | **P0 (Stage 2)** — Canonical KAT vectors + formal domain-tag registry |
| **`ctai-protocols`** | **SPQR Systematic Reed–Solomon Braiding over $\mathbb{F}_{2^{16}}$** | Asynchronous continuous PQ FS + PCS for `ML-KEM-1024 + HQC-256` without header blowup | **P1 (Stage 4)** — Packet-drop/reordering fuzzing & state-machine proofs |
| **`ctai-protocols` & `ctai-envelope`** | **PQ-TreeKEM (`RFC 9420` + `draft-ietf-mls-pq-ciphersuites`) & Chained CmPKE / mKEM (`2021/1407`)** | $O(\log N)$ group updates + $O(1)$-download multi-recipient PQ key distribution | **P1 (Stage 4)** — MLS/CGKA interop & transcript binding tests |
| **`ctai-protocols`** | **PQ-BFKEM (`ePrint 2020/1548`)** + **QROM-hardened `OCAKE` (`2025/458`)** + **Hybrid PQ-OPAQUE (`RFC 9807`)** | Bounded-RAM 0-RTT PQ forward secrecy + password authentication without classical DH HNDL exposure | **P2 (Stage 4)** — Verify PK uniformity for `OCAKE` (`ePrint 2025/458`) |
| **`ctai-envelope`** *(storage extension)* | **LWE Updatable Encryption (`ePrint 2020/622` / `2021/221`)** | Zero-decrypt post-quantum `key_epoch` rotation for wrapped DEKs & KMS secret blobs | **P2 (Post-v1)** — Distinguish KEK vs. bulk rotation in API docs |
| **`ctai-threshold`** | **`Mithril` Threshold ML-DSA (`ePrint 2026/013`)** + **`TRaccoon`/`Hermine` (`2024/184`, `2025/849`, `2026/419`)** | Bit-for-bit FIPS 204 threshold signing ($N \le 8$, <20 ms LAN) + large-committee identifiable-abort signing ($N \le 64$) | **P1 (Stage 3)** — NIST IR 8214C compliance & fault/abort simulation |
| **`ctai-zk`** *(optional v2 crate)* & **`ctai-combiners`** | **WHIR (`2024/1586`)**, **FRI-Binius (`2024/504`)**, **Brakedown (`2021/1043`)**, **VOLEitH / FAEST (`2023/996`, NIST IR 8610)** | Verifiable KeyGen (anti-`MAL-BIND`), DKG accountability, ~360 µs ZK credential verification, zero-overhead Keccak proving, & future symmetric-sig backup (`FAEST`) | **P2 (v2 Research Track)** — Track NIST Round 3 FAEST finalization |

---

## Explicitly Flagged Items (Source-Driven Verification Transparency)

In strict compliance with `source-driven-development`:
1. **`KemOpaque` Naming:** While hybrid KEM extensions to OPAQUE (e.g., *Hybrid PQ-OPAQUE* by Oleksandr Melnychenko) exist in informal literature, **no canonical IACR ePrint or IETF RFC specification titled `KemOpaque` was verified in this run**. CTQC's provable PQ-PAKE design therefore cites verified `CAKE`/`OCAKE` (`ePrint 2023/470`, `2023/1368`, `2025/458`), **RFC 9807** (OPAQUE), and verified lattice/FHE OPRFs (`ePrint 2019/1271`, `2023/232`).
2. **Exact `FAEST-256s/f` v3 Byte Sizes:** `FAEST` advancement to NIST Round 3 (May 2026, NIST IR 8610) and `FAEST-128s/f` & `192s/f` v2 sizes (4,506 / 5,924 / 11,260 / 14,948 B) were verified; exact Level-5 `FAEST-256s/f` v3 sizes should be read directly from [NIST IR 8610](https://tsapps.nist.gov/publication/get_pdf.cfm?pub_id=962093) (`NIST.IR.8610.add-sigs-r3-2026.pdf`) or [faest.info](https://faest.info/) prior to any wire specification.
3. **Paywalled Primary DOIs:** Thomas Plantard (IEEE TETC 2021, DOI `10.1109/TETC.2021.3073475`) and Green–Miers (IEEE S&P 2015, DOI `10.1109/SP.2015.26`) are publisher-hosted without verified direct arXiv/ePrint PDFs; open-access follow-ups (`ePrint 2022/956`, `ePrint 2018/199`, `ePrint 2020/882`) are linked below.

---

## Verified Open-Access arXiv / Spec PDF URLs

> **Priority Order:** Direct `arxiv.org/pdf/...`, `nvlpubs.nist.gov` / `tsapps.nist.gov`, `rfc-editor.org`, `eprint.iacr.org/*.pdf`, LIPIcs/Dagstuhl PDFs, and official specification/GitHub portals. Every identifier below was directly verified via `search_web` in this session.

### A. arXiv Open-Access PDFs
| Topic | Authors, Title & Venue | Direct Open-Access PDF URL |
| :--- | :--- | :--- |
| **Harvey Butterfly / Shoup NTT** | David Harvey, *Faster arithmetic for number-theoretic transforms* (*J. Symbolic Computation* 60, 2014) | [https://arxiv.org/pdf/1205.2926.pdf](https://arxiv.org/pdf/1205.2926.pdf) |
| **DEEP-FRI** | Eli Ben-Sasson, Lior Goldberg, Swastik Kopparty, Shubhangi Saraf, *DEEP-FRI: Sampling Outside the Box Improves Soundness* (2019) | [https://arxiv.org/pdf/1903.12243.pdf](https://arxiv.org/pdf/1903.12243.pdf) |
| **AVX-512 `VPCLMULQDQ` $\mathbb{F}_2[X]$ (HQC)** | Jean-Marc Robert, Pascal Véron, *Faster Multiplication over $\mathbb{F}_2[X]$ using AVX512 instruction set and VPCLMULQDQ instruction* (2022) | [https://arxiv.org/pdf/2201.10473.pdf](https://arxiv.org/pdf/2201.10473.pdf) |

### B. NIST Standards, Technical Reports & IETF RFCs
| Document ID | Title & Status | Direct Open-Access Spec / PDF URL |
| :--- | :--- | :--- |
| **NIST FIPS 202** | *SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions* | [https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf) |
| **NIST SP 800-185** | *SHA-3 Derived Functions: cSHAKE, KMAC, TupleHash and ParallelHash* | [https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-185.pdf](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-185.pdf) |
| **NIST IR 8214C (2PD)** | *NIST First Call for Multi-Party Threshold Schemes* (Second Public Draft) | [https://tsapps.nist.gov/publication/get_pdf.cfm?pub_id=954203](https://tsapps.nist.gov/publication/get_pdf.cfm?pub_id=954203) · Hub: [https://csrc.nist.gov/pubs/ir/8214/c/2pd](https://csrc.nist.gov/pubs/ir/8214/c/2pd) |
| **NIST IR 8610** | *Status Report on the Second Round of the Additional Digital Signature Schemes* (May 2026 — FAEST → Round 3) | [https://tsapps.nist.gov/publication/get_pdf.cfm?pub_id=962093](https://tsapps.nist.gov/publication/get_pdf.cfm?pub_id=962093) |
| **IETF RFC 9420** | *The Messaging Layer Security (MLS) Protocol* (TreeKEM) | [https://www.rfc-editor.org/rfc/rfc9420.pdf](https://www.rfc-editor.org/rfc/rfc9420.pdf) · Info: [https://www.rfc-editor.org/info/rfc9420](https://www.rfc-editor.org/info/rfc9420) |
| **IRTF RFC 9807** | *The OPAQUE Augmented Password-Authenticated Key Exchange (aPAKE) Protocol* (July 2025) | [https://www.rfc-editor.org/rfc/rfc9807.pdf](https://www.rfc-editor.org/rfc/rfc9807.pdf) · Info: [https://www.rfc-editor.org/info/rfc9807](https://www.rfc-editor.org/info/rfc9807) |

### C. IACR ePrint, TCHES & LIPIcs Open-Access PDFs
| Topic | Authors, Title & Venue | Direct Open-Access PDF URL |
| :--- | :--- | :--- |
| **Improved Plantard Arithmetic** | Huang, Zhang, Zhao, Liu, Cheung, Koç, Chen, *Improved Plantard Arithmetic for Lattice-based Cryptography* (TCHES 2022/4) | [https://eprint.iacr.org/2022/956.pdf](https://eprint.iacr.org/2022/956.pdf) |
| **Neon NTT (ARMv8)** | Becker, Hwang, Kannwischer, Yang, Yang, *Neon NTT: Faster Dilithium, Kyber, and Saber on Cortex-A72 and Apple M1* (TCHES) | [https://eprint.iacr.org/2021/986.pdf](https://eprint.iacr.org/2021/986.pdf) |
| **`safegcd` / `divsteps`** | Bernstein, Yang, *Fast constant-time gcd computation and modular inversion* (TCHES 2019/3) | [https://eprint.iacr.org/2019/266.pdf](https://eprint.iacr.org/2019/266.pdf) |
| **HQC/BIKE Rejection Timing Attack** | Guo et al., *Don't Reject This: Key-Recovery Timing Attacks Due to Rejection-Sampling in HQC and BIKE* (TCHES 2022) | [https://eprint.iacr.org/2021/1485.pdf](https://eprint.iacr.org/2021/1485.pdf) |
| **Constant-Time Weight Sampler** | Nicolas Sendrier, *Secure Sampling of Constant-Weight Words – Application to BIKE* (2021) | [https://eprint.iacr.org/2021/1631.pdf](https://eprint.iacr.org/2021/1631.pdf) |
| **Hybrid AArch64 Keccak/SPHINCS+** | Becker, Kannwischer, *Hybrid scalar/vector implementations of Keccak and SPHINCS+ on AArch64* (INDOCRYPT 2022) | [https://eprint.iacr.org/2022/1243.pdf](https://eprint.iacr.org/2022/1243.pdf) |
| **STROBE Protocol Framework** | Mike Hamburg, *The STROBE protocol framework* (2017) | [https://eprint.iacr.org/2017/003.pdf](https://eprint.iacr.org/2017/003.pdf) |
| **Weak Fiat–Shamir Attacks** | Dao, Miller, Wright, Grubbs, *Weak Fiat-Shamir Attacks on Modern Proof Systems* (IEEE S&P 2023) | [https://eprint.iacr.org/2023/691.pdf](https://eprint.iacr.org/2023/691.pdf) |
| **TreeKEM / CGKA Security** | Alwen, Coretti, Dodis, Tselekounis, *Security Analysis and Improvements for the IETF MLS Standard* (CRYPTO 2020) | [https://eprint.iacr.org/2019/1189.pdf](https://eprint.iacr.org/2019/1189.pdf) |
| **Multi-Recipient PQ-CGKA** | Hashimoto, Katsumata, Postlethwaite, Prest, Westerbaan, *A Concrete Treatment of Efficient CGKA via Multi-Recipient PKEs* (2021) | [https://eprint.iacr.org/2021/1407.pdf](https://eprint.iacr.org/2021/1407.pdf) |
| **Key-Homomorphic PRFs (LWE)** | Boneh, Lewi, Montgomery, Raghunathan, *Key Homomorphic PRFs and Their Applications* (CRYPTO 2013) | [https://eprint.iacr.org/2015/220.pdf](https://eprint.iacr.org/2015/220.pdf) |
| **Updatable Encryption (PCS)** | Lehmann, Tackmann, *Updatable Encryption with Post-Compromise Security* (EUROCRYPT 2018) | [https://eprint.iacr.org/2018/118.pdf](https://eprint.iacr.org/2018/118.pdf) |
| **SHINE Updatable Encryption** | Boyd, Davies, Gjøsteen, Jiang, *Fast and Secure Updatable Encryption* (CRYPTO 2020) | [https://eprint.iacr.org/2019/1457.pdf](https://eprint.iacr.org/2019/1457.pdf) |
| **LWE Updatable Encryption** | Yao Jiang, *The Direction of Updatable Encryption does not Matter Much* (2020) | [https://eprint.iacr.org/2020/622.pdf](https://eprint.iacr.org/2020/622.pdf) |
| **Uni-Directional LWE UE** | Ryo Nishimaki, *The Direction of Updatable Encryption Does Matter* (PKC 2022) | [https://eprint.iacr.org/2021/221.pdf](https://eprint.iacr.org/2021/221.pdf) |
| **Forward-Secure PKE (CHK03)** | Canetti, Halevi, Katz, *A Forward-Secure Public-Key Encryption Scheme* (EUROCRYPT 2003) | [https://eprint.iacr.org/2003/083.pdf](https://eprint.iacr.org/2003/083.pdf) |
| **Bloom Filter Encryption (0-RTT)** | Derler, Gellert, Jager, Slamanig, Striecks, *Bloom Filter Encryption and Applications to Forward-Secret 0-RTT* (EUROCRYPT 2018) | [https://eprint.iacr.org/2018/199.pdf](https://eprint.iacr.org/2018/199.pdf) |
| **LWE Puncturable Encryption** | Susilo, Duong, Le, Pieprzyk, *Puncturable Encryption: A Generic Construction from Delegatable Fully Key-Homomorphic Encryption* (ESORICS 2020) | [https://eprint.iacr.org/2020/882.pdf](https://eprint.iacr.org/2020/882.pdf) |
| **PQ Bloom Filter KEM (LWE/Code)** | Cini, Ramacher, Slamanig, Striecks, *CCA-Secure (Puncturable) KEMs from Encryption With Non-Negligible Decryption Errors* (2020) | [https://eprint.iacr.org/2020/1548.pdf](https://eprint.iacr.org/2020/1548.pdf) |
| **`CAKE` / `OCAKE` PQ-PAKE** | Beguinet, Chevalier, Pointcheval, Ricosset, Rossi, *GeT a CAKE* (2023) | [https://eprint.iacr.org/2023/470.pdf](https://eprint.iacr.org/2023/470.pdf) |
| **Tight `OCAKE` Proof** | Alnahawi, Hövelmanns, Hülsing, Ritsch, Wiesmaier, *Towards Post-Quantum Secure PAKE* (2023) | [https://eprint.iacr.org/2023/1368.pdf](https://eprint.iacr.org/2023/1368.pdf) |
| **`(O)CAKE` QROM Programming** | Hövelmanns, Hülsing, Kudinov, Ritsch, *CAKE Requires Programming* (2025) | [https://eprint.iacr.org/2025/458.pdf](https://eprint.iacr.org/2025/458.pdf) |
| **Ideal-Lattice Verifiable OPRF** | Albrecht, Davidson, Deo, Smart, *Round-optimal Verifiable OPRFs From Ideal Lattices* (PKC 2021) | [https://eprint.iacr.org/2019/1271.pdf](https://eprint.iacr.org/2019/1271.pdf) |
| **Torus-FHE Shallow-PRF OPRF** | Albrecht, Davidson, Deo, Gardham, *Crypto Dark Matter on the Torus* (EUROCRYPT 2024) | [https://eprint.iacr.org/2023/232.pdf](https://eprint.iacr.org/2023/232.pdf) |
| **`Raccoon` (Masked Lattice Sig)** | del Pino, Katsumata, Prest, Rossi, *Raccoon: A Masking-Friendly Signature Proven in the Probing Model* (CRYPTO 2024) | [https://eprint.iacr.org/2024/1291.pdf](https://eprint.iacr.org/2024/1291.pdf) |
| **`TRaccoon` (Threshold Raccoon)** | del Pino, Katsumata, Maller, Mouhartem, Prest, Saarinen, *Threshold Raccoon* (EUROCRYPT 2024) | [https://eprint.iacr.org/2024/184.pdf](https://eprint.iacr.org/2024/184.pdf) |
| **`TRaccoon` Identifiable Abort** | del Pino, Katsumata, Niot, Reichle, Takemure, *Unmasking TRaccoon* (CRYPTO 2025) | [https://eprint.iacr.org/2025/849.pdf](https://eprint.iacr.org/2025/849.pdf) |
| **Threshold ML-DSA (`Mithril`)** | Celi, del Pino, Espitau, Niot, Prest, *Efficient Threshold ML-DSA* (2026; split from `2025/1166`) | [https://eprint.iacr.org/2026/013.pdf](https://eprint.iacr.org/2026/013.pdf) · Prev: [https://eprint.iacr.org/2025/1166.pdf](https://eprint.iacr.org/2025/1166.pdf) |
| **Enhanced TRaccoon (`Hermine`)** | del Pino et al., *Hermine* (64-party enhanced Raccoon with identifiable abort, 2026) | [https://eprint.iacr.org/2026/419.pdf](https://eprint.iacr.org/2026/419.pdf) |
| **FRI (Reed–Solomon IOPP)** | Ben-Sasson, Bentov, Horesh, Riabzev, *Fast Reed–Solomon IOPs of Proximity* (ICALP 2018) | [https://drops.dagstuhl.de/storage/00lipics/lipics-vol107-icalp2018/LIPIcs.ICALP.2018.14.pdf](https://drops.dagstuhl.de/storage/00lipics/lipics-vol107-icalp2018/LIPIcs.ICALP.2018.14.pdf) · ECCC: [https://eccc.weizmann.ac.il/report/2017/134](https://eccc.weizmann.ac.il/report/2017/134) |
| **BaseFold** | Zeilberger, Chen, Fisch, *BaseFold: Efficient Field-Agnostic PCS from Foldable Codes* (CRYPTO 2024) | [https://eprint.iacr.org/2023/1705.pdf](https://eprint.iacr.org/2023/1705.pdf) |
| **STIR** | Arnon, Chiesa, Fenzi, Yogev, *STIR: Reed–Solomon Proximity Testing with Fewer Queries* (CRYPTO 2024) | [https://eprint.iacr.org/2024/390.pdf](https://eprint.iacr.org/2024/390.pdf) |
| **WHIR** | Arnon, Chiesa, Fenzi, Yogev, *WHIR: Reed–Solomon Proximity Testing with Super-Fast Verification* (EUROCRYPT 2025) | [https://eprint.iacr.org/2024/1586.pdf](https://eprint.iacr.org/2024/1586.pdf) |
| **Binius (Binary Towers)** | Diamond, Posen, *Succinct Arguments over Towers of Binary Fields* (2023) | [https://eprint.iacr.org/2023/1784.pdf](https://eprint.iacr.org/2023/1784.pdf) |
| **FRI-Binius (Ring-Switching)** | Diamond, Posen, *Polylogarithmic Proofs for Multilinears over Binary Towers* (2024) | [https://eprint.iacr.org/2024/504.pdf](https://eprint.iacr.org/2024/504.pdf) |
| **Ligero** | Ames, Hazay, Ishai, Venkitasubramaniam, *Ligero: Lightweight Sublinear Arguments* (ACM CCS 2017) | [https://eprint.iacr.org/2022/1608.pdf](https://eprint.iacr.org/2022/1608.pdf) |
| **Brakedown** | Golovnev, Lee, Setty, Thaler, Wahby, *Brakedown: Linear-time and field-agnostic SNARKs for R1CS* (CRYPTO 2023) | [https://eprint.iacr.org/2021/1043.pdf](https://eprint.iacr.org/2021/1043.pdf) |
| **VOLE-in-the-Head & FAEST** | Baum, Braun, Delpech de Saint Guilhem, Klooß, Orsini, Roy, Scholl, *VOLE-in-the-Head* (CRYPTO 2023) | [https://eprint.iacr.org/2023/996.pdf](https://eprint.iacr.org/2023/996.pdf) |

### D. Official Upstream Specifications & Verified Reference Portals
* **`djbsort` (Bernstein, 2018–2026):** [https://sorting.cr.yp.to/](https://sorting.cr.yp.to/)
* **`safegcd` / `divsteps` Hub (Bernstein–Yang):** [https://gcd.cr.yp.to/papers.html#safegcd](https://gcd.cr.yp.to/papers.html#safegcd)
* **Merlin Transcript Library (de Valence):** [https://merlin.cool/](https://merlin.cool/)
* **Signal SPQR / ML-KEM Braid Specification:** [https://signal.org/docs/specifications/mlkembraid/](https://signal.org/docs/specifications/mlkembraid/) · Rust/`hax` Repo: [https://github.com/signalapp/SparsePostQuantumRatchet](https://github.com/signalapp/SparsePostQuantumRatchet)
* **FAEST NIST Round 3 Project Site:** [https://faest.info/](https://faest.info/)
* **XKCP (eXtended Keccak Code Package):** [https://github.com/XKCP/XKCP](https://github.com/XKCP/XKCP) · **Cryspen `libcrux`:** [https://github.com/cryspen/libcrux](https://github.com/cryspen/libcrux)
