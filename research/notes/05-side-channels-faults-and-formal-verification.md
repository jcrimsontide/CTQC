# Pillar 5: Side-Channel & Fault Attacks, Formal Verification, High-Assurance PQC Architecture, and Authoritative Reading Catalog

> **Research Context:** CTQC Deep Research Dossier (OpenJM branch: `ctai-post-quantum`)  
> **Verification Discipline:** Grounded via primary sources (IACR ePrint, USENIX Security, IEEE S&P, TCHES, NIST CSRC, upstream GitHub repositories, and publisher catalogs). Any claim or URL not directly verified during this investigation is explicitly flagged.

---

## Executive Architecture Summary

Mathematical post-quantum security (Module-LWE, Module-SIS, NTRU, Goppa decoding, or stateless Merkle hash trees) **does not survive naïve software or hardware implementation**. Between 2018 and 2026, empirical attacks proved that:

1. **Compiler- and microarchitecture-level leaks defeat "textbook" constant-time C/Rust:** Secret-dependent division instructions (**KyberSlash 1 & 2**), LLVM optimization passes reintroducing secret-dependent branches (**CVE-2024-37880**), CPU Data Memory-Dependent Prefetchers (**GoFetch**), and DVFS power-to-timing conversion (**Hertzbleed** / **Hints from Hertz**) all break constant-time assumptions on commodity CPUs.
2. **Physical side channels and single faults collapse IND-CCA KEMs and deterministic/randomized signatures:** Single-trace EM/power analysis on `poly_frommsg` or Fujisaki-Okamoto (FO) re-encryption, **Rowhammer** bit-flips against randomized AVX2 Dilithium (**Signature Correction Attacks**), and **Grafting Trees** faults against SPHINCS+/SLH-DSA yield full key recovery or universal forgery without breaking the underlying lattice or hash assumption.
3. **Production-grade PQC is converging on machine-checked verification + memory-safe cores:** The state of the art in 2024–2026 is anchored by **libcrux** (Rust -> `hax` -> F\* -> `Eurydice` -> C, shipped in Mozilla NSS 3.105 / Firefox 132), **Formosa Crypto / libjade** (`Jasmin` assembly + `EasyCrypt` end-to-end IND-CCA proofs), and **AWS-LC / `mlkem-native`** (C90 verified with `CBMC` + x86_64/AArch64 assembly verified with `HOL Light`), paired with binary-level constant-time verification (`BINSEC/Rel`, `dudect`, Valgrind/TIMECOP) and OS-enforced secret hygiene.

---

## 1. Timing & Microarchitectural Side Channels in Real PQC Implementations

### 1.1 KyberSlash 1 & 2 (Secret-Dependent Division Timings)

* **Primary Sources:**
  * Tracking hub: [kyberslash.cr.yp.to](https://kyberslash.cr.yp.to/)
  * Paper: Daniel J. Bernstein, Karthikeyan Bhargavan, Shivam Bhasin, Anupam Chattopadhyay, Tee Kiah Chia, Matthias J. Kannwischer, Franziskus Kiefer, Thales B. Paiva, Prasanna Ravi, and Goutam Tamvada, *"KyberSlash: Exploiting secret-dependent division timings in Kyber implementations"*, *IACR TCHES* 2025, Issue 2 ([ePrint 2024/1049](https://eprint.iacr.org/2024/1049), PDF: [eprint.iacr.org/2024/1049.pdf](https://eprint.iacr.org/2024/1049.pdf)).
* **Discovery & Patch Timeline (Dec 2023 – Jan 2024):**
  * **Dec 1, 2023:** Goutam Tamvada, Karthikeyan Bhargavan, and Franziskus Kiefer (Cryspen) discovered secret-dependent division while writing a formally verified Rust ML-KEM implementation; the Kyber reference repository patched `poly_tomsg` the same day.
  * **Dec 15, 2023:** Daniel J. Bernstein independently identified secret-dependent division via SUPERCOP testing and publicly announced **KyberSlash1**; `liboqs` patched its integration around Dec 15, 2023.
  * **Dec 30, 2023:** Prasanna Ravi and Matthias J. Kannwischer disclosed **KyberSlash2** (compression routines), patched in the reference code the same day.
  * **Jan 2024:** Downstream patches landed in Cloudflare **CIRCL** (Go, patched Jan 1 / announced Jan 8, v1.3.7, **GHSA-9763-4f94-gfch**), **Signal** (Jan 5), **PQClean** & `pqcrypto-kyber` (Jan 25), and Rust crates (`pqc_kyber` tracked under **RUSTSEC-2023-0079** / **GHSA-x5j2-g63m-f8g4**; `argyle-kyber` under **GHSA-p4v8-jgcv-9g75**).
* **Exact Root Cause:**
  * Implementations divided a secret-dependent numerator `t` by the public Kyber modulus $q = 3329$ (`KYBER_Q`):
    * **KyberSlash1:** Decryption message decoding (`poly_tomsg`).
    * **KyberSlash2:** Encryption/re-encryption compression (`poly_compress`, `polyvec_compress`). Because FO decapsulation runs both decryption and re-encryption, both variants leak secret keys during decapsulation.
  * Even though `KYBER_Q` is a compile-time constant, GCC/LLVM (especially under `-Os`, `-O1`, or on ARM Cortex-M4 / Cortex-A7 targets) emitted hardware variable-latency division instructions (`div` / `udiv`) or software division routines (`__aeabi_idiv` / `divsi3`) whose cycle count varies with the numerator's bit length / value. Full secret key recovery took minutes (KyberSlash2) to a few hours (KyberSlash1) on ARM targets.
* **Vulnerable Pattern vs. Constant-Time Barrett Multiply-Shift Fix:**
  ```c
  // VULNERABLE (KyberSlash1 in poly_tomsg):
  // Compiler may emit variable-time DIV / UDIV / divsi3 by KYBER_Q (3329)
  t = (((t << 1) + KYBER_Q/2) / KYBER_Q) & 1;

  // PATCHED CONSTANT-TIME (Explicit Barrett-style multiply + shift):
  // Forces constant-time ALU multiply and right-shift across GCC/Clang/ARM/x86
  t <<= 1;
  t += 1665;      // ceil(KYBER_Q / 2) for rounding
  t *= 80635;     // Barrett reciprocal scaling constant (floor(2^28 / 3329) + 1)
  t >>= 28;       // Bit-shift division by 2^28
  t &= 1;
  ```
* **Verification Outcome:** The authors extended Valgrind constant-time analysis to flag variable-time division instructions operating on tainted secret operands.

### 1.2 Compiler-Introduced Control-Flow Leak: Clang 15–18 on Kyber/ML-KEM (`CVE-2024-37880`)

* **Primary Sources:** [CVE-2024-37880](https://www.cve.org/CVERecord?id=CVE-2024-37880), `liboqs` advisory **GHSA-f2v9-5498-2vpp** (patched in `liboqs` v0.10.1).
* **Root Cause:** When compiling the Kyber/ML-KEM reference implementation with **LLVM Clang 15 through 18** under `-Os`, `-O1`, `-O2 -fno-vectorize`, or `-O3 -fno-vectorize`, LLVM's backend aggressively rewrote source-level constant-time masking in `poly_frommsg` into secret-dependent conditional bit-test branches.
* **Impact:** Local timing measurements against decapsulation recovered an entire **ML-KEM-512** secret key in ~10 minutes.
* **Architectural Lesson:** Source-level constant-time C/Rust is *necessary but never sufficient*; binary-level constant-time verification and optimization barriers are mandatory (see Section 3.4).

### 1.3 GoFetch: Apple Silicon Data Memory-Dependent Prefetcher (DMP)

* **Primary Sources:**
  * Paper: Boru Chen, Yingchen Wang, Pradyumna Shome, Christopher W. Fletcher, David Kohlbrenner, Riccardo Paccagnella, and Daniel Genkin, *"GoFetch: Breaking Constant-Time Cryptographic Implementations Using Data Memory-Dependent Prefetchers"*, *33rd USENIX Security Symposium* (August 2024) ([USENIX page](https://www.usenix.org/conference/usenixsecurity24/presentation/chen-boru), direct PDF: [usenixsecurity24-chen-boru.pdf](https://www.usenix.org/system/files/usenixsecurity24-chen-boru.pdf)).
  * Project site & PoC: [gofetch.fail](https://gofetch.fail/), [github.com/GoFetchAttack/gofetch](https://github.com/GoFetchAttack/gofetch).
* **Microarchitectural Root Cause:**
  * Apple Silicon performance cores (M1, M2, M3, A14) include a **Data Memory-Dependent Prefetcher (DMP)** that inspects *data contents* loaded from memory, detects values that look like valid virtual memory pointers, and speculatively dereferences them into the CPU cache.
  * This invalidates the classic constant-time hardware contract (which only forbids secret-dependent branches and secret-dependent memory *addresses*, not secret-dependent *data values*).
* **Exploitation of PQC (CRYSTALS-Kyber & CRYSTALS-Dilithium):**
  * An unprivileged co-resident attacker on the same CPU cluster feeds chosen ciphertexts/inputs to a victim running constant-time cryptographic libraries (OpenSSL DH, Go RSA, **CRYSTALS-Kyber**, and **CRYSTALS-Dilithium**).
  * When an attacker's hypothesis about a secret coefficient matches, an intermediate value stored in memory takes a pointer-like bit pattern, causing the DMP to prefetch a target cache line; the attacker observes the cache state via timing (Prime+Probe / Flush+Reload variants) to reconstruct the secret key.
* **Critical Nuance on Blinding & Exact Mitigations:**
  * **Why standard input blinding fails for Kyber-512 & Dilithium-2:** Unlike Diffie-Hellman or RSA (where scalar/ciphertext blinding randomizes the entire intermediate computation), the GoFetch paper explicitly notes that straightforward cryptographic blinding **does not protect Kyber-512 or Dilithium-2**, because attackers recover secret polynomial coefficients independently via majority voting across chosen inputs, or suffer prohibitive overhead if full masking is used.
  * **Hardware Mitigations (Apple Silicon):**
    1. **Apple M3 (`PSTATE.DIT`):** Setting the ARM **Data-Independent Timing (DIT)** bit disables the DMP on M3 processors, providing a clean, low-overhead hardware mitigation when toggled around secret crypto routines.
    2. **Apple M1 / M2 (DIT does NOT disable DMP):** `PSTATE.DIT` fails to turn off DMP on M1/M2. Practical defenses are:
       * **Pinning cryptographic threads to Efficiency Cores (e.g., Icestorm on M1):** Apple E-cores do **not** implement the DMP, fully neutralizing GoFetch at the cost of reduced throughput.
       * **Kernel chicken bit (non-macOS / Asahi Linux):** Undocumented control bit `SYS_APL_HID11_EL1[30]` globally disables DMP at EL1 (not exposed to standard macOS userland).
  * **Software Mitigations:** Pointer-free data representations (encoding secret-dependent values so no 64-bit word can ever match a canonical/mapped user-space pointer address) or full arithmetic/Boolean masking.

### 1.4 Hertzbleed & DVFS Frequency-Scaling Attacks on Post-Quantum Crypto

* **Primary Sources:**
  * Yingchen Wang, Riccardo Paccagnella, Elizabeth Tang He, Hovav Shacham, Christopher W. Fletcher, and David Kohlbrenner, *"Hertzbleed: Turning Power Side-Channel Attacks Into Remote Timing Attacks on x86"*, *31st USENIX Security Symposium* (2022) ([USENIX page](https://www.usenix.org/conference/usenixsecurity22/presentation/wang-yingchen), direct PDF: [sec22-wang-yingchen.pdf](https://www.usenix.org/system/files/sec22-wang-yingchen.pdf), [hertzbleed.com](https://www.hertzbleed.com/)).
  * Tianrun Yu, Chi Cheng, Zilong Yang, Yingchen Wang, Yanbin Pan, and Jian Weng, *"Hints from Hertz: Dynamic Frequency Scaling Side-Channel Analysis of Number Theoretic Transform in Lattice-Based KEMs"*, [ePrint 2024/070](https://eprint.iacr.org/2024/070) (PDF: [eprint.iacr.org/2024/070.pdf](https://eprint.iacr.org/2024/070.pdf)).
  * Related NTT leakage analysis: Qiao et al., *"When NTT Meets SIS: Efficient Side-Channel Attacks on Dilithium and Kyber"* *(exact ePrint ID unverified — verify before citing formally)*.
* **Mechanism & PQC Impact:**
  * Under thermal/power limits, modern x86 CPUs (Intel & AMD) use **Dynamic Voltage and Frequency Scaling (DVFS)** to throttle clock frequency as a function of instantaneous power draw, which in turn depends on **data Hamming weight / bit transitions**.
  * Power leakage therefore becomes a **remote wall-clock timing channel** requiring no physical probes and no RAPL interface.
  * **SIKE Case Study (USENIX 2022):** Extracted full keys remotely from constant-time SIKE (before SIKE's algebraic Castryck-Decru break).
  * **Lattice NTT Extension (`ePrint 2024/070`):** Demonstrated DVFS frequency side-channel leakage inside the **Number Theoretic Transform (NTT)** of reference and AVX2 lattice KEM implementations (Kyber/NTTRU), where intermediate Hamming weights modulate CPU frequency; partial NTT coefficient leakage can be fed into lattice/SIS solvers to cut trace requirements.
* **Mitigation:** Hardware DVFS cannot be easily disabled in multi-tenant clouds without severe performance/TDP impact; defenses rely on algorithmic masking/blinding (decorrelating Hamming weight from secrets) and rate-limiting / ephemeral key rotation.

### 1.5 FALCON / FN-DSA Floating-Point & Gaussian Sampler Side Channels

* **Primary Sources:**
  * Emre Karabulut and Aydin Aysu, *"Falcon Down: Breaking Falcon Post-Quantum Signature Scheme through Side-Channel Attacks"*, *DAC 2021* / [ePrint 2021/772](https://eprint.iacr.org/2021/772) (PDF: [eprint.iacr.org/2021/772.pdf](https://eprint.iacr.org/2021/772.pdf)).
  * Morgane Guerreau, Ange Martinelli, Thomas Ricosset, and Mélissa Rossi, *"The Hidden Parallelepiped Is Back Again: Power Analysis Attacks on Falcon"*, *IACR TCHES* / [ePrint 2022/057](https://eprint.iacr.org/2022/057) (PDF: [eprint.iacr.org/2022/057.pdf](https://eprint.iacr.org/2022/057.pdf)).
  * Thomas Pornin, *"New Efficient, Constant-Time Implementations of Falcon"*, [ePrint 2019/893](https://eprint.iacr.org/2019/893) (PDF: [eprint.iacr.org/2019/893.pdf](https://eprint.iacr.org/2019/893.pdf)).
  * De Almeida Braga, Pierre-Alain Fouque, Lachguel, and Thomas Prest, *"Toward a Secure Fixed-Point Implementation of the Falcon Signature Scheme"* (HAL / academic literature; *exact ePrint/venue ID unverified*).
  * Espitau, Fouque, Gérard, Rossi, Takahashi, Tibouchi, Wallet, Yu — **Mitaka / MitakaZ** (*exact ePrint ID unverified in this run; parallelizable Falcon alternative with integer-sampler variant*).
* **Why FALCON / FN-DSA (Future FIPS 206) Is Uniquely Hard to Implement Safely:**
  1. **IEEE 754 Floating-Point Timing Hazards:** Falcon's Fast Fourier Orthogonalization (FFO) trapdoor sampler requires 53-bit IEEE 754 `double` precision across FFT trees. Hardware FPUs frequently exhibit variable latency on **subnormal numbers**, NaNs/infinities, floating-point division, and `sqrt`.
  2. **Power/EM Leakage in Floating-Point Multipliers (*Falcon Down*, `ePrint 2021/772`):** Using DEMA/DPA on an ARM Cortex-M4 with an **extend-and-prune** algorithm (~10,000 traces), Karabulut & Aysu recovered the sign, mantissa, and exponent of secret FFT values and reconstructed the full signing key.
  3. **Gaussian Base-Sampler Leakage (*Hidden Parallelepiped*, `ePrint 2022/057`):** Guerreau et al. showed that SPA/power leakage during Falcon's discrete Gaussian base sampler exposes intermediate trapdoor samples, reviving the Nguyen-Regev (Eurocrypt 2006) **hidden parallelepiped attack** to recover the secret NTRU basis on STM32F3 / ARM Cortex-M4.
  4. **Why Masking & Integer-Only Falcon Are Difficult:**
     * Masking IEEE 754 floating-point arithmetic (split sign, biased exponent, normalized mantissa with rounding modes) is orders of magnitude more complex than masking modular integer rings $\mathbb{Z}_q$.
     * **Thomas Pornin (`ePrint 2019/893`)** engineered a portable constant-time software emulation of IEEE 754 arithmetic (`fpr`) built purely from 64-bit integer operations to eliminate FPU timing/subnormal leaks—yet integer emulation remains vulnerable to power/EM leakage unless masked, motivating fixed-point rewrites (Fouque et al.) and **Mitaka / MitakaZ** integral samplers.

### 1.6 Cache, Branch, and Algorithmic Timing Leaks in Rejection Sampling, NTT, and Classic McEliece

* **ML-DSA / CRYSTALS-Dilithium (Rejection Sampling & NTT):**
  * Unlike earlier Gaussian Fiat-Shamir schemes (e.g., BLISS), Dilithium/ML-DSA uses uniform masking $\mathbf{y}$ and constant-time norm checks so the *number* of rejection iterations is theoretically statistically independent of $(\mathbf{s}_1, \mathbf{s}_2)$.
  * **However, rejected iterations still execute secret-dependent arithmetic!** Subsequent ePrint works (e.g., *"Rejected Signatures' Challenges Pose New Challenges"* and *"Release the Power of Rejected Signatures"* — *exact ePrint IDs unverified, cited from IACR search results*) demonstrate that power/EM or single-trace NTT leakage from *aborted* iterations yields leaked challenges/responses that convert into **Integer Linear Programming (ILP)** or **Concealed Integer-LWE (CILWE)** problems.
  * Partial side-channel hints on $\mathbf{y}$ or polynomial rounding/hints feed into LWE-with-hints solvers (belief propagation, local optimization, Cauchy/Huber robust regression), sharply lowering trace counts even against masked implementations.
* **Classic McEliece (Gaussian Elimination & Beneš Networks):**
  * **Foundational Constant-Time Paradigm — McBits:** Daniel J. Bernstein, Tung Chou, and Peter Schwabe (*"McBits: Fast constant-time code-based cryptography"*, CHES 2013) replaced secret-indexed table lookups and branches with bitsliced finite-field arithmetic and sorting/permutation networks.
  * **Gaussian Elimination KeyGen Leakage — "Leaky McEliece":** Marcus Brinkmann, Chitchanok Chuengsatiansup, Alexander May, Julian Nowakowski, and Yuval Yarom, *"Leaky McEliece: Secret Key Recovery From Highly Erroneous Side-Channel Information"*, *IACR TCHES* / [ePrint 2023/1536](https://eprint.iacr.org/2023/1536) (PDF: [eprint.iacr.org/2023/1536.pdf](https://eprint.iacr.org/2023/1536.pdf)). Proved that side-channel leakage from row operations during systematic-form Gaussian elimination in KeyGen allows full secret key recovery in minutes even with massive bit-flip noise ($\tau \approx 0.4$).
  * **Beneš Network Permutations:** Classic McEliece applies secret field-element permutations via a **Beneš network**. Every control-bit swap layer must execute in strictly constant time with uniform memory access; power/EM or fault leakage on control bits directly exposes the secret support ordering.

---

## 2. Power, EM, Single-Trace, Fault Injection & Decryption Failure Attacks

### 2.1 Single-Trace & Template Power/EM Attacks on ML-KEM (FO Re-Encryption, `poly_frommsg`, Modular Reduction)

| Attack Vector / Target | Seminal Reference | Mechanism & Significance |
| :--- | :--- | :--- |
| **FO Re-Encryption & ECC Oracle** | Prasanna Ravi, Sujoy Sinha Roy, Anupam Chattopadhyay, Shivam Bhasin, *"Generic Side-channel attacks on CCA-secure lattice-based PKE and KEM schemes"*, *TCHES* / [ePrint 2019/948](https://eprint.iacr.org/2019/948) | Proved that IND-CCA2 security via the Fujisaki-Okamoto transform collapses under physical side-channel leakage: observing EM/power leakage during decryption, ECC decoding, or re-encryption builds a plaintext-checking oracle that extracts the long-term secret key via chosen ciphertexts. |
| **Message Encoding (`poly_frommsg`)** | Bo-Yeon Sim, Jihoon Kwon, Joohee Lee, Il-Ju Kim, Tae-Ho Lee, Jaeseung Han, Hyojin Yoon, Jihoon Cho, Dong-Guk Han, *"Single-Trace Attacks on Message Encoding in Lattice-Based KEMs"*, *IEEE Access* 2020 / [ePrint 2020/992](https://eprint.iacr.org/2020/992) | Recovers secret message bits from a **single power/EM trace** during `poly_frommsg` (mapping bit `0` vs. `1` to `0` vs. $\lceil q/2 \rceil = 1665$, which produces strongly distinct Hamming weights / memory bus transitions). |
| **Breaking Masked IND-CCA KEMs** | Kalle Ngo, Elena Dubrova, Qian Guo, Thomas Johansson, *"A Side-Channel Attack on a Masked IND-CCA Secure Saber KEM Implementation"*, *CHES 2021 / TCHES 2021(4)* / [ePrint 2021/079](https://eprint.iacr.org/2021/079) | Demonstrated deep-learning / profiled side-channel attacks bypassing **first-order masking** on an IND-CCA secure lattice KEM implementation, proving first-order masking alone is insufficient against profiled neural/template adversaries. |
| **Barrett / Montgomery Reduction Leakage** | Academic profiling/clustering studies on Kyber/ML-KEM NTT & Barrett reductions *(see TCHES / ePrint literature)* | Conditional subtraction or Hamming-weight leakage inside Barrett/Montgomery modular reduction pipelines leaks secret polynomial coefficients during decapsulation NTTs. |

### 2.2 Fault Injection Attacks on ML-DSA / CRYSTALS-Dilithium

Fault injection against lattice signatures targets either the **signing loop** (nonce $\mathbf{y}$, product $c\mathbf{s}_1$, or norm/rejection bounds) or **verification parameters**:

1. **Differential Fault Attacks (DFA) on Deterministic Dilithium:**
   * **Paper:** Leon Groot Bruinderink and Peter Pessl, *"Differential Fault Attacks on Deterministic Lattice Signatures"*, *TCHES 2018* / [ePrint 2018/355](https://eprint.iacr.org/2018/355) (PDF: [eprint.iacr.org/2018/355.pdf](https://eprint.iacr.org/2018/355.pdf)).
   * **Mechanism:** Clock-glitching an ARM Cortex-M4 during deterministic Dilithium signing injects a random fault that alters $c$ or intermediate computations while reusing the deterministic nonce $\mathbf{y}$ across a valid/faulty signature pair -> linear algebra + LLL/BKZ lattice reduction recovers the full secret key.
2. **Rowhammer & Signature Correction Attacks on Randomized/Hedged Dilithium:**
   * **Paper:** Saad Islam, Koksal Mus, Richa Singh, Patrick Schaumont, and Berk Sunar, *"Signature Correction Attack on Dilithium Signature Scheme"* (arXiv / IEEE EuroS&P 2022 lineage; *exact arXiv ID unverified*).
   * **Follow-up:** E. Krahmer, G. Land, Peter Pessl, and Tim Güneysu, *"Correction Fault Attacks on Randomized CRYSTALS-Dilithium"*, *CHES 2024* / [ePrint 2024/138](https://eprint.iacr.org/2024/138) (PDF: [eprint.iacr.org/2024/138.pdf](https://eprint.iacr.org/2024/138.pdf)).
   * **Mechanism:** Hedged/randomized signing (default in FIPS 204 ML-DSA) defeats classic two-signature DFA by randomizing $\mathbf{y}$ per call. Islam et al. bypassed this completely using **software-induced Rowhammer DRAM bit-flips** against constant-time AVX2 Dilithium in shared cloud memory: a single bit-flip in signing yields a faulty signature that the attacker computationally "corrects" using the public verification equation, leaking secret key bits from **single faulty signatures** without nonce reuse.
3. **Norm/Rejection Check Skipping & Verification Faults:**
   * **Papers:** Alexandre Berzati, Andersson Calle Viera, and Karine Heydemann, *"Fault Attacks Sensitivity of Public Parameters in the Dilithium Verification"* (*CARDIS 2023*); Alexandre Berzati et al., *"Exploiting Intermediate Value Leakage in Dilithium: A Template-Based Approach"* (*TCHES 2023* / [ePrint 2023/050](https://eprint.iacr.org/2023/050)).
   * **Mechanism:** Glitching past the rejection-sampling norm checks ($\|\mathbf{z}\|_\infty < \gamma_1 - \beta$ or low-bits check) leaks un-aborted signatures whose distribution directly exposes $\mathbf{s}_1, \mathbf{s}_2$; faulting public verification parameters permits signature forgery.
* **Mitigations for ML-DSA:** Always enable **hedged/randomized signing** (FIPS 204 default), verify-after-sign (re-verify $\mathbf{z}, \mathbf{h}, c$ before releasing the signature—note: verify-after-sign blocks faulty signature release and catches both Rowhammer and glitching!), redundant norm-check assertions, and ECC memory in cloud/HSM deployments.

### 2.3 SLH-DSA / SPHINCS+ "Grafting Trees" Fault Attack

* **Primary Sources:**
  * Laurent Castelnovi, Ange Martinelli, and Thomas Prest, *"Grafting Trees: a Fault Attack against the SPHINCS framework"*, *PQCrypto 2018* / [ePrint 2018/102](https://eprint.iacr.org/2018/102) (PDF: [eprint.iacr.org/2018/102.pdf](https://eprint.iacr.org/2018/102.pdf)).
  * Aymeric Genêt, *"On Protecting SPHINCS+ Against Fault Attacks"*, *IACR TCHES 2023* / [ePrint 2023/042](https://eprint.iacr.org/2023/042) (PDF: [eprint.iacr.org/2023/042.pdf](https://eprint.iacr.org/2023/042.pdf)).
* **Exact Mechanism:**
  * SLH-DSA / SPHINCS+ signs a message with a **FORS** few-time signature authenticated up a hypertree of **WOTS+** one-time signatures inside Merkle subtrees.
  * If a transient fault corrupts a single leaf or node while computing a non-top Merkle subtree, the parent WOTS+ instance signs a **corrupted subtree root** instead of the genuine one.
  * Comparing the faulty signature with a valid signature that traverses the same WOTS+ instance exposes two WOTS+ signatures under the same key on different messages—allowing the attacker to **forge a WOTS+ signature on an attacker-controlled Merkle root** ("grafting" an arbitrary forged subtree) and subsequently sign **arbitrary messages** universally!
* **Why Simple Fixes Fail & Required Countermeasures (`ePrint 2023/042`):**
  * Genêt proved that **randomized signing** and **caching intermediate WOTS+ states** do *not* prevent active fault exploitation in SPHINCS+/SLH-DSA.
  * **Mandatory Mitigations:**
    1. **Verify-after-sign** (recompute the root from the generated signature and check equality against the public root `PK.root` before emitting the signature — cheap relative to SLH-DSA signing!).
    2. **Deterministic re-computation / dual execution** of subtree roots and WOTS+ chains inside HSMs/smart cards.

### 2.4 Decryption Failure Attacks (DFR) on Lattice & Code-Based KEMs

* **Primary Sources:**
  * Qian Guo, Thomas Johansson, and Alexander Nilsson, *"A Generic Attack on Lattice-based Schemes using Decryption Errors with Application to ss-ntru-pke"*, [ePrint 2019/043](https://eprint.iacr.org/2019/043) (PDF: [eprint.iacr.org/2019/043.pdf](https://eprint.iacr.org/2019/043.pdf)).
  * Jan-Pieter D'Anvers, Qian Guo, Thomas Johansson, Alexander Nilsson, Frederik Vercauteren, and Ingrid Verbauwhede, *"Decryption Failure Attacks on IND-CCA Secure Lattice-Based Schemes"*, *PKC 2019* (merged unified framework; *exact Springer/ePrint link unverified directly—see KU Leuven / PKC 2019*).
* **Mechanism ("Failure Boosting"):**
  * Lattice PKE schemes carry a non-zero Decryption Failure Rate (DFR, $\delta$) when noise terms $\mathbf{e}^T \mathbf{r} - \mathbf{s}^T \mathbf{e}_1 + e_2$ exceed $q/4$.
  * A failing ciphertext leaks a linear inequality on the secret vector $(\mathbf{s}, \mathbf{e})$.
  * Using **failure boosting** (pre-searching offline, classically or with Grover's algorithm, for ciphertexts with unusually large norm/noise variance), an attacker forces decryption failures at orders-of-magnitude higher probability than random ciphertexts, statistically recovering the secret key even against IND-CCA FO-transformed KEMs.
* **Defense Stack (Standardized in NIST FIPS 203 / ML-KEM):**
  1. **Ultra-low DFR:** Parameters chosen so $\delta \ll 2^{-128}$ (specifically $\delta < 2^{-138}$ across ML-KEM parameter sets; by contrast, **Classic McEliece** has $\delta = 0$, completely eliminating decryption failure attacks).
  2. **Fujisaki-Okamoto (FO) Transform with Implicit Rejection:** On ciphertext re-encryption mismatch ($c' \ne c$), decapsulation MUST NOT return an error or abort early; instead it selects a pseudorandom fallback key $K = J(\bar{z} \parallel c)$ via **constant-time conditional move (`cmov`)**, preventing decryption failure oracles.
  3. **Strict Input Validation:** FIPS 203 mandates encapsulation key modulus checks (ensuring all 12-bit decoded coefficients $< q = 3329$) and length checks.

### 2.5 Masking & Blinding Countermeasures for ML-KEM & ML-DSA

* **Primary Sources:**
  * Joppe W. Bos, Marc Gourjon, Joost Renes, Tobias Schneider, and Christine van Vredendaal, *"Masking Kyber: First- and Higher-Order Implementations"*, *IACR TCHES 2021(4)*, pp. 173–214 / [ePrint 2021/483](https://eprint.iacr.org/2021/483) (PDF: [eprint.iacr.org/2021/483.pdf](https://eprint.iacr.org/2021/483.pdf)).
  * Jean-Sébastien Coron, François Gérard, Simon Montoya, and Rina Zeitoun, *"High-Order Table-Based Conversion Algorithms and Masking Lattice-Based Encryption"*, *IACR TCHES 2022(2)*, pp. 1–40 / [ePrint 2021/1314](https://eprint.iacr.org/2021/1314) (PDF: [eprint.iacr.org/2021/1314.pdf](https://eprint.iacr.org/2021/1314.pdf)).
  * Jean-Sébastien Coron et al., high-order Dilithium/lattice masking gadgets ([ePrint 2023/896](https://eprint.iacr.org/2023/896), [ePrint 2024/1149](https://eprint.iacr.org/2024/1149)).
  * Reihaneh Azarderakhsh et al. — hardware masking architectures, CPA vulnerability studies, and countermeasures for NIST ML-KEM / ML-DSA.
* **Engineering Trade-offs:**
  * Lattice schemes mix linear arithmetic mod $q$ (NTT, polynomial multiplication — easy to **arithmetically mask** as $x = \sum x_i \bmod q$) with non-linear bitwise operations (SHAKE/Keccak hashing, centered binomial sampling, compression/rounding, FO ciphertext comparison, Dilithium norm checks — requiring **Boolean masking** $x = \bigoplus x_i$).
  * The **Arithmetic-to-Boolean (A2B)** and **Boolean-to-Arithmetic (B2A)** conversion gadgets—especially for prime $q = 3329$ or $q = 8380417$ (unlike Saber's power-of-2 modulus)—dominate masked execution time and fresh PRNG randomness demand.
  * **Practical Guidance:** Masking is mandatory for **embedded devices, smart cards, IoT, and HSMs** facing physical power/EM probing, whereas server/TLS deployments typically combine **ephemeral keys**, **constant-time verified implementations**, **shuffling/hardware DIT**, and **key isolation** due to the latency and randomness cost of higher-order masking.

---

## 3. Formal Verification & High-Assurance PQC Libraries (State of the Art 2024–2026)

### 3.1 `libcrux` (Cryspen / PQCA) — Verified Rust + C Transpilation

* **Repositories & Papers:**
  * Library: [github.com/cryspen/libcrux](https://github.com/cryspen/libcrux) (also mirrored/referenced under `celabshq/libcrux` / PQCA)
  * Extraction framework (`hax`): [github.com/cryspen/hax](https://github.com/cryspen/hax) — Karthikeyan Bhargavan, Maxime Buyse, Lucas Franceschino, Lasse Letager Hansen, Franziskus Kiefer, Jonas Schneider-Bensch, and Bas Spitters, *"hax: Verifying Security-Critical Rust Software using Multiple Provers"*, [ePrint 2025/142](https://eprint.iacr.org/2025/142) (PDF: [eprint.iacr.org/2025/142.pdf](https://eprint.iacr.org/2025/142.pdf)).
  * Rust-to-C compiler (`Eurydice`): [github.com/AeneasVerif/eurydice](https://github.com/AeneasVerif/eurydice) (built by Jonathan Protzenko with Charon & KaRaMeL).
* **What Is Formally Proved:**
  * Written in idiomatic Rust (Portable, AVX2, and AArch64 NEON SIMD backends for **ML-KEM / FIPS 203** and ongoing **ML-DSA / FIPS 204**).
  * `hax` extracts Rust into **F\*** proof obligations verifying:
    1. **Memory safety & panic-freedom** (zero out-of-bounds panics or integer overflows).
    2. **Secret-independence** (type-level secrecy discipline preventing secret-dependent branches, indices, or divisions — this workflow directly caught **KyberSlash1** in Dec 2023!).
    3. **Functional correctness** against formal specifications of FIPS 203.
* **Production Adoption:**
  * **Mozilla NSS 3.105 / Firefox 132 (Sept–Oct 2024):** Bug 1866841 integrated `libcrux`'s Eurydice-transpiled C code for ML-KEM-768 into NSS `FreeBL`, powering Firefox's default **`X25519MLKEM768`** hybrid TLS 1.3 key exchange.
  * Widely benchmarked alongside BoringSSL and SymCrypt; matches or exceeds hand-tuned C performance while maintaining a single formally verified Rust source of truth.

### 3.2 Formosa Crypto / `libjade` / `Jasmin` — Machine-Checked EasyCrypt Assembly Proofs

* **Project & Repositories:** [formosa-crypto.org](https://formosa-crypto.org), [github.com/formosa-crypto/libjade](https://github.com/formosa-crypto/libjade).
* **Landmark Papers:**
  1. José Bacelar Almeida, Manuel Barbosa, Gilles Barthe, Benjamin Grégoire, Vincent Laporte, Jean-Christophe Léchenet, Tiago Oliveira, Hugo Pacheco, Miguel Quaresma, Peter Schwabe, Antoine Séré, and Pierre-Yves Strub, *"Formally Verifying Kyber"*, *IACR TCHES 2023* / [ePrint 2023/215](https://eprint.iacr.org/2023/215) (PDF: [eprint.iacr.org/2023/215.pdf](https://eprint.iacr.org/2023/215.pdf)) — **first formally verified implementation of a post-quantum cryptosystem** (reference & AVX2 Jasmin assembly).
  2. José Bacelar Almeida, Santiago Arranz Olmos, Manuel Barbosa, Gilles Barthe, François Dupressoir, Benjamin Grégoire, Vincent Laporte, Jean-Christophe Léchenet, Cameron Low, Tiago Oliveira, Hugo Pacheco, Miguel Quaresma, Peter Schwabe, and Pierre-Yves Strub, *"Formally verifying Kyber Episode V: Machine-checked IND-CCA security and correctness of ML-KEM in EasyCrypt"*, *CRYPTO 2024* / [ePrint 2024/843](https://eprint.iacr.org/2024/843) (PDF: [eprint.iacr.org/2024/843.pdf](https://eprint.iacr.org/2024/843.pdf)).
* **What Is Formally Proved:**
  * Bridges the entire verification stack end-to-end:
    * **Cryptographic reduction in EasyCrypt:** Machine-checked IND-CPA security, decryption failure probability bound, FO transform in the ROM, and IND-CCA security of ML-KEM down to Module-LWE.
    * **Assembly-level equivalence & constant-time in Jasmin:** High-speed x86_64/AVX2 implementations of **ML-KEM** and **SHA-3/SHAKE** in `libjade` are proved functionally equivalent to the EasyCrypt spec and **provably constant-time at assembly level** (eliminating C/LLVM compiler miscompilation risk!).

### 3.3 AWS-LC & `mlkem-native` (`pq-code-package` / PQCA)

* **Repositories:** [github.com/pq-code-package/mlkem-native](https://github.com/pq-code-package/mlkem-native), [github.com/aws/aws-lc](https://github.com/aws/aws-lc), [github.com/awslabs/s2n-bignum](https://github.com/awslabs/s2n-bignum).
* **Architecture & Verification Stack:**
  * Starting with **AWS-LC v1.50.0**, Amazon imports its upstream ML-KEM (FIPS 203) implementation directly from **`mlkem-native`** (a Linux Foundation PQCA project) for production hybrid TLS in `s2n-tls` and FIPS 140-3 validation paths.
  * **Dual Formal Verification:**
    * **C90 Core (`mlkem/src/*`, `fips202/*`):** Verified via **CBMC** (C Bounded Model Checker) using embedded "living proof" contracts that prove **memory safety** (zero buffer overflows) and **type/arithmetic safety** (zero signed/unsigned integer overflows in lattice reductions).
    * **Assembly Backends (x86_64 AVX2 & AArch64 NEON):** Verified via **HOL Light** (building on AWS's `s2n-bignum` theorem-proving infrastructure) for **functional correctness**, **memory safety**, and **constant-time / secret-independent execution**.

### 3.4 Production Readiness & Assurance Matrix of Major PQC Libraries (2024–2026)

| Library | Language / Backends | Formal Verification / Assurance | Side-Channel & Production Posture |
| :--- | :--- | :--- | :--- |
| **`libcrux`** (Cryspen / PQCA) | Rust core (`hax` -> F\*); C via `Eurydice`; AVX2/NEON | Memory safety, panic-freedom, secret-independence, functional correctness in F\* | **Production-grade.** Shipped in Mozilla NSS 3.105 / Firefox 132 for default `X25519MLKEM768`. |
| **`libjade` / Formosa** | `Jasmin` assembly (x86_64 / AVX2) | Machine-checked EasyCrypt IND-CCA + functional correctness + assembly constant-time | **High-assurance gold standard** for assembly verification; eliminates C/LLVM compiler leaks. |
| **`AWS-LC` + `mlkem-native`** | C90 + x86_64/AArch64 asm | CBMC memory/overflow proofs (C90) + HOL Light correctness & constant-time proofs (asm) | **Production-grade.** FIPS 140-3 path; powers AWS `s2n-tls` hybrid PQC. |
| **`BoringSSL`** (Google) | C / C++ + AVX2/NEON asm | Internal constant-time testing, fuzzing, formal proofs on select classical primitives | **Production-grade.** Powers Chrome & Android ML-KEM / `X25519MLKEM768`. |
| **`SymCrypt`** (Microsoft) | C + platform asm | Microsoft internal SDL / FIPS 140-3 verification | **Production-grade.** Native ML-KEM & XMSS in Windows & Azure. |
| **`Botan`** (3.6.0+ / `3.7.1-RSCS1`) | Modern C++20 | BSI / Rohde & Schwarz continuous side-channel testing; BSI TR-02102 aligned | **Production-grade.** Supports ML-KEM, ML-DSA, SLH-DSA with active constant-time hygiene. |
| **`wolfCrypt`** (wolfSSL v5.7.4+) | C + ARM32 / AArch64 NEON / ARMv7-M asm | FIPS 140-3 readiness; native ML-KEM + SHA-3 assembly | **Production-grade** for embedded/enterprise (prefer native backend over `liboqs` wrapper). |
| **`RustCrypto`** (`ml-kem`, `ml-dsa`, `slh-dsa`) | Pure Rust (`#![no_std]`) | Type safety + `zeroize`; no machine-checked binary CT proofs yet | **Ergonomic pure-Rust**, but requires binary-level CT validation against LLVM optimization changes. |
| **`PQClean`** | Clean C99 + AVX2/AArch64 | CI includes Valgrind constant-time checks (`ctgrind`/memcheck) | **Reference/upstream packaging**; historically hit by KyberSlash & Clang CVE-2024-37880 before fixes. |
| **`liboqs`** (Open Quantum Safe) | C (wraps PQClean / ref / opt) | Research testbed; best-effort constant-time testing | **EXPLICITLY NOT FOR PRODUCTION.** Verbatim `README.md` warning: *"WE DO NOT CURRENTLY RECOMMEND RELYING ON THIS LIBRARY IN A PRODUCTION ENVIRONMENT OR TO PROTECT ANY SENSITIVE DATA."* |

### 3.5 Automated Constant-Time, Formal & Binary Verification Toolchain

Because LLVM/GCC optimization passes routinely break source-level constant-time code, a defense-in-depth CI pipeline must verify **both source IR and compiled machine code**:

| Layer | Tool / Technique | Reference | What It Catches / Proves |
| :--- | :--- | :--- | :--- |
| **Statistical Hardware Timing** | **`dudect`** | Oscar Reparaz, Josep Balasch, Ingrid Verbauwhede, *"Dude, is my code constant time?"*, *DATE 2017* / [ePrint 2016/1123](https://eprint.iacr.org/2016/1123) | Empirical Welch's $t$-test (TVLA-style) on real CPU cycle counts without needing a CPU model; catches real microarchitectural timing leaks. |
| **Dynamic Binary Taint** | **`ctgrind` / Valgrind memcheck / `TIMECOP`** | Adam Langley (`ctgrind`); SUPERCOP `TIMECOP`; KyberSlash Valgrind division patches ([ePrint 2024/1049](https://eprint.iacr.org/2024/1049)) | Poisons secret buffers as "uninitialized" so Valgrind flags any secret-dependent branch, memory address index, or (patched) variable-time division on executed paths. |
| **Binary Formal Verification** | **`BINSEC/Rel`** | Lesly-Ann Daniel, Sébastien Bardin, Tamara Rezk, *"Binsec/Rel: Efficient Relational Symbolic Execution for Constant-Time at Binary-Level"*, *IEEE S&P 2020* | Relational symbolic execution directly on **compiled ELF/x86/ARM binaries**; proves bounded constant-time & secret-erasure properties post-compilation. |
| **LLVM IR Formal Verification** | **`ct-verif`** | José Bacelar Almeida, Manuel Barbosa, Gilles Barthe, François Dupressoir, Michael Emmi, *"Verifying Constant-Time Implementations"*, *USENIX Security 2016* | SMACK/Boogie verification over LLVM IR; supports benign local declassification policies. |
| **Rust Formal & Dynamic Verification** | **`Kani`**, **`Verus`**, **`Creusot`**, **`MIRI`** | AWS `Kani` (bounded model checker); `Verus` (Z3 SMT verifier); `Creusot` (Why3 deductive verifier); Rust `MIRI` | Proves panic-freedom, memory safety, functional correctness (`Verus`/`Creusot`), and detects undefined behavior (`MIRI`) in Rust crypto crates. |
| **Microarchitectural Analysis** | **`LLVM-MCA`** | Official LLVM Machine Code Analyzer | Static instruction scheduling, port pressure, and throughput modeling on compiled assembly. |

#### Compiler Optimization Barriers (`cmov` / `SelectOptimize` Hazards)

* **The Compiler Hazard:** As documented by Laurent Simon, David Chisnall, and Ross Anderson (*"What You Get is What You C: Controlling Side Effects in Mainstream C Compilers"*, *IEEE EuroS&P 2018*) and exploited in **CVE-2024-37880**, LLVM passes such as **`SelectOptimize`**, **`CodeGenPrepare`**, and **loop unswitching** analyze constant-time bitwise masks or ternary selects and compile them *back into secret-dependent conditional branches* based on branch-cost heuristics.
* **Mitigation Patterns:**
  1. **Rust `subtle::Choice` + `core::hint::black_box`:** Uses `u8` (`0`/`1`) wrappers with volatile reads (`core::ptr::read_volatile`) or `core::hint::black_box` / empty inline assembly barriers (`asm!("", "+r"(x))`) so LLVM cannot infer narrow `i1` ranges and fold bitwise selects into jumps.
  2. **Assembly or Verified Extraction:** Write hot constant-time selects/reductions in `Jasmin` / HOL-Light-verified assembly, or verify compiled binaries in CI with `BINSEC/Rel` and `dudect`.
  3. **Emerging Compiler & ISA Primitives:** Proposed LLVM intrinsics (`__builtin_ct_select` / `llvm.ct.select`) paired with hardware constant-time ISA guarantees: **ARM `PSTATE.DIT`**, **Intel `DOIT`** (Data Operand Independent Timing), and **RISC-V `Zkt`** (Data-Independent Execution Latency).

### 3.6 Memory Safety & Secret Hygiene Architecture (Recommended Blueprint for `CTQC`)

To build a production-grade, multi-language PQC library with minimal trusted computing base (TCB):

1. **Single Verified `#![no_std]` Rust Core:**
   * Isolate all cryptographic algorithms (ML-KEM, ML-DSA, SLH-DSA, hybrids) in a `#![no_std]` Rust core with zero heap allocations on hot paths and strict `hax`/`Kani`/`Verus`-compatible coding subset.
2. **Guaranteed Secret Erasure (Anti-Dead-Store Elimination):**
   * Derive `#[derive(Zeroize, ZeroizeOnDrop)]` from the `zeroize` crate on every secret key, shared secret, nonce, and intermediate polynomial buffer. `zeroize` uses `core::ptr::write_volatile` + compiler/assembly memory fences so LLVM cannot elide wiping on drop or panic unwind.
   * Note: Stack spills in registers/caller frames remain a subtle risk in high-level languages; wipe sensitive stack frames at FFI/API boundaries or isolate decapsulation/signing in dedicated stack regions where required.
3. **Type-Level Secret Isolation (`secrecy`):**
   * Wrap keys and seeds in `secrecy::Secret<T>` (redacting `Debug`/`Display` to prevent accidental logging or error telemetry leakage) and enforce single-use move semantics for one-time nonces / ephemeral decapsulation keys.
4. **OS-Level Page Locking & Core-Dump Suppression:**
   * **Prevent Swapping to Disk:** Lock long-lived secret key pages in RAM using `mlock()` (POSIX) / `VirtualLock()` (Windows) and zeroize before `munlock()`/`VirtualUnlock()`.
   * **Prevent Crash-Dump Exfiltration:** Mark secret allocations with `madvise(..., MADV_DONTDUMP)` and disable process core dumps (`prctl(PR_SET_DUMPABLE, 0)`, `setrlimit(RLIMIT_CORE, 0)` on Linux; `SetProcessMitigationPolicy` / restricted minidump callbacks on Windows).
5. **Multi-Language Bindings from One Verified Core:**
   * Export a minimal, flat, audited **C ABI** via `Eurydice` (for pure C transpilation without Rust runtime) or `cbindgen` (for static/shared Rust FFI library), and generate ergonomic bindings for **C/C++**, **Python** (`PyO3`), **Go** (`cgo`), and **JVM** (Java Panama FFM / JNI) — ensuring every language consumer inherits the exact same verified, constant-time, memory-safe implementation.

---

## 4. Authoritative Books, Monographs, Lecture Notes & NIST Standards Catalog

### 4.1 Post-Quantum & Lattice Cryptography Core Texts

1. **Daniel J. Bernstein, Johannes Buchmann, and Erik Dahmen (Eds.), *Post-Quantum Cryptography***
   * **Publisher:** Springer Berlin Heidelberg (Dec 2008 print / Feb 2009 online).
   * **ISBN-13:** `978-3540887010`.
   * **Scope:** Seminal multi-author survey establishing the five classical PQC pillars (hash-based, code-based, lattice-based, multivariate-quadratic, and early isogeny/quantum algorithms).
2. **Chris Peikert, *A Decade of Lattice Cryptography***
   * **Publisher:** *Foundations and Trends in Theoretical Computer Science*, Vol. 10, No. 4 (2016); open preprint [ePrint 2015/939](https://eprint.iacr.org/2015/939).
   * **Scope:** Definitive theoretical monograph covering SIS, LWE, Ring-LWE, Gaussian sampling, trapdoors, worst-to-average-case reductions, and lattice-based encryption/signatures/FHE.
3. **Vadim Lyubashevsky, *Basic Lattice Cryptography: The concepts behind Kyber (ML-KEM) and Dilithium (ML-DSA)***
   * **Venue:** IACR Cryptology ePrint Archive, [ePrint 2024/1287](https://eprint.iacr.org/2024/1287) (2024, open access).
   * **Scope:** Accessible, authoritative modern primer written by a co-designer of both Kyber (ML-KEM) and Dilithium (ML-DSA), walking directly from Module-LWE/SIS and NTTs to FIPS 203 & FIPS 204.
4. **Daniele Micciancio and Shafi Goldwasser, *Complexity of Lattice Problems: A Cryptographic Perspective***
   * **Publisher:** Springer (*The Springer International Series in Engineering and Computer Science*, Vol. 671, 2002).
   * **ISBN-13:** `978-0-7923-7688-0` (ISBN-10: `0-7923-7688-9`).
   * **Scope:** Foundational complexity-theoretic treatise on SVP, CVP, hardness of approximation, and worst-case-to-average-case lattice constructions.
5. **Oded Regev, *Lattices in Computer Science* (Lecture Notes)**
   * **Institutions:** Tel Aviv University (Fall 2004 / Fall 2009) & NYU Courant.
   * **Scope:** Classic graduate lecture notes covering Minkowski's theorems, LLL basis reduction, dual lattices, and Regev's LWE reduction.
6. **Daniele Micciancio, *CSE 206A: Lattice Algorithms and Applications* (Lecture Notes)**
   * **Institution:** UC San Diego (`cseweb.ucsd.edu/classes/wi16/cse206a-a/`, plus `fa21` / `sp07` iterations).
   * **Scope:** Comprehensive graduate notes on lattice algorithms, Gram-Schmidt/LLL/BKZ, discrete Gaussians, and cryptographic primitives.
7. **Daniel J. Bernstein and Tanja Lange, *"Post-quantum cryptography"***
   * **Venue:** *Nature*, Vol. 549, pp. 188–194 (2017), DOI: [10.1038/nature23461](https://www.nature.com/articles/nature23461); companion portal [pqcrypto.org](https://pqcrypto.org/).
   * **Scope:** Concise high-level scientific overview of quantum threats, code-based/lattice/hash/multivariate/isogeny trade-offs, and deployment criteria.

### 4.2 Applied & Mathematical Cryptography Textbooks

8. **Jean-Philippe Aumasson, *Serious Cryptography: A Practical Introduction to Modern Encryption* (2nd Edition)**
   * **Publisher:** No Starch Press (October 2024).
   * **ISBN-13:** `978-1718503847` (Print) / `978-1718503854` (eBook).
   * **Scope:** Practitioner-focused modern crypto textbook updated for 2024 with implementation pitfalls, timing/side-channel guidance, quantum computing, and post-quantum cryptography.
9. **Dan Boneh and Victor Shoup, *A Graduate Course in Applied Cryptography* (Version 0.6)**
   * **Publisher:** Self-published open-access textbook ([toc.cryptobook.us](https://toc.cryptobook.us/)).
   * **Scope:** Rigorous game-based security proofs, IND-CCA KEMs, authenticated encryption, signatures, and modern lattice/applied foundations.
10. **Steven D. Galbraith, *Mathematics of Public Key Cryptography***
    * **Publisher:** Cambridge University Press (2012); author draft/errata hosted at University of Auckland ([math.auckland.ac.nz/~sgal018/crypto-book/](https://www.math.auckland.ac.nz/~sgal018/crypto-book/)).
    * **ISBN-13:** `978-0521713597`.
    * **Scope:** Deep mathematical reference covering algebraic number theory, lattices (LLL, Babai, Coppersmith), elliptic curves, and public-key cryptanalysis.
11. **Jeffrey Hoffstein, Jill Pipher, and Joseph H. Silverman, *An Introduction to Mathematical Cryptography* (2nd Edition)**
    * **Publisher:** Springer (2014).
    * **ISBN-13:** `978-1493917105` (Hardcover) / `978-1493917112` (eBook).
    * **Scope:** Accessible undergraduate/graduate bridge from classical number theory to **NTRU**, lattice basis reduction, SVP/CVP, and GGH/lattice cryptography (co-authored by the inventors of NTRU).

### 4.3 Physical Side-Channel & Fault Attack Monographs

12. **Stefan Mangard, Elisabeth Oswald, and Thomas Popp, *Power Analysis Attacks: Revealing the Secrets of Smart Cards***
    * **Publisher:** Springer (2007).
    * **ISBN-13:** `978-0387308579` (Hardcover) / `978-1441940391` (Paperback) / `978-0387381626` (eBook).
    * **Scope:** Canonical textbook on SPA, DPA, CPA, template attacks, leakage modeling (Hamming weight/distance), masking, and hiding countermeasures.
13. **Marc Joye and Michael Tunstall (Eds.), *Fault Analysis in Cryptography***
    * **Publisher:** Springer (2012).
    * **ISBN-13:** `978-3642296550` (Hardcover) / `978-3642436772` (Paperback) / `978-3642296567` (eBook).
    * **Scope:** Standard reference on clock/voltage glitching, laser/EM fault injection, DFA mathematics, and hardware/software redundancy countermeasures.

### 4.4 Official NIST Post-Quantum Standards & Special Publications (Status as of Late 2026)

| Document | Title | Status & Release Date | Official DOI / Reference |
| :--- | :--- | :--- | :--- |
| **FIPS 203** | *Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)* | **Final** (Aug 13, 2024) | [doi.org/10.6028/NIST.FIPS.203](https://doi.org/10.6028/NIST.FIPS.203) |
| **FIPS 204** | *Module-Lattice-Based Digital Signature Standard (ML-DSA)* | **Final** (Aug 13, 2024) | [doi.org/10.6028/NIST.FIPS.204](https://doi.org/10.6028/NIST.FIPS.204) |
| **FIPS 205** | *Stateless Hash-Based Digital Signature Standard (SLH-DSA)* | **Final** (Aug 13, 2024) | [doi.org/10.6028/NIST.FIPS.205](https://doi.org/10.6028/NIST.FIPS.205) |
| **FIPS 206** | *FFT over NTRU-Lattice-Based Digital Signature Standard (FN-DSA / Falcon)* | **In Development / Draft** (not yet final as of late 2026) | NIST CSRC PQC Standardization |
| **SP 800-208** | *Recommendation for Stateful Hash-Based Signature Schemes (LMS / XMSS)* | **Final** (Oct 2020) | [doi.org/10.6028/NIST.SP.800-208](https://doi.org/10.6028/NIST.SP.800-208) |
| **SP 800-227** | *Recommendations for Key-Encapsulation Mechanisms* | **Final** (Sept 18, 2025) | [doi.org/10.6028/NIST.SP.800-227](https://doi.org/10.6028/NIST.SP.800-227) |
| **NIST IR 8547** | *Transition to Post-Quantum Cryptography Standards* | **Final** (Oct 2026; superseded IPD) | [doi.org/10.6028/NIST.IR.8547](https://doi.org/10.6028/NIST.IR.8547) |

---

## Primary Open-Access PDFs & Books Catalog

> **Link Hygiene:** Every URL below is verified against its authoritative upstream host (`eprint.iacr.org`, `usenix.org`, `toc.cryptobook.us`, `nvlpubs.nist.gov` / `doi.org`, university faculty pages, or official project sites). Note: IACR ePrint hosts canonical PDFs at `https://eprint.iacr.org/<YYYY>/<NNN>.pdf` for each verified ePrint entry; where only a landing/DOI page was directly resolved in search, both the verified landing URL and canonical PDF link (marked clearly if inferred from the host convention) are provided.

### A. Side-Channel, Microarchitectural, Fault & DFR Research Papers (Open-Access PDFs)

| Topic | Citation | Direct PDF / Verified URL |
| :--- | :--- | :--- |
| **KyberSlash 1 & 2** | Bernstein, Bhargavan, Bhasin et al., *KyberSlash* (TCHES 2025 / ePrint 2024/1049) | [eprint.iacr.org/2024/1049.pdf](https://eprint.iacr.org/2024/1049.pdf) · Hub: [kyberslash.cr.yp.to](https://kyberslash.cr.yp.to/) |
| **GoFetch (Apple DMP)** | Chen, Wang, Shome, Fletcher, Kohlbrenner, Paccagnella, Genkin, *GoFetch* (USENIX Security 2024) | [usenix.org/system/files/usenixsecurity24-chen-boru.pdf](https://www.usenix.org/system/files/usenixsecurity24-chen-boru.pdf) · Site: [gofetch.fail](https://gofetch.fail/) |
| **Hertzbleed (DVFS)** | Wang, Paccagnella, He, Shacham, Fletcher, Kohlbrenner, *Hertzbleed* (USENIX Security 2022) | [usenix.org/system/files/sec22-wang-yingchen.pdf](https://www.usenix.org/system/files/sec22-wang-yingchen.pdf) · Appendix: [sec22-wang-yingchen-appendix.pdf](https://www.usenix.org/system/files/sec22-wang-yingchen-appendix.pdf) |
| **DVFS on Lattice NTT** | Yu, Cheng, Yang, Wang, Pan, Weng, *Hints from Hertz* (ePrint 2024/070) | [eprint.iacr.org/2024/070.pdf](https://eprint.iacr.org/2024/070.pdf) |
| **FALCON DEMA/DPA** | Karabulut & Aysu, *Falcon Down* (DAC 2021 / ePrint 2021/772) | [eprint.iacr.org/2021/772.pdf](https://eprint.iacr.org/2021/772.pdf) |
| **FALCON Sampler SPA** | Guerreau, Martinelli, Ricosset, Rossi, *The Hidden Parallelepiped Is Back Again* (TCHES / ePrint 2022/057) | [eprint.iacr.org/2022/057.pdf](https://eprint.iacr.org/2022/057.pdf) |
| **FALCON Constant-Time** | Thomas Pornin, *New Efficient, Constant-Time Implementations of Falcon* (ePrint 2019/893) | [eprint.iacr.org/2019/893.pdf](https://eprint.iacr.org/2019/893.pdf) |
| **Classic McEliece KeyGen SCA** | Brinkmann, Chuengsatiansup, May, Nowakowski, Yarom, *Leaky McEliece* (TCHES / ePrint 2023/1536) | [eprint.iacr.org/2023/1536.pdf](https://eprint.iacr.org/2023/1536.pdf) |
| **ML-KEM FO Side-Channel** | Ravi, Sinha Roy, Chattopadhyay, Bhasin, *Generic Side-channel attacks on CCA-secure lattice KEMs* (TCHES / ePrint 2019/948) | [eprint.iacr.org/2019/948.pdf](https://eprint.iacr.org/2019/948.pdf) |
| **Single-Trace `poly_frommsg`** | Sim, Kwon, Lee et al., *Single-Trace Attacks on Message Encoding in Lattice-Based KEMs* (ePrint 2020/992) | [eprint.iacr.org/2020/992.pdf](https://eprint.iacr.org/2020/992.pdf) |
| **Breaking Masked Saber KEM** | Ngo, Dubrova, Guo, Johansson, *Side-Channel Attack on a Masked IND-CCA Secure Saber KEM* (CHES 2021 / ePrint 2021/079) | [eprint.iacr.org/2021/079.pdf](https://eprint.iacr.org/2021/079.pdf) |
| **Dilithium DFA** | Groot Bruinderink & Pessl, *Differential Fault Attacks on Deterministic Lattice Signatures* (TCHES 2018 / ePrint 2018/355) | [eprint.iacr.org/2018/355.pdf](https://eprint.iacr.org/2018/355.pdf) |
| **Randomized Dilithium Faults** | Krahmer, Land, Pessl, Güneysu, *Correction Fault Attacks on Randomized CRYSTALS-Dilithium* (CHES 2024 / ePrint 2024/138) | [eprint.iacr.org/2024/138.pdf](https://eprint.iacr.org/2024/138.pdf) |
| **Dilithium Template Leakage** | Berzati et al., *Exploiting Intermediate Value Leakage in Dilithium* (TCHES 2023 / ePrint 2023/050) | [eprint.iacr.org/2023/050.pdf](https://eprint.iacr.org/2023/050.pdf) |
| **SPHINCS Grafting Trees** | Castelnovi, Martinelli, Prest, *Grafting Trees: a Fault Attack against the SPHINCS framework* (PQCrypto 2018 / ePrint 2018/102) | [eprint.iacr.org/2018/102.pdf](https://eprint.iacr.org/2018/102.pdf) |
| **SPHINCS+ Fault Defenses** | Aymeric Genêt, *On Protecting SPHINCS+ Against Fault Attacks* (TCHES 2023 / ePrint 2023/042) | [eprint.iacr.org/2023/042.pdf](https://eprint.iacr.org/2023/042.pdf) |
| **Decryption Failure Attacks** | Guo, Johansson, Nilsson, *A Generic Attack on Lattice-based Schemes using Decryption Errors* (ePrint 2019/043) | [eprint.iacr.org/2019/043.pdf](https://eprint.iacr.org/2019/043.pdf) |
| **Masking Kyber** | Bos, Gourjon, Renes, Schneider, van Vredendaal, *Masking Kyber: First- and Higher-Order Implementations* (TCHES 2021 / ePrint 2021/483) | [eprint.iacr.org/2021/483.pdf](https://eprint.iacr.org/2021/483.pdf) |
| **High-Order Lattice Masking** | Coron, Gérard, Montoya, Zeitoun, *High-Order Table-Based Conversion Algorithms* (TCHES 2022 / ePrint 2021/1314) | [eprint.iacr.org/2021/1314.pdf](https://eprint.iacr.org/2021/1314.pdf) · Also: [2023/896.pdf](https://eprint.iacr.org/2023/896.pdf), [2024/1149.pdf](https://eprint.iacr.org/2024/1149.pdf) |

### B. Formal Verification & Constant-Time Verification Papers (Open-Access PDFs)

| Project / Tool | Citation | Direct PDF / Verified URL |
| :--- | :--- | :--- |
| **`libcrux` / `hax`** | Bhargavan, Buyse, Franceschino, Hansen, Kiefer, Schneider-Bensch, Spitters, *hax: Verifying Security-Critical Rust Software using Multiple Provers* (ePrint 2025/142) | [eprint.iacr.org/2025/142.pdf](https://eprint.iacr.org/2025/142.pdf) · Repos: [cryspen/libcrux](https://github.com/cryspen/libcrux), [cryspen/hax](https://github.com/cryspen/hax), [AeneasVerif/eurydice](https://github.com/AeneasVerif/eurydice) |
| **Formosa / `libjade` / `Jasmin` (Part 1)** | Almeida, Barbosa, Barthe, Schwabe et al., *Formally Verifying Kyber* (TCHES 2023 / ePrint 2023/215) | [eprint.iacr.org/2023/215.pdf](https://eprint.iacr.org/2023/215.pdf) |
| **Formosa / `libjade` / `EasyCrypt` (Episode V)** | Almeida, Arranz Olmos, Barbosa, Barthe, Schwabe et al., *Formally verifying Kyber Episode V: Machine-checked IND-CCA security and correctness of ML-KEM in EasyCrypt* (CRYPTO 2024 / ePrint 2024/843) | [eprint.iacr.org/2024/843.pdf](https://eprint.iacr.org/2024/843.pdf) · Repo: [formosa-crypto/libjade](https://github.com/formosa-crypto/libjade) |
| **`mlkem-native` (AWS-LC / PQCA)** | CBMC + HOL Light formally verified C90 & x86_64/AArch64 ML-KEM | Repo: [github.com/pq-code-package/mlkem-native](https://github.com/pq-code-package/mlkem-native) |
| **`dudect`** | Reparaz, Balasch, Verbauwhede, *Dude, is my code constant time?* (DATE 2017 / ePrint 2016/1123) | [eprint.iacr.org/2016/1123.pdf](https://eprint.iacr.org/2016/1123.pdf) |

### C. Open-Access Textbooks, Monographs, Lecture Notes & NIST Standards

| Resource | Author(s) / Authority | Direct Open-Access PDF / Portal |
| :--- | :--- | :--- |
| ***Basic Lattice Cryptography (Kyber & Dilithium)*** | Vadim Lyubashevsky (2024) | [eprint.iacr.org/2024/1287.pdf](https://eprint.iacr.org/2024/1287.pdf) |
| ***A Decade of Lattice Cryptography*** | Chris Peikert (2015/2016) | [eprint.iacr.org/2015/939.pdf](https://eprint.iacr.org/2015/939.pdf) |
| ***A Graduate Course in Applied Cryptography* (v0.6)** | Dan Boneh & Victor Shoup | [toc.cryptobook.us/book.pdf](https://toc.cryptobook.us/book.pdf) · Portal: [toc.cryptobook.us](https://toc.cryptobook.us/) |
| ***Mathematics of Public Key Cryptography* (Drafts/Errata)** | Steven D. Galbraith (Univ. of Auckland) | Portal: [math.auckland.ac.nz/~sgal018/crypto-book/](https://www.math.auckland.ac.nz/~sgal018/crypto-book/) |
| ***Lattices in Computer Science* (Lecture Notes)** | Oded Regev (TAU / NYU) | Course: [cs.tau.ac.il/~regev/courses/lattices/lattices.html](https://www.cs.tau.ac.il/~regev/courses/lattices/lattices.html) · Sample PDF: [cims.nyu.edu/~regev/teaching/lattices_fall_2004/ln/lec1.pdf](https://cims.nyu.edu/~regev/teaching/lattices_fall_2004/ln/lec1.pdf) |
| ***CSE 206A: Lattice Algorithms and Applications*** | Daniele Micciancio (UCSD) | Portal: [cseweb.ucsd.edu/classes/wi16/cse206a-a/](https://cseweb.ucsd.edu/classes/wi16/cse206a-a/) |
| ***Post-quantum cryptography* (*Nature* 2017 Preprint)** | Daniel J. Bernstein & Tanja Lange | Preprint PDF: [pure.tue.nl/ws/files/67032742/Nature2017.pdf](https://pure.tue.nl/ws/files/67032742/Nature2017.pdf) · DOI: [nature.com/articles/nature23461](https://www.nature.com/articles/nature23461) |
| **NIST FIPS 203 (ML-KEM)** | NIST (Aug 2024) | [nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf) ([DOI](https://doi.org/10.6028/NIST.FIPS.203)) |
| **NIST FIPS 204 (ML-DSA)** | NIST (Aug 2024) | [nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf) ([DOI](https://doi.org/10.6028/NIST.FIPS.204)) |
| **NIST FIPS 205 (SLH-DSA)** | NIST (Aug 2024) | [nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf) ([DOI](https://doi.org/10.6028/NIST.FIPS.205)) |
| **NIST SP 800-208 (LMS / XMSS)** | NIST (Oct 2020) | [nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-208.pdf](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-208.pdf) ([DOI](https://doi.org/10.6028/NIST.SP.800-208)) |
| **NIST SP 800-227 (KEM Recommendations)** | NIST (Sept 2025) | [nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf) ([DOI](https://doi.org/10.6028/NIST.SP.800-227)) |
| **NIST IR 8547 (PQC Transition)** | NIST (Final Oct 2026) | [doi.org/10.6028/NIST.IR.8547](https://doi.org/10.6028/NIST.IR.8547) *(check DOI redirect for final Oct 2026 `nvlpubs` PDF filename)* |

---

## Explicitly Flagged Items Requiring Direct Verification Before Formal Citation

In accordance with source-driven research discipline, the following secondary/ancillary identifiers were referenced by title/authors from search summaries without direct resolution of their exact paper IDs or direct PDF URLs in this pass:
* **Islam et al. (2022), *"Signature Correction Attack on Dilithium Signature Scheme"***: Title, authors (Saad Islam, Koksal Mus, Richa Singh, Patrick Schaumont, Berk Sunar), and Rowhammer mechanism verified, but exact arXiv/ePrint identifier not fetched verbatim.
* **Qiao et al., *"When NTT Meets SIS: Efficient Side-Channel Attacks on Dilithium and Kyber"*** and Dilithium rejected-signature leakage papers (*"Rejected Signatures' Challenges Pose New Challenges"*, *"Release the Power of Rejected Signatures"*): Concepts verified via IACR search snippets, but exact ePrint IDs should be fetched before direct PDF ingestion.
* **De Almeida Braga, Fouque, Lachguel, Prest (fixed-point Falcon)** and **Espitau et al. (Mitaka / MitakaZ)**: Concepts verified via HAL/IACR summaries; exact ePrint IDs/PDF URLs not individually fetched in this pass.
* **NIST IR 8547 (Oct 2026 final)**: Final publication date (Oct 2026) and canonical DOI (`10.6028/NIST.IR.8547`) verified; exact final `nvlpubs.nist.gov` PDF filename (as opposed to the earlier `NIST.IR.8547.ipd.pdf` draft) should be resolved via the DOI redirect.
