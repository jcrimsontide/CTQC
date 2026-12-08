# Pillar 7: Hidden-Gem Implementation, Leakage-Resilience, Fault-Detection, Formal Verification & Curated Open-Access Literature

> **Research Context:** CTQC Deep Research Dossier (OpenJM branch: `ctai-post-quantum`)  
> **Companion Note:** Extends [05-side-channels-faults-and-formal-verification.md](./05-side-channels-faults-and-formal-verification.md) from *threat taxonomy & mainstream PQC toolchains* into **high-leverage ("hidden-gem") algorithmic defenses, composable masking theory, binary/speculative formal verification, lightweight algebraic fault detection, constant-time sampling primitives, and a verified open-access cryptography library**.  
> **Verification Discipline:** Grounded via primary sources (NIST CSRC / `nvlpubs.nist.gov`, IACR ePrint, TCHES/ToSC, ACM PLDI/OOPSLA/SOSP, IEEE S&P, NDSS, USENIX Security, HAL Inria, arXiv, and official author/university repositories). Commercial books without legal open-access PDFs are explicitly distinguished from open-access editions; anything not directly verified in this pass is explicitly flagged.

---

## Executive Engineering Synthesis

Most teams building post-quantum systems get trapped between two broken extremes: shipping fast unmasked C/Rust implementations that collapse to single-trace EM, compiler branch insertion, or Rowhammer faults, or attempting naive full-cipher masking/duplication that inflates latency and area by $10\times$–$100\times$ while still leaking through composition glitches or check-skip faults.

The hidden gems surveyed in this dossier change the cost/assurance frontier across five architectural layers:

1. **Mode-Level Leakage Resilience Beats Brute-Force Masking for Symmetric PQC Scaffolding:** **NIST SP 800-232 (Ascon, finalized August 2025)** gives a 320-bit permutation with an algebraic **degree-2** 5-bit S-box (minimizing masking cross-terms) and standardized AEAD/Hash/XOF/CXOF primitives, while **ISAP v2.0** layers a **1-bit-rate sponge re-keying function (`IsapRk`)** over the Ascon permutation so DPA/EMA collapses at the *mode* level—requiring only SPA protection on the bulk primitive instead of full higher-order masking.
2. **Trivial Arbitrary-Order Composable Masking & Prime-Modulus Lattice Conversions:** **PINI (Probe-Isolating Non-Interference)** and **Hardware Private Circuits (HPC1, HPC2, HPC3)** eliminate the composition bugs that plagued NI/SNI masked circuits under hardware glitches (achieving 1-cycle arbitrary-order glitch-robust AND gates in HPC3). For ML-KEM ($q=3329$) and ML-DSA ($q=8380417$), **prime-modulus table-based and modulus-independent B2A/A2B gadgets** (Coron–Gérard–Montoya–Trannoy–Zeitoun 2021–2024; Bos et al. 2021; Schneider et al. 2019) cut masked lattice conversion overheads by up to an order of magnitude.
3. **Zero-Cost Backtracking-Resistant CSPRNGs + Finalized NIST SP 800-90C:** **Bernstein's Fast-Key-Erasure RNG** and **SpongePRNG (`duplex` + state erasure)** provide automatic forward secrecy (backtracking resistance) after every output call at negligible cost, aligning with the newly finalized **NIST SP 800-90C (September 25, 2025)** RBG1/RBG2/RBG3/RBGC framework.
4. **Compiler-Bypass Optimization & Binary/Speculative Formal Verification:** **`CryptOpt`** (PLDI 2023) + **`SLOTHY`** (ePrint 2022/1303) prove that machine-searched/constraint-solved assembly can beat LLVM and hand-tuned crypto *with formal equivalence guarantees* and zero secret branches. At the compiled binary layer, **`BINSEC/Rel`** (IEEE S&P 2020) and **`BINSEC/Haunted`** (NDSS 2021) verify sequential and speculative (Spectre-PHT / Spectre-STL) constant-time directly on machine code, while **`ProSpeCT`** (USENIX Security 2023) provides a provably secure hardware/software taint model for speculative execution on RISC-V (`Proteus`). In Rust, **`hax` + `F*` + `Eurydice` (`libcrux`)** pairs with **`Verus`**, **`Creusot`**, and AWS **`Kani`** to cover functional correctness, panic-freedom, and secret-independence end to end.
5. **Lightweight Algebraic NTT Fault Detection & Pure-Integer Constant-Time Sampling:** Instead of naive $2\times$ execution duplication (which fails against identical/check-skip faults), **polynomial evaluation/interpolation NTT checks** (`ePrint 2024/788`), **CRT/RNR blinding with built-in fault detection** (`ePrint 2021/101`, `2025/181`), **RENO/operand-swapping NTT error detection** (IEEE TCAD 2023), and **infective computation** catch Rowhammer/glitch faults mid-transform before signature release. For sampling, **constant-time CBD**, **constant-time CDT/bit-sliced Knuth-Yao/FACCT**, **integer-only IEEE-754 `fpr` emulation** (Falcon `FALCON_FPEMU`), and **Mitaka's maskable hybrid sampler** (`ePrint 2021/1486`) close timing and FPU side channels completely.

---

## 1. Leakage-Resilience & Composable Masking Hidden Gems

### 1.1 NIST SP 800-232 (Ascon, Finalized August 2025) & ISAP v2.0 Leakage-Resilient Sponge AEAD

Symmetric primitives inside PQC protocols—hybrid KEM combiners, DEM (Data Encapsulation Mechanism) payload encryption, DRBG/XOF expansion, and key-wrapping inside HSMs/IoT nodes—are frequently attacked via Differential Power Analysis (DPA) and Electromagnetic Analysis (EMA) because symmetric operations execute repeatedly under the same long-term key.

#### A. NIST SP 800-232: Finalized Ascon Lightweight Standard (August 2025)
* **Authoritative Standard:** NIST Special Publication 800-232, *Ascon-Based Lightweight Cryptography Standards for Constrained Devices: Authenticated Encryption, Hash, and Extendable Output Functions*, **Finalized August 2025** ([CSRC Page](https://csrc.nist.gov/pubs/sp/800/232/final), [DOI 10.6028/NIST.SP.800-232](https://doi.org/10.6028/NIST.SP.800-232), direct PDF: [NIST.SP.800-232.pdf](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-232.pdf)).
* **Core Permutation Architecture ($\text{Ascon-}p$):**
  * **320-bit state** structured as five 64-bit words $(S_0, S_1, S_2, S_3, S_4)$—allowing bitsliced evaluation in just 5 general-purpose 64-bit registers with zero lookup tables (eliminating cache-timing attacks by construction).
  * **SPN Round Function:** Constant addition ($p_C$) $\rightarrow$ 5-bit parallel S-box substitution ($p_S$) $\rightarrow$ linear diffusion layer ($p_L$, using 64-bit word rotations and XORs).
  * **Key Finalization Change from Academic Ascon v1.2:** NIST SP 800-232 switched to **little-endian** bit/byte ordering to eliminate byte-swap overhead on ARM Cortex-M, RISC-V, and x86-64 microcontrollers/CPUs.
  * **Why Ascon is a Side-Channel Hidden Gem:** Ascon's 5-bit S-box is affine-equivalent to Keccak's $\chi$ mapping and has **algebraic degree 2** (only 5 nonlinear AND gates per 5-bit column). Because masked multiplication complexity scales super-linearly with algebraic degree, an algebraic degree-2 S-box dramatically shrinks Boolean masking / Threshold Implementation (TI) area, randomness, and cycle overhead compared to AES's degree-7 S-box (even when Tower-field decomposed).

| SP 800-232 Algorithm | Primitive Class | Rounds ($p_a$ / $p_b$) | Rate $r$ | Capacity $c$ | State Size | Primary PQC System Role |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Ascon-AEAD128** | AEAD (from Ascon-128a) | $p_{12}$ init/final; $p_8$ data | 128 bits (2 words) | 192 bits (3 words) | 320 bits | Constrained PQC DEM / enclave secret wrapping without AES-NI |
| **Ascon-Hash256** | Fixed 256-bit Hash | $p_{12}$ | 64 bits (1 word) | 256 bits (4 words) | 320 bits | Lightweight digest / Merkle & transcript hashing |
| **Ascon-XOF128** | Extendable Output Function | $p_{12}$ | 64 bits (1 word) | 256 bits (4 words) | 320 bits | Constrained matrix/noise expansion alternative to SHAKE where FIPS 203/204 compatibility is not mandated |
| **Ascon-CXOF128** | Customized XOF | $p_{12}$ | 64 bits (1 word) | 256 bits (4 words) | 320 bits | Built-in domain-separated KDF/combiner (customization string prevents cross-protocol collisions) |

#### B. ISAP v1 (ToSC 2017) & ISAP v2.0 (ToSC 2020): Defeating DPA/EMA Without Full Masking
* **Primary Sources:**
  * **ISAP v1:** Christoph Dobraunig, Maria Eichlseder, Stefan Mangard, Florian Mendel, and Thomas Unterluggauer, *"ISAP – Towards Side-Channel Secure Authenticated Encryption"*, *IACR ToSC* 2017(1), [ePrint 2016/952](https://eprint.iacr.org/2016/952.pdf).
  * **ISAP v2.0 (NIST LWC Finalist):** Christoph Dobraunig, Maria Eichlseder, Stefan Mangard, Florian Mendel, Bart Mennink, Robert Primas, and Thomas Unterluggauer, *"ISAP v2.0"*, *IACR ToSC* 2020, Special Issue 1, pp. 390–416 ([DOI 10.13154/tosc.v2020.iS1.390-416](https://doi.org/10.13154/tosc.v2020.iS1.390-416), [ePrint 2020/200](https://eprint.iacr.org/2020/200.pdf)).
* **The Architectural Insight (Leveled / Mode-Level Leakage Resilience):**
  * Full higher-order masking of an entire AEAD cipher incurs $5\times$–$30\times$ throughput/area penalties and demands a high-throughput TRNG for fresh masks on every round.
  * **ISAP** (instantiated as **`ISAP-A-128a`** over the 320-bit Ascon permutation, or `ISAP-K-128a` over Keccak-$p[400]$) avoids masking the bulk cipher altogether by combining an **Encrypt-then-MAC** architecture with a **sponge-based GGM-tree-like fresh re-keying function (`IsapRk`)**:
    1. **`IsapRk` (1-Bit Rate Absorption, $r_B = 1$):** Derives fresh per-message session keys $K_e^*$ (for encryption) and $K_a^*$ (for authentication) from master key $K$ and nonce $N$ (or tag hash) by absorbing inputs **only 1 bit at a time** ($r_B = 1$) between permutation calls.
    2. **Why $r_B = 1$ Breaks DPA/EMA:** Standard DPA/CPA requires feeding many distinct known inputs into the *same* secret key state so the adversary can build statistical hypotheses over multi-bit S-box inputs. With $r_B = 1$, for any fixed master key $K$, the first permutation step sees at most **2 possible inputs** (`0` or `1`), and every subsequent step operates on a completely different pseudorandom internal state along a binary tree! Under a bounded-leakage assumption, no multi-trace statistical DPA correlation can be accumulated against $K$; the adversary is reduced to **Simple Power Analysis (SPA)** on single evaluations.
    3. **`IsapEnc` & `IsapMac`:** Bulk encryption (`IsapEnc`) processes plaintext using the ephemeral re-keyed state (never reusing the same keystream state across messages), while `IsapMac` uses a **suffix-keyed** sponge MAC (where the public associated data and ciphertext are absorbed *unkeyed* first, and `IsapRk` is invoked only at the very end to finalize the tag). Thus an attacker cannot use chosen-ciphertext decryption queries to run DPA against the secret key before tag verification fails.
* **Implementation Nuance / Caveat:** Cryptanalytic evaluations (e.g., Grosso & Standaert on reduced-round re-keying permutations) note that very aggressive round reductions inside `IsapRk` (such as $s_B = 1$ round in `ISAP-A-128a`) require careful attention on serial/8-bit hardware architectures so single-trace algebraic template leakage does not accumulate across consecutive 1-bit steps; conservative instantiations (`ISAP-A-128` with higher $s_B$ rounds) or light hiding/shuffling during `IsapRk` eliminate this residual edge case while keeping bulk data processing completely unmasked.

---

### 1.2 PINI & Hardware Private Circuits (HPC1, HPC2, HPC3): Composable Arbitrary-Order Masking

Classic Ishai–Sahai–Wagner (ISW) masking proves security in the abstract $t$-probing model, where an adversary observes at most $t$ intermediate wires. In physical silicon (ASICs/FPGAs) and pipelined CPUs, two effects shatter naive ISW masking:
1. **Combinational Glitches & Register Transitions:** Unequal wire propagation delays cause a single gate probe to observe *all* inputs in its combinational logic cone simultaneously (**glitch-extended / robust probing model**, Faust et al.).
2. **Composition Flaws:** Even when individual masked gadgets satisfy **Non-Interference ($t$-NI)**, chaining them together can violate $t$-probing security unless expensive **Strong Non-Interference ($t$-SNI)** refresh gadgets are inserted at carefully analyzed boundaries—an error-prone, non-trivial verification problem for large circuits.

#### A. Probe-Isolating Non-Interference ($t$-PINI)
* **Primary Source:** Gaëtan Cassiers and François-Xavier Standaert, *"Trivially and Efficiently Composing Masked Gadgets with Probe Isolating Non-Interference"*, *IEEE Transactions on Information Forensics and Security* (TIFS 2020), [ePrint 2018/438](https://eprint.iacr.org/2018/438.pdf).
* **Core Definition & Superpower:**
  * Imagine a masked circuit with $d = t + 1$ shares partitioned conceptually into $d$ "share domains" (indices $0, 1, \dots, t$).
  * A gadget is **$t$-PINI** if, for any set of $t_1$ internal probes and any set $O \subseteq \{0,\dots,t\}$ of output share indices with $t_1 + |O| \le t$, there exists a set of **at most $t_1$** input share indices $I$ such that all probed values and output shares in $O$ can be simulated using *only* input shares in $I \cup O$.
  * **Why PINI beats NI/SNI:** Output probes at share index $i$ *only* propagate back to input share index $i$ (strict share-index isolation). Consequently, **any arbitrary composition of $t$-PINI gadgets—including linear affine operations (which are trivially PINI share-by-share) and nonlinear PINI multiplications—is automatically $t$-PINI with zero extra refresh gadgets and zero global composition proofs!**

#### B. HPC1, HPC2 & HPC3 (Hardware Private Circuits)
* **Primary Sources:**
  * **HPC1 & HPC2:** Gaëtan Cassiers, Benjamin Grégoire, Itamar Levi, and François-Xavier Standaert, *"Hardware Private Circuits: From Trivial Composition to Full Verification"*, *IEEE Transactions on Computers*, Vol. 70, No. 10, pp. 1677–1690 (2021), [ePrint 2020/185](https://eprint.iacr.org/2020/185.pdf) ([HAL hal-03133227](https://hal.science/hal-03133227)).
  * **HPC3:** David Knichel and Amir Moradi, *"Low-Latency Hardware Private Circuits"*, *ACM CCS 2022*, [ePrint 2022/507](https://eprint.iacr.org/2022/507.pdf).

| Gadget Family | Algebraic Field | Glitch-Robust PINI? | Latency (Clock Cycles) | Core Architectural Mechanism | Best PQC / Symmetric Application |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **HPC1** | Any finite field $\mathbb{F}_q$ (incl. prime moduli $q$) | **Yes** (arbitrary order $d$) | 2 cycles (refresh + multiply stages) | Generic *refresh-then-multiply*: registers isolate fresh masks from input shares before cross-domain multiplication. | Prime-field arithmetic gadgets, masked polynomial/RNS logic |
| **HPC2** | Binary fields $\mathbb{F}_2$ / $\mathbb{F}_{2^n}$ | **Yes** (arbitrary order $d$) | 2 cycles (lower randomness & area than HPC1) | Exploits $\mathbb{F}_2$ bit-level cancellation (`~a_i & r_{ij}` terms) with register barriers to cut randomness to $d(d-1)/2$ bits per AND gate. | Masked Ascon S-box, masked Keccak/SHAKE-128/256 ($\chi$ layer inside ML-KEM/ML-DSA!), Boolean B2A/A2B |
| **HPC3** | Binary fields $\mathbb{F}_2$ (AND gate) | **Yes** (arbitrary order $d$) | **1 clock cycle** | Restructures register placement and cross-domain randomization to trade extra randomness for **halved latency** (1-cycle arbitrary-order PINI AND). | Latency-critical masked SHA-3/SHAKE accelerators and masked hardware PQC co-processors |

* **Verification Synergy:** Because PINI is preserved under glitch-extended composition, full masked Keccak/Ascon/PQC accelerators can be verified **modularly**—proving each small gadget glitch-PINI via formal hardware verifiers (e.g., `SILVER`, `maskVerif`, `PROLEAD`), rather than running intractable monolithic SAT/BDD verification over an entire ML-KEM core.

---

### 1.3 Prime-Modulus Masked B2A & A2B Conversions for ML-KEM & ML-DSA

Lattice-based PQC primitives (FIPS 203 ML-KEM with prime $q = 3329$; FIPS 204 ML-DSA with prime $q = 8380417$) constantly alternate between two incompatible masking domains:
* **Boolean Masking ($x = x_0 \oplus x_1 \oplus \dots \oplus x_t$):** Natural for SHAKE-128/256 Keccak permutations, bit-packing, Centered Binomial Distribution (CBD) bit-sums, and ML-DSA `HighBits`/`LowBits` comparisons.
* **Arithmetic Masking ($x = (A_0 + A_1 + \dots + A_t) \bmod q$):** Natural for linear NTT butterflies, matrix-vector products $\mathbf{A}\mathbf{s} + \mathbf{e}$, and polynomial additions.

Classical Goubin / Coron–Großschädl–Vadnala B2A/A2B algorithms assumed a **power-of-two modulus** $2^k$, where modular carry propagation is native to binary adders. Extending higher-order masking to **prime moduli $q$** was the single biggest bottleneck for masked Kyber and Dilithium—now solved by a remarkable 2019–2024 algorithmic lineage:

1. **Higher-Order Masked Binomial Sampling over Prime Moduli (`ePrint 2019/910`):**
   * *Source:* Tobias Schneider, Clara Paglialonga, Tobias Oder, and Tim Güneysu, *"Efficiently Masking Binomial Sampling at Arbitrary Orders for Lattice-Based Crypto"*, *PKC 2019*, [ePrint 2019/910](https://eprint.iacr.org/2019/910.pdf) (building on hardware Boolean-masked arithmetic adders from Schneider–Moradi–Güneysu, *ACNS 2015*, [ePrint 2015/066](https://eprint.iacr.org/2015/066.pdf)).
   * *Technique:* Converts single Boolean-masked bits from SHAKE directly into arithmetic shares modulo prime $q$ via recursive bit-wise `B2A` (`SecB2A_mod_q`) and sums them in the arithmetic domain (or computes Boolean-masked bit sums first before a single narrow-width `B2A`), enabling arbitrary-order masked CBD sampling for ML-KEM.
2. **First- and Higher-Order Masked Kyber Decapsulation (`ePrint 2021/483`):**
   * *Source:* Joppe W. Bos, Marc Gourjon, Joost Renes, Tobias Schneider, and Christine van Vredendaal, *"Masking Kyber: First- and Higher-Order Implementations"*, *IACR TCHES 2021(4)*, [ePrint 2021/483](https://eprint.iacr.org/2021/483.pdf).
   * *Technique:* Delivered the first complete higher-order masked Kyber CCA decapsulation on ARM Cortex-M4, tackling the toughest non-linear components of Fujisaki–Okamoto (FO) decapsulation: masked message decoding (`poly_tomsg`), masked ciphertext compression (`poly_compress`), and masked polynomial comparison (`verify`) without ever unmasking intermediate ciphertexts or secret noise.
3. **High-Order Table-Based Conversions & Polynomial Comparison (`ePrint 2021/1314`, `2021/1615`):**
   * *Sources:* Jean-Sébastien Coron, François Gérard, Simon Montoya, and Rina Zeitoun:
     * *"High-order Table-based Conversion Algorithms and Masking Lattice-based Encryption"*, *IACR TCHES 2022(2)*, [ePrint 2021/1314](https://eprint.iacr.org/2021/1314.pdf).
     * *"High-order Polynomial Comparison and Masking Lattice-based Encryption"*, *IACR TCHES 2023(1)*, [ePrint 2021/1615](https://eprint.iacr.org/2021/1615.pdf).
   * *Breakthrough:* Instead of deep Boolean adder circuits to reduce modulo prime $q$, Coron et al. generalized **table-based recomputation** to arbitrary masking order $t$ with formal ISW probing proofs. By splitting arithmetic shares into small windows and applying randomized table shifts (`Shift` / `TableConvert`), they achieved **~10x speedups** on masked Kyber IND-CPA decryption and closed the polynomial comparison bottleneck in FO decapsulation.
4. **Modulus-Independent Gadgets for High-Order Masked ML-DSA / Dilithium (`ePrint 2023/896`, `2024/1149`):**
   * *Sources:*
     * Jean-Sébastien Coron, François Gérard, Matthias Trannoy, and Rina Zeitoun, *"Improved Gadgets for the High-Order Masking of Dilithium"*, *IACR TCHES 2023(4)*, [ePrint 2023/896](https://eprint.iacr.org/2023/896.pdf).
     * Jean-Sébastien Coron, François Gérard, Tancrède Lepoint, Matthias Trannoy, and Rina Zeitoun, *"Improved High-Order Masked Generation of Masking Vector and Rejection Sampling in Dilithium"*, *IACR TCHES 2024(4)*, pp. 335–354, [ePrint 2024/1149](https://eprint.iacr.org/2024/1149.pdf).
   * *Breakthroughs:*
     * **`ShiftMod` & Modulus-Independent B2A/A2B (`2023/896`):** Removes the dependence of conversion cost on bit-length $\mu$ and large prime modulus $q = 8380417$, enabling fast masked `Decompose` (`HighBits`/`LowBits`) and hint generation.
     * **Fast Masked $\mathbf{y}$ Sampling & Rejection Sampling (`2024/1149`):** Sampling the secret masking polynomial $\mathbf{y}$ uniformly in $[-\gamma_1+1, \gamma_1]$ and checking $\|\mathbf{z}\|_\infty < \gamma_1 - \beta$ / $\|\text{LowBits}(\mathbf{w} - c\mathbf{s}_2)\|_\infty < \gamma_2 - \beta$ *without* leaking rejected signatures is notoriously subtle. The 2024 gadgets make masked rejection sampling complexity **independent of the size of $q$**, proved secure in the ISW $t$-probing model with open-source C benchmarks.

---

### 1.4 Fast-Key-Erasure RNGs, SpongePRNGs & Finalized NIST SP 800-90C

PQC key generation, ML-KEM encapsulation, and **hedged ML-DSA signing** (which mixes fresh randomness $\text{rnd}$ with secret key $K$ and message $\mu$ to defeat deterministic DFA!) all depend critically on CSPRNG **backtracking resistance (forward secrecy)**: if an attacker later dumps RAM via Heartbleed, cold boot, or VM snapshot, they must NOT be able to rewind the RNG state to recover ephemeral ML-KEM seeds or ML-DSA nonces $\mathbf{y}$.

#### A. Bernstein's Fast-Key-Erasure RNG (2017)
* **Primary Source:** Daniel J. Bernstein, *"Fast-key-erasure random-number generators: An effort to clean up several messes simultaneously"*, July 23, 2017 ([blog.cr.yp.to/20170723-random.html](https://blog.cr.yp.to/20170723-random.html)).
* **Design Pattern (Zero-Overhead Automatic Forward Secrecy):**
  1. Maintain a 256-bit secret key $k$ in memory (no long-lived nonce/counter drift required; fixed nonce $0$).
  2. On every request for $L$ bytes (or every small fixed block batch, e.g., 768 bytes):
     * Run a fast, constant-time stream cipher / PRF (e.g., **ChaCha20** or **AES-256-CTR**) under key $k$ to generate $32 + L$ output bytes.
     * **Immediately overwrite** the stored key $k$ with the first 32 output bytes, wiping the old key and intermediate cipher state registers/stack via a volatile/compiler-barrier zeroizer (`explicit_bzero` / `zeroize`).
     * Return the remaining $L$ bytes to the caller and immediately erase each byte from any internal ring buffer as it is consumed.
* **Why It Is a Hidden Gem:**
  * Achieves immediate **backtracking resistance** after every single RNG call—eliminating the dangerous window between periodic NIST `CTR_DRBG` reseeds (which can allow up to $2^{48}$ requests before reseeding if misconfigured!).
  * Avoids the subtle multi-block birthday distinguishing bias of long un-rekeyed AES-CTR streams and simplifies kernel/userland RNG architecture (adopted in principle across OpenBSD `arc4random`, Linux `crng`, libsodium, and Rust `rand_chacha` rekeying wrappers).

#### B. Sponge-Based Backtracking-Resistant PRNGs (`SpongePRNG`)
* **Primary Source:** Guido Bertoni, Joan Daemen, Michaël Peeters, and Gilles Van Assche, *"Sponge-based pseudo-random number generators"*, *CHES 2010* (LNCS 6225, pp. 33–47), direct PDF: [keccak.team/files/SpongePRNG.pdf](https://keccak.team/files/SpongePRNG.pdf).
* **Mechanism (`Duplex` + `Forget`):**
  * Built on a single cryptographic permutation $f$ (e.g., **Keccak-$p[1600]$** already present in every ML-KEM/ML-DSA implementation, or **Ascon-$p$** from SP 800-232!).
  * Uses the **duplex construction** to seamlessly interleave `feed(entropy)` (absorbing raw entropy into the $r$-bit outer state and applying $f$) and `fetch()` (squeezing pseudorandom bytes from the outer state).
  * **Zero-Cost Forward Secrecy (`forget()`):** To erase history irreversibly, simply **zero out the $r$-bit outer (rate) portion** of the state (or overwrite it with a fresh squeeze) and apply $f$ once more (with $r \ge c$ or repeated zero-and-permute steps when $r < c$). Because $f$ is invertible as a whole permutation *only* if all $r+c$ bits are known, destroying the outer bits turns inverting $f$ into a preimage problem over the unknown overwritten bits—achieving backtracking resistance with **zero extra cryptographic primitives** beyond the SHAKE/Ascon permutation already in code!

#### C. NIST SP 800-90A / 90B / 90C Triad (SP 800-90C Finalized Sept 25, 2025)
* **Authoritative Standards:**
  * **NIST SP 800-90B** (Jan 2018): *Recommendation for the Entropy Sources Used for Random Bit Generation* ([NIST.SP.800-90B.pdf](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-90B.pdf)). Governs physical noise source min-entropy estimation (IID vs non-IID estimators), conditioning components, and mandatory continuous health tests (Repetition Count Test [RCT] + Adaptive Proportion Test [APT]).
  * **NIST SP 800-90C** (**Finalized September 25, 2025**): *Recommendation for Random Bit Generator (RBG) Constructions* ([CSRC Final Page](https://csrc.nist.gov/pubs/sp/800-90c/final), [DOI 10.6028/NIST.SP.800-90C](https://doi.org/10.6028/NIST.SP.800-90C)). Completes the FIPS 140-3 RBG triad by standardizing four architectural classes linking SP 800-90B entropy sources (NRBGs) to SP 800-90A DRBGs:
    * **`RBG1`:** Externally seeded DRBG (subordinate module seeded over a secure boundary from a parent RBG).
    * **`RBG2`:** Internally seeded DRBG accessing an SP 800-90B entropy source *on demand* (standard server/HSM design; enable prediction resistance or fast re-keying for PQC secret generation).
    * **`RBG3`:** Continuously accessed entropy source providing **full entropy** output directly (via continuous XOR/mixing or per-request full-entropy reseeding—gold standard for PQC root key generation!).
    * **`RBGC`:** Formally constrained **chained RBG** hierarchy on a single platform.

---

## 2. Formal Verification, Compiler-Bypass & Spectre-Safe Constant-Time Gems

### 2.1 `CryptOpt` & `SLOTHY`: Verified Assembly Optimization Without Compiler Sabotage

Standard C/Rust optimizing compilers (`clang`, `gcc`, `rustc`/LLVM) are adversaries to constant-time cryptography: they routinely convert branchless bitwise masks into secret-dependent conditional jumps (e.g., `CVE-2024-37880` on ML-KEM `poly_frommsg`) or emit variable-latency division instructions (`KyberSlash`), while still leaving 15%–40% performance on the table relative to hand-tuned assembly. Two complementary "hidden-gem" superoptimizers solve both performance and verification simultaneously:

#### A. `CryptOpt` (PLDI 2023): Randomized Assembly Search + Coq Equivalence Proofs
* **Primary Source:** Joel Kuepper, Andres Erbsen, Jason Gross, Owen Conoly, Chuyue Sun, Samuel Tian, David Wu, Adam Chlipala, Chitchanok Chuengsatiansup, Daniel Genkin, Markus Wagner, and Yuval Yarom, *"CryptOpt: Verified Compilation with Randomized Program Search for Cryptographic Primitives"*, *ACM PLDI 2023* (*PACMPL*), [arXiv:2211.10665](https://arxiv.org/abs/2211.10665) (PDF: [arxiv.org/pdf/2211.10665](https://arxiv.org/pdf/2211.10665)).
* **How the Pipeline Works:**
  1. **Functional Spec $\rightarrow$ Fiat IR:** Starts from **Fiat Cryptography**'s correct-by-construction intermediate representation (straight-line branchless field/modular arithmetic derived from high-level mathematical specs in Coq).
  2. **Model-Free Randomized / Genetic Search:** Mutates x86-64 assembly instruction selection, scheduling, and register allocation directly, benchmarking each candidate directly on the **target physical CPU** (bypassing inaccurate static microarchitectural latency models!). Because the search space contains strictly straight-line, secret-independent instructions, it **cannot introduce secret-dependent branches or memory accesses**.
  3. **Untrusted Search, Mechanically Verified Output:** Rather than trusting the genetic optimizer, `CryptOpt` passes the fastest generated assembly into a **formally verified equivalence checker proved sound in Coq** from first principles. The resulting end-to-end Coq theorem links the mathematical specification directly to the operational x86-64 assembly semantics.
* **PQC / Vector Evolution (2024–2026):** While original PLDI 2023 `CryptOpt` targeted scalar x86-64 big-integer primitives (Curve25519, secp256k1, P-384, outperforming LLVM and hand-written OpenSSL/libsecp256k1 assembly), 2025–2026 research in the Chlipala lab and the Formosa/Jasmin community has actively extended equivalence checking toward **AVX2 vector instructions** and interfacing with **Jasmin** for post-quantum kernels.

#### B. `SLOTHY` (ePrint 2022/1303): Constraint-Solving Superoptimizer for PQC NTTs
* **Primary Source:** Amin Abdulrahman, Hanno Becker, Matthias J. Kannwischer, and Fabien Klein, *"Fast and Clean: Auditable high-performance assembly via constraint solving"*, [ePrint 2022/1303](https://eprint.iacr.org/2022/1303.pdf); repo: [github.com/slothy-optimizer/slothy](https://github.com/slothy-optimizer/slothy).
* **How It Complements `CryptOpt` & `HOL Light`:**
  * Hand-optimizing ML-KEM and ML-DSA NTTs for Arm Cortex-M55 (Helium/MVE), Cortex-A55/A72 (NEON), or Apple Silicon forces engineers to interleave instructions across loop iterations ("software pipelining"), making assembly completely unreadable and unaudited.
  * **`SLOTHY`** takes *clean, human-auditable* assembly (e.g., straight-line ML-KEM / ML-DSA NTT butterflies), formulates instruction scheduling, register renaming, and loop-pipelining as a **Constraint Programming (CP-SAT)** problem against a target microarchitecture model, and emits optimal interleaved assembly that can then be formally proved equivalent to the clean spec (e.g., via `HOL Light` inside **`mlkem-native`**!).

---

### 2.2 Binary & Speculative Constant-Time Verification: `BINSEC/Rel`, `BINSEC/Haunted` & `ProSpeCT`

A critical distinction—often muddled in secondary summaries—separates three landmark papers from the CEA List / Inria / KU Leuven lineage led by Lesly-Ann Daniel, Sébastien Bardin, and Tamara Rezk:

| System | Venue & Verified PDF | Threat Model & Layer | Core Verification / Enforcement Mechanism | What It Catches / Guarantees |
| :--- | :--- | :--- | :--- | :--- |
| **`BINSEC/Rel`** | **IEEE S&P 2020** ([arXiv:1912.08788.pdf](https://arxiv.org/pdf/1912.08788)) | **Sequential Constant-Time** on compiled binaries (x86, ARM, RISC-V) | **Relational Symbolic Execution (RelSE):** Executes two symbolic copies of a binary (identical public inputs, distinct secret inputs) sharing path state and memory expressions (`shadow memory` + untainting optimizations) via SMT queries. | Catches compiler-introduced control-flow & memory-index leaks (`-O2`/`-Os` LLVM rewrites, variable-time instructions) directly in ELF binaries—zero source-level blind spots. |
| **`BINSEC/Haunted`** | **NDSS 2021** ([ndss2021_4B-4_24286_paper.pdf](https://www.ndss-symposium.org/wp-content/uploads/ndss2021_4B-4_24286_paper.pdf)) | **Speculative Constant-Time (Spectre-PHT & Spectre-STL)** on compiled binaries | **Haunted RelSE:** Models transient (speculative) execution *simultaneously* alongside sequential execution in a single relational symbolic exploration, avoiding the exponential state explosion of naive speculative-path branching. | Proves absence of Spectre-v1 (PHT) and Spectre-v4 (Speculative Store Bypass / STL) secret leaks in compiled crypto binaries—and discovered that naive Spectre-PHT index-masking or GCC PIE codegen can *introduce* Spectre-STL leaks! |
| **`ProSpeCT`** | **USENIX Security 2023** ([usenixsecurity23-daniel.pdf](https://www.usenix.org/system/files/usenixsecurity23-daniel.pdf)) | **Hardware/Software Co-Design for All Spectre Classes** (incl. LVI) | **Processor Taint-Tracking (`Proteus` RISC-V out-of-order core):** Software marks secret memory/registers; hardware tracks 1-bit secret taint through Tomasulo out-of-order execution and blocks *only* speculative operations that could leak secret-tainted data through microarchitectural transmitters, while allowing full speculation on public data. | **Mechanically provable theorem:** Any program proved sequentially constant-time (e.g., via `BINSEC/Rel`) is **automatically speculatively constant-time** on a `ProSpeCT` processor—without sprinkling `LFENCE` barriers everywhere! |

* **Actionable Engineering Blueprint for CTQC:**
  * Run **`BINSEC/Rel` + `BINSEC/Haunted`** in CI directly against release-compiled ML-KEM / ML-DSA / Ascon binaries (after `rustc`/LLVM/`gcc` optimization!) to guarantee neither LLVM nor Spectre-PHT/STL breaks secret-independence.
  * For custom RISC-V security enclaves / RoT silicon, `ProSpeCT` on `Proteus` (SpinalHDL) provides a blueprint for speculative constant-time hardware without sacrificing out-of-order performance on public PQC matrix expansion (`GenMatrix`).

---

### 2.3 Rust Formal Verification Ecosystem: `hax` + `F*` + `Eurydice`, `Verus`, `Creusot`, and `Kani`

Rust's borrow checker enforces memory safety, **not** panic-freedom, integer-overflow freedom, mathematical equivalence to FIPS 203/204, or constant-time secret independence. Four complementary formal verification stacks now cover the entire Rust assurance spectrum:

| Toolchain | Primary Verified Sources | Verification Engine | Key Technical Innovation | Strengths & Sweet Spot for PQC |
| :--- | :--- | :--- | :--- | :--- |
| **`hax` + `F*` + `Eurydice` (`libcrux`)** | Bhargavan et al., *hax* ([ePrint 2025/142.pdf](https://eprint.iacr.org/2025/142.pdf)); *Formal Security... in Rust* (ACM CCS, [ePrint 2025/980.pdf](https://eprint.iacr.org/2025/980.pdf)) | Multi-backend (**F\***, Coq, ProVerif, SSProve) + C extraction (`Eurydice`) | Extracts a pure functional subset of Rust (incl. portable + AVX2/NEON intrinsics) into F\* for panic-freedom, bounds, functional equivalence to FIPS 203/204, and secret-independence (`Secret` integer types), then extracts clean C via **Eurydice** (e.g., shipping verified ML-KEM inside Mozilla NSS). | **Gold standard for production PQC primitives** (single verified Rust source producing both Rust crates and C libraries). |
| **`Verus`** | Lattuada et al., *OOPSLA 2023* ([arXiv:2303.05491.pdf](https://arxiv.org/pdf/2303.05491)); *SOSP 2024* ([verus-sosp24.pdf](https://chajed.io/papers/verus-sosp24.pdf)) | Automated SMT (`Z3`) with **Linear Ghost Types** | Leverages Rust's own linear ownership & borrow checker inside *proof/ghost code* (`spec`, `proof`, `exec` modes), dramatically accelerating SMT solving and scaling to OS page tables, crash-safe storage, and stateful protocol machines. | **Best for stateful PQC systems:** LMS/XMSS stateful hash-based signature monotonic state machines (SP 800-208), zero-copy protocol parsers, HSM key-lifecycle invariants. |
| **`Creusot`** | Denis, Jourdan, Marché, *ICFEM 2022* ([HAL hal-03737878](https://hal.science/hal-03737878)) | Deductive verification via **Why3** (Z3, CVC4/5, Alt-Ergo) | Introduces **prophecies (`^x`)** paired with Rust's exclusive mutable borrows (`&mut T`) and logical `Model`/`Resolve` traits, cleanly reasoning about in-place array mutations without separation-logic framing pain. | **Best for in-place mutating algorithms:** In-place Cooley–Tukey / Gentleman–Sande NTTs, bit-reversal, in-place Montgomery/Barrett reductions in safe Rust. |
| **`Kani` (AWS)** | Delmas et al., *Kani: A Model Checker for Rust* (ASE / [arXiv:2607.01504](https://arxiv.org/abs/2607.01504)) | Bit-precise Bounded Model Checking (Rust MIR $\rightarrow$ **CBMC**) + Function Contracts | **Zero-annotation** out-of-the-box checks for panics, arithmetic overflow, slice out-of-bounds, and `unsafe` UB; scales to unbounded verification via `#[kani::requires]`, `#[kani::ensures]`, `#[kani::loop_invariant]`, and stubbing (used on Rust `std`, `s2n-quic`, Firecracker). | **Lowest-friction CI verification gate:** Immediate bit-precise verification of `unsafe` FFI/SIMD glue, serialization/deserialization bounds, and constant-time bit-twiddling masks. |

* **Recommended Multi-Tool Rust PQC Strategy:** Use **`hax` + `F*`** for cryptographic core correctness & secret-independence (`libcrux`), **`Kani`** on every PR for bit-precise panic/UB checks across `unsafe` SIMD/FFI boundaries and parsers, and **`Verus`** (or `Creusot`) for stateful protocol invariants (e.g., proving SP 800-208 one-time-signature leaf indices can *never* be reused across crashes or rollbacks).

---

### 2.4 NTT Residue-Checking, Redundant Modular Fault Detection & Infective Computation

Single transient faults (voltage/clock glitches, laser/EMFI, or **Rowhammer** bit-flips in DRAM—see Pillar 5's *Signature Correction Attacks* against randomized AVX2 Dilithium) break lattice signatures and KEMs with terrifying efficiency: flipping a single coefficient during NTT or skipping a rejection-sampling check leaks the secret key $\mathbf{s}_1, \mathbf{s}_2$. Naively executing the whole algorithm twice costs $>100\%$ overhead and is *still* defeated by either dual identical faults or a single fault skipping the final `if (sig1 != sig2)` comparison!

Four algebraic "hidden-gem" fault defenses catch faults **inside** the NTT and prevent check-skip bypasses:

1. **Polynomial Evaluation & Interpolation Fault-Resistant NTT (`ePrint 2024/788`):**
   * *Source:* Sven Bauer, Fabrizio De Santis, Kristjane Koleci, and Anita Aghaie, *"A Fault-Resistant NTT by Polynomial Evaluation and Interpolation"*, May 2024 ([ePrint 2024/788.pdf](https://eprint.iacr.org/2024/788.pdf)).
   * *Core Idea:* Exploits the algebraic homomorphism of the NTT directly! A polynomial $f(X) \in \mathbb{Z}_q[X]/(X^n+1)$ evaluated in the NTT domain corresponds to evaluations at primitive $2n$-th roots of unity. By embedding lightweight algebraic evaluation/interpolation consistency checks across the forward/inverse NTT and pointwise multiplication, single and multi-bit faults inside NTT butterflies are caught mathematically with provable detection bounds.
   * *Measured Overhead:* Demonstrated on ARM Cortex-M4 for Kyber and Dilithium with **~72% relative overhead on Dilithium** (significantly below naive full-redundancy + verification pipelines, and resistant to deterministic replay errors).
2. **CRT / Redundant Number Representation (RNR) Combined SCA + Fault Blinding (`ePrint 2021/101` & `ePrint 2025/181`):**
   * *Sources:*
     * Daniel Heinz and Thomas Pöppelmann, *"Combined Fault and DPA Protection for Lattice-Based Cryptography"*, [ePrint 2021/101](https://eprint.iacr.org/2021/101.pdf).
     * Max Duparc and Mounir Taha, *"Improved NTT and CRT-based RNR Blinding for Side-Channel and Fault Resistant Kyber"* (extended as *"Combined blinding Side-Channel and Fault countermeasures for Lattice-Based schemes"*), [ePrint 2025/181](https://eprint.iacr.org/2025/181.pdf).
   * *Core Idea (Residue / CRT Modular Checking + Blinding in One Shot):*
     * Lift each secret polynomial coefficient $a \in \mathbb{Z}_q$ via the **Chinese Remainder Theorem (CRT)** into an enlarged ring $\mathbb{Z}_{q \cdot r}$ (using a small random/secret coprime modulus $r$ or redundant residue channel), computing $a' \equiv a \pmod{q}$ and $a' \equiv \rho \pmod{r}$.
     * **Dual Payoff:** (a) The random residue $\rho \bmod r$ simultaneously **blinds** the intermediate Hamming weight against DPA/SASCA during NTT butterflies (enhanced in `2025/181` with maximized NTT twiddle-factor blinding without adding extra modular multiplications); (b) at the end of the NTT/product, reducing modulo $r$ must match the cheaply computed scalar/polynomial checksum computed solely in the tiny $\bmod r$ channel! Any arithmetic fault in the $\bmod q$ NTT corrupts the $\bmod r$ invariant with probability $\ge 1 - 1/r$.
3. **Operand-Encoded Hardware/Software Co-Design NTT Error Detection (RENO & Swapping):**
   * *Source:* Ausmita Sarker, Alvaro Cintas-Canto, Mehran Mozaffari Kermani, and Reza Azarderakhsh, *"Error Detection Architectures for Hardware/Software Co-Design Approaches of Number-Theoretic Transform"*, *IEEE TCAD*, Vol. 42, No. 7, pp. 2418–2422 (July 2023).
   * *Core Idea:* Detects both **transient and permanent** hardware faults inside NTT butterfly multipliers/adders by **Recomputing with Negated Operands (RENO)** or **swapped/encoded operands** (e.g., checking $\text{NTT}(-f) \equiv -\text{NTT}(f) \pmod q$ or butterfly-level operand encoding). Unlike bare duplication, operand negation flips datapath polarity so stuck-at hardware faults and bias glitches produce mismatched signatures.
4. **Infective Computation (Neutralizing Check-Skip Attacks):**
   * *Architectural Problem:* Even with perfect residue/CRT/evaluation checks, a conditional abort `if (check_val != expected) return ERROR;` is a single-instruction **check-skip target** (an adversary injects a second fault—or times one glitch—to jump past the `if` branch and emit the faulted ML-DSA signature).
   * *Infective Pattern:* Never rely solely on a binary branch to suppress faulted output! Instead, compute an algebraic **error syndrome** $\Delta = (\text{check\_val} - \text{expected}) \bmod q$ (which is $0$ if and only if no fault occurred) and **deterministically or randomly fold $\Delta$ into the output computation itself**—for example, multiplying a fresh secret random mask $R$ by $\Delta$ and adding $R \cdot \Delta$ (or hashing $\Delta$ into the signing nonce / output key derivation / signature mask) *before* outputting:
     ```c
     // Conceptual Infective Folding (branchless, no single-instruction check-skip):
     // delta == 0 iff algebraic NTT/CRT check passed; nonzero otherwise.
     uint32_t infect_mask = ct_nonzero_mask32(delta); // 0x00000000 if clean, 0xFFFFFFFF if faulted
     for (size_t i = 0; i < SIG_LEN; i++) {
         sig[i] ^= (uint8_t)(infect_mask & random_blinding_pad[i]);
     }
     ```
   * *Security Guarantee:* If a fault corrupts the NTT or matrix-vector multiply, $\Delta \neq 0$ unconditionally **infects** the emitted signature or decapsulated shared secret with cryptographic randomness, making differential fault equations unsolvable even if an abort branch is bypassed. *(Important caveat: For deterministic signatures like unhedged Dilithium, infective outputs must still avoid leaking $\Delta$ through deterministic correlations—always combine with **hedged signing** [FIPS 204 default] and **signature self-verification** using the public key when latency permits, noting that ML-DSA verify is faster than sign!)*

---

### 2.5 Deterministic Constant-Time Gaussian & Binomial Samplers

Sampling noise polynomials safely is one of the sharpest fault lines across PQC schemes—directly explaining why FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA) avoided discrete Gaussians altogether, while FN-DSA (Falcon) and Mitaka require extreme constant-time discipline.

#### A. Constant-Time Centered Binomial Distribution (CBD) in ML-KEM (FIPS 203)
* **Why ML-KEM Replaced Gaussians with CBD:** Discrete Gaussian sampling requires high-precision tables, exponential evaluations, or rejection loops—historically a goldmine for cache-timing and SPA attacks (BLISS, early Falcon). ML-KEM uses the Centered Binomial Distribution $\text{CBD}_\eta$ ($\eta = 2$ or $3$): sample $2\eta$ uniform bits $(a_0,\dots,a_{\eta-1}, b_0,\dots,b_{\eta-1})$ from SHAKE-256 and output $\sum_{i=0}^{\eta-1} a_i - \sum_{i=0}^{\eta-1} b_i \in [-\eta, \eta]$.
* **Constant-Time Bit-Parallel Evaluation:** Evaluated in pure straight-line bitwise `AND` + `SHIFT` + `ADD` operations across 32-bit/64-bit words (or AVX2 lanes) with **zero branches, zero lookup tables, and zero rejections**—making both unmasked constant-time implementation and masked B2A conversion drastically simpler than Gaussian sampling.

#### B. Constant-Time Discrete Gaussian Samplers Over Integers (CDT, Alias, Knuth-Yao, FACCT, GALACTICS)
When discrete Gaussians *are* required (lattice trapdoors, GPV signatures like Falcon/Mitaka, lattice ZK/FHE):

| Sampler Family | Primary Verified Sources | Algorithmic Core | Constant-Time Strategy & Tradeoffs |
| :--- | :--- | :--- | :--- |
| **Constant-Time CDT (Cumulative Distribution Table)** | Standard baseline; analyzed in Karmakar et al. ([ePrint 2019/267.pdf](https://eprint.iacr.org/2019/267.pdf)) | Compares a uniform $k$-bit random integer $u$ against precomputed cumulative probabilities $T[0..m]$. | **Must scan the entire table** via branchless comparison accumulation (`z += (u >= T[i])`) rather than binary search or early exit! Simple and compact for small $\sigma$, but cost scales linearly $O(\sigma)$ and requires fixed center $c$. |
| **Alias Method & Convolution Samplers** | Walker (1977); Micciancio & Walter, *CRYPTO 2017* ([ePrint 2017/259.pdf](https://eprint.iacr.org/2017/259.pdf)) | Flattens a discrete distribution into $N$ uniform buckets, each holding a threshold and an alias index ($O(1)$ lookup); **convolution** combines small base Gaussians to synthesize arbitrary large $\sigma$ and centers $c$. | Naive array indexing `table[idx]` leaks `idx` via cache lines; making Alias strictly constant-time requires oblivious/full-table scan (losing $O(1)$) or cache-line-contained tiny base tables combined via Micciancio–Walter convolution! |
| **Bit-Sliced Knuth–Yao** | Karmakar, Sinha Roy, Vercauteren, Verbauwhede ([ePrint 2019/267.pdf](https://eprint.iacr.org/2019/267.pdf)) | Minimizes the Discrete Distribution Generating (DDG) random-walk tree into pure Boolean logic equations evaluated simultaneously across 64 samples in parallel via **bit-slicing**. | Zero secret-dependent memory lookups, zero branches, high throughput on general-purpose CPUs (applied directly to Falcon's base sampler). |
| **FACCT (Constant-Time Binary / Rejection over Integers)** | Zhao, Steinfeld, Sakzad ([ePrint 2018/1234.pdf](https://eprint.iacr.org/2018/1234.pdf)) | Adapts BLISS-style binary/Bernoulli sampling with polynomial approximations for $\exp(-x)$ using **pure integer arithmetic** (no floating-point unit required). | Compact code/table footprint; eliminates FPU timing & denormal hazards; polynomial approximation avoids large lookup tables. |
| **GALACTICS** | Barthe et al. ([ePrint 2019/511.pdf](https://eprint.iacr.org/2019/511.pdf)) | Constant-time discrete Gaussian sampling for lattice signatures over arbitrary centers with formal constant-time discipline. | Hardens variable-center sampling against cache/branch leaks discovered in earlier BLISS/GPV software. |

#### C. Falcon's Pure-Integer `fpr` Emulation vs. Mitaka's Maskable Hybrid Sampler
* **Falcon's Hidden Gem — `FALCON_FPEMU` (`ePrint 2019/893`):**
  * *Source:* Thomas Pornin, *"New Efficient, Constant-Time Implementations of Falcon"*, [ePrint 2019/893](https://eprint.iacr.org/2019/893.pdf).
  * *The FPU Trap:* Falcon's Fast Fourier Sampling (`ffSampling`) relies on 53-bit IEEE-754 `binary64` floating-point arithmetic. Hardware FPUs are notoriously unsafe for cryptography: subnormal/denormal numbers trigger microcode traps with variable latency, `fsqrt`/`fdiv` are data-dependent on many CPUs, and FMA contraction / rounding modes differ across architectures (breaking deterministic test vectors and opening timing channels).
  * *Pornin's Solution:* Defines a dedicated opaque 64-bit integer type `fpr` (`uint64_t`) under `FALCON_FPEMU` that **emulates IEEE-754 `binary64` addition, subtraction, multiplication, division, and square root entirely in constant-time 64-bit integer arithmetic** (bit-exact IEEE-754 round-to-nearest-even, zero FPU registers touched, zero subnormal timing traps, 100% deterministic across x86-64, ARM Cortex-M4, and RISC-V!).
* **Mitaka — Redesigning Falcon for Parallelism & Masking (`ePrint 2021/1486`):**
  * *Source:* Thomas Espitau, Pierre-Alain Fouque, François Gérard, Mélissa Rossi, Akira Takahashi, Mehdi Tibouchi, Alexandre Wallet, and Yang Yu, *"Mitaka: a simpler, parallelizable, maskable variant of Falcon"*, *EUROCRYPT 2022*, [ePrint 2021/1486](https://eprint.iacr.org/2021/1486.pdf).
  * *Why Falcon is Brutally Hard to Mask:* Falcon uses Klein's sequential recursive FFT tree (`ffSampling`), where every integer Gaussian sample depends sequentially on previously sampled values via dynamic floating-point centers and widths—making arbitrary-order side-channel masking extraordinarily complex.
  * *Mitaka's Architectural Leap:* Replaces Falcon's sequential `ffSampling` with the **Ducas–Prest hybrid sampler** (a Peikert-style parallelizable offline/online perturbation sampler) paired with optimized NTRU trapdoor key generation to minimize the signature-quality loss. Result: (1) supports non-power-of-two cyclotomic rings, (2) samples coordinates in **parallel**, and (3) accepts **provable arbitrary-order masking gadgets** at dramatically lower cost than masked Falcon—making Mitaka a critical reference design for side-channel-hardened hash-and-sign lattice signatures alongside FN-DSA.

---

## 3. Architectural Decision Matrix for CTQC

| Target Subsystem | Hidden-Gem Technique to Adopt | Primary Threat Eliminated | Verification / Validation Gate |
| :--- | :--- | :--- | :--- |
| **Constrained / Enclave AEAD & XOF** | **NIST SP 800-232 (Ascon-AEAD128 / CXOF128)** + **ISAP-A-128a** where DPA/EMA exposure exists without masking budget | Cache-timing, DPA/EMA key recovery on symmetric layers | NIST SP 800-232 KATs + TVLA ($t$-test) on `IsapRk` |
| **Hardware / High-Assurance Masking** | **PINI + HPC2/HPC3** (for SHAKE/Ascon) + **Coron et al. (`2023/896`, `2024/1149`)** prime-modulus B2A/A2B | Higher-order DPA, hardware glitch composition flaws, rejected-signature leakage | `SILVER`/`PROLEAD` glitch-PINI checks + bivariate TVLA |
| **CSPRNG / Nonce Generation** | **Fast-Key-Erasure (ChaCha20)** or **SpongePRNG (`forget()`)** wrapped in **NIST SP 800-90C `RBG2`/`RBG3`** | Memory-dump backtracking / historical ML-DSA nonce recovery | SP 800-90B health tests (RCT/APT) + zeroization audit |
| **ML-KEM / ML-DSA Fast Kernels** | **`libcrux` (`hax`+`F*`+`Eurydice`)** or **`Jasmin` / `SLOTHY` / `CryptOpt`** | Compiler branch insertion (`CVE-2024-37880`), `KyberSlash`, arithmetic UB | **`BINSEC/Rel` + `BINSEC/Haunted`** on final release binaries + **`Kani`** on `unsafe` glue |
| **Fault-Resilient Signing / Decap** | **CRT/RNR NTT Blinding (`2025/181`)** or **Eval/Interp NTT Check (`2024/788`)** + **Infective Folding** + **Hedged ML-DSA** | Rowhammer Signature Correction, EMFI/laser DFA, check-skip faults | Fault-injection simulation (instruction skip & single-bit flip in NTT/reject loops) |
| **Lattice Gaussian Sampling (if FN-DSA)** | **Falcon `FALCON_FPEMU` (`2019/893`)** integer-only `fpr`; evaluate **Mitaka (`2021/1486`)** if masked signing is mandatory | FPU denormal/div timing leaks, cross-CPU float drift, masked sampler complexity | `BINSEC/Rel` + `dudect` across target ISAs |

---

## Verified Open-Access Books, Standards & arXiv PDF URLs

> **Strict Open-Access & Link Hygiene Policy:** Every URL below points exclusively to an official author webpage, university repository, NIST CSRC / `nvlpubs.nist.gov`, IACR ePrint (`eprint.iacr.org`), arXiv (`arxiv.org`), USENIX, NDSS, HAL Inria, or official project repository—**zero pirated or unauthorized mirror links**. Commercial textbooks without legal free PDFs are explicitly marked as commercial alongside their official open-access alternatives.

### A. Curated Open-Access Cryptography & Lattice Textbooks / Lecture Notes

| Resource | Author(s) | Open-Access Status & Verified Direct PDF / Official Portal |
| :--- | :--- | :--- |
| ***A Computational Introduction to Number Theory and Algebra* (Version 2)** | **Victor Shoup** (NYU) | **Open Access (CC license):** Direct PDF: [shoup.net/ntb/ntb-v2.pdf](https://shoup.net/ntb/ntb-v2.pdf) · Portal: [shoup.net/ntb/](https://shoup.net/ntb/) |
| ***A Graduate Course in Applied Cryptography* (Version 0.6)** | **Dan Boneh & Victor Shoup** | **Open Access:** Direct PDF: [toc.cryptobook.us/book.pdf](https://toc.cryptobook.us/book.pdf) · Portal: [toc.cryptobook.us](https://toc.cryptobook.us/) |
| ***Cryptography: An Introduction* (3rd Edition)** | **Nigel P. Smart** | **Open Access (Author-hosted):** Direct PDF: [nigelsmart.github.io/Crypto_Book/book.pdf](https://nigelsmart.github.io/Crypto_Book/book.pdf) · Portal: [nigelsmart.github.io/Crypto_Book/](https://nigelsmart.github.io/Crypto_Book/) *(Note: Its successor, **Cryptography Made Simple** [Springer 2016, ISBN `978-3-319-21935-6` / `978-3-319-21936-3`], is **commercial**, NOT open access.)* |
| ***The Joy of Cryptography*** | **Mike Rosulek** (Oregon State Univ.) | **Open Access (Interactive Web Book):** Official Portal: [joyofcryptography.com](https://joyofcryptography.com/) · Open Textbook Library listing: [open.umn.edu/publications/textbooks/1302](https://open.umn.edu/publications/textbooks/1302) *(Author explicitly maintains the modern edition as an interactive web text with animated hybrid proofs rather than an updated open-access PDF; print/eBook via MIT Press.)* |
| ***Lattices in Computer Science* (Lecture Notes)** | **Oded Regev** (NYU / Tel Aviv Univ.) | **Open Access:** Course Index: [cs.nyu.edu/~regev/teaching/lattices_fall_2004/](https://cs.nyu.edu/~regev/teaching/lattices_fall_2004/) · Verified Direct Lecture PDFs: [lec1.pdf](https://cs.nyu.edu/~regev/teaching/lattices_fall_2004/ln/lec1.pdf) (Intro), [lec2.pdf](https://cs.nyu.edu/~regev/teaching/lattices_fall_2004/ln/lec2.pdf) (LLL), [lec3.pdf](https://cs.nyu.edu/~regev/teaching/lattices_fall_2004/ln/lec3.pdf) (CVP/Babai), [lec5.pdf](https://cs.nyu.edu/~regev/teaching/lattices_fall_2004/ln/lec5.pdf) (Complexity), [lec12.pdf](https://cs.nyu.edu/~regev/teaching/lattices_fall_2004/ln/lec12.pdf) (Ajtai Average-Case Hardness) |
| ***CSE 206A: Lattice Algorithms and Applications* (Lecture Notes)** | **Daniele Micciancio** (UCSD) | **Open Access:** Course Portals: [Winter 2012](https://cseweb.ucsd.edu/classes/wi12/cse206a-a/), [Winter 2010](https://cseweb.ucsd.edu/classes/wi10/cse206a/), [Spring 2007](https://cseweb.ucsd.edu/classes/sp07/cse206a/) · Verified Direct Lecture PDFs: [lecture1.pdf (Sp07)](https://cseweb.ucsd.edu/classes/sp07/cse206a/lecture1.pdf), [ntt.pdf (Fa25)](https://cseweb.ucsd.edu/classes/fa25/cse206a/ntt.pdf), [harmonic.pdf (Fa25)](https://cseweb.ucsd.edu/classes/fa25/cse206a/harmonic.pdf), [commit.pdf (Fa25)](https://cseweb.ucsd.edu/classes/fa25/cse206a/commit.pdf) |
| ***Lattices in Cryptography* & *A Decade of Lattice Cryptography*** | **Chris Peikert** (Univ. of Michigan) | **Open Access:** Direct Survey PDFs: [web.eecs.umich.edu/~cpeikert/pubs/lattice-survey.pdf](https://web.eecs.umich.edu/~cpeikert/pubs/lattice-survey.pdf) & [eprint.iacr.org/2015/939.pdf](https://eprint.iacr.org/2015/939.pdf) · Course Notes Repo (LaTeX/PDF): [github.com/cpeikert/LatticesInCryptography](https://github.com/cpeikert/LatticesInCryptography) · UMich Archive: [web.eecs.umich.edu/~cpeikert/lic15/](https://web.eecs.umich.edu/~cpeikert/lic15/) |
| ***Introduction to Modern Cryptography* & Course Notes** | **Jonathan Katz & Yehuda Lindell** | **Textbook is Commercial (CRC Press, 3rd ed.):** Official companion/errata page: [cs.umd.edu/~jkatz/imc.html](https://www.cs.umd.edu/~jkatz/imc.html) *(no legal open-access PDF of the published textbook)*. **Yehuda Lindell's Open Course Materials:** Official site [yehudalindell.com](https://yehudalindell.com/) (hosts open academic notes such as *Introduction to Coding Theory* and Bar-Ilan *Foundations of Cryptography* pointers). |

### B. Official NIST Standards (Verified Status & Direct `nvlpubs.nist.gov` PDFs)

| NIST Standard | Title | Status & Date | Verified Direct PDF & Official DOI / CSRC Portal |
| :--- | :--- | :--- | :--- |
| **NIST SP 800-232** | *Ascon-Based Lightweight Cryptography Standards for Constrained Devices: Authenticated Encryption, Hash, and Extendable Output Functions* | **Final** (Aug 2025) | Direct PDF: [NIST.SP.800-232.pdf](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-232.pdf) · Portal: [csrc.nist.gov/pubs/sp/800/232/final](https://csrc.nist.gov/pubs/sp/800/232/final) · DOI: [10.6028/NIST.SP.800-232](https://doi.org/10.6028/NIST.SP.800-232) |
| **NIST SP 800-108 Rev. 1-Upd. 1** | *Recommendation for Key Derivation Using Pseudorandom Functions* (HMAC, CMAC, KMAC) | **Final** (Aug 2022; Update 1 Feb 2, 2024) | Direct PDF: [NIST.SP.800-108r1-upd1.pdf](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-108r1-upd1.pdf) · DOI: [10.6028/NIST.SP.800-108r1-upd1](https://doi.org/10.6028/NIST.SP.800-108r1-upd1) |
| **NIST SP 800-90B** | *Recommendation for the Entropy Sources Used for Random Bit Generation* | **Final** (Jan 2018) | Direct PDF: [NIST.SP.800-90B.pdf](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-90B.pdf) |
| **NIST SP 800-90C** | *Recommendation for Random Bit Generator (RBG) Constructions* (`RBG1`, `RBG2`, `RBG3`, `RBGC`) | **Final** (Sept 25, 2025) | Official CSRC Page: [csrc.nist.gov/pubs/sp/800-90c/final](https://csrc.nist.gov/pubs/sp/800-90c/final) · DOI: [10.6028/NIST.SP.800-90C](https://doi.org/10.6028/NIST.SP.800-90C) *(Exact final `nvlpubs` PDF filename resolves via the canonical DOI redirect; not independently verified verbatim in search results.)* |

### C. Verified Research Paper Direct PDF URLs (IACR ePrint, arXiv, USENIX, NDSS, HAL & Author Hosts)

| Technique / Tool | Full Citation | Direct Open-Access PDF / Official URL |
| :--- | :--- | :--- |
| **ISAP v1** | Dobraunig, Eichlseder, Mangard, Mendel, Unterluggauer, *ISAP – Towards Side-Channel Secure Authenticated Encryption* (ToSC 2017(1)) | [eprint.iacr.org/2016/952.pdf](https://eprint.iacr.org/2016/952.pdf) |
| **ISAP v2.0** | Dobraunig, Eichlseder, Mangard, Mendel, Mennink, Primas, Unterluggauer, *ISAP v2.0* (ToSC 2020(S1)) | [eprint.iacr.org/2020/200.pdf](https://eprint.iacr.org/2020/200.pdf) · DOI: [10.13154/tosc.v2020.iS1.390-416](https://doi.org/10.13154/tosc.v2020.iS1.390-416) |
| **PINI** | Cassiers & Standaert, *Trivially and Efficiently Composing Masked Gadgets with Probe Isolating Non-Interference* (IEEE TIFS 2020) | [eprint.iacr.org/2018/438.pdf](https://eprint.iacr.org/2018/438.pdf) |
| **HPC1 / HPC2** | Cassiers, Grégoire, Levi, Standaert, *Hardware Private Circuits: From Trivial Composition to Full Verification* (IEEE TC 2021) | [eprint.iacr.org/2020/185.pdf](https://eprint.iacr.org/2020/185.pdf) · HAL: [hal.science/hal-03133227](https://hal.science/hal-03133227) |
| **HPC3 (1-Cycle PINI)** | Knichel & Moradi, *Low-Latency Hardware Private Circuits* (ACM CCS 2022) | [eprint.iacr.org/2022/507.pdf](https://eprint.iacr.org/2022/507.pdf) |
| **Masked Binomial Sampling** | Schneider, Paglialonga, Oder, Güneysu, *Efficiently Masking Binomial Sampling at Arbitrary Orders for Lattice-Based Crypto* (PKC 2019) | [eprint.iacr.org/2019/910.pdf](https://eprint.iacr.org/2019/910.pdf) · Also ACNS 2015: [eprint.iacr.org/2015/066.pdf](https://eprint.iacr.org/2015/066.pdf) |
| **Masking Kyber (M4)** | Bos, Gourjon, Renes, Schneider, van Vredendaal, *Masking Kyber: First- and Higher-Order Implementations* (TCHES 2021) | [eprint.iacr.org/2021/483.pdf](https://eprint.iacr.org/2021/483.pdf) |
| **Table-Based B2A/A2B** | Coron, Gérard, Montoya, Zeitoun, *High-order Table-based Conversion Algorithms and Masking Lattice-based Encryption* (TCHES 2022) | [eprint.iacr.org/2021/1314.pdf](https://eprint.iacr.org/2021/1314.pdf) · Poly Compare (TCHES 2023): [eprint.iacr.org/2021/1615.pdf](https://eprint.iacr.org/2021/1615.pdf) |
| **High-Order Masked Dilithium** | Coron, Gérard, (Lepoint,) Trannoy, Zeitoun, *Improved Gadgets...* (TCHES 2023) & *...Masking Vector and Rejection Sampling* (TCHES 2024) | [eprint.iacr.org/2023/896.pdf](https://eprint.iacr.org/2023/896.pdf) · [eprint.iacr.org/2024/1149.pdf](https://eprint.iacr.org/2024/1149.pdf) |
| **Fast-Key-Erasure RNG** | Daniel J. Bernstein, *Fast-key-erasure random-number generators* (July 2017) | [blog.cr.yp.to/20170723-random.html](https://blog.cr.yp.to/20170723-random.html) |
| **SpongePRNG** | Bertoni, Daemen, Peeters, Van Assche, *Sponge-based pseudo-random number generators* (CHES 2010) | [keccak.team/files/SpongePRNG.pdf](https://keccak.team/files/SpongePRNG.pdf) |
| **`CryptOpt`** | Kuepper, Erbsen, Gross, Chlipala, Yarom et al., *CryptOpt: Verified Compilation with Randomized Program Search...* (PLDI 2023) | [arxiv.org/pdf/2211.10665](https://arxiv.org/pdf/2211.10665) |
| **`SLOTHY`** | Abdulrahman, Becker, Kannwischer, Klein, *Fast and Clean: Auditable high-performance assembly via constraint solving* (2022) | [eprint.iacr.org/2022/1303.pdf](https://eprint.iacr.org/2022/1303.pdf) · Repo: [github.com/slothy-optimizer/slothy](https://github.com/slothy-optimizer/slothy) |
| **`BINSEC/Rel`** | Daniel, Bardin, Rezk, *Binsec/Rel: Efficient Relational Symbolic Execution for Constant-Time at Binary-Level* (IEEE S&P 2020) | [arxiv.org/pdf/1912.08788](https://arxiv.org/pdf/1912.08788) |
| **`BINSEC/Haunted`** | Daniel, Bardin, Rezk, *Hunting the Haunter — Efficient Relational Symbolic Execution for Spectre with Haunted RelSE* (NDSS 2021) | [ndss-symposium.org/wp-content/uploads/ndss2021_4B-4_24286_paper.pdf](https://www.ndss-symposium.org/wp-content/uploads/ndss2021_4B-4_24286_paper.pdf) |
| **`ProSpeCT`** | Daniel, Bognar, Noorman, Bardin, Rezk, Piessens, *ProSPeCT: Provably Secure Speculation for the Constant-Time Policy* (USENIX Security 2023) | [usenix.org/system/files/usenixsecurity23-daniel.pdf](https://www.usenix.org/system/files/usenixsecurity23-daniel.pdf) |
| **`hax` / `libcrux` / `Eurydice`** | Bhargavan, Buyse, Franceschino, Hansen, Kiefer, Schneider-Bensch, Spitters (ePrint 2025/142 & ACM CCS / ePrint 2025/980) | [eprint.iacr.org/2025/142.pdf](https://eprint.iacr.org/2025/142.pdf) · [eprint.iacr.org/2025/980.pdf](https://eprint.iacr.org/2025/980.pdf) |
| **`Verus` (Rust)** | Lattuada, Hance, Parno, Hawblitzel et al., *Linear Ghost Types* (OOPSLA 2023) & *Practical Foundation* (SOSP 2024) | [arxiv.org/pdf/2303.05491](https://arxiv.org/pdf/2303.05491) · [chajed.io/papers/verus-sosp24.pdf](https://chajed.io/papers/verus-sosp24.pdf) |
| **`Creusot` (Rust)** | Denis, Jourdan, Marché, *Creusot: a Foundry for the Deductive Verification of Rust Programs* (ICFEM 2022) | [hal.science/hal-03737878](https://hal.science/hal-03737878) · Portal: [creusot.rs](https://creusot.rs/) |
| **`Kani` (AWS Rust)** | Delmas et al., *Kani: A Model Checker for Rust* (ASE / arXiv 2026) | [arxiv.org/pdf/2607.01504](https://arxiv.org/pdf/2607.01504) |
| **Fault-Resistant NTT (Eval/Interp)** | Bauer, De Santis, Koleci, Aghaie, *A Fault-Resistant NTT by Polynomial Evaluation and Interpolation* (2024) | [eprint.iacr.org/2024/788.pdf](https://eprint.iacr.org/2024/788.pdf) |
| **CRT/RNR Blinding & Fault Check** | Heinz & Pöppelmann (2021) + Duparc & Taha (2025), *Combined Fault and DPA / NTT+CRT-RNR Blinding for Kyber* | [eprint.iacr.org/2021/101.pdf](https://eprint.iacr.org/2021/101.pdf) · [eprint.iacr.org/2025/181.pdf](https://eprint.iacr.org/2025/181.pdf) |
| **Constant-Time Integer Gaussian / Alias** | Micciancio & Walter, *Gaussian Sampling over the Integers: Efficient, Generic, Constant-Time* (CRYPTO 2017) | [eprint.iacr.org/2017/259.pdf](https://eprint.iacr.org/2017/259.pdf) |
| **FACCT / Bit-Sliced Knuth-Yao / GALACTICS** | Zhao–Steinfeld–Sakzad (2018); Karmakar et al. (2019); Barthe et al. (2019) | [eprint.iacr.org/2018/1234.pdf](https://eprint.iacr.org/2018/1234.pdf) · [eprint.iacr.org/2019/267.pdf](https://eprint.iacr.org/2019/267.pdf) · [eprint.iacr.org/2019/511.pdf](https://eprint.iacr.org/2019/511.pdf) |
| **Falcon Integer `fpr` (`FALCON_FPEMU`)** | Thomas Pornin, *New Efficient, Constant-Time Implementations of Falcon* (2019) | [eprint.iacr.org/2019/893.pdf](https://eprint.iacr.org/2019/893.pdf) |
| **Mitaka (Maskable Falcon Variant)** | Espitau, Fouque, Gérard, Rossi, Takahashi, Tibouchi, Wallet, Yu, *Mitaka* (EUROCRYPT 2022) | [eprint.iacr.org/2021/1486.pdf](https://eprint.iacr.org/2021/1486.pdf) |

---

## Explicitly Flagged Items Requiring Direct Verification Before Ingestion

In accordance with `source-driven-development` discipline:
1. **NIST SP 800-90C final direct PDF URL:** Final publication status (Sept 25, 2025), CSRC page (`https://csrc.nist.gov/pubs/sp/800-90c/final`), and canonical DOI (`https://doi.org/10.6028/NIST.SP.800-90C`) are verified, while the literal `nvlpubs.nist.gov/.../NIST.SP.800-90C.pdf` path should be confirmed by following the DOI redirect.
2. **Sarker, Cintas-Canto, Mozaffari Kermani, Azarderakhsh (IEEE TCAD July 2023, Vol. 42, No. 7, pp. 2418–2422):** Paper title, authors, venue, and RENO/operand-swapping NTT error-detection technique are verified; an exact open-access arXiv/ePrint identifier was not resolved verbatim in this pass (verify IEEE/arXiv preprint ID before PDF ingestion).
3. **Chris Peikert direct individual UMich lecture PDFs:** Verified via `web.eecs.umich.edu/~cpeikert/lic15/` and `github.com/cpeikert/LatticesInCryptography` (LaTeX sources + compiled notes), though individual `lec*.pdf` filenames inside `lic15/` were returned behind redirect URLs rather than literal filenames.
4. **Yehuda Lindell's open course notes (`yehudalindell.com` / Bar-Ilan `cs.biu.ac.il/~lindell`):** Verified presence of open coding-theory and foundations-of-cryptography course materials, though literal PDF filenames were behind redirect URLs; verify exact URLs before batch downloading.
5. **Kani arXiv identifier (`arXiv:2607.01504`):** Returned directly from arXiv search results for Delmas et al., *"Kani: A Model Checker for Rust"* (July 2026); confirm exact version/PDF revision when ingesting.
