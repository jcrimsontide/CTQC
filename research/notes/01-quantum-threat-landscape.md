# Quantum Threat Landscape, Cryptanalytic Algorithms & Fault-Tolerant Hardware (Up Through 2026)

> **Research Pillar 1 — CTQC (`ctai-post-quantum`)**
> **Verification Standard:** Source-driven synthesis; every cited paper title, author list, venue, identifier, quantitative estimate, and open-access URL below was cross-verified against primary repositories (arXiv, IACR Cryptology ePrint Archive, NIST CSRC, Zenodo, *Nature*, *Quantum*, *JACM*) as of December 2026. Any unverified or open nuance is explicitly flagged.

---

## Executive Synthesis

The quantum threat to public-key and symmetric cryptography is closing from **two converging vectors**:

1. **Algorithmic & Compilation Compression (Top-Down):** Between 2019 and 2026, fault-tolerant resource estimates for breaking RSA-2048 dropped by more than $20\times$ on standard 2D surface-code superconducting layouts—from ~20 million physical qubits in 8 hours (Gidney & Ekerå, 2019/2021) to **fewer than 1 million noisy physical qubits (~1,399 logical qubits) in under a week** (Gidney, May 2025)—and below 100,000 physical qubits under bosonic cat-qubit + LDPC proposals. Meanwhile, 256-bit elliptic curve cryptography (ECDLP) requires even **fewer logical qubits** than RSA-2048 (~2,330 in 2017; ~2,124 in 2020; ~50M Toffoli gates in 2023; and **~1,193 logical qubits** in Chevignard–Fouque–Schrottenloher, EUROCRYPT 2026), meaning ECC-256 is structurally likely to fall before RSA-2048 on space-constrained early Cryptanalytically Relevant Quantum Computers (CRQCs).
2. **Below-Threshold Fault-Tolerant Hardware (Bottom-Up):** Between 2024 and late 2026, quantum error correction (QEC) crossed from theoretical demonstration into below-threshold physical operation across superconducting qubits (Google Willow, $\Lambda = 2.14$), trapped ions (Quantinuum Helios, 48 logical qubits and 99.9995% logical memory fidelity with $\Lambda \approx 12$), neutral atoms (Harvard/MIT/QuEra, 448 physical atoms with below-threshold surface codes and transversal universal logic), and high-rate qLDPC architectures (IBM bivariate bicycle codes reducing qubit overhead ~10×; neutral-atom qLDPC exceeding 50% encoding rate in simulation).

No CRQC exists as of late 2026, as breaking RSA-2048 or ECC-256 still requires scaling from ~48–96+ experimental logical qubits to ~1,200–2,000+ interconnected logical qubits sustaining $10^7$–$10^{10}$ fault-tolerant non-Clifford gates. Nevertheless, under Mosca's inequality ($x + y > z$), **Harvest Now, Decrypt Later (HNDL/SNDL)** threats are already active for long-lived confidentiality data, driving mandatory transition schedules finalized in **NIST IR 8547 (October 2026)** (legacy public-key deprecation after 2030, disallowance after 2035) and **NSA CNSA 2.0**.

---

## 1. Shor's Algorithm, Integer Factoring & Discrete Logarithm Advances

### 1.1 Foundational Shor's Algorithm & Modular Arithmetic Baseline

* **Shor (1994 / 1997):** Peter W. Shor introduced polynomial-time quantum algorithms for integer factorization and discrete logarithms in *FOCS 1994* (preprint `arXiv:quant-ph/9508027`, August 1995; journal version *SIAM Journal on Computing*, Vol. 26, No. 5, pp. 1484–1509, 1997, *"Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms on a Quantum Computer"*). By reducing factoring and DLP to Abelian period finding and applying the Quantum Fourier Transform (QFT), Shor's algorithm solves an $n$-bit instance in $\tilde{O}(n^2)$ quantum gates (using fast multiplication) versus subexponential classical complexity $L_N[1/3, c]$ for the General Number Field Sieve (GNFS).
* **Gidney & Ekerå (2019 / 2021):** Craig Gidney and Martin Ekerå (*"How to factor 2048 bit RSA integers in 8 hours using 20 million noisy qubits"*, `arXiv:1905.09749`, published in *Quantum*, Vol. 5, p. 433, April 2021) combined the Ekerå–Håstad discrete-logarithm reformulation of Shor's algorithm with windowed arithmetic, coset representation, and spacetime-optimized surface-code layouts. Against a prior ~1 billion physical qubit baseline (Fowler et al., 2012), they reduced RSA-2048 factoring to:
  * **Physical Qubits:** ~20 million noisy qubits on a 2D nearest-neighbor planar grid.
  * **Logical Qubits:** ~6,200 logical qubits (abstract circuit width $3n + 0.002n \lg n$).
  * **Non-Clifford Cost:** ~2.6–2.7 billion Toffoli gates.
  * **Runtime & Hardware Model:** ~8 hours assuming $0.1\%$ ($10^{-3}$) uniform physical gate error rate, $1\,\mu\text{s}$ surface code cycle time, and $10\,\mu\text{s}$ control reaction time.

### 1.2 Asymptotic & Sublinear-Space Factoring Breakthroughs (2023–2025)

* **Regev's Multidimensional Factoring (2023 / 2025):** Oded Regev (*"An Efficient Quantum Factoring Algorithm"*, `arXiv:2308.06572`, published in *Journal of the ACM*, Vol. 72, Issue 1, 2025) generalized Shor's 1D period-finding to a $d$-dimensional lattice of small prime bases.
  * **Gate Complexity:** Drops quantum circuit size from Shor's $\tilde{O}(n^2)$ down to **$\tilde{O}(n^{3/2})$ gates** per run, executed independently $\sqrt{n} + 4$ times with polynomial-time classical lattice-reduction post-processing.
  * **Space Bottleneck & Heuristic:** Regev's original formulation required $O(n^{3/2})$ logical qubits (larger than Shor's $O(n)$) and, unlike Shor's unconditional theorem, relies on a plausible number-theoretic heuristic concerning short vectors in certain lattices (analogous to NFS heuristics).
* **Ragavan & Vaikuntanathan (2023 / 2024 / 2026):** Seyoon Ragavan and Vinod Vaikuntanathan (*"Space-Efficient and Noise-Robust Quantum Factoring"*, originally circulated as *"Optimizing Space in Regev's Factoring Algorithm"*, `arXiv:2310.00899` / IACR ePrint `2023/1501`, published at *CRYPTO 2024*, LNCS 14925, pp. 107–140, and *Journal of Cryptology*, 2026) resolved Regev's space bottleneck.
  * **Fibonacci Exponentiation:** Adapting Kaliski's classical reversible exponentiation using Fibonacci numbers rather than powers of 2, they cut Regev's space complexity down to **$O(n \log n)$ qubits** while preserving the fast $O(n^{3/2} \log n)$ gate complexity.
  * **Noise Robustness:** Modified classical lattice-reduction post-processing to tolerate and filter out a constant fraction of corrupted quantum runs.
* **Chevignard, Fouque & Schrottenloher (2024 / 2025):** Clémence Chevignard, Pierre-Alain Fouque, and André Schrottenloher (*"Reducing the Number of Qubits in Quantum Factoring"*, IACR ePrint `2024/222`, *QIP 2025* / *CRYPTO 2025*) combined a **Residue Number System (RNS)** modular multiplier, May–Schlieper's output truncation technique (extracting only least significant bits using $o(\log N)$ work qubits), and the Ekerå–Håstad variant of Shor's algorithm.
  * **Asymptotic Space:** Factors $n$-bit RSA integers using **$\frac{n}{2} + o(n)$ logical qubits** (breaking the traditional $2n$ barrier).
  * **Concrete Estimates:** **~1,730 logical qubits** for RSA-2048 (averaging ~40 runs) and **684 logical qubits** for a 224-bit discrete logarithm in a 2048-bit safe-prime group.

### 1.3 Gidney (May 2025): Sub-Million-Qubit RSA-2048 Factoring & Alternative Substrates

* **Gidney (May 2025):** Craig Gidney (*"How to factor 2048 bit RSA integers with less than a million noisy qubits"*, `arXiv:2505.15917`, May 2025) engineered a full fault-tolerant compilation of Chevignard et al.'s $(0.5 + \epsilon)n$-qubit approximate residue arithmetic approach:
  * **Physical Qubits:** **< 1 million noisy physical qubits** (approx. 900k+ range, a ~20× reduction from Gidney & Ekerå 2019/2021).
  * **Logical Qubits:** **~1,399 error-corrected logical qubits**.
  * **Runtime & Space–Time Trade-off:** **Less than 1 week (~5 days)** continuous runtime, trading longer execution (higher Toffoli count with fewer concurrent magic state factories) for dramatically smaller physical footprint.
  * **Architectural Enablers:** (1) >100× Toffoli reduction over the initial RNS formulation via streamlined approximate residue arithmetic; (2) **yoked surface codes** (Gidney, Newman, Brooks, Jones, `arXiv:2312.04522`) to pack idle logical qubits densely; (3) **magic state cultivation** (Gidney, Shutty, Jones, `arXiv:2409.17595`) eliminating massive dedicated distillation factories.
  * **Hardware Baseline (Unchanged from 2019):** 2D square nearest-neighbor grid, $0.1\%$ ($10^{-3}$) uniform physical gate error rate, $1\,\mu\text{s}$ surface code cycle time, $10\,\mu\text{s}$ control reaction time. *(Note: The exact total Toffoli count table entry inside `arXiv:2505.15917` was not verbatim extracted from the PDF text; marked as UNVERIFIED at exact digit granularity beyond being higher than Gidney & Ekerå's ~2.7B while >100× lower than CFS24's baseline.)*
* **Bosonic Cat-Qubit & LDPC Factoring Estimates (2023–2025):** Hardware substrates with native noise bias (exponential bit-flip suppression) paired with LDPC codes project even lower physical counts (though hardware maturity lags planar transmons):
  * **Gouzien et al. (2023):** *Physical Review Letters* (`arXiv:2302.06639`, *"Performance Analysis of a Repetition Cat Code Architecture: Computing 256-bit Elliptic Curve Logarithm in 9 Hours with 126,133 Cat Qubits"*) estimated ~349,133 repetition-cat physical qubits in ~4 days for RSA-2048 and 126,133 cat qubits in 9 hours for 256-bit ECC.
  * **Ruiz et al. (2024):** *Nature Communications* (`arXiv:2401.09541`, *"LDPC-cat codes for low-overhead quantum computing in 2D"*) combined cat qubits with 2D-local LDPC phase-flip correction to push RSA-2048 estimates below 100,000 (~95,941 physical cat qubits), with subsequent Alice & Bob compilation optimizations exploring further reductions (~22,593 cat qubits over ~3 days, architectural proposal rather than peer-reviewed hardware benchmark).

### 1.4 Elliptic Curve Discrete Logarithm Problem (ECDLP) Estimates & Why ECC-256 Falls Before RSA-2048

| Work / Venue | Target | Logical Qubits | Non-Clifford / Gate Metric | Physical Qubits & Runtime | Key Technique |
|---|---|---|---|---|---|
| **Roetteler et al.** (ASIACRYPT 2017, `arXiv:1706.06752`) | NIST P-256 | ~2,330 | Baseline $T$-count & reversible Kaliski inversion | Logical-level circuit baseline | First full concrete reversible ECDLP circuit |
| **Häner et al.** (PQCrypto 2020, ePrint `2020/077`) | NIST P-256 | ~2,124 | Lower $T$-depth & Toffoli count vs. 2017 | Logical-level circuit baseline | Windowed point addition, adaptive uncomputation, binary Euclidean inversion |
| **Litinski** (2023, `arXiv:2306.08585`) | 256-bit ECC | ~2,100–2,300 class (active volume) | **~50 million Toffoli gates** per key | **~6.9M physical qubits** (6,000 modules × 1,152) → **1 key / 10 min** (non-local, $10\,\mu\text{s}$ cycle); **38 hrs** on strict 2D-local | State reuse across keys, parallelized modular division, active-volume compilation |
| **Gouzien et al.** (PRL 2023, `arXiv:2302.06639`) | 256-bit ECC | Repetition-cat encoded | Modular ECDLP circuit | **126,133 cat qubits** in **9 hours** | Noise-biased bosonic repetition cat codes |
| **Chevignard, Fouque & Schrottenloher** (EUROCRYPT 2026, ePrint `2026/280`) | 256-bit prime curve / P-224 | **~1,193** (256-bit) / **~1,098** (P-224) | Higher Toffoli count (space–time trade-off) | Space-minimized logical compilation | RNS arithmetic avoiding explicit modular inversion + single-bit Legendre symbol output compression |

**Why ECC-256 Requires Fewer Logical Qubits Than RSA-2048:**
* Classical security equivalence pairs 256-bit ECC with ~3072-bit RSA (and ~2048-bit RSA at ~112-bit classical security) because GNFS solves factoring in subexponential time while Pollard's $\rho$ for generic ECDLP runs in exponential $O(2^{n/2})$ time.
* Shor's algorithm, however, runs in polynomial time on **both** groups, and its logical register width scales linearly with the underlying modulus bit-length $n$. Because an elliptic curve point requires a small constant number of 256-bit field registers (roughly $8n$–$9n \approx 2,124\text{–}2,330$ logical qubits classically, or ~1,193 with RNS+Legendre compression in CFS26), whereas RSA-2048 manipulates 2048-bit integers ($2n\text{–}3n \approx 4,096\text{–}6,200$ traditionally, or ~1,399–1,730 with RNS truncation in CFS24/Gidney25), **ECC-256 consistently requires fewer logical qubits and orders of magnitude fewer Toffoli gates (~50M vs. billions) than RSA-2048**. Consequently, high-value 256-bit ECC keys (TLS `P-256`/`X25519`, Bitcoin `secp256k1`, code signing) represent an earlier practical cryptanalytic target than RSA-2048.

---

## 2. Symmetric Cryptography, Hash Functions & Q1/Q2 Quantum Cryptanalysis

### 2.1 Grover's Algorithm, Zalka Optimality, NIST `MAXDEPTH` & Concrete AES Circuits

* **Grover's Search & Zalka Optimality:**
  * Lov K. Grover (*STOC 1996*, `arXiv:quant-ph/9605043`, *"A fast quantum mechanical algorithm for database search"*) showed unstructured search over $N$ items takes $\frac{\pi}{4}\sqrt{N}$ oracle queries.
  * Christof Zalka (*Physical Review A* 60, 2746–2751, 1999, `arXiv:quant-ph/9711070`, *"Grover's quantum searching algorithm is optimal"*) proved two fundamental limits: (1) Grover achieves the exact optimal success probability for any fixed query budget, and (2) **parallelization across $P$ quantum processors yields only a $\sqrt{P}$ speedup in depth**—the optimal parallel strategy is simply partitioning the search space into $P$ disjoint subsets of size $N/P$, requiring $\Theta(\sqrt{N/P})$ serial oracle depth per machine (total work scales *up* by $\sqrt{P}$!).
* **NIST PQC Security Categories & `MAXDEPTH`:**
  * In its 2016 *Post-Quantum Cryptography Call for Proposals*, NIST anchored five security categories to concrete symmetric primitives rather than abstract bit-counts: **Category 1** (AES-128 key search), **Category 2** (SHA-256/SHA3-256 collision), **Category 3** (AES-192 key search), **Category 4** (SHA-384/SHA3-384 collision), and **Category 5** (AES-256 key search).
  * Because serial quantum coherence and clock speeds strictly bound uninterrupted circuit depth, NIST defined **`MAXDEPTH`** ceilings:
    * **$2^{40}$ serial gates:** approximate near-future 1-year serial quantum execution budget.
    * **$2^{64}$ serial gates:** intermediate / decade-scale serial ceiling.
    * **$2^{96}$ serial gates:** extreme physical upper bound (atomic-scale gates at speed-of-light latency over a millennium).
* **Concrete AES Quantum Circuits (Grassl et al. 2016 vs. Jaques et al. 2020):**
  * **Grassl, Langenberg, Roetteler & Steinwandt** (*PQCrypto 2016*, `arXiv:1512.04965`, *"Applying Grover's algorithm to AES: quantum resource estimates"*) established the initial Clifford+T baselines adopted in NIST's Call for Proposals:
    * AES-128: $2^{170}/\text{MAXDEPTH}$ quantum gates ($2^{143}$ classical gates).
    * AES-192: $2^{233}/\text{MAXDEPTH}$ quantum gates ($2^{207}$ classical gates).
    * AES-256: $2^{298}/\text{MAXDEPTH}$ quantum gates ($2^{272}$ classical gates).
  * **Jaques, Naehrig, Roetteler & Virdia** (*EUROCRYPT 2020*, IACR ePrint `2019/1146`, *"Implementing Grover oracles for quantum key search on AES and LowMC"*) implemented full Q# Grover oracles optimizing both **G-cost** (total gates) and **DW-cost** ($\text{Circuit Depth} \times \text{Circuit Width}$, capturing fault-tolerant spacetime volume under `MAXDEPTH` constraints) by minimizing **$T$-depth** via parallel S-box circuits rather than purely minimizing qubit width. Their tighter oracle circuits revised NIST's concrete quantum gate cost benchmarks downward from ~$2^{170}/2^{233}/2^{298}$ toward **~$2^{157}$ (AES-128), ~$2^{221}$ (AES-192), and ~$2^{285}$ (AES-256)** (divided by `MAXDEPTH`).
* **Why AES-256 Is Required (Including Multi-Target Grover):**
  * Even though `MAXDEPTH` overhead keeps single-target AES-128 near NIST Category 1, **multi-target preimage/key search** erodes margins across large user populations: **Banegas & Bernstein** (*SAC 2017*, IACR ePrint `2017/789`, *"Low-communication parallel quantum multi-target preimage search"*) demonstrated that searching for *any* of $T$ distinct keys on a realistic low-communication parallel mesh reduces per-target quantum effort asymptotically (scaling with $T$ targets in depth/cost), motivating conservative downward revisions for AES-128.
  * **AES-256** maintains a $\ge 2^{128}$ quantum query floor even with zero `MAXDEPTH` penalty, satisfies NIST Category 5 and NSA CNSA 2.0 mandates, and requires no future symmetric migration.

### 2.2 Quantum Hash Collision Finding & Category 5 Hash Selection

| Algorithm / Analysis | Query / Time Complexity | Memory / QRAM Model | Key Cryptanalytic Implication |
|---|---|---|---|
| **Classical Birthday / vOW** (van Oorschot–Wiener) | $O(2^{n/2})$ | Low classical RAM, embarrassingly parallel | Baseline $2^{128}$ for SHA-256, $2^{192}$ for SHA-384, $2^{256}$ for SHA-512 |
| **BHT** (Brassard, Høyer, Tapp, 1997/1998, `quant-ph/9705002`) | $O(2^{n/3})$ queries | **$O(2^{n/3})$ QRAM** | Theoretical cube-root bound: $2^{85.3}$ queries for SHA-256, $2^{128}$ for SHA-384 |
| **Bernstein SHARCS Critique** (2009, `cr.yp.to/papers.html#collisioncost`) | Area-time / hardware cost worse than classical vOW | Penalizes $2^{n/3}$ QRAM hardware cost | BHT fails to beat classical parallel collision hardware on realistic price-performance |
| **CNS** (Chailloux, Naya-Plasencia, Schrottenloher, ASIACRYPT 2017, ePrint `2017/847`) | **$O(2^{2n/5})$ time** | **No QRAM** (uses classical memory + amplitude amplification) | Best QRAM-free generic collision bound: $2^{102.4}$ for SHA-256, $2^{153.6}$ for SHA-384 |
| **Jaques & Schanck** (CRYPTO 2019, ePrint `2019/103`) | Gate-count & DW-cost in RAM model | Active quantum memory maintenance overhead | Shows realistic circuit-level width/memory costs make classical vOW competitive against quantum claw/collision finding (e.g., SIKE/hashes) |

**Why SHA-384 / SHA-512 / SHA3-512 Matter for Category 5:**
* **SHA-256** offers $2^{128}$ classical collision security (NIST Category 2), $2^{128}$ Grover preimage security, $2^{102.4}$ CNS (no-QRAM) collision complexity, and $2^{85.3}$ BHT query complexity. While Bernstein (2009) and Jaques–Schanck (2019) demonstrate that realistic active-memory costs prevent $2^{85}$ physical attacks, SHA-256 cannot meet Category 4 or Category 5 security definitions.
* **SHA-384** provides $2^{192}$ classical collision security (Category 4), $2^{128}$ even under idealized BHT QRAM, and $2^{192}$ Grover preimage resistance—serving as the minimum hash floor in **NSA CNSA 2.0**.
* **SHA-512 / SHA3-512** deliver $2^{256}$ classical collision security, $2^{256}$ Grover preimage resistance, $2^{204.8}$ CNS no-QRAM collision complexity, and $2^{170.7}$ even under idealized BHT—fully safeguarding **NIST Category 5** deployments and signature/KDF instantiations.

### 2.3 Q2 (Quantum Superposition Query) vs. Q1 (Offline Quantum) Symmetric Attacks

Symmetric quantum cryptanalysis distinguishes two sharply different threat models:
* **Q1 Model (Standard / Realistic):** The adversary makes *classical* queries to keyed online oracles (collecting plaintext–ciphertext pairs) and performs *offline* quantum computation on public specifications.
* **Q2 Model (Superposition Query):** The adversary can query the secret-keyed cryptographic oracle in quantum superposition ($\sum \alpha_x |x\rangle |0\rangle \mapsto \sum \alpha_x |x\rangle |E_k(x)\rangle$). Though physically unrealizable against classical remote servers, Q2 is relevant to white-box/obfuscated implementations, public-primitive components (hash compression functions, unkeyed permutations), and conservative formal proofs.

**Key Q2 & Q1 Cryptanalytic Milestones:**
* **Kuwakado & Morii (ISIT 2010; ISITA 2012):** First applied **Simon's quantum period-finding algorithm** in Q2 to distinguish a **3-round Feistel network** from a random permutation (ISIT 2010) and recover keys in the **Even–Mansour cipher** (ISITA 2012) in $O(n)$ quantum queries, breaking constructions classically proven secure up to the birthday bound $\Omega(2^{n/2})$. *(Note: No open-access arXiv/ePrint PDF was verified for these IEEE conference papers; primary records are IEEE ISIT 2010 and ISITA 2012 proceedings.)*
* **Kaplan, Leurent, Leverrier & Naya-Plasencia (CRYPTO 2016, `arXiv:1602.05973` / HAL `hal-01404196`):** In *"Breaking Symmetric Cryptosystems Using Quantum Period Finding"*, generalized Simon's algorithm to completely break standard modes of operation and authenticated encryption schemes in Q2—including **CBC-MAC, PMAC, GMAC, GCM, and OCB**, plus CAESAR candidates (**CLOC, AEZ, COPA, OTR**)—collapsing $\Omega(2^{n/2})$ classical security to **$O(n)$ quantum queries**, and exponentially accelerating classical slide attacks.
* **Bonnetain, Hosoyamada, Naya-Plasencia, Sasaki & Schrottenloher (ASIACRYPT 2019, ePrint `2019/614`):** In *"Quantum Attacks without Superposition Queries: the Offline Simon's Algorithm"*, bridged Q2 into the **realistic Q1 model**. By capturing classical online data into reusable quantum superposition states and executing Simon's period test *inside* an offline Grover key search, they achieved improved quantum-time / classical-data trade-offs against **Even–Mansour**, the **FX construction**, and **sponge-based authenticated encryption** without requiring superposition access to the target oracle.
* **Quantum Differential, Linear, MITM, Rebound & Boomerang Attacks:**
  * **Kaplan, Leurent, Leverrier & Naya-Plasencia** (*ToSC 2016*, `arXiv:1510.05836`, *"Quantum Differential and Linear Cryptanalysis"*) showed that not all differential/linear attacks get clean quadratic speedups and that the optimal classical differential trail is not necessarily the optimal quantum trail (applied to KLEIN and LAC).
  * **Hosoyamada & Sasaki** established Q1 offline-quantum symmetric cryptanalysis frameworks (ePrint `2017/977`; *SCN 2018* quantum Demiric–Selçuk meet-in-the-middle attacks on 6-round generic Feistel), proved at *EUROCRYPT 2020* (ePrint `2020/213`, *"Finding Hash Collisions with Quantum Computers by Using Differential Trails with Smaller Probability than Birthday Bound"*) that quantum rebound/differential collision search exploits trails down to probability $2^{-2n/3}$ (vs. classical birthday floor $2^{-n/2}$, extending attacked rounds on AES-MMO and Whirlpool), and delivered the first dedicated quantum collision attacks on reduced-round **SHA-256 (38/64 steps)** and **SHA-512 (39/80 steps)** at *CRYPTO 2021* (ePrint `2021/292`).
  * **Frixons, Naya-Plasencia & Schrottenloher** (ePrint `2022/060`, *"Quantum Boomerang Attacks and Some Applications"*) formalized quantum boomerang and mixing-boomerang key-recovery attacks on block ciphers.

---

## 3. Quantum Attacks on Post-Quantum Primitives

### 3.1 Quantum Lattice Sieving, QRAM Realism & Hybrid Dual Attacks

Lattice-based cryptography (ML-KEM / Kyber, ML-DSA / Dilithium, FN-DSA / Falcon) relies on the concrete hardness of the Shortest Vector Problem (SVP) solved as an oracle inside **BKZ** blockwise lattice reduction of blocksize $\beta$.

| Core-SVP Sieving Algorithm | Venue / Source | Heuristic Asymptotic Time | Memory / Quantum Resource Model |
|---|---|---|---|
| **BDGL16 (Classical)** | Becker, Ducas, Gama, Laarhoven (*SODA 2016*, ePrint `2015/1128`) | $2^{0.292\beta + o(\beta)}$ | Classical spherical Locality-Sensitive Filtering (LSF) |
| **Laarhoven (Quantum Grover)** | Laarhoven (*CRYPTO 2015* ePrint `2014/744`; Laarhoven–de Weger ePrint `2015/211`; TU/e PhD Thesis 2016) | $2^{0.2653\beta + o(\beta)}$ (`0.265·β`) | Grover-accelerated nearest-neighbor search + LSF (requires exponential QRAM) |
| **Chailloux–Loyer (Quantum Walk)** | Chailloux & Loyer (*ASIACRYPT 2021*, ePrint `2021/570`) | **$2^{0.2570\beta + o(\beta)}$** | Quantum random walk + LSF layer (requires exponential QRAM) |

* **QRAM Realism Critique — Jaques & Rattew (2023):** Samuel Jaques and Arthur G. Rattew (*"QRAM: A Survey and Critique"*, `arXiv:2305.10310`) classified QRAM proposals into **active** (driven, fault-tolerantly error-corrected routing circuits) and **passive** (ballistic/undriven routing). They showed that for active QRAM, the vast physical gate and error-correction infrastructure needed to maintain superposition memory could instead execute massively parallel classical search, erasing asymptotic quantum speedups in realistic cost models—while passive ballistic QRAM rests on severe, unverified physical assumptions. Thus, while NIST security estimates conservatively monitor quantum core-SVP exponents (`0.265·β` / `0.2570·β`), **realistic fault-tolerant cryptanalysis remains heavily constrained by classical memory/sieving limits (`0.292·β`)**.
* **BKZ, Dual-Sieve Attacks & the Lattice Estimator:**
  * **Albrecht Lattice Estimator:** Originating from Martin R. Albrecht, Rachel Player, and Sam Scott (ePrint `2015/046`, *"On the concrete hardness of Learning with Errors"*), the open-source Python `lattice-estimator` is the community standard for modeling primal uSVP, dual, hybrid-MITM, and quantum-BKZ attacks against LWE/MLWE/NTRU parameters.
  * **MATZOV (April 2022) & Ducas–Pulles Refutation (CRYPTO 2023):** The MATZOV technical report (*"Report on the Security of LWE: Improved Dual Lattice Attack"*, Zenodo DOI `10.5281/zenodo.6412487`) combined dual sieving with secret-coordinate enumeration and an FFT-based distinguisher, claiming significant security drops for Kyber, Saber, and Dilithium. However, **Léo Ducas and Ludo Pulles** (*CRYPTO 2023*, ePrint `2023/302`, *"Does the Dual-Sieve Attack on Learning with Errors even Work?"*) proved both mathematically and experimentally that the dual-sieve FFT attack's underlying **"Independence Heuristic"** breaks down (producing contradictions and a "waterfall-floor" effect), substantially overstating dual-attack success probabilities. NIST retained its ML-KEM and ML-DSA parameter sets.
  * **Cautionary Note — Yilei Chen (April 2024):** Yilei Chen posted ePrint `2024/555` (*"Quantum Algorithms for Lattice Problems"*) claiming a polynomial-time quantum algorithm for certain LWE regimes via windowed QFT; a critical bug was identified and acknowledged by the author shortly thereafter. As of late 2026, **no polynomial-time quantum algorithm for LWE/MLWE exists**.

### 3.2 Dihedral Hidden Subgroup Problem (DHSP), Regev's Lattice Reduction & CSIDH

* **Kuperberg's Subexponential Sieves (2003/2005 & 2011/2013):**
  * Greg Kuperberg (*SIAM J. Comput.* 2005, `arXiv:quant-ph/0302112`, *"A subexponential-time quantum algorithm for the dihedral hidden subgroup problem"*) solved DHSP (and the Abelian hidden shift problem) in **$2^{O(\sqrt{\log N})}$** quantum time and space.
  * Kuperberg's later **collimation sieve ("c-sieve")** (`arXiv:1112.3333`, *"Another subexponential-time quantum algorithm for the dihedral hidden subgroup problem"*) refined quantum/classical space-time trade-offs (reducing quantum space to polynomial while keeping classical memory/time subexponential).
* **Regev's Reduction from unique-SVP to DHSP (2003 / 2004):**
  * Oded Regev (*STOC 2003* / *JACM 2004*, `arXiv:cs/0304005`, *"Quantum Computation and Lattice Problems"*) proved a **quantum reduction from the Unique Shortest Vector Problem (unique-SVP) to the Dihedral Hidden Subgroup Problem** (via an average-case subset-sum intermediate).
  * **Cryptographic Significance:** Any future *polynomial-time* quantum algorithm for DHSP would solve unique-SVP and undermine lattice-based cryptography. Conversely, Kuperberg's *subexponential* $2^{O(\sqrt{\log N})}$ DHSP algorithm does **not** break lattice cryptography (where modulus/group size in the reduction scales exponentially with lattice dimension $n$, keeping complexity exponential in $n$), whereas it **directly attacks commutative isogeny group actions** where the group order is fixed at cryptographic bit-length.
* **Concrete Quantum Breaks of CSIDH-512 (EUROCRYPT 2020):**
  * **Peikert** (*EUROCRYPT 2020*, ePrint `2019/725`, *"He Gives C-Sieves on the CSIDH"*) generalized Kuperberg's c-sieve to arbitrary finite cyclic groups and simulated CSIDH-512, finding key recovery requires roughly **$2^{16}$ quantum group-action evaluations**, **$2^{40}$ bits of quantumly accessible classical memory**, and **$2^{72}$–$2^{74}$ total $T$-gates**.
  * **Bonnetain & Schrottenloher** (*EUROCRYPT 2020*, ePrint `2018/537`, *"Quantum Security Analysis of CSIDH"*) independently optimized the quantum isogeny evaluation oracle (~$2^{37}$–$2^{52}$ $T$-gates per query across ~${2^{19}}$ evaluations), estimating **~$2^{71}$ total gates** for CSIDH-512.
  * Both analyses proved CSIDH-512 falls far below NIST Category 1 security, forcing much larger prime fields ($\ge 1024\text{–}4096+$ bits) that severely impact CSIDH performance. *(Note: Classical SIKE/SIDH was separately broken classically in 2022 via Castryck–Decru / Maino–Martindale / Robert, covered in Pillar 2/3.)*

### 3.3 Quantum Information Set Decoding (ISD) for Code-Based Cryptography

Code-based standards (Classic McEliece, BIKE, HQC) rest on the hardness of Syndrome Decoding, whose best generic attacks are Information Set Decoding (ISD) algorithms:

* **Bernstein (PQCrypto 2010):** Daniel J. Bernstein (*"Grover vs. McEliece"*, LNCS 6061, `http://cr.yp.to/papers.html#grovercode`) applied Grover's algorithm directly to Prange's classical ISD algorithm, achieving a quadratic speedup with worst-case asymptotic complexity **$2^{0.06035n}$** (for code length $n$ at worst-case rate).
* **Kachigar & Tillich (PQCrypto 2017):** Ghazal Kachigar and Jean-Pierre Tillich (*"Quantum Information Set Decoding Algorithms"*, IACR ePrint `2017/213` / `arXiv:1707.01850`) combined **quantum walks** (extending the Bernstein–Jeffery–Lange–Meurer subset-sum walk framework) with advanced ISD list-merging (Stern/Dumer/MMT), improving the worst-case asymptotic exponent down to **$2^{0.05869n}$**.
* **Kirshanova (PQCrypto 2018):** Elena Kirshanova (*"Improved Quantum Information Set Decoding"*, `arXiv:1808.00714`) generalized quantum-walk ISD by integrating **May–Ozerov Near-Neighbor search** into an update-and-query quantum-walk formulation for MMT and BJMM.
* **Esser & Bellini (PKC 2022):** André Esser and Emanuele Bellini (*"Syndrome Decoding Estimator"*, IACR ePrint `2021/1243`, LNCS pp. 112–141; software evolved into `CryptographicEstimators`) unified Prange, Lee–Brickell, Stern, Dumer, MMT, and BJMM under nearest-neighbor search, supplying concrete classical and quantum bit-security cost formulas used to audit Classic McEliece, BIKE, and HQC. As with lattice sieving, quantum-walk ISD speedups assume low-cost QRAM, making quantum Grover-Prange (minimal memory) and classical BJMM/Stern practical operational baselines.

### 3.4 Quantum Random Oracle Model (QROM) & Why Classical ROM Proofs Fail

In real post-quantum implementations, hash functions (SHA-3 / SHAKE) are public code that a quantum adversary can evaluate locally on arbitrary quantum superpositions: $\sum \alpha_x |x\rangle |y\rangle \mapsto \sum \alpha_x |x\rangle |y \oplus H(x)\rangle$.

**Why Classical ROM Proof Techniques Break Down Against Quantum Adversaries:**
1. **No Query Recording:** Classical reductions intercept and log every query $x_i$ submitted to $H$. Measuring a quantum query register collapses the adversary's superposition, making the simulation detectable; copying the query violates the **no-cloning theorem**.
2. **Adaptive Programming Breakdown:** Because an adversary queries all inputs simultaneously in superposition, a reduction cannot easily wait to observe a specific query before adaptively reprogramming $H(x^*)$.
3. **Failure of Rewinding & the Forking Lemma:** Classical Fiat–Shamir signature proofs (Pointcheval–Stern forking lemma) copy the adversary's state, rewind execution to a random oracle query, and reprogram the response to extract a witness. In quantum mechanics, saving a snapshot of an entangled adversary state is prohibited by no-cloning, and measuring an intermediate transcript irreversibly disturbs the state.

**Evolution of Modern QROM Proof Frameworks (2011–2019+):**
* **Boneh, Dagdelen, Fischlin, Lehmann, Schaffner & Zhandry (ASIACRYPT 2011, ePrint `2010/428`):** *"Random Oracles in a Quantum World"* formally defined the QROM, proved separation results showing classically ROM-secure schemes can be insecure in QROM, and introduced history-free reductions.
* **Targhi & Unruh (TCC 2016-B, ePrint `2015/1210`):** *"Quantum Security of the Fujisaki-Okamoto and OAEP Transforms"* delivered the first QROM IND-CCA proof of the FO transform by appending an extra length-preserving hash confirmation term.
* **Hofheinz, Hövelmanns & Kiltz (TCC 2017, ePrint `2017/604`, HHK17):** *"A Modular Analysis of the Fujisaki-Okamoto Transformation"* established the modular toolkit converting OW-CPA/IND-CPA PKEs into IND-CCA2 KEMs in the QROM—directly underwriting the security architecture of NIST PQC KEMs (including ML-KEM / Kyber).
* **Saito, Xagawa & Yamakawa (EUROCRYPT 2018, ePrint `2017/1005`, SXY):** *"Tightly-Secure Key-Encapsulation Mechanism in the Quantum Random Oracle Model"* introduced **disjoint simulatability** for deterministic PKEs, achieving tight QROM IND-CCA reductions without Targhi–Unruh's extra ciphertext hash.
* **Bindel, Hamburg, Hövelmanns, Hülsing & Persichetti (TCC 2019, ePrint `2019/590`):** *"Tighter proofs of CCA security in the quantum random oracle model"* introduced an improved **double-sided One-Way-to-Hiding (O2H)** lemma to tighten QROM bounds for explicit- vs. implicit-rejection FO KEM variants.
* **Zhandry (CRYPTO 2019, ePrint `2018/276`):** *"How to Record Quantum Queries, and Applications to Quantum Indifferentiability"* introduced the **Compressed Oracle** technique (representing the random oracle in a purifying Fourier basis), overcoming the QROM recording barrier and enabling quantum lazy-sampling proofs analogous to classical ROM techniques.

---

## 4. Harvest Now, Decrypt Later (HNDL/SNDL) & Quantum Hardware Reality (2024–2026)

### 4.1 Mosca's Inequality & Policy Transition Deadlines

* **Mosca's Inequality ($x + y > z$):** Formulated by Michele Mosca (*"Cybersecurity in an Era with Quantum Computers: Will We Be Ready?"*, IACR ePrint `2015/1075`; *IEEE Security & Privacy*, Vol. 16, Issue 3, pp. 38–41, 2018):
  * **$x$ (Shelf-life):** Years that encrypted data must remain confidential.
  * **$y$ (Migration time):** Years needed to inventory, test, and migrate cryptographic infrastructure to PQC.
  * **$z$ (Collapse time):** Years until a CRQC breaks deployed public-key cryptography.
  * Whenever **$x + y > z$**, adversaries executing **Harvest Now, Decrypt Later (HNDL / Store Now, Decrypt Later — SNDL)** attacks today will decrypt intercepted traffic before its confidentiality window expires. Notably, HNDL threatens **key establishment / confidentiality immediately**, whereas **authentication / digital signatures** become vulnerable at $z$ (unless long-lived root certificates or immutable firmware trust anchors cannot be rotated within $y$).
* **Finalized Regulatory Mandates (2024–2026):**
  * **NIST IR 8547** (*"Transition to Post-Quantum Cryptography Standards"*, initial public draft November 2024; **finalized October 2026**, DOI `10.6028/NIST.IR.8547`, `https://csrc.nist.gov/pubs/ir/8547/final`): Deprecates classical quantum-vulnerable public-key cryptography (RSA, ECDSA, EdDSA, DH, ECDH) after **December 31, 2030**, and completely disallows them after **December 31, 2035**, transitioning federal systems to FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA).
  * **NSA CNSA 2.0:** Mandates **AES-256**, **SHA-384/SHA-512**, **ML-KEM-1024**, and **ML-DSA-87** (plus LMS/XMSS for software/firmware signing) across National Security Systems on compressed 2030–2033 schedules.

### 4.2 Fault-Tolerant Quantum Hardware & QEC Milestones (2024–2026)

Between 2024 and late 2026, experimental quantum computing definitively crossed the **below-threshold QEC barrier** across all three leading physical modalities (superconducting, trapped-ion, neutral-atom):

| Organization / Platform | Milestone / Paper | QEC Code & Physical Scale | Verified Fault-Tolerant Metrics (2024–2026) | Cryptanalytic / Roadmap Significance |
|---|---|---|---|---|
| **Google Quantum AI — Magic State Cultivation** (Sept 2024) | Gidney, Shutty, Jones (`arXiv:2409.17595`) | Surface-code in-place cultivation | **$2 \times 10^{-9}$** logical $|T\rangle$ error at $p=10^{-3}$ (**$4 \times 10^{-11}$** at $p=5\times 10^{-4}$); ~10× lower spacetime overhead than distillation | Makes non-Clifford $T$-states roughly as cheap as lattice-surgery CNOTs; key enabler of sub-1M-qubit RSA-2048 (`arXiv:2505.15917`) |
| **Google Quantum AI — Willow** (Dec 2024 / *Nature* 2025) | Google Quantum AI (`arXiv:2408.13687`) | Surface code $d=3,5,7$; **105 qubits** (101-qubit $d=7$ patch) | First below-threshold surface code memory: **$\Lambda = 2.14 \pm 0.02$** per $\Delta d=2$; **$0.143\% \pm 0.003\%$** error/cycle at $d=7$; logical lifetime **$2.4 \pm 0.3\times$** best physical qubit | Proves scaling surface-code distance exponentially suppresses errors in real superconducting hardware |
| **IBM Quantum — Bivariate Bicycle qLDPC & Roadmap** (2024–2026) | Bravyi et al. (*Nature* 627, March 2024, `arXiv:2308.07915`); IBM Roadmap (2025–2026) | Bivariate bicycle qLDPC **`[[144, 12, 12]]`** "gross code" (288 physical qubits = 144 data + 144 check) | **~0.7%–0.8%** circuit threshold; preserves 12 logical qubits for ~1M cycles at $p=0.1\%$ (~**10× fewer** physical qubits than ~3,000 for surface code); **Relay-BP** real-time decoder | Hardware steps: **Loon (2025)** c-coupler testbed → **Kookaburra (2026)** memory+LPU module → **Starling (2029, 200 logical qubits / 100M gates)** → **Blue Jay (post-2033, 2,000 logical qubits / 1B gates)** |
| **Quantinuum & Microsoft — H2 & Helios** (Apr 2024 – Oct 2026) | Paetznick et al. (`arXiv:2404.02280`, Apr 2024); Quantinuum Helios (`arXiv:2610.24077`, Oct 2026) | H2: `[[12,2,4]]` (30 phys → 4 logical); **Helios**: 98 $^{137}\text{Ba}^+$ ions, 48 logical qubits (2:1) & $d=3,5,7$ triangular color codes | H2: **800×** circuit error reduction, >14,000 error-free runs; **Helios (Oct 2026)**: **$\Lambda \approx 12$** suppression, world-record **99.9995%** logical memory fidelity (~$5 \times 10^{-6}$ logical error rate) | All-to-all QCCD ion transport enables high-rate codes & deep below-threshold color codes; roadmap targets universal FT system **Apollo (2029)** |
| **Harvard / MIT / Caltech / QuEra — Neutral Atoms** (2024–2026) | Bluvstein et al. (*Nature* 626, 2024, `arXiv:2312.03982`; *Nature* 2025, `arXiv:2506.20661`); Zhao et al. (Apr 2026, `arXiv:2604.16209`) | 2024: 280 atoms, 48 logical (`[[8,3,2]]`); 2025: **448 atoms**, surface codes + `[[15,1,3]]`; 2026 sim: `[[1152, 580, <=12]]` qLDPC | 2025: **$2.14(13)\times$** below-threshold surface code, atom-loss detection + ML decoding, transversal magic-state teleportation, mid-circuit reuse (100× cycle boost); 2026 sim: **>50% encoding rate** (<2 phys/logical) at ~$1.3\times 10^{-13}$ "Teraquop" regime | Optical-tweezer non-local shuttling natively unlocks ultra-high-rate qLDPC codes without complex 3D cryogenic wiring |

### 4.3 Engineering Reality Check: The Remaining Gap to a CRQC

While the gap between cryptanalytic demand and physical supply shrank dramatically in 2024–2026, an objective threat assessment must avoid both complacency and premature alarm:

* **Current Hardware Frontier (Late 2026):** Experimental demonstrations have reached ~48 error-corrected logical qubits (Quantinuum Helios; Harvard/QuEra 2024–2025), logical memory error rates down to ~$5 \times 10^{-6}$ (Helios), and single-patch below-threshold scaling ($\Lambda \approx 2.14$ superconducting, $\Lambda \approx 12$ trapped-ion).
* **CRQC Requirements (Late 2026):** Breaking ECC-256 or RSA-2048 still requires **~1,200–2,000+ simultaneously active, fault-tolerantly interconnected logical qubits** executing **$5 \times 10^7$ to $>10^9$ fault-tolerant non-Clifford (Toffoli/$T$) gates** at logical error rates of $\le 10^{-10}\text{–}10^{-12}$, backed by real-time classical decoding (sub-microsecond to microsecond latency depending on modality) and modular cryogenic/optical interconnects.
* **Net Security Verdict:** Major vendor roadmaps place the first 200–2,000 logical-qubit fault-tolerant systems in the **2029–2033+ window**. Because large-scale enterprise and government cryptographic migrations routinely take $y = 5\text{–}10+$ years and sensitive data often carries shelf-lives of $x = 10\text{–}30+$ years, **$x + y > z$ is already violated today** for long-lived confidentiality assets, making immediate hybrid PQC deployment (ML-KEM + classical ECDHE, AES-256, SHA-384/512) a grounded engineering necessity rather than speculation.

---

## Primary Open-Access PDFs & Books Catalog

### Shor's Algorithm, Factoring & ECDLP Resource Estimates

1. **Shor (1995/1997)** — *Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms on a Quantum Computer* (`quant-ph/9508027`, *SIAM J. Comput.* 26(5)): https://arxiv.org/pdf/quant-ph/9508027
2. **Gidney & Ekerå (2019/2021)** — *How to factor 2048 bit RSA integers in 8 hours using 20 million noisy qubits* (`arXiv:1905.09749`, *Quantum* 5, 433): https://arxiv.org/pdf/1905.09749
3. **Regev (2023/2025)** — *An Efficient Quantum Factoring Algorithm* (`arXiv:2308.06572`, *JACM* 72(1)): https://arxiv.org/pdf/2308.06572
4. **Ragavan & Vaikuntanathan (2023/2024/2026)** — *Space-Efficient and Noise-Robust Quantum Factoring* (`arXiv:2310.00899` / ePrint `2023/1501`, *CRYPTO 2024*): https://arxiv.org/pdf/2310.00899 and https://eprint.iacr.org/2023/1501.pdf
5. **Chevignard, Fouque & Schrottenloher (2024/2025)** — *Reducing the Number of Qubits in Quantum Factoring* (ePrint `2024/222`, *CRYPTO 2025*): https://eprint.iacr.org/2024/222.pdf
6. **Gidney (May 2025)** — *How to factor 2048 bit RSA integers with less than a million noisy qubits* (`arXiv:2505.15917`): https://arxiv.org/pdf/2505.15917
7. **Roetteler, Naehrig, Svore & Lauter (2017)** — *Quantum Resource Estimates for Computing Elliptic Curve Discrete Logarithms* (`arXiv:1706.06752`, *ASIACRYPT 2017*): https://arxiv.org/pdf/1706.06752
8. **Häner, Jaques, Naehrig, Roetteler & Soeken (2020)** — *Improved Quantum Circuits for Elliptic Curve Discrete Logarithms* (ePrint `2020/077`, *PQCrypto 2020*): https://eprint.iacr.org/2020/077.pdf
9. **Litinski (2023)** — *How to compute a 256-bit elliptic curve private key with only 50 million Toffoli gates* (`arXiv:2306.08585`): https://arxiv.org/pdf/2306.08585
10. **Gouzien, Ruiz, Le Régent, Guillaud & Sangouard (2023)** — *Performance Analysis of a Repetition Cat Code Architecture: Computing 256-bit Elliptic Curve Logarithm in 9 Hours with 126,133 Cat Qubits* (`arXiv:2302.06639`, *PRL*): https://arxiv.org/pdf/2302.06639
11. **Ruiz, Guillaud, Leverrier, Mirrahimi & Vuillot (2024)** — *LDPC-cat codes for low-overhead quantum computing in 2D* (`arXiv:2401.09541`, *Nature Communications*): https://arxiv.org/pdf/2401.09541
12. **Chevignard, Fouque & Schrottenloher (2026)** — *Reducing the Number of Qubits in Quantum Discrete Logarithms on Elliptic Curves* (ePrint `2026/280`, *EUROCRYPT 2026*): https://eprint.iacr.org/2026/280.pdf

### Symmetric Cryptography, Hash Collisions & Q1/Q2 Cryptanalysis

13. **Grover (1996)** — *A fast quantum mechanical algorithm for database search* (`quant-ph/9605043`, *STOC 1996*): https://arxiv.org/pdf/quant-ph/9605043
14. **Zalka (1997/1999)** — *Grover's quantum searching algorithm is optimal* (`quant-ph/9711070`, *Phys. Rev. A* 60): https://arxiv.org/pdf/quant-ph/9711070
15. **Grassl, Langenberg, Roetteler & Steinwandt (2016)** — *Applying Grover's algorithm to AES: quantum resource estimates* (`arXiv:1512.04965`, *PQCrypto 2016*): https://arxiv.org/pdf/1512.04965
16. **Jaques, Naehrig, Roetteler & Virdia (2019/2020)** — *Implementing Grover oracles for quantum key search on AES and LowMC* (ePrint `2019/1146`, *EUROCRYPT 2020*): https://eprint.iacr.org/2019/1146.pdf
17. **Banegas & Bernstein (2017)** — *Low-communication parallel quantum multi-target preimage search* (ePrint `2017/789`, *SAC 2017*): https://eprint.iacr.org/2017/789.pdf
18. **Brassard, Høyer & Tapp (1997)** — *Quantum Algorithm for the Collision Problem* (`quant-ph/9705002`): https://arxiv.org/pdf/quant-ph/9705002
19. **Bernstein (2009)** — *Cost analysis of hash collisions: Will quantum computers make SHARCS obsolete?* (*SHARCS'09*, author archive): http://cr.yp.to/papers.html#collisioncost
20. **Chailloux, Naya-Plasencia & Schrottenloher (2017)** — *An Efficient Quantum Collision Search Algorithm and Implications on Symmetric Cryptography* (ePrint `2017/847`, *ASIACRYPT 2017*): https://eprint.iacr.org/2017/847.pdf
21. **Jaques & Schanck (2019)** — *Quantum Cryptanalysis in the RAM Model: Claw-Finding Attacks on SIKE* (ePrint `2019/103`, *CRYPTO 2019*): https://eprint.iacr.org/2019/103.pdf
22. **Kaplan, Leurent, Leverrier & Naya-Plasencia (2015/2016)** — *Quantum Differential and Linear Cryptanalysis* (`arXiv:1510.05836`, *ToSC 2016*): https://arxiv.org/pdf/1510.05836
23. **Kaplan, Leurent, Leverrier & Naya-Plasencia (2016)** — *Breaking Symmetric Cryptosystems Using Quantum Period Finding* (`arXiv:1602.05973`, *CRYPTO 2016*): https://arxiv.org/pdf/1602.05973
24. **Hosoyamada & Sasaki (2017)** — *Cryptanalysis against Symmetric-Key Schemes with Online Classical Queries and Offline Quantum Computations* (ePrint `2017/977`): https://eprint.iacr.org/2017/977.pdf
25. **Bonnetain, Hosoyamada, Naya-Plasencia, Sasaki & Schrottenloher (2019)** — *Quantum Attacks without Superposition Queries: the Offline Simon's Algorithm* (ePrint `2019/614`, *ASIACRYPT 2019*): https://eprint.iacr.org/2019/614.pdf
26. **Hosoyamada & Sasaki (2020)** — *Finding Hash Collisions with Quantum Computers by Using Differential Trails with Smaller Probability than Birthday Bound* (ePrint `2020/213`, *EUROCRYPT 2020*): https://eprint.iacr.org/2020/213.pdf
27. **Hosoyamada & Sasaki (2021)** — *Quantum Collision Attacks on Reduced SHA-256 and SHA-512* (ePrint `2021/292`, *CRYPTO 2021*): https://eprint.iacr.org/2021/292.pdf
28. **Frixons, Naya-Plasencia & Schrottenloher (2022)** — *Quantum Boomerang Attacks and Some Applications* (ePrint `2022/060`): https://eprint.iacr.org/2022/060.pdf

### Quantum Cryptanalysis of Post-Quantum Primitives (Lattices, DHSP/Isogenies, Code-Based ISD & QROM)

29. **Laarhoven (2014/2015)** — *Sieving for shortest vectors in lattices using angular locality-sensitive hashing* (ePrint `2014/744`, *CRYPTO 2015*): https://eprint.iacr.org/2014/744.pdf
30. **Laarhoven & de Weger (2015)** — *Faster sieving for shortest lattice vectors using spherical locality-sensitive hashing* (ePrint `2015/211`): https://eprint.iacr.org/2015/211.pdf
31. **Laarhoven (2016)** — *Search problems in cryptography: from fingerprinting to lattice sieving* (PhD Thesis, TU Eindhoven): https://pure.tue.nl/ws/files/14673128/20160216_Laarhoven.pdf
32. **Becker, Ducas, Gama & Laarhoven (2015/2016)** — *New directions in nearest neighbor searching with applications to lattice sieving* (ePrint `2015/1128`, *SODA 2016*): https://eprint.iacr.org/2015/1128.pdf
33. **Albrecht, Player & Scott (2015)** — *On the concrete hardness of Learning with Errors* (ePrint `2015/046`): https://eprint.iacr.org/2015/046.pdf
34. **Chailloux & Loyer (2021)** — *Lattice sieving via quantum random walks* (ePrint `2021/570`, *ASIACRYPT 2021*): https://eprint.iacr.org/2021/570.pdf
35. **MATZOV (2022)** — *Report on the Security of LWE: Improved Dual Lattice Attack* (Zenodo DOI `10.5281/zenodo.6412487`): https://doi.org/10.5281/zenodo.6412487
36. **Ducas & Pulles (2023)** — *Does the Dual-Sieve Attack on Learning with Errors even Work?* (ePrint `2023/302`, *CRYPTO 2023*): https://eprint.iacr.org/2023/302.pdf
37. **Jaques & Rattew (2023)** — *QRAM: A Survey and Critique* (`arXiv:2305.10310`): https://arxiv.org/pdf/2305.10310
38. **Chen (2024, retracted/bug acknowledged)** — *Quantum Algorithms for Lattice Problems* (ePrint `2024/555`): https://eprint.iacr.org/2024/555.pdf
39. **Kuperberg (2003/2005)** — *A subexponential-time quantum algorithm for the dihedral hidden subgroup problem* (`quant-ph/0302112`, *SIAM J. Comput.*): https://arxiv.org/pdf/quant-ph/0302112
40. **Kuperberg (2011/2013)** — *Another subexponential-time quantum algorithm for the dihedral hidden subgroup problem* (`arXiv:1112.3333`): https://arxiv.org/pdf/1112.3333
41. **Regev (2003/2004)** — *Quantum Computation and Lattice Problems* (`arXiv:cs/0304005`, *STOC 2003* / *JACM 2004*): https://arxiv.org/pdf/cs/0304005
42. **Bonnetain & Schrottenloher (2018/2020)** — *Quantum Security Analysis of CSIDH* (ePrint `2018/537`, *EUROCRYPT 2020*): https://eprint.iacr.org/2018/537.pdf
43. **Peikert (2019/2020)** — *He Gives C-Sieves on the CSIDH* (ePrint `2019/725`, *EUROCRYPT 2020*): https://eprint.iacr.org/2019/725.pdf
44. **Bernstein (2010)** — *Grover vs. McEliece* (*PQCrypto 2010*, author archive): http://cr.yp.to/papers.html#grovercode
45. **Kachigar & Tillich (2017)** — *Quantum Information Set Decoding Algorithms* (ePrint `2017/213` / `arXiv:1707.01850`, *PQCrypto 2017*): https://eprint.iacr.org/2017/213.pdf and https://arxiv.org/pdf/1707.01850
46. **Kirshanova (2018)** — *Improved Quantum Information Set Decoding* (`arXiv:1808.00714`, *PQCrypto 2018*): https://arxiv.org/pdf/1808.00714
47. **Esser & Bellini (2021/2022)** — *Syndrome Decoding Estimator* (ePrint `2021/1243`, *PKC 2022*): https://eprint.iacr.org/2021/1243.pdf
48. **Boneh, Dagdelen, Fischlin, Lehmann, Schaffner & Zhandry (2010/2011)** — *Random Oracles in a Quantum World* (ePrint `2010/428`, *ASIACRYPT 2011*): https://eprint.iacr.org/2010/428.pdf
49. **Targhi & Unruh (2015/2016)** — *Quantum Security of the Fujisaki-Okamoto and OAEP Transforms* (ePrint `2015/1210`, *TCC 2016-B*): https://eprint.iacr.org/2015/1210.pdf
50. **Hofheinz, Hövelmanns & Kiltz (2017)** — *A Modular Analysis of the Fujisaki-Okamoto Transformation* (ePrint `2017/604`, *TCC 2017*): https://eprint.iacr.org/2017/604.pdf
51. **Saito, Xagawa & Yamakawa (2017/2018)** — *Tightly-Secure Key-Encapsulation Mechanism in the Quantum Random Oracle Model* (ePrint `2017/1005`, *EUROCRYPT 2018*): https://eprint.iacr.org/2017/1005.pdf
52. **Zhandry (2018/2019)** — *How to Record Quantum Queries, and Applications to Quantum Indifferentiability* (ePrint `2018/276`, *CRYPTO 2019*): https://eprint.iacr.org/2018/276.pdf
53. **Bindel, Hamburg, Hövelmanns, Hülsing & Persichetti (2019)** — *Tighter proofs of CCA security in the quantum random oracle model* (ePrint `2019/590`, *TCC 2019*): https://eprint.iacr.org/2019/590.pdf

### HNDL Policy, Fault-Tolerant QEC & Quantum Hardware (2024–2026)

54. **Mosca (2015/2018)** — *Cybersecurity in an Era with Quantum Computers: Will We Be Ready?* (ePrint `2015/1075`, *IEEE Security & Privacy* 16(3)): https://eprint.iacr.org/2015/1075.pdf
55. **NIST PQC Call for Proposals (2016)** — Official submission requirements & `MAXDEPTH` security categories: https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization/call-for-proposals
56. **NIST IR 8547 (Final, October 2026)** — *Transition to Post-Quantum Cryptography Standards* (Moody, Perlner, Regenscheid, Robinson, Cooper; DOI `10.6028/NIST.IR.8547`): https://csrc.nist.gov/pubs/ir/8547/final
57. **Bravyi, Cross, Gambetta, Maslov, Rall & Yoder (2023/2024)** — *High-threshold and low-overhead fault-tolerant quantum memory* (`arXiv:2308.07915`, *Nature* 627, 778–782): https://arxiv.org/pdf/2308.07915
58. **Bluvstein et al. (2023/2024)** — *Logical quantum processor based on reconfigurable atom arrays* (`arXiv:2312.03982`, *Nature* 626, 58–65): https://arxiv.org/pdf/2312.03982
59. **Gidney, Newman, Brooks & Jones (2023)** — *Yoked surface codes* (`arXiv:2312.04522`): https://arxiv.org/pdf/2312.04522
60. **Paetznick, da Silva, Ryan-Anderson, Svore et al. (2024)** — *Demonstration of logical qubits and repeated error correction with better-than-physical error rates* (`arXiv:2404.02280`): https://arxiv.org/pdf/2404.02280
61. **Google Quantum AI and Collaborators (2024/2025)** — *Quantum error correction below the surface code threshold* (Willow, `arXiv:2408.13687`, *Nature*): https://arxiv.org/pdf/2408.13687
62. **Gidney, Shutty & Jones (2024)** — *Magic state cultivation: growing T states as cheap as CNOT gates* (`arXiv:2409.17595`): https://arxiv.org/pdf/2409.17595
63. **Bluvstein et al. (2025)** — *Architectural mechanisms of a universal fault-tolerant quantum computer* (*Nature*: *"A fault-tolerant neutral-atom architecture for universal quantum computation"*, `arXiv:2506.20661`): https://arxiv.org/pdf/2506.20661
64. **Zhao, Duckering, Gu, Maskara & Zhou (April 2026)** — *Towards Ultra-High-Rate Quantum Error Correction with Reconfigurable Atom Arrays* (`arXiv:2604.16209`): https://arxiv.org/pdf/2604.16209
65. **Quantinuum (October 2026)** — *Quantum error correction well below the color code threshold* (Helios, `arXiv:2610.24077`): https://arxiv.org/pdf/2610.24077

### Authoritative Textbooks & Reference Surveys

* **Chris Peikert (2015/2016)** — *A Decade of Lattice Cryptography* (open-access survey, IACR ePrint `2015/939`, *Foundations and Trends in Theoretical Computer Science*): https://eprint.iacr.org/2015/939.pdf
* **Dan Boneh & Victor Shoup** — *A Graduate Course in Applied Cryptography* (open-access living graduate textbook covering ROM/QROM, symmetric/public-key foundations, and lattice cryptography): https://toc.cryptobook.us/ (via `cryptobook.us`)
* **Daniel J. Bernstein, Johannes Buchmann & Erik Dahmen (Eds., 2009)** — *Post-Quantum Cryptography*, Springer (foundational compiled survey across lattice, code-based, hash-based, and multivariate cryptography; commercial monograph, overview at `pqcrypto.org`).
* **Michael A. Nielsen & Isaac L. Chuang (2010)** — *Quantum Computation and Quantum Information* (10th Anniversary Ed., Cambridge University Press; canonical reference for QFT, Shor's algorithm, Grover's search, and stabilizer QEC — commercial monograph).
