# Pillar 3: Post-Quantum Cryptographic Families, Mathematical Diversity & Landmark Cryptanalytic Breaks

> **Prepared for:** CTQC Research Program (Branch: `ctai-post-quantum`)  
> **Verification Standard:** Source-driven verification against NIST FIPS/SP/IR publications, ISO/IEC standards, IACR ePrint preprints, arXiv papers, and upstream algorithm specifications (verified through December 2026). Unverified or version-dependent figures are explicitly flagged.

---

## Executive Synthesis: Why Mathematical Diversity Is Non-Negotiable

NIST's first wave of finalized post-quantum standards (August 2024) concentrates general-purpose key establishment (**ML-KEM / FIPS 203**) and primary digital signatures (**ML-DSA / FIPS 204**, plus pending **FN-DSA / FIPS 206**) on a single mathematical family: **structured algebraic lattices** over power-of-two cyclotomic rings $\mathcal{R}_q = \mathbb{Z}_q[X]/(X^n + 1)$.

History proves that cryptographic monoculture is an existential systemic risk:
1. **2014–2016:** Quantum polynomial-time breaks on Short Principal Ideal Lattices (**Soliloquy / CDPR**) showed cyclotomic ring structure can create unanticipated quantum shortcuts absent in unstructured lattices.
2. **2020–2022:** Three NIST Round 2/3/4 finalists/alternates fell catastrophically to classical cryptanalysis — **LUOV** (210 minutes), **GeMSS**, **ROLLO/RQC**, **Rainbow** (53 hours on a laptop), and **SIDH/SIKE** (minutes on a single CPU core).
3. **April 2024:** Yilei Chen's **ePrint 2024/555** briefly shook the global lattice community before a fatal bug in Step 9 was found — demonstrating how close a single quantum breakthrough could come to simultaneously invalidating ML-KEM and ML-DSA.
4. **2025–2026:** Even NIST Round 3 signature candidates suffered severe algebraic surprises — characteristic-2 **wedge attacks** eroded **MAYO** (~30 bits) and forced structural redesigns in **SNOVA**, while **HAWK** was **withdrawn on July 29, 2026** after **ePrint 2026/1593** halved its effective SVP dimension via a Galois involution automorphism.

Accordingly, a resilient post-quantum architecture must enforce **family-level cryptographic agility** across four genuinely independent hardness foundations:
- **Structured Lattices** (ML-KEM, ML-DSA, FN-DSA, `sntrup761`) — high performance, compact wire sizes.
- **Unstructured Lattices** (FrodoKEM — ISO/IEC 18033-2:2006/Amd 2:2026, BSI TR-02102-1) — zero ring/module structure.
- **Code-Based Cryptography** (Classic McEliece — 45+ years unbroken, ISO/IEC 18033-2 Amd 2; HQC — selected by NIST March 2025 via NIST IR 8545).
- **Hash-Based Signatures** (SLH-DSA / FIPS 205) — zero algebraic assumptions; security reduces solely to symmetric hash properties.

---

## Master Cross-Family Comparison Tables

### Table 1: Key Encapsulation Mechanisms (KEMs)

| Scheme | Family & Core Assumption | Parameter Set | NIST Cat. | Public Key (B) | Secret Key (B) | Ciphertext (B) | Shared Secret (B) | Decryption Failure Rate (DFR) | Standardization / Maturity (Dec 2026) |
| :--- | :--- | :--- | :---: | ---: | ---: | ---: | ---: | :---: | :--- |
| **ML-KEM** | Structured Lattice (Module-LWE over $\mathbb{Z}_{3329}[X]/(X^{256}+1)$) | `ML-KEM-512` | 1 | 800 | 1,632 | 768 | 32 | $\le 2^{-138.8}$ ($\approx 2^{-139}$) | **FIPS 203** (Aug 2024), **ISO/IEC 18033-2 Amd 2** (Jun 2026) |
| **ML-KEM** | Module-LWE | `ML-KEM-768` | 3 | 1,184 | 2,400 | 1,088 | 32 | $\le 2^{-163.8}$ ($\approx 2^{-164}$) | **FIPS 203**; default in OpenSSH 10.0 (`mlkem768x25519-sha256`) |
| **ML-KEM** | Module-LWE | `ML-KEM-1024` | 5 | 1,568 | 3,168 | 1,568 | 32 | $\le 2^{-173.9}$ ($\approx 2^{-174}$) | **FIPS 203**; CNSA 2.0 target |
| **FrodoKEM** | Unstructured Lattice (Plain-LWE, zero ring/module structure) | `FrodoKEM-640` | 1 | 9,616 | 19,888 | 9,752 *(e: 9,720)* | 16 | $\approx 2^{-138}$ | **ISO/IEC 18033-2 Amd 2** (Jun 2026); BSI recommended (L3/L5) |
| **FrodoKEM** | Plain-LWE | `FrodoKEM-976` | 3 | 15,632 | 31,296 | 15,792 *(e: 15,744)* | 24 | $\approx 2^{-199}$ | **ISO/IEC 18033-2 Amd 2**; BSI TR-02102-1 |
| **FrodoKEM** | Plain-LWE | `FrodoKEM-1344` | 5 | 21,520 | 43,088 | 21,696 *(e: 21,632)* | 32 | $\approx 2^{-252}$ | **ISO/IEC 18033-2 Amd 2**; BSI TR-02102-1 |
| **sntrup761** | Non-Cyclotomic NTRU Lattice ($\mathbb{Z}_{4591}[x]/(x^{761}-x-1)$) | `sntrup761` | ~2–3† | 1,158 | 1,763 | 1,039 | 32 | **0 (Zero)** | Deployed in OpenSSH 9.0+ (`sntrup761x25519-sha512`); IETF draft |
| **Classic McEliece** | Code-Based (Binary Goppa Codes, Niederreiter IND-CCA2) | `mceliece348864` | 1 | 261,120 | 6,492 | 96 | 32 | **0 (Zero)** | **ISO/IEC 18033-2 Amd 2** (Jun 2026); BSI TR-02102-1; 45+ yr unbroken |
| **Classic McEliece** | Binary Goppa Codes | `mceliece460896` | 3 | 524,160 | 13,608 | 156 | 32 | **0 (Zero)** | **ISO/IEC 18033-2 Amd 2**; NIST R4 non-general (specialized) |
| **Classic McEliece** | Binary Goppa Codes | `mceliece6688128` | 5 | 1,044,992 | 13,932 | 208 | 32 | **0 (Zero)** | **ISO/IEC 18033-2 Amd 2**; ultra-conservative long-term hedge |
| **Classic McEliece** | Binary Goppa Codes | `mceliece6960119` | 5 | 1,047,319 | 13,948 | 194 | 32 | **0 (Zero)** | **ISO/IEC 18033-2 Amd 2** |
| **Classic McEliece** | Binary Goppa Codes | `mceliece8192128` | 5 | 1,357,824 | 14,120 | 208 | 32 | **0 (Zero)** | **ISO/IEC 18033-2 Amd 2** |
| **HQC** | Code-Based (Quasi-Cyclic Syndrome Decoding + RMRS Concatenated Codes) | `HQC-1` *(128)* | 1 | 2,249 | 2,321 *(or 2,305)*‡ | 4,433 *(legacy: 4,497)* | 32 | $\le 2^{-128}$ | **Selected by NIST (Mar 2025, NIST IR 8545)**; FIPS 207 drafting |
| **HQC** | QC-SD + RMRS | `HQC-3` *(192)* | 3 | 4,522 | 4,602 *(or 4,586)*‡ | 8,978 *(legacy: 9,042)* | 32 | $\le 2^{-192}$ | **Selected by NIST (Mar 2025, NIST IR 8545)** |
| **HQC** | QC-SD + RMRS | `HQC-5` *(256)* | 5 | 7,245 | 7,333 *(or 7,317)*‡ | 14,421 *(legacy: 14,485)* | 32 | $\le 2^{-256}$ | **Selected by NIST (Mar 2025, NIST IR 8545)** |
| **BIKE** | Code-Based (QC-MDPC Bit-Flipping Decoder) | `BIKE-L1` | 1 | 1,541 | 281 | 1,573 | 32 | Target $\le 2^{-128}$ *(complex proof)* | **Not selected** by NIST (Mar 2025, NIST IR 8545) |
| **BIKE** | QC-MDPC | `BIKE-L3` | 3 | 3,083 | 419 | 3,115 | 32 | Target $\le 2^{-192}$ | **Not selected** by NIST (Mar 2025, NIST IR 8545) |
| **BIKE** | QC-MDPC | `BIKE-L5` | 5 | 5,122 | 580 | 5,154 | 32 | Target $\le 2^{-256}$ | **Not selected** by NIST (Mar 2025, NIST IR 8545) |

*Notes:*  
† `sntrup761` was not standardized by NIST and is generally estimated at ~NIST Category 2–3 depending on lattice cost metric; verify specific core-SVP model before mapping directly to FIPS categories.  
‡ HQC v5.0/v5.1 (`2025-08-22`) specifies `dk_KEM` including `seedKEM` (and permits a compressed `seedKEM`-only form); minor 16-byte / 64-byte diffs across literature reflect v5.1 (`4,433` / `8,978` / `14,421` B with 16-byte salt under $\text{SFO}^\not_m$) vs earlier Round 4 drafts (`4,497` / `9,042` / `14,485` B). FrodoKEM `(e: ...)` denotes unsalted ephemeral `eFrodoKEM`; standard FrodoKEM includes a 32/48/64-byte salt under Salted FO.

---

### Table 2: Standardized & Pending Digital Signature Schemes (FIPS 204 / 205 / 206)

| Scheme | Family & Core Assumption | Parameter Set | NIST Cat. | Public Key (B) | Private Key (B) | Signature (B) | Stateful? | Status (Dec 2026) |
| :--- | :--- | :--- | :---: | ---: | ---: | ---: | :---: | :--- |
| **ML-DSA** | Structured Lattice (Module-LWE + Module-SIS; Fiat-Shamir w/ Aborts) | `ML-DSA-44` | 2 | 1,312 | 2,560 *(32B seed)* | 2,420 | No | **FIPS 204** (Aug 2024) |
| **ML-DSA** | Module-LWE + Module-SIS | `ML-DSA-65` | 3 | 1,952 | 4,032 *(32B seed)* | 3,309 | No | **FIPS 204** (Recommended default) |
| **ML-DSA** | Module-LWE + Module-SIS | `ML-DSA-87` | 5 | 2,592 | 4,896 *(32B seed)* | 4,627 | No | **FIPS 204** (CNSA 2.0) |
| **FN-DSA (FALCON)** | Structured NTRU Lattice (GPV Hash-then-Sign + FFT Gaussian Sampling) | `FN-DSA-512` | 1 | 897 | 1,281 | **666** *(padded)* / ~652 avg | No | **Draft FIPS 206** (target late 2026 / 2027) |
| **FN-DSA (FALCON)** | NTRU Lattice | `FN-DSA-1024` | 5 | 1,793 | 2,305 | **1,280** *(padded)* / ~1,261 avg | No | **Draft FIPS 206** |
| **SLH-DSA (SPHINCS+)** | Hash-Based (Zero Algebraic Assumptions — SHA2 or SHAKE) | `SLH-DSA-*-128s` | 1 | 32 | 64 | 7,856 | No | **FIPS 205** (Aug 2024) |
| **SLH-DSA** | Hash-Based (`SHA2` or `SHAKE`) | `SLH-DSA-*-128f` | 1 | 32 | 64 | 17,088 | No | **FIPS 205** |
| **SLH-DSA** | Hash-Based (`SHA2` or `SHAKE`) | `SLH-DSA-*-192s` | 3 | 48 | 96 | 16,224 | No | **FIPS 205** |
| **SLH-DSA** | Hash-Based (`SHA2` or `SHAKE`) | `SLH-DSA-*-192f` | 3 | 48 | 96 | 35,664 | No | **FIPS 205** |
| **SLH-DSA** | Hash-Based (`SHA2` or `SHAKE`) | `SLH-DSA-*-256s` | 5 | 64 | 128 | 29,792 | No | **FIPS 205** |
| **SLH-DSA** | Hash-Based (`SHA2` or `SHAKE`) | `SLH-DSA-*-256f` | 5 | 64 | 128 | 49,856 | No | **FIPS 205** |

---

## 1. Structured & Unstructured Lattices

### 1.1 ML-KEM (FIPS 203 — Derived from CRYSTALS-Kyber)

- **Standard:** NIST FIPS 203 (finalized August 2024); ISO/IEC 18033-2:2006/Amd 2:2026 (June 2026).
- **Hardness Assumption:** **Module Learning With Errors (Module-LWE)** over the power-of-two cyclotomic ring $\mathcal{R}_q = \mathbb{Z}_q[X]/(X^{256} + 1)$ with fixed $n = 256$ and prime $q = 3329$ ($q \equiv 1 \pmod{256}$, enabling fast 256-point incomplete Number Theoretic Transform [NTT] arithmetic).
- **FIPS 203 Table 2 & 3 Parameters and Core-SVP Security Margins:**

| Parameter Set | $k$ | $\eta_1$ | $\eta_2$ | $d_u$ | $d_v$ | Encaps. Key (B) | Decaps. Key (B) | Ciphertext (B) | DFR | Est. Core-SVP (Classical / Quantum) |
| :--- | :---: | :---: | :---: | :---: | :---: | ---: | ---: | ---: | :---: | :---: |
| **ML-KEM-512** | 2 | 3 | 2 | 10 | 4 | 800 | 1,632 | 768 | $\le 2^{-138.8}$ | ~118 / ~107 bits |
| **ML-KEM-768** | 3 | 2 | 2 | 10 | 4 | 1,184 | 2,400 | 1,088 | $\le 2^{-163.8}$ | ~182 / ~165 bits |
| **ML-KEM-1024** | 4 | 2 | 2 | 11 | 5 | 1,568 | 3,168 | 1,568 | $\le 2^{-173.9}$ | ~256 / ~232 bits |

- **CCA2 Transform — Fujisaki-Okamoto with Implicit Rejection:**
  - The inner K-PKE encryption scheme is only IND-CPA secure. FIPS 203 applies a modified Fujisaki-Okamoto (FO) transform: decapsulation decrypts $c$ to candidate message $m'$, re-encrypts $m'$ deterministically using derived coins $r'$, and checks $c' \stackrel{?}{=} c$ in constant time.
  - On mismatch, **implicit rejection** returns $\bar{K} = J(z \parallel c)$ (pseudorandom key derived from secret seed $z$ and ciphertext $c$) rather than raising an explicit error. This prevents active ciphertext-validity oracles and simplifies QROM IND-CCA2 proofs.
  - FIPS 203 also incorporates an explicit modulus check on encapsulation keys (`ek` validation) and hashes `ek` into the shared secret derivation to resist key-substitution/multi-target attacks.
- **Cryptanalytic Margins & The Algebraic Structure Debate (Ring-LWE vs. Module-LWE vs. Plain-LWE):**
  - **Plain-LWE** uses unstructured $n \times n$ matrices over $\mathbb{Z}_q$; worst-case-to-average-case reductions tie directly to general lattice problems ($\text{GapSVP}_\gamma$, $\text{SIVP}_\gamma$), but keys scale quadratically $O(n^2)$.
  - **Ring-LWE** collapses matrix rows to a single polynomial ring ideal ($k = 1$, high degree $n = 512$ or $1024$), slashing key sizes to $O(n)$ — but exposing the lattice to ring automorphisms and subfield structures.
  - **Module-LWE** interpolates between them using fixed small ring dimension ($n = 256$) and scaling security purely by module rank $k \in \{2, 3, 4\}$. Although no attack currently exploits Module-LWE's cyclotomic structure better than generic BKZ + sieving, ML-KEM-512 sits near the lower edge of Category 1 (~118 classical core-SVP bits under conservative sieving models), which is why **ML-KEM-768** is widely adopted as the minimum default (e.g., OpenSSH 10.0, TLS 1.3 deployments).

### 1.2 ML-DSA (FIPS 204 — Derived from CRYSTALS-Dilithium)

- **Standard:** NIST FIPS 204 (finalized August 2024).
- **Hardness Assumptions:** **Module-LWE** (key hiding) + **Module-SIS** (unforgeability / collision resistance of short vectors) + SelfTargetMSIS in the QROM, over $\mathcal{R}_q = \mathbb{Z}_q[X]/(X^{256}+1)$ with $q = 8,380,417 = 2^{23} - 2^{13} + 1$, $\zeta = 1753$, dropped-bit count $d = 13$.
- **FIPS 204 Table 1 Parameters & Sizes:**

| Parameter Set | NIST Cat. | $(k, \ell)$ | $\eta$ | $\gamma_1$ | $\gamma_2$ | $\tau$ | $\beta = \tau\eta$ | PK (B) | SK (B) | Sig (B) | Est. Core-SVP (Classical / Quantum) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | ---: | ---: | ---: | :---: |
| **ML-DSA-44** | 2 | $(4,4)$ | 2 | $2^{17}$ | $(q-1)/88$ | 39 | 78 | 1,312 | 2,560 | 2,420 | ~123 / ~112 bits |
| **ML-DSA-65** | 3 | $(6,5)$ | 4 | $2^{19}$ | $(q-1)/32$ | 49 | 196 | 1,952 | 4,032 | 3,309 | ~182–190 / ~165–173 bits |
| **ML-DSA-87** | 5 | $(8,7)$ | 2 | $2^{19}$ | $(q-1)/32$ | 60 | 120 | 2,592 | 4,896 | 4,627 | ~252–265 / ~229–241 bits |

*(Private keys may alternatively be stored compactly as a **32-byte seed $\xi$** and re-expanded on demand.)*

- **Fiat-Shamir with Aborts (Rejection Sampling):**
  - Unlike Gaussian-sampled signatures, ML-DSA samples masking vectors $y$ uniformly from $[-\gamma_1 + 1, \gamma_1]$ (avoiding floating-point arithmetic completely).
  - Computing $z = y + c s_1$ directly would leak information about the secret $s_1$ near the boundary of $[-\gamma_1, \gamma_1]$. Therefore, ML-DSA checks $\|z\|_\infty < \gamma_1 - \beta$ (plus low-order rounding and hint bounds); if violated, the signer **aborts and restarts** with a fresh nonce. This rejection loop renders the output distribution statistically independent of $s_1$.
- **Hedged Signing (Default Mode):**
  - FIPS 204 specifies **hedged signing** as the default (mixing a fresh 32-byte random `rnd` with secret key seed $K$ and message representative $\mu$ via SHAKE256). Even if the platform RNG completely fails or repeats, signing gracefully degrades to deterministic signing without leaking $s_1$; simultaneously, when RNG entropy is healthy, randomization defends against differential fault attacks (DFA) and power side-channels that target deterministic signing.

### 1.3 FrodoKEM — Unstructured Plain-LWE Hedge

- **Standards & Endorsements:** Standardized internationally in **ISO/IEC 18033-2:2006/Amd 2:2026** (published June 2026). Explicitly recommended by Germany's **BSI TR-02102-1** (Levels 3 & 5) and endorsed by European agencies (including ANSSI guidance) as a conservative hedge against structured-lattice cryptanalysis.
- **Hardness Assumption:** **Unstructured Plain-LWE** over generic $n \times n$ integer matrices ($n \in \{640, 976, 1344\}$) expanded pseudorandomly on the fly via AES-128 or SHAKE128. **Zero ring structure, zero polynomial ideals, zero module structure.**
- **Exact Sizes & Salted vs. Ephemeral Variants:**

| Parameter Set | NIST Cat. | PK (B) | SK (B) | CT — Standard Salted (B) | CT — Ephemeral `eFrodoKEM` (B) | Shared Secret (B) | DFR |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: | :---: |
| **FrodoKEM-640** | 1 | 9,616 | 19,888 | **9,752** | 9,720 | 16 | $\approx 2^{-138}$ |
| **FrodoKEM-976** | 3 | 15,632 | 31,296 | **15,792** | 15,744 | 24 | $\approx 2^{-199}$ |
| **FrodoKEM-1344** | 5 | 21,520 | 43,088 | **21,696** | 21,632 | 32 | $\approx 2^{-252}$ |

- **Salted FO Transform (2023–2025 Spec Updates):** Standard FrodoKEM incorporates a public salt (32 / 48 / 64 bytes for 640 / 976 / 1344) inside the ciphertext under the **Salted Fujisaki-Okamoto (SFO)** transform to guarantee tight multi-target IND-CCA2 security when public keys are reused. The unsalted variant is explicitly designated `eFrodoKEM` (strictly single-use ephemeral keys).
- **Why BSI/ISO Endorse It:** If a future quantum or algebraic breakthrough exploits cyclotomic fields, ideals, or module structure (extending CDPR/Soliloquy or Galois-involution ideas like the 2026 HAWK attack to Module-LWE), **FrodoKEM is mathematically immune**. Its bandwidth (~10–22 KB) and compute cost remain modest enough for high-value key exchange, VPN gateways, and long-term confidentiality archives where Classic McEliece's 261 KB–1.35 MB public keys are impractical.

### 1.4 FN-DSA / FALCON (Draft FIPS 206) & `sntrup761` (NTRU Prime)

#### FN-DSA / FALCON (Draft FIPS 206)
- **Standardization Status (Dec 2026):** Initial draft submitted for formal NIST layout in late August 2025; **FIPS 206** finalization targeted for late 2026 / early 2027 (IETF JOSE/COSE serialization drafts progressing in parallel).
- **Hardness & Architecture:** **NTRU lattices** over $\mathbb{Z}_{12289}[X]/(X^n + 1)$ ($n \in \{512, 1024\}$) instantiated via the **Gentry-Peikert-Vaikuntanathan (GPV)** hash-then-sign framework using Fast-Fourier Orthogonalization (FFT tree) and discrete Gaussian sampling.
- **Exact Sizes (Smallest NIST-Standardized Signatures):**
  - **FN-DSA-512 (Cat. 1):** PK = **897 B**, SK = **1,281 B**, Signature = **666 B** (FIPS 206 fixed/padded format; ~652 B average compressed; 809 B uncompressed/CT variant).
  - **FN-DSA-1024 (Cat. 5):** PK = **1,793 B**, SK = **2,305 B**, Signature = **1,280 B** (fixed/padded; ~1,261 B average compressed; 1,577 B CT variant).
- **Engineering & Side-Channel Hazards (Why FIPS 206 Lagged FIPS 204):**
  - Signing requires **53-bit IEEE 754 double-precision floating-point arithmetic** for recursive FFT tree traversal and discrete Gaussian sampling.
  - Platform differences in FPU rounding modes, fused multiply-add (FMA), and hardware-absent microcontrollers threaten cross-platform determinism and require slow software floating-point emulation.
  - **Single-Trace Side-Channel Vulnerability:** Subtle timing, cache, or power variations during Gaussian sampling or floating-point bit shifts (e.g., *"Shift Snare"* single-trace power analysis on ARM Cortex-M4) can leak the secret NTRU basis $(f, g, F, G)$ in a single trace if not strictly constant-time and masked. Draft FIPS 206 enforces salted/randomized signing (disallowing bare deterministic mode) and tightens sampler specifications.
  - *Operational rule:* Verification is fast, integer-only, and trivial to implement — making FN-DSA ideal for **signature-size-critical verification paths** (TLS certificate chains, DNSSEC, embedded bootloaders) when signing is confined to hardened, constant-time servers/HSMs.

#### `sntrup761` (Streamlined NTRU Prime)
- **Designers & Paper:** Daniel J. Bernstein, Chitchanok Chuengsatiansup, Tanja Lange, and Christine van Vredendaal (*NTRU Prime: reducing attack surface at low cost*, ePrint 2016/461).
- **Anti-Algebraic Ring Design:** Deliberately avoids power-of-two cyclotomic rings ($X^n + 1$) and instead uses the **irreducible trinomial** $x^{761} - x - 1$ over prime modulus $q = 4591$ (prime degree $p = 761$). This field has a **maximal symmetric Galois group** ($S_{761}$, order $761! \approx (761/e)^{761}$), **no nontrivial subfields**, and **no small-norm automorphisms**, directly neutralizing subfield and Soliloquy-style structural attacks.
- **Zero Decryption Failure:** Engineered so that valid ciphertexts **never fail decryption (DFR = 0)**, eliminating failure-boosting and reaction-attack surfaces entirely.
- **Exact Sizes & OpenSSH Deployment History:**
  - PK = **1,158 B**, SK = **1,763 B**, Ciphertext = **1,039 B**, Shared Secret = **32 B**.
  - **April 2022 (OpenSSH 9.0):** Deployed globally as the **default** hybrid post-quantum key exchange (`sntrup761x25519-sha512`: client $Q_C = 1,158 + 32 = 1,190$ B; server $Q_S = 1,039 + 32 = 1,071$ B).
  - **Oct 2024 (OpenSSH 9.9) → April 2025 (OpenSSH 10.0):** OpenSSH added `mlkem768x25519-sha256` and promoted ML-KEM-768+X25519 to default in OpenSSH 10.0 to align with FIPS 203, while retaining `sntrup761x25519-sha512` as a battle-tested non-cyclotomic fallback.

### 1.5 Yilei Chen (April 2024, ePrint 2024/555) — Anatomy of a Near-Miss

- **The Claim:** On April 10, 2024, Tsinghua cryptographer Yilei Chen posted ePrint 2024/555 (*"Quantum Algorithms for Lattice Problems"*), proposing a polynomial-time quantum algorithm solving LWE with polynomial modulus-to-noise ratio (using **complex Gaussian functions** and a **windowed Quantum Fourier Transform** to create quantum states encoding linear equations over the secret).
- **The Fatal Bug (Announced April 18, 2024):** Independently spotted by **Hongxun Wu** and **Thomas Vidick** in **Step 9 (Section 3.5.9, page 37)**:
  - The algorithm required the amplitude of quantum state $|\phi_{8,f}\rangle$ to satisfy an $M/2$-periodicity condition after domain extension.
  - While the support of $|\phi_{8,f}\rangle$ consisted of vectors of form $p_1 \dots p_\kappa$, domain extension required the resulting state to span the larger product space $p_1 p_2 \dots p_\kappa \cdot p_2 \dots p_\kappa$. The constructed state $|\phi_{8,g}\rangle$ erroneously remained supported only on $p_1 \dots p_\kappa$, breaking periodicity and collapsing the linear-equation extraction chain.
  - Chen confirmed the bug is **unfixable** within the paper's proof strategy, though the complex-Gaussian + windowed-QFT framework remains an active open research direction.
- **Strategic Lesson for CTQC:** Even though LWE and Module-LWE remained completely unbroken, ePrint 2024/555 served as a live fire drill proving that **quantum lattice cryptanalysis is far less mature than classical RSA/ECC cryptanalysis**. Any system whose confidentiality or authentication rests exclusively on lattices (ML-KEM + ML-DSA) faces correlated total collapse if a valid quantum LWE algorithm emerges — validating mandatory hybrid/multi-family crypto-agility (Code-Based KEMs + Hash-Based Signatures).

---

## 2. Code-Based Cryptography

### 2.1 Classic McEliece (45+ Years Unbroken Conservative Gold Standard)

- **Hardness Assumption:** Syndrome decoding of random-looking **binary Goppa codes** (Niederreiter dual formulation of McEliece 1978), wrapped in an IND-CCA2 KEM transform. Over **45 years of continuous cryptanalysis** have yielded only modest constant/exponent refinements to Information Set Decoding (ISD — Prange, Stern, Dumer, MMT, BJMM, Both-May), with zero structural breaks against full binary Goppa parameters.
- **Zero Decryption Failure (DFR = 0):** Bounded-distance algebraic decoding (Berlekamp-Massey / Patterson / Gao) deterministically corrects all weight-$t$ errors with **exact zero decryption failure**, immunizing Classic McEliece against reaction and failure-boosting attacks.
- **Standardization Status (Dec 2026):** Standardized in **ISO/IEC 18033-2:2006/Amd 2:2026** (June 2026) and recommended by **BSI TR-02102-1**. NIST did not select it for general-purpose TLS/interactive web standardization due to public key size, noting its suitability for specialized/static-key applications.
- **Exact NIST Round 4 Parameter Sets & Byte Sizes:**

| Parameter Set | NIST Cat. | Code $(n, k, t)$ | Public Key (B) | Private Key (B) | Ciphertext (B) | Session Key (B) | Notes |
| :--- | :---: | :---: | ---: | ---: | ---: | ---: | :--- |
| **`mceliece348864`** | 1 | $(3488, 2720, 64)$ | **261,120** (~255 KB) | 6,492 | **96** | 32 | Smallest PQ ciphertext |
| **`mceliece460896`** | 3 | $(4608, 3360, 96)$ | **524,160** (~512 KB) | 13,608 | **156** | 32 | Mid-tier conservative |
| **`mceliece6688128`** | 5 | $(6688, 5024, 128)$ | **1,044,992** (~1.00 MB) | 13,932 | **208** | 32 | High-assurance static PK |
| **`mceliece6960119`** | 5 | $(6960, 5413, 119)$ | **1,047,319** (~1.00 MB) | 13,948 | **194** | 32 | Non-byte-aligned $n$ |
| **`mceliece8192128`** | 5 | $(8192, 6528, 128)$ | **1,357,824** (~1.29 MB) | 14,120 | **208** | 32 | Maximum security margin |

*(Note: Fast-KeyGen `*f` variants have **identical** key and ciphertext sizes. Explicit confirmation `pc` variants add 32 bytes to ciphertext, e.g., 128 B for `mceliece348864-pc`. Asymmetric trade-off: massive 261 KB–1.35 MB public keys make ephemeral key exchange slow, but tiny **96–208 B ciphertexts** and fast encapsulation make Classic McEliece ideal for **static/cached public keys**, hybrid email/envelope encryption, and air-gapped vault encapsulation.)*

### 2.2 HQC (Hamming Quasi-Cyclic — Selected by NIST March 2025)

- **Selection Milestone:** Officially selected by NIST in **March 2025** (**NIST IR 8545**, *Status Report on the Fourth Round*) as the **standardized non-lattice backup KEM** to ML-KEM (entering FIPS drafting, widely tracked toward FIPS 207).
- **Hardness Assumption & Decoupled Architecture:**
  - Security reduces cleanly to the **Quasi-Cyclic Syndrome Decoding (QCSD)** problem (Hamming metric) — specifically avoiding hiding the algebraic code structure inside the public key!
  - Unlike Classic McEliece (which disguises a secret Goppa code) or BIKE (which hides a secret sparse parity-check matrix), HQC uses a **publicly known concatenated error-correcting code**: **Reed-Solomon (outer) + Duplicated Reed-Muller (inner) (RMRS)**. Because the code is public, its decoding error probability can be analyzed cleanly and independently of secret-key indistinguishability.
- **Exact Parameter Sets (v5.0 / v5.1 Specification, Aug 2025+):**

| Parameter Set | NIST Cat. | Public Key $ek_{\text{KEM}}$ (B) | Decaps. Key $dk_{\text{KEM}}$ (B) | Ciphertext $c_{\text{KEM}}$ (B) | Shared Secret (B) | Salt (B) | Target DFR |
| :--- | :---: | ---: | ---: | ---: | ---: | :---: | :---: |
| **HQC-1** *(HQC-128)* | 1 | **2,249** | **2,321** *(or 2,305)* | **4,433** *(legacy: 4,497)* | 32 | 16 | $\le 2^{-128}$ |
| **HQC-3** *(HQC-192)* | 3 | **4,522** | **4,602** *(or 4,586)* | **8,978** *(legacy: 9,042)* | 32 | 16 | $\le 2^{-192}$ |
| **HQC-5** *(HQC-256)* | 5 | **7,245** | **7,333** *(or 7,317)* | **14,421** *(legacy: 14,485)* | 32 | 16 | $\le 2^{-256}$ |

- **Critical 2024–2026 Specification & Implementation Patches:**
  1. **Salted FO Transform ($\text{SFO}^\not_m$, v5.0 / `2025-08-22`):** Replaced $\text{FO}^\not$ with salted $\text{SFO}^\not_m$ (binding a fresh 16-byte random salt and `ek_KEM` into key/randomness derivation via SHA3-512), eliminating multi-ciphertext correlation attacks and enabling compressed `dk_KEM = seedKEM`.
  2. **Uniform Fixed-Weight Sampling:** Replaced non-uniform/timing-leaky weight sampling with constant-time rejection sampling (`SampleFixedWeightVect`), eliminating modulo/division timing leaks.
  3. **Decoding & Side-Channel Oracle Mitigations (2025–2026):** **ePrint 2025/1608** (*Multi-Value Plaintext-Checking and Full-Decryption Oracle-Based Attacks on HQC*) and subsequent 2026 cache-timing analyses showed that compiler-introduced branches or cache leakage in AVX2/reference Reed-Muller decoders can expose full-decryption/plaintext-checking oracles enabling secret-key recovery. Upstream `pqc-hqc.org` v5.1 patches enforce strict constant-time conditional selection throughout the RMRS decoder.

### 2.3 BIKE (QC-MDPC — Reaction Attack Lessons & Round 4 Non-Selection)

- **Architecture:** Bit Flipping Key Encapsulation using **Quasi-Cyclic Moderate Density Parity-Check (QC-MDPC)** codes with iterative Black-Gray-Flip (BGF) decoding.
- **Exact NIST Round 4 Sizes (NIST IR 8545):**
  - **BIKE Level 1:** PK = **1,541 B**, SK = **281 B**, CT = **1,573 B**
  - **BIKE Level 3:** PK = **3,083 B**, SK = **419 B**, CT = **3,115 B**
  - **BIKE Level 5:** PK = **5,122 B**, SK = **580 B**, CT = **5,154 B**
- **The Guo–Johansson–Stankovski (GJS) Reaction Attack Lesson (ePrint 2016/858):**
  - Iterative MDPC decoders exhibit non-zero decoding failure rates whose probability correlates strongly with the **distance spectrum** of the secret sparse parity-check vector $h_0$.
  - Guo, Johansson, and Stankovski (2016) proved that even under CCA wrappers, observing decoding failures across crafted ciphertexts lets an attacker reconstruct the secret distance spectrum and recover the entire private key.
  - To defeat reaction attacks, BIKE had to push DFR provably below $2^{-\lambda}$ ($2^{-128}/2^{-192}/2^{-256}$). However, proving tight upper bounds on iterative bit-flipping DFR across all **weak keys** without relying on unproven extrapolation heuristics proved mathematically intractable compared to HQC's algebraic RMRS decoder.
- **NIST Round 4 Outcome (March 2025, NIST IR 8545):** Despite BIKE's ~30–40% smaller keys and ~65% smaller ciphertexts than HQC, NIST **declined to select BIKE**, choosing HQC specifically because HQC's mathematically provable DFR bounds and cleaner security reduction outweighed BIKE's bandwidth advantage.

---

## 3. Hash-Based Signatures (Zero Algebraic Assumptions)

### 3.1 SLH-DSA / SPHINCS+ (FIPS 205) — Complete Stateless Security

- **Standard:** NIST FIPS 205 (finalized August 2024).
- **Zero Algebraic Assumptions:** Security reduces **exclusively** to standard symmetric properties of the underlying cryptographic hash function (SHA-2 or SHAKE256): second-preimage resistance (DM-SPR), target collision resistance (SM-TCR), and pseudorandomness (PRF / $\text{PRF}_{\text{msg}}$). Even a complete collapse of lattice, code, multivariate, and isogeny mathematics leaves SLH-DSA untouched.
- **Internal Architecture (Hypertree + FORS + WOTS+):**
  - **FORS (Forest of Random Subsets):** A *few-time* signature scheme ($k$ binary Merkle trees of height $a$) that directly signs the randomized message digest. Using a fresh pseudorandom leaf across a huge virtual key space ($2^h$, $h \in \{63, 64, 66, 68\}$) makes reusing the same FORS keypair across many signatures statistically negligible without maintaining state.
  - **Hypertree ($d$ layers of XMSS trees):** Authenticates the active FORS public key up to the single root `PK.root` using $d$ stacked Merkle trees of height $h/d$.
  - **WOTS+ (Winternitz One-Time Signature Plus, $w = 16$):** Signs each lower-layer Merkle root inside the hypertree using hash chains (compact, deterministic, no state required because each internal node signs a fixed tree root).
- **All 12 Standardized Parameter Sets (FIPS 205 Table 2 — Identical Byte Sizes for `SHA2` and `SHAKE`):**

| Parameter Sets (`SHA2` & `SHAKE`) | NIST Cat. | $n$ (B) | PK Size ($2n$, B) | SK Size ($4n$, B) | Signature Size (B) | Profile Tradeoff |
| :--- | :---: | :---: | ---: | ---: | ---: | :--- |
| `SLH-DSA-SHA2-128s` / `SLH-DSA-SHAKE-128s` | 1 | 16 | **32** | **64** | **7,856** | Small sig, slower signing |
| `SLH-DSA-SHA2-128f` / `SLH-DSA-SHAKE-128f` | 1 | 16 | **32** | **64** | **17,088** | Fast signing (~10–20× faster), larger sig |
| `SLH-DSA-SHA2-192s` / `SLH-DSA-SHAKE-192s` | 3 | 24 | **48** | **96** | **16,224** | Small sig |
| `SLH-DSA-SHA2-192f` / `SLH-DSA-SHAKE-192f` | 3 | 24 | **48** | **96** | **35,664** | Fast signing |
| `SLH-DSA-SHA2-256s` / `SLH-DSA-SHAKE-256s` | 5 | 32 | **64** | **128** | **29,792** | Small sig (CNSA 2.0 / ultra-conservative root) |
| `SLH-DSA-SHA2-256f` / `SLH-DSA-SHAKE-256f` | 5 | 32 | **64** | **128** | **49,856** | Fast signing |

*(Note: Public keys are **32–64 bytes** — the smallest of any NIST signature standard — making SLH-DSA exceptional for root CAs, trust anchors, and offline code signing where signature size of 8–30 KB is amortized across megabyte binaries or long-lived root certificates.)*

### 3.2 Stateful Hash-Based Signatures: LMS / HSS & XMSS / XMSS^MT (NIST SP 800-208)

- **Standards:** **NIST SP 800-208** (Oct 2020), **RFC 8391** (XMSS / $\text{XMSS}^{\text{MT}}$), **RFC 8554** (LMS / HSS).
- **Why Stateful Schemes Have Smaller Signatures (~2–5 KB) — and Catastrophic Failure Modes:**
  - Rather than using randomized FORS leaves across a $2^{64}$ space, LMS/HSS and XMSS/$\text{XMSS}^{\text{MT}}$ deterministically consume one-time signature (OTS: LM-OTS / WOTS+) leaf indices $0, 1, 2, \dots, 2^h - 1$ strictly in sequence.
  - **Total Private Key Collapse on Single Index Reuse:** Signing two distinct messages with the **exact same OTS index** leaks portions of the hash chains directly, enabling trivial forgery of arbitrary messages and total compromise of the root identity.
- **Operational Disaster Vectors in General Software/Cloud Environments:**
  1. **VM Snapshots & Hypervisor Rollbacks:** Reverting a VM from counter $N=500$ to a snapshot at $N=100$ silently double-signs indices $100 \dots 500$.
  2. **Backup Restore / DR Failover:** Restoring an HSM or signing database from a nightly backup rewinds the state counter.
  3. **Container / VM Cloning & Active-Active Load Balancing:** Two cloned replicas start at the same leaf counter and instantaneously destroy key security.
  4. **Crash Between Signing and Persistent Write:** Returning a signature before `fsync`/NVRAM commits the incremented counter causes reuse after power loss.
- **NIST SP 800-208 Mandate & Engineering Verdict:** SP 800-208 restricts LMS/XMSS to **dedicated hardware cryptographic modules** with non-exportable keys and strictly enforced monotonic hardware state advancement (primarily air-gapped firmware/root code signing). For **general-purpose cryptographic libraries, APIs, cloud services, and TLS**, **stateless SLH-DSA (FIPS 205)** is vastly safer and eliminates the entire state-management failure class.

---

## 4. NIST Additional Digital Signatures (Round 2 Oct 2024 → Round 3 May 2026)

To establish non-lattice digital signature diversity with smaller signatures than SLH-DSA, NIST ran an on-ramp competition: **40 Round 1 submissions → 14 Round 2 candidates (NIST IR 8528, Oct 2024) → 9 Round 3 candidates (NIST IR 8610, May 2026)**, followed by **HAWK's withdrawal in July 2026**, leaving **8 active Round 3 contenders** as of late 2026.

### Table 3: Complete Survey of All 14 NIST Round 2 Additional Signature Candidates (NIST Category 1)

| Candidate | Family / Paradigm | Underlying Assumption | Cat. 1 PK (B) | Cat. 1 Sig (B) | Status (Dec 2026) | Cryptanalytic Maturity & Key Tradeoffs |
| :--- | :--- | :--- | ---: | ---: | :--- | :--- |
| **UOV** | Multivariate (MQ) | Classic Unbalanced Oil & Vinegar | 278,432–412,160 *(PKC: 43,576–66,576)* | **96–128** | **Round 3** *(NIST IR 8610)* | Most conservative MQ baseline (25+ yr study); ultra-short sigs, very fast verify, huge uncompressed PKs. |
| **MAYO** | Multivariate (MQ) | Whipped Oil & Vinegar | 1,420 *(MAYO-1)* / 4,912 *(MAYO-2)* | **454** *(M-1)* / **186** *(M-2)* | **Round 3** | Compact PK & sig; **2025–2026 characteristic-2 wedge attack shaved ~30 bits** off Cat. 1 — under parameter revision. |
| **QR-UOV** | Multivariate (MQ) | Quotient-Ring UOV (odd char.) | ~12,000–24,000 | **157–200** | **Round 3** | Odd-characteristic field resisted char-2 wedge attacks; slower verify than plain UOV; solid mid-size PK/sig. |
| **SNOVA** | Multivariate (MQ) | Non-commutative Matrix-Ring UOV | 1,016 *(24_5_4)* / ~9,842 *(37_17_2)* | **248** / **124** | **Round 3** *(weakened)* | Hit hard in R2 by block-ring & wedge attacks (dropping some Cat. 1 models to ~94 bits); required odd-prime redesign. |
| **FAEST** | Symmetric / VOLEitH | AES one-wayness (QuickSilver VOLE-in-the-Head) | **32** | **4,506** *(128s v2.0)* / **5,924** *(128f v2.0)*† | **Round 3** | Zero algebraic structure (pure AES + hash); ~2× smaller than SLH-DSA-128s, tiny PK; conservative symmetric backup. |
| **MQOM** | MPCitH / TCitH (MQ) | Solving generic random MQ systems ($\mathbb{F}_{16}$) | **60** | **2,916** *(short)* / **3,280** *(fast)* | **Round 3** | Very strong generic MQ assumption (no hidden trapdoor); compact PK + 2.9–3.3 KB sigs. |
| **SDitH** | MPCitH / Code-Based | Generic Syndrome Decoding in the Head | **70** | **3,721** *(short)* / **4,914** *(fast)* | **Round 3** | Clean generic code-based assumption (no hidden Goppa/QC trapdoor); tiny PK, ~3.7–4.9 KB sigs. |
| **SQIsign** | Isogeny-Based | Supersingular Endomorphism Ring (Quaternion / 2D Isogenies) | **65** | **148** *(148–200)* | **Round 3** | **Smallest PK + Sig (213 B combined!)** of any PQC scheme. **SQIsign2D-West (ePrint 2024/760) & SQIsign2D-East (2024/771)** slashed signing/verification latency dramatically, though still slower and far younger mathematically than codes/hashes. |
| **HAWK** | Structured Lattice | Module Lattice Isomorphism Problem (modLIP) | 1,024 *(HAWK-512)* | **555** *(HAWK-512)* | **WITHDRAWN (Jul 29, 2026)** | Advanced to R3 in May 2026, then broken by **ePrint 2026/1593** (Galois involution halving SVP dimension to $n/2+1$). |
| **CROSS** | Code-Based (Zero-Knowledge) | Restricted Syndrome Decoding (R-SDP) | **77** | 12,432 *(small)* / 13,152 *(bal)* / 18,432 *(fast)* | **Eliminated** *(End of R2, May 2026)* | Fast signing/verify, tiny PK, but large 12–18 KB sigs and newer restricted-error assumption. |
| **LESS** | Code-Based (Group Action) | Linear Code Equivalence Problem (LEP) | 13,940–97,484 | 1,329–2,625 | **Eliminated** *(End of R2, May 2026)* | Flexible PK/sig tradeoff, but large PKs for small sigs; cut by NIST in IR 8610. |
| **Mirath** | MPCitH / MinRank | MinRank Problem (merger of MIRA & MiRitH) | 57 *(1b)* / 73 *(1a)* | 2,990–3,728 | **Eliminated** *(End of R2, May 2026)* | Competitive size (~3 KB), cut on performance/portfolio overlap with MQOM & SDitH. |
| **RYDE** | MPCitH / Rank-Code | Rank Syndrome Decoding (RSD) | **69** | ~3,000–5,900 | **Eliminated** *(End of R2, May 2026)* | Rank-metric MPCitH; eliminated due to performance tradeoffs & historical rank-metric cryptanalysis caution. |
| **PERK** | MPCitH / Linear Algebra | Permuted Kernel Problem (PKP) | ~240 *(unverified exact packed R2 tweak)* | ~8,030–8,400 | **Eliminated** *(End of R2, May 2026)* | Larger signatures (~8 KB) than competing MPCitH schemes (MQOM/SDitH/FAEST). |

*Notes:*  
† FAEST v3.0 refinements further reduced `FAEST-128s` to ~4,066 B; exact final Round 3 byte sizes for all 8 remaining Round 3 candidates should be re-checked against their official Round 3 submission packages once finalized.  
**Maturity Assessment:** Among Round 3 survivors, **FAEST**, **SDitH**, **MQOM**, and **UOV** carry the strongest structural conservatism (no fragile hidden algebraic trapdoors in the first three; 25+ years of unbroken cryptanalysis for plain UOV), whereas **SQIsign**, **MAYO**, and **SNOVA** remain high-reward/higher-cryptanalytic-risk frontiers requiring prolonged scrutiny before production deployment.

---

## 5. Landmark PQC Breaks (Essential Counterfactual Catalog)

Every architect designing post-quantum systems must internalize *how* seemingly mature PQC schemes actually break in practice. None of the breaks below required a quantum computer (except Soliloquy/CDPR); nearly all exploited **extra algebraic structure added for efficiency**.

### 5.1 SIDH / SIKE (July–August 2022) — Catastrophic Break in Minutes
- **Target:** NIST Round 4 alternate KEM **SIKE** (built on Supersingular Isogeny Diffie-Hellman, **SIDH**), prized for tiny ~330-byte public keys.
- **The Attackers & Papers:**
  - **Wouter Castryck & Thomas Decru** (July 30, 2022, **ePrint 2022/975**, *"An efficient key recovery attack on SIDH"*).
  - **Luciano Maino & Chloe Martindale** (Aug 2022, **ePrint 2022/1026**) — removed starting-curve restrictions.
  - **Damien Robert** (Aug 2022, **ePrint 2022/1038**) — generalized to deterministic polynomial time in all dimensions/parameters via 4D/8D abelian varieties.
- **Mathematical Mechanism:** Unlike standard isogeny path-finding, SIDH required parties to publish **auxiliary torsion-point images** $(\phi_A(P_B), \phi_A(Q_B))$ so the counterpart could complete the commutative square. Castryck and Decru applied **Ernst Kani's 1997 "glue-and-split" reducibility theorem** on products of elliptic curves (genus-2 abelian surfaces) to turn the secret isogeny + torsion points into a $(2,2)$-isogeny chain that splits into a product of elliptic curves *if and only if* a guessed secret bit is correct — recovering the entire secret key bit-by-bit.
- **Concrete Cost:** **SIKEp434 (NIST Level 1)** fell in **minutes to ~1 hour on a single laptop core** (eventually reduced to seconds with optimized C/Rust implementations). *Lesson:* Extra "helper information" leaked to enable Diffie-Hellman commutativity (auxiliary torsion points) can completely collapse an otherwise hard problem. (Crucially, **SQIsign** does *not* publish SIDH-style auxiliary torsion points for a secret isogeny, and instead relies on higher-dimensional Kani isogenies *constructively* for faster signing/verification!)

### 5.2 Rainbow (February 2022) — Broken Over a Weekend on a Laptop
- **Target:** **Rainbow**, one of NIST's **3 Round 3 digital signature finalists** (layered multi-stage Unbalanced Oil and Vinegar).
- **The Attacker & Paper:** **Ward Beullens** (**ePrint 2022/214**, CRYPTO 2022, *"Breaking Rainbow Takes a Weekend on a Laptop"*), building on his 2020 intersection and **rectangular MinRank** attacks.
- **Mathematical Mechanism:** Rainbow added a second Vinegar/Oil layer to shrink UOV's huge public keys. Beullens introduced the **"simple attack"** combining differential symmetry with **rectangular MinRank** conditions on submatrices of the public quadratic map to locate secret Oil subspace vectors directly via linear algebra / XL solvers.
- **Concrete Cost:** Full key recovery for Rainbow Level 1 took **~53 hours on a standard laptop** (slashing claimed 128-bit security to practical desktop breakage). *Lesson:* Layering/compressing a conservative trapdoor (plain UOV) destroys its security margin; plain single-layer UOV survived completely intact.

### 5.3 GeMSS / HFEv- (2020–2021) — MinRank Key Recovery
- **Target:** **GeMSS** (*Great Multivariate Short Signature*), NIST Round 3 alternate based on Hidden Field Equations with Minus and Vinegar modifiers (**HFEv-**).
- **The Attackers & Paper:** **Chengdong Tao, Albrecht Petzoldt, and Jintai Ding** (**ePrint 2020/1424**, CRYPTO 2021, *"Efficient Key Recovery for All HFE Signature Variants"*).
- **Mathematical Mechanism:** Exploited a new MinRank formulation showing that the Minus ($-$) and Vinegar ($v$) modifiers did **not** raise the rank/solving degree as assumed; key recovery succeeded well below claimed NIST Category 1/3/5 bit-security thresholds (practical breaks on GeMSS128 parameters in follow-up work).

### 5.4 LUOV (2019–2020) — Forgery in 210 Minutes
- **Target:** **LUOV** (*Lifted Unbalanced Oil and Vinegar*), NIST Round 2 candidate that lifted coefficients from $\mathbb{F}_2$ to an extension field $\mathbb{F}_{2^r}$ to drastically compress public keys.
- **The Attackers & Papers:** **Jintai Ding, Joshua Deaton, Kurt Schmidt, Vishakha, and Zheng Zhang** (**ePrint 2019/1490**, CRYPTO 2020, *"Cryptanalysis of The Lifted Unbalanced Oil Vinegar Signature Scheme"*) and follow-up **ePrint 2020/967** (*"The Nested Subset Differential Attack: A Practical Direct Attack Against LUOV which Forges a Signature within 210 Minutes"*).
- **Mathematical Mechanism:** Exploited the subfield structure ($\mathbb{F}_2 \subset \mathbb{F}_{2^r}$) of the lifted public map via nested subset differentials to linearize the system and forge signatures on NIST Level 1 parameters in **210 minutes** on standard hardware. *Lesson:* Subfield lifting in multivariate maps creates devastating algebraic shortcuts.

### 5.5 Rank-Metric KEMs: ROLLO & RQC (2020) — Algebraic Rank-Decoding Collapse
- **Target:** **ROLLO** and **RQC**, NIST Round 2 code-based KEMs operating over **rank-metric** (Gabidulin/LRPC) codes rather than Hamming-metric codes.
- **The Attackers & Paper:** **Magali Bardet, Maxime Bros, Daniel Cabarcas, Philippe Gaborit, Ray Perlner, Daniel Smith-Tone, Jean-Pierre Tillich, and Javier Verbel** (**ePrint 2020/328** / **arXiv:2002.08322**, ASIACRYPT 2020, *"Improvements of Algebraic Attacks for Solving the Rank Decoding and MinRank Problems"*).
- **Mathematical Mechanism:** Modeled Rank Decoding and MinRank via **maximal minors** (Support Minors / MaxMinors modeling), completely bypassing expensive generic Gröbner basis computations and reducing key/message recovery directly to sparse linear algebra. This slashed the concrete security of ROLLO and RQC parameters below NIST targets, causing both to be eliminated after Round 2 (while Hamming-metric Classic McEliece and HQC were untouched).

### 5.6 Soliloquy & Principal Ideal Lattices (2014–2016) — Quantum Polynomial-Time Ideal Break
- **Target:** **Soliloquy** (GCHQ internal cyclotomic lattice encryption proposal) and cryptosystems relying on the **Short Principal Ideal Problem (SPIP)** / **Short Generator Problem (SGP)** (including early GGH-style multilinear maps and some FHE schemes).
- **The Attackers & Papers:**
  - **Peter Campbell, Michael Groves, and Dan Shepherd** (GCHQ, 2014 ETSI Quantum-Safe Crypto Workshop, *"Soliloquy: A Cautionary Tale"*).
  - **Jean-François Biasse & Fang Song** (SODA 2016, *"Efficient quantum algorithms for computing class groups and solving the principal ideal problem in arbitrary degree number fields"*; extended full version **ePrint 2025/1797** / **arXiv:2510.02280**).
  - **Ronald Cramer, Léo Ducas, Chris Peikert, and Oded Regev (CDPR)** (**ePrint 2015/313**, EUROCRYPT 2016, *"Recovering Short Generators of Principal Ideals in Cyclotomic Rings"*).
- **Mathematical Mechanism (Two-Stage Quantum + Classical Break):**
  1. **Quantum PIP (Biasse-Song):** A quantum algorithm recovers *some* arbitrary generator $g'$ of the principal ideal $\langle g \rangle$ in quantum polynomial time by solving the Hidden Subgroup Problem for unit/class groups.
  2. **Classical Log-Unit Decoding (CDPR):** Because $g' = u \cdot g$ for an unknown cyclotomic unit $u$, taking complex logarithms reduces recovering $g$ to a **Bounded Distance Decoding (BDD) / CVP** instance in the **log-unit lattice**. CDPR proved analytically that in prime-power cyclotomic rings, the cyclotomic unit lattice has an exceptionally nice geometry allowing classical polynomial-time decoding of short generators.
- **Why ML-KEM / ML-DSA / FN-DSA Survive (So Far):** Module-LWE, Module-SIS, and NTRU do **not** reduce directly to recovering a short generator of a *single* principal ideal (they involve rank $\ge 2$ modules or non-principal / hidden-ratio problems). Nevertheless, Soliloquy/CDPR proves unequivocally that **cyclotomic algebraic structure admits quantum algorithms unavailable on generic lattices** — the primary motivation behind **FrodoKEM** (unstructured LWE) and **`sntrup761`** (non-cyclotomic trinomial).

### 5.7 HAWK (July 2026) — Galois Involution Dimension Halving (AI-Assisted Cryptanalysis)
- **Target:** **HAWK** (NIST Additional Signatures Round 3 lattice candidate based on the Module Lattice Isomorphism Problem, modLIP).
- **The Attackers & Paper:** **Zygimantas Straznickas & Stephen A. Weis** (Anthropic, **ePrint 2026/1593**, July 2026 — discovered with assistance from Claude, alongside independent analyses).
- **Mathematical Mechanism:** Exploited a nontrivial automorphism of HAWK's key lattice induced by the **Galois involution** over the cyclotomic ring, yielding an unconditional, deterministic polynomial-time reduction of HAWK-$n$ key recovery to SVP in **half the expected dimension** ($\approx n/2 + 1$).
- **Concrete Impact:** **HAWK-512** security plunged from ~150 bits to **~108 bits**; **HAWK-1024** dropped from ~288 bits to **~182 bits**; **HAWK-256** keys were practically recovered in hours on a single server. Restoring security margins would destroy HAWK's compact sizes, prompting the authors to **formally withdraw HAWK on July 29, 2026**. *Lesson:* Novel structured-lattice assumptions (even after surviving 2 full NIST rounds) remain acutely vulnerable to algebraic automorphism reductions — and AI-assisted mathematical discovery is accelerating cryptanalytic timelines.

---

## 6. Architectural Recommendations for CTQC

1. **Primary Operational Tier (High-Speed Standards):** `ML-KEM-768` / `ML-KEM-1024` (FIPS 203) + `ML-DSA-65` / `ML-DSA-87` (FIPS 204), paired with classical `X25519` / `Ed25519` during transition.
2. **Non-Lattice / Anti-Algebraic Hedge Tier:**
   - **Interactive KEM Backup:** **HQC-1 / HQC-3 / HQC-5** (NIST IR 8545, v5.1 constant-time RMRS decoder + $\text{SFO}^\not_m$) or **FrodoKEM-976 / 1344** (ISO/IEC 18033-2 Amd 2, zero ring structure).
   - **Static-Key / Ultra-Long-Term Confidentiality:** **Classic McEliece** (`mceliece6688128` / `mceliece8192128` — 45+ years unbroken, DFR = 0, tiny 208 B ciphertexts).
   - **Zero-Algebraic-Assumption Root Trust:** **SLH-DSA** (`SLH-DSA-SHAKE-128s` / `256s`, FIPS 205) for root CAs, software supply chain, and long-lived identity anchors; **never** use stateful LMS/XMSS outside dedicated hardware HSMs with non-exportable monotonic counters.
3. **Crypto-Agility Watchlist (2026–2028):** Track **FIPS 206 (FN-DSA)** for bandwidth-constrained verification (strictly constant-time signers only) and **NIST Round 3 Additional Signatures** (**FAEST**, **MQOM**, **SDitH**, **UOV**, **QR-UOV**, **SQIsign**) — explicitly treating novel algebraic traps (**MAYO**, **SNOVA**, **SQIsign**) as research-grade until Round 3 cryptanalysis concludes (~2028).

---

## Primary Open-Access PDFs & Books Catalog

All URLs below were verified via live web search against official NIST, IACR ePrint, arXiv, and algorithm specification portals.

### Official Standards & Government Reports (NIST)
- **FIPS 203 (ML-KEM Standard, Aug 2024):** `https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf`
- **FIPS 204 (ML-DSA Standard, Aug 2024):** `https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf`
- **FIPS 205 (SLH-DSA Standard, Aug 2024):** `https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf`
- **NIST SP 800-208 (Stateful Hash-Based Signatures — LMS/HSS & XMSS, Oct 2020):** `https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-208.pdf`
- **NIST IR 8528 (Additional Signatures Round 1 Status Report — 14 R2 Candidates, Oct 2024):** `https://nvlpubs.nist.gov/nistpubs/ir/2024/NIST.IR.8528.pdf`
- **NIST IR 8545 (Round 4 Status Report — HQC Selection & BIKE Non-Selection, Mar 2025):** `https://nvlpubs.nist.gov/nistpubs/ir/2025/NIST.IR.8545.pdf`
- **NIST IR 8610 (Additional Signatures Round 2 Status Report — 9 R3 Candidates, May 2026):** `https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8610.pdf`

### Algorithm Specifications (Official Direct PDFs)
- **Classic McEliece Specification (Round 4):** `https://classic.mceliece.org/mceliece-spec-20221023.pdf`
- **FrodoKEM Preliminary Standardization Proposal (ISO Track, Sep 2025):** `https://frodokem.org/files/FrodoKEM%20standard%20proposal%2020250929.pdf`
- **FrodoKEM Annex on Salted FO Updates (Apr 2023):** `https://frodokem.org/files/FrodoKEM-annex-20230418.pdf`
- **FrodoKEM Round 3 Specification (Jun 2021):** `https://frodokem.org/files/FrodoKEM-specification-20210604.pdf`
- **HQC Official Specification (v5.1):** `https://pqc-hqc.org/doc/hqc_specifications_v5.1.pdf`
- **FALCON / FN-DSA Specification:** `https://falcon-sign.info/falcon.pdf`
- **NTRU Prime (`sntrup761`) — Bernstein, Chuengsatiansup, Lange, van Vredendaal (ePrint 2016/461):** `https://eprint.iacr.org/2016/461.pdf`

### Foundational Monographs & Surveys
- **Chris Peikert — *A Decade of Lattice Cryptography* (Foundations & Trends Monograph, ePrint 2015/939):** `https://eprint.iacr.org/2015/939.pdf`
- **SQIsign2D-West — Basso et al. (ePrint 2024/760):** `https://eprint.iacr.org/2024/760.pdf`
- **SQIsign2D-East — Nakagawa & Onuki (ePrint 2024/771):** `https://eprint.iacr.org/2024/771.pdf`
- **Optimized 1D SQIsign Verification — Aardal et al. (ePrint 2024/1563):** `https://eprint.iacr.org/2024/1563.pdf`

### Landmark Cryptanalytic Break & Attack Papers (IACR ePrint / arXiv Direct PDFs)
- **Yilei Chen — *Quantum Algorithms for Lattice Problems* (with Step 9 Bug Addendum, Apr 2024, ePrint 2024/555):** `https://eprint.iacr.org/2024/555.pdf`
- **Castryck & Decru — *An Efficient Key Recovery Attack on SIDH* (Jul 2022, ePrint 2022/975):** `https://eprint.iacr.org/2022/975.pdf`
- **Maino & Martindale — *An Attack on SIDH with Arbitrary Starting Curve* (Aug 2022, ePrint 2022/1026):** `https://eprint.iacr.org/2022/1026.pdf`
- **Damien Robert — *Breaking SIDH in Polynomial Time* (Aug 2022, ePrint 2022/1038):** `https://eprint.iacr.org/2022/1038.pdf`
- **Ward Beullens — *Breaking Rainbow Takes a Weekend on a Laptop* (Feb 2022, ePrint 2022/214):** `https://eprint.iacr.org/2022/214.pdf`
- **Tao, Petzoldt & Ding — *Improved Key Recovery of the HFEv- Signature Scheme* / GeMSS (ePrint 2020/1424):** `https://eprint.iacr.org/2020/1424.pdf`
- **Ding et al. — *Cryptanalysis of The Lifted Unbalanced Oil Vinegar Signature Scheme* (ePrint 2019/1490):** `https://eprint.iacr.org/2019/1490.pdf`
- **Ding et al. — *The Nested Subset Differential Attack Against LUOV (210 Minutes)* (ePrint 2020/967):** `https://eprint.iacr.org/2020/967.pdf`
- **Bardet et al. — *Improvements of Algebraic Attacks for Solving the Rank Decoding and MinRank Problems* (ROLLO/RQC, ePrint 2020/328 / arXiv:2002.08322):** `https://eprint.iacr.org/2020/328.pdf` | `https://arxiv.org/pdf/2002.08322.pdf`
- **Cramer, Ducas, Peikert & Regev (CDPR) — *Recovering Short Generators of Principal Ideals in Cyclotomic Rings* (ePrint 2015/313):** `https://eprint.iacr.org/2015/313.pdf`
- **Biasse & Song — *An Efficient Quantum Algorithm for Computing $S$-Units and Its Applications* (Extended SODA 2016, ePrint 2025/1797 / arXiv:2510.02280):** `https://eprint.iacr.org/2025/1797.pdf` | `https://arxiv.org/pdf/2510.02280.pdf`
- **Guo, Johansson & Stankovski — *A Key Recovery Attack on MDPC with CCA Security Using Decoding Errors* (ePrint 2016/858):** `https://eprint.iacr.org/2016/858.pdf`
- **HQC Oracle-Based Attacks (ePrint 2025/1608):** `https://eprint.iacr.org/2025/1608.pdf`
- **HAWK Galois Involution Attack — Straznickas & Weis (Jul 2026, ePrint 2026/1593):** `https://eprint.iacr.org/2026/1593.pdf`
