# CTQC — Complete Research Corpus & OpenJM Memory Knowledge Base

> **Active OpenJM Memory Branch:** `ctai-post-quantum` (`project=openjm`)
> **Last Updated:** 2026-12-08 (Waves 1–4 Complete: Spec Core + High-Frequency Optimization Corpus)
> **Architecture Docs:** [CAPABILITY-MAP.md](../CAPABILITY-MAP.md) · [SPEC.md](../SPEC.md) · [ADR-001](../docs/decisions/ADR-001-dual-profiles-and-anti-monoculture.md) .. [ADR-005](../docs/decisions/ADR-005-wire-envelope-and-pq-protocol-layer.md)

---

## 1. Twelve Source-Verified Deep Research Dossiers (`research/notes/`)

| Pillar | Local File | OpenJM Document ID | Focus |
|---|---|---|---|
| **Pillar 1** | `research/notes/01-quantum-threat-landscape.md` | `doc-dd936466821c5d19` | Shor/Regev/Gidney 2025 (<1M noisy qubits RSA-2048), EUROCRYPT 2026 ECDLP (~1,193 logical), Grover/BHT/CNS/Q2 Simon, quantum sieving & QRAM realism, DHSP, QROM, 2024–2026 below-threshold QEC (Google Willow, IBM qLDPC, Quantinuum Helios Oct 2026, QuEra) |
| **Pillar 2** | `research/notes/02-nsa-cnsa2-critique-and-standards.md` | `doc-22544f58e8c04fff` | Forensic audit of NSA CNSA 2.0 (FAQ v2.2 Oct 2026 + Dec 2, 2026 PP-26-4956) vs NIST, BSI Germany (Oct 1, 2026 Classic McEliece advisory), ANSSI, UK NCSC, ISO/IEC 18033-2 Amd 2 (Jun 2026), and 10 superiority axes |
| **Pillar 3** | `research/notes/03-pqc-families-and-cryptanalysis.md` | `doc-8c05e68a4185b5f9` | Lattices (ML-KEM, ML-DSA, FrodoKEM, FN-DSA/FALCON, sntrup761), Code-Based (HQC v5.1, Classic McEliece + GIJS Aug 2026 distinguisher, BIKE), Hash-Based (SLH-DSA vs LMS/XMSS), NIST Additional Sigs Round 3 (May 2026 + HAWK Jul 29, 2026 break), Landmark PQC Breaks counterfactual catalog |
| **Pillar 4** | `research/notes/04-hybrid-combiners-and-pq-protocols.md` | `doc-ac84bff10dae6aea` | KEM combiners & binding security (X-Wing, Cremers CCS 2024, Schmieg non-MAL-BIND ML-KEM, GHP18 Split-Key), Composite Signatures (RFC 10073/10082), KEMTLS, Signal PQXDH + SPQR, Apple PQ3, Rosenpass, PQNoise, RFC 10024 TLS 1.3 ML-KEM, Committing AEADs (`HtE.UtC`/`CTX` + AEGIS FROB attack `ePrint 2023/1495`) |
| **Pillar 5** | `research/notes/05-side-channels-faults-and-formal-verification.md` | `doc-e946bad9c5a2bc27` | KyberSlash 1 & 2, Clang CVE-2024-37880, GoFetch Apple DMP (USENIX 2024), Hertzbleed (USENIX 2022), FALCON FPU/Gaussian leaks, Leaky McEliece, ML-DSA Rowhammer/DFA & SLH-DSA Grafting Trees, `libcrux`, Formosa/`libjade`, AWS-LC, `liboqs` warning |
| **Hidden Gems A** | `research/notes/06-hidden-gem-crypto-algorithms.md` | `doc-c9b3387e1ab5db6b` | Plantard 32-bit NTT, Harvey lazy-reduction butterfly, Shoup mul, Bernstein–Yang `safegcd`, `djbsort` & Sendrier $O(\omega^2)$ HQC weight sampling, `VPCLMULQDQ`/`PMULL` Karatsuba, 4x/8x batched Keccak, **`STROBE-256` transcripts**, $\mathbb{F}_{2^{16}}$ SPQR braiding, `PQ-TreeKEM`/`mKEM`, KH-PRF/LWE Updatable Encryption, Puncturable BFE, `RFC 9807` OPAQUE + `OCAKE`, **`Mithril` & `TRaccoon`/`Hermine` Threshold ML-DSA**, `FRI`/`DEEP-FRI`/`STIR`/`WHIR`, `Binius`, `Brakedown`, `VOLEitH` |
| **Hidden Gems B** | `research/notes/07-hidden-gem-implementation-and-verification.md` | `doc-e3d5412ce6bdccea` | `NIST SP 800-232` Ascon & `ISAP` leakage resilience, `PINI`/`HPC1-3` composable masking, prime-modulus masked B2A/A2B, `SpongePRNG` + Fast-Key-Erasure + `NIST SP 800-90C` Final Sept 2025, `CryptOpt` (PLDI 2023) & `SLOTHY`, `BINSEC/Rel` + **`BINSEC/Haunted`** (Spectre) + `ProSpeCT`, `hax`/`Verus`/`Creusot`/`Kani`, NTT algebraic residue fault checking & infective computation, constant-time samplers & `Mitaka` |
| **Pillar 8 (HFT)** | `research/notes/08-hft-protocol-amortization-and-sessions.md` | `doc-b880a2aa03fe541d` | High-frequency protocol amortization (`100k–1.6M+ msgs/s/core`): KEMTLS / KEMTLS-PDK, PQNoise, WireGuard + Rosenpass Oct 2026 background PQ PSK, Signal Double Ratchet Rev 4 / SPQR, Apple PQ3, mKEM, QUIC `RFC 9001 §6.6` limits, AWS ESDK Caching CMM, blinded RFC 9162 Merkle batch signing (`0x05`–`0x07` architectures) |
| **Pillar 9 (KEM)** | `research/notes/09-simd-pqc-kem-acceleration.md` | `doc-b28c3f7ac8355528` | SIMD & algorithmic KEM acceleration: eliminating per-decap KeyGen, `libcrux-sha3` `avx2::x4`/`neon::x2` FrodoKEM-1344 + ISO §9.4 3.45 MiB Matrix A cache (`16.44 ms → 0.55–0.70 ms`), HQC-256 `AVX-512+GFNI+FAFFT` (Jang Oct 2026, `0.174 ms`) + silent `no_std` secret-LUT audit catch, `MlKem1024KeyPairUnpacked`, Plantard NTT, X448 BMI2/IFMA & ENG25519 AVX-512 cold-start analysis |
| **Pillar 10 (Sig)** | `research/notes/10-high-speed-pq-signatures.md` | `doc-f5707d00682cf394` | High-speed PQ signatures: `NIST SP 800-230 IPD` (Apr 2026) limited SLH-DSA & hypertree caching, `SLasH-DSA` Rowhammer (Feb 2026), `HERO-Sign` (Dec 2025), double-VaS & `4× ExpandA` remediation, 4-way/8-way SIMD + multi-core XMSS/FORS (`144.6 ms → 2.0–4.5 ms`), `SLH-DSA-SHA2-256f` `SHA-NI`, Merkle batching (`340k–1.5M msgs/s`), delegate credentials, `FAEST-256f` watch |
| **Pillar 11 (AEAD)** | `research/notes/11-ultra-fast-aead-hash-and-drbg.md` | `doc-b8fc225ddab18d5d` | Ultra-fast AEAD, `CMT-4`, hashing & DRBG: eliminating 21-Keccak-perm & per-nonce OS-syscall bottlenecks (`CtaiFastDrbg` `20 ns`), `AeadSession` pre-keyed schedules, `RFC 9861` `TurboSHAKE256`/`KT256` (`4.5–6.5 GB/s` SW MRAE+`CMT-4`), `RFC 10032` `AEGIS-256X4 + CTX-384` (`0.16–0.23 µs`, `25–60+ GB/s`), `Derbez ToSC '24` FROB & `BLAKE3` 256-bit CV guardrails |
| **Pillar 12 (Sys)** | `research/notes/12-rust-systems-simd-ffi-zero-copy.md` | `doc-028beb592ca299b1` | Rust systems, zero-copy & FFI: Agner Fog 4 manuals (`1,005 pp`), `CryptOpt`, `BOLT`, `Breaking Bad` / `Fun with Flags` CT LLVM flags, `WASM-SIMD QUIC` (Kyoto Nov 2026), `JEP 454` `Linker.Option.critical(true)` & slab `Arena` (`4–15×` Java FFM; `20–100×` `inspectHeader`), `FatLTO`/`PGO`, `InOutBuf` zero-alloc (`-75–90%` allocs), C batch FFI & `ctqc-pyo3` |

---

## 2. Ingested Primary Corpus (`research/papers/`, `research/rfcs/`, `research/books/`)

### Authoritative Books & Monographs (`research/books/`)
1. **Dan Boneh & Victor Shoup**, *A Graduate Course in Applied Cryptography* (v0.6, 1,130 pp.) — **9 core chapters** natively ingested (`Ch. 8` Hashing, `Ch. 9` AEAD, `Ch. 12` CCA PKE/KEMs, `Ch. 13` Signatures, `Ch. 14` Hash-Based Signatures, `Ch. 19` Sigma Protocols, `Ch. 20` Zero-Knowledge, `Ch. 21` AKE, `Ch. 22` Threshold Cryptography).
2. **Steven Galbraith**, *Mathematics of Public Key Cryptography* (v2.0) — **4 lattice chapters** natively ingested (`Ch. 16` Lattices, `Ch. 17` Lattice Basis Reduction, `Ch. 18` SVP/CVP Algorithms, `Ch. 19` Coppersmith's Method).
3. **Victor Shoup**, *A Computational Introduction to Number Theory and Algebra* (v2, 598 pp.) — **3 polynomial/field chapters** natively ingested (`Ch. 16` Quotient Rings, `Ch. 17` Fast Polynomial Arithmetic / FFT / Reed–Solomon, `Ch. 19–20` Finite Fields & Algorithms).
4. **Chris Peikert**, *A Decade of Lattice Cryptography* (90 pp., Parts 1 & 2 fully ingested).
5. **Nigel Smart**, *Cryptography: An Introduction* (3rd Ed., 436 pp.) — implementation/security & provable security sections sliced and ingested.

### NIST Standards & Official Agency Reports (20+ Documents / Split Parts)
- `FIPS 197-upd1` (AES), `FIPS 202` (SHA-3), `FIPS 203` (ML-KEM), `FIPS 204` (ML-DSA), `FIPS 205` (SLH-DSA)
- `SP 800-38D` (GCM), `SP 800-56Cr2` (KDF), `SP 800-90Ar1` (DRBG Parts 1–2), `SP 800-90B` (Entropy Sources Parts 1–2), **`SP 800-90C` (RBG Final Sept 2025 Parts 1–3)**, `SP 800-108r1-upd1` (PRF KDF), `SP 800-185` (KMAC/cSHAKE), `SP 800-208` (LMS/XMSS), `SP 800-227` (KEM Recommendations), **`SP 800-232` (Ascon Final Aug 2025)**
- `IR 8528` (Add. Sigs R2), `IR 8545` (R4 HQC), `IR 8547` (IPD + Final Oct 2026 PQC Transition), `IR 8610` (May 2026 Add. Sigs R3)

### IETF RFCs & Drafts (`research/rfcs/` — 16 Documents)
- `RFC 5869` (HKDF), `RFC 7696` (Crypto Agility), `RFC 7748` (X25519/X448), `RFC 8032` (Ed25519/Ed448), `RFC 8391` (XMSS), `RFC 8439` (ChaCha20-Poly1305), `RFC 8452` (AES-GCM-SIV), `RFC 8554` (LMS), `RFC 9180` (HPKE), `RFC 9420` (MLS), `RFC 9807` (OPAQUE aPAKE), `RFC 10024` (TLS 1.3 Hybrid ML-KEM, Aug 2026), `RFC 10032` (AEGIS, Sept 2026), `RFC 10073` & `RFC 10082` (Composite ML-DSA X.509/CMS, Nov 2026), **`draft-connolly-cfrg-xwing-kem-11`**.

### Official PQC Algorithm Specifications (10 Documents / Split Parts)
- `HQC v5.1`, `FrodoKEM` + Annex, `Classic McEliece`, `FALCON`, `MAYO`, `SQIsign v2.0` (Parts 1–2), `FAEST v2.0` (Parts 1–2), `Deoxys-II`, `BLAKE3`, `Rosenpass`.

### Peer-Reviewed Quantum, Cryptanalysis, Hidden-Gem & Formal Verification Papers (35+ PDFs)
- **Quantum Factoring / ECDLP / Hardware:** Shor 1995, Grover 1996, Zalka, BHT, Grassl AES, Roetteler, Kaplan Q2 Simon, Kirshanova Q-ISD, Kuperberg DHSP (2003, 2011), Regev (2003, 2023), Gidney–Ekerå 2019, Ragavan–Vaikuntanathan, Litinski ECDLP, Gidney Yoked Codes / Magic State Cultivation / **May 2025 RSA-2048 <1M qubits**, Ruiz Cat-Qubits, Bardet MinRank, Biasse–Song PIP, Jaques–Rattew QRAM Critique, IBM qLDPC, Google Willow, Quantinuum H2 & **Helios (Oct 2026)**.
- **Hidden-Gem Implementation, Side-Channel & Verification:** Harvey 2014 NTT Lazy Reduction, Robert–Véron `VPCLMULQDQ` HQC, DEEP-FRI, Keccak `SpongePRNG`, **GoFetch (USENIX 2024)**, **Hertzbleed (USENIX 2022)**, **Signal PQXDH (USENIX 2024)**, **`CryptOpt` (PLDI 2023)**, **`BINSEC/Rel` (S&P 2020)**, **`BINSEC/Haunted` (NDSS 2021)**, **`ProSpeCT` (USENIX 2023)**, **`Verus` (OOPSLA 2023)**, **`AWS Kani` (`arXiv:2607.01504`)**.

### Wave 4 High-Frequency Optimization Corpus (`research/papers/perf/` — 63 Primary Sources, 83 OpenJM Targets, 2,789 Chunks, 2,337 Pages)
- **Protocol Amortization (`p08/`, 12 PDFs + 9 RFCs/Specs):** `KEMTLS` (CCS '20), `KEMTLS-PDK` (ESORICS '21), `PQNoise` (CCS '22), `Noise Rev 34`, `WireGuard` (NDSS '17), `PQ-WireGuard` (S&P '21), `Rosenpass` (Oct 2026), `Signal Double Ratchet Rev 4 / SPQR` (Nov 2025), `NIST PQC 2025 Signal SPQR`, `Apple PQ3` (Stebila '24 + USENIX '25 Tamarin), `mKEM`, `RFC 9001` (QUIC), `RFC 9180` (HPKE), `RFC 8452`, `RFC 6962` & `RFC 9162` (CT Merkle), `RFC 4082` (TESLA), `draft-ietf-tls-batch-signing-00`, `draft-ietf-plants-merkle-tree-certs-09`, `AWS ESDK Caching CMM`.
- **SIMD PQC KEMs (`p09/`, 10 PDFs):** `Bos CCS '16 FrodoKEM`, `ISO/IEC 18033-2:2026 FrodoKEM`, `Li 2026 FPGA Frodo`, `Jang Oct 2026 HQC AVX-512+GFNI+FAFFT`, `Schöffel 2025 HQC CT Sampling`, `Dumas–Grenet In-Place Karatsuba`, `Zheng 2024 ML-KEM AVX-512`, `Huang 2024 Enlarged Plantard`, `Zhang USENIX '24 ENG25519 AVX-512IFMA`, `Banerjee 2025 Curve25519/448`.
- **High-Speed PQ Signatures (`p10/`, 10 PDFs):** `NIST SP 800-230 IPD` (Apr 2026 limited SLH-DSA & hypertree caching), `SPHINCS+ v3.1`, `HERO-Sign` (Dec 2025 GPU/16T), `Dilithium v3.1`, `Zheng AVX-512 ML-DSA-87`, `SLasH-DSA` (Feb 2026 Rowhammer), `Islam Dilithium Rowhammer`, `Ahmadi NTT Fault Detection`, `Chopra–Rathi` (Apr 2026 Merkle Tree Certs), `Delgado` (May 2026 PQC TLS Hierarchies).
- **Ultra-Fast AEAD, Committing Ciphers & Hashing (`p11/`, 10 PDFs):** `RFC 10032` (AEGIS Sep 2026), `RFC 9861` (TurboSHAKE/KangarooTwelve Oct 2025), `Keccak TurboSHAKE / KangarooTwelve / Duplexing Sponge`, `Albertini USENIX '22 Key Commitment`, `Derbez ToSC '24 AEGIS FROB & Rocca-S`, `Naito–Sasaki–Sugawara ToSC '25 FFF CMT-4 & ToSC '23 Ascon CMT`, `Sakamoto ToSC '21 Rocca`.
- **Systems, Microarchitecture, Compilers, Java FFM & WASM SIMD (`p12/` + `split/`, 10 PDFs + 2 Official Extracts):** **Agner Fog** (*Optimizing C++* 182 pp, *Microarchitecture* 278 pp, *Instruction Tables* 485 pp, *Calling Conventions* 60 pp — `1,005 pp` split into clean 60-page parts), `CryptOpt` (PLDI '23), `BOLT` (CGO '19), `Breaking Bad` (ETH), `Fun with Flags` (Inria 2025), `Decompiling CT` (MPI-SP 2025), `WASM-SIMD QUIC` (Kyoto Nov 2026), `OpenJDK JEP 454`, and `The Rust Performance Book` extracts.

---

## 3. OpenJM Memory Cognitive Graph (`branch=ctai-post-quantum`)

- **Master Goal & Plans:** `goal-ctai-pqc-surpass-cnsa2`, `plan-ctai-pqc-architecture-rev02`, **`plan-ctqc-high-frequency-optimization-v03`**
- **12 Pillar & Optimization `RESEARCH` Syntheses:** `research-p1` .. `research-p7`, **`research-p8-hft-protocol-amortization`** .. **`research-p12-rust-systems-simd-ffi`**
- **Atomic `CLAIM`s, 15 Executable `COUNTERFACTUAL` Guardrails** (including 4 new Wave 4 perf/CT guardrails: `cf-hqc-kem-no-std-secret-lut`, `cf-blake3-siv-256b-cv-cmt4`, `cf-rocca-s-equiv-keys-and-aegis-frob`, `cf-quic-aes-gcm-8s-limit-and-avx512-warmup`), `PLAYBOOK`s, `WATCH` triggers, and `CHECKPOINT`s (`rev 356`).
