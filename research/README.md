# CTQC — Complete Research Corpus & OpenJM Memory Knowledge Base

> **Active OpenJM Memory Branch:** `ctai-post-quantum` (`project=openjm`)
> **Last Updated:** 2026-12-07 (Waves 1–3 Complete + Adversarially Reviewed Spec Rev 0.2)
> **Architecture Docs:** [CAPABILITY-MAP.md](../CAPABILITY-MAP.md) · [SPEC.md](../SPEC.md) · [ADR-001](../docs/decisions/ADR-001-dual-profiles-and-anti-monoculture.md) .. [ADR-005](../docs/decisions/ADR-005-wire-envelope-and-pq-protocol-layer.md)

---

## 1. Seven Source-Verified Deep Research Dossiers (`research/notes/`)

| Pillar | Local File | OpenJM Document ID | Focus |
|---|---|---|---|
| **Pillar 1** | `research/notes/01-quantum-threat-landscape.md` | `doc-dd936466821c5d19` | Shor/Regev/Gidney 2025 (<1M noisy qubits RSA-2048), EUROCRYPT 2026 ECDLP (~1,193 logical), Grover/BHT/CNS/Q2 Simon, quantum sieving & QRAM realism, DHSP, QROM, 2024–2026 below-threshold QEC (Google Willow, IBM qLDPC, Quantinuum Helios Oct 2026, QuEra) |
| **Pillar 2** | `research/notes/02-nsa-cnsa2-critique-and-standards.md` | `doc-22544f58e8c04fff` | Forensic audit of NSA CNSA 2.0 (FAQ v2.2 Oct 2026 + Dec 2, 2026 PP-26-4956) vs NIST, BSI Germany (Oct 1, 2026 Classic McEliece advisory), ANSSI, UK NCSC, ISO/IEC 18033-2 Amd 2 (Jun 2026), and 10 superiority axes |
| **Pillar 3** | `research/notes/03-pqc-families-and-cryptanalysis.md` | `doc-8c05e68a4185b5f9` | Lattices (ML-KEM, ML-DSA, FrodoKEM, FN-DSA/FALCON, sntrup761), Code-Based (HQC v5.1, Classic McEliece + GIJS Aug 2026 distinguisher, BIKE), Hash-Based (SLH-DSA vs LMS/XMSS), NIST Additional Sigs Round 3 (May 2026 + HAWK Jul 29, 2026 break), Landmark PQC Breaks counterfactual catalog |
| **Pillar 4** | `research/notes/04-hybrid-combiners-and-pq-protocols.md` | `doc-ac84bff10dae6aea` | KEM combiners & binding security (X-Wing, Cremers CCS 2024, Schmieg non-MAL-BIND ML-KEM, GHP18 Split-Key), Composite Signatures (RFC 10073/10082), KEMTLS, Signal PQXDH + SPQR, Apple PQ3, Rosenpass, PQNoise, RFC 10024 TLS 1.3 ML-KEM, Committing AEADs (`HtE.UtC`/`CTX` + AEGIS FROB attack `ePrint 2023/1495`) |
| **Pillar 5** | `research/notes/05-side-channels-faults-and-formal-verification.md` | `doc-e946bad9c5a2bc27` | KyberSlash 1 & 2, Clang CVE-2024-37880, GoFetch Apple DMP (USENIX 2024), Hertzbleed (USENIX 2022), FALCON FPU/Gaussian leaks, Leaky McEliece, ML-DSA Rowhammer/DFA & SLH-DSA Grafting Trees, `libcrux`, Formosa/`libjade`, AWS-LC, `liboqs` warning |
| **Hidden Gems A** | `research/notes/06-hidden-gem-crypto-algorithms.md` | `doc-c9b3387e1ab5db6b` | Plantard 32-bit NTT, Harvey lazy-reduction butterfly, Shoup mul, Bernstein–Yang `safegcd`, `djbsort` & Sendrier $O(\omega^2)$ HQC weight sampling, `VPCLMULQDQ`/`PMULL` Karatsuba, 4x/8x batched Keccak, **`STROBE-256` transcripts**, $\mathbb{F}_{2^{16}}$ SPQR braiding, `PQ-TreeKEM`/`mKEM`, KH-PRF/LWE Updatable Encryption, Puncturable BFE, `RFC 9807` OPAQUE + `OCAKE`, **`Mithril` & `TRaccoon`/`Hermine` Threshold ML-DSA**, `FRI`/`DEEP-FRI`/`STIR`/`WHIR`, `Binius`, `Brakedown`, `VOLEitH` |
| **Hidden Gems B** | `research/notes/07-hidden-gem-implementation-and-verification.md` | `doc-e3d5412ce6bdccea` | `NIST SP 800-232` Ascon & `ISAP` leakage resilience, `PINI`/`HPC1-3` composable masking, prime-modulus masked B2A/A2B, `SpongePRNG` + Fast-Key-Erasure + `NIST SP 800-90C` Final Sept 2025, `CryptOpt` (PLDI 2023) & `SLOTHY`, `BINSEC/Rel` + **`BINSEC/Haunted`** (Spectre) + `ProSpeCT`, `hax`/`Verus`/`Creusot`/`Kani`, NTT algebraic residue fault checking & infective computation, constant-time samplers & `Mitaka` |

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

---

## 3. OpenJM Memory Cognitive Graph (`branch=ctai-post-quantum`)

- **Master Goal & Plan:** `goal-ctai-pqc-surpass-cnsa2`, `plan-ctai-pqc-architecture-rev02`
- **7 Pillar & Hidden-Gem `RESEARCH` Syntheses:** `research-p1` .. `research-p7`
- **9 Atomic `CLAIM`s**, **11 Executable `COUNTERFACTUAL` World-Model Guardrails** (including 3 newly minted from fresh-context adversarial review!), **3 `PLAYBOOK`s**, **3 Prospective `WATCH` Triggers**, **RAPTOR L1 Summaries + A-MEM Cross-Links**, and **Master Checkpoint** `checkpoint-ctai-pqc-spec-rev02-and-hidden-gems-20261207`.
