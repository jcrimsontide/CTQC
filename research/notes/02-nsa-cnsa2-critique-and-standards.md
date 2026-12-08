# Forensic Audit: NSA CNSA 2.0, Global PQC Standards (2024–2026), and Architectural Blueprint to Surpass CNSA 2.0

**Project:** CTQC (Pillar 2 Research Dossier)  
**Audit Date:** December 7, 2026  
**Verification Methodology:** Source-driven verification against official NSA (`media.defense.gov`), NIST (`csrc.nist.gov` / `nvlpubs.nist.gov`), BSI (`bsi.bund.de`), ANSSI (`cyber.gouv.fr`), UK NCSC (`ncsc.gov.uk`), EU Commission / ENISA (`europa.eu`), ISO/IEC, IETF, and IACR Cryptology ePrint primary publications. Unverified items are explicitly flagged.

---

## Executive Verdict

NSA's **Commercial National Security Algorithm Suite 2.0 (CNSA 2.0)** is a **compliance-optimized minimum baseline for U.S. National Security Systems (NSS)**—not a maximum-assurance cryptographic architecture. While CNSA 2.0 deserves credit for mandating NIST Security Category 5 parameters (`ML-KEM-1024`, `ML-DSA-87`, `AES-256`, `SHA-384/512`) and enforcing hard procurement cutoffs (`January 1, 2027` for new NSS acquisitions; `2030/2031/2033` operational cutoffs), its rigid minimalism introduces **correlated failure modes** that European agencies (BSI, ANSSI, EU NIS Cooperation Group), the UK NCSC, ISO/IEC, and independent cryptographers actively reject:

1. **Correlated Module-Lattice Monoculture:** Both general key establishment (`ML-KEM-1024`) and general signatures (`ML-DSA-87`) rest on structured Module-LWE/Module-SIS lattices over cyclotomic rings.
2. **Anti-Hybrid Posture:** CNSA 2.0 does not require classical+PQC hybridization and discourages generic hybrids as unnecessary complexity—directly contradicting BSI and ANSSI mandates.
3. **Stateful Hash-Based Code Signing Hazard:** CNSA 2.0 excludes stateless `SLH-DSA` (FIPS 205) for NSS and relies on stateful `LMS`/`XMSS` (SP 800-208) for software/firmware signing, where any state-counter rollback or VM snapshot reuse causes catastrophic key compromise.
4. **Fragile Symmetric & Protocol Surface:** CNSA 2.0 mandates legacy `AES-256` modes (e.g., GCM, CBC+HMAC) without nonce-misuse resistance or key-commitment, bans general-purpose `SHA-3`/XOFs, omits protocol-level PQ forward secrecy/post-compromise security, and specifies zero formal-verification, constant-time, or memory-safety requirements.

The **July–December 2026 empirical shockwave** decisively validated these critiques:
- **July 29, 2026:** Round 3 NIST Additional Signature candidate **HAWK** was withdrawn after AI-assisted cryptanalysis uncovered a nontrivial Galois automorphism flaw in its cyclotomic lattice structure halving its security margin.
- **August 2026:** **GIJS (`ePrint 2026/1630`)** published the first classical provable quasipolynomial-time distinguisher for binary Goppa codes in **Classic McEliece**, triggering a **BSI advisory on October 1, 2026** halting new Classic McEliece deployments—just four months after **ISO/IEC 18033-2:2006/Amd 2:2026 (June 2026)** standardized it. BSI noted that *existing hybrid deployments remained safe* under their classical component.
- **November 30 – December 3, 2026:** Frontier AI-discovered cryptanalysis—including Anthropic's theoretical quasi-polynomial quantum algorithm on structured module/ring lattices (impractical at >$2^{1000}$ quantum ops on ML-KEM/ML-DSA, confirmed non-threatening by UK NCSC CTO Ollie Whitehouse) and separate responsible disclosures to the U.S. CIRG affecting legacy classical crypto—prompted **NSA Advisory PP-26-4956 (December 2, 2026)** urging immediate PQC acceleration and a **NIST statement (December 3, 2026)** signaling tighter classical deprecation dates.

**Strategic Conclusion for CTQC:** A next-generation library must remain **CNSA 2.0–interoperable** (for federal/defense procurement) while **provably surpassing CNSA 2.0** across cryptographic diversity, provably binding classical+PQC and PQC+PQC combiners, stateless hash-based signatures, nonce-misuse-resistant key-committing AEAD, PQ ratcheting/KEMTLS, formally verified constant-time Rust/Jasmin/F* cores, downgrade-proof crypto-agile envelopes, PQ-PAKE, threshold PQ signatures, and multi-primitive CSPRNG hardening.

---

## 1. Exact NSA CNSA 2.0 Specification, Evolution & Timelines

### 1.1 Authoritative Publication Lineage (2022–2026)

| Document | ID / Version | Release Date | Role & Scope |
| :--- | :--- | :--- | :--- |
| *Announcing the Commercial National Security Algorithm Suite 2.0 (CNSA 2.0)* | `CSA_CNSA_2.0_ALGORITHMS_.PDF` | Sept 7, 2022 | Baseline algorithm selection & category transition timeline for NSS. |
| *CNSA 2.0 and Quantum Computing Frequently Asked Questions* | `CSI_CNSA_2.0_FAQ_.PDF` (v1.x → v2.0 Apr 2024 → v2.1 Dec 2024 `PP-24-4014` → **v2.2 Oct 2026**) | Sept 2022 – Oct 2026 | Clarifies FIPS 203/204 alignment, hybrid stance, explicit algorithm exclusions, SP 800-208 parameters, and CNSSP 15 dates. |
| *Committee on National Security Systems Policy No. 15* | **CNSSP 15** (updated post-NSM-10 & FIPS 203/204) | 2024–2026 | Operational U.S. NSS policy mandate embedding CNSA 2.0, revoking legacy multi-year waivers, and enforcing acquisition/phase-out cutoffs. |
| *Immediate Actions to Push Toward Post-Quantum* | **PP-26-4956** (Ver. 1.0, `CSA_Immediate_Actions_Push_Toward_PQC.PDF`) | Dec 2, 2026 | Urgent NSA advisory (with joint NSA/CISA/ONCD statement) directing immediate NSS PQC acceleration after frontier AI disclosures to CIRG. |

### 1.2 Exact CNSA 2.0 Approved Algorithm Suite

CNSA 2.0 enforces a uniform **256-bit classical / NIST Security Category 5** target across all classification levels (eliminating CNSA 1.0's tiered key sizes), with a narrow exception for SP 800-208 truncated SHA-256/192 code signing:

| Cryptographic Function | CNSA 2.0 Approved Algorithm | Underlying Standard | Exact Parameter / Key Sizes | Operational Notes (FAQ v2.1 / v2.2) |
| :--- | :--- | :--- | :--- | :--- |
| **Symmetric Encryption** | **AES-256** | FIPS 197 (modes e.g., GCM, CBC+HMAC) | 256-bit key | Strictly AES-256; AES-128/192 excluded. |
| **Cryptographic Hashing** | **SHA-384** or **SHA-512** | FIPS 180-4 | 384-bit / 512-bit digest | General-purpose hashing strictly SHA-2 family. |
| **Key Establishment (KEM)** | **ML-KEM-1024** | FIPS 203 (Aug 2024) | `pk`: 1,568 B · `sk`: 3,168 B · `ct`: 1,568 B · `ss`: 32 B | Replaces ECDH P-384, DH-3072, RSA key transport. |
| **General Digital Signatures** | **ML-DSA-87** | FIPS 204 (Aug 2024) | `pk`: 2,592 B · `sk`: 4,896 B · `sig`: 4,627 B | Replaces ECDSA P-384 and RSA-3072+ signatures; also usable for software/firmware signing. |
| **Software & Firmware Signing** | **LMS** or **XMSS** (stateful hash-based) | NIST SP 800-208 | All SP 800-208 parameter sets approved; **LMS with SHA-256/192** explicitly recommended as preferred | Single-tree focus; FAQ warns against multi-tree (`HSS` / `XMSS^MT`) operational complexity and mandates strict hardware state protection. |

### 1.3 Exact NSS Transition & CNSSP 15 Enforcement Timelines

#### A. Category-Specific Product Roadmap (NSA CNSA 2.0 Advisory)

| Asset / Technology Category | Support & Prefer CNSA 2.0 By | Exclusive Use of CNSA 2.0 By | Rationale / Driver |
| :--- | :---: | :---: | :--- |
| **Software & Firmware Signing** | **2025** | **2030** | Urgent protection of long-lived roots of trust & supply chains via SP 800-208 LMS/XMSS or ML-DSA-87. |
| **Web Browsers, Web Servers & Cloud Services** | **2025** | **2033** | Rapid TLS/cloud exposure mitigation while allowing full PKI/enterprise rollover. |
| **Traditional Networking Equipment (VPNs, Routers)** | **2026** | **2030** | Aggressive cutoff due to bulk transit exposure to Harvest-Now-Decrypt-Later (HNDL) collection. |
| **Operating Systems** | **2027** | **2033** | Core OS crypto providers, TLS/PKI stacks, kernel signing. |
| **Niche Equipment (Constrained Devices, Large PKIs)** | **2030** | **2033** | Accommodates constrained memory/bandwidth and large-scale PKI re-issuance. |
| **Custom Applications & Legacy Equipment** | — | **Update or Replace by 2033** | Hard sunset of non-upgradable classical systems. |

#### B. Overarching CNSSP 15 & Federal Enforcement Cutoffs

| Date | Binding Mandate | Authority |
| :--- | :--- | :--- |
| **January 1, 2027** | All **new NSS acquisitions** must be CNSA 2.0 compliant by default; phase-out of quantum-vulnerable roots of trust in new products. | CNSSP 15 / CNSA 2.0 FAQ v2.2 |
| **Late 2027** | NIAP begins archiving Common Criteria certificates for partially quantum-resistant or quantum-vulnerable products. | NSA FAQ v2.2 / NIAP |
| **December 31, 2030** | Mandatory phase-out of legacy NSS equipment/services unable to support CNSA 2.0 (absent explicit waivers); federal high-value asset KEM deadline. | CNSSP 15 / EO 14412 / NIST IR 8547 |
| **December 31, 2031** | CNSA 2.0 algorithms **fully mandated for active operational use** across NSS; federal high-value asset signature deadline. | CNSSP 15 / EO 14412 / NIST IR 8547 |
| **2033 / 2035** | Complete exclusive CNSA 2.0 across all NSS categories (2033); overarching U.S. government NSM-10 / NIST IR 8547 disallowance of classical public-key crypto (2035). | NSA CNSA 2.0 / NSM-10 / NIST IR 8547 |

### 1.4 What NSA CNSA 2.0 Explicitly Omits, Restricts, or Discourages

1. **Hybrid / Composite Classical+PQC Schemes (Discouraged / Not Required):**
   - The NSA FAQ explicitly states NSA **"has full confidence in CNSA 2.0 algorithms"** and **will not require** NSS developers to use hybrid-certified products for security assurance.
   - NSA warns that hybrids introduce extra code complexity, protocol negotiation overhead, error-handling failure modes, and testing/validation burdens.
   - Hybrids are tolerated *only* for interoperability, product availability, or protocol constraints (e.g., IKEv2 fragmentation with large `ML-KEM-1024` payloads), and *only* when following an NSA-approved SDO construction validated under NIAP Protection Profiles—generic "hybrid" wrapping is explicitly deemed non-compliant.
2. **SLH-DSA / SPHINCS+ (FIPS 205) — Explicitly Excluded:**
   - Despite NIST standardization, NSA's FAQ states `SLH-DSA` is **not part of CNSA 2.0 and is not approved for any use in NSS**, citing large signature sizes (up to 49,856 B for Category 5 `-f`) and operational pragmatism.
3. **FN-DSA / FALCON (Draft FIPS 206) — Explicitly Excluded:**
   - NSA explicitly opposes adding `FN-DSA`, stating it agrees with prioritizing `ML-DSA` because `FN-DSA` is more susceptible to implementation errors (complex floating-point FFT and discrete Gaussian sampling) that can leak keys. NSA does not anticipate adding `FN-DSA` to CNSA 2.0.
4. **Code-Based & Unstructured-Lattice KEMs (`HQC`, `Classic McEliece`, `FrodoKEM`) — Omitted:**
   - None of NIST's code-based backup (`HQC`, selected March 2025) or ISO/European conservative KEMs (`FrodoKEM`, `Classic McEliece`) are included in CNSA 2.0.
5. **SHA-3 / SHAKE (FIPS 202) — Strictly Restricted:**
   - Prohibited as a general-purpose hash in CNSA 2.0. The FAQ grants a narrow carve-out allowing `SHA3-384` or `SHA3-512` *only* for internal hardware integrity functions (e.g., vendor-discretionary boot-up checks) or where internally invoked by FIPS 203/204 specifications.
6. **Modern Non-AES Symmetric Primitives & Hardened AEADs (`ChaCha20-Poly1305`, `XChaCha20-Poly1305`, `AES-GCM-SIV`, Key-Committing AEAD, `BLAKE3`) — Omitted:**
   - Symmetric encryption is restricted strictly to `AES-256` (standard NIST modes such as GCM or CBC+HMAC), omitting misuse-resistant and key-committing AEAD designs.

---

## 2. NIST Post-Quantum Cryptography Standards Landscape (Through December 2026)

### 2.1 Complete Standards Status Matrix

| Publication | Algorithm / Scope | Status (as of Dec 2026) | Key Dates | Mathematical Family |
| :--- | :--- | :--- | :--- | :--- |
| **FIPS 203** | **ML-KEM** (CRYSTALS-Kyber) | **Final Standard** | Finalized Aug 13, 2024 | Module-LWE (structured lattice) |
| **FIPS 204** | **ML-DSA** (CRYSTALS-Dilithium) | **Final Standard** | Finalized Aug 13, 2024 | Module-LWE / Module-SIS (structured lattice) |
| **FIPS 205** | **SLH-DSA** (SPHINCS+) | **Final Standard** | Finalized Aug 13, 2024 | Stateless Hash-Based (SHA-2 / SHAKE) |
| **FIPS 206** | **FN-DSA** (FALCON) | **Draft / In Development** | Target final late 2026 / 2027 | NTRU-Lattice + FFT Gaussian Sampling |
| **FIPS 207** *(slated)* | **HQC** (Hamming Quasi-Cyclic) | **Selected → Draft Standard** | Selected Mar 11, 2025 (NIST IR 8545); draft target 2026, final ~2027 | Code-Based (Quasi-Cyclic Syndrome Decoding) |
| **NIST SP 800-208** | **LMS/HSS & XMSS/XMSS^MT** | **Final Standard** | Oct 2020 | Stateful Hash-Based Signatures |
| **NIST SP 800-227** | **Recommendations for KEMs** | **Final Standard** | Draft Jan 2025; **Final Sept 18, 2025** | KEM operational rules + Hybrid KEM combiners |
| **NIST IR 8545** | **Round 4 PQC Status Report** | **Final Report** | **March 2025** | Selected HQC; declined Classic McEliece & BIKE; SIKE broken |
| **NIST IR 8547** | **Transition to PQC Standards** | **Final Report** | Draft Nov 2024; **Final Oct 27, 2026** | Deprecate RSA/ECDSA/EdDSA/DH/ECDH after **2030**; disallow after **2035** (EO 14412 / OMB M-26-15) |
| **NIST IR 8610** | **Additional Signatures Round 2 Report** | **Final Report** | **May 2026** | Advanced 9 of 14 candidates to Round 3 (8 remain after July 2026 HAWK withdrawal) |
| **NIST IR 8214C** | **First Call for Multi-Party Threshold Schemes** | **Final Call / Active Program** | 2023–2026 ongoing | Multi-party threshold cryptography (including threshold ML-DSA) |

### 2.2 Verified Byte-Level Parameter Specifications

#### A. Key Encapsulation Mechanisms (KEMs)

| Algorithm & Standard | Parameter Set | NIST Cat. | Public Key (B) | Secret Key (B) | Ciphertext (B) | Assumption / Notes |
| :--- | :--- | :---: | ---: | ---: | ---: | :--- |
| **ML-KEM** (FIPS 203) | `ML-KEM-512` | 1 | 800 | 1,632 | 768 | Module-LWE; criticized by djb on Cat. 1 margin. |
| **ML-KEM** (FIPS 203) | `ML-KEM-768` | 3 | 1,184 | 2,400 | 1,088 | Mainstream TLS/IETF default (X-Wing / X25519MLKEM768). |
| **ML-KEM** (FIPS 203) | **`ML-KEM-1024`** | **5** | **1,568** | **3,168** | **1,568** | **CNSA 2.0 mandated KEM.** |
| **HQC** (NIST IR 8545 → FIPS 207) | `HQC-128` | 1 | 2,249 | *spec-dep.* | 4,497 *(4,481/4,433)* | Code-based backup; minor ct size refinements in spec updates. |
| **HQC** (NIST IR 8545 → FIPS 207) | `HQC-192` | 3 | 4,522 | *spec-dep.* | 9,042 *(~9,026)* | Code-based backup (Category 3). |
| **HQC** (NIST IR 8545 → FIPS 207) | **`HQC-256`** | **5** | **7,245** | *spec-dep.* | **14,485** *(~14,469)* | Code-based backup (Category 5); non-lattice KEM hedge. |
| **FrodoKEM** (ISO/IEC 18033-2/Amd 2) | `FrodoKEM-640` | 1 | 9,616 | *see note* | *see note* | Unstructured plain LWE (no algebraic ring structure). |
| **FrodoKEM** (ISO/IEC 18033-2/Amd 2) | `FrodoKEM-976` | 3 | 15,632 | *see note* | *see note* | Endorsed by BSI & ANSSI as conservative KEM. |
| **FrodoKEM** (ISO/IEC 18033-2/Amd 2) | **`FrodoKEM-1344`** | **5** | **21,520** | **43,056** *(eFrodo: 43,088)* | **21,696** *(eFrodo: 21,632)* | Highest-margin unstructured LWE KEM (BSI/ISO). |

*(Note: Exact secret-key/ciphertext sizes for `FrodoKEM-640`/`976` and final FIPS 207 `HQC` secret-key encoding are omitted here rather than estimated pending final FIPS 207 publication; `FrodoKEM-1344` salted/ephemeral sizes and `FrodoKEM-640`/`976` pk sizes are verified directly against OpenQuantumSafe/wolfSSL/IETF specs.)*

#### B. Digital Signatures

| Algorithm & Standard | Parameter Set | NIST Cat. | Public Key (B) | Secret Key (B) | Signature (B) | Notes |
| :--- | :--- | :---: | ---: | ---: | ---: | :--- |
| **ML-DSA** (FIPS 204) | `ML-DSA-44` | 2 | 1,312 | 2,560 | 2,420 | Module-LWE/SIS. |
| **ML-DSA** (FIPS 204) | `ML-DSA-65` | 3 | 1,952 | 4,032 | 3,309 | Common general-purpose commercial target. |
| **ML-DSA** (FIPS 204) | **`ML-DSA-87`** | **5** | **2,592** | **4,896** | **4,627** | **CNSA 2.0 mandated general signature.** |
| **SLH-DSA** (FIPS 205) | `SLH-DSA-{SHA2/SHAKE}-128s` | 1 | 32 | 64 | 7,856 | Stateless hash-based (`-s`: small sig / slower). |
| **SLH-DSA** (FIPS 205) | `SLH-DSA-{SHA2/SHAKE}-128f` | 1 | 32 | 64 | 17,088 | Stateless hash-based (`-f`: fast sign / larger). |
| **SLH-DSA** (FIPS 205) | `SLH-DSA-{SHA2/SHAKE}-192s` | 3 | 48 | 96 | 16,224 | Stateless hash-based (Category 3 small). |
| **SLH-DSA** (FIPS 205) | `SLH-DSA-{SHA2/SHAKE}-192f` | 3 | 48 | 96 | 35,664 | Stateless hash-based (Category 3 fast). |
| **SLH-DSA** (FIPS 205) | **`SLH-DSA-{SHA2/SHAKE}-256s`** | **5** | **64** | **128** | **29,792** | Conservative Category 5 stateless hash-based signature. |
| **SLH-DSA** (FIPS 205) | **`SLH-DSA-{SHA2/SHAKE}-256f`** | **5** | **64** | **128** | **49,856** | Fastest Category 5 stateless hash-based signature. |
| **FN-DSA** (Draft FIPS 206) | `FN-DSA-512` | 1 | 897 | *unverified* | ~666 | Compact NTRU-lattice sig; fixed-point spec work (32.32/64.64) ongoing. |
| **FN-DSA** (Draft FIPS 206) | `FN-DSA-1024` | 5 | 1,793 | 2,305 | 1,280 | Compact Category 5 sig; excluded by NSA CNSA 2.0. |

### 2.3 Key 2025–2026 NIST Developments & Additional Digital Signatures On-Ramp

1. **NIST IR 8545 (March 2025 — Round 4 KEM Closure):**
   - **HQC** selected (March 11, 2025) as NIST's code-based backup KEM (slated for **FIPS 207**) explicitly to hedge against any unforeseen structural break in Module-LWE (`ML-KEM`).
   - **Classic McEliece** and **BIKE** were not selected for NIST standardization (Classic McEliece's massive public keys and parallel ISO trajectory weighed against NIST selection; **SIKE** had already been completely broken classically).
2. **NIST SP 800-227 (Finalized September 18, 2025 — Recommendations for KEMs):**
   - Establishes formal KEM security definitions (IND-CCA2, binding properties), validation requirements, and **multi-algorithm / hybrid KEM combiner guidance** aligned with SP 800-56C / SP 800-133 and Giacon–Heuer–Poettering (`GHP18`) ciphertext-binding principles.
3. **NIST IR 8547 (Finalized October 27, 2026 — Transition to PQC Standards):**
   - Aligns directly with **Executive Order 14412** and **OMB Memorandum M-26-15**.
   - **2030:** Quantum-vulnerable public-key algorithms (RSA, ECDSA, EdDSA, classic DH, ECDH) **deprecated**; U.S. federal high-value/high-impact systems must adopt PQC for **key establishment by December 31, 2030**.
   - **2031:** U.S. federal high-value systems must adopt PQC for **digital signatures by December 31, 2031**.
   - **2035:** Classical quantum-vulnerable public-key cryptography **disallowed** in NIST-conformant systems.
   - **December 3, 2026 Update:** Following frontier AI disclosures, NIST reaffirmed confidence in FIPS 203/204/205 while signaling plans for **even more aggressive deprecation timelines** for legacy classical algorithms.
4. **NIST Additional Digital Signatures On-Ramp (Oct 2024 → May 2026 → July 2026):**
   - **October 2024 (Round 2):** 14 candidates advanced (`CROSS`, `FAEST`, `HAWK`, `LESS`, `MAYO`, `Mirath`, `MQOM`, `PERK`, `QR-UOV`, `RYDE`, `SDitH`, `SNOVA`, `SQIsign`, `UOV`).
   - **May 2026 (NIST IR 8610 — Round 3):** Narrowed from 14 to **9 candidates** (`CROSS`, `LESS`, `Mirath`, `PERK`, `RYDE` eliminated):
     - *Multivariate (4):* `MAYO`, `QR-UOV`, `SNOVA`, `UOV`
     - *MPCitH / Symmetric- & Code-Based Proofs (3):* `FAEST`, `MQOM`, `SDitH`
     - *Isogeny-Based (1):* `SQIsign`
     - *Lattice-Based (1):* `HAWK`
   - **July 29, 2026 (HAWK Withdrawal):** Researchers—leveraging Anthropic's AI model *Claude Mythos Preview* alongside human cryptanalysis—discovered a **nontrivial Galois automorphism vulnerability** in `HAWK`'s cyclotomic lattice structure reducing key recovery to a lower-dimensional SVP and effectively halving its security margin. The HAWK team formally withdrew on July 29, 2026, leaving **8 active Round 3 candidates** (zero remaining structured lattice candidates in the on-ramp; evaluation expected ~2 years).
5. **IETF Infrastructure Finalizations (2025–2026):**
   - **RFC 9881** (ML-DSA in X.509 certificates), **RFC 9814** (SLH-DSA in CMS), CFRG **X-Wing** (`draft-connolly-cfrg-xwing-kem`), and LAMPS Composite KEM/Signatures (`draft-ietf-lamps-pq-composite-kem`).

---

## 3. International PQC Agencies & Standards vs. NSA CNSA 2.0

### 3.1 Side-by-Side Strategic Comparison Matrix

| Dimension | NSA CNSA 2.0 (U.S. NSS) | BSI Germany (`TR-02102-1` v2026-01 + Oct 2026) | ANSSI France (2022–2024/2025) | UK NCSC (Mar 2025 + Dec 2026) | EU Roadmap / ENISA (June 2025) | ISO/IEC (`18033-2/Amd 2` & `14888-4`) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Hybrid (Classical + PQC)** | **Not required; discouraged** unless protocol/interop forces NSA-approved hybrid. | **Mandatory by default** during transition (KDF-bound classical + PQC). | **Strongly mandated** for all products protecting data past 2030 (KEMs & sigs). | **Strongly supported** as defense-in-depth (e.g., ECDHE + ML-KEM). | **Broadly endorsed** across >20 EU Member States for transition pilots & high-risk systems. | Supported via protocol/composite overlays; KEMs specified independently. |
| **Approved / Endorsed KEMs** | **ML-KEM-1024 only.** | **ML-KEM**, **FrodoKEM**, future **HQC**. (*Classic McEliece halted for new dev Oct 1, 2026.*) | **ML-KEM**, conservative **FrodoKEM** accommodated; sovereign Visa criteria. | **ML-KEM** (FIPS 203) + crypto-agility for future backups. | Aligned with NIST/ISO/national agencies (ML-KEM + conservative options). | **ISO/IEC 18033-2:2006/Amd 2:2026 (June 2026):** **ML-KEM**, **FrodoKEM**, **Classic McEliece**. |
| **Approved / Endorsed Signatures** | **ML-DSA-87** (general); **LMS / XMSS** (SW/FW). **Excludes SLH-DSA & FN-DSA.** | ML-DSA, **SLH-DSA**, LMS/XMSS (controlled use); hybrid signatures recommended. | ML-DSA, **SLH-DSA** accommodated; hybrid signatures mandated in transition. | ML-DSA, SLH-DSA (NIST standards). | NIST standards (ML-DSA, SLH-DSA) + stateful hash-based for roots/FW. | **ISO/IEC 14888-4:2024:** LMS/HSS & XMSS/XMSS^MT. *(Stateless PQC ISO sig parts still in transposition; module validation via ISO/IEC 19790:2025 & 24759:2025.)* |
| **Key Migration Deadlines** | **Jan 1, 2027** (new NSS acq); **2030** (SW/FW & Net); **Dec 31, 2031** (NSS mandate); **2033** (all NSS). **Dec 2, 2026:** Immediate acceleration advisory. | Standalone classical KEMs sunset **Dec 31, 2031** (**2030** for high-protection/classified). | Transition readiness accelerating toward **2030** enforcement (aligned with EU). | **2028** (discovery/plan); **2031** (high-priority); **2035** (complete migration). | **End 2026** (national plans/inventories); **End 2030** (high-risk & critical infra); **End 2035** (medium/low-risk). | Standards published; regulatory enforcement via NIS2, DORA, national policies. |

### 3.2 Critical European & International Case Studies

#### 1. BSI Germany & The October 2026 Classic McEliece Inflection Point
- In **BSI TR-02102-1 (Version 2026-01, January 23, 2026)**, BSI continued mandating **hybrid mode** (requiring an adversary to break *both* classical and PQ schemes) and endorsing **FrodoKEM** (unstructured plain LWE, immune to ring/module algebraic structure attacks) alongside **ML-KEM** and **Classic McEliece**.
- In **August 2026**, Ashrujit Ghoshal, Yuval Ishai, Aayush Jain, and Nuozhou Sun (**GIJS**, `ePrint 2026/1630`, *"Quasipolynomial Cryptanalysis of the McEliece Cryptosystem (or: PIR Meets McEliece)"*) proved the first classical **quasipolynomial-time distinguisher** ($n^{O(\log n)}$) for binary Goppa codes in the Classic McEliece regime—shattering a 48-year-old indistinguishability assumption, followed by heuristic key-recovery/decryption extensions (Stephen Weis; Tobias Hemmert) lowering theoretical cost estimates in sparse-linear-algebra models to ~$2^{114}$–$2^{124}$ (still completely impractical today, yet undercutting ISD safety margins).
- On **October 1, 2026**, BSI issued `BSI-TR-02102-1-McEliece-en.pdf` advising that **Classic McEliece should no longer be used in new developments**, directing teams to **ML-KEM**, **FrodoKEM**, and upcoming **HQC**. Crucially, BSI emphasized that **existing hybrid deployments suffered zero immediate security loss** because their classical layer remained intact—an unmistakable real-world vindication of European mandatory hybridization and crypto-agility over NSA's pure-PQC stance.

#### 2. ANSSI France (Cryptographic Sovereignty & Phased Hybridization)
- Through its **March 2022** position paper and **late 2023 / 2024 Follow-up Position Paper**, ANSSI mandates **hybrid mechanisms** for both KEMs and signatures on any security product protecting data past 2030 or deployed without field updates.
- ANSSI explicitly preserves national sovereignty in *Visa de Sécurité* evaluations—refusing blind rubber-stamping of NIST/NSA choices, endorsing unstructured-lattice **FrodoKEM** and hash-based **SLH-DSA** as conservative hedges against structured-lattice cryptanalysis.

#### 3. UK NCSC & EU NIS Cooperation Group / ENISA
- **UK NCSC** (*Timelines for migration to post-quantum cryptography*, March 2025) sets **2028 / 2031 / 2035** milestones, backs hybrid key exchanges as defense-in-depth, and used the **December 1–3, 2026** Anthropic/CIRG disclosure event (via CTO Ollie Whitehouse) to distinguish harmless theoretical PQC research from urgent classical-crypto risks while comparing global crypto-agility migration to a Y2K-scale overhaul.
- **EU Coordinated Implementation Roadmap (June 2025)**—stemming from Commission Recommendation (EU) 2024/1101 and co-chaired by Germany, France, and the Netherlands with **ENISA**—binds Member States to **End 2026** inventories/pilots, **End 2030** high-risk migration, and **End 2035** full migration, backed by **NIS2** and **DORA** enforcement.

#### 4. ISO/IEC Standardization Divergence
- **ISO/IEC 18033-2:2006/Amd 2:2026 (June 2026)** formally standardized **three** post-quantum KEMs—`ML-KEM`, `FrodoKEM`, and `Classic McEliece`—explicitly rejecting NIST/NSA's initial lattice-only KEM posture. Ironically, GIJS (`ePrint 2026/1630`) hit Classic McEliece two months later, proving why **multi-family runtime agility** matters even after ISO finalization.
- **ISO/IEC 14888-4:2024** standardized stateful hash-based signatures (`LMS/HSS`, `XMSS/XMSS^MT`); **ISO/IEC 19790:2025** and **ISO/IEC 24759:2025** updated international cryptographic module testing baselines alongside FIPS 140-3. *(Note: Formal ISO/IEC part publication for stateless PQC signatures ML-DSA/SLH-DSA remains in transposition as of Dec 2026; exact future ISO part number unverified.)*

---

## 4. Daniel J. Bernstein (djb), Academic Critiques & Historical NSA Trust Lessons

### 4.1 Critiques of NIST PQC Parameter Margins & Evaluation Process
- **Kyber-512 / ML-KEM Security Margin Controversy (2023–2024):** Daniel J. Bernstein published an incisive critique series on `blog.cr.yp.to` (starting October 2023: *"The inability to count correctly: Debunking NIST's calculation of the Kyber-512 security level"*) and formal analysis in `ePrint 2023/1892` (*"Asymptotics of hybrid primal lattice attacks"*). Key academic objections include:
  - NIST's reliance on **Core-SVP** cost models and memory-access penalty assumptions that may systematically overstate concrete security margins, especially for `ML-KEM-512` (Category 1).
  - Political and agency-driven schedule pressure toward pure-PQC compliance rather than preserving classical+PQC hybrid safety nets in IETF/TLS standards.
  - **Architectural Implication:** Even though CNSA 2.0 selects `ML-KEM-1024` (mitigating the `ML-KEM-512` margin concern), **both `ML-KEM-1024` and `ML-DSA-87` share the exact same algebraic cyclotomic Module-LWE substrate**. Anthropic's **November 30, 2026** theoretical quasi-polynomial quantum algorithm on structured module/ring lattices—though completely impractical at concrete parameters (>$2^{1000}$ quantum ops)—and the **July 2026 HAWK cyclotomic automorphism collapse** prove that **algebraic ring structure is a non-zero long-term correlated attack vector**.

### 4.2 Historical NSA Trust Record (Why Independent Engineering Cannot Rely on Agency "Full Confidence")
NSA's FAQ assertion that it *"has full confidence in CNSA 2.0 algorithms"* and therefore does not require hybrids or non-lattice backups must be evaluated against three documented historical governance failures:

1. **Dual_EC_DRBG (2006–2013):** Standardized in NIST SP 800-90A and ISO/IEC 18031 after NSA promotion; mathematically analyzed by Bernstein, Lange, and Niederhagen (*"Dual EC: A Standardized Back Door"*, `ePrint 2015/767`) and confirmed via 2013 Snowden disclosures to contain a kleptographic backdoor enabling state recovery from 32 bytes of output.
2. **NIST Elliptic Curve Seed Opacity (P-256 / P-384):** The SHA-1 generation seeds for NIST's prime curves were supplied by NSA without verifiable provenance ("nothing-up-my-sleeve" generation text remains undisclosed), fueling academic migration toward rigidly verifiable transparent curves (Curve25519 / Ed25519 / SafeCurves).
3. **Simon & Speck ISO/IEC 29167 Rejection (2014–2018):** NSA's push to standardize its lightweight block ciphers (`Simon` and `Speck`) inside **ISO/IEC 29167** was formally blocked by international cryptographers and ISO national bodies citing opaque design rationale, refusal to disclose NSA cryptanalysis, and post-Dual_EC governance distrust.

**Engineering Takeaway:** Even assuming zero malicious tampering in FIPS 203/204 (both originated openly from European academic teams—CRYSTALS-Kyber and CRYSTALS-Dilithium—with public scrutiny), **NSA's institutional bias prioritizes single-suite simplicity and federal compliance velocity over defense-in-depth hedging**. A library engineered for multi-decade adversarial resilience must mathematically eliminate single-point-of-failure trust in *any* agency or single mathematical assumption.

---

## 5. Comprehensive Gap Analysis: 10 Concrete Ways CTQC Can Be Provably Superior to NSA CNSA 2.0

| # | NSA CNSA 2.0 Blind Spot / Vulnerability | CTQC Superior Architecture | Provable Security / Verification Gain |
| :-: | :--- | :--- | :--- |
| **1** | **Lattice Monoculture:** Both `ML-KEM-1024` and `ML-DSA-87` rely on cyclotomic Module-LWE/SIS; zero non-lattice KEM or stateless non-lattice signature approved. | **Multi-Family Cryptographic Diversity & Dual-PQC Hedging:** Support `ML-KEM-1024` + **`FrodoKEM-1344`** (unstructured plain LWE, ISO/BSI) + **`HQC-256`** (code-based, NIST IR 8545 → FIPS 207) for KEMs; `ML-DSA-87` + **`SLH-DSA-SHAKE-256s/f`** (FIPS 205 hash-based) for signatures. | Eliminates correlated break across structured lattices (validated by July 2026 HAWK Galois flaw & Nov 2026 theoretical module-lattice quantum paper). |
| **2** | **Zero Hybrid Requirement:** Discourages hybrids; allows pure PQC without classical backstop or formal combiner binding. | **Provably IND-CCA2 & Binding Hybrid Combiners (Classical+PQC and PQC+PQC):** Reject naive `KDF(K1 \|\| K2)` (broken under `GHP18`); enforce **SP 800-227 / X-Wing (`ePrint 2024/039`) / QSF** ciphertext + public-key + domain-separated KDF binding: `K = KDF(domain \|\| ss_1 \|\| ss_2 \|\| ct_1 \|\| ct_2 \|\| pk_1 \|\| pk_2)`. Offer `X25519+ML-KEM-768` (X-Wing), `X448/P-384+ML-KEM-1024`, and **triple-hedge `X25519 + ML-KEM-1024 + HQC-256/FrodoKEM-1344`** + composite `Ed25519/Ed448 + ML-DSA-87 + SLH-DSA` signatures. | Formally proves **AND-security** (`IND-CCA2`, `MAL-BIND-K-CT`, `MAL-BIND-K-PK`): remains secure if *any* constituent primitive holds (validated by Oct 2026 BSI McEliece hybrid survival). |
| **3** | **Stateful Hash-Based Catastrophe (`LMS`/`XMSS`):** Excludes stateless `SLH-DSA`; relies on SP 800-208 stateful counters for software/firmware signing. Any VM snapshot restore, backup clone, or HSM sync bug causes catastrophic OTS reuse → total key forgery. | **Stateless Hash-Based + Hybrid Code/Firmware Signing:** Default to **FIPS 205 `SLH-DSA` (`256s` for compact roots/firmware; `256f` for CI pipelines)** paired with **`ML-DSA-87`** (and optional `Ed25519` transition layer). Reserve SP 800-208 LMS/XMSS strictly for optional read-only CNSA verification interop. | Zero mutable signing state; eliminates entire class of catastrophic operational key-reuse failures while maintaining pure hash-function security assumptions. |
| **4** | **Non-Committing, Nonce-Fragile AEAD & Narrow Hashing (`AES-256-GCM`, `SHA-2` only):** Single nonce reuse in AES-GCM catastrophically reveals GHASH key & XOR of plaintexts; AES-GCM (and even raw RFC 8452 AES-GCM-SIV / XChaCha20-Poly1305) lacks **key/context commitment**, enabling **Partitioning Oracle Attacks (`ePrint 2020/1491`)** and multi-key forgery. General `SHA-3`/XOFs banned. | **Nonce-Misuse-Resistant, Key- & Context-Committing AEAD + Sponge/Tree Hashing:** Pair **`AES-256-GCM-SIV` (RFC 8452)** or **`XChaCha20-Poly1305`** (192-bit random nonces) with **Bellare–Hoang (`ePrint 2022/268`) / Chan–Rogaway `CTX`** key+context commitment binding `(K, N, AAD, M)` into the tag. Standardize **`SHAKE256`** (FIPS 202 XOF) and **`BLAKE3`** alongside `SHA-512` (for CNSA interop). | Eliminates nonce-reuse catastrophe, defeats Partitioning Oracle / invisible-salamander attacks, and removes length-extension vulnerabilities of SHA-2. |
| **5** | **No Protocol-Layer PQ Forward Secrecy or Post-Compromise Security:** CNSA 2.0 defines bare primitives—nothing covering session ratcheting, transcript binding, or PQ mutual auth overhead. | **Native PQ Ratcheting, KEMTLS & PQ-Noise Protocol Layer:** Implement continuous hybrid PQ Forward Secrecy & Post-Compromise Security modeled on **Signal `PQXDH` + `SPQR` (Sparse Post-Quantum Ratchet)** and **Apple `PQ3`**, plus **KEMTLS (`ePrint 2020/534`)** (KEM-based mutual auth avoiding multi-KB ML-DSA/SLH-DSA handshake bloat) and **PQ-Noise / Rosenpass** authenticated key exchange patterns. | Protects past and future messages even after runtime endpoint memory compromise; slashes handshake bandwidth vs pure signature-based PQ TLS. |
| **6** | **Zero Formal Verification, Constant-Time, or Memory-Safety Mandates:** CNSA 2.0 relies on legacy FIPS 140 / NIAP paperwork that missed real-world timing flaws like **KyberSlash (`ePrint 2024/1049`)** (secret-dependent division instructions leaking ML-KEM/Kyber keys). | **Formally Verified Constant-Time Cores + Memory Safety + Side-Channel CI:** Build in **memory-safe Rust** backed by mechanically verified primitives from **Cryspen `libcrux` (`hax` → F*)** and **Formosa `libjade` (Jasmin → EasyCrypt)**; enforce zero-copy / automatic compiler-barrier **`zeroize`** on drop, no secret-dependent branches/divisions/memory indexing, and mandatory CI side-channel testing (`dudect`, Valgrind/ctgrind, disassembly checks). | Mathematically eliminates buffer overflows, use-after-free, panic-paths, and KyberSlash-class timing side channels at compile and proof time. |
| **7** | **No Crypto-Agility, Anti-Downgrade Envelope Format, or PQ Key Lifecycle:** CNSA 2.0 specifies no wire format, version negotiation discipline, or emergency sunset mechanism. | **Self-Describing, Downgrade-Proof, Crypto-Agile Envelope Format:** Canonical versioned envelopes (`CTAI-ENV-v1`) carrying explicit algorithm-suite IDs, policy floor assertions, key-epoch/expiration timestamps, and revocation handles—cryptographically authenticated into AEAD AAD, combiner KDF transcript, and outer signatures so any downgrade attempt fails verification. | Enables zero-downtime emergency deprecation (critical lesson of BSI's Oct 2026 Classic McEliece halt & July 2026 HAWK withdrawal) and prevents bidding-down attacks. |
| **8** | **Missing Post-Quantum Password-Authenticated Key Exchange (PQ-PAKE):** CNSA 2.0 provides no quantum-resistant password auth, leaving legacy SRP/PAKE or salted-hash protocols exposed to offline Grover/Shor attacks if leaked. | **Hybrid / Post-Quantum Augmented PAKE Module:** Implement a **PQ-augmented PAKE** extending **OPAQUE** / **KEM-PAKE** (pairing quantum-resistant OPRF/KDF hardening like Argon2id + hybrid ML-KEM/X25519 authenticated key exchange) so neither eavesdroppers nor compromised servers can mount offline quantum dictionary attacks. | Secures human-memorized credentials, device pairing, and zero-trust enrollment against quantum-capable adversaries. |
| **9** | **Missing PQ Threshold & Distributed Signatures:** CNSA 2.0 assumes monolithic single-key signing (HSM/CA single point of compromise). | **NIST IR 8214C–Aligned Threshold PQ Signatures (`t`-of-`n`):** Provide distributed key generation (DKG) and **threshold `ML-DSA`** signing (aligned with NIST's Multi-Party Threshold Cryptography initiative, `NIST IR 8214C`) plus distributed root-of-trust quorum verification combining independent `ML-DSA` + `SLH-DSA` cosigners. | Eliminates single-point private-key exfiltration across CAs, firmware release pipelines, and sovereign KMS infrastructure. |
| **10** | **Missing PQ Hybrid Envelope Encryption & Backdoor-Resistant CSPRNG Hardening:** CNSA 2.0 specifies no multi-recipient envelope encryption standard and relies on single-primitive NIST SP 800-90A DRBGs (historically the Dual_EC_DRBG vector). | **Multi-Recipient Key-Committing PQ Envelope Encryption + Hybrid CSPRNG:** (a) Multi-recipient hybrid KEM wrapping with unique per-recipient committing sub-keys so recipients cannot forge cross-recipient plaintexts; (b) **Hybrid Multi-Primitive CSPRNG** XOR/sponge-combining independent constructions (**`SHAKE256` + `ChaCha20`**) seeded continuously from OS CSPRNG + hardware TRNG + CPU jitter entropy with forward-secure fast key erasure. | Structurally immune to single-primitive PRNG backdoors (Dual_EC_DRBG lesson) and multi-recipient invisible-salamander / key-substitution attacks. |

### 5.1 Dual-Profile Architecture Recommendation for CTQC

To win both **government/defense adoption** and **maximum-assurance superiority**, CTQC should ship two explicit, policy-enforced profiles over the exact same formally verified core:

1. **`CNSA-2.0-Strict` (Compliance Profile):** Pure `ML-KEM-1024`, `ML-DSA-87`, `AES-256-GCM`, `SHA-384/512`, plus SP 800-208 `LMS/XMSS` verification—guaranteed 100% interoperable with CNSSP 15 / NIAP / Jan 1, 2027 NSS acquisition rules.
2. **`CTAI-Sovereign-Max` (Default Superior Profile):**
   - **KEM:** Triple-hedged `X25519 + ML-KEM-1024 + HQC-256` (or `FrodoKEM-1344` for ISO/BSI/ANSSI high-assurance deployments) combined via SP 800-227 / X-Wing-style ciphertext+pk-bound `SHAKE256` combiner.
   - **Signatures:** Composite `Ed25519 + ML-DSA-87 + SLH-DSA-SHAKE-256s` (stateless, zero state-reuse catastrophe, zero lattice monoculture).
   - **AEAD:** `AES-256-GCM-SIV` (or `XChaCha20-Poly1305`) hardened with Bellare–Hoang / `CTX` key+context commitment.
   - **Hash/XOF/CSPRNG:** `SHAKE256` + `BLAKE3` + hybrid `SHAKE256⊕ChaCha20` forward-secure CSPRNG.
   - **Protocols:** Continuous PQ ratchet (`SPQR`/`PQ3`-class) + `KEMTLS` + `PQ-PAKE` + threshold `ML-DSA` + downgrade-proof versioned envelopes.

---

## Primary Open-Access PDFs & Standards Catalog

All URLs below were verified directly via web search on December 7, 2026. Portal links are explicitly labeled where an agency publishes a landing page hosting multiple PDF artifacts.

### 1. U.S. NSA CNSA 2.0 & Post-Quantum Advisories (`media.defense.gov` / `nsa.gov`)
- **NSA CNSA 2.0 Algorithms Advisory (Sept 7, 2022) [Direct PDF]:**  
  `https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF`
- **NSA CNSA 2.0 & Quantum Computing FAQ — Version 2.2 (Oct 2026) [Direct PDF]:**  
  `https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF`
- **NSA CNSA 2.0 & Quantum Computing FAQ — Original Sept 2022 URL [Direct PDF]:**  
  `https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF`
- **NSA Cybersecurity Advisory PP-26-4956: *Immediate Actions to Push Toward Post-Quantum* (Dec 2, 2026, Ver. 1.0) [Direct PDF]:**  
  `https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF`
- **NSA Press Release (Dec 2, 2026 — Immediate Transition Advisory Portal):**  
  `https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4039411/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/`

### 2. U.S. NIST PQC Standards, Special Publications & Internal Reports (`nvlpubs.nist.gov` / `csrc.nist.gov`)
- **NIST FIPS 203 — ML-KEM (Aug 13, 2024) [Direct PDF]:**  
  `https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf`
- **NIST FIPS 204 — ML-DSA (Aug 13, 2024) [Direct PDF]:**  
  `https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf`
- **NIST FIPS 205 — SLH-DSA (Aug 13, 2024) [Direct PDF]:**  
  `https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf`
- **NIST SP 800-208 — Stateful Hash-Based Signatures LMS/XMSS (Oct 2020) [Direct PDF]:**  
  `https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-208.pdf`
- **NIST SP 800-227 — Recommendations for Key-Encapsulation Mechanisms (Sept 18, 2025) [Direct PDF]:**  
  `https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf`
- **NIST IR 8545 — Round 4 PQC Status Report / HQC Selection (March 2025) [Direct PDF]:**  
  `https://nvlpubs.nist.gov/nistpubs/ir/2025/NIST.IR.8545.pdf`
- **NIST IR 8547 — Transition to Post-Quantum Cryptography Standards (Final, Oct 27, 2026) [Direct PDF]:**  
  `https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf`
- **NIST IR 8610 — Status Report on Second Round of Additional Digital Signatures (May 2026) [Direct PDF]:**  
  `https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8610.pdf`
- **NIST IR 8214C — First Call for Multi-Party Threshold Schemes [Official CSRC Portal]:**  
  `https://csrc.nist.gov/pubs/nistir/8214c/final`

### 3. European & UK Government Agencies (`bsi.bund.de`, `cyber.gouv.fr`, `ncsc.gov.uk`, `europa.eu`)
- **BSI TR-02102-1 (Version 2026-01, Jan 23, 2026 — English) [Direct PDF]:**  
  `https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TR02102/BSI-TR-02102-1.pdf`
- **BSI TR-02102-1 (German Original) [Direct PDF]:**  
  `https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Publikationen/TechnischeRichtlinien/TR02102/BSI-TR-02102-1.pdf`
- **BSI Advisory on Classic McEliece (Oct 1, 2026 — English) [Direct PDF]:**  
  `https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TR02102/BSI-TR-02102-1-McEliece-en.pdf`
- **BSI Advisory on Classic McEliece (Oct 1, 2026 — German Original) [Direct PDF]:**  
  `https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Publikationen/TechnischeRichtlinien/TR02102/BSI-TR-02102-1-McEliece.pdf`
- **ANSSI Follow-up Position Paper on Post-Quantum Cryptography (2023/2024) [Direct PDF]:**  
  `https://cyber.gouv.fr/sites/default/files/document/follow_up_position_paper_on_post_quantum_cryptography.pdf`
- **ANSSI Initial Position Paper Portal (2022):**  
  `https://cyber.gouv.fr/en/publications/anssi-views-post-quantum-cryptography-transition`
- **UK NCSC — *Timelines for Migration to Post-Quantum Cryptography* (March 2025) [Official Guidance]:**  
  `https://www.ncsc.gov.uk/guidance/timelines-for-migration-to-post-quantum-cryptography`
- **EU Commission / NIS Cooperation Group — *Coordinated Implementation Roadmap for the Transition to PQC* (June 2025) [Official Portal]:**  
  `https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography`
- **EU Commission Recommendation (EU) 2024/1101 (April 2024) [Official Portal]:**  
  `https://digital-strategy.ec.europa.eu/en/library/recommendation-coordinated-implementation-roadmap-transition-post-quantum-cryptography`
- **ENISA Post-Quantum Cryptography Publications & Integration Study [Official Portals]:**  
  `https://www.enisa.europa.eu/publications/post-quantum-cryptography`  
  `https://www.enisa.europa.eu/publications/post-quantum-cryptography-integration-study`

### 4. Foundational Cryptanalysis, Protocol, Combiner & Verification Papers (`eprint.iacr.org` / IETF)
- **GIJS (Ghoshal, Ishai, Jain, Sun) — *Quasipolynomial Cryptanalysis of the McEliece Cryptosystem* (Aug 2026) [Direct PDF]:**  
  `https://eprint.iacr.org/2026/1630.pdf`
- **Connolly, Schwabe, Westerbaan — *X-Wing: The Hybrid KEM You've Been Looking For* (2024) [Direct PDF]:**  
  `https://eprint.iacr.org/2024/039.pdf`
- **Bernstein et al. — *KyberSlash: Exploiting Secret-Dependent Division Timings in Kyber Implementations* (2024) [Direct PDF]:**  
  `https://eprint.iacr.org/2024/1049.pdf`
- **Bernstein — *Asymptotics of Hybrid Primal Lattice Attacks* (2023) [Direct PDF]:**  
  `https://eprint.iacr.org/2023/1892.pdf`
- **Bellare & Hoang — *Efficient Schemes for Committing Authenticated Encryption* (2022) [Direct PDF]:**  
  `https://eprint.iacr.org/2022/268.pdf`
- **Len, Grubbs, Ristenpart — *Partitioning Oracle Attacks* (2020/USENIX 2021) [Direct PDF]:**  
  `https://eprint.iacr.org/2020/1491.pdf`
- **Schwabe, Stebila, Wiggers — *Post-Quantum TLS Without Handshake Signatures (KEMTLS)* (2020) [Direct PDF]:**  
  `https://eprint.iacr.org/2020/534.pdf`
- **Bernstein, Lange, Niederhagen — *Dual EC: A Standardized Back Door* (2015) [Direct PDF]:**  
  `https://eprint.iacr.org/2015/767.pdf`
- **IETF RFC 8452 (AES-GCM-SIV), RFC 9814 (SLH-DSA in CMS), RFC 9881 (ML-DSA in X.509) [Official RFC Editor]:**  
  `https://www.rfc-editor.org/rfc/rfc8452.pdf`  
  `https://www.rfc-editor.org/rfc/rfc9814.pdf`  
  `https://www.rfc-editor.org/rfc/rfc9881.pdf`

*(Note: ISO/IEC 18033-2:2006/Amd 2:2026, ISO/IEC 14888-4:2024, ISO/IEC 19790:2025, and ISO/IEC 24759:2025 are paywalled ISO publications rather than open-access PDFs; their publication statuses and algorithm scopes are verified via BSI Group / iTeh / CSA / official references.)*
