# Pillar 4 Research Dossier: Hybrid & Multi-PQC Combiners, Binding Security, PQ Protocols, Ratcheting & Quantum-Safe Symmetric/AEAD Layer

**Project:** CTQC (OpenJM Branch: `ctai-post-quantum`)  
**Pillar Scope:** KEM/Signature Combiners, Binding Security (`MAL-BIND`), Post-Quantum Transport/AKE/Messaging Protocols, Symmetric/AEAD Hardening, Hybrid CSPRNG, and Anti-Downgrade Cryptographic Agility  
**Verification Standard:** Source-Driven Verification (every theorem, formula, RFC/draft identifier, and primary open-access URL verified against authoritative sources as of December 2026; unverified extrapolations explicitly flagged)

---

## Executive Summary & Core Architectural Mandates for CTQC

A post-quantum architecture that swaps classical RSA/ECDH for a single post-quantum primitive while retaining naive combiners, legacy transport handshakes, and unmodified `AES-256-GCM` leaves critical cryptographic attack surfaces wide open. Based on verified standards and peer-reviewed literature through late 2026—including the newly finalized **RFC 10024** (TLS 1.3 hybrid ML-KEM, Aug 2026), **RFC 10032** (AEGIS AEAD, Sept 2026), **RFC 10073** / **RFC 10082** (Composite ML-DSA for X.509/CMS, Nov 2026), **ISO/IEC 18033-2 Amendment 2** (ML-KEM, FrodoKEM, Classic McEliece, mid-2026), NIST's selection of **HQC** (March 2025), and **Signal SPQR** (late 2025)—CTQC should adopt the following non-negotiable architectural pillars:

1. **Reject Naive Combiners; Mandate Binding-Hardened Multi-PQC Combiners:** Simple XOR (`k_1 ⊕ k_2`) or ciphertext-free KDFs (`KDF(k_1 || k_2)`) fail IND-CCA security under component malleability (Giacon-Heuer-Poettering, PKC 2018). Worse, standalone ML-KEM with expanded decapsulation keys satisfies **neither `MAL-BIND-K-PK` nor `MAL-BIND-K-CT`** (Schmieg, ePrint 2024/523). CTQC must enforce **seed-only private key storage** where applicable *and* deploy a **domain-separated Triple-Hedge Kitchen Sink Combiner** (e.g., `X25519/X448` + `ML-KEM-1024` + `Classic McEliece / HQC-256 / FrodoKEM-1344`) using `KMAC256`/`SHAKE256` with length-prefixed framing and pre-hashed public keys to guarantee `IND-CCA2` + `MAL-BIND-K-PK` + `MAL-BIND-K-CT` in the QROM.
2. **Enforce Strong Non-Separability (SNS) in Hybrid/Composite Signatures:** Adopt the domain-separated message representative construction of **RFC 10073** (`M' = Prefix || Label || len(ctx) || ctx || PH(M)` with fixed 32-byte prefix `CompositeAlgorithmSignatures2025`) for PQ/Traditional composites, and extend the same domain-separated pre-hash + context-binding construction to **Dual-PQC** (`ML-DSA-87 + SLH-DSA-SHAKE-256s/f`) to block stripping, cross-protocol replay, and downgrade attacks.
3. **Adopt Continuous PQ Ratcheting & KEM-Authenticated Transport:** Follow **KEMTLS / KEMTLS-PDK** to eliminate bloated PQ handshake signatures in constrained/high-throughput transport, **Rosenpass** / **PQNoise** for VPN/static-key AKE with stateless cookie DoS defense, and **Signal SPQR** (systematic Reed-Solomon erasure-coded ML-KEM-768 braided in parallel with Double Ratchet) or **Apple PQ3** (periodic in-band ML-KEM-1024 rekeying every 50 messages / 7 days) for continuous PQ Post-Compromise Security (PCS).
4. **Close NSA CNSA 2.0's Symmetric Blind Spots:** CNSA 2.0's `AES-256` (typically deployed as `AES-256-GCM`) and `SHA-384` baseline does not protect against GCM's catastrophic nonce-reuse GHASH key recovery, 96-bit random-nonce birthday ceiling ($2^{32}$), **lack of key commitment** ("Invisible Salamanders" / Partitioning Oracle attacks), or Q2 Simon's period-finding breaks on GMAC. CTQC must pair misuse-resistant or wide-nonce AEADs (**AES-256-GCM-SIV** RFC 8452, **XChaCha20-Poly1305**, **Deoxys-II-256**, or **AEGIS-256** RFC 10032) with an explicit **CMT-4 context-committing wrapper** (**Chan-Rogaway `CTX`** or **Bellare-Hoang `HtE.UtC`**) using a $\ge 256$-bit commitment tag—especially critical because Isobe & Rahman (ePrint 2023/1495) broke native key-commitment assumptions on AEGIS variants.
5. **Quantum-Safe Hashing, Dual-DRBG Entropy & Anti-Downgrade Envelopes:** Standardize on **SHA3-512 / SHAKE256 / KMAC256** (and **HKDF-SHA-512** for legacy interop; **BLAKE3** XOF for non-FIPS high-throughput internal hashing) to maintain $\ge 128$-bit collision security against BHT ($O(2^{n/3})$) and 256-bit preimage security against Grover ($O(2^{n/2})$). Eliminate single-DRBG failure (Dual_EC_DRBG lesson) via XOR-combined hybrid CSPRNG + FIPS 204 hedged signing randomness, wrapped in a strictly versioned, zero-fallback, algorithm-ID-bound wire envelope (`RFC 7696`).

---

## 1. KEM Combiners, Binding Security & Hybrid Signatures

### 1.1 Foundational KEM Combiner Theory (GHP18 & BBFGS19)

#### Giacon, Heuer & Poettering (PKC 2018, ePrint 2018/024)
In *"KEM Combiners"* (PKC 2018; [ePrint 2018/024](https://eprint.iacr.org/2018/024.pdf)), Giacon, Heuer, and Poettering established the formal black-box theory for combining $\ell$ ingredient KEMs $(\text{KEM}_1, \dots, \text{KEM}_\ell)$ into a single hybrid KEM that preserves **IND-CCA** security provided *at least one* ingredient KEM remains IND-CCA secure.

* **Why Naive Combiners Fail IND-CCA:** Combining component shared secrets via bitwise XOR ($K = k_1 \oplus k_2$) or a ciphertext-agnostic hash ($K = \text{KDF}(k_1 \parallel k_2)$) is **insecure** in general. If $\text{KEM}_2$ is broken or even merely ciphertext-malleable (an adversary can transform $c_2 \mapsto c_2' \neq c_2$ such that $\text{Dec}_2(\text{sk}_2, c_2') = k_2$), the adversary can take a challenge ciphertext $c^* = (c_1^*, c_2^*)$, submit the modified ciphertext $c' = (c_1^*, c_2') \neq c^*$ to the hybrid decapsulation oracle, and receive the **exact challenge shared secret** $K^*$, trivially winning the IND-CCA game even when $\text{KEM}_1$ is perfectly IND-CCA secure.
* **The Split-Key PRF Combiner Theorem:** Let a parallel combiner output $\text{pk} = (\text{pk}_1, \dots, \text{pk}_\ell)$, $c = (c_1, \dots, c_\ell)$, and shared secret:
  $$K = W(k_1, \dots, k_\ell,\; c_1, \dots, c_\ell)$$
  Giacon et al. prove that if the core combining function $W$ is a **split-key Pseudorandom Function (PRF)**—meaning $W$ behaves as a secure PRF whenever *any single* key input $k_i$ is uniformly random and secret, even when all other keys $k_{j \neq i}$ and all ciphertexts $(c_1, \dots, c_\ell)$ are adversarially chosen—then the combined KEM is **IND-CCA secure** if at least one $\text{KEM}_i$ is IND-CCA secure.
* **Instantiations:**
  * **Random Oracle Model (ROM):** $W(k_1, \dots, k_\ell, c_1, \dots, c_\ell) = H(k_1 \parallel \dots \parallel k_\ell \parallel c_1 \parallel \dots \parallel c_\ell)$ (with unambiguous encoding/domain separation).
  * **Standard Model:** Nested or XOR-of-PRFs constructions where *every* PRF branch binds the complete ciphertext tuple $(c_1, \dots, c_\ell)$—e.g., $\bigoplus_{i=1}^{\ell} \text{PRF}_i(k_i, c_1 \parallel \dots \parallel c_\ell)$ (which avoids linear malleability because modifying any $c_j$ changes the PRF input across every honest branch $i$).

#### Bindel, Brendel, Fischlin, Goncalves & Stebila (PQCrypto 2019, ePrint 2018/903)
In *"Hybrid Key Encapsulation Mechanisms and Authenticated Key Exchange"* (PQCrypto 2019; [ePrint 2018/903](https://eprint.iacr.org/2018/903.pdf)), Bindel et al. closed the theoretical gap between GHP18 and real-world post-quantum transitions (such as TLS 1.3):

* **Quantum-Aware Security Hierarchy ("Breakdown Resilience"):** Distinguishes adversaries across time and capability tiers—**classical** (pre-quantum), **quantum** (post-quantum), and **transitioning/hybrid** adversaries—proving that a hybrid KEM maintains confidentiality against both present classical attackers and future quantum attackers ("harvest-now, decrypt-later") even if one primitive suffers catastrophic cryptanalytic breakdown.
* **QROM Analysis & Dual-PRF Combiners:** Analyzes hash-based and dual-PRF combiners (including patterns matching TLS 1.3's HKDF extract-and-expand key schedule) under superposition oracle access in the **Quantum Random Oracle Model (QROM)**, proving that QROM hybrid KEMs compose modularly into provably secure **Authenticated Key Exchange (AKE)** protocols.

---

### 1.2 X-Wing (`ePrint 2024/039`) & IRTF CFRG Hybrid KEMs (`draft-irtf-cfrg-hybrid-kems`)

#### X-Wing Exact Specification (`ePrint 2024/039`, `draft-connolly-cfrg-xwing-kem`)
Authored by Manuel Barbosa, Deirdre Connolly, João Diogo Duarte, Aaron Kaiser, Peter Schwabe, Karolin Varner, and Bas Westerbaan (*"X-Wing: The Hybrid KEM You've Been Looking For"*, [ePrint 2024/039](https://eprint.iacr.org/2024/039.pdf); IETF CFRG [`draft-connolly-cfrg-xwing-kem`](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/)), X-Wing is a concrete, general-purpose hybrid KEM combining **ML-KEM-768** ($M$) and **X25519** ($X$).

* **Seed-Only Key Generation:** The X-Wing private key is canonically a single **32-byte seed** $\text{sk}$, deterministically expanded via $\text{SHAKE256}(\text{sk})$ into ML-KEM-768's $(d, z)$ seeds (64 bytes) and the X25519 private scalar $\text{sk}_X$ (32 bytes).
* **Exact Combiner Formula:**
  $$\text{Combiner}(ss_M, ss_X, ct_X, pk_X) = \text{SHA3-256}\!\left(ss_M \parallel ss_X \parallel ct_X \parallel pk_X \parallel \text{XWingLabel}\right)$$
  where:
  * $ss_M$: 32-byte ML-KEM-768 shared secret
  * $ss_X$: 32-byte raw X25519 Diffie-Hellman shared secret
  * $ct_X$: 32-byte X25519 ciphertext (ephemeral public key)
  * $pk_X$: 32-byte recipient X25519 public key
  * $\text{XWingLabel}$: 6-byte ASCII domain separator `\.//^\` = hex `5c2e2f2f5e5c` (`0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c`)

* **Why `ct_M` (and `pk_M`) Are Omitted While `ct_X` and `pk_X` MUST Be Included:**
  1. **Omitting `ct_M` via Ciphertext Second-Preimage Resistance (C2PRI):** X-Wing introduces and proves **C2PRI** for ML-KEM—meaning it is computationally infeasible, *even for an adversary who knows the ML-KEM secret key* (i.e., even if lattice hardness completely collapses), to find a second distinct ciphertext $ct_M' \neq ct_M$ that decapsulates to the same shared secret $ss_M$. This holds because ML-KEM's Fujisaki-Okamoto (FO) decapsulation performs a deterministic re-encryption check: any altered ciphertext $ct_M'$ fails re-encryption and diverts to the implicit rejection branch $\text{SHAKE256}(z \parallel ct_M')$, colliding with $ss_M$ only with negligible probability in the QROM. Because $ss_M$ already cryptographically binds $ct_M$ (and internally hashes $H(ek_M)$ inside $G(m \parallel H(ek_M))$ to bind $pk_M$), omitting the 1,088-byte $ct_M$ and 1,184-byte $pk_M$ from the outer `SHA3-256` call eliminates redundant hashing without sacrificing IND-CCA2 security in the QROM.
  2. **Mandatory Inclusion of `ct_X` and `pk_X`:** X25519 is a raw algebraic Diffie-Hellman group operation with cofactor $8$ and no internal FO re-encryption check. Without `ct_X` in the combiner, an attacker can exploit ciphertext malleability (e.g., adding small-order points or non-canonical encodings that yield the identical $ss_X$) to break IND-CCA. Without `pk_X`, an attacker can mount recipient-substitution / key-misbinding attacks across distinct public keys. Including both $ct_X$ and $pk_X$ lifts X25519 into an IND-CCA-compatible, binding-safe KEM component.

#### IRTF CFRG Generic Hybrid KEM Framework (`draft-irtf-cfrg-hybrid-kems` & `draft-irtf-cfrg-concrete-hybrid-kems`)
The IRTF CFRG standardizes two canonical combiner patterns over KDFs such as `SHA3-256` (paired with `SHAKE256` XOF/PRG for seed expansion):

| Combiner Pattern | Exact Concatenation Formula | Component Assumptions Required | Best Use Case |
| :--- | :--- | :--- | :--- |
| **QSF** (*Quantum Superiority Fighter*, X-Wing lineage) | `KDF(pq_SS \|\| trad_SS \|\| trad_CT \|\| trad_PK \|\| label)` | PQ KEM **must** satisfy C2PRI + internal PK binding + seed-only key derivation (e.g., ML-KEM) | Performance-optimized ML-KEM + ECDH profiles (`MLKEM768-X25519`, `MLKEM768-P256`, `MLKEM1024-P384`) |
| **Kitchen Sink** (Generic / Conservative) | `KDF(pq_SS \|\| trad_SS \|\| pq_CT \|\| pq_PK \|\| trad_CT \|\| trad_PK \|\| label)` | **None** beyond standard KEM correctness; absorbs component binding & C2PRI flaws | General-purpose crypto-agile / multi-PQC combiners (including Classic McEliece, HQC, FrodoKEM, or HSM expanded keys) |

---

### 1.3 Formal Binding Taxonomy & Re-Encapsulation Attacks (Cremers et al. 2024 & Schmieg 2024)

#### Cremers, Dax & Medinger (ACM CCS 2024, ePrint 2023/1933)
In *"Keeping Up with the KEMs: Stronger Security Notions for KEMs and Automated Analysis of KEM-based Protocols"* (ACM CCS 2024; [ePrint 2023/1933](https://eprint.iacr.org/2023/1933.pdf)), Cas Cremers, Alexander Dax, and Niklas Medinger proved that standard IND-CCA2 is **insufficient** to guarantee the security of real-world KEM-based protocols (such as HPKE, Signal PQXDH, and KEMTLS) against re-encapsulation, key-compromise impersonation (KCI), and misbinding attacks. They formalized a systematic hierarchy denoted **`X-BIND-P-Q`** ("Under adversary tier `X`, output/element `P` uniquely binds element `Q`"):

1. **Adversary Tiers (`X`):**
   * **`HON` (Honest):** All keypairs are generated honestly; secret keys are never leaked to the adversary.
   * **`LEAK` (Leakage):** Keypairs are generated honestly, *but* secret keys may subsequently be leaked to the adversary (relevant to post-compromise security and key exposure).
   * **`MAL` (Malicious):** The adversary is maximally powerful and may **arbitrarily craft, corrupt, or supply malformed public/private keypairs** (not necessarily generated by `KeyGen`).
2. **Binding Relations (`P-Q`):**
   * **`-K-PK`**: Shared secret $K$ uniquely determines public/encapsulation key $PK$. Infeasible to find $(pk_1, sk_1, ct_1)$ and $(pk_2, sk_2, ct_2)$ with $pk_1 \neq pk_2$ yielding the same $K$.
   * **`-K-CT`**: Shared secret $K$ uniquely determines ciphertext $CT$. Infeasible to find $ct_1 \neq ct_2$ decapsulating to the same $K$ (blocks ciphertext substitution / re-encapsulation attacks).
   * **`-CT-PK`** / **`-K-(PK,CT)`**: Ciphertext binds public key, or shared secret simultaneously binds the pair $(PK, CT)$.

#### Sophie Schmieg — *"Unbindable Kemmy Schmidt"* (`ePrint 2024/523`)
Cremers et al. had conjectured that ML-KEM satisfied `MAL-BIND-K-PK` while failing `MAL-BIND-K-CT`. In *"Unbindable Kemmy Schmidt: ML-KEM is neither MAL-BIND-K-CT nor MAL-BIND-K-PK"* ([ePrint 2024/523](https://eprint.iacr.org/2024/523.pdf)), Sophie Schmieg disproved that conjecture and showed that **standard ML-KEM (FIPS 203) with expanded decapsulation keys satisfies NEITHER `MAL-BIND-K-PK` NOR `MAL-BIND-K-CT`**:

* **Root Cause:** ML-KEM's expanded decapsulation key format stores $(dk_{\text{PKE}} \parallel ek \parallel H(ek) \parallel z)$ explicitly. Under the `MAL` adversary model, an attacker can craft a malformed expanded decapsulation key where the cached $H(ek)$ or rejection value $z$ is inconsistent with the claimed $ek$ (or manipulate polynomial representations), forcing distinct public keys or distinct ciphertexts to decapsulate to identical shared secrets $K$.
* **Two Complementary Defenses:**
  1. **Seed-Only Key Representation (FIPS 203 `(d, z)` / X-Wing 32-byte `sk`):** Deterministically re-expanding keys from compact 64-byte `(d, z)` seeds (or enforcing strict pairwise consistency verification on key import) structurally eliminates malformed expanded private keys.
  2. **Explicit Transcript Hashing in the Combiner (Kitchen Sink):** Hashing all public keys (or collision-resistant digests of public keys) and all ciphertexts directly into the outer KDF guarantees `MAL-BIND-K-PK` and `MAL-BIND-K-CT` by collision resistance of the hash function alone—**even if an underlying KEM or HSM exposes malformed expanded keys**.

---

### 1.4 CTQC Blueprint: Triple-Hedge KEM Combiner (`IND-CCA2 + MAL-BIND-K-PK + MAL-BIND-K-CT` in QROM)

#### Post-Quantum Mathematical Diversity (Verified Standards Landscape, Dec 2026)
To survive the complete mathematical collapse of *both* classical elliptic curves (via Shor's algorithm) *and* structured module lattices (ML-KEM), CTQC should hedge across **three independent hardness assumptions**:

| Hedge Layer | Hardness Family | Concrete CTQC Algorithm | Standardization Status (Dec 2026) |
| :--- | :--- | :--- | :--- |
| **Layer 1 (Classical)** | Elliptic Curve Discrete Log (ECDLP) | `X25519` (standard) or `X448` (high-margin) | RFC 7748 |
| **Layer 2 (Primary PQC)** | Structured Module-LWE Lattices | `ML-KEM-1024` (NIST Level 5) | **NIST FIPS 203** (2024) & **ISO/IEC 18033-2 Amd. 2** (mid-2026) |
| **Layer 3 (Independent PQC Backup)** | Code-Based (Goppa / QC-MDPC-like) **or** Unstructured Plain LWE | **Option A:** `Classic McEliece` (`mceliece6688128f` / `8192128f`) <br>**Option B:** `HQC-256` <br>**Option C:** `FrodoKEM-1344` | **Classic McEliece & FrodoKEM:** **ISO/IEC 18033-2 Amd. 2** (mid-2026)<br>**HQC:** Selected by **NIST** as official code-based backup KEM (March 11, 2025; final FIPS targeted ~2027) |

#### Normative Triple-Hedge Kitchen Sink Combiner Construction
Because Layer 3 may use **Classic McEliece** (whose public key spans ~524 KB to ~1.35 MB) and because crypto-agility forbids assuming every component KEM satisfies C2PRI or seed-only key storage, we generalize CFRG's **Kitchen Sink** combiner using **NIST SP 800-185 `KMAC256` / `SHAKE256`** (512-bit internal capacity, 256-bit security against Grover and ~170-bit against BHT on 512-bit digests) with **unambiguous length-prefixed framing** (`LP(x) = u64_be(len(x)) || x`) and **pre-hashed public keys**:

1. **Key-Load Pre-Hashing (Computed once per static/ephemeral public key; amortized $O(1)$ per session):**
   $$\text{pk\_dig}_i = \text{SHA3-512}\!\left(\text{"CTAI-PK-DIG-v1"} \parallel \text{LP}(\text{alg\_id}_i) \parallel \text{LP}(pk_i)\right) \quad \text{for } i \in \{1, 2, 3\}$$
   *(Eliminates per-encapsulation hashing of ~1 MB Classic McEliece public keys while preserving full binding via QROM collision resistance of `SHA3-512`.)*

2. **Encapsulation / Decapsulation Combiner (`CTAI-TripleKEM-Combine`):**
   $$\begin{aligned}
   \text{Transcript} &= \text{LP}(\text{suite\_id}) \parallel \text{LP}(\text{ctx}) \\
   &\quad \parallel \text{LP}(ss_1) \parallel \text{LP}(ss_2) \parallel \text{LP}(ss_3) \\
   &\quad \parallel \text{LP}(ct_1) \parallel \text{LP}(ct_2) \parallel \text{LP}(ct_3) \\
   &\quad \parallel \text{pk\_dig}_1 \parallel \text{pk\_dig}_2 \parallel \text{pk\_dig}_3 \\[4pt]
   K_{\text{out}} &= \text{SHAKE256}\!\left(\text{"CTAI-TRIPLE-KEM-v1"} \parallel \text{Transcript},\; L_{\text{out}} \ge 32\text{ B (64 B recommended)}\right)
   \end{aligned}$$
   *(Alternatively instantiated with `KMAC256(K = ss_1 || ss_2 || ss_3, X = ct_1 || ct_2 || ct_3 || pk_dig_1 || pk_dig_2 || pk_dig_3 || ctx, L = 512, S = suite_id)` where every field inside `K` and `X` is canonically encoded via NIST SP 800-185 `encode_string`.)*

3. **Security Reduction Summary:**
   * **IND-CCA2 in QROM:** By GHP18 (`ePrint 2018/024`) + BBFGS19 (`ePrint 2018/903`), the Keccak sponge `SHAKE256`/`KMAC256` acts as a QROM split-key PRF over $(ss_1, ss_2, ss_3)$ bound to all ciphertexts $(ct_1, ct_2, ct_3)$. Even if **two** of the three KEMs are completely broken or malleable, confidentiality holds as long as **any single** component KEM remains IND-CCA2 secure (and all X25519/X448 all-zero shared-secret checks are enforced or cleanly folded alongside implicit-rejection PQ KEMs).
   * **`MAL-BIND-K-PK` & `MAL-BIND-K-CT` in QROM:** Because `Transcript` uniquely parses (via fixed length prefixes) all three ciphertexts $ct_1, ct_2, ct_3$ and all three 512-bit public-key digests $\text{pk\_dig}_1, \text{pk\_dig}_2, \text{pk\_dig}_3$ alongside `suite_id`, any adversary breaking `MAL-BIND-K-PK` or `MAL-BIND-K-CT`—even with fully corrupted/malformed keys across *all three* KEMs—must directly find a collision in `SHAKE256` (output $L_{\text{out}} = 512$ bits) or `SHA3-512`.
   * **UNVERIFIED / AUDIT NOTE:** While the constituent theorems (GHP18 split-key PRF IND-CCA2, BBFGS19 QROM hybrid KEM, Cremers-Dax-Medinger binding via hash-of-`(K, pk, ct)`, and CFRG Kitchen Sink) are individually peer-reviewed, a dedicated machine-checked QROM tight-reduction proof specifically for this exact 3-KEM pre-hashed `KMAC256`/`SHAKE256` instantiation has not been published in peer-reviewed literature and should undergo formal audit (e.g., EasyCrypt / Tamarin / CryptoVerif) before production lock-in.

---

### 1.5 Hybrid & Composite Digital Signatures (Non-Separability & Anti-Stripping)

#### Strong Non-Separability (SNS) & EUF-CMA Combiners (Bindel et al. 2017; Bindel & Hale 2023)
* **Bindel, Herath, McKague & Stebila (PQCrypto 2017, [ePrint 2017/460](https://eprint.iacr.org/2017/460.pdf)):** Introduced the quantum-aware EUF-CMA hierarchy and formalized **non-separability** for hybrid signatures, demonstrating that naive concatenation $(\sigma_1, \sigma_2)$ over raw message $M$ permits **stripping / downgrade attacks** where an attacker extracts $\sigma_1$ and presents it to a legacy classical-only verifier as a valid standalone signature on $M$.
* **Bindel & Hale (2023, [ePrint 2023/423](https://eprint.iacr.org/2023/423.pdf)):** Refined the hierarchy into:
  * **Weak Non-Separability (WNS):** An adversary cannot strip a hybrid signature $\sigma_{\text{hyb}}$ on $M$ into a valid standalone component signature on the *same* message $M$.
  * **Strong Non-Separability (SNS):** An adversary cannot produce *any* valid standalone component signature (even on a modified or pre-hashed message $M'$) from a hybrid signature, preventing cross-domain abuse and ensuring simultaneous verification semantics and clean proof composability.

#### IETF LAMPS Composite ML-DSA — **RFC 10073** (X.509) & **RFC 10082** (CMS)
Finalized in **November 2026** (graduating `draft-ietf-lamps-pq-composite-sigs` to Standards Track **RFC 10073** for X.509 PKI and **RFC 10082** for CMS), IETF LAMPS combines ML-DSA (FIPS 204) with traditional algorithms (`Ed25519`, `Ed448`, `ECDSA`, `RSA-PSS`, `RSASSA-PKCS1-v1_5`) into a single OID, single composite public key, and single composite signature where **verification succeeds if and only if BOTH component signatures verify**.

* **Exact Domain-Separated Message Representative ($M'$):**
  $$M' := \text{Prefix} \parallel \text{Label} \parallel \text{len}(ctx) \parallel ctx \parallel \text{PH}(M)$$
  where:
  * **`Prefix` (32 bytes, fixed ASCII `"CompositeAlgorithmSignatures2025"`):**  
    `43 6F 6D 70 6F 73 69 74 65 41 6C 67 6F 72 69 74 68 6D 53 69 67 6E 61 74 75 72 65 73 32 30 32 35`
  * **`Label`:** Composite-algorithm-specific ASCII identifier uniquely naming the exact `(ML-DSA variant, traditional algorithm, PH)` pair.
  * **`len(ctx)`:** 1-byte unsigned length ($\le 255$; `0x00` when empty) followed by application context `ctx`.
  * **`PH(M)`:** Mandatory pre-hash (`SHA-512(M)` for `Ed25519` composites; `SHAKE256(M, 64)` for `Ed448` composites).
  * **Component Signing Binding:** The traditional scheme signs $M'$, while ML-DSA signs $M'$ with its internal FIPS 204 context parameter explicitly set to `ctx = Label`—providing strict cryptographic domain separation that blocks component reuse as a standalone signature on raw $M$.

#### Dual-PQC & Triple-Hedge Signature Combiner for CTQC
For long-lived root CAs, firmware/model-weight signing, and critical protocol transcripts that cannot afford lattice cryptanalysis risk, combine **ML-DSA-87** (structured lattice, FIPS 204) + **SLH-DSA-SHAKE-256s/f** (stateless hash-based, FIPS 205, relying *only* on Keccak preimage/second-preimage resistance) + optional **Ed448** (classical hedge):

$$M'_{\text{CTAI}} = \text{"CTAI-COMPOSITE-SIG-v1"} \parallel \text{LP}(\text{suite\_id}) \parallel \text{LP}(ctx) \parallel \text{SHA3-512}(\text{pk}_{\text{bundle}}) \parallel \text{SHAKE256}(M, 64)$$

* Every component algorithm signs $M'_{\text{CTAI}}$ (passing `suite_id` into FIPS 204/205's native `ctx` parameter for ML-DSA-87 and SLH-DSA-SHAKE-256s/f).
* Binding `SHA3-512(pk_bundle)` into $M'_{\text{CTAI}}$ prevents **BUFF / key-substitution attacks** (guaranteeing exclusive ownership / message-bound public keys across all components), while mandatory verification of **all** component signatures enforces EUF-CMA/SUF-CMA whenever *at least one* signature family holds, and defeats stripping/downgrade via domain-separated `M'` + `suite_id`.

---

## 2. Post-Quantum Transport, AKE & Messaging Protocols

### 2.1 KEMTLS & KEMTLS-PDK (Schwabe, Stebila & Wiggers)

* **KEMTLS** (*"Post-quantum TLS without handshake signatures"*, ACM CCS 2020; [ePrint 2020/534](https://eprint.iacr.org/2020/534.pdf)):
  * **Problem:** Standard TLS 1.3 authenticates the server via an ephemeral digital signature (`CertificateVerify`) over the handshake transcript. Post-quantum signatures (e.g., ML-DSA, SLH-DSA) carry multi-kilobyte signatures and public keys, bloating handshakes and inflating server CPU latency and trusted code base (TCB).
  * **Architecture:** Replaces handshake signatures entirely with **implicit authentication via IND-CCA KEMs**. The server holds a long-term KEM public key in its CA-signed certificate; the client encapsulates a fresh secret to the server's static KEM public key and mixes it into the TLS 1.3 key schedule. Only the authentic server holding the corresponding static decapsulation key can derive the handshake traffic keys and compute a valid `Finished` MAC.
  * **Tradeoff:** Dramatically shrinks handshake bandwidth and server CPU cycles (eliminating online PQ signing), at the cost of an extra half-to-full round-trip for explicit server confirmation before client application data can be sent with full server authentication in the baseline (non-PDK) web case.
* **KEMTLS-PDK** (*"More efficient post-quantum KEMTLS with pre-distributed public keys"*, **ESORICS 2021**—note: published at ESORICS 2021, not CCS 2021; [ePrint 2021/779](https://eprint.iacr.org/2021/779.pdf)):
  * **Architecture:** When the client already possesses the server's long-term KEM public key (cached via DNS/SVCB, pre-provisioned in internal microservices/AI agent meshes, or pinned in mobile apps), the client encapsulates to the server's static KEM key **in the very first flight (`ClientHello`)**.
  * **Impact:** Restores **1-RTT latency** matching TLS 1.3, strengthens mutual/client authentication efficiency, and makes **Classic McEliece** practical for server authentication because the 524 KB–1.35 MB static public key is pre-distributed out-of-band while only a compact (~188–240 byte) McEliece ciphertext crosses the wire per handshake!

---

### 2.2 Signal PQXDH (2023) & Signal SPQR — Sparse Post-Quantum Ratchet (2025)

#### Signal PQXDH (September 2023)
* **Specification:** [signal.org/docs/specifications/pqxdh/](https://signal.org/docs/specifications/pqxdh/). Upgrades Signal's asynchronous X3DH handshake into a hybrid key agreement combining classical **X25519** Diffie-Hellman exchanges with a post-quantum **CRYSTALS-Kyber-1024 / ML-KEM-1024** (NIST Level 5) encapsulation to the recipient's signed post-quantum prekey bundle, defeating "harvest-now, decrypt-later" on initial session establishment.
* **Formal Verifications & Lessons Learned:**
  * **Bhargavan, Jacomme, Kiefer & Schmidt (USENIX Security 2024; [PDF](https://www.usenix.org/system/files/usenixsecurity24-bhargavan.pdf)):** Machine-checked analysis in **ProVerif** (symbolic) and **CryptoVerif** (computational). Uncovered a potential **public-key encoding confusion** risk between X25519 and KEM keys (not exploitable in Signal's concrete client due to type checks, but fixed explicitly in PQXDH spec v2) and highlighted that standard IND-CCA alone does not block **KEM re-encapsulation attacks** without explicit KEM public-key binding.
  * **Fiedler & Günther ([ePrint 2024/702](https://eprint.iacr.org/2024/702.pdf)):** Computational reductionist security analysis of Signal's PQXDH handshake confirming hybrid post-quantum confidentiality and forward secrecy under formal multi-stage AKE models.

#### Signal SPQR — Sparse Post-Quantum Ratchet (Late 2025)
* **Official Announcement & Specification:** [signal.org/blog/spqr/](https://signal.org/blog/spqr/) (late 2025; developed by Signal with PQShield, Cryspen, and academic collaborators).
* **The Challenge Solved:** PQXDH secured only the *initial* handshake; ongoing Double Ratchet steps relied purely on X25519 DH, leaving post-compromise healing vulnerable to a future quantum attacker. Attaching a full ML-KEM-768 public key (1,184 bytes) or ciphertext (1,088 bytes) to every chat message would cripple mobile bandwidth.
* **Exact SPQR Architecture ("Triple Ratchet" via Sparse Continuous Key Agreement — SCKA):**
  1. **Systematic Reed-Solomon Erasure Coding (`encoding/polynomial.rs`):** Rather than transmitting a full ML-KEM payload in one message, SPQR encodes each KEM bundle (public key vector / ciphertext) with a systematic Reed-Solomon polynomial erasure code into an ordered stream of tiny fixed-size chunks ($\text{ch}_1, \text{ch}_2, \dots$) embedded directly into ordinary message headers. Because of polynomial erasure coding, the receiver reconstructs an $N$-chunk KEM message from **any $N$ received chunks**—even across dropped, reordered, or partially censored packets—eliminating head-of-line stalling without retransmission storms.
  2. **Incremental ML-KEM-768 Braid Protocol:** SPQR decomposes ML-KEM-768 into an online/offline incremental exchange (seeding with a 32-byte base seed, streaming `ek_vector` chunks from Alice to Bob, followed by Bob reconstructing Alice's key and streaming encapsulated ciphertext chunks back). Exchanges are strictly indexed by unsigned **epoch counters** ($i_{\text{ch}}$ / epoch state machine `Send(state)` / `Recv(state)`), interleaving ("braiding") PQ exchanges continuously across normal bidirectional traffic.
  3. **Triple Ratchet KDF Mixing:** SPQR runs **in parallel** with Signal's classical Double Ratchet (symmetric chain + X25519 DH ratchet). For each message, keys produced by *both* the Double Ratchet and SPQR are combined through a KDF into the final hybrid message encryption key—delivering continuous **PQ Forward Secrecy (FS)** and **PQ Post-Compromise Security (PCS)** even if either mathematical layer breaks.
  4. **End-to-End Formal Verification:** Symbolically verified in **ProVerif** for FS/PCS/correctness, AND verified at the **Rust implementation level** using the **hax** toolchain + **F\*** proof assistant (with Cryspen's formally verified **`libcrux`** ML-KEM-768 library) running continuously in CI for **panic-freedom, memory safety, functional correctness, and secret-independence**.

---

### 2.3 Apple PQ3 (2024) & Formal Verification

* **Official Specification:** [security.apple.com/blog/imessage-pq3/](https://security.apple.com/blog/imessage-pq3/) (February 2024).
* **Apple's PQ Messaging Security Hierarchy:**
  * **Level 0:** No E2EE (e.g., SMS).
  * **Level 1:** Classical E2EE only; vulnerable to HNDL (legacy iMessage / pre-PQ messaging).
  * **Level 2:** PQ initial key establishment only (e.g., Signal PQXDH before SPQR); ongoing ratcheting remains classical.
  * **Level 3:** PQ initial key establishment **plus** ongoing PQ rekeying/ratcheting providing continuous PQ Forward Secrecy and PQ Post-Compromise Security (Apple PQ3; and now Signal PQXDH + SPQR).
* **Protocol Design:** Hybrid **ECC (P-256)** + **Kyber-1024 / ML-KEM-1024** initial handshake + classical per-message double ratchet augmented with **periodic in-band PQ KEM rekeying**. To amortize bandwidth overhead without erasure-coded fragmentation, clients generate and transmit a fresh ML-KEM-1024 public key roughly **every 50 messages or every 7 days** (whichever occurs first), mixing fresh PQ shared secrets into the root/chain keys to self-heal compromised states.
* **Dual Formal Verification:**
  1. **Computational Proof — Douglas Stebila (Feb 2024, [ePrint 2024/357](https://eprint.iacr.org/2024/357.pdf)):** *"Security analysis of the iMessage PQ3 protocol"* — multi-stage key exchange reductionist proof establishing classical and post-quantum confidentiality, FS, and PCS across initial establishment and rekeying.
  2. **Symbolic Machine-Checked Proof — Felix Linker, Ralf Sasse & David Basin (ETH Zurich, [ePrint 2024/1395](https://eprint.iacr.org/2024/1395.pdf); USENIX Security 2025):** *"A Formal Analysis of Apple's iMessage PQ3 Protocol"* — landmark **Tamarin prover** verification proving security properties over **unbounded ratcheting loops**, confirming Apple's Level 3 security claims (artifacts at `github.com/tamarin-prover/iMessage-PQ3`).

#### Head-to-Head Comparison: Signal PQXDH + SPQR vs. Apple PQ3

| Dimension | Signal PQXDH + SPQR (2023–2025) | Apple iMessage PQ3 (2024) |
| :--- | :--- | :--- |
| **PQ Level** | Level 3 (PQ initial + continuous PQ ratchet) | Level 3 (PQ initial + periodic PQ rekeying) |
| **Initial Handshake** | `X25519` + `ML-KEM-1024` (PQXDH) | `P-256` + `ML-KEM-1024` |
| **Ongoing PQ Ratchet** | `ML-KEM-768` Braid streamed continuously across headers via **Reed-Solomon erasure codes** | Periodic full `ML-KEM-1024` key/ciphertext sent roughly **every 50 messages or 7 days** |
| **Packet Loss Resilience** | Reconstructs PQ epoch from *any* $N$ out-of-order chunks; resists selective packet drops | Full PQ rekey payload piggybacked on trigger messages |
| **Bandwidth Shape** | Smooth, low per-message header overhead | Spiky bursts on rekey trigger messages |
| **Formal Verification** | PQXDH: ProVerif + CryptoVerif (USENIX '24) & ePrint 2024/702; SPQR: **ProVerif + hax/F\* Rust code proof** (`libcrux`) | **Computational proof** (Stebila, ePrint 2024/357) + **Tamarin symbolic proof over unbounded loops** (Basin/Linker/Sasse, USENIX '25) |

---

### 2.4 Rosenpass & PQNoise

#### Rosenpass (Classic McEliece + Kyber/ML-KEM PSK for WireGuard)
* **Authors & Primary Reference:** Karolin Varner, Benjamin Lipp, Wanja Zaeske, Lisa Schmidt (building on Peter Schwabe et al.'s Post-Quantum WireGuard / PQWG); whitepaper at [rosenpass.eu/whitepaper.pdf](https://rosenpass.eu/whitepaper.pdf) (2023, actively maintained through 2026).
* **Hybrid Multi-PQC Architecture:** Combines **Classic McEliece** for *long-term static authentication keys* (pre-distributed out-of-band like WireGuard static keys—completely hiding McEliece's large public key from the wire!) with **Kyber / ML-KEM** for *ephemeral* key exchange. Continuously negotiates fresh post-quantum 256-bit shared secrets every ~2 minutes and injects them into WireGuard's `psk` slot, upgrading WireGuard's Curve25519 tunnel into a **triple-assumption hybrid VPN** (`Curve25519 + Classic McEliece + Kyber/ML-KEM`).
* **State Disruption Defense ("Biscuits"):** Solves DoS state-disruption attacks observed in early PQWG by using stateless encrypted responder cookies ("biscuits") so flooded initiations cannot overwrite responder handshake state.
* **Formal Verification:** Symbolically verified in **ProVerif** for post-quantum confidentiality, authentication, forward secrecy, and resistance to key compromise. *(Note: Repository updates in 2026 also synchronized documentation/implementation notes around BLAKE2b vs. BLAKE2s domain separators—illustrating why exact transcript/domain-separator consistency checks must be automated in CI.)*

#### PQNoise (Angel, Dowling, Hülsing, Schwabe & Weber)
* **Authors & Primary Reference:** Yawning Angel, Benjamin Dowling, Andreas Hülsing, Peter Schwabe, and Fiona Johanna Weber (*"Post Quantum Noise"*, ACM CCS 2022; [ePrint 2022/539](https://eprint.iacr.org/2022/539.pdf)). *(Verification correction: PQNoise was authored by Angel, Dowling, Hülsing, Schwabe, and Weber—not Cas Cremers, though Cremers et al.'s KEM binding work in ePrint 2023/1933 directly informs KEM-based AKEs.)*
* **Architecture:** Systematically replaces Noise's classical Diffie-Hellman patterns (`ee`, `es`, `se`, `ss`) with post-quantum KEM tokens **`ekem`** (ephemeral KEM) and **`skem`** (static KEM), using **hash-objects** to absorb all keying material and transcripts cleanly. Proves confidentiality and authenticity across converted Noise handshake patterns in the **fACCE** (authenticated and confidential channel establishment) model.

---

### 2.5 IETF Transport & Encapsulation Standards: TLS 1.3 Hybrid KEX & HPKE PQ

#### TLS 1.3 Post-Quantum Hybrid Key Exchange — **RFC 10024** (August 2026)
Formerly `draft-ietf-tls-ecdhe-mlkem`, published as **RFC 10024** (*"Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3"*, [rfc-editor.org/info/rfc10024](https://www.rfc-editor.org/info/rfc10024)):

| TLS 1.3 `NamedGroup` | IANA Code Point (Hex / Dec) | Hybrid Components | Deployment Role |
| :--- | :--- | :--- | :--- |
| **`SecP256r1MLKEM768`** | `0x11EB` (4587) | NIST P-256 ECDHE + ML-KEM-768 | FIPS / NIST-curve web & enterprise deployments |
| **`X25519MLKEM768`** | `0x11EC` (4588) | X25519 ECDHE + ML-KEM-768 | **Default Internet deployment** (browsers, CDNs, TLS stacks) |
| **`SecP384r1MLKEM1024`** | `0x11ED` (4589) | NIST P-384 ECDHE + ML-KEM-1024 | High-assurance / CNSA-aligned Level 5 deployments |

* **Combiner Note:** RFC 10024 passes the concatenated component shared secrets directly into the TLS 1.3 `HKDF-Extract` key schedule, which is safe specifically *inside* TLS 1.3 because TLS 1.3 binds the entire handshake transcript (including both `ClientHello` and `ServerHello` key shares/ciphertexts) into `HKDF-Expand-Label`. **Do NOT reuse raw concatenation outside TLS 1.3** without a binding combiner like X-Wing or Kitchen Sink!

#### HPKE Post-Quantum & Hybrid KEMs (`RFC 9180` + `draft-ietf-hpke-pq` + `draft-connolly-cfrg-xwing-kem`)
Hybrid Public Key Encryption (**RFC 9180**) powers TLS Encrypted Client Hello (ECH), MLS (Messaging Layer Security), and Oblivious HTTP. Active IETF HPKE WG standardization (`draft-ietf-hpke-pq`, reaching `-05` by July 2026) and IANA registry allocations define the following verified HPKE `KEM ID` code points:

| IANA HPKE `KEM ID` | Algorithm | Specification |
| :--- | :--- | :--- |
| `0x0040` | `ML-KEM-512` | `draft-ietf-hpke-pq` / `draft-connolly-cfrg-hpke-mlkem` |
| `0x0041` | `ML-KEM-768` | `draft-ietf-hpke-pq` / `draft-connolly-cfrg-hpke-mlkem` |
| `0x0042` | `ML-KEM-1024` | `draft-ietf-hpke-pq` / `draft-connolly-cfrg-hpke-mlkem` |
| `0x0050` | `MLKEM768-P256` | `draft-ietf-hpke-pq` |
| `0x0051` | `MLKEM1024-P384` | `draft-ietf-hpke-pq` |
| `0x647A` | `X-Wing` (`MLKEM768-X25519`) | `draft-connolly-cfrg-xwing-kem` |

---

## 3. Symmetric, AEAD, Hash, KDF, CSPRNG & Crypto-Agility Hardening

### 3.1 Fixing NSA CNSA 2.0's Symmetric Blind Spots (AES-256-GCM Weaknesses)

NSA's **CNSA 2.0** mandates **AES-256** for symmetric encryption and **SHA-384 / SHA-512** for hashing, assuming classical 256-bit keys automatically resolve quantum threats via Grover's square-root bound. However, defaulting to **AES-256-GCM** leaves four severe structural vulnerabilities completely unaddressed:

1. **Catastrophic Nonce-Reuse Failure (Joux's "Forbidden Attack", 2006):**
   * AES-GCM authenticates via polynomial evaluation (`GHASH`) over $\text{GF}(2^{128})$ keyed by $H = E_K(0^{128})$. If a single $(K, N)$ pair is ever reused across two messages $C_1, C_2$, subtracting the two tags eliminates the blinded mask $E_K(N \parallel 0^{31}1)$ and yields a polynomial equation in $H$ whose roots immediately recover the secret authentication key $H$. Once $H$ is recovered, the attacker can **universally forge arbitrary valid tags** for that key—forever—even on fresh nonces.
2. **Short Nonce / Birthday Bound Ceiling (NIST SP 800-38D):**
   * With AES-GCM's standard 96-bit nonce, random nonce generation hits the NIST SP 800-38D collision safety cap ($P_{\text{collision}} \le 2^{-32}$) at just **$2^{32}$ (~4.29 billion) messages per key**. In horizontally scaled stateless cloud clusters, VM snapshot rollbacks, or high-throughput AI inference pipelines, deterministic counters routinely desynchronize and random 96-bit nonces collide catastrophically.
3. **Complete Absence of Key Commitment ("Invisible Salamanders" & Partitioning Oracles):**
   * AES-GCM (as well as standard ChaCha20-Poly1305 and AES-GCM-SIV) is **non-key-committing**: an adversary can algebraically solve linear/polynomial systems to craft a *single* ciphertext $(C, T)$ that validly decrypts under **two or more distinct keys** $K_1 \neq K_2$ to completely different valid plaintexts!
   * **Message Franking / Invisible Salamanders:** Formalized by **Grubbs, Lu & Ristenpart** (CRYPTO 2017, [ePrint 2017/664](https://eprint.iacr.org/2017/664.pdf)) and exploited practically by **Dodis, Grubbs, Ristenpart & Woodage** (CRYPTO 2018, [ePrint 2018/521](https://eprint.iacr.org/2018/521.pdf) / [2019/016](https://eprint.iacr.org/2019/016.pdf)) and **Albertini, Duong, Gueron, Kölbl, Luykx & Schmieg** ([ePrint 2020/1456](https://eprint.iacr.org/2020/1456.pdf)), showing how attackers bypass content moderation, key-wrapping, and envelope encryption integrity.
   * **Partitioning Oracle Attacks:** **Len, Grubbs & Ristenpart** (USENIX Security 2021, [ePrint 2020/1491](https://eprint.iacr.org/2020/1491.pdf)) demonstrated multi-key colliding ciphertexts (`key multi-collision algorithms`) that turn decryption error responses into binary-search **partitioning oracles**, recovering passwords/keys exponentially faster in Shadowsocks, OPAQUE PAKE implementations, and password-encrypted vaults.
4. **Q2 Quantum Period-Finding Break on GMAC/GCM (Simon's Algorithm):**
   * **Kaplan, Leurent, Leverrier & Naya-Plasencia** (CRYPTO 2016, [arXiv:1602.05973](https://arxiv.org/pdf/1602.05973.pdf)—*note: distinct from their ToSC 2016 paper ePrint 2016/197 on quantum differential/linear cryptanalysis*) proved that in the **Q2 model** (where an adversary can query an encryption/MAC oracle in quantum superposition), **Simon's algorithm** breaks **GMAC, GCM, CBC-MAC, PMAC, and OCB** in just **$O(n)$ polynomial quantum queries** (exponentially faster than the classical $\Omega(2^{n/2})$ birthday bound).
   * *Threat-Model Nuance:* While Q2 superposition oracle access to a remote honest server is generally considered unrealistic for interactive network endpoints (Q1—offline quantum computation with classical online queries—is the standard operational model), Q2 attacks *are* relevant to white-box/obfuscated circuits or offline verification functions, and demonstrate the fragility of algebraic polynomial MACs compared to high-capacity sponge/PRF constructions.

---

### 3.2 Superior AEAD Alternatives & Committing AEAD Wrappers

#### Comparative Evaluation of Post-Quantum-Grade AEAD Primitives

| AEAD Scheme | Standard / Origin | Key / Nonce / Tag | Nonce-Misuse Resistant? | Constant-Time SW (No AES-NI)? | Native Key Commitment (CMT-4)? | CTQC Verdict |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **AES-256-GCM** | NIST SP 800-38D | 256 / 96 / 128 bit | **No** (catastrophic GHASH break) | Poor without HW AES | **No** | **Legacy interop only**; wrap in `CTX` if mandated |
| **AES-256-GCM-SIV** | **RFC 8452** (Gueron, Langley, Lindell) | 256 / 96 / 128 bit | **Yes** (SIV via POLYVAL; leaks only exact plaintext equality) | Poor without HW AES | **No** (requires wrapper for CMT-4) | **Strong FIPS-adjacent misuse-resistant choice** when wrapped in `CTX` |
| **XChaCha20-Poly1305** | `draft-irtf-cfrg-xchacha` | 256 / **192** / 128 bit | No (but 192-bit random nonce makes accidental collision negligible: ~$2^{96}$ birthday) | **Excellent** (ARX, immune to cache-timing) | **No** | **Best portable software AEAD** when wrapped in `CTX` / `HtE.UtC` |
| **AEGIS-256** | **RFC 10032** (Sept 2026; Wu & Preneel; Denis et al.) | 256 / **256** / 128 or **256** bit | No (requires unique 256-bit nonce; safe for random generation) | Needs AES-NI / ARMv8 Crypto for peak speed (>100 Gbps) | **NUANCED — SEE BELOW!** | **Ultra-fast HW AEAD (256-bit nonce & tag)**; **still wrap in `CTX`** for provable CMT-4! |
| **Deoxys-II-256** | **CAESAR Winner** (1st choice Defense-in-Depth; Jean, Nikolić, Peyrin, Seurin) | 256 / 120 / 128 bit | **Yes** (TWEAKEY-based SIV-style full MRAE) | Needs AES-NI for peak speed | **No** (128-bit tag; wrap for PQ CMT-4) | **Gold-standard misuse-resistant cipher** for high-assurance stateless/embedded designs |

> **CRITICAL SOURCE-VERIFIED WARNING ON AEGIS-256 KEY COMMITMENT:**  
> Early drafts of `draft-irtf-cfrg-aegis-aead` claimed strong native key-committing properties for AEGIS. However, **Takanori Isobe and Mostafizar Rahman** (*"Key Committing Security Analysis of AEGIS"*, [ePrint 2023/1495](https://eprint.iacr.org/2023/1495.pdf)) demonstrated **$O(1)$ key-committing attacks** against AEGIS variants under stringent FROB / CMT frameworks, prompting revisions to security claims in **RFC 10032**. While AEGIS-256 with its **256-bit tag** provides strong resistance (~128-bit classical collision bound) against generic key-collision searches compared to 128-bit tags (~64-bit), CTQC **MUST NOT** assume native CMT-4 security from AEGIS-256 alone—apply an explicit committing transform (`CTX` or `HtE.UtC`) whenever multi-key / envelope / password-derived security is required!

#### Provable Context-Committing AEAD Wrappers (`CMT-4`)

1. **Chan & Rogaway `CTX` Transform (ESORICS 2022, [ePrint 2022/1260](https://eprint.iacr.org/2022/1260.pdf)):**
   Given any standard nonce-based AEAD $(C, T) \leftarrow \text{AE.Enc}(K, N, A, M)$ and a collision-resistant hash/PRF $H$:
   $$T^* \leftarrow H(K,\; N,\; A,\; T), \qquad C^* = C \parallel T^*$$
   * **Advantages:** Minimal single hash call independent of plaintext length (only hashes the fixed-size key, nonce, AAD, and base tag $T$). Replacing $T$ with $T^*$ gives **zero ciphertext expansion** if $|T^*| = |T|$, or +16 to +32 bytes if $|T^*|$ is widened for post-quantum security.
   * **Post-Quantum Tag Sizing Mandate for CTQC:** A 128-bit tag $T^*$ yields only 64-bit classical collision security and ~43-bit BHT quantum collision security ($128/3$). To achieve $\ge 128$-bit post-quantum commitment security:
     * **256-bit `T*`** (`SHAKE256` / `KMAC256` / `SHA3-512` truncated to 32 bytes): 128-bit classical / ~85-bit BHT quantum collision security (128-bit Grover second-preimage / multi-target security; realistic standard given BHT's massive $O(2^{n/3})$ quantum RAM hardware cost).
     * **384-bit `T*`** (48 bytes from `SHA3-512` / `SHAKE256`): **full 128-bit BHT quantum collision security** ($384/3 = 128$) even against idealized unbounded-qRAM adversaries!

2. **Bellare & Hoang `HtE.UtC` Transform (EUROCRYPT 2022, [ePrint 2022/268](https://eprint.iacr.org/2022/268.pdf)):**
   *(Verification note: Bellare & Hoang ePrint 2022/268 was published at **EUROCRYPT 2022**, formalizing `CMT-1` key commitment through `CMT-4` full `(K, N, A, M)` context commitment via `UtC` [UNAE-then-Commit] and `HtE` [Hash-then-Encrypt].)*
   $$\begin{aligned}
   1. &\quad L \leftarrow H(K, (N, A)) \\
   2. &\quad P \parallel L' \leftarrow F(L, N) \\
   3. &\quad C \leftarrow \text{AE.Enc}(L', N, \varepsilon, M) \\
   4. &\quad \textbf{Return } C \parallel P
   \end{aligned}$$
   * **Advantages:** Works strictly as a **black-box wrapper** over AEAD APIs that do *not* expose $T$ separately from $C$, and additionally provides **key separation per `(N, A)`** (automatically mitigating multi-user/key-wear bounds on AES-GCM!). Using a 256-bit or 384-bit commitment block $P$ provides full PQ `CMT-4` security.

---

### 3.3 Post-Quantum Hashing, XOF & KDF Layer

#### Quantum Security Bounds: Grover vs. BHT Collision Finding

| Digest / Output Length ($n$) | Classical Preimage | Quantum Preimage (Grover, $O(2^{n/2})$) | Classical Collision (Birthday, $O(2^{n/2})$) | Quantum Collision (BHT, $O(2^{n/3})$) | CTQC Suitability |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **256 bits** (`SHA-256`, `SHA3-256`, default `BLAKE3`) | 256 bits | 128 bits | 128 bits | **~85 bits** | Adequate for PRFs/KDF keys & preimage; **insufficient for long-term PQ collision-critical commitments** |
| **384 bits** (`SHA-384`, `SHA3-384`) | 384 bits | 192 bits | 192 bits | **128 bits** | Meets CNSA 2.0 & 128-bit BHT collision floor |
| **512 bits** (`SHA3-512`, `SHAKE256` 64B, `KMAC256` 64B, `BLAKE3-XOF` 64B) | 512 bits | **256 bits** | **256 bits** | **~170 bits** | **Recommended default** for all PQ transcripts, public-key digests, and commitment hashes |

*(Note: While CNS [Chailloux-Naya-Plasencia-Schrott, ASIACRYPT 2017] shows that realistic low-qRAM quantum collision finding scales closer to $O(2^{2n/5})$—giving ~102 bits for $n=256$ and ~205 bits for $n=512$—sizing digests to 512 bits provides unconditional safety against even idealized BHT with free qRAM.)*

#### Recommended Primitives
* **`SHA3-512` & `SHAKE256` (NIST FIPS 202):** Keccak sponge ($c = 1024$ bits for `SHA3-512`; $c = 512$ bits for `SHAKE256`), completely immune to length-extension attacks, shares identical Keccak-$f[1600]$ implementation with ML-KEM (FIPS 203), ML-DSA (FIPS 204), and SLH-DSA-SHAKE (FIPS 205)—minimizing TCB footprint!
* **`KMAC256` (NIST SP 800-185):** Native keyed Keccak sponge with built-in customization string `S` and unambiguous `encode_string` / `bytepad` framing. Eliminates HMAC's double-pass outer/inner key-padding overhead, resists length extension natively, and serves cleanly as PRF, MAC, KDF, and KEM combiner.
* **`BLAKE3` (XOF Mode, [blake3.pdf](https://github.com/BLAKE3-team/BLAKE3-specs/blob/master/blake3.pdf)):** Tree-structured SIMD-parallel hash + native `keyed_hash` / `derive_key` + arbitrary-length XOF. Because BLAKE3's internal chaining value is 256 bits, its collision resistance saturates at 128 bits classical (and ~85–102 bits quantum) regardless of XOF output length—**important caveat**: use **SHA3-512 / SHAKE256** (not BLAKE3) wherever >128-bit classical / >102-bit quantum collision resistance or FIPS compliance is mandated, and reserve BLAKE3 for high-throughput content addressing, KDF expansion, or symmetric keystream derivation.
* **`HKDF-SHA-512` (RFC 5869):** Retain for interoperability with TLS 1.3, Signal/MLS, and legacy FIPS-validated HSMs where `KMAC256` is unavailable.

---

### 3.4 Hybrid CSPRNG, Entropy Hardening & Hedged Randomness

* **The Dual_EC_DRBG Lesson:** Early NIST SP 800-90 included `Dual_EC_DRBG`, an elliptic-curve generator widely analyzed as containing a kleptographic backdoor enabling full internal-state recovery from a single output block; NIST formally excised it in **SP 800-90A Rev. 1**. Relying on any single opaque DRBG or single hardware entropy source creates a catastrophic single point of failure (especially lethal for lattice/ECDSA nonces and KEM encapsulation seeds).
* **CTQC Hybrid RBG Architecture (Aligned with NIST SP 800-90A/B/C):**
  1. **Multi-Source Entropy Conditioning:** Collect raw entropy from at least two independent sources (OS CSPRNG: `getrandom()` / `BCryptGenRandom` / `SecRandomCopyBytes`, plus CPU hardware RNG `RDSEED`/`RNDR` and/or timing-jitter entropy per SP 800-90B) and condition via `SHAKE256` (extracting $\ge 512$ bits of seed material).
  2. **XOR-Combined Dual-DRBG:** Instantiate **two mathematically independent DRBGs** seeded from independent derived slices:
     * $\text{DRBG}_A$: **SHAKE256 / Hash_DRBG (SHA3-512)** (sponge/hash-based, SP 800-90A lineage)
     * $\text{DRBG}_B$: **ChaCha20-DRBG** or **AES-256-CTR_DRBG** (ARX stream cipher or block-cipher-based)
     * Output: $R = \text{DRBG}_A.\text{Next}(L) \oplus \text{DRBG}_B.\text{Next}(L)$, with immediate forward-secure state ratcheting (backtracking resistance) and periodic reseeding. Even if one DRBG contains a hidden kleptographic trapdoor or bias, the XOR output remains computationally indistinguishable from uniform randomness.
* **Mandatory Hedged Randomness (FIPS 204 §3.6.1 & KEM Encapsulation):**
  * **ML-DSA Hedged Signing:** Purely deterministic ML-DSA is vulnerable to **differential fault injection** and side-channel power/EM attacks; purely randomized signing collapses if the RNG fails. **FIPS 204 Section 3.6.1** defaults to **hedged signing**, mixing fresh 32-byte RBG output `rnd` with the secret key seed $K$ and message representative $\mu$ inside `SHAKE256`. Even a completely stuck RNG degrades gracefully to deterministic security, while fresh entropy defeats fault injection.
  * **Hedged KEM Encapsulation:** Similarly, derive KEM encapsulation randomness $m$ by hashing fresh Hybrid-RBG bytes together with a domain separator, a monotonic counter, and the target recipient public key digest (`m = SHAKE256("CTAI-HEDGE-KEM" || rbg_bytes || counter || pk_dig, 32)`).

---

### 3.5 Cryptographic Agility & Anti-Downgrade Envelope Format (`RFC 7696`)

Following **RFC 7696** (*"Guidelines for Cryptographic Algorithm Agility and Selecting Mandatory-to-Implement Algorithms"*), CTQC's wire format must make downgrade, algorithm-confusion, and parameter-stripping attacks structurally impossible:

```text
+-------------------------------------------------------------------------+
| CTQC Versioned Anti-Downgrade Envelope (v1)                 |
+-------------------------------------------------------------------------+
| Magic (4 B)         : 0x43 0x54 0x50 0x51 ("CTPQ")                      |
| WireVersion (2 B)   : 0x0001 (immutable major/minor framing version)    |
| CipherSuiteID (4 B) : Explicit immutable registry ID mapping:           |
|                       [KEM Combiner | Sig Combiner | AEAD | CMT-4 | KDF]|
| Flags (2 B)         : Reserved / strict canonicality bits (must be 0)   |
| HeaderLen (4 B)     : Total byte length of authenticated header         |
| KeyIDs & KEM CTs    : Length-prefixed component ciphertexts (ct_1..ct_n)|
| Nonce (24 or 32 B)  : Full AEAD nonce (e.g., 24 B XChaCha / 32 B AEGIS) |
| AppAADLen + AppAAD  : Optional application-layer associated data        |
+-------------------------------------------------------------------------+
| Payload Ciphertext  : AEAD-encrypted payload                            |
| Committing Tag (T*) : 32 B (256-bit) or 48 B (384-bit) CTX / HtE.UtC    |
| Composite Sig (opt) : Dual-PQC / RFC 10073 signature over Header || C*  |
+-------------------------------------------------------------------------+
```

#### Four Strict Anti-Downgrade Invariants
1. **Zero Implicit Fallback:** Receivers maintain an explicit minimum-security policy allowlist of `CipherSuiteID` values. Any unknown, deprecated, classical-only, or non-committing suite ID is **hard-rejected immediately before key derivation or decryption**.
2. **Total Header-to-AAD & KDF Binding:** The **entire raw binary header** (`Magic || WireVersion || CipherSuiteID || Flags || HeaderLen || KeyIDs || KEM CTs || Nonce || AppAAD`) is injected verbatim as:
   * The `ctx` / `suite_id` input to the Triple-Hedge KEM Combiner (`CTAI-TripleKEM-Combine`),
   * The `A` (Associated Data) input to both the base AEAD and the `CTX` / `HtE.UtC` committing tag $T^* = H(K, N, A_{\text{full}}, T)$, and
   * The `ctx` / transcript input to the composite signature over `Header || C*`.
3. **Key-to-Suite Pinning:** Every cryptographic keypair/seed is bound at generation time to a single `CipherSuiteID` (never reuse an ML-KEM or X25519 key across a hybrid suite and a standalone classical/PQ suite—eliminating cross-protocol key-confusion attacks like the one identified in PQXDH v1 analysis).
4. **Canonical Length-Prefixed Parsing:** All variable-length fields use explicit big-endian length prefixes (`u64_be` or SP 800-185 `encode_string`), disallowing ambiguous concatenation boundaries or trailing garbage bytes.

---

## Primary Open-Access PDFs & RFCs Catalog

All URLs below were verified via primary authoritative registries (IACR ePrint, RFC Editor, IETF Datatracker, NIST CSRC, USENIX, arXiv, and official vendor/protocol repositories).

### KEM Combiners, Binding Security & Hybrid Signatures
| Reference | Authors / Working Group | Year / Venue | Verified Direct Open-Access URL |
| :--- | :--- | :--- | :--- |
| **KEM Combiners** | F. Giacon, F. Heuer, B. Poettering | PKC 2018 (ePrint 2018/024) | https://eprint.iacr.org/2018/024.pdf |
| **Hybrid KEMs and Authenticated Key Exchange** | N. Bindel, J. Brendel, M. Fischlin, B. Goncalves, D. Stebila | PQCrypto 2019 (ePrint 2018/903) | https://eprint.iacr.org/2018/903.pdf |
| **X-Wing: The Hybrid KEM You've Been Looking For** | M. Barbosa, D. Connolly, J. D. Duarte, A. Kaiser, P. Schwabe, K. Varner, B. Westerbaan | 2024 (ePrint 2024/039) | https://eprint.iacr.org/2024/039.pdf |
| **X-Wing IETF CFRG Draft** | D. Connolly, P. Schwabe, B. Westerbaan | IETF CFRG Internet-Draft | https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/ |
| **Hybrid KEMs Framework (Kitchen Sink & QSF)** | IRTF CFRG | IETF CFRG Internet-Draft | https://datatracker.ietf.org/doc/draft-irtf-cfrg-hybrid-kems/ |
| **Keeping Up with the KEMs (Binding Taxonomy)** | C. Cremers, A. Dax, N. Medinger | ACM CCS 2024 (ePrint 2023/1933) | https://eprint.iacr.org/2023/1933.pdf |
| **Unbindable Kemmy Schmidt (ML-KEM MAL-BIND Attacks)** | S. Schmieg | 2024 (ePrint 2024/523) | https://eprint.iacr.org/2024/523.pdf |
| **Transitioning to a Quantum-Resistant PKI (Non-Separability)** | N. Bindel, U. Herath, M. McKague, D. Stebila | PQCrypto 2017 (ePrint 2017/460) | https://eprint.iacr.org/2017/460.pdf |
| **A Note on Hybrid Signature Schemes (SNS / WNS)** | N. Bindel, B. Hale | 2023 (ePrint 2023/423) | https://eprint.iacr.org/2023/423.pdf |
| **RFC 10073: Composite ML-DSA for X.509 PKI** | M. Ounsworth, J. Gray, M. Pala, J. Klaussner, S. Fluhrer (IETF LAMPS) | Nov 2026 (Standards Track) | https://www.rfc-editor.org/info/rfc10073 |
| **RFC 10082: Composite ML-DSA for CMS** | IETF LAMPS | Nov 2026 | https://www.rfc-editor.org/info/rfc10082 |

### Post-Quantum Transport, AKE & Messaging Protocols
| Reference | Authors / Working Group | Year / Venue | Verified Direct Open-Access URL |
| :--- | :--- | :--- | :--- |
| **KEMTLS: Post-Quantum TLS Without Handshake Signatures** | P. Schwabe, D. Stebila, T. Wiggers | ACM CCS 2020 (ePrint 2020/534) | https://eprint.iacr.org/2020/534.pdf |
| **KEMTLS-PDK: More Efficient Post-Quantum KEMTLS with Pre-Distributed Keys** | P. Schwabe, D. Stebila, T. Wiggers | ESORICS 2021 (ePrint 2021/779) | https://eprint.iacr.org/2021/779.pdf |
| **Signal PQXDH Official Specification** | E. Kret, R. Schmidt (Signal) | 2023 (Updated v2) | https://signal.org/docs/specifications/pqxdh/ |
| **Formal Analysis of Signal's PQXDH (ProVerif & CryptoVerif)** | K. Bhargavan, C. Jacomme, F. Kiefer, R. Schmidt | USENIX Security 2024 | https://www.usenix.org/system/files/usenixsecurity24-bhargavan.pdf |
| **Security Analysis of Signal's PQXDH Handshake** | R. Fiedler, F. Günther | 2024 (ePrint 2024/702) | https://eprint.iacr.org/2024/702.pdf |
| **Signal SPQR: Sparse Post-Quantum Ratchet** | Signal Engineering / PQShield / Cryspen | Late 2025 | https://signal.org/blog/spqr/ |
| **Apple iMessage PQ3 Specification & Security Overview** | Apple Security Engineering and Architecture | Feb 2024 | https://security.apple.com/blog/imessage-pq3/ |
| **Security Analysis of the iMessage PQ3 Protocol (Computational)** | D. Stebila | Feb 2024 (ePrint 2024/357) | https://eprint.iacr.org/2024/357.pdf |
| **A Formal Analysis of Apple's iMessage PQ3 Protocol (Tamarin)** | F. Linker, R. Sasse, D. Basin | USENIX Security 2025 (ePrint 2024/1395) | https://eprint.iacr.org/2024/1395.pdf |
| **Rosenpass: Securing & Deploying Post-Quantum WireGuard** | K. Varner, B. Lipp, W. Zaeske, L. Schmidt | 2023 (Updated 2026) | https://rosenpass.eu/whitepaper.pdf |
| **Post Quantum Noise (PQNoise)** | Y. Angel, B. Dowling, A. Hülsing, P. Schwabe, F. J. Weber | ACM CCS 2022 (ePrint 2022/539) | https://eprint.iacr.org/2022/539.pdf |
| **RFC 10024: PQ/T Hybrid Key Agreement for TLS 1.3** | IETF TLS WG (`draft-ietf-tls-ecdhe-mlkem`) | Aug 2026 | https://www.rfc-editor.org/info/rfc10024 |
| **RFC 9180: Hybrid Public Key Encryption (HPKE)** | R. Barnes, K. Bhargavan, B. Lipp, C. Wood | Feb 2022 | https://www.rfc-editor.org/rfc/rfc9180.pdf |
| **Post-Quantum and PQ/T Hybrid Algorithms for HPKE** | R. Barnes, D. Connolly (IETF HPKE WG) | 2025–2026 Internet-Draft | https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/ |

### Symmetric, AEAD, Key Commitment, Hashing, CSPRNG & Agility
| Reference | Authors / Standards Body | Year / Venue | Verified Direct Open-Access URL |
| :--- | :--- | :--- | :--- |
| **Breaking Symmetric Cryptosystems Using Quantum Period Finding (Simon on GCM/GMAC)** | M. Kaplan, G. Leurent, A. Leverrier, M. Naya-Plasencia | CRYPTO 2016 (arXiv:1602.05973) | https://arxiv.org/pdf/1602.05973.pdf |
| **Message Franking via Committing AE (`ccAEAD`)** | P. Grubbs, J. Lu, T. Ristenpart | CRYPTO 2017 (ePrint 2017/664) | https://eprint.iacr.org/2017/664.pdf |
| **Fast Message Franking: From Invisible Salamanders to Encryptment** | Y. Dodis, P. Grubbs, T. Ristenpart, J. Woodage | CRYPTO 2018 (ePrint 2018/521) | https://eprint.iacr.org/2018/521.pdf |
| **How to Abuse and Fix AE Without Key Commitment** | A. Albertini, T. Duong, S. Gueron, S. Kölbl, A. Luykx, S. Schmieg | 2020 (ePrint 2020/1456) | https://eprint.iacr.org/2020/1456.pdf |
| **Partitioning Oracle Attacks** | J. Len, P. Grubbs, T. Ristenpart | USENIX Security 2021 (ePrint 2020/1491) | https://eprint.iacr.org/2020/1491.pdf |
| **Efficient Schemes for Committing AE (`CMT-1`/`CMT-4`, `HtE.UtC`)** | M. Bellare, V. T. Hoang | EUROCRYPT 2022 (ePrint 2022/268) | https://eprint.iacr.org/2022/268.pdf |
| **On Committing Authenticated Encryption (`CTX`)** | J. Chan, P. Rogaway | ESORICS 2022 (ePrint 2022/1260) | https://eprint.iacr.org/2022/1260.pdf |
| **Key Committing Security Analysis of AEGIS** | T. Isobe, M. Rahman | 2023 (ePrint 2023/1495) | https://eprint.iacr.org/2023/1495.pdf |
| **RFC 8452: AES-GCM-SIV Nonce Misuse-Resistant AE** | S. Gueron, A. Langley, Y. Lindell | Apr 2019 | https://www.rfc-editor.org/rfc/rfc8452.pdf |
| **RFC 10032: The AEGIS Authenticated Encryption Algorithms** | F. Denis, S. Lucas (IRTF CFRG) | Sept 2026 | https://www.rfc-editor.org/info/rfc10032 |
| **Deoxys v1.41 (CAESAR Defense-in-Depth Winner)** | J. Jean, I. Nikolić, T. Peyrin, Y. Seurin | Oct 2016 | https://competitions.cr.yp.to/round3/deoxysv141.pdf |
| **NIST SP 800-38D: Galois/Counter Mode (GCM) and GMAC** | M. Dworkin (NIST) | Nov 2007 | https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38D.pdf |
| **XChaCha: eXtended-nonce ChaCha and AEAD_XChaCha20_Poly1305** | S. Arciszewski (IRTF CFRG) | Internet-Draft | https://datatracker.ietf.org/doc/draft-irtf-cfrg-xchacha/ |
| **BLAKE3 Official Specification** | J. O'Connor, J.-P. Aumasson, S. Neves, Z. Wilcox-O'Hearn | 2020–2021 | https://github.com/BLAKE3-team/BLAKE3-specs/blob/master/blake3.pdf |
| **NIST FIPS 202: SHA-3 Standard (SHA3-512, SHAKE256)** | NIST | Aug 2015 | https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf |
| **NIST SP 800-185: SHA-3 Derived Functions (KMAC256, TupleHash)** | NIST | Dec 2016 | https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-185.pdf |
| **RFC 5869: HMAC-based Extract-and-Expand KDF (HKDF)** | H. Krawczyk, P. Eronen | May 2010 | https://www.rfc-editor.org/rfc/rfc5869.pdf |
| **NIST SP 800-90A Rev. 1: DRBGs (Excising Dual_EC_DRBG)** | NIST | Jun 2015 | https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-90Ar1.pdf |
| **NIST FIPS 204: ML-DSA Standard (Hedged Signing §3.6.1)** | NIST | Aug 2024 | https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf |
| **RFC 7696: Guidelines for Cryptographic Algorithm Agility** | R. Housley | Nov 2015 | https://www.rfc-editor.org/rfc/rfc7696.pdf |
