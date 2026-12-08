# Master Architecture & Cryptographic Specification: CTQC

> **Status:** `ACCEPTED` (v1.1.0 — Security, Key-Hygiene & Honesty Hardening; Approved 2026-12-07)
> **Version:** `1.1.0`
> **Date:** 2026-12-07
> **Capability Map:** [CAPABILITY-MAP.md](CAPABILITY-MAP.md)
> **ADRs:** [ADR-001](docs/decisions/ADR-001-dual-profiles-and-anti-monoculture.md) · [ADR-002](docs/decisions/ADR-002-triple-hedge-kem-and-dual-pqc-signatures.md) · [ADR-003](docs/decisions/ADR-003-nmr-cmt4-aead-and-dual-drbg.md) · [ADR-004](docs/decisions/ADR-004-verified-rust-core-sidechannel-and-fault-defenses.md) · [ADR-005](docs/decisions/ADR-005-wire-envelope-and-pq-protocol-layer.md)

---

## Approved Architecture Decisions & Scope Lock

1. **Primary Core Language & Toolchain:** Rust (`rustc 1.100.1`, Edition 2024, `#![no_std]` + `alloc` core). Core crates (`ctai-primitives`, `ctai-combiners`, `ctai-aead`, `ctai-envelope`) remain strictly `#![no_std]` + `alloc` and `#![forbid(unsafe_code)]` outside `hw_guard.rs`; multi-language integrations ship in `0.2.0-alpha.1` via dedicated edge crates `crates/ctai-ffi` (`bindings/c`, `bindings/python`, `bindings/java` Java 22–25 FFM) and `crates/ctai-wasm` (`bindings/js` Node.js & Browser WebAssembly).
2. **Interim Default Security Profile (`0x0102`):** **`0x0102` `CTAI-Sovereign-Max-Frodo`** (`DefaultSovereignSuite = CtaiSovereignMaxFrodo`) is the **Tier-2 unaudited interim default** pairing `X448` DH-KEM + structured MLWE (`ML-KEM-1024`) + unstructured plain LWE (`FrodoKEM-1344-SHAKE`, verified byte-for-byte against official ISO/IEC 18033-2 Amd 2 `PQCkemKAT_43088_shake.rsp` `COUNT=0`); `ML-DSA-87` + `SLH-DSA-SHAKE-256f`; and 100% SW-CT `XChaCha20-SIV` + Bellare–Hoang `RtC` 384-bit `CMT-4`. `0x0102` has **`PQ_KEM_FAMILY_COUNT = 1`** and **`HAS_UNSTRUCTURED_OR_NON_LATTICE_PQ = true`** (structured + unstructured LWE are NOT counted as two distinct PQ mathematical families). **`0x0101` `CTAI-Sovereign-Max-HQC`** (`PQ_KEM_FAMILY_COUNT = 2`) is accepted by `MinimumPolicy::sovereign_max` and *required* by `MinimumPolicy::sovereign_max_non_lattice`, while `hqc-kem 0.1.0-rc.0`'s decapsulation-time sampler (`pke.rs:147-150`, `sampling.rs:78-83,135-154`) and pre-FIPS-207 wire format are tracked in [docs/tier2-audit-checklist.md](docs/tier2-audit-checklist.md); finalized **FIPS 207 `0x0111`** passing Gate 5 + external audit will restore non-lattice PQ diversity as default. **`0x0301` `CNSA-2.0-Strict`** is opt-in and rejected by `MinimumPolicy::sovereign_max`.
3. **Classic McEliece Policy:** Excluded from default profiles behind `legacy-mceliece-hybrid-only` (`0x0F01`), never standalone (GIJS `ePrint 2026/1630` Aug 2026 / BSI Germany Oct 1, 2026 advisory). Note: `0x0F01` is currently reserved as a primitives/AEAD code-point stub pending an audited Classic McEliece backend in `ctai-primitives`/`ctai-combiners`/`ctai-envelope`.
4. **Standards & Audit Honesty:** Every crate's exact verification and external audit scope is stated verbatim in §3 and [docs/tier2-audit-checklist.md](docs/tier2-audit-checklist.md); pre-standard `HQC-256` (NIST IR 8545 -> future FIPS 207) uses versioned `SuiteId`s so final FIPS 207 changes allocate clean new code points (`0x0111`/`0x0113`).

---

## 1. Objective & Quantified Superiority vs. NSA CNSA 2.0

Build **CTQC**, a memory-safe, crypto-agile post-quantum protection library closing every mathematical, binding, AEAD, protocol, operational, and implementation blind spot in **NSA CNSA 2.0** while retaining explicit DoD/NSS compliance interoperability.

| Security Axis | NSA CNSA 2.0 (FAQ v2.2 Oct 2026) | CTQC (`0x0102` Interim Default / `0x0101` Non-Lattice Hedge) | Primary References |
|---|---|---|---|
| **Key Establishment Diversity** | Structured cyclotomic module lattices only (`ML-KEM-1024`) | **Triple-Hedge KEM:** Interim default **`0x0102`** pairs `X448` + structured MLWE `ML-KEM-1024` + unstructured plain LWE `FrodoKEM-1344-SHAKE` (eliminating ring/module structure within LWE; `PQ_KEM_FAMILY_COUNT = 1`, `HAS_UNSTRUCTURED_OR_NON_LATTICE_PQ = true`); non-lattice hedge **`0x0101`** (`X448` + `ML-KEM-1024` + `HQC-256`, `PQ_KEM_FAMILY_COUNT = 2`) available opt-in pending FIPS 207 `0x0111` | FIPS 203; IR 8545; ISO/IEC 18033-2 Amd 2 (2026); `ePrint 2026/1593`; `ePrint 2026/1630` |
| **KEM Combiner & Binding** | Discourages hybrids; standalone FIPS 203 `ML-KEM` lacks `MAL-BIND-K-PK` on rejection | **2-Stage `CTAI-KEM-COMB-v1`:** GHP18 Split-Key XOR-of-`KMAC256` (IND-CCA2 PRF extraction) followed by **outer QROM collision-resistant `SHAKE256` binding hash** over `(S_xor \|\| transcript)` -> QROM IND-CCA2 + `MAL-BIND-K-PK` + `MAL-BIND-K-CT` (`0x0301` retains raw FIPS 203 `ML-KEM-1024` + ciphertext-salted `HKDF-SHA-512`) | `GHP18` (`2018/024`); Cremers et al. CCS 2024 (`2023/1933`); Schmieg (`2024/523`); SP 800-227 |
| **General / Software Signatures** | `ML-DSA-87` + **stateful** `LMS`/`XMSS` (total compromise on state reuse) | **Stateless Dual-PQC (`CTAI-SIG-COMB-v1`):** `ML-DSA-87` + stateless `SLH-DSA-SHAKE-256s/f` (WNS + EUF-CMA, native FIPS 204 & 205 `ctx` on BOTH); exact **`RFC 10073` `ML-DSA-65 + Ed25519`** (`0x0201`); LMS/XMSS forbidden in software *(FIPS 205 §11.2.2 `SLH-DSA-SHA2-256s/f` using `SHA-512` reserved for v0.2 `CTAI-Capsule`)* | FIPS 204 & 205 §11.2.2; SP 800-208; RFC 10073 §6 (Nov 2026); Bindel–Hale (`2023/423`) |
| **Authenticated Encryption** | `AES-256` (`AES-256-GCM`: nonce-reuse collapse, non-committing, Q2 Simon on GMAC) | **Bellare–Hoang §7 `RtC` MRAE-Preserving `CMT-4` AEAD (`CTAI-AEAD-CMT4-v1`):** 100% SW-CT **`XChaCha20-SIV`** (`0x0102` interim default) or `AES-256-GCM-SIV` (`0x0101`) with message-dependent `P = KMAC256(K_root, ... \|\| T_base, 384b / 512b)` preserving **formal Q1 MRAE privacy and chosen-key Keccak sponge `CMT-4` commitment** *(Q1-scoped; see §2.4)* | RFC 8452; Bellare–Hoang §7 (`2022/268`); `2020/1491`; `arXiv:1602.05973`; `2023/1495` |
| **Hashing, XOF & Transcripts** | `SHA-384`/`SHA-512` only | `SHA3-512` / `SHAKE256` / `KMAC256` + **`CtaiTranscript` over `STROBE-256` ($c = 512$)** | FIPS 202; SP 800-185; `STROBE` (`2017/003`); `2023/691` |
| **CSPRNG / Entropy** | Single DRBG | Reproducible **Dual-PRNG (`CTAI-DRBG-v1`)**: Keccak-f[1600] ($r=1088, c=512$) `SpongePRNG ⊕ ChaCha20-FastKeyErasure` (`SHA-512`-decoupled reseed) + `MADV_WIPEONFORK`/PID fork guard (defense-in-depth, distinct from SP 800-90C) + compliant SP 800-90A `CTR_DRBG(AES-256)` w/ SP 800-90B OS entropy for `0x0301` | SP 800-90A/B/C; Keccak `SpongePRNG`; Bernstein FKE; VMGenID spec |
| **Wire Framing & Agility** | None | Frozen canonical `CTAI-PQ-ENV v1` (`0x01..0x04`), hardened **Sign-then-Encrypt (`StE`, `CTAI-STE-v2`)**, epoch-bound keys (`key_epoch` inside `pk_bundle_dig`), stateful `StreamSealer`/`StreamOpener`, granular `MinimumPolicy` on seal & open, unified branchless **`XChaCha20-SIV` (`56 B`)** DEK wrap | RFC 7696; RFC 10024 |
| **Session Protocols & Threshold (v0.2+)** | None | Deferred past `v1.0`: dual-cadence $\mathbb{F}_{2^{16}}$ SPQR (`ML-KEM-1024 + HQC-256`), `KEMTLS`/`PQ-Noise`, `PQ-TreeKEM`, `RFC 9807` OPAQUE+KEM / `OCAKE`; `Mithril` (FIPS 204, $N \le 8$) & `TRaccoon`/`Hermine` ($N \le 64$) | Signal SPQR; Schwabe CCS 2020; RFC 9420 & 9807; `2026/013`; `2026/419` |
| **Implementation Assurance** | No verification, CT, or fault mandate | `#![no_std]` Rust core (`libcrux` F* kernels, official KAT-verified `FrodoKEM-1344-SHAKE`, `safegcd`, `zeroize`/guarded `FEAT_DIT`), verify-after-sign + opt-in dual-exec, 6-gate `ctai-verify` + ProVerif 2.05 (`16/16` queries) | `2024/1049`; `CVE-2024-37880`; GoFetch USENIX 2024; `BINSEC/Haunted` NDSS 2021 |

---

## 2. Normative Cryptographic & Wire Specifications (Frozen for v0.1 / v0.1.1)

### 2.1 Algorithm ID (`AlgId`, `u16be`) & Suite Registry (`SuiteId`, `u16be`)

#### Frozen `AlgId` Code Points
| `AlgId` | Primitive | Wire Key / CT / Sig Sizes |
|---|---|---|
| `0x0001` | `X25519` DH-KEM (`RFC 7748` + `RFC 9180` encap) | `pk=32 B`, `ct=32 B`, `ss=32 B` |
| `0x0002` | `X448` DH-KEM (`RFC 7748` + `RFC 9180` encap) | `pk=56 B`, `ct=56 B`, `ss=56 B` |
| `0x0010` | `ML-KEM-768` (`FIPS 203`) | `pk=1,184 B`, `ct=1,088 B`, `ss=32 B` |
| `0x0011` | `ML-KEM-1024` (`FIPS 203`) | `pk=1,568 B`, `ct=1,568 B`, `ss=32 B` |
| `0x0020` | `HQC-256` (`FIPS 207` / `HQC v5.0.0` / `NIST IR 8545`) | `pk=7,237 B`, `ct=14,421 B`, `ss=32 B` |
| `0x0021` | `FrodoKEM-1344-SHAKE` (`ISO/IEC 18033-2 Amd 2`) | `pk=21,520 B`, `ct=21,696 B`, `ss=32 B` |
| `0x0022` | `Classic-McEliece-8192128f` *(feature-gated)* | `pk=1,357,824 B`, `ct=208 B`, `ss=32 B` |
| `0x0101` | `Ed25519` (`RFC 8032`) | `pk=32 B`, `sig=64 B` |
| `0x0110` | `ML-DSA-65` (`FIPS 204`) | `pk=1,952 B`, `sig=3,309 B` |
| `0x0111` | `ML-DSA-87` (`FIPS 204`) | `pk=2,592 B`, `sig=4,627 B` |
| `0x0120` | `SLH-DSA-SHAKE-256s` (`FIPS 205`) | `pk=64 B`, `sig=29,792 B` |
| `0x0121` | `SLH-DSA-SHAKE-256f` (`FIPS 205`) | `pk=64 B`, `sig=49,856 B` |

#### Frozen `SuiteId` Registry
| `SuiteId` | Profile Name | KEM Stack | Signature Stack | AEAD + `RtC` `CMT-4` & MRAE | DEK Wrap Alg | Wire Tag |
|---|---|---|---|---|---|---|
| `0x0101` | **`CTAI-Sovereign-Max-HQC`** *(Non-Lattice Hedge; Pre-FIPS-207)* | `X448` (`0x0002`) + `ML-KEM-1024` (`0x0011`) + `HQC-256` (`0x0020`) | `ML-DSA-87` + `SLH-DSA-SHAKE-256s` (`CTAI-SIG-COMB-v1`) | `AES-256-GCM-SIV` + `RtC-384` (**MRAE = Yes**, **CMT-4 = 384b**) | `XChaCha20-SIV` (`56 B`) | `64 B` (`16 + 48`) |
| `0x0102` | **`CTAI-Sovereign-Max-Frodo`** *(Tier-2 Unaudited Interim Default)* | `X448` (`0x0002`) + `ML-KEM-1024` (`0x0011`) + `FrodoKEM-1344-SHAKE` (`0x0021`) | `ML-DSA-87` + `SLH-DSA-SHAKE-256f` (`CTAI-SIG-COMB-v1`) | **`XChaCha20-SIV`** + `RtC-384` (**MRAE = Yes**, **100% SW CT**, **CMT-4 = 384b**) | `XChaCha20-SIV` (`56 B`) | `72 B` (`24 + 48`) |
| `0x0103` | **`CTAI-Sovereign-Balanced`** *(Non-MRAE)* | `X25519` (`0x0001`) + `ML-KEM-1024` (`0x0011`) + `HQC-256` (`0x0020`) | `ML-DSA-87` + `Ed25519` (**`CTAI-SIG-COMB-v1`**, *NOT RFC 10073*) | `XChaCha20-Poly1305` + `RtC-384` (**MRAE = No**, **100% SW CT**, **CMT-4 = 384b**) | `XChaCha20-SIV` (`56 B`) | `64 B` (`16 + 48`) |
| `0x0112` | **`CTAI-Sovereign-Turbo-MRAE`** *(v0.3 Additive High-Frequency MRAE)* | `X448` (`0x0002`) + `ML-KEM-1024` (`0x0011`) + `FrodoKEM-1344-SHAKE` (`0x0021`) | `ML-DSA-87` + `SLH-DSA-SHAKE-256f` (`CTAI-SIG-COMB-v1`) | `AES-256-GCM-SIV` + `TurboSHAKE256 RtC-384` (**MRAE = Yes**, **CMT-4 = 384b**) | `XChaCha20-SIV` (`56 B`) | `64 B` (`16 + 48`) |
| `0x0113` | **`CTAI-Sovereign-Turbo-SW-MRAE`** *(v0.3 Additive 100% SW CT MRAE)* | `X448` (`0x0002`) + `ML-KEM-1024` (`0x0011`) + `FrodoKEM-1344-SHAKE` (`0x0021`) | `ML-DSA-87` + `SLH-DSA-SHAKE-256f` (`CTAI-SIG-COMB-v1`) | `XChaCha20-TurboSIV` + `TurboSHAKE256 RtC-384` (**MRAE = Yes**, **100% SW CT**, **CMT-4 = 384b**) | `XChaCha20-SIV` (`56 B`) | `72 B` (`24 + 48`) |
| `0x0114` | **`CTAI-Sovereign-Stream-AEGIS`** *(v0.3 Additive Opt-In Non-MRAE HFT)* | `X448` (`0x0002`) + `ML-KEM-1024` (`0x0011`) + `FrodoKEM-1344-SHAKE` (`0x0021`) | `ML-DSA-87` + `SLH-DSA-SHAKE-256f` (`CTAI-SIG-COMB-v1`) | `AEGIS-256` (`RFC 10032`) + `TurboSHAKE256 CTX-384` (**MRAE = No**, **CMT-4 = 384b**, requires `sovereign_stream_hft`) | `XChaCha20-SIV` (`56 B`) | `48 B` (`CTX-384`) |
| `0x0201` | **`CTAI-Interop-XWing`** | `X-Wing` (`X25519` + `ML-KEM-768`, `draft-connolly-cfrg-xwing-kem-11`) | `ML-DSA-65` + `Ed25519` (**Exact `RFC 10073`** + `CTAI-R10073-v1` ctx) | `AES-256-GCM-SIV` + `RtC-384` (**MRAE = Yes**, **CMT-4 = 384b**) | `XChaCha20-SIV` (`56 B`) | `64 B` (`16 + 48`) |
| `0x0301` | **`CNSA-2.0-Strict`** *(Opt-in)* | `ML-KEM-1024` (raw FIPS 203; no combiner) | `ML-DSA-87` (raw FIPS 204 + `CTAI-CNSA2` ctx) | `AES-256-GCM` (`SP 800-38D`, **MRAE = No**, **CMT-4 = No**, **`MultiRecip (0x02)` FORBIDDEN**) | *N/A (Forbidden)* | `16 B` |
| `0x0F01` | **`CTAI-Archive-McEliece-Hybrid`** *(Feature-gated)* | `X448` + `ML-KEM-1024` + `Classic-McEliece-8192128f` | `ML-DSA-87` + `SLH-DSA-SHAKE-256s` (`CTAI-SIG-COMB-v1`) | `AES-256-GCM-SIV` + `RtC-512` (**MRAE = Yes**, **CMT-4 = 512b**) | `XChaCha20-SIV` (`56 B`) | `80 B` (`16 + 64`) |

### 2.2 Two-Stage Split-Key + QROM-Binding KEM Combiner (`CTAI-KEM-COMB-v1`)

1. **Epoch-Bound Seed-Only Private Keys & Key Serialization:**
   - Every `DecapsulationSeed<S>` and `EncapsulationKey<S>` permanently embeds **`key_epoch: u32`** (fixed at KeyGen — a sender cannot forge a newer epoch onto an old public key!). `EncapsulationKey::from_validated_parts` and `VerifyingKey::from_validated_parts` return `Result<Self, CtaiError>` and strictly validate `SuiteId`, `key_epoch`, exact `AlgId` order, exact component byte lengths, zero trailing bytes, and recomputed `SHA3-512` digests.
   - Hybrid suites store `root_seed: [u8; 64]` + `key_epoch: u32` and expand component seeds deterministically via `KMAC256(K = root_seed, X = u16be(suite_id) || u32be(key_epoch) || u16be(alg_id) || u8(role), L = L_i, S = "CTAI-SEED-EXP-v1")` (`role=0xFF` yields `sk_reject_seed [32 B]`). `0x0301` stores raw FIPS 203 `(d || z)` seed directly for ACVP interop, and `ml_kem.rs` explicitly zeroizes expanded `MlKemPrivateKey` material during both `public_key_from_seed` and `decapsulate_from_seed`.
   - **Composite Public Key & Ciphertext Wire Encoding:** Strictly fixed-order concatenation in the `AlgId` order declared in §2.1: `u16be(suite_id) || u32be(key_epoch) || [u16be(alg_i) || u32be(|pk_i|) || pk_i]_{i=1..k}` (and identically for composite `kem_ct` without `key_epoch`). Zero trailing bytes permitted.
2. **Epoch-Bound Per-Component & Bundle Public Key Digests:**
   $$\text{pk\_dig}_i = \text{SHA3-512}\bigl(\text{"CTAI-PK-v1"} \parallel \text{u16be}(\text{alg}_i) \parallel \text{u32be}(\text{key\_epoch}) \parallel \text{u32be}(|\text{pk}_i|) \parallel \text{pk}_i\bigr)$$
   $$\text{pk\_bundle\_dig} = \text{SHA3-512}\bigl(\text{"CTAI-PKB-v1"} \parallel \text{u16be}(\text{suite\_id}) \parallel \text{u32be}(\text{key\_epoch}) \parallel \text{u8}(k) \parallel \text{pk\_dig}_1 \parallel \dots \parallel \text{pk\_dig}_k\bigr)$$
3. **Two-Stage Combiner (`0x0101`/`0x0102`/`0x0103`/`0x0F01`) & Exact `X-Wing` (`0x0201`):**
   - Component 1 (`X25519`/`X448`) in `0x0101`–`0x0103` and `0x0F01` is instantiated as **DH-KEM** (`RFC 9180` §4.1: ephemeral keypair `(ek_e, sk_e)`, `ct_1 = ek_e`, `ss_1 = DH(sk_e, pk_1)`, constant-time all-zero check substituting `KMAC256(sk_reject_seed, u16be(alg_1) || u32be(|ct_1|) || ct_1, 8*|ss_1|, "CTAI-DH-REJ-v1")`).
   - Full transcript:
     $$\text{transcript} = \text{u16be}(\text{suite\_id}) \parallel \text{u32be}(\text{key\_epoch}) \parallel \text{u8}(k) \parallel \big\|_{i=1}^{k} \bigl(\text{u16be}(\text{alg}_i) \parallel \text{u32be}(|\text{ct}_i|) \parallel \text{ct}_i \parallel \text{pk\_dig}_i\bigr)$$
   - **Stage 1 (GHP18 Split-Key PRF Extraction — IND-CCA2 if $\ge 1$ component is IND-CCA2; post-quantum IND-CCA2 if $\ge 1$ PQ component survives quantum cryptanalysis):**
     $$t_i = \text{KMAC256}\bigl(K = \text{ss}_i,\; X = \text{u16be}(\text{alg}_i) \parallel \text{transcript},\; L = 512,\; S = \text{"CTAI-KEM-SPLIT-v1"}\bigr), \qquad S_{\text{xor}} = \bigoplus_{i=1}^{k} t_i$$
   - **Stage 2 (QROM Collision-Resistant Outer Binding Hash — enforces `MAL-BIND-K-PK` & `MAL-BIND-K-CT` under attacker-chosen malicious keys/secrets):**
     $$\text{SS}_{\text{master}} = \text{SHAKE256}\bigl(\text{"CTAI-KEM-BIND-v1"} \parallel S_{\text{xor}} \parallel \text{transcript},\; 64\text{ bytes}\bigr)$$
   - **`0x0201` `X-Wing` (`draft-connolly-cfrg-xwing-kem-11` §§5.2–5.5):** Both encapsulation and decapsulation use **raw constant-time `X25519`** (`X25519DhKem::raw_encapsulate_deterministic` / `raw_dh`, zero all-zero rejection and zero reuse of ML-KEM seed `d`), computing `ss_xwing = SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel)` and outer-binding `SS_master = SHAKE256("CTAI-KEM-BIND-v1" || ss_xwing || transcript, 64 B)`.
   - *Security Theorem Statement:* For `CTAI-KEM-COMB-v1`, IND-CCA2 reduces to single-key KMAC256 PRF security of any surviving honest IND-CCA2 component (zero related-key assumption); `MAL-BIND-K-PK` and `MAL-BIND-K-CT` reduce to QROM collision resistance of the outer `SHAKE256` sponge over `(S_xor || transcript)`.
4. **Domain-Separated Subkey Derivation:**
   - `SingleRecip (0x01)` / `StreamChunk (0x04)` root AEAD key (`0x0101..0x0201`, `0x0F01`):
     $$K_{\text{root}} = \text{KMAC256}\bigl(K = \text{SS}_{\text{master}},\; X = \text{u16be}(\text{suite\_id}) \parallel \text{u8}(\text{envelope\_type}) \parallel \text{pk\_bundle\_dig} \parallel \text{u32be}(\text{key\_epoch}),\; L = 256,\; S = \text{"CTAI-SUBKEY-v1"}\bigr)$$
   - `MultiRecip (0x02)` per-recipient wrap key (strictly using `header_dig = SHA3-512(bytes[0..header_end])`, computed BEFORE recipient slots — zero circular dependency!):
     $$\text{KEK}_r = \text{KMAC256}\bigl(K = \text{SS}_{\text{master},r},\; X = \text{u16be}(\text{suite\_id}) \parallel \text{header\_dig} \parallel \text{pk\_bundle\_dig}_r \parallel \text{aead\_nonce},\; L = 256,\; S = \text{"CTAI-DEKWRAP-v1"}\bigr)$$
   - **`CNSA-2.0-Strict (0x0301)`:** Ciphertext-salted **`HKDF-SHA-512`** (`RFC 5869`, **`salt = SHA-512(kem_ct)`**, `info = "CTAI-CNSA2-v1" || u16be(0x0301) || u8(envelope_type) || u32be(key_epoch) || SHA-512(ek)`) deriving `K_enc [32 B] || base_iv [12 B]`. *Honest scoping:* salting `HKDF-Extract` binds derived `(K_enc, base_iv)` to `kem_ct`, without altering raw FIPS 203 `ML-KEM-1024` `SharedSecretMaster` (`32 B`) or claiming a standalone `MAL-BIND` reduction over raw FIPS 203 `ML-KEM` (which retains unsalted $m$-search / multi-target characteristics). For `StreamChunk (0x04)`, chunk nonce is strictly **`nonce_seq = base_iv XOR (0x0000_0000 || u64be(chunk_seq))`** with a single-use non-`Clone` ephemeral `ML-KEM-1024` key per stream (`chunk_seq < 2^32 - 1`), guaranteeing global IV uniqueness per SP 800-38D §8.

### 2.3 Composite Signatures (`RFC 10073` Exact Interop & `CTAI-SIG-COMB-v1`)

- **Accurate Security Claim:** Parallel composite signatures provide **EUF-CMA** (secure if either component holds) and **Weak Non-Separability (WNS)** (`ePrint 2023/423`), NOT SNS.
- **Exact `RFC 10073` (`0x0201`: `ML-DSA-65 + Ed25519`):** `Rfc10073MlDsa65Ed25519` implements RFC 10073 §2.2, §§3.2–3.3, and §6 verbatim using `"CompositeAlgorithmSignatures2025"`, exact RFC 10073 **ASCII `Label`** (`"COMPSIG-MLDSA65-Ed25519-SHA512"`, NOT encoded OID!), `u8(|ctx|) || ctx`, and `PH(M) = SHA-512(M)`. When invoked via `sign_message`/`verify_message`, caller `ctx` (`MAX_SIG_CONTEXT_BYTES = 220`) is prefixed with **`"CTAI-R10073-v1" || u8(domain_tag) || u32be(epoch) || ctx`** (`<= 239 B <= 255 B`) for cross-protocol and cross-domain isolation (while `0x0301` similarly prefixes `"CTAI-CNSA2" || u8(domain_tag) || u32be(epoch) || ctx`).
- **Dual-PQC & Balanced Composite (`CTAI-SIG-COMB-v1`: `0x0101`, `0x0102`, `0x0103`, `0x0F01`):**
  - Composite signature wire serialization: `u16be(suite_id) || u32be(key_epoch) || u16be(alg_1) || u32be(|sig_1|) || sig_1 || u16be(alg_2) || u32be(|sig_2|) || sig_2`.
  - Message representative $M'$ uses distinct domain tags: `"CTAI-ENV-SIG-v1"` (attached `StE` envelope), `"CTAI-SIGNED-ENV-v1"` (`0x03=Signed` container), or `"CTAI-MSG-SIG-v1"` (raw detached message), with caller `ctx.len() <= MAX_SIG_CONTEXT_BYTES (220 B)`:
    $$M' = \text{msg\_domain} \parallel \text{u16be}(\text{suite\_id}) \parallel \text{sig\_pk\_dig} \parallel \text{u8}(|\text{ctx}|) \parallel \text{ctx} \parallel \text{SHAKE256}(M, 64)$$
  - Passes native `ctx_alg = "CTAI-SIG-v1" || u16be(suite_id)` to **BOTH** FIPS 204 `ML-DSA-87` AND FIPS 205 `SLH-DSA-SHAKE-256` (`Ed25519` in `0x0103` signs $M'$ directly as Pure Ed25519).
- **Fault-Resistance Model (Accurately Scoped):**
  - Mandatory **verify-after-sign** recomputes $M'$ from $M$ and verifies both components before release. Under a **single computational fault during signing** (assuming intact verification pass & branch), this detects *Grafting Trees* `SLH-DSA` faults (`ePrint 2023/042`) and corrupt `ML-DSA` outputs.
  - Explicitly documented boundary: public verification cannot catch valid-but-leaking `ML-DSA` rejection-bound faults ($r_0, c\mathbf{t}_0$), nor multi-fault branch-skipping / post-check buffer corruption (which require hardware isolation/HSM). Opt-in `FaultHardenedDualExec` provides deterministic dual-run comparison for transient single-event faults.

### 2.4 Bellare–Hoang §7 `RtC` MRAE-Preserving `CMT-4` AEAD (`CTAI-AEAD-CMT4-v1`)

Fixes the UtC MRAE privacy break by binding **`T_base` (the message-dependent synthetic IV tag)** directly into the commitment `P`:

1. **Base AEAD Encryption:**
   - **`AES-256-GCM-SIV` (`0x0101`, `0x0201`, `0x0F01`):** True **Q1** MRAE (`RFC 8452`), 96-bit `N`, key `K_root` directly (GCM-SIV derives per-nonce enc/auth subkeys internally), outputs `(C, T_base [16 B])`. **Removed from `MultiRecip` DEK wrapping in v0.1.1.**
   - **`XChaCha20-SIV` (`0x0102` primary AEAD & unified `56 B` DEK wrap across all `ALLOWS_MULTI_RECIPIENT` suites — 100% SW-CT, Tier-2 bespoke composition):**
     - `K_siv = KMAC256(K_root, u16be(suite_id), 256, "CTAI-XSIV-MAC-v1")`
     - `K_enc = KMAC256(K_root, u16be(suite_id), 256, "CTAI-XSIV-ENC-v1")`
     - `T_base = SIV = KMAC256(K_siv, u16be(|N|) || N || u64be(|A_canon|) || A_canon || u64be(|M|) || M, 192, "CTAI-XSIV-TAG-v1")` (`24 B`)
     - `C = XChaCha20(K_enc, SIV) ⊕ M`
   - **`XChaCha20-Poly1305` (`0x0103` — Explicitly Non-MRAE):** 192-bit fresh `N`, key `K_root`, outputs `(C, T_base [16 B])`.
2. **Bellare–Hoang §7 `RtC` Message-Dependent Commitment `P` (384-bit Default / 512-bit Archive):**
   $$P = \text{KMAC256}\bigl(K = K_{\text{root}},\; X = \text{u16be}(\text{suite\_id}) \parallel \text{u16be}(|N|) \parallel N \parallel \text{u64be}(|A_{\text{canon}}|) \parallel A_{\text{canon}} \parallel T_{\text{base}},\; L \in \{384, 512\},\; S = \text{"CTAI-AEAD-RTC-v1"}\bigr)$$
   - **Formal Q1 MRAE Privacy Preserved:** For $M_0 \neq M_1$ under identical $(K_{\text{root}}, N, A_{\text{canon}})$, MRAE ensures $T_{\text{base},0} \neq T_{\text{base},1}$ are indistinguishable from uniform random strings, hence $P_0 \neq P_1$ are also indistinguishable from uniform random strings (Bellare–Hoang §7 `RtC` theorem, `ePrint 2022/268`).
   - **Explicit Q1 vs. Q2 Scoping:** Offline envelope decryption and classical/non-superposition online queries operate in **Q1**. **`AES-256-GCM-SIV` (`POLYVAL`) is NOT claimed to be Q2-Simon immune** under hypothetical fixed-nonce quantum-superposition queries (`arXiv:1602.05973`); `XChaCha20-SIV` eliminates algebraic `POLYVAL` in Q1/SW-CT via `KMAC256` + `XChaCha20`.
   - **Chosen-Key `CMT-4` Assumption:** Modeling Keccak-f[1600] `KMAC256` ($c = 512$ bits) as an indifferentiable random sponge in the QROM (`Bellare–Hoang §7` `ePrint 2022/268` `RtC` framework), finding distinct `(K, N, A, M)` colliding on `P` requires $\ge 2^{128}$ BHT / $\ge 2^{153.6}$ CNS / $2^{192}$ classical at 384 bits ($\ge 2^{170.7}$ BHT / $\ge 2^{204.8}$ CNS at 512 bits).
3. **Constant-Time Decrypt:** Compute `P_expected` in `Zeroizing<Vec<u8>>`, verify `ct_eq(P, P_expected)` AND base AEAD verification unconditionally via `subtle::Choice` (using `blind_tag_on_p_mismatch` on `AES-256-GCM-SIV`/`XChaCha20-Poly1305` and branchless `xchacha20_siv_open_detached_choice` on `XChaCha20-SIV`), wipe plaintext on `0`, and return `CtaiError::AuthenticationFailed`. DEK unwrapping exposes branchless `unwrap_dek_ct` returning `(Zeroizing<[u8; 32]>, Choice)`.

### 2.5 Reproducible Dual-PRNG (`CTAI-DRBG-v1`) & `CNSA-2.0-Strict` DRBG

- **`CTAI-DRBG-v1` (Defense-in-Depth Dual-PRNG — *not* claiming SP 800-90C formal certification):**
  - **Generator 1 (`Keccak1600-SpongePRNG`):** Standard Keccak-f[1600] permutation with rate $r = 1088$ bits (`136 B`), capacity $c = 512$ bits (`64 B`). Initialized by absorbing `"CTAI-PRNG-K-v1" || seed_1 [64 B]` with domain-separated pad `0x1F..0x80`. Each request ($\le 65,536$ B max per call) squeezes at most `136 B` per permutation, then executes **`forget()`** (zeros the 136-byte rate block and applies Keccak-f[1600]) for backtracking resistance. Reseeds absorb `"CTAI-PRNG-K-RESEED-v2" || u64be(|entropy|) || entropy` with `0x1F..0x80` padding and permute.
  - **Generator 2 (`ChaCha20-FastKeyErasure` — Zero Keccak Coupling):** Initialized with independent `seed_2 [32 B]` (derived separately from `seed_1` via domain-separated OS entropy read); each call generates `(new_key [32 B] || out_bytes)` under `nonce = 0`, immediately overwriting key state with `new_key`. Reseed is completely decoupled from Keccak via **`SHA-512("CTAI-PRNG-C-RESEED-v2" || key || u64be(|entropy|) || entropy)`** (taking the first 32 bytes as the new key), and `reseed_with_additional` mixes additional context via `SHA-512("CTAI-PRNG-ADD-v2" || ent_c || u64be(|additional|) || additional)`.
  - **Output, Feature Gate & Reseed:** `fill_bytes` generates Generator 1 and Generator 2 into disjoint `Zeroizing` buffers before XORing `out = G1(n) ⊕ G2(n)` into `dest`; deterministic reseed occurs every `1 MiB` of output via caller `EntropySource` (`#![no_std]` compatible). `CtaiDrbg::from_deterministic_seeds` is strictly gated behind `#[cfg(any(test, feature = "deterministic-testing"))]`.
  - **Fork & VM-Snapshot Boundary (`std` builds & `0x0301` Prohibition):** `MADV_WIPEONFORK` + `(pid, atfork_gen)` detection + per-call `32 B` OS entropy mixing protects against POSIX `fork()`. **Explicit VM-Snapshot Limitation:** Protecting against hypervisor VM snapshots requires guest/host **VMGenID** (`uapi-group.org/specifications/specs/vmgenid/`) OS RNG reseeding, and no user-space library can retroactively diverge a VM snapshot taken mid-operation *after* entropy read — which is why default/sovereign MRAE suites (`0x0102`/`0x0101`) enforce true MRAE! In particular, a live **`StreamSealer<Cnsa2Strict>` (`0x0301`)** holds deterministic non-MRAE `AES-256-GCM` stream nonce state (`base_iv XOR (0 || u64be(chunk_seq))`) and **MUST NEVER be VM-snapshotted, process-forked, or live-migrated mid-stream** (divergent continuations repeat an `AES-256-GCM` nonce and catastrophically break confidentiality and integrity; re-key a fresh stream or use an MRAE suite across any snapshot/migration boundary).
- **`CNSA-2.0-Strict (0x0301)` DRBG:** Dedicated NIST SP 800-90A **`CTR_DRBG(AES-256)`** with derivation function and mandatory per-call prediction-resistance reseed from SP 800-90B OS entropy source (`BCryptGenRandom` / `getrandom` / `SecRandomCopyBytes`).

### 2.6 Frozen Canonical Binary Wire Envelope (`CTAI-PQ-ENV v1`)

#### Common Header (`16 + header_ext_len` bytes)
`magic ("CTPQ", 4 B) || version (0x01, 1 B) || envelope_type (1 B) || suite_id (u16be) || key_epoch (u32be) || flags (u16be) || header_ext_len (u16be <= 4096) || header_ext (sorted unique TLV: u16be tag || u16be len || val; reject unknown tag >= 0x8000)`

#### Permissible `(envelope_type, flags)` Matrix (All Other Bits/Combinations REJECTED; Zero Trailing Bytes!)
| `envelope_type` | Allowed `flags` | Exact Body Layout |
|---|---|---|
| `0x01 = SingleRecip` | `bit2=attached_sig` (`0x0004`, optional `StE`) | `kem_ct_len (u32be) || kem_ct || aead_nonce (12/24 B) || ciphertext_len (u64be) || ciphertext || auth_and_cmt_tag (16/64/72/80 B)` *(ZERO outer trailing bytes; when `bit2=1`, `ciphertext` encrypts inner `StE` payload below)* |
| `0x02 = MultiRecip` *(FORBIDDEN for `0x0301`)* | `bit2=attached_sig` (`0x0004`, recommended `StE`) | `aead_nonce (12/24 B) || recip_count (u16be, 1..=64) || recip_slot[0..recip_count] || ciphertext_len (u64be) || ciphertext || auth_and_cmt_tag (64/72/80 B)` *(ZERO outer trailing bytes; when `bit2=1`, `ciphertext` encrypts inner `StE` payload below)* |
| `0x03 = Signed` | `bit0=detached_sig` (`0x0001`, optional) | `payload_len (u64be, 0 if bit0=1) || payload || sig_len (u32be) || sig_bundle` |
| `0x04 = StreamChunk` | `0x0000` only (`bit2` FORBIDDEN) | `stream_id (16 B) || chunk_seq (u64be) || is_final (u8 ∈ {0,1}) || [if chunk_seq==0: kem_ct_len (u32be) || kem_ct] || aead_nonce (12/24/32 B) || ciphertext_len (u64be <= 16 MiB) || ciphertext || auth_and_cmt_tag` |
| `0x05 = SessionChannel` *(v0.3 Additive)* | `0x0000` only | **Handshake:** `header || session_id (16 B) || kem_ct_len (u32be) || kem_ct || [optional init_epoch_sig]`<br>**Data Frame (36 B fixed header, zero-alloc):** `magic ("CTPQ", 4 B) || ver (0x01) || 0x05 || suite_id (u16be) || flags_phase (u8: bit0=key_phase, bit1=rekey_frame) || dir (u8) || session_id (16 B) || rekey_epoch (u32be) || seq (u64be) || ct_len (u32be) || ciphertext || tag` (RFC 6479 64-bit sliding anti-replay window, automatic 1-bit QUIC Key Phase rotation `<= 2^20` frames, async Triple-Hedge PQ PCS rekey) |
| `0x07 = MerkleBatchSigned` *(v0.3 Additive)* | `0x0000` only | `header || leaf_count (u32be, 1..=65536) || merkle_root (64 B RFC 9162 blinded TurboSHAKE256) || sig_len (u32be) || sig_bundle (SigDomain::MerkleBatch)` + per-item compact `$O(\log_2 N)$` `MerkleInclusionProof` (`leaf_index || leaf_count || blind[32] || sib_count || siblings[*]`) |

- **`MultiRecip` `recip_slot` Normative Spec:**
  - `recip_id_tag (16 B) || kem_ct_len (u32be) || kem_ct || wrapped_dek (56 B XChaCha20-SIV across all ALLOWS_MULTI_RECIPIENT suites)`.
  - Wrap nonce = `KMAC256(K = KEK_r, X = header_dig || pk_bundle_dig_r || aead_nonce, L = 192, S = "CTAI-WRAP-NONCE-v1")` (`24 B`); wrap AAD = `header_dig || pk_bundle_dig_r || aead_nonce` (zero circularity with `A_canon`!).
  - **Mode homogeneity, duplicate rejection & unbiased slot shuffle:** Seal rejects duplicate recipients (`MalformedHeader`) and permutes slot order using unbiased division-free Fisher–Yates sampling. Open rejects mixed anonymous (`0x00^16`) + non-zero routing-hint slots (`MalformedHeader`) and rejects duplicate non-zero `recip_id_tag`s (`MalformedHeader`).
  - **End-to-end constant-time anonymous open:** When `recip_id_tag = 0x00^16` (**recipient-private anonymous mode**), `open_multi_recipient` decapsulates and runs branchless `unwrap_dek_ct` over all slots using `subtle::ConditionallySelectable`, derives a secret per-recipient dummy DEK `dummy_dek = KMAC256(recipient_sk.as_seed_bytes(), header_dig || aead_nonce, 256, "CTAI-DUMMY-DEK-v1")` (defeating active `[0u8; 32]`-forged membership timing oracles), selects `effective_dek` (`recovered_dek` if `found` else `dummy_dek`) in constant time, **unconditionally executes `open_detached` over the full payload ciphertext/tag regardless of `found`**, and combines `found & aead_ok` in constant time via `subtle::Choice` before failing or proceeding. Non-zero `KMAC256(pk_bundle_dig, aead_nonce, 128, "CTAI-RECIP-ID-v1")` is documented strictly as an unlinkable routing hint (observers holding candidate public keys can test membership against this hint).
  - **StreamChunk (`0x04`) sender-signature & size-bound invariants:** Both `StreamSealer::new` and `StreamOpener::new` reject `policy.require_sender_signature == true` with `PolicyViolation` (because `0x04` forbids `FLAG_ATTACHED_SIG`). `StreamSealer::seal_chunk` validates projected encoded chunk length against `max_envelope_bytes` *before* AEAD encryption (and poisons the sealer on any post-AEAD error), guaranteeing `Cnsa2Strict` AES-256-GCM never reuses a stream nonce on retry.
  - **Header `key_epoch` Invariant (Distinct from `SingleRecip`):** `seal_multi_recipient` validates `ek_r.key_epoch() >= policy.min_key_epoch` for **every** recipient $r$ and writes `header.key_epoch = min_r(ek_r.key_epoch())`. `open_multi_recipient` validates `recipient_sk.key_epoch() >= policy.min_key_epoch` AND `header.key_epoch >= policy.min_key_epoch` (allowing mixed-epoch recipient lists whose minimum meets policy, whereas `0x01`, `0x03`, and `0x04` enforce strict `wire_epoch == key.key_epoch()`). Every recipient's individual epoch remains bound inside `pk_bundle_dig_r` in `KEK_r`, `wrap_nonce`, `wrap_aad`, `CTAI-KEM-COMB-v1` transcript, and `StE` `sorted_digs`.
  - **Authorized-recipient threat boundary:** Full-prefix `A_canon` blocks *external* stripping/reordering/injection; blocking an *authorized recipient* (who holds the DEK) from modifying `ext_aad` or substituting the recipient set requires hardened `bit2=attached_sig` (`StE`) verified against a trusted sender `VerifyingKey<S>`!
- **Canonical Transcripts & Hardened Sign-then-Encrypt (`StE`, `CTAI-STE-v2`):**
  - `0x01`/`0x02`/`0x04` AEAD AAD: `A_canon = "CTAI-AAD-v1" || u64be(|wire_prefix|) || wire_prefix || u64be(|ext_aad|) || ext_aad` (where `wire_prefix = bytes[0 .. end_of(ciphertext_len)]`, covering header, `header_ext`, `kem_bundle`/`recip_slots`, `aead_nonce`, and `ciphertext_len`).
  - **Inner AEAD Plaintext for Signed `0x01`/`0x02` (`bit2 = 0x0004`, ZERO trailing inner or outer bytes):**
    - `0x01 SingleRecip`: `u64be(|M|) || M || u32be(|sig|) || sig_bundle`
    - `0x02 MultiRecip`: `u16be(n) || sorted_pk_bundle_dig[0..n] (64*n B, strictly ascending unique) || u64be(|M|) || M || u32be(|sig|) || sig_bundle`
  - **Signed `StE` Digest (`SigDomain::EnvelopeAttached = "CTAI-ENV-SIG-v1"`, caller `ctx = &[]`):**
    $$\text{recip\_set\_dig} = \begin{cases} \text{recipient\_pk.pk\_bundle\_digest()} & \text{for } \text{0x01 SingleRecip} \\ \text{SHA3-512}\bigl(\text{"CTAI-RECIPSET-v1"} \parallel \text{u16be}(n) \parallel \text{sorted\_digs}[0] \parallel \dots \parallel \text{sorted\_digs}[n-1]\bigr) & \text{for } \text{0x02 MultiRecip} \end{cases}$$
    $$M_{\text{ste}} = \text{SHA3-512}\bigl(\text{"CTAI-STE-v2"} \parallel \text{u16be}(\text{suite\_id}) \parallel \text{u8}(\text{env\_type}) \parallel \text{u32be}(\text{sender\_epoch}) \parallel \text{sender\_vk\_dig} \parallel \text{recip\_set\_dig} \parallel \text{SHA3-512}(\text{ext\_aad}) \parallel \text{SHA3-512}(M)\bigr)$$
    Pre-decapsulation `validate_attached_sig_policy` over `(header.flags, expected_sender_pk, policy)` runs **before** KEM decapsulation and AEAD decryption (`single.rs:151`, `multi.rs:260`), returning `PolicyViolation` (`policy.require_sender_signature && !has_sig` or `has_sig != expected_sender_pk.is_some()`) or `KeyEpochExpired` (`expected_sender_pk.key_epoch() < policy.min_key_epoch`) early on public header metadata; next follow wire body parsing (rejecting trailing outer bytes with `MalformedHeader`), KEM decapsulation, and AEAD decryption (`open_detached`, collapsing decryption/IV failures to `AuthenticationFailed`); then if `has_sig`, the opener checks inner `StE` framing (for `0x02`: `inner_recip_count == recip_count`, strictly ascending unique `sorted_digs`, and constant-time `recip_in_set` membership of `my_ek.pk_bundle_digest()`; plus zero inner trailing bytes via `parse_ste_msg_and_sig`) and verifies `sig_bundle` over `M_ste` against `expected_sender_pk` via `verify_message` (all post-AEAD failures collapsing to `AuthenticationFailed`).
  - `0x03 = Signed`: signs `SHA3-512(bytes[0 .. end_of(header_ext)] || u64be(|payload|) || payload || u64be(|ext_aad|) || ext_aad)` with `msg_domain = "CTAI-SIGNED-ENV-v1"`.

---

## 3. Tech Stack & Honest Dependency Audit-Tier Matrix

See [docs/tier2-audit-checklist.md](docs/tier2-audit-checklist.md) for the exact per-file findings and pre-v1.0 audit blockers.

| Component | Crate / Implementation | Honest Audit & Verification Tier | Scope & Constraints |
|---|---|---|---|
| **ML-KEM, SHA-3** | `libcrux-ml-kem`, `libcrux-sha3` | **Tier 1 (F* Verified: panic-free, memory-safe, functional & CT)** | Production-deployed in Firefox/NSS; `ml_kem.rs` zeroizes expanded `MlKemPrivateKey` on both `public_key_from_seed` and `decapsulate_from_seed`. Upstream `libcrux-sha3 0.0.12` `Shake256Xof`/`CShake256` lack `Zeroize` (private state fields; tracked pre-v1.0) |
| **KMAC256** | `libcrux-kmac` + streaming `CShake256` | **Tier 1.5 (F* Verified: runtime/memory safety)** | Cryptographic functional/CT audit tracked in `ctai-verify` |
| **ML-DSA** | `libcrux-ml-dsa` (portable + AVX2) | **Tier 1.5 (Core math F* verified; NEON parity tracked)** | Paired with verify-after-sign + opt-in dual-exec |
| **X25519 / Ed25519** | `x25519-dalek`, `ed25519-dalek` | **Tier 1 (Externally Audited CT)** | Constant-time Montgomery & Edwards arithmetic |
| **`AES-256-GCM-SIV`** | `aes-gcm-siv` (RustCrypto) | **Tier 1.5 (Underlying `aes`/`polyval` audited; `aes-gcm-siv` composition crate itself unaudited upstream)** | Used for `0x0101`/`0x0201`/`0x0F01` payload AEAD with `blind_tag_on_p_mismatch` closing 41 ns MAC failure oracle; **removed from `MultiRecip` DEK wrapping** in v0.1.1 |
| **`XChaCha20` / `Poly1305`** | `chacha20`, `chacha20poly1305` | **Tier 1 (Externally Audited CT)** | 100% software constant-time |
| **`XChaCha20-SIV`** | Owned `crates/ctai-aead/src/xchacha_siv.rs` (`KMAC256` + `chacha20::XChaCha20`) | **Tier 2 (No External Third-Party Audit Yet — Bespoke CTAI Composition)** | Upstream `chacha20` audit does not cover CTAI's custom SIV composition; Gate 4 `dudect` PASS (`0.549`) |
| **`FrodoKEM-1344-SHAKE`** | Owned pure-Rust `crates/ctai-primitives/src/kem/frodokem.rs` | **Tier 2 (No External Third-Party Audit Yet — Official KAT Verified)** | Byte-for-byte verified against official ISO/IEC 18033-2 Amd 2 `PQCkemKAT_43088_shake.rsp` `COUNT=0`; Gate 4 `dudect` decap `\|t\| = 0.772 < 4.5` PASS; awaits independent audit + Gate 5 |
| **`HQC-256`, `SLH-DSA-256`, `X448`** | `hqc-kem 0.1.0-rc.0`, `slh-dsa 0.2.0`, `x448 0.14.0-pre.12` | **Tier 2 (No External Third-Party Audit Yet)** | **`hqc-kem` pre-v1.0 blocker:** `pke.rs:147-150` regenerates secret `y` on every decrypt and `sampling.rs:78-83,135-154` has secret-dependent loop stop, rejection branch, and secret-indexed reads/writes; await FIPS 207 (`0x0111`). Zero `liboqs`/`tiny-keccak`/`memsec` (`deny.toml`) |
| **Secret Hygiene** | `subtle`, `zeroize`, minimal `libc`/`windows-sys` `mlock`/`VirtualLock` (`MemoryLockPolicy::BestEffort \| Strict`) | **Tier 1** | `PSTATE.DIT` (`DitGuard::enter()`) wired across KEM decaps & signing, guarded strictly by runtime `FEAT_DIT` (`std`) or `#[cfg(target_feature = "dit")]` (`#![no_std]`) |

---

## 4. Executable v0.1.1 Commands & 6-Gate Assurance Pipeline

```powershell
# 1. Build entire v0.1.1 Rust workspace
cargo build --workspace --all-targets --locked

# 2. Verify genuine #![no_std] compilation against a real no_std target (default-features disabled cleanly)
cargo check -p ctai-primitives -p ctai-combiners -p ctai-aead -p ctai-envelope --target thumbv7em-none-eabihf --no-default-features --locked

# 3. Unit, ACVP/KAT, FrodoKEM ISO Amd 2, RFC 8452/10073/X-Wing, StE, and negative abuse tests
cargo test --workspace --locked -- --skip dudect_
cargo test --workspace --features legacy-mceliece-hybrid-only --locked -- --skip dudect_

# 4. Gate 1: Format & Strict Clippy (including indexing_slicing to eliminate bounds panics)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings -D clippy::unwrap_used -D clippy::expect_used -D clippy::panic -D clippy::indexing_slicing

# 5. Gate 2: Portable-scalar tests + MIRI & Kani (Linux/nightly CI)
cargo test --workspace --features portable-scalar --locked -- --skip dudect_
cargo +nightly miri test --features portable-scalar -p ctai-combiners -p ctai-aead -p ctai-envelope
cargo kani --features portable-scalar -p ctai-envelope

# 6. Gate 3: Build dedicated release binary & scan crypto symbols + dependency helpers for div/idiv/udiv/sdiv
cargo build --release -p ctai-verify --bin ctai-verify-harness --locked
python ci/check_no_secret_div.py --binary target/release/ctai-verify-harness.exe --audit-all-crypto-deps

# 7. Gate 4: Empirical constant-time (dudect |t| < 4.5 across 8 classes) on release build
cargo test --release -p ctai-verify --test dudect_suite --locked -- --nocapture

# 8. Gate 5: Valgrind TIMECOP + BINSEC/Rel + BINSEC/Haunted (Spectre-PHT/STL) (Linux CI)
bash ci/run_timecop_binsec.sh

# 9. Gate 6: Synthetic fault-injection + negative abuse + harness benchmarks + supply-chain audit
cargo test --release -p ctai-verify --test fault_injection_suite --test negative_abuse_suite --locked
.\target\release\ctai-verify-harness.exe --bench
cargo audit --deny warnings
cargo deny check advisories licenses bans sources

# 10. Formal Symbolic Verification (ProVerif 2.05)
proverif formal/ctai_envelope_v1.pv
```

---

## 5. Misuse-Resistant Public API Contract (Including Signer Verification & Stateful Streams)

```rust
#![no_std]
#![deny(unsafe_code)] // #![forbid(unsafe_code)] on all modules except ctai_primitives::hw_guard and on ctai-combiners, ctai-aead, ctai-envelope
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

extern crate alloc;
use core::marker::PhantomData;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MinimumPolicy {
    pub min_pq_kem_families: u8,                   // 1 in sovereign_max (interim 0x0102); 2 in sovereign_max_non_lattice
    pub require_unstructured_or_non_lattice_pq: bool, // true by default (blocks 0x0201 and 0x0301)
    pub min_pq_sig_families: u8,                   // 2 by default (dual-PQC)
    pub min_nist_security_category: u8,            // 5 by default (3 in interop_xwing)
    pub require_cmt4_min_bits: usize,              // 384 by default
    pub require_mrae: bool,                        // true by default
    pub require_sender_signature: bool,            // false for anonymous sealed boxes, true for signed envelopes
    pub min_key_epoch: u32,                        // checked against BOTH wire epoch AND bound key epoch
    pub max_envelope_bytes: usize,                 // default 64 MiB
    pub max_stream_bytes: u64,                     // default 1 GiB aggregate stream DoS cap
}

impl MinimumPolicy {
    pub const fn sovereign_max(min_key_epoch: u32) -> Self;             // accepts 0x0102 & 0x0101
    pub const fn sovereign_max_non_lattice(min_key_epoch: u32) -> Self; // accepts 0x0101 / 0x0F01; rejects 0x0102
    pub const fn interop_xwing(min_key_epoch: u32) -> Self;             // accepts 0x0201 + sovereign suites
    pub const fn cnsa2_strict_opt_in(min_key_epoch: u32) -> Self;       // opt-in 0x0301 (MultiRecip still forbidden)
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DecapsulationSeed<S: Suite> {
    root_seed: [u8; 64],
    #[zeroize(skip)]
    key_epoch: u32, // cryptographically bound into pk_bundle_dig (prevents epoch spoofing!)
    #[zeroize(skip)]
    _suite: PhantomData<S>,
}

/// Validated public keys reject malformed wire bytes, lengths, and SHA3-512 digests on construction.
impl<S: Suite> EncapsulationKey<S> {
    pub fn from_validated_parts(
        wire_bytes: alloc::vec::Vec<u8>,
        key_epoch: u32,
        component_pk_digests: alloc::vec::Vec<[u8; 64]>,
        pk_bundle_digest: [u8; 64],
    ) -> Result<Self, CtaiError>;
}

/// One-shot & multi-recipient envelope APIs (symmetric expected_sender_pk.is_some() == has_sig enforcement).
pub fn seal_envelope<S: EnvelopeSuite, R: CtaiRng>(
    rng: &mut R,
    recipient_pk: &EncapsulationKey<S>,
    sender_sk: Option<&SigningSeed<S>>,
    plaintext: &[u8],
    aad: &[u8],
    policy: &MinimumPolicy,
) -> Result<alloc::vec::Vec<u8>, CtaiError>;

pub fn open_envelope<S: EnvelopeSuite>(
    recipient_sk: &DecapsulationSeed<S>,
    expected_sender_pk: Option<&VerifyingKey<S>>,
    envelope: &[u8],
    expected_aad: &[u8],
    policy: &MinimumPolicy,
) -> Result<zeroize::Zeroizing<alloc::vec::Vec<u8>>, CtaiError>;

pub fn open_multi_recipient<S: EnvelopeSuite>(
    recipient_sk: &DecapsulationSeed<S>,
    expected_sender_pk: Option<&VerifyingKey<S>>,
    envelope: &[u8],
    expected_aad: &[u8],
    policy: &MinimumPolicy,
) -> Result<zeroize::Zeroizing<alloc::vec::Vec<u8>>, CtaiError>;

/// Stateful streaming APIs (retains KEM root key, enforces strictly sequential chunk_seq,
/// rejects post-final chunks, and requires explicit `finish()` seeing `is_final == 1`).
pub struct StreamSealer<S: EnvelopeSuite> { /* non-Clone; owns ephemeral stream key + monotonic chunk_seq */ }
pub struct StreamOpener<'a, S: EnvelopeSuite> { /* tracks stream_id, expected_seq, bytes_opened, finalized */ }
```

---

## 6. Three-Tier Boundaries & Release Criteria

- **Always Do:** Enforce `MinimumPolicy` on BOTH seal and open; verify `key.key_epoch() >= policy.min_key_epoch` AND (`wire_epoch == key.key_epoch()` on `0x01`/`0x03`/`0x04`, or `header.key_epoch = min_r(epoch_r) >= policy.min_key_epoch` on `0x02 MultiRecip`); enforce symmetric `expected_sender_pk.is_some() == has_sig` on `0x01`/`0x02`; require zero inner and outer trailing bytes; run end-to-end CT dummy-key payload open on anonymous `0x02`; collapse all post-header crypto failures in constant time to `CtaiError::AuthenticationFailed`; recompute $M'$ from $M$ for verify-after-sign; zeroize expanded ML-KEM secret keys in `public_key_from_seed`; guard `PSTATE.DIT` behind `FEAT_DIT`; verify 6-gate `ctai-verify` + ProVerif `2.05` model checks.
- **Ask First:** Changing any `AlgId`, `SuiteId`, wire field, cryptographic dependency, or enabling `legacy-mceliece-hybrid-only`.
- **Never Do:** Never ship stateful `LMS`/`XMSS` in software; never allow standalone Classic McEliece; never allow `MultiRecip (0x02)` under `0x0301`; never VM-snapshot, process-fork, or live-migrate a live `StreamSealer<Cnsa2Strict>` (`0x0301`); never count `0x0102` structured+unstructured LWE as two PQ mathematical families; never deploy `0x0101`/`0x0103` (`hqc-kem 0.1.0-rc.0`) to production before FIPS 207 finalization + sampler remediation + external audit; never use message-independent `UtC` on MRAE suites; never link `liboqs`/`tiny-keccak`/`memsec`; never claim external audits that do not exist.
