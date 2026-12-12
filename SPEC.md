# Master Architecture & Cryptographic Specification: CTQC

> **Status:** `ACCEPTED` (v1.1.0 — Security, Key-Hygiene & Honesty Hardening; Approved 2026-12-07)
> **Version:** `1.1.0`
> **Date:** 2026-12-07
> **Capability Map:** [CAPABILITY-MAP.md](CAPABILITY-MAP.md)
> **ADRs:** [ADR-001](docs/decisions/ADR-001-dual-profiles-and-anti-monoculture.md) · [ADR-002](docs/decisions/ADR-002-triple-hedge-kem-and-dual-pqc-signatures.md) · [ADR-003](docs/decisions/ADR-003-nmr-cmt4-aead-and-dual-drbg.md) · [ADR-004](docs/decisions/ADR-004-verified-rust-core-sidechannel-and-fault-defenses.md) · [ADR-005](docs/decisions/ADR-005-wire-envelope-and-pq-protocol-layer.md)

---

## Approved Architecture Decisions & Scope Lock

1. **Primary Core Language & Toolchain:** Rust (`rustc 1.100.1`, Edition 2024, `#![no_std]` + `alloc` core). Core crates (`ctai-primitives`, `ctai-combiners`, `ctai-aead`, `ctai-envelope`) remain strictly `#![no_std]` + `alloc` and `#![forbid(unsafe_code)]` outside `ctai_primitives::hw_guard` (`hw_guard.rs`) and `ctai_primitives::simd_accel` (`simd_accel.rs`), which are the only `#[allow(unsafe_code)]` modules in core crates; multi-language integrations ship in `0.2.0-alpha.1` via dedicated edge crates `crates/ctai-ffi` (`bindings/c`, `bindings/python`, `bindings/java` JEP 238 Multi-Release JAR: Java 17/21 LTS JNI + Java 22–25 Panama FFM) and `crates/ctai-wasm` (`bindings/js` Node.js & Browser WebAssembly).
2. **Interim Default Security Profile (`0x0102`):** **`0x0102` `CTAI-Sovereign-Max-Frodo`** (`DefaultSovereignSuite = CtaiSovereignMaxFrodo`) is the **Tier-2 unaudited interim default** pairing `X448` DH-KEM + structured MLWE (`ML-KEM-1024`) + unstructured plain LWE (`FrodoKEM-1344-SHAKE`, verified byte-for-byte against official ISO/IEC 18033-2 Amd 2 `PQCkemKAT_43088_shake.rsp` `COUNT=0`); `ML-DSA-87` + `SLH-DSA-SHAKE-256f`; and 100% SW-CT `XChaCha20-SIV` + Bellare–Hoang `RtC` 384-bit `CMT-4`. `0x0102` has **`PQ_KEM_FAMILY_COUNT = 1`** and **`HAS_UNSTRUCTURED_OR_NON_LATTICE_PQ = true`** (structured + unstructured LWE are NOT counted as two distinct PQ mathematical families). **`0x0101` `CTAI-Sovereign-Max-HQC`** (`PQ_KEM_FAMILY_COUNT = 2`) is accepted by `MinimumPolicy::sovereign_max` and *required* by `MinimumPolicy::sovereign_max_non_lattice`, while `hqc-kem 0.1.0-rc.0`'s decapsulation-time sampler (`pke.rs:147-150`, `sampling.rs:78-83,135-154`) and pre-FIPS-207 wire format are tracked in [docs/tier2-audit-checklist.md](docs/tier2-audit-checklist.md); finalized **FIPS 207 `0x0111`** passing Gate 5 + external audit will restore non-lattice PQ diversity as default. **`0x0301` `CNSA-2.0-Strict`** is opt-in and rejected by `MinimumPolicy::sovereign_max`.
3. **Classic McEliece Policy:** Excluded from default profiles behind `legacy-mceliece-hybrid-only` (`0x0F01`), never standalone (GIJS `ePrint 2026/1630` Aug 2026 / BSI Germany Oct 1, 2026 advisory). Note: `0x0F01` is currently reserved as a primitives/AEAD code-point stub pending an audited Classic McEliece backend in `ctai-primitives`/`ctai-combiners`/`ctai-envelope`.
4. **Standards & Audit Honesty:** Every crate's exact verification and external audit scope is stated verbatim in §3 and [docs/tier2-audit-checklist.md](docs/tier2-audit-checklist.md); pre-standard `HQC-256` (NIST IR 8545 -> future FIPS 207) uses versioned `SuiteId`s so final FIPS 207 changes allocate clean reserved code points (`0x0111`/`0x0115`, since `0x0112`–`0x0114` are allocated to `CtaiSovereignTurboMrae`, `CtaiSovereignTurboSwMrae`, and `CtaiSovereignStreamAegis`).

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
| **Implementation Assurance** | No verification, CT, or fault mandate | `#![no_std]` Rust core (`libcrux` F* kernels, official KAT-verified `FrodoKEM-1344-SHAKE`, `safegcd`, `zeroize`/guarded `FEAT_DIT`), verify-after-sign + opt-in dual-exec, 6-gate `ctai-verify` (incl. Docker Valgrind TIMECOP, 21-digest differential backend suite, deterministic & `cargo-fuzz` harnesses) + ProVerif 2.05 (`16/16 + 7/7` envelope; `20/20 + 9/9` `0x05` session) | `2024/1049`; `CVE-2024-37880`; GoFetch USENIX 2024; `BINSEC/Haunted` NDSS 2021 |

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
3. **Two-Stage Combiner (`0x0101`/`0x0102`/`0x0103`/`0x0112`–`0x0114`/`0x0F01`) & Exact `X-Wing` (`0x0201`):**
   - Component 1 (`X25519`/`X448`) in `0x0101`–`0x0103`, `0x0112`–`0x0114`, and `0x0F01` is instantiated as **DH-KEM** (`RFC 9180` §4.1: ephemeral keypair `(ek_e, sk_e)`, `ct_1 = ek_e`, `ss_1 = DH(sk_e, pk_1)`, constant-time all-zero check substituting `KMAC256(sk_reject_seed, u16be(alg_1) || u32be(|ct_1|) || ct_1, 8*|ss_1|, "CTAI-DH-REJ-v1")`).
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
- **Dual-PQC & Balanced Composite (`CTAI-SIG-COMB-v1`: `0x0101`, `0x0102`, `0x0103`, `0x0112`–`0x0114`, `0x0F01`):**
  - Composite signature wire serialization: `u16be(suite_id) || u32be(key_epoch) || u16be(alg_1) || u32be(|sig_1|) || sig_1 || u16be(alg_2) || u32be(|sig_2|) || sig_2`.
  - Message representative $M'$ uses distinct domain tags (`SigDomain`): `"CTAI-ENV-SIG-v1"` (`0x01`, attached `StE` envelope), `"CTAI-SIGNED-ENV-v1"` (`0x03`, `0x03=Signed` container), `"CTAI-MSG-SIG-v1"` (`0x05`, raw detached message), `"CTAI-MERKLE-BATCH-v1"` (`0x07`, `0x07=MerkleBatchSigned` root attestation), or `"CTAI-BUFF-SANDWICH-v1"` (`0x09`, opt-in M5 Sandwich BUFF transform in `buff_v2.rs`), with caller `ctx.len() <= MAX_SIG_CONTEXT_BYTES (220 B)`:
    $$M' = \text{msg\_domain} \parallel \text{u16be}(\text{suite\_id}) \parallel \text{sig\_pk\_dig} \parallel \text{u8}(|\text{ctx}|) \parallel \text{ctx} \parallel \text{SHAKE256}(M, 64)$$
  - Passes native `ctx_alg = "CTAI-SIG-v1" || u16be(suite_id)` to **BOTH** FIPS 204 `ML-DSA-87` AND FIPS 205 `SLH-DSA-SHAKE-256` (`Ed25519` in `0x0103` signs $M'$ directly as Pure Ed25519).
- **Fault-Resistance Model (Accurately Scoped):**
  - Mandatory **verify-after-sign** recomputes $M'$ from $M$ and verifies both components before release. Under a **single computational fault during signing** (assuming intact verification pass & branch), this detects *Grafting Trees* `SLH-DSA` faults (`ePrint 2023/042`) and corrupt `ML-DSA` outputs.
  - **Extended Signing & Verification Defenses (`fault_guard.rs`, `ml_dsa.rs`, `sig_combiner.rs`):** Fixed-hedged-nonce `ML-DSA` dual execution runs signing twice over the exact same fresh hedged nonce and compares outputs in constant time to detect transient rejection-bound ($r_0, c\mathbf{t}_0$) skips; `PreparedSigningKey` maintains a `32 B` `SHA3-256` DRAM integrity digest (`CTAI-PREP-SK-v1`) verified before and after prepared signing; `verify_twice_hardened` executes two independent verification passes gated by complementary non-trivial tokens (`0xA5C3_5A3C ^ 0x3C5A_C3A5 == 0x9999_9999`) behind `core::hint::black_box` barriers (exposed across all 5 SDKs for `0x03 Signed`); and `FaultCircuitBreaker` permanently latches open once observed faults reach threshold to neutralize *Fault+Probe* safe-error oracles.
  - Explicitly documented boundary: software fault defenses raise the adversary bar from single-glitch to synchronized multi-fault attacks; defending against physical laser/EMFI multi-fault adversaries still requires hardware isolation (HSM / dual-core lockstep). Opt-in `FaultHardenedDualExec` provides deterministic dual-run comparison for transient single-event faults.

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
4. **v0.3 High-Frequency `TurboSHAKE256` & `AEGIS-256` Suites (`0x0112`, `0x0113`, `0x0114`):**
   - **Pre-Keyed `TurboSHAKE256` (`TurboShake256KeyedState`) & `KT256` (RFC 9861):** Uses RFC 9861 `TurboSHAKE256` / `KT256` over 12-round `Keccak-p[1600, 12]` with rate $r = 1088$ bits (`136 B`), capacity $c = 512$ bits (`64 B`, 256-bit security level), and domain separation byte `0x1F`. A 512-bit (`64 B`) `KT256` / `TurboSHAKE256` / `SHA3-512` digest provides `256-bit` classical birthday / `~170.7-bit` generic quantum BHT ($2^{512/3}$) collision resistance and `256-bit` Grover preimage resistance. `TurboShake256KeyedState` absorbs `u16be(|domain_label|) || domain_label || u16be(|K|) || K` (`|K| >= 32 B`) once and pads to the `136 B` rate boundary (applying one `Keccak-p[1600, 12]` permutation if `pos != 0`); denoted `TurboShake256Keyed(K, domain_label, X, L)` squeezing `L` bits with domain byte `0x1F`.
   - **`0x0112` (`CTAI-Sovereign-Turbo-MRAE` — `12 B` nonce, `64 B` wire tag = `16 B T_base || 48 B P`, MRAE = Yes):**
     - Base AEAD: `AES-256-GCM-SIV` (`RFC 8452`) under `K_root`.
     - Commitment `P = TurboShake256Keyed(K_root, "CTAI-AEAD-TURBO-RTC-v1", u16be(0x0112) || u16be(|N|) || N || u64be(|A_canon|) || A_canon || T_base, 384)` (`384-bit` commitment tag providing `192-bit` classical birthday / `>= 128-bit` generic quantum BHT, `>= 153.6-bit` CNS collision resistance under QROM sponge assumptions).
     - Decrypt applies `blind_tag_on_p_mismatch` unconditionally before `Aes256GcmSiv::decrypt_inout_detached` and combines `p_ok & base_ok` via `subtle::Choice`.
   - **`0x0113` (`CTAI-Sovereign-Turbo-SW-MRAE` — `24 B` nonce, `72 B` wire tag = `24 B SIV || 48 B P`, 100% SW-CT MRAE = Yes):**
     - `K_siv = TurboShake256Keyed(K_root, "CTAI-TSIV-MAC-v1", u16be(0x0113), 256)`
     - `K_enc = TurboShake256Keyed(K_root, "CTAI-TSIV-ENC-v1", u16be(0x0113), 256)`
     - `T_base = SIV = TurboShake256Keyed(K_siv, "CTAI-TSIV-TAG-v1", u16be(24) || N || u64be(|A_canon|) || A_canon || u64be(|M|) || M, 192)` (`24 B`)
     - `C = XChaCha20(K_enc, SIV) ⊕ M`
     - Commitment `P = TurboShake256Keyed(K_root, "CTAI-AEAD-TURBO-RTC-v1", u16be(0x0113) || u16be(|N|) || N || u64be(|A_canon|) || A_canon || T_base, 384)`.
   - **`0x0114` (`CTAI-Sovereign-Stream-AEGIS` — `32 B` nonce, `48 B` `CTX-384` wire tag, Explicitly Non-MRAE; requires `MinimumPolicy::sovereign_stream_hft` with `allow_hft_stream_aegis == true`, rejected by `sovereign_max`, `sovereign_max_non_lattice`, `interop_xwing`, `cnsa2_strict_opt_in`, and balanced non-MRAE):**
     - Base AEAD: finalized `RFC 10032` `AEGIS-256` (`32 B` key `K_root`, `32 B` nonce `N`, enforcing `< 2^61` bytes per AD/message per RFC 10032 §4.1), producing internal 256-bit `raw_tag256 [32 B]` (NEVER emitted on the wire).
     - Committing tag (`48 B`, `384-bit` `CTX-384` `CMT-4` commitment tag providing `192-bit` classical birthday / `>= 128-bit` generic quantum BHT, `>= 153.6-bit` CNS collision resistance under QROM sponge assumptions, defeating Derbez et al. `ToSC 2024` FROB):
       `CTX = TurboShake256Keyed(K_root, "CTAI-AEGIS-CTX-v1", u16be(0x0114) || N[32] || u64be(|A_canon|) || A_canon || raw_tag256[32], 384)`.
     - Decrypt computes `expected_ctx`, verifies `expected_ctx.ct_eq(ctx_tag)`, wipes decrypted plaintext in place on failure, and returns `CtaiError::AuthenticationFailed`.
   - All three suites (`0x0112`–`0x0114`) support `0x01`–`0x05` and `0x07` envelopes (using `32 B` nonce and `48 B` `CTX-384` wire tag for `0x0114` in `0x01`/`0x02`/`0x04`/`0x05`) and share the unified `56 B` `XChaCha20-SIV` DEK wrap on `0x02 MultiRecip`.

### 2.5 Reproducible Dual-PRNG (`CTAI-DRBG-v1`), `CtaiFastDrbg` & `CNSA-2.0-Strict` DRBG

- **`CTAI-DRBG-v1` (`CtaiDrbg` — Defense-in-Depth Dual-PRNG, *not* claiming SP 800-90C formal certification):**
  - **Generator 1 (`Keccak1600-SpongePRNG`):** Standard Keccak-f[1600] permutation with rate $r = 1088$ bits (`136 B`), capacity $c = 512$ bits (`64 B`). Initialized by absorbing `"CTAI-PRNG-K-v1" || seed_1 [64 B]` with domain-separated pad `0x1F..0x80`. Each request ($\le 65,536$ B max per call) squeezes at most `136 B` per permutation, then executes **`forget()`** (zeros the 136-byte rate block and applies Keccak-f[1600]) for backtracking resistance. Reseeds absorb `"CTAI-PRNG-K-RESEED-v2" || u64be(|entropy|) || entropy` with `0x1F..0x80` padding and permute.
  - **Generator 2 (`ChaCha20-FastKeyErasure` — Zero Keccak Coupling):** Initialized with independent `seed_2 [32 B]` (derived separately from `seed_1` via domain-separated OS entropy read); each call generates `(new_key [32 B] || out_bytes)` under `nonce = 0`, immediately overwriting key state with `new_key`. Reseed is completely decoupled from Keccak via **`SHA-512("CTAI-PRNG-C-RESEED-v2" || key || u64be(|entropy|) || entropy)`** (taking the first 32 bytes as the new key), and `reseed_with_additional` mixes additional context via `SHA-512("CTAI-PRNG-ADD-v2" || ent_c || u64be(|additional|) || additional)`.
  - **Output, Feature Gate & Reseed:** `fill_bytes` generates Generator 1 and Generator 2 into disjoint `Zeroizing` buffers before XORing `out = G1(n) ⊕ G2(n)` into `dest`; deterministic reseed occurs every `1 MiB` (`RESEED_INTERVAL_BYTES = 1,048,576`) of output via caller `EntropySource` (`#![no_std]` compatible). `CtaiDrbg::from_deterministic_seeds` is strictly gated behind `#[cfg(any(test, feature = "deterministic-testing"))]`.
  - **Fork & VM-Snapshot Boundary (`std` builds & `0x0301` Prohibition):** `MADV_WIPEONFORK` + `(pid, atfork_gen)` detection + per-call `32 B` OS entropy mixing protects against POSIX `fork()`. **Explicit VM-Snapshot Limitation:** Protecting against hypervisor VM snapshots requires guest/host **VMGenID** (`uapi-group.org/specifications/specs/vmgenid/`) OS RNG reseeding, and no user-space library can retroactively diverge a VM snapshot taken mid-operation *after* entropy read — which is why default/sovereign MRAE suites (`0x0102`/`0x0101`/`0x0112`/`0x0113`) enforce true MRAE! In particular, a live **`StreamSealer<Cnsa2Strict>` (`0x0301`)** holds deterministic non-MRAE `AES-256-GCM` stream nonce state (`base_iv XOR (0 || u64be(chunk_seq))`) and **MUST NEVER be VM-snapshotted, process-forked, or live-migrated mid-stream** (divergent continuations repeat an `AES-256-GCM` nonce and catastrophically break confidentiality and integrity; re-key a fresh stream or use an MRAE suite across any snapshot/migration boundary).
- **`CtaiFastDrbg` (Buffered High-Frequency `CTAI-DRBG-v1`, `crates/ctai-primitives/src/drbg.rs`):**
  - Uses the identical independent `Keccak1600-SpongePRNG ⊕ ChaCha20-FKE` dual-generator architecture, `current_fork_epoch()` fork detection on every draw, and `1 MiB` (`RESEED_INTERVAL_BYTES`) automatic reseed bound as `CtaiDrbg`, paired with a `4 KiB` (`FAST_DRBG_BUF_BYTES = 4096`) forward-secure inline buffer that immediately wipes (`zeroize`) consumed bytes on every draw and on `reseed_with_additional` / `Drop`.
  - **Refill Cadence vs. `CtaiDrbg` Prediction Resistance:** Amortizes `32 B` fresh OS/HW entropy mixing to every `4 KiB` buffer refill (and every direct `>= 4 KiB` draw), whereas `CtaiDrbg` mixes `32 B` of fresh entropy on every single `fill_bytes` call. Callers requiring per-draw prediction resistance or sub-`4 KiB` VM-snapshot divergence (especially when generating non-MRAE AEAD nonces) MUST use `CtaiDrbg` (or `CnsaCtrDrbg` for `0x0301`).
- **`CNSA-2.0-Strict (0x0301)` DRBG:** Dedicated NIST SP 800-90A **`CTR_DRBG(AES-256)`** with derivation function and mandatory per-call prediction-resistance reseed from SP 800-90B OS entropy source (`BCryptGenRandom` / `getrandom` / `SecRandomCopyBytes`).

### 2.6 Frozen Canonical Binary Wire Envelope (`CTAI-PQ-ENV v1`)

#### Common Header (`16 + header_ext_len` bytes)
`magic ("CTPQ", 4 B) || version (0x01, 1 B) || envelope_type (1 B) || suite_id (u16be) || key_epoch (u32be) || flags (u16be) || header_ext_len (u16be <= 4096) || header_ext (sorted unique TLV: u16be tag || u16be len || val; reject unknown tag >= 0x8000)`

#### Permissible `(envelope_type, flags)` Matrix (All Other Bits/Combinations REJECTED; Zero Trailing Bytes!)
| `envelope_type` | Allowed `flags` | Body Layout Summary |
|---|---|---|
| `0x01 = SingleRecip` | `bit2=attached_sig` (`0x0004`, optional `StE`) | Single KEM ciphertext, AEAD nonce (`12/24/32 B`), ciphertext, and `16/48/64/72/80 B` tag; when `bit2=1`, ciphertext encrypts inner `StE` payload. |
| `0x02 = MultiRecip` *(FORBIDDEN for `0x0301`)* | `bit2=attached_sig` (`0x0004`, recommended `StE`) | AEAD nonce, `1..=64` recipient slots, ciphertext, and `48/64/72/80 B` tag; when `bit2=1`, ciphertext encrypts inner `StE` payload. |
| `0x03 = Signed` | `bit0=detached_sig` (`0x0001`, optional) | Length-prefixed payload (`0` when `bit0=1`) followed by length-prefixed `sig_bundle`. |
| `0x04 = StreamChunk` | `0x0000` only (`bit2` FORBIDDEN) | `stream_id`, `chunk_seq`, `is_final`, chunk-0 KEM ciphertext, AEAD nonce, ciphertext (`<= 16 MiB`), and `16/48/64/72/80 B` tag. |
| `0x05 = SessionChannel` *(v0.3 Additive)* | `0x000F` mask (`0x0001` key phase, `0x0002` handshake, `0x0004` rekey, `0x0008` ack) | 2-flight handshake (`client_hello`, `88 B` `server_finish`), `40 B`-header data frames, and PQ PCS rekey frames (`header_ext_len == 0`). |
| `0x07 = MerkleBatchSigned` *(v0.3 Additive)* | `0x0000` only | `leaf_count` (`1..=65536`), `64 B` blinded RFC 9162 `TurboSHAKE256` root, `SigDomain::MerkleBatch` signature, and $O(\log_2 N)$ `MerkleInclusionProof`. |
| `0x08 = SeekableArchive` *(Opt-In M5 Frontier · Outside `ctqc.prod.v1`)* | `0x0000` or `bit2=attached_sig` (`0x0004`, optional Dual-PQC manifest sig) | Archive manifest (`kem_ct`, `root_salt`, chunk params, `merkle_root`, mandatory `48 B` `KMAC256` `manifest_mac`, optional sig) + outboard tree & `FLOE` chunks. |

Exact normative body layouts (zero outer trailing bytes on every envelope type):

```text
0x01 SingleRecip:
  kem_ct_len (u32be) || kem_ct || aead_nonce (12/24/32 B)
  || ciphertext_len (u64be) || ciphertext || auth_and_cmt_tag (16/48/64/72/80 B)

0x02 MultiRecip (FORBIDDEN for 0x0301):
  aead_nonce (12/24/32 B) || recip_count (u16be, 1..=64) || recip_slot[0..recip_count]
  || ciphertext_len (u64be) || ciphertext || auth_and_cmt_tag (48/64/72/80 B)

0x03 Signed:
  payload_len (u64be, 0 if bit0=1) || payload || sig_len (u32be) || sig_bundle

0x04 StreamChunk:
  stream_id (16 B) || chunk_seq (u64be) || is_final (u8 in {0,1})
  || [if chunk_seq==0: kem_ct_len (u32be) || kem_ct]
  || aead_nonce (12/24/32 B) || ciphertext_len (u64be <= 16 MiB)
  || ciphertext || auth_and_cmt_tag (16/48/64/72/80 B)

0x05 SessionChannel (all frames require header_ext_len == 0; see subsection below):
  Flight 1 client_hello (0x0002):
    common_header[16] || session_id[8] || client_nonce[32] || kem_ct_len (u32be) || kem_ct
  Flight 2 server_finish (0x0008, fixed 88 B):
    common_header[16] || session_id[8] || responder_nonce[32] || confirm_mac[32]
  Data Frame (0x0000 / 0x0001, 40 B fixed header):
    common_header[16] || session_id[8] || rekey_epoch (u32be) || seq (u64be)
    || pt_len (u32be) || ciphertext[pt_len] || wire_tag
  PQ PCS Rekey (0x0004):
    common_header[16] || session_id[8] || next_rekey_epoch (u32be)
    || kem_ct_len (u32be) || kem_ct || rekey_mac[32]

0x07 MerkleBatchSigned (see subsection below):
  Header: common_header[16+ext] || leaf_count (u32be, 1..=65536)
          || merkle_root (64 B RFC 9162 blinded TurboSHAKE256)
          || sig_len (u32be) || sig_bundle (SigDomain::MerkleBatch)
  Proof : u32be(leaf_index) || u32be(leaf_count) || blind[32]
          || u16be(|siblings|) || siblings[*]

0x08 SeekableArchive (rejected with PolicyViolation under production_v1_*):
  common_header[16+ext] || kem_ct_len (u32be) || kem_ct || root_salt[32]
  || chunk_size (u32be, power-of-two 4 KiB..=1 MiB)
  || total_plaintext_bytes (u64be) || total_chunks (u64be) || merkle_root[64]
  || manifest_mac[48] (mandatory KMAC256)
  || [if bit2=1: sig_len (u32be) || sig_bundle]
  + RFC 9162 TurboSHAKE256 outboard tree & per-chunk FLOE encrypted chunks
```

- **`MultiRecip` `recip_slot` Normative Spec:**
  - `recip_id_tag (16 B) || kem_ct_len (u32be) || kem_ct || wrapped_dek (56 B XChaCha20-SIV across all ALLOWS_MULTI_RECIPIENT suites)`.
  - Wrap nonce = `KMAC256(K = KEK_r, X = header_dig || pk_bundle_dig_r || aead_nonce, L = 192, S = "CTAI-WRAP-NONCE-v1")` (`24 B`); wrap AAD = `header_dig || pk_bundle_dig_r || aead_nonce` (zero circularity with `A_canon`!).
  - **Mode homogeneity, duplicate rejection & unbiased slot shuffle:** Seal rejects duplicate recipients (`MalformedHeader`) and permutes slot order using unbiased division-free Fisher–Yates sampling. Open rejects mixed anonymous (`0x00^16`) + non-zero routing-hint slots (`MalformedHeader`) and rejects duplicate non-zero `recip_id_tag`s (`MalformedHeader`).
  - **End-to-end constant-time anonymous open:** When `recip_id_tag = 0x00^16` (**recipient-private anonymous mode**), `open_multi_recipient` decapsulates and runs branchless `unwrap_dek_ct` over all slots using `subtle::ConditionallySelectable`, derives a secret per-recipient dummy DEK `dummy_dek = KMAC256(recipient_sk.export_raw_seed(...), header_dig || aead_nonce, 256, "CTAI-DUMMY-DEK-v1")` (via `ExpandedDecapsulationKey::derive_dummy_dek`, defeating active `[0u8; 32]`-forged membership timing oracles), selects `effective_dek` (`recovered_dek` if `found` else `dummy_dek`) in constant time, **unconditionally executes `open_detached` over the full payload ciphertext/tag regardless of `found`**, and combines `found & aead_ok` in constant time via `subtle::Choice` (declassified exclusively at `ctai_primitives::declassify_auth_verdict`) before failing or proceeding. Non-zero `KMAC256(pk_bundle_dig, aead_nonce, 128, "CTAI-RECIP-ID-v1")` is documented strictly as an unlinkable routing hint (observers holding candidate public keys can test membership against this hint).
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

#### `0x05 = SessionChannel` Normative Specification (`crates/ctai-envelope/src/session.rs`)
- **Constants & Flag Bits:** `SESSION_ID_BYTES = 8`, `SESSION_DATA_HEADER_BYTES = 40`, `MIN_SESSION_KEY_PHASE_FRAMES = 64`, `MAX_SESSION_KEY_PHASE_FRAMES = 2^20 (1,048,576)`, `MAX_SESSION_PHASE_CATCHUP = 8`, bounded `rx_retained` window capacity = `4` prior phases/epochs. Allowed flags (`0x000F`): `FLAG_SESSION_KEY_PHASE (0x0001)`, `FLAG_SESSION_HANDSHAKE (0x0002)`, `FLAG_SESSION_REKEY (0x0004)`, `FLAG_SESSION_HANDSHAKE_ACK (0x0008)`. Every `0x05` message strictly requires `header_ext_len == 0` (`header_len == 16 B`) and zero trailing bytes. Handshakes reject `policy.require_sender_signature == true` (`PolicyViolation`) and enforce `header.key_epoch == responder_dk.key_epoch()`.
- **2-Flight 1-RTT Handshake (`initiate` -> `accept_expanded`/`accept` -> `PendingSessionInitiator::finish`):**
  1. **Flight 1 (`client_hello`, `FLAG_SESSION_HANDSHAKE = 0x0002`):** Initiator draws `session_id[8]` and `client_nonce[32]`, encapsulates `(kem_ct, ss_master)` to `responder_ek`, writes `common_header[16] || session_id[8] || client_nonce[32] || kem_ct_len (u32be) || kem_ct`, returns non-`Clone` `PendingSessionInitiator<S>`, and binds `hello_transcript_dig = SHA3-512(client_hello_wire || u64be(|ext_aad|) || ext_aad || responder_ek.pk_bundle_digest())`.
  2. **Flight 2 (`server_finish`, `FLAG_SESSION_HANDSHAKE_ACK = 0x0008`, fixed `88 B`):** Responder draws fresh `responder_nonce[32]`, decapsulates `ss_master`, derives `(c2s_chain[64] || s2c_chain[64] || pcs_secret[64] || confirm_mac[32]) = KMAC256(K = ss_master, X = u16be(suite_id) || session_id[8] || hello_transcript_dig[64] || responder_nonce[32], L = 1792, S = "CTAI-SESS-INIT-v2")`, and emits `common_header[16] || session_id[8] || responder_nonce[32] || confirm_mac[32]`.
  3. **Initiator Activation (`PendingSessionInitiator::finish`):** Validates fixed `88 B` length, `FLAG_SESSION_HANDSHAKE_ACK`, `key_epoch`, and `session_id`, recomputes the identical `KMAC256` derivation, verifies `confirm_mac` in constant time (`ct_eq`), and activates directional chains (`DIR_C2S = 0x01`, `DIR_S2C = 0x02`).
- **One-Way Directional Chain Ratchets & Data Framing (`40 B` Fixed Header):**
  - Data frame layout: `common_header[16] || session_id[8] || rekey_epoch (u32be) || seq (u64be) || pt_len (u32be, <= 16 MiB) || ciphertext[pt_len] || wire_tag[S::WIRE_TAG_BYTES]` with flags in `{0x0000, FLAG_SESSION_KEY_PHASE}`.
  - Each irreversible phase ratchet step (`TrafficPhase::step_chain`, triggered automatically every `key_phase_limit` frames in `64..=2^20`) computes `(k_aead[32] || base_iv[32] || next_chain_secret[64]) = KMAC256(K = chain_secret, X = u16be(suite_id) || session_id[8] || u8(dir) || u32be(rekey_epoch) || u64be(generation), L = 1024, S = "CTAI-SESS-PHASE-v2")` with `phase_bit = (generation & 1) != 0`.
  - Per-frame nonce: `base_iv[..S::AEAD_NONCE_BYTES]` with `u64be(seq)` XORed into its trailing 8 bytes. Multi-part zero-allocation AEAD AAD: `"CTAI-SESS-AAD-v2" || hdr[40] || u64be(|ext_aad|) || ext_aad`.
  - Inbound frames pre-check the `RFC 6479` 64-bit sliding anti-replay window before decrypting, commit `seq` ONLY after AEAD authentication succeeds, support bounded authenticated forward symmetric key-phase catch-up up to `MAX_SESSION_PHASE_CATCHUP = 8` ratchets (trial-ratcheted without mutating live state until AEAD authentication succeeds, tolerating burst packet loss across key phases without unbounded DoS work), and maintain a bounded multi-phase `rx_retained` window of up to `4` prior phases/epochs (each stamped with `retire_after_seq`) that are retired and zeroized automatically once the 64-frame replay window advances past `retire_after_seq`.
- **Authenticated Async Triple-Hedge PQ PCS Rekey (`FLAG_SESSION_REKEY = 0x0004`):**
  - **Initiator-Owned Single-Flight Ownership:** Only the session initiator may initiate `FLAG_SESSION_REKEY` transitions (preventing concurrent dual-initiation epoch collisions), and at most one PQ PCS rekey may be in flight at any time. If a pending rekey message is dropped or abandoned before promotion, the initiator can invoke `cancel_pending_pq_rekey` to cleanly abort and zeroize the staged rekey state before initiating a fresh rekey.
  - Wire layout: `common_header[16] || session_id[8] || next_rekey_epoch (u32be, == pcs_epoch + 1) || kem_ct_len (u32be) || kem_ct || rekey_mac[32]`.
  - `pcs_auth_key[32] = KMAC256(K = pcs_secret, X = u16be(suite_id) || session_id[8] || u32be(pcs_epoch), L = 256, S = "CTAI-SESS-PCS-AUTH-v2")`.
  - `rekey_mac[32] = KMAC256(K = pcs_auth_key, X = header_bytes[16] || session_id[8] || u32be(next_rekey_epoch) || peer_pk_bundle_dig[64] || u64be(|kem_ct|) || kem_ct, L = 256, S = "CTAI-SESS-REKEY-MAC-v2")`.
  - `rekey_transcript_dig = SHA3-512(header_bytes[16] || session_id[8] || u32be(next_rekey_epoch) || peer_pk_bundle_dig[64] || u64be(|kem_ct|) || kem_ct)`.
  - `apply_pq_rekey_expanded` validates header, policy, `key_epoch`, `session_id`, monotonic `next_rekey_epoch`, and constant-time `rekey_mac` BEFORE decapsulating or mutating live state. On commit, `(new_pcs_secret[64] || c2s_chain[64] || s2c_chain[64]) = KMAC256(K = pcs_secret, X = u16be(suite_id) || session_id[8] || u32be(next_rekey_epoch) || rekey_transcript_dig[64] || ss_rekey, L = 1536, S = "CTAI-SESS-PCS-v2")`, installing `rx_pcs_pending` atomically so in-flight prior-epoch frames remain decryptable via `rx_retained` until the replay window advances past `retire_after_seq`.
  - **Security Boundary:** Symmetric `rekey_mac` blocks off-path forged rekeys and provides Post-Compromise Security (PCS) healing against **passive** compromise of prior session state; defending against an **active MitM** who already possesses prior session state requires signed peer rekey authentication.

#### `0x07 = MerkleBatchSigned` Normative Specification (`crates/ctai-envelope/src/merkle_batch.rs`)
- **Constants:** `flags == 0x0000` only, `MAX_MERKLE_BATCH_ITEMS = 65,536`, `MERKLE_DIGEST_BYTES = 64` (`512-bit` digests over 12-round `Keccak-p[1600, 12]` `TurboSHAKE256` with 512-bit capacity / 256-bit security level, providing `256-bit` classical birthday / `~170.7-bit` generic quantum BHT ($2^{512/3}$) collision resistance and `256-bit` Grover preimage resistance), `MERKLE_BLIND_BYTES = 32`.
- **Blinded RFC 9162 Tree Construction (`TurboSHAKE256`, domain byte `0x1F`):**
  - Draw `blind_seed[32]` from `rng`; per-leaf blinding nonce `blind_i = TurboSHAKE256("CTAI-MERKLE-BLIND-v1" || blind_seed[32] || u32be(i), 0x1F, 32 B)`.
  - Leaf hash: `leaf_i = TurboSHAKE256(0x00 || blind_i[32] || u64be(|msg_i|) || msg_i, 0x1F, 64 B)`.
  - Internal node hash (RFC 9162 §2.1.1 odd-node promotion without sibling duplication): `node(L, R) = TurboSHAKE256(0x01 || L[64] || R[64], 0x1F, 64 B)`.
- **Signed Batch Header & Root Digest:**
  - Wire layout (zero trailing bytes): `common_header[16+ext] || leaf_count (u32be, 1..=65536) || merkle_root[64] || sig_len (u32be) || sig_bundle`.
  - Root signing digest: `digest = SHA3-512("CTAI-MERKLE-ROOT-v1" || header_bytes[0..header_len] || u32be(leaf_count) || merkle_root[64] || SHA3-512(ext_aad))`, signed/verified under `SigDomain::MerkleBatch` (`"CTAI-MERKLE-BATCH-v1"`, caller `ctx = &[]`).
- **Canonical `MerkleInclusionProof` Wire Format:**
  - `u32be(leaf_index) || u32be(leaf_count) || blind[32] || u16be(|siblings|) || siblings[0..sib_cnt]` (`64 B` each), enforcing `1 <= leaf_count <= 65,536`, `leaf_index < leaf_count`, exact RFC 9162 §2.1.1 `expected_sibling_count(leaf_index, leaf_count)`, zero trailing bytes, and constant-time root comparison (`ct_eq`).

#### `CTAI-CTX-v1` Canonical Required Application Context Encoding (`crates/ctai-envelope/src/context.rs`)
*Strictly additive application-layer encoding bound into `ext_aad` — zero wire changes to `0x01`–`0x04` and never emitted in cleartext envelope headers.*
- **Canonical Binary TLV Layout (Zero Trailing Bytes):**
  $$\text{CTAI-CTX-v1} = \text{b"CTAI-CTX-v1\\0"}\ (12\text{ B}) \parallel \text{u16be}(\text{schema\_version}) \parallel \text{u16be}(\text{entry\_count}) \parallel \big\|_{i=0}^{\text{entry\_count}-1} \bigl(\text{u16be}(|k_i|) \parallel k_i \parallel \text{u32be}(|v_i|) \parallel v_i\bigr)$$
- **Canonicality & Schema Validation Rules:**
  - `schema_version >= 1`, `entry_count >= 1`, non-empty UTF-8 keys (`1 <= |k_i| <= 65,535`), strictly ascending unique key order (`k_{i-1} < k_i` lexicographically by UTF-8 bytes, eliminating map-order divergence across all 5 SDKs), non-empty byte values (`1 <= |v_i| <= 2^{32}-1`), and zero trailing bytes.
  - **Built-in Schemas:** `STANDARD_OBJECT_V1` (`schema_kind = 1`, `schema_version = 1`; requires `tenant`, `application`, `purpose`, `record_type`, `object_id`, `policy_version`), `STANDARD_RPC_V1` (`schema_kind = 2`, `schema_version = 1`; requires all object keys plus `message_id` and `expires_at_unix`), and `CUSTOM` (`schema_kind = 0`, `schema_version >= 1`). In canonical `CTAI-CTX-v1` binary TLV, `expires_at_unix` and `not_before_unix` are **strictly 8-byte big-endian `i64`** values (enforcing `not_before_unix <= expires_at_unix` when both are present); `ctai-ffi` and `ctai-wasm` `context_encode_canonical` normalize ASCII-decimal `i64` inputs to canonical 8-byte big-endian `i64` before encoding.
  - **Untrusted Routing Contract:** Receivers reconstruct `ExpectedContext` strictly from trusted local application state; `inspect_header_untrusted` returns a `#[must_use]` `UntrustedHeaderHint` exclusively for candidate suite/epoch lookup prior to cryptographic open.

#### `CTAI-RCPT-v1` Malone-Lee Third-Party `StE` Non-Repudiation Receipt Wire Format (`crates/ctai-envelope/src/object_api.rs`)
*Strictly additive proof container extracted on opening a signed `0x01 = SingleRecip` authenticated object — zero wire changes to `0x01`–`0x04`.*
- **Canonical Binary Receipt Layout (Zero Trailing Bytes):**
  $$\text{CTAI-RCPT-v1} = \text{b"CTAI-RCPT-v1"}\ (12\text{ B}) \parallel \text{u16be}(\text{suite\_id}) \parallel \text{u32be}(\text{sender\_epoch}) \parallel \text{sender\_vk\_dig}[64] \parallel \text{recip\_pk\_dig}[64] \parallel \text{canonical\_aad\_digest}[64] \parallel \text{u32be}(|\text{sig\_bundle}|) \parallel \text{sig\_bundle}$$
  where `canonical_aad_digest = SHA3-512(canonical_aad)` and `1 <= |sig_bundle| <= 262,144` (`256 KiB`).
- **Third-Party Verification Contract (`verify_ste_receipt` across all 5 SDKs):** Any third-party verifier holding the sender's public `VerifyingKey<S>`, the **mandatory expected recipient's public `EncapsulationKey<S>`** (`expected_recipient_pk` in Rust; `expected_recipient_ek` / `expectedRecipientEk` across C99, Python, JS/WASM, and Java), the disclosed `plaintext`, and the agreed `ExpectedContext` (zero recipient private decapsulation key required) verifies:
  1. Suite match (`receipt.suite_id == S::ID`) and `MinimumPolicy` acceptance of `sender_vk.key_epoch()`, `receipt.sender_epoch`, and `expected_recipient_pk.key_epoch()`.
  2. Exact equality `receipt.sender_epoch == sender_vk.key_epoch()`, `ct_eq(receipt.sender_vk_dig, sender_vk.sig_pk_digest())`, `ct_eq(receipt.recip_pk_dig, expected_recipient_pk.pk_bundle_digest())`, and `ct_eq(receipt.canonical_aad_digest, SHA3-512(canonical_aad))`.
  3. Recomputed `CTAI-STE-v2` digest (`EnvelopeType::SingleRecip`) over `(S::ID, sender_vk.key_epoch(), sender_vk.sig_pk_digest(), expected_recipient_pk.pk_bundle_digest(), canonical_aad, plaintext)` verified against `receipt.sig_bundle` under `SigDomain::EnvelopeAttached` (`ctx = &[]`).

#### Opt-In M5 Experimental Frontier Surfaces *(Firewalled Outside `ctqc.prod.v1`)*
*All six M5 modules are `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, outside the narrow `ctqc.prod.v1` audit scope, and introduce zero wire changes to `0x01`–`0x04`:*
- **`0x08 = SeekableArchive` (`crates/ctai-envelope/src/seekable_archive.rs`, `CTAI-RAAE-MERKLE-v1`):** Strictly rejected under `production_v1_*` (`PolicyViolation`). Combines `FLOE`-style per-chunk keys/nonces (`CTAI-RAAE-ROOT-v1`, `CTAI-RAAE-CHUNK-KEY-v1`, `CTAI-RAAE-CHUNK-NONCE-v1`), RFC 9162 `TurboSHAKE256` outboard chunk proofs (`verify_chunk_proof_public` / `verify_chunk_proof_with_pinned_root`), a **mandatory `48 B` (`384-bit`) `KMAC256` symmetric manifest MAC** (`"CTAI-RAAE-MANIFEST-MAC-v1"`), and an optional Dual-PQC manifest signature (`"CTAI-RAAE-MANIFEST-SIG-v1"`).
- **`PADMÉ` Length-Hiding Padding (`crates/ctai-envelope/src/padme.rs`, `b"CTAI-PADME1\0"`):** Integer-only PoPETS 2019 $O(\log\log M)$ bucket padding (`< 12%` overhead) whose `padme_unpad` executes a **branchless full-bucket scan** over the entire public bucket independent of `pt_len`.
- **Decoy Anonymous `0x02` (`crates/ctai-envelope/src/multi.rs`, `DecoyRecipientBucket`):** Pads `RecipientMode::Anonymous` slot arrays up to canonical bucket sizes (`4/8/16/32/64`) with ephemeral decoy KEM slots (rejecting `RoutingHint` with `PolicyViolation`).
- **`FlightDeck` AEAD (`crates/ctai-aead/src/flightdeck.rs`, `CTAI-FLIGHTDECK-BO-v1`):** Single-primitive 12-round `Keccak-p[1600, 12]` MRAE + `384-bit` `CMT-4` AEAD feeding `k_root` **directly** into `KT256` (`b"CTAI-FLIGHTDECK-BO-SIV-v2"`, avoiding any 256-bit subkey collision bottleneck) paired with counter-indexed `8 KiB` `TurboSHAKE256` Deck keystreams (`b"CTAI-FLIGHTDECK-BO-STREAM-v1"`).
- **Sandwich `BUFF` (`crates/ctai-combiners/src/buff_v2.rs`, `CTAI-BUFF-SANDWICH-v1`):** Lifts composite signatures to Exclusive Ownership (EO), Message-Bound Signatures (MBS), and Non-Resignability (NR) using dedicated `SigDomain::BuffSandwich` (`0x09`) and a `48 B` (`384-bit`) outer `KMAC256` commitment tag.
- **Rate-Aligned `CTAI-KEM-COMB-v2` (`crates/ctai-combiners/src/buff_v2.rs`):** Single-sponge 136-byte rate-aligned `TurboSHAKE256` multi-KEM combiner foundation aligned with quantum sponge indifferentiability and NIST SP 800-227.

#### Zero-MPC Split-Custody Composition Invariants (`crates/ctai-combiners/src/split_custody.rs`)
*Strictly additive custody abstraction — emits 100% bit-for-bit wire-identical `CTAI-PQ-ENV v1` keys, ciphertexts, and signatures with zero shared root seed and zero interactive MPC rounds.*
- **Independent Per-Component Seed Isolation:** Each component algorithm `alg` in `S::KEM_ALGS` or `S::SIG_ALGS` is provisioned an independent `64 B` `ComponentSeed` (`ZeroizeOnDrop`, non-`Clone`, non-`Debug`) inside its own security boundary (e.g., HSM/KMS vs. enclave). Local expansion uses `KMAC256(K = comp_seed, X = u16be(suite_id) || u32be(key_epoch) || u16be(alg_id) || u8(role), L = L_i, S = "CTAI-SPLIT-COMP-v1")` (`role = 0x00` for key material, `0xFF` for DH-KEM reject seed).
- **Canonical Assembly & Wire Equivalence:** `IndependentComponentKeygen::assemble_{encapsulation,verifying}_key` enforces exact `S::KEM_ALGS` / `S::SIG_ALGS` algorithm ordering and component byte lengths before computing identical `pk_dig_i`, `pk_bundle_dig`, and `sig_pk_dig`.
- **KEM Split Decapsulation (`SplitKemCustody` / `decapsulate_split_custody`):** Validates `custody.key_epoch() == ek.key_epoch()`, decapsulates each component independently, verifies exact component shared-secret lengths (zeroizing all collected secrets on any error), and feeds component secrets directly into `CTAI-KEM-COMB-v1` (two-stage split-key XOR + outer `SHAKE256`), `X-Wing` (`0x0201`, where `AlgId::X25519` MUST return raw RFC 7748 `X25519(sk_x, ct_x)` per `draft-connolly-cfrg-xwing-kem-11` §5.5 rather than KMAC256 implicit rejection), or `CNSA-2.0` (`0x0301`).
- **Composite Split Signing (`SplitSigCustody` / `sign_split_custody{,_fault_hardened}`):** Validates `custody.key_epoch() == vk.key_epoch()` and `|ctx| <= MAX_SIG_CONTEXT_BYTES (220 B)`, computes exact suite `M'` and native component `ctx`, collects per-component signatures, rejects component length mismatches with `FaultDetected`, serializes the canonical composite signature, and unconditionally runs recomputed-$M'$ `verify_after_sign` (or `verify_message_fault_hardened`) before release — zeroizing and rejecting with `FaultDetected` if any component custodian returns a corrupted signature.

### 2.7 Operation-Level Security Contract & v1.0 Production Profile

Deployments targeting the initial audit-first production release MUST follow the narrow scope, code-enforced `ctqc.prod.v1` allowlist (`V1ProfileSuite` + `production_v1_{sovereign,compact,any}`), Shared-Failure boundaries (§2.3), and Per-SDK Memory Ownership & Secret Lifecycle contract (§3.5) defined in **[`docs/v1-production-profile.md`](docs/v1-production-profile.md)** and verified against the machine-generated release inventory in **[`docs/release-inventory-v1.md`](docs/release-inventory-v1.md)** (`0x01`–`0x04` over `0x0102` and `0x0201` with full 5-language parity and `CtaiDrbg`; `0x05`, `0x07`, `0x0112`–`0x0114`, pre-FIPS-207 `0x0101`/`0x0103`, `0x0301`, and `0x0F01` remain outside `ctqc.prod.v1`).

| Operation | Sender Identity Auth | Replay Protection | Finalization | FS / PCS Boundary | Formal Model Scope (`formal/README.md`) |
|---|---|---|---|---|---|
| `0x01 SingleRecip` *(Unsigned)* | None (anonymous sender) | Stateless (caller deduplicates via `ext_aad`/cache) | Single call | Per-message ephemeral KEM; rotate `key_epoch` for static key hygiene | `ctai_envelope_v1.pv` (`16/16`) + `_sanity.pv` (`7/7`) |
| `0x01 SingleRecip` *(Signed `StE`)* | Inner `CTAI-STE-v2` verified when `expected_sender_vk` is supplied or `require_sender_signature = true` | Stateless (caller deduplicates) | Single call | Same as unsigned `0x01`; signature encrypted inside AEAD | `ctai_envelope_v1.pv` (`16/16`) + `_sanity.pv` (`7/7`) |
| `0x02 MultiRecip` | Optional `StE` (required to block authorized co-recipient tampering of `ext_aad` or recipient set) | Stateless (caller deduplicates) | Single call | Per-slot ephemeral KEM; `Anonymous` uses CT dummy-DEK open | `ctai_envelope_v1.pv` (`16/16`) + `_sanity.pv` (`7/7`) |
| `0x03 Signed` | Always verified against pinned `VerifyingKey` | Stateless (caller binds nonces/expiries in `ext_aad`) | Single call | Integrity/auth only (no confidentiality) | Tested via KAT/abuse/differential/fuzz suites |
| `0x04 StreamChunk` | None (`FLAG_ATTACHED_SIG` forbidden; `require_sender_signature` must be `false`) | Intra-stream sequential `chunk_seq` + `stream_id`; caller deduplicates whole-stream replay | **Mandatory `StreamOpener::finish()`** (`is_final == 1` check) | Ephemeral KEM at chunk 0; no intra-stream ratcheting | `ctai_envelope_v1.pv` (`16/16`) + `_sanity.pv` (`7/7`) |
| `0x05 SessionChannel` *(v0.3 track · 5-language SDK)* | Responder KEM only (no built-in client auth; authenticate client at app layer for S2C secrecy vs. active MitM) | Built-in `RFC 6479` 64-bit sliding window + monotonic `rekey_epoch` | Explicit session close / drop zeroization | Erased-phase FS (one-way chain ratchets) + passive prior-state PCS (`FLAG_SESSION_REKEY`; active MitM w/ prior state needs signed peer rekey; static responder KEM compromise breaks handshake FS) | `ctai_session_v1.pv` (`20/20` + `9/9` non-vacuity for `0x0102`) |
| `0x07 MerkleBatchSigned` *(v0.3 track · 5-language SDK)* | Single Dual-PQC signature over blinded RFC 9162 Merkle root (`1..=65,536` leaves) | Stateless (caller binds batch ID/expiry in `ext_aad`) | Verify batch header once, then each `MerkleInclusionProof` | Integrity/auth only (`32 B` per-leaf blind hides sibling leaf contents) | Outside ProVerif scope; covered by differential & fuzz suites |

---

## 3. Tech Stack & Honest Dependency Audit-Tier Matrix

See [docs/tier2-audit-checklist.md](docs/tier2-audit-checklist.md) for the exact per-file findings and pre-v1.0 audit blockers.

| Component | Crate / Implementation | Honest Audit & Verification Tier | Scope & Constraints |
|---|---|---|---|
| **ML-KEM, SHA-3** | `libcrux-ml-kem`, `libcrux-sha3` | **Tier 1 (F* Verified: panic-free, memory-safe, functional & CT)** | Production-deployed in Firefox/NSS; `ml_kem.rs` zeroizes expanded `MlKemPrivateKey` on both `public_key_from_seed` and `decapsulate_from_seed`. Upstream `libcrux-sha3 0.0.12` `Shake256Xof`/`CShake256` and AVX2/NEON `x4`/`x2` batched sponge stack buffers lack `Zeroize` (tracked pre-v1.0) |
| **KMAC256 & SHAKE256** | Owned `ZeroizeOnDrop` `Kmac256Hasher` / `Shake256Hasher` (`crates/ctai-primitives/src/hash.rs`; `libcrux-kmac 0.0.3` dev-only oracle) | **Tier 2 (No External Third-Party Audit Yet — Zeroize-on-Drop + Differential Oracle Verified)** | Eliminates unzeroized `libcrux-kmac`/`CShake256` runtime sponge state; cross-verified against `libcrux-kmac 0.0.3` + OpenSSL `3.5.10` |
| **ML-DSA** | `libcrux-ml-dsa` (portable + AVX2) | **Tier 1.5 (`hax` extraction / F* runtime-safety verification, distinct from full functional-correctness proof; NEON parity tracked)** | Paired with verify-after-sign + fixed-hedged dual-exec |
| **X25519 / Ed25519** | `x25519-dalek`, `ed25519-dalek` | **Tier 1 (Externally Audited CT)** | Constant-time Montgomery & Edwards arithmetic |
| **`AES-256-GCM-SIV`** | `aes-gcm-siv` (RustCrypto) | **Tier 1.5 (Underlying `aes`/`polyval` audited; `aes-gcm-siv` composition crate itself unaudited upstream)** | Used for `0x0101`/`0x0112`/`0x0201`/`0x0F01` payload AEAD with `blind_tag_on_p_mismatch` closing 41 ns MAC failure oracle; **removed from `MultiRecip` DEK wrapping** |
| **`XChaCha20` / `Poly1305`** | `chacha20`, `chacha20poly1305` | **Tier 1 (Externally Audited CT)** | 100% software constant-time |
| **`XChaCha20-SIV`** | Owned `crates/ctai-aead/src/xchacha_siv.rs` (`KMAC256` + `chacha20::XChaCha20`) | **Tier 2 (No External Third-Party Audit Yet — Bespoke CTAI Composition)** | Upstream `chacha20` audit does not cover CTAI's custom SIV composition; Gate 4 `dudect` PASS |
| **`FrodoKEM-1344-SHAKE`** | Owned pure-Rust `crates/ctai-primitives/src/kem/frodokem.rs` | **Tier 2 (No External Third-Party Audit Yet — Official KAT Verified)** | Byte-for-byte verified against official ISO/IEC 18033-2 Amd 2 `PQCkemKAT_43088_shake.rsp` `COUNT=0`; Gate 4 `dudect` covers seed-only, expanded uncached, and cached Matrix A (`3.45 MiB`); awaits independent audit + Gate 5 |
| **`SLH-DSA-SHAKE-256s/f`** | Owned `crates/ctai-primitives/src/sig/slh_dsa_fast.rs` (`slh-dsa 0.2.0` dev-only KAT oracle) | **Tier 2 (No External Third-Party Audit Yet — Owned FIPS 205 Engine)** | 4-way AVX2 / 2-way NEON batched `SHAKE256`, SP 800-230 IPD §3 Top-1/Top-2 tree caching, `std::thread::scope` parallelism, mandatory verify-after-sign |
| **`TurboSHAKE256`, `KT256`, `HopMAC256`** | Owned `crates/ctai-primitives/src/turbo_hash.rs` | **Tier 2 (No External Third-Party Audit Yet — Owned RFC 9861 Engine)** | 12-round `Keccak-p[1600, 12]` with `512-bit` capacity (`256-bit` security level; 512-bit digest gives `256-bit` classical birthday / `~170.7-bit` generic quantum BHT collision resistance and `256-bit` Grover preimage resistance), `TurboShake256KeyedState`, parallel multi-chunk `KT256`, `HopMAC256` |
| **`AEGIS-256` + `CTX-384`** | Owned `crates/ctai-aead/src/aegis256.rs` (`aes` `hazmat` `cipher_round_par` fallback) | **Tier 2 (No External Third-Party Audit Yet — Owned RFC 10032 + CTX-384)** | Used by opt-in `0x0114`; `48 B` (`384-bit`) `CTX-384` commitment tag (`192-bit` classical birthday / `>= 128-bit` generic quantum BHT, `>= 153.6-bit` CNS collision resistance under QROM sponge assumptions) defeats FROB; AES-NI kernel isolated in `simd_accel.rs` |
| **`XChaCha20-TurboSIV`** | Owned `crates/ctai-aead/src/turbo_siv.rs` | **Tier 2 (No External Third-Party Audit Yet — Bespoke SW-CT MRAE)** | Used by `0x0113`; `TurboSHAKE256` SIV + `XChaCha20` + `TurboSHAKE256 RtC-384`; Gate 4 `dudect` PASS |
| **Runtime SIMD / AES-NI Kernels** | Owned `crates/ctai-primitives/src/simd_accel.rs` (`#[allow(unsafe_code)]`) | **Tier 2 (No External Third-Party Audit Yet — Isolated `unsafe` ISA Boundary)** | One of two `#[allow(unsafe_code)]` core modules (with `hw_guard.rs`); AVX2/NEON/AES-NI runtime dispatch + `portable-scalar` `Keccak-p[1600, 12/24]` fallback (pair with RustCrypto `soft` `RUSTFLAGS` + Gate 3 `--forbid-hw-simd` for 100% pure-scalar artifacts) |
| **`ctai-aead::AeadSession`** | Owned `crates/ctai-aead/src/session.rs` | **Tier 2 (No External Third-Party Audit Yet — IN-SCOPE for `ctqc.prod.v1`)** | Pre-keyed AEAD + `RtC` `CMT-4` dispatch invoked by `single.rs` (`0x01`), `multi.rs` (`0x02`), and `stream.rs` (`0x04`) on every v1.0 operation (also shared by v0.3 `0x05`); zero-alloc in-place AEAD + `DitGuard::enter()` + `ZeroizeOnDrop` |
| **`0x05 SessionChannel`** | Owned `crates/ctai-envelope/src/session.rs` | **Tier 2 (No External Third-Party Audit Yet — v0.3 High-Frequency Track, 5-Language Parity)** | Outside narrow `ctqc.prod.v1` audit scope; 2-flight 1-RTT KEM handshake, one-way directional Key Phase ratchets (`MAX_SESSION_PHASE_CATCHUP = 8`), bounded 4-slot `rx_retained` window, `RFC 6479` replay window, initiator-owned single-flight `FLAG_SESSION_REKEY` (`cancel_pending_pq_rekey`, `rekey_mac`) |
| **`0x07 MerkleBatchSigned`** | Owned `crates/ctai-envelope/src/merkle_batch.rs` | **Tier 2 (No External Third-Party Audit Yet — v0.3 High-Frequency Track, 5-Language Parity)** | Outside narrow `ctqc.prod.v1` audit scope; blinded RFC 9162 `TurboSHAKE256` Merkle tree, `SigDomain::MerkleBatch` root signing, canonical `MerkleInclusionProof` |
| **`CtaiFastDrbg`** | Owned `crates/ctai-primitives/src/drbg.rs` | **Tier 2 (No External Third-Party Audit Yet — Isolated to `v0.3-track`)** | `4 KiB` forward-secure buffered variant of `CTAI-DRBG-v1` (amortized `32 B` entropy refill per `4 KiB` vs `CtaiDrbg` per-draw prediction resistance); all `ctqc.prod.v1` (`0x01`–`0x04`) paths across Rust, `ctai-ffi`, and `ctai-wasm` use `CtaiDrbg` |
| **`HQC-256`, `X448`** | `hqc-kem 0.1.0-rc.0`, `x448 0.14.0-pre.12` | **Tier 2 (No External Third-Party Audit Yet)** | **`hqc-kem` pre-v1.0 blocker:** `pke.rs:147-150` regenerates secret `y` on every decrypt and `sampling.rs:78-83,135-154` has secret-dependent loop stop, rejection branch, and secret-indexed reads/writes; await FIPS 207 (`0x0111`/`0x0115`). Zero `liboqs`/`tiny-keccak`/`memsec` (`deny.toml`) |
| **Secret Hygiene & Hardware Guards** | `subtle`, `zeroize`, `crates/ctai-primitives/src/hw_guard.rs` (`GuardedSecretBox<T: ZeroValidSecret>`, `DitGuard`, `libc`/`windows-sys`) | **Tier 1 (`subtle`/`zeroize`) · Tier 2 (`hw_guard.rs` `#[allow(unsafe_code)]`, IN-SCOPE for `ctqc.prod.v1`)** | Opt-in `std` `GuardedSecretBox<T: ZeroValidSecret>` (`PROT_NONE` guard pages, `mlock`/`VirtualLock`, `MADV_DONTDUMP`/`MADV_WIPEONFORK`, `fork_epoch` tracking) plus `DitGuard::enter()` (`PSTATE.DIT` behind `FEAT_DIT`) across KEM/sig/AEAD/DRBG entrypoints; see boundary note below. |

*Hardware-guard boundary note (`hw_guard.rs`):* `GuardedSecretBox<T: ZeroValidSecret>` (`ZeroValidSecret: Zeroize + Copy`, `feature = "std"`) is an opt-in application-layer custody container distinct from internal `#![no_std]` `ZeroizeOnDrop`/`Zeroizing` buffers in `ExpandedDecapsulationKey`/`PreparedSigningKey`. On AArch64, `PSTATE.DIT` mitigates Apple M3/M4 DMP (`GoFetch`) and helps curb `FLOP` (*USENIX Security 2025*), NOT Apple M1/M2 DMP or `SLAP` (*IEEE S&P 2025*); on x86-64, Intel `DOITM` (`IA32_UARCH_MISC_CTL`, `MSR 0x1B01`) is Ring-0 privileged (OS/hypervisor-controlled).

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

# 5. Gate 2: Full pure-scalar tests, differential backend equivalence, deterministic/libFuzzer fuzzing + MIRI & Kani
# `--features portable-scalar` disables CTQC's own SIMD/ASM paths (`simd_accel.rs`, `aegis256.rs` hardware path).
# For a 100% pure-scalar software build across all RustCrypto dependencies (zero AES-NI / VAES / PCLMULQDQ / AVX2 / NEON crypto instructions),
# combine it with the RustCrypto `soft` backend RUSTFLAGS below:
cargo test --release -p ctai-verify --test differential_backend_suite --test fuzz_regression_suite --locked
$env:RUSTFLAGS = '--cfg aes_backend="soft" --cfg chacha20_backend="soft" --cfg polyval_backend="soft" --cfg keccak_backend="soft"'
cargo test --workspace --features portable-scalar --locked -- --skip dudect_
cargo test --release -p ctai-verify --features portable-scalar --test differential_backend_suite --test fuzz_regression_suite --locked
cargo +nightly miri test --features portable-scalar -p ctai-combiners -p ctai-aead -p ctai-envelope
cargo kani --features portable-scalar -p ctai-envelope
# Standalone coverage-guided cargo-fuzz / libFuzzer targets (Linux/macOS nightly; see fuzz/README.md):
#   fuzz_envelope_parse, fuzz_keys_and_tlv, fuzz_session_channel, fuzz_merkle_proof, fuzz_plan_and_mutate

# 6. Gate 3: Build dedicated release binary & scan crypto symbols + dependency helpers for div/idiv/udiv/sdiv
# (and enforce 0 hardware crypto SIMD instructions on `portable-scalar` via `--forbid-hw-simd` in CI)
Remove-Item Env:RUSTFLAGS -ErrorAction SilentlyContinue
cargo build --release -p ctai-verify --bin ctai-verify-harness --locked
python ci/check_no_secret_div.py --binary target/release/ctai-verify-harness.exe --audit-all-crypto-deps
$env:RUSTFLAGS = '--cfg aes_backend="soft" --cfg chacha20_backend="soft" --cfg polyval_backend="soft" --cfg keccak_backend="soft"'
cargo build --release -p ctai-verify --features portable-scalar --bin ctai-verify-harness --locked
python ci/check_no_secret_div.py --binary target/release/ctai-verify-harness.exe --audit-all-crypto-deps --forbid-hw-simd
Remove-Item Env:RUSTFLAGS -ErrorAction SilentlyContinue

# 7. Gate 4: Empirical constant-time (21 classes: paired/batched cropped Welch |t| < 4.5 +
# 10-quantile SILENT/RTLF with exact Bonferroni Student-t, capped Delta & affirmative equivalence;
# manual/local empirical regression test on tested host/builds, not a universal proof across all microarchitectures)
cargo test --release -p ctai-verify --test dudect_suite --locked -- --nocapture

# 8. Gate 5: Valgrind TIMECOP (reproducible Linux Docker across default & portable-scalar) + BINSEC/Rel + BINSEC/Haunted
bash ci/run_timecop_docker.sh
bash ci/run_timecop_binsec.sh

# 9. Gate 6: Synthetic fault-injection + negative abuse + harness benchmarks + supply-chain audit
cargo test --release -p ctai-verify --test fault_injection_suite --test negative_abuse_suite --locked
.\target\release\ctai-verify-harness.exe --bench
cargo audit --deny warnings
cargo deny check advisories licenses bans sources

# 10. Formal Symbolic Verification (ProVerif 2.05 — 0x01..0x04 envelope, non-vacuity witness & 0x05 SessionChannel)
proverif formal/ctai_envelope_v1.pv
proverif formal/ctai_envelope_v1_sanity.pv
proverif formal/ctai_session_v1.pv
```

---

## 5. Misuse-Resistant Public API Contract (Including Signer Verification & Stateful Streams)

```rust
#![no_std]
#![deny(unsafe_code)] // #![forbid(unsafe_code)] on all core modules except ctai_primitives::{hw_guard, simd_accel} and on ctai-combiners, ctai-aead, ctai-envelope
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

extern crate alloc;
use core::marker::PhantomData;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MinimumPolicy {
    suite_allowlist: SuiteAllowlist,               // private (immutable via with_* builders; prevents widening production_v1_*)
    pub min_pq_kem_families: u8,                   // 1 in sovereign_max (interim 0x0102); 2 in sovereign_max_non_lattice
    pub require_unstructured_or_non_lattice_pq: bool, // true by default (blocks 0x0201 and 0x0301)
    pub min_pq_sig_families: u8,                   // 2 by default (dual-PQC)
    pub min_nist_security_category: u8,            // 5 by default (3 in interop_xwing)
    pub require_cmt4_min_bits: usize,              // 384 by default
    pub require_mrae: bool,                        // true by default
    pub allow_hft_stream_aegis: bool,              // false everywhere except sovereign_stream_hft (blocks 0x0114 under cnsa2_strict_opt_in, balanced, etc.)
    pub require_sender_signature: bool,            // false for anonymous sealed boxes, true for signed envelopes
    pub min_key_epoch: u32,                        // checked against BOTH wire epoch AND bound key epoch
    pub max_envelope_bytes: usize,                 // default 64 MiB
    pub max_stream_bytes: u64,                     // default 1 GiB aggregate stream DoS cap
}

impl MinimumPolicy {
    /// Code-enforced `ctqc.prod.v1` allowlists (reject all non-v1.0 suites AND reject `0x05`/`0x07`/`0x08` with `PolicyViolation`).
    pub const fn production_v1_sovereign(min_key_epoch: u32) -> Self;   // `0x0102` only (`0x01`..`0x04` only)
    pub const fn production_v1_compact(min_key_epoch: u32) -> Self;     // `0x0201` only (`0x01`..`0x04` only)
    pub const fn production_v1_any(min_key_epoch: u32) -> Self;         // `{0x0102, 0x0201}` only (`0x01`..`0x04` only)

    /// All 5 non-v1 constructors require compile-time `&ExperimentalSuiteAccess`:
    pub const fn sovereign_max(min_key_epoch: u32, _access: &ExperimentalSuiteAccess) -> Self;             // accepts 0x0101, 0x0102, 0x0112, 0x0113; rejects 0x0114, 0x0103, 0x0201, 0x0301
    pub const fn sovereign_max_non_lattice(min_key_epoch: u32, _access: &ExperimentalSuiteAccess) -> Self; // accepts 0x0101 / 0x0F01; rejects 0x0102, 0x0112..0x0114
    pub const fn sovereign_stream_hft(min_key_epoch: u32, _access: &ExperimentalSuiteAccess) -> Self;      // ONLY preset with allow_hft_stream_aegis = true; opt-in 0x0114 (+ sovereign MRAE suites)
    pub const fn interop_xwing(min_key_epoch: u32, _access: &ExperimentalSuiteAccess) -> Self;             // accepts 0x0201 + sovereign MRAE suites
    pub const fn cnsa2_strict_opt_in(min_key_epoch: u32, _access: &ExperimentalSuiteAccess) -> Self;       // opt-in 0x0301 (rejects 0x0114; MultiRecip still forbidden)
}

/// Compile-time sealed marker trait implemented strictly for `ctqc.prod.v1` profile suites (`0x0102`, `0x0201`).
/// Enforces profile membership at compile time and does NOT assert completed external audit.
pub trait V1ProfileSuite: Suite {}

/// Compile-time enforced capability tokens gating non-v1 policies, raw seed export (`export_raw_seed`), and archive reads.
pub struct ExperimentalSuiteAccess(/* private */);
pub struct RawSeedExportAccess(/* private */);
pub struct ArchiveReadCapability(/* private */);

/// RNG trait enforcing per-draw prediction resistance (`IS_PER_DRAW_PREDICTION_RESISTANT = true` on
/// `CtaiDrbg` and `CnsaCtrDrbgRng`; `false` on `CtaiFastDrbg`, rejected under `production_v1_*`).
pub trait CtaiRng {
    const IS_PER_DRAW_PREDICTION_RESISTANT: bool = false;
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), CtaiError>;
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

### 5.1 Multi-Language FFI & Binding Safety Contracts

- **Code-Enforced `ctqc.prod.v1` Presets, RNG Routing & Per-SDK Memory Ownership:** All 5 SDKs expose the strict `ctqc.prod.v1` allowlist presets — Rust (`MinimumPolicy::production_v1_{sovereign,compact,any}` with private `suite_allowlist`), C99 (`CTAI_POLICY_PRODUCTION_V1_{SOVEREIGN,COMPACT,ANY}`), Python (`Policy.production_v1_{sovereign,compact,any}`), JS/TS (`Policy.PRODUCTION_V1_{SOVEREIGN,COMPACT,ANY}`), and Java MR-JAR (`Policy.PRODUCTION_V1_{SOVEREIGN,COMPACT,ANY}`) — rejecting all non-v1.0 suites AND rejecting `0x05`/`0x07`/`0x08` with `PolicyViolation`. Across Rust (enforced via `CtaiRng::IS_PER_DRAW_PREDICTION_RESISTANT`), `ctai-ffi`, and `ctai-wasm`, all `ctqc.prod.v1` (`0x01`–`0x04`) paths route through **`CtaiDrbg`**, while `CtaiFastDrbg` is isolated to `v0.3-track` (`0x05`/`0x07`/`0x0112`–`0x0114`). `AtomicStreamOpener` across all 5 SDKs stages chunks in chunked `BoundedMemorySink` (`Vec<Zeroizing<Vec<u8>>>`) and rejects `max_output_bytes > 256 MiB` fail-closed with `INVALID_ARGUMENT`; Rust `DurableFileReplayStore` persists checksummed WAL v2 (`CTAI-RPL-W2\0`, `TX02..CMT2`) with an exclusive lifetime OS lock on a stable sibling `.lock` file. See [`docs/v1-production-profile.md`](docs/v1-production-profile.md) §3.5 for the full **Per-SDK Memory Ownership & Secret Lifecycle Contract** and [`docs/release-inventory-v1.md`](docs/release-inventory-v1.md) for the machine-verified entrypoint inventory.
- **C FFI Batch Aggregate Cap & Buffer Disjointness (`crates/ctai-ffi`):** Batch APIs (`ctai_open_batch_expanded`, `ctai_verify_batch`) enforce an aggregate byte cap of `MAX_BATCH_AGGREGATE_BYTES = 256 MiB` (`268,435,456` bytes) across all items in a single batch call to prevent unbounded memory/CPU DoS, and validate strict input/output buffer disjointness across caller-supplied pointers (rejecting aliased or overlapping input/output buffers across batch, `0x04` streaming `*_into`, and `0x05` session frame `*_into` calls).
- **`0x05 SessionChannel` & `0x07 MerkleBatchSigned` C ABI Contracts (`crates/ctai-ffi`, `bindings/c/ctai.h`):**
  - **Bounds & Policy Constants:** `ctai_session_set_key_phase_limit` enforces `CTAI_SESSION_KEY_PHASE_MIN = 64` through `CTAI_SESSION_KEY_PHASE_MAX = 1,048,576` (`CTAI_ERR_INVALID_ARGUMENT` without mutating state on out-of-range inputs); `0x05` handshake and PQ PCS rekey entry points reject `policy->require_sender_signature != 0` with `CTAI_ERR_POLICY_VIOLATION`. `ctai_merkle_sign_batch_prepared` enforces `1..=CTAI_MAX_MERKLE_BATCH_LEAVES` (`65,536`) leaves and `CTAI_MAX_MERKLE_AGGREGATE_BYTES = 256 MiB` (`268,435,456` bytes) summed across leaf payloads before batch signing.
  - **Spent-Pending Handle Safety:** `ctai_session_finish_initiator` (consuming `CtaiSessionPending`) and `ctai_session_activate_pq_rekey` (consuming `CtaiSessionPendingRekey` once suite matching succeeds) take the inner Rust state so any repeat consumption fails closed with `CTAI_ERR_STREAM_STATE_VIOLATION`; callers MUST still release the outer handle via `ctai_session_pending_free` / `ctai_session_pending_rekey_free` regardless of success or failure. All `*_free` destructors cryptographically zeroize session keys and Merkle leaf blinds and are safe on `NULL`.
  - **Zero-Alloc `0x05` Frame Probe & Failure-Wipe Contract:** `ctai_session_seal_frame_into` and `ctai_session_open_frame_into` reject overlapping or wrapping pointer ranges (`CTAI_ERR_INVALID_ARGUMENT`), report exact required output length in `*out_written` with `CTAI_ERR_BUFFER_TOO_SMALL` without mutating channel or replay-window state when `out_cap` is too small (including `out_buf == NULL, out_cap == 0` probes), and on `ctai_session_open_frame_into` authentication failure zeroize `out_buf[0..pt_len]` and store `*out_written = 0`.
- **Python `_into` Scratch-Buffer, Session & Merkle Contracts (`bindings/python`):** Zero-copy `0x04` streaming and `0x05` session `_into` entry points (`StreamSealer.seal_chunk_into`, `StreamOpener.open_chunk_into`, `SessionChannel.seal_frame_into`, `SessionChannel.open_frame_into`) execute through `ExclusiveOutBuffer`, decrypting and authenticating into an exclusive internal scratch buffer and copying plaintext into the caller's writable buffer ONLY after AEAD authentication succeeds — preventing provisional unauthenticated plaintext leakage and input/output aliasing hazards. `SessionPending.finish` and `SessionChannel.activate_pq_rekey` automatically close spent pending handles, and `MerkleBatch.sign_prepared` snapshots leaf buffers into an immutable tuple while enforcing `MAX_MERKLE_BATCH_LEAVES = 65,536` and `MAX_MERKLE_AGGREGATE_BYTES = 256 MiB` before crossing FFI.
- **JS / TS WebAssembly `0x05` & `0x07` Contracts (`crates/ctai-wasm`, `bindings/js`):** All `0x05` (`SessionPending`, `SessionChannel`, `SessionPendingRekey`) and `0x07` (`MerkleBatch`, `VerifiedMerkleRoot`) handles live in ABA-proof generation-tagged WASM slab tables with deterministic `close()` / `[Symbol.dispose]()` and `FinalizationRegistry` cleanup. `SessionChannel.sealFrameInto` / `openFrameInto` execute through the reusable 64 KiB WASM scratch buffer (with heap spill for larger frames and unconditional scratch zeroization in `finally`), copying plaintext into the caller's `Uint8Array` ONLY after AEAD authentication succeeds. `merkleSignBatchPrepared` enforces `65,536` leaves and `256 MiB` aggregate leaf bytes prior to linear-memory packing.
- **Java JEP 238 Multi-Release JAR (Java 17/21 LTS JNI + Java 22–25 Panama FFM, `bindings/java`):** `build_mrjar.py` and `pom.xml` package a JEP 238 Multi-Release JAR passing `jar --validate` (17 shared base classes + Java 17 JNI base layer at JAR root, and strictly the 13 Panama FFM overlay classes under `META-INF/versions/22/`). Linux CI compiles `bindings/java/jni/ctai_jni.c` and runs `CtqcJniTest` under `java -Xcheck:jni`. In Java 22–25 `NativeBindings`, `Linker.Option.critical(false)` is **strictly restricted to the 2 guaranteed $O(1)$, zero-allocation static metadata helpers (`ctai_version` and `ctai_status_message`)** so no cryptographic, parsing, session, streaming, or Merkle call can stall JVM GC safepoints. Multi-core batch entry points (`openBatchExpanded`, `verifyBatch`) and `merkleSignBatchPrepared` defensively snapshot caller-supplied `List<byte[]>` inputs (enforcing `MAX_MERKLE_BATCH_LEAVES = 65,536` and `MAX_MERKLE_AGGREGATE_BYTES = 256 MiB` for `0x07`) into isolated native `Arena` memory prior to invoking native code, preventing concurrent JVM mutations from causing TOCTOU races. `SessionChannel` (`sealFrameInto`, `openFrameInto`) and `0x04` `*Into` APIs run through thread-local 64 KiB off-heap scratch memory (spilling cleanly for >64 KiB frames and unconditionally zeroizing off-heap bytes), copying plaintext into the caller's `byte[]` ONLY after authentication succeeds and exposing exact required capacity via `CtaiException.requiredLength()` on `ERR_BUFFER_TOO_SMALL`; `SessionChannel`, `MerkleBatch`, and `VerifiedMerkleRoot` coordinate concurrent readers and `close()` via `StampedLock` with `Cleaner` fallbacks.

---

## 6. Three-Tier Boundaries & Release Criteria

- **Always Do:** Enforce `MinimumPolicy` on BOTH seal and open; verify `key.key_epoch() >= policy.min_key_epoch` AND (`wire_epoch == key.key_epoch()` on `0x01`/`0x03`/`0x04`, or `header.key_epoch = min_r(epoch_r) >= policy.min_key_epoch` on `0x02 MultiRecip`); enforce symmetric `expected_sender_pk.is_some() == has_sig` on `0x01`/`0x02`; require zero inner and outer trailing bytes; run end-to-end CT dummy-key payload open on anonymous `0x02`; collapse all post-header crypto failures in constant time to `CtaiError::AuthenticationFailed`; recompute $M'$ from $M$ for verify-after-sign; zeroize expanded ML-KEM secret keys in `public_key_from_seed`; guard `PSTATE.DIT` behind `FEAT_DIT`; verify 6-gate `ctai-verify` + ProVerif `2.05` model checks.
- **Ask First:** Changing any `AlgId`, `SuiteId`, wire field, cryptographic dependency, or enabling `legacy-mceliece-hybrid-only`.
- **Never Do:** Never ship stateful `LMS`/`XMSS` in software; never allow standalone Classic McEliece; never allow `MultiRecip (0x02)` under `0x0301`; never VM-snapshot, process-fork, or live-migrate a live `StreamSealer<Cnsa2Strict>` (`0x0301`); never count `0x0102` structured+unstructured LWE as two PQ mathematical families; never deploy `0x0101`/`0x0103` (`hqc-kem 0.1.0-rc.0`) to production before FIPS 207 finalization + sampler remediation + external audit; never use message-independent `UtC` on MRAE suites; never link `liboqs`/`tiny-keccak`/`memsec`; never claim external audits that do not exist.
