# CTQC v1.0 Production Profile

> **Status:** Proposed Narrow Audit-First Release Profile (Pre-v1.0)
> **Parent Spec:** [`SPEC.md`](../SPEC.md) · **Release Inventory:** [`docs/release-inventory-v1.md`](release-inventory-v1.md) ([JSON](release-inventory-v1.json)) · **Audit Tracker:** [`docs/tier2-audit-checklist.md`](tier2-audit-checklist.md) · **Formal Models:** [`formal/README.md`](../formal/README.md) · **Benchmarks:** [`docs/benchmarks-v0.3.md`](benchmarks-v0.3.md)

This document defines a single, narrow, audit-first **v1.0 Production Profile** for **CTQC (Crimsontide Quantum Cryptographic)**. Narrowing the initial v1.0 scope concentrates external third-party cryptographic review, formal verification alignment, and multi-language API stability on the core stateless and streaming envelope workflows that already have full 5-language parity and machine-checked ProVerif proofs.

---

## 1. Scope Lock: In-Scope v1.0 vs. v0.3 High-Frequency / Opt-In Track

### 1.1 In-Scope for v1.0 Production

| Dimension | v1.0 Production Profile |
|---|---|
| **Wire Format** | Frozen `CTAI-PQ-ENV v1` canonical binary framing (strict TLV parsing, zero trailing inner or outer bytes) |
| **Envelope Operations** | `0x01 SingleRecip` (signed `StE` & unsigned, plus misuse-resistant Authenticated Object APIs & third-party `CTAI-RCPT-v1` receipts), `0x02 MultiRecip` (`RoutingHint` & constant-time `Anonymous`), `0x03 Signed` (attached & detached, plus fault-hardened double verification), `0x04 StreamChunk` (`StreamSealer` / `StreamOpener` with mandatory `finish()`, plus linear-token `AtomicStreamOpener` / `AtomicFileSink`) |
| **Cryptographic Suites** | **`0x0102` (`CTAI-Sovereign-Max-Frodo` / `DefaultSovereignSuite`):** `X448` + `ML-KEM-1024` + `FrodoKEM-1344-SHAKE` \| `ML-DSA-87` + `SLH-DSA-SHAKE-256f` \| `XChaCha20-SIV` + `RtC-384` (NIST Category 5, MRAE, 384-bit `CMT-4`, software constant-time design; `PQ_KEM_FAMILY_COUNT = 1`, `HAS_UNSTRUCTURED_OR_NON_LATTICE_PQ = true`)<br>**`0x0201` (`CTAI-Interop-XWing`):** `X-Wing` (`ML-KEM-768` + `X25519`, IETF Internet-Draft `draft-connolly-cfrg-xwing-kem`) \| `RFC 10073` `ML-DSA-65` + `Ed25519` \| `AES-256-GCM-SIV` + `RtC-384` (NIST Category 3, MRAE, 384-bit `CMT-4`, compact keys and wire size) |
| **Language & ABI Parity** | Full 5-language wire-compatible parity across **Rust**, **C99 / C++17 (`ctai-ffi` / `ctai.h`)**, **Python 3.9+ (`ctqc`)**, **JavaScript / TypeScript (`ctai-wasm`, Node.js & Browser)**, and **Java 22–25 (FFM `ai.crimsontide:ctqc`)**, including cached `ExpandedKemKey` / `PreparedSigKey` handles, cleartext `inspect_header`, `CTAI-CTX-v1` canonical AAD, Authenticated Objects + `CTAI-RCPT-v1` receipts, `AtomicStreamOpener`, and `verifySignedFaultHardened` (continuously verified by `ci/test_cross_lang_m2_conformance.py`) |
| **Policy & RNG Enforcement** | Code-enforced `ctqc.prod.v1` allowlist via `AuditedV1Suite` + `MinimumPolicy::production_v1_sovereign(min_epoch)` (`0x0102` only), `production_v1_compact(min_epoch)` (`0x0201` only), and `production_v1_any(min_epoch)` (`{0x0102, 0x0201}` only) across all 5 languages (rejecting all non-v1.0 suites AND rejecting `0x05`/`0x07` with `PolicyViolation`); mandatory `key_epoch` floor checks, symmetric `expected_sender_vk.is_some() == has_sig` validation, and **`CtaiDrbg` (per-draw dual-PRNG)** on all v1.0 paths across Rust, `ctai-ffi`, and `ctai-wasm` |

### 1.2 Explicitly Outside Initial v1.0 Audit Scope (v0.3 High-Frequency / Opt-In Track)

The following protocols and suites remain available in the repository under the **v0.3 high-frequency / opt-in track** and are **excluded** from the initial v1.0 production certification scope:

| Excluded Item | Current Status & Reason for Exclusion from Initial v1.0 Audit |
|---|---|
| **`0x05 SessionChannel`** | Stateful 1-RTT PQ KEM session channel with directional key-phase ratchets and async PQ PCS rekey. Now has **full 5-language SDK parity** (Rust, C99/C++17, Python, JS/TS WASM, and Java 22–25 FFM, with live 3-way wire interop in CI) and formal verification for `0x0102` in `formal/ctai_session_v1.pv` (`20/20` security queries + `9/9` non-vacuity checks), but remains outside the initial narrow v1.0 third-party audit scope (deferred to a dedicated post-v1.0 session-protocol audit phase). |
| **`0x07 MerkleBatchSigned`** | Blinded RFC 9162 Merkle-batched Dual-PQC signature envelope. Now has **full 5-language SDK parity** (Rust, C99/C++17, Python, JS/TS WASM, and Java 22–25 FFM, with live 3-way wire interop in CI), but remains outside ProVerif scope and outside the initial narrow v1.0 third-party audit scope (deferred to a dedicated post-v1.0 audit phase). |
| **`0x0112`, `0x0113`, `0x0114`** | Additive v0.3 `TurboSHAKE256` / `XChaCha20-TurboSIV` / `AEGIS-256` (`RFC 10032`) high-frequency suites (`0x0114` is explicitly non-MRAE behind `sovereign_stream_hft`). Covered by KATs, differential scalar-vs-SIMD tests, `dudect`, and Docker Valgrind TIMECOP, but outside ProVerif scope and deferred from initial v1.0 audit scope to keep the first audit compact. |
| **`0x0101` & `0x0103` (`HQC-256`)** | Pre-standard `hqc-kem 0.1.0-rc.0` (NIST IR 8545 -> future **FIPS 207**). Blocked from production deployment until upstream decapsulation-time sampler timing leaks (`pke.rs:147-150`, `sampling.rs:78-83,135-154`) are remediated, FIPS 207 is finalized (allocated clean reserved `SuiteId`s `0x0111`/`0x0115`), and independent audit completes. |
| **`0x0301` (`CNSA-2.0-Strict`) & `0x0F01`** | `0x0301` is an opt-in algorithm-suite alignment profile (`ML-KEM-1024`, `ML-DSA-87`, non-MRAE/non-CMT-4 `AES-256-GCM`, `0x02` forbidden; distinct from FIPS 140-3 module validation). `0x0F01` (`legacy-mceliece-hybrid-only`) is a feature-gated stub. Neither belongs in the core anti-monoculture MRAE v1.0 profile. |

### 1.3 Code-Enforced `ctqc.prod.v1` Allowlist & Explicit Audit Tokens

The `ctqc.prod.v1` scope lock is enforced in **code**, not only in documentation, so production deployments cannot silently accept v0.3-track protocols (`0x05`/`0x07`), v0.3 Turbo/AEGIS suites (`0x0112`–`0x0114`), pre-standard `HQC-256` (`0x0101`/`0x0103`), or opt-in `0x0301`/`0x0F01`:

- **Compile-Time Boundary (`AuditedV1Suite`, Rust):** Sealed marker trait implemented **exclusively** for `CtaiSovereignMaxFrodo` (`0x0102`) and `CtaiInteropXWing` (`0x0201`), allowing Rust applications to reject non-v1.0 suites at compile time.
- **Runtime Policy Allowlists (All 5 Languages):**

| Allowlist Preset | Permitted Suites | Permitted Ops | Rust | C99 (`ctai.h`) | Python (`ctqc`) | JS / TS (`ctai-wasm`) | Java 22–25 (FFM) |
|---|---|---|---|---|---|---|---|
| **Sovereign v1.0** | `0x0102` only | `0x01`–`0x04` only | `MinimumPolicy::production_v1_sovereign(min_epoch)` | `CTAI_POLICY_PRODUCTION_V1_SOVEREIGN` | `Policy.production_v1_sovereign(min_epoch)` | `Policy.PRODUCTION_V1_SOVEREIGN` | `Policy.PRODUCTION_V1_SOVEREIGN` |
| **Compact v1.0** | `0x0201` only | `0x01`–`0x04` only | `MinimumPolicy::production_v1_compact(min_epoch)` | `CTAI_POLICY_PRODUCTION_V1_COMPACT` | `Policy.production_v1_compact(min_epoch)` | `Policy.PRODUCTION_V1_COMPACT` | `Policy.PRODUCTION_V1_COMPACT` |
| **Any v1.0** | `{0x0102, 0x0201}` only | `0x01`–`0x04` only | `MinimumPolicy::production_v1_any(min_epoch)` | `CTAI_POLICY_PRODUCTION_V1_ANY` | `Policy.production_v1_any(min_epoch)` | `Policy.PRODUCTION_V1_ANY` | `Policy.PRODUCTION_V1_ANY` |

  All three presets reject every non-v1.0 suite (`0x0101`, `0x0103`, `0x0112`, `0x0113`, `0x0114`, `0x0301`, `0x0F01`) **and** reject `0x05 SessionChannel` and `0x07 MerkleBatchSigned` with `PolicyViolation` (`CTAI_ERR_POLICY_VIOLATION`).
- **Explicit Audit Capability Tokens (Rust Boundary):**
  - `ExperimentalSuiteAccess`: explicit opt-in capability token gating pre-standard or non-v1.0 suites (`0x0101`, `0x0103`, `0x0112`–`0x0114`) so experimental usage is grep-auditable in security reviews.
  - `RawSeedExportAccess`: explicit capability token gating raw 64-byte private seed export (steering callers toward opaque `ExpandedDecapsulationKey` / `PreparedSigningKey` handles and `GuardedSecretBox<T>` custody).
  - `ArchiveReadCapability`: explicit read-only capability token gating decryption/verification of retired or archive envelopes (`0x0F01` or historical-epoch recovery) without enabling fresh sealing under retired suites.
- **Randomness Isolation (`CtaiDrbg` vs. `CtaiFastDrbg`):** Every `ctqc.prod.v1` operation (`0x01`–`0x04` over `0x0102`/`0x0201`) across Rust, `ctai-ffi`, and `ctai-wasm` uses **`CtaiDrbg` (per-draw dual-PRNG)**; **`CtaiFastDrbg` (4 KiB buffered dual-PRNG)** is restricted strictly to `v0.3-track` (`0x05`, `0x07`, `0x0112`–`0x0114`). See [`docs/release-inventory-v1.md`](release-inventory-v1.md) for the machine-verified crate, RNG, and entrypoint map.

### 1.4 Misuse-Resistant Application Layer, Atomic Streams & Fault-Hardened Verify inside `ctqc.prod.v1`

Milestone M2 adds higher-level misuse-resistant APIs directly inside `ctqc.prod.v1` with **zero wire-format changes** to `CTAI-PQ-ENV v1` (`0x01`–`0x04`) and **unchanged** [`formal/ctai_envelope_v1.pv`](../formal/ctai_envelope_v1.pv) (`SHA-256 79463cdce082c7f98bebddb33c730ef92854f510cf20612cd85a1cc342cb541c`):

- **Canonical Context & Mandatory-Sender Authenticated Objects (All 5 Languages):** `ExpectedContext` (`CTAI-CTX-v1`, schemas `STANDARD_OBJECT_V1`, `STANDARD_RPC_V1`, `CUSTOM`) binds required application context into `ext_aad` deterministically regardless of map order. Distinct `seal_authenticated_object_prepared` / `open_authenticated_object_expanded` / `open_authenticated_object_expanded_with_receipt` entrypoints unconditionally enforce attached `StE` sender signatures (rejecting unsigned `0x01` downgrades with `PolicyViolation` even when `policy.require_sender_signature == false`) and reject non-canonical raw AAD (`MalformedHeader`). `verify_ste_receipt` verifies Malone-Lee `CTAI-RCPT-v1` non-repudiation receipts using only the sender's public `VerifyingKey` (no recipient private key).
- **Atomic Complete-Stream Opener (All 5 Languages + Rust `AtomicFileSink`):** `AtomicStreamOpener` (backed by `BoundedMemorySink` across C99/Python/JS-WASM/Java FFM, and optionally crash-safe `AtomicFileSink` in Rust `std`) stages authenticated `0x04` chunks without releasing plaintext until `finish_and_commit()` verifies the terminal `is_final == 1` chunk via linear `VerifiedStreamReceipt` — zeroizing memory or unlinking temporary files on truncation, tampering, or drop.
- **Fault-Hardened Verification & Signing Defenses (All 5 Languages + Rust Core):** `verify_signed_envelope_fault_hardened` (`ctai_verify_fault_hardened` / `verify_signed_fault_hardened` / `verifySignedFaultHardened`) executes complementary-token double verification (`verify_twice_hardened`) on `0x03 Signed` containers; Rust core additionally provides fixed-hedged-nonce `ML-DSA` dual execution, `PreparedSigningKey` `SHA3-256` DRAM integrity digests, and a latching `FaultCircuitBreaker`.
- **Rust Operational Lifecycle & Zero-MPC Split Custody:** `CtqcKeyring` (4-floor epoch separation + capability-gated archive reads + quarantine/destruction tombstones + zero-leakage telemetry), `TransactionalReplayStore` / `DurableFileReplayStore` (authenticate-before-claim WAL with `sync_all()` and atomic compaction), and Zero-MPC `SplitKemCustody` / `SplitSigCustody` (independent per-component `ComponentSeed` custody eliminating single-root-seed SPOF).
- **Continuous Cross-Language Conformance:** Verified in CI via `ci/test_cross_lang_m2_conformance.py` covering positive wire parity and identical negative rejections across Python, Node.js WASM, and Java 22–25 FFM for both `0x0102` and `0x0201`.

---

## 2. Threat Model & Explicit Security Boundaries

### 2.1 Adversary Capabilities Addressed

- **Harvest Now, Decrypt Later (HNDL):** Passive long-term collection of ciphertexts decrypted by a future cryptanalytically relevant quantum computer.
- **Active Network Attacker (Dolev–Yao):** Full control over transport — dropping, delaying, replaying, re-ordering, splicing, truncating, or modifying wire envelopes, headers, and recipient slots.
- **Compromised Co-Recipients (`0x02 MultiRecip`):** An authorized recipient holding the broadcast DEK attempting to alter `ext_aad`, forge sender authorship, or substitute/reorder the recipient list — defeated when signed `StE` (`CTAI-STE-v2` + `CTAI-RECIPSET-v1`) is enforced with a trusted `VerifyingKey<S>`.
- **Nonce Reuse & Multi-Key Forgery:** VM snapshots, process forks, or repeated nonces under the same key — mitigated in Q1 by MRAE (`XChaCha20-SIV` in `0x0102`, `AES-256-GCM-SIV` in `0x0201`) plus Bellare–Hoang §7 `RtC` 384-bit `CMT-4` key commitment (`P`), binding key, nonce, canonical AAD, and ciphertext.
- **Single Computational Faults During Signing:** Mandatory recomputed-$M'$ verify-after-sign detects single transient faults in `SLH-DSA` (*Grafting Trees*) and corrupt `ML-DSA` outputs before signature release.

### 2.2 Qualified Guarantees & Explicit Boundaries

1. **Hybrid Confidentiality Guarantee:** Confidentiality is designed to survive cryptanalytic failure of component algorithms when at least one component remains secure (`X448`, `ML-KEM-1024`, or `FrodoKEM-1344-SHAKE` in `0x0102`; `X25519` or `ML-KEM-768` in `0x0201`), **subject to** combiner security (`CTAI-KEM-COMB-v1` / `X-Wing`), authentic key provisioning, CSPRNG/OS entropy health, and constant-time implementation assumptions.
2. **Mathematical Diversity Accounting:** In `0x0102`, pairing structured module-LWE (`ML-KEM-1024`) with unstructured plain LWE (`FrodoKEM-1344-SHAKE`) eliminates algebraic ring/module structure while remaining within the lattice family (`PQ_KEM_FAMILY_COUNT = 1`, `HAS_UNSTRUCTURED_OR_NON_LATTICE_PQ = true`). True cross-family PQ KEM diversity awaits finalized FIPS 207 (`0x0111`).
3. **Signatures Are Opt-In Unless Enforced:** `MinimumPolicy::sovereign_max` and `MinimumPolicy::interop_xwing` default to `require_sender_signature = false` so anonymous sealed boxes remain possible. Applications requiring sender authentication **MUST** either set `require_sender_signature = true` or pass `Some(&expected_sender_vk)` (enforced symmetrically: `expected_sender_vk.is_some() == has_sig`).
4. **Signing Fault Boundary:** Public verify-after-sign cannot detect valid-but-leaking `ML-DSA` rejection-bound faults ($r_0, c\mathbf{t}_0$) or multi-fault branch skips/post-check buffer corruption; environments facing active physical fault adversaries require hardware isolation/HSM protection (optionally combined with `FaultHardenedDualExec`).
5. **Q1 vs. Q2 Scope:** Offline envelope decryption and classical/non-superposition online queries operate in Q1. `AES-256-GCM-SIV` (`0x0201`) uses algebraic `POLYVAL` and is not claimed to resist hypothetical Q2 quantum-superposition fixed-nonce queries.

### 2.3 Shared-Failure Analysis (`0x0102` vs. `0x0201`)

Hybrid cryptography only eliminates single points of failure along the axes that are actually independent. The table below states precisely what holds and what breaks across five realistic failure classes for `0x0102` (`CTAI-Sovereign-Max-Frodo`) and `0x0201` (`CTAI-Interop-XWing`):

| Failure Class | Impact & Residual Protection on `0x0102` (`CTAI-Sovereign-Max-Frodo`) | Impact & Residual Protection on `0x0201` (`CTAI-Interop-XWing`) | Required Engineering Controls |
|---|---|---|---|
| **1. One component algorithm suffers a cryptanalytic break** | **KEM (`X448` + `ML-KEM-1024` + `FrodoKEM-1344-SHAKE`):** Two-stage `CTAI-KEM-COMB-v1` (GHP18 Split-Key XOR-of-`KMAC256` + outer `SHAKE256` binding) preserves IND-CCA2 confidentiality and `MAL-BIND-K-PK`/`MAL-BIND-K-CT` as long as at least one component remains unbroken. Structured module-LWE (`ML-KEM-1024`) + unstructured plain LWE (`FrodoKEM-1344`) breaks algebraic ring/module monoculture while remaining within the lattice family (`PQ_KEM_FAMILY_COUNT = 1`, `HAS_UNSTRUCTURED_OR_NON_LATTICE_PQ = true`).<br>**Sig (`ML-DSA-87` + `SLH-DSA-SHAKE-256f`):** True 2-family PQ hedge (`PQ_SIG_FAMILY_COUNT = 2`; lattice + hash-based) preserves EUF-CMA + WNS if either breaks. | **KEM (`X-Wing`: `X25519` + `ML-KEM-768`):** Preserves confidentiality if either classical ECC or structured MLWE survives, **but** carries only one PQ algorithm (`PQ_KEM_FAMILY_COUNT = 1`, `HAS_UNSTRUCTURED_OR_NON_LATTICE_PQ = false`) — a break of `ML-KEM-768` under a quantum attacker leaves only classical `X25519`, which a CRQC also breaks.<br>**Sig (`RFC 10073`: `ML-DSA-65` + `Ed25519`):** Classical + single structured-lattice PQ hedge (`PQ_SIG_FAMILY_COUNT = 1`). | Choose `0x0102` (`production_v1_sovereign`) for long-term HNDL secrecy and dual-PQ signature assurance; reserve `0x0201` (`production_v1_compact`) for latency/wire-constrained IETF interop. |
| **2. One component private key is disclosed** | **Independent component custody:** Confidentiality (`CTAI-KEM-COMB-v1`) and unforgeability (`CTAI-SIG-COMB-v1`) remain intact whenever the undisclosed component key(s) stay secret (formally verified for `(k-1)` KEM and 1-of-2 sig compromise in [`ctai_envelope_v1.pv`](../formal/ctai_envelope_v1.pv)).<br>**Single-root-seed expansion:** Leaking one expanded component key without leaking `root_seed` does not expose sibling component keys because per-component expansion uses domain-separated `KMAC256(root_seed, ..., "CTAI-SEED-EXP-v1")`. | Same separation: disclosing `X25519` or `ML-KEM-768` (or `Ed25519` or `ML-DSA-65`) alone does not compromise the undisclosed sibling component, provided the common `root_seed` itself was not disclosed. | Isolate private key operations behind opaque handles (`ExpandedDecapsulationKey` / `PreparedSigningKey`) backed by `GuardedSecretBox<T>`, and avoid exporting raw component material. |
| **3. Common 64-byte root seed is disclosed** | **Total compromise of ALL derived KEM or signing components for that `(0x0102, key_epoch)` keypair.** Because `DecapsulationSeed` / `SigningSeed` deterministically expands every component from one 64-byte `root_seed` (`CTAI-SEED-EXP-v1`), disclosing `root_seed` collapses all three KEM legs (or both signature legs) simultaneously. | **Total compromise of ALL derived KEM or signing components for that `(0x0201, key_epoch)` keypair** (`X25519` + `ML-KEM-768`, or `Ed25519` + `ML-DSA-65`). | Store `root_seed` in `GuardedSecretBox<T>`, gate raw export behind `RawSeedExportAccess`, enforce short `key_epoch` rotation windows via 4-floor `CtqcKeyring`, and use Zero-MPC split custody (`SplitKemCustody` / `SplitSigCustody` with independent `ComponentSeed`s) when compromise across independent custodians must be survived. |
| **4. Randomness generation fails** | **Entropy outage:** `OsEntropy` / `WasmEntropy` fails closed (`EntropyFailure`) with zero weak fallback.<br>**Generator defect / fork:** `CtaiDrbg` XOR-combines two independent PRNGs (`Keccak1600-SpongePRNG` with `forget()` ⊕ `ChaCha20-FKE` reseeded via `SHA-512`), mixes `32 B` fresh OS entropy on every draw, and checks `current_fork_epoch()` + `MADV_WIPEONFORK`.<br>**Nonce reuse / VM snapshot:** `XChaCha20-SIV + RtC-384` is true Q1 MRAE — nonce repetition under the same key leaks only plaintext equality instead of suffering keystream/forgery collapse. Hedged `ML-DSA-87` + `SLH-DSA-256f` signing resists deterministic RNG bias. | Same `OsEntropy` fail-closed + `CtaiDrbg` dual-PRNG + fork detection. `AES-256-GCM-SIV + RtC-384` is true Q1 MRAE (resisting nonce-reuse collapse in Q1, though `POLYVAL` is Q1-scoped); hedged `ML-DSA-65` + deterministic `Ed25519` mitigate signing RNG degradation. | Keep `ctqc.prod.v1` strictly on `CtaiDrbg` (never `CtaiFastDrbg`), enable host **VMGenID** for snapshot divergence, and avoid non-MRAE suites (`0x0103`, `0x0114`, `0x0301`) anywhere VM snapshots or forks can occur. |
| **5. Endpoint remains compromised** | **Exposed:** All plaintexts processed on the host, all live key handles (`ExpandedDecapsulationKey`, `PreparedSigningKey`, `StreamSealer`/`StreamOpener`) in process memory, and all messages sealed/signed while compromised. Neither cryptographic hybrids nor `GuardedSecretBox<T>` defeat an attacker with ongoing privileged control over the live address space or kernel. | Same endpoint boundary — active host compromise exposes live plaintexts and resident handles regardless of suite strength. | **Still protectable:** (1) past-epoch traffic whose retired keys were cryptographically destroyed prior to compromise; (2) keys held in separate tenants/HSMs/split custody; (3) forensic accountability via external append-only audit logs and rapid `policy.min_key_epoch` floor advancement upon recovery. |

---

## 3. Operational Contracts Required of Deployments

### 3.1 Identity & PKI Provisioning

CTQC provides canonical key serialization and cryptographic binding, **not** a certificate authority, trust store, or key-discovery service. Production deployments **MUST**:

- Provision authentic recipient `EncapsulationKey<S>` and sender `VerifyingKey<S>` through a trusted control plane (e.g., pinned roots, mTLS directory, hardware-backed PKI, or signed transparency log).
- Bind deployment-level context (tenant ID, sender/recipient identifiers, protocol purpose, message type, sequence/timestamp metadata) into `ext_aad` on every operation so valid envelopes cannot be replayed across unrelated contexts.
- Treat `inspect_header` output strictly as **unauthenticated cleartext routing metadata** until `open_*` / `verify_*` succeeds.

### 3.2 Key-Epoch Lifecycle & Rotation

Every `DecapsulationSeed<S>`, `EncapsulationKey<S>`, `SigningSeed<S>`, and `VerifyingKey<S>` permanently embeds a `key_epoch: u32` inside `pk_bundle_dig` at key generation — a sender cannot rewrite or forge a higher epoch onto an older public key.

Recommended zero-downtime rotation lifecycle:

1. **Generate** epoch `E + 1` KEM/signing keypairs and publish their validated wire `EncapsulationKey` / `VerifyingKey`.
2. **Accept Both Epochs:** Receivers keep epoch `E` and `E + 1` decapsulation/verifying keys active with `policy.min_key_epoch = E`, routing by `inspect_header(env).key_epoch`.
3. **Switch Senders:** Senders begin sealing/signing exclusively with epoch `E + 1` keys.
4. **Advance Floor & Retire:** Once in-flight epoch `E` traffic drains, raise `policy.min_key_epoch = E + 1` everywhere and cryptographically destroy epoch `E` private seeds.
5. **Epoch Semantics Difference:** `0x01`, `0x03`, and `0x04` enforce strict `wire_epoch == key.key_epoch() >= policy.min_key_epoch`. `0x02 MultiRecip` writes `header.key_epoch = min_r(ek_r.key_epoch())` and enforces `header.key_epoch >= policy.min_key_epoch` and `recipient_sk.key_epoch() >= policy.min_key_epoch`, permitting mixed-epoch recipient lists whose minimum meets policy while binding each recipient's exact epoch inside `pk_bundle_dig_r` and `StE` `sorted_digs`.

### 3.3 Replay Protection

| Operation | Built-In Replay Defense | Required Application Control |
|---|---|---|
| `0x01 SingleRecip` | None (pure stateless function) | Include unique message ID / monotonic counter / expiry in `ext_aad` or payload and deduplicate envelopes across all receiver instances. |
| `0x02 MultiRecip` | None (pure stateless function) | Same as `0x01`; additionally require `StE` (`expected_sender_vk`) whenever authorized co-recipients are not mutually trusted. |
| `0x03 Signed` | None (pure stateless function) | Include domain/expiry/nonce in `ext_aad` or message and track consumed tokens/manifests at the application layer. |
| `0x04 StreamChunk` | Intra-stream sequential `chunk_seq`, `stream_id` binding, post-final rejection, and `finish()` truncation check | Deduplicate complete stream replays (replaying chunk 0 to a fresh `StreamOpener`) using `ext_aad` / transport session IDs; authenticate sender identity externally because `0x04` forbids `FLAG_ATTACHED_SIG`. |

### 3.4 Mandatory `0x04 StreamChunk` `finish()` Contract

`StreamOpener::open_chunk` authenticates each chunk sequentially as it arrives, which means an active attacker can drop all chunks after chunk `k` without triggering a per-chunk AEAD error. Applications **MUST**:

- Always invoke `opener.finish()` (or `ctai_stream_opener_finish` / `opener.finish()`) upon transport EOF.
- Reject or roll back any streamed transfer if `finish()` returns `StreamStateViolation` (meaning no authenticated `is_final == 1` chunk was observed).
- Enforce bounded `policy.max_stream_bytes` (default `1 GiB`) and `policy.max_envelope_bytes` (default `64 MiB`).

### 3.5 Per-SDK Memory Ownership & Secret Lifecycle Contract

CTQC minimizes secret exposure inside its Rust core, but managed runtimes (Python, JavaScript/WASM, Java JVM) and manual C callers each have distinct memory-copy and garbage-collection boundaries. Applications **MUST** understand which buffers CTQC wipes versus which copies belong to the host runtime:

| SDK / Runtime | Buffers CTQC Owns & Zeroizes | Copies Belonging to Caller / Host Runtime | Secret-Exporting Ops vs. Opaque Handles | Failure, Cancellation, Cleanup & Runtime Notes |
|---|---|---|---|---|
| **Rust Core** (`ctai-primitives`, `ctai-combiners`, `ctai-aead`, `ctai-envelope`) | All internal secret structs (`DecapsulationSeed`, `SigningSeed`, `ExpandedDecapsulationKey`, `PreparedSigningKey`, `AeadSession`, `StreamSealer`/`StreamOpener`, `CtaiDrbg`) implement `ZeroizeOnDrop`; decrypted plaintexts return `Zeroizing<Vec<u8>>`; `GuardedSecretBox<T>` isolates long-lived secrets in page-aligned `mmap`/`VirtualAlloc` memory bracketed by `PROT_NONE` guard pages with `mlock`/`VirtualLock`, `MADV_DONTDUMP`, and `MADV_WIPEONFORK`. | Caller-owned input slices (`&[u8]`) and any plaintext bytes moved or cloned out of `Zeroizing<Vec<u8>>`. | **Exports secret material:** `open*`, `open_chunk` (returned as `Zeroizing<Vec<u8>>`); raw 64 B seed export gated by `RawSeedExportAccess`.<br>**Opaque custody (preferred):** `ExpandedDecapsulationKey`, `PreparedSigningKey`, `StreamSealer`/`StreamOpener`, `SessionChannel` (v0.3). | Deterministic RAII `Drop` zeroizes secrets immediately on normal return, `Err(...)`, unwind, or async future drop/cancellation. |
| **C99 / C++17** (`ctai-ffi` / [`ctai.h`](../bindings/c/ctai.h)) | Every Rust-allocated `CtaiBuffer` is wiped across `[0..cap]` by `ctai_buffer_free(&buf)`; all opaque handles (`CtaiExpandedKemKey`, `CtaiPreparedSigKey`, `CtaiStreamSealer`, `CtaiStreamOpener`, `CtaiSession*`, `CtaiMerkle*`) wipe internal key material inside their `*_free` destructors. | Caller-provided `out_sk_seed[64]` (`ctai_*_keygen`), `*_into` caller `out_buf`, and any bytes copied out of `CtaiBuffer` before `ctai_buffer_free`. Caller **MUST** wipe these with `explicit_bzero` / `SecureZeroMemory`. | **Exports secret material:** `ctai_kem_keygen` / `ctai_sig_keygen` (`out_sk_seed[64]`), `ctai_open*` (`CtaiBuffer`), `*_open_*_into` (`out_buf`).<br>**Opaque custody (preferred):** expand seed once via `ctai_kem_key_expand*` / `ctai_sig_key_prepare`, then wipe caller seed buffer immediately. | No GC — deterministic manual `*_free`. On failure, `CtaiBuffer` outputs remain `{NULL, 0, 0}`, `*_open_*_into` wipes `out_buf[0..pt_len]` and sets `*out_written = 0`, size-probe errors (`CTAI_ERR_BUFFER_TOO_SMALL`) leave state unmutated, and panics are trapped (`CTAI_ERR_INTERNAL_PANIC`). |
| **Python 3.9+** (`ctqc`, [`bindings/python/`](../bindings/python/README.md)) | Native `CtaiBuffer` allocations are zeroized & freed immediately inside `buffer_to_bytes`; transient C staging buffers (`_WipeableCBuffer`) wipe in `finally`; `ExclusiveOutBuffer` (backing `*_into` streaming/session APIs) decrypts into an exclusive scratch buffer and copies into caller writable buffers **only after** AEAD authentication succeeds; `KemKeypair`/`SigKeypair` hold mutable `bytearray` seeds wiped by `with` / `close()` / `zeroize()`. | **Immutable Python `bytes`** returned by `open_envelope`, `multi_open`, `open_chunk`, etc. CPython immutable `bytes` cannot be safely zeroized in place and remain in heap memory until refcount zero / GC. Writable `bytearray` / `memoryview` targets passed to `*_into` belong to the caller after return and must be zeroed explicitly. | **Exports secret material:** `kem_keygen` / `sig_keygen` (mutable `bytearray` seed), `open_envelope` / `multi_open` / `open_chunk` (immutable `bytes`), `open_chunk_into` (caller buffer).<br>**Opaque custody (preferred):** `expand_kem_key` / `prepare_sig_key` / `SessionChannel` (v0.3) keep expanded keys in native Rust memory; close keypair immediately after expansion. | Always use `with` context managers for deterministic cleanup; `__del__` is a best-effort fallback only (not guaranteed at interpreter shutdown or across reference cycles). Exceptions wipe transient scratch in `finally` and leave handles unmutated on probe errors. |
| **JavaScript / TypeScript** (`ctai-wasm`, [`bindings/js/`](../bindings/js/README.md)) | WASM linear-memory buffers are zeroized via `ctai_wasm_dealloc_zeroize` / `ctai_wasm_free_buf`; reusable 64 KiB scratch memory is zeroized unconditionally via `ctai_wasm_scratch_zeroize` in `finally`; opaque handles (`ExpandedKemKey`, `PreparedSigKey`, `StreamSealer`, `StreamOpener`, `SessionChannel`, `MerkleBatch`) reside in ABA-proof generation-tagged WASM `SlabTable`s wiped on `close()`. | Returned JS `Uint8Array` seeds (`kemKeygen`/`sigKeygen`) and plaintexts (`open`/`multiOpen`/`openChunk`) are copied out of WASM linear memory onto the JS heap. Call `zeroize(u8)` / `keypair.zeroize()` when finished; JS engines/GC may still retain transient copies during compaction. | **Exports secret material:** `kemKeygen` / `sigKeygen` (`Uint8Array` `seed`), `open*` / `openChunk` (`Uint8Array`).<br>**Opaque custody (preferred):** `expandKemKey` / `prepareSigKey` / `SessionChannel` (v0.3) keep key material inside WASM handle tables; zeroize JS `seed` immediately after expansion. | Always call deterministic `close()` or Explicit Resource Management (`using` / `[Symbol.dispose]()`); `FinalizationRegistry` is best-effort GC fallback only. **WASM `memory.grow()` note:** when WebAssembly linear memory grows, the host VM may reallocate and copy the backing `ArrayBuffer` without zeroizing abandoned OS pages — pre-size WASM linear memory where possible, keep long-lived keys in opaque WASM handles, and avoid avoidable memory-growth bursts. |
| **Java 22–25 (FFM)** (`ai.crimsontide:ctqc`, [`bindings/java/`](../bindings/java/README.md)) | Native `CtaiBuffer` results are zeroized & freed via `ctai_buffer_free`; off-heap per-thread 64 KiB `ScratchArena` buffers and defensive batch/Merkle `Arena` snapshots are zeroized unconditionally in `try`/`finally`; opaque native handles (`ExpandedKemKey`, `PreparedSigKey`, `StreamSealer`, `StreamOpener`, `SessionChannel`, `MerkleBatch`) are synchronized with `StampedLock` and wiped in native `*_free`. | Returned JVM heap `byte[]` plaintexts (`open*`, `openChunk`) and `KemKeypair.seed()` / `SigKeypair.seed()`. Although `KemKeypair.close()` / `SigKeypair.close()` overwrites the backing `byte[]` via `Arrays.fill(..., (byte) 0)`, a compacting/generational JVM GC may relocate or copy `byte[]` before zeroization executes. | **Exports secret material:** `kemKeygen` / `sigKeygen` (`byte[]` seed), `open*` / `openChunk` (`byte[]`), `*Into` (writes caller `byte[]` only after off-heap AEAD authentication succeeds).<br>**Opaque custody (preferred):** `expandKemKey` / `prepareSigKey` / `SessionChannel` (v0.3) keep expanded keys off-heap in Rust memory; close keypair via `try`-with-resources immediately after expansion. | Always use `try`-with-resources (`AutoCloseable`); `CtaiCleaners.CLEANER` is a best-effort phantom-reachable fallback only (may never run on abrupt JVM exit). On failure, off-heap `ScratchArena` bytes are zeroized in `finally`, `ERR_BUFFER_TOO_SMALL` exposes `CtaiException.requiredLength()` without mutating state, and concurrent close/use is guarded by `StampedLock`. |

---

## 4. Verified Wire, Key, Memory & Latency Budgets

Measured on `x86_64-pc-windows-msvc` (`rustc 1.100.1 --release`, 16 logical cores, `portable-scalar` disabled; FrodoKEM-1344 and hybrid KEM combiners use multi-threaded fan-out unless `*_serial` APIs are selected; full percentile tables in [`docs/benchmarks-v0.3.md`](benchmarks-v0.3.md)):

| Metric (`1 KiB` Payload) | `0x0102` (`CTAI-Sovereign-Max-Frodo`) | `0x0201` (`CTAI-Interop-XWing`) |
|---|---:|---:|
| **`EncapsulationKey` (`ek`)** | `23,168 B` | `1,234 B` |
| **`VerifyingKey` (`vk`)** | `2,674 B` | `2,002 B` |
| **Unsigned `0x01 SingleRecip` Wire** | `24,488 B` (`23.91 KiB`) | `2,262 B` |
| **Signed `0x01 SingleRecip StE` Wire** | `79,001 B` (`77.15 KiB`) | `5,665 B` |
| **Unsigned `0x01` Seal (`mean / p50 / p99`)** | `2.28 / 2.22 / 3.16 ms` | `142.1 / 135.3 / 233.9 µs` |
| **Unsigned `0x01` Open Exp (`mean / p50 / p99`)** | `2.18 / 2.18 / 2.71 ms` *(Cached-A: `1.25 / 1.15 / 1.67 ms`)* | `71.3 / 65.8 / 97.3 µs` |
| **Signed `0x01 StE` Seal Prep (`mean / p50 / p99`)** | `17.67 / 14.42 / 39.71 ms` | `0.329 / 0.299 / 0.588 ms` |
| **Signed `0x01 StE` Open Exp (`mean / p50 / p99`)** | `4.90 / 4.74 / 6.02 ms` *(Cached-A: `3.96 / 3.75 / 6.15 ms`)* | `188.3 / 171.3 / 345.3 µs` |
| **`0x04 StreamChunk` (`1 KiB` Seal / Open mean)** | `6.65 / 6.37 µs` (`150k/s`) | `1.90 / 1.90 µs` (`528k/s`) |
| **Cached Key Handle Stack Footprint** | `ExpandedDecapsulationKey`: `376 B` · `PreparedSigningKey`: `120 B` *(+ heap component keys)* | `ExpandedDecapsulationKey`: `376 B` · `PreparedSigningKey`: `120 B` *(+ heap component keys)* |
| **Optional `Frodo1344MatrixACache`** | `3,612,672 B` (`~3.45 MiB` heap, opt-in) | Not applicable (`0 B`) |

> **Embedded / `no_std + alloc` Guidance:** Core crates compile cleanly for `thumbv7em-none-eabihf --no-default-features`, but target RAM budgets depend strongly on suite selection. Compact `0x0201` fits constrained targets far more readily than `0x0102`, and the optional `~3.45 MiB` `Frodo1344MatrixACache` is designed for server/desktop hosts rather than small microcontrollers.

---

## 5. External Third-Party Audit Scope & Pre-v1.0 Exit Criteria

### 5.1 Bounded Code & Cryptography Audit Surface

An independent third-party audit for the v1.0 Production Profile covers **only** the bounded surface enumerated in [`docs/release-inventory-v1.md`](release-inventory-v1.md) ([JSON](release-inventory-v1.json)):

1. **Core Primitives (`crates/ctai-primitives` — `0x0102` & `0x0201` paths):** `suite.rs` (`AuditedV1Suite`, `MinimumPolicy::production_v1_*`, and audit capability tokens), `kem/frodokem.rs`, `sig/slh_dsa_fast.rs`, `sig/fault_guard.rs` (`verify_after_sign`, `verify_twice_hardened`, `FaultCircuitBreaker`, `FaultHardenedDualExec`), `sig/ml_dsa.rs` (fixed-hedged dual-exec & key-integrity digests), `kem/dh_kem.rs` (including `x448 0.14.0-pre.12` and `X-Wing` raw `X25519`), `hash.rs` (`Kmac256Hasher` + `libcrux-sha3` zeroization remediation), `drbg.rs` (`CtaiDrbg` only — `CtaiFastDrbg` is isolated to `v0.3-track`), `hw_guard.rs` (`GuardedSecretBox<T>` page-isolated memory + complete `DitGuard::enter()` coverage with documented AArch64 `PSTATE.DIT` / x86-64 Ring-0 `DOITM` boundaries), and the `0x0102`-reachable portions of `simd_accel.rs` (`#[allow(unsafe_code)]`).
2. **Combiners (`crates/ctai-combiners`):** `CTAI-KEM-COMB-v1`, `X-Wing` (`draft-connolly-cfrg-xwing-kem`), `CTAI-SIG-COMB-v1`, `RFC 10073` (`ML-DSA-65 + Ed25519`), `PreparedSigningKey` `SHA3-256` DRAM integrity checks, `split_custody.rs` (`SplitKemCustody`, `SplitSigCustody`, `IndependentComponentKeygen`), key validation, and verify-after-sign.
3. **AEAD (`crates/ctai-aead`):** `session.rs` (`AeadSession<S>` — called by `single.rs`, `multi.rs`, and `stream.rs` on every v1.0 operation), `xchacha_siv.rs` (`XChaCha20-SIV`), `rtc_cmt4.rs` (`Bellare–Hoang §7 RtC-384`), `aes-gcm-siv 0.12.1` composition + `blind_tag_on_p_mismatch`, and branchless `unwrap_dek_ct`.
4. **Envelope & Application Layer (`crates/ctai-envelope` — `0x01`–`0x04` only):** `wire.rs`, `single.rs`, `multi.rs`, `signed.rs` (incl. `verify_signed_envelope_fault_hardened`), `stream.rs` (incl. linear `VerifiedStreamReceipt`), `context.rs` (`CTAI-CTX-v1`), `object_api.rs` (Authenticated vs. Anonymous object APIs & `CTAI-RCPT-v1` receipts), `atomic_stream.rs` (`AtomicStreamOpener`, `BoundedMemorySink`, `AtomicFileSink`), `keyring.rs` (`CtqcKeyring`), and `replay.rs` (`TransactionalReplayStore`, `DurableFileReplayStore`).
5. **Language Bindings & Memory Safety (`crates/ctai-ffi`, `crates/ctai-wasm`, `bindings/{c,python,js,java}`):** Code-enforced `PRODUCTION_V1_*` presets, `CtaiDrbg` routing for `0x01`–`0x04`, M2 `CTAI-CTX-v1` / authenticated object / `CTAI-RCPT-v1` receipt / `AtomicStreamOpener` / `verifySignedFaultHardened` wrappers (`ci/test_cross_lang_m2_conformance.py`), pointer disjointness, aggregate batch caps (`256 MiB`), buffer zeroization (`[0..cap]`), per-SDK memory ownership (§3.5), and panic isolation.

### 5.2 Concrete Pre-v1.0 Release Exit Criteria

Before removing the `alpha` label and tagging `v1.0.0` for this profile, **all** of the following gates must be closed:

- [x] **Formal Symbolic Proofs (`ProVerif 2.05`):** `formal/ctai_envelope_v1.pv` (`16/16` security queries) and `formal/ctai_envelope_v1_sanity.pv` (`7/7` non-vacuity checks) pass with `0` warnings/errors (re-run on final `v1.0.0` tag).
- [x] **Gate 3 Disassembly & Pure-Scalar Verification:** `0` owned / `0` unaudited divisions and `0` hardware crypto SIMD instructions in `portable-scalar` + RustCrypto `soft` release builds.
- [x] **Gate 4 Local `dudect` Timing Regression Suite:** `17/17` classes PASS (`max |t| = 2.240 < 4.5` on `942a4f8`; empirical regression test on tested host/builds).
- [x] **Gate 5 Valgrind TIMECOP (Linux Docker):** Both default and `portable-scalar` builds pass Stage 1 (`0 errors from 0 contexts`) and Stage 2 + `--mode=taint-all` (`0` unclassified findings, zero CTQC secret-dependent branches or secret-indexed memory accesses).
- [x] **Differential Backend Equivalence & Fuzz Infrastructure:** 21 locked `SHA3-512` golden digests match bit-for-bit across default SIMD/multi-core and `portable-scalar` + `soft`; `fuzz_regression_suite` passes in CI and standalone `fuzz/` targets compile and run.
- [ ] **Upstream `libcrux-sha3` Sponge & SIMD Zeroization:** Close the `Shake256Xof` / `CShake256` and AVX2/NEON batched sponge stack zeroization gap tracked in [`docs/tier2-audit-checklist.md`](tier2-audit-checklist.md).
- [ ] **Gate 2 (`Miri` + `Kani`) & Gate 5 Symbolic CT (`BINSEC/Rel` + `BINSEC/Haunted`):** Complete Linux nightly/CI runs over the v1.0 crate surface.
- [ ] **Sustained Coverage-Guided Fuzzing:** Execute extended `cargo-fuzz` / `libFuzzer` campaigns on `fuzz_envelope_parse` and `fuzz_keys_and_tlv` with zero crashes or panics.
- [ ] **Independent Third-Party Cryptographic & Implementation Audit:** Publish the external audit report covering §5.1 with all Critical and High findings remediated and verified.
