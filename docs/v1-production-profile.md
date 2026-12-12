# CTQC v1.0 Production Profile

> **Status:** Proposed Narrow Audit-First Release Profile (Pre-v1.0)
> **Parent Spec:** [`SPEC.md`](../SPEC.md) · **Release Inventory:** [`docs/release-inventory-v1.md`](release-inventory-v1.md) ([JSON](release-inventory-v1.json)) · **Audit Tracker:** [`docs/tier2-audit-checklist.md`](tier2-audit-checklist.md) · **Formal Models:** [`formal/README.md`](../formal/README.md) · **Benchmarks:** [`docs/benchmarks-v0.3.md`](benchmarks-v0.3.md)

## In Plain English

To make CTQC practical to audit thoroughly before `v1.0.0`, this document defines one strict, code-enforced production subset called **`ctqc.prod.v1`**:
- **Four core envelope workflows:** single-recipient messages (`0x01`), group broadcasts (`0x02`), standalone signatures (`0x03`), and streaming encryption (`0x04`) — including canonical context binding, authenticated objects, third-party receipts, and atomic complete-stream opening.
- **Two cryptographic suites:** **Sovereign (`0x0102`)** for maximum long-term protection and **Compact (`0x0201`)** for fast, small messages.
- **Full 5-language support:** Rust, C/C++, Python, JavaScript/TypeScript, and Java (both Java 17/21 LTS JNI and Java 22–25 Panama FFM).
- **Hard code boundaries:** `PRODUCTION_V1_*` policies reject experimental protocols (`0x05`, `0x07`, `0x08`), non-v1 suites (`0x0101`, `0x0103`, `0x0112`–`0x0114`, `0x0301`), and buffered `CtaiFastDrbg` with `PolicyViolation`.

---

## 1. Scope Lock: In-Scope v1.0 vs. v0.3 High-Frequency / Opt-In Track

### 1.1 In-Scope for v1.0 Production

| Dimension | v1.0 Production Profile (`ctqc.prod.v1`) |
|---|---|
| **Wire Format** | Frozen `CTAI-PQ-ENV v1` canonical binary framing (strict TLV parsing, zero trailing inner or outer bytes). |
| **Envelope Operations** | `0x01 SingleRecip` (signed `StE`, unsigned, Authenticated Objects & `CTAI-RCPT-v1` receipts), `0x02 MultiRecip` (`RoutingHint` & CT `Anonymous`), `0x03 Signed` (attached, detached, fault-hardened verify), `0x04 StreamChunk` (streaming & `AtomicStreamOpener`). |
| **Suite `0x0102` (Sovereign)** | `X448` + `ML-KEM-1024` + `FrodoKEM-1344-SHAKE`; `ML-DSA-87` + `SLH-DSA-SHAKE-256f`; `XChaCha20-SIV` + `RtC-384` (Category 5, MRAE, 384-bit `CMT-4`, SW-CT design). |
| **Suite `0x0201` (Compact)** | `X-Wing` (`ML-KEM-768` + `X25519`); `RFC 10073` (`ML-DSA-65` + `Ed25519`); `AES-256-GCM-SIV` + `RtC-384` (Category 3, MRAE, 384-bit `CMT-4`, compact keys & wire). |
| **Language & ABI Parity** | Full `ctqc.prod.v1` parity across Rust, C99/C++17 (`ctai-ffi`), Python 3.9+ (`ctqc`), JS/TS (`ctai-wasm`), and Java JEP 238 MR-JAR (Java 17/21 LTS JNI + Java 22–25 Panama FFM). |
| **Policy & RNG Enforcement** | Code-enforced `PRODUCTION_V1_*` allowlists (`V1ProfileSuite`, private `suite_allowlist`), compile-time `ExperimentalSuiteAccess`/`RawSeedExportAccess`, mandatory `key_epoch` floors, symmetric `StE` checks, and per-draw `CtaiDrbg` everywhere in `ctqc.prod.v1`. |

*Suite accounting & conformance note:* `0x0102` sets `PQ_KEM_FAMILY_COUNT = 1` and `HAS_UNSTRUCTURED_OR_NON_LATTICE_PQ = true` (structured + unstructured LWE are counted as one PQ family). All 5 SDKs share cached `ExpandedKemKey`/`PreparedSigKey` handles, `inspect_header`, `CTAI-CTX-v1`, Authenticated Objects, recipient-bound `CTAI-RCPT-v1` receipts, `AtomicStreamOpener`, and `verifySignedFaultHardened`, continuously verified by `ci/test_cross_lang_m2_conformance.py`, `jar --validate`, and Linux Java 17 JNI `java -Xcheck:jni`.

### 1.2 Explicitly Outside Initial v1.0 Audit Scope (v0.3 High-Frequency / Opt-In Track)

The following protocols and suites remain available under the **v0.3 high-frequency / opt-in track** and are **excluded** from the initial v1.0 production certification scope:

| Excluded Item | Enforcement & Reason for Exclusion from Initial v1.0 Audit |
|---|---|
| **`0x05 SessionChannel`** | Stateful 1-RTT PQ KEM session channel with directional key-phase ratchets and async PQ PCS rekey. Supported on Rust/C/Python/JS-WASM/Java 22–25 FFM (ProVerif `20/20 + 9/9` for `0x0102`), but deferred to a dedicated post-v1.0 session audit. |
| **`0x07 MerkleBatchSigned`** | Blinded RFC 9162 Merkle-batched Dual-PQC signatures. Supported on Rust/C/Python/JS-WASM/Java 22–25 FFM, but outside ProVerif scope and deferred from initial v1.0 audit. |
| **`0x0112`, `0x0113`, `0x0114`** | Additive `v0.3` `TurboSHAKE256` / `XChaCha20-TurboSIV` / `AEGIS-256` (`RFC 10032`) suites (`0x0114` is non-MRAE behind `sovereign_stream_hft`). Outside ProVerif scope; deferred to keep the first audit compact. |
| **`0x0101` & `0x0103` (`HQC-256`)** | Pre-standard `hqc-kem 0.1.0-rc.0` (NIST IR 8545 -> future **FIPS 207**). Blocked until upstream decapsulation sampler leaks (`pke.rs:147-150`, `sampling.rs:78-83,135-154`) are fixed and final FIPS 207 (`0x0111`/`0x0115`) lands. |
| **`0x08 SeekableArchive` & M5 Frontier** | Opt-in Rust frontier surfaces (`0x08 SeekableArchive` with `48 B` symmetric manifest MAC, branchless `PADMÉ`, Decoy `0x02`, `FlightDeck`, Sandwich `BUFF`, `CTAI-KEM-COMB-v2`). Rejected under `production_v1_*` with zero wire changes to `0x01`–`0x04`. |
| **`0x0301` (`CNSA-2.0-Strict`) & `0x0F01`** | `0x0301` is opt-in CNSA 2.0 algorithm alignment (non-MRAE/non-CMT-4 `AES-256-GCM`, `0x02` forbidden; distinct from FIPS 140-3); `0x0F01` (`legacy-mceliece-hybrid-only`) is a feature-gated stub. Neither belongs in core MRAE v1.0. |

### 1.3 Code-Enforced `ctqc.prod.v1` Allowlist & Explicit Audit Tokens

The `ctqc.prod.v1` scope lock is enforced in **code**, not only in documentation, so production deployments cannot silently accept v0.3 protocols (`0x05`/`0x07`), frontier surfaces (`0x08`), v0.3 Turbo/AEGIS suites (`0x0112`–`0x0114`), pre-standard `HQC-256` (`0x0101`/`0x0103`), or opt-in `0x0301`/`0x0F01`:

- **Compile-Time Boundary (`V1ProfileSuite`, Rust):** Sealed marker trait implemented **exclusively** for `CtaiSovereignMaxFrodo` (`0x0102`) and `CtaiInteropXWing` (`0x0201`), allowing Rust applications to reject non-v1.0 suites at compile time without implying completed third-party audit.
- **Runtime Policy Allowlists (All 5 Languages):**

| Allowlist Preset | Permitted Suites | Permitted Ops | Rust | C99 (`ctai.h`) | Python (`ctqc`) | JS / TS (`ctai-wasm`) | Java MR-JAR (17 JNI & 22–25 FFM) |
|---|---|---|---|---|---|---|---|
| **Sovereign v1.0** | `0x0102` only | `0x01`–`0x04` | `MinimumPolicy::production_v1_sovereign(min_epoch)` | `CTAI_POLICY_PRODUCTION_V1_SOVEREIGN` | `Policy.production_v1_sovereign(min_epoch)` | `Policy.PRODUCTION_V1_SOVEREIGN` | `Policy.PRODUCTION_V1_SOVEREIGN` / `PRODUCTION_V1_DEFAULT` |
| **Compact v1.0** | `0x0201` only | `0x01`–`0x04` | `MinimumPolicy::production_v1_compact(min_epoch)` | `CTAI_POLICY_PRODUCTION_V1_COMPACT` | `Policy.production_v1_compact(min_epoch)` | `Policy.PRODUCTION_V1_COMPACT` | `Policy.PRODUCTION_V1_COMPACT` |
| **Any v1.0** | `{0x0102, 0x0201}` | `0x01`–`0x04` | `MinimumPolicy::production_v1_any(min_epoch)` | `CTAI_POLICY_PRODUCTION_V1_ANY` | `Policy.production_v1_any(min_epoch)` | `Policy.PRODUCTION_V1_ANY` | `Policy.PRODUCTION_V1_ANY` |

  `MinimumPolicy::suite_allowlist` is a **private field** (readable via `suite_allowlist()` / `is_production_v1_only()` and preserved by all `with_*` builders, so callers cannot widen a `production_v1_*` policy via struct update syntax). All three presets reject every non-v1.0 suite (`0x0101`, `0x0103`, `0x0112`, `0x0113`, `0x0114`, `0x0301`, `0x0F01`) **and** reject `0x05 SessionChannel`, `0x07 MerkleBatchSigned`, and `0x08 SeekableArchive` with `PolicyViolation` (`CTAI_ERR_POLICY_VIOLATION`). For ergonomic production defaults, Python also provides `ProductionV1Client`, JS/TS provides `createProductionV1Client`, and Java provides `Policy.PRODUCTION_V1_DEFAULT` alongside `CtqcRuntimeInfo` capability checks (`supportsProductionV1()`, `supportsSessionChannel()`, `supportsMerkleBatch()`, `supportsParallelBatch()`).
- **Compile-Time Enforced Capability Tokens (Rust Boundary):**
  - `ExperimentalSuiteAccess`: required at **compile time** by **all 5 non-v1 `MinimumPolicy` constructors** (`sovereign_max`, `sovereign_max_non_lattice`, `interop_xwing`, `sovereign_stream_hft`, `cnsa2_strict_opt_in`) so non-v1 policy construction is grep-auditable and blockable via `clippy::disallowed_methods` on `ExperimentalSuiteAccess::acknowledge_non_v1_profile`.
  - `RawSeedExportAccess`: required at **compile time** by `DecapsulationSeed::export_raw_seed` and `SigningSeed::export_raw_seed`, steering callers toward opaque `ExpandedDecapsulationKey` / `PreparedSigningKey` handles and opt-in `GuardedSecretBox<T: ZeroValidSecret>` application custody (blockable via `clippy::disallowed_methods` on `RawSeedExportAccess::acknowledge_cleartext_secret_export`).
  - `ArchiveReadCapability`: explicit read-only capability token gating decryption/verification of retired or archive envelopes (`archive_open_floor` in `CtqcKeyring`) without enabling fresh sealing under retired epochs/suites.
- **Randomness Isolation (`CtaiDrbg` vs. `CtaiFastDrbg` vs. `CnsaCtrDrbgRng`):**
  - In Rust, the `CtaiRng::IS_PER_DRAW_PREDICTION_RESISTANT` associated constant (default `false`; `true` on `CtaiDrbg` and `CnsaCtrDrbgRng`, `false` on `CtaiFastDrbg`) is checked on every `ctqc.prod.v1` sealing/signing/streaming entrypoint (`0x01`–`0x04`): passing `CtaiFastDrbg` (or any custom RNG without per-draw prediction resistance) under `MinimumPolicy::production_v1_*` is **rejected fail-closed with `CtaiError::PolicyViolation`**.
  - Across `ctai-ffi` and `ctai-wasm`, every `ctqc.prod.v1` operation (`0x01`–`0x04` over `0x0102`/`0x0201`) routes through **`CtaiDrbg` (per-draw dual-PRNG)**, while **`CtaiFastDrbg` (4 KiB buffered dual-PRNG)** is restricted to `v0.3-track` (`0x05`, `0x07`, `0x0112`–`0x0114`).
  - **Honest `0x0301` RNG Disclosure:** On opt-in `0x0301 CNSA-2.0-Strict`, Rust callers supply NIST SP 800-90A `CnsaCtrDrbg` / `CnsaCtrDrbgRng<E>` directly; `ctai-ffi` (`THREAD_V1_DRBG` / `THREAD_FAST_DRBG`) and `ctai-wasm` (`WASM_V1_DRBG` / `WASM_FAST_DRBG`) currently route `0x0301` keygen and `0x01`/`0x03`/`0x04` through `CtaiDrbg` and `0x05`/`0x07` through `CtaiFastDrbg`. See [`docs/release-inventory-v1.md`](release-inventory-v1.md) for the machine-verified crate, RNG, and entrypoint map.

### 1.4 Misuse-Resistant Application Layer, Atomic Streams & Fault-Hardened Verify inside `ctqc.prod.v1`

Milestone M2 adds higher-level misuse-resistant APIs directly inside `ctqc.prod.v1` with **zero wire-format changes** to `CTAI-PQ-ENV v1` (`0x01`–`0x04`) and **unchanged protocol semantics** in [`formal/ctai_envelope_v1.pv`](../formal/ctai_envelope_v1.pv) (`SHA-256 0a279d4d36186cdb814149ac10a503573065b2e336f15ef9aef66434e4c7aaae`):

- **Canonical Context & Mandatory-Sender Authenticated Objects (All 5 Languages):** `ExpectedContext` (`CTAI-CTX-v1`, schemas `STANDARD_OBJECT_V1`, `STANDARD_RPC_V1`, `CUSTOM`) binds required application context into `ext_aad` deterministically regardless of map order, enforcing strict canonical **8-byte big-endian `i64`** wire values for `expires_at_unix` and `not_before_unix` (with FFI/WASM encoders normalizing ASCII-decimal `i64` inputs to canonical 8-byte BE before encoding). Distinct `seal_authenticated_object_prepared` / `open_authenticated_object_expanded` / `open_authenticated_object_expanded_with_receipt` entrypoints unconditionally enforce attached `StE` sender signatures (rejecting unsigned `0x01` downgrades with `PolicyViolation` even when `policy.require_sender_signature == false`) and reject non-canonical raw AAD (`MalformedHeader`). **`verify_ste_receipt`** (12-argument C ABI `ctai_verify_ste_receipt` and matching `expected_recipient_pk` / `expected_recipient_ek` / `expectedRecipientEk` signatures across all 5 languages) verifies Malone-Lee `CTAI-RCPT-v1` non-repudiation receipts against **both** the sender's public `VerifyingKey` and the expected recipient's public `EncapsulationKey` (requiring zero recipient private key material).
- **Atomic Complete-Stream Opener (All 5 Languages + Rust `AtomicFileSink`):** `AtomicStreamOpener` (backed by chunked `BoundedMemorySink` storing exact-sized `Zeroizing<Vec<u8>>` slabs across Rust/C99/Python/JS-WASM/Java with `max_output_bytes > 256 MiB` rejected fail-closed as `INVALID_ARGUMENT`, and optionally crash-safe `AtomicFileSink` in Rust `std`) stages authenticated `0x04` chunks without releasing plaintext until `finish_and_commit()` verifies the terminal `is_final == 1` chunk via linear `VerifiedStreamReceipt` — zeroizing memory or unlinking temporary files on truncation, tampering, or drop. Because `0x04 StreamChunk` provides complete-stream integrity rather than asymmetric sender identity, JS/WASM `openAtomicStreamExpanded` (matching Rust/C/Python/Java) explicitly rejects `requireSenderSignature: true` with `PolicyViolation`.
- **Fault-Hardened Verification & Signing Defenses (All 5 Languages + Rust Core):** `verify_signed_envelope_fault_hardened` (`ctai_verify_fault_hardened` / `verify_signed_fault_hardened` / `verifySignedFaultHardened`) executes complementary-token double verification (`verify_twice_hardened`) on `0x03 Signed` containers; Rust core additionally provides fixed-hedged-nonce `ML-DSA` dual execution, `PreparedSigningKey` `SHA3-256` DRAM integrity digests, and a latching `FaultCircuitBreaker`.
- **Rust Operational Lifecycle & Zero-MPC Split Custody:** `CtqcKeyring` (4-floor epoch separation + capability-gated archive reads + quarantine/destruction tombstones + zero-leakage telemetry), `TransactionalReplayStore` / `DurableFileReplayStore` (authenticate-before-claim **WAL v3 (`CTAI-RPL-W3`)** with embedded dual-slot A/B 128-byte checksummed commit superblock at `bytes 0..256`, hash-chained `TX03..CMT3` frames with authenticated `frame_hdr_hash`, fail-closed `CorruptWal` without modifying damaged files, exclusive lifetime OS lock on a sibling `.lock` file, Unix parent-directory `sync_all()`, and atomic compaction — committing replay records only, not external DB mutations), and Zero-MPC `SplitKemCustody` / `SplitSigCustody` (independent per-component `ComponentSeed` custody eliminating single-root-seed SPOF).
- **Continuous Cross-Language Conformance:** Verified in per-PR CI via `ci/test_cross_lang_m2_conformance.py` covering positive wire parity and identical negative rejections across Python, Node.js WASM, and Java 22–25 FFM, alongside Linux Java 17 JNI tests (`CtqcJniTest` under `java -Xcheck:jni`) and JEP 238 Multi-Release JAR validation (`jar --validate`) for both `0x0102` and `0x0201`.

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
3. **Signatures Are Opt-In Unless Enforced:** Low-level `seal`/`open` APIs allow `require_sender_signature = false` so anonymous sealed boxes remain possible. Applications requiring sender authentication **MUST** use Authenticated Object APIs, set `require_sender_signature = true`, or pass `Some(&expected_sender_vk)` (enforced symmetrically: `expected_sender_vk.is_some() == has_sig`).
4. **Signing Fault Boundary:** Public verify-after-sign cannot detect valid-but-leaking `ML-DSA` rejection-bound faults ($r_0, c\mathbf{t}_0$) or multi-fault branch skips/post-check buffer corruption; environments facing active physical fault adversaries require hardware isolation/HSM protection (optionally combined with `FaultHardenedDualExec`).
5. **Q1 vs. Q2 Scope:** Offline envelope decryption and classical/non-superposition online queries operate in Q1. `AES-256-GCM-SIV` (`0x0201`) uses algebraic `POLYVAL` and is not claimed to resist hypothetical Q2 quantum-superposition fixed-nonce queries.

### 2.3 Shared-Failure Analysis (`0x0102` vs. `0x0201`)

Hybrid cryptography only eliminates single points of failure along axes that are truly independent. The table below summarizes what holds and what breaks across five realistic failure classes:

| Failure Class | Residual Protection on `0x0102` (Sovereign) | Residual Protection on `0x0201` (Compact) | Required Engineering Controls |
|---|---|---|---|
| **1. One algorithm suffers a cryptanalytic break** | KEM (`X448` + `ML-KEM-1024` + unstructured `FrodoKEM-1344`) survives if >= 1 leg holds; Sig (`ML-DSA-87` + hash `SLH-DSA-256f`) is a true 2-family PQ hedge. | KEM (`X-Wing`) and Sig (`RFC 10073`) pair classical ECC + 1 structured lattice (`PQ_KEM_FAMILY_COUNT = 1`); breaking MLWE leaves only classical ECC vs. a CRQC. | Use `0x0102` (`production_v1_sovereign`) for long-term HNDL secrecy; reserve `0x0201` (`production_v1_compact`) for compact/fast interop. |
| **2. One component private key leaks** | Secrecy and unforgeability hold if sibling legs stay secret (ProVerif-verified); per-leg `KMAC256` expansion isolates sibling keys when `root_seed` stays secret. | Same separation: disclosing one expanded leg (`X25519`/`ML-KEM-768` or `Ed25519`/`ML-DSA-65`) does not expose its sibling if `root_seed` stays secret. | Keep keys in opaque handles (`ExpandedDecapsulationKey`/`PreparedSigningKey`), custody raw seeds in `GuardedSecretBox<[u8; 64]>`, and avoid raw exports. |
| **3. Common 64-byte root seed leaks** | **Total compromise** of all KEM (or signing) legs for that `(0x0102, key_epoch)` keypair, because all legs derive from one `root_seed`. | **Total compromise** of all KEM (or signing) legs for that `(0x0201, key_epoch)` keypair. | Custody raw seeds in `GuardedSecretBox` (`try_new_with`/`try_from_mut`), gate exports with `RawSeedExportAccess`, rotate `key_epoch`, or use Zero-MPC split custody. |
| **4. Randomness generation fails** | `OsEntropy` fails closed (`EntropyFailure`); `CtaiDrbg` XORs two independent PRNGs + per-draw `32 B` entropy + fork guard; `XChaCha20-SIV` is true Q1 MRAE; hedged dual-PQ signing. | Same `OsEntropy` fail-closed + `CtaiDrbg` + fork guard; `AES-256-GCM-SIV` is Q1 MRAE (Q1-scoped `POLYVAL`); hedged `ML-DSA-65` + deterministic `Ed25519`. | Keep `ctqc.prod.v1` on `CtaiDrbg` (never `CtaiFastDrbg`), enable host **VMGenID**, and avoid non-MRAE suites across VM snapshots/forks. |
| **5. Endpoint remains compromised** | **Exposed:** live plaintexts, resident key handles, and messages sealed/signed while compromised. Neither hybrids nor `GuardedSecretBox` defeat live kernel/address-space control. | Same endpoint boundary — active host compromise exposes live plaintexts and resident handles regardless of suite strength. | Destroy retired epoch keys promptly, isolate separate tenants via HSMs/split custody, keep external audit logs, and raise `min_key_epoch` after recovery. |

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

- Always invoke `opener.finish()` (or `ctai_stream_opener_finish`) upon transport EOF, or use `AtomicStreamOpener` so no plaintext is released before `is_final == 1` authenticates.
- Reject or roll back any streamed transfer if `finish()` returns `StreamStateViolation` (meaning no authenticated `is_final == 1` chunk was observed).
- Enforce bounded `policy.max_stream_bytes` (default `1 GiB`) and `policy.max_envelope_bytes` (default `64 MiB`).

### 3.5 Per-SDK Memory Ownership & Secret Lifecycle Contract

CTQC minimizes secret exposure inside its Rust core, but managed runtimes (Python, JavaScript/WASM, Java JVM) and manual C callers each have distinct memory-copy and garbage-collection boundaries:

| SDK / Runtime | Buffers CTQC Owns & Zeroizes | Copies Owned by Caller / Host Runtime | Preferred Opaque Custody | Cleanup & Runtime Boundary |
|---|---|---|---|---|
| **Rust Core** | Internal `#![no_std]` `ZeroizeOnDrop`/`Zeroizing` structs (`DecapsulationSeed`, `ExpandedDecapsulationKey`, `PreparedSigningKey`, `AeadSession`, `CtaiDrbg`) + `Zeroizing<Vec<u8>>` plaintexts. | Input slices (`&[u8]`) and bytes moved/cloned out of `Zeroizing<Vec<u8>>`. | `ExpandedDecapsulationKey`, `PreparedSigningKey`, `StreamSealer`/`Opener`; opt-in `std` `GuardedSecretBox<T>` for raw seeds. | Deterministic RAII `Drop` on return, `Err`, unwind, or async drop; `GuardedSecretBox<T>` enforces checked `try_as_ref()`/`try_as_mut()`. |
| **C99 / C++17** (`ctai-ffi`) | `CtaiBuffer` wiped `[0..cap]` by `ctai_buffer_free`; opaque handles (`CtaiExpandedKemKey`, `CtaiPreparedSigKey`, streams) wiped in `*_free`. | Caller `out_sk_seed[64]`, `*_into` `out_buf`, and bytes copied from `CtaiBuffer` — wipe via `explicit_bzero`/`SecureZeroMemory`. | Expand seed once (`ctai_kem_key_expand*` / `ctai_sig_key_prepare`), then wipe caller seed immediately. | Deterministic manual `*_free`; failures zero `out_buf` and trap panics (`CTAI_ERR_INTERNAL_PANIC`). |
| **Python 3.9+** (`ctqc`) | Native `CtaiBuffer` wiped/freed immediately; `_WipeableCBuffer` & `ExclusiveOutBuffer` wiped in `finally`; `KemKeypair`/`SigKeypair` `bytearray` seeds wiped on `with`/`close()`. | Immutable CPython `bytes` returned by `open*` (cannot be zeroed in place until GC); caller `bytearray`/`memoryview` targets after `*_into`. | `expand_kem_key` / `prepare_sig_key` / `ProductionV1Client`; close keypair right after expansion. | Always use `with` context managers (`__del__` is best-effort only); exceptions wipe transient scratch in `finally`. |
| **JS / TS** (`ctai-wasm`) | WASM linear memory (`ctai_wasm_dealloc_zeroize`), `64 KiB` scratch (wiped in `finally`), and ABA-proof WASM handle slabs wiped on `close()`. | Returned JS `Uint8Array` seeds and plaintexts; call `zeroize(u8)` / `kp.zeroize()` (JS GC may still copy during compaction). | `expandKemKey` / `prepareSigKey` / `createProductionV1Client`; zeroize JS `seed` immediately after expansion. | Always call `close()` or `using`; pre-size linear memory (`--initial-memory`) to minimize `memory.grow()` detached-page copies. |
| **Java MR-JAR** (17 JNI & 22–25 FFM) | Native `CtaiBuffer` wiped via `ctai_buffer_free`; FFM `64 KiB` `ScratchArena` & JNI C99 staging buffers wiped in `finally` (incl. JNI `keygen_common` `jseed` scrub on alloc failure); handles wiped in `*_free`. | JVM heap `byte[]` plaintexts and keypair seeds (`Arrays.fill(..., 0)` on `close()`, though compacting JVM GC may copy arrays earlier). | `expandKemKey` / `prepareSigKey`; close keypair in `try`-with-resources right after expansion. | Always use `try`-with-resources (`Cleaner` is best-effort only); FFM `critical(false)` restricted to `ctai_version`/`ctai_status_message`. |

*Opt-in Rust `GuardedSecretBox<T: ZeroValidSecret>` (`feature = "std"`):* Distinct from internal `#![no_std]` `ZeroizeOnDrop` buffers in `ExpandedDecapsulationKey`/`PreparedSigningKey`, `GuardedSecretBox<T>` isolates caller-chosen secret arrays in page-aligned `mmap`/`VirtualAlloc` memory bracketed by `PROT_NONE`/`PAGE_NOACCESS` guard pages with a 16 B canary, `mlock`/`VirtualLock`, `MADV_DONTDUMP`/`MADV_WIPEONFORK`, and volatile full-page drop wipe. It zeroizes constructor temporaries on success and error, provides in-place `try_new_with` and source-scrubbing `try_from_mut`, and removes unchecked `Deref`/`DerefMut` so every access flows through checked `try_as_ref()`/`try_as_mut()` (enforcing canary + `fork_epoch` validation).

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
| **Cached Key Handle Stack Footprint** | `ExpandedDecapsulationKey`: `376 B` · `PreparedSigningKey`: `176–184 B` | `ExpandedDecapsulationKey`: `376 B` · `PreparedSigningKey`: `176–184 B` |
| **Optional `Frodo1344MatrixACache`** | `3,612,672 B` (`~3.45 MiB` heap, opt-in) | Not applicable (`0 B`) |

> **Embedded / `no_std + alloc` Guidance:** Core crates compile cleanly for `thumbv7em-none-eabihf --no-default-features`, but target RAM budgets depend strongly on suite selection. Compact `0x0201` fits constrained targets far more readily than `0x0102`, and the optional `~3.45 MiB` `Frodo1344MatrixACache` is designed for server/desktop hosts rather than small microcontrollers.

---

## 5. External Third-Party Audit Scope & Pre-v1.0 Exit Criteria

### 5.1 Bounded Code & Cryptography Audit Surface

An independent third-party audit for the v1.0 Production Profile covers **only** the bounded surface enumerated in [`docs/release-inventory-v1.md`](release-inventory-v1.md) ([JSON](release-inventory-v1.json)):

1. **Core Primitives (`crates/ctai-primitives` — `0x0102` & `0x0201` paths):** `suite.rs` (`V1ProfileSuite`, private `MinimumPolicy::suite_allowlist`, `MinimumPolicy::production_v1_*`, and compile-time capability tokens), `kem/frodokem.rs`, `sig/slh_dsa_fast.rs`, `sig/fault_guard.rs` (`verify_after_sign`, `verify_twice_hardened`, `FaultCircuitBreaker`, `FaultHardenedDualExec`), `sig/ml_dsa.rs` (fixed-hedged dual-exec & key-integrity digests), `kem/dh_kem.rs` (including `x448 0.14.0-pre.12` and `X-Wing` raw `X25519`), `hash.rs` (owned `ZeroizeOnDrop` `Kmac256Hasher`/`Shake256Hasher`, `libcrux-kmac` dev-only oracle, and remaining upstream `libcrux-sha3` zeroization boundary), `drbg.rs` (`CtaiDrbg` + `CtaiRng::IS_PER_DRAW_PREDICTION_RESISTANT`; `CtaiFastDrbg` is isolated to `v0.3-track`), `hw_guard.rs` (`GuardedSecretBox<T>` with checked-only `try_as_ref`/`try_as_mut`, `try_new_with`/`try_from_mut`, fork tracking + `DitGuard::enter()`), `declassify_auth_verdict` (`lib.rs`), and the `0x0102`-reachable portions of `simd_accel.rs` (`#[allow(unsafe_code)]`).
2. **Combiners (`crates/ctai-combiners`):** `CTAI-KEM-COMB-v1`, `X-Wing` (`draft-connolly-cfrg-xwing-kem`), `CTAI-SIG-COMB-v1`, `RFC 10073` (`ML-DSA-65 + Ed25519`), `PreparedSigningKey` `SHA3-256` DRAM integrity checks, `split_custody.rs` (`SplitKemCustody`, `SplitSigCustody`, `IndependentComponentKeygen`), key validation, and verify-after-sign.
3. **AEAD (`crates/ctai-aead`):** `session.rs` (`AeadSession<S>` — called by `single.rs`, `multi.rs`, and `stream.rs` on every v1.0 operation), `xchacha_siv.rs` (`XChaCha20-SIV`), `rtc_cmt4.rs` (`Bellare–Hoang §7 RtC-384`), `aes-gcm-siv 0.12.1` composition + `blind_tag_on_p_mismatch`, and branchless `unwrap_dek_ct`.
4. **Envelope & Application Layer (`crates/ctai-envelope` — `0x01`–`0x04` only):** `wire.rs`, `single.rs`, `multi.rs`, `signed.rs` (incl. `verify_signed_envelope_fault_hardened`), `stream.rs` (incl. linear `VerifiedStreamReceipt`), `context.rs` (`CTAI-CTX-v1` canonical 8-byte BE `i64` timestamps), `object_api.rs` (Authenticated vs. Anonymous object APIs & recipient-bound `CTAI-RCPT-v1` `verify_ste_receipt`), `atomic_stream.rs` (`AtomicStreamOpener`, chunked `BoundedMemorySink`, `AtomicFileSink`), `keyring.rs` (`CtqcKeyring`), and `replay.rs` (`TransactionalReplayStore`, `DurableFileReplayStore` WAL v3 `CTAI-RPL-W3`).
5. **Language Bindings & Memory Safety (`crates/ctai-ffi`, `crates/ctai-wasm`, `bindings/{c,python,js,java}`):** Code-enforced `PRODUCTION_V1_*` presets (`ProductionV1Client`, `createProductionV1Client`, `Policy.PRODUCTION_V1_DEFAULT`), `CtaiDrbg` routing for `0x01`–`0x04`, M2 `CTAI-CTX-v1` / authenticated object / 12-arg `verify_ste_receipt` / `AtomicStreamOpener` (incl. JS `requireSenderSignature` rejection) / `verifySignedFaultHardened` wrappers, Java JEP 238 MR-JAR (`jar --validate`, Java 17/21 JNI full `ctqc.prod.v1` parity under `-Xcheck:jni` + `keygen_common` `jseed` scrub, `CtqcRuntimeInfo` capability checks, Panama FFM `critical(false)` restriction), pointer disjointness, batch caps (`256 MiB`), buffer zeroization (`[0..cap]`), per-SDK memory ownership (§3.5), and panic isolation.

### 5.2 Per-PR CI vs. Nightly Linux CI vs. Manual / Docker Harnesses & Pre-v1.0 Exit Criteria

CTQC explicitly separates **automated per-PR CI gates** ([`.github/workflows/ci.yml`](../.github/workflows/ci.yml)), **automated nightly Linux assurance CI** ([`.github/workflows/nightly-assurance.yml`](../.github/workflows/nightly-assurance.yml)), and **manually invoked local / Docker campaigns**:

| Verification Class | Summary Scope | Execution Cadence |
|---|---|---|
| **Per-PR CI Gates** (`.github/workflows/ci.yml`) | `fmt`, strict Clippy (`default`, `portable-scalar`+`soft`, `wasm32`), ARM `#![no_std]`, `cargo-deny` v2, workspace + KAT + differential + fuzz-regression + fault/abuse tests, Gate 3 ELF/PE scan (`1,164` symbols), 5-lang SDKs (incl. MR-JAR `jar --validate` & Java 17 JNI `-Xcheck:jni`), inventory/CBOM `--verify`, `fuzz/` compile check. | **Every PR & push to `main`** |
| **Nightly Linux Assurance CI** (`.github/workflows/nightly-assurance.yml`) | `Kani 0.68.0` (`11/11` proofs), `Miri` `-Zmiri-strict-provenance` (`51/51` tests incl. pure WAL v3), `BINSEC/Rel` + `cargo-checkct` (`11/11` targets), dual-profile Docker Valgrind TIMECOP, 4-lineage independent oracles (OpenSSL 3.5 + Botan 3.x + `slh-dsa`), and 5-target coverage-guided `libFuzzer` (`300s`/target default). | **Daily schedule (03:00 UTC) & `workflow_dispatch`** |
| **Manual / Local / Docker Campaigns** | Gate 4 `dudect_` statistical CT (`21/21` 10-quantile `SILENT`/`RTLF` + Welch on controlled host), Docker `ProVerif 2.05` (`16/16` + `7/7`), and extended multi-hour `libFuzzer`. | **Manual / pre-release** |

Before removing the `alpha` label and tagging `v1.0.0` for this profile, **all** of the following exit gates must be closed:

- [x] **Per-PR CI Gates:** All 7 workflow jobs pass (`fmt`, strict Clippy, `#![no_std]`, `portable-scalar` + `soft`, workspace tests, `independent_vectors_suite`, Gate 3 division/`--forbid-hw-simd` scan, `cargo-deny`, 5-language bindings incl. Linux Java 17 JNI `-Xcheck:jni` & JEP 238 `jar --validate`, M2/v0.3 conformance, release inventory & CBOM/OSCAL `--verify`, and `fuzz/` compile check).
- [x] **Formal Symbolic Proofs (`ProVerif 2.05`, Manual / Docker):** `formal/ctai_envelope_v1.pv` (`16/16` security queries) and `formal/ctai_envelope_v1_sanity.pv` (`7/7` non-vacuity checks) pass with `0` warnings/errors (re-run on final `v1.0.0` tag).
- [x] **Gate 1 4-Lineage Independent Oracles (Nightly CI & Docker):** `11/11` live bidirectional checks pass across CTQC ↔ OpenSSL 3.5.10 ↔ Botan 3.12.0 (incl. `FrodoKEM-1344-SHAKE`) ↔ `slh-dsa 0.2.0`.
- [x] **Gate 2 Bounded Proofs (`Kani 0.68.0`) & Strict-Provenance `Miri` (Nightly CI & Docker):** `11/11` `Kani 0.68.0` / `CBMC 6.11.0` harnesses verified (`0` of `50,256` checks failed in `451s`) and `51/51` `Miri` `-Zmiri-strict-provenance` tests pass with `0` UB across `ctai-primitives`, `ctai-aead`, and `ctai-envelope` (incl. pure in-memory WAL v3 recovery).
- [x] **Gate 4 Local `dudect` / `SILENT`/`RTLF` Timing Regression Suite (Manual / Local):** `21/21` classes under paired/batched 10-quantile `SILENT`/`RTLF` + Welch with exact Bonferroni Student-$t$, capped $\Delta$, explicit `equivalence_established` vs `silent_pass` reporting, and fail-closed self-tests (empirical regression evidence on tested host/builds).
- [x] **Gate 5 Valgrind TIMECOP & Symbolic `BINSEC/Rel` `cargo-checkct` (Nightly CI & Docker):** Both default and `portable-scalar` builds pass Valgrind TIMECOP (`0` unclassified findings, narrowed `declassify_auth_verdict`), and `11/11` Rust ELF targets pass symbolic `BINSEC/Rel` `cargo-checkct` **`SECURE`** (`16,683,363` unrolled x86-64 insns, `0` SMT timeouts). *(Speculative `BINSEC/Haunted` remains tracked separately as mainline `binsec dfe4739` omits `-sse-spectre-pht`/`-stl`.)*
- [ ] **Upstream `libcrux-sha3` Remaining Zeroization (`OPEN-2`, Narrowed):** Runtime `KMAC256`/`SHAKE256` now execute on owned `ZeroizeOnDrop` sponges (`libcrux-kmac` is dev-only); close remaining upstream `libcrux-sha3 0.0.12` one-shot `sha256`/`sha512` and AVX2/NEON batched sponge stack zeroization tracked in [`docs/tier2-audit-checklist.md`](tier2-audit-checklist.md).
- [ ] **Sustained Multi-Hour Coverage-Guided Fuzzing (`OPEN-4`):** Beyond the passing `30s`/target Docker smoke campaign (`1,648,588` execs, `0` crashes) and daily `nightly-assurance.yml` runs, execute extended multi-hour `libFuzzer` campaigns across all 5 standalone targets (`-max_len=262144`) with zero crashes or panics.
- [ ] **Independent Third-Party Cryptographic & Implementation Audit (`OPEN-1`):** Publish the external audit report covering §5.1 with all Critical and High findings remediated and verified.
