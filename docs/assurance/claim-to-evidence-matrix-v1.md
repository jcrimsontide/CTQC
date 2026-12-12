# CTQC v1.0 Claim-to-Evidence Matrix (GSN v3)

> **Machine-Generated Artifact** — Do not hand-edit. Generated deterministically by `ci/generate_cbom_cdxa.py --write` from [`assurance/claims-v1.yaml`](../../assurance/claims-v1.yaml), [`docs/release-inventory-v1.json`](../release-inventory-v1.json), `Cargo.lock`, and live repository verification.
> **External Audit Status:** `pending_independent_external_audit` — Internal automated gates and local Docker formal/side-channel proofs pass as recorded below; independent third-party cryptographic and implementation audit remains a mandatory pre-v1.0.0 release exit criterion.

## 1. Snapshot Metadata & Assurance Summary

| Metric | Verified Value |
|---|---|
| **Profile ID** | `ctqc.prod.v1` (`0x01`–`0x04` over `0x0102` and `0x0201`) |
| **Workspace Version** | `0.2.0-alpha.1` |
| **GSN v3 Sub-Claims** | `10` (`G1.1`–`G1.10`) |
| **Verified Source Files / Symbols** | `56` file references / `182` live symbol assertions |
| **Per-PR CI-Only Claim Findings Satisfied** | `1 / 10` (`9` include manual local/Docker campaigns or pending Linux CI Kani/BINSEC/libFuzzer harnesses) |
| **CycloneDX 1.7 Cryptographic Assets (CBOM)** | `21` (`docs/assurance/ctqc-v1-sbom-cbom-cdxa.cdx.json`) |
| **Pinned Third-Party Crates (`Cargo.lock`)** | `22` (exact SHA-256 verified) |
| **`Cargo.lock` LF SHA-256** | `96bd3f5e9a9c01a047f83f83496717ca40cd0b5bf8cc661d58bee97d5ff015e5` |
| **`assurance/claims-v1.yaml` LF SHA-256** | `5b14601a36a2ecf8a5e489a339d3850e81554d7721b5c88332886a0aed60b804` |
| **External Audit Status** | `pending_independent_external_audit` |

## 2. GSN v3 Top Goal, Strategies & Global Assumptions

- **Top Goal `G1`:** ctqc.prod.v1 (0x01-0x04 over 0x0102 and 0x0201) enforces authenticated, context-bound, downgrade-resistant, key-committing post-quantum object protection consistently across Rust, C99, Python, JS/WASM, and Java 17 JNI / Java 22-25 FFM (JEP 238 MR-JAR), distinguishing per-PR CI gates from manually invoked local/Docker harnesses and pending external audit.

### Argument Strategies

- **`S1`** (*parent `G1`*): Argue over API, Policy, Context, and Stream-Completion Misuse Resistance -> `G1.1`, `G1.2`, `G1.3`, `G1.4`
- **`S2`** (*parent `G1`*): Argue over Multi-Lineage Primitive, Combiner, AEAD, Entropy, and Fault-Defense Assurance -> `G1.5`, `G1.6`, `G1.7`, `G1.8`
- **`S3`** (*parent `G1`*): Argue over Side-Channel Discipline, Symbolic Proofs, Bounded Model Checking, and Fuzzing -> `G1.9`, `G1.10`

### Global Assumptions

- **`A1`:** Authentic recipient EncapsulationKey and sender VerifyingKey distribution is provisioned by the deployment PKI or control plane; CTQC does not include a certificate authority or trust store.
- **`A2`:** Host OS entropy sources (getrandom(2), BCryptGenRandom, SecRandomCopyBytes, WebCrypto getRandomValues) provide uncompromised physical entropy; host VMGenID is enabled across VM snapshots.
- **`A3`:** The host endpoint is not actively compromised with live privileged address-space read access while keys or plaintexts reside in process memory.
- **`A4`:** Independent third-party cryptographic and implementation audit over docs/v1-production-profile.md section 5.1 has NOT yet completed and remains a mandatory pre-v1.0.0 release exit criterion.

## 3. Claim-to-Evidence Traceability Matrix (`G1.1`–`G1.10`)

| Claim | Title | Spec Refs | Live Code Files | Gate Status Summary |
|---|---|---|---|---|
| **`G1.1`** | Code-Enforced ctqc.prod.v1 Suite and Operation Allowlist Across All 5 SDKs | `SPEC.md §2.1`, `SPEC.md §5`, `docs/v1-production-profile.md §1.1-§1.3` | 7 files (25 syms) | `verified_in_ci` x2, `verified_locally_docker` x1, `pending_external_audit` x1 |
| **`G1.2`** | Mandatory Sender Identity and Malone-Lee Third-Party StE Non-Repudiation | `SPEC.md §2.6`, `docs/v1-production-profile.md §1.4`, `docs/specs/SPEC-ctai-envelope.md` | 7 files (31 syms) | `verified_in_ci` x2, `verified_locally_docker` x1, `pending_external_audit` x1 |
| **`G1.3`** | Canonical Context Binding and Cross-Tenant Swap Immunity (CTAI-CTX-v1) | `SPEC.md §2.6`, `docs/v1-production-profile.md §1.4`, `docs/v1-production-profile.md §3.1` | 6 files (15 syms) | `verified_in_ci` x2, `verified_locally_docker` x1, `pending_external_audit` x1 |
| **`G1.4`** | Complete-Stream Truncation Immunity via Linear Receipts and Atomic Sinks | `SPEC.md §2.6`, `docs/v1-production-profile.md §1.4`, `docs/v1-production-profile.md §3.4` | 6 files (21 syms) | `verified_in_ci` x2, `verified_locally_docker` x2, `pending_external_audit` x1 |
| **`G1.5`** | Hybrid KEM Combiner, Composite Signature, and 4-Lineage Primitive Correctness | `SPEC.md §2.1-§2.3`, `docs/decisions/ADR-002-triple-hedge-kem-and-dual-pqc-signatures.md`, `docs/specs/SPEC-ctai-combiners.md` | 6 files (20 syms) | `verified_in_ci` x2, `verified_locally_docker` x1, `pending_external_audit` x1 |
| **`G1.6`** | Nonce-Misuse-Resistant and Key-Committing AEAD (RtC-384 CMT-4 and AeadSession) | `SPEC.md §2.4`, `docs/decisions/ADR-003-nmr-cmt4-aead-and-dual-drbg.md`, `docs/specs/SPEC-ctai-aead.md` | 3 files (11 syms) | `verified_in_ci` x1, `verified_locally_docker` x2, `pending_external_audit` x1 |
| **`G1.7`** | Per-Draw Fork-Safe Entropy Isolation on All ctqc.prod.v1 Paths | `SPEC.md §2.5`, `docs/v1-production-profile.md §1.3`, `docs/release-inventory-v1.json` | 3 files (9 syms) | `verified_in_ci` x2, `pending_external_audit` x1 |
| **`G1.8`** | Signature Fault Defenses and Zero-MPC Split Custody | `SPEC.md §2.3`, `docs/v1-production-profile.md §1.4`, `docs/v1-production-profile.md §2.2-§2.3`, `docs/decisions/ADR-004-verified-rust-core-sidechannel-and-fault-defenses.md` | 8 files (19 syms) | `verified_in_ci` x2, `verified_locally_docker` x1, `pending_external_audit` x1 |
| **`G1.9`** | Controlled Secret-Dependent Execution and Opt-In Guarded Memory Custody | `SPEC.md §3`, `docs/side-channel-evidence-v1.md §1-§5`, `docs/v1-production-profile.md §3.5`, `docs/decisions/ADR-004-verified-rust-core-sidechannel-and-fault-defenses.md` | 5 files (16 syms) | `verified_in_ci` x1, `verified_locally_docker` x3, `harness_ready_linux_ci_pending` x1, `pending_external_audit` x1 |
| **`G1.10`** | Symbolic Protocol Verification, Differential Equivalence, Fuzzing, and Bounded Model Checking | `SPEC.md §3`, `formal/README.md`, `fuzz/README.md`, `docs/v1-production-profile.md §5.2` | 5 files (15 syms) | `verified_locally_docker` x5, `verified_in_ci` x2, `harness_ready_linux_ci_pending` x1, `pending_external_audit` x1 |

### Detailed Claim Cards (`G1.1`–`G1.10`)

#### `G1.1` — Code-Enforced ctqc.prod.v1 Suite and Operation Allowlist Across All 5 SDKs

- **Property:** Compile-time V1ProfileSuite (profile-membership marker without implying completed external audit), compile-time enforced ExperimentalSuiteAccess (required by all non-v1 MinimumPolicy constructors) and RawSeedExportAccess (required by DecapsulationSeed/SigningSeed::export_raw_seed), and runtime PRODUCTION_V1_* allowlist presets strictly permit ONLY suites {0x0102, 0x0201} over envelope operations {0x01, 0x02, 0x03, 0x04}, rejecting all non-v1 suites (0x0101, 0x0103, 0x0112-0x0114, 0x0301, 0x0F01) and non-v1 protocols (0x05 SessionChannel, 0x07 MerkleBatchSigned, 0x08 SeekableArchive) with PolicyViolation across Rust, C99, Python, JS/WASM, and Java 17 JNI / Java 22-25 FFM.
- **Spec Refs:** `SPEC.md §2.1`, `SPEC.md §5`, `docs/v1-production-profile.md §1.1-§1.3`
- **Live Code Refs:** `crates/ctai-primitives/src/suite.rs` (9 syms), `crates/ctai-primitives/src/keys.rs` (2 syms), `bindings/c/ctai.h` (3 syms), `bindings/python/ctqc/__init__.py` (3 syms), `bindings/js/src/index.mjs` (3 syms), `bindings/java/src/ai/crimsontide/ctai/Policy.java` (3 syms), `bindings/java/build_mrjar.py` (2 syms)
- **Evidence & Status:**
  - **Gate 6 / Per-PR CI Cross-Language & JEP 238 MR-JAR / JNI Conformance**: `verified_in_ci` (`ci/test_cross_lang_m2_conformance.py`)
  - **Gate 6 / Per-PR CI Negative Abuse Suite**: `verified_in_ci` (`crates/ctai-verify/tests/negative_abuse_suite.rs`)
  - **Gate 2 / Kani 0.68.0 Bounded Proof (Live Docker + Nightly Workflow)**: `verified_locally_docker` (`crates/ctai-envelope/src/kani_proofs.rs`)
  - **External Audit**: `pending_external_audit` (`docs/v1-production-profile.md`)
- **Key Assumptions:**
  - Deployments select MinimumPolicy::production_v1_{sovereign,compact,any} (or equivalent SDK presets); non-v1 MinimumPolicy constructors and export_raw_seed require compile-time ExperimentalSuiteAccess and RawSeedExportAccess capability tokens in Rust.
  - Enterprise builds enforce clippy::disallowed_methods on ExperimentalSuiteAccess::acknowledge_non_v1_profile and RawSeedExportAccess::acknowledge_raw_seed_export where non-v1 suites or raw seed exports must be prohibited.
- **Supported Configurations:**
  - Suites: 0x0102 (CTAI-Sovereign-Max-Frodo), 0x0201 (CTAI-Interop-XWing)
  - Operations: 0x01 SingleRecip, 0x02 MultiRecip, 0x03 Signed, 0x04 StreamChunk
  - SDKs: Rust, C99/C++17 (ctai-ffi), Python 3.9+ (ctqc), JS/TS (ctai-wasm), Java JEP 238 MR-JAR (Java 17 JNI + Java 22-25 FFM)

#### `G1.2` — Mandatory Sender Identity and Malone-Lee Third-Party StE Non-Repudiation

- **Property:** Distinct Authenticated Object APIs unconditionally enforce attached StE sender signatures against a non-optional VerifyingKey (rejecting unsigned 0x01 downgrades with PolicyViolation even when require_sender_signature is false) and extract self-contained CTAI-RCPT-v1 SteNonRepudiationReceipt bundles whose verify_ste_receipt entrypoint mandatorily requires both sender_vk and expected_recipient_pk / expected_recipient_ek across all 5 languages (binding recipient identity without needing the recipient private key).
- **Spec Refs:** `SPEC.md §2.6`, `docs/v1-production-profile.md §1.4`, `docs/specs/SPEC-ctai-envelope.md`
- **Live Code Refs:** `crates/ctai-envelope/src/object_api.rs` (7 syms), `crates/ctai-envelope/src/wire.rs` (2 syms), `bindings/c/ctai.h` (5 syms), `bindings/python/ctqc/__init__.py` (5 syms), `bindings/js/src/index.mjs` (5 syms), `bindings/java/src/ai/crimsontide/ctai/Ctqc.java` (5 syms), `bindings/java/jni/ctai_jni.c` (2 syms)
- **Evidence & Status:**
  - **Gate 6 / Per-PR CI M2 Misuse-Resistance Suite**: `verified_in_ci` (`crates/ctai-envelope/tests/m2_misuse_resistance_suite.rs`)
  - **Gate 6 / Per-PR CI Cross-Language & Java JNI Conformance**: `verified_in_ci` (`ci/test_cross_lang_m2_conformance.py`)
  - **Gate 2 / Kani 0.68.0 Bounded Proofs (2/2 Live Docker + Nightly Workflow)**: `verified_locally_docker` (`crates/ctai-envelope/src/kani_proofs.rs`)
  - **External Audit**: `pending_external_audit` (`docs/tier2-audit-checklist.md`)
- **Key Assumptions:**
  - Callers requiring sender authenticity invoke the Authenticated Object APIs (or set require_sender_signature=true with a trusted VerifyingKey) rather than anonymous entrypoints.
  - Third-party receipt verifiers validate both the disclosed sender VerifyingKey and the mandatory expected_recipient_pk / expected_recipient_ek against trusted organizational PKI and enforce application-level replay/expiry checks.
- **Supported Configurations:**
  - Suites: 0x0102, 0x0201 (zero wire change to 0x01 SingleRecip)
  - SDKs: Rust, C99 (ctai-ffi), Python (ctqc), JS/TS (ctai-wasm), Java JEP 238 MR-JAR (Java 17 JNI + Java 22-25 FFM)

#### `G1.3` — Canonical Context Binding and Cross-Tenant Swap Immunity (CTAI-CTX-v1)

- **Property:** ExpectedContext deterministically serializes required application metadata (STANDARD_OBJECT_V1, STANDARD_RPC_V1, CUSTOM) into canonical sorted binary TLV ext_aad (CTAI-CTX-v1) independent of input map order, binding tenant, purpose, object identity, and optional time bounds into A_canon and StE digests while rejecting non-canonical AAD or cross-tenant swaps.
- **Spec Refs:** `SPEC.md §2.6`, `docs/v1-production-profile.md §1.4`, `docs/v1-production-profile.md §3.1`
- **Live Code Refs:** `crates/ctai-envelope/src/context.rs` (6 syms), `crates/ctai-envelope/src/wire.rs` (1 syms), `bindings/c/ctai.h` (1 syms), `bindings/python/ctqc/__init__.py` (2 syms), `bindings/js/src/index.mjs` (2 syms), `bindings/java/src/ai/crimsontide/ctai/ExpectedContext.java` (3 syms)
- **Evidence & Status:**
  - **Gate 6 / M2 Misuse-Resistance & FFI Suites**: `verified_in_ci` (`crates/ctai-ffi/tests/m2_ffi_suite.rs`)
  - **Gate 6 / Cross-Language Conformance**: `verified_in_ci` (`ci/test_cross_lang_m2_conformance.py`)
  - **Gate 2 / Kani 0.68.0 Bounded Proofs (4/4 Live Docker + Nightly Workflow)**: `verified_locally_docker` (`crates/ctai-envelope/src/kani_proofs.rs`)
  - **External Audit**: `pending_external_audit` (`docs/tier2-audit-checklist.md`)
- **Key Assumptions:**
  - Receivers reconstruct ExpectedContext strictly from trusted local application state (tenant, route, record ID), never from untrusted cleartext headers.
  - UntrustedHeaderHint / inspect_header fields are treated as unauthenticated routing hints until open/verify succeeds.
- **Supported Configurations:**
  - Schemas: STANDARD_OBJECT_V1, STANDARD_RPC_V1, CUSTOM (schema_version >= 1)
  - Suites: 0x0102, 0x0201 across Rust, C99, Python, JS/WASM, Java 17/21 JNI + Java 22-25 FFM

#### `G1.4` — Complete-Stream Truncation Immunity via Linear Receipts and Atomic Sinks

- **Property:** 0x04 StreamChunk enforces monotonic chunk_seq, stream_id binding, post-final rejection, and mandatory terminal is_final==1 verification via StreamOpener::finish() / finish_with_receipt() returning a linear VerifiedStreamReceipt; AtomicStreamOpener (BoundedMemorySink across all 5 SDKs plus crash-safe AtomicFileSink in Rust std) reveals zero unverified plaintext until finish_and_commit() and aborts/zeroizes on truncation or drop.
- **Spec Refs:** `SPEC.md §2.6`, `docs/v1-production-profile.md §1.4`, `docs/v1-production-profile.md §3.4`
- **Live Code Refs:** `crates/ctai-envelope/src/stream.rs` (4 syms), `crates/ctai-envelope/src/atomic_stream.rs` (5 syms), `bindings/c/ctai.h` (4 syms), `bindings/python/ctqc/__init__.py` (3 syms), `bindings/js/src/index.mjs` (2 syms), `bindings/java/src/ai/crimsontide/ctai/AtomicStreamOpener.java` (3 syms)
- **Evidence & Status:**
  - **Gate 6 / M2 Misuse-Resistance Suite**: `verified_in_ci` (`crates/ctai-envelope/tests/m2_misuse_resistance_suite.rs`)
  - **Gate 6 / Cross-Language Conformance**: `verified_in_ci` (`ci/test_cross_lang_m2_conformance.py`)
  - **Formal Symbolic Proof (ProVerif 2.05)**: `verified_locally_docker` (`formal/ctai_envelope_v1.pv`)
  - **Gate 2 / Kani 0.68.0 Bounded Proof (Live Docker + Nightly Workflow)**: `verified_locally_docker` (`crates/ctai-envelope/src/kani_proofs.rs`)
  - **External Audit**: `pending_external_audit` (`docs/tier2-audit-checklist.md`)
- **Key Assumptions:**
  - Streaming applications that bypass AtomicStreamOpener and use low-level StreamOpener::open_chunk directly MUST invoke opener.finish() upon EOF and roll back if finish() fails.
  - 0x04 StreamChunk forbids FLAG_ATTACHED_SIG; applications requiring stream sender authentication bind sender identity externally or via authenticated control-plane metadata.
- **Supported Configurations:**
  - Operation: 0x04 StreamChunk over suites 0x0102 and 0x0201
  - Sinks: BoundedMemorySink (all 5 SDKs, #![no_std]+alloc), AtomicFileSink (Rust std)

#### `G1.5` — Hybrid KEM Combiner, Composite Signature, and 4-Lineage Primitive Correctness

- **Property:** CTAI-KEM-COMB-v1 (GHP18 Split-Key KMAC256 XOR + QROM SHAKE256 outer bind), X-Wing (draft-connolly-cfrg-xwing-kem-11), CTAI-SIG-COMB-v1, RFC 10073 (ML-DSA-65 + Ed25519), FrodoKEM-1344-SHAKE, and SLH-DSA-SHAKE-256f conform to normative specifications and cross-verify bit-for-bit across four independent cryptographic lineages (CTQC, OpenSSL 3.5.10, Botan 3.12.0, and RustCrypto slh-dsa 0.2.0).
- **Spec Refs:** `SPEC.md §2.1-§2.3`, `docs/decisions/ADR-002-triple-hedge-kem-and-dual-pqc-signatures.md`, `docs/specs/SPEC-ctai-combiners.md`
- **Live Code Refs:** `crates/ctai-combiners/src/kem_combiner.rs` (6 syms), `crates/ctai-combiners/src/xwing.rs` (3 syms), `crates/ctai-combiners/src/sig_combiner.rs` (3 syms), `crates/ctai-combiners/src/rfc10073.rs` (3 syms), `crates/ctai-primitives/src/kem/frodokem.rs` (2 syms), `crates/ctai-primitives/src/sig/slh_dsa_fast.rs` (3 syms)
- **Evidence & Status:**
  - **Gate 1 / Offline Independent Vectors Suite**: `verified_in_ci` (`crates/ctai-verify/tests/independent_vectors_suite.rs`)
  - **Gate 1 / 4-Lineage Docker Independent Oracles (Manual / Local Docker)**: `verified_locally_docker` (`ci/run_independent_oracles_docker.sh`)
  - **Gate 1 / Primitive & Combiner KAT Suites**: `verified_in_ci` (`crates/ctai-combiners/tests/kat_kem_combiner.rs`)
  - **External Audit**: `pending_external_audit` (`docs/tier2-audit-checklist.md`)
- **Key Assumptions:**
  - 0x0102 pairs structured MLWE (ML-KEM-1024) with unstructured plain LWE (FrodoKEM-1344-SHAKE), accounting accurately for PQ_KEM_FAMILY_COUNT = 1 and HAS_UNSTRUCTURED_OR_NON_LATTICE_PQ = true.
  - 0x0201 carries a single PQ KEM (ML-KEM-768) and single PQ signature (ML-DSA-65); long-term HNDL deployments requiring unstructured LWE + dual-PQ signatures select 0x0102.
  - Hybrid confidentiality and EUF-CMA + WNS hold when at least one component algorithm in each stack remains unbroken and the shared 64-byte root seed is not disclosed.
- **Supported Configurations:**
  - 0x0102: X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE \| ML-DSA-87 + SLH-DSA-SHAKE-256f
  - 0x0201: X-Wing (X25519 + ML-KEM-768) \| RFC 10073 (ML-DSA-65 + Ed25519)
  - Build profiles: default SIMD/multi-core and portable-scalar + RustCrypto soft

#### `G1.6` — Nonce-Misuse-Resistant and Key-Committing AEAD (RtC-384 CMT-4 and AeadSession)

- **Property:** All ctqc.prod.v1 encrypted operations (0x01, 0x02, 0x04) execute through ctai-aead::AeadSession combining formal Q1 MRAE base ciphers (100% SW-CT XChaCha20-SIV for 0x0102 and unified 56 B MultiRecip DEK wrap; AES-256-GCM-SIV with blind_tag_on_p_mismatch for 0x0201) with Bellare-Hoang §7 RtC 384-bit KMAC256 CMT-4 key commitment.
- **Spec Refs:** `SPEC.md §2.4`, `docs/decisions/ADR-003-nmr-cmt4-aead-and-dual-drbg.md`, `docs/specs/SPEC-ctai-aead.md`
- **Live Code Refs:** `crates/ctai-aead/src/session.rs` (4 syms), `crates/ctai-aead/src/rtc_cmt4.rs` (3 syms), `crates/ctai-aead/src/xchacha_siv.rs` (4 syms)
- **Evidence & Status:**
  - **Gate 1 / AEAD KAT & Independent Wycheproof Traps**: `verified_in_ci` (`crates/ctai-aead/tests/kat_aead.rs`)
  - **Gate 4 / Empirical Statistical CT (Manual / Local — skipped in per-PR CI via --skip dudect_)**: `verified_locally_docker` (`crates/ctai-verify/tests/dudect_suite.rs`)
  - **Gate 5 / Dynamic Valgrind TIMECOP (Manual / Local Docker)**: `verified_locally_docker` (`ci/run_timecop_docker.sh`)
  - **External Audit**: `pending_external_audit` (`docs/tier2-audit-checklist.md`)
- **Key Assumptions:**
  - MRAE nonce-reuse privacy and RtC-384 CMT-4 security are scoped to Q1 adversaries; AES-256-GCM-SIV (0x0201) uses algebraic POLYVAL and is not claimed to resist Q2 superposition queries.
  - Nonce repetition under identical (key, AAD, plaintext) leaks only plaintext equality, as inherent to deterministic MRAE.
- **Supported Configurations:**
  - 0x0102: XChaCha20-SIV + KMAC256 RtC-384 (24 B nonce, 72 B wire tag, 100% SW-CT)
  - 0x0201: AES-256-GCM-SIV + KMAC256 RtC-384 (12 B nonce, 64 B wire tag)
  - 0x02 MultiRecip DEK Wrap: unified 56 B XChaCha20-SIV across all multi-recipient suites

#### `G1.7` — Per-Draw Fork-Safe Entropy Isolation on All ctqc.prod.v1 Paths

- **Property:** Every ctqc.prod.v1 operation (0x01-0x04 over 0x0102 and 0x0201) across Rust, ctai-ffi, and ctai-wasm draws randomness exclusively from CtaiDrbg (Keccak1600-SpongePRNG with post-draw forget() XOR ChaCha20-FastKeyErasure, mixing 32 B fresh OS/host entropy per draw, checking current_fork_epoch(), and failing closed on entropy outage), while CtaiFastDrbg is strictly isolated to v0.3-track paths.
- **Spec Refs:** `SPEC.md §2.5`, `docs/v1-production-profile.md §1.3`, `docs/release-inventory-v1.json`
- **Live Code Refs:** `crates/ctai-primitives/src/drbg.rs` (5 syms), `crates/ctai-ffi/src/dispatch.rs` (2 syms), `crates/ctai-wasm/src/lib.rs` (2 syms)
- **Evidence & Status:**
  - **Gate 1 / DRBG KAT & Fail-Closed Tests**: `verified_in_ci` (`crates/ctai-primitives/tests/kat_drbg.rs`)
  - **Release Inventory Code-Binding Audit**: `verified_in_ci` (`ci/generate_release_inventory.py`)
  - **External Audit**: `pending_external_audit` (`docs/tier2-audit-checklist.md`)
- **Key Assumptions:**
  - CTAI-DRBG-v1 is explicitly documented as defense-in-depth rather than a NIST SP 800-90C formally certified DRBG.
  - Virtualization platforms provide VMGenID or equivalent entropy divergence across VM snapshot rollbacks; OS getrandom/WebCrypto endpoints remain healthy.
- **Supported Configurations:**
  - Rust std (OsEntropy), #![no_std] (caller-supplied EntropySource)
  - C99 / Python / Java FFM (ctai-ffi THREAD_V1_DRBG)
  - JS / TS WebAssembly (ctai-wasm WASM_V1_DRBG via env.ctai_get_random)

#### `G1.8` — Signature Fault Defenses and Zero-MPC Split Custody

- **Property:** Composite signing enforces mandatory recomputed-M' verify_after_sign, fixed-hedged-nonce ML-DSA dual execution, PreparedSigningKey SHA3-256 DRAM integrity verification, latching FaultCircuitBreaker, and complementary-token verify_twice_hardened (exposed across all 5 SDKs for 0x03 Signed); SplitKemCustody and SplitSigCustody enable independent per-component ComponentSeed custody with zero shared root seed and wire-identical CTAI-PQ-ENV v1 output.
- **Spec Refs:** `SPEC.md §2.3`, `docs/v1-production-profile.md §1.4`, `docs/v1-production-profile.md §2.2-§2.3`, `docs/decisions/ADR-004-verified-rust-core-sidechannel-and-fault-defenses.md`
- **Live Code Refs:** `crates/ctai-primitives/src/sig/fault_guard.rs` (4 syms), `crates/ctai-primitives/src/sig/ml_dsa.rs` (4 syms), `crates/ctai-combiners/src/split_custody.rs` (5 syms), `crates/ctai-envelope/src/signed.rs` (2 syms), `bindings/c/ctai.h` (1 syms), `bindings/python/ctqc/__init__.py` (1 syms), `bindings/js/src/index.mjs` (1 syms), `bindings/java/src/ai/crimsontide/ctai/Ctqc.java` (1 syms)
- **Evidence & Status:**
  - **Gate 6 / Fault Injection Suite**: `verified_in_ci` (`crates/ctai-verify/tests/fault_injection_suite.rs`)
  - **Gate 6 / M2 Misuse-Resistance & Cross-Language Conformance**: `verified_in_ci` (`ci/test_cross_lang_m2_conformance.py`)
  - **Gate 4 / Empirical Statistical CT (Manual / Local — skipped in per-PR CI via --skip dudect_)**: `verified_locally_docker` (`crates/ctai-verify/tests/dudect_suite.rs`)
  - **External Audit**: `pending_external_audit` (`docs/tier2-audit-checklist.md`)
- **Key Assumptions:**
  - Software fault defenses raise the bar from single transient glitches to synchronized multi-fault attacks; active physical laser/EMFI adversaries still require HSM or dual-core lockstep hardware isolation.
  - Split-custody component compromise resilience requires placing each ComponentSeed in an actually independent trust domain (e.g., HSM/KMS vs. enclave).
- **Supported Configurations:**
  - Suites: 0x0102 and 0x0201
  - verifySignedFaultHardened: Rust, C99, Python, JS/WASM, Java 17/21 JNI + Java 22-25 FFM
  - SplitKemCustody / SplitSigCustody: Rust #![no_std] + alloc core API

#### `G1.9` — Controlled Secret-Dependent Execution and Opt-In Guarded Memory Custody

- **Property:** Owned CTQC crates maintain zero variable-time hardware division opcodes in per-PR CI (Gate 3), zero forbidden hardware crypto SIMD instructions in portable-scalar + soft builds, 21/21 passing empirical Welch + SILENT/RTLF timing classes in manual local runs (Gate 4, skipped in per-PR CI), zero CTQC secret-dependent branches or secret-indexed memory accesses under manually invoked Linux Docker Valgrind TIMECOP (Gate 5), opt-in application-layer page-isolated GuardedSecretBox<T: ZeroValidSecret> allocations (checked-only try_as_ref/try_as_mut with no unchecked Deref, in-place try_new_with, source-scrubbing try_from_mut, fork_epoch tracking), and runtime-guarded AArch64 FEAT_DIT (DitGuard::enter()).
- **Spec Refs:** `SPEC.md §3`, `docs/side-channel-evidence-v1.md §1-§5`, `docs/v1-production-profile.md §3.5`, `docs/decisions/ADR-004-verified-rust-core-sidechannel-and-fault-defenses.md`
- **Live Code Refs:** `crates/ctai-primitives/src/hw_guard.rs` (7 syms), `ci/check_no_secret_div.py` (3 syms), `crates/ctai-verify/tests/dudect_suite.rs` (2 syms), `ci/run_timecop_docker.sh` (2 syms), `ci/run_checkct_binsec_docker.sh` (2 syms)
- **Evidence & Status:**
  - **Gate 3 / Per-PR CI Static Disassembly & Pure-Scalar SIMD Scan**: `verified_in_ci` (`ci/check_no_secret_div.py`)
  - **Gate 4 / Empirical Statistical CT (Manual / Local — skipped in per-PR CI via --skip dudect_)**: `verified_locally_docker` (`crates/ctai-verify/tests/dudect_suite.rs`)
  - **Gate 5 / Dynamic Valgrind TIMECOP (Manual / Local Docker)**: `verified_locally_docker` (`ci/run_timecop_docker.sh`)
  - **Gate 5 / Symbolic Binary CT (BINSEC/Rel + cargo-checkct, Live Docker + Nightly Workflow)**: `verified_locally_docker` (`ci/run_checkct_binsec_docker.sh`)
  - **Gate 5 / Speculative Binary CT (BINSEC/Haunted, Pending Toolchain Support)**: `harness_ready_linux_ci_pending` (`ci/run_checkct_binsec_docker.sh`)
  - **External Audit & Upstream libcrux-sha3 Zeroization (Narrowed)**: `pending_external_audit` (`docs/tier2-audit-checklist.md`)
- **Key Assumptions:**
  - Empirical Gate 4 and binary Gate 3/5 passes are regression evidence for the exact tested compiler, flags, and CPU — not a universal microarchitectural proof across untested CPUs.
  - PSTATE.DIT does not mitigate Apple M1/M2 DMP or SLAP; x86-64 Intel DOITM (MSR 0x1B01) requires host OS/hypervisor Ring-0 enablement; managed runtimes (Python/JS/JVM) hold heap copies outside Rust zeroization.
- **Supported Configurations:**
  - Target ISAs scanned: x86_64 ELF/PE (Gate 3), x86_64 Linux ELF (Gate 5 TIMECOP), AArch64 FEAT_DIT runtime guard
  - Build profiles: default SIMD/multi-core and portable-scalar + RustCrypto soft

#### `G1.10` — Symbolic Protocol Verification, Differential Equivalence, Fuzzing, and Bounded Model Checking

- **Property:** Symbolic Dolev-Yao proofs (ProVerif 2.05) verify 16/16 security queries plus 7/7 non-vacuity reachability witnesses over 0x01/0x02/0x04; 21 locked SHA3-512 golden digests prove bit-for-bit scalar-vs-SIMD equivalence; structure-aware Plan-and-Mutate fuzzing (up to 256 KiB), 51 Miri strict-provenance tests, and 11 Kani #[kani::proof] harnesses guard untrusted wire parsers, WAL v3 recovery, and policy boundaries against UB, panics, and logic bypasses.
- **Spec Refs:** `SPEC.md §3`, `formal/README.md`, `fuzz/README.md`, `docs/v1-production-profile.md §5.2`
- **Live Code Refs:** `formal/ctai_envelope_v1.pv` (4 syms), `formal/ctai_envelope_v1_sanity.pv` (2 syms), `crates/ctai-envelope/src/kani_proofs.rs` (7 syms), `fuzz/fuzz_targets/fuzz_plan_and_mutate.rs` (1 syms), `crates/ctai-verify/tests/differential_backend_suite.rs` (1 syms)
- **Evidence & Status:**
  - **Formal Symbolic Proof (ProVerif 2.05 Security, Manual / Local Docker)**: `verified_locally_docker` (`formal/ctai_envelope_v1.pv`)
  - **Formal Symbolic Proof (ProVerif 2.05 Non-Vacuity, Manual / Local Docker)**: `verified_locally_docker` (`formal/ctai_envelope_v1_sanity.pv`)
  - **Gate 2 / Per-PR CI Differential Backend Equivalence**: `verified_in_ci` (`crates/ctai-verify/tests/differential_backend_suite.rs`)
  - **Gate 2 / Per-PR CI Deterministic Plan-and-Mutate Fuzz Regression**: `verified_in_ci` (`crates/ctai-verify/tests/fuzz_regression_suite.rs`)
  - **Gate 2 / Seeded Coverage-Guided libFuzzer Smoke Campaign (Live Docker + Nightly Workflow)**: `verified_locally_docker` (`fuzz/fuzz_targets/fuzz_plan_and_mutate.rs`)
  - **Gate 2 / Sustained Multi-Hour Nightly libFuzzer & Scheduled Nightly Assurance**: `harness_ready_linux_ci_pending` (`.github/workflows/nightly-assurance.yml`)
  - **Gate 2 / Kani 0.68.0 Bounded Model Checking (11/11 Live Docker + Nightly Workflow)**: `verified_locally_docker` (`crates/ctai-envelope/src/kani_proofs.rs`)
  - **Gate 2 / Miri Strict-Provenance UB Verification (51/51 Live Docker + Nightly Workflow)**: `verified_locally_docker` (`crates/ctai-envelope/src/replay.rs`)
  - **External Audit**: `pending_external_audit` (`docs/v1-production-profile.md`)
- **Key Assumptions:**
  - ProVerif models symbolic Dolev-Yao protocol invariants under idealized cryptographic equations; it does not prove computational QROM bounds or Rust-to-ProVerif code refinement equivalence.
  - 0x03 Signed is a signature-only container outside ProVerif scope and verified via KAT, fault-injection, abuse, differential, and fuzz suites.
- **Supported Configurations:**
  - ProVerif 2.05 (official INRIA source, SHA-256 4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4)
  - Rust 1.100.1 default & portable-scalar builds; standalone fuzz/ workspace; Kani cfg(kani) harnesses


## 4. Live-Verified Formal Model Digests

| Formal Model | LF SHA-256 | Lines |
|---|---|---:|
| `formal/ctai_envelope_v1.pv` | `0a279d4d36186cdb814149ac10a503573065b2e336f15ef9aef66434e4c7aaae` | `882` |
| `formal/ctai_envelope_v1_sanity.pv` | `810f4c5c1c55d51c0403e912639625f23f85c7a3471b7c35e338cc2476002f14` | `829` |
| `formal/ctai_session_v1.pv` | `12c1e2dbcbababc1a127a40918cc2dd977b14045101af76a97a69fecf202d4b0` | `1038` |

## 5. CycloneDX 1.7 Cryptographic Bill of Materials (CBOM) Summary

| Asset | Type | Primitive / Role | Parameter Set | Classical / NIST PQ Level | OID | Audit Tier |
|---|---|---|---|---|---|---|
| **`ML-KEM-1024`** | `algorithm` | `kem` | `1024` | 256b / Cat 5 | `2.16.840.1.101.3.4.4.3` | Tier-1 (libcrux-ml-kem F*-verified) |
| **`ML-KEM-768`** | `algorithm` | `kem` | `768` | 192b / Cat 3 | `2.16.840.1.101.3.4.4.2` | Tier-1 (libcrux-ml-kem F*-verified) |
| **`FrodoKEM-1344-SHAKE`** | `algorithm` | `kem` | `1344-SHAKE` | 256b / Cat 5 | `—` | Tier-2 (owned CT Rust; pending independent external audit) |
| **`ML-DSA-87`** | `algorithm` | `signature` | `87` | 256b / Cat 5 | `2.16.840.1.101.3.4.3.19` | Tier-1.5 (libcrux-ml-dsa core F*-verified) |
| **`ML-DSA-65`** | `algorithm` | `signature` | `65` | 192b / Cat 3 | `2.16.840.1.101.3.4.3.18` | Tier-1.5 (libcrux-ml-dsa core F*-verified) |
| **`SLH-DSA-SHAKE-256f`** | `algorithm` | `signature` | `SHAKE-256f` | 256b / Cat 5 | `2.16.840.1.101.3.4.3.31` | Tier-2 (owned CT Rust; pending independent external audit) |
| **`X448`** | `algorithm` | `key-agree` | `448` | 224b / Cat 0 | `1.3.101.111` | Tier-2 (x448 0.14.0-pre.12; pending independent external audit) |
| **`X25519`** | `algorithm` | `key-agree` | `25519` | 128b / Cat 0 | `1.3.101.110` | Tier-1 (x25519-dalek 3.0.0 externally audited) |
| **`Ed25519`** | `algorithm` | `signature` | `Ed25519` | 128b / Cat 0 | `1.3.101.112` | Tier-1 (ed25519-dalek 3.0.0 externally audited) |
| **`XChaCha20-SIV`** | `algorithm` | `ae` | `256` | 256b / Cat 1 | `—` | Tier-2 (bespoke CTAI SIV composition; pending independent external audit) |
| **`AES-256-GCM-SIV`** | `algorithm` | `ae` | `256` | 256b / Cat 1 | `—` | Tier-1.5 (aes-gcm-siv 0.12.1 composition unaudited upstream) |
| **`KMAC256`** | `algorithm` | `mac` | `256` | 256b / Cat 5 | `2.16.840.1.101.3.4.2.22` | Tier-2 (owned ZeroizeOnDrop Kmac256Hasher in ctai-primitives/src/hash.rs; libcrux-kmac 0.0.3 dev-only oracle) |
| **`SHA3-512`** | `algorithm` | `hash` | `512` | 256b / Cat 5 | `2.16.840.1.101.3.4.2.10` | Tier-1 (libcrux-sha3 0.0.12 F*-verified) |
| **`SHA3-256`** | `algorithm` | `hash` | `256` | 128b / Cat 3 | `2.16.840.1.101.3.4.2.8` | Tier-1 (libcrux-sha3 0.0.12 F*-verified) |
| **`SHAKE256`** | `algorithm` | `xof` | `256` | 256b / Cat 5 | `2.16.840.1.101.3.4.2.12` | Tier-1 (libcrux-sha3 0.0.12 F*-verified; incremental/SIMD zeroization gap tracked) |
| **`CTAI-DRBG-v1`** | `algorithm` | `drbg` | `Keccak1600-SpongePRNG-XOR-ChaCha20-FKE` | 256b / Cat 5 | `—` | Tier-2 (owned Rust; pending independent external audit) |
| **`CTAI-KEM-COMB-v1`** | `algorithm` | `combiner` | `GHP18-KMAC256-XOR-SHAKE256-Bind` | 256b / Cat 5 | `—` | Tier-2 (owned Rust; ProVerif 2.05 verified; pending independent external audit) |
| **`X-Wing`** | `algorithm` | `combiner` | `X25519-ML-KEM-768` | 192b / Cat 3 | `—` | Tier-2 (owned combiner; Appendix C KAT verified; pending independent external audit) |
| **`RFC-10073-MLDSA65-Ed25519`** | `algorithm` | `combiner` | `id-MLDSA65-Ed25519-SHA512` | 192b / Cat 3 | `1.3.6.1.5.5.7.6.48` | Tier-2 (owned combiner; KAT verified; pending independent external audit) |
| **`CTAI-PQ-ENV-v1`** | `protocol` | `protocol` | `0x0102, 0x0201 (0x01–0x04)` | Cat 5 (0x0102) / Cat 3 (0x0201) | `—` | Tier-2 (pending independent external audit) |
| **`CTQC-Epoch-Bound-Seed-Material`** | `related-crypto-material` | `private-key` | `512-bit` | GuardedSecretBox / ZeroizeOnDrop | `—` | Tier-2 (GuardedSecretBox / ZeroizeOnDrop; pending independent external audit) |

## 6. Open Pre-v1.0 Audit & Verification Exit Criteria

| ID | Category | Status | Item | Tracking Reference |
|---|---|---|---|---|
| **`OPEN-1`** | `external_audit` | `pending_external_audit` | **Independent third-party cryptographic and Rust/FFI implementation audit** | `docs/v1-production-profile.md` |
| **`OPEN-2`** | `upstream_zeroization` | `pending_external_audit` | **Upstream libcrux-sha3 0.0.12 one-shot SHA3 and AVX2/NEON stack buffer zeroization (narrowed)** | `docs/tier2-audit-checklist.md` |
| **`OPEN-3`** | `linux_ci_verification` | `harness_ready_linux_ci_pending` | **Scheduled Linux CI execution of nightly-assurance.yml plus speculative BINSEC/Haunted coverage** | `docs/side-channel-evidence-v1.md` |
| **`OPEN-4`** | `extended_fuzzing` | `harness_ready_linux_ci_pending` | **Sustained multi-hour nightly coverage-guided libFuzzer campaigns over standalone fuzz/ targets** | `fuzz/README.md` |

### Open Exit Criteria Details

- **`OPEN-1` (Independent third-party cryptographic and Rust/FFI implementation audit):** Full external audit of the bounded ctqc.prod.v1 surface (0x01-0x04 over 0x0102 and 0x0201 across core crates and 5-language bindings) with Critical and High findings remediated.
- **`OPEN-2` (Upstream libcrux-sha3 0.0.12 one-shot SHA3 and AVX2/NEON stack buffer zeroization (narrowed)):** One-shot and streaming KMAC256 and SHAKE256 in ctai-primitives/src/hash.rs now execute on CTQC's owned ZeroizeOnDrop Keccak-f[1600] sponges (libcrux-kmac 0.0.3 moved to dev-dependencies oracle only). Remaining OPEN-2 scope is upstream libcrux-sha3 0.0.12 one-shot sha256/sha512 stack sponges, batched AVX2 x4 / NEON x2 SHAKE stack buffers (simd_accel.rs), and internal libcrux-ml-kem / libcrux-ml-dsa sponge locals.
- **`OPEN-3` (Scheduled Linux CI execution of nightly-assurance.yml plus speculative BINSEC/Haunted coverage):** All 11/11 Kani 0.68.0 / CBMC 6.11.0 proofs (0 of 50,256 checks failed), 51/51 Miri -Zmiri-strict-provenance tests (0 UB, incl. pure WAL v3 recovery), and 11/11 BINSEC/Rel cargo-checkct symbolic CT targets (16.68M unrolled x86-64 insns, 0 SMT timeouts) are live-verified locally in Docker and wired into .github/workflows/nightly-assurance.yml. Ongoing scheduled Linux CI runs and speculative BINSEC/Haunted (-sse-spectre-pht/-sse-spectre-stl, absent in mainline binsec dfe4739) remain tracked pre-v1.0.
- **`OPEN-4` (Sustained multi-hour nightly coverage-guided libFuzzer campaigns over standalone fuzz/ targets):** Deterministic Plan-and-Mutate fuzz_regression_suite runs in per-PR CI, a live 30s/target Docker coverage-guided libFuzzer smoke campaign passed 5/5 targets (71 seeds up to 79,001 B, -max_len=262144, 1,648,588 total executions, 0 crashes, 0 ASan errors), and .github/workflows/nightly-assurance.yml automates recurring 5-target runs (300s/target default); sustained multi-hour nightly campaigns remain tracked before v1.0.0.
