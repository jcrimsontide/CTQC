# CTQC v1.0 External Security Audit Handoff Pack

> **Status:** Audit-Ready Pre-v1.0 Alpha (`0.2.0-alpha.1`) — Independent Third-Party Audit **Pending** (`pending_independent_external_audit`)  
> **Target Profile:** `ctqc.prod.v1` (`0x01`–`0x04` over `0x0102` and `0x0201` across Rust, C99/C++17, Python, JS/TS WASM, and Java JEP 238 MR-JAR)  
> **Organization / License:** CrimsontideAI Limited · Dual-licensed `Apache-2.0 OR MIT`  
> **Normative References:** [`SPEC.md`](../SPEC.md) · [`docs/v1-production-profile.md`](v1-production-profile.md) · [`docs/release-inventory-v1.md`](release-inventory-v1.md) · [`docs/assurance/claim-to-evidence-matrix-v1.md`](assurance/claim-to-evidence-matrix-v1.md)

This handoff pack provides independent cryptographic, protocol, and systems-security reviewers with everything needed to scope, reproduce, and audit the narrow **`ctqc.prod.v1`** release surface of **CTQC (Crimsontide Quantum Cryptographic)** before removing the `alpha` label and tagging `v1.0.0`.

CTQC is **not** FIPS 140-3 validated and has **not** yet completed an independent external audit. Every automated check, manual/Docker verification campaign, formal model, and open blocker below is scoped explicitly so reviewers can independently verify every claim against the shipped source and artifacts.

---

## 1. Recommended Two-Track External Audit Engagement

We recommend structuring independent pre-v1.0 review into two complementary tracks (which may share reviewers while maintaining distinct deliverables and sign-off criteria):

| Track | Scope & Primary Questions | Mandatory Deliverables |
|---|---|---|
| **Track A: Cryptographic & Protocol Review** | Soundness of `CTAI-KEM-COMB-v1` (2-stage GHP18 Split-Key KMAC256 XOR + QROM SHAKE256 outer binding), `X-Wing` (`draft-connolly-cfrg-xwing-kem-11`), `CTAI-SIG-COMB-v1`, `RFC 10073` (`ML-DSA-65 + Ed25519`), `XChaCha20-SIV`, Bellare–Hoang §7 `RtC-384` `CMT-4` commitment, `CTAI-DRBG-v1` (`CtaiDrbg`), `CTAI-STE-v2` + `CTAI-RCPT-v1` Malone-Lee non-repudiation receipts, Zero-MPC `SplitKemCustody`/`SplitSigCustody`, fault-injection model, and symbolic ProVerif-to-Rust refinement alignment. | Written cryptographic analysis covering classical/Q1/QROM assumptions, component-failure tolerance, shared-failure limits, and any wire-level or composition recommendations prior to `v1.0.0` freeze. |
| **Track B: Implementation, Side-Channel & 5-Language Binding Review** | Rust `#![no_std]` core safety, strict wire/TLV parsing, owned `FrodoKEM-1344-SHAKE` & `slh_dsa_fast.rs` CT/memory hygiene, line-by-line review of the only two `#[allow(unsafe_code)]` core modules (`hw_guard.rs`, `simd_accel.rs`), `ctai-ffi` C ABI pointer/aliasing/panic/zeroization discipline, `ctai-wasm` linear-memory & slab handle safety, `bindings/java/jni/ctai_jni.c` JNI safety (`-Xcheck:jni`), Java 22–25 Panama FFM `Arena`/`StampedLock` lifecycle, Python `ctypes` & JS/TS wrappers, WAL v2 crash recovery (`replay.rs`), and release build/verifier pipeline. | Finding report categorized by impact, with re-test verification of all remediated Critical/High findings and any finding that contradicts a documented security guarantee. |

**Release-Blocking Policy:** Any unresolved finding that contradicts a documented `ctqc.prod.v1` security guarantee blocks either the `v1.0.0` tag or the affected claim/path, regardless of severity label.

---

## 2. Exact Audit Boundary (`ctqc.prod.v1` vs. Excluded Surfaces)

### 2.1 In-Scope `ctqc.prod.v1` Surface (Code-Enforced)

The v1.0 boundary is enforced in code via the sealed Rust trait `AuditedV1Suite`, private `MinimumPolicy::suite_allowlist` sealed by `MinimumPolicy::production_v1_{sovereign,compact,any}`, compile-time `ExperimentalSuiteAccess` / `RawSeedExportAccess` capability tokens, and `CtaiRng::IS_PER_DRAW_PREDICTION_RESISTANT`:

| Dimension | Exact In-Scope Specification |
|---|---|
| **Envelope Types** | `0x01 SingleRecip` (unsigned + mandatory-sender `StE` Authenticated Objects + recipient-bound `CTAI-RCPT-v1` receipts), `0x02 MultiRecip` (`RoutingHint` + constant-time `Anonymous`), `0x03 Signed` (attached + detached + `verify_twice_hardened`), `0x04 StreamChunk` (`StreamSealer` / `StreamOpener` + linear `VerifiedStreamReceipt` + `AtomicStreamOpener` / `AtomicFileSink`) |
| **Suites** | **`0x0102` (`CTAI-Sovereign-Max-Frodo`):** `X448` + `ML-KEM-1024` + `FrodoKEM-1344-SHAKE` \| `ML-DSA-87` + `SLH-DSA-SHAKE-256f` \| `XChaCha20-SIV` + `KMAC256 RtC-384`<br>**`0x0201` (`CTAI-Interop-XWing`):** `X-Wing` (`X25519 + ML-KEM-768`) \| `RFC 10073` (`ML-DSA-65 + Ed25519`) \| `AES-256-GCM-SIV` + `KMAC256 RtC-384` |
| **Randomness Engine** | **`CtaiDrbg`** exclusively (per-draw `Keccak1600-SpongePRNG` with `forget()` ⊕ `ChaCha20-FKE`, mixing `32 B` fresh OS/host entropy on every draw + `current_fork_epoch()`). Passing `CtaiFastDrbg` under `production_v1_*` fails closed with `PolicyViolation`. |
| **Application Lifecycle & Custody (Rust + 5 SDKs)** | `CTAI-CTX-v1` canonical AAD (`ExpectedContext` with strict 8-byte BE `i64` timestamps), Authenticated vs. Anonymous object APIs, 12-arg recipient-bound `verify_ste_receipt`, `AtomicStreamOpener` (`BoundedMemorySink` capped at `<= 256 MiB` & `<= 65,536` slabs + `AtomicFileSink`), 4-floor `CtqcKeyring`, `DurableFileReplayStore` (WAL v2 `CTAI-RPL-W2\0`, `TX02..CMT2`, sibling `.lock`, strict fail-closed corruption handling), `verifySignedFaultHardened`, and Zero-MPC `SplitKemCustody`/`SplitSigCustody` (Rust core). |
| **Language SDKs** | Rust (`#![no_std]` + `alloc` core; optional `std`), C99/C++17 (`ctai-ffi` / `ctai.h`), Python 3.9+ (`ctqc`), JS/TS (`ctai-wasm`, Node.js & Browser), and Java JEP 238 Multi-Release JAR (Java 17/21 LTS JNI via `ctai_jni.c` + Java 22–25 Panama FFM). |

### 2.2 Explicitly Excluded from Initial v1.0 Audit

| Excluded Component | Enforcement & Deferral Track |
|---|---|
| `0x05 SessionChannel`, `0x07 MerkleBatchSigned`, suites `0x0112`–`0x0114`, `CtaiFastDrbg` | Rejected with `PolicyViolation` under `production_v1_*` across all 5 SDKs; deferred to a dedicated post-v1.0 session/HFT audit phase. *(Note: `ctai-aead::AeadSession` in `crates/ctai-aead/src/session.rs` IS **in-scope** for `ctqc.prod.v1` because `0x01`, `0x02`, and `0x04` call it directly; it is distinct from `ctai-envelope::SessionChannel`.)* |
| `0x0101` / `0x0103` (`HQC-256`, `hqc-kem 0.1.0-rc.0`) | Blocked from `ctqc.prod.v1` due to documented upstream decapsulation sampler timing leaks (`pke.rs:147-150`, `sampling.rs:78-83,135-154`) and pending finalized NIST FIPS 207 (`0x0111`/`0x0115`). |
| `0x08 SeekableArchive` & Opt-In Frontier Modules (`PADMÉ`, Decoy `0x02`, `FlightDeck`, `BUFF`, `CTAI-KEM-COMB-v2`) | Firewalled outside `ctqc.prod.v1` (`0x08` strictly rejected by `production_v1_*`); zero wire impact on `0x01`–`0x04`. |
| `0x0301` (`CNSA-2.0-Strict`) & `0x0F01` (`legacy-mceliece-hybrid-only`) | Excluded from `ctqc.prod.v1`; opt-in compliance/legacy feature paths only. |

### 2.3 Exhaustive `unsafe` & Foreign-Boundary Inventory (In-Scope v1.0)

All core crates enforce `#![forbid(unsafe_code)]` except **two** explicitly scoped modules, plus the three language-interop boundaries:

| File / Crate | Scope | Exact Responsibility to Audit |
|---|---|---|
| [`crates/ctai-primitives/src/hw_guard.rs`](../crates/ctai-primitives/src/hw_guard.rs) | Core (`#[allow(unsafe_code)]`) | Runtime-guarded AArch64 `FEAT_DIT` (`DitGuard::enter()` without `nomem`), `pthread_atfork` `fork_epoch` counter, `set_process_undumpable()`, and opt-in `std` `GuardedSecretBox<T: ZeroValidSecret>` (`mmap`/`VirtualAlloc`, `PROT_NONE`/`PAGE_NOACCESS` guard pages, 16 B canary, `mlock`/`VirtualLock`, `MADV_DONTDUMP`/`MADV_WIPEONFORK`, volatile drop wipe). |
| [`crates/ctai-primitives/src/simd_accel.rs`](../crates/ctai-primitives/src/simd_accel.rs) | Core (`#[allow(unsafe_code)]`) | `0x0102`-reachable runtime-dispatched AVX2 4-way / NEON 2-way `SHAKE256`/`SHAKE128` (`libcrux-sha3`) and AVX2 `FrodoKEM-1344` `u16` matrix kernels (with register/stack wipe + `portable-scalar` bit-for-bit fallback verified by 21 golden digests). |
| [`crates/ctai-ffi/`](../crates/ctai-ffi/src/lib.rs) & [`bindings/c/ctai.h`](../bindings/c/ctai.h) | C99 ABI | Null/zero-length/disjointness guards, `256 MiB` aggregate batch & atomic-stream caps, `catch_unwind` panic barrier, `CtaiBuffer` `[0..cap]` zeroization on `ctai_buffer_free`, opaque handle ownership. |
| [`crates/ctai-wasm/`](../crates/ctai-wasm/src/lib.rs) & [`bindings/js/`](../bindings/js/src/index.mjs) | WASM32 ABI | Linear-memory allocator/zeroizer (`ctai_wasm_dealloc_zeroize`), ABA-proof generation-tagged `SlabTable` handle retirement (explicitly failing closed on slot generation saturation), `64 KiB` scratch wipe in `finally`, `memory.grow()` copy disclosure. |
| [`bindings/java/jni/ctai_jni.c`](../bindings/java/jni/ctai_jni.c) & [`bindings/java/src/`](../bindings/java/src/ai/crimsontide/ctai/Ctqc.java) | Java MR-JAR (17 JNI + 22–25 FFM) | JNI `GetByteArrayElements`/`ReleaseByteArrayElements` & `SecureZeroMemory`/`memset_s`/`explicit_bzero` staging cleanup (`java -Xcheck:jni`); Panama FFM `Arena`, `StampedLock`, `Reference.reachabilityFence`, and restriction of `Linker.Option.critical(false)` strictly to `ctai_version`/`ctai_status_message`. |

---

## 3. Machine-Verifiable Artifact Map

All assurance, inventory, and SBOM/CBOM files below are machine-generated or hash-pinned and verified in CI:

| Artifact | Path | Verification Command |
|---|---|---|
| **Normative Wire & Crypto Spec** | [`SPEC.md`](../SPEC.md) · [`docs/specs/`](specs/) · [`docs/decisions/`](decisions/) | Manual normative reference (`ADR-001`..`ADR-005`) |
| **v1.0 Scope, Threat Model & Shared-Failure Matrix** | [`docs/v1-production-profile.md`](v1-production-profile.md) | Policy & operational contract reference |
| **Tier-1 / Tier-2 Crate & Module Audit Tracker** | [`docs/tier2-audit-checklist.md`](tier2-audit-checklist.md) | Per-component audit tier & known blockers |
| **Release Component & Dependency Inventory** | [`docs/release-inventory-v1.md`](release-inventory-v1.md) ([JSON](release-inventory-v1.json)) | `python ci/generate_release_inventory.py --verify --check-code-bindings` |
| **GSN v3 Claim-to-Evidence Graph** | [`assurance/claims-v1.yaml`](../assurance/claims-v1.yaml) -> [`docs/assurance/claim-to-evidence-matrix-v1.md`](assurance/claim-to-evidence-matrix-v1.md) | `python ci/generate_cbom_cdxa.py --verify` |
| **CycloneDX 1.7 SBOM + CBOM + CDXA** | [`docs/assurance/ctqc-v1-sbom-cbom-cdxa.cdx.json`](assurance/ctqc-v1-sbom-cbom-cdxa.cdx.json) | `python ci/generate_cbom_cdxa.py --verify` · `--self-test` |
| **NIST OSCAL 1.1.3 Assessment Results** | [`docs/assurance/ctqc-v1-oscal-assessment.json`](assurance/ctqc-v1-oscal-assessment.json) | `python ci/generate_cbom_cdxa.py --verify` |
| **ProVerif 2.05 Symbolic Protocol Models** | [`formal/ctai_envelope_v1.pv`](../formal/ctai_envelope_v1.pv) · [`formal/ctai_envelope_v1_sanity.pv`](../formal/ctai_envelope_v1_sanity.pv) · [`formal/ctai_session_v1.pv`](../formal/ctai_session_v1.pv) · [`formal/README.md`](../formal/README.md) | SHA-256 pinned in `claims-v1.yaml` & `release-inventory-v1.json` |
| **Side-Channel Verification Evidence (Gates 3–5)** | [`docs/side-channel-evidence-v1.md`](side-channel-evidence-v1.md) | Gate 3 CI + Gate 4 `dudect_suite` + Gate 5 Docker TIMECOP/BINSEC |
| **5-Language SDK & Rust Core Benchmarks** | [`docs/benchmarks-v0.4-sdk-equivalence.md`](benchmarks-v0.4-sdk-equivalence.md) · [`docs/benchmarks-v0.3.md`](benchmarks-v0.3.md) | `python ci/bench_sdk_marshalling.py --w3-batch-size 64` |
| **Future `hax` Formal Extraction Seam** | [`docs/hax-extraction-roadmap.md`](hax-extraction-roadmap.md) | Post-v1.0 machine-checked Rust-to-F* extraction roadmap |
| **Release Verifier & Supply-Chain Policy** | [`ci/ctqc_verify_release.py`](../ci/ctqc_verify_release.py) · [`.github/workflows/release.yml`](../.github/workflows/release.yml) · [`deny.toml`](../deny.toml) | `python ci/ctqc_verify_release.py --self-test` |

---

## 4. Reproducible Internal Verification Baseline (Pre-Audit)

CTQC strictly distinguishes **automated per-PR CI gates** from **manually invoked local / Docker campaigns** and **pending external review**:

| Assurance Layer | Execution Cadence | Latest Verified Result | Scope & Limitations |
|---|---|---|---|
| **Per-PR CI Suite** (`.github/workflows/ci.yml`, 7 jobs) | Every PR & `main` push | **7/7 jobs green:** `fmt`, strict Clippy (`default`, `portable-scalar`+`soft`, `legacy-mceliece-hybrid-only`, `wasm32` default & `+simd128`), `#![no_std]` `thumbv7em-none-eabihf`, `cargo-deny` v2, 267+ workspace tests + 8 examples + 21 differential golden digests + offline `independent_vectors_suite` (10/10) + `fault_injection_suite` + `negative_abuse_suite` + `fuzz_regression_suite`, Gate 3 ELF/PE disassembly (`1,164` symbols, 0 owned divs, 0 forbidden HW SIMD), 5-language M2 & v0.3 conformance, JEP 238 `jar --validate` MR-JAR, and live Java 17 LTS JVM JNI + MR-JAR runtime test (`-Xcheck:jni`). | Automated regression baseline; excludes `dudect_` timing tests (`--skip dudect_`) and heavy Docker containers. |
| **4-Lineage Independent Oracles** (`ci/run_independent_oracles_docker.sh`) | Manual / Docker | **11/11 live bidirectional checks PASS** (`rust:1.100.1-slim-trixie`, OpenSSL `3.5.10`, Botan `3.12.0` incl. live `FrodoKEM-1344-SHAKE`, RustCrypto `slh-dsa 0.2.0`) + `10/10` offline vectors. | Cross-checks primitive & standard interop across 4 independent codebases; does not prove custom combiner proofs. |
| **ProVerif 2.05 Symbolic Proofs** (`formal/*.pv`) | Manual / Docker | **`ctai_envelope_v1.pv`:** `16/16` security queries true (`0` warnings/errors, SHA-256 `0a279d4d36...`). **`ctai_envelope_v1_sanity.pv`:** `7/7` non-vacuity reachability witnesses reachable (`84s`, SHA-256 `810f4c5c1c...`). *(Opt-in `ctai_session_v1.pv`: `20/20` security + `9/9` non-vacuity, SHA-256 `12c1e2dbcb...`.)* | Idealized Dolev–Yao symbolic model; does not prove computational QROM bounds, side channels, or Rust-to-ProVerif refinement. |
| **Gate 4 Statistical CT** (`dudect_suite.rs`, `ctqc.gate4.ct-report.v2`) | Manual / Local | **21/21 classes PASS** paired/batched cropped Welch (`|t| < 4.5`) + 10-quantile `SILENT`/`RTLF` (`z_excess <= t_crit`, `alpha_fwer = 0.01`) + **5/5** fail-closed analyzer self-tests (`equivalence_established = 0` on non-isolated workstation). | Empirical regression evidence on tested x86-64 host/compiler; not a universal hardware CT proof. |
| **Gate 5 Dynamic Valgrind TIMECOP** (`ci/run_timecop_binsec.sh --valgrind-only`) | Manual / Docker | **`valgrind-3.24.0` (`--xml=yes --leak-check=full`):** Stage 1 `strict-seal`: `0 errors`, `0 leaks`; Stage 2 `taint-open` structured XML audit: `status=RUNNING->FINISHED`, `total=209`, `unexpected=0` (auth-verdict declassification narrowed to `ctai_primitives::declassify_auth_verdict`). | Dynamic trace-level check on Linux x86-64 ELF; symbolic `BINSEC/Rel`, `BINSEC/Haunted`, and `cargo-checkct` campaign still pending. |
| **Seeded Coverage-Guided `libFuzzer`** (`fuzz/`, `-max_len=262144`) | Manual / Docker | **5/5 targets PASS, `1,648,588` live executions, `0` crashes, `0` ASan errors** across `71` deterministic seeds (up to `79,001 B` signed `0x0102` envelopes): `fuzz_envelope_parse` (`23,238`), `fuzz_keys_and_tlv` (`1,611,942`), `fuzz_merkle_proof` (`8,684`), `fuzz_session_channel` (`203`, `cov=8496`), `fuzz_plan_and_mutate` (`4,521`, `cov=11131`). | Short 30s/target pre-audit smoke campaign; multi-hour nightly fuzzing remains a pre-v1.0 exit criterion. |
| **Bounded Model Checking (`Kani 0.68.0` / `CBMC 6.11.0`)** (`crates/ctai-envelope/src/kani_proofs.rs`) | Manual / Docker | **2 / 7 harnesses live-verified (`--no-default-features --features portable-scalar` + RustCrypto `soft` + `-Z stubbing`):** `proof_production_v1_policy_exact_allowlist` (`0 of 43,547 failed`, `38.7s`) and `proof_validate_attached_sig_policy_no_silent_downgrade` (`0 of 754 failed`, `14.5s`, `sha3_512` stubbed). Remaining 5 parser/sink harnesses refactored to concrete-allocation bounds and pending Linux CI/Docker execution (`OPEN-3`). | Bounded symbolic verification over wire/TLV/policy/context/receipt/sink invariants; does not cover full cryptographic primitives. |

---

## 5. Known Open Pre-v1.0 Blockers & Specific Reviewer Questions

### 5.1 Open Pre-v1.0 Release Blockers (Tracked Transparently)

1. **Independent Third-Party Cryptographic & Implementation Audit:** No external review has been completed yet (`OPEN-1`).
2. **Upstream `libcrux-sha3 0.0.12` Zeroization Gap (`OPEN-2`):** `Shake256Xof` and `CShake256` keep internal sponge state private without `ZeroizeOnDrop`, and batched AVX2 `x4` / NEON `x2` `SHAKE` stack buffers are not scrubbed on return (relevant to secret inputs such as `SLH-DSA` chains). Tracked for upstream remediation or a reviewed zeroizing wrapper prior to `v1.0.0`.
3. **Unaudited Upstream Composition & Pre-Release Dependencies:** `aes-gcm-siv 0.12.1` (composition crate unaudited upstream; `blind_tag_on_p_mismatch` mitigation in place and removed from `MultiRecip` DEK wrapping) and `x448 0.14.0-pre.12` (pre-release RustCrypto crate) require specialist review and upstream stabilization tracking.
4. **Pending Linux CI / Pre-Release Campaigns (`OPEN-3`, `OPEN-4`):** Full live `Miri`, symbolic `BINSEC/Rel` + `BINSEC/Haunted` + `cargo-checkct` (`ci/run_checkct_binsec_docker.sh`), and sustained multi-hour nightly `libFuzzer` campaigns.

### 5.2 Targeted Questions for External Auditors

**For Track A (Cryptographic & Protocol Reviewers):**
1. Does the 2-stage `CTAI-KEM-COMB-v1` construction (`combine_two_stage` in `crates/ctai-combiners/src/kem_combiner.rs`) cleanly preserve IND-CCA2 (via GHP18 Split-Key `KMAC256` XOR) and QROM `MAL-BIND-K-PK`/`MAL-BIND-K-CT` (via outer `SHAKE256` over `S_xor || transcript`) under the exact domain tags and canonical wire encodings shipped for `0x0102`, or should any transcript encoding be tightened before `v1.0.0`?
2. Does `XChaCha20-SIV` (`crates/ctai-aead/src/xchacha_siv.rs`) composed with Bellare–Hoang §7 `RtC-384` (`crates/ctai-aead/src/rtc_cmt4.rs`, `AeadSession`) achieve both Q1 MRAE and 384-bit chosen-key `CMT-4` without subtle cross-domain collisions between `0x01`, `0x02` DEK wrap, and `0x04`?
3. Are there any subtle recipient-substitution, context-confusion, or non-repudiation gaps in `CTAI-STE-v2` + `CTAI-RCPT-v1` (`crates/ctai-envelope/src/object_api.rs`), or in Zero-MPC `SplitKemCustody` / `SplitSigCustody` (`crates/ctai-combiners/src/split_custody.rs`)?
4. Are the threat-model assumptions and boundaries documented for `CtaiDrbg` (defense-in-depth dual-PRNG, distinct from NIST SP 800-90C) and signature fault defenses (`fault_guard.rs`, `ml_dsa.rs`, `slh_dsa_fast.rs`) accurately stated and free of exploitable edge cases?

**For Track B (Implementation, Side-Channel & Binding Reviewers):**
1. Do owned `frodokem.rs`, `slh_dsa_fast.rs`, `xchacha_siv.rs`, `rtc_cmt4.rs`, and `multi.rs` (`unwrap_dek_ct` + anonymous recipient loop) exhibit any secret-dependent branches, secret-indexed memory accesses, or compiler-introduced timing leaks on x86-64 or AArch64 release builds?
2. Are the two `#[allow(unsafe_code)]` core modules (`hw_guard.rs` and `simd_accel.rs`) sound across Linux, macOS, Windows, and AArch64, including `GuardedSecretBox<T: ZeroValidSecret>` fork-wipe semantics (`is_fork_wiped()`), guard-page layout, and SIMD register/stack wiping?
3. Do `ctai-ffi`, `ctai-wasm`, `bindings/java/jni/ctai_jni.c`, Java Panama FFM (`Ctqc.java`), Python (`ctqc`), and JS/TS (`index.mjs`) preserve memory safety, handle-lifetime safety, buffer zeroization, and identical policy enforcement under adversarial inputs, concurrency, and exception/cancellation paths?
4. Does `DurableFileReplayStore` (`crates/ctai-envelope/src/replay.rs`) preserve durability, strict fail-closed checksum/corruption rejection, and replay uniqueness across crashes, concurrent processes, and compaction boundaries?

---

## 6. Copy-Paste Auditor Quickstart Commands

All verification commands below run against a fresh checkout with zero proprietary infrastructure:

```bash
# 1. Core formatting, strict Clippy (default, scalar+soft, wasm32), #![no_std], and unit/integration suites
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo check -p ctai-primitives -p ctai-aead -p ctai-combiners -p ctai-envelope \
  --target thumbv7em-none-eabihf --no-default-features --locked
cargo test --workspace --locked -- --skip dudect_

# 2. Machine-verified inventory, CycloneDX 1.7 CBOM/CDXA, OSCAL 1.1.3, and offline release verifier self-tests
python3 ci/generate_release_inventory.py --verify --check-code-bindings
python3 ci/generate_cbom_cdxa.py --verify
python3 ci/generate_cbom_cdxa.py --self-test
python3 ci/ctqc_verify_release.py --self-test

# 3. Gate 3 static disassembly & pure-scalar --forbid-hw-simd scan
cargo build --release -p ctai-verify --bin ctai-verify-harness --locked
python3 ci/check_no_secret_div.py --binary target/release/ctai-verify-harness --audit-all-crypto-deps
RUSTFLAGS='--cfg aes_backend="soft" --cfg chacha20_backend="soft" --cfg polyval_backend="soft" --cfg keccak_backend="soft"' \
  cargo build --release -p ctai-verify --bin ctai-verify-harness --features portable-scalar --locked
python3 ci/check_no_secret_div.py --binary target/release/ctai-verify-harness --audit-all-crypto-deps --forbid-hw-simd

# 4. Gate 4 paired/batched 10-quantile SILENT/RTLF + Welch statistical CT report (controlled host recommended)
CTQC_CT_REPORT_PATH=target/ct-report-release.json \
  cargo test --release -p ctai-verify --test dudect_suite --locked -- --test-threads=1 --nocapture

# 5. Docker heavy gates: 4-lineage independent oracles, Valgrind TIMECOP XML, and BINSEC dry-run/full
bash ci/run_independent_oracles_docker.sh
bash ci/run_timecop_docker.sh
bash ci/run_checkct_binsec_docker.sh --syntax-check
bash ci/run_checkct_binsec_docker.sh --dry-run

# 6. Offline release-bundle verification with pinned out-of-band verifying-key SHA-256
python3 ci/ctqc_verify_release.py \
  --bundle /path/to/release-bundle \
  --vk /path/to/pinned-release-vk.bin \
  --expected-vk-sha256 <OUT_OF_BAND_PINNED_SHA256>
```
