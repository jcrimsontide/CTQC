# CTQC v1.0 External Security Audit Handoff Pack

> **Status:** Audit-Ready Pre-v1.0 Alpha (`0.2.0-alpha.1`) — Independent Third-Party Audit **Pending** (`pending_independent_external_audit`)  
> **Target Profile:** `ctqc.prod.v1` (`0x01`–`0x04` over `0x0102` and `0x0201` across Rust, C99/C++17, Python, JS/TS WASM, and Java JEP 238 MR-JAR)  
> **Organization / License:** CrimsontideAI Limited · Dual-licensed `Apache-2.0 OR MIT`  
> **Normative References:** [`SPEC.md`](../SPEC.md) · [`docs/v1-production-profile.md`](v1-production-profile.md) · [`docs/release-inventory-v1.md`](release-inventory-v1.md) · [`docs/assurance/claim-to-evidence-matrix-v1.md`](assurance/claim-to-evidence-matrix-v1.md)

## In Plain English

This document is the starting packet for independent security auditors reviewing **CTQC** before `v1.0.0`. Instead of asking reviewers to audit every experimental feature at once, CTQC draws a hard, code-enforced fence around its **v1.0 Production Profile (`ctqc.prod.v1`)**: four envelope types (`0x01`–`0x04`), two cryptographic suites (`0x0102` Sovereign and `0x0201` Compact), one strict DRBG (`CtaiDrbg`), and five language SDKs. Everything experimental (`0x05`, `0x07`, `0x08`, `HQC-256`, and high-frequency suites) is rejected by production policies and deferred to later review.

CTQC is **not** FIPS 140-3 validated and has **not** yet completed an independent external audit. Every automated check, manual/Docker verification campaign, formal model, and open blocker below is stated explicitly so reviewers can reproduce and test every claim against the shipped code.

---

## 1. Recommended Two-Track External Audit Engagement

We recommend splitting pre-v1.0 review into two complementary tracks (which may share reviewers while keeping clear deliverables and sign-off criteria):

| Track | Core Scope | Mandatory Deliverables |
|---|---|---|
| **Track A: Cryptographic & Protocol Review** | Hybrid KEM/sig combiners (`CTAI-KEM-COMB-v1`, `X-Wing`, `CTAI-SIG-COMB-v1`, `RFC 10073`), `XChaCha20-SIV` + `RtC-384` `CMT-4`, `CtaiDrbg`, `CTAI-STE-v2` + `CTAI-RCPT-v1`, Zero-MPC split custody, fault model, and ProVerif-to-Rust alignment. | Written analysis of classical/Q1/QROM assumptions, component-failure tolerance, shared-failure limits, and any pre-freeze wire or composition fixes. |
| **Track B: Implementation, Side-Channel & 5-Language Bindings** | `#![no_std]` core parsing & owned `FrodoKEM-1344`/`slh_dsa_fast` CT hygiene, the two `unsafe` core modules (`hw_guard.rs`, `simd_accel.rs`), `ctai-ffi`, `ctai-wasm`, Java MR-JAR (`ctai_jni.c` + FFM), Python/JS wrappers, WAL v3 crash recovery, and release verification. | Impact-rated finding report with re-test sign-off on all Critical/High fixes and any finding contradicting a documented guarantee. |

**Release-Blocking Policy:** Any unresolved finding that contradicts a documented `ctqc.prod.v1` security guarantee blocks either the `v1.0.0` tag or the affected claim/path, regardless of severity label.

---

## 2. Exact Audit Boundary (`ctqc.prod.v1` vs. Excluded Surfaces)

### 2.1 In-Scope `ctqc.prod.v1` Surface (Code-Enforced)

The v1.0 boundary is enforced in code via the sealed Rust profile-membership trait `V1ProfileSuite` (renamed from `AuditedV1Suite` so the API name does not imply a completed external audit), private `MinimumPolicy::suite_allowlist` sealed by `production_v1_{sovereign,compact,any}`, compile-time `ExperimentalSuiteAccess` / `RawSeedExportAccess` tokens, and `CtaiRng::IS_PER_DRAW_PREDICTION_RESISTANT`:

| Dimension | Exact In-Scope Specification |
|---|---|
| **Envelope Types** | `0x01 SingleRecip` (unsigned + mandatory-sender `StE` objects + `CTAI-RCPT-v1` receipts), `0x02 MultiRecip` (`RoutingHint` + CT `Anonymous`), `0x03 Signed` (attached/detached + `verify_twice_hardened`), `0x04 StreamChunk` (streaming + `AtomicStreamOpener` / `AtomicFileSink`). |
| **Suite `0x0102` (Sovereign)** | `X448` + `ML-KEM-1024` + `FrodoKEM-1344-SHAKE` · `ML-DSA-87` + `SLH-DSA-SHAKE-256f` · `XChaCha20-SIV` + `KMAC256 RtC-384`. |
| **Suite `0x0201` (Compact)** | `X-Wing` (`X25519 + ML-KEM-768`) · `RFC 10073` (`ML-DSA-65 + Ed25519`) · `AES-256-GCM-SIV` + `KMAC256 RtC-384`. |
| **Randomness Engine** | **`CtaiDrbg`** exclusively (per-draw `Keccak1600-SpongePRNG` with `forget()` ⊕ `ChaCha20-FKE`, `32 B` OS entropy per draw + `current_fork_epoch()`). Passing `CtaiFastDrbg` under `production_v1_*` fails closed (`PolicyViolation`). |
| **Application Layer & Lifecycle** | `CTAI-CTX-v1` canonical AAD (8-byte BE `i64` timestamps), Authenticated vs. Anonymous object APIs, recipient-bound `verify_ste_receipt`, `AtomicStreamOpener` (`<= 256 MiB`, `<= 65,536` slabs), 4-floor `CtqcKeyring`, WAL v3 `DurableFileReplayStore`, fault-hardened verify, and Zero-MPC split custody (Rust). |
| **Language SDKs** | Rust (`no_std` + `alloc`, optional `std`), C99/C++17 (`ctai-ffi`), Python 3.9+ (`ctqc`, incl. `ProductionV1Client`), JS/TS (`ctai-wasm`, incl. `createProductionV1Client`), and Java MR-JAR (Java 17/21 JNI full `ctqc.prod.v1` parity + Java 22–25 Panama FFM + `CtqcRuntimeInfo`). |

*Notes on PR #14 hardening inside `ctqc.prod.v1`:*
- **Replay WAL v3 (`CTAI-RPL-W3`):** `DurableFileReplayStore` uses an embedded dual-slot (A/B) 128-byte checksummed commit superblock (`bytes 0..256`), hash-chained `TX03..CMT3` frames with authenticated frame headers (`frame_hdr_hash` verified before trusting record count), and fail-closed `CorruptWal` rejection without modifying the file. Parent-directory `sync_all()` runs on Unix (Windows/non-Unix directory durability relies on OS/filesystem guarantees), and the WAL commits replay records only (not external DB mutations).
- **`GuardedSecretBox<T>`:** Zeroizes the constructor temporary on success and error, adds in-place `try_new_with` and source-scrubbing `try_from_mut`, and removes unchecked `Deref`/`DerefMut` so every access flows through checked `try_as_ref()` / `try_as_mut()`.
- **SDK Contract Hardening:** Java 17/21 LTS (JNI) covers the full `ctqc.prod.v1` `0x01`–`0x04` surface (`seal`, `open`, `openExpanded`, `multiSeal`, `multiOpen`, `sign`, `verify`, streams, authenticated objects, StE receipts, atomic streams, fault-hardened verify), `CtqcRuntimeInfo` exposes runtime capability checks (`supportsProductionV1()`, `supportsSessionChannel()`, `supportsMerkleBatch()`, `supportsParallelBatch()`), JNI `keygen_common` scrubs `jseed` on allocation failure, and JS/WASM `openAtomicStreamExpanded` rejects `requireSenderSignature: true` with `PolicyViolation`.

### 2.2 Explicitly Excluded from Initial v1.0 Audit

| Excluded Component | Enforcement & Deferral Track |
|---|---|
| `0x05 SessionChannel`, `0x07 MerkleBatchSigned`, `0x0112`–`0x0114`, `CtaiFastDrbg` | Rejected with `PolicyViolation` under `production_v1_*` across all 5 SDKs; deferred to a post-v1.0 session/HFT audit. *(Note: `ctai-aead::AeadSession` IS in-scope for `ctqc.prod.v1` because `0x01`/`0x02`/`0x04` call it directly.)* |
| `0x0101` / `0x0103` (`HQC-256`, `hqc-kem 0.1.0-rc.0`) | Blocked from `ctqc.prod.v1` due to upstream decapsulation sampler timing leaks (`pke.rs:147-150`, `sampling.rs:78-83,135-154`) and pending finalized FIPS 207 (`0x0111`/`0x0115`). |
| `0x08 SeekableArchive` & M5 Frontier (`PADMÉ`, Decoy `0x02`, `FlightDeck`, `BUFF`, `KEM-COMB-v2`) | Firewalled outside `ctqc.prod.v1` (`0x08` rejected by `production_v1_*`); zero wire impact on `0x01`–`0x04`. |
| `0x0301` (`CNSA-2.0-Strict`) & `0x0F01` (`legacy-mceliece-hybrid-only`) | Excluded from `ctqc.prod.v1`; opt-in compliance/legacy feature paths only. |

### 2.3 Exhaustive `unsafe` & Foreign-Boundary Inventory (In-Scope v1.0)

All core crates enforce `#![forbid(unsafe_code)]` except **two** explicitly scoped modules, plus the three language-interop boundaries:

| File / Crate | Scope | Exact Responsibility to Audit |
|---|---|---|
| [`crates/ctai-primitives/src/hw_guard.rs`](../crates/ctai-primitives/src/hw_guard.rs) | Core (`#[allow(unsafe_code)]`) | AArch64 `FEAT_DIT` (`DitGuard::enter()` without `nomem`), `pthread_atfork` `fork_epoch`, `set_process_undumpable()`, and `GuardedSecretBox<T>` (guard pages, canary, `try_new_with`/`try_from_mut`, checked `try_as_ref`/`try_as_mut`, `mlock`, wipe). |
| [`crates/ctai-primitives/src/simd_accel.rs`](../crates/ctai-primitives/src/simd_accel.rs) | Core (`#[allow(unsafe_code)]`) | `0x0102`-reachable AVX2 4-way / NEON 2-way `SHAKE256`/`SHAKE128` (`libcrux-sha3`) and AVX2 `FrodoKEM-1344` `u16` kernels (register/stack wipe + `portable-scalar` 21-digest equivalence). |
| [`crates/ctai-ffi/`](../crates/ctai-ffi/src/lib.rs) & [`bindings/c/ctai.h`](../bindings/c/ctai.h) | C99 ABI | Null/zero-length/disjointness guards, `256 MiB` batch & atomic-stream caps, `catch_unwind` panic barrier, `CtaiBuffer` `[0..cap]` zeroization on `ctai_buffer_free`, and opaque handle ownership. |
| [`crates/ctai-wasm/`](../crates/ctai-wasm/src/lib.rs) & [`bindings/js/`](../bindings/js/src/index.mjs) | WASM32 ABI | Linear-memory wipe (`ctai_wasm_dealloc_zeroize`), ABA-proof `SlabTable` handle retirement (fail-closed on saturation), `64 KiB` scratch wipe in `finally`, `requireSenderSignature` rejection on atomic streams, and `memory.grow()` disclosure. |
| [`bindings/java/jni/ctai_jni.c`](../bindings/java/jni/ctai_jni.c) & [`bindings/java/src/`](../bindings/java/src/ai/crimsontide/ctai/Ctqc.java) | Java MR-JAR (17 JNI + 22–25 FFM) | JNI staging wipe + `keygen_common` `jseed` scrub on alloc failure (`-Xcheck:jni`); Panama FFM `Arena`, `StampedLock`, `reachabilityFence`, and `critical(false)` restricted strictly to `ctai_version`/`ctai_status_message`. |

---

## 3. Machine-Verifiable Artifact Map

All assurance, inventory, and SBOM/CBOM files below are machine-generated or hash-pinned and verified in CI:

| Artifact | Path | Verification Command |
|---|---|---|
| **Normative Wire & Crypto Spec** | [`SPEC.md`](../SPEC.md) · [`docs/specs/`](specs/) · [`docs/decisions/`](decisions/) | Manual normative reference (`ADR-001`..`ADR-005`) |
| **v1.0 Scope, Threat Model & Shared-Failure Matrix** | [`docs/v1-production-profile.md`](v1-production-profile.md) | Policy & operational contract reference |
| **Tier-1 / Tier-2 Crate & Module Audit Tracker** | [`docs/tier2-audit-checklist.md`](tier2-audit-checklist.md) | Per-component audit tier & known blockers |
| **Release Component & Dependency Inventory** | [`docs/release-inventory-v1.md`](release-inventory-v1.md) ([JSON](release-inventory-v1.json)) | `python ci/generate_release_inventory.py --verify --check-code-bindings` |
| **GSN v3 Claim-to-Evidence Graph** | [`assurance/claims-v1.yaml`](../assurance/claims-v1.yaml) -> [`claim-to-evidence-matrix-v1.md`](assurance/claim-to-evidence-matrix-v1.md) | `python ci/generate_cbom_cdxa.py --verify` |
| **CycloneDX 1.7 SBOM + CBOM + CDXA** | [`ctqc-v1-sbom-cbom-cdxa.cdx.json`](assurance/ctqc-v1-sbom-cbom-cdxa.cdx.json) | `python ci/generate_cbom_cdxa.py --verify` · `--self-test` |
| **NIST OSCAL 1.1.3 Assessment Results** | [`ctqc-v1-oscal-assessment.json`](assurance/ctqc-v1-oscal-assessment.json) | `python ci/generate_cbom_cdxa.py --verify` |
| **ProVerif 2.05 Symbolic Protocol Models** | [`ctai_envelope_v1.pv`](../formal/ctai_envelope_v1.pv) · [`_sanity.pv`](../formal/ctai_envelope_v1_sanity.pv) · [`ctai_session_v1.pv`](../formal/ctai_session_v1.pv) | SHA-256 pinned in `claims-v1.yaml` & `release-inventory-v1.json` |
| **Side-Channel Verification Evidence (Gates 3–5)** | [`docs/side-channel-evidence-v1.md`](side-channel-evidence-v1.md) | Gate 3 CI + Gate 4 `dudect_suite` + Gate 5 Docker TIMECOP/BINSEC |
| **5-Language SDK & Rust Core Benchmarks** | [`benchmarks-v0.4-sdk-equivalence.md`](benchmarks-v0.4-sdk-equivalence.md) · [`benchmarks-v0.3.md`](benchmarks-v0.3.md) | `python ci/bench_sdk_marshalling.py --w3-batch-size 64` |
| **Future `hax` Formal Extraction Seam** | [`docs/hax-extraction-roadmap.md`](hax-extraction-roadmap.md) | Post-v1.0 machine-checked Rust-to-F* extraction roadmap |
| **Release Verifier & Supply-Chain Policy** | [`ci/ctqc_verify_release.py`](../ci/ctqc_verify_release.py) · [`release.yml`](../.github/workflows/release.yml) · [`deny.toml`](../deny.toml) | `python ci/ctqc_verify_release.py --self-test` |

---

## 4. Reproducible Internal Verification Baseline (Pre-Audit)

CTQC strictly separates **automated per-PR CI gates** from **manually invoked local / Docker campaigns** and **pending external review**:

| Assurance Layer | Cadence | Latest Verified Result | Scope & Limitations |
|---|---|---|---|
| **Per-PR CI Suite** (`.github/workflows/ci.yml`) | Every PR & `main` | **7/7 jobs green:** `fmt`, strict Clippy (default, scalar+`soft`, `wasm32`), `#![no_std]` ARM, `cargo-deny`, 267+ tests, Gate 3 (`1,164` symbols), 5-lang M2/v0.3 conformance, MR-JAR `jar --validate`, Java 17 JNI `-Xcheck:jni`. | Automated regression baseline; excludes `dudect_` timing tests (`--skip dudect_`) and heavy Docker runs. |
| **4-Lineage Independent Oracles** (`run_independent_oracles_docker.sh`) | Manual / Docker | **11/11 live bidirectional checks PASS** (OpenSSL `3.5.10`, Botan `3.12.0` incl. live `FrodoKEM-1344-SHAKE`, `slh-dsa 0.2.0`) + `10/10` offline vectors. | Cross-checks primitive interop across 4 independent codebases; does not prove custom combiner proofs. |
| **ProVerif 2.05 Symbolic Proofs** (`formal/*.pv`) | Manual / Docker | `ctai_envelope_v1.pv`: `16/16` true (`0` warnings); `_sanity.pv`: `7/7` non-vacuity (`84s`). Opt-in `ctai_session_v1.pv`: `20/20` + `9/9`. | Idealized Dolev–Yao symbolic model; does not prove computational QROM bounds, CT, or Rust refinement. |
| **Gate 4 Statistical CT** (`dudect_suite.rs`, `ct-report.v2`) | Manual / Local | **21/21 classes PASS** paired/batched Welch (`\|t\| < 4.5`) + 10-quantile `SILENT`/`RTLF` (`alpha_fwer = 0.01`) + **5/5** fail-closed self-tests (`equivalence_established = 0` on non-isolated host). | Empirical regression evidence on tested x86-64 host/compiler; not a universal hardware CT proof. |
| **Gate 5 Valgrind TIMECOP & BINSEC/Rel** (`run_timecop_binsec.sh`, `run_checkct_binsec_docker.sh`) | Nightly CI & Docker | **TIMECOP PASS** (`valgrind-3.24.0` XML: Stage 1 `strict-seal` `0` errors / `0` leaks; Stage 2 `taint-open` `total=209`, `unexpected=0`) + **BINSEC/Rel `cargo-checkct` PASS (`11/11` `SECURE`, `16.68M` unrolled x86-64 insns, `0` SMT timeouts)** across primitives, AEAD, and combiners. | Dynamic + symbolic CT on Linux x86-64 ELF; speculative `BINSEC/Haunted` (`-sse-spectre-pht`/`-stl`) absent in mainline `binsec dfe4739` and honestly skipped; `binsec_ct.ini` hits glibc PLT stubs (`50/50` CF + `533/533` mem on visited paths). |
| **Seeded `libFuzzer`** (`fuzz/`, `-max_len=262144`) | Nightly CI & Docker | **5/5 targets PASS, `1,648,588` executions, `0` crashes, `0` ASan errors** across `71` seeds (up to `79,001 B` signed `0x0102` envelopes); automated in `.github/workflows/nightly-assurance.yml`. | 30s/target pre-audit smoke run completed + 300s/target nightly CI configured; sustained multi-hour nightly fuzzing remains tracked (`OPEN-4`). |
| **Bounded Model Checking & Miri UB** (`Kani 0.68.0` / `CBMC 6.11.0`, `Miri`) | Nightly CI & Docker | **Kani `11/11` harnesses PASS (`0` of `50,256` checks failed, `451s`)** + **Miri `-Zmiri-strict-provenance` `51/51` tests PASS (`0` UB)** across `ctai-primitives` (`29/29`), `ctai-aead` (`15/15`), and `ctai-envelope` (`7/7`, incl. pure in-memory WAL v3); automated in `.github/workflows/nightly-assurance.yml`. | Bounded symbolic verification over wire/TLV/policy/context/receipt/sink invariants and pure-Rust UB checks (OS `mmap` syscalls in `hw_guard.rs` are audited separately); not a full cryptographic proof. |

*Per-target `libFuzzer` smoke counts:* `fuzz_envelope_parse` (`23,238`), `fuzz_keys_and_tlv` (`1,611,942`), `fuzz_merkle_proof` (`8,684`), `fuzz_session_channel` (`203`, `cov=8496`), `fuzz_plan_and_mutate` (`4,521`, `cov=11131`). *Pinned ProVerif SHA-256 prefixes:* `ctai_envelope_v1.pv` (`0a279d4d36...`), `ctai_envelope_v1_sanity.pv` (`810f4c5c1c...`), `ctai_session_v1.pv` (`12c1e2dbcb...`).

---

## 5. Known Open Pre-v1.0 Blockers & Specific Reviewer Questions

### 5.1 Open Pre-v1.0 Release Blockers (Tracked Transparently)

1. **Independent Third-Party Cryptographic & Implementation Audit (`OPEN-1`):** No external review has been completed yet.
2. **Upstream `libcrux-sha3 0.0.12` Zeroization Gap (`OPEN-2`, Narrowed):** One-shot and streaming `KMAC256` & `SHAKE256` in `ctai-primitives/src/hash.rs` now execute on CTQC's owned `ZeroizeOnDrop` `Keccak-f[1600]` sponges (`libcrux-kmac 0.0.3` is dev-only test oracle). Remaining `OPEN-2` scope covers upstream `libcrux-sha3 0.0.12` one-shot `sha256`/`sha512` stack sponges, batched AVX2 `x4` / NEON `x2` `SHAKE` stack buffers (`simd_accel.rs`, relevant to `SLH-DSA` chains), and internal `libcrux-ml-kem` / `libcrux-ml-dsa` sponge locals.
3. **Unaudited Upstream Composition & Pre-Release Dependencies:** `aes-gcm-siv 0.12.1` (composition crate unaudited upstream; `blind_tag_on_p_mismatch` mitigation in place and removed from `MultiRecip` DEK wrapping) and `x448 0.14.0-pre.12` (pre-release RustCrypto crate) require specialist review and upstream stabilization tracking.
4. **Ongoing Nightly Linux CI & Sustained Fuzzing (`OPEN-3`, `OPEN-4`):** All `11/11` Kani proofs, `51/51` Miri tests, and `11/11` BINSEC/Rel `cargo-checkct` targets are live-verified locally in Docker and automated in [`.github/workflows/nightly-assurance.yml`](../.github/workflows/nightly-assurance.yml); recurring nightly Linux CI runs, speculative `BINSEC/Haunted` (absent in mainline `binsec dfe4739`), and sustained multi-hour `libFuzzer` campaigns remain tracked before `v1.0.0`.

### 5.2 Targeted Questions for External Auditors

**For Track A (Cryptographic & Protocol Reviewers):**
1. Does the 2-stage `CTAI-KEM-COMB-v1` construction (`combine_two_stage` in `crates/ctai-combiners/src/kem_combiner.rs`) cleanly preserve IND-CCA2 (via GHP18 Split-Key `KMAC256` XOR) and QROM `MAL-BIND-K-PK`/`MAL-BIND-K-CT` (via outer `SHAKE256` over `S_xor || transcript`) under the exact domain tags and canonical wire encodings shipped for `0x0102`, or should any transcript encoding be tightened before `v1.0.0`?
2. Does `XChaCha20-SIV` (`crates/ctai-aead/src/xchacha_siv.rs`) composed with Bellare–Hoang §7 `RtC-384` (`crates/ctai-aead/src/rtc_cmt4.rs`, `AeadSession`) achieve both Q1 MRAE and 384-bit chosen-key `CMT-4` without subtle cross-domain collisions between `0x01`, `0x02` DEK wrap, and `0x04`?
3. Are there any subtle recipient-substitution, context-confusion, or non-repudiation gaps in `CTAI-STE-v2` + `CTAI-RCPT-v1` (`crates/ctai-envelope/src/object_api.rs`), or in Zero-MPC `SplitKemCustody` / `SplitSigCustody` (`crates/ctai-combiners/src/split_custody.rs`)?
4. Are the threat-model assumptions and boundaries documented for `CtaiDrbg` (defense-in-depth dual-PRNG, distinct from NIST SP 800-90C) and signature fault defenses (`fault_guard.rs`, `ml_dsa.rs`, `slh_dsa_fast.rs`) accurately stated and free of exploitable edge cases?

**For Track B (Implementation, Side-Channel & Binding Reviewers):**
1. Do owned `frodokem.rs`, `slh_dsa_fast.rs`, `xchacha_siv.rs`, `rtc_cmt4.rs`, and `multi.rs` (`unwrap_dek_ct` + anonymous recipient loop) exhibit any secret-dependent branches, secret-indexed memory accesses, or compiler-introduced timing leaks on x86-64 or AArch64 release builds?
2. Are the two `#[allow(unsafe_code)]` core modules (`hw_guard.rs` and `simd_accel.rs`) sound across Linux, macOS, Windows, and AArch64, including `GuardedSecretBox<T: ZeroValidSecret>` (`try_new_with`, `try_from_mut`, checked `try_as_ref`/`try_as_mut`, fork-wipe semantics), guard-page layout, and SIMD register/stack wiping?
3. Do `ctai-ffi`, `ctai-wasm`, `bindings/java/jni/ctai_jni.c` (including `keygen_common` `jseed` scrub on allocation failure), Java Panama FFM (`Ctqc.java`), Python (`ctqc`), and JS/TS (`index.mjs`) preserve memory safety, handle-lifetime safety, buffer zeroization, and identical policy enforcement under adversarial inputs, concurrency, and exception/cancellation paths?
4. Does `DurableFileReplayStore` (`crates/ctai-envelope/src/replay.rs`, WAL v3 `CTAI-RPL-W3`) preserve durability, strict fail-closed `CorruptWal` rejection (superblock A/B checksums, `frame_hdr_hash`, hash-chained `TX03..CMT3` frames), and replay uniqueness across crashes, concurrent processes, and compaction boundaries?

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
