# CTQC `hax` Formal Extraction Roadmap (`Rust -> F* / ProVerif`)

> **Status:** Roadmap & Extraction Seam Specification (**NOT YET EXTRACTED OR MACHINE-CHECKED WITH `hax`**)
> **Parent Spec:** [`SPEC.md`](../SPEC.md) §3 · **Assurance Graph:** [`assurance/claims-v1.yaml`](../assurance/claims-v1.yaml) · **Formal Models:** [`formal/README.md`](../formal/README.md) · **Kani Harnesses:** [`crates/ctai-envelope/src/kani_proofs.rs`](../crates/ctai-envelope/src/kani_proofs.rs) · **v1.0 Scope:** [`docs/v1-production-profile.md`](v1-production-profile.md)

This document defines the architectural roadmap for closing the **model-to-code refinement gap** in **CTQC (Crimsontide Quantum Cryptographic)** using [`hax`](https://github.com/hacspec/hax) (`Rust -> F*` and `Rust -> ProVerif`) over a thin, pure, `#![no_std]` extraction seam.

> **Honest Status Notice:** As of `0.2.0-alpha.1`, **no CTQC crate has been extracted or machine-checked with `hax` yet.** Existing formal verification consists of (1) upstream Tier-1 F*-verified primitives in `libcrux`, (2) handwritten ProVerif 2.05 protocol models in `formal/ctai_envelope_v1.pv` (`16/16` security queries + `7/7` non-vacuity checks) and `formal/ctai_session_v1.pv` (`20/20` + `9/9`), and (3) `7` `#[kani::proof]` bounded model-checking harnesses in `crates/ctai-envelope/src/kani_proofs.rs`. Independent third-party cryptographic audit also remains `pending_independent_external_audit`.

---

## 1. Why a Thin `hax` Seam Fits CTQC

CTQC already sits directly above a Tier-1 F*-verified cryptographic substrate produced with `hax` / Cryspen `libcrux`:

| Layer | Current Formal Verification Posture | Remaining Refinement Gap |
|---|---|---|
| **Tier-1 Primitives** (`libcrux-ml-kem 0.0.12`, `libcrux-sha3 0.0.12`) | **Already F*-verified upstream** via `hax` (panic-free, memory-safe, functional correctness, and CT). | Upstream `libcrux-sha3` sponge/SIMD stack zeroization gap tracked separately in [`docs/tier2-audit-checklist.md`](tier2-audit-checklist.md). |
| **Tier-1.5 Primitives** (`libcrux-ml-dsa 0.0.12`) | **`hax` extraction / F* runtime-safety verification** upstream (panic-free and memory-safe, **distinct from full functional-correctness proof**; NEON parity for `libcrux-ml-dsa` tracked upstream). | Full functional-correctness & CT proofs and owned `ZeroizeOnDrop` `Kmac256Hasher`/`Shake256Hasher` review (`libcrux-kmac 0.0.3` is dev-only oracle) tracked separately in [`docs/tier2-audit-checklist.md`](tier2-audit-checklist.md). |
| **Protocol Glue & Security Logic** (`suite.rs`, `kem_combiner.rs`, `wire.rs`) | Verified today via handwritten ProVerif 2.05 (`formal/ctai_envelope_v1.pv`), 4-lineage independent oracles, KATs, fuzzing, and 7 `#[kani::proof]` harnesses (`crates/ctai-envelope/src/kani_proofs.rs`). | **Handwritten-model-to-Rust gap:** ProVerif proves properties of `formal/ctai_envelope_v1.pv`, not directly of the compiled Rust functions (`formal/README.md` §Honest Modeling Boundaries #5). |
| **Machine-Code CT & Faults** (`ctai-verify` Gates 3–6) | Verified over compiled LLVM binaries via Gate 3 (`1,164` symbols, `0` divs / `--forbid-hw-simd`), Gate 4 (`21/21` paired/batched 10-quantile `SILENT`/`RTLF` + Welch), and Gate 5 (Docker Valgrind TIMECOP PASS with narrowed `ctai_primitives::declassify_auth_verdict`; BINSEC/`cargo-checkct` runner ready). | LLVM lowering bugs remain outside source-level verification; Gates 3–5 remain mandatory even after `hax` extraction. |

Extracting a **thin, pure, zero-`unsafe` seam** covering wire framing, policy allowlists, and hybrid KEM transcript combining bridges CTQC's Tier-1 F*-verified primitives directly to both unbounded F* functional proofs and generated ProVerif protocol terms—without dragging OS FFI (`hw_guard.rs`), SIMD intrinsics (`simd_accel.rs`), or threading (`std::thread::scope`) into the formal kernel.

---

## 2. Phase 1 Extraction Target (Pure `#![no_std]` Core Seam)

All three Phase 1 modules are already `#![no_std]` and `#![forbid(unsafe_code)]`:

| Module | Target Symbols | Properties to Prove via `hax` (`F*` & `ProVerif`) | Existing Companion Bridge |
|---|---|---|---|
| **[`wire.rs`](../crates/ctai-envelope/src/wire.rs)** | `EnvelopeType::{from_u8, allowed_flags_mask}`, `parse_header`, `write_header`, `parse_tlvs`, `encode_tlvs`, `build_a_canon`, `compute_recip_set_digest`, `compute_ste_sig_digest`, `validate_attached_sig_policy` | Panic-freedom, bijective header/TLV roundtrip (strict ascending `< 0x8000` tags, zero trailing bytes), injective `A_canon`/`CTAI-STE-v2` framing, and unconditional `has_sig == expected_sender_pk.is_some()` anti-downgrade. | `proof_parse_header_never_panics_and_roundtrips`, `proof_parse_tlvs_strict_canonical_order`, `proof_validate_attached_sig_policy_no_silent_downgrade` (`kani_proofs.rs`) + `formal/ctai_envelope_v1.pv` |
| **[`suite.rs`](../crates/ctai-primitives/src/suite.rs)** | `AlgId::from_u16`, `SuiteId::from_u16`, `SuiteAllowlist`, `MinimumPolicy::production_v1_{sovereign,compact,any}`, `MinimumPolicy::check_suite` | Panic-freedom over all `u16` codepoints, exact `ctqc.prod.v1` allowlist soundness (`0x0102`/`0x0201` + `epoch >= min_key_epoch`), policy monotonicity, and `Cnsa2Strict` (`0x0301`) `MultiRecip` prohibition. | `proof_production_v1_policy_exact_allowlist` (`kani_proofs.rs`) + `Q3`/`Q4` in `formal/ctai_envelope_v1.pv` |
| **[`kem_combiner.rs`](../crates/ctai-combiners/src/kem_combiner.rs)** | `build_transcript`, `combine_two_stage`, `bind_xwing_ss`, `derive_envelope_root_key`, `derive_multirecip_kek` | Panic-freedom, length-prefixed transcript injectivity, algebraic equivalence between `combine_two_stage` and ProVerif `s_xor_3`/`shake256_kem_bind`, and strict KDF domain separation (`SPLIT`/`BIND`/`SUBKEY`/`DEKWRAP`). | `Q1`/`Q2` in `formal/ctai_envelope_v1.pv` + `kat_kem_combiner.rs` |

*Exact Phase 1 proof obligations:*
- **`wire.rs`:** (1) total panic-freedom over arbitrary byte slices; (2) bijective canonical roundtrips (`parse_header`/`write_header`, `parse_tlvs`/`encode_tlvs`), strictly ascending unique non-critical tags (`< 0x8000`), and exact zero-trailing-byte consumption; (3) non-malleable domain-separated framing for `CTAI-AAD-v1`, `CTAI-RECIPSET-v1`, and `CTAI-STE-v2`; (4) zero silent sender-signature downgrade.
- **`suite.rs`:** (1) total panic-freedom over all `u16` wire codepoints; (2) `ProductionV1Sovereign` accepts iff `(0x0102, epoch >= min_key_epoch)`, `ProductionV1Compact` iff `(0x0201, epoch >= min_key_epoch)`, `ProductionV1Any` iff `({0x0102, 0x0201}, epoch >= min_key_epoch)`; (3) raising `min_key_epoch` or tightening predicates never enlarges accepted suites; `0x0301` never allows `is_multi_recipient == true`.
- **`kem_combiner.rs`:** (1) panic-freedom and length-prefixed transcript injectivity across `(suite_id, key_epoch, comp_cts, pk_digests)`; (2) exact correspondence between Stage-1 GHP18 `KMAC256` XOR + Stage-2 `SHAKE256` outer bind and ProVerif terms; (3) domain separation across `CTAI-KEM-SPLIT-v1`, `CTAI-KEM-BIND-v1`, `CTAI-SUBKEY-v1`, and `CTAI-DEKWRAP-v1`.

---

## 3. Seam Preparation & Extraction Architecture

```text
  Rust Production Crates (#![no_std], #![forbid(unsafe_code)])
  ├── ctai-primitives::suite       (MinimumPolicy, SuiteAllowlist, SuiteId)
  ├── ctai-combiners::kem_combiner (build_transcript, combine_two_stage, KDFs)
  └── ctai-envelope::wire          (parse_header, parse_tlvs, A_canon, StE digest)
                │
                ├──[Today]──────────────────► crates/ctai-envelope/src/kani_proofs.rs (7 bounded proofs)
                │                             formal/ctai_envelope_v1.pv (handwritten ProVerif 2.05)
                │
                └──[Planned hax seam]───────► cargo hax into fstar / proverif
                                                ├── F* proofs: panic-freedom, parser bijectivity,
                                                │   policy monotonicity, transcript injectivity
                                                └── ProVerif export: machine-extracted protocol
                                                    terms bridging directly to ctai_envelope_v1.pv
```

### Minimal Non-Invasive Code-Seam Rules

To keep zero wire-format changes, zero performance regressions, and zero mandatory `hax` crate dependencies in normal builds:

1. **Isolate Pure Kernels from `std::thread::scope` and `Zeroizing` Wrappers:**
   - `suite.rs` and `wire.rs` are already pure functional/slice code requiring minimal refactoring (primarily avoiding mutable cursor-borrowing idioms where `hax` prefers `(value, next_offset)` pure slice indexing).
   - In `kem_combiner.rs`, separate the pure slice-based `build_transcript` and `combine_two_stage` functions from the outer `std::thread::scope` multi-core decapsulation wrapper and `Zeroizing<Vec<u8>>` containers, passing `&[(AlgId, &[u8])]` directly into a pure `combine_two_stage_slices` kernel.
2. **Gate Contracts Behind `#[cfg_attr(hax, ...)]`:**
   - Attach `hax_lib::requires` / `hax_lib::ensures` preconditions and postconditions strictly under `#[cfg_attr(hax, ...)]` (enabled only by an optional `hax-spec` feature or `RUSTFLAGS="--cfg hax"`) so release builds, `#![no_std]` embedded targets (`thumbv7em-none-eabihf`), `ctai-ffi`, and `ctai-wasm` incur zero extra dependencies or binary bloat.
3. **Preserve `formal/ctai_envelope_v1.pv` Integrity:**
   - Handwritten `formal/ctai_envelope_v1.pv` remains frozen and checksum-locked in `docs/release-inventory-v1.json` and `assurance/claims-v1.yaml` until an extracted ProVerif artifact achieves parity across all `16/16` security queries and `7/7` non-vacuity witnesses.

---

## 4. Phased Execution Plan

| Phase | Target Scope | Concrete Deliverables & Exit Gate | Current Status |
|---|---|---|---|
| **Phase 0 (Foundation)** | Bounded proofs + assurance graph | 7 `#[kani::proof]` harnesses (`crates/ctai-envelope/src/kani_proofs.rs`), GSN v3 graph (`assurance/claims-v1.yaml`), and frozen ProVerif 2.05 models (`formal/ctai_envelope_v1.pv`). | **Harnesses & graph committed; Linux `cargo kani` CI pending** |
| **Phase 1 (Thin Core Seam)** | `wire.rs` + `suite.rs` (`MinimumPolicy`) + `kem_combiner.rs` (`combine_two_stage`, `build_transcript`) | Refactor pure slice helpers, add `#[cfg_attr(hax, ...)]` specs, run `cargo hax into fstar` and `cargo hax into proverif` in Linux CI, and verify F* panic-freedom, roundtrip bijectivity, policy allowlist soundness, and transcript injectivity. | **Planned (Not yet extracted)** |
| **Phase 2 (M2 Application Seam)** | `context.rs` (`CTAI-CTX-v1`), `object_api.rs` (`CTAI-RCPT-v1`), `atomic_stream.rs` (`VerifiedStreamReceipt`, `BoundedMemorySink`) | Extract canonical context parser, receipt parser, and linear stream-commit state machine to F*, upgrading `kani_proofs.rs` Proofs 4, 5, and 7 from bounded to unbounded proofs. | **Planned (Post-Phase 1)** |
| **Phase 3 (Owned Primitives & AEAD)** | `xchacha_siv.rs`, `rtc_cmt4.rs`, `frodokem.rs` (post-v1.0) | Evaluate F* functional equivalence and Hacspec/Secret-Int style secret-independence extraction for owned `XChaCha20-SIV`, `RtC-384`, and `FrodoKEM-1344-SHAKE` kernels. | **Long-Term Research (Post-v1.0)** |

---

## 5. Explicit Non-Goals & Verification Boundaries

Even after full Phase 1–2 `hax` extraction completes, source-level formal extraction **does NOT replace**:

1. **Compiled Binary Constant-Time Verification (Gates 3–5):** LLVM optimization passes can still introduce secret-dependent branches or variable-time opcodes after F* verification; Gate 3 (`check_no_secret_div.py`), Gate 4 (`dudect_suite.rs` `SILENT`/`RTLF` + Welch), and Gate 5 (Valgrind TIMECOP + `BINSEC/Rel` + `BINSEC/Haunted` + `cargo-checkct`) remain mandatory on every shipped release target.
2. **Memory-Safety & `unsafe` Boundary Review:** `crates/ctai-primitives/src/hw_guard.rs` (`GuardedSecretBox<T>`, `DitGuard`) and `crates/ctai-primitives/src/simd_accel.rs` are outside the `hax` safe-Rust subset and require line-by-line external `unsafe` auditing plus `Miri` where supported.
3. **Computational / QROM Security Proofs & Independent External Audit:** `hax` + ProVerif / F* proves code-level safety, functional invariants, and symbolic Dolev–Yao properties; concrete QROM bit-security margins and independent third-party cryptographic review (`pending_independent_external_audit`) remain separate mandatory requirements before v1.0.0.
