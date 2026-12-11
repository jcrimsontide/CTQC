#!/usr/bin/env python3
"""Machine-generated CTQC v1.0 release component & dependency inventory.

Generates deterministic, lockfile-backed inventory artifacts:
  - docs/release-inventory-v1.json
  - docs/release-inventory-v1.md

Modes:
  --write                Regenerate both artifacts from Cargo manifests,
                         Cargo.lock, and formal/*.pv, running static invariants.
  --verify               Recompute in memory, run static invariants, and exit 1
                         with a unified diff if either committed artifact is
                         stale or if any invariant fails.
  --check-code-bindings  Optional extra check verifying post-M1 Rust/FFI/WASM
                         source bindings (AuditedV1Suite, GuardedSecretBox,
                         CtaiDrbg wiring on ctqc.prod.v1 FFI/WASM paths).
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import sys
import tomllib
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
JSON_OUT_REL = Path("docs/release-inventory-v1.json")
MD_OUT_REL = Path("docs/release-inventory-v1.md")

RELEASE_CRATES: tuple[str, ...] = (
    "ctai-primitives",
    "ctai-combiners",
    "ctai-aead",
    "ctai-envelope",
    "ctai-ffi",
    "ctai-wasm",
)

FORMAL_MODEL_SPECS: tuple[dict[str, Any], ...] = (
    {
        "id": "envelope_v1",
        "path": "formal/ctai_envelope_v1.pv",
        "profile_scope": "ctqc.prod.v1",
        "tool": "ProVerif 2.05",
        "queries_summary": "16/16 security queries true (0 warnings, 0 errors)",
        "covers_operations": [
            "0x01_single_unsigned",
            "0x01_single_signed_ste",
            "0x02_multi_recip",
            "0x04_stream_chunk",
        ],
        "modeled_suites": ["0x0101", "0x0102"],
    },
    {
        "id": "envelope_v1_sanity",
        "path": "formal/ctai_envelope_v1_sanity.pv",
        "profile_scope": "ctqc.prod.v1",
        "tool": "ProVerif 2.05",
        "queries_summary": "7/7 non-vacuity reachability witnesses false (reachable)",
        "covers_operations": [
            "0x01_single_unsigned",
            "0x01_single_signed_ste",
            "0x02_multi_recip",
            "0x04_stream_chunk",
        ],
        "modeled_suites": ["0x0101", "0x0102"],
    },
    {
        "id": "session_v1",
        "path": "formal/ctai_session_v1.pv",
        "profile_scope": "v0.3-track",
        "tool": "ProVerif 2.05",
        "queries_summary": "20/20 security queries true + 9/9 non-vacuity checks false (reachable)",
        "covers_operations": ["0x05_session_channel"],
        "modeled_suites": ["0x0102"],
    },
)

RNG_PROFILES: dict[str, dict[str, Any]] = {
    "ctqc.prod.v1": {
        "rng": "CtaiDrbg",
        "classification": "per-draw dual-PRNG",
        "module": "crates/ctai-primitives/src/drbg.rs",
        "construction": (
            "Keccak1600-SpongePRNG (r=136 B, c=64 B, post-draw forget()) "
            "XOR ChaCha20-FastKeyErasure (SHA-512 decoupled reseed)"
        ),
        "entropy_cadence": (
            "32 B fresh OS/host entropy mixed on every fill_bytes call "
            "+ current_fork_epoch() check + 1 MiB automatic reseed"
        ),
        "scope_operations": [
            "0x01 SingleRecip (Unsigned)",
            "0x01 SingleRecip (Signed StE)",
            "0x02 MultiRecip (RoutingHint & Anonymous)",
            "0x03 Signed (Attached & Detached)",
            "0x04 StreamChunk (StreamSealer / StreamOpener)",
        ],
        "scope_suites": ["0x0102", "0x0201"],
        "sdks": [
            "Rust",
            "C99 / C++17 (ctai-ffi)",
            "Python 3.9+ (ctqc)",
            "JavaScript / TypeScript (ctai-wasm)",
            "Java 22-25 (FFM)",
        ],
    },
    "v0.3-track": {
        "rng": "CtaiFastDrbg",
        "classification": "4 KiB buffered dual-PRNG",
        "module": "crates/ctai-primitives/src/drbg.rs",
        "construction": (
            "Keccak1600-SpongePRNG XOR ChaCha20-FastKeyErasure with 4 KiB "
            "forward-secure inline buffer (zeroized on draw, reseed, and Drop)"
        ),
        "entropy_cadence": (
            "32 B fresh OS/host entropy per 4 KiB refill and direct >= 4 KiB "
            "draws + current_fork_epoch() check + 1 MiB automatic reseed"
        ),
        "scope_operations": [
            "0x05 SessionChannel",
            "0x07 MerkleBatchSigned",
        ],
        "scope_suites": ["0x0112", "0x0113", "0x0114"],
        "sdks": [
            "Rust",
            "C99 / C++17 (ctai-ffi)",
            "Python 3.9+ (ctqc)",
            "JavaScript / TypeScript (ctai-wasm)",
            "Java 22-25 (FFM)",
        ],
    },
    "cnsa2-opt-in": {
        "rng": "CnsaCtrDrbgRng<E> (Rust) / CtaiDrbg & CtaiFastDrbg (FFI & WASM)",
        "classification": "SP 800-90A CTR_DRBG(AES-256) in Rust; CtaiDrbg/CtaiFastDrbg in FFI/WASM",
        "module": "crates/ctai-primitives/src/cnsa_drbg.rs",
        "construction": (
            "Rust callers pass fork-safe CnsaCtrDrbgRng<E> (NIST SP 800-90A CTR_DRBG(AES-256) "
            "with Block_Cipher_df and per-call prediction-resistance reseed from OS entropy) on "
            "0x0301 operations; ctai-ffi and ctai-wasm currently route 0x0301 keygen and "
            "0x01/0x03/0x04 through CtaiDrbg (per-draw dual-PRNG) and 0x05/0x07 through CtaiFastDrbg."
        ),
        "entropy_cadence": (
            "Rust CnsaCtrDrbgRng: per-call prediction-resistance OS entropy reseed + fork_epoch check; "
            "FFI/WASM 0x0301: 32 B OS entropy per call via CtaiDrbg (keygen/0x01/0x03/0x04) or per 4 KiB refill via CtaiFastDrbg (0x05/0x07)"
        ),
        "scope_operations": [
            "Rust 0x0301 (0x01, 0x03, 0x04 via caller-supplied CnsaCtrDrbgRng; 0x02 MultiRecip forbidden)",
            "FFI/WASM 0x0301 (keygen/0x01/0x03/0x04 via CtaiDrbg; 0x05/0x07 via CtaiFastDrbg)",
        ],
        "scope_suites": ["0x0301"],
        "per_sdk_routing": {
            "rust": "Caller-supplied CnsaCtrDrbgRng<E> (SP 800-90A CTR_DRBG AES-256) on 0x01/0x03/0x04",
            "c99_ffi_python_java": "THREAD_V1_DRBG (CtaiDrbg) on keygen/0x01/0x03/0x04; THREAD_FAST_DRBG (CtaiFastDrbg) on 0x05/0x07",
            "js_wasm": "WASM_V1_DRBG (CtaiDrbg) on keygen/0x01/0x03/0x04; WASM_FAST_DRBG (CtaiFastDrbg) on 0x05/0x07",
        },
        "sdks": [
            "Rust (CnsaCtrDrbgRng<E>)",
            "C99 / C++17 / Python / Java (ctai-ffi: CtaiDrbg / CtaiFastDrbg)",
            "JavaScript / TypeScript (ctai-wasm: CtaiDrbg / CtaiFastDrbg)",
        ],
    },
}

SHARED_CORE_COMPONENTS: tuple[dict[str, Any], ...] = (
    {
        "component": "ctai-aead::AeadSession",
        "module": "crates/ctai-aead/src/session.rs",
        "profile_scope": "ctqc.prod.v1",
        "in_v1_audit_scope": True,
        "role": (
            "Pre-keyed AEAD + Bellare–Hoang §7 RtC-384 CMT-4 dispatch engine "
            "invoked by single.rs (0x01), multi.rs (0x02), and stream.rs (0x04) "
            "on every ctqc.prod.v1 operation (also shared by v0.3 0x05)."
        ),
        "secret_containers": ["ZeroizeOnDrop", "Zeroizing<T>", "Kmac256KeyedState"],
    },
    {
        "component": "ctai-primitives::drbg::CtaiDrbg",
        "module": "crates/ctai-primitives/src/drbg.rs",
        "profile_scope": "ctqc.prod.v1",
        "in_v1_audit_scope": True,
        "role": (
            "Per-draw fork-safe dual-PRNG used for all ctqc.prod.v1 operations "
            "(0x01-0x04 over 0x0102 and 0x0201) across Rust, ctai-ffi, and ctai-wasm."
        ),
        "secret_containers": ["ZeroizeOnDrop", "Zeroizing<T>"],
    },
    {
        "component": "ctai-primitives::hw_guard::{GuardedSecretBox, ZeroValidSecret, DitGuard}",
        "module": "crates/ctai-primitives/src/hw_guard.rs",
        "profile_scope": "ctqc.prod.v1",
        "in_v1_audit_scope": True,
        "role": (
            "Opt-in std GuardedSecretBox<T: ZeroValidSecret> (try_new_with/try_from_mut, "
            "checked-only try_as_ref/try_as_mut with no unchecked Deref, guard pages, "
            "16 B canary, mlock/VirtualLock, MADV_DONTDUMP/WIPEONFORK) + AArch64 FEAT_DIT guard."
        ),
        "secret_containers": ["GuardedSecretBox<T: ZeroValidSecret>", "MemoryLockGuard<'a>", "ZeroizeOnDrop"],
    },
    {
        "component": "ctai-primitives::suite::{AuditedV1Suite, MinimumPolicy::production_v1_*}",
        "module": "crates/ctai-primitives/src/suite.rs",
        "profile_scope": "ctqc.prod.v1",
        "in_v1_audit_scope": True,
        "role": (
            "Compile-time sealed AuditedV1Suite marker ({0x0102, 0x0201}), "
            "code-enforced production_v1_{sovereign,compact,any} allowlist presets "
            "(rejecting non-v1 suites and 0x05/0x07/0x08), and compile-time enforced capability tokens "
            "(ExperimentalSuiteAccess on all non-v1 MinimumPolicy constructors, RawSeedExportAccess on "
            "DecapsulationSeed/SigningSeed::export_raw_seed, ArchiveReadCapability)."
        ),
        "secret_containers": ["ZeroizeOnDrop"],
    },
    {
        "component": "ctai-primitives::sig::fault_guard::{verify_twice_hardened, FaultCircuitBreaker}",
        "module": "crates/ctai-primitives/src/sig/fault_guard.rs",
        "profile_scope": "ctqc.prod.v1",
        "in_v1_audit_scope": True,
        "role": (
            "Signature fault defenses: fixed-hedged-nonce ML-DSA dual execution, "
            "PreparedSigningKey SHA3-256 DRAM integrity digest, complementary-token "
            "verify_twice_hardened double verification, and latching FaultCircuitBreaker."
        ),
        "secret_containers": ["ZeroizeOnDrop", "Zeroizing<T>"],
    },
    {
        "component": "ctai-combiners::split_custody::{SplitKemCustody, SplitSigCustody}",
        "module": "crates/ctai-combiners/src/split_custody.rs",
        "profile_scope": "ctqc.prod.v1",
        "in_v1_audit_scope": True,
        "role": (
            "Zero-MPC split-custody hybrid KEM decapsulation and composite signing "
            "using independent per-component ComponentSeed custody (zero shared root "
            "seed, wire-identical CTAI-PQ-ENV v1 output)."
        ),
        "secret_containers": [
            "ComponentSeed",
            "LocalSplitKemCustody<S>",
            "LocalSplitSigCustody<S>",
            "ZeroizeOnDrop",
        ],
    },
    {
        "component": "ctai-envelope::context::{ExpectedContext, RequiredContextSchema}",
        "module": "crates/ctai-envelope/src/context.rs",
        "profile_scope": "ctqc.prod.v1",
        "in_v1_audit_scope": True,
        "role": (
            "Deterministic, order-independent CTAI-CTX-v1 canonical binary TLV AAD "
            "encoder/validator (STANDARD_OBJECT_V1, STANDARD_RPC_V1, CUSTOM) and "
            "typed UntrustedHeaderHint routing wrapper (5-language parity)."
        ),
        "secret_containers": ["Non-secret application context metadata"],
    },
    {
        "component": "ctai-envelope::object_api::{SteNonRepudiationReceipt, authenticated object APIs}",
        "module": "crates/ctai-envelope/src/object_api.rs",
        "profile_scope": "ctqc.prod.v1",
        "in_v1_audit_scope": True,
        "role": (
            "Distinct mandatory-sender Authenticated vs. Anonymous 0x01 object APIs "
            "enforcing canonical CTAI-CTX-v1 AAD and third-party verifiable Malone-Lee "
            "CTAI-RCPT-v1 SteNonRepudiationReceipt (5-language parity; zero wire change)."
        ),
        "secret_containers": ["Zeroizing<Vec<u8>>", "ExpandedDecapsulationKey<S>", "PreparedSigningKey<S>"],
    },
    {
        "component": "ctai-envelope::atomic_stream::{AtomicStreamOpener, AtomicFileSink, BoundedMemorySink}",
        "module": "crates/ctai-envelope/src/atomic_stream.rs",
        "profile_scope": "ctqc.prod.v1",
        "in_v1_audit_scope": True,
        "role": (
            "Linear-token (VerifiedStreamReceipt) atomic complete-stream adapters "
            "staging 0x04 chunks without revealing unverified plaintext until "
            "finish_and_commit() (5-language AtomicStreamOpener + Rust std AtomicFileSink)."
        ),
        "secret_containers": ["BoundedMemorySink", "ZeroizeOnDrop", "Zeroizing<Vec<u8>>"],
    },
    {
        "component": "ctai-envelope::keyring::{CtqcKeyring, LifecyclePolicy}",
        "module": "crates/ctai-envelope/src/keyring.rs",
        "profile_scope": "ctqc.prod.v1",
        "in_v1_audit_scope": True,
        "role": (
            "Four-floor key-lifecycle keyring (min_seal, min_open, min_sign, min_verify "
            "+ capability-gated archive_open_floor) with Primary/ActiveLegacy/Quarantined/"
            "ArchiveOnly/Destroyed states, tombstones, and zero-leakage telemetry."
        ),
        "secret_containers": ["CtqcKeyring<S>", "ZeroizeOnDrop", "ExpandedDecapsulationKey<S>", "PreparedSigningKey<S>"],
    },
    {
        "component": "ctai-envelope::replay::{TransactionalReplayStore, DurableFileReplayStore}",
        "module": "crates/ctai-envelope/src/replay.rs",
        "profile_scope": "ctqc.prod.v1",
        "in_v1_audit_scope": True,
        "role": (
            "Authenticate-before-claim transactional replay prevention (compute_replay_id, "
            "open_authenticated_object_once) and crash-safe WAL v3 (CTAI-RPL-W3) "
            "DurableFileReplayStore (dual-slot commit superblock, hash-chained TX03..CMT3, "
            "atomic compaction; Unix dir-sync)."
        ),
        "secret_containers": ["Zeroizing<Vec<u8>>"],
    },
    {
        "component": "ctai-primitives::drbg::CtaiFastDrbg",
        "module": "crates/ctai-primitives/src/drbg.rs",
        "profile_scope": "v0.3-track",
        "in_v1_audit_scope": False,
        "role": (
            "4 KiB forward-secure buffered dual-PRNG isolated strictly to "
            "v0.3-track high-frequency workloads (0x05, 0x07, 0x0112-0x0114)."
        ),
        "secret_containers": ["ZeroizeOnDrop"],
    },
    {
        "component": "ctai-envelope::session::SessionChannel",
        "module": "crates/ctai-envelope/src/session.rs",
        "profile_scope": "v0.3-track",
        "in_v1_audit_scope": False,
        "role": (
            "Stateful 1-RTT PQ KEM bidirectional session protocol with directional "
            "key-phase ratchets and async PQ PCS rekey (5-language SDK parity; "
            "distinct from ctai-aead::AeadSession)."
        ),
        "secret_containers": ["ZeroizeOnDrop", "Zeroizing<T>"],
    },
    {
        "component": "ctai-envelope::merkle_batch",
        "module": "crates/ctai-envelope/src/merkle_batch.rs",
        "profile_scope": "v0.3-track",
        "in_v1_audit_scope": False,
        "role": (
            "Blinded RFC 9162 Merkle-batched Dual-PQC signature envelope "
            "(5-language SDK parity; outside initial ctqc.prod.v1 audit scope)."
        ),
        "secret_containers": ["ZeroizeOnDrop", "Zeroizing<T>"],
    },
)

EXPERIMENTAL_FRONTIER_SURFACES: tuple[dict[str, Any], ...] = (
    {
        "id": "m5_0x08_seekable_archive",
        "surface": "0x08 SeekableArchive (CTAI-RAAE-MERKLE-v1)",
        "module": "crates/ctai-envelope/src/seekable_archive.rs",
        "profile_scope": "experimental-m5-opt-in",
        "in_v1_audit_scope": False,
        "symbols": [
            "EnvelopeType::SeekableArchive",
            "seal_seekable_archive",
            "seal_seekable_archive_prepared",
            "SeekableArchiveReader",
            "verify_chunk_proof_public",
            "verify_chunk_proof_with_pinned_root",
        ],
        "ctqc_prod_v1_binding": (
            "Explicitly rejected under ctqc.prod.v1 policies (policy.is_production_v1_only() returns "
            "CtaiError::PolicyViolation across seal_seekable_archive*, SeekableArchiveReader::new*, "
            "verify_chunk_proof_public, and verify_chunk_proof_with_pinned_root)."
        ),
        "role": (
            "Opt-in random-access committing archive with RFC 9162 outboard Merkle chunk proofs "
            "and optional Dual-PQC manifest signature (Rust core; outside ctqc.prod.v1 audit scope)."
        ),
    },
    {
        "id": "m5_padme_padding",
        "surface": "PADMÉ Length-Hiding Plaintext Padding (CTAI-PADME1)",
        "module": "crates/ctai-envelope/src/padme.rs",
        "profile_scope": "experimental-m5-opt-in",
        "in_v1_audit_scope": False,
        "symbols": [
            "PADME_FRAME_MAGIC",
            "padme_pad",
            "padme_unpad",
            "seal_padded_authenticated_object_prepared",
            "open_padded_authenticated_object_expanded",
        ],
        "ctqc_prod_v1_binding": (
            "Opt-in Rust plaintext framing helper applied inside CMT-4 AEAD/StE on 0x01 without "
            "modifying CTAI-PQ-ENV v1 wire bytes; delegates suite/epoch enforcement to the underlying "
            "0x01 MinimumPolicy while remaining outside the initial ctqc.prod.v1 audit scope."
        ),
        "role": (
            "Constant-time integer-only PADMÉ (PoPETS 2019) O(log log M) bucket padding wrapper "
            "limiting size overhead to < 12%."
        ),
    },
    {
        "id": "m5_decoy_anonymous_0x02",
        "surface": "Decoy Anonymous 0x02 MultiRecip Recipient-Count Hiding",
        "module": "crates/ctai-envelope/src/multi.rs",
        "profile_scope": "experimental-m5-opt-in",
        "in_v1_audit_scope": False,
        "symbols": [
            "DecoyRecipientBucket",
            "seal_multi_recipient_with_decoys",
            "seal_multi_recipient_prepared_with_decoys",
        ],
        "ctqc_prod_v1_binding": (
            "Requires RecipientMode::Anonymous (rejects RoutingHint with CtaiError::PolicyViolation) "
            "and enforces policy.is_production_v1_only() per-draw DRBG and suite allowlist checks; "
            "cataloged outside initial ctqc.prod.v1 audit scope as opt-in traffic-analysis hardening."
        ),
        "role": (
            "Pads anonymous 0x02 recipient slot arrays up to canonical DecoyRecipientBucket sizes "
            "(4/8/16/32/64) with ephemeral decoy KEM slots to hide exact recipient count."
        ),
    },
    {
        "id": "m5_flightdeck_aead",
        "surface": "FlightDeck AEAD (CTAI-FLIGHTDECK-BO-v1)",
        "module": "crates/ctai-aead/src/flightdeck.rs",
        "profile_scope": "experimental-m5-opt-in",
        "in_v1_audit_scope": False,
        "symbols": [
            "FlightDeckSession",
            "flightdeck_seal_detached",
            "flightdeck_open_detached",
        ],
        "ctqc_prod_v1_binding": (
            "Standalone opt-in Rust ctai-aead experimental primitive not wired into any ctqc.prod.v1 "
            "suite (0x0102/0x0201) or envelope operation (0x01-0x04); unreachable under ctqc.prod.v1 policies."
        ),
        "role": (
            "Single-pass TurboSHAKE256 MRAE + 384-bit CMT-4 experimental authenticated encryption "
            "research surface."
        ),
    },
    {
        "id": "m5_buff_sandwich_sig",
        "surface": "Sandwich BUFF Signature Transform (CTAI-BUFF-SANDWICH-v1)",
        "module": "crates/ctai-combiners/src/buff_v2.rs",
        "profile_scope": "experimental-m5-opt-in",
        "in_v1_audit_scope": False,
        "symbols": [
            "BUFF_SANDWICH_MAGIC",
            "buff_sign_prepared",
            "buff_sign_prepared_fault_hardened",
            "buff_verify",
            "buff_verify_fault_hardened",
        ],
        "ctqc_prod_v1_binding": (
            "Standalone opt-in Rust ctai-combiners transform not wired into frozen CTAI-SIG-COMB-v1 "
            "or RFC 10073 wire paths in ctqc.prod.v1; zero impact on v1.0 wire bytes."
        ),
        "role": (
            "Lifts composite signatures to Exclusive Ownership (EO), Message-Bound Signatures (MBS), "
            "and Non-Resignability (NR) via outer KMAC256 384-bit commitment."
        ),
    },
    {
        "id": "m5_kem_comb_v2",
        "surface": "Rate-Aligned CTAI-KEM-COMB-v2 Foundation",
        "module": "crates/ctai-combiners/src/buff_v2.rs",
        "profile_scope": "experimental-m5-opt-in",
        "in_v1_audit_scope": False,
        "symbols": [
            "KEM_COMB_V2_DOMAIN",
            "combine_kem_v2",
            "encapsulate_kem_v2",
            "decapsulate_kem_v2_expanded",
        ],
        "ctqc_prod_v1_binding": (
            "Standalone opt-in Rust ctai-combiners foundation not wired into frozen CTAI-KEM-COMB-v1 "
            "or X-Wing wire paths in ctqc.prod.v1; unreachable under ctqc.prod.v1 policies."
        ),
        "role": (
            "Single-sponge 136 B rate-aligned TurboSHAKE256 multi-KEM combiner aligning with quantum "
            "sponge indifferentiability and NIST SP 800-227."
        ),
    },
)

SUITE_INVENTORY: tuple[dict[str, Any], ...] = (
    {
        "suite_id": "0x0102",
        "rust_type": "CtaiSovereignMaxFrodo (DefaultSovereignSuite)",
        "name": "CTAI-Sovereign-Max-Frodo",
        "profile_scope": "ctqc.prod.v1",
        "audited_v1_marker": True,
        "production_policy_presets": ["production_v1_sovereign", "production_v1_any"],
        "kem": ["X448", "ML-KEM-1024", "FrodoKEM-1344-SHAKE"],
        "signature": ["ML-DSA-87", "SLH-DSA-SHAKE-256f"],
        "aead": "XChaCha20-SIV + KMAC256 RtC-384 (MRAE, 384-bit CMT-4, 100% SW-CT)",
        "nist_category": 5,
        "pq_kem_family_count": 1,
        "has_unstructured_or_non_lattice_pq": True,
        "pq_sig_family_count": 2,
        "rng": "CtaiDrbg (per-draw dual-PRNG)",
    },
    {
        "suite_id": "0x0201",
        "rust_type": "CtaiInteropXWing",
        "name": "CTAI-Interop-XWing",
        "profile_scope": "ctqc.prod.v1",
        "audited_v1_marker": True,
        "production_policy_presets": ["production_v1_compact", "production_v1_any"],
        "kem": ["X-Wing (X25519 + ML-KEM-768, draft-connolly-cfrg-xwing-kem-11)"],
        "signature": ["RFC 10073 ML-DSA-65 + Ed25519"],
        "aead": "AES-256-GCM-SIV + KMAC256 RtC-384 (MRAE, 384-bit CMT-4)",
        "nist_category": 3,
        "pq_kem_family_count": 1,
        "has_unstructured_or_non_lattice_pq": False,
        "pq_sig_family_count": 1,
        "rng": "CtaiDrbg (per-draw dual-PRNG)",
    },
    {
        "suite_id": "0x0112",
        "rust_type": "CtaiSovereignTurboMrae",
        "name": "CTAI-Sovereign-Turbo-MRAE",
        "profile_scope": "v0.3-track",
        "audited_v1_marker": False,
        "production_policy_presets": [],
        "kem": ["X448", "ML-KEM-1024", "FrodoKEM-1344-SHAKE"],
        "signature": ["ML-DSA-87", "SLH-DSA-SHAKE-256f"],
        "aead": "AES-256-GCM-SIV + TurboSHAKE256 RtC-384 (MRAE, 384-bit CMT-4)",
        "nist_category": 5,
        "pq_kem_family_count": 1,
        "has_unstructured_or_non_lattice_pq": True,
        "pq_sig_family_count": 2,
        "rng": "CtaiFastDrbg (4 KiB buffered dual-PRNG)",
    },
    {
        "suite_id": "0x0113",
        "rust_type": "CtaiSovereignTurboSwMrae",
        "name": "CTAI-Sovereign-Turbo-SW-MRAE",
        "profile_scope": "v0.3-track",
        "audited_v1_marker": False,
        "production_policy_presets": [],
        "kem": ["X448", "ML-KEM-1024", "FrodoKEM-1344-SHAKE"],
        "signature": ["ML-DSA-87", "SLH-DSA-SHAKE-256f"],
        "aead": "XChaCha20-TurboSIV + TurboSHAKE256 RtC-384 (MRAE, 384-bit CMT-4, SW-CT)",
        "nist_category": 5,
        "pq_kem_family_count": 1,
        "has_unstructured_or_non_lattice_pq": True,
        "pq_sig_family_count": 2,
        "rng": "CtaiFastDrbg (4 KiB buffered dual-PRNG)",
    },
    {
        "suite_id": "0x0114",
        "rust_type": "CtaiSovereignStreamAegis",
        "name": "CTAI-Sovereign-Stream-AEGIS",
        "profile_scope": "v0.3-track",
        "audited_v1_marker": False,
        "production_policy_presets": [],
        "kem": ["X448", "ML-KEM-1024", "FrodoKEM-1344-SHAKE"],
        "signature": ["ML-DSA-87", "SLH-DSA-SHAKE-256f"],
        "aead": "RFC 10032 AEGIS-256 + TurboSHAKE256 CTX-384 (Non-MRAE, 384-bit CMT-4)",
        "nist_category": 5,
        "pq_kem_family_count": 1,
        "has_unstructured_or_non_lattice_pq": True,
        "pq_sig_family_count": 2,
        "rng": "CtaiFastDrbg (4 KiB buffered dual-PRNG)",
    },
    {
        "suite_id": "0x0101",
        "rust_type": "CtaiSovereignMaxHqc",
        "name": "CTAI-Sovereign-Max-HQC",
        "profile_scope": "experimental-pre-fips-207",
        "audited_v1_marker": False,
        "production_policy_presets": [],
        "kem": ["X448", "ML-KEM-1024", "HQC-256 (pre-FIPS-207)"],
        "signature": ["ML-DSA-87", "SLH-DSA-SHAKE-256s"],
        "aead": "AES-256-GCM-SIV + KMAC256 RtC-384 (MRAE, 384-bit CMT-4)",
        "nist_category": 5,
        "pq_kem_family_count": 2,
        "has_unstructured_or_non_lattice_pq": True,
        "pq_sig_family_count": 2,
        "rng": "CtaiDrbg (per-draw dual-PRNG)",
    },
    {
        "suite_id": "0x0103",
        "rust_type": "CtaiSovereignBalanced",
        "name": "CTAI-Sovereign-Balanced",
        "profile_scope": "experimental-pre-fips-207",
        "audited_v1_marker": False,
        "production_policy_presets": [],
        "kem": ["X25519", "ML-KEM-1024", "HQC-256 (pre-FIPS-207)"],
        "signature": ["ML-DSA-87", "Ed25519 (CTAI-SIG-COMB-v1)"],
        "aead": "XChaCha20-Poly1305 + KMAC256 RtC-384 (Non-MRAE, 384-bit CMT-4)",
        "nist_category": 5,
        "pq_kem_family_count": 2,
        "has_unstructured_or_non_lattice_pq": True,
        "pq_sig_family_count": 1,
        "rng": "CtaiDrbg (per-draw dual-PRNG)",
    },
    {
        "suite_id": "0x0301",
        "rust_type": "Cnsa2Strict",
        "name": "CNSA-2.0-Strict",
        "profile_scope": "opt-in-compliance",
        "audited_v1_marker": False,
        "production_policy_presets": [],
        "kem": ["ML-KEM-1024 (raw FIPS 203)"],
        "signature": ["ML-DSA-87 (raw FIPS 204)"],
        "aead": "AES-256-GCM (Non-MRAE, Non-CMT-4; 0x02 MultiRecip forbidden)",
        "nist_category": 5,
        "pq_kem_family_count": 1,
        "has_unstructured_or_non_lattice_pq": False,
        "pq_sig_family_count": 1,
        "rng": "Rust: CnsaCtrDrbgRng<E> (SP 800-90A CTR_DRBG AES-256, caller-supplied on 0x01/0x03/0x04); FFI/WASM: CtaiDrbg (keygen/0x01/0x03/0x04) & CtaiFastDrbg (0x05/0x07)",
    },
    {
        "suite_id": "0x0F01",
        "rust_type": "CtaiArchiveMcElieceHybrid",
        "name": "CTAI-Archive-McEliece-Hybrid",
        "profile_scope": "feature-gated-archive",
        "audited_v1_marker": False,
        "production_policy_presets": [],
        "kem": ["X448", "ML-KEM-1024", "Classic-McEliece-8192128f (stub)"],
        "signature": ["ML-DSA-87", "SLH-DSA-SHAKE-256s"],
        "aead": "AES-256-GCM-SIV + KMAC256 RtC-512 (MRAE, 512-bit CMT-4)",
        "nist_category": 5,
        "pq_kem_family_count": 2,
        "has_unstructured_or_non_lattice_pq": True,
        "pq_sig_family_count": 2,
        "rng": "CtaiDrbg (per-draw dual-PRNG)",
    },
)


def normalized_sha256_and_lines(path: Path) -> tuple[str, int]:
    """Compute SHA-256 and line count using LF-normalized bytes for cross-OS determinism."""
    raw = path.read_bytes().replace(b"\r\n", b"\n")
    digest = hashlib.sha256(raw).hexdigest()
    lines = len(raw.splitlines())
    return digest, lines


def load_toml(path: Path) -> dict[str, Any]:
    with path.open("rb") as fh:
        return tomllib.load(fh)


def resolve_lock_packages(lock_data: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    by_name: dict[str, list[dict[str, Any]]] = {}
    for pkg in lock_data.get("package", []):
        by_name.setdefault(pkg["name"], []).append(pkg)
    for pkgs in by_name.values():
        pkgs.sort(key=lambda item: item["version"])
    return by_name


def parse_lock_dep_spec(
    spec: str,
    by_name: dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    parts = spec.split()
    name = parts[0]
    candidates = by_name.get(name, [])
    if len(parts) >= 2:
        version = parts[1]
        for pkg in candidates:
            if pkg["version"] == version:
                return pkg
    if len(candidates) == 1:
        return candidates[0]
    raise RuntimeError(f"Unable to resolve Cargo.lock dependency entry: {spec!r}")


def collect_manifest_dependencies(
    manifest: dict[str, Any],
    crate_lock_pkg: dict[str, Any],
    by_name: dict[str, list[dict[str, Any]]],
    workspace_members: set[str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Extract runtime and dev dependencies for one workspace crate with exact lock versions."""
    lock_dep_by_name: dict[str, dict[str, Any]] = {}
    for spec in crate_lock_pkg.get("dependencies", []):
        resolved = parse_lock_dep_spec(spec, by_name)
        lock_dep_by_name[resolved["name"]] = resolved

    def resolve_entry(
        dep_key: str,
        raw_spec: Any,
        target_cfg: str | None,
    ) -> dict[str, Any]:
        pkg_name = dep_key
        optional = False
        if isinstance(raw_spec, dict):
            pkg_name = str(raw_spec.get("package", dep_key))
            optional = bool(raw_spec.get("optional", False))

        resolved = lock_dep_by_name.get(pkg_name)
        if resolved is None:
            candidates = by_name.get(pkg_name, [])
            if len(candidates) == 1:
                resolved = candidates[0]
        if resolved is None:
            raise RuntimeError(
                f"Dependency {pkg_name!r} in {crate_lock_pkg['name']} missing from Cargo.lock"
            )

        is_internal = pkg_name in workspace_members
        entry: dict[str, Any] = {
            "name": pkg_name,
            "version": resolved["version"],
            "workspace_internal": is_internal,
            "optional": optional,
            "source": "workspace" if is_internal else resolved.get("source", "unknown"),
        }
        if target_cfg is not None:
            entry["target"] = target_cfg
        if not is_internal and "checksum" in resolved:
            entry["checksum"] = resolved["checksum"]
        return entry

    runtime_deps: list[dict[str, Any]] = []
    for dep_key, raw_spec in sorted(manifest.get("dependencies", {}).items()):
        runtime_deps.append(resolve_entry(dep_key, raw_spec, None))

    for target_cfg, target_table in sorted(manifest.get("target", {}).items()):
        for dep_key, raw_spec in sorted(target_table.get("dependencies", {}).items()):
            runtime_deps.append(resolve_entry(dep_key, raw_spec, target_cfg))

    dev_deps: list[dict[str, Any]] = []
    for dep_key, raw_spec in sorted(manifest.get("dev-dependencies", {}).items()):
        pkg_name = (
            str(raw_spec.get("package", dep_key)) if isinstance(raw_spec, dict) else dep_key
        )
        if pkg_name == crate_lock_pkg["name"]:
            # Self dev-dependency for enabling `deterministic-testing` in unit tests.
            continue
        dev_deps.append(resolve_entry(dep_key, raw_spec, None))

    runtime_deps.sort(key=lambda item: (item["workspace_internal"], item["name"], item.get("target", "")))
    dev_deps.sort(key=lambda item: (item["workspace_internal"], item["name"]))
    return runtime_deps, dev_deps


def build_operations_inventory(
    formal_by_id: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    env_proof = {
        "model": formal_by_id["envelope_v1"]["path"],
        "sha256": formal_by_id["envelope_v1"]["sha256"],
        "lines": formal_by_id["envelope_v1"]["lines"],
        "queries": formal_by_id["envelope_v1"]["queries_summary"],
        "non_vacuity_witness": {
            "model": formal_by_id["envelope_v1_sanity"]["path"],
            "sha256": formal_by_id["envelope_v1_sanity"]["sha256"],
            "lines": formal_by_id["envelope_v1_sanity"]["lines"],
            "queries": formal_by_id["envelope_v1_sanity"]["queries_summary"],
        },
    }
    session_proof = {
        "model": formal_by_id["session_v1"]["path"],
        "sha256": formal_by_id["session_v1"]["sha256"],
        "lines": formal_by_id["session_v1"]["lines"],
        "queries": formal_by_id["session_v1"]["queries_summary"],
    }

    return [
        {
            "id": "0x01_single_unsigned",
            "envelope_type": "0x01",
            "operation": "SingleRecip (Unsigned)",
            "profile_scope": "ctqc.prod.v1",
            "source_module": "crates/ctai-envelope/src/single.rs",
            "allowed_suites": ["0x0102", "0x0201"],
            "algorithms": {
                "0x0102": "X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE (CTAI-KEM-COMB-v1) | XChaCha20-SIV + KMAC256 RtC-384",
                "0x0201": "X-Wing (X25519 + ML-KEM-768) | AES-256-GCM-SIV + KMAC256 RtC-384",
            },
            "randomness_source": "CtaiDrbg (per-draw dual-PRNG)",
            "aead_engine": "ctai-aead::AeadSession (crates/ctai-aead/src/session.rs)",
            "secret_containers": [
                "ZeroizeOnDrop",
                "Zeroizing<Vec<u8>>",
                "GuardedSecretBox<T> (opt-in std application custody; ZeroValidSecret + fork_epoch)",
                "ExpandedDecapsulationKey<S>",
            ],
            "formal_proof": env_proof,
            "sdk_entrypoints": {
                "rust": [
                    "ctai_envelope::seal_envelope",
                    "ctai_envelope::open_envelope",
                    "ctai_envelope::open_envelope_expanded",
                    "ctai_envelope::open_envelope_expanded_serial",
                ],
                "c99_ffi": [
                    "ctai_seal",
                    "ctai_open",
                    "ctai_open_expanded",
                    "ctai_open_batch_expanded",
                ],
                "python": [
                    "ctqc.seal",
                    "ctqc.open_envelope",
                    "ctqc.open_expanded",
                    "ctqc.open_batch_expanded",
                ],
                "js_wasm": [
                    "client.seal",
                    "client.open",
                    "client.openExpanded",
                ],
                "java_ffm": [
                    "Ctqc.seal",
                    "Ctqc.open",
                    "Ctqc.openExpanded",
                    "Ctqc.openBatchExpanded",
                ],
            },
        },
        {
            "id": "0x01_single_signed_ste",
            "envelope_type": "0x01",
            "operation": "SingleRecip (Signed StE, CTAI-STE-v2)",
            "profile_scope": "ctqc.prod.v1",
            "source_module": "crates/ctai-envelope/src/single.rs",
            "allowed_suites": ["0x0102", "0x0201"],
            "algorithms": {
                "0x0102": (
                    "X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE (CTAI-KEM-COMB-v1) | "
                    "ML-DSA-87 + SLH-DSA-SHAKE-256f (CTAI-SIG-COMB-v1, verify-after-sign) | "
                    "XChaCha20-SIV + KMAC256 RtC-384"
                ),
                "0x0201": (
                    "X-Wing (X25519 + ML-KEM-768) | "
                    "RFC 10073 ML-DSA-65 + Ed25519 (verify-after-sign) | "
                    "AES-256-GCM-SIV + KMAC256 RtC-384"
                ),
            },
            "randomness_source": "CtaiDrbg (per-draw dual-PRNG)",
            "aead_engine": "ctai-aead::AeadSession (crates/ctai-aead/src/session.rs)",
            "secret_containers": [
                "ZeroizeOnDrop",
                "Zeroizing<Vec<u8>>",
                "GuardedSecretBox<T> (opt-in std application custody; ZeroValidSecret + fork_epoch)",
                "ExpandedDecapsulationKey<S>",
                "PreparedSigningKey<S>",
            ],
            "formal_proof": env_proof,
            "sdk_entrypoints": {
                "rust": [
                    "ctai_envelope::seal_envelope",
                    "ctai_envelope::seal_envelope_prepared",
                    "ctai_envelope::open_envelope",
                    "ctai_envelope::open_envelope_expanded",
                    "ctai_envelope::seal_authenticated_object_prepared",
                    "ctai_envelope::open_authenticated_object_expanded",
                    "ctai_envelope::open_authenticated_object_expanded_with_receipt",
                    "ctai_envelope::verify_ste_receipt",
                    "ctai_envelope::{seal,open}_authenticated_split_custody",
                ],
                "c99_ffi": [
                    "ctai_seal",
                    "ctai_seal_prepared",
                    "ctai_open",
                    "ctai_open_expanded",
                    "ctai_open_batch_expanded",
                    "ctai_context_encode_canonical",
                    "ctai_seal_authenticated_object_prepared",
                    "ctai_open_authenticated_object_expanded",
                    "ctai_open_authenticated_object_expanded_with_receipt",
                    "ctai_verify_ste_receipt",
                ],
                "python": [
                    "ctqc.seal",
                    "ctqc.seal_prepared",
                    "ctqc.open_envelope",
                    "ctqc.open_expanded",
                    "ctqc.open_batch_expanded",
                    "ctqc.encode_canonical_context",
                    "ctqc.seal_authenticated_object_prepared",
                    "ctqc.open_authenticated_object_expanded",
                    "ctqc.open_authenticated_object_expanded_with_receipt",
                    "ctqc.verify_ste_receipt",
                ],
                "js_wasm": [
                    "client.seal",
                    "client.sealPrepared",
                    "client.open",
                    "client.openExpanded",
                    "client.encodeCanonicalContext",
                    "client.sealAuthenticatedObjectPrepared",
                    "client.openAuthenticatedObjectExpanded",
                    "client.openAuthenticatedObjectExpandedWithReceipt",
                    "client.verifySteReceipt",
                ],
                "java_ffm": [
                    "Ctqc.seal",
                    "Ctqc.sealPrepared",
                    "Ctqc.open",
                    "Ctqc.openExpanded",
                    "Ctqc.openBatchExpanded",
                    "Ctqc.encodeCanonicalContext",
                    "Ctqc.sealAuthenticatedObjectPrepared",
                    "Ctqc.openAuthenticatedObjectExpanded",
                    "Ctqc.openAuthenticatedObjectExpandedWithReceipt",
                    "Ctqc.verifySteReceipt",
                ],
            },
        },
        {
            "id": "0x02_multi_recip",
            "envelope_type": "0x02",
            "operation": "MultiRecip (RoutingHint & Anonymous)",
            "profile_scope": "ctqc.prod.v1",
            "source_module": "crates/ctai-envelope/src/multi.rs",
            "allowed_suites": ["0x0102", "0x0201"],
            "algorithms": {
                "0x0102": (
                    "Per-slot X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE + unified 56 B "
                    "XChaCha20-SIV DEK wrap | optional StE ML-DSA-87 + SLH-DSA-SHAKE-256f "
                    "(CTAI-RECIPSET-v1) | XChaCha20-SIV + KMAC256 RtC-384"
                ),
                "0x0201": (
                    "Per-slot X-Wing + unified 56 B XChaCha20-SIV DEK wrap | optional StE "
                    "RFC 10073 ML-DSA-65 + Ed25519 (CTAI-RECIPSET-v1) | "
                    "AES-256-GCM-SIV + KMAC256 RtC-384"
                ),
            },
            "randomness_source": "CtaiDrbg (per-draw dual-PRNG)",
            "aead_engine": "ctai-aead::AeadSession (crates/ctai-aead/src/session.rs) + branchless unwrap_dek_ct",
            "secret_containers": [
                "ZeroizeOnDrop",
                "Zeroizing<Vec<u8>>",
                "GuardedSecretBox<T> (opt-in std application custody; ZeroValidSecret + fork_epoch)",
                "ExpandedDecapsulationKey<S>",
                "PreparedSigningKey<S>",
            ],
            "formal_proof": env_proof,
            "sdk_entrypoints": {
                "rust": [
                    "ctai_envelope::seal_multi_recipient",
                    "ctai_envelope::seal_multi_recipient_prepared",
                    "ctai_envelope::open_multi_recipient",
                    "ctai_envelope::open_multi_recipient_expanded",
                ],
                "c99_ffi": [
                    "ctai_multi_seal",
                    "ctai_multi_seal_prepared",
                    "ctai_multi_open",
                    "ctai_multi_open_expanded",
                ],
                "python": [
                    "ctqc.multi_seal",
                    "ctqc.multi_seal_prepared",
                    "ctqc.multi_open",
                    "ctqc.multi_open_expanded",
                ],
                "js_wasm": [
                    "client.multiSeal",
                    "client.multiSealPrepared",
                    "client.multiOpen",
                    "client.multiOpenExpanded",
                ],
                "java_ffm": [
                    "Ctqc.multiSeal",
                    "Ctqc.multiSealPrepared",
                    "Ctqc.multiOpen",
                    "Ctqc.multiOpenExpanded",
                ],
            },
        },
        {
            "id": "0x03_signed",
            "envelope_type": "0x03",
            "operation": "Signed (Attached & Detached)",
            "profile_scope": "ctqc.prod.v1",
            "source_module": "crates/ctai-envelope/src/signed.rs",
            "allowed_suites": ["0x0102", "0x0201"],
            "algorithms": {
                "0x0102": "ML-DSA-87 + SLH-DSA-SHAKE-256f (CTAI-SIG-COMB-v1, SigDomain::SignedEnvelope, verify-after-sign)",
                "0x0201": "RFC 10073 ML-DSA-65 + Ed25519 (CTAI-R10073-v1 ctx, verify-after-sign)",
            },
            "randomness_source": "CtaiDrbg (per-draw dual-PRNG)",
            "aead_engine": "None (signature-only envelope)",
            "secret_containers": [
                "ZeroizeOnDrop",
                "Zeroizing<Vec<u8>>",
                "GuardedSecretBox<T> (opt-in std application custody; ZeroValidSecret + fork_epoch)",
                "PreparedSigningKey<S>",
            ],
            "formal_proof": None,
            "formal_proof_note": "Signature-only container; verified via KAT, fault-injection, abuse, differential, and fuzz suites.",
            "sdk_entrypoints": {
                "rust": [
                    "ctai_envelope::sign_envelope",
                    "ctai_envelope::sign_envelope_prepared",
                    "ctai_envelope::sign_envelope_split_custody",
                    "ctai_envelope::verify_signed_envelope",
                    "ctai_envelope::verify_signed_envelope_fault_hardened",
                ],
                "c99_ffi": [
                    "ctai_sign",
                    "ctai_sign_prepared",
                    "ctai_verify",
                    "ctai_verify_batch",
                    "ctai_verify_fault_hardened",
                ],
                "python": [
                    "ctqc.sign",
                    "ctqc.sign_prepared",
                    "ctqc.verify",
                    "ctqc.verify_batch",
                    "ctqc.verify_signed_fault_hardened",
                ],
                "js_wasm": [
                    "client.sign",
                    "client.signPrepared",
                    "client.verify",
                    "client.verifySignedFaultHardened",
                ],
                "java_ffm": [
                    "Ctqc.sign",
                    "Ctqc.signPrepared",
                    "Ctqc.verify",
                    "Ctqc.verifyBatch",
                    "Ctqc.verifySignedFaultHardened",
                ],
            },
        },
        {
            "id": "0x04_stream_chunk",
            "envelope_type": "0x04",
            "operation": "StreamChunk (StreamSealer / StreamOpener + mandatory finish())",
            "profile_scope": "ctqc.prod.v1",
            "source_module": "crates/ctai-envelope/src/stream.rs",
            "allowed_suites": ["0x0102", "0x0201"],
            "algorithms": {
                "0x0102": "Chunk-0 X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE | per-chunk XChaCha20-SIV + KMAC256 RtC-384",
                "0x0201": "Chunk-0 X-Wing (X25519 + ML-KEM-768) | per-chunk AES-256-GCM-SIV + KMAC256 RtC-384",
            },
            "randomness_source": "CtaiDrbg (per-draw dual-PRNG)",
            "aead_engine": "ctai-aead::AeadSession (crates/ctai-aead/src/session.rs)",
            "secret_containers": [
                "ZeroizeOnDrop",
                "Zeroizing<Vec<u8>>",
                "GuardedSecretBox<T> (opt-in std application custody; ZeroValidSecret + fork_epoch)",
                "ExpandedDecapsulationKey<S>",
                "StreamSealer<S>",
                "StreamOpener<'a, S>",
            ],
            "formal_proof": env_proof,
            "sdk_entrypoints": {
                "rust": [
                    "ctai_envelope::StreamSealer::{new, seal_chunk, seal_chunk_into}",
                    "ctai_envelope::StreamOpener::{new, new_expanded, open_chunk, open_chunk_into, finish, finish_with_receipt}",
                    "ctai_envelope::AtomicStreamOpener::{new, new_expanded, push_chunk, finish_and_commit}",
                ],
                "c99_ffi": [
                    "ctai_stream_sealer_new",
                    "ctai_stream_sealer_seal_chunk",
                    "ctai_stream_sealer_seal_chunk_into",
                    "ctai_stream_opener_new",
                    "ctai_stream_opener_new_expanded",
                    "ctai_stream_opener_open_chunk",
                    "ctai_stream_opener_open_chunk_into",
                    "ctai_stream_opener_finish",
                    "ctai_atomic_stream_opener_new_expanded",
                    "ctai_atomic_stream_push_chunk",
                    "ctai_atomic_stream_finish_and_commit",
                ],
                "python": [
                    "ctqc.StreamSealer.{seal_chunk, seal_chunk_into}",
                    "ctqc.StreamOpener.{open_chunk, open_chunk_into, finish}",
                    "ctqc.AtomicStreamOpener.{open_expanded, push_chunk, finish_and_commit}",
                ],
                "js_wasm": [
                    "client.createStreamSealer -> StreamSealer.sealChunk",
                    "client.createStreamOpener / client.streamOpenerNewExpanded -> StreamOpener.{openChunk, finish}",
                    "client.openAtomicStreamExpanded -> AtomicStreamOpener.{pushChunk, finishAndCommit}",
                ],
                "java_ffm": [
                    "Ctqc.createStreamSealer -> StreamSealer.{sealChunk, sealChunkInto}",
                    "Ctqc.createStreamOpener / Ctqc.streamOpenerNewExpanded -> StreamOpener.{openChunk, openChunkInto, finish}",
                    "Ctqc.atomicStreamOpenerNewExpanded / AtomicStreamOpener.{openExpanded, pushChunk, finishAndCommit}",
                ],
            },
        },
        {
            "id": "0x05_session_channel",
            "envelope_type": "0x05",
            "operation": "SessionChannel (1-RTT Handshake, Key-Phase Ratchets, Async PQ PCS Rekey)",
            "profile_scope": "v0.3-track",
            "source_module": "crates/ctai-envelope/src/session.rs",
            "allowed_suites": ["0x0102", "0x0112", "0x0113", "0x0114", "0x0201", "0x0101", "0x0103", "0x0301"],
            "algorithms": {
                "handshake_and_rekey": "Triple-Hedge / suite KEM + KMAC256 (CTAI-SESS-INIT-v2 / CTAI-SESS-PCS-v2)",
                "data_frames": "Directional KMAC256 chain ratchets (CTAI-SESS-PHASE-v2) + suite AeadSession (0x0112/0x0113/0x0114/0x0102) + RFC 6479 replay window",
            },
            "randomness_source": "CtaiFastDrbg (4 KiB buffered dual-PRNG)",
            "aead_engine": "ctai-aead::AeadSession (crates/ctai-aead/src/session.rs)",
            "secret_containers": [
                "ZeroizeOnDrop",
                "Zeroizing<T>",
                "PendingSessionInitiator<S>",
                "SessionChannel<S>",
                "PendingPqRekey<S>",
            ],
            "formal_proof": session_proof,
            "sdk_entrypoints": {
                "rust": [
                    "ctai_envelope::SessionChannel::{initiate, accept_expanded, seal_frame_into, open_frame_into, initiate_pq_rekey, apply_pq_rekey_expanded, activate_pq_rekey, cancel_pending_pq_rekey}",
                    "ctai_envelope::PendingSessionInitiator::finish",
                ],
                "c99_ffi": [
                    "ctai_session_initiate",
                    "ctai_session_accept_expanded",
                    "ctai_session_finish_initiator",
                    "ctai_session_seal_frame_into",
                    "ctai_session_open_frame_into",
                    "ctai_session_initiate_pq_rekey",
                    "ctai_session_apply_pq_rekey_expanded",
                    "ctai_session_activate_pq_rekey",
                    "ctai_session_cancel_pending_pq_rekey",
                ],
                "python": [
                    "ctqc.session_initiate / SessionPending.finish",
                    "ctqc.session_accept_expanded",
                    "SessionChannel.{seal_frame, seal_frame_into, open_frame, open_frame_into, initiate_pq_rekey, apply_pq_rekey_expanded, activate_pq_rekey, cancel_pending_pq_rekey}",
                ],
                "js_wasm": [
                    "client.sessionInitiate -> SessionPending.finish",
                    "client.sessionAcceptExpanded",
                    "SessionChannel.{sealFrame, sealFrameInto, openFrame, openFrameInto, initiatePqRekey, applyPqRekeyExpanded, activatePqRekey, cancelPendingPqRekey}",
                ],
                "java_ffm": [
                    "Ctqc.sessionInitiate -> SessionPending.finish",
                    "Ctqc.sessionAcceptExpanded",
                    "SessionChannel.{sealFrame, sealFrameInto, openFrame, openFrameInto, initiatePqRekey, applyPqRekeyExpanded, activatePqRekey, cancelPendingPqRekey}",
                ],
            },
        },
        {
            "id": "0x07_merkle_batch_signed",
            "envelope_type": "0x07",
            "operation": "MerkleBatchSigned (Blinded RFC 9162 Merkle-Batched Signatures)",
            "profile_scope": "v0.3-track",
            "source_module": "crates/ctai-envelope/src/merkle_batch.rs",
            "allowed_suites": ["0x0102", "0x0112", "0x0113", "0x0114", "0x0201", "0x0101", "0x0103", "0x0301"],
            "algorithms": {
                "tree": "Blinded RFC 9162 Merkle tree over 512-bit TurboSHAKE256 digests (32 B per-leaf blind, 1..=65,536 leaves)",
                "root_signature": "Suite composite signature under SigDomain::MerkleBatch (CTAI-MERKLE-ROOT-v1, verify-after-sign)",
            },
            "randomness_source": "CtaiFastDrbg (4 KiB buffered dual-PRNG)",
            "aead_engine": "None (signature-only batch container)",
            "secret_containers": [
                "ZeroizeOnDrop",
                "Zeroizing<T>",
                "PreparedSigningKey<S>",
                "MerkleBatchResult",
            ],
            "formal_proof": None,
            "formal_proof_note": "Outside ProVerif scope; covered by differential backend equivalence and fuzz regression suites.",
            "sdk_entrypoints": {
                "rust": [
                    "ctai_envelope::sign_merkle_batch",
                    "ctai_envelope::sign_merkle_batch_prepared",
                    "ctai_envelope::verify_merkle_batch_header",
                    "ctai_envelope::verify_merkle_item_proof",
                ],
                "c99_ffi": [
                    "ctai_merkle_sign_batch_prepared",
                    "ctai_merkle_batch_header",
                    "ctai_merkle_batch_extract_proof",
                    "ctai_merkle_verify_header",
                    "ctai_merkle_verify_item_proof",
                ],
                "python": [
                    "ctqc.merkle_sign_batch_prepared",
                    "MerkleBatch.{header_wire, extract_proof}",
                    "ctqc.merkle_verify_header -> VerifiedMerkleRoot.verify_item_proof",
                ],
                "js_wasm": [
                    "client.merkleSignBatchPrepared -> MerkleBatch.{headerWire, extractProof}",
                    "client.merkleVerifyHeader -> VerifiedMerkleRoot.verifyItemProof",
                ],
                "java_ffm": [
                    "Ctqc.merkleSignBatchPrepared -> MerkleBatch.{headerWire, extractProof}",
                    "Ctqc.merkleVerifyHeader -> VerifiedMerkleRoot.verifyItemProof",
                ],
            },
        },
    ]


def verify_static_invariants(
    inventory: dict[str, Any],
    check_code_bindings: bool,
) -> list[str]:
    """Check source-tree invariants so inventory cannot drift from shipped code."""
    errors: list[str] = []

    # 1. Verify ctai-aead::AeadSession exists and is called by all v1.0 AEAD envelopes.
    aead_session_path = REPO_ROOT / "crates/ctai-aead/src/session.rs"
    if not aead_session_path.is_file():
        errors.append("Missing crates/ctai-aead/src/session.rs")
    else:
        aead_src = aead_session_path.read_text(encoding="utf-8")
        if "pub struct AeadSession" not in aead_src:
            errors.append("crates/ctai-aead/src/session.rs does not define `pub struct AeadSession`")

    for env_rel in (
        "crates/ctai-envelope/src/single.rs",
        "crates/ctai-envelope/src/multi.rs",
        "crates/ctai-envelope/src/stream.rs",
    ):
        env_path = REPO_ROOT / env_rel
        if not env_path.is_file():
            errors.append(f"Missing {env_rel}")
        elif "AeadSession" not in env_path.read_text(encoding="utf-8"):
            errors.append(f"{env_rel} does not reference AeadSession")

    # 2. Verify M2, v0.3-track envelope modules, and DRBG / hw_guard sources exist.
    for rel, token in (
        ("crates/ctai-envelope/src/session.rs", "pub struct SessionChannel"),
        ("crates/ctai-envelope/src/merkle_batch.rs", "verify_merkle_batch_header"),
        ("crates/ctai-primitives/src/drbg.rs", "pub struct CtaiDrbg"),
        ("crates/ctai-primitives/src/drbg.rs", "pub struct CtaiFastDrbg"),
        ("crates/ctai-primitives/src/hw_guard.rs", "pub struct DitGuard"),
        ("crates/ctai-primitives/src/sig/fault_guard.rs", "pub fn verify_twice_hardened"),
        ("crates/ctai-combiners/src/split_custody.rs", "pub trait SplitKemCustody"),
        ("crates/ctai-envelope/src/context.rs", "pub struct ExpectedContext"),
        ("crates/ctai-envelope/src/object_api.rs", "pub struct SteNonRepudiationReceipt"),
        ("crates/ctai-envelope/src/atomic_stream.rs", "pub struct AtomicStreamOpener"),
        ("crates/ctai-envelope/src/keyring.rs", "pub struct CtqcKeyring"),
        ("crates/ctai-envelope/src/replay.rs", "pub struct DurableFileReplayStore"),
        ("crates/ctai-primitives/src/cnsa_drbg.rs", "pub struct CnsaCtrDrbgRng"),
        ("crates/ctai-primitives/src/hw_guard.rs", "pub unsafe trait ZeroValidSecret"),
        ("crates/ctai-primitives/src/keys.rs", "pub const fn export_raw_seed"),
        ("crates/ctai-envelope/src/seekable_archive.rs", "pub struct SeekableArchiveReader"),
        ("crates/ctai-envelope/src/padme.rs", "pub fn padme_pad"),
        ("crates/ctai-envelope/src/multi.rs", "pub enum DecoyRecipientBucket"),
        ("crates/ctai-aead/src/flightdeck.rs", "pub struct FlightDeckSession"),
        ("crates/ctai-combiners/src/buff_v2.rs", "pub const BUFF_SANDWICH_MAGIC"),
        ("crates/ctai-combiners/src/buff_v2.rs", "pub const KEM_COMB_V2_DOMAIN"),
    ):
        path = REPO_ROOT / rel
        if not path.is_file():
            errors.append(f"Missing required source file: {rel}")
        elif token not in path.read_text(encoding="utf-8"):
            errors.append(f"Expected symbol `{token}` not found in {rel}")

    # 3. Verify inventory internal consistency invariants.
    aead_entries = [
        c for c in inventory["shared_core_components"]
        if c["component"] == "ctai-aead::AeadSession"
    ]
    if len(aead_entries) != 1 or aead_entries[0]["profile_scope"] != "ctqc.prod.v1" or not aead_entries[0]["in_v1_audit_scope"]:
        errors.append("Inventory invariant failed: ctai-aead::AeadSession must be inside ctqc.prod.v1")

    ops_by_id = {op["id"]: op for op in inventory["operations"]}
    required_v1_ops = {
        "0x01_single_unsigned",
        "0x01_single_signed_ste",
        "0x02_multi_recip",
        "0x03_signed",
        "0x04_stream_chunk",
    }
    required_v03_ops = {"0x05_session_channel", "0x07_merkle_batch_signed"}

    for op_id in required_v1_ops:
        op = ops_by_id.get(op_id)
        if op is None:
            errors.append(f"Missing operation in inventory: {op_id}")
            continue
        if op["profile_scope"] != "ctqc.prod.v1":
            errors.append(f"Operation {op_id} must have profile_scope == 'ctqc.prod.v1'")
        if not op["randomness_source"].startswith("CtaiDrbg"):
            errors.append(f"Operation {op_id} must use CtaiDrbg, got {op['randomness_source']!r}")
        if op["allowed_suites"] != ["0x0102", "0x0201"]:
            errors.append(f"Operation {op_id} must restrict ctqc.prod.v1 suites to ['0x0102', '0x0201']")

    for op_id in required_v03_ops:
        op = ops_by_id.get(op_id)
        if op is None:
            errors.append(f"Missing operation in inventory: {op_id}")
            continue
        if op["profile_scope"] != "v0.3-track":
            errors.append(f"Operation {op_id} must have profile_scope == 'v0.3-track'")
        if not op["randomness_source"].startswith("CtaiFastDrbg"):
            errors.append(f"Operation {op_id} must use CtaiFastDrbg, got {op['randomness_source']!r}")

    for op in inventory["operations"]:
        for sdk in ("rust", "c99_ffi", "python", "js_wasm", "java_ffm"):
            if not op["sdk_entrypoints"].get(sdk):
                errors.append(f"Operation {op['id']} missing SDK entrypoints for {sdk}")

    frontier = inventory.get("experimental_frontier_surfaces", [])
    required_frontier_ids = {
        "m5_0x08_seekable_archive",
        "m5_padme_padding",
        "m5_decoy_anonymous_0x02",
        "m5_flightdeck_aead",
        "m5_buff_sandwich_sig",
        "m5_kem_comb_v2",
    }
    found_frontier_ids = {s["id"] for s in frontier}
    missing_frontier = sorted(required_frontier_ids - found_frontier_ids)
    if missing_frontier:
        errors.append(f"Inventory missing M5 experimental frontier surface(s): {missing_frontier}")
    for surf in frontier:
        if surf.get("in_v1_audit_scope") is not False:
            errors.append(f"Experimental frontier surface {surf['id']} must have in_v1_audit_scope == False")
        if not surf.get("ctqc_prod_v1_binding"):
            errors.append(f"Experimental frontier surface {surf['id']} missing ctqc_prod_v1_binding")

    # 4. Optional post-M1 code-binding verification (--check-code-bindings).
    if check_code_bindings:
        suite_rs = (REPO_ROOT / "crates/ctai-primitives/src/suite.rs").read_text(encoding="utf-8")
        for sym in (
            "AuditedV1Suite",
            "production_v1_sovereign",
            "production_v1_compact",
            "production_v1_any",
        ):
            if sym not in suite_rs:
                errors.append(f"--check-code-bindings: `{sym}` not found in crates/ctai-primitives/src/suite.rs")

        hw_guard_rs = (REPO_ROOT / "crates/ctai-primitives/src/hw_guard.rs").read_text(encoding="utf-8")
        if "GuardedSecretBox" not in hw_guard_rs:
            errors.append("--check-code-bindings: `GuardedSecretBox` not found in crates/ctai-primitives/src/hw_guard.rs")
        if "impl<T: ZeroValidSecret> core::ops::Deref for GuardedSecretBox<T>" in hw_guard_rs:
            errors.append("--check-code-bindings: unchecked `Deref` must not be implemented on GuardedSecretBox<T>")
        if "pub fn try_new_with" not in hw_guard_rs or "pub fn try_from_mut" not in hw_guard_rs:
            errors.append("--check-code-bindings: `try_new_with` / `try_from_mut` missing in crates/ctai-primitives/src/hw_guard.rs")

        replay_rs = (REPO_ROOT / "crates/ctai-envelope/src/replay.rs").read_text(encoding="utf-8")
        if "CTAI-RPL-W3" not in replay_rs:
            errors.append("--check-code-bindings: WAL v3 (`CTAI-RPL-W3`) not found in crates/ctai-envelope/src/replay.rs")

        ffi_dispatch = (REPO_ROOT / "crates/ctai-ffi/src/dispatch.rs").read_text(encoding="utf-8")
        if "CtaiDrbg" not in ffi_dispatch:
            errors.append("--check-code-bindings: `CtaiDrbg` not referenced in crates/ctai-ffi/src/dispatch.rs")

        ffi_lib = (REPO_ROOT / "crates/ctai-ffi/src/lib.rs").read_text(encoding="utf-8")
        for sym in (
            "ctai_context_encode_canonical",
            "ctai_seal_authenticated_object_prepared",
            "ctai_open_authenticated_object_expanded",
            "ctai_open_authenticated_object_expanded_with_receipt",
            "ctai_verify_ste_receipt",
            "ctai_atomic_stream_opener_new_expanded",
            "ctai_atomic_stream_push_chunk",
            "ctai_atomic_stream_finish_and_commit",
            "ctai_verify_fault_hardened",
        ):
            if sym not in ffi_lib:
                errors.append(f"--check-code-bindings: `{sym}` not found in crates/ctai-ffi/src/lib.rs")

        wasm_lib = (REPO_ROOT / "crates/ctai-wasm/src/lib.rs").read_text(encoding="utf-8")
        if "CtaiDrbg" not in wasm_lib:
            errors.append("--check-code-bindings: `CtaiDrbg` not referenced in crates/ctai-wasm/src/lib.rs")
        for sym in (
            "ctai_wasm_context_encode_canonical",
            "ctai_wasm_seal_authenticated_object_prepared",
            "ctai_wasm_open_authenticated_object_expanded",
            "ctai_wasm_open_authenticated_object_expanded_with_receipt",
            "ctai_wasm_verify_ste_receipt",
            "ctai_wasm_atomic_stream_opener_new_expanded",
            "ctai_wasm_atomic_stream_push_chunk",
            "ctai_wasm_atomic_stream_finish_and_commit",
            "ctai_wasm_verify_fault_hardened",
        ):
            if sym not in wasm_lib:
                errors.append(f"--check-code-bindings: `{sym}` not found in crates/ctai-wasm/src/lib.rs")

    return errors


def build_inventory() -> dict[str, Any]:
    root_manifest = load_toml(REPO_ROOT / "Cargo.toml")
    lock_path = REPO_ROOT / "Cargo.lock"
    lock_data = load_toml(lock_path)
    lock_sha256, _ = normalized_sha256_and_lines(lock_path)
    by_name = resolve_lock_packages(lock_data)

    ws_pkg = root_manifest["workspace"]["package"]
    workspace_members = {Path(m).name for m in root_manifest["workspace"]["members"]}

    crates_list: list[dict[str, Any]] = []
    third_party_index: dict[tuple[str, str], dict[str, Any]] = {}

    for crate_name in RELEASE_CRATES:
        manifest_rel = Path("crates") / crate_name / "Cargo.toml"
        manifest = load_toml(REPO_ROOT / manifest_rel)
        pkg_meta = manifest["package"]
        lock_candidates = by_name.get(crate_name, [])
        if len(lock_candidates) != 1:
            raise RuntimeError(f"Expected 1 Cargo.lock entry for {crate_name}, found {len(lock_candidates)}")
        lock_pkg = lock_candidates[0]

        runtime_deps, dev_deps = collect_manifest_dependencies(
            manifest, lock_pkg, by_name, workspace_members
        )

        for dep in runtime_deps:
            if not dep["workspace_internal"]:
                key = (dep["name"], dep["version"])
                rec = third_party_index.setdefault(
                    key,
                    {
                        "name": dep["name"],
                        "version": dep["version"],
                        "source": dep["source"],
                        "checksum": dep.get("checksum"),
                        "usage": "runtime",
                        "used_by": [],
                    },
                )
                rec["usage"] = "runtime"
                if crate_name not in rec["used_by"]:
                    rec["used_by"].append(crate_name)

        for dep in dev_deps:
            if not dep["workspace_internal"]:
                key = (dep["name"], dep["version"])
                rec = third_party_index.setdefault(
                    key,
                    {
                        "name": dep["name"],
                        "version": dep["version"],
                        "source": dep["source"],
                        "checksum": dep.get("checksum"),
                        "usage": "dev-only",
                        "used_by": [],
                    },
                )
                label = f"{crate_name} (dev)"
                if label not in rec["used_by"]:
                    rec["used_by"].append(label)

        crate_types = manifest.get("lib", {}).get("crate-type", ["rlib"])
        crates_list.append(
            {
                "name": crate_name,
                "version": lock_pkg["version"],
                "manifest_path": manifest_rel.as_posix(),
                "edition": ws_pkg["edition"] if pkg_meta.get("edition", {}).get("workspace") else pkg_meta.get("edition"),
                "rust_version": ws_pkg["rust-version"] if pkg_meta.get("rust-version", {}).get("workspace") else pkg_meta.get("rust-version"),
                "license": ws_pkg["license"] if pkg_meta.get("license", {}).get("workspace") else pkg_meta.get("license"),
                "description": pkg_meta.get("description", ""),
                "crate_types": crate_types,
                "features": sorted(manifest.get("features", {}).keys()),
                "runtime_dependencies": runtime_deps,
                "dev_dependencies": dev_deps,
            }
        )

    pinned_third_party = sorted(
        third_party_index.values(),
        key=lambda item: (item["usage"] != "runtime", item["name"], item["version"]),
    )

    formal_models: list[dict[str, Any]] = []
    formal_by_id: dict[str, dict[str, Any]] = {}
    for spec in FORMAL_MODEL_SPECS:
        model_path = REPO_ROOT / spec["path"]
        if not model_path.is_file():
            raise RuntimeError(f"Formal model not found: {spec['path']}")
        sha256, lines = normalized_sha256_and_lines(model_path)
        entry = {
            **spec,
            "lines": lines,
            "sha256": sha256,
        }
        formal_models.append(entry)
        formal_by_id[spec["id"]] = entry

    operations = build_operations_inventory(formal_by_id)

    return {
        "schema_version": "1.0.0",
        "generator": "ci/generate_release_inventory.py",
        "profile_id": "ctqc.prod.v1",
        "workspace": {
            "version": ws_pkg["version"],
            "edition": ws_pkg["edition"],
            "rust_version": ws_pkg["rust-version"],
            "license": ws_pkg["license"],
            "repository": ws_pkg.get("repository", ""),
            "cargo_lock_lf_sha256": lock_sha256,
            "cargo_lock_version": lock_data.get("version"),
        },
        "rng_mapping": RNG_PROFILES,
        "shared_core_components": list(SHARED_CORE_COMPONENTS),
        "experimental_frontier_surfaces": list(EXPERIMENTAL_FRONTIER_SURFACES),
        "suites": list(SUITE_INVENTORY),
        "operations": operations,
        "formal_models": formal_models,
        "release_crates": crates_list,
        "pinned_third_party_crates": pinned_third_party,
    }


def render_markdown(inv: dict[str, Any]) -> str:
    ws = inv["workspace"]
    lines: list[str] = [
        "# CTQC v1.0 Release Component & Dependency Inventory",
        "",
        "> **Machine-Generated Artifact** — Generated by [`ci/generate_release_inventory.py`](../ci/generate_release_inventory.py) (`--write`) and verified in CI (`--verify`). Do not edit manually.",
        f"> **Profile:** `{inv['profile_id']}` · **Workspace Version:** `{ws['version']}` · **Rust:** `{ws['rust_version']}` (Edition `{ws['edition']}`) · **License:** `{ws['license']}`",
        "> **JSON Companion:** [`docs/release-inventory-v1.json`](release-inventory-v1.json) · **Production Profile:** [`docs/v1-production-profile.md`](v1-production-profile.md) · **Audit Tracker:** [`docs/tier2-audit-checklist.md`](tier2-audit-checklist.md)",
        "",
        "---",
        "",
        "## 1. Randomness Source Mapping (`ctqc.prod.v1` vs. `v0.3-track`)",
        "",
        "| Profile Scope | RNG Engine | Classification | Entropy & Fork Cadence | Covered Operations / Suites |",
        "|---|---|---|---|---|",
    ]

    for scope_key, cfg in inv["rng_mapping"].items():
        ops_str = ", ".join(f"`{s}`" for s in cfg["scope_operations"])
        suites_str = ", ".join(f"`{s}`" for s in cfg["scope_suites"])
        lines.append(
            f"| **`{scope_key}`** | `{cfg['rng']}` ([`{Path(cfg['module']).name}`](../{cfg['module']})) "
            f"| {cfg['classification']} | {cfg['entropy_cadence']} "
            f"| {ops_str} (Suites: {suites_str}) |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            "## 2. Core Shared Components & Scope Boundary",
            "",
            "| Component | Source Module | Profile Scope | In `ctqc.prod.v1` Audit? | Role & Secret Containers |",
            "|---|---|---|---|---|",
        ]
    )

    for comp in inv["shared_core_components"]:
        in_scope = "**YES**" if comp["in_v1_audit_scope"] else "No (`v0.3-track`)"
        containers = ", ".join(f"`{c}`" for c in comp["secret_containers"])
        lines.append(
            f"| `{comp['component']}` | [`{comp['module']}`](../{comp['module']}) "
            f"| `{comp['profile_scope']}` | {in_scope} "
            f"| {comp['role']} *(Containers: {containers})* |"
        )

    lines.extend(
        [
            "",
            "### 2.1 Opt-In Experimental Frontier Surfaces (Outside `ctqc.prod.v1` Audit Scope)",
            "",
            "| Surface | Source Module | Profile Scope | In `ctqc.prod.v1` Audit? | `ctqc.prod.v1` Rejection / Isolation Binding |",
            "|---|---|---|---|---|",
        ]
    )
    for surf in inv.get("experimental_frontier_surfaces", []):
        syms = ", ".join(f"`{s}`" for s in surf["symbols"])
        lines.append(
            f"| **{surf['surface']}** | [`{surf['module']}`](../{surf['module']}) "
            f"| `{surf['profile_scope']}` | No (`experimental-m5-opt-in`) "
            f"| {surf['ctqc_prod_v1_binding']} *(Symbols: {syms})* |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            "## 3. Public Operations Inventory (`0x01`–`0x07`)",
            "",
            "| Op | Operation | Profile Scope | Allowed Suites | RNG | AEAD Engine | Secret Containers | Formal Proof (Live SHA-256) |",
            "|---|---|---|---|---|---|---|---|",
        ]
    )

    for op in inv["operations"]:
        suites = ", ".join(f"`{s}`" for s in op["allowed_suites"])
        containers = ", ".join(f"`{c}`" for c in op["secret_containers"])
        proof = op["formal_proof"]
        if proof is not None:
            proof_cell = (
                f"[`{Path(proof['model']).name}`](../{proof['model']}) "
                f"(`{proof['sha256'][:16]}...`, {proof['lines']} lines; {proof['queries']})"
            )
            witness = proof.get("non_vacuity_witness")
            if witness is not None:
                proof_cell += (
                    f"<br>+ [`{Path(witness['model']).name}`](../{witness['model']}) "
                    f"(`{witness['sha256'][:16]}...`, {witness['lines']} lines; {witness['queries']})"
                )
        else:
            proof_cell = f"None — {op.get('formal_proof_note', 'outside ProVerif scope')}"
        lines.append(
            f"| `{op['envelope_type']}` | **{op['operation']}** (`{op['source_module']}`) "
            f"| **`{op['profile_scope']}`** | {suites} | `{op['randomness_source']}` "
            f"| `{op['aead_engine']}` | {containers} | {proof_cell} |"
        )

    lines.extend(
        [
            "",
            "### 3.1 Five-Language SDK Entrypoint Map",
            "",
            "| Operation | Rust | C99 / C++17 (`ctai-ffi`) | Python (`ctqc`) | JS / TS (`ctai-wasm`) | Java 22–25 (FFM) |",
            "|---|---|---|---|---|---|",
        ]
    )

    for op in inv["operations"]:
        ep = op["sdk_entrypoints"]
        def fmt_list(items: list[str]) -> str:
            return "<br>".join(f"`{item}`" for item in items)

        lines.append(
            f"| `{op['envelope_type']}` {op['operation']} "
            f"| {fmt_list(ep['rust'])} | {fmt_list(ep['c99_ffi'])} "
            f"| {fmt_list(ep['python'])} | {fmt_list(ep['js_wasm'])} "
            f"| {fmt_list(ep['java_ffm'])} |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            "## 4. Cryptographic Suite Inventory",
            "",
            "| Suite ID | Canonical Name | Profile Scope | `AuditedV1Suite` | KEM | Signature | AEAD & Commitment | RNG |",
            "|---|---|---|---|---|---|---|---|",
        ]
    )

    for s in inv["suites"]:
        marker = "**Yes**" if s["audited_v1_marker"] else "No"
        kem = " + ".join(s["kem"])
        sig = " + ".join(s["signature"])
        lines.append(
            f"| `{s['suite_id']}` | `{s['name']}` | `{s['profile_scope']}` | {marker} "
            f"| {kem} | {sig} | {s['aead']} | `{s['rng']}` |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            "## 5. Formal Verification Artifacts (Attested SHA-256)",
            "",
            "| Model File | Profile Scope | Tool | Lines | SHA-256 | Result Summary |",
            "|---|---|---|---:|---|---|",
        ]
    )

    for fm in inv["formal_models"]:
        lines.append(
            f"| [`{fm['path']}`](../{fm['path']}) | `{fm['profile_scope']}` | {fm['tool']} "
            f"| `{fm['lines']}` | `{fm['sha256']}` | {fm['queries_summary']} |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            "## 6. Shipped Workspace Crates & Exact Pinned Dependencies (`Cargo.lock`)",
            "",
            f"- **Workspace Lockfile (`Cargo.lock`, LF-normalized SHA-256):** `{ws['cargo_lock_lf_sha256']}`",
            "",
            "### 6.1 Workspace Release Crates",
            "",
            "| Crate | Version | Crate Types | Features | Direct Runtime Dependencies (Pinned) | Dev-Only Dependencies |",
            "|---|---|---|---|---|---|",
        ]
    )

    for crate in inv["release_crates"]:
        ctypes = ", ".join(f"`{t}`" for t in crate["crate_types"])
        feats = ", ".join(f"`{f}`" for f in crate["features"]) if crate["features"] else "*none*"
        rdeps = []
        for d in crate["runtime_dependencies"]:
            suffix = ""
            if d.get("optional"):
                suffix += " *(opt)*"
            if d.get("target"):
                suffix += f" *({d['target']})*"
            rdeps.append(f"`{d['name']} {d['version']}`{suffix}")
        ddeps = [f"`{d['name']} {d['version']}`" for d in crate["dev_dependencies"]]
        lines.append(
            f"| [`{crate['name']}`](../{crate['manifest_path']}) | `{crate['version']}` "
            f"| {ctypes} | {feats} | {', '.join(rdeps) if rdeps else '*none*'} "
            f"| {', '.join(ddeps) if ddeps else '*none*'} |"
        )

    lines.extend(
        [
            "",
            "### 6.2 Pinned Third-Party Cryptographic & System Crates",
            "",
            "| Crate | Pinned Version | Usage | Direct Dependents | `Cargo.lock` SHA-256 Checksum |",
            "|---|---|---|---|---|",
        ]
    )

    for dep in inv["pinned_third_party_crates"]:
        used_by = ", ".join(f"`{u}`" for u in dep["used_by"])
        checksum = f"`{dep['checksum']}`" if dep.get("checksum") else "*workspace*"
        lines.append(
            f"| `{dep['name']}` | `{dep['version']}` | `{dep['usage']}` | {used_by} | {checksum} |"
        )

    lines.append("")
    return "\n".join(lines)


def check_freshness(path: Path, expected: str) -> tuple[bool, str]:
    if not path.is_file():
        return False, f"Missing generated file: {path.relative_to(REPO_ROOT).as_posix()}"
    actual = path.read_text(encoding="utf-8")
    if actual == expected:
        return True, ""
    diff = "".join(
        difflib.unified_diff(
            actual.splitlines(keepends=True),
            expected.splitlines(keepends=True),
            fromfile=f"committed/{path.relative_to(REPO_ROOT).as_posix()}",
            tofile=f"generated/{path.relative_to(REPO_ROOT).as_posix()}",
            n=2,
        )
    )
    return False, diff


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate or verify CTQC v1.0 release component and dependency inventory."
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--write",
        action="store_true",
        help="Regenerate docs/release-inventory-v1.{json,md} on disk.",
    )
    mode.add_argument(
        "--verify",
        action="store_true",
        help="Recompute in memory, check invariants, and verify committed files are up to date.",
    )
    parser.add_argument(
        "--check-code-bindings",
        action="store_true",
        help="Also assert M1 Rust/FFI/WASM code bindings (AuditedV1Suite, GuardedSecretBox, CtaiDrbg).",
    )
    args = parser.parse_args(argv)

    inventory = build_inventory()
    errors = verify_static_invariants(inventory, check_code_bindings=args.check_code_bindings)
    if errors:
        print("Release inventory static invariant failure(s):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    json_text = json.dumps(inventory, indent=2, ensure_ascii=False) + "\n"
    md_text = render_markdown(inventory)

    json_path = REPO_ROOT / JSON_OUT_REL
    md_path = REPO_ROOT / MD_OUT_REL

    if args.write:
        json_path.parent.mkdir(parents=True, exist_ok=True)
        with json_path.open("w", encoding="utf-8", newline="\n") as fh:
            fh.write(json_text)
        with md_path.open("w", encoding="utf-8", newline="\n") as fh:
            fh.write(md_text)
        print(
            f"Wrote {JSON_OUT_REL.as_posix()} ({len(json_text)} bytes) and "
            f"{MD_OUT_REL.as_posix()} ({len(md_text)} bytes)."
        )
        return 0

    # --verify mode
    stale = False
    for path, expected in ((json_path, json_text), (md_path, md_text)):
        ok, diff = check_freshness(path, expected)
        if not ok:
            stale = True
            print(
                f"ERROR: {path.relative_to(REPO_ROOT).as_posix()} is stale. "
                "Re-run `python3 ci/generate_release_inventory.py --write`.",
                file=sys.stderr,
            )
            if diff:
                print(diff, file=sys.stderr)

    if stale:
        return 1

    print(
        "OK: docs/release-inventory-v1.{json,md} match Cargo.toml, Cargo.lock, "
        "formal/*.pv, and all static source invariants."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
