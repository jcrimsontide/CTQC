# CTQC v1.0 Production Profile

> **Status:** Proposed Narrow Audit-First Release Profile (Pre-v1.0)
> **Parent Spec:** [`SPEC.md`](../SPEC.md) · **Audit Tracker:** [`docs/tier2-audit-checklist.md`](tier2-audit-checklist.md) · **Formal Models:** [`formal/README.md`](../formal/README.md) · **Benchmarks:** [`docs/benchmarks-v0.3.md`](benchmarks-v0.3.md)

This document defines a single, narrow, audit-first **v1.0 Production Profile** for **CTQC (Crimsontide Quantum Cryptographic)**. Narrowing the initial v1.0 scope concentrates external third-party cryptographic review, formal verification alignment, and multi-language API stability on the core stateless and streaming envelope workflows that already have full 5-language parity and machine-checked ProVerif proofs.

---

## 1. Scope Lock: In-Scope v1.0 vs. v0.3 High-Frequency / Opt-In Track

### 1.1 In-Scope for v1.0 Production

| Dimension | v1.0 Production Profile |
|---|---|
| **Wire Format** | Frozen `CTAI-PQ-ENV v1` canonical binary framing (strict TLV parsing, zero trailing inner or outer bytes) |
| **Envelope Operations** | `0x01 SingleRecip` (signed `StE` & unsigned), `0x02 MultiRecip` (`RoutingHint` & constant-time `Anonymous`), `0x03 Signed` (attached & detached), `0x04 StreamChunk` (`StreamSealer` / `StreamOpener` with mandatory `finish()`) |
| **Cryptographic Suites** | **`0x0102` (`CTAI-Sovereign-Max-Frodo` / `DefaultSovereignSuite`):** `X448` + `ML-KEM-1024` + `FrodoKEM-1344-SHAKE` \| `ML-DSA-87` + `SLH-DSA-SHAKE-256f` \| `XChaCha20-SIV` + `RtC-384` (NIST Category 5, MRAE, 384-bit `CMT-4`, software constant-time design; `PQ_KEM_FAMILY_COUNT = 1`, `HAS_UNSTRUCTURED_OR_NON_LATTICE_PQ = true`)<br>**`0x0201` (`CTAI-Interop-XWing`):** `X-Wing` (`ML-KEM-768` + `X25519`, IETF Internet-Draft `draft-connolly-cfrg-xwing-kem`) \| `RFC 10073` `ML-DSA-65` + `Ed25519` \| `AES-256-GCM-SIV` + `RtC-384` (NIST Category 3, MRAE, 384-bit `CMT-4`, compact keys and wire size) |
| **Language & ABI Parity** | Full 5-language wire-compatible parity across **Rust**, **C99 / C++17 (`ctai-ffi` / `ctai.h`)**, **Python 3.9+ (`ctqc`)**, **JavaScript / TypeScript (`ctai-wasm`, Node.js & Browser)**, and **Java 22–25 (FFM `ai.crimsontide:ctqc`)**, including cached `ExpandedKemKey` / `PreparedSigKey` handles and cleartext `inspect_header` |
| **Policy Enforcement** | Symmetric `MinimumPolicy` on seal and open (`MinimumPolicy::sovereign_max(min_key_epoch)` for `0x0102`, `MinimumPolicy::interop_xwing(min_key_epoch)` for `0x0201`), mandatory `key_epoch` floor checks, and symmetric `expected_sender_vk.is_some() == has_sig` validation |

### 1.2 Explicitly Outside Initial v1.0 Audit Scope (v0.3 High-Frequency / Opt-In Track)

The following protocols and suites remain available in the repository under the **v0.3 high-frequency / opt-in track** and are **excluded** from the initial v1.0 production certification scope:

| Excluded Item | Current Status & Reason for Exclusion from Initial v1.0 Audit |
|---|---|
| **`0x05 SessionChannel`** | Stateful 1-RTT PQ KEM session channel with directional key-phase ratchets and async PQ PCS rekey. Now has **full 5-language SDK parity** (Rust, C99/C++17, Python, JS/TS WASM, and Java 22–25 FFM, with live 3-way wire interop in CI) and formal verification for `0x0102` in `formal/ctai_session_v1.pv` (`20/20` security queries + `9/9` non-vacuity checks), but remains outside the initial narrow v1.0 third-party audit scope (deferred to a dedicated post-v1.0 session-protocol audit phase). |
| **`0x07 MerkleBatchSigned`** | Blinded RFC 9162 Merkle-batched Dual-PQC signature envelope. Now has **full 5-language SDK parity** (Rust, C99/C++17, Python, JS/TS WASM, and Java 22–25 FFM, with live 3-way wire interop in CI), but remains outside ProVerif scope and outside the initial narrow v1.0 third-party audit scope (deferred to a dedicated post-v1.0 audit phase). |
| **`0x0112`, `0x0113`, `0x0114`** | Additive v0.3 `TurboSHAKE256` / `XChaCha20-TurboSIV` / `AEGIS-256` (`RFC 10032`) high-frequency suites (`0x0114` is explicitly non-MRAE behind `sovereign_stream_hft`). Covered by KATs, differential scalar-vs-SIMD tests, `dudect`, and Docker Valgrind TIMECOP, but outside ProVerif scope and deferred from initial v1.0 audit scope to keep the first audit compact. |
| **`0x0101` & `0x0103` (`HQC-256`)** | Pre-standard `hqc-kem 0.1.0-rc.0` (NIST IR 8545 -> future **FIPS 207**). Blocked from production deployment until upstream decapsulation-time sampler timing leaks (`pke.rs:147-150`, `sampling.rs:78-83,135-154`) are remediated, FIPS 207 is finalized (allocated clean reserved `SuiteId`s `0x0111`/`0x0115`), and independent audit completes. |
| **`0x0301` (`CNSA-2.0-Strict`) & `0x0F01`** | `0x0301` is an opt-in algorithm-suite alignment profile (`ML-KEM-1024`, `ML-DSA-87`, non-MRAE/non-CMT-4 `AES-256-GCM`, `0x02` forbidden; distinct from FIPS 140-3 module validation). `0x0F01` (`legacy-mceliece-hybrid-only`) is a feature-gated stub. Neither belongs in the core anti-monoculture MRAE v1.0 profile. |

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

An independent third-party audit for the v1.0 Production Profile covers **only** the following bounded surface:

1. **Core Primitives (`crates/ctai-primitives` — `0x0102` & `0x0201` paths):** `kem/frodokem.rs`, `sig/slh_dsa_fast.rs`, `kem/dh_kem.rs` (including `x448 0.14.0-pre.12` and `X-Wing` raw `X25519`), `hash.rs` (`Kmac256Hasher` + `libcrux-sha3` zeroization remediation), `drbg.rs` (`CtaiDrbg`), `hw_guard.rs` (`PSTATE.DIT`), and the `0x0102`-reachable portions of `simd_accel.rs` (`#[allow(unsafe_code)]`).
2. **Combiners (`crates/ctai-combiners`):** `CTAI-KEM-COMB-v1`, `X-Wing` (`draft-connolly-cfrg-xwing-kem`), `CTAI-SIG-COMB-v1`, `RFC 10073` (`ML-DSA-65 + Ed25519`), key validation, and verify-after-sign.
3. **AEAD (`crates/ctai-aead`):** `xchacha_siv.rs` (`XChaCha20-SIV`), `rtc_cmt4.rs` (`Bellare–Hoang §7 RtC-384`), `aes-gcm-siv 0.12.1` composition + `blind_tag_on_p_mismatch`, and branchless `unwrap_dek_ct`.
4. **Envelope Layer (`crates/ctai-envelope` — `0x01`–`0x04` only):** `wire.rs`, `single.rs`, `multi.rs`, `signed.rs`, and `stream.rs`.
5. **Language Bindings & Memory Safety (`crates/ctai-ffi`, `crates/ctai-wasm`, `bindings/{c,python,js,java}`):** Pointer disjointness, aggregate batch caps (`256 MiB`), buffer zeroization (`[0..cap]`), and panic isolation.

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
