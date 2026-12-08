# Module Spec: `ctai-combiners` (Stage 2 — v0.1.1)

> **Module ID:** `ctai-combiners` (from [CAPABILITY-MAP.md](../../CAPABILITY-MAP.md))
> **Parent Spec:** [SPEC.md](../../SPEC.md) (v1.1.0 `ACCEPTED`)
> **ADRs:** [ADR-002](../decisions/ADR-002-triple-hedge-kem-and-dual-pqc-signatures.md)
> **Status:** `ACCEPTED`
> **Crate Path:** `crates/ctai-combiners`

---

## 1. Objective

Implement all hybrid KEM combiners and composite signature schemes for CTQC v0.1.1 in `#![no_std]` + `alloc` + `#![forbid(unsafe_code)]` Rust:
1. **Two-Stage `CTAI-KEM-COMB-v1` (`src/kem_combiner.rs`):**
   - Epoch-bound seed expansion (`KMAC256(root_seed, u16be(suite_id) || u32be(key_epoch) || u16be(alg_id) || u8(role), L_i, "CTAI-SEED-EXP-v1")`; `role = 0xFF` yields `32 B` `sk_reject_seed`).
   - Canonical fixed-order composite public-key & ciphertext serialization (`u16be(suite_id) || u32be(key_epoch) || [u16be(alg_i) || u32be(|pk_i|) || pk_i]_{i=1..k}` with zero trailing bytes).
   - Epoch-bound digests `pk_dig_i = SHA3-512("CTAI-PK-v1" || u16be(alg_i) || u32be(key_epoch) || u32be(|pk_i|) || pk_i)` and `pk_bundle_dig = SHA3-512("CTAI-PKB-v1" || u16be(suite_id) || u32be(key_epoch) || u8(k) || pk_dig_1 || ... || pk_dig_k)`.
   - **Stage 1 (GHP18 Split-Key IND-CCA2):** `t_i = KMAC256(ss_i, u16be(alg_i) || transcript, 512, "CTAI-KEM-SPLIT-v1")`, `S_xor = XOR_i(t_i)`.
   - **Stage 2 (QROM Collision-Resistant Outer Binding):** `SS_master = SHAKE256("CTAI-KEM-BIND-v1" || S_xor || transcript, 64 B)`.
   - Supports `0x0101` (`X448 + ML-KEM-1024 + HQC-256`), `0x0102` (`X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE`), `0x0103` (`X25519 + ML-KEM-1024 + HQC-256`), and raw `0x0301` (`ML-KEM-1024` FIPS 203 pass-through).
   - Domain-separated subkey derivation (`derive_envelope_root_key`, `derive_multirecip_kek`, `derive_cnsa2_keys`, `derive_cnsa2_keys_raw` using ciphertext-salted `HKDF-SHA-512` with `salt = SHA-512(kem_ct)` while retaining raw `32 B` `ML-KEM-1024` `SharedSecretMaster`).
2. **Exact `X-Wing` (`src/xwing.rs`, `0x0201 CTAI-Interop-XWing`):**
   - Implements `draft-connolly-cfrg-xwing-kem-11` §5.2–5.5 verbatim (`XWingLabel = 0x5c2e2f2f5e5c`, `1216 B` `pk = pk_M || pk_X`, `1120 B` `ct = ct_M || ct_X`, `32 B` `ss = SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel)` using raw constant-time `X25519` on BOTH encapsulation and decapsulation with zero ML-KEM seed `d` reuse), then outer-binds `ss_xwing` into `64 B` `SS_master` alongside epoch-bound `EncapsulationKey<CtaiInteropXWing>`.
3. **Exact `RFC 10073` Composite Signature (`src/rfc10073.rs`, `0x0201`):**
   - Implements `id-MLDSA65-Ed25519-SHA512` (OID `1.3.6.1.5.5.7.6.48`) verbatim: `Prefix = "CompositeAlgorithmSignatures2025"`, `Label = "COMPSIG-MLDSA65-Ed25519-SHA512"`, `M' = Prefix || Label || u8(|ctx|) || ctx || SHA-512(M)`, `ML-DSA-65.Sign(sk, M', mldsa_ctx=Label)` + `Ed25519.Sign(sk, M')`. Envelope/message API (`sign_message`/`verify_message`, `MAX_SIG_CONTEXT_BYTES = 220`) prefixes scoped `ctx` with `"CTAI-R10073-v1" || u8(domain_tag) || u32be(epoch) || ctx`.
4. **Dual-PQC & Balanced Composite Signatures (`src/sig_combiner.rs`, `CTAI-SIG-COMB-v1`):**
   - Supports `0x0101` (`ML-DSA-87 + SLH-DSA-SHAKE-256s`), `0x0102` (`ML-DSA-87 + SLH-DSA-SHAKE-256f`), `0x0103` (`ML-DSA-87 + Ed25519`), and raw `0x0301` (`ML-DSA-87` with `"CTAI-CNSA2"` scoped context).
   - Recomputes `M' = msg_domain || u16be(suite_id) || sig_pk_dig || u8(|ctx|) || ctx || SHAKE256(M, 64)` (`ctx.len() <= 220`) and passes native `ctx_alg = "CTAI-SIG-v1" || u16be(suite_id)` to BOTH FIPS 204 & FIPS 205 components.
   - Enforces mandatory recomputed-$M'$ verify-after-sign before release and uniform `CtaiError::AuthenticationFailed` on any component verification failure.

---

## 2. Verification Criteria

- `cargo test -p ctai-combiners --locked` passes official `X-Wing` draft-11 KATs, exact `RFC 10073` `ML-DSA-65 + Ed25519` tests, all `0x0101..0x0301` KEM & signature roundtrips, single-component tamper rejection, cross-epoch rejection, and cross-domain signature rejection.
- `cargo clippy -p ctai-combiners --all-targets -- -D warnings -D clippy::unwrap_used -D clippy::expect_used -D clippy::panic -D clippy::indexing_slicing` passes with zero warnings.
- `cargo check -p ctai-combiners --target thumbv7em-none-eabihf --no-default-features --locked` passes cleanly.
