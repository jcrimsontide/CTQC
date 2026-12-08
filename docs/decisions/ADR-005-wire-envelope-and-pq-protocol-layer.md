# ADR-005: Frozen Canonical Wire Envelope (`CTAI-PQ-ENV v1`), Stateful Streams & Anti-Monoculture Protocols

## Status
Accepted (2026-12-07; amended with hardened inner `StE`, constant-time anonymous `MultiRecip`, and ProVerif 2.05 verification)

## Date
2026-12-07

## Context
Protocol design analysis identified every wire-format ambiguity needed to freeze `CTAI-PQ-ENV v1` before coding: exact `AlgId` codepoints, valid `(envelope_type, flags)` matrix, zero trailing bytes, non-circular `MultiRecip` `AEAD-SIV` DEK wrap (`header_dig` before slots), honest recipient-tag privacy vs. routing-hint semantics, honest authorized-recipient rewrite boundary (requiring trusted sender signature), explicit `0x03=Signed` transcript + `expected_sender_pk` API contract, and stateful `StreamSealer`/`StreamOpener` completion contract.

## Decision
1. **Frozen `CTAI-PQ-ENV v1` Wire Format (v0.1):**
   - Fixed 16-byte big-endian header + strictly ascending unique TLVs ($\le 4,096$ B, critical tags $\ge 0x8000$), explicit `(envelope_type, flags)` allowlist (`bit2=attached_sig` forbidden on `0x04=StreamChunk`), strict zero-trailing-bytes rule, hard pre-allocation DoS caps (`MAX_RECIPIENTS=64`, `MAX_CHUNK_BYTES=16 MiB`, `max_envelope_bytes`, `max_stream_bytes`).
   - **Full-Prefix + External `aad` Auth:** `A_canon` binds `bytes[0..end_of(ciphertext_len)]` (including `kem_bundle` & all `recip_slot`s) + length-prefixed external `ext_aad`.
   - **Non-Circular `MultiRecip (0x02)` DEK Wrap:** `header_dig = SHA3-512(bytes[0..header_end])`; wrap DEK with unified 100% SW-CT `XChaCha20-SIV` (`56 B`, `24 B` wrap nonce; replacing earlier v0.1 per-suite `AES-256-GCM-SIV` wrap per v0.1.1 Amendment below) using derived wrap nonce + AAD `header_dig || pk_bundle_dig_r || aead_nonce`. `recip_id_tag = 0x00^16` activates anonymous trial-decapsulation mode; non-zero tag is strictly an unlinkable routing hint. `0x02` is **forbidden** under `0x0301`. Blocking an authorized recipient from rewriting recipients requires `bit2=1` (`StE`) + `expected_sender_pk`.
   - **Explicit `0x03=Signed` & Stateful `0x04=StreamChunk` APIs:** `0x03` signs `SHA3-512(header || payload_len || payload || ext_aad_len || ext_aad)`; `StreamSealer`/`StreamOpener` retain the ephemeral stream key, require explicit `finish()` seeing `is_final == 1`, and reject post-final chunks.
   - **ProVerif / Tamarin Formal Model (`formal/`, v0.1):** Machine-check `CTAI-KEM-COMB-v1` + `CTAI-PQ-ENV v1` secrecy, authentication, downgrade resistance, and key-epoch retirement.
2. **Anti-Monoculture Session Protocols & Threshold (v0.2):**
   - `CtaiTranscript` over `STROBE-256` ($c=512$); dual-cadence SPQR braiding `ML-KEM-1024 + HQC-256` over $\mathbb{F}_{2^{16}}$ RS; `KEMTLS`/`PQ-Noise`; `PQ-TreeKEM`; `RFC 9807` OPAQUE + Triple-Hedge KEM AKE / `OCAKE`; dual-track `ctai-threshold` (`Mithril` FIPS 204 $N \le 8$ + `TRaccoon`/`Hermine` $N \le 64$).

## Alternatives Considered
- Unsigned `MultiRecip` claiming authorized-recipient rewrite immunity (rejected: impossible once a recipient learns the shared DEK without sender signature).
- Stateless stream chunk API without `finish()` (rejected: fails to detect transport-close truncation).

## Consequences
- Every byte, length prefix, flag bit, error code, and trust boundary of `CTAI-PQ-ENV v1` is unambiguously frozen for interoperable v0.1/v0.1.1 implementation and ProVerif verification.

## v0.1.1 Amendment (2026-12-07)

1. **Hardened Sign-then-Encrypt (`StE`, `CTAI-STE-v2`, `bit2 = 0x0004`) Inside AEAD:**
   - Replaced outer Encrypt-then-Sign (`EtS`) on `0x01 SingleRecip` and `0x02 MultiRecip` with **Sign-then-Encrypt (`StE`)** inside AEAD (zero outer trailing bytes after `auth_and_cmt_tag`), closing BOTH outer EtS authorship hijacking and offline HNDL sender identity exposure.
   - Inner AEAD plaintext framing when `bit2 = 1`: `u64be(|M|) || M || u32be(|sig|) || sig_bundle` for `0x01`, and `u16be(n) || sorted_pk_bundle_dig[0..n] (64*n B) || u64be(|M|) || M || u32be(|sig|) || sig_bundle` for `0x02` (zero inner trailing bytes).
   - `compute_ste_sig_digest` computes `SHA3-512("CTAI-STE-v2" || u16be(suite_id) || u8(env_type) || u32be(sender_epoch) || sender_vk_dig || recip_set_dig || SHA3-512(ext_aad) || SHA3-512(M))` (where `recip_set_dig` is `recipient_pk.pk_bundle_digest()` for `0x01` and `SHA3-512("CTAI-RECIPSET-v1" || u16be(n) || sorted_digs)` for `0x02`), defeating co-recipient `ext_aad` swapping, digest reordering, and recipient-set substitution.
   - Open enforces symmetric `validate_attached_sig_policy`: `has_sig != expected_sender_pk.is_some()` OR `policy.require_sender_signature && !has_sig` fails closed with `CtaiError::PolicyViolation`, and `expected_sender_pk.key_epoch() < policy.min_key_epoch` fails with `KeyEpochExpired`.
2. **End-to-End Constant-Time Anonymous `MultiRecip` & Slot Hygiene:**
   - `seal_multi_recipient` rejects duplicate recipients (`MalformedHeader`) and shuffles slot order with unbiased division-free Fisher–Yates sampling (`unbiased_shuffle_index`).
   - `open_multi_recipient` rejects mixed `Anonymous` (`0x00^16`) + `RoutingHint` slots (`MalformedHeader`), scans all matching/anonymous slots with branchless `unwrap_dek_ct` + `subtle::ConditionallySelectable`, **unconditionally executes `open_detached` over the full payload using `effective_dek = ct_select(dummy_dek, recovered_dek, found)`** (where `dummy_dek = KMAC256(recipient_sk.as_seed_bytes(), "CTAI-DUMMY-DEK-v1", header_dig || aead_nonce)`), and combines `found & aead_ok` via `subtle::Choice` (empirically verified in Gate 4 `dudect_suite`: `|t| < 4.5` across all 9 classes).
3. **`MultiRecip` `header_epoch = min_r(epoch_r)` Invariant:**
   - Clarified the exact epoch rule: `seal_multi_recipient` checks `ek_r.key_epoch() >= policy.min_key_epoch` for every recipient and records `header.key_epoch = min_r(ek_r.key_epoch())`; `open_multi_recipient` validates `recipient_sk.key_epoch() >= policy.min_key_epoch` AND `header.key_epoch >= policy.min_key_epoch` (allowing mixed-epoch recipient bundles while binding each recipient's true epoch inside `pk_bundle_dig_r`), distinct from `0x01`/`0x03`/`0x04`'s strict `wire_epoch == key.key_epoch()` equality.
4. **Verified Multi-Principal ProVerif 2.05 Model (`formal/ctai_envelope_v1.pv`):**
   - Upgraded `formal/ctai_envelope_v1.pv` (`SHA-256: 79463cdce082c7f98bebddb33c730ef92854f510cf20612cd85a1cc342cb541c`) with explicit attacker principal `Mallory` (co-recipient & listener), real honest `MultiRecip` secrecy (`secret_multi_honest` via `MultiRecipHonestSession`), injective `StE` correspondence for `0x01` & `0x02`, and `0x04 StreamChunk` queries. Verified cleanly in official Docker ProVerif 2.05 (`16/16` security queries `is true` + `7/7` non-vacuity reachability checks, `0` warnings/errors).
