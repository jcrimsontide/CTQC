# Module Spec: `ctai-envelope` (Stage 3 — v0.1.1)

> **Module ID:** `ctai-envelope` (from [CAPABILITY-MAP.md](../../CAPABILITY-MAP.md))
> **Parent Spec:** [SPEC.md](../../SPEC.md) (v1.1.0 `ACCEPTED`)
> **ADRs:** [ADR-005](../decisions/ADR-005-wire-envelope-and-pq-protocol-layer.md)
> **Status:** `ACCEPTED`
> **Crate Path:** `crates/ctai-envelope`

---

## 1. Objective

Implement the frozen canonical binary wire envelope **`CTAI-PQ-ENV v1`** (`SPEC.md` §2.6) and misuse-resistant high-level API (`SPEC.md` §5) in `#![no_std]` + `alloc` + `#![forbid(unsafe_code)]` Rust:

1. **Common Header & Strict TLV Parser (`src/wire.rs`):**
   - `magic ("CTPQ", 4 B) || version (0x01, 1 B) || envelope_type (1 B) || suite_id (u16be) || key_epoch (u32be) || flags (u16be) || header_ext_len (u16be <= 4096) || header_ext`
   - Enforces strictly ascending unique TLV tags (`u16be tag || u16be len || val`), rejects unknown critical tags (`tag >= 0x8000`), enforces the exact permissible `(envelope_type, flags)` matrix, enforces `MinimumPolicy::max_envelope_bytes`, and rejects ANY trailing bytes (`MalformedHeader`).
2. **Envelope Type `0x01 = SingleRecip` (`src/single.rs`):**
   - Optional `bit2 = attached_sig` (`0x0004`) uses hardened **Sign-then-Encrypt (`StE`, `CTAI-STE-v2`)** inside AEAD (`u64be(|M|) || M || u32be(|sig|) || sig_bundle`, zero outer or inner trailing bytes), signing `SHA3-512("CTAI-STE-v2" || u16be(suite_id) || 0x01 || u32be(sender_epoch) || sender_vk_dig || recipient_pk.pk_bundle_dig || SHA3-512(ext_aad) || SHA3-512(M))` under `SigDomain::EnvelopeAttached` (`"CTAI-ENV-SIG-v1"`).
   - Authenticates full `wire_prefix` (`bytes[0 .. end_of(ciphertext_len)]`) + length-prefixed external `aad` via `A_canon`.
   - Enforces `MinimumPolicy` symmetrically on seal and open, checks `wire_epoch == recipient_key.key_epoch() >= policy.min_key_epoch`, and enforces symmetric `has_sig == expected_sender_pk.is_some()` + `expected_sender_pk.key_epoch() >= policy.min_key_epoch` via `validate_attached_sig_policy`.
3. **Envelope Type `0x02 = MultiRecip` (`src/multi.rs`):**
   - **STRICTLY FORBIDDEN under `0x0301 CNSA-2.0-Strict`** (`PolicyViolation`).
   - Recipient count `1..=64`; rejects duplicate recipients on seal and shuffles slot order via unbiased division-free Fisher–Yates sampling; rejects mixed `Anonymous` (`0x00^16`) + `RoutingHint` slots and duplicate non-zero tags on open (`MalformedHeader`).
   - End-to-end constant-time anonymous open (`open_multi_recipient` / `open_multi_recipient_expanded`): scans all matching/anonymous slots via branchless `unwrap_dek_ct` + `subtle::ConditionallySelectable`, derives a secret per-recipient dummy DEK `dummy_dek = KMAC256(recipient_sk.export_raw_seed(...), header_dig || aead_nonce, 256, "CTAI-DUMMY-DEK-v1")` (via `ExpandedDecapsulationKey::derive_dummy_dek`, defeating active `[0u8; 32]`-forged membership timing oracles), **unconditionally runs `open_detached` over payload ciphertext using `effective_dek = ct_select(dummy_dek, recovered_dek, found)`**, and combines `found & aead_ok` via `subtle::Choice` (declassified only at `ctai_primitives::declassify_auth_verdict`).
   - Enforces `header_epoch = min_r(ek_r.key_epoch()) >= policy.min_key_epoch` alongside `recipient_sk.key_epoch() >= policy.min_key_epoch`.
   - Optional `bit2 = attached_sig` (`StE`) embeds `u16be(n) || sorted_pk_bundle_dig[0..n] || u64be(|M|) || M || u32be(|sig|) || sig_bundle` inside AEAD, verifies constant-time membership of `my_ek.pk_bundle_digest()`, and verifies `CTAI-STE-v2` with `recip_set_dig = SHA3-512("CTAI-RECIPSET-v1" || u16be(n) || sorted_digs)`.
   - Non-circular unified `XChaCha20-SIV` (`56 B`, `24 B` wrap nonce) DEK wrap keyed by `KEK_r = KMAC256(SS_master_r, suite_id || header_dig || pk_bundle_dig_r || aead_nonce, 256, "CTAI-DEKWRAP-v1")` where `header_dig = SHA3-512(bytes[0..header_end])`.
4. **Envelope Type `0x03 = Signed` (`src/signed.rs`):**
   - Attached (`bit0 = 0`) or detached (`bit0 = 1`, `payload_len = 0`) composite signature over `SHA3-512(bytes[0 .. end_of(header_ext)] || u64be(|payload|) || payload || u64be(|ext_aad|) || ext_aad)` with `msg_domain = "CTAI-SIGNED-ENV-v1"`.
5. **Envelope Type `0x04 = StreamChunk` (`src/stream.rs`):**
   - Stateful `StreamSealer<S>` & `StreamOpener<S>` enforcing `flags == 0x0000`, `stream_id [16 B]` consistency, monotonic `chunk_seq = 0, 1, 2, ...`, per-chunk cap `<= 16 MiB`, cumulative `policy.max_stream_bytes`, exact `is_final ∈ {0, 1}`, rejection of chunks after final, and explicit `finish()` rejecting truncated streams (`StreamStateViolation`).
   - For `0x0301 CNSA-2.0-Strict`, derives deterministic TLS 1.3-style XOR chunk nonces `base_iv XOR (0x0000_0000 || u64be(chunk_seq))` with `chunk_seq < 2^32 - 1` (using `salt = SHA-512(kem_ct)` in `HKDF-SHA-512`) and **strictly forbids VM-snapshotting, process-forking, or live-migrating a live `StreamSealer<Cnsa2Strict>`**.
6. **Misuse-Resistant Application Layer (`src/{context,object_api,atomic_stream,keyring,replay}.rs`):**
   - `CTAI-CTX-v1` (`ExpectedContext`): deterministic canonical sorted TLV AAD requiring strict canonical **8-byte big-endian `i64`** values for `expires_at_unix` / `not_before_unix` (FFI/WASM normalize ASCII-decimal inputs before encoding).
   - Mandatory-sender Authenticated Objects & `CTAI-RCPT-v1` receipts (`object_api.rs`): `verify_ste_receipt` mandatorily requires **both** `sender_vk` and `expected_recipient_pk` (`expected_recipient_ek` across C/Python/JS/Java) to bind the recipient identity without requiring the recipient private key.
   - `AtomicStreamOpener` (`atomic_stream.rs`): linear `VerifiedStreamReceipt` commit over chunked `BoundedMemorySink` (`Vec<Zeroizing<Vec<u8>>>`, eliminating realloc plaintext copies) or crash-safe `AtomicFileSink`.
   - `CtqcKeyring` (`keyring.rs`) & `DurableFileReplayStore` (`replay.rs`): 4-floor epoch separation and checksummed WAL v2 (`CTAI-RPL-W2\0`, `TX02..CMT2` framed batches) with an exclusive lifetime OS lock on a stable sibling `.lock` file.
7. **Opt-In Experimental Frontier Surfaces (`src/{seekable_archive,padme,multi}.rs`, outside `ctqc.prod.v1`):**
   - `0x08 = SeekableArchive` (`CTAI-RAAE-MERKLE-v1`): rejected under `ctqc.prod.v1` (`policy.is_production_v1_only() -> PolicyViolation`); binds the archive manifest with a **mandatory 48-byte (`384-bit`) `KMAC256` symmetric manifest MAC** (`"CTAI-RAAE-MANIFEST-MAC-v1"`) over `(common_header || kem_ct || root_salt || chunk_size || total_plaintext_bytes || total_chunks || merkle_root || ext_aad_dig)` plus an optional Dual-PQC manifest signature, alongside RFC 9162 `TurboSHAKE256` outboard chunk proofs.
   - `PADMÉ` (`padme.rs`, `"CTAI-PADME1\0"`): branchless full-bucket `padme_unpad` scan over the entire public bucket independent of `pt_len`, plus Decoy Anonymous `0x02` bucket padding (`DecoyRecipientBucket`, requiring `RecipientMode::Anonymous`).

---

## 2. Verification Criteria

- Full roundtrip and negative-abuse tests across `0x0101`–`0x0301` (`SingleRecip`, `MultiRecip` named + anonymous, `Signed` attached + detached, `StreamChunk` multi-chunk + truncation/reorder/post-final rejection, trailing-byte rejection, unknown critical TLV rejection, `0x0301` `MultiRecip` rejection, downgrade rejection, expired epoch & spoofed wire-epoch rejection, wrong `expected_sender_pk` rejection).
- Strict `clippy` and `#![no_std]` (`thumbv7em-none-eabihf --no-default-features`) green.
