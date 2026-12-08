# Module Spec: `ctai-aead` (Stage 2 — v0.1.1)

> **Module ID:** `ctai-aead` (from [CAPABILITY-MAP.md](../../CAPABILITY-MAP.md))
> **Parent Spec:** [SPEC.md](../../SPEC.md) (v1.1.0 `ACCEPTED`)
> **ADRs:** [ADR-003](../decisions/ADR-003-nmr-cmt4-aead-and-dual-drbg.md)
> **Status:** `ACCEPTED`
> **Crate Path:** `crates/ctai-aead`

---

## 1. Objective

Implement nonce-misuse-resistant, chosen-key `CMT-4` committing AEAD (`CTAI-AEAD-CMT4-v1`) and the fenced `CNSA-2.0-Strict` AEAD in `#![no_std]` + `alloc` + `#![forbid(unsafe_code)]` Rust:

1. **Bellare–Hoang §7 `RtC` MRAE-Preserving `CMT-4` Wrapper (`src/rtc_cmt4.rs`):**
   - Computes base AEAD `(C, T_base)` first, then derives the message-dependent commitment tag directly from `K_root`:
     $$P = \text{KMAC256}\bigl(K_{\text{root}},\; \text{u16be}(\text{suite\_id}) \parallel \text{u16be}(|N|) \parallel N \parallel \text{u64be}(|A_{\text{canon}}|) \parallel A_{\text{canon}} \parallel T_{\text{base}},\; L \in \{384, 512\},\; \text{"CTAI-AEAD-RTC-v1"}\bigr)$$
   - Wire tag = `T_base || P` (`64 B` for `0x0101`/`0x0103`/`0x0201`, `72 B` for `0x0102`, `80 B` for `0x0F01`).
   - Constant-time decryption computes `p_expected` inside `Zeroizing<Vec<u8>>`, checks `ct_eq(P, P_expected)` AND base AEAD tag unconditionally (with `blind_tag_on_p_mismatch` on `AES-256-GCM-SIV`/`XChaCha20-Poly1305` and branchless `xchacha20_siv_open_detached_choice` on `XChaCha20-SIV`), zeroizes any plaintext buffer on failure, and returns `CtaiError::AuthenticationFailed`.
2. **100% Software Constant-Time MRAE (`src/xchacha_siv.rs`, `0x0102` Payload AEAD & Unified `MultiRecip` DEK Wrap — Tier-2 Bespoke Composition):**
   - `K_siv = KMAC256(K_root, u16be(suite_id), 256, "CTAI-XSIV-MAC-v1")`
   - `K_enc = KMAC256(K_root, u16be(suite_id), 256, "CTAI-XSIV-ENC-v1")`
   - `T_base = SIV = KMAC256(K_siv, u16be(|N|) || N || u64be(|A_canon|) || A_canon || u64be(|M|) || M, 192, "CTAI-XSIV-TAG-v1")` (`24 B`)
   - `C = XChaCha20(K_enc, SIV) ⊕ M`
3. **`AES-256-GCM-SIV` (`0x0101`, `0x0201`, `0x0F01`), `XChaCha20-Poly1305` (`0x0103`, `IS_MRAE = false`), & Unified `DEK` Wrap:**
   - Backed by `aes-gcm-siv` (RFC 8452, **Q1**-scoped) and `chacha20poly1305` (RFC 8439), wrapped in `RtC-384` / `RtC-512`.
   - Exposes `wrap_dek`, branchless `unwrap_dek_ct` (returning `(Zeroizing<[u8; 32]>, Choice)` with zero authentication branches), and `unwrap_dek` standardized on 100% SW-CT **`XChaCha20-SIV` (`56 B`, `24 B` wrap nonce)** for **all** `ALLOWS_MULTI_RECIPIENT` suites (`0x0101`, `0x0102`, `0x0103`, `0x0201`, `0x0F01`), completely removing `aes-gcm-siv` from DEK wrapping.
4. **Fenced `CNSA-2.0-Strict (0x0301)` `AES-256-GCM` (`src/cnsa_gcm.rs`):**
   - Raw `SP 800-38D` `AES-256-GCM` (`12 B` nonce, `16 B` tag, `CMT-4 = 0`, `IS_MRAE = false`).
   - Deterministic TLS 1.3-style XOR stream chunk nonce: `nonce_seq = base_iv XOR (0x0000_0000 || u64be(chunk_seq))` with hard cap `chunk_seq < u32::MAX` (`2^32 - 1`).

---

## 2. Verification Criteria

- Official `RFC 8452` Appendix C.2 `AES-256-GCM-SIV` KAT, `SP 800-38D` `AES-256-GCM` KAT, and `XChaCha20-Poly1305` KAT pass.
- Formal **2-query MRAE privacy test**: encrypting `M0 != M1` under identical `(K_root, N, A_canon)` on `0x0101` (`AES-256-GCM-SIV + RtC-384`) and `0x0102` (`XChaCha20-SIV + RtC-384`) produces `T_base_0 != T_base_1` AND **`P_0 != P_1`** (preserving Bellare–Hoang §7 MRAE privacy).
- Chosen-key `CMT-4` rejection test: decrypting under a different key `K2 != K1` or modified `A_canon` / `N` / `suite_id` fails uniformly with `CtaiError::AuthenticationFailed`.
- `cargo clippy` and bare-metal `thumbv7em-none-eabihf --no-default-features` pass with zero warnings.
