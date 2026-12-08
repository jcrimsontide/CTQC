# ADR-003: Bellare–Hoang §7 `RtC` MRAE-Preserving `CMT-4` AEAD and Reproducible Fork-Safe Dual-PRNG

## Status
Accepted (2026-12-07; amended with unified `XChaCha20-SIV` DEK wrapping and decoupled `SHA-512` `ChaCha20-FKE`)

## Date
2026-12-07

## Context
Cryptographic design analysis identified two subtle `CMT-4` traps:
1. A 256-bit `CMT-4` tag (or 256-bit intermediate `K_cmt`) collapses in $2^{85.3}$ BHT quantum queries ($2^{128}$ classical) + $O(1)$ POLYVAL/Poly1305 linear solve.
2. **Message-Independent Commitment Break:** Bellare–Hoang `HtE.UtC` derives `P` from `(K, N, A)` *without* the message — so encrypting $M_0 \neq M_1$ under identical $(K, N, A)$ emits **identical `P`**, breaking formal MRAE privacy in 2 queries (`Bellare–Hoang §7`)!
3. Additionally, `CNSA-2.0-Strict (0x0301)` requires explicit `AES-256-GCM` stream IV uniqueness (`SP 800-38D §8`) and SP 800-90A `CTR_DRBG(AES-256)`, while VM snapshots require explicit VMGenID boundary honesty.

## Decision
1. **Bellare–Hoang §7 `RtC` MRAE-Preserving `CMT-4` (`CTAI-AEAD-CMT4-v1`):**
   - Run base MRAE (`AES-256-GCM-SIV` in `0x0101`/`0x0201`/`0x0F01`; 100% SW-CT **`XChaCha20-SIV`** in `0x0102`) or non-MRAE `XChaCha20-Poly1305` (`0x0103`) to produce `(C, T_base)`.
   - Derive committing tag `P` (`384 bits` default / `512 bits` Archive) directly from `K_root` binding **`T_base`**:
     $$P = \text{KMAC256}\bigl(K = K_{\text{root}},\; X = \text{u16be}(\text{suite\_id}) \parallel \text{u16be}(|N|) \parallel N \parallel \text{u64be}(|A_{\text{canon}}|) \parallel A_{\text{canon}} \parallel T_{\text{base}},\; L \in \{384, 512\},\; S = \text{"CTAI-AEAD-RTC-v1"}\bigr)$$
   - Preserves BOTH formal Q1 MRAE privacy (distinct $M_0 \neq M_1$ yield distinct pseudorandom $T_{\text{base}}$, hence distinct pseudorandom $P$) AND chosen-key Keccak-f[1600] sponge `CMT-4` commitment (`Bellare–Hoang §7`, `ePrint 2022/268`).
2. **`CNSA-2.0-Strict (0x0301)` Streaming Nonce:** `nonce_seq = base_iv XOR (0x0000_0000 || u64be(chunk_seq))` under single-use non-`Clone` ephemeral `ML-KEM-1024` stream key (`chunk_seq < 2^32 - 1`), forbidding `MultiRecip (0x02)`.
3. **Reproducible Dual-PRNG (`CTAI-DRBG-v1`, defense-in-depth, distinct from SP 800-90C certification):** Keccak-f[1600] ($r=1088, c=512$) `SpongePRNG` with per-request `forget()` XOR `ChaCha20-FastKeyErasure` (independent domain-separated seeds, 65,536 B max request, 1 MiB byte-counter reseed, `MADV_WIPEONFORK` + PID/fork guard in `std`, transparently documenting VMGenID boundary for hypervisor snapshots). `0x0301` uses SP 800-90A `CTR_DRBG(AES-256)` + SP 800-90B OS entropy prediction resistance.

## Alternatives Considered
- `HtE.UtC` with message-independent `P` (rejected due to the 2-query MRAE distinguisher per Bellare–Hoang §7).
- Unwrapped `AEGIS-256` (`RFC 10032`) as committing AEAD (rejected due to `ePrint 2023/1495` $O(1)$ FROB attack).

## Consequences
- Sovereign profiles `0x0102` (interim default) and `0x0101` simultaneously satisfy formal Q1 MRAE privacy and post-quantum 384-bit `CMT-4` commitment.
- Exact Keccak-f[1600] duplex parameters make `CTAI-DRBG-v1` reproducible and testable with deterministic KATs.

## v0.1.1 Amendment (2026-12-07)

1. **Honest Q1 vs. Q2 Scoping & Citation Hygiene:**
   - Uses accurate `Bellare–Hoang §7` (`ePrint 2022/268`) `RtC` and Q1 sponge-collision scoping.
   - Offline envelopes and classical online queries operate in **Q1**. **`AES-256-GCM-SIV` (`POLYVAL`) is NOT claimed Q2-Simon immune** under fixed-nonce quantum superposition queries (`arXiv:1602.05973`); **`XChaCha20-SIV`** (`0x0102` and unified DEK wrap) removes algebraic `POLYVAL` in Q1/SW-CT via `KMAC256` + `XChaCha20`, while remaining explicitly tracked as a **Tier-2 bespoke CTAI composition** until independent third-party audit.
2. **Unified Branchless `XChaCha20-SIV` (`56 B`) DEK Wrapping & `p_expected` Zeroization:**
   - Standardized **all** `ALLOWS_MULTI_RECIPIENT` suites (`0x0101`, `0x0102`, `0x0103`, `0x0201`, `0x0F01`) onto 100% SW-CT `XChaCha20-SIV` DEK wrapping (`56 B` wrapped DEK, `24 B` wrap nonce), completely removing unaudited `aes-gcm-siv` (and its failure-path AES-CTR re-encryption branch) from DEK wrapping.
   - Added branchless `unwrap_dek_ct` returning `(Zeroizing<[u8; 32]>, Choice)` with `subtle::ConditionallySelectable` masking and zero authentication branches, and wrapped `RtC` `p_expected` inside `Zeroizing<Vec<u8>>`.
3. **Decoupled `SHA-512` `ChaCha20-FKE` Reseed & `0x0301` Snapshot Prohibition:**
   - Completely decoupled `ChaCha20Fke` reseed (`"CTAI-PRNG-C-RESEED-v2"` / `"CTAI-PRNG-ADD-v2"`) onto `SHA-512` (`sha2`), eliminating any shared Keccak dependency between Generator 1 (`Keccak1600-SpongePRNG`, `"CTAI-PRNG-K-RESEED-v2"`) and Generator 2.
   - `CtaiDrbg::fill_bytes` generates both streams into disjoint `Zeroizing` buffers prior to XOR; `CtaiDrbg::from_deterministic_seeds` is gated behind `#[cfg(any(test, feature = "deterministic-testing"))]`.
   - Explicitly codified the `StreamSealer<Cnsa2Strict>` (`0x0301`) security invariant: a live `0x0301` stream sealer holds deterministic non-MRAE `AES-256-GCM` nonce state and **MUST NEVER be VM-snapshotted, process-forked, or live-migrated mid-stream**.
