# CTQC v0.3 High-Frequency Optimization Benchmark & Assurance Report (`x86_64-pc-windows-msvc`)

> **Toolchain:** `rustc 1.100.1` (Edition 2024), `--release` (`opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `debug = 1`)
> **Command:** `cargo run --release -p ctai-verify --bin ctai-verify-harness --locked -- --bench`
> **Date:** 2026-12-08 (Post-Hardening Release Measurements)
> **Crate Version:** `0.2.0-alpha.1` (v0.3 high-frequency track; pre-v1.0 alpha — see [`docs/tier2-audit-checklist.md`](tier2-audit-checklist.md))
> **Wire Compatibility:** 100% bit-for-bit compatible with `CTAI-PQ-ENV v1` (`0x01`–`0x04`) and all `0x0101`–`0x0301` suites; additive v0.3 Turbo suites (`0x0112`–`0x0114`) and high-frequency protocols (`0x05 SessionChannel`, `0x07 MerkleBatchSigned`).

---

## 1. High-Frequency Throughput: `0x05 SessionChannel` & `0x07 MerkleBatchSigned` (Single Core)

Amortizes the full Triple-Hedge PQ KEM 2-flight 1-RTT handshake (`X448` + `ML-KEM-1024` + `FrodoKEM-1344-SHAKE`, fresh responder nonce + key-confirmation MAC) and Dual-PQC signatures (`ML-DSA-87` + `SLH-DSA-SHAKE-256f`) over persistent zero-allocation bidirectional sessions (40-byte fixed data header with explicit `rekey_epoch`, one-way forward-secrecy directional chain ratchets, 64-bit RFC 6479 sliding anti-replay window, authenticated `FLAG_SESSION_REKEY` PQ PCS rekey) and blinded RFC 9162 Merkle batches:

| Protocol & Suite | Crypto Guarantee | 1 KiB (Seal / Open) | 256 B (Seal / Open) | 64 B (Seal / Open) |
|---|---|---:|---:|---:|
| **`0x05 SessionChannel` · `0x0114`**<br>`CTAI-Sovereign-Stream-AEGIS` *(Opt-In Non-MRAE)* | `AEGIS-256` (RFC 10032, register-resident AES-NI) + `TurboSHAKE256 CTX-384` (384-bit `CMT-4`) + 1-RTT Triple-Hedge PQ Handshake & PCS Rekey | **`0.73 / 1.13 µs`**<br>`1,378k / 886k msgs/s` (`1,411 MB/s`) | **`0.79 / 0.89 µs`**<br>`1,262k / 1,124k msgs/s` | **`0.60 / 1.26 µs`**<br>`1,672k / 794k msgs/s` |
| **`0x05 SessionChannel` · `0x0112`**<br>`CTAI-Sovereign-Turbo-MRAE` *(Default Policy)* | `AES-256-GCM-SIV` + `TurboSHAKE256 RtC-384` (**Full MRAE + 384-bit `CMT-4`**) + 1-RTT Triple-Hedge PQ Handshake & PCS Rekey | **`0.95 / 1.23 µs`**<br>`1,054k / 811k msgs/s` (`1,079 MB/s`) | **`0.75 / 0.94 µs`**<br>`1,333k / 1,064k msgs/s` | **`0.62 / 0.89 µs`**<br>`1,622k / 1,124k msgs/s` |
| **`0x05 SessionChannel` · `0x0113`**<br>`CTAI-Sovereign-Turbo-SW-MRAE` *(100% SW CT)* | `XChaCha20-TurboSIV` + `TurboSHAKE256 RtC-384` (**Full MRAE + 384-bit `CMT-4`**, zero AES dependency) | **`2.64 / 2.82 µs`**<br>`379k / 354k msgs/s` (`388 MB/s`) | **`1.24 / 1.63 µs`**<br>`808k / 613k msgs/s` | **`1.07 / 1.47 µs`**<br>`935k / 680k msgs/s` |
| **`0x05 SessionChannel` · `0x0102`**<br>`CTAI-Sovereign-Max-Frodo` *(Interim Default)* | `XChaCha20-SIV` + `KMAC256 RtC-384` (**Full MRAE + 384-bit `CMT-4`**, 100% SW CT) | **`3.99 / 4.50 µs`**<br>`251k / 222k msgs/s` (`257 MB/s`) | **`1.98 / 2.96 µs`**<br>`505k / 338k msgs/s` | **`2.11 / 2.06 µs`**<br>`473k / 485k msgs/s` |

| Merkle Batch Protocol (`0x07 MerkleBatchSigned`) | Batch Size & Leaf Size | Batch Sign (1 Dual-PQC Sig, `N = 5` avg) | Amortized Sign Throughput | Header Verify (Once) | Per-Item Proof Verify (`64 B` leaf) |
|---|---|---:|---:|---:|---:|
| **`0x0102` Dual-PQC** (`ML-DSA-87 + SLH-DSA-256f`, RFC 9162 Blinded `TurboSHAKE256`) | `4,096` items × `64 B` leaves | **`13.33 ms`** (`3.25 µs`/item) | **`307k msgs/s`** | **`1.62 ms`** | **`3.71 µs`** (`270k verifies/s`) |

- **`CtaiFastDrbg` 24-byte nonce draw:** **`135.7 ns/op`** (measured with synthetic `DeterministicEntropy`; XORs both `Keccak-f[1600]` SpongePRNG and `ChaCha20-FKE` into a zero-allocation 4 KiB forward-secure buffer, mixing 32 B of fresh entropy from `EntropySource` on every 4 KiB refill when constructed via `new_from_entropy`).
- **Digest & Commitment-Tag Security Strength:** RFC 9861 `TurboSHAKE256` and `KT256` use 12-round `Keccak-p[1600, 12]` with 512-bit capacity (`256-bit` security level); 512-bit (`64 B`) digests (`KT256` / `TurboSHAKE256` / `SHA3-512` / `0x07` Merkle nodes) provide `256-bit` classical birthday / `~170.7-bit` generic quantum BHT ($2^{512/3}$) collision resistance and `256-bit` Grover preimage resistance. `384-bit` (`48 B`) commitment tags (`RtC-384` / `CTX-384`) provide `192-bit` classical birthday / `>= 128-bit` generic quantum BHT (`>= 153.6-bit` CNS) collision resistance under QROM sponge assumptions.

---

## 2. All 8 Suites: Direct End-to-End & Before → After Measurements (`1 KiB` Payload)

All timings directly measured on the same `x86_64-pc-windows-msvc` host (`rustc 1.100.1 --release`, with pre-timing warmups and `black_box` on decrypted outputs):

| SuiteId | Profile | KEM KG | KEM Enc | KEM Dec *(Exp)* | Sig Sign *(Prep, 1 KiB)* | Sig Ver *(1 KiB)* | Env Seal *(1 KiB)* | Env Open *(Exp / Cached $A$, 1 KiB)* | `0x04` Stream 1 KiB *(Seal / Open)* |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `0x0101` | `CTAI-Sovereign-Max-HQC` | `2,044.1 µs` | `2,523.7 µs` | `3,953.7 µs` | **`65.89 ms`** *(was 1,232.5 ms: **18.7×**)* | `0.86 ms` | `2,692.2 µs` | `4,254.0 µs` *(was 7,522.0 µs)* | `1.93 / 2.04 µs` (`518k / 490k/s`) |
| `0x0102` | `CTAI-Sovereign-Max-Frodo` *(Default)* | `2,701.4 µs` | `1,682.2 µs` | `2,139.7 µs` | **`9.55 ms`** *(was 144.6 ms: **15.1×**)* | `1.44 ms` | `1,810.2 µs` *(**7.1×**)* | `2,421.2 µs` / **`1,161.7 µs`** *(**20.0×**)* | `4.70 / 4.78 µs` (`213k / 209k/s`) |
| `0x0103` | `CTAI-Sovereign-Balanced` | `1,366.7 µs` | `2,785.3 µs` | `4,839.5 µs` | `0.39 ms` | `0.14 ms` | `2,709.8 µs` | `4,284.0 µs` | `3.22 / 3.62 µs` (`310k / 276k/s`) |
| `0x0112` | `CTAI-Sovereign-Turbo-MRAE` | `2,999.6 µs` | `2,069.9 µs` | `1,889.6 µs` | `10.53 ms` | `2.05 ms` | `2,062.9 µs` | `1,966.1 µs` / **`1,089.6 µs`** | `1.56 / 1.80 µs` (`640k / 556k/s`) |
| `0x0113` | `CTAI-Sovereign-Turbo-SW-MRAE` | `2,698.1 µs` | `1,791.5 µs` | `1,853.8 µs` | `10.39 ms` | `1.52 ms` | `1,830.2 µs` | `1,917.2 µs` / **`1,166.4 µs`** | `2.81 / 3.10 µs` (`355k / 323k/s`) |
| `0x0114` | `CTAI-Sovereign-Stream-AEGIS` | `2,708.2 µs` | `1,682.7 µs` | `2,431.9 µs` | `11.00 ms` | `1.84 ms` | `1,870.9 µs` | `2,311.1 µs` / **`1,302.1 µs`** | `1.06 / 1.21 µs` (`946k / 826k/s`) |
| `0x0201` | `CTAI-Interop-XWing` | `44.6 µs` | `79.8 µs` | `59.5 µs` | `0.27 ms` | `0.09 ms` | `82.6 µs` | `82.1 µs` *(was 186.8 µs: **2.3×**)* | `2.00 / 2.56 µs` (`501k / 391k/s`) |
| `0x0301` | `CNSA-2.0-Strict` *(Opt-In)* | `34.9 µs` | `22.9 µs` | `20.9 µs` | `0.25 ms` | `0.11 ms` | `35.5 µs` | `27.9 µs` *(was 99.5 µs: **3.6×**)* | `0.68 / 0.83 µs` (`1,466k / 1,205k/s`) |

---

## 3. Empirical Constant-Time Verification (`Gate 4` — `dudect_suite --release`, 17 Classes across 7 Tests)

Every test verifies `Err(CtaiError::AuthenticationFailed)` (or distinct valid vs implicit-reject KEM shared secrets) prior to timing and evaluates Welch's *t*-test under **pooled 95th-percentile cropping** across both classes (Reparaz et al., CHES 2017; pass criterion `|t| < 4.5`):

| Operation Under Test | Welch `|t|` | Gate (`< 4.5`) |
|---|---:|---|
| `ct_eq(64B equal vs diff@0)` | `0.672` | **PASS** |
| **`0x0112` `AeadSession::open_in_place_detached`** (`bad T_base` vs `bad P`) | `1.028` | **PASS** |
| **`0x0112` `Turbo-MRAE RtC-384` detached open** (`bad T_base` vs `bad P`) | `0.425` | **PASS** |
| **`0x0113` `AeadSession::open_in_place_detached`** (`bad SIV` vs `bad P`) | `0.221` | **PASS** |
| **`0x0113` `Turbo-SW-MRAE RtC-384` detached open** (`bad SIV` vs `bad P`) | `1.241` | **PASS** |
| **`0x0114` `AeadSession::open_in_place_detached`** (`bad CT` vs `bad CTX-384 tag`) | `1.933` | **PASS** |
| **`0x0114` `AEGIS-256 + CTX-384` detached open** (`bad CT` vs `bad CTX tag`) | `0.380` | **PASS** |
| `X25519` DH-KEM decap (valid vs low-order implicit reject) | `1.641` | **PASS** |
| `X448` DH-KEM decap (valid vs low-order implicit reject) | `0.026` | **PASS** |
| `FrodoKEM-1344-SHAKE` decap (seed-only, valid vs FO implicit-reject) | `0.875` | **PASS** |
| **`Frodo1344ExpandedKey` decap (uncached, valid vs FO implicit-reject)** | `1.514` | **PASS** |
| **`Frodo1344ExpandedKey` decap (cached Matrix $A$, valid vs FO implicit-reject)** | `0.317` | **PASS** |
| `0x0101` `CTAI-KEM-COMB-v1` decap (valid vs implicit-reject) | `1.208` | **PASS** |
| `0x0101` `RtC-384` open (`bad T_base` vs `bad P`) | `0.913` | **PASS** |
| `0x0102` `XChaCha20-SIV + RtC-384` open (`bad SIV` vs `bad P`) | `1.196` | **PASS** |
| `0x0102` `MultiRecip` anonymous open (enrolled vs absent, corrupted 1 KiB tag) | `3.105` | **PASS** |
| `0x0101` `MultiRecip` anonymous open (enrolled vs absent, `[0u8; 32]`-forged payload) | `1.262` | **PASS** |

---

## 4. Gate-by-Gate Execution Summary

| Gate | Scope | Verified Result |
|---|---|---|
| **Gate 1** | `cargo fmt --all -- --check`, strict `clippy` across `--workspace` (default & full pure-scalar `portable-scalar`), `legacy-mceliece-hybrid-only`, `wasm32-unknown-unknown` (default & `+simd128`), `#![no_std]` `thumbv7em-none-eabihf --no-default-features`, RFC 9861 `TurboSHAKE256`/`KT256` KATs, RFC 10032 `AEGIS-256` Update + TV 1–9 KATs, all 7 Rust release examples | **PASS** |
| **Gate 2** | Full workspace tests under `default`, `portable-scalar` (disabling CTQC's own SIMD/ASM paths + RustCrypto `soft` `RUSTFLAGS` for 100% pure-scalar software execution), and `legacy-mceliece-hybrid-only` | **PASS** |
| **Gate 3** | `ci/check_no_secret_div.py --audit-all-crypto-deps` across `ctai-verify-harness.exe` default (`904` symbols, all 8 suites + `kt256`/`hopmac256`), `ctai_ffi.dll` (`868` symbols), and `portable-scalar` `ctai-verify-harness` built with `RUSTFLAGS='--cfg aes_backend="soft" --cfg chacha20_backend="soft" --cfg polyval_backend="soft" --cfg keccak_backend="soft"'` and scanned with `--forbid-hw-simd` | **PASS** (`0` owned divs / `0` unaudited dep divs / `0` hw-simd in `portable-scalar`) |
| **Gate 4** | `cargo test --release -p ctai-verify --test dudect_suite -- --nocapture` (run locally in release; skipped in noisy shared CI runners) | **PASS** (`7/7` tests, `17/17` classes, `max |t| = 3.105 < 4.5`) |
| **Gate 6** | `fault_injection_suite --release`, `negative_abuse_suite --release`, C99 `MSVC /W4 /WX`, Python `26/26`, Node.js 24 WASM `+simd128` `20/20`, Java 22–25 FFM `18/18`, cross-language interop (`0x0102`, `0x0112`, `0x0113`, `0x0114`), `cargo-deny` v2 | **PASS** |
| **Formal** | `formal/ctai_envelope_v1.pv` (`SHA-256: 79463cdce082c7f98bebddb33c730ef92854f510cf20612cd85a1cc342cb541c`) unchanged — models `0x01`–`0x04` v0.1 profiles only (`0x05`, `0x07`, and `0x0112`–`0x0114` are not yet formally modeled in ProVerif) | **PASS** (`16/16` queries + `7/7` sanity on `0x01`–`0x04` v0.1) |

> **Pure-Scalar Build Note:** `--features portable-scalar` disables CTQC's own SIMD/ASM dispatch (`simd_accel.rs`, `aegis256.rs` hardware path). For a 100% pure-scalar software build across all RustCrypto dependencies (zero AES-NI / VAES / PCLMULQDQ / AVX2 / NEON crypto instructions), combine `--features portable-scalar` with `RUSTFLAGS='--cfg aes_backend="soft" --cfg chacha20_backend="soft" --cfg polyval_backend="soft" --cfg keccak_backend="soft"'` — enforced automatically in CI by Gate 3 `ci/check_no_secret_div.py --audit-all-crypto-deps --forbid-hw-simd`.
