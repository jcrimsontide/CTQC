# Tier-2 External Cryptographic Audit Checklist (Pre-v1.0 Release Gate)

> **Parent Spec:** [`SPEC.md`](../SPEC.md) (v1.1.0) §3 · **v1.0 Production Scope:** [`docs/v1-production-profile.md`](v1-production-profile.md) · **Release Inventory:** [`docs/release-inventory-v1.md`](release-inventory-v1.md) · **ADRs:** [`ADR-001`](decisions/ADR-001-dual-profiles-and-anti-monoculture.md) · [`ADR-004`](decisions/ADR-004-verified-rust-core-sidechannel-and-fault-defenses.md)
> **Status:** Active Pre-v1.0 Release Requirement — transparently lists the verification and external audit status of every cryptographic component.

## In Plain English

CTQC builds on formally verified upstream primitives (`libcrux`, `dalek`, `subtle`, `zeroize`) where available, and clearly labels everything else as **Tier 2 (awaiting independent third-party audit)**. The initial v1.0 audit focuses strictly on the narrow **`ctqc.prod.v1`** surface (`0x01`–`0x04` envelopes over suites `0x0102` and `0x0201`). Experimental protocols (`0x05`, `0x07`, `0x08`) and non-v1 suites (`0x0101`, `0x0103`, `0x0112`–`0x0114`, `0x0301`) are kept outside that first audit.

---

## 1. Audit Tier Inventory (v1.0 In-Scope vs. Deferred / Excluded)

### 1.1 Upstream & Core Cryptographic Primitives (`ctqc.prod.v1` Scope)

| Component | Crate / Module | Audit Tier | Pre-v1.0 Action Summary |
|---|---|---|---|
| **ML-KEM-768/1024, SHA-3 / SHAKE256** | `libcrux-ml-kem 0.0.12`, `libcrux-sha3 0.0.12` | **Tier 1** (F*-verified upstream) | Close upstream `libcrux-sha3` sponge & SIMD stack zeroization gap; track advisories via `cargo deny`. |
| **KMAC256 & SHAKE256** | Owned `ZeroizeOnDrop` sponges in `ctai-primitives/src/hash.rs` (`libcrux-kmac 0.0.3` dev-only oracle) | **Tier 2** (owned `ZeroizeOnDrop`, oracle-tested) | Audit owned `Kmac256Hasher` / `Shake256Hasher` padding & zeroization; eliminates runtime `libcrux-kmac`/`CShake256` sponge state. |
| **ML-DSA-65/87** | `libcrux-ml-dsa 0.0.12` | **Tier 1.5** (`hax`/F* runtime safety) | Verify AArch64 NEON parity, full functional/CT proofs, and rejection-sampling CT with `FEAT_DIT`. |
| **X25519 / Ed25519** | `x25519-dalek 3.0.0`, `ed25519-dalek 3.0.0` | **Tier 1** (externally audited CT) | Review DH-KEM `KMAC256` implicit rejection wrapper and `X-Wing` raw `X25519` paths (`draft-11` §§5.4–5.5). |
| **X448** | `x448 0.14.0-pre.12` (`kem/dh_kem.rs`) | **Tier 2** (pre-release, unaudited) | Audit Curve448 Montgomery ladder, `safegcd` CT, and low-order implicit rejection; track stable release. |
| **AES-256-GCM-SIV** | `aes-gcm-siv 0.12.1` | **Tier 1.5** (deps audited; crate unaudited) | Audit `aes-gcm-siv` composition, hardware/soft dispatch, and `blind_tag_on_p_mismatch` mitigation. |
| **XChaCha20-SIV** | Owned `ctai-aead/src/xchacha_siv.rs` | **Tier 2** (unaudited bespoke SIV) | Independent crypto + binary CT audit (`BINSEC`) of `CTAI-XSIV-{MAC,ENC,TAG}-v1` (`0x0102` + DEK wrap). |
| **FrodoKEM-1344-SHAKE** | Owned `ctai-primitives/src/kem/frodokem.rs` | **Tier 2** (ISO KAT verified, unaudited) | Independent CT + code audit of CDT sampler, FO re-encryption, row tiling, and cached Matrix $A$ + `BINSEC`. |
| **SLH-DSA-SHAKE-256s/f** | Owned `ctai-primitives/src/sig/slh_dsa_fast.rs` | **Tier 2** (owned FIPS 205, unaudited) | Audit AVX2/NEON batched hashing, SP 800-230 Top-1/2 caches, work-stealing, scratch wipe, and verify-after-sign. |

### 1.2 Owned Core Engines, Security Guards & Application Layer (`ctqc.prod.v1` Scope)

| Component | Crate / Module | Audit Tier | Pre-v1.0 Action Summary |
|---|---|---|---|
| **Runtime SIMD Kernels** | `ctai-primitives/src/simd_accel.rs` (`unsafe`) | **Tier 2** (isolated `unsafe` ISA) | Line-by-line `unsafe`, CPU feature detection, register/stack wipe, and CT asm audit (`0x0102` paths). |
| **AEAD Dispatch (`AeadSession`)** | `ctai-aead/src/session.rs` | **Tier 2** (in-scope v1.0) | Audit pre-keyed AEAD + `RtC-384` dispatch, `blind_tag_on_p_mismatch`, `DitGuard`, and `ZeroizeOnDrop`. |
| **Hardware Guards & `GuardedSecretBox<T>`** | `ctai-primitives/src/hw_guard.rs` (`unsafe`) | **Tier 2** (isolated `unsafe` OS FFI) | Line-by-line `unsafe` audit of guard pages, canary, `try_new_with`/`try_from_mut`, fork checks, and `DitGuard`. |
| **Zero-MPC Split Custody** | `ctai-combiners/src/split_custody.rs` | **Tier 2** (in-scope v1.0) | Review per-component `ComponentSeed` isolation, `X-Wing` raw X25519 path, and mandatory `verify_after_sign`. |
| **Signature Fault Defenses** | `sig/{fault_guard,ml_dsa,slh_dsa}.rs`, `sig_combiner.rs` | **Tier 2** (in-scope v1.0) | Audit fixed-hedged `ML-DSA` dual-exec, DRAM integrity digest, `verify_twice_hardened`, and circuit breaker. |
| **M2 App Layer (`CTX`, Objects, `RCPT`, Atomic Streams)** | `ctai-envelope/src/{context,object_api,atomic_stream,stream}.rs` | **Tier 2** (in-scope v1.0) | Review `CTAI-CTX-v1` BE `i64` timestamps, mandatory-sender objects, recipient-bound receipts, and atomic sinks. |
| **4-Floor Keyring & WAL v3 Replay Store** | `ctai-envelope/src/{keyring,replay}.rs` | **Tier 2** (in-scope v1.0) | Audit `CtqcKeyring` lifecycle floors and WAL v3 (`CTAI-RPL-W3`) dual-slot superblock + hash-chained recovery. |
| **Core Combiners, `RtC` `CMT-4`, `CtaiDrbg`, `CTAI-PQ-ENV v1`** | `ctai-{primitives,combiners,aead,envelope}` | **Tier 2** (6-gate + ProVerif + Kani/Miri/BINSEC verified) | Complete independent external audit, scheduled nightly CI campaigns, and sustained multi-hour fuzzing. |

### 1.3 Excluded / Deferred Outside Initial v1.0 Audit (`v0.3` & Experimental Track)

| Component | Crate / Module | Status / Scope | Pre-Graduation Action Summary |
|---|---|---|---|
| **HQC-256 (`0x0101` / `0x0103`)** | `hqc-kem 0.1.0-rc.0` (`kem/hqc256.rs`) | **Blocked** (excluded from v1.0) | Fix upstream decapsulation sampler timing leaks, audit RM/RS decoders, pin final **FIPS 207** (`0x0111`/`0x0115`). |
| **`TurboSHAKE256`, `KT256`, `HopMAC256`** | Owned `ctai-primitives/src/turbo_hash.rs` | **Tier 2** (`v0.3` track; outside v1.0) | Audit 12-round sponge (`512-bit` capacity), rate-boundary pre-keying, Sakura tree hashing, and wipe discipline. |
| **`AEGIS-256` + `CTX-384` (`0x0114`)** | Owned `ctai-aead/src/aegis256.rs` | **Tier 2** (`v0.3` opt-in; outside v1.0) | Audit RFC 10032 state, `< 2^61` caps, `CTX-384` FROB defense, `allow_hft_stream_aegis`, and `BINSEC`. |
| **`XChaCha20-TurboSIV` (`0x0113`)** | Owned `ctai-aead/src/turbo_siv.rs` | **Tier 2** (`v0.3` track; outside v1.0) | Independent cryptographic proof review, binary CT audit, and `BINSEC` before production graduation. |
| **`0x05 SessionChannel`** | Owned `ctai-envelope/src/session.rs` | **Tier 2** (`v0.3` track; ProVerif `20/20`) | Audit 1-RTT handshake, directional key-phase ratchets, 4-slot `rx_retained`, `RFC 6479`, and PQ PCS rekey. |
| **`0x07 MerkleBatchSigned`** | Owned `ctai-envelope/src/merkle_batch.rs` | **Tier 2** (`v0.3` track; outside ProVerif) | Audit per-leaf blinding, 512-bit RFC 9162 digests, odd-node promotion, and proof sibling validation. |
| **`0x08 SeekableArchive` & M5 Frontier** | `seekable_archive.rs`, `padme.rs`, `multi.rs`, `flightdeck.rs`, `buff_v2.rs` | **Tier 2** (opt-in frontier; outside v1.0) | Audit `CTAI-RAAE-MERKLE-v1` (`48 B` manifest MAC), branchless `PADMÉ`, Decoy `0x02`, `FlightDeck`, `BUFF`, `KEM-v2`. |
| **`CtaiFastDrbg`** | Owned `ctai-primitives/src/drbg.rs` | **Tier 2** (isolated to `v0.3` track) | Audit `4 KiB` inline buffer zeroization, fork checks, and amortized `32 B` refill cadence vs. `CtaiDrbg`. |

---

## 2. Detailed Pre-v1.0 Technical Notes & Known Findings

### 2.1 Open Upstream & Implementation Blockers

- **Upstream `libcrux-sha3 0.0.12` Zeroization Gap (`OPEN-2`, Narrowed):** One-shot and streaming `KMAC256` and `SHAKE256` in `ctai-primitives/src/hash.rs` now execute on CTQC's owned `ZeroizeOnDrop` `Keccak-f[1600]` sponges (moving `libcrux-kmac 0.0.3` to `dev-dependencies` test oracle only). Remaining `OPEN-2` scope is upstream `libcrux-sha3 0.0.12` one-shot `sha256`/`sha512` stack sponges (`libcrux-sha3/src/portable`), batched AVX2 `x4` and NEON `x2` `SHAKE256`/`SHAKE128` stack buffers (`simd_accel.rs`, used by `SLH-DSA` WOTS+/FORS chains), and internal `libcrux-ml-kem`/`libcrux-ml-dsa` sponge locals. Close this via upstream `Zeroize` support or a reviewed zeroizing wrapper before `v1.0.0`. *(Note: `ml_kem.rs` expanded secret-key zeroization is already enforced in `ctai-primitives`.)*
- **Upstream `aes-gcm-siv 0.12.1` Mitigation:** Gate 4 `dudect` previously caught a ~41 ns re-encryption timing difference in upstream `decrypt_inout_detached` on MAC failure. CTQC closed this in `ctai-aead/src/rtc_cmt4.rs` and `session.rs` via `blind_tag_on_p_mismatch`, completely removed `aes-gcm-siv` from `MultiRecip` DEK wrapping (using 100% SW-CT `XChaCha20-SIV`), and verified both default and `portable-scalar` builds under Docker Valgrind TIMECOP. External review of the composition crate and hardware/soft dispatch remains tracked pre-v1.0.
- **Blocked Upstream `hqc-kem 0.1.0-rc.0` (`0x0101` / `0x0103`):** `pke.rs:147-150` (`pke_decrypt`) regenerates secret `y` on every decrypt, and `sampling.rs:78-83,135-154` contains a secret-dependent loop stop (`sampling.rs:135`), a rejection branch (`sampling.rs:143`), and secret-indexed memory reads/writes (`v[idx] \|= 1u64 << bit;` at `sampling.rs:82`, `sampling.rs:152-154`). Masked bit-scatter alone is insufficient; the entire sampler and expanded representation must be made constant-time, verified under Linux Gate 5 (`TIMECOP` + `BINSEC`), and pinned to finalized NIST **FIPS 207** under reserved clean `SuiteId`s `0x0111`/`0x0115`.

### 2.2 Key In-Scope Audit Details (`hw_guard.rs`, `replay.rs`, `frodokem.rs`, `slh_dsa_fast.rs`)

- **`GuardedSecretBox<T: ZeroValidSecret>` & `DitGuard` (`crates/ctai-primitives/src/hw_guard.rs`):**
  - Opt-in `feature = "std"` application-layer custody container (distinct from `#![no_std]` `ZeroizeOnDrop`/`Zeroizing` buffers in `ExpandedDecapsulationKey`/`PreparedSigningKey`). Allocates page-aligned `mmap` (Unix) / `VirtualAlloc` (Windows) pages bracketed by `PROT_NONE` / `PAGE_NOACCESS` guard pages, 16 B canary, `mlock`/`VirtualLock` (`MemoryLockPolicy::BestEffort` or `Strict`), `MADV_DONTDUMP`, `MADV_WIPEONFORK`, and volatile wipe before unmap/free.
  - Zeroizes the constructor temporary on success as well as error, provides in-place guarded initialization (`try_new_with`) and source-scrubbing (`try_from_mut`), and removes unchecked `Deref`/`DerefMut` so every read or write passes through checked `try_as_ref()` / `try_as_mut()` (enforcing canary + `fork_epoch` checks).
  - `DitGuard::enter()` covers all KEM, signing, AEAD, and DRBG secret entrypoints behind runtime `FEAT_DIT` (`std`) or `target_feature = "dit"` (`no_std`). On AArch64, `PSTATE.DIT` mitigates Apple M3/M4 DMP (`GoFetch`) and helps curb `FLOP` (*USENIX Security 2025*), NOT Apple M1/M2 DMP or `SLAP` (*IEEE S&P 2025*). On x86-64, Intel `DOITM` (`MSR 0x1B01`) is Ring-0 privileged (host OS/hypervisor controlled).
- **Durable Replay Store WAL v3 (`crates/ctai-envelope/src/replay.rs`):**
  - `DurableFileReplayStore` uses **WAL v3 (`CTAI-RPL-W3`)** with an embedded dual-slot (A/B) 128-byte checksummed commit superblock (`bytes 0..256`), hash-chained `TX03..CMT3` frames with authenticated frame headers (`frame_hdr_hash` verified before trusting record counts), an exclusive lifetime OS lock on a sibling `.lock` file, `0600` permissions, and atomic temp+rename compaction.
  - Any damaged committed history, watermark tampering, or corrupted framing fails closed (`CorruptWal`) without modifying the file.
  - Parent-directory `sync_all()` runs on Unix; non-Unix/Windows power-loss directory durability depends on OS/filesystem guarantees. The bundled WAL commits replay records only — not external database business mutations.
- **Owned `FrodoKEM-1344-SHAKE` & `SLH-DSA-SHAKE-256f`:**
  - `frodokem.rs` matches official ISO/IEC 18033-2 Amd 2 `PQCkemKAT_43088_shake.rsp` `COUNT=0` byte-for-byte, passes 21-digest scalar-vs-SIMD equivalence, Gate 4 `dudect` (seed-only, expanded, cached Matrix $A$), and Docker Valgrind TIMECOP.
  - `slh_dsa_fast.rs` is cross-checked against `slh-dsa 0.2.0` (dev-only oracle) and bit-for-bit against `portable-scalar`. *(FIPS 205 §11.2.2 `SLH-DSA-SHA2-256s/f` using `SHA-512` is reserved for hash-orthogonal archive legs per `ADR-001`.)*
- **`CtaiDrbg` vs. `CtaiFastDrbg`:** All `ctqc.prod.v1` (`0x01`–`0x04`) paths across Rust (enforced via `CtaiRng::IS_PER_DRAW_PREDICTION_RESISTANT`), `ctai-ffi`, and `ctai-wasm` route through per-draw `CtaiDrbg`; `CtaiFastDrbg` is isolated strictly to `v0.3-track` (`0x05`/`0x07` and `0x0112`–`0x0114`).

### 2.3 Pre-Audit Verification Status Summary (Gates 1–6 & Formal Proofs)

- **Independent External Audit:** **Pending** — scoped first to [`docs/v1-production-profile.md`](v1-production-profile.md) and [`docs/external-audit-handoff-v1.md`](external-audit-handoff-v1.md).
- **Formal Proofs (`ProVerif 2.05`, Manual / Docker — PASS):** `0` warnings/errors across `formal/ctai_envelope_v1.pv` (`882` lines, SHA-256 `0a279d4d36186cdb814149ac10a503573065b2e336f15ef9aef66434e4c7aaae`, `16/16` true), `formal/ctai_envelope_v1_sanity.pv` (`829` lines, SHA-256 `810f4c5c1c55d51c0403e912639625f23f85c7a3471b7c35e338cc2476002f14`, `7/7` non-vacuity in `84s`), and opt-in `formal/ctai_session_v1.pv` (`1,038` lines, SHA-256 `12c1e2dbcbababc1a127a40918cc2dd977b14045101af76a97a69fecf202d4b0`, `20/20` true in `17s` + `9/9` non-vacuity in `5s`). *`0x07`, `0x08`, and `0x0112`–`0x0114` remain outside ProVerif scope.*
- **Gate 1 (Per-PR Offline + Manual Docker 4-Lineage — PASS):** Offline `independent_vectors_suite` (`10/10` default & `portable-scalar`); manual Linux Docker 4-lineage bidirectional oracles (`ci/run_independent_oracles_docker.sh`: CTQC ↔ OpenSSL `3.5.10` ↔ Botan `3.12.0` incl. live `FrodoKEM-1344-SHAKE` ↔ `slh-dsa 0.2.0`) pass `11/11`.
- **Gate 2 (Per-PR Diff/Fuzz + Live Docker Kani/Miri/libFuzzer + Nightly CI — VERIFIED LOCALLY, NIGHTLY CI CONFIGURED):** Per-PR CI runs 21-digest `differential_backend_suite`, expanded `fuzz_regression_suite`, and compile-checks `5` `fuzz/` targets (`-max_len=262144`, `71` seeds). Live Docker runs passed **11/11** `Kani 0.68.0` / `CBMC 6.11.0` proofs (`0` of `50,256` checks failed in `451s`), **51/51** `Miri` `-Zmiri-strict-provenance` tests (`0` UB across `ctai-primitives` `29/29`, `ctai-aead` `15/15`, and `ctai-envelope` `7/7` incl. pure in-memory WAL v3 recovery), and **5/5** `libFuzzer` targets (`1,648,588` execs, `0` crashes/ASan errors). All three are automated in [`.github/workflows/nightly-assurance.yml`](../.github/workflows/nightly-assurance.yml); sustained multi-hour nightly fuzzing remains tracked pre-v1.0 (`OPEN-4`).
- **Gate 3 (Per-PR CI — PASS):** `ctai-verify-harness` linking M2 + M5 (`1,164` in-scope crypto symbols), `libctai_ffi.so`, and `portable-scalar` + `soft` `--forbid-hw-simd` — `0` owned / `0` unaudited divs, `0` hw-simd.
- **Gate 4 (Manual / Local — PASS; skipped in per-PR CI via `--skip dudect_`):** `21/21` real classes + `5/5` fail-closed self-tests under paired/batched cropped Welch (`|t| < 4.5`) and 10-quantile `SILENT`/`RTLF` (`ctqc.gate4.ct-report.v2`, [`docs/side-channel-evidence-v1.md`](side-channel-evidence-v1.md)).
- **Gate 5 (Live Docker + Nightly CI — TIMECOP & BINSEC/Rel PASS; Speculative BINSEC/Haunted Pending):** `valgrind-3.24.0` (`--xml=yes --leak-check=full`, `ci/run_timecop_binsec.sh`) passed Stage 1 `strict-seal` (`0` errors, `0` leaks) and Stage 2 `taint-open` (`total=209`, `unexpected=0`, narrowed `declassify_auth_verdict`; `portable-scalar` `total=171`, `unexpected=0`). Live `cargo-checkct` + `BINSEC/Rel` (`Binsec dfe4739`, `ci/run_checkct_binsec_docker.sh --portable-scalar --suite checkct`) verified **11/11** Rust ELF targets `SECURE` (`16,683,363` unrolled x86-64 insns, `0` SMT timeouts) and is wired into `.github/workflows/nightly-assurance.yml`; speculative `BINSEC/Haunted` flags are absent in mainline `binsec dfe4739` and honestly skipped (`OPEN-3`).
- **Gate 6 (Per-PR CI — PASS):** `fault_injection_suite`, `negative_abuse_suite`, 5-language interop (`0x01`, `0x05`, `0x07`), M2 conformance (`ci/test_cross_lang_m2_conformance.py`), JEP 238 MR-JAR (`jar --validate`) + Linux Java 17 JNI (`java -Xcheck:jni`), `ctqc_verify_release.py --self-test`, and `cargo-deny` v2.
