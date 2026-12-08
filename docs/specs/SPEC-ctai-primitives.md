# Module Spec: `ctai-primitives` (Stage 1 — v0.1.1)

> **Module ID:** `ctai-primitives` (from [CAPABILITY-MAP.md](../../CAPABILITY-MAP.md))
> **Parent Spec:** [SPEC.md](../../SPEC.md) (v1.1.0 `ACCEPTED`)
> **Status:** `ACCEPTED` (Stage 1 Foundation)
> **Crate Path:** `crates/ctai-primitives`

---

## 1. Objective

Provide the `#![no_std]` + `alloc` cryptographic foundation for all CTQC v0.1.1 crates:
1. Sealed `AlgId` (`u16be`) and `Suite` (`SuiteId`, `u16be`) registries with compile-time suite separation, including Tier-2 unaudited interim default `DefaultSovereignSuite = CtaiSovereignMaxFrodo (0x0102)`.
2. Uniform oracle-resistant `CtaiError` and granular symmetric `MinimumPolicy` (`min_pq_kem_families`, `require_unstructured_or_non_lattice_pq`, `min_pq_sig_families`, `min_nist_security_category`, plus presets `sovereign_max`, `sovereign_max_non_lattice`, `interop_xwing`, `cnsa2_strict_opt_in`).
3. Epoch-bound, seed-only private key types (`DecapsulationSeed<S>`, `SigningSeed<S>`) with `ZeroizeOnDrop`, non-`Debug`/`Clone`, plus validated public key containers (`EncapsulationKey<S>`, `VerifyingKey<S>`) whose `from_validated_parts` constructors return `Result` and validate canonical wire bytes, component lengths, zero trailing bytes, and `SHA3-512` digests.
4. Cryptographic hash/XOF/MAC primitives (`SHA3-512`, `SHAKE256`, `KMAC256`, `SHA-512`/`SHA-384`/`HKDF-SHA-512`) and **`CtaiTranscript` over `STROBE-256` ($c = 512$ bits)** built on Keccak-f[1600].
5. Reproducible fork-safe Dual-PRNG (`CTAI-DRBG-v1`: Keccak-f[1600] $r=1088, c=512$ `SpongePRNG ⊕ ChaCha20-FastKeyErasure` with `SHA-512`-decoupled reseed, disjoint `Zeroizing` output buffers, `deterministic-testing`-gated `from_deterministic_seeds`, 65,536 B max request, 1 MiB reseed) + NIST SP 800-90A `CTR_DRBG(AES-256)` for `CNSA-2.0-Strict (0x0301)`.
6. Primitive adapters: `ML-KEM-1024`/`768` (`libcrux-ml-kem`, zeroizing expanded secret keys in both `public_key_from_seed` and `decapsulate_from_seed`), `HQC-256` (Tier-2 pre-FIPS-207; blocked from default until `pke.rs`/`sampling.rs` sampler remediation + FIPS 207), `FrodoKEM-1344-SHAKE` (official ISO/IEC 18033-2 Amd 2 `PQCkemKAT_43088_shake.rsp` `COUNT=0` KAT verified), DH-KEM `X25519`/`X448` (`safegcd` + raw `X25519` helpers for `X-Wing`), `ML-DSA-87`/`65` (`libcrux-ml-dsa`), `SLH-DSA-SHAKE-256s/f` (boxed scratch), and `Ed25519`.
7. Hardware & memory guards: guarded runtime `FEAT_DIT` (`PSTATE.DIT` on ARMv8.4+, `DitGuard::enter()` wired across KEM decaps & signing), optional OS `mlock`/`VirtualLock` (`MemoryLockPolicy::BestEffort | Strict`), and mandatory verify-after-sign + opt-in `FaultHardenedDualExec` wrappers.

---

## 2. Module Boundaries & Public Interface Contract

- **Zero upstream crate dependencies inside the workspace** (`ctai-primitives` is the root leaf of the DAG).
- **`#![no_std]` strictness:** Every external dependency in `crates/ctai-primitives/Cargo.toml` MUST declare `default-features = false` and opt into `std` exclusively via `ctai-primitives/std`.
- **Unsafe isolation:** `unsafe` is strictly isolated to `src/hw_guard.rs` (`FEAT_DIT` / `mlock` / `VirtualLock` / `MADV_WIPEONFORK`) with explicit `// SAFETY:` proofs; every other module uses `#![forbid(unsafe_code)]`.
- **Sealed traits:** `Suite`, `KemPrimitive`, `SigPrimitive`, and `CtaiRng` are exported as clean traits so `ctai-combiners` and `ctai-aead` never reach into raw backend structs.

---

## 3. Commands & Verification

```powershell
# Build & test ctai-primitives
cargo test -p ctai-primitives --locked

# Strict lints (zero warnings, zero unwrap/expect/panic/indexing_slicing)
cargo clippy -p ctai-primitives --all-targets -- -D warnings -D clippy::unwrap_used -D clippy::expect_used -D clippy::panic -D clippy::indexing_slicing

# True no_std check (requires rustup target add thumbv7em-none-eabihf)
cargo check -p ctai-primitives --target thumbv7em-none-eabihf --no-default-features --locked
```

---

## 4. Stage 1 Acceptance Criteria

- [ ] Workspace compiles cleanly on `rustc 1.100.1` (`x86_64-pc-windows-msvc`) with zero warnings under strict clippy (`unwrap_used`, `expect_used`, `panic`, `indexing_slicing`).
- [ ] All frozen `AlgId` and `SuiteId` codepoints (`0x0101`–`0x0301`, plus feature-gated `0x0F01`), `MinimumPolicy`, `CtaiError`, and epoch-bound key types pass unit + negative policy tests.
- [ ] `SHA3-512`, `SHAKE256`, `KMAC256`, `CtaiTranscript (STROBE-256)`, and `CTAI-DRBG-v1` + `CTR_DRBG(AES-256)` pass official NIST FIPS 202 / SP 800-185 / SP 800-90A KATs and deterministic reproducibility / backtracking-erasure tests.
- [ ] `ML-KEM-1024`/`768`, `X25519`/`X448` DH-KEM, `HQC-256`, `FrodoKEM-1344-SHAKE`, `ML-DSA-87`/`65`, `SLH-DSA-SHAKE-256s/f`, and `Ed25519` adapters pass official ACVP / RFC / spec KATs, implicit-rejection tests, and verify-after-sign fault tests.
- [ ] `thumbv7em-none-eabihf` `--no-default-features` check passes cleanly proving genuine `#![no_std]` hygiene.
