# ADR-001: Dual Security Profiles (`CTAI-Sovereign-Max` vs. `CNSA-2.0-Strict`) & Anti-Monoculture Policy

## Status
Accepted (2026-12-07; amended with interim `0x0102` default and granular `MinimumPolicy`)

## Date
2026-12-07

## Context
NSA CNSA 2.0 (FAQ v2.2 Oct 2026) mandates `AES-256`, `SHA-384/512`, `ML-KEM-1024`, `ML-DSA-87`, and stateful `LMS`/`XMSS`. Recent 2026 breaks—**HAWK** withdrawing July 29, 2026 (`ePrint 2026/1593` cyclotomic Galois involution) and **GIJS** proving a classical quasipolynomial binary-Goppa distinguisher on **Classic McEliece** (`ePrint 2026/1630`, triggering BSI Germany's Oct 1, 2026 halt while confirming hybrid deployments remained safe)—prove single-family monoculture is an unacceptable systemic risk.

## Decision
1. *(Superseded in v0.1.1 Amendment below)* Initial v0.1 target profile was **`0x0101` `CTAI-Sovereign-Max-HQC`** (`X448` DH-KEM + `ML-KEM-1024` + `HQC-256`; `ML-DSA-87` + stateless `SLH-DSA-SHAKE-256s`; `AES-256-GCM-SIV` + `RtC-384` `CMT-4`), with **`0x0102` `CTAI-Sovereign-Max-Frodo`** (`FrodoKEM-1344-SHAKE` + 100% SW-CT `XChaCha20-SIV`) as ultra-conservative option.
2. Provide **`0x0301` `CNSA-2.0-Strict`** strictly as opt-in DoD/NSS compliance (rejected by default `MinimumPolicy`, forbidding `MultiRecip (0x02)`, using SP 800-90A `CTR_DRBG(AES-256)` + `HKDF-SHA-512` + TLS 1.3-style XOR stream nonce derivation).
3. Gate Classic McEliece behind `legacy-mceliece-hybrid-only` (`0x0F01`), structurally forbidding standalone use.
4. Version pre-standard `HQC-256` (`NIST IR 8545`) under `0x0101`/`0x0103`; any final `FIPS 207` encoding changes allocate new `SuiteId`s (`0x0111`/`0x0113`).

## Alternatives Considered
- CNSA 2.0-only pure lattice library (rejected: monoculture + LMS/XMSS state footgun + non-committing AES-GCM).
- Classic McEliece as default second KEM (rejected after GIJS Aug 2026 / BSI Oct 1, 2026 advisory).
- `0x0102` FrodoKEM as default (initially deferred in v0.1 for ~16 KB vs ~23.3 KB CT balance; promoted as **Tier-2 unaudited interim default** in v0.1.1 below pending `hqc-kem` sampler remediation and finalized FIPS 207).

## Consequences
- Post-quantum security holds if *either* `ML-KEM-1024` or `HQC-256` survives quantum cryptanalysis (`0x0101`); under interim `0x0102`, post-quantum security relies on unstructured plain LWE (`FrodoKEM-1344-SHAKE`) alongside structured MLWE (`ML-KEM-1024`) while classical security still holds if `X448` survives.
- `MinimumPolicy` enforced symmetrically on BOTH `seal_envelope` and `open_envelope` blocks silent downgrade between profiles.

## v0.1.1 Amendment (2026-12-07)

1. **Interim Promotion of `0x0102` (`DefaultSovereignSuite = CtaiSovereignMaxFrodo`):**
   - `0x0102` (`X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE`, `ML-DSA-87 + SLH-DSA-SHAKE-256f`, `XChaCha20-SIV + RtC-384`) is promoted as the **Tier-2 unaudited interim default** until finalized NIST **FIPS 207 `0x0111` (`HQC-256`)** passes Linux Gate 5 (`TIMECOP` + `BINSEC/Rel` + `BINSEC/Haunted`) and independent third-party audit, at which point `0x0111` restores non-lattice PQ default diversity.
   - **Reason:** `hqc-kem 0.1.0-rc.0` implements pre-standard NIST IR 8545 / HQC v5.0.0 and exhibits a decapsulation-time secret sampler (`pke.rs:147-150` regenerates secret `y` on every decrypt; `sampling.rs:78-83,135-154` has secret-dependent loop termination, rejection branching, and secret-indexed memory accesses). Meanwhile `FrodoKEM-1344-SHAKE` in `crates/ctai-primitives/src/kem/frodokem.rs` is verified byte-for-byte against official Microsoft / ISO/IEC 18033-2 Amd 2 salted `PQCkemKAT_43088_shake.rsp` `COUNT=0` (`pk`, `ct`, `ss`) and passes Gate 4 `dudect` (`|t| = 0.772 < 4.5`), while explicitly remaining **Tier-2 unaudited** awaiting independent external audit and Gate 5.
2. **Explicit Temporary Relaxation of Non-Lattice PQ Diversity & Granular `MinimumPolicy`:**
   - Under a lattice/code/hash family taxonomy, `0x0102` pairs structured MLWE (`ML-KEM-1024`) with unstructured plain LWE (`FrodoKEM-1344-SHAKE`) — two LWE variants rather than two distinct mathematical families (`X448` provides no quantum hedge). Accordingly, `CtaiSovereignMaxFrodo` declares **`PQ_KEM_FAMILY_COUNT = 1`** and **`HAS_UNSTRUCTURED_OR_NON_LATTICE_PQ = true`**, whereas `CtaiSovereignMaxHqc` (`0x0101`) declares **`PQ_KEM_FAMILY_COUNT = 2`**.
   - Replaced the single-boolean hybrid policy flag with granular `MinimumPolicy` fields: `min_pq_kem_families`, `require_unstructured_or_non_lattice_pq`, `min_pq_sig_families`, and `min_nist_security_category`, with explicit presets `sovereign_max` (interim default accepting `0x0102` and `0x0101`), `sovereign_max_non_lattice` (`min_pq_kem_families = 2`, rejecting `0x0102`), `interop_xwing`, and `cnsa2_strict_opt_in`.
3. **Resurrection of FIPS 205 §11.2.2 `SLH-DSA-SHA2-256s/f` for v0.2 `CTAI-Capsule`:**
   - Reverses earlier rejection of `SLH-DSA-SHA2-256s/f`: `ePrint 2022/1061` targeted older SHA-256-based SPHINCS+ WOTS public-key compression, whereas finalized **FIPS 205 §11.2.2** uses **`SHA-512`** for `H` and `T_\ell` at NIST Category 5 (`SLH-DSA-SHA2-256s/f`), avoiding that `2^{128}` collision bound. `SLH-DSA-SHA2-256s/f` paired with a non-Keccak `SHA-512` prehash path is approved for v0.2 `CTAI-Capsule` as an opt-in hash-orthogonal archive signature leg. *(CNSA 2.0 itself mandates `ML-DSA-87` + stateful `LMS`/`XMSS`; stateless `SLH-DSA` remains an opt-in/CTAI-sovereign signature capability rather than a CNSA 2.0 requirement.)*
