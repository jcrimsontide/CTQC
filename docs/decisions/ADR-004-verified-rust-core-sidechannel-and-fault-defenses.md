# ADR-004: Formally Verified `#![no_std]` Rust Core, Honest Audit Tiers, Side-Channel/Fault Defenses, and Staged FFI

## Status
Accepted (2026-12-07)

## Date
2026-12-07

## Context
Implementation breaks (`KyberSlash`, Clang `CVE-2024-37880`, `GoFetch`, `Hertzbleed`, `ML-DSA` Rowhammer/DFA, `SLH-DSA` *Grafting Trees*) dominate real-world PQC risk. Adversarial reviews also established strict honesty requirements:
- `aes-gcm-siv`'s upstream docs explicitly state the composition crate itself is unaudited (only underlying `aes`/`polyval` are audited); `libcrux-kmac` F* proofs currently establish runtime/memory safety (not full functional/CT proof); pure-Rust `slh-dsa`, `HQC-256`, `FrodoKEM-1344`, and `X448` lack independent third-party audits today.
- v0.1 is Rust-only (FFI deferred to v0.2), so v0.1 CI gates must target a v0.1 Rust binary (`ctai-verify-harness`), verify `#![no_std]` against a true `no_std` target (`thumbv7em-none-eabihf`), and include `-D clippy::indexing_slicing`.
- Verify-after-sign detects single-event computational signing faults under an intact verification pass/branch; it does not cover multi-fault branch skips or valid-signature `ML-DSA` rejection-bound faults.

## Decision
1. **Rust-Only v0.1 `#![no_std]` Core (`#![forbid(unsafe_code)]` in high-level crates):** Use `libcrux-ml-kem`, `libcrux-sha3` (Tier 1 F*), `libcrux-kmac`, `libcrux-ml-dsa`, `aes-gcm-siv` (Tier 1.5), `x25519-dalek`, `ed25519-dalek`, `chacha20`, `chacha20poly1305` (Tier 1), and Tier-2 pure-Rust adapters for `HQC-256` (Sendrier $O(\omega^2)$ CT weight sampling + `VPCLMULQDQ`/`PMULL`), `FrodoKEM-1344-SHAKE`, `SLH-DSA-SHAKE-256` (boxed scratch), and `X448` (`safegcd`). Ban `liboqs`, `tiny-keccak`, and `memsec` in `deny.toml`.
2. **Secret Hygiene & Guarded Hardware Defenses:** `zeroize`/`ZeroizeOnDrop`, minimal OS `mlock`/`VirtualLock` (`MemoryLockPolicy::BestEffort | Strict`), runtime `FEAT_DIT` detection before `PSTATE.DIT` (zero `SIGILL` on ARMv8.0–8.3; Apple M1/M2 DMP documented honestly).
3. **Accurately Scoped Fault Defense:** Recompute $M'$ from $M$ and enforce mandatory verify-after-sign on all `ML-DSA`/`SLH-DSA` outputs + opt-in `FaultHardenedDualExec` (documenting multi-fault & upstream rejection-bound boundaries transparently).
4. **Honest 6-Gate v0.1 CI:** True `no_std` cross-target build, `-D clippy::indexing_slicing`, portable-scalar `MIRI`/`Kani`, v0.1 `ctai-verify-harness` disassembly scan (`div`/`idiv`/`udiv`/`sdiv` covering crypto deps), `dudect`, Valgrind TIMECOP + `BINSEC/Rel` + **`BINSEC/Haunted`**, synthetic fault suite on owned wrappers, and `cargo audit`/`deny`.
5. **Split FFI & WebAssembly Edge Crates (`0.2.0-alpha.1`):** `crates/ctai-ffi` (`cdylib`/`staticlib`, powering `bindings/c`, `bindings/python`, and `bindings/java` Java 22–25 FFM) + `crates/ctai-wasm` (`wasm32-unknown-unknown`, powering `bindings/js` Node.js & Browser SDK), keeping core crates strictly `#![no_std]` and `#![forbid(unsafe_code)]`.

## Alternatives Considered
- Wrapping `liboqs` C code (rejected: memory-safety + non-production warning).
- Combining `PyO3` and C `cdylib` in one crate or coupling v0.1 CI to v0.2 FFI crates (rejected).

## Consequences
- Zero verification theater: every audit tier, CI target, and fault boundary is stated with exact technical precision.
- Tier-2 pure-Rust crates have a concrete internal-audit graduation bar before v1.0.
