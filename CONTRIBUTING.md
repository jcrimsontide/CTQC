# Contributing to CTQC

Thank you for helping strengthen open-source post-quantum cryptography!

## Prerequisites

- **Rust `1.100.1`** (automatically installed via [`rust-toolchain.toml`](rust-toolchain.toml), including `rustfmt`, `clippy`, `thumbv7em-none-eabihf`, and `wasm32-unknown-unknown`)
- Optional host toolchains for language bindings:
  - **C/C++:** GCC, Clang, or MSVC
  - **Python:** Python 3.9+
  - **JavaScript/TypeScript:** Node.js 19+ (tested on Node 24)
  - **Java:** JDK 22+ (tested on OpenJDK 25 LTS)

## Coding & Cryptographic Invariants

All pull requests MUST preserve:
1. **Zero `unsafe` in core crates:** `#![forbid(unsafe_code)]` holds across `ctai-combiners`, `ctai-aead`, `ctai-envelope`, and every module of `ctai-primitives` except `hw_guard.rs`. FFI `unsafe` code belongs strictly in `ctai-ffi` and `ctai-wasm` with explicit `# Safety` documentation and `catch_unwind`.
2. **Zero panics / unchecked indexing:** Workspace lints deny `clippy::unwrap_used`, `clippy::expect_used`, `clippy::panic`, `clippy::indexing_slicing`, `clippy::todo`, and `clippy::unimplemented`.
3. **Embedded `#![no_std]` compatibility:** All 4 core crates MUST compile with `--target thumbv7em-none-eabihf --no-default-features --locked` and zero warnings.
4. **Constant-time discipline & zeroization:** Secret material MUST use `zeroize::Zeroizing`, constant-time comparisons (`subtle`), and pass Gate 3 (`ci/check_no_secret_div.py`) and Gate 4 (`dudect_suite`).

## Running Verification Locally

```bash
# Format, strict Clippy, embedded no_std, and WASM Clippy
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings -D clippy::unwrap_used -D clippy::expect_used -D clippy::panic -D clippy::indexing_slicing
cargo clippy -p ctai-wasm --target wasm32-unknown-unknown --locked -- -D warnings -D clippy::unwrap_used -D clippy::expect_used -D clippy::panic -D clippy::indexing_slicing
cargo check -p ctai-primitives -p ctai-combiners -p ctai-aead -p ctai-envelope --target thumbv7em-none-eabihf --no-default-features --locked

# Workspace tests, release examples, and empirical timing gates
cargo test --workspace --locked -- --skip dudect_
cargo test --release -p ctai-verify --test dudect_suite --locked -- --nocapture

# Gate 3 hardware-division scan
cargo build --release -p ctai-verify --bin ctai-verify-harness --locked
python3 ci/check_no_secret_div.py --binary target/release/ctai-verify-harness --audit-all-crypto-deps
```

## Licensing

By submitting a contribution, you agree that your contribution will be dual-licensed under **Apache-2.0 OR MIT** (`LICENSE-APACHE` / `LICENSE-MIT`) without additional terms or conditions.
