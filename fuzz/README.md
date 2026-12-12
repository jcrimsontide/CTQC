# CTQC Standalone `cargo-fuzz` / `libFuzzer` & Kani Verification Harness

This directory is an independent Cargo workspace (excluded from the root workspace) providing seeded coverage-guided fuzz targets, a deterministic valid-wire seed corpus generator, and structure-aware Plan-and-Mutate fuzzing over every untrusted wire parser and stateful protocol machine in CTQC.

## Targets

| Target | Scope |
|---|---|
| `fuzz_plan_and_mutate` | Structure-aware `Arbitrary` Plan-and-Mutate fuzzer over valid sealed objects (`79,001 B` `0x0102` `StE`, `0x02`, `0x03`, `AtomicStream`, `CTAI-RCPT-v1`, `CTAI-CTX-v1`, `0x05`). |
| `fuzz_envelope_parse` | `parse_header` and `0x01`–`0x04` decoders (`open_envelope_expanded`, `open_multi_recipient_expanded`, `verify_signed_envelope`, `StreamOpener`) across `0x0201`, `0x0301`, `0x0102`, `0x0114`. |
| `fuzz_keys_and_tlv` | `parse_tlvs`/`encode_tlvs` roundtrips, `inspect_header_untrusted`, `ExpectedContext`, `SteNonRepudiationReceipt`, `parse_encapsulation_key`, `parse_verifying_key`, and `parse_header` across all 8 suites. |
| `fuzz_session_channel` | `0x05 SessionChannel` handshake and 64-op state-machine fuzzing (`0x0201`, `0x0114`): key-phase rotations, out-of-order RFC 6479 windows, multi-rekey/cancel, payloads up to `16 KiB`. |
| `fuzz_merkle_proof` | `0x07 MerkleBatchSigned` header verification (`verify_merkle_batch_header`), `MerkleInclusionProof` wire roundtrips, and `verify_merkle_item_proof`. |

## Prerequisites

`cargo-fuzz` requires a nightly Rust toolchain with sanitizer / `libFuzzer` support (Linux or macOS recommended; on Windows, run inside WSL2 or a Linux container):

```bash
rustup toolchain install nightly
cargo install cargo-fuzz
```

## Generating the Deterministic Valid-Wire Seed Corpus

Before launching `cargo-fuzz`, generate real valid wire seeds into `fuzz/corpus/<target>/` (matching the `OnceLock` key fixtures inside each fuzz target so iteration 0 immediately reaches post-KEM and post-AEAD logic, including the `79,001 B` default `0x0102` signed `StE` envelope):

```bash
cargo run --manifest-path fuzz/Cargo.toml --bin gen_seed_corpus
```

To write seeds into a custom directory (e.g., in CI or a temporary folder):

```bash
cargo run --manifest-path fuzz/Cargo.toml --bin gen_seed_corpus -- --out /tmp/ctqc-corpus
```

## Running Fuzz Targets

Use `-max_len=262144` (`256 KiB`) on wire targets so `libFuzzer` never truncates default `0x0102` `79,001 B` signed `StE` envelopes, multi-recipient envelopes, or large `0x05`/`0x07` frames. Execute from the `fuzz/` directory (or pass `--fuzz-dir fuzz` from the repository root):

```bash
cd fuzz

# 1. Structure-aware Plan-and-Mutate fuzzer (deep post-auth, receipts, AtomicStream, SessionChannel)
cargo +nightly fuzz run fuzz_plan_and_mutate corpus/fuzz_plan_and_mutate -- -max_total_time=300 -max_len=4096

# 2. Envelope wire parsers (0x01, 0x02, 0x03, 0x04 — covers 79,001 B 0x0102 StE & multi-recipient)
cargo +nightly fuzz run fuzz_envelope_parse corpus/fuzz_envelope_parse -- -max_total_time=300 -max_len=262144

# 3. Composite keys (EK/VK), common headers, strict TLVs, CTAI-CTX-v1, and CTAI-RCPT-v1
cargo +nightly fuzz run fuzz_keys_and_tlv corpus/fuzz_keys_and_tlv -- -max_total_time=300 -max_len=262144

# 4. 0x05 SessionChannel handshake, frame parsing, multi-phase & multi-rekey state machine
cargo +nightly fuzz run fuzz_session_channel corpus/fuzz_session_channel -- -max_total_time=300 -max_len=262144

# 5. 0x07 MerkleBatchSigned headers and inclusion proofs
cargo +nightly fuzz run fuzz_merkle_proof corpus/fuzz_merkle_proof -- -max_total_time=300 -max_len=262144
```

## Deterministic CI Regression Companion

For deterministic, nightly-free Plan-and-Mutate regression fuzzing on every platform (including Windows MSVC), run the companion suite in `ctai-verify`:

```bash
cargo test -p ctai-verify --test fuzz_regression_suite --release -- --nocapture
```

## Kani Bounded Model Checking (`crates/ctai-envelope`)

`crates/ctai-envelope/src/kani_proofs.rs` provides **11 `#[kani::proof]` harnesses** (`#[cfg(kani)]`) proving panic-freedom, strict canonical wire/TLV/context/receipt roundtrips, attached-signature anti-downgrade invariants, exact `ctqc.prod.v1` suite/protocol allowlist enforcement, and `BoundedMemorySink` capacity bounds (`11/11` live-verified in Kani `0.68.0` / CBMC `6.11.0`, `0` of `50,256` checks failed, and automated in [`.github/workflows/nightly-assurance.yml`](../.github/workflows/nightly-assurance.yml)).

Install Kani (Linux / macOS / WSL2) and run all 11 proof harnesses from the repository root:

```bash
cargo install --locked kani-verifier --version 0.68.0
cargo kani setup
RUSTFLAGS='--cfg aes_backend="soft" --cfg chacha20_backend="soft" --cfg polyval_backend="soft" --cfg keccak_backend="soft"' \
  cargo kani -p ctai-envelope --no-default-features --features portable-scalar -Z stubbing --output-format terse
```
