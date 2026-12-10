# CTQC Standalone `cargo-fuzz` / `libFuzzer` & Kani Verification Harness

This directory is an independent Cargo workspace (excluded from the root workspace) providing seeded coverage-guided fuzz targets, a deterministic valid-wire seed corpus generator, and structure-aware Plan-and-Mutate fuzzing over every untrusted wire parser and stateful protocol machine in CTQC.

## Targets

| Target | Scope |
|---|---|
| `fuzz_plan_and_mutate` | Structure-aware `arbitrary::Arbitrary` Plan-and-Mutate fuzzer over pre-sealed valid objects (`SingleRecipStE` including `79,001 B` `0x0102`, `MultiRecip`, `Signed`, `AtomicStream`, `SteReceipt`, `CanonicalContext`, `SessionChannel`) exercising deep post-authentication paths, receipt parsing, atomic stream rollbacks, and policy boundaries. |
| `fuzz_envelope_parse` | `parse_header`, `0x01 SingleRecip` (`open_envelope_expanded` unsigned + `StE`), `0x02 MultiRecip` (`open_multi_recipient_expanded`), `0x03 Signed` (`verify_signed_envelope` attached + detached), and `0x04 StreamChunk` (`StreamOpener::open_chunk` + `finish`) across `0x0201`, `0x0301`, `0x0102`, and `0x0114`. |
| `fuzz_keys_and_tlv` | `parse_tlvs` + canonical `encode_tlvs` roundtrip, `inspect_header_untrusted`, `ExpectedContext::from_canonical_aad` (`CTAI-CTX-v1`), `SteNonRepudiationReceipt::from_bytes` (`CTAI-RCPT-v1`), `parse_encapsulation_key`, `parse_verifying_key`, and `parse_header` across all 8 suites (`0x0101`–`0x0301`). |
| `fuzz_session_channel` | `0x05 SessionChannel` handshake (`accept_expanded`, `PendingSessionInitiator::finish`) and deep 64-op state-machine fuzzing across `0x0201` and `0x0114` (multi-phase symmetric key rotations, out-of-order RFC 6479 replay windows, multiple sequential PQ PCS rekeys/cancellations, and payloads up to `16 KiB`). |
| `fuzz_merkle_proof` | `0x07 MerkleBatchSigned` header verification (`verify_merkle_batch_header`), `MerkleInclusionProof::from_bytes` + canonical `to_bytes` roundtrip, and `verify_merkle_item_proof`. |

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

`crates/ctai-envelope/src/kani_proofs.rs` provides 7 `#[kani::proof]` harnesses (`#[cfg(kani)]`) proving panic-freedom, strict canonical wire roundtrips, attached-signature anti-downgrade invariants, `ctqc.prod.v1` suite/protocol allowlist enforcement, and `BoundedMemorySink` capacity bounds.

Install Kani (Linux / macOS / WSL2) and run all proof harnesses from the repository root:

```bash
cargo install --locked kani-verifier
cargo kani setup
cargo kani -p ctai-envelope
```
