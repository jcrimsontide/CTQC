# CTQC Standalone `cargo-fuzz` / `libFuzzer` Harness

This directory is an independent Cargo workspace (excluded from the root workspace) providing continuous coverage-guided fuzz targets over every untrusted wire parser and stateful protocol machine in CTQC.

## Targets

| Target | Scope |
|---|---|
| `fuzz_envelope_parse` | `parse_header`, `0x01 SingleRecip` (`open_envelope_expanded` unsigned + `StE`), `0x02 MultiRecip` (`open_multi_recipient_expanded`), `0x03 Signed` (`verify_signed_envelope` attached + detached), and `0x04 StreamChunk` (`StreamOpener::open_chunk` + `finish`) across `0x0201`, `0x0301`, `0x0102`, and `0x0114`. |
| `fuzz_keys_and_tlv` | `parse_tlvs` + canonical `encode_tlvs` roundtrip check, `parse_encapsulation_key`, `parse_verifying_key`, and `parse_header` across all 8 suites (`0x0101`–`0x0301`). |
| `fuzz_session_channel` | `0x05 SessionChannel` handshake (`accept_expanded`, `PendingSessionInitiator::finish`), established frame parsing (`open_frame`), async PQ PCS rekey (`apply_pq_rekey_expanded`), and opcode-driven state-machine fuzzing. |
| `fuzz_merkle_proof` | `0x07 MerkleBatchSigned` header verification (`verify_merkle_batch_header`), `MerkleInclusionProof::from_bytes` + canonical `to_bytes` roundtrip, and `verify_merkle_item_proof`. |

## Prerequisites

`cargo-fuzz` requires a nightly Rust toolchain with sanitizer / `libFuzzer` support (Linux or macOS recommended; on Windows, run inside WSL2 or a Linux container):

```bash
rustup toolchain install nightly
cargo install cargo-fuzz
```

## Running Fuzz Targets

Execute from the `fuzz/` directory (or pass `--fuzz-dir fuzz` from the repository root):

```bash
cd fuzz

# 1. Envelope wire parsers (0x01, 0x02, 0x03, 0x04)
cargo +nightly fuzz run fuzz_envelope_parse -- -max_total_time=300 -max_len=65536

# 2. Composite keys (EK/VK), common headers, and strict TLV extensions
cargo +nightly fuzz run fuzz_keys_and_tlv -- -max_total_time=300 -max_len=32768

# 3. 0x05 SessionChannel handshake, frame parsing, and state machine
cargo +nightly fuzz run fuzz_session_channel -- -max_total_time=300 -max_len=65536

# 4. 0x07 MerkleBatchSigned headers and inclusion proofs
cargo +nightly fuzz run fuzz_merkle_proof -- -max_total_time=300 -max_len=65536
```

## Deterministic CI Regression Companion

For deterministic, nightly-free regression fuzzing on every platform (including Windows MSVC), run the companion suite in `ctai-verify`:

```bash
cargo test -p ctai-verify --test fuzz_regression_suite
```
