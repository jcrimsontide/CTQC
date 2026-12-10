//! Stateful streaming AEAD (`0x04 StreamChunk`) with monotonic sequence & truncation protection.
//!
//! # What This Demonstrates
//! - Encrypting a multi-chunk payload across 3 sequential chunks (`is_final = false`, `false`,
//!   `true`) using [`StreamSealer`] under [`DefaultSovereignSuite`] (`0x0102`).
//! - Decrypting chunks in strict sequential order via [`StreamOpener`] and invoking mandatory
//!   [`StreamOpener::finish`] to confirm the terminal `is_final = true` chunk was authenticated.
//! - Demonstrating security rejections for:
//!   - Premature [`StreamOpener::finish`] before the final chunk (`StreamStateViolation` — defeats
//!     silent transport-close truncation attacks).
//!   - Out-of-order and replayed chunks (`StreamStateViolation`).
//!   - Chunk ciphertext/tag tampering (`AuthenticationFailed`).
//!
//! # Why It Matters for Post-Quantum Security
//! Naive chunked encryption is vulnerable to chunk reordering, replay, cross-stream splicing,
//! and silent truncation when a network peer closes the stream early. `StreamSealer` and
//! `StreamOpener` bind every chunk to a fresh 16-byte `stream_id`, monotonic `chunk_seq`,
//! `is_final` flag, and canonical `A_canon`, requiring explicit `finish()` confirmation before
//! accepting the stream as complete.
//!
//! # Run
//! ```sh
//! cargo run --release -p ctai-envelope --example 04_streaming_encryption
//! ```

use ctai_combiners::keygen_from_seed;
use ctai_envelope::{EnvelopeSuite, StreamOpener, StreamSealer};
use ctai_primitives::drbg::{CtaiDrbg, CtaiRng, OsEntropy};
use ctai_primitives::{
    CtaiError, DecapsulationSeed, DefaultSovereignSuite, EncapsulationKey, MinimumPolicy, Suite,
};
use zeroize::Zeroizing;

fn generate_kem_keypair<S: EnvelopeSuite>(
    rng: &mut CtaiDrbg<OsEntropy>,
    epoch: u32,
) -> Result<(DecapsulationSeed<S>, EncapsulationKey<S>), CtaiError> {
    let mut seed = Zeroizing::new([0u8; 64]);
    rng.fill_bytes(&mut *seed)?;
    let sk = DecapsulationSeed::<S>::from_seed(*seed, epoch);
    let ek = keygen_from_seed(&sk)?;
    Ok((sk, ek))
}

fn verify_expected_err<T>(
    result: Result<T, CtaiError>,
    expected: CtaiError,
    label: &str,
) -> Result<(), CtaiError> {
    match result {
        Err(actual) if actual == expected => {
            println!("  [OK] {label} -> rejected with {actual:?}");
            Ok(())
        }
        Err(other) => {
            eprintln!("  [FAIL] {label}: expected {expected:?}, got {other:?}");
            Err(other)
        }
        Ok(_) => {
            eprintln!("  [FAIL] {label}: expected {expected:?}, unexpectedly succeeded");
            Err(CtaiError::StreamStateViolation)
        }
    }
}

fn main() -> Result<(), CtaiError> {
    println!("=== 04: Stateful Streaming Encryption (0x04 StreamChunk) ===");

    let mut rng = CtaiDrbg::new_from_entropy(OsEntropy)?;
    let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
    let policy = MinimumPolicy::sovereign_max(1, &exp);
    let (sk, ek) = generate_kem_keypair::<DefaultSovereignSuite>(&mut rng, 1)?;
    let aad = b"stream:telemetry-upload-0042";

    let part0 = b"[chunk-0] header=v1; ";
    let part1 = b"[chunk-1] payload=post-quantum-frames; ";
    let part2 = b"[chunk-2] footer=eof.";

    // 1. Seal 3 chunks (`is_final = false, false, true`); chunk 0 carries the composite KEM ciphertext.
    let mut sealer = StreamSealer::new(&mut rng, &ek, aad, &policy)?;
    let c0 = sealer.seal_chunk(&mut rng, part0, false)?;
    let c1 = sealer.seal_chunk(&mut rng, part1, false)?;
    let c2 = sealer.seal_chunk(&mut rng, part2, true)?;
    println!(
        "[1] Sealed 3 chunks under {} (0x{:04X}): c0={} B, c1={} B, c2={} B",
        DefaultSovereignSuite::NAME,
        DefaultSovereignSuite::ID as u16,
        c0.len(),
        c1.len(),
        c2.len()
    );

    // Post-final writes are forbidden on the sealer.
    verify_expected_err(
        sealer.seal_chunk(&mut rng, b"after-eof", true),
        CtaiError::StreamStateViolation,
        "Post-final seal_chunk rejected",
    )?;

    // 2. Happy path: open sequentially and call mandatory finish().
    let mut opener = StreamOpener::new(&sk, aad.to_vec(), policy)?;
    let mut recovered = Vec::new();
    recovered.extend_from_slice(&opener.open_chunk(&c0)?);
    recovered.extend_from_slice(&opener.open_chunk(&c1)?);
    recovered.extend_from_slice(&opener.open_chunk(&c2)?);
    opener.finish()?;

    let mut expected_full = Vec::new();
    expected_full.extend_from_slice(part0);
    expected_full.extend_from_slice(part1);
    expected_full.extend_from_slice(part2);
    if recovered != expected_full {
        return Err(CtaiError::AuthenticationFailed);
    }
    println!(
        "[2] Sequential open + mandatory finish() succeeded: {:?}",
        String::from_utf8_lossy(&recovered)
    );

    // 3. Negative security rejections:
    println!("[3] Verifying stream state and authentication rejections:");

    // (a) Premature finish() before final chunk (truncation attack)
    let mut trunc_opener = StreamOpener::new(&sk, aad.to_vec(), policy)?;
    let _ = trunc_opener.open_chunk(&c0)?;
    let _ = trunc_opener.open_chunk(&c1)?;
    verify_expected_err(
        trunc_opener.finish(),
        CtaiError::StreamStateViolation,
        "Premature finish() on truncated stream (missing is_final=true)",
    )?;

    // (b1) Out-of-order chunk (skipping chunk 1, feeding chunk 2 right after chunk 0)
    let mut ooo_opener = StreamOpener::new(&sk, aad.to_vec(), policy)?;
    let _ = ooo_opener.open_chunk(&c0)?;
    verify_expected_err(
        ooo_opener.open_chunk(&c2),
        CtaiError::StreamStateViolation,
        "Out-of-order chunk (chunk 2 fed when chunk 1 expected)",
    )?;

    // (b2) Replayed chunk (feeding chunk 0 twice)
    let mut replay_opener = StreamOpener::new(&sk, aad.to_vec(), policy)?;
    let _ = replay_opener.open_chunk(&c0)?;
    verify_expected_err(
        replay_opener.open_chunk(&c0),
        CtaiError::StreamStateViolation,
        "Replayed chunk (chunk 0 fed twice)",
    )?;

    // (c) Tampered chunk (1-bit flip in chunk 1's AEAD tag)
    let mut tampered_c1 = c1.clone();
    if let Some(last_byte) = tampered_c1.last_mut() {
        *last_byte ^= 0x01;
    }
    let mut tamper_opener = StreamOpener::new(&sk, aad.to_vec(), policy)?;
    let _ = tamper_opener.open_chunk(&c0)?;
    verify_expected_err(
        tamper_opener.open_chunk(&tampered_c1),
        CtaiError::AuthenticationFailed,
        "Tampered chunk 1 ciphertext/tag",
    )?;

    Ok(())
}
