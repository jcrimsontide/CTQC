//! Shared deterministic fixtures and seed corpus generator for CTQC `cargo-fuzz` targets.

#![forbid(unsafe_code)]

pub mod seed_corpus;

use ctai_envelope::{ExpectedContext, RequiredContextSchema};
use ctai_primitives::CtaiError;
use ctai_primitives::drbg::{CtaiFastDrbg, EntropySource};

/// Canonical AAD shared between `fuzz_envelope_parse` and its generated seed corpus.
pub const ENVELOPE_AAD: &[u8] = b"ctqc-fuzz-aad";

/// Canonical AAD shared between `fuzz_session_channel` and its generated seed corpus.
pub const SESSION_AAD: &[u8] = b"ctqc-fuzz-session";

/// Canonical AAD shared between `fuzz_merkle_proof` and its generated seed corpus.
pub const MERKLE_AAD: &[u8] = b"ctqc-fuzz-merkle";

/// Deterministic repeatable entropy source for fuzz harnesses and seed corpus generation.
pub struct DetEntropy(pub u8);

impl EntropySource for DetEntropy {
    fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), CtaiError> {
        for (i, b) in dest.iter_mut().enumerate() {
            *b = self.0.wrapping_add(i as u8).wrapping_mul(31);
        }
        self.0 = self.0.wrapping_add(17);
        Ok(())
    }
}

/// Instantiates a deterministic [`CtaiFastDrbg`] seeded by `tag`.
pub fn det_rng(tag: u8) -> Result<CtaiFastDrbg<DetEntropy>, CtaiError> {
    CtaiFastDrbg::new_from_entropy(DetEntropy(tag))
}

/// Builds a canonical `CTAI-CTX-v1` object-storage [`ExpectedContext`] for `tenant`.
pub fn standard_object_context(tenant: &str) -> Result<ExpectedContext, CtaiError> {
    let schema = RequiredContextSchema::standard_object_v1();
    ExpectedContext::builder(&schema)
        .set("tenant", tenant)
        .set("application", "ctqc-fuzz-vault")
        .set("purpose", "object-encryption")
        .set("record_type", "ledger-snapshot")
        .set("object_id", "obj-2026-0001")
        .set("policy_version", "v1.0")
        .build()
}

/// Builds a canonical `CTAI-CTX-v1` RPC [`ExpectedContext`] with explicit time bounds.
pub fn standard_rpc_context(
    tenant: &str,
    not_before_unix_s: i64,
    expires_at_unix_s: i64,
) -> Result<ExpectedContext, CtaiError> {
    let schema = RequiredContextSchema::standard_rpc_v1();
    ExpectedContext::builder(&schema)
        .set("tenant", tenant)
        .set("application", "ctqc-fuzz-rpc")
        .set("purpose", "rpc-dispatch")
        .set("record_type", "transfer-cmd")
        .set("object_id", "rpc-2026-0001")
        .set("policy_version", "v1.0")
        .set("message_id", "msg-00000001")
        .not_before_unix_s(not_before_unix_s)
        .expires_at_unix_s(expires_at_unix_s)
        .build()
}
