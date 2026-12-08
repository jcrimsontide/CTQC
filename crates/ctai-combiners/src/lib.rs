//! CTQC Stage 2 `#![no_std]` hybrid KEM and composite signature combiners.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod kem_combiner;
pub mod rfc10073;
pub mod sig_combiner;
pub mod xwing;

pub use kem_combiner::{
    HybridKemSuite, SharedSecretMaster, decapsulate, derive_cnsa2_keys, derive_cnsa2_keys_raw,
    derive_envelope_root_key, derive_multirecip_kek, encapsulate, keygen_from_seed,
    parse_encapsulation_key,
};
pub use rfc10073::Rfc10073MlDsa65Ed25519;
pub use sig_combiner::{
    CompositeSigSuite, SigDomain, parse_verifying_key, sig_keygen_from_seed, sign_message,
    verify_message,
};
pub use xwing::XWingKem;
