//! CTQC Stage 2 `#![no_std]` hybrid KEM and composite signature combiners.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod kem_combiner;
pub mod rfc10073;
pub mod sig_combiner;
pub mod xwing;

pub use kem_combiner::{
    ExpandedDecapsulationKey, HybridKemSuite, SharedSecretMaster, decapsulate,
    decapsulate_expanded, decapsulate_expanded_serial, derive_cnsa2_keys, derive_cnsa2_keys_raw,
    derive_envelope_root_key, derive_multirecip_kek, encapsulate, keygen_from_seed,
    parse_encapsulation_key,
};
pub use rfc10073::{Rfc10073MlDsa65Ed25519, Rfc10073PreparedKey};
pub use sig_combiner::{
    CompositeSigSuite, PreparedSigningKey, SigDomain, parse_verifying_key, sig_keygen_from_seed,
    sign_message, sign_message_prepared, verify_message,
};
pub use xwing::{XWingExpandedKey, XWingKem};
