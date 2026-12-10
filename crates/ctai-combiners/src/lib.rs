//! CTQC Stage 2 `#![no_std]` hybrid KEM and composite signature combiners.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod buff_v2;
pub mod kem_combiner;
pub mod rfc10073;
pub mod sig_combiner;
pub mod split_custody;
pub mod xwing;

pub use buff_v2::{
    BUFF_MAX_SIG_BUNDLE_BYTES, BUFF_SANDWICH_MAGIC, BUFF_TAG_BYTES, KEM_COMB_V2_DOMAIN,
    KEM_COMB_V2_RATE_BYTES, KemV2MasterSecret, buff_sign_prepared,
    buff_sign_prepared_fault_hardened, buff_verify, buff_verify_fault_hardened, combine_kem_v2,
    decapsulate_kem_v2_expanded, encapsulate_kem_v2,
};
pub use kem_combiner::{
    ExpandedDecapsulationKey, HybridKemSuite, SharedSecretMaster, decapsulate,
    decapsulate_expanded, decapsulate_expanded_serial, derive_cnsa2_keys, derive_cnsa2_keys_raw,
    derive_envelope_root_key, derive_multirecip_kek, encapsulate, keygen_from_seed,
    parse_encapsulation_key,
};
pub use rfc10073::{Rfc10073MlDsa65Ed25519, Rfc10073PreparedKey};
pub use sig_combiner::{
    CompositeSigSuite, PreparedSigningKey, SigDomain, parse_verifying_key, sig_keygen_from_seed,
    sign_message, sign_message_fault_hardened, sign_message_prepared,
    sign_message_prepared_fault_hardened, verify_message, verify_message_fault_hardened,
};
pub use split_custody::{
    ComponentSeed, IndependentComponentKeygen, LocalSplitKemCustody, LocalSplitSigCustody,
    SplitKemCustody, SplitSigCustody, decapsulate_split_custody, sign_split_custody,
    sign_split_custody_fault_hardened,
};
pub use xwing::{XWingExpandedKey, XWingKem};
