//! Frozen canonical `CTAI-PQ-ENV v1` wire envelope (`0x01..0x04`) and stateful streaming API.
//!
//! Strictly `#![no_std]` + `alloc` and `#![forbid(unsafe_code)]`.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod merkle_batch;
pub mod multi;
pub mod session;
pub mod signed;
pub mod single;
pub mod stream;
pub mod wire;

use ctai_combiners::{CompositeSigSuite, HybridKemSuite};

/// Sealed supertrait combining KEM combiner and composite signature support for v0.1/v0.3 envelopes.
pub trait EnvelopeSuite: HybridKemSuite + CompositeSigSuite {}

impl<T: HybridKemSuite + CompositeSigSuite> EnvelopeSuite for T {}

pub use merkle_batch::{
    MAX_MERKLE_BATCH_ITEMS, MERKLE_BLIND_BYTES, MERKLE_DIGEST_BYTES, MerkleBatchResult,
    MerkleInclusionProof, VerifiedMerkleRoot, sign_merkle_batch, sign_merkle_batch_prepared,
    verify_merkle_batch_header, verify_merkle_item_proof,
};
pub use multi::{
    RecipientMode, open_multi_recipient, open_multi_recipient_expanded, seal_multi_recipient,
    seal_multi_recipient_prepared,
};
pub use session::{
    MAX_SESSION_KEY_PHASE_FRAMES, MIN_SESSION_KEY_PHASE_FRAMES, PendingPqRekey,
    PendingSessionInitiator, SESSION_DATA_HEADER_BYTES, SESSION_ID_BYTES, SessionChannel,
};
pub use signed::{sign_envelope, sign_envelope_prepared, verify_signed_envelope};
pub use single::{
    open_envelope, open_envelope_expanded, open_envelope_expanded_serial, seal_envelope,
    seal_envelope_prepared,
};
pub use stream::{StreamOpener, StreamSealer};
pub use wire::{
    EnvelopeType, FLAG_ATTACHED_SIG, FLAG_DETACHED_SIG, FLAG_SESSION_HANDSHAKE,
    FLAG_SESSION_HANDSHAKE_ACK, FLAG_SESSION_KEY_PHASE, FLAG_SESSION_REKEY, MAX_HEADER_EXT_BYTES,
    MAX_RECIPIENTS, MAX_STREAM_CHUNK_BYTES, ParsedHeader, TlvEntry,
};
