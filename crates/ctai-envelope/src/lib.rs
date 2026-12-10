//! Frozen canonical `CTAI-PQ-ENV v1` wire envelope (`0x01..0x04`) and stateful streaming API.
//!
//! Strictly `#![no_std]` + `alloc` and `#![forbid(unsafe_code)]`.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod atomic_stream;
pub mod context;
#[cfg(kani)]
mod kani_proofs;
pub mod keyring;
pub mod merkle_batch;
pub mod multi;
pub mod object_api;
pub mod replay;
pub mod session;
pub mod signed;
pub mod single;
pub mod stream;
pub mod wire;

use ctai_combiners::{CompositeSigSuite, HybridKemSuite};

/// Sealed supertrait combining KEM combiner and composite signature support for v0.1/v0.3 envelopes.
pub trait EnvelopeSuite: HybridKemSuite + CompositeSigSuite {}

impl<T: HybridKemSuite + CompositeSigSuite> EnvelopeSuite for T {}

#[cfg(feature = "std")]
pub use atomic_stream::AtomicFileSink;
pub use atomic_stream::{AtomicStreamOpener, BoundedMemorySink, StagedSink};
pub use context::{
    CTAI_CTX_V1_MAGIC, ExpectedContext, ExpectedContextBuilder, RequiredContextSchema,
    STANDARD_OBJECT_V1_KEYS, STANDARD_RPC_V1_KEYS, UntrustedHeaderHint, inspect_header_untrusted,
};
pub use keyring::{
    CryptoAuditEvent, CryptoOperation, CtqcKeyring, DestroyedKeyTombstone, KeyLifecycleState,
    LifecyclePolicy, NoopTelemetryObserver, TelemetryObserver,
};
pub use merkle_batch::{
    MAX_MERKLE_BATCH_ITEMS, MERKLE_BLIND_BYTES, MERKLE_DIGEST_BYTES, MerkleBatchResult,
    MerkleInclusionProof, VerifiedMerkleRoot, sign_merkle_batch, sign_merkle_batch_prepared,
    verify_merkle_batch_header, verify_merkle_item_proof,
};
pub use multi::{
    RecipientMode, open_multi_recipient, open_multi_recipient_expanded, seal_multi_recipient,
    seal_multi_recipient_prepared,
};
pub use object_api::{
    SteNonRepudiationReceipt, open_anonymous_object, open_anonymous_object_expanded,
    open_authenticated_object, open_authenticated_object_expanded,
    open_authenticated_object_expanded_with_receipt, open_authenticated_object_with_receipt,
    open_authenticated_split_custody, open_authenticated_split_custody_with_receipt,
    seal_anonymous_object, seal_authenticated_object, seal_authenticated_object_prepared,
    seal_authenticated_split_custody, verify_ste_receipt,
};
#[cfg(feature = "std")]
pub use replay::{DurableFileReplayStore, DurableReplayTx, ReplayStoreError};
pub use replay::{
    ReplayDecision, TransactionalReplayStore, compute_replay_id,
    open_authenticated_object_expanded_once, open_authenticated_object_once,
};
pub use session::{
    MAX_SESSION_KEY_PHASE_FRAMES, MIN_SESSION_KEY_PHASE_FRAMES, PendingPqRekey,
    PendingSessionInitiator, SESSION_DATA_HEADER_BYTES, SESSION_ID_BYTES, SessionChannel,
};
pub use signed::{
    sign_envelope, sign_envelope_prepared, sign_envelope_split_custody, verify_signed_envelope,
    verify_signed_envelope_fault_hardened,
};
pub use single::{
    open_envelope, open_envelope_expanded, open_envelope_expanded_serial, seal_envelope,
    seal_envelope_prepared,
};
pub use stream::{StreamOpener, StreamSealer, VerifiedStreamReceipt};
pub use wire::{
    EnvelopeType, FLAG_ATTACHED_SIG, FLAG_DETACHED_SIG, FLAG_SESSION_HANDSHAKE,
    FLAG_SESSION_HANDSHAKE_ACK, FLAG_SESSION_KEY_PHASE, FLAG_SESSION_REKEY, MAX_HEADER_EXT_BYTES,
    MAX_RECIPIENTS, MAX_STREAM_CHUNK_BYTES, ParsedHeader, TlvEntry,
};
