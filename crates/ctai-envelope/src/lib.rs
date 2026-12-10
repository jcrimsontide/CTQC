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
pub mod padme;
pub mod replay;
pub mod seekable_archive;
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
pub use atomic_stream::{
    AtomicStreamOpener, BoundedMemorySink, MAX_STAGED_MEMORY_CHUNKS, StagedSink,
};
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
    DecoyRecipientBucket, RecipientMode, open_multi_recipient, open_multi_recipient_expanded,
    seal_multi_recipient, seal_multi_recipient_prepared, seal_multi_recipient_prepared_with_decoys,
    seal_multi_recipient_with_decoys,
};
pub use object_api::{
    SteNonRepudiationReceipt, open_anonymous_object, open_anonymous_object_expanded,
    open_authenticated_object, open_authenticated_object_expanded,
    open_authenticated_object_expanded_with_receipt, open_authenticated_object_with_receipt,
    open_authenticated_split_custody, open_authenticated_split_custody_with_receipt,
    seal_anonymous_object, seal_authenticated_object, seal_authenticated_object_prepared,
    seal_authenticated_split_custody, verify_ste_receipt, verify_ste_receipt_for_recipient_digest,
};
pub use padme::{
    PADME_FRAME_MAGIC, PADME_HEADER_BYTES, PADME_MIN_FRAME_BYTES, open_padded_authenticated_object,
    open_padded_authenticated_object_expanded, padme_framed_len, padme_pad, padme_padded_len,
    padme_unpad, seal_padded_authenticated_object, seal_padded_authenticated_object_prepared,
};
#[cfg(feature = "std")]
pub use replay::{DurableFileReplayStore, DurableReplayTx, ReplayStoreError};
pub use replay::{
    ReplayDecision, TransactionalReplayStore, compute_authenticated_object_replay_id,
    compute_replay_id, open_authenticated_object_expanded_once, open_authenticated_object_once,
};
pub use seekable_archive::{
    ARCHIVE_HASH_BYTES, ARCHIVE_ID_BYTES, ARCHIVE_MANIFEST_MAC_BYTES, ARCHIVE_SALT_BYTES,
    ArchiveChunkProof, ArchiveHeader, ArchiveOutboardTree, DEFAULT_ARCHIVE_CHUNK_BYTES,
    MAX_ARCHIVE_CHUNK_BYTES, MIN_ARCHIVE_CHUNK_BYTES, SealedArchive, SeekableArchiveReader,
    seal_seekable_archive, seal_seekable_archive_prepared, verify_chunk_proof_public,
    verify_chunk_proof_with_pinned_root,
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
    EnvelopeType, FLAG_ARCHIVE_SIGNED, FLAG_ATTACHED_SIG, FLAG_DETACHED_SIG,
    FLAG_SESSION_HANDSHAKE, FLAG_SESSION_HANDSHAKE_ACK, FLAG_SESSION_KEY_PHASE, FLAG_SESSION_REKEY,
    MAX_HEADER_EXT_BYTES, MAX_RECIPIENTS, MAX_STREAM_CHUNK_BYTES, ParsedHeader, TlvEntry,
};
