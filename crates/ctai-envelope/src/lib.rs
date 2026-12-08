//! Frozen canonical `CTAI-PQ-ENV v1` wire envelope (`0x01..0x04`) and stateful streaming API.
//!
//! Strictly `#![no_std]` + `alloc` and `#![forbid(unsafe_code)]`.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod multi;
pub mod signed;
pub mod single;
pub mod stream;
pub mod wire;

use ctai_combiners::{CompositeSigSuite, HybridKemSuite};

/// Sealed supertrait combining KEM combiner and composite signature support for v0.1 envelopes.
pub trait EnvelopeSuite: HybridKemSuite + CompositeSigSuite {}

impl<T: HybridKemSuite + CompositeSigSuite> EnvelopeSuite for T {}

pub use multi::{RecipientMode, open_multi_recipient, seal_multi_recipient};
pub use signed::{sign_envelope, verify_signed_envelope};
pub use single::{open_envelope, seal_envelope};
pub use stream::{StreamOpener, StreamSealer};
pub use wire::{
    EnvelopeType, FLAG_ATTACHED_SIG, FLAG_DETACHED_SIG, MAX_HEADER_EXT_BYTES, MAX_RECIPIENTS,
    MAX_STREAM_CHUNK_BYTES, ParsedHeader, TlvEntry,
};
