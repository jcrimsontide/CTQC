//! Durable transactional replay prevention for `CTAI-PQ-ENV v1` envelopes (`0x01`–`0x04`).
//!
//! Enforces three core invariants:
//! 1. **Authenticate before claiming:** [`open_authenticated_object_once`] verifies time bounds,
//!    watermark eligibility, and full AEAD + sender signature authenticity BEFORE touching the
//!    replay store, so unauthenticated garbage can never exhaust replay storage.
//! 2. **Transactional atomicity:** replay IDs are claimed inside the caller's application
//!    transaction (`TransactionalReplayStore::claim_in_tx`). If the transaction rolls back before
//!    commit, the replay ID is never burned and legitimate retries succeed.
//! 3. **Bounded watermark compaction:** every replayable message carries a finite expiry timestamp
//!    bound into `CTAI-CTX-v1`, allowing expired entries below the monotonic watermark to be
//!    pruned safely while permanently rejecting any replay below the watermark.

use alloc::vec::Vec;

use ctai_combiners::ExpandedDecapsulationKey;
#[cfg(feature = "legacy-mceliece-hybrid-only")]
use ctai_primitives::CtaiArchiveMcElieceHybrid;
use ctai_primitives::hash::{sha3_256, sha3_512};
use ctai_primitives::{
    Cnsa2Strict, CtaiError, CtaiInteropXWing, CtaiSovereignBalanced, CtaiSovereignMaxFrodo,
    CtaiSovereignMaxHqc, CtaiSovereignStreamAegis, CtaiSovereignTurboMrae,
    CtaiSovereignTurboSwMrae, DecapsulationSeed, MinimumPolicy, Suite, SuiteId, VerifyingKey,
    ct_eq,
};
use zeroize::Zeroizing;

use crate::EnvelopeSuite;
use crate::context::{ExpectedContext, inspect_header_untrusted};
use crate::object_api::{
    SteNonRepudiationReceipt, open_authenticated_object_expanded_with_receipt,
    open_authenticated_object_with_receipt,
};
use crate::wire::{
    EnvelopeType, FLAG_DETACHED_SIG, MAX_RECIPIENTS, MAX_STREAM_CHUNK_BYTES, read_exact, read_u8,
    read_u16_be, read_u32_be, read_u64_be,
};

const REPLAY_ID_DOMAIN: &[u8] = b"CTAI-REPLAY-ID-v1";
const STE_REPLAY_ID_DOMAIN: &[u8] = b"CTAI-STE-REPLAY-ID-v1";
const MULTI_RECIP_TAG_BYTES: usize = 16;
const STREAM_ID_BYTES: usize = 16;

/// Outcome returned by [`TransactionalReplayStore::claim_in_tx`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayDecision {
    /// This replay ID has not been seen before and is now claimed in the active transaction.
    Fresh,
    /// This replay ID was already claimed by a committed or earlier in-transaction delivery.
    Duplicate,
}

const fn suite_wire_params(suite_id: SuiteId) -> (usize, usize, usize) {
    match suite_id {
        SuiteId::CtaiSovereignMaxHqc => (
            CtaiSovereignMaxHqc::AEAD_NONCE_BYTES,
            CtaiSovereignMaxHqc::WIRE_TAG_BYTES,
            CtaiSovereignMaxHqc::WRAPPED_DEK_BYTES,
        ),
        SuiteId::CtaiSovereignMaxFrodo => (
            CtaiSovereignMaxFrodo::AEAD_NONCE_BYTES,
            CtaiSovereignMaxFrodo::WIRE_TAG_BYTES,
            CtaiSovereignMaxFrodo::WRAPPED_DEK_BYTES,
        ),
        SuiteId::CtaiSovereignBalanced => (
            CtaiSovereignBalanced::AEAD_NONCE_BYTES,
            CtaiSovereignBalanced::WIRE_TAG_BYTES,
            CtaiSovereignBalanced::WRAPPED_DEK_BYTES,
        ),
        SuiteId::CtaiInteropXWing => (
            CtaiInteropXWing::AEAD_NONCE_BYTES,
            CtaiInteropXWing::WIRE_TAG_BYTES,
            CtaiInteropXWing::WRAPPED_DEK_BYTES,
        ),
        SuiteId::Cnsa2Strict => (
            Cnsa2Strict::AEAD_NONCE_BYTES,
            Cnsa2Strict::WIRE_TAG_BYTES,
            Cnsa2Strict::WRAPPED_DEK_BYTES,
        ),
        SuiteId::CtaiSovereignTurboMrae => (
            CtaiSovereignTurboMrae::AEAD_NONCE_BYTES,
            CtaiSovereignTurboMrae::WIRE_TAG_BYTES,
            CtaiSovereignTurboMrae::WRAPPED_DEK_BYTES,
        ),
        SuiteId::CtaiSovereignTurboSwMrae => (
            CtaiSovereignTurboSwMrae::AEAD_NONCE_BYTES,
            CtaiSovereignTurboSwMrae::WIRE_TAG_BYTES,
            CtaiSovereignTurboSwMrae::WRAPPED_DEK_BYTES,
        ),
        SuiteId::CtaiSovereignStreamAegis => (
            CtaiSovereignStreamAegis::AEAD_NONCE_BYTES,
            CtaiSovereignStreamAegis::WIRE_TAG_BYTES,
            CtaiSovereignStreamAegis::WRAPPED_DEK_BYTES,
        ),
        #[cfg(feature = "legacy-mceliece-hybrid-only")]
        SuiteId::CtaiArchiveMcElieceHybrid => (
            CtaiArchiveMcElieceHybrid::AEAD_NONCE_BYTES,
            CtaiArchiveMcElieceHybrid::WIRE_TAG_BYTES,
            CtaiArchiveMcElieceHybrid::WRAPPED_DEK_BYTES,
        ),
    }
}

/// Computes the deterministic 32-byte replay identifier for a canonical `CTAI-PQ-ENV v1`
/// envelope (`0x01`, `0x02`, `0x03`, or `0x04`) bound to `expected_ctx`:
///
/// `SHA3-256("CTAI-REPLAY-ID-v1" || header_prefix || ctx_canonical_hash || wire_unique_anchor)`
pub fn compute_replay_id(
    wire_envelope: &[u8],
    expected_ctx: &ExpectedContext,
) -> Result<[u8; 32], CtaiError> {
    let hint = inspect_header_untrusted(wire_envelope)?;
    let header_len = hint.header_len();
    let header_prefix = wire_envelope
        .get(..header_len)
        .ok_or(CtaiError::MalformedHeader)?;
    let mut cursor = wire_envelope
        .get(header_len..)
        .ok_or(CtaiError::MalformedHeader)?;

    let canonical_aad = expected_ctx.to_canonical_aad()?;
    let ctx_canonical_hash = sha3_256(&canonical_aad);
    let (nonce_len, tag_len, wrapped_dek_len) = suite_wire_params(hint.suite_id());

    let mut anchor = Vec::new();
    match hint.envelope_type() {
        EnvelopeType::SingleRecip => {
            let kem_ct_len_u32 = read_u32_be(&mut cursor)?;
            let kem_ct_len =
                usize::try_from(kem_ct_len_u32).map_err(|_| CtaiError::MalformedHeader)?;
            let kem_ct = read_exact(&mut cursor, kem_ct_len)?;
            let aead_nonce = read_exact(&mut cursor, nonce_len)?;
            let ct_len_u64 = read_u64_be(&mut cursor)?;
            let ct_len = usize::try_from(ct_len_u64).map_err(|_| CtaiError::MalformedHeader)?;
            let ciphertext = read_exact(&mut cursor, ct_len)?;
            let wire_tag = read_exact(&mut cursor, tag_len)?;
            if !cursor.is_empty() {
                return Err(CtaiError::MalformedHeader);
            }
            let ct_hash = sha3_256(ciphertext);
            anchor.reserve(
                4usize
                    .saturating_add(kem_ct.len())
                    .saturating_add(nonce_len)
                    .saturating_add(8)
                    .saturating_add(32)
                    .saturating_add(tag_len),
            );
            anchor.extend_from_slice(&kem_ct_len_u32.to_be_bytes());
            anchor.extend_from_slice(kem_ct);
            anchor.extend_from_slice(aead_nonce);
            anchor.extend_from_slice(&ct_len_u64.to_be_bytes());
            anchor.extend_from_slice(&ct_hash);
            anchor.extend_from_slice(wire_tag);
        }
        EnvelopeType::MultiRecip => {
            if wrapped_dek_len == 0 {
                return Err(CtaiError::PolicyViolation);
            }
            let aead_nonce = read_exact(&mut cursor, nonce_len)?;
            let recip_count_u16 = read_u16_be(&mut cursor)?;
            let recip_count = usize::from(recip_count_u16);
            if recip_count == 0 || recip_count > MAX_RECIPIENTS {
                return Err(CtaiError::MalformedHeader);
            }
            let slots_start = cursor;
            let slots_start_len = slots_start.len();
            for _ in 0..recip_count {
                let _tag = read_exact(&mut cursor, MULTI_RECIP_TAG_BYTES)?;
                let kem_ct_len = usize::try_from(read_u32_be(&mut cursor)?)
                    .map_err(|_| CtaiError::MalformedHeader)?;
                let _kem_ct = read_exact(&mut cursor, kem_ct_len)?;
                let _wrapped_dek = read_exact(&mut cursor, wrapped_dek_len)?;
            }
            let slots_len = slots_start_len
                .checked_sub(cursor.len())
                .ok_or(CtaiError::MalformedHeader)?;
            let slots_raw = slots_start
                .get(..slots_len)
                .ok_or(CtaiError::MalformedHeader)?;
            let ct_len_u64 = read_u64_be(&mut cursor)?;
            let ct_len = usize::try_from(ct_len_u64).map_err(|_| CtaiError::MalformedHeader)?;
            let ciphertext = read_exact(&mut cursor, ct_len)?;
            let wire_tag = read_exact(&mut cursor, tag_len)?;
            if !cursor.is_empty() {
                return Err(CtaiError::MalformedHeader);
            }
            let slots_hash = sha3_256(slots_raw);
            let ct_hash = sha3_256(ciphertext);
            anchor.reserve(
                nonce_len
                    .saturating_add(2)
                    .saturating_add(32)
                    .saturating_add(8)
                    .saturating_add(32)
                    .saturating_add(tag_len),
            );
            anchor.extend_from_slice(aead_nonce);
            anchor.extend_from_slice(&recip_count_u16.to_be_bytes());
            anchor.extend_from_slice(&slots_hash);
            anchor.extend_from_slice(&ct_len_u64.to_be_bytes());
            anchor.extend_from_slice(&ct_hash);
            anchor.extend_from_slice(wire_tag);
        }
        EnvelopeType::Signed => {
            let is_detached = (hint.flags() & FLAG_DETACHED_SIG) != 0;
            let payload_len_u64 = read_u64_be(&mut cursor)?;
            let payload_len =
                usize::try_from(payload_len_u64).map_err(|_| CtaiError::MalformedHeader)?;
            if is_detached && payload_len != 0 {
                return Err(CtaiError::MalformedHeader);
            }
            let payload = read_exact(&mut cursor, payload_len)?;
            let sig_len_u32 = read_u32_be(&mut cursor)?;
            let sig_len = usize::try_from(sig_len_u32).map_err(|_| CtaiError::MalformedHeader)?;
            let sig_bundle = read_exact(&mut cursor, sig_len)?;
            if !cursor.is_empty() {
                return Err(CtaiError::MalformedHeader);
            }
            let payload_hash = sha3_256(payload);
            anchor.reserve(
                8usize
                    .saturating_add(32)
                    .saturating_add(4)
                    .saturating_add(sig_bundle.len()),
            );
            anchor.extend_from_slice(&payload_len_u64.to_be_bytes());
            anchor.extend_from_slice(&payload_hash);
            anchor.extend_from_slice(&sig_len_u32.to_be_bytes());
            anchor.extend_from_slice(sig_bundle);
        }
        EnvelopeType::StreamChunk => {
            let stream_id = read_exact(&mut cursor, STREAM_ID_BYTES)?;
            let chunk_seq = read_u64_be(&mut cursor)?;
            let is_final = read_u8(&mut cursor)?;
            if is_final > 1 {
                return Err(CtaiError::MalformedHeader);
            }
            let kem_ct_opt = if chunk_seq == 0 {
                let kem_ct_len_u32 = read_u32_be(&mut cursor)?;
                let kem_ct_len =
                    usize::try_from(kem_ct_len_u32).map_err(|_| CtaiError::MalformedHeader)?;
                Some((kem_ct_len_u32, read_exact(&mut cursor, kem_ct_len)?))
            } else {
                None
            };
            let aead_nonce = read_exact(&mut cursor, nonce_len)?;
            let ct_len_u64 = read_u64_be(&mut cursor)?;
            let ct_len = usize::try_from(ct_len_u64).map_err(|_| CtaiError::MalformedHeader)?;
            if ct_len > MAX_STREAM_CHUNK_BYTES {
                return Err(CtaiError::MalformedHeader);
            }
            let ciphertext = read_exact(&mut cursor, ct_len)?;
            let wire_tag = read_exact(&mut cursor, tag_len)?;
            if !cursor.is_empty() {
                return Err(CtaiError::MalformedHeader);
            }
            let ct_hash = sha3_256(ciphertext);
            anchor.extend_from_slice(stream_id);
            anchor.extend_from_slice(&chunk_seq.to_be_bytes());
            anchor.push(is_final);
            if let Some((kem_len_u32, kem_ct)) = kem_ct_opt {
                anchor.extend_from_slice(&kem_len_u32.to_be_bytes());
                anchor.extend_from_slice(kem_ct);
            }
            anchor.extend_from_slice(aead_nonce);
            anchor.extend_from_slice(&ct_len_u64.to_be_bytes());
            anchor.extend_from_slice(&ct_hash);
            anchor.extend_from_slice(wire_tag);
        }
        EnvelopeType::SessionChannel
        | EnvelopeType::MerkleBatchSigned
        | EnvelopeType::SeekableArchive => {
            return Err(CtaiError::MalformedHeader);
        }
    }

    let total = REPLAY_ID_DOMAIN
        .len()
        .saturating_add(header_prefix.len())
        .saturating_add(ctx_canonical_hash.len())
        .saturating_add(anchor.len());
    let mut preimage = Vec::with_capacity(total);
    preimage.extend_from_slice(REPLAY_ID_DOMAIN);
    preimage.extend_from_slice(header_prefix);
    preimage.extend_from_slice(&ctx_canonical_hash);
    preimage.extend_from_slice(&anchor);
    Ok(sha3_256(&preimage))
}

/// Computes the deterministic 32-byte inner Sign-then-Encrypt (`StE`) replay identifier for an
/// opened authenticated object, invariant under outer `0x01` KEM/AEAD re-encapsulation:
///
/// `SHA3-256("CTAI-STE-REPLAY-ID-v1" || suite_id_be[2] || sender_epoch_be[4] || sender_vk_dig[64] || recip_pk_dig[64] || canonical_aad_digest[64] || sha3_256(sig_bundle)[32] || u64_be(plaintext.len()) || sha3_256(plaintext)[32])`
pub fn compute_authenticated_object_replay_id<S: EnvelopeSuite>(
    receipt: &SteNonRepudiationReceipt<S>,
    plaintext: &[u8],
    expected_ctx: &ExpectedContext,
) -> Result<[u8; 32], CtaiError> {
    if receipt.suite_id() != S::ID {
        return Err(CtaiError::PolicyViolation);
    }
    let canonical_aad = expected_ctx.to_canonical_aad()?;
    let expected_aad_dig = sha3_512(&canonical_aad);
    if !ct_eq(receipt.canonical_aad_digest(), &expected_aad_dig) {
        return Err(CtaiError::AuthenticationFailed);
    }

    let sig_hash = sha3_256(receipt.sig_bundle());
    let pt_len_u64 = u64::try_from(plaintext.len()).map_err(|_| CtaiError::MalformedHeader)?;
    let pt_hash = sha3_256(plaintext);

    let total = STE_REPLAY_ID_DOMAIN
        .len()
        .saturating_add(2 + 4 + 64 + 64 + 64 + 32 + 8 + 32);
    let mut preimage = Vec::with_capacity(total);
    preimage.extend_from_slice(STE_REPLAY_ID_DOMAIN);
    preimage.extend_from_slice(&S::ID.to_be_bytes());
    preimage.extend_from_slice(&receipt.sender_epoch().to_be_bytes());
    preimage.extend_from_slice(receipt.sender_vk_digest());
    preimage.extend_from_slice(receipt.recipient_pk_digest());
    preimage.extend_from_slice(receipt.canonical_aad_digest());
    preimage.extend_from_slice(&sig_hash);
    preimage.extend_from_slice(&pt_len_u64.to_be_bytes());
    preimage.extend_from_slice(&pt_hash);
    Ok(sha3_256(&preimage))
}

/// Transactional replay-prevention persistence contract designed to share an atomic transaction
/// boundary with the caller's application database or durable WAL.
pub trait TransactionalReplayStore {
    /// Caller-managed transaction handle that commits or rolls back atomically.
    type Tx;
    /// Storage-specific error type.
    type Error;

    /// Returns the monotonic Unix-second compaction watermark.
    ///
    /// Messages with `expires_at_unix_s < watermark_unix_s()` MUST be rejected prior to claiming
    /// because their historical replay markers may already have been compacted.
    fn watermark_unix_s(&self) -> i64;

    /// Claims `replay_id` with retention bound `expires_at_unix_s` inside `tx`.
    ///
    /// Returns [`ReplayDecision::Fresh`] if unseen or [`ReplayDecision::Duplicate`] if already
    /// claimed. Uncommitted transactions MUST NOT persist claims if rolled back.
    fn claim_in_tx(
        &self,
        tx: &mut Self::Tx,
        replay_id: &[u8; 32],
        expires_at_unix_s: i64,
    ) -> Result<ReplayDecision, Self::Error>;
}

/// Opens a sender-authenticated `0x01 = SingleRecip` object at most once inside `tx`.
///
/// Order of operations:
/// 1. Validates `expected_ctx.check_time_bounds(now_unix_s, max_clock_skew_s)`.
/// 2. Requires a finite `expires_at_unix_s >= store.watermark_unix_s()`.
/// 3. Authenticates and decrypts the envelope FIRST so unauthenticated garbage never claims
///    replay slots.
/// 4. Computes `replay_id = compute_replay_id(envelope, expected_ctx)` and claims it in `tx`.
/// 5. Returns [`CtaiError::StreamStateViolation`] on [`ReplayDecision::Duplicate`] or store error.
#[allow(clippy::too_many_arguments)]
pub fn open_authenticated_object_once<S: EnvelopeSuite, Store: TransactionalReplayStore>(
    recipient_sk: &DecapsulationSeed<S>,
    expected_sender_vk: &VerifyingKey<S>,
    envelope: &[u8],
    expected_ctx: &ExpectedContext,
    policy: &MinimumPolicy,
    store: &Store,
    tx: &mut Store::Tx,
    now_unix_s: i64,
    max_clock_skew_s: i64,
) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
    expected_ctx.check_time_bounds(now_unix_s, max_clock_skew_s)?;
    let expires_at = expected_ctx
        .expires_at_unix_s()
        .ok_or(CtaiError::PolicyViolation)?;
    if expires_at < store.watermark_unix_s() {
        return Err(CtaiError::PolicyViolation);
    }

    // Authenticate envelope FIRST so unauthenticated traffic can never burn replay entries
    let (plaintext, receipt) = open_authenticated_object_with_receipt(
        recipient_sk,
        expected_sender_vk,
        envelope,
        expected_ctx,
        policy,
    )?;

    let replay_id = compute_authenticated_object_replay_id(&receipt, &plaintext, expected_ctx)?;
    match store
        .claim_in_tx(tx, &replay_id, expires_at)
        .map_err(|_| CtaiError::StreamStateViolation)?
    {
        ReplayDecision::Fresh => Ok(plaintext),
        ReplayDecision::Duplicate => Err(CtaiError::StreamStateViolation),
    }
}

/// Pre-expanded decapsulation key variant of [`open_authenticated_object_once`].
#[allow(clippy::too_many_arguments)]
pub fn open_authenticated_object_expanded_once<
    S: EnvelopeSuite,
    Store: TransactionalReplayStore,
>(
    recipient_dk: &ExpandedDecapsulationKey<S>,
    expected_sender_vk: &VerifyingKey<S>,
    envelope: &[u8],
    expected_ctx: &ExpectedContext,
    policy: &MinimumPolicy,
    store: &Store,
    tx: &mut Store::Tx,
    now_unix_s: i64,
    max_clock_skew_s: i64,
) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
    expected_ctx.check_time_bounds(now_unix_s, max_clock_skew_s)?;
    let expires_at = expected_ctx
        .expires_at_unix_s()
        .ok_or(CtaiError::PolicyViolation)?;
    if expires_at < store.watermark_unix_s() {
        return Err(CtaiError::PolicyViolation);
    }

    let (plaintext, receipt) = open_authenticated_object_expanded_with_receipt(
        recipient_dk,
        expected_sender_vk,
        envelope,
        expected_ctx,
        policy,
    )?;

    let replay_id = compute_authenticated_object_replay_id(&receipt, &plaintext, expected_ctx)?;
    match store
        .claim_in_tx(tx, &replay_id, expires_at)
        .map_err(|_| CtaiError::StreamStateViolation)?
    {
        ReplayDecision::Fresh => Ok(plaintext),
        ReplayDecision::Duplicate => Err(CtaiError::StreamStateViolation),
    }
}

#[cfg(feature = "std")]
mod durable_file_store {
    use alloc::collections::BTreeMap;
    use alloc::string::String;
    use alloc::vec::Vec;
    use core::fmt;
    use core::sync::atomic::{AtomicU64, Ordering};
    use std::ffi::OsString;
    use std::fs::{File, OpenOptions, TryLockError};
    use std::io::{Seek, SeekFrom, Write};
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    use ctai_primitives::ct_eq;
    use ctai_primitives::hash::sha3_256;

    use super::{ReplayDecision, TransactionalReplayStore};

    const WAL_MAGIC: &[u8; 12] = b"CTAI-RPL-W3\0";
    const WAL_VERSION: u32 = 3;
    const WAL_SLOT_BYTES: usize = 128;
    const WAL_HEADER_BYTES: usize = 256;
    const WAL_RECORD_BYTES: usize = 40;
    const WAL_TX_TAG: &[u8; 4] = b"TX03";
    const WAL_COMMIT_TAG: &[u8; 4] = b"CMT3";
    const WAL_FRAME_HDR_HASH_BYTES: usize = 16;
    const WAL_CHAIN_HASH_BYTES: usize = 32;
    const WAL_FRAME_HDR_BYTES: usize = 32;
    const WAL_TX_OVERHEAD_BYTES: usize = WAL_FRAME_HDR_BYTES + WAL_CHAIN_HASH_BYTES + 4;

    const WAL_SLOT_HASH_DOMAIN: &[u8] = b"CTAI-RPL-W3-SLOT";
    const WAL_GENESIS_HASH_DOMAIN: &[u8] = b"CTAI-RPL-W3-GENESIS";
    const WAL_FRAME_HDR_HASH_DOMAIN: &[u8] = b"CTAI-RPL-W3-FHDR";
    const WAL_BATCH_HASH_DOMAIN: &[u8] = b"CTAI-RPL-W3-BATCH";

    static COMPACT_COUNTER: AtomicU64 = AtomicU64::new(1);

    /// Error returned by [`DurableFileReplayStore`] operations.
    #[derive(Debug)]
    pub enum ReplayStoreError {
        /// Underlying filesystem I/O failure.
        Io(std::io::Error),
        /// Persisted WAL header or committed history is corrupted or unsupported.
        CorruptWal,
        /// Claimed entry expired below the store's compaction watermark.
        BelowWatermark,
        /// Attempted to move the monotonic compaction watermark backwards.
        WatermarkRegression,
        /// Concurrent transaction committed the same replay ID before this transaction committed.
        Conflict,
        /// Internal store mutex was poisoned.
        LockPoisoned,
        /// Another active store instance already holds the exclusive OS lock on this WAL.
        AlreadyLocked,
        /// A prior write, fsync, or post-compaction reopen failed; reopen the store to recover.
        Poisoned,
    }

    impl fmt::Display for ReplayStoreError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::Io(err) => write!(f, "replay store I/O error: {err}"),
                Self::CorruptWal => f.write_str("corrupt replay WAL"),
                Self::BelowWatermark => f.write_str("replay expiry is below compaction watermark"),
                Self::WatermarkRegression => f.write_str("compaction watermark cannot regress"),
                Self::Conflict => f.write_str("concurrent replay ID commit conflict"),
                Self::LockPoisoned => f.write_str("replay store mutex poisoned"),
                Self::AlreadyLocked => f.write_str("replay WAL is already locked exclusively"),
                Self::Poisoned => f.write_str("replay store is poisoned after I/O failure"),
            }
        }
    }

    impl std::error::Error for ReplayStoreError {}

    impl From<std::io::Error> for ReplayStoreError {
        fn from(err: std::io::Error) -> Self {
            Self::Io(err)
        }
    }

    /// Pending write-ahead transaction handle for [`DurableFileReplayStore`].
    ///
    /// Dropping a [`DurableReplayTx`] without calling [`DurableFileReplayStore::commit_tx`] rolls
    /// back all staged claims with zero disk or in-memory side effects.
    #[derive(Debug, Default)]
    pub struct DurableReplayTx {
        pending: Vec<([u8; 32], i64)>,
    }

    impl DurableReplayTx {
        /// Returns the number of staged claims waiting to commit in this transaction.
        #[inline]
        pub fn pending_len(&self) -> usize {
            self.pending.len()
        }
    }

    #[derive(Clone, Copy)]
    struct SuperblockSlot {
        commit_epoch: u64,
        generation: u64,
        watermark_unix_s: i64,
        last_seq: u64,
        committed_offset: u64,
        tip_chain_hash: [u8; WAL_CHAIN_HASH_BYTES],
    }

    impl SuperblockSlot {
        fn genesis(watermark_unix_s: i64) -> Self {
            Self {
                commit_epoch: 0,
                generation: 1,
                watermark_unix_s,
                last_seq: 0,
                committed_offset: WAL_HEADER_BYTES as u64,
                tip_chain_hash: compute_genesis_hash(1, watermark_unix_s),
            }
        }
    }

    enum RecoveryAction {
        Clean,
        TruncateTo(u64),
        RollForward {
            slot_offset: u64,
            slot_bytes: [u8; WAL_SLOT_BYTES],
            truncate_to: Option<u64>,
        },
    }

    struct RecoveredWal {
        state: SuperblockSlot,
        entries: BTreeMap<[u8; 32], i64>,
        action: RecoveryAction,
    }

    struct StoreInner {
        watermark_unix_s: i64,
        commit_epoch: u64,
        generation: u64,
        last_seq: u64,
        committed_offset: u64,
        tip_chain_hash: [u8; WAL_CHAIN_HASH_BYTES],
        entries: BTreeMap<[u8; 32], i64>,
        wal_file: Option<File>,
        poisoned: bool,
    }

    /// Zero-dependency crash-safe WAL v3 (`CTAI-RPL-W3\0`) implementing
    /// [`TransactionalReplayStore`] with an embedded dual-slot (A/B) 128-byte SHA3-256
    /// authenticated commit superblock, hash-chained `TX03..CMT3` batches with authenticated
    /// frame headers, an exclusive lifetime OS lock on a stable sibling `.lock` file, two-phase
    /// `sync_all()` commits, fail-closed corruption detection, single-rename atomic compaction,
    /// and write poisoning.
    ///
    /// # Durability Guarantees
    /// Every commit executes a two-phase flush (`sync_all()` on the hash-chained batch followed by
    /// `sync_all()` on the alternating superblock slot). During initial WAL creation and
    /// [`Self::compact_to_watermark`], the internal `sync_parent_dir` helper executes directory
    /// `sync_all()` on Unix (`#[cfg(unix)]`); on non-Unix platforms (including Windows), no
    /// equivalent parent-directory flush is performed, so power-loss durability of newly created
    /// or renamed directory entries depends on the underlying OS and filesystem contract.
    ///
    /// # Transaction Scope
    /// [`Self::commit_tx`] atomically persists replay records only — it does **not** atomically
    /// coordinate external application database mutations. Applications requiring atomic
    /// replay-claim and business-state commits should implement [`TransactionalReplayStore`]
    /// inside their shared database transaction or use an inbox/outbox pattern.
    pub struct DurableFileReplayStore {
        path: PathBuf,
        _lock_file: File,
        inner: Mutex<StoreInner>,
    }

    fn append_u64_hex(out: &mut String, value: u64) {
        const HEX: [u8; 16] = *b"0123456789abcdef";
        let mut shift = 60u32;
        loop {
            let nibble = ((value >> shift) & 0x0F) as usize;
            if let Some(&ch) = HEX.get(nibble) {
                out.push(char::from(ch));
            }
            if shift == 0 {
                break;
            }
            shift = shift.saturating_sub(4);
        }
    }

    fn parent_dir_or_dot(path: &Path) -> &Path {
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
    }

    fn sibling_lock_path(wal_path: &Path) -> PathBuf {
        let mut name = wal_path
            .file_name()
            .map(OsString::from)
            .unwrap_or_else(|| OsString::from("replay.wal"));
        name.push(".lock");
        parent_dir_or_dot(wal_path).join(name)
    }

    fn reject_symlink_if_exists(path: &Path) -> Result<(), ReplayStoreError> {
        match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(ReplayStoreError::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "replay store path must be a regular non-symlink file",
                    )));
                }
                Ok(())
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(ReplayStoreError::Io(err)),
        }
    }

    fn open_and_lock_sibling(lock_path: &Path) -> Result<File, ReplayStoreError> {
        reject_symlink_if_exists(lock_path)?;
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let lock_file = opts.open(lock_path)?;
        if lock_file.metadata()?.file_type().is_symlink() {
            return Err(ReplayStoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "replay lock file must not be a symlink",
            )));
        }
        match lock_file.try_lock() {
            Ok(()) => Ok(lock_file),
            Err(TryLockError::WouldBlock) => Err(ReplayStoreError::AlreadyLocked),
            Err(TryLockError::Error(err)) => Err(ReplayStoreError::Io(err)),
        }
    }

    /// Flushes parent directory metadata via `sync_all()` on Unix (`#[cfg(unix)]`).
    /// On non-Unix platforms (including Windows), this is a no-op and power-loss directory-entry
    /// durability relies on the OS/filesystem contract.
    fn sync_parent_dir(path: &Path) -> Result<(), ReplayStoreError> {
        #[cfg(unix)]
        {
            let parent = parent_dir_or_dot(path);
            let dir = File::open(parent)?;
            dir.sync_all()?;
        }
        #[cfg(not(unix))]
        {
            let _ = path;
        }
        Ok(())
    }

    fn compute_genesis_hash(generation: u64, watermark_unix_s: i64) -> [u8; WAL_CHAIN_HASH_BYTES] {
        let mut preimage = Vec::with_capacity(WAL_GENESIS_HASH_DOMAIN.len().saturating_add(16));
        preimage.extend_from_slice(WAL_GENESIS_HASH_DOMAIN);
        preimage.extend_from_slice(&generation.to_be_bytes());
        preimage.extend_from_slice(&watermark_unix_s.to_be_bytes());
        sha3_256(&preimage)
    }

    fn compute_slot_hash(slot_prefix: &[u8]) -> [u8; WAL_CHAIN_HASH_BYTES] {
        let mut preimage =
            Vec::with_capacity(WAL_SLOT_HASH_DOMAIN.len().saturating_add(slot_prefix.len()));
        preimage.extend_from_slice(WAL_SLOT_HASH_DOMAIN);
        preimage.extend_from_slice(slot_prefix);
        sha3_256(&preimage)
    }

    fn encode_superblock_slot(slot: &SuperblockSlot) -> [u8; WAL_SLOT_BYTES] {
        let mut buf = [0u8; WAL_SLOT_BYTES];
        if let Some(s) = buf.get_mut(0..12) {
            s.copy_from_slice(WAL_MAGIC);
        }
        if let Some(s) = buf.get_mut(12..16) {
            s.copy_from_slice(&WAL_VERSION.to_be_bytes());
        }
        if let Some(s) = buf.get_mut(16..24) {
            s.copy_from_slice(&slot.commit_epoch.to_be_bytes());
        }
        if let Some(s) = buf.get_mut(24..32) {
            s.copy_from_slice(&slot.generation.to_be_bytes());
        }
        if let Some(s) = buf.get_mut(32..40) {
            s.copy_from_slice(&slot.watermark_unix_s.to_be_bytes());
        }
        if let Some(s) = buf.get_mut(40..48) {
            s.copy_from_slice(&slot.last_seq.to_be_bytes());
        }
        if let Some(s) = buf.get_mut(48..56) {
            s.copy_from_slice(&slot.committed_offset.to_be_bytes());
        }
        if let Some(s) = buf.get_mut(56..88) {
            s.copy_from_slice(&slot.tip_chain_hash);
        }
        // bytes 88..96 remain all-zero reserved.
        if let Some(prefix) = buf.get(0..96) {
            let hash = compute_slot_hash(prefix);
            if let Some(s) = buf.get_mut(96..128) {
                s.copy_from_slice(&hash);
            }
        }
        buf
    }

    fn parse_superblock_slot(bytes: &[u8]) -> Option<SuperblockSlot> {
        if bytes.len() != WAL_SLOT_BYTES {
            return None;
        }
        if bytes.get(0..12)? != WAL_MAGIC {
            return None;
        }
        let ver_bytes: [u8; 4] = bytes.get(12..16)?.try_into().ok()?;
        if u32::from_be_bytes(ver_bytes) != WAL_VERSION {
            return None;
        }
        if bytes.get(88..96)? != [0u8; 8] {
            return None;
        }
        let expected_hash = compute_slot_hash(bytes.get(0..96)?);
        if !ct_eq(&expected_hash, bytes.get(96..128)?) {
            return None;
        }

        let commit_epoch = u64::from_be_bytes(bytes.get(16..24)?.try_into().ok()?);
        let generation = u64::from_be_bytes(bytes.get(24..32)?.try_into().ok()?);
        let watermark_unix_s = i64::from_be_bytes(bytes.get(32..40)?.try_into().ok()?);
        let last_seq = u64::from_be_bytes(bytes.get(40..48)?.try_into().ok()?);
        let committed_offset = u64::from_be_bytes(bytes.get(48..56)?.try_into().ok()?);
        let tip_chain_hash: [u8; 32] = bytes.get(56..88)?.try_into().ok()?;

        if generation == 0 || committed_offset < WAL_HEADER_BYTES as u64 {
            return None;
        }
        if (last_seq == 0) != (committed_offset == WAL_HEADER_BYTES as u64) {
            return None;
        }
        if usize::try_from(committed_offset).is_err() {
            return None;
        }
        if last_seq == 0
            && !ct_eq(
                &tip_chain_hash,
                &compute_genesis_hash(generation, watermark_unix_s),
            )
        {
            return None;
        }

        Some(SuperblockSlot {
            commit_epoch,
            generation,
            watermark_unix_s,
            last_seq,
            committed_offset,
            tip_chain_hash,
        })
    }

    fn write_dual_superblock(
        file: &mut File,
        slot: &SuperblockSlot,
    ) -> Result<(), ReplayStoreError> {
        let encoded = encode_superblock_slot(slot);
        let mut header = [0u8; WAL_HEADER_BYTES];
        if let Some(slot_a) = header.get_mut(0..WAL_SLOT_BYTES) {
            slot_a.copy_from_slice(&encoded);
        }
        if let Some(slot_b) = header.get_mut(WAL_SLOT_BYTES..WAL_HEADER_BYTES) {
            slot_b.copy_from_slice(&encoded);
        }
        file.write_all(&header)?;
        Ok(())
    }

    fn slot_offset_for_epoch(commit_epoch: u64) -> u64 {
        if commit_epoch.is_multiple_of(2) {
            0
        } else {
            WAL_SLOT_BYTES as u64
        }
    }

    fn compute_frame_hdr_hash(
        prev_chain_hash: &[u8; WAL_CHAIN_HASH_BYTES],
        seq: u64,
        count: u32,
    ) -> [u8; WAL_FRAME_HDR_HASH_BYTES] {
        let mut preimage = Vec::with_capacity(
            WAL_FRAME_HDR_HASH_DOMAIN
                .len()
                .saturating_add(WAL_CHAIN_HASH_BYTES + 8 + 4),
        );
        preimage.extend_from_slice(WAL_FRAME_HDR_HASH_DOMAIN);
        preimage.extend_from_slice(prev_chain_hash);
        preimage.extend_from_slice(&seq.to_be_bytes());
        preimage.extend_from_slice(&count.to_be_bytes());
        let full = sha3_256(&preimage);
        let mut out = [0u8; WAL_FRAME_HDR_HASH_BYTES];
        if let Some(prefix) = full.get(..WAL_FRAME_HDR_HASH_BYTES) {
            out.copy_from_slice(prefix);
        }
        out
    }

    fn compute_batch_chain_hash(
        prev_chain_hash: &[u8; WAL_CHAIN_HASH_BYTES],
        seq: u64,
        count: u32,
        records_bytes: &[u8],
    ) -> [u8; WAL_CHAIN_HASH_BYTES] {
        let mut preimage = Vec::with_capacity(
            WAL_BATCH_HASH_DOMAIN
                .len()
                .saturating_add(WAL_CHAIN_HASH_BYTES + 8 + 4)
                .saturating_add(records_bytes.len()),
        );
        preimage.extend_from_slice(WAL_BATCH_HASH_DOMAIN);
        preimage.extend_from_slice(prev_chain_hash);
        preimage.extend_from_slice(&seq.to_be_bytes());
        preimage.extend_from_slice(&count.to_be_bytes());
        preimage.extend_from_slice(records_bytes);
        sha3_256(&preimage)
    }

    fn encode_tx_batch(
        prev_chain_hash: &[u8; WAL_CHAIN_HASH_BYTES],
        seq: u64,
        records: &[([u8; 32], i64)],
    ) -> Result<(Vec<u8>, [u8; WAL_CHAIN_HASH_BYTES]), ReplayStoreError> {
        let count_u32 = u32::try_from(records.len()).map_err(|_| ReplayStoreError::CorruptWal)?;
        if count_u32 == 0 {
            return Err(ReplayStoreError::CorruptWal);
        }
        let records_len = records
            .len()
            .checked_mul(WAL_RECORD_BYTES)
            .ok_or(ReplayStoreError::CorruptWal)?;
        let total_len = WAL_TX_OVERHEAD_BYTES
            .checked_add(records_len)
            .ok_or(ReplayStoreError::CorruptWal)?;

        let mut batch = Vec::with_capacity(total_len);
        let frame_hdr_hash = compute_frame_hdr_hash(prev_chain_hash, seq, count_u32);
        batch.extend_from_slice(WAL_TX_TAG);
        batch.extend_from_slice(&seq.to_be_bytes());
        batch.extend_from_slice(&count_u32.to_be_bytes());
        batch.extend_from_slice(&frame_hdr_hash);
        let records_start = batch.len();
        for &(ref id, expires_at) in records {
            batch.extend_from_slice(id);
            batch.extend_from_slice(&expires_at.to_be_bytes());
        }
        let records_slice = batch
            .get(records_start..)
            .ok_or(ReplayStoreError::CorruptWal)?;
        let chain_hash = compute_batch_chain_hash(prev_chain_hash, seq, count_u32, records_slice);
        batch.extend_from_slice(&chain_hash);
        batch.extend_from_slice(WAL_COMMIT_TAG);
        Ok((batch, chain_hash))
    }

    fn open_secure_create_new(path: &Path) -> Result<File, std::io::Error> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.open(path)
    }

    fn open_rw(path: &Path) -> Result<File, ReplayStoreError> {
        reject_symlink_if_exists(path)?;
        let mut opts = OpenOptions::new();
        opts.read(true).write(true);
        let file = opts.open(path)?;
        if file.metadata()?.file_type().is_symlink() {
            return Err(ReplayStoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "replay WAL file must not be a symlink",
            )));
        }
        Ok(file)
    }

    struct VerifiedFrameHeader {
        count_u32: u32,
        count: usize,
        chain_start: usize,
        commit_start: usize,
        batch_len: usize,
    }

    fn parse_verified_frame_header(
        rem: &[u8],
        prev_chain_hash: &[u8; WAL_CHAIN_HASH_BYTES],
        expected_seq: u64,
    ) -> Result<VerifiedFrameHeader, ReplayStoreError> {
        if rem.len() < WAL_FRAME_HDR_BYTES {
            return Err(ReplayStoreError::CorruptWal);
        }
        let tag = rem.get(0..4).ok_or(ReplayStoreError::CorruptWal)?;
        if tag != WAL_TX_TAG {
            return Err(ReplayStoreError::CorruptWal);
        }
        let seq_be: [u8; 8] = rem
            .get(4..12)
            .ok_or(ReplayStoreError::CorruptWal)?
            .try_into()
            .map_err(|_| ReplayStoreError::CorruptWal)?;
        let seq = u64::from_be_bytes(seq_be);
        if seq != expected_seq {
            return Err(ReplayStoreError::CorruptWal);
        }
        let count_be: [u8; 4] = rem
            .get(12..16)
            .ok_or(ReplayStoreError::CorruptWal)?
            .try_into()
            .map_err(|_| ReplayStoreError::CorruptWal)?;
        let count_u32 = u32::from_be_bytes(count_be);
        if count_u32 == 0 {
            return Err(ReplayStoreError::CorruptWal);
        }
        // Authenticate `(prev_chain_hash, seq, count)` BEFORE trusting `count` or computing `batch_len`.
        let stored_hdr_hash = rem
            .get(16..WAL_FRAME_HDR_BYTES)
            .ok_or(ReplayStoreError::CorruptWal)?;
        let expected_hdr_hash = compute_frame_hdr_hash(prev_chain_hash, seq, count_u32);
        if !ct_eq(&expected_hdr_hash, stored_hdr_hash) {
            return Err(ReplayStoreError::CorruptWal);
        }

        let count = usize::try_from(count_u32).map_err(|_| ReplayStoreError::CorruptWal)?;
        let records_len = count
            .checked_mul(WAL_RECORD_BYTES)
            .ok_or(ReplayStoreError::CorruptWal)?;
        let chain_start = WAL_FRAME_HDR_BYTES
            .checked_add(records_len)
            .ok_or(ReplayStoreError::CorruptWal)?;
        let commit_start = chain_start
            .checked_add(WAL_CHAIN_HASH_BYTES)
            .ok_or(ReplayStoreError::CorruptWal)?;
        let batch_len = commit_start
            .checked_add(WAL_COMMIT_TAG.len())
            .ok_or(ReplayStoreError::CorruptWal)?;

        Ok(VerifiedFrameHeader {
            count_u32,
            count,
            chain_start,
            commit_start,
            batch_len,
        })
    }

    fn decode_batch_records(
        records_slice: &[u8],
        count: usize,
    ) -> Result<Vec<([u8; 32], i64)>, ReplayStoreError> {
        let mut rec_cursor = records_slice;
        let mut batch_items = Vec::with_capacity(count);
        for _ in 0..count {
            if rec_cursor.len() < WAL_RECORD_BYTES {
                return Err(ReplayStoreError::CorruptWal);
            }
            let (rec, rest) = rec_cursor.split_at(WAL_RECORD_BYTES);
            rec_cursor = rest;
            let replay_id: [u8; 32] = rec
                .get(0..32)
                .ok_or(ReplayStoreError::CorruptWal)?
                .try_into()
                .map_err(|_| ReplayStoreError::CorruptWal)?;
            let exp_bytes: [u8; 8] = rec
                .get(32..40)
                .ok_or(ReplayStoreError::CorruptWal)?
                .try_into()
                .map_err(|_| ReplayStoreError::CorruptWal)?;
            batch_items.push((replay_id, i64::from_be_bytes(exp_bytes)));
        }
        if !rec_cursor.is_empty() {
            return Err(ReplayStoreError::CorruptWal);
        }
        Ok(batch_items)
    }

    type VerifiedBatch = (Vec<([u8; 32], i64)>, [u8; WAL_CHAIN_HASH_BYTES], usize);

    fn parse_complete_batch(
        rem: &[u8],
        prev_chain_hash: &[u8; WAL_CHAIN_HASH_BYTES],
        expected_seq: u64,
    ) -> Result<VerifiedBatch, ReplayStoreError> {
        let hdr = parse_verified_frame_header(rem, prev_chain_hash, expected_seq)?;
        if hdr.batch_len > rem.len() {
            return Err(ReplayStoreError::CorruptWal);
        }
        let records_slice = rem
            .get(WAL_FRAME_HDR_BYTES..hdr.chain_start)
            .ok_or(ReplayStoreError::CorruptWal)?;
        let stored_chain = rem
            .get(hdr.chain_start..hdr.commit_start)
            .ok_or(ReplayStoreError::CorruptWal)?;
        let commit_tag = rem
            .get(hdr.commit_start..hdr.batch_len)
            .ok_or(ReplayStoreError::CorruptWal)?;
        if commit_tag != WAL_COMMIT_TAG {
            return Err(ReplayStoreError::CorruptWal);
        }
        let expected_chain =
            compute_batch_chain_hash(prev_chain_hash, expected_seq, hdr.count_u32, records_slice);
        if !ct_eq(&expected_chain, stored_chain) {
            return Err(ReplayStoreError::CorruptWal);
        }
        let items = decode_batch_records(records_slice, hdr.count)?;
        Ok((items, expected_chain, hdr.batch_len))
    }

    fn parse_wal_v3(raw: &[u8]) -> Result<RecoveredWal, ReplayStoreError> {
        if raw.len() < WAL_HEADER_BYTES {
            return Err(ReplayStoreError::CorruptWal);
        }
        let slot_a_bytes = raw
            .get(0..WAL_SLOT_BYTES)
            .ok_or(ReplayStoreError::CorruptWal)?;
        let slot_b_bytes = raw
            .get(WAL_SLOT_BYTES..WAL_HEADER_BYTES)
            .ok_or(ReplayStoreError::CorruptWal)?;
        let slot_a = parse_superblock_slot(slot_a_bytes);
        let slot_b = parse_superblock_slot(slot_b_bytes);

        let (active, corrupt_slot_idx) = match (slot_a, slot_b) {
            (None, None) => return Err(ReplayStoreError::CorruptWal),
            (Some(a), Some(b)) => {
                if a.commit_epoch == b.commit_epoch {
                    if !ct_eq(slot_a_bytes, slot_b_bytes) {
                        return Err(ReplayStoreError::CorruptWal);
                    }
                    (a, None)
                } else if a.commit_epoch > b.commit_epoch {
                    if b.commit_epoch.checked_add(1) != Some(a.commit_epoch)
                        || !a.commit_epoch.is_multiple_of(2)
                        || a.generation != b.generation
                        || a.watermark_unix_s != b.watermark_unix_s
                        || b.last_seq.checked_add(1) != Some(a.last_seq)
                        || a.committed_offset <= b.committed_offset
                    {
                        return Err(ReplayStoreError::CorruptWal);
                    }
                    (a, None)
                } else {
                    if a.commit_epoch.checked_add(1) != Some(b.commit_epoch)
                        || b.commit_epoch.is_multiple_of(2)
                        || b.generation != a.generation
                        || b.watermark_unix_s != a.watermark_unix_s
                        || a.last_seq.checked_add(1) != Some(b.last_seq)
                        || b.committed_offset <= a.committed_offset
                    {
                        return Err(ReplayStoreError::CorruptWal);
                    }
                    (b, None)
                }
            }
            (Some(a), None) => (a, Some(1usize)),
            (None, Some(b)) => (b, Some(0usize)),
        };

        let committed_offset =
            usize::try_from(active.committed_offset).map_err(|_| ReplayStoreError::CorruptWal)?;
        if committed_offset < WAL_HEADER_BYTES || raw.len() < committed_offset {
            return Err(ReplayStoreError::CorruptWal);
        }

        // Strictly verify the entire committed prefix `256..active.committed_offset`.
        let mut entries = BTreeMap::new();
        let mut cur_seq: u64 = 0;
        let mut cur_chain_hash = compute_genesis_hash(active.generation, active.watermark_unix_s);
        let mut cursor = WAL_HEADER_BYTES;
        while cursor < committed_offset {
            let expected_seq = cur_seq.checked_add(1).ok_or(ReplayStoreError::CorruptWal)?;
            let rem = raw
                .get(cursor..committed_offset)
                .ok_or(ReplayStoreError::CorruptWal)?;
            let (batch_items, next_chain, batch_len) =
                parse_complete_batch(rem, &cur_chain_hash, expected_seq)?;
            for (replay_id, expires_at) in batch_items {
                entries.insert(replay_id, expires_at);
            }
            cur_seq = expected_seq;
            cur_chain_hash = next_chain;
            cursor = cursor
                .checked_add(batch_len)
                .ok_or(ReplayStoreError::CorruptWal)?;
        }
        if cur_seq != active.last_seq || !ct_eq(&cur_chain_hash, &active.tip_chain_hash) {
            return Err(ReplayStoreError::CorruptWal);
        }

        let tail = raw
            .get(committed_offset..)
            .ok_or(ReplayStoreError::CorruptWal)?;

        // Case 1: One superblock slot is damaged; permit recovery ONLY when `tail` holds a single
        // complete, cryptographically verified `TX03..CMT3` batch for `active.last_seq + 1`
        // matching a crash mid-Step-2 superblock update.
        if let Some(bad_idx) = corrupt_slot_idx {
            let new_epoch = active
                .commit_epoch
                .checked_add(1)
                .ok_or(ReplayStoreError::CorruptWal)?;
            let expected_slot_idx =
                usize::try_from(new_epoch % 2).map_err(|_| ReplayStoreError::CorruptWal)?;
            if bad_idx != expected_slot_idx || tail.is_empty() {
                return Err(ReplayStoreError::CorruptWal);
            }
            let expected_seq = active
                .last_seq
                .checked_add(1)
                .ok_or(ReplayStoreError::CorruptWal)?;
            let (batch_items, new_chain_hash, batch_len) =
                parse_complete_batch(tail, &active.tip_chain_hash, expected_seq)?;
            let after = tail.get(batch_len..).ok_or(ReplayStoreError::CorruptWal)?;
            if !after.is_empty() && !after.iter().all(|&b| b == 0) {
                return Err(ReplayStoreError::CorruptWal);
            }
            for (replay_id, expires_at) in batch_items {
                entries.insert(replay_id, expires_at);
            }
            let batch_len_u64 =
                u64::try_from(batch_len).map_err(|_| ReplayStoreError::CorruptWal)?;
            let new_committed_offset = active
                .committed_offset
                .checked_add(batch_len_u64)
                .ok_or(ReplayStoreError::CorruptWal)?;
            let new_slot = SuperblockSlot {
                commit_epoch: new_epoch,
                generation: active.generation,
                watermark_unix_s: active.watermark_unix_s,
                last_seq: expected_seq,
                committed_offset: new_committed_offset,
                tip_chain_hash: new_chain_hash,
            };
            let truncate_to = if after.is_empty() {
                None
            } else {
                Some(new_committed_offset)
            };
            return Ok(RecoveredWal {
                state: new_slot,
                entries,
                action: RecoveryAction::RollForward {
                    slot_offset: slot_offset_for_epoch(new_epoch),
                    slot_bytes: encode_superblock_slot(&new_slot),
                    truncate_to,
                },
            });
        }

        // Case 2: Both superblock slots are valid.
        if tail.is_empty() {
            return Ok(RecoveredWal {
                state: active,
                entries,
                action: RecoveryAction::Clean,
            });
        }

        if tail.iter().all(|&b| b == 0) {
            return Ok(RecoveredWal {
                state: active,
                entries,
                action: RecoveryAction::TruncateTo(active.committed_offset),
            });
        }

        let expected_seq = active
            .last_seq
            .checked_add(1)
            .ok_or(ReplayStoreError::CorruptWal)?;
        let expected_seq_be = expected_seq.to_be_bytes();

        if tail.len() < WAL_TX_TAG.len() {
            if WAL_TX_TAG.starts_with(tail) {
                return Ok(RecoveredWal {
                    state: active,
                    entries,
                    action: RecoveryAction::TruncateTo(active.committed_offset),
                });
            }
            return Err(ReplayStoreError::CorruptWal);
        }

        if tail.len() < WAL_FRAME_HDR_BYTES {
            let tag = tail.get(0..4).ok_or(ReplayStoreError::CorruptWal)?;
            if tag != WAL_TX_TAG {
                return Err(ReplayStoreError::CorruptWal);
            }
            let seq_end = tail.len().min(12);
            let seq_prefix_len = seq_end.saturating_sub(4);
            if tail.get(4..seq_end) != expected_seq_be.get(..seq_prefix_len) {
                return Err(ReplayStoreError::CorruptWal);
            }
            return Ok(RecoveredWal {
                state: active,
                entries,
                action: RecoveryAction::TruncateTo(active.committed_offset),
            });
        }

        // `tail.len() >= 32`: MUST authenticate `frame_hdr_hash` BEFORE trusting `count` or `batch_len`.
        let hdr = parse_verified_frame_header(tail, &active.tip_chain_hash, expected_seq)?;
        if tail.len() < hdr.batch_len {
            // Genuine torn uncommitted append strictly beyond verified `committed_offset`.
            return Ok(RecoveredWal {
                state: active,
                entries,
                action: RecoveryAction::TruncateTo(active.committed_offset),
            });
        }

        if tail
            .get(hdr.commit_start..)
            .is_some_and(|s| s.iter().all(|&b| b == 0))
        {
            return Ok(RecoveredWal {
                state: active,
                entries,
                action: RecoveryAction::TruncateTo(active.committed_offset),
            });
        }

        // Check for a complete, verified uncommitted batch (crash between Step 1 and Step 2).
        let commit_tag = tail
            .get(hdr.commit_start..hdr.batch_len)
            .ok_or(ReplayStoreError::CorruptWal)?;
        let records_slice = tail
            .get(WAL_FRAME_HDR_BYTES..hdr.chain_start)
            .ok_or(ReplayStoreError::CorruptWal)?;
        let stored_chain = tail
            .get(hdr.chain_start..hdr.commit_start)
            .ok_or(ReplayStoreError::CorruptWal)?;
        let expected_chain = compute_batch_chain_hash(
            &active.tip_chain_hash,
            expected_seq,
            hdr.count_u32,
            records_slice,
        );
        let after = tail
            .get(hdr.batch_len..)
            .ok_or(ReplayStoreError::CorruptWal)?;
        if commit_tag == WAL_COMMIT_TAG
            && ct_eq(&expected_chain, stored_chain)
            && (after.is_empty() || after.iter().all(|&b| b == 0))
        {
            let batch_items = decode_batch_records(records_slice, hdr.count)?;
            for (replay_id, expires_at) in batch_items {
                entries.insert(replay_id, expires_at);
            }
            let new_epoch = active
                .commit_epoch
                .checked_add(1)
                .ok_or(ReplayStoreError::CorruptWal)?;
            let batch_len_u64 =
                u64::try_from(hdr.batch_len).map_err(|_| ReplayStoreError::CorruptWal)?;
            let new_committed_offset = active
                .committed_offset
                .checked_add(batch_len_u64)
                .ok_or(ReplayStoreError::CorruptWal)?;
            let new_slot = SuperblockSlot {
                commit_epoch: new_epoch,
                generation: active.generation,
                watermark_unix_s: active.watermark_unix_s,
                last_seq: expected_seq,
                committed_offset: new_committed_offset,
                tip_chain_hash: expected_chain,
            };
            let truncate_to = if after.is_empty() {
                None
            } else {
                Some(new_committed_offset)
            };
            return Ok(RecoveredWal {
                state: new_slot,
                entries,
                action: RecoveryAction::RollForward {
                    slot_offset: slot_offset_for_epoch(new_epoch),
                    slot_bytes: encode_superblock_slot(&new_slot),
                    truncate_to,
                },
            });
        }

        Err(ReplayStoreError::CorruptWal)
    }

    impl DurableFileReplayStore {
        /// Opens an existing replay WAL v3 (`CTAI-RPL-W3\0`) at `path` or initializes a new
        /// durable WAL v3 file with `watermark_unix_s = 0` and dual A/B genesis superblocks.
        ///
        /// Acquires an exclusive OS lock on the stable sibling `<path>.lock` file for the entire
        /// lifetime of the store, verifies the dual-slot authenticated superblock and the complete
        /// hash-chained committed prefix `256..committed_offset`, cleanly truncates only verified
        /// uncommitted torn/zero tails strictly beyond `committed_offset` (or rolls forward a
        /// complete verified Step-1 batch on Step-2 crash), and fails closed with
        /// [`ReplayStoreError::CorruptWal`] WITHOUT modifying the file on any superblock,
        /// framing, sequence, truncation, or chain-hash integrity failure.
        ///
        /// Note: initial creation calls `sync_parent_dir`, which syncs parent directory metadata
        /// on Unix (`#[cfg(unix)]`); on non-Unix platforms (including Windows), directory-entry
        /// power-loss durability depends on the OS/filesystem contract.
        pub fn open(path: impl AsRef<Path>) -> Result<Self, ReplayStoreError> {
            let path = path.as_ref().to_path_buf();
            let lock_path = sibling_lock_path(&path);
            let lock_file = open_and_lock_sibling(&lock_path)?;

            reject_symlink_if_exists(&path)?;
            if !path.exists() {
                let mut file = open_secure_create_new(&path)?;
                let genesis = SuperblockSlot::genesis(0);
                write_dual_superblock(&mut file, &genesis)?;
                file.sync_all()?;
                drop(file);
                sync_parent_dir(&path)?;
            }

            let raw = std::fs::read(&path)?;
            let recovered = parse_wal_v3(&raw)?;
            let mut wal_file = open_rw(&path)?;
            match recovered.action {
                RecoveryAction::Clean => {}
                RecoveryAction::TruncateTo(trunc_len) => {
                    wal_file.set_len(trunc_len)?;
                    wal_file.sync_all()?;
                }
                RecoveryAction::RollForward {
                    slot_offset,
                    slot_bytes,
                    truncate_to,
                } => {
                    wal_file.seek(SeekFrom::Start(slot_offset))?;
                    wal_file.write_all(&slot_bytes)?;
                    wal_file.sync_all()?;
                    if let Some(trunc_len) = truncate_to {
                        wal_file.set_len(trunc_len)?;
                        wal_file.sync_all()?;
                    }
                }
            }

            let st = recovered.state;
            Ok(Self {
                path,
                _lock_file: lock_file,
                inner: Mutex::new(StoreInner {
                    watermark_unix_s: st.watermark_unix_s,
                    commit_epoch: st.commit_epoch,
                    generation: st.generation,
                    last_seq: st.last_seq,
                    committed_offset: st.committed_offset,
                    tip_chain_hash: st.tip_chain_hash,
                    entries: recovered.entries,
                    wal_file: Some(wal_file),
                    poisoned: false,
                }),
            })
        }

        /// Starts a new rollback-safe transaction.
        #[inline]
        pub fn begin_tx(&self) -> DurableReplayTx {
            DurableReplayTx::default()
        }

        /// Atomically verifies uniqueness, writes all staged claims as a hash-chained
        /// `TX03..CMT3` WAL batch at `committed_offset` (`sync_all()`), advances the alternating
        /// 128-byte superblock slot (`sync_all()`), and commits the claims into the active replay
        /// index.
        ///
        /// # Transaction Scope
        /// This commits replay claims to the WAL only; it does **not** atomically coordinate
        /// external application database writes. Callers requiring atomic replay + business-state
        /// commits should implement [`TransactionalReplayStore`] inside their shared database
        /// transaction or use an inbox/outbox pattern.
        pub fn commit_tx(&self, tx: DurableReplayTx) -> Result<(), ReplayStoreError> {
            if tx.pending.is_empty() {
                return Ok(());
            }

            let mut guard = self
                .inner
                .lock()
                .map_err(|_| ReplayStoreError::LockPoisoned)?;
            if guard.poisoned {
                return Err(ReplayStoreError::Poisoned);
            }

            for &(ref id, expires_at) in &tx.pending {
                if expires_at < guard.watermark_unix_s {
                    return Err(ReplayStoreError::BelowWatermark);
                }
                if guard.entries.contains_key(id) {
                    return Err(ReplayStoreError::Conflict);
                }
            }

            let next_epoch = guard
                .commit_epoch
                .checked_add(1)
                .ok_or(ReplayStoreError::CorruptWal)?;
            let next_seq = guard
                .last_seq
                .checked_add(1)
                .ok_or(ReplayStoreError::CorruptWal)?;
            let (batch_buf, next_chain_hash) =
                encode_tx_batch(&guard.tip_chain_hash, next_seq, &tx.pending)?;
            let batch_len_u64 =
                u64::try_from(batch_buf.len()).map_err(|_| ReplayStoreError::CorruptWal)?;
            let next_committed_offset = guard
                .committed_offset
                .checked_add(batch_len_u64)
                .ok_or(ReplayStoreError::CorruptWal)?;
            let next_slot = SuperblockSlot {
                commit_epoch: next_epoch,
                generation: guard.generation,
                watermark_unix_s: guard.watermark_unix_s,
                last_seq: next_seq,
                committed_offset: next_committed_offset,
                tip_chain_hash: next_chain_hash,
            };
            let next_slot_bytes = encode_superblock_slot(&next_slot);
            let inactive_slot_offset = slot_offset_for_epoch(next_epoch);
            let write_offset = guard.committed_offset;

            if guard.wal_file.is_none() {
                guard.wal_file = Some(open_rw(&self.path)?);
            }
            if let Some(ref mut file) = guard.wal_file {
                let step1 = file
                    .seek(SeekFrom::Start(write_offset))
                    .and_then(|_| file.write_all(&batch_buf))
                    .and_then(|()| file.sync_all());
                if let Err(err) = step1 {
                    guard.poisoned = true;
                    return Err(ReplayStoreError::Io(err));
                }
                let step2 = file
                    .seek(SeekFrom::Start(inactive_slot_offset))
                    .and_then(|_| file.write_all(&next_slot_bytes))
                    .and_then(|()| file.sync_all());
                if let Err(err) = step2 {
                    guard.poisoned = true;
                    return Err(ReplayStoreError::Io(err));
                }
            } else {
                guard.poisoned = true;
                return Err(ReplayStoreError::Poisoned);
            }

            guard.commit_epoch = next_epoch;
            guard.last_seq = next_seq;
            guard.committed_offset = next_committed_offset;
            guard.tip_chain_hash = next_chain_hash;
            for (id, expires_at) in tx.pending {
                guard.entries.insert(id, expires_at);
            }
            Ok(())
        }

        /// Compacts the WAL atomically via a short sibling temp file initialized with dual A/B
        /// superblocks (`commit_epoch + 1`, `generation + 1`) and a single retained `TX03..CMT3`
        /// batch (if non-empty), `sync_all()`, single-rename replacement, and `sync_parent_dir`,
        /// advancing the monotonic watermark to `new_watermark_unix_s` and pruning all entries
        /// strictly older than `new_watermark_unix_s`.
        ///
        /// Note: `sync_parent_dir` performs directory `sync_all()` on Unix (`#[cfg(unix)]`); on
        /// non-Unix platforms (including Windows), no equivalent parent-directory flush is
        /// executed so rename durability across power loss depends on the OS/filesystem contract.
        pub fn compact_to_watermark(
            &self,
            new_watermark_unix_s: i64,
        ) -> Result<usize, ReplayStoreError> {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| ReplayStoreError::LockPoisoned)?;
            if guard.poisoned {
                return Err(ReplayStoreError::Poisoned);
            }

            if new_watermark_unix_s < guard.watermark_unix_s {
                return Err(ReplayStoreError::WatermarkRegression);
            }

            let new_epoch = guard
                .commit_epoch
                .checked_add(1)
                .ok_or(ReplayStoreError::CorruptWal)?;
            let new_generation = guard
                .generation
                .checked_add(1)
                .ok_or(ReplayStoreError::CorruptWal)?;

            let before_count = guard.entries.len();
            let mut retained = BTreeMap::new();
            let mut retained_records = Vec::new();
            for (&id, &exp) in &guard.entries {
                if exp >= new_watermark_unix_s {
                    retained.insert(id, exp);
                    retained_records.push((id, exp));
                }
            }
            let pruned = before_count.saturating_sub(retained.len());

            let genesis_hash = compute_genesis_hash(new_generation, new_watermark_unix_s);
            let (new_last_seq, new_committed_offset, new_tip_chain_hash, batch_opt) =
                if retained_records.is_empty() {
                    (0u64, WAL_HEADER_BYTES as u64, genesis_hash, None)
                } else {
                    let (batch, chain_hash) = encode_tx_batch(&genesis_hash, 1, &retained_records)?;
                    let batch_len_u64 =
                        u64::try_from(batch.len()).map_err(|_| ReplayStoreError::CorruptWal)?;
                    let end_offset = (WAL_HEADER_BYTES as u64)
                        .checked_add(batch_len_u64)
                        .ok_or(ReplayStoreError::CorruptWal)?;
                    (1u64, end_offset, chain_hash, Some(batch))
                };

            let compacted_slot = SuperblockSlot {
                commit_epoch: new_epoch,
                generation: new_generation,
                watermark_unix_s: new_watermark_unix_s,
                last_seq: new_last_seq,
                committed_offset: new_committed_offset,
                tip_chain_hash: new_tip_chain_hash,
            };

            let parent = parent_dir_or_dot(&self.path);
            let seq = COMPACT_COUNTER.fetch_add(1, Ordering::Relaxed);
            let mut tmp_name = String::from(".ctw-");
            append_u64_hex(&mut tmp_name, u64::from(std::process::id()));
            tmp_name.push('-');
            append_u64_hex(&mut tmp_name, seq);
            tmp_name.push_str(".tmp");
            let tmp_path = parent.join(tmp_name);

            let write_result: Result<(), ReplayStoreError> = (|| {
                let mut tmp_file = open_secure_create_new(&tmp_path)?;
                write_dual_superblock(&mut tmp_file, &compacted_slot)?;
                if let Some(ref batch) = batch_opt {
                    tmp_file.write_all(batch)?;
                }
                tmp_file.sync_all()?;
                Ok(())
            })();

            if let Err(err) = write_result {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(err);
            }

            // Close the active WAL handle before atomic replacement (required on Windows).
            guard.wal_file = None;
            if let Err(err) = std::fs::rename(&tmp_path, &self.path) {
                let _ = std::fs::remove_file(&tmp_path);
                match open_rw(&self.path) {
                    Ok(file) => guard.wal_file = Some(file),
                    Err(_) => guard.poisoned = true,
                }
                return Err(ReplayStoreError::Io(err));
            }

            if let Err(err) = sync_parent_dir(&self.path) {
                guard.poisoned = true;
                return Err(err);
            }

            match open_rw(&self.path) {
                Ok(file) => guard.wal_file = Some(file),
                Err(err) => {
                    guard.poisoned = true;
                    return Err(err);
                }
            }
            guard.watermark_unix_s = new_watermark_unix_s;
            guard.commit_epoch = new_epoch;
            guard.generation = new_generation;
            guard.last_seq = new_last_seq;
            guard.committed_offset = new_committed_offset;
            guard.tip_chain_hash = new_tip_chain_hash;
            guard.entries = retained;
            Ok(pruned)
        }

        /// Returns the number of committed replay IDs currently retained in the store.
        pub fn entry_count(&self) -> Result<usize, ReplayStoreError> {
            let guard = self
                .inner
                .lock()
                .map_err(|_| ReplayStoreError::LockPoisoned)?;
            if guard.poisoned {
                return Err(ReplayStoreError::Poisoned);
            }
            Ok(guard.entries.len())
        }

        /// Returns the filesystem path of the backing WAL file.
        #[inline]
        pub fn path(&self) -> &Path {
            &self.path
        }
    }

    impl TransactionalReplayStore for DurableFileReplayStore {
        type Tx = DurableReplayTx;
        type Error = ReplayStoreError;

        fn watermark_unix_s(&self) -> i64 {
            match self.inner.lock() {
                Ok(guard) if !guard.poisoned => guard.watermark_unix_s,
                _ => i64::MAX,
            }
        }

        fn claim_in_tx(
            &self,
            tx: &mut Self::Tx,
            replay_id: &[u8; 32],
            expires_at_unix_s: i64,
        ) -> Result<ReplayDecision, Self::Error> {
            let guard = self
                .inner
                .lock()
                .map_err(|_| ReplayStoreError::LockPoisoned)?;
            if guard.poisoned {
                return Err(ReplayStoreError::Poisoned);
            }

            if expires_at_unix_s < guard.watermark_unix_s {
                return Err(ReplayStoreError::BelowWatermark);
            }

            if guard.entries.contains_key(replay_id)
                || tx.pending.iter().any(|(id, _)| id == replay_id)
            {
                return Ok(ReplayDecision::Duplicate);
            }

            tx.pending.push((*replay_id, expires_at_unix_s));
            Ok(ReplayDecision::Fresh)
        }
    }

    #[cfg(test)]
    mod miri_pure_wal_tests {
        use super::*;

        #[test]
        fn wal_v3_pure_in_memory_parse_recovery_and_fail_closed() -> Result<(), ReplayStoreError> {
            let gen_hash = compute_genesis_hash(1, 100);
            let slot0 = SuperblockSlot {
                commit_epoch: 0,
                generation: 1,
                watermark_unix_s: 100,
                last_seq: 0,
                committed_offset: WAL_HEADER_BYTES as u64,
                tip_chain_hash: gen_hash,
            };
            let s0_bytes = encode_superblock_slot(&slot0);

            // 1. Valid empty dual-slot WAL image.
            let mut img = Vec::with_capacity(512);
            img.extend_from_slice(&s0_bytes);
            img.extend_from_slice(&s0_bytes);
            let rec0 = parse_wal_v3(&img)?;
            assert!(rec0.entries.is_empty());
            assert!(matches!(rec0.action, RecoveryAction::Clean));

            // 2. Append committed batch #1 (updates slot B -> epoch 1) and uncommitted complete batch #2.
            let id1 = [0x11u8; 32];
            let id2 = [0x22u8; 32];
            let (b1, h1) = encode_tx_batch(&gen_hash, 1, &[(id1, 1_000)])?;
            let (b2, _h2) = encode_tx_batch(&h1, 2, &[(id2, 2_000)])?;
            let slot1 = SuperblockSlot {
                commit_epoch: 1,
                generation: 1,
                watermark_unix_s: 100,
                last_seq: 1,
                committed_offset: (WAL_HEADER_BYTES + b1.len()) as u64,
                tip_chain_hash: h1,
            };
            let s1_bytes = encode_superblock_slot(&slot1);
            if let Some(slot_b) = img.get_mut(WAL_SLOT_BYTES..WAL_HEADER_BYTES) {
                slot_b.copy_from_slice(&s1_bytes);
            }
            img.extend_from_slice(&b1);

            // 2a. Valid committed batch #1 + truncated incomplete tail -> recovers batch #1, schedules tail truncation.
            let mut with_partial_tail = img.clone();
            with_partial_tail.extend_from_slice(b2.get(..12).ok_or(ReplayStoreError::CorruptWal)?);
            let rec_tail = parse_wal_v3(&with_partial_tail)?;
            assert_eq!(rec_tail.entries.len(), 1);
            assert_eq!(rec_tail.entries.get(&id1), Some(&1_000));
            assert!(matches!(
                rec_tail.action,
                RecoveryAction::TruncateTo(off) if off == (WAL_HEADER_BYTES + b1.len()) as u64
            ));

            // 2b. Complete committed-on-disk batch #2 with lagged superblock -> rolls forward cleanly.
            let mut with_complete_b2 = img.clone();
            with_complete_b2.extend_from_slice(&b2);
            let rec_b2 = parse_wal_v3(&with_complete_b2)?;
            assert_eq!(rec_b2.entries.len(), 2);
            assert_eq!(rec_b2.entries.get(&id2), Some(&2_000));
            assert!(matches!(rec_b2.action, RecoveryAction::RollForward { .. }));

            // 3. Corrupted byte inside committed prefix -> MUST fail closed.
            let mut corrupt_committed = img.clone();
            if let Some(byte) = corrupt_committed.get_mut(WAL_HEADER_BYTES + 20) {
                *byte ^= 0xFF;
            }
            assert!(matches!(
                parse_wal_v3(&corrupt_committed),
                Err(ReplayStoreError::CorruptWal)
            ));

            // 4a. Single torn superblock slot with NO matching Step-2 batch in tail -> MUST fail closed.
            let mut torn_slot_a_no_tail = img.clone();
            if let Some(byte) = torn_slot_a_no_tail.get_mut(10) {
                *byte ^= 0xAA;
            }
            assert!(matches!(
                parse_wal_v3(&torn_slot_a_no_tail),
                Err(ReplayStoreError::CorruptWal)
            ));

            // 4b. Single torn superblock slot WITH complete verified Step-2 batch #2 -> rolls forward.
            let mut torn_slot_a_with_b2 = torn_slot_a_no_tail.clone();
            torn_slot_a_with_b2.extend_from_slice(&b2);
            let rec_torn = parse_wal_v3(&torn_slot_a_with_b2)?;
            assert_eq!(rec_torn.entries.len(), 2);
            assert_eq!(rec_torn.entries.get(&id2), Some(&2_000));
            assert!(matches!(
                rec_torn.action,
                RecoveryAction::RollForward { .. }
            ));

            // 5. Both superblock slots corrupted -> MUST fail closed.
            let mut both_torn = torn_slot_a_with_b2;
            if let Some(byte) = both_torn.get_mut(WAL_SLOT_BYTES + 10) {
                *byte ^= 0x55;
            }
            assert!(matches!(
                parse_wal_v3(&both_torn),
                Err(ReplayStoreError::CorruptWal)
            ));
            Ok(())
        }
    }
}

#[cfg(feature = "std")]
pub use durable_file_store::{DurableFileReplayStore, DurableReplayTx, ReplayStoreError};

#[cfg(test)]
mod tests {
    #[cfg(feature = "std")]
    use alloc::format;

    #[cfg(feature = "std")]
    use ctai_aead::AeadSession;
    use ctai_combiners::keygen_from_seed;
    #[cfg(feature = "std")]
    use ctai_combiners::{encapsulate, sig_keygen_from_seed};
    #[cfg(feature = "std")]
    use ctai_primitives::drbg::CtaiRng;
    use ctai_primitives::drbg::{CtaiDrbg, EntropySource};
    use ctai_primitives::{CtaiInteropXWing, SigningSeed};

    use super::*;
    use crate::context::RequiredContextSchema;
    #[cfg(feature = "std")]
    use crate::object_api::open_authenticated_object_with_receipt;
    use crate::object_api::seal_authenticated_object;
    #[cfg(feature = "std")]
    use crate::wire::{
        FLAG_ATTACHED_SIG, append_ste_msg_and_sig, derive_root_aead_material, write_header,
    };

    struct TestEntropy(u8);
    impl EntropySource for TestEntropy {
        fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), CtaiError> {
            for b in dest.iter_mut() {
                *b = self.0;
                self.0 = self.0.wrapping_add(29).wrapping_add(1);
            }
            Ok(())
        }
    }

    #[test]
    fn compute_replay_id_binds_ciphertext_bytes() -> Result<(), CtaiError> {
        let mut rng = CtaiDrbg::new_from_entropy(TestEntropy(1))?;
        let policy = MinimumPolicy::production_v1_compact(1);
        let recip_sk = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x11u8; 64], 1);
        let recip_ek = keygen_from_seed(&recip_sk)?;
        let sender_sk = SigningSeed::<CtaiInteropXWing>::from_seed([0x22u8; 64], 1);

        let schema = RequiredContextSchema::new(1, &["purpose"], false);
        let ctx = ExpectedContext::builder(&schema)
            .set("purpose", b"ct-binding-test")
            .expires_at_unix_s(10_000)
            .build()?;

        let env = seal_authenticated_object(
            &mut rng,
            &recip_ek,
            &sender_sk,
            b"sensitive-payload-1234",
            &ctx,
            &policy,
        )?;
        let id1 = compute_replay_id(&env, &ctx)?;

        // Flip one byte inside the ciphertext body (just before the trailing WIRE_TAG_BYTES).
        let mut mutated = env.clone();
        let ct_byte_idx = mutated
            .len()
            .checked_sub(CtaiInteropXWing::WIRE_TAG_BYTES + 1)
            .ok_or(CtaiError::MalformedHeader)?;
        let slot = mutated
            .get_mut(ct_byte_idx)
            .ok_or(CtaiError::MalformedHeader)?;
        *slot ^= 0x01;
        let id2 = compute_replay_id(&mutated, &ctx)?;
        assert_ne!(id1, id2);
        Ok(())
    }

    #[cfg(feature = "std")]
    #[test]
    fn open_authenticated_object_once_rejects_reencapsulated_inner_ste() -> Result<(), CtaiError> {
        let mut rng = CtaiDrbg::new_from_entropy(TestEntropy(2))?;
        let policy = MinimumPolicy::production_v1_compact(1);
        let recip_sk = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x31u8; 64], 1);
        let recip_ek = keygen_from_seed(&recip_sk)?;
        let sender_sk = SigningSeed::<CtaiInteropXWing>::from_seed([0x32u8; 64], 1);
        let sender_vk = sig_keygen_from_seed(&sender_sk)?;

        let schema = RequiredContextSchema::new(1, &["purpose"], false);
        let ctx = ExpectedContext::builder(&schema)
            .set("purpose", b"reencap-replay-test")
            .expires_at_unix_s(20_000)
            .build()?;
        let aad = ctx.to_canonical_aad()?;

        let env_original = seal_authenticated_object(
            &mut rng,
            &recip_ek,
            &sender_sk,
            b"transfer-1000-usd",
            &ctx,
            &policy,
        )?;
        let (pt, receipt) = open_authenticated_object_with_receipt(
            &recip_sk,
            &sender_vk,
            &env_original,
            &ctx,
            &policy,
        )?;

        // Re-encapsulate the exact same inner (plaintext, sig_bundle) inside a fresh outer 0x01 envelope.
        let mut inner = Vec::new();
        append_ste_msg_and_sig(&mut inner, &pt, receipt.sig_bundle())?;
        let (kem_ct, ss) = encapsulate(&recip_ek, &mut rng)?;
        let (k_root, _) =
            derive_root_aead_material(&ss, EnvelopeType::SingleRecip, &recip_ek, &kem_ct)?;
        let mut nonce = [0u8; CtaiInteropXWing::AEAD_NONCE_BYTES];
        rng.fill_bytes(&mut nonce)?;

        let mut env_reencap = Vec::new();
        write_header(
            &mut env_reencap,
            EnvelopeType::SingleRecip,
            CtaiInteropXWing::ID,
            recip_ek.key_epoch(),
            FLAG_ATTACHED_SIG,
            &[],
        )?;
        let kem_ct_len = u32::try_from(kem_ct.len()).map_err(|_| CtaiError::MalformedHeader)?;
        let inner_len = u64::try_from(inner.len()).map_err(|_| CtaiError::MalformedHeader)?;
        env_reencap.extend_from_slice(&kem_ct_len.to_be_bytes());
        env_reencap.extend_from_slice(&kem_ct);
        env_reencap.extend_from_slice(&nonce);
        env_reencap.extend_from_slice(&inner_len.to_be_bytes());
        let aead = AeadSession::<CtaiInteropXWing>::new(&k_root)?;
        let mut ct_and_tag = Vec::new();
        aead.seal_detached_canonical(&nonce, &env_reencap, &aad, &inner, &mut ct_and_tag)?;
        env_reencap.extend_from_slice(&ct_and_tag);

        let wal_path =
            std::env::temp_dir().join(format!("ctai-replay-reencap-{}.wal", std::process::id()));
        let lock_path = wal_path.with_extension("wal.lock");
        let _ = std::fs::remove_file(&wal_path);
        let _ = std::fs::remove_file(&lock_path);

        {
            let store = DurableFileReplayStore::open(&wal_path)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            let mut tx1 = store.begin_tx();
            let opened1 = open_authenticated_object_once(
                &recip_sk,
                &sender_vk,
                &env_original,
                &ctx,
                &policy,
                &store,
                &mut tx1,
                10_000,
                30,
            )?;
            assert_eq!(opened1.as_slice(), b"transfer-1000-usd");
            store
                .commit_tx(tx1)
                .map_err(|_| CtaiError::StreamStateViolation)?;

            // Re-encapsulated outer envelope carrying identical inner StE MUST be rejected as duplicate!
            let mut tx2 = store.begin_tx();
            let dup = open_authenticated_object_once(
                &recip_sk,
                &sender_vk,
                &env_reencap,
                &ctx,
                &policy,
                &store,
                &mut tx2,
                10_001,
                30,
            );
            assert_eq!(dup, Err(CtaiError::StreamStateViolation));
        }

        let _ = std::fs::remove_file(&wal_path);
        let _ = std::fs::remove_file(&lock_path);
        Ok(())
    }

    #[cfg(feature = "std")]
    #[test]
    fn durable_wal_rejects_double_open_and_recovers_torn_and_zero_tails() -> Result<(), CtaiError> {
        use std::io::Write;

        let wal_path =
            std::env::temp_dir().join(format!("ctai-replay-crash-{}.wal", std::process::id()));
        let lock_path = wal_path.with_extension("wal.lock");
        let _ = std::fs::remove_file(&wal_path);
        let _ = std::fs::remove_file(&lock_path);

        let id1 = [0xA1u8; 32];
        {
            let store = DurableFileReplayStore::open(&wal_path)
                .map_err(|_| CtaiError::StreamStateViolation)?;

            // Concurrent double-open on the same WAL MUST fail with AlreadyLocked!
            assert!(matches!(
                DurableFileReplayStore::open(&wal_path),
                Err(ReplayStoreError::AlreadyLocked)
            ));

            let mut tx = store.begin_tx();
            let dec = store
                .claim_in_tx(&mut tx, &id1, 5_000)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            assert_eq!(dec, ReplayDecision::Fresh);
            store
                .commit_tx(tx)
                .map_err(|_| CtaiError::StreamStateViolation)?;
        }

        // 1. Append zero-filled power-loss tail (80 zero bytes) -> MUST recover cleanly with 1 entry!
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&wal_path)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            f.write_all(&[0u8; 80])
                .map_err(|_| CtaiError::StreamStateViolation)?;
            f.sync_all().map_err(|_| CtaiError::StreamStateViolation)?;
        }
        {
            let store = DurableFileReplayStore::open(&wal_path)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            assert_eq!(
                store
                    .entry_count()
                    .map_err(|_| CtaiError::StreamStateViolation)?,
                1
            );
            let mut tx = store.begin_tx();
            assert_eq!(
                store
                    .claim_in_tx(&mut tx, &[0u8; 32], 5_000)
                    .map_err(|_| CtaiError::StreamStateViolation)?,
                ReplayDecision::Fresh
            );
        }

        // 2. Append torn partial TX03 prefix (10 bytes: "TX03" + first 6 bytes of seq=2 BE) ->
        // MUST truncate cleanly on reopen with 1 entry!
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&wal_path)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            let mut partial = Vec::new();
            partial.extend_from_slice(b"TX03");
            let seq2_be = 2u64.to_be_bytes();
            if let Some(prefix) = seq2_be.get(..6) {
                partial.extend_from_slice(prefix);
            }
            f.write_all(&partial)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            f.sync_all().map_err(|_| CtaiError::StreamStateViolation)?;
        }
        {
            let store = DurableFileReplayStore::open(&wal_path)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            assert_eq!(
                store
                    .entry_count()
                    .map_err(|_| CtaiError::StreamStateViolation)?,
                1
            );
            let mut tx = store.begin_tx();
            assert_eq!(
                store
                    .claim_in_tx(&mut tx, &id1, 5_000)
                    .map_err(|_| CtaiError::StreamStateViolation)?,
                ReplayDecision::Duplicate
            );
        }

        // 3. Commit id2 and compact to watermark 8_000 -> prunes id1 and persists id2.
        let id2 = [0xC3u8; 32];
        {
            let store = DurableFileReplayStore::open(&wal_path)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            assert_eq!(
                store
                    .entry_count()
                    .map_err(|_| CtaiError::StreamStateViolation)?,
                1
            );
            let mut tx = store.begin_tx();
            assert_eq!(
                store
                    .claim_in_tx(&mut tx, &id2, 12_000)
                    .map_err(|_| CtaiError::StreamStateViolation)?,
                ReplayDecision::Fresh
            );
            store
                .commit_tx(tx)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            let pruned = store
                .compact_to_watermark(8_000)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            assert_eq!(pruned, 1);
        }

        // 4. Reopen after compaction: watermark and retained id2 persist!
        {
            let store = DurableFileReplayStore::open(&wal_path)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            assert_eq!(store.watermark_unix_s(), 8_000);
            assert_eq!(
                store
                    .entry_count()
                    .map_err(|_| CtaiError::StreamStateViolation)?,
                1
            );
            let mut tx = store.begin_tx();
            assert_eq!(
                store
                    .claim_in_tx(&mut tx, &id2, 12_000)
                    .map_err(|_| CtaiError::StreamStateViolation)?,
                ReplayDecision::Duplicate
            );
        }

        let _ = std::fs::remove_file(&wal_path);
        let _ = std::fs::remove_file(&lock_path);
        Ok(())
    }

    #[cfg(feature = "std")]
    fn test_compute_frame_hdr_hash(prev_chain_hash: &[u8; 32], seq: u64, count: u32) -> [u8; 16] {
        let mut preimage = Vec::with_capacity(16 + 32 + 8 + 4);
        preimage.extend_from_slice(b"CTAI-RPL-W3-FHDR");
        preimage.extend_from_slice(prev_chain_hash);
        preimage.extend_from_slice(&seq.to_be_bytes());
        preimage.extend_from_slice(&count.to_be_bytes());
        let full = sha3_256(&preimage);
        let mut out = [0u8; 16];
        if let Some(p) = full.get(..16) {
            out.copy_from_slice(p);
        }
        out
    }

    #[cfg(feature = "std")]
    #[test]
    fn durable_wal_fails_closed_on_corrupted_committed_history_without_modifying_file()
    -> Result<(), CtaiError> {
        let wal_path =
            std::env::temp_dir().join(format!("ctai-replay-corrupt-{}.wal", std::process::id()));
        let lock_path = wal_path.with_extension("wal.lock");
        let _ = std::fs::remove_file(&wal_path);
        let _ = std::fs::remove_file(&lock_path);

        let id1 = [0x11u8; 32];
        let id2 = [0x22u8; 32];
        {
            let store = DurableFileReplayStore::open(&wal_path)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            let mut tx1 = store.begin_tx();
            assert_eq!(
                store
                    .claim_in_tx(&mut tx1, &id1, 10_000)
                    .map_err(|_| CtaiError::StreamStateViolation)?,
                ReplayDecision::Fresh
            );
            store
                .commit_tx(tx1)
                .map_err(|_| CtaiError::StreamStateViolation)?;

            let mut tx2 = store.begin_tx();
            assert_eq!(
                store
                    .claim_in_tx(&mut tx2, &id2, 11_000)
                    .map_err(|_| CtaiError::StreamStateViolation)?,
                ReplayDecision::Fresh
            );
            store
                .commit_tx(tx2)
                .map_err(|_| CtaiError::StreamStateViolation)?;
        }

        let orig_bytes = std::fs::read(&wal_path).map_err(|_| CtaiError::StreamStateViolation)?;
        // WAL v3 layout: 256B dual superblock + 108B batch #1 + 108B batch #2 = 472B.
        assert_eq!(orig_bytes.len(), 256 + 108 + 108);
        assert_eq!(orig_bytes.get(0..12), Some(b"CTAI-RPL-W3\0".as_slice()));
        assert_eq!(orig_bytes.get(128..140), Some(b"CTAI-RPL-W3\0".as_slice()));

        let assert_corrupt_unmodified = |mutated: &[u8]| -> Result<(), CtaiError> {
            std::fs::write(&wal_path, mutated).map_err(|_| CtaiError::StreamStateViolation)?;
            assert!(matches!(
                DurableFileReplayStore::open(&wal_path),
                Err(ReplayStoreError::CorruptWal)
            ));
            let on_disk = std::fs::read(&wal_path).map_err(|_| CtaiError::StreamStateViolation)?;
            assert_eq!(on_disk, mutated);
            Ok(())
        };

        // Case A: 1-bit flip in the 32-byte chain_hash of the final CMT3-marked batch
        let mut flipped_tail_csum = orig_bytes.clone();
        let csum_idx = flipped_tail_csum
            .len()
            .checked_sub(5)
            .ok_or(CtaiError::MalformedHeader)?;
        if let Some(b) = flipped_tail_csum.get_mut(csum_idx) {
            *b ^= 0x01;
        }
        assert_corrupt_unmodified(&flipped_tail_csum)?;

        // Case B: 1-bit flip in the 32-byte chain_hash of committed batch #1 (offset 328..360)
        let mut flipped_first_csum = orig_bytes.clone();
        if let Some(b) = flipped_first_csum.get_mut(328) {
            *b ^= 0x80;
        }
        assert_corrupt_unmodified(&flipped_first_csum)?;

        // Case C: Non-zero invalid commit marker on a complete batch (`CMT3` -> `CMT2`)
        let mut bad_commit_tag = orig_bytes.clone();
        if let Some(last) = bad_commit_tag.last_mut() {
            *last ^= 0x01;
        }
        assert_corrupt_unmodified(&bad_commit_tag)?;

        // Case D: Non-zero invalid framing bytes appended after valid history
        let mut non_zero_garbage = orig_bytes.clone();
        non_zero_garbage.extend_from_slice(b"BAD_FRAMING_BYTES");
        assert_corrupt_unmodified(&non_zero_garbage)?;

        // Case E: Bit-flip in `watermark_unix_s` (single slot: Slot B at 128 + 32 = 160,
        // and both slots: Slot A at 32 & Slot B at 160)
        let mut flipped_wm_slot_b = orig_bytes.clone();
        if let Some(b) = flipped_wm_slot_b.get_mut(128 + 39) {
            *b ^= 0x01;
        }
        assert_corrupt_unmodified(&flipped_wm_slot_b)?;

        let mut flipped_wm_both = flipped_wm_slot_b;
        if let Some(b) = flipped_wm_both.get_mut(39) {
            *b ^= 0x01;
        }
        assert_corrupt_unmodified(&flipped_wm_both)?;

        // Case F: Bit-flip in `count` of committed batch #1 (offset 256 + 12 = 268) making
        // `batch_len > rem.len()` (exact external-review finding: MUST NOT truncate history!)
        let mut flipped_count_b1 = orig_bytes.clone();
        if let Some(b) = flipped_count_b1.get_mut(268) {
            *b ^= 0x01; // bumps count from 1 to 16_777_217 >> file length
        }
        assert_corrupt_unmodified(&flipped_count_b1)?;

        // Case G: File truncated shorter than `committed_offset`
        let truncated_short = orig_bytes
            .get(..orig_bytes.len().saturating_sub(10))
            .ok_or(CtaiError::MalformedHeader)?
            .to_vec();
        assert_corrupt_unmodified(&truncated_short)?;

        // Case H: Committed batch #2 zero-overwritten (offset 364..472)
        let mut zeroed_batch_2 = orig_bytes.clone();
        if let Some(slice) = zeroed_batch_2.get_mut(364..472) {
            slice.fill(0);
        }
        assert_corrupt_unmodified(&zeroed_batch_2)?;

        // Case I: Corrupted `frame_hdr_hash` (offset 272) or `seq` (offset 267) in batch #1
        let mut bad_fhdr_b1 = orig_bytes.clone();
        if let Some(b) = bad_fhdr_b1.get_mut(272) {
            *b ^= 0x40;
        }
        assert_corrupt_unmodified(&bad_fhdr_b1)?;

        let mut bad_seq_b1 = orig_bytes.clone();
        if let Some(b) = bad_seq_b1.get_mut(267) {
            *b ^= 0x02;
        }
        assert_corrupt_unmodified(&bad_seq_b1)?;

        // Case J: Corrupted non-torn `TX03` frame appended after `committed_offset`
        // (J1: wrong `seq`, J2: right `seq=3` & `count=1` but wrong `frame_hdr_hash`)
        let mut bad_tail_seq = orig_bytes.clone();
        bad_tail_seq.extend_from_slice(b"TX03");
        bad_tail_seq.extend_from_slice(&99u64.to_be_bytes());
        bad_tail_seq.extend_from_slice(&1u32.to_be_bytes());
        bad_tail_seq.extend_from_slice(&[0xAAu8; 16]);
        assert_corrupt_unmodified(&bad_tail_seq)?;

        let mut bad_tail_fhdr = orig_bytes.clone();
        bad_tail_fhdr.extend_from_slice(b"TX03");
        bad_tail_fhdr.extend_from_slice(&3u64.to_be_bytes());
        bad_tail_fhdr.extend_from_slice(&1u32.to_be_bytes());
        bad_tail_fhdr.extend_from_slice(&[0xBBu8; 16]);
        assert_corrupt_unmodified(&bad_tail_fhdr)?;

        // Case K: Both superblock slots corrupted
        let mut both_slots_corrupt = orig_bytes.clone();
        if let Some(b) = both_slots_corrupt.get_mut(100) {
            *b ^= 0xFF;
        }
        if let Some(b) = both_slots_corrupt.get_mut(228) {
            *b ^= 0xFF;
        }
        assert_corrupt_unmodified(&both_slots_corrupt)?;

        // Case L: File shorter than 256-byte dual superblock
        let tiny = orig_bytes
            .get(..128)
            .ok_or(CtaiError::MalformedHeader)?
            .to_vec();
        assert_corrupt_unmodified(&tiny)?;

        // Case M: After compaction (both slots hold identical epoch & non-zero watermark),
        // a 1-bit flip in `watermark_unix_s` in Slot A alone, Slot B alone, or both slots
        // MUST fail closed with `CorruptWal` without modifying the file.
        std::fs::write(&wal_path, &orig_bytes).map_err(|_| CtaiError::StreamStateViolation)?;
        {
            let store = DurableFileReplayStore::open(&wal_path)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            let pruned = store
                .compact_to_watermark(10_500)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            assert_eq!(pruned, 1);
        }
        let compacted_bytes =
            std::fs::read(&wal_path).map_err(|_| CtaiError::StreamStateViolation)?;

        let mut wm_flip_a = compacted_bytes.clone();
        if let Some(b) = wm_flip_a.get_mut(39) {
            *b ^= 0x01;
        }
        assert_corrupt_unmodified(&wm_flip_a)?;

        let mut wm_flip_b = compacted_bytes.clone();
        if let Some(b) = wm_flip_b.get_mut(128 + 39) {
            *b ^= 0x01;
        }
        assert_corrupt_unmodified(&wm_flip_b)?;

        let mut wm_flip_ab = wm_flip_a;
        if let Some(b) = wm_flip_ab.get_mut(128 + 39) {
            *b ^= 0x01;
        }
        assert_corrupt_unmodified(&wm_flip_ab)?;

        let _ = std::fs::remove_file(&wal_path);
        let _ = std::fs::remove_file(&lock_path);
        Ok(())
    }

    #[cfg(feature = "std")]
    #[test]
    fn durable_wal_truncates_incomplete_final_batch_and_zero_tail_recovering_prior_commits()
    -> Result<(), CtaiError> {
        use std::io::Write;

        let wal_path =
            std::env::temp_dir().join(format!("ctai-replay-trunc-{}.wal", std::process::id()));
        let lock_path = wal_path.with_extension("wal.lock");
        let _ = std::fs::remove_file(&wal_path);
        let _ = std::fs::remove_file(&lock_path);

        let id1 = [0x41u8; 32];
        let id2 = [0x42u8; 32];
        {
            let store = DurableFileReplayStore::open(&wal_path)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            let mut tx1 = store.begin_tx();
            assert_eq!(
                store
                    .claim_in_tx(&mut tx1, &id1, 15_000)
                    .map_err(|_| CtaiError::StreamStateViolation)?,
                ReplayDecision::Fresh
            );
            store
                .commit_tx(tx1)
                .map_err(|_| CtaiError::StreamStateViolation)?;

            let mut tx2 = store.begin_tx();
            assert_eq!(
                store
                    .claim_in_tx(&mut tx2, &id2, 16_000)
                    .map_err(|_| CtaiError::StreamStateViolation)?,
                ReplayDecision::Fresh
            );
            store
                .commit_tx(tx2)
                .map_err(|_| CtaiError::StreamStateViolation)?;
        }

        let committed_bytes =
            std::fs::read(&wal_path).map_err(|_| CtaiError::StreamStateViolation)?;
        let committed_len = committed_bytes.len() as u64;
        // After 2 commits: commit_epoch=2 is in Slot A (0..128), tip_chain_hash at 56..88.
        let tip_chain_hash: [u8; 32] = committed_bytes
            .get(56..88)
            .ok_or(CtaiError::MalformedHeader)?
            .try_into()
            .map_err(|_| CtaiError::MalformedHeader)?;

        // 1. Trailing all-zero power-loss tail -> cleanly truncated back to committed_len
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&wal_path)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            f.write_all(&[0u8; 96])
                .map_err(|_| CtaiError::StreamStateViolation)?;
            f.sync_all().map_err(|_| CtaiError::StreamStateViolation)?;
        }
        {
            let store = DurableFileReplayStore::open(&wal_path)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            assert_eq!(
                store
                    .entry_count()
                    .map_err(|_| CtaiError::StreamStateViolation)?,
                2
            );
            let mut tx = store.begin_tx();
            assert_eq!(
                store
                    .claim_in_tx(&mut tx, &id1, 15_000)
                    .map_err(|_| CtaiError::StreamStateViolation)?,
                ReplayDecision::Duplicate
            );
            assert_eq!(
                store
                    .claim_in_tx(&mut tx, &id2, 16_000)
                    .map_err(|_| CtaiError::StreamStateViolation)?,
                ReplayDecision::Duplicate
            );
        }
        assert_eq!(
            std::fs::metadata(&wal_path)
                .map_err(|_| CtaiError::StreamStateViolation)?
                .len(),
            committed_len
        );

        // 2. Torn partial `TX03` frame >=32B with valid `frame_hdr_hash` for seq=3 -> cleanly truncated
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&wal_path)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            let mut partial = Vec::new();
            partial.extend_from_slice(b"TX03");
            partial.extend_from_slice(&3u64.to_be_bytes());
            partial.extend_from_slice(&1u32.to_be_bytes());
            let fhdr = test_compute_frame_hdr_hash(&tip_chain_hash, 3, 1);
            partial.extend_from_slice(&fhdr);
            partial.extend_from_slice(&[0x77u8; 20]); // shorter than 40B record + 32B chain + 4B CMT3
            f.write_all(&partial)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            f.sync_all().map_err(|_| CtaiError::StreamStateViolation)?;
        }
        {
            let store = DurableFileReplayStore::open(&wal_path)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            assert_eq!(
                store
                    .entry_count()
                    .map_err(|_| CtaiError::StreamStateViolation)?,
                2
            );
            let mut tx = store.begin_tx();
            assert_eq!(
                store
                    .claim_in_tx(&mut tx, &id1, 15_000)
                    .map_err(|_| CtaiError::StreamStateViolation)?,
                ReplayDecision::Duplicate
            );
            assert_eq!(
                store
                    .claim_in_tx(&mut tx, &id2, 16_000)
                    .map_err(|_| CtaiError::StreamStateViolation)?,
                ReplayDecision::Duplicate
            );
        }
        assert_eq!(
            std::fs::metadata(&wal_path)
                .map_err(|_| CtaiError::StreamStateViolation)?
                .len(),
            committed_len
        );

        // 3. Torn 10-byte prefix (`TX03` + first 6 bytes of seq=3 BE) -> cleanly truncated
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&wal_path)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            let mut partial_10 = Vec::new();
            partial_10.extend_from_slice(b"TX03");
            let seq3_be = 3u64.to_be_bytes();
            if let Some(p) = seq3_be.get(..6) {
                partial_10.extend_from_slice(p);
            }
            f.write_all(&partial_10)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            f.sync_all().map_err(|_| CtaiError::StreamStateViolation)?;
        }
        {
            let store = DurableFileReplayStore::open(&wal_path)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            assert_eq!(
                store
                    .entry_count()
                    .map_err(|_| CtaiError::StreamStateViolation)?,
                2
            );
        }
        assert_eq!(
            std::fs::metadata(&wal_path)
                .map_err(|_| CtaiError::StreamStateViolation)?
                .len(),
            committed_len
        );

        // 4. Partial 2-byte `TX03` tag prefix at EOF -> cleanly truncated back to committed_len
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&wal_path)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            f.write_all(b"TX")
                .map_err(|_| CtaiError::StreamStateViolation)?;
            f.sync_all().map_err(|_| CtaiError::StreamStateViolation)?;
        }
        {
            let store = DurableFileReplayStore::open(&wal_path)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            assert_eq!(
                store
                    .entry_count()
                    .map_err(|_| CtaiError::StreamStateViolation)?,
                2
            );
        }
        assert_eq!(
            std::fs::metadata(&wal_path)
                .map_err(|_| CtaiError::StreamStateViolation)?
                .len(),
            committed_len
        );

        let _ = std::fs::remove_file(&wal_path);
        let _ = std::fs::remove_file(&lock_path);
        Ok(())
    }

    #[cfg(feature = "std")]
    #[test]
    fn durable_wal_recovers_step2_torn_superblock_write_without_discarding_batch()
    -> Result<(), CtaiError> {
        let wal_path =
            std::env::temp_dir().join(format!("ctai-replay-step2-{}.wal", std::process::id()));
        let lock_path = wal_path.with_extension("wal.lock");
        let _ = std::fs::remove_file(&wal_path);
        let _ = std::fs::remove_file(&lock_path);

        let id1 = [0x51u8; 32];
        let id2 = [0x52u8; 32];
        let id3 = [0x53u8; 32];
        {
            let store = DurableFileReplayStore::open(&wal_path)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            let mut tx1 = store.begin_tx();
            let _ = store
                .claim_in_tx(&mut tx1, &id1, 20_000)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            store
                .commit_tx(tx1)
                .map_err(|_| CtaiError::StreamStateViolation)?;

            let mut tx2 = store.begin_tx();
            let _ = store
                .claim_in_tx(&mut tx2, &id2, 21_000)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            store
                .commit_tx(tx2)
                .map_err(|_| CtaiError::StreamStateViolation)?;
        }

        // After commit #2:
        // - Slot A (0..128) holds epoch 2 (last_seq=2, committed_offset=472)
        // - Slot B (128..256) holds epoch 1 (last_seq=1, committed_offset=364)
        // Simulate a Step-2 crash mid-superblock-write for commit #2 by corrupting Slot A
        // (the newer slot) and appending trailing zeros after batch #2.
        let mut torn_step2 =
            std::fs::read(&wal_path).map_err(|_| CtaiError::StreamStateViolation)?;
        if let Some(slot_a_mid) = torn_step2.get_mut(40..100) {
            slot_a_mid.fill(0xDE);
        }
        torn_step2.extend_from_slice(&[0u8; 64]);
        std::fs::write(&wal_path, &torn_step2).map_err(|_| CtaiError::StreamStateViolation)?;

        // Reopen MUST roll forward batch #2, repair Slot A, truncate trailing zeros, and retain id1 + id2!
        {
            let store = DurableFileReplayStore::open(&wal_path)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            assert_eq!(
                store
                    .entry_count()
                    .map_err(|_| CtaiError::StreamStateViolation)?,
                2
            );
            let mut tx = store.begin_tx();
            assert_eq!(
                store
                    .claim_in_tx(&mut tx, &id1, 20_000)
                    .map_err(|_| CtaiError::StreamStateViolation)?,
                ReplayDecision::Duplicate
            );
            assert_eq!(
                store
                    .claim_in_tx(&mut tx, &id2, 21_000)
                    .map_err(|_| CtaiError::StreamStateViolation)?,
                ReplayDecision::Duplicate
            );
            // Subsequent commit #3 must succeed on the repaired WAL (writing epoch 3 into Slot B).
            assert_eq!(
                store
                    .claim_in_tx(&mut tx, &id3, 22_000)
                    .map_err(|_| CtaiError::StreamStateViolation)?,
                ReplayDecision::Fresh
            );
            store
                .commit_tx(tx)
                .map_err(|_| CtaiError::StreamStateViolation)?;
        }

        // Clean reopen after repair + commit #3 verifies all 3 entries and exact length (256 + 3*108).
        {
            let store = DurableFileReplayStore::open(&wal_path)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            assert_eq!(
                store
                    .entry_count()
                    .map_err(|_| CtaiError::StreamStateViolation)?,
                3
            );
            let final_len = std::fs::metadata(&wal_path)
                .map_err(|_| CtaiError::StreamStateViolation)?
                .len();
            assert_eq!(final_len, 256 + 3 * 108);
        }

        // Also test Step-1-done / Step-2-not-started crash: revert Slot B to epoch 1 while keeping
        // batch #3 intact (Wait: epoch 2 is in Slot A, epoch 3 is in Slot B; replace Slot B with
        // epoch 1 saved earlier so both slots are valid at (A=2, B=1) and batch #3 is in tail!).
        // Even simpler: start fresh, save file after commit #1, commit #2, restore Slot A from pre-commit-#2!
        let wal_step1 =
            std::env::temp_dir().join(format!("ctai-replay-step1-{}.wal", std::process::id()));
        let lock_step1 = wal_step1.with_extension("wal.lock");
        let _ = std::fs::remove_file(&wal_step1);
        let _ = std::fs::remove_file(&lock_step1);
        let slot_a_epoch0: [u8; 128];
        {
            let store = DurableFileReplayStore::open(&wal_step1)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            let mut tx1 = store.begin_tx();
            let _ = store
                .claim_in_tx(&mut tx1, &id1, 20_000)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            store
                .commit_tx(tx1)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            let after_c1 =
                std::fs::read(&wal_step1).map_err(|_| CtaiError::StreamStateViolation)?;
            slot_a_epoch0 = after_c1
                .get(0..128)
                .ok_or(CtaiError::MalformedHeader)?
                .try_into()
                .map_err(|_| CtaiError::MalformedHeader)?;

            let mut tx2 = store.begin_tx();
            let _ = store
                .claim_in_tx(&mut tx2, &id2, 21_000)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            store
                .commit_tx(tx2)
                .map_err(|_| CtaiError::StreamStateViolation)?;
        }
        // Restore Slot A to epoch 0 while leaving Slot B=epoch 1 and batch #2 completely written on disk.
        let mut step1_only =
            std::fs::read(&wal_step1).map_err(|_| CtaiError::StreamStateViolation)?;
        if let Some(slot_a) = step1_only.get_mut(0..128) {
            slot_a.copy_from_slice(&slot_a_epoch0);
        }
        std::fs::write(&wal_step1, &step1_only).map_err(|_| CtaiError::StreamStateViolation)?;
        {
            let store = DurableFileReplayStore::open(&wal_step1)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            assert_eq!(
                store
                    .entry_count()
                    .map_err(|_| CtaiError::StreamStateViolation)?,
                2
            );
            let mut tx = store.begin_tx();
            assert_eq!(
                store
                    .claim_in_tx(&mut tx, &id2, 21_000)
                    .map_err(|_| CtaiError::StreamStateViolation)?,
                ReplayDecision::Duplicate
            );
        }

        // Also test full-prune compaction (last_seq == 0, committed_offset == 256) + subsequent commit.
        {
            let store = DurableFileReplayStore::open(&wal_step1)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            let pruned = store
                .compact_to_watermark(30_000)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            assert_eq!(pruned, 2);
            assert_eq!(
                store
                    .entry_count()
                    .map_err(|_| CtaiError::StreamStateViolation)?,
                0
            );
            let compacted_len = std::fs::metadata(&wal_step1)
                .map_err(|_| CtaiError::StreamStateViolation)?
                .len();
            assert_eq!(compacted_len, 256);

            let mut tx = store.begin_tx();
            assert_eq!(
                store
                    .claim_in_tx(&mut tx, &id3, 40_000)
                    .map_err(|_| CtaiError::StreamStateViolation)?,
                ReplayDecision::Fresh
            );
            store
                .commit_tx(tx)
                .map_err(|_| CtaiError::StreamStateViolation)?;
        }
        {
            let store = DurableFileReplayStore::open(&wal_step1)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            assert_eq!(store.watermark_unix_s(), 30_000);
            assert_eq!(
                store
                    .entry_count()
                    .map_err(|_| CtaiError::StreamStateViolation)?,
                1
            );
        }

        let _ = std::fs::remove_file(&wal_path);
        let _ = std::fs::remove_file(&lock_path);
        let _ = std::fs::remove_file(&wal_step1);
        let _ = std::fs::remove_file(&lock_step1);
        Ok(())
    }
}
