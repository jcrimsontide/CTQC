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
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    use ctai_primitives::ct_eq;
    use ctai_primitives::hash::sha3_256;

    use super::{ReplayDecision, TransactionalReplayStore};

    const WAL_MAGIC: &[u8; 12] = b"CTAI-RPL-W2\0";
    const WAL_VERSION: u32 = 2;
    const WAL_HEADER_BYTES: usize = 24;
    const WAL_RECORD_BYTES: usize = 40;
    const WAL_TX_TAG: &[u8; 4] = b"TX02";
    const WAL_COMMIT_TAG: &[u8; 4] = b"CMT2";
    const WAL_TX_HASH_DOMAIN: &[u8] = b"CTAI-WAL-TX-v2";
    const WAL_TX_CHECKSUM_BYTES: usize = 16;
    const WAL_TX_OVERHEAD_BYTES: usize = 4 + 4 + WAL_TX_CHECKSUM_BYTES + 4;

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

    struct StoreInner {
        watermark_unix_s: i64,
        entries: BTreeMap<[u8; 32], i64>,
        wal_file: Option<File>,
        poisoned: bool,
    }

    /// Zero-dependency crash-safe checksummed WAL v2 (`CTAI-RPL-W2`, `TX02..CMT2` framed batches)
    /// implementing [`TransactionalReplayStore`] with an exclusive lifetime OS lock on a stable
    /// sibling `.lock` file, durable `sync_all()` + parent directory sync, clean torn/zero-tail
    /// recovery, atomic compaction, and fail-closed write poisoning.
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

    fn write_wal_header(file: &mut File, watermark_unix_s: i64) -> Result<(), ReplayStoreError> {
        let mut header = [0u8; WAL_HEADER_BYTES];
        if let Some(slot) = header.get_mut(0..12) {
            slot.copy_from_slice(WAL_MAGIC);
        }
        if let Some(slot) = header.get_mut(12..16) {
            slot.copy_from_slice(&WAL_VERSION.to_be_bytes());
        }
        if let Some(slot) = header.get_mut(16..24) {
            slot.copy_from_slice(&watermark_unix_s.to_be_bytes());
        }
        file.write_all(&header)?;
        Ok(())
    }

    fn compute_tx_checksum(
        count_be: &[u8; 4],
        records_bytes: &[u8],
    ) -> [u8; WAL_TX_CHECKSUM_BYTES] {
        let mut preimage = Vec::with_capacity(
            WAL_TX_HASH_DOMAIN
                .len()
                .saturating_add(4)
                .saturating_add(records_bytes.len()),
        );
        preimage.extend_from_slice(WAL_TX_HASH_DOMAIN);
        preimage.extend_from_slice(count_be);
        preimage.extend_from_slice(records_bytes);
        let full = sha3_256(&preimage);
        let mut out = [0u8; WAL_TX_CHECKSUM_BYTES];
        if let Some(prefix) = full.get(..WAL_TX_CHECKSUM_BYTES) {
            out.copy_from_slice(prefix);
        }
        out
    }

    fn encode_tx_batch(records: &[([u8; 32], i64)]) -> Result<Vec<u8>, ReplayStoreError> {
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
        let count_be = count_u32.to_be_bytes();
        batch.extend_from_slice(WAL_TX_TAG);
        batch.extend_from_slice(&count_be);
        let records_start = batch.len();
        for &(ref id, expires_at) in records {
            batch.extend_from_slice(id);
            batch.extend_from_slice(&expires_at.to_be_bytes());
        }
        let records_slice = batch
            .get(records_start..)
            .ok_or(ReplayStoreError::CorruptWal)?;
        let csum = compute_tx_checksum(&count_be, records_slice);
        batch.extend_from_slice(&csum);
        batch.extend_from_slice(WAL_COMMIT_TAG);
        Ok(batch)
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

    fn open_append(path: &Path) -> Result<File, ReplayStoreError> {
        reject_symlink_if_exists(path)?;
        let mut opts = OpenOptions::new();
        opts.append(true).write(true);
        let file = opts.open(path)?;
        if file.metadata()?.file_type().is_symlink() {
            return Err(ReplayStoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "replay WAL file must not be a symlink",
            )));
        }
        Ok(file)
    }

    type ParsedWal = (i64, BTreeMap<[u8; 32], i64>, usize);

    fn parse_wal_bytes(bytes: &[u8]) -> Result<ParsedWal, ReplayStoreError> {
        if bytes.len() < WAL_HEADER_BYTES {
            return Err(ReplayStoreError::CorruptWal);
        }
        let hdr = bytes
            .get(..WAL_HEADER_BYTES)
            .ok_or(ReplayStoreError::CorruptWal)?;
        let magic = hdr.get(0..12).ok_or(ReplayStoreError::CorruptWal)?;
        if magic != WAL_MAGIC {
            return Err(ReplayStoreError::CorruptWal);
        }
        let ver_bytes: [u8; 4] = hdr
            .get(12..16)
            .ok_or(ReplayStoreError::CorruptWal)?
            .try_into()
            .map_err(|_| ReplayStoreError::CorruptWal)?;
        if u32::from_be_bytes(ver_bytes) != WAL_VERSION {
            return Err(ReplayStoreError::CorruptWal);
        }
        let wm_bytes: [u8; 8] = hdr
            .get(16..24)
            .ok_or(ReplayStoreError::CorruptWal)?
            .try_into()
            .map_err(|_| ReplayStoreError::CorruptWal)?;
        let watermark = i64::from_be_bytes(wm_bytes);

        let mut entries = BTreeMap::new();
        let mut valid_end = WAL_HEADER_BYTES;

        while let Some(rem) = bytes.get(valid_end..) {
            if rem.is_empty() {
                break;
            }
            // Trailing all-zero power-loss tail (unallocated zero-filled blocks at EOF):
            // truncate safely to the last committed batch boundary.
            if rem.iter().all(|&b| b == 0) {
                break;
            }
            // Short torn prefix of `TX02` right at EOF (1..3 bytes).
            if rem.len() < WAL_TX_TAG.len() {
                if WAL_TX_TAG.starts_with(rem) {
                    break;
                }
                return Err(ReplayStoreError::CorruptWal);
            }
            let tag = rem.get(0..4).ok_or(ReplayStoreError::CorruptWal)?;
            if tag != WAL_TX_TAG {
                // Non-zero invalid framing at a batch boundary indicates corrupted history:
                // fail closed without modifying the WAL file.
                return Err(ReplayStoreError::CorruptWal);
            }
            // Torn `TX02` header cut off before the 4-byte record count completes at EOF.
            if rem.len() < 8 {
                break;
            }
            let count_be: [u8; 4] = rem
                .get(4..8)
                .ok_or(ReplayStoreError::CorruptWal)?
                .try_into()
                .map_err(|_| ReplayStoreError::CorruptWal)?;
            let count = usize::try_from(u32::from_be_bytes(count_be))
                .map_err(|_| ReplayStoreError::CorruptWal)?;
            if count == 0 {
                return Err(ReplayStoreError::CorruptWal);
            }
            let records_len = count
                .checked_mul(WAL_RECORD_BYTES)
                .ok_or(ReplayStoreError::CorruptWal)?;
            let csum_start = 8usize
                .checked_add(records_len)
                .ok_or(ReplayStoreError::CorruptWal)?;
            let commit_start = csum_start
                .checked_add(WAL_TX_CHECKSUM_BYTES)
                .ok_or(ReplayStoreError::CorruptWal)?;
            let batch_len = commit_start
                .checked_add(4)
                .ok_or(ReplayStoreError::CorruptWal)?;
            if batch_len > rem.len() {
                // Incomplete final `TX02` batch cut off shorter than its declared length at EOF:
                // truncate safely back to `valid_end`.
                break;
            }

            let records_slice = rem.get(8..csum_start).ok_or(ReplayStoreError::CorruptWal)?;
            let stored_csum = rem
                .get(csum_start..commit_start)
                .ok_or(ReplayStoreError::CorruptWal)?;
            let commit_tag = rem
                .get(commit_start..batch_len)
                .ok_or(ReplayStoreError::CorruptWal)?;
            if commit_tag != WAL_COMMIT_TAG {
                // Permit only an uncommitted zero-filled preallocated tail at EOF; any non-zero
                // invalid commit marker or non-zero trailing history fails closed unmodified.
                if rem
                    .get(commit_start..)
                    .is_some_and(|tail| tail.iter().all(|&b| b == 0))
                {
                    break;
                }
                return Err(ReplayStoreError::CorruptWal);
            }
            let expected_csum = compute_tx_checksum(&count_be, records_slice);
            if !ct_eq(&expected_csum, stored_csum) {
                // Complete `TX02..CMT2` committed batch failed checksum validation:
                // fail closed WITHOUT truncating or modifying the WAL file.
                return Err(ReplayStoreError::CorruptWal);
            }

            // Complete, checksum-verified, committed batch: apply all records.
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
            for (replay_id, expires_at) in batch_items {
                entries.insert(replay_id, expires_at);
            }
            valid_end = valid_end.saturating_add(batch_len);
        }

        Ok((watermark, entries, valid_end))
    }

    impl DurableFileReplayStore {
        /// Opens an existing replay WAL at `path` or initializes a new durable WAL v2 file with
        /// `watermark_unix_s = 0`.
        ///
        /// Acquires an exclusive OS lock on the stable sibling `<path>.lock` file for the entire
        /// lifetime of the store, cleanly truncating any incomplete final write or zero-filled
        /// power-loss tail at EOF while failing closed with [`ReplayStoreError::CorruptWal`]
        /// (without modifying the file) if committed WAL history fails checksum or framing
        /// validation.
        pub fn open(path: impl AsRef<Path>) -> Result<Self, ReplayStoreError> {
            let path = path.as_ref().to_path_buf();
            let lock_path = sibling_lock_path(&path);
            let lock_file = open_and_lock_sibling(&lock_path)?;

            reject_symlink_if_exists(&path)?;
            if !path.exists() {
                let mut file = open_secure_create_new(&path)?;
                write_wal_header(&mut file, 0)?;
                file.sync_all()?;
                drop(file);
                sync_parent_dir(&path)?;
            }

            let raw = std::fs::read(&path)?;
            let (watermark_unix_s, entries, valid_end_offset) = parse_wal_bytes(&raw)?;
            if valid_end_offset < raw.len() {
                let trunc_len =
                    u64::try_from(valid_end_offset).map_err(|_| ReplayStoreError::CorruptWal)?;
                let trunc_file = OpenOptions::new().write(true).open(&path)?;
                trunc_file.set_len(trunc_len)?;
                trunc_file.sync_all()?;
            }
            let wal_file = open_append(&path)?;

            Ok(Self {
                path,
                _lock_file: lock_file,
                inner: Mutex::new(StoreInner {
                    watermark_unix_s,
                    entries,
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

        /// Atomically verifies uniqueness, writes all staged claims in a single checksummed
        /// `TX02..CMT2` WAL batch, calls `sync_all()` for crash durability, and commits them into
        /// the active replay index.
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

            let batch_buf = encode_tx_batch(&tx.pending)?;
            if guard.wal_file.is_none() {
                guard.wal_file = Some(open_append(&self.path)?);
            }
            if let Some(ref mut file) = guard.wal_file {
                if let Err(err) = file.write_all(&batch_buf).and_then(|()| file.sync_all()) {
                    guard.poisoned = true;
                    return Err(ReplayStoreError::Io(err));
                }
            } else {
                guard.poisoned = true;
                return Err(ReplayStoreError::Poisoned);
            }

            for (id, expires_at) in tx.pending {
                guard.entries.insert(id, expires_at);
            }
            Ok(())
        }

        /// Compacts the WAL atomically via a short sibling temp file, `sync_all()`, atomic rename,
        /// and parent directory sync, advancing the monotonic watermark to `new_watermark_unix_s`
        /// and pruning all entries strictly older than `new_watermark_unix_s`.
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
                write_wal_header(&mut tmp_file, new_watermark_unix_s)?;
                if !retained_records.is_empty() {
                    let batch = encode_tx_batch(&retained_records)?;
                    tmp_file.write_all(&batch)?;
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
                match open_append(&self.path) {
                    Ok(file) => guard.wal_file = Some(file),
                    Err(_) => guard.poisoned = true,
                }
                return Err(ReplayStoreError::Io(err));
            }

            if let Err(err) = sync_parent_dir(&self.path) {
                guard.poisoned = true;
                return Err(err);
            }

            match open_append(&self.path) {
                Ok(file) => guard.wal_file = Some(file),
                Err(err) => {
                    guard.poisoned = true;
                    return Err(err);
                }
            }
            guard.watermark_unix_s = new_watermark_unix_s;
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
}

#[cfg(feature = "std")]
pub use durable_file_store::{DurableFileReplayStore, DurableReplayTx, ReplayStoreError};

#[cfg(test)]
mod tests {
    use alloc::format;

    use ctai_aead::AeadSession;
    use ctai_combiners::{encapsulate, keygen_from_seed, sig_keygen_from_seed};
    use ctai_primitives::drbg::{CtaiDrbg, CtaiRng, EntropySource};
    use ctai_primitives::{CtaiInteropXWing, SigningSeed};

    use super::*;
    use crate::context::RequiredContextSchema;
    use crate::object_api::{open_authenticated_object_with_receipt, seal_authenticated_object};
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

        // 2. Append torn partial bytes (13 bytes) -> MUST truncate cleanly on reopen with 1 entry!
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&wal_path)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            f.write_all(&[
                0x54, 0x58, 0x30, 0x32, 0x00, 0x00, 0x00, 0x01, 1, 2, 3, 4, 5,
            ])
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

        // Case A: 1-bit flip in the 16-byte checksum of the final CMT2-marked batch
        let mut flipped_tail_csum = orig_bytes.clone();
        let csum_idx = flipped_tail_csum
            .len()
            .checked_sub(5)
            .ok_or(CtaiError::MalformedHeader)?;
        if let Some(b) = flipped_tail_csum.get_mut(csum_idx) {
            *b ^= 0x01;
        }
        std::fs::write(&wal_path, &flipped_tail_csum)
            .map_err(|_| CtaiError::StreamStateViolation)?;
        assert!(matches!(
            DurableFileReplayStore::open(&wal_path),
            Err(ReplayStoreError::CorruptWal)
        ));
        let on_disk = std::fs::read(&wal_path).map_err(|_| CtaiError::StreamStateViolation)?;
        assert_eq!(on_disk, flipped_tail_csum);

        // Case B: 1-bit flip in the 16-byte checksum of the first committed batch
        let mut flipped_first_csum = orig_bytes.clone();
        // Header (24) + TX02 (4) + count (4) + 1 record (40) = 72; checksum at 72..88
        if let Some(b) = flipped_first_csum.get_mut(72) {
            *b ^= 0x80;
        }
        std::fs::write(&wal_path, &flipped_first_csum)
            .map_err(|_| CtaiError::StreamStateViolation)?;
        assert!(matches!(
            DurableFileReplayStore::open(&wal_path),
            Err(ReplayStoreError::CorruptWal)
        ));
        let on_disk = std::fs::read(&wal_path).map_err(|_| CtaiError::StreamStateViolation)?;
        assert_eq!(on_disk, flipped_first_csum);

        // Case C: Non-zero invalid commit marker on a complete batch (`CMT2` -> `CMT3`)
        let mut bad_commit_tag = orig_bytes.clone();
        if let Some(last) = bad_commit_tag.last_mut() {
            *last ^= 0x01;
        }
        std::fs::write(&wal_path, &bad_commit_tag).map_err(|_| CtaiError::StreamStateViolation)?;
        assert!(matches!(
            DurableFileReplayStore::open(&wal_path),
            Err(ReplayStoreError::CorruptWal)
        ));
        let on_disk = std::fs::read(&wal_path).map_err(|_| CtaiError::StreamStateViolation)?;
        assert_eq!(on_disk, bad_commit_tag);

        // Case D: Non-zero invalid framing bytes appended after valid history
        let mut non_zero_garbage = orig_bytes;
        non_zero_garbage.extend_from_slice(b"BAD_FRAMING_BYTES");
        std::fs::write(&wal_path, &non_zero_garbage)
            .map_err(|_| CtaiError::StreamStateViolation)?;
        assert!(matches!(
            DurableFileReplayStore::open(&wal_path),
            Err(ReplayStoreError::CorruptWal)
        ));
        let on_disk = std::fs::read(&wal_path).map_err(|_| CtaiError::StreamStateViolation)?;
        assert_eq!(on_disk, non_zero_garbage);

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

        let committed_len = std::fs::metadata(&wal_path)
            .map_err(|_| CtaiError::StreamStateViolation)?
            .len();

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

        // 2. Half-written TX02 batch at EOF -> cleanly truncated back to committed_len
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&wal_path)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            let mut partial = Vec::new();
            partial.extend_from_slice(b"TX02");
            partial.extend_from_slice(&1u32.to_be_bytes());
            partial.extend_from_slice(&[0x77u8; 20]); // shorter than 40B record + 16B csum + 4B CMT2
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

        // 3. Partial 2-byte TX02 tag prefix at EOF -> cleanly truncated back to committed_len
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
}
