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
use ctai_primitives::hash::sha3_256;
use ctai_primitives::{
    Cnsa2Strict, CtaiError, CtaiInteropXWing, CtaiSovereignBalanced, CtaiSovereignMaxFrodo,
    CtaiSovereignMaxHqc, CtaiSovereignStreamAegis, CtaiSovereignTurboMrae,
    CtaiSovereignTurboSwMrae, DecapsulationSeed, MinimumPolicy, Suite, SuiteId, VerifyingKey,
};
use zeroize::Zeroizing;

use crate::EnvelopeSuite;
use crate::context::{ExpectedContext, inspect_header_untrusted};
use crate::object_api::{open_authenticated_object, open_authenticated_object_expanded};
use crate::wire::{
    EnvelopeType, FLAG_DETACHED_SIG, MAX_RECIPIENTS, MAX_STREAM_CHUNK_BYTES, read_exact, read_u8,
    read_u16_be, read_u32_be, read_u64_be,
};

const REPLAY_ID_DOMAIN: &[u8] = b"CTAI-REPLAY-ID-v1";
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
            let ct_len = usize::try_from(read_u64_be(&mut cursor)?)
                .map_err(|_| CtaiError::MalformedHeader)?;
            let _ciphertext = read_exact(&mut cursor, ct_len)?;
            let wire_tag = read_exact(&mut cursor, tag_len)?;
            if !cursor.is_empty() {
                return Err(CtaiError::MalformedHeader);
            }
            anchor.reserve(
                4usize
                    .saturating_add(kem_ct.len())
                    .saturating_add(nonce_len)
                    .saturating_add(tag_len),
            );
            anchor.extend_from_slice(&kem_ct_len_u32.to_be_bytes());
            anchor.extend_from_slice(kem_ct);
            anchor.extend_from_slice(aead_nonce);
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
            let ct_len = usize::try_from(read_u64_be(&mut cursor)?)
                .map_err(|_| CtaiError::MalformedHeader)?;
            let _ciphertext = read_exact(&mut cursor, ct_len)?;
            let wire_tag = read_exact(&mut cursor, tag_len)?;
            if !cursor.is_empty() {
                return Err(CtaiError::MalformedHeader);
            }
            let slots_hash = sha3_256(slots_raw);
            anchor.reserve(
                nonce_len
                    .saturating_add(2)
                    .saturating_add(32)
                    .saturating_add(tag_len),
            );
            anchor.extend_from_slice(aead_nonce);
            anchor.extend_from_slice(&recip_count_u16.to_be_bytes());
            anchor.extend_from_slice(&slots_hash);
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
            let ct_len = usize::try_from(read_u64_be(&mut cursor)?)
                .map_err(|_| CtaiError::MalformedHeader)?;
            if ct_len > MAX_STREAM_CHUNK_BYTES {
                return Err(CtaiError::MalformedHeader);
            }
            let _ciphertext = read_exact(&mut cursor, ct_len)?;
            let wire_tag = read_exact(&mut cursor, tag_len)?;
            if !cursor.is_empty() {
                return Err(CtaiError::MalformedHeader);
            }
            anchor.extend_from_slice(stream_id);
            anchor.extend_from_slice(&chunk_seq.to_be_bytes());
            anchor.push(is_final);
            if let Some((kem_len_u32, kem_ct)) = kem_ct_opt {
                anchor.extend_from_slice(&kem_len_u32.to_be_bytes());
                anchor.extend_from_slice(kem_ct);
            }
            anchor.extend_from_slice(aead_nonce);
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
    let plaintext = open_authenticated_object(
        recipient_sk,
        expected_sender_vk,
        envelope,
        expected_ctx,
        policy,
    )?;

    let replay_id = compute_replay_id(envelope, expected_ctx)?;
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

    let plaintext = open_authenticated_object_expanded(
        recipient_dk,
        expected_sender_vk,
        envelope,
        expected_ctx,
        policy,
    )?;

    let replay_id = compute_replay_id(envelope, expected_ctx)?;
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
    use std::fs::{File, OpenOptions};
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    use super::{ReplayDecision, TransactionalReplayStore};

    const WAL_MAGIC: &[u8; 12] = b"CTAI-WAL-v1\0";
    const WAL_VERSION: u32 = 1;
    const WAL_HEADER_BYTES: usize = 24;
    const WAL_RECORD_BYTES: usize = 40;

    static COMPACT_COUNTER: AtomicU64 = AtomicU64::new(1);

    /// Error returned by [`DurableFileReplayStore`] operations.
    #[derive(Debug)]
    pub enum ReplayStoreError {
        /// Underlying filesystem I/O failure.
        Io(std::io::Error),
        /// Persisted WAL header or record framing is corrupted or truncated.
        CorruptWal,
        /// Claimed entry expired below the store's compaction watermark.
        BelowWatermark,
        /// Attempted to move the monotonic compaction watermark backwards.
        WatermarkRegression,
        /// Concurrent transaction committed the same replay ID before this transaction committed.
        Conflict,
        /// Internal store mutex was poisoned.
        LockPoisoned,
    }

    impl fmt::Display for ReplayStoreError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::Io(err) => write!(f, "replay store I/O error: {err}"),
                Self::CorruptWal => f.write_str("corrupt replay WAL framing"),
                Self::BelowWatermark => f.write_str("replay expiry is below compaction watermark"),
                Self::WatermarkRegression => f.write_str("compaction watermark cannot regress"),
                Self::Conflict => f.write_str("concurrent replay ID commit conflict"),
                Self::LockPoisoned => f.write_str("replay store mutex poisoned"),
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
    }

    /// Zero-dependency crash-safe binary write-ahead log (`[replay_id: 32][expires_at: i64]`)
    /// implementing [`TransactionalReplayStore`] with durable `sync_all()`, rollback on
    /// uncommitted transactions, atomic temp+rename watermark compaction, and reload on restart.
    pub struct DurableFileReplayStore {
        path: PathBuf,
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

    fn write_wal_record(
        file: &mut File,
        replay_id: &[u8; 32],
        expires_at_unix_s: i64,
    ) -> Result<(), ReplayStoreError> {
        let mut rec = [0u8; WAL_RECORD_BYTES];
        if let Some(slot) = rec.get_mut(0..32) {
            slot.copy_from_slice(replay_id);
        }
        if let Some(slot) = rec.get_mut(32..40) {
            slot.copy_from_slice(&expires_at_unix_s.to_be_bytes());
        }
        file.write_all(&rec)?;
        Ok(())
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

    fn open_append(path: &Path) -> Result<File, std::io::Error> {
        let mut opts = OpenOptions::new();
        opts.append(true).write(true);
        opts.open(path)
    }

    fn parse_wal_bytes(bytes: &[u8]) -> Result<(i64, BTreeMap<[u8; 32], i64>), ReplayStoreError> {
        if bytes.len() < WAL_HEADER_BYTES {
            return Err(ReplayStoreError::CorruptWal);
        }
        let (hdr, mut cursor) = bytes.split_at(WAL_HEADER_BYTES);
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
        while cursor.len() >= WAL_RECORD_BYTES {
            let (rec, rest) = cursor.split_at(WAL_RECORD_BYTES);
            cursor = rest;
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
            let expires_at = i64::from_be_bytes(exp_bytes);
            entries.insert(replay_id, expires_at);
        }
        if !cursor.is_empty() {
            return Err(ReplayStoreError::CorruptWal);
        }

        Ok((watermark, entries))
    }

    impl DurableFileReplayStore {
        /// Opens an existing replay WAL at `path` or initializes a new durable WAL file with
        /// `watermark_unix_s = 0`.
        pub fn open(path: impl AsRef<Path>) -> Result<Self, ReplayStoreError> {
            let path = path.as_ref().to_path_buf();
            if !path.exists() {
                let mut file = open_secure_create_new(&path)?;
                write_wal_header(&mut file, 0)?;
                file.sync_all()?;
                drop(file);
            }

            let raw = std::fs::read(&path)?;
            let (watermark_unix_s, entries) = parse_wal_bytes(&raw)?;
            let wal_file = open_append(&path)?;

            Ok(Self {
                path,
                inner: Mutex::new(StoreInner {
                    watermark_unix_s,
                    entries,
                    wal_file: Some(wal_file),
                }),
            })
        }

        /// Starts a new rollback-safe transaction.
        #[inline]
        pub fn begin_tx(&self) -> DurableReplayTx {
            DurableReplayTx::default()
        }

        /// Atomically verifies uniqueness, appends all staged claims to the WAL, calls
        /// `sync_all()` for crash durability, and commits them into the active replay index.
        pub fn commit_tx(&self, tx: DurableReplayTx) -> Result<(), ReplayStoreError> {
            if tx.pending.is_empty() {
                return Ok(());
            }

            let mut guard = self
                .inner
                .lock()
                .map_err(|_| ReplayStoreError::LockPoisoned)?;

            for &(ref id, expires_at) in &tx.pending {
                if expires_at < guard.watermark_unix_s {
                    return Err(ReplayStoreError::BelowWatermark);
                }
                if guard.entries.contains_key(id) {
                    return Err(ReplayStoreError::Conflict);
                }
            }

            if guard.wal_file.is_none() {
                guard.wal_file = Some(open_append(&self.path)?);
            }
            if let Some(ref mut file) = guard.wal_file {
                for &(ref id, expires_at) in &tx.pending {
                    write_wal_record(file, id, expires_at)?;
                }
                file.sync_all()?;
            }

            for (id, expires_at) in tx.pending {
                guard.entries.insert(id, expires_at);
            }
            Ok(())
        }

        /// Compacts the WAL atomically via sibling temp file + `sync_all()` + atomic rename,
        /// advancing the monotonic watermark to `new_watermark_unix_s` and pruning all entries
        /// strictly older than `new_watermark_unix_s`. Returns the count of pruned entries.
        pub fn compact_to_watermark(
            &self,
            new_watermark_unix_s: i64,
        ) -> Result<usize, ReplayStoreError> {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| ReplayStoreError::LockPoisoned)?;

            if new_watermark_unix_s < guard.watermark_unix_s {
                return Err(ReplayStoreError::WatermarkRegression);
            }

            let before_count = guard.entries.len();
            let mut retained = BTreeMap::new();
            for (&id, &exp) in &guard.entries {
                if exp >= new_watermark_unix_s {
                    retained.insert(id, exp);
                }
            }
            let pruned = before_count.saturating_sub(retained.len());

            let parent = self
                .path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let base_name = self
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("replay.wal");
            let seq = COMPACT_COUNTER.fetch_add(1, Ordering::Relaxed);
            let mut tmp_name = String::from(".");
            tmp_name.push_str(base_name);
            tmp_name.push_str(".compact.");
            append_u64_hex(&mut tmp_name, u64::from(std::process::id()));
            tmp_name.push('.');
            append_u64_hex(&mut tmp_name, seq);
            tmp_name.push_str(".tmp");
            let tmp_path = parent.join(tmp_name);

            let write_result: Result<(), ReplayStoreError> = (|| {
                let mut tmp_file = open_secure_create_new(&tmp_path)?;
                write_wal_header(&mut tmp_file, new_watermark_unix_s)?;
                for (id, &exp) in &retained {
                    write_wal_record(&mut tmp_file, id, exp)?;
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
                guard.wal_file = open_append(&self.path).ok();
                return Err(ReplayStoreError::Io(err));
            }

            #[cfg(unix)]
            {
                if let Ok(dir) = File::open(parent) {
                    let _ = dir.sync_all();
                }
            }

            guard.wal_file = Some(open_append(&self.path)?);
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
                Ok(guard) => guard.watermark_unix_s,
                Err(_) => i64::MAX,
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
