//! Linear-token atomic complete-stream adapters (`StagedSink`, `BoundedMemorySink`,
//! `AtomicFileSink`, and `AtomicStreamOpener`).
//!
//! Eliminates silent stream-truncation bugs by ensuring decrypted chunks are staged in an
//! isolated sink and become visible to callers (or land at the target filesystem path) **only**
//! after [`StreamOpener::finish_with_receipt`] authenticates the terminal `is_final == 1` chunk
//! and mints a linear [`VerifiedStreamReceipt`]. Dropping or failing mid-stream automatically
//! zeroizes staged memory or unlinks the temporary staging file.

use alloc::vec::Vec;

use ctai_combiners::ExpandedDecapsulationKey;
use ctai_primitives::hash::Shake256Hasher;
use ctai_primitives::{CtaiError, DecapsulationSeed, MinimumPolicy, ct_eq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::EnvelopeSuite;
use crate::context::ExpectedContext;
use crate::stream::{
    StreamOpener, VerifiedStreamReceipt, absorb_stream_pt_chunk, new_stream_pt_hasher,
};

/// Transactional staging sink that only publishes decrypted output upon receiving a linear
/// [`VerifiedStreamReceipt`] from a finalized stream.
pub trait StagedSink: Sized {
    /// Final committed artifact returned on [`Self::commit`] (e.g., plaintext bytes or file path).
    type Output;
    /// Sink-specific error type.
    type Error;

    /// Appends one authenticated plaintext chunk into the uncommitted staging area.
    fn write_authenticated_chunk(&mut self, plaintext_chunk: &[u8]) -> Result<(), Self::Error>;

    /// Atomically publishes the staged output upon presentation of a valid [`VerifiedStreamReceipt`].
    fn commit(self, receipt: VerifiedStreamReceipt) -> Result<Self::Output, Self::Error>;

    /// Discards all staged data immediately (zeroizing memory or unlinking temporary files).
    fn abort(self);
}

/// Maximum number of non-empty chunk slabs retained simultaneously in [`BoundedMemorySink`].
pub const MAX_STAGED_MEMORY_CHUNKS: usize = 65_536;

/// Wipes a secret byte slab `[0..cap]` via `zeroize::Zeroize` (non-generic seam so Kani proofs
/// can stub `zeroize`'s x86_64 `asm!("")` barrier without weakening production zeroization).
#[inline]
pub(crate) fn zeroize_secret_slab(buf: &mut Vec<u8>) {
    buf.zeroize();
}

pub(crate) struct SecretSlab(pub(crate) Vec<u8>);

impl Drop for SecretSlab {
    #[inline]
    fn drop(&mut self) {
        zeroize_secret_slab(&mut self.0);
    }
}

impl ZeroizeOnDrop for SecretSlab {}

/// Reserves one slot in `chunks` and appends an exact-sized [`SecretSlab`] without over-allocating
/// or copying plaintext on grow.
#[inline]
pub(crate) fn push_secret_slab(
    chunks: &mut Vec<SecretSlab>,
    plaintext_chunk: &[u8],
) -> Result<(), CtaiError> {
    chunks
        .try_reserve(1)
        .map_err(|_| CtaiError::StreamStateViolation)?;
    let mut slab = SecretSlab(Vec::new());
    slab.0
        .try_reserve_exact(plaintext_chunk.len())
        .map_err(|_| CtaiError::StreamStateViolation)?;
    slab.0.extend_from_slice(plaintext_chunk);
    chunks.push(slab);
    Ok(())
}

/// `#![no_std]` + `alloc` bounded in-memory [`StagedSink`] storing each non-empty authenticated
/// chunk in an exact-sized zeroizing slab (eliminating plaintext realloc copies and
/// zero-byte slab growth), binding a running `SHAKE256` plaintext digest to
/// [`VerifiedStreamReceipt`], and permanently poisoning on capacity overflow, chunk-slab limit
/// breach, or allocation failure.
pub struct BoundedMemorySink {
    chunks: Vec<SecretSlab>,
    max_bytes: usize,
    written_bytes: u64,
    chunk_count: u64,
    hasher: Shake256Hasher,
    poisoned: bool,
}

impl Drop for BoundedMemorySink {
    fn drop(&mut self) {
        self.wipe_and_poison();
    }
}

impl ZeroizeOnDrop for BoundedMemorySink {}

impl BoundedMemorySink {
    /// Maximum number of non-empty chunk slabs retained simultaneously in this sink.
    pub const MAX_STAGED_MEMORY_CHUNKS: usize = crate::atomic_stream::MAX_STAGED_MEMORY_CHUNKS;

    /// Creates an empty memory sink bounded to at most `max_bytes` total plaintext bytes.
    #[inline]
    pub fn new(max_bytes: usize) -> Self {
        Self {
            chunks: Vec::new(),
            max_bytes,
            written_bytes: 0,
            chunk_count: 0,
            hasher: new_stream_pt_hasher(),
            poisoned: false,
        }
    }

    /// Returns the total plaintext bytes staged so far.
    #[inline]
    pub const fn written_bytes(&self) -> u64 {
        self.written_bytes
    }

    /// Returns the maximum capacity cap configured for this sink.
    #[inline]
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Returns the maximum number of non-empty chunk slabs permitted by this sink.
    #[inline]
    pub const fn max_staged_chunks(&self) -> usize {
        Self::MAX_STAGED_MEMORY_CHUNKS
    }

    /// Returns the number of non-empty chunk slabs currently staged in memory.
    #[inline]
    pub const fn staged_chunk_count(&self) -> usize {
        self.chunks.len()
    }

    fn wipe_and_poison(&mut self) {
        self.poisoned = true;
        for slab in &mut self.chunks {
            zeroize_secret_slab(&mut slab.0);
        }
        self.chunks.clear();
        self.hasher.zeroize();
        self.written_bytes = 0;
        self.chunk_count = 0;
    }
}

impl StagedSink for BoundedMemorySink {
    type Output = Zeroizing<Vec<u8>>;
    type Error = CtaiError;

    fn write_authenticated_chunk(&mut self, plaintext_chunk: &[u8]) -> Result<(), Self::Error> {
        if self.poisoned {
            return Err(CtaiError::StreamStateViolation);
        }
        let Ok(cur_usize) = usize::try_from(self.written_bytes) else {
            self.wipe_and_poison();
            return Err(CtaiError::StreamStateViolation);
        };
        let Some(next_len) = cur_usize.checked_add(plaintext_chunk.len()) else {
            self.wipe_and_poison();
            return Err(CtaiError::StreamStateViolation);
        };
        if next_len > self.max_bytes {
            self.wipe_and_poison();
            return Err(CtaiError::StreamStateViolation);
        }
        let Some(next_u64) = self.written_bytes.checked_add(plaintext_chunk.len() as u64) else {
            self.wipe_and_poison();
            return Err(CtaiError::StreamStateViolation);
        };
        let Some(next_chunks) = self.chunk_count.checked_add(1) else {
            self.wipe_and_poison();
            return Err(CtaiError::StreamStateViolation);
        };

        if plaintext_chunk.is_empty() {
            absorb_stream_pt_chunk(&mut self.hasher, self.chunk_count, &[]);
            self.chunk_count = next_chunks;
            return Ok(());
        }

        if self.chunks.len() >= Self::MAX_STAGED_MEMORY_CHUNKS {
            self.wipe_and_poison();
            return Err(CtaiError::StreamStateViolation);
        }
        if push_secret_slab(&mut self.chunks, plaintext_chunk).is_err() {
            self.wipe_and_poison();
            return Err(CtaiError::StreamStateViolation);
        }
        absorb_stream_pt_chunk(&mut self.hasher, self.chunk_count, plaintext_chunk);
        self.written_bytes = next_u64;
        self.chunk_count = next_chunks;
        Ok(())
    }

    fn commit(mut self, receipt: VerifiedStreamReceipt) -> Result<Self::Output, Self::Error> {
        let digest = core::mem::take(&mut self.hasher).finalize_array::<32>();
        if self.poisoned
            || receipt.is_consumed()
            || self.written_bytes != receipt.total_bytes()
            || self.chunk_count != receipt.total_chunks()
            || !ct_eq(&digest, receipt.plaintext_digest())
        {
            self.wipe_and_poison();
            return Err(CtaiError::StreamStateViolation);
        }
        let Ok(total_len) = usize::try_from(self.written_bytes) else {
            self.wipe_and_poison();
            return Err(CtaiError::StreamStateViolation);
        };
        let mut out = Zeroizing::new(Vec::new());
        if out.try_reserve_exact(total_len).is_err() {
            self.wipe_and_poison();
            return Err(CtaiError::StreamStateViolation);
        }
        for slab in &self.chunks {
            out.extend_from_slice(&slab.0);
        }
        self.wipe_and_poison();
        Ok(out)
    }

    fn abort(mut self) {
        self.wipe_and_poison();
    }
}

/// Complete-stream opener combining a [`StreamOpener`] and a [`StagedSink`].
///
/// Guarantees that any mid-stream authentication failure, sink error, early finalization, or
/// drop without calling [`Self::finish_and_commit`] automatically aborts the sink (zeroizing
/// memory or unlinking temporary files) so truncated output is never published.
#[must_use = "AtomicStreamOpener must be finalized via finish_and_commit() or staged output is aborted"]
pub struct AtomicStreamOpener<'a, S: EnvelopeSuite, K: StagedSink> {
    opener: Option<StreamOpener<'a, S>>,
    sink: Option<K>,
    poisoned: bool,
}

impl<S: EnvelopeSuite, K: StagedSink> Drop for AtomicStreamOpener<'_, S, K> {
    fn drop(&mut self) {
        if let Some(sink) = self.sink.take() {
            sink.abort();
        }
        self.opener = None;
    }
}

impl<'a, S: EnvelopeSuite, K: StagedSink> AtomicStreamOpener<'a, S, K> {
    /// Initializes an atomic stream opener bound to `recipient_sk`, `expected_ctx`, `policy`,
    /// and staging `sink`. Aborts `sink` immediately if initialization fails.
    pub fn new(
        recipient_sk: &'a DecapsulationSeed<S>,
        expected_ctx: &ExpectedContext,
        policy: MinimumPolicy,
        sink: K,
    ) -> Result<Self, CtaiError> {
        let aad = match expected_ctx.to_canonical_aad() {
            Ok(a) => a,
            Err(err) => {
                sink.abort();
                return Err(err);
            }
        };
        let opener = match StreamOpener::new(recipient_sk, aad, policy) {
            Ok(o) => o,
            Err(err) => {
                sink.abort();
                return Err(err);
            }
        };
        Ok(Self {
            opener: Some(opener),
            sink: Some(sink),
            poisoned: false,
        })
    }

    /// Initializes an atomic stream opener using a pre-expanded [`ExpandedDecapsulationKey<S>`].
    /// Aborts `sink` immediately if initialization fails.
    pub fn new_expanded(
        recipient_dk: &'a ExpandedDecapsulationKey<S>,
        expected_ctx: &ExpectedContext,
        policy: MinimumPolicy,
        sink: K,
    ) -> Result<Self, CtaiError> {
        let aad = match expected_ctx.to_canonical_aad() {
            Ok(a) => a,
            Err(err) => {
                sink.abort();
                return Err(err);
            }
        };
        let opener = match StreamOpener::new_expanded(recipient_dk, aad, policy) {
            Ok(o) => o,
            Err(err) => {
                sink.abort();
                return Err(err);
            }
        };
        Ok(Self {
            opener: Some(opener),
            sink: Some(sink),
            poisoned: false,
        })
    }

    /// Wraps an already-constructed [`StreamOpener`] and [`StagedSink`].
    #[inline]
    pub const fn from_opener(opener: StreamOpener<'a, S>, sink: K) -> Self {
        Self {
            opener: Some(opener),
            sink: Some(sink),
            poisoned: false,
        }
    }

    /// Returns a read-only reference to the underlying staging sink while the stream is active.
    #[inline]
    pub const fn sink(&self) -> Option<&K> {
        self.sink.as_ref()
    }

    fn poison_and_abort(&mut self) {
        self.poisoned = true;
        self.opener = None;
        if let Some(sink) = self.sink.take() {
            sink.abort();
        }
    }

    /// Authenticates and decrypts one sequential wire chunk and stages its plaintext into the sink.
    ///
    /// On ANY authentication, ordering, or sink-write error, immediately poisons this opener and
    /// aborts the sink (zeroizing buffers / unlinking temp files).
    pub fn push_chunk(&mut self, wire_chunk: &[u8]) -> Result<usize, CtaiError> {
        if self.poisoned {
            return Err(CtaiError::StreamStateViolation);
        }

        let pt = {
            let Some(ref mut opener) = self.opener else {
                self.poison_and_abort();
                return Err(CtaiError::StreamStateViolation);
            };
            match opener.open_chunk(wire_chunk) {
                Ok(pt) => pt,
                Err(err) => {
                    self.poison_and_abort();
                    return Err(err);
                }
            }
        };

        let pt_len = pt.len();
        let write_ok = {
            let Some(ref mut sink) = self.sink else {
                self.poison_and_abort();
                return Err(CtaiError::StreamStateViolation);
            };
            sink.write_authenticated_chunk(&pt).is_ok()
        };
        if !write_ok {
            self.poison_and_abort();
            return Err(CtaiError::StreamStateViolation);
        }

        Ok(pt_len)
    }

    /// Verifies that the terminal `is_final == 1` chunk was authenticated, atomically commits the
    /// staged sink using the minted [`VerifiedStreamReceipt`], and returns the committed output
    /// alongside an audit copy of the receipt.
    ///
    /// If the stream was truncated or previously failed, aborts the sink cleanly and returns
    /// [`CtaiError::StreamStateViolation`].
    pub fn finish_and_commit(mut self) -> Result<(K::Output, VerifiedStreamReceipt), CtaiError> {
        if self.poisoned {
            self.poison_and_abort();
            return Err(CtaiError::StreamStateViolation);
        }

        let Some(opener) = self.opener.take() else {
            self.poison_and_abort();
            return Err(CtaiError::StreamStateViolation);
        };
        let Some(sink) = self.sink.take() else {
            return Err(CtaiError::StreamStateViolation);
        };

        let receipt = match opener.finish_with_receipt() {
            Ok(rcpt) => rcpt,
            Err(err) => {
                sink.abort();
                return Err(err);
            }
        };

        let audit_receipt = receipt.duplicate_as_consumed_audit();
        let output = sink
            .commit(receipt)
            .map_err(|_| CtaiError::StreamStateViolation)?;
        Ok((output, audit_receipt))
    }
}

#[cfg(feature = "std")]
mod atomic_file_sink {
    use alloc::string::String;
    use core::sync::atomic::{AtomicU64, Ordering};
    use std::fs::{File, OpenOptions};
    use std::io::{self, Write};
    use std::path::{Path, PathBuf};

    use ctai_primitives::ct_eq;
    use ctai_primitives::drbg::{EntropySource, OsEntropy};
    use ctai_primitives::hash::Shake256Hasher;
    use zeroize::Zeroize;

    use super::StagedSink;
    use crate::stream::{VerifiedStreamReceipt, absorb_stream_pt_chunk, new_stream_pt_hasher};

    static STAGE_COUNTER: AtomicU64 = AtomicU64::new(1);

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

    fn next_short_staging_name() -> String {
        let mut rand_bytes = [0u8; 8];
        let tag_u64 = if OsEntropy.fill_entropy(&mut rand_bytes).is_ok() {
            u64::from_be_bytes(rand_bytes)
        } else {
            let seq = STAGE_COUNTER.fetch_add(1, Ordering::Relaxed);
            u64::from(std::process::id()).rotate_left(32) ^ seq
        };
        // Bounded 26-byte staging name (`.ctqc-<16-hex>.tmp`) independent of target filename length.
        let mut stage_name = String::with_capacity(26);
        stage_name.push_str(".ctqc-");
        append_u64_hex(&mut stage_name, tag_u64);
        stage_name.push_str(".tmp");
        stage_name
    }

    /// Crash-safe filesystem [`StagedSink`] that writes authenticated chunks to a private sibling
    /// temporary file (`0600` on Unix) in the target's parent directory, verifies exact chunk
    /// count, byte count, and running `SHAKE256` plaintext digest against [`VerifiedStreamReceipt`],
    /// calls `sync_all()` + atomic rename ONLY on [`StagedSink::commit`], and automatically
    /// unlinks the staging file on error, abort, or drop.
    ///
    /// # Durability Guarantees
    /// [`StagedSink::commit`] flushes staged file data via `sync_all()` before renaming into place.
    /// After the rename, parent-directory metadata is synced via `sync_all()` on Unix
    /// (`#[cfg(unix)]`); on non-Unix platforms (including Windows), no equivalent parent-directory
    /// flush is executed, so power-loss durability of the renamed directory entry depends on the
    /// underlying OS and filesystem contract.
    pub struct AtomicFileSink {
        target_path: PathBuf,
        staging_path: PathBuf,
        file: Option<File>,
        written_bytes: u64,
        chunk_count: u64,
        hasher: Shake256Hasher,
        poisoned: bool,
        finished: bool,
    }

    impl AtomicFileSink {
        /// Creates a new sibling temporary staging file in `target_path`'s parent directory.
        pub fn create(target_path: impl AsRef<Path>) -> io::Result<Self> {
            let target_path = target_path.as_ref().to_path_buf();
            let parent = target_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));

            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }

            let mut last_err: Option<io::Error> = None;
            for _ in 0..8 {
                let staging_path = parent.join(next_short_staging_name());
                match opts.open(&staging_path) {
                    Ok(file) => {
                        return Ok(Self {
                            target_path,
                            staging_path,
                            file: Some(file),
                            written_bytes: 0,
                            chunk_count: 0,
                            hasher: new_stream_pt_hasher(),
                            poisoned: false,
                            finished: false,
                        });
                    }
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                        last_err = Some(err);
                    }
                    Err(err) => return Err(err),
                }
            }

            Err(last_err.unwrap_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "unable to allocate unique staging file",
                )
            }))
        }

        /// Returns the temporary sibling staging path currently holding uncommitted bytes.
        #[inline]
        pub fn staging_path(&self) -> &Path {
            &self.staging_path
        }

        /// Returns the final target path where the file will be published upon commit.
        #[inline]
        pub fn target_path(&self) -> &Path {
            &self.target_path
        }

        /// Returns the total plaintext bytes written to the staging file so far.
        #[inline]
        pub const fn written_bytes(&self) -> u64 {
            self.written_bytes
        }

        fn cleanup_staging(&mut self) {
            self.poisoned = true;
            self.file = None;
            self.hasher.zeroize();
            let _ = std::fs::remove_file(&self.staging_path);
            self.finished = true;
        }
    }

    impl Drop for AtomicFileSink {
        fn drop(&mut self) {
            self.hasher.zeroize();
            if !self.finished {
                self.cleanup_staging();
            }
        }
    }

    impl StagedSink for AtomicFileSink {
        type Output = PathBuf;
        type Error = io::Error;

        fn write_authenticated_chunk(&mut self, plaintext_chunk: &[u8]) -> Result<(), Self::Error> {
            if self.poisoned {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "staging sink poisoned",
                ));
            }
            let Some(next_bytes) = self.written_bytes.checked_add(plaintext_chunk.len() as u64)
            else {
                self.cleanup_staging();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "stream byte overflow",
                ));
            };
            let Some(next_chunks) = self.chunk_count.checked_add(1) else {
                self.cleanup_staging();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "stream chunk count overflow",
                ));
            };
            let write_res = if let Some(ref mut file) = self.file {
                file.write_all(plaintext_chunk)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "staging file closed",
                ))
            };
            if let Err(err) = write_res {
                self.cleanup_staging();
                return Err(err);
            }
            absorb_stream_pt_chunk(&mut self.hasher, self.chunk_count, plaintext_chunk);
            self.written_bytes = next_bytes;
            self.chunk_count = next_chunks;
            Ok(())
        }

        /// Verifies the linear [`VerifiedStreamReceipt`], flushes the staging file via
        /// `sync_all()`, atomically renames it to `target_path`, and flushes the parent directory
        /// via `sync_all()` on Unix (`#[cfg(unix)]`).
        ///
        /// On non-Unix platforms (including Windows), no equivalent parent-directory flush is
        /// executed after rename, so power-loss durability of the directory entry depends on the
        /// OS and filesystem contract.
        fn commit(mut self, receipt: VerifiedStreamReceipt) -> Result<Self::Output, Self::Error> {
            let digest = core::mem::take(&mut self.hasher).finalize_array::<32>();
            if self.poisoned
                || receipt.is_consumed()
                || self.written_bytes != receipt.total_bytes()
                || self.chunk_count != receipt.total_chunks()
                || !ct_eq(&digest, receipt.plaintext_digest())
            {
                self.cleanup_staging();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "stream receipt mismatch, sink poisoned, or already consumed",
                ));
            }
            if let Some(ref mut file) = self.file {
                if let Err(err) = file.sync_all() {
                    self.cleanup_staging();
                    return Err(err);
                }
            } else {
                self.cleanup_staging();
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "staging file closed",
                ));
            }
            // Close staging handle before rename (required on Windows).
            self.file = None;
            if let Err(err) = std::fs::rename(&self.staging_path, &self.target_path) {
                self.cleanup_staging();
                return Err(err);
            }
            // Staging file has been moved into place; do not unlink staging_path on Drop.
            self.finished = true;
            #[cfg(unix)]
            {
                let parent = self
                    .target_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                let dir = File::open(parent)?;
                dir.sync_all()?;
            }
            Ok(self.target_path.clone())
        }

        fn abort(mut self) {
            self.cleanup_staging();
        }
    }
}

#[cfg(feature = "std")]
pub use atomic_file_sink::AtomicFileSink;

#[cfg(test)]
mod tests {
    use ctai_combiners::keygen_from_seed;
    use ctai_primitives::CtaiInteropXWing;
    use ctai_primitives::drbg::{CtaiDrbg, EntropySource};

    use super::*;
    use crate::stream::StreamSealer;

    struct TestEntropy(u8);
    impl EntropySource for TestEntropy {
        fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), CtaiError> {
            for b in dest.iter_mut() {
                *b = self.0;
                self.0 = self.0.wrapping_add(23).wrapping_add(1);
            }
            Ok(())
        }
    }

    #[test]
    fn cross_stream_receipt_substitution_with_identical_length_rejected() -> Result<(), CtaiError> {
        let mut rng = CtaiDrbg::new_from_entropy(TestEntropy(11))?;
        let policy = MinimumPolicy::production_v1_compact(1);
        let sk = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x61u8; 64], 1);
        let ek = keygen_from_seed(&sk)?;

        // Stream A and Stream B have identical chunk count (1) and identical byte length (16).
        let mut sealer_a = StreamSealer::new(&mut rng, &ek, b"aad-a", &policy)?;
        let chunk_a = sealer_a.seal_chunk(&mut rng, b"AAAA-secret-data", true)?;
        let mut sealer_b = StreamSealer::new(&mut rng, &ek, b"aad-b", &policy)?;
        let chunk_b = sealer_b.seal_chunk(&mut rng, b"BBBB-other-bytes", true)?;

        let mut opener_a = StreamOpener::new(&sk, b"aad-a".to_vec(), policy)?;
        let pt_a = opener_a.open_chunk(&chunk_a)?;
        let mut sink_a = BoundedMemorySink::new(64);
        sink_a.write_authenticated_chunk(&pt_a)?;
        let _receipt_a = opener_a.finish_with_receipt()?;

        let mut opener_b = StreamOpener::new(&sk, b"aad-b".to_vec(), policy)?;
        let _pt_b = opener_b.open_chunk(&chunk_b)?;
        let receipt_b = opener_b.finish_with_receipt()?;

        // Presenting Stream B's receipt to Stream A's sink MUST fail!
        assert_eq!(
            sink_a.commit(receipt_b),
            Err(CtaiError::StreamStateViolation)
        );

        #[cfg(feature = "std")]
        {
            let target = std::env::temp_dir().join(alloc::format!(
                "ctai-atomic-cross-{}.bin",
                std::process::id()
            ));
            let _ = std::fs::remove_file(&target);

            let mut opener_b2 = StreamOpener::new(&sk, b"aad-b".to_vec(), policy)?;
            let _ = opener_b2.open_chunk(&chunk_b)?;
            let receipt_b2 = opener_b2.finish_with_receipt()?;

            let mut file_sink =
                AtomicFileSink::create(&target).map_err(|_| CtaiError::StreamStateViolation)?;
            file_sink
                .write_authenticated_chunk(&pt_a)
                .map_err(|_| CtaiError::StreamStateViolation)?;
            assert!(file_sink.commit(receipt_b2).is_err());
            assert!(!target.exists());
        }
        Ok(())
    }

    #[test]
    fn bounded_memory_sink_cap_overflow_poisons_subsequent_writes_and_commit()
    -> Result<(), CtaiError> {
        let mut rng = CtaiDrbg::new_from_entropy(TestEntropy(12))?;
        let policy = MinimumPolicy::production_v1_compact(1);
        let sk = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x62u8; 64], 1);
        let ek = keygen_from_seed(&sk)?;

        let mut sink = BoundedMemorySink::new(16);
        sink.write_authenticated_chunk(&[0x11u8; 10])?;
        // Overflow cap (10 + 10 > 16) -> MUST poison the sink
        assert_eq!(
            sink.write_authenticated_chunk(&[0x22u8; 10]),
            Err(CtaiError::StreamStateViolation)
        );
        // Even a smaller subsequent write MUST fail because sink is poisoned
        assert_eq!(
            sink.write_authenticated_chunk(&[0x33u8; 2]),
            Err(CtaiError::StreamStateViolation)
        );

        let mut sealer = StreamSealer::new(&mut rng, &ek, b"aad", &policy)?;
        let c = sealer.seal_chunk(&mut rng, b"", true)?;
        let mut opener = StreamOpener::new(&sk, b"aad".to_vec(), policy)?;
        let _ = opener.open_chunk(&c)?;
        let rcpt = opener.finish_with_receipt()?;
        assert_eq!(sink.commit(rcpt), Err(CtaiError::StreamStateViolation));
        Ok(())
    }

    #[test]
    fn bounded_memory_sink_empty_chunks_allocate_zero_slabs_and_commit() -> Result<(), CtaiError> {
        const EMPTY_CHUNKS: usize = 10_000;
        let mut rng = CtaiDrbg::new_from_entropy(TestEntropy(13))?;
        let policy = MinimumPolicy::production_v1_compact(1);
        let sk = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x63u8; 64], 1);
        let ek = keygen_from_seed(&sk)?;

        let mut sealer = StreamSealer::new(&mut rng, &ek, b"empty-chunks-aad", &policy)?;
        let opener = StreamOpener::new(&sk, b"empty-chunks-aad".to_vec(), policy)?;
        let mut atomic = AtomicStreamOpener::from_opener(opener, BoundedMemorySink::new(64));

        for _ in 0..EMPTY_CHUNKS {
            let wire = sealer.seal_chunk(&mut rng, b"", false)?;
            assert_eq!(atomic.push_chunk(&wire)?, 0);
        }

        // Empty chunks MUST NOT allocate or push slabs into the staged Vec
        assert_eq!(
            atomic.sink().map(BoundedMemorySink::staged_chunk_count),
            Some(0)
        );
        assert_eq!(atomic.sink().map(|s| s.chunks.capacity()), Some(0));
        assert_eq!(atomic.sink().map(BoundedMemorySink::written_bytes), Some(0));

        let final_wire = sealer.seal_chunk(&mut rng, b"final-payload", true)?;
        assert_eq!(atomic.push_chunk(&final_wire)?, 13);
        assert_eq!(
            atomic.sink().map(BoundedMemorySink::staged_chunk_count),
            Some(1)
        );

        let (pt, receipt) = atomic.finish_and_commit()?;
        assert_eq!(pt.as_slice(), b"final-payload");
        assert_eq!(receipt.total_chunks(), (EMPTY_CHUNKS as u64) + 1);
        assert_eq!(receipt.total_bytes(), 13);
        Ok(())
    }

    #[test]
    fn bounded_memory_sink_exceeding_max_staged_chunks_fails_closed_and_poisons()
    -> Result<(), CtaiError> {
        let mut rng = CtaiDrbg::new_from_entropy(TestEntropy(14))?;
        let policy = MinimumPolicy::production_v1_compact(1);
        let sk = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x64u8; 64], 1);
        let ek = keygen_from_seed(&sk)?;

        let mut sink = BoundedMemorySink::new(BoundedMemorySink::MAX_STAGED_MEMORY_CHUNKS + 64);
        assert_eq!(sink.max_staged_chunks(), MAX_STAGED_MEMORY_CHUNKS);
        for i in 0..BoundedMemorySink::MAX_STAGED_MEMORY_CHUNKS {
            sink.write_authenticated_chunk(&[(i & 0xFF) as u8])?;
        }
        assert_eq!(sink.staged_chunk_count(), MAX_STAGED_MEMORY_CHUNKS);
        assert_eq!(sink.written_bytes(), MAX_STAGED_MEMORY_CHUNKS as u64);

        // Exceeding MAX_STAGED_MEMORY_CHUNKS MUST fail closed and wipe/poison the sink
        assert_eq!(
            sink.write_authenticated_chunk(&[0xEEu8]),
            Err(CtaiError::StreamStateViolation)
        );
        assert_eq!(sink.staged_chunk_count(), 0);
        assert_eq!(sink.written_bytes(), 0);

        // Subsequent writes (even empty) and commit MUST fail because sink is permanently poisoned
        assert_eq!(
            sink.write_authenticated_chunk(b""),
            Err(CtaiError::StreamStateViolation)
        );
        assert_eq!(
            sink.write_authenticated_chunk(&[0x01u8]),
            Err(CtaiError::StreamStateViolation)
        );

        let mut sealer = StreamSealer::new(&mut rng, &ek, b"aad-poison", &policy)?;
        let c = sealer.seal_chunk(&mut rng, b"", true)?;
        let mut opener = StreamOpener::new(&sk, b"aad-poison".to_vec(), policy)?;
        let _ = opener.open_chunk(&c)?;
        let rcpt = opener.finish_with_receipt()?;
        assert_eq!(sink.commit(rcpt), Err(CtaiError::StreamStateViolation));
        Ok(())
    }
}
