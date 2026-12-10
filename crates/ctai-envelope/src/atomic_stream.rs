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
use ctai_primitives::{CtaiError, DecapsulationSeed, MinimumPolicy};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::EnvelopeSuite;
use crate::context::ExpectedContext;
use crate::stream::{StreamOpener, VerifiedStreamReceipt};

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

/// `#![no_std]` + `alloc` bounded in-memory [`StagedSink`] that zeroizes its buffer on abort/drop
/// and yields `Zeroizing<Vec<u8>>` strictly upon presenting an unconsumed [`VerifiedStreamReceipt`].
pub struct BoundedMemorySink {
    buf: Zeroizing<Vec<u8>>,
    max_bytes: usize,
    written_bytes: u64,
}

impl Drop for BoundedMemorySink {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

impl ZeroizeOnDrop for BoundedMemorySink {}

impl BoundedMemorySink {
    /// Creates an empty memory sink bounded to at most `max_bytes` total plaintext bytes.
    #[inline]
    pub fn new(max_bytes: usize) -> Self {
        Self {
            buf: Zeroizing::new(Vec::new()),
            max_bytes,
            written_bytes: 0,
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
}

impl StagedSink for BoundedMemorySink {
    type Output = Zeroizing<Vec<u8>>;
    type Error = CtaiError;

    fn write_authenticated_chunk(&mut self, plaintext_chunk: &[u8]) -> Result<(), Self::Error> {
        let next_len = self
            .buf
            .len()
            .checked_add(plaintext_chunk.len())
            .ok_or(CtaiError::StreamStateViolation)?;
        if next_len > self.max_bytes {
            self.buf.zeroize();
            return Err(CtaiError::StreamStateViolation);
        }
        let next_u64 = self
            .written_bytes
            .checked_add(plaintext_chunk.len() as u64)
            .ok_or(CtaiError::StreamStateViolation)?;
        self.buf.extend_from_slice(plaintext_chunk);
        self.written_bytes = next_u64;
        Ok(())
    }

    fn commit(mut self, receipt: VerifiedStreamReceipt) -> Result<Self::Output, Self::Error> {
        if receipt.is_consumed() || self.written_bytes != receipt.total_bytes() {
            self.buf.zeroize();
            return Err(CtaiError::StreamStateViolation);
        }
        Ok(core::mem::take(&mut self.buf))
    }

    fn abort(mut self) {
        self.buf.zeroize();
        self.written_bytes = 0;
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

    use super::StagedSink;
    use crate::stream::VerifiedStreamReceipt;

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

    /// Crash-safe filesystem [`StagedSink`] that writes authenticated chunks to a private sibling
    /// temporary file (`0600` on Unix) in the target's parent directory, calls `sync_all()` and
    /// atomically renames to the target path ONLY on [`StagedSink::commit`], and automatically
    /// unlinks the staging file on [`StagedSink::abort`] or [`Drop`].
    pub struct AtomicFileSink {
        target_path: PathBuf,
        staging_path: PathBuf,
        file: Option<File>,
        written_bytes: u64,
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
            let base = target_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("stream");

            let seq = STAGE_COUNTER.fetch_add(1, Ordering::Relaxed);
            let mut stage_name = String::from(".ctqc-stage-");
            append_u64_hex(&mut stage_name, u64::from(std::process::id()));
            stage_name.push('-');
            append_u64_hex(&mut stage_name, seq);
            stage_name.push('-');
            stage_name.push_str(base);
            stage_name.push_str(".tmp");

            let staging_path = parent.join(stage_name);
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let file = opts.open(&staging_path)?;

            Ok(Self {
                target_path,
                staging_path,
                file: Some(file),
                written_bytes: 0,
                finished: false,
            })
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
            self.file = None;
            let _ = std::fs::remove_file(&self.staging_path);
            self.finished = true;
        }
    }

    impl Drop for AtomicFileSink {
        fn drop(&mut self) {
            if !self.finished {
                self.cleanup_staging();
            }
        }
    }

    impl StagedSink for AtomicFileSink {
        type Output = PathBuf;
        type Error = io::Error;

        fn write_authenticated_chunk(&mut self, plaintext_chunk: &[u8]) -> Result<(), Self::Error> {
            let Some(ref mut file) = self.file else {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "staging file closed",
                ));
            };
            let next_bytes = self
                .written_bytes
                .checked_add(plaintext_chunk.len() as u64)
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "stream byte overflow")
                })?;
            file.write_all(plaintext_chunk)?;
            self.written_bytes = next_bytes;
            Ok(())
        }

        fn commit(mut self, receipt: VerifiedStreamReceipt) -> Result<Self::Output, Self::Error> {
            if receipt.is_consumed() || self.written_bytes != receipt.total_bytes() {
                self.cleanup_staging();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "stream receipt mismatch or already consumed",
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
            #[cfg(unix)]
            {
                let parent = self
                    .target_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                if let Ok(dir) = File::open(parent) {
                    let _ = dir.sync_all();
                }
            }
            self.finished = true;
            Ok(self.target_path.clone())
        }

        fn abort(mut self) {
            self.cleanup_staging();
        }
    }
}

#[cfg(feature = "std")]
pub use atomic_file_sink::AtomicFileSink;
