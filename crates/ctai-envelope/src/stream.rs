//! Envelope Type `0x04 = StreamChunk` stateful `StreamSealer<S>` & `StreamOpener<S>` (`SPEC.md` §2.6 & §5).

use alloc::vec::Vec;

use ctai_aead::{AeadSession, CNSA_MAX_STREAM_CHUNKS, derive_cnsa_stream_nonce};
use ctai_combiners::{ExpandedDecapsulationKey, decapsulate_expanded, encapsulate};
use ctai_primitives::drbg::CtaiRng;
use ctai_primitives::hash::Shake256Hasher;
use ctai_primitives::{
    CtaiError, DecapsulationSeed, EncapsulationKey, MinimumPolicy, SuiteId, ct_eq,
};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::EnvelopeSuite;
use crate::wire::{
    COMMON_HEADER_BASE_BYTES, EnvelopeType, MAX_STREAM_CHUNK_BYTES, derive_root_aead_material,
    parse_header, read_exact, read_u8, read_u32_be, read_u64_be,
};

const STREAM_ID_BYTES: usize = 16;
pub(crate) const DOM_STREAM_PT_DIGEST: &[u8] = b"CTAI-STREAM-PT-v1\0";

#[inline]
pub(crate) fn new_stream_pt_hasher() -> Shake256Hasher {
    let mut h = Shake256Hasher::new();
    h.update(DOM_STREAM_PT_DIGEST);
    h
}

#[inline]
pub(crate) fn absorb_stream_pt_chunk(hasher: &mut Shake256Hasher, chunk_seq: u64, pt: &[u8]) {
    hasher.update(&chunk_seq.to_be_bytes());
    hasher.update(&(pt.len() as u64).to_be_bytes());
    hasher.update(pt);
}

/// Derives a unique stream chunk nonce from a random `base_nonce` and monotonic `chunk_seq`
/// by XORing `u64be(chunk_seq)` into the trailing 8 bytes.
#[inline]
fn derive_xor_stream_nonce(base_nonce: &[u8], chunk_seq: u64, out: &mut [u8]) {
    out.copy_from_slice(base_nonce);
    let seq_be = chunk_seq.to_be_bytes();
    let tail_start = out.len().saturating_sub(8);
    if let Some(tail) = out.get_mut(tail_start..) {
        for (dst, &m) in tail.iter_mut().zip(seq_be.iter()) {
            *dst ^= m;
        }
    }
}

/// Non-`Clone` stateful stream sealer retaining a pre-keyed [`AeadSession<S>`] & monotonic `chunk_seq`.
///
/// # Security Note (`Cnsa2Strict` / `0x0301`)
/// `Cnsa2Strict` uses deterministic non-MRAE `AES-256-GCM` XOR stream nonces
/// (`base_iv XOR (0 || u64be(chunk_seq))`, `SP 800-38D` §8). A live `StreamSealer<Cnsa2Strict>`
/// MUST NEVER be VM-snapshotted, process-forked, or live-migrated mid-stream: resuming two
/// divergent continuations from the same `(k_root, next_seq)` repeats an `AES-256-GCM` nonce
/// and catastrophically compromises confidentiality and integrity. Use an MRAE suite
/// (`0x0102`/`0x0101`) or re-key a fresh stream across any snapshot/migration boundary.
pub struct StreamSealer<S: EnvelopeSuite> {
    aead: AeadSession<S>,
    cnsa_base_iv: Option<[u8; 12]>,
    mrae_base_nonce: Option<[u8; 32]>,
    stream_id: [u8; STREAM_ID_BYTES],
    key_epoch: u32,
    initial_kem_ct: Option<Vec<u8>>,
    aad: Vec<u8>,
    next_seq: u64,
    exhausted: bool,
    bytes_sealed: u64,
    max_stream_bytes: u64,
    max_envelope_bytes: usize,
    require_prediction_resistant_rng: bool,
    finalized: bool,
}

impl<S: EnvelopeSuite> Drop for StreamSealer<S> {
    fn drop(&mut self) {
        self.cnsa_base_iv.zeroize();
        self.mrae_base_nonce.zeroize();
    }
}

impl<S: EnvelopeSuite> ZeroizeOnDrop for StreamSealer<S> {}

impl<S: EnvelopeSuite> StreamSealer<S> {
    /// Starts a fresh encrypted stream to `recipient_pk`, enforcing `policy` immediately.
    ///
    /// For `Cnsa2Strict` (`0x0301`), the returned sealer holds deterministic `AES-256-GCM`
    /// stream nonce state and MUST NOT be cloned via VM snapshots, forks, or live migration.
    pub fn new<R: CtaiRng>(
        rng: &mut R,
        recipient_pk: &EncapsulationKey<S>,
        aad: &[u8],
        policy: &MinimumPolicy,
    ) -> Result<Self, CtaiError> {
        if policy.is_production_v1_only() && !R::IS_PER_DRAW_PREDICTION_RESISTANT {
            return Err(CtaiError::PolicyViolation);
        }
        if policy.require_sender_signature {
            return Err(CtaiError::PolicyViolation);
        }
        policy.check_suite::<S>(recipient_pk.key_epoch(), false)?;

        let (kem_ct, ss) = encapsulate(recipient_pk, rng)?;
        let (k_root, cnsa_base_iv) =
            derive_root_aead_material(&ss, EnvelopeType::StreamChunk, recipient_pk, &kem_ct)?;
        let aead = AeadSession::<S>::new(&k_root)?;

        let mut stream_id = [0u8; STREAM_ID_BYTES];
        rng.fill_bytes(&mut stream_id)?;

        // For formal MRAE suites (0x0101, 0x0102, 0x0201), draw a single stream base nonce once
        // and derive unique wire nonces via `base_nonce XOR seq` with zero per-chunk RNG overhead.
        let mrae_base_nonce = if S::IS_MRAE {
            let mut base = [0u8; 32];
            if let Some(slice) = base.get_mut(..S::AEAD_NONCE_BYTES) {
                rng.fill_bytes(slice)?;
            }
            Some(base)
        } else {
            None
        };

        Ok(Self {
            aead,
            cnsa_base_iv,
            mrae_base_nonce,
            stream_id,
            key_epoch: recipient_pk.key_epoch(),
            initial_kem_ct: Some(kem_ct),
            aad: aad.to_vec(),
            next_seq: 0,
            exhausted: false,
            bytes_sealed: 0,
            max_stream_bytes: policy.max_stream_bytes,
            max_envelope_bytes: policy.max_envelope_bytes,
            require_prediction_resistant_rng: policy.is_production_v1_only(),
            finalized: false,
        })
    }

    /// Returns the exact wire byte length that sealing `plaintext_len` bytes on the next chunk
    /// will produce, without mutating stream state.
    pub fn next_chunk_wire_len(&self, plaintext_len: usize) -> Result<usize, CtaiError> {
        if self.finalized || self.exhausted || plaintext_len > MAX_STREAM_CHUNK_BYTES {
            return Err(CtaiError::StreamStateViolation);
        }
        if self.cnsa_base_iv.is_some() && self.next_seq >= CNSA_MAX_STREAM_CHUNKS {
            return Err(CtaiError::StreamStateViolation);
        }
        let next_bytes = self
            .bytes_sealed
            .checked_add(plaintext_len as u64)
            .ok_or(CtaiError::StreamStateViolation)?;
        if next_bytes > self.max_stream_bytes {
            return Err(CtaiError::StreamStateViolation);
        }
        let kem_part = if self.next_seq == 0 {
            let kem_ct = self
                .initial_kem_ct
                .as_deref()
                .ok_or(CtaiError::StreamStateViolation)?;
            let _ = u32::try_from(kem_ct.len()).map_err(|_| CtaiError::MalformedHeader)?;
            4usize
                .checked_add(kem_ct.len())
                .ok_or(CtaiError::MalformedHeader)?
        } else {
            0usize
        };
        let projected_len = COMMON_HEADER_BASE_BYTES
            .checked_add(STREAM_ID_BYTES)
            .and_then(|n| n.checked_add(8))
            .and_then(|n| n.checked_add(1))
            .and_then(|n| n.checked_add(kem_part))
            .and_then(|n| n.checked_add(S::AEAD_NONCE_BYTES))
            .and_then(|n| n.checked_add(8))
            .and_then(|n| n.checked_add(plaintext_len))
            .and_then(|n| n.checked_add(S::WIRE_TAG_BYTES))
            .ok_or(CtaiError::MalformedHeader)?;
        if projected_len > self.max_envelope_bytes {
            return Err(CtaiError::MalformedHeader);
        }
        Ok(projected_len)
    }

    /// Seals the next sequential chunk (`<= 16 MiB`) directly into caller-provided `out` with
    /// zero heap allocations, returning the exact byte count written.
    ///
    /// Returns [`CtaiError::InvalidKeyLength`] without advancing stream state if `out.len()` is
    /// smaller than [`Self::next_chunk_wire_len`].
    pub fn seal_chunk_into<R: CtaiRng>(
        &mut self,
        rng: &mut R,
        plaintext: &[u8],
        is_final: bool,
        out: &mut [u8],
    ) -> Result<usize, CtaiError> {
        if self.require_prediction_resistant_rng && !R::IS_PER_DRAW_PREDICTION_RESISTANT {
            return Err(CtaiError::PolicyViolation);
        }
        if self.finalized || self.exhausted || plaintext.len() > MAX_STREAM_CHUNK_BYTES {
            return Err(CtaiError::StreamStateViolation);
        }
        let next_bytes = self
            .bytes_sealed
            .checked_add(plaintext.len() as u64)
            .ok_or(CtaiError::StreamStateViolation)?;
        if next_bytes > self.max_stream_bytes {
            return Err(CtaiError::StreamStateViolation);
        }
        let projected_len = self.next_chunk_wire_len(plaintext.len())?;
        if out.len() < projected_len {
            return Err(CtaiError::InvalidKeyLength);
        }

        let mut nonce_buf = Zeroizing::new([0u8; 32]);
        let aead_nonce = nonce_buf
            .get_mut(..S::AEAD_NONCE_BYTES)
            .ok_or(CtaiError::InvalidKeyLength)?;
        if let Some(base_iv) = self.cnsa_base_iv {
            let derived = derive_cnsa_stream_nonce(&base_iv, self.next_seq)?;
            aead_nonce.copy_from_slice(&derived);
        } else if let Some(ref mrae_base) = self.mrae_base_nonce {
            let base_slice = mrae_base
                .get(..S::AEAD_NONCE_BYTES)
                .ok_or(CtaiError::InvalidKeyLength)?;
            derive_xor_stream_nonce(base_slice, self.next_seq, aead_nonce);
        } else {
            rng.fill_bytes(aead_nonce)?;
        }

        let pt_len_u64 = u64::try_from(plaintext.len()).map_err(|_| CtaiError::MalformedHeader)?;
        let dst_all = out
            .get_mut(..projected_len)
            .ok_or(CtaiError::InvalidKeyLength)?;

        // Write fixed 16-byte common header directly into `dst_all`
        let mut pos = 0usize;
        let write_slice =
            |buf: &mut [u8], cursor: &mut usize, src: &[u8]| -> Result<(), CtaiError> {
                let end = cursor
                    .checked_add(src.len())
                    .ok_or(CtaiError::MalformedHeader)?;
                let slot = buf
                    .get_mut(*cursor..end)
                    .ok_or(CtaiError::MalformedHeader)?;
                slot.copy_from_slice(src);
                *cursor = end;
                Ok(())
            };

        write_slice(dst_all, &mut pos, crate::wire::MAGIC)?;
        write_slice(
            dst_all,
            &mut pos,
            &[crate::wire::VERSION_V1, EnvelopeType::StreamChunk as u8],
        )?;
        write_slice(dst_all, &mut pos, &S::ID.to_be_bytes())?;
        write_slice(dst_all, &mut pos, &self.key_epoch.to_be_bytes())?;
        write_slice(dst_all, &mut pos, &0u16.to_be_bytes())?; // flags
        write_slice(dst_all, &mut pos, &0u16.to_be_bytes())?; // ext_len
        write_slice(dst_all, &mut pos, &self.stream_id)?;
        write_slice(dst_all, &mut pos, &self.next_seq.to_be_bytes())?;
        write_slice(dst_all, &mut pos, &[u8::from(is_final)])?;

        if self.next_seq == 0 {
            let kem_ct = self
                .initial_kem_ct
                .as_deref()
                .ok_or(CtaiError::StreamStateViolation)?;
            let kem_ct_len = u32::try_from(kem_ct.len()).map_err(|_| CtaiError::MalformedHeader)?;
            write_slice(dst_all, &mut pos, &kem_ct_len.to_be_bytes())?;
            write_slice(dst_all, &mut pos, kem_ct)?;
        }

        write_slice(dst_all, &mut pos, aead_nonce)?;
        write_slice(dst_all, &mut pos, &pt_len_u64.to_be_bytes())?;

        let (wire_prefix, body) = dst_all.split_at_mut(pos);
        let (ct_slot, tag_slot) = body.split_at_mut(plaintext.len());
        ct_slot.copy_from_slice(plaintext);

        let wp_len_be = (wire_prefix.len() as u64).to_be_bytes();
        let ext_len_be = (self.aad.len() as u64).to_be_bytes();
        let aad_parts: [&[u8]; 5] = [
            b"CTAI-AAD-v1",
            &wp_len_be,
            wire_prefix,
            &ext_len_be,
            &self.aad,
        ];
        if let Err(err) = self
            .aead
            .seal_in_place_parts(aead_nonce, &aad_parts, ct_slot, tag_slot)
        {
            dst_all.zeroize();
            // Permanently poison sealer on any failure after encryption starts so deterministic
            // nonces (e.g., 0x0301 AES-256-GCM) can never be reused on retry.
            self.finalized = true;
            return Err(err);
        }

        if self.next_seq == 0 {
            self.initial_kem_ct = None;
        }
        match self.next_seq.checked_add(1) {
            Some(next) => self.next_seq = next,
            None => self.exhausted = true,
        }
        self.bytes_sealed = next_bytes;
        self.finalized = is_final;
        Ok(projected_len)
    }

    /// Seals the next sequential chunk (`<= 16 MiB`), embedding `kem_ct` on `chunk_seq == 0`.
    ///
    /// Passing `is_final = true` seals the terminal chunk and locks the sealer against further writes.
    pub fn seal_chunk<R: CtaiRng>(
        &mut self,
        rng: &mut R,
        plaintext: &[u8],
        is_final: bool,
    ) -> Result<Vec<u8>, CtaiError> {
        let projected_len = self.next_chunk_wire_len(plaintext.len())?;
        let mut out = alloc::vec![0u8; projected_len];
        let written = self.seal_chunk_into(rng, plaintext, is_final, &mut out)?;
        out.truncate(written);
        Ok(out)
    }
}

enum OpenerKey<'a, S: EnvelopeSuite> {
    Seed(&'a DecapsulationSeed<S>),
    Expanded(&'a ExpandedDecapsulationKey<S>),
}

impl<S: EnvelopeSuite> OpenerKey<'_, S> {
    #[inline]
    const fn key_epoch(&self) -> u32 {
        match self {
            Self::Seed(s) => s.key_epoch(),
            Self::Expanded(dk) => dk.key_epoch(),
        }
    }
}

/// Linear proof token minted exclusively by [`StreamOpener::finish_with_receipt`] after
/// authenticating the terminal `is_final == 1` chunk of a `0x04 = StreamChunk` stream.
///
/// Deliberately omits `Clone` and `Copy` and has a crate-private constructor so callers cannot
/// forge completion receipts or reuse a consumed receipt across distinct staged sinks.
#[must_use = "VerifiedStreamReceipt proves complete stream authentication and should be consumed by StagedSink::commit"]
pub struct VerifiedStreamReceipt {
    stream_id: [u8; STREAM_ID_BYTES],
    suite_id: SuiteId,
    key_epoch: u32,
    total_chunks: u64,
    total_bytes: u64,
    plaintext_digest: [u8; 32],
    consumed: bool,
}

impl core::fmt::Debug for VerifiedStreamReceipt {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VerifiedStreamReceipt")
            .field("stream_id", &self.stream_id)
            .field("suite_id", &self.suite_id)
            .field("key_epoch", &self.key_epoch)
            .field("total_chunks", &self.total_chunks)
            .field("total_bytes", &self.total_bytes)
            .finish()
    }
}

impl PartialEq for VerifiedStreamReceipt {
    fn eq(&self, other: &Self) -> bool {
        self.stream_id == other.stream_id
            && self.suite_id == other.suite_id
            && self.key_epoch == other.key_epoch
            && self.total_chunks == other.total_chunks
            && self.total_bytes == other.total_bytes
            && ct_eq(&self.plaintext_digest, &other.plaintext_digest)
    }
}

impl Eq for VerifiedStreamReceipt {}

impl VerifiedStreamReceipt {
    /// Returns the 16-byte authenticated stream identifier.
    #[inline]
    pub const fn stream_id(&self) -> &[u8; STREAM_ID_BYTES] {
        &self.stream_id
    }

    /// Returns the authenticated cryptographic suite identifier.
    #[inline]
    pub const fn suite_id(&self) -> SuiteId {
        self.suite_id
    }

    /// Returns the authenticated key rotation epoch bound to this stream.
    #[inline]
    pub const fn key_epoch(&self) -> u32 {
        self.key_epoch
    }

    /// Returns the exact count of authenticated chunks processed (including the terminal chunk).
    #[inline]
    pub const fn total_chunks(&self) -> u64 {
        self.total_chunks
    }

    /// Returns the exact count of authenticated plaintext bytes processed across the entire stream.
    #[inline]
    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// Returns the 32-byte `SHAKE256` running digest committing every `(chunk_seq, len, plaintext)`
    /// authenticated across the stream.
    #[inline]
    pub const fn plaintext_digest(&self) -> &[u8; 32] {
        &self.plaintext_digest
    }

    /// Returns `true` if this receipt is an already-consumed audit copy.
    #[inline]
    pub const fn is_consumed(&self) -> bool {
        self.consumed
    }

    #[inline]
    pub(crate) const fn duplicate_as_consumed_audit(&self) -> Self {
        Self {
            stream_id: self.stream_id,
            suite_id: self.suite_id,
            key_epoch: self.key_epoch,
            total_chunks: self.total_chunks,
            total_bytes: self.total_bytes,
            plaintext_digest: self.plaintext_digest,
            consumed: true,
        }
    }
}

/// Non-`Clone` stateful stream opener enforcing monotonic `chunk_seq`, `stream_id` consistency,
/// aggregate byte caps, rejection of post-final chunks, and mandatory `finish()` confirmation.
#[must_use = "StreamOpener must be finalized via finish() or finish_with_receipt() to detect truncation"]
pub struct StreamOpener<'a, S: EnvelopeSuite> {
    key: OpenerKey<'a, S>,
    expected_aad: Vec<u8>,
    policy: MinimumPolicy,
    aead: Option<AeadSession<S>>,
    cnsa_base_iv: Option<[u8; 12]>,
    stream_id: Option<[u8; STREAM_ID_BYTES]>,
    expected_seq: u64,
    chunks_opened: u64,
    exhausted: bool,
    bytes_opened: u64,
    plaintext_hasher: Shake256Hasher,
    finalized: bool,
}

impl<S: EnvelopeSuite> Drop for StreamOpener<'_, S> {
    fn drop(&mut self) {
        self.cnsa_base_iv.zeroize();
        self.plaintext_hasher.zeroize();
    }
}

impl<S: EnvelopeSuite> ZeroizeOnDrop for StreamOpener<'_, S> {}

impl<'a, S: EnvelopeSuite> StreamOpener<'a, S> {
    /// Initializes a stream opener bound to `recipient_sk`, `expected_aad`, and `policy`.
    pub fn new(
        recipient_sk: &'a DecapsulationSeed<S>,
        expected_aad: Vec<u8>,
        policy: MinimumPolicy,
    ) -> Result<Self, CtaiError> {
        if policy.require_sender_signature {
            return Err(CtaiError::PolicyViolation);
        }
        policy.check_suite::<S>(recipient_sk.key_epoch(), false)?;
        Ok(Self {
            key: OpenerKey::Seed(recipient_sk),
            expected_aad,
            policy,
            aead: None,
            cnsa_base_iv: None,
            stream_id: None,
            expected_seq: 0,
            chunks_opened: 0,
            exhausted: false,
            bytes_opened: 0,
            plaintext_hasher: new_stream_pt_hasher(),
            finalized: false,
        })
    }

    /// Initializes a stream opener bound to a pre-expanded [`ExpandedDecapsulationKey<S>`],
    /// eliminating KEM keygen overhead when opening chunk 0.
    pub fn new_expanded(
        recipient_dk: &'a ExpandedDecapsulationKey<S>,
        expected_aad: Vec<u8>,
        policy: MinimumPolicy,
    ) -> Result<Self, CtaiError> {
        if policy.require_sender_signature {
            return Err(CtaiError::PolicyViolation);
        }
        policy.check_suite::<S>(recipient_dk.key_epoch(), false)?;
        Ok(Self {
            key: OpenerKey::Expanded(recipient_dk),
            expected_aad,
            policy,
            aead: None,
            cnsa_base_iv: None,
            stream_id: None,
            expected_seq: 0,
            chunks_opened: 0,
            exhausted: false,
            bytes_opened: 0,
            plaintext_hasher: new_stream_pt_hasher(),
            finalized: false,
        })
    }

    /// Peeks the exact plaintext length encoded in `chunk_wire` without decrypting or
    /// advancing stream state.
    pub fn peek_chunk_plaintext_len(&self, chunk_wire: &[u8]) -> Result<usize, CtaiError> {
        if self.finalized || self.exhausted {
            return Err(CtaiError::StreamStateViolation);
        }
        if chunk_wire.len() > self.policy.max_envelope_bytes {
            return Err(CtaiError::MalformedHeader);
        }
        let mut cursor = chunk_wire;
        let header = parse_header::<S>(&mut cursor)?;
        if header.envelope_type != EnvelopeType::StreamChunk {
            return Err(CtaiError::MalformedHeader);
        }
        self.policy.check_suite::<S>(header.key_epoch, false)?;
        if header.key_epoch != self.key.key_epoch() {
            return Err(CtaiError::KeyEpochExpired);
        }
        let sid_slice = read_exact(&mut cursor, STREAM_ID_BYTES)?;
        let stream_id: [u8; STREAM_ID_BYTES] = sid_slice
            .try_into()
            .map_err(|_| CtaiError::MalformedHeader)?;
        let chunk_seq = read_u64_be(&mut cursor)?;
        let is_final_byte = read_u8(&mut cursor)?;
        if is_final_byte > 1 {
            return Err(CtaiError::MalformedHeader);
        }
        if chunk_seq != self.expected_seq {
            return Err(CtaiError::StreamStateViolation);
        }
        if let Some(expected_sid) = self.stream_id
            && expected_sid != stream_id
        {
            return Err(CtaiError::StreamStateViolation);
        }
        if chunk_seq == 0 {
            let kem_ct_len = usize::try_from(read_u32_be(&mut cursor)?)
                .map_err(|_| CtaiError::MalformedHeader)?;
            let _ = read_exact(&mut cursor, kem_ct_len)?;
        }
        let _ = read_exact(&mut cursor, S::AEAD_NONCE_BYTES)?;
        let ct_len_u64 = read_u64_be(&mut cursor)?;
        let ct_len = usize::try_from(ct_len_u64).map_err(|_| CtaiError::MalformedHeader)?;
        if ct_len > MAX_STREAM_CHUNK_BYTES {
            return Err(CtaiError::MalformedHeader);
        }
        let next_bytes = self
            .bytes_opened
            .checked_add(ct_len_u64)
            .ok_or(CtaiError::StreamStateViolation)?;
        if next_bytes > self.policy.max_stream_bytes {
            return Err(CtaiError::StreamStateViolation);
        }
        let _ = read_exact(&mut cursor, ct_len)?;
        let _ = read_exact(&mut cursor, S::WIRE_TAG_BYTES)?;
        if !cursor.is_empty() {
            return Err(CtaiError::MalformedHeader);
        }
        Ok(ct_len)
    }

    /// Authenticates and decrypts the next sequential chunk directly into caller-provided `out`
    /// with zero heap allocations on `chunk_seq >= 1`, returning the exact plaintext byte length.
    ///
    /// Returns [`CtaiError::InvalidKeyLength`] without mutating state if `out.len() < ct_len`.
    /// Unconditionally wipes `out[..ct_len]` on any authentication failure.
    pub fn open_chunk_into(
        &mut self,
        chunk_wire: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CtaiError> {
        if self.finalized || self.exhausted {
            return Err(CtaiError::StreamStateViolation);
        }
        if chunk_wire.len() > self.policy.max_envelope_bytes {
            return Err(CtaiError::MalformedHeader);
        }

        let mut cursor = chunk_wire;
        let header = parse_header::<S>(&mut cursor)?;
        if header.envelope_type != EnvelopeType::StreamChunk {
            return Err(CtaiError::MalformedHeader);
        }
        self.policy.check_suite::<S>(header.key_epoch, false)?;
        if header.key_epoch != self.key.key_epoch() {
            return Err(CtaiError::KeyEpochExpired);
        }

        let sid_slice = read_exact(&mut cursor, STREAM_ID_BYTES)?;
        let stream_id: [u8; STREAM_ID_BYTES] = sid_slice
            .try_into()
            .map_err(|_| CtaiError::MalformedHeader)?;
        let chunk_seq = read_u64_be(&mut cursor)?;
        let is_final_byte = read_u8(&mut cursor)?;
        if is_final_byte > 1 {
            return Err(CtaiError::MalformedHeader);
        }
        let is_final = is_final_byte == 1;

        if chunk_seq != self.expected_seq {
            return Err(CtaiError::StreamStateViolation);
        }
        if let Some(expected_sid) = self.stream_id
            && expected_sid != stream_id
        {
            return Err(CtaiError::StreamStateViolation);
        }

        let kem_ct_opt = if chunk_seq == 0 {
            let kem_ct_len = usize::try_from(read_u32_be(&mut cursor)?)
                .map_err(|_| CtaiError::MalformedHeader)?;
            Some(read_exact(&mut cursor, kem_ct_len)?)
        } else {
            None
        };

        let aead_nonce = read_exact(&mut cursor, S::AEAD_NONCE_BYTES)?;
        let ct_len_u64 = read_u64_be(&mut cursor)?;
        let ct_len = usize::try_from(ct_len_u64).map_err(|_| CtaiError::MalformedHeader)?;
        if ct_len > MAX_STREAM_CHUNK_BYTES {
            return Err(CtaiError::MalformedHeader);
        }
        let next_bytes = self
            .bytes_opened
            .checked_add(ct_len_u64)
            .ok_or(CtaiError::StreamStateViolation)?;
        if next_bytes > self.policy.max_stream_bytes {
            return Err(CtaiError::StreamStateViolation);
        }

        let wire_prefix_len = chunk_wire
            .len()
            .checked_sub(cursor.len())
            .ok_or(CtaiError::MalformedHeader)?;
        let wire_prefix = chunk_wire
            .get(..wire_prefix_len)
            .ok_or(CtaiError::MalformedHeader)?;

        let ciphertext = read_exact(&mut cursor, ct_len)?;
        let wire_tag = read_exact(&mut cursor, S::WIRE_TAG_BYTES)?;
        if !cursor.is_empty() {
            return Err(CtaiError::MalformedHeader);
        }

        let out_slice = out.get_mut(..ct_len).ok_or(CtaiError::InvalidKeyLength)?;

        let mut chunk0_session: Option<AeadSession<S>> = None;
        let cnsa_iv = if let Some(kem_ct) = kem_ct_opt {
            let (k_root, iv) = match self.key {
                OpenerKey::Seed(sk) => {
                    let dk = ExpandedDecapsulationKey::from_seed(sk)
                        .map_err(|_| CtaiError::AuthenticationFailed)?;
                    let ss = decapsulate_expanded(&dk, kem_ct)
                        .map_err(|_| CtaiError::AuthenticationFailed)?;
                    derive_root_aead_material(
                        &ss,
                        EnvelopeType::StreamChunk,
                        dk.encapsulation_key(),
                        kem_ct,
                    )
                    .map_err(|_| CtaiError::AuthenticationFailed)?
                }
                OpenerKey::Expanded(dk) => {
                    let ss = decapsulate_expanded(dk, kem_ct)
                        .map_err(|_| CtaiError::AuthenticationFailed)?;
                    derive_root_aead_material(
                        &ss,
                        EnvelopeType::StreamChunk,
                        dk.encapsulation_key(),
                        kem_ct,
                    )
                    .map_err(|_| CtaiError::AuthenticationFailed)?
                }
            };
            chunk0_session =
                Some(AeadSession::<S>::new(&k_root).map_err(|_| CtaiError::AuthenticationFailed)?);
            iv
        } else {
            self.cnsa_base_iv
        };

        let expected_cnsa_nonce = if S::ID == SuiteId::Cnsa2Strict {
            let base_iv = cnsa_iv.ok_or(CtaiError::StreamStateViolation)?;
            Some(derive_cnsa_stream_nonce(&base_iv, chunk_seq)?)
        } else {
            None
        };

        let aead_ref = if let Some(ref s0) = chunk0_session {
            s0
        } else {
            self.aead.as_ref().ok_or(CtaiError::StreamStateViolation)?
        };

        out_slice.copy_from_slice(ciphertext);
        let wp_len_be = (wire_prefix.len() as u64).to_be_bytes();
        let ext_len_be = (self.expected_aad.len() as u64).to_be_bytes();
        let aad_parts: [&[u8]; 5] = [
            b"CTAI-AAD-v1",
            &wp_len_be,
            wire_prefix,
            &ext_len_be,
            &self.expected_aad,
        ];
        let open_res = aead_ref.open_in_place_parts(aead_nonce, &aad_parts, out_slice, wire_tag);

        let nonce_ok = match expected_cnsa_nonce {
            Some(exp) => aead_nonce.ct_eq(&exp),
            None => Choice::from(1u8),
        };
        let aead_ok = Choice::from(u8::from(open_res.is_ok()));

        if !bool::from(nonce_ok & aead_ok) {
            out_slice.zeroize();
            return Err(CtaiError::AuthenticationFailed);
        }

        // Infallible atomic state transition ONLY after cryptographic authentication succeeds
        absorb_stream_pt_chunk(&mut self.plaintext_hasher, chunk_seq, out_slice);
        if chunk_seq == 0 {
            self.aead = chunk0_session;
            self.cnsa_base_iv = cnsa_iv;
            self.stream_id = Some(stream_id);
        }
        match self.expected_seq.checked_add(1) {
            Some(next) => self.expected_seq = next,
            None => self.exhausted = true,
        }
        self.chunks_opened = self.chunks_opened.saturating_add(1);
        self.bytes_opened = next_bytes;
        self.finalized = is_final;
        Ok(ct_len)
    }

    /// Authenticates and decrypts the next sequential chunk, rejecting replay, reordering,
    /// cross-stream splicing, post-final writes, and byte-cap violations.
    pub fn open_chunk(&mut self, chunk_wire: &[u8]) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
        let ct_len = self.peek_chunk_plaintext_len(chunk_wire)?;
        let mut pt = Zeroizing::new(alloc::vec![0u8; ct_len]);
        let written = self.open_chunk_into(chunk_wire, &mut pt)?;
        pt.truncate(written);
        Ok(pt)
    }

    /// Consumes the opener and verifies the terminal `is_final == 1` chunk was authenticated.
    ///
    /// Rejects silent transport-close truncation with [`CtaiError::StreamStateViolation`].
    pub fn finish(self) -> Result<(), CtaiError> {
        self.finish_with_receipt().map(|_| ())
    }

    /// Consumes the opener, verifies the terminal `is_final == 1` chunk was authenticated,
    /// and mints a linear [`VerifiedStreamReceipt`] proving end-to-end stream completion.
    ///
    /// Rejects silent transport-close truncation with [`CtaiError::StreamStateViolation`].
    pub fn finish_with_receipt(mut self) -> Result<VerifiedStreamReceipt, CtaiError> {
        if !self.finalized {
            return Err(CtaiError::StreamStateViolation);
        }
        let stream_id = self.stream_id.ok_or(CtaiError::StreamStateViolation)?;
        let plaintext_digest = core::mem::take(&mut self.plaintext_hasher).finalize_array::<32>();
        Ok(VerifiedStreamReceipt {
            stream_id,
            suite_id: S::ID,
            key_epoch: self.key.key_epoch(),
            total_chunks: self.chunks_opened,
            total_bytes: self.bytes_opened,
            plaintext_digest,
            consumed: false,
        })
    }
}
