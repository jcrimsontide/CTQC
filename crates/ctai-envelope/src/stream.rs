//! Envelope Type `0x04 = StreamChunk` stateful `StreamSealer<S>` & `StreamOpener<S>` (`SPEC.md` §2.6 & §5).

use alloc::vec;
use alloc::vec::Vec;
use core::marker::PhantomData;

use ctai_aead::{derive_cnsa_stream_nonce, open_detached, seal_detached};
use ctai_combiners::{decapsulate, encapsulate, keygen_from_seed};
use ctai_primitives::drbg::CtaiRng;
use ctai_primitives::{CtaiError, DecapsulationSeed, EncapsulationKey, MinimumPolicy, SuiteId};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::EnvelopeSuite;
use crate::wire::{
    COMMON_HEADER_BASE_BYTES, EnvelopeType, MAX_STREAM_CHUNK_BYTES, build_a_canon,
    derive_root_aead_material, parse_header, read_exact, read_u8, read_u32_be, read_u64_be,
    write_header,
};

const STREAM_ID_BYTES: usize = 16;

/// Non-`Clone` stateful stream sealer retaining ephemeral KEM root key & monotonic `chunk_seq`.
///
/// # Security Note (`Cnsa2Strict` / `0x0301`)
/// `Cnsa2Strict` uses deterministic non-MRAE `AES-256-GCM` XOR stream nonces
/// (`base_iv XOR (0 || u64be(chunk_seq))`, `SP 800-38D` §8). A live `StreamSealer<Cnsa2Strict>`
/// MUST NEVER be VM-snapshotted, process-forked, or live-migrated mid-stream: resuming two
/// divergent continuations from the same `(k_root, next_seq)` repeats an `AES-256-GCM` nonce
/// and catastrophically compromises confidentiality and integrity. Use an MRAE suite
/// (`0x0102`/`0x0101`) or re-key a fresh stream across any snapshot/migration boundary.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct StreamSealer<S: EnvelopeSuite> {
    k_root: [u8; 32],
    cnsa_base_iv: Option<[u8; 12]>,
    #[zeroize(skip)]
    stream_id: [u8; STREAM_ID_BYTES],
    #[zeroize(skip)]
    key_epoch: u32,
    #[zeroize(skip)]
    initial_kem_ct: Option<Vec<u8>>,
    #[zeroize(skip)]
    aad: Vec<u8>,
    #[zeroize(skip)]
    next_seq: u64,
    #[zeroize(skip)]
    bytes_sealed: u64,
    #[zeroize(skip)]
    max_stream_bytes: u64,
    #[zeroize(skip)]
    max_envelope_bytes: usize,
    #[zeroize(skip)]
    finalized: bool,
    #[zeroize(skip)]
    _suite: PhantomData<S>,
}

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
        if policy.require_sender_signature {
            return Err(CtaiError::PolicyViolation);
        }
        policy.check_suite::<S>(recipient_pk.key_epoch(), false)?;

        let (kem_ct, ss) = encapsulate(recipient_pk, rng)?;
        let (k_root, cnsa_base_iv) =
            derive_root_aead_material(&ss, EnvelopeType::StreamChunk, recipient_pk, &kem_ct)?;

        let mut stream_id = [0u8; STREAM_ID_BYTES];
        rng.fill_bytes(&mut stream_id)?;

        Ok(Self {
            k_root: *k_root,
            cnsa_base_iv,
            stream_id,
            key_epoch: recipient_pk.key_epoch(),
            initial_kem_ct: Some(kem_ct),
            aad: aad.to_vec(),
            next_seq: 0,
            bytes_sealed: 0,
            max_stream_bytes: policy.max_stream_bytes,
            max_envelope_bytes: policy.max_envelope_bytes,
            finalized: false,
            _suite: PhantomData,
        })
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
        if self.finalized {
            return Err(CtaiError::StreamStateViolation);
        }
        if plaintext.len() > MAX_STREAM_CHUNK_BYTES {
            return Err(CtaiError::StreamStateViolation);
        }
        let next_bytes = self
            .bytes_sealed
            .checked_add(plaintext.len() as u64)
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
        let pt_len_u64 = u64::try_from(plaintext.len()).map_err(|_| CtaiError::MalformedHeader)?;
        let projected_len = COMMON_HEADER_BASE_BYTES
            .checked_add(STREAM_ID_BYTES)
            .and_then(|n| n.checked_add(8))
            .and_then(|n| n.checked_add(1))
            .and_then(|n| n.checked_add(kem_part))
            .and_then(|n| n.checked_add(S::AEAD_NONCE_BYTES))
            .and_then(|n| n.checked_add(8))
            .and_then(|n| n.checked_add(plaintext.len()))
            .and_then(|n| n.checked_add(S::WIRE_TAG_BYTES))
            .ok_or(CtaiError::MalformedHeader)?;
        if projected_len > self.max_envelope_bytes {
            return Err(CtaiError::MalformedHeader);
        }

        let aead_nonce = if let Some(base_iv) = self.cnsa_base_iv {
            derive_cnsa_stream_nonce(&base_iv, self.next_seq)?.to_vec()
        } else {
            let mut n = vec![0u8; S::AEAD_NONCE_BYTES];
            rng.fill_bytes(&mut n)?;
            n
        };

        let mut out = Vec::with_capacity(projected_len);
        write_header(
            &mut out,
            EnvelopeType::StreamChunk,
            S::ID,
            self.key_epoch,
            0x0000,
            &[],
        )?;
        out.extend_from_slice(&self.stream_id);
        out.extend_from_slice(&self.next_seq.to_be_bytes());
        out.push(u8::from(is_final));

        if self.next_seq == 0 {
            let kem_ct = self
                .initial_kem_ct
                .as_deref()
                .ok_or(CtaiError::StreamStateViolation)?;
            let kem_ct_len = u32::try_from(kem_ct.len()).map_err(|_| CtaiError::MalformedHeader)?;
            out.extend_from_slice(&kem_ct_len.to_be_bytes());
            out.extend_from_slice(kem_ct);
        }

        out.extend_from_slice(&aead_nonce);
        out.extend_from_slice(&pt_len_u64.to_be_bytes());

        let a_canon = build_a_canon(&out, &self.aad);
        let (ct, wire_tag) = seal_detached::<S>(&self.k_root, &aead_nonce, &a_canon, plaintext)?;
        out.extend_from_slice(&ct);
        out.extend_from_slice(&wire_tag);

        if out.len() > self.max_envelope_bytes {
            // Poison sealer so a post-seal failure can never permit nonce reuse on retry.
            self.finalized = true;
            return Err(CtaiError::MalformedHeader);
        }

        // Commit state updates only after sealing succeeds
        let next_seq = match self.next_seq.checked_add(1) {
            Some(next) => next,
            None => {
                self.finalized = true;
                return Err(CtaiError::StreamStateViolation);
            }
        };
        if self.next_seq == 0 {
            self.initial_kem_ct = None;
        }
        self.next_seq = next_seq;
        self.bytes_sealed = next_bytes;
        self.finalized = is_final;
        Ok(out)
    }
}

/// Non-`Clone` stateful stream opener enforcing monotonic `chunk_seq`, `stream_id` consistency,
/// aggregate byte caps, rejection of post-final chunks, and mandatory `finish()` confirmation.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct StreamOpener<'a, S: EnvelopeSuite> {
    #[zeroize(skip)]
    recipient_sk: &'a DecapsulationSeed<S>,
    #[zeroize(skip)]
    expected_aad: Vec<u8>,
    #[zeroize(skip)]
    policy: MinimumPolicy,
    k_root: Option<[u8; 32]>,
    cnsa_base_iv: Option<[u8; 12]>,
    #[zeroize(skip)]
    stream_id: Option<[u8; STREAM_ID_BYTES]>,
    #[zeroize(skip)]
    expected_seq: u64,
    #[zeroize(skip)]
    bytes_opened: u64,
    #[zeroize(skip)]
    finalized: bool,
}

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
            recipient_sk,
            expected_aad,
            policy,
            k_root: None,
            cnsa_base_iv: None,
            stream_id: None,
            expected_seq: 0,
            bytes_opened: 0,
            finalized: false,
        })
    }

    /// Authenticates and decrypts the next sequential chunk, rejecting replay, reordering,
    /// cross-stream splicing, post-final writes, and byte-cap violations.
    pub fn open_chunk(&mut self, chunk_wire: &[u8]) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
        if self.finalized {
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
        if header.key_epoch != self.recipient_sk.key_epoch() {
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

        let (k_root, cnsa_iv) = if let Some(kem_ct) = kem_ct_opt {
            let recipient_ek =
                keygen_from_seed(self.recipient_sk).map_err(|_| CtaiError::AuthenticationFailed)?;
            let ss = decapsulate(self.recipient_sk, &recipient_ek, kem_ct)
                .map_err(|_| CtaiError::AuthenticationFailed)?;
            derive_root_aead_material(&ss, EnvelopeType::StreamChunk, &recipient_ek, kem_ct)
                .map_err(|_| CtaiError::AuthenticationFailed)?
        } else {
            let k = self.k_root.ok_or(CtaiError::StreamStateViolation)?;
            (Zeroizing::new(k), self.cnsa_base_iv)
        };

        let expected_cnsa_nonce = if S::ID == SuiteId::Cnsa2Strict {
            let base_iv = cnsa_iv.ok_or(CtaiError::StreamStateViolation)?;
            Some(derive_cnsa_stream_nonce(&base_iv, chunk_seq)?)
        } else {
            None
        };

        let a_canon = build_a_canon(wire_prefix, &self.expected_aad);
        let open_res = open_detached::<S>(&k_root, aead_nonce, &a_canon, ciphertext, wire_tag);

        let nonce_ok = match expected_cnsa_nonce {
            Some(exp) => aead_nonce.ct_eq(&exp),
            None => Choice::from(1u8),
        };
        let aead_ok = Choice::from(u8::from(open_res.is_ok()));

        let pt = match (bool::from(nonce_ok & aead_ok), open_res) {
            (true, Ok(pt)) => pt,
            (_, Ok(mut pt)) => {
                pt.zeroize();
                return Err(CtaiError::AuthenticationFailed);
            }
            (_, Err(_)) => return Err(CtaiError::AuthenticationFailed),
        };

        // Atomic state transition ONLY after cryptographic authentication succeeds
        if chunk_seq == 0 {
            self.k_root = Some(*k_root);
            self.cnsa_base_iv = cnsa_iv;
            self.stream_id = Some(stream_id);
        }
        self.expected_seq = self
            .expected_seq
            .checked_add(1)
            .ok_or(CtaiError::StreamStateViolation)?;
        self.bytes_opened = next_bytes;
        self.finalized = is_final;
        Ok(pt)
    }

    /// Consumes the opener and verifies the terminal `is_final == 1` chunk was authenticated.
    ///
    /// Rejects silent transport-close truncation with [`CtaiError::StreamStateViolation`].
    pub fn finish(self) -> Result<(), CtaiError> {
        if self.finalized {
            Ok(())
        } else {
            Err(CtaiError::StreamStateViolation)
        }
    }
}
