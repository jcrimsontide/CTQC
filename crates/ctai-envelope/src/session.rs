//! Envelope Type `0x05 = SessionChannel`: high-frequency bidirectional post-quantum session
//! channel (`#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`).
//!
//! Combines:
//! - 1-RTT Triple-Hedge PQ KEM handshake (`initiate` / `accept_expanded`),
//! - Compact 36-byte fixed data framing with zero-allocation `seal_frame_into` / `open_frame_into`,
//! - Automatic QUIC-style 1-bit `Key Phase` forward-secrecy symmetric rotation (`<= 2^20` frames),
//! - `RFC 6479` 64-bit sliding anti-replay window (tolerating out-of-order UDP/QUIC delivery),
//! - Non-blocking async Triple-Hedge PQ Post-Compromise Security (PCS) rekey (`0 us` hot-path stall).

use alloc::vec;
use alloc::vec::Vec;
use ctai_aead::AeadSession;
use ctai_combiners::{
    ExpandedDecapsulationKey, SharedSecretMaster, decapsulate_expanded, encapsulate,
};
use ctai_primitives::drbg::CtaiRng;
use ctai_primitives::hash::Kmac256Hasher;
use ctai_primitives::{CtaiError, DecapsulationSeed, EncapsulationKey, MinimumPolicy};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::EnvelopeSuite;
use crate::wire::{
    COMMON_HEADER_BASE_BYTES, EnvelopeType, FLAG_SESSION_HANDSHAKE, FLAG_SESSION_KEY_PHASE,
    FLAG_SESSION_REKEY, MAGIC, MAX_STREAM_CHUNK_BYTES, VERSION_V1, parse_header, read_exact,
    read_u32_be, read_u64_be, write_header,
};

/// Fixed 8-byte wire session identifier embedded in every `0x05` frame.
pub const SESSION_ID_BYTES: usize = 8;

/// Fixed 36-byte wire header prefix for `0x05` data frames:
/// `common_header[16] || session_id[8] || seq[8] || pt_len[4]`.
pub const SESSION_DATA_HEADER_BYTES: usize = COMMON_HEADER_BASE_BYTES + SESSION_ID_BYTES + 8 + 4;

/// Maximum safe frames encrypted under a single symmetric key phase (`2^20 = 1,048,576`,
/// enforcing comfortable margin below QUIC `RFC 9001` §6.6 confidentiality limits).
pub const MAX_SESSION_KEY_PHASE_FRAMES: u64 = 1u64 << 20;

const DOM_SESS_INIT: &[u8] = b"CTAI-SESS-INIT-v1";
const DOM_SESS_PHASE: &[u8] = b"CTAI-SESS-PHASE-v1";
const DOM_SESS_PCS: &[u8] = b"CTAI-SESS-PCS-v1";
const DOM_SESS_AAD: &[u8] = b"CTAI-SESS-AAD-v1";

const DIR_C2S: u8 = 0x01;
const DIR_S2C: u8 = 0x02;

/// `RFC 6479` 64-bit sliding anti-replay window (`O(1)`, zero heap, zero divisions).
#[derive(Clone, Copy)]
struct ReplayWindow {
    initialized: bool,
    highest: u64,
    bitmap: u64,
}

impl ReplayWindow {
    const fn new() -> Self {
        Self {
            initialized: false,
            highest: 0,
            bitmap: 0,
        }
    }

    /// Pre-checks whether `seq` is fresh without mutating state (only call `accept` after AEAD succeeds!).
    #[inline]
    fn check(&self, seq: u64) -> Result<(), CtaiError> {
        if !self.initialized {
            return Ok(());
        }
        if seq > self.highest {
            return Ok(());
        }
        let diff = self.highest - seq;
        if diff >= 64 {
            return Err(CtaiError::StreamStateViolation);
        }
        if ((self.bitmap >> diff) & 1) != 0 {
            return Err(CtaiError::StreamStateViolation);
        }
        Ok(())
    }

    /// Commits an authenticated `seq` into the sliding replay window.
    #[inline]
    fn accept(&mut self, seq: u64) {
        if !self.initialized {
            self.initialized = true;
            self.highest = seq;
            self.bitmap = 1u64;
            return;
        }
        if seq > self.highest {
            let shift = seq - self.highest;
            if shift >= 64 {
                self.bitmap = 1u64;
            } else {
                self.bitmap = (self.bitmap << shift) | 1u64;
            }
            self.highest = seq;
        } else {
            let diff = self.highest - seq;
            if diff < 64 {
                self.bitmap |= 1u64 << diff;
            }
        }
    }
}

struct TrafficPhase<S: EnvelopeSuite> {
    aead: AeadSession<S>,
    base_iv: [u8; 32],
    generation: u64,
    phase_bit: bool,
}

impl<S: EnvelopeSuite> Drop for TrafficPhase<S> {
    fn drop(&mut self) {
        self.base_iv.zeroize();
    }
}

impl<S: EnvelopeSuite> ZeroizeOnDrop for TrafficPhase<S> {}

impl<S: EnvelopeSuite> TrafficPhase<S> {
    fn derive(
        ratchet_secret: &[u8; 64],
        session_id: &[u8; SESSION_ID_BYTES],
        dir: u8,
        generation: u64,
    ) -> Result<Self, CtaiError> {
        let mut mat = Zeroizing::new([0u8; 64]);
        let mut h = Kmac256Hasher::new(ratchet_secret, DOM_SESS_PHASE)?;
        h.update(&S::ID.to_be_bytes());
        h.update(session_id);
        h.update(&[dir]);
        h.update(&generation.to_be_bytes());
        h.finalize(&mut *mat);

        let (k_s, iv_s) = mat.split_at(32);
        let k_arr: [u8; 32] = k_s.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
        let mut base_iv = [0u8; 32];
        base_iv.copy_from_slice(iv_s);
        let aead = AeadSession::<S>::new(&k_arr)?;
        Ok(Self {
            aead,
            base_iv,
            generation,
            phase_bit: (generation & 1) != 0,
        })
    }

    #[inline]
    fn derive_nonce<'a>(&self, seq: u64, out: &'a mut [u8; 32]) -> Result<&'a [u8], CtaiError> {
        let n_len = S::AEAD_NONCE_BYTES;
        let dst = out.get_mut(..n_len).ok_or(CtaiError::InvalidKeyLength)?;
        let src = self
            .base_iv
            .get(..n_len)
            .ok_or(CtaiError::InvalidKeyLength)?;
        dst.copy_from_slice(src);
        let seq_be = seq.to_be_bytes();
        let tail_start = n_len.saturating_sub(8);
        if let Some(tail) = dst.get_mut(tail_start..) {
            for (d, &m) in tail.iter_mut().zip(seq_be.iter()) {
                *d ^= m;
            }
        }
        Ok(dst)
    }
}

/// Pending async Triple-Hedge PQ PCS rekey handle computed off the hot path (`ZeroizeOnDrop`).
#[derive(ZeroizeOnDrop)]
pub struct PendingPqRekey<S: EnvelopeSuite> {
    ss_rekey: SharedSecretMaster,
    rekey_epoch: u64,
    _marker: core::marker::PhantomData<S>,
}

impl<S: EnvelopeSuite> PendingPqRekey<S> {
    /// Returns the monotonic PQ rekey epoch identifier bound to this rekey exchange.
    #[inline]
    pub const fn rekey_epoch(&self) -> u64 {
        self.rekey_epoch
    }
}

/// Bidirectional high-frequency post-quantum `0x05 = SessionChannel` (`ZeroizeOnDrop`).
///
/// Deliberately omits `Clone` and `Debug` to prevent accidental nonce-state duplication.
pub struct SessionChannel<S: EnvelopeSuite> {
    session_id: [u8; SESSION_ID_BYTES],
    key_epoch: u32,
    tx_dir: u8,
    rx_dir: u8,
    aad: Vec<u8>,
    ratchet_secret: [u8; 64],
    pq_rekey_epoch: u64,
    tx_phase: TrafficPhase<S>,
    tx_seq: u64,
    tx_frames_in_phase: u64,
    key_phase_limit: u64,
    rx_prev: Option<TrafficPhase<S>>,
    rx_curr: TrafficPhase<S>,
    rx_next: TrafficPhase<S>,
    rx_replay: ReplayWindow,
    max_envelope_bytes: usize,
}

impl<S: EnvelopeSuite> Drop for SessionChannel<S> {
    fn drop(&mut self) {
        self.ratchet_secret.zeroize();
    }
}

impl<S: EnvelopeSuite> ZeroizeOnDrop for SessionChannel<S> {}

impl<S: EnvelopeSuite> SessionChannel<S> {
    /// Initiates a 1-RTT Triple-Hedge PQ `0x05` session to `responder_ek`, returning
    /// `(session_channel, handshake_wire_bytes)`.
    pub fn initiate<R: CtaiRng>(
        rng: &mut R,
        responder_ek: &EncapsulationKey<S>,
        aad: &[u8],
        policy: &MinimumPolicy,
    ) -> Result<(Self, Vec<u8>), CtaiError> {
        if policy.require_sender_signature {
            return Err(CtaiError::PolicyViolation);
        }
        policy.check_suite::<S>(responder_ek.key_epoch(), false)?;

        let (kem_ct, ss) = encapsulate(responder_ek, rng)?;
        let mut session_id = [0u8; SESSION_ID_BYTES];
        rng.fill_bytes(&mut session_id)?;

        let ratchet_secret = derive_initial_ratchet::<S>(
            &ss,
            &session_id,
            responder_ek.key_epoch(),
            responder_ek.as_wire_bytes(),
            &kem_ct,
            aad,
        )?;

        let mut hs =
            Vec::with_capacity(COMMON_HEADER_BASE_BYTES + SESSION_ID_BYTES + 4 + kem_ct.len());
        write_header(
            &mut hs,
            EnvelopeType::SessionChannel,
            S::ID,
            responder_ek.key_epoch(),
            FLAG_SESSION_HANDSHAKE,
            &[],
        )?;
        hs.extend_from_slice(&session_id);
        let kem_len = u32::try_from(kem_ct.len()).map_err(|_| CtaiError::MalformedHeader)?;
        hs.extend_from_slice(&kem_len.to_be_bytes());
        hs.extend_from_slice(&kem_ct);
        if hs.len() > policy.max_envelope_bytes {
            return Err(CtaiError::MalformedHeader);
        }

        let channel = Self::from_ratchet(
            session_id,
            responder_ek.key_epoch(),
            DIR_C2S,
            DIR_S2C,
            aad.to_vec(),
            *ratchet_secret,
            policy.max_envelope_bytes,
        )?;
        Ok((channel, hs))
    }

    /// Accepts a 1-RTT `0x05` session handshake using a cached [`ExpandedDecapsulationKey<S>`].
    pub fn accept_expanded(
        responder_dk: &ExpandedDecapsulationKey<S>,
        handshake_wire: &[u8],
        aad: &[u8],
        policy: &MinimumPolicy,
    ) -> Result<Self, CtaiError> {
        if policy.require_sender_signature {
            return Err(CtaiError::PolicyViolation);
        }
        if handshake_wire.len() > policy.max_envelope_bytes {
            return Err(CtaiError::MalformedHeader);
        }
        let mut cursor = handshake_wire;
        let header = parse_header::<S>(&mut cursor)?;
        if header.envelope_type != EnvelopeType::SessionChannel
            || header.flags != FLAG_SESSION_HANDSHAKE
        {
            return Err(CtaiError::MalformedHeader);
        }
        policy.check_suite::<S>(header.key_epoch, false)?;
        if header.key_epoch != responder_dk.key_epoch() {
            return Err(CtaiError::KeyEpochExpired);
        }

        let sid_slice = read_exact(&mut cursor, SESSION_ID_BYTES)?;
        let session_id: [u8; SESSION_ID_BYTES] = sid_slice
            .try_into()
            .map_err(|_| CtaiError::MalformedHeader)?;
        let kem_len =
            usize::try_from(read_u32_be(&mut cursor)?).map_err(|_| CtaiError::MalformedHeader)?;
        let kem_ct = read_exact(&mut cursor, kem_len)?;
        if !cursor.is_empty() {
            return Err(CtaiError::MalformedHeader);
        }

        let ss = decapsulate_expanded(responder_dk, kem_ct)
            .map_err(|_| CtaiError::AuthenticationFailed)?;
        let ratchet_secret = derive_initial_ratchet::<S>(
            &ss,
            &session_id,
            responder_dk.key_epoch(),
            responder_dk.encapsulation_key().as_wire_bytes(),
            kem_ct,
            aad,
        )?;

        Self::from_ratchet(
            session_id,
            responder_dk.key_epoch(),
            DIR_S2C,
            DIR_C2S,
            aad.to_vec(),
            *ratchet_secret,
            policy.max_envelope_bytes,
        )
    }

    /// Accepts a 1-RTT `0x05` session handshake from a seed-only [`DecapsulationSeed<S>`].
    pub fn accept(
        responder_sk: &DecapsulationSeed<S>,
        handshake_wire: &[u8],
        aad: &[u8],
        policy: &MinimumPolicy,
    ) -> Result<Self, CtaiError> {
        let dk = ExpandedDecapsulationKey::from_seed(responder_sk)?;
        Self::accept_expanded(&dk, handshake_wire, aad, policy)
    }

    fn from_ratchet(
        session_id: [u8; SESSION_ID_BYTES],
        key_epoch: u32,
        tx_dir: u8,
        rx_dir: u8,
        aad: Vec<u8>,
        ratchet_secret: [u8; 64],
        max_envelope_bytes: usize,
    ) -> Result<Self, CtaiError> {
        let tx_phase = TrafficPhase::derive(&ratchet_secret, &session_id, tx_dir, 0)?;
        let rx_curr = TrafficPhase::derive(&ratchet_secret, &session_id, rx_dir, 0)?;
        let rx_next = TrafficPhase::derive(&ratchet_secret, &session_id, rx_dir, 1)?;
        Ok(Self {
            session_id,
            key_epoch,
            tx_dir,
            rx_dir,
            aad,
            ratchet_secret,
            pq_rekey_epoch: 0,
            tx_phase,
            tx_seq: 0,
            tx_frames_in_phase: 0,
            key_phase_limit: MAX_SESSION_KEY_PHASE_FRAMES,
            rx_prev: None,
            rx_curr,
            rx_next,
            rx_replay: ReplayWindow::new(),
            max_envelope_bytes,
        })
    }

    /// Configures a stricter symmetric `Key Phase` rotation threshold (`1..=2^20` frames).
    pub fn with_key_phase_limit(mut self, limit: u64) -> Result<Self, CtaiError> {
        if limit == 0 || limit > MAX_SESSION_KEY_PHASE_FRAMES {
            return Err(CtaiError::PolicyViolation);
        }
        self.key_phase_limit = limit;
        Ok(self)
    }

    /// Returns the 8-byte wire session identifier.
    #[inline]
    pub const fn session_id(&self) -> &[u8; SESSION_ID_BYTES] {
        &self.session_id
    }

    /// Returns the current outbound symmetric key-phase generation counter.
    #[inline]
    pub const fn tx_phase_generation(&self) -> u64 {
        self.tx_phase.generation
    }

    /// Returns the current inbound symmetric key-phase generation counter.
    #[inline]
    pub const fn rx_phase_generation(&self) -> u64 {
        self.rx_curr.generation
    }

    /// Returns the current async PQ PCS rekey epoch (`0` initially, incremented per PQ rekey).
    #[inline]
    pub const fn pq_rekey_epoch(&self) -> u64 {
        self.pq_rekey_epoch
    }

    /// Exact wire length produced when sealing `plaintext_len` bytes on this session.
    #[inline]
    pub fn frame_wire_len(plaintext_len: usize) -> Result<usize, CtaiError> {
        if plaintext_len > MAX_STREAM_CHUNK_BYTES {
            return Err(CtaiError::StreamStateViolation);
        }
        SESSION_DATA_HEADER_BYTES
            .checked_add(plaintext_len)
            .and_then(|n| n.checked_add(S::WIRE_TAG_BYTES))
            .ok_or(CtaiError::MalformedHeader)
    }

    /// Zero-allocation hot-path frame seal writing `header[36] || ct || tag` directly into `out`.
    ///
    /// Automatically flips the 1-bit QUIC `Key Phase` and ratchets the outbound symmetric key
    /// whenever `tx_frames_in_phase >= key_phase_limit`.
    pub fn seal_frame_into(
        &mut self,
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CtaiError> {
        let wire_len = Self::frame_wire_len(plaintext.len())?;
        if wire_len > self.max_envelope_bytes {
            return Err(CtaiError::MalformedHeader);
        }
        if out.len() < wire_len {
            return Err(CtaiError::InvalidKeyLength);
        }

        // Rotate symmetric TX key phase automatically at the configured threshold (<= 2^20 frames)
        if self.tx_frames_in_phase >= self.key_phase_limit {
            let next_gen = self
                .tx_phase
                .generation
                .checked_add(1)
                .ok_or(CtaiError::StreamStateViolation)?;
            self.tx_phase = TrafficPhase::derive(
                &self.ratchet_secret,
                &self.session_id,
                self.tx_dir,
                next_gen,
            )?;
            self.tx_frames_in_phase = 0;
        }

        let seq = self.tx_seq;
        let flags = if self.tx_phase.phase_bit {
            FLAG_SESSION_KEY_PHASE
        } else {
            0x0000
        };
        let pt_len_u32 = u32::try_from(plaintext.len()).map_err(|_| CtaiError::MalformedHeader)?;

        let dst_all = out.get_mut(..wire_len).ok_or(CtaiError::InvalidKeyLength)?;
        let (hdr, body) = dst_all.split_at_mut(SESSION_DATA_HEADER_BYTES);

        // Write fixed 36-byte header directly into caller buffer
        if let Some(s) = hdr.get_mut(0..4) {
            s.copy_from_slice(MAGIC);
        }
        if let Some(s) = hdr.get_mut(4..6) {
            s.copy_from_slice(&[VERSION_V1, EnvelopeType::SessionChannel as u8]);
        }
        if let Some(s) = hdr.get_mut(6..8) {
            s.copy_from_slice(&S::ID.to_be_bytes());
        }
        if let Some(s) = hdr.get_mut(8..12) {
            s.copy_from_slice(&self.key_epoch.to_be_bytes());
        }
        if let Some(s) = hdr.get_mut(12..14) {
            s.copy_from_slice(&flags.to_be_bytes());
        }
        if let Some(s) = hdr.get_mut(14..16) {
            s.copy_from_slice(&0u16.to_be_bytes());
        }
        if let Some(s) = hdr.get_mut(16..24) {
            s.copy_from_slice(&self.session_id);
        }
        if let Some(s) = hdr.get_mut(24..32) {
            s.copy_from_slice(&seq.to_be_bytes());
        }
        if let Some(s) = hdr.get_mut(32..36) {
            s.copy_from_slice(&pt_len_u32.to_be_bytes());
        }

        let (ct_slot, tag_slot) = body.split_at_mut(plaintext.len());
        ct_slot.copy_from_slice(plaintext);

        let mut nonce_buf = [0u8; 32];
        let nonce = self.tx_phase.derive_nonce(seq, &mut nonce_buf)?;

        let ext_len_be = (self.aad.len() as u64).to_be_bytes();
        let aad_parts: [&[u8]; 4] = [DOM_SESS_AAD, hdr, &ext_len_be, &self.aad];
        if let Err(err) = self
            .tx_phase
            .aead
            .seal_in_place_parts(nonce, &aad_parts, None, ct_slot, tag_slot)
        {
            dst_all.zeroize();
            return Err(err);
        }

        self.tx_seq = seq.checked_add(1).ok_or(CtaiError::StreamStateViolation)?;
        self.tx_frames_in_phase = self.tx_frames_in_phase.saturating_add(1);
        Ok(wire_len)
    }

    /// Convenience allocating wrapper over [`Self::seal_frame_into`].
    pub fn seal_frame(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CtaiError> {
        let len = Self::frame_wire_len(plaintext.len())?;
        let mut out = vec![0u8; len];
        let written = self.seal_frame_into(plaintext, &mut out)?;
        out.truncate(written);
        Ok(out)
    }

    /// Zero-allocation hot-path frame open verifying session ID, `RFC 6479` replay window,
    /// `Key Phase` key selection, and AEAD + `CMT-4` authentication directly into `out`.
    pub fn open_frame_into(&mut self, frame: &[u8], out: &mut [u8]) -> Result<usize, CtaiError> {
        if frame.len() < SESSION_DATA_HEADER_BYTES || frame.len() > self.max_envelope_bytes {
            return Err(CtaiError::MalformedHeader);
        }
        let mut cursor = frame;
        let header = parse_header::<S>(&mut cursor)?;
        if header.envelope_type != EnvelopeType::SessionChannel
            || (header.flags & !FLAG_SESSION_KEY_PHASE) != 0
            || header.header_len != COMMON_HEADER_BASE_BYTES
        {
            return Err(CtaiError::MalformedHeader);
        }
        if header.key_epoch != self.key_epoch {
            return Err(CtaiError::KeyEpochExpired);
        }

        let sid = read_exact(&mut cursor, SESSION_ID_BYTES)?;
        if sid != self.session_id.as_slice() {
            return Err(CtaiError::StreamStateViolation);
        }
        let seq = read_u64_be(&mut cursor)?;
        let pt_len =
            usize::try_from(read_u32_be(&mut cursor)?).map_err(|_| CtaiError::MalformedHeader)?;
        if pt_len > MAX_STREAM_CHUNK_BYTES {
            return Err(CtaiError::MalformedHeader);
        }
        let ciphertext = read_exact(&mut cursor, pt_len)?;
        let wire_tag = read_exact(&mut cursor, S::WIRE_TAG_BYTES)?;
        if !cursor.is_empty() {
            return Err(CtaiError::MalformedHeader);
        }

        // Pre-check replay window BEFORE decrypting (do not mutate until AEAD succeeds!)
        self.rx_replay.check(seq)?;

        let out_slice = out.get_mut(..pt_len).ok_or(CtaiError::InvalidKeyLength)?;
        let hdr = frame
            .get(..SESSION_DATA_HEADER_BYTES)
            .ok_or(CtaiError::MalformedHeader)?;
        let ext_len_be = (self.aad.len() as u64).to_be_bytes();
        let aad_parts: [&[u8]; 4] = [DOM_SESS_AAD, hdr, &ext_len_be, &self.aad];

        let wire_phase_bit = (header.flags & FLAG_SESSION_KEY_PHASE) != 0;
        let mut nonce_buf = [0u8; 32];

        // Select phase matching wire `key_phase` bit:
        // - If bit == rx_curr.phase_bit -> decrypt with rx_curr
        // - Else -> try rx_next first (advance on success); if that fails and rx_prev exists, try rx_prev (delayed out-of-order frame!)
        if wire_phase_bit == self.rx_curr.phase_bit {
            out_slice.copy_from_slice(ciphertext);
            let nonce = self.rx_curr.derive_nonce(seq, &mut nonce_buf)?;
            self.rx_curr
                .aead
                .open_in_place_parts(nonce, &aad_parts, None, out_slice, wire_tag)?;
        } else {
            out_slice.copy_from_slice(ciphertext);
            let next_nonce = self.rx_next.derive_nonce(seq, &mut nonce_buf)?;
            if self
                .rx_next
                .aead
                .open_in_place_parts(next_nonce, &aad_parts, None, out_slice, wire_tag)
                .is_ok()
            {
                // Authenticated transition to next symmetric key phase!
                let new_next_gen = self
                    .rx_next
                    .generation
                    .checked_add(1)
                    .ok_or(CtaiError::StreamStateViolation)?;
                let new_next = TrafficPhase::derive(
                    &self.ratchet_secret,
                    &self.session_id,
                    self.rx_dir,
                    new_next_gen,
                )?;
                let old_curr = core::mem::replace(
                    &mut self.rx_curr,
                    core::mem::replace(&mut self.rx_next, new_next),
                );
                self.rx_prev = Some(old_curr);
            } else if let Some(ref prev) = self.rx_prev {
                out_slice.copy_from_slice(ciphertext);
                let prev_nonce = prev.derive_nonce(seq, &mut nonce_buf)?;
                prev.aead
                    .open_in_place_parts(prev_nonce, &aad_parts, None, out_slice, wire_tag)?;
            } else {
                out_slice.zeroize();
                return Err(CtaiError::AuthenticationFailed);
            }
        }

        // Commit seq to RFC 6479 sliding replay window ONLY after authentication passes
        self.rx_replay.accept(seq);
        Ok(pt_len)
    }

    /// Convenience allocating wrapper over [`Self::open_frame_into`].
    pub fn open_frame(&mut self, frame: &[u8]) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
        if frame.len() < SESSION_DATA_HEADER_BYTES {
            return Err(CtaiError::MalformedHeader);
        }
        let len_bytes = frame.get(32..36).ok_or(CtaiError::MalformedHeader)?;
        let pt_len = usize::try_from(u32::from_be_bytes(
            len_bytes
                .try_into()
                .map_err(|_| CtaiError::MalformedHeader)?,
        ))
        .map_err(|_| CtaiError::MalformedHeader)?;
        if pt_len > MAX_STREAM_CHUNK_BYTES {
            return Err(CtaiError::MalformedHeader);
        }
        let mut pt = Zeroizing::new(vec![0u8; pt_len]);
        let written = self.open_frame_into(frame, &mut pt)?;
        pt.truncate(written);
        Ok(pt)
    }

    /// Prepares a non-blocking async Triple-Hedge PQ PCS rekey message (`0 us` stall on active
    /// traffic while the peer decapsulates). Call [`Self::activate_pq_rekey`] once acknowledged.
    pub fn initiate_pq_rekey<R: CtaiRng>(
        &self,
        rng: &mut R,
        peer_ek: &EncapsulationKey<S>,
    ) -> Result<(PendingPqRekey<S>, Vec<u8>), CtaiError> {
        let next_rekey_epoch = self
            .pq_rekey_epoch
            .checked_add(1)
            .ok_or(CtaiError::StreamStateViolation)?;
        let (kem_ct, ss_rekey) = encapsulate(peer_ek, rng)?;

        let mut msg =
            Vec::with_capacity(COMMON_HEADER_BASE_BYTES + SESSION_ID_BYTES + 8 + 4 + kem_ct.len());
        write_header(
            &mut msg,
            EnvelopeType::SessionChannel,
            S::ID,
            peer_ek.key_epoch(),
            FLAG_SESSION_REKEY,
            &[],
        )?;
        msg.extend_from_slice(&self.session_id);
        msg.extend_from_slice(&next_rekey_epoch.to_be_bytes());
        let kem_len = u32::try_from(kem_ct.len()).map_err(|_| CtaiError::MalformedHeader)?;
        msg.extend_from_slice(&kem_len.to_be_bytes());
        msg.extend_from_slice(&kem_ct);

        Ok((
            PendingPqRekey {
                ss_rekey,
                rekey_epoch: next_rekey_epoch,
                _marker: core::marker::PhantomData,
            },
            msg,
        ))
    }

    /// Activates a previously prepared [`PendingPqRekey<S>`], mixing fresh Triple-Hedge PQ
    /// entropy into `ratchet_secret` and advancing both TX and RX key phases atomically.
    pub fn activate_pq_rekey(&mut self, pending: PendingPqRekey<S>) -> Result<(), CtaiError> {
        if pending.rekey_epoch != self.pq_rekey_epoch.saturating_add(1) {
            return Err(CtaiError::StreamStateViolation);
        }
        self.mix_pcs_secret(&pending.ss_rekey, pending.rekey_epoch)
    }

    /// Applies an incoming `0x05` `FLAG_SESSION_REKEY` Triple-Hedge PQ PCS control message on
    /// the peer side using a cached [`ExpandedDecapsulationKey<S>`].
    pub fn apply_pq_rekey_expanded(
        &mut self,
        own_dk: &ExpandedDecapsulationKey<S>,
        rekey_wire: &[u8],
    ) -> Result<(), CtaiError> {
        if rekey_wire.len() > self.max_envelope_bytes {
            return Err(CtaiError::MalformedHeader);
        }
        let mut cursor = rekey_wire;
        let header = parse_header::<S>(&mut cursor)?;
        if header.envelope_type != EnvelopeType::SessionChannel
            || header.flags != FLAG_SESSION_REKEY
        {
            return Err(CtaiError::MalformedHeader);
        }
        let sid = read_exact(&mut cursor, SESSION_ID_BYTES)?;
        if sid != self.session_id.as_slice() {
            return Err(CtaiError::StreamStateViolation);
        }
        let rekey_epoch = read_u64_be(&mut cursor)?;
        if rekey_epoch != self.pq_rekey_epoch.saturating_add(1) {
            return Err(CtaiError::StreamStateViolation);
        }
        let kem_len =
            usize::try_from(read_u32_be(&mut cursor)?).map_err(|_| CtaiError::MalformedHeader)?;
        let kem_ct = read_exact(&mut cursor, kem_len)?;
        if !cursor.is_empty() {
            return Err(CtaiError::MalformedHeader);
        }

        let ss_rekey =
            decapsulate_expanded(own_dk, kem_ct).map_err(|_| CtaiError::AuthenticationFailed)?;
        self.mix_pcs_secret(&ss_rekey, rekey_epoch)
    }

    fn mix_pcs_secret(
        &mut self,
        ss_rekey: &SharedSecretMaster,
        rekey_epoch: u64,
    ) -> Result<(), CtaiError> {
        let mut next_ratchet = Zeroizing::new([0u8; 64]);
        let mut h = Kmac256Hasher::new(&self.ratchet_secret, DOM_SESS_PCS)?;
        h.update(&S::ID.to_be_bytes());
        h.update(&self.session_id);
        h.update(&rekey_epoch.to_be_bytes());
        h.update(ss_rekey.as_bytes());
        h.finalize(&mut *next_ratchet);

        self.ratchet_secret = *next_ratchet;
        self.pq_rekey_epoch = rekey_epoch;

        // Advance TX phase & precompute fresh RX next/curr under the post-compromise ratchet
        let next_tx_gen = self
            .tx_phase
            .generation
            .checked_add(1)
            .ok_or(CtaiError::StreamStateViolation)?;
        self.tx_phase = TrafficPhase::derive(
            &self.ratchet_secret,
            &self.session_id,
            self.tx_dir,
            next_tx_gen,
        )?;
        self.tx_frames_in_phase = 0;

        let next_rx_gen = self
            .rx_curr
            .generation
            .checked_add(1)
            .ok_or(CtaiError::StreamStateViolation)?;
        self.rx_next = TrafficPhase::derive(
            &self.ratchet_secret,
            &self.session_id,
            self.rx_dir,
            next_rx_gen,
        )?;
        Ok(())
    }
}

fn derive_initial_ratchet<S: EnvelopeSuite>(
    ss: &SharedSecretMaster,
    session_id: &[u8; SESSION_ID_BYTES],
    key_epoch: u32,
    ek_wire: &[u8],
    kem_ct: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<[u8; 64]>, CtaiError> {
    let mut out = Zeroizing::new([0u8; 64]);
    let mut h = Kmac256Hasher::new(ss.as_bytes(), DOM_SESS_INIT)?;
    h.update(&S::ID.to_be_bytes());
    h.update(&key_epoch.to_be_bytes());
    h.update(session_id);
    h.update(&(ek_wire.len() as u64).to_be_bytes());
    h.update(ek_wire);
    h.update(&(kem_ct.len() as u64).to_be_bytes());
    h.update(kem_ct);
    h.update(&(aad.len() as u64).to_be_bytes());
    h.update(aad);
    h.finalize(&mut *out);
    Ok(out)
}
