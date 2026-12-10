//! Envelope Type `0x05 = SessionChannel`: high-frequency bidirectional post-quantum session
//! channel (`#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`).
//!
//! Combines:
//! - Genuine 2-flight 1-RTT Triple-Hedge PQ KEM handshake (`initiate` -> `accept_expanded` ->
//!   `PendingSessionInitiator::finish`) with fresh responder entropy and constant-time key
//!   confirmation, preventing replay-induced nonce reuse on nonce-sensitive suites,
//! - Compact 40-byte fixed data framing (`common_header[16] || session_id[8] || rekey_epoch[4] ||
//!   seq[8] || pt_len[4]`) with zero-allocation `seal_frame_into` / `open_frame_into`,
//! - One-way directional symmetric `Key Phase` chain ratchets (`64..=2^20` frames) providing
//!   per-phase forward secrecy, bounded forward catch-up across lost phases, and prompt wipe of
//!   retired receive phases once the 64-frame replay window closes,
//! - `RFC 6479` 64-bit sliding anti-replay window (tolerating out-of-order UDP/QUIC delivery),
//! - Initiator-owned single-flight authenticated non-blocking async Triple-Hedge PQ
//!   Post-Compromise Security (PCS) rekey (`0 us` hot-path stall) with explicit wire `rekey_epoch`
//!   tracking.

use alloc::vec;
use alloc::vec::Vec;
use ctai_aead::AeadSession;
use ctai_combiners::{
    ExpandedDecapsulationKey, SharedSecretMaster, decapsulate_expanded, encapsulate,
};
use ctai_primitives::drbg::CtaiRng;
use ctai_primitives::hash::{Kmac256KeyedState, sha3_512};
use ctai_primitives::{CtaiError, DecapsulationSeed, EncapsulationKey, MinimumPolicy, ct_eq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::EnvelopeSuite;
use crate::wire::{
    COMMON_HEADER_BASE_BYTES, EnvelopeType, FLAG_SESSION_HANDSHAKE, FLAG_SESSION_HANDSHAKE_ACK,
    FLAG_SESSION_KEY_PHASE, FLAG_SESSION_REKEY, MAGIC, MAX_STREAM_CHUNK_BYTES, VERSION_V1,
    parse_header, read_exact, read_u32_be, read_u64_be, write_header,
};

/// Fixed 8-byte wire session identifier embedded in every `0x05` frame.
pub const SESSION_ID_BYTES: usize = 8;

/// Fixed 40-byte wire header prefix for `0x05` data frames:
/// `common_header[16] || session_id[8] || rekey_epoch[4] || seq[8] || pt_len[4]`.
pub const SESSION_DATA_HEADER_BYTES: usize =
    COMMON_HEADER_BASE_BYTES + SESSION_ID_BYTES + 4 + 8 + 4;

/// Minimum symmetric `Key Phase` rotation threshold (`64` frames, matching the `RFC 6479`
/// 64-frame sliding anti-replay window so retired receive phases are pruned promptly once the
/// window advances past them).
pub const MIN_SESSION_KEY_PHASE_FRAMES: u64 = 64;

/// Maximum safe frames encrypted under a single symmetric key phase (`2^20 = 1,048,576`,
/// enforcing comfortable margin below QUIC `RFC 9001` §6.6 confidentiality limits).
pub const MAX_SESSION_KEY_PHASE_FRAMES: u64 = 1u64 << 20;

/// Maximum number of missed symmetric key-phase rotations recovered automatically on a single
/// strictly advancing authenticated frame.
const MAX_SESSION_PHASE_CATCHUP: u64 = 8;

/// Maximum number of prior receive phases retained concurrently for delayed out-of-order frames
/// across key-phase rotations and PCS epoch promotions.
const MAX_RETAINED_RX_PHASES: usize = 4;

const SESSION_HANDSHAKE_NONCE_BYTES: usize = 32;
const SESSION_CONFIRM_MAC_BYTES: usize = 32;
const SESSION_REKEY_MAC_BYTES: usize = 32;

/// Exact fixed wire length of the `FLAG_SESSION_HANDSHAKE_ACK` responder flight (`88 B`):
/// `common_header[16] || session_id[8] || responder_nonce[32] || confirm_mac[32]`.
const SESSION_SERVER_FINISH_BYTES: usize = COMMON_HEADER_BASE_BYTES
    + SESSION_ID_BYTES
    + SESSION_HANDSHAKE_NONCE_BYTES
    + SESSION_CONFIRM_MAC_BYTES;

const DOM_SESS_INIT: &[u8] = b"CTAI-SESS-INIT-v2";
const DOM_SESS_PHASE: &[u8] = b"CTAI-SESS-PHASE-v2";
const DOM_SESS_PCS: &[u8] = b"CTAI-SESS-PCS-v2";
const DOM_SESS_PCS_AUTH: &[u8] = b"CTAI-SESS-PCS-AUTH-v2";
const DOM_SESS_REKEY_MAC: &[u8] = b"CTAI-SESS-REKEY-MAC-v2";
const DOM_SESS_AAD: &[u8] = b"CTAI-SESS-AAD-v2";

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

    /// Pre-checks whether `seq` is fresh without mutating state (only call `accept` after AEAD succeeds).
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
    rekey_epoch: u32,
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
    /// Advances a directional chain secret by one irreversible forward-secrecy ratchet step,
    /// returning `(phase, next_chain_secret)`.
    fn step_chain(
        chain_secret: &Zeroizing<[u8; 64]>,
        session_id: &[u8; SESSION_ID_BYTES],
        dir: u8,
        rekey_epoch: u32,
        generation: u64,
    ) -> Result<(Self, Zeroizing<[u8; 64]>), CtaiError> {
        let mut mat = Zeroizing::new([0u8; 128]);
        let mut h = Kmac256KeyedState::new(&**chain_secret, DOM_SESS_PHASE)?.hasher();
        h.update(&S::ID.to_be_bytes());
        h.update(session_id);
        h.update(&[dir]);
        h.update(&rekey_epoch.to_be_bytes());
        h.update(&generation.to_be_bytes());
        h.finalize(&mut *mat);

        let (k_s, rest) = mat.split_at(32);
        let (iv_s, next_chain_s) = rest.split_at(32);

        let mut k_arr = Zeroizing::new([0u8; 32]);
        k_arr.copy_from_slice(k_s);
        let mut base_iv = [0u8; 32];
        base_iv.copy_from_slice(iv_s);
        let mut next_chain = Zeroizing::new([0u8; 64]);
        next_chain.copy_from_slice(next_chain_s);

        let aead = match AeadSession::<S>::new(&k_arr) {
            Ok(a) => a,
            Err(e) => {
                base_iv.zeroize();
                return Err(e);
            }
        };
        Ok((
            Self {
                aead,
                base_iv,
                rekey_epoch,
                generation,
                phase_bit: (generation & 1) != 0,
            },
            next_chain,
        ))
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

/// Retained prior receive phase held only until the 64-frame sliding replay window closes past
/// `retire_after_seq` (`ZeroizeOnDrop`).
struct RetainedRxPhase<S: EnvelopeSuite> {
    phase: TrafficPhase<S>,
    retire_after_seq: u64,
}

impl<S: EnvelopeSuite> ZeroizeOnDrop for RetainedRxPhase<S> {}

/// Pre-derived receive phase state for an upcoming async PQ PCS rekey epoch (`ZeroizeOnDrop`).
struct RxEpochState<S: EnvelopeSuite> {
    curr: TrafficPhase<S>,
    next: TrafficPhase<S>,
    chain_secret: Zeroizing<[u8; 64]>,
}

impl<S: EnvelopeSuite> ZeroizeOnDrop for RxEpochState<S> {}

impl<S: EnvelopeSuite> RxEpochState<S> {
    fn from_chain(
        rx_chain_init: &Zeroizing<[u8; 64]>,
        session_id: &[u8; SESSION_ID_BYTES],
        rx_dir: u8,
        rekey_epoch: u32,
    ) -> Result<Self, CtaiError> {
        let (curr, chain1) =
            TrafficPhase::step_chain(rx_chain_init, session_id, rx_dir, rekey_epoch, 0)?;
        let (next, chain2) = TrafficPhase::step_chain(&chain1, session_id, rx_dir, rekey_epoch, 1)?;
        Ok(Self {
            curr,
            next,
            chain_secret: chain2,
        })
    }
}

struct HandshakeSecrets {
    c2s_chain: Zeroizing<[u8; 64]>,
    s2c_chain: Zeroizing<[u8; 64]>,
    pcs_secret: Zeroizing<[u8; 64]>,
    confirm_mac: Zeroizing<[u8; SESSION_CONFIRM_MAC_BYTES]>,
}

struct RekeySecrets {
    pcs_secret: Zeroizing<[u8; 64]>,
    c2s_chain: Zeroizing<[u8; 64]>,
    s2c_chain: Zeroizing<[u8; 64]>,
}

struct ParsedDataFrame<'a> {
    hdr: &'a [u8],
    wire_phase_bit: bool,
    rekey_epoch: u32,
    seq: u64,
    pt_len: usize,
    ciphertext: &'a [u8],
    wire_tag: &'a [u8],
}

/// Half-open initiator handle awaiting the responder's `FLAG_SESSION_HANDSHAKE_ACK` confirmation
/// flight (`ZeroizeOnDrop`).
///
/// Deliberately omits `Clone` and `Debug` so a pending handshake cannot be duplicated or activated
/// twice. Call [`Self::finish`] once the responder returns `server_finish_wire` from
/// [`SessionChannel::accept_expanded`] or [`SessionChannel::accept`].
pub struct PendingSessionInitiator<S: EnvelopeSuite> {
    ss_master: SharedSecretMaster,
    session_id: [u8; SESSION_ID_BYTES],
    client_nonce: [u8; SESSION_HANDSHAKE_NONCE_BYTES],
    hello_transcript_dig: [u8; 64],
    ext_aad: Vec<u8>,
    policy: MinimumPolicy,
    key_epoch: u32,
    _marker: core::marker::PhantomData<S>,
}

impl<S: EnvelopeSuite> Drop for PendingSessionInitiator<S> {
    fn drop(&mut self) {
        self.session_id.zeroize();
        self.client_nonce.zeroize();
        self.hello_transcript_dig.zeroize();
    }
}

impl<S: EnvelopeSuite> ZeroizeOnDrop for PendingSessionInitiator<S> {}

impl<S: EnvelopeSuite> PendingSessionInitiator<S> {
    /// Returns the 8-byte wire session identifier proposed in `client_hello_wire`.
    #[inline]
    pub const fn session_id(&self) -> &[u8; SESSION_ID_BYTES] {
        &self.session_id
    }

    /// Completes the 2-flight 1-RTT handshake by authenticating `server_finish_wire`
    /// (`FLAG_SESSION_HANDSHAKE_ACK`, `88 B` fixed) in constant time and activating the
    /// initiator's [`SessionChannel<S>`].
    pub fn finish(mut self, server_finish_wire: &[u8]) -> Result<SessionChannel<S>, CtaiError> {
        if self.policy.is_production_v1_only() {
            return Err(CtaiError::PolicyViolation);
        }
        if server_finish_wire.len() != SESSION_SERVER_FINISH_BYTES
            || server_finish_wire.len() > self.policy.max_envelope_bytes
        {
            return Err(CtaiError::MalformedHeader);
        }
        let mut cursor = server_finish_wire;
        let header = parse_header::<S>(&mut cursor)?;
        if header.envelope_type != EnvelopeType::SessionChannel
            || header.flags != FLAG_SESSION_HANDSHAKE_ACK
            || header.header_len != COMMON_HEADER_BASE_BYTES
        {
            return Err(CtaiError::MalformedHeader);
        }
        if header.key_epoch != self.key_epoch {
            return Err(CtaiError::KeyEpochExpired);
        }
        let sid_slice = read_exact(&mut cursor, SESSION_ID_BYTES)?;
        if sid_slice != self.session_id.as_slice() {
            return Err(CtaiError::StreamStateViolation);
        }
        let resp_nonce_slice = read_exact(&mut cursor, SESSION_HANDSHAKE_NONCE_BYTES)?;
        let responder_nonce: [u8; SESSION_HANDSHAKE_NONCE_BYTES] = resp_nonce_slice
            .try_into()
            .map_err(|_| CtaiError::MalformedHeader)?;
        let confirm_mac = read_exact(&mut cursor, SESSION_CONFIRM_MAC_BYTES)?;
        if !cursor.is_empty() {
            return Err(CtaiError::MalformedHeader);
        }

        let secrets = derive_handshake_secrets::<S>(
            &self.ss_master,
            &self.session_id,
            &self.hello_transcript_dig,
            &responder_nonce,
        )?;
        if !ct_eq(confirm_mac, &*secrets.confirm_mac) {
            return Err(CtaiError::AuthenticationFailed);
        }

        let ext_aad = core::mem::take(&mut self.ext_aad);
        SessionChannel::from_directional_chains(
            self.session_id,
            self.key_epoch,
            DIR_C2S,
            DIR_S2C,
            ext_aad,
            &secrets.c2s_chain,
            &secrets.s2c_chain,
            secrets.pcs_secret,
            self.policy.max_envelope_bytes,
        )
    }
}

/// Pending async Triple-Hedge PQ PCS rekey handle computed off the hot path (`ZeroizeOnDrop`).
///
/// Deliberately omits `Clone` and `Debug`.
pub struct PendingPqRekey<S: EnvelopeSuite> {
    ss_rekey: SharedSecretMaster,
    session_id: [u8; SESSION_ID_BYTES],
    rekey_epoch: u32,
    attempt_id: u64,
    rekey_transcript_dig: [u8; 64],
    _marker: core::marker::PhantomData<S>,
}

impl<S: EnvelopeSuite> Drop for PendingPqRekey<S> {
    fn drop(&mut self) {
        self.session_id.zeroize();
        self.rekey_transcript_dig.zeroize();
    }
}

impl<S: EnvelopeSuite> ZeroizeOnDrop for PendingPqRekey<S> {}

impl<S: EnvelopeSuite> PendingPqRekey<S> {
    /// Returns the monotonic PQ rekey epoch identifier bound to this rekey exchange.
    #[inline]
    pub const fn rekey_epoch(&self) -> u32 {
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
    tx_chain_secret: Zeroizing<[u8; 64]>,
    rx_chain_secret: Zeroizing<[u8; 64]>,
    pcs_secret: Zeroizing<[u8; 64]>,
    pcs_epoch: u32,
    pending_local_rekey_epoch: Option<u32>,
    next_rekey_attempt_id: u64,
    pending_rekey_attempt_id: Option<u64>,
    tx_phase: TrafficPhase<S>,
    tx_seq: u64,
    tx_exhausted: bool,
    tx_frames_in_phase: u64,
    key_phase_limit: u64,
    rx_retained: Vec<RetainedRxPhase<S>>,
    rx_curr: TrafficPhase<S>,
    rx_next: TrafficPhase<S>,
    rx_pcs_pending: Option<RxEpochState<S>>,
    rx_replay: ReplayWindow,
    max_envelope_bytes: usize,
}

impl<S: EnvelopeSuite> ZeroizeOnDrop for SessionChannel<S> {}

impl<S: EnvelopeSuite> SessionChannel<S> {
    /// Initiates Flight 1 of a 2-flight 1-RTT Triple-Hedge PQ `0x05` session to `responder_ek`,
    /// returning `(pending_initiator, client_hello_wire)`.
    ///
    /// Pass `client_hello_wire` to the responder's [`Self::accept_expanded`] (or [`Self::accept`])
    /// and complete activation with [`PendingSessionInitiator::finish`].
    pub fn initiate<R: CtaiRng>(
        rng: &mut R,
        responder_ek: &EncapsulationKey<S>,
        ext_aad: &[u8],
        policy: &MinimumPolicy,
    ) -> Result<(PendingSessionInitiator<S>, Vec<u8>), CtaiError> {
        if policy.is_production_v1_only() || policy.require_sender_signature {
            return Err(CtaiError::PolicyViolation);
        }
        policy.check_suite::<S>(responder_ek.key_epoch(), false)?;

        let mut session_id = [0u8; SESSION_ID_BYTES];
        rng.fill_bytes(&mut session_id)?;
        let mut client_nonce = [0u8; SESSION_HANDSHAKE_NONCE_BYTES];
        rng.fill_bytes(&mut client_nonce)?;
        let (kem_ct, ss_master) = encapsulate(responder_ek, rng)?;

        let mut hs = Vec::with_capacity(
            COMMON_HEADER_BASE_BYTES
                + SESSION_ID_BYTES
                + SESSION_HANDSHAKE_NONCE_BYTES
                + 4
                + kem_ct.len(),
        );
        write_header(
            &mut hs,
            EnvelopeType::SessionChannel,
            S::ID,
            responder_ek.key_epoch(),
            FLAG_SESSION_HANDSHAKE,
            &[],
        )?;
        hs.extend_from_slice(&session_id);
        hs.extend_from_slice(&client_nonce);
        let kem_len = u32::try_from(kem_ct.len()).map_err(|_| CtaiError::MalformedHeader)?;
        hs.extend_from_slice(&kem_len.to_be_bytes());
        hs.extend_from_slice(&kem_ct);
        if hs.len() > policy.max_envelope_bytes {
            client_nonce.zeroize();
            return Err(CtaiError::MalformedHeader);
        }

        let hello_transcript_dig =
            compute_hello_transcript_digest(&hs, ext_aad, responder_ek.pk_bundle_digest());

        Ok((
            PendingSessionInitiator {
                ss_master,
                session_id,
                client_nonce,
                hello_transcript_dig,
                ext_aad: ext_aad.to_vec(),
                policy: *policy,
                key_epoch: responder_ek.key_epoch(),
                _marker: core::marker::PhantomData,
            },
            hs,
        ))
    }

    /// Accepts Flight 1 (`client_hello_wire`) of a 2-flight 1-RTT `0x05` session handshake using
    /// a cached [`ExpandedDecapsulationKey<S>`], mixing fresh responder entropy and returning
    /// `(session_channel, server_finish_wire)`.
    pub fn accept_expanded<R: CtaiRng>(
        rng: &mut R,
        responder_dk: &ExpandedDecapsulationKey<S>,
        client_hello_wire: &[u8],
        ext_aad: &[u8],
        policy: &MinimumPolicy,
    ) -> Result<(Self, Vec<u8>), CtaiError> {
        if policy.is_production_v1_only() || policy.require_sender_signature {
            return Err(CtaiError::PolicyViolation);
        }
        if client_hello_wire.len() > policy.max_envelope_bytes
            || SESSION_SERVER_FINISH_BYTES > policy.max_envelope_bytes
        {
            return Err(CtaiError::MalformedHeader);
        }
        let mut cursor = client_hello_wire;
        let header = parse_header::<S>(&mut cursor)?;
        if header.envelope_type != EnvelopeType::SessionChannel
            || header.flags != FLAG_SESSION_HANDSHAKE
            || header.header_len != COMMON_HEADER_BASE_BYTES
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
        let _client_nonce = read_exact(&mut cursor, SESSION_HANDSHAKE_NONCE_BYTES)?;
        let kem_len =
            usize::try_from(read_u32_be(&mut cursor)?).map_err(|_| CtaiError::MalformedHeader)?;
        let kem_ct = read_exact(&mut cursor, kem_len)?;
        if !cursor.is_empty() {
            return Err(CtaiError::MalformedHeader);
        }

        let mut responder_nonce = [0u8; SESSION_HANDSHAKE_NONCE_BYTES];
        rng.fill_bytes(&mut responder_nonce)?;

        let ss_master = decapsulate_expanded(responder_dk, kem_ct)
            .map_err(|_| CtaiError::AuthenticationFailed)?;
        let hello_transcript_dig = compute_hello_transcript_digest(
            client_hello_wire,
            ext_aad,
            responder_dk.encapsulation_key().pk_bundle_digest(),
        );
        let secrets = derive_handshake_secrets::<S>(
            &ss_master,
            &session_id,
            &hello_transcript_dig,
            &responder_nonce,
        )?;

        let mut server_finish = Vec::with_capacity(SESSION_SERVER_FINISH_BYTES);
        write_header(
            &mut server_finish,
            EnvelopeType::SessionChannel,
            S::ID,
            responder_dk.key_epoch(),
            FLAG_SESSION_HANDSHAKE_ACK,
            &[],
        )?;
        server_finish.extend_from_slice(&session_id);
        server_finish.extend_from_slice(&responder_nonce);
        server_finish.extend_from_slice(&*secrets.confirm_mac);

        let channel = Self::from_directional_chains(
            session_id,
            responder_dk.key_epoch(),
            DIR_S2C,
            DIR_C2S,
            ext_aad.to_vec(),
            &secrets.s2c_chain,
            &secrets.c2s_chain,
            secrets.pcs_secret,
            policy.max_envelope_bytes,
        )?;
        Ok((channel, server_finish))
    }

    /// Accepts Flight 1 (`client_hello_wire`) of a 2-flight 1-RTT `0x05` session handshake from a
    /// seed-only [`DecapsulationSeed<S>`], returning `(session_channel, server_finish_wire)`.
    pub fn accept<R: CtaiRng>(
        rng: &mut R,
        responder_sk: &DecapsulationSeed<S>,
        client_hello_wire: &[u8],
        ext_aad: &[u8],
        policy: &MinimumPolicy,
    ) -> Result<(Self, Vec<u8>), CtaiError> {
        if policy.is_production_v1_only() || policy.require_sender_signature {
            return Err(CtaiError::PolicyViolation);
        }
        policy.check_suite::<S>(responder_sk.key_epoch(), false)?;
        let dk = ExpandedDecapsulationKey::from_seed(responder_sk)?;
        Self::accept_expanded(rng, &dk, client_hello_wire, ext_aad, policy)
    }

    #[allow(clippy::too_many_arguments)]
    fn from_directional_chains(
        session_id: [u8; SESSION_ID_BYTES],
        key_epoch: u32,
        tx_dir: u8,
        rx_dir: u8,
        aad: Vec<u8>,
        tx_chain_init: &Zeroizing<[u8; 64]>,
        rx_chain_init: &Zeroizing<[u8; 64]>,
        pcs_secret: Zeroizing<[u8; 64]>,
        max_envelope_bytes: usize,
    ) -> Result<Self, CtaiError> {
        let (tx_phase, tx_chain_secret) =
            TrafficPhase::step_chain(tx_chain_init, &session_id, tx_dir, 0, 0)?;
        let rx_state = RxEpochState::from_chain(rx_chain_init, &session_id, rx_dir, 0)?;
        Ok(Self {
            session_id,
            key_epoch,
            tx_dir,
            rx_dir,
            aad,
            tx_chain_secret,
            rx_chain_secret: rx_state.chain_secret,
            pcs_secret,
            pcs_epoch: 0,
            pending_local_rekey_epoch: None,
            next_rekey_attempt_id: 1,
            pending_rekey_attempt_id: None,
            tx_phase,
            tx_seq: 0,
            tx_exhausted: false,
            tx_frames_in_phase: 0,
            key_phase_limit: MAX_SESSION_KEY_PHASE_FRAMES,
            rx_retained: Vec::new(),
            rx_curr: rx_state.curr,
            rx_next: rx_state.next,
            rx_pcs_pending: None,
            rx_replay: ReplayWindow::new(),
            max_envelope_bytes,
        })
    }

    /// Configures a stricter symmetric `Key Phase` rotation threshold (`64..=2^20` frames).
    ///
    /// Rejects values below [`MIN_SESSION_KEY_PHASE_FRAMES`] (`64`, matching the 64-frame sliding
    /// replay window) or above [`MAX_SESSION_KEY_PHASE_FRAMES`] with [`CtaiError::MalformedHeader`].
    pub fn with_key_phase_limit(mut self, limit: u64) -> Result<Self, CtaiError> {
        if !(MIN_SESSION_KEY_PHASE_FRAMES..=MAX_SESSION_KEY_PHASE_FRAMES).contains(&limit) {
            return Err(CtaiError::MalformedHeader);
        }
        self.key_phase_limit = limit;
        Ok(self)
    }

    /// Returns the 8-byte wire session identifier.
    #[inline]
    pub const fn session_id(&self) -> &[u8; SESSION_ID_BYTES] {
        &self.session_id
    }

    /// Returns the current outbound symmetric key-phase generation counter within the active PCS epoch.
    #[inline]
    pub const fn tx_phase_generation(&self) -> u64 {
        self.tx_phase.generation
    }

    /// Returns the current inbound symmetric key-phase generation counter within the active RX epoch.
    #[inline]
    pub const fn rx_phase_generation(&self) -> u64 {
        self.rx_curr.generation
    }

    /// Returns the current async PQ PCS rekey epoch (`0` initially, incremented per PQ rekey).
    #[inline]
    pub const fn pq_rekey_epoch(&self) -> u32 {
        self.pcs_epoch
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

    /// Zero-allocation hot-path frame seal writing `header[40] || ct || tag` directly into `out`.
    ///
    /// Automatically flips the 1-bit QUIC `Key Phase` and advances the one-way outbound symmetric
    /// chain ratchet whenever `tx_frames_in_phase >= key_phase_limit`.
    pub fn seal_frame_into(
        &mut self,
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CtaiError> {
        if self.tx_exhausted {
            return Err(CtaiError::StreamStateViolation);
        }
        let wire_len = Self::frame_wire_len(plaintext.len())?;
        if wire_len > self.max_envelope_bytes {
            return Err(CtaiError::MalformedHeader);
        }
        if out.len() < wire_len {
            return Err(CtaiError::InvalidKeyLength);
        }
        let pt_len_u32 = u32::try_from(plaintext.len()).map_err(|_| CtaiError::MalformedHeader)?;

        // Rotate symmetric TX key phase via one-way chain ratchet at the configured threshold.
        if self.tx_frames_in_phase >= self.key_phase_limit {
            let next_gen = self
                .tx_phase
                .generation
                .checked_add(1)
                .ok_or(CtaiError::StreamStateViolation)?;
            let (new_phase, next_chain) = TrafficPhase::step_chain(
                &self.tx_chain_secret,
                &self.session_id,
                self.tx_dir,
                self.tx_phase.rekey_epoch,
                next_gen,
            )?;
            self.tx_phase = new_phase;
            self.tx_chain_secret = next_chain;
            self.tx_frames_in_phase = 0;
        }

        let seq = self.tx_seq;
        let flags = if self.tx_phase.phase_bit {
            FLAG_SESSION_KEY_PHASE
        } else {
            0x0000
        };

        let dst_all = out.get_mut(..wire_len).ok_or(CtaiError::InvalidKeyLength)?;
        let (hdr, body) = dst_all.split_at_mut(SESSION_DATA_HEADER_BYTES);

        // Write fixed 40-byte header directly into caller buffer:
        // common_header[16] || session_id[8] || rekey_epoch[4] || seq[8] || pt_len[4]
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
        if let Some(s) = hdr.get_mut(24..28) {
            s.copy_from_slice(&self.tx_phase.rekey_epoch.to_be_bytes());
        }
        if let Some(s) = hdr.get_mut(28..36) {
            s.copy_from_slice(&seq.to_be_bytes());
        }
        if let Some(s) = hdr.get_mut(36..40) {
            s.copy_from_slice(&pt_len_u32.to_be_bytes());
        }

        let (ct_slot, tag_slot) = body.split_at_mut(plaintext.len());
        ct_slot.copy_from_slice(plaintext);

        let mut nonce_buf = Zeroizing::new([0u8; 32]);
        let nonce = match self.tx_phase.derive_nonce(seq, &mut nonce_buf) {
            Ok(n) => n,
            Err(err) => {
                dst_all.zeroize();
                return Err(err);
            }
        };

        let ext_len_be = (self.aad.len() as u64).to_be_bytes();
        let aad_parts: [&[u8]; 4] = [DOM_SESS_AAD, hdr, &ext_len_be, &self.aad];
        if let Err(err) = self
            .tx_phase
            .aead
            .seal_in_place_parts(nonce, &aad_parts, ct_slot, tag_slot)
        {
            dst_all.zeroize();
            self.tx_exhausted = true;
            return Err(err);
        }

        match seq.checked_add(1) {
            Some(next) => self.tx_seq = next,
            None => self.tx_exhausted = true,
        }
        self.tx_frames_in_phase = self.tx_frames_in_phase.saturating_add(1);
        Ok(wire_len)
    }

    /// Convenience allocating wrapper over [`Self::seal_frame_into`].
    pub fn seal_frame(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CtaiError> {
        if self.tx_exhausted {
            return Err(CtaiError::StreamStateViolation);
        }
        let len = Self::frame_wire_len(plaintext.len())?;
        if len > self.max_envelope_bytes {
            return Err(CtaiError::MalformedHeader);
        }
        let mut out = vec![0u8; len];
        let written = self.seal_frame_into(plaintext, &mut out)?;
        out.truncate(written);
        Ok(out)
    }

    fn parse_data_frame<'a>(&self, frame: &'a [u8]) -> Result<ParsedDataFrame<'a>, CtaiError> {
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
        let rekey_epoch = read_u32_be(&mut cursor)?;
        let seq = read_u64_be(&mut cursor)?;
        let pt_len =
            usize::try_from(read_u32_be(&mut cursor)?).map_err(|_| CtaiError::MalformedHeader)?;
        if pt_len > MAX_STREAM_CHUNK_BYTES {
            return Err(CtaiError::MalformedHeader);
        }
        let expected_wire_len = Self::frame_wire_len(pt_len)?;
        if frame.len() != expected_wire_len {
            return Err(CtaiError::MalformedHeader);
        }

        let hdr = frame
            .get(..SESSION_DATA_HEADER_BYTES)
            .ok_or(CtaiError::MalformedHeader)?;
        let ciphertext = read_exact(&mut cursor, pt_len)?;
        let wire_tag = read_exact(&mut cursor, S::WIRE_TAG_BYTES)?;
        if !cursor.is_empty() {
            return Err(CtaiError::MalformedHeader);
        }

        Ok(ParsedDataFrame {
            hdr,
            wire_phase_bit: (header.flags & FLAG_SESSION_KEY_PHASE) != 0,
            rekey_epoch,
            seq,
            pt_len,
            ciphertext,
            wire_tag,
        })
    }

    fn push_retained_rx(&mut self, phase: TrafficPhase<S>, retire_after_seq: u64) {
        if self.rx_retained.len() >= MAX_RETAINED_RX_PHASES {
            let _ = self.rx_retained.remove(0);
        }
        self.rx_retained.push(RetainedRxPhase {
            phase,
            retire_after_seq,
        });
    }

    fn try_open_retained(
        &self,
        parsed: &ParsedDataFrame<'_>,
        aad_parts: &[&[u8]; 4],
        nonce_buf: &mut Zeroizing<[u8; 32]>,
        out_slice: &mut [u8],
    ) -> Result<bool, CtaiError> {
        for entry in self.rx_retained.iter().rev() {
            if entry.phase.rekey_epoch == parsed.rekey_epoch
                && entry.phase.phase_bit == parsed.wire_phase_bit
            {
                out_slice.copy_from_slice(parsed.ciphertext);
                let nonce = entry.phase.derive_nonce(parsed.seq, nonce_buf)?;
                if entry
                    .phase
                    .aead
                    .open_in_place_parts(nonce, aad_parts, out_slice, parsed.wire_tag)
                    .is_ok()
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn decrypt_and_advance_rx(
        &mut self,
        parsed: &ParsedDataFrame<'_>,
        out_slice: &mut [u8],
    ) -> Result<(), CtaiError> {
        let ext_len_be = (self.aad.len() as u64).to_be_bytes();
        let aad_parts: [&[u8]; 4] = [DOM_SESS_AAD, parsed.hdr, &ext_len_be, &self.aad];
        let mut nonce_buf = Zeroizing::new([0u8; 32]);

        if parsed.rekey_epoch == self.rx_curr.rekey_epoch {
            if parsed.wire_phase_bit == self.rx_curr.phase_bit {
                out_slice.copy_from_slice(parsed.ciphertext);
                let nonce = self.rx_curr.derive_nonce(parsed.seq, &mut nonce_buf)?;
                if self
                    .rx_curr
                    .aead
                    .open_in_place_parts(nonce, &aad_parts, out_slice, parsed.wire_tag)
                    .is_ok()
                {
                    return Ok(());
                }
            } else {
                // Normal 1-phase symmetric key-phase rotation (`rx_next`).
                out_slice.copy_from_slice(parsed.ciphertext);
                let next_nonce = self.rx_next.derive_nonce(parsed.seq, &mut nonce_buf)?;
                if self
                    .rx_next
                    .aead
                    .open_in_place_parts(next_nonce, &aad_parts, out_slice, parsed.wire_tag)
                    .is_ok()
                {
                    let new_next_gen = self
                        .rx_next
                        .generation
                        .checked_add(1)
                        .ok_or(CtaiError::StreamStateViolation)?;
                    let (new_next, new_rx_chain) = TrafficPhase::step_chain(
                        &self.rx_chain_secret,
                        &self.session_id,
                        self.rx_dir,
                        self.rx_next.rekey_epoch,
                        new_next_gen,
                    )?;
                    let old_curr = core::mem::replace(
                        &mut self.rx_curr,
                        core::mem::replace(&mut self.rx_next, new_next),
                    );
                    self.push_retained_rx(old_curr, parsed.seq.saturating_add(64));
                    self.rx_chain_secret = new_rx_chain;
                    return Ok(());
                }
            }

            // Delayed out-of-order frame from a retained prior phase in this epoch.
            if self.try_open_retained(parsed, &aad_parts, &mut nonce_buf, out_slice)? {
                return Ok(());
            }

            // Bounded authenticated forward phase catch-up (only on strictly advancing seq).
            if parsed.seq > self.rx_replay.highest
                && let Some((cand_phase, prev_cand, new_next, post_next_chain)) = try_catchup_phase(
                    &self.rx_chain_secret,
                    &self.session_id,
                    self.rx_dir,
                    self.rx_curr.rekey_epoch,
                    self.rx_next.generation,
                    parsed,
                    &aad_parts,
                    &mut nonce_buf,
                    out_slice,
                )?
            {
                let retire_after_seq = parsed.seq.saturating_add(64);
                let old_curr = core::mem::replace(&mut self.rx_curr, cand_phase);
                let old_next = core::mem::replace(&mut self.rx_next, new_next);
                self.push_retained_rx(old_curr, retire_after_seq);
                let preceding = prev_cand.unwrap_or(old_next);
                self.push_retained_rx(preceding, retire_after_seq);
                self.rx_chain_secret = post_next_chain;
                return Ok(());
            }

            return Err(CtaiError::AuthenticationFailed);
        }

        // Check pending PQ PCS rekey epoch promotion.
        if let Some(ref pending) = self.rx_pcs_pending
            && parsed.rekey_epoch == pending.curr.rekey_epoch
        {
            if parsed.wire_phase_bit == pending.curr.phase_bit {
                out_slice.copy_from_slice(parsed.ciphertext);
                let nonce = pending.curr.derive_nonce(parsed.seq, &mut nonce_buf)?;
                if pending
                    .curr
                    .aead
                    .open_in_place_parts(nonce, &aad_parts, out_slice, parsed.wire_tag)
                    .is_ok()
                {
                    if let Some(promoted) = self.rx_pcs_pending.take() {
                        let old_curr = core::mem::replace(&mut self.rx_curr, promoted.curr);
                        self.push_retained_rx(old_curr, parsed.seq.saturating_add(64));
                        self.rx_next = promoted.next;
                        self.rx_chain_secret = promoted.chain_secret;
                    }
                    return Ok(());
                }
            } else {
                // Handle peer rotating to phase 1 within the new PCS epoch before any phase-0 frame arrived.
                out_slice.copy_from_slice(parsed.ciphertext);
                let nonce = pending.next.derive_nonce(parsed.seq, &mut nonce_buf)?;
                if pending
                    .next
                    .aead
                    .open_in_place_parts(nonce, &aad_parts, out_slice, parsed.wire_tag)
                    .is_ok()
                {
                    let new_next_gen = pending
                        .next
                        .generation
                        .checked_add(1)
                        .ok_or(CtaiError::StreamStateViolation)?;
                    let (new_next, new_rx_chain) = TrafficPhase::step_chain(
                        &pending.chain_secret,
                        &self.session_id,
                        self.rx_dir,
                        parsed.rekey_epoch,
                        new_next_gen,
                    )?;
                    if let Some(promoted) = self.rx_pcs_pending.take() {
                        let retire_after_seq = parsed.seq.saturating_add(64);
                        let old_curr = core::mem::replace(&mut self.rx_curr, promoted.next);
                        self.push_retained_rx(old_curr, retire_after_seq);
                        self.push_retained_rx(promoted.curr, retire_after_seq);
                        self.rx_next = new_next;
                        self.rx_chain_secret = new_rx_chain;
                    }
                    return Ok(());
                }
            }

            // Bounded authenticated forward phase catch-up within the pending PCS rekey epoch.
            if parsed.seq > self.rx_replay.highest
                && let Some((cand_phase, prev_cand, new_next, post_next_chain)) = try_catchup_phase(
                    &pending.chain_secret,
                    &self.session_id,
                    self.rx_dir,
                    pending.curr.rekey_epoch,
                    pending.next.generation,
                    parsed,
                    &aad_parts,
                    &mut nonce_buf,
                    out_slice,
                )?
            {
                if let Some(promoted) = self.rx_pcs_pending.take() {
                    let retire_after_seq = parsed.seq.saturating_add(64);
                    let old_curr = core::mem::replace(&mut self.rx_curr, cand_phase);
                    self.push_retained_rx(old_curr, retire_after_seq);
                    let preceding = prev_cand.unwrap_or(promoted.next);
                    self.push_retained_rx(preceding, retire_after_seq);
                    self.rx_next = new_next;
                    self.rx_chain_secret = post_next_chain;
                }
                return Ok(());
            }

            return Err(CtaiError::AuthenticationFailed);
        }

        // Check delayed in-flight frame from any retained prior phase / PCS epoch.
        if self.try_open_retained(parsed, &aad_parts, &mut nonce_buf, out_slice)? {
            return Ok(());
        }

        Err(CtaiError::AuthenticationFailed)
    }

    fn open_parsed_frame_into(
        &mut self,
        parsed: &ParsedDataFrame<'_>,
        out: &mut [u8],
    ) -> Result<usize, CtaiError> {
        // Pre-check replay window BEFORE decrypting (do not mutate until AEAD succeeds).
        self.rx_replay.check(parsed.seq)?;

        let out_slice = out
            .get_mut(..parsed.pt_len)
            .ok_or(CtaiError::InvalidKeyLength)?;

        if let Err(err) = self.decrypt_and_advance_rx(parsed, out_slice) {
            out_slice.zeroize();
            return Err(err);
        }

        // Commit seq to RFC 6479 sliding replay window ONLY after authentication passes.
        self.rx_replay.accept(parsed.seq);

        // Immediately drop and zeroize any retained receive phases whose 64-frame window has closed.
        self.rx_retained
            .retain(|entry| self.rx_replay.highest < entry.retire_after_seq);

        Ok(parsed.pt_len)
    }

    /// Zero-allocation hot-path frame open verifying session ID, explicit `rekey_epoch`,
    /// `RFC 6479` replay window, `Key Phase` key selection, and AEAD + `CMT-4` authentication
    /// directly into `out`.
    pub fn open_frame_into(&mut self, frame: &[u8], out: &mut [u8]) -> Result<usize, CtaiError> {
        let parsed = self.parse_data_frame(frame)?;
        self.open_parsed_frame_into(&parsed, out)
    }

    /// Convenience allocating wrapper over [`Self::open_frame_into`].
    ///
    /// Strictly validates the wire header, suite, session ID, and exact frame length BEFORE
    /// allocating the plaintext buffer.
    pub fn open_frame(&mut self, frame: &[u8]) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
        let parsed = self.parse_data_frame(frame)?;
        let mut pt = Zeroizing::new(vec![0u8; parsed.pt_len]);
        let written = self.open_parsed_frame_into(&parsed, &mut pt)?;
        pt.truncate(written);
        Ok(pt)
    }

    /// Prepares an authenticated, non-blocking async Triple-Hedge PQ PCS rekey message (`0 us`
    /// stall on active traffic while the responder decapsulates). Call [`Self::activate_pq_rekey`]
    /// once acknowledged, or [`Self::cancel_pending_pq_rekey`] to abandon an undelivered attempt.
    ///
    /// Enforces initiator-owned single-flight PCS rekeys: only the session initiator (`DIR_C2S`)
    /// may invoke this method, and at most one unactivated rekey may be in flight at a time,
    /// preventing concurrent split-brain rekey divergence.
    ///
    /// # Security Note
    /// The symmetric `rekey_mac` authenticates rekey frames against off-path attackers and heals
    /// confidentiality/integrity against passive prior-state disclosure. Defending against an
    /// active MitM who already holds prior session state requires signed peer rekey authentication.
    pub fn initiate_pq_rekey<R: CtaiRng>(
        &mut self,
        rng: &mut R,
        peer_ek: &EncapsulationKey<S>,
        policy: &MinimumPolicy,
    ) -> Result<(PendingPqRekey<S>, Vec<u8>), CtaiError> {
        if policy.is_production_v1_only() {
            return Err(CtaiError::PolicyViolation);
        }
        if self.tx_dir != DIR_C2S
            || self.pending_local_rekey_epoch.is_some()
            || self.pending_rekey_attempt_id.is_some()
        {
            return Err(CtaiError::StreamStateViolation);
        }
        policy.check_suite::<S>(peer_ek.key_epoch(), false)?;
        let next_rekey_epoch = self
            .pcs_epoch
            .checked_add(1)
            .ok_or(CtaiError::StreamStateViolation)?;
        let attempt_id = self.next_rekey_attempt_id;
        let next_attempt_id = self
            .next_rekey_attempt_id
            .checked_add(1)
            .ok_or(CtaiError::StreamStateViolation)?;
        let (kem_ct, ss_rekey) = encapsulate(peer_ek, rng)?;

        let mut msg = Vec::with_capacity(
            COMMON_HEADER_BASE_BYTES
                + SESSION_ID_BYTES
                + 4
                + 4
                + kem_ct.len()
                + SESSION_REKEY_MAC_BYTES,
        );
        write_header(
            &mut msg,
            EnvelopeType::SessionChannel,
            S::ID,
            peer_ek.key_epoch(),
            FLAG_SESSION_REKEY,
            &[],
        )?;
        let header_bytes = msg
            .get(..COMMON_HEADER_BASE_BYTES)
            .ok_or(CtaiError::MalformedHeader)?;
        let pcs_auth_key =
            derive_pcs_auth_key::<S>(&self.pcs_secret, &self.session_id, self.pcs_epoch)?;
        let rekey_mac = compute_rekey_mac(
            &pcs_auth_key,
            header_bytes,
            &self.session_id,
            next_rekey_epoch,
            peer_ek.pk_bundle_digest(),
            &kem_ct,
        )?;
        let rekey_transcript_dig = compute_rekey_transcript_digest(
            header_bytes,
            &self.session_id,
            next_rekey_epoch,
            peer_ek.pk_bundle_digest(),
            &kem_ct,
        );

        msg.extend_from_slice(&self.session_id);
        msg.extend_from_slice(&next_rekey_epoch.to_be_bytes());
        let kem_len = u32::try_from(kem_ct.len()).map_err(|_| CtaiError::MalformedHeader)?;
        msg.extend_from_slice(&kem_len.to_be_bytes());
        msg.extend_from_slice(&kem_ct);
        msg.extend_from_slice(&*rekey_mac);

        if msg.len() > self.max_envelope_bytes || msg.len() > policy.max_envelope_bytes {
            return Err(CtaiError::MalformedHeader);
        }

        self.next_rekey_attempt_id = next_attempt_id;
        self.pending_local_rekey_epoch = Some(next_rekey_epoch);
        self.pending_rekey_attempt_id = Some(attempt_id);
        Ok((
            PendingPqRekey {
                ss_rekey,
                session_id: self.session_id,
                rekey_epoch: next_rekey_epoch,
                attempt_id,
                rekey_transcript_dig,
                _marker: core::marker::PhantomData,
            },
            msg,
        ))
    }

    /// Abandons an unactivated local PQ PCS rekey initiated via [`Self::initiate_pq_rekey`],
    /// allowing the initiator to prepare a fresh rekey if the previous wire message was lost or
    /// rejected before reaching the responder.
    #[inline]
    pub fn cancel_pending_pq_rekey(&mut self) {
        self.pending_local_rekey_epoch = None;
        self.pending_rekey_attempt_id = None;
    }

    /// Activates a previously prepared [`PendingPqRekey<S>`] on the session initiator, mixing
    /// fresh Triple-Hedge PQ entropy into `pcs_secret` and advancing directional traffic chains
    /// atomically.
    pub fn activate_pq_rekey(&mut self, pending: PendingPqRekey<S>) -> Result<(), CtaiError> {
        if self.tx_dir != DIR_C2S
            || pending.session_id != self.session_id
            || self.pending_local_rekey_epoch != Some(pending.rekey_epoch)
            || self.pending_rekey_attempt_id != Some(pending.attempt_id)
            || Some(pending.rekey_epoch) != self.pcs_epoch.checked_add(1)
        {
            return Err(CtaiError::StreamStateViolation);
        }
        self.commit_pcs_rekey(
            &pending.ss_rekey,
            pending.rekey_epoch,
            &pending.rekey_transcript_dig,
        )?;
        self.pending_local_rekey_epoch = None;
        self.pending_rekey_attempt_id = None;
        Ok(())
    }

    /// Applies an incoming `0x05` `FLAG_SESSION_REKEY` Triple-Hedge PQ PCS control message on
    /// the session responder (`DIR_S2C`) using a cached [`ExpandedDecapsulationKey<S>`].
    ///
    /// Verifies `rekey_mac` in constant time BEFORE calling `decapsulate_expanded` or mutating
    /// any session state so off-path forged rekey frames fail cleanly with
    /// [`CtaiError::AuthenticationFailed`].
    ///
    /// # Security Note
    /// The symmetric `rekey_mac` authenticates rekey frames against off-path attackers and heals
    /// confidentiality/integrity against passive prior-state disclosure. Defending against an
    /// active MitM who already holds prior session state requires signed peer rekey authentication.
    pub fn apply_pq_rekey_expanded(
        &mut self,
        own_dk: &ExpandedDecapsulationKey<S>,
        rekey_wire: &[u8],
        policy: &MinimumPolicy,
    ) -> Result<(), CtaiError> {
        if policy.is_production_v1_only() {
            return Err(CtaiError::PolicyViolation);
        }
        if self.tx_dir != DIR_S2C {
            return Err(CtaiError::StreamStateViolation);
        }
        if rekey_wire.len() > self.max_envelope_bytes
            || rekey_wire.len() > policy.max_envelope_bytes
        {
            return Err(CtaiError::MalformedHeader);
        }
        let mut cursor = rekey_wire;
        let header = parse_header::<S>(&mut cursor)?;
        if header.envelope_type != EnvelopeType::SessionChannel
            || header.flags != FLAG_SESSION_REKEY
            || header.header_len != COMMON_HEADER_BASE_BYTES
        {
            return Err(CtaiError::MalformedHeader);
        }
        policy.check_suite::<S>(own_dk.key_epoch(), false)?;
        policy.check_suite::<S>(header.key_epoch, false)?;
        if header.key_epoch != own_dk.key_epoch() {
            return Err(CtaiError::KeyEpochExpired);
        }

        let sid = read_exact(&mut cursor, SESSION_ID_BYTES)?;
        if sid != self.session_id.as_slice() {
            return Err(CtaiError::StreamStateViolation);
        }
        let next_rekey_epoch = read_u32_be(&mut cursor)?;
        if Some(next_rekey_epoch) != self.pcs_epoch.checked_add(1) {
            return Err(CtaiError::StreamStateViolation);
        }
        let kem_len =
            usize::try_from(read_u32_be(&mut cursor)?).map_err(|_| CtaiError::MalformedHeader)?;
        let kem_ct = read_exact(&mut cursor, kem_len)?;
        let rekey_mac = read_exact(&mut cursor, SESSION_REKEY_MAC_BYTES)?;
        if !cursor.is_empty() {
            return Err(CtaiError::MalformedHeader);
        }

        let header_bytes = rekey_wire
            .get(..COMMON_HEADER_BASE_BYTES)
            .ok_or(CtaiError::MalformedHeader)?;
        let own_pk_dig = own_dk.encapsulation_key().pk_bundle_digest();

        // Authenticate rekey control frame BEFORE KEM decapsulation or state mutation.
        let pcs_auth_key =
            derive_pcs_auth_key::<S>(&self.pcs_secret, &self.session_id, self.pcs_epoch)?;
        let expected_mac = compute_rekey_mac(
            &pcs_auth_key,
            header_bytes,
            &self.session_id,
            next_rekey_epoch,
            own_pk_dig,
            kem_ct,
        )?;
        if !ct_eq(rekey_mac, &*expected_mac) {
            return Err(CtaiError::AuthenticationFailed);
        }

        let ss_rekey =
            decapsulate_expanded(own_dk, kem_ct).map_err(|_| CtaiError::AuthenticationFailed)?;
        let rekey_transcript_dig = compute_rekey_transcript_digest(
            header_bytes,
            &self.session_id,
            next_rekey_epoch,
            own_pk_dig,
            kem_ct,
        );
        self.commit_pcs_rekey(&ss_rekey, next_rekey_epoch, &rekey_transcript_dig)
    }

    fn commit_pcs_rekey(
        &mut self,
        ss_rekey: &SharedSecretMaster,
        next_rekey_epoch: u32,
        rekey_transcript_dig: &[u8; 64],
    ) -> Result<(), CtaiError> {
        let rekeyed = derive_rekey_secrets::<S>(
            &self.pcs_secret,
            ss_rekey,
            &self.session_id,
            next_rekey_epoch,
            rekey_transcript_dig,
        )?;

        let (tx_chain_init, rx_chain_init) = if self.tx_dir == DIR_C2S {
            (&rekeyed.c2s_chain, &rekeyed.s2c_chain)
        } else {
            (&rekeyed.s2c_chain, &rekeyed.c2s_chain)
        };

        // Derive every new TrafficPhase and chain secret into temporaries FIRST so any error
        // leaves the live session completely untouched.
        let (new_tx_phase, next_tx_chain) = TrafficPhase::step_chain(
            tx_chain_init,
            &self.session_id,
            self.tx_dir,
            next_rekey_epoch,
            0,
        )?;
        let pending_rx_state = RxEpochState::from_chain(
            rx_chain_init,
            &self.session_id,
            self.rx_dir,
            next_rekey_epoch,
        )?;

        // Infallible atomic state commit (old secrets drop and zeroize immediately).
        self.pcs_secret = rekeyed.pcs_secret;
        self.pcs_epoch = next_rekey_epoch;
        self.tx_phase = new_tx_phase;
        self.tx_chain_secret = next_tx_chain;
        self.tx_frames_in_phase = 0;
        if let Some(superseded) = self.rx_pcs_pending.replace(pending_rx_state) {
            self.push_retained_rx(superseded.curr, self.rx_replay.highest.saturating_add(64));
        }
        Ok(())
    }
}

type CatchupResult<S> = (
    TrafficPhase<S>,
    Option<TrafficPhase<S>>,
    TrafficPhase<S>,
    Zeroizing<[u8; 64]>,
);

#[allow(clippy::too_many_arguments)]
fn try_catchup_phase<S: EnvelopeSuite>(
    base_chain_secret: &Zeroizing<[u8; 64]>,
    session_id: &[u8; SESSION_ID_BYTES],
    rx_dir: u8,
    rekey_epoch: u32,
    next_generation: u64,
    parsed: &ParsedDataFrame<'_>,
    aad_parts: &[&[u8]; 4],
    nonce_buf: &mut Zeroizing<[u8; 32]>,
    out_slice: &mut [u8],
) -> Result<Option<CatchupResult<S>>, CtaiError> {
    let mut probe_chain = Zeroizing::new(**base_chain_secret);
    let mut prev_cand: Option<TrafficPhase<S>> = None;

    for step in 1..=MAX_SESSION_PHASE_CATCHUP {
        let Some(cand_gen) = next_generation.checked_add(step) else {
            break;
        };
        let (cand_phase, next_chain) =
            TrafficPhase::<S>::step_chain(&probe_chain, session_id, rx_dir, rekey_epoch, cand_gen)?;
        probe_chain = next_chain;

        if cand_phase.phase_bit == parsed.wire_phase_bit {
            out_slice.copy_from_slice(parsed.ciphertext);
            let nonce = cand_phase.derive_nonce(parsed.seq, nonce_buf)?;
            if cand_phase
                .aead
                .open_in_place_parts(nonce, aad_parts, out_slice, parsed.wire_tag)
                .is_ok()
            {
                let new_next_gen = cand_gen
                    .checked_add(1)
                    .ok_or(CtaiError::StreamStateViolation)?;
                let (new_next, post_next_chain) = TrafficPhase::<S>::step_chain(
                    &probe_chain,
                    session_id,
                    rx_dir,
                    rekey_epoch,
                    new_next_gen,
                )?;
                return Ok(Some((cand_phase, prev_cand, new_next, post_next_chain)));
            }
        }
        prev_cand = Some(cand_phase);
    }

    Ok(None)
}

fn compute_hello_transcript_digest(
    client_hello_wire: &[u8],
    ext_aad: &[u8],
    responder_pk_dig: &[u8; 64],
) -> [u8; 64] {
    let mut buf = Vec::with_capacity(
        client_hello_wire
            .len()
            .saturating_add(8)
            .saturating_add(ext_aad.len())
            .saturating_add(64),
    );
    buf.extend_from_slice(client_hello_wire);
    buf.extend_from_slice(&(ext_aad.len() as u64).to_be_bytes());
    buf.extend_from_slice(ext_aad);
    buf.extend_from_slice(responder_pk_dig);
    sha3_512(&buf)
}

fn derive_handshake_secrets<S: EnvelopeSuite>(
    ss_master: &SharedSecretMaster,
    session_id: &[u8; SESSION_ID_BYTES],
    hello_transcript_dig: &[u8; 64],
    responder_nonce: &[u8; SESSION_HANDSHAKE_NONCE_BYTES],
) -> Result<HandshakeSecrets, CtaiError> {
    let mut mat = Zeroizing::new([0u8; 64 + 64 + 64 + SESSION_CONFIRM_MAC_BYTES]);
    let mut h = Kmac256KeyedState::new(ss_master.as_bytes(), DOM_SESS_INIT)?.hasher();
    h.update(&S::ID.to_be_bytes());
    h.update(session_id);
    h.update(hello_transcript_dig);
    h.update(responder_nonce);
    h.finalize(&mut *mat);

    let (c2s_s, rest) = mat.split_at(64);
    let (s2c_s, rest) = rest.split_at(64);
    let (pcs_s, mac_s) = rest.split_at(64);

    let mut c2s_chain = Zeroizing::new([0u8; 64]);
    let mut s2c_chain = Zeroizing::new([0u8; 64]);
    let mut pcs_secret = Zeroizing::new([0u8; 64]);
    let mut confirm_mac = Zeroizing::new([0u8; SESSION_CONFIRM_MAC_BYTES]);
    c2s_chain.copy_from_slice(c2s_s);
    s2c_chain.copy_from_slice(s2c_s);
    pcs_secret.copy_from_slice(pcs_s);
    confirm_mac.copy_from_slice(mac_s);

    Ok(HandshakeSecrets {
        c2s_chain,
        s2c_chain,
        pcs_secret,
        confirm_mac,
    })
}

fn derive_pcs_auth_key<S: EnvelopeSuite>(
    pcs_secret: &Zeroizing<[u8; 64]>,
    session_id: &[u8; SESSION_ID_BYTES],
    pcs_epoch: u32,
) -> Result<Zeroizing<[u8; 32]>, CtaiError> {
    let mut out = Zeroizing::new([0u8; 32]);
    let mut h = Kmac256KeyedState::new(&**pcs_secret, DOM_SESS_PCS_AUTH)?.hasher();
    h.update(&S::ID.to_be_bytes());
    h.update(session_id);
    h.update(&pcs_epoch.to_be_bytes());
    h.finalize(&mut *out);
    Ok(out)
}

fn compute_rekey_mac(
    pcs_auth_key: &Zeroizing<[u8; 32]>,
    header_bytes: &[u8],
    session_id: &[u8; SESSION_ID_BYTES],
    next_rekey_epoch: u32,
    peer_pk_dig: &[u8; 64],
    kem_ct: &[u8],
) -> Result<Zeroizing<[u8; SESSION_REKEY_MAC_BYTES]>, CtaiError> {
    let mut mac = Zeroizing::new([0u8; SESSION_REKEY_MAC_BYTES]);
    let mut h = Kmac256KeyedState::new(&**pcs_auth_key, DOM_SESS_REKEY_MAC)?.hasher();
    h.update(header_bytes);
    h.update(session_id);
    h.update(&next_rekey_epoch.to_be_bytes());
    h.update(peer_pk_dig);
    h.update(&(kem_ct.len() as u64).to_be_bytes());
    h.update(kem_ct);
    h.finalize(&mut *mac);
    Ok(mac)
}

fn compute_rekey_transcript_digest(
    header_bytes: &[u8],
    session_id: &[u8; SESSION_ID_BYTES],
    next_rekey_epoch: u32,
    peer_pk_dig: &[u8; 64],
    kem_ct: &[u8],
) -> [u8; 64] {
    let mut buf = Vec::with_capacity(
        header_bytes
            .len()
            .saturating_add(SESSION_ID_BYTES)
            .saturating_add(4)
            .saturating_add(64)
            .saturating_add(8)
            .saturating_add(kem_ct.len()),
    );
    buf.extend_from_slice(header_bytes);
    buf.extend_from_slice(session_id);
    buf.extend_from_slice(&next_rekey_epoch.to_be_bytes());
    buf.extend_from_slice(peer_pk_dig);
    buf.extend_from_slice(&(kem_ct.len() as u64).to_be_bytes());
    buf.extend_from_slice(kem_ct);
    sha3_512(&buf)
}

fn derive_rekey_secrets<S: EnvelopeSuite>(
    pcs_secret: &Zeroizing<[u8; 64]>,
    ss_rekey: &SharedSecretMaster,
    session_id: &[u8; SESSION_ID_BYTES],
    next_rekey_epoch: u32,
    rekey_transcript_dig: &[u8; 64],
) -> Result<RekeySecrets, CtaiError> {
    let mut mat = Zeroizing::new([0u8; 192]);
    let mut h = Kmac256KeyedState::new(&**pcs_secret, DOM_SESS_PCS)?.hasher();
    h.update(&S::ID.to_be_bytes());
    h.update(session_id);
    h.update(&next_rekey_epoch.to_be_bytes());
    h.update(rekey_transcript_dig);
    h.update(ss_rekey.as_bytes());
    h.finalize(&mut *mat);

    let (pcs_s, rest) = mat.split_at(64);
    let (c2s_s, s2c_s) = rest.split_at(64);

    let mut new_pcs = Zeroizing::new([0u8; 64]);
    let mut c2s_chain = Zeroizing::new([0u8; 64]);
    let mut s2c_chain = Zeroizing::new([0u8; 64]);
    new_pcs.copy_from_slice(pcs_s);
    c2s_chain.copy_from_slice(c2s_s);
    s2c_chain.copy_from_slice(s2c_s);

    Ok(RekeySecrets {
        pcs_secret: new_pcs,
        c2s_chain,
        s2c_chain,
    })
}
