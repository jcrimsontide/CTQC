//! `CtaiTranscript` — `STROBE-256/1600` ($c = 512$ bits) stateful protocol transcript.
//!
//! Upgrades Merlin's `STROBE-128` ($c = 256$ bits, vulnerable to $2^{85}$ BHT quantum
//! collisions) to **`STROBE-256/1600`** ($c = 512$ bits, duplex rate $R = 134$ bytes)
//! over `Keccak-f[1600]`, providing length-prefixed domain separation and forward-secret
//! ratcheting with `ZeroizeOnDrop` state erasure (`SPEC.md` §1, `ADR-002`).

use keccak::Keccak;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// `STROBE-256/1600` duplex rate in bytes ($200 - 2 \cdot 32 - 2 = 134$).
const STROBE_R: u8 = 134;

/// Number of state bytes overwritten with zero on [`CtaiTranscript::ratchet`].
const RATCHET_BYTES: usize = 64;

const FLAG_I: u8 = 1 << 0;
const FLAG_A: u8 = 1 << 1;
const FLAG_C: u8 = 1 << 2;
const FLAG_M: u8 = 1 << 4;

const OP_AD: u8 = FLAG_A;
const OP_META_AD: u8 = FLAG_M | FLAG_A;
const OP_PRF: u8 = FLAG_I | FLAG_A | FLAG_C;
const OP_RATCHET: u8 = FLAG_C;

/// `STROBEv1.0.2` initialization prefix for `STROBE-256/1600` (`R = 134`).
const STROBE_256_INIT: [u8; 18] = [
    1,
    STROBE_R + 2,
    1,
    0,
    1,
    96,
    b'S',
    b'T',
    b'R',
    b'O',
    b'B',
    b'E',
    b'v',
    b'1',
    b'.',
    b'0',
    b'.',
    b'2',
];

/// Stateful, `ZeroizeOnDrop` protocol transcript over `STROBE-256/1600` ($c = 512$ bits).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CtaiTranscript {
    state: [u8; 200],
    pos: u8,
    pos_begin: u8,
}

impl CtaiTranscript {
    /// Creates a fresh `STROBE-256/1600` transcript bound to `domain_label`.
    pub fn new(domain_label: &[u8]) -> Self {
        let mut st = Self {
            state: [0u8; 200],
            pos: 0,
            pos_begin: 0,
        };
        for (dst, src) in st.state.iter_mut().zip(STROBE_256_INIT.iter()) {
            *dst = *src;
        }
        st.keccak_f1600();
        st.meta_ad(b"CTAI-TRANSCRIPT-v1", false);
        st.append_message(b"dom-sep", domain_label);
        st
    }

    /// Absorbs a labeled, length-prefixed public message into the transcript.
    pub fn append_message(&mut self, label: &'static [u8], message: &[u8]) {
        let len_le = (message.len() as u64).to_le_bytes();
        self.meta_ad(label, false);
        self.meta_ad(&len_le, true);
        self.ad(message, false);
    }

    /// Absorbs a labeled `u64` integer in canonical little-endian representation.
    pub fn append_u64(&mut self, label: &'static [u8], value: u64) {
        self.append_message(label, &value.to_le_bytes());
    }

    /// Squeezes `dest.len()` pseudorandom challenge or key-derivation bytes under `label`.
    pub fn challenge_bytes(&mut self, label: &'static [u8], dest: &mut [u8]) {
        let len_le = (dest.len() as u64).to_le_bytes();
        self.meta_ad(label, false);
        self.meta_ad(&len_le, true);
        self.prf(dest);
    }

    /// Irreversibly ratchets the sponge state by zeroing `64` bytes (forward secrecy).
    pub fn ratchet(&mut self) {
        self.begin_op(OP_RATCHET, false);
        for _ in 0..RATCHET_BYTES {
            self.set_state_byte(self.pos, 0);
            self.advance_pos();
        }
    }

    fn meta_ad(&mut self, data: &[u8], more: bool) {
        self.begin_op(OP_META_AD, more);
        self.absorb_slice(data);
    }

    fn ad(&mut self, data: &[u8], more: bool) {
        self.begin_op(OP_AD, more);
        self.absorb_slice(data);
    }

    fn prf(&mut self, out: &mut [u8]) {
        self.begin_op(OP_PRF, false);
        for dst in out.iter_mut() {
            *dst = self.get_state_byte(self.pos);
            self.set_state_byte(self.pos, 0);
            self.advance_pos();
        }
    }

    fn begin_op(&mut self, flags: u8, more: bool) {
        if more {
            return;
        }
        let old_begin = self.pos_begin;
        self.pos_begin = self.pos.saturating_add(1);
        self.absorb_byte(old_begin);
        self.absorb_byte(flags);
        if (flags & FLAG_C) != 0 && self.pos != 0 {
            self.run_f();
        }
    }

    fn absorb_slice(&mut self, data: &[u8]) {
        for &b in data {
            self.absorb_byte(b);
        }
    }

    #[inline]
    fn absorb_byte(&mut self, b: u8) {
        let cur = self.get_state_byte(self.pos);
        self.set_state_byte(self.pos, cur ^ b);
        self.advance_pos();
    }

    #[inline]
    fn advance_pos(&mut self) {
        self.pos = self.pos.saturating_add(1);
        if self.pos == STROBE_R {
            self.run_f();
        }
    }

    fn run_f(&mut self) {
        let p = self.pos;
        let b0 = self.get_state_byte(p);
        self.set_state_byte(p, b0 ^ self.pos_begin);
        let b1 = self.get_state_byte(p.saturating_add(1));
        self.set_state_byte(p.saturating_add(1), b1 ^ 0x04);
        let b_end = self.get_state_byte(STROBE_R.saturating_add(1));
        self.set_state_byte(STROBE_R.saturating_add(1), b_end ^ 0x80);

        self.keccak_f1600();
        self.pos = 0;
        self.pos_begin = 0;
    }

    fn keccak_f1600(&mut self) {
        let mut lanes = [0u64; 25];
        let (chunks, _) = self.state.as_chunks::<8>();
        for (lane, chunk) in lanes.iter_mut().zip(chunks.iter()) {
            *lane = u64::from_le_bytes(*chunk);
        }
        Keccak::new().with_f1600(|f| f(&mut lanes));
        let (chunks_mut, _) = self.state.as_chunks_mut::<8>();
        for (lane, chunk) in lanes.iter().zip(chunks_mut.iter_mut()) {
            *chunk = lane.to_le_bytes();
        }
        lanes.zeroize();
    }

    #[inline]
    fn get_state_byte(&self, idx: u8) -> u8 {
        self.state.get(usize::from(idx)).copied().unwrap_or(0)
    }

    #[inline]
    fn set_state_byte(&mut self, idx: u8, val: u8) {
        if let Some(slot) = self.state.get_mut(usize::from(idx)) {
            *slot = val;
        }
    }
}
