//! RFC 9861 `TurboSHAKE256`, `KangarooTwelve-256` (`KT256`), `HopMAC256`, and pre-keyed
//! [`TurboShake256KeyedState`] (`#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`).
//!
//! Uses 12-round `Keccak-p[1600, 12]` with $c = 512$ bits ($r = 136$ bytes) to preserve full
//! 256-bit quantum collision resistance and 384-bit chosen-key `CMT-4` commitment security at
//! ~2× the throughput of 24-round `SHAKE256` / `KMAC256`.

#[cfg(all(feature = "std", not(target_arch = "wasm32")))]
use alloc::vec::Vec;
use keccak::Keccak;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CtaiError;

/// Rate in bytes for `TurboSHAKE256` ($r = 1088$ bits, $c = 512$ bits).
pub const TURBOSHAKE256_RATE: usize = 136;

/// Default RFC 9861 domain separation byte (`0x1F`).
pub const TURBOSHAKE_DEFAULT_DOMAIN: u8 = 0x1F;

/// Minimum allowed key length for keyed `TurboSHAKE256` MAC states (256-bit security floor).
pub const TURBOSHAKE256_MIN_KEY_BYTES: usize = 32;

/// `KT256` tree-hashing chunk size (`8,192 B`, RFC 9861 §3.2).
const KT_CHUNK_BYTES: usize = 8192;
/// `KT256` chaining value size (`64 B`, RFC 9861 §3.4).
const KT256_CV_BYTES: usize = 64;

#[inline]
fn keccak_p1600_12(lanes: &mut [u64; 25]) {
    Keccak::new().with_p1600::<12>(|p| p(lanes));
}

/// Incremental RFC 9861 `TurboSHAKE256` sponge (`r = 136`, `c = 512`, `Keccak-p[1600, 12]`).
pub struct TurboShake256Hasher {
    lanes: [u64; 25],
    pos: usize,
}

impl Drop for TurboShake256Hasher {
    fn drop(&mut self) {
        self.lanes.zeroize();
    }
}

impl ZeroizeOnDrop for TurboShake256Hasher {}

impl Default for TurboShake256Hasher {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl TurboShake256Hasher {
    /// Creates a fresh zero-initialized `TurboSHAKE256` absorber.
    #[inline]
    pub const fn new() -> Self {
        Self {
            lanes: [0u64; 25],
            pos: 0,
        }
    }

    /// Absorbs `data` into the sponge (`r = 136` bytes, zero divisions).
    #[inline]
    pub fn update(&mut self, mut data: &[u8]) {
        if self.pos != 0 && !data.is_empty() {
            let need = TURBOSHAKE256_RATE.saturating_sub(self.pos);
            let take = need.min(data.len());
            let (head, rest) = data.split_at(take);
            for &b in head {
                if let Some(lane) = self.lanes.get_mut(self.pos >> 3) {
                    *lane ^= u64::from(b) << ((self.pos & 7) << 3);
                }
                self.pos += 1;
            }
            data = rest;
            if self.pos == TURBOSHAKE256_RATE {
                keccak_p1600_12(&mut self.lanes);
                self.pos = 0;
            }
        }

        let (full_blocks, rem) = data.as_chunks::<TURBOSHAKE256_RATE>();
        for blk in full_blocks {
            let (words, _) = blk.as_chunks::<8>();
            for (lane, word) in self.lanes.iter_mut().zip(words.iter()) {
                *lane ^= u64::from_le_bytes(*word);
            }
            keccak_p1600_12(&mut self.lanes);
        }

        if !rem.is_empty() {
            let (words, tail) = rem.as_chunks::<8>();
            for (i, word) in words.iter().enumerate() {
                if let Some(lane) = self.lanes.get_mut(i) {
                    *lane ^= u64::from_le_bytes(*word);
                }
            }
            self.pos = words.len() * 8;
            for &b in tail {
                if let Some(lane) = self.lanes.get_mut(self.pos >> 3) {
                    *lane ^= u64::from(b) << ((self.pos & 7) << 3);
                }
                self.pos += 1;
            }
        }
    }

    /// Applies RFC 9861 domain separation byte `domain` (`0x01..=0x7F`) + `0x80` final bit
    /// and squeezes `out.len()` bytes.
    pub fn finalize_xof(mut self, domain: u8, mut out: &mut [u8]) -> Result<(), CtaiError> {
        if domain == 0 || domain > 0x7F {
            return Err(CtaiError::InvalidKeyLength);
        }
        if let Some(lane) = self.lanes.get_mut(self.pos >> 3) {
            *lane ^= u64::from(domain) << ((self.pos & 7) << 3);
        }
        // Last byte of 136-byte rate is byte index 135 == bit 56..63 of lane 16.
        self.lanes[16] ^= 0x8000_0000_0000_0000;
        keccak_p1600_12(&mut self.lanes);

        while !out.is_empty() {
            let take = out.len().min(TURBOSHAKE256_RATE);
            let (dst, rest) = out.split_at_mut(take);
            let (words, tail) = dst.as_chunks_mut::<8>();
            for (w_dst, &lane) in words.iter_mut().zip(self.lanes.iter()) {
                *w_dst = lane.to_le_bytes();
            }
            if !tail.is_empty() {
                let word_bytes = self
                    .lanes
                    .get(words.len())
                    .copied()
                    .unwrap_or(0)
                    .to_le_bytes();
                for (d, &s) in tail.iter_mut().zip(word_bytes.iter()) {
                    *d = s;
                }
            }
            out = rest;
            if !out.is_empty() {
                keccak_p1600_12(&mut self.lanes);
            }
        }
        Ok(())
    }
}

/// Computes one-shot RFC 9861 `TurboSHAKE256(data, domain, out.len())`.
#[inline]
pub fn turboshake256(data: &[u8], domain: u8, out: &mut [u8]) -> Result<(), CtaiError> {
    let mut h = TurboShake256Hasher::new();
    h.update(data);
    h.finalize_xof(domain, out)
}

/// Pre-keyed `TurboSHAKE256` sponge state (`Clone + Zeroize + ZeroizeOnDrop`) that absorbs
/// `u16be(|domain_label|) || domain_label || u16be(|key|) || key` once and pads to the
/// 136-byte rate boundary (1 permutation at init), eliminating key absorption per packet.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct TurboShake256KeyedState {
    lanes: [u64; 25],
}

impl TurboShake256KeyedState {
    /// Pre-absorbs `domain_label` and `key` (`>= 32 B`) into a reusable `TurboSHAKE256` state.
    pub fn new(key: &[u8], domain_label: &[u8]) -> Result<Self, CtaiError> {
        if key.len() < TURBOSHAKE256_MIN_KEY_BYTES {
            return Err(CtaiError::InvalidKeyLength);
        }
        let dom_len = u16::try_from(domain_label.len()).map_err(|_| CtaiError::InvalidKeyLength)?;
        let key_len = u16::try_from(key.len()).map_err(|_| CtaiError::InvalidKeyLength)?;
        let mut h = TurboShake256Hasher::new();
        h.update(&dom_len.to_be_bytes());
        h.update(domain_label);
        h.update(&key_len.to_be_bytes());
        h.update(key);
        if h.pos != 0 {
            keccak_p1600_12(&mut h.lanes);
        }
        let lanes = h.lanes;
        Ok(Self { lanes })
    }

    /// Spawns a pre-keyed [`TurboShake256Hasher`] positioned at byte offset 0.
    #[inline]
    pub fn hasher(&self) -> TurboShake256Hasher {
        TurboShake256Hasher {
            lanes: self.lanes,
            pos: 0,
        }
    }
}

/// RFC 9861 §3.3 `length_encode(x)` using shift-only arithmetic (zero hardware divisions).
#[inline]
fn length_encode(mut x: usize, buf: &mut [u8; 9]) -> &[u8] {
    if x == 0 {
        buf[0] = 0;
        return buf.get(..1).unwrap_or(&[]);
    }
    let mut tmp = [0u8; 8];
    let mut n = 0usize;
    while x > 0 {
        if let Some(slot) = tmp.get_mut(n) {
            *slot = (x & 0xFF) as u8;
        }
        x >>= 8;
        n += 1;
    }
    for i in 0..n {
        if let (Some(dst), Some(&src)) = (buf.get_mut(i), tmp.get(n - 1 - i)) {
            *dst = src;
        }
    }
    if let Some(len_slot) = buf.get_mut(n) {
        *len_slot = n as u8;
    }
    buf.get(..n + 1).unwrap_or(&[])
}

/// Computes RFC 9861 §3.4 `KT256(message, customization, out.len())` (KangarooTwelve-256).
///
/// For `|M| + |C| + |length_encode(|C|)| <= 8192`, evaluates a single `TurboSHAKE256(..., 0x07)`
/// pass; for larger inputs, evaluates independent 8 KiB leaves (`0x0B` -> 64 B CV) in parallel
/// when compiled with `std` and folds into the final node (`0x06`).
pub fn kt256(message: &[u8], customization: &[u8], out: &mut [u8]) -> Result<(), CtaiError> {
    let mut c_len_buf = [0u8; 9];
    let c_len_enc = length_encode(customization.len(), &mut c_len_buf);
    let total_len = message
        .len()
        .checked_add(customization.len())
        .and_then(|n| n.checked_add(c_len_enc.len()))
        .ok_or(CtaiError::MalformedHeader)?;

    // Single-node fast path (<= 8,192 B)
    if total_len <= KT_CHUNK_BYTES {
        let mut h = TurboShake256Hasher::new();
        h.update(message);
        h.update(customization);
        h.update(c_len_enc);
        return h.finalize_xof(0x07, out);
    }

    // Multi-chunk tree hashing: split S = M || C || length_encode(|C|) into 8,192 B chunks
    // Build S_0 directly by streaming up to KT_CHUNK_BYTES bytes without copying full M!
    let mut final_h = TurboShake256Hasher::new();
    let mut s0_rem = KT_CHUNK_BYTES;

    let m_take = message.len().min(s0_rem);
    let (m_s0, m_tail) = message.split_at(m_take);
    final_h.update(m_s0);
    s0_rem -= m_take;

    let c_take = customization.len().min(s0_rem);
    let (c_s0, c_tail) = customization.split_at(c_take);
    final_h.update(c_s0);
    s0_rem -= c_take;

    let l_take = c_len_enc.len().min(s0_rem);
    let (l_s0, l_tail) = c_len_enc.split_at(l_take);
    final_h.update(l_s0);

    // Append Sakura separator 0x03 || 0x00^7 after S_0
    final_h.update(&[0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);

    // Process full 8 KiB chunks purely within `m_tail` in parallel on `std`!
    let (full_m_chunks, m_rem) = m_tail.as_chunks::<KT_CHUNK_BYTES>();
    let mut cv_count = full_m_chunks.len();

    if !full_m_chunks.is_empty() {
        let mut cvs = alloc::vec![[0u8; KT256_CV_BYTES]; full_m_chunks.len()];
        #[cfg(all(feature = "std", not(target_arch = "wasm32")))]
        {
            let workers = std::thread::available_parallelism()
                .map(|n| n.get().min(8).min(full_m_chunks.len()))
                .unwrap_or(1);
            if workers > 1 && full_m_chunks.len() >= 4 {
                let next_idx = core::sync::atomic::AtomicUsize::new(0);
                let slots: Vec<std::sync::Mutex<[u8; KT256_CV_BYTES]>> = (0..full_m_chunks.len())
                    .map(|_| std::sync::Mutex::new([0u8; KT256_CV_BYTES]))
                    .collect();
                std::thread::scope(|scope| {
                    for _ in 0..workers {
                        let ni = &next_idx;
                        let sl = &slots;
                        scope.spawn(move || {
                            loop {
                                let i = ni.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                                let Some(chunk) = full_m_chunks.get(i) else {
                                    break;
                                };
                                let mut cv = [0u8; KT256_CV_BYTES];
                                let _ = turboshake256(chunk, 0x0B, &mut cv);
                                if let Some(m) = sl.get(i)
                                    && let Ok(mut g) = m.lock()
                                {
                                    *g = cv;
                                }
                            }
                        });
                    }
                });
                for (dst, m) in cvs.iter_mut().zip(slots) {
                    if let Ok(v) = m.into_inner() {
                        *dst = v;
                    }
                }
            } else {
                for (chunk, dst) in full_m_chunks.iter().zip(cvs.iter_mut()) {
                    turboshake256(chunk, 0x0B, dst)?;
                }
            }
        }
        #[cfg(not(all(feature = "std", not(target_arch = "wasm32"))))]
        {
            for (chunk, dst) in full_m_chunks.iter().zip(cvs.iter_mut()) {
                turboshake256(chunk, 0x0B, dst)?;
            }
        }
        for cv in &cvs {
            final_h.update(cv);
        }
    }

    // Stream any remaining bytes (m_rem || c_tail || l_tail) in 8 KiB chunks without allocating
    let tail_total = m_rem.len() + c_tail.len() + l_tail.len();
    if tail_total > 0 {
        let mut sources: [&[u8]; 3] = [m_rem, c_tail, l_tail];
        let mut src_idx = 0usize;
        let mut produced = 0usize;
        while produced < tail_total {
            let mut h_leaf = TurboShake256Hasher::new();
            let mut chunk_rem = KT_CHUNK_BYTES.min(tail_total - produced);
            while chunk_rem > 0 && src_idx < 3 {
                let s = sources.get_mut(src_idx).ok_or(CtaiError::MalformedHeader)?;
                if s.is_empty() {
                    src_idx += 1;
                    continue;
                }
                let take = s.len().min(chunk_rem);
                let (head, rest) = s.split_at(take);
                h_leaf.update(head);
                *s = rest;
                chunk_rem -= take;
                produced += take;
            }
            let mut cv = [0u8; KT256_CV_BYTES];
            h_leaf.finalize_xof(0x0B, &mut cv)?;
            final_h.update(&cv);
            cv_count += 1;
        }
    }

    let mut n_enc_buf = [0u8; 9];
    let n_enc = length_encode(cv_count, &mut n_enc_buf);
    final_h.update(n_enc);
    final_h.update(&[0xFF, 0xFF]);
    final_h.finalize_xof(0x06, out)
}

/// Computes RFC 9861 §4 `HopMAC256(key, message, customization, out.len())`.
pub fn hopmac256(
    key: &[u8],
    message: &[u8],
    customization: &[u8],
    out: &mut [u8],
) -> Result<(), CtaiError> {
    if key.len() < TURBOSHAKE256_MIN_KEY_BYTES {
        return Err(CtaiError::InvalidKeyLength);
    }
    let mut inner = [0u8; KT256_CV_BYTES];
    kt256(message, customization, &mut inner)?;
    kt256(key, &inner, out)
}
