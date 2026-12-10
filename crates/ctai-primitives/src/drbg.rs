//! Reproducible Fork-Safe Dual-PRNG (`CTAI-DRBG-v1`, `SPEC.md` §2.5, `ADR-003`).
//!
//! Combines two mathematically independent generators via XOR:
//! 1. **Generator 1 (`Keccak1600-SpongePRNG`):** `Keccak-f[1600]` ($r = 1088$ bits / `136 B`,
//!    $c = 512$ bits / `64 B`) with mandatory post-request **`forget()`** zeroing the rate
//!    block for backtracking resistance.
//! 2. **Generator 2 (`ChaCha20-FastKeyErasure`):** Independent 256-bit `ChaCha20` key that
//!    overwrites its own key state from the first 32 bytes of every output stream.
//!
//! Explicitly documented as defense-in-depth (distinct from NIST SP 800-90C formal
//! certification); `CNSA-2.0-Strict (0x0301)` uses [`crate::cnsa_drbg::CnsaCtrDrbg`].

use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CtaiError;
use crate::hw_guard::{DitGuard, current_fork_epoch};

/// Maximum bytes allowed in a single `CTAI-DRBG-v1` `fill_bytes` call (`64 KiB`).
pub const MAX_REQUEST_BYTES: usize = 65_536;

/// Automatic reseed threshold (`1 MiB` of generated output).
pub const RESEED_INTERVAL_BYTES: u64 = 1_048_576;

/// Keccak-f[1600] sponge rate in bytes ($r = 1088$ bits; capacity $c = 512$ bits).
const SPONGE_RATE: usize = 136;

/// Abstraction over hardware or OS entropy sources (`#![no_std]` compatible).
pub trait EntropySource {
    /// Fills `dest` with fresh physical or OS-conditioned entropy.
    fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), CtaiError>;
}

/// Cryptographic random number generator trait consumed by all CTQC crates.
pub trait CtaiRng {
    /// Indicates whether every `fill_bytes` draw mixes fresh OS/hardware entropy for
    /// per-draw prediction resistance (and sub-buffer VM-snapshot divergence).
    ///
    /// Defaults to `false` (fail-closed) so callers requiring per-draw prediction resistance
    /// (such as non-MRAE nonce generation) cannot accidentally accept buffered or unverified RNGs.
    const IS_PER_DRAW_PREDICTION_RESISTANT: bool = false;

    /// Fills `dest` with cryptographically strong pseudorandom bytes.
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), CtaiError>;
}

/// Operating-system entropy source (`getrandom` -> `BCryptGenRandom` / `getrandom(2)` / `SecRandomCopyBytes`).
#[cfg(feature = "std")]
#[derive(Debug, Default, Clone, Copy)]
pub struct OsEntropy;

#[cfg(feature = "std")]
impl EntropySource for OsEntropy {
    #[inline]
    fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), CtaiError> {
        getrandom::fill(dest).map_err(|_| CtaiError::EntropyFailure)
    }
}

/// Generator 1: `Keccak-f[1600]` ($r = 136$ B, $c = 64$ B) SpongePRNG with `forget()`.
#[derive(Zeroize, ZeroizeOnDrop)]
struct Keccak1600SpongePrng {
    state: [u8; 200],
}

impl Keccak1600SpongePrng {
    fn new(seed: &[u8; 64]) -> Self {
        let mut prng = Self { state: [0u8; 200] };
        // Absorb domain label "CTAI-PRNG-K-v1" (14 B) || seed (64 B) = 78 B < 136 B,
        // followed by SHAKE-style domain padding 0x1F .. 0x80 inside rate.
        let domain = b"CTAI-PRNG-K-v1";
        for (dst, &src) in prng.state.iter_mut().zip(domain.iter().chain(seed.iter())) {
            *dst ^= src;
        }
        let pad_pos = domain.len().saturating_add(seed.len());
        if let Some(slot) = prng.state.get_mut(pad_pos) {
            *slot ^= 0x1F;
        }
        if let Some(end_slot) = prng.state.get_mut(SPONGE_RATE - 1) {
            *end_slot ^= 0x80;
        }
        prng.permute();
        prng
    }

    fn absorb_reseed(&mut self, entropy: &[u8]) {
        let mut pos = 0usize;
        let len_bytes = (entropy.len() as u64).to_be_bytes();
        for &b in b"CTAI-PRNG-K-RESEED-v2"
            .iter()
            .chain(len_bytes.iter())
            .chain(entropy.iter())
        {
            if let Some(slot) = self.state.get_mut(pos) {
                *slot ^= b;
            }
            pos += 1;
            if pos == SPONGE_RATE {
                self.permute();
                pos = 0;
            }
        }
        if let Some(slot) = self.state.get_mut(pos) {
            *slot ^= 0x1F;
        }
        if let Some(end_slot) = self.state.get_mut(SPONGE_RATE - 1) {
            *end_slot ^= 0x80;
        }
        self.permute();
    }

    fn forget(&mut self) {
        // Mandatory forget(): zero entire 136-byte rate block and permute for backtracking resistance.
        for slot in self.state.iter_mut().take(SPONGE_RATE) {
            *slot = 0;
        }
        self.permute();
    }

    fn permute(&mut self) {
        let mut lanes = [0u64; 25];
        let (chunks, _) = self.state.as_chunks::<8>();
        for (lane, chunk) in lanes.iter_mut().zip(chunks.iter()) {
            *lane = u64::from_le_bytes(*chunk);
        }
        crate::simd_accel::keccak_f1600(&mut lanes);
        let (chunks_mut, _) = self.state.as_chunks_mut::<8>();
        for (lane, chunk) in lanes.iter().zip(chunks_mut.iter_mut()) {
            *chunk = lane.to_le_bytes();
        }
        lanes.zeroize();
    }
}

/// Generator 2: Bernstein Fast-Key-Erasure `ChaCha20` PRNG (`nonce = 0`).
#[derive(Zeroize, ZeroizeOnDrop)]
struct ChaCha20Fke {
    key: [u8; 32],
}

impl ChaCha20Fke {
    const fn new(seed: [u8; 32]) -> Self {
        Self { key: seed }
    }

    fn reseed(&mut self, entropy: &[u8]) {
        let digest = sha512_len_prefixed(b"CTAI-PRNG-C-RESEED-v2", &self.key, entropy);
        self.key.copy_from_slice(digest.split_at(32).0);
    }
}

/// Fork-safe Dual-PRNG (`CTAI-DRBG-v1`): `Keccak1600-SpongePRNG ⊕ ChaCha20-FKE`.
///
/// Deliberately omits `Clone` and `Debug` to prevent duplicating or printing RNG state.
#[derive(ZeroizeOnDrop)]
pub struct CtaiDrbg<E: EntropySource> {
    keccak: Keccak1600SpongePrng,
    chacha: ChaCha20Fke,
    #[zeroize(skip)]
    entropy: E,
    #[zeroize(skip)]
    bytes_since_reseed: u64,
    #[zeroize(skip)]
    reseed_count: u64,
    #[zeroize(skip)]
    fork_epoch: (u32, u64),
    #[zeroize(skip)]
    mix_entropy_per_call: bool,
}

impl<E: EntropySource> CtaiDrbg<E> {
    /// Instantiates `CTAI-DRBG-v1` with two independent entropy reads (`64 B` + `32 B`).
    ///
    /// Mixes `32 B` of fresh entropy from `entropy` on every subsequent request as an
    /// additional guard against process forks and state compromise (`SPEC.md` §2.5).
    pub fn new_from_entropy(mut entropy: E) -> Result<Self, CtaiError> {
        let _dit = DitGuard::enter();
        let mut seed_1 = Zeroizing::new([0u8; 64]);
        let mut seed_2 = Zeroizing::new([0u8; 32]);
        entropy.fill_entropy(&mut *seed_1)?;
        entropy.fill_entropy(&mut *seed_2)?;

        let keccak = Keccak1600SpongePrng::new(&seed_1);
        let chacha = ChaCha20Fke::new(*seed_2);

        Ok(Self {
            keccak,
            chacha,
            entropy,
            bytes_since_reseed: 0,
            reseed_count: 0,
            fork_epoch: current_fork_epoch(),
            mix_entropy_per_call: true,
        })
    }

    /// Instantiates a deterministic `CTAI-DRBG-v1` from explicit seeds for KATs & verification.
    ///
    /// Automatically reseeds from `entropy` once [`RESEED_INTERVAL_BYTES`] (`1 MiB`) is reached.
    #[cfg(any(test, feature = "deterministic-testing"))]
    pub fn from_deterministic_seeds(seed_1: [u8; 64], seed_2: [u8; 32], entropy: E) -> Self {
        let s1 = Zeroizing::new(seed_1);
        let s2 = Zeroizing::new(seed_2);
        let keccak = Keccak1600SpongePrng::new(&s1);
        let chacha = ChaCha20Fke::new(*s2);

        Self {
            keccak,
            chacha,
            entropy,
            bytes_since_reseed: 0,
            reseed_count: 0,
            fork_epoch: current_fork_epoch(),
            mix_entropy_per_call: false,
        }
    }

    /// Reseeds both independent generators with fresh entropy plus caller `additional` context.
    pub fn reseed_with_additional(&mut self, additional: &[u8]) -> Result<(), CtaiError> {
        let _dit = DitGuard::enter();
        let mut ent_k = Zeroizing::new([0u8; 64]);
        let mut ent_c = Zeroizing::new([0u8; 32]);
        self.entropy.fill_entropy(&mut *ent_k)?;
        self.entropy.fill_entropy(&mut *ent_c)?;

        self.keccak.absorb_reseed(&*ent_k);
        self.keccak.absorb_reseed(additional);

        let mix = sha512_len_prefixed(b"CTAI-PRNG-ADD-v2", &*ent_c, additional);
        self.chacha.reseed(&*mix);

        self.bytes_since_reseed = 0;
        self.reseed_count = self.reseed_count.saturating_add(1);
        self.fork_epoch = current_fork_epoch();
        Ok(())
    }

    /// Returns the number of full reseeds performed since instantiation.
    #[inline]
    pub const fn reseed_count(&self) -> u64 {
        self.reseed_count
    }
}

impl<E: EntropySource> CtaiRng for CtaiDrbg<E> {
    const IS_PER_DRAW_PREDICTION_RESISTANT: bool = true;

    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), CtaiError> {
        let _dit = DitGuard::enter();
        if dest.len() > MAX_REQUEST_BYTES {
            return Err(CtaiError::EntropyFailure);
        }
        if dest.is_empty() {
            return Ok(());
        }

        let cur_epoch = current_fork_epoch();
        let next_total = self.bytes_since_reseed.saturating_add(dest.len() as u64);
        if cur_epoch != self.fork_epoch || next_total > RESEED_INTERVAL_BYTES {
            self.reseed_with_additional(&[])?;
        } else if self.mix_entropy_per_call {
            let mut fresh = Zeroizing::new([0u8; 32]);
            self.entropy.fill_entropy(&mut *fresh)?;
            self.keccak.absorb_reseed(&*fresh);
            self.chacha.reseed(&*fresh);
        }

        // Generate Generator 1 (Keccak + forget) and Generator 2 (ChaCha20-FKE) into disjoint
        // Zeroizing buffers before XORing into `dest` so neither stream ever sits raw in `dest`.
        xor_dual_stream(&mut self.keccak, &mut self.chacha, dest);

        self.bytes_since_reseed = self.bytes_since_reseed.saturating_add(dest.len() as u64);
        Ok(())
    }
}

/// Inline buffer size for [`CtaiFastDrbg`] (`4 KiB`, amortized dual-PRNG refill).
const FAST_DRBG_BUF_BYTES: usize = 4096;

/// High-frequency buffered Fork-Safe Dual-PRNG (`CTAI-DRBG-v1`, `SPEC.md` §2.5).
///
/// Uses the exact same independent `Keccak1600-SpongePRNG ⊕ ChaCha20-FKE` dual-generator
/// architecture, `current_fork_epoch()` process-fork detection on every draw, and strict
/// `1 MiB` generated-byte automatic reseed bound as [`CtaiDrbg`], while amortizing OS entropy
/// reads (`32 B` mixed into both generators on every `4 KiB` refill and on every direct
/// `>= 4 KiB` draw) across a `4 KiB` forward-secure inline buffer (immediately wiping every
/// consumed byte on draw for backtracking resistance).
///
/// Callers requiring per-draw prediction resistance or sub-`4 KiB` VM-snapshot divergence
/// (especially when generating non-MRAE AEAD nonces) should use [`CtaiDrbg`].
///
/// Deliberately omits `Clone` and `Debug` and zeroizes all state unconditionally on drop.
#[derive(ZeroizeOnDrop)]
pub struct CtaiFastDrbg<E: EntropySource> {
    keccak: Keccak1600SpongePrng,
    chacha: ChaCha20Fke,
    buf: [u8; FAST_DRBG_BUF_BYTES],
    #[zeroize(skip)]
    pos: usize,
    #[zeroize(skip)]
    entropy: E,
    #[zeroize(skip)]
    bytes_since_reseed: u64,
    #[zeroize(skip)]
    reseed_count: u64,
    #[zeroize(skip)]
    fork_epoch: (u32, u64),
    #[zeroize(skip)]
    mix_entropy_on_refill: bool,
}

impl<E: EntropySource> CtaiFastDrbg<E> {
    /// Instantiates a high-frequency buffered `CTAI-DRBG-v1` with two independent OS/HW
    /// entropy reads (`64 B` + `32 B`), mixing `32 B` of fresh entropy on every `4 KiB` refill
    /// and every direct `>= 4 KiB` draw.
    pub fn new_from_entropy(mut entropy: E) -> Result<Self, CtaiError> {
        let _dit = DitGuard::enter();
        let mut seed_1 = Zeroizing::new([0u8; 64]);
        let mut seed_2 = Zeroizing::new([0u8; 32]);
        entropy.fill_entropy(&mut *seed_1)?;
        entropy.fill_entropy(&mut *seed_2)?;

        let keccak = Keccak1600SpongePrng::new(&seed_1);
        let chacha = ChaCha20Fke::new(*seed_2);

        Ok(Self {
            keccak,
            chacha,
            buf: [0u8; FAST_DRBG_BUF_BYTES],
            pos: FAST_DRBG_BUF_BYTES,
            entropy,
            bytes_since_reseed: 0,
            reseed_count: 0,
            fork_epoch: current_fork_epoch(),
            mix_entropy_on_refill: true,
        })
    }

    /// Instantiates a deterministic buffered `CTAI-DRBG-v1` for tests and benchmarks.
    #[cfg(any(test, feature = "deterministic-testing"))]
    pub fn from_deterministic_seeds(seed_1: [u8; 64], seed_2: [u8; 32], entropy: E) -> Self {
        let s1 = Zeroizing::new(seed_1);
        let s2 = Zeroizing::new(seed_2);
        let keccak = Keccak1600SpongePrng::new(&s1);
        let chacha = ChaCha20Fke::new(*s2);

        Self {
            keccak,
            chacha,
            buf: [0u8; FAST_DRBG_BUF_BYTES],
            pos: FAST_DRBG_BUF_BYTES,
            entropy,
            bytes_since_reseed: 0,
            reseed_count: 0,
            fork_epoch: current_fork_epoch(),
            mix_entropy_on_refill: false,
        }
    }

    /// Reseeds both independent generators with fresh entropy plus `additional` context,
    /// immediately wiping any buffered output bytes.
    pub fn reseed_with_additional(&mut self, additional: &[u8]) -> Result<(), CtaiError> {
        let _dit = DitGuard::enter();
        self.buf.zeroize();
        self.pos = FAST_DRBG_BUF_BYTES;

        let mut ent_k = Zeroizing::new([0u8; 64]);
        let mut ent_c = Zeroizing::new([0u8; 32]);
        self.entropy.fill_entropy(&mut *ent_k)?;
        self.entropy.fill_entropy(&mut *ent_c)?;

        self.keccak.absorb_reseed(&*ent_k);
        self.keccak.absorb_reseed(additional);

        let mix = sha512_len_prefixed(b"CTAI-PRNG-ADD-v2", &*ent_c, additional);
        self.chacha.reseed(&*mix);

        self.bytes_since_reseed = 0;
        self.reseed_count = self.reseed_count.saturating_add(1);
        self.fork_epoch = current_fork_epoch();
        Ok(())
    }

    /// Returns the number of full reseeds performed since instantiation.
    #[inline]
    pub const fn reseed_count(&self) -> u64 {
        self.reseed_count
    }

    #[inline]
    fn mix_fresh_entropy(&mut self) -> Result<(), CtaiError> {
        if self.mix_entropy_on_refill {
            let mut fresh = Zeroizing::new([0u8; 32]);
            self.entropy.fill_entropy(&mut *fresh)?;
            self.keccak.absorb_reseed(&*fresh);
            self.chacha.reseed(&*fresh);
        }
        Ok(())
    }

    #[inline(never)]
    fn refill_buf(&mut self, already_reseeded: bool) -> Result<(), CtaiError> {
        if self
            .bytes_since_reseed
            .saturating_add(FAST_DRBG_BUF_BYTES as u64)
            > RESEED_INTERVAL_BYTES
        {
            self.reseed_with_additional(&[])?;
        } else if !already_reseeded {
            self.mix_fresh_entropy()?;
        }
        self.buf.zeroize();
        xor_dual_stream(&mut self.keccak, &mut self.chacha, &mut self.buf);
        self.pos = 0;
        self.bytes_since_reseed = self
            .bytes_since_reseed
            .saturating_add(FAST_DRBG_BUF_BYTES as u64);
        Ok(())
    }
}

impl<E: EntropySource> CtaiRng for CtaiFastDrbg<E> {
    const IS_PER_DRAW_PREDICTION_RESISTANT: bool = false;

    #[inline]
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), CtaiError> {
        if dest.len() > MAX_REQUEST_BYTES {
            return Err(CtaiError::EntropyFailure);
        }
        if dest.is_empty() {
            return Ok(());
        }

        let cur_epoch = current_fork_epoch();
        let mut reseeded = false;
        if cur_epoch != self.fork_epoch {
            self.reseed_with_additional(&[])?;
            reseeded = true;
        }

        let avail = FAST_DRBG_BUF_BYTES.saturating_sub(self.pos);
        if dest.len() <= avail {
            let end = self.pos.saturating_add(dest.len());
            if let Some(src) = self.buf.get_mut(self.pos..end) {
                dest.copy_from_slice(src);
                // Immediately wipe consumed bytes for backtracking resistance
                src.zeroize();
            }
            self.pos = end;
            return Ok(());
        }

        let _dit = DitGuard::enter();
        let (head, remaining) = dest.split_at_mut(avail);
        if avail > 0 {
            if let Some(src) = self.buf.get_mut(self.pos..FAST_DRBG_BUF_BYTES) {
                head.copy_from_slice(src);
                src.zeroize();
            }
            self.pos = FAST_DRBG_BUF_BYTES;
        }

        if remaining.len() >= FAST_DRBG_BUF_BYTES {
            let rem_len = remaining.len() as u64;
            let prep = if self.bytes_since_reseed.saturating_add(rem_len) > RESEED_INTERVAL_BYTES {
                self.reseed_with_additional(&[])
            } else if !reseeded {
                self.mix_fresh_entropy()
            } else {
                Ok(())
            };
            if let Err(e) = prep {
                head.zeroize();
                remaining.zeroize();
                return Err(e);
            }
            xor_dual_stream(&mut self.keccak, &mut self.chacha, remaining);
            self.bytes_since_reseed = self.bytes_since_reseed.saturating_add(rem_len);
        } else if !remaining.is_empty() {
            if let Err(e) = self.refill_buf(reseeded) {
                head.zeroize();
                remaining.zeroize();
                return Err(e);
            }
            let take = remaining.len();
            if let Some(src) = self.buf.get_mut(..take) {
                remaining.copy_from_slice(src);
                src.zeroize();
            }
            self.pos = take;
        }

        Ok(())
    }
}

/// Streams `Keccak1600-SpongePRNG ⊕ ChaCha20-FKE` into `dest` using fixed stack chunks
/// (zero heap allocations) while keeping both underlying keystreams disjoint from `dest`.
fn xor_dual_stream(keccak: &mut Keccak1600SpongePrng, chacha: &mut ChaCha20Fke, dest: &mut [u8]) {
    let nonce = [0u8; 12];
    let mut cipher = ChaCha20::new(&chacha.key.into(), &nonce.into());
    let mut next_key = Zeroizing::new([0u8; 32]);
    cipher.apply_keystream(&mut *next_key);

    let mut g2 = Zeroizing::new([0u8; SPONGE_RATE]);
    for chunk in dest.chunks_mut(SPONGE_RATE) {
        if let Some(g2_slice) = g2.get_mut(..chunk.len()) {
            g2_slice.fill(0);
            cipher.apply_keystream(g2_slice);
            for ((dst, &b1), &b2) in chunk
                .iter_mut()
                .zip(keccak.state.iter())
                .zip(g2_slice.iter())
            {
                *dst = b1 ^ b2;
            }
            keccak.permute();
        }
    }
    keccak.forget();
    chacha.key.copy_from_slice(&*next_key);
}

fn sha512_len_prefixed(domain: &[u8], key_part: &[u8], data: &[u8]) -> Zeroizing<[u8; 64]> {
    let len_bytes = (data.len() as u64).to_be_bytes();
    let mut hasher = Sha512::new();
    hasher.update(domain);
    hasher.update(key_part);
    hasher.update(len_bytes);
    hasher.update(data);
    let mut digest = hasher.finalize();
    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(&digest);
    digest.zeroize();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cnsa_drbg::CnsaCtrDrbgRng;

    struct CounterEntropy<'a> {
        calls: &'a core::cell::Cell<usize>,
        byte: u8,
    }

    impl EntropySource for CounterEntropy<'_> {
        fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), CtaiError> {
            self.calls.set(self.calls.get().saturating_add(1));
            for b in dest.iter_mut() {
                *b = self.byte;
                self.byte = self.byte.wrapping_add(1);
            }
            Ok(())
        }
    }

    struct CustomDefaultRng;
    impl CtaiRng for CustomDefaultRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), CtaiError> {
            dest.fill(0xA5);
            Ok(())
        }
    }

    #[test]
    fn ctai_rng_prediction_resistance_markers_fail_closed_by_default() -> Result<(), CtaiError> {
        const {
            assert!(!CustomDefaultRng::IS_PER_DRAW_PREDICTION_RESISTANT);
            assert!(CtaiDrbg::<CounterEntropy<'_>>::IS_PER_DRAW_PREDICTION_RESISTANT);
            assert!(CnsaCtrDrbgRng::<CounterEntropy<'_>>::IS_PER_DRAW_PREDICTION_RESISTANT);
            assert!(!CtaiFastDrbg::<CounterEntropy<'_>>::IS_PER_DRAW_PREDICTION_RESISTANT);
        }

        let calls = core::cell::Cell::new(0usize);
        let mut cnsa = CnsaCtrDrbgRng::new_from_entropy(
            CounterEntropy {
                calls: &calls,
                byte: 1,
            },
            b"ctai-cnsa-rng",
        )?;
        assert_eq!(calls.get(), 2);
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        cnsa.fill_bytes(&mut a)?;
        assert_eq!(calls.get(), 3);
        cnsa.fill_bytes(&mut b)?;
        assert_eq!(calls.get(), 4);
        assert_ne!(a, [0u8; 32]);
        assert_ne!(a, b);
        Ok(())
    }
}
