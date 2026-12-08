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

use alloc::vec;
use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use keccak::Keccak;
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

    fn squeeze_xor_and_forget(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(SPONGE_RATE) {
            for (dst, &src) in chunk.iter_mut().zip(self.state.iter()) {
                *dst ^= src;
            }
            self.permute();
        }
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
        Keccak::new().with_f1600(|f| f(&mut lanes));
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

    fn generate_and_erase(&mut self, dest: &mut [u8]) {
        let nonce = [0u8; 12];
        let mut cipher = ChaCha20::new(&self.key.into(), &nonce.into());
        let mut next_key = [0u8; 32];
        cipher.apply_keystream(&mut next_key);
        cipher.apply_keystream(dest);
        self.key.copy_from_slice(&next_key);
        next_key.zeroize();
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
/// architecture, `current_fork_epoch()` process-fork detection on every draw, and automatic
/// `1 MiB` reseed interval as [`CtaiDrbg`], while amortizing OS entropy reseeds and dual-PRNG
/// refills across a `4 KiB` forward-secure inline buffer (immediately wiping every consumed
/// byte on draw for backtracking resistance).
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
}

impl<E: EntropySource> CtaiFastDrbg<E> {
    /// Instantiates a high-frequency buffered `CTAI-DRBG-v1` with two independent OS/HW
    /// entropy reads (`64 B` + `32 B`).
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

    #[inline(never)]
    fn refill_buf(&mut self) {
        self.buf.zeroize();
        xor_dual_stream(&mut self.keccak, &mut self.chacha, &mut self.buf);
        self.pos = 0;
    }
}

impl<E: EntropySource> CtaiRng for CtaiFastDrbg<E> {
    #[inline]
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), CtaiError> {
        if dest.len() > MAX_REQUEST_BYTES {
            return Err(CtaiError::EntropyFailure);
        }
        if dest.is_empty() {
            return Ok(());
        }

        let req_len = dest.len() as u64;
        let cur_epoch = current_fork_epoch();
        let next_total = self.bytes_since_reseed.saturating_add(req_len);
        if cur_epoch != self.fork_epoch || next_total > RESEED_INTERVAL_BYTES {
            self.reseed_with_additional(&[])?;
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
            self.bytes_since_reseed = self.bytes_since_reseed.saturating_add(req_len);
            return Ok(());
        }

        let _dit = DitGuard::enter();
        let mut remaining = dest;
        if avail > 0 {
            let (head, tail) = remaining.split_at_mut(avail);
            if let Some(src) = self.buf.get_mut(self.pos..FAST_DRBG_BUF_BYTES) {
                head.copy_from_slice(src);
                src.zeroize();
            }
            self.pos = FAST_DRBG_BUF_BYTES;
            remaining = tail;
        }

        if remaining.len() >= FAST_DRBG_BUF_BYTES {
            xor_dual_stream(&mut self.keccak, &mut self.chacha, remaining);
        } else if !remaining.is_empty() {
            self.refill_buf();
            let take = remaining.len();
            if let Some(src) = self.buf.get_mut(..take) {
                remaining.copy_from_slice(src);
                src.zeroize();
            }
            self.pos = take;
        }

        self.bytes_since_reseed = self.bytes_since_reseed.saturating_add(req_len);
        Ok(())
    }
}

/// Stack fast-path threshold for `xor_dual_stream` (`256 B` covers all nonces/seeds with 0 allocs).
const STACK_STREAM_MAX: usize = 256;

fn xor_dual_stream(keccak: &mut Keccak1600SpongePrng, chacha: &mut ChaCha20Fke, dest: &mut [u8]) {
    if dest.len() <= STACK_STREAM_MAX {
        let mut g1 = Zeroizing::new([0u8; STACK_STREAM_MAX]);
        let mut g2 = Zeroizing::new([0u8; STACK_STREAM_MAX]);
        let len = dest.len();
        if let (Some(g1_s), Some(g2_s)) = (g1.get_mut(..len), g2.get_mut(..len)) {
            keccak.squeeze_xor_and_forget(g1_s);
            chacha.generate_and_erase(g2_s);
            for ((dst, &b1), &b2) in dest.iter_mut().zip(g1_s.iter()).zip(g2_s.iter()) {
                *dst = b1 ^ b2;
            }
        }
    } else {
        let mut g1_buf = Zeroizing::new(vec![0u8; dest.len()]);
        let mut g2_buf = Zeroizing::new(vec![0u8; dest.len()]);
        keccak.squeeze_xor_and_forget(&mut g1_buf);
        chacha.generate_and_erase(&mut g2_buf);
        for ((dst, &b1), &b2) in dest.iter_mut().zip(g1_buf.iter()).zip(g2_buf.iter()) {
            *dst = b1 ^ b2;
        }
    }
}

fn sha512_len_prefixed(domain: &[u8], key_part: &[u8], data: &[u8]) -> Zeroizing<[u8; 64]> {
    let len_bytes = (data.len() as u64).to_be_bytes();
    let mut hasher = Sha512::new();
    hasher.update(domain);
    hasher.update(key_part);
    hasher.update(len_bytes);
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(&digest);
    out
}
