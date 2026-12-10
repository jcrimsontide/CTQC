//! NIST SP 800-90A Rev. 1 `CTR_DRBG(AES-256)` with `Block_Cipher_df` (`SPEC.md` §2.5).
//!
//! Dedicated compliant DRBG for `CNSA-2.0-Strict (0x0301)`, supporting mandatory
//! per-call prediction-resistance reseeding from an SP 800-90B OS entropy source.

use aes::Aes256;
use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
use alloc::vec::Vec;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::drbg::{CtaiRng, EntropySource};
use crate::error::CtaiError;
use crate::hw_guard::{DitGuard, current_fork_epoch};

const KEY_LEN: usize = 32;
const BLOCK_LEN: usize = 16;
const SEED_LEN: usize = KEY_LEN + BLOCK_LEN; // 48 bytes
const MIN_ENTROPY_BYTES: usize = 32;
const MIN_NONCE_BYTES: usize = 16;
const MAX_REQUEST_BYTES: usize = 65_536;
const MAX_RESEED_COUNTER: u64 = 1u64 << 48;

/// NIST SP 800-90A §10.3.2 fixed `Block_Cipher_df` key `0x000102..1F`.
const DF_KEY: [u8; KEY_LEN] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];

/// SP 800-90A Rev. 1 `CTR_DRBG(AES-256)` with `Block_Cipher_df` (`ZeroizeOnDrop`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CnsaCtrDrbg {
    key: [u8; KEY_LEN],
    v: [u8; BLOCK_LEN],
    #[zeroize(skip)]
    reseed_counter: u64,
}

impl CnsaCtrDrbg {
    /// Instantiates `CTR_DRBG(AES-256)` with derivation function (`SP 800-90A` §10.2.1.3.2).
    pub fn instantiate(
        entropy_input: &[u8],
        nonce: &[u8],
        personalization: &[u8],
    ) -> Result<Self, CtaiError> {
        let _dit = DitGuard::enter();
        if entropy_input.len() < MIN_ENTROPY_BYTES || nonce.len() < MIN_NONCE_BYTES {
            return Err(CtaiError::EntropyFailure);
        }
        let seed_cap = entropy_input
            .len()
            .checked_add(nonce.len())
            .and_then(|n| n.checked_add(personalization.len()))
            .ok_or(CtaiError::EntropyFailure)?;
        let mut seed_input = Zeroizing::new(Vec::with_capacity(seed_cap));
        seed_input.extend_from_slice(entropy_input);
        seed_input.extend_from_slice(nonce);
        seed_input.extend_from_slice(personalization);

        let mut seed_material = Zeroizing::new(block_cipher_df(&seed_input)?);
        seed_input.zeroize();

        let mut drbg = Self {
            key: [0u8; KEY_LEN],
            v: [0u8; BLOCK_LEN],
            reseed_counter: 1,
        };
        drbg.update(&seed_material);
        seed_material.zeroize();
        Ok(drbg)
    }

    /// Reseeds `CTR_DRBG(AES-256)` (`SP 800-90A` §10.2.1.4.2).
    pub fn reseed(
        &mut self,
        entropy_input: &[u8],
        additional_input: &[u8],
    ) -> Result<(), CtaiError> {
        let _dit = DitGuard::enter();
        if entropy_input.len() < MIN_ENTROPY_BYTES {
            return Err(CtaiError::EntropyFailure);
        }
        let seed_cap = entropy_input
            .len()
            .checked_add(additional_input.len())
            .ok_or(CtaiError::EntropyFailure)?;
        let mut seed_input = Zeroizing::new(Vec::with_capacity(seed_cap));
        seed_input.extend_from_slice(entropy_input);
        seed_input.extend_from_slice(additional_input);

        let mut seed_material = Zeroizing::new(block_cipher_df(&seed_input)?);
        seed_input.zeroize();

        self.update(&seed_material);
        seed_material.zeroize();
        self.reseed_counter = 1;
        Ok(())
    }

    /// Generates pseudorandom bytes (`SP 800-90A` §10.2.1.5.2) with backtracking update.
    pub fn generate(&mut self, additional_input: &[u8], out: &mut [u8]) -> Result<(), CtaiError> {
        let _dit = DitGuard::enter();
        if out.len() > MAX_REQUEST_BYTES || self.reseed_counter > MAX_RESEED_COUNTER {
            return Err(CtaiError::EntropyFailure);
        }

        let mut add_seed = if additional_input.is_empty() {
            Zeroizing::new([0u8; SEED_LEN])
        } else {
            let derived = Zeroizing::new(block_cipher_df(additional_input)?);
            self.update(&derived);
            derived
        };

        let cipher = Aes256::new(&Array::from(self.key));
        for chunk in out.chunks_mut(BLOCK_LEN) {
            increment_v(&mut self.v);
            let mut block = Zeroizing::new(Array::from(self.v));
            cipher.encrypt_block(&mut block);
            for (dst, &src) in chunk.iter_mut().zip(block.iter()) {
                *dst = src;
            }
            block.zeroize();
        }

        self.update(&add_seed);
        add_seed.zeroize();
        self.reseed_counter = self.reseed_counter.saturating_add(1);
        Ok(())
    }

    /// Generates bytes with mandatory per-call prediction-resistance reseed (`SPEC.md` §2.5).
    pub fn generate_with_prediction_resistance<E: EntropySource>(
        &mut self,
        entropy: &mut E,
        additional_input: &[u8],
        out: &mut [u8],
    ) -> Result<(), CtaiError> {
        let _dit = DitGuard::enter();
        let mut fresh = Zeroizing::new([0u8; MIN_ENTROPY_BYTES]);
        entropy.fill_entropy(&mut *fresh)?;
        self.reseed(&*fresh, additional_input)?;
        fresh.zeroize();
        self.generate(&[], out)
    }

    /// `CTR_DRBG_Update` (`SP 800-90A` §10.2.1.2).
    fn update(&mut self, provided_data: &[u8; SEED_LEN]) {
        let cipher = Aes256::new(&Array::from(self.key));
        let mut temp = [0u8; SEED_LEN];

        for chunk in temp.chunks_mut(BLOCK_LEN) {
            increment_v(&mut self.v);
            let mut block = Array::from(self.v);
            cipher.encrypt_block(&mut block);
            chunk.copy_from_slice(&block);
            block.zeroize();
        }

        for (t, &p) in temp.iter_mut().zip(provided_data.iter()) {
            *t ^= p;
        }

        let (new_key, new_v) = temp.split_at(KEY_LEN);
        self.key.copy_from_slice(new_key);
        self.v.copy_from_slice(new_v);
        temp.zeroize();
    }
}

#[inline]
fn increment_v(v: &mut [u8; BLOCK_LEN]) {
    let val = u128::from_be_bytes(*v).wrapping_add(1);
    *v = val.to_be_bytes();
}

/// `BCC` (`SP 800-90A` §10.3.3): CBC-MAC over `iv || s` (both 16-byte block-aligned).
fn bcc(cipher: &Aes256, iv: &[u8; BLOCK_LEN], s: &[u8]) -> [u8; BLOCK_LEN] {
    let mut chaining = *iv;
    let mut block = Array::from(chaining);
    cipher.encrypt_block(&mut block);
    chaining.copy_from_slice(&block);

    let (blocks, _) = s.as_chunks::<BLOCK_LEN>();
    for blk in blocks {
        for (c, &b) in chaining.iter_mut().zip(blk.iter()) {
            *c ^= b;
        }
        let mut enc = Array::from(chaining);
        cipher.encrypt_block(&mut enc);
        chaining.copy_from_slice(&enc);
        enc.zeroize();
    }
    block.zeroize();
    chaining
}

/// `Block_Cipher_df` (`SP 800-90A` §10.3.2) for `AES-256` producing `48` bytes (`seedlen`).
fn block_cipher_df(input: &[u8]) -> Result<[u8; SEED_LEN], CtaiError> {
    let l_u32 = u32::try_from(input.len()).map_err(|_| CtaiError::EntropyFailure)?;
    let n_u32 = SEED_LEN as u32;

    // S = L || N || input || 0x80 || 0x00* padded to multiple of 16 bytes
    let raw_len = 4usize
        .checked_add(4)
        .and_then(|n| n.checked_add(input.len()))
        .and_then(|n| n.checked_add(1))
        .ok_or(CtaiError::EntropyFailure)?;
    let pad_len = (BLOCK_LEN - (raw_len % BLOCK_LEN)) % BLOCK_LEN;
    let total_len = raw_len
        .checked_add(pad_len)
        .ok_or(CtaiError::EntropyFailure)?;
    let mut s = Zeroizing::new(Vec::with_capacity(total_len));
    s.extend_from_slice(&l_u32.to_be_bytes());
    s.extend_from_slice(&n_u32.to_be_bytes());
    s.extend_from_slice(input);
    s.push(0x80);
    s.resize(total_len, 0u8);

    let df_cipher = Aes256::new(&Array::from(DF_KEY));
    let mut temp = Zeroizing::new([0u8; SEED_LEN]);
    for (idx, chunk) in temp.chunks_mut(BLOCK_LEN).enumerate() {
        let mut iv = [0u8; BLOCK_LEN];
        let (prefix, _) = iv.split_at_mut(4);
        prefix.copy_from_slice(&(idx as u32).to_be_bytes());
        let mac = bcc(&df_cipher, &iv, &s);
        chunk.copy_from_slice(&mac);
    }
    s.zeroize();

    let (k_slice, x_slice) = temp.split_at(KEY_LEN);
    let mut k = Zeroizing::new([0u8; KEY_LEN]);
    let mut x = Zeroizing::new([0u8; BLOCK_LEN]);
    k.copy_from_slice(k_slice);
    x.copy_from_slice(x_slice);
    temp.zeroize();

    let out_cipher = Aes256::new(&Array::from(*k));
    k.zeroize();

    let mut out = [0u8; SEED_LEN];
    for chunk in out.chunks_mut(BLOCK_LEN) {
        let mut blk = Array::from(*x);
        out_cipher.encrypt_block(&mut blk);
        x.copy_from_slice(&blk);
        chunk.copy_from_slice(&*x);
        blk.zeroize();
    }
    x.zeroize();

    Ok(out)
}

/// Fork-safe [`CtaiRng`] wrapper around [`CnsaCtrDrbg`] enforcing mandatory SP 800-90A
/// per-draw prediction resistance from an owned [`EntropySource`].
///
/// Deliberately omits `Clone` and `Debug` and zeroizes all DRBG state on drop.
#[derive(ZeroizeOnDrop)]
pub struct CnsaCtrDrbgRng<E: EntropySource> {
    inner: CnsaCtrDrbg,
    #[zeroize(skip)]
    entropy: E,
    #[zeroize(skip)]
    fork_epoch: (u32, u64),
}

impl<E: EntropySource> CnsaCtrDrbgRng<E> {
    /// Instantiates a prediction-resistant `CTR_DRBG(AES-256)` [`CtaiRng`] by reading
    /// `32 B` of entropy and a `16 B` nonce from `entropy`.
    pub fn new_from_entropy(mut entropy: E, personalization: &[u8]) -> Result<Self, CtaiError> {
        let _dit = DitGuard::enter();
        let mut ent = Zeroizing::new([0u8; MIN_ENTROPY_BYTES]);
        let mut nonce = Zeroizing::new([0u8; MIN_NONCE_BYTES]);
        entropy.fill_entropy(&mut *ent)?;
        entropy.fill_entropy(&mut *nonce)?;
        let inner = CnsaCtrDrbg::instantiate(&*ent, &*nonce, personalization)?;
        ent.zeroize();
        nonce.zeroize();
        Ok(Self {
            inner,
            entropy,
            fork_epoch: current_fork_epoch(),
        })
    }
}

impl<E: EntropySource> CtaiRng for CnsaCtrDrbgRng<E> {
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
        if cur_epoch != self.fork_epoch {
            let mut fork_ent = Zeroizing::new([0u8; MIN_ENTROPY_BYTES]);
            self.entropy.fill_entropy(&mut *fork_ent)?;
            self.inner.reseed(&*fork_ent, b"CTAI-CNSA-FORK-RESEED")?;
            fork_ent.zeroize();
            self.fork_epoch = cur_epoch;
        }
        self.inner
            .generate_with_prediction_resistance(&mut self.entropy, &[], dest)
    }
}
