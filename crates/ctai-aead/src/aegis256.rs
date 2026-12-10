//! Finalized RFC 10032 `AEGIS-256` + `TurboSHAKE256 CTX-384` committing AEAD
//! (`#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`).
//!
//! Dispatches at runtime to the isolated AES-NI kernel in `ctai_primitives::simd_accel`
//! on `x86_64` (unless `portable-scalar` is enabled), with `aes::hazmat::cipher_round_par`
//! fallback for ARMv8 Crypto (`aarch64`), constant-time bit-sliced software (`fixslice`) on
//! embedded/WASM targets, and `portable-scalar` builds — keeping `ctai-aead` strictly
//! `#![forbid(unsafe_code)]`.
//!
//! For CTQC `0x0114` (`CTAI-Sovereign-Stream-AEGIS`), raw `AEGIS-256` tags are NEVER exposed on
//! the wire: [`Aegis256Ctx384Session`] transforms the 32-byte `AEGIS-256` tag through a
//! pre-keyed RFC 9861 `TurboSHAKE256` (12-round `Keccak-p[1600, 12]`, 256-bit security level,
//! 512-bit capacity) `CTX-384` commitment (`48 B`), producing a 384-bit commitment tag
//! (`192`-bit classical birthday / `>= 128`-bit BHT, `>= 153.6`-bit CNS generic quantum
//! collision resistance under QROM sponge assumptions) and defeating Derbez et al.'s
//! `ToSC 2024` FROB attack.

use aes::hazmat::{Block, Block8, cipher_round_par};
use ctai_primitives::simd_accel::{aegis256_decrypt_hw, aegis256_encrypt_hw};
use ctai_primitives::turbo_hash::{TURBOSHAKE_DEFAULT_DOMAIN, TurboShake256KeyedState};
use ctai_primitives::{CtaiError, DitGuard, SuiteId, declassify_auth_verdict};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// `AEGIS-256` key size in bytes (`256` bits).
pub const AEGIS256_KEY_BYTES: usize = 32;
/// `AEGIS-256` nonce size in bytes (`256` bits).
pub const AEGIS256_NONCE_BYTES: usize = 32;
/// Raw `AEGIS-256` 256-bit internal tag size (`32 B`).
pub const AEGIS256_RAW_TAG256_BYTES: usize = 32;
/// `TurboSHAKE256 CTX-384` committing wire tag size (`48 B`, 384-bit commitment tag: `192`-bit
/// classical birthday / `>= 128`-bit BHT, `>= 153.6`-bit CNS generic quantum collision resistance
/// under QROM sponge assumptions).
pub const AEGIS256_CTX384_TAG_BYTES: usize = 48;

const DOM_AEGIS_CTX: &[u8] = b"CTAI-AEGIS-CTX-v1";

/// RFC 10032 §4.1 exclusive byte-length limit (`< 2^61` bytes so bit lengths never overflow `u64`).
const AEGIS256_MAX_BYTES_EXCLUSIVE: u64 = 1u64 << 61;

#[inline]
fn checked_ad_parts_len(ad_parts: &[&[u8]]) -> Result<usize, CtaiError> {
    let ad_len = ad_parts
        .iter()
        .try_fold(0usize, |acc, p| acc.checked_add(p.len()))
        .ok_or(CtaiError::MalformedHeader)?;
    if (ad_len as u64) >= AEGIS256_MAX_BYTES_EXCLUSIVE {
        return Err(CtaiError::MalformedHeader);
    }
    Ok(ad_len)
}

#[inline]
fn check_aegis_byte_limit(len_bytes: u64) -> Result<(), CtaiError> {
    if len_bytes >= AEGIS256_MAX_BYTES_EXCLUSIVE {
        return Err(CtaiError::MalformedHeader);
    }
    Ok(())
}

/// RFC 10032 §2 Fibonacci constant `C0`.
const C0: [u8; 16] = [
    0x00, 0x01, 0x01, 0x02, 0x03, 0x05, 0x08, 0x0d, 0x15, 0x22, 0x37, 0x59, 0x90, 0xe9, 0x79, 0x62,
];

/// RFC 10032 §2 Fibonacci constant `C1`.
const C1: [u8; 16] = [
    0xdb, 0x3d, 0x18, 0x55, 0x6d, 0xc2, 0x2f, 0xf1, 0x20, 0x11, 0x31, 0x42, 0x73, 0xb5, 0x28, 0xdd,
];

#[inline]
fn xor16(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for ((d, &x), &y) in out.iter_mut().zip(a.iter()).zip(b.iter()) {
        *d = x ^ y;
    }
    out
}

#[inline]
fn and16(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for ((d, &x), &y) in out.iter_mut().zip(a.iter()).zip(b.iter()) {
        *d = x & y;
    }
    out
}

/// Low-level RFC 10032 §4 `AEGIS-256` 768-bit state (`[S0..S5]`, `ZeroizeOnDrop`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Aegis256State {
    s: [[u8; 16]; 6],
}

impl Aegis256State {
    /// Constructs a state from explicit blocks (used for RFC 10032 Appendix A.3.1 Update KAT).
    #[inline]
    pub const fn from_blocks(s: [[u8; 16]; 6]) -> Self {
        Self { s }
    }

    /// Returns the raw 6-block state (used for RFC 10032 Appendix A.3.1 Update KAT).
    #[inline]
    pub const fn as_blocks(&self) -> &[[u8; 16]; 6] {
        &self.s
    }

    /// RFC 10032 §4.3 `Update(M)`: executes all 6 `AESRound` steps in parallel via `cipher_round_par`.
    #[inline]
    pub fn update(&mut self, m: &[u8; 16]) {
        let mut s0_xor_m = xor16(&self.s[0], m);
        let z = Block::default();
        let mut blocks = Block8::from([
            Block::from(self.s[5]),
            Block::from(self.s[0]),
            Block::from(self.s[1]),
            Block::from(self.s[2]),
            Block::from(self.s[3]),
            Block::from(self.s[4]),
            z,
            z,
        ]);
        let mut rks = Block8::from([
            Block::from(s0_xor_m),
            Block::from(self.s[1]),
            Block::from(self.s[2]),
            Block::from(self.s[3]),
            Block::from(self.s[4]),
            Block::from(self.s[5]),
            z,
            z,
        ]);
        cipher_round_par(&mut blocks, &rks);
        for (dst, src) in self.s.iter_mut().zip(blocks.iter()) {
            dst.copy_from_slice(src.as_slice());
        }
        s0_xor_m.zeroize();
        for blk in blocks.iter_mut() {
            blk.as_mut_slice().zeroize();
        }
        for rk in rks.iter_mut() {
            rk.as_mut_slice().zeroize();
        }
    }

    /// RFC 10032 §4.4 `Init(key, nonce)`.
    pub fn init(key: &[u8; AEGIS256_KEY_BYTES], nonce: &[u8; AEGIS256_NONCE_BYTES]) -> Self {
        let (k0_s, k1_s) = key.split_at(16);
        let (n0_s, n1_s) = nonce.split_at(16);
        let mut k0 = [0u8; 16];
        let mut k1 = [0u8; 16];
        let mut n0 = [0u8; 16];
        let mut n1 = [0u8; 16];
        k0.copy_from_slice(k0_s);
        k1.copy_from_slice(k1_s);
        n0.copy_from_slice(n0_s);
        n1.copy_from_slice(n1_s);

        let mut k0n0 = xor16(&k0, &n0);
        let mut k1n1 = xor16(&k1, &n1);
        let mut st = Self {
            s: [k0n0, k1n1, C1, C0, xor16(&k0, &C0), xor16(&k1, &C1)],
        };
        for _ in 0..4 {
            st.update(&k0);
            st.update(&k1);
            st.update(&k0n0);
            st.update(&k1n1);
        }
        k0.zeroize();
        k1.zeroize();
        k0n0.zeroize();
        k1n1.zeroize();
        st
    }

    #[inline]
    fn keystream_block(&self) -> [u8; 16] {
        let s23 = and16(&self.s[2], &self.s[3]);
        xor16(&xor16(&self.s[1], &self.s[4]), &xor16(&self.s[5], &s23))
    }

    /// Absorbs multi-part associated data as zero-padded 16-byte blocks (streaming, zero alloc).
    pub fn absorb_ad_parts(&mut self, ad_parts: &[&[u8]]) -> Result<u64, CtaiError> {
        let total_len = checked_ad_parts_len(ad_parts)?;
        let mut partial = [0u8; 16];
        let mut pos = 0usize;

        for &part in ad_parts {
            let mut rem = part;
            if pos != 0 {
                let take = (16 - pos).min(rem.len());
                let (h, t) = rem.split_at(take);
                if let Some(slot) = partial.get_mut(pos..pos + take) {
                    slot.copy_from_slice(h);
                }
                pos += take;
                rem = t;
                if pos == 16 {
                    self.update(&partial);
                    pos = 0;
                }
            }
            let (full, tail) = rem.as_chunks::<16>();
            for blk in full {
                self.update(blk);
            }
            if !tail.is_empty() {
                partial = [0u8; 16];
                if let Some(slot) = partial.get_mut(..tail.len()) {
                    slot.copy_from_slice(tail);
                }
                pos = tail.len();
            }
        }
        if pos != 0 {
            if let Some(tail_zeros) = partial.get_mut(pos..) {
                tail_zeros.fill(0);
            }
            self.update(&partial);
        }
        partial.zeroize();
        Ok(total_len as u64)
    }

    /// Encrypts `buffer` in-place (RFC 10032 §4.6).
    pub fn encrypt_in_place(&mut self, buffer: &mut [u8]) {
        let (full, tail) = buffer.as_chunks_mut::<16>();
        for blk in full {
            let z = self.keystream_block();
            let xi = *blk;
            self.update(&xi);
            *blk = xor16(&xi, &z);
        }
        if !tail.is_empty() {
            let z = self.keystream_block();
            let mut xi = [0u8; 16];
            if let Some(slot) = xi.get_mut(..tail.len()) {
                slot.copy_from_slice(tail);
            }
            self.update(&xi);
            for (dst, &zb) in tail.iter_mut().zip(z.iter()) {
                *dst ^= zb;
            }
            xi.zeroize();
        }
    }

    /// Decrypts `buffer` in-place (RFC 10032 §4.7 & §4.8). Caller MUST verify tag before exposing `buffer`!
    pub fn decrypt_in_place(&mut self, buffer: &mut [u8]) {
        let (full, tail) = buffer.as_chunks_mut::<16>();
        for blk in full {
            let z = self.keystream_block();
            let xi = xor16(blk, &z);
            self.update(&xi);
            *blk = xi;
        }
        if !tail.is_empty() {
            let z = self.keystream_block();
            let mut xi = [0u8; 16];
            for ((dst, &zb), x_slot) in tail.iter_mut().zip(z.iter()).zip(xi.iter_mut()) {
                let p = *dst ^ zb;
                *dst = p;
                *x_slot = p;
            }
            self.update(&xi);
            xi.zeroize();
        }
    }

    /// RFC 10032 §4.9 `Finalize(|ad|, |msg|)` returning `(tag128, tag256)`.
    ///
    /// Enforces RFC 10032 §4.1 length bounds (`ad_len_bytes < 2^61` and `msg_len_bytes < 2^61`).
    pub fn finalize_tags(
        &mut self,
        ad_len_bytes: u64,
        msg_len_bytes: u64,
    ) -> Result<([u8; 16], [u8; 32]), CtaiError> {
        check_aegis_byte_limit(ad_len_bytes)?;
        check_aegis_byte_limit(msg_len_bytes)?;
        let ad_bits = ad_len_bytes
            .checked_mul(8)
            .ok_or(CtaiError::MalformedHeader)?;
        let msg_bits = msg_len_bytes
            .checked_mul(8)
            .ok_or(CtaiError::MalformedHeader)?;
        let mut len_blk = [0u8; 16];
        let (lo, hi) = len_blk.split_at_mut(8);
        lo.copy_from_slice(&ad_bits.to_le_bytes());
        hi.copy_from_slice(&msg_bits.to_le_bytes());

        let mut t = xor16(&self.s[3], &len_blk);
        for _ in 0..7 {
            self.update(&t);
        }
        t.zeroize();
        let mut t0 = xor16(&xor16(&self.s[0], &self.s[1]), &self.s[2]);
        let mut t1 = xor16(&xor16(&self.s[3], &self.s[4]), &self.s[5]);
        let tag128 = xor16(&t0, &t1);
        let mut tag256 = [0u8; 32];
        let (a, b) = tag256.split_at_mut(16);
        a.copy_from_slice(&t0);
        b.copy_from_slice(&t1);
        t0.zeroize();
        t1.zeroize();
        Ok((tag128, tag256))
    }
}

/// Raw RFC 10032 `AEGIS-256` detached in-place encryption returning `(tag128, tag256)`.
///
/// Exposed for RFC 10032 Appendix A.3 KAT verification; CTQC wire suites MUST always use
/// [`Aegis256Ctx384Session`] (`CTX-384` committing tags).
#[doc(hidden)]
pub fn raw_aegis256_encrypt_in_place(
    key: &[u8; AEGIS256_KEY_BYTES],
    nonce: &[u8; AEGIS256_NONCE_BYTES],
    ad: &[u8],
    buffer: &mut [u8],
) -> Result<([u8; 16], [u8; 32]), CtaiError> {
    let _ = checked_ad_parts_len(&[ad])?;
    check_aegis_byte_limit(buffer.len() as u64)?;
    if let Some(tags) = aegis256_encrypt_hw(key, nonce, &[ad], buffer) {
        return Ok(tags);
    }
    let mut st = Aegis256State::init(key, nonce);
    let ad_bytes = st.absorb_ad_parts(&[ad])?;
    st.encrypt_in_place(buffer);
    st.finalize_tags(ad_bytes, buffer.len() as u64)
}

/// Raw RFC 10032 `AEGIS-256` detached in-place decryption verifying 256-bit tag in constant time.
#[doc(hidden)]
pub fn raw_aegis256_decrypt_in_place_256(
    key: &[u8; AEGIS256_KEY_BYTES],
    nonce: &[u8; AEGIS256_NONCE_BYTES],
    ad: &[u8],
    buffer: &mut [u8],
    tag256: &[u8; 32],
) -> Result<(), CtaiError> {
    if checked_ad_parts_len(&[ad]).is_err() || check_aegis_byte_limit(buffer.len() as u64).is_err()
    {
        buffer.zeroize();
        return Err(CtaiError::MalformedHeader);
    }
    let (mut tag128, expected) = if let Some(tags) = aegis256_decrypt_hw(key, nonce, &[ad], buffer)
    {
        tags
    } else {
        let mut st = Aegis256State::init(key, nonce);
        let ad_bytes = match st.absorb_ad_parts(&[ad]) {
            Ok(n) => n,
            Err(e) => {
                buffer.zeroize();
                return Err(e);
            }
        };
        st.decrypt_in_place(buffer);
        match st.finalize_tags(ad_bytes, buffer.len() as u64) {
            Ok(tags) => tags,
            Err(e) => {
                buffer.zeroize();
                return Err(e);
            }
        }
    };
    tag128.zeroize();
    let expected = Zeroizing::new(expected);
    if declassify_auth_verdict(expected.ct_eq(tag256)) {
        Ok(())
    } else {
        buffer.zeroize();
        Err(CtaiError::AuthenticationFailed)
    }
}

/// Pre-keyed `AEGIS-256 + TurboSHAKE256 CTX-384` committing AEAD session (`ZeroizeOnDrop`).
///
/// Replaces the raw 32-byte `AEGIS-256` tag with a 48-byte key-, nonce-, AAD-, and tag-bound
/// RFC 9861 `TurboSHAKE256` (12-round `Keccak-p[1600, 12]`, 256-bit security level, 512-bit
/// capacity) `CTX-384` 384-bit commitment tag (`192`-bit classical birthday / `>= 128`-bit BHT,
/// `>= 153.6`-bit CNS generic quantum collision resistance under QROM sponge assumptions),
/// defeating Derbez et al.'s `ToSC 2024` FROB attack while retaining ~1–1.5M+ 1 KiB msgs/sec
/// throughput.
#[derive(ZeroizeOnDrop)]
pub struct Aegis256Ctx384Session {
    key: [u8; AEGIS256_KEY_BYTES],
    suite_id_be: [u8; 2],
    ctx_state: TurboShake256KeyedState,
}

impl Aegis256Ctx384Session {
    /// Initializes a pre-keyed `AEGIS-256 + CTX-384` session for `(suite_id, k_root)`.
    pub fn new(suite_id: SuiteId, k_root: &[u8; AEGIS256_KEY_BYTES]) -> Result<Self, CtaiError> {
        let ctx_state = TurboShake256KeyedState::new(k_root, DOM_AEGIS_CTX)?;
        Ok(Self {
            key: *k_root,
            suite_id_be: suite_id.to_be_bytes(),
            ctx_state,
        })
    }

    #[inline]
    fn compute_ctx384(
        &self,
        nonce: &[u8; AEGIS256_NONCE_BYTES],
        ad_parts: &[&[u8]],
        raw_tag256: &[u8; AEGIS256_RAW_TAG256_BYTES],
    ) -> Result<[u8; AEGIS256_CTX384_TAG_BYTES], CtaiError> {
        let ad_len = checked_ad_parts_len(ad_parts)?;
        let mut h = self.ctx_state.hasher();
        h.update(&self.suite_id_be);
        h.update(nonce);
        h.update(&(ad_len as u64).to_be_bytes());
        for part in ad_parts {
            h.update(part);
        }
        h.update(raw_tag256);
        let mut out = [0u8; AEGIS256_CTX384_TAG_BYTES];
        h.finalize_xof(TURBOSHAKE_DEFAULT_DOMAIN, &mut out)?;
        Ok(out)
    }

    /// Encrypts `buffer` in-place with zero heap allocations, returning the `48 B` `CTX-384` tag.
    pub fn seal_in_place_parts(
        &self,
        nonce: &[u8; AEGIS256_NONCE_BYTES],
        ad_parts: &[&[u8]],
        buffer: &mut [u8],
    ) -> Result<[u8; AEGIS256_CTX384_TAG_BYTES], CtaiError> {
        let _dit = DitGuard::enter();
        let _ = checked_ad_parts_len(ad_parts)?;
        check_aegis_byte_limit(buffer.len() as u64)?;
        let (mut tag128, raw_tag256) =
            if let Some(tags) = aegis256_encrypt_hw(&self.key, nonce, ad_parts, buffer) {
                tags
            } else {
                let mut st = Aegis256State::init(&self.key, nonce);
                let ad_bytes = st.absorb_ad_parts(ad_parts)?;
                st.encrypt_in_place(buffer);
                st.finalize_tags(ad_bytes, buffer.len() as u64)?
            };
        tag128.zeroize();
        let raw_tag256 = Zeroizing::new(raw_tag256);
        self.compute_ctx384(nonce, ad_parts, &raw_tag256)
    }

    /// Decrypts and authenticates `buffer` in-place against `ctx_tag` (`48 B`), wiping `buffer` on failure.
    pub fn open_in_place_parts(
        &self,
        nonce: &[u8; AEGIS256_NONCE_BYTES],
        ad_parts: &[&[u8]],
        buffer: &mut [u8],
        ctx_tag: &[u8; AEGIS256_CTX384_TAG_BYTES],
    ) -> Result<(), CtaiError> {
        let _dit = DitGuard::enter();
        if checked_ad_parts_len(ad_parts).is_err()
            || check_aegis_byte_limit(buffer.len() as u64).is_err()
        {
            buffer.zeroize();
            return Err(CtaiError::MalformedHeader);
        }
        let (mut tag128, raw_tag256) =
            if let Some(tags) = aegis256_decrypt_hw(&self.key, nonce, ad_parts, buffer) {
                tags
            } else {
                let mut st = Aegis256State::init(&self.key, nonce);
                let ad_bytes = match st.absorb_ad_parts(ad_parts) {
                    Ok(n) => n,
                    Err(e) => {
                        buffer.zeroize();
                        return Err(e);
                    }
                };
                st.decrypt_in_place(buffer);
                match st.finalize_tags(ad_bytes, buffer.len() as u64) {
                    Ok(tags) => tags,
                    Err(e) => {
                        buffer.zeroize();
                        return Err(e);
                    }
                }
            };
        tag128.zeroize();
        let raw_tag256 = Zeroizing::new(raw_tag256);
        let expected_ctx = match self.compute_ctx384(nonce, ad_parts, &raw_tag256) {
            Ok(ctx) => Zeroizing::new(ctx),
            Err(e) => {
                buffer.zeroize();
                return Err(e);
            }
        };
        if declassify_auth_verdict(expected_ctx.ct_eq(ctx_tag)) {
            Ok(())
        } else {
            buffer.zeroize();
            Err(CtaiError::AuthenticationFailed)
        }
    }
}
