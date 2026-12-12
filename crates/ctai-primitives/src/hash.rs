//! Cryptographic hashing, XOF, MAC, and KDF primitives (`SPEC.md` §2.2, §3).
//!
//! Backed by F*-verified `libcrux-sha3` (`SHA3-256`, `SHA3-512`), CTQC's owned
//! `ZeroizeOnDrop` `Keccak-f[1600]` sponges (`Shake256Hasher` / `Kmac256Hasher`,
//! cross-verified against `libcrux-kmac 0.0.3` as a dev-only test oracle and OpenSSL `3.5`),
//! and RustCrypto `sha2` / `hkdf` (`SHA-384`, `SHA-512`, `HKDF-SHA-512` for `0x0201`
//! RFC 10073 & `0x0301` CNSA 2.0).

use hkdf::Hkdf;
use libcrux_sha3::portable::incremental::{left_encode, left_encode_byte, right_encode};
use sha2::{Digest, Sha384, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CtaiError;

/// Minimum allowed KMAC256 key length in bytes (256-bit security floor).
pub const KMAC256_MIN_KEY_BYTES: usize = 32;

/// Keccak rate in bytes for `cSHAKE256` / `KMAC256` ($c = 512$ bits, $r = 1088$ bits).
const KMAC256_RATE: usize = 136;

/// Computes `SHA3-256` (NIST FIPS 202) over `data` using F*-verified `libcrux-sha3` (used by `X-Wing`).
#[inline]
pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    libcrux_sha3::portable::sha256(&mut out, data);
    out
}

/// Computes `SHA3-512` (NIST FIPS 202) over `data` using F*-verified `libcrux-sha3`.
#[inline]
pub fn sha3_512(data: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    libcrux_sha3::portable::sha512(&mut out, data);
    out
}

/// Computes one-shot `SHAKE256` (NIST FIPS 202) writing `out.len()` XOF bytes over an owned
/// `ZeroizeOnDrop` Keccak sponge so secret-keyed or seed-derived transcripts are scrubbed on exit.
#[inline]
pub fn shake256(data: &[u8], out: &mut [u8]) {
    let mut h = Shake256Hasher::new();
    h.update(data);
    h.finalize_xof(out);
}

/// Incremental `SHAKE256` XOF absorber/squeezer over an owned `Keccak-f[1600]` sponge
/// (`ZeroizeOnDrop`).
pub struct Shake256Hasher {
    lanes: [u64; 25],
    pos: usize,
}

impl Zeroize for Shake256Hasher {
    #[inline]
    fn zeroize(&mut self) {
        self.lanes.zeroize();
        self.pos = 0;
    }
}

impl Drop for Shake256Hasher {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for Shake256Hasher {}

impl Default for Shake256Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Shake256Hasher {
    /// Initializes a fresh `SHAKE256` absorbing state.
    #[inline]
    pub const fn new() -> Self {
        Self {
            lanes: [0u64; 25],
            pos: 0,
        }
    }

    #[inline]
    fn permute(&mut self) {
        crate::simd_accel::keccak_f1600(&mut self.lanes);
    }

    /// Absorbs an additional byte slice into the `SHAKE256` sponge (`r = 136` bytes).
    #[inline]
    pub fn update(&mut self, mut data: &[u8]) {
        if self.pos != 0 && !data.is_empty() {
            let need = KMAC256_RATE.saturating_sub(self.pos);
            let take = need.min(data.len());
            let (head, rest) = data.split_at(take);
            for &b in head {
                if let Some(lane) = self.lanes.get_mut(self.pos >> 3) {
                    *lane ^= u64::from(b) << ((self.pos & 7) << 3);
                }
                self.pos += 1;
            }
            data = rest;
            if self.pos == KMAC256_RATE {
                self.permute();
                self.pos = 0;
            }
        }

        while data.len() >= KMAC256_RATE {
            let (block, rest) = data.split_at(KMAC256_RATE);
            let (chunks, _) = block.as_chunks::<8>();
            for (lane, chunk) in self.lanes.iter_mut().zip(chunks.iter()) {
                *lane ^= u64::from_le_bytes(*chunk);
            }
            self.permute();
            data = rest;
        }

        for &b in data {
            if let Some(lane) = self.lanes.get_mut(self.pos >> 3) {
                *lane ^= u64::from(b) << ((self.pos & 7) << 3);
            }
            self.pos += 1;
        }
    }

    /// Finalizes absorption with FIPS 202 `SHAKE256` domain padding (`0x1F..0x80`) and squeezes
    /// `out.len()` XOF bytes; scrubs the sponge state on drop.
    #[inline]
    pub fn finalize_xof(mut self, out: &mut [u8]) {
        if let Some(lane) = self.lanes.get_mut(self.pos >> 3) {
            *lane ^= 0x1Fu64 << ((self.pos & 7) << 3);
        }
        if let Some(last_rate_lane) = self.lanes.get_mut((KMAC256_RATE - 1) >> 3) {
            *last_rate_lane ^= 0x80u64 << (((KMAC256_RATE - 1) & 7) << 3);
        }

        let mut remaining = out;
        while !remaining.is_empty() {
            self.permute();
            let take = remaining.len().min(KMAC256_RATE);
            let (dst, rest) = remaining.split_at_mut(take);
            let (dst_chunks, dst_tail) = dst.as_chunks_mut::<8>();
            for (chunk, &lane) in dst_chunks.iter_mut().zip(self.lanes.iter()) {
                *chunk = lane.to_le_bytes();
            }
            if !dst_tail.is_empty()
                && let Some(&lane) = self.lanes.get(dst_chunks.len())
            {
                let le = lane.to_le_bytes();
                for (d, &s) in dst_tail.iter_mut().zip(le.iter()) {
                    *d = s;
                }
            }
            remaining = rest;
        }
    }

    /// Finalizes absorption and returns a fixed-size `[u8; N]` XOF digest.
    #[inline]
    pub fn finalize_array<const N: usize>(self) -> [u8; N] {
        let mut out = [0u8; N];
        self.finalize_xof(&mut out);
        out
    }
}

/// Computes one-shot `KMAC256(K, X, L, S)` (NIST SP 800-185 §4.3.1) over an owned
/// `ZeroizeOnDrop` Keccak sponge so keyed state is scrubbed unconditionally on exit.
///
/// Rejects keys shorter than [`KMAC256_MIN_KEY_BYTES`] (`32` bytes) instead of panicking.
pub fn kmac256(
    key: &[u8],
    data: &[u8],
    customization: &[u8],
    out: &mut [u8],
) -> Result<(), CtaiError> {
    let mut h = Kmac256Hasher::new(key, customization)?;
    h.update(data);
    h.finalize(out);
    Ok(())
}

/// Streaming multi-part `KMAC256(K, X, L, S)` hasher backed by an owned zeroizing Keccak sponge
/// (`ZeroizeOnDrop`).
///
/// Produces bit-for-bit identical output to [`kmac256`] without requiring callers to
/// allocate a contiguous concatenated buffer for large transcripts or AADs, and scrubs
/// keyed sponge state unconditionally on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Kmac256Hasher {
    inner: Kmac256FastHasher,
}

impl Kmac256Hasher {
    /// Initializes a streaming `KMAC256` state with `key` (`>= 32` bytes) and `customization`.
    pub fn new(key: &[u8], customization: &[u8]) -> Result<Self, CtaiError> {
        let keyed = Kmac256KeyedState::new(key, customization)?;
        Ok(Self {
            inner: keyed.hasher(),
        })
    }

    /// Absorbs an additional chunk of message `X`.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Appends `right_encode(out.len() * 8)` and squeezes `out.len()` MAC bytes.
    #[inline]
    pub fn finalize(mut self, out: &mut [u8]) {
        self.inner.finalize_in_place(out);
    }
}

/// Pre-keyed `KMAC256(K, ·, L, S)` Keccak sponge state (`SP 800-185` §4.3.1).
///
/// Pre-absorbs both `bytepad(encode_string("KMAC") || encode_string(S), 136)` and
/// `bytepad(encode_string(K), 136)` once so repeated per-packet MAC calls under the
/// same `(K, S)` pay only a 200-byte stack copy instead of re-absorbing the key and
/// customization string.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Kmac256KeyedState {
    lanes: [u64; 25],
}

impl Kmac256KeyedState {
    /// Pre-computes the keyed `KMAC256` sponge state for `key` (`>= 32` bytes) and `customization`.
    pub fn new(key: &[u8], customization: &[u8]) -> Result<Self, CtaiError> {
        if key.len() < KMAC256_MIN_KEY_BYTES {
            return Err(CtaiError::InvalidKeyLength);
        }
        let key_bits = key
            .len()
            .checked_mul(8)
            .ok_or(CtaiError::InvalidKeyLength)?;
        let cust_bits = customization
            .len()
            .checked_mul(8)
            .ok_or(CtaiError::InvalidKeyLength)?;

        let mut h = Kmac256FastHasher {
            lanes: [0u64; 25],
            pos: 0,
        };
        let mut enc_buf = [0u8; 9];

        // 1. SP 800-185 bytepad(encode_string("KMAC") || encode_string(S), 136)
        h.update(&left_encode_byte(KMAC256_RATE as u8));
        h.update(left_encode(4 * 8, &mut enc_buf));
        h.update(b"KMAC");
        h.update(left_encode(cust_bits, &mut enc_buf));
        h.update(customization);
        h.pad_rate_boundary();

        // 2. SP 800-185 bytepad(encode_string(K), 136)
        h.update(&left_encode_byte(KMAC256_RATE as u8));
        h.update(left_encode(key_bits, &mut enc_buf));
        h.update(key);
        h.pad_rate_boundary();

        let lanes = h.lanes;
        Ok(Self { lanes })
    }

    /// Starts a zero-allocation streaming MAC calculation from this pre-keyed state.
    #[inline]
    pub fn hasher(&self) -> Kmac256FastHasher {
        Kmac256FastHasher {
            lanes: self.lanes,
            pos: 0,
        }
    }

    /// Computes `KMAC256` over a sequence of message slices into `out` with zero heap allocation.
    #[inline]
    pub fn mac_parts(&self, parts: &[&[u8]], out: &mut [u8]) {
        let mut h = self.hasher();
        for part in parts {
            h.update(part);
        }
        h.finalize(out);
    }
}

/// Zero-allocation streaming `KMAC256` hasher forked from a [`Kmac256KeyedState`].
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Kmac256FastHasher {
    lanes: [u64; 25],
    #[zeroize(skip)]
    pos: usize,
}

impl Kmac256FastHasher {
    #[inline]
    fn permute(&mut self) {
        crate::simd_accel::keccak_f1600(&mut self.lanes);
    }

    #[inline]
    fn pad_rate_boundary(&mut self) {
        if self.pos != 0 {
            self.permute();
            self.pos = 0;
        }
    }

    /// Absorbs `data` into the `KMAC256` sponge (`r = 136` bytes).
    #[inline]
    pub fn update(&mut self, mut data: &[u8]) {
        // Fill any partial rate block first
        if self.pos != 0 && !data.is_empty() {
            let need = KMAC256_RATE.saturating_sub(self.pos);
            let take = need.min(data.len());
            let (head, rest) = data.split_at(take);
            for &b in head {
                if let Some(lane) = self.lanes.get_mut(self.pos >> 3) {
                    *lane ^= u64::from(b) << ((self.pos & 7) << 3);
                }
                self.pos += 1;
            }
            data = rest;
            if self.pos == KMAC256_RATE {
                self.permute();
                self.pos = 0;
            }
        }

        // Fast full-block absorption (17 u64 lanes = 136 bytes per permutation)
        while data.len() >= KMAC256_RATE {
            let (block, rest) = data.split_at(KMAC256_RATE);
            let (chunks, _) = block.as_chunks::<8>();
            for (lane, chunk) in self.lanes.iter_mut().zip(chunks.iter()) {
                *lane ^= u64::from_le_bytes(*chunk);
            }
            self.permute();
            data = rest;
        }

        // Absorb trailing partial bytes
        for &b in data {
            if let Some(lane) = self.lanes.get_mut(self.pos >> 3) {
                *lane ^= u64::from(b) << ((self.pos & 7) << 3);
            }
            self.pos += 1;
        }
    }

    /// Appends `right_encode(out.len() * 8)`, applies cSHAKE domain padding `0x04..0x80`,
    /// and squeezes `out.len()` MAC bytes.
    #[inline]
    pub fn finalize(mut self, out: &mut [u8]) {
        self.finalize_in_place(out);
    }

    #[inline]
    fn finalize_in_place(&mut self, out: &mut [u8]) {
        let out_bits = out.len().saturating_mul(8);
        let mut enc_buf = [0u8; 9];
        self.update(right_encode(out_bits, &mut enc_buf));

        // cSHAKE256 pad10*1 with domain byte 0x04 at self.pos and 0x80 at rate - 1 (135)
        if let Some(lane) = self.lanes.get_mut(self.pos >> 3) {
            *lane ^= 0x04u64 << ((self.pos & 7) << 3);
        }
        if let Some(last_rate_lane) = self.lanes.get_mut((KMAC256_RATE - 1) >> 3) {
            *last_rate_lane ^= 0x80u64 << (((KMAC256_RATE - 1) & 7) << 3);
        }

        let mut remaining = out;
        while !remaining.is_empty() {
            self.permute();
            let take = remaining.len().min(KMAC256_RATE);
            let (dst, rest) = remaining.split_at_mut(take);
            let (dst_chunks, dst_tail) = dst.as_chunks_mut::<8>();
            for (chunk, &lane) in dst_chunks.iter_mut().zip(self.lanes.iter()) {
                *chunk = lane.to_le_bytes();
            }
            if !dst_tail.is_empty()
                && let Some(&lane) = self.lanes.get(dst_chunks.len())
            {
                let le = lane.to_le_bytes();
                for (d, &s) in dst_tail.iter_mut().zip(le.iter()) {
                    *d = s;
                }
            }
            remaining = rest;
        }
    }
}

/// Computes `SHA-512` (NIST FIPS 180-4) for `RFC 10073` (`0x0201`) and `CNSA-2.0-Strict` (`0x0301`).
#[inline]
pub fn sha512(data: &[u8]) -> [u8; 64] {
    let digest = Sha512::digest(data);
    let mut out = [0u8; 64];
    out.copy_from_slice(&digest);
    out
}

/// Computes `SHA-384` (NIST FIPS 180-4) for CNSA 2.0 compatibility tooling.
#[inline]
pub fn sha384(data: &[u8]) -> [u8; 48] {
    let digest = Sha384::digest(data);
    let mut out = [0u8; 48];
    out.copy_from_slice(&digest);
    out
}

/// Computes `HKDF-SHA-512` (`RFC 5869`) extract-and-expand into `out`.
///
/// Returns [`CtaiError::InvalidKeyLength`] if `out.len() > 255 * 64` (`16,320` bytes).
pub fn hkdf_sha512(
    salt: Option<&[u8]>,
    ikm: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), CtaiError> {
    let hk = Hkdf::<Sha512>::new(salt, ikm);
    hk.expand(info, out)
        .map_err(|_| CtaiError::InvalidKeyLength)
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;
    use zeroize::ZeroizeOnDrop;

    use super::*;

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    fn pattern_bytes(len: usize, seed: u8) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        for i in 0..len {
            out.push((i as u8).wrapping_mul(31).wrapping_add(seed));
        }
        out
    }

    #[test]
    fn streaming_hashers_implement_zeroize_on_drop() {
        assert_zeroize_on_drop::<Kmac256Hasher>();
        assert_zeroize_on_drop::<Shake256Hasher>();
    }

    #[test]
    fn shake256_hasher_matches_oneshot_across_boundaries_and_multi_block_squeezes() {
        #[cfg(not(miri))]
        let input_lens: &[usize] = &[0, 1, 135, 136, 137, 272, 500];
        #[cfg(miri)]
        let input_lens: &[usize] = &[0, 136, 137];
        #[cfg(not(miri))]
        let out_lens: &[usize] = &[0, 32, 64, 136, 300];
        #[cfg(miri)]
        let out_lens: &[usize] = &[0, 32, 140];
        #[cfg(not(miri))]
        let chunk_plans: &[&[usize]] = &[&[500], &[1, 7, 136, 3, 135, 500], &[13, 17, 19, 23, 500]];
        #[cfg(miri)]
        let chunk_plans: &[&[usize]] = &[&[1, 7, 136, 3]];

        for &in_len in input_lens {
            let input = pattern_bytes(in_len, (in_len as u8).wrapping_add(0x11));
            for &out_len in out_lens {
                let mut expected = vec![0u8; out_len];
                libcrux_sha3::portable::shake256(&mut expected, &input);
                let mut oneshot = vec![0u8; out_len];
                shake256(&input, &mut oneshot);
                assert_eq!(oneshot, expected);

                for &plan in chunk_plans {
                    let mut h = Shake256Hasher::new();
                    let mut cursor = input.as_slice();
                    for &sz in plan {
                        if cursor.is_empty() {
                            break;
                        }
                        let take = sz.min(cursor.len());
                        let (head, rest) = cursor.split_at(take);
                        h.update(head);
                        cursor = rest;
                    }
                    if !cursor.is_empty() {
                        h.update(cursor);
                    }
                    let mut actual = vec![0u8; out_len];
                    h.finalize_xof(&mut actual);
                    assert_eq!(actual, expected);
                }
            }
        }

        let mut h = Shake256Hasher::new();
        h.update(b"ctai-shake-array");
        let arr: [u8; 48] = h.finalize_array();
        let mut expected = [0u8; 48];
        shake256(b"ctai-shake-array", &mut expected);
        assert_eq!(arr, expected);
    }

    #[test]
    fn kmac256_hasher_matches_oneshot_across_boundaries_and_multi_block_squeezes()
    -> Result<(), CtaiError> {
        #[cfg(not(miri))]
        let key_lens: &[usize] = &[32, 64, 132, 136, 200];
        #[cfg(miri)]
        let key_lens: &[usize] = &[32, 136];
        #[cfg(not(miri))]
        let input_lens: &[usize] = &[0, 1, 135, 136, 137, 500];
        #[cfg(miri)]
        let input_lens: &[usize] = &[0, 136, 137];
        #[cfg(not(miri))]
        let out_lens: &[usize] = &[32, 64, 136, 300];
        #[cfg(miri)]
        let out_lens: &[usize] = &[32, 140];
        #[cfg(not(miri))]
        let customs: &[&[u8]] = &[b"", b"CTAI-KMAC-DIFF-v1"];
        #[cfg(miri)]
        let customs: &[&[u8]] = &[b"CTAI-KMAC-DIFF-v1"];

        assert_eq!(
            Kmac256Hasher::new(&[0u8; 31], b"short").err(),
            Some(CtaiError::InvalidKeyLength)
        );

        for &key_len in key_lens {
            let key = pattern_bytes(key_len, 0x33);
            for &custom in customs {
                for &in_len in input_lens {
                    let input = pattern_bytes(in_len, (in_len as u8).wrapping_add(0x55));
                    for &out_len in out_lens {
                        let mut expected = vec![0u8; out_len];
                        let _ = libcrux_kmac::kmac_256(&mut expected, &key, &input, custom);
                        let mut oneshot = vec![0u8; out_len];
                        kmac256(&key, &input, custom, &mut oneshot)?;
                        assert_eq!(oneshot, expected);

                        let mut h = Kmac256Hasher::new(&key, custom)?;
                        // Split across irregular boundaries to exercise partial & full rate paths
                        let mut cursor = input.as_slice();
                        for step in [1usize, 7, 128, 136, 5] {
                            if cursor.is_empty() {
                                break;
                            }
                            let take = step.min(cursor.len());
                            let (head, rest) = cursor.split_at(take);
                            h.update(head);
                            cursor = rest;
                        }
                        if !cursor.is_empty() {
                            h.update(cursor);
                        }
                        let mut actual = vec![0u8; out_len];
                        h.finalize(&mut actual);
                        assert_eq!(actual, expected);
                    }
                }
            }
        }
        Ok(())
    }
}
