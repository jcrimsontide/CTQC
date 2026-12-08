//! Cryptographic hashing, XOF, MAC, and KDF primitives (`SPEC.md` §2.2, §3).
//!
//! Backed by F*-verified `libcrux-sha3` (`SHA3-512`, `SHAKE256`), `libcrux-kmac`
//! (`KMAC256` with F* runtime-safety verification), and RustCrypto `sha2` / `hkdf`
//! (`SHA-384`, `SHA-512`, `HKDF-SHA-512` for `0x0201` RFC 10073 & `0x0301` CNSA 2.0).

use hkdf::Hkdf;
use libcrux_sha3::portable::incremental::{
    CShake, CShake256, Shake256Xof, Xof, left_encode, left_encode_byte, right_encode,
};
use sha2::{Digest, Sha384, Sha512};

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

/// Computes one-shot `SHAKE256` (NIST FIPS 202) writing `out.len()` XOF bytes.
#[inline]
pub fn shake256(data: &[u8], out: &mut [u8]) {
    libcrux_sha3::portable::shake256(out, data);
}

/// Incremental `SHAKE256` XOF absorber/squeezer over `libcrux-sha3`.
pub struct Shake256Hasher {
    inner: Shake256Xof,
}

impl Default for Shake256Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Shake256Hasher {
    /// Initializes a fresh `SHAKE256` absorbing state.
    #[inline]
    pub fn new() -> Self {
        Self {
            inner: Shake256Xof::new(),
        }
    }

    /// Absorbs an additional byte slice into the `SHAKE256` sponge.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.inner.absorb(data);
    }

    /// Finalizes absorption and squeezes `out.len()` XOF bytes.
    #[inline]
    pub fn finalize_xof(mut self, out: &mut [u8]) {
        self.inner.absorb_final(&[]);
        self.inner.squeeze(out);
    }

    /// Finalizes absorption and returns a fixed-size `[u8; N]` XOF digest.
    #[inline]
    pub fn finalize_array<const N: usize>(self) -> [u8; N] {
        let mut out = [0u8; N];
        self.finalize_xof(&mut out);
        out
    }
}

/// Computes one-shot `KMAC256(K, X, L, S)` (NIST SP 800-185 §4.3.1).
///
/// Rejects keys shorter than [`KMAC256_MIN_KEY_BYTES`] (`32` bytes) instead of panicking.
pub fn kmac256(
    key: &[u8],
    data: &[u8],
    customization: &[u8],
    out: &mut [u8],
) -> Result<(), CtaiError> {
    if key.len() < KMAC256_MIN_KEY_BYTES {
        return Err(CtaiError::InvalidKeyLength);
    }
    let _ = libcrux_kmac::kmac_256(out, key, data, customization);
    Ok(())
}

/// Streaming multi-part `KMAC256(K, X, L, S)` hasher over `libcrux-sha3` `CShake256`.
///
/// Produces bit-for-bit identical output to [`kmac256`] without requiring callers to
/// allocate a contiguous concatenated buffer for large transcripts or AADs.
pub struct Kmac256Hasher {
    state: CShake256,
}

impl Kmac256Hasher {
    /// Initializes a streaming `KMAC256` state with `key` (`>= 32` bytes) and `customization`.
    pub fn new(key: &[u8], customization: &[u8]) -> Result<Self, CtaiError> {
        if key.len() < KMAC256_MIN_KEY_BYTES {
            return Err(CtaiError::InvalidKeyLength);
        }
        let key_bits = key
            .len()
            .checked_mul(8)
            .ok_or(CtaiError::InvalidKeyLength)?;

        let mut state = CShake256::new_cshake(b"KMAC", customization);
        let zeros = [0u8; KMAC256_RATE];
        let mut enc_buf = [0u8; 9];

        // SP 800-185 bytepad(encode_string(K), 136)
        state.absorb_cshake(&left_encode_byte(KMAC256_RATE as u8));
        let key_enc = left_encode(key_bits, &mut enc_buf);
        state.absorb_cshake(key_enc);
        state.absorb_cshake(key);

        let buffer_len = 2usize
            .wrapping_add(key_enc.len())
            .wrapping_add(key.len() % KMAC256_RATE);
        let n_zeros = (KMAC256_RATE - (buffer_len % KMAC256_RATE)) % KMAC256_RATE;
        if let Some(pad) = zeros.get(..n_zeros) {
            state.absorb_cshake(pad);
        }

        Ok(Self { state })
    }

    /// Absorbs an additional chunk of message `X`.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.state.absorb_cshake(data);
    }

    /// Appends `right_encode(out.len() * 8)` and squeezes `out.len()` MAC bytes.
    pub fn finalize(mut self, out: &mut [u8]) {
        let out_bits = out.len().saturating_mul(8);
        let mut enc_buf = [0u8; 9];
        self.state
            .absorb_final_cshake(right_encode(out_bits, &mut enc_buf));
        self.state.squeeze_cshake(out);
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
