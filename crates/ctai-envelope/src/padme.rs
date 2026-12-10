//! `PADMÉ` length-hiding padding (`Purbs` / PoPETS 2019) inside `CMT-4` authenticated envelopes
//! (`#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`).
//!
//! Quantizes plaintext lengths to a canonical bucket with strictly `< 12%` maximum size overhead
//! (peaking at `15/129 ≈ 11.63%` and falling below `2%` at `1 MB`) and `$O(\log\log M)$` bits of
//! length leakage, using pure integer bit operations (zero floating point, zero division).
//!
//! Framing is always applied **inside** `CMT-4` AEAD (and inside Sign-then-Encrypt on `0x01`
//! authenticated objects), preserving wire compatibility with `CTAI-PQ-ENV v1`.

use alloc::vec;
use alloc::vec::Vec;

use ctai_combiners::{ExpandedDecapsulationKey, PreparedSigningKey};
use ctai_primitives::drbg::CtaiRng;
use ctai_primitives::{
    CtaiError, DecapsulationSeed, EncapsulationKey, MinimumPolicy, SigningSeed, VerifyingKey, ct_eq,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::EnvelopeSuite;
use crate::context::ExpectedContext;
use crate::object_api::{
    open_authenticated_object, open_authenticated_object_expanded, seal_authenticated_object,
    seal_authenticated_object_prepared,
};

/// Canonical 12-byte magic prefix for `PADMÉ` length-prefixed plaintext frames.
pub const PADME_FRAME_MAGIC: &[u8; 12] = b"CTAI-PADME1\0";

/// Fixed byte length of the `PADMÉ` frame header (`12 B` magic + `8 B` `u64be` plaintext length).
pub const PADME_HEADER_BYTES: usize = 20;

/// Minimum canonical `PADMÉ` frame size in bytes (`32 B`), collapsing tiny messages (`0..=12 B`)
/// into a single indistinguishable bucket.
pub const PADME_MIN_FRAME_BYTES: usize = 32;

/// Computes the exact `PADMÉ` (PoPETS 2019) padded byte length for `len` using pure bit
/// operations (zero floating point, zero division).
///
/// - `len == 0` maps to `0`.
/// - For `len > 0`:
///   `e = floor(log2(len))`, `s = floor(log2(e)) + 1` (with `s = 0` when `e == 0`),
///   `z = e.saturating_sub(s)`, `bitmask = (1 << z) - 1`, `padded = (len + bitmask) & !bitmask`.
///
/// Returns [`CtaiError::MalformedHeader`] if rounding up would overflow `usize`.
#[inline]
pub const fn padme_padded_len(len: usize) -> Result<usize, CtaiError> {
    if len == 0 {
        return Ok(0);
    }
    let e = (usize::BITS - 1) - len.leading_zeros();
    // When e == 0, e.leading_zeros() == u32::BITS so s == 0; otherwise floor(log2(e)) + 1.
    let s = u32::BITS - e.leading_zeros();
    let z = e.saturating_sub(s);
    let Some(pow2_z) = 1usize.checked_shl(z) else {
        return Err(CtaiError::MalformedHeader);
    };
    let bitmask = pow2_z - 1;
    match len.checked_add(bitmask) {
        Some(sum) => Ok(sum & !bitmask),
        None => Err(CtaiError::MalformedHeader),
    }
}

/// Computes the exact total byte length of a canonical [`padme_pad`] frame for `plaintext_len`
/// bytes: `max(PADME_MIN_FRAME_BYTES, padme_padded_len(PADME_HEADER_BYTES + plaintext_len))`.
#[inline]
pub const fn padme_framed_len(plaintext_len: usize) -> Result<usize, CtaiError> {
    let Some(raw) = PADME_HEADER_BYTES.checked_add(plaintext_len) else {
        return Err(CtaiError::MalformedHeader);
    };
    match padme_padded_len(raw) {
        Ok(padded) => {
            if padded < PADME_MIN_FRAME_BYTES {
                Ok(PADME_MIN_FRAME_BYTES)
            } else {
                Ok(padded)
            }
        }
        Err(err) => Err(err),
    }
}

/// Frames `plaintext` into a canonical `PADMÉ`-padded buffer (`Zeroizing<Vec<u8>>`):
/// `b"CTAI-PADME1\0" || u64_be(plaintext.len()) || plaintext || 0x00*`, padded to
/// [`padme_framed_len`].
pub fn padme_pad(plaintext: &[u8]) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
    let total_len = padme_framed_len(plaintext.len())?;
    let pt_len_u64 = u64::try_from(plaintext.len()).map_err(|_| CtaiError::MalformedHeader)?;
    let pt_end = PADME_HEADER_BYTES
        .checked_add(plaintext.len())
        .ok_or(CtaiError::MalformedHeader)?;

    let mut out = Zeroizing::new(vec![0u8; total_len]);
    let magic_slot = out
        .get_mut(..PADME_FRAME_MAGIC.len())
        .ok_or(CtaiError::MalformedHeader)?;
    magic_slot.copy_from_slice(PADME_FRAME_MAGIC);

    let len_slot = out
        .get_mut(PADME_FRAME_MAGIC.len()..PADME_HEADER_BYTES)
        .ok_or(CtaiError::MalformedHeader)?;
    len_slot.copy_from_slice(&pt_len_u64.to_be_bytes());

    let pt_slot = out
        .get_mut(PADME_HEADER_BYTES..pt_end)
        .ok_or(CtaiError::MalformedHeader)?;
    pt_slot.copy_from_slice(plaintext);

    Ok(out)
}

/// Validates and unpads a canonical [`padme_pad`] frame, verifying magic, exact `PADMÉ` bucket
/// length, and trailing zero padding bytes via a branchless full-bucket scan over the entire
/// public bucket (`padded[PADME_HEADER_BYTES..]`) independent of `pt_len`.
///
/// Note: padding validation scans every byte of the public bucket without branching on `pt_len`,
/// while returning `Zeroizing<Vec<u8>>` exposes the unpadded length across the Rust `Vec::len()`
/// API boundary to the local caller.
///
/// Returns [`CtaiError::AuthenticationFailed`] on any malformed header, wrong length, or non-zero
/// padding byte.
pub fn padme_unpad(padded: &[u8]) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
    if padded.len() < PADME_MIN_FRAME_BYTES {
        return Err(CtaiError::AuthenticationFailed);
    }
    let magic = padded
        .get(..PADME_FRAME_MAGIC.len())
        .ok_or(CtaiError::AuthenticationFailed)?;
    if !ct_eq(magic, PADME_FRAME_MAGIC) {
        return Err(CtaiError::AuthenticationFailed);
    }

    let len_bytes: [u8; 8] = padded
        .get(PADME_FRAME_MAGIC.len()..PADME_HEADER_BYTES)
        .ok_or(CtaiError::AuthenticationFailed)?
        .try_into()
        .map_err(|_| CtaiError::AuthenticationFailed)?;
    let pt_len_u64 = u64::from_be_bytes(len_bytes);
    let pt_len = usize::try_from(pt_len_u64).map_err(|_| CtaiError::AuthenticationFailed)?;

    let expected_total = padme_framed_len(pt_len).map_err(|_| CtaiError::AuthenticationFailed)?;
    if padded.len() != expected_total {
        return Err(CtaiError::AuthenticationFailed);
    }

    let body = padded
        .get(PADME_HEADER_BYTES..)
        .ok_or(CtaiError::AuthenticationFailed)?;
    let plaintext = body.get(..pt_len).ok_or(CtaiError::AuthenticationFailed)?;

    // Branchless full-bucket scan whose loop trip count depends solely on public `body.len()`.
    let mut pad_or: u8 = 0;
    let pt_len_u64 = pt_len as u64;
    for (idx, &b) in body.iter().enumerate() {
        let lt = (idx as u64).wrapping_sub(pt_len_u64) >> 63; // 1 if idx < pt_len, 0 if idx >= pt_len
        let pad_mask = lt.wrapping_sub(1) as u8; // 0x00 if idx < pt_len, 0xFF if idx >= pt_len
        pad_or |= b & pad_mask;
    }
    if !bool::from(pad_or.ct_eq(&0u8)) {
        return Err(CtaiError::AuthenticationFailed);
    }

    Ok(Zeroizing::new(plaintext.to_vec()))
}

/// Seals a `PADMÉ`-padded sender-authenticated `0x01 = SingleRecip` object bound to
/// [`ExpectedContext`].
///
/// Padding is applied strictly **inside** `StE` signing and `CMT-4` AEAD, hiding plaintext length
/// down to `$O(\log\log M)$` buckets with zero wire-format changes.
pub fn seal_padded_authenticated_object<S: EnvelopeSuite, R: CtaiRng>(
    rng: &mut R,
    recipient_pk: &EncapsulationKey<S>,
    sender_sk: &SigningSeed<S>,
    plaintext: &[u8],
    expected_ctx: &ExpectedContext,
    policy: &MinimumPolicy,
) -> Result<Vec<u8>, CtaiError> {
    let padded = padme_pad(plaintext)?;
    seal_authenticated_object(rng, recipient_pk, sender_sk, &padded, expected_ctx, policy)
}

/// Seals a `PADMÉ`-padded sender-authenticated `0x01 = SingleRecip` object using a pre-expanded
/// [`PreparedSigningKey<S>`], bound to [`ExpectedContext`].
pub fn seal_padded_authenticated_object_prepared<S: EnvelopeSuite, R: CtaiRng>(
    rng: &mut R,
    recipient_pk: &EncapsulationKey<S>,
    sender_sk: &PreparedSigningKey<S>,
    plaintext: &[u8],
    expected_ctx: &ExpectedContext,
    policy: &MinimumPolicy,
) -> Result<Vec<u8>, CtaiError> {
    let padded = padme_pad(plaintext)?;
    seal_authenticated_object_prepared(rng, recipient_pk, sender_sk, &padded, expected_ctx, policy)
}

/// Opens and authenticates a `PADMÉ`-padded sender-signed `0x01 = SingleRecip` object against a
/// mandatory `expected_sender_vk` and [`ExpectedContext`], verifying padding in constant time.
pub fn open_padded_authenticated_object<S: EnvelopeSuite>(
    recipient_sk: &DecapsulationSeed<S>,
    expected_sender_vk: &VerifyingKey<S>,
    envelope: &[u8],
    expected_ctx: &ExpectedContext,
    policy: &MinimumPolicy,
) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
    let padded = open_authenticated_object(
        recipient_sk,
        expected_sender_vk,
        envelope,
        expected_ctx,
        policy,
    )?;
    padme_unpad(&padded)
}

/// Opens and authenticates a `PADMÉ`-padded sender-signed `0x01 = SingleRecip` object using a
/// pre-expanded [`ExpandedDecapsulationKey<S>`], verifying padding in constant time.
pub fn open_padded_authenticated_object_expanded<S: EnvelopeSuite>(
    recipient_dk: &ExpandedDecapsulationKey<S>,
    expected_sender_vk: &VerifyingKey<S>,
    envelope: &[u8],
    expected_ctx: &ExpectedContext,
    policy: &MinimumPolicy,
) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
    let padded = open_authenticated_object_expanded(
        recipient_dk,
        expected_sender_vk,
        envelope,
        expected_ctx,
        policy,
    )?;
    padme_unpad(&padded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padme_unpad_full_bucket_scan_boundary_cases() -> Result<(), CtaiError> {
        // 1. pt_len == 0 (all body bytes are padding)
        let empty = padme_pad(b"")?;
        assert_eq!(empty.len(), PADME_MIN_FRAME_BYTES);
        assert_eq!(padme_unpad(&empty)?.as_slice(), b"");

        let mut empty_bad = empty.to_vec();
        if let Some(b) = empty_bad.get_mut(PADME_HEADER_BYTES) {
            *b = 0x01;
        }
        assert_eq!(
            padme_unpad(&empty_bad),
            Err(CtaiError::AuthenticationFailed)
        );

        // 2. pt_len == body.len() (12-byte plaintext fills the entire 32-byte minimum frame)
        let exact_full = [0xFFu8; PADME_MIN_FRAME_BYTES - PADME_HEADER_BYTES];
        let full_frame = padme_pad(&exact_full)?;
        assert_eq!(full_frame.len(), PADME_MIN_FRAME_BYTES);
        assert_eq!(padme_unpad(&full_frame)?.as_slice(), exact_full.as_slice());

        // 3. Non-zero byte at pt_len - 1 accepted; non-zero byte at pt_len or bucket end rejected
        let msg = [0xA5u8; 7];
        let mut frame = padme_pad(&msg)?.to_vec();
        assert_eq!(frame.len(), PADME_MIN_FRAME_BYTES);
        // pt_len - 1 is already 0xA5 (non-zero) -> accepted
        assert_eq!(padme_unpad(&frame)?.as_slice(), msg.as_slice());

        // Flip byte at exact boundary index pt_len -> rejected
        if let Some(b) = frame.get_mut(PADME_HEADER_BYTES + msg.len()) {
            *b = 0x80;
        }
        assert_eq!(padme_unpad(&frame), Err(CtaiError::AuthenticationFailed));

        // Restore pt_len byte and flip final padding byte -> rejected
        if let Some(b) = frame.get_mut(PADME_HEADER_BYTES + msg.len()) {
            *b = 0x00;
        }
        if let Some(last) = frame.last_mut() {
            *last = 0x01;
        }
        assert_eq!(padme_unpad(&frame), Err(CtaiError::AuthenticationFailed));

        Ok(())
    }
}
