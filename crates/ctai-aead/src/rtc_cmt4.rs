//! Bellare–Hoang §7 `RtC` MRAE-preserving `CMT-4` AEAD (`CTAI-AEAD-CMT4-v1`) & `DEK` wrap.

use alloc::vec;
use alloc::vec::Vec;

use aes_gcm_siv::{
    Aes256GcmSiv,
    aead::{AeadInOut, KeyInit},
};
use chacha20poly1305::XChaCha20Poly1305;
use ctai_primitives::hash::Kmac256Hasher;
use ctai_primitives::{CtaiError, DitGuard, Suite, SuiteId};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

use crate::cnsa_gcm::{open_aes256_gcm_detached, seal_aes256_gcm_detached};
use crate::xchacha_siv::{
    XCHACHA_SIV_NONCE_BYTES, XCHACHA_SIV_TAG_BYTES, xchacha20_siv_open_detached_choice,
    xchacha20_siv_seal_detached,
};

pub(crate) const DOM_AEAD_RTC: &[u8] = b"CTAI-AEAD-RTC-v1";
const DOM_WRAP_NONCE: &[u8] = b"CTAI-WRAP-NONCE-v1";

/// Raw `RFC 8452` `AES-256-GCM-SIV` detached encryption (`12 B` nonce, `16 B` tag).
pub fn aes_gcm_siv_seal_detached(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 16]), CtaiError> {
    let cipher = Aes256GcmSiv::new(key.into());
    let mut buf = plaintext.to_vec();
    let tag = cipher
        .encrypt_inout_detached(nonce.into(), aad, buf.as_mut_slice().into())
        .map_err(|_| CtaiError::AuthenticationFailed)?;
    let mut tag_bytes = [0u8; 16];
    tag_bytes.copy_from_slice(tag.as_slice());
    Ok((buf, tag_bytes))
}

/// Raw `RFC 8452` `AES-256-GCM-SIV` detached decryption (`12 B` nonce, `16 B` tag).
pub fn aes_gcm_siv_open_detached(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
    let cipher = Aes256GcmSiv::new(key.into());
    let mut buf = Zeroizing::new(ciphertext.to_vec());
    if cipher
        .decrypt_inout_detached(nonce.into(), aad, buf.as_mut_slice().into(), tag.into())
        .is_err()
    {
        buf.zeroize();
        return Err(CtaiError::AuthenticationFailed);
    }
    Ok(buf)
}

/// Raw `draft-irtf-cfrg-xchacha` `XChaCha20-Poly1305` detached encryption (`24 B` nonce, `16 B` tag).
pub fn xchacha20poly1305_seal_detached(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 16]), CtaiError> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut buf = plaintext.to_vec();
    let tag = cipher
        .encrypt_inout_detached(nonce.into(), aad, buf.as_mut_slice().into())
        .map_err(|_| CtaiError::AuthenticationFailed)?;
    let mut tag_bytes = [0u8; 16];
    tag_bytes.copy_from_slice(tag.as_slice());
    Ok((buf, tag_bytes))
}

/// Raw `draft-irtf-cfrg-xchacha` `XChaCha20-Poly1305` detached decryption (`24 B` nonce, `16 B` tag).
pub fn xchacha20poly1305_open_detached(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut buf = Zeroizing::new(ciphertext.to_vec());
    if cipher
        .decrypt_inout_detached(nonce.into(), aad, buf.as_mut_slice().into(), tag.into())
        .is_err()
    {
        buf.zeroize();
        return Err(CtaiError::AuthenticationFailed);
    }
    Ok(buf)
}

/// Computes Bellare–Hoang §7 `RtC` message-dependent `CMT-4` commitment tag `P` (`SPEC.md` §2.4):
/// `P = KMAC256(K_root, u16be(suite_id) || u16be(|N|) || N || u64be(|A_canon|) || A_canon || T_base, L, "CTAI-AEAD-RTC-v1")`.
fn compute_rtc_commitment(
    k_root: &[u8; 32],
    suite_id: SuiteId,
    nonce: &[u8],
    a_canon: &[u8],
    t_base: &[u8],
    cmt4_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
    let nonce_len_u16 = u16::try_from(nonce.len()).map_err(|_| CtaiError::InvalidKeyLength)?;
    let mut hasher = Kmac256Hasher::new(k_root, DOM_AEAD_RTC)?;
    hasher.update(&suite_id.to_be_bytes());
    hasher.update(&nonce_len_u16.to_be_bytes());
    hasher.update(nonce);
    hasher.update(&(a_canon.len() as u64).to_be_bytes());
    hasher.update(a_canon);
    hasher.update(t_base);
    let mut p = Zeroizing::new(vec![0u8; cmt4_bytes]);
    hasher.finalize(&mut p);
    Ok(p)
}

/// Encrypts `plaintext` under suite `S`'s AEAD + Bellare–Hoang `RtC` `CMT-4` wrapper.
///
/// Returns `(ciphertext, wire_tag)` where `wire_tag = T_base || P` (or raw `16 B` tag for `0x0301`).
pub fn seal_detached<S: Suite>(
    k_root: &[u8; 32],
    nonce: &[u8],
    a_canon: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), CtaiError> {
    let _dit = DitGuard::enter();
    if nonce.len() != S::AEAD_NONCE_BYTES {
        return Err(CtaiError::InvalidKeyLength);
    }

    match S::ID {
        SuiteId::Cnsa2Strict => {
            let n12: [u8; 12] = nonce.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
            let (ct, tag) = seal_aes256_gcm_detached(k_root, &n12, a_canon, plaintext)?;
            Ok((ct, tag.to_vec()))
        }
        SuiteId::CtaiSovereignMaxHqc | SuiteId::CtaiInteropXWing => {
            let n12: [u8; 12] = nonce.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
            let (ct, t_base) = aes_gcm_siv_seal_detached(k_root, &n12, a_canon, plaintext)?;
            let p =
                compute_rtc_commitment(k_root, S::ID, nonce, a_canon, &t_base, S::CMT4_BITS / 8)?;
            let mut wire_tag = Vec::with_capacity(S::WIRE_TAG_BYTES);
            wire_tag.extend_from_slice(&t_base);
            wire_tag.extend_from_slice(&p);
            Ok((ct, wire_tag))
        }
        #[cfg(feature = "legacy-mceliece-hybrid-only")]
        SuiteId::CtaiArchiveMcElieceHybrid => {
            let n12: [u8; 12] = nonce.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
            let (ct, t_base) = aes_gcm_siv_seal_detached(k_root, &n12, a_canon, plaintext)?;
            let p =
                compute_rtc_commitment(k_root, S::ID, nonce, a_canon, &t_base, S::CMT4_BITS / 8)?;
            let mut wire_tag = Vec::with_capacity(S::WIRE_TAG_BYTES);
            wire_tag.extend_from_slice(&t_base);
            wire_tag.extend_from_slice(&p);
            Ok((ct, wire_tag))
        }
        SuiteId::CtaiSovereignMaxFrodo => {
            let n24: [u8; XCHACHA_SIV_NONCE_BYTES] =
                nonce.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
            let (ct, t_base) =
                xchacha20_siv_seal_detached(S::ID, k_root, &n24, a_canon, plaintext)?;
            let p =
                compute_rtc_commitment(k_root, S::ID, nonce, a_canon, &t_base, S::CMT4_BITS / 8)?;
            let mut wire_tag = Vec::with_capacity(S::WIRE_TAG_BYTES);
            wire_tag.extend_from_slice(&t_base);
            wire_tag.extend_from_slice(&p);
            Ok((ct, wire_tag))
        }
        SuiteId::CtaiSovereignBalanced => {
            let n24: [u8; 24] = nonce.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
            let (ct, t_base) = xchacha20poly1305_seal_detached(k_root, &n24, a_canon, plaintext)?;
            let p =
                compute_rtc_commitment(k_root, S::ID, nonce, a_canon, &t_base, S::CMT4_BITS / 8)?;
            let mut wire_tag = Vec::with_capacity(S::WIRE_TAG_BYTES);
            wire_tag.extend_from_slice(&t_base);
            wire_tag.extend_from_slice(&p);
            Ok((ct, wire_tag))
        }
        SuiteId::CtaiSovereignTurboMrae
        | SuiteId::CtaiSovereignTurboSwMrae
        | SuiteId::CtaiSovereignStreamAegis => {
            let session = crate::session::AeadSession::<S>::new(k_root)?;
            session.seal_detached(nonce, a_canon, plaintext)
        }
    }
}

/// Decrypts and verifies `ciphertext` under suite `S`'s AEAD + Bellare–Hoang `RtC` `CMT-4` wrapper.
///
/// Unconditionally evaluates BOTH `P` commitment equality and the base AEAD verification in
/// constant time before branching, wiping plaintext on any failure and collapsing uniformly
/// to [`CtaiError::AuthenticationFailed`].
pub fn open_detached<S: Suite>(
    k_root: &[u8; 32],
    nonce: &[u8],
    a_canon: &[u8],
    ciphertext: &[u8],
    wire_tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
    let _dit = DitGuard::enter();
    if nonce.len() != S::AEAD_NONCE_BYTES {
        return Err(CtaiError::InvalidKeyLength);
    }
    if wire_tag.len() != S::WIRE_TAG_BYTES {
        return Err(CtaiError::AuthenticationFailed);
    }

    match S::ID {
        SuiteId::Cnsa2Strict => {
            let n12: [u8; 12] = nonce.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
            let tag16: [u8; 16] = wire_tag
                .try_into()
                .map_err(|_| CtaiError::AuthenticationFailed)?;
            open_aes256_gcm_detached(k_root, &n12, a_canon, ciphertext, &tag16)
        }
        SuiteId::CtaiSovereignMaxHqc | SuiteId::CtaiInteropXWing => {
            open_aes_gcm_siv_rtc::<S>(k_root, nonce, a_canon, ciphertext, wire_tag)
        }
        #[cfg(feature = "legacy-mceliece-hybrid-only")]
        SuiteId::CtaiArchiveMcElieceHybrid => {
            open_aes_gcm_siv_rtc::<S>(k_root, nonce, a_canon, ciphertext, wire_tag)
        }
        SuiteId::CtaiSovereignMaxFrodo => {
            let n24: [u8; XCHACHA_SIV_NONCE_BYTES] =
                nonce.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
            let (t_base_slice, p_wire) = wire_tag.split_at(XCHACHA_SIV_TAG_BYTES);
            let t_base: [u8; XCHACHA_SIV_TAG_BYTES] = t_base_slice
                .try_into()
                .map_err(|_| CtaiError::AuthenticationFailed)?;

            let p_expected =
                compute_rtc_commitment(k_root, S::ID, nonce, a_canon, &t_base, S::CMT4_BITS / 8)?;
            let p_ok = p_wire.ct_eq(&p_expected);

            let (mut plaintext, base_ok) = xchacha20_siv_open_detached_choice(
                S::ID,
                k_root,
                &n24,
                a_canon,
                ciphertext,
                &t_base,
            )?;

            let ok = p_ok & base_ok;
            if bool::from(ok) {
                Ok(plaintext)
            } else {
                plaintext.zeroize();
                Err(CtaiError::AuthenticationFailed)
            }
        }
        SuiteId::CtaiSovereignBalanced => {
            let n24: [u8; 24] = nonce.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
            let (t_base_slice, p_wire) = wire_tag.split_at(16);
            let t_base: [u8; 16] = t_base_slice
                .try_into()
                .map_err(|_| CtaiError::AuthenticationFailed)?;

            let p_expected =
                compute_rtc_commitment(k_root, S::ID, nonce, a_canon, &t_base, S::CMT4_BITS / 8)?;
            let p_ok = p_wire.ct_eq(&p_expected);
            let effective_tag = blind_tag_on_p_mismatch(&t_base, &p_expected, p_ok);

            // Unconditionally execute base AEAD verification before combining Choice bits.
            let base_res =
                xchacha20poly1305_open_detached(k_root, &n24, a_canon, ciphertext, &effective_tag);
            let base_ok = Choice::from(u8::from(base_res.is_ok()));
            let ok = p_ok & base_ok;
            match (bool::from(ok), base_res) {
                (true, Ok(pt)) => Ok(pt),
                (_, Ok(mut pt)) => {
                    pt.zeroize();
                    Err(CtaiError::AuthenticationFailed)
                }
                (_, Err(_)) => Err(CtaiError::AuthenticationFailed),
            }
        }
        SuiteId::CtaiSovereignTurboMrae
        | SuiteId::CtaiSovereignTurboSwMrae
        | SuiteId::CtaiSovereignStreamAegis => {
            let session = crate::session::AeadSession::<S>::new(k_root)?;
            session.open_detached(nonce, a_canon, ciphertext, wire_tag)
        }
    }
}

/// Constant-time tag blinding when `RtC` commitment `P` fails (`p_ok == 0`).
///
/// Upstream `aes-gcm-siv` runs an extra AES-CTR re-encryption pass on `T_base` mismatch;
/// blinding `t_base` with secret-keyed `p_expected[0..16] | 0x01` whenever `p_ok == 0`
/// forces identical failure-path execution across `bad_P` and `bad_T_base` with zero
/// overhead on valid ciphertexts.
pub(crate) fn blind_tag_on_p_mismatch(
    t_base: &[u8; 16],
    p_expected: &[u8],
    p_ok: Choice,
) -> Zeroizing<[u8; 16]> {
    let mut effective = Zeroizing::new([0u8; 16]);
    for (idx, dst) in effective.iter_mut().enumerate() {
        let orig = t_base.get(idx).copied().unwrap_or(0);
        let mask = p_expected.get(idx).copied().unwrap_or(0) | 0x01;
        let blinded = orig ^ mask;
        *dst = u8::conditional_select(&blinded, &orig, p_ok);
    }
    effective
}

fn open_aes_gcm_siv_rtc<S: Suite>(
    k_root: &[u8; 32],
    nonce: &[u8],
    a_canon: &[u8],
    ciphertext: &[u8],
    wire_tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
    let n12: [u8; 12] = nonce.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
    let (t_base_slice, p_wire) = wire_tag.split_at(16);
    let t_base: [u8; 16] = t_base_slice
        .try_into()
        .map_err(|_| CtaiError::AuthenticationFailed)?;

    let p_expected =
        compute_rtc_commitment(k_root, S::ID, nonce, a_canon, &t_base, S::CMT4_BITS / 8)?;
    let p_ok = p_wire.ct_eq(&p_expected);
    let effective_tag = blind_tag_on_p_mismatch(&t_base, &p_expected, p_ok);

    // Unconditionally execute base AEAD verification before combining Choice bits.
    let base_res = aes_gcm_siv_open_detached(k_root, &n12, a_canon, ciphertext, &effective_tag);
    let base_ok = Choice::from(u8::from(base_res.is_ok()));
    let ok = p_ok & base_ok;
    match (bool::from(ok), base_res) {
        (true, Ok(pt)) => Ok(pt),
        (_, Ok(mut pt)) => {
            pt.zeroize();
            Err(CtaiError::AuthenticationFailed)
        }
        (_, Err(_)) => Err(CtaiError::AuthenticationFailed),
    }
}

fn validate_wrap_inputs<S: Suite>(aead_nonce: &[u8]) -> Result<(), CtaiError> {
    if !S::ALLOWS_MULTI_RECIPIENT {
        return Err(CtaiError::PolicyViolation);
    }
    if aead_nonce.len() != S::AEAD_NONCE_BYTES {
        return Err(CtaiError::InvalidKeyLength);
    }
    Ok(())
}

fn derive_wrap_nonce_into<S: Suite>(
    kek_r: &[u8; 32],
    header_dig: &[u8; 64],
    pk_bundle_dig_r: &[u8; 64],
    aead_nonce: &[u8],
    out: &mut [u8; XCHACHA_SIV_NONCE_BYTES],
) -> Result<(), CtaiError> {
    validate_wrap_inputs::<S>(aead_nonce)?;
    let mut hasher = Kmac256Hasher::new(kek_r, DOM_WRAP_NONCE)?;
    hasher.update(header_dig);
    hasher.update(pk_bundle_dig_r);
    hasher.update(aead_nonce);
    hasher.finalize(out);
    Ok(())
}

/// Derives the non-circular `MultiRecip (0x02)` `DEK` wrap nonce (`SPEC.md` §2.6):
/// `KMAC256(KEK_r, header_dig || pk_bundle_dig_r || aead_nonce, 192b, "CTAI-WRAP-NONCE-v1")`.
pub fn derive_wrap_nonce<S: Suite>(
    kek_r: &[u8; 32],
    header_dig: &[u8; 64],
    pk_bundle_dig_r: &[u8; 64],
    aead_nonce: &[u8],
) -> Result<Vec<u8>, CtaiError> {
    let mut out = vec![0u8; XCHACHA_SIV_NONCE_BYTES];
    let out_arr: &mut [u8; XCHACHA_SIV_NONCE_BYTES] = out
        .as_mut_slice()
        .try_into()
        .map_err(|_| CtaiError::InvalidKeyLength)?;
    derive_wrap_nonce_into::<S>(kek_r, header_dig, pk_bundle_dig_r, aead_nonce, out_arr)?;
    Ok(out)
}

fn build_wrap_aad(header_dig: &[u8; 64], pk_bundle_dig_r: &[u8; 64], aead_nonce: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(64 + 64 + aead_nonce.len());
    aad.extend_from_slice(header_dig);
    aad.extend_from_slice(pk_bundle_dig_r);
    aad.extend_from_slice(aead_nonce);
    aad
}

/// Wraps a 32-byte `MultiRecip (0x02)` `DEK` under `KEK_r` using 100% software constant-time
/// `XChaCha20-SIV` (`56 B`: `32 B` ciphertext `||` `24 B` SIV tag) for all `ALLOWS_MULTI_RECIPIENT` suites.
///
/// Always returns [`CtaiError::PolicyViolation`] for `CNSA-2.0-Strict (0x0301)`.
pub fn wrap_dek<S: Suite>(
    kek_r: &[u8; 32],
    header_dig: &[u8; 64],
    pk_bundle_dig_r: &[u8; 64],
    aead_nonce: &[u8],
    dek: &[u8; 32],
) -> Result<Vec<u8>, CtaiError> {
    let _dit = DitGuard::enter();
    let mut wrap_nonce = Zeroizing::new([0u8; XCHACHA_SIV_NONCE_BYTES]);
    derive_wrap_nonce_into::<S>(
        kek_r,
        header_dig,
        pk_bundle_dig_r,
        aead_nonce,
        &mut wrap_nonce,
    )?;
    let wrap_aad = build_wrap_aad(header_dig, pk_bundle_dig_r, aead_nonce);

    let (ct, tag) = xchacha20_siv_seal_detached(S::ID, kek_r, &wrap_nonce, &wrap_aad, dek)?;
    let mut out = Vec::with_capacity(S::WRAPPED_DEK_BYTES);
    out.extend_from_slice(&ct);
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Branchlessly unwraps a 32-byte `MultiRecip (0x02)` `DEK` under `KEK_r` using 100% software
/// constant-time `XChaCha20-SIV` (`56 B`), returning `(masked_dek, ok)` with zero authentication branches.
///
/// On authentication failure (`ok == Choice::from(0)`), returns `(Zeroizing([0u8; 32]), Choice(0))`
/// selected in constant time via `subtle::ConditionallySelectable` rather than `Err`, allowing
/// constant-time trial decapsulation in `MultiRecip` without leaking whether a slot matched.
///
/// Returns [`CtaiError::PolicyViolation`] for `0x0301`, [`CtaiError::InvalidKeyLength`] if
/// `aead_nonce.len() != S::AEAD_NONCE_BYTES`, and [`CtaiError::AuthenticationFailed`] ONLY if
/// the public framing length `wrapped_dek.len() != S::WRAPPED_DEK_BYTES`.
pub fn unwrap_dek_ct<S: Suite>(
    kek_r: &[u8; 32],
    header_dig: &[u8; 64],
    pk_bundle_dig_r: &[u8; 64],
    aead_nonce: &[u8],
    wrapped_dek: &[u8],
) -> Result<(Zeroizing<[u8; 32]>, Choice), CtaiError> {
    let _dit = DitGuard::enter();
    validate_wrap_inputs::<S>(aead_nonce)?;
    if wrapped_dek.len() != S::WRAPPED_DEK_BYTES {
        return Err(CtaiError::AuthenticationFailed);
    }
    let ct = wrapped_dek
        .get(..32)
        .ok_or(CtaiError::AuthenticationFailed)?;
    let tag_slice = wrapped_dek
        .get(32..)
        .ok_or(CtaiError::AuthenticationFailed)?;
    let tag: [u8; XCHACHA_SIV_TAG_BYTES] = tag_slice
        .try_into()
        .map_err(|_| CtaiError::AuthenticationFailed)?;

    let mut wrap_nonce = Zeroizing::new([0u8; XCHACHA_SIV_NONCE_BYTES]);
    derive_wrap_nonce_into::<S>(
        kek_r,
        header_dig,
        pk_bundle_dig_r,
        aead_nonce,
        &mut wrap_nonce,
    )?;
    let wrap_aad = build_wrap_aad(header_dig, pk_bundle_dig_r, aead_nonce);

    let (mut pt, ok) =
        xchacha20_siv_open_detached_choice(S::ID, kek_r, &wrap_nonce, &wrap_aad, ct, &tag)?;
    if pt.len() != 32 {
        pt.zeroize();
        return Err(CtaiError::AuthenticationFailed);
    }

    let mut masked_dek = Zeroizing::new([0u8; 32]);
    for (dst, &src) in masked_dek.iter_mut().zip(pt.iter()) {
        *dst = u8::conditional_select(&0u8, &src, ok);
    }
    pt.zeroize();
    Ok((masked_dek, ok))
}

/// Unwraps a 32-byte `MultiRecip (0x02)` `DEK` under `KEK_r`, wiping plaintext on error.
///
/// Always returns [`CtaiError::PolicyViolation`] for `CNSA-2.0-Strict (0x0301)`.
pub fn unwrap_dek<S: Suite>(
    kek_r: &[u8; 32],
    header_dig: &[u8; 64],
    pk_bundle_dig_r: &[u8; 64],
    aead_nonce: &[u8],
    wrapped_dek: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CtaiError> {
    let (mut dek, ok) =
        unwrap_dek_ct::<S>(kek_r, header_dig, pk_bundle_dig_r, aead_nonce, wrapped_dek)?;
    if bool::from(ok) {
        Ok(dek)
    } else {
        dek.zeroize();
        Err(CtaiError::AuthenticationFailed)
    }
}
