//! Pre-keyed reusable [`AeadSession<S>`] eliminating per-packet cipher key-schedule
//! expansion, `XChaCha20-SIV` subkey derivation, and `KMAC256` key-absorption overhead.
//!
//! Produces bit-for-bit identical ciphertexts and `RtC` `CMT-4` tags to [`crate::seal_detached`]
//! and [`crate::open_detached`].

use alloc::vec::Vec;
use core::marker::PhantomData;

use aes_gcm::Aes256Gcm;
use aes_gcm_siv::{
    Aes256GcmSiv,
    aead::{AeadInOut, KeyInit},
};
use chacha20poly1305::XChaCha20Poly1305;
use ctai_primitives::hash::Kmac256KeyedState;
use ctai_primitives::turbo_hash::{TURBOSHAKE_DEFAULT_DOMAIN, TurboShake256KeyedState};
use ctai_primitives::{CtaiError, DitGuard, Suite, SuiteId};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::aegis256::{AEGIS256_CTX384_TAG_BYTES, AEGIS256_NONCE_BYTES, Aegis256Ctx384Session};
use crate::rtc_cmt4::{DOM_AEAD_RTC, blind_tag_on_p_mismatch};
use crate::turbo_siv::{TURBO_SIV_NONCE_BYTES, TURBO_SIV_TAG_BYTES, XChaCha20TurboSivSession};
use crate::xchacha_siv::{XCHACHA_SIV_NONCE_BYTES, XCHACHA_SIV_TAG_BYTES, XChaCha20SivSession};

const DOM_TURBO_RTC: &[u8] = b"CTAI-AEAD-TURBO-RTC-v1";

/// Maximum `RtC` commitment tag length in bytes (`64 B` for 512-bit `CMT-4`, `48 B` for 384-bit).
const MAX_CMT4_TAG_BYTES: usize = 64;

/// Stack buffer threshold for formatting canonical `A_canon` for single-slice RustCrypto AEADs.
const STACK_AAD_MAX_BYTES: usize = 256;

/// Canonical AAD domain prefix (`SPEC.md` §2.6).
const CANON_AAD_PREFIX: &[u8] = b"CTAI-AAD-v1";

enum SessionCipher {
    CnsaAesGcm(Aes256Gcm),
    AesGcmSiv {
        cipher: Aes256GcmSiv,
        rtc: Kmac256KeyedState,
    },
    XChaChaSiv {
        siv: XChaCha20SivSession,
        rtc: Kmac256KeyedState,
    },
    XChaChaPoly1305 {
        cipher: XChaCha20Poly1305,
        rtc: Kmac256KeyedState,
    },
    TurboAesGcmSiv {
        cipher: Aes256GcmSiv,
        rtc: TurboShake256KeyedState,
    },
    TurboXChaChaSiv {
        siv: XChaCha20TurboSivSession,
        rtc: TurboShake256KeyedState,
    },
    StreamAegis(Aegis256Ctx384Session),
}

/// Pre-keyed suite-bound AEAD + `RtC` `CMT-4` session (`ZeroizeOnDrop`).
///
/// Caches expanded symmetric cipher round keys, `XChaCha20-SIV` subkeys, and pre-keyed
/// `KMAC256` sponge states across all packets encrypted/decrypted under the same key.
/// Deliberately omits `Clone` and `Debug`.
pub struct AeadSession<S: Suite> {
    cipher: SessionCipher,
    _suite: PhantomData<S>,
}

// Every inner variant's secret material (`Aes256Gcm`, `Aes256GcmSiv`, `XChaCha20Poly1305`,
// `XChaCha20SivSession`, `Kmac256KeyedState`) implements zeroize-on-drop.
impl<S: Suite> ZeroizeOnDrop for AeadSession<S> {}

impl<S: Suite> AeadSession<S> {
    /// Initializes a reusable pre-keyed AEAD session from `32`-byte `k_root`.
    pub fn new(k_root: &[u8; 32]) -> Result<Self, CtaiError> {
        let _dit = DitGuard::enter();
        let cipher = match S::ID {
            SuiteId::Cnsa2Strict => SessionCipher::CnsaAesGcm(Aes256Gcm::new(k_root.into())),
            SuiteId::CtaiSovereignMaxHqc | SuiteId::CtaiInteropXWing => SessionCipher::AesGcmSiv {
                cipher: Aes256GcmSiv::new(k_root.into()),
                rtc: Kmac256KeyedState::new(k_root, DOM_AEAD_RTC)?,
            },
            #[cfg(feature = "legacy-mceliece-hybrid-only")]
            SuiteId::CtaiArchiveMcElieceHybrid => SessionCipher::AesGcmSiv {
                cipher: Aes256GcmSiv::new(k_root.into()),
                rtc: Kmac256KeyedState::new(k_root, DOM_AEAD_RTC)?,
            },
            SuiteId::CtaiSovereignMaxFrodo => SessionCipher::XChaChaSiv {
                siv: XChaCha20SivSession::new(S::ID, k_root)?,
                rtc: Kmac256KeyedState::new(k_root, DOM_AEAD_RTC)?,
            },
            SuiteId::CtaiSovereignBalanced => SessionCipher::XChaChaPoly1305 {
                cipher: XChaCha20Poly1305::new(k_root.into()),
                rtc: Kmac256KeyedState::new(k_root, DOM_AEAD_RTC)?,
            },
            SuiteId::CtaiSovereignTurboMrae => SessionCipher::TurboAesGcmSiv {
                cipher: Aes256GcmSiv::new(k_root.into()),
                rtc: TurboShake256KeyedState::new(k_root, DOM_TURBO_RTC)?,
            },
            SuiteId::CtaiSovereignTurboSwMrae => SessionCipher::TurboXChaChaSiv {
                siv: XChaCha20TurboSivSession::new(S::ID, k_root)?,
                rtc: TurboShake256KeyedState::new(k_root, DOM_TURBO_RTC)?,
            },
            SuiteId::CtaiSovereignStreamAegis => {
                SessionCipher::StreamAegis(Aegis256Ctx384Session::new(S::ID, k_root)?)
            }
        };
        Ok(Self {
            cipher,
            _suite: PhantomData,
        })
    }

    /// Encrypts `plaintext` with caller-supplied `a_canon`, returning `(ciphertext, wire_tag)`.
    pub fn seal_detached(
        &self,
        nonce: &[u8],
        a_canon: &[u8],
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), CtaiError> {
        let mut combined = Vec::with_capacity(plaintext.len().saturating_add(S::WIRE_TAG_BYTES));
        self.seal_parts_into(nonce, &[a_canon], Some(a_canon), plaintext, &mut combined)?;
        let tag_split = combined
            .len()
            .checked_sub(S::WIRE_TAG_BYTES)
            .ok_or(CtaiError::AuthenticationFailed)?;
        let wire_tag = combined.split_off(tag_split);
        Ok((combined, wire_tag))
    }

    /// Encrypts `plaintext` under canonical envelope AAD
    /// `A_canon = "CTAI-AAD-v1" || u64be(|wire_prefix|) || wire_prefix || u64be(|ext_aad|) || ext_aad`
    /// and appends `ciphertext || wire_tag` directly into `out_buf` with zero intermediate
    /// ciphertext/tag allocations.
    pub fn seal_detached_canonical(
        &self,
        nonce: &[u8],
        wire_prefix: &[u8],
        ext_aad: &[u8],
        plaintext: &[u8],
        out_buf: &mut Vec<u8>,
    ) -> Result<(), CtaiError> {
        let wp_len_be = (wire_prefix.len() as u64).to_be_bytes();
        let ext_len_be = (ext_aad.len() as u64).to_be_bytes();
        let parts: [&[u8]; 5] = [
            CANON_AAD_PREFIX,
            &wp_len_be,
            wire_prefix,
            &ext_len_be,
            ext_aad,
        ];
        self.seal_parts_into(nonce, &parts, None, plaintext, out_buf)
    }

    /// Decrypts and verifies `ciphertext || wire_tag` against caller-supplied `a_canon`.
    pub fn open_detached(
        &self,
        nonce: &[u8],
        a_canon: &[u8],
        ciphertext: &[u8],
        wire_tag: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
        self.open_parts(nonce, &[a_canon], Some(a_canon), ciphertext, wire_tag)
    }

    /// Decrypts and verifies `ciphertext || wire_tag` under canonical envelope AAD
    /// `A_canon = "CTAI-AAD-v1" || u64be(|wire_prefix|) || wire_prefix || u64be(|ext_aad|) || ext_aad`.
    pub fn open_detached_canonical(
        &self,
        nonce: &[u8],
        wire_prefix: &[u8],
        ext_aad: &[u8],
        ciphertext: &[u8],
        wire_tag: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
        let wp_len_be = (wire_prefix.len() as u64).to_be_bytes();
        let ext_len_be = (ext_aad.len() as u64).to_be_bytes();
        let parts: [&[u8]; 5] = [
            CANON_AAD_PREFIX,
            &wp_len_be,
            wire_prefix,
            &ext_len_be,
            ext_aad,
        ];
        self.open_parts(nonce, &parts, None, ciphertext, wire_tag)
    }

    /// Encrypts `buffer` in-place with zero heap allocations, writing `S::WIRE_TAG_BYTES` into `tag_out`.
    pub fn seal_in_place_detached(
        &self,
        nonce: &[u8],
        a_canon: &[u8],
        buffer: &mut [u8],
        tag_out: &mut [u8],
    ) -> Result<usize, CtaiError> {
        self.seal_in_place_parts(nonce, &[a_canon], Some(a_canon), buffer, tag_out)
    }

    /// Encrypts `buffer` in-place over multi-part AAD with zero heap allocations, writing `S::WIRE_TAG_BYTES` into `tag_out`.
    pub fn seal_in_place_parts(
        &self,
        nonce: &[u8],
        aad_parts: &[&[u8]],
        flat_aad: Option<&[u8]>,
        buffer: &mut [u8],
        tag_out: &mut [u8],
    ) -> Result<usize, CtaiError> {
        let _dit = DitGuard::enter();
        if nonce.len() != S::AEAD_NONCE_BYTES || tag_out.len() < S::WIRE_TAG_BYTES {
            return Err(CtaiError::InvalidKeyLength);
        }
        let cmt4_bytes = S::CMT4_BITS / 8;
        let wire_dst = tag_out
            .get_mut(..S::WIRE_TAG_BYTES)
            .ok_or(CtaiError::InvalidKeyLength)?;

        match &self.cipher {
            SessionCipher::CnsaAesGcm(cipher) => {
                let n12: [u8; 12] = nonce.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
                let tag = with_contiguous_aad(aad_parts, flat_aad, |aad| {
                    cipher
                        .encrypt_inout_detached((&n12).into(), aad, buffer.into())
                        .map_err(|_| CtaiError::AuthenticationFailed)
                })?;
                wire_dst.copy_from_slice(tag.as_slice());
            }
            SessionCipher::AesGcmSiv { cipher, rtc } => {
                let n12: [u8; 12] = nonce.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
                let tag = with_contiguous_aad(aad_parts, flat_aad, |aad| {
                    cipher
                        .encrypt_inout_detached((&n12).into(), aad, buffer.into())
                        .map_err(|_| CtaiError::AuthenticationFailed)
                })?;
                let mut p_buf = Zeroizing::new([0u8; MAX_CMT4_TAG_BYTES]);
                let p = compute_rtc_parts(
                    rtc,
                    S::ID,
                    nonce,
                    aad_parts,
                    tag.as_slice(),
                    cmt4_bytes,
                    &mut p_buf,
                )?;
                let (t_dst, p_dst) = wire_dst.split_at_mut(16);
                t_dst.copy_from_slice(tag.as_slice());
                p_dst.copy_from_slice(p);
            }
            SessionCipher::XChaChaSiv { siv, rtc } => {
                let n24: [u8; XCHACHA_SIV_NONCE_BYTES] =
                    nonce.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
                let t_base = siv.seal_in_place_parts(&n24, aad_parts, buffer);
                let mut p_buf = Zeroizing::new([0u8; MAX_CMT4_TAG_BYTES]);
                let p = compute_rtc_parts(
                    rtc,
                    S::ID,
                    nonce,
                    aad_parts,
                    &t_base,
                    cmt4_bytes,
                    &mut p_buf,
                )?;
                let (t_dst, p_dst) = wire_dst.split_at_mut(XCHACHA_SIV_TAG_BYTES);
                t_dst.copy_from_slice(&t_base);
                p_dst.copy_from_slice(p);
            }
            SessionCipher::XChaChaPoly1305 { cipher, rtc } => {
                let n24: [u8; 24] = nonce.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
                let tag = with_contiguous_aad(aad_parts, flat_aad, |aad| {
                    cipher
                        .encrypt_inout_detached((&n24).into(), aad, buffer.into())
                        .map_err(|_| CtaiError::AuthenticationFailed)
                })?;
                let mut p_buf = Zeroizing::new([0u8; MAX_CMT4_TAG_BYTES]);
                let p = compute_rtc_parts(
                    rtc,
                    S::ID,
                    nonce,
                    aad_parts,
                    tag.as_slice(),
                    cmt4_bytes,
                    &mut p_buf,
                )?;
                let (t_dst, p_dst) = wire_dst.split_at_mut(16);
                t_dst.copy_from_slice(tag.as_slice());
                p_dst.copy_from_slice(p);
            }
            SessionCipher::TurboAesGcmSiv { cipher, rtc } => {
                let n12: [u8; 12] = nonce.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
                let tag = with_contiguous_aad(aad_parts, flat_aad, |aad| {
                    cipher
                        .encrypt_inout_detached((&n12).into(), aad, buffer.into())
                        .map_err(|_| CtaiError::AuthenticationFailed)
                })?;
                let mut p_buf = Zeroizing::new([0u8; MAX_CMT4_TAG_BYTES]);
                let p = compute_turbo_rtc_parts(
                    rtc,
                    S::ID,
                    nonce,
                    aad_parts,
                    tag.as_slice(),
                    cmt4_bytes,
                    &mut p_buf,
                )?;
                let (t_dst, p_dst) = wire_dst.split_at_mut(16);
                t_dst.copy_from_slice(tag.as_slice());
                p_dst.copy_from_slice(p);
            }
            SessionCipher::TurboXChaChaSiv { siv, rtc } => {
                let n24: [u8; TURBO_SIV_NONCE_BYTES] =
                    nonce.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
                let t_base = siv.seal_in_place_parts(&n24, aad_parts, buffer)?;
                let mut p_buf = Zeroizing::new([0u8; MAX_CMT4_TAG_BYTES]);
                let p = compute_turbo_rtc_parts(
                    rtc,
                    S::ID,
                    nonce,
                    aad_parts,
                    &t_base,
                    cmt4_bytes,
                    &mut p_buf,
                )?;
                let (t_dst, p_dst) = wire_dst.split_at_mut(TURBO_SIV_TAG_BYTES);
                t_dst.copy_from_slice(&t_base);
                p_dst.copy_from_slice(p);
            }
            SessionCipher::StreamAegis(aegis) => {
                let n32: [u8; AEGIS256_NONCE_BYTES] =
                    nonce.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
                let ctx_tag = aegis.seal_in_place_parts(&n32, aad_parts, buffer)?;
                wire_dst.copy_from_slice(&ctx_tag);
            }
        }
        Ok(S::WIRE_TAG_BYTES)
    }

    /// Decrypts and authenticates `buffer` in-place with zero heap allocations, unconditionally
    /// wiping `buffer` on any authentication failure.
    pub fn open_in_place_detached(
        &self,
        nonce: &[u8],
        a_canon: &[u8],
        buffer: &mut [u8],
        wire_tag: &[u8],
    ) -> Result<(), CtaiError> {
        self.open_in_place_parts(nonce, &[a_canon], Some(a_canon), buffer, wire_tag)
    }

    /// Decrypts and authenticates `buffer` in-place over multi-part AAD with zero heap allocations,
    /// unconditionally wiping `buffer` on any authentication failure.
    pub fn open_in_place_parts(
        &self,
        nonce: &[u8],
        aad_parts: &[&[u8]],
        flat_aad: Option<&[u8]>,
        buffer: &mut [u8],
        wire_tag: &[u8],
    ) -> Result<(), CtaiError> {
        let _dit = DitGuard::enter();
        if nonce.len() != S::AEAD_NONCE_BYTES {
            buffer.zeroize();
            return Err(CtaiError::InvalidKeyLength);
        }
        if wire_tag.len() != S::WIRE_TAG_BYTES {
            buffer.zeroize();
            return Err(CtaiError::AuthenticationFailed);
        }
        let cmt4_bytes = S::CMT4_BITS / 8;

        let ok = match &self.cipher {
            SessionCipher::CnsaAesGcm(cipher) => {
                let n12: [u8; 12] = nonce.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
                let tag16: [u8; 16] = wire_tag
                    .try_into()
                    .map_err(|_| CtaiError::AuthenticationFailed)?;
                with_contiguous_aad(aad_parts, flat_aad, |aad| {
                    cipher
                        .decrypt_inout_detached((&n12).into(), aad, buffer.into(), (&tag16).into())
                        .is_ok()
                })
            }
            SessionCipher::AesGcmSiv { cipher, rtc } => {
                let n12: [u8; 12] = nonce.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
                let (t_base_slice, p_wire) = wire_tag.split_at(16);
                let t_base: [u8; 16] = t_base_slice
                    .try_into()
                    .map_err(|_| CtaiError::AuthenticationFailed)?;

                let mut p_buf = Zeroizing::new([0u8; MAX_CMT4_TAG_BYTES]);
                let p_expected = compute_rtc_parts(
                    rtc,
                    S::ID,
                    nonce,
                    aad_parts,
                    &t_base,
                    cmt4_bytes,
                    &mut p_buf,
                )?;
                let p_ok = p_wire.ct_eq(p_expected);
                let effective_tag = blind_tag_on_p_mismatch(&t_base, p_expected, p_ok);

                let base_res = with_contiguous_aad(aad_parts, flat_aad, |aad| {
                    cipher.decrypt_inout_detached(
                        (&n12).into(),
                        aad,
                        buffer.into(),
                        (&*effective_tag).into(),
                    )
                });
                let base_ok = Choice::from(u8::from(base_res.is_ok()));
                bool::from(p_ok & base_ok)
            }
            SessionCipher::XChaChaSiv { siv, rtc } => {
                let n24: [u8; XCHACHA_SIV_NONCE_BYTES] =
                    nonce.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
                let (t_base_slice, p_wire) = wire_tag.split_at(XCHACHA_SIV_TAG_BYTES);
                let t_base: [u8; XCHACHA_SIV_TAG_BYTES] = t_base_slice
                    .try_into()
                    .map_err(|_| CtaiError::AuthenticationFailed)?;

                let mut p_buf = Zeroizing::new([0u8; MAX_CMT4_TAG_BYTES]);
                let p_expected = compute_rtc_parts(
                    rtc,
                    S::ID,
                    nonce,
                    aad_parts,
                    &t_base,
                    cmt4_bytes,
                    &mut p_buf,
                )?;
                let p_ok = p_wire.ct_eq(p_expected);
                let base_ok = siv.open_in_place_choice_parts(&n24, aad_parts, buffer, &t_base);
                bool::from(p_ok & base_ok)
            }
            SessionCipher::XChaChaPoly1305 { cipher, rtc } => {
                let n24: [u8; 24] = nonce.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
                let (t_base_slice, p_wire) = wire_tag.split_at(16);
                let t_base: [u8; 16] = t_base_slice
                    .try_into()
                    .map_err(|_| CtaiError::AuthenticationFailed)?;

                let mut p_buf = Zeroizing::new([0u8; MAX_CMT4_TAG_BYTES]);
                let p_expected = compute_rtc_parts(
                    rtc,
                    S::ID,
                    nonce,
                    aad_parts,
                    &t_base,
                    cmt4_bytes,
                    &mut p_buf,
                )?;
                let p_ok = p_wire.ct_eq(p_expected);
                let effective_tag = blind_tag_on_p_mismatch(&t_base, p_expected, p_ok);

                let base_res = with_contiguous_aad(aad_parts, flat_aad, |aad| {
                    cipher.decrypt_inout_detached(
                        (&n24).into(),
                        aad,
                        buffer.into(),
                        (&*effective_tag).into(),
                    )
                });
                let base_ok = Choice::from(u8::from(base_res.is_ok()));
                bool::from(p_ok & base_ok)
            }
            SessionCipher::TurboAesGcmSiv { cipher, rtc } => {
                let n12: [u8; 12] = nonce.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
                let (t_base_slice, p_wire) = wire_tag.split_at(16);
                let t_base: [u8; 16] = t_base_slice
                    .try_into()
                    .map_err(|_| CtaiError::AuthenticationFailed)?;

                let mut p_buf = Zeroizing::new([0u8; MAX_CMT4_TAG_BYTES]);
                let p_expected = compute_turbo_rtc_parts(
                    rtc,
                    S::ID,
                    nonce,
                    aad_parts,
                    &t_base,
                    cmt4_bytes,
                    &mut p_buf,
                )?;
                let p_ok = p_wire.ct_eq(p_expected);
                let effective_tag = blind_tag_on_p_mismatch(&t_base, p_expected, p_ok);

                let base_res = with_contiguous_aad(aad_parts, flat_aad, |aad| {
                    cipher.decrypt_inout_detached(
                        (&n12).into(),
                        aad,
                        buffer.into(),
                        (&*effective_tag).into(),
                    )
                });
                let base_ok = Choice::from(u8::from(base_res.is_ok()));
                bool::from(p_ok & base_ok)
            }
            SessionCipher::TurboXChaChaSiv { siv, rtc } => {
                let n24: [u8; TURBO_SIV_NONCE_BYTES] =
                    nonce.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
                let (t_base_slice, p_wire) = wire_tag.split_at(TURBO_SIV_TAG_BYTES);
                let t_base: [u8; TURBO_SIV_TAG_BYTES] = t_base_slice
                    .try_into()
                    .map_err(|_| CtaiError::AuthenticationFailed)?;

                let mut p_buf = Zeroizing::new([0u8; MAX_CMT4_TAG_BYTES]);
                let p_expected = compute_turbo_rtc_parts(
                    rtc,
                    S::ID,
                    nonce,
                    aad_parts,
                    &t_base,
                    cmt4_bytes,
                    &mut p_buf,
                )?;
                let p_ok = p_wire.ct_eq(p_expected);
                let base_ok = siv.open_in_place_choice_parts(&n24, aad_parts, buffer, &t_base)?;
                bool::from(p_ok & base_ok)
            }
            SessionCipher::StreamAegis(aegis) => {
                let n32: [u8; AEGIS256_NONCE_BYTES] =
                    nonce.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
                let tag48: [u8; AEGIS256_CTX384_TAG_BYTES] = wire_tag
                    .try_into()
                    .map_err(|_| CtaiError::AuthenticationFailed)?;
                aegis
                    .open_in_place_parts(&n32, aad_parts, buffer, &tag48)
                    .is_ok()
            }
        };

        if ok {
            Ok(())
        } else {
            buffer.zeroize();
            Err(CtaiError::AuthenticationFailed)
        }
    }

    fn seal_parts_into(
        &self,
        nonce: &[u8],
        aad_parts: &[&[u8]],
        flat_aad: Option<&[u8]>,
        plaintext: &[u8],
        out_buf: &mut Vec<u8>,
    ) -> Result<(), CtaiError> {
        let _dit = DitGuard::enter();
        if nonce.len() != S::AEAD_NONCE_BYTES {
            return Err(CtaiError::InvalidKeyLength);
        }

        let orig_len = out_buf.len();
        let cmt4_bytes = S::CMT4_BITS / 8;

        match &self.cipher {
            SessionCipher::CnsaAesGcm(cipher) => {
                let n12: [u8; 12] = nonce.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
                out_buf.extend_from_slice(plaintext);
                let ct_slice = out_buf
                    .get_mut(orig_len..)
                    .ok_or(CtaiError::AuthenticationFailed)?;
                let tag_res = with_contiguous_aad(aad_parts, flat_aad, |aad| {
                    cipher
                        .encrypt_inout_detached((&n12).into(), aad, ct_slice.into())
                        .map_err(|_| CtaiError::AuthenticationFailed)
                });
                match tag_res {
                    Ok(tag) => {
                        out_buf.extend_from_slice(tag.as_slice());
                        Ok(())
                    }
                    Err(e) => {
                        if let Some(dirty) = out_buf.get_mut(orig_len..) {
                            dirty.zeroize();
                        }
                        out_buf.truncate(orig_len);
                        Err(e)
                    }
                }
            }
            SessionCipher::AesGcmSiv { cipher, rtc } => {
                let n12: [u8; 12] = nonce.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
                out_buf.extend_from_slice(plaintext);
                let ct_slice = out_buf
                    .get_mut(orig_len..)
                    .ok_or(CtaiError::AuthenticationFailed)?;
                let tag_res = with_contiguous_aad(aad_parts, flat_aad, |aad| {
                    cipher
                        .encrypt_inout_detached((&n12).into(), aad, ct_slice.into())
                        .map_err(|_| CtaiError::AuthenticationFailed)
                });
                let tag = match tag_res {
                    Ok(t) => t,
                    Err(e) => {
                        if let Some(dirty) = out_buf.get_mut(orig_len..) {
                            dirty.zeroize();
                        }
                        out_buf.truncate(orig_len);
                        return Err(e);
                    }
                };
                let mut p_buf = Zeroizing::new([0u8; MAX_CMT4_TAG_BYTES]);
                let p = compute_rtc_parts(
                    rtc,
                    S::ID,
                    nonce,
                    aad_parts,
                    tag.as_slice(),
                    cmt4_bytes,
                    &mut p_buf,
                )?;
                out_buf.extend_from_slice(tag.as_slice());
                out_buf.extend_from_slice(p);
                Ok(())
            }
            SessionCipher::XChaChaSiv { siv, rtc } => {
                let n24: [u8; XCHACHA_SIV_NONCE_BYTES] =
                    nonce.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
                let t_base = siv.seal_into_parts(&n24, aad_parts, plaintext, out_buf);
                let mut p_buf = Zeroizing::new([0u8; MAX_CMT4_TAG_BYTES]);
                let p = compute_rtc_parts(
                    rtc,
                    S::ID,
                    nonce,
                    aad_parts,
                    &t_base,
                    cmt4_bytes,
                    &mut p_buf,
                )?;
                out_buf.extend_from_slice(&t_base);
                out_buf.extend_from_slice(p);
                Ok(())
            }
            SessionCipher::XChaChaPoly1305 { cipher, rtc } => {
                let n24: [u8; 24] = nonce.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
                out_buf.extend_from_slice(plaintext);
                let ct_slice = out_buf
                    .get_mut(orig_len..)
                    .ok_or(CtaiError::AuthenticationFailed)?;
                let tag_res = with_contiguous_aad(aad_parts, flat_aad, |aad| {
                    cipher
                        .encrypt_inout_detached((&n24).into(), aad, ct_slice.into())
                        .map_err(|_| CtaiError::AuthenticationFailed)
                });
                let tag = match tag_res {
                    Ok(t) => t,
                    Err(e) => {
                        if let Some(dirty) = out_buf.get_mut(orig_len..) {
                            dirty.zeroize();
                        }
                        out_buf.truncate(orig_len);
                        return Err(e);
                    }
                };
                let mut p_buf = Zeroizing::new([0u8; MAX_CMT4_TAG_BYTES]);
                let p = compute_rtc_parts(
                    rtc,
                    S::ID,
                    nonce,
                    aad_parts,
                    tag.as_slice(),
                    cmt4_bytes,
                    &mut p_buf,
                )?;
                out_buf.extend_from_slice(tag.as_slice());
                out_buf.extend_from_slice(p);
                Ok(())
            }
            SessionCipher::TurboAesGcmSiv { cipher, rtc } => {
                let n12: [u8; 12] = nonce.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
                out_buf.extend_from_slice(plaintext);
                let ct_slice = out_buf
                    .get_mut(orig_len..)
                    .ok_or(CtaiError::AuthenticationFailed)?;
                let tag_res = with_contiguous_aad(aad_parts, flat_aad, |aad| {
                    cipher
                        .encrypt_inout_detached((&n12).into(), aad, ct_slice.into())
                        .map_err(|_| CtaiError::AuthenticationFailed)
                });
                let tag = match tag_res {
                    Ok(t) => t,
                    Err(e) => {
                        if let Some(dirty) = out_buf.get_mut(orig_len..) {
                            dirty.zeroize();
                        }
                        out_buf.truncate(orig_len);
                        return Err(e);
                    }
                };
                let mut p_buf = Zeroizing::new([0u8; MAX_CMT4_TAG_BYTES]);
                let p = compute_turbo_rtc_parts(
                    rtc,
                    S::ID,
                    nonce,
                    aad_parts,
                    tag.as_slice(),
                    cmt4_bytes,
                    &mut p_buf,
                )?;
                out_buf.extend_from_slice(tag.as_slice());
                out_buf.extend_from_slice(p);
                Ok(())
            }
            SessionCipher::TurboXChaChaSiv { siv, rtc } => {
                let n24: [u8; TURBO_SIV_NONCE_BYTES] =
                    nonce.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
                let t_base = siv.seal_into_parts(&n24, aad_parts, plaintext, out_buf)?;
                let mut p_buf = Zeroizing::new([0u8; MAX_CMT4_TAG_BYTES]);
                let p = compute_turbo_rtc_parts(
                    rtc,
                    S::ID,
                    nonce,
                    aad_parts,
                    &t_base,
                    cmt4_bytes,
                    &mut p_buf,
                )?;
                out_buf.extend_from_slice(&t_base);
                out_buf.extend_from_slice(p);
                Ok(())
            }
            SessionCipher::StreamAegis(aegis) => {
                let n32: [u8; AEGIS256_NONCE_BYTES] =
                    nonce.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
                out_buf.extend_from_slice(plaintext);
                let ct_slice = out_buf
                    .get_mut(orig_len..)
                    .ok_or(CtaiError::AuthenticationFailed)?;
                let ctx_tag = match aegis.seal_in_place_parts(&n32, aad_parts, ct_slice) {
                    Ok(t) => t,
                    Err(e) => {
                        if let Some(dirty) = out_buf.get_mut(orig_len..) {
                            dirty.zeroize();
                        }
                        out_buf.truncate(orig_len);
                        return Err(e);
                    }
                };
                out_buf.extend_from_slice(&ctx_tag);
                Ok(())
            }
        }
    }

    fn open_parts(
        &self,
        nonce: &[u8],
        aad_parts: &[&[u8]],
        flat_aad: Option<&[u8]>,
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
        let cmt4_bytes = S::CMT4_BITS / 8;

        match &self.cipher {
            SessionCipher::CnsaAesGcm(cipher) => {
                let n12: [u8; 12] = nonce.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
                let tag16: [u8; 16] = wire_tag
                    .try_into()
                    .map_err(|_| CtaiError::AuthenticationFailed)?;
                let mut buf = Zeroizing::new(ciphertext.to_vec());
                let res = with_contiguous_aad(aad_parts, flat_aad, |aad| {
                    cipher
                        .decrypt_inout_detached(
                            (&n12).into(),
                            aad,
                            buf.as_mut_slice().into(),
                            (&tag16).into(),
                        )
                        .map_err(|_| CtaiError::AuthenticationFailed)
                });
                if res.is_err() {
                    buf.zeroize();
                    return Err(CtaiError::AuthenticationFailed);
                }
                Ok(buf)
            }
            SessionCipher::AesGcmSiv { cipher, rtc } => {
                let n12: [u8; 12] = nonce.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
                let (t_base_slice, p_wire) = wire_tag.split_at(16);
                let t_base: [u8; 16] = t_base_slice
                    .try_into()
                    .map_err(|_| CtaiError::AuthenticationFailed)?;

                let mut p_buf = Zeroizing::new([0u8; MAX_CMT4_TAG_BYTES]);
                let p_expected = compute_rtc_parts(
                    rtc,
                    S::ID,
                    nonce,
                    aad_parts,
                    &t_base,
                    cmt4_bytes,
                    &mut p_buf,
                )?;
                let p_ok = p_wire.ct_eq(p_expected);
                let effective_tag = blind_tag_on_p_mismatch(&t_base, p_expected, p_ok);

                let mut buf = Zeroizing::new(ciphertext.to_vec());
                let base_res = with_contiguous_aad(aad_parts, flat_aad, |aad| {
                    cipher
                        .decrypt_inout_detached(
                            (&n12).into(),
                            aad,
                            buf.as_mut_slice().into(),
                            (&*effective_tag).into(),
                        )
                        .map_err(|_| CtaiError::AuthenticationFailed)
                });
                let base_ok = Choice::from(u8::from(base_res.is_ok()));
                if bool::from(p_ok & base_ok) {
                    Ok(buf)
                } else {
                    buf.zeroize();
                    Err(CtaiError::AuthenticationFailed)
                }
            }
            SessionCipher::XChaChaSiv { siv, rtc } => {
                let n24: [u8; XCHACHA_SIV_NONCE_BYTES] =
                    nonce.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
                let (t_base_slice, p_wire) = wire_tag.split_at(XCHACHA_SIV_TAG_BYTES);
                let t_base: [u8; XCHACHA_SIV_TAG_BYTES] = t_base_slice
                    .try_into()
                    .map_err(|_| CtaiError::AuthenticationFailed)?;

                let mut p_buf = Zeroizing::new([0u8; MAX_CMT4_TAG_BYTES]);
                let p_expected = compute_rtc_parts(
                    rtc,
                    S::ID,
                    nonce,
                    aad_parts,
                    &t_base,
                    cmt4_bytes,
                    &mut p_buf,
                )?;
                let p_ok = p_wire.ct_eq(p_expected);

                let (mut plaintext, base_ok) =
                    siv.open_detached_choice_parts(&n24, aad_parts, ciphertext, &t_base);

                if bool::from(p_ok & base_ok) {
                    Ok(plaintext)
                } else {
                    plaintext.zeroize();
                    Err(CtaiError::AuthenticationFailed)
                }
            }
            SessionCipher::XChaChaPoly1305 { cipher, rtc } => {
                let n24: [u8; 24] = nonce.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
                let (t_base_slice, p_wire) = wire_tag.split_at(16);
                let t_base: [u8; 16] = t_base_slice
                    .try_into()
                    .map_err(|_| CtaiError::AuthenticationFailed)?;

                let mut p_buf = Zeroizing::new([0u8; MAX_CMT4_TAG_BYTES]);
                let p_expected = compute_rtc_parts(
                    rtc,
                    S::ID,
                    nonce,
                    aad_parts,
                    &t_base,
                    cmt4_bytes,
                    &mut p_buf,
                )?;
                let p_ok = p_wire.ct_eq(p_expected);
                let effective_tag = blind_tag_on_p_mismatch(&t_base, p_expected, p_ok);

                let mut buf = Zeroizing::new(ciphertext.to_vec());
                let base_res = with_contiguous_aad(aad_parts, flat_aad, |aad| {
                    cipher
                        .decrypt_inout_detached(
                            (&n24).into(),
                            aad,
                            buf.as_mut_slice().into(),
                            (&*effective_tag).into(),
                        )
                        .map_err(|_| CtaiError::AuthenticationFailed)
                });
                let base_ok = Choice::from(u8::from(base_res.is_ok()));
                if bool::from(p_ok & base_ok) {
                    Ok(buf)
                } else {
                    buf.zeroize();
                    Err(CtaiError::AuthenticationFailed)
                }
            }
            SessionCipher::TurboAesGcmSiv { cipher, rtc } => {
                let n12: [u8; 12] = nonce.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
                let (t_base_slice, p_wire) = wire_tag.split_at(16);
                let t_base: [u8; 16] = t_base_slice
                    .try_into()
                    .map_err(|_| CtaiError::AuthenticationFailed)?;

                let mut p_buf = Zeroizing::new([0u8; MAX_CMT4_TAG_BYTES]);
                let p_expected = compute_turbo_rtc_parts(
                    rtc,
                    S::ID,
                    nonce,
                    aad_parts,
                    &t_base,
                    cmt4_bytes,
                    &mut p_buf,
                )?;
                let p_ok = p_wire.ct_eq(p_expected);
                let effective_tag = blind_tag_on_p_mismatch(&t_base, p_expected, p_ok);

                let mut buf = Zeroizing::new(ciphertext.to_vec());
                let base_res = with_contiguous_aad(aad_parts, flat_aad, |aad| {
                    cipher
                        .decrypt_inout_detached(
                            (&n12).into(),
                            aad,
                            buf.as_mut_slice().into(),
                            (&*effective_tag).into(),
                        )
                        .map_err(|_| CtaiError::AuthenticationFailed)
                });
                let base_ok = Choice::from(u8::from(base_res.is_ok()));
                if bool::from(p_ok & base_ok) {
                    Ok(buf)
                } else {
                    buf.zeroize();
                    Err(CtaiError::AuthenticationFailed)
                }
            }
            SessionCipher::TurboXChaChaSiv { siv, rtc } => {
                let n24: [u8; TURBO_SIV_NONCE_BYTES] =
                    nonce.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
                let (t_base_slice, p_wire) = wire_tag.split_at(TURBO_SIV_TAG_BYTES);
                let t_base: [u8; TURBO_SIV_TAG_BYTES] = t_base_slice
                    .try_into()
                    .map_err(|_| CtaiError::AuthenticationFailed)?;

                let mut p_buf = Zeroizing::new([0u8; MAX_CMT4_TAG_BYTES]);
                let p_expected = compute_turbo_rtc_parts(
                    rtc,
                    S::ID,
                    nonce,
                    aad_parts,
                    &t_base,
                    cmt4_bytes,
                    &mut p_buf,
                )?;
                let p_ok = p_wire.ct_eq(p_expected);
                let (mut plaintext, base_ok) =
                    siv.open_detached_choice_parts(&n24, aad_parts, ciphertext, &t_base)?;

                if bool::from(p_ok & base_ok) {
                    Ok(plaintext)
                } else {
                    plaintext.zeroize();
                    Err(CtaiError::AuthenticationFailed)
                }
            }
            SessionCipher::StreamAegis(aegis) => {
                let n32: [u8; AEGIS256_NONCE_BYTES] =
                    nonce.try_into().map_err(|_| CtaiError::InvalidKeyLength)?;
                let tag48: [u8; AEGIS256_CTX384_TAG_BYTES] = wire_tag
                    .try_into()
                    .map_err(|_| CtaiError::AuthenticationFailed)?;
                let mut buf = Zeroizing::new(ciphertext.to_vec());
                aegis.open_in_place_parts(&n32, aad_parts, &mut buf, &tag48)?;
                Ok(buf)
            }
        }
    }
}

fn compute_turbo_rtc_parts<'a>(
    rtc: &TurboShake256KeyedState,
    suite_id: SuiteId,
    nonce: &[u8],
    aad_parts: &[&[u8]],
    t_base: &[u8],
    cmt4_bytes: usize,
    out_buf: &'a mut [u8; MAX_CMT4_TAG_BYTES],
) -> Result<&'a [u8], CtaiError> {
    let nonce_len_u16 = u16::try_from(nonce.len()).map_err(|_| CtaiError::InvalidKeyLength)?;
    let aad_len: usize = aad_parts.iter().map(|p| p.len()).sum();
    let dst = out_buf
        .get_mut(..cmt4_bytes)
        .ok_or(CtaiError::InvalidKeyLength)?;

    let mut hasher = rtc.hasher();
    hasher.update(&suite_id.to_be_bytes());
    hasher.update(&nonce_len_u16.to_be_bytes());
    hasher.update(nonce);
    hasher.update(&(aad_len as u64).to_be_bytes());
    for part in aad_parts {
        hasher.update(part);
    }
    hasher.update(t_base);
    hasher.finalize_xof(TURBOSHAKE_DEFAULT_DOMAIN, dst)?;
    Ok(dst)
}

fn compute_rtc_parts<'a>(
    rtc: &Kmac256KeyedState,
    suite_id: SuiteId,
    nonce: &[u8],
    aad_parts: &[&[u8]],
    t_base: &[u8],
    cmt4_bytes: usize,
    out_buf: &'a mut [u8; MAX_CMT4_TAG_BYTES],
) -> Result<&'a [u8], CtaiError> {
    let nonce_len_u16 = u16::try_from(nonce.len()).map_err(|_| CtaiError::InvalidKeyLength)?;
    let aad_len: usize = aad_parts.iter().map(|p| p.len()).sum();
    let dst = out_buf
        .get_mut(..cmt4_bytes)
        .ok_or(CtaiError::InvalidKeyLength)?;

    let mut hasher = rtc.hasher();
    hasher.update(&suite_id.to_be_bytes());
    hasher.update(&nonce_len_u16.to_be_bytes());
    hasher.update(nonce);
    hasher.update(&(aad_len as u64).to_be_bytes());
    for part in aad_parts {
        hasher.update(part);
    }
    hasher.update(t_base);
    hasher.finalize(dst);
    Ok(dst)
}

fn with_contiguous_aad<R>(
    aad_parts: &[&[u8]],
    flat_aad: Option<&[u8]>,
    f: impl FnOnce(&[u8]) -> R,
) -> R {
    if let Some(aad) = flat_aad {
        return f(aad);
    }
    let total_len: usize = aad_parts.iter().map(|p| p.len()).sum();
    if total_len <= STACK_AAD_MAX_BYTES {
        let mut stack_buf = [0u8; STACK_AAD_MAX_BYTES];
        let mut pos = 0usize;
        for part in aad_parts {
            let end = pos.saturating_add(part.len());
            if let Some(dst) = stack_buf.get_mut(pos..end) {
                dst.copy_from_slice(part);
            }
            pos = end;
        }
        let slice = stack_buf.get(..pos).unwrap_or(&[]);
        f(slice)
    } else {
        let mut vec_buf = Vec::with_capacity(total_len);
        for part in aad_parts {
            vec_buf.extend_from_slice(part);
        }
        f(&vec_buf)
    }
}
