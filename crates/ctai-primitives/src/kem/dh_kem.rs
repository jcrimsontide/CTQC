//! `RFC 7748` + `RFC 9180` §4.1 DH-KEM adapters for `X25519` (`0x0001`) and `X448` (`0x0002`).
//!
//! Decapsulation performs constant-time DH followed by constant-time implicit rejection
//! via `KMAC256(sk_reject_seed, u16be(alg_id) || u32be(|ct|) || ct, 8*|ss|, "CTAI-DH-REJ-v1")`
//! whenever the DH output is all-zero (low-order / non-contributory point), ensuring zero
//! secret- or ciphertext-dependent early exits (`SPEC.md` §2.2).

use subtle::{ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroize;

use crate::error::CtaiError;
use crate::hash::Kmac256Hasher;
use crate::hw_guard::DitGuard;
use crate::suite::AlgId;

/// Domain tag for DH-KEM constant-time implicit rejection (`SPEC.md` §2.2).
const DH_REJ_DOMAIN: &[u8] = b"CTAI-DH-REJ-v1";

/// `X25519` DH-KEM (`AlgId::X25519 = 0x0001`, `pk = ct = ss = 32 B`).
pub struct X25519DhKem;

impl X25519DhKem {
    /// Derives the `32`-byte X25519 public key from a `32`-byte private scalar seed.
    pub fn public_key_from_seed(seed: &[u8; 32]) -> [u8; 32] {
        let _dit = DitGuard::enter();
        let sk = x25519_dalek::StaticSecret::from(*seed);
        x25519_dalek::PublicKey::from(&sk).to_bytes()
    }

    /// Constant-time raw RFC 7748 `X25519(sk_seed, peer_pk)` without all-zero rejection.
    ///
    /// Used by `X-Wing` (`draft-connolly-cfrg-xwing-kem-11` §5.5), where low-order peer
    /// points yield all-zero `ss_X` directly into the `SHA3-256` combiner.
    pub fn raw_dh(sk_seed: &[u8; 32], peer_pk: &[u8; 32]) -> [u8; 32] {
        let _dit = DitGuard::enter();
        let sk = x25519_dalek::StaticSecret::from(*sk_seed);
        let peer = x25519_dalek::PublicKey::from(*peer_pk);
        sk.diffie_hellman(&peer).to_bytes()
    }

    /// Constant-time raw `X25519` encapsulation `(pk_e, X25519(ephem_seed, peer_pk))`
    /// without all-zero rejection (`draft-connolly-cfrg-xwing-kem-11` §5.4).
    pub fn raw_encapsulate_deterministic(
        peer_pk: &[u8; 32],
        ephem_seed: &[u8; 32],
    ) -> ([u8; 32], [u8; 32]) {
        let _dit = DitGuard::enter();
        let sk_e = x25519_dalek::StaticSecret::from(*ephem_seed);
        let ct = x25519_dalek::PublicKey::from(&sk_e).to_bytes();
        let peer = x25519_dalek::PublicKey::from(*peer_pk);
        let ss = sk_e.diffie_hellman(&peer).to_bytes();
        (ct, ss)
    }

    /// Encapsulates to `peer_pk` using ephemeral scalar `ephem_seed` (`RFC 9180` §4.1).
    ///
    /// Rejects non-contributory / low-order `peer_pk` (all-zero DH) with [`CtaiError::InvalidKeyLength`].
    pub fn encapsulate_deterministic(
        peer_pk: &[u8; 32],
        ephem_seed: &[u8; 32],
    ) -> Result<([u8; 32], [u8; 32]), CtaiError> {
        let _dit = DitGuard::enter();
        let (ct, mut ss) = Self::raw_encapsulate_deterministic(peer_pk, ephem_seed);

        let is_zero = ss.ct_eq(&[0u8; 32]);
        if bool::from(is_zero) {
            ss.zeroize();
            return Err(CtaiError::InvalidKeyLength);
        }
        Ok((ct, ss))
    }

    /// Constant-time `X25519` decapsulation with unconditional `KMAC256` implicit rejection.
    pub fn decapsulate(sk_seed: &[u8; 32], reject_seed: &[u8; 32], ct: &[u8; 32]) -> [u8; 32] {
        let _dit = DitGuard::enter();
        let mut dh = Self::raw_dh(sk_seed, ct);

        let mut rej = [0u8; 32];
        compute_dh_rejection(AlgId::X25519, reject_seed, ct, &mut rej);

        let is_zero = dh.ct_eq(&[0u8; 32]);
        let mut out = [0u8; 32];
        for ((dst, &d), &r) in out.iter_mut().zip(dh.iter()).zip(rej.iter()) {
            *dst = u8::conditional_select(&d, &r, is_zero);
        }
        dh.zeroize();
        rej.zeroize();
        out
    }
}

/// `X448` DH-KEM (`AlgId::X448 = 0x0002`, `pk = ct = ss = 56 B`).
pub struct X448DhKem;

impl X448DhKem {
    /// Derives the `56`-byte X448 public key from a `56`-byte private scalar seed.
    pub fn public_key_from_seed(seed: &[u8; 56]) -> [u8; 56] {
        let _dit = DitGuard::enter();
        x448::x448_unchecked(*seed, x448::X448_BASEPOINT_BYTES)
    }

    /// Encapsulates to `peer_pk` using ephemeral scalar `ephem_seed` (`RFC 9180` §4.1).
    ///
    /// Rejects low-order / non-contributory `peer_pk` (all-zero DH) with [`CtaiError::InvalidKeyLength`].
    pub fn encapsulate_deterministic(
        peer_pk: &[u8; 56],
        ephem_seed: &[u8; 56],
    ) -> Result<([u8; 56], [u8; 56]), CtaiError> {
        let _dit = DitGuard::enter();
        let ct = x448::x448_unchecked(*ephem_seed, x448::X448_BASEPOINT_BYTES);
        let mut ss = x448::x448_unchecked(*ephem_seed, *peer_pk);

        let is_zero = ss.ct_eq(&[0u8; 56]);
        if bool::from(is_zero) {
            ss.zeroize();
            return Err(CtaiError::InvalidKeyLength);
        }
        Ok((ct, ss))
    }

    /// Constant-time `X448` decapsulation with unconditional `KMAC256` implicit rejection.
    pub fn decapsulate(sk_seed: &[u8; 56], reject_seed: &[u8; 32], ct: &[u8; 56]) -> [u8; 56] {
        let _dit = DitGuard::enter();
        let mut dh = x448::x448_unchecked(*sk_seed, *ct);

        let mut rej = [0u8; 56];
        compute_dh_rejection(AlgId::X448, reject_seed, ct, &mut rej);

        let is_zero = dh.ct_eq(&[0u8; 56]);
        let mut out = [0u8; 56];
        for ((dst, &d), &r) in out.iter_mut().zip(dh.iter()).zip(rej.iter()) {
            *dst = u8::conditional_select(&d, &r, is_zero);
        }
        dh.zeroize();
        rej.zeroize();
        out
    }
}

fn compute_dh_rejection(alg_id: AlgId, reject_seed: &[u8; 32], ct: &[u8], out: &mut [u8]) {
    if let Ok(mut kmac) = Kmac256Hasher::new(reject_seed, DH_REJ_DOMAIN) {
        kmac.update(&alg_id.to_be_bytes());
        kmac.update(&(ct.len() as u32).to_be_bytes());
        kmac.update(ct);
        kmac.finalize(out);
    }
}
