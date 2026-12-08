//! Exact IETF `RFC 10073` `id-MLDSA65-Ed25519-SHA512` (OID `1.3.6.1.5.5.7.6.48`).
//!
//! Implements `RFC 10073` §2.2, §3.2–3.3, and §6 verbatim:
//! - `Prefix = "CompositeAlgorithmSignatures2025"`
//! - `Label  = "COMPSIG-MLDSA65-Ed25519-SHA512"` (exact ASCII string; NOT encoded OID)
//! - `M'     = Prefix || Label || u8(|ctx|) || ctx || SHA-512(M)`
//! - `ML-DSA-65` signs/verifies `M'` with `mldsa_ctx = Label`; `Ed25519` signs/verifies `M'` directly.

use alloc::vec::Vec;
use zeroize::{Zeroize, ZeroizeOnDrop};

use ctai_primitives::CtaiError;
use ctai_primitives::hash::sha512;
use ctai_primitives::sig::ed25519::{
    ED25519_SEED_BYTES, ED25519_SIG_BYTES, ED25519_VK_BYTES, Ed25519PreparedKey, Ed25519Sig,
};
use ctai_primitives::sig::fault_guard::verify_after_sign;
use ctai_primitives::sig::ml_dsa::{
    MLDSA_SEED_BYTES, MLDSA_SIGN_RAND_BYTES, MLDSA65_SIG_BYTES, MLDSA65_VK_BYTES,
    MlDsa65PreparedKey, MlDsa65Sig,
};

/// Fixed `RFC 10073` §2.2 ASCII prefix (`32 B`).
pub const RFC10073_PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";

/// Exact `RFC 10073` §6 ASCII label for `id-MLDSA65-Ed25519-SHA512`.
pub const RFC10073_MLDSA65_ED25519_LABEL: &[u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";

/// Composite public key byte length (`1,952 + 32 = 1,984 B`).
pub const RFC10073_PK_BYTES: usize = MLDSA65_VK_BYTES + ED25519_VK_BYTES;

/// Composite signature byte length (`3,309 + 64 = 3,373 B`).
pub const RFC10073_SIG_BYTES: usize = MLDSA65_SIG_BYTES + ED25519_SIG_BYTES;

/// Pre-expanded `RFC 10073` `ML-DSA-65 + Ed25519` signing key (`ZeroizeOnDrop`).
///
/// Deliberately omits `Clone` and `Debug`.
#[derive(ZeroizeOnDrop)]
pub struct Rfc10073PreparedKey {
    mldsa: MlDsa65PreparedKey,
    ed: Ed25519PreparedKey,
    #[zeroize(skip)]
    pk_wire: Vec<u8>,
}

impl Rfc10073PreparedKey {
    /// Expands component seeds once into a reusable `RFC 10073` composite signing key.
    pub fn from_seeds(
        mldsa_seed: &[u8; MLDSA_SEED_BYTES],
        ed_seed: &[u8; ED25519_SEED_BYTES],
    ) -> Self {
        let mldsa = MlDsa65PreparedKey::from_seed(mldsa_seed);
        let ed = Ed25519PreparedKey::from_seed(ed_seed);
        let mut pk_wire = Vec::with_capacity(RFC10073_PK_BYTES);
        pk_wire.extend_from_slice(mldsa.verifying_key_bytes());
        pk_wire.extend_from_slice(ed.verifying_key_bytes());
        Self { mldsa, ed, pk_wire }
    }

    /// Returns the cached `1,984`-byte composite public key (`mldsa65_pk || ed25519_pk`).
    #[inline]
    pub fn public_key_bytes(&self) -> &[u8] {
        &self.pk_wire
    }

    /// Signs `(message, ctx)` per `RFC 10073` §3.2 with mandatory recomputed-`M'` verify-after-sign.
    pub fn sign_deterministic(
        &self,
        message: &[u8],
        ctx: &[u8],
        mldsa_rand: &[u8; MLDSA_SIGN_RAND_BYTES],
    ) -> Result<Vec<u8>, CtaiError> {
        let mut composite = self.sign_deterministic_unverified(message, ctx, mldsa_rand)?;
        if let Err(e) = verify_after_sign(&composite, |s| {
            Rfc10073MlDsa65Ed25519::verify(&self.pk_wire, message, ctx, s)
        }) {
            composite.zeroize();
            return Err(e);
        }
        Ok(composite)
    }

    /// Internal combiner hook: signs without local verify-after-sign when caller immediately runs
    /// composite recomputed-`M'` verify-after-sign across the wire bundle.
    #[doc(hidden)]
    pub fn sign_deterministic_unverified(
        &self,
        message: &[u8],
        ctx: &[u8],
        mldsa_rand: &[u8; MLDSA_SIGN_RAND_BYTES],
    ) -> Result<Vec<u8>, CtaiError> {
        let m_prime = build_message_representative(message, ctx)?;
        let mldsa_sig = self.mldsa.sign_deterministic_unverified(
            &m_prime,
            RFC10073_MLDSA65_ED25519_LABEL,
            mldsa_rand,
        )?;
        let ed_sig = self.ed.sign_unverified(&m_prime);

        let mut composite = Vec::with_capacity(RFC10073_SIG_BYTES);
        composite.extend_from_slice(&mldsa_sig);
        composite.extend_from_slice(&ed_sig);
        Ok(composite)
    }
}

/// Exact IETF `RFC 10073` `id-MLDSA65-Ed25519-SHA512` composite signature scheme.
pub struct Rfc10073MlDsa65Ed25519;

impl Rfc10073MlDsa65Ed25519 {
    /// Derives the `1,984`-byte composite public key (`mldsa65_pk || ed25519_pk`) from component seeds.
    pub fn public_key_from_seeds(
        mldsa_seed: &[u8; MLDSA_SEED_BYTES],
        ed_seed: &[u8; ED25519_SEED_BYTES],
    ) -> Vec<u8> {
        let mldsa_pk = MlDsa65Sig::verifying_key_from_seed(mldsa_seed);
        let ed_pk = Ed25519Sig::verifying_key_from_seed(ed_seed);
        let mut out = Vec::with_capacity(RFC10073_PK_BYTES);
        out.extend_from_slice(&mldsa_pk);
        out.extend_from_slice(&ed_pk);
        out
    }

    /// Signs `(message, ctx)` per `RFC 10073` §3.2 and runs recomputed-$M'$ verify-after-sign.
    pub fn sign_deterministic(
        mldsa_seed: &[u8; MLDSA_SEED_BYTES],
        ed_seed: &[u8; ED25519_SEED_BYTES],
        message: &[u8],
        ctx: &[u8],
        mldsa_rand: &[u8; MLDSA_SIGN_RAND_BYTES],
    ) -> Result<Vec<u8>, CtaiError> {
        let key = Rfc10073PreparedKey::from_seeds(mldsa_seed, ed_seed);
        key.sign_deterministic(message, ctx, mldsa_rand)
    }

    /// Internal combiner hook: signs without local verify-after-sign.
    #[doc(hidden)]
    pub fn sign_deterministic_unverified(
        mldsa_seed: &[u8; MLDSA_SEED_BYTES],
        ed_seed: &[u8; ED25519_SEED_BYTES],
        message: &[u8],
        ctx: &[u8],
        mldsa_rand: &[u8; MLDSA_SIGN_RAND_BYTES],
    ) -> Result<Vec<u8>, CtaiError> {
        let key = Rfc10073PreparedKey::from_seeds(mldsa_seed, ed_seed);
        key.sign_deterministic_unverified(message, ctx, mldsa_rand)
    }

    /// Verifies a `3,373`-byte `RFC 10073` composite signature against a `1,984`-byte public key.
    pub fn verify(
        pk_bytes: &[u8],
        message: &[u8],
        ctx: &[u8],
        sig_bytes: &[u8],
    ) -> Result<(), CtaiError> {
        if pk_bytes.len() != RFC10073_PK_BYTES || sig_bytes.len() != RFC10073_SIG_BYTES {
            return Err(CtaiError::AuthenticationFailed);
        }
        let m_prime = build_message_representative(message, ctx)
            .map_err(|_| CtaiError::AuthenticationFailed)?;

        let (mldsa_pk, ed_pk_slice) = pk_bytes.split_at(MLDSA65_VK_BYTES);
        let (mldsa_sig, ed_sig_slice) = sig_bytes.split_at(MLDSA65_SIG_BYTES);

        let ed_pk: [u8; ED25519_VK_BYTES] = ed_pk_slice
            .try_into()
            .map_err(|_| CtaiError::AuthenticationFailed)?;
        let ed_sig: [u8; ED25519_SIG_BYTES] = ed_sig_slice
            .try_into()
            .map_err(|_| CtaiError::AuthenticationFailed)?;

        let ok_mldsa = MlDsa65Sig::verify(
            mldsa_pk,
            &m_prime,
            RFC10073_MLDSA65_ED25519_LABEL,
            mldsa_sig,
        );
        let ok_ed = Ed25519Sig::verify(&ed_pk, &m_prime, &ed_sig);

        match (ok_mldsa, ok_ed) {
            (Ok(()), Ok(())) => Ok(()),
            _ => Err(CtaiError::AuthenticationFailed),
        }
    }
}

fn build_message_representative(message: &[u8], ctx: &[u8]) -> Result<Vec<u8>, CtaiError> {
    let ctx_len = u8::try_from(ctx.len()).map_err(|_| CtaiError::InvalidKeyLength)?;
    let ph = sha512(message);

    let mut out = Vec::with_capacity(
        RFC10073_PREFIX.len() + RFC10073_MLDSA65_ED25519_LABEL.len() + 1 + ctx.len() + 64,
    );
    out.extend_from_slice(RFC10073_PREFIX);
    out.extend_from_slice(RFC10073_MLDSA65_ED25519_LABEL);
    out.push(ctx_len);
    out.extend_from_slice(ctx);
    out.extend_from_slice(&ph);
    Ok(out)
}
