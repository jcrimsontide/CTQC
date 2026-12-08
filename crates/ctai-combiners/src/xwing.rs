//! Exact `X-Wing` hybrid KEM (`draft-connolly-cfrg-xwing-kem-11` §5.2–5.5).
//!
//! Combines `ML-KEM-768` (`pk=1184`, `ct=1088`) and `X25519` (`pk=32`, `ct=32`) using
//! the normative `XWingLabel = "\.//^\"` (`0x5c2e2f2f5e5c`) and `SHA3-256`.

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use ctai_primitives::hash::{sha3_256, shake256};
use ctai_primitives::kem::dh_kem::X25519DhKem;
use ctai_primitives::kem::ml_kem::{
    MLKEM768_CT_BYTES, MLKEM768_PK_BYTES, MlKem768ExpandedKey, MlKem768Kem,
};
use ctai_primitives::{CtaiError, DitGuard};

/// `X-Wing` decapsulation seed length (`32 B`).
pub const XWING_SEED_BYTES: usize = 32;
/// `X-Wing` encapsulation randomness length (`64 B = m[32] || ek_X[32]`).
pub const XWING_ENCAP_RAND_BYTES: usize = 64;
/// `X-Wing` public key length (`1,216 B = pk_M[1184] || pk_X[32]`).
pub const XWING_PK_BYTES: usize = MLKEM768_PK_BYTES + 32;
/// `X-Wing` ciphertext length (`1,120 B = ct_M[1088] || ct_X[32]`).
pub const XWING_CT_BYTES: usize = MLKEM768_CT_BYTES + 32;
/// `X-Wing` shared secret length (`32 B`).
pub const XWING_SS_BYTES: usize = 32;

/// Normative 6-byte `XWingLabel = "\.//^\"` (`0x5c2e2f2f5e5c`).
pub const XWING_LABEL: [u8; 6] = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];

/// Pre-expanded `X-Wing` decapsulation key (`ZeroizeOnDrop`, zero per-decap KeyGen).
///
/// Deliberately omits `Clone` and `Debug`.
#[derive(ZeroizeOnDrop)]
pub struct XWingExpandedKey {
    mlkem: MlKem768ExpandedKey,
    sk_x: [u8; 32],
    #[zeroize(skip)]
    pk_x: [u8; 32],
    #[zeroize(skip)]
    pk_wire: [u8; XWING_PK_BYTES],
}

impl XWingExpandedKey {
    /// Expands a `32`-byte `X-Wing` seed once into a reusable decapsulation key.
    pub fn from_seed(sk: &[u8; XWING_SEED_BYTES]) -> Self {
        let _dit = DitGuard::enter();
        let mut expanded = Zeroizing::new([0u8; 96]);
        shake256(sk, &mut *expanded);

        let (mlkem_slice, x_slice) = expanded.split_at(64);
        let mut mlkem_seed = Zeroizing::new([0u8; 64]);
        let mut sk_x = [0u8; 32];
        mlkem_seed.copy_from_slice(mlkem_slice);
        sk_x.copy_from_slice(x_slice);

        let mlkem = MlKem768ExpandedKey::from_seed(&mlkem_seed);
        let pk_x = X25519DhKem::public_key_from_seed(&sk_x);

        let mut pk_wire = [0u8; XWING_PK_BYTES];
        let (left, right) = pk_wire.split_at_mut(MLKEM768_PK_BYTES);
        left.copy_from_slice(mlkem.public_key_bytes());
        right.copy_from_slice(&pk_x);

        Self {
            mlkem,
            sk_x,
            pk_x,
            pk_wire,
        }
    }

    /// Returns the cached `1,216`-byte `X-Wing` public key (`pk_M || pk_X`).
    #[inline]
    pub const fn public_key_bytes(&self) -> &[u8; XWING_PK_BYTES] {
        &self.pk_wire
    }

    /// Decapsulates `ct` (`1,120 B`) directly without rerunning `ML-KEM-768` or `X25519` KeyGen.
    pub fn decapsulate(
        &self,
        ct: &[u8; XWING_CT_BYTES],
    ) -> Result<[u8; XWING_SS_BYTES], CtaiError> {
        let _dit = DitGuard::enter();
        let (ct_m, ct_x_slice) = ct.split_at(MLKEM768_CT_BYTES);
        let ct_x: [u8; 32] = ct_x_slice
            .try_into()
            .map_err(|_| CtaiError::InvalidKeyLength)?;

        let mut ss_m = Zeroizing::new(self.mlkem.decapsulate(ct_m)?);
        let mut ss_x = Zeroizing::new(X25519DhKem::raw_dh(&self.sk_x, &ct_x));
        let ss = combine(&ss_m, &ss_x, &ct_x, &self.pk_x);
        ss_m.zeroize();
        ss_x.zeroize();
        Ok(ss)
    }
}

/// Exact IETF `draft-connolly-cfrg-xwing-kem-11` hybrid KEM.
pub struct XWingKem;

impl XWingKem {
    /// Deterministically derives the `1,216`-byte `X-Wing` encapsulation key from `sk` (`32 B`).
    pub fn public_key_from_seed(sk: &[u8; XWING_SEED_BYTES]) -> [u8; XWING_PK_BYTES] {
        let _dit = DitGuard::enter();
        let (mut mlkem_seed, mut sk_x, pk_m, pk_x) = expand_decapsulation_key(sk);
        mlkem_seed.zeroize();
        sk_x.zeroize();

        let mut pk = [0u8; XWING_PK_BYTES];
        let (left, right) = pk.split_at_mut(MLKEM768_PK_BYTES);
        left.copy_from_slice(&pk_m);
        right.copy_from_slice(&pk_x);
        pk
    }

    /// Deterministically encapsulates under `pk` (`1,216 B`) with `eseed` (`64 B`).
    pub fn encapsulate_deterministic(
        pk: &[u8; XWING_PK_BYTES],
        eseed: &[u8; XWING_ENCAP_RAND_BYTES],
    ) -> Result<([u8; XWING_CT_BYTES], [u8; XWING_SS_BYTES]), CtaiError> {
        let _dit = DitGuard::enter();
        let (pk_m, pk_x_slice) = pk.split_at(MLKEM768_PK_BYTES);
        let pk_x: [u8; 32] = pk_x_slice
            .try_into()
            .map_err(|_| CtaiError::InvalidKeyLength)?;

        let (eseed_m_slice, ek_x_slice) = eseed.split_at(32);
        let mut eseed_m = Zeroizing::new([0u8; 32]);
        if eseed_m_slice.len() != 32 {
            return Err(CtaiError::InvalidKeyLength);
        }
        eseed_m.copy_from_slice(eseed_m_slice);

        let (ct_m, ss_m_raw) = MlKem768Kem::encapsulate_deterministic(pk_m, &eseed_m)?;
        eseed_m.zeroize();
        let mut ss_m = Zeroizing::new(ss_m_raw);

        let mut ek_x = Zeroizing::new([0u8; 32]);
        if ek_x_slice.len() != 32 {
            return Err(CtaiError::InvalidKeyLength);
        }
        ek_x.copy_from_slice(ek_x_slice);

        let (ct_x, ss_x_raw) = X25519DhKem::raw_encapsulate_deterministic(&pk_x, &ek_x);
        ek_x.zeroize();
        let mut ss_x = Zeroizing::new(ss_x_raw);

        let ss = combine(&ss_m, &ss_x, &ct_x, &pk_x);
        ss_m.zeroize();
        ss_x.zeroize();

        let mut ct = [0u8; XWING_CT_BYTES];
        let (ct_left, ct_right) = ct.split_at_mut(MLKEM768_CT_BYTES);
        ct_left.copy_from_slice(&ct_m);
        ct_right.copy_from_slice(&ct_x);
        Ok((ct, ss))
    }

    /// Decapsulates `ct` (`1,120 B`) using `sk` (`32 B`) in constant time per `draft-connolly-cfrg-xwing-kem-11` §5.5.
    pub fn decapsulate(
        sk: &[u8; XWING_SEED_BYTES],
        ct: &[u8; XWING_CT_BYTES],
    ) -> Result<[u8; XWING_SS_BYTES], CtaiError> {
        let _dit = DitGuard::enter();
        let (mut mlkem_seed, mut sk_x, _, pk_x) = expand_decapsulation_key(sk);
        let (ct_m, ct_x_slice) = ct.split_at(MLKEM768_CT_BYTES);
        let ct_x: [u8; 32] = match ct_x_slice.try_into() {
            Ok(arr) => arr,
            Err(_) => {
                mlkem_seed.zeroize();
                sk_x.zeroize();
                return Err(CtaiError::InvalidKeyLength);
            }
        };

        let mlkem_res = MlKem768Kem::decapsulate_from_seed(&mlkem_seed, ct_m);
        mlkem_seed.zeroize();
        let mut ss_m = match mlkem_res {
            Ok(ss) => ss,
            Err(e) => {
                sk_x.zeroize();
                return Err(e);
            }
        };

        let mut ss_x = X25519DhKem::raw_dh(&sk_x, &ct_x);
        sk_x.zeroize();

        let ss = combine(&ss_m, &ss_x, &ct_x, &pk_x);
        ss_m.zeroize();
        ss_x.zeroize();
        Ok(ss)
    }
}

fn expand_decapsulation_key(
    sk: &[u8; XWING_SEED_BYTES],
) -> ([u8; 64], [u8; 32], alloc::vec::Vec<u8>, [u8; 32]) {
    let mut expanded = [0u8; 96];
    shake256(sk, &mut expanded);

    let (mlkem_slice, x_slice) = expanded.split_at(64);
    let mut mlkem_seed = [0u8; 64];
    let mut sk_x = [0u8; 32];
    mlkem_seed.copy_from_slice(mlkem_slice);
    sk_x.copy_from_slice(x_slice);
    expanded.zeroize();

    let pk_m = MlKem768Kem::public_key_from_seed(&mlkem_seed);
    let pk_x = X25519DhKem::public_key_from_seed(&sk_x);
    (mlkem_seed, sk_x, pk_m, pk_x)
}

fn combine(
    ss_m: &[u8; 32],
    ss_x: &[u8; 32],
    ct_x: &[u8; 32],
    pk_x: &[u8; 32],
) -> [u8; XWING_SS_BYTES] {
    let mut buf = [0u8; 32 + 32 + 32 + 32 + 6];
    let (a, rem) = buf.split_at_mut(32);
    a.copy_from_slice(ss_m);
    let (b, rem) = rem.split_at_mut(32);
    b.copy_from_slice(ss_x);
    let (c, rem) = rem.split_at_mut(32);
    c.copy_from_slice(ct_x);
    let (d, label) = rem.split_at_mut(32);
    d.copy_from_slice(pk_x);
    label.copy_from_slice(&XWING_LABEL);

    let out = sha3_256(&buf);
    buf.zeroize();
    out
}
