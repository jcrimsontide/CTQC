//! NIST FIPS 203 `ML-KEM-768` and `ML-KEM-1024` adapters backed by F*-verified `libcrux-ml-kem`.

use alloc::boxed::Box;
use alloc::vec::Vec;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CtaiError;
use crate::hw_guard::DitGuard;

#[inline(always)]
fn zeroize_mlkem_sk<const N: usize>(sk: libcrux_ml_kem::MlKemPrivateKey<N>) {
    let mut raw: [u8; N] = sk.into();
    raw.zeroize();
}

/// Seed length (`d || z`) in bytes for FIPS 203 ML-KEM key generation (`64 B`).
pub const MLKEM_SEED_BYTES: usize = 64;
/// Encapsulation randomness length (`m`) in bytes (`32 B`).
pub const MLKEM_ENCAP_RAND_BYTES: usize = 32;
/// Shared secret length in bytes (`32 B`).
pub const MLKEM_SS_BYTES: usize = 32;

/// `ML-KEM-768` wire sizes (FIPS 203; used by `0x0201 CTAI-Interop-XWing`).
pub const MLKEM768_PK_BYTES: usize = 1184;
/// `ML-KEM-768` ciphertext length in bytes.
pub const MLKEM768_CT_BYTES: usize = 1088;
/// `ML-KEM-768` expanded decapsulation key length in bytes (`2,400 B`).
pub const MLKEM768_SK_BYTES: usize = 2400;

/// `ML-KEM-1024` wire sizes (FIPS 203; used by `0x0101`–`0x0103`, `0x0301`, `0x0F01`).
pub const MLKEM1024_PK_BYTES: usize = 1568;
/// `ML-KEM-1024` ciphertext length in bytes.
pub const MLKEM1024_CT_BYTES: usize = 1568;
/// `ML-KEM-1024` expanded decapsulation key length in bytes (`3,168 B`).
pub const MLKEM1024_SK_BYTES: usize = 3168;

/// Pre-expanded `ML-KEM-1024` decapsulation key (`ZeroizeOnDrop`, zero per-decap KeyGen).
///
/// Deliberately omits `Clone` and `Debug` to prevent accidental secret duplication or logging.
#[derive(ZeroizeOnDrop)]
pub struct MlKem1024ExpandedKey {
    sk_bytes: Box<[u8; MLKEM1024_SK_BYTES]>,
    #[zeroize(skip)]
    pk_bytes: Vec<u8>,
}

impl MlKem1024ExpandedKey {
    /// Expands a `64`-byte FIPS 203 `(d || z)` seed once into a reusable decapsulation key.
    pub fn from_seed(seed: &[u8; MLKEM_SEED_BYTES]) -> Self {
        let _dit = DitGuard::enter();
        #[cfg(feature = "portable-scalar")]
        let kp = libcrux_ml_kem::mlkem1024::portable::generate_key_pair(*seed);
        #[cfg(not(feature = "portable-scalar"))]
        let kp = libcrux_ml_kem::mlkem1024::generate_key_pair(*seed);

        let (sk, pk) = kp.into_parts();
        let pk_bytes = pk.as_slice().to_vec();
        let mut raw: [u8; MLKEM1024_SK_BYTES] = sk.into();
        let sk_bytes = Box::new(raw);
        raw.zeroize();
        Self { sk_bytes, pk_bytes }
    }

    /// Returns the cached `1,568`-byte `ML-KEM-1024` public encapsulation key.
    #[inline]
    pub fn public_key_bytes(&self) -> &[u8] {
        &self.pk_bytes
    }

    /// Decapsulates `ct_bytes` directly from the cached key without rerunning KeyGen.
    pub fn decapsulate(&self, ct_bytes: &[u8]) -> Result<[u8; MLKEM_SS_BYTES], CtaiError> {
        let _dit = DitGuard::enter();
        let ct_arr: [u8; MLKEM1024_CT_BYTES] = ct_bytes
            .try_into()
            .map_err(|_| CtaiError::InvalidKeyLength)?;
        let ct = libcrux_ml_kem::MlKemCiphertext::from(ct_arr);
        let sk = libcrux_ml_kem::MlKemPrivateKey::from(&*self.sk_bytes);

        #[cfg(feature = "portable-scalar")]
        let ss = libcrux_ml_kem::mlkem1024::portable::decapsulate(&sk, &ct);
        #[cfg(not(feature = "portable-scalar"))]
        let ss = libcrux_ml_kem::mlkem1024::decapsulate(&sk, &ct);

        zeroize_mlkem_sk(sk);
        Ok(ss)
    }
}

/// Pre-expanded `ML-KEM-768` decapsulation key (`ZeroizeOnDrop`, zero per-decap KeyGen).
///
/// Deliberately omits `Clone` and `Debug` to prevent accidental secret duplication or logging.
#[derive(ZeroizeOnDrop)]
pub struct MlKem768ExpandedKey {
    sk_bytes: Box<[u8; MLKEM768_SK_BYTES]>,
    #[zeroize(skip)]
    pk_bytes: Vec<u8>,
}

impl MlKem768ExpandedKey {
    /// Expands a `64`-byte FIPS 203 `(d || z)` seed once into a reusable decapsulation key.
    pub fn from_seed(seed: &[u8; MLKEM_SEED_BYTES]) -> Self {
        let _dit = DitGuard::enter();
        #[cfg(feature = "portable-scalar")]
        let kp = libcrux_ml_kem::mlkem768::portable::generate_key_pair(*seed);
        #[cfg(not(feature = "portable-scalar"))]
        let kp = libcrux_ml_kem::mlkem768::generate_key_pair(*seed);

        let (sk, pk) = kp.into_parts();
        let pk_bytes = pk.as_slice().to_vec();
        let mut raw: [u8; MLKEM768_SK_BYTES] = sk.into();
        let sk_bytes = Box::new(raw);
        raw.zeroize();
        Self { sk_bytes, pk_bytes }
    }

    /// Returns the cached `1,184`-byte `ML-KEM-768` public encapsulation key.
    #[inline]
    pub fn public_key_bytes(&self) -> &[u8] {
        &self.pk_bytes
    }

    /// Decapsulates `ct_bytes` directly from the cached key without rerunning KeyGen.
    pub fn decapsulate(&self, ct_bytes: &[u8]) -> Result<[u8; MLKEM_SS_BYTES], CtaiError> {
        let _dit = DitGuard::enter();
        let ct_arr: [u8; MLKEM768_CT_BYTES] = ct_bytes
            .try_into()
            .map_err(|_| CtaiError::InvalidKeyLength)?;
        let ct = libcrux_ml_kem::MlKemCiphertext::from(ct_arr);
        let sk = libcrux_ml_kem::MlKemPrivateKey::from(&*self.sk_bytes);

        #[cfg(feature = "portable-scalar")]
        let ss = libcrux_ml_kem::mlkem768::portable::decapsulate(&sk, &ct);
        #[cfg(not(feature = "portable-scalar"))]
        let ss = libcrux_ml_kem::mlkem768::decapsulate(&sk, &ct);

        zeroize_mlkem_sk(sk);
        Ok(ss)
    }
}

/// Sealed adapter for FIPS 203 `ML-KEM-1024` (`libcrux-ml-kem`).
pub struct MlKem1024Kem;

impl MlKem1024Kem {
    /// Deterministically derives the `1,568`-byte encapsulation key from a `64`-byte `(d || z)` seed.
    pub fn public_key_from_seed(seed: &[u8; MLKEM_SEED_BYTES]) -> Vec<u8> {
        let _dit = DitGuard::enter();
        #[cfg(feature = "portable-scalar")]
        let kp = libcrux_ml_kem::mlkem1024::portable::generate_key_pair(*seed);
        #[cfg(not(feature = "portable-scalar"))]
        let kp = libcrux_ml_kem::mlkem1024::generate_key_pair(*seed);

        let (sk, pk) = kp.into_parts();
        let pk_vec = pk.as_slice().to_vec();
        zeroize_mlkem_sk(sk);
        pk_vec
    }

    /// Validates `pk` per FIPS 203 §7.2 (modulus check `< 3329`) and encapsulates deterministically.
    pub fn encapsulate_deterministic(
        pk_bytes: &[u8],
        randomness: &[u8; MLKEM_ENCAP_RAND_BYTES],
    ) -> Result<(Vec<u8>, [u8; MLKEM_SS_BYTES]), CtaiError> {
        let _dit = DitGuard::enter();
        let pk_arr: [u8; MLKEM1024_PK_BYTES] = pk_bytes
            .try_into()
            .map_err(|_| CtaiError::InvalidKeyLength)?;
        let pk = libcrux_ml_kem::MlKemPublicKey::from(pk_arr);

        #[cfg(feature = "portable-scalar")]
        let valid = libcrux_ml_kem::mlkem1024::portable::validate_public_key(&pk);
        #[cfg(not(feature = "portable-scalar"))]
        let valid = libcrux_ml_kem::mlkem1024::validate_public_key(&pk);

        if !valid {
            return Err(CtaiError::InvalidKeyLength);
        }

        #[cfg(feature = "portable-scalar")]
        let (ct, ss) = libcrux_ml_kem::mlkem1024::portable::encapsulate(&pk, *randomness);
        #[cfg(not(feature = "portable-scalar"))]
        let (ct, ss) = libcrux_ml_kem::mlkem1024::encapsulate(&pk, *randomness);

        Ok((ct.as_slice().to_vec(), ss))
    }

    /// Seed-only FIPS 203 `ML-KEM-1024` decapsulation with constant-time FO implicit rejection.
    pub fn decapsulate_from_seed(
        seed: &[u8; MLKEM_SEED_BYTES],
        ct_bytes: &[u8],
    ) -> Result<[u8; MLKEM_SS_BYTES], CtaiError> {
        let _dit = DitGuard::enter();
        let ct_arr: [u8; MLKEM1024_CT_BYTES] = ct_bytes
            .try_into()
            .map_err(|_| CtaiError::InvalidKeyLength)?;
        let ct = libcrux_ml_kem::MlKemCiphertext::from(ct_arr);

        #[cfg(feature = "portable-scalar")]
        let (sk_pair, ss) = {
            let kp = libcrux_ml_kem::mlkem1024::portable::generate_key_pair(*seed);
            let ss = libcrux_ml_kem::mlkem1024::portable::decapsulate(kp.private_key(), &ct);
            (kp, ss)
        };
        #[cfg(not(feature = "portable-scalar"))]
        let (sk_pair, ss) = {
            let kp = libcrux_ml_kem::mlkem1024::generate_key_pair(*seed);
            let ss = libcrux_ml_kem::mlkem1024::decapsulate(kp.private_key(), &ct);
            (kp, ss)
        };

        let (sk, _) = sk_pair.into_parts();
        zeroize_mlkem_sk(sk);
        Ok(ss)
    }
}

/// Sealed adapter for FIPS 203 `ML-KEM-768` (`libcrux-ml-kem`; used by `X-Wing`).
pub struct MlKem768Kem;

impl MlKem768Kem {
    /// Deterministically derives the `1,184`-byte encapsulation key from a `64`-byte `(d || z)` seed.
    pub fn public_key_from_seed(seed: &[u8; MLKEM_SEED_BYTES]) -> Vec<u8> {
        let _dit = DitGuard::enter();
        #[cfg(feature = "portable-scalar")]
        let kp = libcrux_ml_kem::mlkem768::portable::generate_key_pair(*seed);
        #[cfg(not(feature = "portable-scalar"))]
        let kp = libcrux_ml_kem::mlkem768::generate_key_pair(*seed);

        let (sk, pk) = kp.into_parts();
        let pk_vec = pk.as_slice().to_vec();
        zeroize_mlkem_sk(sk);
        pk_vec
    }

    /// Validates `pk` per FIPS 203 §7.2 and encapsulates deterministically.
    pub fn encapsulate_deterministic(
        pk_bytes: &[u8],
        randomness: &[u8; MLKEM_ENCAP_RAND_BYTES],
    ) -> Result<(Vec<u8>, [u8; MLKEM_SS_BYTES]), CtaiError> {
        let _dit = DitGuard::enter();
        let pk_arr: [u8; MLKEM768_PK_BYTES] = pk_bytes
            .try_into()
            .map_err(|_| CtaiError::InvalidKeyLength)?;
        let pk = libcrux_ml_kem::MlKemPublicKey::from(pk_arr);

        #[cfg(feature = "portable-scalar")]
        let valid = libcrux_ml_kem::mlkem768::portable::validate_public_key(&pk);
        #[cfg(not(feature = "portable-scalar"))]
        let valid = libcrux_ml_kem::mlkem768::validate_public_key(&pk);

        if !valid {
            return Err(CtaiError::InvalidKeyLength);
        }

        #[cfg(feature = "portable-scalar")]
        let (ct, ss) = libcrux_ml_kem::mlkem768::portable::encapsulate(&pk, *randomness);
        #[cfg(not(feature = "portable-scalar"))]
        let (ct, ss) = libcrux_ml_kem::mlkem768::encapsulate(&pk, *randomness);

        Ok((ct.as_slice().to_vec(), ss))
    }

    /// Seed-only FIPS 203 `ML-KEM-768` decapsulation with constant-time FO implicit rejection.
    pub fn decapsulate_from_seed(
        seed: &[u8; MLKEM_SEED_BYTES],
        ct_bytes: &[u8],
    ) -> Result<[u8; MLKEM_SS_BYTES], CtaiError> {
        let _dit = DitGuard::enter();
        let ct_arr: [u8; MLKEM768_CT_BYTES] = ct_bytes
            .try_into()
            .map_err(|_| CtaiError::InvalidKeyLength)?;
        let ct = libcrux_ml_kem::MlKemCiphertext::from(ct_arr);

        #[cfg(feature = "portable-scalar")]
        let (sk_pair, ss) = {
            let kp = libcrux_ml_kem::mlkem768::portable::generate_key_pair(*seed);
            let ss = libcrux_ml_kem::mlkem768::portable::decapsulate(kp.private_key(), &ct);
            (kp, ss)
        };
        #[cfg(not(feature = "portable-scalar"))]
        let (sk_pair, ss) = {
            let kp = libcrux_ml_kem::mlkem768::generate_key_pair(*seed);
            let ss = libcrux_ml_kem::mlkem768::decapsulate(kp.private_key(), &ct);
            (kp, ss)
        };

        let (sk, _) = sk_pair.into_parts();
        zeroize_mlkem_sk(sk);
        Ok(ss)
    }
}
