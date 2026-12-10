//! Epoch-bound, seed-only private keys (`ZeroizeOnDrop`) and validated public key containers.
//!
//! Private key types deliberately omit `Clone` and `Debug` to prevent accidental secret
//! duplication or logging leaks. Every key permanently binds `key_epoch: u32` so an
//! attacker holding a retired public key cannot forge a newer epoch (`ADR-002`).

use alloc::vec::Vec;
use core::marker::PhantomData;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CtaiError;
use crate::hash::sha3_512;
use crate::kem::kem_sizes;
use crate::sig::sig_sizes;
use crate::suite::{AlgId, RawSeedExportAccess, Suite, SuiteId};

/// Seed-only KEM private key bound to a compile-time [`Suite`] and fixed `key_epoch`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DecapsulationSeed<S: Suite> {
    root_seed: [u8; 64],
    #[zeroize(skip)]
    key_epoch: u32,
    #[zeroize(skip)]
    _suite: PhantomData<S>,
}

impl<S: Suite> DecapsulationSeed<S> {
    /// Constructs a new epoch-bound decapsulation seed from caller-supplied CSPRNG bytes.
    pub const fn from_seed(root_seed: [u8; 64], key_epoch: u32) -> Self {
        Self {
            root_seed,
            key_epoch,
            _suite: PhantomData,
        }
    }

    /// Returns the immutable key rotation epoch bound into this seed and its public key.
    #[inline]
    pub const fn key_epoch(&self) -> u32 {
        self.key_epoch
    }

    /// Exposes the raw 64-byte root seed strictly under an explicit [`RawSeedExportAccess`] token.
    #[inline]
    pub const fn export_raw_seed(&self, _access: &RawSeedExportAccess) -> &[u8; 64] {
        &self.root_seed
    }
}

/// Validated KEM public key carrying pre-computed per-component and bundle `SHA3-512` digests.
#[derive(Clone, PartialEq, Eq)]
pub struct EncapsulationKey<S: Suite> {
    wire_bytes: Vec<u8>,
    key_epoch: u32,
    component_pk_digests: Vec<[u8; 64]>,
    pk_bundle_digest: [u8; 64],
    _suite: PhantomData<S>,
}

impl<S: Suite> EncapsulationKey<S> {
    /// Creates an encapsulation key after validating canonical wire framing, component lengths, and digests.
    pub fn from_validated_parts(
        wire_bytes: Vec<u8>,
        key_epoch: u32,
        component_pk_digests: Vec<[u8; 64]>,
        pk_bundle_digest: [u8; 64],
    ) -> Result<Self, CtaiError> {
        if component_pk_digests.len() != S::KEM_ALGS.len() {
            return Err(CtaiError::InvalidKeyLength);
        }
        let mut cursor = wire_bytes.as_slice();
        parse_key_header::<S>(&mut cursor, key_epoch)?;

        for (&expected_alg, passed_dig) in S::KEM_ALGS.iter().zip(component_pk_digests.iter()) {
            let alg = AlgId::from_u16(read_u16_be(&mut cursor)?)?;
            if alg != expected_alg {
                return Err(CtaiError::MalformedHeader);
            }
            let len_u32 = read_u32_be(&mut cursor)?;
            let len = usize::try_from(len_u32).map_err(|_| CtaiError::MalformedHeader)?;
            let (expected_pk_len, _, _, _) = kem_sizes(alg)?;
            if len != expected_pk_len {
                return Err(CtaiError::InvalidKeyLength);
            }
            let pk_slice = read_exact_slice(&mut cursor, len)?;

            let mut dig_in = Vec::with_capacity(10 + 2 + 4 + 4 + pk_slice.len());
            dig_in.extend_from_slice(b"CTAI-PK-v1");
            dig_in.extend_from_slice(&alg.to_be_bytes());
            dig_in.extend_from_slice(&key_epoch.to_be_bytes());
            dig_in.extend_from_slice(&len_u32.to_be_bytes());
            dig_in.extend_from_slice(pk_slice);
            let expected_comp_dig = sha3_512(&dig_in);
            if !crate::ct_eq(&expected_comp_dig, passed_dig) {
                return Err(CtaiError::MalformedHeader);
            }
        }

        if !cursor.is_empty() {
            return Err(CtaiError::MalformedHeader);
        }

        let k = u8::try_from(component_pk_digests.len()).map_err(|_| CtaiError::MalformedHeader)?;
        let mut bundle_in = Vec::with_capacity(11 + 2 + 4 + 1 + component_pk_digests.len() * 64);
        bundle_in.extend_from_slice(b"CTAI-PKB-v1");
        bundle_in.extend_from_slice(&S::ID.to_be_bytes());
        bundle_in.extend_from_slice(&key_epoch.to_be_bytes());
        bundle_in.push(k);
        for d in &component_pk_digests {
            bundle_in.extend_from_slice(d);
        }
        let expected_bundle_dig = sha3_512(&bundle_in);
        if !crate::ct_eq(&expected_bundle_dig, &pk_bundle_digest) {
            return Err(CtaiError::MalformedHeader);
        }

        Ok(Self {
            wire_bytes,
            key_epoch,
            component_pk_digests,
            pk_bundle_digest,
            _suite: PhantomData,
        })
    }

    /// Returns the immutable key rotation epoch bound into this public key.
    #[inline]
    pub const fn key_epoch(&self) -> u32 {
        self.key_epoch
    }

    /// Returns the canonical serialized wire bytes of this composite public key.
    #[inline]
    pub fn as_wire_bytes(&self) -> &[u8] {
        &self.wire_bytes
    }

    /// Returns the per-component `SHA3-512` digests (`pk_dig_i`, length == `S::KEM_ALGS.len()`).
    #[inline]
    pub fn component_pk_digests(&self) -> &[[u8; 64]] {
        &self.component_pk_digests
    }

    /// Returns the epoch-bound composite bundle digest (`pk_bundle_dig`).
    #[inline]
    pub const fn pk_bundle_digest(&self) -> &[u8; 64] {
        &self.pk_bundle_digest
    }
}

/// Seed-only composite signature private key bound to a compile-time [`Suite`] and `key_epoch`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SigningSeed<S: Suite> {
    root_seed: [u8; 64],
    #[zeroize(skip)]
    key_epoch: u32,
    #[zeroize(skip)]
    _suite: PhantomData<S>,
}

impl<S: Suite> SigningSeed<S> {
    /// Constructs a new epoch-bound signing seed from CSPRNG bytes.
    pub const fn from_seed(root_seed: [u8; 64], key_epoch: u32) -> Self {
        Self {
            root_seed,
            key_epoch,
            _suite: PhantomData,
        }
    }

    /// Returns the immutable key rotation epoch bound into this signing key.
    #[inline]
    pub const fn key_epoch(&self) -> u32 {
        self.key_epoch
    }

    /// Exposes the raw 64-byte root seed strictly under an explicit [`RawSeedExportAccess`] token.
    #[inline]
    pub const fn export_raw_seed(&self, _access: &RawSeedExportAccess) -> &[u8; 64] {
        &self.root_seed
    }
}

/// Validated signature verifying key carrying pre-computed `sig_pk_dig`.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifyingKey<S: Suite> {
    wire_bytes: Vec<u8>,
    key_epoch: u32,
    sig_pk_digest: [u8; 64],
    _suite: PhantomData<S>,
}

impl<S: Suite> VerifyingKey<S> {
    /// Creates a validated verifying key after checking canonical wire framing, component lengths, and digest.
    pub fn from_validated_parts(
        wire_bytes: Vec<u8>,
        key_epoch: u32,
        sig_pk_digest: [u8; 64],
    ) -> Result<Self, CtaiError> {
        let mut cursor = wire_bytes.as_slice();
        parse_key_header::<S>(&mut cursor, key_epoch)?;

        for &expected_alg in S::SIG_ALGS {
            let alg = AlgId::from_u16(read_u16_be(&mut cursor)?)?;
            if alg != expected_alg {
                return Err(CtaiError::MalformedHeader);
            }
            let len_u32 = read_u32_be(&mut cursor)?;
            let len = usize::try_from(len_u32).map_err(|_| CtaiError::MalformedHeader)?;
            let (expected_vk_len, _, _) = sig_sizes(alg)?;
            if len != expected_vk_len {
                return Err(CtaiError::InvalidKeyLength);
            }
            let _vk_slice = read_exact_slice(&mut cursor, len)?;
        }

        if !cursor.is_empty() {
            return Err(CtaiError::MalformedHeader);
        }

        let mut dig_in = Vec::with_capacity(13 + wire_bytes.len());
        dig_in.extend_from_slice(b"CTAI-SIGPK-v1");
        dig_in.extend_from_slice(&wire_bytes);
        let expected_sig_dig = sha3_512(&dig_in);
        if !crate::ct_eq(&expected_sig_dig, &sig_pk_digest) {
            return Err(CtaiError::MalformedHeader);
        }

        Ok(Self {
            wire_bytes,
            key_epoch,
            sig_pk_digest,
            _suite: PhantomData,
        })
    }

    /// Returns the immutable key rotation epoch bound into this verifying key.
    #[inline]
    pub const fn key_epoch(&self) -> u32 {
        self.key_epoch
    }

    /// Returns the canonical serialized wire bytes.
    #[inline]
    pub fn as_wire_bytes(&self) -> &[u8] {
        &self.wire_bytes
    }

    /// Returns the `SHA3-512` public-key bundle digest (`sig_pk_dig`).
    #[inline]
    pub const fn sig_pk_digest(&self) -> &[u8; 64] {
        &self.sig_pk_digest
    }
}

fn parse_key_header<S: Suite>(cursor: &mut &[u8], expected_epoch: u32) -> Result<(), CtaiError> {
    let raw_suite = read_u16_be(cursor)?;
    if SuiteId::from_u16(raw_suite)? != S::ID {
        return Err(CtaiError::PolicyViolation);
    }
    let wire_epoch = read_u32_be(cursor)?;
    if wire_epoch != expected_epoch {
        return Err(CtaiError::MalformedHeader);
    }
    Ok(())
}

fn read_u16_be(cursor: &mut &[u8]) -> Result<u16, CtaiError> {
    let slice = read_exact_slice(cursor, 2)?;
    let arr: [u8; 2] = slice.try_into().map_err(|_| CtaiError::MalformedHeader)?;
    Ok(u16::from_be_bytes(arr))
}

fn read_u32_be(cursor: &mut &[u8]) -> Result<u32, CtaiError> {
    let slice = read_exact_slice(cursor, 4)?;
    let arr: [u8; 4] = slice.try_into().map_err(|_| CtaiError::MalformedHeader)?;
    Ok(u32::from_be_bytes(arr))
}

fn read_exact_slice<'a>(cursor: &mut &'a [u8], len: usize) -> Result<&'a [u8], CtaiError> {
    if cursor.len() < len {
        return Err(CtaiError::MalformedHeader);
    }
    let (head, tail) = cursor.split_at(len);
    *cursor = tail;
    Ok(head)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::sha3_512;
    use crate::suite::{AlgId, CtaiInteropXWing, CtaiSovereignMaxHqc, Suite};
    use alloc::vec;

    fn build_test_ek_parts<S: Suite>(
        epoch: u32,
        comps: &[(AlgId, Vec<u8>)],
    ) -> (Vec<u8>, Vec<[u8; 64]>, [u8; 64]) {
        let mut wire = Vec::new();
        wire.extend_from_slice(&S::ID.to_be_bytes());
        wire.extend_from_slice(&epoch.to_be_bytes());

        let mut comp_digests = Vec::with_capacity(comps.len());
        for (alg, pk) in comps {
            wire.extend_from_slice(&alg.to_be_bytes());
            wire.extend_from_slice(&(pk.len() as u32).to_be_bytes());
            wire.extend_from_slice(pk);

            let mut dig_in = Vec::with_capacity(20 + pk.len());
            dig_in.extend_from_slice(b"CTAI-PK-v1");
            dig_in.extend_from_slice(&alg.to_be_bytes());
            dig_in.extend_from_slice(&epoch.to_be_bytes());
            dig_in.extend_from_slice(&(pk.len() as u32).to_be_bytes());
            dig_in.extend_from_slice(pk);
            comp_digests.push(sha3_512(&dig_in));
        }

        let mut bundle_in = Vec::with_capacity(18 + comp_digests.len() * 64);
        bundle_in.extend_from_slice(b"CTAI-PKB-v1");
        bundle_in.extend_from_slice(&S::ID.to_be_bytes());
        bundle_in.extend_from_slice(&epoch.to_be_bytes());
        bundle_in.push(comp_digests.len() as u8);
        for d in &comp_digests {
            bundle_in.extend_from_slice(d);
        }
        (wire, comp_digests, sha3_512(&bundle_in))
    }

    fn build_test_vk_parts<S: Suite>(
        epoch: u32,
        comps: &[(AlgId, Vec<u8>)],
    ) -> (Vec<u8>, [u8; 64]) {
        let mut wire = Vec::new();
        wire.extend_from_slice(&S::ID.to_be_bytes());
        wire.extend_from_slice(&epoch.to_be_bytes());
        for (alg, vk) in comps {
            wire.extend_from_slice(&alg.to_be_bytes());
            wire.extend_from_slice(&(vk.len() as u32).to_be_bytes());
            wire.extend_from_slice(vk);
        }
        let mut dig_in = Vec::with_capacity(13 + wire.len());
        dig_in.extend_from_slice(b"CTAI-SIGPK-v1");
        dig_in.extend_from_slice(&wire);
        (wire, sha3_512(&dig_in))
    }

    #[test]
    fn encapsulation_key_rejects_mismatched_component_digest_count() {
        let bad = EncapsulationKey::<CtaiSovereignMaxHqc>::from_validated_parts(
            vec![1, 2, 3],
            1,
            vec![[0u8; 64]; 2], // suite requires 3 KEM components
            [0u8; 64],
        );
        assert!(matches!(bad, Err(CtaiError::InvalidKeyLength)));
    }

    #[test]
    fn encapsulation_key_rejects_short_x25519_component_length() {
        let comps = vec![
            (AlgId::X25519, vec![0x11u8; 31]),
            (AlgId::MlKem768, vec![0x22u8; 1184]),
        ];
        let (wire, comp_digests, bundle_dig) = build_test_ek_parts::<CtaiInteropXWing>(1, &comps);
        let bad = EncapsulationKey::<CtaiInteropXWing>::from_validated_parts(
            wire,
            1,
            comp_digests,
            bundle_dig,
        );
        assert!(matches!(bad, Err(CtaiError::InvalidKeyLength)));
    }

    #[test]
    fn encapsulation_key_rejects_trailing_bytes_and_digest_or_epoch_mismatch() {
        let comps = vec![
            (AlgId::X25519, vec![0x11u8; 32]),
            (AlgId::MlKem768, vec![0x22u8; 1184]),
        ];
        let (wire, comp_digests, bundle_dig) = build_test_ek_parts::<CtaiInteropXWing>(5, &comps);

        // Valid baseline passes
        assert!(
            EncapsulationKey::<CtaiInteropXWing>::from_validated_parts(
                wire.clone(),
                5,
                comp_digests.clone(),
                bundle_dig,
            )
            .is_ok()
        );

        // Trailing byte fails closed
        let mut with_trailer = wire.clone();
        with_trailer.push(0x00);
        assert!(matches!(
            EncapsulationKey::<CtaiInteropXWing>::from_validated_parts(
                with_trailer,
                5,
                comp_digests.clone(),
                bundle_dig,
            ),
            Err(CtaiError::MalformedHeader)
        ));

        // Mismatched pk_bundle_digest fails closed
        let mut bad_bundle = bundle_dig;
        if let Some(b) = bad_bundle.first_mut() {
            *b ^= 0x01;
        }
        assert!(matches!(
            EncapsulationKey::<CtaiInteropXWing>::from_validated_parts(
                wire.clone(),
                5,
                comp_digests.clone(),
                bad_bundle,
            ),
            Err(CtaiError::MalformedHeader)
        ));

        // Mismatched component digest fails closed
        let mut bad_comps = comp_digests.clone();
        if let Some(first) = bad_comps.first_mut()
            && let Some(b) = first.first_mut()
        {
            *b ^= 0x01;
        }
        assert!(matches!(
            EncapsulationKey::<CtaiInteropXWing>::from_validated_parts(
                wire.clone(),
                5,
                bad_comps,
                bundle_dig,
            ),
            Err(CtaiError::MalformedHeader)
        ));

        // Epoch mismatch between wire and argument fails closed
        assert!(matches!(
            EncapsulationKey::<CtaiInteropXWing>::from_validated_parts(
                wire,
                6,
                comp_digests,
                bundle_dig,
            ),
            Err(CtaiError::MalformedHeader)
        ));
    }

    #[test]
    fn verifying_key_validates_component_lengths_trailing_bytes_and_digest() {
        let valid_comps = vec![
            (AlgId::MlDsa65, vec![0x33u8; 1952]),
            (AlgId::Ed25519, vec![0x44u8; 32]),
        ];
        let (wire, sig_pk_dig) = build_test_vk_parts::<CtaiInteropXWing>(3, &valid_comps);
        assert!(
            VerifyingKey::<CtaiInteropXWing>::from_validated_parts(wire.clone(), 3, sig_pk_dig,)
                .is_ok()
        );

        // Bad component length (31-byte Ed25519) -> InvalidKeyLength
        let short_comps = vec![
            (AlgId::MlDsa65, vec![0x33u8; 1952]),
            (AlgId::Ed25519, vec![0x44u8; 31]),
        ];
        let (short_wire, short_dig) = build_test_vk_parts::<CtaiInteropXWing>(3, &short_comps);
        assert!(matches!(
            VerifyingKey::<CtaiInteropXWing>::from_validated_parts(short_wire, 3, short_dig),
            Err(CtaiError::InvalidKeyLength)
        ));

        // Trailing bytes -> MalformedHeader (even if digest covers trailing byte)
        let mut trailing_wire = wire.clone();
        trailing_wire.push(0xAA);
        let mut dig_in = Vec::with_capacity(13 + trailing_wire.len());
        dig_in.extend_from_slice(b"CTAI-SIGPK-v1");
        dig_in.extend_from_slice(&trailing_wire);
        let trailing_dig = sha3_512(&dig_in);
        assert!(matches!(
            VerifyingKey::<CtaiInteropXWing>::from_validated_parts(trailing_wire, 3, trailing_dig,),
            Err(CtaiError::MalformedHeader)
        ));

        // Mismatched sig_pk_digest -> MalformedHeader
        let mut bad_dig = sig_pk_dig;
        if let Some(b) = bad_dig.first_mut() {
            *b ^= 0x01;
        }
        assert!(matches!(
            VerifyingKey::<CtaiInteropXWing>::from_validated_parts(wire.clone(), 3, bad_dig),
            Err(CtaiError::MalformedHeader)
        ));

        // Mismatched epoch -> MalformedHeader
        assert!(matches!(
            VerifyingKey::<CtaiInteropXWing>::from_validated_parts(wire, 4, sig_pk_dig),
            Err(CtaiError::MalformedHeader)
        ));

        // Cross-suite wire bytes rejected with PolicyViolation
        let hqc_ek_comps = vec![
            (AlgId::X448, vec![0x11u8; 56]),
            (AlgId::MlKem1024, vec![0x22u8; 1568]),
            (AlgId::Hqc256, vec![0x33u8; 7237]),
        ];
        let (hqc_wire, _, hqc_bundle) =
            build_test_ek_parts::<CtaiSovereignMaxHqc>(1, &hqc_ek_comps);
        assert!(matches!(
            EncapsulationKey::<CtaiInteropXWing>::from_validated_parts(
                hqc_wire,
                1,
                vec![[0u8; 64]; 2],
                hqc_bundle,
            ),
            Err(CtaiError::PolicyViolation)
        ));

        // Swapped AlgId order rejected with MalformedHeader
        let swapped_ek_comps = vec![
            (AlgId::MlKem768, vec![0x22u8; 1184]),
            (AlgId::X25519, vec![0x11u8; 32]),
        ];
        let (swapped_wire, swapped_digs, swapped_bundle) =
            build_test_ek_parts::<CtaiInteropXWing>(1, &swapped_ek_comps);
        assert!(matches!(
            EncapsulationKey::<CtaiInteropXWing>::from_validated_parts(
                swapped_wire,
                1,
                swapped_digs,
                swapped_bundle,
            ),
            Err(CtaiError::MalformedHeader)
        ));

        // Truncated wire bytes rejected with MalformedHeader
        assert!(matches!(
            VerifyingKey::<CtaiInteropXWing>::from_validated_parts(vec![0x02, 0x01], 1, [0u8; 64]),
            Err(CtaiError::MalformedHeader)
        ));
    }

    #[test]
    fn decapsulation_seed_zeroizes_and_preserves_epoch() {
        let token = RawSeedExportAccess::acknowledge_cleartext_secret_export();
        let mut seed = DecapsulationSeed::<CtaiSovereignMaxHqc>::from_seed([0xA5u8; 64], 42);
        assert_eq!(seed.key_epoch(), 42);
        seed.zeroize();
        assert_eq!(seed.export_raw_seed(&token), &[0u8; 64]);
        assert_eq!(seed.key_epoch(), 42);
    }

    #[test]
    fn raw_seed_export_requires_capability_token_for_kem_and_sig_seeds() {
        let token = crate::suite::RawSeedExportAccess::acknowledge_cleartext_secret_export();
        let mut kem_seed = DecapsulationSeed::<CtaiSovereignMaxHqc>::from_seed([0x5Au8; 64], 9);
        assert_eq!(kem_seed.export_raw_seed(&token), &[0x5Au8; 64]);
        kem_seed.zeroize();
        assert_eq!(kem_seed.export_raw_seed(&token), &[0u8; 64]);

        let mut sig_seed = SigningSeed::<CtaiInteropXWing>::from_seed([0xA5u8; 64], 11);
        assert_eq!(sig_seed.export_raw_seed(&token), &[0xA5u8; 64]);
        sig_seed.zeroize();
        assert_eq!(sig_seed.export_raw_seed(&token), &[0u8; 64]);
    }
}
