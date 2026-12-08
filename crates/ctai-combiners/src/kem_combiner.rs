//! Two-Stage `CTAI-KEM-COMB-v1` Hybrid KEM Combiner & Domain-Separated Subkey Derivation
//! (`SPEC.md` §2.2, `ADR-002`).
//!
//! - **Stage 1 (GHP18 Split-Key IND-CCA2 Extraction):** For each component `i`,
//!   `t_i = KMAC256(K = ss_i, X = u16be(alg_i) || transcript, L = 512, S = "CTAI-KEM-SPLIT-v1")`
//!   and `S_xor = XOR_i(t_i)`.
//! - **Stage 2 (QROM Collision-Resistant Outer Binding):**
//!   `SS_master = SHAKE256("CTAI-KEM-BIND-v1" || S_xor || transcript, 64 B)`.

use alloc::vec;
use alloc::vec::Vec;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use ctai_primitives::drbg::CtaiRng;
use ctai_primitives::hash::{Kmac256Hasher, Shake256Hasher, hkdf_sha512, sha3_512, sha512};
use ctai_primitives::kem::dh_kem::{X448DhKem, X25519DhKem};
use ctai_primitives::kem::frodokem::{
    FRODO1344_MU_BYTES, FRODO1344_SALT_BYTES, FRODO1344_SEED_BYTES, FrodoKem1344Shake,
};
use ctai_primitives::kem::hqc256::{
    HQC256_MSG_BYTES, HQC256_SALT_BYTES, HQC256_SEED_BYTES, Hqc256Kem,
};
use ctai_primitives::kem::kem_sizes;
use ctai_primitives::kem::ml_kem::{
    MLKEM_ENCAP_RAND_BYTES, MLKEM_SEED_BYTES, MlKem768Kem, MlKem1024Kem,
};
use ctai_primitives::{
    AlgId, Cnsa2Strict, CtaiError, CtaiInteropXWing, CtaiSovereignBalanced, CtaiSovereignMaxFrodo,
    CtaiSovereignMaxHqc, DecapsulationSeed, DitGuard, EncapsulationKey, Suite, SuiteId,
};

use crate::xwing::{
    XWING_CT_BYTES, XWING_ENCAP_RAND_BYTES, XWING_PK_BYTES, XWING_SEED_BYTES, XWingKem,
};

const SEED_EXP_DOMAIN: &[u8] = b"CTAI-SEED-EXP-v1";
const KEM_SPLIT_DOMAIN: &[u8] = b"CTAI-KEM-SPLIT-v1";
const KEM_BIND_DOMAIN: &[u8] = b"CTAI-KEM-BIND-v1";
const SUBKEY_DOMAIN: &[u8] = b"CTAI-SUBKEY-v1";
const DEKWRAP_DOMAIN: &[u8] = b"CTAI-DEKWRAP-v1";

/// Master combined shared secret (`64 B` for CTAI hybrid suites; `32 B` for `CNSA-2.0-Strict`).
///
/// Deliberately omits `Clone` and `Debug` and zeroizes unconditionally on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SharedSecretMaster {
    bytes: Vec<u8>,
}

impl SharedSecretMaster {
    /// Returns the raw master shared secret bytes (`64 B` hybrid or `32 B` CNSA 2.0).
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

mod sealed {
    pub trait Sealed {}
}

/// Sealed suite-level KEM combiner dispatch implemented for all frozen v0.1 suites.
pub trait HybridKemSuite: Suite + sealed::Sealed {}

impl sealed::Sealed for CtaiSovereignMaxHqc {}
impl HybridKemSuite for CtaiSovereignMaxHqc {}

impl sealed::Sealed for CtaiSovereignMaxFrodo {}
impl HybridKemSuite for CtaiSovereignMaxFrodo {}

impl sealed::Sealed for CtaiSovereignBalanced {}
impl HybridKemSuite for CtaiSovereignBalanced {}

impl sealed::Sealed for CtaiInteropXWing {}
impl HybridKemSuite for CtaiInteropXWing {}

impl sealed::Sealed for Cnsa2Strict {}
impl HybridKemSuite for Cnsa2Strict {}

/// Derives the canonical epoch-bound [`EncapsulationKey<S>`] from [`DecapsulationSeed<S>`].
pub fn keygen_from_seed<S: HybridKemSuite>(
    seed: &DecapsulationSeed<S>,
) -> Result<EncapsulationKey<S>, CtaiError> {
    let _dit = DitGuard::enter();
    let epoch = seed.key_epoch();
    let mut comp_pks: Vec<(AlgId, Vec<u8>)> = Vec::with_capacity(S::KEM_ALGS.len());

    match S::ID {
        SuiteId::CtaiInteropXWing => {
            let mut xwing_sk = Zeroizing::new([0u8; XWING_SEED_BYTES]);
            expand_seed(
                seed.as_seed_bytes(),
                S::ID,
                epoch,
                AlgId::MlKem768,
                0x00,
                &mut *xwing_sk,
            )?;
            let xwing_pk = XWingKem::public_key_from_seed(&xwing_sk);
            xwing_sk.zeroize();
            let (pk_m, pk_x) = xwing_pk.split_at(1184);
            // Canonical Suite::KEM_ALGS order for 0x0201 is [X25519, MlKem768]
            comp_pks.push((AlgId::X25519, pk_x.to_vec()));
            comp_pks.push((AlgId::MlKem768, pk_m.to_vec()));
        }
        SuiteId::Cnsa2Strict => {
            let pk = MlKem1024Kem::public_key_from_seed(seed.as_seed_bytes());
            comp_pks.push((AlgId::MlKem1024, pk));
        }
        _ => {
            for &alg in S::KEM_ALGS {
                let pk = derive_component_pk(seed.as_seed_bytes(), S::ID, epoch, alg)?;
                comp_pks.push((alg, pk));
            }
        }
    }

    build_encapsulation_key::<S>(epoch, &comp_pks)
}

/// Strictly parses a canonical wire-encoded composite [`EncapsulationKey<S>`] with zero trailing bytes.
pub fn parse_encapsulation_key<S: HybridKemSuite>(
    wire: &[u8],
) -> Result<EncapsulationKey<S>, CtaiError> {
    let mut cursor = wire;
    let raw_suite = read_u16_be(&mut cursor)?;
    if SuiteId::from_u16(raw_suite)? != S::ID {
        return Err(CtaiError::PolicyViolation);
    }
    let epoch = read_u32_be(&mut cursor)?;

    let mut comp_pks: Vec<(AlgId, Vec<u8>)> = Vec::with_capacity(S::KEM_ALGS.len());
    for &expected_alg in S::KEM_ALGS {
        let raw_alg = read_u16_be(&mut cursor)?;
        let alg = AlgId::from_u16(raw_alg)?;
        if alg != expected_alg {
            return Err(CtaiError::MalformedHeader);
        }
        let len =
            usize::try_from(read_u32_be(&mut cursor)?).map_err(|_| CtaiError::MalformedHeader)?;
        let (expected_pk_len, _, _, _) = kem_sizes(alg)?;
        if len != expected_pk_len {
            return Err(CtaiError::InvalidKeyLength);
        }
        let pk_slice = read_exact_slice(&mut cursor, len)?;
        comp_pks.push((alg, pk_slice.to_vec()));
    }

    if !cursor.is_empty() {
        return Err(CtaiError::MalformedHeader);
    }

    build_encapsulation_key::<S>(epoch, &comp_pks)
}

/// Encapsulates to `ek` using caller CSPRNG `rng`, returning `(composite_ct_wire, SS_master)`.
pub fn encapsulate<S: HybridKemSuite, R: CtaiRng>(
    ek: &EncapsulationKey<S>,
    rng: &mut R,
) -> Result<(Vec<u8>, SharedSecretMaster), CtaiError> {
    let _dit = DitGuard::enter();
    let comp_pks = split_ek_components::<S>(ek.as_wire_bytes())?;
    let epoch = ek.key_epoch();

    match S::ID {
        SuiteId::CtaiInteropXWing => {
            // Reconstruct canonical X-Wing pk = pk_M[1184] || pk_X[32]
            let pk_x = comp_pks.first().ok_or(CtaiError::InvalidKeyLength)?;
            let pk_m = comp_pks.get(1).ok_or(CtaiError::InvalidKeyLength)?;
            if pk_m.len() != 1184 || pk_x.len() != 32 {
                return Err(CtaiError::InvalidKeyLength);
            }
            let mut xwing_pk = [0u8; XWING_PK_BYTES];
            let (left, right) = xwing_pk.split_at_mut(1184);
            left.copy_from_slice(pk_m);
            right.copy_from_slice(pk_x);

            let mut eseed = Zeroizing::new([0u8; XWING_ENCAP_RAND_BYTES]);
            rng.fill_bytes(&mut *eseed)?;
            let (xwing_ct, ss_xwing_raw) = XWingKem::encapsulate_deterministic(&xwing_pk, &eseed)?;
            eseed.zeroize();
            let mut ss_xwing = Zeroizing::new(ss_xwing_raw);

            let (ct_m, ct_x) = xwing_ct.split_at(1088);
            let comp_cts = [(AlgId::X25519, ct_x), (AlgId::MlKem768, ct_m)];
            let ct_wire = serialize_composite_ct(S::ID, &comp_cts);

            let transcript = build_transcript(S::ID, epoch, &comp_cts, ek.component_pk_digests())?;
            let ss_master = bind_xwing_ss(&ss_xwing, &transcript);
            ss_xwing.zeroize();
            Ok((ct_wire, ss_master))
        }
        SuiteId::Cnsa2Strict => {
            let pk_m = comp_pks.first().ok_or(CtaiError::InvalidKeyLength)?;
            let mut rand = Zeroizing::new([0u8; MLKEM_ENCAP_RAND_BYTES]);
            rng.fill_bytes(&mut *rand)?;
            let (ct_m, ss_m_raw) = MlKem1024Kem::encapsulate_deterministic(pk_m, &rand)?;
            rand.zeroize();
            let ss_m = Zeroizing::new(ss_m_raw);

            let comp_cts = [(AlgId::MlKem1024, ct_m.as_slice())];
            let ct_wire = serialize_composite_ct(S::ID, &comp_cts);
            Ok((
                ct_wire,
                SharedSecretMaster {
                    bytes: ss_m.to_vec(),
                },
            ))
        }
        _ => {
            let mut cts_owned: Vec<(AlgId, Vec<u8>)> = Vec::with_capacity(S::KEM_ALGS.len());
            let mut secrets: Vec<(AlgId, Zeroizing<Vec<u8>>)> =
                Vec::with_capacity(S::KEM_ALGS.len());

            for (&alg, pk_bytes) in S::KEM_ALGS.iter().zip(comp_pks.iter()) {
                let (ct, ss) = encapsulate_component(alg, pk_bytes, rng)?;
                cts_owned.push((alg, ct));
                secrets.push((alg, Zeroizing::new(ss)));
            }

            let ct_refs: Vec<(AlgId, &[u8])> =
                cts_owned.iter().map(|(a, v)| (*a, v.as_slice())).collect();
            let ct_wire = serialize_composite_ct(S::ID, &ct_refs);
            let transcript = build_transcript(S::ID, epoch, &ct_refs, ek.component_pk_digests())?;
            let ss_master = combine_two_stage(&secrets, &transcript)?;

            for (_, s) in secrets.iter_mut() {
                s.zeroize();
            }
            Ok((ct_wire, ss_master))
        }
    }
}

/// Decapsulates `ct_wire` unconditionally across all components using `seed` and `ek`.
///
/// Rejects epoch mismatches (`seed.key_epoch() != ek.key_epoch()`) with [`CtaiError::KeyEpochExpired`].
pub fn decapsulate<S: HybridKemSuite>(
    seed: &DecapsulationSeed<S>,
    ek: &EncapsulationKey<S>,
    ct_wire: &[u8],
) -> Result<SharedSecretMaster, CtaiError> {
    let _dit = DitGuard::enter();
    if seed.key_epoch() != ek.key_epoch() {
        return Err(CtaiError::KeyEpochExpired);
    }
    let epoch = seed.key_epoch();
    let comp_cts = parse_composite_ct::<S>(ct_wire)?;

    match S::ID {
        SuiteId::CtaiInteropXWing => {
            let mut xwing_sk = Zeroizing::new([0u8; XWING_SEED_BYTES]);
            expand_seed(
                seed.as_seed_bytes(),
                S::ID,
                epoch,
                AlgId::MlKem768,
                0x00,
                &mut *xwing_sk,
            )?;
            let ct_x = comp_cts.first().ok_or(CtaiError::InvalidKeyLength)?;
            let ct_m = comp_cts.get(1).ok_or(CtaiError::InvalidKeyLength)?;
            if ct_m.len() != 1088 || ct_x.len() != 32 {
                return Err(CtaiError::InvalidKeyLength);
            }
            let mut xwing_ct = [0u8; XWING_CT_BYTES];
            let (left, right) = xwing_ct.split_at_mut(1088);
            left.copy_from_slice(ct_m);
            right.copy_from_slice(ct_x);

            let ss_xwing_raw = XWingKem::decapsulate(&xwing_sk, &xwing_ct)?;
            xwing_sk.zeroize();
            let mut ss_xwing = Zeroizing::new(ss_xwing_raw);

            let ct_refs = [(AlgId::X25519, *ct_x), (AlgId::MlKem768, *ct_m)];
            let transcript = build_transcript(S::ID, epoch, &ct_refs, ek.component_pk_digests())?;
            let ss_master = bind_xwing_ss(&ss_xwing, &transcript);
            ss_xwing.zeroize();
            Ok(ss_master)
        }
        SuiteId::Cnsa2Strict => {
            let ct_m = comp_cts.first().ok_or(CtaiError::InvalidKeyLength)?;
            let ss_m = Zeroizing::new(MlKem1024Kem::decapsulate_from_seed(
                seed.as_seed_bytes(),
                ct_m,
            )?);
            Ok(SharedSecretMaster {
                bytes: ss_m.to_vec(),
            })
        }
        _ => {
            let mut reject_seed = Zeroizing::new([0u8; 32]);
            expand_reject_seed(seed.as_seed_bytes(), S::ID, epoch, &mut reject_seed)?;

            let mut secrets: Vec<(AlgId, Zeroizing<Vec<u8>>)> =
                Vec::with_capacity(S::KEM_ALGS.len());
            let mut ct_refs: Vec<(AlgId, &[u8])> = Vec::with_capacity(S::KEM_ALGS.len());

            for (&alg, &ct_bytes) in S::KEM_ALGS.iter().zip(comp_cts.iter()) {
                let ss = decapsulate_component(
                    seed.as_seed_bytes(),
                    &reject_seed,
                    S::ID,
                    epoch,
                    alg,
                    ct_bytes,
                )?;
                secrets.push((alg, Zeroizing::new(ss)));
                ct_refs.push((alg, ct_bytes));
            }
            reject_seed.zeroize();

            let transcript = build_transcript(S::ID, epoch, &ct_refs, ek.component_pk_digests())?;
            let ss_master = combine_two_stage(&secrets, &transcript)?;

            for (_, s) in secrets.iter_mut() {
                s.zeroize();
            }
            Ok(ss_master)
        }
    }
}

/// Derives the `32`-byte root AEAD key `K_root` for `0x01`/`0x04` CTAI hybrid envelopes (`SPEC.md` §2.2).
pub fn derive_envelope_root_key<S: Suite>(
    ss: &SharedSecretMaster,
    envelope_type: u8,
    ek: &EncapsulationKey<S>,
) -> Result<[u8; 32], CtaiError> {
    let mut kmac = Kmac256Hasher::new(ss.as_bytes(), SUBKEY_DOMAIN)?;
    kmac.update(&S::ID.to_be_bytes());
    kmac.update(&[envelope_type]);
    kmac.update(ek.pk_bundle_digest());
    kmac.update(&ek.key_epoch().to_be_bytes());
    let mut out = [0u8; 32];
    kmac.finalize(&mut out);
    Ok(out)
}

/// Derives per-recipient `32`-byte DEK-wrap key `KEK_r` for `0x02 MultiRecip` (`SPEC.md` §2.2).
///
/// Strictly uses `header_dig = SHA3-512(bytes[0..header_end])` computed BEFORE recipient slots
/// to guarantee zero circular dependency with `A_canon`.
pub fn derive_multirecip_kek<S: Suite>(
    ss: &SharedSecretMaster,
    header_dig: &[u8; 64],
    ek: &EncapsulationKey<S>,
    aead_nonce: &[u8],
) -> Result<[u8; 32], CtaiError> {
    let mut kmac = Kmac256Hasher::new(ss.as_bytes(), DEKWRAP_DOMAIN)?;
    kmac.update(&S::ID.to_be_bytes());
    kmac.update(header_dig);
    kmac.update(ek.pk_bundle_digest());
    kmac.update(aead_nonce);
    let mut out = [0u8; 32];
    kmac.finalize(&mut out);
    Ok(out)
}

/// Derives `(K_enc [32 B], base_iv [12 B])` for `0x0301 CNSA-2.0-Strict` via ciphertext-salted
/// `HKDF-SHA-512` key derivation (`SPEC.md` §2.2).
pub fn derive_cnsa2_keys(
    ss: &SharedSecretMaster,
    envelope_type: u8,
    ek: &EncapsulationKey<Cnsa2Strict>,
    kem_ct_bytes: &[u8],
) -> Result<([u8; 32], [u8; 12]), CtaiError> {
    derive_cnsa2_keys_raw(
        ss,
        envelope_type,
        ek.key_epoch(),
        ek.as_wire_bytes(),
        kem_ct_bytes,
    )
}

/// Wire-level helper deriving `(K_enc [32 B], base_iv [12 B])` for `0x0301` via
/// ciphertext-salted `HKDF-SHA-512` key derivation (`salt = SHA-512(kem_ct_bytes)`).
pub fn derive_cnsa2_keys_raw(
    ss: &SharedSecretMaster,
    envelope_type: u8,
    key_epoch: u32,
    ek_wire_bytes: &[u8],
    kem_ct_bytes: &[u8],
) -> Result<([u8; 32], [u8; 12]), CtaiError> {
    let ek_hash = sha512(ek_wire_bytes);
    let mut info = Vec::with_capacity(13 + 2 + 1 + 4 + 64);
    info.extend_from_slice(b"CTAI-CNSA2-v1");
    info.extend_from_slice(&SuiteId::Cnsa2Strict.to_be_bytes());
    info.push(envelope_type);
    info.extend_from_slice(&key_epoch.to_be_bytes());
    info.extend_from_slice(&ek_hash);

    let salt = sha512(kem_ct_bytes);
    let mut okm = Zeroizing::new([0u8; 44]);
    hkdf_sha512(Some(&salt), ss.as_bytes(), &info, &mut *okm)?;

    let (k_slice, iv_slice) = okm.split_at(32);
    let mut k_enc = [0u8; 32];
    let mut base_iv = [0u8; 12];
    k_enc.copy_from_slice(k_slice);
    base_iv.copy_from_slice(iv_slice);
    okm.zeroize();
    Ok((k_enc, base_iv))
}

fn expand_seed(
    root_seed: &[u8; 64],
    suite_id: SuiteId,
    key_epoch: u32,
    alg: AlgId,
    role: u8,
    out: &mut [u8],
) -> Result<(), CtaiError> {
    let mut kmac = Kmac256Hasher::new(root_seed, SEED_EXP_DOMAIN)?;
    kmac.update(&suite_id.to_be_bytes());
    kmac.update(&key_epoch.to_be_bytes());
    kmac.update(&alg.to_be_bytes());
    kmac.update(&[role]);
    kmac.finalize(out);
    Ok(())
}

fn expand_reject_seed(
    root_seed: &[u8; 64],
    suite_id: SuiteId,
    key_epoch: u32,
    out: &mut [u8; 32],
) -> Result<(), CtaiError> {
    let mut kmac = Kmac256Hasher::new(root_seed, SEED_EXP_DOMAIN)?;
    kmac.update(&suite_id.to_be_bytes());
    kmac.update(&key_epoch.to_be_bytes());
    kmac.update(&0u16.to_be_bytes());
    kmac.update(&[0xFFu8]);
    kmac.finalize(out);
    Ok(())
}

fn derive_component_pk(
    root_seed: &[u8; 64],
    suite_id: SuiteId,
    epoch: u32,
    alg: AlgId,
) -> Result<Vec<u8>, CtaiError> {
    match alg {
        AlgId::X25519 => {
            let mut s = Zeroizing::new([0u8; 32]);
            expand_seed(root_seed, suite_id, epoch, alg, 0x00, &mut *s)?;
            let pk = X25519DhKem::public_key_from_seed(&s);
            s.zeroize();
            Ok(pk.to_vec())
        }
        AlgId::X448 => {
            let mut s = Zeroizing::new([0u8; 56]);
            expand_seed(root_seed, suite_id, epoch, alg, 0x00, &mut *s)?;
            let pk = X448DhKem::public_key_from_seed(&s);
            s.zeroize();
            Ok(pk.to_vec())
        }
        AlgId::MlKem768 => {
            let mut s = Zeroizing::new([0u8; MLKEM_SEED_BYTES]);
            expand_seed(root_seed, suite_id, epoch, alg, 0x00, &mut *s)?;
            let pk = MlKem768Kem::public_key_from_seed(&s);
            s.zeroize();
            Ok(pk)
        }
        AlgId::MlKem1024 => {
            let mut s = Zeroizing::new([0u8; MLKEM_SEED_BYTES]);
            expand_seed(root_seed, suite_id, epoch, alg, 0x00, &mut *s)?;
            let pk = MlKem1024Kem::public_key_from_seed(&s);
            s.zeroize();
            Ok(pk)
        }
        AlgId::Hqc256 => {
            let mut s = Zeroizing::new([0u8; HQC256_SEED_BYTES]);
            expand_seed(root_seed, suite_id, epoch, alg, 0x00, &mut *s)?;
            let pk = Hqc256Kem::public_key_from_seed(&s);
            s.zeroize();
            Ok(pk)
        }
        AlgId::FrodoKem1344Shake => {
            let mut s = Zeroizing::new([0u8; FRODO1344_SEED_BYTES]);
            expand_seed(root_seed, suite_id, epoch, alg, 0x00, &mut *s)?;
            let pk = FrodoKem1344Shake::public_key_from_seed(&s);
            s.zeroize();
            Ok(pk)
        }
        _ => Err(CtaiError::MalformedHeader),
    }
}

fn encapsulate_component<R: CtaiRng>(
    alg: AlgId,
    pk_bytes: &[u8],
    rng: &mut R,
) -> Result<(Vec<u8>, Vec<u8>), CtaiError> {
    match alg {
        AlgId::X25519 => {
            let pk: [u8; 32] = pk_bytes
                .try_into()
                .map_err(|_| CtaiError::InvalidKeyLength)?;
            let mut eph = Zeroizing::new([0u8; 32]);
            rng.fill_bytes(&mut *eph)?;
            let (ct, ss) = X25519DhKem::encapsulate_deterministic(&pk, &eph)?;
            eph.zeroize();
            Ok((ct.to_vec(), ss.to_vec()))
        }
        AlgId::X448 => {
            let pk: [u8; 56] = pk_bytes
                .try_into()
                .map_err(|_| CtaiError::InvalidKeyLength)?;
            let mut eph = Zeroizing::new([0u8; 56]);
            rng.fill_bytes(&mut *eph)?;
            let (ct, ss) = X448DhKem::encapsulate_deterministic(&pk, &eph)?;
            eph.zeroize();
            Ok((ct.to_vec(), ss.to_vec()))
        }
        AlgId::MlKem1024 => {
            let mut rand = Zeroizing::new([0u8; MLKEM_ENCAP_RAND_BYTES]);
            rng.fill_bytes(&mut *rand)?;
            let (ct, ss) = MlKem1024Kem::encapsulate_deterministic(pk_bytes, &rand)?;
            rand.zeroize();
            Ok((ct, ss.to_vec()))
        }
        AlgId::MlKem768 => {
            let mut rand = Zeroizing::new([0u8; MLKEM_ENCAP_RAND_BYTES]);
            rng.fill_bytes(&mut *rand)?;
            let (ct, ss) = MlKem768Kem::encapsulate_deterministic(pk_bytes, &rand)?;
            rand.zeroize();
            Ok((ct, ss.to_vec()))
        }
        AlgId::Hqc256 => {
            let mut msg = Zeroizing::new([0u8; HQC256_MSG_BYTES]);
            let mut salt = Zeroizing::new([0u8; HQC256_SALT_BYTES]);
            rng.fill_bytes(&mut *msg)?;
            rng.fill_bytes(&mut *salt)?;
            let (ct, ss) = Hqc256Kem::encapsulate_deterministic(pk_bytes, &msg, &salt)?;
            msg.zeroize();
            salt.zeroize();
            Ok((ct, ss.to_vec()))
        }
        AlgId::FrodoKem1344Shake => {
            let mut mu = Zeroizing::new([0u8; FRODO1344_MU_BYTES]);
            let mut salt = Zeroizing::new([0u8; FRODO1344_SALT_BYTES]);
            rng.fill_bytes(&mut *mu)?;
            rng.fill_bytes(&mut *salt)?;
            let (ct, ss) = FrodoKem1344Shake::encapsulate_deterministic(pk_bytes, &mu, &salt)?;
            mu.zeroize();
            salt.zeroize();
            Ok((ct, ss.to_vec()))
        }
        _ => Err(CtaiError::MalformedHeader),
    }
}

fn decapsulate_component(
    root_seed: &[u8; 64],
    reject_seed: &[u8; 32],
    suite_id: SuiteId,
    epoch: u32,
    alg: AlgId,
    ct_bytes: &[u8],
) -> Result<Vec<u8>, CtaiError> {
    match alg {
        AlgId::X25519 => {
            let ct: [u8; 32] = ct_bytes
                .try_into()
                .map_err(|_| CtaiError::InvalidKeyLength)?;
            let mut s = Zeroizing::new([0u8; 32]);
            expand_seed(root_seed, suite_id, epoch, alg, 0x00, &mut *s)?;
            let ss = X25519DhKem::decapsulate(&s, reject_seed, &ct);
            s.zeroize();
            Ok(ss.to_vec())
        }
        AlgId::X448 => {
            let ct: [u8; 56] = ct_bytes
                .try_into()
                .map_err(|_| CtaiError::InvalidKeyLength)?;
            let mut s = Zeroizing::new([0u8; 56]);
            expand_seed(root_seed, suite_id, epoch, alg, 0x00, &mut *s)?;
            let ss = X448DhKem::decapsulate(&s, reject_seed, &ct);
            s.zeroize();
            Ok(ss.to_vec())
        }
        AlgId::MlKem1024 => {
            let mut s = Zeroizing::new([0u8; MLKEM_SEED_BYTES]);
            expand_seed(root_seed, suite_id, epoch, alg, 0x00, &mut *s)?;
            let ss = MlKem1024Kem::decapsulate_from_seed(&s, ct_bytes)?;
            s.zeroize();
            Ok(ss.to_vec())
        }
        AlgId::MlKem768 => {
            let mut s = Zeroizing::new([0u8; MLKEM_SEED_BYTES]);
            expand_seed(root_seed, suite_id, epoch, alg, 0x00, &mut *s)?;
            let ss = MlKem768Kem::decapsulate_from_seed(&s, ct_bytes)?;
            s.zeroize();
            Ok(ss.to_vec())
        }
        AlgId::Hqc256 => {
            let mut s = Zeroizing::new([0u8; HQC256_SEED_BYTES]);
            expand_seed(root_seed, suite_id, epoch, alg, 0x00, &mut *s)?;
            let ss = Hqc256Kem::decapsulate_from_seed(&s, ct_bytes)?;
            s.zeroize();
            Ok(ss.to_vec())
        }
        AlgId::FrodoKem1344Shake => {
            let mut s = Zeroizing::new([0u8; FRODO1344_SEED_BYTES]);
            expand_seed(root_seed, suite_id, epoch, alg, 0x00, &mut *s)?;
            let ss = FrodoKem1344Shake::decapsulate_from_seed(&s, ct_bytes)?;
            s.zeroize();
            Ok(ss.to_vec())
        }
        _ => Err(CtaiError::MalformedHeader),
    }
}

fn build_encapsulation_key<S: Suite>(
    epoch: u32,
    comp_pks: &[(AlgId, Vec<u8>)],
) -> Result<EncapsulationKey<S>, CtaiError> {
    let mut wire = Vec::new();
    wire.extend_from_slice(&S::ID.to_be_bytes());
    wire.extend_from_slice(&epoch.to_be_bytes());

    let mut comp_digests: Vec<[u8; 64]> = Vec::with_capacity(comp_pks.len());
    for (alg, pk) in comp_pks {
        wire.extend_from_slice(&alg.to_be_bytes());
        wire.extend_from_slice(&(pk.len() as u32).to_be_bytes());
        wire.extend_from_slice(pk);

        let mut dig_in = Vec::with_capacity(10 + 2 + 4 + 4 + pk.len());
        dig_in.extend_from_slice(b"CTAI-PK-v1");
        dig_in.extend_from_slice(&alg.to_be_bytes());
        dig_in.extend_from_slice(&epoch.to_be_bytes());
        dig_in.extend_from_slice(&(pk.len() as u32).to_be_bytes());
        dig_in.extend_from_slice(pk);
        comp_digests.push(sha3_512(&dig_in));
    }

    let mut bundle_in = Vec::with_capacity(11 + 2 + 4 + 1 + comp_digests.len() * 64);
    bundle_in.extend_from_slice(b"CTAI-PKB-v1");
    bundle_in.extend_from_slice(&S::ID.to_be_bytes());
    bundle_in.extend_from_slice(&epoch.to_be_bytes());
    bundle_in.push(comp_digests.len() as u8);
    for d in &comp_digests {
        bundle_in.extend_from_slice(d);
    }
    let pk_bundle_dig = sha3_512(&bundle_in);

    EncapsulationKey::from_validated_parts(wire, epoch, comp_digests, pk_bundle_dig)
}

fn split_ek_components<S: Suite>(wire: &[u8]) -> Result<Vec<&[u8]>, CtaiError> {
    let mut cursor = wire;
    let raw_suite = read_u16_be(&mut cursor)?;
    if SuiteId::from_u16(raw_suite)? != S::ID {
        return Err(CtaiError::PolicyViolation);
    }
    let _epoch = read_u32_be(&mut cursor)?;
    let mut parts = Vec::with_capacity(S::KEM_ALGS.len());
    for &expected_alg in S::KEM_ALGS {
        let alg = AlgId::from_u16(read_u16_be(&mut cursor)?)?;
        if alg != expected_alg {
            return Err(CtaiError::MalformedHeader);
        }
        let len =
            usize::try_from(read_u32_be(&mut cursor)?).map_err(|_| CtaiError::MalformedHeader)?;
        let (expected_pk_len, _, _, _) = kem_sizes(alg)?;
        if len != expected_pk_len {
            return Err(CtaiError::InvalidKeyLength);
        }
        let slice = read_exact_slice(&mut cursor, len)?;
        parts.push(slice);
    }
    if !cursor.is_empty() {
        return Err(CtaiError::MalformedHeader);
    }
    Ok(parts)
}

fn serialize_composite_ct(suite_id: SuiteId, comp_cts: &[(AlgId, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&suite_id.to_be_bytes());
    for (alg, ct) in comp_cts {
        out.extend_from_slice(&alg.to_be_bytes());
        out.extend_from_slice(&(ct.len() as u32).to_be_bytes());
        out.extend_from_slice(ct);
    }
    out
}

fn parse_composite_ct<S: Suite>(ct_wire: &[u8]) -> Result<Vec<&[u8]>, CtaiError> {
    let mut cursor = ct_wire;
    let raw_suite = read_u16_be(&mut cursor)?;
    if SuiteId::from_u16(raw_suite)? != S::ID {
        return Err(CtaiError::MalformedHeader);
    }
    let mut parts = Vec::with_capacity(S::KEM_ALGS.len());
    for &expected_alg in S::KEM_ALGS {
        let alg = AlgId::from_u16(read_u16_be(&mut cursor)?)?;
        if alg != expected_alg {
            return Err(CtaiError::MalformedHeader);
        }
        let len =
            usize::try_from(read_u32_be(&mut cursor)?).map_err(|_| CtaiError::MalformedHeader)?;
        let (_, expected_ct_len, _, _) = kem_sizes(alg)?;
        if len != expected_ct_len {
            return Err(CtaiError::InvalidKeyLength);
        }
        parts.push(read_exact_slice(&mut cursor, len)?);
    }
    if !cursor.is_empty() {
        return Err(CtaiError::MalformedHeader);
    }
    Ok(parts)
}

fn build_transcript(
    suite_id: SuiteId,
    key_epoch: u32,
    comp_cts: &[(AlgId, &[u8])],
    pk_digests: &[[u8; 64]],
) -> Result<Vec<u8>, CtaiError> {
    if comp_cts.len() != pk_digests.len() {
        return Err(CtaiError::InvalidKeyLength);
    }
    let mut transcript = Vec::new();
    transcript.extend_from_slice(&suite_id.to_be_bytes());
    transcript.extend_from_slice(&key_epoch.to_be_bytes());
    transcript.push(comp_cts.len() as u8);
    for ((alg, ct), pk_dig) in comp_cts.iter().zip(pk_digests.iter()) {
        transcript.extend_from_slice(&alg.to_be_bytes());
        transcript.extend_from_slice(&(ct.len() as u32).to_be_bytes());
        transcript.extend_from_slice(ct);
        transcript.extend_from_slice(pk_dig);
    }
    Ok(transcript)
}

/// Two-Stage `CTAI-KEM-COMB-v1`: Stage 1 GHP18 Split-Key XOR-of-KMAC256 -> Stage 2 SHAKE256 bind.
fn combine_two_stage(
    secrets: &[(AlgId, Zeroizing<Vec<u8>>)],
    transcript: &[u8],
) -> Result<SharedSecretMaster, CtaiError> {
    let mut s_xor = Zeroizing::new([0u8; 64]);
    let mut t_i = Zeroizing::new([0u8; 64]);

    for (alg, ss_i) in secrets {
        let mut kmac = Kmac256Hasher::new(ss_i, KEM_SPLIT_DOMAIN)?;
        kmac.update(&alg.to_be_bytes());
        kmac.update(transcript);
        kmac.finalize(&mut *t_i);
        for (acc, &b) in s_xor.iter_mut().zip(t_i.iter()) {
            *acc ^= b;
        }
    }
    t_i.zeroize();

    let mut outer = Shake256Hasher::new();
    outer.update(KEM_BIND_DOMAIN);
    outer.update(&*s_xor);
    outer.update(transcript);
    let mut ss_master = vec![0u8; 64];
    outer.finalize_xof(&mut ss_master);
    s_xor.zeroize();

    Ok(SharedSecretMaster { bytes: ss_master })
}

fn bind_xwing_ss(ss_xwing: &[u8; 32], transcript: &[u8]) -> SharedSecretMaster {
    let mut outer = Shake256Hasher::new();
    outer.update(KEM_BIND_DOMAIN);
    outer.update(ss_xwing);
    outer.update(transcript);
    let mut ss_master = vec![0u8; 64];
    outer.finalize_xof(&mut ss_master);
    SharedSecretMaster { bytes: ss_master }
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
