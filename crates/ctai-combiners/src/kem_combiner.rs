//! Two-Stage `CTAI-KEM-COMB-v1` Hybrid KEM Combiner & Domain-Separated Subkey Derivation
//! (`SPEC.md` §2.2, `ADR-002`).
//!
//! - **Stage 1 (GHP18 Split-Key IND-CCA2 Extraction):** For each component `i`,
//!   `t_i = KMAC256(K = ss_i, X = u16be(alg_i) || transcript, L = 512, S = "CTAI-KEM-SPLIT-v1")`
//!   and `S_xor = XOR_i(t_i)`.
//! - **Stage 2 (QROM Collision-Resistant Outer Binding):**
//!   `SS_master = SHAKE256("CTAI-KEM-BIND-v1" || S_xor || transcript, 64 B)`.

use alloc::boxed::Box;
use alloc::vec::Vec;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use ctai_primitives::drbg::CtaiRng;
use ctai_primitives::hash::{
    Kmac256Hasher, Kmac256KeyedState, Shake256Hasher, hkdf_sha512, sha3_512, sha512,
};
use ctai_primitives::kem::dh_kem::{X448DhKem, X25519DhKem};
use ctai_primitives::kem::frodokem::{
    FRODO1344_MU_BYTES, FRODO1344_SALT_BYTES, FRODO1344_SEED_BYTES, Frodo1344ExpandedKey,
    FrodoKem1344Shake,
};
use ctai_primitives::kem::hqc256::{
    HQC256_MSG_BYTES, HQC256_SALT_BYTES, HQC256_SEED_BYTES, Hqc256ExpandedKey, Hqc256Kem,
};
use ctai_primitives::kem::kem_sizes;
use ctai_primitives::kem::ml_kem::{
    MLKEM_ENCAP_RAND_BYTES, MLKEM_SEED_BYTES, MlKem768ExpandedKey, MlKem768Kem,
    MlKem1024ExpandedKey, MlKem1024Kem,
};
use ctai_primitives::{
    AlgId, Cnsa2Strict, CtaiError, CtaiInteropXWing, CtaiSovereignBalanced, CtaiSovereignMaxFrodo,
    CtaiSovereignMaxHqc, CtaiSovereignStreamAegis, CtaiSovereignTurboMrae,
    CtaiSovereignTurboSwMrae, DecapsulationSeed, DitGuard, EncapsulationKey, RawSeedExportAccess,
    Suite, SuiteId,
};

use crate::xwing::{
    XWING_CT_BYTES, XWING_ENCAP_RAND_BYTES, XWING_PK_BYTES, XWING_SEED_BYTES, XWingExpandedKey,
    XWingKem,
};

const SEED_EXP_DOMAIN: &[u8] = b"CTAI-SEED-EXP-v1";
const KEM_SPLIT_DOMAIN: &[u8] = b"CTAI-KEM-SPLIT-v1";
const KEM_BIND_DOMAIN: &[u8] = b"CTAI-KEM-BIND-v1";
const SUBKEY_DOMAIN: &[u8] = b"CTAI-SUBKEY-v1";
const DEKWRAP_DOMAIN: &[u8] = b"CTAI-DEKWRAP-v1";
const DUMMY_DEK_DOMAIN: &[u8] = b"CTAI-DUMMY-DEK-v1";

#[derive(ZeroizeOnDrop)]
enum ExpandedKemComp {
    X25519(Zeroizing<[u8; 32]>),
    X448(Zeroizing<[u8; 56]>),
    MlKem768(MlKem768ExpandedKey),
    MlKem1024(MlKem1024ExpandedKey),
    Hqc256(Hqc256ExpandedKey),
    Frodo1344(Frodo1344ExpandedKey),
}

impl ExpandedKemComp {
    fn alg_id(&self) -> AlgId {
        match self {
            Self::X25519(_) => AlgId::X25519,
            Self::X448(_) => AlgId::X448,
            Self::MlKem768(_) => AlgId::MlKem768,
            Self::MlKem1024(_) => AlgId::MlKem1024,
            Self::Hqc256(_) => AlgId::Hqc256,
            Self::Frodo1344(_) => AlgId::FrodoKem1344Shake,
        }
    }

    fn decapsulate_with_mode(
        &self,
        reject_seed: &[u8; 32],
        ct_bytes: &[u8],
        serial: bool,
    ) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
        match self {
            Self::X25519(s) => {
                let ct: [u8; 32] = ct_bytes
                    .try_into()
                    .map_err(|_| CtaiError::InvalidKeyLength)?;
                let ss = Zeroizing::new(X25519DhKem::decapsulate(s, reject_seed, &ct));
                Ok(Zeroizing::new(ss.to_vec()))
            }
            Self::X448(s) => {
                let ct: [u8; 56] = ct_bytes
                    .try_into()
                    .map_err(|_| CtaiError::InvalidKeyLength)?;
                let ss = Zeroizing::new(X448DhKem::decapsulate(s, reject_seed, &ct));
                Ok(Zeroizing::new(ss.to_vec()))
            }
            Self::MlKem768(k) => {
                let ss = Zeroizing::new(k.decapsulate(ct_bytes)?);
                Ok(Zeroizing::new(ss.to_vec()))
            }
            Self::MlKem1024(k) => {
                let ss = Zeroizing::new(k.decapsulate(ct_bytes)?);
                Ok(Zeroizing::new(ss.to_vec()))
            }
            Self::Hqc256(k) => {
                let ss = Zeroizing::new(k.decapsulate(ct_bytes)?);
                Ok(Zeroizing::new(ss.to_vec()))
            }
            Self::Frodo1344(k) => {
                let ss = Zeroizing::new(if serial {
                    k.decapsulate_serial(ct_bytes)?
                } else {
                    k.decapsulate(ct_bytes)?
                });
                Ok(Zeroizing::new(ss.to_vec()))
            }
        }
    }

    fn decapsulate(
        &self,
        reject_seed: &[u8; 32],
        ct_bytes: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
        self.decapsulate_with_mode(reject_seed, ct_bytes, false)
    }

    fn decapsulate_serial(
        &self,
        reject_seed: &[u8; 32],
        ct_bytes: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
        self.decapsulate_with_mode(reject_seed, ct_bytes, true)
    }
}

enum ExpandedKemInner {
    XWing(Box<XWingExpandedKey>),
    Cnsa2(MlKem1024ExpandedKey),
    Hybrid {
        reject_seed: Zeroizing<[u8; 32]>,
        comps: Vec<ExpandedKemComp>,
    },
}

impl Drop for ExpandedKemInner {
    fn drop(&mut self) {
        if let Self::Hybrid { reject_seed, .. } = self {
            reject_seed.zeroize();
        }
    }
}

impl ZeroizeOnDrop for ExpandedKemInner {}

/// Crate-internal component shared secret pair `(AlgId, ss_i)` wrapped in `Zeroizing`.
pub(crate) type RawComponentSecret = (AlgId, Zeroizing<Vec<u8>>);

/// Pre-expanded suite-bound KEM decapsulation key (`ZeroizeOnDrop`).
///
/// Expands all suite component secret keys and caches the validated [`EncapsulationKey<S>`]
/// once, eliminating redundant per-message KEM KeyGen during high-frequency decapsulation.
/// Deliberately omits `Clone` and `Debug`.
#[derive(ZeroizeOnDrop)]
pub struct ExpandedDecapsulationKey<S: HybridKemSuite> {
    inner: ExpandedKemInner,
    dummy_dek_state: Kmac256KeyedState,
    #[zeroize(skip)]
    ek: EncapsulationKey<S>,
}

impl<S: HybridKemSuite> ExpandedDecapsulationKey<S> {
    /// Expands `seed` once into a reusable decapsulation key and cached [`EncapsulationKey<S>`].
    pub fn from_seed(seed: &DecapsulationSeed<S>) -> Result<Self, CtaiError> {
        let _dit = DitGuard::enter();
        let epoch = seed.key_epoch();
        let raw_seed =
            seed.export_raw_seed(&RawSeedExportAccess::acknowledge_cleartext_secret_export());
        let dummy_dek_state = Kmac256KeyedState::new(raw_seed, DUMMY_DEK_DOMAIN)?;

        let (inner, comp_pks) = match S::ID {
            SuiteId::CtaiInteropXWing => {
                let mut xwing_sk = Zeroizing::new([0u8; XWING_SEED_BYTES]);
                expand_seed(
                    raw_seed,
                    S::ID,
                    epoch,
                    AlgId::MlKem768,
                    0x00,
                    &mut *xwing_sk,
                )?;
                let expanded = XWingExpandedKey::from_seed(&xwing_sk);
                xwing_sk.zeroize();
                let (pk_m, pk_x) = expanded.public_key_bytes().split_at(1184);
                let pks = alloc::vec![
                    (AlgId::X25519, pk_x.to_vec()),
                    (AlgId::MlKem768, pk_m.to_vec()),
                ];
                (ExpandedKemInner::XWing(Box::new(expanded)), pks)
            }
            SuiteId::Cnsa2Strict => {
                let expanded = MlKem1024ExpandedKey::from_seed(raw_seed);
                let pks = alloc::vec![(AlgId::MlKem1024, expanded.public_key_bytes().to_vec())];
                (ExpandedKemInner::Cnsa2(expanded), pks)
            }
            _ => {
                let mut reject_seed = Zeroizing::new([0u8; 32]);
                expand_reject_seed(raw_seed, S::ID, epoch, &mut reject_seed)?;
                let mut comps = Vec::with_capacity(S::KEM_ALGS.len());
                let mut pks = Vec::with_capacity(S::KEM_ALGS.len());

                for &alg in S::KEM_ALGS {
                    let (comp, pk) = expand_component(raw_seed, S::ID, epoch, alg)?;
                    comps.push(comp);
                    pks.push((alg, pk));
                }

                (ExpandedKemInner::Hybrid { reject_seed, comps }, pks)
            }
        };

        let ek = build_encapsulation_key::<S>(epoch, &comp_pks)?;
        Ok(Self {
            inner,
            dummy_dek_state,
            ek,
        })
    }

    /// Returns the cached validated [`EncapsulationKey<S>`] matching this decapsulation key.
    #[inline]
    pub const fn encapsulation_key(&self) -> &EncapsulationKey<S> {
        &self.ek
    }

    /// Returns the immutable key rotation epoch bound into this key.
    #[inline]
    pub const fn key_epoch(&self) -> u32 {
        self.ek.key_epoch()
    }

    /// Pre-expands and caches the public `FrodoKEM-1344` matrix $A$ (`3.45 MiB`,
    /// ISO/IEC 18033-2 §9.4) for suites containing `FrodoKEM-1344-SHAKE` (`0x0102`),
    /// eliminating all 1,344 `SHAKE128` row expansions on every decapsulation.
    ///
    /// No-op for suites that do not use `FrodoKEM-1344-SHAKE`.
    pub fn with_cached_frodo_matrix_a(mut self) -> Self {
        if let ExpandedKemInner::Hybrid { comps, .. } = &mut self.inner {
            for comp in comps.iter_mut() {
                if let ExpandedKemComp::Frodo1344(frodo) = comp {
                    frodo.cache_matrix_a();
                }
            }
        }
        self
    }

    /// Derives the per-recipient secret dummy DEK for constant-time `0x02 MultiRecip` open.
    #[doc(hidden)]
    pub fn derive_dummy_dek(&self, header_dig: &[u8; 64], aead_nonce: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        self.dummy_dek_state
            .mac_parts(&[header_dig, aead_nonce], &mut out);
        out
    }

    /// Decapsulates raw component ciphertexts into `(AlgId, ss_i)` pairs for crate-internal
    /// opt-in combiners (`CTAI-KEM-COMB-v2`). Does not alter `CTAI-KEM-COMB-v1` behavior.
    pub(crate) fn decapsulate_raw_components(
        &self,
        comp_cts: &[&[u8]],
    ) -> Result<Vec<RawComponentSecret>, CtaiError> {
        let _dit = DitGuard::enter();
        match &self.inner {
            ExpandedKemInner::XWing(xwing) => {
                let ct_x = comp_cts.first().ok_or(CtaiError::InvalidKeyLength)?;
                let ct_m = comp_cts.get(1).ok_or(CtaiError::InvalidKeyLength)?;
                if ct_m.len() != 1088 || ct_x.len() != 32 {
                    return Err(CtaiError::InvalidKeyLength);
                }
                let mut xwing_ct = [0u8; XWING_CT_BYTES];
                let (left, right) = xwing_ct.split_at_mut(1088);
                left.copy_from_slice(ct_m);
                right.copy_from_slice(ct_x);
                let mut ss_xwing = Zeroizing::new(xwing.decapsulate(&xwing_ct)?);
                let out = alloc::vec![(AlgId::MlKem768, Zeroizing::new(ss_xwing.to_vec()))];
                ss_xwing.zeroize();
                Ok(out)
            }
            ExpandedKemInner::Cnsa2(mlkem) => {
                let ct_m = comp_cts.first().ok_or(CtaiError::InvalidKeyLength)?;
                let mut ss_m = Zeroizing::new(mlkem.decapsulate(ct_m)?);
                let out = alloc::vec![(AlgId::MlKem1024, Zeroizing::new(ss_m.to_vec()))];
                ss_m.zeroize();
                Ok(out)
            }
            ExpandedKemInner::Hybrid { reject_seed, comps } => {
                if comps.len() != comp_cts.len() {
                    return Err(CtaiError::InvalidKeyLength);
                }
                let mut secrets: Vec<(AlgId, Zeroizing<Vec<u8>>)> = Vec::with_capacity(comps.len());
                for (comp, &ct_bytes) in comps.iter().zip(comp_cts.iter()) {
                    let ss = comp.decapsulate(reject_seed, ct_bytes)?;
                    secrets.push((comp.alg_id(), ss));
                }
                Ok(secrets)
            }
        }
    }
}

fn expand_component(
    root_seed: &[u8; 64],
    suite_id: SuiteId,
    epoch: u32,
    alg: AlgId,
) -> Result<(ExpandedKemComp, Vec<u8>), CtaiError> {
    match alg {
        AlgId::X25519 => {
            let mut s = Zeroizing::new([0u8; 32]);
            expand_seed(root_seed, suite_id, epoch, alg, 0x00, &mut *s)?;
            let pk = X25519DhKem::public_key_from_seed(&s).to_vec();
            Ok((ExpandedKemComp::X25519(s), pk))
        }
        AlgId::X448 => {
            let mut s = Zeroizing::new([0u8; 56]);
            expand_seed(root_seed, suite_id, epoch, alg, 0x00, &mut *s)?;
            let pk = X448DhKem::public_key_from_seed(&s).to_vec();
            Ok((ExpandedKemComp::X448(s), pk))
        }
        AlgId::MlKem768 => {
            let mut s = Zeroizing::new([0u8; MLKEM_SEED_BYTES]);
            expand_seed(root_seed, suite_id, epoch, alg, 0x00, &mut *s)?;
            let k = MlKem768ExpandedKey::from_seed(&s);
            let pk = k.public_key_bytes().to_vec();
            Ok((ExpandedKemComp::MlKem768(k), pk))
        }
        AlgId::MlKem1024 => {
            let mut s = Zeroizing::new([0u8; MLKEM_SEED_BYTES]);
            expand_seed(root_seed, suite_id, epoch, alg, 0x00, &mut *s)?;
            let k = MlKem1024ExpandedKey::from_seed(&s);
            let pk = k.public_key_bytes().to_vec();
            Ok((ExpandedKemComp::MlKem1024(k), pk))
        }
        AlgId::Hqc256 => {
            let mut s = Zeroizing::new([0u8; HQC256_SEED_BYTES]);
            expand_seed(root_seed, suite_id, epoch, alg, 0x00, &mut *s)?;
            let k = Hqc256ExpandedKey::from_seed(&s);
            let pk = k.public_key_bytes().to_vec();
            Ok((ExpandedKemComp::Hqc256(k), pk))
        }
        AlgId::FrodoKem1344Shake => {
            let mut s = Zeroizing::new([0u8; FRODO1344_SEED_BYTES]);
            expand_seed(root_seed, suite_id, epoch, alg, 0x00, &mut *s)?;
            let k = Frodo1344ExpandedKey::from_seed(&s);
            let pk = k.public_key_bytes().to_vec();
            Ok((ExpandedKemComp::Frodo1344(k), pk))
        }
        _ => Err(CtaiError::MalformedHeader),
    }
}

/// Decapsulates `ct_wire` directly using a pre-expanded [`ExpandedDecapsulationKey<S>`]
/// with zero per-call KEM KeyGen overhead.
pub fn decapsulate_expanded<S: HybridKemSuite>(
    dk: &ExpandedDecapsulationKey<S>,
    ct_wire: &[u8],
) -> Result<SharedSecretMaster, CtaiError> {
    decapsulate_expanded_inner(dk, ct_wire, true)
}

/// Decapsulates `ct_wire` sequentially on the caller thread using a pre-expanded
/// [`ExpandedDecapsulationKey<S>`] without spawning worker threads.
///
/// Intended for outer batch-parallel callers to prevent nested thread fan-out while
/// producing bit-for-bit identical [`SharedSecretMaster`] outputs to [`decapsulate_expanded`].
pub fn decapsulate_expanded_serial<S: HybridKemSuite>(
    dk: &ExpandedDecapsulationKey<S>,
    ct_wire: &[u8],
) -> Result<SharedSecretMaster, CtaiError> {
    decapsulate_expanded_inner(dk, ct_wire, false)
}

fn decapsulate_expanded_inner<S: HybridKemSuite>(
    dk: &ExpandedDecapsulationKey<S>,
    ct_wire: &[u8],
    allow_parallel: bool,
) -> Result<SharedSecretMaster, CtaiError> {
    let _dit = DitGuard::enter();
    let epoch = dk.key_epoch();
    let comp_cts = parse_composite_ct::<S>(ct_wire)?;

    match &dk.inner {
        ExpandedKemInner::XWing(xwing) => {
            let ct_x = comp_cts.first().ok_or(CtaiError::InvalidKeyLength)?;
            let ct_m = comp_cts.get(1).ok_or(CtaiError::InvalidKeyLength)?;
            if ct_m.len() != 1088 || ct_x.len() != 32 {
                return Err(CtaiError::InvalidKeyLength);
            }
            let mut xwing_ct = [0u8; XWING_CT_BYTES];
            let (left, right) = xwing_ct.split_at_mut(1088);
            left.copy_from_slice(ct_m);
            right.copy_from_slice(ct_x);

            let mut ss_xwing = Zeroizing::new(xwing.decapsulate(&xwing_ct)?);
            let ct_refs = [(AlgId::X25519, *ct_x), (AlgId::MlKem768, *ct_m)];
            let transcript =
                build_transcript(S::ID, epoch, &ct_refs, dk.ek.component_pk_digests())?;
            let ss_master = bind_xwing_ss(&ss_xwing, &transcript);
            ss_xwing.zeroize();
            Ok(ss_master)
        }
        ExpandedKemInner::Cnsa2(mlkem) => {
            let ct_m = comp_cts.first().ok_or(CtaiError::InvalidKeyLength)?;
            let ss_m = Zeroizing::new(mlkem.decapsulate(ct_m)?);
            Ok(SharedSecretMaster::from_32(&ss_m))
        }
        ExpandedKemInner::Hybrid { reject_seed, comps } => {
            let mut secrets: Vec<(AlgId, Zeroizing<Vec<u8>>)> = Vec::with_capacity(comps.len());
            let mut ct_refs: Vec<(AlgId, &[u8])> = Vec::with_capacity(comps.len());

            #[cfg(all(feature = "std", not(target_arch = "wasm32")))]
            let ran_parallel = if allow_parallel
                && std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(1)
                    > 1
                && let ([c0, c1, c2], [ct0, ct1, ct2]) = (comps.as_slice(), comp_cts.as_slice())
            {
                type DecapPair = (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>);
                let (r01, r2) = std::thread::scope(|scope| {
                    let spawn_res = std::thread::Builder::new().spawn_scoped(
                        scope,
                        move || -> Result<DecapPair, CtaiError> {
                            let _dit = DitGuard::enter();
                            let s0 = c0.decapsulate(reject_seed, ct0)?;
                            let s1 = c1.decapsulate(reject_seed, ct1)?;
                            Ok((s0, s1))
                        },
                    );
                    match spawn_res {
                        Ok(h) => {
                            let s2 = c2.decapsulate(reject_seed, ct2);
                            let res01 = h.join().unwrap_or(Err(CtaiError::FaultDetected));
                            (res01, s2)
                        }
                        Err(_) => {
                            let res01 = (|| -> Result<DecapPair, CtaiError> {
                                let s0 = c0.decapsulate(reject_seed, ct0)?;
                                let s1 = c1.decapsulate(reject_seed, ct1)?;
                                Ok((s0, s1))
                            })();
                            let s2 = c2.decapsulate(reject_seed, ct2);
                            (res01, s2)
                        }
                    }
                });
                let (s0, s1) = r01?;
                let s2 = r2?;
                secrets.push((c0.alg_id(), s0));
                secrets.push((c1.alg_id(), s1));
                secrets.push((c2.alg_id(), s2));
                ct_refs.push((c0.alg_id(), *ct0));
                ct_refs.push((c1.alg_id(), *ct1));
                ct_refs.push((c2.alg_id(), *ct2));
                true
            } else {
                false
            };
            #[cfg(not(all(feature = "std", not(target_arch = "wasm32"))))]
            let ran_parallel = false;

            if !ran_parallel {
                for (comp, &ct_bytes) in comps.iter().zip(comp_cts.iter()) {
                    let alg = comp.alg_id();
                    let ss = if allow_parallel {
                        comp.decapsulate(reject_seed, ct_bytes)?
                    } else {
                        comp.decapsulate_serial(reject_seed, ct_bytes)?
                    };
                    secrets.push((alg, ss));
                    ct_refs.push((alg, ct_bytes));
                }
            }

            let transcript =
                build_transcript(S::ID, epoch, &ct_refs, dk.ek.component_pk_digests())?;
            let ss_master = combine_two_stage(&secrets, &transcript)?;

            for (_, s) in secrets.iter_mut() {
                s.zeroize();
            }
            Ok(ss_master)
        }
    }
}

/// Master combined shared secret (`64 B` for CTAI hybrid suites; `32 B` for `CNSA-2.0-Strict`).
///
/// Stored inline on the stack (zero heap allocations), deliberately omits `Clone` and `Debug`,
/// and zeroizes unconditionally on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SharedSecretMaster {
    bytes: [u8; 64],
    len: u8,
}

impl SharedSecretMaster {
    #[inline]
    pub(crate) fn from_32(src: &[u8; 32]) -> Self {
        let mut bytes = [0u8; 64];
        let (head, _) = bytes.split_at_mut(32);
        head.copy_from_slice(src);
        Self { bytes, len: 32 }
    }

    #[inline]
    pub(crate) const fn from_64(bytes: [u8; 64]) -> Self {
        Self { bytes, len: 64 }
    }

    /// Returns the raw master shared secret bytes (`64 B` hybrid or `32 B` CNSA 2.0).
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes
            .get(..usize::from(self.len))
            .unwrap_or(&self.bytes)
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

impl sealed::Sealed for CtaiSovereignTurboMrae {}
impl HybridKemSuite for CtaiSovereignTurboMrae {}

impl sealed::Sealed for CtaiSovereignTurboSwMrae {}
impl HybridKemSuite for CtaiSovereignTurboSwMrae {}

impl sealed::Sealed for CtaiSovereignStreamAegis {}
impl HybridKemSuite for CtaiSovereignStreamAegis {}

/// Derives the canonical epoch-bound [`EncapsulationKey<S>`] from [`DecapsulationSeed<S>`].
pub fn keygen_from_seed<S: HybridKemSuite>(
    seed: &DecapsulationSeed<S>,
) -> Result<EncapsulationKey<S>, CtaiError> {
    let _dit = DitGuard::enter();
    let epoch = seed.key_epoch();
    let raw_seed =
        seed.export_raw_seed(&RawSeedExportAccess::acknowledge_cleartext_secret_export());
    let mut comp_pks: Vec<(AlgId, Vec<u8>)> = Vec::with_capacity(S::KEM_ALGS.len());

    match S::ID {
        SuiteId::CtaiInteropXWing => {
            let mut xwing_sk = Zeroizing::new([0u8; XWING_SEED_BYTES]);
            expand_seed(
                raw_seed,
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
            let pk = MlKem1024Kem::public_key_from_seed(raw_seed);
            comp_pks.push((AlgId::MlKem1024, pk));
        }
        _ => {
            for &alg in S::KEM_ALGS {
                let pk = derive_component_pk(raw_seed, S::ID, epoch, alg)?;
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
            Ok((ct_wire, SharedSecretMaster::from_32(&ss_m)))
        }
        _ => {
            let mut cts_owned: Vec<(AlgId, Vec<u8>)> = Vec::with_capacity(S::KEM_ALGS.len());
            let mut secrets: Vec<(AlgId, Zeroizing<Vec<u8>>)> =
                Vec::with_capacity(S::KEM_ALGS.len());

            #[cfg(all(feature = "std", not(target_arch = "wasm32")))]
            let ran_parallel = if std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
                > 1
                && let ([a0, a1, a2], [pk0, pk1, pk2]) = (S::KEM_ALGS, comp_pks.as_slice())
            {
                // Draw component randomness in exact canonical sequential order first
                let r0 = draw_encap_rand(*a0, rng)?;
                let r1 = draw_encap_rand(*a1, rng)?;
                let r2 = draw_encap_rand(*a2, rng)?;
                let r0_ref = &r0;
                let r1_ref = &r1;
                type EncapCompOut = (Vec<u8>, Zeroizing<Vec<u8>>);
                type EncapPair = (EncapCompOut, EncapCompOut);
                let (res01, res2) = std::thread::scope(|scope| {
                    let spawn_res = std::thread::Builder::new().spawn_scoped(
                        scope,
                        move || -> Result<EncapPair, CtaiError> {
                            let _dit = DitGuard::enter();
                            let e0 = encapsulate_component_with_rand(*a0, pk0, r0_ref)?;
                            let e1 = encapsulate_component_with_rand(*a1, pk1, r1_ref)?;
                            Ok((e0, e1))
                        },
                    );
                    match spawn_res {
                        Ok(h) => {
                            let e2 = encapsulate_component_with_rand(*a2, pk2, &r2);
                            let j01 = h.join().unwrap_or(Err(CtaiError::FaultDetected));
                            (j01, e2)
                        }
                        Err(_) => {
                            let j01 = (|| -> Result<EncapPair, CtaiError> {
                                let e0 = encapsulate_component_with_rand(*a0, pk0, r0_ref)?;
                                let e1 = encapsulate_component_with_rand(*a1, pk1, r1_ref)?;
                                Ok((e0, e1))
                            })();
                            let e2 = encapsulate_component_with_rand(*a2, pk2, &r2);
                            (j01, e2)
                        }
                    }
                });
                let ((ct0, ss0), (ct1, ss1)) = res01?;
                let (ct2, ss2) = res2?;
                cts_owned.push((*a0, ct0));
                cts_owned.push((*a1, ct1));
                cts_owned.push((*a2, ct2));
                secrets.push((*a0, ss0));
                secrets.push((*a1, ss1));
                secrets.push((*a2, ss2));
                true
            } else {
                false
            };
            #[cfg(not(all(feature = "std", not(target_arch = "wasm32"))))]
            let ran_parallel = false;

            if !ran_parallel {
                for (&alg, pk_bytes) in S::KEM_ALGS.iter().zip(comp_pks.iter()) {
                    let (ct, ss) = encapsulate_component(alg, pk_bytes, rng)?;
                    cts_owned.push((alg, ct));
                    secrets.push((alg, ss));
                }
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
    let raw_seed =
        seed.export_raw_seed(&RawSeedExportAccess::acknowledge_cleartext_secret_export());
    let comp_cts = parse_composite_ct::<S>(ct_wire)?;

    match S::ID {
        SuiteId::CtaiInteropXWing => {
            let mut xwing_sk = Zeroizing::new([0u8; XWING_SEED_BYTES]);
            expand_seed(
                raw_seed,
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
            let ss_m = Zeroizing::new(MlKem1024Kem::decapsulate_from_seed(raw_seed, ct_m)?);
            Ok(SharedSecretMaster::from_32(&ss_m))
        }
        _ => {
            let mut reject_seed = Zeroizing::new([0u8; 32]);
            expand_reject_seed(raw_seed, S::ID, epoch, &mut reject_seed)?;

            let mut secrets: Vec<(AlgId, Zeroizing<Vec<u8>>)> =
                Vec::with_capacity(S::KEM_ALGS.len());
            let mut ct_refs: Vec<(AlgId, &[u8])> = Vec::with_capacity(S::KEM_ALGS.len());

            for (&alg, &ct_bytes) in S::KEM_ALGS.iter().zip(comp_cts.iter()) {
                let ss =
                    decapsulate_component(raw_seed, &reject_seed, S::ID, epoch, alg, ct_bytes)?;
                secrets.push((alg, ss));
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

#[cfg(all(feature = "std", not(target_arch = "wasm32")))]
#[derive(Zeroize, ZeroizeOnDrop)]
enum EncapRand {
    X25519([u8; 32]),
    X448([u8; 56]),
    MlKem([u8; MLKEM_ENCAP_RAND_BYTES]),
    Hqc([u8; HQC256_MSG_BYTES], [u8; HQC256_SALT_BYTES]),
    Frodo([u8; FRODO1344_MU_BYTES], [u8; FRODO1344_SALT_BYTES]),
}

#[cfg(all(feature = "std", not(target_arch = "wasm32")))]
fn draw_encap_rand<R: CtaiRng>(alg: AlgId, rng: &mut R) -> Result<EncapRand, CtaiError> {
    match alg {
        AlgId::X25519 => {
            let mut eph = Zeroizing::new([0u8; 32]);
            rng.fill_bytes(&mut *eph)?;
            Ok(EncapRand::X25519(*eph))
        }
        AlgId::X448 => {
            let mut eph = Zeroizing::new([0u8; 56]);
            rng.fill_bytes(&mut *eph)?;
            Ok(EncapRand::X448(*eph))
        }
        AlgId::MlKem1024 | AlgId::MlKem768 => {
            let mut r = Zeroizing::new([0u8; MLKEM_ENCAP_RAND_BYTES]);
            rng.fill_bytes(&mut *r)?;
            Ok(EncapRand::MlKem(*r))
        }
        AlgId::Hqc256 => {
            let mut msg = Zeroizing::new([0u8; HQC256_MSG_BYTES]);
            let mut salt = Zeroizing::new([0u8; HQC256_SALT_BYTES]);
            rng.fill_bytes(&mut *msg)?;
            rng.fill_bytes(&mut *salt)?;
            Ok(EncapRand::Hqc(*msg, *salt))
        }
        AlgId::FrodoKem1344Shake => {
            let mut mu = Zeroizing::new([0u8; FRODO1344_MU_BYTES]);
            let mut salt = Zeroizing::new([0u8; FRODO1344_SALT_BYTES]);
            rng.fill_bytes(&mut *mu)?;
            rng.fill_bytes(&mut *salt)?;
            Ok(EncapRand::Frodo(*mu, *salt))
        }
        _ => Err(CtaiError::MalformedHeader),
    }
}

#[cfg(all(feature = "std", not(target_arch = "wasm32")))]
fn encapsulate_component_with_rand(
    alg: AlgId,
    pk_bytes: &[u8],
    rand: &EncapRand,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CtaiError> {
    match (alg, rand) {
        (AlgId::X25519, EncapRand::X25519(eph)) => {
            let pk: [u8; 32] = pk_bytes
                .try_into()
                .map_err(|_| CtaiError::InvalidKeyLength)?;
            let (ct, ss_raw) = X25519DhKem::encapsulate_deterministic(&pk, eph)?;
            let ss = Zeroizing::new(ss_raw);
            Ok((ct.to_vec(), Zeroizing::new(ss.to_vec())))
        }
        (AlgId::X448, EncapRand::X448(eph)) => {
            let pk: [u8; 56] = pk_bytes
                .try_into()
                .map_err(|_| CtaiError::InvalidKeyLength)?;
            let (ct, ss_raw) = X448DhKem::encapsulate_deterministic(&pk, eph)?;
            let ss = Zeroizing::new(ss_raw);
            Ok((ct.to_vec(), Zeroizing::new(ss.to_vec())))
        }
        (AlgId::MlKem1024, EncapRand::MlKem(r)) => {
            let (ct, ss_raw) = MlKem1024Kem::encapsulate_deterministic(pk_bytes, r)?;
            let ss = Zeroizing::new(ss_raw);
            Ok((ct, Zeroizing::new(ss.to_vec())))
        }
        (AlgId::MlKem768, EncapRand::MlKem(r)) => {
            let (ct, ss_raw) = MlKem768Kem::encapsulate_deterministic(pk_bytes, r)?;
            let ss = Zeroizing::new(ss_raw);
            Ok((ct, Zeroizing::new(ss.to_vec())))
        }
        (AlgId::Hqc256, EncapRand::Hqc(msg, salt)) => {
            let (ct, ss_raw) = Hqc256Kem::encapsulate_deterministic(pk_bytes, msg, salt)?;
            let ss = Zeroizing::new(ss_raw);
            Ok((ct, Zeroizing::new(ss.to_vec())))
        }
        (AlgId::FrodoKem1344Shake, EncapRand::Frodo(mu, salt)) => {
            let (ct, ss_raw) = FrodoKem1344Shake::encapsulate_deterministic(pk_bytes, mu, salt)?;
            let ss = Zeroizing::new(ss_raw);
            Ok((ct, Zeroizing::new(ss.to_vec())))
        }
        _ => Err(CtaiError::MalformedHeader),
    }
}

fn encapsulate_component<R: CtaiRng>(
    alg: AlgId,
    pk_bytes: &[u8],
    rng: &mut R,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CtaiError> {
    match alg {
        AlgId::X25519 => {
            let pk: [u8; 32] = pk_bytes
                .try_into()
                .map_err(|_| CtaiError::InvalidKeyLength)?;
            let mut eph = Zeroizing::new([0u8; 32]);
            rng.fill_bytes(&mut *eph)?;
            let (ct, ss_raw) = X25519DhKem::encapsulate_deterministic(&pk, &eph)?;
            eph.zeroize();
            let ss = Zeroizing::new(ss_raw);
            Ok((ct.to_vec(), Zeroizing::new(ss.to_vec())))
        }
        AlgId::X448 => {
            let pk: [u8; 56] = pk_bytes
                .try_into()
                .map_err(|_| CtaiError::InvalidKeyLength)?;
            let mut eph = Zeroizing::new([0u8; 56]);
            rng.fill_bytes(&mut *eph)?;
            let (ct, ss_raw) = X448DhKem::encapsulate_deterministic(&pk, &eph)?;
            eph.zeroize();
            let ss = Zeroizing::new(ss_raw);
            Ok((ct.to_vec(), Zeroizing::new(ss.to_vec())))
        }
        AlgId::MlKem1024 => {
            let mut rand = Zeroizing::new([0u8; MLKEM_ENCAP_RAND_BYTES]);
            rng.fill_bytes(&mut *rand)?;
            let (ct, ss_raw) = MlKem1024Kem::encapsulate_deterministic(pk_bytes, &rand)?;
            rand.zeroize();
            let ss = Zeroizing::new(ss_raw);
            Ok((ct, Zeroizing::new(ss.to_vec())))
        }
        AlgId::MlKem768 => {
            let mut rand = Zeroizing::new([0u8; MLKEM_ENCAP_RAND_BYTES]);
            rng.fill_bytes(&mut *rand)?;
            let (ct, ss_raw) = MlKem768Kem::encapsulate_deterministic(pk_bytes, &rand)?;
            rand.zeroize();
            let ss = Zeroizing::new(ss_raw);
            Ok((ct, Zeroizing::new(ss.to_vec())))
        }
        AlgId::Hqc256 => {
            let mut msg = Zeroizing::new([0u8; HQC256_MSG_BYTES]);
            let mut salt = Zeroizing::new([0u8; HQC256_SALT_BYTES]);
            rng.fill_bytes(&mut *msg)?;
            rng.fill_bytes(&mut *salt)?;
            let (ct, ss_raw) = Hqc256Kem::encapsulate_deterministic(pk_bytes, &msg, &salt)?;
            msg.zeroize();
            salt.zeroize();
            let ss = Zeroizing::new(ss_raw);
            Ok((ct, Zeroizing::new(ss.to_vec())))
        }
        AlgId::FrodoKem1344Shake => {
            let mut mu = Zeroizing::new([0u8; FRODO1344_MU_BYTES]);
            let mut salt = Zeroizing::new([0u8; FRODO1344_SALT_BYTES]);
            rng.fill_bytes(&mut *mu)?;
            rng.fill_bytes(&mut *salt)?;
            let (ct, ss_raw) = FrodoKem1344Shake::encapsulate_deterministic(pk_bytes, &mu, &salt)?;
            mu.zeroize();
            salt.zeroize();
            let ss = Zeroizing::new(ss_raw);
            Ok((ct, Zeroizing::new(ss.to_vec())))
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
) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
    match alg {
        AlgId::X25519 => {
            let ct: [u8; 32] = ct_bytes
                .try_into()
                .map_err(|_| CtaiError::InvalidKeyLength)?;
            let mut s = Zeroizing::new([0u8; 32]);
            expand_seed(root_seed, suite_id, epoch, alg, 0x00, &mut *s)?;
            let ss = Zeroizing::new(X25519DhKem::decapsulate(&s, reject_seed, &ct));
            s.zeroize();
            Ok(Zeroizing::new(ss.to_vec()))
        }
        AlgId::X448 => {
            let ct: [u8; 56] = ct_bytes
                .try_into()
                .map_err(|_| CtaiError::InvalidKeyLength)?;
            let mut s = Zeroizing::new([0u8; 56]);
            expand_seed(root_seed, suite_id, epoch, alg, 0x00, &mut *s)?;
            let ss = Zeroizing::new(X448DhKem::decapsulate(&s, reject_seed, &ct));
            s.zeroize();
            Ok(Zeroizing::new(ss.to_vec()))
        }
        AlgId::MlKem1024 => {
            let mut s = Zeroizing::new([0u8; MLKEM_SEED_BYTES]);
            expand_seed(root_seed, suite_id, epoch, alg, 0x00, &mut *s)?;
            let ss = Zeroizing::new(MlKem1024Kem::decapsulate_from_seed(&s, ct_bytes)?);
            s.zeroize();
            Ok(Zeroizing::new(ss.to_vec()))
        }
        AlgId::MlKem768 => {
            let mut s = Zeroizing::new([0u8; MLKEM_SEED_BYTES]);
            expand_seed(root_seed, suite_id, epoch, alg, 0x00, &mut *s)?;
            let ss = Zeroizing::new(MlKem768Kem::decapsulate_from_seed(&s, ct_bytes)?);
            s.zeroize();
            Ok(Zeroizing::new(ss.to_vec()))
        }
        AlgId::Hqc256 => {
            let mut s = Zeroizing::new([0u8; HQC256_SEED_BYTES]);
            expand_seed(root_seed, suite_id, epoch, alg, 0x00, &mut *s)?;
            let ss = Zeroizing::new(Hqc256Kem::decapsulate_from_seed(&s, ct_bytes)?);
            s.zeroize();
            Ok(Zeroizing::new(ss.to_vec()))
        }
        AlgId::FrodoKem1344Shake => {
            let mut s = Zeroizing::new([0u8; FRODO1344_SEED_BYTES]);
            expand_seed(root_seed, suite_id, epoch, alg, 0x00, &mut *s)?;
            let ss = Zeroizing::new(FrodoKem1344Shake::decapsulate_from_seed(&s, ct_bytes)?);
            s.zeroize();
            Ok(Zeroizing::new(ss.to_vec()))
        }
        _ => Err(CtaiError::MalformedHeader),
    }
}

pub(crate) fn build_encapsulation_key<S: Suite>(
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

pub(crate) fn split_ek_components<S: Suite>(wire: &[u8]) -> Result<Vec<&[u8]>, CtaiError> {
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

pub(crate) fn parse_composite_ct<S: Suite>(ct_wire: &[u8]) -> Result<Vec<&[u8]>, CtaiError> {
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

pub(crate) fn build_transcript(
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
pub(crate) fn combine_two_stage(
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
    let mut ss_master = Zeroizing::new([0u8; 64]);
    outer.finalize_xof(&mut *ss_master);
    s_xor.zeroize();

    Ok(SharedSecretMaster::from_64(*ss_master))
}

pub(crate) fn bind_xwing_ss(ss_xwing: &[u8; 32], transcript: &[u8]) -> SharedSecretMaster {
    let mut outer = Shake256Hasher::new();
    outer.update(KEM_BIND_DOMAIN);
    outer.update(ss_xwing);
    outer.update(transcript);
    let mut ss_master = Zeroizing::new([0u8; 64]);
    outer.finalize_xof(&mut *ss_master);
    SharedSecretMaster::from_64(*ss_master)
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
