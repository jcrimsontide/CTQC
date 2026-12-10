//! Dual-PQC & Balanced Composite Signatures (`CTAI-SIG-COMB-v1`, `SPEC.md` §2.3, `ADR-002`).
//!
//! - Provides **EUF-CMA** (secure if either component holds) and **Weak Non-Separability (WNS)**
//!   (`ePrint 2023/423`).
//! - Passes native `ctx_alg = "CTAI-SIG-v1" || u16be(suite_id)` into BOTH FIPS 204 `ML-DSA-87`
//!   AND FIPS 205 `SLH-DSA-SHAKE-256{s,f}` (`0x0101`/`0x0102`), delegates `0x0201` to exact
//!   [`crate::rfc10073::Rfc10073MlDsa65Ed25519`], and uses raw FIPS 204 `ML-DSA-87` for `0x0301`.
//! - Enforces mandatory recomputed-$M'$ verify-after-sign before returning any signature.

use alloc::boxed::Box;
use alloc::vec::Vec;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use ctai_primitives::ct_eq;
use ctai_primitives::drbg::CtaiRng;
use ctai_primitives::hash::{Kmac256Hasher, sha3_256, sha3_512, sha512, shake256};
use ctai_primitives::sig::ed25519::{
    ED25519_SEED_BYTES, ED25519_SIG_BYTES, ED25519_VK_BYTES, Ed25519PreparedKey, Ed25519Sig,
};
use ctai_primitives::sig::fault_guard::{
    FaultCircuitBreaker, verify_after_sign, verify_twice_hardened,
};
use ctai_primitives::sig::ml_dsa::{
    MLDSA_SEED_BYTES, MLDSA_SIGN_RAND_BYTES, MlDsa65PreparedKey, MlDsa65Sig, MlDsa87PreparedKey,
    MlDsa87Sig,
};
use ctai_primitives::sig::sig_sizes;
use ctai_primitives::sig::slh_dsa::{
    SLHDSA256_SEED_BYTES, SlhDsaShake256fPreparedKey, SlhDsaShake256fSig,
    SlhDsaShake256sPreparedKey, SlhDsaShake256sSig,
};
use ctai_primitives::{
    AlgId, Cnsa2Strict, CtaiError, CtaiInteropXWing, CtaiSovereignBalanced, CtaiSovereignMaxFrodo,
    CtaiSovereignMaxHqc, CtaiSovereignStreamAegis, CtaiSovereignTurboMrae,
    CtaiSovereignTurboSwMrae, DitGuard, RawSeedExportAccess, SigningSeed, Suite, SuiteId,
    VerifyingKey,
};

use crate::rfc10073::{RFC10073_MLDSA65_ED25519_LABEL, RFC10073_PREFIX, Rfc10073MlDsa65Ed25519};

const SIG_SEED_EXP_DOMAIN: &[u8] = b"CTAI-SIG-SEED-v1";
const PREP_SK_INTEGRITY_DOMAIN: &[u8] = b"CTAI-PREP-SK-v1";

/// Maximum application context byte length accepted by composite signatures (`220 B`,
/// leaving headroom for internal domain tags such as `"CTAI-R10073-v1"` within FIPS 204/205's `255 B` limit).
pub const MAX_SIG_CONTEXT_BYTES: usize = 220;

/// Strict domain separation between encrypted envelopes, signed containers, and raw messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigDomain {
    /// Attached signature on encrypted `0x01`/`0x02` envelopes (`"CTAI-ENV-SIG-v1"`).
    EnvelopeAttached,
    /// Signature on `0x03 = Signed` container (`"CTAI-SIGNED-ENV-v1"`).
    SignedContainer,
    /// Detached signature over raw application bytes (`"CTAI-MSG-SIG-v1"`).
    RawDetached,
    /// Batch Merkle root attestation (`0x07 = MerkleBatchSigned`, `"CTAI-MERKLE-BATCH-v1"`).
    MerkleBatch,
    /// Inner signature domain reserved exclusively for Sandwich BUFF transforms (`"CTAI-BUFF-SANDWICH-v1"`).
    BuffSandwich,
}

impl SigDomain {
    /// Returns the normative ASCII domain tag (`SPEC.md` §2.3).
    pub const fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::EnvelopeAttached => b"CTAI-ENV-SIG-v1",
            Self::SignedContainer => b"CTAI-SIGNED-ENV-v1",
            Self::RawDetached => b"CTAI-MSG-SIG-v1",
            Self::MerkleBatch => b"CTAI-MERKLE-BATCH-v1",
            Self::BuffSandwich => b"CTAI-BUFF-SANDWICH-v1",
        }
    }

    const fn tag_byte(self) -> u8 {
        match self {
            Self::EnvelopeAttached => 0x01,
            Self::SignedContainer => 0x03,
            Self::RawDetached => 0x05,
            Self::MerkleBatch => 0x07,
            Self::BuffSandwich => 0x09,
        }
    }
}

mod sealed {
    pub trait Sealed {}
}

/// Sealed suite-level composite signature trait for all frozen v0.1 suites.
pub trait CompositeSigSuite: Suite + sealed::Sealed {}

impl sealed::Sealed for CtaiSovereignMaxHqc {}
impl CompositeSigSuite for CtaiSovereignMaxHqc {}

impl sealed::Sealed for CtaiSovereignMaxFrodo {}
impl CompositeSigSuite for CtaiSovereignMaxFrodo {}

impl sealed::Sealed for CtaiSovereignBalanced {}
impl CompositeSigSuite for CtaiSovereignBalanced {}

impl sealed::Sealed for CtaiInteropXWing {}
impl CompositeSigSuite for CtaiInteropXWing {}

impl sealed::Sealed for Cnsa2Strict {}
impl CompositeSigSuite for Cnsa2Strict {}

impl sealed::Sealed for CtaiSovereignTurboMrae {}
impl CompositeSigSuite for CtaiSovereignTurboMrae {}

impl sealed::Sealed for CtaiSovereignTurboSwMrae {}
impl CompositeSigSuite for CtaiSovereignTurboSwMrae {}

impl sealed::Sealed for CtaiSovereignStreamAegis {}
impl CompositeSigSuite for CtaiSovereignStreamAegis {}

/// Derives the canonical epoch-bound [`VerifyingKey<S>`] from [`SigningSeed<S>`].
pub fn sig_keygen_from_seed<S: CompositeSigSuite>(
    seed: &SigningSeed<S>,
) -> Result<VerifyingKey<S>, CtaiError> {
    let _dit = DitGuard::enter();
    let epoch = seed.key_epoch();
    let raw_seed =
        seed.export_raw_seed(&RawSeedExportAccess::acknowledge_cleartext_secret_export());
    let mut comp_vks: Vec<(AlgId, Vec<u8>)> = Vec::with_capacity(S::SIG_ALGS.len());

    for &alg in S::SIG_ALGS {
        let vk = derive_component_vk(raw_seed, S::ID, epoch, alg)?;
        comp_vks.push((alg, vk));
    }

    build_verifying_key::<S>(epoch, &comp_vks)
}

/// Strictly parses a canonical wire-encoded composite [`VerifyingKey<S>`] with zero trailing bytes.
pub fn parse_verifying_key<S: CompositeSigSuite>(
    wire: &[u8],
) -> Result<VerifyingKey<S>, CtaiError> {
    let mut cursor = wire;
    let raw_suite = read_u16_be(&mut cursor)?;
    if SuiteId::from_u16(raw_suite)? != S::ID {
        return Err(CtaiError::PolicyViolation);
    }
    let epoch = read_u32_be(&mut cursor)?;

    let mut comp_vks: Vec<(AlgId, Vec<u8>)> = Vec::with_capacity(S::SIG_ALGS.len());
    for &expected_alg in S::SIG_ALGS {
        let alg = AlgId::from_u16(read_u16_be(&mut cursor)?)?;
        if alg != expected_alg {
            return Err(CtaiError::MalformedHeader);
        }
        let len =
            usize::try_from(read_u32_be(&mut cursor)?).map_err(|_| CtaiError::MalformedHeader)?;
        let (expected_vk_len, _, _) = sig_sizes(alg)?;
        if len != expected_vk_len {
            return Err(CtaiError::InvalidKeyLength);
        }
        let slice = read_exact_slice(&mut cursor, len)?;
        comp_vks.push((alg, slice.to_vec()));
    }

    if !cursor.is_empty() {
        return Err(CtaiError::MalformedHeader);
    }

    build_verifying_key::<S>(epoch, &comp_vks)
}

enum PreparedSigComp {
    Ed25519(Box<Ed25519PreparedKey>),
    MlDsa87(MlDsa87PreparedKey),
    SlhDsaShake256s(SlhDsaShake256sPreparedKey),
    SlhDsaShake256f(SlhDsaShake256fPreparedKey),
}

impl ZeroizeOnDrop for PreparedSigComp {}

impl PreparedSigComp {
    fn alg_id(&self) -> AlgId {
        match self {
            Self::Ed25519(_) => AlgId::Ed25519,
            Self::MlDsa87(_) => AlgId::MlDsa87,
            Self::SlhDsaShake256s(_) => AlgId::SlhDsaShake256s,
            Self::SlhDsaShake256f(_) => AlgId::SlhDsaShake256f,
        }
    }

    fn verify_key_integrity(&self) -> Result<(), CtaiError> {
        match self {
            Self::Ed25519(k) => k.verify_key_integrity(),
            Self::MlDsa87(k) => k.verify_key_integrity(),
            Self::SlhDsaShake256s(k) => k.verify_key_integrity(),
            Self::SlhDsaShake256f(k) => k.verify_key_integrity(),
        }
    }

    fn append_integrity_material(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&self.alg_id().to_be_bytes());
        match self {
            Self::Ed25519(k) => {
                let d = Zeroizing::new(k.key_integrity_digest());
                buf.extend_from_slice(&*d);
            }
            Self::MlDsa87(k) => {
                let d = Zeroizing::new(k.key_integrity_digest());
                buf.extend_from_slice(&*d);
            }
            Self::SlhDsaShake256s(k) => {
                let d = Zeroizing::new(k.key_integrity_digest());
                buf.extend_from_slice(&*d);
            }
            Self::SlhDsaShake256f(k) => {
                let d = Zeroizing::new(k.key_integrity_digest());
                buf.extend_from_slice(&*d);
            }
        }
    }

    fn sign_unverified<R: CtaiRng>(
        &self,
        m_prime: &[u8],
        ctx_alg: &[u8],
        rng: &mut R,
        mldsa_dual_exec: bool,
        ed_dual_exec: bool,
    ) -> Result<Vec<u8>, CtaiError> {
        match self {
            Self::Ed25519(k) => {
                if ed_dual_exec {
                    let mut s1 =
                        core::hint::black_box(k.sign_unverified(core::hint::black_box(m_prime)));
                    let mut s2 =
                        core::hint::black_box(k.sign_unverified(core::hint::black_box(m_prime)));
                    let same = ct_eq(&s1, &s2);
                    s2.zeroize();
                    if !same {
                        s1.zeroize();
                        return Err(CtaiError::FaultDetected);
                    }
                    let out = s1.to_vec();
                    s1.zeroize();
                    Ok(out)
                } else {
                    let mut s = k.sign_unverified(m_prime);
                    let out = s.to_vec();
                    s.zeroize();
                    Ok(out)
                }
            }
            Self::MlDsa87(k) => {
                let mut rand = Zeroizing::new([0u8; MLDSA_SIGN_RAND_BYTES]);
                rng.fill_bytes(&mut *rand)?;
                if mldsa_dual_exec {
                    k.sign_dual_exec_unverified(m_prime, ctx_alg, &rand)
                } else {
                    k.sign_deterministic_unverified(m_prime, ctx_alg, &rand)
                }
            }
            Self::SlhDsaShake256s(k) => {
                let mut opt_rand = Zeroizing::new([0u8; 32]);
                rng.fill_bytes(&mut *opt_rand)?;
                k.sign_deterministic_unverified(m_prime, ctx_alg, Some(&*opt_rand))
            }
            Self::SlhDsaShake256f(k) => {
                let mut opt_rand = Zeroizing::new([0u8; 32]);
                rng.fill_bytes(&mut *opt_rand)?;
                k.sign_deterministic_unverified(m_prime, ctx_alg, Some(&*opt_rand))
            }
        }
    }
}

enum PreparedSigInner {
    Rfc10073 {
        mldsa: MlDsa65PreparedKey,
        ed: Box<Ed25519PreparedKey>,
    },
    Cnsa2(MlDsa87PreparedKey),
    Composite(Vec<PreparedSigComp>),
}

impl ZeroizeOnDrop for PreparedSigInner {}

/// Pre-expanded suite-bound composite signing key (`ZeroizeOnDrop`) with `SHA3-256` DRAM
/// integrity verification (`SLasH-DSA arXiv:2509.13048`, `Islam et al. 2022`).
///
/// Pre-computes component signing keys (including the top `SLH-DSA` XMSS trees and expanded
/// `ML-DSA` secret polynomials) and caches the validated [`VerifyingKey<S>`] and a `32`-byte
/// `SHA3-256` integrity digest once, eliminating per-signature keygen overhead while verifying
/// key integrity before and after every prepared signing call.
/// Deliberately omits `Clone` and `Debug`.
#[derive(ZeroizeOnDrop)]
pub struct PreparedSigningKey<S: CompositeSigSuite> {
    inner: PreparedSigInner,
    #[zeroize(skip)]
    vk: VerifyingKey<S>,
    integrity_digest: Zeroizing<[u8; 32]>,
    #[zeroize(skip)]
    fault_breaker: FaultCircuitBreaker,
}

impl<S: CompositeSigSuite> PreparedSigningKey<S> {
    /// Expands `seed` once into a reusable composite signing key and cached [`VerifyingKey<S>`].
    pub fn from_seed(seed: &SigningSeed<S>) -> Result<Self, CtaiError> {
        let _dit = DitGuard::enter();
        let epoch = seed.key_epoch();
        let raw_seed =
            seed.export_raw_seed(&RawSeedExportAccess::acknowledge_cleartext_secret_export());

        let (inner, comp_vks) = match S::ID {
            SuiteId::CtaiInteropXWing => {
                let mut mldsa_seed = Zeroizing::new([0u8; MLDSA_SEED_BYTES]);
                let mut ed_seed = Zeroizing::new([0u8; ED25519_SEED_BYTES]);
                expand_sig_seed(raw_seed, S::ID, epoch, AlgId::MlDsa65, &mut *mldsa_seed)?;
                expand_sig_seed(raw_seed, S::ID, epoch, AlgId::Ed25519, &mut *ed_seed)?;
                let mldsa = MlDsa65PreparedKey::from_seed(&mldsa_seed);
                let ed = Box::new(Ed25519PreparedKey::from_seed(&ed_seed));
                let vks = alloc::vec![
                    (AlgId::MlDsa65, mldsa.verifying_key_bytes().to_vec()),
                    (AlgId::Ed25519, ed.verifying_key_bytes().to_vec()),
                ];
                (PreparedSigInner::Rfc10073 { mldsa, ed }, vks)
            }
            SuiteId::Cnsa2Strict => {
                let mut mldsa_seed = Zeroizing::new([0u8; MLDSA_SEED_BYTES]);
                expand_sig_seed(raw_seed, S::ID, epoch, AlgId::MlDsa87, &mut *mldsa_seed)?;
                let key = MlDsa87PreparedKey::from_seed(&mldsa_seed);
                let vks = alloc::vec![(AlgId::MlDsa87, key.verifying_key_bytes().to_vec())];
                (PreparedSigInner::Cnsa2(key), vks)
            }
            _ => {
                let mut comps = Vec::with_capacity(S::SIG_ALGS.len());
                let mut vks = Vec::with_capacity(S::SIG_ALGS.len());
                for &alg in S::SIG_ALGS {
                    let (comp, vk) = prepare_sig_component(raw_seed, S::ID, epoch, alg)?;
                    comps.push(comp);
                    vks.push((alg, vk));
                }
                (PreparedSigInner::Composite(comps), vks)
            }
        };

        let vk = build_verifying_key::<S>(epoch, &comp_vks)?;
        let integrity_digest = Zeroizing::new(Self::compute_integrity_digest(&inner, &vk));
        Ok(Self {
            inner,
            vk,
            integrity_digest,
            fault_breaker: FaultCircuitBreaker::default(),
        })
    }

    fn compute_integrity_digest(inner: &PreparedSigInner, vk: &VerifyingKey<S>) -> [u8; 32] {
        let vk_wire = vk.as_wire_bytes();
        let mut buf = Zeroizing::new(Vec::with_capacity(
            PREP_SK_INTEGRITY_DOMAIN.len() + 2 + 4 + 64 + vk_wire.len() + 128,
        ));
        buf.extend_from_slice(PREP_SK_INTEGRITY_DOMAIN);
        buf.extend_from_slice(&S::ID.to_be_bytes());
        buf.extend_from_slice(&vk.key_epoch().to_be_bytes());
        buf.extend_from_slice(vk.sig_pk_digest());
        buf.extend_from_slice(vk_wire);

        match inner {
            PreparedSigInner::Rfc10073 { mldsa, ed } => {
                let d_m = Zeroizing::new(mldsa.key_integrity_digest());
                buf.extend_from_slice(&AlgId::MlDsa65.to_be_bytes());
                buf.extend_from_slice(&*d_m);
                let d_e = Zeroizing::new(ed.key_integrity_digest());
                buf.extend_from_slice(&AlgId::Ed25519.to_be_bytes());
                buf.extend_from_slice(&*d_e);
            }
            PreparedSigInner::Cnsa2(mldsa) => {
                let d = Zeroizing::new(mldsa.key_integrity_digest());
                buf.extend_from_slice(&AlgId::MlDsa87.to_be_bytes());
                buf.extend_from_slice(&*d);
            }
            PreparedSigInner::Composite(comps) => {
                for comp in comps {
                    comp.append_integrity_material(&mut buf);
                }
            }
        }

        sha3_256(&buf)
    }

    /// Verifies in constant time that the expanded signing key material, cached `SLH-DSA` top
    /// XMSS trees, and bound [`VerifyingKey<S>`] have not experienced any DRAM / Rowhammer bit
    /// flip since [`Self::from_seed`].
    pub fn verify_key_integrity(&self) -> Result<(), CtaiError> {
        match &self.inner {
            PreparedSigInner::Rfc10073 { mldsa, ed } => {
                mldsa.verify_key_integrity()?;
                ed.verify_key_integrity()?;
            }
            PreparedSigInner::Cnsa2(mldsa) => mldsa.verify_key_integrity()?,
            PreparedSigInner::Composite(comps) => {
                for comp in comps {
                    comp.verify_key_integrity()?;
                }
            }
        }
        let live = Zeroizing::new(Self::compute_integrity_digest(&self.inner, &self.vk));
        if ct_eq(&*live, &*self.integrity_digest) {
            Ok(())
        } else {
            Err(CtaiError::FaultDetected)
        }
    }

    /// Returns the latching atomic [`FaultCircuitBreaker`] bound to this prepared signing key.
    #[inline]
    pub const fn fault_breaker(&self) -> &FaultCircuitBreaker {
        &self.fault_breaker
    }

    /// Returns the cached validated [`VerifyingKey<S>`] matching this signing key.
    #[inline]
    pub const fn verifying_key(&self) -> &VerifyingKey<S> {
        &self.vk
    }

    /// Returns the immutable key rotation epoch bound into this signing key.
    #[inline]
    pub const fn key_epoch(&self) -> u32 {
        self.vk.key_epoch()
    }
}

/// Returns `true` for Sovereign Dual-PQC suites (`0x0101`, `0x0102`, `0x0112`, `0x0113`, `0x0114`)
/// where fixed-hedged-nonce `ML-DSA` dual execution (`Meng ePrint 2026/2567`) is enabled by default.
#[inline]
const fn default_mldsa_dual_exec<S: CompositeSigSuite>() -> bool {
    S::PQ_SIG_FAMILY_COUNT >= 2
}

fn prepare_sig_component(
    root_seed: &[u8; 64],
    suite_id: SuiteId,
    epoch: u32,
    alg: AlgId,
) -> Result<(PreparedSigComp, Vec<u8>), CtaiError> {
    match alg {
        AlgId::Ed25519 => {
            let mut s = Zeroizing::new([0u8; ED25519_SEED_BYTES]);
            expand_sig_seed(root_seed, suite_id, epoch, alg, &mut *s)?;
            let k = Ed25519PreparedKey::from_seed(&s);
            let vk = k.verifying_key_bytes().to_vec();
            Ok((PreparedSigComp::Ed25519(Box::new(k)), vk))
        }
        AlgId::MlDsa87 => {
            let mut s = Zeroizing::new([0u8; MLDSA_SEED_BYTES]);
            expand_sig_seed(root_seed, suite_id, epoch, alg, &mut *s)?;
            let k = MlDsa87PreparedKey::from_seed(&s);
            let vk = k.verifying_key_bytes().to_vec();
            Ok((PreparedSigComp::MlDsa87(k), vk))
        }
        AlgId::SlhDsaShake256s => {
            let mut s = Zeroizing::new([0u8; SLHDSA256_SEED_BYTES]);
            expand_sig_seed(root_seed, suite_id, epoch, alg, &mut *s)?;
            let k = SlhDsaShake256sPreparedKey::from_seed(&s);
            let vk = k.verifying_key_bytes().to_vec();
            Ok((PreparedSigComp::SlhDsaShake256s(k), vk))
        }
        AlgId::SlhDsaShake256f => {
            let mut s = Zeroizing::new([0u8; SLHDSA256_SEED_BYTES]);
            expand_sig_seed(root_seed, suite_id, epoch, alg, &mut *s)?;
            let k = SlhDsaShake256fPreparedKey::from_seed(&s);
            let vk = k.verifying_key_bytes().to_vec();
            Ok((PreparedSigComp::SlhDsaShake256f(k), vk))
        }
        _ => Err(CtaiError::MalformedHeader),
    }
}

/// Signs `message` under `(domain, ctx)` using a pre-expanded [`PreparedSigningKey<S>`]
/// with zero per-call KeyGen, pre/post DRAM key-integrity verification, default fixed-hedged-nonce
/// `ML-DSA` dual execution on Sovereign Dual-PQC suites (`0x0101`/`0x0102`/`0x0112`/`0x0113`/`0x0114`),
/// and a single authoritative recomputed-$M'$ verify-after-sign.
pub fn sign_message_prepared<S: CompositeSigSuite, R: CtaiRng>(
    sk: &PreparedSigningKey<S>,
    domain: SigDomain,
    ctx: &[u8],
    message: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, CtaiError> {
    sign_message_prepared_inner(
        sk,
        domain,
        ctx,
        message,
        rng,
        default_mldsa_dual_exec::<S>(),
        false,
    )
}

/// Fault-hardened prepared signing forcing fixed-hedged-nonce `ML-DSA` dual execution
/// (`Meng ePrint 2026/2567`) on **any** suite (including `0x0201`, `0x0103`, and `0x0301`),
/// pre/post DRAM key-integrity verification, and hardened double-verify post-sign check.
pub fn sign_message_prepared_fault_hardened<S: CompositeSigSuite, R: CtaiRng>(
    sk: &PreparedSigningKey<S>,
    domain: SigDomain,
    ctx: &[u8],
    message: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, CtaiError> {
    sign_message_prepared_inner(sk, domain, ctx, message, rng, true, true)
}

fn sign_message_prepared_inner<S: CompositeSigSuite, R: CtaiRng>(
    sk: &PreparedSigningKey<S>,
    domain: SigDomain,
    ctx: &[u8],
    message: &[u8],
    rng: &mut R,
    mldsa_dual_exec: bool,
    hardened_verify: bool,
) -> Result<Vec<u8>, CtaiError> {
    let _dit = DitGuard::enter();
    sk.fault_breaker.guard(|| {
        if ctx.len() > MAX_SIG_CONTEXT_BYTES {
            return Err(CtaiError::InvalidKeyLength);
        }

        // Immediate pre-sign DRAM / Rowhammer integrity check across expanded key material & cached trees
        sk.verify_key_integrity()?;

        let epoch = sk.key_epoch();
        let mut comp_sigs: Vec<(AlgId, Zeroizing<Vec<u8>>)> = match &sk.inner {
            PreparedSigInner::Rfc10073 { mldsa, ed } => {
                let mut mldsa_rand = Zeroizing::new([0u8; MLDSA_SIGN_RAND_BYTES]);
                rng.fill_bytes(&mut *mldsa_rand)?;
                let rfc_ctx = build_rfc10073_scoped_ctx(domain, epoch, ctx);
                let m_prime = build_rfc10073_m_prime(message, &rfc_ctx)?;
                let sig_m = Zeroizing::new(if mldsa_dual_exec {
                    mldsa.sign_dual_exec_unverified(
                        &m_prime,
                        RFC10073_MLDSA65_ED25519_LABEL,
                        &mldsa_rand,
                    )?
                } else {
                    mldsa.sign_deterministic_unverified(
                        &m_prime,
                        RFC10073_MLDSA65_ED25519_LABEL,
                        &mldsa_rand,
                    )?
                });
                let sig_e = Zeroizing::new(if hardened_verify {
                    let mut s1 =
                        core::hint::black_box(ed.sign_unverified(core::hint::black_box(&m_prime)));
                    let mut s2 =
                        core::hint::black_box(ed.sign_unverified(core::hint::black_box(&m_prime)));
                    let same = ct_eq(&s1, &s2);
                    s2.zeroize();
                    if !same {
                        s1.zeroize();
                        return Err(CtaiError::FaultDetected);
                    }
                    let out = s1.to_vec();
                    s1.zeroize();
                    out
                } else {
                    let mut s = ed.sign_unverified(&m_prime);
                    let out = s.to_vec();
                    s.zeroize();
                    out
                });
                alloc::vec![(AlgId::MlDsa65, sig_m), (AlgId::Ed25519, sig_e)]
            }
            PreparedSigInner::Cnsa2(key) => {
                let mut mldsa_rand = Zeroizing::new([0u8; MLDSA_SIGN_RAND_BYTES]);
                rng.fill_bytes(&mut *mldsa_rand)?;
                let cnsa_ctx = build_cnsa_scoped_ctx(domain, epoch, ctx);
                let sig = Zeroizing::new(if mldsa_dual_exec {
                    key.sign_dual_exec_unverified(message, &cnsa_ctx, &mldsa_rand)?
                } else {
                    key.sign_deterministic_unverified(message, &cnsa_ctx, &mldsa_rand)?
                });
                alloc::vec![(AlgId::MlDsa87, sig)]
            }
            PreparedSigInner::Composite(comps) => {
                let m_prime =
                    build_ctai_m_prime(S::ID, sk.vk.sig_pk_digest(), domain, ctx, message)?;
                let ctx_alg = build_native_ctx_alg(S::ID);
                let mut out: Vec<(AlgId, Zeroizing<Vec<u8>>)> = Vec::with_capacity(comps.len());
                for comp in comps {
                    let sig = comp.sign_unverified(
                        &m_prime,
                        &ctx_alg,
                        rng,
                        mldsa_dual_exec,
                        hardened_verify,
                    )?;
                    out.push((comp.alg_id(), Zeroizing::new(sig)));
                }
                out
            }
        };

        let mut bundle = serialize_composite_sig(S::ID, epoch, &comp_sigs);
        for (_, sig) in comp_sigs.iter_mut() {
            sig.zeroize();
        }

        // Immediate post-sign DRAM / Rowhammer integrity check before releasing bundle
        if let Err(e) = sk.verify_key_integrity() {
            bundle.zeroize();
            return Err(e);
        }

        // Authoritative recomputed-M' verify-after-sign across the entire composite bundle
        let verify_res = if hardened_verify {
            verify_after_sign(&bundle, |b| {
                verify_message_fault_hardened(&sk.vk, domain, ctx, message, b)
            })
        } else {
            verify_after_sign(&bundle, |b| verify_message(&sk.vk, domain, ctx, message, b))
        };
        if let Err(e) = verify_res {
            bundle.zeroize();
            return Err(e);
        }
        Ok(bundle)
    })
}

/// Signs `message` under `(domain, ctx)` with default fixed-hedged-nonce `ML-DSA` dual execution
/// on Sovereign Dual-PQC suites (`0x0101`/`0x0102`/`0x0112`/`0x0113`/`0x0114`) and mandatory
/// recomputed-$M'$ verify-after-sign.
pub fn sign_message<S: CompositeSigSuite, R: CtaiRng>(
    seed: &SigningSeed<S>,
    vk: &VerifyingKey<S>,
    domain: SigDomain,
    ctx: &[u8],
    message: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, CtaiError> {
    sign_message_inner(
        seed,
        vk,
        domain,
        ctx,
        message,
        rng,
        default_mldsa_dual_exec::<S>(),
        false,
    )
}

/// Fault-hardened signing forcing fixed-hedged-nonce `ML-DSA` dual execution
/// (`Meng ePrint 2026/2567`) on **any** suite (including `0x0201`, `0x0103`, and `0x0301`)
/// plus hardened double-verify recomputed-$M'$ post-sign verification.
pub fn sign_message_fault_hardened<S: CompositeSigSuite, R: CtaiRng>(
    seed: &SigningSeed<S>,
    vk: &VerifyingKey<S>,
    domain: SigDomain,
    ctx: &[u8],
    message: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, CtaiError> {
    sign_message_inner(seed, vk, domain, ctx, message, rng, true, true)
}

#[allow(clippy::too_many_arguments)]
fn sign_message_inner<S: CompositeSigSuite, R: CtaiRng>(
    seed: &SigningSeed<S>,
    vk: &VerifyingKey<S>,
    domain: SigDomain,
    ctx: &[u8],
    message: &[u8],
    rng: &mut R,
    mldsa_dual_exec: bool,
    hardened_verify: bool,
) -> Result<Vec<u8>, CtaiError> {
    let _dit = DitGuard::enter();
    if seed.key_epoch() != vk.key_epoch() {
        return Err(CtaiError::KeyEpochExpired);
    }
    if ctx.len() > MAX_SIG_CONTEXT_BYTES {
        return Err(CtaiError::InvalidKeyLength);
    }

    let epoch = seed.key_epoch();
    let raw_seed =
        seed.export_raw_seed(&RawSeedExportAccess::acknowledge_cleartext_secret_export());
    let mut comp_sigs: Vec<(AlgId, Zeroizing<Vec<u8>>)> = match S::ID {
        SuiteId::CtaiInteropXWing => {
            let mut mldsa_seed = Zeroizing::new([0u8; MLDSA_SEED_BYTES]);
            let mut ed_seed = Zeroizing::new([0u8; ED25519_SEED_BYTES]);
            expand_sig_seed(raw_seed, S::ID, epoch, AlgId::MlDsa65, &mut *mldsa_seed)?;
            expand_sig_seed(raw_seed, S::ID, epoch, AlgId::Ed25519, &mut *ed_seed)?;
            let mut mldsa_rand = Zeroizing::new([0u8; MLDSA_SIGN_RAND_BYTES]);
            rng.fill_bytes(&mut *mldsa_rand)?;

            let rfc_ctx = build_rfc10073_scoped_ctx(domain, epoch, ctx);
            let m_prime = build_rfc10073_m_prime(message, &rfc_ctx)?;
            let sig_m = Zeroizing::new(if mldsa_dual_exec {
                MlDsa65Sig::sign_dual_exec_unverified(
                    &mldsa_seed,
                    &m_prime,
                    RFC10073_MLDSA65_ED25519_LABEL,
                    &mldsa_rand,
                )?
            } else {
                MlDsa65Sig::sign_deterministic_unverified(
                    &mldsa_seed,
                    &m_prime,
                    RFC10073_MLDSA65_ED25519_LABEL,
                    &mldsa_rand,
                )?
            });
            let sig_e = Zeroizing::new(if hardened_verify {
                let mut s1 = core::hint::black_box(Ed25519Sig::sign_unverified(
                    &ed_seed,
                    core::hint::black_box(&m_prime),
                ));
                let mut s2 = core::hint::black_box(Ed25519Sig::sign_unverified(
                    &ed_seed,
                    core::hint::black_box(&m_prime),
                ));
                let same = ct_eq(&s1, &s2);
                s2.zeroize();
                if !same {
                    s1.zeroize();
                    return Err(CtaiError::FaultDetected);
                }
                let out = s1.to_vec();
                s1.zeroize();
                out
            } else {
                let mut s = Ed25519Sig::sign_unverified(&ed_seed, &m_prime);
                let out = s.to_vec();
                s.zeroize();
                out
            });
            mldsa_seed.zeroize();
            ed_seed.zeroize();
            mldsa_rand.zeroize();

            alloc::vec![(AlgId::MlDsa65, sig_m), (AlgId::Ed25519, sig_e)]
        }
        SuiteId::Cnsa2Strict => {
            let mut mldsa_seed = Zeroizing::new([0u8; MLDSA_SEED_BYTES]);
            expand_sig_seed(raw_seed, S::ID, epoch, AlgId::MlDsa87, &mut *mldsa_seed)?;
            let mut mldsa_rand = Zeroizing::new([0u8; MLDSA_SIGN_RAND_BYTES]);
            rng.fill_bytes(&mut *mldsa_rand)?;

            let cnsa_ctx = build_cnsa_scoped_ctx(domain, epoch, ctx);
            let sig = Zeroizing::new(if mldsa_dual_exec {
                MlDsa87Sig::sign_dual_exec_unverified(&mldsa_seed, message, &cnsa_ctx, &mldsa_rand)?
            } else {
                MlDsa87Sig::sign_deterministic_unverified(
                    &mldsa_seed,
                    message,
                    &cnsa_ctx,
                    &mldsa_rand,
                )?
            });
            mldsa_seed.zeroize();
            mldsa_rand.zeroize();
            alloc::vec![(AlgId::MlDsa87, sig)]
        }
        _ => {
            let m_prime = build_ctai_m_prime(S::ID, vk.sig_pk_digest(), domain, ctx, message)?;
            let ctx_alg = build_native_ctx_alg(S::ID);
            let mut out: Vec<(AlgId, Zeroizing<Vec<u8>>)> = Vec::with_capacity(S::SIG_ALGS.len());
            for &alg in S::SIG_ALGS {
                let sig = sign_ctai_component(
                    raw_seed,
                    S::ID,
                    epoch,
                    alg,
                    &m_prime,
                    &ctx_alg,
                    rng,
                    mldsa_dual_exec,
                    hardened_verify,
                )?;
                out.push((alg, Zeroizing::new(sig)));
            }
            out
        }
    };

    let mut bundle = serialize_composite_sig(S::ID, epoch, &comp_sigs);
    for (_, sig) in comp_sigs.iter_mut() {
        sig.zeroize();
    }

    // Mandatory recomputed-M' verify-after-sign across the entire composite bundle
    let verify_res = if hardened_verify {
        verify_after_sign(&bundle, |b| {
            verify_message_fault_hardened(vk, domain, ctx, message, b)
        })
    } else {
        verify_after_sign(&bundle, |b| verify_message(vk, domain, ctx, message, b))
    };
    if let Err(e) = verify_res {
        bundle.zeroize();
        return Err(e);
    }
    Ok(bundle)
}

/// Fault-hardened double verification (`Bauer & De Santis ePrint 2025/2029`): executes two
/// independent recomputed-$M'$ verification passes through [`verify_twice_hardened`] with
/// complementary non-trivial pass tokens so a single branch-skip fault cannot force acceptance.
pub fn verify_message_fault_hardened<S: CompositeSigSuite>(
    vk: &VerifyingKey<S>,
    domain: SigDomain,
    ctx: &[u8],
    message: &[u8],
    sig_bundle: &[u8],
) -> Result<(), CtaiError> {
    verify_twice_hardened(
        || {
            verify_message(
                core::hint::black_box(vk),
                core::hint::black_box(domain),
                core::hint::black_box(ctx),
                core::hint::black_box(message),
                core::hint::black_box(sig_bundle),
            )
        },
        || {
            verify_message(
                core::hint::black_box(vk),
                core::hint::black_box(domain),
                core::hint::black_box(ctx),
                core::hint::black_box(message),
                core::hint::black_box(sig_bundle),
            )
        },
    )
}

/// Verifies a composite signature bundle against `vk`, `(domain, ctx)`, and `message`.
///
/// Every cryptographic failure collapses uniformly to [`CtaiError::AuthenticationFailed`].
pub fn verify_message<S: CompositeSigSuite>(
    vk: &VerifyingKey<S>,
    domain: SigDomain,
    ctx: &[u8],
    message: &[u8],
    sig_bundle: &[u8],
) -> Result<(), CtaiError> {
    if ctx.len() > MAX_SIG_CONTEXT_BYTES {
        return Err(CtaiError::AuthenticationFailed);
    }

    let (sig_epoch, comp_sigs) =
        parse_composite_sig::<S>(sig_bundle).map_err(|_| CtaiError::AuthenticationFailed)?;
    if sig_epoch != vk.key_epoch() {
        return Err(CtaiError::AuthenticationFailed);
    }
    let comp_vks = split_vk_components::<S>(vk.as_wire_bytes())
        .map_err(|_| CtaiError::AuthenticationFailed)?;

    match S::ID {
        SuiteId::CtaiInteropXWing => {
            let vk_m = comp_vks.first().ok_or(CtaiError::AuthenticationFailed)?;
            let vk_e = comp_vks.get(1).ok_or(CtaiError::AuthenticationFailed)?;
            let sig_m = comp_sigs.first().ok_or(CtaiError::AuthenticationFailed)?;
            let sig_e = comp_sigs.get(1).ok_or(CtaiError::AuthenticationFailed)?;

            let mut raw_pk = Vec::with_capacity(vk_m.len() + vk_e.len());
            raw_pk.extend_from_slice(vk_m);
            raw_pk.extend_from_slice(vk_e);

            let mut raw_sig = Vec::with_capacity(sig_m.len() + sig_e.len());
            raw_sig.extend_from_slice(sig_m);
            raw_sig.extend_from_slice(sig_e);

            let rfc_ctx = build_rfc10073_scoped_ctx(domain, sig_epoch, ctx);
            Rfc10073MlDsa65Ed25519::verify(&raw_pk, message, &rfc_ctx, &raw_sig)
        }
        SuiteId::Cnsa2Strict => {
            let vk_m = comp_vks.first().ok_or(CtaiError::AuthenticationFailed)?;
            let sig_m = comp_sigs.first().ok_or(CtaiError::AuthenticationFailed)?;
            let cnsa_ctx = build_cnsa_scoped_ctx(domain, sig_epoch, ctx);
            MlDsa87Sig::verify(vk_m, message, &cnsa_ctx, sig_m)
        }
        _ => {
            let m_prime = build_ctai_m_prime(S::ID, vk.sig_pk_digest(), domain, ctx, message)
                .map_err(|_| CtaiError::AuthenticationFailed)?;
            let ctx_alg = build_native_ctx_alg(S::ID);

            let mut all_ok = true;
            for ((&alg, &vk_bytes), &sig_bytes) in S::SIG_ALGS
                .iter()
                .zip(comp_vks.iter())
                .zip(comp_sigs.iter())
            {
                if verify_ctai_component(alg, vk_bytes, &m_prime, &ctx_alg, sig_bytes).is_err() {
                    all_ok = false;
                }
            }

            if all_ok {
                Ok(())
            } else {
                Err(CtaiError::AuthenticationFailed)
            }
        }
    }
}

fn expand_sig_seed(
    root_seed: &[u8; 64],
    suite_id: SuiteId,
    epoch: u32,
    alg: AlgId,
    out: &mut [u8],
) -> Result<(), CtaiError> {
    let mut kmac = Kmac256Hasher::new(root_seed, SIG_SEED_EXP_DOMAIN)?;
    kmac.update(&suite_id.to_be_bytes());
    kmac.update(&epoch.to_be_bytes());
    kmac.update(&alg.to_be_bytes());
    kmac.finalize(out);
    Ok(())
}

fn derive_component_vk(
    root_seed: &[u8; 64],
    suite_id: SuiteId,
    epoch: u32,
    alg: AlgId,
) -> Result<Vec<u8>, CtaiError> {
    match alg {
        AlgId::Ed25519 => {
            let mut s = Zeroizing::new([0u8; ED25519_SEED_BYTES]);
            expand_sig_seed(root_seed, suite_id, epoch, alg, &mut *s)?;
            let vk = Ed25519Sig::verifying_key_from_seed(&s);
            s.zeroize();
            Ok(vk.to_vec())
        }
        AlgId::MlDsa65 => {
            let mut s = Zeroizing::new([0u8; MLDSA_SEED_BYTES]);
            expand_sig_seed(root_seed, suite_id, epoch, alg, &mut *s)?;
            let vk = MlDsa65Sig::verifying_key_from_seed(&s);
            s.zeroize();
            Ok(vk)
        }
        AlgId::MlDsa87 => {
            let mut s = Zeroizing::new([0u8; MLDSA_SEED_BYTES]);
            expand_sig_seed(root_seed, suite_id, epoch, alg, &mut *s)?;
            let vk = MlDsa87Sig::verifying_key_from_seed(&s);
            s.zeroize();
            Ok(vk)
        }
        AlgId::SlhDsaShake256s => {
            let mut s = Zeroizing::new([0u8; SLHDSA256_SEED_BYTES]);
            expand_sig_seed(root_seed, suite_id, epoch, alg, &mut *s)?;
            let vk = SlhDsaShake256sSig::verifying_key_from_seed(&s);
            s.zeroize();
            Ok(vk.to_vec())
        }
        AlgId::SlhDsaShake256f => {
            let mut s = Zeroizing::new([0u8; SLHDSA256_SEED_BYTES]);
            expand_sig_seed(root_seed, suite_id, epoch, alg, &mut *s)?;
            let vk = SlhDsaShake256fSig::verifying_key_from_seed(&s);
            s.zeroize();
            Ok(vk.to_vec())
        }
        _ => Err(CtaiError::MalformedHeader),
    }
}

#[allow(clippy::too_many_arguments)]
fn sign_ctai_component<R: CtaiRng>(
    root_seed: &[u8; 64],
    suite_id: SuiteId,
    epoch: u32,
    alg: AlgId,
    m_prime: &[u8],
    ctx_alg: &[u8],
    rng: &mut R,
    mldsa_dual_exec: bool,
    ed_dual_exec: bool,
) -> Result<Vec<u8>, CtaiError> {
    match alg {
        AlgId::Ed25519 => {
            let mut s = Zeroizing::new([0u8; ED25519_SEED_BYTES]);
            expand_sig_seed(root_seed, suite_id, epoch, alg, &mut *s)?;
            let mut sig = if ed_dual_exec {
                let mut s1 = core::hint::black_box(Ed25519Sig::sign_unverified(
                    &s,
                    core::hint::black_box(m_prime),
                ));
                let mut s2 = core::hint::black_box(Ed25519Sig::sign_unverified(
                    &s,
                    core::hint::black_box(m_prime),
                ));
                s.zeroize();
                let same = ct_eq(&s1, &s2);
                s2.zeroize();
                if !same {
                    s1.zeroize();
                    return Err(CtaiError::FaultDetected);
                }
                s1
            } else {
                let sig = Ed25519Sig::sign_unverified(&s, m_prime);
                s.zeroize();
                sig
            };
            let out = sig.to_vec();
            sig.zeroize();
            Ok(out)
        }
        AlgId::MlDsa87 => {
            let mut s = Zeroizing::new([0u8; MLDSA_SEED_BYTES]);
            let mut rand = Zeroizing::new([0u8; MLDSA_SIGN_RAND_BYTES]);
            expand_sig_seed(root_seed, suite_id, epoch, alg, &mut *s)?;
            rng.fill_bytes(&mut *rand)?;
            let sig = if mldsa_dual_exec {
                MlDsa87Sig::sign_dual_exec_unverified(&s, m_prime, ctx_alg, &rand)?
            } else {
                MlDsa87Sig::sign_deterministic_unverified(&s, m_prime, ctx_alg, &rand)?
            };
            s.zeroize();
            rand.zeroize();
            Ok(sig)
        }
        AlgId::SlhDsaShake256s => {
            let mut s = Zeroizing::new([0u8; SLHDSA256_SEED_BYTES]);
            let mut opt_rand = Zeroizing::new([0u8; 32]);
            expand_sig_seed(root_seed, suite_id, epoch, alg, &mut *s)?;
            rng.fill_bytes(&mut *opt_rand)?;
            let sig = SlhDsaShake256sSig::sign_deterministic_unverified(
                &s,
                m_prime,
                ctx_alg,
                Some(&*opt_rand),
            )?;
            s.zeroize();
            opt_rand.zeroize();
            Ok(sig)
        }
        AlgId::SlhDsaShake256f => {
            let mut s = Zeroizing::new([0u8; SLHDSA256_SEED_BYTES]);
            let mut opt_rand = Zeroizing::new([0u8; 32]);
            expand_sig_seed(root_seed, suite_id, epoch, alg, &mut *s)?;
            rng.fill_bytes(&mut *opt_rand)?;
            let sig = SlhDsaShake256fSig::sign_deterministic_unverified(
                &s,
                m_prime,
                ctx_alg,
                Some(&*opt_rand),
            )?;
            s.zeroize();
            opt_rand.zeroize();
            Ok(sig)
        }
        _ => Err(CtaiError::MalformedHeader),
    }
}

fn verify_ctai_component(
    alg: AlgId,
    vk_bytes: &[u8],
    m_prime: &[u8],
    ctx_alg: &[u8],
    sig_bytes: &[u8],
) -> Result<(), CtaiError> {
    match alg {
        AlgId::Ed25519 => {
            let vk: [u8; ED25519_VK_BYTES] = vk_bytes
                .try_into()
                .map_err(|_| CtaiError::AuthenticationFailed)?;
            let sig: [u8; ED25519_SIG_BYTES] = sig_bytes
                .try_into()
                .map_err(|_| CtaiError::AuthenticationFailed)?;
            Ed25519Sig::verify(&vk, m_prime, &sig)
        }
        AlgId::MlDsa87 => MlDsa87Sig::verify(vk_bytes, m_prime, ctx_alg, sig_bytes),
        AlgId::SlhDsaShake256s => SlhDsaShake256sSig::verify(vk_bytes, m_prime, ctx_alg, sig_bytes),
        AlgId::SlhDsaShake256f => SlhDsaShake256fSig::verify(vk_bytes, m_prime, ctx_alg, sig_bytes),
        _ => Err(CtaiError::AuthenticationFailed),
    }
}

pub(crate) fn build_verifying_key<S: Suite>(
    epoch: u32,
    comp_vks: &[(AlgId, Vec<u8>)],
) -> Result<VerifyingKey<S>, CtaiError> {
    let mut wire = Vec::new();
    wire.extend_from_slice(&S::ID.to_be_bytes());
    wire.extend_from_slice(&epoch.to_be_bytes());
    for (alg, vk) in comp_vks {
        let vk_len = u32::try_from(vk.len()).map_err(|_| CtaiError::InvalidKeyLength)?;
        wire.extend_from_slice(&alg.to_be_bytes());
        wire.extend_from_slice(&vk_len.to_be_bytes());
        wire.extend_from_slice(vk);
    }
    let mut dig_in = Vec::with_capacity(13 + wire.len());
    dig_in.extend_from_slice(b"CTAI-SIGPK-v1");
    dig_in.extend_from_slice(&wire);
    let sig_pk_dig = sha3_512(&dig_in);
    VerifyingKey::from_validated_parts(wire, epoch, sig_pk_dig)
}

fn split_vk_components<S: Suite>(wire: &[u8]) -> Result<Vec<&[u8]>, CtaiError> {
    let mut cursor = wire;
    let raw_suite = read_u16_be(&mut cursor)?;
    if SuiteId::from_u16(raw_suite)? != S::ID {
        return Err(CtaiError::PolicyViolation);
    }
    let _epoch = read_u32_be(&mut cursor)?;
    let mut parts = Vec::with_capacity(S::SIG_ALGS.len());
    for &expected_alg in S::SIG_ALGS {
        let alg = AlgId::from_u16(read_u16_be(&mut cursor)?)?;
        if alg != expected_alg {
            return Err(CtaiError::MalformedHeader);
        }
        let len =
            usize::try_from(read_u32_be(&mut cursor)?).map_err(|_| CtaiError::MalformedHeader)?;
        let (expected_vk_len, _, _) = sig_sizes(alg)?;
        if len != expected_vk_len {
            return Err(CtaiError::InvalidKeyLength);
        }
        parts.push(read_exact_slice(&mut cursor, len)?);
    }
    if !cursor.is_empty() {
        return Err(CtaiError::MalformedHeader);
    }
    Ok(parts)
}

pub(crate) fn serialize_composite_sig(
    suite_id: SuiteId,
    epoch: u32,
    comp_sigs: &[(AlgId, Zeroizing<Vec<u8>>)],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&suite_id.to_be_bytes());
    out.extend_from_slice(&epoch.to_be_bytes());
    for (alg, sig) in comp_sigs {
        out.extend_from_slice(&alg.to_be_bytes());
        out.extend_from_slice(&(sig.len() as u32).to_be_bytes());
        out.extend_from_slice(sig);
    }
    out
}

fn parse_composite_sig<S: Suite>(wire: &[u8]) -> Result<(u32, Vec<&[u8]>), CtaiError> {
    let mut cursor = wire;
    let raw_suite = read_u16_be(&mut cursor)?;
    if SuiteId::from_u16(raw_suite)? != S::ID {
        return Err(CtaiError::MalformedHeader);
    }
    let epoch = read_u32_be(&mut cursor)?;
    let mut parts = Vec::with_capacity(S::SIG_ALGS.len());
    for &expected_alg in S::SIG_ALGS {
        let alg = AlgId::from_u16(read_u16_be(&mut cursor)?)?;
        if alg != expected_alg {
            return Err(CtaiError::MalformedHeader);
        }
        let len =
            usize::try_from(read_u32_be(&mut cursor)?).map_err(|_| CtaiError::MalformedHeader)?;
        let (_, expected_sig_len, _) = sig_sizes(alg)?;
        if len != expected_sig_len {
            return Err(CtaiError::InvalidKeyLength);
        }
        parts.push(read_exact_slice(&mut cursor, len)?);
    }
    if !cursor.is_empty() {
        return Err(CtaiError::MalformedHeader);
    }
    Ok((epoch, parts))
}

pub(crate) fn build_ctai_m_prime(
    suite_id: SuiteId,
    sig_pk_dig: &[u8; 64],
    domain: SigDomain,
    ctx: &[u8],
    message: &[u8],
) -> Result<Vec<u8>, CtaiError> {
    let ctx_len = u8::try_from(ctx.len()).map_err(|_| CtaiError::InvalidKeyLength)?;
    let mut msg_digest = [0u8; 64];
    shake256(message, &mut msg_digest);

    let dom = domain.as_bytes();
    let mut out = Vec::with_capacity(dom.len() + 2 + 64 + 1 + ctx.len() + 64);
    out.extend_from_slice(dom);
    out.extend_from_slice(&suite_id.to_be_bytes());
    out.extend_from_slice(sig_pk_dig);
    out.push(ctx_len);
    out.extend_from_slice(ctx);
    out.extend_from_slice(&msg_digest);
    Ok(out)
}

pub(crate) fn build_native_ctx_alg(suite_id: SuiteId) -> [u8; 13] {
    let mut buf = [0u8; 13];
    let (prefix, id_slot) = buf.split_at_mut(11);
    prefix.copy_from_slice(b"CTAI-SIG-v1");
    id_slot.copy_from_slice(&suite_id.to_be_bytes());
    buf
}

pub(crate) fn build_rfc10073_scoped_ctx(domain: SigDomain, epoch: u32, ctx: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(14 + 1 + 4 + ctx.len());
    out.extend_from_slice(b"CTAI-R10073-v1");
    out.push(domain.tag_byte());
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(ctx);
    out
}

pub(crate) fn build_rfc10073_m_prime(message: &[u8], rfc_ctx: &[u8]) -> Result<Vec<u8>, CtaiError> {
    let ctx_len = u8::try_from(rfc_ctx.len()).map_err(|_| CtaiError::InvalidKeyLength)?;
    let ph = sha512(message);

    let mut out = Vec::with_capacity(
        RFC10073_PREFIX.len() + RFC10073_MLDSA65_ED25519_LABEL.len() + 1 + rfc_ctx.len() + 64,
    );
    out.extend_from_slice(RFC10073_PREFIX);
    out.extend_from_slice(RFC10073_MLDSA65_ED25519_LABEL);
    out.push(ctx_len);
    out.extend_from_slice(rfc_ctx);
    out.extend_from_slice(&ph);
    Ok(out)
}

pub(crate) fn build_cnsa_scoped_ctx(domain: SigDomain, epoch: u32, ctx: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + 1 + 4 + ctx.len());
    out.extend_from_slice(b"CTAI-CNSA2");
    out.push(domain.tag_byte());
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(ctx);
    out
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
    use ctai_primitives::drbg::{CtaiDrbg, EntropySource};

    use super::*;

    struct TestEntropy(u8);
    impl EntropySource for TestEntropy {
        fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), CtaiError> {
            for (i, b) in dest.iter_mut().enumerate() {
                *b = self.0.wrapping_add(i as u8).wrapping_mul(37);
            }
            self.0 = self.0.wrapping_add(13);
            Ok(())
        }
    }

    #[test]
    fn prepared_signing_key_dram_flip_triggers_fault_detected_before_signing()
    -> Result<(), CtaiError> {
        let mut rng = CtaiDrbg::new_from_entropy(TestEntropy(7))?;

        // 1. 0x0102 Dual-PQC: flip 1 bit in expanded ML-DSA-87 signing key DRAM state
        let seed_0102 = SigningSeed::<CtaiSovereignMaxFrodo>::from_seed([0x21u8; 64], 1);
        let mut prep_mldsa = PreparedSigningKey::from_seed(&seed_0102)?;
        assert_eq!(prep_mldsa.verify_key_integrity(), Ok(()));
        if let PreparedSigInner::Composite(comps) = &mut prep_mldsa.inner {
            for comp in comps.iter_mut() {
                if let PreparedSigComp::MlDsa87(k) = comp {
                    k.flip_signing_key_bit_for_test(42, 0x04);
                }
            }
        }
        assert_eq!(
            prep_mldsa.verify_key_integrity(),
            Err(CtaiError::FaultDetected)
        );
        assert_eq!(
            sign_message_prepared(
                &prep_mldsa,
                SigDomain::RawDetached,
                b"ctx",
                b"payload",
                &mut rng
            ),
            Err(CtaiError::FaultDetected)
        );

        // 2. 0x0102 Dual-PQC: flip 1 bit in cached SLH-DSA-256f top XMSS tree DRAM state
        let mut prep_slh = PreparedSigningKey::from_seed(&seed_0102)?;
        assert_eq!(prep_slh.verify_key_integrity(), Ok(()));
        if let PreparedSigInner::Composite(comps) = &mut prep_slh.inner {
            for comp in comps.iter_mut() {
                if let PreparedSigComp::SlhDsaShake256f(k) = comp {
                    k.flip_cached_tree_bit_for_test(2, 0x10);
                }
            }
        }
        assert_eq!(
            prep_slh.verify_key_integrity(),
            Err(CtaiError::FaultDetected)
        );
        assert_eq!(
            sign_message_prepared(
                &prep_slh,
                SigDomain::RawDetached,
                b"ctx",
                b"payload",
                &mut rng
            ),
            Err(CtaiError::FaultDetected)
        );

        // 3. 0x0201 RFC 10073: flip 1 bit in expanded ML-DSA-65 signing key DRAM state
        let seed_0201 = SigningSeed::<CtaiInteropXWing>::from_seed([0x31u8; 64], 2);
        let mut prep_0201 = PreparedSigningKey::from_seed(&seed_0201)?;
        assert_eq!(prep_0201.verify_key_integrity(), Ok(()));
        if let PreparedSigInner::Rfc10073 { mldsa, .. } = &mut prep_0201.inner {
            mldsa.flip_signing_key_bit_for_test(100, 0x80);
        }
        assert_eq!(
            prep_0201.verify_key_integrity(),
            Err(CtaiError::FaultDetected)
        );
        assert_eq!(
            sign_message_prepared_fault_hardened(
                &prep_0201,
                SigDomain::RawDetached,
                b"ctx",
                b"payload",
                &mut rng
            ),
            Err(CtaiError::FaultDetected)
        );

        // 4. 0x0301 CNSA-2.0: flip 1 bit in integrity digest itself
        let seed_0301 = SigningSeed::<Cnsa2Strict>::from_seed([0x41u8; 64], 3);
        let mut prep_0301 = PreparedSigningKey::from_seed(&seed_0301)?;
        assert_eq!(prep_0301.verify_key_integrity(), Ok(()));
        if let Some(b) = prep_0301.integrity_digest.first_mut() {
            *b ^= 0x01;
        }
        assert_eq!(
            prep_0301.verify_key_integrity(),
            Err(CtaiError::FaultDetected)
        );
        assert_eq!(
            sign_message_prepared(
                &prep_0301,
                SigDomain::RawDetached,
                b"ctx",
                b"payload",
                &mut rng
            ),
            Err(CtaiError::FaultDetected)
        );
        Ok(())
    }

    fn assert_suite_fault_hardened_consistency<S: CompositeSigSuite>(
        seed_byte: u8,
    ) -> Result<(), CtaiError> {
        let sk = SigningSeed::<S>::from_seed([seed_byte; 64], 4);
        let vk = sig_keygen_from_seed(&sk)?;
        let prep = PreparedSigningKey::from_seed(&sk)?;
        let msg = b"ctqc fault-hardened bit-for-bit consistency check";
        let ctx = b"unit-ctx";

        let mut r1 = CtaiDrbg::new_from_entropy(TestEntropy(seed_byte))?;
        let mut r2 = CtaiDrbg::new_from_entropy(TestEntropy(seed_byte))?;
        let mut r3 = CtaiDrbg::new_from_entropy(TestEntropy(seed_byte))?;
        let mut r4 = CtaiDrbg::new_from_entropy(TestEntropy(seed_byte))?;

        let s1 = sign_message(&sk, &vk, SigDomain::RawDetached, ctx, msg, &mut r1)?;
        let s2 = sign_message_fault_hardened(&sk, &vk, SigDomain::RawDetached, ctx, msg, &mut r2)?;
        let s3 = sign_message_prepared(&prep, SigDomain::RawDetached, ctx, msg, &mut r3)?;
        let s4 =
            sign_message_prepared_fault_hardened(&prep, SigDomain::RawDetached, ctx, msg, &mut r4)?;

        assert_eq!(s1, s2);
        assert_eq!(s1, s3);
        assert_eq!(s1, s4);
        verify_message(&vk, SigDomain::RawDetached, ctx, msg, &s1)?;
        verify_message_fault_hardened(&vk, SigDomain::RawDetached, ctx, msg, &s1)?;
        Ok(())
    }

    #[test]
    fn fault_hardened_sign_and_double_verify_match_standard_across_suites() -> Result<(), CtaiError>
    {
        assert_suite_fault_hardened_consistency::<CtaiSovereignMaxFrodo>(0x12)?;
        assert_suite_fault_hardened_consistency::<CtaiSovereignBalanced>(0x13)?;
        assert_suite_fault_hardened_consistency::<CtaiInteropXWing>(0x21)?;
        assert_suite_fault_hardened_consistency::<Cnsa2Strict>(0x31)?;
        Ok(())
    }

    #[test]
    fn buff_sandwich_domain_and_ed25519_dram_integrity_and_fault_breaker_latch()
    -> Result<(), CtaiError> {
        assert_eq!(SigDomain::BuffSandwich.as_bytes(), b"CTAI-BUFF-SANDWICH-v1");
        assert_eq!(SigDomain::BuffSandwich.tag_byte(), 0x09);

        let mut rng = CtaiDrbg::new_from_entropy(TestEntropy(0x55))?;

        // 1. 0x0201 Ed25519 DRAM bit flip MUST be detected and trip the integrated FaultCircuitBreaker
        let seed_0201 = SigningSeed::<CtaiInteropXWing>::from_seed([0x61u8; 64], 5);
        let mut prep_0201 = PreparedSigningKey::from_seed(&seed_0201)?;
        assert_eq!(prep_0201.fault_breaker().observed_faults(), 0);
        assert!(!prep_0201.fault_breaker().is_tripped());
        assert_eq!(prep_0201.verify_key_integrity(), Ok(()));

        if let PreparedSigInner::Rfc10073 { ed, .. } = &mut prep_0201.inner {
            ed.flip_signing_key_bit_for_test(11, 0x02);
        }
        assert_eq!(
            prep_0201.verify_key_integrity(),
            Err(CtaiError::FaultDetected)
        );

        let threshold = prep_0201.fault_breaker().max_faults();
        for expected in 1..=threshold {
            assert_eq!(
                sign_message_prepared(
                    &prep_0201,
                    SigDomain::RawDetached,
                    b"ctx",
                    b"payload",
                    &mut rng,
                ),
                Err(CtaiError::FaultDetected)
            );
            assert_eq!(prep_0201.fault_breaker().observed_faults(), expected);
        }
        assert!(prep_0201.fault_breaker().is_tripped());

        // Repairing the flipped bit after latch MUST STILL fail closed because breaker is latched
        if let PreparedSigInner::Rfc10073 { ed, .. } = &mut prep_0201.inner {
            ed.flip_signing_key_bit_for_test(11, 0x02);
        }
        assert_eq!(prep_0201.verify_key_integrity(), Ok(()));
        assert_eq!(
            sign_message_prepared(
                &prep_0201,
                SigDomain::RawDetached,
                b"ctx",
                b"payload",
                &mut rng,
            ),
            Err(CtaiError::FaultDetected)
        );

        // 2. 0x0103 Composite Ed25519 DRAM bit flip MUST also be detected
        let seed_0103 = SigningSeed::<CtaiSovereignBalanced>::from_seed([0x62u8; 64], 6);
        let mut prep_0103 = PreparedSigningKey::from_seed(&seed_0103)?;
        assert_eq!(prep_0103.verify_key_integrity(), Ok(()));
        if let PreparedSigInner::Composite(comps) = &mut prep_0103.inner {
            for comp in comps.iter_mut() {
                if let PreparedSigComp::Ed25519(k) = comp {
                    k.flip_signing_key_bit_for_test(3, 0x80);
                }
            }
        }
        assert_eq!(
            prep_0103.verify_key_integrity(),
            Err(CtaiError::FaultDetected)
        );
        assert_eq!(
            sign_message_prepared(
                &prep_0103,
                SigDomain::RawDetached,
                b"ctx",
                b"payload",
                &mut rng,
            ),
            Err(CtaiError::FaultDetected)
        );
        assert_eq!(prep_0103.fault_breaker().observed_faults(), 1);
        Ok(())
    }
}
