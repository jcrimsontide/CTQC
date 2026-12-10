//! Zero-MPC Split-Custody Hybrid KEM & Composite Signature Composition.
//!
//! Enables placing distinct component private keys in separate trust boundaries (for example,
//! `ML-KEM-1024` / `ML-DSA-87` inside an HSM or KMS and `FrodoKEM-1344` + `X448` / `SLH-DSA`
//! inside an independent enclave or host) with **zero shared root seed**, **zero MPC rounds**,
//! and **100% bit-for-bit wire compatibility** with `CTAI-KEM-COMB-v1`, `X-Wing`,
//! `CTAI-SIG-COMB-v1`, `RFC 10073`, and `CNSA-2.0`.

use alloc::boxed::Box;
use alloc::vec::Vec;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use ctai_primitives::ct_eq;
use ctai_primitives::drbg::CtaiRng;
use ctai_primitives::hash::{Kmac256Hasher, sha3_256};
use ctai_primitives::kem::dh_kem::{X448DhKem, X25519DhKem};
use ctai_primitives::kem::frodokem::{
    FRODO1344_SEED_BYTES, Frodo1344ExpandedKey, FrodoKem1344Shake,
};
use ctai_primitives::kem::hqc256::{HQC256_SEED_BYTES, Hqc256ExpandedKey, Hqc256Kem};
use ctai_primitives::kem::kem_sizes;
use ctai_primitives::kem::ml_kem::{
    MLKEM_SEED_BYTES, MlKem768ExpandedKey, MlKem768Kem, MlKem1024ExpandedKey, MlKem1024Kem,
};
use ctai_primitives::sig::ed25519::{ED25519_SEED_BYTES, Ed25519PreparedKey, Ed25519Sig};
use ctai_primitives::sig::fault_guard::verify_after_sign;
use ctai_primitives::sig::ml_dsa::{
    MLDSA_SEED_BYTES, MLDSA_SIGN_RAND_BYTES, MlDsa65PreparedKey, MlDsa65Sig, MlDsa87PreparedKey,
    MlDsa87Sig,
};
use ctai_primitives::sig::sig_sizes;
use ctai_primitives::sig::slh_dsa::{
    SLHDSA256_SEED_BYTES, SlhDsaShake256fPreparedKey, SlhDsaShake256fSig,
    SlhDsaShake256sPreparedKey, SlhDsaShake256sSig,
};
use ctai_primitives::{AlgId, CtaiError, DitGuard, EncapsulationKey, SuiteId, VerifyingKey};

use crate::kem_combiner::{
    HybridKemSuite, SharedSecretMaster, bind_xwing_ss, build_encapsulation_key, build_transcript,
    combine_two_stage, parse_composite_ct, split_ek_components,
};
use crate::rfc10073::RFC10073_MLDSA65_ED25519_LABEL;
use crate::sig_combiner::{
    CompositeSigSuite, MAX_SIG_CONTEXT_BYTES, SigDomain, build_cnsa_scoped_ctx, build_ctai_m_prime,
    build_native_ctx_alg, build_rfc10073_m_prime, build_rfc10073_scoped_ctx, build_verifying_key,
    serialize_composite_sig, verify_message, verify_message_fault_hardened,
};
use crate::xwing::XWING_LABEL;

const SPLIT_COMP_SEED_DOMAIN: &[u8] = b"CTAI-SPLIT-COMP-v1";

/// Independent `64`-byte per-component seed (`ZeroizeOnDrop`) generated inside an isolated
/// custody domain with zero shared root seed across components.
///
/// Deliberately omits `Clone` and `Debug` to prevent accidental secret duplication or logging.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ComponentSeed {
    #[zeroize(skip)]
    alg: AlgId,
    seed: [u8; 64],
}

impl ComponentSeed {
    /// Wraps an independent `64`-byte seed bound to component algorithm `alg`.
    pub const fn new(alg: AlgId, seed: [u8; 64]) -> Self {
        Self { alg, seed }
    }

    /// Returns the algorithm identifier bound to this independent component seed.
    #[inline]
    pub const fn alg(&self) -> AlgId {
        self.alg
    }

    /// Returns the raw `64`-byte seed slice.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 64] {
        &self.seed
    }
}

/// Zero-MPC split-custody KEM decapsulation backend.
///
/// Each component algorithm `alg` in `S::KEM_ALGS` may live in a completely separate security
/// boundary (e.g., `ML-KEM-1024` in an HSM/KMS and `FrodoKEM-1344` + `X448` in an enclave)
/// with no shared root seed.
///
/// # `X-Wing` (`0x0201`) Note
/// For `SuiteId::CtaiInteropXWing`, `decapsulate_component(AlgId::X25519, ct_x)` MUST return
/// raw RFC 7748 `X25519(sk_x, ct_x)` (`X25519DhKem::raw_dh`) per `draft-connolly-cfrg-xwing-kem-11`
/// §5.5, whereas CTAI hybrid suites (`0x0103`) apply constant-time KMAC256 implicit rejection.
pub trait SplitKemCustody<S: HybridKemSuite> {
    /// Returns the immutable key rotation epoch bound into this custody set.
    fn key_epoch(&self) -> u32;

    /// Returns the canonical composite [`EncapsulationKey<S>`] assembled from all component public keys.
    fn encapsulation_key(&self) -> &EncapsulationKey<S>;

    /// Decapsulates a single component ciphertext `component_ct` for `alg`, returning the
    /// component shared secret wrapped in [`Zeroizing`].
    fn decapsulate_component(
        &self,
        alg: AlgId,
        component_ct: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CtaiError>;
}

/// Decapsulates canonical `kem_ct_wire` across split-custody component holders with zero MPC
/// rounds, combining component shared secrets via the exact suite combiner (`CTAI-KEM-COMB-v1`,
/// `X-Wing`, or `CNSA-2.0`).
pub fn decapsulate_split_custody<S: HybridKemSuite, C: SplitKemCustody<S>>(
    custody: &C,
    kem_ct_wire: &[u8],
) -> Result<SharedSecretMaster, CtaiError> {
    let _dit = DitGuard::enter();
    let ek = custody.encapsulation_key();
    let epoch = custody.key_epoch();
    if epoch != ek.key_epoch() {
        return Err(CtaiError::KeyEpochExpired);
    }

    let comp_cts = parse_composite_ct::<S>(kem_ct_wire)?;

    match S::ID {
        SuiteId::CtaiInteropXWing => {
            let ct_x = comp_cts.first().ok_or(CtaiError::InvalidKeyLength)?;
            let ct_m = comp_cts.get(1).ok_or(CtaiError::InvalidKeyLength)?;
            if ct_x.len() != 32 || ct_m.len() != 1088 {
                return Err(CtaiError::InvalidKeyLength);
            }

            let ek_parts = split_ek_components::<S>(ek.as_wire_bytes())?;
            let pk_x_slice = ek_parts.first().ok_or(CtaiError::InvalidKeyLength)?;
            let pk_x: [u8; 32] = (*pk_x_slice)
                .try_into()
                .map_err(|_| CtaiError::InvalidKeyLength)?;
            let ct_x_arr: [u8; 32] = (*ct_x)
                .try_into()
                .map_err(|_| CtaiError::InvalidKeyLength)?;

            let mut ss_x_vec = custody.decapsulate_component(AlgId::X25519, ct_x)?;
            let mut ss_m_vec = custody.decapsulate_component(AlgId::MlKem768, ct_m)?;

            let mut ss_x: Zeroizing<[u8; 32]> = match ss_x_vec.as_slice().try_into() {
                Ok(a) => Zeroizing::new(a),
                Err(_) => {
                    ss_x_vec.zeroize();
                    ss_m_vec.zeroize();
                    return Err(CtaiError::InvalidKeyLength);
                }
            };
            let mut ss_m: Zeroizing<[u8; 32]> = match ss_m_vec.as_slice().try_into() {
                Ok(a) => Zeroizing::new(a),
                Err(_) => {
                    ss_x.zeroize();
                    ss_x_vec.zeroize();
                    ss_m_vec.zeroize();
                    return Err(CtaiError::InvalidKeyLength);
                }
            };
            ss_x_vec.zeroize();
            ss_m_vec.zeroize();

            // Exact X-Wing SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel)
            let mut xwing_in = Zeroizing::new([0u8; 32 + 32 + 32 + 32 + 6]);
            let (a, rem) = xwing_in.split_at_mut(32);
            a.copy_from_slice(&*ss_m);
            let (b, rem) = rem.split_at_mut(32);
            b.copy_from_slice(&*ss_x);
            ss_m.zeroize();
            ss_x.zeroize();
            let (c, rem) = rem.split_at_mut(32);
            c.copy_from_slice(&ct_x_arr);
            let (d, label) = rem.split_at_mut(32);
            d.copy_from_slice(&pk_x);
            label.copy_from_slice(&XWING_LABEL);

            let mut ss_xwing = Zeroizing::new(sha3_256(&*xwing_in));
            xwing_in.zeroize();

            let ct_refs = [(AlgId::X25519, *ct_x), (AlgId::MlKem768, *ct_m)];
            let transcript = build_transcript(S::ID, epoch, &ct_refs, ek.component_pk_digests())?;
            let ss_master = bind_xwing_ss(&ss_xwing, &transcript);
            ss_xwing.zeroize();
            Ok(ss_master)
        }
        SuiteId::Cnsa2Strict => {
            let ct_m = comp_cts.first().ok_or(CtaiError::InvalidKeyLength)?;
            let mut ss_m_vec = custody.decapsulate_component(AlgId::MlKem1024, ct_m)?;
            let ss_m: Zeroizing<[u8; 32]> = match ss_m_vec.as_slice().try_into() {
                Ok(arr) => Zeroizing::new(arr),
                Err(_) => {
                    ss_m_vec.zeroize();
                    return Err(CtaiError::InvalidKeyLength);
                }
            };
            ss_m_vec.zeroize();
            Ok(SharedSecretMaster::from_32(&ss_m))
        }
        _ => {
            let mut secrets: Vec<(AlgId, Zeroizing<Vec<u8>>)> =
                Vec::with_capacity(S::KEM_ALGS.len());
            let mut ct_refs: Vec<(AlgId, &[u8])> = Vec::with_capacity(S::KEM_ALGS.len());

            for (&alg, &ct_bytes) in S::KEM_ALGS.iter().zip(comp_cts.iter()) {
                let (_, _, expected_ss_len, _) = kem_sizes(alg)?;
                let mut ss_i = custody.decapsulate_component(alg, ct_bytes)?;
                if ss_i.len() != expected_ss_len {
                    ss_i.zeroize();
                    for (_, s) in secrets.iter_mut() {
                        s.zeroize();
                    }
                    return Err(CtaiError::InvalidKeyLength);
                }
                secrets.push((alg, ss_i));
                ct_refs.push((alg, ct_bytes));
            }

            let transcript = build_transcript(S::ID, epoch, &ct_refs, ek.component_pk_digests())?;
            let ss_master = combine_two_stage(&secrets, &transcript)?;
            for (_, s) in secrets.iter_mut() {
                s.zeroize();
            }
            Ok(ss_master)
        }
    }
}

/// Zero-MPC split-custody composite signature backend.
///
/// Each signature component algorithm `alg` in `S::SIG_ALGS` may reside in an isolated signer
/// (e.g., `ML-DSA-87` in an HSM and `SLH-DSA` in a separate signing enclave) with zero shared
/// root seed and zero interactive rounds.
pub trait SplitSigCustody<S: CompositeSigSuite> {
    /// Returns the immutable key rotation epoch bound into this custody set.
    fn key_epoch(&self) -> u32;

    /// Returns the canonical composite [`VerifyingKey<S>`] assembled from all component verifying keys.
    fn verifying_key(&self) -> &VerifyingKey<S>;

    /// Signs canonical component representative `m_prime` under component context `ctx` using `alg`.
    fn sign_component<R: CtaiRng>(
        &self,
        alg: AlgId,
        m_prime: &[u8],
        ctx: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, CtaiError>;

    /// Fault-hardened component signing hook invoked by [`sign_split_custody_fault_hardened`].
    ///
    /// Local backends such as [`LocalSplitSigCustody`] override this method to enforce fixed-hedged-nonce
    /// dual execution on `ML-DSA-65`/`ML-DSA-87`, deterministic dual execution on `Ed25519`, and
    /// pre/post DRAM key-integrity verification.
    ///
    /// Default implementation for external backends runs deterministic `Ed25519` twice with
    /// constant-time comparison and delegates other algorithms to [`Self::sign_component`].
    fn sign_component_fault_hardened<R: CtaiRng>(
        &self,
        alg: AlgId,
        m_prime: &[u8],
        ctx: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, CtaiError> {
        if alg == AlgId::Ed25519 {
            let mut s1 = core::hint::black_box(self.sign_component(
                alg,
                core::hint::black_box(m_prime),
                core::hint::black_box(ctx),
                rng,
            )?);
            let mut s2 = core::hint::black_box(self.sign_component(
                alg,
                core::hint::black_box(m_prime),
                core::hint::black_box(ctx),
                rng,
            )?);
            let same = ct_eq(&s1, &s2);
            s2.zeroize();
            if !same {
                s1.zeroize();
                return Err(CtaiError::FaultDetected);
            }
            Ok(s1)
        } else {
            self.sign_component(alg, m_prime, ctx, rng)
        }
    }
}

/// Signs `message` under `(domain, ctx)` across split-custody component signers with zero MPC
/// rounds, assembles the canonical composite wire signature, and enforces mandatory recomputed-$M'$
/// [`verify_after_sign`] before releasing the bundle.
pub fn sign_split_custody<S: CompositeSigSuite, C: SplitSigCustody<S>, R: CtaiRng>(
    custody: &C,
    domain: SigDomain,
    ctx: &[u8],
    message: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, CtaiError> {
    sign_split_custody_inner(custody, domain, ctx, message, rng, false)
}

/// Fault-hardened split-custody signing that verifies the assembled composite wire signature via
/// [`verify_message_fault_hardened`] (`Bauer & De Santis ePrint 2025/2029`) before release.
pub fn sign_split_custody_fault_hardened<
    S: CompositeSigSuite,
    C: SplitSigCustody<S>,
    R: CtaiRng,
>(
    custody: &C,
    domain: SigDomain,
    ctx: &[u8],
    message: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, CtaiError> {
    sign_split_custody_inner(custody, domain, ctx, message, rng, true)
}

fn sign_split_custody_inner<S: CompositeSigSuite, C: SplitSigCustody<S>, R: CtaiRng>(
    custody: &C,
    domain: SigDomain,
    ctx: &[u8],
    message: &[u8],
    rng: &mut R,
    hardened_verify: bool,
) -> Result<Vec<u8>, CtaiError> {
    let _dit = DitGuard::enter();
    let vk = custody.verifying_key();
    let epoch = custody.key_epoch();
    if epoch != vk.key_epoch() {
        return Err(CtaiError::KeyEpochExpired);
    }
    if ctx.len() > MAX_SIG_CONTEXT_BYTES {
        return Err(CtaiError::InvalidKeyLength);
    }

    let mut comp_sigs: Vec<(AlgId, Zeroizing<Vec<u8>>)> = Vec::with_capacity(S::SIG_ALGS.len());
    let invoke_sign =
        |alg: AlgId, m_prime: &[u8], comp_ctx: &[u8], rng: &mut R| -> Result<Vec<u8>, CtaiError> {
            if hardened_verify {
                custody.sign_component_fault_hardened(alg, m_prime, comp_ctx, rng)
            } else {
                custody.sign_component(alg, m_prime, comp_ctx, rng)
            }
        };

    match S::ID {
        SuiteId::CtaiInteropXWing => {
            let rfc_ctx = build_rfc10073_scoped_ctx(domain, epoch, ctx);
            let m_prime = build_rfc10073_m_prime(message, &rfc_ctx)?;
            let sig_m = Zeroizing::new(invoke_sign(
                AlgId::MlDsa65,
                &m_prime,
                RFC10073_MLDSA65_ED25519_LABEL,
                rng,
            )?);
            let sig_e = Zeroizing::new(invoke_sign(AlgId::Ed25519, &m_prime, &[], rng)?);
            comp_sigs.push((AlgId::MlDsa65, sig_m));
            comp_sigs.push((AlgId::Ed25519, sig_e));
        }
        SuiteId::Cnsa2Strict => {
            let cnsa_ctx = build_cnsa_scoped_ctx(domain, epoch, ctx);
            let sig_m = Zeroizing::new(invoke_sign(AlgId::MlDsa87, message, &cnsa_ctx, rng)?);
            comp_sigs.push((AlgId::MlDsa87, sig_m));
        }
        _ => {
            let m_prime = build_ctai_m_prime(S::ID, vk.sig_pk_digest(), domain, ctx, message)?;
            let ctx_alg = build_native_ctx_alg(S::ID);
            for &alg in S::SIG_ALGS {
                let sig = Zeroizing::new(invoke_sign(alg, &m_prime, &ctx_alg, rng)?);
                comp_sigs.push((alg, sig));
            }
        }
    }

    for (alg, sig) in &comp_sigs {
        let (_, expected_sig_len, _) = sig_sizes(*alg)?;
        if sig.len() != expected_sig_len {
            for (_, s) in comp_sigs.iter_mut() {
                s.zeroize();
            }
            return Err(CtaiError::FaultDetected);
        }
    }

    let mut bundle = serialize_composite_sig(S::ID, epoch, &comp_sigs);
    for (_, sig) in comp_sigs.iter_mut() {
        sig.zeroize();
    }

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

/// Independent per-component key derivation and public-key bundle assembly helper with zero
/// shared root seed across components.
pub struct IndependentComponentKeygen;

impl IndependentComponentKeygen {
    /// Derives a single KEM component public key from its own independent `64`-byte seed.
    pub fn kem_public_key_from_component_seed(
        suite_id: SuiteId,
        epoch: u32,
        alg: AlgId,
        comp_seed: &[u8; 64],
    ) -> Result<Vec<u8>, CtaiError> {
        let _dit = DitGuard::enter();
        match alg {
            AlgId::X25519 => {
                let mut s = Zeroizing::new([0u8; 32]);
                derive_independent_seed(comp_seed, suite_id, epoch, alg, 0x00, &mut *s)?;
                Ok(X25519DhKem::public_key_from_seed(&s).to_vec())
            }
            AlgId::X448 => {
                let mut s = Zeroizing::new([0u8; 56]);
                derive_independent_seed(comp_seed, suite_id, epoch, alg, 0x00, &mut *s)?;
                Ok(X448DhKem::public_key_from_seed(&s).to_vec())
            }
            AlgId::MlKem768 => {
                let mut s = Zeroizing::new([0u8; MLKEM_SEED_BYTES]);
                derive_independent_seed(comp_seed, suite_id, epoch, alg, 0x00, &mut *s)?;
                Ok(MlKem768Kem::public_key_from_seed(&s))
            }
            AlgId::MlKem1024 => {
                let mut s = Zeroizing::new([0u8; MLKEM_SEED_BYTES]);
                derive_independent_seed(comp_seed, suite_id, epoch, alg, 0x00, &mut *s)?;
                Ok(MlKem1024Kem::public_key_from_seed(&s))
            }
            AlgId::Hqc256 => {
                let mut s = Zeroizing::new([0u8; HQC256_SEED_BYTES]);
                derive_independent_seed(comp_seed, suite_id, epoch, alg, 0x00, &mut *s)?;
                Ok(Hqc256Kem::public_key_from_seed(&s))
            }
            AlgId::FrodoKem1344Shake => {
                let mut s = Zeroizing::new([0u8; FRODO1344_SEED_BYTES]);
                derive_independent_seed(comp_seed, suite_id, epoch, alg, 0x00, &mut *s)?;
                Ok(FrodoKem1344Shake::public_key_from_seed(&s))
            }
            _ => Err(CtaiError::MalformedHeader),
        }
    }

    /// Derives a single signature component verifying key from its own independent `64`-byte seed.
    pub fn sig_verifying_key_from_component_seed(
        suite_id: SuiteId,
        epoch: u32,
        alg: AlgId,
        comp_seed: &[u8; 64],
    ) -> Result<Vec<u8>, CtaiError> {
        let _dit = DitGuard::enter();
        match alg {
            AlgId::Ed25519 => {
                let mut s = Zeroizing::new([0u8; ED25519_SEED_BYTES]);
                derive_independent_seed(comp_seed, suite_id, epoch, alg, 0x00, &mut *s)?;
                Ok(Ed25519Sig::verifying_key_from_seed(&s).to_vec())
            }
            AlgId::MlDsa65 => {
                let mut s = Zeroizing::new([0u8; MLDSA_SEED_BYTES]);
                derive_independent_seed(comp_seed, suite_id, epoch, alg, 0x00, &mut *s)?;
                Ok(MlDsa65Sig::verifying_key_from_seed(&s))
            }
            AlgId::MlDsa87 => {
                let mut s = Zeroizing::new([0u8; MLDSA_SEED_BYTES]);
                derive_independent_seed(comp_seed, suite_id, epoch, alg, 0x00, &mut *s)?;
                Ok(MlDsa87Sig::verifying_key_from_seed(&s))
            }
            AlgId::SlhDsaShake256s => {
                let mut s = Zeroizing::new([0u8; SLHDSA256_SEED_BYTES]);
                derive_independent_seed(comp_seed, suite_id, epoch, alg, 0x00, &mut *s)?;
                Ok(SlhDsaShake256sSig::verifying_key_from_seed(&s).to_vec())
            }
            AlgId::SlhDsaShake256f => {
                let mut s = Zeroizing::new([0u8; SLHDSA256_SEED_BYTES]);
                derive_independent_seed(comp_seed, suite_id, epoch, alg, 0x00, &mut *s)?;
                Ok(SlhDsaShake256fSig::verifying_key_from_seed(&s).to_vec())
            }
            _ => Err(CtaiError::MalformedHeader),
        }
    }

    /// Assembles and validates a canonical [`EncapsulationKey<S>`] from independently generated
    /// component public keys in canonical `S::KEM_ALGS` order.
    pub fn assemble_encapsulation_key<S: HybridKemSuite>(
        epoch: u32,
        comp_pks: &[(AlgId, Vec<u8>)],
    ) -> Result<EncapsulationKey<S>, CtaiError> {
        if comp_pks.len() != S::KEM_ALGS.len() {
            return Err(CtaiError::InvalidKeyLength);
        }
        for (&expected_alg, (alg, pk)) in S::KEM_ALGS.iter().zip(comp_pks.iter()) {
            if *alg != expected_alg {
                return Err(CtaiError::MalformedHeader);
            }
            let (expected_pk_len, _, _, _) = kem_sizes(*alg)?;
            if pk.len() != expected_pk_len {
                return Err(CtaiError::InvalidKeyLength);
            }
        }
        build_encapsulation_key::<S>(epoch, comp_pks)
    }

    /// Assembles and validates a canonical [`VerifyingKey<S>`] from independently generated
    /// component verifying keys in canonical `S::SIG_ALGS` order.
    pub fn assemble_verifying_key<S: CompositeSigSuite>(
        epoch: u32,
        comp_vks: &[(AlgId, Vec<u8>)],
    ) -> Result<VerifyingKey<S>, CtaiError> {
        if comp_vks.len() != S::SIG_ALGS.len() {
            return Err(CtaiError::InvalidKeyLength);
        }
        for (&expected_alg, (alg, vk)) in S::SIG_ALGS.iter().zip(comp_vks.iter()) {
            if *alg != expected_alg {
                return Err(CtaiError::MalformedHeader);
            }
            let (expected_vk_len, _, _) = sig_sizes(*alg)?;
            if vk.len() != expected_vk_len {
                return Err(CtaiError::InvalidKeyLength);
            }
        }
        build_verifying_key::<S>(epoch, comp_vks)
    }
}

#[derive(ZeroizeOnDrop)]
enum LocalKemComponent {
    X25519 {
        sk: Zeroizing<[u8; 32]>,
        reject_seed: Zeroizing<[u8; 32]>,
        #[zeroize(skip)]
        raw_dh_only: bool,
    },
    X448 {
        sk: Zeroizing<[u8; 56]>,
        reject_seed: Zeroizing<[u8; 32]>,
    },
    MlKem768(MlKem768ExpandedKey),
    MlKem1024(MlKem1024ExpandedKey),
    Hqc256(Hqc256ExpandedKey),
    Frodo1344(Frodo1344ExpandedKey),
}

impl LocalKemComponent {
    fn alg_id(&self) -> AlgId {
        match self {
            Self::X25519 { .. } => AlgId::X25519,
            Self::X448 { .. } => AlgId::X448,
            Self::MlKem768(_) => AlgId::MlKem768,
            Self::MlKem1024(_) => AlgId::MlKem1024,
            Self::Hqc256(_) => AlgId::Hqc256,
            Self::Frodo1344(_) => AlgId::FrodoKem1344Shake,
        }
    }

    fn decapsulate(&self, ct_bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
        match self {
            Self::X25519 {
                sk,
                reject_seed,
                raw_dh_only,
            } => {
                let ct: [u8; 32] = ct_bytes
                    .try_into()
                    .map_err(|_| CtaiError::InvalidKeyLength)?;
                let ss = Zeroizing::new(if *raw_dh_only {
                    X25519DhKem::raw_dh(sk, &ct)
                } else {
                    X25519DhKem::decapsulate(sk, reject_seed, &ct)
                });
                Ok(Zeroizing::new(ss.to_vec()))
            }
            Self::X448 { sk, reject_seed } => {
                let ct: [u8; 56] = ct_bytes
                    .try_into()
                    .map_err(|_| CtaiError::InvalidKeyLength)?;
                let ss = Zeroizing::new(X448DhKem::decapsulate(sk, reject_seed, &ct));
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
                let ss = Zeroizing::new(k.decapsulate(ct_bytes)?);
                Ok(Zeroizing::new(ss.to_vec()))
            }
        }
    }
}

/// Reference local split-custody KEM holder (`ZeroizeOnDrop`) initialized from distinct,
/// independent `64`-byte per-component seeds with zero shared root seed.
///
/// Deliberately omits `Clone` and `Debug`.
#[derive(ZeroizeOnDrop)]
pub struct LocalSplitKemCustody<S: HybridKemSuite> {
    components: Vec<LocalKemComponent>,
    #[zeroize(skip)]
    ek: EncapsulationKey<S>,
}

impl<S: HybridKemSuite> LocalSplitKemCustody<S> {
    /// Expands distinct independent per-component `64`-byte seeds (in exact `S::KEM_ALGS` order)
    /// into a local split-custody KEM holder and validated [`EncapsulationKey<S>`].
    pub fn from_independent_seeds(epoch: u32, seeds: &[ComponentSeed]) -> Result<Self, CtaiError> {
        let _dit = DitGuard::enter();
        if seeds.len() != S::KEM_ALGS.len() {
            return Err(CtaiError::InvalidKeyLength);
        }

        let mut components = Vec::with_capacity(S::KEM_ALGS.len());
        let mut comp_pks = Vec::with_capacity(S::KEM_ALGS.len());
        let raw_x25519 = matches!(S::ID, SuiteId::CtaiInteropXWing);

        for (&expected_alg, seed) in S::KEM_ALGS.iter().zip(seeds.iter()) {
            if seed.alg() != expected_alg {
                return Err(CtaiError::MalformedHeader);
            }
            let (comp, pk) = match expected_alg {
                AlgId::X25519 => {
                    let mut sk = Zeroizing::new([0u8; 32]);
                    let mut reject_seed = Zeroizing::new([0u8; 32]);
                    derive_independent_seed(
                        seed.as_bytes(),
                        S::ID,
                        epoch,
                        expected_alg,
                        0x00,
                        &mut *sk,
                    )?;
                    derive_independent_seed(
                        seed.as_bytes(),
                        S::ID,
                        epoch,
                        expected_alg,
                        0xFF,
                        &mut *reject_seed,
                    )?;
                    let pk = X25519DhKem::public_key_from_seed(&sk).to_vec();
                    (
                        LocalKemComponent::X25519 {
                            sk,
                            reject_seed,
                            raw_dh_only: raw_x25519,
                        },
                        pk,
                    )
                }
                AlgId::X448 => {
                    let mut sk = Zeroizing::new([0u8; 56]);
                    let mut reject_seed = Zeroizing::new([0u8; 32]);
                    derive_independent_seed(
                        seed.as_bytes(),
                        S::ID,
                        epoch,
                        expected_alg,
                        0x00,
                        &mut *sk,
                    )?;
                    derive_independent_seed(
                        seed.as_bytes(),
                        S::ID,
                        epoch,
                        expected_alg,
                        0xFF,
                        &mut *reject_seed,
                    )?;
                    let pk = X448DhKem::public_key_from_seed(&sk).to_vec();
                    (LocalKemComponent::X448 { sk, reject_seed }, pk)
                }
                AlgId::MlKem768 => {
                    let mut s = Zeroizing::new([0u8; MLKEM_SEED_BYTES]);
                    derive_independent_seed(
                        seed.as_bytes(),
                        S::ID,
                        epoch,
                        expected_alg,
                        0x00,
                        &mut *s,
                    )?;
                    let k = MlKem768ExpandedKey::from_seed(&s);
                    let pk = k.public_key_bytes().to_vec();
                    (LocalKemComponent::MlKem768(k), pk)
                }
                AlgId::MlKem1024 => {
                    let mut s = Zeroizing::new([0u8; MLKEM_SEED_BYTES]);
                    derive_independent_seed(
                        seed.as_bytes(),
                        S::ID,
                        epoch,
                        expected_alg,
                        0x00,
                        &mut *s,
                    )?;
                    let k = MlKem1024ExpandedKey::from_seed(&s);
                    let pk = k.public_key_bytes().to_vec();
                    (LocalKemComponent::MlKem1024(k), pk)
                }
                AlgId::Hqc256 => {
                    let mut s = Zeroizing::new([0u8; HQC256_SEED_BYTES]);
                    derive_independent_seed(
                        seed.as_bytes(),
                        S::ID,
                        epoch,
                        expected_alg,
                        0x00,
                        &mut *s,
                    )?;
                    let k = Hqc256ExpandedKey::from_seed(&s);
                    let pk = k.public_key_bytes().to_vec();
                    (LocalKemComponent::Hqc256(k), pk)
                }
                AlgId::FrodoKem1344Shake => {
                    let mut s = Zeroizing::new([0u8; FRODO1344_SEED_BYTES]);
                    derive_independent_seed(
                        seed.as_bytes(),
                        S::ID,
                        epoch,
                        expected_alg,
                        0x00,
                        &mut *s,
                    )?;
                    let k = Frodo1344ExpandedKey::from_seed(&s);
                    let pk = k.public_key_bytes().to_vec();
                    (LocalKemComponent::Frodo1344(k), pk)
                }
                _ => return Err(CtaiError::MalformedHeader),
            };
            components.push(comp);
            comp_pks.push((expected_alg, pk));
        }

        let ek = IndependentComponentKeygen::assemble_encapsulation_key::<S>(epoch, &comp_pks)?;
        Ok(Self { components, ek })
    }
}

impl<S: HybridKemSuite> SplitKemCustody<S> for LocalSplitKemCustody<S> {
    #[inline]
    fn key_epoch(&self) -> u32 {
        self.ek.key_epoch()
    }

    #[inline]
    fn encapsulation_key(&self) -> &EncapsulationKey<S> {
        &self.ek
    }

    fn decapsulate_component(
        &self,
        alg: AlgId,
        component_ct: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
        for comp in &self.components {
            if comp.alg_id() == alg {
                return comp.decapsulate(component_ct);
            }
        }
        Err(CtaiError::MalformedHeader)
    }
}

enum LocalSigComponent {
    Ed25519(Box<Ed25519PreparedKey>),
    MlDsa65(MlDsa65PreparedKey),
    MlDsa87(MlDsa87PreparedKey),
    SlhDsaShake256s(SlhDsaShake256sPreparedKey),
    SlhDsaShake256f(SlhDsaShake256fPreparedKey),
}

impl ZeroizeOnDrop for LocalSigComponent {}

impl LocalSigComponent {
    fn alg_id(&self) -> AlgId {
        match self {
            Self::Ed25519(_) => AlgId::Ed25519,
            Self::MlDsa65(_) => AlgId::MlDsa65,
            Self::MlDsa87(_) => AlgId::MlDsa87,
            Self::SlhDsaShake256s(_) => AlgId::SlhDsaShake256s,
            Self::SlhDsaShake256f(_) => AlgId::SlhDsaShake256f,
        }
    }

    fn verify_key_integrity(&self) -> Result<(), CtaiError> {
        match self {
            Self::Ed25519(k) => k.verify_key_integrity(),
            Self::MlDsa65(k) => k.verify_key_integrity(),
            Self::MlDsa87(k) => k.verify_key_integrity(),
            Self::SlhDsaShake256s(k) => k.verify_key_integrity(),
            Self::SlhDsaShake256f(k) => k.verify_key_integrity(),
        }
    }

    fn sign<R: CtaiRng>(
        &self,
        m_prime: &[u8],
        ctx: &[u8],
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
            Self::MlDsa65(k) => {
                let mut rand = Zeroizing::new([0u8; MLDSA_SIGN_RAND_BYTES]);
                rng.fill_bytes(&mut *rand)?;
                if mldsa_dual_exec {
                    k.sign_dual_exec_unverified(m_prime, ctx, &rand)
                } else {
                    k.sign_deterministic_unverified(m_prime, ctx, &rand)
                }
            }
            Self::MlDsa87(k) => {
                let mut rand = Zeroizing::new([0u8; MLDSA_SIGN_RAND_BYTES]);
                rng.fill_bytes(&mut *rand)?;
                if mldsa_dual_exec {
                    k.sign_dual_exec_unverified(m_prime, ctx, &rand)
                } else {
                    k.sign_deterministic_unverified(m_prime, ctx, &rand)
                }
            }
            Self::SlhDsaShake256s(k) => {
                let mut opt_rand = Zeroizing::new([0u8; 32]);
                rng.fill_bytes(&mut *opt_rand)?;
                k.sign_deterministic_unverified(m_prime, ctx, Some(&*opt_rand))
            }
            Self::SlhDsaShake256f(k) => {
                let mut opt_rand = Zeroizing::new([0u8; 32]);
                rng.fill_bytes(&mut *opt_rand)?;
                k.sign_deterministic_unverified(m_prime, ctx, Some(&*opt_rand))
            }
        }
    }
}

/// Reference local split-custody signature holder (`ZeroizeOnDrop`) initialized from distinct,
/// independent `64`-byte per-component seeds with zero shared root seed.
///
/// Deliberately omits `Clone` and `Debug`.
#[derive(ZeroizeOnDrop)]
pub struct LocalSplitSigCustody<S: CompositeSigSuite> {
    components: Vec<LocalSigComponent>,
    #[zeroize(skip)]
    vk: VerifyingKey<S>,
}

impl<S: CompositeSigSuite> LocalSplitSigCustody<S> {
    /// Expands distinct independent per-component `64`-byte seeds (in exact `S::SIG_ALGS` order)
    /// into a local split-custody signer and validated [`VerifyingKey<S>`].
    pub fn from_independent_seeds(epoch: u32, seeds: &[ComponentSeed]) -> Result<Self, CtaiError> {
        let _dit = DitGuard::enter();
        if seeds.len() != S::SIG_ALGS.len() {
            return Err(CtaiError::InvalidKeyLength);
        }

        let mut components = Vec::with_capacity(S::SIG_ALGS.len());
        let mut comp_vks = Vec::with_capacity(S::SIG_ALGS.len());

        for (&expected_alg, seed) in S::SIG_ALGS.iter().zip(seeds.iter()) {
            if seed.alg() != expected_alg {
                return Err(CtaiError::MalformedHeader);
            }
            let (comp, vk) = match expected_alg {
                AlgId::Ed25519 => {
                    let mut s = Zeroizing::new([0u8; ED25519_SEED_BYTES]);
                    derive_independent_seed(
                        seed.as_bytes(),
                        S::ID,
                        epoch,
                        expected_alg,
                        0x00,
                        &mut *s,
                    )?;
                    let k = Ed25519PreparedKey::from_seed(&s);
                    let vk = k.verifying_key_bytes().to_vec();
                    (LocalSigComponent::Ed25519(Box::new(k)), vk)
                }
                AlgId::MlDsa65 => {
                    let mut s = Zeroizing::new([0u8; MLDSA_SEED_BYTES]);
                    derive_independent_seed(
                        seed.as_bytes(),
                        S::ID,
                        epoch,
                        expected_alg,
                        0x00,
                        &mut *s,
                    )?;
                    let k = MlDsa65PreparedKey::from_seed(&s);
                    let vk = k.verifying_key_bytes().to_vec();
                    (LocalSigComponent::MlDsa65(k), vk)
                }
                AlgId::MlDsa87 => {
                    let mut s = Zeroizing::new([0u8; MLDSA_SEED_BYTES]);
                    derive_independent_seed(
                        seed.as_bytes(),
                        S::ID,
                        epoch,
                        expected_alg,
                        0x00,
                        &mut *s,
                    )?;
                    let k = MlDsa87PreparedKey::from_seed(&s);
                    let vk = k.verifying_key_bytes().to_vec();
                    (LocalSigComponent::MlDsa87(k), vk)
                }
                AlgId::SlhDsaShake256s => {
                    let mut s = Zeroizing::new([0u8; SLHDSA256_SEED_BYTES]);
                    derive_independent_seed(
                        seed.as_bytes(),
                        S::ID,
                        epoch,
                        expected_alg,
                        0x00,
                        &mut *s,
                    )?;
                    let k = SlhDsaShake256sPreparedKey::from_seed(&s);
                    let vk = k.verifying_key_bytes().to_vec();
                    (LocalSigComponent::SlhDsaShake256s(k), vk)
                }
                AlgId::SlhDsaShake256f => {
                    let mut s = Zeroizing::new([0u8; SLHDSA256_SEED_BYTES]);
                    derive_independent_seed(
                        seed.as_bytes(),
                        S::ID,
                        epoch,
                        expected_alg,
                        0x00,
                        &mut *s,
                    )?;
                    let k = SlhDsaShake256fPreparedKey::from_seed(&s);
                    let vk = k.verifying_key_bytes().to_vec();
                    (LocalSigComponent::SlhDsaShake256f(k), vk)
                }
                _ => return Err(CtaiError::MalformedHeader),
            };
            components.push(comp);
            comp_vks.push((expected_alg, vk));
        }

        let vk = IndependentComponentKeygen::assemble_verifying_key::<S>(epoch, &comp_vks)?;
        Ok(Self { components, vk })
    }
}

impl<S: CompositeSigSuite> SplitSigCustody<S> for LocalSplitSigCustody<S> {
    #[inline]
    fn key_epoch(&self) -> u32 {
        self.vk.key_epoch()
    }

    #[inline]
    fn verifying_key(&self) -> &VerifyingKey<S> {
        &self.vk
    }

    fn sign_component<R: CtaiRng>(
        &self,
        alg: AlgId,
        m_prime: &[u8],
        ctx: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, CtaiError> {
        let mldsa_dual = S::PQ_SIG_FAMILY_COUNT >= 2;
        for comp in &self.components {
            if comp.alg_id() == alg {
                return comp.sign(m_prime, ctx, rng, mldsa_dual, false);
            }
        }
        Err(CtaiError::MalformedHeader)
    }

    fn sign_component_fault_hardened<R: CtaiRng>(
        &self,
        alg: AlgId,
        m_prime: &[u8],
        ctx: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, CtaiError> {
        for comp in &self.components {
            if comp.alg_id() == alg {
                comp.verify_key_integrity()?;
                let mut sig = comp.sign(m_prime, ctx, rng, true, true)?;
                if let Err(e) = comp.verify_key_integrity() {
                    sig.zeroize();
                    return Err(e);
                }
                return Ok(sig);
            }
        }
        Err(CtaiError::MalformedHeader)
    }
}

fn derive_independent_seed(
    comp_seed: &[u8; 64],
    suite_id: SuiteId,
    epoch: u32,
    alg: AlgId,
    role: u8,
    out: &mut [u8],
) -> Result<(), CtaiError> {
    let mut kmac = Kmac256Hasher::new(comp_seed, SPLIT_COMP_SEED_DOMAIN)?;
    kmac.update(&suite_id.to_be_bytes());
    kmac.update(&epoch.to_be_bytes());
    kmac.update(&alg.to_be_bytes());
    kmac.update(&[role]);
    kmac.finalize(out);
    Ok(())
}

#[cfg(test)]
mod tests {
    use ctai_primitives::drbg::{CtaiDrbg, EntropySource};
    use ctai_primitives::{
        Cnsa2Strict, CtaiInteropXWing, CtaiSovereignMaxFrodo, CtaiSovereignMaxHqc,
    };

    use crate::kem_combiner::encapsulate;
    use crate::sig_combiner::{verify_message, verify_message_fault_hardened};

    use super::*;

    struct TestEntropy(u8);
    impl EntropySource for TestEntropy {
        fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), CtaiError> {
            for (i, b) in dest.iter_mut().enumerate() {
                *b = self.0.wrapping_add(i as u8).wrapping_mul(29);
            }
            self.0 = self.0.wrapping_add(17);
            Ok(())
        }
    }

    fn run_kem_split_roundtrip<S: HybridKemSuite>(seed_base: u8) -> Result<(), CtaiError> {
        let mut rng = CtaiDrbg::new_from_entropy(TestEntropy(seed_base))?;
        let seeds: Vec<ComponentSeed> = S::KEM_ALGS
            .iter()
            .enumerate()
            .map(|(idx, &alg)| {
                let mut raw = [0u8; 64];
                for (j, b) in raw.iter_mut().enumerate() {
                    *b = seed_base
                        .wrapping_add((idx as u8).wrapping_mul(59))
                        .wrapping_add(j as u8);
                }
                ComponentSeed::new(alg, raw)
            })
            .collect();

        let custody = LocalSplitKemCustody::<S>::from_independent_seeds(7, &seeds)?;
        let (ct_wire, ss_encap) = encapsulate(custody.encapsulation_key(), &mut rng)?;
        let ss_decap = decapsulate_split_custody(&custody, &ct_wire)?;
        assert_eq!(ss_encap.as_bytes(), ss_decap.as_bytes());
        Ok(())
    }

    fn run_sig_split_roundtrip<S: CompositeSigSuite>(seed_base: u8) -> Result<(), CtaiError> {
        let mut rng = CtaiDrbg::new_from_entropy(TestEntropy(seed_base))?;
        let seeds: Vec<ComponentSeed> = S::SIG_ALGS
            .iter()
            .enumerate()
            .map(|(idx, &alg)| {
                let mut raw = [0u8; 64];
                for (j, b) in raw.iter_mut().enumerate() {
                    *b = seed_base
                        .wrapping_add((idx as u8).wrapping_mul(71))
                        .wrapping_add(j as u8);
                }
                ComponentSeed::new(alg, raw)
            })
            .collect();

        let custody = LocalSplitSigCustody::<S>::from_independent_seeds(7, &seeds)?;
        let msg = b"zero-mpc split-custody canonical signature payload";
        let ctx = b"split-custody-ctx";

        let sig_wire = sign_split_custody(&custody, SigDomain::RawDetached, ctx, msg, &mut rng)?;
        verify_message(
            custody.verifying_key(),
            SigDomain::RawDetached,
            ctx,
            msg,
            &sig_wire,
        )?;
        verify_message_fault_hardened(
            custody.verifying_key(),
            SigDomain::RawDetached,
            ctx,
            msg,
            &sig_wire,
        )?;
        Ok(())
    }

    #[test]
    fn split_custody_kem_roundtrips_across_all_primary_suites() -> Result<(), CtaiError> {
        run_kem_split_roundtrip::<CtaiSovereignMaxFrodo>(0x12)?;
        run_kem_split_roundtrip::<CtaiInteropXWing>(0x21)?;
        run_kem_split_roundtrip::<CtaiSovereignMaxHqc>(0x11)?;
        run_kem_split_roundtrip::<Cnsa2Strict>(0x31)?;
        Ok(())
    }

    #[test]
    fn split_custody_sig_roundtrips_across_all_primary_suites() -> Result<(), CtaiError> {
        run_sig_split_roundtrip::<CtaiSovereignMaxFrodo>(0x42)?;
        run_sig_split_roundtrip::<CtaiInteropXWing>(0x51)?;
        run_sig_split_roundtrip::<CtaiSovereignMaxHqc>(0x41)?;
        run_sig_split_roundtrip::<Cnsa2Strict>(0x61)?;
        Ok(())
    }

    struct FaultyHsmSigCustody<S: CompositeSigSuite> {
        inner: LocalSplitSigCustody<S>,
        corrupt_alg: AlgId,
    }

    impl<S: CompositeSigSuite> SplitSigCustody<S> for FaultyHsmSigCustody<S> {
        fn key_epoch(&self) -> u32 {
            self.inner.key_epoch()
        }

        fn verifying_key(&self) -> &VerifyingKey<S> {
            self.inner.verifying_key()
        }

        fn sign_component<R: CtaiRng>(
            &self,
            alg: AlgId,
            m_prime: &[u8],
            ctx: &[u8],
            rng: &mut R,
        ) -> Result<Vec<u8>, CtaiError> {
            let mut sig = self.inner.sign_component(alg, m_prime, ctx, rng)?;
            if alg == self.corrupt_alg
                && let Some(byte) = sig.get_mut(16)
            {
                *byte ^= 0x01;
            }
            Ok(sig)
        }
    }

    #[test]
    fn split_custody_sig_catches_faulty_hsm_component_with_fault_detected() -> Result<(), CtaiError>
    {
        let mut rng = CtaiDrbg::new_from_entropy(TestEntropy(0x88))?;
        let seeds_0102 = [
            ComponentSeed::new(AlgId::MlDsa87, [0xAAu8; 64]),
            ComponentSeed::new(AlgId::SlhDsaShake256f, [0xBBu8; 64]),
        ];

        // Corrupt ML-DSA-87 component returned by simulated HSM -> FaultDetected
        let faulty_mldsa = FaultyHsmSigCustody {
            inner: LocalSplitSigCustody::<CtaiSovereignMaxFrodo>::from_independent_seeds(
                3,
                &seeds_0102,
            )?,
            corrupt_alg: AlgId::MlDsa87,
        };
        assert_eq!(
            sign_split_custody(
                &faulty_mldsa,
                SigDomain::RawDetached,
                b"hsm",
                b"tx-payload",
                &mut rng
            ),
            Err(CtaiError::FaultDetected)
        );

        // Corrupt SLH-DSA-256f component returned by simulated enclave -> FaultDetected
        let faulty_slh = FaultyHsmSigCustody {
            inner: LocalSplitSigCustody::<CtaiSovereignMaxFrodo>::from_independent_seeds(
                3,
                &seeds_0102,
            )?,
            corrupt_alg: AlgId::SlhDsaShake256f,
        };
        assert_eq!(
            sign_split_custody(
                &faulty_slh,
                SigDomain::RawDetached,
                b"hsm",
                b"tx-payload",
                &mut rng
            ),
            Err(CtaiError::FaultDetected)
        );

        // Corrupt Ed25519 component in 0x0201 RFC 10073 -> FaultDetected
        let seeds_0201 = [
            ComponentSeed::new(AlgId::MlDsa65, [0xCCu8; 64]),
            ComponentSeed::new(AlgId::Ed25519, [0xDDu8; 64]),
        ];
        let faulty_ed = FaultyHsmSigCustody {
            inner: LocalSplitSigCustody::<CtaiInteropXWing>::from_independent_seeds(
                4,
                &seeds_0201,
            )?,
            corrupt_alg: AlgId::Ed25519,
        };
        assert_eq!(
            sign_split_custody_fault_hardened(
                &faulty_ed,
                SigDomain::RawDetached,
                b"hsm",
                b"tx-payload",
                &mut rng
            ),
            Err(CtaiError::FaultDetected)
        );
        Ok(())
    }

    struct CountingDualExecCustody<S: CompositeSigSuite> {
        inner: LocalSplitSigCustody<S>,
        ed_calls: core::cell::Cell<u32>,
        mldsa_calls: core::cell::Cell<u32>,
        flip_first_ed: bool,
    }

    impl<S: CompositeSigSuite> SplitSigCustody<S> for CountingDualExecCustody<S> {
        fn key_epoch(&self) -> u32 {
            self.inner.key_epoch()
        }

        fn verifying_key(&self) -> &VerifyingKey<S> {
            self.inner.verifying_key()
        }

        fn sign_component<R: CtaiRng>(
            &self,
            alg: AlgId,
            m_prime: &[u8],
            ctx: &[u8],
            rng: &mut R,
        ) -> Result<Vec<u8>, CtaiError> {
            let mut sig = self.inner.sign_component(alg, m_prime, ctx, rng)?;
            if alg == AlgId::Ed25519 {
                let n = self.ed_calls.get().saturating_add(1);
                self.ed_calls.set(n);
                if self.flip_first_ed
                    && n == 1
                    && let Some(b) = sig.first_mut()
                {
                    *b ^= 0x01;
                }
            } else if alg == AlgId::MlDsa65 {
                self.mldsa_calls
                    .set(self.mldsa_calls.get().saturating_add(1));
            }
            Ok(sig)
        }
    }

    #[test]
    fn split_custody_0201_fault_hardened_enforces_ed25519_and_mldsa65_dual_exec_and_dram_checks()
    -> Result<(), CtaiError> {
        let seeds_0201 = [
            ComponentSeed::new(AlgId::MlDsa65, [0x1Cu8; 64]),
            ComponentSeed::new(AlgId::Ed25519, [0x2Du8; 64]),
        ];

        // 1. Custom SplitSigCustody<CtaiInteropXWing>: hardened mode runs Ed25519 twice and
        // catches transient 1-shot disagreement between executions.
        let counting = CountingDualExecCustody {
            inner: LocalSplitSigCustody::<CtaiInteropXWing>::from_independent_seeds(
                5,
                &seeds_0201,
            )?,
            ed_calls: core::cell::Cell::new(0),
            mldsa_calls: core::cell::Cell::new(0),
            flip_first_ed: false,
        };
        let mut rng1 = CtaiDrbg::new_from_entropy(TestEntropy(0x44))?;
        let sig_hard = sign_split_custody_fault_hardened(
            &counting,
            SigDomain::RawDetached,
            b"dual-ctx",
            b"dual-payload",
            &mut rng1,
        )?;
        assert_eq!(counting.ed_calls.get(), 2);
        assert_eq!(counting.mldsa_calls.get(), 1);
        verify_message_fault_hardened(
            counting.verifying_key(),
            SigDomain::RawDetached,
            b"dual-ctx",
            b"dual-payload",
            &sig_hard,
        )?;

        let transient_fault = CountingDualExecCustody {
            inner: LocalSplitSigCustody::<CtaiInteropXWing>::from_independent_seeds(
                5,
                &seeds_0201,
            )?,
            ed_calls: core::cell::Cell::new(0),
            mldsa_calls: core::cell::Cell::new(0),
            flip_first_ed: true,
        };
        assert_eq!(
            sign_split_custody_fault_hardened(
                &transient_fault,
                SigDomain::RawDetached,
                b"dual-ctx",
                b"dual-payload",
                &mut rng1,
            ),
            Err(CtaiError::FaultDetected)
        );
        assert_eq!(transient_fault.ed_calls.get(), 2);

        // 2. LocalSplitSigCustody<CtaiInteropXWing>: hardened mode matches standard output with
        // identical deterministic RNG and catches 1-bit DRAM flips in ML-DSA-65 or Ed25519.
        let mut local =
            LocalSplitSigCustody::<CtaiInteropXWing>::from_independent_seeds(5, &seeds_0201)?;
        let mut r_std =
            CtaiDrbg::from_deterministic_seeds([0x91u8; 64], [0x82u8; 32], TestEntropy(0x11));
        let mut r_hard =
            CtaiDrbg::from_deterministic_seeds([0x91u8; 64], [0x82u8; 32], TestEntropy(0x11));
        let sig_local_std = sign_split_custody(
            &local,
            SigDomain::RawDetached,
            b"local-ctx",
            b"local-msg",
            &mut r_std,
        )?;
        let sig_local_hard = sign_split_custody_fault_hardened(
            &local,
            SigDomain::RawDetached,
            b"local-ctx",
            b"local-msg",
            &mut r_hard,
        )?;
        assert_eq!(sig_local_std, sig_local_hard);

        for comp in &mut local.components {
            if let LocalSigComponent::Ed25519(k) = comp {
                k.flip_signing_key_bit_for_test(5, 0x08);
            }
        }
        assert_eq!(
            sign_split_custody_fault_hardened(
                &local,
                SigDomain::RawDetached,
                b"local-ctx",
                b"local-msg",
                &mut r_hard,
            ),
            Err(CtaiError::FaultDetected)
        );

        let mut local_mldsa =
            LocalSplitSigCustody::<CtaiInteropXWing>::from_independent_seeds(5, &seeds_0201)?;
        for comp in &mut local_mldsa.components {
            if let LocalSigComponent::MlDsa65(k) = comp {
                k.flip_signing_key_bit_for_test(19, 0x04);
            }
        }
        assert_eq!(
            sign_split_custody_fault_hardened(
                &local_mldsa,
                SigDomain::RawDetached,
                b"local-ctx",
                b"local-msg",
                &mut r_hard,
            ),
            Err(CtaiError::FaultDetected)
        );
        Ok(())
    }
}
