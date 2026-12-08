//! Dual-PQC & Balanced Composite Signatures (`CTAI-SIG-COMB-v1`, `SPEC.md` §2.3, `ADR-002`).
//!
//! - Provides **EUF-CMA** (secure if either component holds) and **Weak Non-Separability (WNS)**
//!   (`ePrint 2023/423`).
//! - Passes native `ctx_alg = "CTAI-SIG-v1" || u16be(suite_id)` into BOTH FIPS 204 `ML-DSA-87`
//!   AND FIPS 205 `SLH-DSA-SHAKE-256{s,f}` (`0x0101`/`0x0102`), delegates `0x0201` to exact
//!   [`crate::rfc10073::Rfc10073MlDsa65Ed25519`], and uses raw FIPS 204 `ML-DSA-87` for `0x0301`.
//! - Enforces mandatory recomputed-$M'$ verify-after-sign before returning any signature.

use alloc::vec::Vec;
use zeroize::{Zeroize, Zeroizing};

use ctai_primitives::drbg::CtaiRng;
use ctai_primitives::hash::{Kmac256Hasher, sha3_512, shake256};
use ctai_primitives::sig::ed25519::{
    ED25519_SEED_BYTES, ED25519_SIG_BYTES, ED25519_VK_BYTES, Ed25519Sig,
};
use ctai_primitives::sig::fault_guard::verify_after_sign;
use ctai_primitives::sig::ml_dsa::{
    MLDSA_SEED_BYTES, MLDSA_SIGN_RAND_BYTES, MlDsa65Sig, MlDsa87Sig,
};
use ctai_primitives::sig::sig_sizes;
use ctai_primitives::sig::slh_dsa::{SLHDSA256_SEED_BYTES, SlhDsaShake256fSig, SlhDsaShake256sSig};
use ctai_primitives::{
    AlgId, Cnsa2Strict, CtaiError, CtaiInteropXWing, CtaiSovereignBalanced, CtaiSovereignMaxFrodo,
    CtaiSovereignMaxHqc, DitGuard, SigningSeed, Suite, SuiteId, VerifyingKey,
};

use crate::rfc10073::Rfc10073MlDsa65Ed25519;

const SIG_SEED_EXP_DOMAIN: &[u8] = b"CTAI-SIG-SEED-v1";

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
}

impl SigDomain {
    /// Returns the normative ASCII domain tag (`SPEC.md` §2.3).
    pub const fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::EnvelopeAttached => b"CTAI-ENV-SIG-v1",
            Self::SignedContainer => b"CTAI-SIGNED-ENV-v1",
            Self::RawDetached => b"CTAI-MSG-SIG-v1",
        }
    }

    const fn tag_byte(self) -> u8 {
        match self {
            Self::EnvelopeAttached => 0x01,
            Self::SignedContainer => 0x03,
            Self::RawDetached => 0x05,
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

/// Derives the canonical epoch-bound [`VerifyingKey<S>`] from [`SigningSeed<S>`].
pub fn sig_keygen_from_seed<S: CompositeSigSuite>(
    seed: &SigningSeed<S>,
) -> Result<VerifyingKey<S>, CtaiError> {
    let _dit = DitGuard::enter();
    let epoch = seed.key_epoch();
    let mut comp_vks: Vec<(AlgId, Vec<u8>)> = Vec::with_capacity(S::SIG_ALGS.len());

    for &alg in S::SIG_ALGS {
        let vk = derive_component_vk(seed.as_seed_bytes(), S::ID, epoch, alg)?;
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

/// Signs `message` under `(domain, ctx)` with mandatory recomputed-$M'$ verify-after-sign.
pub fn sign_message<S: CompositeSigSuite, R: CtaiRng>(
    seed: &SigningSeed<S>,
    vk: &VerifyingKey<S>,
    domain: SigDomain,
    ctx: &[u8],
    message: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, CtaiError> {
    let _dit = DitGuard::enter();
    if seed.key_epoch() != vk.key_epoch() {
        return Err(CtaiError::KeyEpochExpired);
    }
    if ctx.len() > MAX_SIG_CONTEXT_BYTES {
        return Err(CtaiError::InvalidKeyLength);
    }

    let epoch = seed.key_epoch();
    let comp_sigs: Vec<(AlgId, Vec<u8>)> = match S::ID {
        SuiteId::CtaiInteropXWing => {
            let mut mldsa_seed = Zeroizing::new([0u8; MLDSA_SEED_BYTES]);
            let mut ed_seed = Zeroizing::new([0u8; ED25519_SEED_BYTES]);
            expand_sig_seed(
                seed.as_seed_bytes(),
                S::ID,
                epoch,
                AlgId::MlDsa65,
                &mut *mldsa_seed,
            )?;
            expand_sig_seed(
                seed.as_seed_bytes(),
                S::ID,
                epoch,
                AlgId::Ed25519,
                &mut *ed_seed,
            )?;
            let mut mldsa_rand = Zeroizing::new([0u8; MLDSA_SIGN_RAND_BYTES]);
            rng.fill_bytes(&mut *mldsa_rand)?;

            let rfc_ctx = build_rfc10073_scoped_ctx(domain, epoch, ctx);
            let raw_sig = Rfc10073MlDsa65Ed25519::sign_deterministic(
                &mldsa_seed,
                &ed_seed,
                message,
                &rfc_ctx,
                &mldsa_rand,
            )?;
            mldsa_seed.zeroize();
            ed_seed.zeroize();
            mldsa_rand.zeroize();

            let (sig_m, sig_e) = raw_sig.split_at(3309);
            alloc::vec![
                (AlgId::MlDsa65, sig_m.to_vec()),
                (AlgId::Ed25519, sig_e.to_vec()),
            ]
        }
        SuiteId::Cnsa2Strict => {
            let mut mldsa_seed = Zeroizing::new([0u8; MLDSA_SEED_BYTES]);
            expand_sig_seed(
                seed.as_seed_bytes(),
                S::ID,
                epoch,
                AlgId::MlDsa87,
                &mut *mldsa_seed,
            )?;
            let mut mldsa_rand = Zeroizing::new([0u8; MLDSA_SIGN_RAND_BYTES]);
            rng.fill_bytes(&mut *mldsa_rand)?;

            let cnsa_ctx = build_cnsa_scoped_ctx(domain, epoch, ctx);
            let sig = MlDsa87Sig::sign_deterministic(&mldsa_seed, message, &cnsa_ctx, &mldsa_rand)?;
            mldsa_seed.zeroize();
            mldsa_rand.zeroize();
            alloc::vec![(AlgId::MlDsa87, sig)]
        }
        _ => {
            let m_prime = build_ctai_m_prime(S::ID, vk.sig_pk_digest(), domain, ctx, message)?;
            let ctx_alg = build_native_ctx_alg(S::ID);
            let mut out = Vec::with_capacity(S::SIG_ALGS.len());
            for &alg in S::SIG_ALGS {
                let sig = sign_ctai_component(
                    seed.as_seed_bytes(),
                    S::ID,
                    epoch,
                    alg,
                    &m_prime,
                    &ctx_alg,
                    rng,
                )?;
                out.push((alg, sig));
            }
            out
        }
    };

    let bundle = serialize_composite_sig(S::ID, epoch, &comp_sigs);

    // Mandatory recomputed-M' verify-after-sign across the entire composite bundle
    verify_after_sign(&bundle, |b| verify_message(vk, domain, ctx, message, b))?;
    Ok(bundle)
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

fn sign_ctai_component<R: CtaiRng>(
    root_seed: &[u8; 64],
    suite_id: SuiteId,
    epoch: u32,
    alg: AlgId,
    m_prime: &[u8],
    ctx_alg: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, CtaiError> {
    match alg {
        AlgId::Ed25519 => {
            let mut s = Zeroizing::new([0u8; ED25519_SEED_BYTES]);
            expand_sig_seed(root_seed, suite_id, epoch, alg, &mut *s)?;
            let sig = Ed25519Sig::sign(&s, m_prime)?;
            s.zeroize();
            Ok(sig.to_vec())
        }
        AlgId::MlDsa87 => {
            let mut s = Zeroizing::new([0u8; MLDSA_SEED_BYTES]);
            let mut rand = Zeroizing::new([0u8; MLDSA_SIGN_RAND_BYTES]);
            expand_sig_seed(root_seed, suite_id, epoch, alg, &mut *s)?;
            rng.fill_bytes(&mut *rand)?;
            let sig = MlDsa87Sig::sign_deterministic(&s, m_prime, ctx_alg, &rand)?;
            s.zeroize();
            rand.zeroize();
            Ok(sig)
        }
        AlgId::SlhDsaShake256s => {
            let mut s = Zeroizing::new([0u8; SLHDSA256_SEED_BYTES]);
            let mut opt_rand = Zeroizing::new([0u8; 32]);
            expand_sig_seed(root_seed, suite_id, epoch, alg, &mut *s)?;
            rng.fill_bytes(&mut *opt_rand)?;
            let sig =
                SlhDsaShake256sSig::sign_deterministic(&s, m_prime, ctx_alg, Some(&*opt_rand))?;
            s.zeroize();
            opt_rand.zeroize();
            Ok(sig)
        }
        AlgId::SlhDsaShake256f => {
            let mut s = Zeroizing::new([0u8; SLHDSA256_SEED_BYTES]);
            let mut opt_rand = Zeroizing::new([0u8; 32]);
            expand_sig_seed(root_seed, suite_id, epoch, alg, &mut *s)?;
            rng.fill_bytes(&mut *opt_rand)?;
            let sig =
                SlhDsaShake256fSig::sign_deterministic(&s, m_prime, ctx_alg, Some(&*opt_rand))?;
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

fn build_verifying_key<S: Suite>(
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

fn serialize_composite_sig(
    suite_id: SuiteId,
    epoch: u32,
    comp_sigs: &[(AlgId, Vec<u8>)],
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

fn build_ctai_m_prime(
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

fn build_native_ctx_alg(suite_id: SuiteId) -> [u8; 13] {
    let mut buf = [0u8; 13];
    let (prefix, id_slot) = buf.split_at_mut(11);
    prefix.copy_from_slice(b"CTAI-SIG-v1");
    id_slot.copy_from_slice(&suite_id.to_be_bytes());
    buf
}

fn build_rfc10073_scoped_ctx(domain: SigDomain, epoch: u32, ctx: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(14 + 1 + 4 + ctx.len());
    out.extend_from_slice(b"CTAI-R10073-v1");
    out.push(domain.tag_byte());
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(ctx);
    out
}

fn build_cnsa_scoped_ctx(domain: SigDomain, epoch: u32, ctx: &[u8]) -> Vec<u8> {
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
