//! Opt-in M5 Sandwich BUFF Signature Transform (`CTAI-BUFF-SANDWICH-v1`) and
//! Rate-Aligned `CTAI-KEM-COMB-v2` Foundation (`#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`).
//!
//! # Part 1 — Sandwich BUFF Signature Transform (`CTAI-BUFF-SANDWICH-v1`)
//! Lifts any EUF-CMA composite signature suite (`CTAI-SIG-COMB-v1`, `RFC 10073`, or `CNSA-2.0`)
//! to full **BUFF** security — **Exclusive Ownership (EO)**, **Message-Bound Signatures (MBS)**,
//! and **Non-Resignability (NR)** — inspired by `ePrint 2025/1749`:
//! 1. `h_vk = SHA3-512("CTAI-BUFF-VK-v1\0" || suite_id_be[2] || epoch_be[4] || u32_be(|vk_wire|) || vk_wire)`
//! 2. `h_msg = SHA3-512("CTAI-BUFF-MSG-v1\0" || h_vk[64] || u8(domain_tag) || u16_be(|ctx|) || ctx || u64_be(|msg|) || msg)`
//! 3. `sig_bundle = CompositeSign(sk, SigDomain::BuffSandwich, ctx, h_msg)`
//! 4. `buff_mac = KMAC256(key = h_vk[..32], custom = "CTAI-BUFF-MAC-v1", input = h_vk[32..64] || h_msg[64] || u32_be(|sig_bundle|) || sig_bundle, 48 B)`
//! 5. Wire format: `"CTAI-BUFF1\0"[11] || suite_id_be[2] || epoch_be[4] || u32_be(|sig_bundle|) || sig_bundle || buff_mac[48]`
//!
//! # Part 2 — Rate-Aligned `CTAI-KEM-COMB-v2` Foundation
//! Single-sponge rate-aligned hybrid KEM combiner matching quantum sponge indifferentiability
//! (`Alagic et al. ePrint 2025/731`) and `NIST SP 800-227` multi-KEM preservation over
//! `TurboSHAKE256` (`r = 136 B`, `c = 64 B` = 512-bit capacity):
//! - Header frame, every component shared secret `ss_i`, the transcript prefix, and every
//!   component transcript record each occupy their own dedicated `136`-byte rate-aligned block
//!   with zero cross-block secret interleaving.
//!
//! This module is strictly additive and opt-in; it makes zero changes to frozen
//! `CTAI-KEM-COMB-v1` or `CTAI-SIG-COMB-v1` wire behavior.

use alloc::vec::Vec;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use ctai_primitives::ct_eq;
use ctai_primitives::drbg::CtaiRng;
use ctai_primitives::hash::{Kmac256KeyedState, sha3_512};
use ctai_primitives::kem::dh_kem::{X448DhKem, X25519DhKem};
use ctai_primitives::kem::frodokem::{FRODO1344_MU_BYTES, FRODO1344_SALT_BYTES, FrodoKem1344Shake};
use ctai_primitives::kem::hqc256::{HQC256_MSG_BYTES, HQC256_SALT_BYTES, Hqc256Kem};
use ctai_primitives::kem::kem_sizes;
use ctai_primitives::kem::ml_kem::{MLKEM_ENCAP_RAND_BYTES, MlKem768Kem, MlKem1024Kem};
use ctai_primitives::sig::fault_guard::{verify_after_sign, verify_twice_hardened};
use ctai_primitives::turbo_hash::{
    TURBOSHAKE_DEFAULT_DOMAIN, TURBOSHAKE256_RATE, TurboShake256Hasher,
};
use ctai_primitives::{AlgId, CtaiError, DitGuard, EncapsulationKey, SuiteId, VerifyingKey};

use crate::kem_combiner::{
    ExpandedDecapsulationKey, HybridKemSuite, parse_composite_ct, split_ek_components,
};
use crate::sig_combiner::{
    CompositeSigSuite, MAX_SIG_CONTEXT_BYTES, PreparedSigningKey, SigDomain, sign_message_prepared,
    sign_message_prepared_fault_hardened, verify_message,
};
use crate::xwing::{XWING_CT_BYTES, XWING_ENCAP_RAND_BYTES, XWING_PK_BYTES, XWingKem};

/// Canonical 11-byte magic header for Sandwich BUFF signatures (`CTAI-BUFF-SANDWICH-v1`).
pub const BUFF_SANDWICH_MAGIC: &[u8; 11] = b"CTAI-BUFF1\0";

/// Length in bytes of the outer Sandwich BUFF `KMAC256` commitment tag (`48 B` / `384` bits:
/// 192-bit classical birthday and 128-bit quantum BHT collision margin on public `buff_mac`).
pub const BUFF_TAG_BYTES: usize = 48;

/// Maximum permitted inner composite signature bundle byte length (`256 KiB`).
pub const BUFF_MAX_SIG_BUNDLE_BYTES: usize = 256 * 1024;

/// Exact `TurboSHAKE256` / `Keccak-p[1600, 12]` sponge rate in bytes (`r = 136 B`, `c = 64 B`).
pub const KEM_COMB_V2_RATE_BYTES: usize = 136;

/// Canonical domain prefix for rate-aligned `CTAI-KEM-COMB-v2` header frames.
pub const KEM_COMB_V2_DOMAIN: &[u8] = b"CTAI-KEM-COMB-v2\0";

const BUFF_VK_DOMAIN: &[u8] = b"CTAI-BUFF-VK-v1\0";
const BUFF_MSG_DOMAIN: &[u8] = b"CTAI-BUFF-MSG-v1\0";
const BUFF_MAC_CUSTOM: &[u8] = b"CTAI-BUFF-MAC-v1";
const BUFF_WIRE_OVERHEAD: usize = BUFF_SANDWICH_MAGIC.len() + 2 + 4 + 4 + BUFF_TAG_BYTES;

const KEM_COMB_V2_TRANSCRIPT_PREFIX: &[u8] = b"CTAI-KEM-V2-TR\0";
const KEM_COMB_V2_MAX_COMPONENTS: usize = 4;
const KEM_COMB_V2_MAX_SECRET_BYTES: usize = 128;

const _: () = assert!(KEM_COMB_V2_RATE_BYTES == TURBOSHAKE256_RATE);
const _: () = assert!(KEM_COMB_V2_DOMAIN.len() + 2 + 4 < KEM_COMB_V2_RATE_BYTES);
const _: () = assert!(2 + 2 + KEM_COMB_V2_MAX_SECRET_BYTES <= KEM_COMB_V2_RATE_BYTES);
const _: () = assert!(KEM_COMB_V2_TRANSCRIPT_PREFIX.len() < KEM_COMB_V2_RATE_BYTES);
const _: () = assert!(2 + 4 + 64 + 64 <= KEM_COMB_V2_RATE_BYTES);

// ============================================================================
// Part 1: Sandwich BUFF Signature Transform (`CTAI-BUFF-SANDWICH-v1`)
// ============================================================================

#[inline]
const fn sig_domain_tag(domain: SigDomain) -> u8 {
    match domain {
        SigDomain::EnvelopeAttached => 0x01,
        SigDomain::SignedContainer => 0x03,
        SigDomain::RawDetached => 0x05,
        SigDomain::MerkleBatch => 0x07,
        SigDomain::BuffSandwich => 0x09,
    }
}

fn compute_buff_vk_digest<S: CompositeSigSuite>(
    vk: &VerifyingKey<S>,
) -> Result<Zeroizing<[u8; 64]>, CtaiError> {
    let vk_wire = vk.as_wire_bytes();
    let vk_len = u32::try_from(vk_wire.len()).map_err(|_| CtaiError::InvalidKeyLength)?;
    let cap = BUFF_VK_DOMAIN
        .len()
        .checked_add(2 + 4 + 4)
        .and_then(|n| n.checked_add(vk_wire.len()))
        .ok_or(CtaiError::InvalidKeyLength)?;

    let mut buf = Zeroizing::new(Vec::with_capacity(cap));
    buf.extend_from_slice(BUFF_VK_DOMAIN);
    buf.extend_from_slice(&S::ID.to_be_bytes());
    buf.extend_from_slice(&vk.key_epoch().to_be_bytes());
    buf.extend_from_slice(&vk_len.to_be_bytes());
    buf.extend_from_slice(vk_wire);

    let digest = Zeroizing::new(sha3_512(&buf));
    buf.zeroize();
    Ok(digest)
}

fn compute_buff_msg_digest(
    h_vk: &[u8; 64],
    domain: SigDomain,
    ctx: &[u8],
    message: &[u8],
) -> Result<Zeroizing<[u8; 64]>, CtaiError> {
    let ctx_len = u16::try_from(ctx.len()).map_err(|_| CtaiError::InvalidKeyLength)?;
    let msg_len = u64::try_from(message.len()).map_err(|_| CtaiError::MalformedHeader)?;
    let cap = BUFF_MSG_DOMAIN
        .len()
        .checked_add(64 + 1 + 2)
        .and_then(|n| n.checked_add(ctx.len()))
        .and_then(|n| n.checked_add(8))
        .and_then(|n| n.checked_add(message.len()))
        .ok_or(CtaiError::MalformedHeader)?;

    let mut buf = Zeroizing::new(Vec::with_capacity(cap));
    buf.extend_from_slice(BUFF_MSG_DOMAIN);
    buf.extend_from_slice(h_vk);
    buf.push(sig_domain_tag(domain));
    buf.extend_from_slice(&ctx_len.to_be_bytes());
    buf.extend_from_slice(ctx);
    buf.extend_from_slice(&msg_len.to_be_bytes());
    buf.extend_from_slice(message);

    let digest = Zeroizing::new(sha3_512(&buf));
    buf.zeroize();
    Ok(digest)
}

fn compute_buff_mac(
    h_vk: &[u8; 64],
    h_msg: &[u8; 64],
    sig_bundle: &[u8],
) -> Result<Zeroizing<[u8; BUFF_TAG_BYTES]>, CtaiError> {
    let sig_len = u32::try_from(sig_bundle.len()).map_err(|_| CtaiError::InvalidKeyLength)?;
    let sig_len_be = sig_len.to_be_bytes();
    let (vk_key, vk_suffix) = h_vk.split_at(32);

    let keyed = Kmac256KeyedState::new(vk_key, BUFF_MAC_CUSTOM)?;
    let mut mac = Zeroizing::new([0u8; BUFF_TAG_BYTES]);
    keyed.mac_parts(&[vk_suffix, h_msg, &sig_len_be, sig_bundle], &mut *mac);
    Ok(mac)
}

/// Signs `message` under `(domain, ctx)` with the Sandwich BUFF transform (`CTAI-BUFF-SANDWICH-v1`)
/// using a pre-expanded [`PreparedSigningKey<S>`], provably lifting any EUF-CMA composite signer
/// to Exclusive Ownership (EO), Message-Bound Signatures (MBS), and Non-Resignability (NR).
pub fn buff_sign_prepared<S: CompositeSigSuite, R: CtaiRng>(
    sk: &PreparedSigningKey<S>,
    domain: SigDomain,
    ctx: &[u8],
    message: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, CtaiError> {
    buff_sign_prepared_inner(sk, domain, ctx, message, rng, false)
}

/// Fault-hardened Sandwich BUFF signing forcing fixed-hedged-nonce `ML-DSA` dual execution
/// on every suite, pre/post DRAM key-integrity checks, and hardened double-verification of the
/// complete assembled BUFF wire envelope before release.
pub fn buff_sign_prepared_fault_hardened<S: CompositeSigSuite, R: CtaiRng>(
    sk: &PreparedSigningKey<S>,
    domain: SigDomain,
    ctx: &[u8],
    message: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, CtaiError> {
    buff_sign_prepared_inner(sk, domain, ctx, message, rng, true)
}

fn buff_sign_prepared_inner<S: CompositeSigSuite, R: CtaiRng>(
    sk: &PreparedSigningKey<S>,
    domain: SigDomain,
    ctx: &[u8],
    message: &[u8],
    rng: &mut R,
    hardened: bool,
) -> Result<Vec<u8>, CtaiError> {
    let _dit = DitGuard::enter();
    if domain == SigDomain::BuffSandwich {
        return Err(CtaiError::PolicyViolation);
    }
    if ctx.len() > MAX_SIG_CONTEXT_BYTES {
        return Err(CtaiError::InvalidKeyLength);
    }

    let vk = sk.verifying_key();
    let mut h_vk = compute_buff_vk_digest::<S>(vk)?;
    let mut h_msg = compute_buff_msg_digest(&h_vk, domain, ctx, message)?;

    let mut sig_bundle = if hardened {
        sign_message_prepared_fault_hardened(sk, SigDomain::BuffSandwich, ctx, &*h_msg, rng)?
    } else {
        sign_message_prepared(sk, SigDomain::BuffSandwich, ctx, &*h_msg, rng)?
    };

    if sig_bundle.is_empty() || sig_bundle.len() > BUFF_MAX_SIG_BUNDLE_BYTES {
        sig_bundle.zeroize();
        h_msg.zeroize();
        h_vk.zeroize();
        return Err(CtaiError::FaultDetected);
    }
    let sig_len = match u32::try_from(sig_bundle.len()) {
        Ok(n) => n,
        Err(_) => {
            sig_bundle.zeroize();
            h_msg.zeroize();
            h_vk.zeroize();
            return Err(CtaiError::FaultDetected);
        }
    };

    let mut buff_mac = match compute_buff_mac(&h_vk, &h_msg, &sig_bundle) {
        Ok(m) => m,
        Err(e) => {
            sig_bundle.zeroize();
            h_msg.zeroize();
            h_vk.zeroize();
            return Err(e);
        }
    };

    let total_len = match BUFF_WIRE_OVERHEAD.checked_add(sig_bundle.len()) {
        Some(n) => n,
        None => {
            buff_mac.zeroize();
            sig_bundle.zeroize();
            h_msg.zeroize();
            h_vk.zeroize();
            return Err(CtaiError::FaultDetected);
        }
    };

    let mut wire = Vec::with_capacity(total_len);
    wire.extend_from_slice(BUFF_SANDWICH_MAGIC);
    wire.extend_from_slice(&S::ID.to_be_bytes());
    wire.extend_from_slice(&sk.key_epoch().to_be_bytes());
    wire.extend_from_slice(&sig_len.to_be_bytes());
    wire.extend_from_slice(&sig_bundle);
    wire.extend_from_slice(&*buff_mac);

    buff_mac.zeroize();
    sig_bundle.zeroize();
    h_msg.zeroize();
    h_vk.zeroize();

    // Authoritative recomputed verify-after-sign over the full assembled BUFF wire signature.
    let verify_res = if hardened {
        verify_after_sign(&wire, |b| {
            buff_verify_fault_hardened(vk, domain, ctx, message, b)
        })
    } else {
        verify_after_sign(&wire, |b| buff_verify(vk, domain, ctx, message, b))
    };
    if let Err(e) = verify_res {
        wire.zeroize();
        return Err(e);
    }

    Ok(wire)
}

/// Verifies a Sandwich BUFF signature (`CTAI-BUFF-SANDWICH-v1`) against `vk`, `(domain, ctx)`,
/// and `message`.
///
/// Strictly parses magic, `suite_id`, `epoch`, bounded `sig_bundle` length, and `buff_mac`
/// with zero trailing bytes, then checks both constant-time `buff_mac` equality and inner
/// composite signature verification over recomputed `h_msg`. All failures collapse uniformly
/// to [`CtaiError::AuthenticationFailed`].
pub fn buff_verify<S: CompositeSigSuite>(
    vk: &VerifyingKey<S>,
    domain: SigDomain,
    ctx: &[u8],
    message: &[u8],
    buff_sig: &[u8],
) -> Result<(), CtaiError> {
    let _dit = DitGuard::enter();
    if domain == SigDomain::BuffSandwich || ctx.len() > MAX_SIG_CONTEXT_BYTES {
        return Err(CtaiError::AuthenticationFailed);
    }

    let (sig_bundle, wire_mac) = parse_buff_wire::<S>(buff_sig, vk.key_epoch())
        .map_err(|_| CtaiError::AuthenticationFailed)?;

    let mut h_vk = compute_buff_vk_digest::<S>(vk).map_err(|_| CtaiError::AuthenticationFailed)?;
    let mut h_msg = compute_buff_msg_digest(&h_vk, domain, ctx, message)
        .map_err(|_| CtaiError::AuthenticationFailed)?;
    let mut expected_mac =
        compute_buff_mac(&h_vk, &h_msg, sig_bundle).map_err(|_| CtaiError::AuthenticationFailed)?;

    let mac_ok = ct_eq(&*expected_mac, wire_mac);
    let sig_ok = verify_message(vk, SigDomain::BuffSandwich, ctx, &*h_msg, sig_bundle).is_ok();

    expected_mac.zeroize();
    h_msg.zeroize();
    h_vk.zeroize();

    if mac_ok && sig_ok {
        Ok(())
    } else {
        Err(CtaiError::AuthenticationFailed)
    }
}

/// Fault-hardened double verification for Sandwich BUFF signatures (`Bauer & De Santis
/// ePrint 2025/2029`): runs two independent [`buff_verify`] passes guarded by complementary
/// non-trivial verification tokens through `core::hint::black_box` barriers.
pub fn buff_verify_fault_hardened<S: CompositeSigSuite>(
    vk: &VerifyingKey<S>,
    domain: SigDomain,
    ctx: &[u8],
    message: &[u8],
    buff_sig: &[u8],
) -> Result<(), CtaiError> {
    verify_twice_hardened(
        || {
            buff_verify(
                core::hint::black_box(vk),
                core::hint::black_box(domain),
                core::hint::black_box(ctx),
                core::hint::black_box(message),
                core::hint::black_box(buff_sig),
            )
        },
        || {
            buff_verify(
                core::hint::black_box(vk),
                core::hint::black_box(domain),
                core::hint::black_box(ctx),
                core::hint::black_box(message),
                core::hint::black_box(buff_sig),
            )
        },
    )
}

fn parse_buff_wire<S: CompositeSigSuite>(
    buff_sig: &[u8],
    expected_epoch: u32,
) -> Result<(&[u8], &[u8]), CtaiError> {
    let mut cursor = buff_sig;
    let magic = read_exact_slice(&mut cursor, BUFF_SANDWICH_MAGIC.len())?;
    if !ct_eq(magic, BUFF_SANDWICH_MAGIC) {
        return Err(CtaiError::MalformedHeader);
    }

    let raw_suite = read_u16_be(&mut cursor)?;
    if SuiteId::from_u16(raw_suite)? != S::ID {
        return Err(CtaiError::PolicyViolation);
    }

    let wire_epoch = read_u32_be(&mut cursor)?;
    if wire_epoch != expected_epoch {
        return Err(CtaiError::KeyEpochExpired);
    }

    let sig_len =
        usize::try_from(read_u32_be(&mut cursor)?).map_err(|_| CtaiError::MalformedHeader)?;
    if sig_len == 0 || sig_len > BUFF_MAX_SIG_BUNDLE_BYTES {
        return Err(CtaiError::MalformedHeader);
    }

    let sig_bundle = read_exact_slice(&mut cursor, sig_len)?;
    let wire_mac = read_exact_slice(&mut cursor, BUFF_TAG_BYTES)?;
    if !cursor.is_empty() {
        return Err(CtaiError::MalformedHeader);
    }

    Ok((sig_bundle, wire_mac))
}

// ============================================================================
// Part 2: Rate-Aligned `CTAI-KEM-COMB-v2` Foundation
// ============================================================================

/// `64`-byte combined master shared secret produced by rate-aligned `CTAI-KEM-COMB-v2`.
///
/// Stored inline in [`Zeroizing`], deliberately omits `Clone` and `Debug`, and zeroizes
/// unconditionally on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct KemV2MasterSecret {
    bytes: Zeroizing<[u8; 64]>,
}

impl KemV2MasterSecret {
    /// Returns the raw `64`-byte combined master shared secret.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.bytes
    }
}

/// Rate-aligned single-sponge `CTAI-KEM-COMB-v2` combiner over `TurboSHAKE256` (`r = 136 B`,
/// `c = 64 B` = 512-bit QROM indifferentiability margin; `Alagic et al. ePrint 2025/731` +
/// `NIST SP 800-227`).
///
/// # Absorption Layout (Every Logical Unit Occupies Its Own `136`-Byte Rate Block)
/// 1. Header block (`136 B`): `"CTAI-KEM-COMB-v2\0"[17] || suite_id_be[2] || epoch_be[4] || u8(k)[1] || 0x00[112]`
/// 2. Secret blocks (`k × 136 B`): for each component `i`, `alg_id_be[2] || u16_be(|ss_i|)[2] || ss_i[1..=128] || 0x00...`
/// 3. Transcript prefix block (`136 B`): `"CTAI-KEM-V2-TR\0"[15] || u8(k)[1] || 0x00[120]`
/// 4. Component transcript blocks (`k × 136 B`): for each component `i`,
///    `alg_id_be[2] || u32_be(|ct_i|)[4] || SHA3-512(ct_i)[64] || pk_dig_i[64] || 0x00[2]`
/// 5. Finalize `TurboSHAKE256` (`domain = 0x1F`) squeezing `64` bytes into [`KemV2MasterSecret`].
pub fn combine_kem_v2(
    suite_id: SuiteId,
    epoch: u32,
    component_secrets: &[(AlgId, &[u8])],
    component_cts: &[(AlgId, &[u8])],
    component_pk_digests: &[(AlgId, [u8; 64])],
) -> Result<KemV2MasterSecret, CtaiError> {
    let _dit = DitGuard::enter();

    let comp_count = component_secrets.len();
    if comp_count == 0 || comp_count > KEM_COMB_V2_MAX_COMPONENTS {
        return Err(CtaiError::InvalidKeyLength);
    }
    if component_cts.len() != comp_count || component_pk_digests.len() != comp_count {
        return Err(CtaiError::InvalidKeyLength);
    }

    for ((alg_s, ss_i), ((alg_c, ct_i), (alg_p, _))) in component_secrets
        .iter()
        .zip(component_cts.iter().zip(component_pk_digests.iter()))
    {
        let _ = kem_sizes(*alg_s)?;
        if alg_s != alg_c || alg_s != alg_p {
            return Err(CtaiError::MalformedHeader);
        }
        if ss_i.is_empty() || ss_i.len() > KEM_COMB_V2_MAX_SECRET_BYTES {
            return Err(CtaiError::InvalidKeyLength);
        }
        if ct_i.is_empty() {
            return Err(CtaiError::InvalidKeyLength);
        }
        if u32::try_from(ct_i.len()).is_err() {
            return Err(CtaiError::MalformedHeader);
        }
    }

    for (i, (alg_a, _)) in component_secrets.iter().enumerate() {
        for (alg_b, _) in component_secrets.iter().skip(i.saturating_add(1)) {
            if alg_a == alg_b {
                return Err(CtaiError::MalformedHeader);
            }
        }
    }

    let mut sponge = TurboShake256Hasher::new();

    // 1. Header frame: exact 136-byte rate-aligned block.
    let mut header_blk = Zeroizing::new([0u8; KEM_COMB_V2_RATE_BYTES]);
    {
        let (dom_dst, rest) = header_blk.split_at_mut(KEM_COMB_V2_DOMAIN.len());
        dom_dst.copy_from_slice(KEM_COMB_V2_DOMAIN);
        let (suite_dst, rest) = rest.split_at_mut(2);
        suite_dst.copy_from_slice(&suite_id.to_be_bytes());
        let (epoch_dst, rest) = rest.split_at_mut(4);
        epoch_dst.copy_from_slice(&epoch.to_be_bytes());
        if let Some(cnt_dst) = rest.first_mut() {
            *cnt_dst = comp_count as u8;
        }
    }
    sponge.update(&*header_blk);
    header_blk.zeroize();

    // 2. Per-component secret blocks: each ss_i occupies its own 136-byte rate-aligned block.
    let mut secret_blk = Zeroizing::new([0u8; KEM_COMB_V2_RATE_BYTES]);
    for &(alg, ss_i) in component_secrets {
        secret_blk.zeroize();
        let ss_len = u16::try_from(ss_i.len()).map_err(|_| CtaiError::InvalidKeyLength)?;
        {
            let (alg_dst, rest) = secret_blk.split_at_mut(2);
            alg_dst.copy_from_slice(&alg.to_be_bytes());
            let (len_dst, rest) = rest.split_at_mut(2);
            len_dst.copy_from_slice(&ss_len.to_be_bytes());
            let (ss_dst, _) = rest.split_at_mut(ss_i.len());
            ss_dst.copy_from_slice(ss_i);
        }
        sponge.update(&*secret_blk);
        secret_blk.zeroize();
    }

    // 3. Transcript prefix block: exact 136-byte rate-aligned boundary separating secrets from transcript.
    let mut tr_prefix_blk = Zeroizing::new([0u8; KEM_COMB_V2_RATE_BYTES]);
    {
        let (pref_dst, rest) = tr_prefix_blk.split_at_mut(KEM_COMB_V2_TRANSCRIPT_PREFIX.len());
        pref_dst.copy_from_slice(KEM_COMB_V2_TRANSCRIPT_PREFIX);
        if let Some(cnt_dst) = rest.first_mut() {
            *cnt_dst = comp_count as u8;
        }
    }
    sponge.update(&*tr_prefix_blk);
    tr_prefix_blk.zeroize();

    // 4. Per-component canonical public transcript blocks (exact 136 B each).
    let mut tr_blk = Zeroizing::new([0u8; KEM_COMB_V2_RATE_BYTES]);
    for ((alg, ct_i), (_, pk_dig_i)) in component_cts.iter().zip(component_pk_digests.iter()) {
        tr_blk.zeroize();
        let ct_len = u32::try_from(ct_i.len()).map_err(|_| CtaiError::MalformedHeader)?;
        let mut ct_dig = Zeroizing::new(sha3_512(ct_i));
        {
            let (alg_dst, rest) = tr_blk.split_at_mut(2);
            alg_dst.copy_from_slice(&alg.to_be_bytes());
            let (len_dst, rest) = rest.split_at_mut(4);
            len_dst.copy_from_slice(&ct_len.to_be_bytes());
            let (ct_dig_dst, rest) = rest.split_at_mut(64);
            ct_dig_dst.copy_from_slice(&*ct_dig);
            let (pk_dig_dst, _) = rest.split_at_mut(64);
            pk_dig_dst.copy_from_slice(pk_dig_i);
        }
        ct_dig.zeroize();
        sponge.update(&*tr_blk);
        tr_blk.zeroize();
    }

    // 5. Squeeze 64-byte combined master shared secret.
    let mut out = Zeroizing::new([0u8; 64]);
    sponge.finalize_xof(TURBOSHAKE_DEFAULT_DOMAIN, &mut *out)?;
    Ok(KemV2MasterSecret { bytes: out })
}

/// Opt-in end-to-end hybrid KEM encapsulation combining component shared secrets via
/// rate-aligned [`combine_kem_v2`] (`CTAI-KEM-COMB-v2`).
///
/// Emits canonical composite wire ciphertexts matching `S::KEM_ALGS` and returns
/// `(composite_ct_wire, KemV2MasterSecret)`.
pub fn encapsulate_kem_v2<S: HybridKemSuite, R: CtaiRng>(
    ek: &EncapsulationKey<S>,
    rng: &mut R,
) -> Result<(Vec<u8>, KemV2MasterSecret), CtaiError> {
    let _dit = DitGuard::enter();
    let comp_pks = split_ek_components::<S>(ek.as_wire_bytes())?;
    let epoch = ek.key_epoch();

    match S::ID {
        SuiteId::CtaiInteropXWing => {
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
            let wire_cts = [(AlgId::X25519, ct_x), (AlgId::MlKem768, ct_m)];
            let ct_wire = serialize_composite_ct(S::ID, &wire_cts);

            let master = combine_kem_v2(
                S::ID,
                epoch,
                &[(AlgId::MlKem768, ss_xwing.as_slice())],
                &[(AlgId::MlKem768, xwing_ct.as_slice())],
                &[(AlgId::MlKem768, *ek.pk_bundle_digest())],
            )?;
            ss_xwing.zeroize();
            Ok((ct_wire, master))
        }
        SuiteId::Cnsa2Strict => {
            let pk_m = comp_pks.first().ok_or(CtaiError::InvalidKeyLength)?;
            let mut rand = Zeroizing::new([0u8; MLKEM_ENCAP_RAND_BYTES]);
            rng.fill_bytes(&mut *rand)?;
            let (ct_m, ss_m_raw) = MlKem1024Kem::encapsulate_deterministic(pk_m, &rand)?;
            rand.zeroize();
            let mut ss_m = Zeroizing::new(ss_m_raw);

            let wire_cts = [(AlgId::MlKem1024, ct_m.as_slice())];
            let ct_wire = serialize_composite_ct(S::ID, &wire_cts);
            let pk_dig = *ek
                .component_pk_digests()
                .first()
                .ok_or(CtaiError::InvalidKeyLength)?;

            let master = combine_kem_v2(
                S::ID,
                epoch,
                &[(AlgId::MlKem1024, ss_m.as_slice())],
                &[(AlgId::MlKem1024, ct_m.as_slice())],
                &[(AlgId::MlKem1024, pk_dig)],
            )?;
            ss_m.zeroize();
            Ok((ct_wire, master))
        }
        _ => {
            let mut cts_owned: Vec<(AlgId, Vec<u8>)> = Vec::with_capacity(S::KEM_ALGS.len());
            let mut secrets: Vec<(AlgId, Zeroizing<Vec<u8>>)> =
                Vec::with_capacity(S::KEM_ALGS.len());

            for (&alg, pk_bytes) in S::KEM_ALGS.iter().zip(comp_pks.iter()) {
                let (ct, ss) = encapsulate_component_v2(alg, pk_bytes, rng)?;
                cts_owned.push((alg, ct));
                secrets.push((alg, ss));
            }

            let ct_refs: Vec<(AlgId, &[u8])> =
                cts_owned.iter().map(|(a, v)| (*a, v.as_slice())).collect();
            let ct_wire = serialize_composite_ct(S::ID, &ct_refs);

            let secret_refs: Vec<(AlgId, &[u8])> =
                secrets.iter().map(|(a, s)| (*a, s.as_slice())).collect();
            let pk_digests: Vec<(AlgId, [u8; 64])> = S::KEM_ALGS
                .iter()
                .zip(ek.component_pk_digests().iter())
                .map(|(&a, &d)| (a, d))
                .collect();

            let master = combine_kem_v2(S::ID, epoch, &secret_refs, &ct_refs, &pk_digests)?;

            for (_, s) in secrets.iter_mut() {
                s.zeroize();
            }
            Ok((ct_wire, master))
        }
    }
}

/// Opt-in end-to-end hybrid KEM decapsulation using a pre-expanded [`ExpandedDecapsulationKey<S>`]
/// and combining component shared secrets via rate-aligned [`combine_kem_v2`] (`CTAI-KEM-COMB-v2`).
///
/// Preserves constant-time implicit rejection on tampered ciphertexts across all suites.
pub fn decapsulate_kem_v2_expanded<S: HybridKemSuite>(
    dk: &ExpandedDecapsulationKey<S>,
    ct_wire: &[u8],
) -> Result<KemV2MasterSecret, CtaiError> {
    let _dit = DitGuard::enter();
    let ek = dk.encapsulation_key();
    let epoch = dk.key_epoch();
    let comp_cts = parse_composite_ct::<S>(ct_wire)?;
    let mut secrets = dk.decapsulate_raw_components(&comp_cts)?;

    let res = match S::ID {
        SuiteId::CtaiInteropXWing => {
            let ct_x = comp_cts.first().ok_or(CtaiError::InvalidKeyLength)?;
            let ct_m = comp_cts.get(1).ok_or(CtaiError::InvalidKeyLength)?;
            if ct_m.len() != 1088 || ct_x.len() != 32 {
                Err(CtaiError::InvalidKeyLength)
            } else {
                let mut xwing_ct = [0u8; XWING_CT_BYTES];
                let (left, right) = xwing_ct.split_at_mut(1088);
                left.copy_from_slice(ct_m);
                right.copy_from_slice(ct_x);

                let (alg, ss_xwing) = secrets.first().ok_or(CtaiError::InvalidKeyLength)?;
                combine_kem_v2(
                    S::ID,
                    epoch,
                    &[(*alg, ss_xwing.as_slice())],
                    &[(AlgId::MlKem768, xwing_ct.as_slice())],
                    &[(AlgId::MlKem768, *ek.pk_bundle_digest())],
                )
            }
        }
        SuiteId::Cnsa2Strict => {
            let ct_m = comp_cts.first().ok_or(CtaiError::InvalidKeyLength)?;
            let (alg, ss_m) = secrets.first().ok_or(CtaiError::InvalidKeyLength)?;
            let pk_dig = *ek
                .component_pk_digests()
                .first()
                .ok_or(CtaiError::InvalidKeyLength)?;
            combine_kem_v2(
                S::ID,
                epoch,
                &[(*alg, ss_m.as_slice())],
                &[(AlgId::MlKem1024, *ct_m)],
                &[(AlgId::MlKem1024, pk_dig)],
            )
        }
        _ => {
            let secret_refs: Vec<(AlgId, &[u8])> =
                secrets.iter().map(|(a, s)| (*a, s.as_slice())).collect();
            let ct_refs: Vec<(AlgId, &[u8])> = S::KEM_ALGS
                .iter()
                .zip(comp_cts.iter())
                .map(|(&a, &c)| (a, c))
                .collect();
            let pk_digests: Vec<(AlgId, [u8; 64])> = S::KEM_ALGS
                .iter()
                .zip(ek.component_pk_digests().iter())
                .map(|(&a, &d)| (a, d))
                .collect();
            combine_kem_v2(S::ID, epoch, &secret_refs, &ct_refs, &pk_digests)
        }
    };

    for (_, s) in secrets.iter_mut() {
        s.zeroize();
    }
    res
}

fn encapsulate_component_v2<R: CtaiRng>(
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
