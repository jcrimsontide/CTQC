//! Envelope Type `0x08 = SeekableArchive` (`CTAI-RAAE-MERKLE-v1`): `FLOE`-style per-chunk
//! key-committing AEAD + `Bao`/RFC 9162 `TurboSHAKE256` Merkle tree for `$O(\log_2 N)$`
//! authenticated random-access range decryption (`#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`).
//!
//! Enables random-access range reads over multi-gigabyte post-quantum archives without linear
//! streaming decryption, while defending against chunk reordering, substitution, truncation,
//! rollback, and multi-key attacks:
//! - One hybrid KEM encapsulation derives `k_archive_root` and a unique `archive_id`.
//! - Each chunk `i` derives an independent 256-bit `FLOE`-style key `k_i` and deterministic
//!   nonce `n_i`, sealing chunk `i` under suite `CMT-4` AEAD with chunk-index, total-chunk,
//!   terminal-flag, and `aad_hash` bindings.
//! - Every encrypted chunk (`ct_i || wire_tag_i`) is committed into a 512-bit (`64 B`)
//!   RFC 9162 `TurboSHAKE256` binary Merkle tree (`~0.195%` outboard tree overhead at `64 KiB`
//!   chunks, `~1,344 B` inclusion proof at `100 GiB`).
//! - Untrusted CDNs and storage auditors can verify any chunk proof publicly via
//!   [`verify_chunk_proof_public`] without holding the recipient's private key.
//! - Strictly blocked under `ctqc.prod.v1` policies (`policy.is_production_v1_only()`) with
//!   [`CtaiError::PolicyViolation`].

use alloc::vec;
use alloc::vec::Vec;
use core::marker::PhantomData;

use ctai_aead::AeadSession;
use ctai_combiners::{
    ExpandedDecapsulationKey, PreparedSigningKey, SharedSecretMaster, SigDomain,
    decapsulate_expanded, encapsulate, sign_message_prepared, verify_message,
};
use ctai_primitives::drbg::CtaiRng;
use ctai_primitives::hash::{Kmac256Hasher, Kmac256KeyedState, sha3_512};
use ctai_primitives::turbo_hash::{TURBOSHAKE_DEFAULT_DOMAIN, TurboShake256Hasher};
use ctai_primitives::{
    CtaiError, DecapsulationSeed, EncapsulationKey, MinimumPolicy, SigningSeed, SuiteId,
    VerifyingKey, ct_eq,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::EnvelopeSuite;
use crate::wire::{
    EnvelopeType, FLAG_ARCHIVE_SIGNED, parse_header, read_exact, read_u16_be, read_u32_be,
    read_u64_be, write_header,
};

/// Default plaintext chunk size for `0x08 = SeekableArchive` (`64 KiB`).
pub const DEFAULT_ARCHIVE_CHUNK_BYTES: usize = 65_536;

/// Minimum allowed power-of-2 plaintext chunk size (`4 KiB`).
pub const MIN_ARCHIVE_CHUNK_BYTES: usize = 4_096;

/// Maximum allowed power-of-2 plaintext chunk size (`1 MiB`).
pub const MAX_ARCHIVE_CHUNK_BYTES: usize = 1_024 * 1_024;

/// Digest width in bytes for the RFC 9162 `TurboSHAKE256` archive Merkle tree and `aad_hash`
/// (`64 B` = 512 bits: `256`-bit classical / `~170.7`-bit quantum BHT collision resistance).
pub const ARCHIVE_HASH_BYTES: usize = 64;

/// Unique archive identifier width in bytes (`32 B`).
pub const ARCHIVE_ID_BYTES: usize = 32;

/// Random per-archive root salt width in bytes (`32 B`).
pub const ARCHIVE_SALT_BYTES: usize = 32;

const MERKLE_LEAF_PREFIX: u8 = 0x00;
const MERKLE_NODE_PREFIX: u8 = 0x01;

const DOM_RAAE_ROOT: &[u8] = b"CTAI-RAAE-ROOT-v1";
const DOM_RAAE_ID: &[u8] = b"CTAI-RAAE-ID-v1";
const DOM_RAAE_CHUNK_KEY: &[u8] = b"CTAI-RAAE-CHUNK-KEY-v1";
const DOM_RAAE_CHUNK_NONCE: &[u8] = b"CTAI-RAAE-CHUNK-NONCE-v1";
const DOM_RAAE_CHUNK_AAD: &[u8] = b"CTAI-RAAE-CHUNK-AAD-v1";
const DOM_RAAE_MANIFEST_SIG: &[u8] = b"CTAI-RAAE-MANIFEST-SIG-v1";

/// Exact byte length of per-chunk authenticated associated data:
/// `"CTAI-RAAE-CHUNK-AAD-v1"[22] || suite_id[2] || epoch[4] || archive_id[32] ||
/// chunk_idx[8] || total_chunks[8] || is_final[1] || aad_hash[64]`.
const CHUNK_AAD_BYTES: usize = 22 + 2 + 4 + ARCHIVE_ID_BYTES + 8 + 8 + 1 + ARCHIVE_HASH_BYTES;

#[inline]
const fn validate_chunk_size(chunk_size: usize) -> Result<u32, CtaiError> {
    if chunk_size < MIN_ARCHIVE_CHUNK_BYTES
        || chunk_size > MAX_ARCHIVE_CHUNK_BYTES
        || !chunk_size.is_power_of_two()
    {
        return Err(CtaiError::MalformedHeader);
    }
    Ok(chunk_size as u32)
}

#[inline]
const fn compute_total_chunks(
    total_plaintext_bytes: u64,
    chunk_size: usize,
) -> Result<u64, CtaiError> {
    if validate_chunk_size(chunk_size).is_err() {
        return Err(CtaiError::MalformedHeader);
    }
    if total_plaintext_bytes == 0 {
        return Ok(1);
    }
    let shift = chunk_size.trailing_zeros();
    Ok(((total_plaintext_bytes - 1) >> shift) + 1)
}

#[inline]
fn expected_chunk_plaintext_len(
    chunk_idx: u64,
    chunk_size: usize,
    total_plaintext_bytes: u64,
    total_chunks: u64,
) -> Result<usize, CtaiError> {
    let _ = validate_chunk_size(chunk_size)?;
    if total_chunks == 0 || chunk_idx >= total_chunks {
        return Err(CtaiError::AuthenticationFailed);
    }
    if total_plaintext_bytes == 0 {
        return Ok(0);
    }
    if chunk_idx.saturating_add(1) < total_chunks {
        return Ok(chunk_size);
    }
    let mask = (chunk_size as u64).saturating_sub(1);
    let rem =
        usize::try_from(total_plaintext_bytes & mask).map_err(|_| CtaiError::MalformedHeader)?;
    Ok(if rem == 0 { chunk_size } else { rem })
}

/// Computes the exact canonical number of sibling hashes in an RFC 9162 §2.1.1 odd-promoted
/// Merkle inclusion proof for `chunk_idx` in an archive with `total_chunks` chunks.
#[inline]
const fn expected_sibling_count(chunk_idx: u64, total_chunks: u64) -> usize {
    let mut idx = chunk_idx;
    let mut level_len = total_chunks;
    let mut count = 0usize;
    while level_len > 1 {
        let sib_idx = idx ^ 1;
        if sib_idx < level_len {
            count = count.saturating_add(1);
        }
        idx >>= 1;
        level_len = (level_len >> 1).saturating_add(level_len & 1);
    }
    count
}

fn derive_archive_root_key<S: EnvelopeSuite>(
    ss: &SharedSecretMaster,
    recipient_ek: &EncapsulationKey<S>,
    kem_ct: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CtaiError> {
    let kem_ct_hash = sha3_512(kem_ct);
    let mut kmac = Kmac256Hasher::new(ss.as_bytes(), DOM_RAAE_ROOT)?;
    kmac.update(&S::ID.to_be_bytes());
    kmac.update(&recipient_ek.key_epoch().to_be_bytes());
    kmac.update(recipient_ek.pk_bundle_digest());
    kmac.update(&kem_ct_hash);
    let mut k_root = Zeroizing::new([0u8; 32]);
    kmac.finalize(&mut *k_root);
    Ok(k_root)
}

fn derive_archive_id(
    kem_ct: &[u8],
    root_salt: &[u8; ARCHIVE_SALT_BYTES],
) -> Result<[u8; ARCHIVE_ID_BYTES], CtaiError> {
    let mut h = TurboShake256Hasher::new();
    h.update(DOM_RAAE_ID);
    h.update(kem_ct);
    h.update(root_salt);
    let mut out = [0u8; ARCHIVE_ID_BYTES];
    h.finalize_xof(TURBOSHAKE_DEFAULT_DOMAIN, &mut out)?;
    Ok(out)
}

#[inline]
fn derive_chunk_key(
    chunk_key_state: &Kmac256KeyedState,
    archive_id: &[u8; ARCHIVE_ID_BYTES],
    chunk_idx: u64,
    chunk_size: u32,
) -> Zeroizing<[u8; 32]> {
    let mut k_i = Zeroizing::new([0u8; 32]);
    let idx_be = chunk_idx.to_be_bytes();
    let sz_be = chunk_size.to_be_bytes();
    chunk_key_state.mac_parts(&[archive_id, &idx_be, &sz_be], &mut *k_i);
    k_i
}

#[inline]
fn derive_chunk_nonce(
    archive_id: &[u8; ARCHIVE_ID_BYTES],
    chunk_idx: u64,
    nonce_out: &mut [u8],
) -> Result<(), CtaiError> {
    let mut h = TurboShake256Hasher::new();
    h.update(DOM_RAAE_CHUNK_NONCE);
    h.update(archive_id);
    h.update(&chunk_idx.to_be_bytes());
    h.finalize_xof(TURBOSHAKE_DEFAULT_DOMAIN, nonce_out)
}

#[allow(clippy::too_many_arguments)]
fn build_chunk_aad(
    suite_id: SuiteId,
    key_epoch: u32,
    archive_id: &[u8; ARCHIVE_ID_BYTES],
    chunk_idx: u64,
    total_chunks: u64,
    is_final: bool,
    aad_hash: &[u8; ARCHIVE_HASH_BYTES],
) -> Result<[u8; CHUNK_AAD_BYTES], CtaiError> {
    let mut buf = [0u8; CHUNK_AAD_BYTES];
    let mut pos = 0usize;
    let parts: [&[u8]; 8] = [
        DOM_RAAE_CHUNK_AAD,
        &suite_id.to_be_bytes(),
        &key_epoch.to_be_bytes(),
        archive_id,
        &chunk_idx.to_be_bytes(),
        &total_chunks.to_be_bytes(),
        &[u8::from(is_final)],
        aad_hash,
    ];
    for part in parts {
        let end = pos
            .checked_add(part.len())
            .ok_or(CtaiError::MalformedHeader)?;
        let slot = buf.get_mut(pos..end).ok_or(CtaiError::MalformedHeader)?;
        slot.copy_from_slice(part);
        pos = end;
    }
    Ok(buf)
}

/// Computes the RFC 9162 domain-separated archive chunk leaf hash:
/// `TurboSHAKE256(0x00 || u64_be(chunk_idx) || u32_be(ct.len()) || ct || wire_tag, 0x1F, 64 B)`.
fn hash_chunk_leaf(
    chunk_idx: u64,
    ct: &[u8],
    wire_tag: &[u8],
) -> Result<[u8; ARCHIVE_HASH_BYTES], CtaiError> {
    let ct_len_u32 = u32::try_from(ct.len()).map_err(|_| CtaiError::MalformedHeader)?;
    let mut h = TurboShake256Hasher::new();
    h.update(&[MERKLE_LEAF_PREFIX]);
    h.update(&chunk_idx.to_be_bytes());
    h.update(&ct_len_u32.to_be_bytes());
    h.update(ct);
    h.update(wire_tag);
    let mut out = [0u8; ARCHIVE_HASH_BYTES];
    h.finalize_xof(TURBOSHAKE_DEFAULT_DOMAIN, &mut out)?;
    Ok(out)
}

/// Computes the RFC 9162 domain-separated internal Merkle node hash (`129 B < 136 B` rate):
/// `TurboSHAKE256(0x01 || left[64] || right[64], 0x1F, 64 B)`.
#[inline]
fn hash_internal_node(
    left: &[u8; ARCHIVE_HASH_BYTES],
    right: &[u8; ARCHIVE_HASH_BYTES],
) -> Result<[u8; ARCHIVE_HASH_BYTES], CtaiError> {
    let mut h = TurboShake256Hasher::new();
    h.update(&[MERKLE_NODE_PREFIX]);
    h.update(left);
    h.update(right);
    let mut out = [0u8; ARCHIVE_HASH_BYTES];
    h.finalize_xof(TURBOSHAKE_DEFAULT_DOMAIN, &mut out)?;
    Ok(out)
}

fn compute_manifest_sig_digest(manifest_prefix: &[u8], aad: &[u8]) -> [u8; 64] {
    let total = DOM_RAAE_MANIFEST_SIG
        .len()
        .saturating_add(manifest_prefix.len())
        .saturating_add(aad.len());
    let mut buf = Vec::with_capacity(total);
    buf.extend_from_slice(DOM_RAAE_MANIFEST_SIG);
    buf.extend_from_slice(manifest_prefix);
    buf.extend_from_slice(aad);
    sha3_512(&buf)
}

fn verify_merkle_proof_raw(
    expected_root: &[u8; ARCHIVE_HASH_BYTES],
    chunk_idx: u64,
    total_chunks: u64,
    ct: &[u8],
    wire_tag: &[u8],
    proof: &ArchiveChunkProof,
) -> Result<(), CtaiError> {
    if total_chunks == 0
        || chunk_idx >= total_chunks
        || proof.chunk_index != chunk_idx
        || proof.total_chunks != total_chunks
    {
        return Err(CtaiError::AuthenticationFailed);
    }

    let expected_sibs = expected_sibling_count(chunk_idx, total_chunks);
    if proof.siblings.len() != expected_sibs {
        return Err(CtaiError::AuthenticationFailed);
    }

    let mut cur =
        hash_chunk_leaf(chunk_idx, ct, wire_tag).map_err(|_| CtaiError::AuthenticationFailed)?;
    let mut idx = chunk_idx;
    let mut level_len = total_chunks;
    let mut sib_iter = proof.siblings.iter();

    while level_len > 1 {
        let sib_idx = idx ^ 1;
        if sib_idx < level_len {
            let sib = sib_iter.next().ok_or(CtaiError::AuthenticationFailed)?;
            if (idx & 1) == 0 {
                cur = hash_internal_node(&cur, sib).map_err(|_| CtaiError::AuthenticationFailed)?;
            } else {
                cur = hash_internal_node(sib, &cur).map_err(|_| CtaiError::AuthenticationFailed)?;
            }
        }
        idx >>= 1;
        level_len = (level_len >> 1).saturating_add(level_len & 1);
    }

    if sib_iter.next().is_some() {
        return Err(CtaiError::AuthenticationFailed);
    }

    if ct_eq(&cur, expected_root) {
        Ok(())
    } else {
        Err(CtaiError::AuthenticationFailed)
    }
}

/// Authenticated metadata parsed from a `0x08 = SeekableArchive` manifest header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveHeader {
    /// Cryptographic suite bound to this archive.
    pub suite_id: SuiteId,
    /// Recipient key rotation epoch bound to this archive.
    pub key_epoch: u32,
    /// Validated wire flags (`0x0000` or [`FLAG_ARCHIVE_SIGNED`]).
    pub flags: u16,
    /// Power-of-2 plaintext chunk size in bytes (`4 KiB..=1 MiB`).
    pub chunk_size: u32,
    /// Total plaintext byte length of the archive.
    pub total_plaintext_bytes: u64,
    /// Total number of encrypted chunks committed in the Merkle tree (`>= 1`).
    pub total_chunks: u64,
    /// 32-byte unique archive identifier derived from `(kem_ct, root_salt)`.
    pub archive_id: [u8; ARCHIVE_ID_BYTES],
    /// 32-byte per-archive random root salt.
    pub root_salt: [u8; ARCHIVE_SALT_BYTES],
    /// 64-byte `SHA3-512` digest of external associated data.
    pub aad_hash: [u8; ARCHIVE_HASH_BYTES],
    /// 64-byte RFC 9162 `TurboSHAKE256` Merkle root committing all encrypted chunks.
    pub merkle_root: [u8; ARCHIVE_HASH_BYTES],
}

/// Compact `$O(\log_2 N)$` RFC 9162 Merkle inclusion proof for a single encrypted archive chunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveChunkProof {
    /// Zero-based chunk index (`0..total_chunks`).
    pub chunk_index: u64,
    /// Total number of chunks in the archive (`>= 1`).
    pub total_chunks: u64,
    /// Bottom-up sibling hashes along the RFC 9162 authentication path.
    pub siblings: Vec<[u8; ARCHIVE_HASH_BYTES]>,
}

impl ArchiveChunkProof {
    /// Serializes this proof into canonical wire bytes:
    /// `u64_be(chunk_index) || u64_be(total_chunks) || u16_be(|siblings|) || siblings[*]`.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CtaiError> {
        if self.total_chunks == 0 || self.chunk_index >= self.total_chunks {
            return Err(CtaiError::MalformedHeader);
        }
        let expected = expected_sibling_count(self.chunk_index, self.total_chunks);
        if self.siblings.len() != expected {
            return Err(CtaiError::MalformedHeader);
        }
        let sib_cnt = u16::try_from(self.siblings.len()).map_err(|_| CtaiError::MalformedHeader)?;
        let cap = 8usize
            .checked_add(8)
            .and_then(|n| n.checked_add(2))
            .and_then(|n| n.checked_add(self.siblings.len().checked_mul(ARCHIVE_HASH_BYTES)?))
            .ok_or(CtaiError::MalformedHeader)?;
        let mut out = Vec::with_capacity(cap);
        out.extend_from_slice(&self.chunk_index.to_be_bytes());
        out.extend_from_slice(&self.total_chunks.to_be_bytes());
        out.extend_from_slice(&sib_cnt.to_be_bytes());
        for s in &self.siblings {
            out.extend_from_slice(s);
        }
        Ok(out)
    }

    /// Strictly parses a canonical wire [`ArchiveChunkProof`], rejecting malformed lengths,
    /// non-canonical sibling counts, or trailing bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CtaiError> {
        let mut cursor = bytes;
        let chunk_index = read_u64_be(&mut cursor)?;
        let total_chunks = read_u64_be(&mut cursor)?;
        if total_chunks == 0 || chunk_index >= total_chunks {
            return Err(CtaiError::MalformedHeader);
        }
        let sib_cnt = usize::from(read_u16_be(&mut cursor)?);
        let expected = expected_sibling_count(chunk_index, total_chunks);
        if sib_cnt != expected {
            return Err(CtaiError::MalformedHeader);
        }
        let mut siblings = Vec::with_capacity(sib_cnt);
        for _ in 0..sib_cnt {
            let raw = read_exact(&mut cursor, ARCHIVE_HASH_BYTES)?;
            let arr: [u8; ARCHIVE_HASH_BYTES] =
                raw.try_into().map_err(|_| CtaiError::MalformedHeader)?;
            siblings.push(arr);
        }
        if !cursor.is_empty() {
            return Err(CtaiError::MalformedHeader);
        }
        Ok(Self {
            chunk_index,
            total_chunks,
            siblings,
        })
    }
}

/// Compact outboard RFC 9162 `TurboSHAKE256` Merkle tree (`~0.195%` overhead for `64 KiB` chunks)
/// enabling `$O(\log_2 N)$` proof extraction for any random-access chunk seek.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveOutboardTree {
    total_chunks: u64,
    merkle_root: [u8; ARCHIVE_HASH_BYTES],
    levels: Vec<Vec<[u8; ARCHIVE_HASH_BYTES]>>,
}

impl ArchiveOutboardTree {
    fn build(leaves: Vec<[u8; ARCHIVE_HASH_BYTES]>) -> Result<Self, CtaiError> {
        if leaves.is_empty() {
            return Err(CtaiError::MalformedHeader);
        }
        let total_chunks = u64::try_from(leaves.len()).map_err(|_| CtaiError::MalformedHeader)?;

        let mut levels: Vec<Vec<[u8; ARCHIVE_HASH_BYTES]>> = Vec::new();
        levels.push(leaves);
        while levels.last().is_some_and(|lv| lv.len() > 1) {
            let prev = levels.last().ok_or(CtaiError::MalformedHeader)?;
            let next_len = (prev.len() >> 1).saturating_add(prev.len() & 1);
            let mut next = Vec::with_capacity(next_len);
            let (pairs, rem) = prev.as_chunks::<2>();
            for [l, r] in pairs {
                next.push(hash_internal_node(l, r)?);
            }
            if let Some(odd_last) = rem.first() {
                next.push(*odd_last);
            }
            levels.push(next);
        }

        let merkle_root = levels
            .last()
            .and_then(|top| top.first())
            .copied()
            .ok_or(CtaiError::MalformedHeader)?;

        Ok(Self {
            total_chunks,
            merkle_root,
            levels,
        })
    }

    /// Returns the total number of chunks committed in this outboard tree.
    #[inline]
    pub const fn chunk_count(&self) -> u64 {
        self.total_chunks
    }

    /// Returns the 64-byte RFC 9162 Merkle root digest.
    #[inline]
    pub const fn merkle_root(&self) -> &[u8; ARCHIVE_HASH_BYTES] {
        &self.merkle_root
    }

    /// Returns the total byte footprint of all 64-byte Merkle digests stored in this outboard tree.
    pub fn outboard_bytes_len(&self) -> usize {
        let mut total = 0usize;
        for level in &self.levels {
            total = total.saturating_add(level.len().saturating_mul(ARCHIVE_HASH_BYTES));
        }
        total
    }

    /// Extracts the compact `$O(\log_2 N)$` [`ArchiveChunkProof`] for `chunk_idx`
    /// (`0..chunk_count()`).
    pub fn extract_proof(&self, chunk_idx: u64) -> Result<ArchiveChunkProof, CtaiError> {
        if chunk_idx >= self.total_chunks {
            return Err(CtaiError::MalformedHeader);
        }
        let mut idx = usize::try_from(chunk_idx).map_err(|_| CtaiError::MalformedHeader)?;
        let mut siblings = Vec::with_capacity(self.levels.len());
        for level in self.levels.iter().take(self.levels.len().saturating_sub(1)) {
            let sib_idx = idx ^ 1;
            if sib_idx < level.len()
                && let Some(&sib_hash) = level.get(sib_idx)
            {
                siblings.push(sib_hash);
            }
            idx >>= 1;
        }
        Ok(ArchiveChunkProof {
            chunk_index: chunk_idx,
            total_chunks: self.total_chunks,
            siblings,
        })
    }
}

/// Complete output of sealing a `0x08 = SeekableArchive` (`CTAI-RAAE-MERKLE-v1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedArchive {
    /// Canonical `0x08` wire manifest (`CTPQ` header + archive metadata + Merkle root + `kem_ct` +
    /// optional Dual-PQC signature).
    pub manifest_wire: Vec<u8>,
    /// Compact outboard RFC 9162 Merkle tree for `$O(\log_2 N)$` chunk proof extraction.
    pub outboard: ArchiveOutboardTree,
    /// Independently authenticated encrypted chunks (`ct_i || wire_tag_i` per chunk).
    pub encrypted_chunks: Vec<Vec<u8>>,
}

/// Seals `plaintext` into a random-access committing `0x08 = SeekableArchive` (`CTAI-RAAE-MERKLE-v1`)
/// with optional Dual-PQC manifest signature.
///
/// Strictly rejects `ctqc.prod.v1` policies (`policy.is_production_v1_only()`) with
/// [`CtaiError::PolicyViolation`], and requires `chunk_size` to be a power of two in
/// `MIN_ARCHIVE_CHUNK_BYTES..=MAX_ARCHIVE_CHUNK_BYTES` (`4 KiB..=1 MiB`).
pub fn seal_seekable_archive<S: EnvelopeSuite, R: CtaiRng>(
    rng: &mut R,
    recipient_pk: &EncapsulationKey<S>,
    sender_sk: Option<&SigningSeed<S>>,
    plaintext: &[u8],
    aad: &[u8],
    chunk_size: usize,
    policy: &MinimumPolicy,
) -> Result<SealedArchive, CtaiError> {
    if policy.is_production_v1_only() {
        return Err(CtaiError::PolicyViolation);
    }
    let _ = validate_chunk_size(chunk_size)?;
    policy.check_suite::<S>(recipient_pk.key_epoch(), false)?;
    if policy.require_sender_signature && sender_sk.is_none() {
        return Err(CtaiError::PolicyViolation);
    }
    if let Some(sk) = sender_sk {
        policy.check_suite::<S>(sk.key_epoch(), false)?;
    }
    let prepared = match sender_sk {
        Some(sk) => Some(PreparedSigningKey::from_seed(sk)?),
        None => None,
    };
    seal_seekable_archive_prepared(
        rng,
        recipient_pk,
        prepared.as_ref(),
        plaintext,
        aad,
        chunk_size,
        policy,
    )
}

/// Seals `plaintext` into a `0x08 = SeekableArchive` using an optional pre-expanded
/// [`PreparedSigningKey<S>`].
///
/// Strictly rejects `ctqc.prod.v1` policies (`policy.is_production_v1_only()`) with
/// [`CtaiError::PolicyViolation`].
pub fn seal_seekable_archive_prepared<S: EnvelopeSuite, R: CtaiRng>(
    rng: &mut R,
    recipient_pk: &EncapsulationKey<S>,
    sender_sk: Option<&PreparedSigningKey<S>>,
    plaintext: &[u8],
    aad: &[u8],
    chunk_size: usize,
    policy: &MinimumPolicy,
) -> Result<SealedArchive, CtaiError> {
    if policy.is_production_v1_only() {
        return Err(CtaiError::PolicyViolation);
    }
    let chunk_size_u32 = validate_chunk_size(chunk_size)?;
    policy.check_suite::<S>(recipient_pk.key_epoch(), false)?;
    if policy.require_sender_signature && sender_sk.is_none() {
        return Err(CtaiError::PolicyViolation);
    }
    if let Some(sk) = sender_sk {
        policy.check_suite::<S>(sk.key_epoch(), false)?;
    }

    let total_plaintext_bytes =
        u64::try_from(plaintext.len()).map_err(|_| CtaiError::MalformedHeader)?;
    let total_chunks = compute_total_chunks(total_plaintext_bytes, chunk_size)?;
    let total_chunks_usize =
        usize::try_from(total_chunks).map_err(|_| CtaiError::MalformedHeader)?;

    let (kem_ct, ss) = encapsulate(recipient_pk, rng)?;
    let mut root_salt = [0u8; ARCHIVE_SALT_BYTES];
    rng.fill_bytes(&mut root_salt)?;
    let archive_id = derive_archive_id(&kem_ct, &root_salt)?;
    let k_archive_root = derive_archive_root_key(&ss, recipient_pk, &kem_ct)?;
    let chunk_key_state = Kmac256KeyedState::new(&*k_archive_root, DOM_RAAE_CHUNK_KEY)?;
    let aad_hash = sha3_512(aad);

    let mut encrypted_chunks: Vec<Vec<u8>> = Vec::with_capacity(total_chunks_usize);
    let mut leaves: Vec<[u8; ARCHIVE_HASH_BYTES]> = Vec::with_capacity(total_chunks_usize);

    let mut nonce_buf = Zeroizing::new([0u8; 32]);
    for chunk_idx in 0..total_chunks {
        let is_final = chunk_idx.saturating_add(1) == total_chunks;
        let chunk_pt: &[u8] = if plaintext.is_empty() {
            &[]
        } else {
            let start = usize::try_from(chunk_idx)
                .ok()
                .and_then(|i| i.checked_mul(chunk_size))
                .ok_or(CtaiError::MalformedHeader)?;
            let end = start.saturating_add(chunk_size).min(plaintext.len());
            plaintext
                .get(start..end)
                .ok_or(CtaiError::MalformedHeader)?
        };

        let k_i = derive_chunk_key(&chunk_key_state, &archive_id, chunk_idx, chunk_size_u32);
        let nonce_slice = nonce_buf
            .get_mut(..S::AEAD_NONCE_BYTES)
            .ok_or(CtaiError::InvalidKeyLength)?;
        derive_chunk_nonce(&archive_id, chunk_idx, nonce_slice)?;

        let chunk_aad = build_chunk_aad(
            S::ID,
            recipient_pk.key_epoch(),
            &archive_id,
            chunk_idx,
            total_chunks,
            is_final,
            &aad_hash,
        )?;

        let aead = AeadSession::<S>::new(&k_i)?;
        let out_len = chunk_pt
            .len()
            .checked_add(S::WIRE_TAG_BYTES)
            .ok_or(CtaiError::MalformedHeader)?;
        let mut enc_chunk = vec![0u8; out_len];
        let (ct_slot, tag_slot) = enc_chunk.split_at_mut(chunk_pt.len());
        ct_slot.copy_from_slice(chunk_pt);
        let _ = aead.seal_in_place_detached(nonce_slice, &chunk_aad, ct_slot, tag_slot)?;

        let leaf = hash_chunk_leaf(chunk_idx, ct_slot, tag_slot)?;
        leaves.push(leaf);
        encrypted_chunks.push(enc_chunk);
    }

    let outboard = ArchiveOutboardTree::build(leaves)?;
    let merkle_root = *outboard.merkle_root();

    let flags = if sender_sk.is_some() {
        FLAG_ARCHIVE_SIGNED
    } else {
        0x0000
    };
    let kem_ct_len = u32::try_from(kem_ct.len()).map_err(|_| CtaiError::MalformedHeader)?;

    let mut manifest_wire = Vec::with_capacity(
        16 + 4
            + 8
            + 8
            + ARCHIVE_ID_BYTES
            + ARCHIVE_SALT_BYTES
            + ARCHIVE_HASH_BYTES * 2
            + 4
            + kem_ct.len(),
    );
    write_header(
        &mut manifest_wire,
        EnvelopeType::SeekableArchive,
        S::ID,
        recipient_pk.key_epoch(),
        flags,
        &[],
    )?;
    manifest_wire.extend_from_slice(&chunk_size_u32.to_be_bytes());
    manifest_wire.extend_from_slice(&total_plaintext_bytes.to_be_bytes());
    manifest_wire.extend_from_slice(&total_chunks.to_be_bytes());
    manifest_wire.extend_from_slice(&archive_id);
    manifest_wire.extend_from_slice(&root_salt);
    manifest_wire.extend_from_slice(&aad_hash);
    manifest_wire.extend_from_slice(&merkle_root);
    manifest_wire.extend_from_slice(&kem_ct_len.to_be_bytes());
    manifest_wire.extend_from_slice(&kem_ct);

    if let Some(sk) = sender_sk {
        let sig_digest = compute_manifest_sig_digest(&manifest_wire, aad);
        let sig_bundle = sign_message_prepared(
            sk,
            SigDomain::SignedContainer,
            DOM_RAAE_MANIFEST_SIG,
            &sig_digest,
            rng,
        )?;
        let sig_len = u32::try_from(sig_bundle.len()).map_err(|_| CtaiError::MalformedHeader)?;
        manifest_wire.extend_from_slice(&sig_len.to_be_bytes());
        manifest_wire.extend_from_slice(&sig_bundle);
    }

    if manifest_wire.len() > policy.max_envelope_bytes {
        return Err(CtaiError::MalformedHeader);
    }

    Ok(SealedArchive {
        manifest_wire,
        outboard,
        encrypted_chunks,
    })
}

struct ParsedManifest<'a> {
    header: ArchiveHeader,
    kem_ct: &'a [u8],
}

fn parse_and_verify_manifest<'a, S: EnvelopeSuite>(
    manifest_wire: &'a [u8],
    expected_sender_vk: Option<&VerifyingKey<S>>,
    expected_aad: &[u8],
    policy: &MinimumPolicy,
) -> Result<ParsedManifest<'a>, CtaiError> {
    if policy.is_production_v1_only() {
        return Err(CtaiError::PolicyViolation);
    }
    if manifest_wire.len() > policy.max_envelope_bytes {
        return Err(CtaiError::MalformedHeader);
    }

    let mut cursor = manifest_wire;
    let common = parse_header::<S>(&mut cursor)?;
    if common.envelope_type != EnvelopeType::SeekableArchive {
        return Err(CtaiError::MalformedHeader);
    }
    policy.check_suite::<S>(common.key_epoch, false)?;

    let has_sig = (common.flags & FLAG_ARCHIVE_SIGNED) != 0;
    if policy.require_sender_signature && !has_sig {
        return Err(CtaiError::PolicyViolation);
    }
    if has_sig != expected_sender_vk.is_some() {
        return Err(CtaiError::PolicyViolation);
    }
    if let Some(vk) = expected_sender_vk {
        policy.check_suite::<S>(vk.key_epoch(), false)?;
    }

    let chunk_size_u32 = read_u32_be(&mut cursor)?;
    let chunk_size = usize::try_from(chunk_size_u32).map_err(|_| CtaiError::MalformedHeader)?;
    let _ = validate_chunk_size(chunk_size)?;

    let total_plaintext_bytes = read_u64_be(&mut cursor)?;
    let total_chunks = read_u64_be(&mut cursor)?;
    let expected_chunks = compute_total_chunks(total_plaintext_bytes, chunk_size)?;
    if total_chunks != expected_chunks {
        return Err(CtaiError::MalformedHeader);
    }

    let archive_id: [u8; ARCHIVE_ID_BYTES] = read_exact(&mut cursor, ARCHIVE_ID_BYTES)?
        .try_into()
        .map_err(|_| CtaiError::MalformedHeader)?;
    let root_salt: [u8; ARCHIVE_SALT_BYTES] = read_exact(&mut cursor, ARCHIVE_SALT_BYTES)?
        .try_into()
        .map_err(|_| CtaiError::MalformedHeader)?;
    let aad_hash: [u8; ARCHIVE_HASH_BYTES] = read_exact(&mut cursor, ARCHIVE_HASH_BYTES)?
        .try_into()
        .map_err(|_| CtaiError::MalformedHeader)?;
    let merkle_root: [u8; ARCHIVE_HASH_BYTES] = read_exact(&mut cursor, ARCHIVE_HASH_BYTES)?
        .try_into()
        .map_err(|_| CtaiError::MalformedHeader)?;

    let kem_ct_len =
        usize::try_from(read_u32_be(&mut cursor)?).map_err(|_| CtaiError::MalformedHeader)?;
    let kem_ct = read_exact(&mut cursor, kem_ct_len)?;

    let prefix_len = manifest_wire
        .len()
        .checked_sub(cursor.len())
        .ok_or(CtaiError::MalformedHeader)?;
    let manifest_prefix = manifest_wire
        .get(..prefix_len)
        .ok_or(CtaiError::MalformedHeader)?;

    let sig_bundle_opt = if has_sig {
        let sig_len =
            usize::try_from(read_u32_be(&mut cursor)?).map_err(|_| CtaiError::MalformedHeader)?;
        Some(read_exact(&mut cursor, sig_len)?)
    } else {
        None
    };

    if !cursor.is_empty() {
        return Err(CtaiError::MalformedHeader);
    }

    // Verify optional Dual-PQC signature over the full manifest prefix + expected_aad first
    if let (Some(vk), Some(sig_bundle)) = (expected_sender_vk, sig_bundle_opt) {
        let sig_digest = compute_manifest_sig_digest(manifest_prefix, expected_aad);
        verify_message(
            vk,
            SigDomain::SignedContainer,
            DOM_RAAE_MANIFEST_SIG,
            &sig_digest,
            sig_bundle,
        )?;
    }

    // Verify canonical archive_id binding and expected external AAD hash
    let expected_archive_id = derive_archive_id(kem_ct, &root_salt)?;
    if !ct_eq(&archive_id, &expected_archive_id) {
        return Err(CtaiError::AuthenticationFailed);
    }
    let expected_aad_hash = sha3_512(expected_aad);
    if !ct_eq(&aad_hash, &expected_aad_hash) {
        return Err(CtaiError::AuthenticationFailed);
    }

    Ok(ParsedManifest {
        header: ArchiveHeader {
            suite_id: common.suite_id,
            key_epoch: common.key_epoch,
            flags: common.flags,
            chunk_size: chunk_size_u32,
            total_plaintext_bytes,
            total_chunks,
            archive_id,
            root_salt,
            aad_hash,
            merkle_root,
        },
        kem_ct,
    })
}

/// Publicly verifies an encrypted archive chunk and its `$O(\log_2 N)$` RFC 9162 Merkle inclusion
/// proof against a `0x08 = SeekableArchive` manifest WITHOUT holding the recipient's private key.
///
/// Designed for untrusted CDNs, replication nodes, and storage auditors to validate chunk
/// authenticity, exact length, and optional Dual-PQC manifest signatures before serving bytes.
/// Strictly rejects `ctqc.prod.v1` policies (`policy.is_production_v1_only()`) with
/// [`CtaiError::PolicyViolation`].
pub fn verify_chunk_proof_public<S: EnvelopeSuite>(
    manifest_wire: &[u8],
    expected_sender_vk: Option<&VerifyingKey<S>>,
    expected_aad: &[u8],
    chunk_idx: u64,
    encrypted_chunk: &[u8],
    proof: &ArchiveChunkProof,
    policy: &MinimumPolicy,
) -> Result<(), CtaiError> {
    if policy.is_production_v1_only() {
        return Err(CtaiError::PolicyViolation);
    }
    let parsed =
        parse_and_verify_manifest::<S>(manifest_wire, expected_sender_vk, expected_aad, policy)?;
    let chunk_size =
        usize::try_from(parsed.header.chunk_size).map_err(|_| CtaiError::MalformedHeader)?;
    let expected_pt_len = expected_chunk_plaintext_len(
        chunk_idx,
        chunk_size,
        parsed.header.total_plaintext_bytes,
        parsed.header.total_chunks,
    )?;
    let expected_wire_len = expected_pt_len
        .checked_add(S::WIRE_TAG_BYTES)
        .ok_or(CtaiError::AuthenticationFailed)?;
    if encrypted_chunk.len() != expected_wire_len {
        return Err(CtaiError::AuthenticationFailed);
    }
    let (ct, wire_tag) = encrypted_chunk.split_at(expected_pt_len);
    verify_merkle_proof_raw(
        &parsed.header.merkle_root,
        chunk_idx,
        parsed.header.total_chunks,
        ct,
        wire_tag,
        proof,
    )
}

/// Stateful random-access reader for `0x08 = SeekableArchive` (`ZeroizeOnDrop`).
///
/// Authenticates the manifest (including optional Dual-PQC sender signature and `aad_hash`) and
/// decapsulates `k_archive_root` ONCE at construction, enabling `$O(\log_2 N)` Merkle-verified
/// random-access chunk and byte-range decryption without scanning earlier chunks.
/// Deliberately omits `Clone` and `Debug`.
pub struct SeekableArchiveReader<S: EnvelopeSuite> {
    header: ArchiveHeader,
    chunk_key_state: Kmac256KeyedState,
    _suite: PhantomData<S>,
}

impl<S: EnvelopeSuite> Drop for SeekableArchiveReader<S> {
    fn drop(&mut self) {
        self.chunk_key_state.zeroize();
    }
}

impl<S: EnvelopeSuite> ZeroizeOnDrop for SeekableArchiveReader<S> {}

impl<S: EnvelopeSuite> SeekableArchiveReader<S> {
    /// Authenticates `manifest_wire` and decapsulates `k_archive_root` ONCE using a pre-expanded
    /// [`ExpandedDecapsulationKey<S>`].
    ///
    /// Strictly rejects `ctqc.prod.v1` policies (`policy.is_production_v1_only()`) with
    /// [`CtaiError::PolicyViolation`].
    pub fn new(
        manifest_wire: &[u8],
        recipient_dk: &ExpandedDecapsulationKey<S>,
        expected_sender_vk: Option<&VerifyingKey<S>>,
        expected_aad: &[u8],
        policy: &MinimumPolicy,
    ) -> Result<Self, CtaiError> {
        if policy.is_production_v1_only() {
            return Err(CtaiError::PolicyViolation);
        }
        policy.check_suite::<S>(recipient_dk.key_epoch(), false)?;

        let parsed = parse_and_verify_manifest::<S>(
            manifest_wire,
            expected_sender_vk,
            expected_aad,
            policy,
        )?;
        if parsed.header.key_epoch != recipient_dk.key_epoch() {
            return Err(CtaiError::KeyEpochExpired);
        }

        let ss = decapsulate_expanded(recipient_dk, parsed.kem_ct)
            .map_err(|_| CtaiError::AuthenticationFailed)?;
        let k_archive_root =
            derive_archive_root_key(&ss, recipient_dk.encapsulation_key(), parsed.kem_ct)
                .map_err(|_| CtaiError::AuthenticationFailed)?;
        let chunk_key_state = Kmac256KeyedState::new(&*k_archive_root, DOM_RAAE_CHUNK_KEY)
            .map_err(|_| CtaiError::AuthenticationFailed)?;

        Ok(Self {
            header: parsed.header,
            chunk_key_state,
            _suite: PhantomData,
        })
    }

    /// Convenience constructor accepting a [`DecapsulationSeed<S>`] and expanding it once.
    pub fn from_seed(
        manifest_wire: &[u8],
        recipient_sk: &DecapsulationSeed<S>,
        expected_sender_vk: Option<&VerifyingKey<S>>,
        expected_aad: &[u8],
        policy: &MinimumPolicy,
    ) -> Result<Self, CtaiError> {
        if policy.is_production_v1_only() {
            return Err(CtaiError::PolicyViolation);
        }
        policy.check_suite::<S>(recipient_sk.key_epoch(), false)?;
        let dk = ExpandedDecapsulationKey::from_seed(recipient_sk)
            .map_err(|_| CtaiError::AuthenticationFailed)?;
        Self::new(manifest_wire, &dk, expected_sender_vk, expected_aad, policy)
    }

    /// Returns the authenticated [`ArchiveHeader`] metadata for this archive.
    #[inline]
    pub const fn header(&self) -> &ArchiveHeader {
        &self.header
    }

    /// Publicly verifies a chunk's `$O(\log_2 N)$` RFC 9162 Merkle inclusion proof against a
    /// `0x08` manifest WITHOUT holding the recipient's private key (delegates to
    /// [`verify_chunk_proof_public`]).
    pub fn verify_chunk_proof_public(
        manifest_wire: &[u8],
        expected_sender_vk: Option<&VerifyingKey<S>>,
        expected_aad: &[u8],
        chunk_idx: u64,
        encrypted_chunk: &[u8],
        proof: &ArchiveChunkProof,
        policy: &MinimumPolicy,
    ) -> Result<(), CtaiError> {
        verify_chunk_proof_public::<S>(
            manifest_wire,
            expected_sender_vk,
            expected_aad,
            chunk_idx,
            encrypted_chunk,
            proof,
            policy,
        )
    }

    /// Authenticates and decrypts a single chunk `chunk_idx` directly in `$O(\log_2 N)$` proof time.
    ///
    /// Strictly verifies the RFC 9162 Merkle inclusion proof against `self.header.merkle_root`
    /// BEFORE deriving `k_i` or invoking `CMT-4` AEAD decryption.
    pub fn open_chunk(
        &self,
        chunk_idx: u64,
        encrypted_chunk: &[u8],
        proof: &ArchiveChunkProof,
    ) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
        let chunk_size =
            usize::try_from(self.header.chunk_size).map_err(|_| CtaiError::MalformedHeader)?;
        let expected_pt_len = expected_chunk_plaintext_len(
            chunk_idx,
            chunk_size,
            self.header.total_plaintext_bytes,
            self.header.total_chunks,
        )?;
        let expected_wire_len = expected_pt_len
            .checked_add(S::WIRE_TAG_BYTES)
            .ok_or(CtaiError::AuthenticationFailed)?;
        if encrypted_chunk.len() != expected_wire_len {
            return Err(CtaiError::AuthenticationFailed);
        }

        let (ct, wire_tag) = encrypted_chunk.split_at(expected_pt_len);

        // 1. Authenticate RFC 9162 Merkle inclusion proof FIRST before touching AEAD
        verify_merkle_proof_raw(
            &self.header.merkle_root,
            chunk_idx,
            self.header.total_chunks,
            ct,
            wire_tag,
            proof,
        )?;

        // 2. Derive independent FLOE-style per-chunk key k_i and deterministic nonce n_i
        let k_i = derive_chunk_key(
            &self.chunk_key_state,
            &self.header.archive_id,
            chunk_idx,
            self.header.chunk_size,
        );
        let mut nonce_buf = Zeroizing::new([0u8; 32]);
        let nonce_slice = nonce_buf
            .get_mut(..S::AEAD_NONCE_BYTES)
            .ok_or(CtaiError::InvalidKeyLength)?;
        derive_chunk_nonce(&self.header.archive_id, chunk_idx, nonce_slice)?;

        let is_final = chunk_idx.saturating_add(1) == self.header.total_chunks;
        let chunk_aad = build_chunk_aad(
            self.header.suite_id,
            self.header.key_epoch,
            &self.header.archive_id,
            chunk_idx,
            self.header.total_chunks,
            is_final,
            &self.header.aad_hash,
        )?;

        let aead = AeadSession::<S>::new(&k_i).map_err(|_| CtaiError::AuthenticationFailed)?;
        aead.open_detached(nonce_slice, &chunk_aad, ct, wire_tag)
    }

    /// Authenticates and decrypts ONLY the exact overlapping chunks covering the arbitrary byte
    /// range `[start_byte, start_byte + len)` — zero full-archive decryption, zero divisions.
    pub fn read_range(
        &self,
        start_byte: u64,
        len: usize,
        mut fetch_chunk: impl FnMut(u64) -> Result<(Vec<u8>, ArchiveChunkProof), CtaiError>,
    ) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
        let len_u64 = u64::try_from(len).map_err(|_| CtaiError::MalformedHeader)?;
        let end_byte = start_byte
            .checked_add(len_u64)
            .ok_or(CtaiError::MalformedHeader)?;
        if end_byte > self.header.total_plaintext_bytes {
            return Err(CtaiError::MalformedHeader);
        }
        if len == 0 {
            return Ok(Zeroizing::new(Vec::new()));
        }

        let chunk_size =
            usize::try_from(self.header.chunk_size).map_err(|_| CtaiError::MalformedHeader)?;
        let chunk_shift = chunk_size.trailing_zeros();
        let chunk_mask = (chunk_size as u64).saturating_sub(1);

        let first_chunk = start_byte >> chunk_shift;
        let last_byte_inclusive = end_byte.saturating_sub(1);
        let last_chunk = last_byte_inclusive >> chunk_shift;

        let mut out = Zeroizing::new(Vec::with_capacity(len));
        for chunk_idx in first_chunk..=last_chunk {
            let (enc_chunk, proof) = fetch_chunk(chunk_idx)?;
            let pt = self.open_chunk(chunk_idx, &enc_chunk, &proof)?;

            let slice_start = if chunk_idx == first_chunk {
                usize::try_from(start_byte & chunk_mask).map_err(|_| CtaiError::MalformedHeader)?
            } else {
                0usize
            };
            let slice_end = if chunk_idx == last_chunk {
                usize::try_from(last_byte_inclusive & chunk_mask)
                    .map_err(|_| CtaiError::MalformedHeader)?
                    .checked_add(1)
                    .ok_or(CtaiError::MalformedHeader)?
            } else {
                pt.len()
            };

            let sub = pt
                .get(slice_start..slice_end)
                .ok_or(CtaiError::AuthenticationFailed)?;
            out.extend_from_slice(sub);
        }

        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use ctai_primitives::CtaiInteropXWing;

    use super::*;

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    #[test]
    fn seekable_archive_reader_implements_zeroize_on_drop() {
        assert_zeroize_on_drop::<SeekableArchiveReader<CtaiInteropXWing>>();
    }
}
