//! Envelope Type `0x07 = MerkleBatchSigned`: blinded RFC 9162 Merkle-batched Dual-PQC
//! signatures (`#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`).
//!
//! Amortizes a single composite Dual-PQC signature (`ML-DSA-87 + SLH-DSA-256{f,s}`) across
//! `1..=65,536` independent messages with per-leaf blinding (preventing sibling length/content
//! correlation) and compact `$O(\log_2 N)$` inclusion proofs verifiable in `~4 us`.

use alloc::vec::Vec;
use core::marker::PhantomData;

use ctai_combiners::{PreparedSigningKey, SigDomain, sign_message_prepared, verify_message};
use ctai_primitives::drbg::CtaiRng;
use ctai_primitives::hash::sha3_512;
use ctai_primitives::turbo_hash::{TURBOSHAKE_DEFAULT_DOMAIN, TurboShake256Hasher};
use ctai_primitives::{CtaiError, MinimumPolicy, SigningSeed, VerifyingKey, ct_eq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::EnvelopeSuite;
use crate::wire::{EnvelopeType, parse_header, read_exact, read_u32_be, write_header};

/// Maximum number of messages signed in a single `0x07 = MerkleBatchSigned` batch (`65,536`).
pub const MAX_MERKLE_BATCH_ITEMS: usize = 65_536;

/// Merkle node digest width in bytes (`64 B`, 512-bit output via RFC 9861 `TurboSHAKE256`
/// 12-round `Keccak-p[1600, 12]` at 256-bit security level / 512-bit capacity: `256`-bit
/// classical / `~170.7`-bit generic quantum BHT collision resistance).
pub const MERKLE_DIGEST_BYTES: usize = 64;

/// Per-leaf blinding nonce size in bytes (`32 B` = 256 bits).
pub const MERKLE_BLIND_BYTES: usize = 32;

const MERKLE_LEAF_PREFIX: u8 = 0x00;
const MERKLE_NODE_PREFIX: u8 = 0x01;
const DOM_MERKLE_BLIND: &[u8] = b"CTAI-MERKLE-BLIND-v1";
const DOM_MERKLE_ROOT_MSG: &[u8] = b"CTAI-MERKLE-ROOT-v1";

#[inline]
fn derive_leaf_blind(
    blind_seed: &[u8; 32],
    leaf_index: u32,
) -> Zeroizing<[u8; MERKLE_BLIND_BYTES]> {
    let mut h = TurboShake256Hasher::new();
    h.update(DOM_MERKLE_BLIND);
    h.update(blind_seed);
    h.update(&leaf_index.to_be_bytes());
    let mut out = Zeroizing::new([0u8; MERKLE_BLIND_BYTES]);
    let _ = h.finalize_xof(TURBOSHAKE_DEFAULT_DOMAIN, &mut *out);
    out
}

/// Computes blinded RFC 9162 leaf digest: `TurboSHAKE256(0x00 || blind[32] || u64be(|msg|) || msg, 0x1F, 64 B)`.
#[inline]
fn hash_blinded_leaf(
    blind: &[u8; MERKLE_BLIND_BYTES],
    message: &[u8],
) -> [u8; MERKLE_DIGEST_BYTES] {
    let mut h = TurboShake256Hasher::new();
    h.update(&[MERKLE_LEAF_PREFIX]);
    h.update(blind);
    h.update(&(message.len() as u64).to_be_bytes());
    h.update(message);
    let mut out = [0u8; MERKLE_DIGEST_BYTES];
    let _ = h.finalize_xof(TURBOSHAKE_DEFAULT_DOMAIN, &mut out);
    out
}

/// Computes RFC 9162 domain-separated internal node hash (`129 B < 136 B` -> 1 single 12-round perm!):
/// `TurboSHAKE256(0x01 || left[64] || right[64], 0x1F, 64 B)`.
#[inline]
fn hash_internal_node(
    left: &[u8; MERKLE_DIGEST_BYTES],
    right: &[u8; MERKLE_DIGEST_BYTES],
) -> [u8; MERKLE_DIGEST_BYTES] {
    let mut h = TurboShake256Hasher::new();
    h.update(&[MERKLE_NODE_PREFIX]);
    h.update(left);
    h.update(right);
    let mut out = [0u8; MERKLE_DIGEST_BYTES];
    let _ = h.finalize_xof(TURBOSHAKE_DEFAULT_DOMAIN, &mut out);
    out
}

fn compute_batch_sig_digest(
    header_bytes: &[u8],
    leaf_count: u32,
    root: &[u8; MERKLE_DIGEST_BYTES],
    ext_aad: &[u8],
) -> [u8; 64] {
    let aad_dig = sha3_512(ext_aad);
    let mut buf = Vec::with_capacity(
        DOM_MERKLE_ROOT_MSG.len() + header_bytes.len() + 4 + MERKLE_DIGEST_BYTES + 64,
    );
    buf.extend_from_slice(DOM_MERKLE_ROOT_MSG);
    buf.extend_from_slice(header_bytes);
    buf.extend_from_slice(&leaf_count.to_be_bytes());
    buf.extend_from_slice(root);
    buf.extend_from_slice(&aad_dig);
    sha3_512(&buf)
}

/// Computes the exact canonical number of sibling hashes in an RFC 9162 §2.1.1 odd-promoted
/// Merkle tree inclusion proof for `leaf_index` in a batch of `leaf_count` leaves.
fn expected_sibling_count(leaf_index: u32, leaf_count: u32) -> usize {
    let mut idx = leaf_index as usize;
    let mut level_len = leaf_count as usize;
    let mut count = 0usize;
    while level_len > 1 {
        let sib_idx = idx ^ 1;
        if sib_idx < level_len {
            count += 1;
        }
        idx >>= 1;
        level_len = (level_len + 1) >> 1;
    }
    count
}

/// Compact `$O(\log_2 N)$` blinded inclusion proof for a single item in a `0x07` Merkle batch
/// (`ZeroizeOnDrop`).
///
/// Automatically zeroizes `blind` on drop and redacts `blind` in [`core::fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
pub struct MerkleInclusionProof {
    /// Zero-based leaf index (`0..leaf_count`).
    pub leaf_index: u32,
    /// Total number of leaves in the signed batch (`1..=65,536`).
    pub leaf_count: u32,
    /// Leaf-specific 32-byte blinding nonce (zeroized on drop).
    pub blind: [u8; MERKLE_BLIND_BYTES],
    /// Bottom-up sibling hashes along the Merkle authentication path.
    pub siblings: Vec<[u8; MERKLE_DIGEST_BYTES]>,
}

impl core::fmt::Debug for MerkleInclusionProof {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MerkleInclusionProof")
            .field("leaf_index", &self.leaf_index)
            .field("leaf_count", &self.leaf_count)
            .field("blind", &"[REDACTED]")
            .field("siblings_len", &self.siblings.len())
            .finish()
    }
}

impl Drop for MerkleInclusionProof {
    fn drop(&mut self) {
        self.blind.zeroize();
    }
}

impl ZeroizeOnDrop for MerkleInclusionProof {}

impl MerkleInclusionProof {
    /// Serializes this proof into canonical wire bytes:
    /// `u32be(leaf_index) || u32be(leaf_count) || blind[32] || u16be(|siblings|) || siblings[*]`.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CtaiError> {
        if self.leaf_count == 0
            || (self.leaf_count as usize) > MAX_MERKLE_BATCH_ITEMS
            || self.leaf_index >= self.leaf_count
        {
            return Err(CtaiError::MalformedHeader);
        }
        let expected = expected_sibling_count(self.leaf_index, self.leaf_count);
        if self.siblings.len() != expected {
            return Err(CtaiError::MalformedHeader);
        }
        let sib_cnt = u16::try_from(self.siblings.len()).map_err(|_| CtaiError::MalformedHeader)?;
        let mut out = Vec::with_capacity(
            4 + 4 + MERKLE_BLIND_BYTES + 2 + self.siblings.len() * MERKLE_DIGEST_BYTES,
        );
        out.extend_from_slice(&self.leaf_index.to_be_bytes());
        out.extend_from_slice(&self.leaf_count.to_be_bytes());
        out.extend_from_slice(&self.blind);
        out.extend_from_slice(&sib_cnt.to_be_bytes());
        for s in &self.siblings {
            out.extend_from_slice(s);
        }
        Ok(out)
    }

    /// Parses a canonical wire [`MerkleInclusionProof`], rejecting malformed lengths, non-canonical
    /// sibling counts, or trailing bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CtaiError> {
        let mut cursor = bytes;
        let leaf_index = read_u32_be(&mut cursor)?;
        let leaf_count = read_u32_be(&mut cursor)?;
        if leaf_count == 0
            || (leaf_count as usize) > MAX_MERKLE_BATCH_ITEMS
            || leaf_index >= leaf_count
        {
            return Err(CtaiError::MalformedHeader);
        }
        let blind_s = read_exact(&mut cursor, MERKLE_BLIND_BYTES)?;
        let mut blind = Zeroizing::new([0u8; MERKLE_BLIND_BYTES]);
        blind.copy_from_slice(blind_s);
        let sib_cnt_s = read_exact(&mut cursor, 2)?;
        let sib_cnt = usize::from(u16::from_be_bytes(
            sib_cnt_s
                .try_into()
                .map_err(|_| CtaiError::MalformedHeader)?,
        ));
        let expected = expected_sibling_count(leaf_index, leaf_count);
        if sib_cnt != expected {
            return Err(CtaiError::MalformedHeader);
        }
        let mut siblings = Vec::with_capacity(sib_cnt);
        for _ in 0..sib_cnt {
            let s = read_exact(&mut cursor, MERKLE_DIGEST_BYTES)?;
            let arr: [u8; MERKLE_DIGEST_BYTES] =
                s.try_into().map_err(|_| CtaiError::MalformedHeader)?;
            siblings.push(arr);
        }
        if !cursor.is_empty() {
            return Err(CtaiError::MalformedHeader);
        }
        Ok(Self {
            leaf_index,
            leaf_count,
            blind: *blind,
            siblings,
        })
    }
}

/// Complete output of signing a `0x07 = MerkleBatchSigned` batch: one Dual-PQC signed wire
/// header plus the full Merkle levels enabling `$O(\log_2 N)$` proof extraction for any item.
pub struct MerkleBatchResult<S: EnvelopeSuite> {
    header_wire: Vec<u8>,
    root: [u8; MERKLE_DIGEST_BYTES],
    leaf_count: u32,
    blinds: Zeroizing<Vec<[u8; MERKLE_BLIND_BYTES]>>,
    levels: Vec<Vec<[u8; MERKLE_DIGEST_BYTES]>>,
    _suite: PhantomData<S>,
}

impl<S: EnvelopeSuite> ZeroizeOnDrop for MerkleBatchResult<S> {}

impl<S: EnvelopeSuite> MerkleBatchResult<S> {
    /// Returns the signed `0x07 = MerkleBatchSigned` canonical wire header (verified once per batch).
    #[inline]
    pub fn header_wire(&self) -> &[u8] {
        &self.header_wire
    }

    /// Returns the 64-byte Merkle root digest.
    #[inline]
    pub const fn root(&self) -> &[u8; MERKLE_DIGEST_BYTES] {
        &self.root
    }

    /// Returns the number of signed messages in this batch.
    #[inline]
    pub const fn leaf_count(&self) -> u32 {
        self.leaf_count
    }

    /// Extracts the compact `$O(\log_2 N)$` inclusion proof for message `index` (`0..leaf_count`).
    pub fn extract_proof(&self, index: usize) -> Result<MerkleInclusionProof, CtaiError> {
        if index >= self.leaf_count as usize {
            return Err(CtaiError::MalformedHeader);
        }
        let blind = self
            .blinds
            .get(index)
            .copied()
            .ok_or(CtaiError::MalformedHeader)?;

        let mut siblings = Vec::with_capacity(self.levels.len());
        let mut idx = index;
        // Walk every level strictly below the single-element root level
        for level in self.levels.iter().take(self.levels.len().saturating_sub(1)) {
            let sib_idx = idx ^ 1;
            if sib_idx < level.len()
                && let Some(&sib_hash) = level.get(sib_idx)
            {
                siblings.push(sib_hash);
            }
            // If `sib_idx >= level.len()`, this odd last node was promoted unchanged (RFC 9162 §2.1.1).
            idx >>= 1;
        }

        Ok(MerkleInclusionProof {
            leaf_index: index as u32,
            leaf_count: self.leaf_count,
            blind,
            siblings,
        })
    }
}

/// Cryptographically verified `0x07` Merkle root returned by [`verify_merkle_batch_header`].
///
/// Can verify any number of item proofs from the same batch in `$O(\log_2 N)$` (`~4 us`) per item
/// without re-verifying the Dual-PQC signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedMerkleRoot<S: EnvelopeSuite> {
    root: [u8; MERKLE_DIGEST_BYTES],
    leaf_count: u32,
    key_epoch: u32,
    _suite: PhantomData<S>,
}

impl<S: EnvelopeSuite> VerifiedMerkleRoot<S> {
    /// Returns the authenticated 64-byte Merkle root digest.
    #[inline]
    pub const fn root(&self) -> &[u8; MERKLE_DIGEST_BYTES] {
        &self.root
    }

    /// Returns the authenticated batch item count.
    #[inline]
    pub const fn leaf_count(&self) -> u32 {
        self.leaf_count
    }

    /// Returns the authenticated signer key epoch.
    #[inline]
    pub const fn key_epoch(&self) -> u32 {
        self.key_epoch
    }
}

/// Signs `1..=65,536` messages in a single blinded RFC 9162 Merkle batch using a pre-prepared
/// [`PreparedSigningKey<S>`] (ONE Dual-PQC signature over the Merkle root).
pub fn sign_merkle_batch_prepared<S: EnvelopeSuite, R: CtaiRng>(
    rng: &mut R,
    sender_sk: &PreparedSigningKey<S>,
    messages: &[&[u8]],
    ext_aad: &[u8],
    policy: &MinimumPolicy,
) -> Result<MerkleBatchResult<S>, CtaiError> {
    if policy.is_production_v1_only() {
        return Err(CtaiError::PolicyViolation);
    }
    if messages.is_empty() || messages.len() > MAX_MERKLE_BATCH_ITEMS {
        return Err(CtaiError::MalformedHeader);
    }
    policy.check_suite::<S>(sender_sk.key_epoch(), false)?;

    let mut blind_seed = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut *blind_seed)?;

    let count = messages.len();
    let mut blinds: Zeroizing<Vec<[u8; MERKLE_BLIND_BYTES]>> =
        Zeroizing::new(Vec::with_capacity(count));
    let mut leaves = Vec::with_capacity(count);
    for (i, msg) in messages.iter().enumerate() {
        let blind = derive_leaf_blind(&blind_seed, i as u32);
        let leaf = hash_blinded_leaf(&blind, msg);
        blinds.push(*blind);
        leaves.push(leaf);
    }

    // Build Merkle levels bottom-up with RFC 9162 §2.1.1 odd-node promotion (no duplication!)
    let mut levels: Vec<Vec<[u8; MERKLE_DIGEST_BYTES]>> = Vec::new();
    levels.push(leaves);
    while levels.last().is_some_and(|lv| lv.len() > 1) {
        let prev = levels.last().ok_or(CtaiError::MalformedHeader)?;
        let next_len = (prev.len() + 1) >> 1;
        let mut next = Vec::with_capacity(next_len);
        let (pairs, rem) = prev.as_chunks::<2>();
        for [l, r] in pairs {
            next.push(hash_internal_node(l, r));
        }
        if let Some(odd_last) = rem.first() {
            next.push(*odd_last);
        }
        levels.push(next);
    }

    let root = levels
        .last()
        .and_then(|top| top.first())
        .copied()
        .ok_or(CtaiError::MalformedHeader)?;
    let leaf_count = u32::try_from(count).map_err(|_| CtaiError::MalformedHeader)?;

    let mut header_bytes = Vec::with_capacity(16);
    write_header(
        &mut header_bytes,
        EnvelopeType::MerkleBatchSigned,
        S::ID,
        sender_sk.key_epoch(),
        0x0000,
        &[],
    )?;

    let digest = compute_batch_sig_digest(&header_bytes, leaf_count, &root, ext_aad);
    let sig_bundle = sign_message_prepared(sender_sk, SigDomain::MerkleBatch, &[], &digest, rng)?;
    let sig_len = u32::try_from(sig_bundle.len()).map_err(|_| CtaiError::MalformedHeader)?;

    let mut header_wire =
        Vec::with_capacity(header_bytes.len() + 4 + MERKLE_DIGEST_BYTES + 4 + sig_bundle.len());
    header_wire.extend_from_slice(&header_bytes);
    header_wire.extend_from_slice(&leaf_count.to_be_bytes());
    header_wire.extend_from_slice(&root);
    header_wire.extend_from_slice(&sig_len.to_be_bytes());
    header_wire.extend_from_slice(&sig_bundle);

    if header_wire.len() > policy.max_envelope_bytes {
        return Err(CtaiError::MalformedHeader);
    }

    Ok(MerkleBatchResult {
        header_wire,
        root,
        leaf_count,
        blinds,
        levels,
        _suite: PhantomData,
    })
}

/// Convenience seed-only wrapper over [`sign_merkle_batch_prepared`].
pub fn sign_merkle_batch<S: EnvelopeSuite, R: CtaiRng>(
    rng: &mut R,
    sender_sk: &SigningSeed<S>,
    messages: &[&[u8]],
    ext_aad: &[u8],
    policy: &MinimumPolicy,
) -> Result<MerkleBatchResult<S>, CtaiError> {
    if policy.is_production_v1_only() {
        return Err(CtaiError::PolicyViolation);
    }
    if messages.is_empty() || messages.len() > MAX_MERKLE_BATCH_ITEMS {
        return Err(CtaiError::MalformedHeader);
    }
    policy.check_suite::<S>(sender_sk.key_epoch(), false)?;
    let prepared = PreparedSigningKey::from_seed(sender_sk)?;
    sign_merkle_batch_prepared(rng, &prepared, messages, ext_aad, policy)
}

/// Authenticates a `0x07 = MerkleBatchSigned` header ONCE against `sender_vk` and `policy`,
/// returning a [`VerifiedMerkleRoot<S>`] for `$O(\log_2 N)$` (`~4 us`) per-item inclusion verification.
pub fn verify_merkle_batch_header<S: EnvelopeSuite>(
    sender_vk: &VerifyingKey<S>,
    header_wire: &[u8],
    ext_aad: &[u8],
    policy: &MinimumPolicy,
) -> Result<VerifiedMerkleRoot<S>, CtaiError> {
    if policy.is_production_v1_only() {
        return Err(CtaiError::PolicyViolation);
    }
    if header_wire.len() > policy.max_envelope_bytes {
        return Err(CtaiError::MalformedHeader);
    }
    let mut cursor = header_wire;
    let header = parse_header::<S>(&mut cursor)?;
    if header.envelope_type != EnvelopeType::MerkleBatchSigned || header.flags != 0x0000 {
        return Err(CtaiError::MalformedHeader);
    }
    policy.check_suite::<S>(header.key_epoch, false)?;
    if header.key_epoch != sender_vk.key_epoch() {
        return Err(CtaiError::KeyEpochExpired);
    }

    let header_bytes = header_wire
        .get(..header.header_len)
        .ok_or(CtaiError::MalformedHeader)?;
    let leaf_count = read_u32_be(&mut cursor)?;
    if leaf_count == 0 || (leaf_count as usize) > MAX_MERKLE_BATCH_ITEMS {
        return Err(CtaiError::MalformedHeader);
    }
    let root_slice = read_exact(&mut cursor, MERKLE_DIGEST_BYTES)?;
    let root: [u8; MERKLE_DIGEST_BYTES] = root_slice
        .try_into()
        .map_err(|_| CtaiError::MalformedHeader)?;
    let sig_len =
        usize::try_from(read_u32_be(&mut cursor)?).map_err(|_| CtaiError::MalformedHeader)?;
    let sig_bundle = read_exact(&mut cursor, sig_len)?;
    if !cursor.is_empty() {
        return Err(CtaiError::MalformedHeader);
    }

    let digest = compute_batch_sig_digest(header_bytes, leaf_count, &root, ext_aad);
    verify_message(sender_vk, SigDomain::MerkleBatch, &[], &digest, sig_bundle)?;

    Ok(VerifiedMerkleRoot {
        root,
        leaf_count,
        key_epoch: header.key_epoch,
        _suite: PhantomData,
    })
}

/// Verifies a single item's blinded RFC 9162 inclusion proof against an already-verified
/// [`VerifiedMerkleRoot<S>`] in `$O(\log_2 N)$` (`~4 us`, constant-time root comparison).
pub fn verify_merkle_item_proof<S: EnvelopeSuite>(
    verified_root: &VerifiedMerkleRoot<S>,
    message: &[u8],
    proof: &MerkleInclusionProof,
) -> Result<(), CtaiError> {
    if proof.leaf_count != verified_root.leaf_count || proof.leaf_index >= verified_root.leaf_count
    {
        return Err(CtaiError::AuthenticationFailed);
    }

    let mut cur = hash_blinded_leaf(&proof.blind, message);
    let mut idx = proof.leaf_index as usize;
    let mut level_len = proof.leaf_count as usize;
    let mut sib_iter = proof.siblings.iter();

    while level_len > 1 {
        let sib_idx = idx ^ 1;
        if sib_idx < level_len {
            let sib = sib_iter.next().ok_or(CtaiError::AuthenticationFailed)?;
            if (idx & 1) == 0 {
                cur = hash_internal_node(&cur, sib);
            } else {
                cur = hash_internal_node(sib, &cur);
            }
        }
        idx >>= 1;
        level_len = (level_len + 1) >> 1;
    }

    // Reject proofs with unexpected extra trailing siblings
    if sib_iter.next().is_some() {
        return Err(CtaiError::AuthenticationFailed);
    }

    if ct_eq(&cur, &verified_root.root) {
        Ok(())
    } else {
        Err(CtaiError::AuthenticationFailed)
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use ctai_primitives::CtaiInteropXWing;

    use super::*;

    struct FailAfterNBytesRng {
        remaining: usize,
        seed: u8,
    }

    impl CtaiRng for FailAfterNBytesRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), CtaiError> {
            if dest.len() > self.remaining {
                return Err(CtaiError::EntropyFailure);
            }
            for b in dest.iter_mut() {
                self.seed = self.seed.wrapping_add(13);
                *b = self.seed;
            }
            self.remaining -= dest.len();
            Ok(())
        }
    }

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    #[test]
    fn merkle_inclusion_proof_implements_zeroize_on_drop_and_redacts_debug() {
        assert_zeroize_on_drop::<MerkleInclusionProof>();
        assert_zeroize_on_drop::<MerkleBatchResult<CtaiInteropXWing>>();

        let proof = MerkleInclusionProof {
            leaf_index: 0,
            leaf_count: 1,
            blind: [0xA7u8; MERKLE_BLIND_BYTES],
            siblings: Vec::new(),
        };
        let dbg = format!("{proof:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("167"));
    }

    #[test]
    fn merkle_batch_sign_error_paths_cleanly_drop_zeroizing_blinds() -> Result<(), CtaiError> {
        let sk = SigningSeed::<CtaiInteropXWing>::from_seed([0x55u8; 64], 2);
        let prep = PreparedSigningKey::from_seed(&sk)?;
        let msgs: [&[u8]; 3] = [b"m0", b"m1", b"m2"];

        // 1. RNG fails after blind_seed is filled (during signing step after all blinds are derived)
        let mut rng_fail_mid = FailAfterNBytesRng {
            remaining: 32,
            seed: 1,
        };
        let exp = ctai_primitives::ExperimentalSuiteAccess::acknowledge_non_v1_profile();
        let pol = MinimumPolicy::interop_xwing(1, &exp);
        assert_eq!(
            sign_merkle_batch_prepared(&mut rng_fail_mid, &prep, &msgs, b"aad", &pol).err(),
            Some(CtaiError::EntropyFailure)
        );

        // 2. Policy max_envelope_bytes triggers error AFTER blinds and signature are built
        let mut rng_ok = FailAfterNBytesRng {
            remaining: 4096,
            seed: 9,
        };
        let tiny_pol = pol.with_max_envelope_bytes(32);
        assert_eq!(
            sign_merkle_batch_prepared(&mut rng_ok, &prep, &msgs, b"aad", &tiny_pol).err(),
            Some(CtaiError::MalformedHeader)
        );
        Ok(())
    }
}
