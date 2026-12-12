//! Misuse-resistant distinct Authenticated vs. Anonymous Object APIs and third-party verifiable
//! Sign-then-Encrypt (`StE`) non-repudiation receipts.
//!
//! By separating sender-authenticated and anonymous encryption into distinct typed entrypoints:
//! - Authenticated APIs take **non-optional** sender keys and unconditionally enforce
//!   `require_sender_signature = true`, making it structurally impossible to accept an unsigned
//!   ciphertext or accidentally omit sender verification.
//! - Anonymous APIs explicitly reject signed envelopes and policies requiring sender identity.
//! - Both families bind [`ExpectedContext`] into `CTAI-CTX-v1` canonical `ext_aad` with zero
//!   wire-format changes.

use alloc::vec::Vec;
use core::fmt;
use core::marker::PhantomData;

use ctai_combiners::{
    ExpandedDecapsulationKey, PreparedSigningKey, SigDomain, SplitKemCustody, SplitSigCustody,
    verify_message,
};
use ctai_primitives::drbg::CtaiRng;
use ctai_primitives::hash::sha3_512;
use ctai_primitives::{
    CtaiError, DecapsulationSeed, EncapsulationKey, MinimumPolicy, SigningSeed, SuiteId,
    VerifyingKey, ct_eq,
};
use zeroize::Zeroizing;

use crate::EnvelopeSuite;
use crate::context::ExpectedContext;
use crate::single::{
    OpenedSteProof, open_envelope, open_envelope_expanded,
    open_envelope_expanded_with_receipt_internal, open_envelope_split_custody_internal,
    open_envelope_with_receipt_internal, seal_envelope, seal_envelope_prepared,
    seal_envelope_split_custody_internal,
};
use crate::wire::{EnvelopeType, compute_ste_sig_digest, read_exact, read_u16_be, read_u32_be};

/// Canonical domain prefix for serialized [`SteNonRepudiationReceipt`] bundles.
const STE_RECEIPT_MAGIC: &[u8; 12] = b"CTAI-RCPT-v1";

/// Hard upper bound on serialized receipt signature bundle length (`256 KiB`).
const MAX_RECEIPT_SIG_BUNDLE_BYTES: usize = 256 * 1024;

#[inline]
const fn policy_requiring_sender_sig(policy: &MinimumPolicy) -> MinimumPolicy {
    policy.with_require_sender_signature(true)
}

/// Self-contained Malone-Lee third-party verifiable Sign-then-Encrypt (`StE`) non-repudiation
/// receipt extracted when opening an authenticated `0x01 = SingleRecip` object.
///
/// Any third-party verifier holding only the sender's public [`VerifyingKey<S>`], the disclosed
/// plaintext, and the agreed [`ExpectedContext`] can call [`verify_ste_receipt`] without needing
/// the recipient's private decapsulation key.
pub struct SteNonRepudiationReceipt<S: EnvelopeSuite> {
    suite_id: SuiteId,
    sender_epoch: u32,
    sender_vk_dig: [u8; 64],
    recip_pk_dig: [u8; 64],
    canonical_aad_digest: [u8; 64],
    sig_bundle: Vec<u8>,
    _suite: PhantomData<S>,
}

impl<S: EnvelopeSuite> Clone for SteNonRepudiationReceipt<S> {
    fn clone(&self) -> Self {
        Self {
            suite_id: self.suite_id,
            sender_epoch: self.sender_epoch,
            sender_vk_dig: self.sender_vk_dig,
            recip_pk_dig: self.recip_pk_dig,
            canonical_aad_digest: self.canonical_aad_digest,
            sig_bundle: self.sig_bundle.clone(),
            _suite: PhantomData,
        }
    }
}

impl<S: EnvelopeSuite> PartialEq for SteNonRepudiationReceipt<S> {
    fn eq(&self, other: &Self) -> bool {
        self.suite_id == other.suite_id
            && self.sender_epoch == other.sender_epoch
            && self.sender_vk_dig == other.sender_vk_dig
            && self.recip_pk_dig == other.recip_pk_dig
            && self.canonical_aad_digest == other.canonical_aad_digest
            && self.sig_bundle == other.sig_bundle
    }
}

impl<S: EnvelopeSuite> Eq for SteNonRepudiationReceipt<S> {}

impl<S: EnvelopeSuite> fmt::Debug for SteNonRepudiationReceipt<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SteNonRepudiationReceipt")
            .field("suite_id", &self.suite_id)
            .field("sender_epoch", &self.sender_epoch)
            .field("sig_bundle_len", &self.sig_bundle.len())
            .finish_non_exhaustive()
    }
}

impl<S: EnvelopeSuite> SteNonRepudiationReceipt<S> {
    fn from_opened_proof(proof: OpenedSteProof, canonical_aad: &[u8]) -> Self {
        Self {
            suite_id: S::ID,
            sender_epoch: proof.sender_epoch,
            sender_vk_dig: proof.sender_vk_dig,
            recip_pk_dig: proof.recip_pk_dig,
            canonical_aad_digest: sha3_512(canonical_aad),
            sig_bundle: proof.sig_bundle,
            _suite: PhantomData,
        }
    }

    /// Returns the cryptographic suite bound into this receipt.
    #[inline]
    pub const fn suite_id(&self) -> SuiteId {
        self.suite_id
    }

    /// Returns the sender's key rotation epoch bound into this receipt.
    #[inline]
    pub const fn sender_epoch(&self) -> u32 {
        self.sender_epoch
    }

    /// Returns the `SHA3-512` digest of the sender's composite verifying key.
    #[inline]
    pub const fn sender_vk_digest(&self) -> &[u8; 64] {
        &self.sender_vk_dig
    }

    /// Returns the `SHA3-512` bundle digest of the intended recipient's encapsulation key.
    #[inline]
    pub const fn recipient_pk_digest(&self) -> &[u8; 64] {
        &self.recip_pk_dig
    }

    /// Returns the `SHA3-512` digest of the canonical `CTAI-CTX-v1` associated data.
    #[inline]
    pub const fn canonical_aad_digest(&self) -> &[u8; 64] {
        &self.canonical_aad_digest
    }

    /// Returns the raw composite signature bundle carried in this receipt.
    #[inline]
    pub fn sig_bundle(&self) -> &[u8] {
        &self.sig_bundle
    }

    /// Serializes this receipt into a deterministic, length-delimited binary format.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CtaiError> {
        if self.sig_bundle.is_empty() || self.sig_bundle.len() > MAX_RECEIPT_SIG_BUNDLE_BYTES {
            return Err(CtaiError::MalformedHeader);
        }
        let sig_len =
            u32::try_from(self.sig_bundle.len()).map_err(|_| CtaiError::MalformedHeader)?;
        let total = 12usize
            .checked_add(2)
            .and_then(|n| n.checked_add(4))
            .and_then(|n| n.checked_add(64 * 3))
            .and_then(|n| n.checked_add(4))
            .and_then(|n| n.checked_add(self.sig_bundle.len()))
            .ok_or(CtaiError::MalformedHeader)?;

        let mut out = alloc::vec![0u8; total];
        out.get_mut(0..12)
            .ok_or(CtaiError::MalformedHeader)?
            .copy_from_slice(STE_RECEIPT_MAGIC);
        out.get_mut(12..14)
            .ok_or(CtaiError::MalformedHeader)?
            .copy_from_slice(&self.suite_id.to_be_bytes());
        out.get_mut(14..18)
            .ok_or(CtaiError::MalformedHeader)?
            .copy_from_slice(&self.sender_epoch.to_be_bytes());
        out.get_mut(18..82)
            .ok_or(CtaiError::MalformedHeader)?
            .copy_from_slice(&self.sender_vk_dig);
        out.get_mut(82..146)
            .ok_or(CtaiError::MalformedHeader)?
            .copy_from_slice(&self.recip_pk_dig);
        out.get_mut(146..210)
            .ok_or(CtaiError::MalformedHeader)?
            .copy_from_slice(&self.canonical_aad_digest);
        out.get_mut(210..214)
            .ok_or(CtaiError::MalformedHeader)?
            .copy_from_slice(&sig_len.to_be_bytes());
        out.get_mut(214..total)
            .ok_or(CtaiError::MalformedHeader)?
            .copy_from_slice(&self.sig_bundle);
        Ok(out)
    }

    /// Strictly parses a serialized [`SteNonRepudiationReceipt<S>`], rejecting wrong suites,
    /// truncated inputs, oversized signature bundles, or trailing bytes.
    pub fn from_bytes(wire: &[u8]) -> Result<Self, CtaiError> {
        const FIXED_PREFIX_BYTES: usize = 12 + 2 + 4 + (64 * 3) + 4;
        if wire.len() <= FIXED_PREFIX_BYTES {
            return Err(CtaiError::MalformedHeader);
        }
        let mut cursor = wire;
        let magic = read_exact(&mut cursor, STE_RECEIPT_MAGIC.len())?;
        if magic != STE_RECEIPT_MAGIC {
            return Err(CtaiError::MalformedHeader);
        }
        let suite_id = SuiteId::from_u16(read_u16_be(&mut cursor)?)?;
        if suite_id != S::ID {
            return Err(CtaiError::PolicyViolation);
        }
        let sender_epoch = read_u32_be(&mut cursor)?;
        let sender_vk_dig: [u8; 64] = read_exact(&mut cursor, 64)?
            .try_into()
            .map_err(|_| CtaiError::MalformedHeader)?;
        let recip_pk_dig: [u8; 64] = read_exact(&mut cursor, 64)?
            .try_into()
            .map_err(|_| CtaiError::MalformedHeader)?;
        let canonical_aad_digest: [u8; 64] = read_exact(&mut cursor, 64)?
            .try_into()
            .map_err(|_| CtaiError::MalformedHeader)?;
        let sig_len =
            usize::try_from(read_u32_be(&mut cursor)?).map_err(|_| CtaiError::MalformedHeader)?;
        if sig_len == 0 || sig_len > MAX_RECEIPT_SIG_BUNDLE_BYTES || cursor.len() != sig_len {
            return Err(CtaiError::MalformedHeader);
        }
        let sig_bundle = read_exact(&mut cursor, sig_len)?.to_vec();

        Ok(Self {
            suite_id,
            sender_epoch,
            sender_vk_dig,
            recip_pk_dig,
            canonical_aad_digest,
            sig_bundle,
            _suite: PhantomData,
        })
    }
}

/// Verifies a third-party Malone-Lee [`SteNonRepudiationReceipt<S>`] over
/// `(plaintext, expected_ctx)` using ONLY the sender's public [`VerifyingKey<S>`] and an
/// expected 64-byte recipient public-key bundle digest (`expected_recipient_pk_digest`).
pub fn verify_ste_receipt_for_recipient_digest<S: EnvelopeSuite>(
    receipt: &SteNonRepudiationReceipt<S>,
    sender_vk: &VerifyingKey<S>,
    expected_recipient_pk_digest: &[u8; 64],
    plaintext: &[u8],
    expected_ctx: &ExpectedContext,
    policy: &MinimumPolicy,
) -> Result<(), CtaiError> {
    if receipt.suite_id != S::ID {
        return Err(CtaiError::PolicyViolation);
    }
    policy.check_suite::<S>(sender_vk.key_epoch(), false)?;
    policy.check_suite::<S>(receipt.sender_epoch, false)?;

    let canonical_aad = expected_ctx.to_canonical_aad()?;
    let expected_aad_dig = sha3_512(&canonical_aad);

    if receipt.sender_epoch != sender_vk.key_epoch()
        || !ct_eq(&receipt.sender_vk_dig, sender_vk.sig_pk_digest())
        || !ct_eq(&receipt.recip_pk_dig, expected_recipient_pk_digest)
        || !ct_eq(&receipt.canonical_aad_digest, &expected_aad_dig)
    {
        return Err(CtaiError::AuthenticationFailed);
    }

    let digest = Zeroizing::new(compute_ste_sig_digest(
        S::ID,
        EnvelopeType::SingleRecip,
        sender_vk.key_epoch(),
        sender_vk.sig_pk_digest(),
        expected_recipient_pk_digest,
        &canonical_aad,
        plaintext,
    ));
    verify_message(
        sender_vk,
        SigDomain::EnvelopeAttached,
        &[],
        &*digest,
        &receipt.sig_bundle,
    )
}

/// Verifies a third-party Malone-Lee [`SteNonRepudiationReceipt<S>`] over
/// `(plaintext, expected_ctx)` using ONLY the sender's public [`VerifyingKey<S>`] and the
/// expected recipient's public [`EncapsulationKey<S>`] (no recipient private key required).
pub fn verify_ste_receipt<S: EnvelopeSuite>(
    receipt: &SteNonRepudiationReceipt<S>,
    sender_vk: &VerifyingKey<S>,
    expected_recipient_pk: &EncapsulationKey<S>,
    plaintext: &[u8],
    expected_ctx: &ExpectedContext,
    policy: &MinimumPolicy,
) -> Result<(), CtaiError> {
    policy.check_suite::<S>(expected_recipient_pk.key_epoch(), false)?;
    verify_ste_receipt_for_recipient_digest(
        receipt,
        sender_vk,
        expected_recipient_pk.pk_bundle_digest(),
        plaintext,
        expected_ctx,
        policy,
    )
}

/// Seals a sender-authenticated `0x01 = SingleRecip` object bound to [`ExpectedContext`].
///
/// Unconditionally enforces sender signing (`require_sender_signature = true`) regardless of
/// `policy.require_sender_signature`.
pub fn seal_authenticated_object<S: EnvelopeSuite, R: CtaiRng>(
    rng: &mut R,
    recipient_pk: &EncapsulationKey<S>,
    sender_sk: &SigningSeed<S>,
    plaintext: &[u8],
    expected_ctx: &ExpectedContext,
    policy: &MinimumPolicy,
) -> Result<Vec<u8>, CtaiError> {
    if policy.is_production_v1_only() && !R::IS_PER_DRAW_PREDICTION_RESISTANT {
        return Err(CtaiError::PolicyViolation);
    }
    let aad = expected_ctx.to_canonical_aad()?;
    let enforced = policy_requiring_sender_sig(policy);
    seal_envelope(
        rng,
        recipient_pk,
        Some(sender_sk),
        plaintext,
        &aad,
        &enforced,
    )
}

/// Seals a sender-authenticated `0x01 = SingleRecip` object using a pre-expanded
/// [`PreparedSigningKey<S>`], bound to [`ExpectedContext`].
///
/// Unconditionally enforces sender signing (`require_sender_signature = true`).
pub fn seal_authenticated_object_prepared<S: EnvelopeSuite, R: CtaiRng>(
    rng: &mut R,
    recipient_pk: &EncapsulationKey<S>,
    sender_sk: &PreparedSigningKey<S>,
    plaintext: &[u8],
    expected_ctx: &ExpectedContext,
    policy: &MinimumPolicy,
) -> Result<Vec<u8>, CtaiError> {
    if policy.is_production_v1_only() && !R::IS_PER_DRAW_PREDICTION_RESISTANT {
        return Err(CtaiError::PolicyViolation);
    }
    let aad = expected_ctx.to_canonical_aad()?;
    let enforced = policy_requiring_sender_sig(policy);
    seal_envelope_prepared(
        rng,
        recipient_pk,
        Some(sender_sk),
        plaintext,
        &aad,
        &enforced,
    )
}

/// Opens and authenticates a sender-signed `0x01 = SingleRecip` object against a mandatory
/// `expected_sender_vk` and [`ExpectedContext`].
///
/// Unsigned envelopes are structurally rejected with [`CtaiError::PolicyViolation`].
pub fn open_authenticated_object<S: EnvelopeSuite>(
    recipient_sk: &DecapsulationSeed<S>,
    expected_sender_vk: &VerifyingKey<S>,
    envelope: &[u8],
    expected_ctx: &ExpectedContext,
    policy: &MinimumPolicy,
) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
    let aad = expected_ctx.to_canonical_aad()?;
    let enforced = policy_requiring_sender_sig(policy);
    open_envelope(
        recipient_sk,
        Some(expected_sender_vk),
        envelope,
        &aad,
        &enforced,
    )
}

/// Opens and authenticates a sender-signed `0x01 = SingleRecip` object using a pre-expanded
/// [`ExpandedDecapsulationKey<S>`] against a mandatory `expected_sender_vk` and [`ExpectedContext`].
pub fn open_authenticated_object_expanded<S: EnvelopeSuite>(
    recipient_dk: &ExpandedDecapsulationKey<S>,
    expected_sender_vk: &VerifyingKey<S>,
    envelope: &[u8],
    expected_ctx: &ExpectedContext,
    policy: &MinimumPolicy,
) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
    let aad = expected_ctx.to_canonical_aad()?;
    let enforced = policy_requiring_sender_sig(policy);
    open_envelope_expanded(
        recipient_dk,
        Some(expected_sender_vk),
        envelope,
        &aad,
        &enforced,
    )
}

/// Opens a sender-signed `0x01 = SingleRecip` object and returns both the verified plaintext and
/// a self-contained [`SteNonRepudiationReceipt<S>`] verifiable by third parties.
pub fn open_authenticated_object_with_receipt<S: EnvelopeSuite>(
    recipient_sk: &DecapsulationSeed<S>,
    expected_sender_vk: &VerifyingKey<S>,
    envelope: &[u8],
    expected_ctx: &ExpectedContext,
    policy: &MinimumPolicy,
) -> Result<(Zeroizing<Vec<u8>>, SteNonRepudiationReceipt<S>), CtaiError> {
    let aad = expected_ctx.to_canonical_aad()?;
    let enforced = policy_requiring_sender_sig(policy);
    let (pt, proof) = open_envelope_with_receipt_internal(
        recipient_sk,
        expected_sender_vk,
        envelope,
        &aad,
        &enforced,
    )?;
    Ok((pt, SteNonRepudiationReceipt::from_opened_proof(proof, &aad)))
}

/// Opens a sender-signed `0x01 = SingleRecip` object using a pre-expanded decapsulation key
/// and returns both the verified plaintext and a self-contained [`SteNonRepudiationReceipt<S>`].
pub fn open_authenticated_object_expanded_with_receipt<S: EnvelopeSuite>(
    recipient_dk: &ExpandedDecapsulationKey<S>,
    expected_sender_vk: &VerifyingKey<S>,
    envelope: &[u8],
    expected_ctx: &ExpectedContext,
    policy: &MinimumPolicy,
) -> Result<(Zeroizing<Vec<u8>>, SteNonRepudiationReceipt<S>), CtaiError> {
    let aad = expected_ctx.to_canonical_aad()?;
    let enforced = policy_requiring_sender_sig(policy);
    let (pt, proof) = open_envelope_expanded_with_receipt_internal(
        recipient_dk,
        expected_sender_vk,
        envelope,
        &aad,
        &enforced,
    )?;
    Ok((pt, SteNonRepudiationReceipt::from_opened_proof(proof, &aad)))
}

/// Seals a sender-authenticated `0x01 = SingleRecip` object using zero-MPC split-custody
/// component signing (`SplitSigCustody`), bound to [`ExpectedContext`].
///
/// Produces wire-identical `CTAI-PQ-ENV v1` bytes indistinguishable from
/// [`seal_authenticated_object`].
pub fn seal_authenticated_split_custody<S: EnvelopeSuite, C: SplitSigCustody<S>, R: CtaiRng>(
    rng: &mut R,
    recipient_pk: &EncapsulationKey<S>,
    sender_custody: &C,
    plaintext: &[u8],
    expected_ctx: &ExpectedContext,
    policy: &MinimumPolicy,
) -> Result<Vec<u8>, CtaiError> {
    if policy.is_production_v1_only() && !R::IS_PER_DRAW_PREDICTION_RESISTANT {
        return Err(CtaiError::PolicyViolation);
    }
    let aad = expected_ctx.to_canonical_aad()?;
    let enforced = policy_requiring_sender_sig(policy);
    seal_envelope_split_custody_internal(
        rng,
        recipient_pk,
        sender_custody,
        plaintext,
        &aad,
        &enforced,
    )
}

/// Opens and authenticates a sender-signed `0x01 = SingleRecip` object using zero-MPC
/// split-custody KEM decapsulation (`SplitKemCustody`) against a mandatory `expected_sender_vk`
/// and [`ExpectedContext`].
pub fn open_authenticated_split_custody<S: EnvelopeSuite, C: SplitKemCustody<S>>(
    recipient_custody: &C,
    expected_sender_vk: &VerifyingKey<S>,
    envelope: &[u8],
    expected_ctx: &ExpectedContext,
    policy: &MinimumPolicy,
) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
    let aad = expected_ctx.to_canonical_aad()?;
    let enforced = policy_requiring_sender_sig(policy);
    let (pt, _) = open_envelope_split_custody_internal(
        recipient_custody,
        expected_sender_vk,
        envelope,
        &aad,
        &enforced,
        false,
    )?;
    Ok(pt)
}

/// Opens and authenticates a sender-signed `0x01 = SingleRecip` object using zero-MPC
/// split-custody KEM decapsulation (`SplitKemCustody`) and returns both the verified plaintext
/// and a third-party verifiable [`SteNonRepudiationReceipt<S>`].
pub fn open_authenticated_split_custody_with_receipt<S: EnvelopeSuite, C: SplitKemCustody<S>>(
    recipient_custody: &C,
    expected_sender_vk: &VerifyingKey<S>,
    envelope: &[u8],
    expected_ctx: &ExpectedContext,
    policy: &MinimumPolicy,
) -> Result<(Zeroizing<Vec<u8>>, SteNonRepudiationReceipt<S>), CtaiError> {
    let aad = expected_ctx.to_canonical_aad()?;
    let enforced = policy_requiring_sender_sig(policy);
    let (pt, proof) = open_envelope_split_custody_internal(
        recipient_custody,
        expected_sender_vk,
        envelope,
        &aad,
        &enforced,
        true,
    )?;
    let proof = proof.ok_or(CtaiError::PolicyViolation)?;
    Ok((pt, SteNonRepudiationReceipt::from_opened_proof(proof, &aad)))
}

/// Seals an explicitly **unauthenticated-sender** (anonymous) `0x01 = SingleRecip` object bound
/// to [`ExpectedContext`].
///
/// Fails closed with [`CtaiError::PolicyViolation`] if `policy.require_sender_signature` is `true`.
pub fn seal_anonymous_object<S: EnvelopeSuite, R: CtaiRng>(
    rng: &mut R,
    recipient_pk: &EncapsulationKey<S>,
    plaintext: &[u8],
    expected_ctx: &ExpectedContext,
    policy: &MinimumPolicy,
) -> Result<Vec<u8>, CtaiError> {
    if policy.is_production_v1_only() && !R::IS_PER_DRAW_PREDICTION_RESISTANT {
        return Err(CtaiError::PolicyViolation);
    }
    let aad = expected_ctx.to_canonical_aad()?;
    seal_envelope(rng, recipient_pk, None, plaintext, &aad, policy)
}

/// Opens an explicitly **unauthenticated-sender** (anonymous) `0x01 = SingleRecip` object bound
/// to [`ExpectedContext`].
///
/// Strictly rejects envelopes carrying attached sender signatures (`FLAG_ATTACHED_SIG`) and
/// policies with `require_sender_signature == true` with [`CtaiError::PolicyViolation`].
pub fn open_anonymous_object<S: EnvelopeSuite>(
    recipient_sk: &DecapsulationSeed<S>,
    envelope: &[u8],
    expected_ctx: &ExpectedContext,
    policy: &MinimumPolicy,
) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
    let aad = expected_ctx.to_canonical_aad()?;
    open_envelope(recipient_sk, None, envelope, &aad, policy)
}

/// Opens an explicitly **unauthenticated-sender** (anonymous) `0x01 = SingleRecip` object using
/// a pre-expanded [`ExpandedDecapsulationKey<S>`], bound to [`ExpectedContext`].
pub fn open_anonymous_object_expanded<S: EnvelopeSuite>(
    recipient_dk: &ExpandedDecapsulationKey<S>,
    envelope: &[u8],
    expected_ctx: &ExpectedContext,
    policy: &MinimumPolicy,
) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
    let aad = expected_ctx.to_canonical_aad()?;
    open_envelope_expanded(recipient_dk, None, envelope, &aad, policy)
}

#[cfg(test)]
mod tests {
    use ctai_combiners::{keygen_from_seed, sig_keygen_from_seed};
    use ctai_primitives::CtaiInteropXWing;
    use ctai_primitives::drbg::{CtaiDrbg, EntropySource};

    use super::*;
    use crate::context::RequiredContextSchema;

    struct TestEntropy(u8);
    impl EntropySource for TestEntropy {
        fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), CtaiError> {
            for b in dest.iter_mut() {
                *b = self.0;
                self.0 = self.0.wrapping_add(13).wrapping_add(1);
            }
            Ok(())
        }
    }

    #[test]
    fn verify_ste_receipt_rejects_mismatched_recipient_encapsulation_key() -> Result<(), CtaiError>
    {
        let mut rng = CtaiDrbg::new_from_entropy(TestEntropy(7))?;
        let policy = MinimumPolicy::production_v1_compact(1);

        let recip_a_sk = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x11u8; 64], 2);
        let recip_a_ek = keygen_from_seed(&recip_a_sk)?;
        let recip_b_sk = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x22u8; 64], 2);
        let recip_b_ek = keygen_from_seed(&recip_b_sk)?;
        let recip_expired_sk = DecapsulationSeed::<CtaiInteropXWing>::from_seed([0x11u8; 64], 0);
        let recip_expired_ek = keygen_from_seed(&recip_expired_sk)?;

        let sender_sk = SigningSeed::<CtaiInteropXWing>::from_seed([0x33u8; 64], 2);
        let sender_vk = sig_keygen_from_seed(&sender_sk)?;

        let schema = RequiredContextSchema::new(1, &["purpose"], false);
        let ctx = ExpectedContext::builder(&schema)
            .set("purpose", b"receipt-recipient-binding")
            .build()?;

        let wire = seal_authenticated_object(
            &mut rng,
            &recip_a_ek,
            &sender_sk,
            b"recipient-a-secret",
            &ctx,
            &policy,
        )?;
        let (pt, receipt) =
            open_authenticated_object_with_receipt(&recip_a_sk, &sender_vk, &wire, &ctx, &policy)?;

        // Valid against Recipient A
        verify_ste_receipt(&receipt, &sender_vk, &recip_a_ek, &pt, &ctx, &policy)?;

        // Rejected against Recipient B
        assert_eq!(
            verify_ste_receipt(&receipt, &sender_vk, &recip_b_ek, &pt, &ctx, &policy),
            Err(CtaiError::AuthenticationFailed)
        );

        // Rejected against expired recipient epoch
        assert_eq!(
            verify_ste_receipt(&receipt, &sender_vk, &recip_expired_ek, &pt, &ctx, &policy),
            Err(CtaiError::KeyEpochExpired)
        );
        Ok(())
    }
}
