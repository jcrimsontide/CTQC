//! Envelope Type `0x01 = SingleRecip` (`SPEC.md` §2.6 & §5).

use alloc::vec::Vec;

use ctai_aead::AeadSession;
use ctai_combiners::{
    ExpandedDecapsulationKey, PreparedSigningKey, SharedSecretMaster, SigDomain, SplitKemCustody,
    SplitSigCustody, decapsulate_expanded, decapsulate_expanded_serial, decapsulate_split_custody,
    encapsulate, sign_message_prepared, sign_split_custody, verify_message,
};
use ctai_primitives::drbg::CtaiRng;
use ctai_primitives::{
    CtaiError, DecapsulationSeed, EncapsulationKey, MinimumPolicy, SigningSeed, VerifyingKey,
};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

use crate::EnvelopeSuite;
use crate::wire::{
    EnvelopeType, FLAG_ATTACHED_SIG, append_ste_msg_and_sig, compute_ste_sig_digest,
    derive_root_aead_material, parse_header, parse_ste_msg_and_sig, read_exact, read_u32_be,
    read_u64_be, validate_attached_sig_policy, write_header,
};

/// Seals a `0x01 = SingleRecip` envelope to `recipient_pk` with optional attached sender signature.
///
/// Enforces `policy` symmetrically before performing any encryption or signing.
pub fn seal_envelope<S: EnvelopeSuite, R: CtaiRng>(
    rng: &mut R,
    recipient_pk: &EncapsulationKey<S>,
    sender_sk: Option<&SigningSeed<S>>,
    plaintext: &[u8],
    aad: &[u8],
    policy: &MinimumPolicy,
) -> Result<Vec<u8>, CtaiError> {
    if policy.is_production_v1_only() && !R::IS_PER_DRAW_PREDICTION_RESISTANT {
        return Err(CtaiError::PolicyViolation);
    }
    policy.check_suite::<S>(recipient_pk.key_epoch(), false)?;
    if policy.require_sender_signature && sender_sk.is_none() {
        return Err(CtaiError::PolicyViolation);
    }
    if let Some(sk) = sender_sk
        && sk.key_epoch() < policy.min_key_epoch
    {
        return Err(CtaiError::KeyEpochExpired);
    }

    let prepared = match sender_sk {
        Some(sk) => Some(PreparedSigningKey::from_seed(sk)?),
        None => None,
    };
    seal_envelope_prepared(rng, recipient_pk, prepared.as_ref(), plaintext, aad, policy)
}

/// Seals a `0x01 = SingleRecip` envelope using an optional pre-expanded [`PreparedSigningKey<S>`],
/// eliminating per-envelope signature keygen overhead on attached Sign-then-Encrypt envelopes.
pub fn seal_envelope_prepared<S: EnvelopeSuite, R: CtaiRng>(
    rng: &mut R,
    recipient_pk: &EncapsulationKey<S>,
    sender_sk: Option<&PreparedSigningKey<S>>,
    plaintext: &[u8],
    aad: &[u8],
    policy: &MinimumPolicy,
) -> Result<Vec<u8>, CtaiError> {
    if policy.is_production_v1_only() && !R::IS_PER_DRAW_PREDICTION_RESISTANT {
        return Err(CtaiError::PolicyViolation);
    }
    policy.check_suite::<S>(recipient_pk.key_epoch(), false)?;
    if policy.require_sender_signature && sender_sk.is_none() {
        return Err(CtaiError::PolicyViolation);
    }
    if let Some(sk) = sender_sk
        && sk.key_epoch() < policy.min_key_epoch
    {
        return Err(CtaiError::KeyEpochExpired);
    }

    let flags = if sender_sk.is_some() {
        FLAG_ATTACHED_SIG
    } else {
        0x0000
    };

    let (kem_ct, ss) = encapsulate(recipient_pk, rng)?;
    let (k_root, cnsa_iv) =
        derive_root_aead_material(&ss, EnvelopeType::SingleRecip, recipient_pk, &kem_ct)?;

    let mut nonce_buf = [0u8; 32];
    let aead_nonce = nonce_buf
        .get_mut(..S::AEAD_NONCE_BYTES)
        .ok_or(CtaiError::InvalidKeyLength)?;
    if let Some(base_iv) = cnsa_iv {
        aead_nonce.copy_from_slice(&base_iv);
    } else {
        rng.fill_bytes(aead_nonce)?;
    }

    let inner_owned = if let Some(sk) = sender_sk {
        let vk = sk.verifying_key();
        let digest = Zeroizing::new(compute_ste_sig_digest(
            S::ID,
            EnvelopeType::SingleRecip,
            sk.key_epoch(),
            vk.sig_pk_digest(),
            recipient_pk.pk_bundle_digest(),
            aad,
            plaintext,
        ));
        let sig_bundle = Zeroizing::new(sign_message_prepared(
            sk,
            SigDomain::EnvelopeAttached,
            &[],
            &*digest,
            rng,
        )?);
        let inner_cap = 8usize
            .saturating_add(plaintext.len())
            .saturating_add(4)
            .saturating_add(sig_bundle.len());
        let mut buf = Zeroizing::new(Vec::with_capacity(inner_cap));
        append_ste_msg_and_sig(&mut buf, plaintext, &sig_bundle)?;
        Some(buf)
    } else {
        None
    };
    let inner_pt: &[u8] = inner_owned.as_deref().map_or(plaintext, Vec::as_slice);
    seal_single_with_ephemeral(
        recipient_pk,
        flags,
        &kem_ct,
        &k_root,
        aead_nonce,
        inner_pt,
        aad,
        policy,
    )
}

/// Seals a sender-authenticated `0x01 = SingleRecip` envelope using zero-MPC split-custody
/// component signing (`SplitSigCustody`), emitting wire-identical `CTAI-PQ-ENV v1` bytes.
pub(crate) fn seal_envelope_split_custody_internal<
    S: EnvelopeSuite,
    C: SplitSigCustody<S>,
    R: CtaiRng,
>(
    rng: &mut R,
    recipient_pk: &EncapsulationKey<S>,
    sender_custody: &C,
    plaintext: &[u8],
    aad: &[u8],
    policy: &MinimumPolicy,
) -> Result<Vec<u8>, CtaiError> {
    if policy.is_production_v1_only() && !R::IS_PER_DRAW_PREDICTION_RESISTANT {
        return Err(CtaiError::PolicyViolation);
    }
    policy.check_suite::<S>(recipient_pk.key_epoch(), false)?;
    let sender_epoch = sender_custody.key_epoch();
    policy.check_suite::<S>(sender_epoch, false)?;
    let vk = sender_custody.verifying_key();
    if vk.key_epoch() != sender_epoch {
        return Err(CtaiError::KeyEpochExpired);
    }

    let (kem_ct, ss) = encapsulate(recipient_pk, rng)?;
    let (k_root, cnsa_iv) =
        derive_root_aead_material(&ss, EnvelopeType::SingleRecip, recipient_pk, &kem_ct)?;

    let mut nonce_buf = [0u8; 32];
    let aead_nonce = nonce_buf
        .get_mut(..S::AEAD_NONCE_BYTES)
        .ok_or(CtaiError::InvalidKeyLength)?;
    if let Some(base_iv) = cnsa_iv {
        aead_nonce.copy_from_slice(&base_iv);
    } else {
        rng.fill_bytes(aead_nonce)?;
    }

    let digest = Zeroizing::new(compute_ste_sig_digest(
        S::ID,
        EnvelopeType::SingleRecip,
        sender_epoch,
        vk.sig_pk_digest(),
        recipient_pk.pk_bundle_digest(),
        aad,
        plaintext,
    ));
    let sig_bundle = Zeroizing::new(sign_split_custody(
        sender_custody,
        SigDomain::EnvelopeAttached,
        &[],
        &*digest,
        rng,
    )?);
    let inner_cap = 8usize
        .saturating_add(plaintext.len())
        .saturating_add(4)
        .saturating_add(sig_bundle.len());
    let mut inner_pt = Zeroizing::new(Vec::with_capacity(inner_cap));
    append_ste_msg_and_sig(&mut inner_pt, plaintext, &sig_bundle)?;

    seal_single_with_ephemeral(
        recipient_pk,
        FLAG_ATTACHED_SIG,
        &kem_ct,
        &k_root,
        aead_nonce,
        &inner_pt,
        aad,
        policy,
    )
}

#[allow(clippy::too_many_arguments)]
fn seal_single_with_ephemeral<S: EnvelopeSuite>(
    recipient_pk: &EncapsulationKey<S>,
    flags: u16,
    kem_ct: &[u8],
    k_root: &[u8; 32],
    aead_nonce: &[u8],
    inner_pt: &[u8],
    aad: &[u8],
    policy: &MinimumPolicy,
) -> Result<Vec<u8>, CtaiError> {
    let kem_ct_len = u32::try_from(kem_ct.len()).map_err(|_| CtaiError::MalformedHeader)?;
    let pt_len_u64 = u64::try_from(inner_pt.len()).map_err(|_| CtaiError::MalformedHeader)?;

    let mut out = Vec::with_capacity(
        16 + 4 + kem_ct.len() + aead_nonce.len() + 8 + inner_pt.len() + S::WIRE_TAG_BYTES,
    );
    write_header(
        &mut out,
        EnvelopeType::SingleRecip,
        S::ID,
        recipient_pk.key_epoch(),
        flags,
        &[],
    )?;
    out.extend_from_slice(&kem_ct_len.to_be_bytes());
    out.extend_from_slice(kem_ct);
    out.extend_from_slice(aead_nonce);
    out.extend_from_slice(&pt_len_u64.to_be_bytes());

    let aead = AeadSession::<S>::new(k_root)?;
    let mut ct_and_tag = Vec::with_capacity(inner_pt.len().saturating_add(S::WIRE_TAG_BYTES));
    aead.seal_detached_canonical(aead_nonce, &out, aad, inner_pt, &mut ct_and_tag)?;
    out.extend_from_slice(&ct_and_tag);

    if out.len() > policy.max_envelope_bytes {
        return Err(CtaiError::MalformedHeader);
    }
    Ok(out)
}

/// Opens and authenticates a `0x01 = SingleRecip` envelope, rejecting downgrade, retired epochs,
/// trailing bytes, missing trusted sender keys, and tampering.
pub fn open_envelope<S: EnvelopeSuite>(
    recipient_sk: &DecapsulationSeed<S>,
    expected_sender_pk: Option<&VerifyingKey<S>>,
    envelope: &[u8],
    expected_aad: &[u8],
    policy: &MinimumPolicy,
) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
    let parsed = parse_single_wire::<S>(
        recipient_sk.key_epoch(),
        expected_sender_pk,
        envelope,
        policy,
    )?;
    let dk = ExpandedDecapsulationKey::from_seed(recipient_sk)
        .map_err(|_| CtaiError::AuthenticationFailed)?;
    open_single_parsed(&dk, expected_sender_pk, expected_aad, &parsed, false)
}

/// Opens and authenticates a `0x01 = SingleRecip` envelope using a pre-expanded
/// [`ExpandedDecapsulationKey<S>`] with zero per-call KEM keygen overhead.
pub fn open_envelope_expanded<S: EnvelopeSuite>(
    recipient_dk: &ExpandedDecapsulationKey<S>,
    expected_sender_pk: Option<&VerifyingKey<S>>,
    envelope: &[u8],
    expected_aad: &[u8],
    policy: &MinimumPolicy,
) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
    let parsed = parse_single_wire::<S>(
        recipient_dk.key_epoch(),
        expected_sender_pk,
        envelope,
        policy,
    )?;
    open_single_parsed(
        recipient_dk,
        expected_sender_pk,
        expected_aad,
        &parsed,
        false,
    )
}

/// Opens and authenticates a `0x01 = SingleRecip` envelope using a pre-expanded
/// [`ExpandedDecapsulationKey<S>`] without internal multi-threaded KEM fan-out.
///
/// Designed for caller-managed batch worker pools and FFI worker threads to prevent nested
/// thread-pool oversubscription while executing the exact same cryptographic checks as
/// [`open_envelope_expanded`].
pub fn open_envelope_expanded_serial<S: EnvelopeSuite>(
    recipient_dk: &ExpandedDecapsulationKey<S>,
    expected_sender_pk: Option<&VerifyingKey<S>>,
    envelope: &[u8],
    expected_aad: &[u8],
    policy: &MinimumPolicy,
) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
    let parsed = parse_single_wire::<S>(
        recipient_dk.key_epoch(),
        expected_sender_pk,
        envelope,
        policy,
    )?;
    open_single_parsed(
        recipient_dk,
        expected_sender_pk,
        expected_aad,
        &parsed,
        true,
    )
}

struct ParsedSingle<'a> {
    has_sig: bool,
    kem_ct: &'a [u8],
    aead_nonce: &'a [u8],
    wire_prefix: &'a [u8],
    ciphertext: &'a [u8],
    wire_tag: &'a [u8],
}

fn parse_single_wire<'a, S: EnvelopeSuite>(
    recipient_epoch: u32,
    expected_sender_pk: Option<&VerifyingKey<S>>,
    envelope: &'a [u8],
    policy: &MinimumPolicy,
) -> Result<ParsedSingle<'a>, CtaiError> {
    if envelope.len() > policy.max_envelope_bytes {
        return Err(CtaiError::MalformedHeader);
    }

    let mut cursor = envelope;
    let header = parse_header::<S>(&mut cursor)?;
    if header.envelope_type != EnvelopeType::SingleRecip {
        return Err(CtaiError::MalformedHeader);
    }

    // Check suite & epoch policy on BOTH recipient key and wire header
    policy.check_suite::<S>(recipient_epoch, false)?;
    policy.check_suite::<S>(header.key_epoch, false)?;
    if header.key_epoch != recipient_epoch {
        return Err(CtaiError::KeyEpochExpired);
    }

    let has_sig = validate_attached_sig_policy::<S>(header.flags, expected_sender_pk, policy)?;

    let kem_ct_len =
        usize::try_from(read_u32_be(&mut cursor)?).map_err(|_| CtaiError::MalformedHeader)?;
    let kem_ct = read_exact(&mut cursor, kem_ct_len)?;
    let aead_nonce = read_exact(&mut cursor, S::AEAD_NONCE_BYTES)?;
    let ct_len_u64 = read_u64_be(&mut cursor)?;
    let ct_len = usize::try_from(ct_len_u64).map_err(|_| CtaiError::MalformedHeader)?;

    let wire_prefix_len = envelope
        .len()
        .checked_sub(cursor.len())
        .ok_or(CtaiError::MalformedHeader)?;
    let wire_prefix = envelope
        .get(..wire_prefix_len)
        .ok_or(CtaiError::MalformedHeader)?;

    let ciphertext = read_exact(&mut cursor, ct_len)?;
    let wire_tag = read_exact(&mut cursor, S::WIRE_TAG_BYTES)?;

    // Zero trailing bytes permitted (StE signatures reside strictly inside AEAD)
    if !cursor.is_empty() {
        return Err(CtaiError::MalformedHeader);
    }

    Ok(ParsedSingle {
        has_sig,
        kem_ct,
        aead_nonce,
        wire_prefix,
        ciphertext,
        wire_tag,
    })
}

pub(crate) struct OpenedSteProof {
    pub(crate) sender_epoch: u32,
    pub(crate) sender_vk_dig: [u8; 64],
    pub(crate) recip_pk_dig: [u8; 64],
    pub(crate) sig_bundle: Vec<u8>,
}

/// Opens a `0x01 = SingleRecip` envelope with mandatory attached sender signature, returning
/// both the authenticated plaintext and the verified `StE` non-repudiation proof bundle.
pub(crate) fn open_envelope_with_receipt_internal<S: EnvelopeSuite>(
    recipient_sk: &DecapsulationSeed<S>,
    expected_sender_pk: &VerifyingKey<S>,
    envelope: &[u8],
    expected_aad: &[u8],
    policy: &MinimumPolicy,
) -> Result<(Zeroizing<Vec<u8>>, OpenedSteProof), CtaiError> {
    let enforced = policy.with_require_sender_signature(true);
    let parsed = parse_single_wire::<S>(
        recipient_sk.key_epoch(),
        Some(expected_sender_pk),
        envelope,
        &enforced,
    )?;
    let dk = ExpandedDecapsulationKey::from_seed(recipient_sk)
        .map_err(|_| CtaiError::AuthenticationFailed)?;
    let (pt, proof) = open_single_parsed_inner(
        &dk,
        Some(expected_sender_pk),
        expected_aad,
        &parsed,
        false,
        true,
    )?;
    let proof = proof.ok_or(CtaiError::PolicyViolation)?;
    Ok((pt, proof))
}

/// Opens a `0x01 = SingleRecip` envelope using a pre-expanded decapsulation key with mandatory
/// attached sender signature, returning both the plaintext and verified `StE` proof bundle.
pub(crate) fn open_envelope_expanded_with_receipt_internal<S: EnvelopeSuite>(
    recipient_dk: &ExpandedDecapsulationKey<S>,
    expected_sender_pk: &VerifyingKey<S>,
    envelope: &[u8],
    expected_aad: &[u8],
    policy: &MinimumPolicy,
) -> Result<(Zeroizing<Vec<u8>>, OpenedSteProof), CtaiError> {
    let enforced = policy.with_require_sender_signature(true);
    let parsed = parse_single_wire::<S>(
        recipient_dk.key_epoch(),
        Some(expected_sender_pk),
        envelope,
        &enforced,
    )?;
    let (pt, proof) = open_single_parsed_inner(
        recipient_dk,
        Some(expected_sender_pk),
        expected_aad,
        &parsed,
        false,
        true,
    )?;
    let proof = proof.ok_or(CtaiError::PolicyViolation)?;
    Ok((pt, proof))
}

fn open_single_parsed<S: EnvelopeSuite>(
    recipient_dk: &ExpandedDecapsulationKey<S>,
    expected_sender_pk: Option<&VerifyingKey<S>>,
    expected_aad: &[u8],
    parsed: &ParsedSingle<'_>,
    serial: bool,
) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
    let (pt, _) = open_single_parsed_inner(
        recipient_dk,
        expected_sender_pk,
        expected_aad,
        parsed,
        serial,
        false,
    )?;
    Ok(pt)
}

/// Opens a `0x01 = SingleRecip` envelope using zero-MPC split-custody KEM decapsulation
/// (`SplitKemCustody`) with mandatory attached sender signature, optionally capturing a
/// Malone-Lee non-repudiation receipt.
pub(crate) fn open_envelope_split_custody_internal<S: EnvelopeSuite, C: SplitKemCustody<S>>(
    recipient_custody: &C,
    expected_sender_pk: &VerifyingKey<S>,
    envelope: &[u8],
    expected_aad: &[u8],
    policy: &MinimumPolicy,
    capture_receipt: bool,
) -> Result<(Zeroizing<Vec<u8>>, Option<OpenedSteProof>), CtaiError> {
    let enforced = policy.with_require_sender_signature(true);
    let recipient_ek = recipient_custody.encapsulation_key();
    let recipient_epoch = recipient_custody.key_epoch();
    if recipient_epoch != recipient_ek.key_epoch() {
        return Err(CtaiError::KeyEpochExpired);
    }
    let parsed = parse_single_wire::<S>(
        recipient_epoch,
        Some(expected_sender_pk),
        envelope,
        &enforced,
    )?;
    let ss = decapsulate_split_custody(recipient_custody, parsed.kem_ct)
        .map_err(|_| CtaiError::AuthenticationFailed)?;
    open_single_with_ss(
        recipient_ek,
        &ss,
        Some(expected_sender_pk),
        expected_aad,
        &parsed,
        capture_receipt,
    )
}

fn open_single_parsed_inner<S: EnvelopeSuite>(
    recipient_dk: &ExpandedDecapsulationKey<S>,
    expected_sender_pk: Option<&VerifyingKey<S>>,
    expected_aad: &[u8],
    parsed: &ParsedSingle<'_>,
    serial: bool,
    capture_receipt: bool,
) -> Result<(Zeroizing<Vec<u8>>, Option<OpenedSteProof>), CtaiError> {
    let recipient_ek = recipient_dk.encapsulation_key();
    let ss = if serial {
        decapsulate_expanded_serial(recipient_dk, parsed.kem_ct)
    } else {
        decapsulate_expanded(recipient_dk, parsed.kem_ct)
    }
    .map_err(|_| CtaiError::AuthenticationFailed)?;
    open_single_with_ss(
        recipient_ek,
        &ss,
        expected_sender_pk,
        expected_aad,
        parsed,
        capture_receipt,
    )
}

fn open_single_with_ss<S: EnvelopeSuite>(
    recipient_ek: &EncapsulationKey<S>,
    ss: &SharedSecretMaster,
    expected_sender_pk: Option<&VerifyingKey<S>>,
    expected_aad: &[u8],
    parsed: &ParsedSingle<'_>,
    capture_receipt: bool,
) -> Result<(Zeroizing<Vec<u8>>, Option<OpenedSteProof>), CtaiError> {
    let (k_root, cnsa_iv) =
        derive_root_aead_material(ss, EnvelopeType::SingleRecip, recipient_ek, parsed.kem_ct)
            .map_err(|_| CtaiError::AuthenticationFailed)?;

    let aead = AeadSession::<S>::new(&k_root).map_err(|_| CtaiError::AuthenticationFailed)?;
    let open_res = aead.open_detached_canonical(
        parsed.aead_nonce,
        parsed.wire_prefix,
        expected_aad,
        parsed.ciphertext,
        parsed.wire_tag,
    );

    let iv_ok = match cnsa_iv {
        Some(expected_iv) => parsed.aead_nonce.ct_eq(&expected_iv),
        None => Choice::from(1u8),
    };
    let aead_ok = Choice::from(u8::from(open_res.is_ok()));
    let pt_inner = match (bool::from(iv_ok & aead_ok), open_res) {
        (true, Ok(pt)) => pt,
        (_, Ok(mut pt)) => {
            pt.zeroize();
            return Err(CtaiError::AuthenticationFailed);
        }
        (_, Err(_)) => return Err(CtaiError::AuthenticationFailed),
    };

    if !parsed.has_sig {
        return Ok((pt_inner, None));
    }

    let spk = expected_sender_pk.ok_or(CtaiError::PolicyViolation)?;
    let mut inner_cur: &[u8] = &pt_inner;
    let (msg_slice, sig_bundle) = parse_ste_msg_and_sig(&mut inner_cur)?;
    let digest = Zeroizing::new(compute_ste_sig_digest(
        S::ID,
        EnvelopeType::SingleRecip,
        spk.key_epoch(),
        spk.sig_pk_digest(),
        recipient_ek.pk_bundle_digest(),
        expected_aad,
        msg_slice,
    ));
    verify_message(spk, SigDomain::EnvelopeAttached, &[], &*digest, sig_bundle)?;
    let proof = if capture_receipt {
        Some(OpenedSteProof {
            sender_epoch: spk.key_epoch(),
            sender_vk_dig: *spk.sig_pk_digest(),
            recip_pk_dig: *recipient_ek.pk_bundle_digest(),
            sig_bundle: sig_bundle.to_vec(),
        })
    } else {
        None
    };
    Ok((Zeroizing::new(msg_slice.to_vec()), proof))
}

#[cfg(test)]
mod tests {
    use ctai_combiners::keygen_from_seed;
    use ctai_primitives::drbg::{CtaiDrbg, CtaiFastDrbg, EntropySource};
    use ctai_primitives::{CtaiInteropXWing, CtaiSovereignMaxFrodo};

    use super::*;
    use crate::context::{ExpectedContext, RequiredContextSchema};
    use crate::multi::{
        DecoyRecipientBucket, RecipientMode, seal_multi_recipient, seal_multi_recipient_prepared,
        seal_multi_recipient_with_decoys,
    };
    use crate::object_api::seal_authenticated_object;
    use crate::signed::{sign_envelope, sign_envelope_prepared};
    use crate::stream::StreamSealer;

    struct TestEntropy(u8);
    impl EntropySource for TestEntropy {
        fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), CtaiError> {
            for b in dest.iter_mut() {
                *b = self.0;
                self.0 = self.0.wrapping_add(31).wrapping_add(1);
            }
            Ok(())
        }
    }

    #[test]
    fn production_v1_policies_reject_non_prediction_resistant_rng_across_entrypoints()
    -> Result<(), CtaiError> {
        let mut fast_rng = CtaiFastDrbg::new_from_entropy(TestEntropy(1))?;
        let mut pr_rng = CtaiDrbg::new_from_entropy(TestEntropy(2))?;

        let ek_xwing = keygen_from_seed(&DecapsulationSeed::<CtaiInteropXWing>::from_seed(
            [0x11u8; 64],
            1,
        ))?;
        let sig_xwing = SigningSeed::<CtaiInteropXWing>::from_seed([0x22u8; 64], 1);
        let prep_xwing = PreparedSigningKey::from_seed(&sig_xwing)?;

        let ek_frodo = keygen_from_seed(&DecapsulationSeed::<CtaiSovereignMaxFrodo>::from_seed(
            [0x33u8; 64],
            1,
        ))?;

        let schema = RequiredContextSchema::new(1, &["purpose"], false);
        let ctx = ExpectedContext::builder(&schema)
            .set("purpose", b"rng-policy-test")
            .build()?;

        let pol_compact = MinimumPolicy::production_v1_compact(1);
        let pol_any = MinimumPolicy::production_v1_any(1);
        let pol_sov = MinimumPolicy::production_v1_sovereign(1);

        // CtaiFastDrbg MUST be rejected under production_v1_compact / production_v1_any / production_v1_sovereign
        assert_eq!(
            seal_envelope(&mut fast_rng, &ek_xwing, None, b"pt", b"aad", &pol_compact),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            seal_envelope_prepared(&mut fast_rng, &ek_xwing, None, b"pt", b"aad", &pol_any),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            seal_envelope(&mut fast_rng, &ek_frodo, None, b"pt", b"aad", &pol_sov),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            seal_multi_recipient(
                &mut fast_rng,
                &[&ek_xwing],
                RecipientMode::Anonymous,
                None,
                b"pt",
                b"aad",
                &pol_compact
            ),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            seal_multi_recipient_prepared(
                &mut fast_rng,
                &[&ek_xwing],
                RecipientMode::Anonymous,
                None,
                b"pt",
                b"aad",
                &pol_any
            ),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            seal_multi_recipient_with_decoys(
                &mut fast_rng,
                &[&ek_xwing],
                DecoyRecipientBucket::Slots4,
                RecipientMode::Anonymous,
                None,
                b"pt",
                b"aad",
                &pol_compact
            ),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            sign_envelope(
                &mut fast_rng,
                &sig_xwing,
                b"pt",
                b"aad",
                false,
                &pol_compact
            ),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            sign_envelope_prepared(&mut fast_rng, &prep_xwing, b"pt", b"aad", true, &pol_any),
            Err(CtaiError::PolicyViolation)
        );
        assert_eq!(
            StreamSealer::new(&mut fast_rng, &ek_xwing, b"aad", &pol_compact).err(),
            Some(CtaiError::PolicyViolation)
        );
        assert_eq!(
            seal_authenticated_object(
                &mut fast_rng,
                &ek_xwing,
                &sig_xwing,
                b"pt",
                &ctx,
                &pol_compact
            ),
            Err(CtaiError::PolicyViolation)
        );

        // Per-draw prediction-resistant CtaiDrbg succeeds under production_v1_*
        let _ = seal_envelope(&mut pr_rng, &ek_xwing, None, b"pt", b"aad", &pol_compact)?;
        let _ = sign_envelope_prepared(&mut pr_rng, &prep_xwing, b"pt", b"aad", true, &pol_any)?;
        let _ = StreamSealer::new(&mut pr_rng, &ek_xwing, b"aad", &pol_compact)?;
        let _ =
            seal_authenticated_object(&mut pr_rng, &ek_xwing, &sig_xwing, b"pt", &ctx, &pol_any)?;
        Ok(())
    }
}
