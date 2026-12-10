//! Envelope Type `0x03 = Signed` attached and detached containers (`SPEC.md` §2.6).

use alloc::vec::Vec;

use ctai_combiners::{
    PreparedSigningKey, SigDomain, SplitSigCustody, sign_message_prepared, sign_split_custody,
    verify_message, verify_message_fault_hardened,
};
use ctai_primitives::drbg::CtaiRng;
use ctai_primitives::{CtaiError, MinimumPolicy, SigningSeed, VerifyingKey};

use crate::EnvelopeSuite;
use crate::wire::{
    EnvelopeType, FLAG_DETACHED_SIG, compute_signed_env_digest, parse_header, read_exact,
    read_u32_be, read_u64_be, write_header,
};

/// Creates a `0x03 = Signed` attached (`detached = false`) or detached (`detached = true`) envelope.
pub fn sign_envelope<S: EnvelopeSuite, R: CtaiRng>(
    rng: &mut R,
    sender_sk: &SigningSeed<S>,
    payload: &[u8],
    aad: &[u8],
    detached: bool,
    policy: &MinimumPolicy,
) -> Result<Vec<u8>, CtaiError> {
    if policy.is_production_v1_only() && !R::IS_PER_DRAW_PREDICTION_RESISTANT {
        return Err(CtaiError::PolicyViolation);
    }
    policy.check_suite::<S>(sender_sk.key_epoch(), false)?;
    let prepared = PreparedSigningKey::from_seed(sender_sk)?;
    sign_envelope_prepared(rng, &prepared, payload, aad, detached, policy)
}

/// Creates a `0x03 = Signed` envelope using a pre-expanded [`PreparedSigningKey<S>`],
/// eliminating per-envelope signature keygen overhead.
pub fn sign_envelope_prepared<S: EnvelopeSuite, R: CtaiRng>(
    rng: &mut R,
    sender_sk: &PreparedSigningKey<S>,
    payload: &[u8],
    aad: &[u8],
    detached: bool,
    policy: &MinimumPolicy,
) -> Result<Vec<u8>, CtaiError> {
    if policy.is_production_v1_only() && !R::IS_PER_DRAW_PREDICTION_RESISTANT {
        return Err(CtaiError::PolicyViolation);
    }
    policy.check_suite::<S>(sender_sk.key_epoch(), false)?;

    let flags = if detached { FLAG_DETACHED_SIG } else { 0x0000 };
    let mut out = Vec::new();
    write_header(
        &mut out,
        EnvelopeType::Signed,
        S::ID,
        sender_sk.key_epoch(),
        flags,
        &[],
    )?;

    let digest = compute_signed_env_digest(&out, payload, aad);
    let sig_bundle =
        sign_message_prepared(sender_sk, SigDomain::SignedContainer, &[], &digest, rng)?;
    let sig_len = u32::try_from(sig_bundle.len()).map_err(|_| CtaiError::MalformedHeader)?;

    if detached {
        out.extend_from_slice(&0u64.to_be_bytes());
    } else {
        let payload_len = u64::try_from(payload.len()).map_err(|_| CtaiError::MalformedHeader)?;
        out.extend_from_slice(&payload_len.to_be_bytes());
        out.extend_from_slice(payload);
    }
    out.extend_from_slice(&sig_len.to_be_bytes());
    out.extend_from_slice(&sig_bundle);

    if out.len() > policy.max_envelope_bytes {
        return Err(CtaiError::MalformedHeader);
    }
    Ok(out)
}

/// Creates a `0x03 = Signed` envelope using zero-MPC split-custody signing (`SplitSigCustody`),
/// emitting wire-identical `CTAI-PQ-ENV v1` bytes with zero shared root seed.
pub fn sign_envelope_split_custody<S: EnvelopeSuite, C: SplitSigCustody<S>, R: CtaiRng>(
    rng: &mut R,
    sender_custody: &C,
    payload: &[u8],
    aad: &[u8],
    detached: bool,
    policy: &MinimumPolicy,
) -> Result<Vec<u8>, CtaiError> {
    if policy.is_production_v1_only() && !R::IS_PER_DRAW_PREDICTION_RESISTANT {
        return Err(CtaiError::PolicyViolation);
    }
    let sender_epoch = sender_custody.key_epoch();
    policy.check_suite::<S>(sender_epoch, false)?;
    if sender_custody.verifying_key().key_epoch() != sender_epoch {
        return Err(CtaiError::KeyEpochExpired);
    }

    let flags = if detached { FLAG_DETACHED_SIG } else { 0x0000 };
    let mut out = Vec::new();
    write_header(
        &mut out,
        EnvelopeType::Signed,
        S::ID,
        sender_epoch,
        flags,
        &[],
    )?;

    let digest = compute_signed_env_digest(&out, payload, aad);
    let sig_bundle = sign_split_custody(
        sender_custody,
        SigDomain::SignedContainer,
        &[],
        &digest,
        rng,
    )?;
    let sig_len = u32::try_from(sig_bundle.len()).map_err(|_| CtaiError::MalformedHeader)?;

    if detached {
        out.extend_from_slice(&0u64.to_be_bytes());
    } else {
        let payload_len = u64::try_from(payload.len()).map_err(|_| CtaiError::MalformedHeader)?;
        out.extend_from_slice(&payload_len.to_be_bytes());
        out.extend_from_slice(payload);
    }
    out.extend_from_slice(&sig_len.to_be_bytes());
    out.extend_from_slice(&sig_bundle);

    if out.len() > policy.max_envelope_bytes {
        return Err(CtaiError::MalformedHeader);
    }
    Ok(out)
}

/// Verifies a `0x03 = Signed` envelope against explicit trusted `expected_sender_pk`.
///
/// - For attached envelopes (`bit0 = 0`), `detached_payload` MUST be `None` and the verified payload is returned.
/// - For detached envelopes (`bit0 = 1`), `detached_payload` MUST be `Some(bytes)` and `Ok(Vec::new())` is returned on success.
pub fn verify_signed_envelope<S: EnvelopeSuite>(
    expected_sender_pk: &VerifyingKey<S>,
    envelope: &[u8],
    detached_payload: Option<&[u8]>,
    expected_aad: &[u8],
    policy: &MinimumPolicy,
) -> Result<Vec<u8>, CtaiError> {
    verify_signed_envelope_inner(
        expected_sender_pk,
        envelope,
        detached_payload,
        expected_aad,
        policy,
        false,
    )
}

/// Fault-hardened verifier for `0x03 = Signed` envelopes executing double-checked verification
/// with non-trivial verification tokens (`verify_twice_hardened`) against single-skip fault
/// injection attacks.
pub fn verify_signed_envelope_fault_hardened<S: EnvelopeSuite>(
    expected_sender_pk: &VerifyingKey<S>,
    envelope: &[u8],
    detached_payload: Option<&[u8]>,
    expected_aad: &[u8],
    policy: &MinimumPolicy,
) -> Result<Vec<u8>, CtaiError> {
    verify_signed_envelope_inner(
        expected_sender_pk,
        envelope,
        detached_payload,
        expected_aad,
        policy,
        true,
    )
}

fn verify_signed_envelope_inner<S: EnvelopeSuite>(
    expected_sender_pk: &VerifyingKey<S>,
    envelope: &[u8],
    detached_payload: Option<&[u8]>,
    expected_aad: &[u8],
    policy: &MinimumPolicy,
    fault_hardened: bool,
) -> Result<Vec<u8>, CtaiError> {
    if envelope.len() > policy.max_envelope_bytes {
        return Err(CtaiError::MalformedHeader);
    }

    let mut cursor = envelope;
    let header = parse_header::<S>(&mut cursor)?;
    if header.envelope_type != EnvelopeType::Signed {
        return Err(CtaiError::MalformedHeader);
    }

    policy.check_suite::<S>(expected_sender_pk.key_epoch(), false)?;
    policy.check_suite::<S>(header.key_epoch, false)?;
    if header.key_epoch != expected_sender_pk.key_epoch() {
        return Err(CtaiError::KeyEpochExpired);
    }

    let header_bytes = envelope
        .get(..header.header_len)
        .ok_or(CtaiError::MalformedHeader)?;

    let is_detached = (header.flags & FLAG_DETACHED_SIG) != 0;
    let wire_payload_len_u64 = read_u64_be(&mut cursor)?;
    let wire_payload_len =
        usize::try_from(wire_payload_len_u64).map_err(|_| CtaiError::MalformedHeader)?;

    let (signed_payload, return_payload) = if is_detached {
        if wire_payload_len != 0 {
            return Err(CtaiError::MalformedHeader);
        }
        let external = detached_payload.ok_or(CtaiError::MalformedHeader)?;
        (external, Vec::new())
    } else {
        if detached_payload.is_some() {
            return Err(CtaiError::MalformedHeader);
        }
        let inline = read_exact(&mut cursor, wire_payload_len)?;
        (inline, inline.to_vec())
    };

    let sig_len =
        usize::try_from(read_u32_be(&mut cursor)?).map_err(|_| CtaiError::MalformedHeader)?;
    let sig_bundle = read_exact(&mut cursor, sig_len)?;

    if !cursor.is_empty() {
        return Err(CtaiError::MalformedHeader);
    }

    let digest = compute_signed_env_digest(header_bytes, signed_payload, expected_aad);
    if fault_hardened {
        verify_message_fault_hardened(
            expected_sender_pk,
            SigDomain::SignedContainer,
            &[],
            &digest,
            sig_bundle,
        )?;
    } else {
        verify_message(
            expected_sender_pk,
            SigDomain::SignedContainer,
            &[],
            &digest,
            sig_bundle,
        )?;
    }

    Ok(return_payload)
}
