//! Envelope Type `0x01 = SingleRecip` (`SPEC.md` §2.6 & §5).

use alloc::vec;
use alloc::vec::Vec;

use ctai_aead::{open_detached, seal_detached};
use ctai_combiners::{
    SigDomain, decapsulate, encapsulate, keygen_from_seed, sig_keygen_from_seed, sign_message,
    verify_message,
};
use ctai_primitives::drbg::CtaiRng;
use ctai_primitives::{
    CtaiError, DecapsulationSeed, EncapsulationKey, MinimumPolicy, SigningSeed, VerifyingKey,
};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

use crate::EnvelopeSuite;
use crate::wire::{
    EnvelopeType, FLAG_ATTACHED_SIG, append_ste_msg_and_sig, build_a_canon, compute_ste_sig_digest,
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

    let aead_nonce = if let Some(base_iv) = cnsa_iv {
        base_iv.to_vec()
    } else {
        let mut n = vec![0u8; S::AEAD_NONCE_BYTES];
        rng.fill_bytes(&mut n)?;
        n
    };

    let inner_owned = if let Some(sk) = sender_sk {
        let vk = sig_keygen_from_seed(sk)?;
        let digest = Zeroizing::new(compute_ste_sig_digest(
            S::ID,
            EnvelopeType::SingleRecip,
            sk.key_epoch(),
            vk.sig_pk_digest(),
            recipient_pk.pk_bundle_digest(),
            aad,
            plaintext,
        ));
        let sig_bundle = Zeroizing::new(sign_message(
            sk,
            &vk,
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
    out.extend_from_slice(&kem_ct);
    out.extend_from_slice(&aead_nonce);
    out.extend_from_slice(&pt_len_u64.to_be_bytes());

    let a_canon = build_a_canon(&out, aad);
    let (ct, wire_tag) = seal_detached::<S>(&k_root, &aead_nonce, &a_canon, inner_pt)?;
    out.extend_from_slice(&ct);
    out.extend_from_slice(&wire_tag);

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
    if envelope.len() > policy.max_envelope_bytes {
        return Err(CtaiError::MalformedHeader);
    }

    let mut cursor = envelope;
    let header = parse_header::<S>(&mut cursor)?;
    if header.envelope_type != EnvelopeType::SingleRecip {
        return Err(CtaiError::MalformedHeader);
    }

    // Check suite & epoch policy on BOTH recipient key and wire header
    policy.check_suite::<S>(recipient_sk.key_epoch(), false)?;
    policy.check_suite::<S>(header.key_epoch, false)?;
    if header.key_epoch != recipient_sk.key_epoch() {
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

    let recipient_ek =
        keygen_from_seed(recipient_sk).map_err(|_| CtaiError::AuthenticationFailed)?;
    let ss = decapsulate(recipient_sk, &recipient_ek, kem_ct)
        .map_err(|_| CtaiError::AuthenticationFailed)?;
    let (k_root, cnsa_iv) =
        derive_root_aead_material(&ss, EnvelopeType::SingleRecip, &recipient_ek, kem_ct)
            .map_err(|_| CtaiError::AuthenticationFailed)?;

    let a_canon = build_a_canon(wire_prefix, expected_aad);
    let open_res = open_detached::<S>(&k_root, aead_nonce, &a_canon, ciphertext, wire_tag);

    let iv_ok = match cnsa_iv {
        Some(expected_iv) => aead_nonce.ct_eq(&expected_iv),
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

    if !has_sig {
        return Ok(pt_inner);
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
    Ok(Zeroizing::new(msg_slice.to_vec()))
}
