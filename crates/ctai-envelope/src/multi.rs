//! Envelope Type `0x02 = MultiRecip` (`SPEC.md` §2.6, forbidden under `0x0301 CNSA-2.0-Strict`).

use alloc::vec::Vec;

use ctai_aead::{AeadSession, unwrap_dek_ct, wrap_dek};
use ctai_combiners::{
    ExpandedDecapsulationKey, PreparedSigningKey, SigDomain, decapsulate_expanded,
    derive_multirecip_kek, encapsulate, keygen_from_seed, sign_message_prepared, verify_message,
};
use ctai_primitives::drbg::CtaiRng;
use ctai_primitives::hash::{Kmac256Hasher, sha3_512};
use ctai_primitives::{
    CtaiError, DecapsulationSeed, EncapsulationKey, MinimumPolicy, SigningSeed, VerifyingKey,
    declassify_auth_verdict,
};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

use crate::EnvelopeSuite;
use crate::wire::{
    EnvelopeType, FLAG_ATTACHED_SIG, MAX_RECIPIENTS, append_ste_msg_and_sig,
    compute_recip_set_digest, compute_ste_sig_digest, parse_header, parse_ste_msg_and_sig,
    read_exact, read_u16_be, read_u32_be, read_u64_be, validate_attached_sig_policy, write_header,
};

const RECIP_ID_TAG_BYTES: usize = 16;
const DOM_RECIP_ID: &[u8] = b"CTAI-RECIP-ID-v1";
const ANON_RECIP_TAG: [u8; RECIP_ID_TAG_BYTES] = [0u8; RECIP_ID_TAG_BYTES];

/// Recipient slot identification mode for `0x02 = MultiRecip` envelopes (`SPEC.md` §2.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecipientMode {
    /// Emits an unlinkable routing hint `KMAC256(pk_bundle_dig, aead_nonce, 128, "CTAI-RECIP-ID-v1")`.
    /// Note: observers holding candidate public keys can test membership against this hint.
    RoutingHint,
    /// Emits `0x00^16` for every slot; openers execute constant-time trial decapsulation across all slots.
    Anonymous,
}

fn compute_recip_id_tag(
    pk_bundle_dig: &[u8; 64],
    aead_nonce: &[u8],
) -> Result<[u8; RECIP_ID_TAG_BYTES], CtaiError> {
    let mut kmac = Kmac256Hasher::new(pk_bundle_dig, DOM_RECIP_ID)?;
    kmac.update(aead_nonce);
    let mut tag = [0u8; RECIP_ID_TAG_BYTES];
    kmac.finalize(&mut tag);
    Ok(tag)
}

/// Unbiased division-free rejection sampling for Fisher–Yates index in `0..=max_inclusive`.
fn unbiased_shuffle_index<R: CtaiRng>(
    rng: &mut R,
    max_inclusive: usize,
) -> Result<usize, CtaiError> {
    let max_u32 = u32::try_from(max_inclusive).map_err(|_| CtaiError::MalformedHeader)?;
    if max_u32 == 0 {
        return Ok(0);
    }
    let mut mask = 1u32;
    while mask < max_u32 {
        mask = (mask << 1) | 1;
    }
    for _ in 0..1024 {
        let mut buf = [0u8; 4];
        rng.fill_bytes(&mut buf)?;
        let cand = u32::from_be_bytes(buf) & mask;
        if cand <= max_u32 {
            return usize::try_from(cand).map_err(|_| CtaiError::MalformedHeader);
        }
    }
    Err(CtaiError::EntropyFailure)
}

/// Seals a `0x02 = MultiRecip` envelope to `1..=64` recipients using non-circular `XChaCha20-SIV` DEK wrap,
/// unbiased Fisher–Yates slot shuffling, and hardened Sign-then-Encrypt (`StE`) when `sender_sk` is `Some`.
///
/// Rejects duplicate recipients in BOTH `RoutingHint` and `Anonymous` modes (`MalformedHeader`),
/// and strictly rejects `0x0301 CNSA-2.0-Strict` with [`CtaiError::PolicyViolation`].
pub fn seal_multi_recipient<S: EnvelopeSuite, R: CtaiRng>(
    rng: &mut R,
    recipients: &[&EncapsulationKey<S>],
    mode: RecipientMode,
    sender_sk: Option<&SigningSeed<S>>,
    plaintext: &[u8],
    aad: &[u8],
    policy: &MinimumPolicy,
) -> Result<Vec<u8>, CtaiError> {
    if policy.is_production_v1_only() && !R::IS_PER_DRAW_PREDICTION_RESISTANT {
        return Err(CtaiError::PolicyViolation);
    }
    if recipients.is_empty() || recipients.len() > MAX_RECIPIENTS {
        return Err(CtaiError::MalformedHeader);
    }
    if !S::ALLOWS_MULTI_RECIPIENT {
        return Err(CtaiError::PolicyViolation);
    }
    if policy.require_sender_signature && sender_sk.is_none() {
        return Err(CtaiError::PolicyViolation);
    }
    if let Some(sk) = sender_sk
        && sk.key_epoch() < policy.min_key_epoch
    {
        return Err(CtaiError::KeyEpochExpired);
    }
    for ek in recipients {
        policy.check_suite::<S>(ek.key_epoch(), true)?;
    }
    let prepared = match sender_sk {
        Some(sk) => Some(PreparedSigningKey::from_seed(sk)?),
        None => None,
    };
    seal_multi_recipient_prepared(
        rng,
        recipients,
        mode,
        prepared.as_ref(),
        plaintext,
        aad,
        policy,
    )
}

/// Seals a `0x02 = MultiRecip` envelope using an optional pre-expanded [`PreparedSigningKey<S>`].
pub fn seal_multi_recipient_prepared<S: EnvelopeSuite, R: CtaiRng>(
    rng: &mut R,
    recipients: &[&EncapsulationKey<S>],
    mode: RecipientMode,
    sender_sk: Option<&PreparedSigningKey<S>>,
    plaintext: &[u8],
    aad: &[u8],
    policy: &MinimumPolicy,
) -> Result<Vec<u8>, CtaiError> {
    if policy.is_production_v1_only() && !R::IS_PER_DRAW_PREDICTION_RESISTANT {
        return Err(CtaiError::PolicyViolation);
    }
    if recipients.is_empty() || recipients.len() > MAX_RECIPIENTS {
        return Err(CtaiError::MalformedHeader);
    }
    if !S::ALLOWS_MULTI_RECIPIENT {
        return Err(CtaiError::PolicyViolation);
    }
    if policy.require_sender_signature && sender_sk.is_none() {
        return Err(CtaiError::PolicyViolation);
    }
    if let Some(sk) = sender_sk
        && sk.key_epoch() < policy.min_key_epoch
    {
        return Err(CtaiError::KeyEpochExpired);
    }

    let mut min_epoch = u32::MAX;
    for ek in recipients {
        policy.check_suite::<S>(ek.key_epoch(), true)?;
        if ek.key_epoch() < min_epoch {
            min_epoch = ek.key_epoch();
        }
    }

    let mut sorted_digs: Vec<[u8; 64]> =
        recipients.iter().map(|ek| *ek.pk_bundle_digest()).collect();
    sorted_digs.sort_unstable();
    for pair in sorted_digs.windows(2) {
        if let [prev, next] = pair
            && prev == next
        {
            return Err(CtaiError::MalformedHeader);
        }
    }

    let mut shuffled: Vec<&EncapsulationKey<S>> = recipients.to_vec();
    for i in (1..shuffled.len()).rev() {
        let j = unbiased_shuffle_index(rng, i)?;
        shuffled.swap(i, j);
    }

    let flags = if sender_sk.is_some() {
        FLAG_ATTACHED_SIG
    } else {
        0x0000
    };

    let mut out = Vec::new();
    write_header(
        &mut out,
        EnvelopeType::MultiRecip,
        S::ID,
        min_epoch,
        flags,
        &[],
    )?;
    // Non-circular header_dig covers strictly bytes[0..header_end] BEFORE recipient slots
    let header_dig = sha3_512(&out);

    let mut nonce_buf = [0u8; 32];
    let aead_nonce = nonce_buf
        .get_mut(..S::AEAD_NONCE_BYTES)
        .ok_or(CtaiError::InvalidKeyLength)?;
    rng.fill_bytes(aead_nonce)?;
    let mut dek = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut *dek)?;

    out.extend_from_slice(aead_nonce);
    let recip_count = u16::try_from(recipients.len()).map_err(|_| CtaiError::MalformedHeader)?;
    out.extend_from_slice(&recip_count.to_be_bytes());

    let mut seen_tags: Vec<[u8; RECIP_ID_TAG_BYTES]> = Vec::with_capacity(recipients.len());
    for ek in &shuffled {
        let tag = match mode {
            RecipientMode::Anonymous => ANON_RECIP_TAG,
            RecipientMode::RoutingHint => {
                let t = compute_recip_id_tag(ek.pk_bundle_digest(), aead_nonce)?;
                if t == ANON_RECIP_TAG || seen_tags.iter().any(|prev| prev == &t) {
                    return Err(CtaiError::MalformedHeader);
                }
                seen_tags.push(t);
                t
            }
        };

        let (kem_ct, ss) = encapsulate(ek, rng)?;
        let kek = Zeroizing::new(derive_multirecip_kek(&ss, &header_dig, ek, aead_nonce)?);
        let wrapped_dek =
            wrap_dek::<S>(&kek, &header_dig, ek.pk_bundle_digest(), aead_nonce, &dek)?;
        let kem_ct_len = u32::try_from(kem_ct.len()).map_err(|_| CtaiError::MalformedHeader)?;

        out.extend_from_slice(&tag);
        out.extend_from_slice(&kem_ct_len.to_be_bytes());
        out.extend_from_slice(&kem_ct);
        out.extend_from_slice(&wrapped_dek);
    }

    let inner_owned = if let Some(sk) = sender_sk {
        let vk = sk.verifying_key();
        let recip_set_dig = compute_recip_set_digest(&sorted_digs)?;
        let digest = Zeroizing::new(compute_ste_sig_digest(
            S::ID,
            EnvelopeType::MultiRecip,
            sk.key_epoch(),
            vk.sig_pk_digest(),
            &recip_set_dig,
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
        let inner_cap = 2usize
            .saturating_add(sorted_digs.len().saturating_mul(64))
            .saturating_add(8)
            .saturating_add(plaintext.len())
            .saturating_add(4)
            .saturating_add(sig_bundle.len());
        let mut buf = Zeroizing::new(Vec::with_capacity(inner_cap));
        buf.extend_from_slice(&recip_count.to_be_bytes());
        for dig in &sorted_digs {
            buf.extend_from_slice(dig);
        }
        append_ste_msg_and_sig(&mut buf, plaintext, &sig_bundle)?;
        Some(buf)
    } else {
        None
    };
    let inner_pt: &[u8] = inner_owned.as_deref().map_or(plaintext, Vec::as_slice);

    let pt_len_u64 = u64::try_from(inner_pt.len()).map_err(|_| CtaiError::MalformedHeader)?;
    out.extend_from_slice(&pt_len_u64.to_be_bytes());

    // A_canon covers header, header_ext, aead_nonce, recip_count, ALL recip_slots, and ciphertext_len
    let aead = AeadSession::<S>::new(&dek)?;
    let mut ct_and_tag = Vec::with_capacity(inner_pt.len().saturating_add(S::WIRE_TAG_BYTES));
    aead.seal_detached_canonical(aead_nonce, &out, aad, inner_pt, &mut ct_and_tag)?;
    out.extend_from_slice(&ct_and_tag);

    if out.len() > policy.max_envelope_bytes {
        return Err(CtaiError::MalformedHeader);
    }
    Ok(out)
}

/// Opens a `0x02 = MultiRecip` envelope in end-to-end constant time across all anonymous slots
/// and payload AEAD verification, enforcing strict mode homogeneity and `StE` sender/recipient-set verification.
pub fn open_multi_recipient<S: EnvelopeSuite>(
    recipient_sk: &DecapsulationSeed<S>,
    expected_sender_pk: Option<&VerifyingKey<S>>,
    envelope: &[u8],
    expected_aad: &[u8],
    policy: &MinimumPolicy,
) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
    let parsed = parse_multi_wire::<S>(
        recipient_sk.key_epoch(),
        expected_sender_pk,
        envelope,
        policy,
    )?;
    let dk = ExpandedDecapsulationKey::from_seed(recipient_sk)
        .map_err(|_| CtaiError::AuthenticationFailed)?;
    open_multi_parsed(&dk, expected_sender_pk, expected_aad, &parsed)
}

/// Opens a `0x02 = MultiRecip` envelope using a pre-expanded [`ExpandedDecapsulationKey<S>`]
/// with zero per-slot KEM keygen overhead.
pub fn open_multi_recipient_expanded<S: EnvelopeSuite>(
    recipient_dk: &ExpandedDecapsulationKey<S>,
    expected_sender_pk: Option<&VerifyingKey<S>>,
    envelope: &[u8],
    expected_aad: &[u8],
    policy: &MinimumPolicy,
) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
    let parsed = parse_multi_wire::<S>(
        recipient_dk.key_epoch(),
        expected_sender_pk,
        envelope,
        policy,
    )?;
    open_multi_parsed(recipient_dk, expected_sender_pk, expected_aad, &parsed)
}

struct MultiSlot<'a> {
    tag: [u8; RECIP_ID_TAG_BYTES],
    kem_ct: &'a [u8],
    wrapped_dek: &'a [u8],
}

struct ParsedMulti<'a> {
    has_sig: bool,
    header_dig: [u8; 64],
    aead_nonce: &'a [u8],
    recip_count: usize,
    slots: Vec<MultiSlot<'a>>,
    wire_prefix: &'a [u8],
    ciphertext: &'a [u8],
    wire_tag: &'a [u8],
}

fn parse_multi_wire<'a, S: EnvelopeSuite>(
    recipient_epoch: u32,
    expected_sender_pk: Option<&VerifyingKey<S>>,
    envelope: &'a [u8],
    policy: &MinimumPolicy,
) -> Result<ParsedMulti<'a>, CtaiError> {
    if !S::ALLOWS_MULTI_RECIPIENT {
        return Err(CtaiError::PolicyViolation);
    }
    if envelope.len() > policy.max_envelope_bytes {
        return Err(CtaiError::MalformedHeader);
    }

    let mut cursor = envelope;
    let header = parse_header::<S>(&mut cursor)?;
    if header.envelope_type != EnvelopeType::MultiRecip {
        return Err(CtaiError::MalformedHeader);
    }

    policy.check_suite::<S>(recipient_epoch, true)?;
    policy.check_suite::<S>(header.key_epoch, true)?;

    let has_sig = validate_attached_sig_policy::<S>(header.flags, expected_sender_pk, policy)?;

    let header_bytes = envelope
        .get(..header.header_len)
        .ok_or(CtaiError::MalformedHeader)?;
    let header_dig = sha3_512(header_bytes);

    let aead_nonce = read_exact(&mut cursor, S::AEAD_NONCE_BYTES)?;
    let recip_count = usize::from(read_u16_be(&mut cursor)?);
    if recip_count == 0 || recip_count > MAX_RECIPIENTS {
        return Err(CtaiError::MalformedHeader);
    }

    let mut slots: Vec<MultiSlot<'_>> = Vec::with_capacity(recip_count);
    let mut seen_nonzero: Vec<[u8; RECIP_ID_TAG_BYTES]> = Vec::with_capacity(recip_count);
    let mut saw_anon = false;
    let mut saw_hint = false;
    for _ in 0..recip_count {
        let tag_slice = read_exact(&mut cursor, RECIP_ID_TAG_BYTES)?;
        let tag: [u8; RECIP_ID_TAG_BYTES] = tag_slice
            .try_into()
            .map_err(|_| CtaiError::MalformedHeader)?;
        if tag == ANON_RECIP_TAG {
            saw_anon = true;
        } else {
            saw_hint = true;
            if seen_nonzero.iter().any(|prev| prev == &tag) {
                return Err(CtaiError::MalformedHeader);
            }
            seen_nonzero.push(tag);
        }
        if saw_anon && saw_hint {
            return Err(CtaiError::MalformedHeader);
        }
        let kem_ct_len =
            usize::try_from(read_u32_be(&mut cursor)?).map_err(|_| CtaiError::MalformedHeader)?;
        let kem_ct = read_exact(&mut cursor, kem_ct_len)?;
        let wrapped_dek = read_exact(&mut cursor, S::WRAPPED_DEK_BYTES)?;
        slots.push(MultiSlot {
            tag,
            kem_ct,
            wrapped_dek,
        });
    }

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

    if !cursor.is_empty() {
        return Err(CtaiError::MalformedHeader);
    }

    Ok(ParsedMulti {
        has_sig,
        header_dig,
        aead_nonce,
        recip_count,
        slots,
        wire_prefix,
        ciphertext,
        wire_tag,
    })
}

fn open_multi_parsed<S: EnvelopeSuite>(
    recipient_dk: &ExpandedDecapsulationKey<S>,
    expected_sender_pk: Option<&VerifyingKey<S>>,
    expected_aad: &[u8],
    parsed: &ParsedMulti<'_>,
) -> Result<Zeroizing<Vec<u8>>, CtaiError> {
    let my_ek = recipient_dk.encapsulation_key();
    let my_tag = compute_recip_id_tag(my_ek.pk_bundle_digest(), parsed.aead_nonce)
        .map_err(|_| CtaiError::AuthenticationFailed)?;

    let mut recovered_dek = Zeroizing::new([0u8; 32]);
    let mut found = Choice::from(0u8);

    // Branchless constant-time scan over every matching/anonymous slot
    for slot in &parsed.slots {
        let is_anon = slot.tag.ct_eq(&ANON_RECIP_TAG);
        let is_my_hint = slot.tag.ct_eq(&my_tag);
        if bool::from(is_anon | is_my_hint)
            && let Ok(ss) = decapsulate_expanded(recipient_dk, slot.kem_ct)
            && let Ok(kek_raw) =
                derive_multirecip_kek(&ss, &parsed.header_dig, my_ek, parsed.aead_nonce)
        {
            let kek = Zeroizing::new(kek_raw);
            let (cand, ok) = unwrap_dek_ct::<S>(
                &kek,
                &parsed.header_dig,
                my_ek.pk_bundle_digest(),
                parsed.aead_nonce,
                slot.wrapped_dek,
            )?;
            let take = ok & !found;
            for (dst, &src) in recovered_dek.iter_mut().zip(cand.iter()) {
                *dst = u8::conditional_select(dst, &src, take);
            }
            found |= ok;
        }
    }

    let mut dummy_dek =
        Zeroizing::new(recipient_dk.derive_dummy_dek(&parsed.header_dig, parsed.aead_nonce));

    // End-to-end CT payload open: ALWAYS execute AEAD open using selected effective_dek
    // (valid recovered_dek if found, else secret per-recipient dummy_dek) so enrolled vs absent
    // recipients perform identical payload work before collapsing to AuthenticationFailed.
    let mut effective_dek = Zeroizing::new([0u8; 32]);
    for ((dst, &dummy), &src) in effective_dek
        .iter_mut()
        .zip(dummy_dek.iter())
        .zip(recovered_dek.iter())
    {
        *dst = u8::conditional_select(&dummy, &src, found);
    }

    let aead =
        AeadSession::<S>::new(&effective_dek).map_err(|_| CtaiError::AuthenticationFailed)?;
    let open_res = aead.open_detached_canonical(
        parsed.aead_nonce,
        parsed.wire_prefix,
        expected_aad,
        parsed.ciphertext,
        parsed.wire_tag,
    );
    dummy_dek.zeroize();
    effective_dek.zeroize();
    recovered_dek.zeroize();

    let aead_ok = Choice::from(u8::from(open_res.is_ok()));
    let verdict = declassify_auth_verdict(found & aead_ok);
    let mut pt_inner = match open_res {
        Ok(pt) => pt,
        Err(_) => return Err(CtaiError::AuthenticationFailed),
    };
    if !verdict {
        pt_inner.zeroize();
        return Err(CtaiError::AuthenticationFailed);
    }

    if !parsed.has_sig {
        return Ok(pt_inner);
    }

    let spk = expected_sender_pk.ok_or(CtaiError::PolicyViolation)?;
    let mut inner_cur: &[u8] = &pt_inner;
    let inner_recip_count =
        usize::from(read_u16_be(&mut inner_cur).map_err(|_| CtaiError::AuthenticationFailed)?);
    if inner_recip_count != parsed.recip_count {
        return Err(CtaiError::AuthenticationFailed);
    }

    let mut sorted_digs: Vec<[u8; 64]> = Vec::with_capacity(inner_recip_count);
    for _ in 0..inner_recip_count {
        let dig_slice =
            read_exact(&mut inner_cur, 64).map_err(|_| CtaiError::AuthenticationFailed)?;
        let dig: [u8; 64] = dig_slice
            .try_into()
            .map_err(|_| CtaiError::AuthenticationFailed)?;
        sorted_digs.push(dig);
    }
    for pair in sorted_digs.windows(2) {
        if let [prev, next] = pair
            && prev >= next
        {
            return Err(CtaiError::AuthenticationFailed);
        }
    }

    let my_dig = my_ek.pk_bundle_digest();
    let mut recip_in_set = Choice::from(0u8);
    for dig in &sorted_digs {
        recip_in_set |= dig.ct_eq(my_dig);
    }
    if !declassify_auth_verdict(recip_in_set) {
        return Err(CtaiError::AuthenticationFailed);
    }

    let (msg_slice, sig_bundle) = parse_ste_msg_and_sig(&mut inner_cur)?;
    let recip_set_dig =
        compute_recip_set_digest(&sorted_digs).map_err(|_| CtaiError::AuthenticationFailed)?;
    let digest = Zeroizing::new(compute_ste_sig_digest(
        S::ID,
        EnvelopeType::MultiRecip,
        spk.key_epoch(),
        spk.sig_pk_digest(),
        &recip_set_dig,
        expected_aad,
        msg_slice,
    ));
    verify_message(spk, SigDomain::EnvelopeAttached, &[], &*digest, sig_bundle)?;
    Ok(Zeroizing::new(msg_slice.to_vec()))
}

/// Fixed power-of-two recipient slot buckets (`4, 8, 16, 32, 64`) for decoy-padded anonymous
/// `0x02 = MultiRecip` envelopes.
///
/// Padding real recipients up to a fixed bucket with ephemeral decoy slots hides the true
/// recipient count from traffic observers while emitting a wire-identical `0x02` envelope openable
/// by standard [`open_multi_recipient`] and [`open_multi_recipient_expanded`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum DecoyRecipientBucket {
    /// Pad anonymous `0x02` recipient slots up to `4`.
    Slots4 = 4,
    /// Pad anonymous `0x02` recipient slots up to `8`.
    Slots8 = 8,
    /// Pad anonymous `0x02` recipient slots up to `16`.
    Slots16 = 16,
    /// Pad anonymous `0x02` recipient slots up to `32`.
    Slots32 = 32,
    /// Pad anonymous `0x02` recipient slots up to `64` ([`MAX_RECIPIENTS`]).
    Slots64 = 64,
}

impl DecoyRecipientBucket {
    /// Returns the total number of wire recipient slots emitted for this bucket.
    #[inline]
    pub const fn slot_count(self) -> usize {
        self as usize
    }

    /// Selects the smallest [`DecoyRecipientBucket`] able to hold `n` real recipients (`1..=64`).
    ///
    /// Rejects `n == 0` or `n > MAX_RECIPIENTS` with [`CtaiError::MalformedHeader`].
    #[inline]
    pub const fn for_count(n: usize) -> Result<Self, CtaiError> {
        match n {
            1..=4 => Ok(Self::Slots4),
            5..=8 => Ok(Self::Slots8),
            9..=16 => Ok(Self::Slots16),
            17..=32 => Ok(Self::Slots32),
            33..=64 => Ok(Self::Slots64),
            _ => Err(CtaiError::MalformedHeader),
        }
    }
}

/// Seals an anonymous `0x02 = MultiRecip` envelope padded with ephemeral decoy recipient slots up
/// to `bucket` (`4, 8, 16, 32, 64`), hiding the true recipient count behind wire-identical
/// constant-time anonymous slots.
///
/// Strictly requires `mode == RecipientMode::Anonymous` (rejecting [`RecipientMode::RoutingHint`]
/// with [`CtaiError::PolicyViolation`]) and `1 <= recipients.len() <= bucket.slot_count()`.
/// Ephemeral decoy seeds are zeroized immediately after encapsulation key generation.
#[allow(clippy::too_many_arguments)]
pub fn seal_multi_recipient_with_decoys<S: EnvelopeSuite, R: CtaiRng>(
    rng: &mut R,
    recipients: &[&EncapsulationKey<S>],
    bucket: DecoyRecipientBucket,
    mode: RecipientMode,
    sender_sk: Option<&SigningSeed<S>>,
    plaintext: &[u8],
    aad: &[u8],
    policy: &MinimumPolicy,
) -> Result<Vec<u8>, CtaiError> {
    if policy.is_production_v1_only() && !R::IS_PER_DRAW_PREDICTION_RESISTANT {
        return Err(CtaiError::PolicyViolation);
    }
    if mode != RecipientMode::Anonymous {
        return Err(CtaiError::PolicyViolation);
    }
    if recipients.is_empty() || recipients.len() > bucket.slot_count() {
        return Err(CtaiError::MalformedHeader);
    }
    if !S::ALLOWS_MULTI_RECIPIENT {
        return Err(CtaiError::PolicyViolation);
    }
    if policy.require_sender_signature && sender_sk.is_none() {
        return Err(CtaiError::PolicyViolation);
    }
    if let Some(sk) = sender_sk
        && sk.key_epoch() < policy.min_key_epoch
    {
        return Err(CtaiError::KeyEpochExpired);
    }
    for ek in recipients {
        policy.check_suite::<S>(ek.key_epoch(), true)?;
    }
    let prepared = match sender_sk {
        Some(sk) => Some(PreparedSigningKey::from_seed(sk)?),
        None => None,
    };
    seal_multi_recipient_prepared_with_decoys(
        rng,
        recipients,
        bucket,
        mode,
        prepared.as_ref(),
        plaintext,
        aad,
        policy,
    )
}

/// Seals a decoy-padded anonymous `0x02 = MultiRecip` envelope using an optional pre-expanded
/// [`PreparedSigningKey<S>`].
///
/// Strictly requires `mode == RecipientMode::Anonymous`, generates
/// `bucket.slot_count() - recipients.len()` ephemeral decoy encapsulation keys at the real
/// recipients' minimum key epoch (immediately zeroizing decoy seeds), and seals all `bucket`
/// slots via [`seal_multi_recipient_prepared`] with unbiased Fisher–Yates shuffling and `0x00^16`
/// anonymous tags.
#[allow(clippy::too_many_arguments)]
pub fn seal_multi_recipient_prepared_with_decoys<S: EnvelopeSuite, R: CtaiRng>(
    rng: &mut R,
    recipients: &[&EncapsulationKey<S>],
    bucket: DecoyRecipientBucket,
    mode: RecipientMode,
    sender_sk: Option<&PreparedSigningKey<S>>,
    plaintext: &[u8],
    aad: &[u8],
    policy: &MinimumPolicy,
) -> Result<Vec<u8>, CtaiError> {
    if policy.is_production_v1_only() && !R::IS_PER_DRAW_PREDICTION_RESISTANT {
        return Err(CtaiError::PolicyViolation);
    }
    if mode != RecipientMode::Anonymous {
        return Err(CtaiError::PolicyViolation);
    }
    let target_slots = bucket.slot_count();
    if recipients.is_empty() || recipients.len() > target_slots || target_slots > MAX_RECIPIENTS {
        return Err(CtaiError::MalformedHeader);
    }
    if !S::ALLOWS_MULTI_RECIPIENT {
        return Err(CtaiError::PolicyViolation);
    }
    if policy.require_sender_signature && sender_sk.is_none() {
        return Err(CtaiError::PolicyViolation);
    }
    if let Some(sk) = sender_sk
        && sk.key_epoch() < policy.min_key_epoch
    {
        return Err(CtaiError::KeyEpochExpired);
    }

    let mut min_epoch = u32::MAX;
    for ek in recipients {
        policy.check_suite::<S>(ek.key_epoch(), true)?;
        if ek.key_epoch() < min_epoch {
            min_epoch = ek.key_epoch();
        }
    }

    let decoy_count = target_slots.saturating_sub(recipients.len());
    let mut decoy_keys: Vec<EncapsulationKey<S>> = Vec::with_capacity(decoy_count);
    for _ in 0..decoy_count {
        let mut seed_bytes = Zeroizing::new([0u8; 64]);
        rng.fill_bytes(&mut *seed_bytes)?;
        let decoy_seed = DecapsulationSeed::<S>::from_seed(*seed_bytes, min_epoch);
        // `decoy_seed` is ZeroizeOnDrop and wiped immediately at the end of this iteration
        let decoy_ek = keygen_from_seed(&decoy_seed)?;
        decoy_keys.push(decoy_ek);
    }

    let mut combined: Vec<&EncapsulationKey<S>> = Vec::with_capacity(target_slots);
    combined.extend_from_slice(recipients);
    for decoy_ek in &decoy_keys {
        combined.push(decoy_ek);
    }

    seal_multi_recipient_prepared(
        rng,
        &combined,
        RecipientMode::Anonymous,
        sender_sk,
        plaintext,
        aad,
        policy,
    )
}
