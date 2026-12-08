//! Safe, suite-generic cryptographic dispatch for `ctai-ffi`.

#![forbid(unsafe_code)]

use ctai_combiners::{
    keygen_from_seed, parse_encapsulation_key, parse_verifying_key, sig_keygen_from_seed,
};
use ctai_envelope::{
    EnvelopeSuite, RecipientMode, open_envelope, open_multi_recipient, seal_envelope,
    seal_multi_recipient, sign_envelope, verify_signed_envelope, wire,
};
use ctai_primitives::drbg::{CtaiDrbg, CtaiRng, OsEntropy};
use ctai_primitives::{
    Cnsa2Strict, CtaiInteropXWing, CtaiSovereignBalanced, CtaiSovereignMaxFrodo,
    CtaiSovereignMaxHqc, DecapsulationSeed, EncapsulationKey, MinimumPolicy, SigningSeed, SuiteId,
};
use zeroize::Zeroizing;

use crate::stream::{OpenerState, SealerState, StreamSuiteExt};
use crate::types::{
    CTAI_ERR_INVALID_ARGUMENT, CTAI_SUITE_CNSA2_STRICT, CTAI_SUITE_INTEROP_XWING,
    CTAI_SUITE_SOVEREIGN_BALANCED, CTAI_SUITE_SOVEREIGN_MAX_FRODO, CTAI_SUITE_SOVEREIGN_MAX_HQC,
    CtaiHeaderInfo, status_from_error,
};

macro_rules! dispatch_suite {
    ($suite_id:expr, $func:ident $(, $arg:expr)* $(,)?) => {
        match $suite_id {
            CTAI_SUITE_SOVEREIGN_MAX_HQC => $func::<CtaiSovereignMaxHqc>($($arg),*),
            CTAI_SUITE_SOVEREIGN_MAX_FRODO => $func::<CtaiSovereignMaxFrodo>($($arg),*),
            CTAI_SUITE_SOVEREIGN_BALANCED => $func::<CtaiSovereignBalanced>($($arg),*),
            CTAI_SUITE_INTEROP_XWING => $func::<CtaiInteropXWing>($($arg),*),
            CTAI_SUITE_CNSA2_STRICT => $func::<Cnsa2Strict>($($arg),*),
            _ => Err(CTAI_ERR_INVALID_ARGUMENT),
        }
    };
}

pub(crate) fn is_known_suite(suite_id: u16) -> bool {
    matches!(
        suite_id,
        CTAI_SUITE_SOVEREIGN_MAX_HQC
            | CTAI_SUITE_SOVEREIGN_MAX_FRODO
            | CTAI_SUITE_SOVEREIGN_BALANCED
            | CTAI_SUITE_INTEROP_XWING
            | CTAI_SUITE_CNSA2_STRICT
    )
}

fn kem_keygen_impl<S: EnvelopeSuite>(
    key_epoch: u32,
) -> Result<(Zeroizing<[u8; 64]>, Vec<u8>), i32> {
    let mut rng = CtaiDrbg::new_from_entropy(OsEntropy).map_err(status_from_error)?;
    let mut raw_seed = Zeroizing::new([0u8; 64]);
    rng.fill_bytes(&mut *raw_seed).map_err(status_from_error)?;
    let sk = DecapsulationSeed::<S>::from_seed(*raw_seed, key_epoch);
    let ek = keygen_from_seed(&sk).map_err(status_from_error)?;
    Ok((raw_seed, ek.as_wire_bytes().to_vec()))
}

pub(crate) fn dispatch_kem_keygen(
    suite_id: u16,
    key_epoch: u32,
) -> Result<(Zeroizing<[u8; 64]>, Vec<u8>), i32> {
    dispatch_suite!(suite_id, kem_keygen_impl, key_epoch)
}

fn sig_keygen_impl<S: EnvelopeSuite>(
    key_epoch: u32,
) -> Result<(Zeroizing<[u8; 64]>, Vec<u8>), i32> {
    let mut rng = CtaiDrbg::new_from_entropy(OsEntropy).map_err(status_from_error)?;
    let mut raw_seed = Zeroizing::new([0u8; 64]);
    rng.fill_bytes(&mut *raw_seed).map_err(status_from_error)?;
    let sk = SigningSeed::<S>::from_seed(*raw_seed, key_epoch);
    let vk = sig_keygen_from_seed(&sk).map_err(status_from_error)?;
    Ok((raw_seed, vk.as_wire_bytes().to_vec()))
}

pub(crate) fn dispatch_sig_keygen(
    suite_id: u16,
    key_epoch: u32,
) -> Result<(Zeroizing<[u8; 64]>, Vec<u8>), i32> {
    dispatch_suite!(suite_id, sig_keygen_impl, key_epoch)
}

fn seal_impl<S: EnvelopeSuite>(
    policy: &MinimumPolicy,
    recipient_ek: &[u8],
    sender_sk_seed_opt: Option<&Zeroizing<[u8; 64]>>,
    sender_epoch: u32,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, i32> {
    let ek = parse_encapsulation_key::<S>(recipient_ek).map_err(status_from_error)?;
    let sender_sk = sender_sk_seed_opt.map(|s| SigningSeed::<S>::from_seed(**s, sender_epoch));
    let mut rng = CtaiDrbg::new_from_entropy(OsEntropy).map_err(status_from_error)?;
    seal_envelope(&mut rng, &ek, sender_sk.as_ref(), plaintext, aad, policy)
        .map_err(status_from_error)
}

pub(crate) fn dispatch_seal(
    suite_id: u16,
    policy: &MinimumPolicy,
    recipient_ek: &[u8],
    sender_sk_seed_opt: Option<&Zeroizing<[u8; 64]>>,
    sender_epoch: u32,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, i32> {
    dispatch_suite!(
        suite_id,
        seal_impl,
        policy,
        recipient_ek,
        sender_sk_seed_opt,
        sender_epoch,
        plaintext,
        aad,
    )
}

fn open_impl<S: EnvelopeSuite>(
    policy: &MinimumPolicy,
    recipient_sk_seed: &Zeroizing<[u8; 64]>,
    recipient_epoch: u32,
    expected_sender_vk_opt: Option<&[u8]>,
    envelope: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, i32> {
    let sk = DecapsulationSeed::<S>::from_seed(**recipient_sk_seed, recipient_epoch);
    let expected_vk = match expected_sender_vk_opt {
        Some(bytes) => Some(parse_verifying_key::<S>(bytes).map_err(status_from_error)?),
        None => None,
    };
    open_envelope(&sk, expected_vk.as_ref(), envelope, aad, policy).map_err(status_from_error)
}

pub(crate) fn dispatch_open(
    suite_id: u16,
    policy: &MinimumPolicy,
    recipient_sk_seed: &Zeroizing<[u8; 64]>,
    recipient_epoch: u32,
    expected_sender_vk_opt: Option<&[u8]>,
    envelope: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, i32> {
    dispatch_suite!(
        suite_id,
        open_impl,
        policy,
        recipient_sk_seed,
        recipient_epoch,
        expected_sender_vk_opt,
        envelope,
        aad,
    )
}

fn multi_seal_impl<S: EnvelopeSuite>(
    policy: &MinimumPolicy,
    recipient_eks: &[&[u8]],
    mode: RecipientMode,
    sender_sk_seed_opt: Option<&Zeroizing<[u8; 64]>>,
    sender_epoch: u32,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, i32> {
    let mut parsed_eks: Vec<EncapsulationKey<S>> = Vec::with_capacity(recipient_eks.len());
    for raw in recipient_eks {
        parsed_eks.push(parse_encapsulation_key::<S>(raw).map_err(status_from_error)?);
    }
    let ek_refs: Vec<&EncapsulationKey<S>> = parsed_eks.iter().collect();
    let sender_sk = sender_sk_seed_opt.map(|s| SigningSeed::<S>::from_seed(**s, sender_epoch));
    let mut rng = CtaiDrbg::new_from_entropy(OsEntropy).map_err(status_from_error)?;
    seal_multi_recipient(
        &mut rng,
        &ek_refs,
        mode,
        sender_sk.as_ref(),
        plaintext,
        aad,
        policy,
    )
    .map_err(status_from_error)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn dispatch_multi_seal(
    suite_id: u16,
    policy: &MinimumPolicy,
    recipient_eks: &[&[u8]],
    mode: RecipientMode,
    sender_sk_seed_opt: Option<&Zeroizing<[u8; 64]>>,
    sender_epoch: u32,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, i32> {
    dispatch_suite!(
        suite_id,
        multi_seal_impl,
        policy,
        recipient_eks,
        mode,
        sender_sk_seed_opt,
        sender_epoch,
        plaintext,
        aad,
    )
}

fn multi_open_impl<S: EnvelopeSuite>(
    policy: &MinimumPolicy,
    recipient_sk_seed: &Zeroizing<[u8; 64]>,
    recipient_epoch: u32,
    expected_sender_vk_opt: Option<&[u8]>,
    envelope: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, i32> {
    let sk = DecapsulationSeed::<S>::from_seed(**recipient_sk_seed, recipient_epoch);
    let expected_vk = match expected_sender_vk_opt {
        Some(bytes) => Some(parse_verifying_key::<S>(bytes).map_err(status_from_error)?),
        None => None,
    };
    open_multi_recipient(&sk, expected_vk.as_ref(), envelope, aad, policy)
        .map_err(status_from_error)
}

pub(crate) fn dispatch_multi_open(
    suite_id: u16,
    policy: &MinimumPolicy,
    recipient_sk_seed: &Zeroizing<[u8; 64]>,
    recipient_epoch: u32,
    expected_sender_vk_opt: Option<&[u8]>,
    envelope: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, i32> {
    dispatch_suite!(
        suite_id,
        multi_open_impl,
        policy,
        recipient_sk_seed,
        recipient_epoch,
        expected_sender_vk_opt,
        envelope,
        aad,
    )
}

fn sign_impl<S: EnvelopeSuite>(
    policy: &MinimumPolicy,
    sender_sk_seed: &Zeroizing<[u8; 64]>,
    sender_epoch: u32,
    message: &[u8],
    aad: &[u8],
    detached: bool,
) -> Result<Vec<u8>, i32> {
    let sk = SigningSeed::<S>::from_seed(**sender_sk_seed, sender_epoch);
    let mut rng = CtaiDrbg::new_from_entropy(OsEntropy).map_err(status_from_error)?;
    sign_envelope(&mut rng, &sk, message, aad, detached, policy).map_err(status_from_error)
}

pub(crate) fn dispatch_sign(
    suite_id: u16,
    policy: &MinimumPolicy,
    sender_sk_seed: &Zeroizing<[u8; 64]>,
    sender_epoch: u32,
    message: &[u8],
    aad: &[u8],
    detached: bool,
) -> Result<Vec<u8>, i32> {
    dispatch_suite!(
        suite_id,
        sign_impl,
        policy,
        sender_sk_seed,
        sender_epoch,
        message,
        aad,
        detached,
    )
}

fn verify_impl<S: EnvelopeSuite>(
    policy: &MinimumPolicy,
    sender_vk: &[u8],
    envelope: &[u8],
    detached_msg_opt: Option<&[u8]>,
    aad: &[u8],
) -> Result<Vec<u8>, i32> {
    let vk = parse_verifying_key::<S>(sender_vk).map_err(status_from_error)?;
    verify_signed_envelope(&vk, envelope, detached_msg_opt, aad, policy).map_err(status_from_error)
}

pub(crate) fn dispatch_verify(
    suite_id: u16,
    policy: &MinimumPolicy,
    sender_vk: &[u8],
    envelope: &[u8],
    detached_msg_opt: Option<&[u8]>,
    aad: &[u8],
) -> Result<Vec<u8>, i32> {
    dispatch_suite!(
        suite_id,
        verify_impl,
        policy,
        sender_vk,
        envelope,
        detached_msg_opt,
        aad,
    )
}

fn stream_sealer_new_impl<S: StreamSuiteExt>(
    policy: &MinimumPolicy,
    recipient_ek: &[u8],
    aad: &[u8],
) -> Result<SealerState, i32> {
    SealerState::new::<S>(recipient_ek, aad, policy)
}

pub(crate) fn dispatch_stream_sealer_new(
    suite_id: u16,
    policy: &MinimumPolicy,
    recipient_ek: &[u8],
    aad: &[u8],
) -> Result<SealerState, i32> {
    dispatch_suite!(suite_id, stream_sealer_new_impl, policy, recipient_ek, aad)
}

fn stream_opener_new_impl<S: StreamSuiteExt>(
    policy: &MinimumPolicy,
    recipient_sk_seed: Zeroizing<[u8; 64]>,
    recipient_epoch: u32,
    aad: Vec<u8>,
) -> Result<OpenerState, i32> {
    OpenerState::new::<S>(recipient_sk_seed, recipient_epoch, aad, *policy)
}

pub(crate) fn dispatch_stream_opener_new(
    suite_id: u16,
    policy: &MinimumPolicy,
    recipient_sk_seed: Zeroizing<[u8; 64]>,
    recipient_epoch: u32,
    aad: Vec<u8>,
) -> Result<OpenerState, i32> {
    dispatch_suite!(
        suite_id,
        stream_opener_new_impl,
        policy,
        recipient_sk_seed,
        recipient_epoch,
        aad,
    )
}

pub(crate) fn inspect_header_impl(envelope: &[u8]) -> Result<CtaiHeaderInfo, i32> {
    let mut cursor = envelope;
    let parsed = match envelope
        .get(6..8)
        .and_then(|s| <[u8; 2]>::try_from(s).ok())
        .map(u16::from_be_bytes)
        .and_then(|raw| SuiteId::from_u16(raw).ok())
    {
        Some(SuiteId::CtaiSovereignMaxHqc) => {
            wire::parse_header::<CtaiSovereignMaxHqc>(&mut cursor)
        }
        Some(SuiteId::CtaiSovereignMaxFrodo) => {
            wire::parse_header::<CtaiSovereignMaxFrodo>(&mut cursor)
        }
        Some(SuiteId::CtaiSovereignBalanced) => {
            wire::parse_header::<CtaiSovereignBalanced>(&mut cursor)
        }
        Some(SuiteId::CtaiInteropXWing) => wire::parse_header::<CtaiInteropXWing>(&mut cursor),
        Some(SuiteId::Cnsa2Strict) => wire::parse_header::<Cnsa2Strict>(&mut cursor),
        _ => wire::parse_header::<CtaiSovereignMaxFrodo>(&mut cursor),
    }
    .map_err(status_from_error)?;

    Ok(CtaiHeaderInfo {
        suite_id: parsed.suite_id as u16,
        envelope_type: parsed.envelope_type as u8,
        _pad0: 0,
        flags: parsed.flags,
        _pad1: 0,
        key_epoch: parsed.key_epoch,
    })
}
