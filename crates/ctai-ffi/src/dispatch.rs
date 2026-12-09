//! Safe, suite-generic cryptographic dispatch for `ctai-ffi`.

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::sync::atomic::{AtomicUsize, Ordering};

use ctai_combiners::{
    ExpandedDecapsulationKey, PreparedSigningKey, keygen_from_seed, parse_encapsulation_key,
    parse_verifying_key, sig_keygen_from_seed,
};
use ctai_envelope::{
    EnvelopeSuite, RecipientMode, open_envelope, open_envelope_expanded,
    open_envelope_expanded_serial, open_multi_recipient, open_multi_recipient_expanded,
    seal_envelope, seal_envelope_prepared, seal_multi_recipient, seal_multi_recipient_prepared,
    sign_envelope, sign_envelope_prepared, verify_signed_envelope, wire,
};
use ctai_primitives::drbg::{CtaiFastDrbg, CtaiRng, OsEntropy};
use ctai_primitives::{
    Cnsa2Strict, CtaiInteropXWing, CtaiSovereignBalanced, CtaiSovereignMaxFrodo,
    CtaiSovereignMaxHqc, CtaiSovereignStreamAegis, CtaiSovereignTurboMrae,
    CtaiSovereignTurboSwMrae, DecapsulationSeed, EncapsulationKey, MinimumPolicy, SigningSeed,
    SuiteId,
};
use zeroize::Zeroizing;

use crate::keys::{ExpandedKemState, ExpandedKemVariant, PreparedSigState, PreparedSigVariant};
use crate::stream::{OpenerState, SealerState, StreamSuiteExt};
use crate::types::{
    CTAI_ERR_INVALID_ARGUMENT, CTAI_ERR_KEY_EPOCH_EXPIRED, CTAI_ERR_POLICY_VIOLATION, CTAI_OK,
    CTAI_SUITE_CNSA2_STRICT, CTAI_SUITE_INTEROP_XWING, CTAI_SUITE_SOVEREIGN_BALANCED,
    CTAI_SUITE_SOVEREIGN_MAX_FRODO, CTAI_SUITE_SOVEREIGN_MAX_HQC,
    CTAI_SUITE_SOVEREIGN_STREAM_AEGIS, CTAI_SUITE_SOVEREIGN_TURBO_MRAE,
    CTAI_SUITE_SOVEREIGN_TURBO_SW_MRAE, CtaiHeaderInfo, status_from_error,
};

macro_rules! dispatch_suite {
    ($suite_id:expr, $func:ident $(, $arg:expr)* $(,)?) => {
        match $suite_id {
            CTAI_SUITE_SOVEREIGN_MAX_HQC => $func::<CtaiSovereignMaxHqc>($($arg),*),
            CTAI_SUITE_SOVEREIGN_MAX_FRODO => $func::<CtaiSovereignMaxFrodo>($($arg),*),
            CTAI_SUITE_SOVEREIGN_BALANCED => $func::<CtaiSovereignBalanced>($($arg),*),
            CTAI_SUITE_INTEROP_XWING => $func::<CtaiInteropXWing>($($arg),*),
            CTAI_SUITE_CNSA2_STRICT => $func::<Cnsa2Strict>($($arg),*),
            CTAI_SUITE_SOVEREIGN_TURBO_MRAE => $func::<CtaiSovereignTurboMrae>($($arg),*),
            CTAI_SUITE_SOVEREIGN_TURBO_SW_MRAE => $func::<CtaiSovereignTurboSwMrae>($($arg),*),
            CTAI_SUITE_SOVEREIGN_STREAM_AEGIS => $func::<CtaiSovereignStreamAegis>($($arg),*),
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
            | CTAI_SUITE_SOVEREIGN_TURBO_MRAE
            | CTAI_SUITE_SOVEREIGN_TURBO_SW_MRAE
            | CTAI_SUITE_SOVEREIGN_STREAM_AEGIS
    )
}

thread_local! {
    static THREAD_DRBG: RefCell<Option<CtaiFastDrbg<OsEntropy>>> = const { RefCell::new(None) };
}

/// Runs `f` with a thread-local fork-safe [`CtaiFastDrbg<OsEntropy>`], avoiding repeated
/// per-call OS entropy syscalls while retaining automatic fork detection and `1 MiB` reseeding.
pub(crate) fn with_thread_rng<T>(
    f: impl FnOnce(&mut CtaiFastDrbg<OsEntropy>) -> Result<T, i32>,
) -> Result<T, i32> {
    THREAD_DRBG.with(|cell| {
        let mut guard = cell
            .try_borrow_mut()
            .map_err(|_| CTAI_ERR_INVALID_ARGUMENT)?;
        if guard.is_none() {
            *guard = Some(CtaiFastDrbg::new_from_entropy(OsEntropy).map_err(status_from_error)?);
        }
        let rng = guard.as_mut().ok_or(CTAI_ERR_INVALID_ARGUMENT)?;
        f(rng)
    })
}

fn kem_keygen_impl<S: EnvelopeSuite>(
    key_epoch: u32,
) -> Result<(Zeroizing<[u8; 64]>, Vec<u8>), i32> {
    let raw_seed = with_thread_rng(|rng| {
        let mut seed = Zeroizing::new([0u8; 64]);
        rng.fill_bytes(&mut *seed).map_err(status_from_error)?;
        Ok(seed)
    })?;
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
    let raw_seed = with_thread_rng(|rng| {
        let mut seed = Zeroizing::new([0u8; 64]);
        rng.fill_bytes(&mut *seed).map_err(status_from_error)?;
        Ok(seed)
    })?;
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
    with_thread_rng(|rng| {
        seal_envelope(rng, &ek, sender_sk.as_ref(), plaintext, aad, policy)
            .map_err(status_from_error)
    })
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
    with_thread_rng(|rng| {
        seal_multi_recipient(
            rng,
            &ek_refs,
            mode,
            sender_sk.as_ref(),
            plaintext,
            aad,
            policy,
        )
        .map_err(status_from_error)
    })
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
    with_thread_rng(|rng| {
        sign_envelope(rng, &sk, message, aad, detached, policy).map_err(status_from_error)
    })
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
        Some(SuiteId::CtaiSovereignTurboMrae) => {
            wire::parse_header::<CtaiSovereignTurboMrae>(&mut cursor)
        }
        Some(SuiteId::CtaiSovereignTurboSwMrae) => {
            wire::parse_header::<CtaiSovereignTurboSwMrae>(&mut cursor)
        }
        Some(SuiteId::CtaiSovereignStreamAegis) => {
            wire::parse_header::<CtaiSovereignStreamAegis>(&mut cursor)
        }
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

fn open_expanded_typed<S: EnvelopeSuite>(
    dk: &ExpandedDecapsulationKey<S>,
    policy: &MinimumPolicy,
    expected_sender_vk_opt: Option<&[u8]>,
    envelope: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, i32> {
    let expected_vk = match expected_sender_vk_opt {
        Some(bytes) => Some(parse_verifying_key::<S>(bytes).map_err(status_from_error)?),
        None => None,
    };
    open_envelope_expanded(dk, expected_vk.as_ref(), envelope, aad, policy)
        .map_err(status_from_error)
}

pub(crate) fn dispatch_open_expanded(
    key: &ExpandedKemState,
    policy: &MinimumPolicy,
    expected_sender_vk_opt: Option<&[u8]>,
    envelope: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, i32> {
    match &key.variant {
        ExpandedKemVariant::Hqc(dk) => {
            open_expanded_typed(dk, policy, expected_sender_vk_opt, envelope, aad)
        }
        ExpandedKemVariant::Frodo(dk) => {
            open_expanded_typed(dk, policy, expected_sender_vk_opt, envelope, aad)
        }
        ExpandedKemVariant::Balanced(dk) => {
            open_expanded_typed(dk, policy, expected_sender_vk_opt, envelope, aad)
        }
        ExpandedKemVariant::XWing(dk) => {
            open_expanded_typed(dk, policy, expected_sender_vk_opt, envelope, aad)
        }
        ExpandedKemVariant::Cnsa2(dk) => {
            open_expanded_typed(dk, policy, expected_sender_vk_opt, envelope, aad)
        }
        ExpandedKemVariant::TurboMrae(dk) => {
            open_expanded_typed(dk, policy, expected_sender_vk_opt, envelope, aad)
        }
        ExpandedKemVariant::TurboSwMrae(dk) => {
            open_expanded_typed(dk, policy, expected_sender_vk_opt, envelope, aad)
        }
        ExpandedKemVariant::StreamAegis(dk) => {
            open_expanded_typed(dk, policy, expected_sender_vk_opt, envelope, aad)
        }
    }
}

fn multi_open_expanded_typed<S: EnvelopeSuite>(
    dk: &ExpandedDecapsulationKey<S>,
    policy: &MinimumPolicy,
    expected_sender_vk_opt: Option<&[u8]>,
    envelope: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, i32> {
    let expected_vk = match expected_sender_vk_opt {
        Some(bytes) => Some(parse_verifying_key::<S>(bytes).map_err(status_from_error)?),
        None => None,
    };
    open_multi_recipient_expanded(dk, expected_vk.as_ref(), envelope, aad, policy)
        .map_err(status_from_error)
}

pub(crate) fn dispatch_multi_open_expanded(
    key: &ExpandedKemState,
    policy: &MinimumPolicy,
    expected_sender_vk_opt: Option<&[u8]>,
    envelope: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, i32> {
    match &key.variant {
        ExpandedKemVariant::Hqc(dk) => {
            multi_open_expanded_typed(dk, policy, expected_sender_vk_opt, envelope, aad)
        }
        ExpandedKemVariant::Frodo(dk) => {
            multi_open_expanded_typed(dk, policy, expected_sender_vk_opt, envelope, aad)
        }
        ExpandedKemVariant::Balanced(dk) => {
            multi_open_expanded_typed(dk, policy, expected_sender_vk_opt, envelope, aad)
        }
        ExpandedKemVariant::XWing(dk) => {
            multi_open_expanded_typed(dk, policy, expected_sender_vk_opt, envelope, aad)
        }
        ExpandedKemVariant::Cnsa2(dk) => {
            multi_open_expanded_typed(dk, policy, expected_sender_vk_opt, envelope, aad)
        }
        ExpandedKemVariant::TurboMrae(dk) => {
            multi_open_expanded_typed(dk, policy, expected_sender_vk_opt, envelope, aad)
        }
        ExpandedKemVariant::TurboSwMrae(dk) => {
            multi_open_expanded_typed(dk, policy, expected_sender_vk_opt, envelope, aad)
        }
        ExpandedKemVariant::StreamAegis(dk) => {
            multi_open_expanded_typed(dk, policy, expected_sender_vk_opt, envelope, aad)
        }
    }
}

fn seal_prepared_typed<S: EnvelopeSuite>(
    sk: &PreparedSigningKey<S>,
    policy: &MinimumPolicy,
    recipient_ek: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, i32> {
    let ek = parse_encapsulation_key::<S>(recipient_ek).map_err(status_from_error)?;
    with_thread_rng(|rng| {
        seal_envelope_prepared(rng, &ek, Some(sk), plaintext, aad, policy)
            .map_err(status_from_error)
    })
}

pub(crate) fn dispatch_seal_prepared(
    key: &PreparedSigState,
    policy: &MinimumPolicy,
    recipient_ek: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, i32> {
    match &key.variant {
        PreparedSigVariant::Hqc(sk) => {
            seal_prepared_typed(sk, policy, recipient_ek, plaintext, aad)
        }
        PreparedSigVariant::Frodo(sk) => {
            seal_prepared_typed(sk, policy, recipient_ek, plaintext, aad)
        }
        PreparedSigVariant::Balanced(sk) => {
            seal_prepared_typed(sk, policy, recipient_ek, plaintext, aad)
        }
        PreparedSigVariant::XWing(sk) => {
            seal_prepared_typed(sk, policy, recipient_ek, plaintext, aad)
        }
        PreparedSigVariant::Cnsa2(sk) => {
            seal_prepared_typed(sk, policy, recipient_ek, plaintext, aad)
        }
        PreparedSigVariant::TurboMrae(sk) => {
            seal_prepared_typed(sk, policy, recipient_ek, plaintext, aad)
        }
        PreparedSigVariant::TurboSwMrae(sk) => {
            seal_prepared_typed(sk, policy, recipient_ek, plaintext, aad)
        }
        PreparedSigVariant::StreamAegis(sk) => {
            seal_prepared_typed(sk, policy, recipient_ek, plaintext, aad)
        }
    }
}

fn multi_seal_prepared_typed<S: EnvelopeSuite>(
    sk: &PreparedSigningKey<S>,
    policy: &MinimumPolicy,
    recipient_eks: &[&[u8]],
    mode: RecipientMode,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, i32> {
    let mut parsed_eks: Vec<EncapsulationKey<S>> = Vec::with_capacity(recipient_eks.len());
    for raw in recipient_eks {
        parsed_eks.push(parse_encapsulation_key::<S>(raw).map_err(status_from_error)?);
    }
    let ek_refs: Vec<&EncapsulationKey<S>> = parsed_eks.iter().collect();
    with_thread_rng(|rng| {
        seal_multi_recipient_prepared(rng, &ek_refs, mode, Some(sk), plaintext, aad, policy)
            .map_err(status_from_error)
    })
}

pub(crate) fn dispatch_multi_seal_prepared(
    key: &PreparedSigState,
    policy: &MinimumPolicy,
    recipient_eks: &[&[u8]],
    mode: RecipientMode,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, i32> {
    match &key.variant {
        PreparedSigVariant::Hqc(sk) => {
            multi_seal_prepared_typed(sk, policy, recipient_eks, mode, plaintext, aad)
        }
        PreparedSigVariant::Frodo(sk) => {
            multi_seal_prepared_typed(sk, policy, recipient_eks, mode, plaintext, aad)
        }
        PreparedSigVariant::Balanced(sk) => {
            multi_seal_prepared_typed(sk, policy, recipient_eks, mode, plaintext, aad)
        }
        PreparedSigVariant::XWing(sk) => {
            multi_seal_prepared_typed(sk, policy, recipient_eks, mode, plaintext, aad)
        }
        PreparedSigVariant::Cnsa2(sk) => {
            multi_seal_prepared_typed(sk, policy, recipient_eks, mode, plaintext, aad)
        }
        PreparedSigVariant::TurboMrae(sk) => {
            multi_seal_prepared_typed(sk, policy, recipient_eks, mode, plaintext, aad)
        }
        PreparedSigVariant::TurboSwMrae(sk) => {
            multi_seal_prepared_typed(sk, policy, recipient_eks, mode, plaintext, aad)
        }
        PreparedSigVariant::StreamAegis(sk) => {
            multi_seal_prepared_typed(sk, policy, recipient_eks, mode, plaintext, aad)
        }
    }
}

fn sign_prepared_typed<S: EnvelopeSuite>(
    sk: &PreparedSigningKey<S>,
    policy: &MinimumPolicy,
    message: &[u8],
    aad: &[u8],
    detached: bool,
) -> Result<Vec<u8>, i32> {
    with_thread_rng(|rng| {
        sign_envelope_prepared(rng, sk, message, aad, detached, policy).map_err(status_from_error)
    })
}

pub(crate) fn dispatch_sign_prepared(
    key: &PreparedSigState,
    policy: &MinimumPolicy,
    message: &[u8],
    aad: &[u8],
    detached: bool,
) -> Result<Vec<u8>, i32> {
    match &key.variant {
        PreparedSigVariant::Hqc(sk) => sign_prepared_typed(sk, policy, message, aad, detached),
        PreparedSigVariant::Frodo(sk) => sign_prepared_typed(sk, policy, message, aad, detached),
        PreparedSigVariant::Balanced(sk) => sign_prepared_typed(sk, policy, message, aad, detached),
        PreparedSigVariant::XWing(sk) => sign_prepared_typed(sk, policy, message, aad, detached),
        PreparedSigVariant::Cnsa2(sk) => sign_prepared_typed(sk, policy, message, aad, detached),
        PreparedSigVariant::TurboMrae(sk) => {
            sign_prepared_typed(sk, policy, message, aad, detached)
        }
        PreparedSigVariant::TurboSwMrae(sk) => {
            sign_prepared_typed(sk, policy, message, aad, detached)
        }
        PreparedSigVariant::StreamAegis(sk) => {
            sign_prepared_typed(sk, policy, message, aad, detached)
        }
    }
}

/// Maximum aggregate byte length summed across envelopes (and detached messages)
/// in a single batch FFI call (256 MiB).
///
/// Caps total allocated plaintext memory and worker processing when multiple batch
/// descriptors alias or repeat large input slices.
pub const MAX_BATCH_AGGREGATE_BYTES: usize = 256 * 1024 * 1024;

pub(crate) type BatchOpenItem = Result<Zeroizing<Vec<u8>>, i32>;
type BatchOpenSlot = std::sync::Mutex<Option<BatchOpenItem>>;

fn check_batch_aggregate_bytes(envelopes: &[&[u8]]) -> Result<(), i32> {
    let mut total: usize = 0;
    for env in envelopes {
        total = total
            .checked_add(env.len())
            .ok_or(CTAI_ERR_INVALID_ARGUMENT)?;
        if total > MAX_BATCH_AGGREGATE_BYTES {
            return Err(CTAI_ERR_INVALID_ARGUMENT);
        }
    }
    Ok(())
}

fn check_verify_batch_aggregate_bytes(
    envelopes: &[&[u8]],
    detached_msgs_opt: Option<&[Option<&[u8]>]>,
) -> Result<(), i32> {
    let mut total: usize = 0;
    for env in envelopes {
        total = total
            .checked_add(env.len())
            .ok_or(CTAI_ERR_INVALID_ARGUMENT)?;
        if total > MAX_BATCH_AGGREGATE_BYTES {
            return Err(CTAI_ERR_INVALID_ARGUMENT);
        }
    }
    if let Some(detached) = detached_msgs_opt {
        for msg in detached.iter().flatten() {
            total = total
                .checked_add(msg.len())
                .ok_or(CTAI_ERR_INVALID_ARGUMENT)?;
            if total > MAX_BATCH_AGGREGATE_BYTES {
                return Err(CTAI_ERR_INVALID_ARGUMENT);
            }
        }
    }
    Ok(())
}

fn open_batch_typed<S: EnvelopeSuite + Sync>(
    dk: &ExpandedDecapsulationKey<S>,
    policy: &MinimumPolicy,
    expected_sender_vk_opt: Option<&[u8]>,
    envelopes: &[&[u8]],
    aads: &[&[u8]],
) -> Result<Vec<BatchOpenItem>, i32> {
    let expected_vk = match expected_sender_vk_opt {
        Some(bytes) => Some(parse_verifying_key::<S>(bytes).map_err(status_from_error)?),
        None => None,
    };
    policy
        .check_suite::<S>(dk.key_epoch(), false)
        .map_err(status_from_error)?;
    if let Some(ref vk) = expected_vk
        && vk.key_epoch() < policy.min_key_epoch
    {
        return Err(CTAI_ERR_KEY_EPOCH_EXPIRED);
    }
    if policy.require_sender_signature && expected_vk.is_none() {
        return Err(CTAI_ERR_POLICY_VIOLATION);
    }

    let count = envelopes.len();
    if count == 0 {
        return Ok(Vec::new());
    }
    if count == 1 {
        let env = envelopes.first().copied().unwrap_or(&[]);
        let aad = aads.first().copied().unwrap_or(&[]);
        return Ok(vec![
            open_envelope_expanded_serial(dk, expected_vk.as_ref(), env, aad, policy)
                .map_err(status_from_error),
        ]);
    }

    let workers = std::thread::available_parallelism()
        .map(|n| n.get().min(8).min(count))
        .unwrap_or(1);
    let next_idx = AtomicUsize::new(0);
    let slots: Vec<BatchOpenSlot> = (0..count).map(|_| std::sync::Mutex::new(None)).collect();

    let ni = &next_idx;
    let sl = &slots;
    let vk_ref = expected_vk.as_ref();
    let run_worker = || loop {
        let i = ni.fetch_add(1, Ordering::Relaxed);
        if i >= count {
            break;
        }
        let env = envelopes.get(i).copied().unwrap_or(&[]);
        let aad = aads.get(i).copied().unwrap_or(&[]);
        let res =
            open_envelope_expanded_serial(dk, vk_ref, env, aad, policy).map_err(status_from_error);
        if let Some(m) = sl.get(i)
            && let Ok(mut g) = m.lock()
        {
            *g = Some(res);
        }
    };

    std::thread::scope(|scope| {
        for _ in 1..workers {
            if std::thread::Builder::new()
                .spawn_scoped(scope, run_worker)
                .is_err()
            {
                break;
            }
        }
        run_worker();
    });

    let mut out = Vec::with_capacity(count);
    for m in slots {
        let item = m
            .into_inner()
            .ok()
            .flatten()
            .unwrap_or(Err(CTAI_ERR_INVALID_ARGUMENT));
        out.push(item);
    }
    Ok(out)
}

pub(crate) fn dispatch_open_batch_expanded(
    key: &ExpandedKemState,
    policy: &MinimumPolicy,
    expected_sender_vk_opt: Option<&[u8]>,
    envelopes: &[&[u8]],
    aads: &[&[u8]],
) -> Result<Vec<BatchOpenItem>, i32> {
    check_batch_aggregate_bytes(envelopes)?;
    match &key.variant {
        ExpandedKemVariant::Hqc(dk) => {
            open_batch_typed(dk, policy, expected_sender_vk_opt, envelopes, aads)
        }
        ExpandedKemVariant::Frodo(dk) => {
            open_batch_typed(dk, policy, expected_sender_vk_opt, envelopes, aads)
        }
        ExpandedKemVariant::Balanced(dk) => {
            open_batch_typed(dk, policy, expected_sender_vk_opt, envelopes, aads)
        }
        ExpandedKemVariant::XWing(dk) => {
            open_batch_typed(dk, policy, expected_sender_vk_opt, envelopes, aads)
        }
        ExpandedKemVariant::Cnsa2(dk) => {
            open_batch_typed(dk, policy, expected_sender_vk_opt, envelopes, aads)
        }
        ExpandedKemVariant::TurboMrae(dk) => {
            open_batch_typed(dk, policy, expected_sender_vk_opt, envelopes, aads)
        }
        ExpandedKemVariant::TurboSwMrae(dk) => {
            open_batch_typed(dk, policy, expected_sender_vk_opt, envelopes, aads)
        }
        ExpandedKemVariant::StreamAegis(dk) => {
            open_batch_typed(dk, policy, expected_sender_vk_opt, envelopes, aads)
        }
    }
}

fn verify_batch_typed<S: EnvelopeSuite + Sync>(
    policy: &MinimumPolicy,
    sender_vk: &[u8],
    envelopes: &[&[u8]],
    detached_msgs_opt: Option<&[Option<&[u8]>]>,
    aads: &[&[u8]],
) -> Result<Vec<i32>, i32> {
    let vk = parse_verifying_key::<S>(sender_vk).map_err(status_from_error)?;
    policy
        .check_suite::<S>(vk.key_epoch(), false)
        .map_err(status_from_error)?;

    let count = envelopes.len();
    if count == 0 {
        return Ok(Vec::new());
    }
    if count == 1 {
        let env = envelopes.first().copied().unwrap_or(&[]);
        let aad = aads.first().copied().unwrap_or(&[]);
        let det = detached_msgs_opt.and_then(|s| s.first().copied()).flatten();
        let status = match verify_signed_envelope(&vk, env, det, aad, policy) {
            Ok(_) => CTAI_OK,
            Err(e) => status_from_error(e),
        };
        return Ok(vec![status]);
    }

    let workers = std::thread::available_parallelism()
        .map(|n| n.get().min(8).min(count))
        .unwrap_or(1);
    let next_idx = AtomicUsize::new(0);
    let slots: Vec<std::sync::atomic::AtomicI32> = (0..count)
        .map(|_| std::sync::atomic::AtomicI32::new(CTAI_ERR_INVALID_ARGUMENT))
        .collect();

    let ni = &next_idx;
    let sl = &slots;
    let vk_ref = &vk;
    let run_worker = || loop {
        let i = ni.fetch_add(1, Ordering::Relaxed);
        if i >= count {
            break;
        }
        let env = envelopes.get(i).copied().unwrap_or(&[]);
        let aad = aads.get(i).copied().unwrap_or(&[]);
        let det = detached_msgs_opt.and_then(|s| s.get(i).copied()).flatten();
        let status = match verify_signed_envelope(vk_ref, env, det, aad, policy) {
            Ok(_) => CTAI_OK,
            Err(e) => status_from_error(e),
        };
        if let Some(cell) = sl.get(i) {
            cell.store(status, Ordering::Relaxed);
        }
    };

    std::thread::scope(|scope| {
        for _ in 1..workers {
            if std::thread::Builder::new()
                .spawn_scoped(scope, run_worker)
                .is_err()
            {
                break;
            }
        }
        run_worker();
    });

    Ok(slots.into_iter().map(|c| c.into_inner()).collect())
}

pub(crate) fn dispatch_verify_batch(
    suite_id: u16,
    policy: &MinimumPolicy,
    sender_vk: &[u8],
    envelopes: &[&[u8]],
    detached_msgs_opt: Option<&[Option<&[u8]>]>,
    aads: &[&[u8]],
) -> Result<Vec<i32>, i32> {
    check_verify_batch_aggregate_bytes(envelopes, detached_msgs_opt)?;
    dispatch_suite!(
        suite_id,
        verify_batch_typed,
        policy,
        sender_vk,
        envelopes,
        detached_msgs_opt,
        aads,
    )
}
