//! Safe, suite-generic cryptographic dispatch for `ctai-ffi`.

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};

use ctai_combiners::{
    ExpandedDecapsulationKey, PreparedSigningKey, keygen_from_seed, parse_encapsulation_key,
    parse_verifying_key, sig_keygen_from_seed,
};
use ctai_envelope::{
    EnvelopeSuite, ExpectedContext, MAX_MERKLE_BATCH_ITEMS, MAX_SESSION_KEY_PHASE_FRAMES,
    MAX_STREAM_CHUNK_BYTES, MIN_SESSION_KEY_PHASE_FRAMES, MerkleBatchResult, MerkleInclusionProof,
    PendingPqRekey, PendingSessionInitiator, RecipientMode, RequiredContextSchema,
    SESSION_DATA_HEADER_BYTES, SESSION_ID_BYTES, SessionChannel, SteNonRepudiationReceipt,
    VerifiedMerkleRoot, open_authenticated_object_expanded,
    open_authenticated_object_expanded_with_receipt, open_envelope, open_envelope_expanded,
    open_envelope_expanded_serial, open_multi_recipient, open_multi_recipient_expanded,
    seal_authenticated_object_prepared, seal_envelope, seal_envelope_prepared,
    seal_multi_recipient, seal_multi_recipient_prepared, sign_envelope, sign_envelope_prepared,
    sign_merkle_batch_prepared, verify_merkle_batch_header, verify_merkle_item_proof,
    verify_signed_envelope, verify_signed_envelope_fault_hardened, verify_ste_receipt, wire,
};
use ctai_primitives::drbg::{CtaiDrbg, CtaiFastDrbg, CtaiRng, OsEntropy};
use ctai_primitives::{
    Cnsa2Strict, CtaiError, CtaiInteropXWing, CtaiSovereignBalanced, CtaiSovereignMaxFrodo,
    CtaiSovereignMaxHqc, CtaiSovereignStreamAegis, CtaiSovereignTurboMrae,
    CtaiSovereignTurboSwMrae, DecapsulationSeed, EncapsulationKey, MinimumPolicy, SigningSeed,
    SuiteId,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::keys::{ExpandedKemState, ExpandedKemVariant, PreparedSigState, PreparedSigVariant};
use crate::stream::{OpenerState, SealerState, StreamSuiteExt};
use crate::types::{
    CTAI_CTX_SCHEMA_CUSTOM, CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1, CTAI_CTX_SCHEMA_STANDARD_RPC_V1,
    CTAI_ERR_BUFFER_TOO_SMALL, CTAI_ERR_INVALID_ARGUMENT, CTAI_ERR_KEY_EPOCH_EXPIRED,
    CTAI_ERR_MALFORMED_HEADER, CTAI_ERR_POLICY_VIOLATION, CTAI_ERR_STREAM_STATE_VIOLATION,
    CTAI_MAX_MERKLE_BATCH_LEAVES, CTAI_OK, CTAI_SESSION_KEY_PHASE_MAX, CTAI_SESSION_KEY_PHASE_MIN,
    CTAI_SUITE_CNSA2_STRICT, CTAI_SUITE_INTEROP_XWING, CTAI_SUITE_SOVEREIGN_BALANCED,
    CTAI_SUITE_SOVEREIGN_MAX_FRODO, CTAI_SUITE_SOVEREIGN_MAX_HQC,
    CTAI_SUITE_SOVEREIGN_STREAM_AEGIS, CTAI_SUITE_SOVEREIGN_TURBO_MRAE,
    CTAI_SUITE_SOVEREIGN_TURBO_SW_MRAE, CtaiHeaderInfo, status_from_error,
};

const _: () = {
    assert!(CTAI_SESSION_KEY_PHASE_MIN == MIN_SESSION_KEY_PHASE_FRAMES);
    assert!(CTAI_SESSION_KEY_PHASE_MAX == MAX_SESSION_KEY_PHASE_FRAMES);
    assert!(CTAI_MAX_MERKLE_BATCH_LEAVES == MAX_MERKLE_BATCH_ITEMS);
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
    static THREAD_V1_DRBG: RefCell<Option<CtaiDrbg<OsEntropy>>> = const { RefCell::new(None) };
    static THREAD_FAST_DRBG: RefCell<Option<CtaiFastDrbg<OsEntropy>>> = const { RefCell::new(None) };
}

/// Runs `f` with the thread-local per-draw fork-safe [`CtaiDrbg<OsEntropy>`] used by all
/// `ctqc.prod.v1` (`0x01`–`0x04`) and key-generation operations.
pub(crate) fn with_v1_drbg<T>(
    f: impl FnOnce(&mut CtaiDrbg<OsEntropy>) -> Result<T, i32>,
) -> Result<T, i32> {
    THREAD_V1_DRBG.with(|cell| {
        let mut guard = cell
            .try_borrow_mut()
            .map_err(|_| CTAI_ERR_INVALID_ARGUMENT)?;
        if guard.is_none() {
            *guard = Some(CtaiDrbg::new_from_entropy(OsEntropy).map_err(status_from_error)?);
        }
        let rng = guard.as_mut().ok_or(CTAI_ERR_INVALID_ARGUMENT)?;
        f(rng)
    })
}

/// Runs `f` with the thread-local buffered fork-safe [`CtaiFastDrbg<OsEntropy>`] isolated
/// strictly to v0.3 high-frequency operations (`0x05 SessionChannel`, `0x07 MerkleBatchSigned`).
pub(crate) fn with_fast_drbg<T>(
    f: impl FnOnce(&mut CtaiFastDrbg<OsEntropy>) -> Result<T, i32>,
) -> Result<T, i32> {
    THREAD_FAST_DRBG.with(|cell| {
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
    let raw_seed = with_v1_drbg(|rng| {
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
    let raw_seed = with_v1_drbg(|rng| {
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
    with_v1_drbg(|rng| {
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
    with_v1_drbg(|rng| {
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
    with_v1_drbg(|rng| {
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
    with_v1_drbg(|rng| {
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
    with_v1_drbg(|rng| {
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
    with_v1_drbg(|rng| {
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

/* --------------------------------------------------------------------------
 * 0x05 SessionChannel FFI State & Dispatch
 * -------------------------------------------------------------------------- */

trait SessionMerkleSuiteExt: EnvelopeSuite {
    fn wrap_session_pending(p: PendingSessionInitiator<Self>) -> SessionPendingVariant;
    fn wrap_session_channel(c: SessionChannel<Self>) -> SessionChannelVariant;
    fn wrap_session_pending_rekey(r: PendingPqRekey<Self>) -> SessionPendingRekeyVariant;
    fn wrap_merkle_batch(b: MerkleBatchResult<Self>) -> MerkleBatchVariant;
    fn wrap_merkle_verified_root(r: VerifiedMerkleRoot<Self>) -> MerkleVerifiedRootVariant;
}

macro_rules! impl_session_merkle_suite_ext {
    ($suite:ty, $variant:ident) => {
        impl SessionMerkleSuiteExt for $suite {
            fn wrap_session_pending(p: PendingSessionInitiator<Self>) -> SessionPendingVariant {
                SessionPendingVariant::$variant(p)
            }
            fn wrap_session_channel(c: SessionChannel<Self>) -> SessionChannelVariant {
                SessionChannelVariant::$variant(c)
            }
            fn wrap_session_pending_rekey(r: PendingPqRekey<Self>) -> SessionPendingRekeyVariant {
                SessionPendingRekeyVariant::$variant(r)
            }
            fn wrap_merkle_batch(b: MerkleBatchResult<Self>) -> MerkleBatchVariant {
                MerkleBatchVariant::$variant(b)
            }
            fn wrap_merkle_verified_root(r: VerifiedMerkleRoot<Self>) -> MerkleVerifiedRootVariant {
                MerkleVerifiedRootVariant::$variant(r)
            }
        }
    };
}

impl_session_merkle_suite_ext!(CtaiSovereignMaxHqc, Hqc);
impl_session_merkle_suite_ext!(CtaiSovereignMaxFrodo, Frodo);
impl_session_merkle_suite_ext!(CtaiSovereignBalanced, Balanced);
impl_session_merkle_suite_ext!(CtaiInteropXWing, XWing);
impl_session_merkle_suite_ext!(Cnsa2Strict, Cnsa2);
impl_session_merkle_suite_ext!(CtaiSovereignTurboMrae, TurboMrae);
impl_session_merkle_suite_ext!(CtaiSovereignTurboSwMrae, TurboSwMrae);
impl_session_merkle_suite_ext!(CtaiSovereignStreamAegis, StreamAegis);

pub(crate) fn expanded_kem_suite_id(key: &ExpandedKemState) -> u16 {
    match &key.variant {
        ExpandedKemVariant::Hqc(_) => CTAI_SUITE_SOVEREIGN_MAX_HQC,
        ExpandedKemVariant::Frodo(_) => CTAI_SUITE_SOVEREIGN_MAX_FRODO,
        ExpandedKemVariant::Balanced(_) => CTAI_SUITE_SOVEREIGN_BALANCED,
        ExpandedKemVariant::XWing(_) => CTAI_SUITE_INTEROP_XWING,
        ExpandedKemVariant::Cnsa2(_) => CTAI_SUITE_CNSA2_STRICT,
        ExpandedKemVariant::TurboMrae(_) => CTAI_SUITE_SOVEREIGN_TURBO_MRAE,
        ExpandedKemVariant::TurboSwMrae(_) => CTAI_SUITE_SOVEREIGN_TURBO_SW_MRAE,
        ExpandedKemVariant::StreamAegis(_) => CTAI_SUITE_SOVEREIGN_STREAM_AEGIS,
    }
}

fn prepared_sig_suite_id(key: &PreparedSigState) -> u16 {
    match &key.variant {
        PreparedSigVariant::Hqc(_) => CTAI_SUITE_SOVEREIGN_MAX_HQC,
        PreparedSigVariant::Frodo(_) => CTAI_SUITE_SOVEREIGN_MAX_FRODO,
        PreparedSigVariant::Balanced(_) => CTAI_SUITE_SOVEREIGN_BALANCED,
        PreparedSigVariant::XWing(_) => CTAI_SUITE_INTEROP_XWING,
        PreparedSigVariant::Cnsa2(_) => CTAI_SUITE_CNSA2_STRICT,
        PreparedSigVariant::TurboMrae(_) => CTAI_SUITE_SOVEREIGN_TURBO_MRAE,
        PreparedSigVariant::TurboSwMrae(_) => CTAI_SUITE_SOVEREIGN_TURBO_SW_MRAE,
        PreparedSigVariant::StreamAegis(_) => CTAI_SUITE_SOVEREIGN_STREAM_AEGIS,
    }
}

pub(crate) enum SessionPendingVariant {
    Hqc(PendingSessionInitiator<CtaiSovereignMaxHqc>),
    Frodo(PendingSessionInitiator<CtaiSovereignMaxFrodo>),
    Balanced(PendingSessionInitiator<CtaiSovereignBalanced>),
    XWing(PendingSessionInitiator<CtaiInteropXWing>),
    Cnsa2(PendingSessionInitiator<Cnsa2Strict>),
    TurboMrae(PendingSessionInitiator<CtaiSovereignTurboMrae>),
    TurboSwMrae(PendingSessionInitiator<CtaiSovereignTurboSwMrae>),
    StreamAegis(PendingSessionInitiator<CtaiSovereignStreamAegis>),
}

impl ZeroizeOnDrop for SessionPendingVariant {}

/// Concrete heap-owned state backing opaque `CtaiSessionPending`.
pub(crate) struct SessionPendingState {
    inner: Option<SessionPendingVariant>,
    key_epoch: u32,
    max_envelope_bytes: usize,
}

impl ZeroizeOnDrop for SessionPendingState {}

pub(crate) enum SessionChannelVariant {
    Hqc(SessionChannel<CtaiSovereignMaxHqc>),
    Frodo(SessionChannel<CtaiSovereignMaxFrodo>),
    Balanced(SessionChannel<CtaiSovereignBalanced>),
    XWing(SessionChannel<CtaiInteropXWing>),
    Cnsa2(SessionChannel<Cnsa2Strict>),
    TurboMrae(SessionChannel<CtaiSovereignTurboMrae>),
    TurboSwMrae(SessionChannel<CtaiSovereignTurboSwMrae>),
    StreamAegis(SessionChannel<CtaiSovereignStreamAegis>),
}

impl ZeroizeOnDrop for SessionChannelVariant {}

impl SessionChannelVariant {
    const fn suite_id(&self) -> u16 {
        match self {
            Self::Hqc(_) => CTAI_SUITE_SOVEREIGN_MAX_HQC,
            Self::Frodo(_) => CTAI_SUITE_SOVEREIGN_MAX_FRODO,
            Self::Balanced(_) => CTAI_SUITE_SOVEREIGN_BALANCED,
            Self::XWing(_) => CTAI_SUITE_INTEROP_XWING,
            Self::Cnsa2(_) => CTAI_SUITE_CNSA2_STRICT,
            Self::TurboMrae(_) => CTAI_SUITE_SOVEREIGN_TURBO_MRAE,
            Self::TurboSwMrae(_) => CTAI_SUITE_SOVEREIGN_TURBO_SW_MRAE,
            Self::StreamAegis(_) => CTAI_SUITE_SOVEREIGN_STREAM_AEGIS,
        }
    }
}

/// Concrete heap-owned state backing opaque `CtaiSessionChannel`.
pub(crate) struct SessionChannelState {
    variant: Option<SessionChannelVariant>,
    key_epoch: u32,
    max_envelope_bytes: usize,
}

impl ZeroizeOnDrop for SessionChannelState {}

pub(crate) enum SessionPendingRekeyVariant {
    Hqc(PendingPqRekey<CtaiSovereignMaxHqc>),
    Frodo(PendingPqRekey<CtaiSovereignMaxFrodo>),
    Balanced(PendingPqRekey<CtaiSovereignBalanced>),
    XWing(PendingPqRekey<CtaiInteropXWing>),
    Cnsa2(PendingPqRekey<Cnsa2Strict>),
    TurboMrae(PendingPqRekey<CtaiSovereignTurboMrae>),
    TurboSwMrae(PendingPqRekey<CtaiSovereignTurboSwMrae>),
    StreamAegis(PendingPqRekey<CtaiSovereignStreamAegis>),
}

impl ZeroizeOnDrop for SessionPendingRekeyVariant {}

impl SessionPendingRekeyVariant {
    const fn suite_id(&self) -> u16 {
        match self {
            Self::Hqc(_) => CTAI_SUITE_SOVEREIGN_MAX_HQC,
            Self::Frodo(_) => CTAI_SUITE_SOVEREIGN_MAX_FRODO,
            Self::Balanced(_) => CTAI_SUITE_SOVEREIGN_BALANCED,
            Self::XWing(_) => CTAI_SUITE_INTEROP_XWING,
            Self::Cnsa2(_) => CTAI_SUITE_CNSA2_STRICT,
            Self::TurboMrae(_) => CTAI_SUITE_SOVEREIGN_TURBO_MRAE,
            Self::TurboSwMrae(_) => CTAI_SUITE_SOVEREIGN_TURBO_SW_MRAE,
            Self::StreamAegis(_) => CTAI_SUITE_SOVEREIGN_STREAM_AEGIS,
        }
    }
}

/// Concrete heap-owned state backing opaque `CtaiSessionPendingRekey`.
pub(crate) struct SessionPendingRekeyState {
    inner: Option<SessionPendingRekeyVariant>,
}

impl ZeroizeOnDrop for SessionPendingRekeyState {}

fn session_initiate_impl<S: SessionMerkleSuiteExt>(
    policy: &MinimumPolicy,
    responder_ek: &[u8],
    aad: &[u8],
) -> Result<(SessionPendingState, Vec<u8>), i32> {
    let ek = parse_encapsulation_key::<S>(responder_ek).map_err(status_from_error)?;
    let key_epoch = ek.key_epoch();
    let (pending, client_hello) = with_fast_drbg(|rng| {
        SessionChannel::<S>::initiate(rng, &ek, aad, policy).map_err(status_from_error)
    })?;
    Ok((
        SessionPendingState {
            inner: Some(S::wrap_session_pending(pending)),
            key_epoch,
            max_envelope_bytes: policy.max_envelope_bytes,
        },
        client_hello,
    ))
}

pub(crate) fn dispatch_session_initiate(
    suite_id: u16,
    policy: &MinimumPolicy,
    responder_ek: &[u8],
    aad: &[u8],
) -> Result<(SessionPendingState, Vec<u8>), i32> {
    dispatch_suite!(suite_id, session_initiate_impl, policy, responder_ek, aad)
}

fn session_accept_expanded_typed<S: SessionMerkleSuiteExt>(
    dk: &ExpandedDecapsulationKey<S>,
    policy: &MinimumPolicy,
    client_hello: &[u8],
    aad: &[u8],
) -> Result<(SessionChannelState, Vec<u8>), i32> {
    let (chan, server_hello) = with_fast_drbg(|rng| {
        SessionChannel::<S>::accept_expanded(rng, dk, client_hello, aad, policy)
            .map_err(status_from_error)
    })?;
    Ok((
        SessionChannelState {
            variant: Some(S::wrap_session_channel(chan)),
            key_epoch: dk.key_epoch(),
            max_envelope_bytes: policy.max_envelope_bytes,
        },
        server_hello,
    ))
}

pub(crate) fn dispatch_session_accept_expanded(
    suite_id: u16,
    policy: &MinimumPolicy,
    responder_dk: &ExpandedKemState,
    client_hello: &[u8],
    aad: &[u8],
) -> Result<(SessionChannelState, Vec<u8>), i32> {
    if expanded_kem_suite_id(responder_dk) != suite_id {
        return Err(CTAI_ERR_INVALID_ARGUMENT);
    }
    match &responder_dk.variant {
        ExpandedKemVariant::Hqc(dk) => session_accept_expanded_typed(dk, policy, client_hello, aad),
        ExpandedKemVariant::Frodo(dk) => {
            session_accept_expanded_typed(dk, policy, client_hello, aad)
        }
        ExpandedKemVariant::Balanced(dk) => {
            session_accept_expanded_typed(dk, policy, client_hello, aad)
        }
        ExpandedKemVariant::XWing(dk) => {
            session_accept_expanded_typed(dk, policy, client_hello, aad)
        }
        ExpandedKemVariant::Cnsa2(dk) => {
            session_accept_expanded_typed(dk, policy, client_hello, aad)
        }
        ExpandedKemVariant::TurboMrae(dk) => {
            session_accept_expanded_typed(dk, policy, client_hello, aad)
        }
        ExpandedKemVariant::TurboSwMrae(dk) => {
            session_accept_expanded_typed(dk, policy, client_hello, aad)
        }
        ExpandedKemVariant::StreamAegis(dk) => {
            session_accept_expanded_typed(dk, policy, client_hello, aad)
        }
    }
}

impl SessionPendingState {
    pub(crate) fn finish(&mut self, server_hello: &[u8]) -> Result<SessionChannelState, i32> {
        let pending = self.inner.take().ok_or(CTAI_ERR_STREAM_STATE_VIOLATION)?;
        let variant = match pending {
            SessionPendingVariant::Hqc(p) => {
                SessionChannelVariant::Hqc(p.finish(server_hello).map_err(status_from_error)?)
            }
            SessionPendingVariant::Frodo(p) => {
                SessionChannelVariant::Frodo(p.finish(server_hello).map_err(status_from_error)?)
            }
            SessionPendingVariant::Balanced(p) => {
                SessionChannelVariant::Balanced(p.finish(server_hello).map_err(status_from_error)?)
            }
            SessionPendingVariant::XWing(p) => {
                SessionChannelVariant::XWing(p.finish(server_hello).map_err(status_from_error)?)
            }
            SessionPendingVariant::Cnsa2(p) => {
                SessionChannelVariant::Cnsa2(p.finish(server_hello).map_err(status_from_error)?)
            }
            SessionPendingVariant::TurboMrae(p) => {
                SessionChannelVariant::TurboMrae(p.finish(server_hello).map_err(status_from_error)?)
            }
            SessionPendingVariant::TurboSwMrae(p) => SessionChannelVariant::TurboSwMrae(
                p.finish(server_hello).map_err(status_from_error)?,
            ),
            SessionPendingVariant::StreamAegis(p) => SessionChannelVariant::StreamAegis(
                p.finish(server_hello).map_err(status_from_error)?,
            ),
        };
        Ok(SessionChannelState {
            variant: Some(variant),
            key_epoch: self.key_epoch,
            max_envelope_bytes: self.max_envelope_bytes,
        })
    }
}

/// Validates the fixed 40-byte `0x05` data frame header and returns `pt_len` without mutating
/// channel state or output memory so `BUFFER_TOO_SMALL` probes never touch replay state.
fn peek_session_frame_pt_len<S: EnvelopeSuite>(
    chan: &SessionChannel<S>,
    key_epoch: u32,
    max_envelope_bytes: usize,
    frame: &[u8],
) -> Result<usize, CtaiError> {
    if frame.len() < SESSION_DATA_HEADER_BYTES || frame.len() > max_envelope_bytes {
        return Err(CtaiError::MalformedHeader);
    }
    let mut cursor = frame;
    let header = wire::parse_header::<S>(&mut cursor)?;
    if header.envelope_type != wire::EnvelopeType::SessionChannel
        || (header.flags & !wire::FLAG_SESSION_KEY_PHASE) != 0
        || header.header_len != 16
    {
        return Err(CtaiError::MalformedHeader);
    }
    if header.key_epoch != key_epoch {
        return Err(CtaiError::KeyEpochExpired);
    }
    let sid = cursor
        .get(..SESSION_ID_BYTES)
        .ok_or(CtaiError::MalformedHeader)?;
    if sid != chan.session_id().as_slice() {
        return Err(CtaiError::StreamStateViolation);
    }
    // Fixed header layout after common_header[16]: session_id[8] || rekey_epoch[4] || seq[8] || pt_len[4]
    let pt_len_slice = cursor
        .get(SESSION_ID_BYTES + 12..SESSION_ID_BYTES + 16)
        .ok_or(CtaiError::MalformedHeader)?;
    let pt_len_arr: [u8; 4] = pt_len_slice
        .try_into()
        .map_err(|_| CtaiError::MalformedHeader)?;
    let pt_len =
        usize::try_from(u32::from_be_bytes(pt_len_arr)).map_err(|_| CtaiError::MalformedHeader)?;
    if pt_len > MAX_STREAM_CHUNK_BYTES {
        return Err(CtaiError::MalformedHeader);
    }
    let expected_wire_len = SessionChannel::<S>::frame_wire_len(pt_len)?;
    if frame.len() != expected_wire_len {
        return Err(CtaiError::MalformedHeader);
    }
    Ok(pt_len)
}

fn seal_frame_into_typed<S: EnvelopeSuite>(
    chan: &mut SessionChannel<S>,
    max_envelope_bytes: usize,
    plaintext: &[u8],
    out: &mut [u8],
) -> Result<usize, (i32, usize)> {
    let needed = SessionChannel::<S>::frame_wire_len(plaintext.len())
        .map_err(|e| (status_from_error(e), 0))?;
    if needed > max_envelope_bytes {
        return Err((CTAI_ERR_MALFORMED_HEADER, 0));
    }
    if out.len() < needed {
        return Err((CTAI_ERR_BUFFER_TOO_SMALL, needed));
    }
    chan.seal_frame_into(plaintext, out)
        .map_err(|e| (status_from_error(e), 0))
}

fn open_frame_into_typed<S: EnvelopeSuite>(
    chan: &mut SessionChannel<S>,
    key_epoch: u32,
    max_envelope_bytes: usize,
    frame: &[u8],
    out: &mut [u8],
) -> Result<usize, (i32, usize)> {
    let pt_len = peek_session_frame_pt_len(chan, key_epoch, max_envelope_bytes, frame)
        .map_err(|e| (status_from_error(e), 0))?;
    if out.len() < pt_len {
        return Err((CTAI_ERR_BUFFER_TOO_SMALL, pt_len));
    }
    match chan.open_frame_into(frame, out) {
        Ok(written) => Ok(written),
        Err(err) => {
            if err == CtaiError::AuthenticationFailed
                && let Some(dst) = out.get_mut(..pt_len)
            {
                dst.zeroize();
            }
            Err((status_from_error(err), 0))
        }
    }
}

fn initiate_pq_rekey_typed<S: SessionMerkleSuiteExt>(
    chan: &mut SessionChannel<S>,
    policy: &MinimumPolicy,
    peer_ek: &[u8],
) -> Result<(SessionPendingRekeyState, Vec<u8>), i32> {
    let ek = parse_encapsulation_key::<S>(peer_ek).map_err(status_from_error)?;
    let (pending, rekey_wire) = with_fast_drbg(|rng| {
        chan.initiate_pq_rekey(rng, &ek, policy)
            .map_err(status_from_error)
    })?;
    Ok((
        SessionPendingRekeyState {
            inner: Some(S::wrap_session_pending_rekey(pending)),
        },
        rekey_wire,
    ))
}

macro_rules! match_session_variant {
    ($variant:expr, |$ch:ident| $body:expr) => {
        match $variant {
            SessionChannelVariant::Hqc($ch) => $body,
            SessionChannelVariant::Frodo($ch) => $body,
            SessionChannelVariant::Balanced($ch) => $body,
            SessionChannelVariant::XWing($ch) => $body,
            SessionChannelVariant::Cnsa2($ch) => $body,
            SessionChannelVariant::TurboMrae($ch) => $body,
            SessionChannelVariant::TurboSwMrae($ch) => $body,
            SessionChannelVariant::StreamAegis($ch) => $body,
        }
    };
}

impl SessionChannelState {
    pub(crate) fn set_key_phase_limit(&mut self, limit: u64) -> Result<(), i32> {
        if !(CTAI_SESSION_KEY_PHASE_MIN..=CTAI_SESSION_KEY_PHASE_MAX).contains(&limit) {
            return Err(CTAI_ERR_INVALID_ARGUMENT);
        }
        let variant = self.variant.take().ok_or(CTAI_ERR_STREAM_STATE_VIOLATION)?;
        let updated = match variant {
            SessionChannelVariant::Hqc(c) => SessionChannelVariant::Hqc(
                c.with_key_phase_limit(limit).map_err(status_from_error)?,
            ),
            SessionChannelVariant::Frodo(c) => SessionChannelVariant::Frodo(
                c.with_key_phase_limit(limit).map_err(status_from_error)?,
            ),
            SessionChannelVariant::Balanced(c) => SessionChannelVariant::Balanced(
                c.with_key_phase_limit(limit).map_err(status_from_error)?,
            ),
            SessionChannelVariant::XWing(c) => SessionChannelVariant::XWing(
                c.with_key_phase_limit(limit).map_err(status_from_error)?,
            ),
            SessionChannelVariant::Cnsa2(c) => SessionChannelVariant::Cnsa2(
                c.with_key_phase_limit(limit).map_err(status_from_error)?,
            ),
            SessionChannelVariant::TurboMrae(c) => SessionChannelVariant::TurboMrae(
                c.with_key_phase_limit(limit).map_err(status_from_error)?,
            ),
            SessionChannelVariant::TurboSwMrae(c) => SessionChannelVariant::TurboSwMrae(
                c.with_key_phase_limit(limit).map_err(status_from_error)?,
            ),
            SessionChannelVariant::StreamAegis(c) => SessionChannelVariant::StreamAegis(
                c.with_key_phase_limit(limit).map_err(status_from_error)?,
            ),
        };
        self.variant = Some(updated);
        Ok(())
    }

    pub(crate) fn frame_wire_len(&self, plaintext_len: usize) -> Result<usize, i32> {
        let variant = self
            .variant
            .as_ref()
            .ok_or(CTAI_ERR_STREAM_STATE_VIOLATION)?;
        let res = match variant {
            SessionChannelVariant::Hqc(_) => {
                SessionChannel::<CtaiSovereignMaxHqc>::frame_wire_len(plaintext_len)
            }
            SessionChannelVariant::Frodo(_) => {
                SessionChannel::<CtaiSovereignMaxFrodo>::frame_wire_len(plaintext_len)
            }
            SessionChannelVariant::Balanced(_) => {
                SessionChannel::<CtaiSovereignBalanced>::frame_wire_len(plaintext_len)
            }
            SessionChannelVariant::XWing(_) => {
                SessionChannel::<CtaiInteropXWing>::frame_wire_len(plaintext_len)
            }
            SessionChannelVariant::Cnsa2(_) => {
                SessionChannel::<Cnsa2Strict>::frame_wire_len(plaintext_len)
            }
            SessionChannelVariant::TurboMrae(_) => {
                SessionChannel::<CtaiSovereignTurboMrae>::frame_wire_len(plaintext_len)
            }
            SessionChannelVariant::TurboSwMrae(_) => {
                SessionChannel::<CtaiSovereignTurboSwMrae>::frame_wire_len(plaintext_len)
            }
            SessionChannelVariant::StreamAegis(_) => {
                SessionChannel::<CtaiSovereignStreamAegis>::frame_wire_len(plaintext_len)
            }
        };
        res.map_err(status_from_error)
    }

    pub(crate) fn seal_frame_into(
        &mut self,
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, (i32, usize)> {
        let max_env = self.max_envelope_bytes;
        let variant = self
            .variant
            .as_mut()
            .ok_or((CTAI_ERR_STREAM_STATE_VIOLATION, 0))?;
        match_session_variant!(variant, |ch| seal_frame_into_typed(
            ch, max_env, plaintext, out
        ))
    }

    pub(crate) fn open_frame_into(
        &mut self,
        frame: &[u8],
        out: &mut [u8],
    ) -> Result<usize, (i32, usize)> {
        let key_epoch = self.key_epoch;
        let max_env = self.max_envelope_bytes;
        let variant = self
            .variant
            .as_mut()
            .ok_or((CTAI_ERR_STREAM_STATE_VIOLATION, 0))?;
        match_session_variant!(variant, |ch| open_frame_into_typed(
            ch, key_epoch, max_env, frame, out
        ))
    }

    pub(crate) fn initiate_pq_rekey(
        &mut self,
        policy: &MinimumPolicy,
        peer_ek: &[u8],
    ) -> Result<(SessionPendingRekeyState, Vec<u8>), i32> {
        let variant = self
            .variant
            .as_mut()
            .ok_or(CTAI_ERR_STREAM_STATE_VIOLATION)?;
        match_session_variant!(variant, |ch| initiate_pq_rekey_typed(ch, policy, peer_ek))
    }

    pub(crate) fn apply_pq_rekey_expanded(
        &mut self,
        policy: &MinimumPolicy,
        own_dk: &ExpandedKemState,
        rekey_wire: &[u8],
    ) -> Result<(), i32> {
        let variant = self
            .variant
            .as_mut()
            .ok_or(CTAI_ERR_STREAM_STATE_VIOLATION)?;
        let res = match (variant, &own_dk.variant) {
            (SessionChannelVariant::Hqc(c), ExpandedKemVariant::Hqc(dk)) => {
                c.apply_pq_rekey_expanded(dk, rekey_wire, policy)
            }
            (SessionChannelVariant::Frodo(c), ExpandedKemVariant::Frodo(dk)) => {
                c.apply_pq_rekey_expanded(dk, rekey_wire, policy)
            }
            (SessionChannelVariant::Balanced(c), ExpandedKemVariant::Balanced(dk)) => {
                c.apply_pq_rekey_expanded(dk, rekey_wire, policy)
            }
            (SessionChannelVariant::XWing(c), ExpandedKemVariant::XWing(dk)) => {
                c.apply_pq_rekey_expanded(dk, rekey_wire, policy)
            }
            (SessionChannelVariant::Cnsa2(c), ExpandedKemVariant::Cnsa2(dk)) => {
                c.apply_pq_rekey_expanded(dk, rekey_wire, policy)
            }
            (SessionChannelVariant::TurboMrae(c), ExpandedKemVariant::TurboMrae(dk)) => {
                c.apply_pq_rekey_expanded(dk, rekey_wire, policy)
            }
            (SessionChannelVariant::TurboSwMrae(c), ExpandedKemVariant::TurboSwMrae(dk)) => {
                c.apply_pq_rekey_expanded(dk, rekey_wire, policy)
            }
            (SessionChannelVariant::StreamAegis(c), ExpandedKemVariant::StreamAegis(dk)) => {
                c.apply_pq_rekey_expanded(dk, rekey_wire, policy)
            }
            _ => return Err(CTAI_ERR_INVALID_ARGUMENT),
        };
        res.map_err(status_from_error)
    }

    pub(crate) fn activate_pq_rekey(
        &mut self,
        pending_rekey: &mut SessionPendingRekeyState,
    ) -> Result<(), i32> {
        let chan_suite = self
            .variant
            .as_ref()
            .ok_or(CTAI_ERR_STREAM_STATE_VIOLATION)?
            .suite_id();
        let pending_suite = pending_rekey
            .inner
            .as_ref()
            .ok_or(CTAI_ERR_STREAM_STATE_VIOLATION)?
            .suite_id();
        if chan_suite != pending_suite {
            return Err(CTAI_ERR_INVALID_ARGUMENT);
        }
        let pending = pending_rekey
            .inner
            .take()
            .ok_or(CTAI_ERR_STREAM_STATE_VIOLATION)?;
        let variant = self
            .variant
            .as_mut()
            .ok_or(CTAI_ERR_STREAM_STATE_VIOLATION)?;
        let res = match (variant, pending) {
            (SessionChannelVariant::Hqc(c), SessionPendingRekeyVariant::Hqc(p)) => {
                c.activate_pq_rekey(p)
            }
            (SessionChannelVariant::Frodo(c), SessionPendingRekeyVariant::Frodo(p)) => {
                c.activate_pq_rekey(p)
            }
            (SessionChannelVariant::Balanced(c), SessionPendingRekeyVariant::Balanced(p)) => {
                c.activate_pq_rekey(p)
            }
            (SessionChannelVariant::XWing(c), SessionPendingRekeyVariant::XWing(p)) => {
                c.activate_pq_rekey(p)
            }
            (SessionChannelVariant::Cnsa2(c), SessionPendingRekeyVariant::Cnsa2(p)) => {
                c.activate_pq_rekey(p)
            }
            (SessionChannelVariant::TurboMrae(c), SessionPendingRekeyVariant::TurboMrae(p)) => {
                c.activate_pq_rekey(p)
            }
            (SessionChannelVariant::TurboSwMrae(c), SessionPendingRekeyVariant::TurboSwMrae(p)) => {
                c.activate_pq_rekey(p)
            }
            (SessionChannelVariant::StreamAegis(c), SessionPendingRekeyVariant::StreamAegis(p)) => {
                c.activate_pq_rekey(p)
            }
            _ => return Err(CTAI_ERR_INVALID_ARGUMENT),
        };
        res.map_err(status_from_error)
    }

    pub(crate) fn cancel_pending_pq_rekey(&mut self) -> Result<(), i32> {
        let variant = self
            .variant
            .as_mut()
            .ok_or(CTAI_ERR_STREAM_STATE_VIOLATION)?;
        match_session_variant!(variant, |ch| ch.cancel_pending_pq_rekey());
        Ok(())
    }

    pub(crate) fn info(&self) -> Result<(u16, u32, u64, u64), i32> {
        let variant = self
            .variant
            .as_ref()
            .ok_or(CTAI_ERR_STREAM_STATE_VIOLATION)?;
        let suite_id = variant.suite_id();
        let (rekey_epoch, tx_gen, rx_gen) = match_session_variant!(variant, |ch| (
            ch.pq_rekey_epoch(),
            ch.tx_phase_generation(),
            ch.rx_phase_generation(),
        ));
        Ok((suite_id, rekey_epoch, tx_gen, rx_gen))
    }
}

/* --------------------------------------------------------------------------
 * 0x07 MerkleBatchSigned FFI State & Dispatch
 * -------------------------------------------------------------------------- */

pub(crate) enum MerkleBatchVariant {
    Hqc(MerkleBatchResult<CtaiSovereignMaxHqc>),
    Frodo(MerkleBatchResult<CtaiSovereignMaxFrodo>),
    Balanced(MerkleBatchResult<CtaiSovereignBalanced>),
    XWing(MerkleBatchResult<CtaiInteropXWing>),
    Cnsa2(MerkleBatchResult<Cnsa2Strict>),
    TurboMrae(MerkleBatchResult<CtaiSovereignTurboMrae>),
    TurboSwMrae(MerkleBatchResult<CtaiSovereignTurboSwMrae>),
    StreamAegis(MerkleBatchResult<CtaiSovereignStreamAegis>),
}

impl ZeroizeOnDrop for MerkleBatchVariant {}

/// Concrete heap-owned state backing opaque `CtaiMerkleBatch`.
pub(crate) struct MerkleBatchState {
    variant: MerkleBatchVariant,
}

impl ZeroizeOnDrop for MerkleBatchState {}

pub(crate) enum MerkleVerifiedRootVariant {
    Hqc(VerifiedMerkleRoot<CtaiSovereignMaxHqc>),
    Frodo(VerifiedMerkleRoot<CtaiSovereignMaxFrodo>),
    Balanced(VerifiedMerkleRoot<CtaiSovereignBalanced>),
    XWing(VerifiedMerkleRoot<CtaiInteropXWing>),
    Cnsa2(VerifiedMerkleRoot<Cnsa2Strict>),
    TurboMrae(VerifiedMerkleRoot<CtaiSovereignTurboMrae>),
    TurboSwMrae(VerifiedMerkleRoot<CtaiSovereignTurboSwMrae>),
    StreamAegis(VerifiedMerkleRoot<CtaiSovereignStreamAegis>),
}

/// Concrete heap-owned state backing opaque `CtaiMerkleVerifiedRoot`.
pub(crate) struct MerkleVerifiedRootState {
    variant: MerkleVerifiedRootVariant,
}

fn merkle_sign_prepared_typed<S: SessionMerkleSuiteExt>(
    sk: &PreparedSigningKey<S>,
    policy: &MinimumPolicy,
    messages: &[&[u8]],
    aad: &[u8],
) -> Result<MerkleBatchState, i32> {
    let batch = with_fast_drbg(|rng| {
        sign_merkle_batch_prepared(rng, sk, messages, aad, policy).map_err(status_from_error)
    })?;
    Ok(MerkleBatchState {
        variant: S::wrap_merkle_batch(batch),
    })
}

pub(crate) fn dispatch_merkle_sign_batch_prepared(
    suite_id: u16,
    policy: &MinimumPolicy,
    signer_key: &PreparedSigState,
    messages: &[&[u8]],
    aad: &[u8],
) -> Result<MerkleBatchState, i32> {
    if prepared_sig_suite_id(signer_key) != suite_id {
        return Err(CTAI_ERR_INVALID_ARGUMENT);
    }
    match &signer_key.variant {
        PreparedSigVariant::Hqc(sk) => merkle_sign_prepared_typed(sk, policy, messages, aad),
        PreparedSigVariant::Frodo(sk) => merkle_sign_prepared_typed(sk, policy, messages, aad),
        PreparedSigVariant::Balanced(sk) => merkle_sign_prepared_typed(sk, policy, messages, aad),
        PreparedSigVariant::XWing(sk) => merkle_sign_prepared_typed(sk, policy, messages, aad),
        PreparedSigVariant::Cnsa2(sk) => merkle_sign_prepared_typed(sk, policy, messages, aad),
        PreparedSigVariant::TurboMrae(sk) => merkle_sign_prepared_typed(sk, policy, messages, aad),
        PreparedSigVariant::TurboSwMrae(sk) => {
            merkle_sign_prepared_typed(sk, policy, messages, aad)
        }
        PreparedSigVariant::StreamAegis(sk) => {
            merkle_sign_prepared_typed(sk, policy, messages, aad)
        }
    }
}

macro_rules! match_merkle_batch {
    ($variant:expr, |$b:ident| $body:expr) => {
        match $variant {
            MerkleBatchVariant::Hqc($b) => $body,
            MerkleBatchVariant::Frodo($b) => $body,
            MerkleBatchVariant::Balanced($b) => $body,
            MerkleBatchVariant::XWing($b) => $body,
            MerkleBatchVariant::Cnsa2($b) => $body,
            MerkleBatchVariant::TurboMrae($b) => $body,
            MerkleBatchVariant::TurboSwMrae($b) => $body,
            MerkleBatchVariant::StreamAegis($b) => $body,
        }
    };
}

impl MerkleBatchState {
    pub(crate) fn header_wire(&self) -> Vec<u8> {
        match_merkle_batch!(&self.variant, |b| b.header_wire().to_vec())
    }

    pub(crate) fn leaf_count(&self) -> usize {
        match_merkle_batch!(&self.variant, |b| b.leaf_count() as usize)
    }

    pub(crate) fn extract_proof_bytes(&self, leaf_index: usize) -> Result<Vec<u8>, i32> {
        if leaf_index >= self.leaf_count() {
            return Err(CTAI_ERR_INVALID_ARGUMENT);
        }
        let proof = match_merkle_batch!(&self.variant, |b| b.extract_proof(leaf_index))
            .map_err(status_from_error)?;
        proof.to_bytes().map_err(status_from_error)
    }
}

fn merkle_verify_header_typed<S: SessionMerkleSuiteExt>(
    policy: &MinimumPolicy,
    sender_vk: &[u8],
    header_wire: &[u8],
    aad: &[u8],
) -> Result<MerkleVerifiedRootState, i32> {
    let vk = parse_verifying_key::<S>(sender_vk).map_err(status_from_error)?;
    let root =
        verify_merkle_batch_header(&vk, header_wire, aad, policy).map_err(status_from_error)?;
    Ok(MerkleVerifiedRootState {
        variant: S::wrap_merkle_verified_root(root),
    })
}

pub(crate) fn dispatch_merkle_verify_header(
    suite_id: u16,
    policy: &MinimumPolicy,
    sender_vk: &[u8],
    header_wire: &[u8],
    aad: &[u8],
) -> Result<MerkleVerifiedRootState, i32> {
    dispatch_suite!(
        suite_id,
        merkle_verify_header_typed,
        policy,
        sender_vk,
        header_wire,
        aad,
    )
}

impl MerkleVerifiedRootState {
    pub(crate) fn verify_item_proof(&self, message: &[u8], proof_wire: &[u8]) -> Result<(), i32> {
        let proof = MerkleInclusionProof::from_bytes(proof_wire).map_err(status_from_error)?;
        let res = match &self.variant {
            MerkleVerifiedRootVariant::Hqc(r) => verify_merkle_item_proof(r, message, &proof),
            MerkleVerifiedRootVariant::Frodo(r) => verify_merkle_item_proof(r, message, &proof),
            MerkleVerifiedRootVariant::Balanced(r) => verify_merkle_item_proof(r, message, &proof),
            MerkleVerifiedRootVariant::XWing(r) => verify_merkle_item_proof(r, message, &proof),
            MerkleVerifiedRootVariant::Cnsa2(r) => verify_merkle_item_proof(r, message, &proof),
            MerkleVerifiedRootVariant::TurboMrae(r) => verify_merkle_item_proof(r, message, &proof),
            MerkleVerifiedRootVariant::TurboSwMrae(r) => {
                verify_merkle_item_proof(r, message, &proof)
            }
            MerkleVerifiedRootVariant::StreamAegis(r) => {
                verify_merkle_item_proof(r, message, &proof)
            }
        };
        res.map_err(status_from_error)
    }
}

/* --------------------------------------------------------------------------
 * M2 Misuse-Resistant Application Layer Dispatch
 * -------------------------------------------------------------------------- */

/// Division-free base-10 ASCII `i64` parser (preserves Gate 3 zero-division invariant).
fn parse_ascii_decimal_i64(bytes: &[u8]) -> Option<i64> {
    let (neg, digits) = match bytes.first() {
        Some(b'-') => (true, bytes.get(1..)?),
        Some(b'+') => (false, bytes.get(1..)?),
        Some(_) => (false, bytes),
        None => return None,
    };
    if digits.is_empty() {
        return None;
    }
    let mut acc: i64 = 0;
    for &b in digits {
        if !b.is_ascii_digit() {
            return None;
        }
        let digit = i64::from(b - b'0');
        acc = acc.checked_mul(10)?;
        acc = if neg {
            acc.checked_sub(digit)?
        } else {
            acc.checked_add(digit)?
        };
    }
    Some(acc)
}

fn parse_unix_timestamp_entry(val: &[u8]) -> Option<i64> {
    if let Some(ts) = parse_ascii_decimal_i64(val) {
        return Some(ts);
    }
    if let Ok(arr) = <[u8; 8]>::try_from(val) {
        return Some(i64::from_be_bytes(arr));
    }
    None
}

pub(crate) fn encode_canonical_context_impl(
    schema_kind: u16,
    schema_version: u16,
    entries: &[(&[u8], &[u8])],
) -> Result<Vec<u8>, i32> {
    if schema_version == 0 {
        return Err(CTAI_ERR_POLICY_VIOLATION);
    }
    let schema = match schema_kind {
        CTAI_CTX_SCHEMA_CUSTOM => RequiredContextSchema::new(schema_version, &[], false),
        CTAI_CTX_SCHEMA_STANDARD_OBJECT_V1 => {
            if schema_version != 1 {
                return Err(CTAI_ERR_INVALID_ARGUMENT);
            }
            RequiredContextSchema::standard_object_v1()
        }
        CTAI_CTX_SCHEMA_STANDARD_RPC_V1 => {
            if schema_version != 1 {
                return Err(CTAI_ERR_INVALID_ARGUMENT);
            }
            RequiredContextSchema::standard_rpc_v1()
        }
        _ => return Err(CTAI_ERR_INVALID_ARGUMENT),
    };
    if entries.is_empty() || entries.len() > usize::from(u16::MAX) {
        return Err(CTAI_ERR_POLICY_VIOLATION);
    }

    let mut builder = ExpectedContext::builder(&schema);
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for &(key_bytes, val_bytes) in entries {
        if key_bytes.is_empty() || val_bytes.is_empty() {
            return Err(CTAI_ERR_POLICY_VIOLATION);
        }
        let key_str = core::str::from_utf8(key_bytes).map_err(|_| CTAI_ERR_INVALID_ARGUMENT)?;
        if !seen.insert(key_str) {
            return Err(CTAI_ERR_POLICY_VIOLATION);
        }
        if key_str == "expires_at_unix" {
            let ts = parse_unix_timestamp_entry(val_bytes).ok_or(CTAI_ERR_POLICY_VIOLATION)?;
            builder = builder.set(key_str, ts.to_be_bytes()).expires_at_unix_s(ts);
        } else if key_str == "not_before_unix" {
            let ts = parse_unix_timestamp_entry(val_bytes).ok_or(CTAI_ERR_POLICY_VIOLATION)?;
            builder = builder.set(key_str, ts.to_be_bytes()).not_before_unix_s(ts);
        } else {
            builder = builder.set(key_str, val_bytes);
        }
    }

    let ctx = builder.build().map_err(status_from_error)?;
    ctx.to_canonical_aad().map_err(status_from_error)
}

fn seal_authenticated_object_prepared_typed<S: EnvelopeSuite>(
    sk: &PreparedSigningKey<S>,
    policy: &MinimumPolicy,
    recipient_ek: &[u8],
    plaintext: &[u8],
    expected_ctx: &ExpectedContext,
) -> Result<Vec<u8>, i32> {
    let ek = parse_encapsulation_key::<S>(recipient_ek).map_err(status_from_error)?;
    with_v1_drbg(|rng| {
        seal_authenticated_object_prepared(rng, &ek, sk, plaintext, expected_ctx, policy)
            .map_err(status_from_error)
    })
}

pub(crate) fn dispatch_seal_authenticated_object_prepared(
    suite_id: u16,
    policy: &MinimumPolicy,
    recipient_ek: &[u8],
    sender_key: &PreparedSigState,
    plaintext: &[u8],
    canonical_ctx_aad: &[u8],
) -> Result<Vec<u8>, i32> {
    if prepared_sig_suite_id(sender_key) != suite_id {
        return Err(CTAI_ERR_INVALID_ARGUMENT);
    }
    let expected_ctx =
        ExpectedContext::from_canonical_aad(canonical_ctx_aad).map_err(status_from_error)?;
    match &sender_key.variant {
        PreparedSigVariant::Hqc(sk) => seal_authenticated_object_prepared_typed(
            sk,
            policy,
            recipient_ek,
            plaintext,
            &expected_ctx,
        ),
        PreparedSigVariant::Frodo(sk) => seal_authenticated_object_prepared_typed(
            sk,
            policy,
            recipient_ek,
            plaintext,
            &expected_ctx,
        ),
        PreparedSigVariant::Balanced(sk) => seal_authenticated_object_prepared_typed(
            sk,
            policy,
            recipient_ek,
            plaintext,
            &expected_ctx,
        ),
        PreparedSigVariant::XWing(sk) => seal_authenticated_object_prepared_typed(
            sk,
            policy,
            recipient_ek,
            plaintext,
            &expected_ctx,
        ),
        PreparedSigVariant::Cnsa2(sk) => seal_authenticated_object_prepared_typed(
            sk,
            policy,
            recipient_ek,
            plaintext,
            &expected_ctx,
        ),
        PreparedSigVariant::TurboMrae(sk) => seal_authenticated_object_prepared_typed(
            sk,
            policy,
            recipient_ek,
            plaintext,
            &expected_ctx,
        ),
        PreparedSigVariant::TurboSwMrae(sk) => seal_authenticated_object_prepared_typed(
            sk,
            policy,
            recipient_ek,
            plaintext,
            &expected_ctx,
        ),
        PreparedSigVariant::StreamAegis(sk) => seal_authenticated_object_prepared_typed(
            sk,
            policy,
            recipient_ek,
            plaintext,
            &expected_ctx,
        ),
    }
}

fn open_authenticated_object_expanded_typed<S: EnvelopeSuite>(
    dk: &ExpandedDecapsulationKey<S>,
    policy: &MinimumPolicy,
    expected_sender_vk: &[u8],
    envelope: &[u8],
    expected_ctx: &ExpectedContext,
) -> Result<Zeroizing<Vec<u8>>, i32> {
    let vk = parse_verifying_key::<S>(expected_sender_vk).map_err(status_from_error)?;
    open_authenticated_object_expanded(dk, &vk, envelope, expected_ctx, policy)
        .map_err(status_from_error)
}

pub(crate) fn dispatch_open_authenticated_object_expanded(
    suite_id: u16,
    policy: &MinimumPolicy,
    recipient_dk: &ExpandedKemState,
    expected_sender_vk: &[u8],
    envelope: &[u8],
    canonical_ctx_aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, i32> {
    if expanded_kem_suite_id(recipient_dk) != suite_id {
        return Err(CTAI_ERR_INVALID_ARGUMENT);
    }
    let expected_ctx =
        ExpectedContext::from_canonical_aad(canonical_ctx_aad).map_err(status_from_error)?;
    match &recipient_dk.variant {
        ExpandedKemVariant::Hqc(dk) => open_authenticated_object_expanded_typed(
            dk,
            policy,
            expected_sender_vk,
            envelope,
            &expected_ctx,
        ),
        ExpandedKemVariant::Frodo(dk) => open_authenticated_object_expanded_typed(
            dk,
            policy,
            expected_sender_vk,
            envelope,
            &expected_ctx,
        ),
        ExpandedKemVariant::Balanced(dk) => open_authenticated_object_expanded_typed(
            dk,
            policy,
            expected_sender_vk,
            envelope,
            &expected_ctx,
        ),
        ExpandedKemVariant::XWing(dk) => open_authenticated_object_expanded_typed(
            dk,
            policy,
            expected_sender_vk,
            envelope,
            &expected_ctx,
        ),
        ExpandedKemVariant::Cnsa2(dk) => open_authenticated_object_expanded_typed(
            dk,
            policy,
            expected_sender_vk,
            envelope,
            &expected_ctx,
        ),
        ExpandedKemVariant::TurboMrae(dk) => open_authenticated_object_expanded_typed(
            dk,
            policy,
            expected_sender_vk,
            envelope,
            &expected_ctx,
        ),
        ExpandedKemVariant::TurboSwMrae(dk) => open_authenticated_object_expanded_typed(
            dk,
            policy,
            expected_sender_vk,
            envelope,
            &expected_ctx,
        ),
        ExpandedKemVariant::StreamAegis(dk) => open_authenticated_object_expanded_typed(
            dk,
            policy,
            expected_sender_vk,
            envelope,
            &expected_ctx,
        ),
    }
}

fn open_authenticated_object_expanded_with_receipt_typed<S: EnvelopeSuite>(
    dk: &ExpandedDecapsulationKey<S>,
    policy: &MinimumPolicy,
    expected_sender_vk: &[u8],
    envelope: &[u8],
    expected_ctx: &ExpectedContext,
) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), i32> {
    let vk = parse_verifying_key::<S>(expected_sender_vk).map_err(status_from_error)?;
    let (pt, receipt) =
        open_authenticated_object_expanded_with_receipt(dk, &vk, envelope, expected_ctx, policy)
            .map_err(status_from_error)?;
    let receipt_bytes = receipt.to_bytes().map_err(status_from_error)?;
    Ok((pt, receipt_bytes))
}

pub(crate) fn dispatch_open_authenticated_object_expanded_with_receipt(
    suite_id: u16,
    policy: &MinimumPolicy,
    recipient_dk: &ExpandedKemState,
    expected_sender_vk: &[u8],
    envelope: &[u8],
    canonical_ctx_aad: &[u8],
) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), i32> {
    if expanded_kem_suite_id(recipient_dk) != suite_id {
        return Err(CTAI_ERR_INVALID_ARGUMENT);
    }
    let expected_ctx =
        ExpectedContext::from_canonical_aad(canonical_ctx_aad).map_err(status_from_error)?;
    match &recipient_dk.variant {
        ExpandedKemVariant::Hqc(dk) => open_authenticated_object_expanded_with_receipt_typed(
            dk,
            policy,
            expected_sender_vk,
            envelope,
            &expected_ctx,
        ),
        ExpandedKemVariant::Frodo(dk) => open_authenticated_object_expanded_with_receipt_typed(
            dk,
            policy,
            expected_sender_vk,
            envelope,
            &expected_ctx,
        ),
        ExpandedKemVariant::Balanced(dk) => open_authenticated_object_expanded_with_receipt_typed(
            dk,
            policy,
            expected_sender_vk,
            envelope,
            &expected_ctx,
        ),
        ExpandedKemVariant::XWing(dk) => open_authenticated_object_expanded_with_receipt_typed(
            dk,
            policy,
            expected_sender_vk,
            envelope,
            &expected_ctx,
        ),
        ExpandedKemVariant::Cnsa2(dk) => open_authenticated_object_expanded_with_receipt_typed(
            dk,
            policy,
            expected_sender_vk,
            envelope,
            &expected_ctx,
        ),
        ExpandedKemVariant::TurboMrae(dk) => open_authenticated_object_expanded_with_receipt_typed(
            dk,
            policy,
            expected_sender_vk,
            envelope,
            &expected_ctx,
        ),
        ExpandedKemVariant::TurboSwMrae(dk) => {
            open_authenticated_object_expanded_with_receipt_typed(
                dk,
                policy,
                expected_sender_vk,
                envelope,
                &expected_ctx,
            )
        }
        ExpandedKemVariant::StreamAegis(dk) => {
            open_authenticated_object_expanded_with_receipt_typed(
                dk,
                policy,
                expected_sender_vk,
                envelope,
                &expected_ctx,
            )
        }
    }
}

fn verify_ste_receipt_typed<S: EnvelopeSuite>(
    policy: &MinimumPolicy,
    sender_vk: &[u8],
    expected_recipient_ek: &[u8],
    plaintext: &[u8],
    expected_ctx: &ExpectedContext,
    receipt_wire: &[u8],
) -> Result<(), i32> {
    let vk = parse_verifying_key::<S>(sender_vk).map_err(status_from_error)?;
    let recipient_ek =
        parse_encapsulation_key::<S>(expected_recipient_ek).map_err(status_from_error)?;
    let receipt =
        SteNonRepudiationReceipt::<S>::from_bytes(receipt_wire).map_err(status_from_error)?;
    verify_ste_receipt(
        &receipt,
        &vk,
        &recipient_ek,
        plaintext,
        expected_ctx,
        policy,
    )
    .map_err(status_from_error)
}

pub(crate) fn dispatch_verify_ste_receipt(
    suite_id: u16,
    policy: &MinimumPolicy,
    sender_vk: &[u8],
    expected_recipient_ek: &[u8],
    plaintext: &[u8],
    canonical_ctx_aad: &[u8],
    receipt_wire: &[u8],
) -> Result<(), i32> {
    let expected_ctx =
        ExpectedContext::from_canonical_aad(canonical_ctx_aad).map_err(status_from_error)?;
    dispatch_suite!(
        suite_id,
        verify_ste_receipt_typed,
        policy,
        sender_vk,
        expected_recipient_ek,
        plaintext,
        &expected_ctx,
        receipt_wire,
    )
}

fn verify_fault_hardened_typed<S: EnvelopeSuite>(
    policy: &MinimumPolicy,
    sender_vk: &[u8],
    envelope: &[u8],
    detached_payload_opt: Option<&[u8]>,
    aad: &[u8],
) -> Result<Vec<u8>, i32> {
    let vk = parse_verifying_key::<S>(sender_vk).map_err(status_from_error)?;
    verify_signed_envelope_fault_hardened(&vk, envelope, detached_payload_opt, aad, policy)
        .map_err(status_from_error)
}

pub(crate) fn dispatch_verify_fault_hardened(
    suite_id: u16,
    policy: &MinimumPolicy,
    sender_vk: &[u8],
    envelope: &[u8],
    detached_payload_opt: Option<&[u8]>,
    aad: &[u8],
) -> Result<Vec<u8>, i32> {
    dispatch_suite!(
        suite_id,
        verify_fault_hardened_typed,
        policy,
        sender_vk,
        envelope,
        detached_payload_opt,
        aad,
    )
}

#[cfg(test)]
mod zeroize_tests {
    use super::*;

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    #[test]
    fn session_and_merkle_secret_handles_implement_zeroize_on_drop() {
        assert_zeroize_on_drop::<SessionPendingState>();
        assert_zeroize_on_drop::<SessionChannelState>();
        assert_zeroize_on_drop::<SessionPendingRekeyState>();
        assert_zeroize_on_drop::<MerkleBatchState>();
        assert_zeroize_on_drop::<crate::stream::AtomicStreamOpenerState>();
    }

    #[test]
    fn drbg_split_isolates_v1_drbg_and_fast_drbg() {
        let v1_bytes = with_v1_drbg(|rng: &mut CtaiDrbg<OsEntropy>| {
            let mut out = [0u8; 32];
            rng.fill_bytes(&mut out).map_err(status_from_error)?;
            Ok(out)
        });
        let fast_bytes = with_fast_drbg(|rng: &mut CtaiFastDrbg<OsEntropy>| {
            let mut out = [0u8; 32];
            rng.fill_bytes(&mut out).map_err(status_from_error)?;
            Ok(out)
        });
        assert!(matches!(v1_bytes, Ok(buf) if buf != [0u8; 32]));
        assert!(matches!(fast_bytes, Ok(buf) if buf != [0u8; 32]));
    }
}
